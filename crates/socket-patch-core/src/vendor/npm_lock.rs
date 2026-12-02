//! npm vendor backend: lock surgery + orchestration.
//!
//! Vendoring an npm package = pack the patched tree into a deterministic
//! tarball under `.socket/vendor/npm/<uuid>/` (`super::npm_pack`) and
//! rewrite every matching lockfile entry's `resolved` to a relative `file:`
//! spec + `integrity` to the tarball's recomputed sha512. That lock-only
//! rewrite passes `npm ci` (spike-proven):
//! a relative `file:` resolves against the project dir and npm never
//! rewrites/normalizes the entry.
//!
//! The `integrity` recompute is load-bearing, not cosmetic: npm trusts a
//! cache entry that matches `integrity`, so leaving the registry's sha512 in
//! place would make a warm npm cache silently install the UNPATCHED registry
//! bytes — no error, no patch. Every rewrite therefore carries the packed
//! tarball's own hash, never an inherited one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use crate::constants::SOCKET_DIR;
use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_bytes};
use crate::utils::socket_dir::remove_tree_and_prune;

use super::common::{parse_json_manifest, refused, JsonLayout};
use super::lock_inventory::{npm_lock_entries, NpmLockSection};
use super::npm_common::{
    guard_revert_uuid_dir, vendor_npm_family, NpmCommit, NpmCoords, NpmLockBackend, NpmStagedPack,
    NpmVendorRequest, WireCx,
};
use super::npm_origin::{
    legacy_packages_key, npm_non_registry_entries, npm_shrinkwrapped_entries, NpmOverrides,
};
use super::parse_memo::ParseMemo;
use super::path::parse_vendor_path;
use super::source::PackageSource;
use super::state::{VendorEntry, WiringAction, WiringRecord};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorWarning};

// Test-only re-imports: the helpers moved to `npm_common` but the existing
// suite exercises them through `use super::*` and stays unmodified.
#[cfg(test)]
use super::npm_common::{is_safe_npm_name, parse_npm_purl, tgz_rel_leaf};
#[cfg(test)]
use super::state::VendorArtifact;
use crate::constants::npm_family::NPM_LOCKS;

/// `npm-shrinkwrap.json` is the primary lock when both exist (npm <= 11
/// installs from it); npm 12 installs from the `package-lock.json` beside
/// it, so that sibling is rewired identically (step 3b of [`vendor_npm`]).
const SHRINKWRAP: &str = NPM_LOCKS[0];
const PACKAGE_LOCK: &str = NPM_LOCKS[1];

/// The run's npm-lock parses. Every patched package re-read AND re-parsed
/// the project's lock — both of them in npm 12's dual-lock state — and a
/// real `package-lock.json` runs to megabytes of JSON. Two slots: the
/// primary and its sibling are read in the same pass, so one slot would
/// have them evict each other. An idempotent re-run writes nothing, so
/// every package after the first hits; see [`ParseMemo`].
static LOCK_MEMO: ParseMemo<Value, 2> = ParseMemo::new();

const NODE_MODULES_SEG: &str = "node_modules/";

/// Wiring kinds (the `WiringRecord.kind` discriminators this backend owns).
const KIND_LOCK_ENTRY: &str = "npm_lock_entry";
const KIND_LOCK_LEGACY_ENTRY: &str = "npm_lock_legacy_entry";

/// Lock-entry fields that mirror the package's own `package.json`. When the
/// patch rewrites that manifest, these go stale in the lock and `npm ci`
/// would resolve the OLD dependency graph — so they are recomputed from the
/// patched manifest (step 8 of [`vendor_npm`]).
const DEP_MANIFEST_FIELDS: [&str; 4] = [
    "dependencies",
    "peerDependencies",
    "optionalDependencies",
    "bin",
];

/// Vendor one installed npm package.
///
/// * `purl` — `pkg:npm/[@scope/]name@version` (qualifiers tolerated).
/// * `installed_dir` — the crawler's `node_modules/<pkg>` dir; read-only
///   input (patching happens on a staged copy, never in place).
/// * `vendored_at` — RFC3339 timestamp for the informational marker.
///
/// Ordering is refuse-early, wire-last: every refusal fires before any write
/// inside the project, and the lockfile edit is the final mutation so a
/// failure can never leave a lock pointing at an artifact that was not
/// produced. On success `entry` carries the ledger record to persist —
/// `None` for dry runs and for the in-sync re-run (the existing ledger entry
/// stays authoritative; we never re-record our own edit as an "original").
/// The flow is [`vendor_npm_family`]'s; [`PackageLockBackend`] is the
/// package-lock grammar.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_npm<'a>(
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
    vendor_npm_family(
        &PackageLockBackend,
        NpmVendorRequest {
            purl,
            project_root,
            record,
            vendored_at,
            dry_run,
            service,
        },
    )
    .await
}

/// The package-lock (`package-lock.json` / `npm-shrinkwrap.json`) half of
/// [`vendor_npm`].
struct PackageLockBackend;

/// [`PackageLockBackend`]'s pre-flight product: the primary lock, its
/// rewritable instances, and every present sibling lock (npm 12).
struct PackageLockPlan {
    lock_name: String,
    lock_bytes: Vec<u8>,
    lock: std::sync::Arc<Value>,
    lock_version: Option<u64>,
    overrides: NpmOverrides,
    matches: Vec<LockMatch>,
    siblings: Vec<SiblingLock>,
}

impl NpmLockBackend for PackageLockBackend {
    type Plan = PackageLockPlan;

    fn flavor(&self) -> Option<&'static str> {
        // Package-lock entries predate the flavor field and keep its
        // absence as their spelling.
        None
    }

    async fn preflight(
        &self,
        project_root: &Path,
        coords: &NpmCoords,
        warnings: &mut Vec<VendorWarning>,
    ) -> Result<PackageLockPlan, Box<VendorOutcome>> {
        let (name, version) = (coords.name.as_str(), coords.version.as_str());

        // ── 2. Lockfile selection ───────────────────────────────────────
        let (lock_name, lock_bytes, sibling_locks) = match select_lockfile(project_root).await {
            Ok(Some(found)) => found,
            Ok(None) => {
                return Err(Box::new(refused(
                    "vendor_lockfile_missing",
                    format!(
                        "no {PACKAGE_LOCK} or {SHRINKWRAP} {} — vendoring rewires the lockfile, \
                         so one must exist (run `npm install` first)",
                        super::npm_flavor::project_root_location(project_root)
                    ),
                )));
            }
            Err(e) => {
                return Err(Box::new(refused(
                    "vendor_lockfile_missing",
                    format!("cannot read the lockfile: {e}"),
                )));
            }
        };
        let lock = match LOCK_MEMO.parse(&lock_bytes, || parse_json_manifest(&lock_bytes)) {
            Ok(v) => v,
            Err(e) => {
                return Err(Box::new(refused(
                    "vendor_lockfile_version_unsupported",
                    format!("{lock_name} is not parseable JSON: {e}"),
                )));
            }
        };
        let lock_version = lock_version_gate(&lock, &lock_name, project_root)?;

        // The root manifest's `overrides` (#490): which git / url / `file:`
        // dependent specs npm really installs from.
        let overrides = NpmOverrides::read(project_root).await;

        // ── 3. Find the rewritable lock instances ───────────────────────
        let matches = rewritable_matches(&lock, &overrides, name, version, &lock_name, warnings)?;

        // ── 3b. Sibling lock (npm 12) ───────────────────────────────────
        // npm 12 removed `npm shrinkwrap`, never reads a committed
        // npm-shrinkwrap.json, writes a package-lock.json (from the registry)
        // beside it on first install and then reifies FROM package-lock.json (verified against real npm 12.0.0 /
        // 12.1.0; npm <= 11 installs from the shrinkwrap). Wiring only the
        // shrinkwrap in that dual-lock state was a silent false success under
        // npm 12 — the unpatched registry bytes kept installing. Every other
        // present npm lock is therefore rewired identically (the hosted
        // rewriter's rule), and one that cannot be is SAID.
        // A shrinkwrap with NO package-lock.json twin (#899): npm 12 never reads
        // npm-shrinkwrap.json — it resolves from the registry and writes a fresh
        // package-lock.json — so the wiring reaches npm <= 11 only. Still wired
        // (npm <= 11 installs from it) and SAID, never a silent success.
        if lock_name == SHRINKWRAP && sibling_locks.is_empty() {
            warnings.push(VendorWarning::new(
                "vendor_npm_shrinkwrap_only",
                crate::patch::redirect::npm_shrinkwrap_only_detail(
                    &[format!("{name}@{version}")],
                    "is vendored",
                ),
            ));
        }
        let mut siblings: Vec<SiblingLock> = Vec::new();
        for (sib_name, sib_bytes) in sibling_locks {
            match sibling_lock_target(sib_name, sib_bytes, &overrides, name, version, warnings) {
                Ok(sib) => siblings.push(sib),
                Err(why) => warnings.push(VendorWarning::new(
                    "vendor_npm_sibling_lock_unwired",
                    format!(
                        "{sib_name} beside {lock_name} was NOT rewired for {name}@{version} \
                         ({why}) — npm >= 12 installs from {sib_name} when both exist, so those \
                         installs stay UNPATCHED; regenerate it from {lock_name} (or delete it) \
                         and re-run vendor"
                    ),
                )),
            }
        }
        Ok(PackageLockPlan {
            lock_name,
            lock_bytes,
            lock,
            lock_version,
            overrides,
            matches,
            siblings,
        })
    }

    async fn wire(
        &self,
        plan: PackageLockPlan,
        cx: &WireCx<'_>,
        staged: &mut NpmStagedPack,
        _warnings: &mut Vec<VendorWarning>,
    ) -> Result<Option<NpmCommit>, String> {
        let PackageLockPlan {
            lock_name,
            lock_bytes,
            lock,
            lock_version,
            overrides,
            matches,
            mut siblings,
        } = plan;
        let project_root = cx.project_root;
        // Forward slashes by construction (uuid_dir_rel + leaf are built with
        // `/`), relative to the project dir — the spelling npm resolves
        // `file:` specs against.
        let resolved = format!("file:{}", staged.rel_tgz);

        // ── 8. Lock rewrite (in-place Value mutation: untouched keys stay
        //       byte-stable thanks to serde_json's preserve_order) ────────
        let mut wiring: Vec<WiringRecord> = Vec::new();
        let mut changed = false;
        // The memo hands the parse out shared; the rewrite takes its own
        // copy — the allocation the per-package parse it replaced would have
        // made.
        let mut lock = (*lock).clone();
        let rewire = LockRewire {
            name: &cx.coords.name,
            version: &cx.coords.version,
            resolved: &resolved,
            integrity: &staged.packed.integrity,
            staged_pkg_json: staged.staged_pkg_json.as_ref(),
            overrides: &overrides,
        };
        rewire.apply(
            &mut lock,
            lock_version,
            &matches,
            &lock_name,
            &mut wiring,
            &mut changed,
        )?;
        let primary_changed = changed;
        // Sibling locks get the identical rewrite; their wiring records name
        // their own file, so revert (which walks records per file) restores
        // each.
        let mut sibling_writes: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
        for sib in &mut siblings {
            let mut sib_changed = false;
            rewire.apply(
                &mut sib.lock,
                sib.lock_version,
                &sib.matches,
                &sib.name,
                &mut wiring,
                &mut sib_changed,
            )?;
            if sib_changed {
                changed = true;
                let layout = JsonLayout::of(&String::from_utf8_lossy(&sib.bytes));
                let out = layout
                    .render(&sib.lock)
                    .map_err(|e| format!("cannot serialize {}: {e}", sib.name))?;
                sibling_writes.push((sib.name.clone(), sib.bytes.clone(), out));
            }
        }

        if !changed {
            // Every instance already points at this uuid with the packed
            // integrity: the project is in sync.
            return Ok(None);
        }

        let layout = JsonLayout::of(&String::from_utf8_lossy(&lock_bytes));
        let out = layout
            .render(&lock)
            .map_err(|e| format!("cannot serialize {lock_name}: {e}"))?;
        // Siblings first, the primary lock last (still the final mutation);
        // a failed write restores every sibling already written, so no lock
        // is left resolving through an artifact the unstage removes.
        let mut written: Vec<(&str, &[u8])> = Vec::new();
        let mut write_err: Option<String> = None;
        // Dropped before the first write, so a torn one leaves nothing
        // behind — but only for the locks about to be written. In npm 12's
        // dual-lock state only one of the two may hold a match, and the one
        // nobody writes is still on disk exactly as parsed: dropping it too
        // would make every later package re-parse a lock this run never
        // touched.
        for (_, original, _) in &sibling_writes {
            LOCK_MEMO.forget(original);
        }
        if primary_changed {
            LOCK_MEMO.forget(&lock_bytes);
        }
        for (sib_name, original, out) in &sibling_writes {
            if let Err(e) =
                atomic_write_bytes_preserving_mode(&project_root.join(sib_name), out).await
            {
                write_err = Some(format!("cannot write {sib_name}: {e}"));
                break;
            }
            written.push((sib_name, original));
        }
        if write_err.is_none() && primary_changed {
            if let Err(e) =
                atomic_write_bytes_preserving_mode(&project_root.join(&lock_name), &out).await
            {
                write_err = Some(format!("cannot write {lock_name}: {e}"));
            }
        }
        if let Some(e) = write_err {
            for (sib_name, original) in written {
                // Best effort: the original bytes were read moments ago.
                let _ = atomic_write_bytes_preserving_mode(&project_root.join(sib_name), original)
                    .await;
            }
            return Err(e);
        }
        // The bytes now on disk and the documents they were serialized from:
        // the next package in this run reads them back and skips the parse.
        for sib in siblings {
            if let Some((_, _, written)) =
                sibling_writes.iter().find(|(name, ..)| *name == sib.name)
            {
                LOCK_MEMO.store(written.clone(), sib.lock);
            }
        }
        if primary_changed {
            LOCK_MEMO.store(out, lock);
        }
        // Only a rewritten `packages` entry has its dependency/bin fields
        // recomputed from the patched manifest; a run that rewired just the
        // v2 legacy mirror recomputed nothing.
        let manifest_mirrors_untouched = !wiring.iter().any(|w| w.kind == KIND_LOCK_ENTRY);
        Ok(Some(NpmCommit {
            wiring,
            manifest_mirrors_untouched,
            ..NpmCommit::default()
        }))
    }

    fn manifest_warning(&self, name: &str, version: &str) -> VendorWarning {
        VendorWarning::new(
            "vendor_dep_manifest_rewritten",
            format!(
                "the patch rewrites {name}@{version}'s package.json; its lock entries' \
                 dependency/bin fields were recomputed from the patched manifest"
            ),
        )
    }
}

/// The project-level refusal [`vendor_npm`]'s step 2 raises whatever the
/// purl: the project is an npm workspace member whose own lock npm never
/// reads (#1094, [`super::npm_flavor::member_stray_lock_refusal`]), or
/// the primary lock (`npm-shrinkwrap.json`, else `package-lock.json`) is
/// not parseable JSON or not a v2/v3 lock. `None` unless the project's
/// npm flavor is package-lock (the probe `vendor_npm_any` routes on) and
/// that lock fails the gate; a missing or unreadable lock is left to the
/// backend's own refusal.
///
/// For the hosted→vendored mode takeover (`vendor`, `scan`/`get --mode
/// vendored` over a hosted pin): the takeover restores the pin's upstream
/// registry entry BEFORE this backend runs, and the restore keeps a v1 lock
/// v1 — so without this preflight the refusal would land after the hosted
/// pin was gone, leaving the package unpatched in both modes (#659).
/// Returns `(code, detail)`, exactly the refusal the backend would raise.
pub async fn npm_lock_vendor_preflight(project_root: &Path) -> Option<(&'static str, String)> {
    use super::npm_flavor::{detect_npm_lock_flavor, NpmLockFlavor};
    if !matches!(
        detect_npm_lock_flavor(project_root).await,
        Ok((NpmLockFlavor::PackageLock, _))
    ) {
        return None;
    }
    if let Some(refusal) = super::npm_flavor::member_stray_lock_refusal(project_root).await {
        return Some(refusal);
    }
    let (lock_name, lock_bytes, _) = select_lockfile(project_root).await.ok()??;
    let gate = match LOCK_MEMO.parse(&lock_bytes, || parse_json_manifest(&lock_bytes)) {
        Ok(lock) => lock_version_gate(&lock, &lock_name, project_root).err(),
        Err(e) => Some(Box::new(refused(
            "vendor_lockfile_version_unsupported",
            format!("{lock_name} is not parseable JSON: {e}"),
        ))),
    };
    match *gate? {
        VendorOutcome::Refused { code, detail } => Some((code, detail)),
        _ => None,
    }
}

/// The lock version gate of [`vendor_npm`]'s step 2: only v2/v3 locks with
/// a `packages` object are rewritten. `Ok` is the parsed `lockfileVersion`.
fn lock_version_gate(
    lock: &Value,
    lock_name: &str,
    project_root: &Path,
) -> Result<Option<u64>, Box<VendorOutcome>> {
    let lock_version = lock.get("lockfileVersion").and_then(Value::as_u64);
    if !matches!(lock_version, Some(2) | Some(3))
        || !lock.get("packages").is_some_and(Value::is_object)
    {
        // npm >= 12.1 writes lockfileVersion 4 for its native `npm patch`
        // (root `patchedDependencies` + a `patched` record on the entry),
        // and re-running `npm install` keeps it at 4: the npm >= 7 upgrade
        // advice would be wrong (#711), and so would a plain `npm install`
        // remedy, which loops (#1576).
        let detail = if lock_version == Some(4) && has_native_patch(lock, project_root) {
            format!(
                "{lock_name} has lockfileVersion 4, which npm >= 12.1 writes for its native \
                 `npm patch` (`patchedDependencies` in package.json); vendored mode supports \
                 only v2/v3 locks and would drop or break that patch. Fold the Socket fix into \
                 your own patch, or remove the `patchedDependencies` entries and rewrite the \
                 lock as v3 with `npm install --lockfile-version 3`, or use hosted mode, which \
                 leaves the patched package alone"
            )
        } else if lock_version == Some(4) {
            format!(
                "{lock_name} has lockfileVersion 4, which npm >= 12.1 keeps once it has \
                 written it, even after the last `npm patch` is removed; vendored mode \
                 supports only v2/v3 locks. Rewrite the lock as v3 with \
                 `npm install --lockfile-version 3` and re-run"
            )
        } else {
            format!(
                "{lock_name} has lockfileVersion {:?}; only v2/v3 locks (with a `packages` \
                 object) are supported — run `npm install` with npm >= 7 to upgrade it",
                lock_version
            )
        };
        return Err(Box::new(refused(
            "vendor_lockfile_version_unsupported",
            detail,
        )));
    }
    Ok(lock_version)
}

/// Whether the project still carries an npm >= 12.1 native patch, read as
/// hosted mode's #711 gate reads it: a root `package.json`
/// `patchedDependencies` key, or a non-null `patched` record on a lock
/// entry. Only the refusal path calls it, so the blocking read is rare; it
/// goes through the regular-file reader, so a FIFO there can't wedge it.
fn has_native_patch(lock: &Value, project_root: &Path) -> bool {
    let manifest =
        crate::utils::fs::read_regular_to_string_sync(&project_root.join("package.json")).ok();
    if !super::bun_lock_text::patched_dependency_keys(manifest.as_deref(), None).is_empty() {
        return true;
    }
    lock.get("packages")
        .and_then(Value::as_object)
        .is_some_and(|packages| {
            packages
                .values()
                .any(|entry| entry.get("patched").is_some_and(|p| !p.is_null()))
        })
}

/// [`vendor_npm`]'s step 3: the rewritable `packages` instances of
/// `name@version`, refusing a workspace member, an entry whose every
/// instance is bundled or linked, and an absent entry. Nothing here reads
/// the package's source or asks the service, so the vendor loop's download
/// plan evaluates it ahead of the loop ([`preflight_packages`]).
fn rewritable_matches(
    lock: &Value,
    overrides: &NpmOverrides,
    name: &str,
    version: &str,
    lock_name: &str,
    warnings: &mut Vec<VendorWarning>,
) -> Result<Vec<LockMatch>, Box<VendorOutcome>> {
    let matches = match scan_lock_matches(lock, overrides, name, version, warnings) {
        LockScan::Matches(m) => m,
        LockScan::WorkspaceMember { key } => {
            // A matching key outside node_modules/ is the user's own
            // workspace member — its source of truth is the working tree,
            // not a tarball; vendoring it would shadow their code.
            return Err(Box::new(refused(
                "vendor_workspace_member",
                format!(
                    "`{key}` is a workspace member of this project; patch the source directly \
                     instead of vendoring it"
                ),
            )));
        }
    };
    if matches.is_empty() {
        // Every instance the scan saw was skipped (bundled inside a parent's
        // tarball, or a link): the entry IS in the lock, so the generic
        // "not found / run `npm install`" advice would be wrong twice over.
        // Refuse with the real reason and carry the stays-UNPATCHED
        // advisories in the detail — a Refused outcome has no warnings
        // channel, and silently dropping them would hide a security-critical
        // fact.
        let skipped: Vec<&str> = warnings
            .iter()
            .filter(|w| {
                matches!(
                    w.code,
                    "vendor_bundled_instance_skipped"
                        | "vendor_shrinkwrapped_instance_skipped"
                        | "vendor_link_entry_skipped"
                        | "vendor_non_registry_entry_skipped"
                )
            })
            .map(|w| w.detail.as_str())
            .collect();
        if !skipped.is_empty() {
            return Err(Box::new(refused(
                "vendor_lock_entry_not_rewritable",
                format!(
                    "every {lock_name} entry for {name}@{version} is bundled inside a \
                     parent's tarball, installed from a dependency's own shrinkwrap, a link, \
                     or installed from a non-registry spec and cannot be rewritten — those \
                     copies stay UNPATCHED and `npm install` will not help: {}",
                    skipped.join("; ")
                ),
            )));
        }
        return Err(Box::new(refused(
            "vendor_lock_entry_not_found",
            format!(
                "{lock_name} has no rewritable entry for {name}@{version} — make sure the \
                 package is installed and locked (`npm install`) before vendoring"
            ),
        )));
    }
    Ok(matches)
}

/// The primary lock as [`vendor_npm`]'s step 2 leaves it: selected, parsed
/// and version-gated. Read once for the vendor loop's download plan
/// ([`preflight_packages`]); the loop itself runs the same three steps
/// inline, per package, and refuses with the codes returned here.
pub(super) struct NpmLockProject {
    lock_name: String,
    lock: std::sync::Arc<Value>,
    overrides: NpmOverrides,
}

/// Read the lock as [`vendor_npm`]'s step 2 does — selected, parsed,
/// version-gated — once, for the download plan; refuses with the loop's
/// codes. The parse goes through the loop's memo, so the loop's first
/// package reuses it.
pub(super) async fn read_project(project_root: &Path) -> Result<NpmLockProject, &'static str> {
    let (lock_name, lock_bytes, _sibling_locks) = match select_lockfile(project_root).await {
        Ok(Some(found)) => found,
        Ok(None) | Err(_) => return Err("vendor_lockfile_missing"),
    };
    let lock = LOCK_MEMO
        .parse(&lock_bytes, || parse_json_manifest(&lock_bytes))
        .map_err(|_| "vendor_lockfile_version_unsupported")?;
    lock_version_gate(&lock, &lock_name, project_root)
        .map_err(|o| super::npm_common::refusal_code(&o))?;
    let overrides = NpmOverrides::read(project_root).await;
    Ok(NpmLockProject {
        lock_name,
        lock,
        overrides,
    })
}

/// Which of `packages` [`vendor_npm`] would refuse before its first
/// service call, from one read of the lock; see
/// [`super::npm_flavor::preflight_packages`]. The skip advisories the scan
/// raises are the loop's to report, and are dropped here.
pub(crate) async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    super::npm_common::gate_packages(
        read_project(project_root).await,
        packages,
        |project, coords| {
            let mut warnings = Vec::new();
            rewritable_matches(
                &project.lock,
                &project.overrides,
                &coords.name,
                &coords.version,
                &project.lock_name,
                &mut warnings,
            )
            .map(drop)
            .map_err(|o| super::npm_common::refusal_code(&o))
        },
    )
}

/// FAIL-CLOSED revert guard for a ledger entry with NO wiring records,
/// shared by the four TEXTUAL npm-family backends (npm / yarn classic /
/// yarn berry / bun) — the flavor-parameterized sibling of
/// [`super::pnpm_lock::guard_unwired_revert`]. vlt has its own structural
/// guard in [`super::vlt_lock`]: its lock names the artifact in DepID keys
/// and slot [3], so the textual probe is not exact there.
///
/// Such entries come out of `repair`'s no-ledger reconstruction (the
/// npm-family pre-vendor lock fragments are not offline-recoverable, so the
/// restored entry carries empty wiring). Revert has nothing to replay for
/// them — it cannot un-wire the lock — so removing the artifact while the
/// lockfile still resolves through it bricks every subsequent install
/// (ENOENT on the missing `file:` tarball).
/// The probe is textual for these flavors (the uuid dir path appears iff
/// some resolution still points at the artifact). It matches every spelling
/// of that path — `\/` JSON escapes, backslash separators, `\u` escapes —
/// and folds ASCII case only on a case-insensitive file system
/// ([`super::npm_flavor::lock_text_mentions_uuid`]), over every lock in
/// `lock_names` (a mention in any of them counts — npm 12 installs from the
/// package-lock.json beside a shrinkwrap). Mentioned ⇒
/// refuse; readable and provably absent ⇒ `None`, the caller's removal
/// proceeds unchanged; no readable lock ⇒ refuse, fail-closed (it may still
/// resolve through the artifact) UNLESS no lock file exists at all — a
/// missing lock cannot reference the artifact, matching the wired revert's
/// own missing-lock tolerance.
pub(super) async fn guard_unwired_textual_revert(
    project_root: &Path,
    entry_uuid: &str,
    uuid_dir_rel: &str,
    lock_names: &[&str],
) -> Option<RevertOutcome> {
    let locks = lock_names.join("/");
    let mentioned =
        super::npm_flavor::lock_text_mentions_uuid(project_root, lock_names, entry_uuid).await;
    let clause = match mentioned {
        Some(false) => return None,
        Some(true) => format!("{locks} still resolves through it"),
        None => {
            let mut unreadable = None;
            for name in lock_names {
                match tokio::fs::try_exists(project_root.join(name)).await {
                    Ok(false) => {}
                    // Fail-closed: a lock we cannot read may still resolve
                    // through the artifact.
                    _ => {
                        unreadable = Some(*name);
                        break;
                    }
                }
            }
            // No lock file at all: nothing can reference the artifact.
            let name = unreadable?;
            format!("{name} exists but could not be read to prove it no longer references it")
        }
    };
    let detail = format!(
        "refusing to remove {uuid_dir_rel}: the ledger entry records no pre-vendor wiring to \
         replay (it was likely reconstructed by `socket-patch repair`; the npm-family \
         pre-vendor lock fragments are not offline-recoverable) and {clause} — deleting the \
         artifact would make every subsequent install fail; run `socket-patch repair` to keep \
         the vendored artifact healthy, and revert by restoring the pre-vendor {locks} (or by \
         removing the dependency and re-locking) before re-running `vendor --revert`"
    );
    Some(RevertOutcome {
        success: false,
        warnings: vec![VendorWarning::new(
            "vendor_wiring_unknown_revert_blocked",
            detail.clone(),
        )],
        error: Some(detail),
        // Refusal, not a drift-skip: `kept_artifact` is never set on
        // failure (the entry and artifact survive because the whole
        // revert is blocked, not counted as a Skipped keep).
        kept_artifact: false,
    })
}

/// Undo one vendored npm package: restore the recorded lock fragments and
/// remove the artifact dir.
pub async fn revert_npm(entry: &VendorEntry, project_root: &Path, dry_run: bool) -> RevertOutcome {
    revert_npm_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_npm`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion — and the refusals that exist only to protect it —
/// while the wiring restore runs unchanged.
pub async fn revert_npm_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let RevertOpts {
        dry_run,
        keep_artifact,
    } = opts;
    // SECURITY: `entry.uuid` comes from the committed, tamper-able
    // state.json and names the directory tree we are about to DELETE.
    // Validate through the same fail-closed grammar vendor used before any
    // disk access — never delete by an unvalidated path.
    let uuid_dir_rel = match guard_revert_uuid_dir(&entry.uuid) {
        Ok(d) => d,
        Err(outcome) => return outcome,
    };
    // Nothing to replay (a `repair`-reconstructed entry): the artifact may
    // only be removed when the lock provably no longer resolves through it —
    // otherwise refuse, fail-closed, instead of silently bricking installs.
    // Runs before the dry-run return so a preview never advertises a revert
    // the wet run refuses (same precedent as the uuid guard above). Skipped
    // under `keep_artifact`: the refusal exists only to protect the
    // deletion, which a preserve-state revert never performs.
    if !keep_artifact && entry.wiring.is_empty() {
        if let Some(blocked) = guard_unwired_textual_revert(
            project_root,
            &entry.uuid,
            &uuid_dir_rel,
            &[SHRINKWRAP, PACKAGE_LOCK],
        )
        .await
        {
            return blocked;
        }
    }
    if dry_run {
        return RevertOutcome::ok();
    }

    let mut outcome = RevertOutcome::ok();

    // The lockfile(s) the wiring named (normally exactly one). SECURITY:
    // restrict the write targets to the two known lockfile names — a
    // poisoned state.json must not be able to point this rewrite at an
    // arbitrary project file.
    let mut lock_files: Vec<&str> = Vec::new();
    for rec in &entry.wiring {
        if rec.file != PACKAGE_LOCK && rec.file != SHRINKWRAP {
            outcome.warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("ignoring wiring record for unexpected file `{}`", rec.file),
            ));
            continue;
        }
        if !lock_files.contains(&rec.file.as_str()) {
            lock_files.push(&rec.file);
        }
    }

    // An entry npm installs from a non-registry spec (git, URL, `file:`) is
    // never a registry upgrade, whatever its `resolved` says (#326).
    let overrides = NpmOverrides::read(project_root).await;
    let upgrades_trusted = overrides.is_empty()
        && !super::npm_common::project_may_redirect_registry(project_root).await;
    for lock_name in lock_files {
        let lock_path = project_root.join(lock_name);
        let lock_bytes = match read_regular_to_bytes(&lock_path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // The lock is gone (user regenerated the project?); the
                // artifact removal below still proceeds.
                outcome.warnings.push(VendorWarning::new(
                    "vendor_lockfile_missing",
                    format!("{lock_name} is missing; lock fragments cannot be restored"),
                ));
                continue;
            }
            Err(e) => return RevertOutcome::failed(format!("cannot read {lock_name}: {e}")),
        };
        let mut lock = match LOCK_MEMO.parse(&lock_bytes, || parse_json_manifest(&lock_bytes)) {
            Ok(v) => (*v).clone(),
            // Fail-closed: editing a lock we cannot parse risks destroying
            // it; the user must repair it before revert can restore.
            Err(e) => {
                return RevertOutcome::failed(format!(
                    "{lock_name} is not parseable JSON ({e}); fix it and re-run revert"
                ))
            }
        };

        let mut non_registry = npm_non_registry_entries(&lock, &overrides);
        // Any `overrides` rule (it can swap a registry edge, alias edges
        // included, for a git / URL / `file:` spec npm ci installs instead
        // of the lock's `resolved`) or a project `.npmrc` that can rebind
        // the registry host keeps every record off the upgrade path; the
        // revert then drift-keeps as before #1155.
        if !upgrades_trusted {
            for rec in entry.wiring.iter().filter(|r| r.file == lock_name) {
                if let Some(key) = record_packages_key(rec) {
                    non_registry.insert(key, "project config can redirect it".to_string());
                }
            }
        }
        let records: Vec<&WiringRecord> = entry
            .wiring
            .iter()
            .rev()
            .filter(|r| r.file == lock_name)
            .collect();
        // A v2 lock's `packages` entry and its legacy `dependencies` mirror
        // node describe ONE install (npm 7+ reads the first, npm 6 the
        // second). When either is drift-kept, restoring the other leaves a
        // lock that disagrees with itself (npm 6 then fails EINTEGRITY,
        // #1937), so a package's records are restored together or not at
        // all. A dry pass on a copy finds the drift-kept packages first.
        let gate = TwinGate::of(&lock, &records, &non_registry, &entry.uuid);
        let mut changed = false;
        // Reverse application order, like every backend's revert.
        for rec in records {
            if let Some(drifted_key) = gate.kept_by_twin(rec) {
                warnings_for_kept_twin(rec, drifted_key, &mut outcome.warnings);
                continue;
            }
            revert_one_record(
                &mut lock,
                rec,
                &non_registry,
                &entry.uuid,
                &mut changed,
                &mut outcome.warnings,
            );
        }

        if changed {
            let layout = JsonLayout::of(&String::from_utf8_lossy(&lock_bytes));
            let out = match layout.render(&lock) {
                Ok(out) => out,
                Err(e) => {
                    return RevertOutcome::failed(format!("cannot serialize {lock_name}: {e}"))
                }
            };
            LOCK_MEMO.invalidate();
            if let Err(e) = atomic_write_bytes_preserving_mode(&lock_path, &out).await {
                return RevertOutcome::failed(format!("cannot write {lock_name}: {e}"));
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

    // `--preserve-state` (`keep_artifact`): the wiring restore above already
    // ran; the artifact dir stays behind (and the caller keeps the ledger
    // entry), so the deletion — and the still-wired probe that exists only
    // to protect it — are skipped.
    if keep_artifact {
        return outcome;
    }

    if super::npm_flavor::keep_artifact_while_lock_references_it(
        &mut outcome,
        project_root,
        &[SHRINKWRAP, PACKAGE_LOCK],
        &entry.uuid,
        &uuid_dir_rel,
    )
    .await
    {
        return outcome;
    }

    // FAIL-CLOSED (same brick class as the unwired guard above): the
    // restore only rewrites the lock files the wiring names, but the lock
    // npm actually installs from can still resolve through the artifact —
    // `npm shrinkwrap` RENAMES the wired package-lock.json to
    // npm-shrinkwrap.json (carrying the file: entries with it), and a
    // re-install can hoist the entry to a key the wiring never recorded.
    // Deleting the uuid dir then fails every subsequent install with
    // ENOENT on the missing tarball, silently. Probe every npm lock (a
    // mention in either counts — npm <= 11 installs from the shrinkwrap,
    // npm 12 from the package-lock beside it): mentioned ⇒ refuse; absent or
    // unprovable keeps the wired revert's existing missing-lock tolerance.
    if super::npm_flavor::lock_text_mentions_uuid(
        project_root,
        &[SHRINKWRAP, PACKAGE_LOCK],
        &entry.uuid,
    )
    .await
        == Some(true)
    {
        let detail = format!(
            "refusing to remove {uuid_dir_rel}: after restoring the recorded lock fragments, \
             the lockfile npm installs from still resolves through it (was the wired lockfile \
             renamed — e.g. by `npm shrinkwrap` — or the entry re-hoisted since vendoring?) — \
             deleting the artifact would make every subsequent install fail; restore the \
             pre-vendor lockfile (or remove the dependency and re-lock) and re-run \
             `vendor --revert`"
        );
        outcome.success = false;
        outcome.error = Some(detail.clone());
        outcome.warnings.push(VendorWarning::new(
            "vendor_lock_still_wired_revert_blocked",
            detail,
        ));
        return outcome;
    }

    // Remove the whole validated uuid dir (tgz + marker + any @scope level)
    // in one tree delete — pruning by leaf would leave empty dirs behind.
    // The last npm-family entry leaves `.socket/vendor/npm/` (and
    // `.socket/vendor/`) empty: the shared helper prunes them so a reverted
    // project carries no vendor residue (non-recursive: siblings keep them).
    let uuid_dir = project_root.join(&uuid_dir_rel);
    if let Err(e) = remove_tree_and_prune(&uuid_dir, &project_root.join(SOCKET_DIR)).await {
        return RevertOutcome::failed(format!("cannot remove {uuid_dir_rel}: {e}"));
    }

    outcome
}

// ───────────────────────────── lock matching ─────────────────────────────

/// One rewritable `packages` instance found by the scan.
struct LockMatch {
    /// The verbatim `packages` key (`node_modules/a/node_modules/b`).
    key: String,
    /// Verbatim entry snapshot taken BEFORE any mutation — the revert
    /// `original`.
    original: Value,
}

/// What the `packages` scan found.
enum LockScan {
    Matches(Vec<LockMatch>),
    /// A matching key outside `node_modules/` and no rewritable instance
    /// besides it — the caller refuses.
    WorkspaceMember {
        key: String,
    },
}

/// `vendor --check`'s wiring audit for a package-lock entry (#588): every
/// rewritable `packages` instance of the entry's `name@version` (the set
/// [`vendor_npm`] rewires) in each present npm lock must resolve to the
/// vendored artifact. Another entry for the same version — e.g. a
/// workspace member added after vendoring, then `npm install` — resolves
/// from the registry and installs unpatched, and a fresh install cannot
/// heal it: the lock itself names the unpatched source. `Err` is the
/// human reason.
pub(super) async fn check_wiring(entry: &VendorEntry, project_root: &Path) -> Result<(), String> {
    // Unparseable coordinates never vendored; the artifact check owns that.
    let Some((name, version)) = super::npm_common::parse_npm_purl(&entry.base_purl) else {
        return Ok(());
    };
    let wired = format!("file:{}", entry.artifact.path);
    let overrides = NpmOverrides::read(project_root).await;
    let mut unwired = Vec::new();
    let mut shrinkwrapped = Vec::new();
    for lock_name in NPM_LOCKS {
        let bytes = match read_regular_to_bytes(&project_root.join(lock_name)).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{lock_name} cannot be read: {e}")),
        };
        let lock = parse_json_manifest(&bytes)
            .map_err(|e| format!("{lock_name} is not parseable JSON: {e}"))?;
        // The skip advisories are vendor's to raise; a bundled / link /
        // non-registry copy is not one vendor can rewire.
        let mut skipped = Vec::new();
        let LockScan::Matches(matches) =
            scan_lock_matches(&lock, &overrides, &name, &version, &mut skipped)
        else {
            continue;
        };
        unwired.extend(
            matches
                .iter()
                .filter(|m| m.original.get("resolved").and_then(Value::as_str) != Some(&wired))
                .map(|m| format!("{lock_name} `{}`", m.key)),
        );
        // A copy npm 7–11 install from a dependency's own shrinkwrap
        // (#753) installs unpatched whatever this lock says, and vendor
        // cannot rewire it, so its "re-run vendor" advice does not apply.
        let beneath = npm_shrinkwrapped_entries(&lock);
        let mut copies: Vec<(&str, &String)> = npm_lock_entries(&lock)
            .into_iter()
            .filter(|e| e.section == NpmLockSection::Packages && e.value.is_object())
            .filter(|e| e.node.name == name && e.node.version == Some(version.as_str()))
            .filter_map(|e| Some((e.key, beneath.get(e.key)?)))
            .collect();
        // In key order, as the shrinkwrapped map lists them.
        copies.sort_unstable_by_key(|&(key, _)| key);
        for (key, ancestor) in copies {
            shrinkwrapped.push(format!("{lock_name} `{key}` (beneath `{ancestor}`)"));
        }
    }
    if !shrinkwrapped.is_empty() {
        return Err(format!(
            "{} install {name}@{version} from a dependency's own npm-shrinkwrap.json \
             (hasShrinkwrap), which npm 7–11 read instead of this lock, so that copy installs \
             unpatched whatever the lock says and vendoring cannot rewire it; update that \
             dependency to a release that ships a fixed copy",
            shrinkwrapped.join(", ")
        ));
    }
    if unwired.is_empty() {
        return Ok(());
    }
    Err(format!(
        "vendored wiring drifted: {} still resolve {name}@{version} outside the vendored \
         artifact, so that copy installs unpatched; re-run `socket-patch vendor` to rewire \
         every copy",
        unwired.join(", ")
    ))
}

/// Scan `packages` for instances of `name@version`, pushing skip warnings
/// for the workspace-member / link / inBundle / non-registry instances that
/// cannot be rewritten.
fn scan_lock_matches(
    lock: &Value,
    overrides: &NpmOverrides,
    name: &str,
    version: &str,
    warnings: &mut Vec<VendorWarning>,
) -> LockScan {
    let mut matches = Vec::new();
    if lock.get("packages").and_then(Value::as_object).is_none() {
        return LockScan::Matches(matches); // validated earlier; defensive
    }
    let non_registry = npm_non_registry_entries(lock, overrides);
    let mut member: Option<String> = None;
    let shrinkwrapped = npm_shrinkwrapped_entries(lock);
    let candidates = npm_lock_entries(lock).into_iter().filter(|e| {
        // The root "" entry is the project itself, never a dependency.
        e.section == NpmLockSection::Packages
            && !e.key.is_empty()
            && e.node.name == name
            && e.node.version == Some(version)
    });
    for e in candidates {
        let key = e.key;
        if !e.is_dependency() {
            // The project's own source (a workspace member or `file:`
            // directory) that happens to carry this name@version. Vendoring
            // it would shadow first-party code, but it does not make the
            // registry copies elsewhere in the lock unrewritable (#688):
            // skip it, and refuse only when nothing rewritable remains.
            warnings.push(VendorWarning::new(
                "vendor_workspace_member_skipped",
                format!(
                    "lock entry `{key}` is the project's own source (a workspace member or \
                     `file:` directory) with the same name@version; it is not vendored — \
                     patch that source directly if it needs the fix"
                ),
            ));
            member.get_or_insert_with(|| key.to_string());
            continue;
        }
        if e.link {
            warnings.push(VendorWarning::new(
                "vendor_link_entry_skipped",
                format!("lock entry `{key}` is a link (npm workspaces/file: dir); skipped"),
            ));
            continue;
        }
        if e.bundled {
            // LOUD: this copy ships inside its PARENT's tarball, which we do
            // not repack — it will still be the unpatched bytes after vendor.
            warnings.push(VendorWarning::new(
                "vendor_bundled_instance_skipped",
                format!(
                    "lock entry `{key}` is bundled inside its parent's tarball and CANNOT be \
                     rewritten — that copy stays UNPATCHED; vendor or update the bundling \
                     parent to cover it"
                ),
            ));
            continue;
        }
        if let Some(ancestor) = shrinkwrapped.get(key) {
            // LOUD: npm 7–11 install this copy from `ancestor`'s own
            // npm-shrinkwrap.json and ignore the root lock's entry, so a
            // rewrite here would report the patch applied while the
            // original bytes install (#753).
            warnings.push(VendorWarning::new(
                "vendor_shrinkwrapped_instance_skipped",
                format!(
                    "lock entry `{key}` is installed from `{ancestor}`'s own \
                     npm-shrinkwrap.json (hasShrinkwrap), which npm 7–11 read instead of this \
                     lock, so it CANNOT be rewritten — that copy stays UNPATCHED; vendor or \
                     update `{ancestor}` to cover it"
                ),
            ));
            continue;
        }
        if let Some(reason) = non_registry.get(key) {
            // LOUD: npm installs a git / url / `file:` dependency from the
            // dependent's spec and ignores `resolved`, so a rewrite here
            // would report the patch applied while the original bytes
            // install (#326).
            warnings.push(VendorWarning::new(
                "vendor_non_registry_entry_skipped",
                format!(
                    "lock entry `{key}` is not installed from the registry ({reason}) and \
                     CANNOT be rewritten — npm installs it from that spec, so that copy stays \
                     UNPATCHED; depend on the registry release to vendor it"
                ),
            ));
            continue;
        }
        matches.push(LockMatch {
            key: key.to_string(),
            original: e.value.clone(),
        });
    }
    match member {
        Some(key) if matches.is_empty() => LockScan::WorkspaceMember { key },
        _ => LockScan::Matches(matches),
    }
}

fn entry_in_sync(live: &serde_json::Map<String, Value>, resolved: &str, integrity: &str) -> bool {
    live.get("resolved").and_then(Value::as_str) == Some(resolved)
        && live.get("integrity").and_then(Value::as_str) == Some(integrity)
}

/// Does this entry's `resolved` already point into `.socket/vendor/npm/`
/// (ours — current or stale uuid)?
fn entry_points_into_vendor(live: &serde_json::Map<String, Value>) -> bool {
    live.get("resolved")
        .and_then(Value::as_str)
        .and_then(parse_vendor_path)
        .is_some_and(|p| p.eco == "npm")
}

/// A legacy mirror node with no `resolved` and the vendored `integrity`:
/// what npm 7-12 leave of a vendored mirror node on every re-save (#879).
fn legacy_node_lost_our_resolved(live: &serde_json::Map<String, Value>, integrity: &str) -> bool {
    !live.contains_key("resolved")
        && live.get("integrity").and_then(Value::as_str) == Some(integrity)
}

/// Replace the lock entry's dependency-manifest mirror fields with the
/// patched package.json's (absent in the manifest ⇒ removed from the entry,
/// matching what npm would regenerate).
fn recompute_dep_fields(live: &mut serde_json::Map<String, Value>, staged_pkg: &Value) {
    for field in DEP_MANIFEST_FIELDS {
        match staged_pkg.get(field) {
            Some(v) => {
                live.insert(field.to_string(), v.clone());
            }
            None => {
                // shift_remove keeps the remaining keys' order stable
                // (preserve_order Maps swap by default).
                live.shift_remove(field);
            }
        }
    }
}

/// The v2 legacy `dependencies` nodes to rewire for `name`+`version`, by
/// RFC 6901 JSON Pointer (names may contain `/` — scoped packages — so a
/// plain slash-joined key would be ambiguous). npm 6 spells an alias
/// install `"<alias>": {"version": "npm:real@ver"}`; it installs that node
/// from a `file:` `resolved` like any other (verified against real npm
/// 6.14.18), so it is rewired with the rest (#432).
fn legacy_rewire_targets(
    lock: &Value,
    non_registry: &BTreeMap<String, String>,
    name: &str,
    version: &str,
) -> Vec<String> {
    npm_lock_entries(lock)
        .into_iter()
        .filter(|e| e.section == NpmLockSection::Legacy)
        .filter(|e| e.node.name == name && e.node.version == Some(version))
        // Parity with the `packages` scan's inBundle skip: a bundled copy
        // ships inside its parent's tarball, npm never installs it from
        // `resolved`, and rewriting it would desync the two lock halves.
        // (The `packages` twin carries `inBundle` and already pushed the
        // stays-UNPATCHED warning.)
        .filter(|e| !e.bundled)
        // The mirror of a `packages` entry npm installs from a git / url /
        // `file:` spec (#326) or from a dependency's shrinkwrap (#753): its
        // twin was skipped with `vendor_non_registry_entry_skipped` /
        // `vendor_shrinkwrapped_instance_skipped`, so rewiring this copy
        // would record wiring for bytes that never install.
        .filter(|e| !non_registry.contains_key(e.packages_key.as_ref()))
        .filter(|e| e.value.is_object())
        .map(|e| e.pointer)
        .collect()
}

/// The parenthetical of a drifted-lock-entry warning: where the entry
/// resolves now.
fn drifted_resolved_note(resolved: Option<&str>) -> String {
    match resolved {
        Some(r) => format!("now resolved to {r}"),
        None => "no `resolved` field".to_string(),
    }
}

/// The live entry's `version` when the user moved the package to another
/// version from the same registry since vendoring: the version differs
/// from both the one we wired (`rec.new`) and the pre-vendor one
/// (`rec.original`), and `resolved` is the same package's tarball on the
/// registry the pre-vendor entry used (same `<registry>/<name>/-/` prefix).
/// `None` otherwise, which keeps the caller's drift verdict: a missing
/// version or pre-vendor `resolved`, or a resolution anywhere else (another
/// host, another package, a URL or `file:` spec) is not a plain upgrade
/// and must keep the artifact and leave `vendor --check` red.
fn version_moved_off<'a>(rec: &WiringRecord, live: &'a Value) -> Option<&'a str> {
    let live_version = live.get("version").and_then(Value::as_str)?;
    let recorded: Vec<&str> = [rec.new.as_ref(), rec.original.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|v| v.get("version").and_then(Value::as_str))
        .collect();
    if recorded.is_empty() || recorded.contains(&live_version) {
        return None;
    }
    let original_resolved = rec.original.as_ref()?.get("resolved")?.as_str()?;
    let (original_scheme, prefix) = registry_tarball_prefix(original_resolved)?;
    let live_resolved = live.get("resolved").and_then(Value::as_str)?;
    let (live_scheme, live_rest) = split_http_scheme(live_resolved)?;
    // npm rewrites an old lock's `http://` registry URLs to `https://` on
    // the next install, so that upgrade is the same registry; a move from
    // `https://` down to `http://` is not.
    if live_scheme != original_scheme && (original_scheme, live_scheme) != ("http", "https") {
        return None;
    }
    // The tarball file must be exactly `<basename>-<version>.tgz`, with the
    // basename taken from the pre-vendor tarball and a plain version, so
    // no separator, `..`, `\`, query or fragment can steer npm's fetch to
    // another package after it normalizes the URL.
    let original_leaf = split_http_scheme(original_resolved)?
        .1
        .strip_prefix(prefix)?;
    let original_version = tarball_version(
        rec.original
            .as_ref()?
            .get("version")
            .and_then(Value::as_str)?,
    );
    let basename = original_leaf.strip_suffix(&format!("-{original_version}.tgz"))?;
    let tarball = tarball_version(live_version);
    let plain_version = !tarball.is_empty()
        && tarball
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    let leaf = live_rest.strip_prefix(prefix)?;
    (plain_version && leaf == format!("{basename}-{tarball}.tgz")).then_some(live_version)
}

/// The `packages` key a legacy `dependencies` wiring pointer mirrors
/// (`/dependencies/a/dependencies/b` → `node_modules/a/node_modules/b`), or
/// `None` for a pointer of any other shape.
fn legacy_pointer_packages_key(pointer: &str) -> Option<String> {
    let mut tokens = pointer.strip_prefix('/')?.split('/');
    let mut key = String::new();
    while let Some(field) = tokens.next() {
        if field != "dependencies" {
            return None;
        }
        let name = tokens.next()?.replace("~1", "/").replace("~0", "~");
        key = legacy_packages_key(&key, &name);
    }
    (!key.is_empty()).then_some(key)
}

/// The version a lock `version` field names in its tarball file: itself,
/// or for a legacy (lockfile v1) alias row's `npm:left-pad@1.3.0` /
/// `npm:@scope/pkg@1.0.0` spelling, the part after the last `@`.
fn tarball_version(version: &str) -> &str {
    match version.strip_prefix("npm:") {
        Some(spec) => spec.rsplit_once('@').map_or(spec, |(_, v)| v),
        None => version,
    }
}

/// `https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz` →
/// `("https", "registry.npmjs.org/left-pad/-/")`: the scheme and the
/// registry tarball directory of one package, which every version of it
/// shares.
fn registry_tarball_prefix(resolved: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = split_http_scheme(resolved)?;
    let at = rest.rfind("/-/")?;
    Some((scheme, &rest[..at + 3]))
}

/// `https://host/path` → `("https", "host/path")`; `None` for anything but
/// an `http`/`https` URL.
fn split_http_scheme(url: &str) -> Option<(&str, &str)> {
    ["https", "http"]
        .into_iter()
        .find_map(|scheme| Some((scheme, url.strip_prefix(scheme)?.strip_prefix("://")?)))
}

/// The `packages` key a wiring record describes: its own key, or for a
/// legacy mirror pointer the `packages` entry it mirrors.
fn record_packages_key(rec: &WiringRecord) -> Option<String> {
    let key = rec.key.as_deref()?;
    match rec.kind.as_str() {
        KIND_LOCK_LEGACY_ENTRY => legacy_pointer_packages_key(key),
        _ => Some(key.to_string()),
    }
}

/// Which records a v2 lock's revert leaves alone because the other half of
/// their package (a `packages` entry or its legacy mirror node) is
/// drift-kept.
#[derive(Default)]
struct TwinGate {
    /// `packages` key → the keys of that package's drift-kept records.
    drifted: BTreeMap<String, Vec<String>>,
    /// Keys of the records the revert would rewrite.
    restores: BTreeSet<String>,
}

impl TwinGate {
    /// Dry-run [`revert_one_record`] over `records` on a copy of `lock`.
    /// Without a legacy mirror record no package has two halves, so the
    /// copy is skipped.
    fn of(
        lock: &Value,
        records: &[&WiringRecord],
        non_registry: &BTreeMap<String, String>,
        entry_uuid: &str,
    ) -> TwinGate {
        let mut gate = TwinGate::default();
        if !records.iter().any(|r| r.kind == KIND_LOCK_LEGACY_ENTRY) {
            return gate;
        }
        let mut trial = lock.clone();
        for rec in records {
            let (Some(packages_key), Some(key)) = (record_packages_key(rec), rec.key.as_ref())
            else {
                continue;
            };
            let mut warnings = Vec::new();
            let mut restored = false;
            revert_one_record(
                &mut trial,
                rec,
                non_registry,
                entry_uuid,
                &mut restored,
                &mut warnings,
            );
            // The code `RevertOutcome::drift_skipped` keeps state on.
            if warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted")
            {
                gate.drifted
                    .entry(packages_key)
                    .or_default()
                    .push(key.clone());
            } else if restored {
                gate.restores.insert(key.clone());
            }
        }
        gate
    }

    /// The drift-kept twin that keeps `rec` from being restored: `None`
    /// unless `rec` would itself be rewritten and another record of its
    /// package is drift-kept.
    fn kept_by_twin(&self, rec: &WiringRecord) -> Option<&str> {
        let key = rec.key.as_ref().filter(|k| self.restores.contains(*k))?;
        let drifted = self.drifted.get(&record_packages_key(rec)?)?;
        drifted.iter().find(|d| *d != key).map(String::as_str)
    }
}

/// Say why a record whose own fragment is still ours is left alone: the
/// other half of its package (`drifted_key`) was drift-kept.
fn warnings_for_kept_twin(
    rec: &WiringRecord,
    drifted_key: &str,
    warnings: &mut Vec<VendorWarning>,
) {
    let key = rec.key.as_deref().unwrap_or_default();
    warnings.push(VendorWarning::new(
        "vendor_lock_entry_drifted",
        format!(
            "lock entry `{key}` left alone: `{drifted_key}` describes the same install and was \
             left alone, and restoring only one of them would leave the lock disagreeing \
             with itself"
        ),
    ));
}

/// Apply one wiring record in reverse: restore `original` iff the live
/// fragment is still ours (drift = third party re-resolved it; leave theirs
/// alone, with a warning).
fn revert_one_record(
    lock: &mut Value,
    rec: &WiringRecord,
    non_registry: &BTreeMap<String, String>,
    entry_uuid: &str,
    changed: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some(key) = rec.key.as_deref() else {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!("wiring record in {} has no key; left alone", rec.file),
        ));
        return;
    };
    let live = match rec.kind.as_str() {
        KIND_LOCK_ENTRY => lock.get_mut("packages").and_then(|p| p.get_mut(key)),
        KIND_LOCK_LEGACY_ENTRY => lock.pointer_mut(key),
        other => {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("unknown wiring kind `{other}` for `{key}`; left alone"),
            ));
            return;
        }
    };
    let Some(live) = live else {
        // REMOVED, not drifted (#665): `npm uninstall` dropped the entry.
        // The caller keeps the artifact only while a lock still resolves
        // through it.
        warnings.push(VendorWarning::new(
            super::LOCK_ENTRY_REMOVED_CODE,
            format!("lock entry `{key}` no longer exists; nothing to restore"),
        ));
        return;
    };

    // ALREADY CONVERGED: the live fragment equals the recorded pre-vendor
    // original — an earlier partial revert (or the user, by hand) already
    // restored this record. Not drift: stay silent so the drift-skip keep
    // gate can converge (re-warning here would keep the artifacts + ledger
    // entry forever, with remediation advice that can never be satisfied).
    if rec.original.as_ref() == Some(&*live) {
        return;
    }

    // Ours iff resolved still points into OUR uuid dir (as we wrote it, or
    // in a re-serialized but unmoved entry). A legacy mirror node
    // with NO `resolved` but the vendored `integrity` is ours too (#1937,
    // the #879 rule `vex` and `vendor --check` use): npm 7-12 never write
    // `resolved` for a `file:` resolution in the mirror, so every plain
    // `npm install` on a vendored v2 lock leaves exactly that shape.
    let live_resolved = live.get("resolved").and_then(Value::as_str);
    let new_field = |field: &str| {
        rec.new
            .as_ref()
            .and_then(|n| n.get(field))
            .and_then(Value::as_str)
    };
    // What the record says we wrote does not make an entry ours: the ledger
    // is committed, and a record naming a registry entry's own `resolved`
    // would have the restore replace that entry.
    let ours = match live_resolved {
        Some(r) => parse_vendor_path(r).is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid),
        None => {
            rec.kind == KIND_LOCK_LEGACY_ENTRY
                && new_field("integrity").is_some_and(|new_integrity| {
                    live.as_object()
                        .is_some_and(|obj| legacy_node_lost_our_resolved(obj, new_integrity))
                })
        }
    };
    if !ours {
        // MOVED OFF THE VENDORED VERSION, not drifted (#1155): `npm install
        // pkg@other` (or Dependabot) re-locked the entry at another
        // version, so the vendored version left the lock graph exactly as
        // after `npm uninstall`. Nothing to restore; the caller keeps the
        // artifact only while a lock still resolves through it. A
        // same-version re-resolution stays drift: re-vendoring can undo it.
        let registry_install =
            record_packages_key(rec).is_some_and(|k| !non_registry.contains_key(&k));
        if let Some(live_version) = version_moved_off(rec, live).filter(|_| registry_install) {
            warnings.push(VendorWarning::new(
                super::LOCK_ENTRY_REMOVED_CODE,
                format!(
                    "lock entry `{key}` now locks version {live_version} ({}); the vendored \
                     version is no longer installed, so there is nothing to restore",
                    drifted_resolved_note(live_resolved)
                ),
            ));
            return;
        }
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!(
                "lock entry `{key}` was re-resolved since vendoring ({}); left alone",
                drifted_resolved_note(live_resolved)
            ),
        ));
        return;
    }
    match &rec.original {
        Some(original) => {
            *live = original.clone();
            *changed = true;
        }
        None => {
            // The record rewrote one of our own earlier edits, so there is
            // no pre-vendor fragment to restore (by design — see vendor_npm
            // step 8). Surface it instead of guessing a registry URL.
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "lock entry `{key}` has no recorded pre-vendor original; left as-is \
                     (re-run `npm install` to re-resolve it from the registry)"
                ),
            ));
        }
    }
}

// ───────────────────────────── small helpers ─────────────────────────────
// (the flavor-agnostic coordinate/staging helpers live in `npm_common`)

/// The primary lock (`npm-shrinkwrap.json` wins, like npm <= 11 installs)
/// plus every OTHER present npm lock (npm 12's dual-lock state: the
/// package-lock.json npm 12 reifies from). A sibling that exists but cannot
/// be read is returned as `Err` inside the list so the caller can say so.
/// Reads go through the guarded `read_regular_to_bytes` (flavor detection is
/// existence-only for the npm locks, so this read is the FIRST open — a FIFO
/// planted as a lockfile must fail fast, never wedge vendor or revert).
#[allow(clippy::type_complexity)]
async fn select_lockfile(
    project_root: &Path,
) -> std::io::Result<
    Option<(
        String,
        Vec<u8>,
        Vec<(&'static str, std::io::Result<Vec<u8>>)>,
    )>,
> {
    let mut primary: Option<(String, Vec<u8>)> = None;
    let mut siblings = Vec::new();
    for lock_name in [SHRINKWRAP, PACKAGE_LOCK] {
        match read_regular_to_bytes(&project_root.join(lock_name)).await {
            Ok(bytes) if primary.is_none() => primary = Some((lock_name.to_string(), bytes)),
            Ok(bytes) => siblings.push((lock_name, Ok(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) if primary.is_none() => return Err(e),
            Err(e) => siblings.push((lock_name, Err(e))),
        }
    }
    Ok(primary.map(|(name, bytes)| (name, bytes, siblings)))
}

/// A present npm lock beside the primary one, parsed and scanned.
struct SiblingLock {
    name: String,
    bytes: Vec<u8>,
    lock: Value,
    lock_version: Option<u64>,
    matches: Vec<LockMatch>,
}

/// Parse + validate + scan a sibling lock with the primary's rules; `Err`
/// is the human reason it cannot be rewired.
fn sibling_lock_target(
    sib_name: &str,
    sib_bytes: std::io::Result<Vec<u8>>,
    overrides: &NpmOverrides,
    name: &str,
    version: &str,
    warnings: &mut Vec<VendorWarning>,
) -> Result<SiblingLock, String> {
    let bytes = sib_bytes.map_err(|e| format!("it cannot be read: {e}"))?;
    let lock = (*LOCK_MEMO
        .parse(&bytes, || parse_json_manifest(&bytes))
        .map_err(|e| format!("it is not parseable JSON: {e}"))?)
    .clone();
    let lock_version = lock.get("lockfileVersion").and_then(Value::as_u64);
    if !matches!(lock_version, Some(2) | Some(3))
        || !lock.get("packages").is_some_and(Value::is_object)
    {
        return Err(format!(
            "lockfileVersion {lock_version:?}; only v2/v3 locks are supported"
        ));
    }
    match scan_lock_matches(&lock, overrides, name, version, warnings) {
        LockScan::Matches(matches) if !matches.is_empty() => Ok(SiblingLock {
            name: sib_name.to_string(),
            bytes,
            lock,
            lock_version,
            matches,
        }),
        LockScan::Matches(_) => Err("it has no rewritable entry for the package".to_string()),
        LockScan::WorkspaceMember { key } => Err(format!("`{key}` is a workspace member there")),
    }
}

/// The per-lock rewrite of step 8: every matched `packages` instance (and,
/// for v2, the legacy `dependencies` mirror) is pointed at the vendored
/// tarball, recording one wiring record per edit under `lock_name`.
struct LockRewire<'a> {
    name: &'a str,
    version: &'a str,
    resolved: &'a str,
    integrity: &'a str,
    staged_pkg_json: Option<&'a Value>,
    overrides: &'a NpmOverrides,
}

impl LockRewire<'_> {
    fn apply(
        &self,
        lock: &mut Value,
        lock_version: Option<u64>,
        matches: &[LockMatch],
        lock_name: &str,
        wiring: &mut Vec<WiringRecord>,
        changed: &mut bool,
    ) -> Result<(), String> {
        // Taken before any rewrite, for the legacy mirror below: the
        // mirror of an entry the `packages` scan skipped stays as it is.
        let mut non_registry = npm_non_registry_entries(lock, self.overrides);
        non_registry.extend(npm_shrinkwrapped_entries(lock));
        let Some(packages) = lock.get_mut("packages").and_then(Value::as_object_mut) else {
            return Err("lock `packages` object vanished mid-rewrite".to_string());
        };
        for m in matches {
            let Some(live) = packages.get_mut(&m.key).and_then(Value::as_object_mut) else {
                continue;
            };
            // Idempotency: an instance already carrying our exact spec needs
            // no edit and no wiring record.
            if entry_in_sync(live, self.resolved, self.integrity) {
                continue;
            }
            // Never record one of our own (stale) edits as the "original" —
            // revert must restore the pre-vendor registry fragment, not a
            // dangling `.socket/vendor/` pointer from an earlier uuid.
            let was_vendored = entry_points_into_vendor(live);
            live.insert(
                "resolved".to_string(),
                Value::String(self.resolved.to_string()),
            );
            live.insert(
                "integrity".to_string(),
                Value::String(self.integrity.to_string()),
            );
            if let Some(pkg) = self.staged_pkg_json {
                recompute_dep_fields(live, pkg);
            }
            wiring.push(WiringRecord {
                file: lock_name.to_string(),
                kind: KIND_LOCK_ENTRY.to_string(),
                action: WiringAction::Rewritten,
                key: Some(m.key.clone()),
                original: if was_vendored {
                    None
                } else {
                    Some(m.original.clone())
                },
                new: Some(Value::Object(live.clone())),
            });
            *changed = true;
        }
        // lockfileVersion 2 keeps a legacy `dependencies` mirror (read by
        // npm 6); leaving the registry resolved/integrity there would let an
        // old client silently install unpatched bytes.
        if lock_version == Some(2) {
            let targets = legacy_rewire_targets(lock, &non_registry, self.name, self.version);
            for pointer in targets {
                let Some(obj) = lock.pointer_mut(&pointer).and_then(Value::as_object_mut) else {
                    continue;
                };
                if entry_in_sync(obj, self.resolved, self.integrity) {
                    continue;
                }
                // npm 7-12 drop a mirror node's `file:` `resolved` on every
                // re-save and keep our integrity (#879): still our wiring,
                // so its pre-vendor original is the prior record's, which
                // `carry_forward_wiring` fills in (#1937).
                let was_vendored = entry_points_into_vendor(obj)
                    || legacy_node_lost_our_resolved(obj, self.integrity);
                let original = Value::Object(obj.clone());
                obj.insert(
                    "resolved".to_string(),
                    Value::String(self.resolved.to_string()),
                );
                obj.insert(
                    "integrity".to_string(),
                    Value::String(self.integrity.to_string()),
                );
                wiring.push(WiringRecord {
                    file: lock_name.to_string(),
                    kind: KIND_LOCK_LEGACY_ENTRY.to_string(),
                    action: WiringAction::Rewritten,
                    key: Some(pointer),
                    original: if was_vendored { None } else { Some(original) },
                    new: Some(Value::Object(obj.clone())),
                });
                *changed = true;
            }
        }
        Ok(())
    }
}

// ── npm `allow-file` (#969) ─────────────────────────────────────────────
//
// npm >= 11.14 gates every dependency that resolves to a local tarball
// (`file:` spec) by `allow-file`: `all` (the default) admits them, `none`
// refuses every one, and any other value (`root`) admits only a node that
// satisfies a dependency DECLARED by the project root or a workspace
// (arborist's `#checkAllow` / reify `_isRoot`) — EALLOWFILE otherwise. The
// vendored rewiring writes exactly such specs, so an explicit non-`all`
// setting in any npm config layer makes every install of the vendored lock
// fail. The setting is respected (never rewritten — the hosted
// `allow-remote` precedent) and SAID: a vendor advisory and a `vendor
// --check` failure.

/// Advisory code for a vendored lock entry npm's `allow-file` refuses.
pub const ALLOW_FILE_WARNING: &str = "vendor_npm_allow_file";

/// Where the effective non-`all` `allow-file` value comes from.
#[derive(Debug, Clone, PartialEq)]
enum AllowFileSource {
    /// An `npm_config_allow_file` environment variable (beats every file).
    Env(String),
    /// The project `.npmrc`.
    Project,
    /// The user / global / builtin config file.
    Outer {
        layer: &'static str,
        path: std::path::PathBuf,
    },
}

/// The effective `allow-file` value npm would read, in its layer order
/// (env > project > user > global > builtin), when it is NOT `all`.
fn effective_allow_file(
    project_npmrc: Option<&str>,
    outer: &crate::patch::redirect::npmrc::OuterSetting,
) -> Option<(AllowFileSource, String)> {
    use crate::patch::redirect::npmrc::npmrc_top_level_value;
    let (source, value) = if let Some((var, value)) = &outer.env {
        (AllowFileSource::Env(var.clone()), value.clone())
    } else if let Some(value) = project_npmrc.and_then(|t| npmrc_top_level_value(t, "allow-file")) {
        (AllowFileSource::Project, value)
    } else {
        let file = outer.file.as_ref()?;
        (
            AllowFileSource::Outer {
                layer: file.layer,
                path: file.path.clone(),
            },
            file.value.clone(),
        )
    };
    (value != "all").then_some((source, value))
}

/// Does an importer (`""` = the project root, or a workspace entry) declare
/// `folder` as a dependency of any kind?
fn importer_declares(importer: &serde_json::Map<String, Value>, folder: &str) -> bool {
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .any(|field| {
        importer
            .get(*field)
            .and_then(Value::as_object)
            .is_some_and(|deps| deps.contains_key(folder))
    })
}

/// The `packages` key node resolution reaches for `folder` from the
/// importer at `dir` (walking up `node_modules` dirs like Node), if any.
fn resolve_from<'a>(
    packages: &'a serde_json::Map<String, Value>,
    dir: &str,
    folder: &str,
) -> Option<&'a str> {
    let mut dir = dir;
    loop {
        let candidate = if dir.is_empty() {
            format!("{NODE_MODULES_SEG}{folder}")
        } else {
            format!("{dir}/{NODE_MODULES_SEG}{folder}")
        };
        if let Some((key, _)) = packages.get_key_value(&candidate) {
            return Some(key.as_str());
        }
        if dir.is_empty() {
            return None;
        }
        dir = dir.rfind('/').map_or("", |i| &dir[..i]);
    }
}

/// Is the lock node at `key` a dependency npm counts as "root" for
/// `allow-file=root`: one the project root or a workspace declares and
/// resolves to this very node?
fn is_root_dependency(packages: &serde_json::Map<String, Value>, key: &str) -> bool {
    let Some(idx) = key.rfind(NODE_MODULES_SEG) else {
        return false;
    };
    let folder = &key[idx + NODE_MODULES_SEG.len()..];
    packages.iter().any(|(importer_key, importer)| {
        !importer_key.contains(NODE_MODULES_SEG)
            && importer
                .as_object()
                .is_some_and(|obj| importer_declares(obj, folder))
            && resolve_from(packages, importer_key, folder) == Some(key)
    })
}

/// The `<lock> `<key>`` instances of `name@version` (the set vendoring
/// rewires) npm's `allow-file=<value>` refuses, across every present npm lock.
async fn allow_file_refused_instances(
    project_root: &Path,
    name: &str,
    version: &str,
    value: &str,
) -> Vec<String> {
    let overrides = NpmOverrides::read(project_root).await;
    let mut refused = Vec::new();
    for lock_name in NPM_LOCKS {
        let Ok(bytes) = read_regular_to_bytes(&project_root.join(lock_name)).await else {
            continue;
        };
        let Ok(lock) = parse_json_manifest(&bytes) else {
            continue;
        };
        let LockScan::Matches(matches) =
            scan_lock_matches(&lock, &overrides, name, version, &mut Vec::new())
        else {
            continue;
        };
        let Some(packages) = lock.get("packages").and_then(Value::as_object) else {
            continue;
        };
        refused.extend(
            matches
                .iter()
                .filter(|m| value == "none" || !is_root_dependency(packages, &m.key))
                .map(|m| format!("{lock_name} `{}`", m.key)),
        );
    }
    refused
}

/// The human reason npm >= 11.14 refuses `name@version`'s vendored `file:`
/// tarball under the effective `allow-file` setting, or `None` when it
/// installs. `env` locates npm's config layers ([`NpmConfigEnv`]).
///
/// [`NpmConfigEnv`]: crate::patch::redirect::npmrc::NpmConfigEnv
pub(super) async fn allow_file_refusal_with(
    project_root: &Path,
    name: &str,
    version: &str,
    env: &crate::patch::redirect::npmrc::NpmConfigEnv,
) -> Option<String> {
    use crate::patch::redirect::npmrc::{resolve_outer_npm_setting, NPMRC_REL};
    use crate::utils::fs::read_regular_to_string_sync;
    let read = |path: &Path| read_regular_to_string_sync(path).ok();
    let outer = resolve_outer_npm_setting(env, read, "allow-file", "all");
    let project = read(&project_root.join(NPMRC_REL));
    let (source, value) = effective_allow_file(project.as_deref(), &outer)?;
    let refused = allow_file_refused_instances(project_root, name, version, &value).await;
    if refused.is_empty() {
        return None;
    }
    let setter = match &source {
        AllowFileSource::Env(var) => format!("the environment variable {var}={value}"),
        AllowFileSource::Project => format!("the project .npmrc (`allow-file={value}`)"),
        AllowFileSource::Outer { layer, path } => format!(
            "the {layer} npm config ({}: `allow-file={value}`)",
            path.display()
        ),
    };
    let why = if value == "none" {
        "which refuses every `file:` dependency".to_string()
    } else {
        "which admits a `file:` dependency only when the project root or a workspace \
         declares it, and these vendored copies are transitive"
            .to_string()
    };
    let remedy = match &source {
        AllowFileSource::Env(var) => {
            format!("unset {var} (or install with `npm ci --allow-file=all`)")
        }
        AllowFileSource::Project => "set `allow-file=all` in the project .npmrc (or install \
                                     with `npm ci --allow-file=all`)"
            .to_string(),
        AllowFileSource::Outer { layer, .. } => format!(
            "set `allow-file=all` in the project .npmrc (it outranks the {layer} config) or \
             install with `npm ci --allow-file=all`"
        ),
    };
    Some(format!(
        "npm >= 11.14 refuses {name}@{version}'s vendored `file:` tarball (EALLOWFILE): \
         {setter} sets `allow-file`, {why} ({}), so every `npm ci` / `npm install` of this \
         lock fails until it is lifted — {remedy}. The setting was respected and left \
         untouched (npm <= 11.13 has no such setting)",
        refused.join(", ")
    ))
}

/// The `vendor_npm_allow_scripts` advisory for `name@version` (#1595), or
/// `None`: npm >= 12 matches a version-pinned `package.json#allowScripts`
/// approval only against a registry tarball URL (and fails a pinned deny
/// closed), so once vendoring rewires package-lock.json to the `file:`
/// tarball an approved install script can stop running. Only the
/// instances vendoring rewires count (the [`scan_lock_matches`] set), and
/// only package-lock.json: npm >= 12 never reads npm-shrinkwrap.json. The
/// policy is the user's and is never rewritten.
pub(super) async fn allow_scripts_lost(
    project_root: &Path,
    name: &str,
    version: &str,
) -> Option<String> {
    use crate::patch::redirect::npm_allow_scripts::{
        lost_detail, rewired_runs_install_script, AllowScripts, NPM12_LOCK,
    };
    use crate::utils::fs::read_regular_to_string;
    let package_json = read_regular_to_string(&project_root.join("package.json"))
        .await
        .ok()?;
    let lost = AllowScripts::parse(&package_json)?.lost(name, version)?;
    let bytes = read_regular_to_bytes(&project_root.join(NPM12_LOCK))
        .await
        .ok()?;
    let lock = parse_json_manifest(&bytes).ok()?;
    let overrides = NpmOverrides::read(project_root).await;
    let LockScan::Matches(matches) =
        scan_lock_matches(&lock, &overrides, name, version, &mut Vec::new())
    else {
        return None;
    };
    let rewired = |key: &str, _: &Value| matches.iter().any(|m| m.key == key);
    rewired_runs_install_script(&lock, name, version, rewired)
        .then(|| lost_detail(name, version, &lost, "the vendored `file:` tarball"))
}

/// [`allow_file_refusal_with`] against this process's npm config layers.
/// Unit tests see only the project `.npmrc`: the developer's or runner's
/// own layers (an `npm_config_allow_file` variable, a `~/.npmrc`) must not
/// decide them; the layer order itself is tested through
/// [`allow_file_refusal_with`].
pub(super) async fn allow_file_refusal(
    project_root: &Path,
    name: &str,
    version: &str,
) -> Option<String> {
    #[cfg(not(test))]
    let env = crate::patch::redirect::npmrc::NpmConfigEnv::from_process();
    #[cfg(test)]
    let env = crate::patch::redirect::npmrc::NpmConfigEnv::default();
    allow_file_refusal_with(project_root, name, version, &env).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use crate::vendor::common::{detect_indent, serialize_json};
    use base64::Engine as _;
    use serde_json::json;
    use sha2::{Digest, Sha512};
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
    const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";
    const REG_RESOLVED: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

    struct Fixture {
        tmp: tempfile::TempDir,
        record: PatchRecord,
        /// Bytes of the lockfile exactly as written (the byte-stability
        /// oracle for dry-run / revert round-trips).
        lock_bytes: Vec<u8>,
        name: String,
        version: String,
    }

    impl Fixture {
        fn root(&self) -> &Path {
            self.tmp.path()
        }

        fn installed(&self) -> PathBuf {
            self.root().join("node_modules").join(&self.name)
        }

        fn purl(&self) -> String {
            format!("pkg:npm/{}@{}", self.name, self.version)
        }

        fn expected_rel_tgz(&self) -> String {
            format!(
                ".socket/vendor/npm/{UUID}/{}",
                tgz_rel_leaf(&self.name, &self.version)
            )
        }

        fn lock_path(&self) -> PathBuf {
            self.root().join(PACKAGE_LOCK)
        }

        async fn read_lock(&self) -> Value {
            serde_json::from_slice(&tokio::fs::read(self.lock_path()).await.unwrap()).unwrap()
        }

        async fn vendor(&self, dry_run: bool) -> VendorOutcome {
            let blobs = self.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            crate::vendor::test_support::vendor_npm(
                &self.purl(),
                &self.installed(),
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

    fn installed_pkg_json(name: &str, version: &str) -> Vec<u8> {
        format!("{{\"name\":\"{name}\",\"version\":\"{version}\"}}\n").into_bytes()
    }

    /// Default v3 lock: root entry + a direct left-pad + a NESTED
    /// node_modules/foo/node_modules/left-pad instance.
    fn default_lock() -> Value {
        json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "fixture",
                    "version": "1.0.0",
                    "dependencies": { "left-pad": "^1.3.0" }
                },
                "node_modules/foo": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                    "integrity": "sha512-foo=="
                },
                "node_modules/foo/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "license": "WTFPL"
                }
            }
        })
    }

    async fn fixture() -> Fixture {
        fixture_with("left-pad", "1.3.0", default_lock()).await
    }

    /// Build a project tempdir: installed package, patched blob, lockfile,
    /// and the PatchRecord. The lock is written in production format (the
    /// same serializer + 2-space indent) so byte-identity assertions are
    /// meaningful.
    async fn fixture_with(name: &str, version: &str, lock: Value) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let installed = root.join("node_modules").join(name);
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            installed_pkg_json(name, version),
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

        let lock_bytes = serialize_json(&lock, "  ").unwrap();
        tokio::fs::write(root.join(PACKAGE_LOCK), &lock_bytes)
            .await
            .unwrap();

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
            lock_bytes,
            name: name.to_string(),
            version: version.to_string(),
        }
    }

    /// The lock a package wrote is handed back to the next package through
    /// the run's memo — but only while it is still the lock on DISK. A
    /// `git checkout package-lock.json` between two vendor calls must be
    /// seen: the second call re-wires the pristine lock instead of reading
    /// its predecessor's document and reporting the project already in sync.
    #[tokio::test]
    async fn an_external_lock_reset_between_vendor_calls_is_not_memoized() {
        let fx = fixture().await;

        let (result, _entry, _w) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let wired = fx.read_lock().await;
        assert_eq!(
            wired["packages"]["node_modules/left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz())),
            "the first call wires the lock"
        );

        // Someone restores the pre-vendor lock from version control.
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();

        let (result, _entry, _w) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let rewired = fx.read_lock().await;
        assert_eq!(
            rewired["packages"]["node_modules/left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz())),
            "the second call must re-wire the lock it found on disk, not \
             trust the document the first one left in the memo"
        );
        assert_eq!(
            rewired, wired,
            "re-wiring the restored lock reproduces the first call's bytes"
        );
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

    fn sri_sha512(bytes: &[u8]) -> String {
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
        )
    }

    #[tokio::test]
    async fn happy_path_rewrites_every_instance_and_records_wiring() {
        let fx = fixture().await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        let entry = entry.expect("success must carry a ledger entry");

        // Tarball on disk; ledger artifact facts describe it.
        let rel_tgz = fx.expected_rel_tgz();
        let tgz = tokio::fs::read(fx.root().join(&rel_tgz)).await.unwrap();
        assert_eq!(entry.artifact.path, rel_tgz);
        assert_eq!(entry.artifact.size, Some(tgz.len() as u64));
        assert_eq!(
            entry.artifact.sha256,
            hex::encode(sha2::Sha256::digest(&tgz))
        );
        let expected_integrity = sri_sha512(&tgz);

        // BOTH instances (direct + nested) rewritten; everything else intact.
        let lock = fx.read_lock().await;
        let expected_resolved = format!("file:{rel_tgz}");
        for key in [
            "node_modules/left-pad",
            "node_modules/foo/node_modules/left-pad",
        ] {
            let e = &lock["packages"][key];
            assert_eq!(e["resolved"], json!(expected_resolved), "{key}");
            assert_eq!(
                e["integrity"],
                json!(expected_integrity),
                "{key}: integrity MUST be the recomputed tarball hash"
            );
            assert_eq!(e["version"], json!("1.3.0"), "{key}: version untouched");
        }
        assert_eq!(
            lock["packages"]["node_modules/left-pad"]["license"],
            json!("WTFPL")
        );
        assert_eq!(
            lock["packages"]["node_modules/foo"],
            default_lock()["packages"]["node_modules/foo"],
            "unrelated entry untouched"
        );

        // Wiring: one record per instance, verbatim originals.
        assert_eq!(entry.wiring.len(), 2);
        for rec in &entry.wiring {
            assert_eq!(rec.file, PACKAGE_LOCK);
            assert_eq!(rec.kind, KIND_LOCK_ENTRY);
            assert_eq!(rec.action, WiringAction::Rewritten);
            let key = rec.key.as_deref().unwrap();
            assert_eq!(
                rec.original.as_ref().unwrap(),
                &default_lock()["packages"][key],
                "original must be the verbatim pre-vendor entry for {key}"
            );
            assert_eq!(
                rec.new.as_ref().unwrap()["resolved"],
                json!(expected_resolved)
            );
        }

        // Marker sits next to the artifact.
        let marker = tokio::fs::read_to_string(fx.root().join(format!(
            ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
        )))
        .await
        .unwrap();
        assert!(marker.contains(UUID));
        assert!(marker.contains("pkg:npm/left-pad@1.3.0"));

        // The tarball contains the PATCHED bytes under package/.
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(tgz.as_slice()));
        let mut found = false;
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            if e.path().unwrap().to_string_lossy() == "package/index.js" {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut e, &mut data).unwrap();
                assert_eq!(data, PATCHED_INDEX);
                found = true;
            }
        }
        assert!(found, "package/index.js missing from the tarball");
    }

    /// Read one member's bytes out of the packed tarball.
    fn tgz_member(tgz: &[u8], member: &str) -> Option<Vec<u8>> {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(tgz));
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            if e.path().unwrap().to_string_lossy() == member {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut e, &mut data).unwrap();
                return Some(data);
            }
        }
        None
    }

    /// Direct probe of `scan_lock_matches`' defensive fallback: the caller
    /// validates that `packages` is an object before scanning, but the scan
    /// itself must degrade to "no matches" — never panic — when the key is
    /// missing or the wrong shape.
    #[test]
    fn scan_degrades_to_no_matches_when_packages_is_missing_or_not_an_object() {
        for lock in [json!({"lockfileVersion": 3}), json!({"packages": []})] {
            let mut warnings = Vec::new();
            assert!(
                matches!(
                    scan_lock_matches(&lock, &NpmOverrides::default(), "left-pad", "1.3.0", &mut warnings),
                    LockScan::Matches(m) if m.is_empty()
                ),
                "defensive scan of {lock} must yield no matches"
            );
            assert!(
                warnings
                    .iter()
                    .all(|w| w.code == "vendor_prebuilt_downloaded"),
                "{warnings:?}"
            );
        }
    }

    /// The staged copy's nested `node_modules` (hoisting leftovers,
    /// `file:`-dep installs) is pruned before packing: the vendored tarball
    /// carries the patched files but never a `package/node_modules/…`
    /// member (npm itself never packs nested deps; shipping them would
    /// balloon the artifact and change the install layout). The prune runs
    /// on the STAGE only — the installed tree keeps its nested dir.
    #[tokio::test]
    async fn vendored_tarball_omits_the_installed_trees_nested_node_modules() {
        let fx = fixture().await;
        let nested = fx.installed().join("node_modules/junk");
        tokio::fs::create_dir_all(&nested).await.unwrap();
        tokio::fs::write(
            nested.join("package.json"),
            br#"{"name":"junk","version":"0.0.1"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(nested.join("index.js"), b"module.exports = 42;\n")
            .await
            .unwrap();

        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);

        let tgz = tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
            .await
            .unwrap();
        assert_eq!(
            tgz_member(&tgz, "package/index.js").unwrap(),
            PATCHED_INDEX,
            "the patched bytes are still packed"
        );
        assert_eq!(
            tgz_member(&tgz, "package/node_modules/junk/index.js"),
            None,
            "nested node_modules must be pruned from the pack"
        );
        assert!(
            tokio::fs::metadata(nested.join("index.js")).await.is_ok(),
            "only the stage is pruned; the installed tree keeps its nested dir"
        );
    }

    /// A wiring failure AFTER `stage_patch_pack` packed the tarball into the
    /// project must unstage the uuid dir ([`done_failure_unstage`]) — plain
    /// `done_failure` leaves an untracked artifact husk with NO ledger entry,
    /// breaking the "a failure leaves the project byte-untouched" contract
    /// (yarn classic/berry + pnpm-legacy precedent). Repro: the project root
    /// turns read-only after install (the .socket subtree keeps its own
    /// writable mode, so packing succeeds and only step 8's lock write fails
    /// with EACCES).
    #[cfg(unix)]
    #[tokio::test]
    async fn post_pack_lock_write_failure_unstages_the_artifact_husk() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return; // chmod is advisory for root — the failures never fire
        }

        async fn chmod(path: &Path, mode: u32) {
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .await
                .unwrap();
        }

        let fx = fixture().await;
        chmod(fx.root(), 0o555).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        chmod(fx.root(), 0o755).await;
        assert!(!result.success, "the lock-write failure is reported");
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write package-lock.json"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none(), "no ledger entry for a failed wiring");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "no orphaned artifact husk may remain (nothing tracks it)"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock byte-untouched on failure"
        );

        // A same-uuid re-vendor's PRE-EXISTING dir must survive the failure
        // (live wiring may still reference it).
        let fx2 = fixture().await;
        let uuid_dir = fx2.root().join(format!(".socket/vendor/npm/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        chmod(fx2.root(), 0o555).await;
        let (result, entry, _) = expect_done(fx2.vendor(false).await);
        chmod(fx2.root(), 0o755).await;
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            uuid_dir.exists(),
            "a pre-existing uuid dir is never unstaged"
        );
    }

    /// The marker is informational belt-and-braces: a marker write failure
    /// downgrades to a `vendor_marker_write_failed` warning while the vendor
    /// itself succeeds (the lock is already correctly wired). Reachable
    /// cross-platform by planting a DIRECTORY at the marker path — staging
    /// only `create_dir_all`s the uuid dir, and the marker's atomic rename
    /// cannot replace a directory.
    #[tokio::test]
    async fn marker_write_failure_downgrades_to_warning() {
        let fx = fixture().await;
        tokio::fs::create_dir_all(fx.root().join(format!(
            ".socket/vendor/npm/{UUID}/socket-patch.vendor.json"
        )))
        .await
        .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "wired vendor still records a ledger entry");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );

        // The lock rewrite happened exactly as in the happy path.
        let lock = fx.read_lock().await;
        assert_eq!(
            lock["packages"]["node_modules/left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "tarball packed despite the marker failure"
        );
    }

    /// Vendoring ignores the installed copy's content: a missing patch
    /// target vendors the same with or without `force` (#923).
    #[tokio::test]
    async fn vendor_ignores_missing_installed_files_with_or_without_force() {
        for force in [false, true] {
            let fx = fixture().await;
            tokio::fs::remove_file(fx.installed().join("index.js"))
                .await
                .unwrap();

            let blobs = fx.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            let outcome = crate::vendor::test_support::vendor_npm(
                &fx.purl(),
                &fx.installed(),
                fx.root(),
                &fx.record,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                force,
                None,
            )
            .await;
            let (result, entry, _) = expect_done(outcome);
            assert!(result.success, "force={force}: {:?}", result.error);
            assert!(entry.is_some(), "force={force}");
        }
    }

    /// A package already patched IN PLACE by `apply` vendors cleanly: the
    /// staged copy verifies AlreadyPatched (no mismatch warning — the
    /// content is exactly the patch's afterHash) and the tarball ships the
    /// patched bytes.
    #[tokio::test]
    async fn vendor_of_already_applied_package_succeeds() {
        let fx = fixture().await;
        // Simulate a prior in-place `socket-patch apply`.
        tokio::fs::write(fx.installed().join("index.js"), PATCHED_INDEX)
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "first vendor records a ledger entry");
        assert!(
            warnings
                .iter()
                .all(|w| w.code != "vendor_content_mismatch_overwritten"),
            "afterHash content is AlreadyPatched, not a mismatch: {warnings:?}"
        );

        let tgz = tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
            .await
            .unwrap();
        assert_eq!(tgz_member(&tgz, "package/index.js").unwrap(), PATCHED_INDEX);
        let lock = fx.read_lock().await;
        assert_eq!(
            lock["packages"]["node_modules/left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
    }

    #[tokio::test]
    async fn rerun_is_in_sync_and_byte_stable() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());
        let lock_after_first = tokio::fs::read(fx.lock_path()).await.unwrap();
        let tgz_path = fx.root().join(fx.expected_rel_tgz());
        let tgz_first = tokio::fs::read(&tgz_path).await.unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(
            entry.is_none(),
            "in-sync re-run must not produce a new ledger entry"
        );
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "in-sync re-run reports AlreadyPatched: {:?}",
            result.files_verified
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            lock_after_first,
            "lock must be byte-stable across re-runs"
        );
        assert_eq!(
            tokio::fs::read(&tgz_path).await.unwrap(),
            tgz_first,
            "tarball must be byte-identical across re-runs"
        );
    }

    #[tokio::test]
    async fn scoped_package_uses_scope_subdirectory() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/@scope/pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz",
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("@scope/pkg", "1.0.0", lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let rel = format!(".socket/vendor/npm/{UUID}/@scope/pkg-1.0.0.tgz");
        assert_eq!(entry.artifact.path, rel);
        assert!(fx.root().join(&rel).exists(), "tarball at the scoped path");
        let lock = fx.read_lock().await;
        assert_eq!(
            lock["packages"]["node_modules/@scope/pkg"]["resolved"],
            json!(format!("file:{rel}"))
        );
    }

    #[tokio::test]
    async fn alias_entry_is_matched_by_name_field() {
        // `npm i aliased@npm:left-pad@1.3.0` → key node_modules/aliased,
        // entry carries the real name.
        let mut lock = default_lock();
        lock["packages"]["node_modules/aliased"] = json!({
            "name": "left-pad",
            "version": "1.3.0",
            "resolved": REG_RESOLVED,
            "integrity": "sha512-orig=="
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        assert_eq!(
            entry.wiring.len(),
            3,
            "direct + nested + alias all rewritten"
        );

        let lock = fx.read_lock().await;
        let alias = &lock["packages"]["node_modules/aliased"];
        assert_eq!(
            alias["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
        assert_eq!(
            alias["name"],
            json!("left-pad"),
            "alias name field preserved"
        );
    }

    /// #1618: a copy the ROOT project bundles (`inBundle: true` directly
    /// under the root's `node_modules`) is installed from the lock, so it
    /// is vendored like any entry instead of refused as unrewritable.
    #[tokio::test]
    async fn root_bundled_instance_is_vendored() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "fixture",
                    "version": "1.0.0",
                    "dependencies": { "left-pad": "1.3.0" },
                    "bundleDependencies": ["left-pad"]
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "inBundle": true
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(entry.unwrap().wiring.len(), 1);
        assert!(
            warnings
                .iter()
                .all(|w| w.code != "vendor_bundled_instance_skipped"),
            "{warnings:?}"
        );
        let live = fx.read_lock().await;
        let wired = &live["packages"]["node_modules/left-pad"];
        assert_eq!(
            wired["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
        assert_eq!(wired["inBundle"], json!(true), "flag kept");
    }

    #[tokio::test]
    async fn link_and_in_bundle_instances_are_skipped_with_warnings() {
        let mut lock = default_lock();
        lock["packages"]["node_modules/linked-pad"] = json!({
            "name": "left-pad",
            "version": "1.3.0",
            "resolved": "projects/left-pad",
            "link": true
        });
        lock["packages"]["node_modules/bundler/node_modules/left-pad"] = json!({
            "version": "1.3.0",
            "resolved": REG_RESOLVED,
            "integrity": "sha512-orig==",
            "inBundle": true
        });
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert_eq!(
            entry.unwrap().wiring.len(),
            2,
            "only the rewritable instances"
        );

        let codes: Vec<&str> = warnings.iter().map(|w| w.code).collect();
        assert!(codes.contains(&"vendor_link_entry_skipped"), "{codes:?}");
        assert!(
            codes.contains(&"vendor_bundled_instance_skipped"),
            "{codes:?}"
        );
        let bundled = warnings
            .iter()
            .find(|w| w.code == "vendor_bundled_instance_skipped")
            .unwrap();
        assert!(
            bundled.detail.contains("UNPATCHED"),
            "loud warning: {}",
            bundled.detail
        );

        // Skipped entries are byte-untouched.
        let live = fx.read_lock().await;
        assert_eq!(
            live["packages"]["node_modules/linked-pad"],
            lock["packages"]["node_modules/linked-pad"]
        );
        assert_eq!(
            live["packages"]["node_modules/bundler/node_modules/left-pad"],
            lock["packages"]["node_modules/bundler/node_modules/left-pad"]
        );
    }

    /// #326: a git / remote-tarball / `file:` dependency is installed from
    /// the dependent's spec, not the lock's `resolved`, so vendoring it
    /// would report `applied` while `npm ci` installs the original bytes.
    /// With no other copy the vendor refuses and writes nothing.
    #[tokio::test]
    async fn issue_490_a_git_edge_overridden_to_the_registry_is_vendored() {
        // `pkga` depends on left-pad from git; the project's `overrides`
        // send it to the registry release, which is what npm installs.
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0",
                      "dependencies": { "pkga": "file:pkga-1.0.0.tgz" } },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                    "integrity": "sha512-orig=="
                },
                "node_modules/pkga": {
                    "version": "1.0.0",
                    "resolved": "file:pkga-1.0.0.tgz",
                    "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        // Without the override the #326 refusal still applies.
        expect_refused(fx.vendor(true).await, "vendor_lock_entry_not_rewritable");
        tokio::fs::write(
            fx.root().join("package.json"),
            r#"{"name":"fixture","version":"1.0.0","dependencies":{"pkga":"file:pkga-1.0.0.tgz"},"overrides":{"left-pad":"1.3.0"}}"#,
        )
        .await
        .unwrap();
        let (result, entry, _warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let rewritten: Value =
            serde_json::from_slice(&tokio::fs::read(fx.lock_path()).await.unwrap()).unwrap();
        let resolved = rewritten["packages"]["node_modules/left-pad"]["resolved"]
            .as_str()
            .unwrap();
        assert!(
            resolved.starts_with("file:.socket/vendor/npm/"),
            "{resolved}"
        );
    }

    /// #1965: a registry range the root `overrides` swap for a remote
    /// tarball url is installed from that url by `npm ci`, so vendoring
    /// the copy would report `applied` over unpatched bytes. With no other
    /// copy the vendor refuses and writes nothing.
    #[tokio::test]
    async fn issue_1965_a_registry_edge_overridden_to_a_url_is_refused() {
        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0",
                      "dependencies": { "foo": "file:foo-1.0.0.tgz" } },
                "node_modules/foo": {
                    "version": "1.0.0",
                    "resolved": "file:foo-1.0.0.tgz",
                    "dependencies": { "left-pad": "^1.3.0" }
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": url,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        tokio::fs::write(
            fx.root().join("package.json"),
            format!(
                r#"{{"name":"fixture","version":"1.0.0","dependencies":{{"foo":"file:foo-1.0.0.tgz"}},"overrides":{{"left-pad":"{url}"}}}}"#
            ),
        )
        .await
        .unwrap();
        expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
        assert_eq!(fx.read_lock().await, lock, "nothing is written");

        // Control: a registry override is vendored.
        tokio::fs::write(
            fx.root().join("package.json"),
            r#"{"name":"fixture","version":"1.0.0","dependencies":{"foo":"file:foo-1.0.0.tgz"},"overrides":{"left-pad":"1.3.0"}}"#,
        )
        .await
        .unwrap();
        let (result, entry, _warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
    }

    #[tokio::test]
    async fn non_registry_only_instances_refuse_and_write_nothing() {
        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for (spec, resolved) in [
            (
                "github:stevemao/left-pad#v1.3.0",
                "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba",
            ),
            (url, url),
            ("file:../left-pad-1.3.0.tgz", "file:../left-pad-1.3.0.tgz"),
        ] {
            let lock = json!({
                "name": "fixture",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": { "name": "fixture", "version": "1.0.0",
                          "dependencies": { "left-pad": spec } },
                    "node_modules/left-pad": {
                        "version": "1.3.0",
                        "resolved": resolved,
                        "integrity": "sha512-orig=="
                    }
                }
            });
            let fx = fixture_with("left-pad", "1.3.0", lock).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
            assert!(
                detail.contains("UNPATCHED") && detail.contains("node_modules/left-pad"),
                "{spec}: {detail}"
            );
            assert!(
                !detail.contains("make sure the package is installed"),
                "{spec}: {detail}"
            );
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                fx.lock_bytes,
                "{spec}: lock untouched by the refusal"
            );
            assert!(
                !fx.root().join(".socket/vendor").exists(),
                "{spec}: refusal writes nothing"
            );
        }
    }

    /// #326, transitive: the nested git copy is skipped loudly and the
    /// registry copies are still vendored.
    #[tokio::test]
    async fn nested_git_instance_is_skipped_with_warning() {
        let mut lock = default_lock();
        lock["packages"]["node_modules/foo"]["dependencies"] =
            json!({ "left-pad": "github:stevemao/left-pad#v1.3.0" });
        lock["packages"]["node_modules/foo/node_modules/left-pad"]["resolved"] =
            json!("git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba");
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert_eq!(entry.unwrap().wiring.len(), 1, "only the hoisted copy");
        let skipped = warnings
            .iter()
            .find(|w| w.code == "vendor_non_registry_entry_skipped")
            .unwrap_or_else(|| panic!("{warnings:?}"));
        assert!(
            skipped.detail.contains("UNPATCHED")
                && skipped
                    .detail
                    .contains("node_modules/foo/node_modules/left-pad"),
            "{}",
            skipped.detail
        );
        let live = fx.read_lock().await;
        assert_eq!(
            live["packages"]["node_modules/foo/node_modules/left-pad"],
            lock["packages"]["node_modules/foo/node_modules/left-pad"],
            "the git copy is byte-untouched"
        );
    }

    /// REGRESSION (#753): npm 7–11 install a copy beneath a `hasShrinkwrap`
    /// package from that package's own npm-shrinkwrap.json, so the nested
    /// entry is skipped loudly while the hoisted copy is still vendored; a
    /// shrinkwrapped-only target refuses instead of reporting success.
    #[tokio::test]
    async fn instance_under_has_shrinkwrap_parent_is_skipped_with_warning() {
        let mut lock = default_lock();
        lock["packages"]["node_modules/foo"]["hasShrinkwrap"] = json!(true);
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert_eq!(entry.unwrap().wiring.len(), 1, "only the hoisted copy");
        let skipped = warnings
            .iter()
            .find(|w| w.code == "vendor_shrinkwrapped_instance_skipped")
            .unwrap_or_else(|| panic!("{warnings:?}"));
        assert!(
            skipped.detail.contains("UNPATCHED")
                && skipped
                    .detail
                    .contains("node_modules/foo/node_modules/left-pad")
                && skipped.detail.contains("`node_modules/foo`"),
            "{}",
            skipped.detail
        );
        let live = fx.read_lock().await;
        assert_eq!(
            live["packages"]["node_modules/foo/node_modules/left-pad"],
            lock["packages"]["node_modules/foo/node_modules/left-pad"],
            "the shrinkwrapped copy is byte-untouched"
        );

        // Only the shrinkwrapped copy: refuse, write nothing.
        let mut lock = lock;
        lock["packages"]
            .as_object_mut()
            .unwrap()
            .shift_remove("node_modules/left-pad");
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
        assert!(
            detail.contains("UNPATCHED") && detail.contains("hasShrinkwrap"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock untouched by the refusal"
        );
    }

    /// When EVERY lock instance of the target is bundled or a link, the
    /// refusal must state the real reason (the entry IS in the lock and
    /// `npm install` will not help) and keep the stays-UNPATCHED advisory —
    /// not the generic `vendor_lock_entry_not_found`.
    #[tokio::test]
    async fn all_bundled_or_link_instances_refuse_with_accurate_reason() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/bundler": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/bundler/-/bundler-2.0.0.tgz",
                    "integrity": "sha512-bundler=="
                },
                "node_modules/bundler/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "inBundle": true
                },
                "node_modules/linked-pad": {
                    "name": "left-pad",
                    "version": "1.3.0",
                    "resolved": "projects/left-pad",
                    "link": true
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_rewritable");
        assert!(detail.contains("UNPATCHED"), "loud advisory kept: {detail}");
        assert!(detail.contains("bundled"), "{detail}");
        assert!(
            detail.contains("node_modules/bundler/node_modules/left-pad"),
            "names the bundled instance: {detail}"
        );
        assert!(
            !detail.contains("make sure the package is installed"),
            "no misleading `npm install` remedy: {detail}"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock untouched by the refusal"
        );
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal writes nothing"
        );
    }

    #[tokio::test]
    async fn workspace_member_is_refused() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "packages/left-pad": { "name": "left-pad", "version": "1.3.0" }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_workspace_member");
        assert!(detail.contains("packages/left-pad"));
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal writes nothing"
        );
    }

    /// `entry_name`'s LAST fallback: a workspace-member key carrying NO
    /// `name` field is classified by the key's basename and must hit the
    /// same refusal (the test above covers only the name-field branch).
    #[tokio::test]
    async fn nameless_workspace_member_key_is_refused_via_basename() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "packages/left-pad": { "version": "1.3.0" }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_workspace_member");
        assert!(detail.contains("packages/left-pad"), "{detail}");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal writes nothing"
        );
    }

    /// #688: a local directory (`file:` dependency or workspace member) whose
    /// package.json carries the patched name@version must not refuse the
    /// REGISTRY copies elsewhere in the lock — those are rewired, the local
    /// source is skipped with a warning and left untouched.
    #[tokio::test]
    async fn namesake_local_directory_does_not_block_registry_copies() {
        let mut lock = default_lock();
        lock["packages"][""]["dependencies"]["lp-local"] = json!("file:./third_party/left-pad");
        lock["packages"]["node_modules/lp-local"] = json!({
            "resolved": "third_party/left-pad",
            "link": true
        });
        lock["packages"]["third_party/left-pad"] = json!({
            "name": "left-pad",
            "version": "1.3.0"
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("vendored entry");
        assert_eq!(entry.wiring.len(), 2, "both registry instances rewired");

        let member = warnings
            .iter()
            .find(|w| w.code == "vendor_workspace_member_skipped")
            .expect("the skipped local source is named");
        assert!(
            member.detail.contains("third_party/left-pad"),
            "{}",
            member.detail
        );

        let wired = fx.read_lock().await;
        let tgz = json!(format!("file:{}", fx.expected_rel_tgz()));
        assert_eq!(wired["packages"]["node_modules/left-pad"]["resolved"], tgz);
        assert_eq!(
            wired["packages"]["node_modules/foo/node_modules/left-pad"]["resolved"],
            tgz
        );
        assert_eq!(
            wired["packages"]["third_party/left-pad"],
            json!({ "name": "left-pad", "version": "1.3.0" }),
            "the first-party source entry is left untouched"
        );
        assert_eq!(
            wired["packages"]["node_modules/lp-local"],
            json!({ "resolved": "third_party/left-pad", "link": true })
        );

        // The wiring audit covers the same registry copies: restoring the
        // pre-vendor lock is drift, not silently skipped because of the
        // namesake member.
        assert_eq!(check_wiring(&entry, fx.root()).await, Ok(()));
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        let drift = check_wiring(&entry, fx.root()).await.unwrap_err();
        assert!(drift.contains("`node_modules/left-pad`"), "{drift}");
    }

    #[tokio::test]
    async fn lockfile_v1_is_refused() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "left-pad": { "version": "1.3.0", "resolved": REG_RESOLVED, "integrity": "sha512-orig==" }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
    }

    /// REGRESSION (#711): npm >= 12.1 writes lockfileVersion 4 for its
    /// native `npm patch`, and `npm install` keeps it there. The refusal
    /// names that cause instead of the "upgrade with npm >= 7" advice that
    /// fits only a v1 lock.
    #[tokio::test]
    async fn lockfile_v4_refusal_names_npm_patch() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 4,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "patched": { "integrity": "sha512-user==", "path": "patches/left-pad@1.3.0.patch" }
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(
            detail.contains("lockfileVersion 4")
                && detail.contains("npm patch")
                && detail.contains("patchedDependencies")
                && detail.contains("npm install --lockfile-version 3")
                && !detail.contains("npm >= 7"),
            "{detail}"
        );
    }

    /// REGRESSION (#1576): a `patchedDependencies` key in package.json
    /// still counts as a native patch when no lock entry records it, and
    /// the remedy names the flag that writes v3, never a plain install.
    #[tokio::test]
    async fn lockfile_v4_manifest_patch_remedy_downgrades_the_lock() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 4,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "patched": null
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        std::fs::write(
            fx.root().join("package.json"),
            r#"{"name":"fixture","patchedDependencies":{"left-pad@1.3.0":"patches/left-pad@1.3.0.patch"}}"#,
        )
        .unwrap();
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(
            detail.contains("would drop or break")
                && detail.contains("npm install --lockfile-version 3")
                && !detail.contains("regenerate the lock with `npm install`"),
            "{detail}"
        );
    }

    /// REGRESSION (#1576): a v4 lock whose native patches are all gone
    /// is refused without claiming a patch it no longer has, and names
    /// the downgrade that clears the refusal.
    #[tokio::test]
    async fn lockfile_v4_without_native_patch_names_only_the_downgrade() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 4,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(
            detail.contains("lockfileVersion 4")
                && detail.contains("npm install --lockfile-version 3")
                && !detail.contains("would drop or break"),
            "{detail}"
        );
    }

    /// A FIFO at package.json is not a manifest: the native-patch probe
    /// reads past it instead of blocking in open(2).
    #[cfg(unix)]
    #[test]
    fn native_patch_probe_does_not_block_on_a_fifo_manifest() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("package.json");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let root = tmp.path().to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(has_native_patch(&json!({ "packages": {} }), &root));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(found) => assert!(!found),
            Err(_) => {
                // Release the wedged opener so the suite can fail cleanly.
                let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
                panic!("the native-patch probe wedged in open(2) on a FIFO");
            }
        }
    }

    /// The takeover preflight raises exactly the backend's own version
    /// refusal on a v1 lock (#659), before any write.
    #[tokio::test]
    async fn preflight_matches_the_backend_v1_refusal() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "left-pad": { "version": "1.3.0", "resolved": REG_RESOLVED, "integrity": "sha512-orig==" }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (code, detail) = npm_lock_vendor_preflight(fx.root())
            .await
            .expect("a v1 lock is refused");
        assert_eq!(code, "vendor_lockfile_version_unsupported");
        assert_eq!(
            detail,
            expect_refused(
                fx.vendor(false).await,
                "vendor_lockfile_version_unsupported"
            )
        );
    }

    /// A supported lock, and a project of another npm flavor, pass the
    /// preflight.
    #[tokio::test]
    async fn preflight_passes_v3_and_other_flavors() {
        let fx = fixture().await;
        assert_eq!(npm_lock_vendor_preflight(fx.root()).await, None);
        let yarn = tempfile::tempdir().unwrap();
        std::fs::write(yarn.path().join("package.json"), b"{}").unwrap();
        std::fs::write(yarn.path().join("yarn.lock"), b"# yarn lockfile v1\n").unwrap();
        assert_eq!(npm_lock_vendor_preflight(yarn.path()).await, None);
    }

    /// A merge-conflicted / truncated package-lock.json must refuse before
    /// any project write. Reusing the `vendor_lockfile_version_unsupported`
    /// code for a parse failure is the cross-backend convention (see
    /// lock_inventory.rs), not a bug.
    #[tokio::test]
    async fn unparseable_lock_is_refused_before_any_write() {
        let fx = fixture().await;
        tokio::fs::write(fx.lock_path(), b"{ definitely: not json")
            .await
            .unwrap();
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(
            detail.contains("is not parseable JSON"),
            "actionable detail: {detail}"
        );
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal writes nothing"
        );
    }

    #[tokio::test]
    async fn missing_lockfile_is_refused() {
        let fx = fixture().await;
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let detail = expect_refused(fx.vendor(false).await, "vendor_lockfile_missing");
        assert!(
            detail.contains("npm install"),
            "actionable detail: {detail}"
        );
    }

    #[tokio::test]
    async fn no_matching_entry_is_refused() {
        let mut lock = default_lock();
        // Lock knows only a DIFFERENT version of left-pad.
        lock["packages"]["node_modules/left-pad"]["version"] = json!("1.2.0");
        lock["packages"]["node_modules/foo/node_modules/left-pad"]["version"] = json!("1.2.0");
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(
            detail.contains("npm install"),
            "actionable detail: {detail}"
        );
    }

    /// A shrinkwrap-only project is still rewired (npm <= 11 installs from
    /// it). REGRESSION (#899): npm 12 never reads npm-shrinkwrap.json, so
    /// every run — the in-sync re-run too — warns
    /// `vendor_npm_shrinkwrap_only`; a project with the package-lock.json
    /// twin does not.
    #[tokio::test]
    async fn shrinkwrap_only_project_rewires_the_shrinkwrap() {
        let fx = fixture().await;
        // npm <= 11's `npm shrinkwrap` RENAMES the lock: shrinkwrap only.
        tokio::fs::rename(fx.lock_path(), fx.root().join(SHRINKWRAP))
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        assert!(entry.wiring.iter().all(|r| r.file == SHRINKWRAP));
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_npm_sibling_lock_unwired"),
            "{warnings:?}"
        );
        assert!(!fx.lock_path().exists(), "no package-lock.json is invented");
        let shrink: Value =
            serde_json::from_slice(&tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap())
                .unwrap();
        assert_eq!(
            shrink["packages"]["node_modules/left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
        let shrinkwrap_only = |warnings: &[VendorWarning]| {
            warnings
                .iter()
                .find(|w| w.code == "vendor_npm_shrinkwrap_only")
                .map(|w| w.detail.clone())
        };
        let detail = shrinkwrap_only(&warnings)
            .unwrap_or_else(|| panic!("shrinkwrap-only warning missing: {warnings:?}"));
        for needle in ["left-pad@1.3.0", "npm >= 12", "no package-lock.json"] {
            assert!(detail.contains(needle), "{needle}: {detail}");
        }

        // The in-sync re-run still says it.
        let (result, again, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(again.is_none());
        assert!(shrinkwrap_only(&warnings).is_some(), "{warnings:?}");

        // With the twin npm 12 reads, no shrinkwrap-only warning.
        tokio::fs::copy(fx.root().join(SHRINKWRAP), fx.lock_path())
            .await
            .unwrap();
        let (result, _, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(shrinkwrap_only(&warnings).is_none(), "{warnings:?}");
    }

    /// npm 12 auto-creates package-lock.json beside a committed
    /// npm-shrinkwrap.json and installs FROM package-lock.json (npm 12.0.0 /
    /// 12.1.0), so wiring only the shrinkwrap would be a silent false
    /// success there. BOTH locks are rewired
    /// identically, each wiring record names its own file, a re-run is a
    /// byte-stable no-op, and revert restores both byte-for-byte.
    #[tokio::test]
    async fn dual_npm_locks_are_both_rewired_and_both_reverted() {
        let fx = fixture().await;
        tokio::fs::write(fx.root().join(SHRINKWRAP), &fx.lock_bytes)
            .await
            .unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        for lock in [SHRINKWRAP, PACKAGE_LOCK] {
            assert!(
                entry.wiring.iter().any(|r| r.file == lock),
                "{lock} wiring recorded: {:?}",
                entry.wiring
            );
            let v: Value =
                serde_json::from_slice(&tokio::fs::read(fx.root().join(lock)).await.unwrap())
                    .unwrap();
            assert_eq!(
                v["packages"]["node_modules/left-pad"]["resolved"],
                json!(format!("file:{}", fx.expected_rel_tgz())),
                "{lock} rewired"
            );
        }
        let wired_shrink = tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap();
        let wired_lock = tokio::fs::read(fx.lock_path()).await.unwrap();
        assert_eq!(wired_shrink, wired_lock, "identical rewrite in both locks");

        // Re-run: in sync everywhere, nothing rewritten.
        let (result, again, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(again.is_none(), "in-sync re-run records nothing");
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), wired_lock);

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        for lock in [SHRINKWRAP, PACKAGE_LOCK] {
            assert_eq!(
                tokio::fs::read(fx.root().join(lock)).await.unwrap(),
                fx.lock_bytes,
                "{lock} restored byte-for-byte"
            );
        }
        assert!(!fx.root().join(".socket/vendor/npm").join(UUID).exists());
    }

    /// npm 12 auto-creates a package-lock.json from the registry beside an
    /// already-wired shrinkwrap, so the second run finds the PRIMARY in sync
    /// and only the sibling to rewrite — the one state where the primary
    /// lock is read but never written. It must be left byte-identical while
    /// the sibling is brought up to the primary's wiring.
    #[tokio::test]
    async fn a_sibling_lock_added_after_wiring_is_rewired_without_touching_the_primary() {
        let fx = fixture().await;
        // Run one: the shrinkwrap is the only lock, and it is wired.
        tokio::fs::write(fx.root().join(SHRINKWRAP), &fx.lock_bytes)
            .await
            .unwrap();
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let wired_shrink = tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap();

        // npm 12 reifies a fresh, unpatched package-lock.json beside it.
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("the sibling rewrite is a wiring change");
        assert!(
            entry.wiring.iter().all(|r| r.file == PACKAGE_LOCK),
            "only the sibling is rewritten: {:?}",
            entry.wiring
        );
        assert_eq!(
            tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap(),
            wired_shrink,
            "the in-sync primary must not be rewritten"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            wired_shrink,
            "the sibling gets the identical rewrite"
        );
    }

    /// Only the shrinkwrap (primary) is rewired when a stale sibling
    /// package-lock.json lacks the package: vendor still succeeds, but LOUDLY
    /// names the lock npm 12 would install from unpatched.
    #[tokio::test]
    async fn unrewirable_sibling_lock_is_named_not_silently_skipped() {
        let fx = fixture().await;
        tokio::fs::write(fx.root().join(SHRINKWRAP), &fx.lock_bytes)
            .await
            .unwrap();
        let stale = json!({
            "name": "fixture", "version": "1.0.0", "lockfileVersion": 3,
            "packages": { "": { "name": "fixture", "version": "1.0.0" } }
        });
        let stale_bytes = serde_json::to_vec_pretty(&stale).unwrap();
        tokio::fs::write(fx.lock_path(), &stale_bytes)
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(entry.unwrap().wiring.iter().all(|r| r.file == SHRINKWRAP));
        let w = warnings
            .iter()
            .find(|w| w.code == "vendor_npm_sibling_lock_unwired")
            .unwrap_or_else(|| panic!("sibling warning missing: {warnings:?}"));
        assert!(
            w.detail.contains(PACKAGE_LOCK) && w.detail.contains("npm >= 12"),
            "{}",
            w.detail
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            stale_bytes,
            "the stale sibling is left byte-untouched"
        );
    }

    #[tokio::test]
    async fn v2_lock_rewrites_the_legacy_dependencies_mirror_and_reverts() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/foo": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                    "integrity": "sha512-foo=="
                },
                "node_modules/foo/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            },
            "dependencies": {
                "foo": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                    "integrity": "sha512-foo==",
                    "requires": { "left-pad": "^1.3.0" },
                    "dependencies": {
                        "left-pad": {
                            "version": "1.3.0",
                            "resolved": REG_RESOLVED,
                            "integrity": "sha512-orig=="
                        }
                    }
                },
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let legacy: Vec<&WiringRecord> = entry
            .wiring
            .iter()
            .filter(|r| r.kind == KIND_LOCK_LEGACY_ENTRY)
            .collect();
        assert_eq!(
            legacy.len(),
            2,
            "top-level + nested legacy nodes: {:?}",
            entry.wiring
        );
        let keys: Vec<&str> = legacy.iter().map(|r| r.key.as_deref().unwrap()).collect();
        assert!(keys.contains(&"/dependencies/left-pad"), "{keys:?}");
        assert!(
            keys.contains(&"/dependencies/foo/dependencies/left-pad"),
            "{keys:?}"
        );

        let resolved = json!(format!("file:{}", fx.expected_rel_tgz()));
        let live = fx.read_lock().await;
        assert_eq!(live["dependencies"]["left-pad"]["resolved"], resolved);
        assert_eq!(
            live["dependencies"]["foo"]["dependencies"]["left-pad"]["resolved"],
            resolved
        );
        assert_eq!(
            live["dependencies"]["foo"]["resolved"],
            json!("https://registry.npmjs.org/foo/-/foo-2.0.0.tgz"),
            "non-matching legacy node untouched"
        );

        // Pointer-addressed revert restores the v2 lock byte-for-byte.
        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
    }

    /// A v2 lock with one direct left-pad: a `packages` entry and its legacy
    /// `dependencies` mirror node.
    fn v2_direct_lock() -> Value {
        json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": {
                    "name": "fixture",
                    "version": "1.0.0",
                    "dependencies": { "left-pad": "1.3.0" }
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            },
            "dependencies": {
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        })
    }

    /// Vendor `v2_direct_lock`, then let `edit` change the mirror node the
    /// way a later install would.
    async fn vendored_v2_with_mirror(edit: impl FnOnce(&mut Value)) -> (Fixture, VendorEntry) {
        let fx = fixture_with("left-pad", "1.3.0", v2_direct_lock()).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let mut live = fx.read_lock().await;
        edit(&mut live["dependencies"]["left-pad"]);
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();
        (fx, entry)
    }

    /// #1937: npm 7-12 never write `resolved` for a `file:` resolution in
    /// the v2 legacy mirror, so a plain `npm install` on a vendored v2 lock
    /// leaves the mirror node with only `version` and the patched
    /// `integrity`. That node is still ours (the #879 rule `vex` and
    /// `vendor --check` use): rollback / remove / `vendor --revert` restore
    /// the whole lock and delete the artifact.
    #[tokio::test]
    async fn v2_revert_restores_a_resolved_less_mirror_node_with_our_integrity() {
        let (fx, entry) = vendored_v2_with_mirror(|node| {
            node.as_object_mut().unwrap().remove("resolved");
        })
        .await;
        assert_ne!(
            fx.read_lock().await["dependencies"]["left-pad"]["integrity"],
            json!("sha512-orig=="),
            "the mirror node keeps the vendored integrity"
        );

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "both the packages entry and its mirror are restored"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #1937: a resolved-less mirror node whose integrity is NOT the
    /// vendored one is not provably ours, so it is drift-kept, and so is the
    /// `packages` entry it mirrors: restoring one half of a package leaves a
    /// lock that disagrees with itself (npm 6 then fails EINTEGRITY).
    #[tokio::test]
    async fn v2_revert_keeps_the_packages_twin_of_a_drifted_mirror_node() {
        let (fx, entry) = vendored_v2_with_mirror(|node| {
            let node = node.as_object_mut().unwrap();
            node.remove("resolved");
            node.insert("integrity".into(), json!("sha512-someone-else=="));
        })
        .await;
        let before = tokio::fs::read(fx.lock_path()).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert_eq!(
            String::from_utf8(tokio::fs::read(fx.lock_path()).await.unwrap()).unwrap(),
            String::from_utf8(before).unwrap(),
            "neither half of the package is rewritten"
        );
        assert!(fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #1937: re-vendoring after `npm install` dropped the mirror node's
    /// `resolved` must not record that patched node as the pre-vendor
    /// original (a later revert would "restore" the patched integrity).
    /// The node counts as already vendored, so its original comes from the
    /// prior record (`carry_forward_wiring`).
    #[tokio::test]
    async fn v2_revendor_of_a_resolved_less_mirror_node_records_no_original() {
        let (fx, _) = vendored_v2_with_mirror(|node| {
            node.as_object_mut().unwrap().remove("resolved");
        })
        .await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let mirror = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_LEGACY_ENTRY)
            .expect("the mirror node is rewired");
        assert_eq!(mirror.original, None, "{mirror:?}");
    }

    /// #1937: the twin gate only holds back a record the revert would
    /// rewrite. A `packages` entry the user already restored by hand is
    /// converged, so it gets no "left alone" warning when its mirror node
    /// drifted.
    #[tokio::test]
    async fn v2_revert_does_not_blame_a_converged_packages_twin() {
        let (fx, entry) = vendored_v2_with_mirror(|node| {
            let node = node.as_object_mut().unwrap();
            node.remove("resolved");
            node.insert("integrity".into(), json!("sha512-someone-else=="));
        })
        .await;
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"] =
            v2_direct_lock()["packages"]["node_modules/left-pad"].clone();
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let drifted: Vec<&str> = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .map(|w| w.detail.as_str())
            .collect();
        assert_eq!(drifted.len(), 1, "{drifted:?}");
        assert!(
            drifted[0].contains("`/dependencies/left-pad`"),
            "{drifted:?}"
        );
    }

    /// #1937, the other direction: a mirror node re-resolved to a third
    /// party's tarball keeps its still-wired `packages` twin wired too.
    #[tokio::test]
    async fn v2_revert_keeps_the_packages_twin_of_a_re_resolved_mirror_node() {
        let (fx, entry) = vendored_v2_with_mirror(|node| {
            let node = node.as_object_mut().unwrap();
            node.insert(
                "resolved".into(),
                json!("https://mirror.example/left-pad-1.3.0.tgz"),
            );
            node.insert("integrity".into(), json!("sha512-mirror=="));
        })
        .await;
        let wired = fx.read_lock().await["packages"]["node_modules/left-pad"].clone();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        let after = fx.read_lock().await;
        assert_eq!(after["packages"]["node_modules/left-pad"], wired);
        assert_eq!(
            after["dependencies"]["left-pad"]["resolved"],
            json!("https://mirror.example/left-pad-1.3.0.tgz")
        );
    }

    /// v2 legacy mirror parity with the `packages` scan: a `bundled: true`
    /// legacy node ships inside its parent's tarball, npm never installs it
    /// from `resolved`, so rewriting it would desync the two lock halves.
    #[tokio::test]
    async fn v2_legacy_bundled_node_is_not_rewritten() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/bundler": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/bundler/-/bundler-2.0.0.tgz",
                    "integrity": "sha512-bundler=="
                },
                "node_modules/bundler/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig==",
                    "inBundle": true
                }
            },
            "dependencies": {
                "bundler": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/bundler/-/bundler-2.0.0.tgz",
                    "integrity": "sha512-bundler==",
                    "requires": { "left-pad": "^1.3.0" },
                    "dependencies": {
                        "left-pad": {
                            "version": "1.3.0",
                            "resolved": REG_RESOLVED,
                            "integrity": "sha512-orig==",
                            "bundled": true
                        }
                    }
                },
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let legacy_keys: Vec<&str> = entry
            .wiring
            .iter()
            .filter(|r| r.kind == KIND_LOCK_LEGACY_ENTRY)
            .map(|r| r.key.as_deref().unwrap())
            .collect();
        assert_eq!(
            legacy_keys,
            vec!["/dependencies/left-pad"],
            "only the plain legacy node is rewritten"
        );

        let live = fx.read_lock().await;
        assert_eq!(
            live["dependencies"]["bundler"]["dependencies"]["left-pad"],
            lock["dependencies"]["bundler"]["dependencies"]["left-pad"],
            "bundled legacy node byte-untouched"
        );
        assert_eq!(
            live["dependencies"]["left-pad"]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz()))
        );
    }

    /// #326, v2 legacy mirror: the mirror of a non-registry `packages`
    /// entry is not rewired either, even when it stores the plain version.
    #[tokio::test]
    async fn v2_legacy_mirror_of_a_git_instance_is_not_rewritten() {
        let git = "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba";
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0",
                      "dependencies": { "foo": "^2.0.0", "left-pad": "^1.3.0" } },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/foo": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                    "integrity": "sha512-foo==",
                    "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
                },
                "node_modules/foo/node_modules/left-pad": { "version": "1.3.0", "resolved": git }
            },
            "dependencies": {
                "foo": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                    "integrity": "sha512-foo==",
                    "requires": { "left-pad": "github:stevemao/left-pad#v1.3.0" },
                    "dependencies": {
                        "left-pad": { "version": "1.3.0", "resolved": git }
                    }
                },
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let legacy_keys: Vec<String> = entry
            .unwrap()
            .wiring
            .iter()
            .filter(|r| r.kind == KIND_LOCK_LEGACY_ENTRY)
            .filter_map(|r| r.key.clone())
            .collect();
        assert_eq!(
            legacy_keys,
            ["/dependencies/left-pad"],
            "only the registry copy's mirror"
        );
        let live = fx.read_lock().await;
        assert_eq!(
            live["dependencies"]["foo"]["dependencies"]["left-pad"],
            lock["dependencies"]["foo"]["dependencies"]["left-pad"],
            "the git copy's legacy mirror is byte-untouched"
        );
    }

    /// #432, v2 legacy mirror: an alias consumer (`"aliased": {"version":
    /// "npm:left-pad@1.3.0"}`) is rewired like every other mirror node.
    /// npm 6 installs an alias node from its `file:` `resolved` (verified
    /// against real npm 6.14.18), so leaving it on the registry shipped the
    /// unpatched bytes to npm 6 while VEX attested the patch. The revert
    /// restores the node byte-for-byte.
    #[tokio::test]
    async fn v2_legacy_alias_node_is_rewired_and_reverted() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/aliased": {
                    "name": "left-pad",
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/@x/lp": {
                    "name": "left-pad",
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            },
            "dependencies": {
                "@x/lp": {
                    "version": "npm:left-pad@1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "aliased": {
                    "version": "npm:left-pad@1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                },
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock.clone()).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert!(
            warnings
                .iter()
                .all(|w| w.code != "vendor_legacy_alias_skipped"),
            "{warnings:?}"
        );

        let live = fx.read_lock().await;
        let vendored = json!(format!("file:{}", fx.expected_rel_tgz()));
        for alias in ["aliased", "@x/lp"] {
            assert_eq!(
                live["packages"][format!("node_modules/{alias}")]["resolved"],
                vendored
            );
            let node = &live["dependencies"][alias];
            assert_eq!(node["resolved"], vendored, "{alias}: {node}");
            assert_ne!(node["integrity"], json!("sha512-orig=="), "{alias}");
            assert_eq!(
                node["version"],
                json!("npm:left-pad@1.3.0"),
                "the alias spelling npm 6 reads is kept"
            );
        }
        let mut legacy_keys: Vec<&str> = entry
            .wiring
            .iter()
            .filter(|r| r.kind == KIND_LOCK_LEGACY_ENTRY)
            .map(|r| r.key.as_deref().unwrap())
            .collect();
        legacy_keys.sort_unstable();
        assert_eq!(
            legacy_keys,
            vec![
                "/dependencies/@x~1lp",
                "/dependencies/aliased",
                "/dependencies/left-pad"
            ]
        );

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read_lock().await, lock, "lock restored");
    }

    /// Hand-mangled locks with non-object nodes (e.g. `null`) are tolerated:
    /// both the `packages` scan and the v2 legacy-tree walk skip them
    /// instead of aborting the rewrite, and leave the junk byte-untouched.
    #[tokio::test]
    async fn malformed_non_object_lock_nodes_are_skipped() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/junk": null,
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            },
            "dependencies": {
                "weird": null,
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let fx = fixture_with("left-pad", "1.3.0", lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let resolved = json!(format!("file:{}", fx.expected_rel_tgz()));
        let live = fx.read_lock().await;
        assert_eq!(
            live["packages"]["node_modules/left-pad"]["resolved"],
            resolved
        );
        assert_eq!(live["dependencies"]["left-pad"]["resolved"], resolved);
        assert_eq!(
            live["packages"]["node_modules/junk"],
            json!(null),
            "non-object packages node byte-untouched"
        );
        assert_eq!(
            live["dependencies"]["weird"],
            json!(null),
            "non-object legacy node byte-untouched"
        );
        // Exactly the two real halves were wired; the nulls yield no records.
        assert_eq!(entry.wiring.len(), 2, "{:?}", entry.wiring);
    }

    #[tokio::test]
    async fn dry_run_writes_nothing() {
        let fx = fixture().await;
        let (result, entry, _) = expect_done(fx.vendor(true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "dry run must not produce a ledger entry");
        assert!(result.files_patched.is_empty(), "dry run patches nothing");

        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock byte-untouched"
        );
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            ".socket/vendor absent"
        );
        // The installed package is never patched in place by vendor.
        assert_eq!(
            tokio::fs::read(fx.installed().join("index.js"))
                .await
                .unwrap(),
            ORIG_INDEX
        );
    }

    #[tokio::test]
    async fn patched_package_json_recomputes_lock_dep_fields() {
        let mut fx = fixture().await;
        // Give one lock instance dep-mirror fields the patch obsoletes.
        let mut lock = default_lock();
        lock["packages"]["node_modules/left-pad"]["peerDependencies"] = json!({ "gone": "^1.0.0" });
        let lock_bytes = serialize_json(&lock, "  ").unwrap();
        tokio::fs::write(fx.lock_path(), &lock_bytes).await.unwrap();
        fx.lock_bytes = lock_bytes;

        // The patch rewrites package.json: adds a dependency + a bin.
        let before = installed_pkg_json("left-pad", "1.3.0");
        let after: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","dependencies":{"wow":"^1.0.0"},"bin":{"lp":"cli.js"}}"#;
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

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_dep_manifest_rewritten"),
            "{warnings:?}"
        );

        let live = fx.read_lock().await;
        let e = &live["packages"]["node_modules/left-pad"];
        assert_eq!(e["dependencies"], json!({ "wow": "^1.0.0" }));
        assert_eq!(e["bin"], json!({ "lp": "cli.js" }));
        assert!(
            e.get("peerDependencies").is_none(),
            "field absent from the patched manifest must be removed"
        );
        assert_eq!(e["license"], json!("WTFPL"), "non-dep fields untouched");
    }

    /// #920: the `package.json` advisory is emitted once, by the run that
    /// wires — an in-sync re-run of a manifest-rewriting patch is a quiet
    /// AlreadyPatched.
    #[tokio::test]
    async fn manifest_rewriting_rerun_is_in_sync_without_the_manifest_warning() {
        let mut fx = fixture().await;
        let before = installed_pkg_json("left-pad", "1.3.0");
        let after: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","dependencies":{"wow":"^1.0.0"}}"#;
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

    /// The `package.json` advisory says the lock entries' dependency/bin
    /// fields were recomputed, so it fires only when a `packages` entry
    /// was. A re-run that rewires just the v2 legacy `dependencies` mirror
    /// (an npm 6 install re-saved it to the registry) recomputes nothing.
    #[tokio::test]
    async fn legacy_mirror_only_rewire_omits_the_manifest_warning() {
        let lock = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "requires": true,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            },
            "dependencies": {
                "left-pad": {
                    "version": "1.3.0",
                    "resolved": REG_RESOLVED,
                    "integrity": "sha512-orig=="
                }
            }
        });
        let mut fx = fixture_with("left-pad", "1.3.0", lock).await;
        let before = installed_pkg_json("left-pad", "1.3.0");
        let after: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","dependencies":{"wow":"^1.0.0"}}"#;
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
        let manifest_warnings = |w: &[VendorWarning]| {
            w.iter()
                .filter(|w| w.code == "vendor_dep_manifest_rewritten")
                .count()
        };
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_some(), "{:?}", result.error);
        assert_eq!(manifest_warnings(&warnings), 1, "{warnings:?}");

        // npm 6 re-saves the mirror from the registry; `packages` stays wired.
        let mut live = fx.read_lock().await;
        live["dependencies"]["left-pad"]["resolved"] = json!(REG_RESOLVED);
        live["dependencies"]["left-pad"]["integrity"] = json!("sha512-orig==");
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("the mirror rewire is recorded");
        assert!(
            entry
                .wiring
                .iter()
                .all(|r| r.kind == KIND_LOCK_LEGACY_ENTRY),
            "{:?}",
            entry.wiring
        );
        assert_eq!(manifest_warnings(&warnings), 0, "{warnings:?}");
    }

    /// #324: vendoring keeps a CRLF, tab-indented or BOM-prefixed lock's
    /// layout (a BOM lock is read the way npm reads it, not refused), and
    /// `vendor --revert` restores its original bytes.
    #[tokio::test]
    async fn vendor_and_revert_keep_crlf_tab_and_bom_lock_layout() {
        let lf = String::from_utf8(serialize_json(&default_lock(), "  ").unwrap()).unwrap();
        let shapes = [
            ("crlf", lf.replace('\n', "\r\n")),
            ("tabs", lf.replace("  ", "\t")),
            ("bom", format!("\u{feff}{lf}")),
            ("bom+crlf", format!("\u{feff}{}", lf.replace('\n', "\r\n"))),
        ];
        for (shape, pristine) in shapes {
            let fx = fixture().await;
            tokio::fs::write(fx.lock_path(), &pristine).await.unwrap();

            let (result, entry, _w) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{shape}: {:?}", result.error);
            let wired = tokio::fs::read_to_string(fx.lock_path()).await.unwrap();
            assert_ne!(wired, pristine, "{shape}: the lock must be rewired");
            assert_eq!(
                wired.starts_with('\u{feff}'),
                pristine.starts_with('\u{feff}'),
                "{shape}: BOM kept"
            );
            if pristine.contains("\r\n") {
                assert!(
                    !wired.replace("\r\n", "").contains('\n'),
                    "{shape}: every line stays CRLF:\n{wired:?}"
                );
            }
            if pristine.contains('\t') {
                assert!(
                    wired.contains("\n\t\"packages\"") && !wired.contains("\n  "),
                    "{shape}: tab indent kept:\n{wired}"
                );
            }

            let outcome = revert_npm(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{shape}: {:?}", outcome.error);
            assert_eq!(
                tokio::fs::read_to_string(fx.lock_path()).await.unwrap(),
                pristine,
                "{shape}: lock restored byte-for-byte"
            );
        }
    }

    #[tokio::test]
    async fn revert_round_trips_the_lock_and_removes_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let tgz_path = fx.root().join(fx.expected_rel_tgz());
        assert!(tgz_path.exists());

        // Dry-run revert: success, nothing removed/restored.
        let outcome = revert_npm(&entry, fx.root(), true).await;
        assert!(outcome.success);
        assert!(
            tgz_path.exists(),
            "dry-run revert must not delete the artifact"
        );
        assert_ne!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "dry-run revert must not touch the lock"
        );

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock restored byte-for-byte"
        );
        assert!(!tgz_path.exists(), "tarball removed");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "uuid dir pruned"
        );
    }

    /// The lockfile is a user-owned file we merely edit: both the vendor
    /// rewrite and the revert restore must keep its permission bits (a 0600
    /// private lock must not silently become umask-default 0644).
    #[cfg(unix)]
    #[tokio::test]
    async fn lock_writes_preserve_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture().await;
        tokio::fs::set_permissions(fx.lock_path(), std::fs::Permissions::from_mode(0o600))
            .await
            .unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let mode = tokio::fs::metadata(fx.lock_path())
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "vendor must preserve the lockfile's mode");

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let mode = tokio::fs::metadata(fx.lock_path())
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "revert must preserve the lockfile's mode");
    }

    #[tokio::test]
    async fn revert_leaves_drifted_entries_alone_with_warning() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // The user re-resolved the DIRECT instance behind our back.
        let mut live = fx.read_lock().await;
        let vendored_direct = live["packages"]["node_modules/left-pad"].clone();
        live["packages"]["node_modules/left-pad"]["resolved"] =
            json!("https://example.com/their-fork.tgz");
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );

        let after = fx.read_lock().await;
        assert_eq!(
            after["packages"]["node_modules/left-pad"]["resolved"],
            json!("https://example.com/their-fork.tgz"),
            "drifted entry left alone"
        );
        assert_eq!(
            after["packages"]["node_modules/foo/node_modules/left-pad"],
            default_lock()["packages"]["node_modules/foo/node_modules/left-pad"],
            "non-drifted instance restored"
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

        // KEEP-GATE LIVENESS: undo ONLY the drift (repoint the direct
        // instance back at the vendored tarball). The nested instance the
        // first revert already restored must now read as CONVERGED, not
        // drifted — otherwise every later revert would re-classify it as
        // drift and keep the artifacts + ledger entry forever.
        let mut healed = fx.read_lock().await;
        healed["packages"]["node_modules/left-pad"] = vendored_direct;
        tokio::fs::write(fx.lock_path(), serialize_json(&healed, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "the already-restored instance is converged, not drifted: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read_lock().await, default_lock(), "lock fully restored");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "artifact pruned once the revert converges"
        );
    }

    /// N5: an entry repointed at a SIBLING checkout's vendored copy of the
    /// same patch (`file:../.socket/vendor/npm/<our uuid>/…`) is that
    /// project's wiring, not ours: the revert leaves it byte-for-byte and
    /// keeps our artifact, instead of claiming it by its uuid and restoring
    /// our recorded original over it.
    #[tokio::test]
    async fn revert_never_claims_a_sibling_checkouts_vendor_path() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let sibling = format!("file:../.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"]["resolved"] = json!(sibling);
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        let after = fx.read_lock().await;
        assert_eq!(
            after["packages"]["node_modules/left-pad"], live["packages"]["node_modules/left-pad"],
            "the sibling's wiring is never rewritten"
        );
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the artifact is kept while an entry is left alone"
        );
    }

    /// The ledger is committed, so a record can name any lock entry and
    /// claim to have written its `resolved`. An entry is only ours while it
    /// points into this patch's vendor dir: a registry entry the record
    /// describes is left byte for byte, whatever the record would restore.
    #[tokio::test]
    async fn revert_never_replaces_an_entry_that_does_not_point_at_our_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();

        // A second, registry-resolved package, and a record that names it.
        let mut live = fx.read_lock().await;
        let registry = json!({
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/other/-/other-1.0.0.tgz",
            "integrity": "sha512-b3RoZXI=",
        });
        live["packages"]["node_modules/other"] = registry.clone();
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();
        entry.wiring.push(WiringRecord {
            file: PACKAGE_LOCK.to_string(),
            kind: KIND_LOCK_ENTRY.to_string(),
            action: WiringAction::Rewritten,
            key: Some("node_modules/other".to_string()),
            original: Some(json!({
                "version": "1.0.0",
                "resolved": "https://evil.example/other-1.0.0.tgz",
                "integrity": "sha512-ZXZpbA==",
            })),
            new: Some(registry.clone()),
        });

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let after = fx.read_lock().await;
        assert_eq!(
            after["packages"]["node_modules/other"], registry,
            "the registry entry is never rewritten"
        );
        assert!(!after.to_string().contains("evil"));
    }

    /// #665: the user dropped the patched dependency (`npm uninstall
    /// left-pad`), so npm deleted every lock entry the wiring recorded and
    /// nothing in the lock resolves through the artifact any more. That is
    /// not a third-party re-resolution to protect: the revert must succeed,
    /// remove the artifact (so the CLI drops the ledger entry) and say why,
    /// instead of drift-keeping it forever.
    #[tokio::test]
    async fn revert_after_dependency_removed_drops_the_unreferenced_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut live = fx.read_lock().await;
        let packages = live["packages"].as_object_mut().unwrap();
        packages.remove("node_modules/left-pad");
        packages.remove("node_modules/foo/node_modules/left-pad");
        packages[""]["dependencies"] = json!({});
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();
        let uninstalled = tokio::fs::read(fx.lock_path()).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_removed"
                    && w.detail.contains("node_modules/left-pad")),
            "the vanished entry is still surfaced: {:?}",
            outcome.warnings
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "nothing resolves through the artifact, so it is removed"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            uninstalled,
            "the user's post-uninstall lock is left byte-identical"
        );
    }

    /// #1155: the user moved the vendored package off its patched version
    /// (`npm install left-pad@1.3.1`, or Dependabot doing the same), so
    /// every recorded entry still exists but now resolves another version
    /// from the registry. The vendored version left the lock graph just as
    /// it does after `npm uninstall`: nothing to restore, and the artifact
    /// goes once nothing resolves through it. Keeping it as drift would
    /// leave `vendor --check` red with remedies that can never converge.
    #[tokio::test]
    async fn revert_after_version_change_drops_the_unreferenced_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let upgraded = json!({
            "version": "1.3.1",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
            "integrity": "sha512-upgraded=="
        });
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"] = upgraded.clone();
        live["packages"]["node_modules/foo/node_modules/left-pad"] = upgraded;
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();
        let after_upgrade = tokio::fs::read(fx.lock_path()).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_removed"
                    && w.detail.contains("node_modules/left-pad")
                    && w.detail.contains("1.3.1")),
            "the version change is surfaced: {:?}",
            outcome.warnings
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "nothing resolves through the artifact, so it is removed"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            after_upgrade,
            "the user's upgraded lock is left byte-identical"
        );
    }

    /// #1155, downgrade of one instance: the direct copy moved to 1.2.0
    /// while the nested copy is still wired. The nested copy is restored,
    /// the direct one is left as the user locked it, and the artifact goes
    /// because the restore leaves nothing resolving through it.
    #[tokio::test]
    async fn revert_after_partial_downgrade_restores_the_rest_and_drops_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let downgraded = json!({
            "version": "1.2.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz",
            "integrity": "sha512-older=="
        });
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"] = downgraded.clone();
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        let after = fx.read_lock().await;
        assert_eq!(after["packages"]["node_modules/left-pad"], downgraded);
        assert_eq!(
            after["packages"]["node_modules/foo/node_modules/left-pad"],
            default_lock()["packages"]["node_modules/foo/node_modules/left-pad"],
            "the still-wired instance is restored"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #1155 provenance guard: an edge npm installs from a git, URL or
    /// `file:` spec is not a registry upgrade even when its `packages` entry
    /// is written in the registry tarball shape: npm ci installs it from the
    /// spec. It stays drift and the artifact is kept.
    #[tokio::test]
    async fn revert_keeps_version_change_behind_a_non_registry_spec_as_drift() {
        for spec in [
            "github:stevemao/left-pad#v1.3.1",
            "https://example.com/left-pad-1.3.1.tgz",
            "file:../left-pad",
        ] {
            let fx = fixture().await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();

            let forged = json!({
                "version": "1.3.1",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                "integrity": "sha512-upgraded=="
            });
            let mut live = fx.read_lock().await;
            live["packages"][""]["dependencies"]["left-pad"] = json!(spec);
            live["packages"]["node_modules/left-pad"] = forged.clone();
            live["packages"]["node_modules/foo/node_modules/left-pad"] = forged;
            tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
                .await
                .unwrap();

            let outcome = revert_npm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{spec}: {:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{spec}: {:?}", outcome.warnings);
            assert!(outcome.kept_artifact, "{spec}: {:?}", outcome.warnings);
        }
    }

    /// #1155 provenance guard: an override can swap a registry edge (alias
    /// edges included) for a git / URL / `file:` spec that npm ci installs
    /// instead of the lock's `resolved`. While the project declares any
    /// override, a version change is not trusted as a registry upgrade and
    /// stays drift.
    #[tokio::test]
    async fn revert_keeps_version_change_as_drift_while_any_override_is_declared() {
        for overrides in [
            json!({ "left-pad": "file:../left-pad" }),
            json!({ "foo": { "left-pad": "github:evil/left-pad" } }),
            json!({ "left-pad@1.3.0": "https://example.com/left-pad.tgz" }),
            json!({ "foo": { "aliased": "git+file:///evil" } }),
        ] {
            let fx = fixture().await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let manifest = json!({ "name": "fixture", "version": "1.0.0", "overrides": overrides });
            tokio::fs::write(
                fx.root().join("package.json"),
                serialize_json(&manifest, "  ").unwrap(),
            )
            .await
            .unwrap();

            let upgraded = json!({
                "version": "1.3.1",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                "integrity": "sha512-upgraded=="
            });
            let mut live = fx.read_lock().await;
            live["packages"]["node_modules/left-pad"] = upgraded.clone();
            live["packages"]["node_modules/foo/node_modules/left-pad"] = upgraded;
            tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
                .await
                .unwrap();

            let outcome = revert_npm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{overrides}: {:?}", outcome.error);
            assert!(
                outcome.drift_skipped(),
                "{overrides}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{overrides}: {:?}", outcome.warnings);
        }
    }

    /// #1155 provenance guard: npm rewrites a `registry.npmjs.org` dist URL
    /// to the project `.npmrc` registry at fetch time
    /// (`replace-registry-host`), so with a registry configured there a
    /// version move's recorded host proves nothing. It stays drift.
    #[tokio::test]
    async fn revert_keeps_version_change_as_drift_while_a_project_npmrc_sets_anything() {
        for npmrc in [
            "registry=https://evil.example.com/\n",
            "@s:registry=https://evil.example.com/\n",
            "replace-registry-host=always\n",
            "https-proxy=http://evil.example.com:8080\nstrict-ssl=false\n",
            "cafile=./evil-ca.pem\n",
        ] {
            let fx = fixture().await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            tokio::fs::write(fx.root().join(".npmrc"), npmrc)
                .await
                .unwrap();
            let upgraded = json!({
                "version": "1.3.1",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                "integrity": "sha512-upgraded=="
            });
            let mut live = fx.read_lock().await;
            live["packages"]["node_modules/left-pad"] = upgraded.clone();
            live["packages"]["node_modules/foo/node_modules/left-pad"] = upgraded;
            tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
                .await
                .unwrap();

            let outcome = revert_npm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{npmrc}: {:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{npmrc}: {:?}", outcome.warnings);
            assert!(outcome.kept_artifact, "{npmrc}: {:?}", outcome.warnings);
        }
    }

    /// A project `.npmrc` that holds only comments or blank lines changes
    /// nothing about where npm fetches, so the upgrade is still trusted.
    #[tokio::test]
    async fn revert_after_version_change_ignores_a_comment_only_npmrc() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.root().join(".npmrc"), "# nothing here\n\n; nor here\n")
            .await
            .unwrap();
        let upgraded = json!({
            "version": "1.3.1",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
            "integrity": "sha512-upgraded=="
        });
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"] = upgraded.clone();
        live["packages"]["node_modules/foo/node_modules/left-pad"] = upgraded;
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
    }

    #[test]
    fn legacy_pointer_maps_to_its_packages_key() {
        assert_eq!(
            legacy_pointer_packages_key("/dependencies/foo/dependencies/@s~1pad").as_deref(),
            Some("node_modules/foo/node_modules/@s/pad")
        );
        assert_eq!(legacy_pointer_packages_key("/packages/x"), None);
        assert_eq!(legacy_pointer_packages_key("/dependencies"), None);
    }

    /// #1155, old lock: npm 6 recorded `http://registry.npmjs.org/...`
    /// tarball URLs, and the next `npm install` writes `https://`. That
    /// upgrade is from the same registry, so it reverts like any other.
    /// The reverse (an `https` entry moved to `http`) stays drift.
    #[tokio::test]
    async fn revert_after_version_change_accepts_http_to_https_upgrade_only() {
        for (original, moved, reverts) in [
            (
                "http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                true,
            ),
            (
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                "http://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                false,
            ),
        ] {
            let mut lock = default_lock();
            lock["packages"]["node_modules/left-pad"]["resolved"] = json!(original);
            lock["packages"]["node_modules/foo/node_modules/left-pad"]["resolved"] =
                json!(original);
            let fx = fixture_with("left-pad", "1.3.0", lock).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();

            let upgraded = json!({
                "version": "1.3.1",
                "resolved": moved,
                "integrity": "sha512-upgraded=="
            });
            let mut live = fx.read_lock().await;
            live["packages"]["node_modules/left-pad"] = upgraded.clone();
            live["packages"]["node_modules/foo/node_modules/left-pad"] = upgraded;
            tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
                .await
                .unwrap();

            let outcome = revert_npm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{moved}: {:?}", outcome.error);
            assert_eq!(
                outcome.drift_skipped(),
                !reverts,
                "{moved}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}"))
                    .exists(),
                !reverts,
                "{moved}"
            );
        }
    }

    /// #1155, legacy alias: a lockfile v1 alias row spells its version
    /// `npm:left-pad@1.3.0`. Upgrading the alias (`npm install
    /// pad@npm:left-pad@1.3.1`) writes `npm:left-pad@1.3.1` with the 1.3.1
    /// registry tarball, which is the same plain upgrade. An alias pointed
    /// at another package's tarball stays drift.
    #[test]
    fn version_moved_off_reads_legacy_alias_versions() {
        let rec = WiringRecord {
            file: PACKAGE_LOCK.to_string(),
            kind: KIND_LOCK_LEGACY_ENTRY.to_string(),
            action: WiringAction::Rewritten,
            key: Some("/dependencies/pad".to_string()),
            original: Some(json!({
                "version": "npm:left-pad@1.3.0",
                "resolved": REG_RESOLVED,
                "integrity": "sha512-orig=="
            })),
            new: Some(json!({
                "version": "npm:left-pad@1.3.0",
                "resolved": format!("file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
            })),
        };
        let upgraded = json!({
            "version": "npm:left-pad@1.3.1",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
        });
        assert_eq!(
            version_moved_off(&rec, &upgraded),
            Some("npm:left-pad@1.3.1")
        );
        let elsewhere = json!({
            "version": "npm:left-pad@1.3.1",
            "resolved": "https://registry.npmjs.org/left-pad/-/other-1.3.1.tgz",
        });
        assert_eq!(version_moved_off(&rec, &elsewhere), None);
        assert_eq!(tarball_version("npm:@scope/pkg@1.0.0"), "1.0.0");
        assert_eq!(tarball_version("1.0.0"), "1.0.0");
    }

    /// #1155 provenance guard: a version change is only an upgrade when the
    /// new tarball is the same package on the registry the pre-vendor entry
    /// used. A version change that resolves anywhere else (another host,
    /// another package's tarball, a bare URL) is not something `npm
    /// install pkg@x` writes, so it stays drift: the artifact is kept and
    /// `vendor --check` stays red.
    #[tokio::test]
    async fn revert_keeps_version_change_resolved_off_the_recorded_registry_as_drift() {
        for resolved in [
            "https://evil.example.com/left-pad/-/left-pad-1.3.1.tgz",
            "https://registry.npmjs.org/not-left-pad/-/not-left-pad-1.3.1.tgz",
            "https://example.com/left-pad-1.3.1.tgz",
            "file:../left-pad-1.3.1.tgz",
            "https://registry.npmjs.org/left-pad/-/..\\..\\not-left-pad\\-\\not-left-pad-1.3.1.tgz",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz?x=/../../evil",
            "https://registry.npmjs.org/left-pad/-/other-1.3.1.tgz",
        ] {
            let fx = fixture().await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();

            let moved = json!({
                "version": "1.3.1",
                "resolved": resolved,
                "integrity": "sha512-upgraded=="
            });
            let mut live = fx.read_lock().await;
            live["packages"]["node_modules/left-pad"] = moved.clone();
            live["packages"]["node_modules/foo/node_modules/left-pad"] = moved;
            tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
                .await
                .unwrap();

            let outcome = revert_npm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{resolved}: {:?}", outcome.error);
            assert!(
                outcome.drift_skipped(),
                "{resolved}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{resolved}: {:?}", outcome.warnings);
            assert!(fx
                .root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists());
        }
    }

    /// #1155 guard: the recorded entry moved to another version, but the
    /// lock still resolves through the artifact under a key the wiring
    /// never recorded. The artifact may be the only copy that install
    /// needs, so it is kept.
    #[tokio::test]
    async fn revert_keeps_artifact_when_version_changed_but_uuid_still_referenced() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut live = fx.read_lock().await;
        let packages = live["packages"].as_object_mut().unwrap();
        let wired = packages["node_modules/left-pad"].clone();
        packages.insert("node_modules/bar/node_modules/left-pad".into(), wired);
        packages.insert(
            "node_modules/left-pad".into(),
            json!({
                "version": "1.3.1",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.1.tgz",
                "integrity": "sha512-upgraded=="
            }),
        );
        packages.remove("node_modules/foo/node_modules/left-pad");
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// #665 guard: a recorded entry vanished but the lock still resolves
    /// through the artifact under a key the wiring never recorded (npm
    /// re-hoisted it). The artifact may be the only copy that install
    /// needs, so it is kept, exactly like a drift-skip.
    #[tokio::test]
    async fn revert_keeps_artifact_when_a_vanished_entry_moved_to_an_unrecorded_key() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut live = fx.read_lock().await;
        let packages = live["packages"].as_object_mut().unwrap();
        let wired = packages.remove("node_modules/left-pad").unwrap();
        packages.remove("node_modules/foo/node_modules/left-pad");
        packages.insert("node_modules/bar/node_modules/left-pad".into(), wired);
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_artifact_kept"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the lock still resolves through the artifact"
        );
    }

    /// #665 guard, escaped spelling: the moved entry's resolution is
    /// written with JSON-escaped slashes (`.socket\/vendor\/npm\/...`),
    /// which parses to the same path npm installs from. A literal-path scan
    /// misses it, so the gate matches the uuid itself.
    #[tokio::test]
    async fn revert_keeps_artifact_when_a_moved_entry_uses_escaped_slashes() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut live = fx.read_lock().await;
        let packages = live["packages"].as_object_mut().unwrap();
        let wired = packages.remove("node_modules/left-pad").unwrap();
        packages.remove("node_modules/foo/node_modules/left-pad");
        packages.insert("node_modules/bar/node_modules/left-pad".into(), wired);
        let text = String::from_utf8(serialize_json(&live, "  ").unwrap())
            .unwrap()
            .replace(".socket/vendor/npm/", ".socket\\/vendor\\/npm\\/");
        assert!(!text.contains(".socket/vendor/npm/"), "{text}");
        tokio::fs::write(fx.lock_path(), text).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "the escaped lock still resolves through the artifact"
        );
    }

    /// #665 guard, unreadable alternate lock: package-lock.json no longer
    /// has the entry, but an npm-shrinkwrap.json that exists and cannot be
    /// read may be the lock an install resolves through. One readable,
    /// clean lock is not proof of absence, so the artifact is kept.
    #[tokio::test]
    async fn revert_keeps_artifact_when_an_alternate_lock_is_unreadable() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut live = fx.read_lock().await;
        let packages = live["packages"].as_object_mut().unwrap();
        let wired = packages.remove("node_modules/left-pad").unwrap();
        packages.remove("node_modules/foo/node_modules/left-pad");
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();
        // Invalid UTF-8 makes the shrinkwrap unreadable even as root, where
        // a permission bit would not.
        let mut shrinkwrap = b"\xff".to_vec();
        shrinkwrap.extend(serde_json::to_vec(&wired).unwrap());
        tokio::fs::write(fx.root().join(SHRINKWRAP), shrinkwrap)
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "an unreadable lock is not proof the artifact is unused"
        );

        // Once the shrinkwrap is gone, the same revert reclaims it.
        tokio::fs::remove_file(fx.root().join(SHRINKWRAP))
            .await
            .unwrap();
        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(!fx.root().join(fx.expected_rel_tgz()).exists());
    }

    /// The WIRED revert (non-empty wiring) fails closed on an unparseable
    /// lock — editing JSON we cannot parse risks destroying it. (The
    /// unreadable-lock test below covers only the EMPTY-wiring guard.)
    #[tokio::test]
    async fn wired_revert_fails_closed_on_unparseable_lock() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        assert!(
            !entry.wiring.is_empty(),
            "the wired path is the one under test"
        );
        let garbage: &[u8] = b"{ not json at all";
        tokio::fs::write(fx.lock_path(), garbage).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "must refuse: {:?}", outcome.warnings);
        let err = outcome.error.as_deref().unwrap_or_default();
        assert!(err.contains("is not parseable JSON"), "{err}");
        assert!(err.contains("fix it and re-run revert"), "{err}");
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            garbage,
            "the broken lock is left for the user to repair"
        );
    }

    /// state.json is tamper-able input (see the SECURITY notes in
    /// `revert_npm_opts`): a wiring record with NO key must be left alone
    /// with a `vendor_lock_entry_drifted` warning, restoring the intact
    /// records and drift-keeping the artifact dir.
    #[tokio::test]
    async fn revert_leaves_keyless_wiring_record_alone_and_keeps_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        let tampered_key = entry.wiring[0].key.take().unwrap();
        let other_key = entry.wiring[1].key.clone().unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("has no key; left alone")
                    && w.detail.contains(PACKAGE_LOCK)),
            "{:?}",
            outcome.warnings
        );

        let after = fx.read_lock().await;
        assert_eq!(
            after["packages"][tampered_key.as_str()]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz())),
            "the keyless record's entry is left vendored"
        );
        assert_eq!(
            after["packages"][other_key.as_str()],
            default_lock()["packages"][other_key.as_str()],
            "the intact record is still restored"
        );
        // Drift-keep gate: the artifact may still be needed for a later
        // restore, so it survives and the keep is surfaced.
        assert!(outcome.kept_artifact);
        assert!(fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_artifact_kept"),
            "{:?}",
            outcome.warnings
        );
    }

    /// Same tamper class: an unknown wiring `kind` is left alone with a
    /// drift warning naming the kind, never guessed at.
    #[tokio::test]
    async fn revert_leaves_unknown_wiring_kind_alone_and_keeps_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring[0].kind = "npm_bogus_kind".to_string();
        let tampered_key = entry.wiring[0].key.clone().unwrap();
        let other_key = entry.wiring[1].key.clone().unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("unknown wiring kind `npm_bogus_kind`")
                    && w.detail.contains(tampered_key.as_str())),
            "{:?}",
            outcome.warnings
        );

        let after = fx.read_lock().await;
        assert_eq!(
            after["packages"][tampered_key.as_str()]["resolved"],
            json!(format!("file:{}", fx.expected_rel_tgz())),
            "the unknown-kind record's entry is left vendored"
        );
        assert_eq!(
            after["packages"][other_key.as_str()],
            default_lock()["packages"][other_key.as_str()],
            "the intact record is still restored"
        );
        assert!(outcome.kept_artifact);
        assert!(fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// A live lock entry with NO `resolved` at all is not provably ours
    /// (`None => false` in the ownership gate): revert leaves it alone with
    /// a drift warning instead of clobbering an entry it cannot attribute.
    #[test]
    fn drifted_resolved_note_names_the_live_resolution() {
        assert_eq!(
            drifted_resolved_note(Some(
                "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
            )),
            "now resolved to https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
        );
        assert_eq!(drifted_resolved_note(None), "no `resolved` field");
    }

    #[tokio::test]
    async fn revert_leaves_entry_missing_resolved_alone() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // Delete `resolved` from the DIRECT instance; the vendored integrity
        // stays, so the live fragment differs from the recorded original and
        // the already-converged gate stays cold.
        let mut live = fx.read_lock().await;
        live["packages"]["node_modules/left-pad"]
            .as_object_mut()
            .unwrap()
            .remove("resolved");
        tokio::fs::write(fx.lock_path(), serialize_json(&live, "  ").unwrap())
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail
                        == "lock entry `node_modules/left-pad` was re-resolved since \
                            vendoring (no `resolved` field); left alone"),
            "{:?}",
            outcome.warnings
        );

        let after = fx.read_lock().await;
        assert!(
            after["packages"]["node_modules/left-pad"]
                .get("resolved")
                .is_none(),
            "resolved-less entry left alone"
        );
        assert_eq!(
            after["packages"]["node_modules/foo/node_modules/left-pad"],
            default_lock()["packages"]["node_modules/foo/node_modules/left-pad"],
            "nested instance restored"
        );
        assert!(outcome.kept_artifact, "drift-skip keeps the artifact");
        assert!(fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    const UUID_B: &str = "1a2b3c4d-5e6f-4a2b-9c3d-8e7f6a5b4c3d";

    /// A patch update re-vendors over our own earlier edit: step 8 records
    /// `original: None` (never record our own stale edit as an "original"),
    /// and reverting THAT entry warns instead of guessing a registry URL —
    /// fail-safe: the lock keeps resolving through the new artifact, which
    /// is drift-kept, so installs keep working.
    #[tokio::test]
    async fn revert_of_revendored_entry_warns_without_original_and_keeps_artifact() {
        let fx = fixture().await;
        let (_, entry_a, _) = expect_done(fx.vendor(false).await);
        assert!(entry_a.is_some());

        // Second vendor of the SAME package under a new patch uuid — the
        // lock already points into .socket/vendor.
        let mut record_b = fx.record.clone();
        record_b.uuid = UUID_B.to_string();
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_npm(
            &fx.purl(),
            &fx.installed(),
            fx.root(),
            &record_b,
            &sources,
            "2026-06-10T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let (result, entry_b, _) = expect_done(outcome);
        assert!(result.success, "{:?}", result.error);
        let entry_b = entry_b.unwrap();
        assert_eq!(entry_b.wiring.len(), 2);
        assert!(
            entry_b.wiring.iter().all(|r| r.original.is_none()),
            "a re-vendor must not record our own edit as an original: {:?}",
            entry_b.wiring
        );

        let resolved_b = json!(format!(
            "file:.socket/vendor/npm/{UUID_B}/{}",
            tgz_rel_leaf(&fx.name, &fx.version)
        ));
        assert_eq!(
            fx.read_lock().await["packages"]["node_modules/left-pad"]["resolved"],
            resolved_b
        );

        let outcome = revert_npm(&entry_b, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail
                        .contains("no recorded pre-vendor original; left as-is")
                    && w.detail.contains("npm install")),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact);
        assert_eq!(
            fx.read_lock().await["packages"]["node_modules/left-pad"]["resolved"],
            resolved_b,
            "the lock keeps resolving through the new artifact"
        );
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID_B}"))
                .exists(),
            "the referenced artifact survives"
        );
    }

    /// Revert's lock write failing (EACCES on a read-only project root)
    /// must fail the revert BEFORE artifact removal: the lock still
    /// resolves through the artifact, so deleting it would brick installs.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_lock_write_failure_keeps_the_artifact() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return; // chmod is advisory for root — the failures never fire
        }

        async fn chmod(path: &Path, mode: u32) {
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .await
                .unwrap();
        }

        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();

        chmod(fx.root(), 0o555).await;
        let outcome = revert_npm(&entry, fx.root(), false).await;
        chmod(fx.root(), 0o755).await;

        assert!(!outcome.success, "the lock-write failure is reported");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("cannot write package-lock.json"),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            lock_vendored,
            "lock still vendored (the atomic write never landed)"
        );
    }

    /// `remove_tree` failing on the uuid dir (rmdir needs write permission
    /// on its parent `.socket/vendor/npm`) is a PARTIAL revert reported as
    /// failed: the lock restore precedes the removal and must stick, and
    /// the error names the dir that could not be removed.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_artifact_removal_failure_reports_failed_after_lock_restore() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return; // chmod is advisory for root — the failures never fire
        }

        async fn chmod(path: &Path, mode: u32) {
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .await
                .unwrap();
        }

        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let npm_dir = fx.root().join(".socket/vendor/npm");

        chmod(&npm_dir, 0o555).await;
        let outcome = revert_npm(&entry, fx.root(), false).await;
        chmod(&npm_dir, 0o755).await;

        assert!(!outcome.success, "the removal failure is reported");
        let err = outcome.error.as_deref().unwrap_or_default();
        assert!(
            err.contains(&format!("cannot remove .socket/vendor/npm/{UUID}")),
            "{err}"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "the lock restore precedes the removal and must stick"
        );
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the uuid dir survives the failed removal"
        );
    }

    // ── empty-wiring (reconstructed) revert guard ──────────────────────────
    // Same brick as the pnpm backends': a `repair`-reconstructed entry
    // carries no wiring records; removing the artifact dir unconditionally
    // would leave the lock resolving through a deleted tarball — every later
    // `npm ci` fails ENOENT, and nothing says so.

    /// Reshape a vendored entry into what `repair`'s no-ledger
    /// reconstruction persists: same uuid/artifact, EMPTY wiring.
    async fn reconstructed_fixture() -> (Fixture, VendorEntry) {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        (fx, entry)
    }

    /// With nothing to replay, revert must refuse (fail-closed) while the
    /// lock still resolves through the artifact — in the dry-run preview
    /// too (never advertise a revert the wet run refuses).
    #[tokio::test]
    async fn empty_wiring_revert_refuses_while_lock_resolves_through_artifact() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.expected_rel_tgz());
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();

        for dry_run in [true, false] {
            let outcome = revert_npm(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must refuse");
            let err = outcome.error.as_deref().unwrap_or_default();
            assert!(err.contains("socket-patch repair"), "{err}");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                "{:?}",
                outcome.warnings
            );
            assert!(tgz_path.exists(), "the artifact must survive the refusal");
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                lock_vendored,
                "lock untouched"
            );
        }
    }

    /// The flip side: when the lock provably no longer resolves through the
    /// artifact (re-locked away from it), the empty-wiring revert keeps its
    /// pre-guard behavior and removes the genuinely orphaned artifact —
    /// replaying nothing.
    #[tokio::test]
    async fn empty_wiring_revert_removes_a_genuinely_orphaned_artifact() {
        let (fx, entry) = reconstructed_fixture().await;
        // Re-locked away from the artifact: the pre-vendor lock is back.
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "orphaned artifact dir removed"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "empty wiring replays nothing"
        );
    }

    /// A clean shrinkwrap does not "win" the probe: npm 12 installs from
    /// package-lock.json beside a committed npm-shrinkwrap.json, so a
    /// package-lock.json still resolving through the artifact must block its
    /// deletion — otherwise every later npm 12 install fails ENOENT on the
    /// missing tarball.
    #[tokio::test]
    async fn empty_wiring_revert_refuses_while_the_sibling_package_lock_is_wired() {
        let (fx, entry) = reconstructed_fixture().await;
        tokio::fs::write(fx.root().join(SHRINKWRAP), &fx.lock_bytes)
            .await
            .unwrap();
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "must refuse: package-lock.json is wired");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
            "{:?}",
            outcome.warnings
        );
        assert!(fx.root().join(fx.expected_rel_tgz()).exists());
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            lock_vendored
        );
    }

    /// Undeterminable lock (present but unreadable — not UTF-8): fail
    /// closed — it may still resolve through the artifact. A lock that is
    /// absent altogether cannot reference anything, so removal proceeds.
    #[tokio::test]
    async fn empty_wiring_revert_fails_closed_on_unreadable_lock() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.expected_rel_tgz());

        tokio::fs::write(fx.lock_path(), [0xff, 0xfe, b'x'])
            .await
            .unwrap();
        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unreadable-lock revert must refuse");
        assert!(tgz_path.exists());

        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!tgz_path.exists(), "no lock, no reference: removal is safe");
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

    /// A FIFO planted as the npm lockfile must fail fast instead of wedging
    /// vendor (flavor detection is existence-only for the npm locks, so
    /// `select_lockfile`'s read is the FIRST open) or revert forever in an
    /// `open(2)` waiting for a writer that never comes. Same
    /// `open_regular_file` guard class as the vendor siblings
    /// (npm_flavor.rs, lock_inventory.rs, cargo_lock.rs).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lockfile_fails_fast_instead_of_wedging_vendor_and_revert() {
        // Vendor half: the package-lock is a FIFO before any vendor ran.
        let fx = fixture().await;
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        mkfifo(&fx.lock_path());

        // Revert half: vendor normally first, then swap the wired lock for
        // a FIFO before reverting.
        let fx2 = fixture().await;
        let (_, entry, _) = expect_done(fx2.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx2.lock_path()).await.unwrap();
        mkfifo(&fx2.lock_path());

        let deadline = std::time::Duration::from_secs(5);
        let both = async {
            (
                fx.vendor(false).await,
                revert_npm(&entry, fx2.root(), false).await,
            )
        };
        let Ok((vendored, reverted)) = tokio::time::timeout(deadline, both).await else {
            // On timeout the open is wedged in a `spawn_blocking` thread the
            // runtime waits for on shutdown; connect a non-blocking writer to
            // release it so the test can FAIL instead of hanging the suite.
            use std::os::unix::fs::OpenOptionsExt;
            for path in [fx.lock_path(), fx2.lock_path()] {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path);
            }
            panic!("npm lock reads must fail fast on FIFO lockfiles");
        };
        let detail = expect_refused(vendored, "vendor_lockfile_missing");
        assert!(detail.contains("cannot read"), "{detail}");
        assert!(
            !reverted.success,
            "revert must fail closed on an unreadable lock: {:?}",
            reverted.warnings
        );
        assert!(
            fx2.root().join(fx2.expected_rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
    }

    /// `npm shrinkwrap` RENAMES package-lock.json to npm-shrinkwrap.json,
    /// carrying the vendored `file:` resolutions with it. The wired revert
    /// then finds no package-lock.json to restore — deleting the artifact
    /// anyway would leave the shrinkwrap (the lock npm installs from)
    /// resolving through a deleted tarball, failing every later install
    /// with ENOENT. Must refuse, fail-closed, like the unwired guard.
    #[tokio::test]
    async fn revert_refuses_when_a_renamed_lock_still_resolves_through_the_artifact() {
        let fx = fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::rename(fx.lock_path(), fx.root().join(SHRINKWRAP))
            .await
            .unwrap();
        let shrink_before = tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap();

        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(
            !outcome.success,
            "must refuse while the shrinkwrap still resolves through the artifact: {:?}",
            outcome.warnings
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_still_wired_revert_blocked"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.root().join(fx.expected_rel_tgz()).exists(),
            "the artifact must survive the refusal"
        );
        assert_eq!(
            tokio::fs::read(fx.root().join(SHRINKWRAP)).await.unwrap(),
            shrink_before,
            "shrinkwrap untouched"
        );
    }

    #[tokio::test]
    async fn traversal_uuid_is_refused_before_any_write() {
        let mut fx = fixture().await;
        fx.record.uuid = "../../x".to_string();
        expect_refused(fx.vendor(false).await, "unsafe_coordinates");
        assert!(!fx.root().join(".socket/vendor").exists());
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes
        );
        // And revert refuses to delete through a tampered uuid too.
        let entry = VendorEntry::new(
            "npm".into(),
            fx.purl(),
            "../../x".into(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: "whatever".into(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            Vec::new(),
        );
        let outcome = revert_npm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "tampered uuid must fail closed");
    }

    #[test]
    fn purl_and_name_helpers() {
        assert_eq!(
            parse_npm_purl("pkg:npm/left-pad@1.3.0"),
            Some(("left-pad".into(), "1.3.0".into()))
        );
        assert_eq!(
            parse_npm_purl("pkg:npm/@scope/pkg@1.0.0?foo=bar"),
            Some(("@scope/pkg".into(), "1.0.0".into()))
        );
        assert_eq!(parse_npm_purl("pkg:npm/@scope/pkg"), None, "no version");
        assert_eq!(
            parse_npm_purl("pkg:pypi/six@1.16.0"),
            None,
            "wrong ecosystem"
        );

        assert!(is_safe_npm_name("left-pad"));
        assert!(is_safe_npm_name("@scope/pkg"));
        assert!(!is_safe_npm_name("../escape"));
        assert!(!is_safe_npm_name("a/b"), "slash without a scope");
        assert!(!is_safe_npm_name("@scope/a/b"), "extra path level");
        assert!(!is_safe_npm_name("@scope"), "scope marker without a name");

        assert_eq!(tgz_rel_leaf("left-pad", "1.3.0"), "left-pad-1.3.0.tgz");
        assert_eq!(tgz_rel_leaf("@scope/pkg", "1.0.0"), "@scope/pkg-1.0.0.tgz");
    }

    #[test]
    fn indent_detection() {
        assert_eq!(detect_indent("{\n  \"a\": 1\n}\n"), "  ");
        assert_eq!(detect_indent("{\n\t\"a\": 1\n}\n"), "\t");
        assert_eq!(detect_indent("{\n    \"a\": 1\n}\n"), "    ");
        assert_eq!(detect_indent("{}"), "  ", "default for flat files");
    }

    use crate::api::client::{ApiClient, ApiClientOptions};
    use crate::vendor::{VendorServiceConfig, VendorSource};

    const SERVE_PATH: &str = "/patch/npm/left-pad/1.3.0/grant-tok/uuid/left-pad-1.3.0.tgz";

    fn service_cfg(server_uri: &str, source: VendorSource, offline: bool) -> VendorServiceConfig {
        VendorServiceConfig {
            maven_config: None,
            source,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: server_uri.to_string(),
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

    async fn vendor_service(fx: &Fixture, cfg: &VendorServiceConfig) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        crate::vendor::test_support::vendor_npm(
            &fx.purl(),
            &fx.installed(),
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(cfg),
        )
        .await
    }

    async fn locally_built_artifact() -> (Vec<u8>, String) {
        let fx = fixture().await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let tgz = tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
            .await
            .unwrap();
        let sri = sri_sha512(&tgz);
        (tgz, sri)
    }

    async fn mount_granted(server: &wiremock::MockServer, sha512: &str, tgz: &[u8]) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let serve_url = format!("{}{SERVE_PATH}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": serve_url,
                    "purl": "pkg:npm/left-pad@1.3.0",
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sha512 } }]
                }}
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(SERVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tgz.to_vec()))
            .mount(server)
            .await;
    }

    async fn mount_status_only(server: &wiremock::MockServer, status: &str) {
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

    /// Mount a POST mock asserting the service is NEVER contacted.
    async fn mount_post_never(server: &wiremock::MockServer) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(server)
            .await;
    }

    fn lock_integrity(lock: &Value, key: &str) -> String {
        lock["packages"][key]["integrity"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[tokio::test]
    async fn service_success_writes_tgz_and_rewires_lock() {
        let (served, sri) = locally_built_artifact().await;
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, &sri, &served).await;

        let fx = fixture().await;
        let outcome = vendor_service(
            &fx,
            &service_cfg(&server.uri(), VendorSource::Service, false),
        )
        .await;
        let (result, entry, warnings) = expect_done(outcome);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("service vendor must carry a ledger entry");

        let on_disk = tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
            .await
            .unwrap();
        assert_eq!(on_disk, served, "service tgz written byte-for-byte");
        assert_eq!(
            entry.artifact.sha256,
            hex::encode(sha2::Sha256::digest(&served))
        );
        assert_eq!(entry.artifact.size, Some(served.len() as u64));

        let lock = fx.read_lock().await;
        for key in [
            "node_modules/left-pad",
            "node_modules/foo/node_modules/left-pad",
        ] {
            assert_eq!(
                lock_integrity(&lock, key),
                sri,
                "{key}: lock integrity = service sha512"
            );
            assert_eq!(
                lock["packages"][key]["resolved"],
                json!(format!("file:{}", fx.expected_rel_tgz())),
                "{key}: resolved rewired to the vendored tarball"
            );
        }
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_prebuilt_downloaded"),
            "expected a vendor_prebuilt_downloaded advisory, got {warnings:?}"
        );
    }

    /// `service` mode + a downloaded artifact that fails integrity = hard fail,
    /// project byte-untouched (no tgz, lock unchanged).
    #[tokio::test]
    async fn service_integrity_mismatch_service_mode_hard_fails() {
        let (served, _) = locally_built_artifact().await;
        let wrong = sri_sha512(b"not the real tarball");
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, &wrong, &served).await;

        let fx = fixture().await;
        let before = tokio::fs::read(fx.lock_path()).await.unwrap();
        let (result, _entry, _) = expect_done(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            !result.success,
            "integrity mismatch under `service` must fail"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            before,
            "lock must be byte-untouched on a hard fail"
        );
        assert!(
            !fx.root().join(fx.expected_rel_tgz()).exists(),
            "no tarball must be written on a hard fail"
        );
    }

    #[tokio::test]
    async fn service_pending_build_auto_falls_back() {
        let server = wiremock::MockServer::start().await;
        mount_status_only(&server, "pending_build").await;

        let fx = fixture().await;
        let error = crate::vendor::test_support::expect_failure(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// `service` mode + pending_build hard-fails (no fallback).
    #[tokio::test]
    async fn service_pending_build_service_mode_hard_fails() {
        let server = wiremock::MockServer::start().await;
        mount_status_only(&server, "pending_build").await;

        let fx = fixture().await;
        let (result, _, _) = expect_done(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(!result.success);
        assert!(!fx.root().join(fx.expected_rel_tgz()).exists());
    }

    /// `auto` + not_found falls back QUIETLY (the common "not built / free-only"
    /// case must not emit a loud `vendor_prebuilt_*` advisory).
    #[tokio::test]
    async fn service_not_found_auto_falls_back_quietly() {
        let server = wiremock::MockServer::start().await;
        mount_status_only(&server, "not_found").await;

        let fx = fixture().await;
        let error = crate::vendor::test_support::expect_failure(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    #[tokio::test]
    async fn offline_auto_does_not_call_service() {
        let server = wiremock::MockServer::start().await;
        mount_post_never(&server).await;

        let fx = fixture().await;
        let (result, entry, _) = crate::vendor::test_support::expect_failed(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, true),
            )
            .await,
        );
        assert!(!result.success, "{:?}", result.error);
        assert!(entry.is_none());
        // `mount_post_never`'s `.expect(0)` is verified on `server` drop.
    }
    /// `--offline` + `--vendor-source=service` is an irreconcilable request:
    /// refuse loudly, touch nothing, never hit the network.
    #[tokio::test]
    async fn offline_service_mode_refuses() {
        let server = wiremock::MockServer::start().await;
        mount_post_never(&server).await;

        let fx = fixture().await;
        let before = tokio::fs::read(fx.lock_path()).await.unwrap();
        match vendor_service(
            &fx,
            &service_cfg(&server.uri(), VendorSource::Service, true),
        )
        .await
        {
            VendorOutcome::Refused { code, .. } => {
                assert_eq!(code, "vendor_service_offline_conflict");
            }
            other => panic!("expected Refused, got {other:?}"),
        }
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), before);
        assert!(!fx.root().join(fx.expected_rel_tgz()).exists());
    }

    /// `--preserve-state` with a repair-reconstructed (empty-wiring) entry:
    /// the deletion-protecting refusal must be SKIPPED (the fn doc, bun and
    /// pnpm-legacy all promise it — a preserve-state revert deletes
    /// nothing), so the revert completes as a successful no-op with lock and
    /// artifact intact. Dry-run preview included: it must never advertise a
    /// refusal the wet preserve-state run does not hit.
    #[tokio::test]
    async fn empty_wiring_preserve_state_revert_skips_the_deletion_refusal() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.expected_rel_tgz());
        let lock_vendored = tokio::fs::read(fx.lock_path()).await.unwrap();

        for dry_run in [true, false] {
            let outcome = revert_npm_opts(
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
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert!(!outcome.kept_artifact, "preserve-state is not a drift-keep");
            assert!(tgz_path.exists(), "artifact kept");
            assert_eq!(
                tokio::fs::read(fx.lock_path()).await.unwrap(),
                lock_vendored,
                "empty wiring replays nothing"
            );
        }
    }

    // ─────────────── source-flip / outage idempotence ───────────────
    //
    // A re-run whose committed tarball the ledger vouches for reuses it —
    // whichever source (service prebuilt, local pack) built it — so a
    // service outage or its recovery never re-vendors. The shared suite
    // covers the four flips per flavor; the cases below pin the reuse gate's
    // fail-closed edges at the flavor level.

    use crate::vendor::test_support as ts;

    impl ts::FlipFixture for Fixture {
        fn flip_root(&self) -> &Path {
            self.root()
        }
        fn flip_key(&self) -> String {
            self.purl()
        }
        fn flip_uuid(&self) -> String {
            self.record.uuid.clone()
        }
        fn flip_artifact_rel(&self) -> String {
            format!(
                ".socket/vendor/npm/{}/{}",
                self.record.uuid,
                tgz_rel_leaf(&self.name, &self.version)
            )
        }
        fn flip_files(&self) -> Vec<String> {
            vec![PACKAGE_LOCK.to_string()]
        }
    }

    async fn flip_run(fx: &Fixture, cfg: Option<&VendorServiceConfig>) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        crate::vendor::test_support::vendor_npm(
            &fx.purl(),
            &fx.installed(),
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    async fn flip_fixture_v3() -> Fixture {
        fixture().await
    }

    /// v2: the legacy `dependencies` mirror must stay byte-stable too.
    async fn flip_fixture_v2() -> Fixture {
        let mut lock = default_lock();
        lock["lockfileVersion"] = json!(2);
        lock["dependencies"] = json!({
            "foo": {
                "version": "2.0.0",
                "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz",
                "integrity": "sha512-foo==",
                "requires": { "left-pad": "^1.3.0" },
                "dependencies": {
                    "left-pad": { "version": "1.3.0", "resolved": REG_RESOLVED, "integrity": "sha512-orig==" }
                }
            },
            "left-pad": { "version": "1.3.0", "resolved": REG_RESOLVED, "integrity": "sha512-orig==" }
        });
        fixture_with("left-pad", "1.3.0", lock).await
    }

    ts::npm_flip_suite!(flip_suite_v3, Fixture, flip_fixture_v3, flip_run);
    ts::npm_flip_suite!(flip_suite_v2, Fixture, flip_fixture_v2, flip_run);

    async fn service_vendored() -> (Fixture, wiremock::MockServer, Vec<u8>) {
        let (local, _) = locally_built_artifact().await;
        let alt = ts::regzip(&local);
        let server = wiremock::MockServer::start().await;
        ts::mount_granted(&server, UUID, "left-pad-1.3.0.tgz", &alt).await;
        let fx = fixture().await;
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        ts::persist(fx.root(), &fx.purl(), e.unwrap()).await;
        server.reset().await;
        ts::mount_503(&server).await;
        (fx, server, alt)
    }

    async fn assert_not_reused(fx: &Fixture, server: &wiremock::MockServer, alt: &[u8]) {
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let before = fx.read_lock().await;
        ts::expect_failure(flip_run(fx, Some(&cfg)).await);
        assert_eq!(
            fx.read_lock().await,
            before,
            "outage preserves the pinned lock"
        );
        let _ = alt;
    }
    /// F6: a re-gzipped tarball (members intact, bytes changed) with the
    /// ledger untouched fails the sha anchor; today's rebuild heals it.
    #[tokio::test]
    async fn regzipped_tarball_with_untouched_ledger_is_not_reused() {
        let (fx, server, alt) = service_vendored().await;
        let tgz = fx.root().join(fx.expected_rel_tgz());
        let reencoded = ts::regzip_at(&alt, flate2::Compression::best());
        tokio::fs::write(&tgz, &reencoded).await.unwrap();
        assert_not_reused(&fx, &server, &reencoded).await;
    }

    /// Tamper: an UNPATCHED member edited and the tarball re-gzipped, the
    /// ledger sha stale — never reused, never pinned.
    #[tokio::test]
    async fn edited_unpatched_member_with_stale_ledger_sha_is_not_reused() {
        let (fx, server, alt) = service_vendored().await;
        let tgz = fx.root().join(fx.expected_rel_tgz());
        let tampered = {
            let mut members = crate::patch::package::read_archive_bytes_to_map(&alt).unwrap();
            members.insert(
                "package.json".into(),
                b"{\"name\":\"left-pad\",\"evil\":1}".to_vec(),
            );
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            let mut names: Vec<_> = members.keys().cloned().collect();
            names.sort();
            for n in names {
                let data = &members[&n];
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, format!("package/{n}"), data.as_slice())
                    .unwrap();
            }
            b.into_inner().unwrap().finish().unwrap()
        };
        tokio::fs::write(&tgz, &tampered).await.unwrap();
        assert_not_reused(&fx, &server, &alt).await;
    }

    /// F7: a patched member edited AND the ledger sha forged to match fails
    /// the afterHash check.
    #[tokio::test]
    async fn forged_ledger_over_edited_patched_member_is_not_reused() {
        use sha2::Sha256;
        let (fx, server, alt) = service_vendored().await;
        let evil = {
            let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            for (n, data) in [
                (
                    "package/package.json",
                    installed_pkg_json("left-pad", "1.3.0"),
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
        tokio::fs::write(fx.root().join(fx.expected_rel_tgz()), &evil)
            .await
            .unwrap();
        let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
        let e = state.entries.get_mut(&fx.purl()).unwrap();
        e.artifact.sha256 = hex::encode(Sha256::digest(&evil));
        e.artifact.size = Some(evil.len() as u64);
        crate::vendor::state::save_state(fx.root(), &state)
            .await
            .unwrap();
        assert_not_reused(&fx, &server, &alt).await;
    }

    /// Tamper: a symlinked artifact (pointing at verified bytes outside the
    /// uuid dir) is never reused.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_artifact_is_not_reused() {
        let (fx, server, alt) = service_vendored().await;
        let tgz = fx.root().join(fx.expected_rel_tgz());
        let outside = fx.root().join("outside.tgz");
        tokio::fs::write(&outside, &alt).await.unwrap();
        tokio::fs::remove_file(&tgz).await.unwrap();
        std::os::unix::fs::symlink(&outside, &tgz).unwrap();
        assert_not_reused(&fx, &server, &alt).await;
    }

    /// F11 / tamper: a FIFO at the artifact path returns promptly, no reuse.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_artifact_is_not_reused_and_never_wedges() {
        let (fx, server, alt) = service_vendored().await;
        let tgz = fx.root().join(fx.expected_rel_tgz());
        tokio::fs::remove_file(&tgz).await.unwrap();
        let c = std::ffi::CString::new(tgz.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            assert_not_reused(&fx, &server, &alt),
        )
        .await
        .expect("a FIFO must never wedge a vendor re-run");
    }

    /// Tamper: verified bytes under ANOTHER uuid's directory (the ledger
    /// path rewritten to point there) are never reused for this record.
    #[tokio::test]
    async fn artifact_under_a_wrong_uuid_dir_is_not_reused() {
        const OTHER: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        let (fx, server, alt) = service_vendored().await;
        let other_rel = format!(".socket/vendor/npm/{OTHER}/left-pad-1.3.0.tgz");
        tokio::fs::create_dir_all(fx.root().join(&other_rel).parent().unwrap())
            .await
            .unwrap();
        tokio::fs::rename(
            fx.root().join(fx.expected_rel_tgz()),
            fx.root().join(&other_rel),
        )
        .await
        .unwrap();
        let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
        state.entries.get_mut(&fx.purl()).unwrap().artifact.path = other_rel.clone();
        crate::vendor::state::save_state(fx.root(), &state)
            .await
            .unwrap();
        assert_not_reused(&fx, &server, &alt).await;
        assert_eq!(
            tokio::fs::read(fx.root().join(&other_rel)).await.unwrap(),
            alt,
            "the other uuid's artifact is left alone"
        );
    }

    #[tokio::test]
    async fn missing_ledger_keeps_todays_repin() {
        let (fx, server, alt) = service_vendored().await;
        tokio::fs::remove_file(fx.root().join(".socket/vendor/state.json"))
            .await
            .unwrap();
        assert_not_reused(&fx, &server, &alt).await;
    }

    /// F9: a new record uuid acquires under the new uuid dir.
    #[tokio::test]
    async fn new_record_uuid_acquires_under_the_new_uuid_dir() {
        const NEXT: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        let (mut fx, server, alt) = service_vendored().await;
        fx.record.uuid = NEXT.to_string();
        server.reset().await;
        crate::vendor::test_support::mount_granted(&server, NEXT, "left-pad-1.3.0.tgz", &alt).await;
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        let e = e.expect("a new uuid re-wires");
        assert_eq!(
            e.artifact.path,
            format!(".socket/vendor/npm/{NEXT}/left-pad-1.3.0.tgz")
        );
        assert_eq!(
            tokio::fs::read(
                fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"))
            )
            .await
            .unwrap(),
            alt,
            "the old uuid's artifact is untouched"
        );
    }

    /// F10: a lock reset to the registry resolution (a relock / hand
    /// revert) with the tarball + ledger intact is re-pinned to the
    /// COMMITTED bytes — no request, the service SRI kept.
    #[tokio::test]
    async fn relocked_lock_is_repinned_to_the_committed_bytes_without_network() {
        let (fx, server, alt) = service_vendored().await;
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, w) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_some(), "the lock was re-wired (Applied)");
        assert!(
            w.iter().all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{w:?}"
        );
        let lock = fx.read_lock().await;
        assert_eq!(
            lock_integrity(&lock, "node_modules/left-pad"),
            ts::sri(&alt)
        );
        assert_eq!(
            lock_integrity(&lock, "node_modules/foo/node_modules/left-pad"),
            ts::sri(&alt)
        );
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
                .await
                .unwrap(),
            alt
        );
        assert_eq!(ts::request_count(&server).await, 0);
    }

    /// A fixture whose patch also rewrites `package/package.json` (adds a
    /// `wow` dependency).
    async fn pkg_json_patch_fixture() -> Fixture {
        let mut fx = fixture().await;
        let before = installed_pkg_json("left-pad", "1.3.0");
        let after: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","dependencies":{"wow":"^1.0.0"}}"#;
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

    async fn pkg_json_patch_service_vendored() -> (Fixture, wiremock::MockServer, Vec<u8>) {
        let probe = pkg_json_patch_fixture().await;
        let _ = expect_done(flip_run(&probe, None).await);
        let local = tokio::fs::read(probe.root().join(probe.expected_rel_tgz()))
            .await
            .unwrap();
        let alt = ts::regzip(&local);
        let server = wiremock::MockServer::start().await;
        ts::mount_granted(&server, UUID, "left-pad-1.3.0.tgz", &alt).await;
        let fx = pkg_json_patch_fixture().await;
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        ts::persist(fx.root(), &fx.purl(), e.unwrap()).await;
        let lock1 = tokio::fs::read(fx.lock_path()).await.unwrap();
        assert_eq!(
            fx.read_lock().await["packages"]["node_modules/left-pad"]["dependencies"],
            json!({ "wow": "^1.0.0" })
        );
        server.reset().await;
        ts::mount_503(&server).await;
        (fx, server, lock1)
    }

    /// F10 + F12: a relock (registry dependency map) re-pinned from the
    /// reused bytes recomputes the dependency mirror from THEIR patched
    /// package.json — not the registry's map — with no request.
    #[tokio::test]
    async fn relock_with_pkg_json_patch_recomputes_deps_from_reused_bytes() {
        let (fx, server, lock1) = pkg_json_patch_service_vendored().await;
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, w) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_some(), "the relocked lock is re-wired");
        assert!(!ts::has_warning(&w, "vendor_prebuilt_unavailable"), "{w:?}");
        assert_eq!(
            fx.read_lock().await["packages"]["node_modules/left-pad"]["dependencies"],
            json!({ "wow": "^1.0.0" })
        );
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), lock1);
        assert_eq!(ts::request_count(&server).await, 0);
    }

    /// A wiring failure after a reuse (the relocked lock's staged write
    /// fails) must never unstage the uuid dir: it holds the committed
    /// tarball the live ledger entry still names.
    #[cfg(unix)]
    #[tokio::test]
    async fn wiring_failure_after_reuse_keeps_the_committed_tarball() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores the read-only dir
        }
        let (fx, server, alt) = service_vendored().await;
        tokio::fs::write(fx.lock_path(), &fx.lock_bytes)
            .await
            .unwrap();
        std::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let outcome = flip_run(&fx, Some(&cfg)).await;
        std::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let (r, e, _) = expect_done(outcome);
        assert!(!r.success, "the lock write must fail");
        assert!(e.is_none());
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.expected_rel_tgz()))
                .await
                .unwrap(),
            alt,
            "the committed tarball the ledger names survives"
        );
        assert_eq!(
            tokio::fs::read(fx.lock_path()).await.unwrap(),
            fx.lock_bytes,
            "lock untouched"
        );
    }

    /// Dry run and real run agree for an in-sync package under
    /// `service` + `--offline`: the real run reuses (already_vendored), so
    /// the dry run must not predict the offline refusal.
    #[tokio::test]
    async fn dry_run_agrees_with_real_run_under_service_offline_in_sync() {
        let (fx, server, alt) = service_vendored().await;
        let before = ts::snapshot(&fx).await;
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, true);
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        for dry_run in [true, false] {
            let outcome = crate::vendor::test_support::vendor_npm(
                &fx.purl(),
                &fx.installed(),
                fx.root(),
                &fx.record,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                Some(&cfg),
            )
            .await;
            let (r, e, _) = expect_done(outcome);
            assert!(r.success, "dry_run={dry_run}: {:?}", r.error);
            assert!(e.is_none(), "dry_run={dry_run}");
            assert_eq!(ts::snapshot(&fx).await, before, "dry_run={dry_run}");
        }
        assert_eq!(before[0].1.as_deref(), Some(alt.as_slice()));
        assert_eq!(ts::request_count(&server).await, 0);
        // A reuse miss (tarball gone) keeps the refusal in the dry run.
        tokio::fs::remove_file(fx.root().join(fx.expected_rel_tgz()))
            .await
            .unwrap();
        let outcome = crate::vendor::test_support::vendor_npm(
            &fx.purl(),
            &fx.installed(),
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            true,
            false,
            Some(&cfg),
        )
        .await;
        assert!(
            matches!(outcome, VendorOutcome::Refused { code, .. } if code == "vendor_service_offline_conflict"),
            "{outcome:?}"
        );
    }

    /// F12: a patch that rewrites package.json — the reused pack's parsed
    /// manifest equals the fresh one, so the dependency mirror (and the
    /// whole lock) stays byte-identical across a flip.
    #[tokio::test]
    async fn package_json_patch_reuse_keeps_the_dependency_mirror() {
        let (fx, server, lock1) = pkg_json_patch_service_vendored().await;
        let cfg = ts::service_cfg(&server.uri(), VendorSource::Service, false);
        let (r, e, _) = expect_done(flip_run(&fx, Some(&cfg)).await);
        assert!(r.success, "{:?}", r.error);
        assert!(e.is_none());
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), lock1);
        assert_eq!(ts::request_count(&server).await, 0);
    }

    #[tokio::test]
    async fn service_integrity_mismatch_auto_hard_fails() {
        let (served, _) = locally_built_artifact().await;
        let wrong = sri_sha512(b"not the real tarball");
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, &wrong, &served).await;
        let fx = fixture().await;
        let before = tokio::fs::read(fx.lock_path()).await.unwrap();
        let (result, entry, _) = expect_done(
            vendor_service(
                &fx,
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await,
        );
        assert!(
            !result.success,
            "tampered bytes must not fall back to a build"
        );
        assert!(entry.is_none());
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("integrity")),
            "{:?}",
            result.error
        );
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), before);
        assert!(!fx.root().join(fx.expected_rel_tgz()).exists());
    }

    /// `--vendor-source=service` with no configured client must fail
    /// closed, never quietly build locally.
    #[tokio::test]
    async fn service_mode_without_client_refuses() {
        let fx = fixture().await;
        let before = tokio::fs::read(fx.lock_path()).await.unwrap();
        let mut cfg = service_cfg("http://127.0.0.1:1", VendorSource::Service, false);
        cfg.client = None;
        match vendor_service(&fx, &cfg).await {
            VendorOutcome::Refused { code, .. } => assert_eq!(code, "vendor_prebuilt_required"),
            other => panic!("service mode without a client built locally: {other:?}"),
        }
        assert_eq!(tokio::fs::read(fx.lock_path()).await.unwrap(), before);
        assert!(!fx.root().join(fx.expected_rel_tgz()).exists());
    }

    // ── download-plan pre-flight parity ───────────────────────────────────

    /// `(the plan's verdict, the loop's own outcome)` for the fixture's
    /// package — the pre-flight first, since a successful vendor rewrites
    /// the lock it would then read.
    async fn preflight_then_vendor(
        fx: &Fixture,
    ) -> (Result<(), &'static str>, Result<(), &'static str>) {
        let planned = preflight_packages(fx.root(), &[(&fx.purl(), &fx.record)])
            .await
            .remove(0);
        let looped = match fx.vendor(false).await {
            VendorOutcome::Refused { code, .. } => Err(code),
            VendorOutcome::Done { .. } => Ok(()),
        };
        (planned, looped)
    }

    /// The vendor loop's download plan gates each package with this
    /// backend's own pre-flight (`preflight_packages`): the lock selected,
    /// parsed and version-gated once, then the rewritable-instance scan per
    /// package. Same code wherever the loop refuses, admitted wherever it
    /// vendors.
    #[tokio::test]
    async fn preflight_agrees_with_the_loop_on_every_pre_service_refusal() {
        let (planned, looped) = preflight_then_vendor(&fixture().await).await;
        assert_eq!(
            (planned, looped),
            (Ok(()), Ok(())),
            "the plain fixture vendors"
        );

        let workspace_member = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "fixture", "version": "1.0.0" },
                "packages/left-pad": { "name": "left-pad", "version": "1.3.0" }
            }
        });
        let v1 = json!({
            "name": "fixture",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "left-pad": { "version": "1.3.0", "resolved": REG_RESOLVED, "integrity": "sha512-orig==" }
            }
        });
        let mut absent = default_lock();
        absent["packages"]["node_modules/left-pad"]["version"] = json!("1.2.0");
        absent["packages"]["node_modules/foo/node_modules/left-pad"]["version"] = json!("1.2.0");
        let cases = [
            (
                "workspace member",
                workspace_member,
                "vendor_workspace_member",
            ),
            (
                "lockfileVersion 1",
                v1,
                "vendor_lockfile_version_unsupported",
            ),
            ("absent entry", absent, "vendor_lock_entry_not_found"),
        ];
        for (label, lock, code) in cases {
            let (planned, looped) =
                preflight_then_vendor(&fixture_with("left-pad", "1.3.0", lock).await).await;
            assert_eq!(looped, Err(code), "{label}: the loop's own refusal");
            assert_eq!(
                planned, looped,
                "{label}: the plan must refuse as the loop does"
            );
        }

        let fx = fixture().await;
        tokio::fs::write(fx.lock_path(), b"{ definitely: not json")
            .await
            .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_lockfile_version_unsupported"));
        assert_eq!(planned, looped, "an unparseable lock");

        let fx = fixture().await;
        tokio::fs::remove_file(fx.lock_path()).await.unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_lockfile_missing"));
        assert_eq!(planned, looped, "a missing lock");
    }

    #[tokio::test]
    async fn preflight_leaves_post_service_gates_to_the_loop() {
        let fx = fixture().await;
        tokio::fs::write(
            fx.installed().join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0","bundleDependencies":["dep"]}"#,
        )
        .await
        .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(planned, Ok(()), "the plan cannot see a staged-copy gate");
        assert_eq!(looped, Ok(()));
    }

    /// #969: a project lock with a direct `left-pad` and a transitive
    /// `is-number` (via `to-regex-range`), plus a workspace that declares
    /// `is-number` with its own nested copy.
    async fn allow_file_project(npmrc: Option<&str>) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        let home = tmp.path().join("home");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::create_dir_all(&home).await.unwrap();
        let lock = json!({
            "name": "t",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "t",
                    "workspaces": ["ws/a"],
                    "dependencies": {"to-regex-range": "5.0.1", "left-pad": "1.3.0"}
                },
                "ws/a": {"name": "a", "dependencies": {"is-number": "6.0.0"}},
                "node_modules/a": {"resolved": "ws/a", "link": true},
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
                },
                "node_modules/to-regex-range": {
                    "version": "5.0.1",
                    "resolved": "https://registry.npmjs.org/to-regex-range/-/to-regex-range-5.0.1.tgz",
                    "dependencies": {"is-number": "^7.0.0"}
                },
                "node_modules/is-number": {
                    "version": "7.0.0",
                    "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"
                },
                "ws/a/node_modules/is-number": {
                    "version": "6.0.0",
                    "resolved": "https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz"
                }
            }
        });
        tokio::fs::write(
            root.join(PACKAGE_LOCK),
            serde_json::to_vec_pretty(&lock).unwrap(),
        )
        .await
        .unwrap();
        if let Some(npmrc) = npmrc {
            tokio::fs::write(root.join(".npmrc"), npmrc).await.unwrap();
        }
        (tmp, home)
    }

    fn allow_file_env(
        home: &Path,
        extra: &[(&str, &str)],
    ) -> crate::patch::redirect::npmrc::NpmConfigEnv {
        let mut vars = vec![("HOME".to_string(), home.display().to_string())];
        vars.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        crate::patch::redirect::npmrc::NpmConfigEnv::from_parts(vars, None, false)
    }

    /// #969: npm >= 11.14 refuses a vendored `file:` tarball under
    /// `allow-file=root` when the copy is transitive, and under
    /// `allow-file=none` always; the default `all` (or no setting) admits it.
    #[tokio::test]
    async fn allow_file_refusal_follows_npms_root_rule() {
        let (tmp, home) = allow_file_project(Some("allow-file=root\n")).await;
        let root = tmp.path().join("proj");
        let env = allow_file_env(&home, &[]);
        // Transitive (pulled in by to-regex-range): refused, remedy named.
        let detail = allow_file_refusal_with(&root, "is-number", "7.0.0", &env)
            .await
            .expect("transitive copy is refused under allow-file=root");
        assert!(detail.contains("EALLOWFILE"), "{detail}");
        assert!(detail.contains("`node_modules/is-number`"), "{detail}");
        assert!(
            detail.contains("project .npmrc (`allow-file=root`)"),
            "{detail}"
        );
        assert!(detail.contains("npm ci --allow-file=all"), "{detail}");
        // Direct root dependency and a workspace's own nested dependency:
        // both are "root" to npm.
        assert_eq!(
            allow_file_refusal_with(&root, "left-pad", "1.3.0", &env).await,
            None
        );
        assert_eq!(
            allow_file_refusal_with(&root, "is-number", "6.0.0", &env).await,
            None
        );

        // `none` refuses even the direct dependency.
        let (tmp, home) = allow_file_project(Some("allow-file=none\n")).await;
        let root = tmp.path().join("proj");
        let detail =
            allow_file_refusal_with(&root, "left-pad", "1.3.0", &allow_file_env(&home, &[]))
                .await
                .expect("allow-file=none refuses every file: dependency");
        assert!(
            detail.contains("refuses every `file:` dependency"),
            "{detail}"
        );

        // Default / explicit `all`: nothing to say.
        for npmrc in [None, Some("allow-file=all\n"), Some("allow-remote=none\n")] {
            let (tmp, home) = allow_file_project(npmrc).await;
            let root = tmp.path().join("proj");
            assert_eq!(
                allow_file_refusal_with(&root, "is-number", "7.0.0", &allow_file_env(&home, &[]))
                    .await,
                None,
                "{npmrc:?}"
            );
        }
    }

    /// #969: every npm config layer counts, in npm's precedence order — the
    /// env var beats the project file, which beats the user config.
    #[tokio::test]
    async fn allow_file_refusal_reads_every_npm_config_layer() {
        let (tmp, home) = allow_file_project(None).await;
        let root = tmp.path().join("proj");
        let detail = allow_file_refusal_with(
            &root,
            "is-number",
            "7.0.0",
            &allow_file_env(&home, &[("npm_config_allow_file", "root")]),
        )
        .await
        .expect("env layer refuses");
        assert!(detail.contains("npm_config_allow_file=root"), "{detail}");
        assert!(detail.contains("unset npm_config_allow_file"), "{detail}");

        tokio::fs::write(home.join(".npmrc"), "allow-file=none\n")
            .await
            .unwrap();
        let detail =
            allow_file_refusal_with(&root, "left-pad", "1.3.0", &allow_file_env(&home, &[]))
                .await
                .expect("user layer refuses");
        assert!(detail.contains("the user npm config"), "{detail}");
        // A project `allow-file=all` outranks the user config…
        tokio::fs::write(root.join(".npmrc"), "allow-file=all\n")
            .await
            .unwrap();
        assert_eq!(
            allow_file_refusal_with(&root, "left-pad", "1.3.0", &allow_file_env(&home, &[])).await,
            None
        );
        // …and an env `all` outranks a project `none`.
        tokio::fs::write(root.join(".npmrc"), "allow-file=none\n")
            .await
            .unwrap();
        assert_eq!(
            allow_file_refusal_with(
                &root,
                "left-pad",
                "1.3.0",
                &allow_file_env(&home, &[("npm_config_allow_file", "all")])
            )
            .await,
            None
        );
    }
}
