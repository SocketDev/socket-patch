//! npm-family lockfiles: `package-lock.json` / `npm-shrinkwrap.json` (the
//! reference extractor) and pnpm (`pnpm-lock.yaml` in every lockfile
//! generation, pnpm <= 2's `shrinkwrap.yaml`, Rush's pnpm locks — see
//! [`extract_pnpm`]).
//!
//! ## package-lock.json / npm-shrinkwrap.json
//!
//! BOTH locks are read when both exist: the hosted rewriter
//! (`patch::redirect::rewrite_npm_lock`) rewrites every present npm lock (npm
//! 12 reifies from `package-lock.json` beside a committed shrinkwrap), so
//! either may carry the wiring. Each lock's entries come from the lock
//! inventory's own walk ([`npm_install_entries`]), one of two entry trees:
//!
//! * `packages` (lockfileVersion 2/3): keys containing `node_modules/`; the
//!   package is the entry's `name` field when present (npm writes it for
//!   aliases — the key is then the ALIAS) else the key's trailing path, and
//!   the version is the entry's `version`. `""` (the root) and bare keys
//!   (workspace members — source dirs) are skipped, as are `link: true`
//!   entries and `inBundle: true` entries a dependency bundles (a root
//!   bundle installs from the lock, #1618): npm installs those from elsewhere, so a
//!   Socket URL written there wires nothing (the rewriters refuse them too).
//!   A bundled entry is still an install of its `name@version`, unpacked
//!   unpatched from the parent's tarball, so it CONTESTS a ref for the same
//!   version in either npm lock ([`push_uncontested`]) and in any other lock.
//! * `dependencies` (lockfileVersion 1 ONLY): keyed by name, recursive
//!   through nested `dependencies`; `bundled: true` skipped for the same
//!   reason as `inBundle`. A v2 lock's `dependencies` is a legacy mirror
//!   that npm 7+ never reads when `packages` exists, so it is ignored there
//!   — a stale mirror entry must not outvote the `packages` entry npm
//!   installs.
//!
//! Entries npm installs from somewhere other than their `resolved` — a git /
//! url / `file:` spec, or a dependency's own npm-shrinkwrap.json (an entry
//! beneath a `hasShrinkwrap: true` package, #753) — are never attested and
//! contest every ref for the same `name@version`
//! ([`drop_non_registry_installs`]).
//!
//! An entry is a ref when its `resolved` is
//!
//! * a Socket-HOSTED url ([`DiscoverCtx::hosted_uuid`]) → [`WiringMode::Hosted`].
//!   The hosted rewriter ALWAYS writes the patched tarball's `integrity`
//!   (`sha512-…` SRI; it refuses deps without one), so `integrity_required`
//!   is set and a pin-less hosted entry cannot use the lockfile basis;
//! * a root-anchored `file:.socket/vendor/npm/<uuid>/<leaf>.tgz`
//!   ([`vendor_ref`]) → [`WiringMode::Vendored`]. The vendored backend
//!   (`vendor::npm_lock`) names the tarball `[@scope/]<name>-<version>.tgz`
//!   after the entry it rewires, so a leaf naming a DIFFERENT package than
//!   the entry is not Socket-written and is diagnosed, not trusted.
//!
//! A ref of a package the project patches itself with npm's native `npm
//! patch` (#711: a root `patchedDependencies` key, or a `patched` record in
//! either npm lock) stays a ref but is marked
//! [`UnattestedKind::UserPatchedDependency`] ([`push_uncontested`]), by the
//! hosted rewriter's own gate ([`NpmUserPatches`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{
    npm_purl, npm_vendored_tarball_names, parse_json, vendor_ref, CopyTarget, DiscoverCtx,
    Discovery, LocateOpts, Located, PatchedRef, TreePart, UnattestedKind, UnwiredCopy, VendorRef,
    WiringMode, DIAG_LOCKFILE_UNPARSEABLE, DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE,
};
use crate::constants::npm_family::{NPM_LOCKS, PNPM_LOCK, PNPM_SHRINKWRAP_LEGACY};
use crate::formats::pnpm::plan::governing_pnpm_lock;
use crate::formats::pnpm::{
    classify_pnpm_key, entry_bundled, entry_field, pnpm_registry_key, Bundled, OverrideSource,
    PnpmDocument, PnpmKey, PnpmLock, PnpmPackage,
};
use crate::formats::text::strip_bom;
use crate::patch::redirect::NpmUserPatches;
use crate::utils::digest::is_sri_pin;
use crate::utils::pnpm_workspace::PNPM_WORKSPACE;
use crate::vendor::lock_inventory::pnpm::{is_rush, rush_lock_rels};
use crate::vendor::lock_inventory::{
    npm_install_entries, npm_lock_legacy_mirror_nodes, LockIntegrity, NpmLockNode,
};
use crate::vendor::npm_origin::{
    npm_link_source_identity, npm_non_registry_sources, npm_shrinkwrapped_entries, NpmOverrides,
};

/// The manifest a pnpm project declares `pnpm.overrides` in.
const PNPM_MANIFEST: &str = "package.json";

/// How the diagnostic of a vendored pnpm entry whose override the project
/// does not declare starts, after the lock's name
/// ([`confirm_pnpm_overrides`]); [`Discovery::pnpm_override_undeclared`]
/// finds the diagnostic by it.
pub(crate) const PNPM_OVERRIDE_UNDECLARED: &str = "the lock records the override";

/// What the diagnostic of a vendored pnpm entry that records no tarball
/// says of it ([`pnpm_entry_ref`]);
/// [`Discovery::pnpm_tarball_dropped`] finds the diagnostic by it.
pub(crate) const PNPM_TARBALL_DROPPED: &str = "records no tarball for it";

/// What a diagnostic calls a `resolution:` map the lock grammar refuses.
const PNPM_MAP_NOT_FLAT: &str = "a resolution that is not a flat pnpm resolution map";

/// What only the diagnostic of a withheld vendored pnpm entry says of such
/// a map ([`pnpm_unread_entry`]); [`Discovery::pnpm_resolution_unread`]
/// finds the diagnostic by it.
pub(crate) const PNPM_RESOLUTION_UNREAD: &str = "what pnpm installs from the entry is not known";

/// How the diagnostic of a hosted pnpm pin whose registry route the
/// workspace file does not declare starts, after the lock's name
/// ([`confirm_pnpm_routes`]).
pub(crate) const PNPM_ROUTE_UNDECLARED: &str = "the lock routes";

pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    let mut locks: Vec<NpmLockRefs> = Vec::new();
    let mut twin_present = false;
    // The root manifest: its `overrides` (#490) and the packages the
    // project patches itself (`patchedDependencies`, #711).
    let manifest = ctx.read_advisory_text("package.json").await;
    let mut user_patches = NpmUserPatches::from_manifest(manifest.as_deref());
    for lock in NPM_LOCKS {
        if let Some(read) =
            extract_package_lock(ctx, lock, manifest.as_deref(), &mut user_patches, out).await
        {
            locks.push(read);
        } else if lock == NPM_LOCKS[1] {
            // Present but unreadable / unparseable (already diagnosed):
            // npm 12 cannot install from it either, but the shrinkwrap-only
            // detail must not claim it is missing.
            twin_present = ctx.exists(lock).await;
        }
    }
    push_uncontested(locks, twin_present, &user_patches, out);
    if let Some(why) = npm_lock_turned_off(ctx).await {
        for lock in NPM_LOCKS {
            out.unpin_lock_not_read(lock, &why);
            out.unattest_vendored_not_read(lock, &why, |_| false);
        }
    }
    extract_pnpm(ctx, out).await;
}

/// What the project `.npmrc` does when it turns npm's lock off: a top-level
/// `package-lock` (or its deprecated alias `shrinkwrap`) that npm reads as
/// false. `npm install` then ignores `package-lock.json` and
/// `npm-shrinkwrap.json` alike and resolves every dependency from the
/// registry, while `npm ci` still installs from the lock (measured on npm
/// 11.19.1: `false` and `null` turn it off, quoted or not; `0`, `False`,
/// `no` and an empty value do not). Which command a build runs is not in
/// the files, so the lock's pins prove nothing on their own. A value npm
/// expands from the environment (`${VAR}`) may be either, and counts as
/// off. Only the project's own `.npmrc` is read, as for pnpm
/// ([`crate::utils::pnpm_workspace::lockfile_disabled`]).
async fn npm_lock_turned_off(ctx: &DiscoverCtx<'_>) -> Option<String> {
    let npmrc = ctx.read_advisory_text(".npmrc").await?;
    let setting = ["package-lock", "shrinkwrap"].into_iter().find_map(|key| {
        let value = crate::patch::redirect::npmrc::npmrc_top_level_value(&npmrc, key)?;
        let value = value.trim();
        (matches!(value, "false" | "null" | "undefined") || value.contains("${"))
            .then(|| format!("`{key}={value}` in .npmrc"))
    })?;
    Some(format!(
        "{setting} makes `npm install` ignore the lock and resolve every dependency from the \
         registry (only `npm ci` still installs from it)"
    ))
}

/// What one parsed npm lock wires, plus the packages it resolves ELSEWHERE
/// (an entry whose `resolved` is not a Socket reference), the packages it
/// installs BUNDLED (each purl → the first such entry's lock location) and
/// every `name@version` it has any entry for, at any path. `ref_locations`
/// names the lock entry each ref was read from (purl, location).
struct NpmLockRefs {
    file: &'static str,
    refs: Vec<PatchedRef>,
    ref_locations: Vec<(String, String)>,
    unwired: BTreeMap<String, String>,
    bundled: BTreeMap<String, String>,
    mentioned: BTreeSet<String>,
}

impl NpmLockRefs {
    /// Remember that this lock has an entry for `name@version`. An entry
    /// without a version vouches for no version.
    fn mention(&mut self, name: &str, version: Option<&str>) {
        if let Some(purl) = version.and_then(|v| npm_purl(name, v)) {
            self.mentioned.insert(purl);
        }
    }

    /// Whether this lock has an entry for exactly `purl`'s `name@version`.
    fn mentions(&self, purl: &str) -> bool {
        self.mentioned.contains(purl)
    }
}

/// Push every ref no OTHER npm lock contests. npm <= 11 installs from
/// npm-shrinkwrap.json when both exist; npm 12 never reads the shrinkwrap,
/// writes a package-lock.json (from the registry) beside it and installs from
/// THAT (verified against real npm 12.0.0 / 12.1.0). A package one lock wires to a Socket patch while the
/// other resolves it only elsewhere (the registry) is therefore installed
/// patched by some npm majors and unpatched by others — not decidable from
/// the files, so it is diagnosed and not attested (the same call as the v2
/// legacy mirror: a lock section some npm reads must not attest bytes
/// another npm installs). A lock with NO entry for the ref's
/// `name@version` contests it too (#798): npm re-resolves a missing entry
/// from the registry (npm 12 with a stale package-lock.json twin, npm <= 11
/// with a stale shrinkwrap). An entry for another version holds only while
/// that version still satisfies `package.json`, which the lock alone cannot
/// tell, so a lock holding the package only at other versions (at any
/// path) contests it as well. Twins the rewriters keep in sync share their
/// `name@version` set and contest nothing. Two
/// locks wiring DIFFERENT patches are both emitted (the CLI's
/// `wiring_conflict` gate).
///
/// A bundled copy of the ref's `name@version` in either lock contests it
/// too, the same lock included (#325): the rewired entry and the bundled
/// copy install side by side, and the bundled one stays unpatched. So does
/// another entry of the ref's OWN lock that resolves the same
/// `name@version` elsewhere (#588 — e.g. a workspace member added after
/// the rewire, then `npm install`): npm installs every entry, and that one
/// fetches the unpatched registry bytes.
///
/// A ref in a lone `npm-shrinkwrap.json` (no usable package-lock.json
/// twin) is pushed but marked [`UnattestedKind::NpmShrinkwrapOnly`] (#899):
/// npm 12 never reads the shrinkwrap and installs from the registry
/// instead. `twin_present`: a package-lock.json exists but could not be
/// read or parsed (the detail says so instead of calling it missing).
///
/// A pushed ref of a package the project patches itself with npm's native
/// `npm patch` (`user_patches`, #711) is marked
/// [`UnattestedKind::UserPatchedDependency`]: npm applies the user's diff on
/// top of whatever tarball the lock names, so the bytes it installs are
/// neither the original nor the Socket patch, and the hosted rewriter
/// refuses the package. The ref stays (a pre-#711 hosted pin is still
/// wiring that `rollback` must unwind).
fn push_uncontested(
    locks: Vec<NpmLockRefs>,
    twin_present: bool,
    user_patches: &NpmUserPatches,
    out: &mut Discovery,
) {
    let wired: Vec<BTreeSet<String>> = locks
        .iter()
        .map(|l| l.refs.iter().map(|r| r.purl.clone()).collect())
        .collect();
    for (i, lock) in locks.iter().enumerate() {
        for r in &lock.refs {
            // A bundled copy of the same `name@version` in EITHER lock of the
            // pair: npm unpacks it from the parent's tarball, so it installs
            // unpatched beside the rewired entry whichever lock npm reads.
            let bundled_in = locks
                .iter()
                .find_map(|l| l.bundled.get(&r.purl).map(|loc| (l.file, loc)));
            if let Some((bundle_file, location)) = bundled_in {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    lock.file,
                    format!(
                        "{}: {} is wired to Socket patch {} but {bundle_file} also installs a \
                         bundled copy of it at {location:?} (npm unpacks bundled \
                         dependencies from the parent package's tarball, so no rewire \
                         reaches it and that copy stays unpatched); the patch is not \
                         attested while the build ships unpatched bytes of this version",
                        lock.file, r.purl, r.uuid,
                    ),
                );
                // Still the hosted rewriter's own output for exactly this
                // version, so rollback / remove / the takeover unwind it.
                out.shadow(r.clone());
                continue;
            }
            if let Some(location) = lock.unwired.get(&r.purl) {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    lock.file,
                    format!(
                        "{}: {} is wired to Socket patch {} but another entry of the same \
                         lock, {location:?}, still resolves that version elsewhere; npm \
                         installs both, so that copy stays unpatched and the patch is not \
                         attested — re-run `socket-patch vendor` / `scan --mode hosted` to \
                         rewire every copy",
                        lock.file, r.purl, r.uuid,
                    ),
                );
                out.withhold_rewirable(r.clone());
                continue;
            }
            let contested_by = locks.iter().enumerate().find(|(j, other)| {
                *j != i && other.unwired.contains_key(&r.purl) && !wired[*j].contains(&r.purl)
            });
            if let Some((_, other)) = contested_by {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    lock.file,
                    format!(
                        "{}: {} is wired to Socket patch {} but {} resolves it elsewhere — \
                         npm <= 11 installs from {}, npm >= 12 from {}, so whether the \
                         patched bytes install depends on the npm version; rewire both \
                         locks (re-run `socket-patch vendor` / `scan --mode hosted`) to \
                         attest it",
                        lock.file, r.purl, r.uuid, other.file, NPM_LOCKS[0], NPM_LOCKS[1],
                    ),
                );
                out.withhold_rewirable(r.clone());
            } else if let Some(other) = locks
                .iter()
                .enumerate()
                .find(|(j, other)| *j != i && !other.mentions(&r.purl))
                .map(|(_, other)| other)
            {
                out.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    lock.file,
                    format!(
                        "{}: {} is wired to Socket patch {} but {} has no entry for the \
                         package at that version, so npm can re-resolve it from the registry \
                         when it installs from that lock — npm <= 11 installs from {}, npm >= 12 from {}, so \
                         whether the patched bytes install depends on the npm version; \
                         rewire both locks (re-run `socket-patch vendor` / `scan --mode \
                         hosted`) to attest it",
                        lock.file, r.purl, r.uuid, other.file, NPM_LOCKS[0], NPM_LOCKS[1],
                    ),
                );
                out.withhold_rewirable(r.clone());
            } else {
                if locks.len() == 1 && lock.file == NPM_LOCKS[0] {
                    // A shrinkwrap with no package-lock.json twin (#899):
                    // npm 12 no longer reads npm-shrinkwrap.json at all — it
                    // resolves the tree fresh from the registry and writes
                    // its own package-lock.json — so the wiring reaches npm
                    // <= 11 only. The ref stays (rollback, remove and list
                    // still manage it); VEX omits it.
                    let detail = if twin_present {
                        format!(
                            "its {} twin cannot be read or parsed — npm >= 12 never reads \
                             {}, so only npm <= 11 installs the patched bytes; repair {} \
                             (e.g. `npm install --package-lock-only`) and re-run the scan \
                             (`scan --mode hosted` / `scan --mode vendored`)",
                            NPM_LOCKS[1], NPM_LOCKS[0], NPM_LOCKS[1],
                        )
                    } else {
                        format!(
                            "{} has no {} twin — npm >= 12 never reads {}, resolves the \
                             package from the registry and writes a fresh {}, so only npm \
                             <= 11 installs the patched bytes; rename the lock to {} (or \
                             commit a copy under that name) and re-run the scan (`scan \
                             --mode hosted` / `scan --mode vendored`)",
                            lock.file, NPM_LOCKS[1], NPM_LOCKS[0], NPM_LOCKS[1], NPM_LOCKS[1],
                        )
                    };
                    out.unattested(
                        &r.purl,
                        &r.uuid,
                        lock.file,
                        detail,
                        UnattestedKind::NpmShrinkwrapOnly,
                    );
                }
                mark_user_patched(
                    user_patches,
                    r,
                    "a patch the project applies with npm's native `npm patch` on top of \
                     whatever tarball the lock names, so npm installs bytes that are neither \
                     the original nor the Socket patch (or fails `EPATCHFAILED`), and hosted \
                     mode leaves the package alone",
                    out,
                );
                out.push(r.clone());
            }
        }
    }
}

/// Why the project counts as patching `r`'s package itself
/// ([`NpmUserPatches::source`], the hosted rewriters' #711 / #367 gate),
/// read against no target: unlike for that gate, a `patchedDependencies`
/// key naming `r`'s own tarball (its hosted URL or vendored tarball) counts
/// too, since the user's diff is then applied on top of the Socket bytes
/// and the install never runs the Socket patch alone. The flag is set when
/// only such a key matches (the gate, read against `r`'s target, finds
/// none). A ref with neither a url nor a vendored tarball is matched by its
/// `name@version`.
fn user_patch_source(user_patches: &NpmUserPatches, r: &PatchedRef) -> Option<(String, bool)> {
    let (name, version) = crate::utils::purl::purl_name_version(&r.purl)?;
    let source = user_patches.source(name, version, "")?;
    let target = r
        .url
        .as_deref()
        .or(r.artifact_rel.as_deref())
        .unwrap_or_default();
    let on_pin = !target.is_empty() && user_patches.source(name, version, target).is_none();
    Some((source, on_pin))
}

/// Mark the npm or Bun ref `r` [`UnattestedKind::UserPatchedDependency`]
/// when the project patches its package itself ([`user_patch_source`]).
/// `how` completes the detail after the key or record it names, unless the
/// key names `r`'s own tarball (a patch made on top of the pin). The mark
/// is an [`UnwiredCopy`] for exactly `r`, so it lands only if `r` survives
/// every contest: a ref another lock drops carries no stale reason.
pub(super) fn mark_user_patched(
    user_patches: &NpmUserPatches,
    r: &PatchedRef,
    how: &str,
    out: &mut Discovery,
) {
    let Some((source, on_pin)) = user_patch_source(user_patches, r) else {
        return;
    };
    let how = if on_pin {
        "a patch the project applies on top of this pin's tarball, so the install runs the \
         user's diff over the Socket patch, never the Socket patch alone"
    } else {
        how
    };
    out.unwired_copy(UnwiredCopy {
        scope: Some((r.source_file.clone(), r.part)),
        target: CopyTarget::Ref {
            purl: r.purl.clone(),
            uuid: r.uuid.clone(),
        },
        file: r.source_file.clone(),
        detail: format!("{source}, {how}"),
        kind: UnattestedKind::UserPatchedDependency,
    });
}

/// npm's lock-entry record of a native `npm patch` (#711), as JSON spells
/// its key.
const PATCHED_KEY: &[u8] = b"\"patched\"";

/// One npm lock (`file` is root-relative): both entry trees, see the module
/// docs. `None` when the lock is absent, unreadable or unparseable (already
/// diagnosed). `manifest` is the root `package.json`'s text; the lock's
/// npm `patched` records are added to `user_patches`.
async fn extract_package_lock(
    ctx: &DiscoverCtx<'_>,
    file: &'static str,
    manifest: Option<&str>,
    user_patches: &mut NpmUserPatches,
    out: &mut Discovery,
) -> Option<NpmLockRefs> {
    let bytes = ctx.read_bytes(file, out).await?;
    let mut read = NpmLockRefs {
        file,
        refs: Vec::new(),
        ref_locations: Vec::new(),
        unwired: BTreeMap::new(),
        bundled: BTreeMap::new(),
        mentioned: BTreeSet::new(),
    };
    let doc: Value = match parse_json(file, &bytes) {
        Ok(doc) => doc,
        Err(detail) => {
            out.diag(DIAG_LOCKFILE_UNPARSEABLE, file, detail);
            return None;
        }
    };
    // npm >= 7 reads ONLY `packages` whenever it exists; v2's `dependencies`
    // is a legacy mirror for npm 6 that nothing installs from. A mirror
    // left carrying a Socket url after `packages` was reverted to the
    // registry must not become a ref (with no install it would attest from
    // the lockfile basis) — the shared walk reads the mirror only for a v1
    // lock.
    // Keep diagnostic order: handle ordinary installs before bundled copies.
    let mut bundled = Vec::new();
    for entry in npm_install_entries(&doc) {
        if entry.bundled {
            bundled.push((entry.location, entry.node));
        } else {
            entry_ref(ctx, file, &entry.location, &entry.node, &mut read, out);
        }
    }
    // Bundled entries are never refs (a Socket url written there wires
    // nothing), but each one IS an install of that `name@version` from a
    // non-Socket source — the parent's tarball — so it contests a ref for
    // the same version, here ([`push_uncontested`]) and in any other lock
    // (the orchestrator).
    for (location, node) in bundled {
        read.mention(node.name, node.version);
        if let Some(purl) = node.version.and_then(|v| npm_purl(node.name, v)) {
            out.resolved_elsewhere(file, Some(purl.clone()));
            read.bundled
                .entry(purl)
                .or_insert_with(|| location.into_owned());
        }
    }
    // Only a lock that spells `"patched"` at all is walked for npm's
    // records, as in the hosted rewriter.
    if bytes.windows(PATCHED_KEY.len()).any(|w| w == PATCHED_KEY) {
        user_patches.add_lock(file, &doc);
    }
    // The root manifest's `overrides` (#490): which git / url / `file:`
    // dependent specs npm really installs from.
    let overrides = manifest
        .map(NpmOverrides::from_manifest_text)
        .unwrap_or_default();
    drop_non_registry_installs(file, &doc, &overrides, &mut read, out);
    drop_mirror_unwired(ctx, file, &doc, &mut read, out);
    Some(read)
}

/// A lockfileVersion 2 lock's legacy `dependencies` mirror is what npm 6
/// installs from (the docs list npm 6 as a v2 client). A `packages` ref
/// whose package the mirror still resolves from a non-Socket source (the
/// registry: a lock a pre-#432 run left with an alias mirror node
/// unrewired) installs unpatched under npm 6, so it is diagnosed and not
/// attested (#432), and the package counts as resolved elsewhere, so the
/// sibling npm lock's and other locks' refs for it are contested too. A
/// mirror node that agrees, or a mirror that does not mention the package,
/// contests nothing; a mirror node wired while `packages` is not is never a
/// ref (see [`npm_install_entries`]).
///
/// A mirror node with NO `resolved` but the wired ref's (patched)
/// `integrity` agrees too (#879): npm 7-12's serializer never writes
/// `resolved` for a `file:` resolution in the mirror, so every `npm install`
/// on a vendored v2 lock leaves exactly that shape. npm 6 cannot install
/// unpatched bytes from it: it fetches `name@version` from the registry and
/// fails closed on the patched pin (EINTEGRITY), the same outcome accepted
/// for a hosted alias mirror node.
fn drop_mirror_unwired(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    doc: &Value,
    read: &mut NpmLockRefs,
    out: &mut Discovery,
) {
    let mut unwired: BTreeMap<String, String> = BTreeMap::new();
    for node in npm_lock_legacy_mirror_nodes(doc) {
        let Some(purl) = node.version.and_then(|v| npm_purl(node.name, v)) else {
            continue;
        };
        if node.resolved.is_none() && pins_a_wired_ref(read, &purl, node.sri_pin()) {
            continue;
        }
        let located = node.resolved.map_or_else(Located::default, |r| {
            ctx.locate(r, LocateOpts::LITERAL_CHECKED)
        });
        if located.vendored.is_none() && located.hosted.is_none() {
            // An npm 6 install from a non-Socket source: it contests the
            // sibling npm lock's ref ([`push_uncontested`]) and any other
            // lock's (the orchestrator), like an unwired `packages` entry.
            out.resolved_elsewhere(file, Some(purl.clone()));
            read.unwired
                .entry(purl.clone())
                .or_insert_with(|| "the legacy `dependencies` mirror".to_string());
            let source = node.resolved.unwrap_or("no `resolved` url").to_string();
            unwired.entry(purl).or_insert(source);
        }
    }
    if unwired.is_empty() {
        return;
    }
    read.refs.retain(|r| {
        let Some(source) = unwired.get(&r.purl) else {
            return true;
        };
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: {} is wired to Socket patch {} in `packages`, but the lock's legacy \
                 `dependencies` mirror, which npm <= 6 installs from, still resolves it to \
                 {source:?}, so npm 6 installs the unpatched bytes and nothing is attested; \
                 re-run `socket-patch scan` (or `vendor`) to rewire the mirror",
                r.purl, r.uuid
            ),
        );
        out.withhold_rewirable(r.clone());
        false
    });
}

/// Whether `pin` is the integrity a `packages` ref of this lock pins `purl`
/// to — the patched bytes, so nothing installs unpatched against it.
fn pins_a_wired_ref(read: &NpmLockRefs, purl: &str, pin: Option<&str>) -> bool {
    let Some(pin) = pin else {
        return false;
    };
    read.refs.iter().any(|r| {
        r.purl == purl && matches!(&r.locked_integrity, Some(LockIntegrity::Sri(sri)) if sri == pin)
    })
}

/// npm installs a git / url / `file:` dependency from the dependent's spec
/// and ignores the entry's `resolved` (`vendor::npm_origin`, #326), and npm
/// 7–11 install everything beneath a `hasShrinkwrap` package from that
/// package's own npm-shrinkwrap.json (#753), so such an entry stays
/// unpatched whatever its `resolved` says. Every ref for the same
/// `name@version` is dropped from attestation (that copy is live beside
/// it), and the copy counts as resolved elsewhere, so other locks' wiring
/// for it is contested too.
///
/// A dropped ref wired at a REGISTRY entry (the rewriters' own output
/// beside a copy they skip) or beneath a `hasShrinkwrap` package (a
/// pre-#753 run's wiring) is still shadowed, so rollback / remove / the
/// takeover unwind it (#828). Only a wiring of the git / url / `file:`
/// entry itself — which no Socket rewriter writes — is not.
fn drop_non_registry_installs(
    file: &str,
    doc: &Value,
    overrides: &NpmOverrides,
    read: &mut NpmLockRefs,
    out: &mut Discovery,
) {
    let non_registry = npm_non_registry_sources(doc, overrides);
    // Locations a wiring of which is not the rewriters' own output. A copy
    // flagged only because `overrides` swap its registry spec for a url
    // (#1965) has a registry-style `resolved` that a pre-#1965 run may
    // have wired, so a ref there is still ours to unwind.
    let foreign = |key: &str| {
        non_registry
            .get(key)
            .is_some_and(|source| !source.override_only)
    };
    let shrinkwrapped = npm_shrinkwrapped_entries(doc);
    // (lock key, why that copy installs from elsewhere)
    let elsewhere = non_registry
        .iter()
        .map(|(key, source)| {
            let reason = &source.reason;
            let why = format!(
                "is not installed from the registry ({reason}); npm installs it from that spec"
            );
            (key, why)
        })
        .chain(shrinkwrapped.iter().map(|(key, ancestor)| {
            let why = format!(
                "is installed from `{ancestor}`'s own npm-shrinkwrap.json \
                 (hasShrinkwrap), which npm 7–11 read instead of this lock"
            );
            (key, why)
        }));
    let mut unpatched = BTreeMap::new();
    for (key, why) in elsewhere {
        let entry = &doc["packages"][key.as_str()];
        let identity = match entry.get("version").and_then(Value::as_str) {
            Some(version) => {
                let key_name = key.rsplit_once("node_modules/").map_or("", |(_, n)| n);
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(key_name);
                Some((name, version))
            }
            // A `file:` directory dependency is a versionless link entry
            // whose source directory's own entry carries the package
            // (#1511), as the hosted rewriter reads it (#1481).
            None if foreign(key) && entry.get("link").and_then(Value::as_bool) == Some(true) => {
                npm_link_source_identity(doc, entry)
            }
            None => None,
        };
        let purl = identity.and_then(|(name, version)| npm_purl(name, version));
        let Some(purl) = purl else {
            continue;
        };
        read.mentioned.insert(purl.clone());
        out.resolved_elsewhere(file, Some(purl.clone()));
        read.unwired
            .entry(purl.clone())
            .or_insert_with(|| key.clone());
        // Preserve the first reason, with non-registry copies checked first.
        unpatched.entry(purl).or_insert((key, why));
    }
    if unpatched.is_empty() {
        return;
    }
    let ref_locations = &read.ref_locations;
    read.refs.retain(|r| {
        let Some((key, why)) = unpatched.get(&r.purl) else {
            return true;
        };
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: {} is wired to a Socket patch but lock entry `{key}` {why}, so that \
                 copy stays UNPATCHED and nothing is attested",
                r.purl
            ),
        );
        let ours = ref_locations
            .iter()
            .any(|(purl, location)| *purl == r.purl && !foreign(location));
        if ours {
            out.shadow(r.clone());
        }
        false
    });
}

/// Classify one lock entry: a ref (into `read.refs`), a package resolved
/// elsewhere (into `read.unwired`), or nothing.
fn entry_ref(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    location: &str,
    node: &NpmLockNode<'_>,
    read: &mut NpmLockRefs,
    out: &mut Discovery,
) {
    let name = node.name;
    // Built once: every entry is mentioned, and a registry entry (nearly
    // all of them) is also recorded as resolved elsewhere.
    let purl = node.version.and_then(|v| npm_purl(name, v));
    if let Some(purl) = &purl {
        read.mentioned.insert(purl.clone());
    }
    let resolved = node.resolved;
    let Located {
        vendored,
        hosted,
        decorated_leaf,
    } = resolved.map_or_else(Located::default, |r| {
        ctx.locate(r, LocateOpts::LITERAL_CHECKED)
    });
    if let (Some(r), true) = (resolved, decorated_leaf) {
        // A `#` / `::` in the vendored leaf: npm installs the file that
        // literal string names, not the committed artifact before the `#`.
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{file}: {name} is wired to {r:?}, which is not a literal \
                 .socket/vendor/npm/<uuid>/<tarball> path; it is ignored"
            ),
        );
        return;
    }
    let hosted_uuid = if vendored.is_none() { hosted } else { None };
    let (Some(resolved), true) = (resolved, vendored.is_some() || hosted_uuid.is_some()) else {
        // A registry / git / tarball dependency: not ours. Remembered so a
        // sibling lock's Socket wiring for the same package is contested
        // (the npm pair here, any other lock by the orchestrator).
        if let Some(purl) = purl {
            out.resolved_elsewhere(file, Some(purl.clone()));
            read.unwired
                .entry(purl)
                .or_insert_with(|| location.to_string());
        }
        return;
    };
    let Some(version) = node.version else {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!("{file}: Socket-wired entry for {name:?} has no version"),
        );
        return;
    };
    let Some(purl) = npm_purl(name, version) else {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!("{file}: Socket-wired entry {name:?}@{version:?} has unsafe coordinates"),
        );
        return;
    };
    let integrity = node
        .sri_pin()
        .map(|sri| LockIntegrity::Sri(sri.to_string()));

    if let Some(vref) = vendored {
        if !npm_vendored_tarball_names(&vref, name, version) {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: {purl} is wired to {resolved:?}, which is not that package's \
                     vendored npm tarball"
                ),
            );
            return;
        }
        read.ref_locations
            .push((purl.clone(), location.to_string()));
        read.refs
            .push(PatchedRef::vendored(purl, &vref, file, integrity));
    } else if let Some(uuid) = hosted_uuid {
        read.ref_locations
            .push((purl.clone(), location.to_string()));
        read.refs.push(PatchedRef::hosted(
            purl,
            uuid,
            file,
            Some(resolved),
            integrity,
            true,
        ));
    }
}

// ── pnpm ─────────────────────────────────────────────────────────────────

/// pnpm locks: which files, and which of their entries are refs.
///
/// ## Files
///
/// * `pnpm-lock.yaml` at the root.
/// * `shrinkwrap.yaml` (pnpm 1 / 2) ONLY when there is no `pnpm-lock.yaml`,
///   or the project pins pnpm 1 / 2: pnpm >= 3 never reads it (it migrates
///   it to `pnpm-lock.yaml` once), and pnpm <= 2 reads nothing else, so a
///   pair means one of them is migration debris. The choice is the hosted
///   planner's (`formats::pnpm::plan::governing_pnpm_lock`, N11): the
///   other file is never rewritten, and a stale Socket url left in it must
///   not attest from the lockfile basis.
/// * Rush (`rush.json` present): `common/config/rush/pnpm-lock.yaml` and every
///   `common/config/subspaces/<name>/pnpm-lock.yaml` — the only non-root
///   locks in scope, exactly the set `scan --mode hosted` collects and
///   rewrites (`commands/scan/hosted.rs`). Read whether or not a root lock
///   exists, like the rewriter (no precedence between files — rule 10).
///   Vendoring refuses Rush (`npm_flavor`), so these only carry hosted
///   refs: a vendored path in a Rush or per-member lock names a file under
///   that lock's own directory and is diagnosed ([`pnpm_vendored_ref`]).
///
/// Every document of a lock is read. pnpm 11+'s env lockfile document
/// (config dependencies, the pinned package manager; identified by its
/// importers, [`PnpmLock::packages`]) is an install tree of its own
/// ([`TreePart::PnpmEnv`]): its refs are emitted, and they never contest
/// or are contested by another lock, nor contest the project document's.
/// The project document's registry entry, `file:` copy or bundled copy of
/// the same `name@version` withholds an env ref, though (owner decision on
/// #2009, [`TreePart::withheld_by`]): a VEX statement covers the release,
/// not one install tree.
///
/// With pnpm's `gitBranchLockfile` on and a `pnpm-lock.<branch>.yaml`
/// present (#556), every ref of the root and member locks is marked
/// [`UnattestedKind::PnpmGitBranchLock`] ([`unattest_git_branch_lock`]).
///
/// ## Entries
///
/// Only `packages:` entries are read — the section pnpm resolves and fetches
/// from; `importers:` / root `dependencies:` / `snapshots:` only REFER to
/// packages keys, and `overrides:` (lock, package.json `pnpm.overrides`,
/// `pnpm-workspace.yaml`) is configuration that routes nothing once no
/// dependency in the graph matches it (rule 10: pins, not definitions). The
/// entries come from the entry model the lock inventory shares
/// ([`PnpmLock::packages`]), which reads the hosted rewriter's own block grammar
/// (two-space keys, a flat flow or block `resolution:` map), so every shape
/// it writes is read back identically, CRLF included; keys are classified
/// by [`classify_pnpm_key`]. An entry is a ref when its `resolution`
/// `tarball:` is
///
/// * a Socket-HOSTED url ([`DiscoverCtx::hosted_uuid`]) →
///   [`WiringMode::Hosted`]. The hosted rewriter (`formats::pnpm::plan_hosted`) keeps
///   the registry KEY and replaces only the resolution with `{integrity:
///   sha512-…, tarball: <url>}` (or the block-map spelling in pnpm <= 5
///   locks), so name@version come from the key in each generation's grammar
///   ([`pnpm_registry_key`]): v9 `name@ver`, v6 `/name@ver`, v5.x / shrinkwrap
///   `/name/ver`, scoped names, quoted keys, and peer suffixes `(…)` (v6+)
///   / `_…` (v5) stripped. It refuses deps with no sha512, so it ALWAYS
///   writes the pin → `integrity_required`.
/// * a root-anchored `file:.socket/vendor/npm/<uuid>/<leaf>.tgz`
///   ([`vendor_ref`]) → [`WiringMode::Vendored`]. The vendor backends rekey
///   the entry: v9 (`vendor::pnpm_lock`) `name@file:<rel-tgz>` + a
///   `version:` line; v5.4 / v6.0 (`vendor::pnpm_lock_legacy`) the bare
///   `file:<rel-tgz>` key + `name:` / `version:` lines — both with
///   `resolution: {integrity, tarball: file:<rel-tgz>}`. The packages key
///   and tarball are always lockfile-root-relative (only pnpm <= 8's
///   importer SPECIFIER is absolute, and specifiers are not read), so no
///   absolute path is ever accepted. The key's path must name the same
///   artifact as the tarball, and the leaf (`[@scope/]<name>-<version>.tgz`)
///   the same package as the entry — anything else is diagnosed. A
///   registry-form key whose tarball was hand-pointed at a vendored
///   tarball is also a ref (pnpm fetches `file:` tarballs locally), under
///   the same leaf check.
///
/// Every other entry of the wired `name@version` is a copy pnpm installs
/// beside it, and withholds the ref: a `file:` directory or tarball
/// ([`record_pnpm_file_copies`]), a git remote or url tarball
/// ([`record_pnpm_other_copy`]), and a second registry key of the release
/// left on the registry ([`record_pnpm_registry_twins`]).
///
/// A resolution the grammar refuses (duplicate keys, nested values,
/// aliases) is a [`DIAG_REF_INVALID`] when it carries a Socket reference;
/// a file with neither `lockfileVersion:` nor `shrinkwrapVersion:` is not a
/// pnpm lock ([`DIAG_LOCKFILE_UNPARSEABLE`]).
async fn extract_pnpm(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    // pnpm's `lockfile` setting off (#1074): pnpm reads neither the root
    // lock nor a member's, so their hosted pins keep no lockfile basis.
    // Rush runs pnpm with a workspace and `.npmrc` of its own.
    let rush = is_rush(ctx.view).await;
    let disabled = if rush {
        None
    } else {
        crate::utils::pnpm_workspace::lockfile_disabled(&ctx.view, false).await
    };
    let off = match disabled {
        Some(source) => Some(PnpmLockOff::read(ctx, source).await),
        None => None,
    };
    let off = off.as_ref();
    // The root and member locks read (Rush's are not: its pnpm runs with a
    // workspace of its own).
    let mut read: Vec<String> = Vec::new();
    // The lock pnpm reads, as the hosted planner picks it
    // (`formats::pnpm::plan::governing_pnpm_lock`, N11). pnpm never reads
    // the other one: the patches it still names are recognized as NOT
    // wired (module docs, rule 11), so a ledger record its stale Socket
    // url alone keeps "mentioned" is dead.
    let (lock, shrinkwrap) = (PNPM_LOCK, PNPM_SHRINKWRAP_LEGACY);
    let both = (ctx.exists(lock).await, ctx.exists(shrinkwrap).await);
    // The pin decides only between the two, so it is read only then.
    let pinned = match both {
        (true, true) => crate::utils::pnpm_workspace::pinned_pnpm_major_in(&ctx.view).await,
        _ => None,
    };
    if let Some(governing) = governing_pnpm_lock(both.0, both.1, pinned) {
        extract_pnpm_lock(ctx, governing, off, out).await;
        read.push(governing.to_string());
        if both == (true, true) {
            let shadowed = if governing == lock { shrinkwrap } else { lock };
            ctx.recognize_ignored(shadowed).await;
        }
    }
    if rush {
        // The common lock, then each subspace's, sorted for deterministic
        // diagnostics (stat / list only — the reads below stay on the ctx).
        for rel in rush_lock_rels(ctx.view).await {
            extract_pnpm_lock(ctx, &rel, None, out).await;
        }
        return;
    }
    if let crate::utils::pnpm_workspace::MemberLocks::PerMember(rels) =
        crate::utils::pnpm_workspace::member_locks_in(&ctx.view, false).await
    {
        // `sharedWorkspaceLockfile: false`: each workspace member installs
        // from its own lock, which hosted mode pins beside the root's
        // (#492). A member lock beside a shared root lock (one listing
        // member importers) is a stale leftover pnpm never reads, and is
        // not among `rels`.
        for rel in rels {
            extract_pnpm_lock(ctx, &rel, off, out).await;
            read.push(rel);
        }
    }
    // A branch lock (#556): with `gitBranchLockfile` on, pnpm installs a
    // branch from `pnpm-lock.<branch>.yaml`, so no root or member lock is
    // what installs. Whether the setting is on (and in which environment)
    // is not decided here: a branch lock's presence alone withholds
    // (fail-closed), read from the project's files only, and only when one
    // of those locks wired something.
    let wired = out
        .refs
        .iter()
        .any(|r| read.iter().any(|rel| r.source_file == Path::new(rel)));
    if !wired {
        return;
    }
    let branch_locks = match crate::utils::pnpm_workspace::git_branch_lock_files(&ctx.view).await {
        Ok(locks) => locks,
        // The members that install from their own lock cannot be listed,
        // so a member branch lock cannot be ruled out (fail-closed, as in
        // hosted mode).
        Err(why) => {
            for rel in &read {
                unattest_unlisted_branch_locks(rel, &why, out);
            }
            return;
        }
    };
    if branch_locks.is_empty() {
        return;
    }
    for rel in &read {
        unattest_git_branch_lock(rel, &branch_locks, out);
    }
}

/// Mark every ref of the pnpm lock `file` [`UnattestedKind::PnpmGitBranchLock`]
/// because the workspace members that install from their own lock cannot
/// be listed (`why`), so a member's `pnpm-lock.<branch>.yaml` cannot be
/// ruled out. See [`unattest_git_branch_lock`].
fn unattest_unlisted_branch_locks(file: &str, why: &str, out: &mut Discovery) {
    out.unwired_copy(UnwiredCopy {
        scope: Some((PathBuf::from(file), TreePart::File)),
        target: CopyTarget::Any,
        file: PathBuf::from(file),
        detail: format!(
            "its pin is in {file}, but a pnpm branch lock cannot be ruled out: {why}; with \
             `gitBranchLockfile` on, pnpm installs a git branch from its own \
             `pnpm-lock.<branch>.yaml` rather than {file}"
        ),
        kind: UnattestedKind::PnpmGitBranchLock,
    });
}

/// Mark every ref of the pnpm lock `file` [`UnattestedKind::PnpmGitBranchLock`]
/// because `branch_locks` (root-relative `pnpm-lock.<branch>.yaml` files)
/// exist: with `gitBranchLockfile` on pnpm installs a branch from its own
/// lock instead, the hosted engine then leaves the root lock out and
/// refuses every pnpm pin, and vendored mode refuses the project.
/// Discovery reads neither the setting nor the branch locks, so a branch
/// lock's presence withholds whatever the setting says. The refs stay refs:
/// the wiring in `file` is intact (rollback, remove and list still manage
/// it, and the ledgers keep it live), and no `scan` / `vendor` re-run can
/// rewire the branch lock. The mark names the branch lock in `file`'s own
/// directory when there is one. A branch lock replaces the whole file, so
/// the mark is the project tree's, which covers the env lockfile
/// document's refs too ([`TreePart::withheld_by`]).
fn unattest_git_branch_lock(file: &str, branch_locks: &[String], out: &mut Discovery) {
    let dir = Path::new(file).parent().unwrap_or(Path::new(""));
    let shown = branch_locks
        .iter()
        .find(|lock| Path::new(lock.as_str()).parent() == Some(dir))
        .or(branch_locks.first())
        .map_or(file, String::as_str);
    out.unwired_copy(UnwiredCopy {
        scope: Some((PathBuf::from(file), TreePart::File)),
        target: CopyTarget::Any,
        file: PathBuf::from(shown),
        detail: format!(
            "its pin is in {file} while the pnpm branch lock(s) {} exist: with \
             `gitBranchLockfile` on, pnpm installs a git branch from its own \
             `pnpm-lock.<branch>.yaml` rather than {file}, and a branch lock's presence \
             withholds the statement whatever the setting says",
            branch_locks.join(", ")
        ),
        kind: UnattestedKind::PnpmGitBranchLock,
    });
}

/// One pnpm lock at root-relative `file` (see [`extract_pnpm`]).
/// `off` says where pnpm's `lockfile` setting is turned off: its hosted
/// refs then keep no lock pin, and one [`DIAG_REF_UNATTRIBUTABLE`] names
/// them. A vendored ref stands only while the override map pnpm reads
/// without a lock routes its package to the same artifact
/// ([`PnpmLockOff::routes`]); otherwise it is marked
/// [`UnattestedKind::LockNotRead`]. With the lock on, a vendored ref of
/// the root lock stands only while the project's settings declare the
/// override the lock records for it ([`confirm_pnpm_overrides`]).
async fn extract_pnpm_lock(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    off: Option<&PnpmLockOff>,
    out: &mut Discovery,
) {
    let disabled = off.map(|off| off.source.as_str());
    let Some(text) = ctx.read_text(file, out).await else {
        return;
    };
    // A Rush lock is installed from `common/temp`, so it spells this
    // project's vendored artifacts relative to that directory: read them as
    // the root-anchored references they are. A path it spells from the
    // root names a file under that temp directory instead.
    if let Some(line) = crate::vendor::pnpm_lock::rush::misplaced_vendored_path(file, &text) {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{file}: `{line}` is a root-relative vendored path in a Rush lock, which pnpm \
                 resolves against Rush's temp directory, not the committed artifact; it is \
                 ignored"
            ),
        );
    }
    let text = crate::vendor::pnpm_lock::rush::root_relative_lock_text(file, text);
    let lock = PnpmLock::parse(&text);
    if !lock.is_pnpm_lock() {
        out.diag(
            DIAG_LOCKFILE_UNPARSEABLE,
            file,
            format!("{file} is not a pnpm lockfile (no lockfileVersion / shrinkwrapVersion)"),
        );
        return;
    }
    // Each document is its own install tree: pnpm 11+'s env lockfile is
    // read as [`TreePart::PnpmEnv`], so its entries never contest the
    // project document's refs (the project document's copies do withhold
    // its refs, [`TreePart::withheld_by`]).
    for document in lock.documents() {
        let mut tree = PnpmTree::of(file, document);
        tree.tar_integrity = document == PnpmDocument::Project && lock.tar_integrity();
        extract_pnpm_document(ctx, &tree, &lock, document, disabled, out).await;
    }
    match off {
        Some(off) => out.unattest_vendored_not_read(file, &off.unrouted(), |r| off.routes(r)),
        None => {
            confirm_pnpm_overrides(ctx, file, &lock, out).await;
            confirm_pnpm_routes(ctx, file, &lock, out).await;
        }
    }
}

/// Unpin each hosted ref of the pnpm lock `file` that the lock routes
/// through a registry of hosted mode's while `pnpm-workspace.yaml` does
/// not declare that route (#2404).
///
/// The registry route writes one patch into two files: a `namedRegistries`
/// entry and an `overrides` entry in the workspace file, and the lock in
/// the form pnpm writes for them (an `overrides:` record and the
/// `name@<registry>:version` keys,
/// [`crate::formats::pnpm::named_registries`]). pnpm installs that lock
/// only while the file declares both. Without the override a frozen
/// install stops with `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`, and a plain
/// `pnpm install` resolves again, takes the package from the registry and
/// rewrites the lock without the patch. Without the registry no install
/// runs at all (`ERR_PNPM_MISSING_NAMED_REGISTRY`). So the lock alone no
/// longer says what installs: the ref keeps its place, since the pin is
/// still the project's and a hosted re-scan or an unwind completes it, but
/// it loses the lock's pin ([`PatchedRef::lockfile_basis_ok`]) and is
/// attested only from an installed tree whose every copy verifies, as the
/// pins of a lock pnpm does not read are
/// ([`Discovery::unpin_lock_not_read`]).
///
/// The test is the writer's own of a route it keeps (`kept_route` in
/// [`crate::hosted::engine`]): the file routes the release to that
/// registry, at an address that serves the lock's tarball. Only a route
/// the lock itself records is asked for, as with a vendored override
/// ([`confirm_pnpm_overrides`]). A workspace file that cannot be read, or
/// that may route in a shape the reader does not follow
/// ([`routes_unreadable`]), may declare the route, so the ref then stands
/// as it did before this check; so does the ref of a workspace member run
/// on its own, whose settings are in the workspace file above it. A Rush
/// lock is installed with Rush's own settings.
///
/// [`routes_unreadable`]: crate::formats::pnpm::named_registries::routes_unreadable
async fn confirm_pnpm_routes(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    lock: &PnpmLock<'_>,
    out: &mut Discovery,
) {
    use crate::formats::pnpm::named_registries::{
        declared, named as named_registries, prefixes, routes, routes_unreadable, Address, Owned,
    };
    if crate::vendor::pnpm_lock::rush::is_lock_rel(file) {
        return;
    }
    let pinned = |r: &PatchedRef| {
        r.mode == WiringMode::Hosted
            && r.source_file == Path::new(file)
            && r.part == TreePart::File
            && r.locked_integrity.is_some()
    };
    if !out.refs.iter().any(pinned) {
        return;
    }
    let Ok(workspace) = ctx.read_advisory_text_if_present(PNPM_WORKSPACE).await else {
        return;
    };
    // A member of a workspace declared above it: pnpm reads the settings
    // of that file, which this run does not.
    if workspace.is_none()
        && ctx.disk_root().is_some_and(|root| {
            crate::utils::pnpm_workspace::governing_workspace_file(root).is_some()
        })
    {
        return;
    }
    let workspace = workspace.as_deref().map(strip_bom);
    // The routes the lock records: its `overrides:` entries onto a
    // registry named as hosted mode names one. The name is all a lock
    // says, and whose registry the workspace file makes of that name
    // (`owned`) is part of what is being asked.
    let named = Owned::default();
    let recorded: Vec<_> = lock
        .overrides()
        .into_iter()
        .filter_map(|(key, value)| named.route(&key, &value))
        .collect();
    if recorded.is_empty() {
        return;
    }
    let manifest = ctx
        .read_advisory_text_if_present(PNPM_MANIFEST)
        .await
        .ok()
        .flatten();
    let modules = ctx
        .read_advisory_text_if_present("node_modules/.modules.yaml")
        .await
        .ok()
        .flatten();
    let settings =
        crate::formats::pnpm::registry_route_settings(manifest.as_deref(), modules.as_deref());
    let requires_prefix =
        crate::formats::pnpm::lock_version_major(lock.text()) == Some(13) || !settings.named;
    if workspace.is_some_and(|text| routes_unreadable(text, requires_prefix)) {
        return;
    }
    let owned = Owned::of(workspace, &|origin| ctx.on_patch_server(origin));
    let kept = workspace
        .map(|text| routes(text, &owned))
        .unwrap_or_default();
    let registries = workspace
        .map(|text| match (requires_prefix, settings.prefixes) {
            (true, true) => prefixes(text),
            (true, false) => Vec::new(),
            (false, false) => named_registries(text),
            (false, true) => declared(text),
        })
        .unwrap_or_default();
    let setting = if requires_prefix {
        "registries"
    } else {
        "namedRegistries"
    };
    // `(purl, why the file does not route it)` of each release the lock
    // keys through a recorded route the file does not declare.
    let mut unrouted: BTreeMap<String, String> = BTreeMap::new();
    for package in lock.packages_of(PnpmDocument::Project) {
        let key = crate::formats::pnpm::strip_pnpm_peer_suffix(package.key);
        let Some(route) = named.build(key).filter(|route| recorded.contains(route)) else {
            continue;
        };
        let Some(tarball) = package.resolution.as_ref().and_then(|r| r.tarball()) else {
            continue;
        };
        let Some(purl) = npm_purl(&route.name, &route.version) else {
            continue;
        };
        let registry = registries
            .iter()
            .any(|(alias, address)| *alias == route.alias && Address::serves(address, tarball));
        if registry
            && kept
                .iter()
                .any(|(declared, address)| *declared == route && Address::serves(address, tarball))
        {
            continue;
        }
        let missing = match (workspace, registry) {
            (None, _) => format!("there is no {PNPM_WORKSPACE}"),
            (Some(_), true) => format!(
                "{PNPM_WORKSPACE} `overrides` does not declare `'{}': '{}'`",
                route.key(),
                route.value()
            ),
            (Some(_), false) if requires_prefix && !settings.prefixes => {
                "the pinned pnpm versions cannot all read a registry prefix".to_owned()
            }
            (Some(_), false) => format!(
                "{PNPM_WORKSPACE} `{setting}` does not declare `{}` at the address the \
                 lock's tarball is served from",
                route.alias
            ),
        };
        unrouted.insert(purl, format!("`{}`, but {missing}", route.alias));
    }
    for (purl, why) in unrouted {
        let mut unpinned = false;
        for r in out.refs.iter_mut().filter(|r| pinned(r) && r.purl == purl) {
            r.locked_integrity = None;
            unpinned = true;
        }
        if !unpinned {
            continue;
        }
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{file}: {PNPM_ROUTE_UNDECLARED} {purl} through the registry {why}. pnpm \
                 installs such a lock only while the file declares the registry and the \
                 override: a frozen install fails (ERR_PNPM_LOCKFILE_CONFIG_MISMATCH, or \
                 ERR_PNPM_MISSING_NAMED_REGISTRY without the registry) and a plain `pnpm \
                 install` takes the package from the registry again. The pin is not attested \
                 from the lock alone, only from an installed tree whose every copy verifies. \
                 Run `socket-patch scan --mode hosted` to declare the route again, and commit \
                 {PNPM_WORKSPACE}"
            ),
        );
    }
}

/// Drop each vendored ref of the pnpm lock `file` whose override the lock
/// records while the project's settings do not declare it (#2382).
///
/// pnpm installs a lock only when the lock's `overrides:` equal the ones
/// its settings declare: otherwise a frozen install stops with
/// `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`, and a plain `pnpm install` resolves
/// again, takes the package from the registry and rewrites the lock
/// without the vendored entry. Which file holds those settings depends on
/// the pnpm release ([`OverrideSource`]). So an entry whose override is
/// declared nowhere pnpm reads is the yarn berry orphan: it is diagnosed
/// ([`DIAG_REF_INVALID`], with the remedy) and is no ref. The lock still
/// wires the artifact and a rewire restores the declaration, so the entry
/// is still wiring to the prune GC ([`Discovery::withheld`]).
///
/// Only an override the lock itself records is asked for: an entry wired
/// with none (a `file:` dependency of the project's own, a hand-pointed
/// tarball) has nothing for pnpm to compare. A declaration the reader
/// cannot follow (an inline `overrides:` mapping that holds entries, a
/// package.json that does not parse, a file that cannot be read) may hold
/// the override, so the ref then stands, as it did before this check. A Rush lock is installed with Rush's own
/// settings, and a member's lock holds no vendored ref.
async fn confirm_pnpm_overrides(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    lock: &PnpmLock<'_>,
    out: &mut Discovery,
) {
    if crate::vendor::pnpm_lock::rush::is_lock_rel(file) {
        return;
    }
    // `(override key, artifact)` of the lock's own `overrides:` section.
    let recorded: Vec<(String, VendorRef)> = lock
        .overrides()
        .into_iter()
        .filter_map(|(key, value)| Some((key, vendor_ref(&value)?)))
        .collect();
    let recorded_for = |r: &PatchedRef| -> Vec<&(String, VendorRef)> {
        let governed = r.mode == WiringMode::Vendored
            && r.source_file == Path::new(file)
            && r.part == TreePart::File;
        recorded
            .iter()
            .filter(|(_, v)| governed && Some(v.artifact_rel.as_str()) == r.artifact_rel.as_deref())
            .collect()
    };
    if out.refs.iter().all(|r| recorded_for(r).is_empty()) {
        return;
    }
    let maps = PnpmOverrideMaps::read(ctx).await;
    let pnpm = PnpmOverrideReader::of(lock, maps.manifest_text.as_deref());
    if pnpm.sources.iter().any(|source| maps.unreadable(*source)) {
        return;
    }
    let undeclared = |r: &PatchedRef| -> Vec<&(String, VendorRef)> {
        recorded_for(r)
            .into_iter()
            .filter(|(key, v)| !pnpm.reads(&maps, key, &v.artifact_rel))
            .collect()
    };
    let (kept, dropped): (Vec<PatchedRef>, Vec<PatchedRef>) = std::mem::take(&mut out.refs)
        .into_iter()
        .partition(|r| undeclared(r).is_empty());
    out.refs = kept;
    // Where `vendor` writes no `pnpm.overrides` table on a re-run: a
    // lockfileVersion 9 project whose package.json has none while the
    // workspace file carries an override the lock records, whatever pnpm
    // reads (the backend's own predicate).
    let lock_version = crate::formats::pnpm::lock_version_major(lock.text());
    let vendor_skips_manifest = lock_version == Some(13)
        || lock.tar_integrity()
        || lock_version == Some(9)
            && crate::vendor::pnpm_lock::workspace_overrides_govern(
                maps.manifest_doc.as_ref().unwrap_or(&Value::Null),
                maps.workspace_text.as_deref(),
                &crate::formats::pnpm::lines::split_lines(&lock.text().replace("\r\n", "\n")),
            );
    for r in dropped {
        let missing = undeclared(&r);
        let keys: Vec<String> = missing.iter().map(|(key, _)| format!("`{key}`")).collect();
        let artifact = r.artifact_rel.as_deref().unwrap_or_default();
        let who = &pnpm.who;
        let table = format!("{PNPM_MANIFEST} `pnpm.overrides`");
        let block = format!("{PNPM_WORKSPACE} `overrides`");
        let undeclared_in = match pnpm.sources.as_slice() {
            [OverrideSource::Manifest] => format!(
                "{table} does not declare it, and that is the only place {who} reads overrides \
                 from"
            ),
            [OverrideSource::Workspace] => format!(
                "{block} does not declare it, and that is the only place {who} reads overrides \
                 from"
            ),
            [OverrideSource::ManifestElseWorkspace] if maps.manifest_table => format!(
                "{PNPM_MANIFEST} declares overrides without it, and {who} reads those in place \
                 of {block}"
            ),
            [OverrideSource::ManifestElseWorkspace | OverrideSource::Unstated] => {
                format!("neither {table} nor {block} declares it")
            }
            _ => format!("it is not declared where any of {who} reads overrides from"),
        };
        // A re-run that skips package.json declares the override in the
        // workspace file alone: by hand, unless a pnpm the project names
        // reads it there.
        let by_hand = vendor_skips_manifest
            && !pnpm
                .sources
                .iter()
                .any(|source| source.reads(false, true, maps.manifest_table));
        let remedy = if by_hand {
            let entries: Vec<String> = missing
                .iter()
                .map(|(key, v)| format!("`\"{key}\": \"file:{}\"`", v.artifact_rel))
                .collect();
            format!(
                "Add {} to {table}: `socket-patch vendor` writes no such table while \
                 {PNPM_WORKSPACE} carries overrides the lock records",
                entries.join(", ")
            )
        } else if maps
            .workspace_text
            .as_deref()
            .is_some_and(crate::vendor::pnpm_lock::override_section_inline)
        {
            // An empty inline mapping (one with entries is unreadable and
            // never gets here): the re-run refuses to edit it.
            format!(
                "Take the empty inline `overrides:` out of {PNPM_WORKSPACE} (`socket-patch \
                 vendor` does not edit an inline mapping), then re-run `socket-patch vendor` \
                 and commit the files it changes"
            )
        } else {
            "Re-run `socket-patch vendor` to declare it again, and commit the files it changes"
                .to_string()
        };
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{file}: {PNPM_OVERRIDE_UNDECLARED} {} for {} ({artifact}), but \
                 {undeclared_in}. pnpm installs a lock only when its `overrides:` equal the \
                 declared ones: a frozen install fails (ERR_PNPM_LOCKFILE_CONFIG_MISMATCH) and a \
                 plain `pnpm install` takes the package from the registry again; not counted. \
                 {remedy}",
                keys.join(", "),
                r.purl,
            ),
        );
        out.withheld.push(super::Recognized {
            uuid: r.uuid,
            mode: WiringMode::Vendored,
            file: PathBuf::from(file),
        });
    }
}

/// Where the pnpm of a project reads its overrides from, and how a
/// diagnostic names that pnpm.
struct PnpmOverrideReader {
    /// One source, or the several that the project's pins state.
    sources: Vec<OverrideSource>,
    /// `this project's pnpm (pnpm@9.15.9 (package.json packageManager))`.
    who: String,
}

impl PnpmOverrideReader {
    /// From the pnpm pins package.json commits
    /// ([`pinned_override_sources`]), else from what only one generation
    /// of pnpm writes into a lock: a pre-9 lockfileVersion (pnpm 8 and
    /// older) or an env lockfile document (pnpm 11 and newer). Committed
    /// files only, so every checkout of a commit reads the same pnpm.
    ///
    /// [`pinned_override_sources`]: crate::formats::pnpm::pinned_override_sources
    fn of(lock: &PnpmLock<'_>, manifest: Option<&str>) -> Self {
        let stated = crate::formats::pnpm::pinned_override_sources(manifest);
        if !stated.is_empty() {
            let pins: Vec<&str> = stated.iter().map(|(_, pin)| pin.as_str()).collect();
            let who = match pins.as_slice() {
                [pin] => format!("this project's pnpm ({pin})"),
                pins => format!("the pnpm releases this project names ({})", pins.join(", ")),
            };
            return PnpmOverrideReader {
                sources: stated.iter().map(|(source, _)| *source).collect(),
                who,
            };
        }
        let implied = crate::patch::redirect::upstream::npm::pnpm_settings_major(lock.text(), None);
        let (source, who) = match implied {
            Some(13) => (
                OverrideSource::Workspace,
                "the pnpm 12 or newer that wrote the v13 lockfile",
            ),
            Some(12) => (
                OverrideSource::Workspace,
                "the pnpm 12 or newer that wrote the tar-integrity lockfile",
            ),
            Some(major) if major >= 11 => (
                OverrideSource::Workspace,
                "the pnpm 11 or newer that wrote the lock's env document",
            ),
            Some(_) => (
                OverrideSource::Manifest,
                "the pnpm 8 or older that wrote this lockfileVersion",
            ),
            None => (OverrideSource::Unstated, "pnpm"),
        };
        PnpmOverrideReader {
            sources: vec![source],
            who: who.to_string(),
        }
    }

    /// Whether a pnpm the project names reads the override `key` onto the
    /// artifact at `artifact_rel` from where `maps` declare it.
    fn reads(&self, maps: &PnpmOverrideMaps, key: &str, artifact_rel: &str) -> bool {
        self.sources
            .iter()
            .any(|source| maps.declare(*source, key, artifact_rel))
    }
}

/// A pnpm project whose `lockfile` setting is off: where
/// ([`crate::utils::pnpm_workspace::lockfile_disabled`]'s source), and the
/// vendored artifacts its override maps route packages to. pnpm applies
/// `overrides` while it resolves, with or without a lock, so a vendored
/// package still installs from its committed artifact exactly when the map
/// the governing pnpm reads names it. Which map that is follows the pnpm
/// release, as it does with the lock on ([`OverrideSource`]; measured with
/// `lockfile=false` in `.npmrc` on pnpm 10.4.1, 10.5.0, 10.5.1 and
/// 10.28.0, #2403; pnpm 11.27.0 reads the workspace file alone and
/// ignores both `.npmrc`'s `lockfile=false` and `pnpm.overrides`).
struct PnpmLockOff {
    source: String,
    maps: PnpmOverrideMaps,
    /// Where each pnpm that installs the project with its lock off reads
    /// its overrides, with the pin that names it (`pnpm@10.4.1
    /// (package.json packageManager)`) when one does
    /// ([`lockfile_off_override_sources`]).
    ///
    /// [`lockfile_off_override_sources`]: crate::utils::pnpm_workspace::lockfile_off_override_sources
    readers: Vec<(OverrideSource, Option<String>)>,
}

/// The vendored artifacts the two override maps of a pnpm project route
/// packages to: the declarations pnpm resolves with, with or without a
/// lock.
struct PnpmOverrideMaps {
    /// `(override key, artifact)` of package.json: `pnpm.overrides` over
    /// the top-level `resolutions`, which pnpm 10 and older read as
    /// overrides too.
    manifest: Vec<(String, VendorRef)>,
    /// Whether package.json declares any override at all (an empty table
    /// is none).
    manifest_table: bool,
    /// package.json holds text that is not JSON, or overrides that are not
    /// a table: what it declares cannot be read.
    manifest_unreadable: bool,
    /// pnpm reads package.json as declaring an override, or may: a table
    /// with keys as pnpm counts them (a string's characters and an
    /// array's items are keys too), or a file that cannot be read.
    /// Measured on pnpm 10.28.0 with the lock off: `null`, `[]`, `""`, a
    /// number and a boolean declare none, and the workspace file's
    /// overrides are read; `"x"` and `["x"]` declare, and they are not.
    manifest_may_declare: bool,
    /// package.json's text and document, for the readers of its pnpm pins
    /// and of what `vendor` would write.
    manifest_text: Option<String>,
    manifest_doc: Option<Value>,
    /// `(override key, artifact)` of pnpm-workspace.yaml `overrides:`.
    workspace: Vec<(String, VendorRef)>,
    /// The workspace file may declare overrides in a shape the line reader
    /// does not follow ([`override_section_unreadable`]).
    ///
    /// [`override_section_unreadable`]: crate::vendor::pnpm_lock::override_section_unreadable
    workspace_unreadable: bool,
    workspace_text: Option<String>,
}

impl PnpmOverrideMaps {
    async fn read(ctx: &DiscoverCtx<'_>) -> Self {
        let vendored = |entries: Vec<(String, String)>| -> Vec<(String, VendorRef)> {
            entries
                .into_iter()
                .filter_map(|(key, value)| Some((key, vendor_ref(&value)?)))
                .collect()
        };
        // A file that is there and cannot be read may declare anything.
        let manifest_read = ctx.read_advisory_text_if_present(PNPM_MANIFEST).await;
        let workspace_read = ctx.read_advisory_text_if_present(PNPM_WORKSPACE).await;
        let manifest_text = manifest_read.clone().ok().flatten();
        let doc = manifest_text
            .as_deref()
            .map(|text| serde_json::from_str::<Value>(strip_bom(text)));
        let manifest_doc = match &doc {
            Some(Ok(doc)) => Some(doc.clone()),
            _ => None,
        };
        // `pnpm.overrides` wins over a `resolutions` entry of the same key.
        let tables: Vec<&Value> = ["/resolutions", "/pnpm/overrides"]
            .iter()
            .filter_map(|pointer| manifest_doc.as_ref()?.pointer(pointer))
            .collect();
        let mut merged: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in tables.iter().filter_map(|t| t.as_object()).flatten() {
            // A value that is not a string is no vendored override, but it
            // still makes the table one that declares something.
            merged.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
        }
        let workspace_text = workspace_read.clone().ok().flatten();
        let workspace = workspace_text
            .as_deref()
            .map(crate::vendor::pnpm_lock::override_section_entries)
            .unwrap_or_default();
        let keyed = |table: &&Value| match table {
            Value::Object(entries) => !entries.is_empty(),
            Value::String(text) => !text.is_empty(),
            Value::Array(items) => !items.is_empty(),
            _ => false,
        };
        PnpmOverrideMaps {
            manifest_may_declare: manifest_read.is_err()
                || matches!(doc, Some(Err(_)))
                || tables.iter().any(keyed),
            manifest_table: !merged.is_empty(),
            manifest: vendored(merged.into_iter().collect()),
            manifest_unreadable: manifest_read.is_err()
                || matches!(doc, Some(Err(_)))
                || tables.iter().any(|table| !table.is_object()),
            workspace: vendored(workspace),
            workspace_unreadable: workspace_read.is_err()
                || workspace_text
                    .as_deref()
                    .is_some_and(crate::vendor::pnpm_lock::override_section_unreadable),
            manifest_text,
            manifest_doc,
            workspace_text,
        }
    }

    /// Whether the map a pnpm of `source` reads declares the override
    /// `key` onto the artifact at `artifact_rel`, as a lock records it.
    fn declare(&self, source: OverrideSource, key: &str, artifact_rel: &str) -> bool {
        let declared = |map: &[(String, VendorRef)]| {
            map.iter()
                .any(|(k, artifact)| k == key && artifact.artifact_rel == artifact_rel)
        };
        source.reads(
            declared(&self.manifest),
            declared(&self.workspace),
            self.manifest_table,
        )
    }

    /// Whether a map a pnpm of `source` reads is in a shape this reader
    /// cannot follow, so that what it declares cannot be told.
    fn unreadable(&self, source: OverrideSource) -> bool {
        source.reads(
            self.manifest_unreadable,
            self.workspace_unreadable,
            self.manifest_table || self.manifest_unreadable,
        )
    }
}

impl PnpmLockOff {
    async fn read(ctx: &DiscoverCtx<'_>, source: String) -> Self {
        PnpmLockOff {
            source,
            maps: PnpmOverrideMaps::read(ctx).await,
            readers: crate::utils::pnpm_workspace::lockfile_off_override_sources(&ctx.view).await,
        }
    }

    /// Whether pnpm installs `r`'s package from `r`'s artifact with the
    /// lock off: every override map a pnpm that ignores the lock reads
    /// routes it there, by the whole-graph selectors vendoring writes or
    /// takes over (`name@version`, bare `name`). A `parent>name` selector
    /// reaches one dependent only, and a range may not select the version.
    fn routes(&self, r: &PatchedRef) -> bool {
        let Some((name, version)) = crate::utils::purl::purl_name_version(&r.purl) else {
            return false;
        };
        let exact = format!("{name}@{version}");
        let routed = |map: &[(String, VendorRef)]| {
            map.iter().any(|(key, artifact)| {
                (*key == exact || key == name)
                    && Some(artifact.artifact_rel.as_str()) == r.artifact_rel.as_deref()
            })
        };
        let (manifest, workspace) = (routed(&self.maps.manifest), routed(&self.maps.workspace));
        self.readers
            .iter()
            .all(|(reader, _)| reader.reads(manifest, workspace, self.maps.manifest_may_declare))
    }

    /// Completes "its pin is in `<lock>`, and …" for a ref no override
    /// routes: the map that has to route it, and what each pnpm the
    /// project names reads.
    fn unrouted(&self) -> String {
        use OverrideSource::{Manifest, ManifestElseWorkspace, Unstated, Workspace};

        let table = format!("{PNPM_MANIFEST} `pnpm.overrides`");
        let block = format!("{PNPM_WORKSPACE} `overrides`");
        let declares = self.maps.manifest_may_declare;
        let reads = |source| self.readers.iter().any(|(reader, _)| *reader == source);
        // Once package.json routes it, package.json declares an override,
        // and a pnpm 10.5.1 through 10.x reads that one too.
        let needs_manifest = reads(Manifest) || (declares && reads(ManifestElseWorkspace));
        let needs_workspace = reads(Workspace) || (!needs_manifest && reads(ManifestElseWorkspace));
        let unrouted = match (needs_manifest, needs_workspace) {
            (true, true) => format!("{table} and {block} do not both route this package to it"),
            (true, false) => format!("{table} does not route this package to it"),
            (false, _) if !reads(Workspace) => {
                format!("neither {table} nor {block} routes this package to it")
            }
            (false, _) => format!("{block} does not route this package to it"),
        };
        let named: Vec<String> = self
            .readers
            .iter()
            .filter_map(|(reader, pin)| {
                let pin = pin.as_deref()?;
                Some(match reader {
                    Manifest => format!("{pin} reads overrides from {PNPM_MANIFEST} alone"),
                    ManifestElseWorkspace => format!(
                        "{pin} reads {PNPM_MANIFEST}'s overrides when it declares any \
                         (`pnpm.overrides` or `resolutions`), and {block} when it declares none"
                    ),
                    Workspace => format!("{pin} reads overrides from {PNPM_WORKSPACE} alone"),
                    Unstated => return None,
                })
            })
            .collect();
        let why = match named.as_slice() {
            [] if needs_manifest && !needs_workspace => format!(
                " (no install record or `packageManager` pin names a pnpm 10.5.1 through 10.x, \
                 the releases that read {block})"
            ),
            [] => String::new(),
            named => format!(" ({})", named.join("; ")),
        };
        format!(
            "{}; without the lock pnpm installs a vendored artifact only through an override, \
             and {unrouted}{why}",
            crate::utils::pnpm_workspace::describe_lockfile_disabled(&self.source)
        )
    }
}

/// One install tree of a pnpm lock: the lock's root-relative `file`, the
/// [`TreePart`] its records carry, and the `label` its diagnostics name it
/// by (`<file> (env lockfile)` for the env document).
struct PnpmTree<'a> {
    tar_integrity: bool,
    file: &'a str,
    part: TreePart,
    label: String,
}

impl<'a> PnpmTree<'a> {
    fn of(file: &'a str, document: PnpmDocument) -> Self {
        let part = TreePart::from(document);
        PnpmTree {
            tar_integrity: false,
            file,
            part,
            label: part.label(file),
        }
    }
}

/// The refs and copies of one document of a pnpm lock, recorded in its
/// install tree (see [`extract_pnpm_lock`]).
async fn extract_pnpm_document(
    ctx: &DiscoverCtx<'_>,
    tree: &PnpmTree<'_>,
    lock: &PnpmLock<'_>,
    document: PnpmDocument,
    disabled: Option<&str>,
    out: &mut Discovery,
) {
    let mut copies: Vec<PnpmFileCopy> = Vec::new();
    let mut bundles: Vec<(&str, Bundled<'_>)> = Vec::new();
    let mut withheld: BTreeSet<String> = BTreeSet::new();
    let entries_from = out.elsewhere.len();
    for package in lock.packages_of(document) {
        let withhold = disabled.map(|_| &mut withheld);
        pnpm_entry_ref(ctx, tree, package, &mut copies, withhold, out);
        bundles.extend(entry_bundled(&package.entry).map(|b| (package.key, b)));
    }
    record_pnpm_registry_twins(tree, entries_from, out);
    record_pnpm_file_copies(ctx, tree, copies, out).await;
    record_pnpm_bundled_copies(tree, bundles, out);
    let label = &tree.label;
    if let (Some(source), false) = (disabled, withheld.is_empty()) {
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            tree.file,
            format!(
                "{label}: {}, so its hosted pins of {} are not attested from the lock alone, \
                 only from an installed tree whose every copy verifies; \
                 `socket-patch scan --mode vendored` wires them without a lock",
                crate::utils::pnpm_workspace::describe_lockfile_disabled(source),
                withheld.into_iter().collect::<Vec<_>>().join(", ")
            ),
        );
    }
}

/// Record each registry-keyed entry of this document that resolves a wired
/// `name@version` from somewhere else as an unpatched copy of it. One
/// `name@version` has several `packages:` keys where pnpm keys an entry
/// per peer set (lockfileVersion 5 / 6, `/name@version(peer@…)`), and pnpm
/// installs each one. `entries_from` is where this document's entries
/// start in [`Discovery::elsewhere`], so nothing is recorded per entry of
/// a lock that wires nothing.
fn record_pnpm_registry_twins(tree: &PnpmTree<'_>, entries_from: usize, out: &mut Discovery) {
    let wired: BTreeSet<&str> = out
        .refs
        .iter()
        .filter(|r| r.source_file == Path::new(tree.file) && r.part == tree.part)
        .map(|r| r.purl.as_str())
        .collect();
    if wired.is_empty() {
        return;
    }
    let twins: BTreeSet<String> = out.elsewhere[entries_from..]
        .iter()
        .filter(|e| wired.contains(e.purl.as_str()))
        .map(|e| e.purl.clone())
        .collect();
    for purl in twins {
        let key = purl.strip_prefix("pkg:npm/").unwrap_or(&purl).to_string();
        out.unpatched_copy_in(
            tree.file,
            tree.part,
            Some(purl),
            &key,
            "(another `packages:` key of the same release) resolves it from elsewhere, not a \
             Socket patch, and pnpm installs every entry",
        );
    }
}

/// Record a `packages:` entry keyed by something other than a registry
/// version or a `file:` path (a git remote, a url tarball) as a copy of the
/// package it installs: pnpm fetches it from that source, where no Socket
/// wiring reaches. pnpm writes the package's own name into the key
/// (`name@git+https://…`) or a `name:` line, and its version on a
/// `version:` line; a copy that states no version may be any version of
/// its package, and one that names no package any package at its version.
/// An entry that says neither is left alone.
fn record_pnpm_other_copy(tree: &PnpmTree<'_>, package: &PnpmPackage<'_>, out: &mut Discovery) {
    let key = package.key;
    if classify_pnpm_key(key) != PnpmKey::Other {
        return;
    }
    // `[@scope/]name@<spec>`: the `@` after a scope's leading one.
    let bare = key.trim_start_matches('/');
    let key_name = bare
        .get(1..)
        .and_then(|rest| rest.find('@'))
        .map(|at| &bare[..at + 1]);
    let name = entry_field(&package.entry, "name").or(key_name);
    let version = entry_field(&package.entry, "version");
    let how = "installs it from a git remote or url, which no Socket wiring reaches (pnpm \
               installs every packages entry)";
    match (name, version) {
        (Some(name), Some(version)) => {
            out.unpatched_copy_in(tree.file, tree.part, npm_purl(name, version), key, how)
        }
        (None, None) => {}
        (name, version) => out.unidentified_copy(tree.file, name, version, key, how),
    }
}

/// Record the bundled copies a pnpm lock installs ([`UnwiredCopy`]).
/// pnpm unpacks a package's `bundledDependencies` from its own tarball
/// into its store directory
/// (`node_modules/.pnpm/<parent>/node_modules/<parent>/node_modules/<name>`)
/// and never resolves them, so no Socket wiring of the lock reaches that
/// copy — the npm, bun and vlt extractors contest the same case from their
/// locks' bundled entries. Unlike theirs, the pnpm lock names the bundled
/// package but not its version (that lives in the parent's tarball), so
/// the copy cannot be tied to a ref's `name@version`: every ref of the same
/// NAME in this lock is marked unattested whatever its version (a missed
/// attestation when the bundled copy is another version, never a false
/// one), and `bundledDependencies: true` — every dependency of the parent,
/// which the lock does not list — marks every ref of the lock. The refs
/// stay refs: the wiring is intact and no rewire could clear the bundled
/// copy, so the ledgers' liveness gates (`vendor --check`, `scan`) keep
/// seeing them live, and the copy is no cross-lock evidence either.
fn record_pnpm_bundled_copies(
    tree: &PnpmTree<'_>,
    bundles: Vec<(&str, Bundled<'_>)>,
    out: &mut Discovery,
) {
    let (file, label) = (tree.file, &tree.label);
    for (parent, bundled) in bundles {
        let (targets, what) = match bundled {
            Bundled::All => (
                vec![CopyTarget::Any],
                "bundles every dependency (`bundledDependencies: true`)",
            ),
            Bundled::Names(names) => (
                names
                    .into_iter()
                    .map(|name| CopyTarget::NpmName(name.to_string()))
                    .collect(),
                "bundles a copy of it (`bundledDependencies`)",
            ),
        };
        for target in targets {
            out.unwired_copy(UnwiredCopy {
                scope: Some((PathBuf::from(file), tree.part)),
                target,
                file: PathBuf::from(file),
                detail: format!(
                    "{label} entry `{parent}` {what}, which pnpm unpacks from that package's \
                     own tarball without locking its version, so no Socket wiring reaches it"
                ),
                kind: UnattestedKind::BundledCopy,
            });
        }
    }
}

/// A pnpm `packages:` entry installed from a user's `file:` directory or
/// tarball, awaiting [`record_pnpm_file_copies`].
struct PnpmFileCopy {
    key: String,
    /// The package name (the v9 key's, or a legacy entry's `name:` field).
    name: Option<String>,
    /// The entry's `version:` field (always there for a tarball).
    version: Option<String>,
    /// The `file:` path, relative to the lock's directory.
    path: String,
    directory: bool,
}

/// Record each [`PnpmFileCopy`] as an unpatched copy of its package (#935):
/// pnpm installs a `file:` directory or tarball from the user's own bytes,
/// and no override or tarball rewire of the registry entry reaches it. A
/// directory entry carries no version, so it is read from the directory's
/// `package.json` (a legacy entry's name too); one whose package cannot be
/// read is left alone.
async fn record_pnpm_file_copies(
    ctx: &DiscoverCtx<'_>,
    tree: &PnpmTree<'_>,
    copies: Vec<PnpmFileCopy>,
    out: &mut Discovery,
) {
    let lock_dir = std::path::Path::new(tree.file)
        .parent()
        .map(|d| d.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    for copy in copies {
        let (mut name, mut version) = (copy.name, copy.version);
        if name.is_none() || version.is_none() {
            let manifest: Option<Value> =
                match crate::utils::cargo_workspace::normalize_rel(&lock_dir, &copy.path) {
                    Some(rel) if copy.directory => {
                        let manifest = if rel.is_empty() {
                            "package.json".to_string()
                        } else {
                            format!("{rel}/package.json")
                        };
                        ctx.read_advisory_text(&manifest)
                            .await
                            .and_then(|t| serde_json::from_str(strip_bom(&t)).ok())
                    }
                    Some(rel) => match ctx.read_advisory_bytes(&rel).await {
                        Some(bytes) => tokio::task::spawn_blocking(move || {
                            let manifest =
                                crate::patch::package::read_archive_member(&bytes, "package.json")
                                    .ok()??;
                            serde_json::from_slice::<Value>(&manifest).ok()
                        })
                        .await
                        .ok()
                        .flatten(),
                        None => None,
                    },
                    None => None,
                };
            let field = |k: &str| {
                manifest
                    .as_ref()
                    .and_then(|m| m.get(k))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            name = name.or_else(|| field("name"));
            version = version.or_else(|| field("version"));
        }
        let what = if copy.directory {
            "directory"
        } else {
            "tarball"
        };
        let (Some(name), Some(version)) = (&name, &version) else {
            // Outside the project, missing, or no package: nobody read
            // which release it holds, so it may be any the lock leaves
            // open (#1516's rule for yarn).
            out.unidentified_copy(
                tree.file,
                name.as_deref(),
                version.as_deref(),
                &copy.key,
                &format!(
                    "installs the user's file: {what} {:?}, whose package.json can't be read \
                     (outside the project, missing or not a package), so it may be any release \
                     of the package the lock keys it by",
                    copy.path
                ),
            );
            continue;
        };
        out.unpatched_copy_in(
            tree.file,
            tree.part,
            npm_purl(name, version),
            &copy.key,
            &format!(
                "installs it from the user's file: {what} {:?}, which no Socket wiring \
                 reaches",
                copy.path
            ),
        );
    }
}

/// The `file:` directory and tarball copies of `name@version` that the
/// pnpm lock at root-relative `file` (text `text`) installs: the entries
/// discovery contests a wiring of the same lock with (#935), read the way
/// [`record_pnpm_file_copies`] reads them. The vendored pnpm backend names
/// each one, since the override it writes reaches only the registry edge.
pub(crate) async fn pnpm_lock_file_copies(
    root: &std::path::Path,
    file: &str,
    text: &str,
    name: &str,
    version: &str,
) -> Vec<super::UnpatchedCopy> {
    let Some(purl) = npm_purl(name, version) else {
        return Vec::new();
    };
    let ctx = DiscoverCtx::with_origins(root, &[]);
    let lock = PnpmLock::parse(text);
    let mut copies: Vec<PnpmFileCopy> = Vec::new();
    // The vendored backend wires the project document alone.
    for package in lock.packages_of(PnpmDocument::Project) {
        // As `pnpm_entry_ref` classifies them: an entry without a tarball
        // is a directory copy; one with a tarball is a copy unless it is a
        // Socket wiring (or one discovery rejects as such).
        let Some((_, tarball, _)) = pnpm_pins(package) else {
            continue;
        };
        let directory = match tarball {
            None => true,
            Some(tarball) => {
                let located = ctx.locate(tarball, LocateOpts::LITERAL_CHECKED);
                if located.vendored.is_some() || located.decorated_leaf || located.hosted.is_some()
                {
                    continue;
                }
                false
            }
        };
        // Only a copy that may be `name@version` is worth reading: the key
        // or entry names most of them.
        copies.extend(pnpm_file_copy(package, directory).filter(|copy| {
            copy.name.as_deref().is_none_or(|n| n == name)
                && copy.version.as_deref().is_none_or(|v| v == version)
        }));
    }
    let mut scratch = Discovery::default();
    let tree = PnpmTree::of(file, PnpmDocument::Project);
    record_pnpm_file_copies(&ctx, &tree, copies, &mut scratch).await;
    let purl = crate::utils::purl_key::canonical_base_purl(&purl);
    scratch
        .unpatched_copies
        .into_iter()
        .filter(|copy| copy.purl == purl)
        .collect()
}

/// The [`PnpmFileCopy`] of a `file:`-keyed entry, `None` for any other key.
fn pnpm_file_copy(package: &PnpmPackage<'_>, directory: bool) -> Option<PnpmFileCopy> {
    let (name, path) = match classify_pnpm_key(package.key) {
        PnpmKey::V9File { name, path } => (Some(name.to_string()), path),
        PnpmKey::LegacyFile { path } => (
            entry_field(&package.entry, "name").map(str::to_string),
            path,
        ),
        PnpmKey::Registry { .. } | PnpmKey::Other => return None,
    };
    let path = path.strip_prefix("file:").unwrap_or(path).to_string();
    Some(PnpmFileCopy {
        key: package.key.to_string(),
        name,
        version: entry_field(&package.entry, "version").map(str::to_string),
        path,
        directory,
    })
}

/// What a `packages:` entry's `resolution:` map pins, as `(integrity,
/// tarball, how it was read)`: read from the map pnpm writes, or from that
/// map as a formatter re-flows it onto the lines under its key. Prettier
/// does that to every entry of a `pnpm-lock.yaml`, and pnpm installs from
/// the result (#2551). `None` for a map neither reader takes. Each entry
/// is classified the same either way, so the copies of a release a
/// formatted lock installs are still seen beside its wiring.
fn pnpm_pins<'p>(
    package: &'p PnpmPackage<'_>,
) -> Option<(Option<&'p str>, Option<&'p str>, Reflowed)> {
    if let Some(resolution) = &package.resolution {
        return Some((resolution.integrity(), resolution.tarball(), Reflowed::No));
    }
    let fields = package.reflowed_resolution()?;
    let field = |name: &str| fields.iter().find(|(key, _)| *key == name).map(|(_, v)| *v);
    let pins_only = fields
        .iter()
        .all(|(key, _)| matches!(*key, "integrity" | "tarball"));
    let how = if pins_only {
        Reflowed::Pins
    } else {
        Reflowed::More
    };
    Some((field("integrity"), field("tarball"), how))
}

/// Whether [`pnpm_pins`] read a re-flowed map, and what the map holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reflowed {
    /// The map pnpm writes, on the key line or as a block.
    No,
    /// A re-flowed map of an `integrity`, a `tarball`, or both.
    Pins,
    /// A re-flowed map with another field (`type`, `directory`, `commit`):
    /// what a git or directory entry has, and not what a vendored backend
    /// writes.
    More,
}

/// A `packages:` entry whose `resolution:` map the lock grammar refuses
/// (an anchor, a comment, a layout no measured tool writes).
///
/// When the entry names a vendored artifact, by its key or in the map's
/// text, that this reader cannot read the map does not show that pnpm
/// cannot, so the entry is not gone. In a lock that can wire a vendored
/// artifact it is withheld: not attested, kept by the prune, and written
/// again by the next vendored run. An entry with no map at all is not one
/// pnpm installs from. Any other map that names a Socket patch is
/// diagnosed and ignored.
fn pnpm_unread_entry(
    ctx: &DiscoverCtx<'_>,
    tree: &PnpmTree<'_>,
    package: &PnpmPackage<'_>,
    out: &mut Discovery,
) {
    let (file, label, key) = (tree.file, &tree.label, package.key);
    let tokens = package.resolution_tokens();
    let vendored = match classify_pnpm_key(key) {
        PnpmKey::V9File { path, .. } | PnpmKey::LegacyFile { path } => {
            ctx.locate(path, LocateOpts::LITERAL_CHECKED).vendored
        }
        PnpmKey::Registry { .. } | PnpmKey::Other => None,
    }
    .or_else(|| tokens.iter().find_map(|token| vendor_ref(token)))
    .filter(|_| !tokens.is_empty() && pnpm_lock_wires_vendored(tree));
    if let Some(vref) = vendored {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{label}: packages entry {key:?} names the vendored artifact of patch {} \
                 through {PNPM_MAP_NOT_FLAT} (pnpm writes the map on one line; a formatter \
                 or an edit can leave it in a shape socket-patch does not read), so \
                 {PNPM_RESOLUTION_UNREAD}; not counted. Re-run `socket-patch scan --mode \
                 vendored` or `socket-patch vendor` to write the entry again, and commit \
                 the lock",
                vref.uuid
            ),
        );
        out.withheld.push(super::Recognized {
            uuid: vref.uuid,
            mode: WiringMode::Vendored,
            file: PathBuf::from(file),
        });
    } else if resolution_is_socket_shaped(ctx, package) {
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{label}: packages entry {key:?} references a Socket patch through \
                 {PNPM_MAP_NOT_FLAT}; it is ignored"
            ),
        );
    }
}

/// Classify one `packages:` entry and push its ref, if any.
fn pnpm_entry_ref(
    ctx: &DiscoverCtx<'_>,
    tree: &PnpmTree<'_>,
    package: &PnpmPackage<'_>,
    copies: &mut Vec<PnpmFileCopy>,
    withheld: Option<&mut BTreeSet<String>>,
    out: &mut Discovery,
) {
    let (file, label) = (tree.file, &tree.label);
    let key = package.key;
    let Some((integrity, tarball, reflowed)) = pnpm_pins(package) else {
        pnpm_unread_entry(ctx, tree, package, out);
        return;
    };
    let Some(tarball) = tarball else {
        // The entry of a vendored tarball, by its key, with an integrity
        // and no tarball: what pnpm 11.0.0 to 11.0.2 write when they
        // resolve a `file:` tarball themselves (11.0.3 and later, and pnpm
        // 9, 10 and 12, keep the tarball). The override and the importer
        // still route the package to the artifact, so the entry is not
        // gone; but a frozen install of this lock from an empty store asks
        // the registry for the release and fails on the vendored
        // integrity. It is withheld: not attested, kept by the prune, and
        // written again by the next vendored run.
        let vendored = match classify_pnpm_key(key) {
            PnpmKey::V9File { path, .. } | PnpmKey::LegacyFile { path } => {
                ctx.locate(path, LocateOpts::LITERAL_CHECKED).vendored
            }
            PnpmKey::Registry { .. } | PnpmKey::Other => None,
        };
        if let Some(vref) = vendored.filter(|_| integrity.is_some()) {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{label}: packages entry {key:?} names the vendored artifact of patch {} \
                     but {PNPM_TARBALL_DROPPED} (pnpm 11.0.0 to 11.0.2 write the entry of a \
                     `file:` tarball so when they rewrite the lock; pnpm 11.0.3 and later keep \
                     the tarball). A frozen install of this lock from an empty store asks the \
                     registry for the release and fails on the vendored integrity \
                     (ERR_PNPM_TARBALL_INTEGRITY); not counted. Re-run `socket-patch scan \
                     --mode vendored` or `socket-patch vendor` to write the entry again, and \
                     commit the lock",
                    vref.uuid
                ),
            );
            out.withheld.push(super::Recognized {
                uuid: vref.uuid,
                mode: WiringMode::Vendored,
                file: PathBuf::from(file),
            });
            return;
        }
        // A plain registry entry (integrity only) or a directory/git dep.
        out.resolved_elsewhere_in(file, tree.part, pnpm_registry_key_purl(key));
        copies.extend(pnpm_file_copy(package, true));
        record_pnpm_other_copy(tree, package, out);
        return;
    };
    let integrity = integrity.filter(|sri| is_sri_pin(sri)).map(|sri| {
        if tree.tar_integrity {
            LockIntegrity::TarSri(sri.to_string())
        } else {
            LockIntegrity::Sri(sri.to_string())
        }
    });
    let located = ctx.locate(tarball, LocateOpts::LITERAL_CHECKED);
    if located.vendored.is_some() && reflowed == Reflowed::More {
        // Not the map a vendored backend writes: pnpm picks what it
        // fetches by the map's `type` first, so the tarball beside it does
        // not say what installs.
        pnpm_unread_entry(ctx, tree, package, out);
    } else if let Some(vref) = located.vendored {
        pnpm_vendored_ref(tree, package, tarball, &vref, integrity, out);
    } else if reflowed != Reflowed::No && located.hosted.is_some() {
        // The hosted rewrites splice a map where pnpm wrote it and refuse
        // the re-flowed layout; a pin in it is no ref here either.
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{label}: packages entry {key:?} references a Socket patch through \
                 {PNPM_MAP_NOT_FLAT}; it is ignored"
            ),
        );
    } else if located.decorated_leaf {
        // pnpm fetches the literal file (`#` / `::` included).
        out.diag(
            DIAG_REF_INVALID,
            file,
            format!(
                "{label}: packages entry {key:?} (tarball {tarball:?}) is not a literal \
                 .socket/vendor/npm/<uuid>/<tarball> path; it is ignored"
            ),
        );
    } else if let Some(uuid) = located.hosted {
        let Some(purl) = pnpm_registry_key_purl(key) else {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{label}: packages entry {key:?} resolves from the Socket patch server but \
                     its key is not a registry name@version"
                ),
            );
            return;
        };
        // A lock pnpm does not read pins nothing (see `extract_pnpm_lock`).
        let integrity = match withheld {
            Some(withheld) => {
                withheld.insert(purl.clone());
                None
            }
            None => integrity,
        };
        out.push(
            PatchedRef::hosted(purl, uuid, file, Some(tarball), integrity, true).in_part(tree.part),
        );
    } else {
        // A registry-keyed entry fetching some other tarball, a user's
        // `file:` tarball, or a url-keyed one.
        out.resolved_elsewhere_in(file, tree.part, pnpm_registry_key_purl(key));
        copies.extend(pnpm_file_copy(package, false));
        record_pnpm_other_copy(tree, package, out);
    }
}

/// Whether a root-relative vendored path in this lock names the committed
/// artifact. pnpm resolves a lock's `file:` tarball against the lock's own
/// directory, so only the root lock's root-relative path is the committed
/// artifact. A member lock's names a file under its own directory, which
/// nothing here hashes (no vendor backend writes one there). A Rush lock is
/// installed from Rush's temp directory, and [`extract_pnpm_lock`] has
/// already rebased its paths from there to the root, so a root-relative
/// path in one is the committed artifact.
fn pnpm_lock_wires_vendored(tree: &PnpmTree<'_>) -> bool {
    crate::vendor::pnpm_lock::rush::is_lock_rel(tree.file)
        || Path::new(tree.file)
            .parent()
            .is_none_or(|dir| dir == Path::new(""))
}

/// A vendored packages entry (see [`extract_pnpm`] for the key shapes).
fn pnpm_vendored_ref(
    tree: &PnpmTree<'_>,
    package: &PnpmPackage<'_>,
    tarball: &str,
    vref: &VendorRef,
    integrity: Option<LockIntegrity>,
    out: &mut Discovery,
) {
    let key = package.key;
    let invalid = |out: &mut Discovery, why: &str| {
        out.diag(
            DIAG_REF_INVALID,
            tree.file,
            format!(
                "{}: packages entry {key:?} (tarball {tarball:?}) {why}; it is ignored",
                tree.label
            ),
        );
    };
    if !pnpm_lock_wires_vendored(tree) {
        return invalid(
            out,
            "is a root-relative vendored path in a lock outside the project root, which pnpm \
             resolves against the lock's own directory, not the committed artifact",
        );
    }
    // (name, the key's own `file:` path if the key was rekeyed).
    let (name, key_path) = match classify_pnpm_key(key) {
        // Legacy (v5.4 / v6.0): bare `file:<rel-tgz>` key + `name:` line.
        PnpmKey::LegacyFile { path } => (entry_field(&package.entry, "name"), Some(path)),
        // v9: `name@file:<rel-tgz>`.
        PnpmKey::V9File { name, path } => (Some(name), Some(path)),
        // Registry-form key with a hand-pointed `file:` tarball.
        PnpmKey::Registry { name, version } => {
            return finish_vendored(tree, name, version, vref, integrity, invalid, out)
        }
        PnpmKey::Other => return invalid(out, "has no registry name@version key"),
    };
    if let Some(path) = key_path {
        if vendor_ref(path).map(|k| k.artifact_rel) != Some(vref.artifact_rel.clone()) {
            return invalid(out, "is keyed by a different path than its tarball");
        }
    }
    let Some(name) = name else {
        return invalid(out, "has no (single) `name:` line");
    };
    let Some(version) = entry_field(&package.entry, "version") else {
        return invalid(out, "has no (single) `version:` line");
    };
    finish_vendored(tree, name, version, vref, integrity, invalid, out)
}

fn finish_vendored(
    tree: &PnpmTree<'_>,
    name: &str,
    version: &str,
    vref: &VendorRef,
    integrity: Option<LockIntegrity>,
    invalid: impl Fn(&mut Discovery, &str),
    out: &mut Discovery,
) {
    let Some(purl) = npm_purl(name, version) else {
        return invalid(out, "has unsafe name/version coordinates");
    };
    if !npm_vendored_tarball_names(vref, name, version) {
        return invalid(
            out,
            &format!("names {purl} but its tarball is not that package's vendored npm tarball"),
        );
    }
    out.push(PatchedRef::vendored(purl, vref, tree.file, integrity).in_part(tree.part));
}

/// [`pnpm_registry_key`] (the lock inventory's key grammar) as a validated
/// npm purl.
fn pnpm_registry_key_purl(key: &str) -> Option<String> {
    let (name, version) = pnpm_registry_key(key)?;
    npm_purl(name, version)
}

/// Whether an entry's (unparseable) `resolution:` value carries a Socket
/// hosted url or a root-anchored vendored path
/// ([`PnpmPackage::resolution_tokens`]) — the entry is then worth a
/// diagnostic rather than a silent skip.
fn resolution_is_socket_shaped(ctx: &DiscoverCtx<'_>, package: &PnpmPackage<'_>) -> bool {
    package
        .resolution_tokens()
        .into_iter()
        .any(|tok| vendor_ref(tok).is_some() || ctx.hosted_uuid(tok).is_some())
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::super::*;

    async fn run(p: &Project) -> Discovery {
        p.run(|c, o| Box::pin(super::extract(c, o))).await
    }

    fn lock_with_packages(packages: serde_json::Value) -> String {
        serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": packages,
        })
        .to_string()
    }

    const SRI: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789==";

    /// The committed golden fixture (written by the TS backend — exactly what
    /// a GitHub-app PR leaves behind: no `.socket/` at all).
    #[tokio::test]
    async fn golden_hosted_fixture_yields_the_patch_uuid_not_the_token() {
        let p = Project::new();
        p.copy_fixture("redirect/npm/package-lock-v3/basic/expected");
        let out = run(&p).await;
        assert_refs(
            &out,
            &[(
                "pkg:npm/left-pad@1.3.0",
                "22222222-2222-2222-2222-222222222222",
                WiringMode::Hosted,
            )],
        );
        let r = &out.refs[0];
        assert_eq!(r.source_file, std::path::PathBuf::from("package-lock.json"));
        assert!(r.integrity_required);
        assert!(
            r.lockfile_basis_ok(),
            "the golden lock pins the patched sha512"
        );
        assert!(r
            .url
            .as_deref()
            .unwrap()
            .starts_with("https://patch.socket.dev/"));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// #324: a BOM-prefixed lock (npm reads past the BOM, and the rewriters
    /// now keep it) is discovered like any other, not reported unparseable.
    #[tokio::test]
    async fn bom_prefixed_wired_lock_is_discovered() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        let lock = lock_with_packages(serde_json::json!({
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
        }));
        p.write("package-lock.json", format!("\u{feff}{lock}"));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    #[tokio::test]
    async fn hosted_and_vendored_entries_in_one_lock() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/@scope/pkg-2.0.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                "node_modules/@scope/pkg": { "version": "2.0.0", "resolved": vendored, "integrity": SRI },
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": SRI
                },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted),
                ("pkg:npm/@scope/pkg@2.0.0", UUID_B, WiringMode::Vendored),
            ],
        );
        let v = out
            .refs
            .iter()
            .find(|r| r.mode == WiringMode::Vendored)
            .unwrap();
        assert_eq!(
            v.artifact_rel.as_deref(),
            Some(format!(".socket/vendor/npm/{UUID_B}/@scope/pkg-2.0.0.tgz").as_str())
        );
        assert_eq!(
            v.locked_integrity,
            Some(LockIntegrity::Sri(SRI.to_string()))
        );
    }

    /// A vendored `resolved` whose tarball name carries a `%` is not a
    /// reference: whether the file a package manager opens is the literal
    /// or the decoded one differs by package manager, so one rule refuses
    /// it for all (`vendor_ref`). The uuid stays recognized, so a ledger
    /// entry for it is dead.
    #[tokio::test]
    async fn percent_encoded_vendored_tarball_is_not_a_reference() {
        for (leaf, attested) in [
            ("left-pad-1.3.0.tgz", true),
            ("%6ceft-pad-1.3.0.tgz", false),
            ("left-pad-1.3.0%2etgz", false),
        ] {
            let resolved = format!("file:.socket/vendor/npm/{UUID_B}/{leaf}");
            let p = Project::new();
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/left-pad": { "version": "1.3.0", "resolved": resolved, "integrity": SRI },
                })),
            );
            p.write(
                "pnpm-lock.yaml",
                format!(
                    "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@{resolved}:\n    resolution: \
                     {{integrity: {SRI}, tarball: {resolved}}}\n    version: 1.3.0\n"
                ),
            );
            let out = run(&p).await;
            let files: Vec<&Path> = out.refs.iter().map(|r| r.source_file.as_path()).collect();
            if attested {
                assert_eq!(
                    files,
                    [Path::new("package-lock.json"), Path::new("pnpm-lock.yaml")],
                    "{leaf}"
                );
            } else {
                assert!(files.is_empty(), "{leaf}: {:#?}", out.refs);
                assert!(
                    out.recognized
                        .iter()
                        .any(|r| r.uuid == UUID_B && r.mode == WiringMode::Vendored),
                    "{leaf}: {:#?}",
                    out.recognized
                );
            }
        }
    }

    /// Nested instances and the alias `name` field: the package is the
    /// entry's `name`, not the alias key; nested `node_modules/` keys count.
    #[tokio::test]
    async fn alias_and_nested_instances_resolve_to_the_real_package() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/pad-alias": { "name": "left-pad", "version": "1.3.0", "resolved": url, "integrity": SRI },
                "node_modules/a/node_modules/left-pad": { "version": "1.3.0", "resolved": url, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// Both npm locks are read (npm 12 installs from package-lock.json beside a
    /// committed shrinkwrap), each yielding its own refs; a v2 lock's legacy
    /// `dependencies` mirror is not (its agreeing twin adds nothing). The
    /// twins agree: a lock with no entry for a package would contest it
    /// (#798).
    #[tokio::test]
    async fn both_locks_are_read_and_the_agreeing_mirror_adds_nothing() {
        let a = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let b = format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz");
        let p = Project::new();
        p.write(
            "npm-shrinkwrap.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": a, "integrity": SRI },
                "node_modules/minimist": { "version": "1.2.5", "resolved": b, "integrity": SRI },
            })),
        );
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "node_modules/left-pad": { "version": "1.3.0", "resolved": a, "integrity": SRI },
                    "node_modules/minimist": { "version": "1.2.5", "resolved": b, "integrity": SRI },
                },
                "dependencies": {
                    "minimist": { "version": "1.2.5", "resolved": b, "integrity": SRI },
                    "outer": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/outer/-/outer-1.0.0.tgz",
                        "dependencies": {
                            "minimist": { "version": "1.2.5", "resolved": b, "integrity": SRI }
                        }
                    }
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted),
                ("pkg:npm/minimist@1.2.5", UUID_B, WiringMode::Vendored),
            ],
        );
        assert_eq!(
            out.refs.len(),
            4,
            "one ref per package from each lock; the v2 mirror and its nested \
             legacy copy add nothing: {:#?}",
            out.refs
        );
    }

    /// REGRESSION (npm 12): npm 12 installs from package-lock.json beside a
    /// committed npm-shrinkwrap.json (npm <= 11 from the shrinkwrap). A
    /// package one lock wires to a Socket patch while the other resolves it
    /// from the registry installs unpatched under one of those majors, so it
    /// must NOT become a ref (with no install it would attest from the
    /// lockfile basis) — in either direction, hosted or vendored. The patch
    /// uuid stays recognized, so a ledger claim for it is dead too.
    #[tokio::test]
    async fn a_package_the_sibling_npm_lock_resolves_elsewhere_is_contested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz");
        let registry = |n: &str, v: &str| format!("https://registry.npmjs.org/{n}/-/{n}-{v}.tgz");
        let p = Project::new();
        // Shrinkwrap wires left-pad (hosted); package-lock has it registry.
        // package-lock wires minimist (vendored); shrinkwrap has it registry.
        p.write(
            "npm-shrinkwrap.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                "node_modules/minimist": { "version": "1.2.5", "resolved": registry("minimist", "1.2.5"), "integrity": SRI },
            })),
        );
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": registry("left-pad", "1.3.0"), "integrity": SRI },
                "node_modules/minimist": { "version": "1.2.5", "resolved": vendored, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert!(
            out.refs.is_empty(),
            "contested refs emitted: {:#?}",
            out.refs
        );
        let contested: Vec<&Diag> = out
            .diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
            .collect();
        assert_eq!(contested.len(), 2, "{:#?}", out.diagnostics);
        assert!(contested
            .iter()
            .any(|d| d.file == std::path::Path::new("npm-shrinkwrap.json")
                && d.detail.contains("pkg:npm/left-pad@1.3.0")
                && d.detail.contains("npm >= 12")));
        assert!(contested
            .iter()
            .any(|d| d.file == std::path::Path::new("package-lock.json")
                && d.detail.contains("pkg:npm/minimist@1.2.5")));
        for (label, uuid) in [("UUID_A", UUID_A), ("UUID_B", UUID_B)] {
            assert!(
                out.recognized.iter().any(|r| r.uuid == uuid),
                "{label} must stay recognized (authoritative, dead): {:#?}",
                out.recognized
            );
        }
    }

    /// The agreeing dual-lock state (both locks wired identically — what the
    /// hosted rewriter and the vendor backend now write) is a ref from each
    /// lock.
    #[tokio::test]
    async fn agreeing_dual_npm_locks_both_wire_the_patch() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let wired = lock_with_packages(serde_json::json!({
            "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
        }));
        let p = Project::new();
        p.write("npm-shrinkwrap.json", &wired);
        p.write("package-lock.json", &wired);
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 2, "{:#?}", out.refs);
        assert!(out
            .refs
            .iter()
            .all(|r| r.purl == "pkg:npm/left-pad@1.3.0" && r.uuid == UUID_A));
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// REGRESSION (#798): a twin npm lock with NO entry for the package
    /// contests it too. npm 12 reads package-lock.json beside a committed
    /// shrinkwrap and re-resolves the missing entry from the registry, so
    /// the bytes it installs are unpatched, in either direction, hosted or
    /// vendored. The uuids stay recognized (a ledger claim is dead too).
    #[tokio::test]
    async fn a_sibling_npm_lock_without_the_package_contests_it() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz");
        let registry = |n: &str, v: &str| format!("https://registry.npmjs.org/{n}/-/{n}-{v}.tgz");
        let p = Project::new();
        // Shrinkwrap wires left-pad (hosted); package-lock has no left-pad.
        // package-lock wires minimist (vendored); shrinkwrap has no minimist.
        p.write(
            "npm-shrinkwrap.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                "node_modules/other": { "version": "1.0.0", "resolved": registry("other", "1.0.0"), "integrity": SRI },
            })),
        );
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/minimist": { "version": "1.2.5", "resolved": vendored, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert!(
            out.refs.is_empty(),
            "contested refs emitted: {:#?}",
            out.refs
        );
        let contested: Vec<&Diag> = out
            .diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
            .collect();
        assert_eq!(contested.len(), 2, "{:#?}", out.diagnostics);
        assert!(contested
            .iter()
            .any(|d| d.file == std::path::Path::new("npm-shrinkwrap.json")
                && d.detail.contains("pkg:npm/left-pad@1.3.0")
                && d.detail.contains("no entry")
                && d.detail.contains("npm >= 12")));
        assert!(contested
            .iter()
            .any(|d| d.file == std::path::Path::new("package-lock.json")
                && d.detail.contains("pkg:npm/minimist@1.2.5")
                && d.detail.contains("no entry")));
        for (label, uuid) in [("UUID_A", UUID_A), ("UUID_B", UUID_B)] {
            assert!(
                out.recognized.iter().any(|r| r.uuid == uuid),
                "{label} must stay recognized (authoritative, dead): {:#?}",
                out.recognized
            );
        }
    }

    /// REGRESSION (#899): a shrinkwrap with NO package-lock.json twin is
    /// not attested. npm 12 never reads npm-shrinkwrap.json: it resolves the
    /// tree from the registry and writes a fresh package-lock.json, so the
    /// wiring reaches npm <= 11 only — hosted or vendored. The refs stay
    /// (rollback, remove and list manage them) and are marked
    /// [`UnattestedKind::NpmShrinkwrapOnly`]. A package-lock.json alone, and
    /// a shrinkwrap with a wired twin, still attest.
    #[tokio::test]
    async fn a_shrinkwrap_without_a_package_lock_twin_is_not_attested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz");
        let wired = || {
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                "node_modules/minimist": { "version": "1.2.5", "resolved": vendored, "integrity": SRI },
            }))
        };
        let p = Project::new();
        p.write("npm-shrinkwrap.json", wired());
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 2, "the wiring stays managed: {:#?}", out);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert_eq!(out.unattested.len(), 2, "{:#?}", out.unattested);
        for (purl, uuid) in [
            ("pkg:npm/left-pad@1.3.0", UUID_A),
            ("pkg:npm/minimist@1.2.5", UUID_B),
        ] {
            assert!(
                out.unattested.iter().any(|u| u.purl == purl
                    && u.uuid == uuid
                    && u.kind == UnattestedKind::NpmShrinkwrapOnly
                    && u.file == std::path::Path::new("npm-shrinkwrap.json")
                    && u.detail.contains("no package-lock.json")
                    && u.detail.contains("npm >= 12")
                    && u.detail.contains("re-run the scan")),
                "{purl}: {:#?}",
                out.unattested
            );
        }

        // A twin that exists but does not parse is unusable to npm 12 too,
        // but the detail must not call it missing (or say to create it).
        p.write("package-lock.json", "{ not json");
        let out = run(&p).await;
        assert_eq!(out.unattested.len(), 2, "{:#?}", out.unattested);
        for u in &out.unattested {
            assert!(
                u.kind == UnattestedKind::NpmShrinkwrapOnly
                    && u.detail.contains("cannot be read or parsed")
                    && !u.detail.contains("no package-lock.json")
                    && !u.detail.contains("rename the lock"),
                "{u:#?}"
            );
        }

        // The twin npm 12 reads makes both attestable again.
        p.write("package-lock.json", wired());
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 4, "{:#?}", out.diagnostics);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        // package-lock.json alone is what every npm >= 7 reads.
        let p = Project::new();
        p.write("package-lock.json", wired());
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 2, "{:#?}", out.diagnostics);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// REGRESSION (#798 review): a sibling npm lock holding the wired
    /// package only at ANOTHER version contests it as well. npm keeps that
    /// entry only while it satisfies `package.json` (`^1.3.0` here rejects
    /// 1.2.0), and otherwise fetches the wired version unpatched from the
    /// registry. Covers a top-level and a nested wired copy.
    #[tokio::test]
    async fn a_sibling_npm_lock_with_only_another_version_contests_it() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let registry = |n: &str, v: &str| format!("https://registry.npmjs.org/{n}/-/{n}-{v}.tgz");
        for wired_at in [
            "node_modules/left-pad",
            "node_modules/foo/node_modules/left-pad",
        ] {
            let p = Project::new();
            p.write(
                "package.json",
                serde_json::json!({
                    "name": "app", "version": "1.0.0",
                    "dependencies": { "left-pad": "^1.3.0" },
                })
                .to_string(),
            );
            p.write(
                "npm-shrinkwrap.json",
                lock_with_packages(serde_json::json!({
                    wired_at: { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                })),
            );
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "node_modules/left-pad": { "version": "1.2.0", "resolved": registry("left-pad", "1.2.0"), "integrity": SRI },
                })),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{wired_at}: {:#?}", out.refs);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_UNATTRIBUTABLE],
                "{wired_at}: {:#?}",
                out.diagnostics
            );
            assert!(
                out.diagnostics[0]
                    .detail
                    .contains("has no entry for the package at that version"),
                "{:#?}",
                out.diagnostics
            );
        }
    }

    /// The same `name@version` at a different path in the sibling lock
    /// vouches for the wired one (the lock pair still agrees on what
    /// installs).
    #[tokio::test]
    async fn a_sibling_npm_lock_with_the_version_at_another_path_contests_nothing() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "npm-shrinkwrap.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
            })),
        );
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/foo/node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// REGRESSION: a v2 lock whose `packages` entry was reverted to the
    /// registry while its stale legacy `dependencies` mirror still carries
    /// the Socket url wires NOTHING — npm >= 7 installs from `packages`, so
    /// the mirror ref would have attested an unpatched registry tarball from
    /// the lockfile basis. Same for a vendored mirror entry.
    #[tokio::test]
    async fn stale_legacy_mirror_is_ignored_when_packages_exists() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/left-pad": {
                        "version": "1.3.0",
                        "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                        "integrity": "sha512-ORIG"
                    },
                    "node_modules/minimist": {
                        "version": "1.2.5",
                        "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz",
                        "integrity": "sha512-ORIG"
                    },
                },
                "dependencies": {
                    "left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                    "minimist": { "version": "1.2.5", "resolved": vendored, "integrity": SRI },
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        // Skipped silently, but RECOGNIZED: a ledger record for either
        // mirror patch is dead, never revived from the mirror's text by the
        // CLI's ledger fallback (rule 11).
        assert_eq!(
            out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
            Some(false)
        );
        assert_eq!(
            out.vendored_claim(
                "pkg:npm/minimist@1.2.5",
                UUID_B,
                &format!(".socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz"),
            ),
            Some(false)
        );
    }

    /// v1 locks (no `packages`) are read through the legacy tree.
    #[tokio::test]
    async fn lockfile_v1_dependencies_tree() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 1,
                "dependencies": { "left-pad": { "version": "1.3.0", "resolved": url, "integrity": SRI } }
            })
            .to_string(),
        );
        assert_refs(
            &run(&p).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// #432, lockfileVersion 1: npm 6 writes an alias install as
    /// `"lp": {"version": "npm:left-pad@1.3.0"}`; the node is an install of
    /// left-pad@1.3.0, never of a package named `lp`.
    #[tokio::test]
    async fn lockfile_v1_alias_node_is_its_target() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 1,
                "dependencies": {
                    "lp": { "version": "npm:left-pad@1.3.0", "resolved": url, "integrity": SRI },
                    "@x/lp": { "version": "npm:left-pad@1.3.0", "resolved": url, "integrity": SRI }
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted),
                ("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted),
            ],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// #432: a v2 lock whose `packages` alias entry is wired while its
    /// legacy mirror node (what npm 6 installs from) still resolves to the
    /// registry is NOT attested: npm 6 installs the unpatched bytes. This is
    /// the lock a pre-#432 hosted or vendored run left behind.
    #[tokio::test]
    async fn v2_alias_mirror_left_on_the_registry_contests_the_ref() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let registry = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for wired in [hosted, vendored] {
            let p = Project::new();
            p.write(
                "package-lock.json",
                serde_json::json!({
                    "lockfileVersion": 2,
                    "packages": {
                        "": { "name": "app", "version": "1.0.0" },
                        "node_modules/lp": {
                            "name": "left-pad", "version": "1.3.0",
                            "resolved": wired, "integrity": SRI
                        }
                    },
                    "dependencies": {
                        "lp": {
                            "version": "npm:left-pad@1.3.0",
                            "resolved": registry, "integrity": "sha512-ORIG"
                        }
                    }
                })
                .to_string(),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{wired}: {:#?}", out.refs);
            let diag = out
                .diagnostics
                .iter()
                .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                .unwrap_or_else(|| panic!("{wired}: {:?}", out.diagnostics));
            assert!(
                diag.detail.contains("npm <= 6") && diag.detail.contains(registry),
                "{}",
                diag.detail
            );
        }
    }

    /// #432 (Bugbot on #813): a shrinkwrap whose stale alias mirror still
    /// resolves to the registry is what npm 6 installs from, so it also
    /// contests the SIBLING package-lock.json's ref for the package, not
    /// only its own `packages` ref.
    #[tokio::test]
    async fn stale_alias_mirror_contests_the_sibling_lock_ref() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let registry = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let p = Project::new();
        p.write(
            "npm-shrinkwrap.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/lp": {
                        "name": "left-pad", "version": "1.3.0",
                        "resolved": hosted, "integrity": SRI
                    }
                },
                "dependencies": {
                    "lp": {
                        "version": "npm:left-pad@1.3.0",
                        "resolved": registry, "integrity": "sha512-ORIG"
                    }
                }
            })
            .to_string(),
        );
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/lp": {
                    "name": "left-pad", "version": "1.3.0",
                    "resolved": hosted, "integrity": SRI
                },
            })),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        let files: Vec<&std::path::Path> = out
            .diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
            .map(|d| d.file.as_path())
            .collect();
        assert!(
            files.contains(&std::path::Path::new("npm-shrinkwrap.json"))
                && files.contains(&std::path::Path::new("package-lock.json")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// #432: the same v2 lock with the alias mirror node rewired too (what
    /// hosted and vendored runs now write) is attested once, from
    /// `packages`.
    #[tokio::test]
    async fn v2_alias_mirror_that_agrees_attests() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/lp": {
                        "name": "left-pad", "version": "1.3.0",
                        "resolved": hosted, "integrity": SRI
                    }
                },
                "dependencies": {
                    "lp": { "version": "npm:left-pad@1.3.0", "resolved": hosted, "integrity": SRI }
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }

    /// #879: npm 7-12 `npm install` on a vendored lockfileVersion 2 lock (or
    /// shrinkwrap) re-saves the legacy mirror node without `resolved` (npm
    /// never writes one for a `file:` resolution there), keeping the patched
    /// `integrity`. npm 6 fails closed on that pin, so the mirror agrees and
    /// the `packages` ref is attested — for a plain dep and an alias alike.
    #[tokio::test]
    async fn v2_mirror_without_resolved_but_the_patched_pin_attests() {
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        for lock in ["package-lock.json", "npm-shrinkwrap.json"] {
            for (key, mirror_version) in [("left-pad", "1.3.0"), ("lp", "npm:left-pad@1.3.0")] {
                let p = Project::new();
                p.write(
                    lock,
                    serde_json::json!({
                        "lockfileVersion": 2,
                        "packages": {
                            "": { "name": "app", "version": "1.0.0" },
                            format!("node_modules/{key}"): {
                                "name": "left-pad", "version": "1.3.0",
                                "resolved": vendored, "integrity": SRI
                            }
                        },
                        "dependencies": {
                            key: { "version": mirror_version, "integrity": SRI }
                        }
                    })
                    .to_string(),
                );
                let out = run(&p).await;
                assert_refs(
                    &out,
                    &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
                );
                assert!(
                    out.diagnostics.is_empty(),
                    "{lock} {key}: {:?}",
                    out.diagnostics
                );
            }
        }
    }

    /// #879's boundary: a `resolved`-less mirror node pinned to OTHER bytes
    /// (the registry tarball's integrity) is what npm 6 installs unpatched,
    /// so it still contests the ref (#432).
    #[tokio::test]
    async fn v2_mirror_without_resolved_on_another_pin_contests_the_ref() {
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/left-pad": {
                        "version": "1.3.0", "resolved": vendored, "integrity": SRI
                    }
                },
                "dependencies": {
                    "left-pad": { "version": "1.3.0", "integrity": "sha512-ORIG" }
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains("npm <= 6")),
            "{:?}",
            out.diagnostics
        );
    }

    /// link / inBundle / bundled entries install from somewhere else, so a
    /// Socket URL written there wires nothing.
    #[tokio::test]
    async fn link_and_bundled_entries_wire_nothing() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": {
                    "node_modules/left-pad": { "version": "1.3.0", "resolved": url, "link": true },
                    "node_modules/p/node_modules/left-pad": { "version": "1.3.0", "resolved": url, "inBundle": true },
                },
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        // v1's `bundled: true` (the legacy tree is read only without `packages`).
        let v1 = Project::new();
        v1.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 1,
                "dependencies": {
                    "left-pad": { "version": "1.3.0", "resolved": url, "bundled": true }
                }
            })
            .to_string(),
        );
        let out = run(&v1).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
    }

    /// The `DIAG_REF_UNATTRIBUTABLE` diagnostics that name a bundled copy.
    fn bundled_contests(out: &Discovery) -> Vec<&Diag> {
        out.diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains("bundled"))
            .collect()
    }

    /// #1618: a wired entry the ROOT project bundles is installed from the
    /// lock, so it is a reference; nothing contests it.
    #[tokio::test]
    async fn root_bundled_wired_entry_is_a_ref() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "bundleDependencies": ["left-pad"] },
                "node_modules/left-pad": {
                    "version": "1.3.0", "resolved": hosted, "integrity": SRI, "inBundle": true
                },
            })),
        );
        let out = run(&p).await;
        let refs: Vec<_> = out.refs.iter().map(|r| r.purl.as_str()).collect();
        assert_eq!(refs, ["pkg:npm/left-pad@1.3.0"], "{:#?}", out.diagnostics);
        assert!(bundled_contests(&out).is_empty(), "{:#?}", out.diagnostics);
    }

    /// REGRESSION (#325): the rewired hoisted entry plus an `inBundle` copy
    /// of the SAME `name@version` (npm unpacks it from the parent's tarball,
    /// so no rewire reaches it and it stays unpatched) is NOT attested, in
    /// either mode: the build ships unpatched bytes of that package. The
    /// uuid stays recognized, so the ledger record is dead too, and a
    /// bundled copy of a DIFFERENT version contests nothing.
    #[tokio::test]
    async fn bundled_copy_of_the_same_version_contests_the_wired_entry() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let bundled = serde_json::json!({
            "version": "1.3.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "integrity": "sha512-ORIG",
            "inBundle": true,
        });
        for (label, resolved, uuid, mode) in [
            ("hosted", hosted.clone(), UUID_A, WiringMode::Hosted),
            ("vendored", vendored.clone(), UUID_B, WiringMode::Vendored),
        ] {
            let p = Project::new();
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "node_modules/left-pad": { "version": "1.3.0", "resolved": resolved, "integrity": SRI },
                    "node_modules/bund": { "version": "1.0.0", "resolved": "file:bund-1.0.0.tgz" },
                    "node_modules/bund/node_modules/left-pad": bundled,
                })),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{label}: {:#?}", out.refs);
            // Withheld from attestation, but still the wiring of exactly
            // this version, so rollback / remove / the takeover see it (#828).
            let shadowed: Vec<_> = out
                .shadowed
                .iter()
                .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode))
                .collect();
            assert_eq!(
                shadowed,
                vec![("pkg:npm/left-pad@1.3.0", uuid, mode)],
                "{label}"
            );
            let contested = bundled_contests(&out);
            assert_eq!(contested.len(), 1, "{label}: {:#?}", out.diagnostics);
            assert!(
                contested[0].detail.contains("pkg:npm/left-pad@1.3.0")
                    && contested[0]
                        .detail
                        .contains("node_modules/bund/node_modules/left-pad"),
                "{label}: {:#?}",
                contested[0]
            );
            assert!(out.recognizes(uuid, mode), "{label}: {:#?}", out.recognized);
        }

        // A bundled copy of another version is a different package: the
        // wired entry is still attested.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
                "node_modules/bund/node_modules/left-pad": {
                    "version": "1.2.0",
                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz",
                    "inBundle": true,
                },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(bundled_contests(&out).is_empty(), "{:#?}", out.diagnostics);
    }

    /// REGRESSION (#753): npm 7–11 install a copy beneath a `hasShrinkwrap`
    /// package from that package's own npm-shrinkwrap.json and ignore the
    /// root lock's entry, so a Socket url written there (by a pre-fix scan)
    /// is never a ref, and a registry copy there contests the hoisted
    /// wired entry of the same version, in either mode.
    #[tokio::test]
    async fn shrinkwrapped_copy_is_never_attested_and_contests_the_wired_entry() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let registry = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let sw = serde_json::json!({
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/@bh/sw/-/sw-1.0.0.tgz",
            "integrity": "sha512-SW",
            "hasShrinkwrap": true,
        });
        for (label, resolved) in [("hosted", &hosted), ("vendored", &vendored)] {
            // The only copy is the shrinkwrapped one, rewired in the root lock.
            let p = Project::new();
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "node_modules/@bh/sw": sw,
                    "node_modules/@bh/sw/node_modules/left-pad": {
                        "version": "1.3.0", "resolved": resolved, "integrity": SRI
                    },
                })),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{label}: {:#?}", out.refs);
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                        && d.detail.contains("hasShrinkwrap")
                        && d.detail
                            .contains("node_modules/@bh/sw/node_modules/left-pad")),
                "{label}: {:#?}",
                out.diagnostics
            );
            // A pre-#753 run's wiring of that copy: still the rewriters'
            // own output, so rollback / remove / the takeover unwind it.
            assert!(
                out.shadowed
                    .iter()
                    .any(|r| r.purl == "pkg:npm/left-pad@1.3.0"),
                "{label}: {:#?}",
                out.shadowed
            );

            // A wired hoisted copy beside a registry shrinkwrapped copy.
            let p = Project::new();
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "node_modules/left-pad": { "version": "1.3.0", "resolved": resolved, "integrity": SRI },
                    "node_modules/@bh/sw": sw,
                    "node_modules/@bh/sw/node_modules/left-pad": {
                        "version": "1.3.0", "resolved": registry, "integrity": "sha512-ORIG"
                    },
                })),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{label}: {:#?}", out.refs);
            // The rewriter's own wiring beside the copy it skips
            // (`redirect_npm_shrinkwrapped_instance_skipped`) is withheld
            // from VEX but not lost (#828).
            assert!(
                out.shadowed
                    .iter()
                    .any(|r| r.purl == "pkg:npm/left-pad@1.3.0"),
                "{label}: {:#?}",
                out.shadowed
            );
        }

        // Without `hasShrinkwrap` the nested wired copy is an ordinary ref.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/@bh/sw": { "version": "1.0.0", "resolved": "https://registry.npmjs.org/@bh/sw/-/sw-1.0.0.tgz" },
                "node_modules/@bh/sw/node_modules/left-pad": {
                    "version": "1.3.0", "resolved": hosted, "integrity": SRI
                },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// REGRESSION (#325), lockfileVersion 1: a `bundled: true` copy nested in
    /// the parent's `dependencies` contests the wired top-level entry the
    /// same way.
    #[tokio::test]
    async fn v1_bundled_copy_contests_the_wired_entry() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 1,
                "dependencies": {
                    "left-pad": { "version": "1.3.0", "resolved": url, "integrity": SRI },
                    "bund": {
                        "version": "1.0.0",
                        "resolved": "file:bund-1.0.0.tgz",
                        "dependencies": {
                            "left-pad": { "version": "1.3.0", "bundled": true }
                        }
                    }
                }
            })
            .to_string(),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(bundled_contests(&out).len(), 1, "{:#?}", out.diagnostics);
    }

    /// REGRESSION (#325): the bundled copy sits in the OTHER npm lock of the
    /// pair (npm <= 11 installs from the shrinkwrap, npm 12 from
    /// package-lock.json). Either way that lock's install unpacks the
    /// unpatched copy, so the ref is not attested.
    #[tokio::test]
    async fn bundled_copy_in_the_sibling_npm_lock_contests_the_ref() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let wired = serde_json::json!({
            "version": "1.3.0", "resolved": hosted, "integrity": SRI,
        });
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({ "node_modules/left-pad": wired.clone() })),
        );
        p.write(
            "npm-shrinkwrap.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": wired,
                "node_modules/bund/node_modules/left-pad": {
                    "version": "1.3.0", "inBundle": true,
                },
            })),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(bundled_contests(&out).len(), 2, "{:#?}", out.diagnostics);
    }

    /// The `DIAG_REF_UNATTRIBUTABLE` diagnostics that name an unwired copy
    /// in the ref's own lock.
    fn same_lock_contests(out: &Discovery) -> Vec<&Diag> {
        out.diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains("another entry"))
            .collect()
    }

    /// REGRESSION (#588): the lock rewires one copy of `name@version`
    /// (`packages/a/node_modules/is-number`), but a second entry for the
    /// SAME `name@version` in the SAME lock (a workspace member added after
    /// vendoring, then `npm install`) still resolves from the registry.
    /// `npm ci` installs that copy unpatched, so the ref is not attested, in
    /// either mode, and the uuid stays recognized (the ledger record is dead
    /// too). A registry copy of a DIFFERENT version contests nothing.
    #[tokio::test]
    async fn issue_588_unwired_registry_copy_in_the_same_lock_contests_the_ref() {
        let hosted = hosted_url("npm", "is-number", "6.0.0", UUID_A, "is-number-6.0.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/is-number-6.0.0.tgz");
        let registry =
            |v: &str| format!("https://registry.npmjs.org/is-number/-/is-number-{v}.tgz");
        for (label, resolved, uuid, mode) in [
            ("hosted", hosted.clone(), UUID_A, WiringMode::Hosted),
            ("vendored", vendored.clone(), UUID_B, WiringMode::Vendored),
        ] {
            let p = Project::new();
            p.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "packages/a": { "name": "a", "version": "1.0.0" },
                    "packages/b": { "name": "b", "version": "1.0.0" },
                    "node_modules/a": { "resolved": "packages/a", "link": true },
                    "node_modules/b": { "resolved": "packages/b", "link": true },
                    "node_modules/is-number": { "version": "7.0.0", "resolved": registry("7.0.0"), "integrity": "sha512-SEVEN" },
                    "packages/a/node_modules/is-number": { "version": "6.0.0", "resolved": resolved, "integrity": SRI },
                    "packages/b/node_modules/is-number": { "version": "6.0.0", "resolved": registry("6.0.0"), "integrity": "sha512-ORIG" },
                })),
            );
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{label}: {:#?}", out.refs);
            let contested = same_lock_contests(&out);
            assert_eq!(contested.len(), 1, "{label}: {:#?}", out.diagnostics);
            assert!(
                contested[0].detail.contains("pkg:npm/is-number@6.0.0")
                    && contested[0]
                        .detail
                        .contains("packages/b/node_modules/is-number")
                    && contested[0].detail.contains("re-run"),
                "{label}: {:#?}",
                contested[0]
            );
            assert!(out.recognizes(uuid, mode), "{label}: {:#?}", out.recognized);
        }

        // Control: the only other copy is a different version (7.0.0 above),
        // so the wired 6.0.0 entry is still attested.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/is-number": { "version": "7.0.0", "resolved": registry("7.0.0"), "integrity": "sha512-SEVEN" },
                "packages/a/node_modules/is-number": { "version": "6.0.0", "resolved": hosted, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/is-number@6.0.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(
            same_lock_contests(&out).is_empty(),
            "{:#?}",
            out.diagnostics
        );
    }

    /// REGRESSION (#1195): a ref withheld because another copy of its
    /// `name@version` that a re-run can rewire resolves elsewhere (another
    /// entry of the same lock, the twin lock resolving it from the registry
    /// or missing it) is kept in `rewirable`, so the rollout's recorded view
    /// (`HostedPin::recorded`) still reads the patch as the project's while
    /// the management commands' pins (`HostedPin::all`) and attestation do
    /// not. A wired lock with no other copy withholds nothing.
    #[tokio::test]
    async fn issue_1195_rewirable_refs_stay_recorded_pins() {
        use crate::patch::redirect::upstream::HostedPin;
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let registry = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let wired = serde_json::json!({ "version": "1.3.0", "resolved": hosted, "integrity": SRI });
        let upstream = serde_json::json!({
            "version": "1.3.0", "resolved": registry, "integrity": "sha512-ORIG"
        });
        let pinned_lock = lock_with_packages(serde_json::json!({ "node_modules/left-pad": wired }));
        let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
            (
                "npm: alias of the same version in the same lock",
                vec![(
                    "package-lock.json",
                    lock_with_packages(serde_json::json!({
                        "node_modules/left-pad": wired,
                        "node_modules/lp": {
                            "name": "left-pad", "version": "1.3.0",
                            "resolved": registry, "integrity": "sha512-ORIG"
                        },
                    })),
                )],
            ),
            (
                "twin lock resolving it from the registry",
                vec![
                    ("package-lock.json", pinned_lock.clone()),
                    (
                        "npm-shrinkwrap.json",
                        lock_with_packages(
                            serde_json::json!({ "node_modules/left-pad": upstream }),
                        ),
                    ),
                ],
            ),
            (
                "twin lock without the package",
                vec![
                    ("package-lock.json", pinned_lock.clone()),
                    (
                        "npm-shrinkwrap.json",
                        lock_with_packages(serde_json::json!({})),
                    ),
                ],
            ),
        ];
        let pair = (String::from("pkg:npm/left-pad@1.3.0"), String::from(UUID_A));
        let pairs = |pins: Vec<HostedPin>| -> Vec<(String, String)> {
            pins.into_iter().map(|p| (p.purl, p.uuid)).collect()
        };
        for (case, files) in cases {
            let p = Project::new();
            for (file, text) in &files {
                p.write(file, text);
            }
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{case}: {:#?}", out.refs);
            assert!(out.shadowed.is_empty(), "{case}: {:#?}", out.shadowed);
            assert!(HostedPin::all(&out).is_empty(), "{case}");
            assert_eq!(
                pairs(HostedPin::recorded(&out)),
                [pair.clone()],
                "{case}: {:#?}",
                out.diagnostics
            );
        }

        // Control: the pin alone is attributable and withholds nothing.
        let p = Project::new();
        p.write("package-lock.json", pinned_lock);
        let out = run(&p).await;
        assert!(out.rewirable.is_empty(), "{:#?}", out.rewirable);
        assert_eq!(
            pairs(HostedPin::all(&out)),
            pairs(HostedPin::recorded(&out))
        );
        assert_eq!(pairs(HostedPin::all(&out)), [pair]);
    }

    /// #490: a git edge the project's `overrides` send to the registry is
    /// a registry install, so its Socket wiring is attested.
    #[tokio::test]
    async fn issue_490_a_git_edge_overridden_to_the_registry_is_attested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        for (wiring, resolved) in [("hosted", &hosted), ("vendored", &vendored)] {
            for (overrides, attested) in [
                (None, false),
                (Some(r#"{"left-pad":"1.3.0"}"#), true),
                (Some(r#"{"left-pad":"github:someone/left-pad"}"#), false),
            ] {
                let p = Project::new();
                p.write(
                    "package-lock.json",
                    lock_with_packages(serde_json::json!({
                        "": { "name": "app", "version": "1.0.0",
                              "dependencies": { "pkga": "file:pkga-1.0.0.tgz" } },
                        "node_modules/pkga": {
                            "version": "1.0.0",
                            "resolved": "file:pkga-1.0.0.tgz",
                            "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
                        },
                        "node_modules/left-pad": {
                            "version": "1.3.0", "resolved": resolved, "integrity": SRI
                        },
                    })),
                );
                if let Some(overrides) = overrides {
                    p.write(
                        "package.json",
                        format!(
                            r#"{{"name":"app","dependencies":{{"pkga":"file:pkga-1.0.0.tgz"}},"overrides":{overrides}}}"#
                        ),
                    );
                }
                let out = run(&p).await;
                assert_eq!(
                    out.refs.len(),
                    usize::from(attested),
                    "{wiring} / {overrides:?}: {:#?}",
                    out.diagnostics
                );
            }
        }
    }

    /// #1965: a registry range the root `overrides` swap for a remote
    /// tarball url is installed from that url, so a copy a pre-#1965 run
    /// wired is not attested. The wiring is still the rewriters' own
    /// output, so it stays shadowed for rollback / remove to unwind.
    #[tokio::test]
    async fn issue_1965_a_registry_edge_overridden_to_a_url_is_not_attested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let tarball = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for (wiring, resolved) in [("hosted", &hosted), ("vendored", &vendored)] {
            for (overrides, attested) in [
                (None, true),
                (Some(r#"{"left-pad":"1.3.0"}"#.to_string()), true),
                (Some(format!(r#"{{"left-pad":"{tarball}"}}"#)), false),
                (
                    Some(format!(r#"{{"foo":{{"left-pad":"{tarball}"}}}}"#)),
                    false,
                ),
            ] {
                let p = Project::new();
                p.write(
                    "package-lock.json",
                    lock_with_packages(serde_json::json!({
                        "": { "name": "app", "version": "1.0.0",
                              "dependencies": { "foo": "file:foo-1.0.0.tgz" } },
                        "node_modules/foo": {
                            "version": "1.0.0",
                            "resolved": "file:foo-1.0.0.tgz",
                            "dependencies": { "left-pad": "^1.3.0" }
                        },
                        "node_modules/left-pad": {
                            "version": "1.3.0", "resolved": resolved, "integrity": SRI
                        },
                    })),
                );
                if let Some(overrides) = &overrides {
                    p.write(
                        "package.json",
                        format!(
                            r#"{{"name":"app","dependencies":{{"foo":"file:foo-1.0.0.tgz"}},"overrides":{overrides}}}"#
                        ),
                    );
                }
                let out = run(&p).await;
                assert_eq!(
                    out.refs.len(),
                    usize::from(attested),
                    "{wiring} / {overrides:?}: {:#?}",
                    out.diagnostics
                );
                if !attested {
                    assert!(
                        diag_codes(&out).contains(&DIAG_REF_UNATTRIBUTABLE),
                        "{wiring} / {overrides:?}: {:?}",
                        diag_codes(&out)
                    );
                    assert_eq!(
                        out.shadowed.len(),
                        1,
                        "{wiring} / {overrides:?}: the old wiring stays unwindable"
                    );
                }
            }
        }
    }

    /// #326: a Socket-wired entry npm installs from a git / url / `file:`
    /// spec (a lock rewired before the rewriters refused these, or by
    /// hand) wires nothing, and neither does a wired registry copy while a
    /// non-registry copy of the same version stays unpatched beside it.
    #[tokio::test]
    async fn entries_npm_installs_from_a_non_registry_spec_are_not_attested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let tarball = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for spec in [
            "github:stevemao/left-pad#v1.3.0",
            tarball,
            "file:../left-pad-1.3.0.tgz",
        ] {
            for (wiring, resolved) in [("hosted", &hosted), ("vendored", &vendored)] {
                let p = Project::new();
                p.write(
                    "package-lock.json",
                    lock_with_packages(serde_json::json!({
                        "": { "name": "app", "version": "1.0.0",
                              "dependencies": { "left-pad": spec } },
                        "node_modules/left-pad": {
                            "version": "1.3.0", "resolved": resolved, "integrity": SRI
                        },
                    })),
                );
                let out = run(&p).await;
                assert!(
                    out.refs.is_empty(),
                    "{spec} / {wiring}: {} refs",
                    out.refs.len()
                );
                assert!(
                    diag_codes(&out).contains(&DIAG_REF_UNATTRIBUTABLE),
                    "{spec} / {wiring}: {:?}",
                    diag_codes(&out)
                );
                // The non-registry entry itself carries the wiring: no
                // Socket rewriter writes that, so it is not shadowed either.
                assert!(
                    out.shadowed.is_empty(),
                    "{spec} / {wiring}: {:#?}",
                    out.shadowed
                );
            }
        }
        // Transitive: the hoisted copy is wired, a nested git copy of the
        // same version is not.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0",
                      "dependencies": { "a": "^1.0.0", "left-pad": "^1.3.0" } },
                "node_modules/a": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                    "dependencies": { "left-pad": "stevemao/left-pad#v1.3.0" }
                },
                "node_modules/a/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba"
                },
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
            })),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{} refs", out.refs.len());
        let diag = out
            .diagnostics
            .iter()
            .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
            .unwrap_or_else(|| panic!("{:?}", out.diagnostics));
        assert!(
            diag.detail.contains("node_modules/a/node_modules/left-pad"),
            "{}",
            diag.detail
        );
        // The hoisted wiring is the hosted rewriter's own output beside a
        // copy it skips: withheld from VEX, still unwound by rollback /
        // remove / the takeover (#828).
        assert_eq!(
            out.shadowed
                .iter()
                .map(|r| (r.purl.as_str(), r.uuid.as_str()))
                .collect::<Vec<_>>(),
            vec![("pkg:npm/left-pad@1.3.0", UUID_A)],
            "{:#?}",
            out.shadowed
        );
        // Control: a registry spec keeps the ref.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0",
                      "dependencies": { "left-pad": "^1.3.0" } },
                "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
            })),
        );
        assert_eq!(run(&p).await.refs.len(), 1);
    }

    /// #1511: npm records a `file:` DIRECTORY dependency as a versionless
    /// link entry whose source directory's own entry carries the package.
    /// Under `install-strategy=nested` one workspace member's registry copy
    /// is wired while another member's `file:` directory copy of the same
    /// release installs from that directory, unpatched: the ref is withheld
    /// (#1482 is the hosted rewriter's half). Controls: a directory holding
    /// ANOTHER version, and a workspace member linked without a `file:`
    /// spec, contest nothing.
    #[tokio::test]
    async fn a_file_directory_link_copy_of_the_same_release_is_not_attested() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let lock = |resolved: &str, source: serde_json::Value| {
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0", "workspaces": ["packages/*"] },
                "lpdir": source,
                "node_modules/a": { "resolved": "packages/a", "link": true },
                "node_modules/b": { "resolved": "packages/b", "link": true },
                "packages/a": { "name": "a", "version": "1.0.0",
                                "dependencies": { "left-pad": "1.3.0" } },
                "packages/a/node_modules/left-pad": {
                    "version": "1.3.0", "resolved": resolved, "integrity": SRI
                },
                "packages/b": { "name": "b", "version": "1.0.0",
                                "dependencies": { "left-pad": "file:../../lpdir" } },
                "packages/b/node_modules/left-pad": { "resolved": "lpdir", "link": true },
            }))
        };
        // npm omits the source's `name` when it matches the folder name, so
        // both spellings are covered.
        let named = serde_json::json!({ "name": "left-pad", "version": "1.3.0" });
        let unnamed = serde_json::json!({ "version": "1.3.0" });
        for (wiring, resolved) in [("hosted", &hosted), ("vendored", &vendored)] {
            for (label, source) in [("named", &named), ("folder-named", &unnamed)] {
                let p = Project::new();
                let text = lock(resolved, source.clone());
                // The folder-named source spells its identity by the
                // directory, so name the directory after the package.
                let text = if label == "folder-named" {
                    text.replace("lpdir", "left-pad")
                } else {
                    text
                };
                p.write("package-lock.json", text);
                let out = run(&p).await;
                assert!(
                    out.refs.is_empty(),
                    "{wiring} / {label}: {} refs",
                    out.refs.len()
                );
                let diag = out
                    .diagnostics
                    .iter()
                    .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                    .unwrap_or_else(|| panic!("{wiring} / {label}: {:?}", out.diagnostics));
                assert!(
                    diag.detail.contains("packages/b/node_modules/left-pad"),
                    "{wiring} / {label}: {}",
                    diag.detail
                );
                // The registry copy's wiring is the rewriters' own output
                // beside a copy they skip: still unwound (#828).
                assert_eq!(out.shadowed.len(), 1, "{wiring} / {label}");
            }
        }
        // Control: the directory holds another release.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock(
                &vendored,
                serde_json::json!({ "name": "left-pad", "version": "1.2.0" }),
            ),
        );
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 1, "{:?}", out.diagnostics);
        assert!(!diag_codes(&out).contains(&DIAG_REF_UNATTRIBUTABLE));
        // Control: a workspace member that is itself `left-pad@1.3.0`,
        // linked by the workspace (no `file:` spec), is first-party source.
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0", "workspaces": ["packages/*"] },
                "node_modules/a": { "resolved": "packages/a", "link": true },
                "node_modules/left-pad": { "resolved": "packages/left-pad", "link": true },
                "packages/a": { "name": "a", "version": "1.0.0",
                                "dependencies": { "left-pad": "1.3.0" } },
                "packages/a/node_modules/left-pad": {
                    "version": "1.3.0", "resolved": vendored, "integrity": SRI
                },
                "packages/left-pad": { "name": "left-pad", "version": "1.3.0" },
            })),
        );
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 1, "{:?}", out.diagnostics);
    }

    /// Negative shapes: a uuid on a foreign host, a placeholder token, the
    /// root and workspace-member keys, and an escaping vendored path.
    #[tokio::test]
    async fn non_socket_and_unsafe_references_are_not_refs() {
        let foreign = format!("https://evil.example/patch/npm/{TOKEN}/{UUID_A}/left-pad-1.3.0.tgz");
        let placeholder = "https://patch.socket.dev/patch/npm/tok/uuid/left-pad-1.3.0.tgz";
        let good = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0", "resolved": good },
                "packages/member": { "name": "member", "version": "1.0.0", "resolved": good },
                "node_modules/a": { "version": "1.0.0", "resolved": foreign, "integrity": SRI },
                "node_modules/b": { "version": "1.0.0", "resolved": placeholder, "integrity": SRI },
                "node_modules/c": {
                    "version": "1.0.0",
                    "resolved": format!("file:../.socket/vendor/npm/{UUID_B}/c-1.0.0.tgz"),
                    "integrity": SRI
                },
            })),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(
            out.diagnostics.is_empty(),
            "plain non-Socket entries are silent: {:?}",
            out.diagnostics
        );
    }

    /// A Socket-shaped entry that fails validation is DIAGNOSED (the user
    /// should know a wired patch is being ignored), never attested.
    #[tokio::test]
    async fn invalid_socket_entries_are_diagnosed() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                // No version.
                "node_modules/left-pad": { "resolved": url },
                // Unsafe name smuggled through the alias `name` field.
                "node_modules/x": { "name": "../../etc", "version": "1.0.0", "resolved": url },
                // Vendored leaf names another package than the entry.
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": format!("file:.socket/vendor/npm/{UUID_B}/minimist-1.2.5.tgz")
                },
            })),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID; 3],
            "{:#?}",
            out.diagnostics
        );
    }

    /// REGRESSION (#2539): a vendored tarball is named after the entry the
    /// writer rewired, `[@scope/]<name>-<version>.tgz`, and the reader holds
    /// that name and version. Its file name was split by guess instead, at
    /// the last `-` before a digit, so `left-pad-1.3.1-0.tgz` was read as
    /// the package `left-pad-1.3.1` at `0`. The entry was then diagnosed as
    /// wired to another package's tarball: `vex` omitted the package,
    /// `vendor --check` called the dependency removed and `scan --prune`
    /// reverted the patch. `npm version prerelease` writes `1.3.1-0`, and
    /// React publishes `19.0.0-rc-66855b96-20241106`.
    #[tokio::test]
    async fn vendored_tarball_of_a_digit_led_prerelease_is_its_packages_tarball() {
        let mut wrong: Vec<String> = Vec::new();
        for (name, version) in [
            ("left-pad", "1.3.0"),
            ("left-pad", "1.3.1-rc.0"),
            ("left-pad", "1.3.1-0"),
            ("left-pad", "2.0.0-beta-3"),
            ("react", "19.0.0-rc-66855b96-20241106"),
            ("react", "0.0.0-experimental-4c12339ce-20240408"),
            ("@scope/pkg", "2.0.0-beta-3"),
        ] {
            let purl = format!("pkg:npm/{name}@{version}");
            let rel = format!(".socket/vendor/npm/{UUID_B}/{name}-{version}.tgz");

            let npm = Project::new();
            let node = format!("node_modules/{name}");
            npm.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "": { "name": "app", "version": "1.0.0" },
                    node: {
                        "version": version,
                        "resolved": format!("file:{rel}"),
                        "integrity": SRI,
                    },
                })),
            );

            // The lock `vendor` writes for pnpm 9 and newer, with the
            // override declared in `package.json`. A scoped key is quoted.
            let pnpm = Project::new();
            let key = match name.starts_with('@') {
                true => format!("'{name}@file:{rel}'"),
                false => format!("{name}@file:{rel}"),
            };
            let selector = match name.starts_with('@') {
                true => format!("'{name}@{version}'"),
                false => format!("{name}@{version}"),
            };
            let dependency = match name.starts_with('@') {
                true => format!("'{name}'"),
                false => name.to_string(),
            };
            pnpm.write(
                "pnpm-lock.yaml",
                format!(
                    "lockfileVersion: '9.0'\n\noverrides:\n  {selector}: file:{rel}\n\n\
                     importers:\n\n  .:\n    dependencies:\n      {dependency}:\n        \
                     specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
                     {key}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
                     version: {version}\n\nsnapshots:\n\n  {key}: {{}}\n"
                ),
            );
            let mut manifest = serde_json::json!({ "name": "app" });
            manifest["dependencies"][name] = version.into();
            manifest["pnpm"]["overrides"][format!("{name}@{version}")] =
                format!("file:{rel}").into();
            pnpm.write("package.json", manifest.to_string());

            for (lock, p) in [("package-lock.json", &npm), ("pnpm-lock.yaml", &pnpm)] {
                let out = run(p).await;
                let refs: Vec<_> = out
                    .refs
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.artifact_rel.as_deref()))
                    .collect();
                if refs != [(purl.as_str(), UUID_B, Some(rel.as_str()))]
                    || !out.diagnostics.is_empty()
                {
                    let details: Vec<_> = out.diagnostics.iter().map(|d| &d.detail).collect();
                    wrong.push(format!("{lock}, {purl}: refs {refs:?}, {details:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The other side of the same rule: an entry wired to anything but the
    /// file the writer names after it is diagnosed and wires nothing. The
    /// last three rows are names the guessing parser read as the entry's
    /// own: it took a directory, cut a `?…` off as a purl qualifier and
    /// trimmed a space.
    #[tokio::test]
    async fn vendored_tarball_named_after_another_release_is_not_a_ref() {
        for (name, version, leaf) in [
            // Another package at the same version.
            ("left-pad", "1.3.1-0", "right-pad-1.3.1-0.tgz"),
            // Its own release without, or with another, prerelease.
            ("left-pad", "1.3.1-0", "left-pad-1.3.1.tgz"),
            ("left-pad", "1.3.1-0", "left-pad-1.3.1-1.tgz"),
            ("left-pad", "1.3.1", "left-pad-1.3.1-0.tgz"),
            // A name that only ends like the entry's, and a version that is
            // only the end of the file's.
            ("pad", "1.3.1-0", "left-pad-1.3.1-0.tgz"),
            ("left-pad", "0", "left-pad-1.3.1-0.tgz"),
            // The scope is part of the name.
            ("@scope/pkg", "2.0.0-beta-3", "pkg-2.0.0-beta-3.tgz"),
            ("pkg", "2.0.0-beta-3", "@scope/pkg-2.0.0-beta-3.tgz"),
            // Another spelling of the name.
            ("left-pad", "1.3.0", "Left-Pad-1.3.0.tgz"),
            // Not a tarball. The third row is the directory a vlt project
            // vendors, which no npm or pnpm lock is wired to.
            ("left-pad", "1.3.1-0", "left-pad-1.3.1-0"),
            ("left-pad", "1.3.1-0", "left-pad-1.3.1-0.tgz/package"),
            ("left-pad", "1.3.0", "left-pad-1.3.0/node_modules/left-pad"),
            // A file of another name beside the artifact.
            ("left-pad", "1.3.0", "left-pad-1.3.0?x.tgz"),
            ("left-pad", "1.3.0", "left-pad-1.3.0 .tgz"),
        ] {
            let case = format!("{name}@{version} wired to {leaf}");
            let rel = format!(".socket/vendor/npm/{UUID_B}/{leaf}");
            let npm = Project::new();
            let node = format!("node_modules/{name}");
            npm.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "": { "name": "app", "version": "1.0.0" },
                    node: {
                        "version": version,
                        "resolved": format!("file:{rel}"),
                        "integrity": SRI,
                    },
                })),
            );
            let pnpm = Project::new();
            let key = match name.starts_with('@') || leaf.starts_with('@') {
                true => format!("'{name}@file:{rel}'"),
                false => format!("{name}@file:{rel}"),
            };
            pnpm.write(
                "pnpm-lock.yaml",
                format!(
                    "lockfileVersion: '9.0'\n\npackages:\n\n  {key}:\n    resolution: \
                     {{integrity: {SRI}, tarball: file:{rel}}}\n    version: {version}\n"
                ),
            );
            for (lock, p) in [("package-lock.json", &npm), ("pnpm-lock.yaml", &pnpm)] {
                let out = run(p).await;
                assert!(out.refs.is_empty(), "{lock}, {case}: {:#?}", out.refs);
                assert!(
                    out.diagnostics.iter().any(|d| d.code == DIAG_REF_INVALID
                        && d.detail.contains("not that package's vendored npm tarball")),
                    "{lock}, {case}: {:#?}",
                    out.diagnostics
                );
            }
        }
    }

    /// npm and pnpm read a `file:` spec as a LITERAL path:
    /// `…/foo-1.0.0.tgz#evil.tgz` is a file of that name (npm-package-arg
    /// keeps the `#…` in the fetch spec; verified with npm 11 and pnpm 11),
    /// not the committed `foo-1.0.0.tgz` beside it. Cutting the `#…` would
    /// verify the good tarball while the build installs the other one, so
    /// the entry is diagnosed and wires nothing — and the uuid it mentions is
    /// still recognized, so a vendor-ledger claim for it is dead (rule 11).
    #[tokio::test]
    async fn a_decorated_vendored_leaf_names_another_file_and_is_not_a_ref() {
        let good = format!(".socket/vendor/npm/{UUID_B}/foo-1.0.0.tgz");
        for spec in [
            format!("file:{good}#evil.tgz"),
            format!("file:{good}::locator=x"),
        ] {
            let npm = Project::new();
            npm.write(
                "package-lock.json",
                lock_with_packages(serde_json::json!({
                    "node_modules/foo": {
                        "version": "1.0.0",
                        "resolved": spec,
                        "integrity": SRI,
                    },
                })),
            );
            let pnpm = Project::new();
            pnpm.write(
                "pnpm-lock.yaml",
                format!(
                    "lockfileVersion: '9.0'\n\npackages:\n\n  foo@{spec}:\n    resolution: \
                     {{integrity: {SRI}, tarball: {spec}}}\n    version: 1.0.0\n"
                ),
            );
            for p in [&npm, &pnpm] {
                let out = run(p).await;
                assert!(out.refs.is_empty(), "{spec}: {:#?}", out.refs);
                assert_eq!(
                    diag_codes(&out),
                    vec![DIAG_REF_INVALID],
                    "{spec}: {:#?}",
                    out.diagnostics
                );
                assert_eq!(
                    out.vendored_claim("pkg:npm/foo@1.0.0", UUID_B, &good),
                    Some(false),
                    "{spec}"
                );
            }
        }
    }

    /// A hosted entry that lost its pin (hand-edited): still a ref — its
    /// installed tree can verify it — but not lockfile-attestable.
    #[tokio::test]
    async fn pinless_hosted_entry_cannot_use_the_lockfile_basis() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/left-pad": { "version": "1.3.0", "resolved": url },
            })),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(!out.refs[0].lockfile_basis_ok());
    }

    /// `--patch-server-url` deployments (staging, local test servers) count.
    #[tokio::test]
    async fn configured_patch_server_origin_is_accepted() {
        let url = format!("http://127.0.0.1:4545/patch/npm/{TOKEN}/{UUID_A}/left-pad-1.3.0.tgz");
        let lock = lock_with_packages(serde_json::json!({
            "node_modules/left-pad": { "version": "1.3.0", "resolved": url, "integrity": SRI },
        }));
        let without = Project::new();
        without.write("package-lock.json", &lock);
        assert!(run(&without).await.refs.is_empty());
        let with = Project::new().with_origin("http://127.0.0.1:4545");
        with.write("package-lock.json", &lock);
        assert_refs(
            &run(&with).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    #[tokio::test]
    async fn malformed_lock_is_diagnosed_not_fatal() {
        let p = Project::new();
        p.write("package-lock.json", "{ not json");
        let out = run(&p).await;
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE]);
    }

    /// A FIFO squatting the lock name fails fast (guarded read) instead of
    /// wedging discovery forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_is_unreadable_not_a_hang() {
        let p = Project::new();
        let path = p.root().join("package-lock.json");
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: plain mkfifo(3) on a NUL-terminated path we own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let out = tokio::time::timeout(std::time::Duration::from_secs(10), run(&p))
            .await
            .expect("discovery must not block on a FIFO");
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
    }

    // ── pnpm ─────────────────────────────────────────────────────────────

    use crate::patch::redirect::{rewrite_registry_redirect, DepOverride, Integrity};

    /// The patched tarball's sha512 the hosted rewriter pins.
    const PNPM_SRI: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789abcdefABCDEF==";

    /// A hosted override for `name@1.3.0` under `uuid` — the exact input
    /// `scan --mode hosted` hands the rewriter.
    fn pnpm_override(name: &str, uuid: &str, origin: Option<&str>) -> DepOverride {
        let (namespace, bare) = name
            .rsplit_once('/')
            .map_or((None, name), |(ns, n)| (Some(ns.to_string()), n));
        let leaf = format!("{bare}-1.3.0.tgz");
        let url = match origin {
            Some(o) => format!("{o}/patch/npm/{name}/1.3.0/{TOKEN}/{uuid}/{leaf}"),
            None => hosted_url("npm", name, "1.3.0", uuid, &leaf),
        };
        DepOverride {
            ecosystem: "npm".into(),
            name: bare.into(),
            namespace,
            version: "1.3.0".into(),
            token: TOKEN.into(),
            patch_uuid: uuid.into(),
            artifact_url: url,
            npm_registry_url: None,
            registry_override: None,
            integrity: Integrity {
                sha512: Some(PNPM_SRI.into()),
                ..Default::default()
            },
        }
    }

    /// Run the REAL hosted rewriter over `lock` (at root-relative `path`) and
    /// return the rewritten text — so the tests read back exactly what our
    /// own tool writes, never a hand-imitation of it.
    fn hosted_rewrite(path: &str, lock: &str, deps: &[DepOverride]) -> String {
        let files = std::collections::BTreeMap::from([(path.to_string(), lock.to_string())]);
        let r = rewrite_registry_redirect(&files, deps);
        assert!(r.warnings.is_empty(), "{path}: {:?}", r.warnings);
        r.files
            .get(path)
            .unwrap_or_else(|| panic!("{path}: rewriter changed nothing"))
            .clone()
    }

    fn assert_hosted_pin(out: &Discovery, source: &str) {
        for r in &out.refs {
            assert_eq!(r.source_file, std::path::PathBuf::from(source));
            assert!(r.integrity_required, "{r:?}");
            assert_eq!(
                r.locked_integrity,
                Some(LockIntegrity::Sri(PNPM_SRI.into())),
                "{r:?}"
            );
            assert!(r.lockfile_basis_ok(), "{r:?}");
        }
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// #935: pnpm installs a `file:` directory or `file:` tarball copy of
    /// the wired name@version from the user's own bytes, so a hosted pin of
    /// the registry entry in the SAME lock is not attested: the ref is
    /// dropped with a diagnostic naming the copy (v9 keys and pnpm 8's
    /// legacy `file:` keys alike). Controls: the wiring alone is a ref, and
    /// a `file:` copy of ANOTHER version does not contest it.
    #[tokio::test]
    async fn issue_935_same_lock_file_copy_contests_the_pnpm_ref() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let wired =
            format!("  left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n\n");
        let lock = |extra: &str| format!("lockfileVersion: '9.0'\n\npackages:\n\n{wired}{extra}");
        let dir_v9 = "  left-pad@file:forks/left-pad:\n    \
                      resolution: {directory: forks/left-pad, type: directory}\n\n";
        let tgz_v9 = "  left-pad@file:forks/left-pad-1.3.0.tgz:\n    \
                      resolution: {integrity: sha512-UPSTREAM==, tarball: file:forks/left-pad-1.3.0.tgz}\n    \
                      version: 1.3.0\n\n";
        let dir_legacy = "  file:forks/left-pad:\n    \
                          resolution: {directory: forks/left-pad, type: directory}\n    \
                          name: left-pad\n    version: 1.3.0\n\n";

        let control = Project::new();
        control.write("pnpm-lock.yaml", lock(""));
        assert_refs(
            &run(&control).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );

        for (case, extra, fork_version) in [
            ("v9 file: directory", dir_v9, "1.3.0"),
            ("v9 file: tarball", tgz_v9, "1.3.0"),
            ("legacy file: directory", dir_legacy, "1.3.0"),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", lock(extra));
            p.write(
                "forks/left-pad/package.json",
                format!(r#"{{"name":"left-pad","version":"{fork_version}"}}"#),
            );
            p.write("forks/left-pad-1.3.0.tgz", npm_tgz("left-pad", "1.3.0"));
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{case}: {:#?}", out.refs);
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                        && d.detail.contains("forks/left-pad")
                        && d.detail.contains("UNPATCHED")),
                "{case}: {:#?}",
                out.diagnostics
            );
        }

        // A `file:` directory holding ANOTHER version is not a copy of it.
        let p = Project::new();
        p.write("pnpm-lock.yaml", lock(dir_v9));
        p.write(
            "forks/left-pad/package.json",
            r#"{"name":"left-pad","version":"2.0.0"}"#,
        );
        assert_refs(
            &run(&p).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// A `file:` directory's `package.json` is read past one leading BOM
    /// (`formats::text`): with one it still contests the ref; with two the
    /// manifest does not parse, so like any unreadable copy it may be any
    /// release of the package its key names, and withholds the ref too.
    #[tokio::test]
    async fn pnpm_file_directory_manifest_reads_past_one_bom_only() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  \
             left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n\n  \
             left-pad@file:forks/left-pad:\n    \
             resolution: {{directory: forks/left-pad, type: directory}}\n\n"
        );
        let manifest = r#"{"name":"left-pad","version":"1.3.0"}"#;
        for bom in ["", "\u{feff}"] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", lock.clone());
            p.write("forks/left-pad/package.json", format!("{bom}{manifest}"));
            let out = run(&p).await;
            assert!(out.refs.is_empty(), "{bom:?}: {:#?}", out.refs);
        }
        let p = Project::new();
        p.write("pnpm-lock.yaml", lock.clone());
        p.write(
            "forks/left-pad/package.json",
            format!("\u{feff}\u{feff}{manifest}"),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        let detail = &out.diagnostics[0].detail;
        assert!(detail.contains("package.json can't be read"), "{detail}");
    }

    /// pnpm unpacks a package's `bundledDependencies` from its own tarball
    /// and never locks them, so a bundled copy of the wired package stays
    /// unpatched beside the Socket wiring (audit B04; npm, bun and vlt
    /// already contest it). The lock does not record the bundled version,
    /// so a ref of the same name is marked unattested; a bundle of another
    /// name is not. The ref itself STAYS a ref (the wiring is intact and no
    /// rewire could clear the bundled copy), so the ledgers' liveness gates
    /// keep it live. Hosted and vendored refs alike, v9 and legacy keys.
    #[tokio::test]
    async fn pnpm_bundled_copy_marks_the_ref_unattested() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let wired =
            format!("  left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n\n");
        let host = |key: &str, field: &str| {
            format!("  {key}:\n    resolution: {{integrity: sha512-HOST==}}\n{field}\n\n")
        };
        let lock = |extra: &str| format!("lockfileVersion: '9.0'\n\npackages:\n\n{wired}{extra}");
        let hosted = [("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)];

        // Controls: no bundle, a bundle of another name, `false`.
        for extra in [
            String::new(),
            host(
                "host-pkg@1.0.0",
                "    bundledDependencies:\n      - right-pad",
            ),
            host("host-pkg@1.0.0", "    bundledDependencies: false"),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", lock(&extra));
            let out = run(&p).await;
            assert_refs(&out, &hosted);
            assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
        }

        for (case, text) in [
            (
                "v9 block list",
                lock(&host(
                    "host-pkg@1.0.0",
                    "    bundledDependencies:\n      - left-pad",
                )),
            ),
            (
                "v9 flow list",
                lock(&host(
                    "host-pkg@1.0.0",
                    "    bundledDependencies: [left-pad]",
                )),
            ),
            (
                "v9 true",
                lock(&host("host-pkg@1.0.0", "    bundledDependencies: true")),
            ),
            (
                "v6 key",
                format!(
                    "lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0:\n    \
                     resolution: {{integrity: {SRI}, tarball: {url}}}\n    dev: false\n\n{}",
                    host(
                        "/host-pkg@1.0.0",
                        "    bundledDependencies:\n      - left-pad"
                    )
                ),
            ),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", text);
            let out = run(&p).await;
            assert_refs(&out, &hosted);
            assert_eq!(
                out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
                Some(true),
                "{case}"
            );
            assert_eq!(out.unattested.len(), 1, "{case}: {:#?}", out.unattested);
            let u = &out.unattested[0];
            assert_eq!(
                (u.purl.as_str(), u.uuid.as_str(), u.kind),
                (
                    "pkg:npm/left-pad@1.3.0",
                    UUID_A,
                    UnattestedKind::BundledCopy
                ),
                "{case}"
            );
            assert_eq!(u.file, std::path::Path::new("pnpm-lock.yaml"), "{case}");
            assert!(
                u.detail.contains("host-pkg@1.0.0") && u.detail.contains("bundl"),
                "{case}: {}",
                u.detail
            );
        }

        // A vendored ref is marked the same way, and its ledger claim stays
        // live: `vendor --check` must not fail over a copy no rewire clears.
        let p = Project::new();
        let rel = format!(".socket/vendor/npm/{UUID_A}/left-pad-1.3.0.tgz");
        p.write(&rel, npm_tgz("left-pad", "1.3.0"));
        p.write(
            "pnpm-lock.yaml",
            format!(
                "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@file:{rel}:\n    \
                 resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    version: 1.3.0\n\n{}",
                host("host-pkg@1.0.0", "    bundledDependencies: true")
            ),
        );
        let out = p.discover().await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Vendored)],
        );
        assert_eq!(
            out.vendored_claim("pkg:npm/left-pad@1.3.0", UUID_A, &rel),
            Some(true)
        );
        assert_eq!(out.unattested.len(), 1, "vendored: {:#?}", out.unattested);
    }

    /// pnpm 11+'s env lockfile document is read as an install tree of its
    /// own (divergence N4): a Socket wiring of a config dependency is a
    /// ref, but one the project document of the same lock withholds when it
    /// resolves the same release from the registry (rewirable), a `file:`
    /// copy (shadowed) or a bundled copy (unattested): a VEX statement
    /// covers the release, not one tree (owner decision). The env document's
    /// entries never contest the project document's refs; its wiring does
    /// not exempt the project document from contesting another lock; and
    /// it contests no other lock's ref.
    #[tokio::test]
    async fn pnpm_env_document_is_its_own_install_tree() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let wired =
            format!("  left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n\n");
        let registry = "  left-pad@1.3.0:\n    resolution: {integrity: sha512-UPSTREAM==}\n\n";
        let env = |packages: &str| {
            format!(
                "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies:\n      \
                 left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n{packages}"
            )
        };
        let project = |packages: &str| {
            format!(
                "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
                 left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n{packages}"
            )
        };
        let hosted = [("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)];
        let file_copy = "  left-pad@file:forks/left-pad:\n    \
                         resolution: {directory: forks/left-pad, type: directory}\n\n";
        let bundle = "  host-pkg@1.0.0:\n    resolution: {integrity: sha512-HOST==}\n    \
                      bundledDependencies: true\n\n";

        // Wired in the env document, the project document resolving the
        // same release elsewhere: never attested. A registry entry a
        // re-run can rewire withholds it as rewirable, a `file:` copy
        // shadows it, and a bundled copy (whose version the lock does not
        // record) leaves it a ref marked unattested.
        #[derive(Debug, PartialEq)]
        enum Withheld {
            Rewirable,
            Shadowed,
            Unattested,
        }
        for (case, project_packages, how) in [
            ("registry", registry.to_string(), Withheld::Rewirable),
            ("file: copy", file_copy.to_string(), Withheld::Shadowed),
            (
                "registry + file: copy",
                format!("{registry}{file_copy}"),
                Withheld::Shadowed,
            ),
            ("bundled copy", bundle.to_string(), Withheld::Unattested),
            (
                "registry + bundled copy",
                format!("{registry}{bundle}"),
                Withheld::Rewirable,
            ),
        ] {
            for crlf in [false, true] {
                let p = Project::new();
                let text = format!("{}{}", env(&wired), project(&project_packages));
                let text = if crlf {
                    text.replace('\n', "\r\n")
                } else {
                    text
                };
                p.write("pnpm-lock.yaml", text);
                p.write(
                    "forks/left-pad/package.json",
                    r#"{"name":"left-pad","version":"1.3.0"}"#,
                );
                let out = p.discover().await;
                let case = format!("{case} (crlf: {crlf})");
                let withheld = match how {
                    Withheld::Rewirable => &out.rewirable,
                    Withheld::Shadowed => &out.shadowed,
                    Withheld::Unattested => &out.refs,
                };
                assert_eq!(withheld.len(), 1, "{case}: {out:#?}");
                // The real lock path, with the tree carried beside it.
                assert_eq!(
                    (
                        withheld[0].purl.as_str(),
                        withheld[0].source_file.as_path(),
                        withheld[0].part
                    ),
                    (
                        "pkg:npm/left-pad@1.3.0",
                        std::path::Path::new("pnpm-lock.yaml"),
                        TreePart::PnpmEnv
                    ),
                    "{case}"
                );
                assert!(out.contested.is_empty(), "{case}: {:#?}", out.contested);
                if how == Withheld::Unattested {
                    // The ref stays (no re-run clears a bundled copy), but
                    // the VEX plan omits it.
                    assert_eq!(out.unattested.len(), 1, "{case}: {:#?}", out.unattested);
                    let u = &out.unattested[0];
                    assert_eq!(
                        (u.purl.as_str(), u.uuid.as_str(), u.kind),
                        (
                            "pkg:npm/left-pad@1.3.0",
                            UUID_A,
                            UnattestedKind::BundledCopy
                        ),
                        "{case}"
                    );
                } else {
                    assert!(out.refs.is_empty(), "{case}: {:#?}", out.refs);
                    assert_eq!(
                        out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
                        Some(false),
                        "{case}"
                    );
                    let diag = out
                        .diagnostics
                        .iter()
                        .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                        .unwrap_or_else(|| panic!("{case}: {:#?}", out.diagnostics));
                    assert!(
                        diag.detail.starts_with("pnpm-lock.yaml (env lockfile): ")
                            && diag.detail.contains("project document"),
                        "{case}: {}",
                        diag.detail
                    );
                }
            }
        }

        // Wired in the env document, the project document resolving
        // another version from the registry: a ref, attested.
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!(
                "{}{}",
                env(&wired),
                project(&registry.replace("1.3.0", "1.2.0"))
            ),
        );
        let out = p.discover().await;
        assert_refs(&out, &hosted);
        assert_eq!(out.refs[0].part, TreePart::PnpmEnv);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
        assert_eq!(
            out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
            Some(true)
        );

        // Wired in the project document, the env document resolving the
        // same release from the registry: a ref.
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!("{}{}", env(registry), project(&wired)),
        );
        let out = p.discover().await;
        assert_refs(&out, &hosted);
        assert_eq!(out.refs[0].part, TreePart::File);
        assert!(out.contested.is_empty(), "{:#?}", out.contested);

        // Wired in both documents, the pins differing: ONE ref, the project
        // document's.
        let env_wired = wired.replace(SRI, "sha512-ENVPIN==");
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!("{}{}", env(&env_wired), project(&wired)),
        );
        let out = p.discover().await;
        assert_refs(&out, &hosted);
        assert_eq!(out.refs.len(), 1, "{:#?}", out.refs);
        assert_eq!(out.refs[0].part, TreePart::File);
        assert_eq!(
            out.refs[0].locked_integrity,
            Some(LockIntegrity::Sri(SRI.into()))
        );

        // Wired in both documents, the project's ref withheld (a `file:`
        // copy of the release installs beside it): its env twin is dropped
        // too, never attested in the project ref's place.
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!(
                "{}{}",
                env(&env_wired),
                project(&format!("{wired}{file_copy}"))
            ),
        );
        p.write(
            "forks/left-pad/package.json",
            r#"{"name":"left-pad","version":"1.3.0"}"#,
        );
        let out = p.discover().await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(
            out.shadowed
                .iter()
                .chain(&out.rewirable)
                .all(|r| r.part == TreePart::File),
            "{:#?} {:#?}",
            out.shadowed,
            out.rewirable
        );
        assert_ne!(
            out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
            Some(true)
        );
        // The dropped twin leaves no diagnostic of its own behind.
        assert!(
            out.diagnostics
                .iter()
                .all(|d| !d.detail.contains("(env lockfile)")),
            "{:#?}",
            out.diagnostics
        );

        // Wired in both documents, the env document bundling a copy: its
        // twin is dropped before any mark, so the project ref (whose tree
        // the env document's copies never reach) is attested.
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!(
                "{}{}",
                env(&format!("{env_wired}{bundle}")),
                project(&wired)
            ),
        );
        let out = p.discover().await;
        assert_refs(&out, &hosted);
        assert_eq!(out.refs[0].part, TreePart::File);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        // The env document's registry entry contests no other lock's ref.
        let npm_lock = format!(
            r#"{{"name":"m","lockfileVersion":3,"packages":{{"":{{"name":"m"}},
            "node_modules/left-pad":{{"version":"1.3.0","resolved":"{url}","integrity":"{SRI}"}}}}}}"#
        );
        let p = Project::new();
        p.write("package-lock.json", &npm_lock);
        p.write(
            "pnpm-lock.yaml",
            format!("{}{}", env(registry), project("")),
        );
        let out = p.discover().await;
        assert_refs(&out, &hosted);
        assert!(out.contested.is_empty(), "{:#?}", out.contested);

        // The env document's wiring does not exempt the project document,
        // whose registry entry still contests package-lock.json's ref (and
        // withholds the env document's own ref).
        let p = Project::new();
        p.write("package-lock.json", &npm_lock);
        p.write(
            "pnpm-lock.yaml",
            format!("{}{}", env(&wired), project(registry)),
        );
        let out = p.discover().await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            out.rewirable
                .iter()
                .map(|r| (r.source_file.as_path(), r.part))
                .collect::<Vec<_>>(),
            [
                (std::path::Path::new("package-lock.json"), TreePart::File),
                (std::path::Path::new("pnpm-lock.yaml"), TreePart::PnpmEnv),
            ]
        );
        assert_eq!(out.contested.len(), 1, "{:#?}", out.contested);
        let c = &out.contested[0];
        assert_eq!(
            (c.file.as_path(), c.other.as_path()),
            (
                std::path::Path::new("package-lock.json"),
                std::path::Path::new("pnpm-lock.yaml")
            )
        );
    }

    /// The pnpm bundled mark stays in its own lock: a same-version ref in
    /// another lock (a `package-lock.json` twin) is neither marked nor
    /// contested by it — the pnpm lock does not record the bundled version,
    /// so it is no cross-lock evidence.
    #[tokio::test]
    async fn pnpm_bundled_copy_does_not_reach_another_lock() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "package-lock.json",
            format!(
                r#"{{"name":"m","lockfileVersion":3,"packages":{{"":{{"name":"m"}},
                "node_modules/left-pad":{{"version":"1.3.0","resolved":"{url}","integrity":"{SRI}"}}}}}}"#
            ),
        );
        p.write(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  host-pkg@1.0.0:\n    \
             resolution: {integrity: sha512-HOST==}\n    bundledDependencies: true\n\n",
        );
        let out = p.discover().await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// The committed golden (TS backend output — what a GitHub-app PR leaves).
    #[tokio::test]
    async fn pnpm_golden_hosted_fixture() {
        let p = Project::new();
        p.copy_fixture("redirect/npm/pnpm/basic/expected");
        let out = run(&p).await;
        assert_refs(
            &out,
            &[(
                "pkg:npm/left-pad@1.3.0",
                "22222222-2222-2222-2222-222222222222",
                WiringMode::Hosted,
            )],
        );
        assert!(out.refs[0]
            .url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://patch.socket.dev/")));
        assert!(out.refs[0].lockfile_basis_ok());
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        // The pre-rewrite input is a plain registry lock: nothing, silently.
        let input = Project::new();
        input.copy_fixture("redirect/npm/pnpm/basic/input");
        let out = run(&input).await;
        assert!(
            out.refs.is_empty() && out.diagnostics.is_empty(),
            "{out:#?}"
        );
    }

    /// Real locks captured from EVERY pinned pnpm major (1.43.1 shrinkwrap
    /// through 13.x JSON — block and flow resolutions, `/n/v`,
    /// `/n@v` and `n@v` keys), rewritten by the real hosted rewriter, LF and
    /// CRLF: each yields exactly the patch uuid (not the uuid-shaped grant
    /// token before it) with the rewriter's sha512 pin.
    #[tokio::test]
    async fn pnpm_hosted_every_real_major_lf_and_crlf() {
        let root = fixture_path("pnpm-hosted");
        let mut cases = 0;
        for dir in std::fs::read_dir(&root).expect("fixture dir") {
            let dir = dir.expect("dir entry").path();
            for file in std::fs::read_dir(&dir).expect("major dir") {
                let path = file.expect("lock").path();
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                let captured = std::fs::read_to_string(&path).expect("read lock");
                for lock in [captured.clone(), captured.replace('\n', "\r\n")] {
                    let before = Project::new();
                    before.write(&name, &lock);
                    let out = run(&before).await;
                    assert!(
                        out.refs.is_empty() && out.diagnostics.is_empty(),
                        "{}: registry lock: {out:#?}",
                        dir.display()
                    );
                    let rewritten =
                        hosted_rewrite(&name, &lock, &[pnpm_override("left-pad", UUID_A, None)]);
                    let p = Project::new();
                    p.write(&name, &rewritten);
                    let out = run(&p).await;
                    assert_refs(
                        &out,
                        &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
                    );
                    assert_hosted_pin(&out, &name);
                }
                cases += 1;
            }
        }
        assert_eq!(cases, 13, "every pinned pnpm major needs a captured lock");
    }

    /// Scoped names, quoted keys and both peer-suffix grammars (v5 `_peer`,
    /// v6+ nested `(peer(child))`) — the key shapes the rewriter repoints —
    /// resolve to the bare `@scope/name@version`; bystander versions and the
    /// unscoped same-named package stay silent.
    #[tokio::test]
    async fn pnpm_hosted_scoped_peer_and_quoted_keys() {
        for key in [
            "/@scope/left-pad/1.3.0_peer@2.0.0",
            "/@scope/left-pad@1.3.0(peer@2.0.0(child@3.0.0))",
            "@scope/left-pad@1.3.0",
        ] {
            for quote in ["", "'", "\""] {
                if key.starts_with('@') && quote.is_empty() {
                    continue;
                }
                let lock = format!(
                    "lockfileVersion: '6.0'\npackages:\n  {quote}{key}{quote}:\n    resolution: \
                     {{integrity: sha512-UPSTREAM==}}\n    dependencies:\n      child: 3.0.0\n  \
                     /left-pad@1.3.0:\n    resolution: {{integrity: sha512-BYSTANDER==}}\n  \
                     /@scope/left-pad@1.3.0-beta.1:\n    resolution: {{integrity: sha512-B==}}\n"
                );
                let rewritten = hosted_rewrite(
                    "pnpm-lock.yaml",
                    &lock,
                    &[pnpm_override("@scope/left-pad", UUID_A, None)],
                );
                let p = Project::new();
                p.write("pnpm-lock.yaml", &rewritten);
                let out = run(&p).await;
                assert_refs(
                    &out,
                    &[("pkg:npm/@scope/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
                );
                assert_hosted_pin(&out, "pnpm-lock.yaml");
            }
        }
    }

    /// Rush: the common lock and every subspace lock are read when
    /// `rush.json` exists (whatever the root has), and never without it.
    #[tokio::test]
    async fn pnpm_rush_common_and_subspace_locks() {
        let p = Project::new();
        p.copy_fixture("redirect/npm/pnpm/nested-rush-lock/expected");
        assert!(run(&p).await.refs.is_empty(), "no rush.json: not read");
        p.write("rush.json", "{}");
        let sub = hosted_rewrite(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n",
            &[pnpm_override("ms", UUID_B, None)],
        );
        p.write("common/config/subspaces/frontend/pnpm-lock.yaml", &sub);
        // A subspace-named FILE (not a dir) is ignored.
        p.write("common/config/subspaces/stray", "x");
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                (
                    "pkg:npm/left-pad@1.3.0",
                    "22222222-2222-2222-2222-222222222222",
                    WiringMode::Hosted,
                ),
                ("pkg:npm/ms@1.3.0", UUID_B, WiringMode::Hosted),
            ],
        );
        let files: Vec<_> = out.refs.iter().map(|r| r.source_file.clone()).collect();
        assert!(files.contains(&"common/config/rush/pnpm-lock.yaml".into()));
        assert!(files.contains(&"common/config/subspaces/frontend/pnpm-lock.yaml".into()));
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// #492: under `sharedWorkspaceLockfile: false` each member's own lock
    /// is read (pnpm 7 writes no root lock at all); beside a shared root
    /// lock (one listing member importers) or without the setting, a
    /// member lock is a stale leftover and never attests.
    #[tokio::test]
    async fn pnpm_member_locks_under_an_unshared_workspace() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let wired = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_B, None)]);
        let p = Project::new();
        p.write("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", &wired);
        assert!(run(&p).await.refs.is_empty(), "shared default: not read");
        p.write(".npmrc", "shared-workspace-lockfile=false\n");
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:npm/ms@1.3.0", UUID_B, WiringMode::Hosted)]);
        assert_eq!(
            out.refs[0].source_file,
            std::path::PathBuf::from("packages/a/pnpm-lock.yaml")
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        p.write(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/a: {}\n",
        );
        assert!(
            run(&p).await.refs.is_empty(),
            "shared root lock: stale member"
        );
    }

    /// pnpm's `lockfile` setting off (#1074): pnpm neither reads nor writes
    /// its lock and installs every dependency from the registry, so a
    /// hosted pin in a committed lock keeps no lockfile basis (only an
    /// installed tree attests it), and one diagnostic names the pins. Both
    /// spellings count (pnpm 11+ `pnpm-workspace.yaml`, pnpm 9/10 `.npmrc`),
    /// and so do the member locks of an unshared workspace.
    #[tokio::test]
    async fn pnpm_disabled_lockfile_withholds_the_lockfile_basis() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let wired = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_B, None)]);
        let withheld = |out: &Discovery, source: &str| {
            assert_refs(out, &[("pkg:npm/ms@1.3.0", UUID_B, WiringMode::Hosted)]);
            assert!(!out.refs[0].lockfile_basis_ok());
            let diag = out
                .diagnostics
                .iter()
                .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                .unwrap_or_else(|| panic!("{:#?}", out.diagnostics));
            assert!(
                diag.detail.contains("pkg:npm/ms@1.3.0") && diag.detail.contains(source),
                "{}",
                diag.detail
            );
        };

        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        let out = run(&p).await;
        assert!(out.refs[0].lockfile_basis_ok(), "control: the lock is read");
        p.write("pnpm-workspace.yaml", "lockfile: false\n");
        withheld(&run(&p).await, "`lockfile: false` in pnpm-workspace.yaml");

        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        p.write(".npmrc", "lockfile=false\n");
        withheld(&run(&p).await, "`lockfile=false` in .npmrc");

        // npm's `package-lock=false`, which pnpm falls back to.
        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        p.write(".npmrc", "package-lock=false\n");
        withheld(&run(&p).await, "`package-lock=false` in .npmrc");

        let p = Project::new();
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\nlockfile: false\n",
        );
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", &wired);
        withheld(&run(&p).await, "`lockfile: false` in pnpm-workspace.yaml");
    }

    /// The marks discovery put on `purl`, by kind.
    fn marks(out: &Discovery, purl: &str) -> Vec<UnattestedKind> {
        out.unattested
            .iter()
            .filter(|u| u.purl == purl)
            .map(|u| u.kind)
            .collect()
    }

    /// pnpm installs every `packages:` entry a snapshot reaches, so a second
    /// entry of the wired `name@version` from a git remote, a url tarball
    /// or a directory is an unpatched copy beside the patched one (real
    /// pnpm 10.34.1 locks `github:stevemao/left-pad#v1.3.0` and
    /// `file:../lp-fork` under the package's own name, exactly as below,
    /// and installs both next to the registry entry). A copy whose
    /// directory cannot be read may be any version of the package it is
    /// keyed by. Another version, or another package, contests nothing.
    #[tokio::test]
    async fn pnpm_second_copy_from_git_url_or_directory_withholds_the_wiring() {
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        const SHA: &str = "ff8e7ba8b4122829cf66125ca8445cac7f073bce";
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let lock = |second: &str| {
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
                 specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    \
                 resolution: {{integrity: {SRI}, tarball: {url}}}\n\n{second}"
            )
        };
        let git = |name: &str, version: &str| {
            format!(
                "  {name}@git+https://git@github.com:stevemao/left-pad.git#{SHA}:\n    \
                 resolution: {{commit: {SHA}, repo: git@github.com:stevemao/left-pad.git, type: git}}\n    \
                 version: {version}\n"
            )
        };
        let codeload = format!(
            "  left-pad@https://codeload.github.com/stevemao/left-pad/tar.gz/{SHA}:\n    \
             resolution: {{tarball: https://codeload.github.com/stevemao/left-pad/tar.gz/{SHA}}}\n    \
             version: 1.3.0\n"
        );
        let directory = |path: &str| {
            format!(
                "  left-pad@file:{path}:\n    resolution: {{directory: {path}, type: directory}}\n"
            )
        };
        let withheld = |second: &str, what: &str| {
            let text = lock(second);
            let what = what.to_string();
            async move {
                let p = Project::nested("app");
                p.write("pnpm-lock.yaml", text);
                p.write(
                    "lp-other/package.json",
                    r#"{"name":"left-pad","version":"2.0.0"}"#,
                );
                let out = run(&p).await;
                let unattributable: Vec<&str> = out
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                    .map(|d| d.detail.as_str())
                    .collect();
                match out.refs.as_slice() {
                    [] => {
                        assert_eq!(out.shadowed.len(), 1, "{what}: {out:#?}");
                        assert!(
                            matches!(unattributable.as_slice(), [d] if d.contains(PURL)),
                            "{what}: {unattributable:#?}"
                        );
                        true
                    }
                    [r] => {
                        assert_eq!(r.purl, PURL, "{what}");
                        assert!(unattributable.is_empty(), "{what}: {unattributable:#?}");
                        false
                    }
                    refs => panic!("{what}: {refs:#?}"),
                }
            }
        };
        assert!(withheld(&git("left-pad", "1.3.0"), "a git copy").await);
        assert!(withheld(&codeload, "a url tarball copy").await);
        assert!(withheld(&directory("../lp-fork"), "a directory outside the project").await);
        assert!(withheld(&directory("lp-missing"), "a directory that is not there").await);
        // Controls.
        assert!(!withheld("", "the wiring alone").await);
        assert!(!withheld(&git("left-pad", "2.0.0"), "a git copy of another version").await);
        assert!(!withheld(&git("right-pad", "1.3.0"), "a git copy of another package").await);
        assert!(
            !withheld(
                &directory("lp-other"),
                "a directory holding another version"
            )
            .await
        );

        // pnpm <= 8 keys a registry entry per peer set: one left on the
        // registry beside the wired one installs unpatched.
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!(
                "lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0(react@18.2.0):\n    \
                 resolution: {{integrity: {SRI}, tarball: {url}}}\n    dev: false\n\n  \
                 /left-pad@1.3.0(react@17.0.2):\n    resolution: {{integrity: sha512-UP==}}\n    \
                 dev: false\n"
            ),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(out.shadowed.len(), 1, "{out:#?}");
    }

    /// pnpm resolves a lock's `file:` tarball against the lock's own
    /// directory (real pnpm 10.34.1 and 11.27.0, `sharedWorkspaceLockfile:
    /// false`: `packages/a/pnpm-lock.yaml`'s `file:vendor/x.tgz` installs
    /// `packages/a/vendor/x.tgz`). A root-relative `.socket/vendor/…` path
    /// in a member lock therefore names a file under that lock's
    /// directory, never the committed artifact `vex` hashes, and no vendor
    /// backend writes one there: it is diagnosed, not a ref. A Rush lock is
    /// installed from `common/temp`, so there the same spelling names a
    /// file under that directory, and the committed artifact is spelled
    /// `file:../../.socket/vendor/…` (what `vendor::pnpm_lock::rush`
    /// writes).
    #[tokio::test]
    async fn pnpm_vendored_path_in_a_member_or_rush_lock_is_not_the_root_artifact() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
             left-pad@file:{rel}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
             version: 1.3.0\n"
        );
        let refused = |out: &Discovery, file: &str, why: &str| {
            assert_refs(out, &[]);
            let invalid: Vec<&Diag> = out
                .diagnostics
                .iter()
                .filter(|d| d.code == DIAG_REF_INVALID)
                .collect();
            assert!(
                matches!(invalid.as_slice(), [d] if d.file == Path::new(file)
                    && d.detail.contains(why)),
                "{file}: {:#?}",
                out.diagnostics
            );
        };

        // Control: the root lock's path is the committed artifact.
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        assert_refs(
            &run(&p).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
        );

        let p = Project::new();
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n",
        );
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", &lock);
        refused(
            &run(&p).await,
            "packages/a/pnpm-lock.yaml",
            "the lock's own directory",
        );

        let p = Project::new();
        p.write("rush.json", "{}");
        p.write("common/config/rush/pnpm-lock.yaml", &lock);
        refused(
            &run(&p).await,
            "common/config/rush/pnpm-lock.yaml",
            "Rush's temp directory",
        );

        // The spelling relative to Rush's temp directory is the artifact.
        let p = Project::new();
        p.write("rush.json", "{}");
        p.write(
            "common/config/rush/pnpm-lock.yaml",
            lock.replace(&format!("file:{rel}"), &format!("file:../../{rel}"))
                .replace("\n  .:\n", "\n  ../../apps/app:\n"),
        );
        assert_refs(
            &run(&p).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
        );
        // One level too many names another checkout's store: not ours.
        let p = Project::new();
        p.write("rush.json", "{}");
        p.write(
            "common/config/rush/pnpm-lock.yaml",
            lock.replace(&format!("file:{rel}"), &format!("file:../../../{rel}")),
        );
        assert_refs(&run(&p).await, &[]);
    }

    /// With pnpm's lock off, a vendored entry of the unread lock installs
    /// only through the override map the governing pnpm reads (measured:
    /// with `lockfile=false`, pnpm 10.34.1 applies `pnpm.overrides`, and
    /// the workspace file's `overrides:` while package.json declares
    /// none; pnpm 11.27.0 reads the workspace file alone, and ignores
    /// `.npmrc`'s `lockfile=false`). An
    /// entry no such override routes to its artifact is what pnpm replaces
    /// with the registry release, so it is never attested.
    #[tokio::test]
    async fn pnpm_disabled_lockfile_attests_a_vendored_ref_only_through_an_override() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
             left-pad@file:{rel}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
             version: 1.3.0\n"
        );
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let manifest = |overrides: &str| {
            format!(r#"{{"name":"app","dependencies":{{"left-pad":"1.3.0"}}{overrides}}}"#)
        };
        let routed = format!(r#","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}"#);
        let workspace = |off: &str, key: &str| {
            format!("packages:\n  - '.'\n{off}overrides:\n  {key}: file:{rel}\n")
        };
        let project = || {
            let p = Project::new();
            p.write("pnpm-lock.yaml", &lock);
            p
        };
        let attested = |out: &Discovery| {
            assert_refs(out, &[(PURL, UUID_B, WiringMode::Vendored)]);
            marks(out, PURL).is_empty()
        };

        // Control: the lock is read.
        let p = project();
        p.write("package.json", manifest(""));
        assert!(attested(&run(&p).await), "control");

        // `.npmrc` turns it off (pnpm <= 10) and nothing routes the package.
        p.write(".npmrc", "lockfile=false\n");
        let out = run(&p).await;
        assert!(!attested(&out), "no override: {:#?}", out.unattested);
        assert_eq!(marks(&out, PURL), [UnattestedKind::LockNotRead]);
        let detail = &out.unattested[0].detail;
        assert!(
            detail.contains("`lockfile=false` in .npmrc") && detail.contains("pnpm.overrides"),
            "{detail}"
        );
        // The override pnpm <= 10 reads routes it.
        p.write("package.json", manifest(&routed));
        assert!(attested(&run(&p).await), "package.json override");
        // One for another artifact, a dependent-scoped one or a range do not.
        for other in [
            format!(
                r#","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:.socket/vendor/npm/{UUID_A}/left-pad-1.3.0.tgz"}}}}"#
            ),
            format!(r#","pnpm":{{"overrides":{{"app>left-pad@1.3.0":"file:{rel}"}}}}"#),
            format!(r#","pnpm":{{"overrides":{{"left-pad@^1.0.0":"file:{rel}"}}}}"#),
            format!(r#","pnpm":{{"overrides":{{"left-pad@1.2.0":"file:{rel}"}}}}"#),
        ] {
            p.write("package.json", manifest(&other));
            assert!(!attested(&run(&p).await), "{other}");
        }

        // pnpm 11 reads the workspace file alone: its `lockfile: false`
        // needs the override there, whatever package.json carries.
        let p = project();
        p.write("package.json", manifest(&routed));
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - '.'\nlockfile: false\n",
        );
        assert!(!attested(&run(&p).await), "package.json alone on pnpm 11");
        for key in ["left-pad@1.3.0", "left-pad", "'left-pad@1.3.0'"] {
            p.write("pnpm-workspace.yaml", workspace("lockfile: false\n", key));
            assert!(attested(&run(&p).await), "workspace override `{key}`");
        }
        p.write(
            "pnpm-workspace.yaml",
            workspace("lockfile: false\n", "app>left-pad"),
        );
        assert!(!attested(&run(&p).await), "a dependent-scoped override");

        // A pinned pnpm 10.5.1 or newer reads the workspace map while
        // package.json declares no override.
        let p = project();
        p.write(
            "package.json",
            r#"{"name":"app","packageManager":"pnpm@10.34.1","dependencies":{"left-pad":"1.3.0"}}"#,
        );
        p.write(".npmrc", "lockfile=false\n");
        assert!(!attested(&run(&p).await), "pnpm 10, no override");
        p.write("pnpm-workspace.yaml", workspace("", "left-pad@1.3.0"));
        assert!(attested(&run(&p).await), "pnpm 10, workspace override");
    }

    /// REGRESSION (#2403): with the lock off, the override has to be in
    /// the map the governing pnpm reads, and that follows its release as
    /// it does with the lock on ([`OverrideSource`]). Measured with
    /// `lockfile=false` in `.npmrc` and the vendored override in
    /// pnpm-workspace.yaml alone: pnpm 10.4.1 and 10.5.0 install the
    /// registry release and exit 0, 10.5.1 and 10.28.0 install the
    /// artifact, and 10.28.0 installs the registry release again once
    /// package.json declares an override of its own (`pnpm.overrides` or
    /// `resolutions`). Every pnpm 10 was read as reading either map, so
    /// the upstream rows were attested.
    #[tokio::test]
    async fn pnpm_disabled_lockfile_reads_the_map_its_pnpm_10_release_reads() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
             left-pad@file:{rel}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
             version: 1.3.0\n"
        );
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let routed = format!(r#""left-pad@1.3.0":"file:{rel}""#);
        let overridden = format!("packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: file:{rel}\n");
        let (ws, bare) = (overridden.as_str(), "packages:\n  - '.'\n");
        const OWN: &str = r#","pnpm":{"overrides":{"is-number":"7.0.0"}}"#;
        const OWN_RES: &str = r#","resolutions":{"is-number":"7.0.0"}"#;
        const EMPTY: &str = r#","pnpm":{"overrides":{}}"#;
        let table = format!(r#","pnpm":{{"overrides":{{{routed}}}}}"#);
        let table_own = format!(r#","pnpm":{{"overrides":{{"is-number":"7.0.0",{routed}}}}}"#);
        let res = format!(r#","resolutions":{{{routed}}}"#);
        const NULL_RES: &str = r#","resolutions":null"#;
        const NO_RES: &str = r#","resolutions":[]"#;
        const NULL_TABLE: &str = r#","pnpm":{"overrides":null}"#;
        const TEXT_TABLE: &str = r#","pnpm":{"overrides":"x"}"#;
        // `(packageManager, package.json's own keys, the workspace file,
        // the install record, whether pnpm installs the artifact)`.
        let rows: [(Option<&str>, &str, &str, Option<&str>, bool); 30] = [
            // pnpm older than 10.5.1 reads package.json alone.
            (Some("9.15.9"), "", ws, None, false),
            (Some("10.4.1"), "", ws, None, false),
            (Some("10.5.0"), "", ws, None, false),
            (Some("10.4.1"), &table, bare, None, true),
            (Some("10.4.1"), &res, bare, None, true),
            // From 10.5.1 the workspace file counts while package.json
            // declares no override.
            (Some("10.5.1"), "", ws, None, true),
            (Some("10.28.0"), "", ws, None, true),
            (Some("10.28.0"), EMPTY, ws, None, true),
            // A table with no keys declares nothing; a string has keys.
            (Some("10.28.0"), NULL_RES, ws, None, true),
            (Some("10.28.0"), NO_RES, ws, None, true),
            (Some("10.28.0"), NULL_TABLE, ws, None, true),
            (Some("10.28.0"), TEXT_TABLE, ws, None, false),
            (Some("10.28.0"), OWN, ws, None, false),
            (Some("10.28.0"), OWN_RES, ws, None, false),
            (Some("10.28.0"), &table_own, ws, None, true),
            (Some("10.28.0"), &table, bare, None, true),
            // With no pin, the pnpm that installed the checkout says.
            (None, "", ws, Some("10.4.1"), false),
            (None, "", ws, Some("10.28.0"), true),
            (None, OWN, ws, Some("10.28.0"), false),
            // A pin that differs from the install record is the pnpm the
            // next install switches to: both have to read the override.
            (Some("10.28.0"), "", ws, Some("10.4.1"), false),
            (Some("10.4.1"), "", ws, Some("10.28.0"), false),
            (Some("10.4.1"), &table, ws, Some("10.28.0"), true),
            (Some("11.29.0"), &table, bare, Some("10.28.0"), false),
            (Some("11.29.0"), &table, ws, Some("10.28.0"), true),
            // No release named: the override has to be where every pnpm 10
            // and older reads it. pnpm does not switch to `pnpm@10` ("not a
            // valid version"), so beside a record the record says.
            (Some("10"), "", ws, None, false),
            (Some("10"), &table, ws, None, true),
            (Some("10"), "", ws, Some("10.28.0"), true),
            (Some("10"), "", ws, Some("10.4.1"), false),
            (None, "", ws, None, false),
            (None, &table, bare, None, true),
        ];
        let mut wrong = Vec::new();
        for (pin, own, workspace, installed, installs) in rows {
            let p = Project::new();
            p.write("pnpm-lock.yaml", &lock);
            p.write(".npmrc", "lockfile=false\n");
            p.write("pnpm-workspace.yaml", workspace);
            let pin = pin.map_or(String::new(), |v| {
                format!(r#""packageManager":"pnpm@{v}","#)
            });
            p.write(
                "package.json",
                format!(r#"{{"name":"app",{pin}"dependencies":{{"left-pad":"1.3.0"}}{own}}}"#),
            );
            if let Some(v) = installed {
                p.write(
                    "node_modules/.modules.yaml",
                    format!(r#"{{"packageManager":"pnpm@{v}"}}"#),
                );
            }
            let out = run(&p).await;
            assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);
            let attested = marks(&out, PURL).is_empty();
            if attested != installs {
                wrong.push(format!(
                    "{pin}{own} installed by {installed:?}, workspace override {}: attested \
                     {attested}, pnpm installs the artifact {installs}",
                    workspace == ws
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");

        // The detail names the map that pnpm reads.
        let detail = |pin: &str, own: &str| {
            let p = Project::new();
            p.write("pnpm-lock.yaml", &lock);
            p.write(".npmrc", "lockfile=false\n");
            p.write("pnpm-workspace.yaml", ws);
            p.write(
                "package.json",
                format!(
                    r#"{{"name":"app","packageManager":"pnpm@{pin}","dependencies":{{"left-pad":"1.3.0"}}{own}}}"#
                ),
            );
            async move {
                let out = run(&p).await;
                assert_eq!(marks(&out, PURL), [UnattestedKind::LockNotRead]);
                out.unattested[0].detail.clone()
            }
        };
        let old = detail("10.4.1", "").await;
        assert!(
            old.contains("`lockfile=false` in .npmrc")
                && old.contains(
                    "package.json `pnpm.overrides` does not route this package to it \
                     (pnpm@10.4.1 (package.json packageManager) reads overrides from \
                     package.json alone)"
                ),
            "{old}"
        );
        let unnamed = detail("10", "").await;
        assert!(
            unnamed.contains(
                "package.json `pnpm.overrides` does not route this package to it (no install \
                 record or `packageManager` pin names a pnpm 10.5.1 through 10.x, the releases \
                 that read pnpm-workspace.yaml `overrides`)"
            ),
            "{unnamed}"
        );
        let shadowed = detail("10.28.0", OWN_RES).await;
        assert!(
            shadowed.contains(
                "package.json `pnpm.overrides` does not route this package to it \
                 (pnpm@10.28.0 (package.json packageManager) reads package.json's overrides \
                 when it declares any (`pnpm.overrides` or `resolutions`), and \
                 pnpm-workspace.yaml `overrides` when it declares none)"
            ),
            "{shadowed}"
        );
    }

    /// The vendored lock `vendor` writes for `left-pad@1.3.0` under
    /// [`UUID_B`]: the override it records, the importer and the rekeyed
    /// entry. `head` goes ahead of it (an env lockfile document).
    fn pnpm_vendored_lock(head: &str) -> String {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        format!(
            "{head}lockfileVersion: '9.0'\n\noverrides:\n  left-pad@1.3.0: file:{rel}\n\n\
             importers:\n\n  .:\n    dependencies:\n      left-pad:\n        \
             specifier: file:{rel}\n        version: file:{rel}\n\npackages:\n\n  \
             left-pad@file:{rel}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
             version: 1.3.0\n\nsnapshots:\n\n  left-pad@file:{rel}: {{}}\n"
        )
    }

    /// REGRESSION (#2382): pnpm installs a lock only when the lock's
    /// `overrides:` equal the ones its settings declare, and each release
    /// reads them from its own place ([`OverrideSource`], with the pnpm
    /// releases each row was measured on). With the override declared
    /// where that pnpm does not read it, a frozen install stops with
    /// `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` and a plain one installs the
    /// registry release and rewrites the lock. Such an entry was a ref, so
    /// `vex` attested it and `vendor --check` verified it.
    #[tokio::test]
    async fn pnpm_vendored_ref_needs_its_recorded_override_declared() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let project = |pin: Option<&str>, manifest: bool, workspace: bool| {
            let p = Project::new();
            p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            let pin = pin.map_or(String::new(), |v| {
                format!(r#""packageManager":"pnpm@{v}","#)
            });
            let overrides = match manifest {
                true => format!(r#","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}"#),
                false => String::new(),
            };
            p.write(
                "package.json",
                format!(
                    r#"{{"name":"app",{pin}"dependencies":{{"left-pad":"1.3.0"}}{overrides}}}"#
                ),
            );
            if workspace {
                p.write(
                    "pnpm-workspace.yaml",
                    format!("packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: file:{rel}\n"),
                );
            }
            p
        };
        // What an undeclared entry's diagnostic says of the place.
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Place {
            Manifest,
            Workspace,
            Neither,
        }
        use Place::*;
        // (the pnpm the project pins, package.json declares, the workspace
        // file declares, `Err(place)` when pnpm does not install the lock).
        for (pin, manifest, workspace, installs) in [
            // No file states the pnpm: either map.
            (None, false, false, Err(Neither)),
            (None, true, false, Ok(())),
            (None, false, true, Ok(())),
            (None, true, true, Ok(())),
            // pnpm older than 10.5.1: package.json alone.
            (Some("8.15.9"), true, false, Ok(())),
            (Some("8.15.9"), false, true, Err(Manifest)),
            (Some("9.15.9"), true, false, Ok(())),
            (Some("9.15.9"), true, true, Ok(())),
            (Some("9.15.9"), false, true, Err(Manifest)),
            (Some("9.15.9"), false, false, Err(Manifest)),
            (Some("10.4.1"), true, false, Ok(())),
            (Some("10.4.1"), false, true, Err(Manifest)),
            (Some("10.5.0"), false, true, Err(Manifest)),
            // pnpm 10.5.1 to 10.x: the workspace file when package.json
            // has no table.
            (Some("10.5.1"), false, true, Ok(())),
            (Some("10.5.1"), true, false, Ok(())),
            (Some("10.5.1"), false, false, Err(Neither)),
            (Some("10.28.0"), true, false, Ok(())),
            (Some("10.28.0"), false, true, Ok(())),
            (Some("10.28.0"), true, true, Ok(())),
            (Some("10.28.0"), false, false, Err(Neither)),
            // pnpm 11 and newer: the workspace file alone.
            (Some("11.29.0"), false, true, Ok(())),
            (Some("11.29.0"), true, true, Ok(())),
            (Some("11.29.0"), true, false, Err(Workspace)),
            (Some("12.23.0"), false, true, Ok(())),
            (Some("12.23.0"), true, false, Err(Workspace)),
            (Some("12.23.0"), false, false, Err(Workspace)),
        ] {
            let case = format!("pnpm {pin:?}, package.json {manifest}, workspace {workspace}");
            let out = run(&project(pin, manifest, workspace)).await;
            let invalid: Vec<&str> = out
                .diagnostics
                .iter()
                .filter(|d| d.code == DIAG_REF_INVALID)
                .map(|d| d.detail.as_str())
                .collect();
            let Err(place) = installs else {
                assert_refs(&out, &[(PURL, UUID_B, WiringMode::Vendored)]);
                assert!(
                    invalid.is_empty() && out.withheld.is_empty(),
                    "{case}: {invalid:#?}"
                );
                continue;
            };
            assert_refs(&out, &[]);
            assert!(
                out.shadowed.is_empty() && out.unattested.is_empty(),
                "{case}"
            );
            // Still wiring: the prune GC keeps the ledger entry, and the
            // reason names the patch, the file pnpm reads and the remedy.
            assert_eq!(out.withheld.len(), 1, "{case}");
            assert_eq!(out.withheld[0].uuid, UUID_B, "{case}");
            let [detail] = invalid.as_slice() else {
                panic!("{case}: {invalid:#?}");
            };
            assert_eq!(
                out.pnpm_override_undeclared(UUID_B)
                    .map(|d| d.detail.as_str()),
                Some(*detail)
            );
            assert!(
                detail.contains(PURL)
                    && detail.contains(&rel)
                    && detail.contains("the lock records the override `left-pad@1.3.0`")
                    && detail.contains("ERR_PNPM_LOCKFILE_CONFIG_MISMATCH"),
                "{case}: {detail}"
            );
            let who = format!(
                "this project's pnpm (pnpm@{} (package.json packageManager))",
                pin.unwrap_or_default()
            );
            let said = match place {
                Manifest => format!(
                    "package.json `pnpm.overrides` does not declare it, and that is the only \
                     place {who} reads overrides from"
                ),
                Workspace => format!(
                    "pnpm-workspace.yaml `overrides` does not declare it, and that is the only \
                     place {who} reads overrides from"
                ),
                Neither => "neither package.json `pnpm.overrides` nor pnpm-workspace.yaml \
                            `overrides` declares it"
                    .to_string(),
            };
            assert!(detail.contains(&said), "{case}: {detail}");
            // `vendor` writes no `pnpm.overrides` table while the workspace
            // file carries the override, so there the remedy is the entry.
            let by_hand = place == Manifest && workspace;
            let remedy = match by_hand {
                true => format!(r#"Add `"left-pad@1.3.0": "file:{rel}"` to package.json"#),
                false => "Re-run `socket-patch vendor`".to_string(),
            };
            assert!(detail.contains(&remedy), "{case}: {detail}");
            assert_eq!(by_hand, !detail.contains("Re-run"), "{case}: {detail}");
        }
    }

    /// A lock entry whose override is undeclared is dead to the liveness
    /// gate (`vendor --check`, `vex`) but still wiring to the prune GC,
    /// whose mistake would be a revert: re-running `vendor` completes it
    /// (#2382).
    #[tokio::test]
    async fn pnpm_undeclared_override_is_dead_but_kept_by_the_prune_gc() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let entry: crate::vendor::state::VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/left-pad@1.3.0",
            "uuid": UUID_B,
            "artifact": { "path": rel, "sha256": "" },
            "wiring": [{ "file": "pnpm-lock.yaml", "kind": "lock", "action": "added" }],
        }))
        .unwrap();
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        p.write("package.json", r#"{"name":"app"}"#);
        let dead = p.discover().await;
        assert!(!dead.vendor_entry_live(p.root(), &entry).await);
        assert_eq!(
            dead.vendor_entry_liveness(p.root(), &entry).await,
            Some(false)
        );
        assert_eq!(dead.vendor_entry_in_use(p.root(), &entry).await, Some(true));

        p.write(
            "package.json",
            format!(r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#),
        );
        let live = p.discover().await;
        assert!(live.vendor_entry_live(p.root(), &entry).await);
        assert_eq!(live.vendor_entry_in_use(p.root(), &entry).await, Some(true));
    }

    /// pnpm 11.0.0 to 11.0.2 write the lock entry of a `file:` tarball
    /// without its `tarball` when they rewrite the lock (measured against
    /// real pnpm: 11.0.2 drops it, 11.0.3 keeps it). The override and the
    /// importer still route the package to the artifact, but a frozen
    /// install of that lock from an empty store asks the registry for the
    /// release and fails on the vendored integrity. Such an entry was read
    /// as a `file:` directory of the user's, so nothing kept the ledger
    /// entry: `scan --mode vendored` skipped it as no longer used, and
    /// `scan --prune` reverted the patch. It is dead to the liveness gate
    /// and still wiring to the prune GC, with a reason that names the
    /// cause and the remedy. A `file:` directory is not taken for one.
    #[tokio::test]
    async fn pnpm_entry_without_its_tarball_is_dead_but_kept_by_the_prune_gc() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let entry: crate::vendor::state::VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/left-pad@1.3.0",
            "uuid": UUID_B,
            "artifact": { "path": rel, "sha256": "" },
            "wiring": [{ "file": "pnpm-lock.yaml", "kind": "lock", "action": "added" }],
        }))
        .unwrap();
        let p = Project::new();
        p.write(
            "package.json",
            format!(r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#),
        );
        let wired = pnpm_vendored_lock("");
        let dropped = wired.replace(&format!(", tarball: file:{rel}"), "");
        assert_ne!(dropped, wired);

        p.write("pnpm-lock.yaml", &dropped);
        let dead = p.discover().await;
        assert_refs(&dead, &[]);
        assert!(dead.shadowed.is_empty() && dead.unattested.is_empty());
        assert!(!dead.vendor_entry_live(p.root(), &entry).await);
        assert_eq!(
            dead.vendor_entry_liveness(p.root(), &entry).await,
            Some(false)
        );
        assert_eq!(dead.vendor_entry_in_use(p.root(), &entry).await, Some(true));
        assert_eq!(dead.withheld.len(), 1);
        assert!(dead.pnpm_override_undeclared(UUID_B).is_none());
        let detail = &dead
            .pnpm_tarball_dropped(UUID_B)
            .expect("the entry's own diagnostic")
            .detail;
        for part in [
            "pnpm-lock.yaml: packages entry",
            UUID_B,
            "records no tarball for it",
            "pnpm 11.0.3 and later keep the tarball",
            "ERR_PNPM_TARBALL_INTEGRITY",
            "socket-patch scan --mode vendored",
        ] {
            assert!(detail.contains(part), "{part:?} is missing: {detail}");
        }

        // With its tarball the entry is a ref again.
        p.write("pnpm-lock.yaml", &wired);
        let live = p.discover().await;
        assert!(live.vendor_entry_live(p.root(), &entry).await);
        assert!(live.withheld.is_empty() && live.pnpm_tarball_dropped(UUID_B).is_none());

        // A `file:` directory dependency records no tarball either, and no
        // integrity: it is the user's, as before.
        p.write(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
             specifier: file:../lp\n        version: file:../lp\n\npackages:\n\n  \
             left-pad@file:../lp:\n    resolution: {directory: ../lp, type: directory}\n\n\
             snapshots:\n\n  left-pad@file:../lp: {}\n",
        );
        let directory = p.discover().await;
        assert!(directory.withheld.is_empty());
        assert!(directory.pnpm_tarball_dropped(UUID_B).is_none());
    }

    /// A YAML formatter re-flows the entry's `resolution:` map over several
    /// lines (Prettier 3.8.1 does this to `pnpm-lock.yaml`, which it does
    /// not ignore). pnpm 10.28 and 11.29 install the vendored tarball from
    /// such a lock and leave it as it is. The entry was read as no wiring:
    /// `scan --prune` reverted the patch, `vendor --check` said the
    /// dependency was removed, and `vex` left the package out (#2551). It
    /// is the ref pnpm's own spelling is.
    #[tokio::test]
    async fn pnpm_entry_with_a_reflowed_resolution_is_a_ref() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let entry: crate::vendor::state::VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/left-pad@1.3.0",
            "uuid": UUID_B,
            "artifact": { "path": rel, "sha256": "" },
            "wiring": [{ "file": "pnpm-lock.yaml", "kind": "lock", "action": "added" }],
        }))
        .unwrap();
        let p = Project::new();
        p.write(
            "package.json",
            format!(r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#),
        );
        let wired = pnpm_vendored_lock("");
        let flat = format!("    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n");
        let reflowed = format!(
            "    resolution:\n      {{\n        integrity: {SRI},\n        tarball: file:{rel},\n      }}\n"
        );
        let formatted = wired.replace(&flat, &reflowed);
        assert_ne!(formatted, wired);

        // The control: pnpm's own spelling is in use.
        p.write("pnpm-lock.yaml", &wired);
        let live = p.discover().await;
        assert_eq!(live.vendor_entry_in_use(p.root(), &entry).await, Some(true));

        p.write("pnpm-lock.yaml", &formatted);
        let out = p.discover().await;
        assert_ne!(
            out.vendor_entry_in_use(p.root(), &entry).await,
            Some(false),
            "the prune GC reverts a patch whose lock entry pnpm still installs"
        );
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
        );
        assert!(out.vendor_entry_live(p.root(), &entry).await);
        assert_eq!(out.vendor_entry_in_use(p.root(), &entry).await, Some(true));
        assert!(
            out.diagnostics.is_empty() && out.withheld.is_empty(),
            "{out:#?}"
        );
        // The integrity the ref carries is the one the lock pins.
        assert_eq!(
            out.refs[0].locked_integrity,
            Some(LockIntegrity::Sri(SRI.to_string())),
            "{:#?}",
            out.refs
        );
        assert_eq!(out.refs[0].locked_integrity, live.refs[0].locked_integrity);
    }

    /// An entry that names a vendored artifact through a `resolution:` map
    /// the lock grammar refuses (a comment inside a re-flowed map, an
    /// anchor on the map; pnpm 10.28 installs the vendored tarball from
    /// both) is unread, not removed. It was read as no wiring at all, so
    /// `scan --prune` reverted the patch and `vendor --check` named the
    /// prune as the remedy (#2551). It is dead to the liveness gate and
    /// still wiring to the prune GC, as the entry without its tarball is,
    /// with a reason that names the entry and the remedy.
    #[tokio::test]
    async fn pnpm_entry_with_an_unread_resolution_is_dead_but_kept_by_the_prune_gc() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let entry: crate::vendor::state::VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/left-pad@1.3.0",
            "uuid": UUID_B,
            "artifact": { "path": rel, "sha256": "" },
            "wiring": [{ "file": "pnpm-lock.yaml", "kind": "lock", "action": "added" }],
        }))
        .unwrap();
        let p = Project::new();
        p.write(
            "package.json",
            format!(r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#),
        );
        let wired = pnpm_vendored_lock("");
        let flat = format!("    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n");
        let commented = format!(
            "    resolution:\n      {{\n        # vendored\n        integrity: {SRI},\n        \
             tarball: file:{rel},\n      }}\n"
        );
        let anchored = format!("    resolution: &pin {{integrity: {SRI}, tarball: file:{rel}}}\n");
        // A re-flowed map with a field a vendored backend never writes:
        // pnpm fetches by `type` first, so the tarball does not decide.
        let typed = format!(
            "    resolution:\n      {{\n        integrity: {SRI},\n        tarball: file:{rel},\n        \
             type: directory,\n        directory: ../other,\n      }}\n"
        );
        // The same anchored map under the registry key: the artifact is
        // named in the map alone.
        let registry_keyed = wired
            .replace(&flat, &anchored)
            .replace(&format!("  left-pad@file:{rel}:"), "  left-pad@1.3.0:");
        for unread in [
            wired.replace(&flat, &commented),
            wired.replace(&flat, &anchored),
            wired.replace(&flat, &typed),
            registry_keyed,
        ] {
            assert_ne!(unread, wired);
            p.write("pnpm-lock.yaml", &unread);
            let dead = p.discover().await;
            assert_refs(&dead, &[]);
            assert!(!dead.vendor_entry_live(p.root(), &entry).await, "{unread}");
            assert_eq!(
                dead.vendor_entry_in_use(p.root(), &entry).await,
                Some(true),
                "{unread}"
            );
            assert_eq!(dead.withheld.len(), 1, "{unread}");
            assert!(dead.pnpm_tarball_dropped(UUID_B).is_none());
            let detail = &dead
                .pnpm_resolution_unread(UUID_B)
                .expect("the entry's own diagnostic")
                .detail;
            for part in [
                "pnpm-lock.yaml: packages entry",
                UUID_B,
                "a resolution that is not a flat pnpm resolution map",
                "socket-patch scan --mode vendored",
            ] {
                assert!(detail.contains(part), "{part:?} is missing: {detail}");
            }
        }

        // An entry with no `resolution:` at all is not one pnpm installs
        // from: nothing is withheld and the prune reverts it, as before.
        p.write("pnpm-lock.yaml", wired.replace(&flat, ""));
        let none = p.discover().await;
        assert!(
            none.withheld.is_empty() && none.diagnostics.is_empty(),
            "{none:#?}"
        );
        assert_eq!(
            none.vendor_entry_in_use(p.root(), &entry).await,
            Some(false)
        );

        // A member's own lock resolves a root-relative path against the
        // member's directory, so its entry is not this artifact's wiring,
        // unread or not: diagnosed and ignored, nothing withheld.
        let p = Project::new();
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n",
        );
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", wired.replace(&flat, &anchored));
        let member = run(&p).await;
        assert_refs(&member, &[]);
        assert!(
            matches!(member.diagnostics.as_slice(), [d] if d.code == DIAG_REF_INVALID
                && d.file == Path::new("packages/a/pnpm-lock.yaml")
                && d.detail.contains("it is ignored")),
            "{:#?}",
            member.diagnostics
        );
        assert!(member.withheld.is_empty(), "{:#?}", member.withheld);
        assert!(member.pnpm_resolution_unread(UUID_B).is_none());
    }

    /// Prettier re-flows the map of every entry, not the vendored one
    /// alone. Each entry is classified as its one-line spelling is, so a
    /// copy of the vendored release that the lock also installs still
    /// withholds the ref, and a tarball-less vendored entry keeps its own
    /// diagnosis (#2551). With the vendored entry alone read, `vex` would
    /// attest a package whose unpatched copy the build also installs.
    #[tokio::test]
    async fn pnpm_formatted_lock_classifies_every_entry_as_its_one_line_spelling() {
        const SHA: &str = "ff8e7ba8b4122829cf66125ca8445cac7f073bce";
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        // Each map on the key line goes onto the lines under it.
        let reflow = |lock: &str| -> String {
            lock.split_inclusive('\n')
                .map(|line| {
                    let inner = line
                        .trim_end_matches('\n')
                        .strip_prefix("    resolution: {")
                        .and_then(|rest| rest.strip_suffix('}'));
                    match inner {
                        Some(inner) => {
                            let fields: String = inner
                                .split(", ")
                                .map(|field| format!("        {field},\n"))
                                .collect();
                            format!("    resolution:\n      {{\n{fields}      }}\n")
                        }
                        None => line.to_string(),
                    }
                })
                .collect()
        };
        let wired = pnpm_vendored_lock("");
        let with = |entry: &str| wired.replace("\nsnapshots:", &format!("\n{entry}\nsnapshots:"));
        let registry = format!("  is-odd@3.0.1:\n    resolution: {{integrity: {SRI}}}\n");
        let git = format!(
            "  left-pad@git+https://git@github.com:stevemao/left-pad.git#{SHA}:\n    \
             resolution: {{commit: {SHA}, repo: git@github.com:stevemao/left-pad.git, type: git}}\n    \
             version: 1.3.0\n"
        );
        let dropped = wired.replace(&format!(", tarball: file:{rel}"), "");
        // (the lock, whether the vendored entry is a ref)
        for (lock, live, what) in [
            (with(&registry), true, "beside a registry entry"),
            (with(&git), false, "beside a git copy of the release"),
            (dropped, false, "the vendored entry without its tarball"),
        ] {
            let formatted = reflow(&lock);
            assert!(
                formatted != lock && !formatted.contains("    resolution: {"),
                "{what}: every map is re-flowed"
            );
            let p = Project::new();
            p.write(
                "package.json",
                format!(
                    r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#
                ),
            );
            let summary = |out: &Discovery| {
                (
                    out.refs
                        .iter()
                        .map(|r| (r.purl.clone(), r.uuid.clone(), r.locked_integrity.clone()))
                        .collect::<Vec<_>>(),
                    out.shadowed.len(),
                    out.unattested.len(),
                    out.withheld.len(),
                    out.unpatched_copies.len(),
                    out.elsewhere
                        .iter()
                        .map(|e| e.purl.clone())
                        .collect::<Vec<_>>(),
                    out.diagnostics
                        .iter()
                        .map(|d| (d.code, d.detail.clone()))
                        .collect::<Vec<_>>(),
                )
            };
            p.write("pnpm-lock.yaml", &lock);
            let plain = p.discover().await;
            assert_eq!(plain.refs.len() == 1, live, "{what}: {plain:#?}");
            p.write("pnpm-lock.yaml", &formatted);
            let out = p.discover().await;
            assert_eq!(summary(&out), summary(&plain), "{what}");
        }
    }

    /// The re-flowed layout is read for vendored wiring only. A hosted pin
    /// in it, and one through any other map the grammar refuses, is
    /// diagnosed and is no ref, as before: the hosted rewrites splice a map
    /// in place and refuse the layout too.
    #[tokio::test]
    async fn pnpm_hosted_pin_with_a_reflowed_or_unread_resolution_is_refused() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        for resolution in [
            format!("    resolution:\n      {{\n        integrity: {SRI},\n        tarball: {url},\n      }}\n"),
            format!("    resolution: &pin {{integrity: {SRI}, tarball: {url}}}\n"),
        ] {
            let p = Project::new();
            p.write(
                "pnpm-lock.yaml",
                format!("lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n{resolution}"),
            );
            let out = p.discover().await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{resolution}");
            assert!(
                out.diagnostics[0]
                    .detail
                    .contains("references a Socket patch through a resolution that is not a flat"),
                "{:#?}",
                out.diagnostics
            );
            assert!(out.withheld.is_empty(), "{:#?}", out.withheld);
            assert!(out.pnpm_resolution_unread(UUID_A).is_none());
        }
    }

    /// Which pnpm reads the overrides comes from the pins package.json
    /// commits, read conservatively, then from what only one generation of
    /// pnpm writes into a lock (#2382). Committed files only: the same
    /// commit reads the same on every machine.
    #[tokio::test]
    async fn pnpm_recorded_override_is_read_for_the_projects_pnpm() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let wired = [(PURL, UUID_B, WiringMode::Vendored)];
        let manifest = |pins: &str| {
            format!(
                r#"{{"name":"app",{pins}"dependencies":{{"left-pad":"1.3.0"}},"pnpm":{{"overrides":{{"left-pad@1.3.0":"file:{rel}"}}}}}}"#
            )
        };
        let bare = |pins: &str| format!(r#"{{"name":"app",{pins}"private":true}}"#);
        let workspace = format!("packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: file:{rel}\n");
        let detail = |out: &Discovery| out.diagnostics[0].detail.clone();

        // A tar target proves the workspace override governs even if
        // the project still carries a package.json table for older pnpm.
        let tar = Project::new();
        tar.write(
            "pnpm-lock.yaml",
            pnpm_vendored_lock("").replace(
                "overrides:\n",
                "settings:\n  integrityTarget: tar\n\noverrides:\n",
            ),
        );
        tar.write("package.json", manifest(""));
        assert_refs(&run(&tar).await, &[]);
        tar.write(
            "package.json",
            bare(r#""pnpm":{"overrides":{"other":"1.0.0"}},"#),
        );
        tar.write("pnpm-workspace.yaml", &workspace);
        assert_refs(&run(&tar).await, &wired);

        // The install record is machine-local: whichever pnpm installed
        // this checkout last decides nothing.
        for record in [
            r#"{"layoutVersion":5,"packageManager":"pnpm@11.29.0"}"#,
            "layoutVersion: 5\npackageManager: pnpm@9.15.9\n",
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            p.write("node_modules/.modules.yaml", record);
            p.write("package.json", manifest(""));
            assert_refs(&run(&p).await, &wired);
            p.write("package.json", bare(""));
            p.write("pnpm-workspace.yaml", &workspace);
            assert_refs(&run(&p).await, &wired);
        }

        // Pins that name pnpm releases reading different places: a
        // declaration counts when one of them reads it.
        let two = r#""packageManager":"pnpm@9.15.9","engines":{"pnpm":"11.x"},"#;
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        p.write("package.json", manifest(two));
        assert_refs(&run(&p).await, &wired);
        p.write("package.json", bare(two));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            detail(&out).contains(
                "it is not declared where any of the pnpm releases this project names \
                 (pnpm@9.15.9 (package.json packageManager), pnpm@11.x (package.json \
                 engines.pnpm)) reads overrides from"
            ) && detail(&out).contains("Re-run `socket-patch vendor`"),
            "{}",
            detail(&out)
        );
        p.write("pnpm-workspace.yaml", &workspace);
        assert_refs(&run(&p).await, &wired);
        // Neither of two pinned releases reads the workspace file beside a
        // table of the project's own: either file alone is not enough.
        let both10 = r#""packageManager":"pnpm@10.28.0","devEngines":{"packageManager":{"name":"pnpm","version":"10.4.1"}},"pnpm":{"overrides":{"ms@2.0.0":"2.1.3"}},"#;
        p.write("package.json", bare(both10));
        assert_refs(&run(&p).await, &[]);

        // A range that reaches across a boundary states nothing: beside an
        // exact pin the pin decides, alone it leaves either map.
        for (pins, attested) in [
            (
                r#""packageManager":"pnpm@11.29.0","engines":{"pnpm":">=9"},"#,
                false,
            ),
            (r#""engines":{"pnpm":">=9"},"#, true),
            (r#""engines":{"pnpm":"^10.4.0"},"#, true),
            (r#""engines":{"pnpm":"11.x"},"#, false),
            (r#""engines":{"pnpm":"~10.4.0"},"#, true),
            (
                r#""devEngines":{"packageManager":{"name":"pnpm","version":"12.23.0"}},"#,
                false,
            ),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            p.write("package.json", manifest(pins));
            let expected: &[_] = if attested { &wired } else { &[] };
            assert_refs(&run(&p).await, expected);
        }

        // No pin: an env lockfile document is pnpm 11's.
        let env =
            "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies:\n      \
                   cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  \
                   cfg@1.0.0:\n    resolution: {integrity: sha512-CFG==}\n\n---\n";
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(env));
        p.write("package.json", manifest(""));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            detail(&out).contains("the pnpm 11 or newer that wrote the lock's env document"),
            "{}",
            detail(&out)
        );
        p.write("pnpm-workspace.yaml", &workspace);
        assert_refs(&run(&p).await, &wired);

        // No pin: a lockfileVersion 6 lock is pnpm 8's, which reads
        // package.json alone. The legacy backend always writes the
        // package.json override, so re-running `vendor` is the remedy.
        let legacy = format!(
            "lockfileVersion: '6.0'\n\noverrides:\n  left-pad@1.3.0: file:{rel}\n\ndependencies:\n  \
             left-pad:\n    specifier: file:/abs/app/{rel}\n    version: file:{rel}\n\npackages:\n\n  \
             file:{rel}:\n    resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    \
             name: left-pad\n    version: 1.3.0\n    dev: false\n"
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &legacy);
        p.write("package.json", manifest(""));
        assert_refs(&run(&p).await, &wired);
        p.write("package.json", r#"{"name":"app"}"#);
        p.write("pnpm-workspace.yaml", &workspace);
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            detail(&out).contains("the pnpm 8 or older that wrote this lockfileVersion")
                && detail(&out).contains("Re-run `socket-patch vendor`"),
            "{}",
            detail(&out)
        );
    }

    /// Only what pnpm compares is asked for (#2382): the override keys the
    /// lock records, spelled as the lock spells them, in the map that pnpm
    /// reads. An entry wired with no recorded override has nothing to
    /// confirm, and a declaration in a shape the reader cannot follow
    /// leaves the ref as it was.
    #[tokio::test]
    async fn pnpm_recorded_override_is_compared_as_pnpm_compares_it() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let wired = [(PURL, UUID_B, WiringMode::Vendored)];
        let manifest = |key: &str, value: &str| {
            format!(r#"{{"name":"app","pnpm":{{"overrides":{{"{key}":"{value}"}}}}}}"#)
        };
        let block = format!("packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: file:{rel}\n");
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        // Another key, another artifact, a registry version: not the
        // lock's override.
        for (key, value) in [
            ("left-pad", format!("file:{rel}")),
            ("left-pad@1", format!("file:{rel}")),
            (
                "left-pad@1.3.0",
                format!("file:.socket/vendor/npm/{UUID_A}/left-pad-1.3.0.tgz"),
            ),
            ("left-pad@1.3.0", "1.3.0".to_string()),
            ("right-pad@1.3.0", format!("file:{rel}")),
        ] {
            p.write("package.json", manifest(key, &value));
            assert_refs(&run(&p).await, &[]);
        }
        p.write(
            "package.json",
            manifest("left-pad@1.3.0", &format!("file:{rel}")),
        );
        assert_refs(&run(&p).await, &wired);
        // A BOM, and a quoted key in the workspace file, read as pnpm reads
        // them.
        p.write(
            "package.json",
            format!(
                "\u{feff}{}",
                manifest("left-pad@1.3.0", &format!("file:{rel}"))
            ),
        );
        assert_refs(&run(&p).await, &wired);
        p.write("package.json", r#"{"name":"app"}"#);
        p.write(
            "pnpm-workspace.yaml",
            format!(
                "packages:\n  - '.'\noverrides:\n  'left-pad@1.3.0': \"file:{rel}\"  # socket\n"
            ),
        );
        assert_refs(&run(&p).await, &wired);

        // pnpm 10.5.1 to 10.x read a `pnpm.overrides` table in place of
        // the workspace file's (measured on 10.28.0): a table without the
        // override hides the workspace declaration, and `vendor` adds the
        // override to a table that exists.
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        p.write("pnpm-workspace.yaml", &block);
        let pinned = |pin: &str, table: &str| {
            format!(r#"{{"name":"app","packageManager":"pnpm@{pin}"{table}}}"#)
        };
        let own_table = r#","pnpm":{"overrides":{"ms@2.0.0":"2.1.3"}}"#;
        p.write("package.json", pinned("10.28.0", ""));
        assert_refs(&run(&p).await, &wired);
        p.write("package.json", pinned("10.28.0", own_table));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        let detail = &out.diagnostics[0].detail;
        assert!(
            detail.contains(
                "package.json declares overrides without it, and this project's pnpm \
                 (pnpm@10.28.0 (package.json packageManager)) reads those in place of \
                 pnpm-workspace.yaml `overrides`"
            ) && detail.contains("Re-run `socket-patch vendor`"),
            "{detail}"
        );
        // pnpm 11 ignores the table, and with no pin either map counts.
        p.write("package.json", pinned("11.29.0", own_table));
        assert_refs(&run(&p).await, &wired);
        p.write("package.json", format!(r#"{{"name":"app"{own_table}}}"#));
        assert_refs(&run(&p).await, &wired);
        // An empty table declares nothing (measured on 10.5.1 and 10.28.0),
        // and a top-level `resolutions` is a table like `pnpm.overrides`
        // (10.28.0).
        p.write(
            "package.json",
            pinned("10.28.0", r#","pnpm":{"overrides":{}}"#),
        );
        assert_refs(&run(&p).await, &wired);
        p.write(
            "package.json",
            pinned("10.28.0", r#","resolutions":{"ms@2.0.0":"2.1.3"}"#),
        );
        assert_refs(&run(&p).await, &[]);

        // pnpm 10 and older read `resolutions` as overrides (measured on
        // 9.15.9 and 10.28.0); pnpm 11 does not (11.29.0).
        let resolved = format!(r#","resolutions":{{"left-pad@1.3.0":"file:{rel}"}}"#);
        for (pin, installs) in [("9.15.9", true), ("10.28.0", true), ("11.29.0", false)] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            p.write("package.json", pinned(pin, &resolved));
            let expected: &[_] = if installs { &wired } else { &[] };
            assert_refs(&run(&p).await, expected);
        }
        // `pnpm.overrides` wins over `resolutions` for the same key.
        let shadowed = format!(
            r#","resolutions":{{"left-pad@1.3.0":"file:{rel}"}},"pnpm":{{"overrides":{{"left-pad@1.3.0":"1.3.0"}}}}"#
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        p.write("pnpm-workspace.yaml", &block);
        p.write("package.json", pinned("9.15.9", &shadowed));
        assert_refs(&run(&p).await, &[]);

        // pnpm 9, the override in the workspace file alone: `vendor` adds
        // it to a `pnpm.overrides` table that exists, so re-running is the
        // remedy there; with no table the entry has to be added by hand.
        for (table, by_hand) in [("", true), (own_table, false)] {
            p.write("package.json", pinned("9.15.9", table));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            let detail = &out.diagnostics[0].detail;
            assert_eq!(
                detail.contains("Add `\"left-pad@1.3.0\""),
                by_hand,
                "{detail}"
            );
            assert_eq!(
                detail.contains("Re-run `socket-patch vendor`"),
                !by_hand,
                "{detail}"
            );
        }

        // pnpm 10.28.0 beside a `resolutions` entry of the project's own:
        // it reads package.json, where a re-run writes nothing (the
        // backend looks for a `pnpm.overrides` table), so the entry is
        // given there too.
        p.write(
            "package.json",
            pinned("10.28.0", r#","resolutions":{"ms@2.0.0":"2.1.3"}"#),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            out.diagnostics[0]
                .detail
                .contains("Add `\"left-pad@1.3.0\"")
                && !out.diagnostics[0].detail.contains("Re-run"),
            "{}",
            out.diagnostics[0].detail
        );

        // The same holds when the workspace file carries another override
        // the lock records and this one is in neither file: the re-run
        // would write the workspace entry alone.
        let two_recorded =
            pnpm_vendored_lock("").replace("overrides:\n", "overrides:\n  ms@2.0.0: 2.1.3\n");
        let q = Project::new();
        q.write("pnpm-lock.yaml", &two_recorded);
        q.write("package.json", pinned("9.15.9", ""));
        q.write(
            "pnpm-workspace.yaml",
            "packages:\n  - '.'\noverrides:\n  ms@2.0.0: 2.1.3\n",
        );
        let out = run(&q).await;
        assert_refs(&out, &[]);
        assert!(
            out.diagnostics[0]
                .detail
                .contains("Add `\"left-pad@1.3.0\""),
            "{}",
            out.diagnostics[0].detail
        );

        // A declaration the line reader cannot follow may hold the
        // override (pnpm reads it all the same), so the ref stands as it
        // did before: an inline mapping, a second YAML document, a
        // package.json that is not JSON.
        for (pin, file, text) in [
            (
                "11.29.0",
                "pnpm-workspace.yaml",
                format!("packages: ['.']\noverrides: {{'left-pad@1.3.0': 'file:{rel}'}}\n"),
            ),
            (
                "11.29.0",
                "pnpm-workspace.yaml",
                "packages:\n  - '.'\n---\noverrides:\n  a: b\n".to_string(),
            ),
            ("9.15.9", "package.json", "{ not json".to_string()),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            p.write("package.json", pinned(pin, ""));
            p.write(file, &text);
            let out = run(&p).await;
            assert_refs(&out, &wired);
            assert!(out.diagnostics.is_empty(), "{file}: {:#?}", out.diagnostics);
        }

        // A file that is there and cannot be read may declare anything.
        let q = Project::new();
        q.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
        q.write("package.json/not-a-file", "");
        assert_refs(&run(&q).await, &wired);
        // An empty inline mapping or a null declares nothing, though.
        for empty in [
            "overrides: {}",
            "overrides: { }  # none",
            "overrides: ~",
            "overrides: null",
        ] {
            let q = Project::new();
            q.write("pnpm-lock.yaml", pnpm_vendored_lock(""));
            q.write("package.json", pinned("11.29.0", ""));
            q.write(
                "pnpm-workspace.yaml",
                format!("packages:\n  - '.'\n{empty}\n"),
            );
            let out = run(&q).await;
            assert_refs(&out, &[]);
            // `vendor` refuses to edit an inline mapping, so the remedy
            // says to take it out first.
            assert!(
                out.diagnostics[0]
                    .detail
                    .contains("Take the empty inline `overrides:` out of pnpm-workspace.yaml"),
                "{empty}: {}",
                out.diagnostics[0].detail
            );
        }

        // A CRLF checkout and a BOM read like their plain twins: the
        // recorded override is still found, and still has to be declared.
        for text in [
            pnpm_vendored_lock("").replace('\n', "\r\n"),
            format!("\u{feff}{}", pnpm_vendored_lock("")),
        ] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", &text);
            p.write("package.json", r#"{"name":"app"}"#);
            assert_refs(&run(&p).await, &[]);
            p.write(
                "pnpm-workspace.yaml",
                format!("packages:\r\n  - '.'\r\noverrides:\r\n  left-pad@1.3.0: file:{rel}\r\n"),
            );
            assert_refs(&run(&p).await, &wired);
        }

        // The lock records no override for the artifact (a `file:`
        // dependency of the project's own): pnpm compares nothing.
        let unrecorded = pnpm_vendored_lock("")
            .replace(&format!("overrides:\n  left-pad@1.3.0: file:{rel}\n\n"), "");
        let p = Project::new();
        p.write("pnpm-lock.yaml", &unrecorded);
        p.write("package.json", pinned("11.29.0", ""));
        let out = run(&p).await;
        assert_refs(&out, &wired);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        // An override for another package does not ask for this one's.
        let other = unrecorded.replace("importers:", "overrides:\n  ms@2.0.0: 2.1.3\n\nimporters:");
        p.write("pnpm-lock.yaml", &other);
        assert_refs(&run(&p).await, &wired);

        // Two keys for one artifact: each must be declared.
        let two = pnpm_vendored_lock("").replace(
            &format!("  left-pad@1.3.0: file:{rel}\n"),
            &format!("  left-pad: file:{rel}\n  left-pad@1.3.0: file:{rel}\n"),
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &two);
        p.write(
            "package.json",
            manifest("left-pad@1.3.0", &format!("file:{rel}")),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        let detail = &out.diagnostics[0].detail;
        assert!(
            detail.contains("the override `left-pad` for") && !detail.contains("`left-pad@1.3.0`"),
            "{detail}"
        );

        // Another rejected entry of the same artifact does not stand in
        // for the reason `vendor --check` prints.
        let twin = pnpm_vendored_lock("").replace(
            "\nsnapshots:",
            &format!(
                "\n  left-pad@file:.socket/vendor/npm/{UUID_B}/other-1.3.0.tgz:\n    \
                 resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    version: 1.3.0\n\nsnapshots:"
            ),
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &twin);
        p.write("package.json", r#"{"name":"app"}"#);
        let out = run(&p).await;
        assert_refs(&out, &[]);
        let invalid: Vec<&str> = out
            .diagnostics
            .iter()
            .filter(|d| d.code == DIAG_REF_INVALID && d.detail.contains(UUID_B))
            .map(|d| d.detail.as_str())
            .collect();
        assert_eq!(invalid.len(), 2, "{invalid:#?}");
        let named = out.pnpm_override_undeclared(UUID_B).unwrap();
        assert!(
            named.detail.contains("the lock records the override"),
            "{}",
            named.detail
        );
    }

    /// npm's `package-lock=false` (or its `shrinkwrap=false` alias) in the
    /// project `.npmrc` makes `npm install` ignore both npm locks and
    /// resolve from the registry, while `npm ci` still installs from them
    /// (measured on npm 11.19.1, with the values npm reads as false). Which
    /// one a build runs is not in the files: a hosted pin keeps no lockfile
    /// basis, and a vendored pin, whose only wiring is that lock entry, is
    /// not attested.
    #[tokio::test]
    async fn npm_lock_turned_off_in_npmrc_attests_nothing_from_the_lock_alone() {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let vendored = format!("file:.socket/vendor/npm/{UUID_B}/@scope/pkg-2.0.0.tgz");
        let lock = lock_with_packages(serde_json::json!({
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": hosted, "integrity": SRI },
            "node_modules/@scope/pkg": { "version": "2.0.0", "resolved": vendored, "integrity": SRI },
        }));
        const HOSTED: &str = "pkg:npm/left-pad@1.3.0";
        const VENDORED: &str = "pkg:npm/@scope/pkg@2.0.0";
        for (npmrc, off) in [
            ("package-lock=false\n", true),
            ("package-lock = \"false\"\n", true),
            ("package-lock=null\n", true),
            ("shrinkwrap=false\n", true),
            ("package-lock=true\nshrinkwrap=false\n", true),
            ("package-lock=${NO_LOCK}\n", true),
            ("package-lock=true\n", false),
            ("package-lock=0\n", false),
            ("package-lock=False\n", false),
            ("package-lock=\n", false),
            ("package-lock=false\npackage-lock=true\n", false),
            ("[section]\npackage-lock=false\n", false),
            ("lockfile=false\n", false),
        ] {
            let p = Project::new();
            p.write("package-lock.json", &lock);
            p.write(".npmrc", npmrc);
            let out = run(&p).await;
            // The wiring stays visible to rollback, remove and list.
            assert_refs(
                &out,
                &[
                    (HOSTED, UUID_A, WiringMode::Hosted),
                    (VENDORED, UUID_B, WiringMode::Vendored),
                ],
            );
            let pinned = out
                .refs
                .iter()
                .find(|r| r.mode == WiringMode::Hosted)
                .unwrap()
                .lockfile_basis_ok();
            assert_eq!(pinned, !off, "{npmrc:?}");
            let expected: &[UnattestedKind] = if off {
                &[UnattestedKind::LockNotRead]
            } else {
                &[]
            };
            assert_eq!(marks(&out, VENDORED), expected, "{npmrc:?}");
            assert!(marks(&out, HOSTED).is_empty(), "{npmrc:?}");
            let diags: Vec<&str> = out
                .diagnostics
                .iter()
                .filter(|d| d.code == DIAG_REF_UNATTRIBUTABLE)
                .map(|d| d.detail.as_str())
                .collect();
            if off {
                assert!(
                    matches!(diags.as_slice(), [d] if d.contains(HOSTED) && d.contains(".npmrc")),
                    "{npmrc:?}: {diags:#?}"
                );
            } else {
                assert!(diags.is_empty(), "{npmrc:?}: {diags:#?}");
            }
        }
        // The shrinkwrap is ignored the same way.
        let p = Project::new();
        p.write("npm-shrinkwrap.json", &lock);
        p.write("package-lock.json", &lock);
        p.write(".npmrc", "package-lock=false\n");
        let out = run(&p).await;
        assert!(out.refs.iter().all(|r| !r.lockfile_basis_ok()), "{out:#?}");
        // One mark per lock that carries the pin.
        assert_eq!(marks(&out, VENDORED), [UnattestedKind::LockNotRead; 2]);
    }

    /// REGRESSION (#556, N1): with pnpm's `gitBranchLockfile` on and a
    /// `pnpm-lock.<branch>.yaml` present, pnpm installs the branch from that
    /// lock, so hosted mode withholds the root (and member) locks and refuses
    /// every pnpm pin, and vendored mode refuses the project. Their pins stay
    /// refs (the wiring is intact; rollback must still find it) but are never
    /// attested. Owner decision: discovery withholds on a branch lock's mere
    /// presence, whatever `gitBranchLockfile` (or pnpm's `lockfile`) says —
    /// deterministic and fail-closed. No branch lock attests as before.
    #[tokio::test]
    async fn pnpm_git_branch_lockfile_marks_the_lock_pins_unattested() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let wired = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_B, None)]);
        let branch_lock = |out: &Discovery, lock: &str| {
            assert_refs(out, &[("pkg:npm/ms@1.3.0", UUID_B, WiringMode::Hosted)]);
            let u = out
                .unattested
                .iter()
                .find(|u| u.kind == UnattestedKind::PnpmGitBranchLock)
                .unwrap_or_else(|| panic!("{:#?}", out.unattested));
            assert_eq!(
                (u.purl.as_str(), u.uuid.as_str()),
                ("pkg:npm/ms@1.3.0", UUID_B)
            );
            assert_eq!(u.file, std::path::PathBuf::from(lock));
            assert!(
                u.detail.contains(lock) && u.detail.contains("presence withholds"),
                "{}",
                u.detail
            );
        };

        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - '.'\ngitBranchLockfile: true\n",
        );
        assert!(
            run(&p).await.unattested.is_empty(),
            "control: no branch lock"
        );
        p.write("pnpm-lock.feature.yaml", lock);
        branch_lock(&run(&p).await, "pnpm-lock.feature.yaml");
        // The setting off: a branch lock's presence still withholds.
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - '.'\ngitBranchLockfile: false\n",
        );
        branch_lock(&run(&p).await, "pnpm-lock.feature.yaml");
        // No setting anywhere, and `.npmrc` turning it off: the same.
        std::fs::remove_file(p.root().join("pnpm-workspace.yaml")).unwrap();
        branch_lock(&run(&p).await, "pnpm-lock.feature.yaml");
        p.write(".npmrc", "git-branch-lockfile=false\n");
        branch_lock(&run(&p).await, "pnpm-lock.feature.yaml");
        // The branch lock gone: attested again.
        std::fs::remove_file(p.root().join("pnpm-lock.feature.yaml")).unwrap();
        assert!(
            run(&p).await.unattested.is_empty(),
            "control: no branch lock"
        );

        // pnpm's `lockfile` setting off as well: still withheld (fail-closed).
        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        p.write("pnpm-lock.feature.yaml", lock);
        p.write("pnpm-workspace.yaml", "lockfile: false\n");
        branch_lock(&run(&p).await, "pnpm-lock.feature.yaml");

        // A member that installs from its own lock, with its branch lock and
        // no `gitBranchLockfile` setting.
        let p = Project::new();
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n",
        );
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", &wired);
        assert!(
            run(&p).await.unattested.is_empty(),
            "control: no branch lock"
        );
        p.write("packages/a/pnpm-lock.feature.yaml", lock);
        branch_lock(&run(&p).await, "packages/a/pnpm-lock.feature.yaml");
    }

    /// The hosted npm rewriter's own pin of `left-pad@1.3.0` under `UUID_A`,
    /// in a v3 lock whose entry carries `extra` fields too.
    fn npm_hosted_lock(version: u64, extra: serde_json::Value) -> String {
        let hosted = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let mut entry =
            serde_json::json!({ "version": "1.3.0", "resolved": hosted, "integrity": SRI });
        entry
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut lock: serde_json::Value =
            serde_json::from_str(&lock_with_packages(serde_json::json!({
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/left-pad": entry,
            })))
            .unwrap();
        lock["lockfileVersion"] = version.into();
        lock.to_string()
    }

    fn user_patched(out: &Discovery) -> Option<&Unattested> {
        out.unattested
            .iter()
            .find(|u| u.kind == UnattestedKind::UserPatchedDependency)
    }

    /// REGRESSION (#711, N2): a package the project patches itself with
    /// npm's native `npm patch` — a root `patchedDependencies` key, or the
    /// `patched` record npm writes on the lock entry — is one the hosted
    /// rewriter leaves alone and never confirms (npm applies the user's
    /// diff on top of whatever tarball the lock names). A pin a pre-#711
    /// run left stays a ref, for rollback, but is never attested.
    #[tokio::test]
    async fn npm_user_patched_dependency_pin_is_not_attested() {
        const MANIFEST: &str = r#"{"name":"app","dependencies":{"left-pad":"1.3.0"},"patchedDependencies":{"left-pad@1.3.0":"patches/left-pad@1.3.0.patch"}}"#;
        let refs = [("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)];

        let p = Project::new();
        p.write(
            "package-lock.json",
            npm_hosted_lock(3, serde_json::json!({})),
        );
        p.write(
            "package.json",
            r#"{"name":"app","dependencies":{"left-pad":"1.3.0"}}"#,
        );
        let out = run(&p).await;
        assert_refs(&out, &refs);
        assert!(out.unattested.is_empty(), "control: {:#?}", out.unattested);

        p.write("package.json", MANIFEST);
        let out = run(&p).await;
        assert_refs(&out, &refs);
        let u = user_patched(&out).unwrap_or_else(|| panic!("{:#?}", out.unattested));
        assert_eq!(
            (u.purl.as_str(), u.uuid.as_str()),
            ("pkg:npm/left-pad@1.3.0", UUID_A)
        );
        assert_eq!(u.file, std::path::PathBuf::from("package-lock.json"));
        assert!(
            u.detail.contains("`left-pad@1.3.0`") && u.detail.contains("npm patch"),
            "{}",
            u.detail
        );

        // npm's lock-entry `patched` record (lockfileVersion 4), with no
        // manifest key.
        let p = Project::new();
        let record = serde_json::json!({
            "patched": { "integrity": "sha512-DIFF==", "path": "patches/left-pad@1.3.0.patch" }
        });
        p.write("package-lock.json", npm_hosted_lock(4, record.clone()));
        let out = run(&p).await;
        assert_refs(&out, &refs);
        let u = user_patched(&out).unwrap_or_else(|| panic!("{:#?}", out.unattested));
        assert!(
            u.detail
                .contains("package-lock.json entry `node_modules/left-pad`"),
            "{}",
            u.detail
        );

        // The record in the sibling shrinkwrap counts too: npm applies the
        // diff whichever lock it reads (and hosted reads every present lock).
        let p = Project::new();
        p.write(
            "package-lock.json",
            npm_hosted_lock(4, serde_json::json!({})),
        );
        p.write("npm-shrinkwrap.json", npm_hosted_lock(4, record));
        let out = run(&p).await;
        let marked: Vec<_> = out
            .unattested
            .iter()
            .filter(|u| u.kind == UnattestedKind::UserPatchedDependency)
            .map(|u| u.file.clone())
            .collect();
        assert!(
            marked.contains(&std::path::PathBuf::from("package-lock.json")),
            "{marked:?}"
        );

        // A key for another package (or version) marks nothing.
        let p = Project::new();
        p.write(
            "package-lock.json",
            npm_hosted_lock(3, serde_json::json!({})),
        );
        p.write(
            "package.json",
            r#"{"patchedDependencies":{"left-pad@1.2.0":"p.patch","is-number@7.0.0":"q.patch"}}"#,
        );
        let out = run(&p).await;
        assert_refs(&out, &refs);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// Review (#2010): a ref with no target to compare a tarball key with
    /// (neither a hosted url nor a vendored artifact) is still matched by
    /// its `name@version` key, not skipped.
    #[test]
    fn a_ref_without_a_target_is_still_matched_by_name_and_version() {
        let patches = super::NpmUserPatches::from_manifest(Some(
            r#"{"patchedDependencies":{"left-pad@1.3.0":"p.patch"}}"#,
        ));
        let r = PatchedRef::hosted(
            "pkg:npm/left-pad@1.3.0".into(),
            UUID_A.into(),
            "package-lock.json",
            None,
            None,
            true,
        );
        let source = super::user_patch_source(&patches, &r);
        assert!(
            source
                .as_ref()
                .is_some_and(|(s, on_pin)| s.contains("`left-pad@1.3.0`") && !on_pin),
            "{source:?}"
        );
    }

    /// Review (#2010): a user-patched ref another lock contests is dropped
    /// by the cross-lock contest, so it must leave no `UserPatchedDependency`
    /// mark behind (the vex plan would report that reason for it).
    #[tokio::test]
    async fn a_contested_user_patched_ref_leaves_no_mark() {
        let p = Project::new();
        p.write(
            "package-lock.json",
            npm_hosted_lock(3, serde_json::json!({})),
        );
        p.write(
            "package.json",
            r#"{"patchedDependencies":{"left-pad@1.3.0":"patches/left-pad.patch"}}"#,
        );
        // A pnpm lock resolving the same version from the registry.
        p.write(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-UP==}\n",
        );
        let out = p.discover().await;
        assert!(
            out.refs.iter().all(|r| r.purl != "pkg:npm/left-pad@1.3.0"),
            "the contest drops the ref: {:#?}",
            out.refs
        );
        assert!(!out.contested.is_empty(), "{:#?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// Review (#2010): discovery reads pnpm's settings from the project's
    /// files only. `sharedWorkspaceLockfile` set only in the environment
    /// must not turn the workspace's member branch lock into one that
    /// withholds the root lock's pin.
    #[tokio::test]
    #[serial_test::serial]
    async fn pnpm_git_branch_lockfile_discovery_reads_no_environment() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let wired = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_B, None)]);
        let p = Project::new();
        p.write("pnpm-lock.yaml", &wired);
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\ngitBranchLockfile: true\n",
        );
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.feature.yaml", lock);
        let _env = crate::test_env::EnvGuard::many([
            ("npm_config_shared_workspace_lockfile", Some("false")),
            ("pnpm_config_shared_workspace_lockfile", Some("false")),
        ]);
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:npm/ms@1.3.0", UUID_B, WiringMode::Hosted)]);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// Review (#2010): a member lock's mark names the branch lock in the
    /// member's own directory, not the first one found (the root's).
    #[tokio::test]
    async fn pnpm_git_branch_lock_mark_names_the_locks_own_branch_lock() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let root = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_A, None)]);
        let member = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_B, None)]);
        let p = Project::new();
        p.write(
            "pnpm-workspace.yaml",
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\ngitBranchLockfile: true\n",
        );
        p.write("pnpm-lock.yaml", &root);
        p.write("pnpm-lock.feature.yaml", lock);
        p.write("packages/a/package.json", "{}");
        p.write("packages/a/pnpm-lock.yaml", &member);
        p.write("packages/a/pnpm-lock.feature.yaml", lock);
        let out = run(&p).await;
        let file_of = |uuid: &str| {
            out.unattested
                .iter()
                .find(|u| u.uuid == uuid && u.kind == UnattestedKind::PnpmGitBranchLock)
                .map(|u| u.file.clone())
                .unwrap_or_else(|| panic!("{uuid}: {:#?}", out.unattested))
        };
        assert_eq!(
            file_of(UUID_A),
            std::path::PathBuf::from("pnpm-lock.feature.yaml")
        );
        assert_eq!(
            file_of(UUID_B),
            std::path::PathBuf::from("packages/a/pnpm-lock.feature.yaml")
        );
    }

    /// With the shared lock off and no `packages:` list, the members that
    /// install from their own lock cannot be listed, so a member branch
    /// lock cannot be ruled out: the root pin is withheld (fail-closed).
    #[tokio::test]
    async fn pnpm_unlisted_members_withhold_for_a_possible_branch_lock() {
        let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n";
        let root = hosted_rewrite("pnpm-lock.yaml", lock, &[pnpm_override("ms", UUID_A, None)]);
        let p = Project::new();
        p.write("pnpm-workspace.yaml", "sharedWorkspaceLockfile: false\n");
        p.write("pnpm-lock.yaml", &root);
        let out = run(&p).await;
        assert!(
            out.unattested
                .iter()
                .any(|u| u.uuid == UUID_A && u.kind == UnattestedKind::PnpmGitBranchLock),
            "{:#?}",
            out.unattested
        );
    }

    /// `shrinkwrap.yaml` (pnpm <= 2) is read only when there is no
    /// `pnpm-lock.yaml`: beside one it is migration debris, and a stale
    /// Socket url left in it must not attest a reverted project.
    #[tokio::test]
    async fn pnpm_shrinkwrap_only_without_pnpm_lock() {
        let captured =
            std::fs::read_to_string(fixture_path("pnpm-hosted/2.25.7/shrinkwrap.yaml")).unwrap();
        let wired = hosted_rewrite(
            "shrinkwrap.yaml",
            &captured,
            &[pnpm_override("left-pad", UUID_A, None)],
        );
        let alone = Project::new();
        alone.write("shrinkwrap.yaml", &wired);
        assert_refs(
            &run(&alone).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        let with_lock = Project::new();
        with_lock.write("shrinkwrap.yaml", &wired);
        with_lock.copy_fixture("pnpm-hosted/9.15.9");
        let out = run(&with_lock).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        // The debris shrinkwrap is swept even though it is not read as a
        // lock: its patch is RECOGNIZED, so a ledger claim for it is dead.
        assert_eq!(
            out.hosted_claim("pkg:npm/left-pad@1.3.0", UUID_A),
            Some(false)
        );
        assert_eq!(
            out.recognized_files(UUID_A, WiringMode::Hosted),
            vec![std::path::Path::new("shrinkwrap.yaml")]
        );
        // N11: a project that pins pnpm 1 / 2 installs from
        // `shrinkwrap.yaml`, so there it is the lock that attests and the
        // stray `pnpm-lock.yaml` is the shadowed one, as the hosted planner
        // picks them (`plan::governing_pnpm_lock`).
        with_lock.write("package.json", r#"{"packageManager": "pnpm@2.25.7"}"#);
        assert_refs(
            &run(&with_lock).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// `--patch-server-url` deployments count; the same URL without the
    /// configured origin does not.
    #[tokio::test]
    async fn pnpm_configured_patch_server_origin() {
        let origin = "http://127.0.0.1:4545";
        let captured =
            std::fs::read_to_string(fixture_path("pnpm-hosted/10.33.0/pnpm-lock.yaml")).unwrap();
        let lock = hosted_rewrite(
            "pnpm-lock.yaml",
            &captured,
            &[pnpm_override("left-pad", UUID_A, Some(origin))],
        );
        let without = Project::new();
        without.write("pnpm-lock.yaml", &lock);
        assert!(run(&without).await.refs.is_empty());
        let with = Project::new().with_origin(origin);
        with.write("pnpm-lock.yaml", &lock);
        assert_refs(
            &run(&with).await,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
    }

    /// A hosted resolution that lost its pin (hand-edited): still a ref
    /// (an installed tree can verify it) but not lockfile-attestable.
    #[tokio::test]
    async fn pnpm_pinless_hosted_entry_cannot_use_the_lockfile_basis() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!("lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {{tarball: {url}}}\n"),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)],
        );
        assert!(!out.refs[0].lockfile_basis_ok());
    }

    // Vendored goldens — copied VERBATIM from the vendor backends' own
    // byte-exact fixtures (captured real pnpm output): `vendor::pnpm_lock`
    // P1_AFTER_LOCK / P7_AFTER_LOCK (pnpm 9/10, lockfileVersion 9.0) and
    // `vendor::pnpm_lock_legacy` T7_AFTER_LOCK (pnpm 7, 5.4), T8_AFTER_LOCK
    // (pnpm 8, 6.0), X7_AFTER_LOCK (transitive-only 5.4).
    const V_UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const V_LEGACY_UUID: &str = "1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab";
    const V_SRI: &str = "sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==";
    const V_LEGACY_SRI: &str = "sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==";
    const P1_AFTER_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

importers:

  .:
    dependencies:
      consumer:
        specifier: file:./consumer
        version: file:consumer
      left-pad:
        specifier: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
        version: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
      left-pad-old:
        specifier: npm:left-pad@1.2.0
        version: left-pad@1.2.0

packages:

  consumer@file:consumer:
    resolution: {directory: consumer, type: directory}

  left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz}
    version: 1.3.0

snapshots:

  consumer@file:consumer:
    dependencies:
      left-pad: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

  left-pad@1.2.0: {}

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz: {}
";
    const P7_AFTER_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

importers:

  .: {}

  packages/app:
    dependencies:
      left-pad:
        specifier: file:../../.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
        version: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

packages:

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz}
    version: 1.3.0

snapshots:

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz: {}
";
    const T7_AFTER_LOCK: &str = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

specifiers:
  consumer: file:./consumer
  left-pad: file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old: npm:left-pad@1.2.0

dependencies:
  consumer: file:consumer
  left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old: /left-pad/1.2.0

packages:

  /left-pad/1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";
    const T8_AFTER_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

dependencies:
  consumer:
    specifier: file:./consumer
    version: file:consumer
  left-pad:
    specifier: file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    version: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old:
    specifier: npm:left-pad@1.2.0
    version: /left-pad@1.2.0

packages:

  /left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";
    const X7_AFTER_LOCK: &str = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

specifiers:
  consumer: file:./consumer

dependencies:
  consumer: file:consumer

packages:

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";

    /// The package.json a vendored golden's project carries: the override
    /// the backend writes beside the lock, without which pnpm does not
    /// install that lock (#2382).
    fn golden_manifest(uuid: &str) -> String {
        format!(
            r#"{{"name":"app","pnpm":{{"overrides":{{"left-pad@1.3.0":"file:.socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz"}}}}}}"#
        )
    }

    /// Every vendored golden (v9 single + workspace, v5.4 direct +
    /// transitive-only, v6.0), LF and CRLF (a Windows autocrlf checkout),
    /// yields exactly the vendored left-pad with its artifact path and the
    /// recomputed tarball pin; the directory dep, the registry 1.2.0 alias
    /// and the lock `overrides:` add nothing, and pnpm <= 8's ABSOLUTE
    /// importer specifier is never read.
    #[tokio::test]
    async fn pnpm_vendored_goldens_every_grammar() {
        for (label, lock, uuid, sri) in [
            ("v9", P1_AFTER_LOCK, V_UUID, V_SRI),
            ("v9-workspace", P7_AFTER_LOCK, V_UUID, V_SRI),
            ("v5.4", T7_AFTER_LOCK, V_LEGACY_UUID, V_LEGACY_SRI),
            ("v6.0", T8_AFTER_LOCK, V_LEGACY_UUID, V_LEGACY_SRI),
            (
                "v5.4-transitive",
                X7_AFTER_LOCK,
                V_LEGACY_UUID,
                V_LEGACY_SRI,
            ),
        ] {
            for crlf in [false, true] {
                let p = Project::new();
                let mut text = lock.replace("__PROJECT_ROOT__", &p.root().to_string_lossy());
                if crlf {
                    text = text.replace('\n', "\r\n");
                }
                p.write("pnpm-lock.yaml", &text);
                p.write("package.json", golden_manifest(uuid));
                let out = run(&p).await;
                assert_refs(
                    &out,
                    &[("pkg:npm/left-pad@1.3.0", uuid, WiringMode::Vendored)],
                );
                let r = &out.refs[0];
                assert_eq!(
                    r.artifact_rel.as_deref(),
                    Some(format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz").as_str()),
                    "{label}"
                );
                assert_eq!(
                    r.locked_integrity,
                    Some(LockIntegrity::Sri(sri.into())),
                    "{label}"
                );
                assert!(
                    out.diagnostics.is_empty(),
                    "{label}: {:#?}",
                    out.diagnostics
                );
            }
        }
    }

    /// Scoped vendored entries in both rekeyed grammars (v9 quotes the
    /// `@`-leading key), next to a hosted one in the same lock.
    #[tokio::test]
    async fn pnpm_scoped_vendored_and_hosted_in_one_lock() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/@scope/pkg-2.0.0.tgz");
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let v9 = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  '@scope/pkg@file:{rel}':\n    resolution: \
             {{integrity: {SRI}, tarball: file:{rel}}}\n    version: 2.0.0\n\n  left-pad@1.3.0:\n    \
             resolution: {{integrity: {SRI}, tarball: {url}}}\n"
        );
        let legacy = format!(
            "lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0:\n    resolution: \
             {{integrity: {SRI}, tarball: {url}}}\n    dev: false\n\n  file:{rel}:\n    \
             resolution: {{integrity: {SRI}, tarball: file:{rel}}}\n    name: '@scope/pkg'\n    \
             version: 2.0.0\n    dev: false\n"
        );
        for lock in [v9, legacy] {
            let p = Project::new();
            p.write("pnpm-lock.yaml", &lock);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[
                    ("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted),
                    ("pkg:npm/@scope/pkg@2.0.0", UUID_B, WiringMode::Vendored),
                ],
            );
            assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        }
    }

    /// Negative shapes, all silent: a uuid on a foreign host, a placeholder
    /// token, a vendored path escaping the root (`../`, absolute) or
    /// traversing out of its uuid dir, a directory dep, git/url keys, and
    /// the Socket strings in sections pnpm does not fetch from (importers,
    /// snapshots, overrides).
    #[tokio::test]
    async fn pnpm_non_socket_and_unsafe_references_are_not_refs() {
        let foreign = format!("https://evil.example/patch/npm/{TOKEN}/{UUID_A}/a-1.0.0.tgz");
        let placeholder = "https://patch.socket.dev/patch/npm/tok/uuid/b-1.0.0.tgz";
        let up = format!("file:../.socket/vendor/npm/{UUID_B}/c-1.0.0.tgz");
        let abs = format!("file:/abs/project/.socket/vendor/npm/{UUID_B}/d-1.0.0.tgz");
        let trav = format!("file:.socket/vendor/npm/{UUID_B}/../../../e-1.0.0.tgz");
        let good = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '9.0'\n\noverrides:\n  left-pad@1.3.0: {good}\n\nimporters:\n\n  .:\n    \
             dependencies:\n      left-pad:\n        specifier: {good}\n        version: {good}\n\n\
             packages:\n\n  a@1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {foreign}}}\n\n  \
             b@1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {placeholder}}}\n\n  \
             c@file:{}:\n    resolution: {{integrity: {SRI}, tarball: {up}}}\n    version: 1.0.0\n\n  \
             {abs}:\n    resolution: {{integrity: {SRI}, tarball: {abs}}}\n    name: d\n    version: 1.0.0\n\n  \
             e@1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {trav}}}\n\n  \
             consumer@file:consumer:\n    resolution: {{directory: consumer, type: directory}}\n\n  \
             lodash@4.17.21:\n    resolution: {{integrity: {SRI}}}\n\n  \
             x@https://codeload.github.com/x/x/tar.gz/abc:\n    resolution: {{tarball: https://codeload.github.com/x/x/tar.gz/abc}}\n    version: 1.0.0\n\n\
             snapshots:\n\n  left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {good}}}\n",
            &up[5..],
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// Socket-shaped entries that fail validation are DIAGNOSED, never
    /// attested: a leaf naming another package, a key path that is not the
    /// tarball, a legacy entry without `name:`, ambiguous `version:` lines,
    /// a traversal name, a Socket url under a non-registry key, and a
    /// resolution the grammar refuses (duplicate tarball).
    #[tokio::test]
    async fn pnpm_invalid_socket_entries_are_diagnosed() {
        let v = |leaf: &str| format!(".socket/vendor/npm/{UUID_B}/{leaf}");
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let entries = [
            // Leaf names minimist, key names lodash (v9 + legacy).
            format!(
                "  lodash@file:{0}:\n    resolution: {{integrity: {SRI}, tarball: file:{0}}}\n    version: 4.17.21\n",
                v("minimist-1.2.5.tgz")
            ),
            format!(
                "  file:{0}:\n    resolution: {{integrity: {SRI}, tarball: file:{0}}}\n    name: lodash\n    version: 4.17.21\n",
                v("minimist-1.2.5.tgz")
            ),
            // Key path differs from the fetched tarball.
            format!(
                "  ms@file:{}:\n    resolution: {{integrity: {SRI}, tarball: file:{}}}\n    version: 2.1.3\n",
                v("ms-2.1.2.tgz"),
                v("ms-2.1.3.tgz")
            ),
            // Legacy rekeyed entry with no `name:`.
            format!(
                "  file:{0}:\n    resolution: {{integrity: {SRI}, tarball: file:{0}}}\n    version: 1.0.0\n",
                v("qs-1.0.0.tgz")
            ),
            // Two `version:` lines.
            format!(
                "  debug@file:{0}:\n    resolution: {{integrity: {SRI}, tarball: file:{0}}}\n    version: 1.0.0\n    version: 2.0.0\n",
                v("debug-1.0.0.tgz")
            ),
            // Traversal name in a v5 key.
            format!("  /../../etc/1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n"),
            // Socket url behind a url-spec key.
            format!("  left-pad@https://x.example/l.tgz:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n"),
            // Duplicate tarball: the grammar refuses the whole resolution.
            format!(
                "  chalk@1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {url}, tarball: {url}}}\n"
            ),
        ];
        let lock = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n{}",
            entries.join("\n")
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID; entries.len()],
            "{:#?}",
            out.diagnostics
        );
        assert!(out
            .diagnostics
            .iter()
            .all(|d| d.detail.starts_with("pnpm-lock.yaml")));
    }

    /// A file that is not a pnpm lock is diagnosed (and yields nothing even
    /// if Socket-looking lines are present); an unreadable one is too; a
    /// FIFO fails fast.
    #[tokio::test]
    async fn pnpm_malformed_and_unreadable_locks_are_diagnosed_not_fatal() {
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        let p = Project::new();
        p.write(
            "pnpm-lock.yaml",
            format!("{{ not: yaml\npackages:\n  left-pad@1.3.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n"),
        );
        let out = run(&p).await;
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNPARSEABLE]);

        let bin = Project::new();
        bin.write("pnpm-lock.yaml", [0xffu8, 0xfe, 0x00, 0x80]);
        let out = run(&bin).await;
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pnpm_fifo_lock_is_unreadable_not_a_hang() {
        let p = Project::new();
        let path = p.root().join("pnpm-lock.yaml");
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: plain mkfifo(3) on a NUL-terminated path we own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let out = tokio::time::timeout(std::time::Duration::from_secs(10), run(&p))
            .await
            .expect("discovery must not block on a FIFO");
        assert!(out.refs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_LOCKFILE_UNREADABLE]);
    }

    /// The full orchestrator sees pnpm refs too (npm and pnpm locks side by
    /// side are both read — no precedence between files).
    #[tokio::test]
    async fn pnpm_and_npm_locks_are_both_discovered() {
        let p = Project::new();
        p.write("pnpm-lock.yaml", P1_AFTER_LOCK);
        p.write("package.json", golden_manifest(V_UUID));
        let url = hosted_url("npm", "ms", "2.1.3", UUID_A, "ms-2.1.3.tgz");
        p.write(
            "package-lock.json",
            lock_with_packages(serde_json::json!({
                "node_modules/ms": { "version": "2.1.3", "resolved": url, "integrity": SRI },
            })),
        );
        assert_refs(
            &p.discover().await,
            &[
                ("pkg:npm/left-pad@1.3.0", V_UUID, WiringMode::Vendored),
                ("pkg:npm/ms@2.1.3", UUID_A, WiringMode::Hosted),
            ],
        );
    }

    // ── edge shapes no other test reaches ────────────────────────────────

    /// A REGISTRY-form packages key whose tarball was hand-pointed at a
    /// vendored tarball is a vendored ref under the leaf check, in the v9
    /// and v5 key grammars; a key no grammar reads as a package (a v5
    /// non-default-registry key) is diagnosed, as is a legacy rekeyed entry
    /// with unsafe coordinates.
    #[tokio::test]
    async fn pnpm_registry_keyed_vendored_tarballs_and_unusable_keys() {
        let v = |leaf: &str| format!(".socket/vendor/npm/{UUID_B}/{leaf}");
        for (label, key) in [("v9", "left-pad@1.3.0"), ("v5", "/left-pad/1.3.0")] {
            let lock = format!(
                "lockfileVersion: '9.0'\n\npackages:\n\n  {key}:\n    resolution: {{integrity: \
                 {SRI}, tarball: file:{}}}\n",
                v("left-pad-1.3.0.tgz")
            );
            let p = Project::new();
            p.write("pnpm-lock.yaml", &lock);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
            );
            assert!(
                out.diagnostics.is_empty(),
                "{label}: {:#?}",
                out.diagnostics
            );
        }
        let lock = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  example.com/foo/1.0.0:\n    resolution: \
             {{integrity: {SRI}, tarball: file:{0}}}\n\n  file:{1}:\n    resolution: {{integrity: \
             {SRI}, tarball: file:{1}}}\n    name: ..\n    version: 1.0.0\n",
            v("foo-1.0.0.tgz"),
            v("x-1.0.0.tgz"),
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID; 2],
            "{:#?}",
            out.diagnostics
        );
    }

    /// A legacy rekeyed entry's `name:` / `version:` are the ENTRY-level
    /// (four-space) lines: a deeper `name:` inside a nested map is not one.
    #[tokio::test]
    async fn pnpm_legacy_entry_fields_ignore_nested_maps() {
        let rel = format!(".socket/vendor/npm/{UUID_B}/left-pad-1.3.0.tgz");
        let lock = format!(
            "lockfileVersion: '6.0'\n\npackages:\n\n  file:{rel}:\n    resolution: {{integrity: \
             {SRI}, tarball: file:{rel}}}\n    name: left-pad\n    version: 1.3.0\n    \
             dependencies:\n      name: other\n    dev: false\n"
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:npm/left-pad@1.3.0", UUID_B, WiringMode::Vendored)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// A BLOCK `resolution:` map the grammar refuses: a Socket url on one of
    /// its continuation lines is diagnosed; one with no Socket reference is
    /// skipped silently like any unreadable registry entry.
    #[tokio::test]
    async fn pnpm_refused_block_resolutions() {
        let url = hosted_url("npm", "chalk", "1.0.0", UUID_A, "chalk-1.0.0.tgz");
        let lock = format!(
            "lockfileVersion: '5.4'\n\npackages:\n\n  /chalk/1.0.0:\n    resolution:\n      \
             tarball: {url}\n      tarball: {url}\n    dev: false\n\n  /debug/1.0.0:\n    \
             resolution:\n      integrity: sha512-A\n      integrity: sha512-B\n    dev: false\n"
        );
        let p = Project::new();
        p.write("pnpm-lock.yaml", &lock);
        let out = run(&p).await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID],
            "{:#?}",
            out.diagnostics
        );
    }

    /// Discovery's Rush gate is hosted mode's: a dangling `rush.json` link
    /// is not a Rush monorepo (Rush cannot load it, and hosted never pins
    /// Rush's locks there), so the common lock is not attested.
    #[cfg(unix)]
    #[tokio::test]
    async fn pnpm_rush_gate_ignores_a_dangling_rush_json() {
        let common = hosted_rewrite(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n",
            &[pnpm_override("ms", UUID_A, None)],
        );
        let p = Project::new();
        p.write("common/config/rush/pnpm-lock.yaml", &common);
        std::os::unix::fs::symlink("missing.json", p.root().join("rush.json")).unwrap();
        let out = run(&p).await;
        assert_refs(&out, &[]);
        std::fs::remove_file(p.root().join("rush.json")).unwrap();
        p.write("rush.json", "{}");
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:npm/ms@1.3.0", UUID_A, WiringMode::Hosted)]);
    }

    /// Rush without subspaces reads the common lock alone; a subspace dir
    /// whose name is not a safe path segment is never read.
    #[tokio::test]
    async fn pnpm_rush_without_subspaces_and_unsafe_subspace_names() {
        let common = hosted_rewrite(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  ms@1.3.0:\n    resolution: {integrity: sha512-UP==}\n",
            &[pnpm_override("ms", UUID_A, None)],
        );
        let p = Project::new();
        p.write("rush.json", "{}");
        p.write("common/config/rush/pnpm-lock.yaml", &common);
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:npm/ms@1.3.0", UUID_A, WiringMode::Hosted)]);

        // `:` is not a legal Windows path character: Unix only.
        if cfg!(unix) {
            let sub = hosted_rewrite(
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\n\npackages:\n\n  qs@1.3.0:\n    resolution: {integrity: sha512-UP==}\n",
                &[pnpm_override("qs", UUID_B, None)],
            );
            p.write("common/config/subspaces/a:b/pnpm-lock.yaml", &sub);
            let out = run(&p).await;
            assert_refs(&out, &[("pkg:npm/ms@1.3.0", UUID_A, WiringMode::Hosted)]);
        }
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// The registry route (#2167) writes a patch as a `namedRegistries`
    /// entry and an `overrides` entry in `pnpm-workspace.yaml`, and the
    /// lock in the form pnpm writes for them. pnpm installs that lock only
    /// while the workspace file still declares the override: without it a
    /// frozen install fails and a plain one takes the upstream release
    /// (#2404).
    #[tokio::test]
    async fn pnpm_registry_routed_pin_needs_the_override_the_lock_records() {
        let url = hosted_url("npm", "leaf", "1.0.0", UUID_A, "leaf-1.0.0.tgz");
        let registry = url.strip_suffix("leaf-1.0.0.tgz").unwrap();
        let lock = format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
             excludeLinksFromLockfile: false\n\noverrides:\n  leaf@1.0.0: socket-7c8d9e0f:1.0.0\n\n\
             importers:\n\n  .:\n    dependencies:\n      mid:\n        specifier: 1.0.0\n        \
             version: 1.0.0\n\npackages:\n\n  leaf@socket-7c8d9e0f:1.0.0:\n    resolution: \
             {{integrity: {SRI}, tarball: {url}}}\n\n  mid@1.0.0:\n    resolution: {{integrity: \
             {SRI}}}\n\nsnapshots:\n\n  leaf@socket-7c8d9e0f:1.0.0: {{}}\n\n  mid@1.0.0:\n    \
             dependencies:\n      leaf: socket-7c8d9e0f:1.0.0\n"
        );
        const PURL: &str = "pkg:npm/leaf@1.0.0";
        let named = format!("namedRegistries:\n  socket-7c8d9e0f: {registry}\n");
        let routed = "overrides:\n  'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'\n";
        let attested = |out: &Discovery| {
            out.refs
                .iter()
                .any(|r| r.purl == PURL && r.lockfile_basis_ok())
                && marks(out, PURL).is_empty()
        };
        let p = Project::new();
        p.write(
            "package.json",
            r#"{"name":"app","packageManager":"pnpm@11.29.0","dependencies":{"mid":"1.0.0"}}"#,
        );
        p.write("pnpm-lock.yaml", &lock);
        p.write(
            "pnpm-workspace.yaml",
            format!("packages:\n  - '.'\n{named}{routed}"),
        );
        assert!(
            attested(&run(&p).await),
            "control: the route as the scan writes it"
        );

        p.write(
            "pnpm-workspace.yaml",
            format!("packages:\n  - '.'\n{named}"),
        );
        let out = run(&p).await;
        assert!(
            !attested(&out),
            "attested with the override gone from pnpm-workspace.yaml: {:#?}",
            out.refs
        );
    }

    #[tokio::test]
    async fn pnpm_v13_vex_requires_the_registry_prefix_the_project_installs() {
        let url = hosted_url("npm", "leaf", "1.0.0", UUID_A, "leaf-1.0.0.tgz");
        let registry = url.strip_suffix("leaf-1.0.0.tgz").unwrap();
        let lock = serde_json::json!({
            "lockfileVersion": "13.0",
            "settings": {"overrides":{"leaf@1.0.0":"socket-7c8d9e0f:1.0.0"}},
            "projects":{".":{"dependencies":{"leaf":"socket-7c8d9e0f:1.0.0"}}},
            "packages":{"leaf@socket-7c8d9e0f:1.0.0":{
                "resolution":{"tarball":url},"integrity":SRI
            }}
        });
        let v9 = format!("lockfileVersion: '9.0'\n\noverrides:\n  'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'\n\nimporters:\n  .: {{}}\n\npackages:\n  leaf@socket-7c8d9e0f:1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {url}}}\n\nsnapshots:\n  leaf@socket-7c8d9e0f:1.0.0: {{}}\n");
        for (pin, works) in [
            ("^11.21.0", false),
            ("^11.23.0", true),
            (">=12", true),
            ("^11.21.0 || ^13.0.0", false),
        ] {
            let project = Project::new();
            project.write(
                "package.json",
                &serde_json::json!({"engines":{"pnpm":pin}}).to_string(),
            );
            project.write("pnpm-lock.yaml", &v9);
            project.write(
                "pnpm-workspace.yaml",
                &format!("registries:\n  '{registry}': {{prefix: socket-7c8d9e0f}}\noverrides:\n  'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'\n"),
            );
            let out = run(&project).await;
            assert_eq!(out.refs[0].lockfile_basis_ok(), works, "{pin}: {out:?}");
        }
        for lock in [lock.to_string(), v9] {
            for (setting, wired) in [
                (
                    format!("registries:\n  '{registry}': {{prefix: socket-7c8d9e0f}}"),
                    true,
                ),
                (
                    format!("registries:\n  '{registry}':\n    prefix: socket-7c8d9e0f"),
                    true,
                ),
                (
                    format!("registries:\n  '{registry}': {{prefix: company}}"),
                    false,
                ),
                (
                    format!("namedRegistries:\n  socket-7c8d9e0f: {registry}"),
                    false,
                ),
                (
                    format!("namedRegistries: {{socket-7c8d9e0f: '{registry}'}}"),
                    false,
                ),
            ] {
                let project = Project::new();
                project.write("package.json", r#"{"name":"app","packageManager":"pnpm@13.0.0-alpha.0","dependencies":{"leaf":"1.0.0"}}"#);
                project.write("pnpm-lock.yaml", &lock);
                project.write(
                    "pnpm-workspace.yaml",
                    &format!("{setting}\noverrides:\n  'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'\n"),
                );
                let out = run(&project).await;
                assert_eq!(out.refs.len(), 1, "{out:?}");
                assert_eq!(out.refs[0].lockfile_basis_ok(), wired, "{setting}: {out:?}");
                assert_eq!(
                    out.diagnostics
                        .iter()
                        .any(|d| d.detail.contains(super::PNPM_ROUTE_UNDECLARED)),
                    !wired,
                    "{out:?}"
                );
            }
        }
    }

    /// The other rows of #2404, on the lock of
    /// [`pnpm_registry_routed_pin_needs_the_override_the_lock_records`]:
    /// what keeps the lock's pin, what loses it, and that a pin that loses
    /// it is still the project's (a hosted re-scan and an unwind read it).
    #[tokio::test]
    async fn pnpm_registry_route_is_confirmed_by_the_workspace_file() {
        let url = hosted_url("npm", "leaf", "1.0.0", UUID_A, "leaf-1.0.0.tgz");
        let registry = url.strip_suffix("leaf-1.0.0.tgz").unwrap();
        let lock_with = |overrides: &str| {
            format!(
                "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  \
                 excludeLinksFromLockfile: false\n\n{overrides}importers:\n\n  .:\n    \
                 dependencies:\n      mid:\n        specifier: 1.0.0\n        version: 1.0.0\n\n\
                 packages:\n\n  leaf@socket-7c8d9e0f:1.0.0:\n    resolution: {{integrity: {SRI}, \
                 tarball: {url}}}\n\n  mid@1.0.0:\n    resolution: {{integrity: {SRI}}}\n\n\
                 snapshots:\n\n  leaf@socket-7c8d9e0f:1.0.0: {{}}\n\n  mid@1.0.0:\n    \
                 dependencies:\n      leaf: socket-7c8d9e0f:1.0.0\n"
            )
        };
        let lock = lock_with("overrides:\n  leaf@1.0.0: socket-7c8d9e0f:1.0.0\n\n");
        const PURL: &str = "pkg:npm/leaf@1.0.0";
        let named = format!("namedRegistries:\n  socket-7c8d9e0f: {registry}\n");
        let routed = "overrides:\n  'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'\n";
        let head = "packages:\n  - '.'\n";
        let project = |lock: &str, workspace: Option<String>| {
            let p = Project::new();
            p.write(
                "package.json",
                r#"{"name":"app","packageManager":"pnpm@11.29.0","dependencies":{"mid":"1.0.0"}}"#,
            );
            p.write("pnpm-lock.yaml", lock);
            if let Some(workspace) = workspace {
                p.write("pnpm-workspace.yaml", workspace);
            }
            p
        };
        // `(pinned by the lock, the diagnostic)` of the one hosted ref.
        let verdict = |out: &Discovery| {
            let refs: Vec<&PatchedRef> = out.refs.iter().filter(|r| r.purl == PURL).collect();
            assert_eq!(
                refs.len(),
                1,
                "the pin is still the project's: {:#?}",
                out.refs
            );
            assert_eq!(
                (refs[0].mode, refs[0].uuid.as_str()),
                (WiringMode::Hosted, UUID_A)
            );
            let diag: Vec<&str> = out
                .diagnostics
                .iter()
                .filter(|d| d.detail.contains(super::PNPM_ROUTE_UNDECLARED))
                .map(|d| d.detail.as_str())
                .collect();
            assert!(diag.len() <= 1, "{diag:#?}");
            (
                refs[0].lockfile_basis_ok(),
                diag.first().map(|d| d.to_string()),
            )
        };

        // What loses the pin, each with the part of the file it names.
        let other = registry.replace(UUID_A, UUID_B);
        for (case, workspace, names) in [
            (
                "no override",
                Some(format!("{head}{named}")),
                "`overrides` does not declare `'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'`",
            ),
            (
                "no registry",
                Some(format!("{head}{routed}")),
                "`namedRegistries` does not declare `socket-7c8d9e0f`",
            ),
            (
                "neither",
                Some(head.to_string()),
                "`namedRegistries` does not declare `socket-7c8d9e0f`",
            ),
            ("no file", None, "there is no pnpm-workspace.yaml"),
            (
                "another version routed",
                Some(format!(
                    "{head}{named}overrides:\n  'leaf@2.0.0': 'socket-7c8d9e0f:2.0.0'\n"
                )),
                "`overrides` does not declare",
            ),
            (
                "an emptied inline overrides map",
                Some(format!("{head}{named}overrides: {{}}\n")),
                "`overrides` does not declare",
            ),
            (
                "a null registry map",
                Some(format!("{head}namedRegistries: ~\n{routed}")),
                "`namedRegistries` does not declare `socket-7c8d9e0f`",
            ),
            (
                "the registry at another patch's address",
                Some(format!(
                    "{head}namedRegistries:\n  socket-7c8d9e0f: {other}\n{routed}"
                )),
                "`namedRegistries` does not declare `socket-7c8d9e0f` at the address",
            ),
        ] {
            let out = run(&project(&lock, workspace)).await;
            let (pinned, diag) = verdict(&out);
            let diag =
                diag.unwrap_or_else(|| panic!("{case}: no diagnostic: {:#?}", out.diagnostics));
            assert!(!pinned, "{case}: still pinned by the lock");
            for needle in [
                names,
                PURL,
                "pnpm-lock.yaml: ",
                "socket-patch scan --mode hosted",
            ] {
                assert!(diag.contains(needle), "{case}: no {needle:?} in {diag}");
            }
        }

        // What keeps it: the route declared (in any line ending, with the
        // final `/` of the address left off), a map the reader cannot
        // follow, and a lock that records no route of its own.
        let crlf = format!("{head}{named}{routed}").replace('\n', "\r\n");
        let no_slash = format!(
            "{head}namedRegistries:\n  socket-7c8d9e0f: {}\n{routed}",
            registry.trim_end_matches('/')
        );
        for (case, lock, workspace) in [
            ("crlf", lock.clone(), crlf),
            ("no final slash", lock.clone(), no_slash),
            (
                "inline overrides",
                lock.clone(),
                format!("{head}{named}overrides: {{'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'}}\n"),
            ),
            (
                "inline registries",
                lock.clone(),
                format!("{head}namedRegistries: {{socket-7c8d9e0f: '{registry}'}}\n{routed}"),
            ),
            (
                "a flow-style document",
                lock.clone(),
                format!(
                    "{{packages: ['.'], namedRegistries: {{socket-7c8d9e0f: '{registry}'}}, \
                     overrides: {{'leaf@1.0.0': 'socket-7c8d9e0f:1.0.0'}}}}\n"
                ),
            ),
            (
                "pnpm 12's registries map",
                lock.clone(),
                format!(
                    "{head}registries:\n  '{registry}':\n    prefix: socket-7c8d9e0f\n{routed}"
                ),
            ),
            ("no route recorded", lock_with(""), format!("{head}{named}")),
        ] {
            let out = run(&project(&lock, Some(workspace))).await;
            assert_eq!(
                verdict(&out),
                (true, None),
                "{case}: {:#?}",
                out.diagnostics
            );
        }
    }
}
