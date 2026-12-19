//! Vendor-side npm lockfile flavor probe + router.
//!
//! `vendor` rewires whichever lockfile actually drives the project's
//! installs, so the probe sniffs lockfile CONTENT (not just file presence):
//! a `pnpm-lock.yaml` only routes to the pnpm backend when its
//! `lockfileVersion` is one we have fixtures for, and a `yarn.lock` routes
//! to classic or berry by its header (the v1 comment vs a top-level
//! `__metadata:` key). Only PnP projects (a `.pnp.*` loader the configured
//! yarn `nodeLinker` still uses; forward vendoring also refuses a berry
//! project configured for PnP before its loader exists) are refused
//! outright: yarn-berry PnP because its packages never land on disk to
//! stage, and pnpm's own `node-linker=pnp` mode (same loader file, real
//! package dirs) because the file: rewiring is unvalidated under that
//! linker — each with its own code and remedy.
//!
//! The router fans `vendor`/`revert` out per detected flavor. Every flavor
//! has a real backend: package-lock ([`super::npm_lock`]), yarn classic
//! ([`super::yarn_classic_lock`]), yarn berry ([`super::yarn_berry_lock`]),
//! pnpm ([`super::pnpm_lock`], legacy [`super::pnpm_lock_legacy`]), bun ([`super::bun_lock`]) and vlt
//! ([`super::vlt_lock`]); a lockfile the probe can't classify refuses with
//! a stable code. Reverts fail CLOSED on a flavor this build has no
//! backend for — never guess at another flavor's wiring records.

use std::path::Path;

use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::utils::fs::read_regular_to_string;

use super::common::refused;
use super::lock_inventory::ProjectView;
use super::source::PackageSource;
use super::state::VendorEntry;
use super::{
    bun_lock, npm_lock, pnpm_lock, pnpm_lock_legacy, vlt_lock, yarn_berry_lock, yarn_classic_lock,
    RevertOpts, RevertOutcome, VendorOutcome, VendorWarning,
};
use crate::constants::npm_family::{PNPM_LOCK, PNP_MARKERS, VLT_LOCK};
use crate::formats::governing_locks::{
    npm_governing_family, npm_lock_files, npm_locks_outside, NpmLockFamily,
};
use crate::formats::pnpm::PnpmLockGrammar;
use crate::formats::yarn::{sniff_grammar, YarnLockGrammar, UNIDENTIFIED_DETAIL};

/// Which lockfile flavor drives this project's npm installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NpmLockFlavor {
    /// `package-lock.json` / `npm-shrinkwrap.json` (npm).
    PackageLock,
    /// `yarn.lock` with the `# yarn lockfile v1` header (yarn classic).
    YarnClassic,
    /// `yarn.lock` with a `__metadata:` key (yarn berry, node-modules linker).
    YarnBerry,
    /// `pnpm-lock.yaml`, lockfileVersion 9.0 or 13.0.
    Pnpm,
    /// `pnpm-lock.yaml`, the legacy grammars — lockfileVersion 5.4 (pnpm 7)
    /// or 6.0 (pnpm 8).
    PnpmLegacy,
    /// `bun.lock` or native binary `bun.lockb`.
    Bun,
    /// `vlt-lock.json`, lockfileVersion 0 or 1.
    Vlt,
    /// A Rush monorepo's pnpm locks (`common/config/rush/pnpm-lock.yaml`
    /// and each subspace's), lockfileVersion 9.0. Only the vendor router
    /// yields it ([`detect_vendorable_npm_flavor`]): the lock probe finds
    /// no root lock to route in such a repository.
    RushPnpm,
}

impl NpmLockFlavor {
    /// The wiring family whose lock files this flavor's backend wires.
    pub(crate) fn family(self) -> NpmLockFamily {
        match self {
            NpmLockFlavor::PackageLock => NpmLockFamily::Npm,
            NpmLockFlavor::YarnClassic | NpmLockFlavor::YarnBerry => NpmLockFamily::Yarn,
            NpmLockFlavor::Pnpm | NpmLockFlavor::PnpmLegacy | NpmLockFlavor::RushPnpm => {
                NpmLockFamily::Pnpm
            }
            NpmLockFlavor::Bun => NpmLockFamily::Bun,
            NpmLockFlavor::Vlt => NpmLockFamily::Vlt,
        }
    }

    /// The stable string recorded as [`VendorEntry::flavor`].
    fn as_str(self) -> &'static str {
        match self {
            NpmLockFlavor::PackageLock => "package-lock",
            NpmLockFlavor::YarnClassic => "yarn-classic",
            NpmLockFlavor::YarnBerry => "yarn-berry",
            NpmLockFlavor::Pnpm => "pnpm",
            NpmLockFlavor::PnpmLegacy => pnpm_lock_legacy::FLAVOR,
            NpmLockFlavor::Bun => "bun",
            NpmLockFlavor::Vlt => vlt_lock::FLAVOR,
            NpmLockFlavor::RushPnpm => pnpm_lock::rush::FLAVOR,
        }
    }

    /// The flavor a [`VendorEntry::flavor`] names, `None` for one this build
    /// has no backend for. A pre-flavor ledger (`None`) is package-lock. The
    /// revert and in-use dispatch go through this, so every flavor they can
    /// route is known to [`npm_flavor_is_known`].
    fn from_recorded(flavor: Option<&str>) -> Option<Self> {
        match flavor {
            None | Some("package-lock") => Some(NpmLockFlavor::PackageLock),
            Some("yarn-classic") => Some(NpmLockFlavor::YarnClassic),
            Some("yarn-berry") => Some(NpmLockFlavor::YarnBerry),
            Some("pnpm") => Some(NpmLockFlavor::Pnpm),
            Some(pnpm_lock_legacy::FLAVOR) => Some(NpmLockFlavor::PnpmLegacy),
            Some("bun") => Some(NpmLockFlavor::Bun),
            Some(vlt_lock::FLAVOR) => Some(NpmLockFlavor::Vlt),
            Some(pnpm_lock::rush::FLAVOR) => Some(NpmLockFlavor::RushPnpm),
            Some(_) => None,
        }
    }
}

/// Where a missing lockfile was looked for, for a refusal message:
/// `in the project root` for the default `.` (a bare `at .` reads as a
/// typo), `at <path>` otherwise.
pub(super) fn project_root_location(project_root: &Path) -> String {
    let shown = project_root.display().to_string();
    if shown.is_empty() || shown == "." || shown == "./" {
        "in the project root".to_string()
    } else {
        format!("at {shown}")
    }
}

/// Probe the project root for the lockfile flavor that drives npm installs:
/// [`detect_npm_lock_flavor_in`] over the disk.
pub(crate) async fn detect_npm_lock_flavor(
    project_root: &Path,
) -> Result<(NpmLockFlavor, Vec<VendorWarning>), (&'static str, String)> {
    detect_npm_lock_flavor_in(&ProjectView::Disk(project_root)).await
}

/// Probe a project for the lockfile flavor that drives npm installs. The
/// one decision table for the disk, snapshot and in-memory views.
///
/// Decision table, first match wins:
/// 1. a PnP loader file → Err `vendor_yarn_berry_unsupported` — unless the
///    tree is pnpm's own `node-linker=pnp` layout (pnpm-lock.yaml + installed
///    pnpm store + no yarn.lock, see
///    [`crate::crawlers::pkg_managers::pnpm_pnp_layout_in`]) → Err
///    `vendor_pnpm_pnp_unsupported` with a pnpm remedy;
/// 2. the governing lock family, by the shared precedence
///    [`crate::formats::governing_locks::NPM_PRECEDENCE`]
///    (vlt > bun > pnpm > yarn > npm), refined by content:
///    - `vlt-lock.json` → Vlt when it is a BOM-less JSON object with
///      `lockfileVersion` 0 or 1; any other shape → Err
///      `vendor_lockfile_version_unsupported` (the layout is not checked
///      here, so read-only consumers still read a pretty-printed lock);
///    - `bun.lock` or `bun.lockb` → Bun (text takes precedence);
///    - `pnpm-lock.yaml` → project `lockfileVersion` 9.0 or 13.0 → Pnpm;
///      `5.4`/`'6.0'` (pnpm 7/8) → PnpmLegacy; anything else → Err
///      `vendor_lockfile_version_unsupported` (version-aware remedy);
///    - `yarn.lock` → head-sniff: column-0 `__metadata:` → YarnBerry
///      (node-modules linker; PnP was already refused in step 1);
///      `# yarn lockfile v1` → YarnClassic; neither → Err
///      `vendor_lockfile_version_unsupported`;
///    - `npm-shrinkwrap.json` | `package-lock.json` → PackageLock;
/// 3. nothing recognized, but `rush.json` present → Err
///    `vendor_rush_unsupported`: a Rush monorepo has no root lock for this
///    probe to route. The vendor router turns that into
///    [`NpmLockFlavor::RushPnpm`] when Rush's own pnpm locks exist
///    ([`detect_vendorable_npm_flavor`]);
/// 4. nothing → Err `vendor_lockfile_missing`.
///
/// `Ok` carries one `vendor_multiple_lockfiles` warning per OTHER known
/// lockfile present (outside the detected flavor's family): installs driven
/// by an unwired lockfile would still install the unpatched registry bytes.
pub(crate) async fn detect_npm_lock_flavor_in(
    view: &ProjectView<'_>,
) -> Result<(NpmLockFlavor, Vec<VendorWarning>), (&'static str, String)> {
    // 1. Yarn berry PnP — checked first because it means packages are not on
    //    disk at all, whatever lockfiles are also lying around. Carve-out:
    //    pnpm's own PnP mode (`node-linker=pnp` in `.npmrc`) writes the same
    //    loader but is a pnpm project — recommending `yarn patch` there is
    //    wrong twice over. Vendor still refuses (the file: rewiring has no
    //    fixtures under pnpm's PnP linker — fail closed), but with a pnpm
    //    diagnosis and remedy.
    //    The pnpm carve-out is decided on any loader: yarn's `nodeLinker`
    //    says nothing about pnpm's own. A yarn loader the configured
    //    `nodeLinker` disowns is stale (#975) and skipped, so the yarn berry
    //    sniff below decides.
    let mut markers = Vec::new();
    for marker in PNP_MARKERS {
        if view.exists(marker).await {
            markers.push(marker);
        }
    }
    if let Some(marker) = markers.first() {
        if crate::crawlers::pkg_managers::pnpm_pnp_layout_in(view) {
            return Err((
                "vendor_pnpm_pnp_unsupported",
                format!(
                    "found `{marker}` alongside pnpm-lock.yaml and an installed pnpm \
                     store: this is a pnpm project using `node-linker=pnp` (.npmrc), \
                     not yarn berry — vendor's relative file: rewiring is not \
                     validated under pnpm's Plug'n'Play linker; use `socket-patch \
                     scan --mode hosted` (which edits pnpm-lock.yaml in place), or \
                     switch .npmrc to `node-linker=isolated`, run `pnpm install`, \
                     and re-run vendor"
                ),
            ));
        }
    }
    if let Some(marker) = crate::crawlers::pkg_managers::live_pnp_marker_with(
        || view.yarn_node_linker(),
        |m| markers.contains(&m),
    ) {
        return Err((
            "vendor_yarn_berry_unsupported",
            format!(
                "found `{marker}`: this is a yarn berry Plug'n'Play project — packages \
                 live inside .yarn/cache/ zips, not node_modules/, so there is nothing \
                 vendor could stage or rewire; use `yarn patch <pkg>` instead"
            ),
        ));
    }

    let mut present = Vec::new();
    for file in npm_lock_files() {
        if view.exists(file).await {
            present.push(file);
        }
    }
    let is_present = |file: &str| present.contains(&file);

    // 2. The governing family, refined by content.
    let detected = match npm_governing_family(is_present, None) {
        Some(family) => sniff_family(view, family).await?,
        None => {
            // 3. nothing recognizable at the root. A Rush monorepo keeps its
            //    locks under common/config/ (no root package.json/lock
            //    pair) and installs them from common/temp, so no root lock
            //    is routed here. The vendor router wires those locks
            //    through the pnpm backend's Rush layout
            //    ([`pnpm_lock::rush`]); every other consumer of this probe
            //    reads Rush's locks itself.
            if crate::vendor::lock_inventory::pnpm::is_rush(*view).await {
                return Err((
                    pnpm_lock::rush::VENDOR_RUSH_UNSUPPORTED,
                    format!(
                        "found rush.json: this is a Rush monorepo — it has no root lockfile, \
                         its pnpm lockfile lives at {lock} and installs from common/temp",
                        lock = crate::constants::npm_family::RUSH_COMMON_LOCK_REL
                    ),
                ));
            }
            // Only a pnpm branch lock (`gitBranchLockfile`, #556): name the
            // setting, not a missing lock `pnpm install` would never write.
            if let Some(refusal) = pnpm_lock::git_branch_lock_refusal(view).await {
                return Err(refusal);
            }
            // 4. Nothing recognizable.
            // Only the root's name, for the message: nothing is read.
            let shown = view.disk_root_reading(std::iter::empty::<&str>());
            let location = project_root_location(shown.unwrap_or(Path::new(".")));
            return Err((
                "vendor_lockfile_missing",
                format!(
                    "no package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, \
                     bun.lock, bun.lockb, or vlt-lock.json {location} — vendoring rewires the \
                     lockfile, so one must exist (run your package manager's install first)"
                ),
            ));
        }
    };

    // Multiple lockfiles: warn about every present file the detected
    // flavor's wiring does not cover (both yarn flavors wire the same
    // yarn.lock, both pnpm backends the same pnpm-lock.yaml — never
    // self-warn about the wired file).
    let warnings = npm_locks_outside(detected.family(), is_present)
        .into_iter()
        .map(|file| {
            VendorWarning::new(
                "vendor_multiple_lockfiles",
                format!(
                    "multiple lockfiles present: `{file}` is not wired by the {} vendor \
                     backend — installs driven by `{file}` will still install the \
                     UNPATCHED registry bytes",
                    detected.as_str()
                ),
            )
        })
        .collect();
    Ok((detected, warnings))
}

/// The flavor of the governing `family`, decided by the lock's content where
/// the family has more than one grammar.
async fn sniff_family(
    view: &ProjectView<'_>,
    family: NpmLockFamily,
) -> Result<NpmLockFlavor, (&'static str, String)> {
    match family {
        NpmLockFamily::Vlt => {
            let text = read_lock(view, VLT_LOCK).await?;
            vlt_lock::sniff_vendor_lock(&text)
                .map(|_| NpmLockFlavor::Vlt)
                .map_err(|detail| ("vendor_lockfile_version_unsupported", detail))
        }
        // Bun's native backend accepts text and binary locks. Selection
        // inside the backend and inventory preserves bun.lock precedence.
        NpmLockFamily::Bun => Ok(NpmLockFlavor::Bun),
        // 9.0 and 13.0 route to the modern backend, the legacy grammars
        // 5.4 (pnpm 7) / 6.0 (pnpm 8) to the legacy backend; anything else
        // refuses with the sniff's version-aware remedy.
        NpmLockFamily::Pnpm => {
            let text = read_lock(view, PNPM_LOCK).await?;
            match crate::formats::pnpm::sniff_lock_grammar(&text) {
                Ok(PnpmLockGrammar::V9 | PnpmLockGrammar::V13) => Ok(NpmLockFlavor::Pnpm),
                Ok(PnpmLockGrammar::V54 | PnpmLockGrammar::V60) => Ok(NpmLockFlavor::PnpmLegacy),
                Err(detail) => Err(("vendor_lockfile_version_unsupported", detail)),
            }
        }
        NpmLockFamily::Yarn => sniff_yarn_lock(view).await,
        // npm_lock itself prefers the shrinkwrap when both exist.
        NpmLockFamily::Npm => Ok(NpmLockFlavor::PackageLock),
    }
}

/// Read a lockfile for content-sniffing. An unreadable-but-present file maps
/// to the same stable code as a missing one.
async fn read_lock(view: &ProjectView<'_>, name: &str) -> Result<String, (&'static str, String)> {
    view.read_text(name).await.map_err(|e| {
        (
            "vendor_lockfile_missing",
            format!("cannot read {name}: {e}"),
        )
    })
}

/// `yarn.lock` grammar, through the one decision every yarn reader shares
/// ([`sniff_grammar`]); a lock that declares neither grammar is refused,
/// since vendoring must know which grammar it writes.
async fn sniff_yarn_lock(view: &ProjectView<'_>) -> Result<NpmLockFlavor, (&'static str, String)> {
    let text = read_lock(view, "yarn.lock").await?;
    // Berry wins the check (it must never be mistaken for classic). The
    // node-modules linker keeps packages on disk for staging, and berry's
    // cache-zip checksum is reproducible from our tarball (berry_zip), so the
    // backend can wire it; PnP (caught earlier by the `.pnp.*` markers) is the
    // only berry layout vendor refuses.
    match sniff_grammar(&text) {
        Some(YarnLockGrammar::Berry) => return Ok(NpmLockFlavor::YarnBerry),
        Some(YarnLockGrammar::Classic) => return Ok(NpmLockFlavor::YarnClassic),
        None => {}
    }
    Err((
        "vendor_lockfile_version_unsupported",
        UNIDENTIFIED_DETAIL.to_string(),
    ))
}

/// [`detect_npm_lock_flavor`] for a forward vendoring run: also refuses a
/// yarn berry project whose configured `nodeLinker` is Plug'n'Play (`pnp`,
/// or unset: berry's default) before its loader file exists (#539). A
/// lock-only checkout of a PnP project is then refused up front, exactly
/// as it is once `yarn install` writes `.pnp.cjs`, instead of being wired
/// once and refused on every re-run. Read-only consumers (`vendor
/// --check`, `--revert`, VEX, the lock inventory) keep the plain probe.
///
/// A `vendor_lockfile_missing` refusal in a project installed from a lock
/// in another directory names that directory ([`lock_elsewhere_detail`],
/// #1904). Callers that keep only the code use
/// [`detect_vendorable_npm_flavor_code`], which skips that lookup.
pub(crate) async fn detect_vendorable_npm_flavor(
    project_root: &Path,
) -> Result<(NpmLockFlavor, Vec<VendorWarning>), (&'static str, String)> {
    match detect_vendorable_npm_flavor_code(project_root).await {
        Err(("vendor_lockfile_missing", detail)) => Err((
            "vendor_lockfile_missing",
            lock_elsewhere_detail(project_root).await.unwrap_or(detail),
        )),
        found => found,
    }
}

/// [`detect_vendorable_npm_flavor`] for callers that keep only the
/// refusal code: the detail is the probe's own.
async fn detect_vendorable_npm_flavor_code(
    project_root: &Path,
) -> Result<(NpmLockFlavor, Vec<VendorWarning>), (&'static str, String)> {
    detect_vendorable_npm_flavor_with(project_root, || {
        crate::crawlers::pkg_managers::yarn_node_linker(
            crate::utils::repo_root::ReadScope::Workspace,
            project_root,
        )
    })
    .await
}

/// [`detect_vendorable_npm_flavor`] with the configured `nodeLinker`
/// supplied by `linker`.
async fn detect_vendorable_npm_flavor_with(
    project_root: &Path,
    linker: impl FnOnce() -> Option<String>,
) -> Result<(NpmLockFlavor, Vec<VendorWarning>), (&'static str, String)> {
    let found = match detect_npm_lock_flavor(project_root).await {
        // A Rush monorepo: its own pnpm locks are wired, or the layout's
        // refusal says why they are not.
        Err((pnpm_lock::rush::VENDOR_RUSH_UNSUPPORTED, _)) => {
            pnpm_lock::rush::routes(project_root).await?;
            (NpmLockFlavor::RushPnpm, Vec::new())
        }
        found => found?,
    };
    if found.0 != NpmLockFlavor::YarnBerry {
        return Ok(found);
    }
    let linker = linker();
    if !crate::crawlers::pkg_managers::yarn_linker_is_pnp(linker.as_deref()) {
        return Ok(found);
    }
    let why = match linker.as_deref() {
        Some("pnp") => "the configured yarn linker is `nodeLinker: pnp`".to_string(),
        Some(other) => format!(
            "the configured yarn linker `nodeLinker: {other}` references an environment \
             variable that is unset with no fallback (or expands to nothing), so it is \
             treated as yarn berry's default `pnp` linker"
        ),
        None => "no yarn rc file (the project's, its parents' or the home folder's) \
                 sets `nodeLinker`, so yarn berry uses its default `pnp` linker"
            .to_string(),
    };
    Err((
        "vendor_yarn_berry_unsupported",
        format!(
            "{why}: this is a yarn berry Plug'n'Play project — packages live inside \
             .yarn/cache/ zips, not node_modules/, so vendor does not wire it; set \
             `nodeLinker: node-modules` in .yarnrc.yml and run `yarn install`, or use \
             `yarn patch <pkg>` instead"
        ),
    ))
}

/// #1904: the `vendor_lockfile_missing` detail for a project with no lock
/// of its own that its package manager installs from a lock in another
/// directory (a workspace member, or a pnpm `lockfile-dir`). Running
/// install in the project only updates that other lock, so the generic
/// "run install first" remedy would loop: a workspace member is told to
/// vendor from the workspace root, a `lockfile-dir` project that vendor
/// cannot wire it. `None` when no other directory governs the project.
/// Hosted's `redirect_*_lockfile_elsewhere` refusal reads the same lookup.
async fn lock_elsewhere_detail(project_root: &Path) -> Option<String> {
    // The member's own path, not the default `--cwd` `.`.
    let shown = tokio::fs::canonicalize(project_root)
        .await
        .unwrap_or_else(|_| project_root.to_path_buf());
    let elsewhere = crate::hosted::governing_root::npm_lock_elsewhere(&shown).await?;
    Some(if elsewhere.vendorable_dir {
        format!(
            "{}, so there is no lockfile here for vendoring to rewire; vendor from {} (the {})",
            elsewhere.detail,
            elsewhere.dir.display(),
            elsewhere.dir_kind
        )
    } else {
        format!(
            "{}; vendor does not rewire a pnpm lock kept in another directory \
             (`lockfile-dir`): use `socket-patch scan --mode hosted` from {} (the {}), or \
             remove `lockfile-dir` and run `pnpm install` to write a lock here",
            elsewhere.detail,
            elsewhere.dir.display(),
            elsewhere.dir_kind
        )
    })
}

/// A workspace member whose own lock its package manager never reads
/// (npm #1094, Bun #1101, vlt #1134: members install from the workspace
/// root's lock), so vendoring into it would wire nothing. Refused as a
/// member without that lock is (`vendor_lockfile_missing`). Shared by
/// [`vendor_npm_any`] and the hosted→vendored takeover preflights
/// ([`super::npm_lock::npm_lock_vendor_preflight`],
/// [`super::bun_lock::preflight_vendor`],
/// [`super::vlt_lock::vlt_vendor_preflight`]), which must refuse before
/// the takeover restores the hosted pin.
pub(crate) async fn member_stray_lock_refusal(
    project_root: &Path,
) -> Option<(&'static str, String)> {
    let stray = crate::hosted::governing_root::member_stray_lock(project_root).await?;
    Some(unread_lock_refusal(&stray))
}

/// The vendored refusal for a member lock its package manager never reads.
fn unread_lock_refusal(
    stray: &crate::hosted::governing_root::MemberStrayLock,
) -> (&'static str, String) {
    (
        "vendor_lockfile_missing",
        format!(
            "{}; vendor from {} (the {})",
            stray.detail,
            stray.root.display(),
            stray.root_kind
        ),
    )
}

/// A yarn 1 workspace member that holds a classic `yarn.lock` of its own
/// which no yarn install reads (#2974): yarn 1 installs the member from
/// the workspace root, so vendoring into that lock would wire nothing and
/// report the package patched. Refused as [`member_stray_lock_refusal`]
/// refuses an npm, Bun or vlt member. `None` unless the project's flavor
/// is yarn classic: beside a lock another manager reads, a classic
/// `yarn.lock` is not the one vendoring rewrites. Shared by
/// [`vendor_npm_any`] and [`super::refusals::vendor_refusals`], which
/// raises it before any download, preview or hosted takeover.
pub(crate) async fn yarn_classic_member_preflight(
    project_root: &Path,
) -> Option<(&'static str, String)> {
    if !matches!(
        detect_npm_lock_flavor(project_root).await,
        Ok((NpmLockFlavor::YarnClassic, _))
    ) {
        return None;
    }
    yarn_classic_member_lock_refusal(project_root).await
}

async fn yarn_classic_member_lock_refusal(project_root: &Path) -> Option<(&'static str, String)> {
    let unread =
        crate::hosted::governing_root::yarn_classic_member_lock_never_read(project_root).await?;
    Some(unread_lock_refusal(&unread))
}

/// Vendor one npm package through whichever lockfile-flavor backend serves
/// this project (package-lock / yarn classic / yarn berry node-modules /
/// pnpm / pnpm legacy / bun / vlt). Probe refusals (PnP, unsupported lock
/// versions) surface verbatim; the detected flavor is stamped onto the ledger entry so
/// `revert_npm_any` routes back to the same backend.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_npm_any<'a>(
    purl: &str,
    installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    force: bool,
    service: Option<&super::VendorServiceConfig>,
) -> VendorOutcome {
    let installed_dir = installed_dir.into();
    let (flavor, probe_warnings) = match detect_vendorable_npm_flavor(project_root).await {
        Ok(found) => found,
        Err((code, detail)) => return refused(code, detail),
    };
    if let Some((code, detail)) = member_stray_lock_refusal(project_root).await {
        return refused(code, detail);
    }
    if flavor == NpmLockFlavor::YarnClassic {
        if let Some((code, detail)) = yarn_classic_member_lock_refusal(project_root).await {
            return refused(code, detail);
        }
    }
    if let Some(detail) = flavor_change_refusal(project_root, purl, flavor).await {
        return refused("vendor_flavor_changed", detail);
    }
    // Every backend takes the identical 9-argument tuple; the macro collapses
    // the seven-way repetition (same shape as the CLI dispatcher's `vend!`).
    macro_rules! vend {
        ($backend:path) => {
            $backend(
                purl,
                installed_dir,
                project_root,
                record,
                sources,
                vendored_at,
                dry_run,
                force,
                service,
            )
            .await
        };
    }
    let mut outcome = match flavor {
        NpmLockFlavor::PackageLock => vend!(npm_lock::vendor_npm),
        NpmLockFlavor::YarnClassic => vend!(yarn_classic_lock::vendor_yarn_classic),
        NpmLockFlavor::YarnBerry => vend!(yarn_berry_lock::vendor_yarn_berry),
        NpmLockFlavor::Pnpm => vend!(pnpm_lock::vendor_pnpm),
        NpmLockFlavor::PnpmLegacy => vend!(pnpm_lock_legacy::vendor_pnpm_legacy),
        NpmLockFlavor::Bun => vend!(bun_lock::vendor_bun),
        NpmLockFlavor::Vlt => vend!(vlt_lock::vendor_vlt),
        NpmLockFlavor::RushPnpm => vend!(pnpm_lock::rush::vendor_rush_pnpm),
    };
    // Probe warnings (e.g. a sibling lockfile that will install UNPATCHED
    // bytes) precede the backend's own; the ledger records which flavor wired
    // the entry so revert routes — and fails closed on a build lacking the
    // backend. Each backend already self-stamps `flavor`; we re-assert it from
    // the probe for belt-and-braces (the values are identical).
    if let VendorOutcome::Done {
        result,
        entry,
        warnings,
    } = &mut outcome
    {
        warnings.splice(0..0, probe_warnings);
        if let Some(entry) = entry {
            entry.flavor = Some(flavor.as_str().to_string());
        }
        // npm >= 11.14's `allow-file` gates the `file:` specs the
        // package-lock wiring writes (#969), and npm 12's `allowScripts`
        // pins stop matching them (#1595); the other flavors' package
        // managers read neither.
        if flavor == NpmLockFlavor::PackageLock && result.success {
            if let Some((name, version)) = super::npm_common::parse_npm_purl(purl) {
                if let Some(detail) =
                    npm_lock::allow_file_refusal(project_root, &name, &version).await
                {
                    warnings.push(VendorWarning::new(npm_lock::ALLOW_FILE_WARNING, detail));
                }
                // npm 12 stops honoring a version-pinned allowScripts
                // approval for the rewired `file:` tarball (#1595).
                if let Some(detail) =
                    npm_lock::allow_scripts_lost(project_root, &name, &version).await
                {
                    warnings.push(VendorWarning::new(
                        crate::patch::redirect::npm_allow_scripts::VENDOR_WARNING,
                        detail,
                    ));
                }
            }
        }
        // Every flavor's lock is one `deno install` never reads (#406).
        if result.success {
            if let Some(detail) = deno_lock_detail(project_root, purl).await {
                warnings.push(VendorWarning::new(DENO_LOCK_WARNING, detail));
            }
        }
    }
    outcome
}

/// The warning of a vendored npm package that `deno.lock` also locks.
pub const DENO_LOCK_WARNING: &str = "vendor_npm_deno_lock";

/// #406: `deno install` installs a `package.json` project's npm
/// dependencies from `deno.lock` and never reads the npm-family lock the
/// vendoring rewired, so when `deno.lock` locks `purl`'s `name@version`
/// the installs Deno runs keep the registry copy. Advisory read: no
/// readable `deno.lock`, no detail.
async fn deno_lock_detail(project_root: &Path, purl: &str) -> Option<String> {
    use crate::patch::redirect::{npm_deno_lock_detail, DENO_LOCK};
    let (name, version) = super::npm_common::parse_npm_purl(purl)?;
    let text = crate::utils::fs::read_regular_to_string(&project_root.join(DENO_LOCK))
        .await
        .ok()?;
    let key = format!("{name}@{version}");
    crate::crawlers::deno_crawler::lock_text_npm_packages(&text)
        .contains(&key)
        .then(|| npm_deno_lock_detail(&[key], "is vendored"))
}

/// The refusal for re-vendoring `purl` under `detected` when its ledger
/// entry was wired by a different flavor and either side is vlt: the other
/// backend's records name a lock this run never reads, so a revert through
/// either flavor would leave half of the wiring behind. Unreadable ledgers
/// are left to the caller's own persist step.
async fn flavor_change_refusal(
    project_root: &Path,
    purl: &str,
    detected: NpmLockFlavor,
) -> Option<String> {
    let state = super::state::load_state(project_root).await.ok()?;
    flavor_change_detail(&state.entries, purl, detected)
}

/// [`flavor_change_refusal`] for a project [`vlt_routes`] routes to vlt,
/// over a ledger the caller already loaded (the vendored preflight).
pub fn vlt_flavor_change_refusal(
    entries: &std::collections::HashMap<String, VendorEntry>,
    purl: &str,
) -> Option<String> {
    flavor_change_detail(entries, purl, NpmLockFlavor::Vlt)
}

fn flavor_change_detail(
    entries: &std::collections::HashMap<String, VendorEntry>,
    purl: &str,
    detected: NpmLockFlavor,
) -> Option<String> {
    entries.iter().find_map(|(key, entry)| {
        if entry.ecosystem != "npm" || !entry.covers_purl(key, purl) {
            return None;
        }
        let prior = NpmLockFlavor::from_recorded(entry.flavor.as_deref());
        if prior == Some(detected)
            || (prior != Some(NpmLockFlavor::Vlt) && detected != NpmLockFlavor::Vlt)
        {
            return None;
        }
        let prior = entry.flavor.as_deref().unwrap_or("package-lock");
        Some(format!(
            "{purl} is vendored through the `{prior}` lockfile flavor, but this project now \
             installs through `{}`; while the lock it was vendored under still drives \
             installs, run `socket-patch vendor --revert` (it reverts EVERY vendored package \
             in the project, not just this one), then vendor again",
            detected.as_str()
        ))
    })
}

/// Does the router send this project's npm purls to the vlt backend?
/// `Some(Ok(()))` when it detects [`NpmLockFlavor::Vlt`], `Some(Err(_))`
/// with the refusal the §4.1 `vlt-lock.json` sniff raised, `None` when a
/// PnP loader, another lockfile or no lockfile decides.
pub async fn vlt_routes(project_root: &Path) -> Option<Result<(), (&'static str, String)>> {
    match detect_npm_lock_flavor(project_root).await {
        Ok((NpmLockFlavor::Vlt, _)) => Some(Ok(())),
        Ok(_) => None,
        Err(refusal) => {
            let pnp = crate::crawlers::pkg_managers::live_pnp_marker(
                crate::utils::repo_root::ReadScope::Workspace,
                project_root,
                |m| std::fs::symlink_metadata(project_root.join(m)).is_ok(),
            )
            .is_some();
            let vlt = tokio::fs::metadata(project_root.join(VLT_LOCK))
                .await
                .is_ok();
            (vlt && !pnp).then_some(Err(refusal))
        }
    }
}

pub async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    let flavor = match detect_vendorable_npm_flavor_code(project_root).await {
        Ok((flavor, _probe_warnings)) => flavor,
        Err((code, _detail)) => return vec![Err(code); packages.len()],
    };
    match flavor {
        NpmLockFlavor::PackageLock => npm_lock::preflight_packages(project_root, packages).await,
        NpmLockFlavor::YarnClassic => {
            yarn_classic_lock::preflight_packages(project_root, packages).await
        }
        NpmLockFlavor::YarnBerry => {
            yarn_berry_lock::preflight_packages(project_root, packages).await
        }
        NpmLockFlavor::Pnpm => pnpm_lock::preflight_packages(project_root, packages).await,
        NpmLockFlavor::PnpmLegacy => {
            pnpm_lock_legacy::preflight_packages(project_root, packages).await
        }
        NpmLockFlavor::Bun => bun_lock::preflight_packages(project_root, packages).await,
        NpmLockFlavor::Vlt => vlt_lock::preflight_packages(project_root, packages).await,
        NpmLockFlavor::RushPnpm => {
            pnpm_lock::rush::preflight_packages(project_root, packages).await
        }
    }
}

/// The lock-text refusals [`vendor_npm_any`] raises for `packages` in an
/// npm package-lock, pnpm, yarn classic or yarn berry project — each
/// package's `(code, detail)` when its backend refuses it on the project's
/// lock and manifest text alone, `None` otherwise (and for every package of
/// any other flavor, or a project the flavor probe refuses). Package-lock
/// joined in #1976: its per-entry refusals (a URL / git spec copy, a
/// workspace member) were otherwise found only after the view fetch.
///
/// Those backends evaluate every such gate — the coordinates, the lock and
/// manifest reads, override conflicts, the entry present and rewritable —
/// before they first read the package or its patch, dry run or not. So a
/// package [`preflight_packages`] refuses is refused again here by the
/// backend itself, dry-run, with no source and no patch content: its code
/// must be the pre-flight's, and its detail is the backend's own words. A
/// vendored run consults this before it fetches views and pristine
/// sources, so a package that will be refused costs no network at all.
pub async fn lock_text_refusals(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Option<(&'static str, String)>> {
    let flavor = match detect_vendorable_npm_flavor_code(project_root).await {
        Ok((flavor, _)) => flavor,
        Err(_) => return vec![None; packages.len()],
    };
    if !matches!(
        flavor,
        NpmLockFlavor::PackageLock
            | NpmLockFlavor::Pnpm
            | NpmLockFlavor::YarnClassic
            | NpmLockFlavor::YarnBerry
            | NpmLockFlavor::RushPnpm
    ) {
        return vec![None; packages.len()];
    }
    let verdicts = preflight_packages(project_root, packages).await;
    if verdicts.iter().all(Result::is_ok) {
        return vec![None; packages.len()];
    }
    // No installed copy and no patch content: a path inside a fresh, empty
    // private directory is guaranteed not to exist (an empty path would
    // resolve against the process cwd if anything ever read it).
    let scratch = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(_) => return vec![None; packages.len()],
    };
    let nowhere_buf = scratch.path().join("no-installed-copy");
    let nowhere = nowhere_buf.as_path();
    let no_sources = PatchSources {
        blobs_path: nowhere,
        mem_blobs: None,
    };
    let mut refusals = Vec::with_capacity(packages.len());
    for ((purl, record), verdict) in packages.iter().zip(verdicts) {
        let Err(code) = verdict else {
            refusals.push(None);
            continue;
        };
        let outcome = vendor_npm_any(
            purl,
            nowhere,
            project_root,
            record,
            &no_sources,
            "",
            true,
            false,
            None,
        )
        .await;
        refusals.push(match outcome {
            VendorOutcome::Refused {
                code: refused,
                detail,
            } if refused == code => Some((refused, detail)),
            _ => None,
        });
    }
    refusals
}

/// Every readable lockfile from `names`, probed for the uuid artifact dir:
/// `Some(true)` when ANY of them mentions it, `Some(false)` when at least one
/// was readable and none does, `None` when none was readable. Shared with
/// the textual backends' unwired-revert guard
/// ([`super::npm_lock::guard_unwired_textual_revert`]).
///
/// It never stops at the first readable name (npm <= 11's shrinkwrap-wins
/// rule): npm 12 installs from package-lock.json beside a committed
/// npm-shrinkwrap.json, so a mention in either lock can be the one an
/// install resolves through.
///
/// `Some(false)` lets a revert delete the artifact, so every spelling of
/// the path counts ([`crate::utils::path_spelling::PathNeedle::keep`]): `\/` JSON escapes, backslashed
/// Windows separators, `\u` escapes, and any ASCII case. A committed lock
/// is installed on case-folding disks (macOS, Windows) too, where a
/// re-cased path does resolve to this artifact, so a case-sensitive CI
/// disk must not delete it.
pub(super) async fn lock_text_mentions_uuid(
    project_root: &Path,
    names: &[&str],
    uuid: &str,
) -> Option<bool> {
    let needle =
        crate::utils::path_spelling::PathNeedle::keep(&format!(".socket/vendor/npm/{uuid}/"));
    let mut any_readable = false;
    for name in names {
        if let Ok(text) = read_regular_to_string(&project_root.join(name)).await {
            if needle.found_in(&text) {
                return Some(true);
            }
            any_readable = true;
        }
    }
    any_readable.then_some(false)
}

/// The keep gate for recorded lock entries that VANISHED during a revert
/// ([`RevertOutcome::lock_entry_removed`], #665). The user removed the
/// dependency, so there was nothing to restore; the artifact can go only
/// once [`uuid_proven_unreferenced`] shows no file in `names` resolves
/// through it any more. Anything short of that proof (the entry moved to a
/// key the wiring never recorded, a lock that cannot be read) keeps the
/// artifact exactly like a drift-skip, since it may be the only copy an
/// install needs. Returns true when the artifact was kept and the caller
/// must stop before deleting it.
pub(super) async fn keep_artifact_while_lock_references_it(
    outcome: &mut RevertOutcome,
    project_root: &Path,
    names: &[&str],
    uuid: &str,
    uuid_dir_rel: &str,
) -> bool {
    if !outcome.lock_entry_removed() {
        return false;
    }
    if uuid_proven_unreferenced(project_root, names, uuid).await {
        return false;
    }
    outcome.keep_artifact(uuid_dir_rel);
    true
}

/// True only when at least one file in `names` exists, every existing one
/// was read, and none of them references `uuid`. Stricter than
/// [`lock_text_mentions_uuid`] because `true` here deletes the artifact:
///
/// - Only a missing file (`NotFound`) counts as absent. A lock that exists
///   but cannot be read (permissions, invalid UTF-8, not a regular file)
///   may be the one an install resolves through, so it fails closed.
/// - The match is on the uuid alone, ASCII case-insensitively, so any
///   spelling of the artifact path counts (`\/`-escaped JSON slashes, a
///   backslash separator, a different case on a case-insensitive disk).
/// - JSON files are also parsed and every key and string value checked,
///   which decodes `\u` escapes. A file that might hide the uuid behind an
///   escape the raw scan cannot see (a `\u`/`\x`/`\U` sequence in YAML,
///   yarn.lock or JSON that does not parse) fails closed.
pub(super) async fn uuid_proven_unreferenced(
    project_root: &Path,
    names: &[&str],
    uuid: &str,
) -> bool {
    let mut any_present = false;
    for name in names {
        match read_regular_to_string(&project_root.join(name)).await {
            Ok(text) => {
                if text_may_reference_uuid(name, &text, uuid) {
                    return false;
                }
                any_present = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    any_present
}

fn text_may_reference_uuid(name: &str, text: &str, uuid: &str) -> bool {
    let needle = uuid.to_ascii_lowercase();
    if text.to_ascii_lowercase().contains(&needle) {
        return true;
    }
    if name.ends_with(".json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
            return json_mentions(&value, &needle);
        }
    }
    ["\\u", "\\x", "\\U"].iter().any(|esc| text.contains(esc))
}

fn json_mentions(value: &serde_json::Value, needle: &str) -> bool {
    let hit = |s: &str| s.to_ascii_lowercase().contains(needle);
    match value {
        serde_json::Value::String(s) => hit(s),
        serde_json::Value::Array(items) => items.iter().any(|v| json_mentions(v, needle)),
        serde_json::Value::Object(map) => {
            map.iter().any(|(k, v)| hit(k) || json_mentions(v, needle))
        }
        _ => false,
    }
}

/// Does this build have a backend for an npm entry's recorded flavor?
/// `None` is a pre-flavor (package-lock) ledger. An unknown flavor was
/// wired by a newer socket-patch, so health checks and rebuilds must not
/// judge it by this build's layout rules.
pub fn npm_flavor_is_known(flavor: Option<&str>) -> bool {
    NpmLockFlavor::from_recorded(flavor).is_some()
}

/// Revert one recorded npm vendor entry through the flavor that wired it.
/// Entries from before the flavor field existed (`None`) are package-lock
/// wirings; an unknown flavor fails CLOSED (an older binary must not guess
/// at a newer backend's wiring records).
pub async fn revert_npm_any(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_npm_any_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// `vendor --check`'s wiring audit for an npm-family entry: `Err` (the
/// human reason) when the lock installs a copy of the entry's
/// `name@version` the vendored artifact does not reach (#588), and for
/// yarn classic when a wired block names a dependency the lock never
/// resolves (#1379), and for bun when the lock pins the artifact to a
/// digest that is not its own ([`bun_lock::lock_pin_mismatch`]). The other
/// flavors' wiring is left to the artifact check and `vex`.
pub async fn check_npm_wiring(entry: &VendorEntry, project_root: &Path) -> Result<(), String> {
    match NpmLockFlavor::from_recorded(entry.flavor.as_deref()) {
        Some(NpmLockFlavor::Bun) => match bun_lock::lock_pin_mismatch(entry, project_root).await {
            Some(detail) => Err(detail),
            None => Ok(()),
        },
        Some(NpmLockFlavor::PackageLock) => {
            npm_lock::check_wiring(entry, project_root).await?;
            // A lock npm's `allow-file` refuses fails every install (#969).
            match super::npm_common::parse_npm_purl(&entry.base_purl) {
                Some((name, version)) => {
                    match npm_lock::allow_file_refusal(project_root, &name, &version).await {
                        Some(detail) => Err(detail),
                        None => Ok(()),
                    }
                }
                None => Ok(()),
            }
        }
        _ => match dangling_lock_dependencies(entry, project_root).await {
            Some(detail) => Err(detail),
            None => Ok(()),
        },
    }
}

/// The detail naming the dependencies `entry`'s wired lock entries list
/// but the lock never resolves, for the flavors whose lock an older
/// release could leave that way: yarn classic before #591's refusal
/// (#1379). `None` for a sound lock and for every other flavor.
pub async fn dangling_lock_dependencies(
    entry: &VendorEntry,
    project_root: &Path,
) -> Option<String> {
    match NpmLockFlavor::from_recorded(entry.flavor.as_deref()) {
        Some(NpmLockFlavor::YarnClassic) => {
            yarn_classic_lock::dangling_descriptors(entry, project_root).await
        }
        _ => None,
    }
}

/// [`revert_npm_any`] with full [`RevertOpts`], threaded through to the
/// flavor backend that wired the entry.
pub async fn revert_npm_any_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let Some(flavor) = NpmLockFlavor::from_recorded(entry.flavor.as_deref()) else {
        return RevertOutcome::failed(format!(
            "this socket-patch build cannot revert npm vendor flavor `{}` — upgrade \
             socket-patch and re-run",
            entry.flavor.as_deref().unwrap_or_default()
        ));
    };
    match flavor {
        NpmLockFlavor::PackageLock => npm_lock::revert_npm_opts(entry, project_root, opts).await,
        NpmLockFlavor::YarnClassic => {
            yarn_classic_lock::revert_yarn_classic_opts(entry, project_root, opts).await
        }
        NpmLockFlavor::YarnBerry => {
            yarn_berry_lock::revert_yarn_berry_opts(entry, project_root, opts).await
        }
        NpmLockFlavor::Pnpm => pnpm_lock::revert_pnpm_opts(entry, project_root, opts).await,
        NpmLockFlavor::PnpmLegacy => {
            pnpm_lock_legacy::revert_pnpm_legacy_opts(entry, project_root, opts).await
        }
        NpmLockFlavor::Bun => bun_lock::revert_bun_opts(entry, project_root, opts).await,
        NpmLockFlavor::Vlt => vlt_lock::revert_vlt_opts(entry, project_root, opts).await,
        NpmLockFlavor::RushPnpm => {
            pnpm_lock::rush::revert_rush_pnpm_opts(entry, project_root, opts).await
        }
    }
}

#[cfg(test)]
mod lock_text_refusal_tests {
    use super::*;
    use std::collections::HashMap;

    const UUID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

    fn record() -> PatchRecord {
        PatchRecord {
            uuid: UUID.to_string(),
            exported_at: String::new(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        }
    }

    /// A pnpm 9 project: `pkg-a` plain, `pkg-b` behind a peer-suffixed
    /// snapshot key (which the pnpm backend cannot rewire), nothing else.
    fn pnpm_project(root: &Path) {
        std::fs::write(
            root.join("package.json"),
            r#"{ "name": "t", "version": "0.0.0", "dependencies": { "pkg-a": "1.0.0", "pkg-b": "1.0.0" } }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      pkg-a:\n        specifier: 1.0.0\n        version: 1.0.0\n      pkg-b:\n        specifier: 1.0.0\n        version: 1.0.0(peer-x@1.0.0)\n\npackages:\n\n  pkg-a@1.0.0:\n    resolution: {integrity: sha512-AAAA==}\n\n  pkg-b@1.0.0:\n    resolution: {integrity: sha512-BBBB==}\n    peerDependencies:\n      peer-x: '*'\n\nsnapshots:\n\n  pkg-a@1.0.0: {}\n\n  pkg-b@1.0.0(peer-x@1.0.0): {}\n",
        )
        .unwrap();
    }

    /// Every lock-text refusal is exactly the one the backend's own WET
    /// call returns — code and words — and a package the backend accepts
    /// has none.
    #[tokio::test]
    async fn pnpm_refusals_are_the_backends_own_words() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pnpm_project(root);
        let rec = record();
        let purls = [
            "pkg:npm/pkg-a@1.0.0",
            "pkg:npm/pkg-b@1.0.0",
            "pkg:npm/pkg-z@1.0.0",
        ];
        let packages: Vec<(&str, &PatchRecord)> = purls.iter().map(|p| (*p, &rec)).collect();
        let refusals = lock_text_refusals(root, &packages).await;
        assert_eq!(refusals[0], None, "pkg-a is wireable");
        let nowhere = root.join("not-installed");
        let sources = PatchSources {
            blobs_path: &nowhere,
            mem_blobs: None,
        };
        for (i, code) in [
            (1, "vendor_lock_entry_unsupported"),
            (2, "vendor_lock_entry_not_found"),
        ] {
            let backend = crate::vendor::test_support::vendor_npm_any(
                purls[i],
                nowhere.as_path(),
                root,
                &rec,
                &sources,
                "t",
                false,
                false,
                None,
            )
            .await;
            let VendorOutcome::Refused { code: got, detail } = backend else {
                panic!("the backend must refuse {}", purls[i]);
            };
            assert_eq!(got, code);
            assert_eq!(refusals[i], Some((got, detail)), "{}", purls[i]);
        }
    }

    /// A package-lock project whose lock pins `left-pad@1.3.0` with
    /// `entry` (under `key`) beside a plain registry `is-number@7.0.0`.
    fn package_lock_project(root: &Path, spec: &str, key: &str, entry: serde_json::Value) {
        let manifest = serde_json::json!({
            "name": "t", "version": "0.0.0",
            "dependencies": { "left-pad": spec, "is-number": "7.0.0" },
        });
        std::fs::write(root.join("package.json"), manifest.to_string()).unwrap();
        let lock = serde_json::json!({
            "name": "t", "version": "0.0.0", "lockfileVersion": 3, "requires": true,
            "packages": {
                "": { "name": "t", "version": "0.0.0",
                      "dependencies": { "left-pad": spec, "is-number": "7.0.0" } },
                key: entry,
                "node_modules/is-number": {
                    "version": "7.0.0",
                    "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
                    "integrity": "sha512-AAAA=="
                }
            }
        });
        std::fs::write(root.join("package-lock.json"), lock.to_string()).unwrap();
    }

    /// #1976: the package-lock backend's per-entry refusals (an entry
    /// installed from a URL or git spec, a workspace member) are answered
    /// here too, in the backend's own words, while the registry copy beside
    /// it is wireable. The vendored preview, rollout planning and download
    /// phase all ask this, so such a package no longer previews as
    /// vendorable, takes a `--max-new-patches` slot or has its view fetched.
    #[tokio::test]
    async fn package_lock_entry_refusals_are_the_backends_own_words() {
        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let git = "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba";
        let shapes = [
            (
                url,
                "node_modules/left-pad",
                serde_json::json!({ "version": "1.3.0", "resolved": url, "integrity": "sha512-orig==" }),
                "vendor_lock_entry_not_rewritable",
            ),
            (
                "github:stevemao/left-pad#v1.3.0",
                "node_modules/left-pad",
                serde_json::json!({ "version": "1.3.0", "resolved": git }),
                "vendor_lock_entry_not_rewritable",
            ),
            (
                "1.3.0",
                "packages/left-pad",
                serde_json::json!({ "name": "left-pad", "version": "1.3.0" }),
                "vendor_workspace_member",
            ),
        ];
        for (spec, key, entry, code) in shapes {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            package_lock_project(root, spec, key, entry);
            let rec = record();
            let purls = ["pkg:npm/left-pad@1.3.0", "pkg:npm/is-number@7.0.0"];
            let packages: Vec<(&str, &PatchRecord)> = purls.iter().map(|p| (*p, &rec)).collect();
            let refusals = lock_text_refusals(root, &packages).await;
            assert_eq!(refusals[1], None, "{spec}: is-number is wireable");
            let nowhere = root.join("not-installed");
            let sources = PatchSources {
                blobs_path: &nowhere,
                mem_blobs: None,
            };
            let backend = crate::vendor::test_support::vendor_npm_any(
                purls[0],
                nowhere.as_path(),
                root,
                &rec,
                &sources,
                "t",
                false,
                false,
                None,
            )
            .await;
            let VendorOutcome::Refused { code: got, detail } = backend else {
                panic!("{spec}: the backend must refuse left-pad");
            };
            assert_eq!(got, code, "{spec}");
            assert_eq!(refusals[0], Some((got, detail)), "{spec}");
        }
    }

    /// A project with no npm lock refuses nothing here: the flavor probe
    /// decides first, and the run-level refusals are not lock-text gates.
    #[tokio::test]
    async fn a_lockless_project_refuses_nothing_early() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"t","version":"0.0.0"}"#,
        )
        .unwrap();
        let rec = record();
        assert_eq!(
            lock_text_refusals(root, &[("pkg:npm/pkg-z@1.0.0", &rec)]).await,
            vec![None]
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn probe_lockfile_names_match_the_format_registry() {
        // Drift guard: the probe's wiring families and the format
        // registry's npm PROBE rows must agree on which file names the
        // vendor probe recognizes. A new lockfile spelling added in one
        // place must show up in the other (and in every other consumer's
        // guard test) instead of drifting silently.
        let mut from_families: Vec<&str> = npm_lock_files().collect();
        from_families.sort_unstable();
        let mut from_table = crate::formats::registry::probe_paths("npm");
        from_table.sort_unstable();
        assert_eq!(from_families, from_table);
    }

    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;

    /// The post-restore and unwired-revert gates delete the artifact on
    /// `Some(false)`, so a `\/`-escaped or backslashed spelling of the uuid
    /// dir must read as a mention; another uuid's dir must not.
    #[tokio::test]
    async fn lock_text_mention_matches_every_spelling_of_the_uuid_dir() {
        let uuid = "44444444-4444-4444-8444-444444444444";
        let path = format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz");
        for (text, want) in [
            (format!("\"resolved\": \"file:{path}\""), true),
            (
                format!("\"resolved\": \"file:{}\"", path.replace('/', "\\/")),
                true,
            ),
            (
                format!("\"resolved\": \"file:{}\"", path.replace('/', "\\")),
                true,
            ),
            (
                format!("\"resolved\": \"file:{}\"", path.replace('/', "\\\\")),
                true,
            ),
            (
                format!(
                    "\"resolved\": \"{}\"",
                    path.replace(uuid, "55555555-4444-4444-8444-444444444444")
                ),
                false,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("package-lock.json"), &text).unwrap();
            assert_eq!(
                lock_text_mentions_uuid(dir.path(), &["package-lock.json"], uuid).await,
                Some(want),
                "{text}"
            );
        }
    }

    /// Review on #2022 (round 2): `Some(false)` lets the revert delete the
    /// artifact, and a committed lock is installed on case-folding disks
    /// too, so a re-cased reference counts on every disk.
    #[tokio::test]
    async fn lock_text_mention_folds_case_on_every_disk() {
        let uuid = "44444444-4444-4444-8444-444444444444";
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".socket")).unwrap();
        let folds = crate::utils::fs::folds_case(&dir.path().join(".socket")).await;
        let recased = format!(
            ".Socket/Vendor/NPM/{}/left-pad-1.3.0.tgz",
            uuid.to_ascii_uppercase()
        );
        std::fs::write(
            dir.path().join("package-lock.json"),
            format!("\"resolved\": \"file:{recased}\""),
        )
        .unwrap();
        let _ = folds;
        assert_eq!(
            lock_text_mentions_uuid(dir.path(), &["package-lock.json"], uuid).await,
            Some(true)
        );
    }

    #[test]
    fn project_root_location_reads_as_a_place() {
        assert_eq!(project_root_location(Path::new(".")), "in the project root");
        assert_eq!(project_root_location(Path::new("")), "in the project root");
        assert_eq!(project_root_location(Path::new("/srv/app")), "at /srv/app");
    }

    #[tokio::test]
    async fn missing_lockfile_detail_lists_every_lockfile_once() {
        let (_, detail) = detect_npm_lock_flavor(Path::new("/nonexistent-socket-patch-root"))
            .await
            .unwrap_err();
        assert_eq!(
            detail,
            "no package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, \
             bun.lockb, or vlt-lock.json at /nonexistent-socket-patch-root — vendoring rewires \
             the lockfile, so one must exist (run your package manager's install first)"
        );
    }
    use crate::manifest::schema::PatchFileInfo;
    use crate::vendor::state::VendorArtifact;
    use std::collections::HashMap;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    async fn touch(root: &Path, name: &str, content: &str) {
        tokio::fs::write(root.join(name), content).await.unwrap();
    }

    /// #1904: a workspace member with no lock of its own is installed from
    /// the workspace root's lock. The vendored refusal keeps its code but
    /// names that root, as hosted's refusal and the stray-lock refusal
    /// (#1094) do, instead of a "run install first" remedy that loops.
    #[tokio::test]
    async fn lockless_workspace_member_refusal_names_the_workspace_root() {
        for lock in ["package-lock.json", "yarn.lock", "bun.lock"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            touch(
                root,
                "package.json",
                r#"{"name":"app","private":true,"workspaces":["packages/*"]}"#,
            )
            .await;
            touch(root, lock, "").await;
            let member = root.join("packages/a");
            tokio::fs::create_dir_all(&member).await.unwrap();
            touch(&member, "package.json", r#"{"name":"a"}"#).await;

            let (code, detail) = detect_vendorable_npm_flavor(&member).await.unwrap_err();
            assert_eq!(code, "vendor_lockfile_missing", "{lock}");
            let canonical = tokio::fs::canonicalize(root).await.unwrap();
            assert!(
                detail.contains(&format!("vendor from {}", canonical.display()))
                    && detail.contains("(the workspace root)")
                    && detail.contains(&canonical.join(lock).display().to_string())
                    && detail.contains("workspace member"),
                "{lock}: {detail}"
            );
            assert!(!detail.contains("install first"), "{lock}: {detail}");
        }
    }

    /// #1904, pnpm: a pnpm workspace member is installed from the root's
    /// pnpm-lock.yaml; the refusal names the directory holding it.
    #[tokio::test]
    async fn lockless_pnpm_member_refusal_names_the_lock_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        touch(root, "pnpm-workspace.yaml", "packages:\n  - packages/*\n").await;
        touch(root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n").await;
        let member = root.join("packages/a");
        tokio::fs::create_dir_all(&member).await.unwrap();
        touch(&member, "package.json", r#"{"name":"a"}"#).await;

        let (code, detail) = detect_vendorable_npm_flavor(&member).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing");
        let canonical = tokio::fs::canonicalize(root).await.unwrap();
        assert!(
            detail.contains(&format!("vendor from {}", canonical.display()))
                && detail.contains("pnpm-lock.yaml"),
            "{detail}"
        );
    }

    /// #1904, pnpm `lockfile-dir` outside a pnpm workspace: the lock's
    /// directory holds no project, so the refusal names the setting and
    /// hosted mode instead of telling the user to vendor from there.
    #[tokio::test]
    async fn lockfile_dir_project_refusal_names_the_setting_not_a_dead_end() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        touch(root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n").await;
        let proj = root.join("proj");
        tokio::fs::create_dir_all(&proj).await.unwrap();
        touch(&proj, "package.json", r#"{"name":"p"}"#).await;
        touch(&proj, ".npmrc", "lockfile-dir=..\n").await;

        let (code, detail) = detect_vendorable_npm_flavor(&proj).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(
            detail.contains("lockfile-dir") && detail.contains("scan --mode hosted"),
            "{detail}"
        );
        assert!(!detail.contains("vendor from"), "{detail}");
        assert!(!detail.contains("install first"), "{detail}");
    }

    /// A lockless project that no workspace governs keeps the generic
    /// "run your package manager's install first" refusal.
    #[tokio::test]
    async fn lockless_standalone_project_keeps_the_install_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "package.json", r#"{"name":"solo"}"#).await;
        let (code, detail) = detect_vendorable_npm_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(detail.contains("install first"), "{detail}");
        assert!(!detail.contains("vendor from"), "{detail}");
    }

    const YARN_V1: &str = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
                           # yarn lockfile v1\n\n\nleft-pad@^1.3.0:\n  version \"1.3.0\"\n";
    const YARN_BERRY: &str =
        "# This file is generated by running \"yarn install\" inside your project.\n\
                              # Manifest files (package.json) are also used.\n\n\
                              __metadata:\n  version: 8\n  cacheKey: 10\n";
    const PNPM_9: &str = "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n";

    #[test]
    fn flavor_strings_are_stable() {
        use NpmLockFlavor::*;
        for flavor in [
            PackageLock,
            YarnClassic,
            YarnBerry,
            Pnpm,
            PnpmLegacy,
            Bun,
            Vlt,
            RushPnpm,
        ] {
            match flavor {
                PackageLock | YarnClassic | YarnBerry | Pnpm | PnpmLegacy | Bun | Vlt
                | RushPnpm => {}
            }
            assert_eq!(
                NpmLockFlavor::from_recorded(Some(flavor.as_str())),
                Some(flavor)
            );
        }
        assert_eq!(NpmLockFlavor::from_recorded(None), Some(PackageLock));
        assert_eq!(NpmLockFlavor::PackageLock.as_str(), "package-lock");
        assert_eq!(NpmLockFlavor::YarnClassic.as_str(), "yarn-classic");
        assert_eq!(NpmLockFlavor::Pnpm.as_str(), "pnpm");
        assert_eq!(NpmLockFlavor::PnpmLegacy.as_str(), "pnpm-legacy");
        assert_eq!(NpmLockFlavor::Bun.as_str(), "bun");
        assert_eq!(NpmLockFlavor::RushPnpm.as_str(), "rush-pnpm");
        assert_eq!(NpmLockFlavor::Vlt.as_str(), "vlt");
    }

    #[tokio::test]
    async fn pnp_loaders_refuse_before_any_lockfile() {
        for marker in PNP_MARKERS {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), marker, "/* pnp */").await;
            // Even with a perfectly good package-lock present.
            touch(tmp.path(), "package-lock.json", "{}").await;
            let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
            assert_eq!(code, "vendor_yarn_berry_unsupported", "{marker}");
            assert!(detail.contains(marker), "{detail}");
            assert!(detail.contains("yarn patch"), "{detail}");
        }
    }

    /// #975: a Yarn 2 loader left behind by a switch to the node-modules
    /// or pnpm linker is ignored; the berry lock decides.
    #[tokio::test]
    async fn stale_pnp_loader_under_non_pnp_linker_is_not_refused() {
        for linker in ["node-modules", "pnpm"] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), ".pnp.js", "/* stale */").await;
            touch(
                tmp.path(),
                ".yarnrc.yml",
                &format!("nodeLinker: {linker}\n"),
            )
            .await;
            touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
            let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, NpmLockFlavor::YarnBerry, "{linker}");
            let (flavor, _) = detect_vendorable_npm_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, NpmLockFlavor::YarnBerry, "{linker}");
        }
    }

    /// #539: forward vendoring refuses a berry project configured for PnP
    /// (explicitly, or by berry's default) before its loader exists, while
    /// the read-only probe still reports the berry flavor.
    #[tokio::test]
    async fn vendorable_probe_refuses_berry_configured_for_pnp() {
        for (rc, why) in [
            (Some("nodeLinker: pnp\n"), "`nodeLinker: pnp`"),
            (Some("enableGlobalCache: false\n"), "default `pnp` linker"),
            (None, "default `pnp` linker"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
            if let Some(rc) = rc {
                touch(tmp.path(), ".yarnrc.yml", rc).await;
            }
            let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, NpmLockFlavor::YarnBerry);
            let (code, detail) = detect_vendorable_npm_flavor(tmp.path()).await.unwrap_err();
            assert_eq!(code, "vendor_yarn_berry_unsupported", "{rc:?}");
            assert!(detail.contains(why), "{rc:?}: {detail}");
            assert!(detail.contains("nodeLinker: node-modules"), "{detail}");
        }
        // Classic locks have no linker setting and are never PnP.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_V1).await;
        let (flavor, _) = detect_vendorable_npm_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnClassic);
    }

    /// The up-front PnP refusal follows every rc file yarn reads: a
    /// `nodeLinker: node-modules` in the home folder's rc file, or in the
    /// file `YARN_RC_FILENAME` names, is a node-modules project, which
    /// vendor wires (#539 follow-up: these were refused as PnP).
    #[tokio::test]
    async fn vendorable_probe_follows_home_rc_and_rc_filename() {
        use crate::crawlers::pkg_managers::{yarn_node_linker_in, YarnEnv};
        let home = tempfile::tempdir().unwrap();
        touch(home.path(), ".yarnrc.yml", "nodeLinker: node-modules\n").await;
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
        touch(tmp.path(), ".yarnrc.yml", "enableGlobalCache: false\n").await;
        let env = YarnEnv {
            node_linker: None,
            pnpm_store_folder: None,
            rc_filename: ".yarnrc.yml".into(),
            home: Some(home.path().to_path_buf()),
            vars: Some(Default::default()),
            env_files: Default::default(),
            scope: crate::utils::repo_root::ReadScope::Workspace,
        };
        let (flavor, _) =
            detect_vendorable_npm_flavor_with(tmp.path(), || yarn_node_linker_in(tmp.path(), &env))
                .await
                .unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry, "home rc");

        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
        touch(tmp.path(), ".yarnrc.ci.yml", "nodeLinker: node-modules\n").await;
        let env = YarnEnv {
            node_linker: None,
            pnpm_store_folder: None,
            rc_filename: ".yarnrc.ci.yml".into(),
            home: None,
            vars: Some(Default::default()),
            env_files: Default::default(),
            scope: crate::utils::repo_root::ReadScope::Workspace,
        };
        let (flavor, _) =
            detect_vendorable_npm_flavor_with(tmp.path(), || yarn_node_linker_in(tmp.path(), &env))
                .await
                .unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry, "YARN_RC_FILENAME");
    }

    /// #1100 review: a linker that still holds a literal `${` after its
    /// references expand is refused as PnP, and the refusal names it as
    /// written: it never prints the variable it expanded, from the rc file
    /// or from `YARN_NODE_LINKER`.
    #[tokio::test]
    async fn unexpandable_linker_refusal_never_prints_an_expanded_variable() {
        use crate::crawlers::pkg_managers::{yarn_node_linker_in, YarnEnv};
        let raw = "${SOCKET_PATCH_T_SECRET}${";
        for (rc, env_linker) in [
            (format!("nodeLinker: \"{raw}\"\n"), None),
            (
                "enableGlobalCache: false\n".to_string(),
                Some(raw.to_string()),
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
            touch(tmp.path(), ".yarnrc.yml", &rc).await;
            let env = YarnEnv {
                node_linker: env_linker,
                pnpm_store_folder: None,
                rc_filename: ".yarnrc.yml".into(),
                home: None,
                vars: Some([("SOCKET_PATCH_T_SECRET".to_string(), "secret".to_string())].into()),
                env_files: Default::default(),
                scope: crate::utils::repo_root::ReadScope::Workspace,
            };
            let (code, message) = detect_vendorable_npm_flavor_with(tmp.path(), || {
                yarn_node_linker_in(tmp.path(), &env)
            })
            .await
            .unwrap_err();
            assert_eq!(code, "vendor_yarn_berry_unsupported", "{rc:?}");
            assert!(!message.contains("secret"), "{rc:?}: {message}");
            assert!(message.contains(raw), "{rc:?}: {message}");
        }
    }

    /// Stage the root markers a real `pnpm install` with
    /// `node-linker=pnp` emits (layout verified against pnpm 10.28.2):
    /// the `.pnp.cjs` loader, pnpm-lock.yaml, and an installed virtual
    /// store with the per-project pnpm marker.
    async fn stage_pnpm_pnp_layout(root: &Path) {
        touch(root, ".pnp.cjs", "/* pnp */").await;
        touch(root, "pnpm-lock.yaml", PNPM_9).await;
        tokio::fs::create_dir_all(
            root.join("node_modules/.pnpm/flatted@3.3.1/node_modules/flatted"),
        )
        .await
        .unwrap();
        touch(&root.join("node_modules"), ".modules.yaml", "").await;
    }

    /// pnpm's own PnP mode (`node-linker=pnp`) writes a `.pnp.cjs` just
    /// like yarn-berry — the probe must refuse with a pnpm diagnosis and
    /// remedy, never `vendor_yarn_berry_unsupported` / "use yarn patch"
    /// (a yarn command in a pnpm repo).
    #[tokio::test]
    async fn pnpm_pnp_layout_refuses_with_pnpm_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        stage_pnpm_pnp_layout(tmp.path()).await;
        let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_pnpm_pnp_unsupported");
        assert!(detail.contains("node-linker=pnp"), "{detail}");
        assert!(detail.contains("scan --mode hosted"), "{detail}");
        assert!(!detail.contains("yarn patch"), "{detail}");
    }

    /// pnpm's PnP loader is pnpm's, not yarn's: a yarn `nodeLinker` that
    /// disowns yarn loaders (an ancestor `.yarnrc.yml`, `YARN_NODE_LINKER`)
    /// must not let a pnpm `node-linker=pnp` tree past its own refusal.
    #[tokio::test]
    async fn pnpm_pnp_layout_refuses_under_a_non_pnp_yarn_linker() {
        let tmp = tempfile::tempdir().unwrap();
        stage_pnpm_pnp_layout(tmp.path()).await;
        touch(tmp.path(), ".yarnrc.yml", "nodeLinker: node-modules\n").await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_pnpm_pnp_unsupported");
    }

    /// The pnpm-PnP carve-out stays fail-closed: a yarn.lock alongside
    /// the loader (ambiguous multi-PM tree), or a stale pnpm-lock.yaml
    /// with no installed pnpm store, keeps the yarn-berry refusal.
    #[tokio::test]
    async fn pnpm_pnp_carve_out_stays_yarn_berry_when_ambiguous() {
        // Both lockfiles present: ambiguous, yarn-berry refusal wins.
        let tmp = tempfile::tempdir().unwrap();
        stage_pnpm_pnp_layout(tmp.path()).await;
        touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_yarn_berry_unsupported");

        // Stale pnpm-lock.yaml, no installed store: no escape either.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), ".pnp.cjs", "/* pnp */").await;
        touch(tmp.path(), "pnpm-lock.yaml", PNPM_9).await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_yarn_berry_unsupported");
    }

    /// Only a `gitBranchLockfile` branch lock: pnpm's lock exists, just
    /// not under the name vendoring wires, so the refusal names the
    /// setting rather than "no lockfile — run your install first" (#556).
    #[tokio::test]
    async fn a_lone_git_branch_lock_names_the_setting() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "package.json", "{}").await;
        touch(tmp.path(), "pnpm-lock.feature.yaml", PNPM_9).await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing", "setting off: no lock");
        touch(
            tmp.path(),
            "pnpm-workspace.yaml",
            "packages:\n  - '.'\ngitBranchLockfile: true\n",
        )
        .await;
        let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_pnpm_git_branch_lockfile");
        assert!(detail.contains("pnpm-lock.feature.yaml"), "{detail}");
    }

    #[tokio::test]
    async fn bun_text_and_binary_locks_route_to_bun() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "bun.lock", "{\n  \"lockfileVersion\": 1\n}\n").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);
        assert!(warnings
            .iter()
            .all(|w| w.code == "vendor_prebuilt_downloaded"));

        // bun.lock wins over a stray bun.lockb (no warning for the sibling).
        touch(tmp.path(), "bun.lockb", "binary").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );

        // Binary-only trees reach the native parser; malformed content is
        // diagnosed there rather than mistaken for an unsupported format.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "bun.lockb", "binary").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);
        assert!(warnings
            .iter()
            .all(|w| w.code == "vendor_prebuilt_downloaded"));
    }

    #[tokio::test]
    async fn pnpm_version_sniff() {
        // Quoted (pnpm's own spelling), double-quoted, and bare all accept.
        for head in [
            "lockfileVersion: '9.0'",
            "lockfileVersion: \"9.0\"",
            "lockfileVersion: 9.0",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            touch(
                tmp.path(),
                "pnpm-lock.yaml",
                &format!("{head}\n\nsettings: {{}}\n"),
            )
            .await;
            let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, NpmLockFlavor::Pnpm, "{head}");
        }

        // Legacy grammars route to the legacy backend: pnpm 7's bare-float
        // 5.4 and pnpm 8's quoted '6.0' (their own spellings, captured).
        for head in ["lockfileVersion: 5.4", "lockfileVersion: '6.0'"] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "pnpm-lock.yaml", &format!("{head}\n")).await;
            let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, NpmLockFlavor::PnpmLegacy, "{head}");
        }

        // Pre-allowlist version (pnpm 6's 5.3): named in the error.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "pnpm-lock.yaml", "lockfileVersion: 5.3\n").await;
        let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_version_unsupported");
        assert!(detail.contains("5.3"), "{detail}");
        assert!(detail.contains("pnpm >= 9"), "{detail}");

        // No version line in the head at all.
        let tmp = tempfile::tempdir().unwrap();
        touch(
            tmp.path(),
            "pnpm-lock.yaml",
            "settings:\n  autoInstallPeers: true\n",
        )
        .await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_version_unsupported");
    }

    #[tokio::test]
    async fn yarn_sniff_separates_classic_berry_and_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_V1).await;
        let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnClassic);

        // A berry (node-modules) lock routes to the YarnBerry backend
        // (cache-zip checksum is reproducible from our tarball — berry_zip).
        // Only PnP (`.pnp.*` markers, caught earlier) stays refused.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
        let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry);

        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", "garbage: true\n").await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_version_unsupported");

        // Windows spellings sniff the same: CRLF lines, and a BOM right in
        // front of a header-less `__metadata:` / the v1 comment.
        for (lock, want) in [
            (YARN_BERRY.replace('\n', "\r\n"), NpmLockFlavor::YarnBerry),
            (
                format!("\u{feff}{}", YARN_BERRY.trim_start_matches(|c| c != '_')),
                NpmLockFlavor::YarnBerry,
            ),
            (
                format!("\u{feff}{}", YARN_V1.replace('\n', "\r\n")),
                NpmLockFlavor::YarnClassic,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "yarn.lock", &lock).await;
            let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(flavor, want, "{lock:?}");
        }
    }

    #[tokio::test]
    async fn yarn_berry_does_not_warn_about_its_own_yarn_lock() {
        // The berry backend wires yarn.lock itself — detecting berry from
        // that file must not emit a vendor_multiple_lockfiles warning
        // claiming installs driven by yarn.lock get UNPATCHED bytes.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "yarn.lock", YARN_BERRY).await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry);
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );

        // Genuinely unwired siblings still warn — exactly one, for the
        // stray package-lock.json, never for yarn.lock.
        touch(tmp.path(), "package-lock.json", "{}").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnBerry);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].detail.contains("package-lock.json"),
            "{warnings:?}"
        );
        assert!(!warnings[0].detail.contains("`yarn.lock`"), "{warnings:?}");
    }

    #[tokio::test]
    async fn npm_locks_route_to_package_lock_and_nothing_is_missing() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "package-lock.json", "{}").await;
        assert_eq!(
            detect_npm_lock_flavor(tmp.path()).await.unwrap().0,
            NpmLockFlavor::PackageLock
        );

        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "npm-shrinkwrap.json", "{}").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::PackageLock);
        assert!(warnings
            .iter()
            .all(|w| w.code == "vendor_prebuilt_downloaded"));

        // Shrinkwrap + package-lock are the same family: no self-warning.
        touch(tmp.path(), "package-lock.json", "{}").await;
        let (_, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing");
    }

    #[tokio::test]
    async fn rush_json_without_root_lock_is_no_root_lock_to_route() {
        // A Rush monorepo has no root package.json/lock pair — only
        // rush.json and its generated-workspace lock under common/config.
        // The lock probe names that; the vendor router wires Rush's own
        // locks (`pnpm_lock::rush`, where the routing is tested).
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "rush.json", r#"{"rushVersion":"5.0.0"}"#).await;
        let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(code, "vendor_rush_unsupported");
        assert!(detail.contains("common/temp"), "{detail}");
        assert!(
            detail.contains("common/config/rush/pnpm-lock.yaml"),
            "{detail}"
        );
    }

    /// The probe's Rush gate is the shared one: a directory named
    /// `rush.json` (or a dangling link) is not a Rush monorepo, so the
    /// refusal is the missing-lock one.
    #[tokio::test]
    async fn a_rush_json_directory_is_not_rush() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("rush.json")).unwrap();
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_ne!(code, "vendor_rush_unsupported");
    }

    #[tokio::test]
    async fn rush_check_fires_only_when_nothing_else_matched() {
        // A repo with rush.json AND a recognized root lock is a normal npm
        // project (some tools scaffold a stray rush.json); the flavor probe
        // matches the root lock first — the rush arm only guards the
        // otherwise-missing case.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "rush.json", r#"{"rushVersion":"5.0.0"}"#).await;
        touch(tmp.path(), "package-lock.json", "{}").await;
        let (flavor, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::PackageLock);
    }

    const VLT_V1: &str = "{\n  \"lockfileVersion\": 1,\n  \"nodes\": {},\n  \"edges\": {}\n}\n";

    #[tokio::test]
    async fn vlt_lock_sniff_accepts_v0_v1_and_refuses_every_other_shape() {
        for version in ["0", "1"] {
            let tmp = tempfile::tempdir().unwrap();
            touch(
                tmp.path(),
                "vlt-lock.json",
                &format!("{{\"lockfileVersion\":{version},\n\"nodes\":{{\"a\": [0,\"a\"]}}}}"),
            )
            .await;
            let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
            assert_eq!(
                flavor,
                NpmLockFlavor::Vlt,
                "{version}: layout is not checked here"
            );
            assert!(warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"));
        }
        for (lock, needle) in [
            ("{\"nodes\": {}}", "has no lockfileVersion (vlt ≤ 0.0.0-18)"),
            (
                "{\"lockfileVersion\": 2}",
                "lockfileVersion 2; update socket-patch if a newer vlt wrote it, otherwise \
                 restore the lock from version control",
            ),
            (
                "{\"lockfileVersion\": 1e0}",
                "lockfileVersion 1e0; update socket-patch if a newer vlt wrote it, otherwise \
                 restore the lock from version control",
            ),
            (
                "\u{feff}{\"lockfileVersion\": 1}",
                "save the file without the byte-order mark",
            ),
            (
                "{\"lockfileVersion\": 1",
                "is not a JSON object; restore it from version control",
            ),
            (
                "[1]",
                "is not a JSON object; restore it from version control",
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "vlt-lock.json", lock).await;
            touch(tmp.path(), "package-lock.json", "{}").await;
            let (code, detail) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
            assert_eq!(code, "vendor_lockfile_version_unsupported", "{lock}");
            assert!(detail.contains(needle), "{lock}: {detail}");
        }
    }

    #[tokio::test]
    async fn vlt_outranks_every_other_lock_after_pnp() {
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "vlt-lock.json", VLT_V1).await;
        touch(tmp.path(), "bun.lock", "{}").await;
        touch(tmp.path(), "bun.lockb", "binary").await;
        touch(tmp.path(), "pnpm-lock.yaml", PNPM_9).await;
        touch(tmp.path(), "yarn.lock", YARN_V1).await;
        touch(tmp.path(), "package-lock.json", "{}").await;
        touch(tmp.path(), "npm-shrinkwrap.json", "{}").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::Vlt);
        let mut named: Vec<&str> = warnings
            .iter()
            .map(|w| {
                assert_eq!(w.code, "vendor_multiple_lockfiles");
                assert!(w.detail.contains("vlt vendor backend"), "{}", w.detail);
                w.detail.split('`').nth(1).unwrap()
            })
            .collect();
        named.sort_unstable();
        assert_eq!(
            named,
            [
                "bun.lock",
                "bun.lockb",
                "npm-shrinkwrap.json",
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock"
            ]
        );

        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), ".pnp.cjs", "/* pnp */").await;
        touch(tmp.path(), "vlt-lock.json", VLT_V1).await;
        let (code, _) = detect_npm_lock_flavor(tmp.path()).await.unwrap_err();
        assert_eq!(
            code, "vendor_yarn_berry_unsupported",
            "PnP is still refused first"
        );
    }

    #[tokio::test]
    async fn flavor_change_to_or_from_vlt_refuses_before_any_write() {
        let (tmp, record) = npm_project().await;
        let mut state = super::super::state::VendorState::new();
        state.entries.insert(
            "pkg:npm/left-pad@1.3.0".into(),
            probe_entry(Some("package-lock")),
        );
        super::super::state::save_state(tmp.path(), &state)
            .await
            .unwrap();
        touch(tmp.path(), "vlt-lock.json", VLT_V1).await;
        let lock_before = tokio::fs::read(tmp.path().join("vlt-lock.json"))
            .await
            .unwrap();
        let VendorOutcome::Refused { code, detail } = vendor_any(tmp.path(), &record).await else {
            panic!("expected the flavor guard");
        };
        assert_eq!(code, "vendor_flavor_changed");
        assert!(
            detail.contains("`package-lock`") && detail.contains("`vlt`"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read(tmp.path().join("vlt-lock.json"))
                .await
                .unwrap(),
            lock_before
        );
        assert!(!tmp
            .path()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());

        // vlt → package-lock refuses the same way.
        tokio::fs::remove_file(tmp.path().join("vlt-lock.json"))
            .await
            .unwrap();
        state
            .entries
            .insert("pkg:npm/left-pad@1.3.0".into(), probe_entry(Some("vlt")));
        super::super::state::save_state(tmp.path(), &state)
            .await
            .unwrap();
        let VendorOutcome::Refused { code, .. } = vendor_any(tmp.path(), &record).await else {
            panic!("expected the flavor guard");
        };
        assert_eq!(code, "vendor_flavor_changed");

        // Switches between the other flavors are not this guard's to judge.
        state.entries.insert(
            "pkg:npm/left-pad@1.3.0".into(),
            probe_entry(Some("yarn-classic")),
        );
        super::super::state::save_state(tmp.path(), &state)
            .await
            .unwrap();
        let outcome = vendor_any(tmp.path(), &record).await;
        assert!(matches!(outcome, VendorOutcome::Done { .. }), "{outcome:?}");
    }

    #[tokio::test]
    async fn precedence_and_multiple_lockfile_warnings() {
        // bun.lock beats pnpm beats yarn beats package-lock; every unwired
        // lockfile gets its own loud warning.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "bun.lock", "{}").await;
        touch(tmp.path(), "pnpm-lock.yaml", PNPM_9).await;
        touch(tmp.path(), "yarn.lock", YARN_V1).await;
        touch(tmp.path(), "package-lock.json", "{}").await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::Bun);
        let named: Vec<&str> = warnings.iter().map(|w| w.detail.as_str()).collect();
        assert_eq!(warnings.len(), 3, "{named:?}");
        assert!(warnings
            .iter()
            .all(|w| w.code == "vendor_multiple_lockfiles"));
        for file in ["pnpm-lock.yaml", "yarn.lock", "package-lock.json"] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.detail.contains(file) && w.detail.contains("UNPATCHED")),
                "missing loud warning for {file}: {named:?}"
            );
        }

        // yarn.lock outranks package-lock.json (yarn classic projects often
        // carry an npm-generated stray): yarn classic wins, npm lock warned.
        let tmp = tempfile::tempdir().unwrap();
        touch(tmp.path(), "package-lock.json", "{}").await;
        touch(tmp.path(), "yarn.lock", YARN_V1).await;
        let (flavor, warnings) = detect_npm_lock_flavor(tmp.path()).await.unwrap();
        assert_eq!(flavor, NpmLockFlavor::YarnClassic);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].detail.contains("package-lock.json"),
            "{warnings:?}"
        );
    }

    /// Build a vendorable npm project (installed package, v3 package-lock,
    /// patched blob + record) and return `(tempdir, record)`.
    async fn npm_project() -> (tempfile::TempDir, crate::manifest::schema::PatchRecord) {
        const ORIG: &[u8] = b"module.exports = () => 'orig';\n";
        const PATCHED: &[u8] = b"module.exports = () => 'patched';\n";
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pkg = root.join("node_modules/left-pad");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        touch(
            &pkg,
            "package.json",
            r#"{"name":"left-pad","version":"1.3.0"}"#,
        )
        .await;
        tokio::fs::write(pkg.join("index.js"), ORIG).await.unwrap();
        touch(
            root,
            "package-lock.json",
            &serde_json::to_string_pretty(&serde_json::json!({
                "name": "fixture", "version": "1.0.0", "lockfileVersion": 3,
                "packages": {
                    "": { "name": "fixture", "version": "1.0.0" },
                    "node_modules/left-pad": {
                        "version": "1.3.0",
                        "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                        "integrity": "sha512-orig=="
                    }
                }
            }))
            .unwrap(),
        )
        .await;
        let blobs = root.join(".socket/blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        let after_hash = compute_git_sha256_from_bytes(PATCHED);
        tokio::fs::write(blobs.join(&after_hash), PATCHED)
            .await
            .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(ORIG),
                after_hash,
                mode: None,
            },
        );
        let record = crate::manifest::schema::PatchRecord {
            uuid: UUID.to_string(),
            exported_at: String::new(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (tmp, record)
    }

    async fn vendor_any(
        root: &Path,
        record: &crate::manifest::schema::PatchRecord,
    ) -> VendorOutcome {
        let blobs = root.join(".socket/blobs");
        let sources = crate::patch::apply::PatchSources::blobs_only(&blobs);
        crate::vendor::test_support::vendor_npm_any(
            "pkg:npm/left-pad@1.3.0",
            &root.join("node_modules/left-pad"),
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await
    }

    /// The PackageLock arm: the router runs the npm_lock backend and stamps
    /// the ledger entry's flavor. (Every OTHER known lockfile outranks
    /// package-lock in the decision table, so the PackageLock arm never
    /// carries probe warnings; the merge matters for the other arms.)
    #[tokio::test]
    async fn package_lock_arm_stamps_flavor_on_the_ledger_entry() {
        let (tmp, record) = npm_project().await;

        let outcome = vendor_any(tmp.path(), &record).await;
        let VendorOutcome::Done {
            result,
            entry,
            warnings,
        } = outcome
        else {
            panic!("expected Done, got {outcome:?}");
        };
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        let entry = entry.expect("success carries a ledger entry");
        assert_eq!(entry.flavor.as_deref(), Some("package-lock"));
        // The lock really was wired (the backend ran).
        let lock = tokio::fs::read_to_string(tmp.path().join("package-lock.json"))
            .await
            .unwrap();
        assert!(lock.contains(&format!(
            "file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
        )));
    }

    /// REGRESSION (#406): `deno install` installs a `package.json`
    /// project's npm deps from `deno.lock` and never reads the lock the
    /// vendoring rewired, so a vendored `name@version` that deno.lock also
    /// locks is SAID (`vendor_npm_deno_lock`), on the in-sync re-run too;
    /// the lock is still wired. Another version in deno.lock says nothing.
    #[tokio::test]
    async fn a_deno_lock_of_the_vendored_version_is_said() {
        for (key, expect) in [
            ("left-pad@1.3.0", true),
            ("left-pad@1.3.0_react@18.2.0", true),
            ("left-pad@1.2.0", false),
        ] {
            let (tmp, record) = npm_project().await;
            touch(
                tmp.path(),
                "deno.lock",
                &format!(r#"{{"version":"5","npm":{{"{key}":{{"integrity":"sha512-X=="}}}}}}"#),
            )
            .await;
            for run in ["first", "re-run"] {
                let outcome = vendor_any(tmp.path(), &record).await;
                let VendorOutcome::Done {
                    result, warnings, ..
                } = outcome
                else {
                    panic!("expected Done, got {outcome:?}");
                };
                assert!(result.success, "{:?}", result.error);
                let found: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == DENO_LOCK_WARNING)
                    .collect();
                assert_eq!(
                    found.len(),
                    usize::from(expect),
                    "{key} {run}: {warnings:?}"
                );
                if let Some(w) = found.first() {
                    assert!(
                        w.detail.starts_with("left-pad@1.3.0 is vendored"),
                        "{}",
                        w.detail
                    );
                    assert!(w.detail.contains("deno install"), "{}", w.detail);
                }
            }
            let lock = tokio::fs::read_to_string(tmp.path().join("package-lock.json"))
                .await
                .unwrap();
            assert!(lock.contains(&format!(
                "file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"
            )));
            assert!(tokio::fs::read_to_string(tmp.path().join("deno.lock"))
                .await
                .unwrap()
                .contains(key));
        }
    }

    /// #969: a project `.npmrc` whose `allow-file` refuses the vendored
    /// `file:` tarball (here `root`, and the root manifest does not declare
    /// left-pad) still vendors, but the run SAYS every install will fail
    /// EALLOWFILE, and `vendor --check` fails the entry; lifting the setting
    /// clears both.
    #[tokio::test]
    async fn package_lock_arm_warns_and_check_fails_when_allow_file_refuses() {
        let (tmp, record) = npm_project().await;
        touch(tmp.path(), ".npmrc", "allow-file=root\n").await;

        let outcome = vendor_any(tmp.path(), &record).await;
        let VendorOutcome::Done {
            result,
            entry,
            warnings,
        } = outcome
        else {
            panic!("expected Done, got {outcome:?}");
        };
        assert!(result.success, "{:?}", result.error);
        let warning = warnings
            .iter()
            .find(|w| w.code == npm_lock::ALLOW_FILE_WARNING)
            .unwrap_or_else(|| panic!("no allow-file advisory: {warnings:?}"));
        assert!(warning.detail.contains("EALLOWFILE"), "{warning:?}");
        assert!(
            warning
                .detail
                .contains("package-lock.json `node_modules/left-pad`"),
            "{warning:?}"
        );
        let entry = entry.expect("success carries a ledger entry");
        let err = check_npm_wiring(&entry, tmp.path())
            .await
            .expect_err("vendor --check must flag the refused wiring");
        assert!(err.contains("allow-file"), "{err}");

        touch(tmp.path(), ".npmrc", "allow-file=all\n").await;
        assert_eq!(check_npm_wiring(&entry, tmp.path()).await, Ok(()));
    }

    /// #1094: a workspace member's own package-lock.json is a lock npm never
    /// reads (members install from the workspace root's lock), so vendoring
    /// into it would wire nothing. The member is refused as it is without
    /// the stray lock, and nothing is written.
    #[tokio::test]
    async fn npm_member_with_stray_lock_is_refused() {
        let (tmp, record) = npm_project().await;
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/a");
        tokio::fs::create_dir_all(member.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::rename(tmp.path(), &member).await.unwrap();
        touch(
            ws.path(),
            "package.json",
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .await;
        touch(ws.path(), "package-lock.json", "{}").await;
        let lock_before = tokio::fs::read(member.join("package-lock.json"))
            .await
            .unwrap();

        // The hosted→vendored takeover preflight raises the same refusal
        // first, so a leftover hosted pin is never restored only to be
        // refused (Bugbot on #1095).
        let preflight = crate::vendor::npm_lock_vendor_preflight(&member)
            .await
            .expect("the takeover preflight refuses the member");

        let outcome = vendor_any(&member, &record).await;
        let VendorOutcome::Refused { code, detail } = outcome else {
            panic!("expected Refused, got {outcome:?}");
        };
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(
            detail.contains("workspace") && detail.contains("ignores"),
            "{detail}"
        );
        assert!(!detail.contains("delete"), "{detail}");
        assert_eq!(preflight, (code, detail));
        assert!(!member.join(".socket/vendor").exists());
        assert_eq!(
            tokio::fs::read(member.join("package-lock.json"))
                .await
                .unwrap(),
            lock_before
        );
    }

    /// #2974: yarn 1 installs a `package.json` workspace member from the
    /// workspace root and never reads a classic `yarn.lock` inside the
    /// member, whether or not the root holds a lock yet. Vendoring into
    /// that lock would wire nothing and report the package patched, so the
    /// member is refused as the npm, Bun and vlt ones are, by the engine
    /// and by the pre-download refusals alike, and nothing is written.
    ///
    /// A lock some yarn install still reads is vendored as before: a
    /// directory the nearest `workspaces` does not list, one with
    /// `workspaces` of its own, one that yarn started in the directory
    /// does not trace to the root (a `!` exclusion, a pattern spelled with
    /// `./` or a trailing `/`), all checked on yarn 1.22.22, and one below
    /// a root whose `yarn.lock` is a berry lock.
    #[tokio::test]
    async fn yarn_classic_member_with_unread_lock_is_refused() {
        const CLASSIC: &str = "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
            # yarn lockfile v1\n\n\nleft-pad@^1.3.0:\n  version \"1.3.0\"\n  \
            resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\"\n  \
            integrity sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\n";
        // (the root's `workspaces`, the member's own, a root lock, refused)
        for (workspaces, own, root_lock, refused) in [
            (r#"["packages/*"]"#, None, true, true),
            (r#"["packages/*"]"#, None, false, true),
            (r#"{"packages":["packages/a"]}"#, None, true, true),
            (r#"["apps/*","packages/a"]"#, None, true, true),
            (r#"["apps/*"]"#, None, true, false),
            (r#"["packages/*"]"#, Some("[]"), true, false),
            (r#"["packages/*"]"#, Some(r#"["sub/*"]"#), true, false),
            (r#"["packages/*","!packages/a"]"#, None, true, false),
            (r#"["./packages/*"]"#, None, true, false),
            (r#"["packages/a/"]"#, None, true, false),
        ] {
            let case = format!("workspaces {workspaces}, own {own:?}, root lock {root_lock}");
            let (tmp, record) = npm_project().await;
            let ws = tempfile::tempdir().unwrap();
            let member = ws.path().join("packages/a");
            tokio::fs::create_dir_all(member.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::rename(tmp.path(), &member).await.unwrap();
            tokio::fs::remove_file(member.join("package-lock.json"))
                .await
                .unwrap();
            let own = own.map_or(String::new(), |list| format!(r#","workspaces":{list}"#));
            touch(
                &member,
                "package.json",
                &format!(
                    r#"{{"name":"a","version":"1.0.0","dependencies":{{"left-pad":"^1.3.0"}}{own}}}"#
                ),
            )
            .await;
            touch(&member, "yarn.lock", CLASSIC).await;
            touch(
                ws.path(),
                "package.json",
                &format!(r#"{{"name":"root","private":true,"workspaces":{workspaces}}}"#),
            )
            .await;
            if root_lock {
                touch(ws.path(), "yarn.lock", CLASSIC).await;
            }

            let preflight = yarn_classic_member_preflight(&member).await;
            let outcome = vendor_any(&member, &record).await;
            if !refused {
                assert_eq!(preflight, None, "{case}");
                assert!(
                    matches!(outcome, VendorOutcome::Done { .. }),
                    "{case}: {outcome:?}"
                );
                continue;
            }
            let VendorOutcome::Refused { code, detail } = outcome else {
                panic!("{case}: expected Refused, got {outcome:?}");
            };
            assert_eq!(code, "vendor_lockfile_missing", "{case}");
            assert!(
                detail.contains("yarn workspace")
                    && detail.contains("ignores its own")
                    && detail.contains("vendor from")
                    && detail.ends_with("(the workspace root)"),
                "{case}: {detail}"
            );
            assert_eq!(preflight, Some((code, detail)), "{case}");
            assert!(!member.join(".socket/vendor").exists(), "{case}");
            assert_eq!(
                tokio::fs::read_to_string(member.join("yarn.lock"))
                    .await
                    .unwrap(),
                CLASSIC,
                "{case}"
            );

            // Below a berry root the member's classic lock is a project
            // of its own to yarn berry.
            touch(ws.path(), "yarn.lock", YARN_BERRY).await;
            assert_eq!(yarn_classic_member_preflight(&member).await, None, "{case}");

            // Beside a lock pnpm reads, the classic lock is not the one
            // vendoring rewrites, and pnpm ignores `package.json`
            // workspaces: the yarn rule stays out of the way.
            touch(&member, "pnpm-lock.yaml", PNPM_9).await;
            assert_eq!(yarn_classic_member_preflight(&member).await, None, "{case}");
            let outcome = vendor_any(&member, &record).await;
            assert!(
                !matches!(&outcome, VendorOutcome::Refused { detail, .. }
                    if detail.contains("yarn workspace")),
                "{case}: {outcome:?}"
            );
        }
    }

    /// #1101 (Bun), #1134 / #1542 (vlt): a workspace member's own `bun.lock`,
    /// `bun.lockb` or `vlt-lock.json` is a lock its manager never reads
    /// (members install from the workspace root's lock), so vendoring into
    /// it would wire nothing. The engine and the hosted→vendored takeover
    /// preflights refuse the member as they do without the stray lock, and
    /// nothing is written.
    #[tokio::test]
    async fn bun_and_vlt_members_with_stray_lock_are_refused() {
        const BUN_TEXT: &str = "{\n  \"lockfileVersion\": 1\n}\n";
        const VLT_TEXT: &str = r#"{"lockfileVersion":1,"options":{},"nodes":{},"edges":{}}"#;
        const VLT_PNPM_WORKSPACE_TEXT: &str = r#"{"lockfileVersion":1,"options":{},"nodes":{},"edges":{"workspace~packages+a left-pad":"prod 1.3.0 ~npm~left-pad@1.3.0"}}"#;
        let pj_workspace = r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#;
        for (member_lock, member_text, root_files) in [
            (
                "bun.lock",
                BUN_TEXT,
                vec![("package.json", pj_workspace), ("bun.lock", BUN_TEXT)],
            ),
            (
                "bun.lockb",
                "binary",
                vec![("package.json", pj_workspace), ("bun.lock", BUN_TEXT)],
            ),
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("vlt.json", r#"{"workspaces":"packages/*"}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            // #1542: vlt lists members through extglobs too.
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("vlt.json", r#"{"workspaces":["packages/+(a|b)"]}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("vlt.json", r#"{"workspaces":["packages/@(a|b)"]}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            // #1564: vlt 1.4 reads `pnpm-workspace.yaml` `packages:` when
            // neither `vlt.json` nor `package.json` declares `workspaces`;
            // the root lock's member edge shows vlt 1.4 installed it.
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("package.json", r#"{"name":"root","private":true}"#),
                    ("vlt.json", r#"{"registries":{}}"#),
                    ("pnpm-workspace.yaml", "packages:\n  - \"packages/*\"\n"),
                    ("vlt-lock.json", VLT_PNPM_WORKSPACE_TEXT),
                ],
            ),
            // #1584: vlt's project root is the nearest ancestor `vlt.json`,
            // so a directory below one that no `workspaces` field lists is
            // installed from the root as well, as is a member a `..` glob
            // lists, and the vlt 1.3.8 `pnpm-workspace.yaml` directory.
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("package.json", r#"{"name":"root","private":true}"#),
                    ("vlt.json", r#"{"registries":{}}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("vlt.json", r#"{"workspaces":["other/../packages/*"]}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("package.json", r#"{"name":"root","private":true}"#),
                    ("pnpm-workspace.yaml", "packages:\n  - \"packages/*\"\n"),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
            // Without any `vlt.json`, vlt's root is the outermost directory
            // holding a `package.json`.
            (
                "vlt-lock.json",
                VLT_TEXT,
                vec![
                    ("package.json", r#"{"name":"root","private":true}"#),
                    ("vlt-lock.json", VLT_TEXT),
                ],
            ),
        ] {
            let (tmp, record) = npm_project().await;
            tokio::fs::remove_file(tmp.path().join("package-lock.json"))
                .await
                .unwrap();
            touch(tmp.path(), member_lock, member_text).await;
            let ws = tempfile::tempdir().unwrap();
            let member = ws.path().join("packages/a");
            tokio::fs::create_dir_all(member.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::rename(tmp.path(), &member).await.unwrap();
            for (rel, text) in &root_files {
                touch(ws.path(), rel, text).await;
            }
            let lock_before = tokio::fs::read(member.join(member_lock)).await.unwrap();

            let preflight = if member_lock == "vlt-lock.json" {
                crate::vendor::vlt_lock::vlt_vendor_preflight(
                    &member,
                    "pkg:npm/left-pad@1.3.0",
                    UUID,
                )
                .await
                .expect_err("the vlt takeover preflight refuses the member")
            } else {
                crate::vendor::bun_lock::preflight_vendor(&member)
                    .await
                    .expect_err("the Bun takeover preflight refuses the member")
            };

            let outcome = vendor_any(&member, &record).await;
            let VendorOutcome::Refused { code, detail } = outcome else {
                panic!("{member_lock}: expected Refused, got {outcome:?}");
            };
            assert_eq!(code, "vendor_lockfile_missing", "{member_lock}");
            assert!(
                (detail.contains("workspace") || detail.contains("vlt project"))
                    && detail.contains("ignores")
                    && detail.contains(member_lock),
                "{member_lock}: {detail}"
            );
            assert_eq!(preflight, (code, detail), "{member_lock}");
            assert!(!member.join(".socket/vendor").exists(), "{member_lock}");
            assert_eq!(
                tokio::fs::read(member.join(member_lock)).await.unwrap(),
                lock_before,
                "{member_lock}"
            );
        }
    }

    /// A yarn.lock ROUTES to the yarn-classic backend. With a header-only
    /// lock that has no matching block, the backend's own `vendor_lock_entry_not_found`
    /// proves the dispatch reached it — and nothing is written.
    #[tokio::test]
    async fn yarn_lock_routes_to_the_backend_not_the_old_gate() {
        let (tmp, record) = npm_project().await;
        tokio::fs::remove_file(tmp.path().join("package-lock.json"))
            .await
            .unwrap();
        touch(tmp.path(), "yarn.lock", YARN_V1).await;

        let outcome = vendor_any(tmp.path(), &record).await;
        let VendorOutcome::Refused { code, .. } = outcome else {
            panic!("expected the backend's Refused, got {outcome:?}");
        };
        assert_eq!(
            code, "vendor_lock_entry_not_found",
            "yarn.lock must reach the yarn-classic backend, not the removed gate"
        );
        assert_ne!(code, "vendor_pkg_manager_unsupported");
        assert!(
            !tmp.path().join(".socket/vendor").exists(),
            "refusal writes nothing"
        );
    }

    /// The router's documented contract: backend format errors and probe
    /// refusals (unsupported versions, missing locks) surface VERBATIM through
    /// `vendor_npm_any` — same code, same detail, nothing remapped — and a
    /// refusal writes nothing. (The bare `bun.lockb` case is a backend
    /// format error from the native parser after a successful probe; the
    /// missing-lock case exercises the probe-refusal arm itself.)
    #[tokio::test]
    async fn router_surfaces_probe_refusals_verbatim() {
        let (tmp, record) = npm_project().await;
        tokio::fs::remove_file(tmp.path().join("package-lock.json"))
            .await
            .unwrap();
        touch(tmp.path(), "bun.lockb", "binary").await;

        let outcome = vendor_any(tmp.path(), &record).await;
        let VendorOutcome::Refused { code, detail } = outcome else {
            panic!("expected the probe's Refused, got {outcome:?}");
        };
        assert_eq!(code, "vendor_bun_lockb_invalid");
        assert!(
            detail.contains("bun.lockb"),
            "the probe's remedy must surface unremapped: {detail}"
        );
        assert!(
            !tmp.path().join(".socket/vendor").exists(),
            "a probe refusal writes nothing"
        );

        // No lockfile at all: the missing-lock refusal surfaces the same way.
        tokio::fs::remove_file(tmp.path().join("bun.lockb"))
            .await
            .unwrap();
        let outcome = vendor_any(tmp.path(), &record).await;
        let VendorOutcome::Refused { code, detail } = outcome else {
            panic!("expected the probe's Refused, got {outcome:?}");
        };
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(
            detail.contains(&tmp.path().display().to_string()),
            "the probe's root-naming detail must surface unremapped: {detail}"
        );
        assert!(!tmp.path().join(".socket/vendor").exists());
    }

    #[tokio::test]
    async fn revert_routes_by_flavor_and_fails_closed_on_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let mut entry = probe_entry(Some("future-pm"));

        // A flavor this build has no backend for: fail closed, name it.
        let outcome = revert_npm_any(&entry, tmp.path(), false).await;
        assert!(!outcome.success);
        assert!(outcome.error.as_deref().unwrap().contains("future-pm"));

        assert!(!npm_flavor_is_known(Some("future-pm")));
        assert!(npm_flavor_is_known(Some("vlt")));

        // Every known flavor routes to its backend; with no wiring records and
        // nothing on disk each reverts trivially (None = a pre-flavor ledger).
        for flavor in [
            None,
            Some("package-lock".to_string()),
            Some("yarn-classic".to_string()),
            Some("yarn-berry".to_string()),
            Some("pnpm".to_string()),
            Some("pnpm-legacy".to_string()),
            Some("bun".to_string()),
            Some("vlt".to_string()),
        ] {
            assert!(npm_flavor_is_known(flavor.as_deref()), "{flavor:?}");
            entry.flavor = flavor.clone();
            let outcome = revert_npm_any(&entry, tmp.path(), false).await;
            assert!(outcome.success, "flavor {flavor:?}: {:?}", outcome.error);
        }
    }

    /// One minimal npm vendor entry stamped with the given flavor.
    /// The prune GC's in-use verdict for `entry`
    /// ([`crate::vex::discover::Discovery::vendor_entry_in_use`]).
    async fn in_use(entry: &VendorEntry, root: &Path) -> Option<bool> {
        crate::vex::discover::discover_patched_refs(root)
            .await
            .vendor_entry_in_use(root, entry)
            .await
    }

    fn probe_entry(flavor: Option<&str>) -> VendorEntry {
        VendorEntry {
            flavor: flavor.map(str::to_string),
            ..VendorEntry::new(
                "npm".into(),
                "pkg:npm/left-pad@1.3.0".into(),
                UUID.into(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
                    sha256: String::new(),
                    size: None,
                    platform_locked: None,
                    file_inventory: None,
                },
                Vec::new(),
            )
        }
    }

    /// The textual flavors: a resolution pointing at the uuid dir means in
    /// use; a clean lock means unused; a missing lock or unknown flavor
    /// cannot be determined (keep, fail-safe).
    #[tokio::test]
    async fn vendored_entry_in_use_textual_flavors() {
        let entry = probe_entry(Some("package-lock"));

        // Missing lock: undeterminable.
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, None);

        // Lock resolves to our artifact: in use.
        touch(
            tmp.path(),
            "package-lock.json",
            &format!(
                "{{\"packages\":{{\"node_modules/left-pad\":{{\"version\":\"1.3.0\",\"resolved\":\"file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz\"}}}}}}"
            ),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));

        // Dep removed + re-locked (no reference left): unused.
        touch(tmp.path(), "package-lock.json", "{\"packages\":{}}").await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));

        // A mention in either npm lock counts (npm <= 11 installs from the
        // shrinkwrap, npm 12 from package-lock.json).
        touch(
            tmp.path(),
            "npm-shrinkwrap.json",
            &format!(
                "{{\"packages\":{{\"node_modules/left-pad\":{{\"version\":\"1.3.0\",\"resolved\":\"file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz\"}}}}}}"
            ),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));

        // yarn flavors probe yarn.lock.
        let entry = probe_entry(Some("yarn-classic"));
        let tmp = tempfile::tempdir().unwrap();
        touch(
            tmp.path(),
            "yarn.lock",
            &format!("left-pad@1.3.0:\n  version \"1.3.0\"\n  resolved \"file:./.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz#abc\"\n"),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));
        touch(tmp.path(), "yarn.lock", "# yarn lockfile v1\n").await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));

        // The verdict reads every lock discovery reads, whatever flavor the
        // entry recorded: a lock that wires nothing proves it unused.
        let entry = probe_entry(Some("future-pm"));
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));

        // vlt is structural: only a `file` node under the uuid dir counts,
        // never a mention in an edge spec or another node's slot.
        let mut entry = probe_entry(Some("vlt"));
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, None);
        let rel = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0/node_modules/left-pad");
        entry.artifact.path = rel.clone();
        let file_id =
            format!("file~.socket+vendor+npm+{UUID}+left-pad-1.3.0+node__modules+left-pad");
        touch(
            tmp.path(),
            "vlt-lock.json",
            &format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n    \"{file_id}\": [0,\"left-pad\",null,\"{rel}\"]\n  }},\n  \"edges\": {{}}\n}}\n"
            ),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));
        touch(
            tmp.path(),
            "vlt-lock.json",
            &format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n    \"~npm~x@1.0.0\": [0,\"x\",null,\"{rel}\"]\n  }},\n  \"edges\": {{\n    \"file~_d x\": \"prod file:./{rel} ~npm~x@1.0.0\"\n  }}\n}}\n"
            ),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));
        touch(tmp.path(), "vlt-lock.json", "\u{feff}{}").await;
        assert_eq!(in_use(&entry, tmp.path()).await, None);
    }

    /// Attestation drops a vendored ref it cannot attribute to the one copy
    /// the install uses (`DIAG_REF_UNATTRIBUTABLE`), but the package manager
    /// may still install the artifact: the GC verdict must keep the entry.
    /// Each lock here still routes `node_modules/left-pad` through the
    /// vendored tarball while another entry of the SAME lock installs an
    /// unpatched copy.
    #[tokio::test]
    async fn unattributable_wiring_stays_in_use() {
        let vendored = format!("file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let registry = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let cases = [
            (
                "lockfileVersion 2 whose legacy `dependencies` mirror resolves to the registry",
                serde_json::json!({
                    "lockfileVersion": 2,
                    "packages": {
                        "": {"dependencies": {"left-pad": "1.3.0"}},
                        "node_modules/left-pad": {"version": "1.3.0", "resolved": vendored},
                    },
                    "dependencies": {
                        "left-pad": {"version": "1.3.0", "resolved": registry},
                    },
                }),
            ),
            (
                "lockfileVersion 3 with a nested git copy of the same version",
                serde_json::json!({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"left-pad": "1.3.0", "foo": "1.0.0"}},
                        "node_modules/left-pad": {"version": "1.3.0", "resolved": vendored},
                        "node_modules/foo": {
                            "version": "1.0.0",
                            "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
                            "dependencies": {"left-pad": "github:x/left-pad#abc"},
                        },
                        "node_modules/foo/node_modules/left-pad": {
                            "version": "1.3.0",
                            "resolved": "git+ssh://git@github.com/x/left-pad.git#abc",
                        },
                    },
                }),
            ),
        ];
        let entry = probe_entry(Some("package-lock"));
        for (label, lock) in cases {
            let tmp = tempfile::tempdir().unwrap();
            touch(tmp.path(), "package-lock.json", &lock.to_string()).await;
            let discovery = crate::vex::discover::discover_patched_refs(tmp.path()).await;
            assert!(
                discovery.refs.is_empty()
                    && discovery
                        .diagnostics
                        .iter()
                        .any(|d| d.code == crate::vex::discover::DIAG_REF_UNATTRIBUTABLE),
                "{label}: the wiring must be dropped as unattributable: {:?}",
                discovery.diagnostics
            );
            assert_eq!(in_use(&entry, tmp.path()).await, Some(true), "{label}");
        }

        // vlt: the vendored node beside another registry instance of the
        // same version.
        let mut entry = probe_entry(Some("vlt"));
        let rel = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0/node_modules/left-pad");
        entry.artifact.path = rel.clone();
        let file_id =
            format!("file~.socket+vendor+npm+{UUID}+left-pad-1.3.0+node__modules+left-pad");
        let tmp = tempfile::tempdir().unwrap();
        touch(
            tmp.path(),
            "vlt-lock.json",
            &format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"nodes\": {{\n    \"{file_id}\": [0,\"left-pad\",null,\"{rel}\"],\n    \"~npm~left-pad@1.3.0\": [0,\"left-pad\",\"sha512-UPSTREAM==\",null]\n  }},\n  \"edges\": {{}}\n}}\n"
            ),
        )
        .await;
        assert_eq!(
            in_use(&entry, tmp.path()).await,
            Some(true),
            "vlt other instance"
        );
    }

    #[tokio::test]
    async fn binary_bun_in_use_ignores_old_pool_strings_and_obeys_text_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = include_bytes!("../../tests/fixtures/bun-lockb/1.1.45/bun.lockb");
        let mut lock = super::super::bun_lockb::BunLockb::parse(bytes).unwrap();
        let package = lock
            .packages()
            .unwrap()
            .into_iter()
            .find(|package| package.name == "minimist")
            .unwrap();
        let mut entry = probe_entry(Some("bun"));
        let target = format!(".socket/vendor/npm/{UUID}/minimist-1.2.2.tgz");
        entry.base_purl = "pkg:npm/minimist@1.2.2".into();
        entry.artifact.path = target.clone();
        let sri = format!("sha512-{}", "A".repeat(86) + "==");
        lock.set_package(package.id, &target, &sri).unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
            .await
            .unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));
        assert!(
            bun_lock::wired_instances_all_ours(tmp.path(), "pkg:npm/minimist@1.2.2")
                .await
                .unwrap()
        );
        assert!(
            !bun_lock::wired_instances_all_ours(tmp.path(), "pkg:npm/minimist@9.9.9")
                .await
                .unwrap()
        );

        lock.set_package(
            package.id,
            "https://registry.example/minimist-1.2.2.tgz",
            &sri,
        )
        .unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
            .await
            .unwrap();
        assert_eq!(
            in_use(&entry, tmp.path()).await,
            Some(false),
            "old string-pool references do not prevent garbage collection"
        );
        assert!(
            !bun_lock::wired_instances_all_ours(tmp.path(), "pkg:npm/minimist@1.2.2")
                .await
                .unwrap()
        );

        lock.set_package(package.id, &target, &sri).unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
            .await
            .unwrap();
        touch(
            tmp.path(),
            "bun.lock",
            "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"app\",\n    },\n  },\n  \"packages\": {\n    \"minimist\": [\"minimist@1.2.8\", \"\", {}, \"sha512-AAAA==\"],\n  }\n}\n",
        )
        .await;
        assert_eq!(
            in_use(&entry, tmp.path()).await,
            Some(false),
            "text wins even when binary still references the artifact"
        );
        tokio::fs::remove_file(tmp.path().join("bun.lock"))
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), b"invalid")
            .await
            .unwrap();
        assert_eq!(
            in_use(&entry, tmp.path()).await,
            None,
            "malformed means unknown, never garbage collect"
        );
    }

    /// REGRESSION (#735): a dangling `bun.lock` link is absent to Bun,
    /// which installs from `bun.lockb`, so the GC probe resolves through
    /// the binary lock instead of reading the link and never deciding.
    #[cfg(unix)]
    #[tokio::test]
    async fn binary_bun_in_use_sees_through_a_dangling_text_lock_link() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = include_bytes!("../../tests/fixtures/bun-lockb/1.3.14/bun.lockb");
        let mut lock = super::super::bun_lockb::BunLockb::parse(bytes).unwrap();
        let package = lock
            .packages()
            .unwrap()
            .into_iter()
            .find(|package| package.name == "minimist")
            .unwrap();
        let mut entry = probe_entry(Some("bun"));
        let target = format!(".socket/vendor/npm/{UUID}/minimist-1.2.2.tgz");
        entry.base_purl = "pkg:npm/minimist@1.2.2".into();
        entry.artifact.path = target.clone();
        let sri = format!("sha512-{}", "A".repeat(86) + "==");
        lock.set_package(package.id, &target, &sri).unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
            .await
            .unwrap();
        std::os::unix::fs::symlink("missing-target", tmp.path().join("bun.lock")).unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));

        lock.set_package(
            package.id,
            "https://registry.example/minimist-1.2.2.tgz",
            &sri,
        )
        .unwrap();
        tokio::fs::write(tmp.path().join("bun.lockb"), lock.bytes())
            .await
            .unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));
    }

    /// An entry stamped `flavor="pnpm-legacy"` must dispatch to the legacy
    /// backend's structural packages-key probe — not fall into the
    /// unknown-flavor `Some(_) => None` arm (a typo'd match string would
    /// silently make scan's GC keep every legacy entry forever). Only the
    /// legacy backend can return `Some(..)` here: the lock is a 5.4 grammar
    /// the textual flavors never probe.
    #[tokio::test]
    async fn vendored_entry_in_use_routes_pnpm_legacy_to_the_legacy_backend() {
        let entry = probe_entry(Some("pnpm-legacy"));

        // Missing lock: undeterminable.
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(in_use(&entry, tmp.path()).await, None);

        // A legacy-grammar lock whose packages section keys our artifact:
        // in use — only the legacy backend's structural probe says so.
        touch(
            tmp.path(),
            "pnpm-lock.yaml",
            &format!(
                "lockfileVersion: 5.4\n\npackages:\n\n  \
                 file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:\n    \
                 resolution: {{tarball: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz}}\n    \
                 name: left-pad\n    version: 1.3.0\n    dev: false\n"
            ),
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(true));

        // Dep removed + re-locked (no packages key references the artifact):
        // provably unused.
        touch(
            tmp.path(),
            "pnpm-lock.yaml",
            "lockfileVersion: 5.4\n\npackages:\n\n  file:consumer:\n    \
             resolution: {directory: consumer, type: directory}\n    \
             name: consumer\n    version: 1.0.0\n",
        )
        .await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));

        // A v9 lock that references nothing: unused, whichever grammar the
        // entry was vendored under.
        touch(tmp.path(), "pnpm-lock.yaml", "lockfileVersion: '9.0'\n").await;
        assert_eq!(in_use(&entry, tmp.path()).await, Some(false));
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

    /// A FIFO planted as a content-sniffed lockfile must fail fast instead
    /// of wedging the flavor probe — and with it every npm `vendor` — or the
    /// in-use probe behind scan's GC and the textual backends' unwired-revert
    /// guard, forever in an `open(2)` waiting for a writer that never comes.
    /// Same `open_regular_file` guard class as the vendor siblings
    /// (lock_inventory/, cargo_lock.rs, gem.rs). The probe stays
    /// fail-closed (`vendor_lockfile_missing` names the unreadable file); the
    /// in-use probe stays fail-safe (`None` = keep the entry).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lockfiles_fail_fast_instead_of_wedging() {
        // Separate roots: in one shared root bun.lock/pnpm-lock.yaml would
        // outrank yarn.lock before the probe ever read the wedged file.
        let pnpm_dir = tempfile::tempdir().unwrap();
        mkfifo(&pnpm_dir.path().join("pnpm-lock.yaml"));
        let yarn_dir = tempfile::tempdir().unwrap();
        mkfifo(&yarn_dir.path().join("yarn.lock"));
        let vlt_dir = tempfile::tempdir().unwrap();
        mkfifo(&vlt_dir.path().join("vlt-lock.json"));
        let in_use_dir = tempfile::tempdir().unwrap();
        const IN_USE_LOCKS: [&str; 5] = [
            "npm-shrinkwrap.json",
            "package-lock.json",
            "yarn.lock",
            "bun.lock",
            "vlt-lock.json",
        ];
        for name in IN_USE_LOCKS {
            mkfifo(&in_use_dir.path().join(name));
        }

        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                detect_npm_lock_flavor(pnpm_dir.path()).await,
                detect_npm_lock_flavor(yarn_dir.path()).await,
                detect_npm_lock_flavor(vlt_dir.path()).await,
                in_use(&probe_entry(Some("package-lock")), in_use_dir.path()).await,
                in_use(&probe_entry(Some("yarn-classic")), in_use_dir.path()).await,
                in_use(&probe_entry(Some("bun")), in_use_dir.path()).await,
                in_use(&probe_entry(Some("vlt")), in_use_dir.path()).await,
            )
        };
        let Ok((pnpm, yarn, vlt, npm_use, yarn_use, bun_use, vlt_use)) =
            tokio::time::timeout(deadline, all).await
        else {
            // On timeout the open is wedged in a `spawn_blocking` thread the
            // runtime waits for on shutdown; connect a non-blocking writer to
            // release it so the test can FAIL instead of hanging the suite.
            use std::os::unix::fs::OpenOptionsExt;
            let stuck = [
                pnpm_dir.path().join("pnpm-lock.yaml"),
                yarn_dir.path().join("yarn.lock"),
                vlt_dir.path().join("vlt-lock.json"),
            ];
            for path in stuck
                .iter()
                .cloned()
                .chain(IN_USE_LOCKS.iter().map(|n| in_use_dir.path().join(n)))
            {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path);
            }
            panic!("flavor/in-use probes must fail fast on FIFO lockfiles");
        };

        // The probe refuses with the missing/unreadable code, naming the file.
        let (code, detail) = pnpm.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing", "{detail}");
        assert!(detail.contains("pnpm-lock.yaml"), "{detail}");
        let (code, detail) = yarn.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing", "{detail}");
        assert!(detail.contains("yarn.lock"), "{detail}");

        // The in-use probe treats a non-regular lock as unreadable: None =
        // cannot determine, callers keep the entry (fail-safe).
        assert_eq!(npm_use, None);
        assert_eq!(yarn_use, None);
        assert_eq!(bun_use, None);
        let (code, detail) = vlt.unwrap_err();
        assert_eq!(code, "vendor_lockfile_missing", "{detail}");
        assert!(detail.contains("vlt-lock.json"), "{detail}");
        assert_eq!(vlt_use, None);
    }

    // ── download-plan pre-flight routing ──────────────────────────────────

    const OTHER_UUID: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";

    fn record(uuid: &str) -> PatchRecord {
        PatchRecord {
            uuid: uuid.to_string(),
            exported_at: String::new(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        }
    }

    /// A v9 pnpm project with two patched packages: `left-pad` the backend
    /// vendors, `peer-pad` it refuses (a peer-suffixed snapshot key).
    async fn pnpm_project(root: &Path) {
        touch(
            root,
            "package.json",
            r#"{ "name": "plan", "dependencies": { "left-pad": "1.3.0", "peer-pad": "1.0.0" } }"#,
        )
        .await;
        touch(
            root,
            PNPM_LOCK,
            "lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0
      peer-pad:
        specifier: 1.0.0
        version: 1.0.0(react@18.2.0)

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

  peer-pad@1.0.0:
    resolution: {integrity: sha512-peerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpeerpadpee==}

snapshots:

  left-pad@1.3.0: {}

  peer-pad@1.0.0(react@18.2.0): {}
",
        )
        .await;
    }

    /// The download plan's pre-flight routes by the same probe as the
    /// vendoring and answers in input order: the package the flavor
    /// backend vendors is admitted, the one it refuses carries that
    /// backend's own code, and a project the probe refuses refuses every
    /// package with the probe's code.
    #[tokio::test]
    async fn preflight_routes_by_flavor_and_answers_in_input_order() {
        let (left, peer) = (record(UUID), record(OTHER_UUID));
        let packages: [(&str, &PatchRecord); 3] = [
            ("pkg:npm/peer-pad@1.0.0", &peer),
            ("pkg:npm/left-pad@1.3.0", &left),
            ("pkg:npm/absent@0.0.1", &left),
        ];

        let tmp = tempfile::tempdir().unwrap();
        pnpm_project(tmp.path()).await;
        assert_eq!(
            preflight_packages(tmp.path(), &packages).await,
            vec![
                Err("vendor_lock_entry_unsupported"),
                Ok(()),
                Err("vendor_lock_entry_not_found"),
            ]
        );

        // The probe's own refusals apply to every package.
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            preflight_packages(tmp.path(), &packages).await,
            vec![Err("vendor_lockfile_missing"); 3]
        );
        touch(tmp.path(), ".pnp.cjs", "/* pnp */").await;
        touch(tmp.path(), "package-lock.json", "{}").await;
        assert_eq!(
            preflight_packages(tmp.path(), &packages).await,
            vec![Err("vendor_yarn_berry_unsupported"); 3]
        );

        // Malformed coordinates refuse before any read, as the backends do
        // — even in a project the backend's own read then refuses (here
        // the pnpm pair with its `package.json` gone): the loop guards the
        // coordinates first, so the plan's code is the loop's for both.
        let tmp = tempfile::tempdir().unwrap();
        pnpm_project(tmp.path()).await;
        let bad_uuid = record("not-a-uuid");
        assert_eq!(
            preflight_packages(tmp.path(), &[("pkg:npm/left-pad@1.3.0", &bad_uuid)]).await,
            vec![Err("unsafe_coordinates")]
        );
        tokio::fs::remove_file(tmp.path().join("package.json"))
            .await
            .unwrap();
        assert_eq!(
            preflight_packages(
                tmp.path(),
                &[
                    ("pkg:npm/left-pad@1.3.0", &bad_uuid),
                    ("pkg:npm/left-pad@1.3.0", &left),
                ],
            )
            .await,
            vec![Err("unsafe_coordinates"), Err("vendor_lockfile_missing")]
        );
        assert_eq!(preflight_packages(tmp.path(), &[]).await, Vec::new());
    }
}
