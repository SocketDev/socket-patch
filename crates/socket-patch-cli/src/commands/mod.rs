pub(crate) mod agent_download;
pub mod apply;
pub(crate) mod cargo_cache_restore;
pub(crate) mod composer_hints;
pub(crate) mod context;
pub(crate) mod docker_hints;
pub(crate) mod fetch_stage;
pub(crate) mod gem_refresh;
pub(crate) mod gemspec_hints;
pub mod get;
pub mod hosted_bundle;
pub(crate) mod hosted_unwind;
pub mod list;
pub(crate) mod lock_cli;
pub(crate) mod measured;
pub(crate) mod projects_below;
pub(crate) mod pypi_reinstall;
pub(crate) mod registry_gc;
pub mod remove;
pub mod repair;
pub mod report;
pub mod rollback;
pub mod scan;
pub mod show;
pub(crate) mod stale_patch;
pub(crate) mod superseded_record;
pub mod update;
pub(crate) mod user_patches;
pub mod vendor;
pub(crate) mod vendor_orphans;
pub(crate) mod vendored_backend;
pub mod vex;
pub(crate) mod vex_consumed;
pub(crate) mod vex_grype;
pub(crate) mod vex_sources;
pub(crate) mod vlt_heal;

use socket_patch_core::manifest::schema::{PatchManifest, PatchRecord};
use std::borrow::Cow;
use std::path::Path;

/// Repair and rollback filter patch records for blob checks. Borrow the
/// whole manifest when no keys are excluded. Otherwise copy just the
/// selected records into a temporary manifest that is never persisted.
fn manifest_subset(
    manifest: &PatchManifest,
    keep: impl Fn(&str, &PatchRecord) -> bool,
) -> Cow<'_, PatchManifest> {
    let records = manifest.patches.iter();
    let mut rest = records.clone();
    let Some(first_excluded) = rest.position(|(key, record)| !keep(key, record)) else {
        return Cow::Borrowed(manifest);
    };
    // The prefix already passed the filter, which can involve a ledger
    // lookup. Continue testing just after the first excluded record.
    Cow::Owned(PatchManifest {
        patches: records
            .take(first_excluded)
            .chain(rest.filter(|(key, record)| keep(key, record)))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        setup: None,
    })
}

/// The documented name of hosted mode (lockfile pins to Socket-hosted
/// patched packages; no ledger). Shared by scan's `redirectState` envelope
/// block and list's hosted event labels so the two surfaces can never
/// drift.
pub(crate) const HOSTED_MODE_LABEL: &str = "hosted";

/// The documented name of the mode whose ledger is
/// `.socket/vendor/state.json` — `list`'s label for a vendored patch
/// record. Vendored mode is manifest-free: every `scan`/`get --mode
/// vendored` entry is written `detached: true` with its embedded patch
/// `record`, so the ledger is the only place those records live.
pub(crate) const VENDORED_MODE_LABEL: &str = "vendored";

/// Whether the run's target includes the `--cwd` project's own
/// lockfile-backed state: its hosted pins and its vendor ledger. Global
/// scope (`--global` / `--global-prefix`) targets globally installed
/// packages, which have no project lockfile (CLI_CONTRACT.md, Mode
/// resolution). The project a global run happens to start in is not its
/// target, so that project's hosted and vendored state is never rewired,
/// unwound, or consulted for ownership of a global copy.
pub(crate) fn project_state_in_scope(common: &crate::args::GlobalArgs) -> bool {
    !common.is_global()
}

/// In a Bazel workspace the root's `.bazelignore` names the directories of
/// the project's patched Go module copies, of the vendored crates a crate
/// hub builds, and of the patched Maven jars that vendored mode keeps for a
/// rules_jvm_external hub, so that Bazel and gazelle read no package there
/// (`socket_patch_core::bazel::ignore`), and the root's `.bazelrc` names
/// the directory of each patched wheel that vendored mode committed as a
/// download cache of Bazel, so that the build takes the wheel from there
/// (`socket_patch_core::vendor::pypi_distdir`). A command that can write
/// or remove such a copy calls this once, after the last step that can
/// change a copy or take one back and before it gives up its apply lock.
/// Nothing is done in a dry run or a `--global` run, and a run whose
/// `--ecosystems` leaves `golang`, `cargo`, `maven` or `pypi` out only takes away
/// that ecosystem's pair of a copy that is gone. So does the prune pass of
/// a scan, which comes here after its scan has (`adds` false) and can only
/// have removed a copy: a file it cannot write is left to the next
/// command's warning.
///
/// A human run is told here that a file changed, or why it could not be;
/// the result is that warning again, for the command's envelope.
pub(crate) async fn sync_bazelignore(
    common: &crate::args::GlobalArgs,
    adds: bool,
) -> Vec<crate::json_envelope::RunWarning> {
    use socket_patch_core::bazel::{distdir, ignore};
    use socket_patch_core::crawlers::Ecosystem::{Cargo, Golang, Maven, Pypi};
    use socket_patch_core::vendor::pypi_distdir::sync_bazelrc;
    let mut warnings = Vec::new();
    if common.dry_run || common.is_global() {
        return warnings;
    }
    // The agent copies are those of `--cwd`, the vendored ones those of
    // the manifest's project.
    let mut projects = vec![common.cwd.clone()];
    if common.manifest_project_is_foreign() {
        projects.push(common.project_root());
    }
    let (loud, mut told) = (!common.json && !common.silent, Vec::new());
    let [go, cargo, maven, pypi] =
        [Golang, Cargo, Maven, Pypi].map(|eco| adds && common.ecosystem_selected(eco));
    for project in projects {
        // For each file that changed: the line a person is told, and what
        // that line is told once by.
        let copies = ignore::sync(&project, go, cargo, maven).await;
        let copies = copies.map(|changed| {
            changed.map(|(file, copies)| {
                let (shown, copies) = (file.display(), copies.join(" and "));
                let line = match file.exists() {
                    true => format!(
                        "Updated {shown}: the lines that keep patched {copies} copies under \
                         .socket out of Bazel's packages"
                    ),
                    false => {
                        format!("Removed {shown}: no patched {copies} copy is left under .socket")
                    }
                };
                // A root that both projects are under is named once for
                // each kind of copy whose lines changed there.
                (line.clone(), line)
            })
        });
        let wheels = sync_bazelrc(&project, pypi).await.map(|changed| {
            changed.map(|file| {
                let shown = file.display();
                let line = match file.exists() {
                    true => format!(
                        "Updated {shown}: the lines that make Bazel take patched wheels from \
                         .socket/vendor/pypi"
                    ),
                    false => format!(
                        "Removed {shown}: no patched wheel is left under .socket/vendor/pypi for \
                         Bazel to take"
                    ),
                };
                // A root that both projects are under is named once.
                (shown.to_string(), line)
            })
        });
        let synced = [
            (copies, ignore::NOT_UPDATED),
            (wheels, distdir::NOT_UPDATED),
        ];
        for (synced, not_updated) in synced {
            match synced {
                Ok(Some((once, line))) if loud && !told.contains(&once) => {
                    println!("{line}");
                    told.push(once);
                }
                Err(detail) if adds => {
                    if loud {
                        eprintln!("Warning: {detail}");
                    }
                    let warning = crate::json_envelope::RunWarning::new(not_updated, detail);
                    warnings.push(warning);
                }
                _ => {}
            }
        }
    }
    warnings
}

/// In a Bazel workspace a rules_jvm_external hub builds the jars its own
/// lock pins, whatever a `pom.xml`, a Gradle build or an installed jar
/// holds (`socket_patch_core::bazel::maven`). A command that vendors or
/// applies patches calls this once with the purls it was about, and hands
/// what it gets to the warnings of its run: one for each Maven jar among
/// them that a hub builds, or may build, from its lock. Nothing for a
/// `--global` run, whose target is not the project, for a jar that hosted
/// mode has patched for the hub, and no file is looked for when no purl is
/// a Maven one. A hosted run does not come here: its hub lane patches such
/// a jar, or says why not, among the warnings of its rewriters.
///
/// With `tell`, a human run is told here, as [`sync_bazelignore`] tells
/// it. A command that prints the warnings of its run itself passes
/// `false`. A `vendored` run patches a pinned hub itself: it is warned of
/// the jars it wrote no entry for, each with the reason.
pub(crate) async fn bazel_maven_notices<'a>(
    common: &crate::args::GlobalArgs,
    purls: impl Iterator<Item = &'a str>,
    tell: bool,
    vendored: bool,
) -> Vec<crate::json_envelope::RunWarning> {
    if common.is_global() {
        return Vec::new();
    }
    let purls = purls.map(str::to_string).collect();
    use socket_patch_core::bazel::maven::{notices, HUB_UNPATCHED};
    let said = notices(&common.cwd, purls, vendored).await;
    // A vendored dry run wrote no entry for any jar: the ones it would
    // write are not unpatched.
    let would_write = |code: &str| vendored && common.dry_run && code == HUB_UNPATCHED;
    let said = said.into_iter().filter(|(code, _)| !would_write(code));
    let warning = |(code, detail): (&str, String)| {
        if tell && !common.json && !common.silent {
            eprintln!("Warning: {detail}");
        }
        crate::json_envelope::RunWarning::new(code, detail)
    };
    said.map(warning).collect()
}

/// The vendor-ledger keys (`ledger`, the project's
/// [`VendorState::purl_keys`]) that own this run's installed copies. In
/// project scope that is the whole ledger. Under global scope the ledger
/// owns only the project's copies ([`project_state_in_scope`]), and one
/// global store is the project's install: a NuGet PackageReference project
/// restores into the global packages folder, so its global copy of a
/// vendored package IS the project's patched copy (#489). There the
/// ledger's NuGet keys still own it, and every other key owns nothing.
///
/// [`VendorState::purl_keys`]: socket_patch_core::vendor::VendorState::purl_keys
pub(crate) async fn vendor_owned_keys(
    common: &crate::args::GlobalArgs,
    ledger: &std::collections::HashSet<socket_patch_core::utils::purl_key::PurlKey>,
) -> std::collections::HashSet<socket_patch_core::utils::purl_key::PurlKey> {
    use socket_patch_core::crawlers::types::Ecosystem;
    if project_state_in_scope(common) {
        return ledger.clone();
    }
    if !common.ecosystem_selected(Ecosystem::Nuget) {
        return Default::default();
    }
    let nuget: std::collections::HashSet<_> = ledger
        .iter()
        .filter(|key| Ecosystem::from_purl(key.as_str()) == Some(Ecosystem::Nuget))
        .cloned()
        .collect();
    if nuget.is_empty()
        || !socket_patch_core::crawlers::NuGetCrawler::new()
            .global_roots_shared_with(&common.crawler_options(), &common.project_root())
            .await
    {
        return Default::default();
    }
    nuget
}

/// Whether a bare `scan` at `--cwd` looks at the projects below it: only
/// in the hosted or vendored mode the project's own state keeps
/// ([`mode_from_project_state`]). From an agent-mode project it covers
/// `--cwd` alone, and where it cannot tell the mode it stops with
/// `mode_ambiguous` and touches nothing, so the commands that undo it
/// stay at `--cwd` too.
pub(crate) async fn bare_scan_looks_below(common: &crate::args::GlobalArgs) -> bool {
    matches!(
        mode_from_project_state(common).await,
        Ok(scan::ScanMode::Hosted | scan::ScanMode::Vendored)
    )
}

/// Whether a bare `scan` at `--cwd` runs in hosted mode: the project's own
/// state records no other mode ([`mode_from_project_state`]). Only a
/// hosted scan replaces the stale installed copy of a hosted gem.
pub(crate) async fn bare_scan_is_hosted(common: &crate::args::GlobalArgs) -> bool {
    matches!(
        mode_from_project_state(common).await,
        Ok(scan::ScanMode::Hosted)
    )
}

/// The mode a `scan`/`get` run with no `--mode` uses for the project
/// (CLI_CONTRACT.md, Mode resolution): the mode the project's own patch
/// state already records, so a bare run never converts the project to
/// another mode. Hosted is the default for a project with no state.
///
/// * a non-empty vendor ledger (`.socket/vendor/state.json`) → vendored;
/// * a manifest (`.socket/manifest.json`) holding patches → agent;
/// * neither → hosted (hosted mode keeps no ledger of its own);
/// * both → `Err(usage message)`: the run cannot tell which mode to keep,
///   so it asks for an explicit `--mode` rather than guess;
/// * a vendor ledger beside hosted pins in the lockfiles (a partial
///   `--mode hosted` takeover, or per-package `get --mode`) →
///   `Err(usage message)` too: hosted mode keeps no ledger, so its pins
///   are its state, and keeping vendored mode would take every one of
///   them over (#1437). The lockfiles are only walked beside a non-empty
///   ledger, the one case where a pin changes the answer.
///
/// Both stores are read from [`GlobalArgs::project_root`], so a
/// `--manifest-path` into another project consults that project's ledger,
/// never a ledger left in `--cwd`.
///
/// A manifest record the ledger already covers (same key or base purl) is
/// vendored state, not agent evidence: the documented `get --save-only`
/// then `vendor` flow leaves the record in the manifest beside its ledger
/// entry, and that project is vendored.
///
/// An unreadable or malformed vendor ledger counts as vendored, so the
/// vendored flow reports the corruption instead of a hosted takeover
/// running over it; with no readable ledger no manifest record counts as
/// covered. Likewise an unreadable or malformed manifest counts as agent
/// state, so the agent flow reports it rather than a bare run converting
/// the project to hosted mode (#1088). A missing manifest is no evidence.
/// Only called in project scope.
///
/// [`GlobalArgs::project_root`]: crate::args::GlobalArgs::project_root
pub(crate) async fn mode_from_project_state(
    common: &crate::args::GlobalArgs,
) -> Result<scan::ScanMode, String> {
    let manifest_path = common.resolved_manifest_path();
    let project_root = common.project_root();
    let (manifest, vendor) = tokio::join!(
        socket_patch_core::manifest::operations::read_manifest(&manifest_path),
        socket_patch_core::vendor::load_state(&project_root),
    );
    let vendored_keys = match &vendor {
        Ok(state) => state.purl_keys(),
        Err(_) => Default::default(),
    };
    let vendored = !matches!(&vendor, Ok(state) if state.entries.is_empty());
    let agent = match &manifest {
        Ok(Some(m)) => m
            .patches
            .keys()
            .any(|purl| !socket_patch_core::vendor::state::purl_keys_cover(&vendored_keys, purl)),
        Ok(None) => false,
        Err(_) => true,
    };
    match (vendored, agent) {
        (true, true) => Err(format!(
            "{} holds both agent-mode patches ({}) and vendored patches \
             (.socket/vendor/state.json): pass --mode agent, --mode vendored or \
             --mode hosted to choose the mode this run uses",
            project_root.display(),
            manifest_path.display(),
        )),
        (true, false) => {
            // Lockless cargo/nuget pins and Gemfile-only gem pins (a
            // CHECKSUMS-less lock, #1224) are never refs, so
            // `HostedPin::recorded` drops them; they are hosted state too.
            let discovery = discover_wiring(common, &project_root).await;
            let gemfile_pins = socket_patch_core::vex::discover::gem_manifest_source_pins(
                &socket_patch_core::vendor::lock_inventory::ProjectView::Disk(&project_root),
            )
            .await;
            let mut purls: Vec<String> =
                socket_patch_core::patch::redirect::upstream::HostedPin::recorded(&discovery)
                    .into_iter()
                    .map(|pin| pin.purl)
                    .chain(
                        discovery
                            .unlocked_pins
                            .iter()
                            .map(|pin| format!("pkg:{}/{}", pin.ecosystem, pin.name)),
                    )
                    .chain(gemfile_pins.into_iter().map(|(purl, _)| purl))
                    .collect();
            if purls.is_empty() {
                return Ok(scan::ScanMode::Vendored);
            }
            purls.sort_unstable();
            purls.dedup();
            let more = purls.len().saturating_sub(3);
            purls.truncate(3);
            let mut named = purls.join(", ");
            if more > 0 {
                named.push_str(&format!(" and {more} more"));
            }
            Err(format!(
                "{} holds both hosted pins in its dependency files ({named}) and vendored \
                 patches (.socket/vendor/state.json): pass --mode hosted, --mode vendored \
                 or --mode agent to choose the mode this run uses",
                project_root.display(),
            ))
        }
        (false, true) => Ok(scan::ScanMode::Agent),
        (false, false) => Ok(scan::ScanMode::Hosted),
    }
}

/// The stderr note a human-mode `scan`/`get` prints when it kept a
/// non-default mode from the project's state.
pub(crate) fn kept_mode_note(mode: scan::ScanMode) -> Option<String> {
    let store = match mode {
        scan::ScanMode::Hosted => return None,
        scan::ScanMode::Vendored => ".socket/vendor/state.json",
        scan::ScanMode::Agent => "the manifest",
    };
    Some(format!(
        "Note: using --mode {} because {store} already holds {} patches; pass \
         --mode explicitly to switch modes",
        mode.cli_name(),
        mode.cli_name(),
    ))
}

/// The usage error for a mode that rewires the project (`hosted`,
/// `vendored`) under global scope, or `None` when `mode` is allowed.
/// Shared by `scan` and `get` so both refuse the same combinations with
/// the same wording.
pub(crate) fn global_mode_conflict(
    common: &crate::args::GlobalArgs,
    mode: scan::ScanMode,
) -> Option<String> {
    if project_state_in_scope(common) {
        return None;
    }
    let why = match mode {
        scan::ScanMode::Agent => return None,
        scan::ScanMode::Hosted => "redirect",
        scan::ScanMode::Vendored => "wire vendored artifacts into",
    };
    Some(format!(
        "{} cannot be used with --mode {}: global installs have no project lockfile to {why}",
        global_scope_flag(common),
        mode.cli_name(),
    ))
}

/// The usage-error code of [`foreign_manifest_conflict`].
pub(crate) const FOREIGN_MANIFEST_PROJECT: &str = "manifest_path_foreign_project";

/// The usage error for a form that writes `--cwd`'s lockfiles and vendor
/// ledger (`scan`/`get --mode hosted|vendored`, `vendor` other than
/// `--check`) when `--manifest-path` resolves into another project, or
/// `None`. Every store a run reads or writes belongs to ONE project — the
/// manifest's ([`crate::args::GlobalArgs::project_root`]; #745) — and these
/// forms rewire the lockfiles of `--cwd`, so there is no single project to
/// write. `what` names the refused form (`--mode vendored`, `vendor`).
pub(crate) fn foreign_manifest_conflict(
    common: &crate::args::GlobalArgs,
    what: &str,
) -> Option<String> {
    if !common.manifest_project_is_foreign() {
        return None;
    }
    let root = common.project_root();
    Some(format!(
        "{what} cannot be used with a --manifest-path in another project: it rewires the \
         lockfiles and vendor ledger of --cwd ({}), but the manifest belongs to {}. Run it \
         from the manifest's project (--cwd {}) or drop --manifest-path",
        common.cwd.display(),
        root.display(),
        root.display(),
    ))
}

/// The usage error for an embedded `--vex` (`apply`, agent-mode `scan`)
/// when `--manifest-path` resolves into another project, or `None` (no
/// `--vex`, or the manifest is `--cwd`'s own). Same code as
/// [`foreign_manifest_conflict`]. These forms patch `--cwd`'s installed
/// copies, but the document's other sources — product, ledgers, lockfile
/// wiring — belong to the manifest's project (#745), so one document would
/// attest one project from another's state. Re-rooting the run instead
/// would verify copies the run never patched. Standalone `vex` runs wholly
/// in the manifest's project and stays allowed. `host` names the command.
pub(crate) fn foreign_manifest_vex_conflict(
    common: &crate::args::GlobalArgs,
    vex: &vex::VexEmbedArgs,
    host: &str,
) -> Option<String> {
    if vex.vex.is_none() || !common.manifest_project_is_foreign() {
        return None;
    }
    let root = common.project_root();
    Some(format!(
        "--vex cannot be used with a --manifest-path in another project: {host} patches the \
         installed packages of --cwd ({}), but the manifest belongs to {}, so the VEX \
         document would mix the two projects. Run it from the manifest's project (--cwd {}), \
         drop --manifest-path, or generate the document separately with `socket-patch vex`",
        common.cwd.display(),
        root.display(),
        root.display(),
    ))
}

/// The flag that put a run in global scope, as usage errors name it
/// (`SOCKET_GLOBAL` / `SOCKET_GLOBAL_PREFIX` set the same fields).
pub(crate) fn global_scope_flag(common: &crate::args::GlobalArgs) -> &'static str {
    if common.global {
        "--global"
    } else {
        "--global-prefix"
    }
}

/// Lockfile discovery of `root` (core `vex::discover`): the hosted and
/// vendored patch references its lockfiles and configs wire, with hosted
/// references counted on Socket's public patch server plus the operator's
/// `--patch-server-url` / `SOCKET_PATCH_SERVER_URL` origin. The one input to
/// every ledger-liveness verdict ([`Discovery::redirect_record_live`] /
/// [`Discovery::vendor_entry_live`]): `vex`'s attestation gates and `scan`'s
/// cross-mode takeover and hosted-wiring advisories read the lockfiles the
/// same way.
///
/// [`Discovery::redirect_record_live`]: socket_patch_core::vex::discover::Discovery::redirect_record_live
/// [`Discovery::vendor_entry_live`]: socket_patch_core::vex::discover::Discovery::vendor_entry_live
pub(crate) async fn discover_wiring(
    common: &crate::args::GlobalArgs,
    root: &Path,
) -> socket_patch_core::vex::discover::Discovery {
    #[cfg(test)]
    DISCOVERIES.with(|n| n.set(n.get() + 1));
    socket_patch_core::vex::discover_patched_refs_with(root, &discover_options(common)).await
}

#[cfg(test)]
thread_local! {
    /// How many times this thread ran [`discover_wiring`]: discovery walks
    /// every lockfile, so tests pin the paths that must not repeat it.
    pub(crate) static DISCOVERIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`discover_wiring`] of the snapshot's root, reading through `snapshot`.
pub(crate) async fn discover_wiring_in(
    common: &crate::args::GlobalArgs,
    snapshot: &socket_patch_core::vendor::lock_inventory::DiskSnapshot<'_>,
) -> socket_patch_core::vex::discover::Discovery {
    socket_patch_core::vex::discover_patched_refs_in(snapshot, &discover_options(common)).await
}

fn discover_options(common: &crate::args::GlobalArgs) -> socket_patch_core::vex::DiscoverOptions {
    socket_patch_core::vex::DiscoverOptions {
        patch_server_origins: hosted_unwind::patch_server_origins(common),
    }
}

/// The project's hosted wiring as raw inventory (core
/// [`HostedInventory`]): the attributable pins management commands act on,
/// and the contested wiring they must refuse around. VEX eligibility is a
/// separate judgment over the same discovery.
///
/// [`HostedInventory`]: socket_patch_core::patch::redirect::upstream::HostedInventory
pub(crate) async fn hosted_inventory(
    common: &crate::args::GlobalArgs,
    root: &Path,
) -> socket_patch_core::patch::redirect::upstream::HostedInventory {
    socket_patch_core::patch::redirect::upstream::HostedInventory::of(
        &discover_wiring(common, root).await,
    )
}

/// [`hosted_inventory`] for one project directory of a run over several:
/// `earlier` are the hosted Bundler pins the project held when the run
/// began, which stay its pins while its lock still names them (core
/// `Discovery::keep_earlier_gem_pins`).
pub(crate) async fn hosted_inventory_after(
    common: &crate::args::GlobalArgs,
    root: &Path,
    earlier: &[socket_patch_core::vex::discover::PatchedRef],
) -> socket_patch_core::patch::redirect::upstream::HostedInventory {
    let mut discovery = discover_wiring(common, root).await;
    discovery.keep_earlier_gem_pins(earlier);
    socket_patch_core::patch::redirect::upstream::HostedInventory::of(&discovery)
}

/// [`hosted_state_from_pins`] over a fresh [`discover_wiring`] of `root`
/// (the unit tests' load-then-derive entry point).
#[cfg(test)]
pub(crate) async fn hosted_state_from_lockfiles(
    common: &crate::args::GlobalArgs,
    root: &Path,
) -> socket_patch_core::patch::redirect::RedirectState {
    hosted_state_from_pins(
        &socket_patch_core::patch::redirect::upstream::HostedPin::all(
            &discover_wiring(common, root).await,
        ),
    )
}

/// The project's hosted state, v5-style: v5 hosted mode keeps no ledger,
/// so the hosted pins [`discover_wiring`] finds in the lockfiles are the
/// whole record. Shaped as a [`RedirectState`] for the readers that classify
/// hosted against vendored state (one uuid-only record per pinned purl, no
/// edits) — it is never persisted. A purl pinned to several uuids
/// (different lockfiles) keeps the first.
///
/// [`RedirectState`]: socket_patch_core::patch::redirect::RedirectState
pub(crate) fn hosted_state_from_pins(
    pins: &[socket_patch_core::patch::redirect::upstream::HostedPin],
) -> socket_patch_core::patch::redirect::RedirectState {
    let mut state = socket_patch_core::patch::redirect::RedirectState::new();
    for pin in pins {
        state
            .records
            .entry(pin.purl.clone())
            .or_insert_with(|| socket_patch_core::ledgers::uuid_only_record(&pin.uuid));
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const LEDGER_PURL: &str = "pkg:npm/left-pad@1.3.0";
    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    /// A one-entry vendor ledger at `root` for `LEDGER_PURL`, checked to
    /// load, so a test never passes on the malformed-ledger branch.
    async fn write_ledger(root: &Path) {
        let path = root.join(socket_patch_core::vendor::VENDOR_STATE_REL);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let ledger = serde_json::json!({
            "version": 1,
            "entries": {
                LEDGER_PURL: {
                    "ecosystem": "npm",
                    "basePurl": LEDGER_PURL,
                    "uuid": UUID,
                    "artifact": {
                        "path": format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz"),
                        "sha256": "ab".repeat(32),
                    },
                    "wiring": [],
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&ledger).unwrap()).unwrap();
        let loaded = socket_patch_core::vendor::load_state(root)
            .await
            .expect("the fixture ledger must load");
        assert_eq!(loaded.entries.len(), 1);
    }

    /// An agent manifest at `<root>/.socket/manifest.json` holding `purls`.
    fn write_manifest(root: &Path, purls: &[&str]) {
        let dir = root.join(".socket");
        std::fs::create_dir_all(&dir).unwrap();
        let patches: serde_json::Map<String, serde_json::Value> = purls
            .iter()
            .map(|purl| {
                (
                    purl.to_string(),
                    serde_json::json!({
                        "uuid": UUID,
                        "exportedAt": "2026-01-01T00:00:00Z",
                        "files": {},
                        "vulnerabilities": {},
                        "description": "fixture",
                        "license": "MIT",
                        "tier": "free",
                    }),
                )
            })
            .collect();
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
        )
        .unwrap();
    }

    /// The usage error for agent-mode patches beside a vendor ledger in
    /// the project at `root`.
    fn agent_and_vendored(root: &Path) -> String {
        format!(
            "{} holds both agent-mode patches ({}) and vendored patches \
             (.socket/vendor/state.json): pass --mode agent, --mode vendored or \
             --mode hosted to choose the mode this run uses",
            root.display(),
            root.join(".socket/manifest.json").display(),
        )
    }

    /// The usage error for hosted pins (`named`) beside a vendor ledger in
    /// the project at `root`.
    fn hosted_and_vendored(root: &Path, named: &str) -> String {
        format!(
            "{} holds both hosted pins in its dependency files ({named}) and vendored \
             patches (.socket/vendor/state.json): pass --mode hosted, --mode vendored \
             or --mode agent to choose the mode this run uses",
            root.display(),
        )
    }

    fn args(cwd: &Path, manifest_path: &str) -> crate::args::GlobalArgs {
        crate::args::GlobalArgs {
            cwd: PathBuf::from(cwd),
            manifest_path: manifest_path.to_string(),
            ..crate::args::GlobalArgs::default()
        }
    }

    /// `get --save-only` then `vendor` leaves the vendored record in the
    /// manifest beside its ledger entry: that project is vendored, not
    /// ambiguous.
    #[tokio::test]
    async fn manifest_records_the_ledger_covers_are_vendored_state() {
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        write_manifest(tmp.path(), &[LEDGER_PURL]);
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        assert_eq!(mode, Ok(scan::ScanMode::Vendored));
    }

    /// A manifest record the ledger does not cover is agent state, so a
    /// project holding it beside a ledger is still ambiguous.
    #[tokio::test]
    async fn an_uncovered_manifest_record_beside_a_ledger_is_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        write_manifest(tmp.path(), &[LEDGER_PURL, "pkg:npm/is-odd@3.0.1"]);
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        assert_eq!(mode, Err(agent_and_vendored(tmp.path())));
    }

    /// A malformed manifest is agent state: a bare run must not take the
    /// project over in hosted mode, so the agent flow reports the error.
    #[tokio::test]
    async fn a_malformed_manifest_is_not_a_hosted_project() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".socket")).unwrap();
        std::fs::write(tmp.path().join(".socket/manifest.json"), b"{ not json").unwrap();
        let common = args(tmp.path(), ".socket/manifest.json");
        assert_eq!(
            mode_from_project_state(&common).await,
            Ok(scan::ScanMode::Agent)
        );

        // Beside a vendor ledger it is ambiguous, not silently vendored.
        write_ledger(tmp.path()).await;
        assert_eq!(
            mode_from_project_state(&common).await,
            Err(agent_and_vendored(tmp.path()))
        );
    }

    /// A `package-lock.json` at `root` pinning `name@version` to Socket's
    /// hosted patch server: hosted state, which keeps no ledger.
    fn write_hosted_lock(root: &Path, name: &str, version: &str) {
        let lock = serde_json::json!({
            "name": "app",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "app", "version": "0.0.0" },
                format!("node_modules/{name}"): {
                    "version": version,
                    "resolved": format!(
                        "https://patch.socket.dev/patch/npm/{name}/{version}/tok/{UUID}/\
                         {name}-{version}.tgz"
                    ),
                    "integrity": format!("sha512-{}", "a".repeat(86)),
                },
            },
        });
        std::fs::write(
            root.join("package-lock.json"),
            serde_json::to_vec_pretty(&lock).unwrap(),
        )
        .unwrap();
    }

    /// Vendored packages beside hosted pins (a partial `--mode hosted`
    /// takeover, or per-package `get --mode`): a bare run cannot keep both
    /// modes, and picking vendored would take every hosted pin over
    /// (#1437), so it asks for `--mode`.
    #[tokio::test]
    async fn hosted_pins_beside_a_ledger_are_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        write_hosted_lock(tmp.path(), "minimist", "1.2.2");
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        assert_eq!(
            mode,
            Err(hosted_and_vendored(tmp.path(), "pkg:npm/minimist@1.2.2"))
        );
    }

    /// A hosted pin over the very package the ledger holds is still a
    /// hosted pin: a bare vendored run would convert it back.
    #[tokio::test]
    async fn a_hosted_pin_over_a_ledger_entry_is_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        write_hosted_lock(tmp.path(), "left-pad", "1.3.0");
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        assert_eq!(
            mode,
            Err(hosted_and_vendored(tmp.path(), "pkg:npm/left-pad@1.3.0"))
        );
    }

    /// A lockless hosted pin (a nuget source no lock records yet) is
    /// hosted state too, though `HostedPin::recorded` never lists it.
    #[tokio::test]
    async fn a_lockless_hosted_pin_beside_a_ledger_is_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        let key = format!("socket-patch-{UUID}");
        std::fs::write(
            tmp.path().join("nuget.config"),
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  \
                 <packageSources>\n    <add key=\"{key}\" value=\"https://patch.socket.dev/\
                 patch-registry/nuget/tok/{UUID}/index.json\" />\n  </packageSources>\n  \
                 <packageSourceMapping>\n    <packageSource key=\"{key}\">\n      \
                 <package pattern=\"Newtonsoft.Json\" />\n    </packageSource>\n  \
                 </packageSourceMapping>\n</configuration>\n"
            ),
        )
        .unwrap();
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        let err = mode.expect_err("vendored and lockless hosted state together");
        assert!(err.contains("pkg:nuget/Newtonsoft.Json"), "{err}");
    }

    /// A gem pinned only in the Gemfile (the hosted rewriter's wiring over
    /// a CHECKSUMS-less lock, #1224) has no lock ref yet, but it is hosted
    /// state all the same.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_gemfile_only_hosted_pin_beside_a_ledger_is_ambiguous() {
        let _env = crate::bundler_env_unset();
        let tmp = tempfile::tempdir().unwrap();
        write_ledger(tmp.path()).await;
        std::fs::write(
            tmp.path().join("Gemfile"),
            format!(
                "source \"https://rubygems.org\"\n\nsource \"https://patch.socket.dev/\
                 patch-registry/gem/tok/{UUID}/\" do\n  gem \"rails\", \"7.0.0\"\nend\n"
            ),
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 7.0.0)\n",
        )
        .unwrap();
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        let err = mode.expect_err("vendored and Gemfile-only hosted state together");
        assert!(err.contains("pkg:gem/rails@7.0.0"), "{err}");
    }

    /// Hosted pins alone are a hosted project, and need no ledger.
    #[tokio::test]
    async fn hosted_pins_alone_are_hosted() {
        let tmp = tempfile::tempdir().unwrap();
        write_hosted_lock(tmp.path(), "minimist", "1.2.2");
        let mode = mode_from_project_state(&args(tmp.path(), ".socket/manifest.json")).await;
        assert_eq!(mode, Ok(scan::ScanMode::Hosted));
    }

    /// With `--manifest-path` into another project, the ledger is read
    /// from that project, not from `--cwd`: a ledger left in `--cwd` is
    /// not consulted, and the other project's ledger is.
    #[tokio::test]
    async fn the_ledger_is_read_from_the_manifest_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("cwd");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let manifest_path = other.join(".socket/manifest.json");
        let manifest_path = manifest_path.to_str().unwrap();

        // A ledger in --cwd only: the manifest's project is agent.
        write_ledger(&cwd).await;
        write_manifest(&other, &["pkg:npm/is-odd@3.0.1"]);
        let mode = mode_from_project_state(&args(&cwd, manifest_path)).await;
        assert_eq!(mode, Ok(scan::ScanMode::Agent));

        // The manifest's project vendored the record: vendored.
        write_ledger(&other).await;
        write_manifest(&other, &[LEDGER_PURL]);
        let mode = mode_from_project_state(&args(&cwd, manifest_path)).await;
        assert_eq!(mode, Ok(scan::ScanMode::Vendored));
    }
}
