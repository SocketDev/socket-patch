//! Stale patches: manifest records for a version of a package the project
//! no longer uses.
//!
//! A project that records a patch for `x@1.0.0` and later moves to
//! `x@2.0.0` keeps the record until something removes it. Nothing is wrong
//! with the installed tree: the record has nothing left to patch. `apply`
//! skips it under a code of its own ([`PATCH_STALE`]) and never fails the
//! run for it, `apply --check` and `scan` name it, and `scan --prune`
//! removes it.
//!
//! One kind of record `scan --prune` keeps: a copy of the record's version
//! is still patched on the machine (a crate in the shared Cargo registry
//! cache, a Python package in a shared interpreter), and the record holds
//! what restores it. For such a record the remedy is the `rollback` that
//! restores the copy and then drops the record ([`StalePatch::still_patched`]),
//! with `-g` when the copy is one only a global rollback reaches. A gem
//! copy Bundler does not load is the other kind ([`PatchedCopy::Unloaded`]):
//! the prune counts a gem on disk as installed, whatever the copy holds.
//!
//! A record is stale only on evidence: the project's lockfiles or its
//! installed tree hold the same package at another version, and neither
//! holds the record's own. A record for a package the project shows no
//! sign of is not stale; it stays `package_not_installed`. A version found
//! in a store every project on the machine shares is no such sign
//! ([`with_installed_evidence`]), and a global run has no project to ask.
//!
//! One manifest may serve several npm projects: the crawl from `--cwd`
//! reads every `node_modules` below it, so the other version it finds may
//! be one project's while another still uses the record's. No npm record
//! is stale while the lockfile of a project directory below `--cwd`
//! resolves its version ([`resolved_below`]), and `scan --prune` keeps it.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use socket_patch_core::crawlers::{Ecosystem, PythonCrawler};
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::utils::purl::normalize_purl;
use socket_patch_core::utils::purl_key::PurlKey;

use crate::args::GlobalArgs;
use crate::json_envelope::{PatchAction, PatchEvent, RunWarning};
use crate::ui::plural;

/// The `errorCode` of a stale patch's `skipped` event, the code of its run
/// warning, and its code in telemetry.
pub(crate) const PATCH_STALE: &str = "patch_stale";

/// How many other versions a line names before it counts the rest.
const NAMED_VERSIONS: usize = 3;

/// Where the other version of a stale patch's package was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evidence {
    /// The project's lockfiles resolve it.
    Lockfile,
    /// It is installed.
    Installed,
    /// A scan found it: installed, or resolved by a lockfile.
    Project,
}

/// Which `rollback` reaches a copy that is still patched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatchedCopy {
    /// `rollback <purl>` with the run's own scope.
    InScope,
    /// Only `rollback <purl> -g`: a Python package in another interpreter
    /// or a tool's environment, a crate in the registry cache that a
    /// `cargo vendor` directory hides.
    Global,
    /// `rollback <purl>` with the run's own scope, for a gem copy Bundler
    /// does not load for the project (the copy of a version the lock moved
    /// off, another project's copy in a `gem env` home). It may hold the
    /// patch or not: `scan --prune` counts the gem as installed either
    /// way and keeps the record, and the rollback restores a copy that
    /// holds the patch and drops the record of one that does not.
    Unloaded,
}

/// A manifest record whose package the project uses at another version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StalePatch {
    /// The manifest key.
    pub(crate) purl: String,
    /// The version the record patches.
    pub(crate) version: String,
    /// The versions the project uses instead: sorted, never empty.
    pub(crate) others: Vec<String>,
    pub(crate) evidence: Evidence,
    /// A copy of the record's version outside what the project uses is
    /// still patched (or could not be read to tell): `scan --prune` keeps
    /// the record, whose blobs are what restores that copy, and `rollback`
    /// is what removes it ([`mark_still_patched`]).
    pub(crate) still_patched: Option<PatchedCopy>,
}

impl StalePatch {
    /// `the project lockfile resolves 2.0.0` / `2.0.0 is installed`.
    fn found(&self) -> String {
        let named = self.others[..self.others.len().min(NAMED_VERSIONS)].join(", ");
        let versions = match self.others.len().saturating_sub(NAMED_VERSIONS) {
            0 => named,
            more => format!("{named} and {more} more"),
        };
        match self.evidence {
            Evidence::Lockfile => format!("the project lockfile resolves {versions}"),
            Evidence::Installed if self.others.len() == 1 => format!("{versions} is installed"),
            Evidence::Installed => format!("{versions} are installed"),
            Evidence::Project => format!("the project uses {versions}"),
        }
    }

    /// The reason of the `skipped` event: what the project uses instead,
    /// and the command that removes the record.
    pub(crate) fn detail(&self, common: &GlobalArgs) -> String {
        self.detail_with_prune(common, &OnceCell::new())
    }

    fn detail_with_prune(&self, common: &GlobalArgs, prune: &OnceCell<String>) -> String {
        let remedy = match self.still_patched {
            Some(PatchedCopy::Unloaded) => format!(
                "a copy of {} that Bundler does not load is still on disk, so run `{}` to \
                 remove the patch from the manifest; it also restores the copy if an earlier \
                 release patched it",
                self.version,
                rollback_command(common, &self.purl, PatchedCopy::Unloaded)
            ),
            Some(copy) => format!(
                "a copy of {} on this machine is still patched, so run `{}` to restore it and \
                 remove the patch from the manifest",
                self.version,
                rollback_command(common, &self.purl, copy)
            ),
            None => format!(
                "run `{}` to remove it from the manifest",
                prune.get_or_init(|| prune_command(common))
            ),
        };
        format!(
            "The patch is for {}, but {} (stale patch); {remedy}",
            self.version,
            self.found(),
        )
    }

    /// The patch's `skipped` event (`errorCode: "patch_stale"`).
    pub(crate) fn event(&self, common: &GlobalArgs) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_reason(PATCH_STALE, self.detail(common))
    }

    /// The patch as a run warning, for an envelope that has no event of
    /// its own for it (a nested apply's caller, `scan`).
    pub(crate) fn warning(&self, common: &GlobalArgs) -> RunWarning {
        RunWarning::new(
            PATCH_STALE,
            warning_detail(&self.purl, &self.detail(common)),
        )
    }
}

/// Add the `patch_stale` warning of each of `stale` that `env` does not
/// name yet: a nested apply names the ones it skipped, in its own words.
pub(crate) fn warn_once(
    env: &mut crate::json_envelope::Envelope,
    stale: &[StalePatch],
    common: &GlobalArgs,
) {
    if stale.is_empty() {
        return;
    }
    // The first detail at or after a prefix is the only one we need to
    // check. Keep the exact prefix test even for names containing ": ".
    let mut details: BTreeSet<_> = env
        .warnings
        .iter()
        .filter(|w| w.code == PATCH_STALE)
        .map(|w| w.detail.as_str())
        .collect();
    // Give new warnings stable slots so the index can borrow their
    // redacted details until we append them in input order.
    let mut pending = vec![None; stale.len()];
    let prune = OnceCell::new();
    for (patch, slot) in stale.iter().zip(&mut pending) {
        let mut named = warning_detail(&patch.purl, "");
        if details
            .range(named.as_str()..)
            .next()
            .is_some_and(|detail| detail.starts_with(&named))
        {
            continue;
        }
        named.push_str(&patch.detail_with_prune(common, &prune));
        let warning = slot.insert(RunWarning::new(PATCH_STALE, named));
        details.insert(warning.detail.as_str());
    }
    env.warnings.extend(pending.into_iter().flatten());
}

/// The detail of the run warning for the stale patch `purl` whose event
/// reason is `reason`.
pub(crate) fn warning_detail(purl: &str, reason: &str) -> String {
    format!("{}: {reason}", normalize_purl(purl))
}

/// The command that removes stale records, scoped to the tree `common`
/// names so it can be pasted as printed.
///
/// An apply that `get` or `scan` runs is handed its manifest path made
/// absolute. When that path is the default manifest of `--cwd`, the
/// command leaves the flag out, as the one the user typed did.
pub(crate) fn prune_command(common: &GlobalArgs) -> String {
    format!("socket-patch scan --prune{}", scope(common))
}

/// The command that restores the copy of `purl` that is still patched and
/// then drops its record, scoped like [`prune_command`], with `-g` added
/// for a copy only a global rollback reaches.
fn rollback_command(common: &GlobalArgs, purl: &str, copy: PatchedCopy) -> String {
    let scope = match copy {
        PatchedCopy::Global if !common.global && common.global_prefix.is_none() => {
            scope(&GlobalArgs {
                global: true,
                ..common.clone()
            })
        }
        _ => scope(common),
    };
    format!(
        "socket-patch rollback {}{scope}",
        crate::ui::shell_word(purl)
    )
}

/// The flags that pick the tree `common` names, as a pasteable suffix
/// (see [`crate::ui::scope_args`]), without a `--manifest-path` that is
/// the default manifest of `--cwd` spelled as an absolute path.
fn scope(common: &GlobalArgs) -> String {
    use socket_patch_core::constants::DEFAULT_PATCH_MANIFEST_PATH;
    let absolute = |path: std::path::PathBuf| std::path::absolute(&path).unwrap_or(path);
    let is_default = absolute(common.resolved_manifest_path())
        == absolute(common.cwd.join(DEFAULT_PATCH_MANIFEST_PATH));
    if is_default {
        crate::ui::scope_args(&GlobalArgs {
            manifest_path: DEFAULT_PATCH_MANIFEST_PATH.to_string(),
            ..common.clone()
        })
    } else {
        crate::ui::scope_args(common)
    }
}

/// The human notice for `stale` (empty when there is none): what is stale,
/// what the project uses instead, and the remedy. The records `scan
/// --prune` removes share one remedy line; a record it keeps has its own.
pub(crate) fn notice_lines(stale: &[StalePatch], common: &GlobalArgs) -> Vec<String> {
    if stale.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "Warning: {} stale (the project uses another version of the package; skipped):",
        plural(stale.len(), "manifest patch is", "manifest patches are")
    )];
    lines.extend(
        stale
            .iter()
            .map(|patch| format!("  - {} ({})", normalize_purl(&patch.purl), patch.found())),
    );
    let prunable = stale
        .iter()
        .filter(|patch| patch.still_patched.is_none())
        .count();
    for patch in stale {
        let Some(copy) = patch.still_patched else {
            continue;
        };
        let purl = normalize_purl(&patch.purl);
        let command = rollback_command(common, &patch.purl, copy);
        lines.push(match copy {
            PatchedCopy::Unloaded => format!(
                "A copy of {purl} that Bundler does not load is still on disk: run `{command}` \
                 to remove the patch from the manifest; it also restores the copy if an \
                 earlier release patched it."
            ),
            PatchedCopy::InScope | PatchedCopy::Global => format!(
                "A copy of {purl} on this machine is still patched: run `{command}` to restore \
                 it and remove the patch from the manifest."
            ),
        });
    }
    if prunable > 0 {
        lines.push(format!(
            "Run `{}` to remove {} from the manifest.",
            prune_command(common),
            match (prunable == stale.len(), prunable) {
                (true, 1) => "it",
                (true, _) => "them",
                (false, _) => "the rest",
            }
        ));
    }
    lines
}

/// Mark the `stale` patches whose record `scan --prune` keeps: a Cargo or
/// PyPI record with a copy of its version that is still patched (or cannot
/// be read to tell) where the project crawl no longer looks, by the very
/// rule the prune keeps it by, and which `rollback` reaches that copy.
/// Reads those copies, and only when a Cargo or PyPI record is stale.
///
/// A gem record with a copy of its version on disk is marked too
/// ([`PatchedCopy::Unloaded`]). Only a lockfile makes a gem record stale,
/// so the copy is one Bundler does not load, and the prune keeps the
/// record of any gem that is on disk.
pub(crate) async fn mark_still_patched(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    socket_dir: &std::path::Path,
    stale: &mut [StalePatch],
) {
    use crate::ecosystem_dispatch::{
        additional_rollback_scope, cargo_copies_still_patched, pypi_copies_still_patched_within,
    };
    let purls: Vec<String> = stale.iter().map(|patch| patch.purl.clone()).collect();
    let options = common.crawler_options();
    let blobs = socket_dir.join("blobs");
    let mut in_scope: HashSet<String> =
        cargo_copies_still_patched(manifest, &purls, &options, &blobs, false)
            .await
            .into_iter()
            .collect();
    in_scope
        .extend(pypi_copies_still_patched_within(manifest, &purls, &options, &blobs, false).await);
    let missing = |ecosystem| {
        purls
            .iter()
            .filter(move |p| Ecosystem::from_purl(p) == Some(ecosystem))
            .filter(|p| !in_scope.contains(*p))
    };
    let mut anywhere = HashSet::new();
    if let Some(global) = additional_rollback_scope(
        &options,
        Ecosystem::Cargo,
        missing(Ecosystem::Cargo).next().is_some(),
    )
    .await
    {
        anywhere.extend(
            cargo_copies_still_patched(manifest, missing(Ecosystem::Cargo), &global, &blobs, false)
                .await,
        );
    }
    if let Some(global) = additional_rollback_scope(
        &options,
        Ecosystem::Pypi,
        missing(Ecosystem::Pypi).next().is_some(),
    )
    .await
    {
        anywhere.extend(
            pypi_copies_still_patched_within(
                manifest,
                missing(Ecosystem::Pypi),
                &global,
                &blobs,
                false,
            )
            .await,
        );
    }
    let gems: Vec<String> = purls
        .iter()
        .filter(|purl| Ecosystem::from_purl(purl) == Some(Ecosystem::Gem))
        .cloned()
        .collect();
    let unloaded = if gems.is_empty() || common.is_global() {
        HashMap::new()
    } else {
        crate::ecosystem_dispatch::find_all_packages_for_rollback(
            &crate::ecosystem_dispatch::partition_purls(&gems, None),
            &options,
            true,
        )
        .await
    };
    for patch in stale.iter_mut() {
        patch.still_patched = if in_scope.contains(&patch.purl) {
            Some(PatchedCopy::InScope)
        } else if anywhere.contains(&patch.purl) {
            Some(PatchedCopy::Global)
        } else if unloaded.contains_key(&patch.purl) {
            Some(PatchedCopy::Unloaded)
        } else {
            None
        };
    }
}

/// Split `candidates` (manifest keys with no installed copy) by what
/// `known` (the purls of a lock inventory or of a crawl) says of them:
/// the stale ones, sorted, and the ones `known` says nothing about. A
/// candidate `known` holds at its own version is neither: the project
/// still uses that version.
///
/// Packages are compared as [`PurlKey`]s, so a name's spelling, a purl's
/// qualifiers and a release's spelling never make two of one package.
pub(crate) fn classify<'a>(
    candidates: &[String],
    known: impl IntoIterator<Item = &'a PurlKey>,
    evidence: Evidence,
) -> (Vec<StalePatch>, Vec<String>) {
    if candidates.is_empty() {
        return Default::default();
    }
    let mut by_package: HashMap<&str, Vec<&PurlKey>> = HashMap::new();
    for key in known {
        if let Some((package, _)) = key.package_and_version() {
            by_package.entry(package).or_default().push(key);
        }
    }
    let mut stale = Vec::new();
    let mut undecided = Vec::new();
    for purl in candidates {
        let key = PurlKey::new(purl);
        let Some((package, version)) = key.package_and_version() else {
            undecided.push(purl.clone());
            continue;
        };
        let Some(releases) = by_package.get(package) else {
            undecided.push(purl.clone());
            continue;
        };
        let others: Option<BTreeSet<&str>> = releases
            .iter()
            .map(|release| key.other_release(release))
            .collect();
        // `None`: some release is the candidate's own version.
        if let Some(others) = others.filter(|others| !others.is_empty()) {
            stale.push(StalePatch {
                purl: purl.clone(),
                version: version.to_string(),
                others: others.into_iter().map(str::to_string).collect(),
                evidence,
                still_patched: None,
            });
        }
    }
    stale.sort_by(|a, b| a.purl.cmp(&b.purl));
    (stale, undecided)
}

/// The `purls` for which an installed copy of another version of the
/// package says the project moved to it: only where a project's packages
/// are installed in a tree of its own (`node_modules`, a Python
/// environment, Composer's `vendor/`). A gem home, the Cargo registry, the
/// Go module cache, a Maven or Gradle repository and the NuGet packages
/// folder hold what every project on the machine installed, so a version
/// found there may be another project's, and only a lockfile says what
/// this one uses.
///
/// So does the interpreter a Python project with no environment of its
/// own installs into. A copy that is in its crawl only because the
/// manifest records the package does not count there, or the record would
/// be its own evidence, and no copy counts while an environment in the
/// project directory that the run did not read holds the record's own
/// version ([`PythonCrawler::whose_installed_version_is_the_projects`]).
/// The interpreter is asked only when `purls` holds a PyPI one.
pub(crate) async fn with_installed_evidence(common: &GlobalArgs, purls: &[String]) -> Vec<String> {
    let of = |ecosystem| {
        purls
            .iter()
            .filter(move |purl| Ecosystem::from_purl(purl) == Some(ecosystem))
            .cloned()
    };
    let pypi: Vec<String> = of(Ecosystem::Pypi).collect();
    let mut evident: Vec<String> = of(Ecosystem::Npm).chain(of(Ecosystem::Composer)).collect();
    if !pypi.is_empty() {
        evident.extend(
            PythonCrawler::new()
                .whose_installed_version_is_the_projects(&common.crawler_options(), &pypi)
                .await,
        );
    }
    evident
}

/// The releases the lockfiles of the project at `common.cwd` resolve for
/// `ecosystems`, as the stale rule reads them: the set `apply` and the
/// prunes go by ([`ProjectContext::lock_resolved`], the lock inventory and
/// what it leaves out though the lock names it), and the versions the
/// Bundler lock's other sections list, read only for the ecosystems asked
/// about.
///
/// [`ProjectContext::lock_resolved`]: crate::commands::context::ProjectContext::lock_resolved
async fn locked_releases(common: &GlobalArgs, mut ecosystems: HashSet<Ecosystem>) -> Vec<PurlKey> {
    use socket_patch_core::vendor::lock_inventory::{
        gem_locked_versions_in, gem_platform_only_purls_in, inventory_selected_in,
        npm_bundled_purls_in, DiskSnapshot, ProjectView,
    };
    let snapshot = DiskSnapshot::new(&common.cwd);
    let view = ProjectView::Snapshot(&snapshot);
    let mut locked = Vec::new();
    if ecosystems.contains(&Ecosystem::Gem) {
        // A readable Bundler lock lists every source and platform. Keep
        // partial registry evidence from locks Bundler would refuse.
        if let Some(listed) = gem_locked_versions_in(&view).await {
            ecosystems.remove(&Ecosystem::Gem);
            for (name, versions) in listed {
                locked.extend(
                    versions
                        .iter()
                        .map(|version| PurlKey::new(&format!("pkg:gem/{name}@{version}"))),
                );
            }
        } else {
            locked.extend(
                gem_platform_only_purls_in(&view)
                    .await
                    .iter()
                    .map(|p| PurlKey::new(p)),
            );
        }
    }
    // A copy the npm lock names only inside a dependency's bundle is
    // left out of the inventory, and is resolved all the same.
    if ecosystems.contains(&Ecosystem::Npm) {
        locked.extend(
            npm_bundled_purls_in(&view)
                .await
                .iter()
                .map(|p| PurlKey::new(p)),
        );
    }
    locked.extend(
        inventory_selected_in(&view, &ecosystems)
            .await
            .into_iter()
            .map(|entry| PurlKey::new(&entry.purl)),
    );
    locked
}

/// The `candidates` the project's lockfiles resolve at another version
/// only, and the ones no lockfile names.
pub(crate) async fn stale_by_lock(
    common: &GlobalArgs,
    candidates: &[String],
) -> (Vec<StalePatch>, Vec<String>) {
    let ecosystems: HashSet<Ecosystem> = candidates
        .iter()
        .filter_map(|p| Ecosystem::from_purl(PurlKey::new(p).as_str()))
        .collect();
    let locked = locked_releases(common, ecosystems).await;
    classify(candidates, &locked, Evidence::Lockfile)
}

/// The npm `purls` whose own version the lockfile of a project directory
/// below `--cwd` resolves: that project still uses the version, whatever
/// `--cwd`'s lockfiles or another project's installed tree hold.
///
/// Only the npm crawl reads the installed trees of the projects below
/// `--cwd` (every `node_modules` its walk finds); every other crawl reads
/// what `--cwd`'s own project installs or locks. So the directories asked
/// are the npm-family projects that walk reaches (`npm_projects_below`,
/// which leaves out the members of `--cwd`'s own workspace): a record one
/// of them resolves is one a run from `--cwd` patches as soon as that
/// project is installed. Each one's lockfiles are read as `--cwd`'s are
/// ([`locked_releases`]).
pub(crate) async fn resolved_below<'a>(
    common: &GlobalArgs,
    purls: impl Iterator<Item = &'a String>,
) -> HashSet<String> {
    let mut npm = purls
        .filter(|purl| Ecosystem::from_purl(purl) == Some(Ecosystem::Npm))
        .peekable();
    let mut resolved = HashSet::new();
    if npm.peek().is_none() {
        return resolved;
    }
    let projects = socket_patch_core::hosted::governing_root::npm_projects_below(&common.cwd).await;
    if projects.is_empty() {
        return resolved;
    }
    // For npm an exact release key answers the whole question. Keep
    // every manifest spelling of the release, including its variants.
    let mut unresolved: HashMap<PurlKey, Vec<&String>> = HashMap::new();
    for purl in npm {
        let key = PurlKey::new(purl);
        if key.package_and_version().is_some() {
            unresolved.entry(key).or_default().push(purl);
        }
    }
    for dir in projects {
        if unresolved.is_empty() {
            break;
        }
        let below = GlobalArgs {
            cwd: dir,
            ..common.clone()
        };
        for key in locked_releases(&below, HashSet::from([Ecosystem::Npm])).await {
            if let Some(matches) = unresolved.remove(&key) {
                resolved.extend(matches.into_iter().cloned());
            }
        }
    }
    resolved
}

/// The records of `stale` that stand, sorted and marked: without the ones
/// a lockfile below `--cwd` resolves ([`resolved_below`]), and with the
/// ones `scan --prune` keeps told apart ([`mark_still_patched`]). Every
/// stale verdict, of `apply` and of `scan`, goes through here.
pub(crate) async fn confirmed(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    socket_dir: &std::path::Path,
    mut stale: Vec<StalePatch>,
) -> Vec<StalePatch> {
    let in_use = resolved_below(common, stale.iter().map(|patch| &patch.purl)).await;
    stale.retain(|patch| !in_use.contains(&patch.purl));
    if stale.is_empty() {
        return stale;
    }
    stale.sort_by(|a, b| a.purl.cmp(&b.purl));
    mark_still_patched(common, manifest, socket_dir, &mut stale).await;
    stale
}

/// The stale ones among `candidates`: manifest keys no installed copy
/// matched and no lockfile resolves at their own version (sorted).
///
/// The project's lockfiles are asked first. The installed tree is crawled
/// only for the candidates no lockfile names, and only where the installed
/// tree is the project's own ([`with_installed_evidence`]). An npm record
/// the lockfile of a project directory below `--cwd` resolves is not stale
/// either way ([`confirmed`]). A global run has no project to
/// ask, and what is installed globally says nothing of the records of the
/// project in `--cwd`: nothing is stale there. `manifest` and `socket_dir`
/// tell which of the stale records `scan --prune` keeps
/// ([`mark_still_patched`]).
pub(crate) async fn detect(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    socket_dir: &std::path::Path,
    candidates: &[String],
) -> Vec<StalePatch> {
    if candidates.is_empty() || common.is_global() {
        return Vec::new();
    }
    let (mut stale, undecided) = stale_by_lock(common, candidates).await;
    let undecided = with_installed_evidence(common, &undecided).await;
    if !undecided.is_empty() {
        let ecosystems: Vec<String> = undecided
            .iter()
            .filter_map(|purl| Ecosystem::from_purl(purl))
            .map(|ecosystem| ecosystem.cli_name().to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let (installed, _, _) = crate::ecosystem_dispatch::crawl_ecosystems_for_name(
            &common.crawler_options(),
            Some(&ecosystems),
        )
        .await;
        let installed: Vec<PurlKey> = installed
            .iter()
            .map(|package| PurlKey::new(&package.purl))
            .collect();
        stale.extend(classify(&undecided, &installed, Evidence::Installed).0);
    }
    confirmed(common, manifest, socket_dir, stale).await
}

/// `purls` without the stale ones.
pub(crate) fn without(purls: &mut Vec<String>, stale: &[StalePatch]) {
    if !stale.is_empty() {
        let removed: HashSet<_> = stale.iter().map(|patch| &patch.purl).collect();
        purls.retain(|purl| !removed.contains(purl));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        common: GlobalArgs,
    }

    fn common(args: &[&str]) -> GlobalArgs {
        TestCli::try_parse_from(std::iter::once("socket-patch").chain(args.iter().copied()))
            .expect("arguments parse")
            .common
    }

    fn keys(purls: &[&str]) -> Vec<PurlKey> {
        purls.iter().map(|purl| PurlKey::new(purl)).collect()
    }

    fn candidates(purls: &[&str]) -> Vec<String> {
        purls.iter().map(|purl| (*purl).to_string()).collect()
    }

    const BUNDLED_LOCK: &str = r#"{"lockfileVersion":3,"packages":{
                "node_modules/host":{"version":"1.0.0","bundleDependencies":["widget"]},
                "node_modules/host/node_modules/widget":{"version":"2.0.0","inBundle":true}
            }}"#;

    #[tokio::test]
    async fn scoped_locks_include_bundled_copies_only_for_npm() {
        let tmp = tempfile::tempdir().unwrap();
        let args = common(&["--cwd", tmp.path().to_str().unwrap()]);
        std::fs::write(tmp.path().join("package-lock.json"), BUNDLED_LOCK).unwrap();
        std::fs::write(tmp.path().join("requirements.txt"), "httpx==0.28.1\n").unwrap();
        let mut npm = locked_releases(&args, HashSet::from([Ecosystem::Npm])).await;
        npm.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(npm, keys(&["pkg:npm/host@1.0.0", "pkg:npm/widget@2.0.0"]));
        assert_eq!(
            locked_releases(&args, HashSet::from([Ecosystem::Pypi])).await,
            keys(&["pkg:pypi/httpx@0.28.1"])
        );
    }

    /// Apply and prune use the same lock evidence. The stale check also
    /// sees the Gemfile.lock sections for gems from a checkout.
    #[tokio::test]
    #[serial_test::serial]
    async fn all_scoped_locks_match_apply_and_prune_plus_bundler_checkout_sources() {
        let _env = crate::bundler_env_unset();
        use crate::commands::context::ProjectContext;
        let tmp = tempfile::tempdir().unwrap();
        let args = common(&["--cwd", tmp.path().to_str().unwrap()]);
        let write = |file: &str, body: &str| std::fs::write(tmp.path().join(file), body).unwrap();
        write("package-lock.json", BUNDLED_LOCK);
        write("requirements.txt", "httpx==0.28.1\n");
        write("Cargo.lock", "version = 3\n[[package]]\nname = \"bytes\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
        write(
            "go.sum",
            "example.org/lib v1.0.0 h1:4idEAncQnU5cB7BeOkPtxjfCSye0AAm1R0RVIqJ+Jmg=\n",
        );
        write(
            "composer.lock",
            r#"{"packages":[{"name":"example/lib","version":"v3.5.0",
            "dist":{"type":"zip","url":"https://example.org/lib.zip"}}]}"#,
        );
        write("Gemfile.lock", "GIT\n  remote: https://example.org/remote.git\n  specs:\n    remote (1.0.0)\n\n\
            PATH\n  remote: .\n  specs:\n    local (2.0.0)\n\n\
            GEM\n  remote: https://rubygems.org/\n  specs:\n    native (2.0.0-arm64-darwin)\n    rack (2.2.8)\n");
        let mut expected = ProjectContext::new(&args).lock_resolved().await;
        for key in keys(&[
            "pkg:npm/widget@2.0.0",
            "pkg:gem/native@2.0.0",
            "pkg:gem/rack@2.2.8",
            "pkg:cargo/bytes@1.0.0",
            "pkg:golang/example.org/lib@v1.0.0",
            "pkg:composer/example/lib@3.5.0",
            "pkg:pypi/httpx@0.28.1",
        ]) {
            assert!(expected.contains(&key), "missing {key:?} from {expected:?}");
        }
        expected.extend(keys(&["pkg:gem/local@2.0.0", "pkg:gem/remote@1.0.0"]));
        let all = Ecosystem::all().iter().copied().collect();
        let actual: HashSet<_> = locked_releases(&args, all).await.into_iter().collect();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn scoped_locks_keep_gem_platforms_and_non_registry_sections() {
        let _env = crate::bundler_env_unset();
        let tmp = tempfile::tempdir().unwrap();
        let args = common(&["--cwd", tmp.path().to_str().unwrap()]);
        std::fs::write(tmp.path().join("Gemfile.lock"), "PATH\n  remote: .\n  specs:\n    local (2.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    native (2.0.0-arm64-darwin)\n").unwrap();
        std::fs::write(tmp.path().join("requirements.txt"), "httpx==0.28.1\n").unwrap();
        let gems = candidates(&["pkg:gem/native@1.0.0", "pkg:gem/local@1.0.0"]);
        let mut locked = locked_releases(&args, HashSet::from([Ecosystem::Gem])).await;
        locked.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(
            locked,
            keys(&["pkg:gem/local@2.0.0", "pkg:gem/native@2.0.0"])
        );
        let mut all = gems;
        all.push("pkg:pypi/httpx@0.27.0".into());
        let (stale, unknown) = stale_by_lock(&args, &all).await;
        assert!(unknown.is_empty());
        assert_eq!(stale.len(), all.len());
    }

    #[test]
    fn another_version_of_the_package_makes_a_record_stale() {
        let (stale, undecided) = classify(
            &candidates(&["pkg:npm/widget@1.0.0", "pkg:npm/@scope/gadget@2.1.0"]),
            &keys(&[
                "pkg:npm/widget@2.0.0",
                "pkg:npm/widget@3.0.0",
                "pkg:npm/@scope/gadget@2.2.0",
                "pkg:npm/unrelated@1.0.0",
            ]),
            Evidence::Lockfile,
        );
        assert_eq!(
            stale,
            vec![
                StalePatch {
                    purl: "pkg:npm/@scope/gadget@2.1.0".to_string(),
                    version: "2.1.0".to_string(),
                    others: vec!["2.2.0".to_string()],
                    evidence: Evidence::Lockfile,
                    still_patched: None,
                },
                StalePatch {
                    purl: "pkg:npm/widget@1.0.0".to_string(),
                    version: "1.0.0".to_string(),
                    others: vec!["2.0.0".to_string(), "3.0.0".to_string()],
                    evidence: Evidence::Lockfile,
                    still_patched: None,
                },
            ]
        );
        assert!(undecided.is_empty());
    }

    /// A package the project shows no sign of is not stale: the caller
    /// keeps looking, and with nothing found it stays not installed.
    #[test]
    fn a_package_nothing_names_is_undecided() {
        let (stale, undecided) = classify(
            &candidates(&["pkg:npm/widget@1.0.0", "not-a-purl"]),
            &keys(&["pkg:npm/widget-extra@1.0.0", "pkg:pypi/widget@2.0.0"]),
            Evidence::Installed,
        );
        assert!(stale.is_empty());
        assert_eq!(
            undecided,
            candidates(&["pkg:npm/widget@1.0.0", "not-a-purl"])
        );
    }

    /// The record's own version among the known purls settles it: the
    /// project still uses that version (a crate that is locked and not
    /// fetched yet), whatever other versions sit beside it.
    #[test]
    fn the_records_own_version_is_neither_stale_nor_undecided() {
        let (stale, undecided) = classify(
            &candidates(&["pkg:cargo/widget@1.0.0"]),
            &keys(&["pkg:cargo/widget@1.0.0", "pkg:cargo/widget@2.0.0"]),
            Evidence::Lockfile,
        );
        assert!(stale.is_empty());
        assert!(undecided.is_empty());
    }

    /// Identity is the canonical purl's: a name spelled another way, a
    /// qualifier and an equal PEP 440 spelling are the same release.
    #[test]
    fn spelling_does_not_make_a_record_stale() {
        let (stale, undecided) = classify(
            &candidates(&[
                "pkg:pypi/Widget_Kit@1.0?artifact_id=abc",
                "pkg:pypi/gadget@2.0.0",
            ]),
            &keys(&["pkg:pypi/widget-kit@1.0.0", "pkg:pypi/Gadget@2.1"]),
            Evidence::Lockfile,
        );
        assert_eq!(stale.len(), 1, "{stale:?}");
        assert_eq!(stale[0].purl, "pkg:pypi/gadget@2.0.0");
        assert_eq!(stale[0].others, vec!["2.1".to_string()]);
        assert!(undecided.is_empty());
    }

    fn stale(others: &[&str], evidence: Evidence) -> StalePatch {
        StalePatch {
            purl: "pkg:npm/widget@1.0.0".to_string(),
            version: "1.0.0".to_string(),
            others: others.iter().map(|v| (*v).to_string()).collect(),
            evidence,
            still_patched: None,
        }
    }

    #[test]
    fn warnings_keep_the_first_detail_for_each_normalized_name() {
        use crate::json_envelope::{Command, Envelope};
        let common = common(&[]);
        let mut env = Envelope::new(Command::Scan);
        env.warnings.push(RunWarning::new(
            PATCH_STALE,
            "pkg:npm/@org/tool@1: reported by apply",
        ));
        env.warnings.push(RunWarning::new(
            "other",
            "pkg:npm/widget@1: a different warning",
        ));
        let patches = [
            "pkg:npm/widget@10",
            "pkg:npm/%40org/tool@1",
            "pkg:npm/widget@1",
            "pkg:npm/widget@10",
            "pkg:npm/x%3A%20y@1",
            "pkg:npm/x%3A%20z@1",
        ]
        .map(|purl| StalePatch {
            purl: purl.to_string(),
            ..stale(&["2"], Evidence::Project)
        });
        warn_once(&mut env, &patches, &common);
        warn_once(&mut env, &patches, &common);
        assert_eq!(env.warnings.len(), 6);
        assert_eq!(
            env.warnings[0].detail,
            "pkg:npm/@org/tool@1: reported by apply"
        );
        for (warning, index) in env.warnings[2..].iter().zip([0, 2, 4, 5]) {
            assert_eq!(warning.code, PATCH_STALE);
            assert_eq!(warning.detail, patches[index].warning(&common).detail);
        }
    }

    /// A record `scan --prune` keeps names the `rollback` that restores
    /// its still-patched copy, in the reason and on a line of its own.
    /// Installed evidence counts only where the tree is the project's
    /// own, and a global run has no project: nothing is stale there.
    #[tokio::test]
    async fn shared_stores_and_global_runs_give_no_installed_evidence() {
        let tmp = tempfile::tempdir().unwrap();
        // Not a Python project: nothing asks the interpreter on `PATH`.
        let project = common(&["--cwd", tmp.path().to_str().unwrap()]);
        let own = candidates(&[
            "pkg:npm/a@1.0.0",
            "pkg:composer/a/b@1.0.0",
            "pkg:pypi/a@1.0.0",
        ]);
        let shared = candidates(&[
            "pkg:gem/a@1.0.0",
            "pkg:cargo/a@1.0.0",
            "pkg:golang/a.example/b@v1.0.0",
            "pkg:maven/a/b@1.0.0",
            "pkg:nuget/a@1.0.0",
        ]);
        let every: Vec<String> = shared.iter().chain(&own).cloned().collect();
        assert_eq!(with_installed_evidence(&project, &every).await, own);
        let global = common(&["--global", "--cwd", tmp.path().to_str().unwrap()]);
        let manifest = PatchManifest::default();
        let found = detect(
            &global,
            &manifest,
            &tmp.path().join(".socket"),
            &["pkg:npm/widget@1.0.0".to_string()],
        )
        .await;
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_record_whose_copy_is_still_patched_names_rollback() {
        let default = common(&[]);
        let kept = StalePatch {
            purl: "pkg:cargo/gadget@1.0.0".to_string(),
            still_patched: Some(PatchedCopy::InScope),
            ..stale(&["1.1.0"], Evidence::Lockfile)
        };
        assert_eq!(
            kept.detail(&default),
            "The patch is for 1.0.0, but the project lockfile resolves 1.1.0 (stale patch); a \
             copy of 1.0.0 on this machine is still patched, so run `socket-patch rollback \
             pkg:cargo/gadget@1.0.0` to restore it and remove the patch from the manifest"
        );
        assert_eq!(
            notice_lines(
                &[stale(&["2.0.0"], Evidence::Lockfile), kept.clone()],
                &default
            ),
            vec![
                "Warning: 2 manifest patches are stale (the project uses another version of the \
                 package; skipped):"
                    .to_string(),
                "  - pkg:npm/widget@1.0.0 (the project lockfile resolves 2.0.0)".to_string(),
                "  - pkg:cargo/gadget@1.0.0 (the project lockfile resolves 1.1.0)".to_string(),
                "A copy of pkg:cargo/gadget@1.0.0 on this machine is still patched: run \
                 `socket-patch rollback pkg:cargo/gadget@1.0.0` to restore it and remove the \
                 patch from the manifest."
                    .to_string(),
                "Run `socket-patch scan --prune` to remove the rest from the manifest.".to_string(),
            ]
        );
        // With nothing to prune, the prune line is left out.
        let scoped = common(&["--cwd", "app"]);
        let lines = notice_lines(std::slice::from_ref(&kept), &scoped);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[2].contains("`socket-patch rollback pkg:cargo/gadget@1.0.0 --cwd app`"),
            "{lines:?}"
        );
        // A copy only a global rollback reaches: the command says so, once.
        let elsewhere = StalePatch {
            still_patched: Some(PatchedCopy::Global),
            ..kept
        };
        assert!(
            elsewhere
                .detail(&scoped)
                .contains("`socket-patch rollback pkg:cargo/gadget@1.0.0 --cwd app -g`"),
            "{}",
            elsewhere.detail(&scoped)
        );
        assert!(
            elsewhere
                .detail(&common(&["--global"]))
                .contains("`socket-patch rollback pkg:cargo/gadget@1.0.0 -g`"),
            "{}",
            elsewhere.detail(&common(&["--global"]))
        );
    }

    #[test]
    fn the_reason_names_the_other_version_and_the_remedy() {
        let default = common(&[]);
        assert_eq!(
            stale(&["2.0.0"], Evidence::Lockfile).detail(&default),
            "The patch is for 1.0.0, but the project lockfile resolves 2.0.0 (stale patch); \
             run `socket-patch scan --prune` to remove it from the manifest"
        );
        assert_eq!(
            stale(&["2.0.0"], Evidence::Installed).detail(&default),
            "The patch is for 1.0.0, but 2.0.0 is installed (stale patch); run `socket-patch \
             scan --prune` to remove it from the manifest"
        );
        assert_eq!(
            stale(&["2.0.0", "3.0.0"], Evidence::Installed).found(),
            "2.0.0, 3.0.0 are installed"
        );
        assert_eq!(
            stale(&["2", "3", "4", "5", "6"], Evidence::Lockfile).found(),
            "the project lockfile resolves 2, 3, 4 and 2 more"
        );
        assert_eq!(
            stale(&["2.0.0"], Evidence::Project).found(),
            "the project uses 2.0.0"
        );
    }

    /// The remedy repeats the flags that pick the tree, so it prunes the
    /// manifest the run read.
    #[test]
    fn the_remedy_is_scoped_to_the_tree_the_run_read() {
        let scoped = common(&["--cwd", "app", "--ecosystems", "npm"]);
        assert_eq!(
            prune_command(&scoped),
            "socket-patch scan --prune --cwd app --ecosystems npm"
        );
        // A nested apply's absolute path to the default manifest of
        // `--cwd` is left out; any other manifest is named.
        let nested = GlobalArgs {
            manifest_path: std::path::absolute("app/.socket/manifest.json")
                .unwrap()
                .display()
                .to_string(),
            ..scoped.clone()
        };
        assert_eq!(prune_command(&nested), prune_command(&scoped));
        let elsewhere = common(&["--manifest-path", "other/manifest.json"]);
        assert_eq!(
            prune_command(&elsewhere),
            "socket-patch scan --prune --manifest-path other/manifest.json"
        );
        let event = stale(&["2.0.0"], Evidence::Lockfile).event(&scoped);
        assert_eq!(event.action, PatchAction::Skipped);
        assert_eq!(event.error_code.as_deref(), Some(PATCH_STALE));
        assert!(
            event.reason.as_deref().is_some_and(
                |r| r.contains("`socket-patch scan --prune --cwd app --ecosystems npm`")
            ),
            "{event:?}"
        );
    }

    #[test]
    fn the_notice_names_each_stale_patch_once() {
        let default = common(&[]);
        assert!(notice_lines(&[], &default).is_empty());
        assert_eq!(
            notice_lines(&[stale(&["2.0.0"], Evidence::Lockfile)], &default),
            vec![
                "Warning: 1 manifest patch is stale (the project uses another version of the \
                 package; skipped):"
                    .to_string(),
                "  - pkg:npm/widget@1.0.0 (the project lockfile resolves 2.0.0)".to_string(),
                "Run `socket-patch scan --prune` to remove it from the manifest.".to_string(),
            ]
        );
        let two = [
            stale(&["2.0.0"], Evidence::Lockfile),
            StalePatch {
                purl: "pkg:npm/gadget@0.1.0".to_string(),
                ..stale(&["0.2.0"], Evidence::Installed)
            },
        ];
        let lines = notice_lines(&two, &default);
        assert_eq!(
            lines[0],
            "Warning: 2 manifest patches are stale (the project uses another version of the \
             package; skipped):"
        );
        assert_eq!(lines[2], "  - pkg:npm/gadget@0.1.0 (0.2.0 is installed)");
        assert_eq!(
            lines[3],
            "Run `socket-patch scan --prune` to remove them from the manifest."
        );
    }
}
