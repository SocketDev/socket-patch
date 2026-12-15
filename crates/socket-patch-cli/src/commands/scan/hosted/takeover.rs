//! The staged vendored → hosted mode takeover.
//!
//! A purl this run is about to redirect may still be VENDORED: for cargo a
//! committed `[patch.crates-io]` path entry, a detached Cargo.lock entry and
//! a committed copy; for the npm family a `file:./.socket/vendor/…` lock
//! resolution (plus a berry `resolutions` pin) and its committed tarball;
//! for golang the vendor-owned go.mod `replace` and its module copy; for
//! pypi the vendored lock / requirements source; for composer the
//! vendored `composer.lock` path entry and its copy; for a Gradle build the
//! vendored JVM wiring — each with its vendored ledger entry. The hosted
//! rewriters cannot pin over that wiring, so the takeover reverts it first
//! (the per-purl machinery `vendor --revert` runs), which also hands the
//! rewriter the PRISTINE registry lock fragment to pin.
//!
//! Every step is staged in the run's [`GroupCommit`], never on disk:
//!
//! 1. [`Takeover::plan`] picks the purls in reach
//!    ([`socket_patch_core::hosted::takeover::in_reach`]) and refuses the
//!    ones that cannot be reverted at all (linked wiring, cargo wiring with
//!    no ledger entry).
//! 2. [`Takeover::stage`] reverts each purl into the overlay, under a
//!    savepoint: a revert that fails or keeps drifted wiring is rolled back
//!    and refused. A yarn-berry entry is first checked against the berry
//!    project gates on the pre-revert project (its revert re-renders
//!    `package.json`). The artifact deletions wait for the commit
//!    ([`GroupCommit::defer_removals`]).
//! 3. The hosted rewrite reads the overlay, so it plans against the
//!    reverted project. A staged purl it does not pin is RETRACTED
//!    ([`Takeover::retract`]): the whole overlay goes back to its pre-revert
//!    state, the purl is refused (it stays vendored, byte for byte) and the
//!    others are staged and rewritten again.
//! 4. The caller writes the hosted pins into the same overlay, saves the
//!    vendored ledger without the migrated entries, and commits once: the
//!    revert and the hosted pins reach the disk together or not at all.
//!
//! A dry run runs the same steps and drops the overlay instead of
//! committing, so it reports exactly what the wet run would do.

use std::collections::{BTreeMap, BTreeSet};

use socket_patch_core::hosted::engine::{Candidate, Refusal, SkippedPatch};
use socket_patch_core::patch::redirect::RewriteWarning;
use socket_patch_core::utils::group_commit::{GroupCommit, Savepoint};
use socket_patch_core::utils::purl::{purl_parts, strip_purl_qualifiers};
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vendor::{RevertOutcome, VendorEntry, VendorState, RESIDUAL_REFERENCE_CODE};

/// The warning that announces a staged takeover the run did not complete:
/// the purl stays vendored.
const KEPT_VENDORED: &str = "redirect_takeover_kept_vendored";

/// The warning code of a takeover refused because its revert failed or
/// would keep vendored wiring.
const REVERT_FAILED: &str = "redirect_vendored_revert_failed";

/// The skip reason of a staged takeover whose purl the hosted rewrite did
/// not pin, when no rewriter warning names the cause.
const NOT_PINNED: &str = "redirect_takeover_not_pinned";

/// One purl whose vendored state the overlay holds reverted.
struct Staged {
    purl: String,
    uuid: String,
    entry: VendorEntry,
    /// A renamed Bundler pair uses the paths staged by the revert.
    /// An already restored pair stages no edits.
    gem_files: Option<Vec<String>>,
    /// The revert's own advisories that outlive the takeover (vlt's
    /// reinstall notice, a deleted wiring file).
    advisories: Vec<serde_json::Value>,
}

/// A vendored → hosted takeover in progress (see the module docs).
pub(super) struct Takeover {
    /// The overlay as it was before any revert: what [`Self::retract`]
    /// rolls back to.
    base: Option<Savepoint>,
    /// The purls to revert, with their ledger entries, in candidate order.
    attempts: Vec<(String, String, VendorEntry)>,
    staged: Vec<Staged>,
    /// Refusals, in order.
    warnings: Vec<serde_json::Value>,
    /// Rewriter warnings that explained a retracted purl (the final rewrite
    /// no longer reports them once the purl left the rewrite set).
    explained: Vec<RewriteWarning>,
}

/// What a finished takeover did (or, on `--dry-run`, would do).
pub(super) struct Finished {
    /// Refusals and the per-purl takeover announcements, reported after the
    /// rewriters' own warnings.
    pub warnings: Vec<serde_json::Value>,
    /// The purls migrated (or to be migrated) from vendored to hosted.
    pub migrated: Vec<String>,
    /// The files their revert touches. Human output counts `rewritten ∪
    /// files`: a revert can touch a wiring file the hosted rewriter does not
    /// also rewrite (a Gemfile line, a uv source).
    pub files: BTreeSet<String>,
}

impl Takeover {
    /// Pick the candidates in a takeover's reach (step 1). Refused purls
    /// move from `candidates` into `skipped`. `Err` is the linked-wiring
    /// refusal: nothing was written.
    pub(super) async fn plan(
        common: &crate::args::GlobalArgs,
        group: &GroupCommit,
        candidates: &mut Vec<Candidate>,
        vendor_state: &std::io::Result<VendorState>,
        skipped: &mut Vec<SkippedPatch>,
    ) -> Result<Self, Refusal> {
        use socket_patch_core::hosted::takeover;
        let mut out = Takeover {
            base: Some(group.savepoint()),
            attempts: Vec::new(),
            staged: Vec::new(),
            warnings: Vec::new(),
            explained: Vec::new(),
        };
        if !takeover::any_takeover_ecosystem(candidates.iter().map(|c| c.purl.as_str())) {
            return Ok(out);
        }
        let mut refused: Vec<String> = Vec::new();
        let lookup = vendor_state
            .as_ref()
            .ok()
            .map(|s| socket_patch_core::vendor::entry_lookup(&s.entries));
        for candidate in candidates.iter() {
            let purl = &candidate.purl;
            let entry = lookup
                .as_ref()
                .and_then(|find| find(strip_purl_qualifiers(purl)));
            if !takeover::in_reach(purl, entry) {
                continue;
            }
            match entry {
                Some(entry) => out.attempts.push((
                    purl.clone(),
                    candidate.dep.patch_uuid.clone(),
                    entry.clone(),
                )),
                // No usable ledger entry. If socket-owned vendored wiring
                // for this crate is nevertheless present, the ledger is
                // missing or corrupt — the originals needed to revert are
                // unrecoverable, so redirecting on top would wedge the
                // project. Refuse. (Cargo-only probe: Socket-owned
                // `[patch.crates-io]` entries for exactly this name@version
                // in the root Cargo.toml or a legacy `.cargo/config*`. An
                // npm purl in this state falls through to the rewriters' own
                // per-flavor diagnostics.)
                None => {
                    let Some((_, name, version)) =
                        purl_parts(purl).filter(|(ty, _, _)| ty == "cargo")
                    else {
                        continue;
                    };
                    if socket_patch_core::vendor::cargo::socket_wiring_present(
                        &common.cwd,
                        &name,
                        &version,
                    )
                    .await
                    {
                        refused.push(purl.clone());
                        skipped.push(SkippedPatch::new(
                            purl,
                            &candidate.dep.patch_uuid,
                            "vendored_revert_failed",
                        ));
                        out.warnings.push(serde_json::json!({
                            "code": REVERT_FAILED,
                            "detail": format!(
                                "{purl} has socket-owned vendored `[patch.crates-io]` \
                                 wiring but no usable vendored ledger entry \
                                 (.socket/vendor/state.json is missing or corrupt); NOT \
                                 redirected — restore the ledger or remove the vendored \
                                 wiring manually, then re-run"
                            ),
                        }));
                    }
                }
            }
        }
        // NON-UTF-8 PRE-CHECK — the GUARD's undecodable-file rule
        // (`engine::undecodable_guard`), checked before any revert is
        // staged (and under --dry-run too), on the project as it is on disk.
        if !out.attempts.is_empty() {
            let view = socket_patch_core::vendor::lock_inventory::ProjectView::Disk(&common.cwd);
            let read = socket_patch_core::hosted::engine::read_candidate_files(
                &view,
                &BTreeSet::new(),
                candidates,
            )
            .await;
            if let Some(refusal) = socket_patch_core::hosted::engine::undecodable_guard(
                &read.undecodable_reads,
                candidates,
            )
            .or_else(|| {
                socket_patch_core::hosted::engine::undecodable_maven_guard(
                    &read.undecodable_maven_poms,
                    candidates,
                )
            }) {
                return Err(refusal);
            }
        }
        // SYMLINK PRE-CHECK — the same rule as the hosted SYMLINK GUARD,
        // applied to each ledger entry's recorded wiring (the revert
        // backends also stage and rename over the file), dry runs included.
        let wiring = out
            .attempts
            .iter()
            .flat_map(|(_, _, entry)| entry.wiring.iter().map(|w| w.file.as_str()));
        if let Some(linked) = socket_patch_core::utils::fs::first_symlink(&common.cwd, wiring).await
        {
            return Err(socket_patch_core::hosted::engine::symlink_refusal(linked));
        }
        candidates.retain(|c| !refused.contains(&c.purl));
        Ok(out)
    }

    /// The uuids of the purls staged now.
    pub(super) fn staged_uuids(&self) -> BTreeSet<String> {
        self.staged.iter().map(|s| s.uuid.clone()).collect()
    }

    /// Whether any purl is (still) staged.
    pub(super) fn is_staged(&self) -> bool {
        !self.staged.is_empty()
    }

    /// Revert every pending attempt into `group`'s overlay (step 2). A
    /// revert that fails, or that leaves drifted wiring in place, is rolled
    /// back and refused.
    pub(super) async fn stage(
        &mut self,
        common: &crate::args::GlobalArgs,
        group: &GroupCommit,
        candidates: &mut Vec<Candidate>,
        skipped: &mut Vec<SkippedPatch>,
    ) {
        // Judged once, before any revert of this pass (`stage` runs on the
        // pre-takeover overlay, a retraction having rolled back to it).
        let berry_gate = if self.attempts.iter().any(|(_, _, e)| is_berry_entry(e)) {
            berry_project_gate(common).await
        } else {
            None
        };
        for (purl, uuid, entry) in std::mem::take(&mut self.attempts) {
            if let Some(gate) = berry_gate.as_ref().filter(|_| is_berry_entry(&entry)) {
                self.warnings
                    .push(serde_json::json!({ "code": &gate.code, "detail": &gate.detail }));
                self.warnings.push(kept_vendored(&purl, &gate.code));
                skipped.push(SkippedPatch::new(&purl, &uuid, &gate.code));
                candidates.retain(|c| c.purl != purl);
                continue;
            }
            let savepoint = group.savepoint();
            let outcome =
                crate::commands::vendor::dispatch_takeover_revert(&entry, &common.cwd).await;
            let refusal = if !outcome.success {
                Some(serde_json::json!({
                    "code": REVERT_FAILED,
                    "detail": format!(
                        "{purl} is vendored and its vendored state could not be \
                         reverted ({}); NOT switched to hosted — run `socket-patch vendor \
                         --revert` to clean up, then re-run `scan --mode hosted`",
                        outcome.error.as_deref().unwrap_or("unknown error")
                    ),
                }))
            } else if let Some(residual) = residual_only_keep(&outcome) {
                if socket_patch_core::crawlers::Ecosystem::from_purl(&purl)
                    == Some(socket_patch_core::crawlers::Ecosystem::Gem)
                {
                    Some(serde_json::json!({
                        "code": REVERT_FAILED,
                        "detail": format!("{purl} remains vendored because {residual}. Check Gemfile, Gemfile.lock, gems.rb and gems.locked for references to the vendored gem before retrying the hosted scan"),
                    }))
                } else {
                    // Nothing drifted: another project file (an exported
                    // requirements file) still installs from the vendored
                    // wheel. Name it, not a drift.
                    let pin = purl
                        .strip_prefix("pkg:pypi/")
                        .map(|rest| rest.split(['?', '#']).next().unwrap_or(rest))
                        .and_then(|rest| rest.split_once('@'))
                        .map_or_else(
                            || "the registry release".to_string(),
                            |(name, version)| format!("`{name}=={version}`"),
                        );
                    Some(serde_json::json!({
                        "code": REVERT_FAILED,
                        "detail": format!(
                            "{purl} is vendored and another project file still installs from its \
                             vendored wheel ({residual}), so it is left in place; NOT switched to hosted — \
                             first replace the wheel path in that file with {pin} by hand (the lock is \
                             still vendored, so a re-export now would name the wheel again), re-run \
                             `scan --mode hosted`, and only then re-export the file from the rewired lock"
                        ),
                    }))
                }
            } else if outcome.kept_artifact
                || (outcome.drift_skipped() && !outcome.dependency_moved_on())
            {
                // A wiring record drifted or the revert kept the artifact,
                // so the project may still resolve through it and the
                // ledger entry holds the only recorded originals (the
                // RevertOutcome contract): keep both and refuse, exactly as
                // `vendor --revert` reports it skipped. A revert that
                // finished because the dependency had moved on is neither.
                Some(serde_json::json!({
                    "code": REVERT_FAILED,
                    "detail": format!(
                        "{purl} is vendored and part of its vendored wiring was edited since \
                         vendoring, so it is left in place; NOT switched to hosted — restore or \
                         remove that wiring (`socket-patch vendor --revert` lists it), then re-run \
                         `scan --mode hosted`"
                    ),
                }))
            } else {
                None
            };
            if let Some(warning) = refusal {
                group.rollback_to(savepoint);
                self.warnings.push(warning);
                skipped.push(SkippedPatch::new(&purl, &uuid, "vendored_revert_failed"));
                candidates.retain(|c| c.purl != purl);
                continue;
            }
            let advisories = outcome
                .warnings
                .iter()
                .filter(|w| {
                    w.code == socket_patch_core::vendor::vlt_lock::REINSTALL_REQUIRED
                        || w.code == "vendor_lockfile_missing"
                })
                .map(|w| serde_json::json!({ "code": w.code, "detail": w.detail }))
                .collect();
            // Count the staged writes. An untouched file on disk (None)
            // and an earlier staged removal (Some(false)) are neither
            // edits of this revert nor evidence for the old ledger paths.
            let gem_files = (socket_patch_core::crawlers::Ecosystem::from_purl(&purl)
                == Some(socket_patch_core::crawlers::Ecosystem::Gem))
            .then(|| {
                ["Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"]
                    .into_iter()
                    .filter(|rel| {
                        socket_patch_core::utils::group_commit::exists(&common.cwd.join(rel))
                            == Some(true)
                    })
                    .map(str::to_owned)
                    .collect()
            });
            self.staged.push(Staged {
                gem_files,
                purl,
                uuid,
                entry,
                advisories,
            });
        }
    }

    /// The staged purls the rewrite did not pin (`confirmed` is the
    /// rewrite's `(purl, uuid)` list), or pinned only partly: a yarn.lock
    /// `npm:` alias entry the vendored wiring had repointed, which the
    /// hosted rewrite leaves on the registry (`alias_skipped`, the
    /// rewrite's `RewriteResult::alias_skipped_entries`). Committing that
    /// takeover would un-patch the alias copy, so it is retracted like a
    /// purl with no pin at all.
    pub(super) fn unpinned(
        &self,
        confirmed: &[(String, String)],
        alias_skipped: &BTreeMap<String, BTreeSet<String>>,
    ) -> Vec<String> {
        self.staged
            .iter()
            .filter(|s| {
                !confirmed.iter().any(|(_, uuid)| *uuid == s.uuid)
                    || alias_skipped
                        .get(&s.uuid)
                        .is_some_and(|skipped| unwires_alias_copy(&s.entry, skipped))
            })
            .map(|s| s.uuid.clone())
            .collect()
    }

    /// Undo every staged revert and refuse the purls of `unpinned` (uuids):
    /// they stay vendored. The rest are staged again from the pristine
    /// overlay (step 3); the caller then rewrites again. `warnings` are the
    /// rewrite's own warnings, which explain why a purl was not pinned.
    pub(super) async fn retract(
        &mut self,
        common: &crate::args::GlobalArgs,
        group: &GroupCommit,
        unpinned: &[String],
        warnings: &[RewriteWarning],
        candidates: &mut Vec<Candidate>,
        skipped: &mut Vec<SkippedPatch>,
    ) {
        if let Some(base) = self.base.take() {
            group.rollback_to(base);
        }
        self.base = Some(group.savepoint());
        for staged in std::mem::take(&mut self.staged) {
            if !unpinned.contains(&staged.uuid) {
                self.attempts.push((staged.purl, staged.uuid, staged.entry));
                continue;
            }
            let dep = candidates
                .iter()
                .find(|c| c.dep.patch_uuid == staged.uuid)
                .map(|c| &c.dep);
            let code = match skipped.iter().find(|s| s.uuid == staged.uuid) {
                // Already skipped with its own reason (unavailable wheel
                // metadata, a withheld artifact, ...).
                Some(skip) => skip.reason.clone(),
                None => {
                    let (code, explained) =
                        explain(&common.cwd, &staged.entry, dep, warnings).await;
                    skipped.push(SkippedPatch::new(&staged.purl, &staged.uuid, &code));
                    for w in explained {
                        if !self.explained.contains(&w) {
                            self.explained.push(w);
                        }
                    }
                    code
                }
            };
            self.warnings.push(kept_vendored(&staged.purl, &code));
            candidates.retain(|c| c.dep.patch_uuid != staged.uuid);
        }
        self.stage(common, group, candidates, skipped).await;
    }

    /// Settle the takeover once the rewrite pins every staged purl (step 4's
    /// bookkeeping): announce each one, and on a wet run drop its entry
    /// from the in-memory vendored ledger, which the caller saves into the
    /// overlay before the commit. `final_warnings` are the last rewrite's
    /// warnings: the explanations it no longer reports are carried here.
    pub(super) fn finish(
        self,
        dry_run: bool,
        vendor_state: &mut std::io::Result<VendorState>,
        final_warnings: &[RewriteWarning],
    ) -> Finished {
        let mut warnings: Vec<serde_json::Value> = self
            .explained
            .iter()
            .filter(|w| !final_warnings.contains(w))
            .map(|w| serde_json::json!({ "code": w.code, "detail": w.detail }))
            .collect();
        warnings.extend(self.warnings);
        let mut migrated = Vec::new();
        let mut files = BTreeSet::new();
        for staged in self.staged {
            let purl = &staged.purl;
            warnings.push(if dry_run {
                serde_json::json!({
                    "code": "redirect_would_revert_vendored",
                    "detail": format!(
                        "{purl} is currently vendored; the hosted wiring will \
                         revert its vendored wiring, ledger entry, and committed \
                         artifact first, then switch to hosted (mode takeover)"
                    ),
                })
            } else {
                serde_json::json!({
                    "code": "redirect_takeover_reverted_vendored",
                    "detail": format!(
                        "{purl} was vendored; reverted its vendored wiring, ledger \
                         entry, and committed artifact before switching to hosted (mode \
                         takeover: the project is now fully hosted for this package)"
                    ),
                })
            });
            warnings.extend(staged.advisories);
            if !dry_run {
                if let Ok(state) = vendor_state.as_mut() {
                    state.entries.retain(|k, e| {
                        !PurlKey::same(k, purl) && !PurlKey::same(&e.base_purl, purl)
                    });
                }
            }
            if let Some(gem_files) = staged.gem_files {
                files.extend(gem_files);
            } else {
                files.extend(staged.entry.wiring.iter().map(|w| w.file.clone()));
            }
            migrated.push(staged.purl);
        }
        Finished {
            warnings,
            migrated,
            files,
        }
    }
}

/// Rewriter warnings that accompany pins which landed (install guidance,
/// not refusals), so they never stand as a lock-level skip reason.
const LANDED_PIN_ADVISORIES: &[&str] = &[
    "redirect_npm_allow_remote",
    "redirect_pnpm_trust_lockfile",
    "redirect_yarn_classic_berry_migration_risk",
];

/// Why the rewrite did not pin a staged purl: the skip reason, and the
/// rewriter warnings that say so. In order: for a PyPI entry, the reach the
/// hosted rewriter lacks (`preflight_pypi_takeover`: a requirements entry
/// wired outside the root file, a uv entry pinned down from another locked
/// version, a Poetry 0.x lock); a rewriter warning naming the package; the
/// rewrite's first warning (a lock-level refusal names no package),
/// skipping [`LANDED_PIN_ADVISORIES`], the uv < 0.5.6 advisories and the
/// pnpm env document warnings; else [`NOT_PINNED`].
async fn explain(
    root: &std::path::Path,
    entry: &VendorEntry,
    dep: Option<&socket_patch_core::patch::redirect::DepOverride>,
    warnings: &[RewriteWarning],
) -> (String, Vec<RewriteWarning>) {
    if let Err(w) = socket_patch_core::patch::redirect::preflight_pypi_takeover(root, entry).await {
        return (w.code.clone(), vec![w]);
    }
    // The uv < 0.5.6 advisories ride on a pin that landed, and their
    // wording ("wheel", "uv", "sync") can read as another package's name,
    // so neither pass may pick one. Nor one of the pnpm env document
    // warnings, which speak of a config dependency ("config", "registry").
    use socket_patch_core::patch::redirect::{
        CARGO_CONFIG_CONFLICT, PNPM_ENV_DOCUMENT_WARNINGS, UV_OLD_RELEASE_ADVISORIES,
    };
    let candidates = || {
        warnings.iter().filter(|w| {
            // A config path and words such as "index" can also be crate
            // names. A config conflict belongs only to its named crate.
            if w.code == CARGO_CONFIG_CONFLICT {
                return dep.is_some_and(|d| {
                    d.ecosystem == "cargo"
                        && w.detail.split_once('@').is_some_and(|(name, rest)| {
                            socket_patch_core::utils::purl::cargo_names_match(name, &d.name)
                                && rest
                                    .strip_prefix(&d.version)
                                    .is_some_and(|s| s.starts_with(':'))
                        })
                });
            }
            !UV_OLD_RELEASE_ADVISORIES.contains(&w.code.as_str())
                && !PNPM_ENV_DOCUMENT_WARNINGS.contains(&w.code.as_str())
        })
    };
    // An exact crate and version match takes precedence over incidental
    // mentions, including when the served PURL folds a hyphen to an underscore.
    if let Some(w) = candidates().find(|w| w.code == CARGO_CONFIG_CONFLICT) {
        return (w.code.clone(), vec![w.clone()]);
    }
    if let Some(w) = dep.and_then(|dep| candidates().find(|w| names_package(&w.detail, &dep.name)))
    {
        return (w.code.clone(), vec![w.clone()]);
    }
    // A pin that did land can carry a success advisory; it never explains
    // a pin that did not.
    match candidates().find(|w| !LANDED_PIN_ADVISORIES.contains(&w.code.as_str())) {
        Some(w) => (w.code.clone(), vec![w.clone()]),
        None => (NOT_PINNED.to_string(), Vec::new()),
    }
}

/// Whether `entry`'s vendored wiring repointed a yarn.lock entry among
/// `skipped`. Both sides key an entry by its lock key line as
/// `formats::yarn::blocks` reads it; an alias entry the vendored wiring
/// never touched was unpatched before the run, so it does not count.
fn unwires_alias_copy(entry: &VendorEntry, skipped: &BTreeSet<String>) -> bool {
    entry.wiring.iter().any(|w| {
        std::path::Path::new(&w.file)
            .file_name()
            .is_some_and(|f| f == "yarn.lock")
            && w.key.as_ref().is_some_and(|k| skipped.contains(k))
    })
}

/// The [`KEPT_VENDORED`] warning for `purl`, naming the `code` that kept it.
fn kept_vendored(purl: &str, code: &str) -> serde_json::Value {
    serde_json::json!({
        "code": KEPT_VENDORED,
        "detail": format!(
            "{purl} is vendored, but hosted mode would not pin it ({code}); it stays \
             vendored — its vendored wiring, ledger entry and artifact are untouched"
        ),
    })
}

/// A vendored entry wired through the yarn-berry backend.
fn is_berry_entry(entry: &VendorEntry) -> bool {
    entry.ecosystem == "npm" && entry.flavor.as_deref() == Some("yarn-berry")
}

/// The yarn berry project gates (lock and root `package.json` line endings,
/// `cacheKey`, `.yarnrc.yml` `compressionLevel`), judged on the project as
/// it is BEFORE any yarn-berry entry's revert. The revert re-renders
/// `package.json` in its majority line ending, so a mixed manifest would
/// pass the hosted rewriter's own check afterwards, while both modes refuse
/// to rewrite a mixed one: the takeover keeps such a package
/// vendored. The gate itself is the rewriter's
/// (`preflight_yarn_berry_hosted`, over the shared `berry_gates`).
async fn berry_project_gate(common: &crate::args::GlobalArgs) -> Option<RewriteWarning> {
    use socket_patch_core::utils::fs::read_regular_to_string;
    // An unreadable lock is left to the revert's own diagnostics.
    let lock = read_regular_to_string(&common.cwd.join("yarn.lock"))
        .await
        .ok()?;
    let manifest = read_regular_to_string(&common.cwd.join("package.json"))
        .await
        .ok();
    let yarnrc = read_regular_to_string(&common.cwd.join(".yarnrc.yml"))
        .await
        .ok();
    socket_patch_core::patch::redirect::preflight_yarn_berry_hosted(
        &lock,
        manifest.as_deref(),
        yarnrc.as_deref(),
    )
    .err()
}

/// Whether `detail` names the package `name` as a whole word.
fn names_package(detail: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@');
    detail.match_indices(name).any(|(at, _)| {
        let before = detail[..at].chars().next_back();
        let after = detail[at + name.len()..].chars().next();
        // A `/` is a boundary after a path segment (`node_modules/six`),
        // but not after a scope: `node` is not named by `@types/node`.
        let scoped = before == Some('/')
            && detail[..at - 1]
                .rsplit(|c: char| !is_word(c) || c == '/')
                .next()
                .is_some_and(|seg| seg.starts_with('@'));
        !scoped
            && !before.is_some_and(|c| is_word(c) && c != '@' && c != '/')
            && !after.is_some_and(|c| is_word(c) && c != '@' && c != '.')
    })
}

/// The `vendor_revert_residual_reference` detail of a revert whose ONLY
/// keep signal is a file that still references the artifact.
fn residual_only_keep(outcome: &RevertOutcome) -> Option<String> {
    if outcome.drift_skipped() {
        return None;
    }
    outcome
        .warnings
        .iter()
        .find(|w| w.code == RESIDUAL_REFERENCE_CODE)
        .map(|w| {
            // `kept <dir>: <file> still resolves through it, and deleting …`:
            // only the clause naming the file; the revert's own remedy is
            // not this command's.
            let detail = w.detail.as_str();
            detail
                .split_once(": ")
                .map_or(detail, |(_, rest)| rest)
                .split(", and deleting")
                .next()
                .unwrap_or(detail)
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[serial_test::serial]
    async fn gem_takeover_counts_only_files_staged_for_restore() {
        use socket_patch_core::utils::{fs, group_commit};
        let _env = crate::test_env::EnvGuard::many([
            ("BUNDLE_GEMFILE", Some("gems.rb")),
            ("BUNDLE_LOCKFILE", None),
            ("BUNDLE_IGNORE_CONFIG", Some("1")),
        ]);
        for edited in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let common = crate::args::GlobalArgs {
                cwd: root.to_path_buf(),
                offline: true,
                ..Default::default()
            };
            let uuid = "11111111-1111-4111-8111-111111111111";
            let purl = "pkg:gem/rack@1.0.0";
            let path = format!(".socket/vendor/gem/{uuid}/rack-1.0.0");
            let original = "gem \"rack\"";
            let wired = format!("{original}, path: \"{path}\"");
            let entry: VendorEntry = serde_json::from_value(serde_json::json!({
                "ecosystem": "gem", "basePurl": purl, "uuid": uuid,
                "artifact": { "path": path },
                "wiring": [{ "file": "Gemfile", "kind": "gemfile_line", "action": "rewritten",
                    "key": "rack", "original": original, "new": wired }],
            }))
            .unwrap();
            std::fs::create_dir_all(root.join(&path)).unwrap();
            std::fs::write(root.join("Gemfile"), original).unwrap();
            std::fs::write(root.join("gems.rb"), if edited { &wired } else { original }).unwrap();
            std::fs::write(root.join("gems.locked"), "PLATFORMS\n  ruby\n").unwrap();
            let group = GroupCommit::begin(root);
            group.defer_removals();
            fs::remove_file(&root.join("Gemfile")).await.unwrap();
            assert_eq!(group_commit::exists(&root.join("Gemfile")), Some(false));
            assert_eq!(group_commit::exists(&root.join("gems.locked")), None);
            let mut takeover = Takeover {
                base: Some(group.savepoint()),
                attempts: vec![(purl.into(), uuid.into(), entry)],
                staged: vec![],
                warnings: vec![],
                explained: vec![],
            };
            takeover
                .stage(&common, &group, &mut Vec::new(), &mut Vec::new())
                .await;
            let finished = takeover.finish(true, &mut Ok(VendorState::default()), &[]);
            assert_eq!(finished.migrated, [purl], "{:?}", finished.warnings);
            let expected = if edited {
                BTreeSet::from(["gems.rb".to_owned()])
            } else {
                BTreeSet::new()
            };
            assert_eq!(finished.files, expected);
        }
    }

    #[test]
    fn names_package_matches_whole_names_only() {
        assert!(names_package("the patched wheel for six==1.16.0 is", "six"));
        assert!(names_package("left-pad@1.3.0 has no checksum", "left-pad"));
        assert!(names_package("`six` is missing", "six"));
        assert!(!names_package("sixteen entries", "six"));
        assert!(!names_package("left-pad-extra@1", "left-pad"));
        assert!(!names_package("anything", ""));
        assert!(names_package("node_modules/six is stale", "six"));
        assert!(!names_package("@types/node@20.0.0 is missing", "node"));
        assert!(!names_package("node_modules/@types/node is stale", "node"));
        assert!(names_package(
            "@types/node@20.0.0 is missing",
            "@types/node"
        ));
    }

    #[tokio::test]
    async fn cargo_conflict_only_explains_its_crate_and_version() {
        use socket_patch_core::patch::redirect::{DepOverride, CARGO_CONFIG_CONFLICT};
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "cargo",
            "basePurl": "pkg:cargo/config@1.0.0",
            "uuid": "u1",
            "artifact": { "path": ".socket/vendor/cargo/u1/config" },
            "wiring": [],
        }))
        .unwrap();
        let dep = DepOverride {
            ecosystem: "cargo".into(),
            name: "config".into(),
            namespace: None,
            version: "1.0.0".into(),
            token: String::new(),
            patch_uuid: "u1".into(),
            artifact_url: String::new(),
            npm_registry_url: None,
            registry_override: None,
            integrity: Default::default(),
        };
        let conflict = |p: &str| RewriteWarning {
            code: CARGO_CONFIG_CONFLICT.into(),
            detail: format!("{p}: .cargo/config.toml conflicts with the requested index"),
        };
        let mut warnings = vec![conflict("aaa@1.0.0"), conflict("config@1.0.1")];
        let root = std::path::Path::new(".");
        assert_eq!(
            explain(root, &entry, Some(&dep), &warnings).await.0,
            NOT_PINNED
        );
        let own = conflict("config@1.0.0");
        warnings.push(own.clone());
        assert_eq!(
            explain(root, &entry, Some(&dep), &warnings).await.1,
            vec![own]
        );

        let folded = DepOverride {
            name: "cfg_if".into(),
            ..dep
        };
        let own = conflict("cfg-if@1.0.0");
        let warnings = [
            RewriteWarning {
                code: "redirect_other".into(),
                detail: "Some other package".into(),
            },
            own.clone(),
        ];
        assert_eq!(
            explain(root, &entry, Some(&folded), &warnings).await.1,
            vec![own]
        );
    }

    #[tokio::test]
    async fn explain_skips_landed_pin_advisories_as_the_lock_level_cause() {
        let warn = |code: &str| RewriteWarning {
            code: code.into(),
            detail: "lock-wide detail".into(),
        };
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/left-pad@1.3.0",
            "uuid": "u1",
            "artifact": { "path": ".socket/vendor/npm/u1/left-pad.tgz" },
            "wiring": [],
        }))
        .expect("minimal vendor entry");
        let warnings = [
            warn("redirect_npm_allow_remote"),
            warn("redirect_pnpm_trust_lockfile"),
            warn("redirect_yarn_classic_berry_migration_risk"),
        ];
        let root = std::path::Path::new(".");
        assert_eq!(explain(root, &entry, None, &warnings).await.0, NOT_PINNED);
        let mut with_refusal = warnings.to_vec();
        with_refusal.push(warn("redirect_lock_refused"));
        let (code, explained) = explain(root, &entry, None, &with_refusal).await;
        assert_eq!(code, "redirect_lock_refused");
        assert_eq!(explained, vec![warn("redirect_lock_refused")]);
    }

    /// Another pin's uv advisory says "wheel" and "uv sync", whole
    /// words that are also package names; it never explains a staged
    /// package that was not pinned, by name or as the lock-wide fallback.
    #[tokio::test]
    async fn uv_old_release_advisories_never_explain_a_skip() {
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/wheel@1.0.0",
            "uuid": "u1",
            "artifact": { "path": ".socket/vendor/npm/u1/wheel.tgz" },
            "wiring": [],
        }))
        .expect("minimal vendor entry");
        let dep = socket_patch_core::patch::redirect::DepOverride {
            ecosystem: "npm".into(),
            name: "wheel".into(),
            namespace: None,
            version: "1.0.0".into(),
            token: String::new(),
            patch_uuid: "u1".into(),
            artifact_url: String::new(),
            npm_registry_url: None,
            registry_override: None,
            integrity: Default::default(),
        };
        let warnings: Vec<RewriteWarning> =
            socket_patch_core::patch::redirect::UV_OLD_RELEASE_ADVISORIES
                .iter()
                .map(|code| RewriteWarning {
                    code: code.to_string(),
                    detail: "uv.lock: repointed at the hosted wheel; uv sync".into(),
                })
                .collect();
        let root = std::path::Path::new(".");
        assert_eq!(
            explain(root, &entry, Some(&dep), &warnings).await.0,
            NOT_PINNED
        );
    }

    /// #2592: nor do the warnings about another release's copy in the env
    /// document of a pnpm lock, which say "config", "registry" and "patch".
    #[tokio::test]
    async fn pnpm_env_document_warnings_never_explain_a_skip() {
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/config@1.0.0",
            "uuid": "u1",
            "artifact": { "path": ".socket/vendor/npm/u1/config.tgz" },
            "wiring": [],
        }))
        .expect("minimal vendor entry");
        let dep = socket_patch_core::patch::redirect::DepOverride {
            ecosystem: "npm".into(),
            name: "config".into(),
            namespace: None,
            version: "1.0.0".into(),
            token: String::new(),
            patch_uuid: "u1".into(),
            artifact_url: String::new(),
            npm_registry_url: None,
            registry_override: None,
            integrity: Default::default(),
        };
        let warnings: Vec<RewriteWarning> =
            socket_patch_core::patch::redirect::PNPM_ENV_DOCUMENT_WARNINGS
                .iter()
                .map(|code| RewriteWarning {
                    code: code.to_string(),
                    detail: "ajv@8.0.0 is locked in the env document of pnpm-lock.yaml (a pnpm \
                             config dependency); the registry's bytes; a hosted patch"
                        .into(),
                })
                .collect();
        let root = std::path::Path::new(".");
        assert_eq!(
            explain(root, &entry, Some(&dep), &warnings).await.0,
            NOT_PINNED
        );
    }
}
