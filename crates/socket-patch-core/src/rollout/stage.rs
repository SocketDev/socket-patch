//! The per-run rollout stage (`docs/configuration.md#gradual-rollout`)
//! the disk scan and the in-memory engine share: classify the selected
//! offers against the recorded state, spend the budget on NEW packages
//! most critical first once each mode's eligibility checks ran, and
//! render the `rollout` block.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::api::ranking::{cmp_search_results, max_severity_order, search_result_supersedes};
use crate::api::types::PatchSearchResult;
use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchManifest;
pub use crate::policy::Offers;
use crate::utils::purl_key::PurlKey;
use crate::vex::UnlockedPin;

use super::{plan_rollout, severity_label, Candidate, MaxNew, MaxNewSource, Recorded, RolloutPlan};

/// The env binding of `scan --max-new-patches`.
pub const MAX_NEW_PATCHES_ENV: &str = "SOCKET_MAX_NEW_PATCHES";

/// What one invocation's project directories share: the cap as configured,
/// the budget left, and the base purls already admitted (admitted free in
/// later directories).
#[derive(Debug)]
pub struct Carry {
    pub configured: MaxNew,
    pub remaining: Option<u32>,
    pub admitted: BTreeSet<String>,
    /// The directory the project paths are relative to.
    pub root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RolloutCarry(pub Arc<Mutex<Carry>>);

impl RolloutCarry {
    pub fn new(configured: MaxNew, root: PathBuf) -> Self {
        RolloutCarry(Arc::new(Mutex::new(Carry {
            configured,
            remaining: configured.value,
            admitted: BTreeSet::new(),
            root,
        })))
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Carry> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Warning: a lookup failed for a package that could have been NEW, so a
/// capped run admitted no NEW patch.
pub const ROLLOUT_INCOMPLETE_LOOKUP: &str = "rollout_incomplete_lookup";
/// Warning: the reference lookup failed, but only for rows that were
/// deferred anyway, so the run went on.
pub const ROLLOUT_REFERENCE_FAILED: &str = "rollout_reference_failed";
/// `skipped[].reason` of a deferred row.
pub const ROLLOUT_DEFERRED: &str = "rollout_deferred";

/// The tier filter, for every selection: the patches of a lookup the
/// caller can download (every patch with paid access, the free ones
/// without), and the rest. The rest are never selected, and stay known as
/// listed ([`Offers::not_downloadable`], through [`group_by_purl`]).
pub fn split_by_tier(
    results: Vec<PatchSearchResult>,
    can_access_paid: bool,
) -> (Vec<PatchSearchResult>, Vec<PatchSearchResult>) {
    results
        .into_iter()
        .partition(|p| can_access_paid || p.tier == "free")
}

/// `patches` per purl, best first, each uuid once.
pub fn group_by_purl(patches: Vec<PatchSearchResult>) -> BTreeMap<String, Vec<PatchSearchResult>> {
    let mut groups: BTreeMap<String, Vec<PatchSearchResult>> = BTreeMap::new();
    for p in patches {
        groups.entry(p.purl.clone()).or_default().push(p);
    }
    for group in groups.values_mut() {
        group.sort_by(cmp_search_results);
        group.dedup_by(|a, b| a.uuid == b.uuid);
    }
    groups
}

/// Group the by-package records per purl into the step 5 → 7 seam (work
/// item A's [`Offers`]), setting aside the paid patches the org cannot
/// download, and take the top-ranked offer per purl.
pub fn offers_from_results(results: &[PatchSearchResult], can_access_paid: bool) -> Offers {
    let (downloadable, rest) = split_by_tier(results.to_vec(), can_access_paid);
    let unfiltered = group_by_purl(downloadable);
    let selected = unfiltered
        .iter()
        .filter_map(|(purl, group)| group.first().map(|p| (purl.clone(), p.clone())))
        .collect();
    Offers {
        unfiltered,
        selected,
        withheld: BTreeSet::new(),
        refused: BTreeSet::new(),
        not_downloadable: group_by_purl(rest),
    }
}

/// One classified row plus the offer its writer receives: the selection,
/// or the recorded patch when the selection does not supersede it.
#[derive(Debug, Clone)]
pub struct Row {
    pub candidate: Candidate,
    pub writer: PatchSearchResult,
}

/// The recorded view (§5.1), indexed once so every row is an O(1) lookup:
/// the merged manifest (manifest > hosted pins > vendor ledger) plus every
/// hosted pin (the merge keeps one per key; a project can pin each
/// qualifier twin of a package to its own patch).
#[derive(Debug, Default)]
pub struct RecordedIndex {
    exact: HashMap<String, Vec<String>>,
    /// [`PurlKey::qualified`]: one release variant in any spelling.
    qualified: HashMap<PurlKey, Vec<String>>,
    by_base: HashMap<PurlKey, Vec<String>>,
    /// Lockless hosted pins ([`UnlockedPin`]), each with its uuid as a
    /// one-element list: they route every satisfying version of a package,
    /// so they are matched per purl rather than indexed by key.
    unlocked: Vec<(UnlockedPin, Vec<String>)>,
}

/// The recorded view one project root classifies against: the merged
/// manifest (`updates[]`'s batch fallback reads it) and its index.
pub struct RecordedState<'a> {
    pub manifest: Option<&'a PatchManifest>,
    pub index: RecordedIndex,
}

impl RecordedIndex {
    pub fn new(manifest: Option<&PatchManifest>, pins: &[(String, String)]) -> Self {
        let mut index = RecordedIndex::default();
        let entries = manifest
            .into_iter()
            .flat_map(|m| m.patches.iter().map(|(k, r)| (k.as_str(), r.uuid.as_str())))
            .chain(pins.iter().map(|(p, u)| (p.as_str(), u.as_str())));
        for (key, uuid) in entries {
            index
                .exact
                .entry(key.to_string())
                .or_default()
                .push(uuid.to_string());
            index
                .qualified
                .entry(PurlKey::qualified(key))
                .or_default()
                .push(uuid.to_string());
            index
                .by_base
                .entry(PurlKey::new(key))
                .or_default()
                .push(uuid.to_string());
        }
        for list in index
            .exact
            .values_mut()
            .chain(index.qualified.values_mut())
            .chain(index.by_base.values_mut())
        {
            list.sort();
            list.dedup();
        }
        index
    }

    /// Also count discovery's lockless pins (a cargo `registry =` or nuget
    /// source-mapping pin with no lockfile) as recorded. They are the
    /// hosted rewriter's own output for a lockless project but never refs,
    /// so without them a re-scan would read the pin it wrote as NEW and
    /// spend a `--max-new-patches` slot on it every run.
    pub fn with_unlocked_pins(mut self, pins: impl IntoIterator<Item = UnlockedPin>) -> Self {
        self.unlocked.extend(pins.into_iter().map(|pin| {
            let uuid = vec![pin.uuid.clone()];
            (pin, uuid)
        }));
        self
    }

    /// The uuids recorded for `purl`, sorted: the exact key, else the same
    /// purl in another spelling, else any qualifier twin, else the uuid of a
    /// lockless pin that routes it.
    pub fn uuids(&self, purl: &str) -> &[String] {
        self.exact
            .get(purl)
            .or_else(|| self.qualified.get(&PurlKey::qualified(purl)))
            .or_else(|| self.by_base.get(&PurlKey::new(purl)))
            .or_else(|| self.unlocked_uuid(purl))
            .map_or(&[], Vec::as_slice)
    }

    fn unlocked_uuid(&self, purl: &str) -> Option<&Vec<String>> {
        self.unlocked
            .iter()
            .find(|(pin, _)| pin.routes(purl))
            .map(|(_, uuid)| uuid)
    }

    /// Whether any patch is recorded for `purl`'s base purl.
    pub fn records_package(&self, purl: &str) -> bool {
        self.by_base.contains_key(&PurlKey::new(purl)) || self.unlocked_uuid(purl).is_some()
    }
}

/// Classify every selected purl of one project root (§5.1). `recorded` is
/// the merged view (manifest > hosted pins > vendor ledger).
///
/// A recorded patch the lookup still lists and the caller's tier cannot
/// download ([`Offers::not_downloadable`]) is no patch the lookup dropped:
/// it is kept like any other recorded patch the selection does not
/// supersede, and the row's writer is that patch. No run can fetch such a
/// writer ([`Offers::downloads`]), so it goes only to a writer that
/// re-confirms a patch from what the project already holds.
pub fn classify(offers: &Offers, recorded: &RecordedIndex, project: &str) -> Vec<Row> {
    classify_with(offers, recorded, None, project)
}

/// [`classify`] for a run that changes what Bundler installs (hosted and
/// vendored mode), which settles the builds of a gem together
/// (`gem_builds`, by patch purl:
/// [`GemLock::choose`](crate::hosted::gem_fixes::GemLock::choose)). Each
/// platform gem of a fix has a patch of its own, and such a project records
/// one uuid for the gem (the registry its lock names, the directory it is
/// vendored under), so only the fix a patch belongs to says whether a
/// build's row is in place or a move to another fix: a row decided there
/// takes that class. Every other row, and every row of a run that settles
/// nothing (`None`: agent mode, a report-only scan), is classified by its
/// own purl, as [`classify`] does.
pub fn classify_with(
    offers: &Offers,
    recorded: &RecordedIndex,
    gem_builds: Option<&HashMap<String, Recorded>>,
    project: &str,
) -> Vec<Row> {
    offers
        .selected
        .iter()
        .map(|(purl, selected)| {
            let uuids = recorded.uuids(purl);
            let offered = offers
                .unfiltered
                .get(purl)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let not_downloadable = offers
                .not_downloadable
                .get(purl)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let (class, writer) = if let Some(class) = gem_builds.and_then(|g| g.get(purl)) {
                // A build kept on a patch of the recorded fix takes that
                // patch as its writer, as a kept row below does.
                let writer = match class {
                    Recorded::Kept { uuid } => offered
                        .iter()
                        .chain(not_downloadable)
                        .find(|p| p.uuid == *uuid)
                        .unwrap_or(selected),
                    _ => selected,
                };
                (class.clone(), writer.clone())
            } else if uuids.is_empty() {
                (Recorded::None, selected.clone())
            } else if uuids.contains(&selected.uuid) {
                (Recorded::Same, selected.clone())
            } else {
                let old = uuids[0].clone();
                // A recorded patch the selection filter withholds fixes
                // nothing that needs a fix: the selection replaces it even
                // when it does not outrank it.
                let withheld = !offers.withheld.is_empty()
                    && offers.withheld.contains(&(purl.clone(), old.clone()));
                let keeps = |prior: &PatchSearchResult| {
                    !withheld && !search_result_supersedes(selected, prior)
                };
                match offered.iter().find(|p| p.uuid == old) {
                    Some(prior) if keeps(prior) => (Recorded::Kept { uuid: old }, prior.clone()),
                    Some(_) => (Recorded::Superseded { old_uuid: old }, selected.clone()),
                    None => match not_downloadable.iter().find(|p| p.uuid == old) {
                        Some(prior) if keeps(prior) => {
                            (Recorded::Kept { uuid: old }, prior.clone())
                        }
                        _ => (Recorded::Superseded { old_uuid: old }, selected.clone()),
                    },
                }
            };
            Row {
                candidate: Candidate {
                    project: project.to_string(),
                    purl: purl.clone(),
                    base_purl: PurlKey::new(purl).into_string(),
                    uuid: selected.uuid.clone(),
                    ecosystem: Ecosystem::from_purl(purl).map_or("", |e| e.cli_name()),
                    severity_order: max_severity_order(
                        selected
                            .vulnerabilities
                            .values()
                            .map(|v| v.severity.as_str()),
                    ),
                    advisory_count: selected.vulnerabilities.len(),
                    recorded: class,
                    eligible: true,
                    in_flight: false,
                },
                writer,
            }
        })
        .collect()
}

/// Whether a failed detail lookup hit a package that could have been NEW
/// (nothing recorded for it), or a whole batch failed (its packages are
/// unknown).
pub fn lookup_incomplete(
    recorded: &RecordedIndex,
    failed_details: &[String],
    batch_failed: bool,
) -> bool {
    batch_failed
        || failed_details
            .iter()
            .any(|purl| !recorded.records_package(purl))
}

/// Re-classify NEW rows against the pins discovery finds
/// ([`HostedPin::discover`]): the selected uuid pinned is ALREADY, another
/// uuid pinned for the same package is an UPGRADE
/// ([`Recorded::Superseded`]). The recorded view is discovery over the
/// configured patch servers; a pin on the server THIS run's references name
/// (an origin missing from `--patch-server-url`) is only recognized once
/// those references are known, so the caller re-runs discovery with their
/// origins ([`dep_origins`]) and hands the pins here. Without it such a pin
/// would read as NEW on every run and hold its slot forever, and an upgrade
/// on that server would spend a NEW slot. Only discovery's attributable pins
/// count: a uuid a stale or inactive file merely mentions (an unused
/// `pdm.lock`, a `package.json` `resolutions` leftover, a comment) pins
/// nothing and stays NEW.
///
/// The writers were already chosen from the selection, so a pinned uuid
/// that the selection does not supersede is reported as an UPGRADE rather
/// than kept ([`Recorded::Kept`]): what is written does not change, only
/// that it spends no NEW slot.
///
/// [`HostedPin::discover`]: crate::patch::redirect::upstream::HostedPin::discover
/// [`dep_origins`]: crate::patch::redirect::upstream::dep_origins
///
/// `gem_fixes`: for the gem patches the run holds a reference of, the fix
/// each belongs to (the uuid of the patch it was built from). The pin of a
/// gem locked as platform builds names one patch for every build, so a
/// platform build's row is in place exactly when its patch is of the
/// pinned patch's fix, and a move to another fix otherwise. The same goes
/// for the row of the fix's source patch: the pin may name the registry of
/// a build's own patch (a gem moved while the source patch was not
/// available), and the source patch of that fix is then no newer patch.
pub fn mark_pinned(
    rows: &mut [Row],
    pins: &[crate::patch::redirect::upstream::HostedPin],
    gem_fixes: &HashMap<String, String>,
) {
    let pairs: Vec<(String, String)> = pins
        .iter()
        .map(|p| (p.purl.clone(), p.uuid.to_ascii_lowercase()))
        .collect();
    let index = RecordedIndex::new(None, &pairs);
    let fix_of = |uuid: &str| gem_fixes.get(uuid).map_or(uuid, String::as_str).to_string();
    for row in rows.iter_mut().filter(|r| r.candidate.recorded.is_new()) {
        let uuids = index.uuids(&row.candidate.purl);
        let selected = row.candidate.uuid.to_ascii_lowercase();
        let same_fix = Ecosystem::from_purl(&row.candidate.purl) == Some(Ecosystem::Gem)
            && uuids.iter().any(|pin| fix_of(pin) == fix_of(&selected));
        if uuids.contains(&selected) || same_fix {
            row.candidate.recorded = Recorded::Same;
        } else if let Some(old) = uuids.first() {
            row.candidate.recorded = Recorded::Superseded {
                old_uuid: old.clone(),
            };
        }
    }
}

/// Whether any row is NEW (only then can [`mark_pinned`] change anything).
pub fn any_new(rows: &[Row]) -> bool {
    rows.iter().any(|r| r.candidate.recorded.is_new())
}

/// One directory's budget and the outcome of its plan.
#[derive(Debug, Clone)]
pub struct Stage {
    /// The cap as configured (reported).
    pub configured: MaxNew,
    /// The budget this directory may spend (the carried remainder).
    pub budget: MaxNew,
    pub already_admitted: BTreeSet<String>,
    /// A lookup failed for a package that could have been NEW.
    pub incomplete: bool,
    pub project: String,
    pub carry: Option<RolloutCarry>,
    /// Set by [`Self::plan`].
    pub plan: Option<RolloutPlan>,
    /// The reference lookup failed and only deferred rows were affected.
    pub reference_failed: Option<String>,
}

impl Stage {
    /// The stage for one scan of `cwd`: a fresh budget, or the invocation's
    /// shared one.
    pub fn new(configured: MaxNew, carry: Option<RolloutCarry>, cwd: &Path) -> Self {
        let (budget, already_admitted, project) = match &carry {
            Some(c) => {
                let c = c.lock();
                (
                    MaxNew {
                        value: c.remaining,
                        source: c.configured.source,
                    },
                    c.admitted.clone(),
                    crate::policy::repo_relative(
                        &c.root,
                        &std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()),
                    ),
                )
            }
            None => (configured, BTreeSet::new(), String::new()),
        };
        Stage {
            configured,
            budget,
            already_admitted,
            incomplete: false,
            project,
            carry,
            plan: None,
            reference_failed: None,
        }
    }

    pub fn capped(&self) -> bool {
        self.configured.value.is_some()
    }

    /// Whether any NEW row can be admitted at all.
    pub fn may_admit_new(&self) -> bool {
        !(self.capped() && self.incomplete) && self.budget.value != Some(0)
    }

    /// Whether a NEW row of `purl` could be admitted: budget left, or its
    /// package already admitted by an earlier directory.
    pub fn may_admit(&self, purl: &str) -> bool {
        !(self.capped() && self.incomplete)
            && (self.budget.value != Some(0)
                || self
                    .already_admitted
                    .contains(&PurlKey::new(purl).into_string()))
    }

    /// Plan `rows` with `eligible` deciding each NEW row, record the plan
    /// and hand the remaining budget to the next directory.
    pub fn plan(&mut self, rows: &[Row], eligible: impl Fn(&Row) -> bool) -> &RolloutPlan {
        let candidates: Vec<Candidate> = rows
            .iter()
            .map(|row| Candidate {
                eligible: !row.candidate.recorded.is_new() || eligible(row),
                ..row.candidate.clone()
            })
            .collect();
        let plan = plan_rollout(
            candidates,
            &self.budget,
            self.incomplete,
            &self.already_admitted,
        );
        if let Some(carry) = &self.carry {
            let mut c = carry.lock();
            c.remaining = plan.remaining;
            c.admitted = plan.admitted_base_purls.clone();
        }
        self.plan.insert(plan)
    }

    /// `(purl, uuid)` of every deferred row.
    pub fn deferred_keys(&self) -> HashSet<(String, String)> {
        self.plan
            .iter()
            .flat_map(|p| &p.deferred)
            .map(|(c, _)| (c.purl.clone(), c.uuid.clone()))
            .collect()
    }

    /// Run-level warnings the plan earned.
    pub fn warnings(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(detail) = &self.reference_failed {
            out.push((
                ROLLOUT_REFERENCE_FAILED,
                format!(
                    "the hosted reference lookup failed ({detail}); only new patches were \
                     affected and they were deferred to the next scan"
                ),
            ));
        }
        let deferred = self.plan.as_ref().map_or(0, |p| p.counts.deferred);
        if self.capped() && self.incomplete && deferred > 0 {
            out.push((
                ROLLOUT_INCOMPLETE_LOOKUP,
                format!(
                    "a patch lookup failed for a package that could get its first patch, so \
                     no new patches were added this run ({} deferred) and none can take the \
                     missing package's place; re-run once the API answers",
                    if deferred == 1 {
                        "1 package".to_string()
                    } else {
                        format!("{deferred} packages")
                    }
                ),
            ));
        }
        out
    }

    /// The top-level `rollout` block (§5.5).
    pub fn json(&self) -> serde_json::Value {
        rollout_json(&self.configured, self.plan.as_ref())
    }

    /// `redirect.skipped[]` entries mirroring the deferred rows.
    pub fn deferred_skips(&self) -> Vec<crate::hosted::engine::SkippedPatch> {
        self.plan
            .iter()
            .flat_map(|p| &p.deferred)
            .map(|(c, rank)| crate::hosted::engine::SkippedPatch {
                purl: c.purl.clone(),
                uuid: c.uuid.clone(),
                reason: ROLLOUT_DEFERRED.to_string(),
                detail: Some(format!(
                    "rank {rank} in the rollout queue; a later scan adds it"
                )),
            })
            .collect()
    }
}

pub fn source_label(max: &MaxNew) -> &'static str {
    match max.source {
        MaxNewSource::Flag => "--max-new-patches",
        MaxNewSource::Env => MAX_NEW_PATCHES_ENV,
        MaxNewSource::File => "socket.yml",
        MaxNewSource::Cap => "the server cap",
        MaxNewSource::Default => "default",
    }
}

/// One deferred package, grouped over its rows.
pub struct DeferredGroup {
    pub base_purl: String,
    pub uuids: BTreeSet<String>,
    pub severity_order: u8,
    pub advisory_count: usize,
    pub projects: BTreeSet<String>,
    pub rank: u32,
}

pub fn deferred_groups(plan: &RolloutPlan) -> Vec<DeferredGroup> {
    let mut groups: Vec<DeferredGroup> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for (c, rank) in &plan.deferred {
        match at.get(c.base_purl.as_str()).map(|&i| &mut groups[i]) {
            Some(g) => {
                g.uuids.insert(c.uuid.clone());
                g.projects.insert(c.project.clone());
                g.severity_order = g.severity_order.min(c.severity_order);
                g.advisory_count = g.advisory_count.max(c.advisory_count);
            }
            None => {
                at.insert(c.base_purl.as_str(), groups.len());
                groups.push(DeferredGroup {
                    base_purl: c.base_purl.clone(),
                    uuids: BTreeSet::from([c.uuid.clone()]),
                    severity_order: c.severity_order,
                    advisory_count: c.advisory_count,
                    projects: BTreeSet::from([c.project.clone()]),
                    rank: *rank,
                })
            }
        }
    }
    groups.sort_by_key(|g| g.rank);
    groups
}

/// The `rollout` block. `plan: None` (a run that planned nothing) reports
/// zero counts.
pub fn rollout_json(configured: &MaxNew, plan: Option<&RolloutPlan>) -> serde_json::Value {
    let counts = plan.map(|p| p.counts).unwrap_or_default();
    let deferred: Vec<serde_json::Value> = plan
        .map(deferred_groups)
        .unwrap_or_default()
        .into_iter()
        .map(|g| {
            serde_json::json!({
                "purl": g.base_purl,
                "uuids": g.uuids,
                "severity": severity_label(g.severity_order),
                "advisoryCount": g.advisory_count,
                "projects": g.projects,
                "rank": g.rank,
            })
        })
        .collect();
    serde_json::json!({
        "maxNewPatches": {
            "value": configured.value,
            "source": configured.source.as_str(),
        },
        "counts": {
            "new": counts.new,
            "deferred": counts.deferred,
            "upgrade": counts.upgrade,
            "already": counts.already,
        },
        "deferred": deferred,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::VulnerabilityResponse;
    use crate::manifest::schema::PatchRecord;
    use crate::patch::redirect::upstream::HostedPin;

    fn offer(purl: &str, uuid: &str, published: &str, severities: &[&str]) -> PatchSearchResult {
        PatchSearchResult {
            uuid: uuid.to_string(),
            purl: purl.to_string(),
            published_at: published.to_string(),
            description: String::new(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
            vulnerabilities: severities
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    (
                        format!("GHSA-{uuid}-{i}"),
                        VulnerabilityResponse {
                            cves: Vec::new(),
                            summary: String::new(),
                            severity: (*s).to_string(),
                            description: String::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn manifest(entries: &[(&str, &str)]) -> PatchManifest {
        let mut m = PatchManifest::new();
        for (purl, uuid) in entries {
            m.patches.insert(
                (*purl).to_string(),
                PatchRecord {
                    uuid: (*uuid).to_string(),
                    exported_at: String::new(),
                    files: HashMap::new(),
                    vulnerabilities: HashMap::new(),
                    description: String::new(),
                    license: String::new(),
                    tier: String::new(),
                },
            );
        }
        m
    }

    #[test]
    fn offers_drop_inaccessible_paid_patches_and_pick_the_top_one() {
        let mut paid = offer("pkg:npm/a@1", "p", "2026-01-01T00:00:00Z", &["critical"]);
        paid.tier = "paid".into();
        let results = vec![
            offer("pkg:npm/a@1", "old", "2020-01-01T00:00:00Z", &["high"]),
            paid,
            offer("pkg:npm/a@1", "new", "2026-01-01T00:00:00Z", &["high"]),
        ];
        let free = offers_from_results(&results, false);
        assert_eq!(free.selected["pkg:npm/a@1"].uuid, "new");
        assert_eq!(free.unfiltered["pkg:npm/a@1"].len(), 2);
        let all = offers_from_results(&results, true);
        assert_eq!(all.selected["pkg:npm/a@1"].uuid, "p");
    }

    /// Each platform gem of a fix has a patch of its own, and a hosted or
    /// vendored project records one uuid for the gem. Only the fix a patch
    /// belongs to says whether a build's row is in place: a run that
    /// settles the builds of a gem classifies the row by what was settled,
    /// and every other row, like every row of a run that settles nothing,
    /// by its own purl. A row is never called in place only because some
    /// other build of the gem has a patch recorded.
    #[test]
    fn a_platform_gems_row_is_classified_by_its_fix_or_by_its_own_purl() {
        let ruby = "pkg:gem/nokogiri@1.18.10?platform=ruby";
        let darwin = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
        let stored = manifest(&[(ruby, "source")]);
        let recorded = RecordedIndex::new(Some(&stored), &[]);
        let offers = offers_from_results(
            &[
                offer(ruby, "source", "2026-01-01T00:00:00Z", &["high"]),
                offer(darwin, "darwin", "2026-01-02T00:00:00Z", &["high"]),
            ],
            false,
        );
        let class_of = |rows: &[Row], purl: &str| {
            let row = rows.iter().find(|row| row.candidate.purl == purl);
            row.expect("row").candidate.recorded.clone()
        };
        let moved = Recorded::Superseded {
            old_uuid: "source".to_string(),
        };
        // Nothing settled for the row: compared with the gem's one record.
        for settled in [None, Some(HashMap::new())] {
            let rows = classify_with(&offers, &recorded, settled.as_ref(), "");
            assert_eq!(class_of(&rows, ruby), Recorded::Same);
            assert_eq!(class_of(&rows, darwin), moved);
        }
        // Settled: what was decided for the build.
        let settled = HashMap::from([(darwin.to_string(), Recorded::Same)]);
        let rows = classify_with(&offers, &recorded, Some(&settled), "");
        assert_eq!(class_of(&rows, darwin), Recorded::Same);
    }

    /// A pin found by the second discovery pass names one patch for every
    /// build of a gem: a platform build's row is in place when its patch is
    /// of the pinned patch's fix, and a move to another fix otherwise.
    #[test]
    fn a_discovered_gem_pin_marks_a_build_by_its_fix() {
        let darwin = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
        let offers = offers_from_results(
            &[offer(
                darwin,
                "darwin-of-a",
                "2026-01-02T00:00:00Z",
                &["high"],
            )],
            true,
        );
        let pin = |uuid: &str| HostedPin {
            purl: "pkg:gem/nokogiri@1.18.10".into(),
            uuid: uuid.into(),
            files: vec!["Gemfile.lock".into()],
        };
        let fixes = HashMap::from([("darwin-of-a".to_string(), "source-a".to_string())]);
        let marked = |pinned: &str, fixes: &HashMap<String, String>| {
            let mut rows = classify(&offers, &RecordedIndex::default(), "");
            mark_pinned(&mut rows, &[pin(pinned)], fixes);
            rows[0].candidate.recorded.clone()
        };
        // Pinned to the source patch of the build's own fix: in place.
        assert_eq!(marked("source-a", &fixes), Recorded::Same);
        // Pinned to the build's own patch (a build's registry): in place.
        assert_eq!(marked("darwin-of-a", &fixes), Recorded::Same);
        // Pinned to another fix: a move, named as one.
        assert_eq!(
            marked("source-b", &fixes),
            Recorded::Superseded {
                old_uuid: "source-b".to_string()
            }
        );
        // The lock names a build's own registry (the source patch was not
        // available when the gem was moved): the fix's source patch, which
        // only lends its registry, is no newer patch for the project.
        let source_row = offers_from_results(
            &[offer(
                "pkg:gem/nokogiri@1.18.10?platform=ruby",
                "source-a",
                "2026-01-01T00:00:00Z",
                &["high"],
            )],
            true,
        );
        let mut rows = classify(&source_row, &RecordedIndex::default(), "");
        mark_pinned(&mut rows, &[pin("darwin-of-a")], &fixes);
        assert_eq!(rows[0].candidate.recorded, Recorded::Same);
        // The fix is not known: never called in place on a guess.
        assert_eq!(
            marked("source-a", &HashMap::new()),
            Recorded::Superseded {
                old_uuid: "source-a".to_string()
            }
        );
    }

    #[test]
    fn composer_version_spellings_upgrade_without_spending_the_new_patch_budget() {
        let stored = manifest(&[("pkg:composer/psr/log@3.0.2.0", "old")]);
        let recorded = RecordedIndex::new(Some(&stored), &[]);
        let offers = offers_from_results(
            &[offer(
                "pkg:composer/psr/log@v3.0.2",
                "new",
                "2026-02-01T00:00:00Z",
                &["high"],
            )],
            false,
        );
        let rows = classify(&offers, &recorded, "");
        let plan = crate::rollout::plan_rollout(
            rows.into_iter().map(|row| row.candidate).collect(),
            &MaxNew {
                value: Some(0),
                source: MaxNewSource::Flag,
            },
            false,
            &BTreeSet::new(),
        );
        assert_eq!(plan.counts.upgrade, 1);
        assert_eq!(plan.counts.new, 0);
        assert!(plan.deferred.is_empty());
        assert_eq!(plan.admitted.len(), 1);
    }

    #[test]
    fn recorded_matches_percent_encoding_and_qualifier_twins() {
        let results = vec![
            offer("pkg:npm/%40s/x@1", "e1", "", &["high"]),
            offer("pkg:pypi/w@1?artifact_id=b", "w2", "", &["high"]),
        ];
        let offers = offers_from_results(&results, true);
        let recorded = manifest(&[
            ("pkg:npm/@s/x@1", "e1"),
            ("pkg:pypi/w@1?artifact_id=a", "w1"),
        ]);
        let rows = classify(&offers, &RecordedIndex::new(Some(&recorded), &[]), "");
        assert_eq!(rows[0].candidate.recorded, Recorded::Same);
        // The twin's recorded uuid is not offered for this twin: the late
        // twin lands uncapped as an UPGRADE.
        assert_eq!(
            rows[1].candidate.recorded,
            Recorded::Superseded {
                old_uuid: "w1".into()
            }
        );
    }

    /// A recorded patch the selection filter withholds ([`Offers::withheld`])
    /// gives way to the selection even when the selection does not outrank
    /// it; nothing else about the classification changes.
    #[test]
    fn a_recorded_patch_the_filter_withholds_gives_way_to_the_selection() {
        let purl = "pkg:npm/a@1";
        let recorded_offer = offer(purl, "old", "", &["critical"]);
        let selected = offer(purl, "new", "", &["high", "low"]);
        let mut offers = Offers {
            unfiltered: BTreeMap::from([(
                purl.to_string(),
                vec![recorded_offer.clone(), selected.clone()],
            )]),
            selected: BTreeMap::from([(purl.to_string(), selected.clone())]),
            ..Offers::default()
        };
        let recorded = manifest(&[(purl, "old")]);
        let index = RecordedIndex::new(Some(&recorded), &[]);

        // Unfiltered, a high never supersedes a recorded critical.
        let rows = classify(&offers, &index, "");
        assert_eq!(
            rows[0].candidate.recorded,
            Recorded::Kept { uuid: "old".into() }
        );
        assert_eq!(rows[0].writer.uuid, "old");

        // Another package's withheld offer changes nothing here.
        offers
            .withheld
            .insert(("pkg:npm/b@1".to_string(), "old".to_string()));
        assert_eq!(
            classify(&offers, &index, "")[0].candidate.recorded,
            Recorded::Kept { uuid: "old".into() }
        );

        offers
            .withheld
            .insert((purl.to_string(), "old".to_string()));
        let rows = classify(&offers, &index, "");
        assert_eq!(
            rows[0].candidate.recorded,
            Recorded::Superseded {
                old_uuid: "old".into()
            }
        );
        assert_eq!(rows[0].writer.uuid, "new");
        // The row is ranked by everything the selected patch fixes.
        assert_eq!(rows[0].candidate.severity_order, 1);
        assert_eq!(rows[0].candidate.advisory_count, 2);
    }

    /// A project on a paid patch, classified for a caller without paid
    /// access: the lookup still lists the recorded patch, so it is kept
    /// like any recorded patch, and only a patch that outranks it on a
    /// real rung replaces it. The kept row's writer is the recorded patch,
    /// which the run cannot fetch.
    #[test]
    fn a_recorded_patch_the_caller_cannot_download_is_kept_unless_superseded() {
        let purl = "pkg:npm/a@1";
        let on = "2026-03-01T00:00:00Z";
        let mut merged = offer(purl, "merged", on, &["critical", "high"]);
        merged.tier = "paid".into();
        let single = offer(purl, "single", "2026-01-01T00:00:00Z", &["critical"]);
        let recorded = manifest(&[(purl, "merged")]);
        let index = RecordedIndex::new(Some(&recorded), &[]);
        let kept = Recorded::Kept {
            uuid: "merged".into(),
        };
        let superseded = Recorded::Superseded {
            old_uuid: "merged".into(),
        };

        // With paid access the recorded patch is the selection.
        let listed = vec![merged.clone(), single.clone()];
        let rows = classify(&offers_from_results(&listed, true), &index, "");
        assert_eq!(rows[0].candidate.recorded, Recorded::Same);

        // Without it the free patch is selected, and fixes less.
        let free = offers_from_results(&listed, false);
        assert_eq!(free.selected[purl].uuid, "single");
        assert_eq!(free.not_downloadable[purl][0].uuid, "merged");
        assert!(free.downloads(&single) && !free.downloads(&merged));
        let rows = classify(&free, &index, "");
        assert_eq!(
            rows[0].candidate.recorded, kept,
            "a caller without paid access replaced the recorded patch"
        );
        assert_eq!(rows[0].writer.uuid, "merged");
        // So is it beside a sibling that ties it on every real rung.
        let twin = offer(purl, "a-twin", on, &["critical", "high"]);
        let tied = offers_from_results(&[merged.clone(), twin], false);
        assert_eq!(classify(&tied, &index, "")[0].candidate.recorded, kept);

        // A free patch that fixes more replaces it.
        let better = offer(purl, "better", on, &["critical", "high", "high"]);
        let rows = classify(
            &offers_from_results(&[merged.clone(), better], false),
            &index,
            "",
        );
        assert_eq!(rows[0].candidate.recorded, superseded);
        assert_eq!(rows[0].writer.uuid, "better");

        // So does any patch once the selection filter withholds the
        // recorded one, or once the lookup no longer lists it.
        let mut filtered = offers_from_results(&listed, false);
        filtered.withheld.insert((purl.into(), "merged".into()));
        let rows = classify(&filtered, &index, "");
        assert_eq!(rows[0].candidate.recorded, superseded);
        let unlisted = offers_from_results(std::slice::from_ref(&single), false);
        let rows = classify(&unlisted, &index, "");
        assert_eq!(rows[0].candidate.recorded, superseded);
        assert_eq!(rows[0].writer.uuid, "single");

        // A package with no record takes the free patch as before.
        let rows = classify(&free, &RecordedIndex::default(), "");
        assert_eq!(rows[0].candidate.recorded, Recorded::None);
        assert_eq!(rows[0].writer.uuid, "single");
    }

    #[test]
    fn several_recorded_uuids_prefer_the_selected_one_else_the_smallest() {
        let results = vec![offer("pkg:pypi/w@1", "b", "", &["high"])];
        let offers = offers_from_results(&results, true);
        let recorded = manifest(&[
            ("pkg:pypi/w@1?artifact_id=1", "c"),
            ("pkg:pypi/w@1?artifact_id=2", "b"),
        ]);
        let rows = classify(&offers, &RecordedIndex::new(Some(&recorded), &[]), "");
        assert_eq!(rows[0].candidate.recorded, Recorded::Same);
        let recorded = manifest(&[
            ("pkg:pypi/w@1?artifact_id=1", "d"),
            ("pkg:pypi/w@1?artifact_id=2", "c"),
        ]);
        let rows = classify(&offers, &RecordedIndex::new(Some(&recorded), &[]), "");
        assert_eq!(
            rows[0].candidate.recorded,
            Recorded::Superseded {
                old_uuid: "c".into()
            }
        );
    }

    #[test]
    fn a_discovered_pin_of_the_selected_uuid_marks_the_row_already() {
        let results = vec![
            offer(
                "pkg:npm/a@1",
                "aaaaaaaa-1111-4111-8111-00000000000a",
                "",
                &["high"],
            ),
            offer(
                "pkg:npm/b@1",
                "bbbbbbbb-1111-4111-8111-00000000000b",
                "",
                &["high"],
            ),
        ];
        let offers = offers_from_results(&results, true);
        let mut rows = classify(&offers, &RecordedIndex::default(), "");
        mark_pinned(
            &mut rows,
            &[HostedPin {
                purl: "pkg:npm/a@1".into(),
                uuid: "aaaaaaaa-1111-4111-8111-00000000000a".into(),
                files: vec!["package-lock.json".into()],
            }],
            &HashMap::new(),
        );
        assert_eq!(rows[0].candidate.recorded, Recorded::Same);
        assert_eq!(rows[1].candidate.recorded, Recorded::None);
    }

    #[test]
    fn a_discovered_pin_of_another_uuid_marks_the_row_an_upgrade() {
        // A pin on a patch server only this run's references name is found
        // by the second discovery pass: an older patch pinned there is an
        // UPGRADE, not a NEW row spending a cap slot.
        let results = vec![offer(
            "pkg:npm/a@1",
            "aaaaaaaa-1111-4111-8111-00000000000a",
            "",
            &["high"],
        )];
        let offers = offers_from_results(&results, true);
        let mut rows = classify(&offers, &RecordedIndex::default(), "");
        mark_pinned(
            &mut rows,
            &[HostedPin {
                purl: "pkg:npm/a@1".into(),
                uuid: "AAAAAAAA-2222-4222-8222-00000000000A".into(),
                files: vec!["package-lock.json".into()],
            }],
            &HashMap::new(),
        );
        assert_eq!(
            rows[0].candidate.recorded,
            Recorded::Superseded {
                old_uuid: "aaaaaaaa-2222-4222-8222-00000000000a".into()
            }
        );
    }

    #[test]
    fn case_folded_pins_match_the_selection_spelling() {
        // Discovery keys a nuget pin by the lowercased name; the API and
        // the lockfile keep the original case.
        let results = vec![
            offer("pkg:nuget/Newtonsoft.Json@13.0.3", "a-sel", "", &["high"]),
            offer("pkg:nuget/Newtonsoft.Json@13.0.3", "z-pin", "", &["high"]),
        ];
        let offers = offers_from_results(&results, true);
        let index = RecordedIndex::new(
            None,
            &[("pkg:nuget/newtonsoft.json@13.0.3".into(), "z-pin".into())],
        );
        let rows = classify(&offers, &index, "");
        assert_eq!(
            rows[0].candidate.recorded,
            Recorded::Kept {
                uuid: "z-pin".into()
            },
            "an equal sibling never replaces the pinned patch"
        );
        assert_eq!(rows[0].writer.uuid, "z-pin");
    }

    #[test]
    fn both_pinned_qualifier_twins_are_already() {
        // Hosted pins are keyed by base purl; each twin carries its own
        // patch. Neither may read as an UPGRADE on a converged repo.
        let results = vec![
            offer(
                "pkg:pypi/foo@1.0?artifact_id=sdist",
                "u-sdist",
                "",
                &["high"],
            ),
            offer("pkg:pypi/foo@1.0?artifact_id=whl", "u-whl", "", &["high"]),
        ];
        let offers = offers_from_results(&results, true);
        let pins = vec![
            ("pkg:pypi/foo@1.0".to_string(), "u-sdist".to_string()),
            ("pkg:pypi/foo@1.0".to_string(), "u-whl".to_string()),
        ];
        let mut merged = PatchManifest::new();
        merged.patches.insert(
            "pkg:pypi/foo@1.0".into(),
            manifest(&[("x", "u-sdist")]).patches.remove("x").unwrap(),
        );
        let rows = classify(&offers, &RecordedIndex::new(Some(&merged), &pins), "");
        assert!(
            rows.iter().all(|r| r.candidate.recorded == Recorded::Same),
            "{rows:?}"
        );
    }

    #[test]
    fn lookup_incomplete_only_when_a_new_package_could_be_missing() {
        let index = RecordedIndex::new(Some(&manifest(&[("pkg:npm/rec@1", "u")])), &[]);
        assert!(!lookup_incomplete(&index, &[], false));
        assert!(
            lookup_incomplete(&index, &[], true),
            "a failed batch hides unknown packages"
        );
        assert!(
            !lookup_incomplete(&index, &["pkg:npm/rec@1".into()], false),
            "a recorded package's failed lookup cannot hide a NEW row"
        );
        assert!(lookup_incomplete(
            &index,
            &["pkg:npm/other@1".into()],
            false
        ));
    }

    #[test]
    fn a_spent_budget_admits_only_packages_an_earlier_directory_admitted() {
        let zero = MaxNew {
            value: Some(0),
            source: MaxNewSource::Flag,
        };
        let mut stage = Stage::new(zero, None, Path::new("/repo"));
        stage
            .already_admitted
            .insert(PurlKey::new("pkg:npm/a@1").into_string());
        assert!(stage.may_admit("pkg:npm/a@1"));
        assert!(!stage.may_admit("pkg:npm/b@1"));
        stage.incomplete = true;
        assert!(
            !stage.may_admit("pkg:npm/a@1"),
            "a failed lookup admits nothing"
        );
    }

    #[test]
    fn incomplete_lookups_warn_only_when_they_deferred_something() {
        let results = vec![offer("pkg:npm/a@1", "ua", "", &["critical"])];
        let offers = offers_from_results(&results, true);
        let capped = MaxNew {
            value: Some(3),
            source: MaxNewSource::Flag,
        };
        let mut stage = Stage::new(capped, None, Path::new("/repo"));
        stage.incomplete = true;
        assert!(!stage.may_admit_new());
        stage.plan(&classify(&offers, &RecordedIndex::default(), ""), |_| true);
        let codes: Vec<&str> = stage.warnings().iter().map(|(c, _)| *c).collect();
        assert_eq!(codes, [ROLLOUT_INCOMPLETE_LOOKUP]);
        let mut unlimited = Stage::new(MaxNew::UNLIMITED, None, Path::new("/repo"));
        unlimited.incomplete = true;
        assert!(unlimited.may_admit_new());
        unlimited.plan(&classify(&offers, &RecordedIndex::default(), ""), |_| true);
        assert!(unlimited.warnings().is_empty());
    }

    /// A lockless NuGet / Cargo pin (the hosted rewriter's own
    /// output when the project has no lockfile) is never a discovery ref,
    /// so `HostedPin::all` drops it. Re-scanned under `--max-new-patches 1`
    /// it must read as ALREADY through the recorded view (as `scan` builds
    /// it), not as NEW: otherwise every re-scan spends the one slot on the
    /// pin it already wrote and the genuinely new patch is deferred forever.
    #[tokio::test]
    async fn a_rescanned_lockless_pin_is_already_not_new_under_a_cap() {
        const NUGET: &str = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
        const CARGO: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
        const GRANT: &str = "cccccccc-3333-4333-8333-cccccccccccc";
        let tmp = tempfile::tempdir().unwrap();
        let nuget_key = format!("socket-patch-{NUGET}");
        std::fs::write(
            tmp.path().join("nuget.config"),
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n    \
                 <add key=\"{nuget_key}\" value=\"https://patch.socket.dev/patch-registry/nuget/{GRANT}/{NUGET}/index.json\" />\n  \
                 </packageSources>\n  <packageSourceMapping>\n    <packageSource key=\"{nuget_key}\">\n      \
                 <package pattern=\"Newtonsoft.Json\" />\n    </packageSource>\n  \
                 </packageSourceMapping>\n</configuration>\n"
            ),
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
                 serde = {{ version = \"1\", registry = \"socket-patch-{CARGO}\" }}\n"
            ),
        )
        .unwrap();
        std::fs::create_dir(tmp.path().join(".cargo")).unwrap();
        std::fs::write(
            tmp.path().join(".cargo/config.toml"),
            format!(
                "[registries.socket-patch-{CARGO}]\nindex = \
                 \"sparse+https://patch.socket.dev/patch-registry/cargo/{GRANT}/{CARGO}/index/\"\n"
            ),
        )
        .unwrap();
        let discovery = crate::vex::discover::discover_patched_refs(tmp.path()).await;
        assert_eq!(discovery.unlocked_pins.len(), 2, "{discovery:#?}");
        let pins: Vec<(String, String)> = HostedPin::all(&discovery)
            .into_iter()
            .map(|p| (p.purl, p.uuid))
            .collect();
        assert!(pins.is_empty(), "lockless pins are never refs: {pins:?}");

        let results = vec![
            offer("pkg:nuget/Newtonsoft.Json@13.0.3", NUGET, "", &["critical"]),
            offer("pkg:cargo/serde@1.0.200", CARGO, "", &["critical"]),
            offer("pkg:npm/fresh@1.0.0", "fresh", "", &["low"]),
        ];
        let offers = offers_from_results(&results, true);
        let index = RecordedIndex::new(None, &pins).with_unlocked_pins(discovery.unlocked_pins);
        let one = MaxNew {
            value: Some(1),
            source: MaxNewSource::Flag,
        };
        let mut stage = Stage::new(one, None, Path::new("/repo"));
        stage.plan(&classify(&offers, &index, ""), |_| true);
        let counts = &stage.json()["counts"];
        assert_eq!(counts["already"], 2, "{counts}");
        assert_eq!(counts["new"], 1, "{counts}");
        assert_eq!(counts["deferred"], 0, "{counts}");

        // A version outside the cargo pin's requirement is not routed by it.
        assert!(index.uuids("pkg:cargo/serde@2.0.0").is_empty());
        assert!(!index.records_package("pkg:cargo/serde@2.0.0"));
    }
}
