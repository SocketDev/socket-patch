//! Which patches a run selects for a gem the Bundler lock names as
//! platform builds.
//!
//! A native gem such as nokogiri is published as one gem per platform, and
//! a fix for it is published as one patch per platform gem: each patch has
//! its own uuid and its own record, keyed by the gem's package URL with a
//! `platform` qualifier (`pkg:gem/nokogiri@1.19.3?platform=arm64-darwin`;
//! the ruby-platform gem's is `?platform=ruby`). The patches of one fix
//! are one family: every patch but the source states the uuid of the
//! patch it was built from (`rebuiltFromUuid` of its package reference),
//! and the patch registry of any member lists and serves every member.
//!
//! The lock says which of those gems a project uses:
//! `nokogiri (1.19.3-arm64-darwin)`, `nokogiri (1.19.3-x86_64-linux-gnu)`,
//! and the plain `nokogiri (1.19.3)` when it also names the ruby gem.
//! Bundler takes one source per gem, so a run that changes what Bundler
//! installs (hosted and vendored mode) needs ONE fix with a patch for
//! every build the lock names. The per-package selection ranks the patches
//! of each package URL on their own, and two fixes that tie can come out
//! one ahead for one platform and the other for another (their builds are
//! published at different times). So, between the selection and its
//! classification, [`GemLock`]:
//!
//! 1. drops the patches of platform gems the lock does not name
//!    ([`GemLock::narrow`]). Nothing in the project is theirs to patch.
//!    The ruby gem's patch always stays: it is the fix's source, whose
//!    registry a lock of platform builds takes as the gem's source;
//! 2. names the patches whose family it must know
//!    ([`GemLock::reference_uuids`]), for the caller to ask the patch API
//!    about: every patch on offer for a build the lock names;
//! 3. takes one fix for every build ([`GemLock::choose`]): among the
//!    fixes with a usable patch for every locked build, the one the
//!    project is already on, unless the fix the ruby-platform selection
//!    rules rank first supersedes it; else that first-ranked fix. The
//!    builds' rows are then classified together: all already in place, or
//!    all an upgrade. A recorded fix the lookup still lists and the
//!    caller's tier cannot download counts as the fix the project is on
//!    too: the gem leaves it only for a fix that supersedes it.
//!
//! When no fix covers every locked build the selection is left as it is,
//! and the mode's own writer leaves the gem alone and says which builds
//! are missing or belong to another fix.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::api::ranking::search_result_supersedes;
use crate::api::types::{PackageVendorResult, PatchSearchResult};
use crate::policy::Offers;
use crate::rollout::stage::RecordedIndex;
use crate::rollout::Recorded;
use crate::utils::purl::{gem_platform_qualifier, purl_parts};
use crate::vendor::lock_inventory::ProjectView;

/// Warning code of a run that left a gem locked as platform builds out of
/// its selection because it could not read which fix the gem's patches
/// belong to ([`GemLock::unsettle`]).
pub const GEM_FIX_UNSETTLED: &str = "gem_fix_unsettled";

/// The detail of [`GEM_FIX_UNSETTLED`] for the gems `left` out (`name
/// version` each), with `why` the lookup failed.
pub fn unsettled_detail(left: &[String], why: &str) -> String {
    let (verb, pronoun) = match left.len() {
        1 => ("is", "it"),
        _ => ("are", "they"),
    };
    format!(
        "could not read which fix the platform patches of {} belong to ({why}); a gem locked \
         as platform builds takes every build from one fix, so {pronoun} {verb} left as \
         {pronoun} {verb} by this run. Run it again",
        left.join(", ")
    )
}

/// The builds of one gem version a Bundler lock names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LockedGem {
    /// The plain `name (version)` entry: the ruby-platform gem.
    ruby: bool,
    /// The platform of each `name (version-<platform>)` entry.
    platforms: Vec<String>,
}

impl LockedGem {
    /// Whether the lock names the gem of `platform` (`None`: the ruby gem).
    fn names(&self, platform: Option<&str>) -> bool {
        match platform {
            Some(platform) => self.platforms.iter().any(|p| p == platform),
            None => self.ruby,
        }
    }
}

/// What the Bundler lock a project loads names of each gem version a run
/// has patches on offer for (module docs).
#[derive(Debug, Clone, Default)]
pub struct GemLock {
    /// By `(name, version)`. A gem version the lock does not name at all
    /// has no entry.
    gems: HashMap<(String, String), LockedGem>,
}

/// The patch purls of the builds of one gem version: `(platform, purl)`,
/// the ruby-platform gem's with `None`.
type BuildPurls<'o> = Vec<(Option<String>, &'o str)>;

/// The gem a patch purl is a patch of: its name, its version, and its
/// platform (`None` for the ruby-platform gem, which a purl names with
/// `?platform=ruby` or with no qualifier). `None` for another ecosystem's
/// purl.
fn gem_of(purl: &str) -> Option<((String, String), Option<String>)> {
    let (ecosystem, name, version) = purl_parts(purl)?;
    if ecosystem != "gem" {
        return None;
    }
    let platform = gem_platform_qualifier(purl).map(str::to_string);
    Some(((name, version), platform))
}

/// The fix a patch belongs to, as its package reference says: the uuid of
/// the patch it was built from, or its own.
fn family_of<'a>(uuid: &'a str, references: &'a HashMap<String, PackageVendorResult>) -> &'a str {
    references
        .get(uuid)
        .and_then(|reference| reference.rebuilt_from_uuid.as_deref())
        .filter(|source| !source.is_empty())
        .unwrap_or(uuid)
}

/// Whether the run can use the patch `uuid`: its reference is granted.
fn usable(uuid: &str, references: &HashMap<String, PackageVendorResult>) -> bool {
    references
        .get(uuid)
        .is_some_and(|reference| matches!(reference.status.as_str(), "granted" | "reused"))
}

impl GemLock {
    /// Read the lock `view`'s project loads for the gems among `purls`
    /// (the package URLs a run has patches on offer for). Empty when
    /// Bundler loads no lock there, or none of `purls` is a gem's.
    pub async fn read<'p>(view: &ProjectView<'_>, purls: impl Iterator<Item = &'p str>) -> Self {
        let mut gems: Vec<(String, String)> =
            purls.filter_map(gem_of).map(|(gem, _)| gem).collect();
        gems.sort();
        gems.dedup();
        if gems.is_empty() {
            return GemLock::default();
        }
        let asked: Vec<String> = gems
            .iter()
            .map(|(name, version)| crate::utils::purl::build_gem_purl(name, version))
            .collect();
        // Every source section: a gem vendored as platform gems holds its
        // platform entries in a `PATH` section, and they are still the
        // builds this project installs.
        let named = crate::vendor::lock_inventory::gem_resolved_builds_in(view, &asked).await;
        let gems = gems
            .into_iter()
            .zip(named)
            .filter(|(_, builds)| !builds.is_empty())
            .map(|(gem, builds)| {
                let locked = LockedGem {
                    ruby: builds.iter().any(|build| build.platform.is_none()),
                    platforms: builds.into_iter().filter_map(|b| b.platform).collect(),
                };
                (gem, locked)
            })
            .collect();
        GemLock { gems }
    }

    /// Whether the lock names no gem a run has patches for: nothing to do.
    pub fn is_empty(&self) -> bool {
        self.gems.is_empty()
    }

    /// Whether the lock names a build of the gem version `purl` is a patch
    /// purl of: which of its patches a run selects is then the lock's to
    /// say, not an installed copy's.
    pub fn names_gem(&self, purl: &str) -> bool {
        gem_of(purl).is_some_and(|(gem, _)| self.gems.contains_key(&gem))
    }

    /// The platforms the lock names of the gem version `purl` is a patch
    /// purl of, in lock order: empty when it names none (the gem is locked
    /// as its ruby-platform gem alone, or not at all).
    pub fn platforms_of(&self, purl: &str) -> &[String] {
        gem_of(purl)
            .and_then(|(gem, _)| self.gems.get(&gem))
            .map_or(&[], |locked| locked.platforms.as_slice())
    }

    /// The platform gem `purl` is a patch purl of: `None` for the
    /// ruby-platform gem's (and for another ecosystem's purl).
    pub fn platform_of(purl: &str) -> Option<String> {
        gem_of(purl).and_then(|(_, platform)| platform)
    }

    /// Whether the patch purl `purl` is a patch of a platform gem the lock
    /// does not name, of a gem version it does name another build of.
    fn unlocked(&self, purl: &str) -> bool {
        let Some((gem, Some(platform))) = gem_of(purl) else {
            return false;
        };
        self.gems
            .get(&gem)
            .is_some_and(|locked| !locked.names(Some(&platform)))
    }

    /// Drop from `offers` the patches of platform gems the lock does not
    /// name (module docs, step 1).
    pub fn narrow(&self, offers: &mut Offers) {
        if self.is_empty() {
            return;
        }
        offers.selected.retain(|purl, _| !self.unlocked(purl));
        offers.unfiltered.retain(|purl, _| !self.unlocked(purl));
        offers.withheld.retain(|(purl, _)| !self.unlocked(purl));
    }

    /// [`Self::narrow`] for a selection that is a list of patches.
    pub fn narrow_selected(&self, selected: Vec<PatchSearchResult>) -> Vec<PatchSearchResult> {
        if self.is_empty() {
            return selected;
        }
        let mut selected = selected;
        selected.retain(|patch| !self.unlocked(&patch.purl));
        selected
    }

    /// The offers a run may take for each patch purl of `offers`: all but
    /// the ones a policy filter does not admit (withheld, or below the
    /// severity floor), best first, with the filter's own winner for the
    /// purl ahead of the rest (it may prefer a smaller patch over the
    /// top-ranked one).
    fn admitted<'o>(offers: &'o Offers, purl: &str) -> Vec<&'o PatchSearchResult> {
        let refused = |offer: &&PatchSearchResult| {
            let key = (purl.to_string(), offer.uuid.clone());
            offers.withheld.contains(&key) || offers.refused.contains(&key)
        };
        let ranked = offers.unfiltered.get(purl).into_iter().flatten();
        let mut admitted: Vec<&PatchSearchResult> = ranked.filter(|o| !refused(o)).collect();
        let winner = offers.selected.get(purl);
        if let Some(at) = winner.and_then(|w| admitted.iter().position(|o| o.uuid == w.uuid)) {
            let winner = admitted.remove(at);
            admitted.insert(0, winner);
        }
        admitted
    }

    /// The patches of the fix a project records for `gem` that the lookup
    /// lists and the caller's tier cannot download
    /// ([`Offers::not_downloadable`]), as `(patch purl, patch)`: of the
    /// builds the lock names and of the ruby gem (the fix's source). A
    /// patch is of the recorded fix when the project records its uuid
    /// (`pinned`), or its reference says it was built from the fix's
    /// source (`recorded_fix`); a refused reference may not say.
    fn listed_recorded<'o>(
        offers: &'o Offers,
        gem: &(String, String),
        locked: &LockedGem,
        pinned: &[String],
        recorded_fix: Option<&str>,
        references: &HashMap<String, PackageVendorResult>,
    ) -> Vec<(&'o str, &'o PatchSearchResult)> {
        let of_fix = |patch: &&PatchSearchResult| {
            pinned.contains(&patch.uuid)
                || recorded_fix.is_some_and(|fix| family_of(&patch.uuid, references) == fix)
        };
        offers
            .not_downloadable
            .iter()
            .filter(|(purl, _)| {
                gem_of(purl).is_some_and(|(of, platform)| {
                    of == *gem && (platform.is_none() || locked.names(platform.as_deref()))
                })
            })
            .filter_map(|(purl, group)| Some((purl.as_str(), group.iter().find(of_fix)?)))
            .collect()
    }

    /// The gems of `offers` the lock names as platform builds, each with
    /// the patch purls of the builds it names: `(platform, purl)`, the
    /// ruby-platform gem's (`None`) included whether the lock names it or
    /// not. Sorted by gem, then purl.
    fn platform_locked<'o>(
        &self,
        offers: &'o Offers,
    ) -> BTreeMap<(String, String), BuildPurls<'o>> {
        let mut gems: BTreeMap<(String, String), BuildPurls<'o>> = BTreeMap::new();
        for purl in offers.unfiltered.keys() {
            let Some((gem, platform)) = gem_of(purl) else {
                continue;
            };
            let Some(locked) = self.gems.get(&gem).filter(|l| !l.platforms.is_empty()) else {
                continue;
            };
            if platform.is_none() || locked.names(platform.as_deref()) {
                gems.entry(gem).or_default().push((platform, purl.as_str()));
            }
        }
        gems
    }

    /// Leave every gem the lock names as platform builds out of the
    /// selection: for a run that could not read which fix their patches
    /// belong to. The fix is settled once, by [`Self::choose`], and the
    /// writers follow it; a selection ranked purl by purl can take a
    /// build's patch from one fix and another's from the next, or move a
    /// project to a fix it would not have been moved to, so such a gem is
    /// left as it is until a run can settle it. Returns each gem left
    /// out, as `name version`.
    pub fn unsettle(&self, offers: &mut Offers) -> Vec<String> {
        let gems: Vec<((String, String), Vec<String>)> = self
            .platform_locked(offers)
            .into_iter()
            .map(|(gem, purls)| {
                let purls = purls.into_iter().map(|(_, purl)| purl.to_string());
                (gem, purls.collect())
            })
            .collect();
        let mut left = Vec::new();
        for ((name, version), purls) in gems {
            let mut selected = false;
            for purl in purls {
                selected |= offers.selected.remove(&purl).is_some();
            }
            if selected {
                left.push(format!("{name} {version}"));
            }
        }
        left
    }

    /// The uuids whose package references [`Self::choose`] reads (module
    /// docs, step 2), of each gem the lock names as platform builds: every
    /// patch a run may take for a build the lock names, and what the
    /// project records for the gem (`recorded`). The recorded patch says
    /// which fix the project is on, also when it is no longer among the
    /// offers (its platform left the lock, or a filter refuses it now);
    /// for a gem with something recorded, every offer of a locked build is
    /// asked about, refused ones too, since a recorded fix is kept whole,
    /// and so is every listed patch the caller's tier cannot download: the
    /// recorded fix may be among those.
    /// Sorted. Empty for a project with no such gem, which then costs no
    /// request.
    pub fn reference_uuids(&self, offers: &Offers, recorded: &RecordedIndex) -> Vec<String> {
        let mut uuids: Vec<String> = Vec::new();
        for (gem, purls) in self.platform_locked(offers) {
            let locked = &self.gems[&gem];
            let base = crate::utils::purl::build_gem_purl(&gem.0, &gem.1);
            let pinned = recorded.uuids(&base);
            for (platform, purl) in purls {
                if !locked.names(platform.as_deref()) {
                    continue;
                }
                uuids.extend(Self::admitted(offers, purl).iter().map(|o| o.uuid.clone()));
                if !pinned.is_empty() {
                    let every = offers.unfiltered.get(purl).into_iter().flatten();
                    let listed = offers.not_downloadable.get(purl).into_iter().flatten();
                    uuids.extend(every.chain(listed).map(|offer| offer.uuid.clone()));
                }
            }
            uuids.extend(pinned.iter().cloned());
        }
        uuids.sort();
        uuids.dedup();
        uuids
    }

    /// Take one fix for every build of each gem the lock names as platform
    /// builds (module docs, step 3), by the package `references` of
    /// [`Self::reference_uuids`]: `offers.selected` then holds that fix's
    /// patch for each locked build (and its source patch for the ruby gem
    /// when that one is on offer). Only offers a policy filter admits are
    /// taken ([`Self::admitted`]), so a gem the filter leaves out stays
    /// out. Returns how the row of each locked build is classified, by
    /// patch purl, for a gem the project already has a patch recorded for
    /// (`recorded`): [`Recorded::Same`] when what the run takes for the
    /// build is of the recorded fix, else a move from it. A gem with
    /// nothing recorded has no entry and is classified as any package is.
    ///
    /// A gem whose recorded fix the lookup lists and the caller's tier
    /// cannot download ([`Offers::not_downloadable`]) stays on it unless
    /// the fix the run would take supersedes it: each row with a listed
    /// patch of that fix is [`Recorded::Kept`] on it, and the rest leave
    /// the selection.
    pub fn choose(
        &self,
        offers: &mut Offers,
        references: &HashMap<String, PackageVendorResult>,
        recorded: &RecordedIndex,
    ) -> HashMap<String, Recorded> {
        let mut classes: HashMap<String, Recorded> = HashMap::new();
        let mut chosen: Vec<(String, PatchSearchResult)> = Vec::new();
        let mut unrelated_sources = Vec::new();
        // The rows of a gem kept on a fix the caller cannot download that
        // have no patch of that fix to keep.
        let mut left: Vec<String> = Vec::new();
        for (gem, purls) in self.platform_locked(offers) {
            let locked = &self.gems[&gem];
            // The usable patches of each locked build, best first, with
            // the fix each belongs to.
            let builds: Vec<(&str, Vec<(&PatchSearchResult, &str)>)> = purls
                .iter()
                .filter(|(platform, _)| locked.names(platform.as_deref()))
                .map(|(_, purl)| {
                    let patches = Self::admitted(offers, purl)
                        .into_iter()
                        .filter(|offer| usable(&offer.uuid, references))
                        .map(|offer| (offer, family_of(&offer.uuid, references)))
                        .collect();
                    (*purl, patches)
                })
                .collect();
            // Every locked build must have a patch purl on offer at all.
            let named = usize::from(locked.ruby) + locked.platforms.len();
            let covered: HashSet<Option<&str>> = purls
                .iter()
                .filter(|(platform, _)| locked.names(platform.as_deref()))
                .map(|(platform, _)| platform.as_deref())
                .collect();
            // The fixes with a patch for every locked build, in the order
            // they come.
            let mut complete: Vec<&str> = Vec::new();
            if covered.len() == named {
                for (_, family) in builds.iter().flat_map(|(_, patches)| patches) {
                    let everywhere = builds
                        .iter()
                        .all(|(_, patches)| patches.iter().any(|(_, f)| f == family));
                    if everywhere && !complete.contains(family) {
                        complete.push(family);
                    }
                }
            }
            // The ruby gem's patches, best first: a fix is named by its
            // source patch, which is one of them.
            let ruby: Vec<&PatchSearchResult> = purls
                .iter()
                .filter(|(platform, _)| platform.is_none())
                .flat_map(|(_, purl)| Self::admitted(offers, purl))
                .collect();
            let first_ranked = ruby
                .iter()
                .map(|offer| family_of(&offer.uuid, references))
                .find(|family| complete.contains(family));
            // The fix the project is on: one whose source, or whose patch
            // of a locked build, some ledger or lockfile pin records.
            let base = crate::utils::purl::build_gem_purl(&gem.0, &gem.1);
            let pinned = recorded.uuids(&base);
            // What the project records is one uuid for every build (the
            // registry in its lock, the directory it is vendored under): a
            // patch of one fix, read from that patch's own reference, so
            // it is known also when the patch is no longer on offer.
            let recorded_fix: Option<String> = pinned
                .first()
                .map(|uuid| family_of(uuid, references).to_string());
            let on = complete.iter().copied().find(|family| {
                recorded_fix.as_deref() == Some(*family)
                    || pinned.iter().any(|uuid| uuid == family)
                    || builds.iter().any(|(_, patches)| {
                        patches
                            .iter()
                            .any(|(offer, f)| f == family && pinned.contains(&offer.uuid))
                    })
            });
            // How one fix's patches compare with another's: by their
            // source patches where both are on offer, else by their
            // patches of the first locked build.
            let patch_of = |family: &str| -> Option<&PatchSearchResult> {
                ruby.iter()
                    .copied()
                    .find(|offer| offer.uuid == family)
                    .or_else(|| {
                        let (_, patches) = builds.first()?;
                        let member = patches.iter().find(|(_, f)| *f == family)?;
                        Some(member.0)
                    })
            };
            let supersedes = |newer: &str, older: &str| match (patch_of(newer), patch_of(older)) {
                (Some(newer), Some(older)) => search_result_supersedes(newer, older),
                _ => false,
            };
            // `None`: no fix covers every locked build, and the selection
            // stays as it is ranked.
            let fix: Option<&str> = match (on, first_ranked) {
                _ if complete.is_empty() => None,
                (Some(on), Some(first)) if on != first && supersedes(first, on) => Some(first),
                (Some(on), _) => Some(on),
                (None, Some(first)) => Some(first),
                (None, None) => Some(complete[0]),
            };
            // The recorded fix, where the lookup still lists it and the
            // caller's tier cannot download it: no patch the lookup
            // dropped. The gem moves off it only to a fix that supersedes
            // it, as a package classified by its own purl does
            // (`classify_with`); otherwise it stays as it is.
            let listed = Self::listed_recorded(
                offers,
                &gem,
                locked,
                pinned,
                recorded_fix.as_deref(),
                references,
            );
            let withheld = listed.iter().any(|(purl, patch)| {
                let key = (purl.to_string(), patch.uuid.clone());
                offers.withheld.contains(&key)
            });
            // What the run would take for the gem of a patch purl: the
            // settled fix's patch of it; with no fix settled, what the
            // ranking takes.
            let rival_at = |purl: &str| match fix {
                Some(fix) => builds
                    .iter()
                    .filter(|(at, _)| *at == purl)
                    .flat_map(|(_, patches)| patches)
                    .find(|(_, family)| *family == fix)
                    .map(|(offer, _)| *offer)
                    .or_else(|| {
                        let mut sources = ruby.iter().copied();
                        sources.find(|offer| offer.purl == purl && offer.uuid == fix)
                    }),
                None => offers.selected.get(purl),
            };
            // The two fixes are compared like for like, as `supersedes`
            // pairs them: by their patches of the ruby gem (the sources)
            // where the run has both, else by their patches of the first
            // locked build it has both of. A platform gem's patch is
            // published at another time than its source, so a patch of
            // one gem says nothing about a patch of another. With no gem
            // to compare them by, nothing is known to supersede the
            // recorded fix.
            let rival = listed
                .iter()
                .filter_map(|(at, prior)| {
                    let (_, platform) = gem_of(at)?;
                    let same_gem = purls.iter().filter(|(of, _)| *of == platform);
                    let rival = same_gem.filter_map(|(_, purl)| rival_at(purl)).next()?;
                    Some((platform.is_some(), *prior, rival))
                })
                .min_by_key(|(of_build, _, _)| *of_build);
            let stays = !listed.is_empty()
                && !withheld
                && !rival.is_some_and(|(_, prior, rival)| search_result_supersedes(rival, prior));
            if stays {
                // Each row of the gem keeps the recorded fix's patch. The
                // run cannot fetch it, so only a writer that re-confirms
                // what the project holds takes the row. A row whose patch
                // of that fix is not known has nothing to keep, and
                // leaves the selection: the gem is not moved build by
                // build.
                for (_, purl) in &purls {
                    match listed.iter().find(|(at, _)| at == purl) {
                        Some((_, patch)) => {
                            let uuid = patch.uuid.clone();
                            classes.insert(purl.to_string(), Recorded::Kept { uuid });
                        }
                        None => left.push(purl.to_string()),
                    }
                }
                continue;
            }
            // A recorded package keeps its patch where no filter admits
            // another: the fix the project is on is kept whole, its
            // patches of the locked builds with it, also the ones a filter
            // refuses now (a raised severity floor). Left to the ranking,
            // the one recorded patch would be kept alone and the gem
            // judged as a fix with no patch for its builds.
            let kept: Vec<(&str, &PatchSearchResult)> = match (&fix, recorded_fix.as_deref()) {
                (None, Some(recorded_fix)) => {
                    let of_fix = |purl: &str| {
                        let offered = offers.unfiltered.get(purl).into_iter().flatten();
                        offered.into_iter().find(|offer| {
                            usable(&offer.uuid, references)
                                && family_of(&offer.uuid, references) == recorded_fix
                        })
                    };
                    let found: Vec<(&str, &PatchSearchResult)> = builds
                        .iter()
                        .filter_map(|(purl, _)| Some((*purl, of_fix(purl)?)))
                        .collect();
                    match found.len() == builds.len() && covered.len() == named {
                        true => found,
                        false => Vec::new(),
                    }
                }
                _ => Vec::new(),
            };
            // A build's row is already in place when what the run takes
            // for it is of the recorded fix, and a move to another fix
            // otherwise, whether or not a fix was settled above.
            for (purl, patches) in &builds {
                let member = fix
                    .and_then(|fix| {
                        let member = patches.iter().find(|(_, family)| *family == fix)?;
                        Some(member.0)
                    })
                    .or_else(|| {
                        let kept = kept.iter().find(|(kept, _)| kept == purl)?;
                        Some(kept.1)
                    });
                if let Some(member) = member {
                    chosen.push((purl.to_string(), member.clone()));
                }
                let taken = member.or_else(|| offers.selected.get(*purl));
                let (Some(taken), Some(recorded_fix)) = (taken, recorded_fix.as_deref()) else {
                    continue;
                };
                let class = match family_of(&taken.uuid, references) == recorded_fix {
                    true => Recorded::Same,
                    false => Recorded::Superseded {
                        old_uuid: patches
                            .iter()
                            .find(|(_, family)| *family == recorded_fix)
                            .map_or_else(|| pinned[0].clone(), |(offer, _)| offer.uuid.clone()),
                    },
                };
                classes.insert(purl.to_string(), class);
            }
            // The fix's source patch, for a lock that does not name the
            // ruby gem: its registry is the gem's source. Its row is
            // judged like a build's: the lock may name the registry of a
            // build's own patch (where the source patch was not available
            // when the gem was moved), and the source patch of that same
            // fix is then no newer patch for the project.
            if !locked.ruby {
                for (_, purl) in purls.iter().filter(|(platform, _)| platform.is_none()) {
                    let source = match (fix, kept.is_empty()) {
                        (Some(fix), _) => {
                            let mut admitted = Self::admitted(offers, purl).into_iter();
                            admitted.find(|offer| offer.uuid == fix)
                        }
                        // The kept fix's source patch, refused or not.
                        (None, false) => {
                            let mut offered = offers.unfiltered.get(*purl).into_iter().flatten();
                            offered
                                .find(|offer| Some(offer.uuid.as_str()) == recorded_fix.as_deref())
                        }
                        (None, true) => None,
                    };
                    if let Some(source) = source {
                        chosen.push((purl.to_string(), source.clone()));
                    } else if fix.is_some() || !kept.is_empty() {
                        unrelated_sources.push(purl.to_string());
                        continue;
                    }
                    let taken = source.or_else(|| offers.selected.get(*purl));
                    let (Some(taken), Some(recorded_fix)) = (taken, recorded_fix.as_deref()) else {
                        continue;
                    };
                    let class = match family_of(&taken.uuid, references) == recorded_fix {
                        true => Recorded::Same,
                        false => Recorded::Superseded {
                            old_uuid: pinned[0].clone(),
                        },
                    };
                    classes.insert(purl.to_string(), class);
                }
            }
        }
        for purl in unrelated_sources.into_iter().chain(left) {
            offers.selected.remove(&purl);
        }
        offers.selected.extend(chosen);
        classes
    }
}

use crate::api::ranking::sort_by_purl;

/// A build Bundler takes from one hosted gem source.
pub struct HostedGemBuild {
    token: String,
    platform: Option<String>,
    pin: Option<String>,
}

/// Read the exact specs served by the discovered remote. Pure Ruby locks
/// still identify their one patch directly.
pub fn hosted_platform_builds(
    text: &str,
    purl: &str,
    remote: &str,
) -> Result<Vec<HostedGemBuild>, String> {
    let ((name, version), _) = gem_of(purl).ok_or("invalid gem coordinates")?;
    let lock = crate::formats::gem::GemfileLock::parse(text);
    let mut builds = BTreeMap::new();
    for section in lock.gem_sections().filter(|s| {
        s.remote_bases()
            .any(|r| crate::formats::gem::same_remote(r, remote))
    }) {
        for spec in section
            .specs
            .iter()
            .filter_map(|line| line.parsed)
            .filter(|s| s.name == name && s.version == version)
        {
            let token = spec
                .platform
                .map_or_else(|| version.clone(), |p| format!("{version}-{p}"));
            let pin = lock.checksum(&name, &token).map(str::to_owned);
            builds.insert(
                token.clone(),
                HostedGemBuild {
                    token,
                    platform: spec.platform.map(str::to_owned),
                    pin,
                },
            );
        }
    }
    if builds.is_empty() {
        return Err("the hosted source no longer lists the locked gem".into());
    }
    if builds.values().all(|b| b.platform.is_none()) {
        return Ok(Vec::new());
    }
    if lock.has_checksums() && builds.values().any(|b| b.pin.is_none()) {
        return Err("a locked platform gem has no unique checksum".into());
    }
    Ok(builds.into_values().collect())
}

/// Whether two gem platforms (`None`: ruby) are one. RubyGems spells the
/// glibc Linux platform with and without `-gnu`.
fn same_platform(a: &Option<String>, b: &Option<String>) -> bool {
    let plain = |p: &Option<String>| {
        p.as_deref()
            .map(|p| p.to_ascii_lowercase().trim_end_matches("-gnu").to_string())
    };
    plain(a) == plain(b)
}

/// The granted patch of the wired fix for one locked build: the patch of
/// `wired`'s family that is for the build's platform and whose gem has the
/// sha256 `digest`, which the fix's registry lists for the build.
///
/// `searched` is the platform of each patch the search offers for the gem,
/// by uuid. A patch's purl there states its platform; the purl of its
/// package reference may name the gem alone (`pkg:gem/nokogiri@1.19.3` for
/// the patch of `?platform=x86_64-linux-gnu`), so it places only a patch
/// the search does not list. Such a patch that was built from another
/// (`rebuiltFromUuid`) and whose reference names the gem alone is a
/// platform gem's with no platform stated anywhere: it matches no build.
/// A reference that contradicts the search (another gem, or a `platform`
/// qualifier naming another platform) matches none either.
fn locked_build_patch<'r>(
    build: &HostedGemBuild,
    digest: &str,
    gem: &(String, String),
    wired: &str,
    refs: &'r HashMap<String, PackageVendorResult>,
    searched: &HashMap<&str, Option<String>>,
) -> Result<&'r str, String> {
    let platform_of = |uuid: &str, reference: &PackageVendorResult| {
        // What the reference itself says: the gem, and a platform when its
        // purl carries the qualifier.
        let stated = reference.purl.as_deref().and_then(gem_of);
        let qualifier = reference
            .purl
            .as_deref()
            .and_then(|purl| crate::utils::purl::purl_qualifier(purl, "platform"));
        let built = reference
            .rebuilt_from_uuid
            .as_deref()
            .is_some_and(|source| !source.is_empty());
        match (searched.get(uuid), stated) {
            // A reference that names another gem, or another platform than
            // the search does, is no patch of this build.
            (Some(_), Some((named, _))) if named != *gem => None,
            (Some(listed), Some((_, platform)))
                if qualifier.is_some() && !same_platform(&platform, listed) =>
            {
                None
            }
            (Some(listed), _) => Some(listed.clone()),
            (None, Some((named, _))) if named != *gem => None,
            // A platform gem's patch whose reference names the gem alone:
            // nothing says which platform it is for.
            (None, Some((_, None))) if built && qualifier.is_none() => None,
            (None, Some((_, platform))) => Some(platform),
            (None, None) => None,
        }
    };
    let mut matches = refs.iter().filter(|(uuid, r)| {
        usable(uuid, refs)
            && family_of(uuid, refs) == family_of(wired, refs)
            && platform_of(uuid, r)
                .is_some_and(|platform| same_platform(&platform, &build.platform))
            && r.registry_override
                .as_ref()
                .and_then(|o| o.identifiers.gem_checksum_sha256.as_deref())
                == Some(digest)
    });
    let (uuid, _) = matches
        .next()
        .ok_or_else(|| format!("no granted patch matches {}", build.token))?;
    if matches.next().is_some() {
        return Err(format!("ambiguous patches for {}", build.token));
    }
    Ok(uuid)
}

/// Resolve every locked build to a granted patch of the wired family whose
/// digest matches both its registry and any checksum in the lock.
pub async fn hosted_build_records(
    client: &crate::api::client::ApiClient,
    purl: &str,
    wired: &str,
    remote: &str,
    builds: &[HostedGemBuild],
) -> Result<Vec<(String, Option<String>)>, String> {
    let (gem, _) = gem_of(purl).ok_or("invalid gem coordinates")?;
    let found = client
        .search_patches_by_package(crate::utils::purl::strip_purl_qualifiers(purl))
        .await
        .map_err(|_| "gem patch search failed")?;
    let searched: HashMap<&str, Option<String>> = found
        .patches
        .iter()
        .filter_map(|p| Some((p.uuid.as_str(), gem_of(&p.purl)?)))
        .filter(|(_, (named, _))| *named == gem)
        .map(|(uuid, (_, platform))| (uuid, platform))
        .collect();
    let mut uuids: Vec<String> = searched.keys().map(|uuid| (*uuid).to_owned()).collect();
    uuids.push(wired.to_owned());
    uuids.sort();
    uuids.dedup();
    let refs = client
        .fetch_registry_references(&uuids)
        .await
        .map_err(|_| "gem patch references unavailable")?;
    if !usable(wired, &refs) {
        return Err("the wired registry grant is unavailable".into());
    }
    let url = crate::patch::redirect::gem_index_info_url(remote, &gem.0);
    let index = super::gem_index::fetch_gem_index(client, &url).await?;
    builds
        .iter()
        .map(|b| {
            let digest = crate::patch::redirect::upstream::compact_index_checksum(&index, &b.token)
                .ok_or_else(|| format!("missing registry checksum for {}", b.token))?;
            if b.pin.as_ref().is_some_and(|pin| pin != &digest) {
                return Err(format!(
                    "the lock and registry checksums differ for {}",
                    b.token
                ));
            }
            let uuid = locked_build_patch(b, &digest, &gem, wired, &refs, &searched)?;
            Ok((uuid.to_owned(), b.pin.clone()))
        })
        .collect()
}

/// The other patches of the fix that the gem patch `uuid` (found under
/// `purl`) belongs to, for the builds of the gem that the Bundler lock of
/// `view`'s project names: empty unless the lock names the gem as platform
/// builds.
///
/// Each platform gem of a fix has a patch of its own, with its own uuid,
/// built from the patch of the ruby gem (the fix's source, whose registry
/// and vendored directory every build shares), and Bundler takes a gem
/// from one source. So a run that names one patch of such a gem (`get
/// <uuid>`, the eject of a hosted pin) needs the fix's patch of every
/// locked build, and its source patch. The fix of a patch is what its
/// package reference states (`rebuiltFromUuid`, else the patch itself):
/// this costs one search and one reference request, and nothing for any
/// other patch. `free_only`: the run can take free patches alone (it goes
/// through the public proxy). When either lookup fails the answer is
/// empty, and the run says which locked builds it has no patch for.
pub async fn fix_siblings(
    view: &ProjectView<'_>,
    api_client: &crate::api::client::ApiClient,
    free_only: bool,
    purl: &str,
    uuid: &str,
) -> Vec<PatchSearchResult> {
    let lock = GemLock::read(view, std::iter::once(purl)).await;
    fix_siblings_in(&lock, api_client, free_only, purl, uuid).await
}

/// [`fix_siblings`] against a lock already read (for `purl` among others):
/// a run that asks for several gems reads the lock once.
pub async fn fix_siblings_in(
    lock: &GemLock,
    api_client: &crate::api::client::ApiClient,
    free_only: bool,
    purl: &str,
    uuid: &str,
) -> Vec<PatchSearchResult> {
    if lock.platforms_of(purl).is_empty() {
        return Vec::new();
    }
    let package = crate::utils::purl::strip_purl_qualifiers(purl);
    let Ok(found) = api_client.search_patches_by_package(package).await else {
        return Vec::new();
    };
    // The patches of the builds the lock names (the ruby gem's included),
    // which this run may take.
    let mut others: Vec<PatchSearchResult> = lock
        .narrow_selected(found.patches)
        .into_iter()
        .filter(|other| other.uuid != uuid)
        .filter(|other| !(other.tier == "paid" && free_only))
        .collect();
    if others.is_empty() {
        return others;
    }
    let uuids: Vec<String> = std::iter::once(uuid.to_string())
        .chain(others.iter().map(|other| other.uuid.clone()))
        .collect();
    let Ok(references) = api_client.fetch_registry_references(&uuids).await else {
        return Vec::new();
    };
    let fix = family_of(uuid, &references).to_string();
    let asked_platform = GemLock::platform_of(purl);
    others.retain(|other| {
        family_of(&other.uuid, &references) == fix
            && GemLock::platform_of(&other.purl) != asked_platform
    });
    sort_by_purl(&mut others);
    others
}

/// `selected` (one patch per purl, among `candidates`, every one of which
/// the run may take), settled for the gems the Bundler lock of `view`'s
/// project names as platform builds: patches of platform gems the lock
/// does not name leave it, and every locked build of a gem takes its patch
/// from one fix ([`GemLock::choose`]: the fix the ruby gem's ranking puts
/// first among those with a patch for every locked build). `scan` settles
/// its selection the same way; this is for a run that names its packages
/// (`get` in hosted and vendored mode). One reference request, and none
/// for a project with no such gem. When it fails, those gems leave the
/// selection ([`GemLock::unsettle`]) and the second value is what to say
/// ([`GEM_FIX_UNSETTLED`]).
pub async fn settle(
    view: &ProjectView<'_>,
    api_client: &crate::api::client::ApiClient,
    candidates: &[PatchSearchResult],
    selected: Vec<PatchSearchResult>,
) -> (Vec<PatchSearchResult>, Option<String>) {
    let lock = GemLock::read(view, candidates.iter().map(|patch| patch.purl.as_str())).await;
    if lock.is_empty() {
        return (selected, None);
    }
    let mut offers = crate::rollout::stage::offers_from_results(candidates, true);
    offers.selected = selected
        .iter()
        .map(|patch| (patch.purl.clone(), patch.clone()))
        .collect();
    lock.narrow(&mut offers);
    let uuids = lock.reference_uuids(&offers, &RecordedIndex::default());
    let mut unsettled = None;
    if !uuids.is_empty() {
        match api_client.fetch_registry_references(&uuids).await {
            Ok(references) => {
                lock.choose(&mut offers, &references, &RecordedIndex::default());
            }
            Err(error) => {
                let left = lock.unsettle(&mut offers);
                if !left.is_empty() {
                    unsettled = Some(unsettled_detail(&left, &error.to_string()));
                }
            }
        }
    }
    let mut settled: Vec<PatchSearchResult> = offers.selected.into_values().collect();
    sort_by_purl(&mut settled);
    (settled, unsettled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::types::VulnerabilityResponse;
    use crate::rollout::stage::offers_from_results;
    use crate::vendor::lock_inventory::MemoryProject;

    const SRC_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
    const A_LINUX: &str = "aaaaaaaa-0000-4000-8000-000000000002";
    const A_DARWIN: &str = "aaaaaaaa-0000-4000-8000-000000000003";
    const SRC_B: &str = "bbbbbbbb-0000-4000-8000-000000000001";
    const B_LINUX: &str = "bbbbbbbb-0000-4000-8000-000000000002";
    const B_DARWIN: &str = "bbbbbbbb-0000-4000-8000-000000000003";
    const JAVA: &str = "cccccccc-0000-4000-8000-000000000001";

    const RUBY: &str = "pkg:gem/nokogiri@1.19.3?platform=ruby";
    const LINUX: &str = "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux-gnu";
    const DARWIN: &str = "pkg:gem/nokogiri@1.19.3?platform=arm64-darwin";

    fn patch(uuid: &str, purl: &str, published: &str, advisories: &[&str]) -> PatchSearchResult {
        PatchSearchResult {
            uuid: uuid.to_string(),
            purl: purl.to_string(),
            published_at: published.to_string(),
            description: String::new(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
            vulnerabilities: advisories
                .iter()
                .map(|id| {
                    (
                        id.to_string(),
                        VulnerabilityResponse {
                            cves: Vec::new(),
                            summary: String::new(),
                            severity: "high".to_string(),
                            description: String::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn reference(status: &str, source: Option<&str>) -> PackageVendorResult {
        serde_json::from_value(serde_json::json!({
            "status": status,
            "rebuiltFromUuid": source,
        }))
        .unwrap()
    }

    fn granted(pairs: &[(&str, Option<&str>)]) -> HashMap<String, PackageVendorResult> {
        pairs
            .iter()
            .map(|(uuid, source)| (uuid.to_string(), reference("granted", *source)))
            .collect()
    }

    async fn lock_of(specs: &[&str], offers: &Offers) -> GemLock {
        let mut project = MemoryProject::new();
        project.insert_text(
            "Gemfile",
            "source \"https://rubygems.org\"\ngem \"nokogiri\"\n",
        );
        let specs: String = specs.iter().map(|s| format!("    {s}\n")).collect();
        project.insert_text(
            "Gemfile.lock",
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\nPLATFORMS\n  ruby\n\n\
                 DEPENDENCIES\n  nokogiri\n\nBUNDLED WITH\n   2.5.23\n"
            ),
        );
        GemLock::read(
            &ProjectView::Memory(&project),
            offers.unfiltered.keys().map(String::as_str),
        )
        .await
    }

    const PLATFORM_ONLY: [&str; 2] = [
        "nokogiri (1.19.3-arm64-darwin)",
        "nokogiri (1.19.3-x86_64-linux-gnu)",
    ];

    fn fix_a() -> Vec<PatchSearchResult> {
        vec![
            patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
            patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            patch(A_DARWIN, DARWIN, "2026-01-02T00:00:00Z", &["GHSA-a"]),
        ]
    }

    fn fix_b() -> Vec<PatchSearchResult> {
        vec![
            patch(SRC_B, RUBY, "2025-01-01T00:00:00Z", &["GHSA-a"]),
            patch(B_LINUX, LINUX, "2025-01-02T00:00:00Z", &["GHSA-a"]),
            patch(B_DARWIN, DARWIN, "2025-01-02T00:00:00Z", &["GHSA-a"]),
        ]
    }

    fn both_fixes() -> HashMap<String, PackageVendorResult> {
        granted(&[
            (A_LINUX, Some(SRC_A)),
            (A_DARWIN, Some(SRC_A)),
            (B_LINUX, Some(SRC_B)),
            (B_DARWIN, Some(SRC_B)),
        ])
    }

    fn uuids_of(offers: &Offers) -> Vec<&str> {
        offers.selected.values().map(|p| p.uuid.as_str()).collect()
    }

    /// A policy filter holds for a fix as a whole. A fix whose patches the
    /// filter does not admit (below the severity floor, withheld) is never
    /// taken: a gem the filter leaves out stays out, with no reference
    /// asked for, and beside an admitted fix only that one is taken, even
    /// where the refused one ranks first. Among admitted fixes the filter's
    /// own winner goes first.
    #[tokio::test]
    async fn a_fix_the_policy_does_not_admit_is_never_taken() {
        let refuse = |offers: &mut Offers, patches: &[PatchSearchResult]| {
            for patch in patches {
                offers
                    .refused
                    .insert((patch.purl.clone(), patch.uuid.clone()));
            }
        };
        // The one fix is below the floor: the policy selected nothing.
        let mut offers = offers_from_results(&fix_a(), true);
        offers.selected.clear();
        refuse(&mut offers, &fix_a());
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        assert!(lock
            .reference_uuids(&offers, &RecordedIndex::default())
            .is_empty());
        let classes = lock.choose(&mut offers, &both_fixes(), &RecordedIndex::default());
        assert!(offers.selected.is_empty(), "{:?}", uuids_of(&offers));
        assert!(classes.is_empty());

        // Fix A ranks first and is refused; fix B is admitted and selected.
        let all: Vec<PatchSearchResult> = fix_a().into_iter().chain(fix_b()).collect();
        let mut offers = offers_from_results(&all, true);
        offers.selected = fix_b()
            .into_iter()
            .map(|patch| (patch.purl.clone(), patch))
            .collect();
        refuse(&mut offers, &fix_a());
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        assert_eq!(
            lock.reference_uuids(&offers, &RecordedIndex::default()),
            [B_LINUX, B_DARWIN]
        );
        lock.choose(&mut offers, &both_fixes(), &RecordedIndex::default());
        let mut taken = uuids_of(&offers);
        taken.sort_unstable();
        assert_eq!(taken, [SRC_B, B_LINUX, B_DARWIN]);

        // Both admitted, and the filter prefers B (its winner per purl):
        // B is taken, though A ranks first.
        let mut offers = offers_from_results(&all, true);
        offers.selected = fix_b()
            .into_iter()
            .map(|patch| (patch.purl.clone(), patch))
            .collect();
        lock.choose(&mut offers, &both_fixes(), &RecordedIndex::default());
        let mut taken = uuids_of(&offers);
        taken.sort_unstable();
        assert_eq!(taken, [SRC_B, B_LINUX, B_DARWIN]);
    }

    /// The fix the project is on is read from the recorded patch itself,
    /// so it is known when that patch is no longer on offer. The lock took
    /// the gem from the registry of fix A's darwin patch; darwin has left
    /// the lock since, and a tying fix B ranks first for what is left. The
    /// recorded patch is asked about with the offers, the project stays on
    /// fix A, and the build's row is in place.
    #[tokio::test]
    async fn the_recorded_fix_is_known_when_its_patch_is_no_longer_offered() {
        // Fix B ties with fix A and leads on the paid tier, which ranks a
        // patch first and never makes it a newer one.
        let tying_b = [
            patch(SRC_B, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
            patch(B_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
        ]
        .map(|mut patch| {
            patch.tier = "paid".to_string();
            patch
        });
        let all: Vec<PatchSearchResult> = fix_a().into_iter().chain(tying_b).collect();
        let mut offers = offers_from_results(&all, true);
        let lock = lock_of(&["nokogiri (1.19.3-x86_64-linux-gnu)"], &offers).await;
        lock.narrow(&mut offers);
        assert!(
            !offers.unfiltered.contains_key(DARWIN),
            "darwin left the lock"
        );
        assert_eq!(
            offers.selected[LINUX].uuid, B_LINUX,
            "premise: B ranks first"
        );
        let on_darwin = RecordedIndex::new(
            None,
            &[("pkg:gem/nokogiri@1.19.3".to_string(), A_DARWIN.to_string())],
        );
        let asked = lock.reference_uuids(&offers, &on_darwin);
        assert!(asked.contains(&A_DARWIN.to_string()), "{asked:?}");
        let classes = lock.choose(&mut offers, &both_fixes(), &on_darwin);
        assert_eq!(
            offers.selected[LINUX].uuid, A_LINUX,
            "the project stays on fix A"
        );
        assert_eq!(offers.selected[RUBY].uuid, SRC_A);
        assert_eq!(classes.get(LINUX), Some(&Recorded::Same));
        assert_eq!(classes.get(RUBY), Some(&Recorded::Same));
    }

    /// A recorded package keeps its patch where no filter admits another:
    /// the fix a gem is on is kept whole. With the severity floor raised
    /// above it, the policy keeps the one recorded patch selected and
    /// refuses the patches of the builds; left alone, that one patch would
    /// be judged as a fix with no patch for the locked builds on every
    /// scan. The builds' patches of the recorded fix stay with it.
    #[tokio::test]
    async fn a_recorded_fix_is_kept_whole_under_a_raised_floor() {
        let mut offers = offers_from_results(&fix_a(), true);
        for patch in fix_a() {
            offers.refused.insert((patch.purl, patch.uuid));
        }
        // What the policy leaves: the recorded patch, by itself.
        offers.selected.retain(|purl, _| purl == RUBY);
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let on_a = RecordedIndex::new(
            None,
            &[("pkg:gem/nokogiri@1.19.3".to_string(), SRC_A.to_string())],
        );
        let asked = lock.reference_uuids(&offers, &on_a);
        assert!(
            asked.contains(&A_LINUX.to_string()) && asked.contains(&A_DARWIN.to_string()),
            "{asked:?}"
        );
        let classes = lock.choose(&mut offers, &both_fixes(), &on_a);
        let mut taken = uuids_of(&offers);
        taken.sort_unstable();
        assert_eq!(taken, [SRC_A, A_LINUX, A_DARWIN]);
        assert!(classes.values().all(|class| *class == Recorded::Same));
        assert_eq!(classes.len(), 3);

        // Nothing recorded: the filter holds, and the gem stays out.
        let mut offers = offers_from_results(&fix_a(), true);
        for patch in fix_a() {
            offers.refused.insert((patch.purl, patch.uuid));
        }
        offers.selected.clear();
        lock.choose(&mut offers, &both_fixes(), &RecordedIndex::default());
        assert!(offers.selected.is_empty());
    }

    /// A run that cannot read which fix the patches belong to settles
    /// nothing, and writes from no half decision: the gem's patches leave
    /// the selection (the ranking alone could take one build's patch from
    /// each fix), other packages stay, and the gem is named.
    #[tokio::test]
    async fn an_unsettled_gem_leaves_the_selection() {
        let other = "pkg:gem/rack@3.1.8";
        let mut all: Vec<PatchSearchResult> = fix_a().into_iter().chain(fix_b()).collect();
        all.push(patch(JAVA, other, "2026-01-01T00:00:00Z", &["GHSA-r"]));
        let mut offers = offers_from_results(&all, true);
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let left = lock.unsettle(&mut offers);
        assert_eq!(left, ["nokogiri 1.19.3"]);
        let kept: Vec<&str> = offers.selected.keys().map(String::as_str).collect();
        assert_eq!(kept, [other]);
        assert_eq!(
            unsettled_detail(&left, "timed out"),
            "could not read which fix the platform patches of nokogiri 1.19.3 belong to (timed \
             out); a gem locked as platform builds takes every build from one fix, so it is \
             left as it is by this run. Run it again"
        );
        // Nothing selected for the gem: nothing to say.
        assert!(lock.unsettle(&mut offers).is_empty());
    }

    /// A build's row is in place only when what the run takes for it is of
    /// the fix the project records. A project on fix A whose platform
    /// patches are no longer on offer, beside a fix B that covers every
    /// locked build, is being moved: every row says so, and names A.
    #[tokio::test]
    async fn a_move_to_another_fix_is_classified_as_a_move() {
        let base = "pkg:gem/nokogiri@1.19.3".to_string();
        let on_a = RecordedIndex::new(None, &[(base.clone(), SRC_A.to_string())]);
        let moved = Recorded::Superseded {
            old_uuid: SRC_A.to_string(),
        };
        let mut offers = offers_from_results(&fix_b(), true);
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &both_fixes(), &on_a);
        assert_eq!(classes.get(LINUX), Some(&moved));
        assert_eq!(classes.get(DARWIN), Some(&moved));

        // On fix B already: in place.
        let on_b = RecordedIndex::new(None, &[(base.clone(), SRC_B.to_string())]);
        let mut offers = offers_from_results(&fix_b(), true);
        let classes = lock.choose(&mut offers, &both_fixes(), &on_b);
        assert_eq!(classes.get(LINUX), Some(&Recorded::Same));
        assert_eq!(classes.get(DARWIN), Some(&Recorded::Same));

        // On a build's own registry of fix B (its source was not available
        // when the gem was moved): in place too.
        let on_member = RecordedIndex::new(None, &[(base, B_DARWIN.to_string())]);
        let mut offers = offers_from_results(&fix_b(), true);
        let classes = lock.choose(&mut offers, &both_fixes(), &on_member);
        assert_eq!(classes.get(LINUX), Some(&Recorded::Same));
        // The fix's source patch, which lends nothing there and pins
        // nothing, is no newer patch for the project either.
        assert_eq!(classes.get(RUBY), Some(&Recorded::Same));

        // No fix covers every locked build: what the ranking takes for a
        // build is still judged by its fix.
        let partial: Vec<PatchSearchResult> = fix_b().into_iter().take(2).collect();
        let mut offers = offers_from_results(&partial, true);
        let classes = lock.choose(&mut offers, &both_fixes(), &on_a);
        assert_eq!(classes.get(LINUX), Some(&moved));
        assert_eq!(classes.get(DARWIN), None);
    }

    /// `fix` as a paid one.
    fn paid(fix: Vec<PatchSearchResult>) -> Vec<PatchSearchResult> {
        let paid = |mut patch: PatchSearchResult| {
            patch.tier = "paid".to_string();
            patch
        };
        fix.into_iter().map(paid).collect()
    }

    /// What a caller without paid access is offered when `paid_fix` is
    /// paid and `free_fix` free: the free fix to take, the paid one listed.
    fn offers_without_paid_access(
        paid_fix: Vec<PatchSearchResult>,
        free_fix: Vec<PatchSearchResult>,
    ) -> Offers {
        let listed: Vec<PatchSearchResult> = paid(paid_fix).into_iter().chain(free_fix).collect();
        offers_from_results(&listed, false)
    }

    /// The references such a caller is answered: the free fix B granted,
    /// the paid fix A refused, with or without the patch each was built
    /// from.
    fn fix_a_refused(names_source: bool) -> HashMap<String, PackageVendorResult> {
        let source = names_source.then_some(SRC_A);
        let mut references = granted(&[(B_LINUX, Some(SRC_B)), (B_DARWIN, Some(SRC_B))]);
        references.insert(SRC_A.to_string(), reference("forbidden", None));
        references.insert(A_LINUX.to_string(), reference("forbidden", source));
        references.insert(A_DARWIN.to_string(), reference("forbidden", source));
        references
    }

    fn kept(uuid: &str) -> Recorded {
        Recorded::Kept {
            uuid: uuid.to_string(),
        }
    }

    /// A recorded fix the lookup still lists and the caller's tier cannot
    /// download is no fix the lookup dropped. A free fix that does not
    /// supersede it (fix B is older than fix A, for the same advisory)
    /// leaves the gem on it: each row keeps the recorded fix's patch, which
    /// the run cannot fetch.
    #[tokio::test]
    async fn a_recorded_fix_the_caller_cannot_download_is_kept() {
        let base = "pkg:gem/nokogiri@1.19.3".to_string();
        let on_a = RecordedIndex::new(None, &[(base.clone(), SRC_A.to_string())]);
        let mut offers = offers_without_paid_access(fix_a(), fix_b());
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);

        // The listed patches of the locked builds are asked about with
        // the offers: a refused reference may still name its fix.
        let asked = lock.reference_uuids(&offers, &on_a);
        for uuid in [SRC_A, A_LINUX, A_DARWIN, B_LINUX, B_DARWIN] {
            assert!(asked.iter().any(|a| a == uuid), "{uuid} in {asked:?}");
        }

        let classes = lock.choose(&mut offers, &fix_a_refused(true), &on_a);
        assert_eq!(classes.get(RUBY), Some(&kept(SRC_A)));
        assert_eq!(classes.get(LINUX), Some(&kept(A_LINUX)));
        assert_eq!(classes.get(DARWIN), Some(&kept(A_DARWIN)));
        let rows = crate::rollout::stage::classify_with(&offers, &on_a, Some(&classes), "");
        let writers: Vec<&str> = rows.iter().map(|row| row.writer.uuid.as_str()).collect();
        assert_eq!(writers, [A_DARWIN, SRC_A, A_LINUX]);
        assert!(rows.iter().all(|row| !offers.downloads(&row.writer)));

        // A refused reference that names no source: the recorded patch
        // itself is listed, and that settles the gem. The builds' rows
        // have no patch known to be of that fix, and leave the selection.
        let mut offers = offers_without_paid_access(fix_a(), fix_b());
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &fix_a_refused(false), &on_a);
        assert_eq!(classes.get(RUBY), Some(&kept(SRC_A)));
        assert_eq!(classes.len(), 1, "{classes:?}");
        assert_eq!(uuids_of(&offers), [SRC_B]);

        // The same for a project on a build's own registry of the fix.
        let on_member = RecordedIndex::new(None, &[(base, A_DARWIN.to_string())]);
        let mut offers = offers_without_paid_access(fix_a(), fix_b());
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &fix_a_refused(false), &on_member);
        assert_eq!(classes.get(DARWIN), Some(&kept(A_DARWIN)));
        assert_eq!(classes.len(), 1, "{classes:?}");
        assert_eq!(uuids_of(&offers), [B_DARWIN]);
    }

    /// The two fixes are compared by their patches of one gem. A free fix
    /// with no patch of the ruby gem on offer, whose builds were published
    /// after the recorded fix's source and before its builds, does not
    /// supersede it: a build's date is not set against a source's.
    #[tokio::test]
    async fn a_free_fix_is_compared_with_the_recorded_one_build_for_build() {
        let base = "pkg:gem/nokogiri@1.19.3".to_string();
        let on_a = RecordedIndex::new(None, &[(base, SRC_A.to_string())]);
        let between = "2026-01-01T12:00:00Z";
        let builds_of_b = || {
            vec![
                patch(B_LINUX, LINUX, between, &["GHSA-a"]),
                patch(B_DARWIN, DARWIN, between, &["GHSA-a"]),
            ]
        };
        let mut offers = offers_without_paid_access(fix_a(), builds_of_b());
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &fix_a_refused(true), &on_a);
        assert_eq!(classes.get(LINUX), Some(&kept(A_LINUX)));
        assert_eq!(classes.get(DARWIN), Some(&kept(A_DARWIN)));

        // With no gem to compare the two fixes by (the refused references
        // name no source, so only the recorded source patch is known),
        // nothing is known to supersede the recorded fix: the gem stays.
        let mut offers = offers_without_paid_access(fix_a(), builds_of_b());
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &fix_a_refused(false), &on_a);
        assert!(classes.is_empty(), "{classes:?}");
        assert!(offers.selected.is_empty(), "{:?}", uuids_of(&offers));
    }

    /// Such a fix still gives way to a free fix that supersedes it (fix A
    /// is newer than fix B), and to any free fix once the selection filter
    /// withholds it.
    #[tokio::test]
    async fn a_recorded_fix_the_caller_cannot_download_gives_way_to_a_better_one() {
        let base = "pkg:gem/nokogiri@1.19.3".to_string();
        let on_b = RecordedIndex::new(None, &[(base.clone(), SRC_B.to_string())]);
        let mut references = granted(&[(A_LINUX, Some(SRC_A)), (A_DARWIN, Some(SRC_A))]);
        for uuid in [SRC_B, B_LINUX, B_DARWIN] {
            references.insert(uuid.to_string(), reference("forbidden", None));
        }
        let moved = Recorded::Superseded {
            old_uuid: SRC_B.to_string(),
        };
        let mut offers = offers_without_paid_access(fix_b(), fix_a());
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let classes = lock.choose(&mut offers, &references, &on_b);
        assert_eq!(classes.get(LINUX), Some(&moved));
        assert_eq!(classes.get(DARWIN), Some(&moved));
        assert_eq!(uuids_of(&offers), [A_DARWIN, SRC_A, A_LINUX]);

        // Withheld: nothing the recorded fix fixes needs a fix.
        let on_a = RecordedIndex::new(None, &[(base, SRC_A.to_string())]);
        let moved = Recorded::Superseded {
            old_uuid: SRC_A.to_string(),
        };
        let mut offers = offers_without_paid_access(fix_a(), fix_b());
        lock.narrow(&mut offers);
        offers
            .withheld
            .insert((RUBY.to_string(), SRC_A.to_string()));
        let classes = lock.choose(&mut offers, &fix_a_refused(true), &on_a);
        assert_eq!(classes.get(LINUX), Some(&moved));
        assert_eq!(classes.get(DARWIN), Some(&moved));
        assert_eq!(uuids_of(&offers), [B_DARWIN, SRC_B, B_LINUX]);
    }

    /// The patches of platform gems the lock does not name leave the
    /// selection; the ruby gem's patch stays, also for a lock of platform
    /// builds alone. A gem version the lock does not name keeps them all.
    #[tokio::test]
    async fn the_selection_is_narrowed_to_the_builds_the_lock_names() {
        let java = "pkg:gem/nokogiri@1.19.3?platform=java";
        let other = "pkg:gem/ffi@1.17.0?platform=java";
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
                patch(JAVA, java, "2026-01-02T00:00:00Z", &["GHSA-a"]),
                patch(JAVA, other, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        let kept: Vec<&str> = offers.selected.keys().map(String::as_str).collect();
        assert_eq!(kept, [other, RUBY, LINUX]);
        assert!(!offers.unfiltered.contains_key(java));

        // A lock of the ruby gem alone: only its patch stays.
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(&["nokogiri (1.19.3)"], &offers).await;
        assert!(
            lock.reference_uuids(&offers, &RecordedIndex::default())
                .is_empty(),
            "no request"
        );
        lock.narrow(&mut offers);
        let kept: Vec<&str> = offers.selected.keys().map(String::as_str).collect();
        assert_eq!(kept, [RUBY]);
        let narrowed = lock.narrow_selected(vec![
            patch(SRC_A, RUBY, "", &[]),
            patch(A_LINUX, LINUX, "", &[]),
        ]);
        assert_eq!(narrowed.len(), 1);
    }

    /// Two fixes that tie on severity and advisory count are ranked by
    /// publication date, patch purl by patch purl, so the newest build of
    /// one platform can be of another fix than the newest of the next. The
    /// fix the ruby-platform selection ranks first is taken for every
    /// build when it has a patch for each.
    #[tokio::test]
    async fn a_tie_between_two_fixes_goes_to_the_one_ranked_first_for_the_ruby_gem() {
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(SRC_B, RUBY, "2026-02-01T00:00:00Z", &["GHSA-b"]),
                // A's linux build was published after B's.
                patch(A_LINUX, LINUX, "2026-03-02T00:00:00Z", &["GHSA-a"]),
                patch(B_LINUX, LINUX, "2026-03-01T00:00:00Z", &["GHSA-b"]),
                patch(A_DARWIN, DARWIN, "2026-03-01T00:00:00Z", &["GHSA-a"]),
                patch(B_DARWIN, DARWIN, "2026-03-02T00:00:00Z", &["GHSA-b"]),
            ],
            true,
        );
        assert_eq!(offers.selected[LINUX].uuid, A_LINUX);
        assert_eq!(offers.selected[DARWIN].uuid, B_DARWIN);
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        lock.narrow(&mut offers);
        assert_eq!(
            lock.reference_uuids(&offers, &RecordedIndex::default()),
            [A_LINUX, A_DARWIN, B_LINUX, B_DARWIN],
            "the ruby gem is not locked: its patches' references are not needed"
        );
        let references = granted(&[
            (A_LINUX, Some(SRC_A)),
            (A_DARWIN, Some(SRC_A)),
            (B_LINUX, Some(SRC_B)),
            (B_DARWIN, Some(SRC_B)),
        ]);
        let classes = lock.choose(&mut offers, &references, &RecordedIndex::default());
        assert!(classes.is_empty(), "nothing recorded: the rows are new");
        assert_eq!(offers.selected[RUBY].uuid, SRC_B);
        assert_eq!(offers.selected[LINUX].uuid, B_LINUX);
        assert_eq!(offers.selected[DARWIN].uuid, B_DARWIN);
    }

    /// A newer fix that has no patch for one locked build yet is not
    /// taken: the fix that covers every build is, and the ruby gem's own
    /// selection (not a locked build here) stays the newer one.
    #[tokio::test]
    async fn a_fix_without_a_patch_for_every_locked_build_is_passed_over() {
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(SRC_B, RUBY, "2026-02-01T00:00:00Z", &["GHSA-a", "GHSA-b"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
                patch(
                    B_LINUX,
                    LINUX,
                    "2026-02-02T00:00:00Z",
                    &["GHSA-a", "GHSA-b"],
                ),
                patch(A_DARWIN, DARWIN, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        let references = granted(&[
            (A_LINUX, Some(SRC_A)),
            (A_DARWIN, Some(SRC_A)),
            (B_LINUX, Some(SRC_B)),
        ]);
        lock.choose(&mut offers, &references, &RecordedIndex::default());
        assert_eq!(offers.selected[LINUX].uuid, A_LINUX);
        assert_eq!(offers.selected[DARWIN].uuid, A_DARWIN);
        assert_eq!(offers.selected[RUBY].uuid, SRC_A, "the chosen fix's source");

        // With no fix for every build, the selection is left as it was.
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(B_LINUX, LINUX, "2026-02-02T00:00:00Z", &["GHSA-b"]),
                patch(A_DARWIN, DARWIN, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let references = granted(&[(B_LINUX, Some(SRC_B)), (A_DARWIN, Some(SRC_A))]);
        let before = offers.selected.clone();
        assert!(lock
            .choose(&mut offers, &references, &RecordedIndex::default())
            .is_empty());
        assert_eq!(
            offers.selected.keys().collect::<Vec<_>>(),
            before.keys().collect::<Vec<_>>()
        );
        assert_eq!(offers.selected[LINUX].uuid, B_LINUX);
    }

    /// A patch whose reference is not granted (still building, withdrawn)
    /// covers no build.
    #[tokio::test]
    async fn a_patch_the_run_cannot_use_covers_no_build() {
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
                patch(A_DARWIN, DARWIN, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        for status in ["pending_build", "withdrawn", "forbidden"] {
            let mut references = granted(&[(A_LINUX, Some(SRC_A))]);
            references.insert(A_DARWIN.to_string(), reference(status, Some(SRC_A)));
            let mut again = offers.clone();
            assert!(lock
                .choose(&mut again, &references, &RecordedIndex::default())
                .is_empty());
            let uuids = |offers: &Offers| -> Vec<String> {
                offers.selected.values().map(|p| p.uuid.clone()).collect()
            };
            assert_eq!(uuids(&again), uuids(&offers), "{status}");
        }
        // And one the response left out.
        let references = granted(&[(A_LINUX, Some(SRC_A))]);
        lock.choose(&mut offers, &references, &RecordedIndex::default());
        assert_eq!(offers.selected[RUBY].uuid, SRC_A);
    }

    /// The project's lock names the registry of one patch for the gem (the
    /// fix's source). A re-scan keeps every build on that fix while no fix
    /// supersedes it, and moves every build together when one does.
    #[tokio::test]
    async fn the_builds_of_a_gem_already_on_a_fix_are_classified_together() {
        let results = [
            patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
            patch(A_LINUX, LINUX, "2026-01-05T00:00:00Z", &["GHSA-a"]),
            patch(A_DARWIN, DARWIN, "2026-01-05T00:00:00Z", &["GHSA-a"]),
        ];
        let references = granted(&[
            (A_LINUX, Some(SRC_A)),
            (A_DARWIN, Some(SRC_A)),
            (B_LINUX, Some(SRC_B)),
            (B_DARWIN, Some(SRC_B)),
        ]);
        let pins = [("pkg:gem/nokogiri@1.19.3".to_string(), SRC_A.to_string())];
        let recorded = RecordedIndex::new(None, &pins);

        let mut offers = offers_from_results(&results, true);
        let lock = lock_of(&PLATFORM_ONLY, &offers).await;
        let classes = lock.choose(&mut offers, &references, &recorded);
        // Both builds, and the source patch that lends its registry.
        assert_eq!(classes.len(), 3);
        assert!(classes.values().all(|class| *class == Recorded::Same));

        // A second fix, as severe, with as many advisories, and older.
        let mut with_b = results.to_vec();
        with_b.extend([
            patch(SRC_B, RUBY, "2025-12-01T00:00:00Z", &["GHSA-b"]),
            patch(B_LINUX, LINUX, "2026-01-09T00:00:00Z", &["GHSA-b"]),
            patch(B_DARWIN, DARWIN, "2026-01-09T00:00:00Z", &["GHSA-b"]),
        ]);
        let mut offers = offers_from_results(&with_b, true);
        assert_eq!(offers.selected[LINUX].uuid, B_LINUX, "the newer build");
        let classes = lock.choose(&mut offers, &references, &recorded);
        assert!(classes.values().all(|class| *class == Recorded::Same));
        assert_eq!(offers.selected[LINUX].uuid, A_LINUX);
        assert_eq!(offers.selected[DARWIN].uuid, A_DARWIN);

        // A fix that fixes more supersedes it for every build at once.
        let mut with_more = results.to_vec();
        with_more.extend([
            patch(SRC_B, RUBY, "2026-02-01T00:00:00Z", &["GHSA-a", "GHSA-b"]),
            patch(
                B_LINUX,
                LINUX,
                "2026-02-02T00:00:00Z",
                &["GHSA-a", "GHSA-b"],
            ),
            patch(
                B_DARWIN,
                DARWIN,
                "2026-02-02T00:00:00Z",
                &["GHSA-a", "GHSA-b"],
            ),
        ]);
        let mut offers = offers_from_results(&with_more, true);
        let classes = lock.choose(&mut offers, &references, &recorded);
        assert_eq!(
            classes[LINUX],
            Recorded::Superseded {
                old_uuid: A_LINUX.to_string()
            }
        );
        assert_eq!(
            classes[DARWIN],
            Recorded::Superseded {
                old_uuid: A_DARWIN.to_string()
            }
        );
        assert_eq!(offers.selected[LINUX].uuid, B_LINUX);
        assert_eq!(offers.selected[RUBY].uuid, SRC_B);
    }

    #[tokio::test]
    async fn a_complete_platform_fix_drops_an_unrelated_ruby_source() {
        let mut offers = offers_from_results(
            &[
                patch(SRC_B, RUBY, "2026-02-01T00:00:00Z", &["GHSA-b"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(&["nokogiri (1.19.3-x86_64-linux-gnu)"], &offers).await;
        let references = granted(&[(SRC_B, None), (A_LINUX, Some(SRC_A))]);
        lock.choose(&mut offers, &references, &RecordedIndex::default());
        assert_eq!(offers.selected[LINUX].uuid, A_LINUX);
        assert!(!offers.selected.contains_key(RUBY));
    }

    /// A lock that names the ruby gem beside the platform builds needs the
    /// fix's source patch too, and asks about the ruby gem's patches.
    #[tokio::test]
    async fn a_lock_with_the_ruby_gem_takes_the_source_patch_as_its_build() {
        let mut offers = offers_from_results(
            &[
                patch(SRC_A, RUBY, "2026-01-01T00:00:00Z", &["GHSA-a"]),
                patch(SRC_B, RUBY, "2026-02-01T00:00:00Z", &["GHSA-b"]),
                patch(A_LINUX, LINUX, "2026-01-02T00:00:00Z", &["GHSA-a"]),
            ],
            true,
        );
        let lock = lock_of(
            &["nokogiri (1.19.3)", "nokogiri (1.19.3-x86_64-linux-gnu)"],
            &offers,
        )
        .await;
        assert_eq!(
            lock.reference_uuids(&offers, &RecordedIndex::default()),
            [SRC_A, A_LINUX, SRC_B]
        );
        let references = granted(&[(SRC_A, None), (SRC_B, None), (A_LINUX, Some(SRC_A))]);
        assert_eq!(offers.selected[RUBY].uuid, SRC_B, "the newer ruby patch");
        lock.choose(&mut offers, &references, &RecordedIndex::default());
        assert_eq!(offers.selected[RUBY].uuid, SRC_A);
        assert_eq!(offers.selected[LINUX].uuid, A_LINUX);
    }

    /// A granted gem reference with `purl` and the sha256 of its gem.
    fn gem_reference(purl: &str, source: Option<&str>, sha256: &str) -> PackageVendorResult {
        serde_json::from_value(serde_json::json!({
            "status": "granted",
            "purl": purl,
            "rebuiltFromUuid": source,
            "registryOverride": {
                "kind": "rubygems-compact-index",
                "indexUrl": "https://patch.example/patch-registry/gem/t/u/",
                "identifiers": {
                    "name": "nokogiri",
                    "version": "1.19.3",
                    "gemChecksumSha256": sha256,
                }
            },
        }))
        .unwrap()
    }

    fn locked_build(platform: Option<&str>) -> HostedGemBuild {
        HostedGemBuild {
            token: match platform {
                Some(platform) => format!("1.19.3-{platform}"),
                None => "1.19.3".to_string(),
            },
            platform: platform.map(str::to_string),
            pin: None,
        }
    }

    /// The references of fix A as the patch service states them: the purl
    /// of every reference names the gem alone, the platform patch's
    /// included. `qualified` gives each its patch's own purl instead.
    fn fix_a_references(qualified: bool) -> HashMap<String, PackageVendorResult> {
        let purl = |own: &str| match qualified {
            true => own.to_string(),
            false => "pkg:gem/nokogiri@1.19.3".to_string(),
        };
        HashMap::from([
            (
                SRC_A.to_string(),
                gem_reference(&purl(RUBY), None, "sha-ruby"),
            ),
            (
                A_LINUX.to_string(),
                gem_reference(&purl(LINUX), Some(SRC_A), "sha-linux"),
            ),
            (
                A_DARWIN.to_string(),
                gem_reference(&purl(DARWIN), Some(SRC_A), "sha-darwin"),
            ),
        ])
    }

    fn searched_platforms(found: &[PatchSearchResult]) -> HashMap<&str, Option<String>> {
        found
            .iter()
            .map(|p| (p.uuid.as_str(), gem_of(&p.purl).unwrap().1))
            .collect()
    }

    /// A locked build is matched to the patch of its own platform whether
    /// the package reference names that platform in its purl or leaves it
    /// out: the patch service states the gem alone there, and the search
    /// is what says which platform a patch is for.
    #[test]
    fn a_locked_build_finds_its_patch_when_the_reference_purl_names_no_platform() {
        let gem = ("nokogiri".to_string(), "1.19.3".to_string());
        let found = fix_a();
        let searched = searched_platforms(&found);
        for qualified in [false, true] {
            let refs = fix_a_references(qualified);
            for (platform, digest, uuid) in [
                (Some("x86_64-linux-gnu"), "sha-linux", A_LINUX),
                (Some("arm64-darwin"), "sha-darwin", A_DARWIN),
                (None, "sha-ruby", SRC_A),
            ] {
                assert_eq!(
                    locked_build_patch(
                        &locked_build(platform),
                        digest,
                        &gem,
                        SRC_A,
                        &refs,
                        &searched
                    ),
                    Ok(uuid),
                    "{platform:?}, qualified reference purls: {qualified}"
                );
            }
            // The registry lists another gem for the build than any patch
            // of the fix states: nothing is attested by a guess.
            assert_eq!(
                locked_build_patch(
                    &locked_build(Some("x86_64-linux-gnu")),
                    "sha-darwin",
                    &gem,
                    SRC_A,
                    &refs,
                    &searched
                ),
                Err("no granted patch matches 1.19.3-x86_64-linux-gnu".to_string())
            );
        }
    }

    /// A patch the search does not list (one that is no longer on offer)
    /// is placed by its reference's purl, and a reference that names
    /// another gem is no patch of this one.
    #[test]
    fn a_patch_the_search_does_not_list_is_placed_by_its_reference() {
        let gem = ("nokogiri".to_string(), "1.19.3".to_string());
        let refs = fix_a_references(true);
        let none = HashMap::new();
        assert_eq!(
            locked_build_patch(
                &locked_build(Some("x86_64-linux-gnu")),
                "sha-linux",
                &gem,
                SRC_A,
                &refs,
                &none
            ),
            Ok(A_LINUX)
        );
        let mut other = refs.clone();
        other.insert(
            A_LINUX.to_string(),
            gem_reference(
                "pkg:gem/racc@1.19.3?platform=x86_64-linux-gnu",
                Some(SRC_A),
                "sha-linux",
            ),
        );
        assert!(locked_build_patch(
            &locked_build(Some("x86_64-linux-gnu")),
            "sha-linux",
            &gem,
            SRC_A,
            &other,
            &none
        )
        .is_err());
        // With bare purls and no search, a platform build has no patch
        // that says it is for that platform, and a platform gem's patch
        // is not read as the ruby gem's: nothing states its platform.
        let bare = fix_a_references(false);
        assert!(locked_build_patch(
            &locked_build(Some("x86_64-linux-gnu")),
            "sha-linux",
            &gem,
            SRC_A,
            &bare,
            &none
        )
        .is_err());
        assert_eq!(
            locked_build_patch(&locked_build(None), "sha-linux", &gem, SRC_A, &bare, &none),
            Err("no granted patch matches 1.19.3".to_string())
        );
        // The ruby gem's own patch is placed by its bare reference.
        assert_eq!(
            locked_build_patch(&locked_build(None), "sha-ruby", &gem, SRC_A, &bare, &none),
            Ok(SRC_A)
        );
    }

    /// The lock and the patch's purl may spell the glibc Linux platform
    /// differently (`x86_64-linux` against `x86_64-linux-gnu`), or in
    /// another case: the build still finds its patch, whose bytes the
    /// digest pins.
    #[test]
    fn a_locked_build_finds_its_patch_under_either_glibc_spelling() {
        let gem = ("nokogiri".to_string(), "1.19.3".to_string());
        let none = HashMap::new();
        for (locked, stated) in [
            ("x86_64-linux-gnu", "x86_64-linux"),
            ("x86_64-linux", "x86_64-linux-gnu"),
            ("x86_64-linux-gnu", "X86_64-Linux-GNU"),
        ] {
            let mut refs = fix_a_references(true);
            refs.insert(
                A_LINUX.to_string(),
                gem_reference(
                    &format!("pkg:gem/nokogiri@1.19.3?platform={stated}"),
                    Some(SRC_A),
                    "sha-linux",
                ),
            );
            assert_eq!(
                locked_build_patch(
                    &locked_build(Some(locked)),
                    "sha-linux",
                    &gem,
                    SRC_A,
                    &refs,
                    &none
                ),
                Ok(A_LINUX),
                "{locked} against {stated}"
            );
        }
    }

    /// A reference that contradicts what the search says of its patch is
    /// no patch of the build: one that names another gem, or carries the
    /// `platform` of another build. The two spellings of the glibc Linux
    /// platform are one, and so are `?platform=ruby` and no qualifier.
    #[test]
    fn a_reference_that_contradicts_the_search_matches_no_build() {
        let gem = ("nokogiri".to_string(), "1.19.3".to_string());
        let found = fix_a();
        let searched = searched_platforms(&found);
        let linux = locked_build(Some("x86_64-linux-gnu"));
        let with = |uuid: &str, purl: &str, source: Option<&str>, sha: &str| {
            let mut refs = fix_a_references(true);
            refs.insert(uuid.to_string(), gem_reference(purl, source, sha));
            refs
        };
        let placed = |refs: &HashMap<String, PackageVendorResult>| {
            locked_build_patch(&linux, "sha-linux", &gem, SRC_A, refs, &searched)
                .map(str::to_string)
        };
        for contradicting in [
            "pkg:gem/racc@1.19.3?platform=x86_64-linux-gnu",
            "pkg:gem/nokogiri@1.19.2?platform=x86_64-linux-gnu",
            "pkg:gem/nokogiri@1.19.3?platform=arm64-darwin",
            "pkg:gem/nokogiri@1.19.3?platform=ruby",
        ] {
            let refs = with(A_LINUX, contradicting, Some(SRC_A), "sha-linux");
            assert!(placed(&refs).is_err(), "{contradicting}");
        }
        for agreeing in [
            "pkg:gem/nokogiri@1.19.3",
            "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux",
            "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux-gnu",
        ] {
            let refs = with(A_LINUX, agreeing, Some(SRC_A), "sha-linux");
            assert_eq!(placed(&refs), Ok(A_LINUX.to_string()), "{agreeing}");
        }
        // The ruby gem's patch, named either way.
        for ruby in [
            "pkg:gem/nokogiri@1.19.3",
            "pkg:gem/nokogiri@1.19.3?platform=ruby",
        ] {
            let refs = with(SRC_A, ruby, None, "sha-ruby");
            assert_eq!(
                locked_build_patch(
                    &locked_build(None),
                    "sha-ruby",
                    &gem,
                    SRC_A,
                    &refs,
                    &searched
                ),
                Ok(SRC_A),
                "{ruby}"
            );
        }
    }
}
