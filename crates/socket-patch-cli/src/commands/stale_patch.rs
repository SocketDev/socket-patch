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
//! A record is stale only on evidence: the project's lockfiles or its
//! installed tree hold the same package at another version, and neither
//! holds the record's own. A record for a package the project shows no
//! sign of is not stale; it stays `package_not_installed`.

use std::collections::{BTreeSet, HashMap};

use socket_patch_core::crawlers::Ecosystem;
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
        format!(
            "The patch is for {}, but {} (stale patch); run `{}` to remove it from the manifest",
            self.version,
            self.found(),
            prune_command(common)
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
            format!("{}: {}", normalize_purl(&self.purl), self.detail(common)),
        )
    }
}

/// The command that removes stale records, scoped to the tree `common`
/// names so it can be pasted as printed.
///
/// An apply that `get` or `scan` runs is handed its manifest path made
/// absolute. When that path is the default manifest of `--cwd`, the
/// command leaves the flag out, as the one the user typed did.
pub(crate) fn prune_command(common: &GlobalArgs) -> String {
    use socket_patch_core::constants::DEFAULT_PATCH_MANIFEST_PATH;
    let absolute = |path: std::path::PathBuf| std::path::absolute(&path).unwrap_or(path);
    let is_default = absolute(common.resolved_manifest_path())
        == absolute(common.cwd.join(DEFAULT_PATCH_MANIFEST_PATH));
    let scope = if is_default {
        crate::ui::scope_args(&GlobalArgs {
            manifest_path: DEFAULT_PATCH_MANIFEST_PATH.to_string(),
            ..common.clone()
        })
    } else {
        crate::ui::scope_args(common)
    };
    format!("socket-patch scan --prune{scope}")
}

/// The human notice for `stale` (empty when there is none): what is stale,
/// what the project uses instead, and the remedy.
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
    lines.push(format!(
        "Run `{}` to remove {} from the manifest.",
        prune_command(common),
        if stale.len() == 1 { "it" } else { "them" }
    ));
    lines
}

/// Split `candidates` (manifest keys with no installed copy) by what
/// `known` (the purls of a lock inventory or of a crawl) says of them:
/// the stale ones, sorted, and the ones `known` says nothing about. A
/// candidate `known` holds at its own version is neither: the project
/// still uses that version.
///
/// Packages are compared as [`PurlKey`]s, so a name's spelling, a purl's
/// qualifiers and a release's spelling never make two of one package.
pub(crate) fn classify(
    candidates: &[String],
    known: &[PurlKey],
    evidence: Evidence,
) -> (Vec<StalePatch>, Vec<String>) {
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
            });
        }
    }
    stale.sort_by(|a, b| a.purl.cmp(&b.purl));
    (stale, undecided)
}

/// The stale ones among `candidates`: manifest keys no installed copy
/// matched and no lockfile resolves at their own version (sorted).
///
/// The project's lockfiles are asked first. The installed tree is crawled
/// only for the candidates no lockfile names, and only in their
/// ecosystems: a project with no lockfile, a global run.
pub(crate) async fn detect(common: &GlobalArgs, candidates: &[String]) -> Vec<StalePatch> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let mut stale = Vec::new();
    let mut undecided = candidates.to_vec();
    if !common.is_global() {
        let ctx = crate::commands::context::ProjectContext::new(common);
        let mut locked: Vec<PurlKey> = ctx
            .locks()
            .await
            .entries
            .iter()
            .map(|entry| PurlKey::new(&entry.purl))
            .collect();
        // A gem the lock resolves only as platform builds is left out of
        // the inventory, and is resolved all the same.
        locked.extend(
            ctx.gem_platform_only_purls()
                .await
                .iter()
                .map(|purl| PurlKey::new(purl)),
        );
        let (found, rest) = classify(&undecided, &locked, Evidence::Lockfile);
        stale.extend(found);
        undecided = rest;
    }
    if !undecided.is_empty() {
        let ecosystems: Vec<String> = undecided
            .iter()
            .filter_map(|purl| Ecosystem::from_purl(purl))
            .map(|ecosystem| ecosystem.cli_name().to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !ecosystems.is_empty() {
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
    }
    stale.sort_by(|a, b| a.purl.cmp(&b.purl));
    stale
}

/// `purls` without the stale ones.
pub(crate) fn without(purls: &mut Vec<String>, stale: &[StalePatch]) {
    purls.retain(|purl| !stale.iter().any(|patch| patch.purl == *purl));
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
                },
                StalePatch {
                    purl: "pkg:npm/widget@1.0.0".to_string(),
                    version: "1.0.0".to_string(),
                    others: vec!["2.0.0".to_string(), "3.0.0".to_string()],
                    evidence: Evidence::Lockfile,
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
        }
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
