//! The agent-mode manifest records a hosted pin has superseded.
//!
//! A project that moves a package from agent mode to hosted mode keeps the
//! package's record in `.socket/manifest.json`, and the `socket-patch
//! apply` of its install hook goes on working from it. While the record
//! names the patch the lockfile pins, that is harmless: the installed copy
//! holds that patch already. Once the pin names another patch (the
//! record's patch was replaced), `apply` fails on every install: it asks
//! for patch files that are no longer served, or finds the pinned patch's
//! bytes where it expects its own. `rollback`, `remove` and `vex` already
//! treat such a record as superseded by the pin, and so a hosted run
//! removes it, as a
//! vendored run removes the records its ledger owns
//! (`vendor_flow::migrate_legacy_manifest_records`).
//!
//! A record of the pinned patch itself stays. It is the local copy of that
//! patch's record: the stale-install probes read it as proof that a copy
//! was patched in place, `vex`, `list` and `vendor` read it before they ask
//! the patch API, and `rollback` restores a copy patched in place from it.
//!
//! Only the manifest is rewritten, and only by taking those records out:
//! every other record and field keeps the value the file had
//! (`remove_manifest_records`), so the change reads as a removal to a
//! reviewer and to a service that accepts nothing else from that file. The
//! patch files under `.socket/blobs/` and the install hook stay as they are.
//!
//! The copy the record's patch was applied to is left to the reinstall the
//! pin asks for, which replaces it. A Cargo crate is the exception
//! ([`patched_in_cargos_cache`]): the pinned crate unpacks beside the copy
//! agent mode patched, in a cache the whole machine builds from, and the
//! record is the only thing that can put that copy back. So a crate's
//! record stays while a cache copy still holds its patch, as `scan --prune`
//! keeps it in agent mode ([`cache_copies_still_patched`]). The run only
//! reads the cache: `rollback` restores the copy.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use socket_patch_core::crawlers::types::Ecosystem;
use socket_patch_core::manifest::operations::{
    manifest_record_uuids, read_manifest_records, remove_manifest_records,
};
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::patch::redirect::RewriteResult;
use socket_patch_core::utils::purl::gem_platform_qualifier;
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vex::discover::Discovery;

use crate::args::{GlobalArgs, RunApiClient};
use crate::commands::cargo_cache_restore::{self, OtherRegistries};
use crate::json_envelope::RunWarning;

/// Records were removed from the manifest (on a dry run: would be).
pub(in crate::commands::scan) const RECORD_DROPPED: &str = "hosted_manifest_record_dropped";
/// The manifest could not be read or rewritten: its records were left.
pub(in crate::commands::scan) const CLEANUP_FAILED: &str = "hosted_manifest_cleanup_failed";
/// A crate's record was left because a copy in cargo's cache still holds
/// its patch, or may: the code agent mode's `scan --prune` keeps such a
/// record under.
const CACHE_PATCH_KEPT: &str = "cargo_cache_patch_kept";

/// What [`boxed_drop_superseded_records`] did.
#[derive(Default)]
pub(super) struct Dropped {
    /// The run warnings: what it removed (on a dry run: would remove) or
    /// why it could not, and each record it left for its cache copy.
    pub(super) warning: Vec<RunWarning>,
    /// The manifest, as the user names it, and how many records went,
    /// when this run rewrote it: a file to commit with the lockfiles.
    pub(super) rewritten: Option<(String, usize)>,
}

/// The pins whose superseded records go, as `(purl, uuid)`: every pin the
/// run confirmed, with a gem's anchor patch (the one the lockfile names)
/// beside the patch of each platform build.
///
/// A pin that leaves a copy of the package outside hosted mode takes
/// nothing over: a bundled copy, an `npm:` alias entry or a vlt node under
/// another registry that the rewriter had to skip still installs unpatched
/// (`bundled_skipped_uuids`, `alias_skipped_entries`, `vlt_foreign_uuids`).
/// Its package keeps its record, as the in-run VEX verifies such a pin
/// instead of assuming it patched.
pub(super) fn superseding_pins<'a>(
    confirmed: &'a [(String, String)],
    rewrite: &'a RewriteResult,
) -> Vec<(&'a str, &'a str)> {
    confirmed
        .iter()
        .filter(|(_, uuid)| {
            !rewrite.bundled_skipped_uuids.contains(uuid)
                && !rewrite.alias_skipped_entries.contains_key(uuid)
                && !rewrite.vlt_foreign_uuids.contains(uuid)
        })
        .flat_map(|(purl, uuid)| {
            let anchor = rewrite.gem_anchor_uuids.get(uuid).map(String::as_str);
            std::iter::once(uuid.as_str())
                .chain(anchor)
                .map(move |uuid| (purl.as_str(), uuid))
        })
        .collect()
}

/// The manifest keys to remove, sorted: the records of a package release
/// the run confirmed hosted that name another patch than the pin.
/// `records` is the manifest's `(purl, uuid)` list, `pinned` is
/// [`superseding_pins`].
///
/// A record goes when no patch its release is pinned through is its own
/// (releases compared as [`PurlKey`], which is how a gem's platform builds
/// and the patch the lock names all count for one release), and then:
///
/// - a record of the release as a whole goes ([`names_one_build`] says
///   which records are not that);
/// - a record of one build of the release goes only when that same build
///   is pinned.
fn records_to_drop(records: &[(String, String)], pinned: &[(&str, &str)]) -> Vec<String> {
    let mut patches: HashMap<PurlKey, Vec<&str>> = HashMap::new();
    for (purl, uuid) in pinned {
        patches.entry(PurlKey::new(purl)).or_default().push(uuid);
    }
    let build_pinned = |purl: &str| {
        let build = PurlKey::qualified(purl);
        pinned
            .iter()
            .any(|(pin, _)| PurlKey::qualified(pin) == build)
    };
    let mut keys: Vec<String> = records
        .iter()
        .filter(|(purl, uuid)| {
            patches
                .get(&PurlKey::new(purl))
                .is_some_and(|uuids| !uuids.contains(&uuid.as_str()))
                && (!names_one_build(purl) || build_pinned(purl))
        })
        .map(|(purl, _)| purl.clone())
        .collect();
    keys.sort();
    keys
}

/// Whether `purl` is a record of one build of a release that installs
/// beside the release's other builds, each with a patch of its own: a
/// platform gem (`?platform=x86_64-linux`) or a qualified record of
/// another ecosystem (a Maven `?classifier=…` jar). A pin of another
/// build, or of the release as a whole, does not show that such a
/// record's patch was replaced: it may be the current patch of a build the
/// lockfile does not list.
///
/// Not one of these, though qualified:
///
/// - the ruby-platform gem (`?platform=ruby`, the spelling a pure-Ruby
///   gem's patch is published under): it is the release itself, and its
///   patch is the one the lockfile names;
/// - a PyPI record (`?artifact_id=…`, as every PyPI record has): a PyPI
///   pin names the release and points the lock's entry at one Socket
///   artifact, so no other artifact of the release installs from it.
fn names_one_build(purl: &str) -> bool {
    match Ecosystem::from_purl(purl) {
        Some(Ecosystem::Pypi) => false,
        Some(Ecosystem::Gem) => gem_platform_qualifier(purl).is_some(),
        _ => purl.contains(['?', '#']),
    }
}

/// `pinned` without the releases whose pin does not decide what is
/// installed, as `discovery` read the lockfiles the run leaves: a release
/// stays when a hosted ref of one of the patches it is pinned through is
/// among the refs discovery attests. A pin discovery withholds (an
/// unpatched copy of the release installs beside it) or marks as bypassed
/// (a shrinkwrap npm 12 does not read, a `deno.lock` beside the npm lock)
/// may leave the package installed unpatched, and then the record is what
/// `apply` still patches it from.
fn deciding_pins<'a>(
    pinned: &[(&'a str, &'a str)],
    discovery: &Discovery,
) -> Vec<(&'a str, &'a str)> {
    let hosted = HostedPin::from_refs(&discovery.refs);
    let decides = |purl: &str, uuid: &str| {
        hosted
            .iter()
            .any(|pin| pin.uuid == uuid && PurlKey::same(&pin.purl, purl))
            && !discovery
                .unattested
                .iter()
                .any(|mark| mark.uuid == uuid && PurlKey::same(&mark.purl, purl))
    };
    let decided: std::collections::HashSet<PurlKey> = pinned
        .iter()
        .filter(|(purl, uuid)| decides(purl, uuid))
        .map(|(purl, _)| PurlKey::new(purl))
        .collect();
    pinned
        .iter()
        .filter(|(purl, _)| decided.contains(&PurlKey::new(purl)))
        .copied()
        .collect()
}

/// The manifest as the user names it: relative to `--cwd` where it is
/// inside it.
fn shown(common: &GlobalArgs, manifest_path: &Path) -> String {
    manifest_path
        .strip_prefix(&common.cwd)
        .unwrap_or(manifest_path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Whether the copy agent mode patched for `purl` sits in cargo's
/// registry cache, where it outlives a hosted pin of its release: the
/// pinned crate unpacks under its patch's own registry directory, so no
/// install replaces the copy the record patched, and every project on the
/// machine goes on building it (#2884). In the other ecosystems the copy
/// is left to the reinstall the pin asks for.
fn patched_in_cargos_cache(purl: &str) -> bool {
    Ecosystem::from_purl(purl) == Some(Ecosystem::Cargo)
}

/// Of `crates` (manifest keys, each [`patched_in_cargos_cache`]), the
/// records whose patch a copy in cargo's cache still holds, or may, each
/// with the warning that says so: these stay. A record with no copy, or
/// with copies that hold none of its patch, is not listed and goes as
/// before.
///
/// The copies are judged, without writing or downloading anything, by
/// the restore a vendored run makes before a newer patch replaces an
/// entry ([`cargo_cache_restore::restore`] on a dry run, #2658): a copy
/// it would restore holds the patch, and one it refuses (a file that
/// cannot be read, a copy the patch is only partly on) may.
///
/// The pinned crate's own copy is not the record's, though it can hold
/// the very bytes the record names (the record of the patch the lockfile
/// pinned before, a patch republished under a new id). Cargo's cache
/// holds one copy of a crate per registry, a pinned crate's among them,
/// and agent mode patches the crates.io one. A copy in another registry's
/// directory is judged only where the project resolves crates.io from
/// such a registry ([`OtherRegistries::JudgedBehindAMirror`]).
///
/// The records are read through the schema here, each on its own, since
/// the check works from their files: one this version cannot read that
/// way is kept.
async fn cache_copies_still_patched(
    common: &GlobalArgs,
    manifest_path: &Path,
    shown: &str,
    crates: &[String],
) -> BTreeMap<String, RunWarning> {
    let unread = |purl: &str, why: &str| {
        kept_warning(
            shown,
            purl,
            &format!(
                "its record could not be read ({why}), so its copies in cargo's cache could not \
                 be checked; correct the record, or remove it by hand once no copy holds its \
                 patch"
            ),
            None,
            common.dry_run,
        )
    };
    let (manifest, rejected) = match read_manifest_records(manifest_path).await {
        Ok(Some(read)) => read,
        Ok(None) => return BTreeMap::new(),
        Err(e) => {
            return crates
                .iter()
                .map(|purl| (purl.clone(), unread(purl, &e.to_string())))
                .collect();
        }
    };
    let mut kept = BTreeMap::new();
    for (purl, why) in rejected {
        if crates.contains(&purl) {
            let warning = unread(&purl, &why);
            kept.insert(purl, warning);
        }
    }
    // A dry run of the restore downloads nothing: this is never built.
    let api_client = RunApiClient::new();
    for purl in crates {
        let Some(record) = manifest.patches.get(purl) else {
            continue;
        };
        // Boxed: the restore's future is large, and this one is awaited on
        // the hosted run's chain.
        let judged = Box::pin(cargo_cache_restore::restore(
            common,
            purl,
            record,
            true,
            &api_client,
            OtherRegistries::JudgedBehindAMirror,
        ))
        .await;
        let warning = match judged {
            Ok(None) => continue,
            Ok(Some(patched)) => {
                // As the user would type it for this project: quoted, with
                // the flags that pick the tree this run scanned.
                let undo = format!(
                    "socket-patch rollback {}{}",
                    crate::ui::shell_word(purl),
                    crate::ui::scope_args(common)
                );
                kept_warning(
                    shown,
                    purl,
                    &format!("{} still holds the recorded patch", patched.copies()),
                    Some(&undo),
                    common.dry_run,
                )
            }
            Err(why) => kept_warning(shown, purl, why.trim_end_matches('.'), None, common.dry_run),
        };
        kept.insert(purl.clone(), warning);
    }
    kept
}

/// The warning for a record [`cache_copies_still_patched`] keeps. `undo`:
/// the command that restores the copy, where the copy is known to hold
/// the patch.
fn kept_warning(
    shown: &str,
    purl: &str,
    why: &str,
    undo: Option<&str>,
    dry_run: bool,
) -> RunWarning {
    let stays = if dry_run { "would be left" } else { "was left" };
    let remedy = match undo {
        Some(command) => format!(
            " `{command}` restores that copy and removes the record; it undoes the pin too, \
             so run this command again after it."
        ),
        None => String::new(),
    };
    RunWarning::new(
        CACHE_PATCH_KEPT,
        format!(
            "{purl}: its record {stays} in {shown}, though the hosted pin for it names another \
             patch: {why}. No install replaces a copy in cargo's cache, and the record is the \
             only way to restore one.{remedy}"
        ),
    )
}

fn dropped_detail(shown: &str, dropped: &[String], emptied: bool, dry_run: bool) -> String {
    let records = crate::ui::plural(dropped.len(), "manifest record", "manifest records");
    // Worded for a pin this run writes and for one it found in place: a
    // dry run over an already pinned project previews the removal too.
    let why = if dropped.len() == 1 {
        "because the hosted pin for it names another patch"
    } else {
        "because the hosted pins for them name other patches"
    };
    let purls = dropped.join(", ");
    if dry_run {
        return format!("{records} would be removed from {shown}, {why}: {purls}");
    }
    let nothing_left = if emptied {
        " The manifest holds no other patch, so `socket-patch apply` has nothing left to do \
         in this project."
    } else {
        ""
    };
    format!(
        "{records} removed from {shown}, {why}: {purls}. Commit {shown} with the \
         lockfiles.{nothing_left}"
    )
}

/// Remove from `.socket/manifest.json` the records this run's pins
/// superseded ([`records_to_drop`]), and say so as a run warning. A dry run
/// only says what would go. An emptied manifest is left as
/// `{"patches":{}}`, never deleted (`list`, `apply` and `repair` tell empty
/// from missing). Best-effort: a manifest that cannot be read or rewritten
/// keeps its records and is a warning, never a run error.
///
/// A Cargo record stays while a copy in cargo's cache still holds its
/// patch ([`cache_copies_still_patched`]), with a warning of its own.
///
/// Only the scanned project's own manifest, `<--cwd>/.socket/manifest.json`,
/// is touched. A `--manifest-path` elsewhere may be one file several
/// scanned projects share (each is scanned with its own `--cwd` and under
/// its own apply lock): a pin in one project says nothing about the copy
/// another still patches from that record, so such a manifest is left as
/// it is.
///
/// The records are read as JSON, not through the schema: a field this
/// version does not know, on this record or another, does not stop the
/// removal. The one exception is a Cargo record the schema rejects: its
/// cache copies cannot be checked, so it stays.
///
/// `after`: a discovery that describes the lockfiles as the run leaves
/// them, when the run already has one; without it they are walked here,
/// and only when the manifest holds a record to drop ([`deciding_pins`]).
/// `locked`: the run holds the apply lock, without which a wet run writes
/// nothing.
async fn drop_superseded_records(
    common: &GlobalArgs,
    pinned: &[(&str, &str)],
    after: Option<&Discovery>,
    locked: bool,
) -> Dropped {
    let failed = |detail: String| Dropped {
        warning: vec![RunWarning::new(CLEANUP_FAILED, detail)],
        rewritten: None,
    };
    if pinned.is_empty() || !(common.dry_run || locked) {
        return Dropped::default();
    }
    let manifest_path = common.resolved_manifest_path();
    if manifest_path != own_manifest_path(common) {
        return Dropped::default();
    }
    let shown = shown(common, &manifest_path);
    let records = match manifest_record_uuids(&manifest_path).await {
        Ok(Some(records)) => records,
        Ok(None) => return Dropped::default(),
        Err(e) => {
            return failed(format!(
                "could not read {shown}: {e}; any record in it that a hosted pin of this run \
                 superseded was left in place"
            ));
        }
    };
    if records_to_drop(&records, pinned).is_empty() {
        return Dropped::default();
    }
    // Only now the lockfile walk, when no discovery already made describes
    // the lockfiles as the run leaves them: most runs have no record to
    // drop and never pay for it.
    let fresh;
    let after = match after {
        Some(discovery) => discovery,
        None => {
            fresh = crate::commands::discover_wiring(common, &common.cwd).await;
            &fresh
        }
    };
    let mut dropped = records_to_drop(&records, &deciding_pins(pinned, after));
    if dropped.is_empty() {
        return Dropped::default();
    }
    // A symlinked manifest may be shared with other projects, and the
    // atomic rewrite would replace the link with a regular file: it keeps
    // its records, in a preview too.
    if socket_patch_core::utils::fs::is_symlink(&manifest_path).await {
        return failed(format!(
            "{shown} is a symbolic link; the records of {} were left in place",
            dropped.join(", ")
        ));
    }
    // A crate's cache copy is not replaced by the pin's install: its
    // record stays while that copy still holds the patch.
    let crates: Vec<String> = dropped
        .iter()
        .filter(|purl| patched_in_cargos_cache(purl))
        .cloned()
        .collect();
    let kept = if crates.is_empty() {
        BTreeMap::new()
    } else {
        cache_copies_still_patched(common, &manifest_path, &shown, &crates).await
    };
    dropped.retain(|purl| !kept.contains_key(purl));
    let mut warning: Vec<RunWarning> = kept.into_values().collect();
    if dropped.is_empty() {
        return Dropped {
            warning,
            rewritten: None,
        };
    }
    let mut emptied = dropped.len() == records.len();
    if !common.dry_run {
        // As JSON, not through the schema: the records that stay keep
        // every value the file had, so the change is a removal alone.
        match remove_manifest_records(&manifest_path, &dropped).await {
            Ok(now_empty) => emptied = now_empty,
            Err(e) => {
                warning.push(RunWarning::new(
                    CLEANUP_FAILED,
                    format!(
                        "could not rewrite {shown}: {e}; the records of {} were left in place",
                        dropped.join(", ")
                    ),
                ));
                return Dropped {
                    warning,
                    rewritten: None,
                };
            }
        }
    }
    warning.insert(
        0,
        RunWarning::new(
            RECORD_DROPPED,
            dropped_detail(&shown, &dropped, emptied, common.dry_run),
        ),
    );
    Dropped {
        warning,
        rewritten: (!common.dry_run).then_some((shown, dropped.len())),
    }
}

/// The scanned project's own manifest: the default path under `--cwd`.
fn own_manifest_path(common: &GlobalArgs) -> std::path::PathBuf {
    common.cwd.join(".socket").join("manifest.json")
}

/// [`drop_superseded_records`] behind a `Box`, so its frame stays off the
/// hosted run's own (which must fit Windows' 1 MiB main-thread stack in a
/// debug build).
pub(super) fn boxed_drop_superseded_records<'a>(
    common: &'a GlobalArgs,
    pinned: &'a [(&'a str, &'a str)],
    after: Option<&'a Discovery>,
    locked: bool,
) -> Pin<Box<dyn Future<Output = Dropped> + 'a>> {
    Box::pin(drop_superseded_records(common, pinned, after, locked))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PINNED: &str = "11111111-1111-4111-8111-111111111111";
    const REPLACED: &str = "22222222-2222-4222-8222-222222222222";
    const ANCHOR: &str = "33333333-3333-4333-8333-333333333333";
    const FOREIGN: &str = "44444444-4444-4444-8444-444444444444";

    fn manifest(records: &[(&str, &str)]) -> Vec<(String, String)> {
        records
            .iter()
            .map(|(purl, uuid)| ((*purl).to_string(), (*uuid).to_string()))
            .collect()
    }

    fn pinned<'a>(purls: &[&'a str]) -> Vec<(&'a str, &'a str)> {
        purls.iter().map(|purl| (*purl, PINNED)).collect()
    }

    #[test]
    fn only_a_record_of_another_patch_than_the_pin_goes() {
        let manifest = manifest(&[
            ("pkg:npm/replaced@1.0.0", REPLACED),
            ("pkg:npm/same@1.0.0", PINNED),
            ("pkg:npm/other-version@2.0.0", REPLACED),
            ("pkg:npm/unpinned@1.0.0", REPLACED),
        ]);
        let pins = pinned(&[
            "pkg:npm/replaced@1.0.0",
            "pkg:npm/same@1.0.0",
            "pkg:npm/other-version@1.0.0",
        ]);
        assert_eq!(
            records_to_drop(&manifest, &pins),
            ["pkg:npm/replaced@1.0.0"]
        );
        assert!(records_to_drop(&manifest, &[]).is_empty());
    }

    /// A record of the release as a whole goes with any pin of the
    /// release: an unqualified record, the ruby-platform gem's record
    /// (`?platform=ruby`, as production spells a pure-Ruby gem's patch),
    /// and a PyPI record, whose pin names the release whichever artifact
    /// the record names. A record of one variant in
    /// another ecosystem goes only when that variant is the one pinned: a
    /// pin of another variant, or of the release as a whole, does not show
    /// that the record's own patch was replaced.
    #[test]
    fn a_variant_record_goes_with_its_own_variant_and_a_pypi_record_with_its_release() {
        let manifest = manifest(&[
            ("pkg:pypi/typing_extensions@4.0.0?artifact_id=abc", REPLACED),
            ("pkg:pypi/six@1.16.0?artifact_id=wheel", REPLACED),
            ("pkg:pypi/six@1.16.0?artifact_id=sdist", REPLACED),
            ("pkg:pypi/kept@1.0.0?artifact_id=wheel", PINNED),
            ("pkg:gem/padlock@1.2.0", REPLACED),
            ("pkg:gem/padlock@1.2.0?platform=x86_64-linux", REPLACED),
            ("pkg:gem/padlock@1.2.0?platform=java", REPLACED),
            ("pkg:gem/kept@1.2.0", PINNED),
            ("pkg:gem/whole@1.0.0?platform=java", REPLACED),
            ("pkg:gem/pure@2.0.0?platform=ruby", REPLACED),
            ("pkg:gem/native@3.0.0?platform=ruby", REPLACED),
            ("pkg:maven/g/a@1.0.0?classifier=sources", REPLACED),
        ]);
        let pins = pinned(&[
            "pkg:pypi/typing-extensions@4.0.0",
            "pkg:pypi/six@1.16.0",
            "pkg:pypi/kept@1.0.0",
            "pkg:gem/padlock@1.2.0?platform=x86_64-linux",
            "pkg:gem/kept@1.2.0?platform=x86_64-linux",
            "pkg:gem/whole@1.0.0",
            "pkg:gem/pure@2.0.0",
            "pkg:gem/native@3.0.0?platform=arm64-darwin",
            "pkg:maven/g/a@1.0.0",
        ]);
        assert_eq!(
            records_to_drop(&manifest, &pins),
            [
                "pkg:gem/native@3.0.0?platform=ruby",
                "pkg:gem/padlock@1.2.0",
                "pkg:gem/padlock@1.2.0?platform=x86_64-linux",
                "pkg:gem/pure@2.0.0?platform=ruby",
                "pkg:pypi/six@1.16.0?artifact_id=sdist",
                "pkg:pypi/six@1.16.0?artifact_id=wheel",
                "pkg:pypi/typing_extensions@4.0.0?artifact_id=abc",
            ]
        );
    }

    /// A gem locked as platform builds is pinned through one patch (the
    /// anchor) while each build has a patch of its own: a record of any of
    /// them is a record of the pinned patch.
    #[test]
    fn a_record_of_any_patch_the_release_is_pinned_through_stays() {
        let manifest = manifest(&[("pkg:gem/padlock@1.2.0", ANCHOR)]);
        let build = "pkg:gem/padlock@1.2.0?platform=x86_64-linux";
        assert_eq!(
            records_to_drop(&manifest, &[(build, PINNED)]),
            ["pkg:gem/padlock@1.2.0"]
        );
        assert!(records_to_drop(&manifest, &[(build, PINNED), (build, ANCHOR)]).is_empty());
    }

    /// A pin that skipped a bundled copy, an `npm:` alias entry or a vlt
    /// node under another registry does not take the package over: it
    /// keeps its record.
    #[test]
    fn a_pin_that_leaves_a_copy_unpatched_supersedes_nothing() {
        let confirmed = [
            ("pkg:npm/whole@1.0.0".to_string(), PINNED.to_string()),
            ("pkg:npm/bundled@1.0.0".to_string(), REPLACED.to_string()),
            ("pkg:npm/aliased@1.0.0".to_string(), ANCHOR.to_string()),
            ("pkg:npm/foreign@1.0.0".to_string(), FOREIGN.to_string()),
        ];
        let mut rewrite = RewriteResult::default();
        rewrite.bundled_skipped_uuids.insert(REPLACED.to_string());
        rewrite
            .alias_skipped_entries
            .insert(ANCHOR.to_string(), Default::default());
        rewrite.vlt_foreign_uuids.insert(FOREIGN.to_string());
        assert_eq!(
            superseding_pins(&confirmed, &rewrite),
            [("pkg:npm/whole@1.0.0", PINNED)]
        );

        let gem = [(
            "pkg:gem/padlock@1.2.0?platform=x86_64-linux".to_string(),
            PINNED.to_string(),
        )];
        let mut rewrite = RewriteResult::default();
        rewrite
            .gem_anchor_uuids
            .insert(PINNED.to_string(), ANCHOR.to_string());
        assert_eq!(
            superseding_pins(&gem, &rewrite),
            [(gem[0].0.as_str(), PINNED), (gem[0].0.as_str(), ANCHOR)]
        );
    }

    /// A pin decides only while the lockfile walk attests it: one the walk
    /// withholds (its own lock installs an unpatched copy of the release
    /// beside it) or marks as bypassed leaves the record in place.
    #[test]
    fn a_pin_the_lockfile_walk_does_not_attest_decides_nothing() {
        use socket_patch_core::vex::discover::{PatchedRef, Unattested, UnattestedKind};

        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        let hosted_ref = || {
            PatchedRef::hosted(
                PURL.to_string(),
                PINNED.to_string(),
                "package-lock.json",
                None,
                None,
                false,
            )
        };
        let pinned = [(PURL, PINNED)];

        let attested = Discovery {
            refs: vec![hosted_ref()],
            ..Discovery::default()
        };
        assert_eq!(deciding_pins(&pinned, &attested), pinned);

        // Withheld: the walk reads the pin but keeps it out of `refs`.
        assert!(deciding_pins(&pinned, &Discovery::default()).is_empty());

        let bypassed = Discovery {
            refs: vec![hosted_ref()],
            unattested: vec![Unattested {
                purl: PURL.to_string(),
                uuid: PINNED.to_string(),
                file: "npm-shrinkwrap.json".into(),
                detail: String::new(),
                kind: UnattestedKind::NpmShrinkwrapOnly,
            }],
            ..Discovery::default()
        };
        assert!(deciding_pins(&pinned, &bypassed).is_empty());

        // A release pinned through two patches stays whole when the walk
        // attests either of them.
        let both = [(PURL, PINNED), (PURL, ANCHOR)];
        assert_eq!(deciding_pins(&both, &attested), both);
    }

    /// Only a crate's record waits on its copy (#2884): that copy sits in
    /// cargo's cache, which no install replaces.
    #[test]
    fn only_a_cargo_record_is_patched_in_cargos_cache() {
        assert!(patched_in_cargos_cache("pkg:cargo/cfg-if@1.0.5"));
        for purl in [
            "pkg:npm/left-pad@1.3.0",
            "pkg:pypi/six@1.16.0?artifact_id=wheel",
            "pkg:gem/padlock@1.2.0",
            "pkg:composer/psr/log@3.0.0",
            "pkg:golang/github.com/pkg/errors@v0.9.1",
            "pkg:nuget/Newtonsoft.Json@13.0.1",
            "pkg:maven/org.apache.commons/commons-text@1.10.0",
            "pkg:unknown/x@1",
            "not a purl",
        ] {
            assert!(!patched_in_cargos_cache(purl), "{purl}");
        }
    }

    /// A kept record's warning names the record, where the patch still
    /// is, and the undo that restores it where that is known to work.
    #[test]
    fn a_kept_records_warning_names_the_copy_and_the_undo() {
        let purl = "pkg:cargo/cfg-if@1.0.5";
        let kept = kept_warning(
            ".socket/manifest.json",
            purl,
            "cargo's registry cache (/c/registry/src/x/cfg-if-1.0.5) still holds the recorded patch",
            Some("socket-patch rollback pkg:cargo/cfg-if@1.0.5 --cwd services/api"),
            false,
        );
        assert_eq!(kept.code, "cargo_cache_patch_kept");
        assert_eq!(
            kept.detail,
            "pkg:cargo/cfg-if@1.0.5: its record was left in .socket/manifest.json, though the \
             hosted pin for it names another patch: cargo's registry cache \
             (/c/registry/src/x/cfg-if-1.0.5) still holds the recorded patch. No install \
             replaces a copy in cargo's cache, and the record is the only way to restore one. \
             `socket-patch rollback pkg:cargo/cfg-if@1.0.5 --cwd services/api` restores that \
             copy and removes the record; it undoes the pin too, so run this command again \
             after it."
        );
        // A copy that could not be judged: no undo is promised.
        let unjudged = kept_warning(
            ".socket/manifest.json",
            purl,
            "it cannot be read",
            None,
            true,
        );
        assert_eq!(
            unjudged.detail,
            "pkg:cargo/cfg-if@1.0.5: its record would be left in .socket/manifest.json, though \
             the hosted pin for it names another patch: it cannot be read. No install replaces \
             a copy in cargo's cache, and the record is the only way to restore one."
        );
    }

    #[test]
    fn the_detail_names_the_file_to_commit_and_an_emptied_manifest() {
        let one = ["pkg:npm/a@1.0.0".to_string()];
        assert_eq!(
            dropped_detail(".socket/manifest.json", &one, true, false),
            "1 manifest record removed from .socket/manifest.json, because the hosted pin for \
             it names another patch: pkg:npm/a@1.0.0. Commit .socket/manifest.json with the \
             lockfiles. The manifest holds no other patch, so `socket-patch apply` has nothing \
             left to do in this project."
        );
        let two = ["pkg:npm/a@1.0.0".to_string(), "pkg:npm/b@1.0.0".to_string()];
        assert_eq!(
            dropped_detail(".socket/manifest.json", &two, false, false),
            "2 manifest records removed from .socket/manifest.json, because the hosted pins \
             for them name other patches: pkg:npm/a@1.0.0, pkg:npm/b@1.0.0. Commit \
             .socket/manifest.json with the lockfiles."
        );
        assert_eq!(
            dropped_detail(".socket/manifest.json", &one, true, true),
            "1 manifest record would be removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: pkg:npm/a@1.0.0"
        );
    }
}
