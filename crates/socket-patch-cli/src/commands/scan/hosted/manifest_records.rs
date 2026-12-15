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
//! pin asks for, which replaces it. A Cargo crate and a Maven artifact are
//! the exception ([`outlives_the_pin`]): the pinned build installs beside
//! the copy agent mode patched, in a store the whole machine builds from,
//! and the record is the only thing that can put that copy back. So the
//! record's patch is rolled back there before the record goes, and a
//! record whose copy cannot be put back stays ([`roll_back_outliving`]).
//! The pinned build's own copy is never written.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use socket_patch_core::crawlers::types::Ecosystem;
use socket_patch_core::manifest::operations::{
    manifest_record_uuids, read_manifest_records, remove_manifest_records,
};
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::patch::redirect::RewriteResult;
use socket_patch_core::utils::purl::gem_platform_qualifier;
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vex::discover::Discovery;

use crate::args::{GlobalArgs, RunApiClient};
use crate::commands::agent_download::{roll_back_records, PinnedCopies};
use crate::commands::cargo_cache_restore::{self, OtherRegistries};
use crate::json_envelope::RunWarning;

/// Records were removed from the manifest (on a dry run: would be).
pub(in crate::commands::scan) const RECORD_DROPPED: &str = "hosted_manifest_record_dropped";
/// The manifest could not be read or rewritten, or a record's patch could
/// not be rolled back in a copy no install replaces: the records were left.
pub(in crate::commands::scan) const CLEANUP_FAILED: &str = "hosted_manifest_cleanup_failed";

/// What [`boxed_drop_superseded_records`] did.
#[derive(Default)]
pub(super) struct Dropped {
    /// The run warnings: what it removed (on a dry run: would remove),
    /// each record it left and why, and what the rollback of a record's
    /// patch reported.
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

/// Whether the copy agent mode patched for `purl` outlives a hosted pin
/// of its release: the pinned build installs beside it, so no install
/// replaces it. A pinned crate unpacks under its patch's own registry
/// directory in cargo's registry cache, and a pinned Maven artifact
/// resolves under its own suffixed version in the local repository (or
/// Gradle's cache), while the copy the record patched stays where every
/// project on the machine builds it from (#2884). In the other ecosystems
/// the copy is left to the reinstall the pin asks for.
fn outlives_the_pin(purl: &str) -> bool {
    matches!(
        Ecosystem::from_purl(purl),
        Some(Ecosystem::Cargo | Ecosystem::Maven)
    )
}

/// What [`roll_back_outliving`] did for the records about to go.
#[derive(Default)]
struct Outliving {
    /// Record -> why it stays: its patch may still be on a copy and could
    /// not be rolled back there.
    kept: BTreeMap<String, String>,
    /// The records whose patch was rolled back in a copy (on a dry run:
    /// would be). Sorted.
    rolled_back: Vec<String>,
    /// What the rollback itself reported.
    warnings: Vec<RunWarning>,
}

/// Roll the patch of each record in `outliving` (manifest keys, each
/// [`outlives_the_pin`]) back in the installed copies that still hold it.
/// A record with nothing to roll back (no copy, or copies that hold none
/// of its patch) goes as before; one whose copy could not be put back, or
/// could not be checked, is `kept`. A dry run only verifies.
///
/// The pinned build's own copy is never the record's to roll back, though
/// it can hold the very bytes the record names (the record of the patch
/// the lockfile pinned before, a patch republished under a new id):
///
/// - **Cargo:** the restore a vendored run makes before a newer patch
///   replaces an entry ([`cargo_cache_restore::restore`], #2658). Cargo's
///   cache holds one copy of a crate per registry, a pinned build's among
///   them. That restore writes only a copy agent mode patches (a crates.io
///   index, a `cargo vendor` directory). A copy in another registry's
///   directory is judged only where the project resolves crates.io from
///   such a registry ([`OtherRegistries::JudgedBehindAMirror`]), and is
///   then a reason to keep the record, never written.
/// - **Maven:** the two passes agent mode runs before a newer patch
///   replaces a record ([`roll_back_records`]). A pinned build sits under
///   its own suffixed version directory, in the local repository and in
///   Gradle's cache alike, so every copy of the record's release is judged
///   as if no pin were there ([`PinnedCopies::Judged`]): one the patch is
///   only partly on fails and keeps its record.
///
/// The records are read through the schema here, each on its own, since
/// the rollback works from their files: one this version cannot read
/// that way is kept.
async fn roll_back_outliving(
    common: &GlobalArgs,
    manifest_path: &Path,
    outliving: &[String],
) -> Outliving {
    let mut out = Outliving::default();
    let (manifest, unread) = match read_manifest_records(manifest_path).await {
        Ok(Some(read)) => read,
        Ok(None) => return out,
        Err(e) => {
            out.kept = outliving
                .iter()
                .map(|purl| (purl.clone(), format!("its record could not be read ({e})")))
                .collect();
            return out;
        }
    };
    for (purl, why) in unread {
        if outliving.contains(&purl) {
            out.kept
                .insert(purl, format!("its record could not be read ({why})"));
        }
    }
    // Built only if an original that is not on disk has to be downloaded.
    let api_client = RunApiClient::new();
    let mut maven = PatchManifest::new();
    for purl in outliving {
        let Some(record) = manifest.patches.get(purl) else {
            continue;
        };
        if Ecosystem::from_purl(purl) != Some(Ecosystem::Cargo) {
            maven.patches.insert(purl.clone(), record.clone());
            continue;
        }
        // Boxed, as the engine below: these futures are large, and this
        // one is awaited on the hosted run's chain.
        let restored = Box::pin(cargo_cache_restore::restore(
            common,
            purl,
            record,
            common.dry_run,
            &api_client,
            OtherRegistries::JudgedBehindAMirror,
        ))
        .await;
        match restored {
            Ok(None) => {}
            Ok(Some(restored)) => {
                out.rolled_back.push(purl.clone());
                let note = restored.note(purl, common.dry_run);
                out.warnings.push(RunWarning::new(note.code, note.detail));
                out.warnings.extend(
                    restored
                        .advisories
                        .into_iter()
                        .map(|advisory| RunWarning::new(advisory.code, advisory.detail)),
                );
            }
            Err(why) => {
                out.kept
                    .insert(purl.clone(), why.trim_end_matches('.').to_string());
            }
        }
    }
    if maven.patches.is_empty() {
        out.rolled_back.sort();
        return out;
    }
    let blobs = common.socket_dir().join("blobs");
    let blobs_before = blob_names(&blobs).await;
    let rollback = Box::pin(roll_back_records(
        common,
        &common.socket_dir(),
        &manifest,
        maven,
        &api_client,
        PinnedCopies::Judged,
    ))
    .await;
    // An original the rollback downloaded is no record's once these go,
    // as the Cargo restore removes the ones it downloads. A refused
    // record keeps them for its retry.
    if !common.dry_run && rollback.refused.is_empty() {
        remove_new_blobs(&blobs, blobs_before.as_ref()).await;
    }
    for (purl, why) in rollback.refused {
        let why = why.trim_end_matches('.').to_string();
        let why = if rollback.partial.contains(&purl) {
            format!("{why}; some of its files were restored before the failure")
        } else {
            why
        };
        out.kept.insert(purl, why);
    }
    out.rolled_back.extend(rollback.restored.into_keys());
    out.rolled_back.extend(rollback.pending);
    out.rolled_back.sort();
    out.warnings.extend(
        rollback
            .warnings
            .into_iter()
            .map(|(code, detail)| RunWarning::new(code, detail)),
    );
    out
}

/// The names in the blobs directory; `None` when there is no directory.
async fn blob_names(blobs: &Path) -> Option<std::collections::HashSet<std::ffi::OsString>> {
    let mut entries = tokio::fs::read_dir(blobs).await.ok()?;
    let mut names = std::collections::HashSet::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        names.insert(entry.file_name());
    }
    Some(names)
}

/// Remove the regular files in `blobs` that `before` does not list, and
/// the directory itself when it was not there before and is left empty.
/// Best-effort: a blob that stays is one `socket-patch repair` removes.
async fn remove_new_blobs(
    blobs: &Path,
    before: Option<&std::collections::HashSet<std::ffi::OsString>>,
) {
    let Some(now) = blob_names(blobs).await else {
        return;
    };
    for name in now {
        if before.is_some_and(|before| before.contains(&name)) {
            continue;
        }
        let blob = blobs.join(&name);
        if tokio::fs::symlink_metadata(&blob)
            .await
            .is_ok_and(|meta| meta.is_file())
        {
            let _ = tokio::fs::remove_file(&blob).await;
        }
    }
    if before.is_none() {
        // Fails, as it should, on a directory that still holds something.
        let _ = tokio::fs::remove_dir(blobs).await;
    }
}

/// The warning for a record [`roll_back_outliving`] kept.
fn kept_warning(shown: &str, purl: &str, why: &str, dry_run: bool) -> RunWarning {
    let (stays, retry) = if dry_run {
        ("would be left", "")
    } else {
        (
            "was left",
            " The record stays so that the copy can still be restored: fix the cause and run \
             this command again.",
        )
    };
    RunWarning::new(
        CLEANUP_FAILED,
        format!(
            "{purl}: its record {stays} in {shown}. The hosted pin for it names another patch, \
             but the recorded patch may still be applied to an installed copy that no install \
             replaces, and it could not be rolled back there: {why}.{retry}"
        ),
    )
}

/// The clause of [`dropped_detail`] for the records whose patch was rolled
/// back first (on a dry run: would be).
fn rolled_back_clause(rolled_back: &[String], dry_run: bool) -> String {
    if rolled_back.is_empty() {
        return String::new();
    }
    let purls = rolled_back.join(", ");
    if dry_run {
        format!(
            " A wet run first rolls the recorded patch of {purls} back where an installed copy \
             that no install replaces still holds it."
        )
    } else {
        format!(
            " The recorded patch of {purls} was still applied to an installed copy that no \
             install replaces, and was rolled back there first."
        )
    }
}

fn dropped_detail(
    shown: &str,
    dropped: &[String],
    emptied: bool,
    dry_run: bool,
    rolled_back: &str,
) -> String {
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
        if rolled_back.is_empty() {
            return format!("{records} would be removed from {shown}, {why}: {purls}");
        }
        return format!("{records} would be removed from {shown}, {why}: {purls}.{rolled_back}");
    }
    let nothing_left = if emptied {
        " The manifest holds no other patch, so `socket-patch apply` has nothing left to do \
         in this project."
    } else {
        ""
    };
    format!(
        "{records} removed from {shown}, {why}: {purls}.{rolled_back} Commit {shown} with the \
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
/// A Cargo or Maven record's patch is rolled back first in the copies that
/// still hold it ([`roll_back_outliving`]); a record whose copy could not
/// be put back stays, under the same warning code.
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
/// removal.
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
    // A copy the pin's install never replaces is put back before its
    // record goes; a record whose copy could not be put back stays.
    let outliving: Vec<String> = dropped
        .iter()
        .filter(|purl| outlives_the_pin(purl))
        .cloned()
        .collect();
    let copies = if outliving.is_empty() {
        Outliving::default()
    } else {
        roll_back_outliving(common, &manifest_path, &outliving).await
    };
    dropped.retain(|purl| !copies.kept.contains_key(purl));
    let mut warning: Vec<RunWarning> = copies
        .kept
        .iter()
        .map(|(purl, why)| kept_warning(&shown, purl, why, common.dry_run))
        .collect();
    warning.extend(copies.warnings);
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
                let rolled_back = if copies.rolled_back.is_empty() {
                    String::new()
                } else {
                    format!(
                        ". The recorded patch of {} was rolled back in its installed copy \
                         before that: `socket-patch apply` puts it back",
                        copies.rolled_back.join(", ")
                    )
                };
                warning.push(RunWarning::new(
                    CLEANUP_FAILED,
                    format!(
                        "could not rewrite {shown}: {e}; the records of {} were left in \
                         place{rolled_back}",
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
    let rolled_back = rolled_back_clause(&copies.rolled_back, common.dry_run);
    warning.insert(
        0,
        RunWarning::new(
            RECORD_DROPPED,
            dropped_detail(&shown, &dropped, emptied, common.dry_run, &rolled_back),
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

    /// Only a record whose patched copy the pin's install never replaces
    /// has its patch rolled back before it goes (#2884).
    #[test]
    fn only_a_cargo_or_maven_record_outlives_its_pin() {
        for purl in [
            "pkg:cargo/cfg-if@1.0.5",
            "pkg:maven/org.apache.commons/commons-text@1.10.0",
            "pkg:maven/g/a@1.0.0?classifier=sources",
        ] {
            assert!(outlives_the_pin(purl), "{purl}");
        }
        for purl in [
            "pkg:npm/left-pad@1.3.0",
            "pkg:pypi/six@1.16.0?artifact_id=wheel",
            "pkg:gem/padlock@1.2.0",
            "pkg:composer/psr/log@3.0.0",
            "pkg:golang/github.com/pkg/errors@v0.9.1",
            "pkg:nuget/Newtonsoft.Json@13.0.1",
            "pkg:unknown/x@1",
            "not a purl",
        ] {
            assert!(!outlives_the_pin(purl), "{purl}");
        }
    }

    #[test]
    fn the_detail_says_what_was_rolled_back_first_and_a_kept_record_why() {
        let cargo = "pkg:cargo/cfg-if@1.0.5".to_string();
        let maven = "pkg:maven/g/a@1.0.0".to_string();
        let both = [cargo.clone(), maven];
        assert_eq!(
            rolled_back_clause(&both, false),
            " The recorded patch of pkg:cargo/cfg-if@1.0.5, pkg:maven/g/a@1.0.0 was still \
             applied to an installed copy that no install replaces, and was rolled back there \
             first."
        );
        let one = std::slice::from_ref(&cargo);
        assert_eq!(
            dropped_detail(
                ".socket/manifest.json",
                one,
                false,
                false,
                &rolled_back_clause(one, false),
            ),
            "1 manifest record removed from .socket/manifest.json, because the hosted pin for \
             it names another patch: pkg:cargo/cfg-if@1.0.5. The recorded patch of \
             pkg:cargo/cfg-if@1.0.5 was still applied to an installed copy that no install \
             replaces, and was rolled back there first. Commit .socket/manifest.json with the \
             lockfiles."
        );
        // A dry run names what a wet run would roll back.
        assert_eq!(
            dropped_detail(
                ".socket/manifest.json",
                one,
                true,
                true,
                &rolled_back_clause(one, true),
            ),
            "1 manifest record would be removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: pkg:cargo/cfg-if@1.0.5. A wet run first rolls the \
             recorded patch of pkg:cargo/cfg-if@1.0.5 back where an installed copy that no \
             install replaces still holds it."
        );
        // Nothing rolled back, nothing said.
        assert_eq!(rolled_back_clause(&[], false), "");
        assert_eq!(rolled_back_clause(&[], true), "");

        let kept = kept_warning(".socket/manifest.json", &cargo, "a blob is missing", false);
        assert_eq!(kept.code, CLEANUP_FAILED);
        assert_eq!(
            kept.detail,
            "pkg:cargo/cfg-if@1.0.5: its record was left in .socket/manifest.json. The hosted \
             pin for it names another patch, but the recorded patch may still be applied to an \
             installed copy that no install replaces, and it could not be rolled back there: a \
             blob is missing. The record stays so that the copy can still be restored: fix the \
             cause and run this command again."
        );
        let would = kept_warning(".socket/manifest.json", &cargo, "a blob is missing", true);
        assert!(
            would.detail.contains("its record would be left in")
                && would.detail.ends_with("a blob is missing."),
            "{}",
            would.detail
        );
    }

    /// An original the rollback downloaded leaves with the record; a blob
    /// that was there, and anything that is not a file, stays.
    #[tokio::test]
    async fn only_a_blob_the_rollback_added_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs");
        tokio::fs::create_dir(&blobs).await.unwrap();
        tokio::fs::write(blobs.join("kept"), "a").await.unwrap();
        let before = blob_names(&blobs).await;
        tokio::fs::write(blobs.join("downloaded"), "b")
            .await
            .unwrap();
        tokio::fs::create_dir(blobs.join("a-directory"))
            .await
            .unwrap();
        remove_new_blobs(&blobs, before.as_ref()).await;
        let mut left: Vec<_> = blob_names(&blobs).await.unwrap().into_iter().collect();
        left.sort();
        assert_eq!(left, ["a-directory", "kept"]);

        // A directory the rollback created goes with its last blob, and
        // stays while it holds anything else.
        let fresh = dir.path().join("fresh");
        assert!(blob_names(&fresh).await.is_none());
        tokio::fs::create_dir(&fresh).await.unwrap();
        tokio::fs::write(fresh.join("downloaded"), "b")
            .await
            .unwrap();
        remove_new_blobs(&fresh, None).await;
        assert!(!fresh.exists());
        remove_new_blobs(&fresh, None).await;
        tokio::fs::create_dir_all(fresh.join("a-directory"))
            .await
            .unwrap();
        remove_new_blobs(&fresh, None).await;
        assert!(fresh.join("a-directory").exists());
    }

    #[test]
    fn the_detail_names_the_file_to_commit_and_an_emptied_manifest() {
        let one = ["pkg:npm/a@1.0.0".to_string()];
        assert_eq!(
            dropped_detail(".socket/manifest.json", &one, true, false, ""),
            "1 manifest record removed from .socket/manifest.json, because the hosted pin for \
             it names another patch: pkg:npm/a@1.0.0. Commit .socket/manifest.json with the \
             lockfiles. The manifest holds no other patch, so `socket-patch apply` has nothing \
             left to do in this project."
        );
        let two = ["pkg:npm/a@1.0.0".to_string(), "pkg:npm/b@1.0.0".to_string()];
        assert_eq!(
            dropped_detail(".socket/manifest.json", &two, false, false, ""),
            "2 manifest records removed from .socket/manifest.json, because the hosted pins \
             for them name other patches: pkg:npm/a@1.0.0, pkg:npm/b@1.0.0. Commit \
             .socket/manifest.json with the lockfiles."
        );
        assert_eq!(
            dropped_detail(".socket/manifest.json", &one, true, true, ""),
            "1 manifest record would be removed from .socket/manifest.json, because the hosted \
             pin for it names another patch: pkg:npm/a@1.0.0"
        );
    }
}
