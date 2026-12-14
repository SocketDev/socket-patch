use clap::Args;
use socket_patch_core::api::blob_fetcher::{
    fetch_blobs_replacing, format_fetch_failures, format_fetch_successes, get_corrupt_blobs,
    get_missing_blobs, legacy_dir_exists, preview_legacy_restore, restore_from_legacy_dir,
    ArtifactNoun, BLOB, DIFF_ARCHIVE, LEGACY_BLOBS_DIR, PACKAGE_ARCHIVE,
};
use socket_patch_core::api::client::{get_api_client_with_overrides, ApiClient};
use socket_patch_core::manifest::cleanup_blobs::{
    format_all_in_use, format_cleanup_result_for, ArtifactReferences, CleanupResult,
};
use socket_patch_core::manifest::operations::{manifest_exists, read_manifest};
use socket_patch_core::telemetry::{
    track_patch_repair_failed, track_patch_repaired, TelemetryAuth,
};
use std::path::Path;
use std::time::Duration;

use crate::args::{apply_env_toggles, parse_bool_flag, GlobalArgs};
use crate::commands::lock_cli::{acquire_or_emit, error_envelope};
use crate::json_envelope::{
    Command, Envelope, EnvelopeError, GcReport, PatchAction, PatchEvent, Status,
};
use crate::ui::sweep_failure;

#[derive(Args)]
pub struct RepairArgs {
    #[command(flatten)]
    pub common: GlobalArgs,

    /// Only download missing artifacts; skip the cleanup phase.
    /// Incompatible with `--offline`.
    //
    // The cleanup phase is the `.socket/` sweeps and the registry-entry
    // cleanup (`commands::registry_gc`).
    //
    // clap's default bool parser rejects `SOCKET_DOWNLOAD_ONLY=1`.
    #[arg(
        long = "download-only",
        env = "SOCKET_DOWNLOAD_ONLY",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub download_only: bool,
}

pub async fn run(args: RepairArgs) -> i32 {
    apply_env_toggles(&args.common);

    if args.common.offline && args.download_only {
        return crate::json_envelope::usage_error(
            Command::Repair,
            args.common.json,
            args.common.dry_run,
            "invalid_args",
            "--offline and --download-only are mutually exclusive",
        );
    }

    let manifest_path = args.common.resolved_manifest_path();

    // The lockfile scan (`scan_vendor_references` opens every wiring file)
    // runs at most once per repair: the existence gate below needs it only
    // for a ledger-less project, and that result is reused under the lock.
    let mut vendor_references: Option<Vec<(String, String, String)>> = None;

    // Only a missing file is "no manifest"; one repair cannot even stat is
    // unreadable, not a project with nothing to repair.
    let manifest_present = match manifest_exists(&manifest_path).await {
        Ok(present) => present,
        Err(e) => {
            let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
            track_patch_repair_failed(
                &err.code,
                &err.message,
                &TelemetryAuth::from_credentials(None, None),
            )
            .await;
            if args.common.json {
                let env = error_envelope(
                    Command::Repair,
                    args.common.dry_run,
                    &err.code,
                    &err.message,
                );
                crate::ui::print_json(&env.to_value());
            } else {
                eprintln!("Error: {}", crate::ui::sentence_case(&err.message));
            }
            return 1;
        }
    };
    if !manifest_present {
        // Hosted mode leaves no local artifacts to repair: the lockfiles
        // point at patch.socket.dev URLs, not `.socket/vendor/...`, and
        // there is no manifest or vendor ledger. A project whose only trace
        // is its hosted lockfile pins (or a pre-v5 `redirect-state.json`)
        // is therefore a no-op for repair — exit success with an
        // informational skip rather than the `manifest_not_found` error a
        // bare directory would get. Only cheap existence probes (and the
        // read-only lockfile scans) run before the lock, so a project with
        // nothing to repair never grows `.socket/`.
        let state_file = args
            .common
            .project_root()
            .join(socket_patch_core::vendor::VENDOR_STATE_REL);
        // Only a missing ledger is "no ledger": one that cannot even be
        // stat'd is a trace, and the run's first read of it reports it.
        let mut has_vendor_traces = !matches!(tokio::fs::try_exists(&state_file).await, Ok(false));
        if !has_vendor_traces {
            let refs = crate::commands::vendored_backend::repair::scan_vendor_references(
                &args.common.project_root(),
            )
            .await;
            has_vendor_traces = !refs.is_empty();
            vendor_references = Some(refs);
        }
        if !has_vendor_traces {
            let legacy_ledger = args
                .common
                .project_root()
                .join(socket_patch_core::patch::redirect::REDIRECT_STATE_REL);
            // What is left of a pnpm registry route is hosted state too: a
            // project whose patched packages all left its lock still holds
            // the route's entries, which the cleanup phase takes out.
            let route = !args.download_only
                && crate::commands::registry_gc::route_present(&args.common).await;
            let hosted = route
                || tokio::fs::metadata(&legacy_ledger).await.is_ok()
                || !crate::commands::hosted_inventory(&args.common, &args.common.project_root())
                    .await
                    .is_empty();
            if hosted {
                let registry = match route {
                    true => match hosted_registry_cleanup(&args).await {
                        Ok(cleanup) => Some(cleanup),
                        Err(code) => return code,
                    },
                    false => None,
                };
                let msg = HOSTED_ONLY_REASON;
                if args.common.json {
                    let mut env = Envelope::new(Command::Repair);
                    env.dry_run = args.common.dry_run;
                    env.record(
                        PatchEvent::artifact(PatchAction::Skipped)
                            .with_reason("redirect_only_project", msg),
                    );
                    if let Some((swept, commit_recovery)) = registry {
                        record_registry_cleanup(&mut env, &swept, args.common.dry_run);
                        env.set_gc(GcReport {
                            removed_registry_entries: swept.entries.len(),
                            ..GcReport::default()
                        });
                        env.warnings.extend(commit_recovery);
                    }
                    crate::ui::print_json(&env.to_value());
                } else {
                    if let Some((swept, _)) = &registry {
                        print_registry_cleanup(&args.common, swept, false);
                    }
                    if !args.common.silent {
                        // The JSON reason keeps its period-less text.
                        println!("{msg}.");
                    }
                }
                return 0;
            }
            // Nothing to repair here; the project directories below that
            // keep local patch state are where this command has work (and
            // hosted ones are patched all the same, with nothing to repair).
            let below = if args.common.json || !args.common.silent {
                use crate::commands::projects_below::{patched, Depth, Work};
                let command = if args.download_only {
                    "repair --download-only"
                } else {
                    "repair"
                };
                patched(&args.common, Depth::All).await.advice(
                    &args.common,
                    command,
                    Work::Local,
                    &[],
                )
            } else {
                Default::default()
            };
            // `--json` keeps its `manifest_not_found` message; a person is
            // told what that means for the command they ran.
            if args.common.json {
                let msg = format!("Manifest not found at {}", manifest_path.display());
                let mut env = error_envelope(
                    Command::Repair,
                    args.common.dry_run,
                    "manifest_not_found",
                    &msg,
                );
                env.warnings.extend(below.warnings());
                crate::ui::print_json(&env.to_value());
            } else {
                eprintln!(
                    "Error: {}",
                    crate::ui::no_patches_message("repair", &args.common)
                );
                below.print();
            }
            return 1;
        }
    }

    // Acquire creates `.socket/` when needed (the vendor-only repair of a
    // ledger-less project); the guard's drop removes `apply.lock` and an
    // otherwise-empty `.socket/` on every exit path.
    let socket_dir = crate::args::socket_dir_of(&manifest_path, &args.common.cwd);
    let lock = match acquire_or_emit(
        &socket_dir,
        Command::Repair,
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

    // Lockfile references are read under the lock (a concurrent vendor run
    // rewrites them under the same lock) unless the gate above already
    // scanned this ledger-less project.
    let vendor_references = match vendor_references {
        Some(refs) => refs,
        None => {
            crate::commands::vendored_backend::repair::scan_vendor_references(
                &args.common.project_root(),
            )
            .await
        }
    };

    // The API client is built lazily: `repair_inner` constructs it only on
    // the download branch, so a run that downloads nothing (an invalid or
    // empty manifest, every artifact present, a dry run) never prints the
    // client's public-proxy advisory ahead of its own output.
    let mut client: Option<ApiClient> = None;
    let result = repair_inner(&args, &manifest_path, &mut client, vendor_references).await;
    // A vendored Go copy may be back on disk, also when the repair failed.
    let ignored = crate::commands::sync_bazelignore(&args.common, true).await;
    let auth_fallback = client
        .as_ref()
        .and_then(crate::commands::vex_sources::api_auth_fallback_warning);

    // Telemetry follows the download phase's client when one was built.
    // A repair that downloaded nothing takes the route from the credential
    // chain alone, as apply/rollback/remove do: a client is never built,
    // and the org never looked up, only to address an event.
    let telemetry = client
        .as_ref()
        .map_or_else(|| args.common.telemetry_auth(), TelemetryAuth::for_client);

    match result {
        Ok((mut env, counts)) => {
            env.warnings.extend(commit_recovery);
            env.warnings.extend(auth_fallback);
            env.warnings.extend(ignored);
            let had_failure = matches!(env.status, Status::PartialFailure | Status::Error);
            if had_failure {
                // The envelope's own error code when it has one; a run
                // with failed events and no top-level error is
                // `repair_failed`.
                let code = env
                    .error
                    .as_ref()
                    .map_or("repair_failed", |e| e.code.as_str());
                track_patch_repair_failed(
                    code,
                    "One or more artifacts failed to download",
                    &telemetry,
                )
                .await;
            } else {
                track_patch_repaired(
                    counts.downloaded,
                    counts.cleaned,
                    counts.bytes_freed,
                    &telemetry,
                )
                .await;
            }
            if args.common.json {
                crate::ui::print_json(&env.to_value());
            }
            i32::from(had_failure)
        }
        Err(e) => {
            track_patch_repair_failed(&e.code, &e.message, &telemetry).await;
            if args.common.json {
                let mut env =
                    error_envelope(Command::Repair, args.common.dry_run, &e.code, &e.message);
                env.warnings.extend(commit_recovery);
                env.warnings.extend(ignored);
                crate::ui::print_json(&env.to_value());
            } else {
                eprintln!("Error: {}", e.message);
            }
            1
        }
    }
}

/// The cleanup phase of a project whose only patch state is hosted: what
/// is left of a pnpm registry route that no lockfile uses any more goes
/// (see [`crate::commands::registry_gc`]). Answers the sweep and what
/// taking the lock did about an interrupted run's commit; `Err` is the
/// exit code after a lock failure, already reported.
///
/// The sweep is previewed first, so a project with nothing to take out
/// (and every dry run) takes no lock and gains no `.socket/`.
async fn hosted_registry_cleanup(
    args: &RepairArgs,
) -> Result<
    (
        crate::commands::registry_gc::RegistryGc,
        Option<crate::json_envelope::RunWarning>,
    ),
    i32,
> {
    use crate::commands::registry_gc::sweep;

    let preview = sweep(&args.common, true).await;
    if args.common.dry_run || preview.entries.is_empty() {
        return Ok((preview, None));
    }
    let manifest_path = args.common.resolved_manifest_path();
    let socket_dir = crate::args::socket_dir_of(&manifest_path, &args.common.cwd);
    let lock = acquire_or_emit(
        &socket_dir,
        Command::Repair,
        args.common.json,
        false,
        Duration::from_secs(args.common.lock_timeout.unwrap_or(0)),
    )?;
    let swept = sweep(&args.common, false).await;
    Ok((
        swept,
        crate::commands::lock_cli::commit_recovery_warning(&lock),
    ))
}

/// The registry cleanup in `env`: one event per entry taken out, and the
/// sweep's warnings.
fn record_registry_cleanup(
    env: &mut Envelope,
    swept: &crate::commands::registry_gc::RegistryGc,
    dry_run: bool,
) {
    crate::commands::registry_gc::record(env, &swept.entries, dry_run);
    for (code, detail) in &swept.warnings {
        env.warn(*code, detail.clone());
    }
}

/// The registry cleanup for a person: the entries taken out on stdout
/// (after a blank line when `separated`), the sweep's warnings on stderr
/// (even under `--silent`: they are why something was not cleaned).
/// Returns whether stdout gained a line.
fn print_registry_cleanup(
    common: &GlobalArgs,
    swept: &crate::commands::registry_gc::RegistryGc,
    separated: bool,
) -> bool {
    for (_, detail) in &swept.warnings {
        eprintln!("Warning: {detail}");
    }
    let lines = crate::commands::registry_gc::lines(&swept.entries, common.dry_run);
    if common.silent || lines.is_empty() {
        return false;
    }
    if separated {
        println!();
    }
    for line in lines {
        println!("{line}");
    }
    true
}

/// Aggregate counts surfaced by `repair_inner` for telemetry use.
struct RepairCounts {
    downloaded: usize,
    cleaned: usize,
    bytes_freed: u64,
}

/// How many missing ids the offline warning lists.
const OFFLINE_LIST_CAP: usize = 5;
/// How many missing ids the dry-run preview lists.
const DRY_RUN_LIST_CAP: usize = 10;

/// `  - <id>` lines for `ids`, sorted (they come from a `HashSet`), at
/// most `cap` of them, then `  ... and N more`.
fn format_id_list(ids: &[String], cap: usize) -> Vec<String> {
    let mut sorted: Vec<&String> = ids.iter().collect();
    sorted.sort();
    let mut lines: Vec<String> = sorted
        .iter()
        .take(cap)
        .map(|id| format!("  - {}", BLOB.display_id(id)))
        .collect();
    if sorted.len() > cap {
        lines.push(format!("  ... and {} more", sorted.len() - cap));
    }
    lines
}

/// `Found 2 missing blobs` / `Found 1 corrupt blob`.
fn format_found(n: usize, fault: BlobFault) -> String {
    format!(
        "Found {}",
        BLOB.count(n)
            .replacen(' ', &format!(" {} ", fault.word()), 1)
    )
}

/// Why a hosted-only project has nothing to repair (the JSON skip
/// reason; the human line adds the period).
const HOSTED_ONLY_REASON: &str = "Hosted patches need no local repair; re-run \
    `scan --mode hosted` to refresh the lockfile (it also re-checks for stale \
    pre-hosted installs)";

/// Step 1's line when no patch artifact is missing: why there is nothing
/// to download (no manifest, as in a vendored-only project, or an empty
/// one), or that everything is on disk.
fn format_nothing_missing(
    manifest: Option<&socket_patch_core::manifest::schema::PatchManifest>,
) -> String {
    match manifest {
        None => "No manifest; no patch artifacts to download.".to_string(),
        Some(m) if m.patches.is_empty() => {
            "No patches in manifest; nothing to download.".to_string()
        }
        Some(_) => format!("All {} are present locally.", BLOB.many),
    }
}

/// What `repair` says about blobs copied (or, in a dry run, that would be
/// copied) from the legacy `.socket/blob/` folder into `.socket/blobs/`.
/// A real run adds what is left to the user: commit the new folder. A dry
/// run copied nothing, so it has nothing to commit.
fn format_legacy_copy(count: usize, dry_run: bool) -> String {
    let blobs = BLOB.count(count);
    if dry_run {
        format!("Would copy {blobs} from `.socket/{LEGACY_BLOBS_DIR}/` to `.socket/blobs/`.")
    } else {
        format!(
            "Copied {blobs} from `.socket/{LEGACY_BLOBS_DIR}/` to `.socket/blobs/`. Commit \
             `.socket/blobs/`; `.socket/{LEGACY_BLOBS_DIR}/` can then be deleted."
        )
    }
}

/// Why a referenced blob has to be downloaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlobFault {
    /// No `.socket/blobs/<hash>` entry.
    Missing,
    /// The entry's bytes no longer hash to its name.
    Corrupt,
}

impl BlobFault {
    /// `"missing"` / `"corrupt"`, as printed and as `details.state`.
    fn word(self) -> &'static str {
        match self {
            BlobFault::Missing => "missing",
            BlobFault::Corrupt => "corrupt",
        }
    }

    /// The `errorCode` of a blob `--offline` could not restore.
    fn offline_code(self) -> &'static str {
        match self {
            BlobFault::Missing => "offline_missing_sources",
            BlobFault::Corrupt => "blob_corrupt",
        }
    }
}

/// The `--offline` error (stderr) for blobs with `fault` that cannot be
/// fetched.
fn format_offline_error(ids: &[String], fault: BlobFault) -> String {
    let verb = if ids.len() == 1 { "is" } else { "are" };
    let mut lines = vec![format!(
        "Error: {} {verb} {} (offline mode - not downloading):",
        BLOB.count(ids.len()),
        fault.word()
    )];
    lines.extend(format_id_list(ids, OFFLINE_LIST_CAP));
    lines.join("\n")
}

/// The `failed` event for one blob `--offline` could not restore.
fn offline_unrestored_event(hash: &str, fault: BlobFault) -> PatchEvent {
    PatchEvent::artifact(PatchAction::Failed)
        .with_error(
            fault.offline_code(),
            format!(
                "blob {hash} is {} and --offline is set; re-run `socket-patch repair` \
                 without --offline to download it",
                fault.word()
            ),
        )
        .with_details(serde_json::json!({ "hash": hash, "state": fault.word() }))
}

/// The cleanup phase's summary: one result block per kind that had
/// something to remove; otherwise a single line saying what was checked.
fn format_cleanup_summary(results: &[(ArtifactNoun, CleanupResult)], dry_run: bool) -> String {
    let removed: Vec<String> = results
        .iter()
        .filter(|(_, r)| r.blobs_removed > 0)
        .map(|(noun, r)| format_cleanup_result_for(r, dry_run, *noun))
        .collect();
    if !removed.is_empty() {
        return removed.join("\n");
    }
    let checked: Vec<String> = results
        .iter()
        .filter(|(_, r)| r.blobs_checked > 0)
        .map(|(noun, r)| noun.count(r.blobs_checked))
        .collect();
    if checked.is_empty() {
        return "Nothing to clean up.".to_string();
    }
    let total = results.iter().map(|(_, r)| r.blobs_checked).sum();
    format_all_in_use(&checked, total)
}

/// Did the vendored leg of a wet run restore files under `.socket/vendor/`
/// (`events` are its own)? A vendored artifact downloaded again (a
/// `rebuilt` event with `details.redownloaded`, which a dry run never
/// records), or the `.gitignore` / `.gitattributes` beside one (the
/// `vendor_git_metadata_written` advisory). Either leaves files to commit.
/// The other `rebuilt` events (a stray file swept from a JVM tree, a Bun
/// workspace member's copy) are no such restore.
fn restored_vendor_files(events: &[PatchEvent]) -> bool {
    events.iter().any(|e| {
        let redownloaded = || {
            let details = e.details.as_ref();
            details.is_some_and(|d| d["redownloaded"] == serde_json::json!(true))
        };
        (e.action == PatchAction::Rebuilt && redownloaded())
            || e.error_code.as_deref() == Some(socket_patch_core::vendor::GIT_METADATA_WRITTEN)
    })
}

/// The closing line of a human repair run. `offline_unrestored` counts the
/// missing or corrupt blobs `--offline` left as they were. `other_failure`
/// is a failure recorded elsewhere in the run (a vendored artifact that
/// could not be rebuilt): the run exits 1, so it must not close on "Repair
/// complete.".
fn format_final_line(
    download_failed: usize,
    offline_unrestored: usize,
    other_failure: bool,
    dry_run: bool,
) -> String {
    if download_failed > 0 {
        let verb = if download_failed == 1 { "was" } else { "were" };
        format!(
            "Repair finished with errors: {} {verb} not downloaded.",
            BLOB.count(download_failed)
        )
    } else if offline_unrestored > 0 {
        format!(
            "Repair finished with errors: {} could not be restored in offline mode. \
             Re-run without --offline to download {}.",
            BLOB.count(offline_unrestored),
            if offline_unrestored == 1 {
                "it"
            } else {
                "them"
            }
        )
    } else if other_failure {
        "Repair finished with errors.".to_string()
    } else if dry_run {
        "Dry run: no changes made.".to_string()
    } else {
        "Repair complete.".to_string()
    }
}

/// What one download pass did: how many blobs it had to fetch (the missing
/// ones and the corrupt ones), and how many of them it downloaded or
/// failed to.
#[derive(Default)]
struct DownloadPass {
    wanted: usize,
    downloaded: usize,
    failed: usize,
    /// `--offline`: every blob of the pass, none of which was fetched.
    offline_unrestored: Vec<(String, BlobFault)>,
}

/// Step 1's pass over the blobs to fetch (at least one): the `missing`
/// `afterHash` blobs and the `corrupt` cached ones, both sorted. The
/// `--offline` errors, the `--dry-run` preview, or the download into
/// `blobs_path` (a corrupt entry is replaced whole) and its result lines.
async fn download_pass(
    args: &RepairArgs,
    client: &mut Option<ApiClient>,
    missing: &[String],
    corrupt: &[String],
    blobs_path: &Path,
) -> DownloadPass {
    let quiet = args.common.json || args.common.silent;
    let wanted: Vec<String> = missing.iter().chain(corrupt).cloned().collect();
    let mut pass = DownloadPass {
        wanted: wanted.len(),
        ..DownloadPass::default()
    };
    let faults = [(missing, BlobFault::Missing), (corrupt, BlobFault::Corrupt)];
    if args.common.offline {
        for (ids, fault) in faults {
            // The run exits 1 over these, so they print even under
            // `--silent` (`--json` runs carry them in the envelope).
            if !ids.is_empty() && !args.common.json {
                eprintln!("{}", format_offline_error(ids, fault));
            }
            pass.offline_unrestored
                .extend(ids.iter().map(|id| (id.clone(), fault)));
        }
        return pass;
    }
    if !quiet {
        for (ids, fault) in faults {
            if !ids.is_empty() {
                println!("{}", format_found(ids.len(), fault));
            }
        }
    }
    if args.common.dry_run {
        if !quiet {
            println!();
            println!("Would download:");
            for line in format_id_list(&wanted, DRY_RUN_LIST_CAP) {
                println!("{line}");
            }
        }
        return pass;
    }
    let mut status = crate::ui::StatusLine::stderr(args.common.json, args.common.silent);
    status.set(format!("Downloading {}...", BLOB.count(wanted.len())));
    if client.is_none() {
        *client = Some(
            get_api_client_with_overrides(args.common.api_client_overrides())
                .await
                .0,
        );
    }
    let client = client.as_ref().expect("client built just above");
    let fetch_result = fetch_blobs_replacing(&wanted, blobs_path, client, None).await;
    status.finish();
    pass.downloaded = fetch_result.downloaded;
    pass.failed = fetch_result.failed;
    if !quiet {
        for line in format_fetch_successes(&fetch_result, BLOB) {
            println!("{line}");
        }
    }
    // Failures are error output: stderr, and not muted by `--silent`
    // (`--json` runs carry them in the envelope).
    if !args.common.json {
        for (i, line) in format_fetch_failures(&fetch_result, BLOB)
            .iter()
            .enumerate()
        {
            if i == 0 {
                eprintln!("Error: {line}");
            } else {
                eprintln!("{line}");
            }
        }
    }
    pass
}

async fn repair_inner(
    args: &RepairArgs,
    manifest_path: &Path,
    // Built lazily on the download branch (see `run`) and handed on to
    // the vendored phase, so one repair constructs at most one client and
    // prints the core client's "No SOCKET_API_TOKEN set" notice at most
    // once. Unit tests pass `&mut None`.
    client: &mut Option<ApiClient>,
    // `(eco, uuid, rel)` lockfile vendor references, scanned once by `run`.
    vendor_references: Vec<(String, String, String)>,
) -> Result<(Envelope, RepairCounts), EnvelopeError> {
    // `Ok(None)` = no manifest (vendor-only repair).
    let manifest = read_manifest(manifest_path)
        .await
        .map_err(|e| crate::json_envelope::manifest_load_error(manifest_path, &e))?;

    let socket_dir = crate::args::socket_dir_of(manifest_path, &args.common.cwd);
    let blobs_path = socket_dir.join("blobs");

    let quiet = args.common.json || args.common.silent;

    let mut downloaded_count = 0usize;
    let mut download_failed_count = 0usize;
    let mut blobs_checked = 0usize;
    let mut gc: Option<GcReport> = None;

    // The envelope is built up-front: the vendored-artifact phase records
    // its events inline; the download/cleanup aggregates are appended at
    // the end (event ordering is documented best-effort).
    let mut env = Envelope::new(Command::Repair);
    env.dry_run = args.common.dry_run;

    // Step 1: Check for and download missing per-file blobs.
    //
    // VENDORED-in-sync manifest entries are excluded: vendor flows keep
    // patch content in memory and the committed artifact IS the patch, so
    // a fully-vendored project legitimately has no `.socket/blobs` —
    // repair must not re-litter them (or fail trying). The
    // cleanup phase below still uses the FULL manifest, so it never sweeps
    // sources an in-place apply may need for rollback.
    // Loaded ONCE under the lock; the vendored phase below takes the raw
    // result (an unreadable ledger is ITS loud failure), while this scoping
    // degrades to "nothing vendored" — a corrupt ledger must not hide the
    // manifest's own missing sources.
    let ledger = socket_patch_core::vendor::load_state(&args.common.project_root()).await;
    let no_entries = std::collections::HashMap::new();
    let vendor_entries = ledger.as_ref().map(|s| &s.entries).unwrap_or(&no_entries);
    // Lockfile vendor references count as vendored even with no ledger
    // entry: the committed artifact is the patch, so a no-ledger repair
    // must not litter `.socket/` with sources for it (the vendored phase
    // reports the missing ledger instead).
    let referenced_uuids: std::collections::HashSet<String> = vendor_references
        .iter()
        .map(|(_, uuid, _)| uuid.clone())
        .collect();
    let scoped_manifest = manifest.as_ref().map(|m| {
        let patches = m
            .patches
            .iter()
            .filter(|(purl, rec)| {
                !referenced_uuids.contains(&rec.uuid)
                    && socket_patch_core::vendor::lookup_entry(vendor_entries, purl)
                        .is_none_or(|e| e.uuid != rec.uuid)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        socket_patch_core::manifest::schema::PatchManifest {
            patches,
            setup: m.setup.clone(),
        }
    });
    // A blob that is on disk is not thereby usable: one whose bytes no
    // longer hash to its name (a `core.autocrlf` checkout, a truncated
    // file) fails every `apply`, so it is fetched again like a missing one.
    let (missing_artifacts, corrupt_artifacts) = match &scoped_manifest {
        None => (Vec::new(), Vec::new()),
        Some(m) => {
            let sorted = |set: std::collections::HashSet<String>| {
                let mut ids: Vec<String> = set.into_iter().collect();
                ids.sort();
                ids
            };
            (
                sorted(get_missing_blobs(m, &blobs_path).await),
                sorted(get_corrupt_blobs(m, &blobs_path).await),
            )
        }
    };
    // Step 0.5: blobs an older commit layout left under `.socket/blob/`.
    // What `.socket/blobs/` lacks (or holds corrupt) and that folder holds
    // intact is copied over, not downloaded: it works offline, and for a
    // patch the server no longer serves. `apply` reads the folder as a
    // fallback on every run; this is what makes that one-off. The folder
    // itself is left as it is (it is the user's, and committed).
    //
    // By the FULL manifest, not the scoped one. A project `apply` stages
    // nothing for a vendored record, but a global one (`-g`) does: the
    // ledger owns the project's copies alone. That run reads the record's
    // files from the legacy folder, and its advisory must clear once this
    // has run. These are the user's own
    // committed files moving to the folder the CLI reads, not sources
    // fetched for a vendored project, and the sweep below keeps them (it
    // goes by the full manifest as well).
    let legacy_dir = socket_dir.join(LEGACY_BLOBS_DIR);
    let from_legacy = match manifest.as_ref() {
        Some(m) if legacy_dir_exists(&legacy_dir).await => {
            let mut wanted: Vec<String> = get_missing_blobs(m, &blobs_path)
                .await
                .into_iter()
                .chain(get_corrupt_blobs(m, &blobs_path).await)
                .collect();
            wanted.sort();
            if args.common.dry_run {
                preview_legacy_restore(wanted, &legacy_dir, &blobs_path).await
            } else {
                restore_from_legacy_dir(&wanted, &legacy_dir, &blobs_path).await
            }
        }
        _ => Vec::new(),
    };
    // A dry run copied nothing: what it would copy is still neither a
    // download nor an offline failure.
    let left = |ids: Vec<String>| -> Vec<String> {
        ids.into_iter()
            .filter(|id| !from_legacy.contains(id))
            .collect()
    };
    let (missing_artifacts, corrupt_artifacts) = (left(missing_artifacts), left(corrupt_artifacts));
    if !from_legacy.is_empty() {
        let line = format_legacy_copy(from_legacy.len(), args.common.dry_run);
        if !quiet {
            println!("{line}");
        }
        env.warn(
            crate::commands::fetch_stage::LEGACY_BLOB_DIR,
            line.trim_end_matches('.'),
        );
    }
    let nothing_to_fetch = missing_artifacts.is_empty() && corrupt_artifacts.is_empty();
    // Whether stdout already carries a line, so the blank separators
    // between sections never open the output (the offline errors go to
    // stderr).
    let mut stdout_started =
        !args.common.offline || nothing_to_fetch || (!from_legacy.is_empty() && !quiet);
    let primary = if nothing_to_fetch {
        // A dry run that would copy from the legacy folder has said so:
        // "all present" is not true until a real run.
        let would_copy = args.common.dry_run && !from_legacy.is_empty();
        if !quiet && !would_copy {
            println!("{}", format_nothing_missing(manifest.as_ref()));
        }
        DownloadPass::default()
    } else {
        download_pass(
            args,
            client,
            &missing_artifacts,
            &corrupt_artifacts,
            &blobs_path,
        )
        .await
    };
    let wanted_count = primary.wanted;
    downloaded_count += primary.downloaded;
    download_failed_count += primary.failed;
    // `--offline` never contacts the network, so a blob it found missing or
    // corrupt stays that way and the next `apply --offline` fails on it:
    // each is a failure of this run, not a note.
    for (hash, fault) in &primary.offline_unrestored {
        env.record(offline_unrestored_event(hash, *fault));
    }

    // Step 1.5: vendored artifacts — health-check the ledger and re-vendor
    // missing/corrupt artifacts through the vendored backend (the patch
    // service first, like `vendor`); lockfile vendor references with no
    // ledger entry are reported. Runs under `--download-only` too:
    // restoring artifacts IS repair's download half. The reference scan
    // and ledger load above are handed over, not repeated.
    let vendored_since = env.events.len();
    let vendor_redownloaded =
        crate::commands::vendored_backend::VendoredBackend::new(&args.common, None)
            .repair(
                crate::commands::vendored_backend::repair::RepairRequest {
                    manifest: manifest.as_ref(),
                    references: &vendor_references,
                    ledger,
                    client: &mut *client,
                },
                &mut env,
            )
            .await;
    // Vendored-leg events say so (`details.mode`), as in every envelope.
    crate::commands::vendored_backend::tag_event_mode(
        &mut env.events[vendored_since..],
        crate::commands::VENDORED_MODE_LABEL,
    );
    if !quiet && vendor_redownloaded > 0 {
        stdout_started = true;
        println!(
            "Redownloaded {}.",
            crate::ui::plural(
                vendor_redownloaded,
                "vendored artifact",
                "vendored artifacts"
            )
        );
    }

    // Step 2: Clean up unused artifacts across all three directories
    // (`.socket/diffs` and `.socket/packages` are obsolete: every file in
    // them goes). The summary prints once all three passes are in, so
    // "nothing to clean up" is only said when all three really are empty.
    if let (false, Some(manifest)) = (args.download_only, manifest.as_ref()) {
        let sweep = ArtifactReferences::active(manifest)
            .sweep(&socket_dir, args.common.dry_run)
            .await;
        let passes = [
            ("blob", BLOB, sweep.blobs),
            ("diff", DIFF_ARCHIVE, sweep.diffs),
            ("package", PACKAGE_ARCHIVE, sweep.packages),
        ];
        let mut results: Vec<(ArtifactNoun, CleanupResult)> = Vec::new();
        let mut ok: [Option<usize>; 3] = [None, None, None];
        for (slot, (label, noun, result)) in ok.iter_mut().zip(passes) {
            // A failed cleanup — the pass aborted, or it could not unlink
            // every orphan — is error output: `--silent` (suppress
            // NON-error output) must not mute it, and the JSON envelope
            // must carry it — a bare `status: success` with no events is
            // indistinguishable from "nothing to clean". Recorded as an
            // informational skip (not `Failed`) to preserve the human
            // path's warn-and-continue contract: status stays success,
            // exit stays 0, and the loop goes on to the next directory.
            // A pass that swept past unlink failures still counts what it
            // did reclaim.
            if let Some(detail) = sweep_failure(label, &result) {
                if !args.common.json {
                    eprintln!("Warning: {detail}");
                }
                env.record(
                    PatchEvent::artifact(PatchAction::Skipped)
                        .with_reason("cleanup_failed", detail),
                );
            }
            if let Ok(cleanup_result) = result {
                blobs_checked += cleanup_result.blobs_checked;
                *slot = Some(results.len());
                results.push((noun, cleanup_result));
            }
        }
        let pass = |i: usize| ok[i].map(|at| &results[at].1);
        gc = Some(GcReport::from_passes(pass(0), pass(1), pass(2)));
        if !quiet {
            if stdout_started {
                println!();
            }
            stdout_started = true;
            println!("{}", format_cleanup_summary(&results, args.common.dry_run));
        }
    }
    // The cleanup phase also takes out what is left of hosted mode's pnpm
    // registry route that no lockfile uses any more (a project can hold
    // agent or vendored patches beside hosted ones). From the lockfiles
    // alone, under the lock this run holds; `--download-only` skips it
    // with the rest of the phase.
    if !args.download_only && crate::commands::registry_gc::route_present(&args.common).await {
        let swept = crate::commands::registry_gc::sweep(&args.common, args.common.dry_run).await;
        record_registry_cleanup(&mut env, &swept, args.common.dry_run);
        gc.get_or_insert_with(GcReport::default)
            .removed_registry_entries = swept.entries.len();
        if !args.common.json {
            stdout_started |= print_registry_cleanup(&args.common, &swept, stdout_started);
        }
    }

    if !quiet {
        // The blank separator goes to the same stream as the final line,
        // so a piped stdout never ends in a stray blank line when the
        // line itself goes to stderr.
        let other_failure = matches!(env.status, Status::PartialFailure | Status::Error);
        let line = format_final_line(
            download_failed_count,
            primary.offline_unrestored.len(),
            other_failure,
            args.common.dry_run,
        );
        if download_failed_count > 0 || other_failure {
            if stdout_started {
                eprintln!();
            }
            eprintln!("{line}");
        } else {
            if stdout_started {
                println!();
            }
            println!("{line}");
        }
        // Files restored under `.socket/vendor/` are in this checkout
        // alone until they are committed: a fresh clone still fails
        // `vendor --check` (#2471).
        if restored_vendor_files(&env.events[vendored_since..]) {
            for line in crate::ui::next_steps_restored() {
                println!("{line}");
            }
        }
    }

    // Translate the aggregate counts into envelope events. `repair`
    // operates on artifacts (not specific patches), so events use the
    // `PatchEvent::artifact` form (no PURL/UUID).
    //
    // Only the online path downloads (or, in dry-run, *would* download).
    // In offline mode nothing is fetched, so there is no download or
    // would-download event: each blob it could not restore is a `failed`
    // event of its own, recorded above.
    if downloaded_count > 0 || (!args.common.offline && args.common.dry_run && wanted_count > 0) {
        let (action, count) = if args.common.dry_run {
            (PatchAction::Verified, wanted_count)
        } else {
            (PatchAction::Downloaded, downloaded_count)
        };
        let mut details = serde_json::json!({
            "count": count,
            // Always "file"; kept for the event's shape.
            "downloadMode": "file",
        });
        // How many of the pass's blobs were on disk but corrupt (the human
        // path's "Found N corrupt blobs"); absent when none were.
        if !corrupt_artifacts.is_empty() {
            details["corrupt"] = corrupt_artifacts.len().into();
        }
        env.record(PatchEvent::artifact(action).with_details(details));
    }
    if download_failed_count > 0 {
        env.record(PatchEvent::artifact(PatchAction::Failed).with_error(
            "download_failed",
            format!("{} failed to download", BLOB.count(download_failed_count)),
        ));
        env.mark_partial_failure();
    }
    // `None` when no sweep ran (`--download-only`, no manifest): no `gc`.
    let swept = gc.is_some();
    let gc = gc.unwrap_or_default();
    if gc.total_removed() > 0 {
        let cleanup_action = if args.common.dry_run {
            PatchAction::Verified
        } else {
            PatchAction::Removed
        };
        // Pushed directly rather than via `env.record`, as remove's GC
        // carrier is: `summary.removed` / `summary.verified` count patch
        // entries, and the sweep's totals live in `gc` (with the byte
        // count mirrored into `summary.bytesFreed`).
        env.events.push(
            PatchEvent::artifact(cleanup_action)
                .with_bytes(gc.bytes_freed)
                .with_details(serde_json::json!({
                    "count": gc.total_removed(),
                    "checked": blobs_checked,
                })),
        );
    }
    if swept {
        env.set_gc(gc);
    }
    Ok((
        env,
        RepairCounts {
            downloaded: downloaded_count,
            cleaned: gc.total_removed(),
            bytes_freed: gc.bytes_freed,
        },
    ))
}

#[cfg(test)]
mod tests {
    //! Unit tests for `repair_inner` — the offline cleanup / event-recording
    //! core. These run without a network (all use `--offline`), exercising
    //! the orphan-cleanup and envelope-building paths directly so the
    //! contract is pinned independently of the binary harness.
    use super::*;
    use crate::args::GlobalArgs;
    use std::path::PathBuf;

    #[test]
    fn nothing_missing_line_says_why() {
        use socket_patch_core::manifest::schema::PatchManifest;
        assert_eq!(
            format_nothing_missing(None),
            "No manifest; no patch artifacts to download."
        );
        let empty = PatchManifest::new();
        assert_eq!(
            format_nothing_missing(Some(&empty)),
            "No patches in manifest; nothing to download."
        );
        let one: PatchManifest =
            serde_json::from_str(MANIFEST_JSON).expect("fixture manifest parses");
        assert!(!one.patches.is_empty());
        assert_eq!(
            format_nothing_missing(Some(&one)),
            "All blobs are present locally."
        );
    }

    const MANIFEST_JSON: &str = r#"{
      "patches": {
        "pkg:npm/__repair_unit__@1.0.0": {
          "uuid": "11111111-1111-4111-8111-111111111111",
          "exportedAt": "2024-01-01T00:00:00Z",
          "files": {
            "package/index.js": {
              "beforeHash": "0000000000000000000000000000000000000000000000000000000000000000",
              "afterHash":  "ec6300ae5bdb6ca9433c068514962f8f983e55f32803176f77d3e80a6345f147"
            }
          },
          "vulnerabilities": {},
          "description": "unit test patch",
          "license": "MIT",
          "tier": "free"
        }
      }
    }"#;

    /// The manifest's one `afterHash`: the git-sha256 of [`REFERENCED_BYTES`],
    /// so a blob written with them verifies.
    const REFERENCED_HASH: &str =
        "ec6300ae5bdb6ca9433c068514962f8f983e55f32803176f77d3e80a6345f147";
    const REFERENCED_BYTES: &[u8] = b"kept";

    #[test]
    fn referenced_hash_names_the_referenced_bytes() {
        assert_eq!(
            socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes(REFERENCED_BYTES),
            REFERENCED_HASH
        );
    }

    /// Write a `.socket/manifest.json` under `root` and return the socket dir.
    fn make_socket(root: &Path) -> PathBuf {
        let socket = root.join(".socket");
        std::fs::create_dir_all(&socket).unwrap();
        std::fs::write(socket.join("manifest.json"), MANIFEST_JSON).unwrap();
        socket
    }

    fn write_blob(socket: &Path, hash: &str, content: &[u8]) {
        let blobs = socket.join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(blobs.join(hash), content).unwrap();
    }

    /// Write an archive (`<name>.tar.gz`) under `socket/<subdir>`.
    fn write_archive(socket: &Path, subdir: &str, name: &str, content: &[u8]) {
        let dir = socket.join(subdir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.tar.gz")), content).unwrap();
    }

    // The single UUID referenced by `MANIFEST_JSON` above.
    const REFERENCED_UUID: &str = "11111111-1111-4111-8111-111111111111";

    fn offline_args(cwd: &Path) -> RepairArgs {
        RepairArgs {
            common: GlobalArgs {
                cwd: cwd.to_path_buf(),
                manifest_path: ".socket/manifest.json".to_string(),
                offline: true,
                json: true,
                ..GlobalArgs::default()
            },
            download_only: false,
        }
    }

    /// True when `env` carries the download / would-download artifact event
    /// (identified by its `details.downloadMode` field, unique to that event).
    fn has_download_event(env: &Envelope) -> bool {
        env.events.iter().any(|e| {
            e.details
                .as_ref()
                .and_then(|d| d.get("downloadMode"))
                .is_some()
        })
    }

    /// The `failed` events for blobs `--offline` could not restore, as
    /// `(errorCode, details.hash, details.state)`.
    fn unrestored(env: &Envelope) -> Vec<(String, String, String)> {
        env.events
            .iter()
            .filter(|e| e.action == PatchAction::Failed)
            .map(|e| {
                let detail = |key: &str| {
                    e.details
                        .as_ref()
                        .and_then(|d| d.get(key))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                (
                    e.error_code.clone().unwrap_or_default(),
                    detail("hash"),
                    detail("state"),
                )
            })
            .collect()
    }

    /// `--offline` cannot fetch a missing blob, and the next
    /// `apply --offline` fails on it: the run is a failure that names the
    /// blob, never a download or would-download event, dry run or not.
    #[tokio::test]
    async fn offline_missing_blob_fails_the_run_and_is_named() {
        for dry_run in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let socket = make_socket(tmp.path());
            // No blob on disk → the manifest's afterHash is "missing".
            let mut args = offline_args(tmp.path());
            args.common.dry_run = dry_run;

            let (env, counts) =
                repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                    .await
                    .expect("repair_inner");

            assert!(
                !has_download_event(&env),
                "dry_run={dry_run}: events={:?}",
                env.events
            );
            assert_eq!(counts.downloaded, 0);
            assert_eq!(env.status, Status::PartialFailure, "dry_run={dry_run}");
            assert_eq!(
                unrestored(&env),
                vec![(
                    "offline_missing_sources".to_string(),
                    REFERENCED_HASH.to_string(),
                    "missing".to_string()
                )],
                "dry_run={dry_run}"
            );
        }
    }

    /// A blob that is on disk with the wrong bytes (here the CRLF form a
    /// `core.autocrlf` checkout leaves) is not "present": offline it is a
    /// named failure, and the bad file is left for an online repair.
    #[tokio::test]
    async fn offline_corrupt_blob_fails_the_run_and_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());
        write_blob(&socket, REFERENCED_HASH, b"ke\r\npt");

        let args = offline_args(tmp.path());
        let (env, counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        assert_eq!(counts.downloaded, 0);
        assert_eq!(env.status, Status::PartialFailure);
        assert_eq!(
            unrestored(&env),
            vec![(
                "blob_corrupt".to_string(),
                REFERENCED_HASH.to_string(),
                "corrupt".to_string()
            )]
        );
        assert_eq!(
            std::fs::read(socket.join("blobs").join(REFERENCED_HASH)).unwrap(),
            b"ke\r\npt",
            "offline repair never deletes what it cannot replace"
        );
    }

    /// An online dry run previews the re-download of a corrupt blob like
    /// that of a missing one, and says how many were corrupt.
    #[tokio::test]
    async fn online_dry_run_previews_the_redownload_of_a_corrupt_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());
        write_blob(&socket, REFERENCED_HASH, b"truncat");
        let mut args = offline_args(tmp.path());
        args.common.offline = false;
        args.common.dry_run = true;

        let (env, _counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        let preview = env
            .events
            .iter()
            .find(|e| e.action == PatchAction::Verified)
            .and_then(|e| e.details.clone())
            .expect("a would-download event");
        assert_eq!(preview["count"], 1);
        assert_eq!(preview["corrupt"], 1);
        assert_eq!(env.status, Status::Success);
    }

    /// The online dry-run path *should* still preview the download — this
    /// pins that the offline gate didn't over-correct. We can't hit the
    /// network here, but `repair_inner`'s dry-run branch records the event
    /// from the missing-artifact list without contacting the server.
    #[tokio::test]
    async fn online_dry_run_records_would_download_event() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());
        let mut args = offline_args(tmp.path());
        args.common.offline = false;
        args.common.dry_run = true;

        let (env, _counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        assert!(
            has_download_event(&env),
            "online dry-run must preview the download; events={:?}",
            env.events
        );
    }

    /// Regression for the dropped `bytes_freed`: cleanup of an orphan blob
    /// must report the reclaimed byte count up through `RepairCounts` so the
    /// telemetry `bytes_freed` field is non-zero (it was hardcoded to 0).
    #[tokio::test]
    async fn cleanup_reports_bytes_freed_and_removed_count() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());
        write_blob(&socket, REFERENCED_HASH, b"kept");
        let orphan_hash = "deadbeef".repeat(8); // 64 hex chars
        let orphan_bytes = b"orphaned content bytes";
        write_blob(&socket, &orphan_hash, orphan_bytes);

        let args = offline_args(tmp.path());
        let (env, counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        assert_eq!(counts.cleaned, 1, "one orphan should be cleaned");
        assert_eq!(
            counts.bytes_freed,
            orphan_bytes.len() as u64,
            "bytes_freed must reflect the reclaimed orphan size"
        );
        // The referenced blob survives; the orphan is gone.
        assert!(socket.join("blobs").join(REFERENCED_HASH).exists());
        assert!(!socket.join("blobs").join(&orphan_hash).exists());
        // The sweep is the envelope's `gc` (bytes mirrored into the
        // summary) plus one carrier event; `summary.removed` counts patch
        // entries, so the carrier does not bump it.
        assert_eq!(
            env.gc,
            Some(GcReport {
                removed_blobs: 1,
                removed_diff_archives: 0,
                removed_package_archives: 0,
                bytes_freed: orphan_bytes.len() as u64,
                removed_registry_entries: 0,
            })
        );
        assert_eq!(env.summary.bytes_freed, orphan_bytes.len() as u64);
        assert_eq!(env.summary.removed, 0);
        let carrier = env
            .events
            .iter()
            .find(|e| e.action == PatchAction::Removed)
            .expect("a Removed carrier event");
        assert_eq!(carrier.bytes, Some(orphan_bytes.len() as u64));
    }

    /// `--download-only` skips the cleanup pass, so an orphan blob survives
    /// and `bytes_freed` stays zero. (Run without `--offline`, which is
    /// mutually exclusive; the manifest's blob is present so the online
    /// download phase has nothing to fetch and never touches the network.)
    #[tokio::test]
    async fn download_only_skips_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());
        write_blob(&socket, REFERENCED_HASH, b"kept");
        let orphan_hash = "feedface".repeat(8);
        write_blob(&socket, &orphan_hash, b"orphan");

        let mut args = offline_args(tmp.path());
        args.common.offline = false;
        args.download_only = true;

        let (env, counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        assert_eq!(counts.cleaned, 0, "download-only must skip cleanup");
        assert_eq!(env.gc, None, "no sweep ran, so no `gc`");
        assert_eq!(counts.bytes_freed, 0);
        assert!(
            socket.join("blobs").join(&orphan_hash).exists(),
            "orphan must survive when cleanup is skipped"
        );
    }

    /// Cleanup must sweep every obsolete `.socket/diffs/` and
    /// `.socket/packages/` archive (nothing reads them since v5, so even
    /// one named after a manifest UUID goes) in addition to blobs, and the
    /// reclaimed
    /// counts/bytes from all three directories must aggregate into a single
    /// `RepairCounts`. Guards against a regression where a cleanup pass uses
    /// the wrong directory or drops its tallies.
    #[tokio::test]
    async fn cleanup_sweeps_diff_and_package_archives() {
        let tmp = tempfile::tempdir().unwrap();
        let socket = make_socket(tmp.path());

        // Archives named after the manifest UUID are swept too: the diff
        // download path is gone, so a stale referenced diff archive is junk.
        let stale_diff = b"stale diff"; // 10 bytes
        write_archive(&socket, "diffs", REFERENCED_UUID, stale_diff);
        let legacy_pkg = b"legacy package"; // 14 bytes
        write_archive(&socket, "packages", REFERENCED_UUID, legacy_pkg);

        // Orphan archives (unknown UUIDs) must be swept.
        let orphan_diff = b"orphan diff archive bytes"; // 25 bytes
        let orphan_pkg = b"orphan package bytes!!"; // 22 bytes
        write_archive(
            &socket,
            "diffs",
            "99999999-9999-4999-8999-999999999999",
            orphan_diff,
        );
        write_archive(
            &socket,
            "packages",
            "88888888-8888-4888-8888-888888888888",
            orphan_pkg,
        );

        let args = offline_args(tmp.path());
        let (env, counts) =
            repair_inner(&args, &socket.join("manifest.json"), &mut None, Vec::new())
                .await
                .expect("repair_inner");

        // Every archive goes, referenced or not.
        assert_eq!(counts.cleaned, 4, "all obsolete archives should be swept");
        assert_eq!(
            counts.bytes_freed,
            (orphan_diff.len() + orphan_pkg.len() + legacy_pkg.len() + stale_diff.len()) as u64,
            "bytes_freed must aggregate diff + package reclaim"
        );
        // Cleanup is reported once, per kind, in `gc`, plus a SINGLE batched
        // `removed` carrier event whose `details.count` carries the tally.
        // The carrier is not a removed patch entry, so `summary.removed`
        // stays 0.
        assert_eq!(
            env.gc,
            Some(GcReport {
                removed_blobs: 0,
                removed_diff_archives: 2,
                removed_package_archives: 2,
                bytes_freed: counts.bytes_freed,
                removed_registry_entries: 0,
            })
        );
        assert_eq!(env.summary.removed, 0, "the carrier bumps no counter");
        let removed = env
            .events
            .iter()
            .find(|e| matches!(e.action, PatchAction::Removed))
            .expect("a Removed artifact event");
        assert_eq!(
            removed
                .details
                .as_ref()
                .and_then(|d| d.get("count"))
                .and_then(serde_json::Value::as_u64),
            Some(4),
            "the batched removal event must report 4 swept artifacts"
        );

        assert!(
            !socket.join("diffs").exists(),
            "the emptied obsolete diffs dir is removed"
        );
        assert!(!socket
            .join("packages")
            .join(format!("{REFERENCED_UUID}.tar.gz"))
            .exists());
        assert!(!socket
            .join("diffs")
            .join("99999999-9999-4999-8999-999999999999.tar.gz")
            .exists());
        assert!(!socket
            .join("packages")
            .join("88888888-8888-4888-8888-888888888888.tar.gz")
            .exists());
    }

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn id_list_is_sorted_capped_and_honest_about_truncation() {
        // Sorted; a 64-hex hash cut to 12 + "...", a short one kept whole.
        let hashes = ids(&[&"b".repeat(64), "22"]);
        assert_eq!(
            format_id_list(&hashes, 5),
            vec!["  - 22", "  - bbbbbbbbbbbb..."]
        );
        let many: Vec<String> = (0..7).map(|i| format!("id{i}")).collect();
        let lines = format_id_list(&many, 5);
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[5], "  ... and 2 more");
        assert!(format_id_list(&[], 5).is_empty());
        // Byte 12 of this unvalidated manifest "hash" is inside a char:
        // it never panics and is counted in chars.
        assert_eq!(
            format_id_list(&ids(&["aéééééééé"]), 5),
            vec!["  - aéééééééé"]
        );
    }

    #[test]
    fn found_missing_line() {
        assert_eq!(format_found(1, BlobFault::Missing), "Found 1 missing blob");
        assert_eq!(
            format_found(12, BlobFault::Missing),
            "Found 12 missing blobs"
        );
        assert_eq!(format_found(2, BlobFault::Corrupt), "Found 2 corrupt blobs");
    }

    #[test]
    fn offline_error_singular_and_plural() {
        assert_eq!(
            format_offline_error(&ids(&["a"]), BlobFault::Missing),
            "Error: 1 blob is missing (offline mode - not downloading):\n  - a"
        );
        assert_eq!(
            format_offline_error(&ids(&["b", "a"]), BlobFault::Missing),
            "Error: 2 blobs are missing (offline mode - not downloading):\n  - a\n  - b"
        );
        assert_eq!(
            format_offline_error(&ids(&["a"]), BlobFault::Corrupt),
            "Error: 1 blob is corrupt (offline mode - not downloading):\n  - a"
        );
    }

    #[test]
    fn cleanup_summary_names_each_kind() {
        let checked = |n: usize| CleanupResult {
            blobs_checked: n,
            ..Default::default()
        };
        assert_eq!(
            format_cleanup_summary(
                &[
                    (BLOB, checked(0)),
                    (DIFF_ARCHIVE, checked(0)),
                    (PACKAGE_ARCHIVE, checked(0))
                ],
                false
            ),
            "Nothing to clean up."
        );
        assert_eq!(format_cleanup_summary(&[], false), "Nothing to clean up.");
        assert_eq!(
            format_cleanup_summary(&[(BLOB, checked(1)), (DIFF_ARCHIVE, checked(0))], false),
            "Checked 1 blob: in use."
        );
        assert_eq!(
            format_cleanup_summary(
                &[
                    (BLOB, checked(2)),
                    (DIFF_ARCHIVE, checked(1)),
                    (PACKAGE_ARCHIVE, checked(3))
                ],
                false
            ),
            "Checked 2 blobs, 1 diff archive and 3 package archives: all in use."
        );
        let orphan = CleanupResult {
            blobs_checked: 2,
            blobs_removed: 1,
            bytes_freed: 3,
            removed_blobs: vec!["3333.tar.gz".into()],
            ..Default::default()
        };
        let pkg = CleanupResult {
            blobs_checked: 1,
            blobs_removed: 1,
            bytes_freed: 2,
            removed_blobs: vec!["4444.tar.gz".into()],
            ..Default::default()
        };
        assert_eq!(
            format_cleanup_summary(
                &[
                    (BLOB, checked(0)),
                    (DIFF_ARCHIVE, orphan),
                    (PACKAGE_ARCHIVE, pkg)
                ],
                true
            ),
            "Would remove 1 unused diff archive (3 B freed)\n\
             Unused diff archives:\n  - 3333.tar.gz\n\
             Would remove 1 unused package archive (2 B freed)\n\
             Unused package archives:\n  - 4444.tar.gz"
        );
    }

    /// #2471: the commit step follows a run whose vendored leg restored
    /// files, and no other.
    #[test]
    fn restored_vendor_files_reads_rebuilds_and_written_metadata() {
        let purl = "pkg:gem/rack@3.2.9";
        let rebuilt = PatchEvent::new(PatchAction::Rebuilt, purl)
            .with_details(serde_json::json!({"path": "p", "redownloaded": true}));
        // A stray file swept from a JVM tree: nothing restored.
        let swept = PatchEvent::new(PatchAction::Rebuilt, purl)
            .with_details(serde_json::json!({"unindexedRemoved": ["x"]}));
        let written = PatchEvent::new(PatchAction::Skipped, purl).with_reason(
            socket_patch_core::vendor::GIT_METADATA_WRITTEN,
            "restored the pair",
        );
        let preview = PatchEvent::new(PatchAction::Verified, purl);
        let other =
            PatchEvent::new(PatchAction::Skipped, purl).with_reason("cargo_version_tagged", "x");
        assert!(restored_vendor_files(std::slice::from_ref(&rebuilt)));
        assert!(restored_vendor_files(&[other.clone(), written]));
        assert!(!restored_vendor_files(&[preview, other, swept]));
        assert!(!restored_vendor_files(&[]));
    }

    #[test]
    fn final_line_reflects_failures_and_dry_run() {
        assert_eq!(format_final_line(0, 0, false, false), "Repair complete.");
        assert_eq!(
            format_final_line(0, 0, false, true),
            "Dry run: no changes made."
        );
        assert_eq!(
            format_final_line(1, 0, false, false),
            "Repair finished with errors: 1 blob was not downloaded."
        );
        assert_eq!(
            format_final_line(2, 0, true, false),
            "Repair finished with errors: 2 blobs were not downloaded."
        );
        // Blobs `--offline` left missing or corrupt (exit 1), dry run or not.
        assert_eq!(
            format_final_line(0, 1, true, false),
            "Repair finished with errors: 1 blob could not be restored in offline mode. \
             Re-run without --offline to download it."
        );
        assert_eq!(
            format_final_line(0, 3, true, true),
            "Repair finished with errors: 3 blobs could not be restored in offline mode. \
             Re-run without --offline to download them."
        );
        // A failed vendored rebuild (exit 1) never closes on "complete".
        assert_eq!(
            format_final_line(0, 0, true, false),
            "Repair finished with errors."
        );
        assert_eq!(
            format_final_line(0, 0, true, true),
            "Repair finished with errors."
        );
    }

    #[test]
    fn help_has_no_developer_commentary() {
        use clap::CommandFactory;
        let mut cmd = crate::Cli::command();
        let help = cmd
            .find_subcommand_mut("repair")
            .expect("repair subcommand")
            .render_long_help()
            .to_string();
        assert!(
            help.contains("Only download missing artifacts; skip the cleanup phase."),
            "{help}"
        );
        for internal in [
            "value_parser",
            "GLOBAL_ARG_ENV_VARS",
            "`main`'s",
            "parse_bool_flag",
        ] {
            assert!(!help.contains(internal), "leaked {internal:?} into --help");
        }
    }
}
