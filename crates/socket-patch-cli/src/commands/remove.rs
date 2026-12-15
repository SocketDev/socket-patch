use clap::Args;
use socket_patch_core::api::blob_fetcher::{DIFF_ARCHIVE, PACKAGE_ARCHIVE};
use socket_patch_core::ledgers::hosted_pins_matching;
use socket_patch_core::manifest::cleanup_blobs::{
    format_bytes, format_cleanup_result_for, ArtifactReferences,
};
use socket_patch_core::manifest::operations::{manifest_exists, read_manifest, write_manifest};
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::patch::redirect::upstream::HostedPin;
use socket_patch_core::telemetry::{
    track_patch_remove_failed, track_patch_removed, PatchOutcome, TelemetryAuth, MODE_AGENT,
    MODE_HOSTED, MODE_VENDORED, OUTCOME_FAILED,
};
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::utils::target::Target;
use socket_patch_core::vendor::{
    load_state, RevertOpts, VendorEntry, VendorState, VENDOR_STATE_REL,
};
use std::collections::HashSet;
use std::time::Duration;

use super::rollback::{rollback_patches_inner, InnerSelection};
use crate::args::{apply_env_toggles, GlobalArgs, RunApiClient};
use crate::commands::hosted_unwind::{run_hosted_leg, HostedLegOutcome};
use crate::commands::lock_cli::acquire_or_emit;
use crate::commands::vendored_backend::{
    KeepCause, RevertedEntry, VendorRevertStep, VendoredBackend,
};
use crate::json_envelope::{
    Command, Envelope, EnvelopeError, GcReport, PatchAction, PatchEvent, PatchEventFile, Status,
};
use crate::ui::short_uuid;
use crate::ui::{plural, sweep_failure};

/// Vendor-ledger entries matching a remove target
/// ([`socket_patch_core::ledgers::Ledgers::matching`]), sorted by key for
/// deterministic event order. With the manifest, an entry the matched
/// manifest keys claim matches whatever patch generation it recorded;
/// the ledger-only path passes `None`.
fn vendor_entries_matching(
    state: &VendorState,
    manifest: Option<&PatchManifest>,
    target: &Target,
) -> Vec<(String, VendorEntry)> {
    socket_patch_core::ledgers::Ledgers {
        manifest,
        vendor: Some(state),
        ..Default::default()
    }
    .matching(target)
    .vendor
}

/// Drop every manifest entry matching `target` except `exclusions`
/// (drift-kept vendored purls, whose record must survive with their
/// vendored state). Returns the removed purls, sorted.
fn remove_matching(
    manifest: &mut PatchManifest,
    target: &Target,
    exclusions: &HashSet<String>,
) -> Vec<String> {
    let mut removed: Vec<String> = manifest
        .patches
        .iter()
        .filter(|(purl, patch)| {
            target.matches_patch(purl, &patch.uuid) && !exclusions.contains(*purl)
        })
        .map(|(purl, _)| purl.clone())
        .collect();
    removed.sort();
    for purl in &removed {
        manifest.patches.remove(purl);
    }
    removed
}

/// Print run-level advisories (`Warning: …`) on stderr — never under
/// `--silent` / `--json` (JSON carries them in the envelope's
/// `warnings[]`).
fn print_run_warnings(common: &GlobalArgs, warnings: &[(String, String)]) {
    if common.silent || common.json {
        return;
    }
    for (_, detail) in warnings {
        eprintln!("Warning: {detail}");
    }
}

/// `--preserve-state` restored hosted pins anyway (hosted has no
/// preservable local state): say so on stderr (`Note: …`, never under
/// `--silent` / `--json`) and return the `hosted_state_not_preservable`
/// run warning for the envelope's `warnings[]` — the same code
/// `rollback --preserve-state` reports.
fn note_hosted_state_not_preservable(common: &GlobalArgs) -> (String, String) {
    let warning = super::rollback::hosted_state_not_preservable_warning();
    if !common.silent && !common.json {
        eprintln!("Note: {}.", warning.1);
    }
    warning
}

/// Emit a `remove` error envelope and return. Used by the many error
/// paths in `run` so they all share the same JSON shape. `dry_run` rides
/// the envelope so preview failures report `dryRun: true`.
fn emit_error_envelope(json: bool, dry_run: bool, code: &str, message: String) {
    emit_error_envelope_with(json, dry_run, code, message, Vec::new());
}

/// [`emit_error_envelope`] with run `warnings` for the envelope.
fn emit_error_envelope_with(
    json: bool,
    dry_run: bool,
    code: &str,
    message: String,
    warnings: Vec<crate::json_envelope::RunWarning>,
) {
    if json {
        let mut env = Envelope::new(Command::Remove);
        env.dry_run = dry_run;
        env.mark_error(EnvelopeError::new(code, message));
        env.warnings = warnings;
        crate::ui::print_json(&env.to_value());
    } else {
        eprintln!("Error: {}", crate::ui::sentence_case(&message));
    }
}

/// The listing header above the patches a `remove` targets.
fn format_remove_header(
    identifier: &str,
    count: usize,
    variants: bool,
    dry_run: bool,
    preserve_state: bool,
    skip_rollback: bool,
) -> String {
    let will = if dry_run { "would be" } else { "will be" };
    let action = if preserve_state {
        format!("{will} rolled back (patch records preserved)")
    } else if skip_rollback {
        format!("{will} removed from the manifest (files are not rolled back)")
    } else {
        format!("{will} removed")
    };
    if variants {
        format!("{identifier} matches {count} release variants — all {action}:")
    } else {
        format!(
            "The following {} {action}:",
            if count == 1 { "patch" } else { "patches" }
        )
    }
}

/// The confirmation prompt, naming every leg the removal touches.
fn remove_prompt(
    count: usize,
    preserve_state: bool,
    skip_rollback: bool,
    vendored: usize,
    hosted: usize,
) -> String {
    let patches = plural(count, "patch", "patches");
    let its = if count == 1 { "its" } else { "their" };
    let mut clauses: Vec<String> = if preserve_state {
        vec![format!("roll back files for {patches}")]
    } else if skip_rollback {
        vec![format!(
            "remove {patches} from the manifest without rolling back {its} files"
        )]
    } else {
        vec![
            format!("remove {patches}"),
            format!("roll back {its} files"),
        ]
    };
    if vendored > 0 {
        let artifacts = plural(vendored, "vendored artifact", "vendored artifacts");
        clauses.push(if preserve_state {
            format!("unwire {artifacts}")
        } else {
            format!("revert {artifacts}")
        });
    }
    if hosted > 0 {
        clauses.push(format!(
            "unwind {}",
            plural(hosted, "hosted patch", "hosted patches")
        ));
    }
    let question = super::rollback::as_question(&super::rollback::join_clauses(&clauses));
    if preserve_state {
        format!("{question} (patch records will be preserved)")
    } else {
        question
    }
}

/// The nested rollback's result lines (not-installed entries are reported
/// separately, by [`format_not_installed_warning`]).
fn format_rollback_counts(dry_run: bool, rolled_back: usize, already: usize) -> Vec<String> {
    let mut lines = Vec::new();
    if rolled_back > 0 {
        let packages = plural(rolled_back, "package", "packages");
        lines.push(if dry_run {
            format!("Would roll back {packages}")
        } else {
            format!("Rolled back {packages}")
        });
    }
    if already > 0 {
        lines.push(format!(
            "{} already in original state",
            plural(already, "package", "packages")
        ));
    }
    lines
}

/// The crawler-miss warning for removed entries whose rollback was
/// skipped. Their records are gone, so no later `rollback` can find them
/// and the kept beforeHash blobs restore nothing by themselves: the remedy
/// named is a reinstall. Where those blobs exist in `.socket/blobs`
/// (`with_blobs`), it also says what they are still good for (a rollback
/// once the patch is recorded again) and for how long.
fn format_not_installed_warning(with_blobs: &[&str], without_blobs: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut group = |purls: &[&str], blobs_kept: bool| {
        if purls.is_empty() {
            return;
        }
        let one = purls.len() == 1;
        let mut remedy = if one {
            "To restore a copy this run did not find, reinstall the package".to_string()
        } else {
            "To restore copies this run did not find, reinstall the packages".to_string()
        };
        if blobs_kept {
            remedy.push_str(if one {
                ", or record the patch again with `socket-patch get` and roll it back; its \
                 original blobs stay in .socket/blobs only until the next blob cleanup \
                 (`repair`, `scan --prune`)"
            } else {
                ", or record the patches again with `socket-patch get` and roll them back; \
                 their original blobs stay in .socket/blobs only until the next blob \
                 cleanup (`repair`, `scan --prune`)"
            });
        }
        lines.push(String::new());
        lines.push(format!(
            "Warning: {} no matching installed package, so nothing was restored (a crawler \
             miss would look the same). {remedy}:",
            plural(purls.len(), "removed patch had", "removed patches had"),
        ));
        lines.extend(purls.iter().map(|p| format!("  - {p}")));
    };
    group(with_blobs, true);
    group(without_blobs, false);
    lines
}

/// The blob-sweep result line (plus the swept list on a dry run).
fn format_blob_sweep(
    removed: usize,
    bytes: u64,
    removed_blobs: &[String],
    dry_run: bool,
) -> String {
    let mut out = format!(
        "{} {} ({} {})",
        if dry_run { "Would remove" } else { "Removed" },
        plural(removed, "unused blob", "unused blobs"),
        format_bytes(bytes),
        if dry_run { "would be freed" } else { "freed" }
    );
    if dry_run && !removed_blobs.is_empty() {
        out.push_str("\nUnused blobs:");
        for blob in removed_blobs {
            out.push_str(&format!("\n  - {blob}"));
        }
    }
    out
}

#[derive(Args)]
pub struct RemoveArgs {
    /// Patch UUID, package PURL (`pkg:npm/lodash@4.17.21`, or versionless
    /// for every version), or exact package name (`lodash`)
    pub identifier: String,

    #[command(flatten)]
    pub common: GlobalArgs,

    // clap's default bool parser rejects `SOCKET_SKIP_ROLLBACK=1`.
    /// Skip rolling back files before removing (only update the manifest).
    #[arg(
        long = "skip-rollback",
        env = "SOCKET_SKIP_ROLLBACK",
        default_value_t = false,
        value_parser = crate::args::parse_bool_flag,
    )]
    pub skip_rollback: bool,

    /// Restore the system (files and lockfiles) but PRESERVE the local
    /// patch state for a later re-apply: the manifest entry is kept,
    /// vendored artifacts and their ledger entries are kept (only the
    /// lockfile wiring is reverted), and no blob/archive cleanup runs —
    /// the single-patch twin of `rollback --preserve-state`. Conflicts
    /// with `--skip-rollback` (keeping the tree AND the state would be a
    /// no-op).
    #[arg(
        long = "preserve-state",
        env = "SOCKET_PRESERVE_STATE",
        default_value_t = false,
        value_parser = crate::args::parse_bool_flag,
    )]
    pub preserve_state: bool,
}

/// Telemetry for a removal that did not happen. `code` is the run's
/// `--json` error code (what tells a mistyped identifier from a patch
/// that would not come off) and `patches` the patches it could not
/// remove, when it got as far as resolving them. A `--dry-run` reports
/// nothing, like its success.
async fn track_failed(
    args: &RemoveArgs,
    code: &str,
    error: impl std::fmt::Display,
    patches: &[PatchOutcome],
    telemetry: &TelemetryAuth,
) {
    if !args.common.dry_run {
        track_patch_remove_failed("remove", code, error, patches, telemetry).await;
    }
}

/// Refuse the run with the vendor ledger's load error
/// (`vendor_state_unreadable`, exit 1), before anything is changed.
/// `patches` are the manifest records the target matched, for the event;
/// when it matched nothing anywhere, `unmatched` is the target.
async fn refuse_unreadable_ledger(
    args: &RemoveArgs,
    err: &std::io::Error,
    unmatched: Option<&str>,
    patches: &[PatchOutcome],
    telemetry: &TelemetryAuth,
) -> i32 {
    let error = crate::json_envelope::vendor_ledger_load_error(err, unmatched, "");
    track_failed(args, &error.code, &error.message, patches, telemetry).await;
    emit_error_envelope(
        args.common.json,
        args.common.dry_run,
        &error.code,
        error.message,
    );
    1
}

/// The `mode: "vendored"` / `"hosted"` tag of a patch event.
fn mode_details(mode: &str) -> serde_json::Value {
    serde_json::json!({ "mode": mode })
}

/// The vendored leg as per-patch events for telemetry: each entry the
/// revert took out of the lockfiles (reverted, or unwired under
/// `--preserve-state`) is `removed`, each it had to keep is `failed`
/// (`vendor_revert_kept`). `entries` are the matched ledger entries, read
/// before the revert, for their patch UUIDs.
fn vendor_leg_events(leg: &RemoveVendorLeg, entries: &[(String, VendorEntry)]) -> Vec<PatchEvent> {
    let uuid_of = |key: &str| {
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, entry)| entry.uuid.clone())
    };
    let unwired = leg.reverted.iter().chain(
        leg.skipped
            .iter()
            .filter(|event| event.error_code.as_deref() == Some("vendor_state_preserved")),
    );
    let kept = leg.kept.iter().filter_map(|key| {
        Some(
            PatchEvent::new(PatchAction::Failed, key.clone())
                .with_uuid(uuid_of(key)?)
                .with_error("vendor_revert_kept", "vendored state kept")
                .with_details(mode_details(MODE_VENDORED)),
        )
    });
    let removed = unwired.filter_map(|event| {
        let key = event.purl.as_deref()?;
        Some(
            PatchEvent::new(PatchAction::Removed, key)
                .with_uuid(uuid_of(key)?)
                .with_details(mode_details(MODE_VENDORED)),
        )
    });
    kept.chain(removed).collect()
}

/// The vendored entries a revert kept, as telemetry names them.
fn kept_outcomes(kept: &[String], entries: &[(String, VendorEntry)]) -> Vec<PatchOutcome> {
    crate::telemetry_outcomes::uniform_outcomes(
        entries
            .iter()
            .filter(|(key, _)| kept.contains(key))
            .map(|(key, entry)| (key.as_str(), entry.uuid.as_str())),
        MODE_VENDORED,
        OUTCOME_FAILED,
        Some("vendor_revert_kept"),
    )
}

/// Hosted pins as telemetry names them: `removed` for the ones the leg
/// restored (`restored`, by purl), `failed` (`hosted_revert_failed`) for
/// the rest. A leg that stopped on one pin may have restored others, and
/// a patch that was taken out is not one that would not come off.
fn hosted_pin_outcomes(pins: &[HostedPin], restored: &[String]) -> Vec<PatchOutcome> {
    let (done, failed): (Vec<&HostedPin>, Vec<&HostedPin>) =
        pins.iter().partition(|pin| restored.contains(&pin.purl));
    let named = |pins: Vec<&HostedPin>, outcome, code| {
        crate::telemetry_outcomes::uniform_outcomes(
            pins.into_iter()
                .map(|pin| (pin.purl.as_str(), pin.uuid.as_str())),
            MODE_HOSTED,
            outcome,
            code,
        )
    };
    crate::telemetry_outcomes::with_more(
        named(failed, OUTCOME_FAILED, Some("hosted_revert_failed")),
        &named(done, "removed", None),
    )
}

/// What a manifest-backed removal did, for [`removal_outcomes`].
struct RemovalReport<'a> {
    manifest: &'a PatchManifest,
    /// The manifest records the run took out.
    taken_out: &'a [String],
    /// The matched vendor ledger entries, read before the revert.
    vendored: &'a [(String, VendorEntry)],
    vendor_leg: &'a RemoveVendorLeg,
    /// The hosted leg's events, one per restored pin.
    hosted_restored: &'a [PatchEvent],
    hosted_pins: &'a [HostedPin],
}

/// The patches a manifest-backed removal acted on, as its telemetry names
/// them: the vendored leg's ([`vendor_leg_events`]), each manifest record
/// taken out (in vendored mode when the ledger covers it, else agent),
/// and each hosted pin restored.
fn removal_outcomes(report: &RemovalReport<'_>) -> Vec<PatchOutcome> {
    let mut events = vendor_leg_events(report.vendor_leg, report.vendored);
    for purl in report.taken_out {
        let Some(record) = report.manifest.patches.get(purl) else {
            continue;
        };
        let event =
            PatchEvent::new(PatchAction::Removed, purl.clone()).with_uuid(record.uuid.clone());
        let vendor_owned = report
            .vendored
            .iter()
            .any(|(key, entry)| entry.covers_purl(key, purl));
        events.push(if vendor_owned {
            event.with_details(mode_details(MODE_VENDORED))
        } else {
            event
        });
    }
    for purl in report
        .hosted_restored
        .iter()
        .filter_map(|event| event.purl.as_deref())
    {
        if let Some(pin) = report.hosted_pins.iter().find(|pin| pin.purl == purl) {
            events.push(
                PatchEvent::new(PatchAction::Removed, purl)
                    .with_uuid(pin.uuid.clone())
                    .with_details(mode_details(MODE_HOSTED)),
            );
        }
    }
    crate::telemetry_outcomes::patch_outcomes_of(&events, MODE_AGENT)
}

pub async fn run(args: RemoveArgs) -> i32 {
    apply_env_toggles(&args.common);
    // The shared target grammar: a UUID, a purl (versioned or not) or an
    // exact package name. Every store below matches through it.
    let target = Target::parse(&args.identifier);

    // Self-enforced usage error (exit 2, like scan's mode conflicts):
    // `--skip-rollback` keeps the tree and drops the state,
    // `--preserve-state` restores the tree and keeps the state — together
    // they select the do-nothing quadrant.
    if args.preserve_state && args.skip_rollback {
        return crate::json_envelope::usage_error(
            Command::Remove,
            args.common.json,
            args.common.dry_run,
            "invalid_args",
            "--preserve-state cannot be used with --skip-rollback: the \
             combination would be a no-op (nothing would change)",
        );
    }

    // The run's API client is built only if the rollback below must
    // download a before-blob (see `RunApiClient`): a remove that restores
    // from disk pays no config read, stderr advisory or org-slug
    // round-trip. Until then telemetry's route comes from the credentials
    // alone.
    let api_client = RunApiClient::new();
    let mut telemetry = args.common.telemetry_auth_for(&api_client);
    let loud = !args.common.json && !args.common.silent;

    let manifest_path = args.common.resolved_manifest_path();

    // ── state discovery ─────────────────────────────────────────────────
    // A manifest-less project (vendored mode keeps its records in the
    // vendor ledger; hosted mode keeps none — its lockfile pins are the
    // record) proceeds manifest-less: `remove` is the per-purl exit path
    // for those entries. Only cheap probes run before the lock — they
    // decide the truly-empty error path, which never locks (a bare project
    // must not see `.socket/` created and pruned again). The vendor ledger
    // is loaded under the lock below; the hosted pins come from read-only
    // lockfile discovery (the restore re-reads every file under the lock).
    //
    // Under global scope the project's hosted pins and vendor ledger are
    // not this run's to unwind (see `project_state_in_scope`): a global
    // remove restores the global copies and drops their manifest records
    // only.
    let project_state = crate::commands::project_state_in_scope(&args.common);
    // Only a missing file is "no manifest"; one remove cannot even stat is
    // unreadable, not a bare project.
    let manifest_missing = match manifest_exists(&manifest_path).await {
        Ok(present) => !present,
        Err(e) => {
            let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
            track_failed(&args, &err.code, &err.message, &[], &telemetry).await;
            emit_error_envelope(
                args.common.json,
                args.common.dry_run,
                &err.code,
                err.message,
            );
            return 1;
        }
    };
    let hosted_inventory = if project_state {
        crate::commands::hosted_inventory(&args.common, &args.common.project_root()).await
    } else {
        Default::default()
    };
    // Leftover `resolutions` selectors unwind like pins: the
    // restore retires them from the manifest.
    let hosted_pins: Vec<HostedPin> = hosted_inventory.unwindable();
    if manifest_missing {
        // Only a missing ledger is "no ledger": with one that cannot even
        // be stat'd the run goes on, and its first read under
        // `.socket/vendor/` (the lock's journal check, else the load
        // below) reports the failure.
        let ledger = args.common.project_root().join(VENDOR_STATE_REL);
        let vendor_ledger_exists =
            project_state && !matches!(tokio::fs::try_exists(&ledger).await, Ok(false));
        if !vendor_ledger_exists && hosted_pins.is_empty() {
            // Contested hosted wiring is still hosted state: name it
            // instead of reporting a bare project.
            if let Some(refusal) = hosted_inventory.contested_refusal() {
                track_failed(&args, "hosted_wiring_contested", &refusal, &[], &telemetry).await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    "hosted_wiring_contested",
                    refusal,
                );
                return 1;
            }
            // No patch here to remove; say which project directories below
            // hold the one this run named.
            let below = if args.common.json || !args.common.silent {
                use crate::commands::projects_below::{patched, Depth, Work};
                // The command to run there is this one, flags included.
                let mut command = format!("remove {}", crate::ui::shell_word(&args.identifier));
                if args.skip_rollback {
                    command.push_str(" --skip-rollback");
                }
                if args.preserve_state {
                    command.push_str(" --preserve-state");
                }
                patched(&args.common, Depth::All).await.advice(
                    &args.common,
                    &command,
                    Work::Any,
                    std::slice::from_ref(&args.identifier),
                )
            } else {
                Default::default()
            };
            let not_found = format!("Manifest not found at {}", manifest_path.display());
            track_failed(&args, "manifest_not_found", &not_found, &[], &telemetry).await;
            // `--json` keeps its `manifest_not_found` message; a person is
            // told what that means for the command they ran.
            if args.common.json {
                emit_error_envelope_with(
                    true,
                    args.common.dry_run,
                    "manifest_not_found",
                    not_found,
                    below.warnings(),
                );
            } else {
                eprintln!(
                    "Error: {}",
                    crate::ui::no_patches_message("remove", &args.common)
                );
                below.print();
            }
            return 1;
        }
    }

    // Serialize against concurrent socket-patch runs targeting the
    // same `.socket/` directory. The nested in-place rollback does NOT
    // acquire the lock (that would self-deadlock): this one guard covers
    // the rollback, the ledger reverts and the manifest mutation, and its
    // drop removes `apply.lock` (and an emptied `.socket/`) on every exit
    // path.
    let socket_dir = crate::args::socket_dir_of(&manifest_path, &args.common.cwd);
    let lock = match acquire_or_emit(
        &socket_dir,
        Command::Remove,
        args.common.json,
        args.common.dry_run,
        Duration::from_secs(args.common.lock_timeout.unwrap_or(0)),
    ) {
        Ok(guard) => guard,
        Err(code) => return code,
    };
    // Held to the end of the run. What taking it did about an interrupted
    // run's commit is on stderr; this is the copy for the envelope of
    // whichever removal path runs.
    let commit_recovery = crate::commands::lock_cli::commit_recovery_warning(&lock);

    // Read the manifest to show what will be removed and confirm. On the
    // ledger-only path there is no manifest to read or mutate; an empty
    // view routes the flow to the ledger-only removals below.
    let manifest = if manifest_missing {
        PatchManifest::new()
    } else {
        match read_manifest(&manifest_path).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                // Present at the existence check above, gone by the read.
                let msg = format!("Manifest not found at {}", manifest_path.display());
                track_failed(&args, "manifest_not_found", &msg, &[], &telemetry).await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    "manifest_not_found",
                    msg,
                );
                return 1;
            }
            Err(e) => {
                let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
                track_failed(&args, &err.code, &err.message, &[], &telemetry).await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    &err.code,
                    err.message,
                );
                return 1;
            }
        }
    };

    // The vendor ledger, loaded ONCE under the lock: it scopes the nested
    // rollback (vendor-owned purls are not restored in place) and drives
    // the vendored leg. An unreadable ledger refuses the run before either
    // (below), except a removal that only restores hosted pins, which the
    // lockfiles record.
    let vendor_state_result = if project_state {
        load_state(&args.common.project_root()).await
    } else {
        Ok(VendorState::default())
    };

    // A name reaching several packages by last segment (`core` →
    // `@angular/core` and `@babel/core`) is refused across every store:
    // `remove` acts on one package per name, and only on the one the
    // check settled on (`lodash` beside `@types/lodash` is `lodash` alone).
    let target = {
        let ledger_purls: Vec<&str> = vendor_state_result
            .as_ref()
            .map(|state| {
                state
                    .entries
                    .iter()
                    .map(|(key, entry)| entry.ambiguity_purl(key, &target))
                    .collect()
            })
            .unwrap_or_default();
        let candidates = manifest
            .patches
            .keys()
            .map(String::as_str)
            .chain(ledger_purls)
            .chain(hosted_pins.iter().map(|pin| pin.purl.as_str()));
        match target.settle(candidates) {
            Ok(settled) => settled,
            Err(msg) => {
                track_failed(&args, "ambiguous_target", &msg, &[], &telemetry).await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    "ambiguous_target",
                    msg,
                );
                return 1;
            }
        }
    };

    // Find matching patches to show what will be removed (sorted: the
    // manifest is a HashMap, and the listing must be deterministic).
    let mut matching: Vec<_> = manifest
        .patches
        .iter()
        .filter(|(purl, patch)| target.matches_patch(purl, &patch.uuid))
        .collect();
    matching.sort_by(|a, b| a.0.cmp(b.0));
    let matched_keys: Vec<String> = matching.iter().map(|(purl, _)| (*purl).clone()).collect();
    // The matched records, for the event of a run that fails before it
    // can say what became of each: all of them `outcome`, under `code`.
    let matched_patches = |outcome: &'static str, code: &str| {
        crate::telemetry_outcomes::uniform_outcomes(
            matching
                .iter()
                .map(|(purl, record)| (purl.as_str(), record.uuid.as_str())),
            MODE_AGENT,
            outcome,
            Some(code),
        )
    };

    if matching.is_empty() {
        // Ledger-only entries (vendored mode keeps no manifest record) —
        // `remove` is their per-purl exit path (alongside `vendor
        // --revert`'s all-at-once).
        let ledger_unread = match vendor_state_result {
            Ok(state) => {
                let ledger_matches = vendor_entries_matching(&state, None, &target);
                if !ledger_matches.is_empty() {
                    return remove_ledger_only(
                        &args,
                        &target,
                        ledger_matches,
                        state,
                        &telemetry,
                        commit_recovery,
                    )
                    .await;
                }
                None
            }
            Err(e) => Some(e),
        };

        // Hosted-only patches likewise have no manifest entry — their
        // lockfile pins are their only persistence, and `remove` is their
        // per-purl exit path (restoring the upstream entry IS the removal).
        let hosted_matches = hosted_pins_matching(&hosted_pins, &target, &[]);
        if !hosted_matches.is_empty() {
            return remove_hosted_only(
                &args,
                hosted_matches,
                &telemetry,
                commit_recovery,
                &api_client,
            )
            .await;
        }

        // The target is in no store that could be read. The ledger could
        // not be, and may hold it: that is the ledger's error, not
        // `not_found`.
        if let Some(e) = ledger_unread {
            let unmatched = Some(args.identifier.as_str());
            return refuse_unreadable_ledger(&args, &e, unmatched, &[], &telemetry).await;
        }

        let msg = format!("No patch found matching identifier: {}", args.identifier);
        track_failed(&args, "not_found", &msg, &[], &telemetry).await;
        if args.common.json {
            let mut env = Envelope::new(Command::Remove);
            env.dry_run = args.common.dry_run;
            env.status = Status::NotFound;
            env.error = Some(EnvelopeError::new("not_found", msg));
            crate::ui::print_json(&env.to_value());
        } else {
            eprintln!("Error: {msg}");
        }
        return 1;
    }

    // An unreadable ledger is a hard error before any mutation. The
    // in-place rollback below needs it to leave vendor-owned purls alone,
    // and the vendored leg cannot know what it would leave wired; restoring
    // files first and failing after would report nothing of what changed.
    let mut vendor_state = match vendor_state_result {
        Ok(state) => state,
        Err(e) => {
            let failed = matched_patches(OUTCOME_FAILED, "vendor_state_unreadable");
            return refuse_unreadable_ledger(&args, &e, None, &failed, &telemetry).await;
        }
    };

    // A record no crawler of this CLI can look for (a newer CLI's
    // ecosystem, a key that is not a purl) cannot be rolled back here, and
    // the nested rollback would pass over it unseen. Dropping its record
    // then would leave whatever it patched tracked by nothing, so refuse
    // before any mutation; `--skip-rollback` is the explicit "forget it".
    // The identifier is the scope, so `--ecosystems` does not narrow this.
    if !args.skip_rollback {
        let unscoped = GlobalArgs {
            ecosystems: None,
            ..args.common.clone()
        };
        if let Some((key, kind)) =
            crate::ecosystem_dispatch::unsupported_keys(&unscoped, &matched_keys)
                .into_iter()
                .next()
        {
            let msg = format!(
                "Cannot roll back {key}: {}. Use --skip-rollback to remove it from the \
                 manifest without restoring files.",
                kind.detail(&key)
            );
            track_failed(
                &args,
                kind.code(),
                &msg,
                &matched_patches(OUTCOME_FAILED, kind.code()),
                &telemetry,
            )
            .await;
            emit_error_envelope(args.common.json, args.common.dry_run, kind.code(), msg);
            return 1;
        }
    }

    // Show what will be removed and confirm. When a base PURL expanded
    // to multiple manifest entries (PyPI release variants), make the
    // blast radius explicit so the user understands why a single
    // `remove pkg:pypi/foo@1.0` is removing several variants.
    if loud {
        // Only an exact base purl expands to release variants; a name or
        // versionless purl matching several entries is "several patches".
        let variants =
            target.is_versioned_purl() && !args.identifier.contains('?') && matching.len() > 1;
        eprintln!(
            "{}",
            format_remove_header(
                &args.identifier,
                matching.len(),
                variants,
                args.common.dry_run,
                args.preserve_state,
                args.skip_rollback,
            )
        );
        for (purl, patch) in &matching {
            eprintln!(
                "  - {} (UUID: {}, {})",
                purl,
                short_uuid(&patch.uuid),
                plural(patch.files.len(), "file", "files")
            );
        }
        eprintln!();
    }

    // `--dry-run` previews without mutating, so there is nothing to
    // confirm — skip the prompt (matching the global contract row:
    // "Preview, no mutations"). The prompt names every leg the removal
    // will touch: the hosted pins come from the read-only discovery above
    // (the legs below decide for real).
    if !args.common.dry_run {
        let (vendored, hosted) = if args.skip_rollback {
            (0, 0)
        } else {
            let vendored = vendor_entries_matching(&vendor_state, Some(&manifest), &target).len();
            let hosted = hosted_pins_matching(&hosted_pins, &target, &matched_keys).len();
            (vendored, hosted)
        };
        let prompt = remove_prompt(
            matching.len(),
            args.preserve_state,
            args.skip_rollback,
            vendored,
            hosted,
        );
        if !crate::ui::confirm(&prompt, true, &args.common) {
            if loud {
                println!("{}", crate::ui::CANCELLED);
            }
            return 0;
        }
    }

    // ── nested in-place rollback ────────────────────────────────────────
    // Vendor-owned purls are excluded from the in-place restore (the
    // vendored leg below reverts them) unless their Cargo shared-cache copy
    // still carries an agent-mode patch. Under global scope the project's
    // ledger still owns its own NuGet install.
    // The identifier is the scope, so `--ecosystems` does not narrow it.
    let vendored_keys: HashSet<PurlKey> = if project_state {
        vendor_state.purl_keys()
    } else {
        crate::commands::vendor_owned_keys(
            &GlobalArgs {
                ecosystems: None,
                ..args.common.clone()
            },
            &socket_patch_core::vendor::vendored_purl_keys(&args.common.project_root()).await,
        )
        .await
    };
    // One `rolledBack` event per restored installed copy (recorded, so
    // `summary.rolledBack` counts them). A dry run restores nothing, so it
    // records none.
    let mut rolled_back_events: Vec<PatchEvent> = Vec::new();
    // Copies a global run left to the project's vendor ledger: each
    // a `skipped` / `vendored` event, since no vendored leg reports them.
    let mut project_owned: Vec<PatchEvent> = Vec::new();
    // In-scope manifest entries the nested rollback SKIPPED because the
    // crawler found no installed package (`RollbackOutcome::not_installed`,
    // sorted). These were NOT reverted — and "not installed" can also mean
    // "installed but missed by the crawler" (layout gaps are a documented
    // reality), leaving patched bytes on disk. The removal below still
    // drops them from the manifest (the long-uninstalled contract), but
    // their beforeHash blobs are kept out of the cleanup sweep and a
    // warning event rides the envelope. Empty under `--skip-rollback`
    // (no rollback ran, so nothing is known — semantics unchanged).
    let mut rollback_not_installed: Vec<String> = Vec::new();
    let mut rollback_warnings: Vec<(String, String)> = Vec::new();
    // Whether something was printed after the header listing, so the
    // manifest result below gets a separating blank line (and only then).
    let mut printed_progress = false;
    if !args.skip_rollback {
        // No outer status line: the engine prints its own progress (the
        // blob-download status) and diagnostics, which an outer line
        // would collide with on a TTY.
        //
        // The delegation runs muted under --json/--silent (the envelope,
        // or the silence, is ours) and unscoped by --ecosystems (the
        // identifier IS the scope).
        let delegated = GlobalArgs {
            silent: args.common.json || args.common.silent,
            ecosystems: None,
            ..args.common.clone()
        };
        let rollback = rollback_patches_inner(
            &delegated,
            &socket_dir,
            &manifest,
            &vendored_keys,
            InnerSelection::Identifier(Some(&target)),
            &super::superseded_record::superseded_by_hosted(&manifest, &hosted_pins),
            &api_client,
        )
        .await;
        // The rollback built the client if it had blobs to download: from
        // here the run's events follow that client's route.
        telemetry = args.common.telemetry_auth_for(&api_client);
        match rollback {
            Ok(outcome) => {
                rollback_not_installed = outcome.not_installed;
                if !project_state {
                    if loud {
                        super::rollback::print_project_owned(
                            &args.common,
                            &outcome.vendored_skipped,
                        );
                        printed_progress |= !outcome.vendored_skipped.is_empty();
                    }
                    project_owned = outcome
                        .vendored_skipped
                        .iter()
                        .map(|purl| {
                            PatchEvent::new(PatchAction::Skipped, purl.clone())
                                .with_reason("vendored", super::rollback::PROJECT_OWNED_INSTALL)
                        })
                        .collect();
                }
                rollback_warnings = outcome.warnings;
                if !outcome.success {
                    // The patches whose files could not be restored.
                    let failed = crate::telemetry_outcomes::uniform_outcomes(
                        outcome
                            .results
                            .iter()
                            .filter(|r| !r.success)
                            .filter_map(|r| {
                                let record = manifest.patches.get(&r.package_key)?;
                                Some((r.package_key.as_str(), record.uuid.as_str()))
                            }),
                        MODE_AGENT,
                        OUTCOME_FAILED,
                        Some("rollback_failed"),
                    );
                    track_failed(
                        &args,
                        "rollback_failed",
                        "Rollback failed during patch removal",
                        &failed,
                        &telemetry,
                    )
                    .await;
                    // The nested rollback reports per-package failures
                    // inline only under --silent; say why here otherwise.
                    if loud {
                        for r in outcome.results.iter().filter(|r| !r.success) {
                            eprintln!(
                                "{}",
                                super::rollback::format_rollback_failure(
                                    &r.package_key,
                                    r.error.as_deref().unwrap_or("unknown error")
                                )
                            );
                        }
                    }
                    emit_error_envelope(
                        args.common.json,
                        args.common.dry_run,
                        "rollback_failed",
                        "Rollback failed during patch removal. Use --skip-rollback to remove from manifest without restoring files.".to_string(),
                    );
                    return 1;
                }

                // Counted per package (two installed copies of one purl
                // are one package), the same way rollback and apply count
                // (`tally_rollback_results` reuses rollback's canonical
                // `all_files_already_original` predicate, whose non-empty
                // guard keeps a zero-file or not-installed result from
                // counting as "already in original state").
                // The JSON events stay per copy: each restored copy is
                // one `rolledBack` event naming its install path.
                let tally = super::rollback::tally_rollback_results(&outcome.results);
                rolled_back_events = outcome
                    .results
                    .iter()
                    .filter(|r| r.success && !r.files_rolled_back.is_empty())
                    .map(|r| {
                        PatchEvent::new(PatchAction::RolledBack, r.package_key.clone())
                            .with_files(
                                r.files_rolled_back
                                    .iter()
                                    .map(|path| PatchEventFile {
                                        path: path.clone(),
                                        verified: true,
                                        applied_via: None,
                                    })
                                    .collect(),
                            )
                            .with_details(serde_json::json!({ "path": r.package_path }))
                    })
                    .collect();
                print_run_warnings(&args.common, &rollback_warnings);
                // A restored package's PyPI `RECORD` warning (it could
                // not be put back): said here as `rollback` says it, and
                // like there the only sidecar advisory that is. The
                // envelope has no `sidecars[]`, so there it is a warning of
                // the run, one for each package.
                if loud {
                    for line in super::rollback::sidecar_warning_lines(&outcome.results) {
                        eprintln!("Warning: {line}");
                    }
                }
                rollback_warnings.extend(super::rollback::sidecar_run_warnings(&outcome.results));

                if loud {
                    // Vendor-owned targets say nothing here: the vendored
                    // leg below reports each key's own disposition.
                    // Not-installed entries are reported by the crawler-
                    // miss warning after the manifest result below. A dry
                    // run restores nothing (`files_rolled_back` stays
                    // empty), so it counts what WOULD be rolled back.
                    for line in format_rollback_counts(
                        args.common.dry_run,
                        if args.common.dry_run {
                            tally.can_roll_back
                        } else {
                            tally.rolled_back
                        },
                        tally.already,
                    ) {
                        println!("{line}");
                        printed_progress = true;
                    }
                }
            }
            Err(e) => {
                track_failed(
                    &args,
                    "rollback_failed",
                    &e,
                    &matched_patches(OUTCOME_FAILED, "rollback_failed"),
                    &telemetry,
                )
                .await;
                let remedy = "Use --skip-rollback to remove from manifest without restoring files.";
                if args.common.json {
                    // The pinned envelope message keeps its historical prefix.
                    emit_error_envelope(
                        true,
                        args.common.dry_run,
                        "rollback_failed",
                        format!("Error during rollback: {e}. {remedy}"),
                    );
                } else {
                    eprintln!("Error: Rollback failed: {e}. {remedy}");
                }
                return 1;
            }
        }
    }

    // ── vendored leg ────────────────────────────────────────────────────
    // Vendor-owned purls: removing the patch means reverting the vendoring
    // (restore the recorded lockfile fragments, delete the artifact, drop
    // the ledger entry) — otherwise the lockfile keeps consuming the
    // patched artifact after the manifest forgot the patch. Runs AFTER the
    // file rollback above (which benignly skips still-vendored purls and
    // must not see them dropped from the ledger — its before-blob gate
    // would demand blobs the vendor flow never downloaded) and BEFORE the
    // manifest mutation, so a revert failure aborts with the manifest
    // intact (mirroring the `rollback_failed` contract). `--skip-rollback`
    // ("don't touch my tree") skips the revert too — the wiring stays until
    // `vendor --revert` / a later `remove` undoes it (a manifest-tracked
    // entry is also reconcile-reverted by the next `vendor` run; detached
    // entries never are).
    let vendored_matches = vendor_entries_matching(&vendor_state, Some(&manifest), &target);
    let mut vendor_leg = RemoveVendorLeg {
        skipped: project_owned,
        ..Default::default()
    };
    if !vendored_matches.is_empty() {
        if args.skip_rollback {
            for (key, _) in &vendored_matches {
                if loud {
                    eprintln!(
                        "Note: {key} is vendored; --skip-rollback leaves the vendor wiring and \
                         artifact in place (the next `vendor` run will reconcile-revert it)."
                    );
                }
                vendor_leg.skipped.push(
                    PatchEvent::new(PatchAction::Skipped, key.clone()).with_reason(
                        "vendor_state_retained",
                        "vendor wiring and artifact left in place (--skip-rollback)",
                    ),
                );
            }
        } else {
            let keys: Vec<String> = vendored_matches.iter().map(|(k, _)| k.clone()).collect();
            vendor_leg =
                match revert_vendored_matches(&args, &keys, &mut vendor_state, &telemetry, true)
                    .await
                {
                    Ok(leg) => leg,
                    Err(code) => return code,
                };
            printed_progress |= loud && vendor_leg.printed;
        }
    }

    // ── hosted leg ──────────────────────────────────────────────────────
    // An identifier can also (or only) match hosted pins in the lockfiles.
    // Each is restored to its default upstream registry entry; a pin that
    // cannot be fails closed BEFORE the manifest mutation.
    // `--skip-rollback` leaves hosted wiring untouched, like the vendor
    // wiring above; `--preserve-state` still restores — hosted has no
    // preservable local state.
    let mut hosted_reverted_events: Vec<PatchEvent> = Vec::new();
    // The hosted leg's run-level advisories: printed as they arrive,
    // carried into the success envelope's `warnings[]`.
    let mut hosted_leg_warnings: Vec<(String, String)> = Vec::new();
    if !args.skip_rollback {
        let hosted_matches = hosted_pins_matching(&hosted_pins, &target, &matched_keys);
        if !hosted_matches.is_empty() {
            let leg = match unwind_hosted(&args.common, &hosted_matches, &api_client).await {
                Ok(leg) => {
                    hosted_leg_warnings.extend(leg.warnings.iter().cloned());
                    leg
                }
                Err((err, restored)) => {
                    track_failed(
                        &args,
                        "hosted_revert_failed",
                        &err,
                        &hosted_pin_outcomes(&hosted_matches, &restored),
                        &telemetry,
                    )
                    .await;
                    emit_hosted_unwind_error(&args.common, err, true);
                    return 1;
                }
            };
            if args.preserve_state && !leg.reverted.is_empty() {
                hosted_leg_warnings.push(note_hosted_state_not_preservable(&args.common));
            }
            // `run_hosted_leg` printed one line per restored purl.
            printed_progress |= loud && !leg.reverted.is_empty();
            hosted_reverted_events.extend(
                leg.reverted
                    .iter()
                    .map(|purl| hosted_reverted_event(args.common.dry_run, purl)),
            );
        }
    }

    // ── manifest mutation ───────────────────────────────────────────────
    // Drift-kept vendored purls are EXCLUDED from the removal (dropping a
    // record whose vendored state survives would hand `vendor`'s reconcile
    // a revert with no backing record); the matching mirrors the
    // ledger-key / base-purl / qualifier-stripped triple.
    let excluded_kept: HashSet<String> = matching
        .iter()
        .map(|(purl, _)| (*purl).clone())
        .filter(|purl| {
            vendor_leg.kept.iter().any(|key| {
                vendored_matches
                    .iter()
                    .find(|(k, _)| k == key)
                    .is_some_and(|(k, e)| e.covers_purl(k, purl))
            })
        })
        .collect();

    // The removal is computed ONCE, from the manifest read under the lock
    // (nothing rewrites it in between); on --dry-run it stays in memory so
    // the blob sweep below can still preview against the post-removal
    // reference set. `--preserve-state` deliberately touches neither the
    // manifest nor the blobs. An emptied manifest stays on disk as
    // `{"patches": {}}` — it carries any legacy setup block and the
    // empty-vs-missing exit codes of `list`/`apply`/`repair`.
    let mut updated_manifest = manifest.clone();
    let removed = if args.preserve_state {
        Vec::new()
    } else {
        remove_matching(&mut updated_manifest, &target, &excluded_kept)
    };
    if removed.is_empty() && !args.preserve_state {
        // Every matching entry was drift-kept (the identifier matched, so
        // this is the only way the removal can be empty): the remove did
        // not happen. NOT not_found; partialFailure keeps `summary.removed`
        // honest at 0.
        let msg = all_kept_message(&args.identifier, &vendor_leg.kept_causes);
        track_failed(
            &args,
            "vendor_revert_kept",
            &msg,
            &kept_outcomes(&vendor_leg.kept, &vendored_matches),
            &telemetry,
        )
        .await;
        if args.common.json {
            let mut env = Envelope::new(Command::Remove);
            env.dry_run = args.common.dry_run;
            let mut skipped = vendor_leg.skipped;
            crate::commands::vendored_backend::tag_event_mode(
                &mut skipped,
                crate::commands::VENDORED_MODE_LABEL,
            );
            for ev in skipped {
                env.record(ev);
            }
            env.status = Status::PartialFailure;
            env.error = Some(EnvelopeError::new("vendor_revert_kept", msg));
            crate::ui::print_json(&env.to_value());
        } else {
            eprintln!("Error: {msg}");
        }
        return 1;
    }
    if !args.common.dry_run && !removed.is_empty() {
        if let Err(e) = write_manifest(&manifest_path, &updated_manifest).await {
            let msg = e.to_string();
            track_failed(
                &args,
                "remove_failed",
                &msg,
                &matched_patches(OUTCOME_FAILED, "remove_failed"),
                &telemetry,
            )
            .await;
            emit_error_envelope(args.common.json, args.common.dry_run, "remove_failed", msg);
            return 1;
        }
    }
    sweep_target_orphans(&args, &vendor_state, &target, &mut vendor_leg).await;
    printed_progress |= loud && vendor_leg.printed;

    // What telemetry says this run took out. Under `--preserve-state` no
    // record is dropped, and the patches it took out of the tree are the
    // matched ones.
    let reported_patches = removal_outcomes(&RemovalReport {
        manifest: &manifest,
        taken_out: if args.preserve_state {
            &matched_keys
        } else {
            &removed
        },
        vendored: &vendored_matches,
        vendor_leg: &vendor_leg,
        hosted_restored: &hosted_reverted_events,
        hosted_pins: &hosted_pins,
    });

    if loud {
        if printed_progress {
            println!();
        }
        if args.preserve_state {
            println!(
                "{}",
                super::rollback::format_preserved_note(matching.len(), vendor_leg.preserved)
            );
        } else if args.common.dry_run {
            println!(
                "Would remove {} from manifest:",
                plural(removed.len(), "patch", "patches")
            );
        } else {
            println!(
                "Removed {} from manifest:",
                plural(removed.len(), "patch", "patches")
            );
        }
        for purl in &removed {
            println!("  - {purl}");
        }
        if !args.common.dry_run && !args.preserve_state {
            println!("\nManifest updated at {}", manifest_path.display());
        }
    }

    // Crawler-miss guard: dropped entries whose nested rollback was skipped
    // as not-installed were never actually reverted, and the miss may be a
    // crawler layout gap with the patched bytes still on disk. Their
    // beforeHash blobs are pinned into THIS sweep's keep set, but with the
    // record gone no command reads them (a rollback needs the patch
    // recorded again) and the next sweep collects them, so the warning
    // event + stderr line say exactly that and name the reinstall remedy,
    // never a restore from the blobs alone. Entries genuinely rolled back
    // (or already original) appear in the rollback's results, never here.
    let retained_not_installed: Vec<&str> = rollback_not_installed
        .iter()
        .map(String::as_str)
        .filter(|p| removed.iter().any(|r| r == p))
        .collect();
    if loud && !retained_not_installed.is_empty() {
        // Claim kept revert data only where it exists on disk.
        let blobs_dir = socket_dir.join("blobs");
        let mut with_blobs: Vec<&str> = Vec::new();
        let mut without_blobs: Vec<&str> = Vec::new();
        for purl in &retained_not_installed {
            let has_local = manifest.patches.get(*purl).is_some_and(|record| {
                record.files.values().any(|info| {
                    !info.before_hash.is_empty() && blobs_dir.join(&info.before_hash).is_file()
                })
            });
            if has_local {
                with_blobs.push(purl);
            } else {
                without_blobs.push(purl);
            }
        }
        for line in format_not_installed_warning(&with_blobs, &without_blobs) {
            eprintln!("{line}");
        }
    }

    // ── GC ──────────────────────────────────────────────────────────────
    let references = ArtifactReferences::after_removal(
        &manifest,
        &updated_manifest,
        retained_not_installed.iter().copied(),
    );
    // `None` under `--preserve-state` (no sweep ran): no `gc` in the JSON.
    let mut gc: Option<GcReport> = None;
    // Artifacts the sweep examined (repair's `details.checked`), and the
    // passes that failed (`cleanup_failed` run warnings under `--json`).
    let mut gc_checked = 0usize;
    // The rollback, the vendored revert and the orphan sweep above are
    // done with the Go copies.
    let ignored = crate::commands::sync_bazelignore(&args.common, true).await;
    let mut cleanup_warnings: Vec<(String, String)> =
        ignored.into_iter().map(|w| (w.code, w.detail)).collect();
    if !args.preserve_state {
        let sweep = references.sweep(&socket_dir, args.common.dry_run).await;
        // repair's posture: a failed pass (or a pass that could not unlink
        // every orphan) warns and continues, never fatal; its partial
        // counts still stand.
        if let Some(detail) = sweep_failure("blob", &sweep.blobs) {
            if loud {
                eprintln!("Warning: {detail}");
            }
            cleanup_warnings.push(("cleanup_failed".to_string(), detail));
        }
        // The GC lines are one block, opened by a blank line.
        let mut gc_printed = false;
        if let Ok(r) = &sweep.blobs {
            if loud && r.blobs_removed > 0 {
                gc_printed = true;
                println!(
                    "\n{}",
                    format_blob_sweep(
                        r.blobs_removed,
                        r.bytes_freed,
                        &r.removed_blobs,
                        args.common.dry_run
                    )
                );
            }
        }
        // Obsolete diff and package archives are swept whole (parity with
        // repair and scan --prune).
        for (dir, noun, result) in [
            ("diffs", DIFF_ARCHIVE, &sweep.diffs),
            ("packages", PACKAGE_ARCHIVE, &sweep.packages),
        ] {
            if let Some(detail) = sweep_failure(dir, result) {
                if loud {
                    eprintln!("Warning: {detail}");
                }
                cleanup_warnings.push(("cleanup_failed".to_string(), detail));
            }
            // The archives the sweep took are named like repair names them,
            // so the human run accounts for everything `gc` reports.
            if let Ok(r) = result {
                if loud && r.blobs_removed > 0 {
                    if !gc_printed {
                        println!();
                    }
                    gc_printed = true;
                    println!(
                        "{}",
                        format_cleanup_result_for(r, args.common.dry_run, noun)
                    );
                }
            }
        }
        gc_checked = [&sweep.blobs, &sweep.diffs, &sweep.packages]
            .into_iter()
            .filter_map(|r| r.as_ref().ok())
            .map(|r| r.blobs_checked)
            .sum();
        gc = Some(GcReport::from_passes(
            sweep.blobs.as_ref().ok(),
            sweep.diffs.as_ref().ok(),
            sweep.packages.as_ref().ok(),
        ));
    }

    // The dry-run footer closes the whole preview, the blob-cleanup
    // preview above included.
    if loud && args.common.dry_run {
        println!("\nDry run: no changes made.");
    }

    if args.common.json {
        let mut env = Envelope::new(Command::Remove);
        env.dry_run = args.common.dry_run;
        // Dry-run flips would-be Removed events to Verified previews (the
        // apply/vendor/repair convention), so `summary.removed` stays
        // "manifest entries actually deleted" — zero on a preview.
        let removal_action = if args.common.dry_run {
            PatchAction::Verified
        } else {
            PatchAction::Removed
        };
        // The crawler-miss warnings first (the rollback skip is the
        // earliest outcome chronologically). Recorded — they bump
        // `summary.skipped` like the vendor retained/warning events — and
        // additive: runs with every target genuinely rolled back (or
        // already original) emit none, leaving existing consumers
        // byte-identical output.
        for purl in &retained_not_installed {
            let mut kept: Vec<String> = manifest
                .patches
                .get(*purl)
                .map(|record| {
                    record
                        .files
                        .values()
                        .filter(|info| !info.before_hash.is_empty())
                        .map(|info| info.before_hash.clone())
                        .collect()
                })
                .unwrap_or_default();
            kept.sort();
            kept.dedup();
            env.record(
                PatchEvent::new(PatchAction::Skipped, (*purl).to_string())
                    .with_reason(
                        "rollback_not_installed",
                        "rollback skipped: no installed package found (a crawler miss \
                         would look the same), so nothing was restored and the record \
                         was removed; reinstall the package to restore a copy this run \
                         did not find. Its beforeHash blobs stay in .socket/blobs only \
                         until the next blob cleanup (`repair`, `scan --prune`)",
                    )
                    .with_details(serde_json::json!({ "beforeBlobsRetained": kept })),
            );
        }
        // Chronological: the vendor revert ran before the manifest
        // mutation. Reverted events bypass `record` so `summary.removed`
        // stays equal to the number of manifest entries deleted (same rule
        // as the blob-sweep carrier below); retained/warning Skipped
        // events bump `summary.skipped` normally.
        // Vendored- and hosted-leg events carry `details.mode`, as in
        // every envelope; manifest (agent-mode) events carry none.
        use crate::commands::vendored_backend::tag_event_mode;
        use crate::commands::{HOSTED_MODE_LABEL, VENDORED_MODE_LABEL};
        let mut vendor_reverted = vendor_leg.reverted;
        vendor_reverted.extend(vendor_leg.orphans);
        tag_event_mode(&mut vendor_reverted, VENDORED_MODE_LABEL);
        env.events.extend(vendor_reverted);
        // Hosted unwinds likewise bypass `record` — summary.removed stays
        // "manifest entries deleted".
        tag_event_mode(&mut hosted_reverted_events, HOSTED_MODE_LABEL);
        env.events.extend(hosted_reverted_events);
        let mut vendor_skipped = vendor_leg.skipped;
        tag_event_mode(&mut vendor_skipped, VENDORED_MODE_LABEL);
        for ev in vendor_skipped {
            env.record(ev);
        }
        env.warnings.extend(commit_recovery);
        env.warnings.extend(
            rollback_warnings
                .iter()
                .chain(&hosted_leg_warnings)
                .chain(&cleanup_warnings)
                .map(|(code, detail)| crate::json_envelope::RunWarning::new(code, detail)),
        );
        // The in-place restores ran before the manifest mutation.
        for ev in rolled_back_events {
            env.record(ev);
        }
        // One Removed event per purl whose manifest entry was deleted
        // (Verified on --dry-run).
        for purl in &removed {
            env.record(PatchEvent::new(removal_action, purl.clone()));
        }
        // One artifact-level event for the blob sweep, the same carrier
        // `repair` prints: `details.count` = artifacts swept, `bytes` =
        // bytes freed. Pushed directly rather than via `env.record`: it is
        // a purl-less carrier, not a removed manifest entry, so
        // `summary.removed` stays the number of entries deleted. The
        // per-kind totals are the envelope's `gc` (`summary.bytesFreed`).
        let report = gc.unwrap_or_default();
        if report.total_removed() > 0 {
            env.events.push(
                PatchEvent::artifact(removal_action)
                    .with_bytes(report.bytes_freed)
                    .with_details(serde_json::json!({
                        "count": report.total_removed(),
                        "checked": gc_checked,
                    })),
            );
        }
        if let Some(gc) = gc {
            env.set_gc(gc);
        }
        // Any drift-kept entry means part of the requested removal did
        // NOT happen: the run is a partialFailure (exit 1) even when
        // sibling entries were removed.
        if !vendor_leg.kept.is_empty() {
            env.status = Status::PartialFailure;
        }
        crate::ui::print_json(&env.to_value());
    }

    if !args.common.dry_run {
        track_patch_removed(
            "remove",
            PatchOutcome::count(&reported_patches, "removed"),
            &reported_patches,
            &telemetry,
        )
        .await;
    }
    kept_exit_code(&args.common, &vendor_leg.kept_causes, "manifest record")
}

/// The top-level error when every matching vendored entry was kept: the
/// drift wording and its normalize remedy only for drift-keeps.
fn all_kept_message(identifier: &str, causes: &[KeepCause]) -> String {
    if causes.iter().all(|c| *c == KeepCause::Drift) {
        return format!(
            "{identifier}: every matching entry's vendored state drift-kept; nothing was \
             removed (re-run `scan --mode vendored` to normalize, then remove)"
        );
    }
    format!(
        "{identifier}: every matching entry's vendored state was kept; nothing was removed \
         ({})",
        kept_remedies(causes)
    )
}

/// The human error line for kept entries (`retained` names the record kept
/// beside the vendored state).
fn kept_error_line(causes: &[KeepCause], retained: &str) -> String {
    let n = causes.len();
    let entries = if n == 1 { "y was" } else { "ies were" };
    if causes.iter().all(|c| *c == KeepCause::Drift) {
        return format!(
            "{n} matching entr{entries} drift-kept (vendored state and {retained} \
             retained); re-run `scan --mode vendored` to normalize, then remove again"
        );
    }
    format!(
        "{n} matching entr{entries} kept (vendored state and {retained} retained); {}",
        kept_remedies(causes)
    )
}

/// One remedy per distinct keep cause.
fn kept_remedies(causes: &[KeepCause]) -> String {
    let mut out: Vec<String> = Vec::new();
    for cause in [
        KeepCause::Reference,
        KeepCause::GemReference,
        KeepCause::Drift,
    ] {
        if causes.contains(&cause) {
            let remedy = cause.remedy("remove again");
            out.push(match cause {
                KeepCause::Reference | KeepCause::GemReference => remedy,
                KeepCause::Drift => format!("for a drift-kept entry, {remedy}"),
            });
        }
    }
    out.join("; ")
}

/// The vendored leg's envelope material, collected by
/// [`revert_vendored_matches`].
#[derive(Default)]
struct RemoveVendorLeg {
    /// `Removed`/`vendor_reverted` events (`Verified`/`vendor_would_revert`
    /// on --dry-run), one per reverted key.
    reverted: Vec<PatchEvent>,
    /// Backend warnings, drift-keeps and preserved entries — `Skipped`
    /// events.
    skipped: Vec<PatchEvent>,
    /// Ledger keys whose revert kept the artifact: entry, artifact and any
    /// manifest record stay.
    kept: Vec<String>,
    /// Why each [`Self::kept`] entry was kept (same order).
    kept_causes: Vec<KeepCause>,
    /// `Removed`/`vendor_orphan_removed` events (dry runs too, as in
    /// `vendor --revert`): uuid dirs of the reverted packages that no
    /// ledger entry owns, swept after the reverts.
    orphans: Vec<PatchEvent>,
    /// Entries actually reverted and dropped from the ledger (wet runs).
    reverted_count: usize,
    /// Entries unwired with their artifact and ledger entry kept
    /// (`--preserve-state`, wet runs).
    preserved: usize,
    /// A human progress line reached stdout.
    printed: bool,
}

/// The vendored-revert loop shared by the manifest-backed and ledger-only
/// remove paths: revert each key (see `revert_vendor_entry` for the
/// drift-keep / `--preserve-state` / dry-run classification), print the
/// human lines, collect the envelope events. The first hard failure — a
/// backend refusal or a ledger write failure — emits its error envelope
/// and returns `Err(1)`; `manifest_backed` callers' messages add that the
/// manifest was not touched.
async fn revert_vendored_matches(
    args: &RemoveArgs,
    keys: &[String],
    state: &mut VendorState,
    telemetry: &TelemetryAuth,
    manifest_backed: bool,
) -> Result<RemoveVendorLeg, i32> {
    let loud = !args.common.json && !args.common.silent;
    let opts = RevertOpts {
        dry_run: args.common.dry_run,
        keep_artifact: args.preserve_state,
    };
    let mut leg = RemoveVendorLeg::default();
    // The entries' patches, read before the revert drops them.
    let uuids: Vec<(String, String)> = keys
        .iter()
        .filter_map(|key| Some((key.clone(), state.entries.get(key)?.uuid.clone())))
        .collect();
    // Stops at the first hard failure: remove aborts there, leaving the
    // remaining matches (and the manifest) untouched.
    let backend = VendoredBackend::new(&args.common, None);
    let reverted = backend.revert(keys, state, opts, true).await;
    for (key, w) in backend.go_undo_warnings(&reverted).await {
        if loud {
            eprintln!("Warning: {}", w.detail);
        }
        leg.skipped
            .push(PatchEvent::new(PatchAction::Skipped, key).with_reason(w.code, w.detail));
    }
    for RevertedEntry {
        key,
        warnings,
        progress,
        step,
        ..
    } in reverted
    {
        for w in &warnings {
            if loud {
                eprintln!("Warning: {}", w.detail);
            }
            leg.skipped.push(
                PatchEvent::new(PatchAction::Skipped, key.clone())
                    .with_reason(w.code, w.detail.clone()),
            );
        }
        match step {
            VendorRevertStep::Missing => {}
            VendorRevertStep::Failed(why) => {
                let failed = crate::telemetry_outcomes::uniform_outcomes(
                    uuids
                        .iter()
                        .filter(|(k, _)| *k == key)
                        .map(|(k, uuid)| (k.as_str(), uuid.as_str())),
                    MODE_VENDORED,
                    OUTCOME_FAILED,
                    Some("vendor_revert_failed"),
                );
                track_failed(
                    args,
                    "vendor_revert_failed",
                    "vendor revert failed during patch removal",
                    &failed,
                    telemetry,
                )
                .await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    "vendor_revert_failed",
                    format!(
                        "could not revert vendoring for {key}: {why}{}",
                        if manifest_backed {
                            ". The manifest was not modified."
                        } else {
                            ""
                        }
                    ),
                );
                return Err(1);
            }
            VendorRevertStep::Kept(cause) => {
                // The backend kept the artifact (a drift-keep, or a file
                // that still installs from it). Per the RevertOutcome
                // contract the ledger entry stays — and so must any
                // manifest entry, or `vendor`'s reconcile would re-revert
                // an entry whose backing record is gone.
                let reason = cause.reason();
                let (note, detail) = if manifest_backed {
                    (
                        "; its manifest entry was kept too",
                        format!("{reason}; vendored state and manifest entry kept"),
                    )
                } else {
                    (
                        "",
                        format!("{reason}; vendored state and ledger entry kept"),
                    )
                };
                if loud {
                    eprintln!("Warning: Kept vendored state for {key}: {reason}{note}");
                }
                leg.kept.push(key.clone());
                leg.kept_causes.push(cause);
                leg.skipped.push(
                    PatchEvent::new(PatchAction::Skipped, key.clone())
                        .with_reason("vendor_revert_kept", detail),
                );
            }
            VendorRevertStep::WouldRevert => {
                if loud {
                    if args.preserve_state {
                        println!("Would unwire vendoring for {key} (artifact preserved)");
                    } else {
                        println!("Would revert vendoring for {key}");
                    }
                    leg.printed = true;
                }
                // Dry-run flips the would-be Removed to a Verified preview,
                // same convention as apply/vendor/repair.
                leg.reverted.push(
                    PatchEvent::new(PatchAction::Verified, key.clone()).with_reason(
                        "vendor_would_revert",
                        "vendoring would be reverted on remove",
                    ),
                );
            }
            VendorRevertStep::Preserved => {
                leg.preserved += 1;
                if loud {
                    println!("Unwired vendoring for {key} (artifact preserved)");
                    leg.printed = true;
                }
                leg.skipped.push(
                    PatchEvent::new(PatchAction::Skipped, key.clone()).with_reason(
                        "vendor_state_preserved",
                        "lockfile unwired; artifact and ledger entry preserved \
                         (--preserve-state)",
                    ),
                );
            }
            VendorRevertStep::Reverted => {
                if loud {
                    println!("Reverted vendoring for {key}");
                    leg.printed = true;
                }
                leg.reverted_count += 1;
                leg.reverted.push(
                    PatchEvent::new(PatchAction::Removed, key.clone())
                        .with_reason("vendor_reverted", "vendoring reverted on remove"),
                );
            }
            VendorRevertStep::LedgerWriteFailed(e) => {
                // The revert landed, and so did the gem refresh after it.
                if loud {
                    for line in &progress {
                        println!("{line}");
                    }
                }
                let failed = crate::telemetry_outcomes::uniform_outcomes(
                    uuids
                        .iter()
                        .filter(|(k, _)| *k == key)
                        .map(|(k, uuid)| (k.as_str(), uuid.as_str())),
                    MODE_VENDORED,
                    OUTCOME_FAILED,
                    Some("vendor_state_write_failed"),
                );
                track_failed(args, "vendor_state_write_failed", &e, &failed, telemetry).await;
                emit_error_envelope(
                    args.common.json,
                    args.common.dry_run,
                    "vendor_state_write_failed",
                    e,
                );
                return Err(1);
            }
        }
        if loud {
            for line in &progress {
                println!("{line}");
                leg.printed = true;
            }
        }
    }
    Ok(leg)
}

/// Sweep the uuid dirs under `.socket/vendor/` that no ledger entry owns
/// and `target` names (a git merge of two vendor runs keeps both sides'
/// dirs), as `vendor --revert` does: into `leg.orphans`, with a
/// `skipped` advisory for each one a lockfile still points into (kept) or
/// that could not be deleted. Runs only after a vendored revert, past the
/// remove's last abort point. `--preserve-state` keeps local state,
/// orphans included.
async fn sweep_target_orphans(
    args: &RemoveArgs,
    state: &VendorState,
    target: &Target,
    leg: &mut RemoveVendorLeg,
) {
    use crate::commands::vendor_orphans::{
        orphan_in_target, orphan_label, orphan_removal_failed, orphan_removed_event,
        orphan_still_wired, print_orphan_sweep, sweep_orphan_vendor_dirs_where,
    };
    if args.preserve_state || leg.reverted.is_empty() {
        return;
    }
    let sweep = sweep_orphan_vendor_dirs_where(
        &args.common.project_root(),
        state,
        args.common.dry_run,
        |unit| orphan_in_target(target, unit),
    )
    .await;
    let loud = !args.common.json && !args.common.silent;
    let warnings = sweep
        .still_wired
        .iter()
        .map(|unit| (unit, orphan_still_wired(unit)))
        .chain(
            sweep
                .failed
                .iter()
                .map(|(unit, e)| (unit, orphan_removal_failed(unit, e))),
        );
    for (unit, warning) in warnings {
        if loud {
            eprintln!("Warning: {}", warning.detail);
        }
        leg.skipped.push(
            PatchEvent::new(PatchAction::Skipped, orphan_label(unit))
                .with_reason(warning.code, warning.detail),
        );
    }
    if loud && !sweep.removed.is_empty() {
        print_orphan_sweep(args.common.dry_run, &sweep);
        leg.printed = true;
    }
    leg.orphans = sweep.removed.iter().map(orphan_removed_event).collect();
}

/// Restore the hosted pins in `hosted_matches` to their upstream registry
/// entries. Nothing is written unless every pin resolved (the restore is
/// all-or-nothing per pin, and a refused pin fails the remove). The error
/// is the first refusal (or write failure), naming the pin and its remedy,
/// with the pins the stopped leg did restore.
async fn unwind_hosted(
    common: &GlobalArgs,
    hosted_matches: &[HostedPin],
    api_client: &RunApiClient,
) -> Result<HostedLegOutcome, (String, Vec<String>)> {
    let leg = run_hosted_leg(common, hosted_matches, api_client).await;
    // Printed as soon as the leg returns, so a human run that then fails
    // still says what it did to the files.
    print_run_warnings(common, &leg.warnings);
    if let Some((_, why)) = leg.failed.first().cloned() {
        return Err((why, leg.reverted));
    }
    if let Some(warning) = super::rollback::retire_legacy_redirect_ledger(common).await {
        print_run_warnings(common, std::slice::from_ref(&warning));
    }
    Ok(leg)
}

/// Report a stopped hosted unwind. JSON carries the whole message in the
/// error envelope. A human run already saw `Error: <why>` — the hosted leg
/// prints each refusal as it happens — so only the manifest-backed path's
/// extra fact is added.
fn emit_hosted_unwind_error(common: &GlobalArgs, why: String, manifest_backed: bool) {
    if common.json {
        let msg = if manifest_backed {
            format!("{why}. The manifest was not modified.")
        } else {
            why
        };
        emit_error_envelope(true, common.dry_run, "hosted_revert_failed", msg);
    } else if manifest_backed {
        eprintln!("The manifest was not modified.");
    }
}

/// The `Removed`/`hosted_reverted` event for a restored hosted pin
/// (`Verified` on a dry run).
fn hosted_reverted_event(dry_run: bool, purl: &str) -> PatchEvent {
    let action = if dry_run {
        PatchAction::Verified
    } else {
        PatchAction::Removed
    };
    PatchEvent::new(action, purl.to_string()).with_reason(
        "hosted_reverted",
        "hosted lockfile pin restored to the upstream registry on remove",
    )
}

/// The exit code of a remove whose vendored revert kept entries (1), or 0.
/// The per-key keep lines are gated by `--silent`, but this error line is
/// not; `retained` names the record kept beside the vendored state.
fn kept_exit_code(common: &GlobalArgs, causes: &[KeepCause], retained: &str) -> i32 {
    if causes.is_empty() {
        return 0;
    }
    if !common.json {
        eprintln!("Error: {}", kept_error_line(causes, retained));
    }
    1
}

/// Remove path for identifiers that match ONLY hosted lockfile pins (no
/// manifest entry, no vendor-ledger entry): confirm, restore each pin's
/// upstream registry entry, and report `Removed`/`hosted_reverted` events. Like the ledger-only vendored path,
/// the unwind IS the removal, so events go through `env.record` and bump
/// `summary.removed`. `--skip-rollback` is refused (with no manifest
/// entry to delete, removing a hosted patch can only mean unwinding its
/// redirect); `--preserve-state` still unwinds — hosted has no
/// preservable local state.
async fn remove_hosted_only(
    args: &RemoveArgs,
    hosted_matches: Vec<HostedPin>,
    telemetry: &TelemetryAuth,
    commit_recovery: Option<crate::json_envelope::RunWarning>,
    api_client: &RunApiClient,
) -> i32 {
    let loud = !args.common.json && !args.common.silent;
    if args.skip_rollback {
        let msg = format!(
            "{} matches only hosted lockfile pins; removing one means restoring its \
             upstream registry entry, which --skip-rollback prevents",
            args.identifier
        );
        track_failed(args, "hosted_state_retained", &msg, &[], telemetry).await;
        emit_error_envelope(
            args.common.json,
            args.common.dry_run,
            "hosted_state_retained",
            msg,
        );
        return 1;
    }

    if loud {
        eprintln!(
            "The following {} {} unwound and removed:",
            if hosted_matches.len() == 1 {
                "hosted patch"
            } else {
                "hosted patches"
            },
            if args.common.dry_run {
                "would be"
            } else {
                "will be"
            }
        );
        for pin in &hosted_matches {
            eprintln!("  - {}", pin.purl);
        }
        eprintln!();
    }
    // `--dry-run` previews without mutating — nothing to confirm.
    let prompt = format!(
        "Remove {} and unwind {} lockfile wiring?",
        plural(hosted_matches.len(), "hosted patch", "hosted patches"),
        if hosted_matches.len() == 1 {
            "its"
        } else {
            "their"
        }
    );
    if !args.common.dry_run && !crate::ui::confirm(&prompt, true, &args.common) {
        if loud {
            println!("{}", crate::ui::CANCELLED);
        }
        return 0;
    }

    let leg = match unwind_hosted(&args.common, &hosted_matches, api_client).await {
        Ok(leg) => leg,
        Err((err, restored)) => {
            track_failed(
                args,
                "hosted_revert_failed",
                "hosted redirect revert failed",
                &hosted_pin_outcomes(&hosted_matches, &restored),
                telemetry,
            )
            .await;
            emit_hosted_unwind_error(&args.common, err, false);
            return 1;
        }
    };
    let mut env = Envelope::new(Command::Remove);
    env.dry_run = args.common.dry_run;
    env.warnings.extend(commit_recovery);
    let mut warnings = leg.warnings;
    if args.preserve_state && !leg.reverted.is_empty() {
        warnings.push(note_hosted_state_not_preservable(&args.common));
    }
    for (code, detail) in warnings {
        env.warnings
            .push(crate::json_envelope::RunWarning::new(code, detail));
    }
    // Human per-purl lines already printed inside `run_hosted_leg`.
    for purl in &leg.reverted {
        env.record(
            hosted_reverted_event(args.common.dry_run, purl)
                .with_details(serde_json::json!({ "mode": crate::commands::HOSTED_MODE_LABEL })),
        );
    }
    if args.common.json {
        crate::ui::print_json(&env.to_value());
    }
    if !args.common.dry_run {
        let restored: Vec<HostedPin> = hosted_matches
            .iter()
            .filter(|pin| leg.reverted.contains(&pin.purl))
            .cloned()
            .collect();
        track_patch_removed(
            "remove",
            leg.reverted.len(),
            &hosted_pin_outcomes(&restored, &leg.reverted),
            telemetry,
        )
        .await;
    }
    0
}

/// Remove path for identifiers that match ONLY vendor-ledger entries (no
/// manifest record — the shape every `scan/get --mode vendored` entry
/// has): confirm, revert each entry's wiring + artifact, drop it from the
/// ledger, and report `Removed`/`vendor_reverted` events. Unlike the
/// manifest path, the reverts here ARE the removal, so they go through
/// `env.record` and bump `summary.removed`. Drift-keeps and
/// `--preserve-state` follow the manifest path's rules exactly (the loop is
/// shared): a kept entry stays in the ledger and fails the run,
/// `--preserve-state` unwires and keeps everything. `--skip-rollback` is
/// refused: with no manifest entry to delete, removing a ledger-only
/// patch can only mean reverting its vendoring.
async fn remove_ledger_only(
    args: &RemoveArgs,
    target: &Target,
    matches: Vec<(String, VendorEntry)>,
    mut state: VendorState,
    telemetry: &TelemetryAuth,
    commit_recovery: Option<crate::json_envelope::RunWarning>,
) -> i32 {
    let loud = !args.common.json && !args.common.silent;
    if args.skip_rollback {
        let msg = format!(
            "{} matches only vendored patches with no manifest record; removing one \
             means reverting its vendoring, which --skip-rollback prevents",
            args.identifier
        );
        track_failed(args, "vendor_state_retained", &msg, &[], telemetry).await;
        emit_error_envelope(
            args.common.json,
            args.common.dry_run,
            "vendor_state_retained",
            msg,
        );
        return 1;
    }

    if loud {
        let subject = match (matches.len() == 1, args.common.dry_run) {
            (true, false) => "patch will be",
            (true, true) => "patch would be",
            (false, false) => "patches will be",
            (false, true) => "patches would be",
        };
        if args.preserve_state {
            eprintln!(
                "The following vendored {subject} unwired (artifacts and ledger entries \
                 preserved):"
            );
        } else {
            eprintln!("The following vendored {subject} reverted and removed:");
        }
        for (key, entry) in &matches {
            eprintln!("  - {key} (UUID: {})", short_uuid(&entry.uuid));
        }
        eprintln!();
    }
    // `--dry-run` previews without mutating — nothing to confirm.
    let one = matches.len() == 1;
    let prompt = if args.preserve_state {
        format!(
            "Unwire vendoring for {}? ({} will be preserved)",
            plural(matches.len(), "vendored patch", "vendored patches"),
            if one {
                "its artifact and ledger entry"
            } else {
                "their artifacts and ledger entries"
            }
        )
    } else {
        format!(
            "Remove {} and revert {} vendoring?",
            plural(matches.len(), "vendored patch", "vendored patches"),
            if one { "its" } else { "their" }
        )
    };
    if !args.common.dry_run && !crate::ui::confirm(&prompt, true, &args.common) {
        if loud {
            println!("{}", crate::ui::CANCELLED);
        }
        return 0;
    }

    let keys: Vec<String> = matches.iter().map(|(k, _)| k.clone()).collect();
    let mut leg = match revert_vendored_matches(args, &keys, &mut state, telemetry, false).await {
        Ok(leg) => leg,
        Err(code) => return code,
    };
    sweep_target_orphans(args, &state, target, &mut leg).await;
    let reported_patches = crate::telemetry_outcomes::patch_outcomes_of(
        &vendor_leg_events(&leg, &matches),
        MODE_VENDORED,
    );

    let mut env = Envelope::new(Command::Remove);
    env.dry_run = args.common.dry_run;
    env.warnings.extend(commit_recovery);
    env.warnings
        .extend(crate::commands::sync_bazelignore(&args.common, true).await);
    // The reverts ARE the removal: every event is recorded, so
    // `summary.removed` counts the reverted entries (`summary.verified`
    // the would-be removals on --dry-run).
    let mut events: Vec<PatchEvent> = leg.reverted.into_iter().chain(leg.skipped).collect();
    crate::commands::vendored_backend::tag_event_mode(
        &mut events,
        crate::commands::VENDORED_MODE_LABEL,
    );
    for ev in events {
        env.record(ev);
    }
    // Swept orphan dirs bypass `record`: `summary.removed` counts the
    // reverted entries, not the dirs no entry owned.
    let mut orphans = leg.orphans;
    crate::commands::vendored_backend::tag_event_mode(
        &mut orphans,
        crate::commands::VENDORED_MODE_LABEL,
    );
    env.events.extend(orphans);
    if !leg.kept.is_empty() {
        // Any drift-kept entry means part of the requested removal did
        // NOT happen: partialFailure (exit 1). When EVERY match kept, the
        // top-level error names the outcome — nothing was removed.
        env.mark_partial_failure();
        if leg.kept.len() == keys.len() {
            let msg = all_kept_message(&args.identifier, &leg.kept_causes);
            env.error = Some(EnvelopeError::new("vendor_revert_kept", msg));
        }
    }
    // One event per run: a removal that took nothing out is the failure
    // alone, not a failure and a removal of zero. Sent before the
    // envelope prints, so a consumer that closes stdout on it cannot drop
    // the event.
    match &env.error {
        Some(error) => {
            track_failed(
                args,
                &error.code,
                &error.message,
                &reported_patches,
                telemetry,
            )
            .await;
        }
        None if !args.common.dry_run => {
            track_patch_removed(
                "remove",
                PatchOutcome::count(&reported_patches, "removed"),
                &reported_patches,
                telemetry,
            )
            .await;
        }
        None => {}
    }
    if args.common.json {
        crate::ui::print_json(&env.to_value());
    }
    kept_exit_code(&args.common, &leg.kept_causes, "ledger record")
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket_patch_core::manifest::schema::PatchRecord;
    use std::collections::HashMap;

    /// A hosted leg that stopped on one pin may have restored others. The
    /// failure event counts only the refused pin as failed: the restored
    /// one was taken out.
    #[test]
    fn a_stopped_hosted_leg_reports_what_it_restored_as_removed() {
        const RESTORED: &str = "11111111-1111-4111-8111-111111111111";
        const REFUSED: &str = "22222222-2222-4222-8222-222222222222";
        let pin = |purl: &str, uuid: &str| HostedPin {
            purl: purl.to_string(),
            uuid: uuid.to_string(),
            files: vec!["package-lock.json".to_string()],
        };
        let pins = [
            pin("pkg:npm/a@1.0.0", RESTORED),
            pin("pkg:npm/b@1.0.0", REFUSED),
        ];

        let outcomes = hosted_pin_outcomes(&pins, &["pkg:npm/a@1.0.0".to_string()]);
        let named: Vec<(&str, &str, Option<&str>)> = outcomes
            .iter()
            .map(|o| (o.uuid.as_str(), o.outcome, o.code.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                (REFUSED, OUTCOME_FAILED, Some("hosted_revert_failed")),
                (RESTORED, "removed", None),
            ]
        );
        assert!(outcomes.iter().all(|o| o.mode == MODE_HOSTED));

        // Nothing restored (a failed write): every pin failed.
        let outcomes = hosted_pin_outcomes(&pins, &[]);
        assert!(outcomes.iter().all(|o| o.outcome == OUTCOME_FAILED));
        assert_eq!(outcomes.len(), 2);
    }

    fn make_record(uuid: &str) -> PatchRecord {
        PatchRecord {
            uuid: uuid.to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: "test".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        }
    }

    /// A manifest with three PyPI release variants of one package@version
    /// plus an unrelated npm package.
    fn multi_variant_manifest() -> PatchManifest {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=wheel-cp311".to_string(),
            make_record("uuid-cp311"),
        );
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=sdist".to_string(),
            make_record("uuid-sdist"),
        );
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=wheel-cp312".to_string(),
            make_record("uuid-cp312"),
        );
        patches.insert("pkg:npm/foo@1.0".to_string(), make_record("uuid-foo"));
        PatchManifest {
            patches,
            setup: None,
        }
    }

    #[test]
    fn remove_base_purl_removes_all_variants() {
        let mut manifest = multi_variant_manifest();

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:pypi/six@1.16.0"),
            &Default::default(),
        );

        // All three release variants removed (sorted); the npm package untouched.
        assert_eq!(removed.len(), 3);
        assert!(removed.iter().all(|p| p.contains("six@1.16.0")));
        assert!(
            removed.windows(2).all(|w| w[0] < w[1]),
            "sorted: {removed:?}"
        );
        assert_eq!(manifest.patches.len(), 1);
        assert!(manifest.patches.contains_key("pkg:npm/foo@1.0"));
    }

    #[test]
    fn remove_qualified_purl_removes_single_variant() {
        let mut manifest = multi_variant_manifest();

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:pypi/six@1.16.0?artifact_id=sdist"),
            &Default::default(),
        );

        // Only the sdist variant removed; the two wheels + npm remain.
        assert_eq!(removed, vec!["pkg:pypi/six@1.16.0?artifact_id=sdist"]);
        assert_eq!(manifest.patches.len(), 3);
        assert!(!manifest
            .patches
            .contains_key("pkg:pypi/six@1.16.0?artifact_id=sdist"));
    }

    #[test]
    fn remove_by_uuid_removes_single_variant() {
        let mut manifest = multi_variant_manifest();

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("uuid-cp312"),
            &Default::default(),
        );

        assert_eq!(removed, vec!["pkg:pypi/six@1.16.0?artifact_id=wheel-cp312"]);
        assert_eq!(manifest.patches.len(), 3);
    }

    /// A plain (qualifier-free) npm PURL removes exactly its own entry and
    /// must not accidentally match same-prefix neighbours like
    /// `foobar@1.0`. Guards the `strip_purl_qualifiers == identifier`
    /// exact-equality path for non-PyPI keys.
    #[test]
    fn remove_npm_purl_is_exact_and_does_not_prefix_match() {
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/foo@1.0".to_string(), make_record("uuid-foo"));
        patches.insert("pkg:npm/foobar@1.0".to_string(), make_record("uuid-foobar"));
        let mut manifest = PatchManifest {
            patches,
            setup: None,
        };

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:npm/foo@1.0"),
            &Default::default(),
        );

        assert_eq!(removed, vec!["pkg:npm/foo@1.0"]);
        assert_eq!(manifest.patches.len(), 1);
        assert!(manifest.patches.contains_key("pkg:npm/foobar@1.0"));
    }

    /// An identifier that matches nothing removes nothing and leaves the
    /// manifest intact. `run` gates the manifest write on a non-empty
    /// removal, so a no-op remove never rewrites the file (the on-disk
    /// byte-identity is pinned end-to-end by `cli_parse_remove`'s no-match
    /// test).
    #[test]
    fn remove_no_match_leaves_manifest_untouched() {
        let mut manifest = multi_variant_manifest();
        let before = manifest.clone();

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:npm/not-here@9.9.9"),
            &Default::default(),
        );

        assert!(removed.is_empty(), "nothing should match");
        assert_eq!(manifest, before, "manifest left intact");
    }

    /// The shared target grammar: a bare name and a versionless purl
    /// select every recorded version, and a name stays exact (`six` is not
    /// `sixer`).
    #[test]
    fn remove_by_name_or_versionless_purl_removes_every_version() {
        for token in ["six", "pkg:pypi/six"] {
            let mut manifest = multi_variant_manifest();
            manifest
                .patches
                .insert("pkg:pypi/six@1.17.0".to_string(), make_record("uuid-17"));
            manifest.patches.insert(
                "pkg:pypi/sixer@1.0.0".to_string(),
                make_record("uuid-sixer"),
            );
            let removed =
                remove_matching(&mut manifest, &Target::parse(token), &Default::default());
            assert!(
                removed.contains(&"pkg:pypi/six@1.17.0".to_string()),
                "{token}: {removed:?}"
            );
            assert!(
                removed.iter().all(|p| p.starts_with("pkg:pypi/six@")),
                "{token}: {removed:?}"
            );
            assert!(
                manifest.patches.contains_key("pkg:pypi/sixer@1.0.0"),
                "{token}"
            );
            assert!(
                !manifest
                    .patches
                    .keys()
                    .any(|k| k.starts_with("pkg:pypi/six@")),
                "{token}"
            );
        }
    }

    /// A base PURL must not bleed across versions: removing `six@1.16.0`
    /// leaves `six@1.17.0` (and its variants) in place.
    #[test]
    fn remove_base_purl_does_not_touch_other_versions() {
        let mut patches = HashMap::new();
        patches.insert(
            "pkg:pypi/six@1.16.0?artifact_id=sdist".to_string(),
            make_record("uuid-16-sdist"),
        );
        patches.insert(
            "pkg:pypi/six@1.17.0?artifact_id=sdist".to_string(),
            make_record("uuid-17-sdist"),
        );
        let mut manifest = PatchManifest {
            patches,
            setup: None,
        };

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:pypi/six@1.16.0"),
            &Default::default(),
        );

        assert_eq!(removed, vec!["pkg:pypi/six@1.16.0?artifact_id=sdist"]);
        assert_eq!(manifest.patches.len(), 1);
        assert!(manifest
            .patches
            .contains_key("pkg:pypi/six@1.17.0?artifact_id=sdist"));
    }

    /// Drift-kept exclusions survive the removal of their matching
    /// siblings: the record whose vendored state was kept stays.
    #[test]
    fn remove_matching_honors_exclusions() {
        let mut manifest = multi_variant_manifest();
        let exclusions: HashSet<String> =
            ["pkg:pypi/six@1.16.0?artifact_id=sdist".to_string()].into();

        let removed = remove_matching(
            &mut manifest,
            &Target::parse("pkg:pypi/six@1.16.0"),
            &exclusions,
        );

        assert_eq!(
            removed.len(),
            2,
            "the two wheels go, the excluded sdist stays"
        );
        assert!(manifest
            .patches
            .contains_key("pkg:pypi/six@1.16.0?artifact_id=sdist"));
        assert!(manifest.patches.contains_key("pkg:npm/foo@1.0"));
        assert_eq!(manifest.patches.len(), 2);
    }

    // ── human output formatters ──────────────────────────────────────────

    #[test]
    fn remove_header_by_mode_and_count() {
        let h = |n, dry, pres, skip| format_remove_header("pkg:npm/a@1", n, false, dry, pres, skip);
        assert_eq!(
            h(1, false, false, false),
            "The following patch will be removed:"
        );
        assert_eq!(
            h(2, true, false, false),
            "The following patches would be removed:"
        );
        assert_eq!(
            h(1, false, true, false),
            "The following patch will be rolled back (patch records preserved):"
        );
        assert_eq!(
            h(1, false, false, true),
            "The following patch will be removed from the manifest (files are not rolled back):"
        );
        assert_eq!(
            format_remove_header("pkg:pypi/six@1.17.0", 3, true, false, false, false),
            "pkg:pypi/six@1.17.0 matches 3 release variants — all will be removed:"
        );
    }

    #[test]
    fn remove_prompt_names_every_leg() {
        assert_eq!(
            remove_prompt(1, false, false, 0, 0),
            "Remove 1 patch and roll back its files?"
        );
        assert_eq!(
            remove_prompt(2, false, false, 0, 0),
            "Remove 2 patches and roll back their files?"
        );
        assert_eq!(
            remove_prompt(1, false, false, 0, 1),
            "Remove 1 patch, roll back its files, and unwind 1 hosted patch?"
        );
        assert_eq!(
            remove_prompt(1, false, false, 2, 1),
            "Remove 1 patch, roll back its files, revert 2 vendored artifacts, and unwind 1 \
             hosted patch?"
        );
        assert_eq!(
            remove_prompt(1, true, false, 1, 0),
            "Roll back files for 1 patch and unwire 1 vendored artifact? (patch records will \
             be preserved)"
        );
        assert_eq!(
            remove_prompt(3, false, true, 0, 0),
            "Remove 3 patches from the manifest without rolling back their files?"
        );
    }

    #[test]
    fn rollback_counts_lines() {
        assert_eq!(
            format_rollback_counts(false, 1, 0),
            vec!["Rolled back 1 package"]
        );
        assert_eq!(
            format_rollback_counts(true, 2, 1),
            vec![
                "Would roll back 2 packages",
                "1 package already in original state"
            ]
        );
        assert!(format_rollback_counts(false, 0, 0).is_empty());
    }

    /// The record is gone, so the warning never offers the kept blobs as a
    /// way back on their own: reinstalling is the remedy, and the blobs are
    /// mentioned (only where they exist) with what they still need.
    #[test]
    fn not_installed_warning_names_a_remedy_that_works() {
        let with = format_not_installed_warning(&["pkg:npm/a@1"], &[]);
        assert_eq!(
            with,
            vec![
                "",
                "Warning: 1 removed patch had no matching installed package, so nothing was \
                 restored (a crawler miss would look the same). To restore a copy this run \
                 did not find, reinstall the package, or record the patch again with \
                 `socket-patch get` and roll it back; its original blobs stay in \
                 .socket/blobs only until the next blob cleanup (`repair`, `scan --prune`):",
                "  - pkg:npm/a@1",
            ]
        );
        assert_eq!(
            format_not_installed_warning(&[], &["pkg:npm/b@1", "pkg:npm/c@1"]),
            vec![
                "",
                "Warning: 2 removed patches had no matching installed package, so nothing \
                 was restored (a crawler miss would look the same). To restore copies this \
                 run did not find, reinstall the packages:",
                "  - pkg:npm/b@1",
                "  - pkg:npm/c@1",
            ]
        );
        assert_eq!(
            format_not_installed_warning(&[], &["pkg:npm/b@1"])[1],
            "Warning: 1 removed patch had no matching installed package, so nothing was \
             restored (a crawler miss would look the same). To restore a copy this run did \
             not find, reinstall the package:"
        );
        assert_eq!(
            format_not_installed_warning(&["pkg:npm/a@1", "pkg:npm/d@1"], &[])[1],
            "Warning: 2 removed patches had no matching installed package, so nothing was \
             restored (a crawler miss would look the same). To restore copies this run did \
             not find, reinstall the packages, or record the patches again with \
             `socket-patch get` and roll them back; their original blobs stay in \
             .socket/blobs only until the next blob cleanup (`repair`, `scan --prune`):"
        );
        assert!(format_not_installed_warning(&[], &[]).is_empty());
    }

    #[test]
    fn blob_sweep_line() {
        assert_eq!(
            format_blob_sweep(1, 2048, &[], false),
            "Removed 1 unused blob (2.00 KB freed)"
        );
        assert_eq!(
            format_blob_sweep(2, 10, &["h1".to_string(), "h2".to_string()], true),
            "Would remove 2 unused blobs (10 B would be freed)\nUnused blobs:\n  - h1\n  - h2"
        );
    }
}
