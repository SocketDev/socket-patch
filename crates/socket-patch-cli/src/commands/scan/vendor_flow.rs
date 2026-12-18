//! The vendored-mode (`--mode vendored`) flow driven by
//! `scan`: the shared download → vendor-engine → GC step, its JSON and
//! interactive arms, the pre-download skip partitions, and the `boxed_*`
//! transient-frame constructors that keep the never-taken vendor branches
//! out of `run`'s poll frame (Windows 1 MiB main-thread stack).
//!
//! Vendored mode is manifest-free: the download phase fetches the patch
//! records in memory ([`download_patch_records_reusing`]), the vendor engine
//! embeds each record in its ledger entry (`detached: true`), and
//! `.socket/manifest.json` is never written — a project vendored by an
//! older, manifest-mode CLI is migrated on its next vendored run (see
//! [`migrate_legacy_manifest_records`]).
//!
//! One API client per run: `scan`/`get` build it once (proxy fallback
//! included) and thread it through the download phase and into the vendor
//! engine's service config; the views the download phase fetched seed the
//! in-memory stager, so no view is fetched twice.

use socket_patch_core::api::client::ApiClient;
use socket_patch_core::api::types::{BatchPackagePatches, PatchResponse, PatchSearchResult};
use socket_patch_core::manifest::operations::{read_manifest, write_manifest};
use socket_patch_core::manifest::schema::PatchRecord;
use socket_patch_core::telemetry::{track_patch_vendor_failed, TelemetryAuth};
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vendor::refusals::{vendor_refusals, RefusalScope, VendorRefusal};
use socket_patch_core::vendor::{load_state, save_state, VendorState};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use crate::args::GlobalArgs;
use crate::commands::agent_download::tag_mode;
use crate::commands::agent_download::{
    download_patch_records_reusing, DetachedDownload, DownloadParams,
};
use crate::commands::lock_cli::lock_failure;
use crate::commands::vendor::{
    note_classic_migration_risk, symlinked_wiring_warnings, track_outcomes_for_vendor,
};
use crate::commands::vendored_backend::{records_manifest, ApplyRequest, Closing, VendoredBackend};
use crate::ecosystem_dispatch::NpmCrawlSnapshot;
use crate::json_envelope::{
    Command as EnvelopeCommand, Envelope, EnvelopeError, PatchAction, PatchEvent, RunWarning,
    Status,
};
use crate::ui::plural;

use super::gc::{gc_into, print_gc_vendored_line, run_apply_gc};
use super::rollout::Stage;
use super::{
    classified_rows, discover_selected, download_params, embed_vex_into_json,
    emit_discovery_error_json, emit_scan, finish_rollout_json, push_run_warning, writers_of,
    ScanArgs,
};

/// Run-level warning: a `.socket/manifest.json` record for a purl the
/// vendor ledger now owns (detached entry with an embedded record) was
/// dropped — the ledger is the single owner of vendored state.
const VENDOR_MANIFEST_RECORD_MIGRATED: &str = "vendor_manifest_record_migrated";
/// Run-level warning: the migration above could not read or rewrite the
/// manifest (or the ledger); the legacy records were left in place.
const VENDOR_MANIFEST_MIGRATION_FAILED: &str = "vendor_manifest_migration_failed";

/// The vendor step's error: the contract code, its message and — when the
/// step had already taken the lock and died at staging — the vendor
/// Envelope it was building, demoted to `partialFailure`, for the caller's
/// JSON fold. Lock failures precede the step and carry `None`.
type VendorStepError = (&'static str, String, Option<Box<Envelope>>);
/// `(has_errors, envelope)` from a step that reached the engine, else a
/// [`VendorStepError`].
type VendorStepResult = Result<(bool, Envelope), VendorStepError>;

/// One selected patch's verdict in the vendored dry-run preview.
#[derive(Debug, Clone)]
pub(crate) enum PreviewVerdict {
    /// The wet run's preflight would refuse it before any download.
    WouldRefuse { code: String, detail: String },
    /// The vendor ledger already holds it at this uuid.
    AlreadyVendored,
    /// The ledger holds the purl at another uuid: a re-vendor.
    WouldRevendor { old_uuid: String },
    /// Not vendored yet.
    WouldVendor,
}

impl PreviewVerdict {
    /// For a row the wet run's preflight stops: whether it is an expected
    /// skip (`[skip]`, exit 0) rather than a failure. `None` for the rest.
    fn would_skip(&self) -> Option<bool> {
        match self {
            Self::WouldRefuse { code, .. } => {
                Some(socket_patch_core::vendor::refusals::refusal_is_benign(code))
            }
            _ => None,
        }
    }
}

/// One row of [`VendorPreview`].
#[derive(Debug, Clone)]
pub(crate) struct PreviewRow {
    pub(crate) purl: String,
    pub(crate) uuid: String,
    pub(crate) verdict: PreviewVerdict,
    /// Symlinked wiring files the wet run's commit refuses to rename over
    /// (see [`symlinked_wiring_warnings`]); only on vendor/revendor rows.
    pub(crate) warnings: Vec<RunWarning>,
}

/// The vendored dry-run preview, purl-sorted (see [`preview_vendor`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct VendorPreview {
    pub(crate) rows: Vec<PreviewRow>,
    /// The patches refused with another patch of their gem, whose row
    /// reports the refusal for the gem
    /// ([`socket_patch_core::vendor::refusals::repeated_gem_refusals`]):
    /// refused, with no row of their own.
    refused_with_their_gem: HashSet<String>,
}

impl VendorPreview {
    /// How many rows the wet run would refuse as failures.
    pub(crate) fn refused_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.verdict.would_skip() == Some(false))
            .count()
    }

    /// How many rows the wet run would skip without failing: a refusal
    /// under a benign code.
    pub(crate) fn skipped_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.verdict.would_skip() == Some(true))
            .count()
    }

    /// The purls the wet run would refuse: the rollout planning pass, so a
    /// refused NEW patch holds no `--max-new-patches` slot (it still
    /// reaches the engine, which reports the refusal).
    pub(crate) fn refused_purls(&self) -> HashSet<String> {
        self.rows
            .iter()
            .filter(|r| matches!(r.verdict, PreviewVerdict::WouldRefuse { .. }))
            .map(|r| r.purl.clone())
            .chain(self.refused_with_their_gem.iter().cloned())
            .collect()
    }

    /// Keep only the rows of `selected` (the patches the rollout plan left
    /// in the run), so a preview computed before planning renders exactly
    /// what this run would vendor. Every verdict is per patch, so a row
    /// does not depend on which other patches were previewed with it (but
    /// for a gem's refusal, which has one row for the patches refused
    /// alike; the plan never takes a refused patch out of the run).
    pub(crate) fn retain_selected(&mut self, selected: &[PatchSearchResult]) {
        let keep: HashSet<(&str, &str)> = selected
            .iter()
            .map(|p| (p.purl.as_str(), p.uuid.as_str()))
            .collect();
        self.rows
            .retain(|r| keep.contains(&(r.purl.as_str(), r.uuid.as_str())));
    }

    /// Record the preview into a dry-run envelope, every event carrying
    /// `details.mode: "vendored"`: `verified` for a patch the wet run would
    /// vendor (`oldUuid` on a re-vendor), `skipped` / `already_vendored`
    /// for one in sync, and `skipped` with the preflight's code for one the
    /// wet run would refuse (never a status or exit change). Each symlink
    /// advisory joins the top-level `warnings`, prefixed with its purl.
    pub(crate) fn record_into(&self, env: &mut Envelope) {
        for row in &self.rows {
            let event = match &row.verdict {
                PreviewVerdict::WouldRefuse { code, detail } => {
                    PatchEvent::new(PatchAction::Skipped, row.purl.as_str())
                        .with_reason(code.as_str(), detail.as_str())
                }
                PreviewVerdict::AlreadyVendored => {
                    PatchEvent::new(PatchAction::Skipped, row.purl.as_str()).with_reason(
                        "already_vendored",
                        "artifact and wiring already in sync for this patch uuid",
                    )
                }
                PreviewVerdict::WouldRevendor { old_uuid } => {
                    PatchEvent::new(PatchAction::Verified, row.purl.as_str())
                        .with_old_uuid(old_uuid.as_str())
                }
                PreviewVerdict::WouldVendor => {
                    PatchEvent::new(PatchAction::Verified, row.purl.as_str())
                }
            };
            env.record(tag_mode(
                event.with_uuid(row.uuid.as_str()),
                Some("vendored"),
            ));
            env.warnings.extend(
                row.warnings.iter().map(|w| {
                    RunWarning::new(w.code.as_str(), format!("{}: {}", row.purl, w.detail))
                }),
            );
        }
    }

    /// The uuids of the rows the wet run would vendor or already holds:
    /// every row it would not refuse.
    pub(crate) fn landing_uuids(&self) -> HashSet<&str> {
        self.rows
            .iter()
            .filter(|r| !matches!(r.verdict, PreviewVerdict::WouldRefuse { .. }))
            .map(|r| r.uuid.as_str())
            .collect()
    }

    /// How many rows the ledger already holds at their uuid.
    pub(crate) fn in_sync_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| matches!(r.verdict, PreviewVerdict::AlreadyVendored))
            .count()
    }

    /// The human `--dry-run` headline: every row, less the ones the wet
    /// run would refuse or skip as already vendored (#1850).
    fn dry_run_line(&self) -> String {
        super::render::dry_run_line(super::render::Plan::Vendor {
            total: self.rows.len(),
            refused: self.refused_count(),
            in_sync: self.in_sync_count(),
            skipped: self.skipped_count(),
        })
    }

    /// Human rendering of the preview: the headline, then a `[skip] …
    /// (already vendored)` line for each in-sync row (stderr, the wet
    /// run's line and stream), a `[would-refuse]` line naming what the wet
    /// run would refuse and why (a `[skip]` line on stderr, as the wet run
    /// prints it, when the refusal is an expected skip), and the symlink
    /// advisories. Shared by
    /// `scan --mode vendored --dry-run` and `get … --mode vendored
    /// --dry-run` so the two cannot drift. Callers gate it on `--silent`.
    pub(crate) fn print_human(&self) {
        println!("{}", self.dry_run_line());
        for row in &self.rows {
            if matches!(row.verdict, PreviewVerdict::AlreadyVendored) {
                eprintln!(
                    "{}",
                    crate::commands::agent_download::format_record_skip(
                        &row.purl,
                        "already vendored"
                    )
                );
            }
        }
        for row in &self.rows {
            if let PreviewVerdict::WouldRefuse { code, detail } = &row.verdict {
                if row.verdict.would_skip() == Some(true) {
                    // The wet run's line and stream.
                    eprintln!(
                        "{}",
                        crate::commands::agent_download::format_refusal_skip(
                            &row.purl, code, detail
                        )
                    );
                } else {
                    println!("  [would-refuse] {} ({code}): {detail}", row.purl);
                }
            }
        }
        for row in &self.rows {
            for w in &row.warnings {
                println!("  [warning] {} ({}): {}", row.purl, w.code, w.detail);
            }
        }
    }
}

/// Dry-run preview for `scan --mode vendored` (and `get … --mode vendored
/// --dry-run`): classify each selected patch against the vendor ledger
/// without writing anything or touching the network beyond discovery
/// (see [`PreviewVerdict`]): would-refuse for every purl the wet run
/// refuses before any download
/// ([`socket_patch_core::vendor::refusals::vendor_refusals`]: the npm
/// flavor gates, the package-lock project refusal, a hosted pnpm pin's
/// takeover (#853), the npm lock-text gates (#1976) and every refusal the
/// cargo backend raises before it asks the patch service, #2554), for PyPI
/// purls the PyPI backend's wiring guards refuse ([`pypi_refusals`],
/// #891), and for the gem hosted→vendored takeover refusals
/// ([`crate::commands::vendor::gem_takeover_preview_refusals`]). The
/// preview stays a ledger classification otherwise (engine refusals outside
/// these are not predicted), and a would-refuse never flips the run's
/// status or exit code. The refusals are the only disk access besides the
/// ledger (the PyPI one may also probe `pipenv --version` and list Hatch
/// environments, as the wet run's guards do; the lock-text gates read the
/// lock, the manifest and, for a refused package the lock does not resolve
/// to a registry source, the installed tree; the cargo ones also read the
/// project's `vendor/` tree, the manifests above it and the cargo config
/// chain).
///
/// The one answer to "which selected patches would the wet run refuse?":
/// the dry-run rows and the rollout planning pass
/// ([`VendorPreview::refused_purls`]) both read it, so a patch the dry run
/// shows as would-refuse never takes a `--max-new-patches` slot (#1908,
/// #1976). Resolves the run's `--patch-server-url` origins and the gem
/// takeover refusals itself.
pub(crate) async fn preview_vendor(
    common: &GlobalArgs,
    selected: &[PatchSearchResult],
) -> VendorPreview {
    let origins = crate::commands::hosted_unwind::patch_server_origins(common);
    let takeover = crate::commands::vendor::gem_takeover_preview_refusals(
        common,
        selected.iter().map(|p| p.purl.as_str()),
    )
    .await;
    preview_vendor_with(&common.cwd, selected, &origins, &takeover).await
}

/// [`preview_vendor`] over caller-resolved `origins` (the run's
/// `--patch-server-url` origins) and `takeover_refusals` (keyed by the
/// selected purl, each a would-refuse row); the unit tests seed both.
async fn preview_vendor_with(
    cwd: &Path,
    selected: &[PatchSearchResult],
    origins: &[String],
    takeover_refusals: &HashMap<String, (&'static str, String)>,
) -> VendorPreview {
    // The ledger load outcome reaches the refusals AS a result, so an
    // unreadable ledger previews as `vendor_state_unreadable` rather than
    // as an empty ledger.
    let state = load_state(cwd).await;
    // Hosted pins matter only to the ecosystems whose refusals are scoped
    // by them; discovery is skipped for any other selection.
    let pins = if selected.iter().any(|p| {
        ["pkg:npm/", "pkg:cargo/", "pkg:pypi/"]
            .iter()
            .any(|prefix| p.purl.starts_with(prefix))
    }) {
        crate::commands::agent_download::hosted_pins(cwd, origins.to_vec()).await
    } else {
        Vec::new()
    };
    let options = socket_patch_core::crawlers::CrawlerOptions {
        cwd: cwd.to_path_buf(),
        global: false,
        global_prefix: None,
    };
    let installed = crate::commands::vendor::installed_lookup(&options, None);
    let refusals = vendor_refusals(
        cwd,
        &crate::commands::agent_download::selection_pairs(selected),
        state.as_ref().map(|s| &s.entries),
        &RefusalScope {
            hosted_pins: &pins,
            installed: &installed,
        },
    )
    .await;
    let state = state.unwrap_or_default();
    let claimed = crate::commands::agent_download::claimed_purls(&pins);
    let pypi_refusals = pypi_refusals(cwd, selected, origins, &claimed, takeover_refusals).await;
    // A takeover refusal arrives as its backend wrote it; the wet run
    // builds the same text into a `VendorRefusal`, which redacts it.
    let refuse = |code: &str, detail: &str| PreviewVerdict::WouldRefuse {
        code: code.to_string(),
        detail: socket_patch_core::utils::redact::redact_message(detail.to_string()),
    };
    let mut rows: Vec<PreviewRow> = selected
        .iter()
        .map(|p| {
            // The patch of a platform gem is recorded with its tree, in
            // the entry of the gem's fix.
            let vendored = socket_patch_core::vendor::vendored_uuid(&state.entries, &p.purl);
            let verdict = match vendored {
                // Refusal takes priority: a preserved ledger can name this
                // UUID even after rollback has removed its live wiring.
                _ if refusals.contains_key(&p.purl) => {
                    let VendorRefusal { code, detail, .. } = &refusals[&p.purl];
                    refuse(code, detail)
                }
                _ if takeover_refusals.contains_key(&p.purl) => {
                    let (code, detail) = &takeover_refusals[&p.purl];
                    refuse(code, detail)
                }
                _ if pypi_refusals.contains_key(&p.purl) => {
                    let (code, detail) = &pypi_refusals[&p.purl];
                    refuse(code, detail)
                }
                Some(uuid) if uuid == p.uuid => PreviewVerdict::AlreadyVendored,
                Some(uuid) => PreviewVerdict::WouldRevendor {
                    old_uuid: uuid.to_string(),
                },
                None => PreviewVerdict::WouldVendor,
            };
            let warnings = match verdict {
                PreviewVerdict::WouldRevendor { .. } | PreviewVerdict::WouldVendor => {
                    symlinked_wiring_warnings(cwd, &p.purl)
                        .into_iter()
                        .map(|w| RunWarning::new(w.code, w.detail))
                        .collect()
                }
                _ => Vec::new(),
            };
            PreviewRow {
                purl: p.purl.clone(),
                uuid: p.uuid.clone(),
                verdict,
                warnings,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.purl.cmp(&b.purl));
    // As the wet run reports it: a gem's refusal has one row.
    let refused_with_their_gem =
        socket_patch_core::vendor::refusals::repeated_gem_refusals(rows.iter().filter_map(|row| {
            match &row.verdict {
                PreviewVerdict::WouldRefuse { code, detail } => {
                    Some((row.purl.as_str(), code.as_str(), detail.as_str()))
                }
                _ => None,
            }
        }));
    rows.retain(|row| !refused_with_their_gem.contains(&row.purl));
    VendorPreview {
        rows,
        refused_with_their_gem,
    }
}

/// The PyPI purls of `selected` the vendor backend's prelude refuses
/// before it builds or downloads anything (the routing and wiring guards a
/// standalone `vendor --dry-run` already reports, such as
/// `pypi_no_requirements` or `pypi_uv_no_sources`), keyed by purl (#891).
/// Read-only. A purl the caller's takeover gates already refuse is not
/// asked again, and neither is one with a live hosted pin: the wet run
/// restores its upstream entry before the backend runs, so its guards
/// would judge text this preview never stages (as for the takeovers of
/// every ecosystem but pnpm, whose takeover refusal is one of
/// [`socket_patch_core::vendor::refusals::vendor_refusals`]).
async fn pypi_refusals(
    cwd: &Path,
    selected: &[PatchSearchResult],
    origins: &[String],
    claimed: &HashSet<PurlKey>,
    takeover_refusals: &HashMap<String, (&'static str, String)>,
) -> HashMap<String, (&'static str, String)> {
    let pypi: Vec<&PatchSearchResult> = selected
        .iter()
        .filter(|p| p.purl.starts_with("pkg:pypi/") && !takeover_refusals.contains_key(&p.purl))
        .collect();
    if pypi.is_empty() {
        return HashMap::new();
    }
    let candidates: Vec<(&str, &str)> = pypi
        .into_iter()
        .filter(|p| !claimed.contains(&PurlKey::new(&p.purl)))
        .map(|p| (p.purl.as_str(), p.uuid.as_str()))
        .collect();
    socket_patch_core::vendor::pypi::preview_refusals(cwd, &candidates, origins).await
}

/// Fold the vendor engine's envelope into a `scan` / `get` envelope (no
/// nested envelope): its events — each tagged `details.mode: "vendored"`
/// — are appended with their summary counts as the engine counted them
/// (its per-package advisories are uncounted `skipped` events, as in
/// `vendor`), its warnings and sidecars join the outer ones, and a failed
/// or partially failed engine run marks the outer run `partialFailure`.
/// The engine's own top-level error (if any) becomes the outer run's
/// `error` (a caller that aborts with its own error overrides it).
pub(crate) fn merge_vendor_envelope(env: &mut Envelope, venv: Envelope) {
    let (to, from) = (&mut env.summary, &venv.summary);
    to.discovered += from.discovered;
    to.downloaded += from.downloaded;
    to.applied += from.applied;
    to.updated += from.updated;
    to.skipped += from.skipped;
    to.failed += from.failed;
    to.removed += from.removed;
    to.verified += from.verified;
    to.rebuilt += from.rebuilt;
    to.rolled_back += from.rolled_back;
    env.events.extend(
        venv.events
            .into_iter()
            .map(|e| tag_mode(e, Some("vendored"))),
    );
    env.warnings.extend(venv.warnings);
    env.sidecars.extend(venv.sidecars);
    // A hard engine error (an unreadable vendor ledger, a refused group
    // commit, `vendor_commit_failed`) keeps its `{code, message}`: the
    // engine returns `Ok` with the error marked, so dropping it here would
    // leave a bare `partialFailure` with no code.
    if let Some(error) = venv.error {
        env.mark_error(error);
    } else if venv.summary.failed > 0
        || matches!(venv.status, Status::PartialFailure | Status::Error)
    {
        env.mark_partial_failure();
    }
}

/// Everything the vendor step takes: the in-memory `records` to vendor
/// (from [`download_patch_records_reusing`] or `get`'s download phase), the
/// blob `seed` that phase fetched (so the stager fetches no view twice),
/// the run's API client, and the run outcome so far for telemetry.
pub(crate) struct VendorStep<'a> {
    /// The command the user ran (`scan`, `get`): what the step's telemetry
    /// reports as its command.
    pub(crate) command: &'static str,
    pub(crate) common: &'a GlobalArgs,
    pub(crate) records: HashMap<String, PatchRecord>,
    pub(crate) client: ApiClient,
    pub(crate) use_public_proxy: bool,
    /// Print "No vendorable patches in scope." when there are no records
    /// at all (the step is a silent no-op then). `get --mode vendored` and
    /// scan's JSON arm want it; scan's interactive arm prints its own
    /// closing line instead (see [`format_nothing_vendored`]).
    pub(crate) report_empty: bool,
    /// The npm half of scan's crawl, for the engine to reuse instead of
    /// walking the untouched tree again (see `vendor_records_reusing`).
    pub(crate) prior: Option<&'a NpmCrawlSnapshot>,
    /// The download phase failed or refused some patch: the run exits 1
    /// and its telemetry must not report a clean vendoring.
    pub(crate) download_errors: bool,
    /// The patches the download phase could not get
    /// (`DetachedDownload::failed_outcomes`), for the step's telemetry to
    /// name beside the ones it vendored.
    pub(crate) download_failures: Vec<socket_patch_core::telemetry::PatchOutcome>,
    pub(crate) telemetry_auth: &'a TelemetryAuth,
    /// What the step's human close takes from this run (see
    /// [`VendoredBackend::with_closing`]): the lines under its summary
    /// line, and how many packages the download phase failed or refused
    /// a patch of (`DetachedDownload::failed_packages`), which the summary
    /// line counts.
    pub(crate) closing: Closing<'a>,
}

/// The one vendored-apply entry of `scan --mode vendored` (JSON and
/// interactive arms) and `get --mode vendored`: acquire the apply lock,
/// drive [`VendoredBackend::apply`] detached (every ledger entry embeds its
/// record) over the run's client, migrate any legacy manifest records the
/// ledger now owns, run the run-level advisories — all under the lock —
/// then report the run's telemetry.
///
/// An empty `records` map is a no-op BEFORE the lock: nothing is staged and
/// no `.socket/` is created.
///
/// `Ok((has_errors, envelope))` — `has_errors` includes
/// [`VendorStep::download_errors`]. `Err((code, message, envelope))` is a
/// lock/stage failure the caller folds into its own output shape. A lock
/// failure carries no envelope; a staging failure (`no_local_source`) hands
/// back the step's envelope demoted to `partialFailure`, so
/// `.vendor.status` inside a `"status":"error"` result never reads
/// `success`.
async fn run_vendor_step(step: VendorStep<'_>) -> VendorStepResult {
    let VendorStep {
        command,
        common,
        records,
        client,
        use_public_proxy,
        report_empty,
        prior,
        download_errors,
        download_failures,
        telemetry_auth,
        closing,
    } = step;
    // The records' patches, for the telemetry of a run whose events name
    // packages only.
    let uuids: HashMap<String, String> = records
        .iter()
        .map(|(purl, record)| (purl.clone(), record.uuid.clone()))
        .collect();
    let outcome = vendor_under_lock(
        common,
        records,
        client,
        use_public_proxy,
        report_empty,
        prior,
        closing,
    )
    .await;
    match &outcome {
        // Telemetry follows the RUN outcome: a download-phase failure (a
        // Bun refusal, a failed view fetch) exits 1 and must not report a
        // successful vendoring of zero patches.
        Ok((vendor_errors, venv)) => {
            track_outcomes_for_vendor(
                command,
                download_errors || *vendor_errors,
                venv,
                common.dry_run,
                &uuids,
                &download_failures,
                telemetry_auth,
            )
            .await
        }
        // Nothing was vendored: every downloaded patch is one the step
        // failed on, beside the ones that never downloaded.
        Err((code, message, _)) => {
            let failed = crate::telemetry_outcomes::with_more(
                crate::telemetry_outcomes::uniform_outcomes(
                    uuids
                        .iter()
                        .map(|(purl, uuid)| (purl.as_str(), uuid.as_str())),
                    socket_patch_core::telemetry::MODE_VENDORED,
                    socket_patch_core::telemetry::OUTCOME_FAILED,
                    Some(code),
                ),
                &download_failures,
            );
            track_patch_vendor_failed(
                command,
                code,
                message,
                common.dry_run,
                &failed,
                telemetry_auth,
            )
            .await
        }
    }
    outcome.map(|(vendor_errors, venv)| (download_errors || vendor_errors, venv))
}

/// [`run_vendor_step`]'s locked half (see there).
async fn vendor_under_lock(
    common: &GlobalArgs,
    records: HashMap<String, PatchRecord>,
    client: ApiClient,
    use_public_proxy: bool,
    report_empty: bool,
    prior: Option<&NpmCrawlSnapshot>,
    closing: Closing<'_>,
) -> VendorStepResult {
    let mut env = Envelope::new(EnvelopeCommand::Vendor);
    env.dry_run = common.dry_run;
    if records.is_empty() {
        if report_empty && !common.json && !common.silent {
            println!("No vendorable patches in scope.");
        }
        return Ok((false, env));
    }
    // The one socket-dir / manifest-path derivation every caller shares.
    let manifest_path = common.resolved_manifest_path();
    let socket_dir = common.socket_dir();
    let timeout = Duration::from_secs(common.lock_timeout.unwrap_or(0));
    // The guard lives to the end of the step so the ledger migration runs
    // under the lock too.
    let guard =
        crate::commands::lock_cli::acquire_with_status(&socket_dir, timeout, common.dry_run)
            .map_err(|e| {
                let (code, message) = lock_failure(&e, timeout);
                (code, message, None)
            })?;
    env.warnings
        .extend(crate::commands::lock_cli::commit_recovery_warning(&guard));

    // Staging probes blobs by the records' hashes; a manifest VIEW over the
    // in-memory records (a move, not a clone) is all it needs.
    let manifest = records_manifest(records);
    // The SAME service-config assembler the `vendor` command uses
    // (`--vendor-source` / `--vendor-url` / `--patch-server-url`), so
    // `scan --mode vendored` and `vendor` commit byte-identical artifacts.
    let run_client = crate::args::RunApiClient::new_with(Some(client.clone()));
    let service = common.vendor_service_config(Some(client), use_public_proxy);
    let applied = VendoredBackend::new(common, Some(&service))
        .with_closing(closing)
        .apply(
            ApplyRequest {
                manifest: &manifest,
                socket_dir: &socket_dir,
                // Loaded ONCE under the lock: the staging harvest reads it,
                // then the engine takes it over for its persists.
                ledger: load_state(&common.cwd).await,
                // Always detached: vendored mode is manifest-free.
                detached: true,
                force: false,
                prior,
                eject: None,
            },
            &mut env,
        )
        .await;
    migrate_legacy_manifest_records(
        common,
        &manifest_path,
        &manifest.patches,
        &run_client,
        &mut env,
    )
    .await;
    let has_errors = applied
        || matches!(
            env.status,
            crate::json_envelope::Status::PartialFailure | crate::json_envelope::Status::Error
        );
    if has_errors {
        env.mark_partial_failure();
    }
    note_classic_migration_risk(&mut env, &common.cwd, common);
    env.warnings
        .extend(crate::commands::sync_bazelignore(common, true).await);
    Ok((has_errors, env))
}

/// The ledger key addressable as `purl`: the exact key, else the entry
/// whose resolved `base_purl` equals it (see [`lookup_entry`]).
fn ledger_key_for(state: &VendorState, purl: &str) -> Option<String> {
    socket_patch_core::vendor::state::lookup_entry_kv(&state.entries, purl).map(|(k, _)| k.clone())
}

/// The vendoring succeeded but the older records still need a retry.
/// Keep the migration warning and count the failed handoff separately.
fn handoff_failure(common: &GlobalArgs, env: &mut Envelope, purls: &[String], detail: String) {
    if !common.json {
        eprintln!("Error: {detail}");
    }
    for purl in purls {
        env.record(
            PatchEvent::new(PatchAction::Failed, purl)
                .with_error(VENDOR_MANIFEST_MIGRATION_FAILED, detail.clone()),
        );
    }
    env.warn(VENDOR_MANIFEST_MIGRATION_FAILED, detail);
}

/// Migrate a project vendored by an older, manifest-mode CLI. For the purls
/// THIS run vendored (`records`, in-sync `already_vendored` skips included):
/// (1) a legacy entry in sync at a record's uuid is upgraded in place
/// (`detached: true` plus the embedded record), and (2) every
/// `.socket/manifest.json` record keyed by (or sharing a qualifier-stripped
/// base with) the purl's ledger entry is dropped, provided the entry is
/// detached with an embedded record AT the record's uuid. An emptied
/// manifest is left as `{"patches":{}}` (`list`/`apply`/`repair` distinguish
/// empty from missing). Scoped to the selection on purpose: an agent-mode
/// `get X` may record X at a NEWER uuid than the ledger's, a pending signal
/// a vendored run for another purl must not destroy. Idempotent; a project
/// with no manifest is untouched. A failed Cargo handoff requires a retry.
///
/// Caller holds the apply lock (both files are rewritten).
async fn migrate_legacy_manifest_records(
    common: &GlobalArgs,
    manifest_path: &Path,
    records: &HashMap<String, PatchRecord>,
    run_client: &crate::args::RunApiClient,
    env: &mut Envelope,
) {
    let mut manifest = match read_manifest(manifest_path).await {
        Ok(Some(m)) => m,
        Ok(None) => return,
        Err(e) => {
            push_run_warning(
                env,
                common,
                VENDOR_MANIFEST_MIGRATION_FAILED,
                format!(
                    "could not read {}: {e}; any records it holds for vendored packages \
                     were left in place",
                    manifest_path.display()
                ),
            );
            return;
        }
    };
    if manifest.patches.is_empty() {
        return;
    }
    // An unreadable ledger is the engine's report; nothing to migrate to.
    let Ok(mut state) = load_state(&common.cwd).await else {
        return;
    };

    // (1) Legacy same-uuid entries: upgrade in place.
    let mut upgraded = false;
    for (purl, record) in records {
        let Some(key) = ledger_key_for(&state, purl) else {
            continue;
        };
        let entry = state.entries.get_mut(&key).expect("key listed above");
        if entry.uuid == record.uuid && !(entry.detached && entry.record.is_some()) {
            entry.detached = true;
            entry.record = Some(record.clone());
            upgraded = true;
        }
    }
    if upgraded {
        if let Err(e) = save_state(&common.cwd, &state).await {
            push_run_warning(
                env,
                common,
                VENDOR_MANIFEST_MIGRATION_FAILED,
                format!("could not rewrite the vendor ledger: {e}; manifest records left in place"),
            );
            return;
        }
    }

    // (2) Drop the manifest records the ledger now owns — for this run's
    // purls only, and only when the ledger holds the purl at the record's
    // uuid (a purl whose vendoring FAILED this run keeps its manifest record
    // and the standalone `vendor` remedy it drives).
    use socket_patch_core::crawlers::Ecosystem;
    let mut attempted = std::collections::HashSet::new();
    let mut restored_records = Vec::new();
    let mut dropped: Vec<String> = Vec::new();
    for (purl, record) in records {
        let Some(key) = ledger_key_for(&state, purl) else {
            continue;
        };
        let entry = &state.entries[&key];
        if !(entry.detached && entry.record.is_some() && entry.uuid == record.uuid) {
            continue;
        }
        let base = PurlKey::new(&entry.base_purl);
        let keys: Vec<String> = manifest
            .patches
            .keys()
            .filter(|k| *k == &key || *k == purl || PurlKey::new(k) == base)
            .cloned()
            .collect();
        for k in keys {
            let previous = &manifest.patches[&k];
            if Ecosystem::from_purl(&entry.base_purl) == Some(Ecosystem::Cargo)
                && previous.uuid != entry.uuid
            {
                if !attempted.insert(k.clone()) {
                    continue;
                }
                let restored = crate::ecosystem_dispatch::boxed(|| {
                    crate::commands::cargo_cache_restore::restore(
                        common,
                        &entry.base_purl,
                        previous,
                        false,
                        run_client,
                        crate::commands::cargo_cache_restore::OtherRegistries::Judged,
                    )
                })
                .await;
                match restored {
                    Err(why) => {
                        handoff_failure(
                            common,
                            env,
                            std::slice::from_ref(&k),
                            format!(
                                "Kept the earlier manifest record for {k} after vendoring: {why}"
                            ),
                        );
                        continue;
                    }
                    Ok(Some(restored)) => {
                        restored_records.push(k.clone());
                        restored.report_handoff(common, env, &entry.base_purl);
                    }
                    Ok(None) => {}
                }
            }
            manifest.patches.remove(&k);
            dropped.push(k);
        }
    }
    if dropped.is_empty() {
        return;
    }
    dropped.sort();
    dropped.dedup();
    match write_manifest(manifest_path, &manifest).await {
        Ok(()) => push_run_warning(
            env,
            common,
            VENDOR_MANIFEST_RECORD_MIGRATED,
            format!(
                "{} moved to the vendor ledger (vendored mode is manifest-free): {}",
                plural(dropped.len(), "manifest record", "manifest records"),
                dropped.join(", ")
            ),
        ),
        Err(e) => {
            let detail = format!(
                "could not rewrite {} after moving {} to the vendor ledger: {e}",
                manifest_path.display(),
                dropped.join(", ")
            );
            if !restored_records.is_empty() {
                handoff_failure(common, env, &restored_records, detail);
            } else {
                push_run_warning(env, common, VENDOR_MANIFEST_MIGRATION_FAILED, detail);
            }
        }
    }
}

/// The `scan --mode vendored` JSON path: discovery → (dry-run preview | download
/// → vendor engine → GC → embedded VEX) → print `env` → exit code.
/// The dry-run arm skips the VEX embed (a `vex_skipped_dry_run` warning
/// instead): a dry run vendors nothing, so there is no state to attest.
///
/// Extracted from `run` (and called through `Box::pin`) so its temporaries
/// get their own poll frame: `run`'s frame must fit Windows' 1 MiB
/// main-thread stack, and debug builds reserve slots for never-taken branches.
#[allow(clippy::too_many_arguments)]
async fn run_vendor_json_path(
    args: &ScanArgs,
    api_client: &ApiClient,
    use_public_proxy: bool,
    all_packages_with_patches: &[BatchPackagePatches],
    can_access_paid_patches: bool,
    recorded: &super::rollout::RecordedState<'_>,
    batch_failed: bool,
    stage: &mut Stage,
    policy: &super::policy::ScanPolicy,
    env: &mut Envelope,
    manifest_path: &Path,
    socket_dir: &Path,
    scanned_purls: &HashSet<String>,
    vendored_purls: &HashSet<PurlKey>,
    prune: bool,
    telemetry_auth: &TelemetryAuth,
    // The npm half of scan's crawl, for the vendor engine to reuse.
    prior: Option<&NpmCrawlSnapshot>,
) -> i32 {
    // Same discovery as agent mode. Vendored purls are NOT filtered here —
    // re-vendoring a stale uuid is the point of the flag (same-uuid re-runs
    // land on the backend's `already_vendored` skip).
    let discovered = match discover_selected(
        api_client,
        all_packages_with_patches,
        can_access_paid_patches,
        policy,
        false,
        false,
        false,
        Some(&mut *env),
        // Vendored mode changes what Bundler installs: one fix for every
        // build of a gem the lock names as platform builds.
        Some(super::GemFixScope {
            cwd: &args.common.cwd,
            recorded: &recorded.index,
        }),
    )
    .await
    {
        Ok(d) => d,
        Err((code, message)) => {
            emit_discovery_error_json(env, &message);
            return code;
        }
    };
    let rows = classified_rows(
        stage,
        &discovered,
        recorded,
        batch_failed,
        all_packages_with_patches,
        Some(&mut *env),
    );
    // The vendored download asks the patch service for each patch it
    // vendors: a recorded patch the account cannot download is left out,
    // and its vendored tree stays as it is.
    let rows = super::writer_rows(rows, &discovered.offers, |_| false);
    // The planning pass: a patch the preflight refuses holds no slot (it
    // still reaches the engine, which reports the refusal).
    let writers = writers_of(&rows);
    let mut preview = preview_vendor(&args.common, &writers).await;
    let refused = preview.refused_purls();
    stage.plan(&rows, |r| !refused.contains(&r.writer.purl));
    let deferred = stage.deferred_keys();
    let selected: Vec<PatchSearchResult> = writers
        .into_iter()
        .filter(|p| !deferred.contains(&(p.purl.clone(), p.uuid.clone())))
        .collect();
    finish_rollout_json(stage, env);

    if args.common.dry_run {
        // No downloads, no backends: classify against the ledger
        // and preview the GC, exactly like agent mode's dry run (and the
        // human arm, which previews the same GC through `finish_human`).
        preview.retain_selected(&selected);
        preview.record_into(env);
        if prune {
            gc_into(
                &args.common,
                manifest_path,
                socket_dir,
                scanned_purls,
                vendored_purls,
                true,
                env,
            )
            .await;
        }
        // Embedded VEX is skipped on a dry run (nothing was vendored to
        // attest); the warning keeps the request visible.
        if args.vex.vex.is_some() {
            env.warnings.push(super::vex_dry_run_warning());
        }
        emit_scan(env);
        return 0;
    }

    // 1) Download phase: fetch the selected records in memory (the
    //    manifest is never written); its events join the envelope with
    //    `details.mode: "vendored"`.
    let params = download_params(
        args, /*save_only=*/ true, /*json=*/ true, /*silent=*/ true,
    );
    let download =
        boxed_download_patch_records(&selected, &params, api_client, HashMap::new(), prior).await;
    let download_failures = download.failed_outcomes();
    let failed_before = download.failed_packages();
    let (dl_code, _, records) = download.into_envelope(env);

    // 2) The vendor engine, under the same lock as apply/vendor (a no-op
    //    that creates nothing when there is nothing to vendor).
    let vendor_code = match boxed_vendor_step(VendorStep {
        command: "scan",
        common: &args.common,
        records,
        client: api_client.clone(),
        use_public_proxy,
        report_empty: true,
        prior,
        download_errors: dl_code != 0,
        download_failures,
        telemetry_auth,
        closing: Closing {
            lines: None,
            failed_before,
        },
    })
    .await
    {
        Ok((has_errors, venv)) => {
            merge_vendor_envelope(env, venv);
            i32::from(has_errors)
        }
        Err((code, message, venv)) => {
            // A step that ran (and died at staging) hands back its demoted
            // envelope; its events must reach the JSON consumer even though
            // the run aborts here. A lock failure carries none.
            if let Some(venv) = venv {
                merge_vendor_envelope(env, *venv);
            }
            env.mark_error(EnvelopeError::new(code, message));
            env.extra.remove("rollout");
            emit_scan(env);
            return 1;
        }
    };
    if vendor_code != 0 {
        env.mark_partial_failure();
    }

    // 3) GC AFTER the vendor step (when --prune), like the apply arm: the
    //    step never reads the manifest, so nothing there depends on the
    //    prune, and running it last lets the sweep reclaim what this run
    //    orphaned (a migrated legacy record's blobs, a superseded uuid dir).
    if prune {
        gc_into(
            &args.common,
            manifest_path,
            socket_dir,
            scanned_purls,
            vendored_purls,
            false,
            env,
        )
        .await;
    }

    let final_code = embed_vex_into_json(
        &args.common,
        &args.vex,
        api_client,
        manifest_path,
        vendor_code,
        env,
        false,
    )
    .await;
    emit_scan(env);
    final_code
}

/// The `scan --mode vendored` interactive arm: download → vendor engine → GC,
/// with human-readable output. `prefetched` holds the views the pre-download
/// baseline check already fetched (uuid-keyed), so the download phase
/// serves those records from memory. Extracted + boxed for the same
/// Windows-1-MiB-poll-frame reason as [`run_vendor_json_path`].
#[allow(clippy::too_many_arguments)]
async fn run_vendor_interactive_path(
    args: &ScanArgs,
    api_client: &ApiClient,
    use_public_proxy: bool,
    selected: &[PatchSearchResult],
    params: &DownloadParams,
    prefetched: HashMap<String, PatchResponse>,
    manifest_path: &Path,
    socket_dir: &Path,
    scanned_purls: &HashSet<String>,
    vendored_purls: &HashSet<PurlKey>,
    prune: bool,
    telemetry_auth: &TelemetryAuth,
    // The npm half of scan's crawl, for the vendor engine to reuse.
    prior: Option<&NpmCrawlSnapshot>,
    // The report's view of every package with a patch on offer, and the
    // invocation's report.
    plan: &[super::report::Package],
    report: &mut super::report::Run,
) -> i32 {
    // The download shows on the status line; the packages it fetched are
    // the rows under the summary line.
    let download =
        boxed_download_patch_records(selected, params, api_client, prefetched, prior).await;
    let download_failures = download.failed_outcomes();
    let failed_before = download.failed_packages();
    let (dl_code, records) = (download.code, download.records);
    // Patches the download phase could not get (it reported each one).
    let download_failed = download.failed as u64;
    // The vendor step is a silent no-op on an empty record set (it can't
    // know why it is empty); this arm can.
    let nothing_to_vendor = records.is_empty();
    // The measurements asked for when the patches were selected: in by
    // now, so the rows below show them.
    report.settle().await;

    // Under the engine's summary line: one row per package it vendored or
    // found already vendored. The engine calls this once it knows which;
    // those packages are then counted into the report below.
    let landed_purls: std::sync::Mutex<HashSet<PurlKey>> = Default::default();
    let landed_of = |keys: &HashSet<PurlKey>| -> HashSet<&str> {
        plan.iter()
            .filter(|p| keys.contains(&PurlKey::new(&p.purl)))
            .flat_map(|p| p.uuids.iter().map(String::as_str))
            .collect()
    };
    let rows_report = &*report;
    let closing_lines = |vendored: &[&str]| -> Vec<String> {
        let keys: HashSet<PurlKey> = vendored.iter().map(|purl| PurlKey::new(purl)).collect();
        let rows = rows_report.rows(plan, &landed_of(&keys));
        *landed_purls.lock().unwrap_or_else(|e| e.into_inner()) = keys;
        rows
    };
    let code = match boxed_vendor_step(VendorStep {
        command: "scan",
        common: &args.common,
        records,
        client: api_client.clone(),
        use_public_proxy,
        report_empty: false,
        prior,
        download_errors: dl_code != 0,
        download_failures,
        telemetry_auth,
        closing: Closing {
            lines: Some(&closing_lines),
            failed_before,
        },
    })
    .await
    {
        Ok((has_errors, _venv)) => {
            if nothing_to_vendor && !args.common.silent {
                println!("{}", format_nothing_vendored(download_failed));
            }
            i32::from(has_errors)
        }
        // Human mode prints no per-event lines even on success, so the
        // carried envelope has no human rendering to feed — JSON mode is
        // where the reconcile events must survive (see the JSON fold above).
        Err((code, message, _envelope)) => {
            eprintln!("{}", format_vendor_step_error(code, &message));
            return 1;
        }
    };
    let landed_purls = landed_purls.into_inner().unwrap_or_else(|e| e.into_inner());
    report.count(plan, &landed_of(&landed_purls));
    // GC after the vendor step (see the JSON arm).
    if prune {
        let gc = run_apply_gc(
            &args.common,
            manifest_path,
            socket_dir,
            scanned_purls,
            vendored_purls,
        )
        .await;
        if !args.common.silent {
            // The agent arm's GC line: pruned entries AND swept files.
            if let Some(line) = super::gc::format_gc_line(&gc, false) {
                println!("{line}");
            }
            print_gc_vendored_line(&gc);
            super::gc::print_gc_registry_lines(&gc, false);
        }
    }
    code
}

/// The closing line when the vendor step had no patch records at all:
/// either the download phase failed or refused every patch (and listed
/// why), or there was nothing to vendor in the first place.
fn format_nothing_vendored(download_failed: u64) -> String {
    if download_failed > 0 {
        format!(
            "Nothing was vendored: {} failed (see above).",
            plural(download_failed as usize, "patch", "patches")
        )
    } else {
        "No vendorable patches in scope.".to_string()
    }
}

/// The human error line (plus any remediation hint) for a failed vendor
/// step: `Error (<code>): <Message>.`. The code and message are the ones
/// the JSON envelope carries.
pub(crate) fn format_vendor_step_error(code: &str, message: &str) -> String {
    let message = crate::ui::sentence_case(message.trim_end_matches('.'));
    let mut out = if message.is_empty() {
        format!("Error ({code}).")
    } else {
        format!("Error ({code}): {message}.")
    };
    if code == "lock_held" {
        // Same advice as the other commands' lock error (lock_cli).
        out.push_str("\n  ");
        out.push_str(crate::commands::lock_cli::HELD_RETRY_HINT);
    }
    out
}

/// Partition purls matching `skip` out of the selected set and build their
/// `skipped` events (sorted by purl) with the contract `error_code`.
/// Two skip classes ride this, both removed BEFORE download:
///
/// * `"vendored"` — the patch is consumed from the committed artifact, and
///   moving the manifest past the vendored uuid would break VEX
///   verification (`vendor_uuid_mismatch`) until a vendor run.
/// * `"package_not_installed"` — the package is not on disk to patch in
///   place, and downloading its patch into the manifest would create a
///   not-yet-appliable entry. `scan --mode vendored` handles these (the
///   vendor engine auto-fetches lockfile-resolved packages).
///
/// A plain fn (not inlined into `run`) so the json! temporaries don't ride
/// `run`'s async poll frame — see [`run_vendor_json_path`].
pub(super) fn partition_skipped_selected(
    selected: Vec<PatchSearchResult>,
    skip: impl Fn(&str) -> bool,
    error_code: &str,
) -> (Vec<PatchSearchResult>, Vec<PatchEvent>) {
    let reason = match error_code {
        "vendored" => "managed by `socket-patch vendor`; skipped before download",
        _ => "not installed (lockfile-only); `scan --mode vendored` fetches it pristine",
    };
    let (skipped, kept): (Vec<_>, Vec<_>) = selected.into_iter().partition(|p| skip(&p.purl));
    let mut records: Vec<PatchEvent> = skipped
        .iter()
        .map(|p| {
            PatchEvent::new(PatchAction::Skipped, p.purl.as_str())
                .with_uuid(p.uuid.as_str())
                .with_reason(error_code, reason)
        })
        .collect();
    records.sort_by(|a, b| a.purl.cmp(&b.purl));
    (kept, records)
}

/// Construct the (large) vendor-JSON-path future on THIS transient frame
/// and hand `run` only the heap pointer. `Box::pin(run_vendor_json_path(..))`
/// inline in `run` would materialize the future (which embeds the whole
/// vendor engine) as a stack temporary in `run`'s poll frame, which has to
/// fit Windows' 1 MiB main-thread stack.
#[allow(clippy::too_many_arguments)]
pub(super) fn boxed_vendor_json_path<'a>(
    args: &'a ScanArgs,
    api_client: &'a ApiClient,
    use_public_proxy: bool,
    all_packages_with_patches: &'a [BatchPackagePatches],
    can_access_paid_patches: bool,
    recorded: &'a super::rollout::RecordedState<'a>,
    batch_failed: bool,
    stage: &'a mut Stage,
    policy: &'a super::policy::ScanPolicy,
    env: &'a mut Envelope,
    manifest_path: &'a Path,
    socket_dir: &'a Path,
    scanned_purls: &'a HashSet<String>,
    vendored_purls: &'a HashSet<PurlKey>,
    prune: bool,
    telemetry_auth: &'a TelemetryAuth,
    prior: Option<&'a NpmCrawlSnapshot>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = i32> + 'a>> {
    Box::pin(run_vendor_json_path(
        args,
        api_client,
        use_public_proxy,
        all_packages_with_patches,
        can_access_paid_patches,
        recorded,
        batch_failed,
        stage,
        policy,
        env,
        manifest_path,
        socket_dir,
        scanned_purls,
        vendored_purls,
        prune,
        telemetry_auth,
        prior,
    ))
}

/// The interactive twin of [`boxed_vendor_json_path`] — same transient-
/// frame indirection, same Windows-stack rationale.
#[allow(clippy::too_many_arguments)]
pub(super) fn boxed_vendor_interactive_path<'a>(
    args: &'a ScanArgs,
    api_client: &'a ApiClient,
    use_public_proxy: bool,
    selected: &'a [PatchSearchResult],
    params: &'a DownloadParams,
    prefetched: HashMap<String, PatchResponse>,
    manifest_path: &'a Path,
    socket_dir: &'a Path,
    scanned_purls: &'a HashSet<String>,
    vendored_purls: &'a HashSet<PurlKey>,
    prune: bool,
    telemetry_auth: &'a TelemetryAuth,
    prior: Option<&'a NpmCrawlSnapshot>,
    plan: &'a [super::report::Package],
    report: &'a mut super::report::Run,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = i32> + 'a>> {
    Box::pin(run_vendor_interactive_path(
        args,
        api_client,
        use_public_proxy,
        selected,
        params,
        prefetched,
        manifest_path,
        socket_dir,
        scanned_purls,
        vendored_purls,
        prune,
        telemetry_auth,
        prior,
        plan,
        report,
    ))
}

/// Transient-frame boxed constructor for [`run_vendor_step`] — the one
/// vendored-apply entry for scan's two arms and for `get --mode vendored`.
/// Same Windows-stack rationale as [`boxed_vendor_json_path`], one level
/// down (the engine itself is boxed inside `VendoredBackend::apply`).
pub(crate) fn boxed_vendor_step<'a>(
    step: VendorStep<'a>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = VendorStepResult> + 'a>> {
    Box::pin(run_vendor_step(step))
}

/// Transient-frame boxed constructor for the download-phase future used
/// inside the vendor paths, so the frame fits Windows' 1 MiB main-thread
/// stack (same rationale as [`boxed_vendor_json_path`]).
fn boxed_download_patch_records<'a>(
    selected: &'a [PatchSearchResult],
    params: &'a DownloadParams,
    api_client: &'a ApiClient,
    prefetched: HashMap<String, PatchResponse>,
    prior: Option<&'a NpmCrawlSnapshot>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = DetachedDownload> + 'a>> {
    Box::pin(download_patch_records_reusing(
        selected, params, api_client, prefetched, prior,
    ))
}

#[cfg(test)]
mod migration_tests {
    use super::{
        migrate_legacy_manifest_records, VENDOR_MANIFEST_MIGRATION_FAILED,
        VENDOR_MANIFEST_RECORD_MIGRATED,
    };
    use crate::args::GlobalArgs;
    use crate::json_envelope::{Command as EnvelopeCommand, Envelope};
    use socket_patch_core::manifest::operations::read_manifest;
    use socket_patch_core::manifest::schema::PatchRecord;
    use socket_patch_core::vendor::state::VendorArtifact;
    use socket_patch_core::vendor::{load_state, save_state, VendorEntry, VendorState};
    use std::collections::HashMap;
    use std::path::Path;

    const PURL: &str = "pkg:npm/left-pad@1.3.0";
    const QUALIFIED: &str = "pkg:npm/left-pad@1.3.0?artifact_id=x";
    const OTHER: &str = "pkg:npm/other@2.0.0";
    const UUID: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER_UUID: &str = "22222222-2222-4222-8222-222222222222";

    fn record(uuid: &str) -> PatchRecord {
        PatchRecord {
            uuid: uuid.into(),
            exported_at: "2026-01-01T00:00:00Z".into(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: "fixture".into(),
            license: "MIT".into(),
            tier: "free".into(),
        }
    }

    fn entry(uuid: &str, detached: bool, record: Option<PatchRecord>) -> VendorEntry {
        VendorEntry {
            detached,
            record,
            flavor: Some("package-lock".into()),
            ..VendorEntry::new(
                "npm".into(),
                PURL.into(),
                uuid.into(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: format!(".socket/vendor/npm/{uuid}/left-pad-1.3.0.tgz"),
                    sha256: String::new(),
                    size: None,
                    platform_locked: None,
                    file_inventory: None,
                },
                Vec::new(),
            )
        }
    }

    async fn seed_ledger(root: &Path, e: VendorEntry) {
        let mut state = VendorState::default();
        state.entries.insert(PURL.to_string(), e);
        save_state(root, &state).await.unwrap();
    }

    fn seed_manifest(root: &Path, purls: &[(&str, &str)]) {
        let socket = root.join(".socket");
        std::fs::create_dir_all(&socket).unwrap();
        let patches: serde_json::Map<String, serde_json::Value> = purls
            .iter()
            .map(|(p, u)| (p.to_string(), serde_json::to_value(record(u)).unwrap()))
            .collect();
        std::fs::write(
            socket.join("manifest.json"),
            serde_json::to_string_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
        )
        .unwrap();
    }

    fn common(root: &Path) -> GlobalArgs {
        GlobalArgs {
            cwd: root.to_path_buf(),
            silent: true,
            ..Default::default()
        }
    }

    fn warning_codes(env: &Envelope) -> Vec<&str> {
        env.warnings.iter().map(|w| w.code.as_str()).collect()
    }

    /// Do not change the parent process's environment or inspect the user's cache.
    fn isolated_cargo_home(test: &str, error: Option<&str>) -> Option<std::path::PathBuf> {
        const CHILD: &str = "SOCKET_PATCH_CARGO_MIGRATION_TEST";
        if let Some(home) = std::env::var_os(CHILD) {
            assert_eq!(std::env::var_os("CARGO_HOME").as_ref(), Some(&home));
            return Some(home.into());
        }
        let home = tempfile::tempdir().unwrap();
        let name = format!("commands::scan::vendor_flow::migration_tests::{test}");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, home.path())
            .env("CARGO_HOME", home.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{stderr}"
        );
        if let Some(detail) = error {
            assert_eq!(stderr.matches(detail).count(), 2, "{stdout}{stderr}");
            assert!(
                !stderr.contains("Warning: Kept the earlier manifest record"),
                "{stderr}"
            );
        }
        None
    }

    /// Cargo can still build from the registry copy patched by the old
    /// manifest. Keep that record until the before-blob can be restored.
    #[tokio::test]
    async fn restoring_a_record_checks_crates_io_and_rejects_an_incomplete_copy() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;
        use socket_patch_core::manifest::schema::PatchFileInfo;
        use std::fs;

        let Some(home) = isolated_cargo_home(
            "restoring_a_record_checks_crates_io_and_rejects_an_incomplete_copy",
            None,
        ) else {
            return;
        };
        let cached = home.join("registry/src/index.crates.io-1949cf8c6b5b557f/fixture-1.0.0");
        fs::create_dir_all(&cached).unwrap();
        let package = "[package]\nname='fixture'\nversion='1.0.0'\n";
        fs::write(cached.join("Cargo.toml"), package).unwrap();
        let file = cached.join("lib.rs");
        fs::write(&file, b"patched").unwrap();

        let tmp = tempfile::tempdir_in(&home).unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        let mut args = common(root);
        args.offline = true;
        const CRATE: &str = "pkg:cargo/fixture@1.0.0";
        let mut previous = record(UUID);
        previous.files.insert(
            "lib.rs".into(),
            PatchFileInfo {
                before_hash: hash(b"original"),
                after_hash: hash(b"patched"),
                mode: None,
            },
        );
        fs::create_dir_all(root.join(".socket/blobs")).unwrap();
        // No project marker is needed. Another registry can be the
        // mirror agent mode patched, or an unrelated hosted registry.
        fs::remove_file(root.join("Cargo.toml")).unwrap();
        let hosted = home.join("registry/src/other-registry/fixture-1.0.0");
        fs::create_dir_all(hosted.parent().unwrap()).unwrap();
        fs::rename(&cached, &hosted).unwrap();
        let client = crate::args::RunApiClient::new();
        use crate::commands::cargo_cache_restore::{restore, OtherRegistries::Judged};
        for dry in [false, true] {
            let why = restore(&args, CRATE, &previous, dry, &client, Judged)
                .await
                .err()
                .unwrap();
            assert!(
                why.contains("unverified Cargo registry") && why.contains("retry"),
                "{why}"
            );
            assert_eq!(fs::read(hosted.join("lib.rs")).unwrap(), b"patched");
        }
        fs::write(hosted.join("lib.rs"), b"unrelated").unwrap();
        assert!(restore(&args, CRATE, &previous, false, &client, Judged)
            .await
            .unwrap()
            .is_none());
        assert_eq!(fs::read(hosted.join("lib.rs")).unwrap(), b"unrelated");
        fs::rename(&hosted, &cached).unwrap();
        fs::write(&file, b"patched").unwrap();
        // An ordinary file named like an index cannot hold a crate.
        fs::write(home.join("registry/src/index.crates.io-unused"), b"").unwrap();

        assert!(restore(&args, CRATE, &previous, true, &client, Judged)
            .await
            .is_err());
        fs::write(
            root.join(".socket/blobs").join(hash(b"original")),
            b"original",
        )
        .unwrap();
        let mut mixed = previous.clone();
        mixed
            .files
            .insert("missing.rs".into(), mixed.files["lib.rs"].clone());
        for dry in [true, false] {
            let why = restore(&args, CRATE, &mixed, dry, &client, Judged)
                .await
                .err()
                .unwrap();
            assert!(
                why.contains("missing.rs") && why.contains("move the affected cache copy aside"),
                "{why}"
            );
            assert_eq!(fs::read(&file).unwrap(), b"patched");
        }
        let unknown = cached.join("missing.rs");
        fs::write(&unknown, b"local edit").unwrap();
        assert!(restore(&args, CRATE, &mixed, false, &client, Judged)
            .await
            .is_err());
        assert_eq!(fs::read(&unknown).unwrap(), b"local edit");
        assert_eq!(fs::read(&file).unwrap(), b"patched");
        fs::rename(cached.join("Cargo.toml"), cached.join("saved")).unwrap();
        let why = restore(&args, CRATE, &previous, true, &client, Judged)
            .await
            .err()
            .unwrap();
        assert!(why.contains("Cargo.toml") && why.contains("retry"), "{why}");
        fs::rename(cached.join("saved"), cached.join("Cargo.toml")).unwrap();

        #[cfg(unix)]
        for path in [cached.as_path(), cached.parent().unwrap()] {
            let saved = path.with_file_name("saved");
            fs::rename(path, &saved).unwrap();
            std::os::unix::fs::symlink(&saved, path).unwrap();
            let why = restore(&args, CRATE, &previous, false, &client, Judged)
                .await
                .err()
                .unwrap();
            assert!(
                why.contains(&path.display().to_string()) && why.contains("retry"),
                "{why}"
            );
            assert_eq!(fs::read(&file).unwrap(), b"patched");
            fs::remove_file(path).unwrap();
            fs::rename(saved, path).unwrap();
        }

        // Config above the checkout cannot identify a directory source.
        // It must not hide a patched copy in the independent registry cache.
        fs::create_dir_all(home.join(".cargo")).unwrap();
        fs::write(
            home.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with='local'\n[source.local]\ndirectory='outside'\n",
        )
        .unwrap();
        assert!(socket_patch_core::vendor::cargo_config::config_above_repo(root).is_some());
        let outside = home.join("outside/fixture");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("Cargo.toml"), package).unwrap();
        fs::write(outside.join("lib.rs"), b"patched").unwrap();

        assert!(restore(&args, CRATE, &previous, false, &client, Judged)
            .await
            .unwrap()
            .is_some());
        assert_eq!(fs::read(file).unwrap(), b"original");
        assert_eq!(fs::read(outside.join("lib.rs")).unwrap(), b"patched");
    }

    #[tokio::test]
    async fn cargo_handoff_keeps_qualified_record_until_restore_succeeds() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;
        use socket_patch_core::manifest::schema::PatchFileInfo;
        let Some(home) = isolated_cargo_home(
            "cargo_handoff_keeps_qualified_record_until_restore_succeeds",
            Some("Error: Kept the earlier manifest record for pkg:cargo/qa-handoff@1.0.0"),
        ) else {
            return;
        };
        let tmp = tempfile::tempdir_in(&home).unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        let base = "pkg:cargo/qa-handoff@1.0.0";
        let qualified = format!("{base}?artifact_id=x");
        let mut e = entry(UUID, true, Some(record(UUID)));
        e.ecosystem = "cargo".into();
        e.base_purl = base.into();
        let mut state = VendorState::default();
        state.entries.insert(base.into(), e);
        save_state(root, &state).await.unwrap();
        let dir = root.join("vendor/qa-handoff");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(
            root.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with='local'\n[source.local]\ndirectory='vendor'\n",
        )
        .unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='app'\nversion='1.0.0'\n[dependencies]\nqa-handoff='1.0.0'\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname='qa-handoff'\nversion='1.0.0'\n",
        )
        .unwrap();
        let file = dir.join("src/lib.rs");
        std::fs::write(&file, b"patched").unwrap();
        let mut old = record(OTHER_UUID);
        old.files.insert(
            "src/lib.rs".into(),
            PatchFileInfo {
                before_hash: hash(b"original"),
                after_hash: hash(b"patched"),
                mode: None,
            },
        );
        let manifest_path = root.join(".socket/manifest.json");
        std::fs::write(
            &manifest_path,
            serde_json::json!({"patches":{(qualified.clone()):old}}).to_string(),
        )
        .unwrap();
        let records = [(base.to_string(), record(UUID))].into();
        let mut args = common(root);
        args.offline = true;
        args.json = false;
        let client = crate::args::RunApiClient::new();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert_eq!(
            env.status,
            crate::json_envelope::Status::PartialFailure,
            "{:?}",
            env.warnings
        );
        assert_eq!(
            read_manifest(&manifest_path)
                .await
                .unwrap()
                .unwrap()
                .patches[&qualified]
                .uuid,
            OTHER_UUID
        );
        assert!(env
            .warnings
            .iter()
            .any(|w| w.detail.contains("Cargo directory source")
                && !w.detail.contains("move the affected cache copy")));
        assert_eq!(env.summary.failed, 1);
        args.silent = false;
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert_eq!(env.summary.failed, 1);
        args.json = true;
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert_eq!(env.summary.failed, 1);
        assert_eq!(env.events[0].purl.as_deref(), Some(qualified.as_str()));
        assert_eq!(
            env.events[0].error_code.as_deref(),
            Some(VENDOR_MANIFEST_MIGRATION_FAILED)
        );
        std::fs::create_dir_all(root.join(".socket/blobs")).unwrap();
        std::fs::write(
            root.join(".socket/blobs").join(hash(b"original")),
            b"original",
        )
        .unwrap();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert!(
            warning_codes(&env).contains(&"cargo_cache_copy_restored"),
            "{:?}",
            env.warnings
        );
        let restored = env
            .warnings
            .iter()
            .find(|w| w.code == "cargo_cache_copy_restored")
            .unwrap();
        assert!(
            restored.detail.contains("Cargo directory source"),
            "{}",
            restored.detail
        );
        assert!(!restored.detail.contains("registry cache"));
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
        assert!(read_manifest(&manifest_path)
            .await
            .unwrap()
            .unwrap()
            .patches
            .is_empty());

        // An interrupted attempt may have put the files back before
        // updating Cargo's checksum file. Retain the record until the
        // engine can resync it, even when the before-blob is gone.
        use sha2::{Digest, Sha256};
        std::fs::remove_file(root.join(".socket/blobs").join(hash(b"original"))).unwrap();
        std::fs::write(
            &manifest_path,
            serde_json::json!({"patches":{(qualified.clone()):old}}).to_string(),
        )
        .unwrap();
        let checksum = dir.join(".cargo-checksum.json");
        std::fs::write(&checksum, b"{invalid").unwrap();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert_eq!(env.summary.failed, 1);
        assert!(read_manifest(&manifest_path)
            .await
            .unwrap()
            .unwrap()
            .patches
            .contains_key(&qualified));
        assert_eq!(std::fs::read(&checksum).unwrap(), b"{invalid");
        std::fs::write(
            &checksum,
            r#"{"files":{"src/lib.rs":"stale","other":"untouched"}}"#,
        )
        .unwrap();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);
        migrate_legacy_manifest_records(&args, &manifest_path, &records, &client, &mut env).await;
        assert_eq!(env.summary.failed, 0);
        assert!(!warning_codes(&env).contains(&"cargo_cache_copy_restored"));
        assert!(read_manifest(&manifest_path)
            .await
            .unwrap()
            .unwrap()
            .patches
            .is_empty());
        let checks: serde_json::Value =
            serde_json::from_slice(&std::fs::read(checksum).unwrap()).unwrap();
        assert_eq!(
            checks["files"]["src/lib.rs"],
            hex::encode(Sha256::digest(b"original"))
        );
        assert_eq!(checks["files"]["other"], "untouched");
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
    }

    /// The same-uuid legacy case: the engine skipped `already_vendored`
    /// and persisted nothing, so the entry is upgraded in place (detached
    /// + embedded record) and its manifest record moves out; an unrelated
    /// agent-mode record survives.
    #[tokio::test]
    async fn upgrades_same_uuid_legacy_entry_and_drops_its_manifest_record() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_ledger(root, entry(UUID, false, None)).await;
        seed_manifest(root, &[(PURL, UUID), (OTHER, OTHER_UUID)]);
        let manifest_path = root.join(".socket/manifest.json");
        let records: HashMap<String, PatchRecord> = [(PURL.to_string(), record(UUID))].into();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &records,
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        let state = load_state(root).await.unwrap();
        let e = &state.entries[PURL];
        assert!(e.detached, "{state:?}");
        assert_eq!(e.record.as_ref().map(|r| r.uuid.as_str()), Some(UUID));
        let manifest = read_manifest(&manifest_path).await.unwrap().unwrap();
        assert_eq!(
            manifest.patches.keys().collect::<Vec<_>>(),
            vec![OTHER],
            "only the ledger-owned record moves out"
        );
        assert_eq!(warning_codes(&env), vec![VENDOR_MANIFEST_RECORD_MIGRATED]);
        assert!(env.warnings[0].detail.contains(PURL), "{:?}", env.warnings);
    }

    /// Every record for a purl THIS run vendored that the ledger now owns is
    /// dropped — exact key and qualified variants sharing the base purl —
    /// and an emptied manifest stays on disk as `{"patches":{}}`.
    #[tokio::test]
    async fn drops_this_runs_ledger_owned_records_and_leaves_an_emptied_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_ledger(root, entry(OTHER_UUID, true, Some(record(OTHER_UUID)))).await;
        seed_manifest(root, &[(PURL, UUID), (QUALIFIED, UUID)]);
        let manifest_path = root.join(".socket/manifest.json");
        let records: HashMap<String, PatchRecord> = [(PURL.to_string(), record(OTHER_UUID))].into();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &records,
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap().trim(),
            "{\n  \"patches\": {}\n}",
            "an emptied manifest is kept, never deleted"
        );
        assert_eq!(warning_codes(&env), vec![VENDOR_MANIFEST_RECORD_MIGRATED]);
        let detail = &env.warnings[0].detail;
        assert!(
            detail.contains(PURL) && detail.contains(QUALIFIED),
            "{detail}"
        );
    }

    /// A ledger-owned entry this run did NOT vendor keeps its manifest
    /// record: agent-mode `get X` may have recorded X at a newer uuid than
    /// the ledger's (the user was told a `vendor` run refreshes the
    /// artifact), and a vendored run for some OTHER purl must not destroy
    /// that pending signal. Manifest and ledger stay byte-identical, no
    /// warning claims a migration that did not happen.
    #[tokio::test]
    async fn leaves_records_of_purls_this_run_did_not_vendor_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_ledger(root, entry(UUID, true, Some(record(UUID)))).await;
        seed_manifest(root, &[(PURL, OTHER_UUID)]);
        let manifest_path = root.join(".socket/manifest.json");
        let before = std::fs::read(&manifest_path).unwrap();
        let ledger_before = std::fs::read(root.join(".socket/vendor/state.json")).unwrap();
        let records: HashMap<String, PatchRecord> = [(OTHER.to_string(), record(UUID))].into();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &records,
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        assert_eq!(std::fs::read(&manifest_path).unwrap(), before);
        assert_eq!(
            std::fs::read(root.join(".socket/vendor/state.json")).unwrap(),
            ledger_before
        );
        assert!(env.warnings.is_empty(), "{:?}", env.warnings);
    }

    /// A record for a purl whose ledger entry is NOT ledger-owned (a
    /// legacy entry at another uuid that this run did not re-vendor) is
    /// left alone: dropping it would hand the entry to the `vendor`
    /// command's reconcile as "dropped from the manifest".
    #[tokio::test]
    async fn leaves_records_of_non_owned_entries_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_ledger(root, entry(UUID, false, None)).await;
        seed_manifest(root, &[(PURL, UUID)]);
        let manifest_path = root.join(".socket/manifest.json");
        let before = std::fs::read(&manifest_path).unwrap();
        let ledger_before = std::fs::read(root.join(".socket/vendor/state.json")).unwrap();
        let records: HashMap<String, PatchRecord> = [(PURL.to_string(), record(OTHER_UUID))].into();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &records,
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        assert_eq!(std::fs::read(&manifest_path).unwrap(), before);
        assert_eq!(
            std::fs::read(root.join(".socket/vendor/state.json")).unwrap(),
            ledger_before
        );
        assert!(env.warnings.is_empty(), "{:?}", env.warnings);
    }

    /// No manifest ⇒ nothing to migrate, and nothing is created.
    #[tokio::test]
    async fn is_a_no_op_without_a_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let manifest_path = root.join(".socket/manifest.json");
        let records: HashMap<String, PatchRecord> = [(PURL.to_string(), record(UUID))].into();
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &records,
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        assert!(!root.join(".socket").exists(), "must not conjure .socket/");
        assert!(env.warnings.is_empty(), "{:?}", env.warnings);
    }

    /// A corrupt manifest is reported, not rewritten and not fatal: the
    /// vendoring already committed and the manifest is not vendored
    /// mode's concern.
    #[tokio::test]
    async fn warns_on_a_corrupt_manifest_and_leaves_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        seed_ledger(root, entry(UUID, true, Some(record(UUID)))).await;
        std::fs::write(root.join(".socket/manifest.json"), b"{not json").unwrap();
        let manifest_path = root.join(".socket/manifest.json");
        let mut env = Envelope::new(EnvelopeCommand::Vendor);

        migrate_legacy_manifest_records(
            &common(root),
            &manifest_path,
            &HashMap::new(),
            &crate::args::RunApiClient::new(),
            &mut env,
        )
        .await;

        assert_eq!(
            std::fs::read(&manifest_path).unwrap(),
            b"{not json",
            "the corrupt file is left for the operator"
        );
        assert_eq!(warning_codes(&env), vec![VENDOR_MANIFEST_MIGRATION_FAILED]);
        assert!(
            env.warnings[0].detail.contains("manifest.json"),
            "{:?}",
            env.warnings
        );
    }
}

#[cfg(test)]
mod preview_tests {
    use super::{preview_vendor_with, PreviewVerdict};
    use crate::json_envelope::{Command, Envelope};
    use socket_patch_core::api::types::PatchSearchResult;
    use std::collections::HashMap;
    use std::path::Path;

    /// The typed preview as a compact classification document: one row per
    /// selected patch, its verdict as `action` (`would_refuse` +
    /// `errorCode`/`error`, `already_vendored`, `would_revendor` +
    /// `oldUuid`, `would_vendor`) and its symlink advisories as `warnings`
    /// — test scaffolding that pins the verdicts; the envelope the preview
    /// records is pinned by `preview_records_verdicts_as_vendored_events`.
    async fn preview_vendor_json(
        cwd: &Path,
        selected: &[PatchSearchResult],
        origins: &[String],
        takeover: &HashMap<String, (&'static str, String)>,
    ) -> serde_json::Value {
        let preview = preview_vendor_with(cwd, selected, origins, takeover).await;
        let patches: Vec<serde_json::Value> = preview
            .rows
            .iter()
            .map(|r| {
                let mut row = match &r.verdict {
                    PreviewVerdict::WouldRefuse { code, detail } => serde_json::json!({
                        "purl": r.purl, "uuid": r.uuid, "action": "would_refuse",
                        "errorCode": code, "error": detail,
                    }),
                    PreviewVerdict::AlreadyVendored => serde_json::json!({
                        "purl": r.purl, "uuid": r.uuid, "action": "already_vendored",
                    }),
                    PreviewVerdict::WouldRevendor { old_uuid } => serde_json::json!({
                        "purl": r.purl, "uuid": r.uuid, "action": "would_revendor",
                        "oldUuid": old_uuid,
                    }),
                    PreviewVerdict::WouldVendor => serde_json::json!({
                        "purl": r.purl, "uuid": r.uuid, "action": "would_vendor",
                    }),
                };
                if !r.warnings.is_empty() {
                    row["warnings"] = serde_json::to_value(&r.warnings).unwrap();
                }
                row
            })
            .collect();
        serde_json::json!({ "dryRun": true, "patches": patches })
    }

    /// The preview recorded into a dry-run envelope: every verdict is an
    /// event tagged `details.mode: "vendored"` (`verified` to vendor,
    /// `skipped` in sync or refused, with the code), counted in `summary`,
    /// and never a failure.
    #[tokio::test]
    async fn preview_records_verdicts_as_vendored_events() {
        let tmp = tempfile::tempdir().unwrap();
        seed_entry(tmp.path(), NPM, UUID);
        let preview = preview_vendor_with(
            tmp.path(),
            &[sel(UUID, NPM), sel(UUID, PYPI)],
            &[],
            &HashMap::from([(
                PYPI.to_string(),
                ("vendor_test_refusal", "refused".to_string()),
            )]),
        )
        .await;
        let mut env = Envelope::new(Command::Scan);
        env.dry_run = true;
        preview.record_into(&mut env);
        let v = env.to_value();
        assert_eq!(
            v["events"],
            serde_json::json!([
                {"action": "skipped", "purl": NPM, "uuid": UUID,
                 "reason": "artifact and wiring already in sync for this patch uuid",
                 "errorCode": "already_vendored", "details": {"mode": "vendored"}},
                {"action": "skipped", "purl": PYPI, "uuid": UUID, "reason": "refused",
                 "errorCode": "vendor_test_refusal", "details": {"mode": "vendored"}},
            ]),
            "{v}"
        );
        assert_eq!(v["summary"]["skipped"], 2);
        assert_eq!(v["status"], "success");
        assert_eq!(preview.refused_count(), 1);
    }

    /// #1850: the human dry-run headline, shared by `scan` and `get`,
    /// leaves out what the JSON records as `already_vendored`, so it
    /// never offers to vendor a patch the wet run skips as in sync.
    #[tokio::test]
    async fn preview_headline_leaves_out_already_vendored() {
        let tmp = tempfile::tempdir().unwrap();
        seed_entry(tmp.path(), NPM, UUID);
        let in_sync =
            preview_vendor_with(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(in_sync.in_sync_count(), 1);
        assert_eq!(
            in_sync.dry_run_line(),
            "[dry-run] Would download and vendor 0 of 1 patch (1 already vendored). \
             No changes made."
        );

        let other = "pkg:npm/preview-new@1.0.0";
        let mixed = preview_vendor_with(
            tmp.path(),
            &[sel(UUID, NPM), sel(UUID, other), sel(UUID, PYPI)],
            &[],
            &HashMap::from([(
                PYPI.to_string(),
                ("vendor_test_refusal", "refused".to_string()),
            )]),
        )
        .await;
        assert_eq!(
            mixed.dry_run_line(),
            "[dry-run] Would download and vendor 1 of 3 patches (1 already vendored, \
             1 would be refused). No changes made."
        );

        // Nothing in sync: the plain headline.
        let fresh = tempfile::tempdir().unwrap();
        let plain =
            preview_vendor_with(fresh.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(plain.in_sync_count(), 0);
        assert_eq!(
            plain.dry_run_line(),
            "[dry-run] Would download and vendor 1 patch. No changes made."
        );
    }

    /// #2436: a gem refused alike under each of its builds' patches has
    /// one would-refuse row, under the ruby gem's patch. The others stay
    /// refused for the rollout plan, so none of them takes a slot.
    #[tokio::test]
    async fn preview_reports_a_gems_refusal_once() {
        let tmp = tempfile::tempdir().unwrap();
        let purls = [
            "pkg:gem/preview-gem@1.0.0?platform=arm64-darwin",
            "pkg:gem/preview-gem@1.0.0?platform=ruby",
            "pkg:gem/preview-gem@1.0.0?platform=x86_64-linux",
        ];
        let selected: Vec<PatchSearchResult> = purls.iter().map(|purl| sel(UUID, purl)).collect();
        let refusals: HashMap<String, (&'static str, String)> = purls
            .iter()
            .map(|purl| (purl.to_string(), ("vendor_test_refusal", "why".to_string())))
            .collect();
        let preview = preview_vendor_with(tmp.path(), &selected, &[], &refusals).await;
        let rows: Vec<&str> = preview.rows.iter().map(|r| r.purl.as_str()).collect();
        assert_eq!(rows, [purls[1]]);
        assert_eq!(preview.refused_count(), 1);
        assert_eq!(
            preview.dry_run_line(),
            "[dry-run] Would download and vendor 0 of 1 patch (1 would be refused). \
             No changes made."
        );
        let refused = preview.refused_purls();
        assert!(
            purls.iter().all(|purl| refused.contains(*purl)),
            "{refused:?}"
        );
    }

    const UUID: &str = "11111111-1111-4111-8111-111111111111";
    const OLD_UUID: &str = "00000000-0000-4000-8000-000000000000";
    const NPM: &str = "pkg:npm/preview-bun@1.0.0";
    const PYPI: &str = "pkg:pypi/preview-other@1.0.0";

    /// Real bun 1.3.14 lockfileVersion-1 workspace grammar (1-tuple
    /// `workspace:` entry) — the shape the wet run refuses.
    const V1_WORKSPACE_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "preview-fixture",
      "dependencies": {
        "consumer": "workspace:*",
      },
    },
    "packages/consumer": {
      "name": "consumer",
      "version": "1.0.0",
      "dependencies": {
        "preview-bun": "1.0.0",
      },
    },
  },
  "packages": {
    "consumer": ["consumer@workspace:packages/consumer"],

    "preview-bun": ["preview-bun@1.0.0", "", {}, "sha512-AAAA=="],
  }
}
"#;

    fn sel(uuid: &str, purl: &str) -> PatchSearchResult {
        PatchSearchResult {
            uuid: uuid.into(),
            purl: purl.into(),
            published_at: "2024-01-01T00:00:00Z".into(),
            description: String::new(),
            license: "MIT".into(),
            tier: "free".into(),
            vulnerabilities: HashMap::new(),
        }
    }

    fn seed_entry(root: &Path, purl: &str, uuid: &str) {
        let vendor = root.join(".socket/vendor");
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::write(
            vendor.join("state.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "entries": { purl: {
                    "ecosystem": "npm", "basePurl": purl, "uuid": uuid,
                    "artifact": { "path": format!(".socket/vendor/npm/{uuid}/x.tgz") },
                    "wiring": [], "flavor": "bun",
                }}
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn action_of<'a>(preview: &'a serde_json::Value, purl: &str) -> &'a serde_json::Value {
        preview["patches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["purl"] == purl)
            .unwrap_or_else(|| panic!("no preview record for {purl}: {preview}"))
    }

    /// Without a Bun lock the preview is the plain ledger classification:
    /// `would_vendor` and nothing else.
    #[tokio::test]
    async fn preview_without_bun_lock_is_plain_would_vendor() {
        let tmp = tempfile::tempdir().unwrap();
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(
            preview,
            serde_json::json!({
                "dryRun": true,
                "patches": [{ "purl": NPM, "uuid": UUID, "action": "would_vendor" }],
            })
        );
    }

    /// #627: `scan` / `get --mode vendored --dry-run` stop at this preview,
    /// so it carries the symlink advisory the wet run's commit would turn
    /// into `redirect_symlinked_file_unsupported` — for the npm purl whose
    /// `yarn.lock` is a link, not the PyPI one.
    #[cfg(unix)]
    #[tokio::test]
    async fn preview_warns_about_a_symlinked_wiring_file() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = tempfile::tempdir().unwrap();
        // A PyPI project the PyPI backend can wire, so its row is a
        // would-vendor row whose advisories are computed (#891).
        std::fs::write(
            tmp.path().join("requirements.txt"),
            "preview-other==1.0.0\n",
        )
        .unwrap();
        std::fs::write(shared.path().join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        std::os::unix::fs::symlink(
            shared.path().join("yarn.lock"),
            tmp.path().join("yarn.lock"),
        )
        .unwrap();
        let preview = preview_vendor_json(
            tmp.path(),
            &[sel(UUID, NPM), sel(UUID, PYPI)],
            &[],
            &HashMap::new(),
        )
        .await;
        let npm = action_of(&preview, NPM);
        assert_eq!(npm["action"], "would_vendor", "{preview}");
        assert_eq!(
            npm["warnings"][0]["code"], "vendor_would_refuse_symlinked_file",
            "{preview}"
        );
        assert!(
            npm["warnings"][0]["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("yarn.lock is a symbolic link")),
            "{preview}"
        );
        let pypi = action_of(&preview, PYPI);
        assert_eq!(pypi["action"], "would_vendor", "{preview}");
        assert!(pypi.get("warnings").is_none(), "{preview}");
    }

    /// A refused Bun tree flips npm purls to the additive `would_refuse`
    /// (with the vendor code + detail) and leaves other ecosystems alone.
    #[tokio::test]
    async fn preview_marks_would_refuse_for_refused_bun_tree() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("bun.lock"), V1_WORKSPACE_LOCK).unwrap();
        // A PyPI project the PyPI backend can wire (#891 runs its guards).
        std::fs::write(
            tmp.path().join("requirements.txt"),
            "preview-other==1.0.0\n",
        )
        .unwrap();
        let preview = preview_vendor_json(
            tmp.path(),
            &[sel(UUID, NPM), sel(UUID, PYPI)],
            &[],
            &HashMap::new(),
        )
        .await;
        let npm = action_of(&preview, NPM);
        assert_eq!(npm["action"], "would_refuse", "{preview}");
        assert_eq!(
            npm["errorCode"], "vendor_bun_workspace_unsupported",
            "{preview}"
        );
        assert!(
            npm["error"].as_str().is_some_and(|d| !d.is_empty()),
            "{preview}"
        );
        assert_eq!(
            action_of(&preview, PYPI)["action"],
            "would_vendor",
            "{preview}"
        );
        assert_eq!(preview["dryRun"], true);
        // The preflight is read-only.
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("bun.lock")).unwrap(),
            V1_WORKSPACE_LOCK
        );
    }

    /// A ledger cannot override the live-lock refusal. Already-vendored
    /// classification remains available when the lock is actually wired.
    #[tokio::test]
    async fn preview_bun_refusal_requires_live_wiring_even_at_the_same_uuid() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("bun.lock"), V1_WORKSPACE_LOCK).unwrap();

        seed_entry(tmp.path(), NPM, UUID);
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, NPM)["action"],
            "would_refuse",
            "{preview}"
        );

        seed_entry(tmp.path(), NPM, OLD_UUID);
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        let rec = action_of(&preview, NPM);
        assert_eq!(rec["action"], "would_refuse", "{preview}");
        assert!(
            rec.get("oldUuid").is_none(),
            "a refused record is not a revendor preview: {preview}"
        );

        let wired = V1_WORKSPACE_LOCK.replace(
            r#"["preview-bun@1.0.0", "", {}, "sha512-AAAA=="]"#,
            &format!(r#"["preview-bun@.socket/vendor/npm/{UUID}/preview-bun-1.0.0.tgz", {{}}, "sha512-AAAA=="]"#),
        );
        std::fs::write(tmp.path().join("bun.lock"), wired).unwrap();
        seed_entry(tmp.path(), NPM, UUID);
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, NPM)["action"],
            "already_vendored",
            "{preview}"
        );
    }

    /// Malformed bun.lockb: `would_refuse` with the binary format code.
    #[tokio::test]
    async fn preview_marks_a_refused_takeover_would_refuse() {
        const GEM: &str = "pkg:gem/rails@7.0.0";
        let tmp = tempfile::tempdir().unwrap();
        let refusals = HashMap::from([(
            GEM.to_string(),
            ("gemfile_declaration_not_editable", "indented".to_string()),
        )]);
        let preview = preview_vendor_json(
            tmp.path(),
            &[sel(UUID, GEM), sel(UUID, NPM)],
            &[],
            &refusals,
        )
        .await;
        let gem = action_of(&preview, GEM);
        assert_eq!(gem["action"], "would_refuse", "{preview}");
        assert_eq!(gem["errorCode"], "gemfile_declaration_not_editable");
        assert_eq!(gem["error"], "indented");
        assert_eq!(action_of(&preview, NPM)["action"], "would_vendor");
    }

    #[tokio::test]
    async fn preview_marks_malformed_lockb_would_refuse() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("bun.lockb"), b"\x00binary").unwrap();
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, NPM)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, NPM)["errorCode"],
            "vendor_bun_lockb_invalid",
            "{preview}"
        );
    }

    const PNPM: &str = "pkg:npm/left-pad@1.3.0";

    /// A pnpm v9 project with `left-pad@1.3.0` resolved from `tarball`,
    /// declared through the default catalog when `catalog` is set.
    fn pnpm_project(root: &Path, tarball: &str, catalog: bool) {
        let spec = if catalog { "catalog:" } else { "1.3.0" };
        std::fs::write(
            root.join("package.json"),
            format!(r#"{{"name":"c","version":"1.0.0","dependencies":{{"left-pad":"{spec}"}}}}"#),
        )
        .unwrap();
        let mut lock = String::from("lockfileVersion: '9.0'\n\n");
        if catalog {
            std::fs::write(
                root.join("pnpm-workspace.yaml"),
                "packages:\n  - .\ncatalog:\n  left-pad: 1.3.0\n",
            )
            .unwrap();
            lock.push_str(
                "catalogs:\n  default:\n    left-pad:\n      specifier: 1.3.0\n      version: 1.3.0\n\n",
            );
        }
        let specifier = if catalog { "'catalog:'" } else { "1.3.0" };
        lock.push_str(&format!(
            "importers:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: {specifier}\n        version: 1.3.0\n\n\
             packages:\n\n  left-pad@1.3.0:\n    resolution: {{integrity: sha512-x==, tarball: {tarball}}}\n\n\
             snapshots:\n\n  left-pad@1.3.0: {{}}\n"
        ));
        std::fs::write(root.join("pnpm-lock.yaml"), lock).unwrap();
    }

    fn hosted_tarball(origin: &str) -> String {
        format!("{origin}/patch/npm/left-pad/1.3.0/55555555-5555-4555-8555-555555555555/{UUID}/left-pad-1.3.0.tgz")
    }

    /// #853: a hosted pnpm pin the vendored backend refuses on lock text
    /// (here a `catalog:` dependency) previews `would_refuse` with the wet
    /// takeover's code, not `would_vendor`.
    #[tokio::test]
    async fn preview_refuses_hosted_pnpm_catalog_pin() {
        let tmp = tempfile::tempdir().unwrap();
        pnpm_project(
            tmp.path(),
            &hosted_tarball("https://patch.socket.dev"),
            true,
        );
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, PNPM)], &[], &HashMap::new()).await;
        let row = action_of(&preview, PNPM);
        assert_eq!(row["action"], "would_refuse", "{preview}");
        assert_eq!(
            row["errorCode"], "vendor_lock_entry_unsupported",
            "{preview}"
        );
    }

    /// A pin served from the operator's `--patch-server-url` is hosted too.
    #[tokio::test]
    async fn preview_refuses_hosted_pnpm_pin_from_custom_patch_server() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = "https://patches.example.com";
        pnpm_project(tmp.path(), &hosted_tarball(origin), true);
        let preview = preview_vendor_json(
            tmp.path(),
            &[sel(UUID, PNPM)],
            &[origin.to_string()],
            &HashMap::new(),
        )
        .await;
        assert_eq!(
            action_of(&preview, PNPM)["action"],
            "would_refuse",
            "{preview}"
        );
    }

    /// A plain hosted pnpm pin the takeover replaces is not over-refused.
    #[tokio::test]
    async fn preview_plain_hosted_pnpm_pin_is_would_vendor() {
        let tmp = tempfile::tempdir().unwrap();
        pnpm_project(
            tmp.path(),
            &hosted_tarball("https://patch.socket.dev"),
            false,
        );
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, PNPM)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, PNPM)["action"],
            "would_vendor",
            "{preview}"
        );
    }
    const SIX: &str = "pkg:pypi/six@1.16.0";
    const TWO: &str = "pkg:pypi/two@2";

    const UV_PYPROJECT: &str = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\n\
        requires-python = \">=3.10\"\ndependencies = [\"six==1.16.0\"]\n";
    const UV_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", specifier = "==1.16.0" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;
    /// A PEP 723 script and the `uv lock --script` lock beside it.
    const SCRIPT: &str = "# /// script\n# dependencies = [\"two==2\"]\n# ///\nimport two\n";
    const SCRIPT_NO_SOURCES: &str =
        "# /// script\n# dependencies = [\"two==2\"]\n#\n# [tool.uv]\n# no-sources = true\n# ///\n";
    const SCRIPT_LOCK: &str = "version = 1\n[[package]]\nname = \"two\"\nversion = \"2\"\n\
        source = {registry = \"https://pypi.org/simple\"}\n";
    /// A PEP 751 lock (`uv export --format pylock.toml`).
    const PYLOCK: &str = "lock-version = \"1.0\"\ncreated-by = \"uv\"\n\n[[packages]]\n\
        name = \"two\"\nversion = \"2\"\nwheels = [{url = \"https://example.test/two-2-py3-none-any.whl\", \
        hashes = {sha256 = \"two\"}}]\n";

    /// #891: the preview runs the PyPI backend's wiring guards, so a uv
    /// project whose settings make uv ignore `[tool.uv.sources]` previews
    /// the wet run's `pypi_uv_no_sources` refusal instead of `would_vendor`
    /// — set in pyproject's `[tool.uv]` or in a uv.toml, as `no-sources` or
    /// as a `no-sources-package` list naming the package.
    #[tokio::test]
    async fn preview_refuses_a_uv_project_that_ignores_sources() {
        for (file, setting) in [
            ("pyproject.toml", "no-sources = true"),
            ("pyproject.toml", "no-sources-package = [\"Six\"]"),
            ("uv.toml", "no-sources = true"),
            ("uv.toml", "no-sources-package = [\"six\"]"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("uv.lock"), UV_LOCK).unwrap();
            if file == "pyproject.toml" {
                std::fs::write(
                    tmp.path().join(file),
                    format!("{UV_PYPROJECT}\n[tool.uv]\n{setting}\n"),
                )
                .unwrap();
            } else {
                std::fs::write(tmp.path().join("pyproject.toml"), UV_PYPROJECT).unwrap();
                std::fs::write(tmp.path().join(file), format!("{setting}\n")).unwrap();
            }
            let preview =
                preview_vendor_json(tmp.path(), &[sel(UUID, SIX)], &[], &HashMap::new()).await;
            let six = action_of(&preview, SIX);
            assert_eq!(six["action"], "would_refuse", "{file} {setting}: {preview}");
            assert_eq!(
                six["errorCode"], "pypi_uv_no_sources",
                "{file} {setting}: {preview}"
            );
            // Read-only: nothing is wired or vendored.
            assert_eq!(
                std::fs::read_to_string(tmp.path().join("uv.lock")).unwrap(),
                UV_LOCK
            );
            assert!(!tmp.path().join(".socket").exists(), "{file} {setting}");
        }
        // Control: the same project without the setting previews clean.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("uv.lock"), UV_LOCK).unwrap();
        std::fs::write(tmp.path().join("pyproject.toml"), UV_PYPROJECT).unwrap();
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, SIX)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, SIX)["action"],
            "would_vendor",
            "{preview}"
        );
    }

    /// #1908: the rollout planning pass reads the same verdicts as the
    /// preview, so a PyPI patch the backend refuses before any download
    /// (here `pypi_uv_no_sources`) holds no `--max-new-patches` slot, while
    /// the same project without the setting stays eligible.
    #[tokio::test]
    async fn planning_pass_excludes_a_pypi_refusal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("uv.lock"), UV_LOCK).unwrap();
        std::fs::write(
            tmp.path().join("pyproject.toml"),
            format!("{UV_PYPROJECT}\n[tool.uv]\nno-sources = true\n"),
        )
        .unwrap();
        let common = crate::args::GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            silent: true,
            ..Default::default()
        };
        let refused = super::preview_vendor(&common, &[sel(UUID, SIX)])
            .await
            .refused_purls();
        assert!(refused.contains(SIX), "{refused:?}");

        // Control: without the setting the patch keeps its slot.
        std::fs::write(tmp.path().join("pyproject.toml"), UV_PYPROJECT).unwrap();
        let refused = super::preview_vendor(&common, &[sel(UUID, SIX)])
            .await
            .refused_purls();
        assert!(refused.is_empty(), "{refused:?}");
    }

    /// #891: a PyPI purl with a live hosted pin is not judged by the PyPI
    /// guards on the still-hosted text: the wet run restores the upstream
    /// pin first, so the preview keeps it `would_vendor`.
    #[tokio::test]
    async fn preview_does_not_refuse_a_hosted_pypi_pin() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("requirements.txt"),
            format!(
                "six @ https://patch.socket.dev/patch/pypi/six/1.16.0/g/{UUID}/\
                 six-1.16.0-py2.py3-none-any.whl --hash=sha256:{}\n",
                "a".repeat(64)
            ),
        )
        .unwrap();
        let preview =
            preview_vendor_json(tmp.path(), &[sel(UUID, SIX)], &[], &HashMap::new()).await;
        assert_eq!(
            action_of(&preview, SIX)["action"],
            "would_vendor",
            "{preview}"
        );
    }

    /// #891: the same refusal on the PEP 723 script lane, where the
    /// script's own `[tool.uv]` block sets `no-sources`.
    #[tokio::test]
    async fn preview_refuses_a_script_lock_that_ignores_sources() {
        for (script, expected) in [
            (SCRIPT_NO_SOURCES, Some("pypi_uv_no_sources")),
            (SCRIPT, None),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("job.py"), script).unwrap();
            std::fs::write(tmp.path().join("job.py.lock"), SCRIPT_LOCK).unwrap();
            let preview =
                preview_vendor_json(tmp.path(), &[sel(UUID, TWO)], &[], &HashMap::new()).await;
            let two = action_of(&preview, TWO);
            match expected {
                Some(code) => {
                    assert_eq!(two["action"], "would_refuse", "{preview}");
                    assert_eq!(two["errorCode"], code, "{preview}");
                }
                None => assert_eq!(two["action"], "would_vendor", "{preview}"),
            }
            assert_eq!(
                std::fs::read_to_string(tmp.path().join("job.py")).unwrap(),
                script
            );
        }
    }

    /// #891: the symlink advisory covers the PyPI wiring files whose names
    /// vary — a PEP 723 script and its lock, and PEP 751 `pylock.toml` /
    /// `pylock.<name>.toml` — not only the registry's fixed names.
    #[cfg(unix)]
    #[tokio::test]
    async fn preview_warns_about_symlinked_variable_name_pypi_files() {
        for (linked, files) in [
            (
                "job.py",
                &[("job.py", SCRIPT), ("job.py.lock", SCRIPT_LOCK)][..],
            ),
            (
                "job.py.lock",
                &[("job.py", SCRIPT), ("job.py.lock", SCRIPT_LOCK)][..],
            ),
            ("pylock.toml", &[("pylock.toml", PYLOCK)][..]),
            ("pylock.dev.toml", &[("pylock.dev.toml", PYLOCK)][..]),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let shared = tempfile::tempdir().unwrap();
            for (name, text) in files {
                if *name == linked {
                    std::fs::write(shared.path().join(name), text).unwrap();
                    std::os::unix::fs::symlink(shared.path().join(name), tmp.path().join(name))
                        .unwrap();
                } else {
                    std::fs::write(tmp.path().join(name), text).unwrap();
                }
            }
            let preview =
                preview_vendor_json(tmp.path(), &[sel(UUID, TWO)], &[], &HashMap::new()).await;
            let two = action_of(&preview, TWO);
            assert_eq!(two["action"], "would_vendor", "{linked}: {preview}");
            let warnings = two["warnings"].as_array().cloned().unwrap_or_default();
            assert!(
                warnings.iter().any(|w| {
                    w["code"] == "vendor_would_refuse_symlinked_file"
                        && w["detail"]
                            .as_str()
                            .is_some_and(|d| d.starts_with(&format!("{linked} is a symbolic link")))
                }),
                "{linked}: {preview}"
            );
        }
    }
}

#[cfg(test)]
mod ui_format_tests {
    use super::{format_nothing_vendored, format_vendor_step_error};

    #[test]
    fn nothing_vendored_line() {
        assert_eq!(
            format_nothing_vendored(0),
            "No vendorable patches in scope."
        );
        assert_eq!(
            format_nothing_vendored(1),
            "Nothing was vendored: 1 patch failed (see above)."
        );
        assert_eq!(
            format_nothing_vendored(2),
            "Nothing was vendored: 2 patches failed (see above)."
        );
    }

    #[test]
    fn step_error_is_capitalized_with_one_period() {
        assert_eq!(
            format_vendor_step_error(
                "no_local_source",
                "patch artifacts unavailable (offline or download failure)"
            ),
            "Error (no_local_source): Patch artifacts unavailable (offline or download failure)."
        );
        assert_eq!(format_vendor_step_error("x", "done."), "Error (x): Done.");
        assert_eq!(format_vendor_step_error("x", ""), "Error (x).");
        assert_eq!(format_vendor_step_error("x", "état"), "Error (x): État.");
    }

    #[test]
    fn lock_held_carries_the_wait_hint() {
        assert_eq!(
            format_vendor_step_error(
                "lock_held",
                "another socket-patch process is operating in this directory"
            ),
            "Error (lock_held): Another socket-patch process is operating in this directory.\n  \
             Wait for it to finish, or retry with --lock-timeout <secs> to wait for the lock."
        );
    }
}

#[cfg(test)]
mod merge_tests {
    use super::merge_vendor_envelope;
    use crate::json_envelope::{Command, Envelope, EnvelopeError, Status};

    /// The engine marks a hard error (e.g. `vendor_state_unreadable`) and
    /// still returns `Ok`: the merged scan envelope must carry that
    /// `{code, message}`, not a bare `partialFailure`.
    #[test]
    fn merge_carries_the_engine_error() {
        let mut env = Envelope::new(Command::Scan);
        let mut venv = Envelope::new(Command::Vendor);
        venv.mark_error(EnvelopeError::new(
            "vendor_state_unreadable",
            "cannot read .socket/vendor/state.json",
        ));
        merge_vendor_envelope(&mut env, venv);
        assert_eq!(env.status, Status::Error);
        let error = env.error.expect("the engine error is carried");
        assert_eq!(error.code, "vendor_state_unreadable");
    }

    /// A partially failed engine run without an error stays partialFailure.
    #[test]
    fn merge_without_error_marks_partial_failure() {
        let mut env = Envelope::new(Command::Scan);
        let mut venv = Envelope::new(Command::Vendor);
        venv.mark_partial_failure();
        merge_vendor_envelope(&mut env, venv);
        assert_eq!(env.status, Status::PartialFailure);
        assert!(env.error.is_none());
    }
}

/// #1976: the npm package-lock backend's per-entry refusals reach the
/// dry-run preview and the rollout planning pass.
#[cfg(test)]
mod npm_lock_entry_refusal_tests {
    use super::*;
    use std::path::Path;

    const UUID: &str = "22222222-2222-4222-8222-222222222222";
    const LEFT_PAD: &str = "pkg:npm/left-pad@1.3.0";
    const IS_NUMBER: &str = "pkg:npm/is-number@7.0.0";
    const URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

    fn sel(purl: &str) -> PatchSearchResult {
        PatchSearchResult {
            uuid: UUID.into(),
            purl: purl.into(),
            published_at: "2024-01-01T00:00:00Z".into(),
            description: String::new(),
            license: "MIT".into(),
            tier: "free".into(),
            vulnerabilities: HashMap::new(),
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn installed(root: &Path, dir: &str, name: &str, version: &str) {
        write(
            &root.join(dir).join("package.json"),
            &serde_json::json!({ "name": name, "version": version }).to_string(),
        );
    }

    /// The issue's three shapes: left-pad installed from a URL spec, from
    /// a git spec, or as a workspace member, beside a registry is-number.
    /// Returns the code the wet run refuses left-pad with.
    fn project(root: &Path, shape: &str) -> &'static str {
        let is_number = serde_json::json!({
            "version": "7.0.0",
            "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
            "integrity": "sha512-AAAA=="
        });
        let (spec, extra, workspaces, code) = match shape {
            "url" => (
                URL,
                serde_json::json!({ "node_modules/left-pad": {
                    "version": "1.3.0", "resolved": URL, "integrity": "sha512-orig==" } }),
                None,
                "vendor_lock_entry_not_rewritable",
            ),
            "git" => (
                "github:stevemao/left-pad#v1.3.0",
                serde_json::json!({ "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba" } }),
                None,
                "vendor_lock_entry_not_rewritable",
            ),
            "workspace" => (
                "1.3.0",
                serde_json::json!({
                    "packages/left-pad": { "name": "left-pad", "version": "1.3.0" },
                    "node_modules/left-pad": { "resolved": "packages/left-pad", "link": true },
                }),
                Some(serde_json::json!(["packages/*"])),
                "vendor_workspace_member",
            ),
            other => panic!("unknown shape {other}"),
        };
        let mut root_entry = serde_json::json!({
            "name": "app", "version": "1.0.0",
            "dependencies": { "is-number": "7.0.0" },
        });
        if workspaces.is_none() {
            root_entry["dependencies"]["left-pad"] = spec.into();
        }
        let mut manifest = root_entry.clone();
        if let Some(ws) = &workspaces {
            root_entry["workspaces"] = ws.clone();
            manifest["workspaces"] = ws.clone();
        }
        let mut packages =
            serde_json::json!({ "": root_entry, "node_modules/is-number": is_number });
        for (k, v) in extra.as_object().unwrap() {
            packages[k] = v.clone();
        }
        let lock = serde_json::json!({
            "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
            "packages": packages,
        });
        write(&root.join("package.json"), &manifest.to_string());
        write(&root.join("package-lock.json"), &lock.to_string());
        installed(root, "node_modules/is-number", "is-number", "7.0.0");
        if workspaces.is_some() {
            installed(root, "packages/left-pad", "left-pad", "1.3.0");
            #[cfg(unix)]
            std::os::unix::fs::symlink("../packages/left-pad", root.join("node_modules/left-pad"))
                .unwrap();
            #[cfg(not(unix))]
            installed(root, "node_modules/left-pad", "left-pad", "1.3.0");
        } else {
            installed(root, "node_modules/left-pad", "left-pad", "1.3.0");
        }
        code
    }

    /// The dry-run preview names left-pad `would_refuse` with the wet
    /// run's code, and keeps the registry is-number `would_vendor`.
    #[tokio::test]
    async fn preview_refuses_a_package_lock_entry_the_backend_refuses() {
        for shape in ["url", "git", "workspace"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let code = project(root, shape);
            let preview =
                preview_vendor_with(root, &[sel(LEFT_PAD), sel(IS_NUMBER)], &[], &HashMap::new())
                    .await;
            let verdict = |purl: &str| {
                &preview
                    .rows
                    .iter()
                    .find(|r| r.purl == purl)
                    .unwrap_or_else(|| panic!("{shape}: no row for {purl}"))
                    .verdict
            };
            match verdict(LEFT_PAD) {
                PreviewVerdict::WouldRefuse { code: got, detail } => {
                    assert_eq!(got, code, "{shape}: {detail}");
                }
                other => panic!("{shape}: left-pad must preview would_refuse, got {other:?}"),
            }
            assert!(
                matches!(verdict(IS_NUMBER), PreviewVerdict::WouldVendor),
                "{shape}: is-number stays vendorable"
            );
            assert_eq!(preview.refused_count(), 1, "{shape}");
        }
    }

    /// The ledger's scope is the download phase's: only a detached entry
    /// carrying its record settles a purl, so a same-uuid entry `vendor`
    /// wrote (not detached) is still asked, and the preview agrees with the
    /// wet run's refusal instead of saying `already_vendored`.
    #[tokio::test]
    async fn preview_asks_a_same_uuid_entry_the_wet_run_still_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let code = project(root, "url");
        write(
            &root.join(".socket/vendor/state.json"),
            &serde_json::json!({
                "version": 1,
                "entries": { LEFT_PAD: {
                    "ecosystem": "npm", "basePurl": LEFT_PAD, "uuid": UUID,
                    "artifact": { "path": format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz") },
                    "wiring": [],
                }}
            })
            .to_string(),
        );
        let state = load_state(root).await.expect("the seeded ledger parses");
        let entry = socket_patch_core::vendor::lookup_entry(&state.entries, LEFT_PAD)
            .expect("seeded entry");
        assert!(entry.uuid == UUID && !entry.detached);
        let preview = preview_vendor_with(root, &[sel(LEFT_PAD)], &[], &HashMap::new()).await;
        match &preview.rows[0].verdict {
            PreviewVerdict::WouldRefuse { code: got, .. } => assert_eq!(got, code),
            other => panic!("left-pad must preview would_refuse, got {other:?}"),
        }
    }

    /// The rollout planning pass: the refused left-pad holds no
    /// `--max-new-patches` slot, so the vendorable is-number gets it.
    #[tokio::test]
    async fn planning_drops_a_package_lock_entry_the_backend_refuses() {
        for shape in ["url", "git", "workspace"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            project(root, shape);
            let common = GlobalArgs {
                cwd: root.to_path_buf(),
                ..GlobalArgs::default()
            };
            let refused = preview_vendor(&common, &[sel(LEFT_PAD), sel(IS_NUMBER)])
                .await
                .refused_purls();
            assert_eq!(
                refused,
                HashSet::from([LEFT_PAD.to_string()]),
                "{shape}: only left-pad is refused"
            );
        }
    }
}
