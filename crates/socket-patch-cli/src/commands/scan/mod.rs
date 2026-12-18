//! The `scan` command: crawl installed (and lockfile-resolved) packages,
//! query the patch API for available patches, and optionally consume them
//! in one of three modes — hosted (`hosted::run_redirect`), vendored
//! (`vendor_flow`), or agent (in-place apply) — with an optional GC pass
//! (`gc`) and discovery helpers (`discovery`). This module keeps the CLI
//! surface (`ScanArgs`, `ScanMode`, `resolve_mode_flags`, `run`) and the
//! small helpers shared across the submodules.

use clap::Args;
use futures_util::StreamExt;
use socket_patch_core::api::client::{
    build_proxy_fallback_client, get_api_client_with_overrides, hold_back_debug,
    is_fallback_candidate, ApiClient, ApiError,
};
use socket_patch_core::api::types::{BatchPackagePatches, BatchSearchResponse, PatchSearchResult};
use socket_patch_core::crawlers::ruby_crawler::{
    config_path_ignored_warning, stale_plugin_registration_warning,
};
use socket_patch_core::crawlers::Ecosystem;
use socket_patch_core::hosted::gem_fixes::GemLock;
use socket_patch_core::ledgers::merge_ledger_records_for_updates;
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::telemetry::{
    track_patch_scan_failed, track_patch_scanned, ScanReport, TelemetryAuth,
};
use socket_patch_core::utils::concurrent::{api_concurrency_for, ordered_concurrent};
use socket_patch_core::utils::purl::{canonical_purl, normalize_purl};
use socket_patch_core::utils::purl_key::{canonical_base_purl, PurlKey};
use socket_patch_core::vendor::lock_inventory::unsupported_layout_warnings;
use socket_patch_core::vendor::{purl_keys_cover, VendorState};
use socket_patch_core::vex::discover::{LedgerLiveness, WiringMode};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::args::{apply_env_toggles, GlobalArgs};
use crate::commands::vex::{generate_vex_from_manifest_path, VexEmbedArgs};
use crate::ecosystem_dispatch::{
    boxed, crawl_ecosystems_with_npm, crawl_ecosystems_with_npm_roots,
    find_package_paths_for_path_scope, partition_purls,
};
use crate::json_envelope::{
    usage_error, Command as JsonCommand, Envelope, EnvelopeError, PatchAction, PatchEvent,
    RunWarning, VexSummary,
};
use crate::ui::{self, plural, print_json, StatusLine};

use crate::commands::agent_download::{
    download_and_apply_patches_into, DownloadParams, DownloadRun, ALREADY_IN_MANIFEST,
};

use self::policy::{load_invocation_policy, InvocationPolicy, PolicyLoadError, ScanPolicy};
pub use self::socket_yml_args::{SocketYmlArgs, MIN_SEVERITY_ENV};

mod discovery;
mod gc;
pub(crate) mod hosted;
pub(crate) mod policy;
pub(crate) mod render;
pub(crate) mod report;
pub(crate) mod rollout;
pub mod rollout_args;
mod socket_yml_args;
pub(crate) mod vendor_flow;
mod withdrawn;

use self::discovery::{
    advisory_coverage, detect_updates, lockfile_only_contains, lockfile_supplement,
    preverify_vendor_baselines, vendored_ledger_supplement, AdvisoryCoverage,
};
// Shared with `get --mode hosted|vendored` (commands::get): the lockfile
// and vendored-ledger crawl supplements. `pub(crate)` re-exports because
// the submodules themselves stay private to scan.
pub(crate) use self::discovery::{
    lockfile_supplement as project_lockfile_supplement,
    vendored_ledger_supplement as project_vendored_supplement,
};
use self::gc::gc_into;
pub(crate) use self::hosted::boxed_run_redirect_selected;
use self::hosted::run_redirect;
use self::vendor_flow::{
    boxed_vendor_interactive_path, boxed_vendor_json_path, partition_skipped_selected,
};
pub(crate) use self::vendor_flow::{boxed_vendor_step, preview_vendor, VendorStep};

/// Packages per batch request on the authenticated API when `--batch-size`
/// is not given: the server's own per-request maximum
/// (`MAX_PURLS_PER_BATCH` on `POST /v0/orgs/{org}/patches/batch`).
const DEFAULT_BATCH_SIZE: usize = 500;

/// Packages per batch request on the public proxy when `--batch-size` is
/// not given. The proxy is shared and unauthenticated, so it keeps a
/// smaller size.
const DEFAULT_PROXY_BATCH_SIZE: usize = 100;

/// Upper bound on one batch request's JSON body. A chunk whose purls would
/// serialize past it is split, deterministically, into consecutive smaller
/// chunks. The value is the public proxy's own body cap
/// (`MAX_PATCH_PROXY_BODY_BYTES`, answered with a 413 past it) — the
/// tightest limit any batch route has (the authenticated API accepts
/// 16 MiB). A batch the fallback re-sends to the proxy therefore always
/// fits, whichever endpoint the chunks were sized for.
const BATCH_BODY_BYTE_CAP: usize = 256 * 1024;

/// `purls` plus, for each lockfile-only PyPI purl among them, its other
/// PEP 440 spellings of the same release (#604), deduplicated in order.
fn with_pypi_equivalents(mut purls: Vec<String>, lockfile_only: &HashSet<PurlKey>) -> Vec<String> {
    if lockfile_only.is_empty() {
        return purls;
    }
    // Keyed only once some purl has an equivalent: most scans have no
    // PyPI pins, and keying every purl costs (#1606, #1607).
    let mut seen: Option<HashSet<PurlKey>> = None;
    // Visit only the original prefix, never the spellings appended below.
    for i in 0..purls.len() {
        let purl = &purls[i];
        if !is_pypi_purl(purl) || !lockfile_only_contains(lockfile_only, purl) {
            continue;
        }
        for spelling in socket_patch_core::utils::purl_key::pypi_equivalent_purls(purl) {
            let seen = seen.get_or_insert_with(|| purls.iter().map(|p| PurlKey::new(p)).collect());
            if seen.insert(PurlKey::new(&spelling)) {
                purls.push(spelling);
            }
        }
    }
    purls
}

/// Whether `purl` is a PyPI purl, in any case of its type (the spellings
/// [`PurlKey`] folds together).
fn is_pypi_purl(purl: &str) -> bool {
    purl.trim_start()
        .strip_prefix("pkg:")
        .and_then(|rest| rest.get(..5))
        .is_some_and(|ty| ty.eq_ignore_ascii_case("pypi/"))
}

/// Mark each API purl that names a lockfile-only PyPI pin under another
/// PEP 440 spelling (`@1.16.0` for a lock's `@1.16`, #604) as lockfile-only
/// too, so the `notInstalled` flag, the agent-mode not-installed skip and
/// the vendored baseline pre-check treat it as the package it is. A spelling an
/// installed copy already carries is left alone.
fn adopt_pypi_equivalents(
    packages: &[BatchPackagePatches],
    scanned: &[String],
    lockfile_only: &mut HashSet<PurlKey>,
) {
    if lockfile_only.is_empty() || packages.is_empty() {
        return;
    }
    let lock_only_pypi: Vec<&String> = scanned
        .iter()
        .filter(|p| is_pypi_purl(p) && lockfile_only_contains(lockfile_only, p))
        .collect();
    if lock_only_pypi.is_empty() {
        return;
    }
    let scanned_keys: HashSet<PurlKey> = scanned.iter().map(|p| PurlKey::new(p)).collect();
    for pkg in packages {
        let key = PurlKey::new(&pkg.purl);
        if scanned_keys.contains(&key) {
            continue;
        }
        if lock_only_pypi
            .iter()
            .any(|lock| socket_patch_core::utils::purl_key::pypi_same_release(lock, &pkg.purl))
        {
            lockfile_only.insert(key);
        }
    }
}

/// Use the endpoint's default batch size unless overridden; zero means one.
fn effective_batch_size(requested: Option<usize>, use_public_proxy: bool) -> usize {
    requested
        .unwrap_or(if use_public_proxy {
            DEFAULT_PROXY_BATCH_SIZE
        } else {
            DEFAULT_BATCH_SIZE
        })
        .max(1)
}

/// Serialized length of one `{"purl":…}` component of the batch body,
/// exactly as `serde_json` writes it (quotes and escapes included).
fn batch_component_bytes(purl: &str, buffer: &mut Vec<u8>) -> usize {
    // `{"purl":` + the JSON string + `}`.
    buffer.clear();
    let json_len =
        serde_json::to_writer(&mut *buffer, purl).map_or(purl.len() + 2, |_| buffer.len());
    8 + json_len + 1
}

/// Split `purls` into consecutive batch chunks of at most `batch_size`
/// purls whose request body (`{"components":[{"purl":…},…]}`) stays within
/// `max_body_bytes`. A chunk closes at `batch_size` purls or when the next
/// purl would push its body past the cap, so the boundaries depend only on
/// the purls, their order and the two limits. A single purl too long for
/// the cap on its own still goes, alone (the server judges it); nothing is
/// ever dropped or reordered. With a cap no chunk reaches, this is exactly
/// `purls.chunks(batch_size)`.
fn batch_chunks(purls: &[String], batch_size: usize, max_body_bytes: usize) -> Vec<&[String]> {
    // `{"components":[` + `]}`.
    const ENVELOPE: usize = 15 + 2;
    let batch_size = batch_size.max(1);
    let mut chunks = Vec::with_capacity(purls.len().div_ceil(batch_size));
    let mut start = 0usize;
    let mut body = ENVELOPE;
    let mut buffer = Vec::new();
    for (i, purl) in purls.iter().enumerate() {
        let count = i - start;
        let item = batch_component_bytes(purl, &mut buffer);
        let next_body = body + item + usize::from(count > 0);
        if count > 0 && (count == batch_size || next_body > max_body_bytes) {
            chunks.push(&purls[start..i]);
            start = i;
            body = ENVELOPE + item;
        } else {
            body = next_body;
        }
    }
    if start < purls.len() {
        chunks.push(&purls[start..]);
    }
    chunks
}

/// The three patch-application modes `scan` can drive, selectable via
/// `--mode`. `--sync` is shorthand for `--mode agent --prune`.
//
// The `///` docs on the variants are user-facing `--help` text (shared
// with `get --mode`); keep implementation notes in `//` comments.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Rewrite lockfiles so only patched dependencies resolve to Socket's
    /// hosted patch server: no artifact bytes land in the repo, but
    /// installs must reach the patch server
    Hosted,
    /// Commit patched artifacts to `.socket/vendor/`; other dependencies
    /// still need their normal registry or cache
    Vendored,
    /// Record patches in `.socket/manifest.json` plus blobs and re-apply
    /// them in place (e.g. from CI): smallest repo footprint, but every
    /// install environment must run the agent
    Agent,
}

impl ScanMode {
    /// The CLI spelling of the variant (`--mode <name>`), for error messages.
    /// `pub(crate)`: `get --mode` reuses the enum and its error wording.
    pub(crate) fn cli_name(self) -> &'static str {
        match self {
            ScanMode::Hosted => "hosted",
            ScanMode::Vendored => "vendored",
            ScanMode::Agent => "agent",
        }
    }
}

/// Resolve `args.mode` from `--mode` and `--sync`, so `ScanMode` is the
/// single source of truth everything downstream reads, and enforce the
/// cross-flag rules clap cannot express:
///
/// * `--sync` means `--mode agent --prune`, so `--mode X --sync` with any
///   mode other than agent is a contradiction → `Err`. Clap's
///   `conflicts_with` is value-independent — it could not allow
///   `--mode agent --sync` while rejecting `--mode hosted --sync` — so the
///   check lives here. `--mode agent --sync` is redundant but accepted.
/// * `--prune` is an orthogonal GC knob and never conflicts. (`--sync`'s
///   prune half is orthogonal too, and stays a separate read in `run`.)
///   Hosted mode sweeps no `.socket/` state, so `--mode hosted --prune`
///   stays accepted but emits an explicit `redirect_prune_ignored` warning
///   in `run` rather than silently dropping that half of the flag; the
///   pnpm registry entries no lockfile uses go on every hosted run, and
///   the flag adds their count as the envelope's `gc`.
///
/// Public (not `pub(crate)`) so the CLI-contract tests can exercise the
/// resolution without driving a full `run()`.
pub fn resolve_mode_flags(args: &mut ScanArgs) -> Result<(), String> {
    if let Some(mode) = args.mode {
        if args.sync && mode != ScanMode::Agent {
            // "cannot be used with" phrasing matches clap's conflict errors —
            // the scan_vendor_e2e contract test accepts exactly that shape.
            return Err(format!(
                "--mode {} cannot be used with --sync: --sync means --mode agent --prune",
                mode.cli_name(),
            ));
        }
    } else if args.sync {
        args.mode = Some(ScanMode::Agent);
    } else if !args.prune && !args.common.is_global() {
        // v5: hosted is the default. A `--prune` or global scan with no mode
        // stays report-only (neither has a project lockfile to rewire).
        args.mode = Some(ScanMode::Hosted);
    }
    // Global installs have no project lockfile: hosted and vendored mode
    // would rewire the cwd project instead of the global copy.
    if let Some(conflict) = args
        .mode
        .and_then(|mode| crate::commands::global_mode_conflict(&args.common, mode))
    {
        return Err(conflict);
    }
    // Hosted and vendored mode rewire `--cwd`'s lockfiles and vendor
    // ledger: a manifest in another project would split the run (#745).
    if let Some(conflict) = foreign_mode_conflict(args) {
        return Err(conflict);
    }
    Ok(())
}

/// [`crate::commands::foreign_manifest_conflict`] for a resolved hosted or
/// vendored `args.mode`.
fn foreign_mode_conflict(args: &ScanArgs) -> Option<String> {
    args.mode
        .filter(|mode| *mode != ScanMode::Agent)
        .and_then(|mode| {
            crate::commands::foreign_manifest_conflict(
                &args.common,
                &format!("--mode {}", mode.cli_name()),
            )
        })
}

#[derive(Args, Clone)]
pub struct ScanArgs {
    /// Scan these project directories, or installed-package paths in agent mode.
    ///
    /// In hosted and vendored mode each PATH (or glob, e.g. `apps/*`) is a
    /// project directory, scanned on its own
    /// as if it were `--cwd`. In agent mode PATHs are globs over installed
    /// package paths (a bare directory scopes its whole subtree; `--prune`
    /// still considers the whole project, and lockfile-only packages are
    /// left out with a warning)
    pub paths: Vec<String>,

    #[command(flatten)]
    pub common: GlobalArgs,

    /// Number of packages to query per API request [default: 500 on the
    /// authenticated API, 100 on the public proxy]. A batch whose request
    /// body would exceed 256 KiB is split into smaller consecutive batches
    #[arg(long = "batch-size", env = "SOCKET_BATCH_SIZE")]
    pub batch_size: Option<usize>,

    /// Garbage-collect after the scan: prune manifest entries for
    /// packages that are no longer installed, then delete orphan blob,
    /// diff and package-archive files from `.socket/`. Off by default so
    /// a temporary uninstall does not lose manifest entries; combine with
    /// `--mode agent` (or use `--sync`) for the auto-update workflow.
    /// The pass also removes the pnpm registry entries of hosted patches
    /// that no lockfile uses any more. Hosted mode has no `.socket/` state
    /// to sweep (the run says so) and removes those entries on every scan
    #[arg(long, default_value_t = false)]
    pub prune: bool,

    /// Shorthand for `--mode agent --prune`: a cron job or CI workflow can
    /// run `socket-patch scan --json --sync` to end up fully reconciled in
    /// one invocation
    #[arg(long, default_value_t = false)]
    pub sync: bool,

    /// Patch mode [default: the project's existing mode, else hosted].
    ///
    /// Switching an existing vendored or agent-mode project needs this
    /// flag. A `--prune` or `--global` scan with no mode only reports
    // `--sync` also selects agent; combining it with a different `--mode`
    // is rejected in `resolve_mode_flags`.
    #[arg(long = "mode", value_enum)]
    pub mode: Option<ScanMode>,

    /// Download patches for every release variant of a matched package,
    /// not just the ones matching the locally installed distribution.
    /// Affects ecosystems with per-release variants: PyPI (wheel/sdist),
    /// RubyGems (`platform`) and Maven (`classifier`). Off by default to
    /// keep `.socket/` small; turn it on to make the manifest portable
    /// across environments (e.g. cross-platform CI caches)
    #[arg(
        long = "all-releases",
        env = "SOCKET_ALL_RELEASES",
        default_value_t = false,
        value_parser = crate::args::parse_bool_flag,
    )]
    pub all_releases: bool,

    /// Select package names or PURLs (repeat or separate with commas).
    ///
    /// Accepts names (`lodash`, `@scope/pkg`, `requests`) and PURLs with or
    /// without a version (`pkg:npm/lodash`, `pkg:pypi/requests@2.31.0`).
    #[arg(long = "package", env = "SOCKET_SCAN_PACKAGES", value_delimiter = ',')]
    pub packages: Vec<String>,

    /// On a successful scan, also generate an OpenVEX 0.2.0 document.
    /// `--vex <path>` is the trigger; the `--vex-*` knobs mirror the
    /// standalone `vex` command. The document is built from the manifest
    /// as it stands after the scan (including any `--mode agent`/`--sync`
    /// writes) and verified against on-disk state. A requested-but-failed
    /// VEX makes the command exit non-zero.
    #[command(flatten)]
    pub vex: VexEmbedArgs,

    #[command(flatten)]
    pub rollout: rollout_args::RolloutArgs,

    #[command(flatten)]
    pub socket_yml: SocketYmlArgs,
}

pub(crate) use socket_patch_core::policy::package_spec_matches;

/// Warning code: `--vex` was requested on a `--dry-run`, which generates
/// no document (a preview neither verifies nor writes an attestation).
pub(super) const VEX_SKIPPED_DRY_RUN: &str = "vex_skipped_dry_run";

/// The [`VEX_SKIPPED_DRY_RUN`] warning.
pub(super) fn vex_dry_run_warning() -> RunWarning {
    RunWarning::new(
        VEX_SKIPPED_DRY_RUN,
        "--vex was not generated: a dry run changes nothing to attest",
    )
}

/// The one `--json` emitter of `scan`: every document it prints is this
/// [`Envelope`], printed here once per run.
pub(super) fn emit_scan(env: &Envelope) {
    print_json(&env.to_value());
}

/// A fresh `scan` envelope (`dryRun` from the flags).
pub(super) fn scan_envelope(common: &GlobalArgs) -> Envelope {
    let mut env = Envelope::new(JsonCommand::Scan);
    env.dry_run = common.dry_run;
    env
}

/// Embedded-VEX side-effect for `scan`'s JSON terminal returns. When
/// `--vex` was requested and `base_code` is 0, generate the OpenVEX
/// document from the post-scan manifest and fold the outcome into
/// `env` — its `vex` summary on success, or `status: "error"` + `error`
/// on failure (per the fail-the-command contract). Returns the final exit
/// code: `base_code` when not requested / skipped / on VEX success, `1`
/// when VEX generation failed. Caller prints `env` after this returns.
async fn embed_vex_into_json(
    common: &GlobalArgs,
    vex_args: &VexEmbedArgs,
    api_client: &ApiClient,
    manifest_path: &Path,
    base_code: i32,
    env: &mut Envelope,
    hosted: bool,
) -> i32 {
    if base_code != 0 {
        // A failed scan attests nothing: the document a previous run left
        // at `--vex` goes (#2315).
        env.warnings
            .extend(vex_args.remove_unattested_doc(common).await);
        return base_code;
    }
    if vex_args.vex.is_none() {
        return base_code;
    }
    // A dry run is a non-mutating preview: generating here would verify the
    // deliberately untouched tree (failing outright on a not-yet-vendored
    // project) and write an attestation file to disk. The warning keeps the
    // request visible to JSON consumers instead of silently dropping it.
    if common.dry_run {
        env.warnings.push(vex_dry_run_warning());
        return base_code;
    }
    let mut params = vex_args.to_build_params(Some(api_client));
    // A hosted scan that redirected nothing (empty catalog / no grants)
    // still attests older hosted gem pins: check them against the mirror.
    params.hosted_gem_mirror_check = hosted;
    match generate_vex_from_manifest_path(common, &params, manifest_path).await {
        Ok(summary) => {
            // `vex.warnings`: note_warning suppressed these on stderr under
            // --json, so this is their only surviving channel.
            env.vex = Some(VexSummary {
                path: vex_args
                    .vex
                    .as_ref()
                    .expect("--vex is Some: guarded by the early return above")
                    .display()
                    .to_string(),
                statements: summary.statements,
                affected: summary.affected,
                format: "openvex-0.2.0".to_string(),
                warnings: summary.warnings,
            });
            0
        }
        Err(e) => {
            env.mark_error(EnvelopeError::new(e.code.to_string(), e.message.clone()));
            append_vex_error_warnings(env, &e.embedded_warnings());
            1
        }
    }
}

/// Fold a failed embedded VEX's run-level advisories (the lockfile
/// discovery diagnostics — often the only explanation of a
/// `vendor_unwired` / `redirect_unwired` omission) into the envelope's
/// top-level `warnings[]`, the channel `--json` has once stderr is
/// silenced.
pub(super) fn append_vex_error_warnings(env: &mut Envelope, warnings: &[RunWarning]) {
    env.warnings.extend(warnings.iter().cloned());
}

/// Embedded-VEX side-effect for `scan`'s human-readable terminal returns.
/// Prints a one-line note (or error) and returns the final exit code:
/// `base_code` when not requested / skipped / on VEX success, `1` on VEX
/// failure. No-op unless `--vex` was set and `base_code` is 0.
async fn embed_vex_human(
    common: &GlobalArgs,
    vex_args: &VexEmbedArgs,
    api_client: &ApiClient,
    manifest_path: &Path,
    base_code: i32,
    hosted: bool,
) -> i32 {
    if base_code != 0 {
        // The twin of the JSON terminal: the advisory prints to stderr.
        vex_args.remove_unattested_doc(common).await;
        return base_code;
    }
    if vex_args.vex.is_none() {
        return base_code;
    }
    // Dry-run twin of the JSON guard above: no generation, no file write.
    if common.dry_run {
        if !common.silent {
            println!(
                "{}",
                crate::commands::vex::format_vex_dry_run_skip("applied")
            );
        }
        return base_code;
    }
    let mut params = vex_args.to_build_params(Some(api_client));
    // A hosted scan that redirected nothing (empty catalog / no grants)
    // still attests older hosted gem pins: check them against the mirror.
    params.hosted_gem_mirror_check = hosted;
    match generate_vex_from_manifest_path(common, &params, manifest_path).await {
        Ok(summary) => {
            if !common.silent {
                println!(
                    "{}",
                    crate::commands::vex::format_vex_written(
                        summary.statements,
                        summary.affected,
                        vex_args
                            .vex
                            .as_ref()
                            .expect("--vex is Some: guarded by the early return above"),
                    )
                );
            }
            0
        }
        Err(e) => {
            e.print_embedded(common);
            1
        }
    }
}

/// The per-package discovery + selection step shared by the apply, vendor,
/// and redirect flows: search each patched package's full patch list, then
/// resolve the top-ranked accessible patch per PURL. Per-package search
/// errors are skipped, but when EVERY query errors the empty set would be
/// indistinguishable from a genuine "no patches" result, so that surfaces
/// as `Err(1)` with the failure on stderr. Selects with
/// [`select_accessible`]: scan never prompts, so every run auto-selects the
/// top-ranked patch the policy admits (see `api::ranking`). `Err`
/// carries the exit code AND the message, since JSON callers must fold it
/// into their single envelope (CLI_CONTRACT.md). `show_progress` / `warn`
/// are the human-only knobs of [`fetch_patch_details`] (JSON callers pass
/// `false, false`). `json_warnings` is the JSON callers' envelope: a
/// partial failure adds one [`PATCH_DETAILS_FAILED`] warning per failed
/// package to it, and [`Discovered::failed`] lists each failed purl.
///
/// `gem_fixes` is given by a run that changes what Bundler installs (hosted
/// and vendored mode): the selection is then settled for the gems the
/// project's Bundler lock names as platform builds, each of which has a
/// patch of its own ([`GemLock`]). Patches of platform gems the lock does
/// not name leave it, and every locked build of a gem takes the patch of
/// one fix. That reads the package references of the patches on offer for
/// those builds: one request, and none for a project with no such gem.
#[allow(clippy::too_many_arguments)]
async fn discover_selected(
    api_client: &socket_patch_core::api::client::ApiClient,
    packages: &[BatchPackagePatches],
    can_access_paid_patches: bool,
    policy: &ScanPolicy,
    show_progress: bool,
    warn: bool,
    detail_error_line: bool,
    json_warnings: Option<&mut Envelope>,
    gem_fixes: Option<GemFixScope<'_>>,
) -> Result<Discovered, (i32, String)> {
    let (all_search_results, failures) =
        fetch_patch_details(api_client, packages, show_progress, warn).await;
    let error_count = failures.len();
    if error_count > 0 && error_count == packages.len() {
        let err = failures.last().map_or_else(
            || "all patch-detail queries failed".to_string(),
            |(_, e)| e.clone(),
        );
        let message = format!("all {error_count} patch-detail queries failed: {err}");
        if detail_error_line {
            eprintln!("{}", render::fetch_details_failed(&failures));
        } else {
            eprintln!("Error: {message}");
        }
        return Err((1, message));
    }
    // Some queries failed, some succeeded: a `--json` run has no stderr
    // warning (`warn` is human-only), so each failed package becomes a
    // run-level `warnings[]` entry — never a silent drop from the envelope.
    let mut offers = select_accessible(all_search_results, can_access_paid_patches, policy);
    // `Some` for a run that settles the builds of a gem together.
    let mut gem_builds = gem_fixes.is_some().then(HashMap::new);
    // Said when the gems of such a run could not be settled.
    let mut unsettled: Option<String> = None;
    let mut references = HashMap::new();
    if let Some(scope) = gem_fixes {
        let view = socket_patch_core::vendor::lock_inventory::ProjectView::Disk(scope.cwd);
        let lock = GemLock::read(&view, offers.unfiltered.keys().map(String::as_str)).await;
        lock.narrow(&mut offers);
        let uuids = lock.reference_uuids(&offers, scope.recorded);
        if !uuids.is_empty() {
            // The fix of such a gem is settled here, once, and the writers
            // follow it. A failed lookup settles nothing, and a selection
            // ranked purl by purl is no decision to write from: the gem is
            // left as it is, and the run says so.
            match api_client.fetch_registry_references(&uuids).await {
                Ok(found) => {
                    gem_builds = Some(lock.choose(&mut offers, &found, scope.recorded));
                    references = found;
                    references.retain(|uuid, _| uuids.contains(uuid));
                }
                Err(error) => {
                    let left = lock.unsettle(&mut offers);
                    if !left.is_empty() {
                        unsettled = Some(socket_patch_core::hosted::gem_fixes::unsettled_detail(
                            &left,
                            &error.to_string(),
                        ));
                    }
                }
            }
        }
    }
    if let (Some(detail), true, true) = (&unsettled, warn, json_warnings.is_none()) {
        eprintln!("Warning: {detail}");
    }
    if let Some(env) = json_warnings {
        for (purl, e) in &failures {
            env.warn(
                PATCH_DETAILS_FAILED,
                format!("could not fetch details for {purl}: {e}"),
            );
        }
        if let Some(detail) = &unsettled {
            env.warn(
                socket_patch_core::hosted::gem_fixes::GEM_FIX_UNSETTLED,
                detail.as_str(),
            );
        }
        policy.fold_into_envelope(env);
    }
    Ok(Discovered {
        offers,
        failed: failures,
        paid_access: can_access_paid_patches,
        gem_builds,
        references,
    })
}

/// What [`discover_selected`] settles the patches of platform-locked gems
/// by: the project (its Bundler lock) and what is recorded for it.
#[derive(Clone, Copy)]
struct GemFixScope<'a> {
    cwd: &'a std::path::Path,
    recorded: &'a rollout::RecordedIndex,
}

/// [`discover_selected`]'s result: the offers, each failed detail query
/// as `(purl, error)` (a failure for a package with no recorded patch
/// makes a capped run's data incomplete), and whether the account can
/// download paid patches.
struct Discovered {
    offers: rollout::Offers,
    failed: Vec<(String, String)>,
    paid_access: bool,
    /// How the rows of the builds of a gem are classified, by patch purl,
    /// where [`GemLock::choose`] decided them together. `None` for a run
    /// that does not settle them (agent mode, a report-only scan): its
    /// rows are classified each by its own purl.
    gem_builds: Option<HashMap<String, socket_patch_core::rollout::Recorded>>,
    /// The package references read to settle them, by uuid: a hosted run
    /// asks only about the selected uuids these do not answer.
    references: HashMap<String, socket_patch_core::api::types::PackageVendorResult>,
}

impl Discovered {
    /// The uuids of the patches the run's selection filter withholds.
    fn withheld_uuids(&self) -> HashSet<&str> {
        let withheld = self.offers.withheld.iter();
        withheld.map(|(_, uuid)| uuid.as_str()).collect()
    }

    /// Which patches the run could take, for the advisory coverage:
    /// `withheld` is [`Self::withheld_uuids`].
    fn access<'a>(&self, withheld: &'a HashSet<&'a str>) -> discovery::Access<'a> {
        discovery::Access {
            paid: self.paid_access,
            withheld,
        }
    }
}

/// The `updates[]` JSON array.
fn updates_json(updates: &[discovery::UpdateInfo]) -> Vec<serde_json::Value> {
    updates
        .iter()
        .map(|u| {
            serde_json::json!({
                "purl": u.purl,
                "oldUuid": u.old_uuid,
                "newUuid": u.new_uuid,
            })
        })
        .collect()
}

/// `rows` for a writer that fetches what it writes. A row may keep a
/// recorded patch the account cannot download (see [`rollout::classify`]):
/// the run has nothing to fetch for it, so it stays only where `reconfirms`
/// says the writer re-confirms that patch from what the project holds.
/// Every other such row is left out, and its package stays as it is.
fn writer_rows(
    rows: Vec<rollout::Row>,
    offers: &rollout::Offers,
    reconfirms: impl Fn(&PatchSearchResult) -> bool,
) -> Vec<rollout::Row> {
    rows.into_iter()
        .filter(|row| offers.downloads(&row.writer) || reconfirms(&row.writer))
        .collect()
}

/// Whether the manifest records `patch` for its purl: what agent mode
/// re-applies from the record and its blobs, as `apply` does, without
/// asking the patch service for the patch.
fn manifest_holds(manifest: Option<&PatchManifest>, patch: &PatchSearchResult) -> bool {
    manifest
        .and_then(|m| m.patches.get(&patch.purl))
        .is_some_and(|record| record.uuid == patch.uuid)
}

/// Classify the discovered offers against the recorded view (§5.1), note
/// whether a capped run's data is incomplete, and (JSON) replace the
/// batch-derived `updates[]` with the by-package UPGRADE rows.
fn classified_rows(
    stage: &mut rollout::Stage,
    discovered: &Discovered,
    recorded: &rollout::RecordedState<'_>,
    batch_failed: bool,
    packages: &[BatchPackagePatches],
    result: Option<&mut Envelope>,
) -> Vec<rollout::Row> {
    let failed: Vec<String> = discovered
        .failed
        .iter()
        .map(|(purl, _)| purl.clone())
        .collect();
    stage.incomplete = rollout::lookup_incomplete(&recorded.index, &failed, batch_failed);
    let rows = rollout::classify_with(
        &discovered.offers,
        &recorded.index,
        discovered.gem_builds.as_ref(),
        &stage.project,
    );
    if let Some(env) = result {
        let updates = offer_updates(&rows, discovered, recorded, packages);
        env.set_extra("updates", serde_json::Value::Array(updates_json(&updates)));
        let withheld = discovered.withheld_uuids();
        let access = discovered.access(&withheld);
        let coverage = advisory_coverage(packages, &writers_of(&rows), access);
        coverage_into_packages_json(env, &coverage);
    }
    rows
}

/// Say on each `packages[]` entry which patch the run selected for the
/// package and what that leaves unfixed: `selectedUuids`, `fixedIds`,
/// `unfixedIds` and `mergePendingIds` (the unfixed ids waiting on a merged
/// patch), absent on a package the run selected no patch for. Whether a
/// selected patch landed is its event.
fn coverage_into_packages_json(env: &mut Envelope, coverage: &[AdvisoryCoverage]) {
    let Some(packages) = env
        .extra
        .get_mut("packages")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for pkg in packages {
        let Some(c) = coverage
            .iter()
            .find(|c| pkg["purl"].as_str() == Some(c.purl.as_str()))
        else {
            continue;
        };
        pkg["selectedUuids"] = serde_json::json!(c.uuids);
        pkg["fixedIds"] = serde_json::json!(c.fixed_ids);
        pkg["unfixedIds"] = serde_json::json!(c.unfixed_ids);
        pkg["mergePendingIds"] = serde_json::json!(c.merge_pending_ids);
    }
}

/// `common` for `select_patches`: scan never prompts, so it always takes
/// the top-ranked patch, and with `json` off it never gets
/// `selection_required` (scan has no "re-run with the chosen UUID" path).
pub(crate) fn selection_args(common: &GlobalArgs) -> GlobalArgs {
    GlobalArgs {
        json: false,
        yes: true,
        ..common.clone()
    }
}

/// `updates[]` from the by-package records (see [`rollout::merge_updates`]).
fn offer_updates(
    rows: &[rollout::Row],
    discovered: &Discovered,
    recorded: &rollout::RecordedState<'_>,
    packages: &[BatchPackagePatches],
) -> Vec<discovery::UpdateInfo> {
    let purls: Vec<String> = packages.iter().map(|p| p.purl.clone()).collect();
    rollout::merge_updates(
        rows,
        &discovered.offers,
        &purls,
        detect_updates(recorded.manifest, packages),
    )
}

/// The offers the writers would receive, one per row.
fn writers_of(rows: &[rollout::Row]) -> Vec<PatchSearchResult> {
    rows.iter().map(|r| r.writer.clone()).collect()
}

/// Plan the rows whose writer survived the mode's own partition (`kept`;
/// the rest cannot land and hold no slot), then return `kept` without the
/// deferred rows.
fn plan_kept_rows(
    stage: &mut rollout::Stage,
    rows: Vec<rollout::Row>,
    kept: Vec<PatchSearchResult>,
) -> Vec<PatchSearchResult> {
    let kept_keys: HashSet<(&str, &str)> = kept
        .iter()
        .map(|p| (p.purl.as_str(), p.uuid.as_str()))
        .collect();
    let kept_rows: Vec<rollout::Row> = rows
        .into_iter()
        .filter(|r| kept_keys.contains(&(r.writer.purl.as_str(), r.writer.uuid.as_str())))
        .collect();
    stage.plan(&kept_rows, |_| true);
    let deferred = stage.deferred_keys();
    kept.into_iter()
        .filter(|p| !deferred.contains(&(p.purl.clone(), p.uuid.clone())))
        .collect()
}

/// Fold the stage's `rollout` block and warnings into the envelope.
pub(super) fn finish_rollout_json(stage: &rollout::Stage, env: &mut Envelope) {
    env.set_extra("rollout", stage.json());
    for (code, detail) in stage.warnings() {
        env.warn(code, detail);
    }
}

/// The human `Rollout:` line and the "Next steps:" block, for the agent
/// and vendored summaries: the mode's `own_steps` (a whole block with its
/// header; empty when the mode printed its own or has none), then the
/// lines about deferred patches.
fn print_rollout_human(stage: &rollout::Stage, dry_run: bool, silent: bool, own_steps: &[String]) {
    if silent {
        return;
    }
    for (code, detail) in stage.warnings() {
        eprintln!("Warning ({code}): {detail}");
    }
    let (line, next) = rollout::human(stage, dry_run);
    if let Some(line) = line {
        println!("\n{line}");
    }
    for step in own_steps {
        println!("{step}");
    }
    if !next.is_empty() {
        if own_steps.is_empty() {
            println!("Next steps:");
        }
        for step in next {
            println!("  {step}");
        }
    }
}

/// The tier filter, then the policy's per-package selection (see
/// [`ScanPolicy::select_listed`]): scan never prompts, so every package
/// gets its top-ranked admitted patch (see `api::ranking`). The listed
/// patches the account cannot download are never selected, and stay known
/// as listed.
fn select_accessible(
    all_search_results: Vec<PatchSearchResult>,
    can_access_paid_patches: bool,
    policy: &ScanPolicy,
) -> socket_patch_core::policy::Offers {
    let (accessible, not_downloadable) =
        rollout::split_by_tier(all_search_results, can_access_paid_patches);
    policy.select_listed(accessible, not_downloadable)
}

/// The uuids of the patches an agent run left applied: the ones its nested
/// apply wrote, the ones it found already in place, and the ones whose
/// code is not in the build installed here
/// ([`skip_leaves_patched`](crate::json_envelope::skip_leaves_patched)),
/// as `apply --check` and `vex` count them.
fn patched_uuids(outcome: &Envelope) -> HashSet<&str> {
    outcome
        .events
        .iter()
        .filter(|event| match event.action {
            PatchAction::Applied => true,
            PatchAction::Skipped => {
                crate::json_envelope::skip_leaves_patched(event.error_code.as_deref())
            }
            _ => false,
        })
        .filter_map(|event| event.uuid.as_deref())
        .collect()
}

/// One `search_patches_by_package` query per package with patches, merged
/// into one result list — the detail-fetch loop the apply, vendor, redirect
/// and human-preview flows share. Returns the merged results plus every
/// failed query as `(purl, error)`; the CALLERS own the failure rule
/// ([`discover_selected`] bails only when every query errored, the human
/// arm treats an empty merged set as a fetch failure). The two output
/// knobs are human-only: `show_progress` shows the status-line counter on
/// stderr, `warn` prints a warning per failed package once the loop is
/// done — only when some query succeeded, even with no records (when
/// every one failed, the caller's error line carries the cause instead,
/// so nothing repeats).
async fn fetch_patch_details(
    api_client: &socket_patch_core::api::client::ApiClient,
    packages: &[BatchPackagePatches],
    show_progress: bool,
    warn: bool,
) -> (Vec<PatchSearchResult>, Vec<(String, String)>) {
    let mut results: Vec<PatchSearchResult> = Vec::new();
    let mut failures: Vec<(String, String)> = Vec::new();
    // `show_progress` off reads as `--json` to the status line: never
    // drawn. On, it is live only on a terminal; it never prints a result.
    let mut status = StatusLine::stderr(!show_progress, false);
    // The queries run concurrently but come back in `packages` order, so
    // `results` and `failures` fold exactly as the serial loop's did. The
    // counter names the next result awaited, and each query's `--debug`
    // lines are held back and printed at its fold, where the serial loop
    // would have made the request.
    let mut responses = std::pin::pin!(ordered_concurrent(
        packages,
        api_concurrency_for(api_client.uses_public_proxy(), packages.len()),
        |pkg| async move {
            (
                pkg,
                hold_back_debug(api_client.search_patches_by_package(&pkg.purl)).await,
            )
        },
    ));
    for i in 0..packages.len() {
        status.progress("Reading patches", i, packages.len());
        let Some((pkg, response)) = responses.next().await else {
            break;
        };
        match response.release() {
            Ok(response) => results.extend(response.patches),
            Err(e) => failures.push((pkg.purl.clone(), e.to_string())),
        }
    }
    status.finish();
    // Not when every query failed: the caller's error line names it.
    if warn && failures.len() < packages.len() {
        for (purl, e) in &failures {
            eprintln!("Warning: could not fetch details for {purl}: {e}");
        }
    }
    (results, failures)
}

/// Fold a [`discover_selected`] failure into a JSON caller's envelope and
/// print it. The discovery payload already in it stays — it was computed
/// from the (successful) batch phase — while `status`/`error` carry the
/// failure. The code is [`PATCH_DETAILS_FAILED`]: every patch-detail query
/// failing is the only way discovery fails.
fn emit_discovery_error_json(env: &mut Envelope, message: &str) {
    env.mark_error(EnvelopeError::new(PATCH_DETAILS_FAILED, message));
    // The rollout block describes a successful run only.
    env.extra.remove("rollout");
    emit_scan(env);
}

/// The agent-flow selection split both arms (JSON + human) share. Vendor-
/// owned purls leave first (any uuid: the committed artifact IS the patch,
/// and a manifest moved past the vendored uuid would break VEX verification
/// until a vendor run refreshes the artifact — a newer patch still surfaces
/// in `updates[]`, the operator's signal to run `scan --mode vendored`), then
/// lockfile-only purls (nothing installed to patch in place; `scan --mode vendored`
/// fetches them pristine). Both classes become calm `skipped` records —
/// never an error.
struct AgentSelection {
    /// What is left to download + apply.
    kept: Vec<PatchSearchResult>,
    /// Every skip event (`vendored` + `package_not_installed`), purl-sorted.
    skip_records: Vec<PatchEvent>,
    /// The vendored partition's purls alone — feeds the run-level
    /// `vendored_ownership_retained` warning and the human `[skip]` lines.
    vendored_purls: Vec<String>,
    /// The lockfile-only partition's purls alone (human `[skip]` lines).
    not_installed_purls: Vec<String>,
}

fn partition_agent_selection(
    selected: Vec<PatchSearchResult>,
    vendored: &HashSet<PurlKey>,
    lockfile_only: &HashSet<PurlKey>,
) -> AgentSelection {
    let (kept, vendored_records) =
        partition_skipped_selected(selected, |p| purl_keys_cover(vendored, p), "vendored");
    let (kept, not_installed_records) = partition_skipped_selected(
        kept,
        |p| lockfile_only_contains(lockfile_only, p),
        "package_not_installed",
    );
    let purls_of = |records: &[PatchEvent]| -> Vec<String> {
        records.iter().filter_map(|r| r.purl.clone()).collect()
    };
    let vendored_purls = purls_of(&vendored_records);
    let not_installed_purls = purls_of(&not_installed_records);
    let mut skip_records = vendored_records;
    skip_records.extend(not_installed_records);
    skip_records.sort_by(|a, b| a.purl.cmp(&b.purl));
    AgentSelection {
        kept,
        skip_records,
        vendored_purls,
        not_installed_purls,
    }
}

/// The ecosystems a scan crawls (`None`: every one). `--ecosystems`
/// narrows everything the run counts, queries and shows to the named
/// ecosystems, so without a GC the other crawlers' output would only be
/// filtered away: they are not run at all. A GC run (`--prune` / `--sync`)
/// still crawls everything — the GC judges every manifest entry against the
/// FULL installed set (see `scanned_purls` in `run_scan`), and a skipped
/// ecosystem would read as uninstalled.
fn crawl_scope(prune: bool, ecosystems: Option<&[String]>) -> Option<&[String]> {
    if prune {
        None
    } else {
        ecosystems
    }
}

/// The `DownloadParams` every scan-driven download shares. Only the output
/// shape (`json`/`silent`) and `save_only` differ per flow; vendored mode
/// never persists blobs (its records stay in memory and the vendor step
/// consumes the staged sources).
fn download_params(args: &ScanArgs, save_only: bool, json: bool, silent: bool) -> DownloadParams {
    DownloadParams {
        cwd: args.common.cwd.clone(),
        manifest_path: args.common.resolved_manifest_path(),
        save_only,
        global: args.common.global,
        global_prefix: args.common.global_prefix.clone(),
        json,
        silent,
        all_releases: args.all_releases,
        strict: args.common.strict,
        allow_patch_conflicts: args.common.allow_patch_conflicts,
        user_patch_skips_reported: true,
        prune_follows: args.prune || args.sync,
        ecosystems: args.common.ecosystems.clone(),
        persist_blobs: args.mode != Some(ScanMode::Vendored),
        patch_server_url: args.common.patch_server_url.clone(),
        patch_mirror_url: args.common.patch_mirror_url.clone(),
    }
}

/// The run-level context the agent engine borrows from scan: the client
/// `run` already built (proxy fallback included) and the caller's flags,
/// which the nested apply inherits — so `scan --mode agent` honors
/// `--lock-timeout` and `--no-gem-native-rebuild` and never rebuilds the
/// client.
fn download_run<'a>(args: &'a ScanArgs, api_client: &'a ApiClient) -> DownloadRun<'a> {
    DownloadRun {
        api_client,
        common: &args.common,
    }
}

// ---------------------------------------------------------------------------
// Cross-mode takeover detection (hosted over vendored)
// ---------------------------------------------------------------------------
//
// Vendored mode writes `.socket/vendor/state.json` (+ committed tarballs);
// hosted mode keeps no ledger — its lockfile pins are the only record.
// Redirecting a vendored package to the hosted patch server rewires the
// lockfile but leaves the vendored ledger entry on disk asserting wiring that
// is no longer live, which misleads anything auditing the ledger (including
// `vex`). Detect the overlap so the hosted flow can warn (removing a vendored
// entry deletes committed artifacts — `remove <purl>`'s job). The reverse
// direction needs no advisory: once the lock routes a package to
// `.socket/vendor/`, no hosted state is left to go stale.
//
// The overlap only proves the vendored ledger and a hosted pin both name the
// package, not which won. The takeover DIRECTION comes from the current
// lockfile wiring per package (`classify_overlap_takeover`), never from
// which command is running, and a package the lock proves neither way stays
// silent.

/// Warning code emitted by the HOSTED flow when it just redirected package(s)
/// a committed vendored ledger still claims (its tarballs are now orphaned).
pub(super) const REDIRECT_SUPERSEDES_VENDORED: &str = "redirect_supersedes_vendored";

/// Warning code + detail emitted when `--prune` is combined with
/// `--mode hosted`: the hosted flow sweeps no `.socket/` state, so that
/// half of the flag would otherwise be silently dropped. `--prune` stays
/// accepted (CLI_CONTRACT.md: an orthogonal GC knob, never a usage error),
/// and what it does not do is explicit in both the JSON `warnings[]` and
/// stderr. Hosted mode's own state is in the lockfiles: every hosted scan
/// takes out the pnpm registry entries no lockfile uses any more, with or
/// without the flag, which only adds the `gc` count of them.
pub(super) const REDIRECT_PRUNE_IGNORED: &str = "redirect_prune_ignored";
pub(super) const REDIRECT_PRUNE_IGNORED_DETAIL: &str =
    "--prune sweeps no `.socket/` state with --mode hosted (run `scan --mode agent --prune` \
     or `scan --mode vendored --prune` to garbage-collect that); a hosted scan keeps its \
     state in the lockfiles and already removes the pnpm registry entries no lockfile uses \
     any more on every run";

/// The PURLs claimed by BOTH a hosted pin (`redirect`, the lockfiles'
/// hosted state — see [`crate::commands::hosted_state_from_pins`]) and
/// the vendored state ledger (`.socket/vendor/state.json`), sorted. A
/// non-empty result means one of the two is stale for each PURL (a
/// lockfile entry can point only one way). `None`, an empty vendor ledger,
/// or disjoint states (a legitimate split) yield no overlap.
fn overlap_from_states(
    redirect: Option<&socket_patch_core::patch::redirect::RedirectState>,
    vendor: &VendorState,
) -> Vec<String> {
    socket_patch_core::ledgers::Ledgers {
        manifest: None,
        vendor: Some(vendor),
        redirect,
    }
    .hosted_vendored_overlap()
}

/// The overlapping PURLs split by which mode the LIVE lockfile actually wires
/// them to right now — the truth source for takeover direction.
///
/// Both directions are proved by lockfile discovery with the same liveness
/// rules `vex` gates attestations on (core `Discovery::redirect_record_verdict`
/// / `Discovery::vendor_entry_live`); a hosted record on a patch server this
/// run was not given (`RecordLiveness::Undecided`) counts as wired, since the
/// wiring is still there. `redirect` holds the overlap PURLs the
/// lock routes to the hosted patch server (the vendored ledger entry is
/// stale); `vendored` holds those it routes to a committed
/// `.socket/vendor/<eco>/<uuid>` artifact.
///
/// A PURL the lock proves NEITHER way — a dry-run/no-op that did not rewire it,
/// a half-migrated lock naming both, or an ecosystem whose live spec we cannot
/// read — lands in neither bucket, so the caller stays SILENT rather than
/// guessing the direction from which command happened to run.
#[derive(Debug, Default, PartialEq)]
pub(super) struct OverlapTakeover {
    /// Overlap PURLs whose vendored ledger is stale (lock points hosted).
    pub redirect: Vec<String>,
    /// Overlap PURLs the lock routes to the vendored artifact.
    pub vendored: Vec<String>,
}

/// [`classify_overlap_takeover_with`] over the on-disk state: the
/// lockfiles' hosted pins and the committed vendored ledger.
#[cfg(test)]
pub(super) async fn classify_overlap_takeover(common: &GlobalArgs, root: &Path) -> OverlapTakeover {
    // A malformed vendor ledger classifies like a missing one (this path
    // only feeds takeover warnings; corruption is a hard error on the
    // write/attest paths).
    let vendor = socket_patch_core::vendor::load_state(root).await.ok();
    // Nothing vendored, nothing to overlap: skip the lockfile walk (#993).
    let Some(vendor) = vendor.filter(|v| !v.entries.is_empty()) else {
        return OverlapTakeover::default();
    };
    let discovery = crate::commands::discover_wiring(common, root).await;
    let redirect = crate::commands::hosted_state_from_pins(
        &socket_patch_core::patch::redirect::upstream::HostedPin::all(&discovery),
    );
    classify_overlap_takeover_with(root, Some(&redirect), Some(&vendor), &discovery).await
}

/// [`classify_overlap_takeover`] over already-loaded state (the hosted
/// engine classifies against its post-takeover vendor ledger) and
/// `discovery`, the lockfile discovery of `cwd` as it is now
/// ([`crate::commands::discover_wiring`]). `None` for either state, or an
/// empty vendored ledger, yields no overlap.
///
/// Callers hand in a discovery they already hold and should skip
/// discovering at all when the vendored ledger has no entries: discovery
/// re-walks every lockfile of the project, which is a real share of a
/// hosted scan's time (#993), and a project that never vendored (the
/// hosted common case) has nothing for it to decide.
pub(super) async fn classify_overlap_takeover_with(
    cwd: &Path,
    redirect: Option<&socket_patch_core::patch::redirect::RedirectState>,
    vendor: Option<&VendorState>,
    discovery: &socket_patch_core::vex::discover::Discovery,
) -> OverlapTakeover {
    let mut out = OverlapTakeover::default();
    let Some(vendor) = vendor.filter(|v| !v.entries.is_empty()) else {
        return out;
    };
    let overlap = overlap_from_states(redirect, vendor);
    if overlap.is_empty() {
        return out;
    }
    // Each overlapping vendored entry's uuid + the lockfiles it wired
    // (revert reads the same set).
    let mut vendor_by_purl: std::collections::HashMap<
        PurlKey,
        &socket_patch_core::vendor::VendorEntry,
    > = std::collections::HashMap::new();
    for (key, entry) in &vendor.entries {
        vendor_by_purl.entry(PurlKey::new(key)).or_insert(entry);
        vendor_by_purl
            .entry(PurlKey::new(&entry.base_purl))
            .or_insert(entry);
    }
    // Each hosted pin's patch uuid (embedded in every hosted artifact URL,
    // whatever the host). A non-empty overlap proves `redirect` is `Some`.
    let mut redirect_uuid_by_purl: std::collections::HashMap<PurlKey, &str> =
        std::collections::HashMap::new();
    for (key, record) in redirect.iter().flat_map(|r| &r.records) {
        redirect_uuid_by_purl
            .entry(PurlKey::new(key))
            .or_insert(record.uuid.as_str());
    }
    let mut liveness = LedgerLiveness::new(cwd, discovery, None);
    for purl in overlap {
        let hosted_live = match redirect_uuid_by_purl.get(&PurlKey::new(&purl)) {
            Some(uuid) => liveness.redirect_record_retained(&purl, uuid).await,
            None => discovery.wires_package(&purl, WiringMode::Hosted),
        };
        // `None`: undecided (a JVM pom that cannot be read, or a tree still
        // referenced without attestable wiring) — neither live nor dead.
        let vendored_live = match vendor_by_purl.get(&PurlKey::new(&purl)) {
            Some(entry) => liveness.vendor_entry_state(entry).await,
            None => Some(false),
        };
        match (hosted_live, vendored_live) {
            (true, Some(false)) => out.redirect.push(purl),
            (false, Some(true)) => out.vendored.push(purl),
            // Both (a half-migrated lock naming both), neither (no rewire)
            // or an undecided vendored side (unreadable) does not prove a
            // single direction — stay silent.
            _ => {}
        }
    }
    out.redirect.sort();
    out.vendored.sort();
    out
}

/// Human-readable detail for the hosted-over-vendored takeover warning
/// ([`REDIRECT_SUPERSEDES_VENDORED`]) naming the displaced package(s).
///
/// The warning fires PER PACKAGE, so the remediation is per-package and
/// non-destructive: never delete a whole `.socket/vendor/<eco>/` tree, which
/// may still carry LIVE data for packages this takeover did not touch. It
/// states `socket-patch remove`'s full blast radius, including the
/// package's `.socket/manifest.json` entry.
pub(super) fn mode_takeover_detail(superseded: &[String]) -> String {
    let list = superseded.join(", ");
    // NEVER offer deleting the `.socket/vendor/<eco>/` tree here: for cargo
    // the leftover `[patch.crates-io]` entry still points at that tree, and
    // deleting it hard-fails every cargo invocation ("failed to load source
    // for dependency"). Nor `vendor --revert`, which unwinds EVERY vendored
    // package including the ones still live in the lockfile — `remove
    // <purl>` is the per-package equivalent.
    format!(
        "hosted wiring superseded the vendored ledger for: {list}. \
         `.socket/vendor/state.json` still claims these package(s) and their \
         committed artifacts under `.socket/vendor/` are now orphaned — the \
         lockfile points at the hosted patch server, not the vendored files. \
         Clean up per package: run `socket-patch remove <purl>` for each \
         package listed above, so audits and VEX do not read superseded \
         wiring. It drops that package's vendored ledger entry and its own \
         `.socket/vendor/<eco>/<uuid>/` artifact directory, AND deletes that \
         package's now-superseded `.socket/manifest.json` entry — that entry \
         describes the vendored delivery, while the live hosted patch is \
         recorded in the lockfile itself. In-place file rollback is skipped \
         for vendor-owned package(s), so the installed tree is left as the \
         lockfile wires it; preview with `--dry-run` first. Do not delete the \
         whole `.socket/vendor/<eco>/` tree and do not run `vendor --revert`: \
         other vendored package(s) may still be live in the lockfile and \
         would break or be mass-reverted."
    )
}

/// Record a run-level advisory: stderr `Warning (code): detail` in human
/// mode (informational, so muted by `--silent`) and `warnings[]` on the
/// envelope for JSON consumers. Shared by the vendored flows here and in
/// `vendor_flow.rs`.
pub(super) fn push_run_warning(
    env: &mut crate::json_envelope::Envelope,
    common: &GlobalArgs,
    code: &str,
    detail: String,
) {
    if !common.silent && !common.json {
        eprintln!("Warning: {detail}");
    }
    env.warnings.push(crate::json_envelope::RunWarning {
        code: code.to_string(),
        detail,
    });
}

/// Top-level `warnings[]` for scan's envelope from `(code, detail)` pairs
/// (see [`unsupported_layout_warnings`]).
fn layout_warnings(refusals: &[(String, String)]) -> Vec<RunWarning> {
    refusals
        .iter()
        .map(|(code, detail)| RunWarning::new(code.as_str(), detail.as_str()))
        .collect()
}

// ---------------------------------------------------------------------------
// Agent-flow cross-mode visibility (hosted / vendored state left in place)
// ---------------------------------------------------------------------------
//
// The agent flow patches installed trees in place, so `scan --mode agent`
// over another mode's live state is not a takeover, but it IS a mode
// conversion that did not complete:
//
// * over live HOSTED wiring, the lockfile keeps resolving to the hosted
//   patch server and the redirect ledger stays live;
// * over VENDORED ownership, the vendor-owned purls become `apply.patches[]`
//   skip records (`skipped`/`vendored`).
//
// Both get one additive run-level warning (top-level `warnings[]` + stderr
// when not silent). NEVER a status or exit-code change.

/// Warning code: agent-mode scan ran over package(s) whose hosted redirect
/// wiring is still LIVE (ledger record present AND the lock provably still
/// routes the purl to the hosted artifact).
pub(super) const HOSTED_WIRING_RETAINED: &str = "hosted_wiring_retained";

/// Warning code: agent-mode apply yielded ownership of vendor-owned
/// package(s) (the per-patch `skipped`/`vendored` records), so those
/// package(s) did NOT convert to agent mode.
pub(super) const VENDORED_OWNERSHIP_RETAINED: &str = "vendored_ownership_retained";

/// Run-level `--json` warning: one API batch query failed (after the
/// client's bounded 429 / 503 retry) while others succeeded, so the
/// packages in that batch were not checked for patches. The detail is the
/// human `Warning: API batch <n> of <total> failed: <error>` line without
/// its prefix. (Every batch failing is the all-batches-failed error
/// envelope instead.)
pub(super) const API_BATCH_FAILED: &str = "api_batch_failed";

/// A package the patch API gave no answer for while it answered for
/// others (the public proxy's per-package path), so it was not checked for
/// patches: the `errorCode` of its `failed` event, and the code of the one
/// run-level warning naming every such package. The run is a partial
/// failure (exit 1). (No package answered is the all-batches-failed error
/// envelope instead.)
pub(super) const PATCH_LOOKUP_FAILED: &str = "patch_lookup_failed";

/// Run-level `--json` warning: one package's patch-detail query failed
/// (after the client's bounded 429 / 503 retry) while others succeeded, so
/// its patch was left out of the selection. The detail is the human
/// `Warning: could not fetch details for <purl>: <error>` line without its
/// prefix. (Every query failing is the discovery error envelope instead.)
pub(super) const PATCH_DETAILS_FAILED: &str = "patch_details_failed";

/// Run-level warning: a Gradle-only build that never declares
/// `mavenLocal()` locks (or has patch records for) module(s) that only the
/// Maven local repository holds. The build does not resolve from `~/.m2`,
/// so the scan leaves those copies out (#551).
pub(super) const GRADLE_BUILD_IGNORES_M2: &str = "gradle_build_ignores_m2";

/// Run-level advisory: the Maven local repository stays a scan root of a
/// Gradle build because `mavenLocal()` could not be ruled out (a script or
/// init script that could not be read literally).
pub(super) const GRADLE_MAVEN_LOCAL_UNDETERMINED: &str = "gradle_maven_local_undetermined";

/// Run-level advisory: Gradle takes its user home from the account's passwd
/// entry, which differs from `$HOME`, so its cache is not under
/// `$HOME/.gradle`.
pub(super) const GRADLE_USER_HOME_DIFFERS: &str = "gradle_user_home_differs";

/// Run-level warning: the project's `.mvn/maven.config` names one local
/// repository to Maven before 3.9 and another to later Mavens, both exist
/// and nothing says which Maven builds it, so neither was scanned.
pub(crate) const MAVEN_LOCAL_REPOSITORY_UNDETERMINED: &str = "maven_local_repository_undetermined";

/// What a scan learned about the Gradle side of discovery.
#[derive(Default)]
struct GradleScan {
    /// `(code, detail)` run-level warnings.
    notes: Vec<(String, String)>,
    /// Base purls ([`canonical_base_purl`]) of the packages crawled from a
    /// Gradle cache. Maven coordinates are case-sensitive, so the canonical
    /// spelling is already the identity; these stay strings because the
    /// lock-file GAVs they are checked against are built as strings.
    gradle_purls: HashSet<String>,
    /// Base purls the build's lock files name; `None` when they were not
    /// read (no Gradle build at the cwd, or no Gradle-cached package to
    /// annotate), so no `inLock` is reported.
    locked: Option<HashSet<String>>,
}

/// Whether a run-level warning code is an advisory that needs no action
/// (the Gradle discovery notes), printed as `Note:` for humans.
fn is_info_note(code: &str) -> bool {
    matches!(
        code,
        GRADLE_MAVEN_LOCAL_UNDETERMINED | GRADLE_USER_HOME_DIFFERS
    )
}

/// Print the run-level warnings to stderr: advisories as `Note:` (not
/// under `--silent`), everything else as `Warning:`. The packages the
/// project's own patches cover have one entry each in `refusals` (the
/// envelope's), and print as `project_patches`, the one notice for all of
/// them ([`render::project_patch_notice`]), where the first of them
/// stands; `--silent` mutes it, matching `user_patches::check`.
fn print_layout_refusals(refusals: &[(String, String)], project_patches: &[String], silent: bool) {
    let mut project_patches = Some(project_patches);
    for (code, detail) in refusals {
        if is_info_note(code) {
            if !silent {
                eprintln!("Note: {detail}");
            }
        } else if matches!(
            code.as_str(),
            super::user_patches::CONFLICT | super::user_patches::ALLOWED
        ) {
            for line in project_patches.take().unwrap_or_default() {
                if !silent {
                    eprintln!("{line}");
                }
            }
        } else {
            eprintln!("Warning: {detail}");
        }
    }
}

/// The Gradle discovery notes and the lock-membership annotation for a
/// scan. `crawled` are the packages this run covers, `scanned` every purl
/// the crawl found, `manifest` the recorded patches. Locks only annotate:
/// they never filter what the scan reports.
async fn gradle_scan(
    common: &GlobalArgs,
    crawled: &[socket_patch_core::crawlers::CrawledPackage],
    scanned: &HashSet<String>,
    manifest: Option<&PatchManifest>,
) -> GradleScan {
    use socket_patch_core::crawlers::gradle_cache;
    use socket_patch_core::crawlers::maven_crawler::{m2_gate, JvmEnv, M2Gate};

    let mut out = GradleScan {
        gradle_purls: crawled
            .iter()
            .filter(|p| gradle_cache::is_gradle_version_dir(&p.path))
            .map(|p| canonical_base_purl(&p.purl))
            .collect(),
        ..GradleScan::default()
    };
    if !common.ecosystem_selected(Ecosystem::Maven) {
        return out;
    }
    let cwd = common.cwd.clone();
    let global = common.is_global();
    // An explicit cache root makes the user home Gradle would pick moot.
    let prefixed = common.global_prefix.is_some();
    let manifest_gavs: Vec<String> = manifest
        .map(|m| {
            m.patches
                .keys()
                .filter(|k| k.starts_with("pkg:maven/"))
                .map(|k| canonical_base_purl(k))
                .collect()
        })
        .unwrap_or_default();
    let want_locks = !out.gradle_purls.is_empty();
    let Ok((gate, locked, mismatch, env)) = tokio::task::spawn_blocking(move || {
        let gradle_build = socket_patch_core::vendor::jvm::layout::has_build(
            &cwd,
            socket_patch_core::vendor::jvm::layout::BuildTool::Gradle,
        );
        let env = if global {
            JvmEnv::from_process()
        } else {
            JvmEnv::for_project(&cwd)
        };
        let gate = (!global && gradle_build).then(|| m2_gate(&cwd, &env));
        // The cwd's build locks annotate Gradle-cached packages in a global
        // run too; without a Gradle build at the cwd there is nothing to
        // say, so no annotation at all.
        let locked: Option<HashSet<String>> =
            (gradle_build && (want_locks || gate == Some(M2Gate::Ignored))).then(|| {
                gradle_cache::locked_gavs(&cwd)
                    .into_iter()
                    .map(|(g, a, v)| format!("pkg:maven/{g}/{a}@{v}"))
                    .collect()
            });
        let mismatch = (!prefixed && (global || gradle_build))
            .then(gradle_cache::home_mismatch)
            .flatten();
        (gate, locked, mismatch, env)
    })
    .await
    else {
        return out;
    };

    match gate {
        Some(M2Gate::Undetermined(why)) => out.notes.push((
            GRADLE_MAVEN_LOCAL_UNDETERMINED.to_string(),
            format!(
                "the Maven local repository is scanned for this Gradle build because \
                 mavenLocal() could not be ruled out ({why})"
            ),
        )),
        Some(M2Gate::Ignored) => {
            let mut candidates: Vec<String> = locked
                .iter()
                .flatten()
                .cloned()
                .chain(manifest_gavs)
                .filter(|p| !scanned.contains(p))
                .collect();
            candidates.sort();
            candidates.dedup();
            let m2_repo = env.m2_repo.as_ref().filter(|_| !candidates.is_empty());
            let only_m2: Vec<String> = if let Some(m2_repo) = m2_repo {
                let mut found: Vec<String> = socket_patch_core::crawlers::MavenCrawler
                    .find_by_purls(m2_repo, &candidates)
                    .await
                    .unwrap_or_default()
                    .into_keys()
                    .collect();
                found.sort();
                found
            } else {
                Vec::new()
            };
            if let Some(m2_repo) = m2_repo.filter(|_| !only_m2.is_empty()) {
                const SHOWN: usize = 5;
                let mut list = only_m2[..only_m2.len().min(SHOWN)].join(", ");
                if only_m2.len() > SHOWN {
                    list.push_str(&format!(" and {} more", only_m2.len() - SHOWN));
                }
                out.notes.push((
                    GRADLE_BUILD_IGNORES_M2.to_string(),
                    format!(
                        "this Gradle build declares no mavenLocal(), so it does not resolve \
                         from the Maven local repository ({}); {} found only there {} not \
                         scanned: {list}",
                        m2_repo.display(),
                        plural(only_m2.len(), "module", "modules"),
                        if only_m2.len() == 1 { "is" } else { "are" },
                    ),
                ));
            }
        }
        _ => {}
    }
    if let Some(why) = &env.m2_undetermined {
        out.notes
            .push((MAVEN_LOCAL_REPOSITORY_UNDETERMINED.to_string(), why.clone()));
    }
    if let Some((home, passwd)) = mismatch {
        out.notes.push((
            GRADLE_USER_HOME_DIFFERS.to_string(),
            format!(
                "Gradle's user home follows the account's home directory {} (not $HOME={}); \
                 set GRADLE_USER_HOME to scan another Gradle cache",
                passwd.display(),
                home.display()
            ),
        ));
    }
    out.locked = want_locks.then_some(locked).flatten();
    out
}

/// The scanned purls whose HOSTED redirect wiring is still live: a hosted
/// pin names the purl (`redirect_state`, the lockfiles' hosted state — see
/// [`crate::commands::hosted_state_from_pins`]) AND lockfile discovery
/// proves the current lockfile still routes it to that hosted patch — core
/// `Discovery::redirect_record_verdict`, the same liveness rule `vex` gates
/// hosted attestations on, keeping a record on a patch server this run was
/// not given (`RecordLiveness::Undecided`): its wiring is still retained.
///
/// Deliberately NOT routed through [`classify_overlap_takeover`]: that
/// classifier keys on purls present in BOTH ledgers, so hosted-only wiring
/// can never trigger it (pinned by
/// `hosted_only_wiring_fires_agent_probe_not_the_overlap_classifier`).
///
/// Silent cases (each pinned by a test): no hosted pin (a pre-v5 ledger is
/// not hosted state); purl not scanned this run; the live lock does not
/// prove hosted wiring.
pub(super) async fn hosted_wiring_retained_purls(
    common: &GlobalArgs,
    redirect_state: Option<&socket_patch_core::patch::redirect::RedirectState>,
    scanned_purls: impl IntoIterator<Item = impl AsRef<str>>,
) -> Vec<String> {
    let Some(redirect) = redirect_state else {
        return Vec::new();
    };
    if redirect.records.is_empty() {
        return Vec::new();
    }
    // By release identity: a record keyed `@3.0.2.0` names the scanned
    // composer `@3.0.2`, a `Newtonsoft.Json` record the lowercase NuGet crawl.
    let scanned: std::collections::BTreeSet<PurlKey> = scanned_purls
        .into_iter()
        .map(|p| PurlKey::new(p.as_ref()))
        .collect();
    // Cheap no-I/O gate: skip the lockfile proofs when no record names a
    // scanned purl.
    let candidates: Vec<(String, &str)> = redirect
        .records
        .iter()
        .filter(|(key, _)| scanned.contains(&PurlKey::new(key)))
        .map(|(key, record)| (canonical_purl(key), record.uuid.as_str()))
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    let cwd = &common.cwd;
    let discovery = crate::commands::discover_wiring(common, cwd).await;
    let mut liveness = LedgerLiveness::new(cwd, &discovery, None);
    let mut out = Vec::new();
    for (purl, uuid) in candidates {
        if liveness.redirect_record_retained(&purl, uuid).await {
            out.push(purl);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Detail for [`HOSTED_WIRING_RETAINED`]. Names the package(s) and the
/// real options — stay hosted, migrate via the vendored flow, or restore
/// the upstream registry entries via `rollback`.
pub(super) fn hosted_wiring_retained_detail(retained: &[String]) -> String {
    let list = retained.join(", ");
    format!(
        "agent-mode scan left the hosted wiring live for: {list}. \
         The lockfile still resolves these package(s) to the hosted patch \
         server — an agent run patches installed files in place but does \
         NOT unwind hosted lockfile wiring, so installs keep fetching \
         these package(s) from the patch server. Either keep the project \
         in hosted mode (`scan --mode hosted`), migrate to committed \
         artifacts with `scan --mode vendored` (which takes these \
         package(s) over in the lockfile), or restore their upstream \
         registry entries with `socket-patch rollback`."
    )
}

/// Detail for [`VENDORED_OWNERSHIP_RETAINED`]. Names the vendor-owned
/// package(s) the agent apply skipped and the real migration path —
/// per-package `remove <purl>` first (with `vendor --revert` named but
/// scoped: it unwinds EVERY vendored package), then re-run.
pub(super) fn vendored_ownership_retained_detail(purls: &[String]) -> String {
    let list = purls
        .iter()
        .map(|p| normalize_purl(p).into_owned())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "agent-mode apply did not take over vendor-owned package(s): {list}. \
         These package(s) are managed by `socket-patch vendor` (committed \
         `.socket/vendor/` artifacts own their lockfile wiring), so they \
         were skipped before download — recorded in `apply.patches[]` as \
         `skipped`/`vendored` — and stay in vendored mode. To keep them \
         vendored, no action is needed. To migrate a package to agent \
         mode, first retire its vendored wiring: run `socket-patch remove \
         <purl>` for that package (or `socket-patch vendor --revert`, \
         which unwinds EVERY vendored package), then re-run `scan --mode \
         agent`."
    )
}

/// Top-level `redirectState` block for the scan `--json` envelope:
/// the hosted pins the lockfiles wire — project STATE, so a descriptive
/// block rather than a warning — plus the scanned purls among them.
///
/// `None` (key omitted, additive contract) when no lockfile pins a hosted
/// patch.
///
/// Shape: `{ mode, records: [{purl, uuid}], wiringLive: [purl] }`. `mode`
/// is the constant [`crate::commands::HOSTED_MODE_LABEL`]. Each record's
/// `purl` is canonicalized (qualifiers stripped, percent-decoded) to the
/// spelling `wiringLive` carries. `wiring_live` is the caller's
/// [`hosted_wiring_retained_purls`] result, computed once per run: the pins
/// this run crawled (a pin whose package was not crawled is still wired,
/// just not covered by this run).
pub(super) fn redirect_state_json(
    redirect_state: Option<&socket_patch_core::patch::redirect::RedirectState>,
    wiring_live: &[String],
) -> Option<serde_json::Value> {
    let redirect = redirect_state?;
    if redirect.records.is_empty() {
        return None;
    }
    let records: Vec<serde_json::Value> = redirect
        .records
        .iter()
        .map(|(key, record)| {
            serde_json::json!({
                "purl": canonical_purl(key),
                "uuid": record.uuid,
            })
        })
        .collect();
    Some(serde_json::json!({
        "mode": crate::commands::HOSTED_MODE_LABEL,
        "records": records,
        "wiringLive": wiring_live,
    }))
}

/// Print the scan error envelope for a failure before (or instead of) any
/// discovery: `status: "error"`, empty `events`, zero `summary`, the coded
/// `error`.
fn emit_scan_error(common: &GlobalArgs, error: EnvelopeError) {
    let mut env = scan_envelope(common);
    env.mark_error(error);
    emit_scan(&env);
}

/// A restore of `sweep` that failed part-way and could not put its files
/// back leaves the lockfiles half restored: the run stops there with exit
/// 1 (`Err`), rather than write over them. The restore printed the
/// failure as it happened; `counts` are the scanned and the lockfile-only
/// packages of the envelope, and the last argument is what the failed
/// scan's telemetry takes. Otherwise `sweep` goes on.
async fn stop_half_restored(
    common: &GlobalArgs,
    sweep: Option<withdrawn::WithdrawnSweep>,
    counts: (usize, usize),
    paths: &crate::path_scope::PathScope,
    (fallback_to_proxy, mode, auth): (bool, &str, &TelemetryAuth),
) -> Result<Option<withdrawn::WithdrawnSweep>, i32> {
    let half = |sweep: &withdrawn::WithdrawnSweep| sweep.half_restored().map(str::to_string);
    let Some(why) = sweep.as_ref().and_then(half) else {
        return Ok(sweep);
    };
    track_patch_scan_failed("lockfile_write_failed", &why, fallback_to_proxy, mode, auth).await;
    if common.json {
        let mut env = scan_envelope(common);
        env.set_extra("scannedPackages", serde_json::json!(counts.0));
        env.set_extra("lockfileOnlyPackages", serde_json::json!(counts.1));
        env.set_extra("paths", serde_json::json!(paths.raw()));
        if let Some(sweep) = sweep {
            sweep.record_into(&mut env);
        }
        env.mark_error(EnvelopeError::new("lockfile_write_failed", why));
        emit_scan(&env);
    }
    Err(1)
}

/// `(purl, n)` pairs summed per ecosystem, by CLI name: how many packages
/// (or patches) of each ecosystem a scan found. An ecosystem with nothing
/// has no entry; a purl of no known ecosystem is not counted.
fn count_by_ecosystem<'a>(
    counts: impl Iterator<Item = (&'a str, usize)>,
) -> BTreeMap<String, usize> {
    let mut by_ecosystem = BTreeMap::new();
    for (purl, n) in counts {
        if let Some(ecosystem) = Ecosystem::from_purl(purl).filter(|_| n > 0) {
            *by_ecosystem.entry(ecosystem.cli_name()).or_insert(0) += n;
        }
    }
    by_ecosystem
        .into_iter()
        .map(|(name, count)| (name.to_owned(), count))
        .collect()
}

pub async fn run(args: ScanArgs) -> i32 {
    // A run that fails without reaching its VEX step leaves no previous
    // document at `--vex` (#2315).
    let previous_vex = args.vex.watch(&args.common, true).await;
    previous_vex
        .over(async {
            // One report per invocation: every project directory's run
            // adds to it, and the totals print once, under the last of
            // them.
            let mut report = report::Run::new(&args.common);
            let code = Box::pin(run_scan(args, None, true, None, &mut report)).await;
            report.finish().await;
            code
        })
        .await
}

/// The project directories a hosted or vendored scan's PATHs name: each
/// PATH is a directory, or a glob matching directories, relative to
/// `--cwd`. Sorted and deduplicated; the flag says whether the user named
/// the directory literally (explicit roots skip the built-in default path
/// ignores; glob matches are discovered roots). `Err` is a usage error:
/// `(code, message)`.
fn project_dirs(
    cwd: &Path,
    paths: &[String],
) -> Result<Vec<(PathBuf, bool)>, (&'static str, String)> {
    let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
    for raw in paths {
        let joined = cwd.join(raw);
        if raw.contains(['*', '?', '[']) {
            let pattern = joined.to_string_lossy().into_owned();
            let matches = glob::glob(&pattern).map_err(|e| {
                (
                    "path_glob_invalid",
                    format!("invalid path pattern `{raw}`: {e}"),
                )
            })?;
            let before = dirs.len();
            dirs.extend(
                matches
                    .filter_map(Result::ok)
                    .filter(|p| p.is_dir())
                    .map(|p| (p, false)),
            );
            if dirs.len() == before {
                return Err((
                    "path_glob_no_match",
                    format!("`{raw}` matches no directory"),
                ));
            }
        } else if joined.is_dir() {
            dirs.push((joined, true));
        } else {
            return Err(("path_not_directory", format!("`{raw}` is not a directory")));
        }
    }
    // A directory both named and matched counts as named.
    dirs.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    dirs.dedup_by(|later, earlier| later.0 == earlier.0);
    Ok(dirs)
}

/// Whether this run finds its project directories itself
/// ([`projects_below::discovered`]): a hosted or vendored scan with no
/// PATH, of a project rather than the global installs, that is the
/// invocation's own run (not one of its directories), inside a git
/// checkout. The checkout bounds the walk: a scan from a home directory
/// never goes looking for every project below.
///
/// [`projects_below::discovered`]: crate::commands::projects_below::discovered
fn discovers_projects(args: &ScanArgs, invocation: &InvocationPolicy) -> bool {
    args.paths.is_empty()
        && !args.common.is_global()
        && args.rollout.carry.is_none()
        && invocation.in_git_repo
        && matches!(args.mode, Some(ScanMode::Hosted) | Some(ScanMode::Vendored))
}

/// Run a hosted or vendored scan once per project directory, as if each
/// were `--cwd`: the directories its PATHs name, or the ones a bare scan
/// found. The exit code is the worst of the runs. `--json` takes one
/// directory, so stdout stays one document. Every directory must be
/// inside the repository root the policy was read from.
///
/// `mode_inferred`: the mode came from `--cwd`'s state rather than
/// `--mode`, so each directory takes its mode from its own state.
async fn run_project_dirs(
    args: ScanArgs,
    invocation: &InvocationPolicy,
    mode_inferred: bool,
    dirs: Vec<(PathBuf, bool)>,
    report: &mut report::Run,
) -> i32 {
    let usage = |code: &str, message: &str| {
        usage_error(
            JsonCommand::Scan,
            args.common.json,
            args.common.dry_run,
            code,
            message,
        )
    };
    if !args.common.is_global() {
        for (dir, _) in &dirs {
            let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            if !resolved.starts_with(&invocation.repo_root) {
                return usage(
                    "path_outside_repo",
                    &format!(
                        "`{}` is outside {} (the repository root socket.yml is read \
                         from; without a trusted .git it is --cwd): run one scan per \
                         repository, or pass --cwd at a common parent",
                        dir.display(),
                        invocation.repo_root.display()
                    ),
                );
            }
        }
    }
    if args.common.json && dirs.len() > 1 {
        return usage(
            "invalid_args",
            &format!(
                "--json takes one project directory ({} given); run one scan per directory",
                dirs.len()
            ),
        );
    }
    // `--vex <path>` names one document: each directory's run would write
    // (or, on a failed generation, remove) the same file, so the last run
    // would silently clobber the others' attestations.
    if args.vex.vex.is_some() && dirs.len() > 1 {
        return usage(
            "invalid_args",
            &format!(
                "--vex takes one project directory ({} given); run one scan per directory",
                dirs.len()
            ),
        );
    }
    // One budget per invocation (§5.2): the directories spend it in sorted
    // order, and a package admitted in one is admitted free in the next.
    let configured = match args
        .rollout
        .resolve_from_env(invocation.policy.max_new_patches())
    {
        Ok(max) => max,
        Err(message) => return usage("invalid_env", &message),
    };
    let root = std::fs::canonicalize(&args.common.cwd).unwrap_or_else(|_| args.common.cwd.clone());
    let carry = rollout::RolloutCarry::new(configured, root);
    if dirs.len() > 1 {
        let _ = invocation.scanned_dirs.set(
            dirs.iter()
                .map(|(dir, _)| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone()))
                .collect(),
        );
    }
    // The slow, read-only half of every directory's scan, for all of them
    // at once (see `ahead`). The directories are then scanned one by one,
    // in order, as before: their output and the patch budget stay ordered.
    let mut crawled = ahead(&args, &dirs, invocation, report).await.into_iter();
    let mut code = 0;
    for (dir, explicit) in &dirs {
        if dirs.len() > 1 && !args.common.silent {
            let shown = crate::commands::projects_below::shown_project_dir(&args.common.cwd, dir);
            // The heading opens with a blank line; only its text is bold.
            let heading = crate::commands::projects_below::heading(&shown);
            let text = heading.trim_start_matches('\n');
            println!(
                "{}{}",
                &heading[..heading.len() - text.len()],
                ui::bold(text, ui::stdout_color())
            );
        }
        let mut child = args.clone();
        child.paths.clear();
        child.common.cwd = dir.clone();
        child.rollout.carry = Some(carry.clone());
        if mode_inferred {
            child.mode = None;
        }
        let ahead = crawled.next().flatten();
        code =
            code.max(Box::pin(run_scan(child, Some(invocation), *explicit, ahead, report)).await);
    }
    code
}

/// One project directory's crawl, made ahead of its scan ([`ahead`]):
/// the packages every ecosystem's crawler found, with the options and
/// ecosystem scope they were crawled with. The scan uses it in place of
/// its own crawl when it would crawl the same way.
struct Crawled {
    options: socket_patch_core::crawlers::CrawlerOptions,
    scope: Option<Vec<String>>,
    packages: Vec<socket_patch_core::crawlers::CrawledPackage>,
    notes: crate::ecosystem_dispatch::CrawlNotes,
    npm: Option<crate::ecosystem_dispatch::NpmCrawlSnapshot>,
    /// What the project patches itself, read with the crawl: the scan
    /// takes it instead of reading the project's files again.
    user_patches: Option<socket_patch_core::patch::user_patches::UserPatchIndex>,
}

impl Crawled {
    /// Whether a crawl with `options` over `scope` would be this one.
    fn is_for(
        &self,
        options: &socket_patch_core::crawlers::CrawlerOptions,
        scope: Option<&[String]>,
    ) -> bool {
        // Destructured, not field-by-field: a new crawler option that
        // changes what a crawl finds has to be answered here.
        let socket_patch_core::crawlers::CrawlerOptions {
            cwd,
            global,
            global_prefix,
        } = options;
        self.options.cwd == *cwd
            && self.options.global == *global
            && self.options.global_prefix == *global_prefix
            && self.scope.as_deref() == scope
            && self.npm.as_ref().is_none_or(|npm| npm.taken_with(options))
    }
}

/// How many project directories are crawled at once ahead of their
/// scans. The crawls share the walk pool, so this bounds how much is held
/// in flight, not the load.
const AHEAD_AT_ONCE: usize = 8;

/// A scan of several project directories spends most of its time
/// waiting: each directory is crawled, then the patch service is asked
/// about its packages, one directory after another. None of that waiting
/// depends on the directory before it, so it is done here for all of
/// them together: every directory is crawled at once, and the patch
/// service is asked once about every package any of them holds (the batch
/// search, then the patches of each package that has any), through the
/// run's client, which remembers the answers
/// ([`report::Run::share_lookups`]).
///
/// The directories' scans then run one by one as they always did (their
/// output, the per-run patch budget and every write stay in order), each
/// using its crawl from here and finding its questions already answered.
/// Nothing here decides anything: a crawl the scan would have made
/// differently is made again, and a question that was not answered (or
/// not asked: a failed request, a package only a later step names) is
/// asked by the scan, which reports failures as before.
///
/// Returns each directory's crawl, in `dirs`' order; `None` for a
/// directory (or all of them) left to its scan.
async fn ahead(
    args: &ScanArgs,
    dirs: &[(PathBuf, bool)],
    invocation: &InvocationPolicy,
    report: &mut report::Run,
) -> Vec<Option<Crawled>> {
    use futures_util::StreamExt as _;
    let mut out: Vec<Option<Crawled>> = dirs.iter().map(|_| None).collect();
    // One directory waits for nothing but itself. A pruning scan crawls a
    // scope its policy settles, a global one has no project directories,
    // and an offline one is refused before it asks anything. Where file
    // descriptors are scarce the crawls run one at a time, each in its
    // directory's turn, as every other part of a run does there: a crawl
    // that runs out of descriptors reads a directory it could not open as
    // one that is not there, and comes back short.
    if dirs.len() < 2
        || args.prune
        || args.sync
        || args.common.offline
        || args.common.is_global()
        || socket_patch_core::crawlers::walk_pool::fd_limit_is_tight()
    {
        return out;
    }
    report.share_lookups();
    // The client every directory's scan uses, built as the first of them
    // would build it (its advisories print here, once).
    let (client, on_proxy) = report
        .client(get_api_client_with_overrides(
            args.common.api_client_overrides(),
        ))
        .await;
    let client = &client;
    let scope = &args.common.ecosystems;
    let mut status = StatusLine::stderr(args.common.json, args.common.silent);

    // Every directory's crawl, and the purls its scan may ask about: what
    // is installed, and what only its lockfiles and vendor ledger name,
    // less what its scan leaves out before it asks (a package the
    // socket.yml policy or a selection filter excludes, and one the
    // project patches itself): nothing is asked here that the directory's
    // own scan would not ask.
    status.progress("Scanning projects", 0, dirs.len());
    let mut crawls = futures_util::stream::iter(dirs.iter().enumerate())
        .map(|(index, (dir, explicit))| async move {
            let mut common = args.common.clone();
            common.cwd = dir.clone();
            let options = common.crawler_options();
            let (packages, _, notes, npm) =
                crawl_ecosystems_with_npm(&options, scope.as_deref()).await;
            let ctx = crate::commands::context::ProjectContext::new(&common);
            let lockfile_only = lockfile_supplement(
                &ctx,
                &packages,
                scope.as_deref(),
                args.mode == Some(ScanMode::Hosted),
            )
            .await;
            let ledger =
                vendored_ledger_supplement(&ctx, &packages, &ctx.loaded().await.vendor).await;
            let user_patches = super::user_patches::inspect(&common).await;
            let asks = invocation.asks_about(dir, *explicit);
            let purls = packages
                .iter()
                .chain(&lockfile_only.packages)
                .chain(&ledger.packages)
                .map(|package| &package.purl)
                // Never prefetch an unscoped registry. A child scan can
                // still ask for a crate its own vendor ledger wires.
                .filter(|purl| {
                    notes.lockless_cargo.is_none()
                        || Ecosystem::from_purl(purl) != Some(Ecosystem::Cargo)
                })
                .filter(|purl| asks(purl))
                .filter(|purl| {
                    args.common.allow_patch_conflicts || user_patches.conflicts(purl).is_empty()
                })
                .cloned()
                .collect();
            let purls = with_pypi_equivalents(purls, &lockfile_only.purls);
            let crawled = Crawled {
                options,
                scope: scope.clone(),
                packages,
                notes,
                npm,
                user_patches: Some(user_patches),
            };
            (index, crawled, purls)
        })
        .buffer_unordered(AHEAD_AT_ONCE);
    let mut asked_by: Vec<Vec<String>> = dirs.iter().map(|_| Vec::new()).collect();
    let mut done = 0;
    while let Some((index, crawled, purls)) = crawls.next().await {
        done += 1;
        status.progress("Scanning projects", done, dirs.len());
        out[index] = Some(crawled);
        asked_by[index] = purls;
    }
    drop(crawls);

    // One question per package, however many directories hold it.
    let mut seen = HashSet::new();
    let purls: Vec<String> = asked_by
        .iter()
        .flatten()
        .filter(|purl| seen.insert(purl.as_str()))
        .cloned()
        .collect();
    let chunks = batch_chunks(
        &purls,
        effective_batch_size(args.batch_size, on_proxy),
        BATCH_BODY_BYTE_CAP,
    );
    let checking = format!(
        "Checking {} for patches",
        plural(purls.len(), "package", "packages")
    );
    let mut found: Vec<BatchPackagePatches> = Vec::new();
    let mut paid = false;
    let Some((first, rest)) = chunks.split_first() else {
        status.finish();
        return out;
    };
    // The first request goes alone: a refused token (or a service that is
    // down) is found by one request, and left to the scans to report.
    status.progress(&checking, 0, chunks.len());
    let Ok(answer) = client.search_patches_batch(first).await else {
        status.finish();
        return out;
    };
    paid |= answer.can_access_paid_patches;
    found.extend(answer.packages);
    let mut answers = futures_util::stream::iter(rest)
        .map(|chunk| client.search_patches_batch(chunk))
        .buffer_unordered(api_concurrency_for(on_proxy, rest.len().max(1)));
    let mut done = 1;
    while let Some(answer) = answers.next().await {
        done += 1;
        status.progress(&checking, done, chunks.len());
        if let Ok(answer) = answer {
            paid |= answer.can_access_paid_patches;
            found.extend(answer.packages);
        }
    }
    drop(answers);

    // The patches of each package that has any.
    found.retain(|package| !package.patches.is_empty());
    let mut reads = futures_util::stream::iter(&found)
        .map(|package| client.search_patches_by_package(&package.purl))
        .buffer_unordered(api_concurrency_for(on_proxy, found.len().max(1)));
    let mut done = 0;
    status.progress("Reading patches", done, found.len());
    while reads.next().await.is_some() {
        done += 1;
        status.progress("Reading patches", done, found.len());
    }
    drop(reads);
    status.finish();

    // What was measured about the patches each directory is likely to get
    // is asked for now too, so it is in when that directory's rows print.
    for asked in &asked_by {
        let asked: HashSet<&str> = asked.iter().map(String::as_str).collect();
        let theirs: Vec<BatchPackagePatches> = found
            .iter()
            .filter(|package| asked.contains(package.purl.as_str()))
            .cloned()
            .collect();
        report.measure_likely(client, &theirs, paid);
    }
    out
}

/// Report a usage error `scan` enforces itself (exit 2): the coded error
/// on stdout under `--json`, `Error: ...` on stderr otherwise.
fn scan_usage_error(args: &ScanArgs, code: &str, message: &str) -> i32 {
    usage_error(
        JsonCommand::Scan,
        args.common.json,
        args.common.dry_run,
        code,
        message,
    )
}

/// Print a policy file that cannot be honored (fail closed, exit 1).
fn report_policy_error(err: &socket_patch_core::policy::PolicyError, args: &ScanArgs) -> i32 {
    if args.common.json {
        emit_scan_error(
            &args.common,
            EnvelopeError::new(err.code(), err.to_string()),
        );
    } else {
        eprintln!("Error ({}): {err}", err.code());
    }
    1
}

/// A read of the checkout started beside the crawl, for an answer the run
/// needs only once the crawl is in: the reads are independent, and waiting
/// for them one after another was most of a scan's time before its first
/// progress. Dropping it (an early return) cancels the read.
struct Beside<T>(tokio::task::JoinHandle<T>);

impl<T: Send + 'static> Beside<T> {
    /// Start `read` now, or not at all where file descriptors are scarce:
    /// the crawl already uses what there is, and the caller then makes the
    /// read itself, in turn.
    fn start(read: impl std::future::Future<Output = T> + Send + 'static) -> Option<Self> {
        (!socket_patch_core::crawlers::walk_pool::fd_limit_is_tight())
            .then(|| Beside(tokio::spawn(read)))
    }

    /// The read's answer.
    async fn done(mut self) -> T {
        match (&mut self.0).await {
            Ok(answer) => answer,
            // Only a drop cancels the read, and nothing awaits a dropped
            // one: what is left is the read's own panic.
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }
}

impl<T> Drop for Beside<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// `invocation` is the policy a PATH-list parent already loaded (`None`
/// loads it here); `explicit` says whether the user named this root.
///
/// The one place a scan's exit code is settled: a run that left packages
/// unchecked (the patch API gave no answer for them) is a partial failure
/// whatever the mode it went on to run reported, so it never exits 0.
async fn run_scan(
    args: ScanArgs,
    invocation: Option<&InvocationPolicy>,
    explicit: bool,
    ahead: Option<Crawled>,
    report: &mut report::Run,
) -> i32 {
    let mut unchecked = 0usize;
    // Built by `boxed`, not by a `Box::pin` here, which would make the
    // future of a whole scan a temporary of this frame first.
    let code =
        boxed(|| scan_project(args, invocation, explicit, ahead, &mut unchecked, report)).await;
    if unchecked > 0 && code == 0 {
        1
    } else {
        code
    }
}

/// [`run_scan`]'s body. `unchecked` is set to the number of packages the
/// patch API gave no answer for (already reported; see `run_scan`).
/// `report` is the invocation's report: this directory's rows print
/// through it and its counts join the closing totals.
async fn scan_project(
    mut args: ScanArgs,
    invocation: Option<&InvocationPolicy>,
    explicit: bool,
    ahead: Option<Crawled>,
    unchecked: &mut usize,
    report: &mut report::Run,
) -> i32 {
    apply_env_toggles(&args.common);

    // Whether the user chose the mode (`--mode`, or `--sync` = agent).
    // Without it, the mode comes from the project's own state below.
    let mode_explicit = args.mode.is_some() || args.sync;
    // Resolve `--mode`/`--sync` into `args.mode` (see
    // `resolve_mode_flags`). `--sync` with another mode is a usage error
    // (exit 2); under --json it prints the coded error on stdout.
    if let Err(message) = resolve_mode_flags(&mut args) {
        // The global-install refusal is the one with its own code: it is
        // exactly `global_mode_conflict`'s message for the folded mode.
        let global = args
            .mode
            .and_then(|mode| crate::commands::global_mode_conflict(&args.common, mode))
            .is_some_and(|conflict| conflict == message);
        let code = if global {
            "global_scope_unsupported"
        } else if foreign_mode_conflict(&args).is_some_and(|conflict| conflict == message) {
            crate::commands::FOREIGN_MANIFEST_PROJECT
        } else {
            "invalid_args"
        };
        return scan_usage_error(&args, code, &message);
    }
    // A bare scan keeps the mode the project already has (#1088): only an
    // explicit `--mode` converts a vendored or agent-mode project. The
    // hosted default above is the only one this replaces (a `--prune` or
    // global scan with no mode stays report-only).
    let mode_inferred = !mode_explicit && args.mode == Some(ScanMode::Hosted);
    if mode_inferred {
        match crate::commands::mode_from_project_state(&args.common).await {
            Ok(mode) => {
                if !args.common.json && !args.common.silent {
                    if let Some(note) = crate::commands::kept_mode_note(mode) {
                        eprintln!("{note}");
                    }
                }
                args.mode = Some(mode);
            }
            Err(message) => return scan_usage_error(&args, "mode_ambiguous", &message),
        }
    }
    // Hosted and vendored mode refused a foreign manifest above; agent mode
    // (and a report-only scan) still refuses one under `--vex`: it patches
    // `--cwd`'s installed copies, the document attests the manifest's
    // project (#745).
    if let Some(message) =
        crate::commands::foreign_manifest_vex_conflict(&args.common, &args.vex, "scan")
    {
        return scan_usage_error(&args, crate::commands::FOREIGN_MANIFEST_PROJECT, &message);
    }

    // The repo's socket.yml policy, read once per invocation before any
    // write (an invalid file fails the run closed).
    let loaded;
    let invocation = match invocation {
        Some(invocation) => invocation,
        None => match load_invocation_policy(&args) {
            Ok(i) => {
                loaded = i;
                &loaded
            }
            Err(PolicyLoadError::Usage(message)) => {
                return scan_usage_error(&args, "invalid_env", &message);
            }
            Err(PolicyLoadError::Filter(message)) => {
                return scan_usage_error(
                    &args,
                    socket_patch_core::policy::filter::FILTER_INVALID,
                    &message,
                );
            }
            Err(PolicyLoadError::Policy(err)) => return report_policy_error(&err, &args),
        },
    };

    // Hosted and vendored modes rewire a project's lockfiles, so their
    // PATHs name project directories: one scan per directory.
    if matches!(args.mode, Some(ScanMode::Hosted) | Some(ScanMode::Vendored))
        && !args.paths.is_empty()
    {
        let dirs = match project_dirs(&args.common.cwd, &args.paths) {
            Ok(dirs) => dirs,
            Err((code, message)) => return scan_usage_error(&args, code, &message),
        };
        return Box::pin(run_project_dirs(
            args,
            invocation,
            mode_inferred,
            dirs,
            report,
        ))
        .await;
    }
    // A bare one names none and finds them: every project in the checkout
    // at or below `--cwd`. `--json` and `--vex` take one directory, so they
    // scan `--cwd` alone and say which projects were left.
    let mut unscanned_projects = None;
    if discovers_projects(&args, invocation) {
        // The search walks the checkout before anything else can print:
        // say so at once, or a large one opens with seconds of nothing.
        let mut finding = StatusLine::stderr(args.common.json, args.common.silent);
        finding.set("Finding projects");
        let found = crate::commands::projects_below::discovered(
            &args.common,
            &invocation.policy,
            &invocation.repo_root,
        )
        .await;
        finding.finish();
        let others: Vec<String> = found
            .dirs
            .iter()
            .filter(|(_, explicit)| !explicit)
            .map(|(dir, _)| {
                crate::commands::projects_below::shown_project_dir(&args.common.cwd, dir)
            })
            .collect();
        if !args.common.json && !args.common.silent {
            let filter_paths = invocation
                .policy
                .filter()
                .is_some_and(|filter| filter.has_skip_paths());
            for line in render::discovery_notes(found.ignored, found.truncated, filter_paths) {
                eprintln!("{line}");
            }
        }
        if !others.is_empty() {
            if args.common.json || args.vex.vex.is_some() {
                unscanned_projects = Some(others);
            } else {
                // The root of a Bazel workspace can be without a file
                // that makes `--cwd` a project, and a hosted scan has work
                // there all the same: the jars that its pinned
                // rules_jvm_external hubs fetch, a hub to name as not
                // read, or a stale entry of the block to take out.
                let mut dirs = found.dirs;
                if !dirs.iter().any(|(_, explicit)| *explicit) {
                    let hosted = args.mode == Some(ScanMode::Hosted);
                    if discovery::hub_jars(&args.common, hosted).await != Default::default() {
                        dirs.insert(0, (args.common.cwd.clone(), true));
                    }
                }
                return Box::pin(run_project_dirs(
                    args,
                    invocation,
                    mode_inferred,
                    dirs,
                    report,
                ))
                .await;
            }
        }
    }

    let mut policy = Box::new(ScanPolicy::for_root(
        invocation,
        &args.common.cwd,
        explicit,
        args.common.is_global(),
    ));
    // Agent and report-only scans patch the crawled copies in place, so a
    // copy under a nested project's `node_modules` is judged by that
    // project's root (#554). Hosted and vendored scans only rewire this
    // root's lockfiles.
    if !args.common.is_global()
        && !matches!(args.mode, Some(ScanMode::Hosted) | Some(ScanMode::Vendored))
    {
        policy.judge_nested_roots(invocation, &args.common.cwd);
    }

    // Positional PATH globs (see `ScanArgs::paths`). An unparseable glob
    // is a usage error, same exit-2 shape as the mode conflicts.
    let path_scope = match crate::path_scope::PathScope::parse(&args.paths) {
        Ok(s) => s,
        Err(message) => return scan_usage_error(&args, "path_glob_invalid", &message),
    };

    // The per-run cap on NEW patches (`--max-new-patches` > env > the
    // socket.yml `patches.maxNewPatches`). A malformed env value is a usage
    // error.
    let configured_cap = match args.rollout.carry.as_ref() {
        Some(carry) => carry.lock().configured,
        None => match args
            .rollout
            .resolve_from_env(invocation.policy.max_new_patches())
        {
            Ok(max) => max,
            Err(message) => return scan_usage_error(&args, "invalid_env", &message),
        },
    };
    let mut stage =
        rollout::Stage::new(configured_cap, args.rollout.carry.clone(), &args.common.cwd);

    // Strict airgap (CLI_CONTRACT.md `--offline`): scan's patch discovery
    // is remote data, so refuse before the crawl and before the API client
    // is built (org auto-resolve is itself a network call).
    if args.common.offline {
        let err = "scan requires network access to query the patch API and cannot run with \
                   --offline/SOCKET_OFFLINE (strict airgap)";
        if args.common.json {
            emit_scan_error(&args.common, EnvelopeError::new("offline_unsupported", err));
        } else {
            eprintln!("Error: {err}");
        }
        return 1;
    }

    // `--sync` is sugar for `--mode agent --prune`.
    let apply = args.mode == Some(ScanMode::Agent);
    let vendor = args.mode == Some(ScanMode::Vendored);
    let hosted = args.mode == Some(ScanMode::Hosted);
    // `patches.enabled: false` writes nothing, the GC included.
    let prune = (args.prune || args.sync) && policy.writes_allowed();

    // Hosted mode sweeps no `.socket/` state: say so once up front on the
    // human path. The `--json` path carries it in `warnings[]`.
    if hosted && prune && !args.common.json && !args.common.silent {
        eprintln!("Warning: {REDIRECT_PRUNE_IGNORED_DETAIL}");
    }

    // Resolved up-front (rather than at the GC site) because the embedded
    // `--vex` side-effect reads the manifest at several terminal returns,
    // including the early "no packages" exit before the GC block.
    let manifest_path = args.common.resolved_manifest_path();
    // The stores, lock set and wiring discovery this run reads before it
    // writes anything, each loaded at most once (see `ProjectContext`).
    let ctx = crate::commands::context::ProjectContext::new(&args.common);
    let socket_dir = args.common.socket_dir();

    let overrides = args.common.api_client_overrides();
    // One client per invocation: the project directories of a run share
    // its connection (and its org lookup).
    let (mut api_client, mut use_public_proxy) = report
        .client(get_api_client_with_overrides(overrides.clone()))
        .await;
    // Sized for the endpoint the run starts on. A mid-run downgrade to the
    // proxy keeps these chunk boundaries: every chunk is within the proxy's
    // body cap by construction (`BATCH_BODY_BYTE_CAP`).
    let batch_size = effective_batch_size(args.batch_size, use_public_proxy);
    let telemetry_auth = TelemetryAuth::for_client(&api_client);
    // Whether scan downgraded to the public proxy mid-run after a 401/403
    // (reported in the `patch_scanned` telemetry event).
    let mut fallback_to_proxy = false;

    let crawler_options = args.common.crawler_options();

    let scan_target = if args.common.is_global() {
        "global packages"
    } else {
        "packages"
    };

    // `--silent` is "errors only" (CLI_CONTRACT.md): progress, summary,
    // table and per-patch listing are suppressed; errors and the JSON
    // envelope are unaffected.
    let human = !args.common.json && !args.common.silent;
    let mut status = StatusLine::stderr(args.common.json, args.common.silent);
    status.set(format!("Scanning {scan_target}"));

    // Which ecosystems to crawl (see `crawl_scope`).
    let crawl_scope = crawl_scope(prune, args.common.ecosystems.as_deref());

    // Crawl packages. Vendored mode keeps the npm half for its engine to
    // reuse; hosted mode keeps it only for an embedded `--vex` (skipped
    // under `--dry-run`). No other run pays for copying the snapshot.
    // A path-scoped (agent or mode-less) run keeps it to resolve every
    // installed copy for the scope filter below.
    let keep_npm = vendor
        || (hosted && args.vex.vex.is_some() && !args.common.dry_run)
        || !path_scope.is_empty();
    // Either way the crawl hands back the `node_modules` roots it walked:
    // the socket.yml filters below judge a nested project's copies by
    // them, and finding them is most of the crawl of a large checkout.
    let crawl = async {
        if keep_npm {
            let (packages, _, skipped, npm) =
                crawl_ecosystems_with_npm(&crawler_options, crawl_scope).await;
            let roots = npm.as_ref().map(|npm| npm.roots().to_vec());
            (packages, skipped, npm, roots)
        } else {
            let (packages, _, skipped, roots) =
                crawl_ecosystems_with_npm_roots(&crawler_options, crawl_scope).await;
            (packages, skipped, None, roots)
        }
    };
    // The project's own patches (the consent gate below) are read beside
    // the crawl ([`Beside`]), and collected where they were always used;
    // a run over several project directories read them ahead, with this
    // directory's crawl.
    let mut ahead = ahead;
    let mut patches_read_ahead = ahead
        .as_mut()
        .and_then(|crawled| crawled.user_patches.take());
    let mut project_patches = if patches_read_ahead.is_some() {
        None
    } else {
        Beside::start({
            let common = args.common.clone();
            async move { super::user_patches::inspect(&common).await }
        })
    };
    // A run over several project directories crawled this one ahead of
    // its turn (`ahead`): that crawl stands in for this one when it was
    // made the same way.
    let (mut all_crawled, notes, npm_crawl, npm_roots) =
        match ahead.filter(|crawled| crawled.is_for(&crawler_options, crawl_scope)) {
            Some(crawled) => {
                let roots = crawled.npm.as_ref().map(|npm| npm.roots().to_vec());
                (
                    crawled.packages,
                    crawled.notes,
                    crawled.npm.filter(|_| keep_npm),
                    roots,
                )
            }
            None => crawl.await,
        };

    // Agent mode patches installed copies in place, and its apply step
    // leaves alone a gem copy Bundler never loads for the project: another
    // project's gem in a `gem env` home, under an explicit or deployment
    // `path` (#2313), and a registry copy of a gem the lock takes from a
    // `GIT` or `PATH` section (#2560). A gem with no other copy is not
    // installed for this project: it leaves the crawl here, so one a `GEM`
    // section of the lock lists is found again below as lockfile-only,
    // like a gem with no copy at all, and any other is no candidate, like
    // a gem installed nowhere. The purls are kept for
    // the prune universe: the copies are on disk, and a record an earlier
    // release wrote for one must stay until `rollback` restores it.
    let unloaded_gems = if apply {
        // Boxed, so this frame, which stays on the stack for the whole
        // scan, holds a pointer and not the future (see `boxed`).
        let unloaded = boxed(|| {
            crate::ecosystem_dispatch::gems_apply_never_writes(
                all_crawled
                    .iter()
                    .map(|pkg| (pkg.purl.clone(), pkg.path.clone())),
                &crawler_options,
            )
        })
        .await;
        all_crawled.retain(|pkg| !unloaded.contains(&pkg.purl));
        unloaded
    } else {
        HashSet::new()
    };

    // A Cargo project with no `Cargo.lock`: the crawl reported every crate
    // in cargo's shared registry cache, and nothing says which of them the
    // project builds. Hosted and vendored mode wire a version into the
    // project, so a crate another project left there would move this
    // project's build to that release, or wire a crate it never builds
    // (#2577). They leave the crawl here, as if the cache were empty, and
    // one warning says so. The purls stay in the prune universe: the copies
    // are on disk, and an agent record for one must outlive this run.
    let lockless_why = notes
        .lockless_cargo
        .filter(|_| (hosted || vendor) && args.common.ecosystem_selected(Ecosystem::Cargo));
    let mut omitted_cargo = Vec::new();
    if lockless_why.is_some() {
        all_crawled.retain(|pkg| {
            if Ecosystem::from_purl(&pkg.purl) == Some(Ecosystem::Cargo) {
                omitted_cargo.push(pkg.purl.clone());
                false
            } else {
                true
            }
        });
    }

    // Lockfile supplement: dependencies the project's lockfile resolves
    // that have NO installed copy (fresh clone, partial install). They join
    // discovery and are flagged "not yet installed". Scoped to the crawled
    // ecosystems.
    let mut lockfile_only = lockfile_supplement(
        &ctx,
        &all_crawled,
        crawl_scope,
        args.mode == Some(ScanMode::Hosted),
    )
    .await;
    // Counted once: #604 adds the API's spellings of lockfile-only PyPI pins
    // to `lockfile_only.purls` after the batch query.
    let lockfile_only_count = lockfile_only.purls.len();
    let first_supplement = all_crawled.len();
    all_crawled.extend(lockfile_only.packages);
    // The vendor ledger, loaded ONCE for the supplement, the key set below,
    // and update detection. Failure policies differ on purpose: the
    // supplement falls back to the committed artifacts (fail-closed for the
    // prune), the key set degrades to empty (fail-open).
    let vendor_state = &ctx.loaded().await.vendor;
    let ledger_supplement = vendored_ledger_supplement(&ctx, &all_crawled, vendor_state).await;
    let cached_crates = omitted_cargo.len();
    for pkg in ledger_supplement.packages {
        // With no lock the ledger alone cannot establish that Cargo uses
        // this crate. Keep an unwired entry for cleanup, without selecting
        // it for an API lookup or a new [patch] entry.
        if lockless_why.is_some()
            && Ecosystem::from_purl(&pkg.purl) == Some(Ecosystem::Cargo)
            && !socket_patch_core::vendor::cargo::socket_wiring_present(
                &args.common.cwd,
                &pkg.name,
                &pkg.version,
            )
            .await
        {
            omitted_cargo.push(pkg.purl);
        } else {
            all_crawled.push(pkg);
        }
    }
    // Unsupported layouts and malformed binary Bun locks, kept on empty
    // scans too: an unreadable graph is not evidence of no dependencies.
    let mut layout_refusals = unsupported_layout_warnings(&lockfile_only.unsupported);
    if let Some(others) = &unscanned_projects {
        let detail = render::unscanned_projects_detail(others, args.common.json);
        if !args.common.json && !args.common.silent {
            status.println(format!("Warning: {detail}"));
        }
        layout_refusals.push((render::PROJECTS_NOT_SCANNED.to_string(), detail));
    }
    if let Some(why) = lockless_why {
        layout_refusals.push((
            render::CARGO_NO_LOCKFILE.to_string(),
            render::cargo_no_lockfile_detail(
                why,
                cached_crates,
                omitted_cargo.len() - cached_crates,
            ),
        ));
    }
    // Where the warnings of the search for project directories below go
    // once it is in (before the package count is judged, below): the
    // run-level warnings keep the order they always had.
    let projects_left_at = layout_refusals.len();
    // A token whose org could not be resolved put the whole run on the
    // public proxy (the client already warned on stderr): `--json`
    // consumers get it on the same run-level `warnings[]` channel.
    if args.common.json {
        if let Some(reason) = api_client.org_unresolved() {
            layout_refusals.push((
                crate::commands::vex_sources::NOTE_API_AUTH_FALLBACK.to_string(),
                reason.to_string(),
            ));
        }
    }
    // A committed `.bundle/config` whose BUNDLE_PATH resolves outside the
    // project, refused by the crawler's containment guard: surface it on
    // the same run-level channel as the layout refusals.
    if let Some(value) = notes.skipped_bundle_config_path {
        if args.common.ecosystem_selected(Ecosystem::Gem) {
            let (code, detail) = config_path_ignored_warning(&value);
            layout_refusals.push((code.to_string(), detail));
        }
    }
    // A Bundler plugin registration v4's `setup` left in this checkout,
    // pointing at a plugin dir the v5 migration deleted (#1295).
    if args.common.ecosystem_selected(Ecosystem::Gem)
        && !args.common.global
        && args.common.global_prefix.is_none()
    {
        if let Some((code, detail)) = stale_plugin_registration_warning(&args.common.cwd).await {
            layout_refusals.push((code.to_string(), detail));
        }
    }
    // Supplements have placeholder paths. Only path globs and nested
    // project policy need to distinguish them from installed copies.
    let supplement_purls = if !path_scope.is_empty() || policy.judges_nested_roots() {
        all_crawled[first_supplement..]
            .iter()
            .map(|pkg| pkg.purl.clone())
            .collect()
    } else {
        HashSet::new()
    };
    // Ledger entries whose dependency left the lock: not discovered (see
    // `vendored_ledger_supplement`). A pruning run reverts them in its GC;
    // every other run says how to.
    let unwired_vendored: Vec<String> = ledger_supplement
        .unwired
        .into_iter()
        .filter(|purl| args.common.purl_ecosystem_selected(purl))
        .collect();
    let prune_reverts_unwired = prune && !hosted;
    if !unwired_vendored.is_empty() && !prune_reverts_unwired {
        layout_refusals.push((
            "vendor_ledger_entry_unwired".to_string(),
            render::unwired_vendored_detail(&unwired_vendored),
        ));
    }

    // Every PURL the crawl found, captured BEFORE the `--ecosystems` /
    // `--package` / PATH filters: prune must judge manifest entries against
    // the full installed set, or `scan --ecosystems npm --prune` would
    // delete every other ecosystem's entries. Lockfile-only purls are
    // included so a wiped node_modules does not prune them, and so are the
    // gems an agent run and the cached crates a lockless Cargo project left
    // out of the crawl above.
    //
    // So is every release the project's lockfiles resolve: the set the
    // calm skip of `apply` and the stale rule go by
    // (`ProjectContext::lock_resolved`), so a record `apply` skips as
    // lockfile-only is never one this run prunes or calls stale. The
    // supplement above already put the ones with no installed copy in
    // `all_crawled`, except a copy a dependency bundles: it has no place
    // there (no rewire reaches it, so no run asks about one that is not
    // installed), and the npm lock names it all the same. A global scan
    // reads no project lock, and no crawl judges a lock entry of an
    // ecosystem it skipped.
    let lock_resolved: Vec<String> = if args.common.is_global() {
        Vec::new()
    } else {
        let in_crawl_scope = |purl: &str| {
            crawl_scope.is_none_or(|only| {
                Ecosystem::from_purl(purl)
                    .is_some_and(|eco| only.iter().any(|name| name == eco.cli_name()))
            })
        };
        boxed(|| ctx.lock_resolved())
            .await
            .into_iter()
            .map(PurlKey::into_string)
            .filter(|purl| in_crawl_scope(purl))
            .collect()
    };
    let scanned_purls: HashSet<String> = all_crawled
        .iter()
        .map(|p| p.purl.clone())
        .chain(unloaded_gems)
        .chain(omitted_cargo)
        .chain(lock_resolved)
        .collect();

    // Vendor-ledger purl keys, shared by the prune exemption (a vendored
    // package's normal state is absent from the crawl) and the
    // vendored-skip in the apply path. A corrupt ledger yields the empty set.
    let vendored_purls: HashSet<PurlKey> = vendor_state
        .as_ref()
        .map(VendorState::purl_keys)
        .unwrap_or_default();
    // The ledger owns and records the PROJECT's copies only: a global
    // scan's agent leg patches the global copy even when the cwd project
    // vendors the same purl (see `project_state_in_scope`), unless that
    // copy is the project's own NuGet install (#489).
    let project_state = crate::commands::project_state_in_scope(&args.common);
    let vendor_owned_purls: HashSet<PurlKey> =
        crate::commands::vendor_owned_keys(&args.common, &vendored_purls).await;

    // Read existing manifest once for update detection.
    let existing_manifest = ctx.ledgers().await.manifest;
    // Records for a version of a package the project no longer uses. A
    // pruning run removes them in its GC; every other run names them and
    // the command that does (hosted mode runs no GC, whatever it was told).
    let stale_records = match existing_manifest {
        Some(manifest) if !prune || hosted => {
            boxed(|| {
                gc::stale_records(
                    &args.common,
                    manifest,
                    &socket_dir,
                    &scanned_purls,
                    &vendored_purls,
                )
            })
            .await
        }
        _ => Vec::new(),
    };
    // A manifest that exists but cannot be loaded (rule shared by every
    // command: `manifest_invalid` / `manifest_unreadable`). Agent mode
    // reads and rewrites it (its dry run previews against it), so it fails
    // closed before any query, in both outputs; every other mode only
    // reads it for update detection and the GC, so it warns and goes on
    // without it (never silently as "no manifest").
    if let Err(e) = &ctx.loaded().await.manifest {
        let err = crate::json_envelope::manifest_load_error(&manifest_path, e);
        if apply {
            status.finish();
            track_patch_scan_failed(
                &err.code,
                &err.message,
                false,
                ScanMode::Agent.cli_name(),
                &telemetry_auth,
            )
            .await;
            if args.common.json {
                emit_scan_error(&args.common, err);
            } else {
                eprintln!("Error: {}", err.message);
            }
            return 1;
        }
        layout_refusals.push((err.code, err.message));
    }
    // Hosted mode records its patches ONLY in the lockfiles (v5 keeps no
    // hosted ledger) and vendored mode ONLY in its ledger, so the hosted
    // pins and the vendor ledger's purl→uuid records are folded into update
    // detection (otherwise their `updates[]` would stay empty). The same
    // merged view is the policy's recorded state (the retained set).
    let hosted_pin_list: Vec<socket_patch_core::patch::redirect::upstream::HostedPin> =
        if args.common.is_global() {
            Vec::new()
        } else {
            socket_patch_core::patch::redirect::upstream::HostedPin::all(ctx.discovery().await)
        };
    // Lockless cargo/nuget pins are never refs, so `HostedPin::all` drops
    // them; the rollout's recorded view still counts them (otherwise a
    // re-scan reads the pin it wrote as NEW and spends a cap slot).
    let hosted_unlocked_pins = if args.common.is_global() {
        Vec::new()
    } else {
        ctx.discovery().await.unlocked_pins.clone()
    };
    // The same discovery, handed to the hosted redirect's attribution gate
    // (nothing below writes before it; see `rollout::Gate::prior`).
    let prior_discovery = if args.common.is_global() {
        None
    } else {
        let (discovery, read_set) = ctx.recorded_discovery().await;
        Some(rollout::Prior {
            discovery,
            read_set: read_set.as_ref(),
        })
    };
    // Telemetry: the mode this run was asked for, and the modes the
    // project is already wired for (it may hold more than one mid-migration).
    let requested_mode = args.mode.map_or("report", ScanMode::cli_name);
    let project_modes: Vec<&str> = [
        (
            !hosted_pin_list.is_empty() || !hosted_unlocked_pins.is_empty(),
            "hosted",
        ),
        (!vendored_purls.is_empty(), "vendored"),
        (
            existing_manifest.is_some_and(|m| !m.patches.is_empty()),
            "agent",
        ),
    ]
    .into_iter()
    .filter_map(|(present, mode)| present.then_some(mode))
    .collect();
    let hosted_state = (!args.common.is_global())
        .then(|| crate::commands::hosted_state_from_pins(&hosted_pin_list));
    let redirect_state = hosted_state.as_ref();
    // The recorded view also counts the pins discovery withheld over an
    // unpatched copy beside them (`HostedPin::recorded`): still this
    // project's patch, so a capped re-scan reads ALREADY and rewires the
    // copy instead of deferring it as NEW (#1195).
    let mut hosted_pins: Vec<(String, String)> = if args.common.is_global() {
        Vec::new()
    } else {
        socket_patch_core::patch::redirect::upstream::HostedPin::recorded(ctx.discovery().await)
            .into_iter()
            .map(|pin| (pin.purl, pin.uuid))
            .collect()
    };
    // A gem pinned only in the Gemfile (a CHECKSUMS-less lock the hosted
    // rewriter leaves for the next unfrozen `bundle install`) has no lock
    // ref yet; it is recorded all the same, or a capped re-scan reads the
    // pin it wrote as NEW forever (#1224).
    if !args.common.is_global() {
        let view = socket_patch_core::vendor::lock_inventory::ProjectView::Disk(&args.common.cwd);
        for pin in socket_patch_core::vex::discover::gem_manifest_source_pins(&view).await {
            if !hosted_pins.contains(&pin) {
                hosted_pins.push(pin);
            }
        }
    }
    let update_manifest = merge_ledger_records_for_updates(
        existing_manifest,
        vendor_state.as_ref().ok().filter(|_| project_state),
        &hosted_pins,
    );
    policy.set_recorded(update_manifest.as_deref());

    let package_specs: Vec<&String> = args
        .packages
        .iter()
        .filter(|s| !s.trim().is_empty())
        .collect();
    let mut filtered_crawled: Vec<_> = all_crawled
        .into_iter()
        .filter(|pkg| {
            args.common.purl_ecosystem_selected(&pkg.purl)
                && (package_specs.is_empty()
                    || package_specs
                        .iter()
                        .any(|spec| package_spec_matches(spec, &pkg.purl)))
        })
        .collect();

    // PATH scoping, strictly AFTER the `scanned_purls` capture. A purl is
    // in scope when ANY genuinely-crawled copy of it sits under a matching
    // path. The crawl keeps one record per purl (for npm, the first copy
    // the walk meets: a pnpm workspace's root `.pnpm` store entry, not the
    // member's link to it), so a purl whose record misses is resolved to
    // every installed copy the way `rollback`'s path targets are.
    if !path_scope.is_empty() {
        let excluded_supplements = filtered_crawled
            .iter()
            .filter(|pkg| supplement_purls.contains(&pkg.purl))
            .count();
        if excluded_supplements > 0 {
            layout_refusals.push((
                "path_scope_excluded_supplements".to_string(),
                format!(
                    "{} no installed path and {} excluded from the path-scoped scan",
                    if excluded_supplements == 1 {
                        "1 lockfile-only/vendor-ledger package has".to_string()
                    } else {
                        format!("{excluded_supplements} lockfile-only/vendor-ledger packages have")
                    },
                    if excluded_supplements == 1 {
                        "was"
                    } else {
                        "were"
                    },
                ),
            ));
        }
        let scope = path_scope.bind(&args.common.cwd);
        let mut in_scope: HashSet<String> = filtered_crawled
            .iter()
            .filter(|pkg| !supplement_purls.contains(&pkg.purl))
            .filter(|pkg| scope.matches(&pkg.path))
            .map(|pkg| pkg.purl.clone())
            .collect();
        let mut unresolved: Vec<String> = filtered_crawled
            .iter()
            .filter(|pkg| !supplement_purls.contains(&pkg.purl) && !in_scope.contains(&pkg.purl))
            .map(|pkg| pkg.purl.clone())
            .collect();
        unresolved.sort();
        unresolved.dedup();
        if !unresolved.is_empty() {
            let partitioned = partition_purls(&unresolved, args.common.ecosystems.as_deref());
            let copies = find_package_paths_for_path_scope(
                &partitioned,
                &crawler_options,
                true,
                npm_crawl.as_ref(),
            )
            .await;
            in_scope.extend(
                copies
                    .into_iter()
                    .filter(|(_, paths)| paths.iter().any(|p| scope.matches(p)))
                    .map(|(purl, _)| purl),
            );
        }
        filtered_crawled.retain(|pkg| in_scope.contains(&pkg.purl));
    }

    // The socket.yml root/ecosystem/package filters, after the flags
    // (which only narrow further) and after the prune-universe capture.
    if policy.judges_nested_roots() && args.common.ecosystem_selected(Ecosystem::Npm) {
        // The roots the crawl just walked, or (a crawl that left npm out)
        // a walk for them.
        let nm_roots = match npm_roots {
            Some(roots) => roots,
            None => socket_patch_core::crawlers::NpmCrawler::for_options(&crawler_options)
                .get_node_modules_paths(&crawler_options)
                .await
                .unwrap_or_default(),
        };
        policy
            .locate_nested_copies(&nm_roots, &filtered_crawled)
            .await;
    }
    let mut filtered_crawled = policy.admit_crawled_copies(filtered_crawled, &supplement_purls);
    drop(supplement_purls);
    // Keep the full crawl above for GC: a protected package is still installed.
    // Protect before querying/selecting, in every mode and in dry-run previews.
    let user_patches = match (patches_read_ahead.take(), project_patches.take()) {
        (Some(read), _) => read,
        (None, Some(started)) => started.done().await,
        (None, None) => super::user_patches::inspect(&args.common).await,
    };
    let mut user_patch_withheld = 0usize;
    // Of those, the ones held back only because a project file could not
    // be read: a broken file, not a patch the project declares.
    let mut user_patch_unreadable = 0usize;
    let mut user_patch_skips = Vec::new();
    // The same packages for the human notice: one block, not a line each.
    let mut project_patched: Vec<render::Protected> = Vec::new();
    filtered_crawled.retain(|package| {
        let sources = user_patches.conflicts(&package.purl);
        if sources.is_empty() {
            return true;
        }
        let unreadable = user_patches.unreadable_only(&package.purl);
        let detail = super::user_patches::detail(
            &package.purl,
            &sources,
            args.common.allow_patch_conflicts,
            unreadable,
        );
        project_patched.push(render::Protected {
            purl: package.purl.clone(),
            sources,
            unreadable,
        });
        if !args.common.allow_patch_conflicts {
            user_patch_withheld += 1;
            user_patch_unreadable += usize::from(unreadable);
            if !user_patch_skips
                .iter()
                .any(|event: &PatchEvent| event.purl.as_deref() == Some(package.purl.as_str()))
            {
                user_patch_skips.push(
                    PatchEvent::new(PatchAction::Skipped, &package.purl)
                        .with_reason(super::user_patches::CONFLICT, &detail),
                );
            }
        }
        layout_refusals.push((
            if args.common.allow_patch_conflicts {
                super::user_patches::ALLOWED
            } else {
                super::user_patches::CONFLICT
            }
            .into(),
            detail,
        ));
        args.common.allow_patch_conflicts
    });
    // The index reports its sources under the absolute project root.
    let project_patch_notice = render::project_patch_notice(
        &project_patched,
        args.common.allow_patch_conflicts,
        args.common.verbose,
        &std::path::absolute(&args.common.cwd).unwrap_or_else(|_| args.common.cwd.clone()),
    );

    // Agent mode patches the installed jar where it lies. A version whose
    // directory in the Maven local repository holds only its pom was never
    // downloaded (Maven reads the pom of every version it weighs, and
    // fetches the jar of the one it selects): there is nothing to patch,
    // and it must not end the run as a targeted patch that matched no
    // installed package.
    if apply {
        filtered_crawled =
            socket_patch_core::crawlers::MavenCrawler::with_an_artifact(filtered_crawled).await;
    }

    // Gradle discovery notes (m2 gating, the user home) ride the run-level
    // warnings; the lock set only annotates `packages[]` below.
    let gradle = gradle_scan(
        &args.common,
        &filtered_crawled,
        &scanned_purls,
        update_manifest.as_deref(),
    )
    .await;
    layout_refusals.extend(gradle.notes.iter().cloned());

    // A bare agent-mode scan patches the copies the crawl found, so it
    // covers the one project at `--cwd`, and names the project directories
    // below whose packages that crawl did not read (#2125): without it the
    // run reads as empty, or as a success for the checkout. PATHs scope
    // the run to what the user named, and a run for one directory of
    // several (`carry`) leaves the rest to its parent.
    //
    // Finding them walks the whole checkout, which used to be most of the
    // wait before a scan's first progress. Nothing before the patch lookup
    // needs the answer unless the crawl came back empty, so the walk runs
    // during the lookup, whose wait is the network's, and its warnings
    // take their old place among the run's (`projects_left_at`).
    let searches_below = apply && args.paths.is_empty() && args.rollout.carry.is_none();
    let search_below = |common: GlobalArgs, policy, repo_root: PathBuf| async move {
        crate::commands::projects_below::not_crawled(&common, &policy, &repo_root).await
    };
    let projects_left_warnings = |left: &crate::commands::projects_below::NotCrawled| {
        use crate::commands::projects_below;
        let mut warnings = Vec::new();
        if let Some(first) = left.dirs.first() {
            let shown: Vec<String> = left
                .dirs
                .iter()
                .map(|dir| projects_below::shown_project_dir(&args.common.cwd, dir))
                .collect();
            // The run for a directory is asked as this one was: only an
            // explicit `--mode` converts a project (#1088).
            let scan = if args.sync {
                "scan --sync"
            } else if mode_explicit {
                "scan --mode agent"
            } else {
                "scan"
            };
            let command = projects_below::project_command(first, &args.common, scan);
            let detail = render::unscanned_agent_projects_detail(&shown, &command);
            warnings.push((render::PROJECTS_NOT_SCANNED.to_string(), detail));
        }
        if left.truncated {
            warnings.push((
                projects_below::PROJECTS_BELOW_NOT_SEARCHED.to_string(),
                projects_below::NOT_CRAWLED_TRUNCATED.to_string(),
            ));
        }
        warnings
    };

    let package_count = filtered_crawled.len();
    // The stale entries of a Bazel workspace's block that this run may
    // take out: the policy holds them as it holds the run's packages.
    let stale_hub_pins: Vec<_> = lockfile_only
        .stale_hub_pins
        .iter()
        .filter(|pin| policy.admits_restore(&pin.purl))
        .cloned()
        .collect();

    if package_count == 0 {
        // An empty crawl is where the projects below matter most: they
        // are why nothing was found.
        let mut projects_left = false;
        if searches_below {
            let left = search_below(
                args.common.clone(),
                invocation.policy.clone(),
                invocation.repo_root.clone(),
            )
            .await;
            projects_left = !left.dirs.is_empty();
            layout_refusals.splice(
                projects_left_at..projects_left_at,
                projects_left_warnings(&left),
            );
        }
        // The prune is skipped on an empty crawl, so no record is dropped
        // here. A recorded PyPI patch can still be on disk in a copy this
        // scan no longer reaches, and its warning is what names the
        // `rollback` that restores it.
        if prune && !hosted {
            layout_refusals.extend(
                gc::kept_pypi_patch_warnings(&args.common, &manifest_path, &socket_dir)
                    .await
                    .into_iter()
                    .map(|(code, detail)| (code.to_string(), detail)),
            );
            // The vendored half runs below only for ledger entries the
            // lock no longer wires, and a lost or unreadable ledger names
            // none: what that half could not reconcile is said here.
            if unwired_vendored.is_empty() {
                layout_refusals.extend(
                    gc::unreconciled_vendor_warnings(&args.common, &manifest_path)
                        .await
                        .into_iter()
                        .map(|(code, detail)| (code.to_string(), detail)),
                );
            }
        }
        status.finish();
        // Bazel stops at an entry of the block whose jar no hub fetches
        // any more, whatever the project holds: such an entry is taken
        // out here too (`withdrawn::sweep`, which asks nothing for it).
        let stale_sweep = if hosted && policy.writes_allowed() {
            Some(withdrawn::sweep(&args.common, &api_client, &[], &stale_hub_pins, &[]).await)
        } else {
            None
        };
        let telemetry = (false, requested_mode, &telemetry_auth);
        let stopped =
            stop_half_restored(&args.common, stale_sweep, (0, 0), &path_scope, telemetry).await;
        let stale_sweep = match stopped {
            Ok(sweep) => sweep,
            Err(code) => return code,
        };
        if human {
            print_layout_refusals(&layout_refusals, &project_patch_notice, args.common.silent);
            policy.print_warnings(args.common.silent);
            // Hosted mode already printed its own prune-ignored warning.
            if prune && !hosted && unwired_vendored.is_empty() {
                let detail = if lockless_why.is_some() {
                    render::PRUNE_SKIPPED_CARGO
                } else {
                    render::PRUNE_SKIPPED_EMPTY
                };
                eprintln!("{detail}");
            }
        }
        // The manifest half of the GC is skipped on an empty crawl, but
        // reverting vendored entries the lock no longer wires asks the
        // lockfile, not the crawl: run that half alone, or a project whose
        // last vendored dependency was removed could never reconcile.
        let unwired_gc = if prune_reverts_unwired && !unwired_vendored.is_empty() {
            Some(gc::run_vendor_only_gc(&args.common, &manifest_path, &socket_dir).await)
        } else if (hosted || prune) && policy.writes_allowed() {
            // What is left of a pnpm registry route that no lockfile uses
            // any more is judged by the lockfiles too. A hosted scan takes
            // it out on every run; with nothing crawled its rewrite never
            // runs, so this pass does.
            gc::run_registry_only_gc(&args.common, &socket_dir, hosted).await
        } else {
            None
        };
        if human {
            if let Some(gc) = &unwired_gc {
                gc::print_human_gc(gc, args.common.dry_run);
            }
        }
        // Telemetry: empty-scan still counts as a successful scan.
        track_patch_scanned(
            ScanReport {
                packages_by_ecosystem: &BTreeMap::new(),
                patches_by_ecosystem: &BTreeMap::new(),
                free_patches: 0,
                paid_patches: 0,
                can_access_paid: false,
                fallback_to_proxy: false,
                mode: requested_mode,
                project_modes: &project_modes,
                dry_run: args.common.dry_run,
            },
            &telemetry_auth,
        )
        .await;
        if args.common.json {
            // GC is intentionally skipped when the crawl finds nothing:
            // pruning every manifest entry is too destructive (`repair`
            // does full cleanup explicitly).
            let mut env = scan_envelope(&args.common);
            env.set_extra("scannedPackages", serde_json::json!(0));
            env.set_extra("lockfileOnlyPackages", serde_json::json!(0));
            env.set_extra("canAccessPaidPatches", serde_json::json!(false));
            env.set_extra("packages", serde_json::json!([]));
            env.set_extra("updates", serde_json::json!([]));
            env.set_extra("paths", serde_json::json!(path_scope.raw()));
            env.set_extra("rollout", stage.json());
            // Layout refusals ride `warnings` so a consumer can tell an
            // unscannable project from an empty one.
            env.warnings.extend(layout_warnings(&layout_refusals));
            for skip in &user_patch_skips {
                env.record(skip.clone());
            }
            // A hosted run reports the registry entries it took out as
            // the >=1-package path does: an event each, and under
            // `--prune` the `gc` count (it sweeps no `.socket/` state).
            match &unwired_gc {
                Some(gc) if hosted => {
                    hosted::record_registry_cleanup(
                        &mut env,
                        gc.registry_entries(),
                        prune && gc.swept_registry(),
                        args.common.dry_run,
                    );
                    env.warnings.extend(gc.run_warnings());
                }
                Some(gc) => gc.record_into(&mut env, args.common.dry_run),
                None => {}
            }
            policy.fold_into_envelope(&mut env);
            // Hosted mode: the same `redirect` block as the ≥1-package
            // path (nothing rewritten but what the registry cleanup took
            // entries out of).
            if hosted {
                if prune {
                    env.warnings.push(hosted::prune_ignored_warning());
                }
                if let Some(sweep) = stale_sweep {
                    sweep.record_into(&mut env);
                }
                let rewritten = unwired_gc
                    .as_ref()
                    .map(gc::GcSummary::registry_files)
                    .unwrap_or_default();
                env.set_extra("redirect", hosted::redirect_block(rewritten));
            } else if !vendor {
                // `redirectState` rides the empty-discovery envelope too
                // (same rule as the ≥1-package path). `wiringLive` is empty
                // by construction: this run covered zero packages.
                let redirect_state =
                    (!args.common.is_global()).then_some(crate::commands::hosted_state_from_pins(
                        &socket_patch_core::patch::redirect::upstream::HostedPin::all(
                            ctx.discovery().await,
                        ),
                    ));
                if let Some(state) = redirect_state_json(redirect_state.as_ref(), &[]) {
                    env.set_extra("redirectState", state);
                }
            }
            let code = embed_vex_into_json(
                &args.common,
                &args.vex,
                &api_client,
                &manifest_path,
                0,
                &mut env,
                hosted,
            )
            .await;
            emit_scan(&env);
            return code;
        } else if !args.common.silent {
            // A damaged Cargo.lock is itself a marker. Also check the
            // manifests for an empty npm or Python install beside it.
            let cargo_left_out = lockless_why.is_some()
                && crate::commands::projects_below::lock_markers(&args.common.cwd)
                    .iter()
                    .all(|name| name == "Cargo.lock")
                && crate::commands::projects_below::manifest_markers(&args.common.cwd)
                    .all(|name| name == "Cargo.toml");
            // A project the policy skipped as a whole is not an empty one,
            // and neither is one whose every package the consent gate held.
            if user_patch_withheld > 0 {
                for line in render::user_patch_withheld_lines(
                    user_patch_withheld - user_patch_unreadable,
                    user_patch_unreadable,
                ) {
                    println!("{line}");
                }
            } else if !lockfile_only.unsupported.is_empty() || projects_left || cargo_left_out {
                // A lockfile or layout that could not be read, project
                // directories below that this run left, or a Cargo project
                // with no lock, is why nothing was found (its warning is on
                // stderr): an install is not the fix.
                println!(
                    "{}",
                    render::no_packages_unreadable(
                        lockfile_only.unsupported.len()
                            + usize::from(projects_left)
                            + usize::from(cargo_left_out)
                    )
                );
            } else if !policy.root_excluded() {
                // Nothing was crawled at all, yet the Python on PATH holds
                // packages the project does not declare: say that they
                // were left out, not that nothing is installed.
                let undeclared = if scanned_purls.iter().all(|purl| {
                    lockless_why.is_some() && Ecosystem::from_purl(purl) == Some(Ecosystem::Cargo)
                }) && args.paths.is_empty()
                    && !args.common.is_global()
                    && args.common.ecosystem_selected(Ecosystem::Pypi)
                {
                    socket_patch_core::crawlers::PythonCrawler::new()
                        .undeclared_installed(&crawler_options)
                        .await
                } else {
                    0
                };
                if undeclared > 0 {
                    println!("{}", render::no_declared_python_packages(undeclared));
                } else {
                    println!(
                        "{}",
                        render::no_packages_message(
                            args.common.is_global(),
                            args.common.ecosystems.as_deref(),
                            &args.paths,
                        )
                    );
                }
            }
            policy.print_human(args.common.silent, args.common.verbose);
        }
        return embed_vex_human(
            &args.common,
            &args.vex,
            &api_client,
            &manifest_path,
            0,
            hosted,
        )
        .await;
    }

    // The ecosystem summary counts the packages this run goes on to check,
    // like the total beside it: a filter, the socket.yml policy or the
    // project's own patches can each leave some of the crawl out, and
    // "Found 5703 packages (5724 npm)" reads as a miscount.
    let packages_by_ecosystem =
        count_by_ecosystem(filtered_crawled.iter().map(|pkg| (pkg.purl.as_str(), 1)));
    let eco_parts: Vec<_> = Ecosystem::all()
        .iter()
        .filter_map(|eco| {
            let count = packages_by_ecosystem.get(eco.cli_name())?;
            Some(format!("{count} {}", eco.display_name()))
        })
        .collect();
    let eco_summary = if eco_parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", eco_parts.join(", "))
    };

    status.finish_with(format!(
        "Found {}{eco_summary}",
        plural(package_count, "package", "packages")
    ));
    if human {
        // Hosted and vendored mode patch from the lockfile, so a package
        // not yet installed is patched like any other. An agent or
        // report-only scan patches installed copies, and leaves these out.
        if lockfile_only_count > 0 && !hosted && !vendor {
            eprintln!("{}", render::lockfile_only_note(lockfile_only_count));
        }
        print_layout_refusals(&layout_refusals, &project_patch_notice, args.common.silent);
        policy.print_warnings(args.common.silent);
    }
    // The search for project directories below runs through the lookup.
    let mut left_below = searches_below
        .then(|| {
            Beside::start(search_below(
                args.common.clone(),
                invocation.policy.clone(),
                invocation.repo_root.clone(),
            ))
        })
        .flatten();

    // Query API in batches
    let mut all_packages_with_patches: Vec<BatchPackagePatches> = Vec::new();
    let mut can_access_paid_patches = false;
    // #604: a lockfile-only PyPI pin is spelled as the user wrote it
    // (`six==1.16` → `@1.16`) while the API keys the release as the
    // registry published it (`@1.16.0`); pip treats both as one release
    // (PEP 440). Ask for its equivalent spellings too.
    let query_purls = with_pypi_equivalents(
        filtered_crawled.iter().map(|p| p.purl.clone()).collect(),
        &lockfile_only.purls,
    );
    // Equivalent spellings are extra queries only. Reports and wiring
    // probes see the original packages in their original order.
    let all_purls = &query_purls[..package_count];
    let chunks: Vec<&[String]> = batch_chunks(&query_purls, batch_size, BATCH_BODY_BYTE_CAP);
    let total_batches = chunks.len();
    let mut batch_error_count = 0usize;
    let mut last_batch_error: Option<String> = None;
    // `--json` twin of the per-batch stderr warnings: `(batch, error)` in
    // chunk order, surfaced as run-level `warnings[]` when some batch
    // succeeded (all failing is the error envelope below).
    let mut failed_batches: Vec<(usize, String)> = Vec::new();
    // Packages of an answered batch the patch API gave no answer for (the
    // public proxy's per-package path), as `(purl, error)` in chunk order.
    // They were not checked, so the run reports them and is a partial
    // failure; treating them as patch-free would be a false clean.
    let mut unanswered: Vec<(String, String)> = Vec::new();

    // Fold one batch outcome; callers consume outcomes strictly in chunk
    // order.
    let mut fold = |batch_idx: usize,
                    result: Result<BatchSearchResponse, ApiError>,
                    status: &mut StatusLine<_>| match result {
        Ok(response) => {
            if response.can_access_paid_patches {
                can_access_paid_patches = true;
            }
            for pkg in response.packages {
                if !pkg.patches.is_empty() {
                    all_packages_with_patches.push(pkg);
                }
            }
            unanswered.extend(response.unanswered.into_iter().map(|u| (u.purl, u.error)));
        }
        Err(e) => {
            batch_error_count += 1;
            last_batch_error = Some(e.to_string());
            failed_batches.push((batch_idx + 1, e.to_string()));
            // Not fatal by itself: the scan goes on with the other
            // batches. A one-batch scan says it once, below.
            if !args.common.json && !args.common.silent && total_batches > 1 {
                status.println(render::batch_failed_warning(
                    batch_idx + 1,
                    total_batches,
                    &e.to_string(),
                ));
            }
        }
    };

    // The batches run concurrently (at most `api_concurrency` in flight)
    // but are CONSUMED in chunk order, one window at a time:
    //
    // - On the authenticated client the first chunk goes alone, so a stale
    //   token costs the authenticated API one request before the
    //   downgrade. Already on the proxy, the full window opens at chunk 0.
    // - Fallback: at the first consumed chunk `k` whose error is a 401/403
    //   fallback candidate, the window is dropped (in-flight requests past
    //   `k` cancelled, received responses and their held-back `--debug`
    //   lines discarded), chunk `k` is retried against the public proxy
    //   (free patches only), and the rest continues on the downgraded
    //   client. No further fallback applies on the proxy.
    let mut next = 0usize;
    'windows: while next < total_batches {
        let end = if next == 0 && !use_public_proxy {
            1
        } else {
            total_batches
        };
        let mut fallback_error = None;
        {
            let client = &api_client;
            let mut results = std::pin::pin!(ordered_concurrent(
                &chunks[next..end],
                api_concurrency_for(use_public_proxy, end - next),
                |chunk| hold_back_debug(client.search_patches_batch(chunk)),
            ));
            while next < end {
                status.progress(
                    format_args!(
                        "Checking {} for patches",
                        plural(package_count, "package", "packages")
                    ),
                    next,
                    total_batches,
                );
                // `ordered_concurrent` yields one item per chunk. Should it
                // ever run dry early, stop: re-entering the outer loop with
                // `next` unchanged would re-POST the same window forever.
                let Some(result) = results.next().await else {
                    debug_assert!(false, "batch window yields one result per chunk");
                    break 'windows;
                };
                match result.release() {
                    Err(e) if !use_public_proxy && is_fallback_candidate(&e) => {
                        fallback_error = Some(e);
                        break;
                    }
                    result => fold(next, result, &mut status),
                }
                next += 1;
            }
        }
        if let Some(e) = fallback_error {
            // Errors-only under --silent; --json keeps it on stderr
            // (the envelope has no slot for a mid-run downgrade).
            if !args.common.silent {
                status.println(format!(
                    "Warning: authenticated API returned {e}; \
                     falling back to public patch API proxy (free patches only)."
                ));
            }
            api_client = build_proxy_fallback_client(&overrides);
            use_public_proxy = true;
            fallback_to_proxy = true;
            report.fell_back_to(&api_client);
            let result = api_client.search_patches_batch(chunks[next]).await;
            fold(next, result, &mut status);
            next += 1;
        }
    }

    // Batches are only sorted within each chunk. Sort globally: this list
    // drives the report, the `--json` `packages` array and the apply order,
    // which operators diff across runs.
    all_packages_with_patches.sort_by(|a, b| a.purl.cmp(&b.purl));
    // #604: a patch the API returned under an equivalent spelling of a
    // lockfile-only PyPI pin is that lockfile-only package.
    adopt_pypi_equivalents(
        &all_packages_with_patches,
        all_purls,
        &mut lockfile_only.purls,
    );
    // #1534: hosted and vendored runs rewire only this root's locks, so a
    // patched copy only a nested npm project installs is left to that
    // project's own run, with a warning, not handed to this root's backend.
    if (hosted || vendor)
        && !args.common.is_global()
        && args.common.ecosystem_selected(Ecosystem::Npm)
    {
        let (skipped, warnings) = Box::pin(discovery::nested_project_skips(
            &args.common.cwd,
            if hosted { "hosted" } else { "vendored" },
            &crawler_options,
            &filtered_crawled,
            lockfile_only.entries,
            &all_packages_with_patches,
            invocation.scanned_dirs.get().map_or(&[], Vec::as_slice),
        ))
        .await;
        if !skipped.is_empty() {
            all_packages_with_patches.retain(|p| !skipped.contains(&PurlKey::new(&p.purl)));
            if !args.common.json {
                for (_, detail) in &warnings {
                    status.println(format!("Warning: {detail}"));
                }
            }
            layout_refusals.extend(warnings);
        }
    }

    // The project directories below that this run did not read, now that
    // the lookup is in (and before a lookup that failed ends the run:
    // that this run would not have covered them is news either way): usually found by now, else the status says what
    // the run is waiting for.
    if searches_below {
        status.set("Looking for other projects");
        let left = match left_below.take() {
            Some(started) => started.done().await,
            None => {
                search_below(
                    args.common.clone(),
                    invocation.policy.clone(),
                    invocation.repo_root.clone(),
                )
                .await
            }
        };
        let warnings = projects_left_warnings(&left);
        if human {
            for (_, detail) in &warnings {
                status.println(format!("Warning: {detail}"));
            }
        }
        layout_refusals.splice(projects_left_at..projects_left_at, warnings);
    }

    // If every batch errored, surface a full scan failure rather than
    // silently reporting zero patches.
    if total_batches > 0 && batch_error_count == total_batches {
        status.finish();
        let err = last_batch_error.unwrap_or_else(|| "all batches failed".to_string());
        track_patch_scan_failed(
            API_BATCH_FAILED,
            &err,
            fallback_to_proxy,
            requested_mode,
            &telemetry_auth,
        )
        .await;
        if args.common.json {
            let mut env = scan_envelope(&args.common);
            env.set_extra("scannedPackages", serde_json::json!(package_count));
            env.set_extra(
                "lockfileOnlyPackages",
                serde_json::json!(lockfile_only_count),
            );
            env.set_extra("paths", serde_json::json!(path_scope.raw()));
            env.mark_error(EnvelopeError::new(API_BATCH_FAILED, err));
            emit_scan(&env);
        } else {
            eprintln!("{}", render::all_batches_failed(total_batches, &err));
        }
        return 1;
    }

    // Some packages got no answer: the run goes on with the answered ones,
    // says which were left unchecked (even under `--silent`: this is why
    // the run exits 1), and no later step may read their absence as "no
    // patches".
    *unchecked = unanswered.len();
    let unanswered_detail = (!unanswered.is_empty())
        .then(|| render::unanswered_lookups(&unanswered, query_purls.len()));
    if let Some(detail) = &unanswered_detail {
        if !args.common.json {
            status.println(format!("Warning: {detail}"));
        }
    }
    // A package the lookup missed could have been NEW, like one in a
    // failed batch.
    let lookup_incomplete = batch_error_count > 0 || !unanswered.is_empty();

    // The lookup's outcome is the run's result line on stdout below (what
    // was patched, or "No patches available for installed packages."), so
    // the status only clears.
    status.finish();

    // Hosted mode: restore the lockfile pins whose patch the server no
    // longer serves, before the rewrite below re-pins any replacement.
    // Runs ahead of every "nothing found" exit: a package whose only patch
    // was withdrawn has no search results at all.
    let withdrawn_sweep = if hosted && !args.common.is_global() && policy.writes_allowed() {
        let pins = withdrawn::pins_in_scope(&hosted_pin_list, all_purls);
        let scanned = invocation.scanned_dirs.get().map_or(&[][..], Vec::as_slice);
        Some(withdrawn::sweep(&args.common, &api_client, &pins, &stale_hub_pins, scanned).await)
    } else {
        None
    };
    let counts = (package_count, lockfile_only_count);
    let telemetry = (fallback_to_proxy, requested_mode, &telemetry_auth);
    let stopped = stop_half_restored(
        &args.common,
        withdrawn_sweep,
        counts,
        &path_scope,
        telemetry,
    )
    .await;
    let mut withdrawn_sweep = match stopped {
        Ok(sweep) => sweep,
        Err(code) => return code,
    };
    // The sweep's reference answers, reused by the hosted redirect.
    let sweep_references = withdrawn_sweep
        .as_mut()
        .and_then(withdrawn::WithdrawnSweep::take_references);

    // Calculate patch counts
    let mut free_patches = 0usize;
    let mut paid_patches = 0usize;
    for pkg in &all_packages_with_patches {
        for patch in &pkg.patches {
            if patch.tier == "free" {
                free_patches += 1;
            } else {
                paid_patches += 1;
            }
        }
    }

    // Telemetry: record the scan outcome with the per-tier counts and the
    // ecosystems the crawl actually found (not the `--ecosystems` filter,
    // which is empty on a default run).
    track_patch_scanned(
        ScanReport {
            packages_by_ecosystem: &packages_by_ecosystem,
            patches_by_ecosystem: &count_by_ecosystem(
                all_packages_with_patches
                    .iter()
                    .map(|pkg| (pkg.purl.as_str(), pkg.patches.len())),
            ),
            free_patches,
            paid_patches,
            can_access_paid: can_access_paid_patches,
            fallback_to_proxy,
            mode: requested_mode,
            project_modes: &project_modes,
            dry_run: args.common.dry_run,
        },
        &telemetry_auth,
    )
    .await;

    let index = rollout::RecordedIndex::new(update_manifest.as_deref(), &hosted_pins)
        .with_unlocked_pins(hosted_unlocked_pins);
    let mut update_manifest = update_manifest;
    if let (Some(std::borrow::Cow::Owned(merged)), Ok(vendor)) =
        (&mut update_manifest, vendor_state)
    {
        discovery::exclude_shadowed_vendor_records(merged, existing_manifest, vendor, &hosted_pins);
    }
    let recorded = rollout::RecordedState {
        manifest: update_manifest.as_deref(),
        index,
    };
    let mut updates = detect_updates(recorded.manifest, &all_packages_with_patches);
    policy.set_update_purls(updates.iter().map(|u| u.purl.as_str()));

    // The hosted-wiring probes below take `all_purls` (POST-filter: only
    // packages this run covered), unlike the PRE-filter `scanned_purls`
    // the GC prune uses.

    // Count downloadable patches: a free-tier org whose every offer is
    // paid-tier has nothing any mode could select. Shared by both outputs.
    let downloadable_count = if can_access_paid_patches {
        all_packages_with_patches.len()
    } else {
        all_packages_with_patches
            .iter()
            .filter(|pkg| pkg.patches.iter().any(|p| p.tier == "free"))
            .count()
    };
    // Whether this run fetches the by-package detail records — ONE decision
    // both outputs read (#1062): every mode that selects needs them, and so
    // does report-only whenever a patch is downloadable (its listing and
    // `updates[]` come from the same records the other modes act on). Only
    // `discover_selected`'s own `Err` (every query failed) fails the run;
    // queries that succeed with no records leave nothing to select.
    let fetch_details = downloadable_count > 0;

    if args.common.json {
        let mut env = scan_envelope(&args.common);
        env.set_extra("scannedPackages", serde_json::json!(package_count));
        env.set_extra(
            "lockfileOnlyPackages",
            serde_json::json!(lockfile_only_count),
        );
        env.set_extra(
            "canAccessPaidPatches",
            serde_json::json!(can_access_paid_patches),
        );
        // Flag lockfile-only packages (absent means installed), with the
        // same predicate as the agent-mode not-installed skip, and Gradle-cached
        // packages with whether the build's lock files name them (an
        // annotation, never a filter).
        let mut packages =
            serde_json::to_value(&all_packages_with_patches).expect("batch packages serialize");
        if let Some(packages) = packages.as_array_mut() {
            for pkg in packages {
                let is_lockfile_only = pkg["purl"]
                    .as_str()
                    .is_some_and(|p| lockfile_only_contains(&lockfile_only.purls, p));
                if is_lockfile_only {
                    pkg["notInstalled"] = serde_json::json!(true);
                }
                if let Some(base) = pkg["purl"]
                    .as_str()
                    .map(canonical_base_purl)
                    .filter(|base| gradle.gradle_purls.contains(base))
                {
                    if let Some(locked) = &gradle.locked {
                        pkg["inLock"] = serde_json::json!(locked.contains(&base));
                    }
                }
            }
        }
        env.set_extra("packages", packages);
        env.set_extra("paths", serde_json::json!(path_scope.raw()));
        env.set_extra("updates", serde_json::Value::Array(updates_json(&updates)));
        env.set_extra("rollout", stage.json());
        env.warnings.extend(layout_warnings(&layout_refusals));
        for skip in &user_patch_skips {
            env.record(skip.clone());
        }
        // One warning per failed batch (status and exit unchanged).
        for (batch, err) in &failed_batches {
            let line = render::batch_failed_warning(*batch, total_batches, err);
            let detail = line.strip_prefix("Warning: ").unwrap_or(&line);
            env.warn(API_BATCH_FAILED, detail);
        }
        // A package the patch API gave no answer for: one warning naming
        // them, and a `failed` event each, which makes the run a partial
        // failure whatever the mode below reports.
        if let Some(detail) = &unanswered_detail {
            env.warn(PATCH_LOOKUP_FAILED, detail.as_str());
            for (purl, error) in &unanswered {
                env.record(
                    PatchEvent::new(PatchAction::Failed, purl.as_str())
                        .with_error(PATCH_LOOKUP_FAILED, error.as_str()),
                );
            }
        }
        policy.fold_into_envelope(&mut env);

        // Hosted mode: the redirect engine records its events into this
        // envelope and prints it.
        if hosted {
            crate::commands::stale_patch::warn_once(&mut env, &stale_records, &args.common);
            if let Some(sweep) = withdrawn_sweep {
                sweep.record_into(&mut env);
            }
            // The hosted flow's future embeds the whole hosted engine:
            // awaited in line it lay in the poll frame of a scan in every
            // mode. `boxed` leaves this frame one pointer.
            return boxed(|| {
                run_redirect(
                    &args,
                    &api_client,
                    &all_packages_with_patches,
                    can_access_paid_patches,
                    &policy,
                    env,
                    npm_crawl.as_ref(),
                    &recorded,
                    lookup_incomplete,
                    &mut stage,
                    prior_discovery,
                    sweep_references,
                    prune,
                )
            })
            .await;
        }

        // `redirectState` rides every report-only and agent `--json`
        // envelope. Hosted and vendored runs are excluded: both may rewrite
        // the lockfiles mid-run, so a pre-run snapshot would go stale. The
        // live-wiring probe runs ONCE here and is shared with the agent-flow
        // warning below.
        let hosted_retained = if vendor {
            Vec::new()
        } else {
            hosted_wiring_retained_purls(&args.common, redirect_state, all_purls).await
        };
        if !vendor {
            if let Some(state) = redirect_state_json(redirect_state, &hosted_retained) {
                env.set_extra("redirectState", state);
            }
        }

        let dry = args.common.dry_run;
        let mut apply_code = 0i32;

        // Report-only: select nothing, but fetch the details exactly when
        // the human arm does (`fetch_details`), so a total detail failure
        // fails both outputs alike and `updates[]` comes from the same
        // records; a severity floor or `enabled: false` still reports the
        // candidates it hides.
        if !apply && !vendor && fetch_details {
            match discover_selected(
                &api_client,
                &all_packages_with_patches,
                can_access_paid_patches,
                &policy,
                false,
                false,
                false,
                Some(&mut env),
                None,
            )
            .await
            {
                Ok(discovered) => {
                    classified_rows(
                        &mut stage,
                        &discovered,
                        &recorded,
                        lookup_incomplete,
                        &all_packages_with_patches,
                        Some(&mut env),
                    );
                }
                Err((code, message)) => {
                    emit_discovery_error_json(&mut env, &message);
                    return code;
                }
            }
        }

        // --- Apply path (if requested) -----------------------------------
        if apply {
            let discovered = match discover_selected(
                &api_client,
                &all_packages_with_patches,
                can_access_paid_patches,
                &policy,
                false,
                false,
                false,
                Some(&mut env),
                None,
            )
            .await
            {
                Ok(d) => d,
                Err((code, message)) => {
                    emit_discovery_error_json(&mut env, &message);
                    return code;
                }
            };
            let rows = classified_rows(
                &mut stage,
                &discovered,
                &recorded,
                lookup_incomplete,
                &all_packages_with_patches,
                Some(&mut env),
            );
            let rows = writer_rows(rows, &discovered.offers, |patch| {
                manifest_holds(existing_manifest, patch)
            });

            // Vendor-owned and lockfile-only purls leave the selection as
            // skips BEFORE download (see `partition_agent_selection`); they
            // cannot land, so they hold no rollout slot either.
            let AgentSelection {
                kept,
                skip_records: vendored_records,
                vendored_purls: vendored_skip_purls,
                ..
            } = partition_agent_selection(
                writers_of(&rows),
                &vendor_owned_purls,
                &lockfile_only.purls,
            );
            let selected = plan_kept_rows(&mut stage, rows, kept);
            for event in vendored_records {
                env.record(event);
            }

            if dry {
                // The run narrows a package with a patch per release (a
                // gem's platform builds, a wheel beside the sdist) to the
                // installed one before it downloads, and leaves out a
                // patch no conda build takes; the preview names what is
                // left (#2508).
                let params = download_params(
                    &args, /*save_only=*/ false, /*json=*/ true, /*silent=*/ true,
                );
                let (selected, warnings) =
                    crate::commands::agent_download::preview_agent_selection(
                        selected,
                        &params,
                        &api_client,
                    )
                    .await;
                env.warnings.extend(warnings);
                // Preview each patch without touching disk: `verified` for
                // what a wet run would record (`oldUuid` on a replacement),
                // `skipped` / `already_in_manifest` for the rest.
                let empty_manifest = PatchManifest::new();
                let manifest_for_preview = existing_manifest.unwrap_or(&empty_manifest);
                for p in &selected {
                    let event = match crate::commands::agent_download::decide_patch_action(
                        manifest_for_preview,
                        &p.purl,
                        &p.uuid,
                    ) {
                        crate::commands::agent_download::PatchAction::Added => {
                            PatchEvent::new(PatchAction::Verified, p.purl.as_str())
                        }
                        crate::commands::agent_download::PatchAction::Updated { old_uuid } => {
                            PatchEvent::new(PatchAction::Verified, p.purl.as_str())
                                .with_old_uuid(old_uuid)
                        }
                        crate::commands::agent_download::PatchAction::Skipped => {
                            PatchEvent::new(PatchAction::Skipped, p.purl.as_str())
                                .with_reason(ALREADY_IN_MANIFEST, "already in manifest")
                        }
                    };
                    env.record(event.with_uuid(p.uuid.as_str()));
                }
            } else if !selected.is_empty() {
                let params = download_params(
                    &args, /*save_only=*/ false, /*json=*/ true, /*silent=*/ true,
                );
                // The engine records into `env` and never prints: one JSON
                // document per run, a hard engine error included.
                // Boxed: this frame is under the whole download and apply
                // chain, the deepest of a scan (see `boxed`).
                let run = download_run(&args, &api_client);
                apply_code = crate::ecosystem_dispatch::boxed(|| {
                    download_and_apply_patches_into(&selected, &params, &run, &mut env)
                })
                .await;
                if env.error.is_some() {
                    env.extra.remove("rollout");
                    emit_scan(&env);
                    return apply_code;
                }
            }

            // Cross-mode visibility: run-level warnings, never a status or
            // exit-code change.
            if !vendored_skip_purls.is_empty() {
                let detail = vendored_ownership_retained_detail(&vendored_skip_purls);
                if !args.common.silent {
                    eprintln!("Warning: {detail}");
                }
                env.warn(VENDORED_OWNERSHIP_RETAINED, detail);
            }
            if !hosted_retained.is_empty() {
                let detail = hosted_wiring_retained_detail(&hosted_retained);
                if !args.common.silent {
                    eprintln!("Warning: {detail}");
                }
                env.warn(HOSTED_WIRING_RETAINED, detail);
            }
        // --- Vendor path (if requested; --sync selects agent instead) ---
        } else if vendor {
            // The vendor step prints the envelope: it runs no apply, so
            // nothing else names the stale records.
            crate::commands::stale_patch::warn_once(&mut env, &stale_records, &args.common);
            // Must STAY a boxed fn: this branch's temporaries would otherwise
            // live in the enclosing poll frame in debug builds, which has to
            // fit Windows' 1 MiB main-thread stack.
            return boxed_vendor_json_path(
                &args,
                &api_client,
                use_public_proxy,
                &all_packages_with_patches,
                can_access_paid_patches,
                &recorded,
                lookup_incomplete,
                &mut stage,
                &policy,
                &mut env,
                &manifest_path,
                &socket_dir,
                &scanned_purls,
                &vendored_purls,
                prune,
                &telemetry_auth,
                npm_crawl.as_ref(),
            )
            .await;
        }

        // --- GC (post-apply, or standalone --prune GC-sweep) -------------
        if prune {
            gc_into(
                &args.common,
                &manifest_path,
                &socket_dir,
                &scanned_purls,
                &vendored_purls,
                dry,
                &mut env,
            )
            .await;
        }

        // A nested apply names the stale records it skipped; the ones it
        // did not (a run that applied nothing, a record out of the
        // apply's reach) are named here.
        crate::commands::stale_patch::warn_once(&mut env, &stale_records, &args.common);
        finish_rollout_json(&stage, &mut env);
        let final_code = embed_vex_into_json(
            &args.common,
            &args.vex,
            &api_client,
            &manifest_path,
            apply_code,
            &mut env,
            hosted,
        )
        .await;
        emit_scan(&env);
        return final_code;
    }

    let use_color = ui::stdout_color();
    let verbose = args.common.verbose;
    let silent = args.common.silent;

    // Every human-path exit that did not fail: the `--prune` GC first
    // (not hosted, which runs none), then the embedded VEX. An early
    // "nothing to apply" exit still runs the GC, vendored mode included:
    // its wet vendor step runs its own GC and never reaches this closure,
    // but the early exits (nothing patched, paid-only, nothing selected,
    // `--dry-run`) reconcile and preview like the JSON arm (#1127, #1062).
    let (args_ref, manifest_ref, socket_ref) = (&args, &manifest_path, &socket_dir);
    let client_ref: &ApiClient = &api_client;
    let (scanned_ref, vendored_ref) = (&scanned_purls, &vendored_purls);
    let policy_ref: &ScanPolicy = &policy;
    let stale_ref = &stale_records;
    let finish_human = move |code: i32| async move {
        policy_ref.print_human(silent, verbose);
        // No apply ran on any exit that ends here, so nothing has named
        // the stale records yet (a nested apply warns of its own).
        if !silent && code == 0 {
            for line in crate::commands::stale_patch::notice_lines(stale_ref, &args_ref.common) {
                eprintln!("{line}");
            }
        }
        if prune && !hosted && code == 0 {
            gc::run_human_gc(
                &args_ref.common,
                manifest_ref,
                socket_ref,
                scanned_ref,
                vendored_ref,
            )
            .await;
        }
        embed_vex_human(
            &args_ref.common,
            &args_ref.vex,
            client_ref,
            manifest_ref,
            code,
            hosted,
        )
        .await
    };

    // Every mode stops on an empty discovery, vendored included (restoring
    // a wiped `.socket/vendor/` is `repair`'s job).
    if all_packages_with_patches.is_empty() {
        if !silent {
            // Only a lookup the service answered in full may say it of
            // every installed package.
            if lookup_incomplete {
                println!("{}", render::NO_PATCHES_AMONG_CHECKED);
            } else {
                println!("No patches available for installed packages.");
            }
        }
        return finish_human(0).await;
    }

    // `downloadable_count` (above): a free-tier org whose every offer is
    // paid-tier has nothing any mode could select, so every human arm stops
    // with the same paid-subscription line.

    // The by-package records every arm selects from. Only
    // `discover_selected`'s own `Err` (every query failed) is a fetch
    // failure: queries that succeed with no records leave nothing to
    // select, in every arm and in `--json` alike (#1062).
    let mut discovery_failure: Option<i32> = None;
    let filter = invocation.policy.filter();
    // A hosted or vendored run patches what the lockfile resolves. Where
    // that lockfile lists the whole dependency graph, a package it does
    // not name is a copy installed on this machine that the project does
    // not use (another project's gem in a shared gem home, an extraneous
    // `node_modules` entry): the mode reports it, and the report does not
    // count it as left to patch. A requirements file may pin only the
    // direct dependencies, so PyPI packages always count. The lockfile
    // inventory leaves out a gem the Bundler lock holds only as
    // precompiled platform builds; the lock names it too.
    let locked_purls = || {
        lockfile_only
            .entries
            .iter()
            .map(|entry| entry.purl.as_str())
            .chain(lockfile_only.platform_gems.iter().map(String::as_str))
    };
    let locked: HashSet<PurlKey> = locked_purls().map(PurlKey::new).collect();
    let complete_locks: HashSet<Ecosystem> = locked_purls()
        .filter_map(Ecosystem::from_purl)
        .filter(|eco| *eco != Ecosystem::Pypi)
        .collect();
    let in_project = |purl: &str| {
        !(hosted || vendor)
            || Ecosystem::from_purl(purl).is_none_or(|eco| !complete_locks.contains(&eco))
            || locked.contains(&PurlKey::new(purl))
    };
    // What Socket measured about the patches this run is likely to select,
    // asked for now so the answers are in by the time the rows print.
    if fetch_details {
        report.measure_likely(
            &api_client,
            &all_packages_with_patches,
            can_access_paid_patches,
        );
    }
    // The report's view of every package with a patch on offer: what the
    // selected patch fixes and leaves unpatched. Every mode prints the rows
    // of the packages it patched under its result line, and counts the
    // rest as left to patch.
    let mut plan = Vec::new();
    // The package references read to settle the patches of platform-locked
    // gems, for the hosted flow to reuse.
    let mut gem_references = HashMap::new();
    let rows: Vec<rollout::Row> = if !fetch_details {
        plan = report::plan(
            &all_packages_with_patches,
            &[],
            &[],
            discovery::Access {
                paid: can_access_paid_patches,
                withheld: &HashSet::new(),
            },
            filter,
            &in_project,
        );
        Vec::new()
    } else {
        match discover_selected(
            &api_client,
            &all_packages_with_patches,
            can_access_paid_patches,
            &policy,
            human,
            !silent,
            !hosted,
            None,
            // Hosted and vendored runs change what Bundler installs.
            (hosted || vendor).then_some(GemFixScope {
                cwd: &args.common.cwd,
                recorded: &recorded.index,
            }),
        )
        .await
        {
            Ok(mut discovered) => {
                gem_references = std::mem::take(&mut discovered.references);
                let rows = classified_rows(
                    &mut stage,
                    &discovered,
                    &recorded,
                    lookup_incomplete,
                    &all_packages_with_patches,
                    None,
                );
                updates = offer_updates(&rows, &discovered, &recorded, &all_packages_with_patches);
                let records: Vec<&PatchSearchResult> =
                    discovered.offers.unfiltered.values().flatten().collect();
                let withheld = discovered.withheld_uuids();
                plan = report::plan(
                    &all_packages_with_patches,
                    &writers_of(&rows),
                    &records,
                    discovered.access(&withheld),
                    filter,
                    &in_project,
                );
                match args.mode {
                    // The pin is left where it is, and the reference
                    // lookup says why the run could not confirm it.
                    Some(ScanMode::Hosted) => rows,
                    // A run that only reports lists what it could apply:
                    // the same rows as agent mode.
                    Some(ScanMode::Agent) | None => {
                        writer_rows(rows, &discovered.offers, |patch| {
                            manifest_holds(existing_manifest, patch)
                        })
                    }
                    // The vendored download asks the patch service for
                    // each patch it vendors.
                    Some(ScanMode::Vendored) => writer_rows(rows, &discovered.offers, |_| false),
                }
            }
            // `discover_selected` already printed the failure to stderr.
            Err((code, _)) => {
                discovery_failure = Some(code);
                Vec::new()
            }
        }
    };
    report.reads_reachability(filter);
    if use_public_proxy {
        report.saw_free_patches_only();
    }
    // And about any selected patch that guess missed.
    report.measure(&api_client, &plan);

    if downloadable_count == 0 {
        if !silent {
            println!("No downloadable patches: every patch found requires a paid Socket plan.");
        }
        report.upsell();
        report.count(&plan, &HashSet::new());
        return finish_human(0).await;
    }
    if let Some(code) = discovery_failure {
        return code;
    }
    // A recorded patch the run replaces with a newer one, from the same
    // `detect_updates` result the JSON `updates` array uses.
    if !silent && !updates.is_empty() {
        println!(
            "{}",
            ui::paint(&render::updates_line(updates.len()), "33", use_color),
        );
    }
    policy.print_human(silent, verbose);

    // Hosted mode is a self-contained flow: it reuses the discovery, table
    // and update detection above, then hands the selection to the redirect
    // engine (the same entry as `get --mode hosted`) — it must NOT fall
    // through to the apply/vendor branches.
    if hosted {
        // No apply runs on this path, so nothing else names the stale
        // records.
        if !silent {
            for line in crate::commands::stale_patch::notice_lines(&stale_records, &args.common) {
                eprintln!("{line}");
            }
        }
        let pairs: Vec<(String, String)> = rows
            .iter()
            .map(|r| (r.writer.purl.clone(), r.writer.uuid.clone()))
            .collect();
        return boxed_run_redirect_selected(
            &args.common,
            &args.vex,
            prune,
            &api_client,
            &pairs,
            None,
            npm_crawl.as_ref(),
            Some(rollout::Gate {
                stage: &mut stage,
                rows,
                prior: prior_discovery,
                references: withdrawn::KnownReferences::with(sweep_references, gem_references),
                plan,
                report: Some(report),
            }),
            "scan",
        )
        .await;
    }

    // A scan left without a mode (`--prune` or global; see
    // `resolve_mode_flags`) only reports, plus the `--prune` GC.
    let report_only = args.mode.is_none();
    let selected: Vec<PatchSearchResult> = writers_of(&rows);

    // Agent flow (mirrors the JSON arm): vendor-owned and lockfile-only
    // purls leave the selection as skips. Vendored mode partitions nothing.
    let selected = if vendor {
        selected
    } else {
        let split = partition_agent_selection(selected, &vendor_owned_purls, &lockfile_only.purls);
        if !silent {
            for purl in &split.vendored_purls {
                println!("{}", render::vendored_skip_line(&normalize_purl(purl)));
            }
            let not_installed: Vec<String> = split
                .not_installed_purls
                .iter()
                .map(|purl| normalize_purl(purl).into_owned())
                .collect();
            for line in render::not_installed_skip_lines(&not_installed, verbose) {
                println!("{line}");
            }
        }
        split.kept
    };

    // The rollout plan (§5.2): deferred NEW rows leave the selection here.
    // Vendored eligibility is the dry-run preview's would-refuse verdicts
    // (the wet run's preflights and takeover gates), computed once and
    // reused by the dry-run rendering below; the agent partition above
    // already removed what cannot land in place.
    let mut vendor_preview = None;
    let selected = if report_only {
        selected
    } else if vendor {
        let preview = preview_vendor(&args.common, &selected).await;
        let refused = preview.refused_purls();
        vendor_preview = Some(preview);
        stage.plan(&rows, |r| !refused.contains(&r.writer.purl));
        let deferred = stage.deferred_keys();
        selected
            .into_iter()
            .filter(|p| !deferred.contains(&(p.purl.clone(), p.uuid.clone())))
            .collect()
    } else {
        plan_kept_rows(&mut stage, rows, selected)
    };

    // Set aside selections the manifest already records at the same uuid.
    // A wet agent run still hands them to the download step below, whose
    // nested apply re-applies them after a reinstall (#454, #732); a
    // preview only names them. Agent mode only: vendored mode never reads
    // the manifest.
    let recorded = |p: &PatchSearchResult| {
        existing_manifest
            .as_ref()
            .and_then(|m| m.patches.get(&p.purl))
            .is_some_and(|r| r.uuid == p.uuid)
    };
    // An agent preview names what the run would take: the run narrows a
    // package with a patch per release (a gem's platform builds, a wheel
    // beside the sdist) to the installed one before it downloads (#2508).
    let selected = if args.common.dry_run && !report_only && !vendor {
        let params = download_params(
            &args, /*save_only=*/ false, /*json=*/ false, silent,
        );
        crate::commands::agent_download::preview_agent_selection(selected, &params, &api_client)
            .await
            .0
    } else {
        selected
    };
    let (already_recorded, selected): (Vec<_>, Vec<_>) = if vendor {
        (Vec::new(), selected)
    } else {
        selected.into_iter().partition(|p| recorded(p))
    };
    let reapply = !report_only && !args.common.dry_run;
    // A recorded patch the run re-applies (or would) gets its row under the
    // result line like every other patched package; naming it here as well
    // is for `--verbose`. A report-only run applies nothing, so this line
    // is the one place it says the patch is already recorded.
    if !silent && (verbose || report_only) {
        for p in &already_recorded {
            println!(
                "{}",
                render::already_recorded_line(&normalize_purl(&p.purl), &p.uuid, reapply)
            );
        }
    }

    if selected.is_empty() && (!reapply || already_recorded.is_empty()) {
        if !silent {
            if !stage.deferred_keys().is_empty() {
                if args.common.dry_run {
                    println!("No new patches would be added this run.");
                } else {
                    println!("No new patches added this run.");
                }
            } else if already_recorded.is_empty() {
                println!("No patches selected.");
            } else if args.common.dry_run && !report_only {
                println!("{}", render::ALL_ALREADY_RECORDED_DRY_RUN);
            } else {
                println!("{}", render::ALL_ALREADY_RECORDED);
            }
        }
        // A dry run of an agent project whose patches are all recorded
        // would re-apply them; every other run that stops here patched
        // nothing.
        let landing: HashSet<&str> = if args.common.dry_run && !report_only {
            already_recorded.iter().map(|p| p.uuid.as_str()).collect()
        } else {
            HashSet::new()
        };
        report.project(&plan, &landing).await;
        print_rollout_human(&stage, args.common.dry_run, silent, &[]);
        return finish_human(0).await;
    }

    // A replacement that fixes less than the recorded patch is said on
    // every run; `--verbose` says it under the patch's block below.
    let replaces_of = |patch: &PatchSearchResult| {
        existing_manifest
            .as_ref()
            .filter(|_| !vendor)
            .and_then(|m| m.patches.get(&patch.purl))
            .filter(|r| r.uuid != patch.uuid)
    };
    if !silent && !verbose {
        for patch in &selected {
            let Some(recorded) = replaces_of(patch) else {
                continue;
            };
            let block = render::PatchBlock {
                patch,
                severity: "",
                replaces: Some(render::Replaces {
                    uuid: &recorded.uuid,
                    vuln_ids: recorded
                        .vulnerabilities
                        .keys()
                        .map(String::as_str)
                        .collect(),
                }),
                verbose,
            };
            if let Some(warning) = render::replacement_warning(&block) {
                eprintln!(
                    "Warning: {}: {}",
                    normalize_purl(&patch.purl),
                    warning.trim_start().trim_start_matches("Warning: ")
                );
            }
        }
    }

    // `--verbose`: each selected patch in full (its tier, every advisory's
    // summary, the patch description).
    if !silent && verbose && !selected.is_empty() {
        if vendor {
            println!("\nPatches to vendor:\n");
        } else if report_only {
            // This run applies none of them.
            println!("\nPatches available:\n");
        } else {
            println!("\nPatches to apply:\n");
        }
        for patch in &selected {
            let severity = ui::severity(
                render::highest_severity(patch).unwrap_or("unknown"),
                use_color,
            );
            // The manifest already records a different patch for this
            // package: say so, and warn when the new one fixes less. Agent
            // mode only: vendored mode never writes the manifest.
            let replaces = replaces_of(patch).map(|r| render::Replaces {
                uuid: &r.uuid,
                vuln_ids: r.vulnerabilities.keys().map(String::as_str).collect(),
            });
            let block = render::PatchBlock {
                patch,
                severity: &severity,
                replaces,
                verbose,
            };
            // The block is a result (stdout); a downgrade warning goes to
            // stderr, right under the block's first line.
            let warning = render::replacement_warning(&block);
            for (i, line) in render::patch_block(&block).iter().enumerate() {
                println!("{line}");
                if i == 0 {
                    if let Some(w) = &warning {
                        eprintln!("{w}");
                    }
                }
            }
        }
    }

    // A report-only run applies nothing, with or without `--dry-run`: both
    // end with how to apply what was found, and the `--prune` GC (a
    // read-only preview on a dry run). The preview never says it would
    // download and apply.
    if report_only {
        // One row per package a patch is available for (the `--verbose`
        // listing above names each in full instead), none of them patched.
        let offered: HashSet<&str> = selected
            .iter()
            .chain(&already_recorded)
            .map(|p| p.uuid.as_str())
            .collect();
        report.settle().await;
        if !silent && !verbose {
            println!("Patches available:");
            for row in report.rows_offered(&plan, &offered) {
                println!("{row}");
            }
            println!();
        }
        report.count(&plan, &HashSet::new());
        if !silent {
            for line in render::report_only_hint(&args.common) {
                println!("{line}");
            }
            for line in crate::commands::stale_patch::notice_lines(&stale_records, &args.common) {
                eprintln!("{line}");
            }
        }
        if prune {
            gc::run_human_gc(
                &args.common,
                &manifest_path,
                &socket_dir,
                &scanned_purls,
                &vendored_purls,
            )
            .await;
        }
        return embed_vex_human(
            &args.common,
            &args.vex,
            &api_client,
            &manifest_path,
            0,
            hosted,
        )
        .await;
    }

    // `--dry-run` is a non-mutating preview: stop here, before the
    // download/apply and the prune GC (which runs as a read-only preview
    // instead).
    if args.common.dry_run {
        // What the wet run would patch: the agent selection with the
        // recorded patches it re-applies. A vendored preview narrows it to
        // its rows less its refusals below.
        let preview = if vendor {
            // The planning pass above always computed it for a vendored
            // run.
            let mut preview = vendor_preview
                .take()
                .expect("the vendored planning pass computed the preview");
            preview.retain_selected(&selected);
            Some(preview)
        } else {
            None
        };
        let landing: HashSet<&str> = match &preview {
            Some(preview) => preview.landing_uuids(),
            None => selected
                .iter()
                .chain(&already_recorded)
                .map(|p| p.uuid.as_str())
                .collect(),
        };
        if !silent {
            // Vendored preview: the JSON arm's ledger classification,
            // rendered as `[skip]` and `[would-refuse]` lines so a preview
            // never advertises vendoring the wet run would skip or refuse.
            match &preview {
                Some(preview) => preview.print_human(),
                None => println!(
                    "{}",
                    render::dry_run_line(render::Plan::Apply {
                        new: selected.len(),
                        recorded: already_recorded.len(),
                    })
                ),
            }
        }
        report.project(&plan, &landing).await;
        print_rollout_human(&stage, true, silent, &[]);
        return finish_human(0).await;
    }

    // Vendor mode: pre-verify baselines so a content mismatch is reported
    // before vendoring starts (vendoring still proceeds — the stage
    // force-applies the verified patched content). The fetched views seed
    // the download phase.
    let prefetched = if vendor && !silent {
        let (mismatched, views) = preverify_vendor_baselines(
            &api_client,
            &selected,
            &filtered_crawled,
            &lockfile_only.purls,
            vendor_state.as_ref().ok().map(|s| &s.entries),
            &mut status,
        )
        .await;
        let mut any_mismatch = false;
        for patch in selected.iter().filter(|p| mismatched.contains(&p.uuid)) {
            println!(
                "{}",
                render::baseline_mismatch_line(&normalize_purl(&patch.purl))
            );
            any_mismatch = true;
        }
        if any_mismatch {
            println!();
        }
        views
    } else {
        HashMap::new()
    };

    // Download, then apply in place — or vendor (vendored mode, where the
    // download only saves and the vendor step below does the rest).
    let params = download_params(
        &args, /*save_only=*/ vendor, /*json=*/ false, silent,
    );

    let mut agent_steps: Vec<String> = Vec::new();
    let code = if vendor {
        // No apply runs on this path, so nothing else names the stale
        // records.
        if !silent {
            for line in crate::commands::stale_patch::notice_lines(&stale_records, &args.common) {
                eprintln!("{line}");
            }
        }
        // Boxed for the same Windows 1 MiB frame reason as the JSON path.
        boxed_vendor_interactive_path(
            &args,
            &api_client,
            use_public_proxy,
            &selected,
            &params,
            prefetched,
            &manifest_path,
            &socket_dir,
            &scanned_purls,
            &vendored_purls,
            prune,
            &telemetry_auth,
            npm_crawl.as_ref(),
            &plan,
            report,
        )
        .await
    } else {
        // The recorded selections ride along: the fetch loop skips their
        // record and the nested apply re-applies them (a no-op on disk
        // when the installed copy is still patched).
        let to_download: Vec<_> = selected.iter().chain(&already_recorded).cloned().collect();
        // Into a scan envelope (never printed here): the engine reports
        // its telemetry under the command whose envelope it fills.
        let mut outcome = scan_envelope(&args.common);
        let code = download_and_apply_patches_into(
            &to_download,
            &params,
            &download_run(&args, &api_client),
            &mut outcome,
        )
        .await;
        // Under the apply's result line: one row per package it left
        // patched.
        report.project(&plan, &patched_uuids(&outcome)).await;
        // A project run that recorded a patch has something to commit, and
        // a re-apply to wire up after every install.
        if code == 0 && !args.common.is_global() {
            agent_steps = crate::commands::agent_download::next_steps(
                &crate::commands::agent_download::recorded_purls(&outcome),
                &socket_dir,
                &args.common.project_root(),
                false,
            );
        }
        code
    };

    // Cross-mode visibility, mirroring the JSON apply path: warn when the
    // hosted redirect wiring is still live for scanned package(s). (The
    // vendored-ownership counterpart is the `[skip]` lines above.)
    if !vendor && !silent {
        let hosted_retained =
            hosted_wiring_retained_purls(&args.common, redirect_state, all_purls).await;
        if !hosted_retained.is_empty() {
            eprintln!(
                "Warning: {}",
                hosted_wiring_retained_detail(&hosted_retained)
            );
        }
    }

    // The next steps assume a run that landed.
    print_rollout_human(&stage, false, silent || code != 0, &agent_steps);

    // Post-apply GC: only with `--prune` or `--sync`; otherwise an agent
    // apply leaves every other manifest entry alone (`socket-patch repair`
    // cleans up explicitly). Vendor mode runs its own GC in `vendor_flow`.
    if prune && !vendor {
        gc::run_human_gc(
            &args.common,
            &manifest_path,
            &socket_dir,
            &scanned_purls,
            &vendored_purls,
        )
        .await;
    }

    embed_vex_human(
        &args.common,
        &args.vex,
        &api_client,
        &manifest_path,
        code,
        hosted,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The patches an agent run left in place, for the coverage lines: the
    /// ones it wrote, the ones already there, and the ones whose code is
    /// not in the build installed here, which `apply --check` and `vex`
    /// count as patched too. An incomplete patch (its files written, its
    /// compiled part not in effect), a failed one and one that is not
    /// installed are not among them.
    #[test]
    fn patched_uuids_are_the_patches_the_run_left_in_place() {
        let mut env = Envelope::new(JsonCommand::Scan);
        let skip = |purl: &str, uuid: &str, code: &str| {
            PatchEvent::new(PatchAction::Skipped, purl)
                .with_uuid(uuid)
                .with_reason(code, "why")
        };
        env.record(PatchEvent::new(PatchAction::Applied, "pkg:gem/a@1").with_uuid("applied"));
        env.record(skip("pkg:gem/b@1", "in-place", "already_patched"));
        env.record(skip(
            "pkg:gem/nokogiri@1.18.10?platform=ruby",
            "not-in-build",
            "not_in_platform_build",
        ));
        // An incomplete patch: its files are written and what the copy
        // compiles is not the patch's. The apply reports it as failed
        // under its own code, on the run that wrote the files and on
        // every later one, and it is no patch left in place.
        env.record(
            PatchEvent::new(PatchAction::Failed, "pkg:gem/c@1")
                .with_uuid("incomplete")
                .with_error(
                    "native_extension_not_rebuilt",
                    "the patch's files were written, but not built",
                ),
        );
        // Neither is a skip that carries that code.
        env.record(skip(
            "pkg:gem/c2@1",
            "not-rebuilt",
            "native_extension_not_rebuilt",
        ));
        env.record(skip("pkg:gem/d@1", "absent", "package_not_installed"));
        env.record(
            PatchEvent::new(PatchAction::Failed, "pkg:gem/e@1")
                .with_uuid("failed")
                .with_error("apply_failed", "no"),
        );
        let mut landed: Vec<&str> = patched_uuids(&env).into_iter().collect();
        landed.sort_unstable();
        assert_eq!(landed, ["applied", "in-place", "not-in-build"]);
    }

    #[test]
    fn pypi_equivalents_add_spellings_only_for_lockfile_only_pypi_pins() {
        let purls: Vec<String> = [
            "pkg:npm/left-pad@1.3.0",
            "pkg:pypi/six@1.16",
            "pkg:PyPI/attrs@23.1",
            "pkg:pypi/idna@3.4",
        ]
        .map(String::from)
        .to_vec();
        let lockfile_only: HashSet<PurlKey> = ["pkg:pypi/six@1.16", "pkg:pypi/attrs@23.1"]
            .into_iter()
            .map(PurlKey::new)
            .collect();
        let out = with_pypi_equivalents(purls.clone(), &lockfile_only);
        assert_eq!(out[..purls.len()], purls[..]);
        let added = &out[purls.len()..];
        assert!(
            added.contains(&"pkg:pypi/six@1.16.0".to_string()),
            "{added:?}"
        );
        assert!(
            added.contains(&"pkg:pypi/attrs@23.1.0".to_string()),
            "{added:?}"
        );
        assert!(added
            .iter()
            .all(|p| !p.contains("idna") && !p.contains("npm")));
        // A spelling already in the query must not be added again.
        assert_eq!(with_pypi_equivalents(out.clone(), &lockfile_only), out);
        // No PyPI pin: the list goes out as it came in.
        let npm_only = vec!["pkg:npm/left-pad@1.3.0".to_string()];
        assert_eq!(
            with_pypi_equivalents(npm_only.clone(), &lockfile_only),
            npm_only
        );
        assert!(is_pypi_purl(" pkg:PYPI/six@1.16") && !is_pypi_purl("pkg:pypi"));
        assert!(!is_pypi_purl("PKG:pypi/six@1.16"));
    }

    #[test]
    fn project_dirs_resolve_directories_and_globs() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["apps/web", "apps/api", "libs/core"] {
            std::fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        std::fs::write(tmp.path().join("apps/README"), "").unwrap();
        let rel = |dirs: Vec<(PathBuf, bool)>| -> Vec<(String, bool)> {
            dirs.iter()
                .map(|(d, explicit)| {
                    (
                        d.strip_prefix(tmp.path())
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                        *explicit,
                    )
                })
                .collect()
        };
        let got = project_dirs(
            tmp.path(),
            &["apps/*".into(), "libs/core".into(), "apps/web".into()],
        )
        .unwrap();
        // Named literally = explicit (also when a glob matches it too).
        assert_eq!(
            rel(got),
            [
                ("apps/api".to_string(), false),
                ("apps/web".to_string(), true),
                ("libs/core".to_string(), true)
            ]
        );
        let err = project_dirs(tmp.path(), &["apps/README".into()]).unwrap_err();
        assert_eq!(err.0, "path_not_directory");
        assert!(err.1.contains("is not a directory"));
        let err = project_dirs(tmp.path(), &["nope/*".into()]).unwrap_err();
        assert_eq!(err.0, "path_glob_no_match");
        assert!(err.1.contains("matches no directory"));
        let err = project_dirs(tmp.path(), &["x[".into()]).unwrap_err();
        assert_eq!(err.0, "path_glob_invalid");
        assert!(err.1.contains("invalid path pattern"));
    }

    #[test]
    fn package_specs_match_names_and_purls() {
        let lodash = "pkg:npm/lodash@4.17.20";
        let scoped = "pkg:npm/%40babel/core@7.0.0";
        let maven = "pkg:maven/org.apache/commons-text@1.9";
        assert!(package_spec_matches("lodash", lodash));
        assert!(package_spec_matches("LoDash", lodash));
        assert!(package_spec_matches("pkg:npm/lodash", lodash));
        assert!(package_spec_matches("pkg:npm/lodash@4.17.20", lodash));
        assert!(!package_spec_matches("pkg:npm/lodash@4.17.21", lodash));
        assert!(!package_spec_matches("pkg:pypi/lodash", lodash));
        assert!(!package_spec_matches("lodash-es", lodash));
        assert!(!package_spec_matches("pkg:npm/lodash-es", lodash));
        assert!(package_spec_matches("@babel/core", scoped));
        assert!(package_spec_matches("core", scoped));
        assert!(package_spec_matches("pkg:npm/@babel/core", scoped));
        assert!(package_spec_matches("pkg:npm/%40babel/core", scoped));
        assert!(package_spec_matches("org.apache:commons-text", maven));
        assert!(package_spec_matches("commons-text", maven));
        assert!(!package_spec_matches("", lodash));
    }

    /// The load-then-derive form of [`overlap_from_states`]: the unit
    /// tests' entry point (production classifies over state it already
    /// holds via `classify_overlap_takeover_with`). The hosted side is the
    /// lockfiles' hosted pins — never a pre-v5 redirect ledger on disk — and
    /// a malformed vendor ledger classifies like a missing one: this path
    /// only feeds takeover WARNINGS; the corruption itself is a hard error on
    /// every path that would write or attest from the ledger.
    async fn overlapping_purls(common: &GlobalArgs, cwd: &Path) -> Vec<String> {
        let redirect = crate::commands::hosted_state_from_lockfiles(common, cwd).await;
        let Ok(vendor) = socket_patch_core::vendor::load_state(cwd).await else {
            return Vec::new();
        };
        overlap_from_states(Some(&redirect), &vendor)
    }
    use socket_patch_core::manifest::schema::{PatchManifest, PatchRecord};
    use std::collections::HashMap;

    pub(super) fn manifest_with(entries: &[(&str, &str)]) -> PatchManifest {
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
                    tier: "free".to_string(),
                },
            );
        }
        m
    }

    /// The request body `search_patches_batch` sends for `chunk`, as
    /// `serde_json` writes it (the client's `BatchSearchBody`).
    fn batch_body(chunk: &[String]) -> String {
        let components: Vec<serde_json::Value> = chunk
            .iter()
            .map(|p| serde_json::json!({ "purl": p }))
            .collect();
        serde_json::json!({ "components": components }).to_string()
    }

    fn purls(n: usize, len: usize) -> Vec<String> {
        (0..n)
            .map(|i| {
                let head = format!("pkg:npm/p{i}-");
                let pad = len.saturating_sub(head.len() + 6);
                format!("{head}{}@1.0.0", "x".repeat(pad))
            })
            .collect()
    }

    /// Unset, the batch size follows the endpoint: the server's 500-purl
    /// maximum on the authenticated API, 100 on the public proxy. A given
    /// size wins on both, and 0 is floored to 1.
    #[test]
    fn batch_size_defaults_per_endpoint_and_honors_an_explicit_value() {
        assert_eq!(effective_batch_size(None, false), 500);
        assert_eq!(effective_batch_size(None, true), 100);
        assert_eq!(effective_batch_size(Some(7), false), 7);
        assert_eq!(effective_batch_size(Some(7), true), 7);
        assert_eq!(effective_batch_size(Some(0), false), 1);
        assert_eq!(effective_batch_size(Some(0), true), 1);
    }

    #[test]
    fn ecosystem_counts_use_cli_names_and_skip_unknown_or_empty_groups() {
        let counts = count_by_ecosystem(
            [
                ("pkg:pypi/one@1", 1),
                ("pkg:jsr/std/path@2", 3),
                ("pkg:pypi/two@2", 2),
                ("pkg:npm/none@0", 0),
                ("pkg:unknown/three@3", 1),
            ]
            .into_iter(),
        );
        assert_eq!(
            counts,
            BTreeMap::from([("deno".into(), 3), ("pypi".into(), 3)])
        );
    }

    /// The byte arithmetic matches `serde_json`'s output exactly, escapes
    /// and non-ASCII included, so the cap is judged on the real body.
    #[test]
    fn batch_component_bytes_match_the_serialized_body() {
        let mut buffer = Vec::new();
        for purl in [
            "pkg:npm/left-pad@1.3.0",
            "pkg:npm/%40scope/name@1.0.0",
            "pkg:pypi/we\"ird@1.0?x=\\y",
            "pkg:cargo/caf\u{e9}@0.1.0",
            "pkg:npm/ctl\u{1}@1.0.0",
        ] {
            let one = vec![purl.to_string()];
            assert_eq!(
                17 + batch_component_bytes(purl, &mut buffer),
                batch_body(&one).len(),
                "{purl}"
            );
        }
        let many = purls(9, 40);
        let sum: usize = many
            .iter()
            .map(|p| batch_component_bytes(p, &mut buffer))
            .sum();
        assert_eq!(17 + sum + (many.len() - 1), batch_body(&many).len());
    }

    /// With a cap no chunk reaches, the chunks are exactly
    /// `purls.chunks(batch_size)`: same boundaries, same order.
    #[test]
    fn batch_chunks_without_cap_pressure_match_plain_chunking() {
        for n in [0usize, 1, 99, 100, 101, 499, 500, 501, 1000, 1234] {
            let list = purls(n, 30);
            for size in [1usize, 3, 100, 500] {
                let want: Vec<&[String]> = list.chunks(size).collect();
                assert_eq!(
                    batch_chunks(&list, size, BATCH_BODY_BYTE_CAP),
                    want,
                    "n={n} size={size}"
                );
            }
        }
    }

    /// An oversize chunk is split greedily at the byte cap: every body fits,
    /// every chunk is maximal (its successor's first purl would not have
    /// fitted), nothing is dropped or reordered, and the split is the same
    /// on every call.
    #[test]
    fn batch_chunks_split_an_oversize_chunk_at_the_byte_cap() {
        let list = purls(1400, 220);
        let chunks = batch_chunks(&list, 5000, BATCH_BODY_BYTE_CAP);
        assert!(chunks.len() > 1, "1400 x 220-byte purls exceed 256 KiB");
        for (i, chunk) in chunks.iter().enumerate() {
            assert!(batch_body(chunk).len() <= BATCH_BODY_BYTE_CAP, "chunk {i}");
            if let Some(next) = chunks.get(i + 1) {
                let mut grown = chunk.to_vec();
                grown.push(next[0].clone());
                assert!(batch_body(&grown).len() > BATCH_BODY_BYTE_CAP, "chunk {i}");
            }
        }
        assert_eq!(chunks.concat(), list);
        assert_eq!(chunks, batch_chunks(&list, 5000, BATCH_BODY_BYTE_CAP));

        // The count limit still applies inside the byte limit, and a body
        // exactly at the cap is kept whole.
        let small = batch_chunks(&list, 500, BATCH_BODY_BYTE_CAP);
        assert!(small.iter().all(|c| c.len() <= 500));
        let exact = batch_body(&list[..10]).len();
        assert_eq!(batch_chunks(&list[..11], 500, exact)[0].len(), 10);
    }

    /// A purl too long for the cap on its own still goes, alone, between
    /// its neighbours' chunks.
    #[test]
    fn batch_chunks_send_an_oversize_purl_alone() {
        let mut list = purls(4, 30);
        list.insert(2, format!("pkg:npm/{}@1.0.0", "y".repeat(400)));
        let chunks = batch_chunks(&list, 100, 200);
        assert_eq!(chunks.concat(), list);
        let alone: Vec<&[String]> = chunks
            .iter()
            .copied()
            .filter(|c| c.contains(&list[2]))
            .collect();
        assert_eq!(alone, vec![&list[2..3]]);
        assert!(chunks.iter().all(|c| !c.is_empty()));
    }

    /// MVN-4: only a non-GC `--ecosystems` run narrows the crawl. A GC run
    /// crawls every ecosystem whatever `--ecosystems` says (its prune reads
    /// the full installed set), and no `--ecosystems` crawls every one.
    #[test]
    fn crawl_scope_narrows_only_a_non_gc_filtered_run() {
        let npm = vec!["npm".to_string()];
        assert_eq!(crawl_scope(false, Some(&npm)), Some(&npm[..]));
        assert_eq!(crawl_scope(true, Some(&npm)), None);
        assert_eq!(crawl_scope(false, None), None);
        assert_eq!(crawl_scope(true, None), None);
    }

    // ---- cross-mode takeover (hosted over vendored) ------------------------

    const TAKEOVER_UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    fn takeover_record() -> PatchRecord {
        PatchRecord {
            uuid: TAKEOVER_UUID.to_string(),
            exported_at: "2026-01-01T00:00:00Z".to_string(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        }
    }

    /// Write a PRE-V5 hosted redirect ledger
    /// (`.socket/vendor/redirect-state.json`) recording a redirect for each
    /// PURL. v5 never writes one and never reads it for hosted state: the
    /// tests plant it only to prove it is ignored.
    async fn write_redirect_ledger(root: &Path, purls: &[&str]) {
        use socket_patch_core::patch::redirect::RedirectState;
        let mut state = RedirectState::new();
        for purl in purls {
            state.records.insert((*purl).to_string(), takeover_record());
        }
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(
            dir.join("redirect-state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .await
        .unwrap();
    }

    /// An in-memory hosted state holding one [`takeover_record`] per PURL
    /// under the given (possibly non-canonical) keys — the shape
    /// [`crate::commands::hosted_state_from_pins`] builds, for the block
    /// builder and the probe's own liveness gate.
    fn pinned_state(purls: &[&str]) -> socket_patch_core::patch::redirect::RedirectState {
        let mut state = socket_patch_core::patch::redirect::RedirectState::new();
        for purl in purls {
            state.records.insert((*purl).to_string(), takeover_record());
        }
        state
    }

    /// Write a vendored state ledger (`.socket/vendor/state.json`) with one
    /// entry per PURL, in the committed camelCase wire shape.
    async fn write_vendor_ledger(root: &Path, purls: &[&str]) {
        let entries: serde_json::Map<String, serde_json::Value> = purls
            .iter()
            .map(|purl| {
                (
                    (*purl).to_string(),
                    serde_json::json!({
                        "ecosystem": "npm",
                        "basePurl": purl,
                        "uuid": TAKEOVER_UUID,
                        "artifact": {
                            "path": format!(".socket/vendor/npm/{TAKEOVER_UUID}/pkg.tgz"),
                        },
                        "wiring": [],
                    }),
                )
            })
            .collect();
        let state = serde_json::json!({ "version": 1, "entries": entries });
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hosted_pin_over_a_vendored_entry_flags_the_taken_over_package() {
        // The lock pins minimist to the hosted patch server while the vendored
        // ledger still claims it ⇒ one mode took the lockfile over from the
        // other. The detection names exactly the overlapping PURL.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;
        write_vendor_ledger(root, &["pkg:npm/minimist@1.2.2"]).await;

        let superseded = overlapping_purls(&common_at(root), root).await;
        assert_eq!(superseded, vec!["pkg:npm/minimist@1.2.2".to_string()]);
    }

    #[tokio::test]
    async fn single_side_present_flags_nothing() {
        // A first-time redirect (a hosted pin, no vendored ledger) displaces
        // nothing — no warning. Guards against warning on the FIRST scan of a
        // fresh project.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;
        assert!(overlapping_purls(&common_at(root), root).await.is_empty());

        // And a project with no lockfile and no ledgers at all.
        let tmp2 = tempfile::tempdir().unwrap();
        assert!(overlapping_purls(&common_at(tmp2.path()), tmp2.path())
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn disjoint_states_are_not_a_takeover() {
        // A legitimate split — one package pinned hosted, a DIFFERENT one
        // vendored — is not a takeover: neither side's wiring is stale.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;
        write_vendor_ledger(root, &["pkg:npm/lodash@4.17.21"]).await;
        assert!(overlapping_purls(&common_at(root), root).await.is_empty());
    }

    #[tokio::test]
    async fn legacy_redirect_ledger_is_not_hosted_state() {
        // v5 derives hosted state from the lockfiles only: a pre-v5 ledger
        // still claiming minimist, with no lockfile pinning it hosted, makes
        // no overlap with the vendored ledger — and no directional warning.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_redirect_ledger(root, &["pkg:npm/minimist@1.2.2"]).await;
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;

        assert!(overlapping_purls(&common_at(root), root).await.is_empty());
        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default(),
            "a legacy ledger must never be read as hosted state"
        );
    }

    /// The overlap keys on hosted RECORDS only: a state carrying edits but no
    /// records (the shape a pre-v5 run with failed record fetches persisted)
    /// names no package, so nothing overlaps.
    #[tokio::test]
    async fn edits_only_hosted_state_names_no_package() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        let vendor = socket_patch_core::vendor::load_state(root).await.unwrap();

        let mut edits_only = socket_patch_core::patch::redirect::RedirectState::new();
        edits_only
            .edits
            .push(socket_patch_core::patch::redirect::FileEdit {
                path: "package-lock.json".to_string(),
                kind: "redirect_npm_lock_entry".to_string(),
                action: "modified".to_string(),
                key: Some("node_modules/minimist".to_string()),
                original: None,
                new: None,
            });
        assert!(overlap_from_states(Some(&edits_only), &vendor).is_empty());
        assert!(overlap_from_states(None, &vendor).is_empty());
        assert_eq!(
            overlap_from_states(Some(&pinned_state(&["pkg:npm/minimist@1.2.2"])), &vendor),
            vec!["pkg:npm/minimist@1.2.2".to_string()],
            "positive control: a record names the package"
        );
    }

    #[test]
    fn takeover_detail_names_package_and_remediation() {
        let purls = vec!["pkg:npm/minimist@1.2.2".to_string()];

        // Hosted displaced a vendored ledger: per-package `remove <purl>` is
        // the offered remediation; `vendor --revert` is named only as
        // something NOT to run (it mass-reverts). Deleting the
        // `.socket/vendor/<eco>/` tree by hand hard-breaks cargo resolution
        // while `[patch.crates-io]` still references it.
        let hosted = mode_takeover_detail(&purls);
        assert!(hosted.contains("pkg:npm/minimist@1.2.2"));
        assert!(hosted.contains("state.json"));
        assert!(hosted.contains("orphaned"));
        assert!(hosted.contains("vendor --revert"));
        assert!(
            !hosted.contains("or delete the orphaned"),
            "deleting the vendor tree must not be offered as an equal \
             alternative: {hosted}"
        );
        // v5 keeps no hosted ledger, so the detail must not point at one.
        assert!(
            !hosted.contains("redirect-state.json"),
            "the detail must not name the retired hosted ledger: {hosted}"
        );
    }

    // ---- agent-flow hosted-wiring retention (hosted → agent conversion) ----

    /// yarn classic lock whose resolved URL is the hosted artifact (carries
    /// the patch uuid) — the live-hosted-wiring proof.
    async fn write_hosted_yarn_lock(root: &Path, uuid: &str) {
        tokio::fs::write(
            root.join("yarn.lock"),
            format!(
                "# yarn lockfile v1\n\n\nminimist@^1.2.2:\n  version \"1.2.2\"\n  \
                 resolved \"https://patch.socket.dev/patch/npm/minimist/1.2.2/tok/{uuid}/minimist-1.2.2.tgz#aaaa\"\n  \
                 integrity sha512-fake==\n"
            ),
        )
        .await
        .unwrap();
    }

    /// yarn classic lock resolving minimist from the public registry — no
    /// hosted pin.
    async fn write_registry_yarn_lock(root: &Path) {
        tokio::fs::write(
            root.join("yarn.lock"),
            "# yarn lockfile v1\n\n\nminimist@^1.2.2:\n  version \"1.2.2\"\n  \
             resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.2.tgz#bbbb\"\n  \
             integrity sha512-orig==\n",
        )
        .await
        .unwrap();
    }

    /// The project's hosted state as production derives it: the lockfiles'
    /// hosted pins (`Some`, as a non-global scan passes it).
    async fn hosted_state(
        common: &GlobalArgs,
    ) -> Option<socket_patch_core::patch::redirect::RedirectState> {
        Some(crate::commands::hosted_state_from_lockfiles(common, &common.cwd).await)
    }

    /// `GlobalArgs` rooted at `root` (the classifiers read the live
    /// lockfiles there; `json` keeps stderr quiet).
    fn common_at(root: &Path) -> GlobalArgs {
        GlobalArgs {
            cwd: root.to_path_buf(),
            json: true,
            ..GlobalArgs::default()
        }
    }

    #[tokio::test]
    async fn hosted_only_wiring_fires_agent_probe_not_the_overlap_classifier() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let purl = "pkg:npm/minimist@1.2.2";
        write_hosted_yarn_lock(root, TAKEOVER_UUID).await;

        // Hosted-only wiring (no vendor state.json) is structurally
        // invisible to the hosted⇄vendored overlap classifier…
        assert!(overlapping_purls(&common_at(root), root).await.is_empty());
        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default()
        );

        // …but the agent flow's direct probe sees it for scanned purls.
        let scanned: HashSet<String> = [purl.to_string()].into_iter().collect();
        let state = hosted_state(&common_at(root)).await;
        let retained =
            hosted_wiring_retained_purls(&common_at(root), state.as_ref(), &scanned).await;
        assert_eq!(retained, vec![purl.to_string()]);
    }

    /// A composer package vendored under the padded `@3.0.2.0` spelling is
    /// still vendor-owned when a later scan's batch echoes `@3.0.2`: it is
    /// skipped as vendored, never applied in place.
    #[test]
    fn agent_selection_partitions_composer_vendored_by_release_identity() {
        let result = |purl: &str| PatchSearchResult {
            uuid: TAKEOVER_UUID.to_string(),
            purl: purl.to_string(),
            published_at: String::new(),
            description: String::new(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
            vulnerabilities: HashMap::new(),
        };
        let mut state = VendorState::new();
        let entry: socket_patch_core::vendor::VendorEntry = serde_json::from_value(
            serde_json::json!({
                "ecosystem": "composer",
                "basePurl": "pkg:composer/psr/log@3.0.2.0",
                "uuid": TAKEOVER_UUID,
                "artifact": {"path": format!(".socket/vendor/composer/{TAKEOVER_UUID}/psr/log@3.0.2.0"), "sha256": ""},
                "wiring": [],
            }),
        )
        .unwrap();
        state
            .entries
            .insert("pkg:composer/psr/log@3.0.2.0".to_string(), entry);
        let split = partition_agent_selection(
            vec![
                result("pkg:composer/psr/log@3.0.2"),
                result("pkg:composer/psr/log@3.0.3"),
            ],
            &state.purl_keys(),
            &HashSet::new(),
        );
        assert_eq!(split.vendored_purls, vec!["pkg:composer/psr/log@3.0.2"]);
        assert_eq!(
            split
                .kept
                .iter()
                .map(|p| p.purl.as_str())
                .collect::<Vec<_>>(),
            vec!["pkg:composer/psr/log@3.0.3"]
        );
    }

    /// A hosted record keyed by the padded `@3.0.2.0` spelling still names
    /// the scanned composer `@3.0.2` whose live lock the patch server wires.
    #[tokio::test]
    async fn hosted_retained_probe_matches_composer_by_release_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let padded = "pkg:composer/psr/log@3.0.2.0";
        let lock = serde_json::json!({
            "packages": [{
                "name": "psr/log",
                "version": "3.0.2",
                "dist": {
                    "type": "zip",
                    "url": format!("https://patch.socket.dev/patch/composer/psr/log/3.0.2/11111111-1111-1111-1111-111111111111/{TAKEOVER_UUID}/log-3.0.2.zip"),
                    "reference": "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3",
                    "shasum": "0123456789abcdef0123456789abcdef01234567"
                }
            }],
            "packages-dev": []
        });
        tokio::fs::write(
            root.join("composer.lock"),
            serde_json::to_string_pretty(&lock).unwrap(),
        )
        .await
        .unwrap();
        let ledger = pinned_state(&[padded]);
        for scanned in ["pkg:composer/psr/log@3.0.2", "pkg:composer/psr/log@v3.0.2"] {
            let scanned: HashSet<String> = [scanned.to_string()].into_iter().collect();
            assert_eq!(
                hosted_wiring_retained_purls(&common_at(root), Some(&ledger), &scanned).await,
                vec![padded.to_string()]
            );
        }
        let other: HashSet<String> = ["pkg:composer/psr/log@3.0.3".to_string()]
            .into_iter()
            .collect();
        assert!(
            hosted_wiring_retained_purls(&common_at(root), Some(&ledger), &other)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn hosted_retained_probe_is_silent_without_live_pins_or_wiring() {
        let purl = "pkg:npm/minimist@1.2.2";
        let scanned: HashSet<String> = [purl.to_string()].into_iter().collect();

        // (a) Registry-clean lock beside a pre-v5 ledger still recording the
        // redirect: the lockfiles hold no pin, and the legacy ledger is
        // never consulted.
        let tmp = tempfile::tempdir().unwrap();
        write_redirect_ledger(tmp.path(), &[purl]).await;
        write_registry_yarn_lock(tmp.path()).await;
        let common = common_at(tmp.path());
        let state = hosted_state(&common).await;
        assert!(state.as_ref().is_some_and(|s| s.records.is_empty()));
        assert!(
            hosted_wiring_retained_purls(&common, state.as_ref(), &scanned)
                .await
                .is_empty(),
            "no pin ⇒ silent (a legacy ledger must not re-warn)"
        );

        // (b) A state record the live lock does not back (the lock was
        // re-resolved after the state was taken): the live lock is the truth
        // source — never guess from state presence alone.
        let stale = pinned_state(&[purl]);
        assert!(
            hosted_wiring_retained_purls(&common, Some(&stale), &scanned)
                .await
                .is_empty(),
            "registry-clean lock ⇒ silent"
        );

        // (c) The purl was not scanned this run.
        let tmp = tempfile::tempdir().unwrap();
        write_hosted_yarn_lock(tmp.path(), TAKEOVER_UUID).await;
        let common = common_at(tmp.path());
        let other: HashSet<String> = ["pkg:npm/lodash@4.17.21".to_string()].into_iter().collect();
        let state = hosted_state(&common).await;
        assert!(
            hosted_wiring_retained_purls(&common, state.as_ref(), &other)
                .await
                .is_empty(),
            "unscanned purl ⇒ silent"
        );

        // (d) No hosted state at all (a global scan passes `None`).
        assert!(
            hosted_wiring_retained_purls(&common, None, &scanned)
                .await
                .is_empty(),
            "no state ⇒ silent"
        );
    }

    #[tokio::test]
    async fn hosted_retained_probe_reads_the_vlt_lock() {
        let purl = "pkg:npm/minimist@1.2.2";
        let scanned: HashSet<String> = [purl.to_string()].into_iter().collect();
        let url = format!(
            "https://patch.socket.dev/patch/npm/minimist/1.2.2/tok/{TAKEOVER_UUID}/minimist-1.2.2.tgz"
        );
        let lock = |slot2: &str, slot3: &str| {
            format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"options\": {{}},\n  \"nodes\": {{\n    \
                 \"~npm~minimist@1.2.2\": [0,\"minimist\",\"{slot2}\",\"{slot3}\"]\n  }},\n  \
                 \"edges\": {{}}\n}}\n"
            )
        };
        let hosted = lock("sha512-patched==", &url);
        let registry = lock(
            "sha512-orig==",
            "https://registry.npmjs.org/minimist/-/minimist-1.2.2.tgz",
        );
        for (what, text, live) in [
            ("hosted pin", hosted.clone(), true),
            ("reverted to the registry", registry, false),
            (
                "BOM-prefixed pin vlt cannot read",
                format!("\u{feff}{hosted}"),
                false,
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            tokio::fs::write(tmp.path().join("vlt-lock.json"), text)
                .await
                .unwrap();
            let common = common_at(tmp.path());
            let want = if live {
                vec![purl.to_string()]
            } else {
                Vec::new()
            };
            // The lockfiles' own pins, as production derives them…
            let state = hosted_state(&common).await;
            let pinned: Vec<String> = state
                .iter()
                .flat_map(|s| s.records.keys().cloned())
                .collect();
            assert_eq!(pinned, want, "pins: {what}");
            let retained = hosted_wiring_retained_purls(&common, state.as_ref(), &scanned).await;
            assert_eq!(retained, want, "{what}");
            // …and the probe's own liveness gate over a record the lock may
            // not back.
            let retained =
                hosted_wiring_retained_purls(&common, Some(&pinned_state(&[purl])), &scanned).await;
            assert_eq!(retained, want, "liveness: {what}");
        }
    }

    #[test]
    fn agent_retention_details_name_packages_and_safe_remediation() {
        let purls = vec!["pkg:npm/minimist@1.2.2".to_string()];

        // hosted_wiring_retained: names the purl and the real options
        // (stay hosted, migrate to vendored, or restore upstream via
        // rollback), and no longer points at a hosted ledger.
        let hosted = hosted_wiring_retained_detail(&purls);
        assert!(hosted.contains("pkg:npm/minimist@1.2.2"));
        assert!(hosted.contains("scan --mode hosted"));
        assert!(hosted.contains("scan --mode vendored"));
        assert!(hosted.contains("socket-patch rollback"));
        assert!(
            !hosted.contains("redirect-state.json"),
            "v5 keeps no hosted ledger to name: {hosted}"
        );

        // vendored_ownership_retained: names the purl and the per-package
        // migration path, with the mass-revert alternative scoped.
        let vendored = vendored_ownership_retained_detail(&purls);
        assert!(vendored.contains("pkg:npm/minimist@1.2.2"));
        assert!(vendored.contains("socket-patch remove"));
        assert!(vendored.contains("vendor --revert"));
        assert!(
            vendored.contains("EVERY vendored package"),
            "the mass-revert blast radius must be called out: {vendored}"
        );
        assert!(vendored.contains("scan --mode agent"));

        // Distinct routing tags, also distinct from the takeover code.
        assert_ne!(HOSTED_WIRING_RETAINED, VENDORED_OWNERSHIP_RETAINED);
        assert_ne!(HOSTED_WIRING_RETAINED, REDIRECT_SUPERSEDES_VENDORED);
        assert_ne!(VENDORED_OWNERSHIP_RETAINED, REDIRECT_SUPERSEDES_VENDORED);
    }

    // ---- redirectState envelope block (read-only cross-mode visibility) ----
    // The end-to-end envelope placement (report-only + agent runs carry it,
    // hosted/vendored runs don't) is pinned by `tests/scan/scan_invariants.rs`;
    // these pin the block builder's own gates and shape.

    /// Pins present ⇒ the block exists with each pin's canonical purl +
    /// uuid, the constant mode label, and the caller-supplied wiringLive —
    /// and no pre-v5 `ledger` / `ledgerKey` fields. No pin (a
    /// registry-clean lock, even beside a legacy ledger; no state) ⇒ `None`,
    /// so the envelope key stays additive.
    #[tokio::test]
    async fn redirect_state_block_gates_on_pins_and_splits_live_proof() {
        let purl = "pkg:npm/minimist@1.2.2";
        let scanned: HashSet<String> = [purl.to_string()].into_iter().collect();

        // A hosted pin the run did not crawl: listed, with an EMPTY
        // wiringLive (the pin is wired, just not covered by this run).
        let tmp = tempfile::tempdir().unwrap();
        write_hosted_yarn_lock(tmp.path(), TAKEOVER_UUID).await;
        let common = common_at(tmp.path());
        let state = hosted_state(&common).await;
        let unscanned: HashSet<String> = HashSet::new();
        let wiring = hosted_wiring_retained_purls(&common, state.as_ref(), &unscanned).await;
        assert_eq!(wiring, Vec::<String>::new());
        let block =
            redirect_state_json(state.as_ref(), &wiring).expect("pins present ⇒ block present");
        assert_eq!(block["mode"], "hosted");
        assert_eq!(
            block["records"],
            serde_json::json!([{ "purl": purl, "uuid": TAKEOVER_UUID }])
        );
        assert_eq!(block["wiringLive"], serde_json::json!([]));
        let keys: Vec<&str> = block
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            ["mode", "records", "wiringLive"],
            "v5 block carries no `ledger` key: {block}"
        );

        // Crawled this run: the same purl graduates into wiringLive.
        let wiring = hosted_wiring_retained_purls(&common, state.as_ref(), &scanned).await;
        let block =
            redirect_state_json(state.as_ref(), &wiring).expect("pins present ⇒ block present");
        assert_eq!(block["wiringLive"], serde_json::json!([purl]));

        // Registry-clean lock beside a legacy ledger that still records the
        // redirect ⇒ no pin ⇒ no block.
        let tmp = tempfile::tempdir().unwrap();
        write_redirect_ledger(tmp.path(), &[purl]).await;
        write_registry_yarn_lock(tmp.path()).await;
        let state = hosted_state(&common_at(tmp.path())).await;
        assert!(
            redirect_state_json(state.as_ref(), &[]).is_none(),
            "a legacy ledger alone asserts no hosted pin"
        );

        // No state ⇒ no block.
        assert!(redirect_state_json(None, &[]).is_none());
    }

    /// The records↔wiringLive join is a plain string compare: each record's
    /// `purl` is canonicalized to exactly the spelling the probe emits.
    /// Pinned on a percent-encoded scoped npm name and a
    /// `?platform=`-qualified gem purl.
    #[tokio::test]
    async fn redirect_state_records_canonicalize_to_the_wiring_live_spelling() {
        let scoped_key = "pkg:npm/%40scope%2Fpkg@1.0.0";
        let scoped_canon = "pkg:npm/@scope/pkg@1.0.0";
        let gem_key = "pkg:gem/nokogiri@1.13.3?platform=ruby";
        let gem_canon = "pkg:gem/nokogiri@1.13.3";

        let tmp = tempfile::tempdir().unwrap();
        let state = pinned_state(&[scoped_key, gem_key]);
        // A lock entry resolving the scoped package from its hosted
        // artifact — live hosted wiring for the scoped purl.
        tokio::fs::write(
            tmp.path().join("yarn.lock"),
            format!(
                "# yarn lockfile v1\n\n\n\"@scope/pkg@^1.0.0\":\n  version \"1.0.0\"\n  \
                 resolved \"https://patch.socket.dev/patch/npm/@scope/pkg/1.0.0/tok/\
                 {TAKEOVER_UUID}/pkg-1.0.0.tgz#aaaa\"\n  integrity sha512-fake==\n"
            ),
        )
        .await
        .unwrap();

        let scanned: HashSet<String> = [scoped_canon.to_string()].into_iter().collect();
        let wiring =
            hosted_wiring_retained_purls(&common_at(tmp.path()), Some(&state), &scanned).await;
        assert_eq!(
            wiring,
            vec![scoped_canon.to_string()],
            "the hosted pin in the lock claims the scoped purl"
        );

        let block =
            redirect_state_json(Some(&state), &wiring).expect("records present ⇒ block present");
        assert_eq!(
            block["records"],
            serde_json::json!([
                { "purl": gem_canon, "uuid": TAKEOVER_UUID },
                { "purl": scoped_canon, "uuid": TAKEOVER_UUID },
            ]),
            "records carry the canonical purl (wiringLive's spelling); block={block}"
        );
        let live: Vec<&str> = block["wiringLive"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        let record_purls: Vec<&str> = block["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["purl"].as_str().unwrap())
            .collect();
        for purl in live {
            assert!(
                record_purls.contains(&purl),
                "every wiringLive purl must string-match a records[].purl \
                 (the documented join); block={block}"
            );
        }
    }

    /// The block's `mode` is the constant label, not the state's opaque
    /// `mode` string: a state carrying the legacy `"redirect"` still labels
    /// as `"hosted"`.
    #[test]
    fn redirect_state_mode_is_the_constant_label_for_legacy_states() {
        let mut state = pinned_state(&["pkg:npm/minimist@1.2.2"]);
        state.mode = "redirect".to_string();
        let block =
            redirect_state_json(Some(&state), &[]).expect("records present ⇒ block present");
        assert_eq!(block["mode"], "hosted");
    }

    // ---- cargo takeover direction (lock-shape probe) ------------------------
    // The scan inventory records `resolved: None` for every cargo entry, so
    // the generic patch.socket.dev check can never prove hosted for cargo;
    // these pin the cargo-specific lock-shape classifier.

    const CARGO_PURL: &str = "pkg:cargo/cfg-if@1.0.4";
    /// A self-hosted patch server's sparse index (the probe must not depend
    /// on the patch.socket.dev host; discovery counts the operator's
    /// `--patch-server-url` origin, see [`cargo_common_at`]).
    const CARGO_INDEX: &str =
        "sparse+http://127.0.0.1:5555/patch-registry/cargo/tok/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/index/";

    /// [`common_at`] with the self-hosted patch server of [`CARGO_INDEX`].
    fn cargo_common_at(root: &Path) -> GlobalArgs {
        GlobalArgs {
            patch_server_url: Some("http://127.0.0.1:5555".to_string()),
            ..common_at(root)
        }
    }

    /// A vendored state ledger with one CARGO entry wired the way the cargo
    /// backend records it (.cargo/config.toml patch entry + Cargo.lock edit).
    async fn write_cargo_vendor_ledger(root: &Path) {
        let state = serde_json::json!({
            "version": 1,
            "entries": {
                CARGO_PURL: {
                    "ecosystem": "cargo",
                    "basePurl": CARGO_PURL,
                    "uuid": TAKEOVER_UUID,
                    "artifact": {
                        "path": format!(
                            ".socket/vendor/cargo/{TAKEOVER_UUID}/cfg-if-1.0.4"
                        ),
                    },
                    "wiring": [
                        {
                            "file": ".cargo/config.toml",
                            "kind": "cargo_patch_entry",
                            "action": "added",
                        },
                        {
                            "file": "Cargo.lock",
                            "kind": "cargo_lock_entry",
                            "action": "rewritten",
                        },
                    ],
                },
            },
        });
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .await
        .unwrap();
    }

    /// The mixed state a vendored→hosted cargo takeover can leave behind:
    /// the manifest pinned and the lock rewired to the hosted sparse index
    /// (declared as a socket-patch registry in the config), while the
    /// vendored `[patch.crates-io]` entry ALSO survives in the config.
    async fn write_cargo_hosted_takeover_files(root: &Path) {
        tokio::fs::create_dir_all(root.join(".cargo"))
            .await
            .unwrap();
        // The pin is what makes cargo resolve the crate from the lock's
        // hosted source: a lock entry no declaration routes is stale.
        tokio::fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
                 cfg-if = {{ version = \"1.0.4\", registry = \"socket-patch-{TAKEOVER_UUID}\" }}\n"
            ),
        )
        .await
        .unwrap();
        tokio::fs::write(
            root.join(".cargo/config.toml"),
            format!(
                "[patch.crates-io]\ncfg-if = {{ path = \".socket/vendor/cargo/{TAKEOVER_UUID}/cfg-if-1.0.4\" }}\n\n\
                 [registries.socket-patch-{TAKEOVER_UUID}]\nindex = \"{CARGO_INDEX}\"\n"
            ),
        )
        .await
        .unwrap();
        tokio::fs::write(
            root.join("Cargo.lock"),
            format!(
                "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.4\"\nsource = \"{CARGO_INDEX}\"\nchecksum = \"{}\"\n",
                "a".repeat(64)
            ),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cargo_takeover_classifies_hosted_when_the_lock_points_at_the_socket_registry() {
        // The lock's source is the config-declared socket-patch sparse index
        // (a localhost URL — the probe must not depend on the
        // patch.socket.dev host). Hosted won; the vendored ledger is stale —
        // even though the leftover [patch.crates-io] marker would satisfy the
        // generic wiring scan.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_cargo_vendor_ledger(root).await;
        write_cargo_hosted_takeover_files(root).await;

        let takeover = classify_overlap_takeover(&cargo_common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec![CARGO_PURL.to_string()],
            "hosted direction must be provable for cargo: {takeover:?}"
        );
        assert!(
            takeover.vendored.is_empty(),
            "the INVERSE direction must not be reported: {takeover:?}"
        );
    }

    #[tokio::test]
    async fn cargo_lock_routed_to_vendored_yields_no_hosted_pin() {
        // The genuine vendored-live shape: detached lock entry (no source) +
        // [patch.crates-io] pointing at the entry's committed copy. The lock
        // pins nothing hosted, so there is no hosted state to overlap — even
        // with a pre-v5 ledger still claiming the crate.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_redirect_ledger(root, &[CARGO_PURL]).await;
        write_cargo_vendor_ledger(root).await;
        tokio::fs::create_dir_all(root.join(".cargo"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".cargo/config.toml"),
            format!(
                "[patch.crates-io]\ncfg-if = {{ path = \".socket/vendor/cargo/{TAKEOVER_UUID}/cfg-if-1.0.4\" }}\n"
            ),
        )
        .await
        .unwrap();
        tokio::fs::write(
            root.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.4\"\n",
        )
        .await
        .unwrap();

        let common = cargo_common_at(root);
        assert!(overlapping_purls(&common, root).await.is_empty());
        assert_eq!(
            classify_overlap_takeover(&common, root).await,
            OverlapTakeover::default()
        );
    }

    #[tokio::test]
    async fn cargo_takeover_stays_silent_when_the_lock_points_at_crates_io() {
        // A third party re-resolved the lock back to crates.io: no hosted pin
        // is left (a legacy ledger claiming the crate does not count), so
        // no directional warning.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_redirect_ledger(root, &[CARGO_PURL]).await;
        write_cargo_vendor_ledger(root).await;
        tokio::fs::write(
            root.join("Cargo.lock"),
            format!(
                "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "b".repeat(64)
            ),
        )
        .await
        .unwrap();

        let takeover = classify_overlap_takeover(&cargo_common_at(root), root).await;
        assert!(
            takeover.redirect.is_empty() && takeover.vendored.is_empty(),
            "{takeover:?}"
        );
    }

    // ---- maven: an undecided vendored claim is not a dead one -------------

    const MAVEN_PURL: &str = "pkg:maven/org.slf4j/slf4j-api@1.7.36";
    /// The vendored patch: another uuid than the hosted pin's, so its
    /// suffixed version tells the two wirings apart.
    const MAVEN_VENDORED_UUID: &str = "5c0ffee0-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    fn maven_dep(version: &str) -> String {
        format!(
            "<dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId>\
             <version>{version}</version></dependency>"
        )
    }

    /// A root pom pinning slf4j-api to the hosted [`TAKEOVER_UUID`] patch,
    /// with `extra` (a `<build>` section) inside the project.
    async fn write_maven_hosted_pom(root: &Path, extra: &str) {
        let pom = format!(
            "<?xml version=\"1.0\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  \
             <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  \
             <artifactId>app</artifactId>\n  <version>1.0.0</version>\n  \
             <dependencies>\n    {}\n  </dependencies>\n  <repositories>\n    <repository>\n      \
             <id>socket-patch-{TAKEOVER_UUID}</id>\n      \
             <url>https://patch.socket.dev/patch-registry/maven/11111111-2222-4333-8444-555555555555/{TAKEOVER_UUID}/maven2</url>\n      \
             <releases>\n        <enabled>true</enabled>\n        \
             <checksumPolicy>fail</checksumPolicy>\n      </releases>\n    </repository>\n  \
             </repositories>\n  {extra}\n</project>\n",
            maven_dep(&format!("1.7.36-socket.{}", &TAKEOVER_UUID[..8])),
        );
        tokio::fs::write(root.join("pom.xml"), pom).await.unwrap();
    }

    /// A vendored ledger whose one entry is a Maven reactor vendoring of
    /// slf4j-api at [`MAVEN_VENDORED_UUID`].
    async fn write_maven_vendor_ledger(root: &Path) {
        let sv = format!("1.7.36-socket.{}", &MAVEN_VENDORED_UUID[..8]);
        let state = serde_json::json!({
            "version": 1,
            "entries": {
                MAVEN_PURL: {
                    "ecosystem": "maven",
                    "basePurl": MAVEN_PURL,
                    "uuid": MAVEN_VENDORED_UUID,
                    "artifact": {
                        "path": format!(
                            ".socket/vendor/maven2/org/slf4j/slf4j-api/{sv}/slf4j-api-{sv}.jar"
                        ),
                    },
                    "wiring": [{
                        "file": "pom.xml",
                        "kind": "maven_pom_fragment",
                        "action": "added",
                    }],
                },
            },
        });
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .await
        .unwrap();
    }

    /// A vendored Maven claim the reader cannot decide — a project file it
    /// cannot read, or the vendored version left only where the build may
    /// still resolve it from the tree (a build plugin's dependencies) —
    /// is neither live nor dead: the `scan --prune` GC keeps it, so the
    /// takeover classifier must not report it superseded (and tell the
    /// user to remove it). Only a claim nothing references any more is.
    #[tokio::test]
    async fn maven_takeover_stays_silent_on_an_undecided_vendored_claim() {
        let vendored = format!("1.7.36-socket.{}", &MAVEN_VENDORED_UUID[..8]);
        let plugin = format!(
            "<build><plugins><plugin><groupId>p</groupId><artifactId>p</artifactId>\
             <dependencies>{}</dependencies></plugin></plugins></build>",
            maven_dep(&vendored)
        );
        // Control: nothing references the vendored version — superseded.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_maven_vendor_ledger(root).await;
        write_maven_hosted_pom(root, "").await;
        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec![MAVEN_PURL.to_string()],
            "{takeover:?}"
        );

        // Left only in a build plugin's dependencies.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_maven_vendor_ledger(root).await;
        write_maven_hosted_pom(root, &plugin).await;
        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(takeover, OverlapTakeover::default());

        // A Maven config the reader cannot read (a directory).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_maven_vendor_ledger(root).await;
        write_maven_hosted_pom(root, "").await;
        tokio::fs::create_dir_all(root.join(".mvn/maven.config"))
            .await
            .unwrap();
        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(takeover, OverlapTakeover::default());
    }

    // ---- takeover DIRECTION follows the live lock, not the command ---------

    /// Like [`write_vendor_ledger`] but each entry records wiring the
    /// `package-lock.json` — the file the direction check reads to see whether
    /// the lock still points at the committed `.socket/vendor/` artifact —
    /// and names the artifact the npm backend writes for the package
    /// (`<name>-<version>.tgz`, what [`write_lock_pointing_at_vendored`]
    /// wires).
    async fn write_vendor_ledger_wired(root: &Path, purls: &[&str]) {
        use socket_patch_core::utils::purl::purl_name_version;
        let entries: serde_json::Map<String, serde_json::Value> = purls
            .iter()
            .map(|purl| {
                let (name, version) = purl_name_version(purl).expect("pkg:npm/<name>@<version>");
                (
                    (*purl).to_string(),
                    serde_json::json!({
                        "ecosystem": "npm",
                        "basePurl": purl,
                        "uuid": TAKEOVER_UUID,
                        "artifact": {
                            "path": format!(
                                ".socket/vendor/npm/{TAKEOVER_UUID}/{name}-{version}.tgz"
                            ),
                        },
                        "wiring": [{
                            "file": "package-lock.json",
                            "kind": "npm_lock_entry",
                            "action": "rewritten",
                        }],
                    }),
                )
            })
            .collect();
        let state = serde_json::json!({ "version": 1, "entries": entries });
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(
            dir.join("state.json"),
            serde_json::to_string_pretty(&state).unwrap(),
        )
        .await
        .unwrap();
    }

    /// A `package-lock.json` whose single dep resolves to the committed
    /// `.socket/vendor/` artifact — vendored is what the lock actually wires.
    async fn write_lock_pointing_at_vendored(root: &Path, name: &str, version: &str) {
        let lock = serde_json::json!({
            "name": "app",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "app", "version": "0.0.0" },
                format!("node_modules/{name}"): {
                    "version": version,
                    "resolved": format!(
                        "file:.socket/vendor/npm/{TAKEOVER_UUID}/{name}-{version}.tgz"
                    ),
                },
            },
        });
        tokio::fs::write(
            root.join("package-lock.json"),
            serde_json::to_string_pretty(&lock).unwrap(),
        )
        .await
        .unwrap();
    }

    /// A `package-lock.json` whose single dep resolves to the hosted patch
    /// server — hosted is what the lock actually wires (the artifact url
    /// carries the patch uuid, like every url the hosted rewriter writes).
    async fn write_lock_pointing_at_hosted(root: &Path, name: &str, version: &str) {
        let lock = serde_json::json!({
            "name": "app",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "app", "version": "0.0.0" },
                format!("node_modules/{name}"): {
                    "version": version,
                    "resolved": format!(
                        "https://patch.socket.dev/patch/npm/{name}/{version}/tok/{TAKEOVER_UUID}/\
                         {name}-{version}.tgz"
                    ),
                    "integrity": format!("sha512-{}", "a".repeat(86)),
                },
            },
        });
        tokio::fs::write(
            root.join("package-lock.json"),
            serde_json::to_string_pretty(&lock).unwrap(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hosted_flow_stays_silent_when_the_lock_still_points_at_vendored() {
        // The vendored ledger (and a pre-v5 redirect ledger) claim minimist,
        // but the LIVE lockfile resolves it to the committed
        // `.socket/vendor/` artifact — vendored is live and no hosted pin
        // exists. A hosted dry-run/no-op must NOT emit
        // `redirect_supersedes_vendored`, which would point cleanup at the
        // LIVE vendored ledger; nor is there any hosted state to call stale.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_redirect_ledger(root, &["pkg:npm/minimist@1.2.2"]).await;
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        write_lock_pointing_at_vendored(root, "minimist", "1.2.2").await;

        assert!(overlapping_purls(&common_at(root), root).await.is_empty());
        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default(),
            "a vendored lock leaves no hosted pin to overlap"
        );
    }

    #[tokio::test]
    async fn hosted_lock_classifies_the_vendored_ledger_as_superseded() {
        // The vendored ledger claims minimist, but the LIVE lockfile resolves
        // it to the hosted patch server — hosted is live, so the vendored
        // ledger is the stale one.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;

        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()]
        );
        assert!(takeover.vendored.is_empty(), "{takeover:?}");
    }

    /// The takeover classifier runs after every hosted rewrite, so it must
    /// not re-walk the lockfiles when no vendored ledger entry could
    /// overlap (the hosted common case), and walks them once otherwise
    /// (#993: it used to discover twice — once for the hosted pins, once
    /// for liveness — and even with no vendored ledger at all).
    #[tokio::test]
    async fn takeover_classifier_discovers_at_most_once() {
        let discoveries = || crate::commands::DISCOVERIES.with(|n| n.get());
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;

        // No vendored ledger, then an empty one: nothing to overlap.
        for write_empty in [false, true] {
            if write_empty {
                socket_patch_core::vendor::save_state(root, &VendorState::new())
                    .await
                    .unwrap();
            }
            let before = discoveries();
            assert_eq!(
                classify_overlap_takeover(&common_at(root), root).await,
                OverlapTakeover::default()
            );
            assert_eq!(discoveries(), before, "no vendored entry, no discovery");
        }

        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        let before = discoveries();
        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(discoveries(), before + 1, "one discovery serves both sides");
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()]
        );
    }

    #[tokio::test]
    async fn half_migrated_locks_naming_both_stay_silent() {
        // One lockfile pins minimist hosted while another still routes it to
        // the committed vendored artifact: the raw overlap fires, but neither
        // direction is proven, so the classifier stays silent rather than
        // guess from which command is running.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        write_lock_pointing_at_vendored(root, "minimist", "1.2.2").await;
        write_hosted_yarn_lock(root, TAKEOVER_UUID).await;

        assert_eq!(
            overlapping_purls(&common_at(root), root).await,
            vec!["pkg:npm/minimist@1.2.2".to_string()]
        );
        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default(),
            "both sides live ⇒ no directional warning"
        );
    }

    // ---- remediation is per-package and non-destructive ---------------------

    #[test]
    fn takeover_detail_remediation_is_per_package_and_non_destructive() {
        // Cleanup must be scoped per named package: whole-tree deletion would
        // destroy live data for packages the takeover did not touch.
        let purls = vec!["pkg:npm/minimist@1.2.2".to_string()];

        let hosted = mode_takeover_detail(&purls);
        // The sanctioned per-purl cleanup command…
        assert!(
            hosted.contains("socket-patch remove <purl>"),
            "hosted remediation must be per-package: {hosted}"
        );
        // …never whole-tree deletion, and never a blanket revert (which would
        // mass-revert unrelated still-live vendored packages).
        assert!(
            !hosted.contains("delete the orphaned"),
            "hosted remediation must not advise tree deletion: {hosted}"
        );
        assert!(
            hosted.contains("Do not delete the whole"),
            "hosted remediation must warn against tree deletion: {hosted}"
        );
        assert!(
            !hosted.contains("vendor --revert` before redirecting"),
            "hosted remediation must not advise a blanket revert: {hosted}"
        );
    }

    #[test]
    fn hosted_remediation_states_removes_full_blast_radius() {
        // `socket-patch remove <purl>` also deletes the package's
        // `.socket/manifest.json` entry; the hosted text must say so.
        let purls = vec!["pkg:npm/minimist@1.2.2".to_string()];
        let hosted = mode_takeover_detail(&purls);

        assert!(
            !hosted.contains("drops only that entry"),
            "hosted remediation must not understate `remove`: {hosted}"
        );
        assert!(
            hosted.contains("`.socket/manifest.json`"),
            "hosted remediation must name the manifest entry `remove` deletes: {hosted}"
        );
        // …and must place the LIVE hosted patch (the lockfile pin itself —
        // v5 keeps no hosted ledger), so "manifest entry deleted" does not
        // read as "the hosted patch was dropped too".
        assert!(
            hosted.contains("recorded in the lockfile itself"),
            "hosted remediation must say where the live hosted patch lives: {hosted}"
        );
    }

    // ---- hosted-proof gaps: other hosts and lock formats -------------------

    /// A grant token as it appears between the host and the patch uuid in
    /// hosted artifact URLs.
    const TAKEOVER_TOKEN: &str = "33333333-3333-4333-8333-333333333333";

    #[tokio::test]
    async fn hosted_direction_provable_on_non_default_patch_host() {
        // Hosted artifact URLs embed the pin's patch uuid on ANY host the
        // operator configured (staging / self-hosted `--patch-server-url`
        // deployments), so the proof must not be pinned to the
        // `patch.socket.dev` hostname — but an unconfigured host is a user's
        // own dependency source, never a pin.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        let lock = serde_json::json!({
            "name": "app",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "app", "version": "0.0.0" },
                "node_modules/minimist": {
                    "version": "1.2.2",
                    "resolved": format!(
                        "https://patches.example.com/patch/npm/{TAKEOVER_TOKEN}/{TAKEOVER_UUID}/minimist-1.2.2.tgz"
                    ),
                    "integrity": format!("sha512-{}", "a".repeat(86)),
                },
            },
        });
        tokio::fs::write(
            root.join("package-lock.json"),
            serde_json::to_string_pretty(&lock).unwrap(),
        )
        .await
        .unwrap();

        let configured = GlobalArgs {
            patch_server_url: Some("https://patches.example.com".to_string()),
            ..common_at(root)
        };
        let takeover = classify_overlap_takeover(&configured, root).await;
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()],
            "a configured non-default patch host must still prove hosted is live"
        );
        assert!(takeover.vendored.is_empty(), "{takeover:?}");

        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default(),
            "an unconfigured host is not a hosted pin"
        );
    }

    #[tokio::test]
    async fn hosted_direction_provable_for_bun_url_tuple() {
        // bun records the hosted artifact as a URL 3-tuple; the pin must be
        // found there.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        tokio::fs::write(
            root.join("bun.lock"),
            format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"packages\": {{\n    \
                 \"minimist\": [\"minimist@https://patch.socket.dev/patch/npm/{TAKEOVER_TOKEN}/{TAKEOVER_UUID}/minimist-1.2.2.tgz\", {{}}, \"sha512-AAA\"],\n  \
                 }}\n}}\n"
            ),
        )
        .await
        .unwrap();

        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()],
            "a bun URL 3-tuple must prove hosted is live"
        );
        assert!(takeover.vendored.is_empty(), "{takeover:?}");
    }

    #[tokio::test]
    async fn hosted_direction_provable_for_berry_archive_url() {
        // The hosted URL lives percent-encoded in berry's `::__archiveUrl=`
        // binding. The uuid survives encoding verbatim, so the pin must be
        // found there.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        tokio::fs::write(
            root.join("yarn.lock"),
            format!(
                "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
                 \"minimist@npm:1.2.2\":\n  version: 1.2.2\n  \
                 resolution: \"minimist@npm:1.2.2::__archiveUrl=https%3A%2F%2Fpatch.socket.dev%2Fpatch%2Fnpm%2F{TAKEOVER_TOKEN}%2F{TAKEOVER_UUID}%2Fminimist-1.2.2.tgz\"\n"
            ),
        )
        .await
        .unwrap();

        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()],
            "a berry __archiveUrl binding must prove hosted is live"
        );
        assert!(takeover.vendored.is_empty(), "{takeover:?}");
    }

    #[tokio::test]
    async fn hosted_direction_provable_for_berry_tarball_locator() {
        // Today's berry pin is the plain tarball-URL locator (#404).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_vendor_ledger_wired(root, &["pkg:npm/minimist@1.2.2"]).await;
        tokio::fs::write(
            root.join("yarn.lock"),
            format!(
                "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\
                 \"minimist@npm:1.2.2\":\n  version: 1.2.2\n  \
                 resolution: \"minimist@https://patch.socket.dev/patch/npm/{TAKEOVER_TOKEN}/{TAKEOVER_UUID}/minimist-1.2.2.tgz\"\n"
            ),
        )
        .await
        .unwrap();

        let takeover = classify_overlap_takeover(&common_at(root), root).await;
        assert_eq!(
            takeover.redirect,
            vec!["pkg:npm/minimist@1.2.2".to_string()],
            "a berry tarball locator must prove hosted is live"
        );
        assert!(takeover.vendored.is_empty(), "{takeover:?}");
    }

    #[tokio::test]
    async fn vendored_path_uuid_is_not_a_hosted_pin() {
        // The vendored wiring embeds the SAME patch uuid in its
        // `.socket/vendor/<eco>/<uuid>/` path. That occurrence must NOT read
        // as a hosted pin — the lock points at the vendored files.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_vendored(root, "minimist", "1.2.2").await;

        let state = crate::commands::hosted_state_from_lockfiles(&common_at(root), root).await;
        assert!(
            state.records.is_empty(),
            "a vendored-path uuid must not be a hosted pin: {:?}",
            state.records.keys().collect::<Vec<_>>()
        );
    }

    // ---- takeover detection degradation: corrupt / probe-less state --------

    #[tokio::test]
    async fn corrupt_vendor_state_json_degrades_to_no_overlap() {
        // A hand-corrupted (or torn mid-write) `.socket/vendor/state.json`
        // must classify like a missing one: this path only feeds takeover
        // WARNINGS, and the vendored write paths hard-error on corruption
        // themselves. A hosted pin alone must not produce a spurious overlap.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_lock_pointing_at_hosted(root, "minimist", "1.2.2").await;
        let dir = root.join(".socket/vendor");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("state.json"), "not-json {{{")
            .await
            .unwrap();

        assert!(
            overlapping_purls(&common_at(root), root).await.is_empty(),
            "a corrupt vendor ledger must degrade to no-overlap"
        );
        assert_eq!(
            classify_overlap_takeover(&common_at(root), root).await,
            OverlapTakeover::default(),
            "no overlap ⇒ no directional classification"
        );
    }

    #[tokio::test]
    async fn cargo_overlap_with_no_lock_to_probe_stays_silent() {
        // The vendored ledger (and a pre-v5 redirect ledger) claim the cargo
        // purl but there is NO Cargo.lock (a fresh checkout / deleted lock):
        // discovery finds no hosted pin, so nothing overlaps and the
        // classifier stays silent rather than guess.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_redirect_ledger(root, &[CARGO_PURL]).await;
        write_cargo_vendor_ledger(root).await;

        let common = cargo_common_at(root);
        assert!(
            overlapping_purls(&common, root).await.is_empty(),
            "no lock ⇒ no hosted pin ⇒ no overlap"
        );
        assert_eq!(
            classify_overlap_takeover(&common, root).await,
            OverlapTakeover::default(),
            "no Cargo.lock ⇒ neither direction proven ⇒ silent"
        );
    }

    // ---- hostile-ledger tamper guards (path traversal) ----------------------
    // The ledgers are committed files an attacker can edit: a recorded
    // lockfile name must never make the wiring probes READ outside the
    // project root. With nothing discovered the hosted probe and the
    // vendored prune GC's keep check fall back to the ledger's recorded
    // files, which is the path under test; vendored LIVENESS reads no file
    // the ledger names at all.

    #[tokio::test]
    async fn hosted_wiring_text_proof_never_reads_outside_the_project() {
        // The escaping file EXISTS and carries the record uuid — it would
        // prove hosted wiring were it read. The `../` guard must skip it.
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(
            outer.path().join("escape.lock"),
            format!("resolved https://patch.socket.dev/x/{TAKEOVER_UUID}/m.tgz\n"),
        )
        .await
        .unwrap();

        let nothing_discovered = socket_patch_core::vex::discover::Discovery::default();
        assert!(
            !nothing_discovered
                .redirect_record_live(
                    &root,
                    "pkg:npm/minimist@1.2.2",
                    TAKEOVER_UUID,
                    &["../escape.lock"],
                    &mut Some(Vec::new()),
                )
                .await,
            "a '../'-escaping ledger path must never be read"
        );

        // Positive control: the SAME content inside the project proves the
        // wiring — so the negative above is the guard, not a missing file.
        tokio::fs::write(
            root.join("inside.lock"),
            format!("resolved https://patch.socket.dev/x/{TAKEOVER_UUID}/m.tgz\n"),
        )
        .await
        .unwrap();
        assert!(
            nothing_discovered
                .redirect_record_live(
                    &root,
                    "pkg:npm/minimist@1.2.2",
                    TAKEOVER_UUID,
                    &["inside.lock"],
                    &mut Some(Vec::new()),
                )
                .await,
            "the identical in-project file must prove hosted wiring"
        );
    }

    #[tokio::test]
    async fn vendored_wiring_probe_never_reads_outside_the_project() {
        let marker = socket_patch_core::vendor::path::vendor_uuid_dir_rel("npm", TAKEOVER_UUID)
            .expect("npm has a vendor dir mapping");
        let entry_json = |wiring_file: &str| {
            serde_json::json!({
                "ecosystem": "npm",
                "basePurl": "pkg:npm/minimist@1.2.2",
                "uuid": TAKEOVER_UUID,
                "artifact": {
                    "path": format!("{marker}/minimist-1.2.2.tgz"),
                },
                "wiring": [{
                    "file": wiring_file,
                    "kind": "npm_lock_entry",
                    "action": "rewritten",
                }],
            })
        };

        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();
        // The escaping file EXISTS and contains the vendored marker.
        tokio::fs::write(
            outer.path().join("escape.lock"),
            format!("resolved file:{marker}/minimist-1.2.2.tgz\n"),
        )
        .await
        .unwrap();

        let escaping: socket_patch_core::vendor::VendorEntry =
            serde_json::from_value(entry_json("../escape.lock")).unwrap();
        let nothing_discovered = socket_patch_core::vex::discover::Discovery::default();
        assert!(
            !nothing_discovered.vendor_entry_live(&root, &escaping).await,
            "a '../'-escaping wiring file must never be read"
        );
        assert_eq!(
            nothing_discovered
                .vendor_entry_in_use(&root, &escaping)
                .await,
            None,
            "nor may it keep the entry in use: undecided, as with no wiring recorded"
        );

        // Same content under an in-project name the ledger supplies: the
        // prune GC keeps the entry (the positive control for the guard
        // above), but a ledger-named file is no liveness proof.
        tokio::fs::write(
            root.join("inside.lock"),
            format!("resolved file:{marker}/minimist-1.2.2.tgz\n"),
        )
        .await
        .unwrap();
        let in_project: socket_patch_core::vendor::VendorEntry =
            serde_json::from_value(entry_json("inside.lock")).unwrap();
        assert_eq!(
            nothing_discovered
                .vendor_entry_in_use(&root, &in_project)
                .await,
            Some(true),
            "the identical in-project wiring file keeps the entry from the prune GC"
        );
        assert!(
            !nothing_discovered
                .vendor_entry_live(&root, &in_project)
                .await,
            "raw text never proves vendored wiring: only a discovered reference does"
        );
    }

    /// A failed embedded VEX's discovery diagnostics reach the scan
    /// envelope's top-level `warnings[]`, after any already there; an empty
    /// list adds nothing.
    #[test]
    fn vex_error_warnings_append_to_scan_json() {
        let w = RunWarning::new("lockfile_unparseable", "pnpm-lock.yaml: bad");
        let mut env = Envelope::new(JsonCommand::Scan);
        append_vex_error_warnings(&mut env, &[]);
        assert!(env.to_value().get("warnings").is_none());
        env.warn("pnp", "d");
        append_vex_error_warnings(&mut env, std::slice::from_ref(&w));
        let codes: Vec<&str> = env.warnings.iter().map(|w| w.code.as_str()).collect();
        assert_eq!(codes, ["pnp", "lockfile_unparseable"]);
    }
}
