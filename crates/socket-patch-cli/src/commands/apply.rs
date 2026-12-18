use clap::Args;
use socket_patch_core::crawlers::ruby_crawler::{
    config_path_ignored_warning, stale_plugin_registration_warning,
};
use socket_patch_core::crawlers::{
    bun_uses_global_store, detect_npm_pkg_manager, Ecosystem, NpmPkgManager, RubyCrawler,
};
use socket_patch_core::manifest::operations::{manifest_exists, read_manifest};
use socket_patch_core::manifest::schema::{PatchFileInfo, PatchManifest, PatchRecord};
use socket_patch_core::patch::apply::{
    apply_package_patch, gem_copy_holds_earlier_patch, verify_file_content, verify_file_patch,
    ApplyFailureCause, ApplyResult, MismatchPolicy, PatchSources, VerifyStatus,
};
use socket_patch_core::patch::apply_lock::LockGuard;
use socket_patch_core::patch::gem_ext;
use socket_patch_core::patch::redirect::golang_local::{
    apply_go_redirect, reconcile_go_redirects, verify_go_redirect_state,
};
use socket_patch_core::patch::sidecars::{
    maven as maven_sidecars, nuget_signing, SidecarAdvisoryCode, SidecarRecord,
};
use socket_patch_core::telemetry::{track_patch_applied, track_patch_apply_failed, TelemetryAuth};
use socket_patch_core::utils::nuget_output_copies::{self, Held, PatchedPackage};
use socket_patch_core::utils::purl::parse_golang_purl;
use socket_patch_core::utils::purl::{normalize_purl, strip_purl_qualifiers};
use socket_patch_core::utils::purl_key::PurlKey;
use socket_patch_core::vendor::purl_keys_cover;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::args::{apply_env_toggles, is_local_go, GlobalArgs, RunApiClient};
use crate::commands::fetch_stage::{stage_patch_sources, StageOutcome};
use crate::commands::lock_cli::acquire_or_emit;
use crate::commands::stale_patch::{self, StalePatch};
use crate::commands::superseded_record::{self, Superseded, SupersededRecord};
use crate::commands::vex::{
    generate_vex_from_manifest_path, generate_vex_without_manifest, ManifestlessVex, VexEmbedArgs,
};
use crate::ecosystem_dispatch::{
    boxed, distinct_install_dirs, distinct_npm_copies, find_all_packages_for_purls,
    partition_purls, unsupported_ecosystem_report, unsupported_keys, JvmScope, UnsupportedKey,
};
use crate::json_envelope::{
    AppliedVia, Command, Envelope, EnvelopeError, PatchAction, PatchEvent, PatchEventFile,
    RunWarning, Status, VexSummary,
};
use crate::ui::plural;

/// Files whose pre-apply content matched NEITHER hash and were (or would
/// be) overwritten with the verified patched content — the promoted
/// verify signature `apply_package_patch` leaves behind under the default
/// mismatch policy.
fn mismatch_overwritten_files(result: &ApplyResult) -> Vec<String> {
    result
        .files_verified
        .iter()
        .filter(|v| {
            v.status == VerifyStatus::Ready
                && v.expected_hash.is_some()
                && v.current_hash != v.expected_hash
        })
        .map(|v| v.file.clone())
        .collect()
}

/// Surface one mismatch-overwrite per file on stderr (human mode).
fn warn_mismatch_overwrites(result: &ApplyResult, common: &GlobalArgs) {
    if common.json || common.silent {
        return;
    }
    for file in mismatch_overwritten_files(result) {
        eprintln!(
            "{}",
            format_mismatch_warning(&normalize_purl(&result.package_key), &file, common.dry_run)
        );
    }
}

/// The human stderr line for one mismatch-overwritten file. A dry run
/// wrote nothing, so it says what *would* happen.
fn format_mismatch_warning(purl: &str, file: &str, dry_run: bool) -> String {
    let what = if dry_run { "would apply" } else { "applied" };
    format!(
        "Warning: {purl} {file} did not match the patch's \
         expected original content; {what} the full verified patched content instead \
         (pass --strict to fail on mismatches)"
    )
}

/// The JSON event detail for one mismatch-overwritten file (tense follows
/// `dry_run`, like [`format_mismatch_warning`]).
fn mismatch_event_detail(file: &str, dry_run: bool) -> String {
    let what = if dry_run { "would be" } else { "was" };
    format!(
        "{file} did not match the patch's expected original content; the full verified \
         patched content {what} applied"
    )
}

/// Whether another of a gem's `copies` sits in the same gem home as `copy`:
/// two builds of one gem version (`x-1.0/` and `x-1.0-<platform>/`)
/// installed side by side.
pub(crate) fn has_build_sibling(copy: &Path, copies: &[PathBuf]) -> bool {
    copies
        .iter()
        .any(|other| other != copy && other.parent() == copy.parent())
}

/// One `content_mismatch_overwritten` run warning per mismatch-overwritten
/// file across `results`, in the event detail's words prefixed with the
/// package purl — what a nested apply hands back to `get` / `scan --mode
/// agent` (#1004).
fn mismatch_overwrite_warnings(results: &[ApplyResult], dry_run: bool) -> Vec<RunWarning> {
    results
        .iter()
        .flat_map(|r| {
            let purl = normalize_purl(&r.package_key);
            mismatch_overwritten_files(r)
                .into_iter()
                .map(move |file| RunWarning {
                    code: "content_mismatch_overwritten".to_string(),
                    detail: format!("{purl}: {}", mismatch_event_detail(&file, dry_run)),
                })
        })
        .collect()
}

/// Unknown local changes fail closed unless explicitly approved; content an
/// earlier Socket patch wrote is not a local change (patch updates). --force
/// is existing explicit consent for file drift; declared patches have a
/// separate gate that requires --allow-patch-conflicts even with --force.
fn mismatch_policy(force: bool, strict: bool, allow_patch_conflicts: bool) -> MismatchPolicy {
    if force {
        MismatchPolicy::Force
    } else if strict {
        MismatchPolicy::Strict
    } else if allow_patch_conflicts {
        MismatchPolicy::Warn
    } else {
        MismatchPolicy::SocketContent
    }
}

#[derive(Args)]
pub struct ApplyArgs {
    #[command(flatten)]
    pub common: GlobalArgs,

    /// Skip pre-application hash verification (apply even if package version differs).
    #[arg(
        short = 'f',
        long,
        default_value_t = false,
        value_parser = crate::args::parse_bool_flag,
    )]
    pub force: bool,

    /// Read-only: verify that every manifest patch is in place (each
    /// installed copy hashes to the patched bytes; Go: the committed
    /// `replace`-redirects match the manifest), exiting non-zero on drift.
    /// For CI / GitHub-App auditing. Lock-free and offline-safe: it never
    /// fetches or writes. Vendored patches are `vendor --check`'s job.
    #[arg(
        long = "check",
        default_value_t = false,
        value_parser = crate::args::parse_bool_flag,
    )]
    pub check: bool,

    /// On a successful apply, also generate an OpenVEX 0.2.0 document.
    /// `--vex <path>` is the trigger; the `--vex-*` knobs mirror the
    /// standalone `vex` command. A requested-but-failed VEX makes the
    /// whole command exit non-zero even when patches applied cleanly.
    #[command(flatten)]
    pub vex: VexEmbedArgs,

    /// Set when `get` / `scan --mode agent` runs this apply as its last
    /// step (`None` for the `apply` command itself). Not a CLI flag.
    #[arg(skip)]
    pub nested: Option<NestedApply>,
}

/// What a nested apply knows about the command that runs it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NestedApply {
    /// The caller runs under `--json`. The nested run itself is never JSON
    /// (one envelope per command), but the caller's stdout is, so the
    /// nested run's human error lines stay off stderr too.
    pub caller_json: bool,
    /// Report the manifest entries the user-patch gate skips: the caller
    /// (`get`) checked only its own selection. `scan` already reported
    /// every protected installed package, so it passes `false`.
    pub report_user_patch_skips: bool,
    /// The command the user ran (`scan`, `get`): what the nested run's
    /// telemetry reports as its command.
    pub command: &'static str,
    /// The caller prunes the manifest right after this apply (`scan
    /// --prune` / `--sync`): the stale records it skips are about to be
    /// removed, so it does not ask the user to remove them.
    pub prune_follows: bool,
}

impl ApplyArgs {
    /// Whether this run names the stale patches it skips with the command
    /// that removes them: not when the command that runs it prunes them
    /// next. Their `skipped` events and telemetry stand either way.
    fn announces_stale(&self) -> bool {
        !self.nested.is_some_and(|nested| nested.prune_follows)
    }
}

impl ApplyArgs {
    /// Whether human-readable error lines go to stderr: never under
    /// `--json` (the envelope is the channel), always otherwise — errors
    /// are exempt from `--silent`.
    fn prints_errors(&self) -> bool {
        !self.common.json && !self.nested.is_some_and(|n| n.caller_json)
    }
}

// ── local-go redirect helpers ────────────────────────────────────────────────
// In local mode a `pkg:golang/…` PURL redirects to a project-local patched copy under `.socket/go-patches/` wired via
// a `go.mod` `replace` directive.

/// Whether this run can touch `eco`'s LOCAL install tree at all: local mode
/// (a `--global` / `--global-prefix` run crawls a different tree, so the
/// checkout says nothing about what it will patch) with the ecosystem not
/// filtered out by `--ecosystems`. The filter check is the exact `cli_name`
/// match `partition_purls` applies — clap admits no alias or case variant —
/// so a scope decided here can never diverge from the crawl scope. Gates
/// the local-go reconcile / `--check` (golang) and the yarn-PnP refusal
/// (npm: the refusal is about THIS run's packages living inside
/// `.yarn/cache/*.zip`, so a run that never crawls the checkout's
/// `node_modules` must not be refused by its layout).
fn eco_in_local_scope(common: &GlobalArgs, eco: Ecosystem) -> bool {
    !common.is_global() && common.ecosystem_selected(eco)
}

/// Materialise a local-go redirect for `purl`, or `None` if `purl` isn't a
/// local-go target (the caller then falls back to in-place apply, i.e. the
/// `--global` module-cache path).
async fn try_local_go_apply(
    purl: &str,
    pkg_path: &Path,
    patch: &PatchRecord,
    sources: &PatchSources<'_>,
    common: &GlobalArgs,
    policy: MismatchPolicy,
) -> Option<ApplyResult> {
    if !is_local_go(purl, common) {
        return None;
    }
    // NOTE: vendor ownership is enforced upstream for every ecosystem —
    // `apply_patches_inner` synthesizes a `Skipped`/`vendored` result and
    // never routes a vendored purl here, so this function only sees
    // modules the implicit apply actually owns.
    // `pkg_path` is the pristine, case-encoded module-cache dir; `module`/
    // `version` are the decoded PURL components keying the copy + `replace`.
    let (module, version) = parse_golang_purl(purl)?;
    let (module, version) = (&*module, &*version);
    Some(
        apply_go_redirect(
            purl,
            module,
            version,
            pkg_path,
            &common.cwd,
            socket_patch_core::vendor::go_mod_edit::GO_PATCHES_DIR,
            &patch.files,
            sources,
            common.dry_run,
            policy,
        )
        .await,
    )
}

/// Before the apply loop: prune local-go redirects whose patches were
/// dropped from the manifest. No-op unless local go is in scope. An orphan
/// whose directive cannot be dropped (go.sum conflicts with its saved
/// upstream checksum, say) is kept, and comes back as a failed result: the
/// run fails, but every other patch still applies.
async fn reconcile_local_go(
    args: &ApplyArgs,
    target_manifest_purls: &HashSet<String>,
) -> Vec<ApplyResult> {
    let common = &args.common;
    if !eco_in_local_scope(common, Ecosystem::Golang) {
        return Vec::new();
    }
    let desired: HashSet<String> = target_manifest_purls
        .iter()
        .filter(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Golang))
        .cloned()
        .collect();
    let reconciled = reconcile_go_redirects(&common.cwd, &desired, common.dry_run).await;
    let removed = reconciled.removed;
    if !removed.is_empty() && !common.silent && !common.json {
        let verb = if common.dry_run {
            "Would remove"
        } else {
            "Removed"
        };
        println!(
            "{verb} {}:",
            plural(
                removed.len(),
                "stale Go patch redirect",
                "stale Go patch redirects"
            )
        );
        for purl in &removed {
            println!("  {purl}");
        }
    }
    reconciled
        .failed
        .into_iter()
        .map(|(purl, error)| {
            // Errors print even under --silent.
            if args.prints_errors() {
                eprintln!("{}", format_patch_failure(&purl, &error));
            }
            let package_path = parse_golang_purl(&purl)
                .map(|(module, version)| {
                    socket_patch_core::patch::redirect::golang_local::copy_dir_for(
                        &common.cwd,
                        socket_patch_core::vendor::go_mod_edit::GO_PATCHES_DIR,
                        &module,
                        &version,
                    )
                })
                .unwrap_or_else(|| common.cwd.clone());
            ApplyResult {
                package_key: purl,
                package_path: package_path.display().to_string(),
                success: false,
                files_verified: Vec::new(),
                files_patched: Vec::new(),
                applied_via: HashMap::new(),
                error: Some(error),
                sidecar: None,
                cause: None,
            }
        })
        .collect()
}

/// The purl keys `socket-patch vendor` owns among this run's copies
/// ([`vendor_owned_keys`](crate::commands::vendor_owned_keys)), and the
/// `vendor_state_unreadable` warning when the ledger cannot be read.
///
/// An unreadable ledger still degrades to "nothing vendored": `apply` runs
/// unattended after every install and must keep patching an agent-only
/// project that never had a readable ledger to lose. But a run that could
/// not tell what `vendor` owns says so, as `rollback` and `remove` do,
/// instead of patching (or checking) vendored packages in place unseen.
async fn vendor_ownership(common: &GlobalArgs) -> (HashSet<PurlKey>, Option<RunWarning>) {
    let (ledger, warning) =
        match socket_patch_core::vendor::load_state(&common.project_root()).await {
            Ok(state) => (state.purl_keys(), None),
            Err(e) => (
                HashSet::new(),
                Some(RunWarning::new(
                    "vendor_state_unreadable",
                    format!(
                        "cannot read .socket/vendor/state.json: {e}; packages managed by \
                         `socket-patch vendor` could not be told apart, so every manifest \
                         patch was treated as an in-place patch. Restore the ledger from \
                         version control"
                    ),
                )),
            ),
        };
    (
        crate::commands::vendor_owned_keys(common, &ledger).await,
        warning,
    )
}

/// One failed result per manifest key that is not a purl at all
/// ([`UnsupportedKey::NotAPurl`]). No crawler, in this CLI or a newer one,
/// can match such a key to a package, so its patch is never applied: the
/// run fails naming it instead of dropping it from the partition unseen.
fn invalid_key_failures(args: &ApplyArgs, manifest_purls: &[String]) -> Vec<ApplyResult> {
    unsupported_keys(&args.common, manifest_purls)
        .into_iter()
        .filter(|(_, kind)| *kind == UnsupportedKey::NotAPurl)
        .map(|(key, kind)| {
            let error = kind.detail(&key);
            // Errors print even under --silent.
            if args.prints_errors() {
                eprintln!("{}", format_patch_failure(&key, &error));
            }
            ApplyResult {
                package_key: key,
                package_path: String::new(),
                success: false,
                files_verified: Vec::new(),
                files_patched: Vec::new(),
                applied_via: HashMap::new(),
                error: Some(error),
                sidecar: None,
                cause: None,
            }
        })
        .collect()
}

/// Read-only verification that the manifest's patches are in place, for CI
/// / GitHub-App auditing. Lock-free, fetch-free, offline-safe, and it never
/// writes. Exits 0 when in sync, 1 on drift.
///
/// Two audits, over the in-scope (`--ecosystems`) manifest entries that are
/// not vendor-owned (`vendor --check` audits those):
///
/// * local Go patches: the committed `.socket/go-patches/` copies and
///   `go.mod` `replace` directives ([`verify_go_redirect_state`]); and, for
///   every in-scope Go patch (vendor-owned ones too), the native `vendor/`
///   tree a default build compiles and the consumer-sync state;
/// * every other patch: each installed copy must hash to the record's
///   `afterHash` — the same verifier `vex` attests with
///   ([`applied_patches_with_copies`](socket_patch_core::vex::applied_patches_with_copies)),
///   over the same copy lookup. A release variant (a qualified purl) is
///   judged only on the copies holding its distribution, as `apply` patches
///   it. A package with no installed copy is skipped, as `apply` skips it.
async fn run_check(args: &ApplyArgs, manifest_path: &Path) -> i32 {
    let manifest = match read_manifest(manifest_path).await {
        Ok(Some(m)) => m,
        // The caller already confirmed the manifest file exists. `Ok(None)` means
        // it vanished since (TOCTOU) → nothing to verify. An `Err` means it exists
        // but is unreadable/corrupt: fail-closed (report drift) rather than
        // silently passing — the guard treats exit 0 as "in sync".
        Ok(None) => {
            // Same answer as the no-manifest exit in `run`.
            if args.common.json {
                let mut env = Envelope::new(Command::Apply);
                env.status = Status::NoManifest;
                env.dry_run = args.common.dry_run;
                println!("{}", env.to_pretty_json());
            }
            return 0;
        }
        Err(e) => return refuse_unreadable_manifest(args, manifest_path, &e),
    };

    // (purl_or_name, reason_code, detail) for each drift.
    let mut drifts: Vec<(String, String, String)> = Vec::new();
    let mut checked: usize = 0;

    // The `apply` scope: `--ecosystems`, minus vendor-owned purls (matched
    // exactly as `apply` matches them; the ledger owns the PROJECT's
    // copies only, so a global check verifies every in-scope copy but the
    // project's own NuGet install, #489).
    let manifest_purls: Vec<String> = manifest.patches.keys().cloned().collect();
    let in_scope: HashSet<String> =
        partition_purls(&manifest_purls, args.common.ecosystems.as_deref())
            .into_values()
            .flatten()
            .collect();
    let (vendored, ledger_warning) = vendor_ownership(&args.common).await;
    let owned_by_apply = |purl: &str| in_scope.contains(purl) && !purl_keys_cover(&vendored, purl);
    // Advisories that never decide the exit: stderr here, the envelope's
    // `warnings[]` under --json.
    let mut check_warnings: Vec<RunWarning> = ledger_warning.into_iter().collect();

    // Records no crawler here can look for are verified by nothing below.
    // One of an ecosystem this CLI does not support is reported unchecked
    // (the result line must not read "in sync" over it); a key that is not
    // a purl can never be verified, which is drift.
    let unsupported = unsupported_keys(&args.common, &manifest_purls);
    for (key, kind) in &unsupported {
        if *kind == UnsupportedKey::NotAPurl {
            let detail = format!("{key}: {}", kind.detail(key));
            drifts.push((key.clone(), kind.code().to_string(), detail));
        }
    }
    let unchecked_events = match unsupported_ecosystem_report(&unsupported, "checked") {
        Some((events, warning)) => {
            check_warnings.push(warning);
            events
        }
        None => Vec::new(),
    };
    if !args.common.json && !args.common.silent {
        for warning in &check_warnings {
            eprintln!("Warning: {}", warning.detail);
        }
    }

    {
        use socket_patch_core::patch::redirect::golang_local::Drift as GoDrift;
        if eco_in_local_scope(&args.common, Ecosystem::Golang) {
            let desired: HashSet<String> = manifest
                .patches
                .keys()
                .filter(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Golang))
                .filter(|p| !purl_keys_cover(&vendored, p))
                .cloned()
                .collect();
            checked += desired.len();
            if let Err(ds) = verify_go_redirect_state(&args.common.cwd, &manifest, &desired).await {
                for d in &ds {
                    let id = match d {
                        GoDrift::MissingCopy { purl }
                        | GoDrift::StaleCopy { purl, .. }
                        | GoDrift::MissingReplace { purl }
                        | GoDrift::WrongReplacePath { purl, .. }
                        | GoDrift::ResolvedVersionMismatch { purl, .. }
                        | GoDrift::UnprovenSelection { purl, .. }
                        | GoDrift::UnprovenStaleSum { purl, .. }
                        | GoDrift::ReplaceTargetOnly { purl, .. } => purl.clone(),
                        GoDrift::OrphanReplace { module } => module.clone(),
                    };
                    drifts.push((id, "go_redirect_drift".to_string(), d.to_string()));
                }
            }
            // The redirects can be intact while the project no longer
            // builds: a committed vendor/modules.txt or the go.mod
            // requirements out of step with them (#343, #618).
            let issues = socket_patch_core::vendor::go_consumer_sync::audit(
                &args.common.cwd,
                &HashMap::new(),
            )
            .await;
            // The native vendor tree a default build compiles must carry
            // every in-scope Go patch, vendor-owned ones included. A module
            // whose modules.txt drift the audit reports is skipped: one
            // report per cause.
            let stale: HashSet<&str> = issues
                .iter()
                .filter(|issue| {
                    matches!(
                        issue,
                        socket_patch_core::vendor::go_consumer_sync::GoSyncIssue::VendorModulesTxt { .. }
                    )
                })
                .map(|issue| issue.module())
                .collect();
            let no_texts = HashMap::new();
            for (purl, record) in &manifest.patches {
                if !in_scope.contains(purl)
                    || parse_golang_purl(purl).is_some_and(|(m, _)| stale.contains(m.as_ref()))
                {
                    continue;
                }
                if let Err(detail) =
                    socket_patch_core::vendor::go_consumer_sync::verify_native_vendor_tree(
                        &args.common.cwd,
                        purl,
                        record,
                        &no_texts,
                    )
                    .await
                {
                    drifts.push((
                        purl.clone(),
                        socket_patch_core::vendor::go_consumer_sync::NATIVE_VENDOR_CODE.into(),
                        detail,
                    ));
                }
            }
            for issue in &issues {
                drifts.push((
                    issue.module().to_string(),
                    issue.code().to_string(),
                    issue.to_string(),
                ));
            }
        }
    }

    // Installed-tree patches: everything `apply` patches in place.
    let mut tree = manifest.clone();
    tree.patches
        .retain(|purl, _| owned_by_apply(purl) && !is_local_go(purl, &args.common));
    // The same PnP gate `apply` runs: a PnP tree hides every npm copy, so
    // without it each npm patch would read as not installed and pass calm.
    if matches!(
        detect_npm_pkg_manager(args.common.read_scope(), &args.common.cwd),
        NpmPkgManager::YarnBerryPnP
    ) && eco_in_local_scope(&args.common, Ecosystem::Npm)
        && manifest_targets_npm(&tree)
    {
        return refuse_yarn_pnp(args);
    }
    // The same cargo gate `apply` runs (see [`cargo_config_outside_root`]).
    if let Some(why) = cargo_config_outside_root(args, &tree) {
        return refuse_cargo_config_outside_root(args, &why, &[]);
    }
    let mut in_sync: Vec<String> = Vec::new();
    let mut not_installed: Vec<String> = Vec::new();
    // Records with a copy `apply` does not support patching yet (a
    // compiled conda build that does not hold the patch): their `skipped`
    // events, one per record and copy, and how many of the records have
    // no other copy.
    let mut not_supported: Vec<PatchEvent> = Vec::new();
    let mut skipped_copies: HashSet<String> = HashSet::new();
    let mut skipped_events: HashSet<(String, String)> = HashSet::new();
    let mut only_skipped_copies = 0usize;
    // Records with a copy that holds the build of a hosted patch the
    // lockfile wires in their place: `apply` skips them there, so those
    // copies are no drift.
    let mut superseded_records: Vec<SupersededRecord> = Vec::new();
    if !tree.patches.is_empty() {
        let (outcome, compiled_conda, other_builds, left) =
            verify_installed_tree(&args.common, &tree).await;
        superseded_records = left;
        // A copy `apply` skips as not supported yet (a compiled conda
        // build) is not drift: a warning, once per copy, as `apply` gives
        // it, and a `skipped` event per record under `--json`.
        let mut warned = HashSet::new();
        for copy in &compiled_conda.skipped {
            let warning = copy.warning();
            if warned.insert(warning) && !args.common.json && !args.common.silent {
                eprintln!("Warning: {}", copy.warning());
            }
            // One event per record and copy: the reason names the copy.
            if skipped_events.insert((copy.purl.clone(), copy.detail.clone())) {
                not_supported.push(copy.event());
            }
            skipped_copies.insert(copy.purl.clone());
        }
        in_sync = outcome.applied;
        for failed in outcome.failed {
            match failed.reason.as_str() {
                // A record whose every copy was skipped that way is not
                // supported here, which is not the same as not installed.
                "package_not_found" if skipped_copies.contains(&failed.purl) => {
                    only_skipped_copies += 1;
                }
                // Its copy holds a sibling record's patch, and `apply`
                // reports the copy under that record alone.
                "package_not_found" if compiled_conda.passed_over.contains(&failed.purl) => {}
                "package_not_found" => not_installed.push(failed.purl),
                // A zero-file record (`no_files`) is drift, not in sync:
                // nothing was hashed, and `apply` / `get` count such a
                // record as failed, so `--check` must not attest it.
                reason => {
                    let mut detail = format!("{}: {}", failed.purl, describe_check_failure(reason));
                    if reason == NO_MATCHING_VARIANT {
                        detail.push_str(&no_variant_check_remedy(
                            &args.common,
                            &failed.purl,
                            other_builds.get(&failed.purl),
                        ));
                    }
                    if reason == MULTI_RELEASE_UNPATCHED_COPY {
                        // Which jar, which class, which copy.
                        let jars = outcome.multi_release_copies.iter();
                        let jars = jars.filter(|(purl, _)| *purl == failed.purl);
                        let jars: Vec<&str> = jars.map(|(_, what)| what.as_str()).collect();
                        detail.push_str(&format!(" ({})", jars.join("; ")));
                    }
                    drifts.push((failed.purl, reason.to_string(), detail));
                }
            }
        }
        in_sync.sort();
        not_installed.sort();
        checked += in_sync.len();
    }
    drifts.sort();
    // The superseded records with no other copy: neither checked nor
    // drift, so the result line counts them on their own.
    let only_superseded = superseded_records
        .iter()
        .map(|record| record.purl.as_str())
        .filter(|purl| {
            !in_sync.iter().any(|key| key == purl) && !drifts.iter().any(|(id, _, _)| id == purl)
        })
        .collect::<HashSet<&str>>()
        .len();
    if !args.common.json && !args.common.silent {
        for record in &superseded_records {
            eprintln!("Warning: {}", record.detail());
        }
    }
    // A record with no installed copy whose package the project uses at
    // another version is stale, which is said in so many words: a patch
    // "not installed, skipped" reads as one the next install brings back.
    // It is no drift, since `apply` skips it too.
    let socket_dir = args.common.socket_dir();
    let stale =
        boxed(|| stale_patch::detect(&args.common, &manifest, &socket_dir, &not_installed)).await;
    stale_patch::without(&mut not_installed, &stale);
    print_stale_notice(args, &stale);

    // A drifting package the project patched itself is one a plain `apply`
    // skips, so the generic remedy cannot clear it: its drift names the
    // project patch and the consent the remedy needs.
    let drift_ids: Vec<&str> = drifts.iter().map(|(id, _, _)| id.as_str()).collect();
    let protected = super::user_patches::evidence(&args.common, &drift_ids).await;
    for (id, _, detail) in &mut drifts {
        if let Some(sources) = protected.get(id.as_str()) {
            detail.push_str(&format!(
                " (project patch/replacement metadata in {}; a plain `apply` leaves it untouched)",
                sources.join(", ")
            ));
        }
    }

    if drifts.is_empty() {
        if args.common.json {
            let mut env = Envelope::new(Command::Apply);
            record_check_skips(&mut env, &in_sync, &not_installed, &skipped_copies);
            for patch in &stale {
                env.record(patch.event(&args.common));
            }
            for event in not_supported {
                env.record(event);
            }
            for record in &superseded_records {
                env.record(record.event());
            }
            for event in unchecked_events {
                env.record(event);
            }
            env.warnings.extend(check_warnings);
            println!("{}", env.to_pretty_json());
        } else if !args.common.silent {
            println!(
                "{}",
                format_check_in_sync(
                    checked,
                    not_installed.len(),
                    stale.len(),
                    only_skipped_copies,
                    only_superseded,
                    unchecked_events.len()
                )
            );
        }
        0
    } else {
        if args.common.json {
            let mut env = Envelope::new(Command::Apply);
            for (id, code, detail) in &drifts {
                env.record(
                    PatchEvent::new(PatchAction::Failed, id.clone())
                        .with_reason(code.clone(), detail.clone()),
                );
            }
            record_check_skips(&mut env, &in_sync, &not_installed, &skipped_copies);
            for patch in &stale {
                env.record(patch.event(&args.common));
            }
            for event in not_supported {
                env.record(event);
            }
            // Not beside the record's own drift on another copy.
            for record in &superseded_records {
                if !drifts.iter().any(|(id, _, _)| *id == record.purl) {
                    env.record(record.event());
                }
            }
            for event in unchecked_events {
                env.record(event);
            }
            env.warnings.extend(check_warnings);
            env.mark_partial_failure();
            println!("{}", env.to_pretty_json());
        } else {
            // Drift IS the error the exit code signals — it prints even
            // under --silent ("errors only", never "nothing").
            eprintln!("Error: Patches are OUT OF SYNC:");
            for (_, _, detail) in &drifts {
                eprintln!("  {detail}");
            }
            // A go consumer-sync drift names its own go command; apply
            // cannot regenerate vendor/ or go.sum. Nor does it change a
            // copy no release variant matches, or a versioned copy of a
            // multi-release jar its patch does not list: those drifts say
            // so themselves.
            if drifts.iter().any(|(_, code, _)| {
                code != NO_MATCHING_VARIANT
                    && code != MULTI_RELEASE_UNPATCHED_COPY
                    && code != socket_patch_core::vendor::go_consumer_sync::VENDOR_MODULES_TXT_CODE
                    && code != socket_patch_core::vendor::go_consumer_sync::REQUIREMENTS_CODE
                    && code != socket_patch_core::vendor::go_consumer_sync::NATIVE_VENDOR_CODE
            }) {
                eprintln!("{}", check_remedy(&args.common, !protected.is_empty()));
            }
        }
        1
    }
}

/// The installed-tree half of `apply --check`: every copy of each purl in
/// `tree`, judged by the `vex` verifier over the `vex` copy lookup (Maven:
/// the copies a build consumes), narrowed by `apply`'s own copy rules:
///
/// * Release variants (a base whose manifest keys are qualified, e.g.
///   `?artifact_id=` / `?platform=`): each copy is matched against EVERY
///   variant of its base, as `apply` matches it, and judged only for the
///   variants it holds. A copy that holds none of them is a
///   `no_matching_variant` drift of the base — `apply` fails that copy
///   ("no matching variant found"), so `--check` must not read it as
///   "not installed". Gradle / Ivy cache dirs are exempt: `apply` treats a
///   cache dir no variant matches as not an install of the record.
/// * Gem: once a bundle-store copy exists, `gem env` fallback-home copies
///   (rvm `@global`, system gem dirs) are dropped — `apply` treats them as
///   best-effort once the store copy is patched, and an unpatched store
///   copy is drift on its own. Copies under a containment-refused
///   `.bundle/config` `BUNDLE_PATH` root are kept: Bundler loads them.
/// * PyPI: a compiled conda build is judged as `apply` treats it, per copy
///   over every record of its release (see [`CompiledCondaCopies`]): a
///   copy that holds no record's patch is dropped — `apply` skips it as
///   not supported yet, so it is not drift — and one that holds some
///   record's patch is in sync for those records and judged for no other.
async fn verify_installed_tree(
    common: &GlobalArgs,
    tree: &PatchManifest,
) -> (
    socket_patch_core::vex::VerifyOutcome,
    CompiledCondaCopies,
    HashMap<String, OtherBuilds>,
    Vec<SupersededRecord>,
) {
    use socket_patch_core::crawlers::gradle_cache::expands;
    use socket_patch_core::patch::apply::VariantSelector;
    use socket_patch_core::vex::FailedPatch;
    let purls: Vec<String> = tree.patches.keys().cloned().collect();
    let found =
        crate::ecosystem_dispatch::find_manifest_package_copies_reusing(&purls, common, true, None)
            .await;
    let mut copies = crate::commands::vex::vex_copy_sets(common, tree, &found).await;
    let compiled_conda = settle_compiled_conda_copies(tree, &mut copies).await;

    // Gem copy classes, decided exactly as `apply` decides them.
    let (gem_stores, refused_root): (Vec<PathBuf>, Option<PathBuf>) = if !common.global
        && common.global_prefix.is_none()
        && purls
            .iter()
            .any(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Gem))
    {
        let discovery = RubyCrawler::discover_bundle_stores(&common.cwd).await;
        (discovery.stores, discovery.skipped_config_root)
    } else {
        (Vec::new(), None)
    };
    if !gem_stores.is_empty() {
        for (purl, paths) in copies.iter_mut() {
            if Ecosystem::from_purl(purl) != Some(Ecosystem::Gem) {
                continue;
            }
            let in_store = |p: &PathBuf| gem_stores.iter().any(|s| p.starts_with(s));
            // Only `gem env` fallback homes are dropped: a copy under the
            // containment-refused `.bundle/config` root is the one Bundler
            // loads, so it stays verified even when a store copy matches.
            let in_refused_root =
                |p: &PathBuf| refused_root.as_ref().is_some_and(|r| p.starts_with(r));
            if paths.iter().any(in_store) {
                paths.retain(|p| in_store(p) || in_refused_root(p));
            }
        }
    }

    // Release variants, grouped per base purl over all of its keys.
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for purl in &purls {
        groups
            .entry(strip_purl_qualifiers(purl).to_string())
            .or_default()
            .push(purl.clone());
    }
    let mut unmatched: Vec<FailedPatch> = Vec::new();
    // By base purl: a gem whose stray copies are all under the records
    // of other builds alone.
    let mut other_builds: HashMap<String, OtherBuilds> = HashMap::new();
    let mut mismatched_keys: std::collections::BTreeSet<String> = Default::default();
    // The copies `apply` leaves to a hosted patch the lockfile wires in
    // place of their records, judged by `apply`'s own rule.
    let mut superseded = Superseded::new(common);
    let mut left: Vec<SupersededRecord> = Vec::new();
    let mut selector = VariantSelector::default();
    for (base, mut keys) in groups {
        if keys.len() == 1 && keys[0] == base {
            // An unqualified singleton names no distribution: `apply`
            // runs it through the mismatch policy, the verifier judges it.
            continue;
        }
        keys.sort();
        let variants: Vec<(&str, &HashMap<String, PatchFileInfo>)> = keys
            .iter()
            .filter_map(|k| tree.patches.get(k).map(|r| (k.as_str(), &r.files)))
            .collect();
        let mut group_copies: Vec<PathBuf> = keys
            .iter()
            .flat_map(|k| copies.get(k).cloned().unwrap_or_default())
            .collect();
        group_copies.sort();
        group_copies.dedup();
        let mut kept: HashMap<&str, Vec<PathBuf>> = HashMap::new();
        let mut stray: Vec<PathBuf> = Vec::new();
        for path in group_copies {
            // A compiled conda build is settled already: in sync for the
            // records whose patch it holds, and judged for no other.
            if let Some(held) = compiled_conda.held.get(&(base.clone(), path.clone())) {
                for key in keys.iter().filter(|key| held.contains(*key)) {
                    kept.entry(key.as_str()).or_default().push(path.clone());
                }
                continue;
            }
            let matched = selector.select(&path, &variants).await;
            if matched.is_empty() {
                if !expands(&path) {
                    stray.push(path);
                }
                continue;
            }
            for idx in matched {
                kept.entry(variants[idx].0).or_default().push(path.clone());
            }
        }
        // A copy no variant matches that is another build of one of the
        // records, under records a hosted patch superseded, is that
        // patch's build: `apply` skips every record of the base on it.
        let mut any_left = false;
        let mut failing: Vec<PathBuf> = Vec::new();
        for path in stray {
            let skipped =
                if superseded_record::unmatched_copy_holds_another_build(&path, &variants).await {
                    let names: Vec<&str> = variants.iter().map(|(key, _)| *key).collect();
                    superseded.records_of(tree, &names, &path).await
                } else {
                    Vec::new()
                };
            if skipped.is_empty() {
                failing.push(path);
            } else {
                any_left = true;
                left.extend(skipped);
            }
        }
        let stray = failing;
        for key in &keys {
            let paths = kept.remove(key.as_str()).unwrap_or_default();
            if (!stray.is_empty() || any_left) && paths.is_empty() {
                mismatched_keys.insert(key.clone());
            }
            copies.insert(key.clone(), paths);
        }
        if !stray.is_empty() {
            if let Some(builds) = OtherBuilds::of_all(&stray, &variants).await {
                other_builds.insert(base.clone(), builds);
            }
            unmatched.push(FailedPatch {
                purl: base,
                reason: NO_MATCHING_VARIANT.to_string(),
            });
        }
    }

    let mut outcome =
        socket_patch_core::vex::applied_patches_with_copies(tree, &copies, None).await;
    // A key left copy-less only because its release's installed copy
    // matched no variant is that `no_matching_variant` failure, not a
    // second "not installed" skip.
    outcome
        .failed
        .retain(|f| !(f.reason == "package_not_found" && mismatched_keys.contains(&f.purl)));
    outcome.failed.extend(unmatched);

    // A record that failed on its own copies: the ones that hold another
    // build under a superseding hosted pin are `apply`'s skip, and the
    // record is judged again on the rest, which `apply` patches or fails
    // as ever. With none left it is no drift.
    let failed_keys: Vec<String> = outcome
        .failed
        .iter()
        .filter(|f| tree.patches.contains_key(&f.purl))
        .map(|f| f.purl.clone())
        .collect();
    for key in failed_keys {
        let Some(record) = tree.patches.get(&key) else {
            continue;
        };
        let mut rest: Vec<PathBuf> = Vec::new();
        let mut skipped: Vec<SupersededRecord> = Vec::new();
        for path in copies.get(&key).cloned().unwrap_or_default() {
            let on_copy = if superseded_record::holds_another_build(&path, &record.files).await {
                superseded.records_of(tree, &[key.as_str()], &path).await
            } else {
                Vec::new()
            };
            if on_copy.is_empty() {
                rest.push(path);
            } else {
                skipped.extend(on_copy);
            }
        }
        if skipped.is_empty() {
            continue;
        }
        left.extend(skipped);
        outcome.failed.retain(|f| f.purl != key);
        if !rest.is_empty() {
            let mut one = PatchManifest::new();
            one.patches.insert(key.clone(), record.clone());
            let rest_copies = HashMap::from([(key.clone(), rest.clone())]);
            let again =
                socket_patch_core::vex::applied_patches_with_copies(&one, &rest_copies, None).await;
            outcome.applied.extend(again.applied);
            outcome.failed.extend(again.failed);
            outcome
                .multi_release_copies
                .extend(again.multi_release_copies);
        }
        copies.insert(key, rest);
    }
    left.sort_by(|a, b| (&a.purl, &a.path).cmp(&(&b.purl, &b.path)));
    left.dedup();

    // An npm bin holding the patched bytes with a CRLF shebang `env`
    // can't run (written by a release before #1756) is one `apply`
    // rewrites, so it is not in sync (#1791).
    let mut crlf_bins: Vec<String> = Vec::new();
    for purl in &outcome.applied {
        let Some(record) = tree.patches.get(purl) else {
            continue;
        };
        'copies: for copy in copies.get(purl).into_iter().flatten() {
            for (file, info) in &record.files {
                if socket_patch_core::patch::apply::needs_npm_bin_rewrite(purl, copy, file, info)
                    .await
                {
                    crlf_bins.push(purl.clone());
                    break 'copies;
                }
            }
        }
    }
    outcome.applied.retain(|purl| !crlf_bins.contains(purl));
    outcome
        .failed
        .extend(crlf_bins.into_iter().map(|purl| FailedPatch {
            purl,
            reason: "not_applied".to_string(),
        }));
    (outcome, compiled_conda, other_builds, left)
}

/// How `apply --check` judges the compiled conda builds among a tree's
/// copies, which `apply` does not support patching yet.
#[derive(Default)]
struct CompiledCondaCopies {
    /// The copies that hold no record's patch: `apply` skips them. One
    /// entry per record of the copy's release, in purl order.
    skipped: Vec<UnsupportedCopy>,
    /// The copies that already hold the patch of some record of their
    /// release (an earlier release wrote it), by release (its base purl)
    /// and copy, with those records' keys: `apply` reports them as
    /// already patched. A copy's path is its site-packages directory,
    /// which every other package of the environment shares, so the
    /// release is part of the key.
    held: HashMap<(String, PathBuf), Vec<String>>,
    /// The other records of such a copy's release. `apply` passes over
    /// them on that copy without a report, so they are not drift there
    /// and not "not installed" either.
    passed_over: HashSet<String>,
}

/// Takes the compiled conda builds out of `copies` (the copies of each
/// PyPI record of `tree`), leaving one only under the records whose patch
/// it already holds, and says what became of each (see
/// [`CompiledCondaCopies`]). The decision is the copy's, over every record
/// of its release, as `apply` makes it.
async fn settle_compiled_conda_copies(
    tree: &PatchManifest,
    copies: &mut HashMap<String, Vec<PathBuf>>,
) -> CompiledCondaCopies {
    use socket_patch_core::patch::conda_copy::conda_build;
    let mut settled = CompiledCondaCopies::default();
    let mut releases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for purl in copies.keys() {
        if Ecosystem::from_purl(purl) == Some(Ecosystem::Pypi) && tree.patches.contains_key(purl) {
            releases
                .entry(strip_purl_qualifiers(purl).to_string())
                .or_default()
                .push(purl.clone());
        }
    }
    for (base, mut keys) in releases {
        keys.sort();
        let mut spellings: Vec<PathBuf> = keys
            .iter()
            .flat_map(|key| copies.get(key).cloned().unwrap_or_default())
            .collect();
        spellings.sort();
        spellings.dedup();
        // One install can be found under two spellings of its directory
        // (conda's `lib/python3.1 -> python3.13`): it is one copy, as it is
        // to `apply`.
        let mut real_of: HashMap<PathBuf, PathBuf> = HashMap::new();
        for spelling in &spellings {
            let real = tokio::fs::canonicalize(spelling)
                .await
                .unwrap_or_else(|_| spelling.clone());
            real_of.insert(spelling.clone(), real);
        }
        let is_copy =
            |spelling: &PathBuf, path: &PathBuf| real_of.get(spelling) == real_of.get(path);
        for path in crate::ecosystem_dispatch::distinct_install_dirs(&spellings).await {
            let reason = match conda_build(&base, &path).await {
                Some(build) => build.unsupported(&path),
                None => None,
            };
            let Some(reason) = reason else {
                continue;
            };
            let mut held: Vec<String> = Vec::new();
            for key in &keys {
                let files = &tree.patches[key].files;
                let mut holds_patch = !files.is_empty();
                // The copy's content: nothing is written to a compiled
                // build, so an entry's `mode` is not read.
                for (file_name, file_info) in files {
                    if verify_file_content(&path, file_name, file_info)
                        .await
                        .status
                        != VerifyStatus::AlreadyPatched
                    {
                        holds_patch = false;
                        break;
                    }
                }
                if holds_patch {
                    held.push(key.clone());
                }
            }
            for key in &keys {
                let keeps = held.contains(key);
                if let Some(paths) = copies.get_mut(key) {
                    paths.retain(|spelling| !is_copy(spelling, &path));
                    if keeps {
                        paths.push(path.clone());
                    }
                }
                if held.is_empty() {
                    settled.skipped.push(UnsupportedCopy {
                        purl: key.clone(),
                        detail: reason.clone(),
                    });
                } else if !keeps {
                    settled.passed_over.insert(key.clone());
                }
            }
            if !held.is_empty() {
                settled.held.insert((base.clone(), path), held);
            }
        }
    }
    settled
}

/// The `apply --check` drift text for a verifier routing tag.
fn describe_check_failure(reason: &str) -> &'static str {
    match reason {
        "not_applied" => "patch not applied (an installed copy is still unpatched)",
        "hash_mismatch" => "an installed copy matches neither the original nor the patched bytes",
        "file_not_found" => "a patched file is missing from an installed copy",
        "unreadable_file_mode" => {
            "the patch record gives a file a mode this release of socket-patch cannot read \
             (a newer release may read it)"
        }
        "no_files" => "the patch record lists no files to verify",
        "native_extension_not_rebuilt" => {
            "the patched native-extension sources were not compiled into the extension \
             Ruby loads"
        }
        NO_MATCHING_VARIANT => {
            "an installed copy matches none of the manifest's release variants \
             (no matching variant found)"
        }
        MULTI_RELEASE_UNPATCHED_COPY => {
            "the patch's files are in place, but a jar holds a patched class again for newer \
             Java releases without the patch (`apply` cannot change that copy, the patch has \
             to list it), or could not be checked for such a copy"
        }
        _ => "an installed copy does not verify",
    }
}

/// `errorCode` of a Maven patch whose members are all in place while its
/// jar, a multi-release one, holds one of them again under
/// `META-INF/versions/<n>/` without the patch: `apply` fails that copy
/// with it, and `apply --check` reports it as drift.
const MULTI_RELEASE_UNPATCHED_COPY: &str = socket_patch_core::vex::MULTI_RELEASE_UNPATCHED_COPY;

/// What follows the `no_matching_variant` drift of `base_purl` in the
/// `apply --check` report: `apply` leaves such a copy as it is, so the
/// report's closing `apply` remedy is not for it. A gem names the command
/// that reinstalls the published gem, and the `apply` (with the check's
/// own scope) to run after it. A gem copy under the records of
/// `other_builds` alone names the scan that records its own build's.
fn no_variant_check_remedy(
    common: &GlobalArgs,
    base_purl: &str,
    other_builds: Option<&OtherBuilds>,
) -> String {
    // For a gem copy under the records of other builds alone, what helps
    // is its own build's record.
    if let Some(builds) = other_builds {
        return format!(
            "; `apply` leaves such a copy as it is. What is installed is {}. {}",
            builds.sentence(),
            OtherBuilds::REMEDY
        );
    }
    let command = format!("socket-patch apply{}", crate::ui::scope_args(common));
    match gem_pristine_remedy(base_purl, &format!("run `{command}`")) {
        Some(remedy) => format!("; `apply` leaves such a copy as it is. {remedy}"),
        None => "; `apply` leaves such a copy as it is".to_string(),
    }
}

/// The `skipped` events of an `apply --check --json` envelope: in-sync
/// patches as `already_patched` (apply's own tag for them) and patches with
/// no installed copy as `package_not_installed`.
fn record_check_skips(
    env: &mut Envelope,
    in_sync: &[String],
    not_installed: &[String],
    skipped_copies: &HashSet<String>,
) {
    for purl in in_sync {
        // A copy `apply` skips as not supported yet has its own event.
        let detail = if skipped_copies.contains(purl) {
            "every installed copy that can be patched is patched"
        } else {
            "every installed copy is patched"
        };
        env.record(
            PatchEvent::new(PatchAction::Skipped, purl.clone())
                .with_reason("already_patched", detail),
        );
    }
    for purl in not_installed {
        env.record(
            PatchEvent::new(PatchAction::Skipped, purl.clone()).with_reason(
                "package_not_installed",
                "No installed package matches this PURL",
            ),
        );
    }
}

/// The last line of the `apply --check` drift report: the `apply` that heals
/// it, with the check's own scope (`--cwd`, `--manifest-path`, `-g` /
/// `--global-prefix`, `--ecosystems`). A bare `socket-patch apply` would
/// act on another tree, exit 0 and leave the drift in place (#1219).
/// `user_patched`: a drifting package has a project patch, which a plain
/// `apply` skips, so the command carries the consent that applies it.
fn check_remedy(common: &GlobalArgs, user_patched: bool) -> String {
    let consent = if user_patched {
        " --allow-patch-conflicts"
    } else {
        ""
    };
    let command = format!(
        "socket-patch apply{}{consent}",
        crate::ui::scope_args(common)
    );
    if user_patched {
        format!(
            "After reviewing how the project patches above interact with Socket's, \
             run `{command}` to regenerate them."
        )
    } else {
        format!("Run `{command}` to regenerate them.")
    }
}

/// The `apply --check` success line: how many patches were checked, and how
/// many were skipped for having no installed copy, so a check over an
/// uninstalled tree never reads as a vacuous "in sync". A `stale` patch
/// (the project uses another version of its package) is counted as such,
/// never as "not installed". With `unchecked` records of an ecosystem this
/// CLI does not support, the line claims "in sync" only for the patches it
/// did check.
fn format_check_in_sync(
    checked: usize,
    not_installed: usize,
    stale: usize,
    not_supported: usize,
    superseded: usize,
    unchecked: usize,
) -> String {
    let mut skipped = String::new();
    if not_installed > 0 {
        skipped.push_str(&format!(
            "; {} not installed, skipped",
            plural(not_installed, "patch", "patches")
        ));
    }
    if stale > 0 {
        skipped.push_str(&format!(
            "; {} stale, skipped",
            plural(stale, "patch", "patches")
        ));
    }
    // Installed, and `apply` skips it too (a compiled conda build).
    if not_supported > 0 {
        skipped.push_str(&format!(
            "; {} not supported, skipped",
            plural(not_supported, "patch", "patches")
        ));
    }
    // Installed from the hosted patch the lockfile wires in its place.
    if superseded > 0 {
        skipped.push_str(&format!(
            "; {} superseded, skipped",
            plural(superseded, "patch", "patches")
        ));
    }
    let nothing_checked =
        checked == 0 && not_installed == 0 && stale == 0 && not_supported == 0 && superseded == 0;
    if unchecked == 0 {
        return if nothing_checked {
            "No patches to check.".to_string()
        } else {
            format!(
                "Patches are in sync ({} checked{skipped}).",
                plural(checked, "patch", "patches")
            )
        };
    }
    let unchecked = format!(
        "{} not checked (unsupported ecosystem)",
        plural(unchecked, "patch", "patches")
    );
    if nothing_checked {
        format!("No patches checked: {unchecked}.")
    } else {
        format!(
            "{} in sync{skipped}; {unchecked}.",
            plural(checked, "checked patch is", "checked patches are")
        )
    }
}

/// Sentinel `package_path` for a result synthesized because the purl is
/// owned by `socket-patch vendor` (recorded in `.socket/vendor/state.json`).
/// `result_to_event` routes it to `Skipped`/`vendored` by exact equality.
const VENDOR_OWNED_MARKER: &str = "managed by socket-patch vendor";

/// Single source of truth for the `already_patched` classification, shared
/// by [`result_to_event`] (which feeds the JSON envelope) and the
/// human-readable summaries so both label packages identically.
///
/// The `!is_empty()` guard is essential: `Iterator::all` over an empty
/// slice is vacuously `true`. Without the guard a result with no verified
/// files — a zero-file patch, or a freshly-applied package whose
/// `files_verified` came back empty — would be mislabeled "already
/// patched" and counted as a no-op even though nothing matched `afterHash`.
fn all_files_already_patched(result: &ApplyResult) -> bool {
    !result.files_verified.is_empty()
        && result
            .files_verified
            .iter()
            .all(|f| f.status == VerifyStatus::AlreadyPatched)
}

/// Decide whether a release variant describes the distribution that is
/// actually installed on disk, based on the verification status of its
/// representative patched file (see [`representative_file`]).
///
/// This is the apply-side mirror of
/// [`select_installed_variants`](socket_patch_core::patch::apply::select_installed_variants),
/// which `rollback` and `get` use: a variant matches only when its
/// representative file is [`Ready`](VerifyStatus::Ready) (its
/// `beforeHash` matches the on-disk bytes) or
/// [`AlreadyPatched`](VerifyStatus::AlreadyPatched)
/// (its `afterHash` already matches). A variant with no representative
/// (`None`) has nothing to disqualify it and is treated as a match.
///
/// Crucially, both [`HashMismatch`](VerifyStatus::HashMismatch) **and**
/// [`NotFound`](VerifyStatus::NotFound) mean "this variant's
/// distribution is not the one on disk" and must be skipped. A
/// `NotFound` arises when a non-installed variant patches a file that
/// only exists in *its* distribution (e.g. an sdist patching `setup.py`
/// while a wheel is installed). Skipping it avoids attempting — and
/// spuriously reporting a `Failed` event for — a variant that was never
/// installed.
pub(crate) fn variant_matches_installed(first_file_status: Option<&VerifyStatus>) -> bool {
    match first_file_status {
        None => true,
        // `UnreadableMode` is a file whose content matches: the variant
        // is the installed one, and applying it reports the mode.
        Some(status) => matches!(
            status,
            VerifyStatus::Ready | VerifyStatus::AlreadyPatched | VerifyStatus::UnreadableMode
        ),
    }
}

/// Of the manifest's records for one gem version (`variants`), the ones
/// written for the copy at `pkg_path` itself
/// ([`gem_ext::own_platform_records`]): the record whose `platform`
/// qualifier names the platform of a platform gem's copy, or the
/// ruby-platform records for a `ruby`-platform copy (#2545). Each is kept
/// when it matches what is installed there, by the files that can tell
/// distributions apart ([`gem_ext::discriminating_files`]), or the copy
/// holds an earlier patch of that record ([`variant_is_installed`]), or
/// under `--force`, which asks no file. Those records alone are then
/// applied to the copy. Empty: the copy's gemspec does not say which
/// build it is, no record is for its build, or each that is is for other
/// bytes; every matching record is applied, as for any other package.
async fn own_platform_variants<'v>(
    pkg_path: &Path,
    variants: &'v [String],
    manifest: &PatchManifest,
    force: bool,
    earlier: &EarlierPatch<'_>,
) -> Vec<&'v String> {
    if variants.len() < 2 {
        return Vec::new();
    }
    let own = gem_ext::own_platform_records(pkg_path, variants.iter().map(String::as_str)).await;
    let mut kept = Vec::new();
    for variant in variants.iter().filter(|v| own.contains(&v.as_str())) {
        if force {
            kept.push(variant);
            continue;
        }
        let Some(patch) = manifest.patches.get(variant) else {
            continue;
        };
        let telling = gem_ext::discriminating_files(pkg_path, variant, &patch.files).await;
        if variant_is_installed(pkg_path, variant, variants, &telling, earlier).await {
            kept.push(variant);
        }
    }
    kept
}

/// What decides whether a copy that matches neither hash of a record may
/// still be the record's, holding an earlier Socket patch: the stored
/// blobs, the manifest's other records and the run's mismatch policy.
struct EarlierPatch<'a> {
    sources: &'a PatchSources<'a>,
    manifest: &'a PatchManifest,
    policy: MismatchPolicy,
}

/// Whether the copy at `pkg_path` is the distribution of the record
/// `variant` (one of the base's `variants`), by `telling`, the record's
/// files that can tell distributions apart. Either its representative
/// file holds the record's original or patched content
/// ([`variant_matches_installed`]), or all of this holds:
///
/// * the copy is a gem's and its gemspec names the platform the record
///   was written for, and the file holds a stored Socket blob
///   ([`gem_copy_holds_earlier_patch`]);
/// * that blob is not one side of another record of `variants` for the
///   same file: such a copy is in a state that record describes (the
///   ruby-platform record's patch on a platform gem's copy, say), not one
///   an earlier patch left;
/// * the mismatch policy overwrites Socket content (not `--strict`),
///   since the engine is then handed the record and writes it over the
///   earlier patch.
///
/// The second way is what lets a newer patch replace an earlier one for
/// the same release under a record that names its platform (#2376).
async fn variant_is_installed(
    pkg_path: &Path,
    variant: &str,
    variants: &[String],
    telling: &HashMap<String, PatchFileInfo>,
    earlier: &EarlierPatch<'_>,
) -> bool {
    let Some((name, info)) = representative_file(telling) else {
        return variant_matches_installed(None);
    };
    let verified = verify_file_patch(pkg_path, name, info).await;
    if variant_matches_installed(Some(&verified.status)) {
        return true;
    }
    if verified.status == VerifyStatus::HashMismatch
        && variants.len() > 1
        && Ecosystem::from_purl(variant) == Some(Ecosystem::Gem)
    {
        let ruby = gem_ext::RubyRecord::for_graft(
            pkg_path,
            variant,
            variants.iter().filter_map(|key| {
                let record = earlier.manifest.patches.get(key)?;
                Some((key.as_str(), &record.files))
            }),
        )
        .await;
        if let Some(ruby) = ruby {
            if ruby
                .matches_graft(pkg_path, variant, telling, &verified)
                .await
            {
                return true;
            }
        }
    }
    if !matches!(
        earlier.policy,
        MismatchPolicy::SocketContent | MismatchPolicy::Warn
    ) {
        return false;
    }
    let of_another_record = variants
        .iter()
        .filter(|other| other.as_str() != variant)
        .filter_map(|other| earlier.manifest.patches.get(other)?.files.get(name))
        .any(|other| {
            let current = verified.current_hash.as_deref();
            current == Some(other.before_hash.as_str())
                || current == Some(other.after_hash.as_str())
        });
    !of_another_record
        && gem_copy_holds_earlier_patch(pkg_path, variant, &verified, earlier.sources).await
}

/// The file whose verify status decides whether a release variant
/// describes the installed distribution (fed to
/// [`variant_matches_installed`]).
///
/// Only a file that modifies existing content (non-empty `beforeHash`)
/// can discriminate between distributions — a NEW file (empty
/// `beforeHash`) verifies `Ready` against any environment, so it can
/// neither identify nor disqualify a variant. Take the lexicographically
/// smallest such key so the choice is deterministic (`HashMap` iteration
/// order is randomized per instance). `None` (no files, or only new
/// files) means nothing can disqualify the variant. Mirrors the
/// representative pick in core's
/// [`select_installed_variants`](socket_patch_core::patch::apply::select_installed_variants).
pub(crate) fn representative_file(
    files: &HashMap<String, PatchFileInfo>,
) -> Option<(&String, &PatchFileInfo)> {
    files
        .iter()
        .filter(|(_, info)| !info.before_hash.is_empty())
        .min_by(|(a, _), (b, _)| a.cmp(b))
}

/// Translate the core engine's per-package [`ApplyResult`] into a single
/// patch-level [`PatchEvent`] for the unified envelope.
///
/// Action mapping (in priority order):
///   * `!result.success`                         → `Failed`
///   * all `files_verified` are AlreadyPatched   → `Skipped` (already_patched)
///   * `dry_run` and any file was Ready/Patched → `Verified`
///   * something was actually patched on disk    → `Applied`
///
/// `files` enumerates only the files that participated in the action —
/// for `Applied`, the patched ones with their `applied_via` strategy;
/// for `Verified`, every file the engine confirmed could be patched.
pub(crate) fn result_to_event(result: &ApplyResult, dry_run: bool) -> PatchEvent {
    let purl = result.package_key.clone();
    if let Some(cause) = result.failure_cause() {
        return PatchEvent::new(PatchAction::Failed, purl)
            .with_error(
                "apply_failed",
                result
                    .error
                    .clone()
                    .unwrap_or_else(|| "unknown error".to_string()),
            )
            .with_cause(cause.as_str());
    }

    // A package managed by `socket-patch vendor` is skipped with its own
    // reason: apply runs implicitly (postinstall/CI) and must never flip
    // ownership back from the explicit vendor action. The synthesized result
    // carries the exact sentinel as its package_path — an equality check, NOT
    // a substring match: the vendor command's own successful results carry
    // real `.socket/vendor/…` copy paths and must classify as Applied.
    if result.package_path == VENDOR_OWNED_MARKER {
        return PatchEvent::new(PatchAction::Skipped, purl)
            .with_reason("vendored", "managed by `socket-patch vendor`");
    }

    if all_files_already_patched(result) {
        return PatchEvent::new(PatchAction::Skipped, purl)
            .with_reason("already_patched", "All files already match afterHash");
    }

    if dry_run {
        let files = result
            .files_verified
            .iter()
            .filter(|f| f.status == VerifyStatus::Ready || f.status == VerifyStatus::AlreadyPatched)
            .map(|f| PatchEventFile {
                path: f.file.clone(),
                verified: true,
                applied_via: None,
            })
            .collect();
        return PatchEvent::new(PatchAction::Verified, purl).with_files(files);
    }

    // Sidecar data is NOT attached here — it's surfaced at the
    // envelope level under `Envelope.sidecars[]` by the run loop.
    // Keeping events clean of sidecar info means each event describes
    // only the apply action; sidecar reporting is a separate,
    // JOIN-able list.
    PatchEvent::new(PatchAction::Applied, purl).with_files(patched_files(result))
}

/// The files `result`'s run wrote, as an event lists them: each with the
/// source its patched bytes came from.
fn patched_files(result: &ApplyResult) -> Vec<PatchEventFile> {
    result
        .files_patched
        .iter()
        .map(|f| PatchEventFile {
            path: f.clone(),
            verified: true,
            applied_via: result
                .applied_via
                .get(f)
                .copied()
                .map(AppliedVia::from_core),
        })
        .collect()
}

/// True when the manifest records at least one npm patch — the only kind a
/// PnP layout can block (a polyglot repo's pypi/gem/go patches live outside
/// `node_modules` and apply fine).
/// The refusal code of [`cargo_config_outside_root`].
const CARGO_CONFIG_OUTSIDE_ROOT: &str = "cargo_config_outside_root";

/// Why a workspace apply cannot patch this project's Cargo crates: a
/// `.cargo/config` / `config.toml` sits above the repository root (stat
/// only; it is never read), and cargo merges it into the build, so it may
/// replace crates.io with another source while apply patches the shared
/// registry cache. `None` for a global run, a run without Cargo patches
/// or a project that is no Cargo project.
fn cargo_config_outside_root(args: &ApplyArgs, manifest: &PatchManifest) -> Option<String> {
    let cwd = &args.common.cwd;
    if !eco_in_local_scope(&args.common, Ecosystem::Cargo)
        || !manifest
            .patches
            .keys()
            .any(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Cargo))
        || !(cwd.join("Cargo.toml").is_file() || cwd.join("Cargo.lock").is_file())
    {
        return None;
    }
    socket_patch_core::vendor::cargo_config::config_above_repo(cwd).map(|why| {
        format!(
            "{why}: it may replace crates.io with another source, so the registry copy apply \
             patches may not be what cargo builds; move the settings into the repository's \
             .cargo/config.toml (or run with --global to patch the registry cache anyway)"
        )
    })
}

/// Print the [`cargo_config_outside_root`] refusal and return the exit
/// code.
fn refuse_cargo_config_outside_root(args: &ApplyArgs, why: &str, skipped: &[PatchEvent]) -> i32 {
    if args.common.json {
        let mut env = Envelope::new(Command::Apply);
        env.dry_run = args.common.dry_run;
        for skip in skipped {
            env.record(skip.clone());
        }
        env.mark_error(EnvelopeError::new(CARGO_CONFIG_OUTSIDE_ROOT, why));
        println!("{}", env.to_pretty_json());
    } else {
        eprintln!("Error: {why}");
    }
    1
}

fn manifest_targets_npm(manifest: &PatchManifest) -> bool {
    manifest
        .patches
        .keys()
        .any(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Npm))
}

/// Print the yarn-PnP refusal (JSON envelope or human stderr) and return
/// apply's refusal exit code. Shared by the pre-manifest gate and the
/// package-manager layout gate below: scan cannot discover PnP packages so
/// it never writes a manifest, and the loud `yarn_pnp_unsupported` refusal
/// must still be reachable without one.
/// The yarn-berry PnP refusal's envelope error text.
const YARN_PNP_UNSUPPORTED: &str = "yarn-berry Plug'n'Play layout is not supported by socket-patch (packages live inside .yarn/cache zips). Use `yarn patch <pkg>` instead.";

/// A manifest that exists but cannot be stated, refused before the API
/// client, the lock or telemetry are touched: the same envelope and exit
/// as the load failure further down (#931, #998).
/// `--check` says so as the drift it is treated as, whether the manifest
/// failed to stat here or to load in [`run_check`].
fn refuse_unreadable_manifest(args: &ApplyArgs, manifest_path: &Path, e: &std::io::Error) -> i32 {
    let mut err = crate::json_envelope::manifest_load_error(manifest_path, e);
    if args.check {
        err.message = format!(
            "Patch check could not read the manifest ({e}); \
             treating it as drift (fail-closed)."
        );
    }
    if args.common.json {
        let mut env = Envelope::new(Command::Apply);
        env.dry_run = args.common.dry_run;
        env.mark_error(err);
        println!("{}", env.to_pretty_json());
    } else {
        // Errors print even under --silent ("errors only", never
        // "nothing"): exit 1 with no message would be undiagnosable.
        eprintln!("Error: {}", crate::ui::sentence_case(&err.message));
    }
    1
}

fn refuse_yarn_pnp(args: &ApplyArgs) -> i32 {
    refuse_yarn_pnp_with_skips(args, &[])
}

fn refuse_yarn_pnp_with_skips(args: &ApplyArgs, skipped: &[PatchEvent]) -> i32 {
    if args.common.json {
        let mut env = Envelope::new(Command::Apply);
        env.dry_run = args.common.dry_run;
        for skip in skipped {
            env.record(skip.clone());
        }
        env.mark_error(EnvelopeError::new(
            "yarn_pnp_unsupported",
            YARN_PNP_UNSUPPORTED,
        ));
        println!("{}", env.to_pretty_json());
    } else {
        // Errors print even under --silent ("errors only", never
        // "nothing"): exit 1 with no message would be undiagnosable.
        eprintln!("Error: yarn-berry Plug'n'Play layout is not supported.");
        eprintln!(
            "  Packages live inside .yarn/cache/*.zip — socket-patch cannot rewrite them in place."
        );
        eprintln!("  Use `yarn patch <pkg>` instead.");
    }
    1
}

pub async fn run(args: ApplyArgs) -> i32 {
    // A run that fails without reaching its VEX step leaves no previous
    // document at `--vex` (#2315). `--check` never writes one.
    let previous_vex = args.vex.watch(&args.common, !args.check).await;
    previous_vex.over(Box::pin(run_apply(args))).await
}

/// [`run`], which settles the `--vex` path on the way out.
async fn run_apply(args: ApplyArgs) -> i32 {
    apply_env_toggles(&args.common);
    // `--vex` attests the manifest's project but this run patches `--cwd`'s
    // installed copies: refuse a manifest in another project before
    // anything is read (#745). `--check` never generates a document.
    if !args.check {
        if let Some(message) =
            crate::commands::foreign_manifest_vex_conflict(&args.common, &args.vex, "apply")
        {
            return crate::json_envelope::usage_error(
                Command::Apply,
                args.common.json,
                args.common.dry_run,
                crate::commands::FOREIGN_MANIFEST_PROJECT,
                &message,
            );
        }
    }
    let manifest_path = args.common.resolved_manifest_path();

    // No manifest → nothing to apply: a clean exit-0 no-op (load-bearing
    // for CI steps and legacy install hooks that run `apply --silent` on
    // every install).
    // Nothing below this gate is touched — no API client (its config read,
    // stderr advisory and org-slug round-trip), no lock, no `.socket/`.
    // Only a missing file is "no manifest": one apply cannot even stat
    // (an unsearchable `.socket/`, `.socket` as a file, a symlink loop)
    // fails closed, or every patch would be skipped with exit 0 (#998).
    let manifest_present = match manifest_exists(&manifest_path).await {
        Ok(present) => present,
        Err(e) => return refuse_unreadable_manifest(&args, &manifest_path, &e),
    };
    if !manifest_present {
        // A yarn-PnP layout refuses loudly even with no manifest: scan
        // cannot discover PnP packages (they live inside .yarn/cache zips),
        // so it never writes one — without this hoisted check the layout
        // gate further down never fired and the ONLY signal a PnP project
        // ever produced was this calm exit-0 noManifest, i.e. a silent
        // no-op. Same envelope + exit semantics as the with-manifest gate.
        // Scoped to runs that would actually crawl this checkout's
        // node_modules: a --global/--global-prefix run or an --ecosystems
        // filter excluding npm never touches it.
        if eco_in_local_scope(&args.common, Ecosystem::Npm)
            && matches!(
                detect_npm_pkg_manager(args.common.read_scope(), &args.common.cwd),
                NpmPkgManager::YarnBerryPnP
            )
        {
            return refuse_yarn_pnp(&args);
        }
        // Nothing to apply — but `--vex` may still have something to
        // attest: hosted / vendored patches are wired by the lockfiles (and
        // the `.socket/vendor` ledgers), not the manifest, and a
        // `scan --mode hosted|vendored` or GitHub-app checkout (both modes are
        // manifest-free) has none. Before, this branch returned before VEX
        // generation, so `apply --vex` exited 0 having written NO document
        // (and left a previous run's at the path). Nothing referenced
        // anywhere keeps the historical calm exit 0 (a stale document is
        // still removed); any other VEX failure flips the exit like the
        // with-manifest path. A dry run applies nothing, so it skips
        // generation (main-path parity), and so does `--check`: it is
        // read-only, lock-free and offline-safe — it never crawls, fetches
        // or writes — and the with-manifest path returns from it before any
        // VEX work (an ambient `SOCKET_VEX` must not turn an audit job's
        // `apply --check` into a VEX run).
        // The host line first: the VEX run below prints its own warnings to
        // stderr as it goes, and they read as part of the `--vex` side
        // effect only after the command has said what it did.
        if !args.common.json && !args.common.silent {
            // Names the manifest, not the folder: hosted- and vendored-mode
            // projects have a `.socket/` (their ledgers live under
            // `.socket/vendor/`) and still nothing for `apply` to do.
            println!("No patch manifest found; nothing to apply.");
        }
        // Nothing to apply here, but a bare scan patches every project
        // directory of the checkout: the ones below that hold a manifest
        // are where this command has work. Only their manifests are looked
        // for (no lockfile is parsed), and a `--silent` run (an install
        // hook) prints nothing, so it does not look at all.
        let below = if args.common.json || !args.common.silent {
            use crate::commands::projects_below::{patched, Depth, Work};
            let command = if args.check { "apply --check" } else { "apply" };
            patched(&args.common, Depth::Local).await.advice(
                &args.common,
                command,
                Work::Manifest,
                &[],
            )
        } else {
            Default::default()
        };
        if !args.common.json {
            below.print();
        }
        let vex_result = if !args.common.dry_run && !args.check && args.vex.vex.is_some() {
            let params = args.vex.to_build_params(None);
            Some(generate_vex_without_manifest(&args.common, &params, &manifest_path).await)
        } else {
            None
        };
        let vex_path = || {
            args.vex
                .vex
                .as_ref()
                .expect("vex_result is Some only when --vex was given")
        };
        if args.common.json {
            let mut env = Envelope::new(Command::Apply);
            env.status = Status::NoManifest;
            env.dry_run = args.common.dry_run;
            env.warnings.extend(below.warnings());
            match &vex_result {
                Some(ManifestlessVex::Written(summary)) => {
                    env.vex = Some(VexSummary {
                        path: vex_path().display().to_string(),
                        statements: summary.statements,
                        affected: summary.affected,
                        format: "openvex-0.2.0".to_string(),
                        warnings: summary.warnings.clone(),
                    });
                }
                Some(ManifestlessVex::Failed(e)) => {
                    // The discovery diagnostics and the omitted patches are
                    // the only explanation of the failure (why a lockfile
                    // mention is not live wiring, which gate refused what):
                    // same channel as the success path's advisories.
                    env.warnings.extend(e.embedded_warnings());
                    env.mark_error(EnvelopeError::new(e.code, e.message.clone()));
                }
                Some(ManifestlessVex::NothingToAttest(warnings)) => {
                    env.warnings.extend(warnings.iter().cloned());
                }
                None => {}
            }
            println!("{}", env.to_pretty_json());
        } else {
            match &vex_result {
                Some(ManifestlessVex::Written(summary)) if !args.common.silent => println!(
                    "{}",
                    crate::commands::vex::format_vex_written(
                        summary.statements,
                        summary.affected,
                        vex_path(),
                    )
                ),
                // Errors print even under --silent (same as the main path).
                Some(ManifestlessVex::Failed(e)) => e.print_embedded(&args.common),
                Some(ManifestlessVex::NothingToAttest(_)) if !args.common.silent => {
                    println!("{}", crate::commands::vex::format_vex_nothing_to_attest())
                }
                None if !args.common.silent && args.common.dry_run && args.vex.vex.is_some() => {
                    println!(
                        "{}",
                        crate::commands::vex::format_vex_dry_run_skip("applied")
                    );
                }
                _ => {}
            }
        }
        return i32::from(matches!(vex_result, Some(ManifestlessVex::Failed(_))));
    }

    // Read-only Go `replace`-redirect verification for CI / GitHub-App auditing.
    // Branches BEFORE the lock (so concurrent builds don't contend) and
    // before any crawl/fetch; it reads only the manifest + committed copies +
    // `go.mod`, so it is always offline-safe.
    if args.check {
        return run_check(&args, &manifest_path).await;
    }

    // The run's ONE API client, built by the first step that fetches (see
    // `RunApiClient`): the staging download, the Maven jar service or an
    // embedded `--vex`. An apply that finds every blob cached — the run a
    // CI job or install hook makes after every install — never pays its
    // config read, stderr advisory or org-slug round-trip.
    let client = RunApiClient::new();

    // Serialize against concurrent socket-patch runs targeting the same
    // `.socket/` directory; see `socket_patch_core::patch::apply_lock`.
    let lock = match acquire_or_emit(
        &args.common.socket_dir(),
        Command::Apply,
        args.common.json,
        args.common.dry_run,
        Duration::from_secs(args.common.lock_timeout.unwrap_or(0)),
    ) {
        Ok(guard) => guard,
        Err(code) => return code,
    };

    run_locked(args, manifest_path, &client, lock).await.code
}

/// One patch the nested apply failed: the manifest purl, a stable code
/// (`apply_failed`, `package_not_installed`) and the error text — the same
/// `errorCode` / `error` pair the standalone `apply --json` reports, and
/// the `cause` of an `apply_failed` one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplyFailure {
    pub purl: String,
    pub code: String,
    pub error: String,
    pub cause: Option<&'static str>,
}

impl ApplyFailure {
    /// The `failed` event the standalone `apply --json` would print.
    pub(crate) fn event(&self, purl: &str) -> PatchEvent {
        let event = PatchEvent::new(PatchAction::Failed, purl)
            .with_error(self.code.as_str(), self.error.as_str());
        match self.cause {
            Some(cause) => event.with_cause(cause),
            None => event,
        }
    }
}

/// What a run of [`run_locked`] reports back. `apply` itself only needs
/// `code`; `get` / `scan --mode agent` fold the rest into their own
/// envelope, because the nested apply never prints JSON (#424).
#[derive(Debug, Default)]
pub(crate) struct ApplyRunReport {
    /// The process exit code.
    pub code: i32,
    /// Per-patch failures.
    pub failures: Vec<ApplyFailure>,
    /// A failure not tied to one patch (unreadable manifest, the yarn PnP
    /// refusal, unavailable patch sources, a failed embedded VEX), as
    /// `(errorCode, error)`. Set only when `code != 0` and `failures`
    /// alone would not explain it.
    pub run_error: Option<(String, String)>,
    /// The package keys actually patched (or verified in a dry run).
    /// Filled on successful and failed runs; exit 0 alone does not prove a write.
    pub applied: Vec<String>,
    /// Whole-package skips, including project patches, vendored ownership,
    /// already-patched files and absent installations, with their reasons.
    /// These are outcomes even when their warning was already printed by scan.
    pub skipped: Vec<PatchEvent>,
    /// Non-fatal per-file warnings the caller's envelope must carry: one
    /// `content_mismatch_overwritten` per file the explicitly approved mismatch policy
    /// overwrote (#1004). A nested apply never prints JSON and is silent
    /// for a JSON caller, so this is their only channel. Filled whenever
    /// the apply loop ran, whatever the exit code.
    pub warnings: Vec<RunWarning>,
}

impl ApplyRunReport {
    fn run_failure(code: i32, error_code: &str, error: impl Into<String>) -> Self {
        Self {
            code,
            run_error: Some((error_code.to_string(), error.into())),
            ..Self::default()
        }
    }
}

/// The per-patch failures of a failed apply loop: every failed result (one
/// per package, the first error wins). With none, what failed the run is
/// the in-scope manifest purls with no installed package that the
/// project's lockfiles do not resolve either; beside a failed result those
/// are only the "no matching installed package" warning, never a failure.
///
/// A copy whose patch is incomplete (`caveats`) is a failure of its patch
/// too, under its own code: its files were written, and what it compiles
/// is not the patch's.
fn collect_apply_failures(
    results: &[ApplyResult],
    caveats: &GemCaveats,
    unmatched: &[String],
    lockfile_only: &HashSet<String>,
) -> Vec<ApplyFailure> {
    let mut failures: Vec<ApplyFailure> = Vec::new();
    for r in results {
        let (code, error, cause) = match caveats.incomplete_of(r) {
            Some(copy) => (copy.code, copy.detail.clone(), None),
            None if !r.success => (
                if caveats.is_no_variant(r) {
                    NO_MATCHING_VARIANT
                } else {
                    "apply_failed"
                },
                r.error
                    .clone()
                    .unwrap_or_else(|| "unknown error".to_string()),
                r.failure_cause().map(ApplyFailureCause::as_str),
            ),
            None => continue,
        };
        if failures.iter().any(|f| f.purl == r.package_key) {
            continue;
        }
        failures.push(ApplyFailure {
            purl: r.package_key.clone(),
            code: code.to_string(),
            error,
            cause,
        });
    }
    if !failures.is_empty() {
        return failures;
    }
    for purl in unresolved_purls(unmatched, lockfile_only) {
        failures.push(ApplyFailure {
            code: "package_not_installed".to_string(),
            error: not_installed_detail(&purl).to_string(),
            purl,
            cause: None,
        });
    }
    failures
}

/// Keep successful writes and whole-package skips separate for nested callers.
/// One already-patched copy must not hide a write to another copy of the same
/// package; per-copy advisories remain standalone apply events.
fn collect_apply_outcomes(
    results: &[ApplyResult],
    caveats: &GemCaveats,
    absent: &[PatchEvent],
    mut skipped: Vec<PatchEvent>,
    dry_run: bool,
) -> (Vec<String>, Vec<PatchEvent>) {
    let mut applied = Vec::new();
    skipped.extend(caveats.not_in_build.iter().map(LeftCopy::event));
    skipped.extend(caveats.other_project.iter().map(OtherProjectCopy::event));
    for result in results {
        let event = caveats.event_of(result, dry_run);
        match event.action {
            // Another copy of a package whose patch is incomplete somewhere
            // does not make the package applied.
            PatchAction::Applied | PatchAction::Verified
                if !caveats.is_incomplete(&result.package_key) =>
            {
                applied.push(result.package_key.clone());
            }
            PatchAction::Skipped => skipped.push(event),
            _ => {}
        }
    }
    skipped.extend(absent.iter().cloned());
    // A record left to the hosted patch the lockfile wires in its place,
    // on some copy. Like the skips above it gives way to another copy's
    // applied or failed outcome, which says more of the record.
    skipped.extend(superseded_events(&caveats.superseded));
    let applied_keys: HashSet<&str> = applied.iter().map(String::as_str).collect();
    let failed_keys: HashSet<&str> = results
        .iter()
        .filter(|r| !r.success || caveats.is_incomplete(&r.package_key))
        .map(|r| r.package_key.as_str())
        .collect();
    skipped.retain(|event| {
        event
            .purl
            .as_deref()
            .is_none_or(|purl| !applied_keys.contains(purl) && !failed_keys.contains(purl))
    });
    skipped.sort_by(|a, b| (&a.purl, &a.error_code).cmp(&(&b.purl, &b.error_code)));
    skipped.dedup_by(|a, b| a.purl == b.purl && a.error_code == b.error_code);
    // A copy skipped as not supported yet (a compiled conda build) stays
    // unpatched whatever another copy of its record did, and its reason
    // names it: one event per record and copy, kept beside an applied or
    // failed copy's outcome.
    let mut said = HashSet::new();
    for copy in &caveats.unsupported {
        if said.insert((copy.purl.as_str(), copy.detail.as_str())) {
            skipped.push(copy.event());
        }
    }
    (applied, skipped)
}

/// The locked half of `apply`: everything from the manifest read on — the
/// package-manager layout gate, the apply loop, embedded VEX, output and
/// telemetry — over a `lock` the caller already holds and the caller's
/// `client`. [`run`] takes the lock itself; agent-mode `get` and
/// `scan --mode agent` call this straight after their manifest write, so
/// download → manifest write → apply is ONE lock window (a same-process
/// re-acquire would contend) and the nested apply never builds a second
/// client (they seed `client` with theirs; [`run`] passes an empty one,
/// built only if this apply has something to fetch). `lock` is released
/// explicitly once every mutation is done (output must not keep a sibling
/// waiting), otherwise on return. The returned [`ApplyRunReport`] carries
/// the exit code plus what failed, for a nested caller's envelope.
pub(crate) async fn run_locked(
    args: ApplyArgs,
    manifest_path: PathBuf,
    client: &RunApiClient,
    lock: LockGuard,
) -> ApplyRunReport {
    // Read where each event fires: the client may be built in between.
    let telemetry = || args.common.telemetry_auth_for(client);
    // What taking the lock did about an interrupted run's commit, for this
    // run's envelope (stderr has it from the acquire). A nested apply's
    // caller took the lock and carries it in its own envelope.
    let commit_recovery = match &args.nested {
        None => crate::commands::lock_cli::commit_recovery_warning(&lock),
        Some(_) => None,
    };

    // ONE parse of the manifest for the whole run — the PnP gate and the
    // apply loop (embedded VEX re-reads it by design, after the writes).
    // Apply never modifies it, so a read under the lock is final. `Ok(None)`
    // (vanished since the existence probe above) and a read/parse error take
    // the same exit as every other apply failure.
    let manifest = match read_manifest(&manifest_path).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            lock.release();
            let err = EnvelopeError::new(
                "manifest_not_found",
                format!("Manifest not found at {}", manifest_path.display()),
            );
            let code = report_apply_failure(&args, &err, &err.message, &[], &telemetry()).await;
            return ApplyRunReport::run_failure(code, &err.code, err.message);
        }
        Err(e) => {
            lock.release();
            // One manifest-load mapping for every command (#931):
            // `manifest_invalid` / `manifest_unreadable`, never `apply_failed`.
            let err = crate::json_envelope::manifest_load_error(&manifest_path, &e);
            let code = report_apply_failure(&args, &err, &e.to_string(), &[], &telemetry()).await;
            return ApplyRunReport::run_failure(code, &err.code, err.message);
        }
    };

    // Packages the project patched itself sit this run out (warned); every
    // other record still applies. The read-only `--check` verifies them all.
    // Each record's patch, for telemetry: results name the package only.
    let patch_uuids: HashMap<String, String> = manifest
        .patches
        .iter()
        .map(|(purl, record)| (purl.clone(), record.uuid.clone()))
        .collect();
    let mut manifest = manifest;
    let (user_patch_warnings, user_patch_skips) = if args.check {
        Default::default()
    } else {
        super::user_patches::skip_protected(&args.common, &mut manifest.patches).await
    };
    let user_patched = user_patch_skips
        .iter()
        .filter_map(|e| e.purl.clone())
        .collect();
    // Records of an ecosystem this CLI has no crawler for sit the run out
    // too, each named: `partition_purls` drops them, and "No patches to
    // apply." over them would read as patched. They ride the same skip
    // channel as the project-patched ones, so every envelope this run can
    // print carries them. (A key that is not a purl at all fails instead:
    // see `invalid_key_failures`.)
    let mut user_patch_skips = user_patch_skips;
    let unsupported_warning = unsupported_ecosystem_report(
        &unsupported_keys(&args.common, manifest.patches.keys()),
        "applied",
    )
    .map(|(events, warning)| {
        user_patch_skips.extend(events);
        warning
    });

    // Package-manager layout detection. yarn-berry PnP keeps packages
    // inside `.yarn/cache/*.zip` and resolves them via `.pnp.cjs` —
    // the npm crawler can't reach them and rewriting zips is a
    // different operation entirely. Refuse with a clear pointer to
    // `yarn patch` — but only when an npm patch is actually in scope:
    // a polyglot repo's pypi/gem/go patches apply fine under PnP, and a
    // global-tree or non-npm `--ecosystems` run never crawls this
    // checkout's node_modules at all. pnpm, bun and vlt get an
    // informational note; the substantive safety is core's rename-over
    // write (`utils::fs::atomic_write_bytes` never touches the store's
    // shared inode).
    // A cargo config above the repository root is never read in a
    // workspace run; it may move crates.io elsewhere, so the Cargo patches
    // refuse instead of patching the registry cache blind.
    if let Some(why) = cargo_config_outside_root(&args, &manifest) {
        let code = refuse_cargo_config_outside_root(&args, &why, &user_patch_skips);
        return ApplyRunReport {
            skipped: user_patch_skips,
            ..ApplyRunReport::run_failure(code, CARGO_CONFIG_OUTSIDE_ROOT, why)
        };
    }
    match detect_npm_pkg_manager(args.common.read_scope(), &args.common.cwd) {
        NpmPkgManager::YarnBerryPnP => {
            if eco_in_local_scope(&args.common, Ecosystem::Npm) && manifest_targets_npm(&manifest) {
                let code = refuse_yarn_pnp_with_skips(&args, &user_patch_skips);
                return ApplyRunReport {
                    skipped: user_patch_skips,
                    ..ApplyRunReport::run_failure(
                        code,
                        "yarn_pnp_unsupported",
                        YARN_PNP_UNSUPPORTED,
                    )
                };
            }
        }
        NpmPkgManager::Pnpm => {
            if !args.common.json && !args.common.silent {
                eprintln!(
                    "Note: pnpm layout detected. Copy-on-write will keep the global store untouched."
                );
            }
            // Non-fatal — the rename-over write handles the safety. JSON
            // consumers see the layout-detected info in the apply
            // envelope's existing events (no separate event added here yet).
        }
        NpmPkgManager::Bun => {
            if !args.common.json && !args.common.silent {
                if bun_uses_global_store(&args.common.cwd) {
                    // #635: the installed package dirs ARE the shared
                    // store (<cache>/links/...), so copy-on-write cannot
                    // isolate them; core refuses each such package.
                    eprintln!(
                        "Note: bun global store detected (install.globalStore). Packages linked \
                         from the shared Bun cache are used by other projects and will not be \
                         patched; set `globalStore = false` under `[install]` in bunfig.toml \
                         (and unset BUN_INSTALL_GLOBAL_STORE), then reinstall."
                    );
                } else {
                    eprintln!(
                        "Note: bun layout detected. Copy-on-write will keep ~/.bun/install/cache/ untouched."
                    );
                }
            }
            // Same shape as pnpm: bun hard-links from its global
            // install cache by default. The rename-over write handles the
            // safety; this is informational only.
        }
        NpmPkgManager::Vlt => {
            if !args.common.json && !args.common.silent {
                eprintln!(
                    "Note: vlt layout detected. Copy-on-write keeps vlt's shared package store \
                     (<vlt cache>/store/v1) untouched."
                );
            }
            // vlt 1.2 hard-links store files from its machine-wide cache
            // (the Linux default); the rename-over write gives every patched
            // file a private inode, so this is informational only.
        }
        // Exhaustive on purpose (no `_`): a new package-manager layout must
        // make an explicit appearance here — silence is a decision, not a
        // default.
        NpmPkgManager::Npm | NpmPkgManager::YarnClassic | NpmPkgManager::Unknown => {}
    }

    // Boxed: this frame stays under the whole apply (see `boxed`).
    let outcome = crate::ecosystem_dispatch::boxed(|| {
        apply_patches_inner(&args, manifest, &user_patched, client)
    })
    .await;
    match outcome {
        Ok(ApplyOutcome {
            success,
            results,
            unmatched,
            lockfile_only,
            stale,
            run_warnings,
            fallback_skips,
            unreported,
            caveats,
            targeted,
            show_summary,
            nuget,
        }) => {
            // The manifest purls no installed copy matched, as events:
            // the envelope's, a nested caller's and telemetry's are one.
            let absent = absent_events(&args.common, &unmatched, &lockfile_only, &stale);
            let patched_count = results
                .iter()
                .filter(|r| r.success && !r.files_patched.is_empty())
                .count();

            // Applied-with-advisory results: the bytes ARE patched, but a
            // post-write ownership restore was not permitted (core carries
            // it as `error` on a SUCCESSFUL result, where the event mapper
            // rightly ignores it). It rides the run-warning channel so it
            // is never silent.
            let mut run_warnings = run_warnings;
            // A Maven build whose `.mvn/maven.config` could not be read one
            // way: no local repository was guessed at, so say why its
            // `~/.m2` copies were not found.
            let maven = |purl: &str| Ecosystem::from_purl(purl) == Some(Ecosystem::Maven);
            if !args.common.is_global()
                && (unmatched.iter().any(|purl| maven(purl))
                    || results.iter().any(|r| maven(&r.package_key)))
            {
                use socket_patch_core::crawlers::maven_crawler::JvmEnv;
                if let Some(why) = JvmEnv::for_project(&args.common.cwd).m2_undetermined {
                    run_warnings.push(RunWarning {
                        code: "maven_local_repository_undetermined".to_string(),
                        detail: why,
                    });
                }
            }
            // A nested apply's caller (get, scan) already reported the
            // overrides it approved; repeating them would double each line.
            // Skips are new to `get`, which checked only its selection; a
            // JSON caller gets them through the report.
            let user_patch_warnings: Vec<RunWarning> = user_patch_warnings
                .into_iter()
                .filter(|(code, _)| match &args.nested {
                    None => true,
                    Some(n) => n.report_user_patch_skips && code == super::user_patches::CONFLICT,
                })
                .map(|(code, detail)| RunWarning { code, detail })
                .collect();
            run_warnings.extend(user_patch_warnings.iter().cloned());
            run_warnings.extend(unsupported_warning);
            let patched = results.iter().map(|r| r.package_key.as_str());
            run_warnings
                .extend(super::bazel_maven_notices(&args.common, patched, false, false).await);
            run_warnings.extend(results.iter().flat_map(|r| {
                let note = r.error.as_deref().filter(|_| r.success).unwrap_or_default();
                socket_patch_core::patch::apply::advisory_warning_codes(note)
                    .into_iter()
                    .map(move |code| RunWarning {
                        code: code.to_string(),
                        detail: format!("{}: {note}", normalize_purl(&r.package_key)),
                    })
            }));

            // Cargo keys a registry / `cargo vendor` crate's compiled
            // artifacts on its package id, never its source bytes: a
            // project built before this apply would keep linking the
            // pre-patch rlib (#387). Invalidate this project's compiled
            // copies of every crate whose bytes just changed.
            // The warnings also ride the report, for a nested caller's
            // envelope (`scan` / `get`).
            let mut cache_warnings: Vec<RunWarning> = Vec::new();
            if !args.common.dry_run {
                let rewritten = results.iter().filter(|r| {
                    r.success
                        && !r.files_patched.is_empty()
                        && r.package_path != VENDOR_OWNED_MARKER
                });
                cache_warnings.extend(
                    socket_patch_core::utils::cargo_build_cache::invalidate_project(
                        args.common.read_scope(),
                        &args.common.cwd,
                        rewritten.map(|r| r.package_key.as_str()),
                    )
                    .into_iter()
                    .map(|(code, detail)| RunWarning { code, detail }),
                );
                run_warnings.extend(cache_warnings.iter().cloned());
            }
            // A global Go apply patches the module cache in place: a tool
            // already built from it with `go install` keeps the unpatched
            // code until it is rebuilt (#422). Read-only, so a dry run
            // over an already-patched cache says so too. An embedded
            // `--vex` checks again and says so itself.
            if args.common.is_global() {
                let (patched, dirs) = patched_go_modules(&results);
                let (warnings, _) =
                    socket_patch_core::utils::go_installed_tools::audit(patched, dirs).await;
                let warnings: Vec<RunWarning> = warnings
                    .into_iter()
                    .map(|(code, detail)| RunWarning { code, detail })
                    .collect();
                run_warnings.extend(warnings.iter().cloned());
                cache_warnings.extend(warnings);
            }
            // A NuGet package is patched where NuGet restored it, but a
            // built project runs the copy in its build output, which stays
            // unpatched until the project is built again (#2198).
            // Read-only, and a package an earlier run patched counts too.
            // A global run has no project to search.
            let stale_output = nuget_output_copies::audit(
                args.common.read_scope(),
                &args.common.cwd,
                nuget.patched.clone(),
            )
            .await;
            run_warnings.extend(
                stale_output
                    .warnings()
                    .into_iter()
                    .map(|(code, detail)| RunWarning { code, detail }),
            );

            // Run-level advisories + best-effort fallback-home skips on the
            // human path: one gated stderr line each. `--silent` is
            // errors-only, and under `--json` the envelope copies below are
            // the machine channel — same gating as scan's run warnings.
            if !args.common.json && !args.common.silent {
                for w in &run_warnings {
                    // Sources-unavailable codes restate the staging layer's
                    // own `Error:` diagnostic (already printed, even under
                    // --silent); they exist for the JSON envelope.
                    //
                    // So does the coded copy of a package's refusal (a gem
                    // whose native extension cannot be rebuilt): the
                    // package's own `Error: Failed to patch` line carries
                    // the same text, and a build failure's is many lines
                    // long (#2117). And of an incomplete patch, whose
                    // `Error:` line says the same.
                    if !is_stage_failure_code(&w.code)
                        && !restates_a_failure(w, &results)
                        && !caveats.restated_by(w)
                    {
                        eprintln!("Warning: {}", w.detail);
                    }
                }
                for skip in &fallback_skips {
                    eprintln!("Warning: {}", skip.detail());
                }
                for copy in &caveats.other_project {
                    eprintln!("Warning: {}: {}", normalize_purl(&copy.purl), copy.detail);
                }
                // A gem build that holds none of a patch's files (the JRuby
                // build of a gem patched in its C code): nothing to do, said
                // in plain words, each distinct one once. It is the copy's
                // `skipped` event under `--json`.
                let mut noted = HashSet::new();
                for left in &caveats.not_in_build {
                    if noted.insert((left.purl.as_str(), left.detail.as_str())) {
                        eprintln!("Note: {}: {}", normalize_purl(&left.purl), left.detail);
                    }
                }
                // A copy skipped as not supported yet (a compiled conda
                // build) stays unpatched: a warning, once per copy.
                let mut warned = HashSet::new();
                for copy in &caveats.unsupported {
                    let warning = copy.warning();
                    if warned.insert(warning.clone()) {
                        eprintln!("Warning: {warning}");
                    }
                }
                // A record left to the hosted patch the lockfile wires in
                // its place: a warning, once per record and copy.
                for record in &caveats.superseded {
                    let warning = record.detail();
                    if warned.insert(warning.clone()) {
                        eprintln!("Warning: {warning}");
                    }
                }
                // A package's sidecar advisory (the PyPI `RECORD`, a gem
                // `--redownload`, `go mod verify`, a signed NuGet package,
                // a Gradle cache copy) is `sidecars[]` under `--json`; a
                // person reads it here, each distinct one once. An
                // error-severity record is its package's failure and is
                // printed with it.
                //
                // The exception is a PyPI `RECORD` that was not brought in
                // line (`pypi_record_stale`), the one advisory about the
                // packages it is reported for: its line names them, those
                // told the same thing sharing one, printed where the first
                // of them is met (`ui::sidecar_advisory_lines`).
                let record_lines =
                    crate::ui::sidecar_advisory_lines(results.iter().filter_map(|result| {
                        let advisory = result.sidecar.as_ref()?.advisory.as_ref()?;
                        Some((result.package_key.as_str(), advisory))
                    }));
                let mut advised = HashSet::new();
                for result in &results {
                    use socket_patch_core::patch::sidecars::SidecarSeverity;
                    let Some(record) = &result.sidecar else {
                        continue;
                    };
                    let gradle = record
                        .advisory
                        .as_ref()
                        .is_some_and(|a| a.code == SidecarAdvisoryCode::GradleRefreshReverts);
                    let extra = if gradle {
                        maven_sidecars::gradle_extra_records(
                            &result.package_key,
                            Path::new(&result.package_path),
                        )
                    } else {
                        Vec::new()
                    };
                    for advisory in std::iter::once(record)
                        .chain(&extra)
                        .filter_map(|r| r.advisory.as_ref())
                    {
                        let label = match advisory.severity {
                            SidecarSeverity::Info => "Note",
                            SidecarSeverity::Warning => "Warning",
                            SidecarSeverity::Error => continue,
                        };
                        if advisory.code == SidecarAdvisoryCode::PypiRecordStale {
                            let line = record_lines
                                .iter()
                                .find(|(message, _)| *message == advisory.message);
                            if let (Some((_, line)), true) =
                                (line, advised.insert(advisory.message.clone()))
                            {
                                eprintln!("{label}: {line}");
                            }
                            continue;
                        }
                        if advised.insert(advisory.message.clone()) {
                            eprintln!("{label}: {}", advisory.message);
                        }
                    }
                }
                // A NuGet package's signature advisory names its package:
                // its message lists package-relative files, which two
                // packages can share. Each distinct one once.
                let mut signature_notes = HashSet::new();
                for (purl, _, record) in &nuget.signatures {
                    let Some(advisory) = &record.advisory else {
                        continue;
                    };
                    let message = advisory
                        .message
                        .strip_prefix("NuGet: ")
                        .unwrap_or(&advisory.message);
                    let line = format!("Note: {}: {message}", normalize_purl(purl));
                    if signature_notes.insert(line.clone()) {
                        eprintln!("{line}");
                    }
                }
            }
            // The copies under `.socket/go-patches` are as this run leaves
            // them (a reconcile may have removed the last one).
            run_warnings.extend(crate::commands::sync_bazelignore(&args.common, true).await);

            // Human per-package report BEFORE the embedded VEX runs, so
            // the VEX step's own notes follow the report instead of
            // landing in the middle of it. Only the JSON envelope needs
            // the VEX result first.
            if !args.common.json && !args.common.silent {
                let cwd = std::fs::canonicalize(&args.common.cwd)
                    .unwrap_or_else(|_| args.common.cwd.clone());
                // A nested apply's caller (`scan`, `get`) has listed the
                // packages itself: the block that names them again is left
                // out, and the result is one short line.
                let compact = args.nested.is_some();
                let block = if compact {
                    Vec::new()
                } else {
                    format_results_block(&results, &caveats, args.common.dry_run, &cwd)
                };
                let mut block = block.iter().peekable();
                // A nested apply's caller already ended its stdout with a
                // blank line (its listing or table), so the block's leading
                // separator goes to stderr: one blank line on a pipe, the
                // same spacing on a terminal.
                if args.nested.is_some() && block.next_if(|l| l.is_empty()).is_some() {
                    eprintln!();
                }
                for line in block {
                    println!("{line}");
                }
                if args.common.verbose && !results.is_empty() {
                    print_verbose_verification(&results);
                }
                let tally = ApplyTally {
                    stale: stale.len(),
                    ..tally_results(&results, &caveats)
                };
                if show_summary && compact {
                    println!(
                        "{}",
                        format_compact_summary(&tally, targeted, unmatched.len())
                    );
                } else if show_summary {
                    println!();
                    if args.common.dry_run {
                        for line in format_dry_run_summary(&tally, unmatched.len()) {
                            println!("{line}");
                        }
                    } else {
                        println!("{}", format_summary_line(&tally, targeted, unmatched.len()));
                    }
                }
            }

            // Embedded VEX: only on a successful apply and only when
            // `--vex <path>` was passed. Re-read the manifest fresh so
            // verification observes the just-applied on-disk state. The
            // result is folded into the JSON envelope / human output
            // below and flips the exit code on failure (per the
            // fail-the-command contract). `None` => not requested.
            //
            // A dry run applies nothing, so there is no just-applied
            // state to attest: generating here verified the deliberately
            // unapplied tree, spuriously failed the whole command with
            // `no_applicable_patches`, and would write an attestation
            // file during --dry-run. Skip instead.
            let vex_result = if success && !args.common.dry_run && args.vex.vex.is_some() {
                let params = args.vex.to_build_params(client.get());
                Some(generate_vex_from_manifest_path(&args.common, &params, &manifest_path).await)
            } else {
                None
            };
            let vex_failed = matches!(vex_result, Some(Err(_)));
            // A failed apply attests nothing: the document a previous run
            // left at `--vex` goes, while the lock is still held (#2315).
            let stale_vex_removed = if success {
                None
            } else {
                args.vex.remove_unattested_doc(&args.common).await
            };
            // Every mutation — the patches and the VEX attestation — is
            // done: release the lock before output and telemetry.
            lock.release();

            if args.common.json {
                let mut env = Envelope::new(Command::Apply);
                env.dry_run = args.common.dry_run;
                for skip in &user_patch_skips {
                    env.record(skip.clone());
                }
                for result in &results {
                    env.record(caveats.event_of(result, args.common.dry_run));
                    // Mismatch overwrites ride as Skipped warning events
                    // (same pattern as the vendor warnings): the package's
                    // Applied event stands, the warning is per-file.
                    for file in mismatch_overwritten_files(result) {
                        env.record(
                            PatchEvent::new(PatchAction::Skipped, result.package_key.clone())
                                .with_reason(
                                    "content_mismatch_overwritten",
                                    mismatch_event_detail(&file, args.common.dry_run),
                                ),
                        );
                    }
                    // Sidecar records live on the envelope, not on
                    // individual events. Consumers iterate
                    // `envelope.sidecars[]` and JOIN against
                    // `events[]` by `purl` for per-package context.
                    if let Some(ref sidecar) = result.sidecar {
                        env.sidecars.push(sidecar.clone());
                        // A Gradle cache copy's other Info advisories
                        // (daemon, shared user home) ride their own
                        // records.
                        if sidecar
                            .advisory
                            .as_ref()
                            .is_some_and(|a| a.code == SidecarAdvisoryCode::GradleRefreshReverts)
                        {
                            env.sidecars.extend(maven_sidecars::gradle_extra_records(
                                &result.package_key,
                                Path::new(&result.package_path),
                            ));
                        }
                    }
                    // A NuGet package's signature advisory: a record of
                    // its own, after the package's.
                    env.sidecars.extend(nuget.signatures_of(result).cloned());
                }
                // Manifest entries that targeted in-scope ecosystems but
                // had no installed package on disk — emit one Skipped
                // event per purl so downstream consumers can surface them:
                // `package_not_installed`, or `patch_stale` for a record
                // whose package the project uses at another version.
                for event in &absent {
                    env.record(event.clone());
                }
                // Gem copies left as they were on purpose: one Skipped event
                // each, with the reason. Never an `applied` event with no
                // files.
                for left in &caveats.not_in_build {
                    env.record(left.event());
                }
                // Copies skipped as not supported yet (a compiled conda
                // build): one Skipped event per record and copy, with the
                // reason, which names the copy.
                let mut recorded = HashSet::new();
                for copy in &caveats.unsupported {
                    if recorded.insert((copy.purl.as_str(), copy.detail.as_str())) {
                        env.record(copy.event());
                    }
                }
                // Records a lockfile-wired hosted patch superseded: one
                // Skipped event per record and copy, naming that patch.
                // Not beside another copy's applied or failed event,
                // which is the record's outcome (as a nested caller reads
                // it, see `collect_apply_outcomes`).
                let decided: HashSet<&str> = results
                    .iter()
                    .filter(|r| {
                        caveats.event_of(r, args.common.dry_run).action != PatchAction::Skipped
                    })
                    .map(|r| r.package_key.as_str())
                    .collect();
                for event in superseded_events(&caveats.superseded) {
                    if event
                        .purl
                        .as_deref()
                        .is_none_or(|purl| !decided.contains(purl))
                    {
                        env.record(event);
                    }
                }
                // Best-effort gem-env fallback-home copies left unpatched:
                // one non-fatal Skipped event each, with the copy's path
                // and reason. Never a Failed event — the bundle-store copy
                // (the one bundler loads) applied, so the run stands.
                for skip in &fallback_skips {
                    env.record(
                        PatchEvent::new(PatchAction::Skipped, skip.purl.clone())
                            .with_reason(FALLBACK_HOME_SKIPPED, skip.detail()),
                    );
                }
                // Another project's gems: a code of their own, and never
                // a failure either.
                for copy in &caveats.other_project {
                    env.record(copy.event());
                }
                // Run-level advisories (the gem config-root containment
                // skip, the sources-unavailable reason): the envelope's
                // `warnings[]` is their machine channel — stderr is
                // suppressed under --json.
                env.warnings.extend(commit_recovery);
                env.warnings.extend(run_warnings.iter().cloned());
                // A token whose org could not be resolved put the run on the
                // proxy (stderr already said so); the embedded `--vex` reuses
                // this client and leaves reporting it to the host. A run
                // that built no client fell back to nothing.
                env.warnings.extend(
                    client
                        .get()
                        .and_then(crate::commands::vex_sources::api_auth_fallback_warning),
                );
                env.warnings.extend(stale_vex_removed);
                if !success {
                    env.mark_partial_failure();
                }
                match &vex_result {
                    Some(Ok(summary)) => {
                        env.vex = Some(VexSummary {
                            path: args
                                .vex
                                .vex
                                .as_ref()
                                .expect("vex_result is Some only when --vex was given")
                                .display()
                                .to_string(),
                            statements: summary.statements,
                            affected: summary.affected,
                            format: "openvex-0.2.0".to_string(),
                            // note_warning suppressed these on stderr under
                            // --json; the envelope copy is their only
                            // surviving channel.
                            warnings: summary.warnings.clone(),
                        });
                    }
                    Some(Err(e)) => {
                        env.warnings.extend(e.embedded_warnings());
                        env.mark_error(EnvelopeError::new(e.code, e.message.clone()));
                    }
                    None => {}
                }
                println!("{}", env.to_pretty_json());
            }

            // Human-readable VEX status (JSON mode already folded the
            // outcome into the envelope above).
            if !args.common.json {
                match &vex_result {
                    Some(Ok(summary)) => {
                        if !args.common.silent {
                            println!(
                                "{}",
                                crate::commands::vex::format_vex_written(
                                    summary.statements,
                                    summary.affected,
                                    args.vex
                                        .vex
                                        .as_ref()
                                        .expect("vex_result is Some only when --vex was given"),
                                )
                            );
                        }
                    }
                    Some(Err(e)) => e.print_embedded(&args.common),
                    None => {
                        // Only a dry run that itself succeeded skips VEX
                        // *because* of --dry-run; a failed one would have
                        // skipped it anyway.
                        if !args.common.silent
                            && success
                            && args.common.dry_run
                            && args.vex.vex.is_some()
                        {
                            println!(
                                "{}",
                                crate::commands::vex::format_vex_dry_run_skip("applied")
                            );
                        }
                    }
                }
            }

            // Track telemetry
            let failures = if success {
                Vec::new()
            } else {
                collect_apply_failures(&results, &caveats, &unmatched, &lockfile_only)
            };
            let reported = reported_patches(
                &results,
                &caveats,
                &failures,
                &unreported,
                &absent,
                args.common.dry_run,
                &patch_uuids,
            );
            if success {
                track_patch_applied(
                    telemetry_command(&args),
                    patched_count,
                    args.common.dry_run,
                    &reported,
                    &telemetry(),
                )
                .await;
            } else {
                track_patch_apply_failed(
                    telemetry_command(&args),
                    run_failure_code(&run_warnings),
                    "One or more patches failed to apply",
                    args.common.dry_run,
                    &reported,
                    &telemetry(),
                )
                .await;
            }

            // The mismatch overwrites and the run's advisories, for a nested
            // caller's envelope (the JSON events above are the standalone
            // apply's copy). A stage failure reaches it as `run_error`.
            let mut warnings = mismatch_overwrite_warnings(&results, args.common.dry_run);
            warnings.extend(
                run_warnings
                    .iter()
                    .filter(|w| !is_stage_failure_code(&w.code))
                    .cloned(),
            );
            // A stale patch is rarely one the caller selected, so its
            // skip would go unsaid in the caller's envelope: a warning
            // each, which names the patch and the remedy. Not when the
            // caller prunes it next.
            if args.announces_stale() {
                warnings.extend(stale.iter().map(|patch| patch.warning(&args.common)));
            }
            // Nor is a record the lockfile's hosted patch superseded.
            let mut said = HashSet::new();
            for record in &caveats.superseded {
                let warning = record.warning();
                if said.insert(warning.detail.clone()) {
                    warnings.push(warning);
                }
            }
            let (applied, skipped) = collect_apply_outcomes(
                &results,
                &caveats,
                &absent,
                user_patch_skips,
                args.common.dry_run,
            );
            // A requested-but-failed VEX flips an otherwise-successful
            // apply to a non-zero exit (fail-the-command contract).
            if success && !vex_failed {
                return ApplyRunReport {
                    applied,
                    skipped,
                    warnings,
                    ..ApplyRunReport::default()
                };
            }
            let run_error = if let Some(Err(e)) = &vex_result {
                Some((e.code.to_string(), e.message.clone()))
            } else if failures.is_empty() {
                // Nothing per-patch explains the failure: the run-level
                // reason (sources unavailable) or a generic one.
                Some(
                    run_warnings
                        .iter()
                        .find(|w| is_stage_failure_code(&w.code))
                        .map(|w| (w.code.clone(), w.detail.clone()))
                        .unwrap_or_else(|| {
                            (
                                "apply_failed".to_string(),
                                "One or more patches failed to apply".to_string(),
                            )
                        }),
                )
            } else {
                None
            };
            ApplyRunReport {
                code: 1,
                failures,
                run_error,
                applied,
                skipped,
                warnings,
            }
        }
        Err(e) => {
            lock.release();
            let err = EnvelopeError::new("apply_failed", e.clone());
            let code = report_apply_failure(&args, &err, &e, &user_patch_skips, &telemetry()).await;
            ApplyRunReport {
                skipped: user_patch_skips,
                ..ApplyRunReport::run_failure(code, "apply_failed", e)
            }
        }
    }
}

/// The command an apply run's telemetry reports: `apply`, or the `scan` /
/// `get` whose agent mode ran it.
fn telemetry_command(args: &ApplyArgs) -> &'static str {
    args.nested.map_or("apply", |nested| nested.command)
}

/// The patches an apply run acted on, as its telemetry names them: the
/// run's per-package events ([`GemCaveats::event_of`], what `--json`
/// prints), the failures no result describes (`unreported`, once each; a
/// record no copy matched is left out when another copy applied it, while
/// a refusal of the whole base stands beside its applied copies), and the
/// patches that failed
/// the run by not being installed (`failures`), each under the patch its
/// manifest record names. Last come the records no installed copy matched
/// (`absent`, [`absent_events`]): a stale patch as `stale`, the others as
/// `skipped` / `package_not_installed`. A run that succeeded reports them
/// too; on one they failed, the failure above says more and stands.
///
/// `unreported` comes before `failures` and `absent`: a copy no release
/// variant matches leaves its variants unmatched too, and that copy is
/// installed.
///
/// A plain fn, so the events it builds stay off the async frame of `run`.
fn reported_patches(
    results: &[ApplyResult],
    caveats: &GemCaveats,
    failures: &[ApplyFailure],
    unreported: &[(String, ApplyFailureCause)],
    absent: &[PatchEvent],
    dry_run: bool,
    patch_uuids: &HashMap<String, String>,
) -> Vec<socket_patch_core::telemetry::PatchOutcome> {
    let applied: HashSet<&str> = results
        .iter()
        .filter(|r| r.success)
        .map(|r| r.package_key.as_str())
        .collect();
    let mut named: HashSet<&str> = HashSet::new();
    let unreported: Vec<PatchEvent> = unreported
        .iter()
        .filter(|(purl, cause)| {
            !(*cause == ApplyFailureCause::NoMatchingVariant && applied.contains(purl.as_str()))
                && named.insert(purl.as_str())
        })
        .map(|(purl, cause)| {
            PatchEvent::new(PatchAction::Failed, purl.as_str()).with_cause(cause.as_str())
        })
        .collect();
    let events: Vec<PatchEvent> = results
        .iter()
        .map(|result| caveats.event_of(result, dry_run))
        .chain(unreported)
        .chain(
            failures
                .iter()
                .filter(|f| f.code == "package_not_installed" && !named.contains(f.purl.as_str()))
                .map(|f| f.event(&f.purl)),
        )
        .chain(
            absent
                .iter()
                .filter(|event| {
                    event
                        .purl
                        .as_deref()
                        .is_none_or(|purl| !named.contains(purl))
                })
                .cloned(),
        )
        // A superseded record has no result: its skip is its outcome,
        // unless another copy of it was patched or failed.
        .chain(superseded_events(&caveats.superseded))
        .collect();
    crate::telemetry_outcomes::patch_outcomes(
        &events,
        socket_patch_core::telemetry::MODE_AGENT,
        crate::telemetry_outcomes::uuid_lookup(patch_uuids),
    )
}

/// The `error_code` of a failed apply run's telemetry: the stage that
/// kept it from patching anything (`sources_download_failed`,
/// `offline_missing_sources`), else `apply_failed`, with each failed
/// patch's own cause beside it.
fn run_failure_code(run_warnings: &[RunWarning]) -> &str {
    run_warnings
        .iter()
        .find(|w| is_stage_failure_code(&w.code))
        .map_or("apply_failed", |w| w.code.as_str())
}

/// The one apply-failure exit: `apply_failed` telemetry, then the error
/// envelope (`--json`) or an `Error:` line that prints even under
/// `--silent` ("errors only", never "nothing" — exit 1 with no message
/// would be undiagnosable), exit 1. Shared by the manifest read in `run`
/// and `apply_patches_inner`'s `Err` arm. `err` is the `--json` error
/// (`apply_failed`, or the manifest-load code); `error` is the plain text
/// for telemetry and the human line.
async fn report_apply_failure(
    args: &ApplyArgs,
    err: &EnvelopeError,
    error: &str,
    skipped: &[PatchEvent],
    telemetry: &TelemetryAuth,
) -> i32 {
    track_patch_apply_failed(
        telemetry_command(args),
        &err.code,
        error,
        args.common.dry_run,
        &[],
        telemetry,
    )
    .await;
    if args.common.json {
        let mut env = Envelope::new(Command::Apply);
        env.dry_run = args.common.dry_run;
        for skip in skipped {
            env.record(skip.clone());
        }
        env.mark_error(err.clone());
        println!("{}", env.to_pretty_json());
    } else {
        eprintln!("Error: {}", crate::ui::sentence_case(error));
    }
    1
}

/// Synthesize one vendor-owned `Skipped`/`vendored` result per in-scope
/// vendored purl, BEFORE the crawl-driven matching (and its empty-crawl
/// early returns): a vendored package must surface as vendored — never as
/// `package_not_installed` — even when its installed tree is absent (e.g.
/// node_modules wiped; the committed artifact is the source of truth).
/// Sorted for deterministic event order. Returns `(results, matched,
/// vendored_bases)` where `vendored_bases` lets a vendored variant account
/// for its qualified siblings (mirrors vendor's own unmatched accounting).
///
/// A plain fn (not inlined into `apply_patches_inner`) so its temporaries
/// don't ride the async poll frame — that frame sits on the
/// scan→download→apply in-process chain and must fit Windows' 1 MiB
/// main-thread stack in debug builds.
fn synthesize_vendor_owned_results(
    target_manifest_purls: &HashSet<String>,
    vendored_purls: &HashSet<PurlKey>,
) -> (Vec<ApplyResult>, HashSet<String>, HashSet<String>) {
    let is_vendored = |p: &str| purl_keys_cover(vendored_purls, p);
    let mut results: Vec<ApplyResult> = Vec::new();
    let mut matched: HashSet<String> = HashSet::new();
    let mut vendored_targets: Vec<String> = target_manifest_purls
        .iter()
        .filter(|p| is_vendored(p))
        .cloned()
        .collect();
    vendored_targets.sort();
    for purl in vendored_targets {
        results.push(ApplyResult {
            package_key: purl.clone(),
            package_path: VENDOR_OWNED_MARKER.to_string(),
            success: true,
            files_verified: Vec::new(),
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        });
        matched.insert(purl);
    }
    let vendored_bases: HashSet<String> = matched
        .iter()
        .map(|p| strip_purl_qualifiers(p).to_string())
        .collect();
    (results, matched, vendored_bases)
}

/// Targeted manifest purls that matched nothing: not attempted (or
/// vendor-synthesized) and not a qualified sibling of a vendored variant —
/// those are accounted for by the vendored base, not "not installed".
fn unmatched_purls(
    targets: &HashSet<String>,
    matched: &HashSet<String>,
    vendored_bases: &HashSet<String>,
) -> Vec<String> {
    targets
        .iter()
        .filter(|p| !matched.contains(*p) && !vendored_bases.contains(strip_purl_qualifiers(p)))
        .cloned()
        .collect()
}

/// Everything `apply_patches_inner` reports back to `run`'s output
/// builders (JSON envelope + human summary).
struct ApplyOutcome {
    /// Overall success — `false` fails the command (exit 1 /
    /// `partialFailure`).
    success: bool,
    results: Vec<ApplyResult>,
    /// In-scope manifest purls with no installed package on disk.
    unmatched: Vec<String>,
    /// The subset of [`Self::unmatched`] the project's own lockfiles
    /// resolve: deliberately not installed on this host (a platform-gated
    /// optional dependency, a devDependency under `--omit=dev`), so a calm
    /// skip that never fails the run (#403).
    lockfile_only: HashSet<String>,
    /// In-scope manifest purls for a version of a package the project no
    /// longer uses: its lockfiles or its installed tree hold another one.
    /// A skip of its own (`patch_stale`) that never fails the run, and
    /// never one of [`Self::unmatched`].
    stale: Vec<StalePatch>,
    /// Run-level advisories: JSON `warnings[]`, and one gated stderr line
    /// each on the human path (`--silent` = errors only) except the
    /// sources-unavailable codes (already printed by the stager): the gem
    /// config-root containment skip and the sources-unavailable reason
    /// (`run` adds `ownership_not_restored`).
    run_warnings: Vec<RunWarning>,
    /// Gem-env fallback-home copies deliberately left unpatched
    /// (best-effort class): one non-fatal `Skipped` event each in the
    /// envelope, one gated stderr line each on the human path.
    fallback_skips: Vec<FallbackHomeSkip>,
    /// Failures no result describes (no release variant matched the
    /// installed copy, a Maven base refused as a whole), per manifest
    /// purl: telemetry names them, as `results` name the rest.
    unreported: Vec<(String, ApplyFailureCause)>,
    /// The gem copies whose apply succeeded with a caveat
    /// ([`gem_ext::GemCaveat`]): the ones with nothing of the patch in
    /// their build, and the ones whose patch is incomplete.
    caveats: GemCaveats,
    /// In-scope (`--ecosystems`-filtered) manifest patches: the human
    /// summary's denominator.
    targeted: usize,
    /// Whether the run got far enough to print the human summary (not on
    /// the empty-scope no-op or the sources-unavailable bail, which print
    /// their own one-line outcome).
    show_summary: bool,
    /// What the run's NuGet packages need said beside their results.
    nuget: NugetNotes,
}

/// What an in-place NuGet apply reports beside its results (#2198).
#[derive(Default)]
struct NugetNotes {
    /// The `nuget_assembly_signature_invalidated` record of a package whose
    /// signed assemblies this run replaced, under the result's package key
    /// and path. It is a record of its own: the package's sidecar record
    /// (the `.nupkg.metadata` deletion and its advisory) keeps its shape.
    signatures: Vec<(String, String, SidecarRecord)>,
    /// The packages the run left patched, with the files that are patched
    /// now, for the build-output check.
    patched: Vec<PatchedPackage>,
}

impl NugetNotes {
    /// The signature records of `result`'s copy.
    fn signatures_of<'a>(
        &'a self,
        result: &'a ApplyResult,
    ) -> impl Iterator<Item = &'a SidecarRecord> {
        self.signatures
            .iter()
            .filter(|(purl, path, _)| *purl == result.package_key && *path == result.package_path)
            .map(|(_, _, record)| record)
    }

    /// Note the package of `result`, a NuGet apply over the record's
    /// `files`: its files that hold the patch now, written by this run or
    /// found patched. A dry run's would-write file is not there yet.
    ///
    /// An output copy with a file's original bytes holds the unpatched
    /// file. One with the bytes this run wrote over, when those were not
    /// the original, holds a file the run replaced: an earlier patch's
    /// (the default policy overwrites nothing else), as when one patch
    /// replaces another that changes the same files.
    fn note_patched(&mut self, result: &ApplyResult, files: &HashMap<String, PatchFileInfo>) {
        if !result.success {
            return;
        }
        let mut package = PatchedPackage::new(&result.package_key, Path::new(&result.package_path));
        for (key, info) in files {
            let written = result.files_patched.contains(key);
            let verified = result.files_verified.iter().find(|v| v.file == *key);
            let patched =
                written || verified.is_some_and(|v| v.status == VerifyStatus::AlreadyPatched);
            if !patched {
                continue;
            }
            package.track(key, Held::Unpatched, &info.before_hash, &info.after_hash);
            // The mismatch-overwrite signature (`mismatch_overwritten_files`).
            let overwritten = verified
                .filter(|v| {
                    written && v.expected_hash.is_some() && v.current_hash != v.expected_hash
                })
                .and_then(|v| v.current_hash.as_deref());
            if let Some(overwritten) = overwritten {
                package.track(key, Held::Replaced, overwritten, &info.after_hash);
            }
        }
        if !package.is_empty() {
            self.patched.push(package);
        }
    }
}

/// Run-warning code for the `--offline` sources-unavailable bail.
const OFFLINE_MISSING_SOURCES: &str = "offline_missing_sources";
/// Run-warning code for the download-failed sources-unavailable bail.
const SOURCES_DOWNLOAD_FAILED: &str = "sources_download_failed";

/// The sources-unavailable codes: the staging layer already printed their
/// `Error:` line on the human path, so `run` keeps them for JSON only.
fn is_stage_failure_code(code: &str) -> bool {
    code == OFFLINE_MISSING_SOURCES || code == SOURCES_DOWNLOAD_FAILED
}

/// Whether `warning` is the coded copy of a failed result's error (`<code>:
/// <detail>`, how a gem refusal is carried for the JSON envelope): the
/// human path already printed that text as the package's `Error: Failed to
/// patch` line.
fn restates_a_failure(warning: &RunWarning, results: &[ApplyResult]) -> bool {
    results.iter().filter(|r| !r.success).any(|r| {
        r.error
            .as_deref()
            .and_then(|error| error.strip_prefix(warning.code.as_str()))
            .and_then(|rest| rest.strip_prefix(": "))
            == Some(warning.detail.as_str())
    })
}

/// Why nothing could be applied when the patch sources are unavailable —
/// the `--json` envelope's only explanation for its empty, failing run
/// (the staging layer's stderr diagnostic is muted under `--json`).
fn stage_failure_warning(offline: bool) -> RunWarning {
    if offline {
        RunWarning {
            code: OFFLINE_MISSING_SOURCES.to_string(),
            detail: "one or more patches have no local source and --offline is set; run \
                     `socket-patch repair` to download the missing artifacts"
                .to_string(),
        }
    } else {
        RunWarning {
            code: SOURCES_DOWNLOAD_FAILED.to_string(),
            detail: "some patch artifacts could not be downloaded, so no patches were applied"
                .to_string(),
        }
    }
}

/// Per-package counts for the human summary, keyed by manifest purl — so
/// two physical copies of one package count once and the "applied"
/// numerator can never exceed the targeted denominator. Vendor-owned
/// synthesized results (not appliable work) are left out.
#[derive(Debug, Default, PartialEq, Eq)]
struct ApplyTally {
    /// Some copy had files patched (wet run).
    applied: usize,
    /// Not applied, and some copy was already fully patched.
    already: usize,
    /// Some copy could be patched (dry run: not already patched).
    can_patch: usize,
    /// Some copy failed.
    failed: usize,
    /// Owned by `socket-patch vendor` (its committed artifact is the
    /// patch; apply does no work for it).
    vendored: usize,
    /// No copy had anything to patch: every one is a build of the package
    /// that holds none of the code the patch changes
    /// ([`gem_ext::GemCaveat::NotInBuild`]), or is another project's gem
    /// ([`OtherProjectCopy`]). Nothing is left to do.
    not_applicable: usize,
    /// Some copy's patch is incomplete: its files are written (or the
    /// copy holds none of them), and the compiled code it runs is not the
    /// patch's ([`gem_ext::GemCaveat::Incomplete`]). The package is not
    /// patched, and is counted neither as applied nor as already patched.
    not_in_effect: usize,
    /// Every copy was skipped because patching it is not supported yet (a
    /// compiled conda build). The package is not patched.
    unsupported: usize,
    /// Every copy was left to the hosted patch the lockfile wires in place
    /// of the record ([`SupersededRecord`]). The record's patch is not
    /// applied; the lockfile's is what the package manager installed.
    superseded: usize,
    /// The record is for a version of the package the project no longer
    /// uses ([`StalePatch`]): nothing to patch, and never "not found on
    /// disk". Set by `run`, which knows the run's stale patches;
    /// [`tally_results`] counts results only.
    stale: usize,
}

fn tally_results(results: &[ApplyResult], caveats: &GemCaveats) -> ApplyTally {
    let mut by_purl: std::collections::BTreeMap<&str, Vec<&ApplyResult>> =
        std::collections::BTreeMap::new();
    let mut vendored: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut not_in_effect: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for r in results {
        if r.package_path == VENDOR_OWNED_MARKER {
            vendored.insert(r.package_key.as_str());
            continue;
        }
        // A package with an incomplete patch on any copy is not in
        // effect, once: its results, the incomplete one that wrote files
        // and any other copy's, count under that heading alone.
        if caveats.is_incomplete(&r.package_key) {
            not_in_effect.insert(r.package_key.as_str());
            continue;
        }
        by_purl.entry(r.package_key.as_str()).or_default().push(r);
    }
    // A copy with nothing of the patch in its build counts for its
    // package only when no copy of the package says more.
    let not_applicable: std::collections::BTreeSet<&str> = caveats
        .not_in_build
        .iter()
        .map(|copy| copy.purl.as_str())
        .chain(caveats.other_project.iter().map(|copy| copy.purl.as_str()))
        .filter(|purl| {
            !by_purl.contains_key(purl) && !vendored.contains(purl) && !not_in_effect.contains(purl)
        })
        .collect();
    // A skipped copy counts for its package only when no copy of the
    // package says more.
    let unsupported: std::collections::BTreeSet<&str> = caveats
        .unsupported
        .iter()
        .map(|copy| copy.purl.as_str())
        .filter(|purl| {
            !by_purl.contains_key(purl) && !vendored.contains(purl) && !not_in_effect.contains(purl)
        })
        .collect();
    // A superseded record counts for itself only when no copy of the
    // package says more.
    let superseded: std::collections::BTreeSet<&str> = caveats
        .superseded
        .iter()
        .map(|record| record.purl.as_str())
        .filter(|purl| {
            !by_purl.contains_key(purl) && !vendored.contains(purl) && !not_in_effect.contains(purl)
        })
        .collect();
    let mut tally = ApplyTally {
        vendored: vendored
            .iter()
            .filter(|k| !by_purl.contains_key(*k))
            .count(),
        not_applicable: not_applicable.len(),
        not_in_effect: not_in_effect.len(),
        unsupported: unsupported.len(),
        superseded: superseded.len(),
        ..ApplyTally::default()
    };
    for copies in by_purl.values() {
        let applied = copies
            .iter()
            .any(|r| r.success && !r.files_patched.is_empty());
        let can_patch = copies
            .iter()
            .any(|r| r.success && !all_files_already_patched(r));
        let already = copies.iter().any(|r| all_files_already_patched(r));
        if applied {
            tally.applied += 1;
        } else if already && !can_patch {
            tally.already += 1;
        }
        if can_patch {
            tally.can_patch += 1;
        }
        if copies.iter().any(|r| !r.success) {
            tally.failed += 1;
        }
    }
    tally
}

/// `Summary: 1 of 2 targeted patches applied, ...` (wet runs). The
/// failed and vendored buckets appear only when non-empty, so the counts
/// account for every targeted patch without cluttering the common case.
fn format_summary_line(tally: &ApplyTally, targeted: usize, not_found: usize) -> String {
    let mut parts = vec![
        format!(
            "{} of {} applied",
            tally.applied,
            plural(targeted, "targeted patch", "targeted patches")
        ),
        format!("{} already patched", tally.already),
    ];
    if tally.vendored > 0 {
        parts.push(format!("{} vendored", tally.vendored));
    }
    if tally.not_applicable > 0 {
        parts.push(format!("{} not applicable", tally.not_applicable));
    }
    if tally.not_in_effect > 0 {
        parts.push(format!("{} not in effect", tally.not_in_effect));
    }
    if tally.unsupported > 0 {
        parts.push(format!("{} not supported", tally.unsupported));
    }
    if tally.superseded > 0 {
        parts.push(format!("{} superseded", tally.superseded));
    }
    if tally.failed > 0 {
        parts.push(format!("{} failed", tally.failed));
    }
    if tally.stale > 0 {
        parts.push(format!("{} stale", tally.stale));
    }
    parts.push(format!("{not_found} not found on disk"));
    format!("Summary: {}", parts.join(", "))
}

/// [`format_summary_line`] for a nested apply, whose caller (`scan`, `get`)
/// lists the patched packages itself: `Applied 6 patches.`, and the other
/// buckets only when a patch landed in one
/// (`Applied 4 of 6 patches: 1 already patched, 1 failed.`).
fn format_compact_summary(tally: &ApplyTally, targeted: usize, not_found: usize) -> String {
    let rest: Vec<String> = [
        (tally.already, "already patched"),
        (tally.vendored, "vendored"),
        (tally.not_applicable, "not applicable"),
        (tally.not_in_effect, "not in effect"),
        (tally.unsupported, "not supported"),
        (tally.superseded, "superseded"),
        (tally.failed, "failed"),
        (tally.stale, "stale"),
        (not_found, "not found on disk"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}"))
    .collect();
    if rest.is_empty() {
        format!("Applied {}.", plural(tally.applied, "patch", "patches"))
    } else {
        format!(
            "Applied {} of {}: {}.",
            tally.applied,
            plural(targeted, "patch", "patches"),
            rest.join(", ")
        )
    }
}

/// The dry-run summary block: what a wet run would do, per package.
fn format_dry_run_summary(tally: &ApplyTally, not_found: usize) -> Vec<String> {
    let mut lines = vec![
        "Patch verification complete:".to_string(),
        format!(
            "  {} can be patched",
            plural(tally.can_patch, "package", "packages")
        ),
    ];
    if tally.already > 0 {
        lines.push(format!(
            "  {} already patched",
            plural(tally.already, "package", "packages")
        ));
    }
    if tally.not_applicable > 0 {
        lines.push(format!(
            "  {} not applicable",
            plural(tally.not_applicable, "package", "packages")
        ));
    }
    if tally.not_in_effect > 0 {
        lines.push(format!(
            "  {} would not take effect",
            plural(tally.not_in_effect, "package", "packages")
        ));
    }
    if tally.unsupported > 0 {
        lines.push(format!(
            "  {} not supported",
            plural(tally.unsupported, "package", "packages")
        ));
    }
    if tally.superseded > 0 {
        lines.push(format!(
            "  {} superseded",
            plural(tally.superseded, "patch", "patches")
        ));
    }
    if tally.failed > 0 {
        lines.push(format!(
            "  {} cannot be patched",
            plural(tally.failed, "package", "packages")
        ));
    }
    if tally.stale > 0 {
        lines.push(format!(
            "  {} stale",
            plural(tally.stale, "patch", "patches")
        ));
    }
    if not_found > 0 {
        lines.push(format!(
            "  {} not found on disk",
            plural(not_found, "package", "packages")
        ));
    }
    lines
}

/// One `Patched packages:` line. `copy` names the physical copy when a
/// package has more than one (otherwise the lines are indistinguishable).
fn format_patched_line(purl: &str, copy: Option<&str>, detail: &str) -> String {
    match copy {
        Some(copy) => format!("  {purl} ({copy}, {detail})"),
        None => format!("  {purl} ({detail})"),
    }
}

/// The wet run's `Patched packages:` block (empty when nothing would be
/// listed — no header over an empty list). Dry runs report through
/// [`format_dry_run_summary`] instead.
fn format_results_block(
    results: &[ApplyResult],
    caveats: &GemCaveats,
    dry_run: bool,
    cwd: &Path,
) -> Vec<String> {
    if dry_run {
        return Vec::new();
    }
    let mut copies: HashMap<&str, usize> = HashMap::new();
    for r in results {
        *copies.entry(r.package_key.as_str()).or_default() += 1;
    }
    let mut lines: Vec<String> = Vec::new();
    // A package whose patch is incomplete on some copy is no patched
    // package: its `Error:` line says what was written and what is not in
    // effect.
    for result in results.iter().filter(|r| {
        r.success && r.package_path != VENDOR_OWNED_MARKER && !caveats.is_incomplete(&r.package_key)
    }) {
        let detail = if !result.files_patched.is_empty() {
            // Summarize the per-file strategy used by this package: if
            // everything came from the same source, show just that tag;
            // otherwise list distinct sources.
            let mut tags: Vec<&'static str> =
                result.applied_via.values().map(|v| v.as_tag()).collect();
            tags.sort_unstable();
            tags.dedup();
            if tags.is_empty() {
                "patched".to_string()
            } else {
                format!("via {}", tags.join("+"))
            }
        } else if all_files_already_patched(result) {
            "already patched".to_string()
        } else {
            continue;
        };
        let copy = (copies
            .get(result.package_key.as_str())
            .copied()
            .unwrap_or(0)
            > 1)
        .then(|| crate::ui::display_copy_path(&result.package_path, cwd));
        lines.push(format_patched_line(
            &normalize_purl(&result.package_key),
            copy.as_deref(),
            &detail,
        ));
    }
    if lines.is_empty() {
        return lines;
    }
    let mut block = vec![String::new(), "Patched packages:".to_string()];
    block.extend(lines);
    block
}

/// `--verbose`: every verified file with its status and hashes.
fn print_verbose_verification(results: &[ApplyResult]) {
    println!("\nDetailed verification:");
    for result in results {
        println!("  {}:", result.package_key);
        for f in &result.files_verified {
            let status_str = match f.status {
                VerifyStatus::Ready => "ready",
                VerifyStatus::AlreadyPatched => "already patched",
                VerifyStatus::HashMismatch => "hash mismatch",
                VerifyStatus::NotFound => "not found",
                VerifyStatus::UnreadableMode => "unreadable file mode",
            };
            println!("    {} [{}]", f.file, status_str);
            if let Some(ref msg) = f.message {
                println!("      message: {msg}");
            }
            if let Some(ref h) = f.current_hash {
                println!("      current:  {h}");
            }
            if let Some(ref h) = f.expected_hash {
                println!("      expected: {}", expected_hash_label(h));
            }
            if let Some(ref h) = f.target_hash {
                println!("      target:   {h}");
            }
        }
    }
}

/// The verbose `expected:` value: a new-file collision carries an empty
/// expected hash (the patch adds the file, so there is no beforeHash; see
/// core `mark_new_file_collision`), shown as `(new file)` instead of a
/// blank line.
fn expected_hash_label(hash: &str) -> &str {
    if hash.is_empty() {
        "(new file)"
    } else {
        hash
    }
}

/// One gem copy `apply` left as it was because its build holds none of
/// the code the patch changes ([`gem_ext::GemCaveat::NotInBuild`]): the
/// JRuby build of a gem that takes no file of the patch. It is a `Skipped`
/// event of the patch, not an apply result.
struct LeftCopy {
    /// The manifest key of the patch.
    purl: String,
    /// The reason, in words.
    detail: String,
}

impl LeftCopy {
    fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_reason(gem_ext::NOT_IN_BUILD_CODE, self.detail.as_str())
    }
}

/// One copy whose patch is incomplete: the files of the patch are written
/// there and stay written, and what the copy runs is not all the patch's.
/// A gem copy whose compiled code was not rebuilt from the patched sources
/// ([`gem_ext::GemCaveat::Incomplete`]), or a multi-release jar that holds
/// a patched class again under `META-INF/versions/<n>/` without the patch
/// ([`check_versioned_copies`]). Its [`ApplyResult`] is among the run's
/// results, as the successful write it is (so its sidecar advisory and
/// per-file warnings are reported like any write's); this entry is what
/// makes the run fail and the copy read as not patched.
struct IncompleteCopy {
    /// The manifest key of the patch.
    purl: String,
    /// The result's `package_path`: which copy.
    path: String,
    /// The `errorCode` of the copy's event, and the code of its run
    /// warning: what is not in effect.
    code: &'static str,
    /// What was written and what is not in effect, in words.
    detail: String,
}

impl IncompleteCopy {
    /// The copy's event: `failed`, with the files this run wrote.
    fn event(&self, result: &ApplyResult) -> PatchEvent {
        PatchEvent::new(PatchAction::Failed, self.purl.clone())
            .with_error(self.code, self.detail.as_str())
            .with_files(patched_files(result))
    }

    /// The run warning that says the same as this copy's `Error:` line.
    fn warning_detail(&self) -> String {
        format!("{}: {}", self.purl, self.detail)
    }
}

/// `errorCode` of an installed copy of a release-variant package (a gem
/// or PyPI release whose manifest records are qualified) whose files
/// match no record of its release, keyed by the base purl: `apply` leaves
/// the copy as it is and fails, and `apply --check` reports it as drift.
const NO_MATCHING_VARIANT: &str = "no_matching_variant";

/// One installed copy `apply` left as it was because its files match no
/// record of its release in the manifest and it holds one of them with
/// other content: an edited copy, or another build of the version. The
/// copy IS installed, so its records are not reported as
/// `package_not_installed`; its failed [`ApplyResult`] (keyed by the base
/// purl, the error naming the copy) is among the run's results, and this
/// entry gives that result its own code.
///
/// The result stands for every record of the base, so the human summary
/// counts ONE failed patch for it however many records the base has.
struct NoVariantCopy {
    /// The base purl of the release.
    purl: String,
    /// The result's `package_path`: which copy.
    path: String,
}

/// The gem copies of a run whose apply succeeded with a caveat
/// ([`gem_ext::GemCaveat`]), and the copies no record matched.
#[derive(Default)]
struct GemCaveats {
    /// Copies with nothing of the patch in their build: skipped, and
    /// patched as far as they can be. They have no result.
    not_in_build: Vec<LeftCopy>,
    /// Copies whose patch is incomplete: a gem's, or a multi-release jar's
    /// ([`IncompleteCopy`]). They fail the run.
    incomplete: Vec<IncompleteCopy>,
    /// Copies skipped because patching them is not supported yet: a
    /// compiled conda build of a Python package. They have no result and
    /// do not fail the run.
    unsupported: Vec<UnsupportedCopy>,
    /// Installed copies whose files match no record of their release
    /// (gem or PyPI). Each has a failed result, keyed by the base purl.
    no_variant: Vec<NoVariantCopy>,
    /// Gems whose every installed copy is one Bundler does not load for
    /// the project ([`OtherProjectCopy`]): skipped. They have no result
    /// and do not fail the run.
    other_project: Vec<OtherProjectCopy>,
    /// Records of any ecosystem whose copy holds the build of a hosted
    /// patch the lockfile wires in their place ([`SupersededRecord`]):
    /// skipped. They have no result and do not fail the run.
    superseded: Vec<SupersededRecord>,
}

impl GemCaveats {
    /// The incomplete-patch entry of `result`'s copy, if it has one.
    fn incomplete_of(&self, result: &ApplyResult) -> Option<&IncompleteCopy> {
        self.incomplete
            .iter()
            .find(|copy| copy.purl == result.package_key && copy.path == result.package_path)
    }

    /// Whether some copy of the package `purl` has an incomplete patch.
    /// That package is not in effect, whatever its other copies say: it is
    /// never counted or listed as applied.
    fn is_incomplete(&self, purl: &str) -> bool {
        self.incomplete.iter().any(|copy| copy.purl == purl)
    }

    /// Whether `result` is the failure of a copy no record matched.
    fn is_no_variant(&self, result: &ApplyResult) -> bool {
        self.no_variant
            .iter()
            .any(|copy| copy.purl == result.package_key && copy.path == result.package_path)
    }

    /// [`result_to_event`], or the `failed` event of an incomplete patch
    /// or of a copy no record matched.
    fn event_of(&self, result: &ApplyResult, dry_run: bool) -> PatchEvent {
        match self.incomplete_of(result) {
            Some(copy) => copy.event(result),
            None if self.is_no_variant(result) => {
                PatchEvent::new(PatchAction::Failed, result.package_key.clone()).with_error(
                    NO_MATCHING_VARIANT,
                    result.error.clone().unwrap_or_default(),
                )
            }
            None => result_to_event(result, dry_run),
        }
    }

    /// Whether `warning` is the coded copy of an incomplete patch's
    /// `Error:` line, which the human path already printed.
    fn restated_by(&self, warning: &RunWarning) -> bool {
        self.incomplete
            .iter()
            .any(|copy| copy.code == warning.code && copy.warning_detail() == warning.detail)
    }
}

/// `Error: Patch of <purl> is incomplete: <what>` (stderr, even under
/// --silent): the files of the patch were written, and part of it is not
/// in effect.
fn format_patch_incomplete(purl: &str, what: &str) -> String {
    format!("Error: Patch of {purl} is incomplete: {what}")
}

/// `errorCode` of a best-effort gem copy in a `gem env` home that `apply`
/// left unpatched ([`FallbackHomeSkip`]): the patch is in effect on the
/// copy bundler loads. Keyed by the base purl.
const FALLBACK_HOME_SKIPPED: &str = "gem_fallback_home_skipped";

/// `errorCode` of a record for another project's gem
/// ([`OtherProjectCopy`]): nothing was applied. Keyed by the manifest key.
const OTHER_PROJECT_COPY_SKIPPED: &str = "gem_other_project_copy_skipped";

/// One gem `apply` left as it was because Bundler loads none of its
/// copies for the project. Either its every copy sits in a `gem env` home
/// Bundler does not load the project's gems from, and the Bundler lock
/// the project has does not list it: another project's gem (#2313). Or
/// the lock takes the gem from a `GIT` or `PATH` section, and the copy is
/// a registry release of it (#2560). A record
/// for it is one an earlier release wrote when it patched such a copy, or
/// one a `get` of its purl wrote. It is a `Skipped` event of the patch,
/// not an apply result, and never fails the run.
struct OtherProjectCopy {
    /// The manifest key of the patch.
    purl: String,
    /// Which copy, why it was left, and the `rollback` that drops the
    /// record: in words.
    detail: String,
}

impl OtherProjectCopy {
    fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone())
            .with_reason(OTHER_PROJECT_COPY_SKIPPED, self.detail.as_str())
    }
}

/// The gems of `unresolved` (the manifest keys with no copy to patch that
/// the project's locks do not resolve, [`lockfile_resolved`]) that are
/// another project's: a Bundler lock was read, and `rollback`'s resolver
/// finds a copy of them where this run's (`all_packages`, the copies `apply`
/// writes) found none, so each sits in a `gem env` home Bundler does not
/// load the project's gems from. A registry copy of a gem the lock takes
/// from a `GIT` or `PATH` section is reported here too, with a detail that
/// names the section: Bundler does not load that copy either. The detail
/// holds for a copy an earlier release patched and for one nothing ever
/// touched.
async fn other_project_gem_copies(
    common: &GlobalArgs,
    unresolved: &[String],
    all_packages: &HashMap<String, Vec<PathBuf>>,
) -> Vec<OtherProjectCopy> {
    if common.is_global() {
        return Vec::new();
    }
    let candidates: Vec<String> = unresolved
        .iter()
        .filter(|purl| {
            Ecosystem::from_purl(purl) == Some(Ecosystem::Gem)
                && !all_packages.contains_key(strip_purl_qualifiers(purl))
        })
        .cloned()
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    // Only a Bundler lock that was read can say the project does not use
    // a gem. With none (a gem library that commits no lock, a layout whose
    // lock is not read) the gem may be the project's own, not installed in
    // its path yet: it stays not installed. A gem a `GIT` or `PATH`
    // section names was read from the lock, whatever else of it decodes.
    let ctx = crate::commands::context::ProjectContext::new(common);
    let lock_read = ctx.gem_lock_read().await;
    let checkouts = crate::ecosystem_dispatch::gem_checkout_sources(&common.cwd).await;
    if !lock_read && checkouts.is_empty() {
        return Vec::new();
    }
    // The versions the lock lists each gem at: a copy of any other version
    // in the project's own Bundler path is one the project moved off
    // (#2565).
    let locked = crate::ecosystem_dispatch::gem_locked_versions(&common.cwd)
        .await
        .unwrap_or_default();
    let locked_instead =
        |purl: &str| crate::ecosystem_dispatch::gem_versions_locked_instead(&locked, purl);
    let stores = RubyCrawler::discover_bundle_stores(&common.cwd)
        .await
        .stores;
    let mut found = crate::ecosystem_dispatch::find_all_packages_for_rollback(
        &partition_purls(&candidates, None),
        &common.crawler_options(),
        true,
    )
    .await;
    candidates
        .into_iter()
        .filter_map(|purl| {
            let checkout = crate::ecosystem_dispatch::gem_name(&purl)
                .and_then(|name| checkouts.get(name).map(|source| (name, source)));
            if checkout.is_none() && !lock_read {
                return None;
            }
            let path = found.remove(&purl)?.into_iter().next()?;
            let mut command = format!(
                "socket-patch rollback {}",
                crate::ui::shell_word(strip_purl_qualifiers(&purl))
            );
            if common.cwd != Path::new(".") {
                command.push_str(&format!(
                    " --cwd {}",
                    crate::ui::shell_word(&common.cwd.to_string_lossy())
                ));
            }
            // The record is in the manifest the run read: without the flag
            // the command would act on the manifest of `--cwd`.
            if common.manifest_path != socket_patch_core::constants::DEFAULT_PATCH_MANIFEST_PATH {
                command.push_str(&format!(
                    " --manifest-path {}",
                    crate::ui::shell_word(&common.manifest_path)
                ));
            }
            let remedy = format!(
                "Run `{command}` to remove the patch from the manifest; it also restores \
                 the copy if an earlier release patched it"
            );
            let detail = match checkout {
                // The lock lists the gem, from a source no registry copy
                // stands for (#2560).
                // The remote is text from the lock: any line of a lock
                // can carry control characters, and a git remote can
                // carry a credential (looked for once those are gone).
                Some((name, source)) => format!(
                    "the copy at {} was not patched: the project's lock takes {name} from \
                     its `{}` section ({}), so Bundler loads that source and never this \
                     copy. The patch is for the registry release of the gem, and nothing \
                     the project runs holds it. {remedy}",
                    path.display(),
                    source.section,
                    socket_patch_core::utils::redact::redact_url(&crate::ui::printable(
                        &source.remote
                    )),
                ),
                None => match locked_instead(&purl) {
                    Some(versions) => {
                        let in_store = stores.iter().any(|store| path.starts_with(store));
                        replaced_gem_version_detail(&purl, &path, versions, in_store, &remedy)
                    }
                    None => format!(
                        "gem-env home copy at {} was not patched: Bundler does not load this \
                         project's gems from that gem home, and the project's lock does not \
                         list the gem, so it belongs to another project. {remedy}",
                        path.display()
                    ),
                },
            };
            Some(OtherProjectCopy { purl, detail })
        })
        .collect()
}

/// Why the copy of the gem `purl` at `path` was not patched, when the
/// project's lock lists the gem at `versions` and not at the purl's own.
/// A copy in the project's own Bundler path (`in_store`) is one
/// `bundle install` left behind when the lock moved to another version;
/// one in a `gem env` home is another project's.
fn replaced_gem_version_detail(
    purl: &str,
    path: &Path,
    versions: &std::collections::BTreeSet<String>,
    in_store: bool,
    remedy: &str,
) -> String {
    let name = crate::ecosystem_dispatch::gem_name(purl).unwrap_or_default();
    // The versions are text from the lock.
    let versions: Vec<String> = versions
        .iter()
        .map(|version| crate::ui::printable(version))
        .collect();
    let versions = versions.join(", ");
    let copy = path.display();
    if in_store {
        format!(
            "the copy at {copy} was not patched: the project's lock resolves {name} at \
             {versions}, so Bundler loads that version and never this copy. `bundle install` \
             leaves the copy of a version the project moved off in place, and nothing the \
             project runs holds it. {remedy}"
        )
    } else {
        format!(
            "gem-env home copy at {copy} was not patched: Bundler does not load this \
             project's gems from that gem home, and the project's lock resolves {name} at \
             {versions}, so the copy belongs to another project. {remedy}"
        )
    }
}

/// One gem-env fallback-home copy the fan-out skipped best-effort (a
/// bundle-store copy applied; this shared-home copy mismatched or failed
/// to write). Carries what the warning must name: the package, the copy's
/// path, and why.
struct FallbackHomeSkip {
    purl: String,
    path: PathBuf,
    why: String,
}

impl FallbackHomeSkip {
    /// The human/detail text shared by the JSON event reason and the
    /// stderr line.
    fn detail(&self) -> String {
        format!(
            "gem-env home copy at {} was not patched ({}); the project's \
             bundle-path copy — the one bundler loads — is patched. Shared \
             gem homes are machine-wide state: patch them explicitly with \
             `--global` if desired",
            self.path.display(),
            self.why
        )
    }
}

async fn apply_patches_inner(
    args: &ApplyArgs,
    mut manifest: PatchManifest,
    user_patched: &HashSet<String>,
    client: &RunApiClient,
) -> Result<ApplyOutcome, String> {
    // Resolve patch sources (read `.socket/` directly, or stage an overlay
    // tempdir + download the gap). Shared with `vendor` via fetch_stage.
    let socket_dir = args.common.socket_dir();
    // Partition manifest PURLs by ecosystem up front. The source probes,
    // the offline guard, and the download planner in `fetch_stage` must only
    // consider patches this run can actually apply — the `--ecosystems`
    // filter. An out-of-scope
    // patch with no local source must not fail (or trigger fetches for) a
    // run that will never apply it.
    let manifest_purls: Vec<String> = manifest.patches.keys().cloned().collect();
    let partitioned = partition_purls(&manifest_purls, args.common.ecosystems.as_deref());

    let target_manifest_purls: HashSet<String> = partitioned
        .values()
        .flat_map(|purls| purls.iter().cloned())
        .collect();

    // Narrow the manifest to the `--ecosystems` scope IN PLACE: every later
    // lookup key comes from `partitioned` / `all_packages`, which are
    // already in scope, so nothing downstream needs the full map (and the
    // source probes, the offline guard and the download planner must only
    // ever see in-scope patches).
    manifest
        .patches
        .retain(|purl, _| target_manifest_purls.contains(purl));

    // Vendor ownership wins for EVERY ecosystem: a purl recorded in
    // `.socket/vendor/state.json` is managed by the explicit `vendor`
    // action — apply must not re-patch its installed tree (or repoint a
    // vendor-owned go `replace` back at `.socket/go-patches/`). Matchable
    // by ledger key, resolved base purl, or qualifier-stripped key so
    // release-variant manifest keys (pypi `?artifact_id=`…) hit too;
    // unreadable state degrades to "nothing vendored" (fail-open), with
    // the `vendor_state_unreadable` run warning (see `vendor_ownership`).
    // The ledger owns the PROJECT's copies only: a global apply restores
    // and patches the global copy even when the cwd project vendors the
    // same purl (see `project_state_in_scope`), unless that copy is the
    // project's own NuGet install (#489).
    // Read before the staging, which must not ask for a vendor-owned
    // record's files, and not at all for an empty scope.
    let (vendored_purls, ledger_warning) = if partitioned.is_empty() {
        (HashSet::new(), None)
    } else {
        vendor_ownership(&args.common).await
    };
    let (vendor_results, vendor_matched, vendored_bases) =
        synthesize_vendor_owned_results(&target_manifest_purls, &vendored_purls);

    // A record this run does not apply in place needs none of its patch
    // files: the vendor-owned ones and, for an ecosystem with release
    // variants, the siblings their base accounts for (see the loop). A
    // vendored project commits its artifact, not `.socket/blobs/`, so
    // staging them failed an `--offline` run that had nothing to apply and
    // asked the server for them on every other.
    let not_applied_in_place = |purl: &str| {
        vendor_matched.contains(purl)
            || (Ecosystem::from_purl(purl).is_some_and(|e| e.supports_release_variants())
                && vendored_bases.contains(strip_purl_qualifiers(purl)))
    };
    let applied_in_place = (!vendor_matched.is_empty()).then(|| PatchManifest {
        patches: manifest
            .patches
            .iter()
            .filter(|(purl, _)| !not_applied_in_place(purl))
            .map(|(purl, record)| (purl.clone(), record.clone()))
            .collect(),
        setup: manifest.setup.clone(),
    });
    // The records a lockfile-wired hosted patch superseded, read on the
    // first record with no patch file or failure that such a patch's
    // build would explain.
    let mut superseded = Superseded::new(&args.common);
    let mut staged = match stage_patch_sources(
        &args.common,
        applied_in_place.as_ref().unwrap_or(&manifest),
        &socket_dir,
        client,
        Some(&mut superseded),
    )
    .await?
    {
        StageOutcome::Ready(s) => s,
        StageOutcome::Unavailable => {
            return Ok(ApplyOutcome {
                success: false,
                results: Vec::new(),
                unmatched: Vec::new(),
                lockfile_only: HashSet::new(),
                stale: Vec::new(),
                // Beside it, a ledger that could not be read: staging went
                // by it, so it may be why a record's files were wanted.
                run_warnings: std::iter::once(stage_failure_warning(args.common.offline))
                    .chain(ledger_warning)
                    .collect(),
                fallback_skips: Vec::new(),
                unreported: Vec::new(),
                caveats: GemCaveats::default(),
                targeted: target_manifest_purls.len(),
                show_summary: false,
                nuget: NugetNotes::default(),
            });
        }
    };

    // Local go: prune `replace`-redirects whose patches were dropped from the
    // manifest (orphans). Done here — before the crawl + the "no packages
    // found" early returns — so orphans are reconciled even when the manifest
    // now lists zero in-scope go patches (the all-removed case). No-op unless
    // local go is in scope.
    // Records skipped for project patches are still recorded, not orphans.
    let recorded: HashSet<String> = target_manifest_purls
        .iter()
        .chain(user_patched)
        .cloned()
        .collect();
    let mut reconcile_failures = reconcile_local_go(args, &recorded).await;
    // Beside them, the keys that are not purls: each fails by name below,
    // on the empty-scope exit too.
    reconcile_failures.extend(invalid_key_failures(args, &manifest_purls));

    if partitioned.is_empty() {
        // Nothing in scope: the manifest lists no patches (or every patch was
        // filtered out by `--ecosystems`). There is genuinely no work to do,
        // so this is a clean no-op SUCCESS — not a failure: the npm
        // `postinstall` hook runs `apply` on every install, including fresh
        // projects whose manifest has no matching patches yet. Decided
        // BEFORE the ledger read, gem discovery and the crawl — none of which
        // can add work to an empty scope — but AFTER the staging above. A
        // stale Go redirect the reconcile had to keep still fails the run.
        if reconcile_failures.is_empty() && !args.common.silent && !args.common.json {
            println!("No patches to apply.");
        }
        return Ok(ApplyOutcome {
            success: reconcile_failures.is_empty(),
            results: reconcile_failures,
            unmatched: Vec::new(),
            lockfile_only: HashSet::new(),
            stale: Vec::new(),
            run_warnings: Vec::new(),
            fallback_skips: Vec::new(),
            unreported: Vec::new(),
            caveats: GemCaveats::default(),
            targeted: 0,
            show_summary: false,
            nuget: NugetNotes::default(),
        });
    }

    // The vendor-owned records (read before the staging above) are
    // reported first, never attempted.
    let is_vendored = |p: &str| purl_keys_cover(&vendored_purls, p);
    let (mut results, mut matched_manifest_purls) = (vendor_results, vendor_matched);
    results.extend(reconcile_failures);

    let crawler_options = args.common.crawler_options();

    // Gem bundle-store discovery, re-run cheaply (filesystem probes only,
    // no `gem env` shell-out) against the same ambient environment the
    // crawler reads, for two consumers:
    //   * the config-skip advisory — a committed `.bundle/config` whose
    //     BUNDLE_PATH the containment guard refused must surface on the
    //     run's warning channels (JSON `warnings[]`; gated stderr), not
    //     vanish silently;
    //   * the store-class boundary for the gem fan-out below — copies
    //     under a bundle-path store are primary, everything else is a
    //     `gem env` fallback-home copy (best-effort once a store copy
    //     applied).
    // Only when this run actually crawls gems locally: a --global run or
    // one whose `--ecosystems`/manifest scope holds no gem purls never
    // consults the config, so it must not warn about it either.
    let gem_discovery = if partitioned.contains_key(&Ecosystem::Gem)
        && !args.common.global
        && args.common.global_prefix.is_none()
    {
        Some(RubyCrawler::discover_bundle_stores(&args.common.cwd).await)
    } else {
        None
    };
    let gem_store_dirs: &[PathBuf] = gem_discovery
        .as_ref()
        .map(|d| d.stores.as_slice())
        .unwrap_or(&[]);
    let mut run_warnings: Vec<RunWarning> = ledger_warning.into_iter().collect();
    // Patch files read from the legacy `.socket/blob` folder: the run is
    // whole, and `repair` moves them where every other command looks.
    if let Some((code, detail)) = staged.legacy_blob_dir_warning() {
        run_warnings.push(RunWarning::new(code, detail));
    }
    if let Some(value) = gem_discovery
        .as_ref()
        .and_then(|d| d.skipped_config_path.as_deref())
    {
        let (code, detail) = config_path_ignored_warning(value);
        run_warnings.push(RunWarning {
            code: code.to_string(),
            detail,
        });
    }
    // A Bundler plugin registration v4's `setup` left in this checkout,
    // pointing at a plugin dir the v5 migration deleted (#1295).
    if gem_discovery.is_some() {
        if let Some((code, detail)) = stale_plugin_registration_warning(&args.common.cwd).await {
            run_warnings.push(RunWarning {
                code: code.to_string(),
                detail,
            });
        }
    }
    let mut fallback_skips: Vec<FallbackHomeSkip> = Vec::new();
    let mut unreported: Vec<(String, ApplyFailureCause)> = Vec::new();
    let mut caveats = GemCaveats::default();
    let mut nuget = NugetNotes::default();
    let mut go_pristine_mods: HashMap<String, PathBuf> = HashMap::new();

    // Multi-copy aware: npm nests genuine duplicates of one `name@version`
    // (nested dupes, diamonds, `file:` dups), so the resolver returns EVERY
    // physical copy per PURL. Patching only one would leave a live,
    // vulnerable copy while reporting success (the multi-copy silent
    // partial). The apply loop below iterates every copy.
    let mut all_packages = find_all_packages_for_purls(
        &partitioned,
        &crawler_options,
        args.common.silent || args.common.json,
    )
    .await;
    // One visit per physical copy: a pnpm workspace member's link into
    // the root store is the same copy the root walk found (#633).
    distinct_npm_copies(&mut all_packages).await;

    let mut reused_go = false;
    for (purl, record) in &manifest.patches {
        if is_local_go(purl, &args.common) && !is_vendored(purl) && !all_packages.contains_key(purl)
        {
            if let Some(result) =
                socket_patch_core::patch::redirect::golang_local::reuse_go_redirect(
                    purl,
                    &args.common.cwd,
                    &record.files,
                    args.common.dry_run,
                )
                .await
            {
                if !result.success && args.prints_errors() {
                    eprintln!(
                        "{}",
                        format_patch_failure(
                            purl,
                            result.error.as_deref().unwrap_or("invalid Go redirect")
                        )
                    );
                }
                matched_manifest_purls.insert(purl.clone());
                results.push(result);
                reused_go = true;
            }
        }
    }

    if all_packages.is_empty() {
        if reused_go && !args.common.dry_run {
            run_warnings
                .extend(go_sync_warnings(&args.common, &HashMap::new(), &manifest, &results).await);
        }
        // Vendored purls are already accounted for (synthesized Skipped/
        // vendored results above); only the remainder is genuinely
        // unmatched. An all-vendored manifest with an absent installed
        // tree is a SUCCESS — the committed artifacts are the patch.
        let unmatched = unmatched_purls(
            &target_manifest_purls,
            &matched_manifest_purls,
            &vendored_bases,
        );
        let mut unmatched = unmatched;
        unmatched.sort();
        let lockfile_only = Box::pin(lockfile_resolved(&args.common, &unmatched)).await;
        let unresolved = unresolved_purls(&unmatched, &lockfile_only);
        // Another project's gems are a skip of their own: neither "not
        // installed" nor a reason to fail.
        let other_project =
            boxed(|| other_project_gem_copies(&args.common, &unresolved, &all_packages)).await;
        unmatched.retain(|purl| !other_project.iter().any(|copy| copy.purl == *purl));
        let unresolved = unresolved_purls(&unmatched, &lockfile_only);
        // A record for a version the project no longer uses is stale: a
        // skip of its own, and no reason to fail either.
        let stale =
            boxed(|| stale_patch::detect(&args.common, &manifest, &socket_dir, &unresolved)).await;
        stale_patch::without(&mut unmatched, &stale);
        let unresolved = unresolved_purls(&unmatched, &lockfile_only);
        // This diagnostic flips the exit code, so it is an error — and it
        // prints even under --silent ("errors only", never a mute exit 1);
        // `--json`
        // mutes stderr and the envelope's `package_not_installed` events
        // are the channel. Lockfile-resolved purls never flip it (#403).
        if !unresolved.is_empty() && args.prints_errors() {
            for line in format_none_installed_error(&unresolved) {
                eprintln!("{line}");
            }
        }
        print_lockfile_only_note(args, &unmatched, &lockfile_only);
        print_stale_notice(args, &stale);
        return Ok(ApplyOutcome {
            success: unresolved.is_empty() && results.iter().all(|r| r.success),
            results,
            unmatched,
            lockfile_only,
            stale,
            run_warnings,
            fallback_skips,
            unreported,
            caveats: GemCaveats {
                other_project,
                ..GemCaveats::default()
            },
            targeted: target_manifest_purls.len(),
            show_summary: true,
            nuget: NugetNotes::default(),
        });
    }

    // Group release-variant PURLs by base. PyPI (`?artifact_id=`),
    // RubyGems (`?platform=`), and Maven (`?classifier=&ext=`) carry
    // qualifiers distinguishing releases of one `package@version`; the
    // crawler emits the base PURL, so we match the manifest's qualified
    // variants against it here.
    let mut variant_qualified_groups: HashMap<String, Vec<String>> = HashMap::new();
    for (eco, purls) in &partitioned {
        if eco.supports_release_variants() {
            for purl in purls {
                variant_qualified_groups
                    .entry(strip_purl_qualifiers(purl).to_string())
                    .or_default()
                    .push(purl.clone());
            }
        }
    }

    let original_failures = if !args.common.offline && partitioned.contains_key(&Ecosystem::Gem) {
        let mut originals = HashSet::new();
        for (base, variants) in &variant_qualified_groups {
            if variants.len() < 2
                || Ecosystem::from_purl(base) != Some(Ecosystem::Gem)
                || vendored_bases.contains(base)
                || variants.iter().any(|key| is_vendored(key))
            {
                continue;
            }
            // Apply discovers copies under the base PURL. Only the
            // manifest keys carry the platform qualifier.
            let Some(paths) = all_packages.get(base) else {
                continue;
            };
            for key in variants {
                let Some(patch) = manifest.patches.get(key) else {
                    continue;
                };
                for path in paths {
                    let records = variants.iter().filter_map(|other| {
                        Some((other.as_str(), &manifest.patches.get(other)?.files))
                    });
                    if let Some(ruby) = gem_ext::RubyRecord::for_graft(path, key, records).await {
                        originals.extend(
                            ruby.missing_before_blobs(
                                path,
                                key,
                                &patch.files,
                                staged.as_patch_sources().blobs_path,
                                gem_ext::UndoFor::Apply,
                            )
                            .await,
                        );
                    }
                }
            }
        }
        staged
            .stage_gem_originals(&args.common, client, originals)
            .await?
    } else {
        HashMap::new()
    };

    // Apply patches
    let sources = staged.as_patch_sources();
    let policy = mismatch_policy(
        args.force,
        args.common.strict,
        args.common.allow_patch_conflicts,
    );
    let earlier_patch = EarlierPatch {
        sources: &sources,
        manifest: &manifest,
        policy,
    };
    let mut has_errors = results.iter().any(|r| !r.success);

    let mut applied_base_purls: HashSet<String> = HashSet::new();

    // Maven: the run's JVM caches (which copies a build consumes) and the
    // patch service a member-keyed record's whole-jar swap downloads from,
    // resolved once and only when a Maven patch is in scope.
    let jvm_scope = if partitioned.contains_key(&Ecosystem::Maven) {
        Some(JvmScope::of(&args.common).await)
    } else {
        None
    };
    let jvm_service = match &jvm_scope {
        Some(_) => {
            let client = args.common.api_client(client).await;
            Some(
                args.common
                    .vendor_service_config(Some(client.clone()), client.uses_public_proxy()),
            )
        }
        None => None,
    };

    let jvm_derived = socket_patch_core::patch::jvm_jar::DerivedCache::default();

    // PURL order, so the per-package Error/Warning lines, the results and
    // the `Patched packages:` block read the same on every run (the map is
    // a `HashMap`).
    let mut ordered_packages: Vec<_> = all_packages.iter().collect();
    ordered_packages.sort_unstable_by(|a, b| a.0.cmp(b.0));
    for (purl, pkg_paths) in ordered_packages {
        // The paths carry every resolved physical copy. Release-variant
        // ecosystems install one directory per `package@version` (the
        // variants are jars/wheels inside it) — EXCEPT gem, where bundler's
        // coexisting store layouts (the scoped `<engine>/<abi>/gems` store
        // bundler >= 2 loads beside the flat `gems/` store bundler 1 loads)
        // hold genuinely distinct physical copies of one `gem@version`.
        // npm's branch below iterates every physical copy.
        let pkg_path = pkg_paths
            .first()
            .expect("all_packages only holds PURLs with at least one resolved copy");
        if Ecosystem::from_purl(purl).is_some_and(|e| e.supports_release_variants()) {
            let base_purl = strip_purl_qualifiers(purl).to_string();
            if applied_base_purls.contains(&base_purl) {
                continue;
            }

            let variants = variant_qualified_groups
                .get(&base_purl)
                .cloned()
                .unwrap_or_else(|| vec![base_purl.clone()]);

            // Vendor-owned base: the synthesized results above already
            // reported it; re-attempting here would re-patch a vendored
            // tree and mis-flag `has_errors` when every variant skips.
            if vendored_bases.contains(base_purl.as_str())
                || variants.iter().any(|v| is_vendored(v))
            {
                continue;
            }

            // Maven: every copy a build consumes (`~/.m2` and each Gradle
            // cache, version dirs expanded into their hash dirs), with the
            // Gradle guards — see `apply_maven_base`.
            if let Some(scope) = jvm_scope
                .as_ref()
                .filter(|_| Ecosystem::from_purl(purl) == Some(Ecosystem::Maven))
            {
                let maven = MavenBase {
                    args,
                    manifest: &manifest,
                    base_purl: &base_purl,
                    variants: &variants,
                    pkg_paths,
                    scope,
                    sources: &sources,
                    policy,
                    service: jvm_service.as_ref(),
                    socket_dir: &socket_dir,
                    derived: &jvm_derived,
                };
                let out = Box::pin(apply_maven_base(&maven)).await;
                has_errors |= out.failed;
                caveats.incomplete.extend(out.incomplete);
                unreported.extend(out.unreported);
                matched_manifest_purls.extend(out.matched);
                run_warnings.extend(out.warnings);
                if out.applied {
                    applied_base_purls.insert(base_purl.clone());
                }
                results.extend(out.results);
                continue;
            }

            // Patch EVERY coexisting gem store copy and every PyPI
            // site-packages copy (the npm multi-copy precedent): leaving
            // the other copy pristine is a silent false "applied" for
            // whichever bundler / interpreter loads it, and the per-copy
            // results below make the JSON summary count each patched copy
            // — the signal a second copy exists. The Python crawler
            // resolves one release in several candidate envs when it
            // can't tell which one the project's tool runs (a Pipenv
            // WORKON_HOME venv beside `./.venv`, #529) or which one
            // `sys.path` shadows (the user site beside a system dir in
            // global scope, #501), and rollback already restores every
            // copy. A PyPI path that only ALIASES another (a symlinked
            // site-packages) is collapsed by canonical path, so one
            // install is never patched twice. Maven never reaches here:
            // `apply_maven_base` above patches its every consumed copy.
            let pypi_copies: Vec<PathBuf>;
            let copy_paths: &[PathBuf] = match Ecosystem::from_purl(purl) {
                Some(Ecosystem::Gem) => pkg_paths.as_slice(),
                Some(Ecosystem::Pypi) => {
                    pypi_copies = distinct_install_dirs(pkg_paths).await;
                    pypi_copies.as_slice()
                }
                _ => std::slice::from_ref(pkg_path),
            };

            // Write scope is the resolver's: a `gem env` home copy that
            // Bundler does not load for the project (under an explicit or
            // deployment `path`, any gem but a default gem and Bundler)
            // belongs to other projects and is not in `copy_paths`
            // (#2313). Copy CLASS
            // decides the FAILURE semantics of the copies that are:
            // bundle-path store copies are PRIMARY and loud-fail;
            // `gem env` home copies (rvm `@global`, system gem dirs —
            // often root-owned, shared machine-wide) are BEST-EFFORT once
            // a store copy applied — a mismatch or write failure there
            // becomes a non-fatal per-copy Skipped warning, because the
            // copy bundler actually loads is already patched. With NO store
            // copy the home copy IS the primary install (Bundler using
            // system gems, a default gem, and every --global run) and
            // keeps loud-fail parity. Store copies run first so
            // best-effort is decidable when the home copies come up.
            let (store_copies, home_copies): (Vec<&PathBuf>, Vec<&PathBuf>) = copy_paths
                .iter()
                .partition(|p| gem_store_dirs.iter().any(|s| p.starts_with(s)));
            let mut any_store_copy_applied = false;

            let mut any_copy_applied = false;
            // A copy's patch was incomplete. The package was dealt with (it
            // is not gone over again under another of its manifest keys,
            // which would run its build a second time), and not applied.
            let mut any_copy_incomplete = false;
            // A copy was skipped as not supported yet (a compiled conda
            // build). The package was dealt with, and not applied.
            let mut any_copy_unsupported = false;
            // A copy was left to the hosted patch the lockfile wires in
            // place of the package's records. The package was dealt with,
            // and not applied.
            let mut any_copy_superseded = false;
            for (pkg_path, is_store_copy) in store_copies
                .into_iter()
                .map(|p| (p, true))
                .chain(home_copies.into_iter().map(|p| (p, false)))
            {
                let best_effort = !is_store_copy && any_store_copy_applied;
                let mut applied = false;
                // A variant failed on this copy only because the copy holds
                // the build of the hosted patch the lockfile wires in its
                // place ([`superseded_skip`]).
                let mut copy_superseded = false;
                // Did at least one variant reach `apply_package_patch`? A
                // variant reaches it only after passing the first-file
                // installed-distribution check (or under `--force`), so an
                // attempted variant *is* the installed distribution — it must
                // not be reported as "package_not_installed" even if the patch
                // itself then fails. Tracks the "matched but failed" case so the
                // failure message is honest and `unmatched` stays accurate.
                // Both are PER COPY: a primary copy that matches no variant
                // must fail loudly even when a sibling copy applied cleanly —
                // that copy is a real on-disk gem some bundler loads.
                let mut attempted = false;

                // A gem copy takes the records written for its own build,
                // when the manifest has one that matches it, and only
                // those. The ruby-platform record of the same version
                // can match a platform gem's copy too (its sources are
                // what the copy's binary was built from), and a platform
                // record that changes a Ruby file matches a
                // `ruby`-platform copy: neither is applied on top.
                let only_variants = if Ecosystem::from_purl(purl) == Some(Ecosystem::Gem) {
                    own_platform_variants(
                        pkg_path,
                        &variants,
                        &manifest,
                        args.force,
                        &earlier_patch,
                    )
                    .await
                } else {
                    Vec::new()
                };

                // A copy conda built is never a platform wheel, and takes
                // no record at all when it holds compiled code (see
                // `conda_copy`). The records such a copy never takes are
                // tried last, and one of them is refused aloud only when
                // it is the first record tried on the copy. After another
                // record of the release, the copy has been dealt with: a
                // pure-Python conda build patched by the pure wheel's
                // record is done, whatever the platform wheel's record
                // beside it says, and a copy that one record failed on has
                // its failure. The engine still sees each record, so one
                // whose files already hold the patch reads as already
                // patched, as it does on any other copy.
                //
                // A compiled conda build is not supported yet: nothing is
                // written to it, and the copy is skipped below with a
                // warning instead of failing the run.
                let conda = Box::pin(conda_copy_view(&base_purl, pkg_path, &variants)).await;
                // A PyPI copy's own wheel's record is tried first. A record
                // made from another artifact of the release is judged by
                // what the copy holds when its turn comes (`pypi_wheel`),
                // so the order decides which of two records that replace
                // one file is written.
                let own_wheel =
                    if variants.len() > 1 && Ecosystem::from_purl(purl) == Some(Ecosystem::Pypi) {
                        let keys = variants.iter().map(String::as_str);
                        socket_patch_core::patch::pypi_wheel::own_wheel_record(pkg_path, keys).await
                    } else {
                        None
                    };
                let mut ordered_variants: Vec<&String> = variants.iter().collect();
                if !conda.never_takes.is_empty() || own_wheel.is_some() {
                    // By purl within each group, so the run reads the same
                    // whatever order the manifest's map yields.
                    let rank = |variant: &String| {
                        (
                            conda.never_takes.contains(variant),
                            own_wheel != Some(variant.as_str()),
                        )
                    };
                    ordered_variants
                        .sort_by(|a, b| (rank(a), a.as_str()).cmp(&(rank(b), b.as_str())));
                }

                for variant_purl in ordered_variants {
                    if !only_variants.is_empty() && !only_variants.contains(&variant_purl) {
                        continue;
                    }
                    let patch = match manifest.patches.get(variant_purl) {
                        Some(p) => p,
                        None => continue,
                    };
                    // A gem record written for another platform's gem is
                    // never this copy's, under any flag: its Ruby code and
                    // sources match the copy, and its compiled files are
                    // another machine's.
                    if gem_ext::record_is_of_another_platform(pkg_path, variant_purl).await {
                        continue;
                    }
                    // A PyPI record made from another artifact of the
                    // release than the one this copy was installed from
                    // is the copy's only when every file it lists is,
                    // under any flag (see core's `pypi_wheel`). A conda
                    // build never takes a platform wheel's record at all,
                    // and has its own account of it below.
                    if !conda.never_takes.contains(variant_purl)
                        && socket_patch_core::patch::pypi_wheel::anothers_record(
                            pkg_path,
                            variant_purl,
                            variants.iter().map(String::as_str),
                            &patch.files,
                        )
                        .await
                        .is_some()
                    {
                        continue;
                    }

                    // Check the representative file's status (skip when
                    // --force). A mismatch *or* a missing file means this
                    // variant's distribution isn't the one on disk, so skip it —
                    // attempting it would only produce a spurious failure.
                    // Mirrors `select_installed_variants`, used by rollback/get,
                    // but for the earlier-patch case below, which only
                    // `apply` admits.
                    //
                    // Exempt only an UNQUALIFIED singleton (the common bare
                    // `pkg:gem/name@ver` manifest key): it names no
                    // distribution, so a mismatch there is locally-modified
                    // bytes on the only candidate — exactly what the default
                    // mismatch policy covers (warn + apply the full verified
                    // patched content; `--strict` refuses). Gating it made that
                    // documented policy unreachable for gem/pypi/maven, so it
                    // falls through to `apply_package_patch`, whose
                    // `MismatchPolicy` handles it like the npm branch below.
                    // A QUALIFIED singleton (`?platform=`…) stays gated: it
                    // names one specific distribution, and — because the
                    // crawler drops the installed dir's platform suffix (see
                    // ruby_crawler's `parse_dir_name_version`) — this hash
                    // check is the ONLY thing resolving whether that
                    // distribution is the one on disk. Falling through would
                    // let a lone x86_64-linux record silently overwrite a
                    // darwin install in the Bundler plugin's `--silent`
                    // auto-apply, where the warn half of warn-and-apply is
                    // invisible. The same holds for a copy with a BUILD
                    // SIBLING (another copy in the same gem home: the
                    // ruby-platform `x-1.0/` beside `x-1.0-x86_64-linux/`,
                    // #1092): it is no longer the only candidate, so a
                    // mismatch there means another distribution, and the
                    // copy stays gated rather than overwritten.
                    //
                    // One mismatch passes the gate: an earlier Socket
                    // patch on a gem copy whose GEMSPEC names the
                    // record's platform (`variant_is_installed`). The
                    // gemspec names the copy's platform whatever its
                    // files hold, so a record is still never written
                    // over a copy of another platform, or one with no
                    // gemspec to say.
                    if !args.force
                        && (variants.len() > 1
                            || variants[0] != base_purl
                            || (Ecosystem::from_purl(purl) == Some(Ecosystem::Gem)
                                && has_build_sibling(pkg_path, copy_paths)))
                    {
                        // A native gem's copy does not hold every build
                        // input of its source gem (a build removes them; a
                        // precompiled gem never shipped them): those cannot
                        // tell distributions apart. Neither can a file the
                        // JRuby build of a gem has no use for: such a copy
                        // is matched by the files it takes of the record.
                        let telling =
                            gem_ext::discriminating_files(pkg_path, variant_purl, &patch.files)
                                .await;
                        // A gem copy that holds an earlier Socket patch
                        // matches neither hash and is still the record's,
                        // when its gemspec says so (#2376).
                        if !variant_is_installed(
                            pkg_path,
                            variant_purl,
                            &variants,
                            &telling,
                            &earlier_patch,
                        )
                        .await
                        {
                            continue;
                        }
                    }

                    // A record this conda build never takes, tried after
                    // another record of the release on the same copy.
                    let conda_sibling = attempted && conda.never_takes.contains(variant_purl);
                    attempted = true;
                    // A gem patch to native-extension sources rebuilds the
                    // extension (#1996). One it cannot build is refused
                    // with nothing written; one whose build compiles
                    // nothing of it is written and is incomplete, which
                    // fails the run (#2144). The JRuby build of a gem takes
                    // the files that are part of it, and builds nothing.
                    let result = if Ecosystem::from_purl(purl) == Some(Ecosystem::Gem) {
                        let ruby_env = gem_ext::RubyEnv {
                            cwd: args.common.cwd.clone(),
                            rebuild: !args.common.no_gem_native_rebuild,
                            offline: args.common.offline,
                            progress: args.common.gem_build_progress(),
                        };
                        // Boxed: the gem future is the largest this loop
                        // awaits, and this frame is under its whole
                        // rebuild (see `boxed`).
                        // A precompiled copy patched through the ruby
                        // gem's record before its own platform's patch
                        // was published has that record undone first
                        // (#2512).
                        let ruby_record = gem_ext::RubyRecord::for_graft(
                            pkg_path,
                            variant_purl,
                            variants.iter().filter_map(|key| {
                                let record = manifest.patches.get(key)?;
                                Some((key.as_str(), &record.files))
                            }),
                        )
                        .await
                        .map(|record| record.with_original_failures(&original_failures));
                        let outcome = crate::ecosystem_dispatch::boxed(|| {
                            gem_ext::apply_gem_package_patch(
                                args.common.read_scope(),
                                variant_purl,
                                pkg_path,
                                &patch.files,
                                &sources,
                                args.common.dry_run,
                                policy,
                                &ruby_env,
                                ruby_record,
                            )
                        })
                        .await;
                        // A best-effort fallback-home copy's refusal, or
                        // its incomplete patch, is its per-copy skip below,
                        // not a run warning.
                        let skipped_quietly = best_effort
                            && (!outcome.result.success
                                || matches!(
                                    outcome.caveat,
                                    Some(gem_ext::GemCaveat::Incomplete(_))
                                ));
                        if let Some((code, detail)) = outcome.warning.filter(|_| !skipped_quietly) {
                            run_warnings.push(RunWarning { code, detail });
                        }
                        match outcome.caveat {
                            // A copy with nothing of the patch in its build
                            // (the JRuby build of a gem that takes no file
                            // of it) is the installed distribution,
                            // handled: its own skip, with the reason, and
                            // no result.
                            Some(gem_ext::GemCaveat::NotInBuild(detail)) => {
                                matched_manifest_purls.insert(variant_purl.clone());
                                applied = true;
                                caveats.not_in_build.push(LeftCopy {
                                    purl: variant_purl.clone(),
                                    detail,
                                });
                                continue;
                            }
                            // An incomplete patch on a BEST-EFFORT
                            // fallback-home copy is that copy's non-fatal
                            // skip, like a failure there: the bundle-store
                            // copy applied, so the run stands.
                            Some(gem_ext::GemCaveat::Incomplete(detail)) if best_effort => {
                                matched_manifest_purls.insert(variant_purl.clone());
                                fallback_skips.push(FallbackHomeSkip {
                                    purl: base_purl.clone(),
                                    path: pkg_path.clone(),
                                    why: detail,
                                });
                                continue;
                            }
                            // An incomplete patch fails the run. Its files
                            // are written and stay written, so the result
                            // is recorded as the write it is, and the entry
                            // here makes it read as not patched. The copy
                            // never counts as one that applied: a
                            // fallback-home copy after it is not best
                            // effort, and the package is not in effect.
                            Some(gem_ext::GemCaveat::Incomplete(detail)) => {
                                has_errors = true;
                                any_copy_incomplete = true;
                                if args.prints_errors() {
                                    eprintln!("{}", format_patch_incomplete(variant_purl, &detail));
                                }
                                caveats.incomplete.push(IncompleteCopy {
                                    purl: variant_purl.clone(),
                                    path: outcome.result.package_path.clone(),
                                    code: gem_ext::NOT_REBUILT_REASON,
                                    detail,
                                });
                                warn_mismatch_overwrites(&outcome.result, &args.common);
                                matched_manifest_purls.insert(variant_purl.clone());
                                results.push(outcome.result);
                                continue;
                            }
                            None => {}
                        }
                        outcome.result
                    } else {
                        apply_package_patch(
                            args.common.read_scope(),
                            variant_purl,
                            pkg_path,
                            &patch.files,
                            &sources,
                            args.common.dry_run,
                            policy,
                        )
                        .await
                    };

                    // The engine refused it, with nothing written: it is
                    // not this copy's distribution, and the copy's outcome
                    // is the earlier record's. It did match the copy's
                    // file, so it is not reported as not installed either.
                    // On a compiled conda build every record ends here, and
                    // the copy's outcome is its skip below.
                    if (conda_sibling || conda.unsupported.is_some()) && is_conda_refusal(&result) {
                        matched_manifest_purls.insert(variant_purl.clone());
                        continue;
                    }

                    warn_mismatch_overwrites(&result, &args.common);
                    // A variant that reached apply is the installed distribution
                    // (it passed the first-file check, or `--force` bypassed it),
                    // so record it as matched whether or not the patch succeeded.
                    // Otherwise a variant that matched on disk but failed to patch
                    // would land in `unmatched` and be misreported by the run
                    // loop as a `package_not_installed` Skipped event — on top of
                    // the Failed event it already emits. Mirrors the npm branch
                    // below, which always marks an attempted PURL matched.
                    matched_manifest_purls.insert(variant_purl.clone());
                    if result.success {
                        applied = true;
                        results.push(result);
                        // No `break`: apply *every* matching variant. PyPI/gem
                        // have exactly one installed distribution (the rest
                        // hash-mismatch and were skipped above), so this
                        // applies a single variant for them; Maven's coexisting
                        // classifier jars each get patched.
                    } else if best_effort {
                        // A write failure on a BEST-EFFORT fallback-home copy
                        // (root-owned rvm `@global`, a system gem dir) is a
                        // per-copy non-fatal skip, never a run failure: the
                        // bundle-store copy — the one bundler loads — already
                        // applied. The failed result is NOT recorded (its
                        // Failed event would flip `partialFailure`); the skip
                        // rides `fallback_skips` into the envelope instead.
                        fallback_skips.push(FallbackHomeSkip {
                            purl: base_purl.clone(),
                            path: pkg_path.clone(),
                            why: result
                                .error
                                .clone()
                                .unwrap_or_else(|| "unknown error".to_string()),
                        });
                    } else if let Some(skipped) =
                        superseded_skip(&mut superseded, &manifest, variant_purl, pkg_path, &result)
                            .await
                    {
                        // The copy holds the build of the hosted patch the
                        // lockfile wires in place of this record: a skip,
                        // never a failure, and nothing was written.
                        caveats.superseded.extend(skipped);
                        copy_superseded = true;
                    } else {
                        // A variant that reached apply IS the installed
                        // distribution, so a failure here is a real apply
                        // failure — flag it even if a *sibling* variant of the
                        // same base succeeds (Maven's coexisting classifier
                        // jars, or any base where `--force` attempts every
                        // variant). Mirrors the npm branch below and the
                        // rollback loop, which mark `has_errors` on every failed
                        // result; without this a partial multi-variant failure
                        // would leave a `failed` event in the envelope while the
                        // command still reported `success` / exit 0.
                        has_errors = true;
                        // Errors print even under --silent.
                        if args.prints_errors() {
                            eprintln!(
                                "{}",
                                format_patch_failure(
                                    variant_purl,
                                    result.error.as_deref().unwrap_or("unknown error")
                                )
                            );
                        }
                        results.push(result);
                    }
                }

                if applied {
                    any_copy_applied = true;
                    if is_store_copy {
                        any_store_copy_applied = true;
                    }
                    // A compiled conda build is judged as a whole (as
                    // `apply --check` settles it): one that already holds
                    // a record's patch accounts for every record of its
                    // release, so a sibling its files do not match is not
                    // reported as not installed.
                    if conda.unsupported.is_some() {
                        for variant_purl in &variants {
                            if manifest.patches.contains_key(variant_purl) {
                                matched_manifest_purls.insert(variant_purl.clone());
                            }
                        }
                    }
                } else if let Some(reason) = &conda.unsupported {
                    // A compiled conda build that does not already hold the
                    // patch: not supported yet, so the copy is skipped. The
                    // skip accounts for every record of the release, whether
                    // or not the copy's files match it, and does not fail
                    // the run. (A record that failed on it for another
                    // reason was flagged above.)
                    for variant_purl in &variants {
                        if manifest.patches.contains_key(variant_purl) {
                            matched_manifest_purls.insert(variant_purl.clone());
                            caveats.unsupported.push(UnsupportedCopy {
                                purl: variant_purl.clone(),
                                detail: reason.clone(),
                            });
                        }
                    }
                    any_copy_unsupported = true;
                } else if best_effort {
                    // Nothing applied on a best-effort fallback-home copy.
                    // Attempted-but-failed variants already recorded their
                    // per-copy skip above; a copy no variant matched gets
                    // one here — the shared home holds a different (or
                    // locally diverged) distribution, and the copy bundler
                    // loads is patched, so this is advisory, not an error.
                    if !attempted {
                        fallback_skips.push(FallbackHomeSkip {
                            purl: base_purl.clone(),
                            path: pkg_path.clone(),
                            why: "no release variant in the manifest matches this copy".to_string(),
                        });
                    }
                } else if attempted {
                    // Nothing applied for this PRIMARY copy, and a variant
                    // was attempted. `has_errors` was already set
                    // per-variant above for each one that failed; a copy
                    // whose only failures were left to the hosted patch
                    // the lockfile wires is not an error.
                    if copy_superseded {
                        any_copy_superseded = true;
                    } else {
                        has_errors = true;
                    }
                } else {
                    // Nothing applied for this PRIMARY copy, and no variant
                    // matched the installed distribution at all — the
                    // package on disk isn't any known release variant. This
                    // fails the command — per copy, so a second store copy
                    // that matches no variant fails loudly instead of
                    // silently staying vulnerable behind a sibling copy's
                    // success.
                    let records: Vec<(&str, &HashMap<String, PatchFileInfo>)> = variants
                        .iter()
                        .filter_map(|v| manifest.patches.get(v).map(|p| (v.as_str(), &p.files)))
                        .collect();
                    let NoVariant {
                        reason,
                        other_content,
                    } = no_variant_reason(&base_purl, pkg_path, &records).await;
                    // A copy that is another build of one of the records,
                    // under records a hosted patch superseded, holds that
                    // patch's build: a skip of each record, never a
                    // failure. A copy that lacks a file is not one.
                    let skipped = if superseded_record::unmatched_copy_holds_another_build(
                        pkg_path, &records,
                    )
                    .await
                    {
                        let keys: Vec<&str> = records.iter().map(|(key, _)| *key).collect();
                        superseded.records_of(&manifest, &keys, pkg_path).await
                    } else {
                        Vec::new()
                    };
                    if !skipped.is_empty() {
                        for record in &skipped {
                            matched_manifest_purls.insert(record.purl.clone());
                        }
                        caveats.superseded.extend(skipped);
                        any_copy_superseded = true;
                    } else {
                        has_errors = true;
                        // Errors print even under --silent.
                        if args.prints_errors() {
                            eprintln!("{}", format_patch_failure(&base_purl, &reason));
                        }
                        // A copy holding a file of the patch with other
                        // content is installed: the failure is its own
                        // result, and no record of the release is reported
                        // as not installed (as `apply --check` judges it).
                        if other_content {
                            for (variant_purl, _) in &records {
                                matched_manifest_purls.insert((*variant_purl).to_string());
                            }
                            // The result below is keyed by the base purl, which
                            // names no one record: telemetry names each.
                            unreported.extend(records.iter().map(|(variant_purl, _)| {
                                (
                                    (*variant_purl).to_string(),
                                    ApplyFailureCause::NoMatchingVariant,
                                )
                            }));
                            let path = pkg_path.display().to_string();
                            caveats.no_variant.push(NoVariantCopy {
                                purl: base_purl.clone(),
                                path: path.clone(),
                            });
                            results.push(ApplyResult {
                                package_key: base_purl.clone(),
                                package_path: path,
                                success: false,
                                files_verified: Vec::new(),
                                files_patched: Vec::new(),
                                applied_via: HashMap::new(),
                                error: Some(reason),
                                sidecar: None,
                                cause: Some(ApplyFailureCause::NoMatchingVariant),
                            });
                        }
                    }
                }
            }

            if any_copy_applied
                || any_copy_incomplete
                || any_copy_unsupported
                || any_copy_superseded
            {
                applied_base_purls.insert(base_purl.clone());
            }
        } else {
            // Vendor-owned purl: already reported by the synthesized
            // Skipped/vendored result above.
            if is_vendored(purl) {
                continue;
            }
            // Non-variant PURLs: direct lookup
            let patch = match manifest.patches.get(purl) {
                Some(p) => p,
                None => continue,
            };

            // Patch EVERY physical copy of this PURL. npm materializes more
            // than one on-disk copy of a single `name@version` (nested
            // dupes, diamonds, `file:` dups); the resolver returns them all
            // (root copy first). A per-copy result means the JSON summary
            // counts each copy — the signal a second copy exists — and a
            // failure on any copy fails the run. (Non-npm single-copy
            // ecosystems simply have a one-element list here.)
            for pkg_path in pkg_paths {
                // Local go redirects to a project-local patched copy under
                // `.socket/go-patches/` wired via a `go.mod` `replace` (the
                // module cache is `go.sum`-verified, so in-place patching
                // can't build). Everything else in this branch (npm, cargo,
                // composer, nuget, …) patches in place via
                // `apply_package_patch`.
                let result =
                    match try_local_go_apply(purl, pkg_path, patch, &sources, &args.common, policy)
                        .await
                    {
                        Some(r) => {
                            // The unpatched go.mod, so the consumer-sync
                            // audit below can tell requirements the patch
                            // added from ones upstream always had (#618).
                            if let Some((module, _)) = parse_golang_purl(purl) {
                                go_pristine_mods
                                    .insert(module.into_owned(), pkg_path.join("go.mod"));
                            }
                            r
                        }
                        None => {
                            // NuGet: which of the assemblies about to be
                            // replaced are signed, read before the write.
                            let is_nuget = Ecosystem::from_purl(purl) == Some(Ecosystem::Nuget);
                            let signed = if is_nuget && !args.common.dry_run {
                                Some(nuget_signing::snapshot(pkg_path, patch.files.keys()).await)
                            } else {
                                None
                            };
                            let result = apply_package_patch(
                                args.common.read_scope(),
                                purl,
                                pkg_path,
                                &patch.files,
                                &sources,
                                args.common.dry_run,
                                policy,
                            )
                            .await;
                            if is_nuget && result.success {
                                if let Some(signed) = signed {
                                    let record = nuget_signing::signature_record(
                                        purl,
                                        signed,
                                        &result.files_patched,
                                    )
                                    .await;
                                    nuget.signatures.extend(record.map(|record| {
                                        (
                                            result.package_key.clone(),
                                            result.package_path.clone(),
                                            record,
                                        )
                                    }));
                                }
                                nuget.note_patched(&result, &patch.files);
                            }
                            result
                        }
                    };

                warn_mismatch_overwrites(&result, &args.common);
                if let Some(skipped) =
                    superseded_skip(&mut superseded, &manifest, purl, pkg_path, &result).await
                {
                    // The copy holds the build of the hosted patch the
                    // lockfile wires in place of this record: a skip,
                    // never a failure, and nothing was written.
                    caveats.superseded.extend(skipped);
                    continue;
                }
                if !result.success {
                    has_errors = true;
                    // Errors print even under --silent.
                    if args.prints_errors() {
                        eprintln!(
                            "{}",
                            format_patch_failure(
                                purl,
                                result.error.as_deref().unwrap_or("unknown error")
                            )
                        );
                    }
                }
                results.push(result);
            }
            matched_manifest_purls.insert(purl.clone());
        }
    }

    // Check if targeted manifest entries had no matches.
    let mut unmatched = unmatched_purls(
        &target_manifest_purls,
        &matched_manifest_purls,
        &vendored_bases,
    );
    unmatched.sort();
    let lockfile_only = if unmatched.is_empty() {
        HashSet::new()
    } else {
        Box::pin(lockfile_resolved(&args.common, &unmatched)).await
    };
    let unresolved = unresolved_purls(&unmatched, &lockfile_only);
    // Another project's gems are a skip of their own: neither "not
    // installed" nor a reason to fail.
    caveats.other_project =
        boxed(|| other_project_gem_copies(&args.common, &unresolved, &all_packages)).await;
    unmatched.retain(|purl| !caveats.other_project.iter().any(|copy| copy.purl == *purl));
    let unresolved = unresolved_purls(&unmatched, &lockfile_only);
    // A record for a version the project no longer uses is stale: a skip
    // of its own, which never fails the run, alone or beside a live patch.
    let stale =
        boxed(|| stale_patch::detect(&args.common, &manifest, &socket_dir, &unresolved)).await;
    stale_patch::without(&mut unmatched, &stale);
    let unresolved = unresolved_purls(&unmatched, &lockfile_only);

    // Nothing matched and some purl has no lock evidence either: this
    // fails the run, so it is an error — and errors print even under
    // --silent. Lockfile-resolved purls are deliberately not installed
    // here, so they never fail it (#403).
    let none_matched = !target_manifest_purls.is_empty()
        && matched_manifest_purls.is_empty()
        && !all_packages.is_empty()
        && !unresolved.is_empty();
    if none_matched {
        has_errors = true;
        if args.prints_errors() {
            for line in format_none_installed_error(&unresolved) {
                eprintln!("{line}");
            }
        }
    } else if !unresolved.is_empty() && !args.common.silent && !args.common.json {
        eprintln!(
            "Warning: {} had no matching installed package:",
            plural(unresolved.len(), "manifest patch", "manifest patches")
        );
        for purl in &unresolved {
            eprintln!("  - {}", normalize_purl(purl));
        }
        if let Some(line) = cargo_fetch_hint(&unresolved) {
            eprintln!("{line}");
        }
    }
    print_lockfile_only_note(args, &unmatched, &lockfile_only);
    print_stale_notice(args, &stale);

    // The human summary is printed by `run`, after the per-package list.

    // A redirect leaves the project building only if its committed
    // `vendor/modules.txt` and its go.mod requirements still agree with the
    // `replace` directives (#343, #618): name the regeneration step.
    if !args.common.dry_run && eco_in_local_scope(&args.common, Ecosystem::Golang) {
        run_warnings
            .extend(go_sync_warnings(&args.common, &go_pristine_mods, &manifest, &results).await);
    }

    // A file a patch added to an installed gem is missing from a bootsnap
    // load path cache written before it, and bootsnap 1.17.0 and older do
    // not boot the app over such a cache (#2553): remove the project's and
    // name it.
    if !args.common.dry_run && !args.common.global && args.common.global_prefix.is_none() {
        use socket_patch_core::patch::gem_bootsnap;
        let added: Vec<_> = results
            .iter()
            .filter(|result| result.success)
            .filter_map(|result| Some((result, manifest.patches.get(&result.package_key)?)))
            .flat_map(|(result, patch)| {
                gem_bootsnap::added_gem_files(
                    &result.package_key,
                    Path::new(&result.package_path),
                    &patch.files,
                    &result.files_patched,
                    result
                        .files_verified
                        .iter()
                        .filter(|v| v.status == VerifyStatus::AlreadyPatched)
                        .map(|v| v.file.as_str()),
                )
            })
            .collect();
        if let Some((code, detail)) =
            gem_bootsnap::clear_stale_load_path_cache(&args.common.cwd, &added).await
        {
            run_warnings.push(RunWarning::new(code, detail));
        }
    }

    // A superseded record sat out the staging gate without its patch
    // files (see `fetch_stage`). A dry run reads no patch file, so it
    // would call a copy the record still applies to patchable: fail it
    // for the file the write would not find.
    if args.common.dry_run {
        for result in results.iter_mut().filter(|r| r.success) {
            let Some(record) = manifest.patches.get(&result.package_key) else {
                continue;
            };
            let lacking = result
                .files_verified
                .iter()
                .filter(|v| v.status == VerifyStatus::Ready && !v.permissions_only)
                .find_map(|v| {
                    let hash = &record.files.get(&v.file)?.after_hash;
                    staged.lacks(hash).then(|| (v.file.clone(), hash.clone()))
                });
            if let Some((file, hash)) = lacking {
                result.success = false;
                result.cause = Some(ApplyFailureCause::BlobMissing);
                let error = format!(
                    "Cannot apply patch: {file} - Failed to read blob {hash}: it is not in \
                     `.socket/blobs/` and could not be downloaded"
                );
                // Errors print even under --silent.
                if args.prints_errors() {
                    eprintln!("{}", format_patch_failure(&result.package_key, &error));
                }
                result.error = Some(error);
                has_errors = true;
            }
        }
    }

    // A copy such a record still applies to failed for want of its patch
    // files. Its error names a blob; say what puts the copy right.
    let lacking: Vec<&str> = results
        .iter()
        .filter(|r| !r.success && r.cause == Some(ApplyFailureCause::BlobMissing))
        .map(|r| r.package_key.as_str())
        .collect();
    if !lacking.is_empty() {
        let wired = superseded.among(&manifest, &lacking).await;
        let mut noted = HashSet::new();
        for result in results.iter_mut().filter(|r| !r.success) {
            if result.cause != Some(ApplyFailureCause::BlobMissing) {
                continue;
            }
            let (Some(uuid), Some(error)) = (wired.get(&result.package_key), result.error.as_mut())
            else {
                continue;
            };
            let remedy = superseded_record::without_files_remedy(uuid);
            // The copy's `Error:` line is printed already: the remedy
            // follows it, once per record.
            if args.prints_errors()
                && !args.common.silent
                && noted.insert(result.package_key.clone())
            {
                eprintln!("Note: {}: {remedy}", normalize_purl(&result.package_key));
            }
            error.push_str(". ");
            error.push_str(&remedy);
        }
    }

    // Note: `apply` deliberately does NOT garbage-collect unused blobs in
    // `.socket/`. GC is the responsibility of `socket-patch repair` /
    // `gc` / `scan --prune`. Keeping apply read-only against `.socket/`
    // means it can run repeatedly (CI dry-runs, deploy hooks) without
    // mutating patch state.

    Ok(ApplyOutcome {
        success: !has_errors,
        results,
        unmatched,
        lockfile_only,
        stale,
        run_warnings,
        fallback_skips,
        unreported,
        caveats,
        targeted: target_manifest_purls.len(),
        show_summary: true,
        nuget,
    })
}

/// The skip of the record `key` on the copy at `pkg_path` when `result`,
/// its apply there, failed before writing anything, the copy holds another
/// build of the release ([`superseded_record::holds_another_build`]) and
/// the lockfiles wire a hosted patch in place of the record. `None` for
/// any other result.
async fn superseded_skip(
    superseded: &mut Superseded<'_>,
    manifest: &PatchManifest,
    key: &str,
    pkg_path: &Path,
    result: &ApplyResult,
) -> Option<Vec<SupersededRecord>> {
    if !superseded_record::failed_unwritten(result) {
        return None;
    }
    let record = manifest.patches.get(key)?;
    if !superseded_record::holds_another_build(pkg_path, &record.files).await {
        return None;
    }
    let skipped = superseded.records_of(manifest, &[key], pkg_path).await;
    (!skipped.is_empty()).then_some(skipped)
}

/// The `skipped` event of each distinct record and copy of `records`.
fn superseded_events(records: &[SupersededRecord]) -> Vec<PatchEvent> {
    let mut said = HashSet::new();
    records
        .iter()
        .filter(|record| said.insert(*record))
        .map(SupersededRecord::event)
        .collect()
}

/// The Go consumer-sync advisories after a run that wired or reused local Go
/// redirects (#343, #618), plus the native vendor tree's content: the tree a
/// default build compiles must carry each Go patch the run applied (a patch
/// superseded at the same version leaves modules.txt in sync while vendor/
/// still holds the old bytes). A module whose modules.txt drift is already
/// named is not reported twice.
async fn go_sync_warnings(
    common: &GlobalArgs,
    pristine_go_mods: &HashMap<String, PathBuf>,
    manifest: &PatchManifest,
    results: &[ApplyResult],
) -> Vec<RunWarning> {
    use socket_patch_core::vendor::go_consumer_sync::{
        audit, verify_native_vendor_tree, GoSyncIssue, NATIVE_VENDOR_CODE,
    };
    let issues = audit(&common.cwd, pristine_go_mods).await;
    let stale: HashSet<&str> = issues
        .iter()
        .filter(|issue| matches!(issue, GoSyncIssue::VendorModulesTxt { .. }))
        .map(GoSyncIssue::module)
        .collect();
    let mut warnings: Vec<RunWarning> = issues
        .iter()
        .map(|issue| RunWarning {
            code: issue.code().to_string(),
            detail: issue.to_string(),
        })
        .collect();
    let no_texts = HashMap::new();
    let mut checked: HashSet<&str> = HashSet::new();
    for result in results
        .iter()
        .filter(|r| r.success && r.package_path != VENDOR_OWNED_MARKER)
    {
        let purl = result.package_key.as_str();
        let Some((module, _)) = parse_golang_purl(purl) else {
            continue;
        };
        if stale.contains(module.as_ref()) || !checked.insert(purl) {
            continue;
        }
        let Some(record) = manifest.patches.get(purl) else {
            continue;
        };
        if let Err(detail) = verify_native_vendor_tree(&common.cwd, purl, record, &no_texts).await {
            warnings.push(RunWarning {
                code: NATIVE_VENDOR_CODE.to_string(),
                detail: format!("{purl}: {detail}"),
            });
        }
    }
    warnings
}

/// The Go modules a (global, in-place) apply left patched in the module
/// cache, and their cache copies, for the installed-tool check (#422).
/// Already-patched copies count too: a tool built before an earlier run
/// is just as stale. A dry run reports what the real run would.
fn patched_go_modules(
    results: &[ApplyResult],
) -> (
    Vec<socket_patch_core::utils::go_installed_tools::PatchedModule>,
    Vec<PathBuf>,
) {
    use socket_patch_core::utils::go_installed_tools::PatchedModule;
    let mut patched = Vec::new();
    let mut dirs = Vec::new();
    for r in results {
        if !r.success || r.package_path == VENDOR_OWNED_MARKER {
            continue;
        }
        let dir = PathBuf::from(&r.package_path);
        // Files this run writes (or, dry, would write) are patched now; an
        // already-patched copy is dated by its files on disk.
        let writes = !r.files_patched.is_empty()
            || r.files_verified
                .iter()
                .any(|f| f.status == VerifyStatus::Ready);
        let module = if writes {
            PatchedModule::written_now(&r.package_key)
        } else {
            let files = r.files_verified.iter().map(|f| f.file.as_str());
            PatchedModule::of_copy(&r.package_key, &dir, files)
        };
        if let Some(module) = module {
            patched.push(module);
            dirs.push(dir);
        }
    }
    (patched, dirs)
}

/// One Maven base purl for [`apply_maven_base`].
struct MavenBase<'a> {
    args: &'a ApplyArgs,
    manifest: &'a PatchManifest,
    base_purl: &'a str,
    /// The manifest's (qualified) purls of this base.
    variants: &'a [String],
    /// Every installed copy the resolver found.
    pkg_paths: &'a [PathBuf],
    scope: &'a JvmScope,
    sources: &'a PatchSources<'a>,
    policy: MismatchPolicy,
    service: Option<&'a socket_patch_core::vendor::VendorServiceConfig>,
    socket_dir: &'a Path,
    /// The run's derived-cache walks, one per Gradle user home.
    derived: &'a socket_patch_core::patch::jvm_jar::DerivedCache,
}

/// What [`apply_maven_base`] reports back to the apply loop.
#[derive(Default)]
struct MavenApplied {
    results: Vec<ApplyResult>,
    /// Variants that reached apply (or a refusal naming them).
    matched: Vec<String>,
    warnings: Vec<RunWarning>,
    /// The run fails (exit 1).
    failed: bool,
    /// Some copy ended patched.
    applied: bool,
    /// See [`ApplyOutcome::unreported`].
    unreported: Vec<(String, ApplyFailureCause)>,
    /// Copies whose jar holds the patch's members and still runs old code
    /// on some Java runtimes ([`check_versioned_copies`]). They fail the
    /// run; their results stay the writes they are.
    incomplete: Vec<IncompleteCopy>,
}

impl MavenApplied {
    /// A refusal of `purl` with nothing written: a Failed event carrying
    /// `code` and a run warning with the same code.
    fn refuse(&mut self, purl: &str, path: &Path, code: &'static str, detail: String) {
        self.results.push(ApplyResult {
            package_key: purl.to_string(),
            package_path: path.display().to_string(),
            success: false,
            files_verified: Vec::new(),
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: Some(format!("{code}: {detail}")),
            sidecar: None,
            cause: Some(ApplyFailureCause::Coded(code)),
        });
        self.warn(code, detail);
        self.failed = true;
    }

    fn warn(&mut self, code: &str, detail: String) {
        self.warnings.push(RunWarning {
            code: code.to_string(),
            detail,
        });
    }

    /// Record one copy's result: printed when it failed, a Windows
    /// daemon lock surfaced as its own code.
    fn record(&mut self, args: &ApplyArgs, result: ApplyResult) {
        warn_mismatch_overwrites(&result, &args.common);
        if let Some(advisory) = result
            .sidecar
            .as_ref()
            .and_then(|s| s.advisory.as_ref())
            .filter(|a| a.code == SidecarAdvisoryCode::GradleJarLockedByDaemon)
        {
            self.warn("gradle_jar_locked_by_daemon", advisory.message.clone());
        }
        if result.success {
            self.applied = true;
        } else {
            self.failed = true;
            if args.prints_errors() {
                eprintln!(
                    "{}",
                    format_patch_failure(
                        &result.package_key,
                        result.error.as_deref().unwrap_or("unknown error")
                    )
                );
            }
        }
        self.results.push(result);
    }
}

/// Apply one Maven base purl's manifest variants to every installed copy a
/// build consumes (#551): each `~/.m2` version dir and each Gradle
/// `files-2.1` version dir, the latter expanded into the hash directories
/// holding the record's files (`gradle_cache::installed_copies`). A
/// member-keyed record swaps the whole jar instead (`jvm_jar`).
///
/// Gradle guards, each with its own run-warning code:
///
/// * `gradle_verification_metadata_present` — the build verifies its
///   dependencies (`gradle/verification-metadata.xml`), which rewritten
///   cache bytes would fail or, with key-only trust, slip past: every
///   variant is refused, nothing written.
/// * `gradle_build_ignores_m2` — the only copy is in `~/.m2`, which this
///   Gradle-only build never reads: nothing applied, exit 1.
/// * `gradle_ro_cache_shadows` — a copy sits in the read-only cache,
///   which is never written and which Gradle may read first: the writable
///   copies are patched, the run still fails.
/// * `gradle_copy_unexpected_bytes` — a hash dir's file is the pristine
///   download (its sha1 names the dir) but not the bytes the record was
///   made for, or a hash dir holds files no release variant matches: that
///   copy is left alone and the run fails (the build still loads it).
/// * `gradle_transform_copy_stale` — after the write, Gradle still holds a
///   copy derived from the pristine jar (`caches/transforms-*`, `jars-*`):
///   that copy's result fails until it is cleared.
async fn apply_maven_base(m: &MavenBase<'_>) -> MavenApplied {
    use socket_patch_core::crawlers::gradle_cache::{self, is_gradle_version_dir};
    use socket_patch_core::patch::jvm_jar::{self, JarSwap, RecordShape};

    let args = m.args;
    let mut out = MavenApplied::default();
    let variants: Vec<&String> = m
        .variants
        .iter()
        .filter(|v| m.manifest.patches.contains_key(*v))
        .collect();
    let copies = m.scope.split(m.pkg_paths);

    if let Some(metadata) = &m.scope.verification_metadata {
        for variant in &variants {
            out.refuse(
                variant,
                metadata,
                "gradle_verification_metadata_present",
                format!(
                    "{}: {} turns on Gradle dependency verification, which checks the bytes \
                     agent mode would rewrite in the Gradle cache; nothing was written. Use \
                     `--mode vendored` or `--mode hosted` for this build.",
                    normalize_purl(variant),
                    metadata.display()
                ),
            );
            out.matched.push((*variant).clone());
        }
        return out;
    }

    if !copies.read_only.is_empty() {
        let list: Vec<String> = copies
            .read_only
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.warn(
            "gradle_ro_cache_shadows",
            format!(
                "{}: the read-only Gradle cache holds a copy ({}) that socket-patch never \
                 writes and Gradle may resolve before the patched user-home copy; rebuild \
                 the read-only cache from a patched user home.",
                normalize_purl(m.base_purl),
                list.join(", ")
            ),
        );
        out.failed = true;
        out.unreported.extend(variants.iter().map(|v| {
            (
                (*v).clone(),
                ApplyFailureCause::Coded("gradle_ro_cache_shadows"),
            )
        }));
    }
    if copies.consumed.is_empty() {
        if copies.read_only.is_empty() {
            if let Some(m2) = copies.m2_ignored.first() {
                out.refuse(
                    m.base_purl,
                    m2,
                    "gradle_build_ignores_m2",
                    format!(
                        "{}: the only installed copy is in the Maven local repository ({}), \
                         which this Gradle build never reads (no mavenLocal()); nothing was \
                         patched. Run the build once so Gradle caches the artifact, then apply \
                         again.",
                        normalize_purl(m.base_purl),
                        m2.display()
                    ),
                );
            }
        }
        out.matched.extend(variants.iter().map(|v| (*v).clone()));
        return out;
    }

    // A Gradle-only build that reads `~/.m2` (mavenLocal() declared or
    // undetermined) but has no Gradle cache copy: the m2 copy is patched,
    // yet Gradle takes a module from the FIRST declared repository that
    // has it, so when another repository comes before mavenLocal() the
    // next build downloads the pristine jar instead. Gradle never caches
    // a mavenLocal() artifact in files-2.1, so this is also exactly what a
    // build reading the module from mavenLocal() looks like: warn, not
    // refuse. `vex` re-hashes the Gradle cache copy that build makes.
    // Only the `~/.m2` copies are named: a Coursier / Ivy copy beside them
    // (an sbt build in the same root) is no Maven local repository.
    let m2_copies: Vec<String> = copies
        .consumed
        .iter()
        .filter(|c| {
            m.scope
                .env
                .m2_repo
                .as_ref()
                .is_some_and(|m2| c.starts_with(m2))
        })
        .map(|p| p.display().to_string())
        .collect();
    if matches!(
        m.scope.gate,
        Some(socket_patch_core::crawlers::maven_crawler::M2Gate::Declared(_))
            | Some(socket_patch_core::crawlers::maven_crawler::M2Gate::Undetermined(_))
    ) && !m2_copies.is_empty()
        && copies.consumed.iter().all(|c| !is_gradle_version_dir(c))
    {
        out.warn(
            "gradle_m2_may_be_unconsumed",
            format!(
                "{}: the only patched copy is in the Maven local repository ({}). This Gradle                  build reads it only when no repository declared before mavenLocal() has the                  module; otherwise its next build downloads the unpatched jar. Run the build                  once and apply again so the Gradle cache copy is patched too.",
                normalize_purl(m.base_purl),
                m2_copies.join(", ")
            ),
        );
    }

    let multi = variants.len() > 1 || variants.first().is_some_and(|v| **v != m.base_purl);
    let gate_variants = !args.force && multi;
    let mut attempted = false;
    // Gradle hash dirs holding some variant's files, with those variants,
    // and the ones some variant was attempted on: a dir held but never
    // attempted holds bytes no variant was made for.
    let mut held: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut hit: HashSet<PathBuf> = HashSet::new();
    for variant in &variants {
        let patch = &m.manifest.patches[*variant];
        if let RecordShape::Members { jar_leaf } = jvm_jar::classify(variant, &patch.files) {
            // Every consumed copy's jar in ONE swap: one download, one
            // backup, and a failed write puts every copy already swapped
            // back — `~/.m2` and the Gradle cache alike.
            let mut dirs = Vec::new();
            for copy in &copies.consumed {
                for dir in jvm_jar::jar_copies(copy, &jar_leaf) {
                    if maven_sidecars::is_gradle_hash_dir(&dir) {
                        held.entry(dir.clone())
                            .or_default()
                            .push((*variant).clone());
                    }
                    if gate_variants
                        && !matches!(
                            jvm_jar::verify_members(&dir, &jar_leaf, &patch.files).await,
                            VerifyStatus::Ready | VerifyStatus::AlreadyPatched
                        )
                    {
                        continue;
                    }
                    hit.insert(dir.clone());
                    dirs.push(dir);
                }
            }
            if dirs.is_empty() {
                continue;
            }
            attempted = true;
            out.matched.push((*variant).clone());
            let swap = JarSwap {
                purl: variant,
                uuid: &patch.uuid,
                jar_leaf: &jar_leaf,
                files: &patch.files,
                socket_dir: m.socket_dir,
                dry_run: args.common.dry_run,
            };
            match Box::pin(jvm_jar::apply_jar_swap(&swap, &dirs, m.service)).await {
                Err(refusal) => out.refuse(variant, &dirs[0], refusal.code, refusal.message),
                Ok(swapped) => {
                    for copy in swapped {
                        let jvm_jar::SwappedCopy {
                            mut result,
                            refusal,
                        } = copy;
                        check_derived_copies(&mut out, &mut result, &jar_leaf, args, m.derived)
                            .await;
                        check_versioned_copies(&mut out, &result, &jar_leaf, &patch.files, args)
                            .await;
                        // A copy's own coded refusal is a run warning too,
                        // as a whole-swap one is.
                        if let Some(refusal) = refusal {
                            out.warn(refusal.code, refusal.message);
                        }
                        out.record(args, result);
                    }
                }
            }
            continue;
        }

        for copy in &copies.consumed {
            // Leaf record: the hash dirs holding its files (the copy itself
            // for `~/.m2`). A Gradle copy holding NONE of the record's
            // files is not an install of it. One holding only some of them
            // is: its held files are patched, and the keys no hash dir
            // holds are applied against the version dir, where they are
            // not found and fail the copy as they would on `~/.m2` (the
            // build still loads the held jar, so a silent skip would leave
            // it unpatched behind a clean exit). An Ivy copy expands the
            // same way over its module's type dirs (`jars/`, `srcs/`, …).
            // A record with a file mode this release cannot read is handed
            // over whole, so the engine refuses all of it: split by hash
            // dir, the dirs without that entry would be written.
            let whole = socket_patch_core::patch::apply::has_unreadable_mode(&patch.files);
            let (targets, absent) = if gradle_cache::expands(copy) && !whole {
                let detailed = gradle_cache::installed_copies_detailed(copy, &patch.files);
                if detailed.targets.is_empty() {
                    continue;
                }
                // Only a Gradle hash dir's name proves its bytes are the
                // pristine download; an Ivy type dir no variant matches is
                // skipped as a `~/.m2` or Coursier copy is.
                for (dir, _) in &detailed.targets {
                    if maven_sidecars::is_gradle_hash_dir(dir) {
                        held.entry(dir.clone())
                            .or_default()
                            .push((*variant).clone());
                    }
                }
                let absent: HashMap<String, PatchFileInfo> = detailed
                    .missing
                    .iter()
                    .filter_map(|k| patch.files.get(k).map(|info| (k.clone(), info.clone())))
                    .collect();
                (detailed.targets, absent)
            } else {
                (vec![(copy.clone(), patch.files.clone())], HashMap::new())
            };
            let mut copy_attempted = false;
            for (dir, files) in targets {
                if gate_variants {
                    let status = match representative_file(&files) {
                        Some((name, info)) => {
                            Some(verify_file_patch(&dir, name, info).await.status)
                        }
                        None => None,
                    };
                    if !variant_matches_installed(status.as_ref()) {
                        continue;
                    }
                }
                hit.insert(dir.clone());
                out.matched.push((*variant).clone());
                copy_attempted = true;
                if let Some(detail) = unexpected_gradle_bytes(&dir, &files).await {
                    out.refuse(variant, &dir, "gradle_copy_unexpected_bytes", detail);
                    continue;
                }
                attempted = true;
                let mut result = apply_package_patch(
                    args.common.read_scope(),
                    variant,
                    &dir,
                    &files,
                    m.sources,
                    args.common.dry_run,
                    m.policy,
                )
                .await;
                for leaf in files.keys().filter(|k| k.ends_with(".jar")) {
                    check_derived_copies(&mut out, &mut result, leaf, args, m.derived).await;
                }
                out.record(args, result);
            }
            // The record's keys this Gradle copy lacks, once the variant
            // was attempted on its held files: not found there (a failure
            // under the default and strict policies, a skip under
            // `--force`), as on a `~/.m2` copy missing them.
            if copy_attempted && !absent.is_empty() {
                attempted = true;
                let result = apply_package_patch(
                    args.common.read_scope(),
                    variant,
                    copy,
                    &absent,
                    m.sources,
                    args.common.dry_run,
                    m.policy,
                )
                .await;
                out.record(args, result);
            }
        }
    }
    // A Gradle hash dir that holds a variant's files but whose bytes no
    // variant was made for: the build loads it unpatched.
    for (dir, holders) in held {
        if hit.contains(&dir) {
            continue;
        }
        let mut holders = holders;
        holders.sort();
        holders.dedup();
        out.matched.extend(holders.iter().cloned());
        out.refuse(
            &holders[0],
            &dir,
            "gradle_copy_unexpected_bytes",
            format!(
                "{}: the Gradle cache copy {} holds bytes none of the manifest's variants ({}) \
                 was made for; it was left unpatched.",
                normalize_purl(m.base_purl),
                dir.display(),
                holders
                    .iter()
                    .map(|v| normalize_purl(v))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    out.matched.sort();
    out.matched.dedup();
    // Nothing attempted. Gradle version dirs and Ivy artifact dirs that
    // hold none of a record's files (a pom-only entry, another classifier)
    // are not installs of it: the variants stay unmatched
    // (`package_not_installed`). A `~/.m2` copy no variant matches is a
    // different distribution: an error, as before.
    let gradle_only = copies.consumed.iter().all(|c| gradle_cache::expands(c));
    if !attempted && !out.failed && !gradle_only {
        out.failed = true;
        out.unreported.extend(
            variants
                .iter()
                .map(|v| ((*v).clone(), ApplyFailureCause::NoMatchingVariant)),
        );
        if args.prints_errors() {
            eprintln!(
                "{}",
                format_patch_failure(m.base_purl, "no matching variant found")
            );
        }
    }
    out
}

/// `gradle_copy_unexpected_bytes`: a hash dir's file IS the pristine
/// download (its sha1 names the dir) but hashes to neither side of the
/// record — the record was made for other bytes. `None` when every file
/// is expected (or the dir is not a Gradle hash dir).
async fn unexpected_gradle_bytes(
    dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> Option<String> {
    use socket_patch_core::crawlers::gradle_cache::pristine;
    use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
    if !maven_sidecars::is_gradle_hash_dir(dir) {
        return None;
    }
    let hash_dir = dir.file_name()?.to_str()?;
    for (leaf, info) in files {
        let Ok(bytes) = socket_patch_core::utils::fs::read_regular_to_bytes(&dir.join(leaf)).await
        else {
            continue;
        };
        let git = compute_git_sha256_from_bytes(&bytes);
        if pristine(hash_dir, &bytes) && git != info.before_hash && git != info.after_hash {
            return Some(format!(
                "{}: the Gradle cache's pristine download is not the file this patch was made \
                 for (its hash matches neither side of the patch); this copy was left \
                 unpatched.",
                dir.join(leaf).display()
            ));
        }
    }
    None
}

/// After a Gradle hash dir's jar `jar_leaf` ends patched: the copies Gradle
/// derived from the PRISTINE jar (`caches/transforms-*`, `jars-*`,
/// instrumented jars) still serve the old bytes. Any proven one fails the
/// copy's result (`gradle_transform_copy_stale`); a same-named copy whose
/// bytes are neither the pristine nor the patched jar, or a walk cut short,
/// is reported unverified (`gradle_transform_copy_unverified`). Skipped on
/// a dry run and for any other directory.
async fn check_derived_copies(
    out: &mut MavenApplied,
    result: &mut ApplyResult,
    jar_leaf: &str,
    args: &ApplyArgs,
    derived: &socket_patch_core::patch::jvm_jar::DerivedCache,
) {
    let dir = PathBuf::from(&result.package_path);
    let leaf = jar_leaf.trim_start_matches("package/").to_string();
    if args.common.dry_run || !result.success || !maven_sidecars::is_gradle_hash_dir(&dir) {
        return;
    }
    let derived = derived.clone();
    let probe = move || socket_patch_core::patch::jvm_jar::derived_copies_in(&derived, &dir, &leaf);
    let Some(verdict) = tokio::task::spawn_blocking(probe).await.ok().flatten() else {
        return;
    };
    let (stale, unknown, incomplete) = (verdict.stale, verdict.unverified, verdict.incomplete);
    let list = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !stale.is_empty() {
        let detail = format!(
            "{}: Gradle keeps copies derived from the unpatched jar that builds may still \
             load ({}); run `gradle --stop`, delete those directories, and apply again.",
            normalize_purl(&result.package_key),
            list(&stale)
        );
        result.success = false;
        result.cause = Some(ApplyFailureCause::Coded("gradle_transform_copy_stale"));
        result.error = Some(format!("gradle_transform_copy_stale: {detail}"));
        out.warn("gradle_transform_copy_stale", detail);
    }
    if !unknown.is_empty() || incomplete {
        out.warn(
            "gradle_transform_copy_unverified",
            format!(
                "{}: Gradle keeps copies derived from this jar that could not be matched to \
                 the patched bytes{}{}; until they are cleared they may serve the old code.",
                normalize_purl(&result.package_key),
                if unknown.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", list(&unknown))
                },
                if incomplete {
                    " (the cache walk was incomplete)"
                } else {
                    ""
                }
            ),
        );
    }
}

/// After a copy's jar `jar_leaf` holds the members of the record `files`
/// patched (swapped in by this run, or found so): a multi-release jar may
/// hold one of them again under `META-INF/versions/<n>/`, and a Java
/// runtime of that release or later loads that copy instead
/// (`socket_patch_core::patch::multi_release`). The swap requires every
/// entry the record does not list to be the installed jar's own, so such a
/// copy is upstream's, unpatched, unless the record lists it.
///
/// The copy's patch is then incomplete ([`IncompleteCopy`],
/// `multi_release_unpatched_copy`), as a gem's is whose compiled code is
/// not the patch's: the run fails, because a patch that is only partly in
/// effect is not a success, and nothing is undone. The patched jar stays
/// where it is, with its backup, and `rollback` restores it as usual; a
/// runtime that reads the base entry (Java 8) runs the patched class. A
/// jar that cannot be checked is reported the same way.
///
/// A dry run is told the same, as it is told of a gem patch that would not
/// take effect: the swap leaves every entry the record does not list as
/// it is, so the jar on disk already holds the copy in question.
async fn check_versioned_copies(
    out: &mut MavenApplied,
    result: &ApplyResult,
    jar_leaf: &str,
    files: &HashMap<String, PatchFileInfo>,
    args: &ApplyArgs,
) {
    use socket_patch_core::patch::multi_release::{check_file_off_thread, UNPATCHED_COPY};
    if !result.success {
        return;
    }
    let jar = PathBuf::from(&result.package_path).join(jar_leaf);
    let shown = jar.display().to_string();
    // A check that does not finish comes back as a jar that could not be
    // checked, never as a clean one: `apply --check` and `vex` ask the same
    // helper and get the same answer.
    let Some(found) = check_file_off_thread(jar, files.clone()).await else {
        return;
    };
    let kept = match args.common.dry_run {
        true => "Applying patches the class itself and leaves the rest of the jar as it is",
        false => "The patched class is in place and was left there",
    };
    // A copy that is there needs a patch that lists it. A jar that could
    // not be checked may hold none: all that is known is that it was not
    // checked.
    let next = match found.established() {
        true => {
            "The patch has to change that copy too, so applying it again does not help: it \
             takes a patch that lists the versioned copy"
        }
        false => "A jar that could not be checked is not reported as patched",
    };
    let copy = IncompleteCopy {
        purl: result.package_key.clone(),
        path: result.package_path.clone(),
        code: UNPATCHED_COPY,
        detail: format!("{}. {kept}. {next}.", found.describe(&shown)),
    };
    if args.prints_errors() {
        eprintln!("{}", format_patch_incomplete(&copy.purl, &copy.detail));
    }
    out.warn(UNPATCHED_COPY, copy.warning_detail());
    out.incomplete.push(copy);
    out.failed = true;
}

/// The `package_not_installed` detail of a lockfile-resolved purl.
const LOCKFILE_ONLY_DETAIL: &str =
    "Resolved by the project lockfile but not installed on this host (lockfile-only)";

/// The `unmatched` purls the project's own lockfiles resolve (#403): the
/// package manager resolved them but deliberately did not install them on
/// this host — an `os`/`cpu`-gated optional dependency (`fsevents`,
/// `@esbuild/<os>-<cpu>`), a devDependency under `npm ci --omit=dev`. The
/// tree is in its correct end state, so they are calm skips, as `scan
/// --mode agent` treats lockfile-only packages. Global runs have no project
/// lock, so nothing is lockfile-resolved there, and neither is a Cargo
/// crate ([`lock_resolution_is_calm`]).
///
/// The lock resolves a purl's release under any spelling of it
/// ([`PurlKey::held_by`]): `six==1.16` resolves `six@1.16.0`.
async fn lockfile_resolved(common: &GlobalArgs, unmatched: &[String]) -> HashSet<String> {
    if unmatched.is_empty() || common.is_global() {
        return HashSet::new();
    }
    let ctx = crate::commands::context::ProjectContext::new(common);
    let lock_purls = ctx.lock_resolved().await;
    let mut resolved: HashSet<String> = unmatched
        .iter()
        .filter(|p| lock_resolution_is_calm(p) && PurlKey::new(p).held_by(&lock_purls))
        .cloned()
        .collect();
    // A record the lock resolves only under another spelling than its own
    // (`six==1.16` for `six@1.16.0`) is a calm skip while the package has
    // no installed copy at all. A copy of the record's release is matched
    // under every PEP 440 spelling of it, so a copy still unmatched here
    // is another release, or carries a local version label (`2.1.0+cu118`
    // under `torch==2.1`): unmatched, not absent. "Not installed on this
    // host" would be false there and would hide that nothing patched it.
    // Which installed version a pin selects is pip's rule; any copy of the
    // package keeps the purl unmatched, as it was.
    let respelled: Vec<String> = resolved
        .iter()
        .filter(|p| !lock_purls.contains(&PurlKey::new(p)))
        .cloned()
        .collect();
    if !respelled.is_empty() {
        let ecosystems: Vec<String> = respelled
            .iter()
            .filter_map(|p| Ecosystem::from_purl(p))
            .map(|ecosystem| ecosystem.cli_name().to_string())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let (installed, _, _) = crate::ecosystem_dispatch::crawl_ecosystems_for_name(
            &common.crawler_options(),
            Some(&ecosystems),
        )
        .await;
        let installed: Vec<PurlKey> = installed
            .iter()
            .map(|package| PurlKey::new(&package.purl))
            .collect();
        let installed: HashSet<&str> = installed
            .iter()
            .filter_map(PurlKey::package_and_version)
            .map(|(package, _)| package)
            .collect();
        for purl in respelled {
            let key = PurlKey::new(&purl);
            if key
                .package_and_version()
                .is_some_and(|(package, _)| installed.contains(package))
            {
                resolved.remove(&purl);
            }
        }
    }
    resolved
}

/// Whether a lock-resolved but uninstalled `purl` can be a calm skip.
/// Not for Cargo (#616): cargo leaves no locked crate out on purpose —
/// `cargo fetch` unpacks every `Cargo.lock` entry, target-gated ones
/// included — so a locked crate missing from `$CARGO_HOME/registry/src`
/// was just not fetched yet (a cold CI cache, a pruned `registry/src`),
/// and the next `cargo build` downloads or re-extracts it UNPATCHED.
fn lock_resolution_is_calm(purl: &str) -> bool {
    Ecosystem::from_purl(purl) != Some(Ecosystem::Cargo)
}

/// The `package_not_installed` detail of an unmatched purl the lock does
/// not calmly account for: Cargo's carries the `cargo fetch` remedy, and
/// says why a crate the lock takes from a path, git or `[patch]` source
/// is never found (#506).
fn not_installed_detail(purl: &str) -> &'static str {
    if Ecosystem::from_purl(purl) == Some(Ecosystem::Cargo) {
        CARGO_NOT_FETCHED_DETAIL
    } else {
        "No installed package matches this PURL"
    }
}

/// [`not_installed_detail`] for a Cargo crate.
const CARGO_NOT_FETCHED_DETAIL: &str =
    "No unpacked crate source matches this PURL; run `cargo fetch` first so the crate is in \
     the Cargo registry cache, then re-run apply. A crate Cargo.lock takes from a path, git or \
     [patch] source is never patched: cargo does not build its registry copy";

/// The `unmatched` purls with no lock evidence (sorted input, sorted
/// output): the ones that can still fail an all-miss run.
fn unresolved_purls(unmatched: &[String], lockfile_only: &HashSet<String>) -> Vec<String> {
    unmatched
        .iter()
        .filter(|p| !lockfile_only.contains(*p))
        .cloned()
        .collect()
}

/// The human note for lockfile-resolved purls (never an error; muted by
/// `--silent` and `--json`).
fn print_lockfile_only_note(
    args: &ApplyArgs,
    unmatched: &[String],
    lockfile_only: &HashSet<String>,
) {
    if lockfile_only.is_empty() || args.common.silent || args.common.json {
        return;
    }
    eprintln!(
        "Note: {} not installed on this host (resolved by the project lockfile; skipped):",
        plural(
            lockfile_only.len(),
            "manifest patch targets a package",
            "manifest patches target packages"
        )
    );
    for purl in unmatched.iter().filter(|p| lockfile_only.contains(*p)) {
        eprintln!("  - {}", normalize_purl(purl));
    }
}

/// The human warning for stale patches (never an error; muted by
/// `--silent` and `--json`, whose `skipped` events carry it).
fn print_stale_notice(args: &ApplyArgs, stale: &[StalePatch]) {
    if args.common.silent || args.common.json || !args.announces_stale() {
        return;
    }
    for line in stale_patch::notice_lines(stale, &args.common) {
        eprintln!("{line}");
    }
}

/// The `skipped` events of the manifest purls no installed copy matched,
/// as `apply --json` prints them: `package_not_installed` for each of
/// `unmatched` (with the lockfile-only reason for the ones a lockfile
/// resolves), then `patch_stale` for each of `stale`.
///
/// A plain fn, so the events it builds stay off the async frame of `run`.
fn absent_events(
    common: &GlobalArgs,
    unmatched: &[String],
    lockfile_only: &HashSet<String>,
    stale: &[StalePatch],
) -> Vec<PatchEvent> {
    unmatched
        .iter()
        .map(|purl| {
            let detail = if lockfile_only.contains(purl) {
                LOCKFILE_ONLY_DETAIL
            } else {
                not_installed_detail(purl)
            };
            PatchEvent::new(PatchAction::Skipped, purl.clone())
                .with_reason("package_not_installed", detail)
        })
        .chain(stale.iter().map(|patch| patch.event(common)))
        .collect()
}

/// `Error: Failed to patch <purl>: <why>` (stderr, even under --silent).
fn format_patch_failure(purl: &str, why: &str) -> String {
    format!("Error: Failed to patch {purl}: {why}")
}

/// What the conda rule (`socket_patch_core::patch::conda_copy`) says
/// about one installed copy. Both fields are empty for a copy that is not
/// a conda build.
#[derive(Default)]
struct CondaCopyView {
    /// The records the copy never takes: a platform wheel's always, and
    /// every record when the build holds compiled code.
    never_takes: HashSet<String>,
    /// Why the copy is skipped whatever the record: it is a compiled
    /// conda build, which is not supported yet.
    unsupported: Option<String>,
}

/// [`CondaCopyView`] of the copy of `base_purl` at `pkg_path`, for the
/// records `variants` of its release.
async fn conda_copy_view(base_purl: &str, pkg_path: &Path, variants: &[String]) -> CondaCopyView {
    use socket_patch_core::patch::conda_copy::{conda_build, static_refusal_for};
    let Some(build) = conda_build(base_purl, pkg_path).await else {
        return CondaCopyView::default();
    };
    CondaCopyView {
        never_takes: variants
            .iter()
            .filter(|variant| static_refusal_for(&build, variant, pkg_path).is_some())
            .cloned()
            .collect(),
        unsupported: build.unsupported(pkg_path),
    }
}

/// One copy `apply` skipped because patching it is not supported yet: a
/// compiled conda build of a Python package. It is a `Skipped` event of
/// each record of its release, with the rule's code, and a warning. It is
/// never a failure, and never an apply result.
struct UnsupportedCopy {
    /// The manifest key of the patch.
    purl: String,
    /// The reason, in words; it starts with the rule's code and names the
    /// copy.
    detail: String,
}

impl UnsupportedCopy {
    fn event(&self) -> PatchEvent {
        PatchEvent::new(PatchAction::Skipped, self.purl.clone()).with_reason(
            socket_patch_core::patch::conda_copy::REFUSAL_CODE,
            self.detail.as_str(),
        )
    }

    /// The warning of the copy: `<base purl>: <reason>`, the same for
    /// every record of the release.
    fn warning(&self) -> String {
        format!(
            "{}: {}",
            normalize_purl(strip_purl_qualifiers(&self.purl)),
            self.detail
        )
    }
}

/// Whether the engine refused `result`'s record because conda built the
/// copy (the error of `socket_patch_core::patch::conda_copy`'s rule).
fn is_conda_refusal(result: &ApplyResult) -> bool {
    !result.success
        && result.error.as_deref().is_some_and(|error| {
            error.starts_with(socket_patch_core::patch::conda_copy::REFUSAL_CODE)
        })
}

/// Why no release variant in the manifest matched the installed copy of
/// `purl` at `pkg_path`, whose `records` are the manifest's for that
/// release, and whether the copy holds one of the patch's files with
/// other content ([`NoVariant::other_content`]).
///
/// A copy with such a file is installed, and the text says so: it names
/// the copy and the file that holds neither side of any record. A gem
/// copy differs because it was edited after it was installed (which
/// `bundle install` keeps) or because it is another build of the
/// version; the text names the command that reinstalls the published gem.
///
/// A Python copy in a conda prefix (a conda or pixi environment) is often
/// a conda build, which is not always the PyPI release byte for byte: a
/// recipe may change the sources, and a compiled extension module is
/// built for conda. Such a copy is installed, but a patch made from the
/// PyPI release cannot be applied to it; the text names the copy, since a
/// project may hold one per environment, and only offers the conda build
/// as a cause, since pip and uv install PyPI wheels into a conda prefix
/// too.
async fn no_variant_reason(
    purl: &str,
    pkg_path: &Path,
    records: &[(&str, &HashMap<String, PatchFileInfo>)],
) -> NoVariant {
    // A gem copy under the records of other builds alone: nothing is
    // wrong with the copy, the manifest lacks its build's record.
    let (other_builds, others_only) = OtherBuilds::among(pkg_path, records).await;
    if let Some(builds) = other_builds.as_ref().filter(|_| others_only) {
        return NoVariant {
            reason: format!(
                "no matching variant found: the copy in {} is {}, so it was left as it is. {}",
                pkg_path.display(),
                builds.sentence(),
                OtherBuilds::REMEDY
            ),
            other_content: true,
        };
    }
    // The file each record is matched by, as the apply loop judged it,
    // where the copy holds it with other content.
    let mut differs: std::collections::BTreeSet<&str> = Default::default();
    // The file that says a PyPI record was made from another artifact
    // than the copy's (`pypi_wheel`): one the copy holds with other
    // content, or does not hold. Named only when no record matched by its
    // own file differs: beside a record of the copy's own wheel, the
    // other artifact's file is not what is wrong with the copy.
    let mut anothers_differs: std::collections::BTreeSet<&str> = Default::default();
    let mut anothers_lacks: std::collections::BTreeSet<&str> = Default::default();
    for (key, files) in records {
        let release = records.iter().map(|(key, _)| *key);
        let anothers =
            socket_patch_core::patch::pypi_wheel::anothers_record(pkg_path, key, release, files);
        if let Some((name, status)) = anothers.await {
            let name = name.strip_prefix("package/").unwrap_or(name);
            match status {
                VerifyStatus::NotFound => anothers_lacks.insert(name),
                _ => anothers_differs.insert(name),
            };
            continue;
        }
        let telling = gem_ext::discriminating_files(pkg_path, key, files).await;
        let Some((name, info)) = representative_file(&telling) else {
            continue;
        };
        if verify_file_patch(pkg_path, name, info).await.status == VerifyStatus::HashMismatch {
            // The record's own key outlives `telling`.
            if let Some((name, _)) = files.get_key_value(name.as_str()) {
                differs.insert(name.strip_prefix("package/").unwrap_or(name));
            }
        }
    }
    // A PyPI copy is found by its metadata, so it is installed whichever
    // file of another artifact's record it differs in or lacks.
    let lacks = if differs.is_empty() && anothers_differs.is_empty() {
        anothers_lacks
    } else {
        Default::default()
    };
    if differs.is_empty() {
        differs = anothers_differs;
    }
    let other_content = !differs.is_empty() || !lacks.is_empty();
    let python_copy_in_conda = Ecosystem::from_purl(purl) == Some(Ecosystem::Pypi)
        && socket_patch_core::crawlers::pixi_env::conda_prefix_of(pkg_path).is_some();
    if python_copy_in_conda {
        return NoVariant {
            reason: format!(
                "no matching variant found: the copy in {} is in a conda environment and its \
                 files match none of the releases the patch was made for (a conda package can \
                 differ from the PyPI release it repackages), so it was left as it is",
                pkg_path.display()
            ),
            other_content,
        };
    }
    // A gem copy another build's record was kept from is installed, as
    // its gemspec says, whatever kept the other records from it.
    if let Some(builds) = other_builds.filter(|_| !other_content) {
        return NoVariant {
            reason: format!(
                "no matching variant found: the copy in {} is the {} of this version, and no \
                 record of it in the manifest is that build's (the patch of the {} is not: {}), \
                 so it was left as it is",
                pkg_path.display(),
                OtherBuilds::builds(&builds.installed),
                OtherBuilds::builds(&builds.recorded),
                builds.evidence
            ),
            other_content: true,
        };
    }
    if !other_content {
        return NoVariant {
            reason: "no matching variant found".to_string(),
            other_content,
        };
    }
    if differs.is_empty() {
        return NoVariant {
            reason: format!(
                "no matching variant found: the copy in {} is installed, but it does not hold \
                 {}, which the release the patch was made for does, so it was left as it is",
                pkg_path.display(),
                lacks.into_iter().collect::<Vec<_>>().join(", ")
            ),
            other_content,
        };
    }
    let mut reason = format!(
        "no matching variant found: the copy in {} is installed, but {} there holds neither \
         the original nor the patched content of a release the patch was made for, so it \
         was left as it is",
        pkg_path.display(),
        differs.into_iter().collect::<Vec<_>>().join(", ")
    );
    if let Some(remedy) = gem_pristine_remedy(purl, "apply the patch again") {
        reason.push_str(&format!(
            ". The gem was edited after it was installed, or it is another build of this \
             version (one a private gem server rebuilt, or one for another platform). \
             {remedy}"
        ));
    }
    NoVariant {
        reason,
        other_content,
    }
}

/// Gem copies whose release has records in the manifest for other builds
/// of the version alone
/// ([`another_builds_record`](gem_ext::another_builds_record)): a manifest
/// written on a Mac, say, read on a Linux runner. The copies are
/// installed; what is missing is the record of their own build.
struct OtherBuilds {
    /// The platforms the copies' gemspecs name (`ruby` for the source
    /// gem), sorted.
    installed: Vec<String>,
    /// The platforms the release's records name, sorted.
    recorded: Vec<String>,
    /// What tells a copy from the first of those builds: the file of its
    /// record the copy does not hold, or holds as another build's (or,
    /// for a record of shared files alone, that it is another build's).
    evidence: String,
}

impl OtherBuilds {
    /// What gives the manifest the copies' own record, when their build
    /// has a patch. The scan runs where the manifest is written, so it
    /// carries no scope of this run.
    const REMEDY: &'static str =
        "Run `socket-patch scan --mode agent --all-releases` where the manifest is written and \
         commit `.socket/`: the manifest then holds the patch of every build that has one.";

    /// `Some` when every one of `records` is another build's than the
    /// copy at `pkg_path`, and there is one.
    async fn of(
        pkg_path: &Path,
        records: &[(&str, &HashMap<String, PatchFileInfo>)],
    ) -> Option<Self> {
        match Self::among(pkg_path, records).await {
            (builds, true) => builds,
            _ => None,
        }
    }

    /// The ones of `records` that are another build's than the copy at
    /// `pkg_path` (`None`: there is none), and whether all of them are.
    async fn among(
        pkg_path: &Path,
        records: &[(&str, &HashMap<String, PatchFileInfo>)],
    ) -> (Option<Self>, bool) {
        let mut installed = None;
        let mut all = true;
        // By platform, so the evidence is the first build's whatever
        // order the manifest holds the records in.
        let mut recorded = BTreeMap::new();
        for (key, files) in records {
            let Some(another) = gem_ext::another_builds_record(pkg_path, key, files).await else {
                all = false;
                continue;
            };
            let evidence = match another.file {
                Some(file) => {
                    let file = file.strip_prefix("package/").unwrap_or(file);
                    if another.absent {
                        format!("the copy does not hold {file}")
                    } else {
                        format!("{file} there is another build's")
                    }
                }
                // A record of files every build holds: only the gemspecs
                // tell the builds apart.
                None => "a patch written for one build is never applied to another".to_string(),
            };
            recorded.insert(another.recorded, evidence);
            installed = Some(another.installed);
        }
        let builds = installed.zip(recorded.values().next().cloned());
        let builds = builds.map(|(installed, evidence)| Self {
            installed: vec![installed],
            evidence,
            recorded: recorded.into_keys().collect(),
        });
        (builds, all)
    }

    /// "x86_64-linux build", "ruby and x86_64-linux builds".
    fn builds(platforms: &[String]) -> String {
        match platforms {
            [one] => format!("{one} build"),
            [init @ .., last] => format!("{} and {last} builds", init.join(", ")),
            [] => "builds".to_string(),
        }
    }

    /// [`Self::of`] over every one of `copies`: `Some` when each is such
    /// a copy. The evidence is the first copy's.
    async fn of_all(
        copies: &[PathBuf],
        records: &[(&str, &HashMap<String, PatchFileInfo>)],
    ) -> Option<Self> {
        let mut all: Option<Self> = None;
        for copy in copies {
            let builds = Self::of(copy, records).await?;
            match &mut all {
                Some(all) => all.installed.extend(builds.installed),
                None => all = Some(builds),
            }
        }
        let mut all = all?;
        all.installed.sort();
        all.installed.dedup();
        Some(all)
    }

    /// "the x86_64-linux build of this version, and the manifest holds
    /// the patch of the arm64-darwin build only (the copy does not hold
    /// lib/nokogiri/3.4/nokogiri.bundle)".
    fn sentence(&self) -> String {
        format!(
            "the {} of this version, and the manifest holds the patch of the {} only ({})",
            Self::builds(&self.installed),
            Self::builds(&self.recorded),
            self.evidence
        )
    }
}

/// What [`no_variant_reason`] found of a copy no record matched.
struct NoVariant {
    /// The text after `Failed to patch <purl>: `.
    reason: String,
    /// The copy holds a file of the patch whose content is neither side of
    /// any record: the package is installed there, edited or as another
    /// build. Also a PyPI copy that lacks a file of a record made from
    /// another artifact of its release. `false` when the copy holds none
    /// of the files the records are matched by (a qualified record cannot
    /// be told to belong to such a copy, so it stays
    /// `package_not_installed`).
    other_content: bool,
}

/// For a gem `purl`: how an edited copy gets the published gem's files
/// back, and what to do `then` (the `apply` that can now patch it).
/// `bundle install` keeps an installed gem as it is, edits included.
fn gem_pristine_remedy(purl: &str, then: &str) -> Option<String> {
    let gem = strip_purl_qualifiers(purl)
        .strip_prefix("pkg:gem/")?
        .split('@')
        .next()?;
    Some(format!(
        "If it was edited, `bundle pristine {gem}` (or `gem pristine {gem}`) restores the \
         published gem; then {then}."
    ))
}

/// The failing "no targeted patch matched an installed package" report:
/// the error line, the unmatched purls, and the usual remedy.
fn format_none_installed_error(unmatched: &[String]) -> Vec<String> {
    let mut lines = vec![if unmatched.is_empty() {
        "Error: None of the targeted manifest patches matched an installed package.".to_string()
    } else if unmatched.len() == 1 {
        "Error: The targeted manifest patch matched no installed package:".to_string()
    } else {
        format!(
            "Error: None of the {} targeted manifest patches matched an installed package:",
            unmatched.len()
        )
    }];
    lines.extend(
        unmatched
            .iter()
            .map(|p| format!("  - {}", normalize_purl(p))),
    );
    lines.push(
        "Check that the packages are installed and --cwd points to the right directory."
            .to_string(),
    );
    if let Some(line) = cargo_fetch_hint(unmatched) {
        lines.push(line.to_string());
    }
    lines
}

/// The `cargo fetch` remedy line when any of `unmatched` is a Cargo crate
/// (#616): cargo unpacks locked crates only when it fetches or builds.
fn cargo_fetch_hint(unmatched: &[String]) -> Option<&'static str> {
    unmatched
        .iter()
        .any(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Cargo))
        .then_some(
            "Cargo crates are patched in the registry cache: run `cargo fetch` first so every \
             locked crate is unpacked there, then re-run apply. A crate Cargo.lock takes from a \
             path, git or [patch] source is never patched there: cargo does not build that copy.",
        )
}

#[cfg(test)]
mod tests {
    //! Tests for `result_to_event` — the per-package → per-patch event
    //! translator that feeds apply's unified JSON envelope. Every
    //! contract value here (action tags, `errorCode` reasons, `files[].path`
    //! shape) is documented in `CLI_CONTRACT.md`.
    use super::*;
    use socket_patch_core::patch::apply::{
        AppliedVia as CoreAppliedVia, ApplyResult, VerifyResult, VerifyStatus,
    };

    /// A record whose release `requirements.txt` pins under another PEP 440
    /// spelling is lockfile-resolved, as it is under its own (#2866);
    /// another release of the package is not.
    #[tokio::test]
    async fn a_pypi_pin_under_another_spelling_is_lockfile_resolved() {
        // A name no interpreter holds, and an empty environment of the
        // project's own: a pin spelled unlike the record asks what is
        // installed, and the answer must not come from this machine.
        async fn resolved(record: &str, pin: &str) -> bool {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(
                tmp.path().join("requirements.txt"),
                format!("sp-fixture-pin=={pin}\n"),
            )
            .unwrap();
            std::fs::create_dir_all(tmp.path().join(".venv").join(if cfg!(windows) {
                "Lib/site-packages"
            } else {
                "lib/python3.11/site-packages"
            }))
            .unwrap();
            let common = crate::args::GlobalArgs {
                cwd: tmp.path().to_path_buf(),
                ..Default::default()
            };
            let unmatched = vec![format!("pkg:pypi/sp-fixture-pin@{record}")];
            Box::pin(super::lockfile_resolved(&common, &unmatched)).await
                == unmatched.into_iter().collect()
        }
        let mut unresolved = Vec::new();
        for (record, pin) in [
            ("1.16.0", "1.16.0"),
            ("1.16.0", "1.16"),
            ("1.16.0", "1.16.0.0"),
            ("1.16.0", "01.16.0"),
            ("1.16", "1.16.0"),
            ("1.16.0rc1", "1.16rc1"),
            ("1.16.0.post1", "1.16.0-1"),
        ] {
            if !resolved(record, pin).await {
                unresolved.push(format!("{record} under =={pin}"));
            }
        }
        assert!(
            unresolved.is_empty(),
            "not lockfile-resolved: {unresolved:?}"
        );
        assert!(!resolved("1.16.0", "1.15.0").await, "another release");
    }

    /// Review finding 3: a workspace apply of Cargo patches refuses when a
    /// `.cargo/config.toml` above the repository root (never read) may
    /// replace crates.io; a global run, or one without it, does not.
    #[test]
    fn cargo_patches_refuse_under_a_cargo_config_above_the_repository() {
        #[derive(clap::Parser)]
        struct Wrap {
            #[command(flatten)]
            args: ApplyArgs,
        }
        let tmp = tempfile::tempdir().unwrap();
        let outer = std::fs::canonicalize(tmp.path()).unwrap();
        let app = outer.join("repo");
        std::fs::create_dir_all(app.join(".git")).unwrap();
        std::fs::write(app.join("Cargo.toml"), "[package]\nname = \"app\"\n").unwrap();
        let record: socket_patch_core::manifest::schema::PatchRecord =
            serde_json::from_value(serde_json::json!({
                "uuid": "11111111-1111-4111-8111-111111111111",
                "exportedAt": "",
                "files": {},
                "vulnerabilities": {},
                "description": "",
                "license": "",
                "tier": "free",
            }))
            .unwrap();
        let mut manifest = PatchManifest::default();
        manifest
            .patches
            .insert("pkg:cargo/serde@1.0.0".to_string(), record);
        let parse = |extra: &[&str]| {
            let cwd = app.display().to_string();
            let mut argv = vec!["t", "--cwd", cwd.as_str()];
            argv.extend_from_slice(extra);
            <Wrap as clap::Parser>::try_parse_from(argv).unwrap().args
        };
        assert_eq!(cargo_config_outside_root(&parse(&[]), &manifest), None);
        std::fs::create_dir_all(outer.join(".cargo")).unwrap();
        std::fs::write(
            outer.join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
        )
        .unwrap();
        let why = cargo_config_outside_root(&parse(&[]), &manifest).unwrap();
        assert!(why.contains(".cargo/config.toml"), "{why}");
        assert!(why.contains("outside the repository"), "{why}");
        assert_eq!(
            cargo_config_outside_root(&parse(&["--global"]), &manifest),
            None
        );
    }

    /// A new-file collision's empty expected hash reads `(new file)` in the
    /// verbose summary; a real hash is shown as is.
    #[test]
    fn expected_hash_label_names_a_new_file_collision() {
        assert_eq!(expected_hash_label(""), "(new file)");
        let h = "a".repeat(64);
        assert_eq!(expected_hash_label(&h), h);
    }

    /// A gem refusal reaches the run as a failed result (`<code>:
    /// <detail>`) and as a coded warning with the same detail: only that
    /// warning restates a failure the human path already printed.
    #[test]
    fn only_the_coded_copy_of_a_failed_result_restates_it() {
        let warning = |code: &str, detail: &str| RunWarning {
            code: code.to_string(),
            detail: detail.to_string(),
        };
        let mut failed = sample_applied(VerifyStatus::Ready);
        failed.success = false;
        failed.error =
            Some("native_extension_build_failed: it did not build\nmake: Error 1".into());
        let mut advised = sample_applied(VerifyStatus::Ready);
        advised.error = Some("native_extension_rebuilt: rebuilt".into());
        let results = [failed, advised, sample_applied(VerifyStatus::Ready)];

        assert!(restates_a_failure(
            &warning(
                "native_extension_build_failed",
                "it did not build\nmake: Error 1"
            ),
            &results
        ));
        // Another detail, another code, or a result that succeeded.
        for other in [
            warning("native_extension_build_failed", "it did not build"),
            warning(
                "native_extensions_unsupported",
                "it did not build\nmake: Error 1",
            ),
            warning("native_extension_rebuilt", "rebuilt"),
        ] {
            assert!(!restates_a_failure(&other, &results), "{}", other.detail);
        }
    }

    /// Build a successful `ApplyResult` with one patched file and one
    /// verified file. Used as the base for action-routing tests.
    fn sample_applied(status: VerifyStatus) -> ApplyResult {
        let mut applied_via = HashMap::new();
        applied_via.insert("package/index.js".to_string(), CoreAppliedVia::Blob);
        ApplyResult {
            package_key: "pkg:npm/minimist@1.2.2".to_string(),
            package_path: "/tmp/node_modules/minimist".to_string(),
            success: true,
            files_verified: vec![VerifyResult {
                file: "package/index.js".to_string(),
                status,
                message: None,
                current_hash: None,
                expected_hash: None,
                target_hash: None,
                permissions_only: false,
            }],
            files_patched: vec!["package/index.js".to_string()],
            applied_via,
            error: None,
            sidecar: None,
            cause: None,
        }
    }

    #[test]
    fn nested_outcomes_keep_only_whole_package_skips() {
        let mut unchanged_copy = sample_applied(VerifyStatus::AlreadyPatched);
        let changed_copy = sample_applied(VerifyStatus::Ready);
        let mut vendored = sample_applied(VerifyStatus::Ready);
        vendored.package_key = "pkg:npm/vendor@1.0.0".into();
        vendored.package_path = VENDOR_OWNED_MARKER.into();
        let mut already_patched = unchanged_copy.clone();
        already_patched.package_key = "pkg:npm/already@1.0.0".into();
        unchanged_copy.package_path = "/another/node_modules/minimist".into();
        let missing = "pkg:npm/missing@1.0.0".to_string();
        let stale = StalePatch {
            purl: "pkg:npm/moved@1.0.0".to_string(),
            version: "1.0.0".to_string(),
            others: vec!["2.0.0".to_string()],
            evidence: stale_patch::Evidence::Lockfile,
            still_patched: None,
        };
        let (applied, skipped) = collect_apply_outcomes(
            &[unchanged_copy, changed_copy, vendored, already_patched],
            &GemCaveats::default(),
            &absent_events(
                &GlobalArgs::default(),
                std::slice::from_ref(&missing),
                &HashSet::from([missing.clone()]),
                std::slice::from_ref(&stale),
            ),
            Vec::new(),
            false,
        );
        assert_eq!(applied, vec!["pkg:npm/minimist@1.2.2"]);
        let reasons: Vec<_> = skipped
            .iter()
            .map(|s| (s.purl.as_deref().unwrap(), s.error_code.as_deref().unwrap()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("pkg:npm/already@1.0.0", "already_patched"),
                ("pkg:npm/missing@1.0.0", "package_not_installed"),
                ("pkg:npm/moved@1.0.0", "patch_stale"),
                ("pkg:npm/vendor@1.0.0", "vendored"),
            ]
        );
        assert!(skipped
            .iter()
            .all(|s| s.reason.is_some() && s.files.is_empty()));
    }

    #[test]
    fn failed_result_maps_to_failed_action() {
        let mut result = sample_applied(VerifyStatus::Ready);
        result.success = false;
        result.error = Some("hash mismatch".into());

        let event = result_to_event(&result, false);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(v["action"], "failed");
        assert_eq!(v["errorCode"], "apply_failed");
        assert_eq!(v["error"], "hash mismatch");
        // No cause was set and the verified file was ready.
        assert_eq!(v["cause"], "unclassified");
    }

    /// Telemetry names the failures no package result describes (no
    /// release variant matched, a Maven base refused as a whole) and the
    /// patches that failed the run by not being installed, each under its
    /// record's UUID and code.
    #[test]
    fn reported_patches_name_the_failures_with_no_result() {
        let uuids = HashMap::from([
            (
                "pkg:pypi/w@1.0?artifact_id=a".to_string(),
                "u-wheel".to_string(),
            ),
            ("pkg:maven/g/a@1.0".to_string(), "u-maven".to_string()),
            ("pkg:npm/gone@1.0.0".to_string(), "u-gone".to_string()),
        ]);
        let failures = [ApplyFailure {
            purl: "pkg:npm/gone@1.0.0".to_string(),
            code: "package_not_installed".to_string(),
            error: "No installed package matches this PURL".to_string(),
            cause: None,
        }];
        let unreported = [
            (
                "pkg:pypi/w@1.0?artifact_id=a".to_string(),
                ApplyFailureCause::NoMatchingVariant,
            ),
            (
                "pkg:maven/g/a@1.0".to_string(),
                ApplyFailureCause::Coded("gradle_ro_cache_shadows"),
            ),
        ];
        let reported = reported_patches(
            &[],
            &GemCaveats::default(),
            &failures,
            &unreported,
            &[],
            false,
            &uuids,
        );
        let named: Vec<(&str, &str, Option<&str>)> = reported
            .iter()
            .map(|p| (p.uuid.as_str(), p.outcome, p.code.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                ("u-wheel", "failed", Some("no_matching_variant")),
                ("u-maven", "failed", Some("gradle_ro_cache_shadows")),
                ("u-gone", "failed", Some("package_not_installed")),
            ]
        );
    }

    fn stale_patch_of(purl: &str) -> StalePatch {
        StalePatch {
            purl: purl.to_string(),
            version: "1.0.0".to_string(),
            others: vec!["2.0.0".to_string()],
            evidence: stale_patch::Evidence::Lockfile,
            still_patched: None,
        }
    }

    /// A run that succeeds still names the records no installed copy
    /// matched: a stale patch as `stale` under `patch_stale`, and the
    /// others (resolved by a lockfile, or not installed beside a patch
    /// that applied) as `skipped` / `package_not_installed`. Such a run
    /// has no failures to carry them.
    #[test]
    fn a_successful_run_reports_its_stale_and_absent_patches() {
        let uuids = HashMap::from([
            ("pkg:npm/minimist@1.2.2".to_string(), "u-live".to_string()),
            ("pkg:npm/moved@1.0.0".to_string(), "u-stale".to_string()),
            ("pkg:npm/optional@1.0.0".to_string(), "u-locked".to_string()),
            ("pkg:npm/absent@1.0.0".to_string(), "u-absent".to_string()),
        ]);
        let unmatched = [
            "pkg:npm/absent@1.0.0".to_string(),
            "pkg:npm/optional@1.0.0".to_string(),
        ];
        let absent = absent_events(
            &GlobalArgs::default(),
            &unmatched,
            &HashSet::from(["pkg:npm/optional@1.0.0".to_string()]),
            &[stale_patch_of("pkg:npm/moved@1.0.0")],
        );
        let reported = reported_patches(
            &[sample_applied(VerifyStatus::Ready)],
            &GemCaveats::default(),
            &[],
            &[],
            &absent,
            false,
            &uuids,
        );
        let named: Vec<(&str, &str, Option<&str>)> = reported
            .iter()
            .map(|p| (p.uuid.as_str(), p.outcome, p.code.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                ("u-live", "applied", None),
                ("u-absent", "skipped", Some("package_not_installed")),
                ("u-locked", "skipped", Some("package_not_installed")),
                ("u-stale", "stale", Some("patch_stale")),
            ]
        );

        // A run of nothing but a stale patch reports it, and no failure.
        let only_stale = absent_events(
            &GlobalArgs::default(),
            &[],
            &HashSet::new(),
            &[stale_patch_of("pkg:npm/moved@1.0.0")],
        );
        let reported = reported_patches(
            &[],
            &GemCaveats::default(),
            &[],
            &[],
            &only_stale,
            false,
            &uuids,
        );
        assert_eq!(reported.len(), 1);
        assert_eq!(
            (reported[0].outcome, reported[0].code.as_deref()),
            ("stale", Some("patch_stale"))
        );
    }

    /// A record that failed the run by not being installed is reported
    /// once, as the failure: its `skipped` event says less. A stale patch
    /// beside it is still `stale`, and never a failure.
    #[test]
    fn a_failed_run_keeps_the_failure_beside_a_stale_patch() {
        let uuids = HashMap::from([
            ("pkg:npm/gone@1.0.0".to_string(), "u-gone".to_string()),
            ("pkg:npm/moved@1.0.0".to_string(), "u-stale".to_string()),
        ]);
        let unmatched = ["pkg:npm/gone@1.0.0".to_string()];
        let failures =
            collect_apply_failures(&[], &GemCaveats::default(), &unmatched, &HashSet::new());
        assert_eq!(
            failures.len(),
            1,
            "a stale patch is no failure: {failures:?}"
        );
        let absent = absent_events(
            &GlobalArgs::default(),
            &unmatched,
            &HashSet::new(),
            &[stale_patch_of("pkg:npm/moved@1.0.0")],
        );
        let reported = reported_patches(
            &[],
            &GemCaveats::default(),
            &failures,
            &[],
            &absent,
            false,
            &uuids,
        );
        let named: Vec<(&str, &str, Option<&str>)> = reported
            .iter()
            .map(|p| (p.uuid.as_str(), p.outcome, p.code.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                ("u-gone", "failed", Some("package_not_installed")),
                ("u-stale", "stale", Some("patch_stale")),
            ]
        );
    }

    /// A copy no variant matches leaves its variants unmatched too: they
    /// are reported as not matching (the copy is installed), not as not
    /// installed; once each however many copies missed; and never a
    /// variant another copy applied.
    #[test]
    fn an_unmatched_variant_is_not_reported_as_not_installed() {
        let wheel = "pkg:pypi/w@1.0?artifact_id=a".to_string();
        let other = "pkg:pypi/w@1.0?artifact_id=b".to_string();
        let uuids = HashMap::from([
            (wheel.clone(), "u-a".to_string()),
            (other.clone(), "u-b".to_string()),
        ]);
        let failures = [ApplyFailure {
            purl: wheel.clone(),
            code: "package_not_installed".to_string(),
            error: "No installed package matches this PURL".to_string(),
            cause: None,
        }];
        let unreported = [
            (wheel.clone(), ApplyFailureCause::NoMatchingVariant),
            (other.clone(), ApplyFailureCause::NoMatchingVariant),
            (wheel.clone(), ApplyFailureCause::NoMatchingVariant),
        ];
        let mut applied_b = failed_result(&other, None);
        applied_b.success = true;
        let reported = reported_patches(
            &[applied_b],
            &GemCaveats::default(),
            &failures,
            &unreported,
            &[],
            false,
            &uuids,
        );
        let failed: Vec<(&str, Option<&str>)> = reported
            .iter()
            .filter(|p| p.outcome == "failed")
            .map(|p| (p.uuid.as_str(), p.code.as_deref()))
            .collect();
        assert_eq!(failed, [("u-a", Some("no_matching_variant"))]);

        // A refusal of the whole base fails the run though its writable
        // copies were patched: it is reported beside them.
        let refused = [(
            other.clone(),
            ApplyFailureCause::Coded("gradle_ro_cache_shadows"),
        )];
        let mut applied_b = failed_result(&other, None);
        applied_b.success = true;
        let reported = reported_patches(
            &[applied_b],
            &GemCaveats::default(),
            &[],
            &refused,
            &[],
            false,
            &uuids,
        );
        let failed: Vec<(&str, Option<&str>)> = reported
            .iter()
            .filter(|p| p.outcome == "failed")
            .map(|p| (p.uuid.as_str(), p.code.as_deref()))
            .collect();
        assert_eq!(failed, [("u-b", Some("gradle_ro_cache_shadows"))]);
    }

    /// A run stopped before patching anything reports that stage.
    #[test]
    fn run_failure_code_is_the_stage_that_stopped_the_run() {
        assert_eq!(run_failure_code(&[]), "apply_failed");
        let stage = RunWarning::new(SOURCES_DOWNLOAD_FAILED, "x");
        assert_eq!(run_failure_code(&[stage]), SOURCES_DOWNLOAD_FAILED);
    }

    #[test]
    fn all_already_patched_maps_to_skipped() {
        let result = sample_applied(VerifyStatus::AlreadyPatched);
        let event = result_to_event(&result, false);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(v["action"], "skipped");
        assert_eq!(v["errorCode"], "already_patched");
    }

    #[test]
    fn dry_run_maps_to_verified() {
        let result = sample_applied(VerifyStatus::Ready);
        let event = result_to_event(&result, true);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(v["action"], "verified");
        // Dry-run events list verified files but never an `appliedVia`
        // — nothing was actually written.
        assert_eq!(v["files"][0]["path"], "package/index.js");
        assert!(v["files"][0]
            .as_object()
            .unwrap()
            .get("appliedVia")
            .is_none());
    }

    #[test]
    fn successful_apply_maps_to_applied_with_files() {
        let result = sample_applied(VerifyStatus::Ready);
        let event = result_to_event(&result, false);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(v["action"], "applied");
        assert_eq!(v["purl"], "pkg:npm/minimist@1.2.2");
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["path"], "package/index.js");
        assert_eq!(files[0]["verified"], true);
        // `appliedVia` is camelCase + lowercase tag — contract value.
        assert_eq!(files[0]["appliedVia"], "blob");
    }

    #[test]
    fn applied_event_emits_one_file_entry_per_patched_file() {
        let mut applied_via = HashMap::new();
        applied_via.insert("package/a.js".to_string(), CoreAppliedVia::Blob);
        applied_via.insert("package/b.js".to_string(), CoreAppliedVia::Blob);
        applied_via.insert("package/c.js".to_string(), CoreAppliedVia::Blob);
        let result = ApplyResult {
            package_key: "pkg:npm/foo@1.0.0".to_string(),
            package_path: "/tmp/foo".to_string(),
            success: true,
            files_verified: Vec::new(),
            files_patched: vec![
                "package/a.js".to_string(),
                "package/b.js".to_string(),
                "package/c.js".to_string(),
            ],
            applied_via,
            error: None,
            sidecar: None,
            cause: None,
        };

        let event = result_to_event(&result, false);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 3);
        let by_path: std::collections::HashMap<String, &serde_json::Value> = files
            .iter()
            .map(|f| (f["path"].as_str().unwrap().to_string(), f))
            .collect();
        assert_eq!(by_path["package/a.js"]["appliedVia"], "blob");
        assert_eq!(by_path["package/b.js"]["appliedVia"], "blob");
        assert_eq!(by_path["package/c.js"]["appliedVia"], "blob");
    }

    /// Build a successful `ApplyResult` whose verified files carry the
    /// given statuses, with no patched files. Used to exercise the
    /// `already_patched` classification directly.
    fn sample_verified(statuses: &[VerifyStatus]) -> ApplyResult {
        let files_verified = statuses
            .iter()
            .enumerate()
            .map(|(i, status)| VerifyResult {
                file: format!("package/f{i}.js"),
                status: *status,
                message: None,
                current_hash: None,
                expected_hash: None,
                target_hash: None,
                permissions_only: false,
            })
            .collect();
        ApplyResult {
            package_key: "pkg:npm/foo@1.0.0".to_string(),
            package_path: "/tmp/foo".to_string(),
            success: true,
            files_verified,
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        }
    }

    #[test]
    fn all_files_already_patched_true_when_every_file_matches() {
        let result = sample_verified(&[VerifyStatus::AlreadyPatched, VerifyStatus::AlreadyPatched]);
        assert!(all_files_already_patched(&result));
    }

    #[test]
    fn all_files_already_patched_false_when_any_file_differs() {
        let result = sample_verified(&[VerifyStatus::AlreadyPatched, VerifyStatus::Ready]);
        assert!(!all_files_already_patched(&result));
    }

    /// Regression: `Iterator::all` over an empty slice is vacuously true.
    /// A result with no verified files must NOT be reported as
    /// "already patched" — the `!is_empty()` guard enforces this so the
    /// human summaries and the JSON envelope agree.
    #[test]
    fn all_files_already_patched_false_when_no_verified_files() {
        let mut result = sample_verified(&[]);
        assert!(result.files_verified.is_empty());
        assert!(!all_files_already_patched(&result));

        // A freshly-applied package (files patched, none left verified)
        // is likewise not a no-op.
        result.files_patched = vec!["package/a.js".to_string()];
        assert!(!all_files_already_patched(&result));
    }

    /// Regression: a non-installed release variant whose first patched
    /// file is `NotFound` (e.g. an sdist patching `setup.py` while only a
    /// wheel is on disk) must be treated as NOT installed and skipped —
    /// exactly like a `HashMismatch`, never reaching `apply_package_patch`
    /// as a spurious `Failed` event. This pins the apply-side decision to the same
    /// Ready/AlreadyPatched contract as `select_installed_variants`.
    #[test]
    fn variant_matches_only_when_first_file_ready_or_already_patched() {
        // Installed distribution: first file applies cleanly, or is
        // already at afterHash → this variant is the one on disk.
        assert!(variant_matches_installed(Some(&VerifyStatus::Ready)));
        assert!(variant_matches_installed(Some(
            &VerifyStatus::AlreadyPatched
        )));

        // Not the installed distribution → must be skipped. The NotFound
        // case is the specific regression this guards.
        assert!(!variant_matches_installed(Some(
            &VerifyStatus::HashMismatch
        )));
        assert!(!variant_matches_installed(Some(&VerifyStatus::NotFound)));

        // A variant with no files has nothing to disqualify it — match,
        // mirroring `select_installed_variants`.
        assert!(variant_matches_installed(None));
    }

    /// Regression (twin of core's `select_installed_variants` fix): the
    /// representative file that decides "is this variant the installed
    /// distribution?" must never be a NEW file (empty `beforeHash`) — a
    /// new file verifies `Ready` against ANY environment, so a
    /// `HashMap`-iteration-ordered pick let a variant describing a
    /// different, NOT-installed distribution randomly match and get
    /// attempted (nondeterministic spurious failures, or wrong-variant
    /// content overwrites under the explicitly approved mismatch policy). 64 rounds
    /// with fresh maps so the randomized per-instance iteration order is
    /// actually exercised.
    #[tokio::test]
    async fn representative_never_picks_new_file() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("mod.py"), b"installed wheel content\n")
            .await
            .unwrap();

        for round in 0..64 {
            let mut files: HashMap<String, PatchFileInfo> = HashMap::new();
            // NEW file (empty beforeHash): verifies Ready everywhere; must
            // never drive selection. Name varies per round so hash order
            // varies too.
            files.insert(
                format!("aaa_new_{round}.py"),
                PatchFileInfo {
                    before_hash: String::new(),
                    after_hash: "1".repeat(64),
                    mode: None,
                },
            );
            // Content-modifying file whose beforeHash does NOT match the
            // on-disk bytes: the discriminating evidence that this variant
            // is NOT the installed distribution.
            files.insert(
                "mod.py".to_string(),
                PatchFileInfo {
                    before_hash: "2".repeat(64),
                    after_hash: "3".repeat(64),
                    mode: None,
                },
            );

            let status = match representative_file(&files) {
                Some((name, info)) => Some(verify_file_patch(dir.path(), name, info).await.status),
                None => None,
            };
            assert!(
                !variant_matches_installed(status.as_ref()),
                "round {round}: non-installed variant matched — the representative \
                 pick selected the new file instead of the discriminating one"
            );
        }
    }

    /// A variant with no content-modifying files (only new files) has
    /// nothing to disqualify it: no representative, treated as a match —
    /// the same no-files contract as core's `select_installed_variants`.
    #[test]
    fn representative_none_when_only_new_files() {
        let mut files: HashMap<String, PatchFileInfo> = HashMap::new();
        files.insert(
            "new.py".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "1".repeat(64),
                mode: None,
            },
        );
        assert!(representative_file(&files).is_none());
        assert!(representative_file(&HashMap::new()).is_none());
    }

    /// Regression: a freshly-applied result with an empty `files_verified`
    /// must map to `Applied`, never `Skipped`/`already_patched`. This is
    /// the same classification the human-readable summary relies on via
    /// `all_files_already_patched`.
    #[test]
    fn applied_with_empty_verified_is_not_skipped() {
        let mut applied_via = HashMap::new();
        applied_via.insert("package/a.js".to_string(), CoreAppliedVia::Blob);
        let result = ApplyResult {
            package_key: "pkg:npm/foo@1.0.0".to_string(),
            package_path: "/tmp/foo".to_string(),
            success: true,
            files_verified: Vec::new(),
            files_patched: vec!["package/a.js".to_string()],
            applied_via,
            error: None,
            sidecar: None,
            cause: None,
        };
        let event = result_to_event(&result, false);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(v["action"], "applied");
    }

    // ── human output formatters ──────────────────────────────────────────

    fn copy_at(path: &str, status: VerifyStatus, patched: bool) -> ApplyResult {
        let mut r = sample_applied(status);
        r.package_key = "pkg:npm/nuxt@4.5.0".to_string();
        r.package_path = path.to_string();
        if !patched {
            r.files_patched.clear();
            r.applied_via.clear();
        }
        r
    }

    #[test]
    fn summary_line_singular_and_plural() {
        let one = ApplyTally {
            applied: 1,
            ..ApplyTally::default()
        };
        assert_eq!(
            format_summary_line(&one, 1, 0),
            "Summary: 1 of 1 targeted patch applied, 0 already patched, 0 not found on disk"
        );
        let mixed = ApplyTally {
            applied: 1,
            already: 2,
            ..ApplyTally::default()
        };
        assert_eq!(
            format_summary_line(&mixed, 4, 1),
            "Summary: 1 of 4 targeted patches applied, 2 already patched, 1 not found on disk"
        );
        assert_eq!(
            format_summary_line(&ApplyTally::default(), 0, 0),
            "Summary: 0 of 0 targeted patches applied, 0 already patched, 0 not found on disk"
        );
        let failed = ApplyTally {
            failed: 1,
            ..ApplyTally::default()
        };
        assert_eq!(
            format_summary_line(&failed, 1, 0),
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 failed, 0 not found on disk"
        );
        // The compact form names only the buckets a patch landed in.
        let all = ApplyTally {
            applied: 6,
            ..ApplyTally::default()
        };
        assert_eq!(format_compact_summary(&all, 6, 0), "Applied 6 patches.");
        assert_eq!(format_compact_summary(&one, 1, 0), "Applied 1 patch.");
        assert_eq!(
            format_compact_summary(&mixed, 4, 1),
            "Applied 1 of 4 patches: 2 already patched, 1 not found on disk."
        );
        assert_eq!(
            format_compact_summary(&failed, 1, 0),
            "Applied 0 of 1 patch: 1 failed."
        );
        // A patch written but not in effect never reads as applied, and
        // one with nothing to patch in this build is named too.
        let partial = ApplyTally {
            applied: 1,
            not_in_effect: 1,
            not_applicable: 1,
            ..ApplyTally::default()
        };
        assert_eq!(
            format_compact_summary(&partial, 3, 0),
            "Applied 1 of 3 patches: 1 not applicable, 1 not in effect."
        );
        // A stale patch has a bucket of its own, shown only when there is
        // one: it is never counted as not found on disk.
        let stale = ApplyTally {
            applied: 1,
            stale: 2,
            ..ApplyTally::default()
        };
        assert_eq!(
            format_summary_line(&stale, 3, 0),
            "Summary: 1 of 3 targeted patches applied, 0 already patched, 2 stale, 0 not found \
             on disk"
        );
        assert_eq!(
            format_compact_summary(&stale, 3, 0),
            "Applied 1 of 3 patches: 2 stale."
        );
    }

    #[test]
    fn tally_counts_each_manifest_purl_once_across_copies() {
        // Two physical copies of one purl, both patched: 1 applied, never
        // "2/1 targeted patches applied".
        let results = vec![
            copy_at("/p/node_modules/nuxt", VerifyStatus::Ready, true),
            copy_at(
                "/p/node_modules/vite/node_modules/nuxt",
                VerifyStatus::Ready,
                true,
            ),
        ];
        let t = tally_results(&results, &GemCaveats::default());
        assert_eq!(t.applied, 1);
        assert_eq!(t.already, 0);
        assert_eq!(t.failed, 0);
        assert!(format_summary_line(&t, 1, 0).starts_with("Summary: 1 of 1 targeted patch "));
    }

    #[test]
    fn tally_already_patched_failed_and_vendored() {
        let already = copy_at("/p/a", VerifyStatus::AlreadyPatched, false);
        let mut failed = sample_applied(VerifyStatus::Ready);
        failed.package_key = "pkg:npm/broken@1.0.0".into();
        failed.success = false;
        failed.files_patched.clear();
        let mut vendored = sample_applied(VerifyStatus::Ready);
        vendored.package_key = "pkg:npm/vend@1.0.0".into();
        vendored.package_path = VENDOR_OWNED_MARKER.into();
        let t = tally_results(&[already, failed, vendored], &GemCaveats::default());
        assert_eq!(
            t,
            ApplyTally {
                applied: 0,
                already: 1,
                can_patch: 0,
                failed: 1,
                vendored: 1,
                not_applicable: 0,
                not_in_effect: 0,
                unsupported: 0,
                superseded: 0,
                stale: 0,
            }
        );
        assert_eq!(
            format_summary_line(&t, 3, 0),
            "Summary: 0 of 3 targeted patches applied, 1 already patched, 1 vendored, 1 failed, \
             0 not found on disk"
        );
        assert_eq!(
            tally_results(&[], &GemCaveats::default()),
            ApplyTally::default()
        );
    }

    const GEM_PURL: &str = "pkg:gem/nokogiri@1.18.10?platform=ruby";

    /// A gem copy with nothing of the patch in its build (the JRuby build
    /// of a gem that takes no file of it).
    fn not_in_build() -> GemCaveats {
        GemCaveats {
            not_in_build: vec![LeftCopy {
                purl: GEM_PURL.to_string(),
                detail: "not part of it".to_string(),
            }],
            ..GemCaveats::default()
        }
    }

    /// The result of a gem copy whose patch is incomplete, and the caveat
    /// that says so: the result itself is a successful write.
    fn incomplete(written: bool) -> (ApplyResult, GemCaveats) {
        let mut result = copy_at(
            "/p/vendor/bundle/ruby/3.4.0/gems/nokogiri-1.18.10",
            if written {
                VerifyStatus::Ready
            } else {
                VerifyStatus::AlreadyPatched
            },
            written,
        );
        result.package_key = GEM_PURL.to_string();
        let caveats = GemCaveats {
            incomplete: vec![IncompleteCopy {
                purl: GEM_PURL.to_string(),
                path: result.package_path.clone(),
                code: gem_ext::NOT_REBUILT_REASON,
                detail: "the patch's files were written, but not built".to_string(),
            }],
            ..GemCaveats::default()
        };
        (result, caveats)
    }

    /// A copy with nothing of the patch in its build is a `skipped` event
    /// with its reason: never an `applied` (or `verified`) event with no
    /// files.
    #[test]
    fn a_copy_with_nothing_of_the_patch_is_a_skip_with_its_reason() {
        let caveats = not_in_build();
        let v = serde_json::to_value(caveats.not_in_build[0].event()).unwrap();
        assert_eq!(v["action"], "skipped");
        assert_eq!(v["errorCode"], "not_in_platform_build");
        assert_eq!(v["reason"], "not part of it");
        assert_eq!(v["purl"], GEM_PURL);
        // For a nested caller it is a skip of the patch as well.
        let (applied, skipped) = collect_apply_outcomes(&[], &caveats, &[], Vec::new(), false);
        assert!(applied.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(
            skipped[0].error_code.as_deref(),
            Some("not_in_platform_build")
        );
        assert!(collect_apply_failures(&[], &caveats, &[], &HashSet::new()).is_empty());
    }

    /// An incomplete patch is a `failed` event under its own code, wet or
    /// dry, that lists the files this run wrote: never a clean `applied`.
    /// Any other result keeps the event it had.
    #[test]
    fn an_incomplete_patch_is_a_failed_event_that_lists_what_was_written() {
        for dry_run in [false, true] {
            let (result, caveats) = incomplete(true);
            let v = serde_json::to_value(caveats.event_of(&result, dry_run)).unwrap();
            assert_eq!(v["action"], "failed", "dry_run={dry_run}");
            assert_eq!(v["errorCode"], "native_extension_not_rebuilt");
            assert_eq!(v["error"], "the patch's files were written, but not built");
            assert_eq!(v["purl"], GEM_PURL);
            assert_eq!(v["files"][0]["path"], "package/index.js");
            assert_eq!(v["files"].as_array().map(Vec::len), Some(1));
            // The same result without the caveat is the write it is.
            let plain = GemCaveats::default().event_of(&result, false);
            assert_eq!(serde_json::to_value(plain).unwrap()["action"], "applied");
            // Another copy of the package is not this copy.
            let mut other = result.clone();
            other.package_path = "/elsewhere/gems/nokogiri-1.18.10".to_string();
            let event = serde_json::to_value(caveats.event_of(&other, false)).unwrap();
            assert_eq!(event["action"], "applied");
        }
        // A second run finds the files written: still incomplete, and it
        // wrote nothing itself.
        let (result, caveats) = incomplete(false);
        let v = serde_json::to_value(caveats.event_of(&result, false)).unwrap();
        assert_eq!(v["action"], "failed");
        assert_eq!(v["errorCode"], "native_extension_not_rebuilt");
        assert!(v
            .get("files")
            .is_none_or(|f| f.as_array().is_some_and(Vec::is_empty)));
    }

    /// For a nested caller (`get`, `scan --mode agent`) an incomplete
    /// patch is a failure of the patch with its code and words, and never
    /// one of the packages the apply patched.
    #[test]
    fn an_incomplete_patch_is_a_failure_of_the_nested_apply() {
        let (result, caveats) = incomplete(true);
        let results = [result];
        let failures = collect_apply_failures(&results, &caveats, &[], &HashSet::new());
        assert_eq!(
            failures,
            vec![ApplyFailure {
                purl: GEM_PURL.to_string(),
                code: "native_extension_not_rebuilt".to_string(),
                error: "the patch's files were written, but not built".to_string(),
                cause: None,
            }]
        );
        let (applied, skipped) = collect_apply_outcomes(&results, &caveats, &[], Vec::new(), false);
        assert!(applied.is_empty(), "{applied:?}");
        assert!(skipped.is_empty());
        // Without the caveat the same result is a patched package.
        let (applied, _) =
            collect_apply_outcomes(&results, &GemCaveats::default(), &[], Vec::new(), false);
        assert_eq!(applied, [GEM_PURL]);
    }

    /// The human path prints an incomplete patch once, as its `Error:`
    /// line: the coded warning that says the same is for the envelope, and
    /// the package is not listed among the patched ones.
    #[test]
    fn an_incomplete_patch_is_printed_once_and_not_listed_as_patched() {
        let (result, caveats) = incomplete(true);
        let detail = &caveats.incomplete[0].detail;
        assert_eq!(
            format_patch_incomplete(GEM_PURL, detail),
            format!("Error: Patch of {GEM_PURL} is incomplete: {detail}")
        );
        let restated = RunWarning::new(
            "native_extension_not_rebuilt",
            format!("{GEM_PURL}: {detail}"),
        );
        assert!(caveats.restated_by(&restated));
        for other in [
            RunWarning::new("native_extension_not_rebuilt", "another package: x"),
            RunWarning::new("native_extension_rebuilt", format!("{GEM_PURL}: {detail}")),
        ] {
            assert!(!caveats.restated_by(&other), "{}", other.detail);
        }
        assert!(!GemCaveats::default().restated_by(&restated));
        assert!(format_results_block(
            std::slice::from_ref(&result),
            &caveats,
            false,
            Path::new("/p")
        )
        .is_empty());
        assert!(
            !format_results_block(&[result], &GemCaveats::default(), false, Path::new("/p"))
                .is_empty()
        );
    }

    /// The summary accounts for both under their own headings: "not
    /// applicable" when the code is not in the build (nothing left to do),
    /// "not in effect" when the patch is incomplete. An incomplete patch
    /// is never counted as applied or already patched, whatever its result
    /// wrote.
    #[test]
    fn tally_tells_nothing_to_do_from_not_in_effect() {
        let t = tally_results(&[], &not_in_build());
        assert_eq!(
            t,
            ApplyTally {
                not_applicable: 1,
                ..ApplyTally::default()
            }
        );
        assert_eq!(
            format_summary_line(&t, 1, 0),
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not applicable, \
             0 not found on disk"
        );
        assert_eq!(
            format_dry_run_summary(&t, 0),
            vec![
                "Patch verification complete:",
                "  0 packages can be patched",
                "  1 package not applicable",
            ]
        );

        for written in [true, false] {
            let (result, caveats) = incomplete(written);
            let t = tally_results(std::slice::from_ref(&result), &caveats);
            assert_eq!(
                t,
                ApplyTally {
                    not_in_effect: 1,
                    ..ApplyTally::default()
                },
                "written={written}"
            );
            assert_eq!(
                format_summary_line(&t, 1, 0),
                "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not in effect, \
                 0 not found on disk"
            );
            assert_eq!(
                format_dry_run_summary(&t, 0),
                vec![
                    "Patch verification complete:",
                    "  0 packages can be patched",
                    "  1 package would not take effect",
                ]
            );
            // Without the caveat the same result counts as what it wrote.
            let plain = tally_results(&[result], &GemCaveats::default());
            assert_eq!(
                (plain.applied, plain.already),
                (usize::from(written), usize::from(!written))
            );
        }

        // A copy with nothing of the patch beside an incomplete one: the
        // package is not done. Beside a patched one: it is applied.
        let (result, mut caveats) = incomplete(true);
        caveats.not_in_build = not_in_build().not_in_build;
        let t = tally_results(std::slice::from_ref(&result), &caveats);
        assert_eq!((t.not_applicable, t.not_in_effect), (0, 1));
        let t = tally_results(&[result], &not_in_build());
        assert_eq!((t.applied, t.not_applicable, t.not_in_effect), (1, 0, 0));
    }

    /// A package with an incomplete patch on one copy is not in effect,
    /// once, whatever its other copies say: a copy that applied cleanly
    /// does not make it applied in the summary, list it under the patched
    /// packages, or hand it to a nested caller as applied. Each copy keeps
    /// its own event.
    #[test]
    fn a_package_with_an_incomplete_copy_is_never_applied() {
        let (incomplete_copy, caveats) = incomplete(true);
        let mut fine = copy_at(
            "/p/vendor/bundle/ruby/3.4.0/gems/nokogiri-1.18.10-arm64-darwin",
            VerifyStatus::Ready,
            true,
        );
        fine.package_key = GEM_PURL.to_string();
        for results in [
            vec![fine.clone(), incomplete_copy.clone()],
            vec![incomplete_copy.clone(), fine.clone()],
        ] {
            let t = tally_results(&results, &caveats);
            assert_eq!(
                t,
                ApplyTally {
                    not_in_effect: 1,
                    ..ApplyTally::default()
                }
            );
            assert_eq!(
                format_summary_line(&t, 1, 0),
                "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 not in effect, \
                 0 not found on disk"
            );
            assert!(format_results_block(&results, &caveats, false, Path::new("/p")).is_empty());
            let (applied, skipped) =
                collect_apply_outcomes(&results, &caveats, &[], Vec::new(), false);
            assert!(applied.is_empty(), "{applied:?}");
            assert!(skipped.is_empty());
            let failures = collect_apply_failures(&results, &caveats, &[], &HashSet::new());
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].code, "native_extension_not_rebuilt");
        }
        // The copies' own events stay what each copy is.
        let event = |result: &ApplyResult| {
            serde_json::to_value(caveats.event_of(result, false)).unwrap()["action"].clone()
        };
        assert_eq!(event(&fine), "applied");
        assert_eq!(event(&incomplete_copy), "failed");
        // Another package is not touched by it.
        let other = copy_at("/p/node_modules/nuxt", VerifyStatus::Ready, true);
        let t = tally_results(&[other.clone(), incomplete_copy], &caveats);
        assert_eq!((t.applied, t.not_in_effect), (1, 1));
        assert!(!format_results_block(&[other], &caveats, false, Path::new("/p")).is_empty());
    }

    /// A record a lockfile-wired hosted patch superseded has its own
    /// bucket in every summary and one `skipped` event per record and
    /// copy; beside an applied copy of the same record it counts as
    /// applied.
    #[test]
    fn a_superseded_record_has_its_own_bucket_and_event() {
        let purl = "pkg:npm/left-pad@1.3.0";
        let record = |path: &str| SupersededRecord {
            purl: purl.to_string(),
            wired: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            path: path.to_string(),
        };
        let caveats = GemCaveats {
            superseded: vec![
                record("node_modules/left-pad"),
                record("node_modules/left-pad"),
            ],
            ..GemCaveats::default()
        };

        let t = tally_results(&[], &caveats);
        assert_eq!(
            t,
            ApplyTally {
                superseded: 1,
                ..ApplyTally::default()
            }
        );
        assert_eq!(
            format_summary_line(&t, 1, 0),
            "Summary: 0 of 1 targeted patch applied, 0 already patched, 1 superseded, 0 not \
             found on disk"
        );
        assert_eq!(
            format_compact_summary(&t, 1, 0),
            "Applied 0 of 1 patch: 1 superseded."
        );
        assert_eq!(
            format_dry_run_summary(&t, 0),
            [
                "Patch verification complete:",
                "  0 packages can be patched",
                "  1 patch superseded",
            ]
        );
        assert_eq!(
            format_check_in_sync(2, 0, 0, 0, 1, 0),
            "Patches are in sync (2 patches checked; 1 patch superseded, skipped)."
        );
        assert_eq!(
            format_check_in_sync(0, 0, 0, 0, 2, 0),
            "Patches are in sync (0 patches checked; 2 patches superseded, skipped)."
        );

        let (applied, skipped) = collect_apply_outcomes(&[], &caveats, &[], Vec::new(), false);
        assert!(applied.is_empty());
        assert_eq!(skipped.len(), 1, "one event per record and copy");
        assert_eq!(
            skipped[0].error_code.as_deref(),
            Some(superseded_record::PATCH_SUPERSEDED)
        );

        // Another copy of the record was patched: the package is applied.
        let patched = ApplyResult {
            package_key: purl.to_string(),
            package_path: "packages/a/node_modules/left-pad".to_string(),
            success: true,
            files_verified: Vec::new(),
            files_patched: vec!["package/index.js".to_string()],
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        };
        let t = tally_results(&[patched], &caveats);
        assert_eq!((t.applied, t.superseded), (1, 0));
    }

    /// A copy skipped as not supported yet (a compiled conda build) counts
    /// for its package once, under its own heading, and only when no other
    /// copy of the package has a result. It is a `skipped` event with the
    /// rule's code, and one warning per copy however many records the
    /// release has.
    #[test]
    fn a_copy_skipped_as_not_supported_has_its_own_bucket_event_and_warning() {
        let code = socket_patch_core::patch::conda_copy::REFUSAL_CODE;
        let detail = format!("{code}: conda built the copy in /env with compiled code");
        let pure = "pkg:pypi/pillow@12.3.0?artifact_id=py3-none-any-whl";
        let platform = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
        let skipped = |purl: &str| UnsupportedCopy {
            purl: purl.to_string(),
            detail: detail.clone(),
        };
        let caveats = GemCaveats {
            unsupported: vec![skipped(pure), skipped(platform)],
            ..GemCaveats::default()
        };

        let t = tally_results(&[], &caveats);
        assert_eq!(
            t,
            ApplyTally {
                unsupported: 2,
                ..ApplyTally::default()
            }
        );
        assert_eq!(
            format_summary_line(&t, 2, 0),
            "Summary: 0 of 2 targeted patches applied, 0 already patched, 2 not supported, \
             0 not found on disk"
        );
        assert_eq!(
            format_compact_summary(&t, 2, 0),
            "Applied 0 of 2 patches: 2 not supported."
        );

        // Another copy of the package (a venv's) that took the patch says
        // more than the skip.
        let applied = ApplyResult {
            package_key: platform.to_string(),
            package_path: "/venv/site-packages".to_string(),
            success: true,
            files_verified: Vec::new(),
            files_patched: vec!["PIL/TarIO.py".to_string()],
            applied_via: HashMap::new(),
            error: None,
            sidecar: None,
            cause: None,
        };
        let t = tally_results(std::slice::from_ref(&applied), &caveats);
        assert_eq!((t.applied, t.unsupported), (1, 1));

        // The outcomes a nested caller (`scan`, `get`) reads keep each
        // skipped copy's event, beside the applied copy of the same
        // record and once per copy.
        let mut two_envs = GemCaveats {
            unsupported: vec![skipped(platform), skipped(platform)],
            ..GemCaveats::default()
        };
        two_envs.unsupported[1].detail = format!("{code}: conda built the copy in /other-env");
        let (applied_keys, skips) = collect_apply_outcomes(
            std::slice::from_ref(&applied),
            &two_envs,
            &[],
            Vec::new(),
            false,
        );
        assert_eq!(applied_keys, [platform]);
        assert_eq!(skips.len(), 2, "{skips:?}");
        assert!(skips
            .iter()
            .all(|skip| skip.error_code.as_deref() == Some(code)
                && skip.purl.as_deref() == Some(platform)));

        let event = serde_json::to_value(caveats.unsupported[0].event()).unwrap();
        assert_eq!(event["action"], "skipped");
        assert_eq!(event["errorCode"], code);
        assert_eq!(
            caveats.unsupported[0].warning(),
            caveats.unsupported[1].warning()
        );
        assert!(caveats.unsupported[0]
            .warning()
            .starts_with(&format!("pkg:pypi/pillow@12.3.0: {code}: ")));

        // `apply --check` names it apart from a package that is not
        // installed.
        assert_eq!(
            format_check_in_sync(1, 1, 0, 2, 0, 0),
            "Patches are in sync (1 patch checked; 1 patch not installed, skipped; \
             2 patches not supported, skipped)."
        );
        assert_eq!(
            format_check_in_sync(0, 0, 0, 1, 0, 0),
            "Patches are in sync (0 patches checked; 1 patch not supported, skipped)."
        );
    }

    #[test]
    fn dry_run_summary_lists_every_nonzero_bucket() {
        let t = ApplyTally {
            can_patch: 1,
            already: 2,
            failed: 1,
            applied: 0,
            vendored: 0,
            not_applicable: 1,
            not_in_effect: 2,
            unsupported: 1,
            superseded: 0,
            stale: 2,
        };
        assert_eq!(
            format_dry_run_summary(&t, 3),
            vec![
                "Patch verification complete:",
                "  1 package can be patched",
                "  2 packages already patched",
                "  1 package not applicable",
                "  2 packages would not take effect",
                "  1 package not supported",
                "  1 package cannot be patched",
                "  2 patches stale",
                "  3 packages not found on disk",
            ]
        );
        // Zero buckets other than "can be patched" are omitted.
        assert_eq!(
            format_dry_run_summary(&ApplyTally::default(), 0),
            vec![
                "Patch verification complete:",
                "  0 packages can be patched"
            ]
        );
    }

    #[test]
    fn results_block_omits_header_when_nothing_to_list() {
        let mut failed = sample_applied(VerifyStatus::Ready);
        failed.success = false;
        failed.files_patched.clear();
        assert!(
            format_results_block(&[failed], &GemCaveats::default(), false, Path::new("/p"))
                .is_empty()
        );
        assert!(
            format_results_block(&[], &GemCaveats::default(), false, Path::new("/p")).is_empty()
        );
        // Dry runs report through the verification block instead.
        let ok = sample_applied(VerifyStatus::Ready);
        assert!(
            format_results_block(&[ok], &GemCaveats::default(), true, Path::new("/p")).is_empty()
        );
    }

    #[test]
    fn results_block_single_copy_has_no_path() {
        let ok = sample_applied(VerifyStatus::Ready);
        let already = {
            let mut r = sample_applied(VerifyStatus::AlreadyPatched);
            r.package_key = "pkg:npm/other@2.0.0".into();
            r.files_patched.clear();
            r.applied_via.clear();
            r
        };
        assert_eq!(
            format_results_block(
                &[ok, already],
                &GemCaveats::default(),
                false,
                Path::new("/tmp")
            ),
            vec![
                "",
                "Patched packages:",
                "  pkg:npm/minimist@1.2.2 (via blob)",
                "  pkg:npm/other@2.0.0 (already patched)",
            ]
        );
    }

    #[test]
    fn results_block_names_each_copy_of_a_duplicated_purl() {
        let results = vec![
            copy_at("/p/node_modules/nuxt", VerifyStatus::Ready, true),
            copy_at(
                "/p/node_modules/vite/node_modules/nuxt",
                VerifyStatus::Ready,
                true,
            ),
        ];
        assert_eq!(
            format_results_block(&results, &GemCaveats::default(), false, Path::new("/p")),
            vec![
                "",
                "Patched packages:",
                "  pkg:npm/nuxt@4.5.0 (node_modules/nuxt, via blob)",
                "  pkg:npm/nuxt@4.5.0 (node_modules/vite/node_modules/nuxt, via blob)",
            ]
        );
    }

    #[test]
    fn patched_line_shapes() {
        assert_eq!(
            format_patched_line("pkg:npm/a@1", None, "via blob"),
            "  pkg:npm/a@1 (via blob)"
        );
        assert_eq!(
            format_patched_line("pkg:npm/a@1", Some("node_modules/a"), "already patched"),
            "  pkg:npm/a@1 (node_modules/a, already patched)"
        );
    }

    #[test]
    fn mismatch_messages_follow_dry_run_tense() {
        assert_eq!(
            format_mismatch_warning("pkg:npm/nuxt@4.5.0", "dist/index.mjs", false),
            "Warning: pkg:npm/nuxt@4.5.0 dist/index.mjs did \
             not match the patch's expected original content; applied the full verified \
             patched content instead (pass --strict to fail on mismatches)"
        );
        assert!(format_mismatch_warning("p", "f", true)
            .contains("; would apply the full verified patched content instead"));
        assert_eq!(
            mismatch_event_detail("f.js", false),
            "f.js did not match the patch's expected original content; the full verified \
             patched content was applied"
        );
        assert!(mismatch_event_detail("f.js", true).ends_with("content would be applied"));
    }

    #[test]
    fn check_in_sync_line() {
        assert_eq!(
            format_check_in_sync(0, 0, 0, 0, 0, 0),
            "No patches to check."
        );
        assert_eq!(
            format_check_in_sync(1, 0, 0, 0, 0, 0),
            "Patches are in sync (1 patch checked)."
        );
        assert_eq!(
            format_check_in_sync(3, 0, 0, 0, 0, 0),
            "Patches are in sync (3 patches checked)."
        );
        // A check that skipped uninstalled packages says so, never a bare
        // vacuous "in sync".
        assert_eq!(
            format_check_in_sync(0, 2, 0, 0, 0, 0),
            "Patches are in sync (0 patches checked; 2 patches not installed, skipped)."
        );
        // A stale patch is counted as stale, never as not installed, and a
        // check of nothing else still says what it skipped.
        assert_eq!(
            format_check_in_sync(0, 0, 1, 0, 0, 0),
            "Patches are in sync (0 patches checked; 1 patch stale, skipped)."
        );
        assert_eq!(
            format_check_in_sync(2, 1, 2, 0, 0, 0),
            "Patches are in sync (2 patches checked; 1 patch not installed, skipped; 2 patches \
             stale, skipped)."
        );
        // Records of an unsupported ecosystem were not checked: "in sync"
        // is claimed only for the ones that were.
        assert_eq!(
            format_check_in_sync(0, 0, 0, 0, 0, 3),
            "No patches checked: 3 patches not checked (unsupported ecosystem)."
        );
        assert_eq!(
            format_check_in_sync(1, 0, 0, 0, 0, 1),
            "1 checked patch is in sync; 1 patch not checked (unsupported ecosystem)."
        );
        assert_eq!(
            format_check_in_sync(2, 1, 0, 0, 0, 2),
            "2 checked patches are in sync; 1 patch not installed, skipped; 2 patches not \
             checked (unsupported ecosystem)."
        );
    }

    /// #1219: the drift report's remedy keeps the check's scope, so running
    /// it verbatim heals the tree that was checked.
    #[test]
    fn check_remedy_repeats_the_check_scope() {
        let remedy = |common: GlobalArgs| check_remedy(&common, false);
        assert_eq!(
            remedy(GlobalArgs::default()),
            "Run `socket-patch apply` to regenerate them."
        );
        assert_eq!(
            remedy(GlobalArgs {
                cwd: PathBuf::from("app"),
                ..GlobalArgs::default()
            }),
            "Run `socket-patch apply --cwd app` to regenerate them."
        );
        assert_eq!(
            remedy(GlobalArgs {
                global: true,
                ..GlobalArgs::default()
            }),
            "Run `socket-patch apply -g` to regenerate them."
        );
        let quoted = if cfg!(windows) {
            "\"/opt/my site\""
        } else {
            "'/opt/my site'"
        };
        assert_eq!(
            remedy(GlobalArgs {
                global: true,
                global_prefix: Some(PathBuf::from("/opt/my site")),
                ..GlobalArgs::default()
            }),
            format!("Run `socket-patch apply --global-prefix {quoted}` to regenerate them.")
        );
        assert_eq!(
            remedy(GlobalArgs {
                cwd: PathBuf::from("svc"),
                manifest_path: "../shared/manifest.json".to_string(),
                ecosystems: Some(vec!["npm".to_string(), "pypi".to_string()]),
                ..GlobalArgs::default()
            }),
            "Run `socket-patch apply --cwd svc --manifest-path ../shared/manifest.json \
             --ecosystems npm,pypi` to regenerate them."
        );
        // A user-patched drift: the command itself carries the consent, so
        // running it verbatim clears the drift a plain `apply` would skip.
        assert_eq!(
            check_remedy(
                &GlobalArgs {
                    cwd: PathBuf::from("app"),
                    ..GlobalArgs::default()
                },
                true
            ),
            "After reviewing how the project patches above interact with Socket's, \
             run `socket-patch apply --cwd app --allow-patch-conflicts` to regenerate them."
        );
    }

    #[test]
    fn failure_and_none_installed_errors() {
        assert_eq!(
            format_patch_failure("pkg:npm/a@1", "File not found"),
            "Error: Failed to patch pkg:npm/a@1: File not found"
        );
        assert_eq!(
            format_none_installed_error(&["pkg:npm/a@1".to_string()]),
            vec![
                "Error: The targeted manifest patch matched no installed package:",
                "  - pkg:npm/a@1",
                "Check that the packages are installed and --cwd points to the right directory.",
            ]
        );
        let two = format_none_installed_error(&["pkg:npm/a@1".into(), "pkg:npm/b@2".into()]);
        assert_eq!(
            two[0],
            "Error: None of the 2 targeted manifest patches matched an installed package:"
        );
        assert_eq!(two.len(), 4);
        assert_eq!(
            format_none_installed_error(&[])[0],
            "Error: None of the targeted manifest patches matched an installed package."
        );
    }

    #[test]
    fn stage_failure_warning_names_the_cause() {
        let off = stage_failure_warning(true);
        assert_eq!(off.code, "offline_missing_sources");
        assert!(off.detail.contains("--offline"), "{}", off.detail);
        assert!(is_stage_failure_code(&off.code));
        let dl = stage_failure_warning(false);
        assert_eq!(dl.code, "sources_download_failed");
        assert!(is_stage_failure_code(&dl.code));
        assert!(!is_stage_failure_code("gem_config_path_ignored"));
    }

    /// A FIFO squatting a patched leaf in a Gradle hash dir must not wedge
    /// `unexpected_gradle_bytes`: a bare `tokio::fs::read` open(2)s it with
    /// `O_RDONLY` and waits for a writer forever. The FIFO-safe reader
    /// rejects it, so the leaf is skipped and the check returns promptly.
    #[cfg(unix)]
    #[tokio::test]
    async fn unexpected_gradle_bytes_skips_fifo_instead_of_wedging() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp
            .path()
            .join("caches/modules-2/files-2.1/org.example/lib/1.0")
            .join("a".repeat(40));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(maven_sidecars::is_gradle_hash_dir(&dir));
        let leaf = "lib-1.0.jar";
        let c = std::ffi::CString::new(dir.join(leaf).to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let mut files = HashMap::new();
        files.insert(
            leaf.to_string(),
            PatchFileInfo {
                before_hash: "1".repeat(64),
                after_hash: "2".repeat(64),
                mode: None,
            },
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            unexpected_gradle_bytes(&dir, &files),
        )
        .await;
        if result.is_err() {
            // Unblock a reader stuck in open(2) so the runtime can exit.
            // O_NONBLOCK: with no reader waiting, a blocking write-open would
            // itself wedge the suite instead of failing it.
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(dir.join(leaf));
            panic!("unexpected_gradle_bytes must not wedge on a FIFO leaf");
        }
        assert_eq!(result.unwrap(), None);
    }

    // --- collect_apply_failures (#424) -------------------------------------

    fn failed_result(purl: &str, error: Option<&str>) -> ApplyResult {
        ApplyResult {
            package_key: purl.to_string(),
            package_path: "/tmp/node_modules/x".to_string(),
            success: false,
            files_verified: Vec::new(),
            files_patched: Vec::new(),
            applied_via: HashMap::new(),
            error: error.map(str::to_string),
            sidecar: None,
            cause: None,
        }
    }

    #[test]
    fn collect_apply_failures_reports_each_failed_package_once() {
        let results = vec![
            failed_result("pkg:npm/a@1.0.0", Some("Permission denied (os error 13)")),
            failed_result("pkg:npm/a@1.0.0", Some("second copy")),
            failed_result("pkg:npm/b@1.0.0", None),
            sample_applied(VerifyStatus::Ready),
        ];
        let failures =
            collect_apply_failures(&results, &GemCaveats::default(), &[], &HashSet::new());
        assert_eq!(
            failures,
            vec![
                ApplyFailure {
                    purl: "pkg:npm/a@1.0.0".to_string(),
                    code: "apply_failed".to_string(),
                    error: "Permission denied (os error 13)".to_string(),
                    cause: Some("unclassified"),
                },
                ApplyFailure {
                    purl: "pkg:npm/b@1.0.0".to_string(),
                    code: "apply_failed".to_string(),
                    error: "unknown error".to_string(),
                    cause: Some("unclassified"),
                },
            ]
        );
    }

    #[test]
    fn collect_apply_failures_names_unresolved_purls_only_when_nothing_else_failed() {
        let unmatched = vec![
            "pkg:npm/gone@1.0.0".to_string(),
            "pkg:npm/opt@1.0.0".to_string(),
        ];
        let lockfile_only = HashSet::from(["pkg:npm/opt@1.0.0".to_string()]);
        let failures =
            collect_apply_failures(&[], &GemCaveats::default(), &unmatched, &lockfile_only);
        assert_eq!(
            failures,
            vec![ApplyFailure {
                purl: "pkg:npm/gone@1.0.0".to_string(),
                code: "package_not_installed".to_string(),
                error: "No installed package matches this PURL".to_string(),
                cause: None,
            }],
            "a lockfile-resolved purl never fails the run (#403)"
        );
        // Beside a real failure, an uninstalled patch is only a warning.
        let results = vec![failed_result("pkg:npm/a@1.0.0", Some("boom"))];
        let failures =
            collect_apply_failures(&results, &GemCaveats::default(), &unmatched, &lockfile_only);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].purl, "pkg:npm/a@1.0.0");
    }
}
