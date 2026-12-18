//! `socket-patch vex` — generate an OpenVEX 0.2.0 document.
//!
//! Gathers every patch the project can prove — the local manifest, the
//! `.socket/vendor` ledgers, and (manifest-less VEX) the hosted / vendored
//! patch references its lockfiles wire (see [`crate::commands::vex_sources`]
//! for the merge, record-resolution and wiring-liveness rules) — optionally
//! verifies each patch's on-disk state, and emits a VEX document describing
//! the vulnerabilities that have been mitigated. Designed to be piped into
//! vexctl, Grype, Trivy, and the like.
//!
//! Output channels:
//! * Default (`--output` unset, `--json` unset): VEX JSON to stdout,
//!   human-readable status to stderr.
//! * `--output <path>` (no `--json`): VEX JSON to file, one-line
//!   summary to stdout.
//! * `--json` (requires `--output`): VEX JSON to file, envelope JSON
//!   to stdout. This is the CI integration shape.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use clap::Args;
use socket_patch_core::api::client::ApiClient;
use socket_patch_core::bazel::built::{unbuilt, Patched, Unbuilt};
use socket_patch_core::manifest::schema::PatchManifest;
use socket_patch_core::telemetry::{track_vex_failed, track_vex_generated, TelemetryAuth};
use socket_patch_core::vex::verify::{npm_manifest_after_hash, DEPENDENCY_NOT_INSTALLED};
use socket_patch_core::vex::{
    build_document_with, detect_product, Attested, BuildOptions, Document, FailedPatch, Status,
    VendorContext, VerifyOutcome, NOT_VERIFIED_SUFFIX,
};

use crate::args::{apply_env_toggles, parse_bool_flag, GlobalArgs};
use crate::commands::vex_grype;
use crate::commands::vex_sources::{
    self, Plan, RunApiClient, Sources, GO_WORKSPACE_OVERRIDE, RECORD_MISMATCH, RECORD_UNAVAILABLE,
    REDIRECT_UNWIRED, VENDOR_UNWIRED, WIRING_CONFLICT,
};
use crate::ecosystem_dispatch::{find_manifest_package_copies_judged, JvmScope};
use crate::json_envelope::{Command, Envelope, EnvelopeError, PatchAction, PatchEvent, RunWarning};
use crate::ui::plural;

#[derive(Args)]
pub struct VexArgs {
    #[command(flatten)]
    pub common: GlobalArgs,

    /// Write the VEX document to this path instead of stdout (`-` means
    /// stdout). A relative path resolves against the current directory, not
    /// `--cwd`.
    #[arg(long = "output", short = 'O', env = "SOCKET_VEX_OUTPUT")]
    pub output: Option<PathBuf>,

    /// Override the auto-detected top-level product PURL/identifier
    ///
    /// Auto-detection tries, in order:
    ///   1. the git `origin` remote: pkg:github/<owner>/<repo> for github.com
    ///      (likewise gitlab.com and bitbucket.org), the raw URL otherwise.
    ///      The nearest checkout counts (a submodule or worktree names
    ///      itself); a repository at the home directory only when run there
    ///   2. package.json:   pkg:npm/<name>@<version>
    ///   3. pyproject.toml: pkg:pypi/<name>@<version>
    ///   4. Cargo.toml:     pkg:cargo/<name>@<version>
    ///   5. go.mod:         pkg:golang/<module>
    ///   6. composer.json:  pkg:composer/<vendor>/<name>[@<version>]
    ///   7. pom.xml:        pkg:maven/<groupId>/<artifactId>[@<version>]
    ///   8. *.csproj:       pkg:nuget/<id>[@<version>] (a single one at the root)
    ///   9. *.gemspec:      pkg:gem/<name>[@<version>] (a single one at the root)
    // `verbatim_doc_comment`: clap otherwise joins the numbered list into
    // one run-on line.
    #[arg(long = "product", env = "SOCKET_VEX_PRODUCT", verbatim_doc_comment)]
    pub product: Option<String>,

    /// Skip the on-disk file-hash check and trust the patch records.
    /// By default every patch is verified before being emitted; this flag
    /// flips that off — useful when generating a VEX doc on a build machine
    /// that doesn't have the patched files laid out yet. The wiring checks
    /// still apply: a hosted or vendored ledger record the lockfile no
    /// longer wires, or a lockfile reference whose record is unavailable or
    /// names another package, is omitted either way. A statement emitted
    /// this way says so (its impact statement ends with "; not verified on
    /// disk"), and the run warns how many there are.
    //
    // `value_parser = parse_bool_flag`: clap's default bool parser accepts
    // only `true`/`false` from the env binding, so `SOCKET_VEX_NO_VERIFY=1`
    // would abort the parse.
    #[arg(
        long = "no-verify",
        env = "SOCKET_VEX_NO_VERIFY",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub no_verify: bool,

    /// Describe what the package manager installed, and do not read a Bazel
    /// workspace: no package is attested as affected because a Bazel hub
    /// builds it from a lock without the patch. Use this when what you ship
    /// is the installed tree, not what Bazel builds.
    #[arg(
        long = "no-bazel",
        env = "SOCKET_VEX_NO_BAZEL",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub no_bazel: bool,

    /// Override the document `@id`. Default is `urn:uuid:<random v4>`,
    /// regenerated on every invocation. Pin this to get a reproducible
    /// doc identifier across runs.
    #[arg(long = "doc-id", env = "SOCKET_VEX_DOC_ID")]
    pub doc_id: Option<String>,

    /// Emit compact JSON instead of pretty-printed.
    #[arg(
        long = "compact",
        env = "SOCKET_VEX_COMPACT",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub compact: bool,

    /// List the document in this Grype config's `vex-documents`, so a plain
    /// `grype dir:.` reads it (`.grype.yaml` when given without a path).
    /// Needs `--output`. The config names the document relative to its own
    /// directory; run Grype there. A run that leaves no document at
    /// `--output` takes the entry out again, since Grype fails a scan whose
    /// listed document is missing. A config it cannot edit with certainty is
    /// left alone, with a warning.
    #[arg(
        long = "grype-config",
        env = "SOCKET_VEX_GRYPE_CONFIG",
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = vex_grype::DEFAULT_CONFIG
    )]
    pub grype_config: Option<PathBuf>,
}

/// VEX-generation knobs embedded into `apply`, `vendor` and `scan` via `--vex`.
///
/// `--vex <path>` is the trigger: when set, the host command generates an
/// OpenVEX document at that path after a successful run. The remaining
/// `--vex-*` flags mirror the standalone `vex` command's knobs but are
/// namespaced so they don't collide with the host command's own
/// vocabulary (e.g. apply's `--force`). They are inert unless `--vex` is
/// set.
#[derive(Args, Default, Clone)]
pub struct VexEmbedArgs {
    /// Write OpenVEX to this path after a successful run.
    ///
    /// The document is written to the file, leaving stdout for command output.
    #[arg(long = "vex", env = "SOCKET_VEX")]
    pub vex: Option<PathBuf>,

    /// Override the auto-detected top-level product PURL for the VEX
    /// document. See `socket-patch vex --product`.
    #[arg(long = "vex-product", env = "SOCKET_VEX_PRODUCT")]
    pub vex_product: Option<String>,

    /// Skip the on-disk file-hash check when building the VEX document and
    /// trust the patch records (the lockfile wiring checks still apply, and
    /// each such statement is marked "; not verified on disk"). See
    /// `socket-patch vex --no-verify`.
    //
    // `value_parser = parse_bool_flag`: these share env vars with the
    // standalone `vex` flags, so an ambient `SOCKET_VEX_NO_VERIFY=1` (or `=`)
    // must not abort every host command parse (e.g. a postinstall `apply`).
    #[arg(
        long = "vex-no-verify",
        env = "SOCKET_VEX_NO_VERIFY",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub vex_no_verify: bool,

    /// Have the VEX document describe what the package manager installed,
    /// without reading a Bazel workspace: no package is attested as affected
    /// because a Bazel hub builds it from a lock without the patch. See
    /// `socket-patch vex --no-bazel`.
    #[arg(
        long = "vex-no-bazel",
        env = "SOCKET_VEX_NO_BAZEL",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub vex_no_bazel: bool,

    /// Pin the VEX document `@id`. See `socket-patch vex --doc-id`.
    #[arg(long = "vex-doc-id", env = "SOCKET_VEX_DOC_ID")]
    pub vex_doc_id: Option<String>,

    /// Emit compact (non-pretty) JSON for the VEX document.
    #[arg(
        long = "vex-compact",
        env = "SOCKET_VEX_COMPACT",
        default_value_t = false,
        value_parser = parse_bool_flag,
    )]
    pub vex_compact: bool,

    /// What this run knows about the document at `--vex`; see
    /// [`VexPathState`]. Shared by every clone of the arguments.
    #[arg(skip)]
    #[doc(hidden)]
    pub path_state: std::sync::Arc<VexPathState>,
}

/// What a host command's run (`apply`, `scan`, `vendor`) knows about the
/// document at its `--vex` path, for [`VexEmbedArgs::remove_unattested_doc`].
#[derive(Default)]
pub struct VexPathState {
    /// The OpenVEX document at the path before the run's own work: as
    /// found when the run started ([`VexEmbedArgs::watch`]), then as found
    /// when it first took the project lock. `None`: there was none, or the
    /// run writes no document.
    previous: std::sync::Mutex<Option<Vec<u8>>>,
    /// The run started with a snapshot ([`VexEmbedArgs::watch`]): a
    /// second watch of the same run does not take another.
    watched: std::sync::atomic::AtomicBool,
    /// Set once the run has dealt with the path: its VEX step ran (and
    /// wrote the document or removed the previous one), or a failed run
    /// removed the previous one.
    settled: std::sync::atomic::AtomicBool,
}

impl VexEmbedArgs {
    /// Build the core [`VexBuildParams`] from the embedded flags. The
    /// output is always the `--vex` path (embedded VEX never writes to
    /// stdout). Caller must have checked `self.vex.is_some()`.
    ///
    /// `api_client` is the host run's client when it built one: the VEX
    /// plan then fetches records and reports telemetry on the run's route
    /// instead of resolving the org again. `None` builds one on first need.
    pub(crate) fn to_build_params(&self, api_client: Option<&ApiClient>) -> VexBuildParams {
        // The VEX step is about to run: the document is its to write or,
        // on failure, to remove ([`generate_vex_from_manifest_path`]).
        self.path_state
            .settled
            .store(true, std::sync::atomic::Ordering::Relaxed);
        VexBuildParams {
            api_client: RunApiClient::new_with(api_client.cloned()),
            output: self.vex.clone(),
            product: self.vex_product.clone(),
            no_verify: self.vex_no_verify,
            no_bazel: self.vex_no_bazel,
            doc_id: self.vex_doc_id.clone(),
            compact: self.vex_compact,
            assume_applied: Vec::new(),
            known_stale: Vec::new(),
            unjudged: Vec::new(),
            hosted_gem_mirror_refused: false,
            hosted_gem_mirror_check: false,
            // Embedded callers skip VEX entirely under `--dry-run`.
            dry_run: false,
            flag_prefix: "--vex-",
            npm_prior: None,
            hosted_uuids: Vec::new(),
            hosted_gem_fixes: Default::default(),
            warnings_printed: Default::default(),
        }
    }
}

impl VexEmbedArgs {
    /// Note the OpenVEX document a previous run left at `--vex`, before a
    /// host command (`apply`, `scan`, `vendor`) runs:
    /// [`Self::remove_unattested_doc`] removes that document and no other.
    /// The command then runs inside the returned [`UnattestedVexDoc::over`].
    ///
    /// `writes_vex` is false for a form of the command that never writes a
    /// document (`apply --check`, `vendor --check`, `vendor --revert`); a
    /// dry run writes none either. A Windows device path (a named pipe) is
    /// a stream, not a document a run left: it is never opened here.
    pub(crate) async fn watch(&self, common: &GlobalArgs, writes_vex: bool) -> UnattestedVexDoc {
        use std::sync::atomic::Ordering;
        let watched = self.vex.as_deref().filter(|path| {
            writes_vex
                && !common.dry_run
                && !(cfg!(windows) && socket_patch_core::utils::fs::is_windows_device_path(path))
        });
        let Some(path) = watched else {
            return UnattestedVexDoc { run: None };
        };
        if !self.path_state.watched.swap(true, Ordering::Relaxed) {
            let found = read_openvex_doc(path).await;
            *self.path_state.previous.lock().expect("no panic holds it") = found;
        }
        UnattestedVexDoc {
            run: Some((self.clone(), common.clone())),
        }
    }

    /// The run has just taken the project lock for the first time: the
    /// document at `--vex` now is the one that predates the run's work.
    /// A run that waited for the lock can find another one than it started
    /// with, written by the run it waited for, and its own failure makes
    /// that one stale too.
    fn note_doc_under_lock(&self) {
        use std::sync::atomic::Ordering;
        let Some(path) = self.vex.as_deref() else {
            return;
        };
        if self.path_state.settled.load(Ordering::Relaxed) {
            return;
        }
        // Synchronous, like the lock acquire that calls it. A regular file
        // only: a FIFO at the path is never opened.
        let found = std::fs::metadata(path)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|_| std::fs::read(path).ok())
            .and_then(openvex_doc);
        *self.path_state.previous.lock().expect("no panic holds it") = found;
    }

    /// For a host command that ends in failure without reaching its VEX
    /// step: remove the OpenVEX document a previous run left at `--vex`,
    /// and say so. The run was asked for a document of the tree it leaves
    /// and wrote none, so the previous one must not stay to say
    /// `not_affected` for a package this run could not patch (#2315).
    ///
    /// Only the document found before the run's own work is removed
    /// ([`Self::watch`]), and only while it is still at the path: another
    /// file is never touched, and neither is a document written since,
    /// which is another run's. A run that was refused the project lock
    /// removes nothing, because the run holding the lock may be the one
    /// that wrote the document.
    ///
    /// Human mode prints the advisory to stderr here; the returned copy is
    /// for the `--json` envelope's `warnings[]`. `None` when nothing was
    /// removed.
    pub(crate) async fn remove_unattested_doc(&self, common: &GlobalArgs) -> Option<RunWarning> {
        use std::sync::atomic::Ordering;
        let path = self.vex.as_deref()?;
        let previous = self
            .path_state
            .previous
            .lock()
            .expect("no panic holds it")
            .clone()?;
        if common.dry_run
            || crate::commands::lock_cli::refused_in_this_run()
            || self.path_state.settled.swap(true, Ordering::Relaxed)
        {
            return None;
        }
        if read_openvex_doc(path).await != Some(previous) {
            return None;
        }
        tokio::fs::remove_file(path).await.ok()?;
        let warning = stale_doc_removed(path);
        print_warnings(common, std::slice::from_ref(&warning));
        Some(warning)
    }
}

/// A host command's run over a watched `--vex` path; see
/// [`VexEmbedArgs::watch`].
pub(crate) struct UnattestedVexDoc {
    /// The run's arguments. `None`: the run removes no document whatever
    /// it does.
    run: Option<(VexEmbedArgs, GlobalArgs)>,
}

impl UnattestedVexDoc {
    /// Run the host command and return its exit code. On a failure, the
    /// previous document is removed unless the run already dealt with the
    /// path ([`VexEmbedArgs::remove_unattested_doc`]): this covers the
    /// exits that never got to (a refusal, an unreadable manifest, a
    /// failed patch lookup).
    pub(crate) async fn over(self, command: impl std::future::Future<Output = i32>) -> i32 {
        let on_first_acquire = self.run.as_ref().map(|(vex, _)| {
            let vex = vex.clone();
            Box::new(move || vex.note_doc_under_lock()) as Box<dyn Fn() + Send>
        });
        // A host command's future is large: on the heap, it is not copied
        // into each wrapper's frame on the way down.
        let command = Box::pin(command);
        Box::pin(crate::commands::lock_cli::tracking_lock(
            on_first_acquire,
            async move {
                let code = command.await;
                self.settle(code).await;
                code
            },
        ))
        .await
    }

    /// The host command ended with exit `code`.
    async fn settle(self, code: i32) {
        let Some((vex, common)) = self.run else {
            return;
        };
        if code == 0 {
            return;
        }
        let Some(warning) = vex.remove_unattested_doc(&common).await else {
            return;
        };
        // The run printed its `--json` envelope before it got here, so
        // `warnings[]` cannot carry the advisory: stderr does.
        if common.json && !common.silent {
            for line in warning_lines(&[warning], common.verbose) {
                eprintln!("{line}");
            }
        }
    }
}

/// The `vex_stale_doc_removed` advisory for the document removed at `path`.
fn stale_doc_removed(path: &Path) -> RunWarning {
    RunWarning::new(
        "vex_stale_doc_removed",
        format!(
            "Removed the previous VEX document at {} (this run could not attest it).",
            path.display()
        ),
    )
}

/// Plain (non-clap) inputs to [`generate_vex`] so the standalone `vex`
/// command and the embedded `apply`/`vendor`/`scan` paths feed one code path.
pub(crate) struct VexBuildParams {
    /// Where to write the document. `None` => stdout (standalone `vex`
    /// only); embedded callers always pass `Some(path)`.
    pub output: Option<PathBuf>,
    pub product: Option<String>,
    pub no_verify: bool,
    /// The document is about what the package manager installed: the Bazel
    /// workspace of the project is not read ([`unbuilt_by_bazel`]).
    pub no_bazel: bool,
    pub doc_id: Option<String>,
    pub compact: bool,
    /// In-run `scan --mode hosted --vex` only: the PURLs whose lockfile rewrite
    /// THIS RUN confirmed (their hosted-patch URL landed in a project file).
    /// These are exempt from on-disk verification — their bytes are remote
    /// until the next install; the lockfile integrity pins are the evidence —
    /// while every other manifest/vendored patch (and any stale ledger record
    /// this run did NOT confirm) still verifies normally. The post-install
    /// standalone `vex` passes an empty list so redirected patches are then
    /// hash-verified against the installed tree like any applied patch.
    pub assume_applied: Vec<String>,
    /// Hosted probes positively identified unpatched installed bytes. These
    /// PURLs cannot be attested by another interpreter or --no-verify.
    pub known_stale: Vec<String>,
    /// Hosted probes found an installed copy but nothing to judge it by: no
    /// archive or patched wheel to compare, and the patch's view record
    /// could not be fetched (or `--offline`). These PURLs are withheld
    /// (`stale_install_unverified`) whatever `assume_applied`, another
    /// interpreter's copy or --no-verify would say.
    pub unjudged: Vec<String>,
    /// Embedded hosted scan refused gem routing because a Bundler mirror
    /// captures a patch source. Rediscovered hosted gem pins (including older
    /// pins outside this scan's candidates) then require verified installed
    /// bytes: neither lockfile inference, assume_applied nor --no-verify may
    /// attest them. Agent/vendored evidence and standalone VEX are unchanged.
    pub hosted_gem_mirror_refused: bool,
    /// Embedded hosted scan (`scan --mode hosted --vex`, `get --mode hosted
    /// --vex`), on every terminal path: check each hosted gem pin in the
    /// completed VEX plan against the project's Bundler mirror settings and
    /// treat a captured pin like [`Self::hosted_gem_mirror_refused`]. Runs
    /// independently of this run's grant candidates. Standalone `vex` and
    /// agent/vendored embedded VEX leave it off.
    pub hosted_gem_mirror_check: bool,
    /// `vex --dry-run`: build and verify, but write nothing to `output` and
    /// leave any previous document there alone. Printing to stdout is not a
    /// mutation, so it still happens.
    pub dry_run: bool,
    /// How this run spells its flags, for the advisories that name one:
    /// `--` standalone (`--product`, `--doc-id`, `--no-verify`), `--vex-`
    /// embedded (`--vex-product`, …). See [`Self::flag`].
    pub flag_prefix: &'static str,
    /// Embedded hosted `scan --vex` only: scan's npm crawl of the same
    /// tree earlier in this process. The installed-copy lookups take the
    /// npm `node_modules` roots (and, for the identity fallback, the
    /// crawled packages) from it instead of walking the tree again; copy
    /// choice and order are unchanged. Ignored when taken with other crawler
    /// options. The standalone `vex` passes `None` and walks the tree.
    pub npm_prior: Option<crate::ecosystem_dispatch::NpmCrawlSnapshot>,
    /// Embedded hosted `scan --vex` only: the uuids of the pins THIS RUN
    /// confirmed. v5 hosted mode keeps no ledger, so the plan fetches their
    /// records as the in-run attestation's hosted records (the post-install
    /// standalone `vex` finds them through the lockfiles instead). Empty
    /// everywhere else.
    pub hosted_uuids: Vec<String>,
    /// Embedded hosted `scan --vex` only: for each patch this run pinned a
    /// platform build of a gem to, the uuid the lock names for the gem
    /// (the source patch of the fix, whose registry is the gem's one
    /// source). The lock's one pin then attests every build's own patch
    /// (see [`crate::commands::vex_sources::Sources::hosted_gem_fixes`]).
    /// Empty everywhere else.
    pub hosted_gem_fixes: std::collections::HashMap<String, String>,
    /// The run's API client (see [`RunApiClient`]): seeded by a host
    /// command, else built at most once when the plan must fetch records.
    /// Telemetry reads its route when it exists.
    pub api_client: RunApiClient,
    /// How many of the run's advisories a human run has printed so far
    /// ([`flush_warnings`]): they are held while the run works (a status
    /// line is up) and printed folded, each once.
    pub warnings_printed: std::sync::atomic::AtomicUsize,
}

impl VexBuildParams {
    /// The flag this run spells `name` as (`product` → `--product`
    /// standalone, `--vex-product` embedded).
    fn flag(&self, name: &str) -> String {
        format!("{}{name}", self.flag_prefix)
    }

    /// Where this run's `vex_*` telemetry goes: the run client's route when
    /// one was built, else the no-client route from the credential chain
    /// (flag / env / socket-cli config), with no network.
    fn telemetry(&self, common: &GlobalArgs) -> TelemetryAuth {
        match self.api_client.get() {
            Some(client) => TelemetryAuth::for_client(client),
            None => common.telemetry_auth(),
        }
    }
}

/// Successful result of [`generate_vex`].
pub(crate) struct VexWriteSummary {
    pub statements: usize,
    /// How many of them say `affected` ([`unbuilt_by_bazel`]).
    pub affected: usize,
    pub failed: Vec<FailedPatch>,
    /// The purls in `failed` that a hosted pin wires, each with the uuid
    /// of the patch the pin delivers (as [`VexGenError::hosted`]).
    pub hosted: Vec<(String, String)>,
    /// The built document — returned so the standalone `vex` command can
    /// emit its per-subcomponent envelope without rebuilding.
    pub doc: Document,
    /// Run-level advisories (non-IRI product override, vendored artifacts
    /// whose live installed tree is out of sync). Already printed to stderr
    /// in human mode by [`generate_vex`]; the standalone `vex --json` path
    /// folds them into the envelope's `warnings[]` (which is the only
    /// channel `--json` has — it silences stderr).
    pub warnings: Vec<RunWarning>,
    /// Whether the document was written to `output` (false under
    /// `--dry-run`, and when it went to stdout).
    pub wrote_file: bool,
}

/// Failure from [`generate_vex`], carrying a stable code + message the
/// caller surfaces in its own output channel.
pub(crate) struct VexGenError {
    pub code: &'static str,
    pub message: String,
    /// Patches omitted by verification, populated only for the
    /// `no_applicable_patches` case (so callers can list them).
    pub failed: Vec<FailedPatch>,
    /// The purls in `failed` that a hosted pin wires, each with the uuid
    /// of the patch the pin delivers. What gets such a package installed
    /// depends on its package manager (see [`StaleHostedGems`]).
    pub hosted: Vec<(String, String)>,
    /// Advisories raised before the failure (already printed in human
    /// mode) — for `no_applicable_patches` often the only explanation of a
    /// `vendor_unwired` / `redirect_unwired` omission (the lockfile-discovery
    /// diagnostics say why a lockfile's mention is not live wiring). The
    /// `--json` error envelopes carry them.
    pub warnings: Vec<RunWarning>,
}

impl VexGenError {
    /// What an EMBEDDED `--vex` failure folds into its host command's
    /// `warnings[]` (`apply`, `vendor`, `scan`): the run's advisories, then
    /// one `vex_omitted` per omitted patch (`<purl>: <why> (<errorCode>)`).
    /// The standalone `vex` envelope lists those omissions as `skipped`
    /// events; a host envelope's events are its own command's, so the
    /// omissions ride `warnings[]` there — otherwise `--json` would say only
    /// `no_applicable_patches`, never which patch the gates refused or why.
    pub(crate) fn embedded_warnings(&self) -> Vec<RunWarning> {
        let mut out = self.warnings.clone();
        out.extend(self.failed.iter().map(|f| RunWarning {
            code: "vex_omitted".to_string(),
            detail: format!(
                "{}: {} ({})",
                f.purl,
                omission_reason_message(&f.reason),
                f.reason
            ),
        }));
        out
    }

    /// Human stderr for an embedded `--vex` failure: the error line — even
    /// under `--silent` ("errors only", never "nothing": exit 1 with no
    /// message would be undiagnosable) — and, under `--silent`, each omitted
    /// patch, as standalone `vex --silent` lists them (a louder run already
    /// printed a `Warning: omitting …` line per omission).
    pub(crate) fn print_embedded(&self, common: &GlobalArgs) {
        eprintln!("Error: VEX generation failed: {}", self.message);
        if common.silent {
            for f in &self.failed {
                eprintln!("  omitted: {} ({})", f.purl, f.reason);
            }
        }
    }
}

pub async fn run(args: VexArgs) -> i32 {
    apply_env_toggles(&args.common);

    // `-O -` is the conventional spelling of stdout, not a file named `-`.
    let output = args.output.clone().filter(|p| p.as_os_str() != "-");

    // --json without --output would race the envelope and the VEX doc
    // on the same stdout stream.
    if args.common.json && output.is_none() {
        // A usage error, not a generation failure: no telemetry POST and no
        // config read (argument errors never report), just the envelope.
        return crate::json_envelope::usage_error(
            Command::Vex,
            args.common.json,
            args.common.dry_run,
            "json_requires_output",
            "--json requires --output (the VEX document is itself JSON; \
             route it to a file so the envelope can use stdout)",
        );
    }

    let grype_config = vex_grype::config_path(args.grype_config.as_deref());
    // Grype reads the document from a file, never from stdout.
    if grype_config.is_some() && output.is_none() {
        return crate::json_envelope::usage_error(
            Command::Vex,
            args.common.json,
            args.common.dry_run,
            "grype_config_requires_output",
            "--grype-config requires --output (Grype reads the VEX document from a file)",
        );
    }

    // `-o` is `--org`, `-O` is `--output`: a file-shaped org slug is almost
    // certainly a mistyped `-O` (the document then silently went to stdout).
    let mut run_warnings: Vec<RunWarning> = Vec::new();
    if let Some(detail) = org_looks_like_path(args.common.org.as_deref()) {
        note_warning(
            &mut run_warnings,
            &args.common,
            "org_looks_like_path",
            detail,
        );
        print_warnings(&args.common, &run_warnings);
    }

    let params = VexBuildParams {
        output: output.clone(),
        product: args.product.clone(),
        no_verify: args.no_verify,
        no_bazel: args.no_bazel,
        doc_id: args.doc_id.clone(),
        compact: args.compact,
        assume_applied: Vec::new(),
        known_stale: Vec::new(),
        unjudged: Vec::new(),
        hosted_gem_mirror_refused: false,
        hosted_gem_mirror_check: false,
        dry_run: args.common.dry_run,
        flag_prefix: "--",
        npm_prior: None,
        hosted_uuids: Vec::new(),
        hosted_gem_fixes: Default::default(),
        api_client: RunApiClient::new(),
        warnings_printed: Default::default(),
    };

    // One project for the whole document (#745): the ledgers and the
    // wiring discovery are the manifest's project's, so product detection,
    // the installed-copy crawl and the pnpm / PnP guards run there too
    // (`cwd` moved to it; a no-op in the default layout). Mixing them would
    // let another project's wiring vouch for this one's packages.
    let common = args.common.at_project_root();
    let manifest_path = common.resolved_manifest_path();
    match generate_vex_from_manifest_path(&common, &params, &manifest_path).await {
        Ok(mut summary) => {
            run_warnings.append(&mut summary.warnings);
            let grype = match (&grype_config, &output) {
                (Some(config), Some(path)) => {
                    Some(vex_grype::list_document(config, path, params.dry_run).await)
                }
                _ => None,
            };
            let grype_warning = grype.as_ref().and_then(|g| g.warning.clone());
            if let Some(warning) = &grype_warning {
                run_warnings.push(warning.clone());
            }
            summary.warnings = run_warnings;
            if args.common.json {
                emit_envelope_success(&summary, params.dry_run, grype.as_ref());
            } else if !args.common.silent {
                // Under the "Warning: omitting ..." lines: a document was
                // written, so no error follows to carry the remedy.
                let gems = StaleHostedGems::among(
                    &common,
                    &manifest_path,
                    &summary.failed,
                    &summary.hosted,
                )
                .await;
                if let Some(hint) = omitted_stale_gems_hint(&summary.failed, &gems) {
                    eprintln!("{hint}");
                }
                let count = summary.statements;
                match &output {
                    Some(path) if summary.wrote_file => {
                        println!("{}", format_vex_written(count, summary.affected, path));
                    }
                    Some(path) => {
                        println!("{}", format_vex_dry_run(count, summary.affected, path));
                    }
                    None => eprintln!("{}", format_vex_emitted(count, summary.affected)),
                }
                if let Some(line) = grype.as_ref().and_then(|g| g.human_line()) {
                    println!("{line}");
                }
                // After the summary, so it reads as about the config.
                if let Some(warning) = &grype_warning {
                    print_warnings(&args.common, std::slice::from_ref(warning));
                }
            }
            0
        }
        // `no_applicable_patches` and `no_patches` are soft "nothing to
        // attest" cases (exit 1); every other error is a hard failure
        // (exit 2). `generate_vex_from_manifest_path` already fired
        // telemetry, so these emit-only sinks must not re-track.
        Err(mut e) => {
            run_warnings.append(&mut e.warnings);
            // No document is left at `--output`: an entry naming it would
            // fail every Grype scan.
            let grype = match (&grype_config, &output) {
                (Some(config), Some(path)) => {
                    // A dry run leaves a stale document in place, so it asks
                    // whether the real run would have removed it.
                    let stale_doc_kept = params.dry_run && is_openvex_doc(path).await;
                    vex_grype::unlist_missing_document(config, path, params.dry_run, stale_doc_kept)
                        .await
                }
                _ => None,
            };
            if let Some(grype) = &grype {
                if let Some(warning) = grype.warning.clone() {
                    print_warnings(&args.common, std::slice::from_ref(&warning));
                    run_warnings.push(warning);
                } else if !args.common.json && !args.common.silent {
                    if let Some(line) = grype.human_line() {
                        eprintln!("{line}");
                    }
                }
            }
            // Nothing to attest at `--cwd`: when scan patched the project
            // directories below it instead, name them and their run.
            let below = match e.code {
                "manifest_not_found" | "no_patches" if args.common.json || !args.common.silent => {
                    use crate::commands::projects_below::{patched, Depth, Work};
                    patched(&args.common, Depth::All).await.advice(
                        &args.common,
                        "vex",
                        Work::Any,
                        &[],
                    )
                }
                _ => Default::default(),
            };
            if args.common.json {
                run_warnings.extend(below.warnings());
            }
            let (message, exit) = match e.code {
                "no_applicable_patches" => (e.message, 1),
                // Standalone-only remediation hints: after an embedded
                // `apply --vex` / `scan --vex` run the advice would be
                // circular, so the shared path keeps the bare message and
                // it is appended here.
                "no_patches" => (
                    "Manifest is empty, and no hosted or vendored patch references were found \
                     in the lockfiles or .socket/vendor ledgers — nothing to attest. Run \
                     `socket-patch get` or `socket-patch scan` (agent, hosted or vendored mode) \
                     first."
                        .to_string(),
                    1,
                ),
                // `--json` keeps the message its consumers know; a person
                // is told what it means, without a manifest hosted mode
                // never has.
                "manifest_not_found" if !args.common.json => (
                    format!(
                        "{} Run `socket-patch scan` first.",
                        crate::ui::no_patches_message("attest", &args.common)
                    ),
                    2,
                ),
                "manifest_not_found" => (
                    format_manifest_not_found_hint(&e.message, &args.common.manifest_path),
                    2,
                ),
                _ => (e.message, 2),
            };
            let gems = StaleHostedGems::among(&common, &manifest_path, &e.failed, &e.hosted).await;
            emit_envelope_error(
                &args,
                e.code,
                &message,
                &e.failed,
                &gems,
                &run_warnings,
                grype.as_ref(),
            );
            if !args.common.json {
                below.print();
            }
            exit
        }
    }
}

/// `Manifest not found at <path>. Run ... first[, or pass --manifest-path].`
/// The `--manifest-path` hint only makes sense while the default path is in
/// use; a user who already pointed elsewhere gets just the next step.
fn format_manifest_not_found_hint(message: &str, manifest_path: &str) -> String {
    let base = message.trim_end().trim_end_matches('.');
    if manifest_path == socket_patch_core::constants::DEFAULT_PATCH_MANIFEST_PATH {
        format!(
            "{base}. Run `socket-patch scan` or `socket-patch get` first, or pass \
             --manifest-path."
        )
    } else {
        format!("{base}. Run `socket-patch scan` or `socket-patch get` first.")
    }
}

/// ` (1 affected)`, after the count of statements in each line below, for
/// a document in which that many of them say `affected`. Nothing for a
/// document of `not_affected` statements alone.
pub(crate) fn affected_note(affected: usize) -> String {
    match affected {
        0 => String::new(),
        affected => format!(" ({affected} affected)"),
    }
}

/// `Wrote OpenVEX document with 1 statement to out.json` — the one-line
/// summary after writing a document to a file.
pub(crate) fn format_vex_written(statements: usize, affected: usize, path: &Path) -> String {
    format!(
        "Wrote OpenVEX document with {}{} to {}",
        plural(statements, "statement", "statements"),
        affected_note(affected),
        path.display()
    )
}

/// The note an embedded `--vex` prints under `--dry-run`, where no
/// document is built: `done` is what the dry run did not do ("applied",
/// "redirected", "vendored").
pub(crate) fn format_vex_dry_run_skip(done: &str) -> String {
    format!("Skipping VEX generation (--dry-run: nothing was {done}).")
}

/// The note an embedded `--vex` on a manifest-less command prints when
/// nothing anywhere references a patch
/// ([`ManifestlessVex::NothingToAttest`]): the requested document was not
/// written (the command still exits 0).
pub(crate) fn format_vex_nothing_to_attest() -> String {
    "No VEX document written: no manifest, .socket/vendor ledger record or lockfile \
     references a patch."
        .to_string()
}

/// The `--dry-run` twin of [`format_vex_written`]: nothing was written.
pub(crate) fn format_vex_dry_run(statements: usize, affected: usize, path: &Path) -> String {
    format!(
        "[dry-run] Would write OpenVEX document with {}{} to {}",
        plural(statements, "statement", "statements"),
        affected_note(affected),
        path.display()
    )
}

/// The stderr summary after the document went to stdout.
pub(crate) fn format_vex_emitted(statements: usize, affected: usize) -> String {
    format!(
        "Emitted {}{}",
        plural(statements, "VEX statement", "VEX statements"),
        affected_note(affected)
    )
}

/// A warning when the `--org` slug looks like a file path, i.e. a `-o`
/// typed for `-O`/`--output`. Slugs never contain slashes or end in
/// `.json`.
fn org_looks_like_path(org: Option<&str>) -> Option<String> {
    let org = org?.trim();
    let pathy =
        org.contains('/') || org.contains('\\') || org.to_ascii_lowercase().ends_with(".json");
    pathy.then(|| {
        format!("--org {org:?} looks like a file path; did you mean -O/--output? (-o is --org)")
    })
}

/// [`VexBuildParams::hosted_gem_mirror_check`]: the plan's hosted gem pins
/// whose own Socket source (the lock's `GEM` remote) a Bundler mirror
/// captures. Checked from the completed plan, not from this run's grant
/// candidates, so older pins are covered when the scan found no gem to
/// redirect (empty catalog, paid-only gem, withdrawn offer). A pin with no
/// recovered source URL is still captured by `mirror.all`.
async fn hosted_gem_mirror_captured(
    common: &GlobalArgs,
    params: &VexBuildParams,
    plan: &Plan,
) -> std::collections::HashSet<String> {
    let mut captured = std::collections::HashSet::new();
    if !params.hosted_gem_mirror_check {
        return captured;
    }
    for (purl, wiring) in plan
        .hosted
        .iter()
        .filter(|(purl, _)| purl.starts_with("pkg:gem/"))
    {
        let sources: Vec<&str> = wiring
            .refs
            .iter()
            .filter_map(|r| r.url.as_deref())
            .collect();
        if socket_patch_core::crawlers::ruby_crawler::bundler_source_mirror(&common.cwd, &sources)
            .await
            .is_some()
        {
            captured.insert(purl.clone());
        }
    }
    captured
}

/// Lock-only verdicts of hosted yarn classic pins (#1538): `purls` the
/// plan may attest from the lock alone, mapped to the omission tag of each
/// whose patch changes the package's `package.json` while the pinned
/// block's dependency sub-maps are not exactly the ones that manifest
/// declares, each locked. Yarn 1 installs what the lock names, so such a
/// pin (one an earlier release wrote, #1462) installs the patched package
/// without its patched dependencies: `dependency_not_installed`. A patched
/// `package.json` that can be read neither from `.socket/blobs` nor from
/// the patch API is `dependency_manifest_unverifiable`.
async fn yarn_classic_lock_dependency_gaps(
    common: &GlobalArgs,
    params: &VexBuildParams,
    plan: &Plan,
    purls: &[&str],
) -> HashMap<String, &'static str> {
    let mut gaps = HashMap::new();
    for purl in purls {
        let blocks: Vec<_> = plan
            .hosted
            .get(*purl)
            .into_iter()
            .flat_map(|wiring| &wiring.refs)
            .filter_map(|r| r.yarn_classic_block.as_ref())
            .collect();
        let Some(after_hash) = plan
            .view
            .patches
            .get(*purl)
            .and_then(npm_manifest_after_hash)
        else {
            continue;
        };
        if blocks.is_empty() {
            continue;
        }
        let pkg = patched_blob(common, params, after_hash)
            .await
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .filter(serde_json::Value::is_object);
        let gap = match pkg {
            None => DEPENDENCY_MANIFEST_UNVERIFIABLE,
            Some(pkg) if blocks.iter().any(|b| !b.installs_dependencies_of(&pkg)) => {
                DEPENDENCY_NOT_INSTALLED
            }
            Some(_) => continue,
        };
        gaps.insert(purl.to_string(), gap);
    }
    gaps
}

/// Omission tag: a hosted yarn classic pin attested from the lock alone
/// whose patch changes `package.json`, which could not be read to check
/// the dependencies the lock installs beside it (#1538).
const DEPENDENCY_MANIFEST_UNVERIFIABLE: &str = "dependency_manifest_unverifiable";

/// Omission tag: an in-run hosted probe found an installed copy it could
/// not judge (see [`VexBuildParams::unjudged`]).
const STALE_INSTALL_UNVERIFIED: &str = "stale_install_unverified";

/// Omission tag: a hosted Composer pin that would attest from the lock
/// alone, while composer.json sends the install to a `vendor-dir` outside
/// the project that holds an install the crawler does not read (#686).
const COMPOSER_INSTALL_UNREAD: &str = "composer_install_unread";

/// Largest patched `package.json` blob [`patched_blob`] reads.
const MAX_PATCHED_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// The patched file whose git-sha256 is `after_hash`: from the local
/// `.socket/blobs` store, else (unless `--offline`) from the patch API.
/// `None` when neither has it intact.
async fn patched_blob(
    common: &GlobalArgs,
    params: &VexBuildParams,
    after_hash: &str,
) -> Option<Vec<u8>> {
    use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
    // A record's hash names a file in the blob store: never a path.
    if after_hash.len() != 64 || !after_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let intact = |bytes: &Vec<u8>| {
        bytes.len() <= MAX_PATCHED_MANIFEST_BYTES
            && compute_git_sha256_from_bytes(bytes).eq_ignore_ascii_case(after_hash)
    };
    let local = common.socket_dir().join("blobs").join(after_hash);
    let small = tokio::fs::metadata(&local)
        .await
        .is_ok_and(|meta| meta.len() <= MAX_PATCHED_MANIFEST_BYTES as u64);
    if small {
        if let Some(bytes) = socket_patch_core::utils::fs::read_regular_to_bytes(&local)
            .await
            .ok()
            .filter(intact)
        {
            return Some(bytes);
        }
    }
    if common.offline {
        return None;
    }
    let overrides = common.api_client_overrides();
    let client = params
        .api_client
        .get_or_init(|| async {
            socket_patch_core::api::client::get_api_client_with_overrides(overrides)
                .await
                .0
        })
        .await;
    let mut body = client.fetch_blob(after_hash).await.ok()??;
    let mut bytes = Vec::new();
    while let Some(chunk) = body.chunk().await.ok()? {
        bytes.extend_from_slice(chunk.as_ref());
        if bytes.len() > MAX_PATCHED_MANIFEST_BYTES {
            return None;
        }
    }
    Some(bytes).filter(intact)
}

/// Core VEX pipeline shared by the standalone `vex` command and the
/// embedded `apply`/`vendor`/`scan` `--vex` paths: resolve the product, verify the
/// plan's record view against disk (unless `no_verify`), build the OpenVEX
/// document, serialize, write (or print to stdout when `output` is `None`),
/// and fire telemetry. Returns a [`VexWriteSummary`] on success or a
/// structured [`VexGenError`] (with a stable code) on failure. All
/// `track_vex_*` telemetry is fired here so every caller reports
/// consistently. Run advisories join `warnings` (the caller already added
/// the lockfile-discovery diagnostics).
async fn generate_vex(
    common: &GlobalArgs,
    params: &VexBuildParams,
    plan: Plan,
    warnings: &mut Vec<RunWarning>,
) -> Result<VexWriteSummary, VexGenError> {
    let manifest = &plan.view;
    let mirror_captured = hosted_gem_mirror_captured(common, params, &plan).await;
    let mirror_refused = |purl: &str| {
        mirror_captured.contains(purl)
            || (params.hosted_gem_mirror_refused
                && purl.starts_with("pkg:gem/")
                && plan.hosted.contains_key(purl))
    };
    let redirected: &[String] = &plan.redirected;
    let product_id = match resolve_product_id(
        common,
        params.product.as_deref(),
        &params.flag("product"),
        warnings,
    )
    .await
    {
        Ok(id) => id,
        Err(reason) => return Err(fail(common, params, "product_undetected", reason).await),
    };

    // The help text promises "PURL/identifier", so an arbitrary string is
    // accepted — but the OpenVEX spec types the product `@id` as an IRI, and
    // strict consumers (vexctl et al.) may reject or mis-key a bare name.
    // Warn (never hard-reject) when the EXPLICIT override carries no scheme;
    // auto-detected products are always `pkg:` PURLs and need no check.
    if let Some(p) = params
        .product
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        if !has_iri_scheme(p) {
            note_warning(
                warnings,
                common,
                "product_not_iri",
                format!(
                    "Product override {p:?} ({}) is neither a PURL \
                     (pkg:...) nor an absolute IRI; it is emitted verbatim as the OpenVEX \
                     product @id, which the spec requires to be an IRI — strict consumers may \
                     reject the document. Prefer pkg:<type>/<name>@<version>.",
                    params.flag("product")
                ),
            );
        }
    }
    // The document `@id` is an IRI by the same spec, and consumers key
    // re-issued documents on it: the same advisory for its override. Empty
    // means unset: `@id` is a required field, so `--doc-id "$UNSET_VAR"`
    // must not emit a literal `"@id": ""`.
    let doc_id = params
        .doc_id
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    if let Some(d) = doc_id.filter(|d| !has_iri_scheme(d)) {
        note_warning(
            warnings,
            common,
            "doc_id_not_iri",
            format!(
                "Document id override {d:?} ({}) is not an absolute IRI; it is emitted \
                 verbatim as the OpenVEX document @id, which the spec requires to be an IRI — \
                 strict consumers may reject the document. Prefer urn:uuid:<uuid> or an https URL.",
                params.flag("doc-id")
            ),
        );
    }

    // The plan's advisories (fetch failures, wiring conflicts, superseded
    // or dead records) are run warnings like any other: human mode prints
    // them, and the `--json` envelopes — standalone and embedded, success
    // and failure — carry them in `warnings[]`, the only place their detail
    // survives (a skip carries just its code). Some are gathered in
    // patch-fetch completion order: sorted.
    let mut notes: Vec<&crate::commands::vex_sources::PlanNote> = plan.notes.iter().collect();
    notes.sort();
    notes.dedup();
    for note in notes {
        note_warning(warnings, common, note.code, note.detail.clone());
    }

    // Partition the record view into applied / failed. The plan already
    // applied every gate hashing cannot stand in for (wiring liveness, the
    // wired-uuid rule, record match), so `--no-verify` skips ONLY the
    // hashing below — a stale ledger no lockfile wires stays omitted.
    let mut outcome = if params.no_verify {
        // Trust-the-records mode still needs the vendored classification:
        // the property-7 exemption and the "(vendored)" phrasing key off
        // `outcome.vendored`, and both are about how the patch persists (a
        // LIVE vendor wiring, per the plan), not whether this run hashed it.
        let mut vendored: Vec<String> = plan
            .vendor_entries
            .keys()
            .filter(|purl| manifest.patches.contains_key(*purl))
            .cloned()
            .collect();
        vendored.sort();
        VerifyOutcome {
            applied: manifest
                .patches
                .keys()
                .filter(|purl| !mirror_refused(purl))
                .cloned()
                .collect(),
            failed: manifest
                .patches
                .keys()
                .filter(|purl| mirror_refused(purl))
                .map(|purl| FailedPatch {
                    purl: purl.clone(),
                    reason: "mirror_overrides_source".into(),
                })
                .collect(),
            vendored,
            ..Default::default()
        }
    } else {
        // stdout belongs to machine output here: the envelope in `--json`
        // mode, or the VEX document itself when `output` is None. Silence
        // the dispatch's human chrome ("Using <X> at: ...") in both,
        // mirroring apply/rollback's `silent || json` gating.
        let quiet = common.silent || common.json || params.output.is_none();
        let purls: Vec<String> = manifest.patches.keys().cloned().collect();
        // ONE installed-tree lookup: every copy of every purl, for the
        // record check and the hosted ones below alike. `apply` patches
        // every copy, so an agent record is attested only when EVERY copy
        // verifies; the first copy alone would vouch for a later install's
        // unpatched nested duplicate.
        // The lookup and the checks below walk and hash the installed
        // tree: the status line says so while they last. A run whose
        // lookup prints its own lines (`quiet` off) shows it for the
        // checks alone.
        let mut verifying = crate::ui::StatusLine::stderr(common.json, common.silent);
        if quiet {
            verifying.set("Finding installed packages");
        }
        // A gem attested as vendored keeps the copy an earlier install left
        // in a gem home: the vendored statement discloses it (#2076).
        use socket_patch_core::utils::purl_key::PurlKey;
        let vendored_gems: HashSet<PurlKey> = plan
            .vendor_entries
            .keys()
            .map(|purl| PurlKey::new(purl))
            .collect();
        let (copies, mut live_stores) = find_manifest_package_copies_judged(
            &purls,
            common,
            quiet,
            params.npm_prior.as_ref(),
            &vendored_gems,
        )
        .await;
        verifying.set("Verifying installed patches");
        // The record check: every copy of each purl; for Maven, every copy
        // a build consumes (`~/.m2` unless the Gradle build never reads it,
        // each Gradle cache, the read-only cache), re-hashed
        // (`vex_copy_sets`).
        let package_paths = vex_copy_sets(common, manifest, &copies).await;
        let go_patches = synthesize_go_patches(common, manifest, &plan.vendor_entries).await;
        // Hosted-basis purls are judged by the copies their build CONSUMES
        // (the Go replacement module, the Socket registry's cargo src dir,
        // maven's suffixed version; every copy where hosted and registry
        // bytes share a location) — never by a pristine sibling the
        // crawler's first match may be. See `vex_consumed`.
        let hosted = crate::commands::vex_consumed::hosted_consumed_copies(
            common,
            &plan.hosted,
            &with_gem_copies_by_build(&copies, &package_paths),
            params.npm_prior.as_ref(),
            &mut live_stores,
        )
        .await;
        let vendor = VendorContext {
            project_root: common.cwd.clone(),
            entries: plan.vendor_entries.clone(),
            go_patches,
            hosted,
            hosted_wired: plan.hosted.keys().cloned().collect(),
        };
        let mut outcome = socket_patch_core::vex::applied_patches_with_copies(
            manifest,
            &package_paths,
            Some(&vendor),
        )
        .await;
        verifying.finish();
        // Hosted lockfile basis: a DISCOVERED Socket-host reference whose
        // lock pins the artifact attests from that wiring when no installed
        // tree exists yet (a lockfile-only CI checkout) — the evidence the
        // in-run `scan --mode hosted --vex` uses. An installed tree that
        // does not verify still wins (hash_mismatch / not_applied stay
        // failures): only the absence of any installed copy is excused.
        //
        // "Absent" must mean the crawler LOOKED: `--ecosystems` /
        // `SOCKET_ECOSYSTEMS` keeps out-of-scope purls from being crawled at
        // all, and they come back `package_not_found` too. Excusing those
        // would attest a lockfile-basis patch over an installed tree that
        // was never inspected (and may be unpatched), so they stay omitted
        // like every other out-of-scope purl.
        let crawled = |purl: &str| {
            !crate::ecosystem_dispatch::partition_purls(
                std::slice::from_ref(&purl.to_string()),
                common.ecosystems.as_deref(),
            )
            .is_empty()
        };
        //
        // Nor did it look when pnpm keeps the installed virtual store
        // outside the project (its global virtual store, or a
        // `virtualStoreDir` that climbs out): only direct deps are linked
        // into the project, so an npm purl not found may be an installed,
        // unpatched transitive dep (#696).
        let npm_store_hidden =
            socket_patch_core::crawlers::npm_crawler::pnpm_store_outside_project(&common.cwd);
        //
        // Nor can it look inside a yarn Plug'n'Play install: the packages
        // are zips the loader resolves, so an npm purl not found may still
        // run from the cache. The lock's pin is evidence only when the
        // loader itself resolves the package through that patch (a fresh
        // install of the hosted lock); a loader written before the lock was
        // rewired runs the registry copy (#519).
        let pnp_loader = socket_patch_core::crawlers::YarnPnpLoader::detect(&common.cwd);
        let pnp_unconsumed = |purl: &str| {
            pnp_loader.as_ref().is_some_and(|loader| {
                !plan.hosted.get(purl).is_some_and(|wiring| {
                    loader.resolves_patch(
                        &wiring.uuid,
                        wiring.refs.iter().filter_map(|r| r.url.as_deref()),
                    )
                })
            })
        };
        let hidden =
            |purl: &str| purl.starts_with("pkg:npm/") && (npm_store_hidden || pnp_unconsumed(purl));
        //
        // Nor did it look when composer.json sends the install to a
        // `vendor-dir` outside the project: the crawler reads no tree there
        // (apply would write into it), so a Composer purl not found may be
        // installed, and unpatched since before the lock was redirected
        // (#686). The pin stays evidence while nothing is installed there.
        let composer_unread =
            socket_patch_core::crawlers::composer_crawler::local_install_unread(&common.cwd);
        let unread = |purl: &str| purl.starts_with("pkg:composer/") && composer_unread;
        // Nor is the lock's pin evidence for one build of a gem while an
        // installed build of the same gem fails its own patch's check: the
        // copy this machine runs is then not the patched one.
        let gem_build_fails = gems_with_a_failing_build(&outcome.failed);
        let pin_excuses = |f: &FailedPatch| {
            f.reason == "package_not_found"
                && plan.lockfile_basis.contains(&f.purl)
                && !mirror_refused(&f.purl)
                && crawled(&f.purl)
                && !hidden(&f.purl)
                && !gem_build_fails.contains(gem_of_build(&f.purl))
        };
        for f in outcome.failed.iter_mut() {
            if pin_excuses(f) && unread(&f.purl) {
                f.reason = COMPOSER_INSTALL_UNREAD.to_string();
            }
        }
        let excusable: HashSet<String> = outcome
            .failed
            .iter()
            .filter(|f| pin_excuses(f))
            .map(|f| f.purl.clone())
            .collect();
        // A yarn classic pin attests from the lock only when the lock
        // installs the patched package's dependencies with it (#1538).
        let excusable_purls: Vec<&str> = excusable.iter().map(String::as_str).collect();
        let dependency_gaps =
            yarn_classic_lock_dependency_gaps(common, params, &plan, &excusable_purls).await;
        let mut lockfile_attested = Vec::new();
        outcome.failed.retain_mut(|f| {
            if f.reason != "package_not_found" || !excusable.contains(&f.purl) {
                return true;
            }
            if let Some(gap) = dependency_gaps.get(&f.purl) {
                f.reason = gap.to_string();
                return true;
            }
            lockfile_attested.push(f.purl.clone());
            false
        });
        outcome.applied.extend(lockfile_attested);
        withhold_unpatched_jvm_copies(
            &mut outcome,
            manifest,
            &package_paths,
            &plan.hosted,
            socket_patch_core::patch::jvm_jar::derived_copies_in,
            common,
            warnings,
        )
        .await;
        if common.is_global() {
            withhold_stale_go_tools(&mut outcome, manifest, &copies, common, warnings).await;
        }
        outcome
    };

    // A vendored jar that could not be checked for unpatched versioned
    // copies at all (`Plan::unchecked_jars`) is not attested: a jar that is
    // not checked is not taken for patched. Verification refuses a jar it
    // cannot open, and its own reason is the one reported. What still
    // comes out applied is omitted here: every such purl of a run that
    // does not verify, and one whose check died over a jar that verifies.
    for (purl, what) in &plan.unchecked_jars {
        const CODE: &str = socket_patch_core::vex::MULTI_RELEASE_UNPATCHED_COPY;
        let Some(at) = outcome.applied.iter().position(|applied| applied == purl) else {
            continue;
        };
        outcome.applied.remove(at);
        outcome.vendored.retain(|vendored| vendored != purl);
        outcome
            .vendored_out_of_sync
            .retain(|drifted| drifted != purl);
        outcome.failed.push(FailedPatch {
            purl: purl.clone(),
            reason: CODE.to_string(),
        });
        note_warning(warnings, common, CODE, format!("{purl}: {what}."));
    }

    // In-run `scan --mode hosted --vex`: the bytes of deps THAT RUN confirmed
    // redirected live on the patch server until the next install, so their
    // verification against the local tree would spuriously fail
    // (package_not_found / not_applied). Exempt exactly those PURLs —
    // everything else above verified normally, including any stale ledger
    // record the run did not re-confirm (a reverted lockfile or a withdrawn
    // patch must not keep attesting).
    if !params.assume_applied.is_empty() {
        use socket_patch_core::utils::purl::strip_purl_qualifiers;
        // The confirmed purls come from the grant reference (unqualified —
        // `pkg:pypi/urllib3@1.26.18`) while the ledger records the API's
        // artifact-qualified purl (`…?artifact_id=py2-py3-none-any-whl`), so
        // match on the qualifier-stripped form.
        let exempt: std::collections::HashSet<&str> = params
            .assume_applied
            .iter()
            .map(|s| strip_purl_qualifiers(s))
            .collect();
        let is_exempt =
            |purl: &str| exempt.contains(strip_purl_qualifiers(purl)) && !mirror_refused(purl);
        outcome.failed.retain(|f| !is_exempt(&f.purl));
        for key in manifest.patches.keys() {
            if is_exempt(key) && !outcome.applied.iter().any(|p| p == key) {
                outcome.applied.push(key.clone());
            }
        }
    }

    // Positive evidence from a hosted probe takes precedence over an
    // assumed redirect or a healthy copy found in a different interpreter.
    if !params.known_stale.is_empty() {
        use socket_patch_core::utils::purl::strip_purl_qualifiers;
        let stale: std::collections::HashSet<&str> = params
            .known_stale
            .iter()
            .map(|purl| strip_purl_qualifiers(purl))
            .collect();
        let is_stale = |purl: &str| stale.contains(strip_purl_qualifiers(purl));
        outcome.applied.retain(|purl| !is_stale(purl));
        outcome.failed.retain(|failure| !is_stale(&failure.purl));
        outcome.failed.extend(
            manifest
                .patches
                .keys()
                .filter(|purl| is_stale(purl))
                .map(|purl| FailedPatch {
                    purl: purl.clone(),
                    reason: "stale_install".to_string(),
                }),
        );
    }
    // A copy no hosted probe could judge is never attested. A failure
    // already recorded (positive stale evidence above, or this run's own
    // verification) keeps its more specific reason.
    if !params.unjudged.is_empty() {
        use socket_patch_core::utils::purl::strip_purl_qualifiers;
        let unjudged: std::collections::HashSet<&str> = params
            .unjudged
            .iter()
            .map(|purl| strip_purl_qualifiers(purl))
            .collect();
        let is_unjudged = |purl: &str| unjudged.contains(strip_purl_qualifiers(purl));
        outcome.applied.retain(|purl| !is_unjudged(purl));
        let failed: std::collections::HashSet<String> = outcome
            .failed
            .iter()
            .map(|failure| failure.purl.clone())
            .collect();
        outcome.failed.extend(
            manifest
                .patches
                .keys()
                .filter(|purl| is_unjudged(purl) && !failed.contains(*purl))
                .map(|purl| FailedPatch {
                    purl: purl.clone(),
                    reason: STALE_INSTALL_UNVERIFIED.to_string(),
                }),
        );
    }

    // A Go replace that the go.work in effect overrides, ignores, or makes
    // conflict with another member's (#393, #458, #531) is not what the
    // build links, however intact its copy or pin: never attest it.
    if !common.is_global() {
        use socket_patch_core::utils::purl::build_golang_purl;
        use socket_patch_core::utils::purl_key::PurlKey;
        for issue in socket_patch_core::vendor::go_consumer_sync::workspace_audit(&common.cwd).await
        {
            let socket_patch_core::vendor::go_consumer_sync::GoSyncIssue::Workspace {
                module,
                version,
                conflict,
                ..
            } = &issue
            else {
                continue;
            };
            // Socket's own go.work replace overriding a leftover member pin
            // is what the build links; it passes its own selection gate
            // below, like any go.work replace.
            if matches!(
                conflict,
                socket_patch_core::vendor::go_workspace::WorkspaceConflict::WorkHosted { .. }
            ) {
                continue;
            }
            // PurlKey, not string equality: go.mod spells `+incompatible`
            // with a literal `+`, the manifest key with `%2B` (#484). Report
            // each omission under the record's own spelling.
            let wanted = PurlKey::new(&build_golang_purl(module, version));
            let (overridden, kept): (Vec<String>, Vec<String>) =
                std::mem::take(&mut outcome.applied)
                    .into_iter()
                    .partition(|p| PurlKey::new(p) == wanted);
            outcome.applied = kept;
            for purl in overridden {
                note_warning(warnings, common, issue.code(), format!("{purl}: {issue}"));
                outcome.failed.push(FailedPatch {
                    purl,
                    reason: GO_WORKSPACE_OVERRIDE.to_string(),
                });
            }
        }
    }

    // Go keys a replace by module AND version: a Socket replace (agent,
    // vendored or hosted) pinned to a version the build list does not select
    // is inert, and the build links the unpatched module however intact the
    // copy or pin (#391, #392, #509). go.mod + go.sum say which version the
    // build selects, and in a go.work workspace the module graph; never
    // attest a patch for another one, nor one a workspace may not select.
    if !common.is_global() {
        use socket_patch_core::utils::purl::build_golang_purl;
        use socket_patch_core::utils::purl_key::PurlKey;
        use socket_patch_core::vendor::go_build_list::{project_selection, Selection};
        let mut entries = Vec::new();
        let mut roots = socket_patch_core::vendor::go_workspace::module_roots(&common.cwd).await;
        // A go.work root's own replaces live in its go.work.
        if !roots.contains(&common.cwd)
            && socket_patch_core::vendor::go_workspace::root_work_file(&common.cwd).is_some()
        {
            roots.push(common.cwd.clone());
        }
        for root in roots {
            for entry in socket_patch_core::vendor::go_mod_edit::read_replace_entries(&root).await {
                entries.push((root.clone(), entry));
            }
        }
        // A go.work replace pins the whole workspace, and discovery attests
        // it like a go.mod one, so it passes the same selection gate.
        if let socket_patch_core::vendor::go_workspace::Loaded::Workspace(ws) =
            socket_patch_core::vendor::go_workspace::load(&common.cwd).await
        {
            for entry in ws.replaces() {
                entries.push((common.cwd.clone(), entry));
            }
        }
        for (root, entry) in entries {
            let Some(version) = entry.version.as_deref().filter(|_| entry.socket_owned()) else {
                continue;
            };
            let wanted = PurlKey::new(&build_golang_purl(&entry.module, version));
            if !outcome.applied.iter().any(|p| PurlKey::new(p) == wanted) {
                continue;
            }
            let why = match project_selection(&root, &entry.module, version).await {
                Some(Selection::Other(selected)) => format!(
                    "the build selects {} {selected}, so the replace pinned to {version} is \
                     ignored and the build links the unpatched module",
                    entry.module
                ),
                Some(Selection::ReplaceTarget(via)) => format!(
                    "the build uses {} {version} only as the replacement of {via}, and go \
                     doesn't apply a replace to a replacement, so the replace pinned to \
                     {version} is ignored and the build links the unpatched module",
                    entry.module
                ),
                Some(Selection::Unproven) => format!(
                    "nothing shows the build selects {} {version}: {}",
                    entry.module,
                    socket_patch_core::vendor::go_build_list::UNPROVEN_REASON
                ),
                Some(Selection::Unknown)
                    if socket_patch_core::vendor::go_workspace::resolve(&root)
                        != socket_patch_core::vendor::go_workspace::GoWork::None =>
                {
                    format!(
                        "the go.work workspace may build another version of {}: the go.mod \
                         of a module its build graph needs is in neither a replacement \
                         directory nor the module cache (`go mod download` fetches it), so \
                         nothing shows the replace pinned to {version} is the one go uses",
                        entry.module
                    )
                }
                _ => continue,
            };
            // Report each omission under the record's own spelling (`%2B`
            // for `+incompatible`, #484), not go.mod's.
            let (unselected, kept): (Vec<String>, Vec<String>) =
                std::mem::take(&mut outcome.applied)
                    .into_iter()
                    .partition(|p| PurlKey::new(p) == wanted);
            outcome.applied = kept;
            for purl in unselected {
                note_warning(
                    warnings,
                    common,
                    GO_VERSION_NOT_SELECTED,
                    format!("{purl}: {why}"),
                );
                outcome.failed.push(FailedPatch {
                    purl,
                    reason: GO_VERSION_NOT_SELECTED.to_string(),
                });
            }
        }
    }

    // A natively vendored build compiles vendor/, not the replacement the
    // checks above verified: attest a Go patch only when the vendor tree go
    // selects carries it too. Local only, like the checks above, and after
    // them, so a more specific reason wins; `--no-verify` skips it with the
    // rest of the hashing; and a purl an in-run hosted redirect just
    // confirmed stays exempt (its bytes arrive with the next vendoring, which
    // the run's own consumer-sync warning names).
    if !common.is_global() && !params.no_verify {
        use socket_patch_core::utils::purl::strip_purl_qualifiers;
        use socket_patch_core::vendor::go_consumer_sync::{
            patched_go_mod_hash, verify_native_vendor, NATIVE_VENDOR_CODE,
        };
        let exempt: HashSet<&str> = params
            .assume_applied
            .iter()
            .map(|s| strip_purl_qualifiers(s))
            .collect();
        let mut kept = Vec::new();
        for purl in std::mem::take(&mut outcome.applied) {
            let Some(record) = manifest
                .patches
                .get(&purl)
                .filter(|_| !exempt.contains(strip_purl_qualifiers(&purl)))
            else {
                kept.push(purl);
                continue;
            };
            let mut verdict =
                verify_native_vendor(&common.cwd, &purl, record, &HashMap::new()).await;
            // A vendored or hosted checkout may keep no local copy of the
            // patched go.mod its dependency check needs: fetch it.
            if verdict.is_err() {
                if let Some(hash) = patched_go_mod_hash(record) {
                    if let Some(text) = patched_blob(common, params, hash)
                        .await
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                    {
                        let known = HashMap::from([(hash.to_string(), text)]);
                        verdict = verify_native_vendor(&common.cwd, &purl, record, &known).await;
                    }
                }
            }
            match verdict {
                Ok(()) => kept.push(purl),
                Err(detail) => {
                    note_warning(
                        warnings,
                        common,
                        NATIVE_VENDOR_CODE,
                        format!("{purl}: {detail}"),
                    );
                    outcome.failed.push(FailedPatch {
                        purl,
                        reason: NATIVE_VENDOR_CODE.to_string(),
                    });
                }
            }
        }
        outcome.applied = kept;
    }

    // What the checks above verified is what the project's own package
    // manager uses. Where a Bazel hub builds the package from a lock, that
    // is another copy, and the last word: every form of the command comes
    // through here, `--no-verify` and the in-run ones included. A run told
    // that the installed tree is what ships (`--no-bazel`) skips the step.
    let affected = unbuilt_by_bazel(&mut outcome, &plan, common, params, warnings).await;

    // The plan's gate omissions (record_unavailable / record_mismatch /
    // vendor_unwired / redirect_unwired / wiring_conflict) join the omission
    // channel so they surface as per-purl `skipped` events like any
    // verification failure.
    outcome.failed.extend(plan.gated.iter().cloned());

    // A multi-release jar that holds a patched class again per Java
    // release, without the patch (#2199): the skip carries the code, this
    // says which jar and which copy. Only for a purl still omitted for it.
    // (A vendored jar's is a note of the plan.)
    //
    // A hosted pin is judged only where this run read its jar, which is
    // the gap every installed evidence of a hosted pin has: a pin whose
    // suffixed jar no local cache holds is attested from the pin (the
    // lockfile basis above), and so is a pin this very run wrote or
    // confirmed (`assume_applied`), whatever a cache holds. Neither reads
    // the jar, so neither sees such a copy; nothing downloads it to look.
    // The contract and `docs/ecosystems.md` say so.
    for (purl, what) in std::mem::take(&mut outcome.multi_release_copies) {
        const CODE: &str = socket_patch_core::vex::MULTI_RELEASE_UNPATCHED_COPY;
        let omitted = |f: &FailedPatch| f.purl == purl && f.reason == CODE;
        if outcome.failed.iter().any(omitted) {
            note_warning(warnings, common, CODE, format!("{purl}: {what}."));
        }
    }

    // Vendored disclosure: the committed artifact verified (the attestation
    // stands — the plan only takes the vendored basis for an artifact a
    // discovered lockfile / config reference, or the JVM wiring check, shows
    // wired in) but the LIVE installed tree is present and running different
    // bytes. Say so — a build that bypasses the vendor wiring is unpatched
    // until the next package-manager install.
    // A Hatch env is never resynced by an install: Hatch keeps a present
    // release (#335), so name the remedy that recreates it.
    let hatch_note = if outcome.vendored_out_of_sync.is_empty() || common.is_global() {
        String::new()
    } else {
        match socket_patch_core::crawlers::hatch_env::hatch_environments(&common.cwd)
            .await
            .as_slice()
        {
            [] => String::new(),
            envs => format!(
                " A Hatch environment keeps an installed release on the next `hatch run`; \
                 recreate it instead ({}).",
                envs.iter()
                    .map(|env| format!("`hatch env remove {}`", env.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    };
    // PDM < 2.11 keeps an installed release on `pdm sync` (#641): a
    // package its pdm.lock wires gets the remedy that resyncs it.
    let pdm_lock = if outcome.vendored_out_of_sync.is_empty() || common.is_global() {
        None
    } else {
        socket_patch_core::vendor::pypi_pdm::stale_install_lock(&common.cwd).await
    };
    for purl in &outcome.vendored_out_of_sync {
        let pdm_note = pdm_lock
            .as_ref()
            .and_then(|lock| socket_patch_core::vendor::pypi_pdm::stale_install_note(lock, purl))
            .map(|note| format!(" {note}"))
            .unwrap_or_default();
        note_warning(
            warnings,
            common,
            "vendored_tree_out_of_sync",
            vendored_out_of_sync_detail(
                purl,
                &outcome
                    .vendored_out_of_sync_copies
                    .iter()
                    .filter(|(drifted, _)| drifted == purl)
                    .map(|(_, copy)| copy.as_path())
                    .collect::<Vec<_>>(),
                &format!("{hatch_note}{pdm_note}"),
            ),
        );
    }

    // `failed` is built by iterating the record view's HashMap: without a
    // sort the omission order (stderr, the error list and the JSON
    // `skipped` events) changes run to run.
    outcome
        .failed
        .sort_by(|a, b| (&a.purl, &a.reason).cmp(&(&b.purl, &b.reason)));
    // The advisories first (they say why), then what was left out.
    flush_warnings(common, params, warnings);
    if !common.silent && !common.json {
        for line in omission_lines(&outcome.failed, common.verbose) {
            eprintln!("{line}");
        }
    }

    let opts = BuildOptions {
        product_id,
        doc_id: doc_id
            .map(str::to_string)
            .unwrap_or_else(|| format!("urn:uuid:{}", uuid::Uuid::new_v4())),
        author: "Socket".to_string(),
        tooling: Some(format!("socket-patch {}", env!("CARGO_PKG_VERSION"))),
    };

    // `--no-verify` declared these applied with nothing checked on disk. The
    // purls an in-run hosted redirect confirmed are attested from that run's
    // own evidence in either mode, so they are not among them.
    let unverified: Vec<String> = if params.no_verify {
        use socket_patch_core::utils::purl::strip_purl_qualifiers;
        let confirmed: HashSet<&str> = params
            .assume_applied
            .iter()
            .map(|purl| strip_purl_qualifiers(purl))
            .collect();
        outcome
            .applied
            .iter()
            .filter(|purl| !confirmed.contains(strip_purl_qualifiers(purl)))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    // The omitted patches a hosted pin wires, with the pin's patch.
    let hosted_pins_of = |failed: &[FailedPatch]| -> Vec<(String, String)> {
        failed
            .iter()
            .filter_map(|f| {
                let wiring = plan.hosted.get(&f.purl)?;
                Some((f.purl.clone(), wiring.uuid.clone()))
            })
            .collect()
    };
    let doc = match build_document_with(
        manifest,
        &Attested {
            applied: &outcome.applied,
            vendored: &outcome.vendored,
            redirected,
            unverified: &unverified,
            // A package no installed build of which holds any file of
            // its patch: not affected because the code is not there.
            code_not_present: &outcome.code_not_present,
            affected: &affected,
        },
        &opts,
    ) {
        Some(doc) => doc,
        None => {
            track_vex_failed("no_applicable_patches", &params.telemetry(common)).await;
            let message = "No applied patches with vulnerability metadata to attest.".to_string();
            let hosted = hosted_pins_of(&outcome.failed);
            return Err(VexGenError {
                code: "no_applicable_patches",
                message,
                failed: outcome.failed,
                hosted,
                warnings: Vec::new(),
            });
        }
    };

    // Trusting the records is the caller's choice, but never a silent one:
    // the document marks each such statement, and the run says how many.
    if !unverified.is_empty() {
        let unverified: HashSet<&str> = unverified.iter().map(String::as_str).collect();
        let marked = doc
            .statements
            .iter()
            .filter(|statement| {
                statement
                    .products
                    .iter()
                    .flat_map(|product| &product.subcomponents)
                    .any(|component| unverified.contains(component.id.as_str()))
            })
            .count();
        let total = doc.statements.len();
        note_warning(
            warnings,
            common,
            "vex_not_verified",
            format!(
                "{marked} of {total} VEX {} emitted without on-disk verification of the patch \
                 ({}, or SOCKET_VEX_NO_VERIFY in the environment): nothing checked that the \
                 patched files are in place, and each such impact statement ends with \
                 \"{}\". Run without it to attest only what is verified.",
                if total == 1 {
                    "statement was"
                } else {
                    "statements were"
                },
                params.flag("no-verify"),
                NOT_VERIFIED_SUFFIX.trim_start_matches("; "),
            ),
        );
    }

    let serialized = match if params.compact {
        serde_json::to_string(&doc)
    } else {
        serde_json::to_string_pretty(&doc)
    } {
        Ok(s) => s,
        Err(e) => return Err(fail(common, params, "serialize_failed", e.to_string()).await),
    };

    // Write. The file gets the same trailing newline `println!` gives the
    // stdout form, so `cat out.json` does not glue the prompt to the `}`.
    let wrote_to_file = match &params.output {
        Some(_) if params.dry_run => false,
        Some(path) => {
            let bytes = format!("{serialized}\n");
            if let Err(e) =
                socket_patch_core::utils::fs::write_user_output(path, bytes.as_bytes()).await
            {
                // The raw io::Error names neither the file nor the operation.
                return Err(fail(
                    common,
                    params,
                    "write_failed",
                    format!("Failed to write VEX document to {}: {e}", path.display()),
                )
                .await);
            }
            true
        }
        None => {
            println!("{serialized}");
            false
        }
    };

    track_vex_generated(
        doc.statements.len(),
        "openvex-0.2.0",
        if params.output.is_some() {
            "file"
        } else {
            "stdout"
        },
        &params.telemetry(common),
    )
    .await;

    let says_affected = |st: &&socket_patch_core::vex::Statement| st.status == Status::Affected;
    Ok(VexWriteSummary {
        statements: doc.statements.len(),
        affected: doc.statements.iter().filter(says_affected).count(),
        hosted: hosted_pins_of(&outcome.failed),
        failed: outcome.failed,
        doc,
        warnings: Vec::new(),
        wrote_file: wrote_to_file,
    })
}

/// The installed copies VEX judges per purl: every copy, except for a
/// Maven purl, whose copies are every one a build consumes ([`JvmScope`]):
/// `~/.m2` (unless this Gradle-only build never reads it — `mavenLocal()`
/// declared or undetermined keeps it), each Gradle cache and the read-only
/// cache, all re-hashed at VEX time. A Gradle version dir holding none of
/// the record's files (a pom-only entry, another classifier) is not an
/// install of it and is dropped, as apply does. One holding only some of
/// them is kept: the keys it lacks verify as not found, so the statement
/// is withheld while the build loads the held (unpatched) jar.
pub(crate) async fn vex_copy_sets(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    copies: &HashMap<String, Vec<PathBuf>>,
) -> HashMap<String, Vec<PathBuf>> {
    use socket_patch_core::crawlers::gradle_cache::{expands, installed_copies_detailed};
    use socket_patch_core::patch::jvm_jar::{self, RecordShape};
    let holds = |purl: &str, path: &PathBuf| {
        let Some(record) = manifest.patches.get(purl) else {
            return true;
        };
        // A Gradle version dir or an Ivy artifact dir holding none of the
        // record's files is no copy of it.
        if !expands(path) {
            return true;
        }
        match jvm_jar::classify(purl, &record.files) {
            RecordShape::Members { jar_leaf } => !jvm_jar::jar_copies(path, &jar_leaf).is_empty(),
            RecordShape::Leaf => !installed_copies_detailed(path, &record.files)
                .targets
                .is_empty(),
        }
    };
    let maven = copies.keys().any(|p| p.starts_with("pkg:maven/"));
    let scope = if maven {
        Some(JvmScope::of(common).await)
    } else {
        None
    };
    let mut sets: HashMap<String, Vec<PathBuf>> = copies
        .iter()
        .map(|(purl, paths)| {
            let paths = match scope.as_ref().filter(|_| purl.starts_with("pkg:maven/")) {
                Some(scope) => {
                    let split = scope.split(paths);
                    split
                        .consumed
                        .into_iter()
                        .chain(split.read_only)
                        .filter(|p| holds(purl, p))
                        .collect()
                }
                None => paths.clone(),
            };
            (purl.clone(), paths)
        })
        .collect();
    narrow_gem_variant_copies(manifest, &mut sets).await;
    sets
}

/// The installed copies a hosted purl is judged by: `copies` (every copy
/// of every purl), with each gem's taken from `by_build`, the sets the
/// record check uses ([`narrow_gem_variant_copies`]).
///
/// A gem fix has one patch per platform gem, each with bytes of its own,
/// and a lock can name several of them (`nokogiri (1.19.3)` beside
/// `nokogiri (1.19.3-x86_64-linux-gnu)`) where a machine installs one. The
/// installed copy is that one gem's: judged by the patch of another build
/// it matches neither the original nor the patched content.
fn with_gem_copies_by_build(
    copies: &HashMap<String, Vec<PathBuf>>,
    by_build: &HashMap<String, Vec<PathBuf>>,
) -> HashMap<String, Vec<PathBuf>> {
    copies
        .iter()
        .map(|(purl, paths)| {
            let paths = by_build
                .get(purl)
                .filter(|_| purl.starts_with("pkg:gem/"))
                .unwrap_or(paths);
            (purl.clone(), paths.clone())
        })
        .collect()
}

/// The gem a gem patch purl is a build of: the purl without its
/// qualifiers. Any other purl as it is.
fn gem_of_build(purl: &str) -> &str {
    match purl.starts_with("pkg:gem/") {
        true => socket_patch_core::utils::purl::strip_purl_qualifiers(purl),
        false => purl,
    }
}

/// The gems ([`gem_of_build`]) with a build in `failed` that an installed
/// copy failed on: any reason but `package_not_found`.
fn gems_with_a_failing_build(failed: &[FailedPatch]) -> HashSet<String> {
    failed
        .iter()
        .filter(|f| f.purl.starts_with("pkg:gem/") && f.reason != "package_not_found")
        .map(|f| gem_of_build(&f.purl).to_string())
        .collect()
}

/// RubyGems: give each qualified variant key (`?platform=`…) only the
/// copies holding its distribution. One gem home can hold several builds of
/// a version (`x-1.0/` beside `x-1.0-x86_64-linux/`, #1092), each patched
/// with its own variant, but the dispatch hands every key every copy, so
/// each key would be judged against the other build's bytes and never
/// attested. A copy holding no variant stays on every key, so the
/// statement is withheld while that build is unaccounted for (`apply
/// --check` reports it as `no_matching_variant`). An unqualified singleton
/// names no distribution and keeps every copy.
async fn narrow_gem_variant_copies(
    manifest: &PatchManifest,
    sets: &mut HashMap<String, Vec<PathBuf>>,
) {
    use socket_patch_core::manifest::schema::PatchFileInfo;
    use socket_patch_core::patch::apply::select_installed_variants;
    use socket_patch_core::utils::purl::strip_purl_qualifiers;
    let mut groups: std::collections::BTreeMap<&str, Vec<&String>> = Default::default();
    for purl in sets.keys() {
        if purl.starts_with("pkg:gem/") {
            groups
                .entry(strip_purl_qualifiers(purl))
                .or_default()
                .push(purl);
        }
    }
    let mut narrowed: Vec<(String, Vec<PathBuf>)> = Vec::new();
    for (base, mut keys) in groups {
        if keys.len() == 1 && keys[0] == base {
            continue;
        }
        keys.sort();
        let variants: Vec<(&str, &HashMap<String, PatchFileInfo>)> = keys
            .iter()
            .filter_map(|k| manifest.patches.get(*k).map(|r| (k.as_str(), &r.files)))
            .collect();
        let mut paths: Vec<&PathBuf> = keys.iter().flat_map(|k| &sets[*k]).collect();
        paths.sort();
        paths.dedup();
        let mut kept: HashMap<&str, Vec<PathBuf>> = HashMap::new();
        for path in paths {
            let matched = select_installed_variants(path, &variants).await;
            if matched.is_empty() {
                for (key, _) in &variants {
                    kept.entry(*key).or_default().push(path.clone());
                }
            }
            for idx in matched {
                kept.entry(variants[idx].0).or_default().push(path.clone());
            }
        }
        for (key, _) in &variants {
            let paths = kept.remove(*key).unwrap_or_default();
            narrowed.push((key.to_string(), paths));
        }
    }
    sets.extend(narrowed);
}

/// The derived-cache check [`withhold_unpatched_jvm_copies`] runs per hash
/// directory: `socket_patch_core::patch::jvm_jar::derived_copies_in`.
type DerivedCopiesIn = fn(
    &socket_patch_core::patch::jvm_jar::DerivedCache,
    &Path,
    &str,
) -> Option<socket_patch_core::patch::jvm_jar::DerivedVerdict>;

/// Maven / Gradle: withhold the statement of every purl a build may still
/// load unpatched, naming the copy (`vex_gradle_unpatched_copy`): a copy
/// the record check found unpatched while others are patched, and — for
/// an attested purl — any copy Gradle derived from the pristine jar outside
/// `files-2.1` (`caches/transforms-*`, `jars-*`) or one older than the
/// patched jar that cannot be matched to it. A derived-cache walk cut
/// short is a warning (`vex_gradle_derived_cache_unchecked`), not a reason
/// to withhold; a check that did not finish at all (its task panicked)
/// withholds the purl (`vex_gradle_derived_cache_check_failed`), because
/// nothing it would have found is known.
async fn withhold_unpatched_jvm_copies(
    outcome: &mut VerifyOutcome,
    manifest: &PatchManifest,
    copies: &HashMap<String, Vec<PathBuf>>,
    hosted: &std::collections::BTreeMap<String, crate::commands::vex_sources::HostedWiring>,
    derived_copies_in: DerivedCopiesIn,
    common: &GlobalArgs,
    warnings: &mut Vec<RunWarning>,
) {
    use socket_patch_core::crawlers::gradle_cache::{self, is_gradle_version_dir};
    use socket_patch_core::patch::jvm_jar::{self, RecordShape};

    // A Gradle version dir or an Ivy artifact dir expands into several
    // directories, so even a lone copy can be partly unpatched: name it.
    let mut unpatched = std::mem::take(&mut outcome.unpatched_copies);
    unpatched.retain(|(purl, path)| {
        gradle_cache::expands(path) || copies.get(purl).is_some_and(|c| c.len() > 1)
    });
    let mut derived: Vec<(String, PathBuf)> = Vec::new();
    let mut unchecked: Vec<String> = Vec::new();
    let mut check_failed: Vec<(String, PathBuf, String)> = Vec::new();
    let cache = jvm_jar::DerivedCache::default();
    for purl in &outcome.applied {
        let (Some(record), Some(paths)) = (manifest.patches.get(purl), copies.get(purl)) else {
            continue;
        };
        if !purl.starts_with("pkg:maven/") || hosted.contains_key(purl) {
            continue;
        }
        let leaves: Vec<String> = match jvm_jar::classify(purl, &record.files) {
            RecordShape::Members { jar_leaf } => vec![jar_leaf],
            RecordShape::Leaf => record
                .files
                .keys()
                .map(|k| k.trim_start_matches("package/").to_string())
                .filter(|k| k.ends_with(".jar"))
                .collect(),
        };
        for path in paths.iter().filter(|p| is_gradle_version_dir(p)) {
            for leaf in &leaves {
                for dir in jvm_jar::jar_copies(path, leaf) {
                    let (leaf, cache) = (leaf.clone(), cache.clone());
                    let checked = dir.clone();
                    let check = move || derived_copies_in(&cache, &dir, &leaf);
                    let verdict = match tokio::task::spawn_blocking(check).await {
                        Ok(Some(verdict)) => verdict,
                        // Not a writable Gradle hash dir: nothing is
                        // derived from it.
                        Ok(None) => continue,
                        // The check died, so what it would have found is
                        // unknown: never a clean verdict.
                        Err(e) => {
                            check_failed.push((purl.clone(), checked, e.to_string()));
                            continue;
                        }
                    };
                    derived.extend(
                        verdict
                            .stale
                            .into_iter()
                            .chain(verdict.unverified)
                            .map(|p| (purl.clone(), p)),
                    );
                    if verdict.incomplete {
                        unchecked.push(purl.clone());
                    }
                }
            }
        }
    }
    let withheld: std::collections::BTreeSet<String> = derived
        .iter()
        .map(|(purl, _)| purl)
        .chain(check_failed.iter().map(|(purl, ..)| purl))
        .cloned()
        .collect();
    outcome.applied.retain(|purl| !withheld.contains(purl));
    outcome
        .failed
        .extend(withheld.iter().map(|purl| FailedPatch {
            purl: purl.clone(),
            reason: "gradle_unpatched_copy".to_string(),
        }));
    // A walk cut short (a huge Android/Kotlin transforms cache) proves
    // nothing either way: said, not withheld — every copy it did reach was
    // judged above.
    unchecked.sort();
    unchecked.dedup();
    for purl in unchecked {
        note_warning(
            warnings,
            common,
            "vex_gradle_derived_cache_unchecked",
            format!(
                "{purl}: Gradle's derived caches (caches/transforms-*, jars-*) are too large to \
                 check completely; a copy derived from the unpatched jar there would not be \
                 seen (`gradle --stop` and clearing them removes any)."
            ),
        );
    }
    check_failed.sort();
    check_failed.dedup();
    for (purl, dir, error) in check_failed {
        note_warning(
            warnings,
            common,
            "vex_gradle_derived_cache_check_failed",
            format!(
                "{purl}: checking Gradle's derived caches for copies of {} failed ({error}); \
                 a copy derived from the unpatched jar cannot be ruled out, so no statement is \
                 emitted (`gradle --stop` and clearing caches/transforms-* and jars-* removes \
                 any).",
                dir.display()
            ),
        );
    }
    unpatched.extend(derived);
    unpatched.sort();
    unpatched.dedup();
    for (purl, path) in unpatched {
        note_warning(
            warnings,
            common,
            "vex_gradle_unpatched_copy",
            format!(
                "{purl}: {} is a copy a build may still load and it does not carry the patch; \
                 no statement is emitted until every copy does (run `socket-patch apply`, or \
                 `gradle --stop` and clear Gradle's derived caches).",
                path.display()
            ),
        );
    }
}

/// A global Go patch rewrites the module cache in place, so a tool built
/// from it with `go install` before the patch still runs the unpatched code
/// however intact the cache copy is (#422): never attest it while such a
/// tool remains. `go` missing from `PATH` (nothing can be checked) is said,
/// not withheld.
async fn withhold_stale_go_tools(
    outcome: &mut VerifyOutcome,
    manifest: &PatchManifest,
    copies: &HashMap<String, Vec<PathBuf>>,
    common: &GlobalArgs,
    warnings: &mut Vec<RunWarning>,
) {
    use socket_patch_core::utils::go_installed_tools::{audit, PatchedModule};
    use socket_patch_core::utils::purl::parse_golang_purl;
    let mut patched = Vec::new();
    let mut dirs = Vec::new();
    for purl in &outcome.applied {
        let (Some(record), Some(paths)) = (manifest.patches.get(purl), copies.get(purl)) else {
            continue;
        };
        for dir in paths {
            // An attested copy's patched files are there to date it.
            let files = record.files.keys().map(String::as_str);
            if let Some(module) = PatchedModule::of_copy(purl, dir, files) {
                patched.push(module);
                dirs.push(dir.clone());
            }
        }
    }
    let (notes, stale) = audit(patched, dirs).await;
    for (code, detail) in notes {
        note_warning(warnings, common, &code, detail);
    }
    let stale: HashSet<(String, String)> =
        stale.into_iter().map(|t| (t.module, t.version)).collect();
    let (withheld, kept): (Vec<String>, Vec<String>) = std::mem::take(&mut outcome.applied)
        .into_iter()
        .partition(|purl| {
            parse_golang_purl(purl)
                .is_some_and(|(m, v)| stale.contains(&(m.into_owned(), v.into_owned())))
        });
    outcome.applied = kept;
    outcome
        .failed
        .extend(withheld.into_iter().map(|purl| FailedPatch {
            purl,
            reason: GO_INSTALLED_TOOL_STALE.to_string(),
        }));
}

/// Run warning: the files of the project's Bazel workspace show that Bazel
/// builds the package from a file that does not hold the patch, so the
/// document says `affected` of it.
const BAZEL_NOT_IN_BUILD: &str = "vex_bazel_not_in_build";

/// The `reason` of the `skipped` event `vex --json` reports for a package
/// of such a statement.
const AFFECTED_REASON: &str = "attested as affected, not as patched: Bazel does not build the \
    patched copy of this package; the run warning names what it builds from";

/// In a Bazel workspace, a hub of aspect_rules_js, rules_python,
/// rules_ruby, rules_rust, rules_csharp or rules_jvm_external builds a
/// package from the lock a workspace file names, never from the copy a
/// package manager installed (a jar of the Maven local repository only at
/// the lock's sha256), and rules_python builds nothing from a line
/// that points at a copy under `.socket/vendor`
/// ([`socket_patch_core::bazel::built`]). A patch that is
/// only in such a copy is in no build of Bazel's, so its package is not
/// attested as patched: it leaves `outcome.applied` and is returned with
/// what to do about it, for statements that say `affected`
/// ([`build_document_with_affected`]). A run warning tells a person the
/// same. Nothing is omitted for this, so a document is always written.
/// The package also leaves `outcome.vendored_out_of_sync`: that warning
/// says the attestation is based on the committed copy and to install
/// again, where the statement now says to revert the copy.
///
/// A hosted pin is left alone, and so is everything outside a Bazel
/// workspace, in a `--global` run, or behind workspace files that cannot
/// be read with certainty: the statement stays the one of a project
/// without Bazel. So is a patch whose record names no advisory: no run
/// writes a statement for it, and it is left out for that reason alone.
/// A Maven patch is asked about whichever mode recorded it: no file of a
/// project decides what a rules_jvm_external hub fetches, so a pin of a
/// `pom.xml` or a Gradle file, and a copy vendored for such a build, are
/// in the Bazel build only through an entry of the root `MODULE.bazel`.
///
/// With `--no-bazel` / `--vex-no-bazel` (`params.no_bazel`) the user has
/// said that the document is about the installed tree, which is what the
/// repository ships, and not about what Bazel builds: the step returns
/// before it opens a file, and the run is the one of the same checkout
/// without its Bazel files.
///
/// One project is asked about, `common.cwd`: it is where the installed
/// copies were looked for, and it is the manifest's project, whose files
/// the pins of a vendored copy are from. `vex` runs in that project, and
/// every host command refuses a `--manifest-path` in another one.
async fn unbuilt_by_bazel(
    outcome: &mut VerifyOutcome,
    plan: &Plan,
    common: &GlobalArgs,
    params: &VexBuildParams,
    warnings: &mut Vec<RunWarning>,
) -> Vec<(String, String)> {
    if params.no_bazel || common.is_global() {
        return Vec::new();
    }
    let patched = |purl: &String| {
        let record = plan.view.patches.get(purl)?;
        // A wheel committed as a download cache of Bazel is pinned in the
        // file the hub reads as a hosted pin is: by its URL and sha256.
        let cached = plan.vendor_entries.get(purl);
        let cached = cached
            .is_some_and(|entry| socket_patch_core::vendor::pypi_distdir::line_of(entry).is_some());
        let hosted = plan.hosted.contains_key(purl) && !purl.starts_with(MAVEN);
        let pinned = cached || hosted;
        let judged = !pinned && !record.vulnerabilities.is_empty();
        judged.then(|| Patched {
            purl: purl.clone(),
            uuid: record.uuid.clone(),
            pins: plan.vendor_pins.get(purl).cloned(),
        })
    };
    let mut packages: Vec<Patched> = outcome.applied.iter().filter_map(patched).collect();
    // The applied set is in the order of a hash map: warn in one order.
    packages.sort_by(|a, b| a.purl.cmp(&b.purl));
    let calls = unbuilt(&common.cwd, packages.clone()).await;
    let mut affected = Vec::new();
    for (package, call) in packages.into_iter().zip(calls) {
        let Some(call) = call else { continue };
        let action = bazel_build_action(&package, &call);
        let detail = format!("{}: the VEX document says affected. {action}", package.purl);
        note_warning(warnings, common, BAZEL_NOT_IN_BUILD, detail);
        outcome.applied.retain(|purl| *purl != package.purl);
        let drifted = &mut outcome.vendored_out_of_sync;
        drifted.retain(|purl| *purl != package.purl);
        affected.push((package.purl, action));
    }
    affected
}

/// The start of a Maven purl.
const MAVEN: &str = "pkg:maven/";

/// The action statement for `package`, whose patch Bazel does not build:
/// what `call` builds the package from, and what to run so that the build
/// holds the patch. For an installed copy that is the hub's own remedy
/// ([`Unbuilt::remedy`]). Hosted and vendored mode write in the project
/// they run in, so it names the directory of the lock, and for a Maven jar
/// the Bazel root, where the patch of a hub is written, or what keeps
/// those modes from writing it.
///
/// For an installed copy it ends with the way out of a repository that
/// ships the installed tree and keeps the hub for something else: the
/// option, in both spellings, since the statement is the same whichever
/// command wrote the document. A Maven patch has the same statement in
/// every mode, a committed copy included, in words that hold for each:
/// the patch is in what Maven or Gradle builds from, and that build is
/// what such a repository ships. Not for a committed PyPI copy: there the
/// build is broken or takes the registry's package, and the installed tree
/// is not the patched one either.
fn bazel_build_action(package: &Patched, call: &Unbuilt) -> String {
    let Patched { purl, uuid, pins } = package;
    let Unbuilt {
        call: tag,
        file,
        line,
        lock,
        remedy,
    } = call;
    let maven = purl.starts_with(MAVEN);
    let (only, ships) = match maven {
        true => (
            "what Maven or Gradle builds from",
            "what Maven or Gradle builds",
        ),
        false => ("the installed copy", "the installed tree"),
    };
    match pins.as_ref().filter(|_| !maven) {
        None => format!(
            "Bazel builds this package from {lock} (`{tag}`, {file}:{line}), which does not \
             name Socket patch {uuid}: the patch is only in {only}. {remedy} If what you ship \
             is {ships} and not what Bazel builds, pass `--no-bazel` (`--vex-no-bazel` on scan, \
             apply and vendor)."
        ),
        Some(_) => format!(
            "Bazel builds no package from the line of {lock} that points at the copy of Socket \
             patch {uuid} under .socket/vendor (`{tag}`, {file}:{line}): the build fails, or \
             takes the registry's package. Run `socket-patch vendor --revert`, then \
             `socket-patch scan --mode hosted`."
        ),
    }
}

/// The `vendored_tree_out_of_sync` detail for `purl`. `copies` are the
/// installed copies that drifted, `notes` the manager-specific remedies
/// (Hatch, PDM) appended to the generic one.
///
/// A gem gets its own wording (#2076). Once Bundler's lock takes the gem
/// from the vendored path, Bundler loads that directory and installs
/// nothing for the gem, so the registry copy an earlier install left in a
/// gem home stays as it is: "re-run your install" never clears the warning.
/// The copy is still disclosed, because a load outside that Bundler setup
/// runs it. The remedies are described, not spelled as a command: the purl
/// comes from committed files, and which `gem uninstall` flags work depends
/// on the gem home.
fn vendored_out_of_sync_detail(purl: &str, copies: &[&Path], notes: &str) -> String {
    use socket_patch_core::utils::purl::strip_purl_qualifiers;
    if !strip_purl_qualifiers(purl).starts_with("pkg:gem/") || copies.is_empty() {
        return format!(
            "{purl}: the installed tree does not match its vendored artifact; the \
             attestation is based on the committed .socket/vendor artifact (the project's \
             lockfile or package-manager config wires it in), but the live tree carries \
             different bytes — re-run your package manager's install to resync it.{notes}"
        );
    }
    let copies: Vec<String> = copies.iter().map(|p| p.display().to_string()).collect();
    format!(
        "{purl}: an installed copy of this gem does not match the vendored artifact ({}). \
         Bundler's lock takes the gem from the committed .socket/vendor path, which the \
         attestation is based on, so a Bundler run of that lock loads the patched copy, and \
         `bundle install` neither replaces nor removes what an earlier install left in a \
         gem home. Code that loads the gem outside that Bundler setup still runs such a \
         copy (plain `ruby`, or RubyGems activating a default gem before Bundler runs). \
         `bundle clean` prunes it from the project's own bundle path; in any other gem \
         home, `gem uninstall` it there if no other project uses it (a default gem that \
         ships with Ruby cannot be uninstalled).",
        copies.join(", ")
    )
}

/// Record a run-level advisory: into `warnings`, which the `--json`
/// envelope carries in `warnings[]`. A human run prints it later, folded
/// with the others of its kind ([`flush_warnings`]): nothing prints while
/// the run works, so its status line stays whole, and forty advisories of
/// one kind are not forty lines. Under `--silent` only the envelope copy
/// survives (warnings are not errors). Built with [`RunWarning::new`], so
/// a discovery note that quotes a lock entry carries no credential of it.
fn note_warning(warnings: &mut Vec<RunWarning>, _common: &GlobalArgs, code: &str, detail: String) {
    warnings.push(RunWarning::new(code, detail));
}

/// How many advisories of one kind, and how many names, a human run
/// prints before it folds the rest (`--verbose` prints every one).
const SHOWN_OF_A_KIND: usize = 1;
const NAMES_SHOWN: usize = 3;

/// The human lines of `warnings`: each kind's first advisory in full,
/// then one line for the rest of that kind, naming the packages they are
/// about where each opens with one (`pkg:npm/glob@10.3.16: ...`).
/// `verbose` prints every advisory.
fn warning_lines(warnings: &[RunWarning], verbose: bool) -> Vec<String> {
    let mut kinds: Vec<(&str, Vec<&RunWarning>)> = Vec::new();
    for warning in warnings {
        match kinds.iter_mut().find(|(code, _)| *code == warning.code) {
            Some((_, of_kind)) => of_kind.push(warning),
            None => kinds.push((&warning.code, vec![warning])),
        }
    }
    let mut lines = Vec::new();
    for (_, of_kind) in kinds {
        let shown = if verbose {
            of_kind.len()
        } else {
            SHOWN_OF_A_KIND
        };
        lines.extend(
            of_kind
                .iter()
                .take(shown)
                .map(|warning| format!("Warning: {}", warning.detail)),
        );
        let rest = &of_kind[shown.min(of_kind.len())..];
        if rest.is_empty() {
            continue;
        }
        // The package each of the rest is about, when it says so up front.
        let purls: Vec<&str> = rest
            .iter()
            .filter_map(|warning| {
                let (purl, _) = warning.detail.split_once(": ")?;
                purl.starts_with("pkg:").then_some(purl)
            })
            .collect();
        let like = if rest.len() == 1 { "this" } else { "these" };
        lines.push(if purls.len() == rest.len() {
            format!(
                "  ... and {} more like {like}: {} (--verbose lists them all)",
                rest.len(),
                crate::ui::folded(&crate::ui::package_names(&purls), NAMES_SHOWN)
            )
        } else {
            format!(
                "  ... and {} more like {like} (--verbose lists them all)",
                rest.len()
            )
        });
    }
    lines
}

/// Print `warnings` to stderr the way a human run shows them
/// ([`warning_lines`]); nothing under `--json` (the envelope carries
/// them) or `--silent`.
fn print_warnings(common: &GlobalArgs, warnings: &[RunWarning]) {
    if common.silent || common.json {
        return;
    }
    for line in warning_lines(warnings, common.verbose) {
        eprintln!("{line}");
    }
}

/// Print the advisories recorded since the last flush ([`print_warnings`]).
/// Called where the run is about to print anyway: before its omissions,
/// and when generation ends.
fn flush_warnings(common: &GlobalArgs, params: &VexBuildParams, warnings: &[RunWarning]) {
    use std::sync::atomic::Ordering;
    let printed = params
        .warnings_printed
        .swap(warnings.len(), Ordering::Relaxed)
        .min(warnings.len());
    print_warnings(common, &warnings[printed..]);
}

/// True when `s` opens with an RFC 3986/3987 scheme
/// (`ALPHA *(ALPHA / DIGIT / "+" / "-" / ".") ":"`). A purl passes the same
/// test (`pkg:` is a scheme), so one check covers both halves of the help
/// text's "PURL/identifier" promise. Deliberately shallow — the goal is to
/// catch bare names like `my-app`, not to validate full IRIs.
fn has_iri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Read the manifest at `manifest_path`, then [`generate_vex`]. Manifest
/// read failures are wrapped as [`VexGenError`] so every caller gets a single
/// error channel. Used by the standalone `vex` command (file or stdout) and
/// the embedded `--vex` paths of `apply`/`vendor`/`scan` (always a file).
///
/// Failure contract: a run that ends in error leaves NO OpenVEX document at
/// the output path — including a stale one from a previous run. Attestation
/// semantics demand it: a pipeline reusing one `--output`/`--vex` path must
/// not ship yesterday's `not_affected` document for a tree this run could
/// no longer attest. See [`remove_stale_vex_doc`] for the deletion guard.
pub(crate) async fn generate_vex_from_manifest_path(
    common: &GlobalArgs,
    params: &VexBuildParams,
    manifest_path: &Path,
) -> Result<VexWriteSummary, VexGenError> {
    generate_vex_with_cleanup(common, params, manifest_path, false).await
}

/// Outcome of [`generate_vex_without_manifest`].
pub(crate) enum ManifestlessVex {
    /// Nothing references a patch anywhere (no manifest, no ledger record,
    /// no lockfile reference): the caller keeps its historical calm
    /// no-manifest exit 0. Carries the run's advisories (the lockfile-
    /// discovery diagnostics — an unparseable lock may be WHY nothing was
    /// found — and a removed stale document) for the `--json` envelope's
    /// `warnings[]`; human mode already printed them.
    NothingToAttest(Vec<RunWarning>),
    /// The document was written.
    Written(VexWriteSummary),
    /// Generation failed: the caller fails the command.
    Failed(VexGenError),
}

/// Embedded `--vex` for a command that found NO manifest (`apply`,
/// `vendor`): hosted and vendored patches are wired by the lockfiles and
/// the `.socket/vendor` ledgers, not the manifest, so a manifest-less
/// checkout can still have patches to attest and a requested document must
/// be written (or the command must fail). "Nothing to attest anywhere" is
/// [`ManifestlessVex::NothingToAttest`], not a failure: an ambient
/// `SOCKET_VEX` on a project that never used socket-patch must not start
/// failing installs, so it sends no failure telemetry. A stale document at
/// the output path is removed in that case too (same contract as
/// [`generate_vex_from_manifest_path`]: this run attested nothing, so
/// yesterday's `not_affected` must not survive at the path).
pub(crate) async fn generate_vex_without_manifest(
    common: &GlobalArgs,
    params: &VexBuildParams,
    manifest_path: &Path,
) -> ManifestlessVex {
    match generate_vex_with_cleanup(common, params, manifest_path, true).await {
        Ok(summary) => ManifestlessVex::Written(summary),
        Err(e) if e.code == "manifest_not_found" => ManifestlessVex::NothingToAttest(e.warnings),
        Err(e) => ManifestlessVex::Failed(e),
    }
}

/// [`generate_vex_from_manifest_path`]'s failure-cleanup wrapper, shared
/// with [`generate_vex_without_manifest`] (`calm_when_nothing`: see
/// [`generate_vex_from_manifest_path_inner`]). The run's advisories land on
/// the summary or the error either way.
async fn generate_vex_with_cleanup(
    common: &GlobalArgs,
    params: &VexBuildParams,
    manifest_path: &Path,
    calm_when_nothing: bool,
) -> Result<VexWriteSummary, VexGenError> {
    let mut warnings = Vec::new();
    let result = generate_vex_from_manifest_path_inner(
        common,
        params,
        manifest_path,
        calm_when_nothing,
        &mut warnings,
    )
    .await;
    match result {
        Ok(mut summary) => {
            flush_warnings(common, params, &warnings);
            summary.warnings = warnings;
            Ok(summary)
        }
        Err(mut e) => {
            // A dry run mutates nothing, a stale document included.
            if !params.dry_run {
                if let Some(path) = params.output.as_deref() {
                    if remove_stale_vex_doc(path).await {
                        warnings.push(stale_doc_removed(path));
                    }
                }
            }
            flush_warnings(common, params, &warnings);
            e.warnings = warnings;
            Err(e)
        }
    }
}

/// Delete a PRIOR run's OpenVEX document at `output` after a failed run.
/// Only a file that is recognizably OpenVEX ([`openvex_doc`]) is removed —
/// the guard keeps a mistyped `--output` pointing at an unrelated file from
/// being destroyed by an unrelated failure.
/// Removal errors are swallowed: the non-zero exit is the contract, the
/// deletion is hygiene. Returns whether a document was actually removed.
async fn remove_stale_vex_doc(path: &Path) -> bool {
    is_openvex_doc(path).await && tokio::fs::remove_file(path).await.is_ok()
}

/// Whether `path` is a regular file holding an OpenVEX document: the file
/// a failed run removes. A dry run asks this to say what the real run
/// would do.
async fn is_openvex_doc(path: &Path) -> bool {
    read_openvex_doc(path).await.is_some()
}

/// The bytes of the regular file at `path` when it holds an OpenVEX
/// document ([`openvex_doc`]).
async fn read_openvex_doc(path: &Path) -> Option<Vec<u8>> {
    // FIFO-safe read: `--vex` can name any path, and a plain read of a FIFO
    // there would block this failure path forever.
    let bytes = socket_patch_core::utils::fs::read_regular_to_bytes(path)
        .await
        .ok()?;
    openvex_doc(bytes)
}

/// `bytes` when they are an OpenVEX document: JSON whose `@context` is the
/// OpenVEX namespace, `https://openvex.dev/ns` or a version below it
/// (`https://openvex.dev/ns/v0.2.0`). Another URL that merely mentions
/// `openvex.dev` is some other file, which a failed run must not remove.
fn openvex_doc(bytes: Vec<u8>) -> Option<Vec<u8>> {
    const NAMESPACE: &str = "https://openvex.dev/ns";
    let doc = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let version = doc.get("@context")?.as_str()?.strip_prefix(NAMESPACE)?;
    (version.is_empty() || version.starts_with('/')).then_some(bytes)
}

/// [`generate_vex_from_manifest_path`] without the failure-cleanup wrapper.
///
/// Loads every attestation source — the manifest (a missing file is fine),
/// both `.socket/vendor` ledgers, and the project's lockfile references —
/// merges them into a [`Plan`] ([`vex_sources::plan`]), and hands that to
/// [`generate_vex`].
async fn generate_vex_from_manifest_path_inner(
    common: &GlobalArgs,
    params: &VexBuildParams,
    manifest_path: &Path,
    // `manifest_not_found` is the caller's calm no-op, not a failure: skip
    // the failure telemetry for it (see [`generate_vex_without_manifest`]).
    calm_when_nothing: bool,
    warnings: &mut Vec<RunWarning>,
) -> Result<VexWriteSummary, VexGenError> {
    // One load of the three stores; each keeps vex's strict posture below.
    let socket_patch_core::ledgers::LoadedLedgers {
        manifest,
        vendor,
        redirect,
    } = socket_patch_core::ledgers::LoadedLedgers::load(&common.project_root(), manifest_path)
        .await;
    let manifest_file = match manifest {
        Ok(m) => m,
        Err(e) => {
            // Core's text ("Failed to parse manifest JSON: ...") does not
            // say which file; in a workspace that matters.
            // The shared manifest-load mapping (#931); exit 2 stays vex's.
            let message = format!("{e} (in {})", manifest_path.display());
            let code = crate::json_envelope::manifest_load_error_code(&e);
            return Err(fail(common, params, code, message).await);
        }
    };
    let had_manifest_file = manifest_file.is_some();
    // The vendor ledger is an attestation input (records, and the entries
    // whose wiring liveness gates them), so a MALFORMED one is a hard error
    // (below). v5 hosted mode keeps no ledger: hosted references come from
    // the lockfiles, their records from the API. A pre-v5 redirect ledger
    // is read (never written) only as an extra local record source for the
    // pins it still describes, so a malformed one is an advisory: its
    // records are simply not consulted.
    let redirect = match redirect {
        Ok(state) => state,
        Err(corrupt) => {
            note_warning(
                warnings,
                common,
                "redirect_ledger_corrupt",
                format!(
                    "the pre-v5 redirect ledger {} is malformed ({}); its records were not \
                     consulted. socket-patch v5 no longer uses it: delete it, or restore it \
                     from version control.",
                    corrupt.path.display(),
                    corrupt.detail
                ),
            );
            None
        }
    };
    let vendor = match vendor {
        Ok(state) => state,
        Err(e) => {
            let message = format!(
                "The vendor ledger {} is unreadable ({e}); refusing to attest from a partial \
                 view. Restore it from version control or re-run `socket-patch vendor`.",
                socket_patch_core::vendor::VENDOR_STATE_REL
            );
            return Err(fail(common, params, "vendor_ledger_corrupt", message).await);
        }
    };
    // Rooted where the ledgers are (the manifest's project, `--cwd` for the
    // default layout; #745), and run under `--global` / `--global-prefix`
    // too: discovery is what gates the ledgers (core discover rule 11);
    // without it the raw-text fallbacks would decide a uuid a lockfile
    // mentions, attesting a commented-out or rejected pin.
    let discovery = crate::ui::busy(
        common,
        "Reading lockfiles",
        crate::commands::discover_wiring(common, &common.project_root()),
    )
    .await;
    for diag in &discovery.diagnostics {
        note_warning(warnings, common, diag.code, diag.detail.clone());
    }
    let sources = Sources {
        manifest: manifest_file.unwrap_or_else(PatchManifest::new),
        vendor,
        redirect,
        discovery,
        // Their records join a pre-v5 ledger's as the hosted record source.
        hosted_uuids: params.hosted_uuids.clone(),
        hosted_gem_fixes: params.hosted_gem_fixes.clone(),
    };
    if sources.is_empty() {
        // A discovery diagnostic (an unparseable lock, a rejected reference)
        // may be the only clue why nothing was found: the wrapper keeps the
        // run's warnings on the error.
        if !had_manifest_file {
            let message = format!(
                "Manifest not found at {}, and no hosted or vendored patch references were \
                 found in the project's lockfiles or .socket/vendor ledgers — nothing to \
                 attest.",
                manifest_path.display()
            );
            return Err(if calm_when_nothing {
                VexGenError {
                    code: "manifest_not_found",
                    message,
                    failed: Vec::new(),
                    hosted: Vec::new(),
                    warnings: Vec::new(),
                }
            } else {
                fail(common, params, "manifest_not_found", message).await
            });
        }
        return Err(fail(
            common,
            params,
            "no_patches",
            "Manifest is empty — nothing to attest.".to_string(),
        )
        .await);
    }
    let plan = vex_sources::plan(common, sources, &params.assume_applied, &params.api_client).await;
    generate_vex(common, params, plan, warnings).await
}

/// Fire `vex_failed` telemetry and build the matching [`VexGenError`].
/// Centralizes the "track then return error" pattern in [`generate_vex`].
/// Attribution follows the run's client when one exists, else the same
/// layered credential chain as `list` (flag / env / socket-cli
/// `config.json`), not the raw flags — a `socket login`-only user must not
/// report anonymously. See [`VexBuildParams::telemetry`].
async fn fail(
    common: &GlobalArgs,
    params: &VexBuildParams,
    code: &'static str,
    message: String,
) -> VexGenError {
    track_vex_failed(code, &params.telemetry(common)).await;
    VexGenError {
        code,
        message,
        failed: Vec::new(),
        hosted: Vec::new(),
        warnings: Vec::new(),
    }
}

/// Pick the product PURL from an explicit override or by filesystem
/// auto-detect. Auto-detect advisories (several project manifests) join
/// `warnings`. `flag` is how this run spells the override, for the error
/// that asks for it.
async fn resolve_product_id(
    common: &GlobalArgs,
    product: Option<&str>,
    flag: &str,
    warnings: &mut Vec<RunWarning>,
) -> Result<String, String> {
    // An empty (or whitespace-only) override means "unset". `Product::id` is
    // `skip_serializing_if = "String::is_empty"`, so passing it through would
    // write a spec-invalid document about a product with no identifier.
    // Surrounding whitespace is the shell's or the environment's, never
    // part of an identifier: the id is emitted as it is checked, trimmed.
    if let Some(p) = product.map(str::trim).filter(|p| !p.is_empty()) {
        return Ok(p.to_string());
    }
    let detect = detect_product(&common.cwd).await;
    for w in detect.warnings {
        note_warning(warnings, common, "product_multiple_manifests", w);
    }
    if let Some(purl) = detect.purl {
        return Ok(purl);
    }
    let mut found = Vec::new();
    for name in PRODUCT_MANIFESTS {
        if tokio::fs::metadata(common.cwd.join(name)).await.is_ok() {
            found.push(*name);
        }
    }
    Err(format_product_undetected(&common.cwd, &found, flag))
}

/// The project manifests product auto-detection reads (after the git
/// remote), in its probe order.
const PRODUCT_MANIFESTS: &[&str] = &[
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "composer.json",
    "pom.xml",
];

/// The `product_undetected` message: what detection reads, the manifests
/// that exist but yielded no PURL (`found`: no name or version, so the user
/// knows which file to fix), and last, where it can be copied from, the
/// run's product `flag` with a value built from this project
/// ([`example_product`]).
///
/// The run stops instead of assuming that value: a directory name is not an
/// identity. One checkout is `app` in a container and `workspace` in CI,
/// and unrelated projects share those names, so a document issued under it
/// could be read as a statement about another project.
fn format_product_undetected(cwd: &Path, found: &[&str], flag: &str) -> String {
    let why = match found {
        [] => String::new(),
        [one] => format!(" {one} was found but has no usable name and version."),
        many => format!(
            " {} were found but have no usable name and version.",
            join_and(many)
        ),
    };
    // `--cwd` defaults to `.`, which would end the sentence on `..`.
    let shown = cwd.display().to_string();
    let place = if shown.is_empty() || shown == "." {
        "the current directory"
    } else {
        shown.as_str()
    };
    format!(
        "The VEX document must name the project it describes (its product), and none was \
         detected in {place}.{why} Detection reads the git `origin` remote, then the name and \
         version in package.json, pyproject.toml, Cargo.toml, go.mod, composer.json, pom.xml, a \
         .csproj or a .gemspec. Pass a name that identifies this project, for example: {flag} {}",
        example_product(cwd)
    )
}

/// A product id to suggest for a project nothing names:
/// `pkg:generic/<directory name>`, the name reduced to characters that need
/// no quoting or escaping, or `my-app` when none is left.
fn example_product(cwd: &Path) -> String {
    // `.` has no name of its own: resolve it.
    let resolved = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let name = resolved
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let words: Vec<&str> = name
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .map(|word| word.trim_matches('-'))
        .filter(|word| !word.is_empty())
        .collect();
    if words.is_empty() {
        "pkg:generic/my-app".to_string()
    } else {
        format!("pkg:generic/{}", words.join("-"))
    }
}

/// `a`, `a and b`, `a, b and c`.
fn join_and(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Omission tag for a global Go patch while a tool built from the unpatched
/// module with `go install` remains (#422).
const GO_INSTALLED_TOOL_STALE: &str = socket_patch_core::utils::go_installed_tools::STALE_WARNING;

/// Omission tag for a Go patch whose version-pinned replace names a version
/// the build list does not select (#391, #392, #509).
const GO_VERSION_NOT_SELECTED: &str = "go_version_not_selected";

/// Synthesize go-patches redirect targets for `vex`: for every socket-owned (`.socket/go-patches/`) `replace` in
/// `go.mod` whose module+version maps to a golang PURL of the record view
/// (`manifest` — for `vex` the merged manifest + ledger + lockfile view, so
/// a manifest-less project's ledger-recorded Go patch verifies too) with no
/// explicit vendor entry, record the absolute redirect copy dir for
/// dir-hash verification.
async fn synthesize_go_patches(
    common: &GlobalArgs,
    manifest: &PatchManifest,
    entries: &HashMap<String, socket_patch_core::vendor::VendorEntry>,
) -> HashMap<String, PathBuf> {
    use socket_patch_core::patch::redirect::golang_local::{
        are_safe_redirect_coords, copy_dir_for,
    };
    use socket_patch_core::utils::purl::build_golang_purl;
    use socket_patch_core::utils::purl_key::PurlKey;
    use socket_patch_core::vendor::go_mod_edit::{
        read_replace_entries, ReplaceOwner, GO_PATCHES_DIR,
    };

    let mut by_release: HashMap<PurlKey, Vec<&String>> = HashMap::new();
    for key in manifest
        .patches
        .keys()
        .filter(|k| k.starts_with("pkg:golang/"))
    {
        by_release.entry(PurlKey::new(key)).or_default().push(key);
    }
    let mut go_patches = HashMap::new();
    let lookup = socket_patch_core::vendor::entry_lookup(entries);
    for entry in read_replace_entries(&common.cwd).await {
        if entry.owner != Some(ReplaceOwner::GoPatches) {
            continue;
        }
        let Some(version) = entry.version.as_deref() else {
            continue;
        };
        // SECURITY: module/version come from a committed (tamper-able)
        // go.mod and are about to key a path we hash. Apply the same
        // fail-closed coordinate guard `go_redirect` itself uses before
        // building the copy-dir path.
        if !are_safe_redirect_coords(&entry.module, version) {
            continue;
        }
        // go.mod spells `+incompatible` with a literal `+`; the API keys it
        // `%2B` (#484). Match by release and key the copy by each record's
        // own spelling, which is what verification looks up.
        let Some(records) =
            by_release.get(&PurlKey::new(&build_golang_purl(&entry.module, version)))
        else {
            continue;
        };
        for purl in records {
            // Explicit vendor entries take precedence over the synthesis
            // (vendor may have taken over an apply redirect).
            if lookup(purl).is_some() {
                continue;
            }
            go_patches.insert(
                (*purl).clone(),
                copy_dir_for(&common.cwd, GO_PATCHES_DIR, &entry.module, version),
            );
        }
    }
    go_patches
}

/// Emit a `vex` error to the active output channel: an error envelope on
/// stdout in `--json` mode, a stderr message otherwise. `failures` lists
/// patches omitted by verification (populated for `no_applicable_patches`,
/// empty everywhere else), `gems` the hosted gems among them that the hint
/// sends to the scan; `warnings` are the run's advisories, already on
/// stderr in human mode, folded into the envelope's `warnings[]` here.
fn emit_envelope_error(
    args: &VexArgs,
    code: &str,
    message: &str,
    failures: &[FailedPatch],
    gems: &StaleHostedGems,
    warnings: &[RunWarning],
    grype: Option<&vex_grype::GrypeConfigOutcome>,
) {
    if args.common.json {
        let mut env = Envelope::new(Command::Vex);
        if let Some(grype) = grype {
            env.set_extra("grypeConfig", grype.to_json());
        }
        env.dry_run = args.common.dry_run;
        for f in failures {
            env.record(
                PatchEvent::new(PatchAction::Skipped, f.purl.clone())
                    .with_reason(f.reason.clone(), omission_reason_message(&f.reason)),
            );
        }
        env.mark_error(EnvelopeError::new(code, message.to_string()));
        env.warnings = warnings.to_vec();
        println!("{}", env.to_pretty_json());
    } else {
        eprintln!("Error: {message}");
        // The "Warning: omitting ..." lines already named the omissions;
        // `--silent` muted them, so list them with the error.
        if args.common.silent {
            for f in failures {
                eprintln!("  omitted: {} ({})", f.purl, f.reason);
            }
        } else if let Some(hint) =
            nothing_attested_hint(failures, gems).filter(|_| code == "no_applicable_patches")
        {
            eprintln!("{hint}");
        }
    }
}

/// What an omission routing tag means, in words (the tag itself stays the
/// machine-readable `errorCode`).
fn omission_phrase(reason: &str) -> &'static str {
    match reason {
        "package_not_found" => "the package is not installed",
        "not_applied" => "the patched files still hold the original content",
        "hash_mismatch" => "a patched file matches neither the original nor the patched content",
        "file_not_found" => "a patched file is missing",
        "unreadable_file_mode" => {
            "the patch record gives a file a mode this release of socket-patch cannot read, so \
             the file cannot be checked; a newer release may read it"
        }
        "no_files" => "the patch record lists no files",
        "vendor_hash_mismatch" => "the vendored artifact does not match the patch",
        "go_vendor_content_mismatch" => "the native Go vendor tree does not contain the patch; run go mod vendor (or go work vendor for a workspace)",
        "vendor_artifact_missing" => "the vendored artifact is missing",
        "vendor_artifact_unreadable" => "the vendored artifact cannot be read",
        "vendor_artifact_too_large" => {
            // The numbers are the limits themselves, not a copy of them.
            static PHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            PHRASE.get_or_init(|| {
                format!(
                    "the vendored artifact is past the limits it is read within ({}), so its \
                     contents were not checked; run socket-patch repair to restore the recorded \
                     artifact",
                    socket_patch_core::vendor::archive_limits_summary()
                )
            })
        }
        "vendor_artifact_non_canonical" => {
            "the vendored tarball holds a second entry the package manager would extract \
             over a patched file (another top-level directory, a second spelling of the \
             name, or a link), so what installs is not what was checked"
        }
        "vendor_lock_pin_mismatch" => {
            "the lockfile pins the vendored artifact to a sha512 that is not that file's, so \
             an install does not deliver it; re-run socket-patch scan --mode vendored"
        }
        "vendor_path_unsafe" => "the vendored artifact path is unsafe",
        "vendor_uuid_mismatch" => "the vendored artifact belongs to a different patch",
        "vendor_inventory_mismatch" => {
            "the vendored artifact's contents do not match its ledger inventory"
        }
        "vendor_manifest_unverifiable" => {
            "the vendored package.json has its devDependencies stripped, and neither a vendor \
             ledger inventory nor the patched package.json in .socket/blobs is there to check it \
             against"
        }
        "stale_install" => "the installed copy is not patched",
        STALE_INSTALL_UNVERIFIED => {
            "the hosted scan found an installed copy but could not check it: there was no \
             installed archive or patched wheel to compare, and the patch record could not be \
             fetched"
        }
        "native_extension_not_rebuilt" => {
            "the patched native-extension sources were not compiled into the extension Ruby \
             loads; socket-patch apply rebuilds it, or says why this install's build compiles \
             nothing of the patch"
        }
        COMPOSER_INSTALL_UNREAD => {
            "composer.json's config.vendor-dir puts the install outside the project, where \
             socket-patch reads nothing, so the installed copy was not checked; run with \
             COMPOSER_VENDOR_DIR set to that directory to have it checked"
        }
        DEPENDENCY_NOT_INSTALLED => {
            "the patched package.json declares a dependency that is not installed beside \
             the package"
        }
        DEPENDENCY_MANIFEST_UNVERIFIABLE => {
            "the patch changes package.json, and the patched package.json could be read \
             neither from .socket/blobs nor from the patch API to check the dependencies the \
             lockfile installs with it"
        }
        "mirror_overrides_source" => {
            "a Bundler mirror overrides the hosted source and installed bytes were not verified"
        }
        RECORD_UNAVAILABLE => {
            "a lockfile wires the patch, but no local record exists and the patch API could not \
             supply one (offline, a network error, not found, or a paid patch without an API \
             token)"
        }
        RECORD_MISMATCH => {
            "the patch record names a different package or patch than the lockfile wires"
        }
        VENDOR_UNWIRED => {
            "the vendor ledger records its artifact, but no lockfile or config wires it to this \
             package in a way the build is sure to install (the wiring was dropped, another lock \
             resolves the same version from elsewhere, or the dependency was removed)"
        }
        REDIRECT_UNWIRED => {
            "the hosted ledger records it, but no lockfile wires its hosted patch to this \
             package any more"
        }
        GO_WORKSPACE_OVERRIDE => {
            "the Go workspace in effect keeps its replace from the build (overrides, ignores \
             or rejects it, or go builds from a go.work other than the one holding it), so \
             the build does not link the patched module; the run warning names which"
        }
        GO_INSTALLED_TOOL_STALE => {
            "a tool installed with `go install` was built from the unpatched module and keeps \
             running it until it is rebuilt"
        }
        GO_VERSION_NOT_SELECTED => {
            "go.mod and go.sum show the build selects another version of the module (or, in \
             a go.work workspace, cannot show it selects the patched one), so its \
             version-pinned replace may be ignored and the build link the unpatched module"
        }
        WIRING_CONFLICT => {
            "the lockfiles wire this package to different patches, so which one the build \
             installs cannot be determined"
        }
        "vex_pnpm_bundled_copy" => {
            "another package bundles its own copy, which no Socket wiring reaches (the \
             warning above names it)"
        }
        socket_patch_core::vex::MULTI_RELEASE_UNPATCHED_COPY => {
            "its jar holds a patched class again for newer Java releases \
             (META-INF/versions) without the patch, which those runtimes load, or could not \
             be checked for such a copy (the warning above says which)"
        }
        _ => "the patch could not be verified",
    }
}

/// The per-patch stderr line: the readable phrase, then the tag in
/// parentheses (what `--json` reports as `errorCode`).
fn format_omission_warning(purl: &str, reason: &str) -> String {
    format!(
        "Warning: omitting {purl} from VEX: {} ({reason})",
        omission_phrase(reason)
    )
}

/// The stderr lines for the patches left out of the document: one per
/// reason, with the count and the first few packages (a project that has
/// not installed its patched packages yet leaves every one of them out
/// for the same reason). A reason with one patch keeps the per-patch
/// line, and `verbose` prints that line for every patch. `failed` is
/// sorted by purl; the reasons come largest first.
fn omission_lines(failed: &[FailedPatch], verbose: bool) -> Vec<String> {
    if verbose {
        return failed
            .iter()
            .map(|f| format_omission_warning(&f.purl, &f.reason))
            .collect();
    }
    let mut reasons: Vec<(&str, Vec<&str>)> = Vec::new();
    for f in failed {
        match reasons.iter_mut().find(|(reason, _)| *reason == f.reason) {
            Some((_, purls)) => purls.push(&f.purl),
            None => reasons.push((&f.reason, vec![&f.purl])),
        }
    }
    reasons.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
    reasons
        .into_iter()
        .map(|(reason, purls)| match purls.as_slice() {
            [purl] => format_omission_warning(purl, reason),
            _ => format!(
                "Warning: omitting {} packages from VEX: {} ({reason}): {}{}",
                purls.len(),
                omission_phrase(reason),
                crate::ui::folded(&crate::ui::build_names(&purls), NAMES_SHOWN),
                if purls.len() > NAMES_SHOWN {
                    " (--verbose lists them all)"
                } else {
                    ""
                }
            ),
        })
        .collect()
}

/// The omitted gems whose installed copy no reinstall replaces: Bundler
/// keeps a gem it has already installed whatever source the lock names,
/// so after the lock moved to a hosted pin `bundle install` changes
/// nothing, and `bundle pristine` on Bundler 2.6+ removes the gems and
/// then fails on the lock's checksum (#2219). The hosted scan is what
/// replaces such a copy.
#[derive(Debug, Default)]
struct StaleHostedGems {
    /// The purls omitted as `not_applied` that are gems on a hosted pin,
    /// but for a gem the manifest records under the pin's own patch:
    /// `apply` patches that one in place. A record of another patch (an
    /// agent-mode record the hosted pin superseded) does not count, since
    /// `apply` would install that patch's files and not the pin's.
    purls: Vec<String>,
    /// Whether a `scan` with no `--mode` runs in hosted mode here, the one
    /// mode that replaces the copies. It does not where the project also
    /// holds agent-mode or vendored patches: the bare scan then keeps that
    /// mode or stops with `mode_ambiguous`, and `--mode hosted` would move
    /// those patches over, so the hint names the files to remove instead.
    bare_scan_is_hosted: bool,
}

impl StaleHostedGems {
    /// Those among `failed`, of which `hosted` are on a hosted pin (purl
    /// and the pin's patch uuid). The project's state is read only when
    /// there is such a gem.
    async fn among(
        common: &GlobalArgs,
        manifest_path: &Path,
        failed: &[FailedPatch],
        hosted: &[(String, String)],
    ) -> Self {
        let mut gems: Vec<&(String, String)> = hosted
            .iter()
            .filter(|(purl, _)| {
                purl.starts_with("pkg:gem/")
                    && failed
                        .iter()
                        .any(|f| f.reason == "not_applied" && &f.purl == purl)
            })
            .collect();
        if gems.is_empty() {
            return Self::default();
        }
        if let Ok(Some(manifest)) =
            socket_patch_core::manifest::operations::read_manifest(manifest_path).await
        {
            gems.retain(|(purl, uuid)| {
                manifest
                    .patches
                    .get(purl)
                    .is_none_or(|record| !record.uuid.eq_ignore_ascii_case(uuid))
            });
        }
        let purls: Vec<String> = gems.into_iter().map(|(purl, _)| purl.clone()).collect();
        let bare_scan_is_hosted = !purls.is_empty()
            && !common.is_global()
            && crate::commands::bare_scan_is_hosted(common).await;
        Self {
            purls,
            bare_scan_is_hosted,
        }
    }

    /// Why no reinstall brings the patched gems in, and what does, up to
    /// (not including) the closing ", then run `socket-patch vex` again.".
    fn remedy(&self) -> String {
        let remedy = if self.bare_scan_is_hosted {
            format!(
                "Run `socket-patch scan` to replace the installed copies (for a gem home \
                 outside the project, run `{}` instead, or add `--gem-refresh-shared` to the \
                 scan)",
                crate::commands::gem_refresh::LOCAL_PATH_REMEDY
            )
        } else {
            format!(
                "Remove each gem's `specifications/<name>-<version>.gemspec` and \
                 `cache/<name>-<version>.gem` from its gem home (and its archive in \
                 `vendor/cache`, if the project keeps one) and run `bundle install`. Other \
                 projects may load a gem home outside the project, so for one run `{}` instead",
                crate::commands::gem_refresh::LOCAL_PATH_REMEDY
            )
        };
        format!(
            "Bundler keeps a gem it has already installed, so `bundle install`, `bundle install \
             --redownload` and `bundle pristine` do not bring in the patched gem. {remedy}"
        )
    }
}

/// What to do about the hosted gems a WRITTEN document left out because
/// their installed copies are still the upstream builds, said under the
/// omission warnings (#2951): the run exits 0 and no error follows, so
/// without this the `not_applied` line is all the user gets, and the
/// reinstalls it suggests do nothing or remove the gem. The gems are
/// named, since other omissions may share the warning line; the remedy is
/// the one [`nothing_attested_hint`] gives when nothing attests.
fn omitted_stale_gems_hint(failed: &[FailedPatch], gems: &StaleHostedGems) -> Option<String> {
    let stale: Vec<&str> = failed
        .iter()
        .filter(|f| f.reason == "not_applied" && gems.purls.contains(&f.purl))
        .map(|f| f.purl.as_str())
        .collect();
    let are = match stale.len() {
        0 => return None,
        1 => "is a hosted gem whose installed copy is still the upstream build",
        _ => "are hosted gems whose installed copies are still the upstream builds",
    };
    Some(format!(
        "{} {are}. {}, then run `socket-patch vex` again.",
        crate::ui::folded(&crate::ui::build_names(&stale), NAMES_SHOWN),
        gems.remedy(),
    ))
}

/// What to do about a document nothing could go into, said under the
/// error, when patches were left out for a reason with a remedy: the
/// patched packages are not installed yet (the usual case right after a
/// hosted or vendored scan), or not installed at all. The `gems` among
/// them get their own remedy, since no reinstall works for them.
fn nothing_attested_hint(failed: &[FailedPatch], gems: &StaleHostedGems) -> Option<String> {
    let of = |n: usize| {
        if n == failed.len() {
            "The".to_string()
        } else {
            format!("{n} of the")
        }
    };
    let not_applied = failed.iter().filter(|f| f.reason == "not_applied");
    let (gem_copies, others): (Vec<_>, Vec<_>) =
        not_applied.partition(|f| gems.purls.contains(&f.purl));
    let mut remedies = Vec::new();
    if !others.is_empty() {
        remedies.push(format!(
            "{} patched packages are not installed yet: the installed copies still hold their \
             original files. Reinstall from the lockfile (hosted or vendored patches) or run \
             `socket-patch apply` (agent-mode patches)",
            of(others.len())
        ));
    }
    if !gem_copies.is_empty() {
        remedies.push(format!(
            "{} patched packages are hosted gems whose installed copies are still the upstream \
             builds. {}",
            of(gem_copies.len()),
            gems.remedy(),
        ));
    }
    if !remedies.is_empty() {
        return Some(format!(
            "{}, then run `socket-patch vex` again.",
            remedies.join(". ")
        ));
    }
    let missing = failed
        .iter()
        .filter(|f| f.reason == "package_not_found")
        .count();
    (missing > 0).then(|| {
        format!(
            "{} patched packages are not installed here. Run your package manager's install, \
             then `socket-patch vex` again.",
            of(missing)
        )
    })
}

/// Human `reason` string for an omission event; the routing tag rides
/// `errorCode`.
fn omission_reason_message(reason: &str) -> String {
    format!("patch omitted from VEX: {}", omission_phrase(reason))
}

fn emit_envelope_success(
    summary: &VexWriteSummary,
    dry_run: bool,
    grype: Option<&vex_grype::GrypeConfigOutcome>,
) {
    let mut env = Envelope::new(Command::Vex);
    env.dry_run = dry_run;
    for st in &summary.doc.statements {
        for prod in &st.products {
            for sub in &prod.subcomponents {
                // A package the document says is affected is not reported
                // as verified, nor counted as such: it is skipped, like a
                // patch the document leaves out, under its own code.
                let event = match st.status {
                    Status::Affected => PatchEvent::new(PatchAction::Skipped, sub.id.clone())
                        .with_reason(BAZEL_NOT_IN_BUILD, AFFECTED_REASON),
                    _ => PatchEvent::new(PatchAction::Verified, sub.id.clone()),
                };
                env.record(event.with_details(serde_json::json!({
                    "vulnerability": st.vulnerability.name,
                    "aliases": st.vulnerability.aliases,
                    "status": st.status,
                })));
            }
        }
    }
    for f in &summary.failed {
        env.record(
            PatchEvent::new(PatchAction::Skipped, f.purl.clone())
                .with_reason(f.reason.clone(), omission_reason_message(&f.reason)),
        );
    }
    if !summary.failed.is_empty() || summary.affected > 0 {
        env.mark_partial_failure();
    }
    env.warnings = summary.warnings.clone();
    if let Some(grype) = grype {
        env.set_extra("grypeConfig", grype.to_json());
    }
    println!("{}", env.to_pretty_json());
}

#[cfg(test)]
mod tests {
    //! Lightweight tests at the args/wiring layer. End-to-end behavior
    //! lives in `tests/e2e_vex*.rs`.
    use super::*;
    use clap::Parser;

    /// #2076: `bundle install` never replaces a vendored gem's gem-home
    /// leftover, so the gem warning names each copy and the commands that
    /// remove one, and never a reinstall. Nothing from the purl is spelled
    /// into a command. Other ecosystems keep the install remedy and their
    /// manager-specific notes; a gem never gets those.
    #[test]
    fn out_of_sync_detail_names_a_remedy_bundler_honors() {
        let detail = |purl: &str, copies: &[&Path]| {
            vendored_out_of_sync_detail(purl, copies, " Hatch note.")
        };
        let local = Path::new("vendor/bundle/ruby/3.3.0/gems/ffi-1.17.0");
        let shared = Path::new("/opt/gems/gems/ffi-1.17.0-x86_64-linux");
        let remedy = |text: &str| text.split_once("). ").map(|(_, rest)| rest.to_string());

        for purl in [
            "pkg:gem/ffi@1.17.0",
            "pkg:gem/ffi@1.17.0?platform=x86_64-linux",
            "pkg:gem/ffi@1.17.0?platform=%24%28id%29",
        ] {
            let text = detail(purl, &[local, shared]);
            let head = format!(
                "{purl}: an installed copy of this gem does not match the vendored artifact \
                 ({}, {}). ",
                local.display(),
                shared.display()
            );
            let rest = text.strip_prefix(&head).unwrap_or_else(|| panic!("{text}"));
            assert!(rest.contains("`bundle clean` prunes it"), "{text}");
            assert!(rest.contains("`gem uninstall` it there"), "{text}");
            assert!(!rest.contains("re-run your package manager"), "{text}");
            assert!(!rest.contains("Hatch"), "{text}");
            // The remedy text is fixed: no purl part reaches it.
            assert_eq!(
                Some(rest.to_string()),
                remedy(&detail("pkg:gem/a@1", &[local, shared]))
            );
        }

        for (purl, copies) in [
            ("pkg:pypi/idna@3.6", vec![local]),
            ("pkg:gem/rack@2.2.8", vec![]),
        ] {
            let text = detail(purl, &copies);
            assert!(
                text.ends_with("re-run your package manager's install to resync it. Hatch note."),
                "{text}"
            );
        }
    }

    /// The go-patches synthesis guards its copy-dir keys with core's
    /// `are_safe_redirect_coords`; pin the accept/reject set from the CLI
    /// side — a regression here would let a tampered go.mod `replace` key
    /// an out-of-tree path into the go-patches verification map.
    #[test]
    fn go_redirect_coord_guard_matches_core_rules() {
        use socket_patch_core::patch::redirect::golang_local::are_safe_redirect_coords;

        assert!(are_safe_redirect_coords("github.com/foo/bar", "v1.4.2"));
        assert!(are_safe_redirect_coords("gopkg.in/inf.v0", "v0.9.1"));
        assert!(are_safe_redirect_coords(
            "github.com/foo/bar/v2",
            "v2.0.0-20210101000000-abcdef123456"
        ));
        assert!(!are_safe_redirect_coords("../../../etc", "v1.0.0"));
        assert!(!are_safe_redirect_coords(
            "github.com/../../../etc",
            "v1.0.0"
        ));
        assert!(!are_safe_redirect_coords("/abs/path", "v1.0.0"));
        assert!(!are_safe_redirect_coords("github.com//bar", "v1.0.0"));
        assert!(!are_safe_redirect_coords("foo/./bar", "v1.0.0"));
        assert!(!are_safe_redirect_coords("foo\\bar", "v1.0.0"));
        assert!(!are_safe_redirect_coords("", "v1.0.0"));
        assert!(!are_safe_redirect_coords(
            "github.com/foo/bar",
            "../../../evil"
        ));
        assert!(!are_safe_redirect_coords("github.com/foo/bar", "v1/0/0"));
        assert!(!are_safe_redirect_coords("github.com/foo/bar", ".."));
        assert!(!are_safe_redirect_coords("github.com/foo/bar", ""));
    }

    /// The `--product` advisory keys off [`has_iri_scheme`]: PURLs and
    /// anything scheme-shaped pass silently; bare names warn (never a hard
    /// reject — help text says "PURL/identifier").
    #[test]
    fn iri_scheme_check_accepts_purls_and_iris_rejects_bare_names() {
        // Accepted (no warning): PURLs, URLs, URNs, exotic-but-legal schemes.
        assert!(has_iri_scheme("pkg:npm/my-app@1.0.0"));
        assert!(has_iri_scheme("pkg:golang/github.com/foo/bar@v1.2.3"));
        assert!(has_iri_scheme("https://example.com/products/app"));
        assert!(has_iri_scheme(
            "urn:uuid:0f9be22a-4a56-4b74-8c9d-6d70c67a4b32"
        ));
        assert!(has_iri_scheme("git+ssh://git@github.com/foo/bar"));
        // Rejected (warn): bare names, empty scheme, non-alpha scheme start,
        // spaces before the colon.
        assert!(!has_iri_scheme("my-app"));
        assert!(!has_iri_scheme("my app 1.0"));
        assert!(!has_iri_scheme(""));
        assert!(!has_iri_scheme(":no-scheme"));
        assert!(!has_iri_scheme("1pkg:starts-with-digit"));
        assert!(!has_iri_scheme("bad scheme:rest"));
    }

    #[test]
    fn vex_summary_lines_pluralize() {
        let p = Path::new("out.json");
        assert_eq!(
            format_vex_written(1, 0, p),
            "Wrote OpenVEX document with 1 statement to out.json"
        );
        assert_eq!(
            format_vex_dry_run_skip("applied"),
            "Skipping VEX generation (--dry-run: nothing was applied)."
        );
        assert_eq!(
            format_vex_written(0, 0, p),
            "Wrote OpenVEX document with 0 statements to out.json"
        );
        assert_eq!(
            format_vex_written(3, 0, Path::new("dir/é.json")),
            "Wrote OpenVEX document with 3 statements to dir/é.json"
        );
        assert_eq!(
            format_vex_dry_run(1, 0, p),
            "[dry-run] Would write OpenVEX document with 1 statement to out.json"
        );
        assert_eq!(
            format_vex_dry_run(2, 0, p),
            "[dry-run] Would write OpenVEX document with 2 statements to out.json"
        );
        assert_eq!(format_vex_emitted(1, 0), "Emitted 1 VEX statement");
        assert_eq!(format_vex_emitted(12, 0), "Emitted 12 VEX statements");
    }

    /// Each line says how many of the statements say `affected`, when any
    /// does.
    #[test]
    fn vex_summary_lines_count_the_affected_statements() {
        let p = Path::new("out.json");
        assert_eq!(
            format_vex_written(2, 1, p),
            "Wrote OpenVEX document with 2 statements (1 affected) to out.json"
        );
        assert_eq!(
            format_vex_written(1, 1, p),
            "Wrote OpenVEX document with 1 statement (1 affected) to out.json"
        );
        assert_eq!(
            format_vex_dry_run(3, 2, p),
            "[dry-run] Would write OpenVEX document with 3 statements (2 affected) to out.json"
        );
        assert_eq!(
            format_vex_emitted(2, 2),
            "Emitted 2 VEX statements (2 affected)"
        );
    }

    fn failed(purl: &str, reason: &str) -> FailedPatch {
        FailedPatch {
            purl: purl.to_string(),
            reason: reason.to_string(),
        }
    }

    /// A hosted gem purl is judged by the copies of its own build, every
    /// other purl by every copy the crawl found.
    #[test]
    fn a_hosted_gem_is_judged_by_the_copies_of_its_own_build() {
        let ruby = "pkg:gem/nokogiri@1.19.3?platform=ruby".to_string();
        let linux = "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux-gnu".to_string();
        let npm = "pkg:npm/left-pad@1.3.0".to_string();
        let copy = PathBuf::from("/gems/nokogiri-1.19.3-x86_64-linux-gnu");
        let node = PathBuf::from("/node_modules/left-pad");
        let copies = HashMap::from([
            (ruby.clone(), vec![copy.clone()]),
            (linux.clone(), vec![copy.clone()]),
            (npm.clone(), vec![node.clone()]),
        ]);
        let by_build = HashMap::from([
            (ruby.clone(), Vec::new()),
            (linux.clone(), vec![copy.clone()]),
            (npm.clone(), Vec::new()),
        ]);
        let judged = with_gem_copies_by_build(&copies, &by_build);
        assert!(judged[&ruby].is_empty(), "no ruby gem is installed");
        assert_eq!(judged[&linux], [copy]);
        assert_eq!(judged[&npm], [node], "only a gem's copies are narrowed");
    }

    /// A build of a gem that an installed copy fails on marks the gem; a
    /// build that is not installed, and any other ecosystem, marks nothing.
    #[test]
    fn a_gem_is_marked_by_a_build_an_installed_copy_fails_on() {
        let fails = gems_with_a_failing_build(&[
            failed(
                "pkg:gem/nokogiri@1.19.3?platform=x86_64-linux-gnu",
                "not_applied",
            ),
            failed("pkg:gem/nokogiri@1.19.3?platform=ruby", "package_not_found"),
            failed("pkg:gem/rack@3.1.8", "package_not_found"),
            failed("pkg:npm/left-pad@1.3.0", "hash_mismatch"),
        ]);
        assert_eq!(
            fails,
            HashSet::from(["pkg:gem/nokogiri@1.19.3".to_string()])
        );
        assert!(fails.contains(gem_of_build("pkg:gem/nokogiri@1.19.3?platform=ruby")));
        assert_eq!(gem_of_build("pkg:npm/a@1?x=y"), "pkg:npm/a@1?x=y");
    }

    /// The run holds the ruby build's record alone: the patch of the build
    /// this machine installed could not be fetched. The installed copy
    /// holds neither the original nor the patched content of the ruby
    /// build's record, so it stays on that build's key, where it fails the
    /// check. The ruby build is then not "nowhere installed", and the
    /// lock's pin does not attest it over a copy no record verified.
    #[tokio::test]
    async fn an_installed_gem_copy_no_record_matches_stays_on_the_build_that_has_one() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;
        let tmp = tempfile::tempdir().unwrap();
        let copy = tmp.path().join("gems/nokogiri-1.19.3-x86_64-linux-gnu");
        std::fs::create_dir_all(copy.join("lib")).unwrap();
        std::fs::write(copy.join("lib/nokogiri.rb"), b"the platform patch's bytes").unwrap();
        let ruby = "pkg:gem/nokogiri@1.19.3?platform=ruby".to_string();
        let record: socket_patch_core::manifest::schema::PatchRecord =
            serde_json::from_value(serde_json::json!({
                "uuid": "00000000-0000-4000-8000-000000000000",
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": {"lib/nokogiri.rb": {
                    "beforeHash": hash(b"the original"),
                    "afterHash": hash(b"the ruby patch's bytes"),
                }},
                "vulnerabilities": {},
                "description": "test", "license": "MIT", "tier": "free"
            }))
            .unwrap();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(ruby.clone(), record);
        let mut sets = HashMap::from([(ruby.clone(), vec![copy.clone()])]);
        narrow_gem_variant_copies(&manifest, &mut sets).await;
        assert_eq!(sets[&ruby], [copy]);
    }

    /// The reported flood: a project that has not installed its patched
    /// packages yet got one line per package. The patches left out are one
    /// line per reason, largest first, with the count and the first few
    /// names; a reason with one patch keeps its line, and `--verbose`
    /// prints the line of every patch.
    #[test]
    fn omissions_are_one_line_per_reason() {
        let mut patches: Vec<FailedPatch> = (0..82)
            .map(|i| failed(&format!("pkg:npm/dep-{i:02}@1.0.0"), "not_applied"))
            .collect();
        patches.push(failed(
            "pkg:npm/%40scope/glob@10.3.16",
            "vex_pnpm_bundled_copy",
        ));
        patches.push(failed("pkg:npm/tar@7.4.3", "vex_pnpm_bundled_copy"));
        patches.push(failed("pkg:npm/gone@1.0.0", "package_not_found"));
        assert_eq!(
            omission_lines(&patches, false),
            [
                "Warning: omitting 82 packages from VEX: the patched files still hold the \
                 original content (not_applied): dep-00@1.0.0, dep-01@1.0.0, dep-02@1.0.0 and \
                 79 more (--verbose lists them all)",
                "Warning: omitting 2 packages from VEX: another package bundles its own copy, \
                 which no Socket wiring reaches (the warning above names it) \
                 (vex_pnpm_bundled_copy): @scope/glob@10.3.16, tar@7.4.3",
                "Warning: omitting pkg:npm/gone@1.0.0 from VEX: the package is not installed \
                 (package_not_found)",
            ]
        );
        // The platform builds of one gem are told apart (#2452).
        let builds = ["arm64-darwin", "ruby", "x86_64-linux-musl", "x86_64-darwin"].map(|p| {
            failed(
                &format!("pkg:gem/nokogiri@1.19.7?platform={p}"),
                "package_not_found",
            )
        });
        assert_eq!(
            omission_lines(&builds, false),
            [
                "Warning: omitting 4 packages from VEX: the package is not installed \
                 (package_not_found): nokogiri@1.19.7 (arm64-darwin), nokogiri@1.19.7 (ruby), \
                 nokogiri@1.19.7 (x86_64-linux-musl) and 1 more (--verbose lists them all)"
            ]
        );
        let verbose = omission_lines(&patches, true);
        assert_eq!(verbose.len(), 85);
        assert_eq!(
            verbose[0],
            "Warning: omitting pkg:npm/dep-00@1.0.0 from VEX: the patched files still hold the \
             original content (not_applied)"
        );
        assert!(omission_lines(&[], false).is_empty());
        // Packages of two ecosystems are named by purl.
        assert_eq!(
            omission_lines(
                &[
                    failed("pkg:npm/a@1.0.0", "not_applied"),
                    failed("pkg:pypi/b@2.0.0", "not_applied"),
                ],
                false
            ),
            [
                "Warning: omitting 2 packages from VEX: the patched files still hold the original \
              content (not_applied): pkg:npm/a@1.0.0, pkg:pypi/b@2.0.0"
            ]
        );
    }

    /// Advisories of one kind print once in full, then as one line naming
    /// the packages the rest are about; `--verbose` prints every one.
    #[test]
    fn advisories_of_one_kind_fold_into_two_lines() {
        let warning = |code: &str, detail: &str| RunWarning {
            code: code.to_string(),
            detail: detail.to_string(),
        };
        let mut warnings = vec![warning("org_looks_like_path", "the org looks like a path")];
        warnings.extend(
            [
                "glob@10.3.16",
                "glob@10.4.5",
                "minimatch@3.1.2",
                "tar@6.2.1",
                "tar@7.4.3",
            ]
            .map(|package| {
                warning(
                    "vex_pnpm_bundled_copy",
                    &format!("pkg:npm/{package}: patch is wired, but npm@11.19.0 bundles a copy"),
                )
            }),
        );
        warnings.push(warning("vex_lock_not_read", "yarn.lock could not be read"));
        warnings.push(warning("vex_lock_not_read", "bun.lock could not be read"));
        assert_eq!(
            warning_lines(&warnings, false),
            [
                "Warning: the org looks like a path",
                "Warning: pkg:npm/glob@10.3.16: patch is wired, but npm@11.19.0 bundles a copy",
                "  ... and 4 more like these: glob@10.4.5, minimatch@3.1.2, tar@6.2.1 and 1 more \
                 (--verbose lists them all)",
                "Warning: yarn.lock could not be read",
                "  ... and 1 more like this (--verbose lists them all)",
            ]
        );
        let verbose = warning_lines(&warnings, true);
        assert_eq!(verbose.len(), 8);
        assert!(verbose.iter().all(|line| line.starts_with("Warning: ")));
        assert!(warning_lines(&[], false).is_empty());
    }

    /// Under "nothing to attest", the remedy for the patches that only
    /// need installing.
    #[test]
    fn nothing_attested_says_how_to_get_the_patches_installed() {
        let all = [
            failed("pkg:npm/a@1.0.0", "not_applied"),
            failed("pkg:npm/b@1.0.0", "not_applied"),
        ];
        let reinstall = "The patched packages are not installed yet: the installed copies still \
                         hold their original files. Reinstall from the lockfile (hosted or \
                         vendored patches) or run `socket-patch apply` (agent-mode patches), \
                         then run `socket-patch vex` again.";
        let none = StaleHostedGems::default();
        assert_eq!(
            nothing_attested_hint(&all, &none).as_deref(),
            Some(reinstall)
        );
        let some = [
            failed("pkg:npm/a@1.0.0", "not_applied"),
            failed("pkg:npm/b@1.0.0", "vex_pnpm_bundled_copy"),
        ];
        assert!(nothing_attested_hint(&some, &none)
            .unwrap()
            .starts_with("1 of the patched packages are not installed yet"));
        assert!(
            nothing_attested_hint(&[failed("pkg:npm/a@1.0.0", "package_not_found")], &none)
                .unwrap()
                .starts_with("The patched packages are not installed here.")
        );
        assert_eq!(
            nothing_attested_hint(&[failed("pkg:npm/a@1.0.0", "hash_mismatch")], &none),
            None
        );
        assert_eq!(nothing_attested_hint(&[], &none), None);
    }

    /// #2219: Bundler keeps a gem it has installed whatever source the lock
    /// names, so a hosted gem is never told to reinstall from the lockfile
    /// (`bundle pristine` on Bundler 2.6+ removes the gems and then fails
    /// on the lock's checksum). The remedy is the scan, which replaces the
    /// installed copies.
    #[test]
    fn nothing_attested_sends_a_hosted_gem_to_the_scan_not_to_a_reinstall() {
        let gems = [
            failed("pkg:gem/rack@2.2.8", "not_applied"),
            failed("pkg:gem/rake@13.2.1", "not_applied"),
        ];
        let stale = |purls: &[&str], bare_scan_is_hosted| StaleHostedGems {
            purls: purls.iter().map(|purl| purl.to_string()).collect(),
            bare_scan_is_hosted,
        };
        let both = ["pkg:gem/rack@2.2.8", "pkg:gem/rake@13.2.1"];
        assert_eq!(
            nothing_attested_hint(&gems, &stale(&both, true)).as_deref(),
            Some(
                "The patched packages are hosted gems whose installed copies are still the \
                 upstream builds. Bundler keeps a gem it has already installed, so `bundle \
                 install`, `bundle install --redownload` and `bundle pristine` do not bring in \
                 the patched gem. Run `socket-patch scan` to replace the installed copies (for \
                 a gem home outside the project, run `bundle config set --local path \
                 vendor/bundle && bundle install` instead, or add `--gem-refresh-shared` to the \
                 scan), then run `socket-patch vex` again."
            )
        );

        // Where a scan with no `--mode` is not a hosted one (the project
        // holds agent-mode or vendored patches too), the hint names no
        // scan: it would not replace the copies, or would need a `--mode`
        // that moves the other patches.
        assert_eq!(
            nothing_attested_hint(&gems, &stale(&both, false)).as_deref(),
            Some(
                "The patched packages are hosted gems whose installed copies are still the \
                 upstream builds. Bundler keeps a gem it has already installed, so `bundle \
                 install`, `bundle install --redownload` and `bundle pristine` do not bring in \
                 the patched gem. Remove each gem's `specifications/<name>-<version>.gemspec` \
                 and `cache/<name>-<version>.gem` from its gem home (and its archive in \
                 `vendor/cache`, if the project keeps one) and run `bundle install`. Other \
                 projects may load a gem home outside the project, so for one run `bundle \
                 config set --local path vendor/bundle && bundle install` instead, then run \
                 `socket-patch vex` again."
            )
        );

        // A gem that is not among them (agent mode patches it, or it is
        // vendored) keeps the general remedy: `apply` and a reinstall do
        // work there.
        let general = nothing_attested_hint(&gems, &StaleHostedGems::default()).unwrap();
        assert!(
            general.contains("Reinstall from the lockfile") && !general.contains("Bundler"),
            "{general}"
        );

        // Both kinds in one project: each gets its own remedy and count,
        // and `vex` is named once, at the end.
        let mixed = [
            failed("pkg:gem/rack@2.2.8", "not_applied"),
            failed("pkg:npm/a@1.0.0", "not_applied"),
            failed("pkg:npm/b@1.0.0", "hash_mismatch"),
        ];
        let hint = nothing_attested_hint(&mixed, &stale(&both[..1], true)).unwrap();
        assert!(
            hint.starts_with("1 of the patched packages are not installed yet")
                && hint.contains("Reinstall from the lockfile")
                && hint.contains(
                    " 1 of the patched packages are hosted gems whose installed copies are \
                     still the upstream builds."
                )
                && hint.contains("Run `socket-patch scan` to replace"),
            "{hint}"
        );
        assert_eq!(
            hint.matches("run `socket-patch vex` again").count(),
            1,
            "{hint}"
        );

        // Only a copy that still holds the original files is one the scan
        // replaces: a hosted gem that is not installed keeps its own hint.
        assert!(nothing_attested_hint(
            &[failed("pkg:gem/rack@2.2.8", "package_not_found")],
            &stale(&both, true)
        )
        .unwrap()
        .starts_with("The patched packages are not installed here."));
    }

    /// #2951: a document that was written carries no error to hang the
    /// remedy on, so the stale hosted gems it left out get it under the
    /// omission warning, named, with the same two remedies.
    #[test]
    fn a_written_document_names_the_remedy_for_the_stale_hosted_gems_it_left_out() {
        let stale = |purls: &[&str], bare_scan_is_hosted| StaleHostedGems {
            purls: purls.iter().map(|purl| purl.to_string()).collect(),
            bare_scan_is_hosted,
        };
        let omitted = [
            failed("pkg:gem/mustermann@3.1.1", "not_applied"),
            failed("pkg:gem/sinatra@4.2.2", "not_applied"),
            failed("pkg:npm/a@1.0.0", "not_applied"),
            failed("pkg:npm/b@1.0.0", "hash_mismatch"),
        ];
        let both = ["pkg:gem/mustermann@3.1.1", "pkg:gem/sinatra@4.2.2"];
        assert_eq!(
            omitted_stale_gems_hint(&omitted, &stale(&both, true)).as_deref(),
            Some(
                "mustermann@3.1.1, sinatra@4.2.2 are hosted gems whose installed copies are \
                 still the upstream builds. Bundler keeps a gem it has already installed, so \
                 `bundle install`, `bundle install --redownload` and `bundle pristine` do not \
                 bring in the patched gem. Run `socket-patch scan` to replace the installed \
                 copies (for a gem home outside the project, run `bundle config set --local \
                 path vendor/bundle && bundle install` instead, or add `--gem-refresh-shared` \
                 to the scan), then run `socket-patch vex` again."
            )
        );

        // One gem; and a project where a bare scan is not a hosted one.
        assert_eq!(
            omitted_stale_gems_hint(&omitted, &stale(&both[1..], false)).as_deref(),
            Some(
                "sinatra@4.2.2 is a hosted gem whose installed copy is still the upstream \
                 build. Bundler keeps a gem it has already installed, so `bundle install`, \
                 `bundle install --redownload` and `bundle pristine` do not bring in the \
                 patched gem. Remove each gem's `specifications/<name>-<version>.gemspec` and \
                 `cache/<name>-<version>.gem` from its gem home (and its archive in \
                 `vendor/cache`, if the project keeps one) and run `bundle install`. Other \
                 projects may load a gem home outside the project, so for one run `bundle \
                 config set --local path vendor/bundle && bundle install` instead, then run \
                 `socket-patch vex` again."
            )
        );

        // Past the names an omission line shows, the rest are counted.
        let many: Vec<FailedPatch> = (0..5)
            .map(|n| failed(&format!("pkg:gem/g{n}@1.0.0"), "not_applied"))
            .collect();
        let purls: Vec<&str> = many.iter().map(|f| f.purl.as_str()).collect();
        assert!(omitted_stale_gems_hint(&many, &stale(&purls, true))
            .unwrap()
            .starts_with("g0@1.0.0, g1@1.0.0, g2@1.0.0 and 2 more are hosted gems"));

        // Nothing for omissions with another cause: a gem that is not a
        // stale hosted copy (agent mode patches it, or it is vendored), a
        // hosted gem that is not installed, any other ecosystem.
        assert_eq!(
            omitted_stale_gems_hint(&omitted, &StaleHostedGems::default()),
            None
        );
        assert_eq!(
            omitted_stale_gems_hint(
                &[failed("pkg:gem/sinatra@4.2.2", "package_not_found")],
                &stale(&both, true)
            ),
            None
        );
        assert_eq!(omitted_stale_gems_hint(&[], &stale(&both, true)), None);
    }

    /// Which omitted packages are stale hosted gems, and whether the scan
    /// with no `--mode` is the one that replaces them.
    #[tokio::test]
    async fn stale_hosted_gems_are_the_unrecorded_gems_on_a_hosted_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            no_telemetry: true,
            ..GlobalArgs::default()
        };
        let manifest_path = common.resolved_manifest_path();
        let failures = [
            failed("pkg:gem/rack@2.2.8", "not_applied"),
            failed("pkg:gem/rake@13.2.1", "not_applied"),
            failed("pkg:gem/json@2.7.0", "hash_mismatch"),
            failed("pkg:npm/a@1.0.0", "not_applied"),
        ];
        const PIN: &str = "11111111-1111-4111-8111-111111111111";
        let hosted: Vec<(String, String)> = [
            "pkg:gem/rack@2.2.8",
            "pkg:gem/json@2.7.0",
            "pkg:npm/a@1.0.0",
        ]
        .map(|purl| (purl.to_string(), PIN.to_string()))
        .to_vec();

        // No patch state beside the lock: a bare scan is a hosted one.
        let gems = StaleHostedGems::among(&common, &manifest_path, &failures, &hosted).await;
        assert_eq!(gems.purls, ["pkg:gem/rack@2.2.8"]);
        assert!(gems.bare_scan_is_hosted);

        // No such gem: nothing of the project is read.
        let gems = StaleHostedGems::among(&common, &manifest_path, &failures, &[]).await;
        assert!(gems.purls.is_empty() && !gems.bare_scan_is_hosted);

        // An agent-mode record of another package: the bare scan keeps
        // agent mode, which replaces no gem.
        let record = |purl: &str, uuid: &str| {
            serde_json::json!({ "patches": { purl: {
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": {},
                "vulnerabilities": {},
                "description": "",
                "license": "MIT",
                "tier": "free",
            }}})
            .to_string()
        };
        std::fs::create_dir_all(manifest_path.parent().unwrap()).unwrap();
        std::fs::write(&manifest_path, record("pkg:npm/b@1.0.0", PIN)).unwrap();
        let gems = StaleHostedGems::among(&common, &manifest_path, &failures, &hosted).await;
        assert_eq!(gems.purls, ["pkg:gem/rack@2.2.8"]);
        assert!(!gems.bare_scan_is_hosted);

        // A record of the gem under the pin's own patch: `apply` patches
        // it in place, so it keeps the general remedy.
        std::fs::write(&manifest_path, record("pkg:gem/rack@2.2.8", PIN)).unwrap();
        let gems = StaleHostedGems::among(&common, &manifest_path, &failures, &hosted).await;
        assert!(gems.purls.is_empty() && !gems.bare_scan_is_hosted);

        // A record of the gem under another patch, which the hosted pin
        // superseded: `apply` would install that patch's files, so the gem
        // still gets the gem remedy (the files to remove: the manifest
        // makes a scan with no `--mode` an agent one).
        let superseded = "22222222-2222-4222-8222-222222222222";
        std::fs::write(&manifest_path, record("pkg:gem/rack@2.2.8", superseded)).unwrap();
        let gems = StaleHostedGems::among(&common, &manifest_path, &failures, &hosted).await;
        assert_eq!(gems.purls, ["pkg:gem/rack@2.2.8"]);
        assert!(!gems.bare_scan_is_hosted);
    }

    #[test]
    fn omission_warning_names_phrase_and_tag() {
        assert_eq!(
            format_omission_warning("pkg:npm/a@1.0.0", "not_applied"),
            "Warning: omitting pkg:npm/a@1.0.0 from VEX: the patched files still hold the \
             original content (not_applied)"
        );
        assert_eq!(
            format_omission_warning("pkg:npm/b@2.0.0", "package_not_found"),
            "Warning: omitting pkg:npm/b@2.0.0 from VEX: the package is not installed \
             (package_not_found)"
        );
        // Unknown tags still read as a sentence and keep the raw tag.
        assert_eq!(
            format_omission_warning("pkg:npm/c@3.0.0", "brand_new_tag"),
            "Warning: omitting pkg:npm/c@3.0.0 from VEX: the patch could not be verified \
             (brand_new_tag)"
        );
        for tag in [
            "package_not_found",
            "not_applied",
            "hash_mismatch",
            "file_not_found",
            "no_files",
            "vendor_hash_mismatch",
            "vendor_artifact_missing",
            "vendor_artifact_too_large",
            "vendor_manifest_unverifiable",
            "stale_install",
            STALE_INSTALL_UNVERIFIED,
            COMPOSER_INSTALL_UNREAD,
            "mirror_overrides_source",
            DEPENDENCY_NOT_INSTALLED,
            DEPENDENCY_MANIFEST_UNVERIFIABLE,
            RECORD_UNAVAILABLE,
            RECORD_MISMATCH,
            VENDOR_UNWIRED,
            REDIRECT_UNWIRED,
            WIRING_CONFLICT,
            GO_WORKSPACE_OVERRIDE,
            GO_VERSION_NOT_SELECTED,
            GO_INSTALLED_TOOL_STALE,
            socket_patch_core::vex::MULTI_RELEASE_UNPATCHED_COPY,
        ] {
            assert_ne!(
                omission_phrase(tag),
                omission_phrase("brand_new_tag"),
                "{tag} has no phrase of its own"
            );
            let reason = omission_reason_message(tag);
            assert!(reason.contains("omitted from VEX"), "{reason}");
        }
        assert_eq!(
            omission_reason_message("hash_mismatch"),
            "patch omitted from VEX: a patched file matches neither the original nor the \
             patched content"
        );
    }

    #[test]
    fn product_undetected_names_unusable_manifests() {
        const LOOKED_FOR: &str = "Detection reads the git `origin` remote, then the name and \
            version in package.json, pyproject.toml, Cargo.toml, go.mod, composer.json, pom.xml, \
            a .csproj or a .gemspec. Pass a name that identifies this project, for example: ";
        let cwd = Path::new("work/proj");
        assert_eq!(
            format_product_undetected(cwd, &[], "--product"),
            format!(
                "The VEX document must name the project it describes (its product), and none \
                 was detected in work/proj. {LOOKED_FOR}--product pkg:generic/proj"
            )
        );
        // An embedded run names its own flag.
        assert_eq!(
            format_product_undetected(cwd, &["package.json"], "--vex-product"),
            format!(
                "The VEX document must name the project it describes (its product), and none \
                 was detected in work/proj. package.json was found but has no usable name and \
                 version. {LOOKED_FOR}--vex-product pkg:generic/proj"
            )
        );
        let many = format_product_undetected(
            cwd,
            &["package.json", "pyproject.toml", "Cargo.toml"],
            "--product",
        );
        assert!(
            many.contains(
                " package.json, pyproject.toml and Cargo.toml were found but have no usable \
                 name and version. "
            ),
            "{many}"
        );
        // No sentence ends on the `.` of the current directory, and none
        // runs past 25 words.
        let here = format_product_undetected(Path::new("."), &[], "--product");
        assert!(
            here.contains("detected in the current directory. "),
            "{here}"
        );
        assert!(!here.contains(".."), "{here}");
        for sentence in many.split(". ") {
            assert!(sentence.split_whitespace().count() <= 25, "{sentence}");
        }
        assert_eq!(join_and(&["a", "b"]), "a and b");
        assert_eq!(join_and(&[]), "");
    }

    #[test]
    fn example_product_is_a_pasteable_purl_from_the_directory_name() {
        assert_eq!(example_product(Path::new("/srv/gemA")), "pkg:generic/gemA");
        assert_eq!(
            example_product(Path::new("/srv/My App (v2)")),
            "pkg:generic/My-App-v2"
        );
        assert_eq!(
            example_product(Path::new("/srv/api.v2_x-1")),
            "pkg:generic/api.v2_x-1"
        );
        // Nothing usable in the name: a neutral placeholder.
        assert_eq!(example_product(Path::new("/")), "pkg:generic/my-app");
        assert_eq!(
            example_product(Path::new("/srv/日本")),
            "pkg:generic/my-app"
        );
    }

    #[test]
    fn org_path_heuristic() {
        assert_eq!(org_looks_like_path(None), None);
        assert_eq!(org_looks_like_path(Some("socketdev")), None);
        assert_eq!(org_looks_like_path(Some("my-org_2")), None);
        assert_eq!(
            org_looks_like_path(Some("out.json")).as_deref(),
            Some("--org \"out.json\" looks like a file path; did you mean -O/--output? (-o is --org)")
        );
        assert!(org_looks_like_path(Some("reports/vex")).is_some());
        assert!(org_looks_like_path(Some("C:\\vex")).is_some());
        assert!(org_looks_like_path(Some("OUT.JSON")).is_some());
    }

    #[derive(Parser)]
    struct Wrap {
        #[command(subcommand)]
        cmd: Sub,
    }

    #[derive(clap::Subcommand)]
    enum Sub {
        Vex(VexArgs),
    }

    // Serial, like every test that parses with the environment: the table
    // of env-bound flags in `args` sets `SOCKET_VEX_*` for its own parses.
    #[test]
    #[serial_test::serial]
    fn parses_with_defaults() {
        let w = Wrap::parse_from(["test", "vex"]);
        match w.cmd {
            Sub::Vex(args) => {
                assert!(args.output.is_none());
                assert!(args.product.is_none());
                assert!(!args.no_verify);
                assert!(!args.no_bazel);
                assert!(args.doc_id.is_none());
                assert!(!args.compact);
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn parses_all_flags() {
        let w = Wrap::parse_from([
            "test",
            "vex",
            "--output",
            "out.vex.json",
            "--product",
            "pkg:npm/app@1.0.0",
            "--no-verify",
            "--no-bazel",
            "--doc-id",
            "urn:uuid:fixed",
            "--compact",
        ]);
        match w.cmd {
            Sub::Vex(args) => {
                assert_eq!(args.output.unwrap().to_str(), Some("out.vex.json"));
                assert_eq!(args.product.as_deref(), Some("pkg:npm/app@1.0.0"));
                assert!(args.no_verify);
                assert!(args.no_bazel);
                assert_eq!(args.doc_id.as_deref(), Some("urn:uuid:fixed"));
                assert!(args.compact);
            }
        }
    }
}

/// Embedded hosted `scan --vex` takes the npm roots and crawled
/// packages from scan's crawl instead of walking the tree again; the VEX
/// document is byte-identical (modulo its per-run timestamps) to the one
/// the tree walk produces.
#[cfg(test)]
mod npm_prior_tests {
    use super::*;
    use socket_patch_core::crawlers::CrawlerOptions;
    use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
    use socket_patch_core::manifest::schema::{PatchFileInfo, PatchRecord, VulnerabilityInfo};
    use socket_patch_core::patch::redirect::RedirectState;
    use std::collections::HashMap;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const TOKEN: &str = "11111111-2222-4333-8444-555555555555";

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn npm_pkg(root: &Path, dir: &str, name: &str, index: &[u8]) {
        put(
            root,
            &format!("{dir}/package.json"),
            format!(r#"{{ "name": "{name}", "version": "1.3.0" }}"#).as_bytes(),
        );
        put(root, &format!("{dir}/index.js"), index);
    }

    /// A hosted left-pad@1.3.0 redirect (ledger record + pinned
    /// package-lock wiring) installed as a root copy, a nested copy, a
    /// workspace member's alias (`packages/a/node_modules/lp`) and a member
    /// copy found only by its identity (`apps/web/node_modules/@me/lp`).
    fn fixture(root: &Path, patched: &[u8], alias: &[u8]) {
        put(
            root,
            "package.json",
            br#"{ "name": "app", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" } }"#,
        );
        npm_pkg(root, "node_modules/left-pad", "left-pad", patched);
        npm_pkg(
            root,
            "node_modules/dep/node_modules/left-pad",
            "left-pad",
            patched,
        );
        npm_pkg(root, "packages/a/node_modules/lp", "left-pad", alias);
        npm_pkg(root, "apps/web/node_modules/@me/lp", "left-pad", patched);
        let url = format!(
            "https://patch.socket.dev/patch/npm/left-pad/1.3.0/{TOKEN}/{UUID}/left-pad-1.3.0.tgz"
        );
        put(
            root,
            "package-lock.json",
            serde_json::json!({
                "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
                "packages": {
                    "": { "name": "app", "version": "1.0.0" },
                    "node_modules/left-pad": {
                        "version": "1.3.0",
                        "resolved": url,
                        "integrity": "sha512-UEFUQ0hFRHBhdGNoZWRQQVRDSEVEcGF0Y2hlZA==",
                    },
                },
            })
            .to_string()
            .as_bytes(),
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files: HashMap::from([(
                "package/index.js".to_string(),
                PatchFileInfo {
                    before_hash: "a".repeat(64),
                    after_hash: compute_git_sha256_from_bytes(patched),
                    mode: None,
                },
            )]),
            vulnerabilities: HashMap::from([(
                "GHSA-rdir-1111".to_string(),
                VulnerabilityInfo {
                    cves: vec!["CVE-2024-1".to_string()],
                    summary: "s".to_string(),
                    severity: "high".to_string(),
                    description: "d".to_string(),
                },
            )]),
            description: "p".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };
        let mut state = RedirectState::new();
        state
            .records
            .insert("pkg:npm/left-pad@1.3.0".to_string(), record);
        put(
            root,
            ".socket/vendor/redirect-state.json",
            serde_json::to_string_pretty(&state).unwrap().as_bytes(),
        );
    }

    /// The document with its per-run timestamps blanked.
    fn untimed(path: &Path) -> serde_json::Value {
        fn strip(v: &mut serde_json::Value) {
            match v {
                serde_json::Value::Object(map) => {
                    if map.contains_key("timestamp") {
                        map.insert("timestamp".into(), serde_json::Value::Null);
                    }
                    map.values_mut().for_each(strip);
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(strip),
                _ => {}
            }
        }
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        strip(&mut doc);
        doc
    }

    async fn run(
        common: &GlobalArgs,
        out: &Path,
        prior: Option<crate::ecosystem_dispatch::NpmCrawlSnapshot>,
    ) -> (
        serde_json::Value,
        usize,
        Vec<FailedPatch>,
        serde_json::Value,
    ) {
        let params = VexBuildParams {
            output: Some(out.to_path_buf()),
            product: Some("pkg:npm/app@1.0.0".into()),
            no_verify: false,
            no_bazel: false,
            doc_id: Some("urn:uuid:00000000-0000-4000-8000-000000000000".into()),
            compact: false,
            assume_applied: Vec::new(),
            known_stale: Vec::new(),
            unjudged: Vec::new(),
            hosted_gem_mirror_refused: false,
            hosted_gem_mirror_check: false,
            dry_run: false,
            flag_prefix: "--vex-",
            npm_prior: prior,
            hosted_uuids: Vec::new(),
            hosted_gem_fixes: Default::default(),
            api_client: RunApiClient::new(),
            warnings_printed: Default::default(),
        };
        let manifest_path = common.resolved_manifest_path();
        match generate_vex_from_manifest_path(common, &params, &manifest_path).await {
            Ok(s) => (
                untimed(out),
                s.statements,
                s.failed,
                serde_json::to_value(&s.warnings).unwrap(),
            ),
            Err(e) => (
                serde_json::json!({ "error": e.code }),
                0,
                Vec::new(),
                serde_json::to_value(e.embedded_warnings()).unwrap(),
            ),
        }
    }

    #[tokio::test]
    async fn embedded_vex_from_the_crawl_snapshot_matches_the_tree_walk() {
        let patched = &b"module.exports = 'patched'\n"[..];
        let pristine = &b"module.exports = 'pristine'\n"[..];
        for (label, alias, want_statements) in [
            ("every copy patched", patched, 1),
            ("stale alias", pristine, 0),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("proj");
            fixture(&root, patched, alias);
            let common = GlobalArgs {
                cwd: root.clone(),
                json: true,
                no_telemetry: true,
                ..GlobalArgs::default()
            };
            let options = CrawlerOptions {
                cwd: root.clone(),
                global: false,
                global_prefix: None,
            };
            let (_, _, _, snapshot) =
                crate::ecosystem_dispatch::crawl_ecosystems_with_npm(&options, None).await;
            let snapshot = snapshot.expect("npm crawled");

            let walked = run(&common, &tmp.path().join("walked.json"), None).await;
            let reused = run(
                &common,
                &tmp.path().join("reused.json"),
                Some(snapshot.clone()),
            )
            .await;
            assert_eq!(walked, reused, "{label}");
            assert_eq!(walked.1, want_statements, "{label}: {:?}", walked);

            // A snapshot taken with other crawler options is ignored.
            let other = CrawlerOptions {
                cwd: tmp.path().to_path_buf(),
                global: false,
                global_prefix: None,
            };
            let (_, _, _, foreign) =
                crate::ecosystem_dispatch::crawl_ecosystems_with_npm(&other, None).await;
            let ignored = run(&common, &tmp.path().join("ignored.json"), foreign).await;
            assert_eq!(walked, ignored, "{label} (foreign snapshot)");
        }
    }
}

#[cfg(test)]
mod mirror_refusal_tests {
    use super::*;
    use crate::commands::vex_sources::HostedWiring;
    use socket_patch_core::manifest::schema::PatchRecord;
    use std::collections::{BTreeMap, HashSet};

    /// The current scan can refuse routing while VEX rediscovers an older pin
    /// outside its candidates. Only hosted gem inference is affected; actual
    /// installed verification is covered by the native repeat-scan capstone.
    #[tokio::test]
    async fn mirror_refusal_denies_hosted_gem_inference_without_gating_other_evidence() {
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            json: true,
            no_telemetry: true,
            ..Default::default()
        };
        let purls = [
            "pkg:gem/captured@1.0.0?platform=ruby",
            "pkg:gem/agent@1.0.0",
            "pkg:npm/other@1.0.0",
            "pkg:gem/vendor@1.0.0",
        ];
        for refused in [false, true] {
            for no_verify in [false, true] {
                let mut view = PatchManifest::new();
                for (index, purl) in purls.iter().enumerate() {
                    let record: PatchRecord = serde_json::from_value(serde_json::json!({
                        "uuid": format!("00000000-0000-4000-8000-00000000000{index}"),
                        "exportedAt": "2026-01-01T00:00:00Z",
                        "files": {"index.js": {"beforeHash": "a".repeat(64), "afterHash": "b".repeat(64)}},
                        "vulnerabilities": {format!("GHSA-mirror-000{index}"): {"cves": [format!("CVE-2026-100{index}")], "summary": "test", "severity": "high", "description": "test"}},
                        "description": "test", "license": "MIT", "tier": "free"
                    })).unwrap();
                    view.patches.insert(purl.to_string(), record);
                }
                let hosted = BTreeMap::from([purls[0], purls[2]].map(|purl| {
                    (
                        purl.to_string(),
                        HostedWiring {
                            uuid: view.patches[purl].uuid.clone(),
                            refs: Vec::new(),
                        },
                    )
                }));
                let vendor_entry = serde_json::from_value(serde_json::json!({
                    "ecosystem": "gem", "basePurl": purls[3], "uuid": view.patches[purls[3]].uuid,
                    "artifact": {"path": ".socket/vendor/gem/test/gem"}, "wiring": []
                }))
                .unwrap();
                let plan = Plan {
                    view,
                    vendor_entries: HashMap::from([(purls[3].to_string(), vendor_entry)]),
                    vendor_pins: HashMap::new(),
                    redirected: vec![purls[0].to_string(), purls[2].to_string()],
                    lockfile_basis: HashSet::from([purls[0].to_string(), purls[2].to_string()]),
                    hosted,
                    gated: Vec::new(),
                    notes: Vec::new(),
                    unchecked_jars: Default::default(),
                };
                let mut params = VexEmbedArgs {
                    vex: Some(tmp.path().join(format!("{refused}-{no_verify}.json"))),
                    vex_product: Some("pkg:generic/test@1.0.0".into()),
                    vex_no_verify: no_verify,
                    ..Default::default()
                }
                .to_build_params(None);
                params.hosted_gem_mirror_refused = refused;
                // Even a supplied assumption cannot revive the refused pin;
                // qualifier-insensitive exemption matching remains intact.
                params.assume_applied = purls
                    .iter()
                    .map(|purl| purl.split('?').next().unwrap().to_string())
                    .collect();
                let summary = generate_vex(&common, &params, plan, &mut Vec::new())
                    .await
                    .unwrap_or_else(|err| panic!("{}: {}", err.code, err.message));
                assert_eq!(summary.statements, if refused { 3 } else { 4 });
                let doc = serde_json::to_string(&summary.doc).unwrap();
                assert_eq!(doc.contains("pkg:gem/captured@"), !refused);
                for purl in &purls[1..] {
                    assert!(doc.contains(purl), "{purl}: {doc}");
                }
                assert_eq!(summary.failed.len(), usize::from(refused));
                if refused {
                    assert_eq!(summary.failed[0].purl, purls[0]);
                    assert_eq!(
                        summary.failed[0].reason,
                        if no_verify {
                            "mirror_overrides_source"
                        } else {
                            "package_not_found"
                        }
                    );
                }
            }
        }
    }

    /// Bugbot (PR #684): a hosted scan with no gem candidate (empty catalog,
    /// paid-only gem, withdrawn offer) emits no mirror refusal warning, yet
    /// its embedded VEX still rediscovers older hosted gem pins. The check
    /// runs over the plan's own pin sources, independently of candidates.
    #[tokio::test]
    #[serial_test::serial]
    async fn mirror_check_refuses_rediscovered_pins_without_gem_candidates() {
        let _env = crate::bundler_env_unset();
        use socket_patch_core::vex::discover::PatchedRef;
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            json: true,
            no_telemetry: true,
            ..Default::default()
        };
        let gem = "pkg:gem/captured@1.0.0";
        let npm = "pkg:npm/other@1.0.0";
        let uuid = "00000000-0000-4000-8000-000000000000";
        let source = format!("https://patch.socket.dev/gem/tok/{uuid}/");
        std::fs::create_dir(tmp.path().join(".bundle")).unwrap();
        // (app config, check on, gem attested)
        let cases = [
            (None, true, true),
            (Some("BUNDLE_MIRROR__ALL"), false, true),
            (Some("BUNDLE_MIRROR__ALL"), true, false),
            (Some("BUNDLE_MIRROR__PATCH__SOCKET__DEV"), true, false),
            (Some("BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/"), true, true),
        ];
        for (index, (key, check, attested)) in cases.into_iter().enumerate() {
            let config = tmp.path().join(".bundle/config");
            match key {
                Some(key) => {
                    std::fs::write(&config, format!("---\n{key}: \"https://m.example/\"\n"))
                        .unwrap()
                }
                None => {
                    let _ = std::fs::remove_file(&config);
                }
            }
            let mut view = PatchManifest::new();
            for (n, purl) in [gem, npm].into_iter().enumerate() {
                let record: PatchRecord = serde_json::from_value(serde_json::json!({
                    "uuid": format!("00000000-0000-4000-8000-00000000000{n}"),
                    "exportedAt": "2026-01-01T00:00:00Z",
                    "files": {"index.js": {"beforeHash": "a".repeat(64), "afterHash": "b".repeat(64)}},
                    "vulnerabilities": {format!("GHSA-mirror-100{n}"): {"cves": [format!("CVE-2026-200{n}")], "summary": "test", "severity": "high", "description": "test"}},
                    "description": "test", "license": "MIT", "tier": "free"
                }))
                .unwrap();
                view.patches.insert(purl.to_string(), record);
            }
            let hosted = BTreeMap::from([
                (
                    gem.to_string(),
                    HostedWiring {
                        uuid: uuid.into(),
                        refs: vec![PatchedRef::hosted(
                            gem.into(),
                            uuid.into(),
                            "Gemfile.lock",
                            Some(&source),
                            None,
                            false,
                        )],
                    },
                ),
                (
                    npm.to_string(),
                    HostedWiring {
                        uuid: view.patches[npm].uuid.clone(),
                        refs: Vec::new(),
                    },
                ),
            ]);
            let plan = Plan {
                view,
                vendor_entries: HashMap::new(),
                vendor_pins: HashMap::new(),
                redirected: vec![gem.to_string(), npm.to_string()],
                lockfile_basis: HashSet::from([gem.to_string(), npm.to_string()]),
                hosted,
                gated: Vec::new(),
                notes: Vec::new(),
                unchecked_jars: Default::default(),
            };
            let mut params = VexEmbedArgs {
                vex: Some(tmp.path().join(format!("{index}.json"))),
                vex_product: Some("pkg:generic/test@1.0.0".into()),
                vex_no_verify: true,
                ..Default::default()
            }
            .to_build_params(None);
            // No candidate refused anything this run: only the plan check.
            params.hosted_gem_mirror_check = check;
            let summary = generate_vex(&common, &params, plan, &mut Vec::new())
                .await
                .unwrap_or_else(|err| panic!("{}: {}", err.code, err.message));
            let doc = serde_json::to_string(&summary.doc).unwrap();
            assert_eq!(doc.contains(gem), attested, "case {index}: {doc}");
            assert!(doc.contains(npm), "case {index}: {doc}");
            if !attested {
                assert_eq!(summary.failed.len(), 1, "case {index}");
                assert_eq!(summary.failed[0].purl, gem);
                assert_eq!(summary.failed[0].reason, "mirror_overrides_source");
            }
        }
    }
}

#[cfg(test)]
mod derived_cache_tests {
    use super::*;
    use socket_patch_core::manifest::schema::PatchRecord;
    use socket_patch_core::patch::jvm_jar::{DerivedCache, DerivedVerdict};
    use std::collections::BTreeMap;

    const PURL: &str = "pkg:maven/com.x/lib@1.0";

    /// An attested Gradle copy of [`PURL`]: `(outcome, view, copies)` over
    /// one `files-2.1` hash dir under `home` holding `lib-1.0.jar`.
    fn attested_gradle_copy(
        home: &Path,
    ) -> (VerifyOutcome, PatchManifest, HashMap<String, Vec<PathBuf>>) {
        let version_dir = home.join("caches/modules-2/files-2.1/com.x/lib/1.0");
        let hash_dir = version_dir.join("0123456789abcdef0123456789abcdef01234567");
        std::fs::create_dir_all(&hash_dir).unwrap();
        std::fs::write(hash_dir.join("lib-1.0.jar"), b"patched jar").unwrap();
        let record: PatchRecord = serde_json::from_value(serde_json::json!({
            "uuid": "00000000-0000-4000-8000-000000000000",
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": {"lib-1.0.jar": {"beforeHash": "a".repeat(64), "afterHash": "b".repeat(64)}},
            "vulnerabilities": {"GHSA-derived-0000": {"cves": [], "summary": "test", "severity": "high", "description": "test"}},
            "description": "test", "license": "MIT", "tier": "free"
        }))
        .unwrap();
        let mut view = PatchManifest::new();
        view.patches.insert(PURL.to_string(), record);
        let outcome = VerifyOutcome {
            applied: vec![PURL.to_string()],
            ..Default::default()
        };
        let copies = HashMap::from([(PURL.to_string(), vec![version_dir])]);
        (outcome, view, copies)
    }

    async fn withhold(check: DerivedCopiesIn) -> (VerifyOutcome, Vec<RunWarning>) {
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            json: true,
            no_telemetry: true,
            ..Default::default()
        };
        let (mut outcome, view, copies) = attested_gradle_copy(tmp.path());
        let mut warnings = Vec::new();
        withhold_unpatched_jvm_copies(
            &mut outcome,
            &view,
            &copies,
            &BTreeMap::new(),
            check,
            &common,
            &mut warnings,
        )
        .await;
        (outcome, warnings)
    }

    /// A derived-cache check that dies proves nothing about the copies it
    /// would have found: the purl is withheld, never attested by default.
    #[tokio::test]
    async fn a_derived_cache_check_that_panics_withholds_the_purl() {
        fn clean(_: &DerivedCache, _: &Path, _: &str) -> Option<DerivedVerdict> {
            Some(DerivedVerdict::default())
        }
        fn not_a_hash_dir(_: &DerivedCache, _: &Path, _: &str) -> Option<DerivedVerdict> {
            None
        }
        fn dies(_: &DerivedCache, _: &Path, _: &str) -> Option<DerivedVerdict> {
            panic!("derived-cache walk died")
        }
        for (what, check) in [
            ("clean", clean as DerivedCopiesIn),
            ("not a hash dir", not_a_hash_dir),
        ] {
            let (outcome, warnings) = withhold(check).await;
            assert_eq!(outcome.applied, vec![PURL.to_string()], "{what}");
            assert!(outcome.failed.is_empty(), "{what}: {:?}", outcome.failed);
            assert!(warnings.is_empty(), "{what}: {warnings:?}");
        }
        let (outcome, warnings) = withhold(dies).await;
        assert!(outcome.applied.is_empty(), "{:?}", outcome.applied);
        assert_eq!(
            outcome.failed,
            vec![FailedPatch {
                purl: PURL.to_string(),
                reason: "gradle_unpatched_copy".to_string(),
            }]
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].code, "vex_gradle_derived_cache_check_failed");
        assert!(warnings[0].detail.starts_with(PURL), "{warnings:?}");
    }
}

#[cfg(test)]
mod unjudged_tests {
    use super::*;
    use crate::commands::vex_sources::HostedWiring;
    use socket_patch_core::manifest::schema::PatchRecord;
    use std::collections::{BTreeMap, HashSet};

    /// A copy the in-run hosted probes could not judge is withheld as
    /// `stale_install_unverified`, whatever `assume_applied` or
    /// `--no-verify` say; positive stale evidence keeps `stale_install`.
    #[tokio::test]
    async fn unjudged_installs_are_withheld_even_when_assumed_applied() {
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            json: true,
            no_telemetry: true,
            ..Default::default()
        };
        let purls = [
            "pkg:pypi/judged@1.0.0",
            "pkg:pypi/unjudged@1.0.0",
            "pkg:gem/both@1.0.0",
        ];
        for no_verify in [false, true] {
            let mut view = PatchManifest::new();
            for (index, purl) in purls.iter().enumerate() {
                let record: PatchRecord = serde_json::from_value(serde_json::json!({
                    "uuid": format!("00000000-0000-4000-8000-00000000000{index}"),
                    "exportedAt": "2026-01-01T00:00:00Z",
                    "files": {"m.py": {"beforeHash": "a".repeat(64), "afterHash": "b".repeat(64)}},
                    "vulnerabilities": {format!("GHSA-unjudged-000{index}"): {"cves": [format!("CVE-2026-200{index}")], "summary": "test", "severity": "high", "description": "test"}},
                    "description": "test", "license": "MIT", "tier": "free"
                }))
                .unwrap();
                view.patches.insert(purl.to_string(), record);
            }
            let hosted = BTreeMap::from(purls.map(|purl| {
                (
                    purl.to_string(),
                    HostedWiring {
                        uuid: view.patches[purl].uuid.clone(),
                        refs: Vec::new(),
                    },
                )
            }));
            let plan = Plan {
                view,
                vendor_entries: HashMap::new(),
                vendor_pins: HashMap::new(),
                redirected: purls.map(str::to_string).to_vec(),
                lockfile_basis: purls
                    .map(str::to_string)
                    .into_iter()
                    .collect::<HashSet<_>>(),
                hosted,
                gated: Vec::new(),
                notes: Vec::new(),
                unchecked_jars: Default::default(),
            };
            let mut params = VexEmbedArgs {
                vex: Some(tmp.path().join(format!("{no_verify}.json"))),
                vex_product: Some("pkg:generic/test@1.0.0".into()),
                vex_no_verify: no_verify,
                ..Default::default()
            }
            .to_build_params(None);
            params.assume_applied = purls.map(str::to_string).to_vec();
            params.known_stale = vec![purls[2].to_string()];
            params.unjudged = vec![format!("{}?artifact_id=x", purls[1]), purls[2].to_string()];
            let summary = generate_vex(&common, &params, plan, &mut Vec::new())
                .await
                .unwrap_or_else(|err| panic!("{}: {}", err.code, err.message));
            assert_eq!(summary.statements, 1, "no_verify={no_verify}");
            let doc = serde_json::to_string(&summary.doc).unwrap();
            assert!(doc.contains(purls[0]), "{doc}");
            assert!(!doc.contains(purls[1]) && !doc.contains(purls[2]), "{doc}");
            let mut failed: Vec<(&str, &str)> = summary
                .failed
                .iter()
                .map(|f| (f.purl.as_str(), f.reason.as_str()))
                .collect();
            failed.sort();
            assert_eq!(
                failed,
                [
                    (purls[2], "stale_install"),
                    (purls[1], STALE_INSTALL_UNVERIFIED),
                ],
                "no_verify={no_verify}"
            );
        }
    }
}

#[cfg(test)]
mod bazel_tests {
    use super::*;
    use crate::commands::vex_sources::HostedWiring;
    use socket_patch_core::manifest::schema::PatchRecord;
    use std::collections::BTreeMap;

    /// The step that finds what Bazel does not build, on a workspace on
    /// disk whose hubs read the project's pnpm lock and requirements file.
    /// A project run takes the npm patch of the installed copy and the
    /// PyPI patch of the committed copy out of the applied set and gives
    /// each back with its action statement, which names the call and what
    /// to run; a warning says the same after the package, in the order of
    /// the packages whatever the order of the applied set. Nothing is
    /// omitted. The PyPI package also leaves the list of those whose
    /// installed tree differs from the committed copy, which the crate
    /// stays on: that warning is about an attestation of the copy. The
    /// step leaves the hosted pin and the crate alone, and so a
    /// patch of the installed copy whose record names no advisory, which
    /// no run attests. A `--global` run, whose packages are not the
    /// project's, changes nothing. Nor does a run with `--vex-no-bazel`,
    /// whose document is about the installed tree: the step returns before
    /// it asks about a package, and every set it was given is as it was.
    /// The lookup of the workspace reads `SOCKET_NO_BAZEL` from the
    /// environment, so the test holds it unset.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_bazel_step_finds_what_no_hub_builds_in_a_project_run_only() {
        let _unset = crate::test_env::EnvGuard::unset(socket_patch_core::bazel::OFF_ENV);
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let module = "module(name = \"shop\")\n\
            bazel_dep(name = \"aspect_rules_js\", version = \"3.6.0\")\n\
            bazel_dep(name = \"rules_python\", version = \"2.5.0\")\n\
            npm = use_extension(\"@aspect_rules_js//npm:extensions.bzl\", \"npm\")\n\
            npm.npm_translate_lock(name = \"npm\", pnpm_lock = \"//:pnpm-lock.yaml\")\n\
            pip = use_extension(\"@rules_python//python/extensions:pip.bzl\", \"pip\")\n\
            pip.parse(hub_name = \"pip\", requirements_lock = \"//:requirements.txt\")\n";
        let lock = "lockfileVersion: '9.0'\n\npackages:\n\n  is-odd@3.0.1:\n    \
            resolution: {integrity: sha512-AAAA}\n\n  left-pad@1.3.0:\n    \
            resolution: {integrity: sha512-BBBB}\n\n  is-even@1.0.0:\n    \
            resolution: {integrity: sha512-CCCC}\n";
        let files = [
            (".git/HEAD", "ref: refs/heads/main\n"),
            ("MODULE.bazel", module),
            ("pnpm-lock.yaml", lock),
            (
                "requirements.txt",
                "./.socket/vendor/pypi/u/idna-3.6-py3-none-any.whl\n",
            ),
        ];
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let purls = [
            "pkg:npm/left-pad@1.3.0",
            "pkg:pypi/idna@3.6",
            "pkg:npm/is-odd@3.0.1",
            "pkg:cargo/serde@1.0.0",
            "pkg:npm/is-even@1.0.0",
        ];
        let advisory = serde_json::json!({ "GHSA-test-aaaa-bbbb": {
            "cves": [], "summary": "s", "severity": "high", "description": "d",
        }});
        let mut view = PatchManifest::new();
        for (index, purl) in purls.iter().enumerate() {
            let record: PatchRecord = serde_json::from_value(serde_json::json!({
                "uuid": format!("00000000-0000-4000-8000-00000000000{index}"),
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": {"index.js": {"beforeHash": "a".repeat(64), "afterHash": "b".repeat(64)}},
                "vulnerabilities": if index < 4 { advisory.clone() } else { serde_json::json!({}) },
                "description": "test", "license": "MIT", "tier": "free"
            }))
            .unwrap();
            view.patches.insert(purl.to_string(), record);
        }
        let wiring = HostedWiring {
            uuid: view.patches[purls[2]].uuid.clone(),
            refs: Vec::new(),
        };
        let plan = Plan {
            view,
            vendor_entries: HashMap::new(),
            vendor_pins: HashMap::from([(purls[1].to_string(), vec!["requirements.txt".into()])]),
            redirected: vec![purls[2].to_string()],
            lockfile_basis: HashSet::new(),
            hosted: BTreeMap::from([(purls[2].to_string(), wiring)]),
            gated: Vec::new(),
            notes: Vec::new(),
            unchecked_jars: Default::default(),
        };
        for (global, no_bazel) in [(false, false), (true, false), (false, true)] {
            let common = GlobalArgs {
                cwd: root.clone(),
                json: true,
                no_telemetry: true,
                global,
                ..Default::default()
            };
            let embedded = VexEmbedArgs {
                vex_no_bazel: no_bazel,
                ..Default::default()
            };
            let params = embedded.to_build_params(None);
            let drifted = [purls[1], purls[3]].map(str::to_string);
            let applied: Vec<String> = purls.iter().rev().map(|purl| purl.to_string()).collect();
            let mut outcome = VerifyOutcome {
                applied: applied.clone(),
                vendored_out_of_sync: drifted.to_vec(),
                ..Default::default()
            };
            let mut warnings = Vec::new();
            let affected =
                unbuilt_by_bazel(&mut outcome, &plan, &common, &params, &mut warnings).await;
            assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
            let details: Vec<&str> = warnings.iter().map(|w| w.detail.as_str()).collect();
            if global || no_bazel {
                let run = format!("--global: {global}, --vex-no-bazel: {no_bazel}");
                assert_eq!(outcome.applied, applied, "{run}");
                assert_eq!(outcome.vendored_out_of_sync, drifted, "{run}");
                assert_eq!((affected, details), (vec![], vec![]), "{run}");
                continue;
            }
            assert_eq!(outcome.applied, applied[..3]);
            assert_eq!(outcome.vendored_out_of_sync, drifted[1..]);
            let codes: Vec<&str> = warnings.iter().map(|w| w.code.as_str()).collect();
            assert_eq!(codes, [BAZEL_NOT_IN_BUILD; 2]);
            let installed = "Bazel builds this package from pnpm-lock.yaml \
                (`npm.npm_translate_lock`, MODULE.bazel:5), which does not name Socket patch \
                00000000-0000-4000-8000-000000000000: the patch is only in the installed copy. \
                Run `socket-patch scan --mode hosted` in the directory of that lock to pin the \
                patch there. If what you ship is the installed tree and not what Bazel builds, \
                pass `--no-bazel` (`--vex-no-bazel` on scan, apply and vendor).";
            let committed = "Bazel builds no package from the line of requirements.txt that \
                points at the copy of Socket patch 00000000-0000-4000-8000-000000000001 under \
                .socket/vendor (`pip.parse`, MODULE.bazel:7): the build fails, or takes the \
                registry's package. Run `socket-patch vendor --revert`, then `socket-patch scan \
                --mode hosted`.";
            let expected = [(purls[0], installed), (purls[1], committed)];
            let said: Vec<(&str, &str)> = (affected.iter())
                .map(|(purl, action)| (purl.as_str(), action.as_str()))
                .collect();
            assert_eq!(said, expected);
            let warned = expected
                .map(|(purl, action)| format!("{purl}: the VEX document says affected. {action}"));
            assert_eq!(details, warned);
        }
    }
}

#[cfg(test)]
mod unattested_doc_tests {
    use super::*;
    use crate::commands::lock_cli;
    use socket_patch_core::patch::apply_lock::LockError;
    use std::time::Duration;

    const PREVIOUS: &str = r#"{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}"#;

    /// A wet, quiet run's arguments and `--vex` path, with `content` at it.
    fn run_with(content: &str) -> (tempfile::TempDir, GlobalArgs, VexEmbedArgs, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("socket.vex.json");
        std::fs::write(&path, content).unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            silent: true,
            no_telemetry: true,
            ..Default::default()
        };
        let vex = VexEmbedArgs {
            vex: Some(path.clone()),
            ..Default::default()
        };
        (tmp, common, vex, path)
    }

    /// A failed run that never reached its VEX step removes the document
    /// found before it ran; a run that succeeded leaves it.
    #[tokio::test]
    async fn a_failed_run_removes_the_document_it_found() {
        for (code, stays) in [(0, true), (1, false), (2, false)] {
            let (_tmp, common, vex, path) = run_with(PREVIOUS);
            let ended = vex.watch(&common, true).await.over(async { code }).await;
            assert_eq!(ended, code);
            assert_eq!(path.exists(), stays, "exit {code}");
        }
    }

    /// The forms that write no document never remove one: a dry run, and a
    /// command form with no VEX step (`--check`, `vendor --revert`).
    #[tokio::test]
    async fn a_run_that_writes_no_document_leaves_the_one_it_found() {
        let (_tmp, mut common, vex, path) = run_with(PREVIOUS);
        vex.watch(&common, false).await.over(async { 1 }).await;
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        assert!(path.exists(), "a form with no VEX step");
        common.dry_run = true;
        vex.watch(&common, true).await.over(async { 1 }).await;
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        assert!(path.exists(), "a dry run");
    }

    /// Once the VEX step ran, the document at the path is that step's: the
    /// one it wrote stays whatever the run's exit code (a hosted scan
    /// attests its confirmed pins and can still report a failure).
    #[tokio::test]
    async fn a_document_the_vex_step_wrote_is_kept() {
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        let watch = vex.watch(&common, true).await;
        let _params = vex.clone().to_build_params(None);
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        watch.over(async { 1 }).await;
        assert!(path.exists());
    }

    /// A document written while this run ran is another run's: it stays,
    /// at the run's report and on its way out.
    #[tokio::test]
    async fn a_document_written_since_is_kept() {
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        let watch = vex.watch(&common, true).await;
        let newer = PREVIOUS.replace("[]", "[ ]");
        std::fs::write(&path, &newer).unwrap();
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        watch.over(async { 1 }).await;
        assert_eq!(std::fs::read_to_string(&path).unwrap(), newer);
    }

    /// A document that appeared at an empty path while the run ran is not
    /// the run's to remove either.
    #[tokio::test]
    async fn a_document_that_was_not_there_is_kept() {
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        std::fs::remove_file(&path).unwrap();
        let watch = vex.watch(&common, true).await;
        std::fs::write(&path, PREVIOUS).unwrap();
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        watch.over(async { 1 }).await;
        assert!(path.exists());
    }

    /// A run refused the project lock removes nothing: the run holding the
    /// lock may have written the document just before this one started.
    #[tokio::test]
    async fn a_run_refused_the_lock_keeps_the_document() {
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        let watch = vex.watch(&common, true).await;
        let code = watch
            .over(async {
                lock_cli::lock_failure(&LockError::Held, Duration::ZERO);
                assert!(vex.remove_unattested_doc(&common).await.is_none());
                1
            })
            .await;
        assert_eq!(code, 1);
        assert!(path.exists());
        // The refusal is that run's alone.
        assert!(!lock_cli::refused_in_this_run());
        assert!(vex.remove_unattested_doc(&common).await.is_some());
    }

    /// A step skipped for a busy lock (the `scan --prune` pass) is not a
    /// refused run: a scan that fails after it still removes the document.
    #[tokio::test]
    async fn a_step_skipped_for_the_lock_does_not_keep_the_document() {
        assert_eq!(
            lock_cli::lock_skip_reason(&LockError::Held, Duration::ZERO),
            lock_cli::lock_failure(&LockError::Held, Duration::ZERO)
        );
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        vex.watch(&common, true)
            .await
            .over(async {
                lock_cli::lock_skip_reason(&LockError::Held, Duration::ZERO);
                assert!(!lock_cli::refused_in_this_run());
                1
            })
            .await;
        assert!(!path.exists());
    }

    /// A run that waited for the lock removes the document it finds when
    /// it gets the lock: the run it waited for wrote that one, and this
    /// run's failure makes it stale. A document written after that is
    /// still another run's.
    #[tokio::test]
    async fn the_document_found_under_the_lock_is_the_one_removed() {
        let newer = PREVIOUS.replace("[]", "[ ]");
        for (written_after_the_lock, stays) in [(false, false), (true, true)] {
            let (tmp, common, vex, path) = run_with(PREVIOUS);
            let socket_dir = tmp.path().join(".socket");
            vex.watch(&common, true)
                .await
                .over(async {
                    if !written_after_the_lock {
                        std::fs::write(&path, &newer).unwrap();
                    }
                    let first = lock_cli::acquire_with_status(&socket_dir, Duration::ZERO, false);
                    drop(first.expect("the lock is free"));
                    if written_after_the_lock {
                        std::fs::write(&path, &newer).unwrap();
                    }
                    // A later hold of the lock is not the run's first.
                    let again = lock_cli::acquire_with_status(&socket_dir, Duration::ZERO, false);
                    drop(again.expect("the lock is free"));
                    1
                })
                .await;
            assert_eq!(path.exists(), stays, "{written_after_the_lock}");
        }
    }

    /// A document that appeared at an empty path before the run took the
    /// lock is removed too.
    #[tokio::test]
    async fn a_document_that_appeared_before_the_lock_is_removed() {
        let (tmp, common, vex, path) = run_with(PREVIOUS);
        std::fs::remove_file(&path).unwrap();
        let socket_dir = tmp.path().join(".socket");
        vex.watch(&common, true)
            .await
            .over(async {
                std::fs::write(&path, PREVIOUS).unwrap();
                let lock = lock_cli::acquire_with_status(&socket_dir, Duration::ZERO, false);
                drop(lock.expect("the lock is free"));
                1
            })
            .await;
        assert!(!path.exists());
    }

    /// Only the OpenVEX namespace marks an OpenVEX document: a file whose
    /// `@context` merely mentions `openvex.dev` is kept, by a failed host
    /// run and by a failed VEX step.
    #[tokio::test]
    async fn only_the_openvex_namespace_is_an_openvex_document() {
        for (context, removed) in [
            ("https://openvex.dev/ns", true),
            ("https://openvex.dev/ns/v0.2.0", true),
            ("https://openvex.dev/nsx", false),
            ("https://example.org/ns/openvex.dev-metadata", false),
            ("http://openvex.dev.example.org/ns", false),
        ] {
            let content = format!(r#"{{"@context":"{context}","statements":[]}}"#);
            let (_tmp, common, vex, path) = run_with(&content);
            assert_eq!(is_openvex_doc(&path).await, removed, "{context}");
            vex.watch(&common, true).await.over(async { 1 }).await;
            assert_eq!(!path.exists(), removed, "{context}: a failed host run");
            std::fs::write(&path, &content).unwrap();
            assert_eq!(remove_stale_vex_doc(&path).await, removed, "{context}");
        }
    }

    /// The path is settled once: the removal is reported by whichever of
    /// the run's report and its way out gets there first.
    #[tokio::test]
    async fn the_removal_is_reported_once() {
        let (_tmp, common, vex, path) = run_with(PREVIOUS);
        let watch = vex.watch(&common, true).await;
        let warning = vex.remove_unattested_doc(&common).await.unwrap();
        assert_eq!(warning.code, "vex_stale_doc_removed");
        assert!(!path.exists());
        // A later step of the same run puts a file back: not this run's
        // to remove again.
        std::fs::write(&path, PREVIOUS).unwrap();
        watch.over(async { 1 }).await;
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        assert!(path.exists());
    }

    /// Only an OpenVEX document is removed.
    #[tokio::test]
    async fn another_file_at_the_path_is_kept() {
        let (_tmp, common, vex, path) = run_with(r#"{"name":"precious"}"#);
        vex.watch(&common, true).await.over(async { 1 }).await;
        assert!(vex.remove_unattested_doc(&common).await.is_none());
        assert!(path.exists());
    }
}
