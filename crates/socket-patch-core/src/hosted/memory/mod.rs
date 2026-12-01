//! The hosted-mode redirect engine over an in-memory repository: no
//! filesystem, no subprocesses, no environment reads, no telemetry. Every
//! patch lookup goes through the caller's [`PatchApi`]; the caller hands
//! in the repository's candidate files (chosen by [`select_paths`]) and
//! gets back the changed files (v5 hosted mode keeps no ledger: the
//! rewritten lockfiles are the whole record).
//!
//! Per project root the result matches `scan --mode hosted --json` over a
//! checkout holding the same files (the parity tests hold the two paths to
//! it), with these differences by design: patch lookups are shared across
//! roots (one call per purl / uuid / url), a 401/403 is a project error
//! instead of a public-proxy fallback, the Pipenv major is an option
//! instead of a `pipenv --version` probe, the npm allow-remote planner sees
//! no user/global npm config, and a vendored→hosted takeover is refused
//! (`vendored_takeover_unsupported_in_memory`). Maven and NuGet have no
//! lockfile inventory (disk discovers them only through installed-tree
//! crawlers), so their files raise `ecosystem_unsupported_in_memory`. A dry
//! run still requests reference grants, exactly like the disk dry run.
//!
//! Cargo member manifests are chosen by content on disk (`members`,
//! `exclude`, path dependencies and `[patch]` paths, anywhere but
//! `target/`), which a tree listing cannot evaluate. So [`select_paths`]
//! asks for every `Cargo.toml` under a Cargo root outside `target/`
//! segments (`vendor/`, `node_modules/` and dot-directories included) and
//! the engine repeats the disk walk over them; manifests the walk never
//! reaches are read and ignored. The one exception is `cargo vendor`
//! output: a manifest in or below a directory holding
//! `.cargo-checksum.json` is registry source the walk never reads, so it
//! is not fetched; a path dependency or `[patch]` path into such a crate
//! then fails closed (`redirect_cargo_transitive_dependents`). The cost is
//! over-fetch: a Rust repo with many committed fixture or example crates
//! streams all of them, and each counts toward `maxFiles` /
//! `maxTotalBytes`, so such a repo can fail with a `limit` error where the
//! disk run would succeed. Fetching fewer would instead silently drop
//! manifests the disk run pins.
//!
//! A pnpm workspace member's own `pnpm-lock.yaml` (a root the nearest
//! ancestor `pnpm-workspace.yaml` lists) is demoted into that workspace
//! root, which reads it as a disk run from the root does: pinned beside the
//! root lock under `sharedWorkspaceLockfile: false`, ignored beside a
//! shared root lock (#492). Only once the root's files confirm it (the
//! globs read and list the member, which has a package manifest, and the
//! root pins or knowingly ignores its lock) and socket.yml admits the root:
//! otherwise the member keeps its lock as a root of its own. Path selection
//! cannot read the globs, so under a workspace root it fetches every
//! `pnpm-lock.yaml` beside a package manifest outside pnpm's skipped trees,
//! the same over-fetch tradeoff as Cargo member manifests above.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use crate::api::client::PatchApi;
use crate::api::types::PatchSearchResult;
use crate::crawlers::Ecosystem;
use crate::utils::cargo_workspace::member_manifests_in_memory;
use crate::vendor::lock_inventory::{
    inventory_project_diagnosed_in, MemoryEntry, MemoryProject, ProjectView,
};
use tokio_util::sync::CancellationToken;

pub(crate) mod discover;
pub mod limits;
pub mod roots;
pub mod select;
pub(crate) mod stages;
pub mod types;

pub use limits::SessionBuilder;
pub use select::{candidate_files, safe_repo_path, select_paths};
pub use types::*;

use crate::policy::{
    patch_severity_order, policy_block, FilterReason, FilteredEntry, MemoryPolicyFs, PolicyError,
    PolicySource, Root, RootFile, SelectionPolicy, PATCHES_DISABLED, POLICY_FILE_NAMES,
};
use crate::rollout::stage::{
    classify, lookup_incomplete, mark_pinned, offers_from_results, Offers, RecordedIndex, Row,
    Stage, ROLLOUT_DEFERRED,
};
use crate::utils::purl_key::PurlKey;
use discover::Provider;
use stages::{Planned, RewriteRefused, Rewritten, StageOptions};

/// `"<crate version>+<git sha or 'unknown'>"`; the sha comes from the
/// `SOCKET_PATCH_GIT_SHA` build-time variable.
pub fn engine_version() -> String {
    format!(
        "{}+{}",
        env!("CARGO_PKG_VERSION"),
        option_env!("SOCKET_PATCH_GIT_SHA").unwrap_or("unknown")
    )
}

/// Run the engine. Resolves with the result, or rejects with an
/// [`EngineError`]: a limit breach, unusable input, cancellation through
/// `cancel` (checked around every await and between roots in the CPU-bound
/// inventory / plan / rewrite phases — one root's running parser is not
/// interrupted), or an engine bug. Provider failures never reject; they
/// become project errors and warnings.
pub async fn run_in_memory(
    input: HostedScanInput,
    provider: Arc<dyn PatchApi>,
    cancel: CancellationToken,
) -> Result<HostedScanOutput, EngineError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(EngineError::Cancelled),
        result = engine(input, provider, cancel.clone()) => result,
    }
}

/// Yield to the runtime between roots of a CPU-bound phase (memory reads
/// never pend, so without it neither `cancel` nor other tasks on this
/// worker would run until the phase ends).
async fn checkpoint(cancel: &CancellationToken) -> Result<(), EngineError> {
    tokio::task::yield_now().await;
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    Ok(())
}

/// One root's working state across the phases.
struct RootState {
    root: String,
    project: Option<MemoryProject>,
    /// Root-relative paths that exist but whose content was not provided
    /// (oversize, LFS pointers, presence-only): the disk flow would read
    /// them, so a rewrite that depends on one is refused.
    unreadable: BTreeSet<String>,
    purls: Vec<String>,
    summary: ProjectSummary,
    packages: Vec<crate::api::types::BatchPackagePatches>,
    /// Every accessible offer per purl, and the winner per purl.
    offers: Offers,
    /// Purls whose detail query failed.
    failed_details: Vec<String>,
    /// The classified rows (§5.1) the run-wide rollout plan spends on.
    rows: Vec<Row>,
    selected: Vec<(String, String)>,
    skipped: Vec<SkippedPatch>,
    deferred: Vec<DeferredPatch>,
    /// Candidates the socket.yml policy withheld (`policy_*` reasons).
    policy_skipped: Vec<SkippedPatch>,
    error: Option<ProjectError>,
}

impl RootState {
    fn fail(&mut self, code: &str, message: String) {
        if self.error.is_none() {
            self.error = Some(ProjectError {
                code: code.to_string(),
                message,
            });
        }
    }
}

struct Phases {
    at: Instant,
    ms: BTreeMap<String, u64>,
}

impl Phases {
    fn mark(&mut self, name: &str) {
        let now = Instant::now();
        self.ms.insert(
            name.to_string(),
            now.duration_since(self.at).as_millis() as u64,
        );
        self.at = now;
    }
}

fn validate_input(input: &HostedScanInput, limits: &ResolvedLimits) -> Result<u64, EngineError> {
    if input.files.len() as u64 > limits.max_files {
        return Err(EngineError::limit(
            "max_files",
            format!("more than {} files were provided", limits.max_files),
        ));
    }
    let mut total = 0u64;
    for (path, file) in &input.files {
        if safe_repo_path(path).as_deref() != Some(path.as_str()) {
            return Err(EngineError::invalid(
                "invalid_path",
                format!("`{path}` is not a safe repo-relative path"),
            ));
        }
        let len = match file {
            InputFile::Text(text) => text.len() as u64,
            InputFile::Binary(bytes) => bytes.len() as u64,
            InputFile::Present(_) | InputFile::Symlink => 0,
        };
        if len > limits.max_file_bytes {
            return Err(EngineError::limit(
                "max_file_bytes",
                format!(
                    "`{path}` exceeds the {}-byte per-file limit",
                    limits.max_file_bytes
                ),
            ));
        }
        total += len;
    }
    if total > limits.max_total_bytes {
        return Err(EngineError::limit(
            "max_total_bytes",
            format!(
                "the input exceeds the {}-byte total limit",
                limits.max_total_bytes
            ),
        ));
    }
    Ok(total)
}

/// One input file, stored once: every root's project shares its bytes.
struct SharedFile {
    entry: MemoryEntry,
    /// Exists, but its content (which disk would read) was not provided.
    /// A non-UTF-8 text file is not: disk cannot read it either.
    unreadable: bool,
}

fn share(file: InputFile) -> SharedFile {
    let (entry, unreadable) = match file {
        InputFile::Text(text) => (MemoryEntry::Text(Arc::from(text)), false),
        InputFile::Binary(bytes) => (MemoryEntry::Binary(Arc::from(bytes)), false),
        InputFile::Present(kind) => (MemoryEntry::Present, kind != PresentKind::BinarySkipped),
        InputFile::Symlink => (MemoryEntry::Symlink, false),
    };
    SharedFile { entry, unreadable }
}

/// The root-relative in-memory project for `root` and its unreadable
/// paths.
fn project_for(
    root: &str,
    files: &BTreeMap<String, SharedFile>,
) -> (MemoryProject, BTreeSet<String>) {
    let mut project = MemoryProject::new();
    let mut unreadable = BTreeSet::new();
    for (path, file) in files {
        let Some(rel) = roots::strip_root(root, path) else {
            continue;
        };
        if file.unreadable {
            unreadable.insert(rel.to_string());
        }
        project.insert(rel, file.entry.clone());
    }
    // yarn berry merges the rc files above the project as well, so a
    // nested yarn root sees the repository's `.yarnrc.yml` files above it
    // (`select_paths` fetches them for a root holding a PnP loader).
    let ancestor_yarnrcs = roots::strict_ancestors(root)
        .filter_map(
            |dir| match &files.get(&roots::join_root(dir, roots::YARNRC_NAME))?.entry {
                MemoryEntry::Text(text) => Some(Arc::clone(text)),
                _ => None,
            },
        )
        .collect();
    project.set_ancestor_yarnrcs(ancestor_yarnrcs);
    (project, unreadable)
}

/// A root that is a member of an enclosing root's Cargo workspace builds
/// through that workspace's Cargo.lock, which the enclosing root already
/// pins its manifest against; the member's own Cargo.lock (which cargo
/// ignores) is dropped so only the workspace root redirects cargo packages.
fn demote_cargo_members(states: &mut [RootState], warnings: &mut Vec<EngineWarning>) {
    let mut member_of: BTreeMap<String, String> = BTreeMap::new();
    for state in states.iter() {
        let Some(project) = state.project.as_ref() else {
            continue;
        };
        if !project.contains("Cargo.lock") {
            continue;
        }
        for rel in member_manifests_in_memory(project) {
            if let Some(dir) = rel.strip_suffix("/Cargo.toml") {
                member_of
                    .entry(roots::join_root(&state.root, dir))
                    .or_insert_with(|| state.root.clone());
            }
        }
    }
    for state in states.iter_mut() {
        let Some(owner) = member_of.get(&state.root) else {
            continue;
        };
        let Some(project) = state.project.as_mut() else {
            continue;
        };
        if project.remove("Cargo.lock").is_some() {
            state.unreadable.remove("Cargo.lock");
            warnings.push(EngineWarning::new(
                "cargo_member_lock_ignored",
                format!(
                    "{} is a member of the Cargo workspace at `{owner}`, whose Cargo.lock \
                     cargo builds it from; its own Cargo.lock was not scanned",
                    if state.root.is_empty() {
                        "."
                    } else {
                        state.root.as_str()
                    }
                ),
                Some(&state.root),
            ));
        }
    }
}

/// The confirmed pnpm workspace members among `candidates`
/// ([`roots::pnpm_member_candidates`]), each with its workspace root: the
/// root's own files (as a disk run from it reads them) account for the
/// member's lock
/// ([`root_accounts_for_member_lock`](crate::utils::pnpm_workspace::root_accounts_for_member_lock)),
/// and `admitted` (the socket.yml path policy) lets that root be scanned.
/// Any other candidate keeps its lock as a root of its own, as before #492
/// ([`refuse_governed_pnpm_members`] guards its trust auto-config): a lock
/// demoted into a root that leaves it unread, or that is never scanned,
/// would be pinned by no one.
async fn confirm_pnpm_members(
    files: &BTreeMap<String, SharedFile>,
    candidates: Vec<(String, String)>,
    admitted: impl Fn(&str) -> bool,
) -> Vec<(String, String)> {
    let mut views: BTreeMap<String, MemoryProject> = BTreeMap::new();
    let mut out = Vec::new();
    for (member, workspace) in candidates {
        if !admitted(&workspace) {
            continue;
        }
        let Some(rel) = roots::strip_root(&workspace, &member).map(str::to_string) else {
            continue;
        };
        let project = views
            .entry(workspace.clone())
            .or_insert_with(|| project_for(&workspace, files).0);
        let view = ProjectView::Memory(project);
        if crate::utils::pnpm_workspace::root_accounts_for_member_lock(&view, &rel).await {
            out.push((member, workspace));
        }
    }
    out
}

/// A pnpm root with a v9 lock but no `pnpm-workspace.yaml` of its own that
/// the nearest ancestor `pnpm-workspace.yaml` may list as a workspace
/// project, and whose lock was not demoted into that workspace root
/// ([`confirm_pnpm_members`]): pnpm reads `trustLockfile` only from that
/// ancestor file, so the trust auto-config's `pnpm-workspace.yaml` in the
/// member would be ignored and pnpm >= 11 would reject the hosted pins.
/// The disk run refuses a member run the same way
/// (`redirect_pnpm_settings_elsewhere`), so the member is refused rather
/// than given a file pnpm never reads. A governing file the engine cannot
/// read (a symlink, oversize, content not provided) or whose globs it
/// cannot model counts as listing the member, the refusing side.
fn refuse_governed_pnpm_members(files: &BTreeMap<String, SharedFile>, states: &mut [RootState]) {
    use crate::hosted::governing_root::PNPM_SETTINGS_ELSEWHERE;
    use crate::hosted::guidance::PNPM_WORKSPACE_REL;
    for state in states.iter_mut() {
        let Some(project) = state.project.as_ref() else {
            continue;
        };
        if state.root.is_empty() || project.contains(PNPM_WORKSPACE_REL) {
            continue;
        }
        let v9 = matches!(
            project.get("pnpm-lock.yaml"),
            Some(MemoryEntry::Text(lock))
                if crate::formats::pnpm::lock_version_major(lock).is_some_and(|major| major >= 9)
        );
        if !v9 {
            continue;
        }
        let mut dir = state.root.as_str();
        let governing = loop {
            dir = roots::split_path(dir).0;
            let path = roots::join_root(dir, PNPM_WORKSPACE_REL);
            if let Some(file) = files.get(&path) {
                break Some((path, file));
            }
            if dir.is_empty() {
                break None;
            }
        };
        let Some((path, file)) = governing else {
            continue;
        };
        let rel: Vec<String> = roots::strip_root(dir, &state.root)
            .unwrap_or(&state.root)
            .split('/')
            .map(str::to_string)
            .collect();
        let member = match &file.entry {
            MemoryEntry::Text(text) if !file.unreadable => {
                crate::utils::pnpm_workspace::lists_as_member(text, &rel)
            }
            _ => true,
        };
        if member {
            let workspace = if dir.is_empty() { "." } else { dir };
            state.fail(
                PNPM_SETTINGS_ELSEWHERE,
                format!(
                    "{} may be a project of the pnpm workspace whose settings live in {path}: \
                     pnpm reads `trustLockfile` only from that file, so a \
                     pnpm-workspace.yaml created in {} would be ignored and pnpm >= 11 \
                     would reject the hosted pins (ERR_PNPM_TARBALL_URL_MISMATCH); the \
                     in-memory engine pins a member's lock from the workspace root `{workspace}` \
                     only when that root's pnpm-workspace.yaml, lock and the member's \
                     package.json say the root installs or ignores it — scan `{workspace}` \
                     with those files, run hosted mode from the workspace root on a \
                     checkout, or turn the trust auto-config off to pin without it; \
                     nothing was written",
                    state.root, state.root
                ),
            );
        }
    }
}

/// A pnpm workspace member's own `pnpm-lock.yaml` is the workspace root's
/// to read (#492, [`confirm_pnpm_members`]): pinned beside the
/// root's under `sharedWorkspaceLockfile: false`, a stale leftover beside a
/// shared root lock. A member that stays a root (it holds another lock, or
/// the caller named it) drops that lock, as a Cargo member drops its
/// Cargo.lock ([`demote_cargo_members`]); when the workspace root is not
/// among the roots, the lock is not scanned at all and a warning says so.
fn demote_pnpm_members(
    states: &mut [RootState],
    members: &[(String, String)],
    warnings: &mut Vec<EngineWarning>,
) {
    let roots: BTreeSet<String> = states.iter().map(|s| s.root.clone()).collect();
    for (member, workspace) in members {
        let Some(state) = states.iter_mut().find(|s| &s.root == member) else {
            continue;
        };
        let Some(project) = state.project.as_mut() else {
            continue;
        };
        if project.remove("pnpm-lock.yaml").is_none() {
            continue;
        }
        state.unreadable.remove("pnpm-lock.yaml");
        if roots.contains(workspace) {
            continue;
        }
        let workspace = if workspace.is_empty() { "." } else { workspace };
        warnings.push(EngineWarning::new(
            "pnpm_member_lock_ignored",
            format!(
                "{member} is a project of the pnpm workspace at `{workspace}`, whose root \
                 decides which lock pnpm installs it from; its pnpm-lock.yaml was not \
                 scanned — scan `{workspace}` as a project root to pin it"
            ),
            Some(member),
        ));
    }
}

fn ecosystem_allowed(ecosystems: Option<&[String]>, purl: &str) -> bool {
    match ecosystems {
        None => true,
        Some(list) => {
            Ecosystem::from_purl(purl).is_some_and(|eco| list.iter().any(|a| a == eco.cli_name()))
        }
    }
}

fn unsupported_ecosystem_warnings(
    root: &str,
    project: &MemoryProject,
    ecosystems: Option<&[String]>,
    out: &mut Vec<EngineWarning>,
) {
    let allowed = |eco: &str| ecosystems.is_none_or(|list| list.iter().any(|e| e == eco));
    for (eco, markers) in roots::UNSUPPORTED_MARKERS {
        if !allowed(eco) {
            continue;
        }
        if let Some(found) = markers.iter().find(|m| project.contains(m)) {
            out.push(EngineWarning::new(
                "ecosystem_unsupported_in_memory",
                format!(
                    "{found} is present, but {eco} dependencies are discovered only from an \
                     installed tree, which the in-memory hosted scan does not have; {eco} \
                     dependencies were not scanned"
                ),
                Some(root),
            ));
        }
    }
}

/// Maven / NuGet marker files outside every root (a repo with only those
/// has no root at all): one run-level warning per ecosystem.
fn unrooted_unsupported_warnings<'a>(
    paths: impl Iterator<Item = &'a str>,
    roots: &[String],
    ecosystems: Option<&[String]>,
    policy: &SelectionPolicy,
    out: &mut Vec<EngineWarning>,
) {
    let root_set: BTreeSet<&str> = roots.iter().map(String::as_str).collect();
    let mut found: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in paths {
        let (dir, base) = roots::split_path(path);
        let Some(&(eco, _)) = roots::UNSUPPORTED_MARKERS
            .iter()
            .find(|(_, markers)| markers.contains(&base))
        else {
            continue;
        };
        if root_set.contains(dir)
            || !ecosystems.is_none_or(|list| list.iter().any(|e| e == eco))
            || dir
                .split('/')
                .any(|seg| roots::EXCLUDED_ROOT_SEGMENTS.contains(&seg))
            || policy
                .admits_root(&Root {
                    rel_dir: dir,
                    markers: &[base.to_string()],
                    explicit: false,
                })
                .is_err()
        {
            continue;
        }
        found.entry(eco).or_default().push(path);
    }
    for (eco, paths) in found {
        let more = match paths.len() {
            1 => String::new(),
            n => format!(" (and {} more)", n - 1),
        };
        out.push(EngineWarning::new(
            "ecosystem_unsupported_in_memory",
            format!(
                "{}{more} is present, but {eco} dependencies are discovered only from an \
                 installed tree, which the in-memory hosted scan does not have; {eco} \
                 dependencies were not scanned",
                paths[0]
            ),
            None,
        ));
    }
}

/// One root's recorded view (§5.1) in memory: its `.socket/manifest.json`,
/// the hosted pins its lockfiles carry, and its vendor ledger — the disk
/// merge's precedence. The pins are discovery's over the root's files
/// ([`HostedPin::discover`], the one "is this pinned" answer the disk scan
/// uses too), so a uuid a stale or inactive file merely mentions pins
/// nothing. Pins on a patch server other than Socket's are recognized once
/// the run's references name it ([`stage::mark_pinned`]).
///
/// Unlike the mention scan this replaced, a pin counts whether or not the
/// API still offers its patch (as on disk): a re-scan re-confirms it as
/// ALREADY instead of spending a NEW slot. A pin wired only by files under
/// a nested root (one discovery reaches through a requirements include or
/// a rush subspace) is that root's own and does not count here.
///
/// [`HostedPin::discover`]: crate::patch::redirect::upstream::HostedPin::discover
/// [`stage::mark_pinned`]: crate::rollout::stage::mark_pinned
async fn memory_recorded(project: &MemoryProject, root: &str, roots: &[String]) -> RecordedIndex {
    let manifest = project
        .text(select::MANIFEST_REL)
        .and_then(|text| serde_json::from_str(text).ok());
    let vendor = stages::vendored_entries(project);
    let nested: Vec<String> = roots
        .iter()
        .filter(|other| other.as_str() != root)
        .filter_map(|other| roots::strip_root(root, other).map(|rel| format!("{rel}/")))
        .filter(|rel| rel != "/")
        .collect();
    let own = |file: &String| !nested.iter().any(|n| file.starts_with(n.as_str()));
    // The same discovery `HostedPin::discover_recorded` runs, kept whole so
    // its lockless pins (never refs) count as recorded too.
    let discovery = crate::vex::discover::discover_patched_refs_view(
        ProjectView::Memory(project),
        &crate::vex::DiscoverOptions::default(),
    )
    .await;
    let mut pins: Vec<(String, String)> =
        crate::patch::redirect::upstream::HostedPin::recorded(&discovery)
            .into_iter()
            .filter(|pin| pin.files.iter().any(own))
            .map(|pin| (pin.purl, pin.uuid))
            .collect();
    // A Gemfile-only gem pin (no lock ref until the next unfrozen `bundle
    // install`) counts as recorded too (#1224).
    for pin in crate::vex::discover::gem_manifest_source_pins(&ProjectView::Memory(project)).await {
        if !pins.contains(&pin) {
            pins.push(pin);
        }
    }
    let unlocked = discovery
        .unlocked_pins
        .into_iter()
        .filter(|pin| own(&pin.file.to_string_lossy().replace('\\', "/")));
    let merged =
        crate::ledgers::merge_ledger_records_for_updates(manifest.as_ref(), vendor.as_ref(), &pins);
    RecordedIndex::new(merged.as_deref(), &pins).with_unlocked_pins(unlocked)
}

async fn engine(
    input: HostedScanInput,
    api: Arc<dyn PatchApi>,
    cancel: CancellationToken,
) -> Result<HostedScanOutput, EngineError> {
    let options = limits::resolve_options(&input.options)?;
    let bytes_input = validate_input(&input, &options.limits)?;
    let files_input = input.files.len() as u64;
    let files: BTreeMap<String, SharedFile> = input
        .files
        .into_iter()
        .map(|(path, file)| (path, share(file)))
        .collect();
    let mut phases = Phases {
        at: Instant::now(),
        ms: BTreeMap::new(),
    };
    let mut warnings: Vec<EngineWarning> = input.warnings;
    let ecosystems = options.ecosystems.as_deref();
    let provider = Provider::new(api, options.request_timeout, options.provider_concurrency);

    // The repo's socket.yml policy, before any root is processed: a file
    // that cannot be honored fails the whole session closed.
    let (policy, policy_warnings) = match SelectionPolicy::load(
        &memory_policy_fs(&files, &options.policy_paths),
        &options.policy_overrides,
    ) {
        Ok(loaded) => loaded,
        Err(error) => {
            return Ok(policy_error_output(
                &error,
                warnings,
                files_input,
                bytes_input,
            ));
        }
    };
    // Path selection chose which files to send by the policy it read; a
    // different policy here would judge roots it never fetched.
    let read = match policy.source() {
        PolicySource::File { path, sha256 } => Some((path.as_str(), sha256.as_str())),
        PolicySource::None | PolicySource::Bypassed => None,
    };
    // Selection returns no digest when it bypassed the file, so a digest
    // with a bypassed session means the two sides disagree.
    let expected = if options.policy_overrides.bypass {
        None
    } else {
        read.map(|(_, sha)| sha)
    };
    if expected != options.policy_sha256.as_deref() {
        let error = PolicyError::Invalid {
            file: read
                .map_or(POLICY_FILE_NAMES[0], |(path, _)| path)
                .to_string(),
            key: String::new(),
            message: "the policy content differs from the one path selection read: pass \
                      selectHostedScanPaths' policySha256 and stream the same text"
                .to_string(),
        };
        return Ok(policy_error_output(
            &error,
            warnings,
            files_input,
            bytes_input,
        ));
    }
    for w in policy_warnings {
        warnings.push(EngineWarning::new(w.code, w.detail, None));
    }
    if !policy.enabled() {
        warnings.push(EngineWarning::new(
            PATCHES_DISABLED,
            "patches.enabled is false in socket.yml: report only, nothing is written",
            None,
        ));
    }
    let mut policy_filtered: Vec<FilteredEntry> = Vec::new();

    let mut root_list: Vec<String> = match &options.project_roots {
        Some(roots) => roots.clone(),
        None => roots::detect_roots(files.keys().map(String::as_str), ecosystems).0,
    };
    // The full policy (paths from the file too) judges every root before
    // the project limit; roots named in `projectRoots` are explicit.
    let explicit_roots = options.project_roots.is_some();
    // pnpm workspace members' locks belong to the workspace root (#492):
    // a confirmed member with no other lock is no root of its own, and the
    // workspace root is one even with no lock there (pnpm 7 writes none).
    let admitted = |root: &str| {
        let markers = roots::root_markers(root, files.keys().map(String::as_str));
        policy
            .admits_root(&Root {
                rel_dir: root,
                markers: &markers,
                explicit: explicit_roots,
            })
            .is_ok()
    };
    let candidates =
        roots::pnpm_member_candidates(&root_list, |path| files.contains_key(path), ecosystems);
    let pnpm_members = confirm_pnpm_members(&files, candidates.clone(), admitted).await;
    let other_marker = |root: &str| {
        roots::has_other_root_marker(root, files.keys().map(String::as_str), ecosystems)
    };
    if !explicit_roots {
        root_list.retain(|root| {
            !pnpm_members.iter().any(|(member, _)| member == root) || other_marker(root)
        });
        root_list.extend(pnpm_members.iter().map(|(_, workspace)| workspace.clone()));
        root_list.sort();
        root_list.dedup();
    } else {
        // Named roots are kept, with two exceptions that make a run over
        // path selection's `roots` match the detected one: a confirmed
        // member named beside its workspace root (and holding no other
        // lock), and a lockless directory selection named only because a
        // pnpm-workspace.yaml sits above candidate members, none of which
        // it turned out to pin.
        let named: BTreeSet<String> = root_list.iter().cloned().collect();
        let speculative: BTreeSet<&str> = candidates
            .iter()
            .map(|(_, workspace)| workspace.as_str())
            .filter(|workspace| {
                !pnpm_members.iter().any(|(_, w)| w == workspace)
                    && roots::root_markers(workspace, files.keys().map(String::as_str)).is_empty()
            })
            .collect();
        root_list.retain(|root| {
            if speculative.contains(root.as_str()) {
                return false;
            }
            !pnpm_members
                .iter()
                .any(|(member, workspace)| member == root && named.contains(workspace))
                || other_marker(root)
        });
    }
    let detected_roots = root_list.clone();
    let root_list: Vec<String> = root_list
        .into_iter()
        .filter(|root| {
            let markers = roots::root_markers(root, files.keys().map(String::as_str));
            match policy.admits_root(&Root {
                rel_dir: root,
                markers: &markers,
                explicit: explicit_roots,
            }) {
                Ok(()) => true,
                Err(reason) => {
                    policy_filtered.push(FilteredEntry {
                        purl: None,
                        uuid: None,
                        project: root.clone(),
                        reason,
                        severity: None,
                    });
                    false
                }
            }
        })
        .collect();
    if root_list.len() as u64 > options.limits.max_projects {
        return Err(EngineError::limit(
            "max_projects",
            format!(
                "{} project roots exceed the {}-project limit",
                root_list.len(),
                options.limits.max_projects
            ),
        ));
    }
    unrooted_unsupported_warnings(
        files.keys().map(String::as_str),
        &detected_roots,
        ecosystems,
        &policy,
        &mut warnings,
    );
    let mut states: Vec<RootState> = root_list
        .iter()
        .map(|root| {
            let (project, unreadable) = project_for(root, &files);
            (root, project, unreadable)
        })
        .map(|(root, project, unreadable)| RootState {
            root: root.clone(),
            project: Some(project),
            unreadable,
            purls: Vec::new(),
            summary: ProjectSummary::default(),
            packages: Vec::new(),
            offers: Offers::default(),
            failed_details: Vec::new(),
            rows: Vec::new(),
            selected: Vec::new(),
            skipped: Vec::new(),
            deferred: Vec::new(),
            policy_skipped: Vec::new(),
            error: None,
        })
        .collect();
    demote_pnpm_members(&mut states, &pnpm_members, &mut warnings);
    if options.trust_lockfile_config {
        refuse_governed_pnpm_members(&files, &mut states);
    }
    drop(files);
    demote_cargo_members(&mut states, &mut warnings);
    phases.mark("roots");

    for state in &mut states {
        checkpoint(&cancel).await?;
        let Some(project) = state.project.as_ref() else {
            continue;
        };
        let (entries, unsupported) =
            inventory_project_diagnosed_in(&ProjectView::Memory(project)).await;
        for (code, detail) in
            crate::vendor::lock_inventory::unsupported_layout_warnings(&unsupported)
        {
            warnings.push(EngineWarning::new(code, detail, Some(&state.root)));
        }
        unsupported_ecosystem_warnings(&state.root, project, ecosystems, &mut warnings);
        // The inventory's packages, and the gems the Bundler lock resolves
        // only as precompiled platform builds, which it leaves out: hosted
        // mode redirects those to their per-platform prebuilds.
        let platform_gems = crate::vendor::lock_inventory::gem_platform_only_purls_in(
            &ProjectView::Memory(project),
        )
        .await;
        let purls: BTreeSet<String> = entries
            .iter()
            .map(|e| e.purl.as_str())
            .chain(platform_gems.iter().map(String::as_str))
            .filter_map(discover::supplement_purl)
            .filter(|p| ecosystem_allowed(ecosystems, p))
            .collect();
        let mut admitted: Vec<String> = Vec::with_capacity(purls.len());
        for purl in purls {
            match policy.admits_purl(&purl) {
                Ok(()) => admitted.push(purl),
                Err(reason) => policy_filtered.push(FilteredEntry {
                    purl: Some(PurlKey::new(&purl).into_string()),
                    uuid: None,
                    project: state.root.clone(),
                    reason,
                    severity: None,
                }),
            }
        }
        state.purls = admitted;
        state.summary.scanned_packages = state.purls.len() as u64;
    }
    let union_purls: BTreeSet<&str> = states
        .iter()
        .filter(|s| s.error.is_none())
        .flat_map(|s| s.purls.iter().map(String::as_str))
        .collect();
    if union_purls.len() as u64 > options.limits.max_purls {
        return Err(EngineError::limit(
            "max_purls",
            format!(
                "{} distinct packages exceed the {}-package limit",
                union_purls.len(),
                options.limits.max_purls
            ),
        ));
    }
    phases.mark("inventory");

    let root_purls: BTreeMap<String, Vec<String>> = states
        .iter()
        .filter(|s| s.error.is_none() && !s.purls.is_empty())
        .map(|s| (s.root.clone(), s.purls.clone()))
        .collect();
    let batch = discover::batch_search(&provider, &root_purls, options.batch_size).await;
    let can_access_paid = batch.can_access_paid_patches;
    // A package a failed batch hid could have been NEW (§5.2).
    let mut batch_failed = false;
    for state in states.iter_mut().filter(|s| s.error.is_none()) {
        state.summary.can_access_paid_patches = can_access_paid;
        let Some(outcome) = batch.roots.get(&state.root) else {
            continue;
        };
        let error = outcome
            .last_error
            .clone()
            .unwrap_or_else(|| "all batches failed".to_string());
        if outcome.failed_purls > 0 && outcome.failed_purls >= state.purls.len() {
            state.fail("patch_lookup_failed", error);
            continue;
        }
        if outcome.failed_purls > 0 {
            batch_failed = true;
            warnings.push(EngineWarning::new(
                "batch_failed",
                format!(
                    "{} of {} packages could not be queried for patches: {error}",
                    outcome.failed_purls,
                    state.purls.len()
                ),
                Some(&state.root),
            ));
        }
        state.packages = outcome.packages.clone();
        state.summary.packages_with_patches = state.packages.len() as u64;
        for pkg in &state.packages {
            for patch in &pkg.patches {
                if patch.tier == "free" {
                    state.summary.free_patches += 1;
                } else {
                    state.summary.paid_patches += 1;
                }
            }
        }
        state.summary.total_patches = state.summary.free_patches + state.summary.paid_patches;
    }
    phases.mark("batch");

    let detail_purls: BTreeSet<String> = states
        .iter()
        .filter(|s| s.error.is_none())
        .flat_map(|s| s.packages.iter().map(|p| p.purl.clone()))
        .collect();
    let details = discover::fetch_details(&provider, &detail_purls).await;
    for state in states.iter_mut().filter(|s| s.error.is_none()) {
        if state.packages.is_empty() {
            continue;
        }
        let mut results: Vec<PatchSearchResult> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for pkg in &state.packages {
            match details.get(&pkg.purl) {
                Some(Ok(response)) => results.extend(response.patches.iter().cloned()),
                Some(Err(error)) => {
                    failures.push(error.clone());
                    state.failed_details.push(pkg.purl.clone());
                }
                None => {
                    failures.push("patch details were not fetched".to_string());
                    state.failed_details.push(pkg.purl.clone());
                }
            }
        }
        if !failures.is_empty() && failures.len() == state.packages.len() {
            let last = failures.last().cloned().unwrap_or_default();
            state.fail(
                "patch_lookup_failed",
                format!("all {} patch-detail queries failed: {last}", failures.len()),
            );
            continue;
        }
        if !failures.is_empty() {
            warnings.push(EngineWarning::new(
                "detail_lookup_failed",
                format!(
                    "patch details could not be fetched for {} of {} packages",
                    failures.len(),
                    state.packages.len()
                ),
                Some(&state.root),
            ));
        }
        state.offers = select_with_policy(
            &policy,
            results,
            can_access_paid,
            &state.root,
            &mut policy_filtered,
            &mut state.policy_skipped,
        );
    }
    phases.mark("details");

    // Classify every root's selection against its recorded view (§5.1):
    // the tree's manifest and vendor ledger, and the hosted pins its
    // lockfiles name. ALREADY rows carry the recorded uuid, so a re-scan
    // re-confirms a pin instead of swapping it.
    let mut stage = Stage::new(
        options.max_new(policy.max_new_patches()),
        None,
        std::path::Path::new(""),
    );
    // A root whose every lookup failed hides packages that could have been
    // NEW: a capped run then admits none anywhere (§5.2).
    stage.incomplete |= states.iter().any(|s| {
        s.error
            .as_ref()
            .is_some_and(|e| e.code == "patch_lookup_failed")
    });
    let roots_by_path: Vec<String> = states.iter().map(|s| s.root.clone()).collect();
    for state in states.iter_mut() {
        if state.error.is_some() {
            continue;
        }
        let Some(project) = state.project.as_ref() else {
            continue;
        };
        let recorded = memory_recorded(project, &state.root, &roots_by_path).await;
        stage.incomplete |= lookup_incomplete(&recorded, &state.failed_details, batch_failed);
        let mut rows = classify(&state.offers, &recorded, &state.root);
        for row in &mut rows {
            row.candidate.in_flight = options.in_flight.contains(&row.candidate.base_purl);
        }
        state.selected = rows
            .iter()
            .map(|r| (r.writer.purl.clone(), r.writer.uuid.clone()))
            .collect();
        state.rows = rows;
    }
    phases.mark("classify");

    // A root is answered by the registry snapshot its own Bundler lock
    // names for a patch, as a checkout of it alone would be. Roots that
    // name the same snapshot of a patch, or none, share its answer.
    let mut root_snapshots: Vec<crate::api::client::GemSnapshotKeys> = Vec::new();
    for state in &states {
        root_snapshots.push(match (&state.error, &state.project) {
            (None, Some(project)) => {
                let view = ProjectView::Memory(project);
                crate::hosted::engine::gem_snapshots_presented(&view, &state.unreadable).await
            }
            _ => Default::default(),
        });
    }
    // What each root asks for, in the order of its selected patches.
    let mut root_asked: Vec<Vec<discover::AskedReference>> = Vec::new();
    for (state, held) in states.iter().zip(&root_snapshots) {
        let selected = state.selected.iter().filter(|_| state.error.is_none());
        root_asked.push(
            selected
                .map(|(_, uuid)| discover::asked_reference(uuid, held))
                .collect(),
        );
    }
    let asked: BTreeSet<discover::AskedReference> = root_asked.iter().flatten().cloned().collect();
    checkpoint(&cancel).await?;
    let (answered, failed_refs) = discover::fetch_references(&provider, &asked).await;
    // Roots whose rows' eligibility is unknown: a reference failure that
    // hit only NEW rows of a capped run defers them instead of failing the
    // root (§5.2).
    let mut unknown_roots: BTreeSet<String> = BTreeSet::new();
    for (index, state) in states.iter_mut().enumerate() {
        if state.error.is_some() {
            continue;
        }
        let failed = root_asked[index]
            .iter()
            .find_map(|asked| failed_refs.get(asked));
        if let Some(error) = failed {
            if stage.capped() && state.rows.iter().all(|r| r.candidate.recorded.is_new()) {
                stage.incomplete = true;
                stage.reference_failed = Some(error.clone());
                unknown_roots.insert(state.root.clone());
                state.selected.clear();
                root_asked[index].clear();
                continue;
            }
            stage.incomplete = true;
            state.fail(
                "reference_lookup_failed",
                format!("failed to resolve patch references: {error}"),
            );
        }
    }
    phases.mark("references");

    let mut planned: Vec<(usize, Planned)> = Vec::new();
    for (index, state) in states.iter_mut().enumerate() {
        if state.error.is_some() {
            continue;
        }
        checkpoint(&cancel).await?;
        let Some(project) = state.project.take() else {
            continue;
        };
        let unreadable = std::mem::take(&mut state.unreadable);
        // The answers stay where the round put them: the planner reads
        // each through the root's own key for it.
        let references: HashMap<&str, &crate::api::types::PackageVendorResult> = state
            .selected
            .iter()
            .zip(&root_asked[index])
            .filter_map(|((_, uuid), asked)| Some((uuid.as_str(), answered.get(asked)?)))
            .collect();
        match stages::plan(project, unreadable, &state.selected, &references).await {
            Ok(plan) => planned.push((index, plan)),
            Err(refusal) => state.error = Some(ProjectError::from(refusal)),
        }
    }
    // A pin on the patch server these references name, when that is not
    // Socket's own, is recognized only now (see `mark_pinned`).
    for (index, plan) in &planned {
        if !crate::rollout::stage::any_new(&states[*index].rows) {
            continue;
        }
        let origins = crate::patch::redirect::upstream::foreign_dep_origins(
            plan.candidates.iter().map(|c| &c.dep),
            &[],
        );
        if origins.is_empty() {
            continue;
        }
        let pins = crate::patch::redirect::upstream::HostedPin::discover_recorded(
            ProjectView::Memory(&plan.project),
            &origins,
        )
        .await;
        mark_pinned(&mut states[*index].rows, &pins);
    }
    let wheels: BTreeSet<(String, String)> = planned
        .iter()
        .flat_map(|(_, p)| p.wheels.iter().cloned())
        .collect();
    let mut artifact_metadata = if wheels.is_empty() {
        BTreeMap::new()
    } else {
        discover::fetch_wheel_metadata(&provider, &wheels, options.limits.max_artifact_bytes).await
    };
    let npm_manifests: BTreeSet<(String, Option<String>)> = planned
        .iter()
        .flat_map(|(_, p)| p.npm_manifests.iter().cloned())
        .collect();
    if !npm_manifests.is_empty() {
        artifact_metadata.extend(
            discover::fetch_npm_manifests(
                &provider,
                &npm_manifests,
                options.limits.max_artifact_bytes,
            )
            .await,
        );
    }
    let npm_classic: BTreeSet<(String, String)> = planned
        .iter()
        .flat_map(|(_, p)| p.npm_classic.iter().cloned())
        .collect();
    let artifact_classic = if npm_classic.is_empty() {
        BTreeMap::new()
    } else {
        discover::fetch_classic_artifacts(
            &provider,
            &npm_classic,
            options.limits.max_artifact_bytes,
        )
        .await
    };
    let gem_index_urls: BTreeSet<String> = planned
        .iter()
        .flat_map(|(_, p)| p.gem_indexes.iter().cloned())
        .collect();
    let gem_indexes = if gem_index_urls.is_empty() {
        BTreeMap::new()
    } else {
        discover::fetch_gem_indexes(&provider, &gem_index_urls).await
    };
    // A lock that stays on a patch whose registry no longer serves a build
    // it pins follows that patch's reference as it stands: one more
    // reference round, for the patches the documents name and no answer is
    // held for, and none where no withdrawal was detected.
    let mut refreshes: Vec<Vec<crate::patch::redirect::GemRefresh>> = Vec::new();
    for (_, plan) in planned.iter_mut() {
        refreshes.push(stages::record_gem_indexes(plan, &gem_indexes));
    }
    let refresh_asked: Vec<Vec<discover::AskedReference>> = planned
        .iter()
        .zip(&refreshes)
        .map(|((index, _), targets)| {
            let held = &root_snapshots[*index];
            let targets = targets.iter();
            targets
                .map(|target| discover::asked_reference(&target.uuid, held))
                .collect()
        })
        .collect();
    let unknown: BTreeSet<discover::AskedReference> = refresh_asked
        .iter()
        .flatten()
        .filter(|asked| !answered.contains_key(*asked))
        .cloned()
        .collect();
    // A request that fails answers for none of its patches.
    let refreshed = if unknown.is_empty() {
        HashMap::new()
    } else {
        checkpoint(&cancel).await?;
        discover::fetch_references(&provider, &unknown).await.0
    };
    for (((_, plan), targets), asked) in planned.iter_mut().zip(&refreshes).zip(&refresh_asked) {
        if targets.is_empty() {
            continue;
        }
        let answers: HashMap<&str, &crate::api::types::PackageVendorResult> = targets
            .iter()
            .zip(asked)
            .filter_map(|(target, asked)| {
                let answer = answered.get(asked).or_else(|| refreshed.get(asked))?;
                Some((target.uuid.as_str(), answer))
            })
            .collect();
        stages::refresh_gem_patches(plan, targets, &answers);
    }
    phases.mark("plan");

    let stage_options = StageOptions {
        dry_run: options.dry_run,
        pipenv_major: options.pipenv_major,
        trust_lockfile_config: options.trust_lockfile_config,
        npm_allow_remote_config: options.npm_allow_remote_config,
    };
    let mut rewritten: Vec<(usize, Rewritten)> = Vec::new();
    let mut first_plans: BTreeMap<usize, Planned> = BTreeMap::new();
    for (index, plan) in planned {
        checkpoint(&cancel).await?;
        if stage.capped() {
            first_plans.insert(index, plan.clone());
        }
        match stages::rewrite(plan, &artifact_metadata, &artifact_classic, stage_options).await {
            Ok(done) => rewritten.push((index, done)),
            Err(RewriteRefused { refusal, skipped }) => {
                states[index].skipped = skipped;
                states[index].error = Some(ProjectError::from(refusal));
            }
        }
    }
    phases.mark("rewrite");

    // The run-wide rollout plan (§5.2): one budget across every root, spent
    // after each root's write-free checks (grants, takeover refusals, vlt,
    // wheel metadata, the rewrite's confirmation probe). A root with
    // deferred rows is rewritten again without them.
    let confirmed: BTreeSet<(String, String)> = rewritten
        .iter()
        .flat_map(|(index, done)| {
            let root = states[*index].root.clone();
            done.done
                .confirmed
                .iter()
                .map(move |(_, uuid)| (root.clone(), uuid.clone()))
        })
        .collect();
    let all_rows: Vec<Row> = states
        .iter()
        .filter(|s| s.error.is_none())
        .flat_map(|s| s.rows.iter().cloned())
        .collect();
    stage.plan(&all_rows, |row| {
        unknown_roots.contains(&row.candidate.project)
            || confirmed.contains(&(row.candidate.project.clone(), row.writer.uuid.clone()))
    });
    let deferred_rows: Vec<(crate::rollout::Candidate, u32)> = stage
        .plan
        .as_ref()
        .map(|p| p.deferred.clone())
        .unwrap_or_default();
    if !deferred_rows.is_empty() {
        let root_index: BTreeMap<String, usize> = states
            .iter()
            .enumerate()
            .map(|(i, s)| (s.root.clone(), i))
            .collect();
        for (row, rank) in &deferred_rows {
            let Some(&i) = root_index.get(&row.project) else {
                continue;
            };
            states[i].deferred.push(DeferredPatch {
                purl: row.purl.clone(),
                uuid: row.uuid.clone(),
                severity: crate::rollout::severity_label(row.severity_order).into(),
                rank: *rank,
            });
        }
        let deferred_skip = |d: &DeferredPatch| SkippedPatch {
            purl: d.purl.clone(),
            uuid: d.uuid.clone(),
            reason: ROLLOUT_DEFERRED.to_string(),
            detail: Some(format!(
                "rank {} in the rollout queue; a later scan adds it",
                d.rank
            )),
        };
        let mut again: Vec<(usize, Rewritten)> = Vec::with_capacity(rewritten.len());
        for (index, done) in rewritten {
            let root_deferred: BTreeSet<String> = states[index]
                .deferred
                .iter()
                .map(|d| d.uuid.clone())
                .collect();
            if root_deferred.is_empty() {
                again.push((index, done));
                continue;
            }
            checkpoint(&cancel).await?;
            // The first pass's skips stay (wheel metadata the rewrite could
            // not fetch): its candidates are already gone, so the second
            // pass cannot report them again.
            let Some(mut plan) = first_plans.remove(&index) else {
                again.push((index, done));
                continue;
            };
            plan.candidates
                .retain(|c| !root_deferred.contains(&c.dep.patch_uuid));
            plan.skipped
                .extend(states[index].deferred.iter().map(deferred_skip));
            match stages::rewrite(plan, &artifact_metadata, &artifact_classic, stage_options).await
            {
                Ok(done) => again.push((index, done)),
                Err(RewriteRefused { refusal, skipped }) => {
                    states[index].skipped = skipped;
                    states[index].error = Some(ProjectError::from(refusal));
                }
            }
        }
        rewritten = again;
        // Roots that never reached the rewrite (unknown eligibility) list
        // their deferred rows as skipped too.
        for state in states.iter_mut() {
            if unknown_roots.contains(&state.root) && state.error.is_none() {
                let extra: Vec<SkippedPatch> = state.deferred.iter().map(deferred_skip).collect();
                state.skipped.extend(extra);
            }
        }
    }
    for (code, detail) in stage.warnings() {
        warnings.push(EngineWarning::new(code, detail, None));
    }
    phases.mark("rollout");

    let mut changed: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut changed_binary: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
    let mut deleted: BTreeSet<String> = BTreeSet::new();
    let mut results: BTreeMap<usize, ProjectResult> = BTreeMap::new();
    for (index, done) in rewritten {
        let state = &mut states[index];
        let mut result = finish_root(
            state,
            done,
            options.dry_run,
            &mut changed,
            &mut changed_binary,
            &mut deleted,
            &mut warnings,
        );
        result.skipped.extend(state.policy_skipped.iter().cloned());
        results.insert(index, result);
    }
    let mut projects: Vec<ProjectResult> = Vec::with_capacity(states.len());
    for (index, state) in states.iter().enumerate() {
        if let Some(result) = results.remove(&index) {
            projects.push(result);
            continue;
        }
        let redirect = match &state.error {
            Some(_) => serde_json::json!({ "mode": "hosted" }),
            None => crate::hosted::render::redirect_json_block(
                &[],
                &[],
                Vec::new(),
                &[],
                Vec::new(),
                options.dry_run,
            ),
        };
        let mut skipped = state.skipped.clone();
        skipped.extend(state.policy_skipped.iter().cloned());
        projects.push(ProjectResult {
            root: state.root.clone(),
            redirect,
            summary: state.summary.clone(),
            redirected: Vec::new(),
            upstream_builds: Vec::new(),
            skipped,
            deferred: state.deferred.clone(),
            error: state.error.clone(),
        });
    }
    phases.mark("finish");

    let changed_files: Vec<ChangedFile> = changed
        .into_iter()
        .map(|(path, (_, content))| ChangedFile { path, content })
        .collect();
    let changed_binary_files: Vec<ChangedBinaryFile> = changed_binary
        .into_iter()
        .map(|(path, (_, content))| ChangedBinaryFile { path, content })
        .collect();
    let stats = EngineStats {
        projects: projects.len() as u64,
        files_input,
        bytes_input,
        packages_scanned: projects.iter().map(|p| p.summary.scanned_packages).sum(),
        packages_with_patches: projects
            .iter()
            .map(|p| p.summary.packages_with_patches)
            .sum(),
        patches_selected: states.iter().map(|s| s.selected.len() as u64).sum(),
        patches_redirected: projects.iter().map(|p| p.redirected.len() as u64).sum(),
        files_changed: (changed_files.len() + changed_binary_files.len()) as u64,
        provider_calls: provider.calls(),
        phase_ms: phases.ms,
    };
    Ok(HostedScanOutput {
        projects,
        changed_files,
        changed_binary_files,
        deleted_files: deleted.into_iter().collect(),
        warnings,
        rollout: stage.json(),
        stats,
        engine_version: engine_version(),
        policy: Some(policy_block(&policy, &policy_filtered, &[])),
        policy_error: None,
    })
}

/// The root policy files as the session received them. A path selection
/// listed but the host never sent is present without content (never
/// absent: it may narrow the scan).
fn memory_policy_fs(files: &BTreeMap<String, SharedFile>, listed: &[String]) -> MemoryPolicyFs {
    let mut fs = MemoryPolicyFs::default();
    for name in POLICY_FILE_NAMES {
        let file = match files.get(name).map(|f| &f.entry) {
            Some(MemoryEntry::Text(text)) => RootFile::Present(text.as_bytes().to_vec()),
            Some(MemoryEntry::Binary(bytes)) => RootFile::Present(bytes.to_vec()),
            Some(_) => RootFile::PresentWithoutContent,
            None if listed.iter().any(|l| l == name) => RootFile::PresentWithoutContent,
            None => continue,
        };
        fs.files.insert(name.to_string(), file);
        fs.root_names.push(name.to_string());
    }
    fs
}

/// The session result for a policy file that cannot be honored: no root
/// processed, no file changed.
fn policy_error_output(
    error: &crate::policy::PolicyError,
    warnings: Vec<EngineWarning>,
    files_input: u64,
    bytes_input: u64,
) -> HostedScanOutput {
    HostedScanOutput {
        projects: Vec::new(),
        changed_files: Vec::new(),
        changed_binary_files: Vec::new(),
        deleted_files: Vec::new(),
        warnings,
        rollout: serde_json::Value::Null,
        stats: EngineStats {
            files_input,
            bytes_input,
            ..EngineStats::default()
        },
        engine_version: engine_version(),
        policy: None,
        policy_error: Some(PolicyErrorInfo {
            code: error.code().to_string(),
            detail: error.detail(),
        }),
    }
}

/// The tier filter, the severity floor and the per-package ranking (the
/// disk `ScanPolicy::select` without a recorded view, which the in-memory
/// engine does not read yet). With `patches.enabled: false` nothing is
/// selected and every candidate is reported `policy_disabled`.
fn select_with_policy(
    policy: &SelectionPolicy,
    results: Vec<PatchSearchResult>,
    can_access_paid: bool,
    root: &str,
    filtered: &mut Vec<FilteredEntry>,
    skipped: &mut Vec<SkippedPatch>,
) -> Offers {
    let accessible: Vec<PatchSearchResult> = results
        .into_iter()
        .filter(|p| can_access_paid || p.tier == "free")
        .collect();
    let (admitted, dropped) = if policy.enabled() {
        policy.floor_filter(accessible)
    } else {
        (
            Vec::new(),
            accessible
                .into_iter()
                .map(|p| (p, FilterReason::Disabled))
                .collect(),
        )
    };
    let offers = offers_from_results(&admitted, true);
    let chosen: BTreeSet<&str> = offers.selected.keys().map(String::as_str).collect();
    let mut by_purl: BTreeMap<String, Vec<(PatchSearchResult, FilterReason)>> = BTreeMap::new();
    for (patch, reason) in dropped {
        if !chosen.contains(patch.purl.as_str()) {
            by_purl
                .entry(patch.purl.clone())
                .or_default()
                .push((patch, reason));
        }
    }
    for (purl, mut group) in by_purl {
        group.sort_by(|a, b| crate::api::ranking::cmp_search_results(&a.0, &b.0));
        let (winner, reason) = group.swap_remove(0);
        skipped.push(SkippedPatch {
            purl: purl.clone(),
            uuid: winner.uuid.clone(),
            reason: reason.code().to_string(),
            detail: Some(reason.detail()),
        });
        filtered.push(FilteredEntry {
            purl: Some(PurlKey::new(&purl).into_string()),
            uuid: Some(winner.uuid.clone()),
            project: root.to_string(),
            severity: Some(patch_severity_order(&winner)),
            reason,
        });
    }
    offers
}

/// The rewrite → the project's result and changed files.
fn finish_root(
    state: &mut RootState,
    done: Rewritten,
    dry_run: bool,
    changed: &mut BTreeMap<String, (String, String)>,
    changed_binary: &mut BTreeMap<String, (String, Vec<u8>)>,
    deleted: &mut BTreeSet<String>,
    warnings: &mut Vec<EngineWarning>,
) -> ProjectResult {
    let Rewritten {
        project,
        skipped,
        pre_warnings,
        done,
        unconfirmed,
    } = done;
    let crate::hosted::engine::Rewritten {
        rewrite,
        rewritten,
        confirmed,
        rush_warnings,
        pnpm_warnings,
        npm_warnings,
        pnpm_workspace_emptied,
        ..
    } = done;
    let root = state.root.clone();

    // A pnpm-workspace.yaml a hosted run created and this one emptied of
    // its registry route is deleted, not written back as a bare `packages`
    // list.
    let emptied = pnpm_workspace_emptied.then_some(crate::hosted::guidance::PNPM_WORKSPACE_REL);
    let mut project_changes: Vec<(String, String)> = Vec::new();
    for (rel, content) in &rewrite.files {
        if Some(rel.as_str()) == emptied {
            continue;
        }
        if project.text(rel) != Some(content.as_str()) {
            project_changes.push((rel.clone(), content.clone()));
        }
    }
    let text_writes: Vec<(String, String)> = project_changes
        .into_iter()
        .map(|(rel, content)| (roots::join_root(&root, &rel), content))
        .collect();
    let binary_writes: Vec<(String, Vec<u8>)> = rewrite
        .binary_files
        .iter()
        .filter(|(rel, bytes)| {
            !matches!(
                project.get(rel.as_str()),
                Some(MemoryEntry::Binary(existing)) if existing.as_ref() == bytes.as_slice()
            )
        })
        .map(|(rel, bytes)| (roots::join_root(&root, rel), bytes.clone()))
        .collect();
    let conflict = text_writes
        .iter()
        .find_map(|(path, content)| match changed.get(path) {
            Some((owner, existing)) if existing != content => Some((path, owner)),
            _ => None,
        })
        .or_else(|| {
            binary_writes
                .iter()
                .find_map(|(path, bytes)| match changed_binary.get(path) {
                    Some((owner, existing)) if existing != bytes => Some((path, owner)),
                    _ => None,
                })
        });
    if let Some((path, owner)) = conflict {
        let message = format!(
            "{path} is rewritten differently by project `{owner}`; none of this project's \
             changes were written"
        );
        warnings.push(EngineWarning::new(
            "conflicting_write",
            message.clone(),
            Some(&root),
        ));
        return ProjectResult {
            root,
            redirect: serde_json::json!({ "mode": "hosted" }),
            summary: state.summary.clone(),
            redirected: Vec::new(),
            upstream_builds: Vec::new(),
            skipped,
            deferred: state.deferred.clone(),
            error: Some(ProjectError {
                code: "conflicting_write".into(),
                message,
            }),
        };
    }
    for (path, content) in text_writes {
        changed
            .entry(path)
            .or_insert_with(|| (root.clone(), content));
    }
    if let Some(rel) = emptied {
        deleted.insert(roots::join_root(&root, rel));
    }
    for (path, bytes) in binary_writes {
        changed_binary
            .entry(path)
            .or_insert_with(|| (root.clone(), bytes));
    }

    // One typed list in the envelope's order; JSON only at the boundary.
    let mut warnings = rewrite.warnings.clone();
    warnings.extend(rush_warnings);
    warnings.extend(pnpm_warnings);
    warnings.extend(npm_warnings);
    warnings.extend(pre_warnings);
    let redirect_warnings = crate::hosted::render::rewrite_warnings_json(&warnings);
    // The pins as the run reports them: a gem the lock names as platform
    // builds once per locked build.
    let reports = crate::hosted::engine::pin_reports(&confirmed, &rewrite);
    let redirect = crate::hosted::render::redirect_json_block(
        &reports,
        &unconfirmed,
        rewritten,
        &skipped,
        redirect_warnings,
        dry_run,
    );
    let mut redirected = Vec::with_capacity(reports.len());
    let mut upstream_builds = Vec::new();
    for report in reports {
        match (report.uuid, report.gem_fix, report.platform) {
            (Some(uuid), gem_fix, platform) => redirected.push(RedirectedPatch {
                purl: report.purl,
                uuid,
                gem_fix,
                platform,
                newly_patched: report.newly_patched,
            }),
            (None, Some(gem_fix), Some(platform)) => upstream_builds.push(UpstreamBuild {
                purl: report.purl,
                gem_fix,
                platform,
                withdrawn: report.withdrawn,
            }),
            // Only a platform build of a gem is ever served as upstream's.
            (None, _, _) => {}
        }
    }
    ProjectResult {
        root,
        redirect,
        summary: state.summary.clone(),
        redirected,
        upstream_builds,
        skipped,
        deferred: state.deferred.clone(),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::redirect::{FileEdit, RewriteResult};

    fn state(root: &str, project: MemoryProject) -> RootState {
        RootState {
            root: root.to_string(),
            project: Some(project),
            unreadable: BTreeSet::new(),
            purls: Vec::new(),
            summary: ProjectSummary::default(),
            packages: Vec::new(),
            offers: Offers::default(),
            failed_details: Vec::new(),
            rows: Vec::new(),
            selected: Vec::new(),
            skipped: Vec::new(),
            deferred: Vec::new(),
            policy_skipped: Vec::new(),
            error: None,
        }
    }

    fn rewritten(files: &[(&str, &str)]) -> Rewritten {
        let mut rewrite = RewriteResult::default();
        for (rel, content) in files {
            rewrite
                .files
                .insert((*rel).to_string(), (*content).to_string());
            rewrite.edits.push(FileEdit {
                path: (*rel).to_string(),
                kind: "cargo_registry_redirect".into(),
                action: "set".into(),
                key: None,
                original: None,
                new: None,
            });
        }
        Rewritten {
            project: MemoryProject::new(),
            skipped: Vec::new(),
            pre_warnings: Vec::new(),
            unconfirmed: Vec::new(),
            done: crate::hosted::engine::Rewritten {
                files: BTreeMap::new(),
                symlinked_reads: Vec::new(),
                unreadable_reads: Vec::new(),
                undecodable_reads: Vec::new(),
                undecodable_maven_poms: Vec::new(),
                overrides: Vec::new(),
                rewrite,
                rewritten: files.iter().map(|(rel, _)| (*rel).to_string()).collect(),
                confirmed: vec![("pkg:cargo/serde@1.0.190".into(), "u".into())],
                unattributed: Vec::new(),
                binary_bun: false,
                rush_warnings: Vec::new(),
                pnpm_warnings: Vec::new(),
                npm_warnings: Vec::new(),
                pnpm_rerun_only: false,
                pnpm_named_registries: false,
                pnpm_route_note: None,
                pnpm_workspace_emptied: false,
                workspace_symlinked: false,
                final_discovery: None,
                grant_origin_discovery: None,
            },
        }
    }

    #[test]
    fn a_conflicting_project_writes_nothing() {
        let mut changed = BTreeMap::new();
        let mut changed_binary = BTreeMap::new();
        let mut warnings = Vec::new();
        let first = finish_root(
            &mut state("", MemoryProject::new()),
            rewritten(&[("crates/b/Cargo.toml", "A")]),
            false,
            &mut changed,
            &mut changed_binary,
            &mut BTreeSet::new(),
            &mut warnings,
        );
        assert!(first.error.is_none());
        let before: Vec<String> = changed.keys().cloned().collect();
        let second = finish_root(
            &mut state("crates/b", MemoryProject::new()),
            rewritten(&[("Cargo.toml", "B"), ("Cargo.lock", "L")]),
            false,
            &mut changed,
            &mut changed_binary,
            &mut BTreeSet::new(),
            &mut warnings,
        );
        assert_eq!(second.error.as_ref().unwrap().code, "conflicting_write");
        assert!(second.redirected.is_empty());
        assert_eq!(second.redirect, serde_json::json!({ "mode": "hosted" }));
        assert_eq!(changed.keys().cloned().collect::<Vec<_>>(), before);
        assert_eq!(changed["crates/b/Cargo.toml"].1, "A");
        assert!(warnings.iter().any(
            |w| w.code == "conflicting_write" && w.project_root.as_deref() == Some("crates/b")
        ));

        let same = finish_root(
            &mut state("crates/b", MemoryProject::new()),
            rewritten(&[("Cargo.toml", "A")]),
            true,
            &mut changed,
            &mut changed_binary,
            &mut BTreeSet::new(),
            &mut warnings,
        );
        assert!(same.error.is_none());
    }

    /// A pnpm-workspace.yaml a hosted run created, emptied of its registry
    /// route by this one, is reported as deleted and not as changed: the
    /// host removes it instead of committing a bare `packages` list.
    #[test]
    fn an_emptied_workspace_file_is_deleted_not_changed() {
        const WORKSPACE: &str = crate::hosted::guidance::PNPM_WORKSPACE_REL;
        let mut project = MemoryProject::new();
        project.insert_text(
            WORKSPACE,
            "packages:\n  - '.'\nnamedRegistries:\n  socket: x\n",
        );
        project.insert_text("pnpm-lock.yaml", "old\n");
        let files = [
            (WORKSPACE, "packages:\n  - '.'\n"),
            ("pnpm-lock.yaml", "new\n"),
        ];
        for emptied in [true, false] {
            let mut done = rewritten(&files);
            done.project = project.clone();
            done.done.pnpm_workspace_emptied = emptied;
            let (mut changed, mut changed_binary) = (BTreeMap::new(), BTreeMap::new());
            let mut deleted = BTreeSet::new();
            let result = finish_root(
                &mut state("web", project.clone()),
                done,
                false,
                &mut changed,
                &mut changed_binary,
                &mut deleted,
                &mut Vec::new(),
            );
            assert!(result.error.is_none());
            let changed: Vec<&str> = changed.keys().map(String::as_str).collect();
            let deleted: Vec<&str> = deleted.iter().map(String::as_str).collect();
            match emptied {
                true => {
                    assert_eq!(changed, ["web/pnpm-lock.yaml"]);
                    assert_eq!(deleted, ["web/pnpm-workspace.yaml"]);
                }
                false => {
                    assert_eq!(changed, ["web/pnpm-lock.yaml", "web/pnpm-workspace.yaml"]);
                    assert!(deleted.is_empty());
                }
            }
        }
    }

    #[test]
    fn a_conflicting_binary_write_refuses_the_project() {
        let mut changed = BTreeMap::new();
        let mut changed_binary = BTreeMap::new();
        changed_binary.insert("web/bun.lockb".to_string(), ("".to_string(), vec![1u8]));
        let mut warnings = Vec::new();
        let mut done = rewritten(&[]);
        done.done
            .rewrite
            .binary_files
            .insert("bun.lockb".to_string(), vec![2u8]);
        let result = finish_root(
            &mut state("web", MemoryProject::new()),
            done,
            true,
            &mut changed,
            &mut changed_binary,
            &mut BTreeSet::new(),
            &mut warnings,
        );
        assert_eq!(result.error.unwrap().code, "conflicting_write");
        assert_eq!(changed_binary["web/bun.lockb"].1, vec![1u8]);
        assert!(changed.is_empty());
    }

    #[test]
    fn workspace_member_roots_lose_their_own_cargo_lock() {
        let mut ws = MemoryProject::new();
        ws.insert_text(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/fuzz\"]\n",
        );
        ws.insert_text("Cargo.lock", "version = 3\n");
        ws.insert_text("crates/b/Cargo.toml", "[package]\nname = \"b\"\n");
        ws.insert_text("crates/b/Cargo.lock", "version = 3\n");
        ws.insert_text("crates/b/package-lock.json", "{}");
        ws.insert_text("crates/fuzz/Cargo.toml", "[package]\nname = \"fuzz\"\n");
        ws.insert_text("crates/fuzz/Cargo.lock", "version = 3\n");
        ws.insert_text("crates/fuzz/package-lock.json", "{}");
        let sub = |dir: &str| {
            let mut p = MemoryProject::new();
            for (path, entry) in ws.entries() {
                if let Some(rel) = roots::strip_root(dir, path) {
                    p.insert(rel, entry.clone());
                }
            }
            p
        };
        let mut states = vec![
            state("", ws.clone()),
            state("crates/b", sub("crates/b")),
            state("crates/fuzz", sub("crates/fuzz")),
        ];
        let mut warnings = Vec::new();
        demote_cargo_members(&mut states, &mut warnings);
        let has_lock = |i: usize| states[i].project.as_ref().unwrap().contains("Cargo.lock");
        assert!(has_lock(0));
        assert!(!has_lock(1), "a member's lock is the workspace's");
        assert!(has_lock(2), "an excluded crate is its own workspace");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "cargo_member_lock_ignored");
        assert_eq!(warnings[0].project_root.as_deref(), Some("crates/b"));
    }

    #[test]
    fn nested_roots_share_one_copy_of_each_file() {
        let mut files: BTreeMap<String, SharedFile> = BTreeMap::new();
        files.insert(
            "a/b/package-lock.json".into(),
            share(InputFile::Text("{}".repeat(1024))),
        );
        files.insert(
            "a/big.lock".into(),
            share(InputFile::Present(PresentKind::Oversize)),
        );
        files.insert(
            "a/odd.txt".into(),
            share(InputFile::Present(PresentKind::BinarySkipped)),
        );
        let (outer, outer_unreadable) = project_for("", &files);
        let (inner, _) = project_for("a/b", &files);
        match (
            outer.get("a/b/package-lock.json"),
            inner.get("package-lock.json"),
        ) {
            (Some(MemoryEntry::Text(x)), Some(MemoryEntry::Text(y))) => {
                assert!(Arc::ptr_eq(x, y), "each root must share the input's bytes")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            outer_unreadable,
            BTreeSet::from(["a/big.lock".to_string()]),
            "a non-UTF-8 file is absent to disk too"
        );
    }

    /// #975: a nested yarn root's loader follows a `nodeLinker` set only in
    /// a repository `.yarnrc.yml` above it, as the disk walk does.
    #[tokio::test]
    async fn nested_yarn_root_follows_an_ancestor_yarnrc_linker() {
        use crate::vendor::npm_flavor::detect_npm_lock_flavor_in;
        let mut files: BTreeMap<String, SharedFile> = BTreeMap::new();
        files.insert(
            ".yarnrc.yml".into(),
            share(InputFile::Text("nodeLinker: node-modules\n".into())),
        );
        files.insert(
            "apps/.yarnrc.yml".into(),
            share(InputFile::Text("enableGlobalCache: false\n".into())),
        );
        files.insert(
            "apps/web/yarn.lock".into(),
            share(InputFile::Text("__metadata:\n  version: 8\n".into())),
        );
        files.insert(
            "apps/web/.pnp.cjs".into(),
            share(InputFile::Present(PresentKind::Present)),
        );
        let (web, _) = project_for("apps/web", &files);
        assert!(
            detect_npm_lock_flavor_in(&ProjectView::Memory(&web))
                .await
                .is_ok(),
            "the repository rc disowns the stale loader"
        );
        files.insert(
            "apps/.yarnrc.yml".into(),
            share(InputFile::Text("nodeLinker: pnp\n".into())),
        );
        let (web, _) = project_for("apps/web", &files);
        assert_eq!(
            detect_npm_lock_flavor_in(&ProjectView::Memory(&web))
                .await
                .unwrap_err()
                .0,
            "vendor_yarn_berry_unsupported",
            "the nearest rc above the project wins"
        );
    }

    /// A multi-project sbt build (no lock, so no root): its root and
    /// subproject `build.sbt` files raise one run-level maven warning. In a
    /// rooted repo the root's own `build.sbt` is the root's (rooted)
    /// warning, and only the subprojects' stay run-level.
    #[test]
    fn sbt_build_files_warn_unsupported_in_memory() {
        let paths = [
            "build.sbt",
            "a/build.sbt",
            "b/build.sbt",
            "project/build.properties",
            "project/plugins.sbt",
            "a/src/main/scala/A.scala",
        ];
        let mut out = Vec::new();
        unrooted_unsupported_warnings(
            paths.into_iter(),
            &[],
            None,
            crate::policy::builtin_defaults(),
            &mut out,
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].code, "ecosystem_unsupported_in_memory");
        assert!(out[0].project_root.is_none());
        assert!(
            out[0]
                .detail
                .starts_with("build.sbt (and 2 more) is present, but maven"),
            "{}",
            out[0].detail
        );
        let mut rooted = Vec::new();
        unrooted_unsupported_warnings(
            paths.into_iter(),
            &[String::new()],
            None,
            crate::policy::builtin_defaults(),
            &mut rooted,
        );
        assert_eq!(rooted.len(), 1, "{rooted:?}");
        assert!(
            rooted[0].detail.starts_with("a/build.sbt (and 1 more)"),
            "{}",
            rooted[0].detail
        );
    }

    #[test]
    fn unsupported_markers_outside_roots_warn_once_per_ecosystem() {
        let paths = [
            "java/a/pom.xml",
            "java/b/pom.xml",
            "web/pom.xml",
            "dotnet/nuget.config",
            "tests/pom.xml",
            "src/Main.java",
        ];
        let mut out = Vec::new();
        unrooted_unsupported_warnings(
            paths.into_iter(),
            &["web".to_string()],
            None,
            crate::policy::builtin_defaults(),
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .all(|w| w.code == "ecosystem_unsupported_in_memory" && w.project_root.is_none()));
        assert!(
            out[0].detail.starts_with("java/a/pom.xml (and 1 more)"),
            "{}",
            out[0].detail
        );
        assert!(
            out[1].detail.starts_with("dotnet/nuget.config is"),
            "{}",
            out[1].detail
        );
        let mut filtered = Vec::new();
        unrooted_unsupported_warnings(
            paths.into_iter(),
            &[],
            Some(&["npm".to_string()]),
            crate::policy::builtin_defaults(),
            &mut filtered,
        );
        assert!(filtered.is_empty());
    }

    /// REGRESSION: the in-memory recorded view counts a lockless NuGet /
    /// Cargo pin (never a discovery ref) as recorded, so a re-scan under a
    /// cap reads the pin it wrote as ALREADY instead of spending a NEW slot.
    #[tokio::test]
    async fn memory_recorded_counts_lockless_nuget_and_cargo_pins() {
        const NUGET: &str = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
        const CARGO: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
        const GRANT: &str = "cccccccc-3333-4333-8333-cccccccccccc";
        let key = format!("socket-patch-{NUGET}");
        let mut p = MemoryProject::new();
        p.insert_text(
            "nuget.config",
            format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n    \
                 <add key=\"{key}\" value=\"https://patch.socket.dev/patch-registry/nuget/{GRANT}/{NUGET}/index.json\" />\n  \
                 </packageSources>\n  <packageSourceMapping>\n    <packageSource key=\"{key}\">\n      \
                 <package pattern=\"Newtonsoft.Json\" />\n    </packageSource>\n  \
                 </packageSourceMapping>\n</configuration>\n"
            ),
        );
        p.insert_text(
            "Cargo.toml",
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
                 serde = {{ version = \"1\", registry = \"socket-patch-{CARGO}\" }}\n"
            ),
        );
        p.insert_text(
            ".cargo/config.toml",
            format!(
                "[registries.socket-patch-{CARGO}]\nindex = \
                 \"sparse+https://patch.socket.dev/patch-registry/cargo/{GRANT}/{CARGO}/index/\"\n"
            ),
        );
        let index = memory_recorded(&p, "", &[String::new()]).await;
        assert_eq!(index.uuids("pkg:nuget/Newtonsoft.Json@13.0.3"), [NUGET]);
        assert_eq!(index.uuids("pkg:cargo/serde@1.0.200"), [CARGO]);
        assert!(index.records_package("pkg:cargo/serde@1.0.200"));
        assert!(index.uuids("pkg:cargo/serde@2.0.0").is_empty());
        assert!(index.uuids("pkg:nuget/Other@1.0.0").is_empty());
    }

    const GEM_GRANT: &str = "cccccccc-3333-4333-8333-cccccccccccc";
    /// The patch the lock of [`gem_input_on_a_patch`] is on.
    const GEM_EARLIER: &str = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
    /// The patch [`GemPatchService`] offers.
    const GEM_NEWER: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";

    fn gem_registry(uuid: &str) -> String {
        format!("https://patch.socket.dev/patch-registry/gem/{GEM_GRANT}/{uuid}/")
    }

    /// A patch service that offers [`GEM_NEWER`] for `rails 7.0.0`, with a
    /// patched build for `arm64-darwin` and upstream's gem (`2…`) for
    /// `x86_64-linux-gnu`, and that answers the artifact URLs of `served`.
    struct GemPatchService {
        served: BTreeMap<String, String>,
        /// The artifact URLs asked for, in order.
        asked: std::sync::Mutex<Vec<String>>,
        /// What it answers for the reference of [`GEM_EARLIER`], if
        /// anything.
        earlier: Option<serde_json::Value>,
        /// The uuids of each reference request, in order.
        asked_references: std::sync::Mutex<Vec<Vec<String>>>,
        /// The snapshot of the registry of [`GEM_NEWER`] while a gem it
        /// lists is being built again: a request is then answered by the
        /// snapshot it presents (that registry for this one, not ready for
        /// another, the ruby gem's registry and no list for none).
        rebuilding: Option<&'static str>,
        /// The snapshots each reference request presented, in order.
        asked_snapshots: std::sync::Mutex<Vec<crate::api::client::GemSnapshotKeys>>,
    }

    impl PatchApi for GemPatchService {
        fn uses_public_proxy(&self) -> bool {
            false
        }

        fn search_patches_batch<'a>(
            &'a self,
            purls: &'a [String],
        ) -> crate::api::client::ApiFuture<'a, crate::api::types::BatchSearchResponse> {
            use crate::api::types::{BatchPackagePatches, BatchPatchInfo, BatchSearchResponse};
            let packages = purls
                .iter()
                .filter(|purl| purl.as_str() == "pkg:gem/rails@7.0.0")
                .map(|purl| BatchPackagePatches {
                    purl: purl.clone(),
                    patches: vec![BatchPatchInfo {
                        uuid: GEM_NEWER.to_string(),
                        purl: purl.clone(),
                        tier: "free".to_string(),
                        cve_ids: Vec::new(),
                        ghsa_ids: vec!["GHSA-test-aaaa-bbbb".to_string()],
                        severity: Some("high".to_string()),
                        title: String::new(),
                        published_at: None,
                    }],
                })
                .collect();
            Box::pin(async move {
                Ok(BatchSearchResponse {
                    packages,
                    can_access_paid_patches: false,
                    unanswered: Vec::new(),
                })
            })
        }

        fn search_patches_by_package<'a>(
            &'a self,
            purl: &'a str,
        ) -> crate::api::client::ApiFuture<'a, crate::api::types::SearchResponse> {
            let response = serde_json::json!({
                "patches": [{
                    "uuid": GEM_NEWER, "purl": purl, "publishedAt": "2026-01-01T00:00:00Z",
                    "description": "", "license": "MIT", "tier": "free",
                    "vulnerabilities": {"GHSA-test-aaaa-bbbb": {
                        "cves": [], "summary": "", "severity": "high", "description": ""
                    }}
                }],
                "canAccessPaidPatches": false
            });
            Box::pin(async move { Ok(serde_json::from_value(response).expect("a response")) })
        }

        fn fetch_registry_references<'a>(
            &'a self,
            uuids: &'a [String],
            presented: &'a crate::api::client::GemSnapshotKeys,
        ) -> crate::api::client::ApiFuture<
            'a,
            HashMap<String, crate::api::types::PackageVendorResult>,
        > {
            let registry = gem_registry(GEM_NEWER);
            let mut asked = self.asked_snapshots.lock().unwrap();
            asked.push(crate::api::client::gem_snapshots_for(uuids, presented));
            drop(asked);
            let held = presented.get(GEM_NEWER).map(String::as_str);
            let reference = serde_json::json!({
                "status": "granted",
                "url": format!("{registry}gems/rails-7.0.0.gem"),
                "purl": "pkg:gem/rails@7.0.0",
                "artifacts": [{"kind": "tarball", "url": null, "integrity": {
                    "sha256": "f".repeat(64)
                }}],
                "registryOverride": {
                    "kind": "rubygems-compact-index",
                    "indexUrl": format!("{registry}s/c4/"),
                    "identifiers": {
                        "name": "rails", "version": "7.0.0",
                        "gemChecksumSha256": "f".repeat(64),
                        "gemBuilds": [
                            {"platform": "arm64-darwin", "gemChecksumSha256": "d".repeat(64),
                             "patchUuid": "dddddddd-4444-4444-8444-dddddddddddd"},
                            {"platform": "ruby", "gemChecksumSha256": "f".repeat(64),
                             "patchUuid": GEM_NEWER},
                            {"platform": "x86_64-linux-gnu", "gemChecksumSha256": "2".repeat(64),
                             "patchUuid": null}
                        ]
                    }
                }
            });
            // In a rebuild the answer goes by the snapshot presented.
            let reference = match (self.rebuilding, held) {
                (None, _) => reference,
                (Some(current), Some(held)) if held == current => reference,
                (Some(_), Some(_)) => serde_json::json!({
                    "status": "pending_build", "url": null, "purl": null, "artifacts": [],
                    "registryOverride": null,
                }),
                (Some(_), None) => {
                    let mut plain = reference;
                    plain["registryOverride"]["indexUrl"] = serde_json::json!(registry);
                    let identifiers = plain["registryOverride"]["identifiers"].as_object_mut();
                    identifiers.expect("identifiers").remove("gemBuilds");
                    plain
                }
            };
            self.asked_references.lock().unwrap().push(uuids.to_vec());
            let granted = uuids
                .iter()
                .filter_map(|uuid| {
                    let reference = match uuid.as_str() {
                        GEM_NEWER => reference.clone(),
                        GEM_EARLIER => self.earlier.clone()?,
                        _ => return None,
                    };
                    let reference = serde_json::from_value(reference).expect("a grant");
                    Some((uuid.clone(), reference))
                })
                .collect();
            Box::pin(async move { Ok(granted) })
        }

        fn download_artifact<'a>(
            &'a self,
            url: &'a str,
            _max_bytes: u64,
        ) -> crate::api::client::ApiFuture<'a, Vec<u8>> {
            self.asked.lock().unwrap().push(url.to_string());
            let served = self.served.get(url).map(|body| body.as_bytes().to_vec());
            Box::pin(async move {
                served.ok_or_else(|| crate::api::client::ApiError::Other("not found".into()))
            })
        }
    }

    /// A project whose lock takes `rails 7.0.0` as `arm64-darwin` and
    /// `x86_64-linux-gnu` builds from the registry of [`GEM_EARLIER`], with
    /// `sums` as its `CHECKSUMS` section: `(Gemfile, lock)`.
    fn gem_pair_on_a_patch(sums: &str) -> (String, String) {
        let registry = format!("{}s/1a/", gem_registry(GEM_EARLIER));
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\", source: \"{registry}\"\n"
        );
        let lock = format!(
            "GEM\n  remote: {registry}\n  specs:\n    rails (7.0.0-arm64-darwin)\n    rails \
             (7.0.0-x86_64-linux-gnu)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\n\
             PLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\nDEPENDENCIES\n  rails (= 7.0.0)!\n\
             {sums}\nBUNDLED WITH\n  4.0.15\n"
        );
        (gemfile, lock)
    }

    /// The `CHECKSUMS` section of [`gem_pair_on_a_patch`] that pins
    /// upstream's gem (`1…`) for `arm64-darwin` and `linux` for
    /// `x86_64-linux-gnu`.
    fn gem_sums(linux: &str) -> String {
        format!(
            "\nCHECKSUMS\n  rails (7.0.0-arm64-darwin) sha256={}\n  rails (7.0.0-x86_64-linux-gnu) \
             sha256={linux}\n",
            "1".repeat(64)
        )
    }

    /// One run of the engine over `(Gemfile, lock)` against a
    /// [`GemPatchService`] that serves `served`: the output, and the
    /// artifact URLs the run asked for.
    async fn gem_run(
        pair: &(String, String),
        served: &[(&str, String)],
    ) -> (HostedScanOutput, Vec<String>) {
        let (output, asked, _) = gem_run_granting(pair, served, None).await;
        (output, asked)
    }

    /// [`gem_run`] against a service that answers `earlier` for the
    /// reference of [`GEM_EARLIER`]: also the uuids of each reference
    /// request.
    async fn gem_run_granting(
        (gemfile, lock): &(String, String),
        served: &[(&str, String)],
        earlier: Option<serde_json::Value>,
    ) -> (HostedScanOutput, Vec<String>, Vec<Vec<String>>) {
        let service = Arc::new(GemPatchService {
            served: served
                .iter()
                .map(|(url, body)| (url.to_string(), body.clone()))
                .collect(),
            asked: std::sync::Mutex::new(Vec::new()),
            earlier,
            asked_references: std::sync::Mutex::new(Vec::new()),
            rebuilding: None,
            asked_snapshots: std::sync::Mutex::new(Vec::new()),
        });
        let mut session = SessionBuilder::new(HostedScanOptions {
            org_slug: "acme".to_string(),
            ..HostedScanOptions::default()
        })
        .expect("valid options");
        for (path, text) in [("Gemfile", gemfile), ("Gemfile.lock", lock)] {
            session.push_chunk(path, text.as_bytes()).unwrap();
            session.end_file(path).unwrap();
        }
        let input = session.finish().unwrap();
        let output = run_in_memory(input, service.clone(), CancellationToken::new())
            .await
            .expect("an engine run");
        let asked = service.asked.lock().unwrap().clone();
        let asked_references = service.asked_references.lock().unwrap().clone();
        (output, asked, asked_references)
    }

    /// Three roots in one run while a gem of the fix's registry is being
    /// built again: one on that registry's snapshot, one on an earlier
    /// snapshot of it, one not on the patch. Each is asked about with the
    /// snapshots its own lock names, so each gets the answer a checkout of
    /// it alone would: the first is left as it is, the second is told the
    /// patch is not ready, and the third is not moved onto a registry
    /// whose gem cannot be installed yet. Nothing is written.
    #[tokio::test]
    async fn each_root_is_answered_by_the_snapshots_its_own_lock_names() {
        let registry = gem_registry(GEM_NEWER);
        let on_snapshot = |snapshot: &str| {
            let remote = format!("{registry}s/{snapshot}/");
            let gemfile = format!(
                "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\", source: \
                 \"{remote}\"\n"
            );
            let lock = format!(
                "GEM\n  remote: {remote}\n  specs:\n    rails (7.0.0-arm64-darwin)\n    rails \
                 (7.0.0-x86_64-linux-gnu)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\n\
                 PLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\nDEPENDENCIES\n  rails (= \
                 7.0.0)!\n\nCHECKSUMS\n  rails (7.0.0-arm64-darwin) sha256={}\n  rails \
                 (7.0.0-x86_64-linux-gnu) sha256={}\n\nBUNDLED WITH\n  4.0.15\n",
                "d".repeat(64),
                "2".repeat(64)
            );
            (gemfile, lock)
        };
        let upstream = (
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\"\n".to_string(),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0-arm64-darwin)\n    \
             rails (7.0.0-x86_64-linux-gnu)\n\nPLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\n\
             DEPENDENCIES\n  rails (= 7.0.0)\n\nBUNDLED WITH\n  4.0.15\n"
                .to_string(),
        );
        let roots = [
            ("current", on_snapshot("c4")),
            ("current-too", on_snapshot("c4")),
            ("earlier", on_snapshot("1a")),
            ("upstream", upstream.clone()),
            ("upstream-too", upstream),
        ];
        let service = Arc::new(GemPatchService {
            served: BTreeMap::new(),
            asked: std::sync::Mutex::new(Vec::new()),
            earlier: None,
            asked_references: std::sync::Mutex::new(Vec::new()),
            rebuilding: Some("c4"),
            asked_snapshots: std::sync::Mutex::new(Vec::new()),
        });
        let mut session = SessionBuilder::new(HostedScanOptions {
            org_slug: "acme".to_string(),
            project_roots: Some(roots.iter().map(|(root, _)| root.to_string()).collect()),
            ..HostedScanOptions::default()
        })
        .expect("valid options");
        for (root, (gemfile, lock)) in &roots {
            for (name, text) in [("Gemfile", gemfile), ("Gemfile.lock", lock)] {
                let path = format!("{root}/{name}");
                session.push_chunk(&path, text.as_bytes()).unwrap();
                session.end_file(&path).unwrap();
            }
        }
        let input = session.finish().unwrap();
        let output = run_in_memory(input, service.clone(), CancellationToken::new())
            .await
            .expect("an engine run");

        let held = |snapshot: &str| -> crate::api::client::GemSnapshotKeys {
            [(GEM_NEWER.to_string(), snapshot.to_string())].into()
        };
        let mut asked = service.asked_snapshots.lock().unwrap().clone();
        asked.sort();
        let mut expected = vec![held("c4"), held("1a"), Default::default()];
        expected.sort();
        assert_eq!(
            asked, expected,
            "the patch is asked about once for each snapshot presented, and once for none"
        );
        assert!(
            output.changed_files.is_empty(),
            "{:?}",
            output.changed_files
        );
        let project = |root: &str| {
            let found = output.projects.iter().find(|project| project.root == root);
            found.unwrap_or_else(|| panic!("no project {root}: {:?}", output.projects))
        };
        let reasons = |root: &str| -> Vec<&str> {
            let skipped = &project(root).skipped;
            skipped.iter().map(|skip| skip.reason.as_str()).collect()
        };
        for root in ["current", "current-too"] {
            assert!(project(root).error.is_none());
            assert!(
                !reasons(root).contains(&"pending_build"),
                "the root on the current snapshot is answered it: {:?}",
                project(root)
            );
        }
        assert_eq!(reasons("earlier"), ["pending_build"]);
        for root in ["upstream", "upstream-too"] {
            assert!(
                project(root).redirected.is_empty(),
                "a root not on the patch is not moved during the rebuild: {:?}",
                project(root)
            );
        }
    }

    /// The requests of one round of references: a patch is named once for
    /// each snapshot of it that is presented and once for the roots that
    /// present none, a request never names a patch twice, and each answer
    /// is kept under the snapshot it was given for.
    #[tokio::test]
    async fn a_patch_is_asked_about_once_for_each_snapshot_presented() {
        let service = Arc::new(GemPatchService {
            served: BTreeMap::new(),
            asked: std::sync::Mutex::new(Vec::new()),
            earlier: None,
            asked_references: std::sync::Mutex::new(Vec::new()),
            rebuilding: Some("c4"),
            asked_snapshots: std::sync::Mutex::new(Vec::new()),
        });
        let provider = Provider::new(service.clone(), std::time::Duration::from_secs(5), 4);
        let reference = |uuid: &str, snapshot: Option<&str>| -> discover::AskedReference {
            (uuid.to_string(), snapshot.map(str::to_string))
        };
        let asked: BTreeSet<discover::AskedReference> = [
            reference(GEM_NEWER, None),
            reference(GEM_NEWER, Some("c4")),
            reference(GEM_NEWER, Some("1a")),
            reference(GEM_EARLIER, None),
            reference(GEM_EARLIER, Some("9f")),
        ]
        .into();
        let (answers, failed) = discover::fetch_references(&provider, &asked).await;

        let uuids = service.asked_references.lock().unwrap().clone();
        let snapshots = service.asked_snapshots.lock().unwrap().clone();
        let mut requests: Vec<_> = uuids.into_iter().zip(snapshots).collect();
        requests.sort();
        let both = vec![GEM_EARLIER.to_string(), GEM_NEWER.to_string()];
        let held = |pairs: &[(&str, &str)]| -> crate::api::client::GemSnapshotKeys {
            let pairs = pairs.iter();
            pairs
                .map(|(uuid, key)| (uuid.to_string(), key.to_string()))
                .collect()
        };
        assert_eq!(
            requests,
            [
                (both.clone(), held(&[])),
                (both, held(&[(GEM_EARLIER, "9f"), (GEM_NEWER, "1a")])),
                (vec![GEM_NEWER.to_string()], held(&[(GEM_NEWER, "c4")])),
            ]
        );
        assert!(failed.is_empty(), "{failed:?}");
        let status = |snapshot: Option<&str>| {
            let answer = answers.get(&reference(GEM_NEWER, snapshot));
            let answer = answer.unwrap_or_else(|| panic!("no answer for {snapshot:?}"));
            let listed = answer.registry_override.as_ref().map(|registry| {
                let builds = &registry.identifiers.gem_builds;
                (registry.index_url.ends_with("/s/c4/"), builds.is_some())
            });
            (answer.status.as_str().to_string(), listed)
        };
        assert_eq!(
            status(Some("c4")),
            ("granted".to_string(), Some((true, true)))
        );
        assert_eq!(status(Some("1a")), ("pending_build".to_string(), None));
        assert_eq!(status(None), ("granted".to_string(), Some((false, false))));
        assert_eq!(
            answers.len(),
            3,
            "the service has no answer for the other patch"
        );
    }

    /// The in-memory engine never moves a lock from one patch of a gem to
    /// another that has a patched build for fewer of the builds its
    /// registry still serves. The lock is judged by the compact index of
    /// the registry it is on, which the engine asks its provider for
    /// once, with `CHECKSUMS` or without: a patched build there keeps the
    /// lock where it is, as does a document the provider cannot serve,
    /// and upstream's gem there lets the lock move. A gem that stays is
    /// skipped under its quiet code, with nothing changed and no warning.
    #[tokio::test]
    async fn a_lock_on_another_patch_of_a_gem_is_moved_only_where_it_loses_nothing() {
        use crate::hosted::engine::GEM_NEWER_FIX_WAITS;
        let index_url = format!("{}s/1a/info/rails", gem_registry(GEM_EARLIER));
        let index = |linux: &str| {
            format!(
                "---\n7.0.0-arm64-darwin |checksum:{}\n7.0.0-x86_64-linux-gnu |checksum:{linux}\n",
                "1".repeat(64)
            )
        };
        let stays = |output: &HostedScanOutput| {
            assert!(
                output.changed_files.is_empty(),
                "{:?}",
                output.changed_files
            );
            assert!(output.warnings.is_empty(), "{:?}", output.warnings);
            let [project] = output.projects.as_slice() else {
                panic!("one project: {:?}", output.projects);
            };
            assert!(project.error.is_none(), "{:?}", project.error);
            assert!(project.redirected.is_empty() && project.upstream_builds.is_empty());
            let skipped: Vec<(&str, &str, Option<&str>)> = project
                .skipped
                .iter()
                .map(|skip| {
                    (
                        skip.uuid.as_str(),
                        skip.reason.as_str(),
                        skip.detail.as_deref(),
                    )
                })
                .collect();
            assert_eq!(
                skipped,
                [(
                    GEM_NEWER,
                    GEM_NEWER_FIX_WAITS,
                    Some(
                        "rails 7.0.0: the newer fix has no patched build for x86_64-linux-gnu \
                         yet; the lock stays on the patch it is on"
                    )
                )]
            );
            assert_eq!(project.redirect["warnings"], serde_json::json!([]));
        };

        // `CHECKSUMS` pins a patched build for linux, which the registry
        // the lock is on still serves: one request.
        let with_sums = gem_pair_on_a_patch(&gem_sums(&"b".repeat(64)));
        let (output, asked) = gem_run(&with_sums, &[(&index_url, index(&"b".repeat(64)))]).await;
        stays(&output);
        assert_eq!(asked, [index_url.clone()]);
        assert_eq!(output.stats.provider_calls["downloadArtifact"], 1);
        let (output, asked) = gem_run(&with_sums, &[]).await;
        stays(&output);
        assert_eq!(asked, [index_url.clone()]);

        // No `CHECKSUMS`: the registry the lock is on is asked, once.
        let pair = gem_pair_on_a_patch("");
        let (output, asked) = gem_run(&pair, &[(&index_url, index(&"b".repeat(64)))]).await;
        stays(&output);
        assert_eq!(asked, [index_url.clone()]);
        assert_eq!(output.stats.provider_calls["downloadArtifact"], 1);
        let (output, asked) = gem_run(&pair, &[]).await;
        stays(&output);
        assert_eq!(asked, [index_url.clone()]);

        // That registry lists upstream's gem for linux: the lock moves.
        let (output, asked) = gem_run(&pair, &[(&index_url, index(&"2".repeat(64)))]).await;
        assert_eq!(asked, [index_url]);
        let changed: Vec<&str> = output
            .changed_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(changed, ["Gemfile", "Gemfile.lock"]);
        let at_newer = format!("{}s/c4/", gem_registry(GEM_NEWER));
        for file in &output.changed_files {
            assert!(file.content.contains(&at_newer), "{}", file.content);
            assert!(!file.content.contains(GEM_EARLIER), "{}", file.content);
        }
        let [project] = output.projects.as_slice() else {
            panic!("one project: {:?}", output.projects);
        };
        assert!(project.skipped.is_empty(), "{:?}", project.skipped);
        let redirected: Vec<(&str, Option<&str>)> = project
            .redirected
            .iter()
            .map(|patch| (patch.uuid.as_str(), patch.platform.as_deref()))
            .collect();
        assert_eq!(
            redirected,
            [("dddddddd-4444-4444-8444-dddddddddddd", Some("arm64-darwin"))]
        );
        let upstream: Vec<(&str, bool)> = project
            .upstream_builds
            .iter()
            .map(|build| (build.platform.as_str(), build.withdrawn))
            .collect();
        assert_eq!(
            upstream,
            [("x86_64-linux-gnu", false)],
            "a lock with no `CHECKSUMS` does not say that a build was withdrawn"
        );
    }

    /// The patched build a lock's `CHECKSUMS` pins was withdrawn: the
    /// registry the lock is on, asked once, no longer lists it (or lists
    /// another sha256 for it), so an install of that platform fails
    /// there. The engine moves the lock to the patch on offer, which
    /// serves upstream's gem for that platform, pins upstream's sha256
    /// for it, and reports the build as back on upstream's gem: in
    /// `upstreamBuilds[]` and in the row of the `redirect` block.
    #[tokio::test]
    async fn a_lock_whose_pinned_build_was_withdrawn_moves_to_the_patch_on_offer() {
        let index_url = format!("{}s/1a/info/rails", gem_registry(GEM_EARLIER));
        let listing = |linux: Option<&str>| {
            let mut index = format!(
                "---\n7.0.0 |checksum:{}\n7.0.0-arm64-darwin |checksum:{}\n",
                "a".repeat(64),
                "1".repeat(64)
            );
            if let Some(linux) = linux {
                index.push_str(&format!("7.0.0-x86_64-linux-gnu |checksum:{linux}\n"));
            }
            index
        };
        let pair = gem_pair_on_a_patch(&gem_sums(&"b".repeat(64)));
        let at_newer = format!("{}s/c4/", gem_registry(GEM_NEWER));
        for served in [None, Some("e".repeat(64))] {
            let index = listing(served.as_deref());
            let (output, asked) = gem_run(&pair, &[(&index_url, index)]).await;
            assert_eq!(asked, [index_url.clone()], "{served:?}");
            assert_eq!(output.stats.provider_calls["downloadArtifact"], 1);
            assert!(output.warnings.is_empty(), "{:?}", output.warnings);
            let changed: Vec<&str> = output
                .changed_files
                .iter()
                .map(|file| file.path.as_str())
                .collect();
            assert_eq!(changed, ["Gemfile", "Gemfile.lock"], "{served:?}");
            for file in &output.changed_files {
                assert!(file.content.contains(&at_newer), "{}", file.content);
                assert!(!file.content.contains(GEM_EARLIER), "{}", file.content);
            }
            let lock = &output.changed_files[1].content;
            assert!(
                lock.contains(&format!(
                    "  rails (7.0.0-arm64-darwin) sha256={}\n  rails (7.0.0-x86_64-linux-gnu) \
                     sha256={}\n",
                    "d".repeat(64),
                    "2".repeat(64)
                )),
                "{served:?}: {lock}"
            );
            let [project] = output.projects.as_slice() else {
                panic!("one project: {:?}", output.projects);
            };
            assert!(project.error.is_none(), "{:?}", project.error);
            assert!(project.skipped.is_empty(), "{:?}", project.skipped);
            let redirected: Vec<(&str, Option<&str>)> = project
                .redirected
                .iter()
                .map(|patch| (patch.uuid.as_str(), patch.platform.as_deref()))
                .collect();
            assert_eq!(
                redirected,
                [("dddddddd-4444-4444-8444-dddddddddddd", Some("arm64-darwin"))]
            );
            assert_eq!(
                serde_json::to_value(&project.upstream_builds).unwrap(),
                serde_json::json!([{
                    "purl": "pkg:gem/rails@7.0.0?platform=x86_64-linux-gnu",
                    "gemFix": GEM_NEWER,
                    "platform": "x86_64-linux-gnu",
                    "withdrawn": true,
                }]),
                "{served:?}"
            );
            let rows = project.redirect["patches"].as_array().expect("the rows");
            let row = rows
                .iter()
                .find(|row| row["platform"] == "x86_64-linux-gnu")
                .expect("the row of the linux build");
            assert_eq!(
                row,
                &serde_json::json!({
                    "purl": "pkg:gem/rails@7.0.0?platform=x86_64-linux-gnu",
                    "action": "upstream_kept",
                    "errorCode": "gem_upstream_build_kept",
                    "error": "the patch registry serves upstream's own gem for \
                              x86_64-linux-gnu: its patched build was withdrawn",
                    "gemFix": GEM_NEWER,
                    "platform": "x86_64-linux-gnu",
                    "withdrawn": true,
                }),
                "{served:?}"
            );
            assert_eq!(project.redirect["warnings"], serde_json::json!([]));
        }
    }

    /// The reference of [`GEM_EARLIER`] as it stands once its
    /// `arm64-darwin` build was withdrawn: its registry at the snapshot
    /// `2b`, upstream's gem (`1…`) for that platform and the patched build
    /// (`b…`) for `x86_64-linux-gnu`. `list: false` leaves the list out.
    fn gem_earlier_now(list: bool) -> serde_json::Value {
        let registry = gem_registry(GEM_EARLIER);
        let mut identifiers = serde_json::json!({
            "name": "rails", "version": "7.0.0", "gemChecksumSha256": "f".repeat(64),
        });
        let mut index_url = registry.clone();
        if list {
            index_url = format!("{registry}s/2b/");
            identifiers["gemBuilds"] = serde_json::json!([
                {"platform": "arm64-darwin", "gemChecksumSha256": "1".repeat(64),
                 "patchUuid": null},
                {"platform": "ruby", "gemChecksumSha256": "f".repeat(64),
                 "patchUuid": GEM_EARLIER},
                {"platform": "x86_64-linux-gnu", "gemChecksumSha256": "b".repeat(64),
                 "patchUuid": "eeeeeeee-5555-4555-8555-eeeeeeeeeeee"},
            ]);
        }
        serde_json::json!({
            "status": "granted",
            "url": format!("{registry}gems/rails-7.0.0.gem"),
            "purl": "pkg:gem/rails@7.0.0",
            "artifacts": [{"kind": "tarball", "url": null, "integrity": {
                "sha256": "f".repeat(64)
            }}],
            "registryOverride": {
                "kind": "rubygems-compact-index",
                "indexUrl": index_url,
                "identifiers": identifiers,
            },
        })
    }

    /// A lock stays on an earlier patch of the gem, held by a build that
    /// patch still serves, while its registry no longer lists another
    /// build the lock pins (one the patch on offer has a patched build
    /// for). The engine asks its provider for the earlier patch's
    /// reference, in one more reference request, and brings the lock to
    /// that patch's current snapshot: the withdrawn build is back on
    /// upstream's sha256 and reported as such, the other is in place, and
    /// the patch on offer is skipped as before. An answer that is not
    /// usable leaves the lock as it is under the quiet skip alone, and a
    /// run that sees no withdrawal makes no such request.
    #[tokio::test]
    async fn a_lock_that_stays_follows_the_current_reference_of_the_patch_it_is_on() {
        use crate::hosted::engine::GEM_NEWER_FIX_WAITS;
        let index_url = format!("{}s/1a/info/rails", gem_registry(GEM_EARLIER));
        let pair = gem_pair_on_a_patch(&format!(
            "\nCHECKSUMS\n  rails (7.0.0-arm64-darwin) sha256={}\n  rails (7.0.0-x86_64-linux-gnu) \
             sha256={}\n",
            "a".repeat(64),
            "b".repeat(64)
        ));
        let listing = |arm: Option<&str>| {
            let mut index = format!("---\n7.0.0 |checksum:{}\n", "f".repeat(64));
            if let Some(arm) = arm {
                index.push_str(&format!("7.0.0-arm64-darwin |checksum:{arm}\n"));
            }
            index.push_str(&format!(
                "7.0.0-x86_64-linux-gnu |checksum:{}\n",
                "b".repeat(64)
            ));
            index
        };
        let held = |project: &ProjectResult| {
            let skipped: Vec<(&str, &str)> = project
                .skipped
                .iter()
                .map(|skip| (skip.uuid.as_str(), skip.reason.as_str()))
                .collect();
            assert_eq!(skipped, [(GEM_NEWER, GEM_NEWER_FIX_WAITS)]);
        };
        let both = [vec![GEM_NEWER.to_string()], vec![GEM_EARLIER.to_string()]];

        // The withdrawal, and a usable reference.
        let withdrawn = [(index_url.as_str(), listing(None))];
        let (output, asked, references) =
            gem_run_granting(&pair, &withdrawn, Some(gem_earlier_now(true))).await;
        assert_eq!(asked, [index_url.clone()]);
        assert_eq!(references, both);
        assert_eq!(output.stats.provider_calls["fetchRegistryReferences"], 2);
        assert_eq!(output.stats.provider_calls["downloadArtifact"], 1);
        assert!(output.warnings.is_empty(), "{:?}", output.warnings);
        let changed: Vec<&str> = output
            .changed_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(changed, ["Gemfile", "Gemfile.lock"]);
        let at_now = format!("{}s/2b/", gem_registry(GEM_EARLIER));
        for file in &output.changed_files {
            assert!(file.content.contains(&at_now), "{}", file.content);
            assert!(!file.content.contains(GEM_NEWER), "{}", file.content);
        }
        let lock = &output.changed_files[1].content;
        assert!(
            lock.contains(&format!(
                "  rails (7.0.0-arm64-darwin) sha256={}\n  rails (7.0.0-x86_64-linux-gnu) \
                 sha256={}\n",
                "1".repeat(64),
                "b".repeat(64)
            )),
            "{lock}"
        );
        let [project] = output.projects.as_slice() else {
            panic!("one project: {:?}", output.projects);
        };
        assert!(project.error.is_none(), "{:?}", project.error);
        held(project);
        assert_eq!(
            serde_json::to_value(&project.redirected).unwrap(),
            serde_json::json!([{
                "purl": "pkg:gem/rails@7.0.0?platform=x86_64-linux-gnu",
                "uuid": "eeeeeeee-5555-4555-8555-eeeeeeeeeeee",
                "gemFix": GEM_EARLIER,
                "platform": "x86_64-linux-gnu",
            }])
        );
        assert_eq!(
            serde_json::to_value(&project.upstream_builds).unwrap(),
            serde_json::json!([{
                "purl": "pkg:gem/rails@7.0.0?platform=arm64-darwin",
                "gemFix": GEM_EARLIER,
                "platform": "arm64-darwin",
                "withdrawn": true,
            }])
        );
        assert_eq!(project.redirect["redirected"], 1);
        assert_eq!(project.redirect["warnings"], serde_json::json!([]));

        // Answers that are not usable: none, one with no list, a patch
        // that is not granted.
        let mut not_granted = gem_earlier_now(true);
        not_granted["status"] = serde_json::json!("forbidden");
        for earlier in [None, Some(gem_earlier_now(false)), Some(not_granted)] {
            let (output, asked, references) = gem_run_granting(&pair, &withdrawn, earlier).await;
            assert_eq!(asked, [index_url.clone()]);
            assert_eq!(references, both);
            assert!(
                output.changed_files.is_empty(),
                "{:?}",
                output.changed_files
            );
            assert!(output.warnings.is_empty(), "{:?}", output.warnings);
            let [project] = output.projects.as_slice() else {
                panic!("one project: {:?}", output.projects);
            };
            held(project);
            assert!(project.redirected.is_empty() && project.upstream_builds.is_empty());
        }

        // No withdrawal: the registry lists both builds as the lock pins
        // them. One reference request, for the patch on offer.
        let served = [(index_url.as_str(), listing(Some(&"a".repeat(64))))];
        let (output, asked, references) =
            gem_run_granting(&pair, &served, Some(gem_earlier_now(true))).await;
        assert_eq!(asked, [index_url.clone()]);
        assert_eq!(references, [vec![GEM_NEWER.to_string()]]);
        assert_eq!(output.stats.provider_calls["fetchRegistryReferences"], 1);
        assert!(
            output.changed_files.is_empty(),
            "{:?}",
            output.changed_files
        );
    }

    /// A lock with no `CHECKSUMS` on the offered patch's own registry,
    /// under an earlier snapshot in which `arm64-darwin` was upstream's
    /// gem: the engine asks its provider for that snapshot's listing,
    /// once, and reports the build as newly patched. Without the listing
    /// it reports the build as it does on a lock that says nothing.
    #[tokio::test]
    async fn a_lock_without_checksums_is_told_what_a_newer_snapshot_patches() {
        let (gemfile, lock) = gem_pair_on_a_patch("");
        let pair = (
            gemfile.replace(GEM_EARLIER, GEM_NEWER),
            lock.replace(GEM_EARLIER, GEM_NEWER),
        );
        let index_url = format!("{}s/1a/info/rails", gem_registry(GEM_NEWER));
        let listing = format!(
            "---\n7.0.0 |checksum:{}\n7.0.0-arm64-darwin |checksum:{}\n7.0.0-x86_64-linux-gnu \
             |checksum:{}\n",
            "f".repeat(64),
            "1".repeat(64),
            "2".repeat(64)
        );
        for (served, newly) in [(vec![(index_url.as_str(), listing)], true), (vec![], false)] {
            let (output, asked, references) = gem_run_granting(&pair, &served, None).await;
            assert_eq!(asked, [index_url.clone()], "newly {newly}");
            assert_eq!(output.stats.provider_calls["downloadArtifact"], 1);
            assert_eq!(references, [vec![GEM_NEWER.to_string()]]);
            let [project] = output.projects.as_slice() else {
                panic!("one project: {:?}", output.projects);
            };
            assert!(project.skipped.is_empty(), "{:?}", project.skipped);
            let redirected: Vec<(Option<&str>, bool)> = project
                .redirected
                .iter()
                .map(|patch| (patch.platform.as_deref(), patch.newly_patched))
                .collect();
            assert_eq!(redirected, [(Some("arm64-darwin"), newly)]);
            let upstream: Vec<(&str, bool)> = project
                .upstream_builds
                .iter()
                .map(|build| (build.platform.as_str(), build.withdrawn))
                .collect();
            assert_eq!(upstream, [("x86_64-linux-gnu", false)]);
            let at_now = format!("{}s/c4/", gem_registry(GEM_NEWER));
            for file in &output.changed_files {
                assert!(file.content.contains(&at_now), "{}", file.content);
            }
            assert_eq!(output.changed_files.len(), 2);
        }
    }
}
