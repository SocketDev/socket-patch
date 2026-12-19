//! The vendored-mode refusals a run can decide before it downloads a patch
//! or writes anything: the one answer every vendored entry point reads.
//! `scan --mode vendored` (download phase, dry-run preview and rollout
//! plan), `get … --mode vendored` (both identifier paths) and the `vendor`
//! command's record loop (before the hosted→vendored takeover reverts a
//! live pin) all call [`vendor_refusals`], so a package the engine would
//! refuse is refused everywhere with the engine's own code and detail, and
//! never has its view fetched, its download granted or its hosted pin
//! stripped.
//!
//! The checks run in the engine's order, the first one that refuses a purl
//! winning:
//!
//! 1. the npm flavor gate the router picks: Bun's project refusal (with its
//!    already-vendored exemption) or vlt's per-purl refusals, either one
//!    naming an unreadable ledger as `vendor_state_unreadable`;
//! 2. the npm package-lock project refusal (a lock that is not v2/v3);
//! 3. the lock-text refusals a hosted pnpm pin's takeover meets (#853);
//! 4. the refusals of every other npm and cargo candidate that the backend
//!    decides from the project's files alone, before it reads the patch:
//!    the npm lock and manifest gates, and for cargo every refusal raised
//!    before the patch service is asked (the lock, the root manifest and
//!    the workspace above it, the cargo config chain, an in-tree `vendor/`
//!    copy);
//! 5. a gem version the project's `Gemfile.lock` doesn't
//!    resolve (`vendor_gem_version_not_locked`, which the callers report
//!    as a skip), and a gem left to the project whose manifest the
//!    `Gemfile` loads (`vendor_gem_loaded_project_owns_gem`, a skip too);
//! 6. a Maven version no module of the build selects
//!    (`vendor_maven_version_not_selected`, a skip too);
//! 7. what rests on the Bazel workspace of the project
//!    ([`bazel_workspace_refusals`]), unless the user allowed it
//!    ([`ALLOW_IN_BAZEL_ENV`]): any Composer project in one
//!    (`vendor_composer_bazel_workspace`), unless the lock already names
//!    a vendored copy in `packages` or in the package's section; a PyPI
//!    or RubyGems project whose lock a hub of the workspace reads
//!    (`vendor_pypi_bazel_hub`, `vendor_gem_bazel_hub`), unless that lock
//!    already names the patch's copy, or the gem can be committed for the
//!    hub as its archive ([`gem::bazel`]); and a NuGet package of a project
//!    whose lock a rules_csharp hub reads, where the block that makes the
//!    hub take the copy cannot be shown to work
//!    (`vendor_nuget_bazel_workspace`), unless `nuget.config` already
//!    names the patch's folder;
//! 8. a Maven jar that only a rules_jvm_external hub of a Bazel workspace
//!    builds and whose entry cannot be written there (the `maven_bazel_*`
//!    codes of [`crate::bazel::maven`]), from the same dispatch.
//!
//! Each check lives in its backend's module; this one only dispatches and
//! scopes them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use futures_util::future::BoxFuture;

use crate::crawlers::Ecosystem;
use crate::patch::redirect::upstream::HostedPin;
use crate::utils::purl_key::PurlKey;
use crate::vendor::state::{lookup_entry, VendorEntry};
use crate::vendor::{
    bazel_hub, bun_lock, composer_lock, gem, lock_inventory, npm_flavor, npm_lock, nuget_feed,
    vlt_lock,
};

/// The vendor ledger as the refusals consume it: the caller's own load
/// outcome, so an UNREADABLE ledger is a refusal the run can report
/// instead of a silently empty ledger.
pub type LedgerLoad<'a> = Result<&'a HashMap<String, VendorEntry>, &'a std::io::Error>;

/// The binding of `--allow-vendored-in-bazel`, which the CLI mirrors the
/// flag into: `1` or `true` lets vendored mode write for a package although
/// the project is in a Bazel workspace, where the build may not find the
/// vendored copy. Every refusal that rests on the workspace reads it.
pub const ALLOW_IN_BAZEL_ENV: &str = "SOCKET_ALLOW_VENDORED_IN_BAZEL";

/// Refusal codes that are expected skips, not command failures: the user's
/// request is still fully satisfied when these are the only non-successes.
/// Every vendored entry point (`vendor`, `scan`, `get`, their dry runs)
/// reads this one answer.
pub fn refusal_is_benign(code: &str) -> bool {
    matches!(code, "vendor_unsupported_ecosystem" | "already_vendored")
        // A gem version another project (or Ruby) put in the shared gem
        // home: this project doesn't lock it, so there is nothing to wire.
        || code == gem::GEM_VERSION_NOT_LOCKED
        // A gem the project of a manifest the Gemfile loads wires: a block
        // here would declare it a second time.
        || code == gem::GEM_LOADED_PROJECT_OWNS
        // A gem vendored mode cannot vendor that already holds the patch
        // in the mode its refusal names.
        || code == gem::GEM_PATCHED_IN_OTHER_MODE
        // An older vendored patch kept in force while the newer one is
        // unserved.
        || super::is_unserved(code)
        || super::jvm::sbt_gate::SKIP_CODES.contains(&code)
}

/// A purl the engine would refuse: its stable code and detail. Built with
/// [`VendorRefusal::new`] only (`non_exhaustive` keeps a caller in another
/// crate from writing one out), so its detail is always redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VendorRefusal {
    pub code: &'static str,
    pub detail: String,
}

impl VendorRefusal {
    /// Every URL quoted in `detail` is redacted, as in the refusal the
    /// engine itself builds ([`super::common::refused`]): this one is the
    /// same `Cannot vendor …` line and `--json` event, decided before the
    /// engine runs, and it quotes the same lock text.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: crate::utils::redact::redact_message(detail.into()),
        }
    }
}

/// The refusals of one run, keyed by the candidate purl as given.
pub type VendorRefusals = BTreeMap<String, VendorRefusal>;

/// Which of `purls` have an installed copy on disk (the caller's crawl).
pub type InstalledLookup<'a> =
    dyn Fn(Vec<String>) -> BoxFuture<'a, HashSet<String>> + Send + Sync + 'a;

/// What the scoping of the lock-text checks needs from the caller.
pub struct RefusalScope<'a, 'b> {
    /// The project's live hosted pins: vendoring one of their purls is a
    /// hosted→vendored takeover, which restores the upstream lock entry
    /// before the backend reads it.
    pub hosted_pins: &'a [HostedPin],
    /// Asked only for lock-text refused purls the lockfile does not
    /// resolve to a verifiable registry source: such a purl reaches its
    /// backend only when it is installed.
    pub installed: &'a InstalledLookup<'b>,
}

fn is_npm(purl: &str) -> bool {
    Ecosystem::from_purl(purl) == Some(Ecosystem::Npm)
}

fn is_cargo(purl: &str) -> bool {
    Ecosystem::from_purl(purl) == Some(Ecosystem::Cargo)
}

/// The refusals of vendored mode that rest on the Bazel workspace of the
/// project at `project_root`, for `candidates` (`(purl, uuid)` pairs):
/// each refused purl with its code and detail. None when the user allowed
/// it ([`ALLOW_IN_BAZEL_ENV`]). Read-only, and it asks no service. Every
/// vendored entry point takes this one answer: [`vendor_refusals`] hands it
/// to a scan, a `get` and a `vendor`, and the eject of hosted pins asks it
/// before it fetches or restores anything. A refusal of this kind for
/// another ecosystem belongs here. The user's word lifts the one of any
/// Composer project ([`composer_lock::bazel::refusals`]), the one of a
/// PyPI or RubyGems project whose lock a hub of the workspace reads
/// ([`bazel_hub::refusals`]) and the one of a NuGet package of a
/// rules_csharp hub ([`nuget_feed::bazel_refusals`]). Maven's is not
/// lifted: vendored mode patches a pinned rules_jvm_external hub, and
/// where the hub is the only build of a patch and no entry can be shown to
/// work for it
/// ([`super::maven_repo::hub_refusals`]), there is nothing else to write.
pub async fn bazel_workspace_refusals<'a>(
    project_root: &Path,
    candidates: &[(&'a str, &str)],
) -> Vec<(&'a str, &'static str, String)> {
    let of = |ecosystem: Ecosystem| -> Vec<(&'a str, &str)> {
        let named = |(purl, _): &&(&str, &str)| Ecosystem::from_purl(purl) == Some(ecosystem);
        candidates.iter().filter(named).copied().collect()
    };
    let mut refused = composer_lock::bazel::refusals(project_root, &of(Ecosystem::Composer)).await;
    refused.extend(bazel_hub::refusals(project_root, candidates).await);
    refused.extend(nuget_feed::bazel_refusals(project_root, &of(Ecosystem::Nuget)).await);
    let maven = of(Ecosystem::Maven);
    if !maven.is_empty() {
        let owned = |(purl, uuid): &(&str, &str)| (purl.to_string(), uuid.to_string());
        let owned: Vec<(String, String)> = maven.iter().map(owned).collect();
        let root = project_root.to_path_buf();
        // The hubs are read from the files of the checkout: off the runtime.
        let read = move || super::maven_repo::hub_refusals(&root, &owned);
        let declined = crate::utils::fs::run_blocking(read).await;
        let named = |(purl, (code, why)): (String, (&'static str, String))| {
            let (purl, _) = maven.iter().find(|(candidate, _)| *candidate == purl)?;
            Some((*purl, code, why))
        };
        refused.extend(declined.into_iter().filter_map(named));
    }
    refused
}

/// Every refusal the vendor engine can decide for `candidates` (`(purl,
/// uuid)` pairs) before any download, in the engine's order (see the
/// module docs). Read-only; a candidate absent from the result is left to
/// the engine.
pub async fn vendor_refusals(
    project_root: &Path,
    candidates: &[(&str, &str)],
    ledger: LedgerLoad<'_>,
    scope: &RefusalScope<'_, '_>,
) -> VendorRefusals {
    let mut out = VendorRefusals::new();
    let npm: Vec<(&str, &str)> = candidates
        .iter()
        .filter(|(purl, _)| is_npm(purl))
        .copied()
        .collect();
    if !npm.is_empty() {
        npm_flavor_refusals(project_root, &npm, ledger, &mut out).await;
        if let Some((code, detail)) = npm_lock::npm_lock_vendor_preflight(project_root).await {
            for (purl, _) in &npm {
                refuse(&mut out, purl, code, &detail);
            }
        }
        if let Some((code, detail)) = npm_flavor::yarn_classic_member_preflight(project_root).await
        {
            for (purl, _) in &npm {
                refuse(&mut out, purl, code, &detail);
            }
        }
    }
    let empty = HashMap::new();
    let entries = ledger.unwrap_or(&empty);
    let claimed: HashSet<PurlKey> = scope
        .hosted_pins
        .iter()
        .map(|pin| PurlKey::new(&pin.purl))
        .collect();
    let open = |purl: &str| !out.contains_key(purl);

    let takeovers: Vec<(&str, &str)> = npm
        .iter()
        .filter(|(purl, uuid)| {
            open(purl)
                && claimed.contains(&PurlKey::new(purl))
                && lookup_entry(entries, purl).is_none_or(|e| e.uuid != *uuid)
        })
        .copied()
        .collect();
    // A pnpm project: its root lock, or a Rush monorepo's own locks.
    let pnpm_lock = tokio::fs::metadata(project_root.join("pnpm-lock.yaml"))
        .await
        .is_ok()
        || super::pnpm_lock::rush::routes(project_root).await.is_ok();
    let takeover_refusals = if takeovers.is_empty() || !pnpm_lock {
        HashMap::new()
    } else {
        super::pnpm_takeover_lock_text_refusals(project_root, &takeovers).await
    };

    let gated: Vec<(&str, &str)> = candidates
        .iter()
        .filter(|(purl, uuid)| {
            (is_npm(purl) || is_cargo(purl))
                && open(purl)
                && !claimed.contains(&PurlKey::new(purl))
                && !lookup_entry(entries, purl).is_some_and(|e| e.detached && e.uuid == *uuid)
        })
        .copied()
        .collect();
    let lock_text = if gated.is_empty() {
        HashMap::new()
    } else {
        // The vendor loop hands every cargo candidate to its backend,
        // installed or not, so each of its refusals stands. An npm package
        // that is neither installed nor resolved by the lock never reaches
        // one: the loop skips it `package_not_installed`.
        let (cargo, npm): (HashMap<_, _>, HashMap<_, _>) =
            super::lock_text_refusals(project_root, &gated)
                .await
                .into_iter()
                .partition(|(purl, _)| is_cargo(purl));
        let mut refused = reaching_backend(project_root, npm, entries, scope.installed).await;
        refused.extend(cargo);
        refused
    };

    for (purl, (code, detail)) in takeover_refusals.into_iter().chain(lock_text) {
        refuse(&mut out, &purl, code, &detail);
    }
    for (purl, (code, detail)) in gem_refusals(project_root, candidates).await {
        refuse(&mut out, &purl, code, &detail);
    }
    for (purl, (code, detail)) in maven_refusals(project_root, candidates).await {
        refuse(&mut out, &purl, code, &detail);
    }
    for (purl, code, detail) in bazel_workspace_refusals(project_root, candidates).await {
        refuse(&mut out, purl, code, &detail);
    }
    out
}

/// The Maven candidates whose base version no module of the build selects
/// ([`super::maven_repo::maven_not_selected_refusals`]): the backend skips
/// them before it asks the patch service for anything.
async fn maven_refusals(
    project_root: &Path,
    candidates: &[(&str, &str)],
) -> Vec<(String, (&'static str, String))> {
    let maven: Vec<(String, String)> = candidates
        .iter()
        .filter(|(purl, _)| Ecosystem::from_purl(purl) == Some(Ecosystem::Maven))
        .map(|(purl, uuid)| (purl.to_string(), uuid.to_string()))
        .collect();
    if maven.is_empty() {
        return Vec::new();
    }
    let root = project_root.to_path_buf();
    // The walk reads a pom per artifact of the build: off the runtime.
    tokio::task::spawn_blocking(move || {
        super::maven_repo::maven_not_selected_refusals(&root, &maven)
    })
    .await
    .unwrap_or_default()
}

/// The gem candidates the backend refuses from `Gemfile.lock` alone
/// ([`gem::gem_lock_refusals`]), installed or not: a version the lock
/// doesn't resolve, and a gem it locks as platform gems in a way that
/// cannot be vendored. The backend refuses either before it asks the patch
/// service for anything.
async fn gem_refusals(
    project_root: &Path,
    candidates: &[(&str, &str)],
) -> Vec<(String, (&'static str, String))> {
    let gems: Vec<&str> = candidates
        .iter()
        .map(|(purl, _)| *purl)
        .filter(|purl| Ecosystem::from_purl(purl) == Some(Ecosystem::Gem))
        .collect();
    if gems.is_empty() {
        return Vec::new();
    }
    gem::gem_lock_refusals(project_root, &gems).await
}

/// The gem purls of `refused` (each a refused patch purl with the code
/// and detail of its refusal) whose refusal another patch of their gem
/// reports: a refusal is the gem's when patches of it are refused for the
/// same reason in the same words (what `Gemfile.lock` says of the gem is
/// true of its ruby gem and of each of its platform gems), and a run with
/// a patch for each locked build reports it once (#2436). It is reported
/// under the patch of the ruby gem where that one is refused, else under
/// the first of the gem's refused patches; the rest are returned. They
/// stay refused: a caller leaves them out of what it downloads, prints
/// and counts. Only a refusal that fails the run is folded: an expected
/// skip ([`refusal_is_benign`]) is left as it is.
pub fn repeated_gem_refusals<'a>(
    refused: impl Iterator<Item = (&'a str, &'a str, &'a str)>,
) -> HashSet<String> {
    use crate::utils::purl::{gem_platform_qualifier, purl_parts};
    // `(name, version, code, detail)` of a refusal → the patch that
    // reports it.
    let mut reported: HashMap<(String, String, &str, &str), &str> = HashMap::new();
    let mut repeats = HashSet::new();
    for (purl, code, detail) in refused {
        let Some((ecosystem, name, version)) = purl_parts(purl) else {
            continue;
        };
        // An expected skip keeps its line and event for each patch.
        if ecosystem != "gem" || refusal_is_benign(code) {
            continue;
        }
        match reported.entry((name, version, code, detail)) {
            std::collections::hash_map::Entry::Vacant(first) => {
                first.insert(purl);
            }
            // The same purl again (another patch of one build) is not a
            // repeat: dropping it by purl would drop the report as well.
            std::collections::hash_map::Entry::Occupied(first) if *first.get() == purl => {}
            std::collections::hash_map::Entry::Occupied(mut first) => {
                let ruby_gem_takes_over = gem_platform_qualifier(purl).is_none()
                    && gem_platform_qualifier(first.get()).is_some();
                repeats.insert(match ruby_gem_takes_over {
                    true => first.insert(purl).to_string(),
                    false => purl.to_string(),
                });
            }
        }
    }
    repeats
}

fn refuse(out: &mut VendorRefusals, purl: &str, code: &'static str, detail: &str) {
    out.entry(purl.to_string())
        .or_insert_with(|| VendorRefusal::new(code, detail));
}

/// The npm flavor gate the router picks for this project. vlt wins the
/// router (DESIGN D2): a Bun lock beside `vlt-lock.json` is never the one
/// vendoring rewires, so a vlt-routed project is judged per purl by the vlt
/// backend's read-only checks, and any other project by Bun's
/// project-level refusal.
async fn npm_flavor_refusals(
    project_root: &Path,
    npm: &[(&str, &str)],
    ledger: LedgerLoad<'_>,
    out: &mut VendorRefusals,
) {
    match npm_flavor::vlt_routes(project_root).await {
        Some(route) => vlt_refusals(project_root, npm, ledger, route, out).await,
        None => bun_refusals(project_root, npm, ledger, out).await,
    }
}

/// vlt's refusals, per npm purl, in the backend's order: an unreadable
/// ledger, the lock sniff, the flavor guard, then the target analysis,
/// installed store copy and gitignore checks.
async fn vlt_refusals(
    project_root: &Path,
    npm: &[(&str, &str)],
    ledger: LedgerLoad<'_>,
    route: Result<(), (&'static str, String)>,
    out: &mut VendorRefusals,
) {
    for (purl, uuid) in npm {
        let (code, detail) = match (&route, ledger) {
            (_, Err(e)) => ("vendor_state_unreadable", e.to_string()),
            (Err((code, detail)), Ok(_)) => (*code, detail.clone()),
            (Ok(()), Ok(entries)) => match npm_flavor::vlt_flavor_change_refusal(entries, purl) {
                Some(detail) => ("vendor_flavor_changed", detail),
                None => match vlt_lock::vlt_vendor_preflight(project_root, purl, uuid).await {
                    Ok(()) => continue,
                    Err(refusal) => refusal,
                },
            },
        };
        refuse(out, purl, code, &detail);
    }
}

/// Bun's project-level refusal (a malformed binary `bun.lockb`, an
/// unreadable lock, an unsupported `lockfileVersion`, a pre-version-2
/// `workspace:` lock) applied to every npm purl, less the exempt ones.
///
/// A purl is exempt only from the workspace gate, and only when `bun.lock`
/// wires every instance of its `name@version` to one of our
/// `.socket/vendor/npm/` tuples, at any uuid
/// ([`bun_lock::wired_instances_all_ours`]): updating an already-local
/// tuple introduces no new relative path, so in-sync runs, superseding
/// patches and repairs stay supported. A matching ledger uuid alone is not
/// enough, since `rollback --preserve-state` keeps the entry after removing
/// its wiring. Every other code means `bun.lock` could not be read or
/// parsed, so nothing in it can be ours.
///
/// An unreadable ledger exempts nothing (fail closed) and becomes the
/// refusal itself, `vendor_state_unreadable` with the io/parse detail, so
/// the one refusal the run emits names the real problem rather than send
/// the operator off to re-lock `bun.lock`.
async fn bun_refusals(
    project_root: &Path,
    npm: &[(&str, &str)],
    ledger: LedgerLoad<'_>,
    out: &mut VendorRefusals,
) {
    let Err((code, detail)) = bun_lock::preflight_vendor(project_root).await else {
        return;
    };
    if let Err(e) = ledger {
        for (purl, _) in npm {
            refuse(out, purl, "vendor_state_unreadable", &e.to_string());
        }
        return;
    }
    for (purl, _) in npm {
        let exempt = code == "vendor_bun_workspace_unsupported"
            && bun_lock::wired_instances_all_ours(project_root, purl)
                .await
                .unwrap_or(false);
        if !exempt {
            refuse(out, purl, code, &detail);
        }
    }
}

/// Keep only the npm lock-text refusals of packages the vendor loop would hand
/// to their backend: one the lockfile (or the ledger's recorded original)
/// resolves to a verifiable registry source, or one installed on disk. A
/// package with neither, absent from the lock and not installed, never
/// reaches its backend: the loop reports it `skipped` /
/// `package_not_installed`, and so it still does.
async fn reaching_backend(
    project_root: &Path,
    mut refused: HashMap<String, (&'static str, String)>,
    ledger: &HashMap<String, VendorEntry>,
    installed: &InstalledLookup<'_>,
) -> HashMap<String, (&'static str, String)> {
    if refused.is_empty() {
        return refused;
    }
    let inventory = lock_inventory::inventory_project(project_root).await;
    let mut unresolved: Vec<String> = Vec::new();
    for purl in refused.keys() {
        if !pristine_fetch_is_verifiable(project_root, &inventory, purl, lookup_entry(ledger, purl))
            .await
        {
            unresolved.push(purl.clone());
        }
    }
    if unresolved.is_empty() {
        return refused;
    }
    unresolved.sort();
    let installed = installed(unresolved.clone()).await;
    for purl in unresolved {
        if !installed.contains(&purl) {
            refused.remove(&purl);
        }
    }
    refused
}

/// Whether the backend can fetch `purl`'s pristine source and verify it:
/// the lockfile pins it with an integrity, or the ledger's recorded
/// original entry (the pre-vendor fragment) does. This is the yes/no gate
/// [`reaching_backend`] reads. It downloads nothing — the vendored backends
/// take their bytes from the patch service by patch uuid — so a
/// Socket-hosted entry's patched URL and hash are never used as a pristine
/// source here (the callers leave hosted-pinned purls to the takeover,
/// which restores the upstream entry from the registry).
pub async fn pristine_fetch_is_verifiable(
    project_root: &Path,
    inventory: &[lock_inventory::LockfileEntry],
    purl: &str,
    ledger_entry: Option<&VendorEntry>,
) -> bool {
    let verifiable =
        |e: &lock_inventory::LockfileEntry| e.integrity != lock_inventory::LockIntegrity::None;
    if lock_inventory::lookup(inventory, purl).is_some_and(verifiable) {
        return true;
    }
    match ledger_entry {
        Some(le) => lock_inventory::recover_lock_entry(project_root, le)
            .await
            .is_ok_and(|e| verifiable(&e)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusals_of(rows: &[(&str, &'static str, &str)]) -> VendorRefusals {
        rows.iter()
            .map(|(purl, code, detail)| {
                let detail = detail.to_string();
                (purl.to_string(), VendorRefusal { code, detail })
            })
            .collect()
    }

    /// A refusal decided before the engine runs is the refusal the
    /// engine would build, word for word: both quote lock text, and
    /// neither shows the credential of a URL in it.
    #[test]
    fn a_refusal_is_redacted_as_the_engines_own_is() {
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        const CODE: &str = "vendor_lock_entry_unsupported";
        for (quoted, shown) in [
            (
                "declares left-pad as `git+https://ci-user:s3cr3t@git.corp.example/left-pad.git`",
                "declares left-pad as `git+https://<redacted>@git.corp.example/left-pad.git`",
            ),
            (
                "also installs left-pad from \
                 git~git_phttps_c++ci-user_cs3cr3t@git.corp.example+left-pad.git~v1.3.0, a git",
                "also installs left-pad from \
                 git~git_phttps_c++<redacted>@git.corp.example+left-pad.git~v1.3.0, a git",
            ),
        ] {
            let mut out = VendorRefusals::new();
            refuse(&mut out, PURL, CODE, quoted);
            assert_eq!(out[PURL].detail, shown);
            match crate::vendor::common::refused(CODE, quoted) {
                crate::vendor::VendorOutcome::Refused { detail, .. } => assert_eq!(detail, shown),
                other => panic!("{other:?}"),
            }
        }
    }

    /// One refusal for a gem whose patches are all refused alike, under
    /// the ruby gem's patch where it is one of them (#2436).
    #[test]
    fn a_gems_refusal_is_reported_under_one_patch() {
        const CODE: &str = "platform_gem_unsupported";
        const GEM_SKIP: &str = crate::vendor::gem::GEM_VERSION_NOT_LOCKED;
        assert!(refusal_is_benign(GEM_SKIP));
        let sorted = |refusals: &VendorRefusals| {
            let refused = refusals
                .iter()
                .map(|(purl, refusal)| (purl.as_str(), refusal.code, refusal.detail.as_str()));
            let mut repeats: Vec<String> = repeated_gem_refusals(refused).into_iter().collect();
            repeats.sort();
            repeats
        };
        // The ruby gem's patch sorts after the platform gems' and reports.
        let refusals = refusals_of(&[
            ("pkg:gem/nokogiri@1.19.7?platform=arm64-darwin", CODE, "why"),
            ("pkg:gem/nokogiri@1.19.7?platform=ruby", CODE, "why"),
            ("pkg:gem/nokogiri@1.19.7?platform=x86_64-linux", CODE, "why"),
        ]);
        assert_eq!(
            sorted(&refusals),
            [
                "pkg:gem/nokogiri@1.19.7?platform=arm64-darwin",
                "pkg:gem/nokogiri@1.19.7?platform=x86_64-linux"
            ]
        );
        // No patch of the ruby gem: the first platform's patch reports.
        let refusals = refusals_of(&[
            ("pkg:gem/ffi@1.17.2?platform=arm64-darwin", CODE, "why"),
            ("pkg:gem/ffi@1.17.2?platform=x86_64-linux", CODE, "why"),
        ]);
        assert_eq!(
            sorted(&refusals),
            ["pkg:gem/ffi@1.17.2?platform=x86_64-linux"]
        );
        // Another gem, another version, another reason and another
        // ecosystem each keep their own report.
        let refusals = refusals_of(&[
            ("pkg:gem/ffi@1.17.2?platform=arm64-darwin", CODE, "why"),
            ("pkg:gem/ffi@1.17.3?platform=arm64-darwin", CODE, "why"),
            ("pkg:gem/ffi@1.17.2?platform=x86_64-linux", CODE, "other"),
            ("pkg:gem/ffi@1.17.2", "another_code", "why"),
            ("pkg:gem/rack@3.2.9", CODE, "why"),
            ("pkg:pypi/six@1.16.0?artifact_id=a", CODE, "why"),
            ("pkg:pypi/six@1.16.0?artifact_id=b", CODE, "why"),
            // An expected skip is not folded.
            ("pkg:gem/rake@13.2.1?platform=java", GEM_SKIP, "why"),
            ("pkg:gem/rake@13.2.1?platform=ruby", GEM_SKIP, "why"),
        ]);
        assert!(sorted(&refusals).is_empty());
        // One purl listed twice is reported, not dropped with its repeat.
        let twice = [
            ("pkg:gem/rack@3.2.9", CODE, "why"),
            ("pkg:gem/rack@3.2.9", CODE, "why"),
        ];
        assert!(repeated_gem_refusals(twice.into_iter()).is_empty());
    }

    /// #2269: a native gem that already holds the patch in hosted or
    /// agent mode is an expected skip; the refusal of one that does not
    /// is still a failure.
    #[test]
    fn a_gem_patched_in_another_mode_is_a_skip_and_its_refusal_is_not() {
        assert!(refusal_is_benign(
            crate::vendor::gem::GEM_PATCHED_IN_OTHER_MODE
        ));
        assert!(!refusal_is_benign(
            crate::vendor::gem::NATIVE_EXTENSIONS_UNSUPPORTED
        ));
        let detail = crate::vendor::gem::patched_in_other_mode_detail(
            crate::vendor::gem::NATIVE_EXTENSIONS_UNSUPPORTED,
            "json",
            "hosted",
            "u-1",
        );
        assert!(
            detail.contains("json builds a native extension")
                && detail.contains("patched in hosted mode (patch u-1)"),
            "{detail}"
        );
        // #2395: the same skip for a gem refused for its declaration.
        assert!(crate::vendor::gem::refusal_names_another_mode(
            crate::vendor::gem::GEMFILE_DECLARATION_NOT_EDITABLE
        ));
        assert!(!crate::vendor::gem::refusal_names_another_mode(
            crate::vendor::gem::GEM_VERSION_NOT_LOCKED
        ));
        let detail = crate::vendor::gem::patched_in_other_mode_detail(
            crate::vendor::gem::GEMFILE_DECLARATION_NOT_EDITABLE,
            "rake",
            "hosted",
            "u-1",
        );
        assert!(
            detail.contains("cannot edit the Gemfile declaration of rake")
                && detail.contains("patched in hosted mode (patch u-1)"),
            "{detail}"
        );
    }
    use crate::vendor::load_state;

    const UUID: &str = "22222222-2222-4222-8222-222222222222";
    const OTHER_UUID: &str = "33333333-3333-4333-8333-333333333333";

    fn nothing_installed(_: Vec<String>) -> BoxFuture<'static, HashSet<String>> {
        Box::pin(async { HashSet::new() })
    }

    async fn run_scoped(
        root: &Path,
        pairs: &[(&str, &str)],
        ledger: LedgerLoad<'_>,
        pins: &[HostedPin],
        installed: &InstalledLookup<'_>,
    ) -> VendorRefusals {
        vendor_refusals(
            root,
            pairs,
            ledger,
            &RefusalScope {
                hosted_pins: pins,
                installed,
            },
        )
        .await
    }

    async fn run(root: &Path, pairs: &[(&str, &str)], ledger: LedgerLoad<'_>) -> VendorRefusals {
        run_scoped(root, pairs, ledger, &[], &nothing_installed).await
    }

    /// The refusals over the ledger as it reads on disk now.
    async fn run_on_disk(root: &Path, pairs: &[(&str, &str)]) -> VendorRefusals {
        let state = load_state(root).await;
        run(root, pairs, state.as_ref().map(|s| &s.entries)).await
    }

    fn entry(json: serde_json::Value) -> VendorEntry {
        serde_json::from_value(json).unwrap()
    }

    /// #2974: a yarn 1 workspace member that keeps a classic `yarn.lock`
    /// yarn never reads is refused before any download, preview or hosted
    /// takeover, with the engine's own code and detail, for every npm
    /// candidate and no other.
    #[tokio::test]
    async fn npm_candidates_in_a_yarn_classic_member_with_its_own_lock_are_refused() {
        const CLASSIC: &str = "# yarn lockfile v1\n\n\nleft-pad@^1.3.0:\n  version \"1.3.0\"\n";
        let tmp = tempfile::tempdir().unwrap();
        let member = tmp.path().join("packages/a");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::write(member.join("yarn.lock"), CLASSIC).unwrap();
        let npm = "pkg:npm/left-pad@1.3.0";
        let pairs = [(npm, UUID), ("pkg:pypi/x@1.0.0", UUID)];
        let empty = HashMap::new();
        let got = run(&member, &pairs, Ok(&empty)).await;
        assert_eq!(got.keys().collect::<Vec<_>>(), [npm]);
        assert_eq!(got[npm].code, "vendor_lockfile_missing");
        assert!(
            got[npm].detail.contains("yarn 1 installs it")
                && got[npm].detail.ends_with("(the workspace root)"),
            "{}",
            got[npm].detail
        );
        // The root itself is vendored from.
        let got = run(tmp.path(), &pairs, Ok(&empty)).await;
        assert!(!got.contains_key(npm), "{got:?}");
    }

    /// A Composer project in a Bazel workspace: every Composer candidate
    /// is refused with the one answer of the project, and no candidate of
    /// another ecosystem is. Without the workspace file nothing is. The
    /// switch is read from the environment, so the test holds it unset.
    #[tokio::test]
    #[serial_test::serial]
    async fn composer_candidates_in_a_bazel_workspace_are_refused() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let tmp = tempfile::tempdir().unwrap();
        let (one, other) = ("pkg:composer/a/b@1.0.0", "pkg:composer/c/d@2.0.0");
        let pairs = [(one, UUID), (other, OTHER_UUID), ("pkg:pypi/x@1.0.0", UUID)];
        let empty = HashMap::new();
        assert!(run(tmp.path(), &pairs, Ok(&empty)).await.is_empty());
        std::fs::write(tmp.path().join("MODULE.bazel"), "").unwrap();
        let got = run(tmp.path(), &pairs, Ok(&empty)).await;
        assert_eq!(got.keys().collect::<Vec<_>>(), [one, other]);
        assert_eq!(got[one].code, "vendor_composer_bazel_workspace");
        assert_eq!(got[one], got[other]);
        assert!(!refusal_is_benign(got[one].code));
    }

    /// A NuGet package of a project whose lock a rules_csharp hub reads,
    /// in a checkout that names no Bazel release: refused with NuGet's own
    /// code, beside no candidate of another ecosystem. Where no tag reads
    /// the lock nothing is.
    #[tokio::test]
    #[serial_test::serial]
    async fn nuget_candidates_of_a_hub_without_its_block_are_refused() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let tmp = tempfile::tempdir().unwrap();
        let (one, other) = ("pkg:nuget/Lib@1.0.0", "pkg:cargo/lib@1.0.0");
        let pairs = [(one, UUID), (other, OTHER_UUID)];
        let empty = HashMap::new();
        std::fs::write(tmp.path().join("packages.lock.json"), "{}").unwrap();
        let module = crate::bazel::nuget::tests::checkout(tmp.path());
        std::fs::remove_file(tmp.path().join(".bazelversion")).unwrap();
        let got = run(tmp.path(), &pairs, Ok(&empty)).await;
        assert_eq!(got[one].code, "vendor_nuget_bazel_workspace");
        assert!(!refusal_is_benign(got[one].code));
        // The crate keeps its own backend's answer for a directory with no
        // Cargo project, never NuGet's.
        assert_eq!(got.keys().collect::<Vec<_>>(), [other, one]);
        assert_eq!(got[other].code, "cargo_manifest_unreadable");
        let elsewhere = module.replace("//:packages", "//api:packages");
        std::fs::write(tmp.path().join("MODULE.bazel"), elsewhere).unwrap();
        let got = run(tmp.path(), &pairs, Ok(&empty)).await;
        assert_eq!(got.keys().collect::<Vec<_>>(), [other]);
    }

    /// A project whose requirements a hub of its Bazel workspace reads:
    /// every PyPI candidate is refused with the one answer of the project,
    /// and no candidate of an ecosystem whose hub the workspace does not
    /// call. The switch is read from the environment, so the test holds it
    /// unset.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_candidates_of_a_lock_that_a_bazel_hub_reads_are_refused() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let tmp = tempfile::tempdir().unwrap();
        let (one, other) = ("pkg:pypi/a@1.0.0", "pkg:pypi/b@2.0.0");
        let pairs = [(one, UUID), (other, OTHER_UUID), ("pkg:gem/x@1.0.0", UUID)];
        let empty = HashMap::new();
        let module = "pip = use_extension(\"@rules_python//python/extensions:pip.bzl\", \"pip\")\n\
                      pip.parse(requirements_lock = \"//:requirements.txt\")\n";
        std::fs::write(tmp.path().join("MODULE.bazel"), module).unwrap();
        // The file a run for either package would write.
        std::fs::write(tmp.path().join("requirements.txt"), "").unwrap();
        let got = run(tmp.path(), &pairs, Ok(&empty)).await;
        assert_eq!(got.keys().collect::<Vec<_>>(), [one, other]);
        assert_eq!(got[one].code, "vendor_pypi_bazel_hub");
        assert_eq!(got[one], got[other]);
        assert!(!refusal_is_benign(got[one].code));
        // The same answer is the eject's, and a hub that reads another
        // file refuses nothing.
        let asked = bazel_workspace_refusals(tmp.path(), &pairs).await;
        let asked: Vec<_> = asked.iter().map(|(purl, code, _)| (*purl, *code)).collect();
        assert_eq!(asked, [(one, got[one].code), (other, got[one].code)]);
        let elsewhere = module.replace("//:requirements.txt", "//:requirements_lock.txt");
        std::fs::write(tmp.path().join("MODULE.bazel"), elsewhere).unwrap();
        assert!(run(tmp.path(), &pairs, Ok(&empty)).await.is_empty());
    }

    mod gem {
        use super::*;

        const LOCKED: &str = "pkg:gem/rack@2.2.8";
        const UNLOCKED: &str = "pkg:gem/rake@13.0.6";

        fn project() -> tempfile::TempDir {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(
                tmp.path().join("Gemfile"),
                "source \"https://rubygems.org\"\n\ngem \"rack\", \"2.2.8\"\n",
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("Gemfile.lock"),
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 2.2.8)\n\nBUNDLED WITH\n   2.6.9\n",
            )
            .unwrap();
            tmp
        }

        /// #2075: a gem version the lock doesn't resolve (one the gem
        /// home holds for Ruby or another project, or one that is not
        /// installed at all) is refused before any download; the gem the
        /// project locks is left to the engine.
        #[tokio::test]
        async fn version_the_lock_does_not_resolve_is_refused() {
            let tmp = project();
            let pairs = [(LOCKED, UUID), (UNLOCKED, OTHER_UUID)];
            let state = HashMap::new();
            let got = run(tmp.path(), &pairs, Ok(&state)).await;
            assert_eq!(got.keys().collect::<Vec<_>>(), [UNLOCKED]);
            assert_eq!(got[UNLOCKED].code, "vendor_gem_version_not_locked");
            assert!(
                got[UNLOCKED]
                    .detail
                    .contains("does not resolve rake 13.0.6"),
                "{}",
                got[UNLOCKED].detail
            );
        }
    }

    mod bun {
        use super::*;

        const PURL: &str = "pkg:npm/covgap-bun@1.0.0";
        const PYPI: &str = "pkg:pypi/only@1.0.0";

        /// A real bun 1.3.14 lockfileVersion-1 workspace lock (matrix capture
        /// grammar) resolving `covgap-bun@1.0.0` from the registry.
        const BUN_V1_WORKSPACE_LOCK: &str = r#"{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "unit-fixture",
      "dependencies": {
        "consumer": "workspace:*",
      },
    },
    "packages/consumer": {
      "name": "consumer",
      "version": "1.0.0",
      "dependencies": {
        "covgap-bun": "1.0.0",
      },
    },
  },
  "packages": {
    "consumer": ["consumer@workspace:packages/consumer"],

    "covgap-bun": ["covgap-bun@1.0.0", "", {}, "sha512-AAAA=="],
  }
}
"#;

        fn seed_vendor_entry(root: &Path, uuid: &str) {
            let vendor = root.join(".socket/vendor");
            std::fs::create_dir_all(&vendor).unwrap();
            std::fs::write(
                vendor.join("state.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "version": 1,
                    "entries": { PURL: {
                        "ecosystem": "npm",
                        "basePurl": PURL,
                        "uuid": uuid,
                        "artifact": {
                            "path": format!(".socket/vendor/npm/{uuid}/covgap-bun-1.0.0.tgz"),
                        },
                        "wiring": [],
                        "flavor": "bun",
                    }}
                }))
                .unwrap(),
            )
            .unwrap();
        }

        /// The lock as it reads once `covgap-bun` is vendored at `uuid`.
        fn vendored_lock(uuid: &str) -> String {
            BUN_V1_WORKSPACE_LOCK.replace(
                r#"["covgap-bun@1.0.0", "", {}, "sha512-AAAA=="]"#,
                &format!(
                    r#"["covgap-bun@.socket/vendor/npm/{uuid}/covgap-bun-1.0.0.tgz", {{}}, "sha512-OURS=="]"#
                ),
            )
        }

        /// Nothing selected is npm: the Bun lock is never judged. A ledger
        /// alone never exempts; an unreadable ledger exempts nothing (fail
        /// closed) AND is reported as the real problem
        /// (`vendor_state_unreadable`), never as a Bun lock remedy.
        #[tokio::test]
        async fn scope_and_corrupt_ledger() {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("bun.lockb"), b"\x00binary").unwrap();
            let pypi = [(
                "pkg:pypi/only@1.0.0",
                "11111111-1111-4111-8111-111111111111",
            )];
            assert!(run_on_disk(tmp.path(), &pypi).await.is_empty());

            let npm = [(PURL, UUID), (PYPI, UUID)];
            let refusals = run_on_disk(tmp.path(), &npm).await;
            assert_eq!(refusals[PURL].code, "vendor_bun_lockb_invalid");
            assert!(!refusals.contains_key(PYPI));

            // A ledger at this UUID cannot make a malformed binary lock vendorable.
            seed_vendor_entry(tmp.path(), UUID);
            let refusals = run_on_disk(tmp.path(), &npm).await;
            assert_eq!(refusals[PURL].code, "vendor_bun_lockb_invalid");

            // …but a corrupt ledger exempts nothing and names itself.
            std::fs::write(tmp.path().join(".socket/vendor/state.json"), b"{ not json").unwrap();
            let refusals = run_on_disk(tmp.path(), &npm).await;
            let refusal = &refusals[PURL];
            assert_eq!(
                refusal.code, "vendor_state_unreadable",
                "{}",
                refusal.detail
            );
            assert!(refusal.detail.contains("state.json"), "{}", refusal.detail);
            let err = std::io::Error::other("corrupt state.json: synthetic");
            let refusals = run(tmp.path(), &npm, Err(&err)).await;
            assert_eq!(refusals[PURL].code, "vendor_state_unreadable");
            assert_eq!(refusals[PURL].detail, "corrupt state.json: synthetic");
        }

        /// vlt wins the router: a Bun lock beside `vlt-lock.json`, readable
        /// or not, is never judged by Bun's refusal.
        #[tokio::test]
        async fn a_vlt_lock_takes_the_project_out_of_bun_scope() {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("bun.lockb"), b"\x00binary").unwrap();
            let npm = [(PURL, UUID)];
            assert_eq!(
                run_on_disk(tmp.path(), &npm).await[PURL].code,
                "vendor_bun_lockb_invalid"
            );
            for vlt in ["{\n  \"lockfileVersion\": 1\n}\n", "\u{feff}{}"] {
                std::fs::write(tmp.path().join("vlt-lock.json"), vlt).unwrap();
                let refusals = run_on_disk(tmp.path(), &npm).await;
                assert!(
                    refusals
                        .get(PURL)
                        .is_none_or(|r| !r.code.starts_with("vendor_bun_")),
                    "{vlt:?}: {refusals:?}"
                );
            }
        }

        /// The lock-derived exemption: on a pre-v2 workspace lock whose every
        /// instance of the purl is already ours, a SUPERSEDING uuid (ledger at
        /// the old uuid) and a WIPED ledger are both exempt — the engine
        /// re-vendors / stays in sync — while a fresh registry instance is
        /// refused whatever the ledger says about other purls.
        #[tokio::test]
        async fn lock_derived_exemption_matches_the_engine_gate() {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("bun.lock"), BUN_V1_WORKSPACE_LOCK).unwrap();
            let fresh = [(PURL, UUID)];
            let refusals = run_on_disk(tmp.path(), &fresh).await;
            assert_eq!(refusals[PURL].code, "vendor_bun_workspace_unsupported");

            // A preserved ledger does not make registry wiring exempt.
            seed_vendor_entry(tmp.path(), UUID);
            assert!(run_on_disk(tmp.path(), &fresh).await.contains_key(PURL));

            // Live vendored tuples remain exempt.
            std::fs::write(tmp.path().join("bun.lock"), vendored_lock(UUID)).unwrap();
            assert!(
                run_on_disk(tmp.path(), &fresh).await.is_empty(),
                "in-sync re-run is exempt"
            );

            // Superseding uuid: the ledger disagrees, the lock says ours → exempt.
            assert!(
                run_on_disk(tmp.path(), &[(PURL, OTHER_UUID)])
                    .await
                    .is_empty(),
                "a patch update on an already-vendored purl must not be refused"
            );

            // Wiped ledger: no entry at all, the lock alone exempts.
            std::fs::remove_file(tmp.path().join(".socket/vendor/state.json")).unwrap();
            assert!(
                run_on_disk(tmp.path(), &fresh).await.is_empty(),
                "a lost ledger must not turn an in-sync project into a refusal"
            );

            // A different, still-registry purl in the same lock stays refused
            // and a non-npm purl is never in scope.
            let others = [
                (PURL, OTHER_UUID),
                ("pkg:npm/other@2.0.0", OTHER_UUID),
                ("pkg:pypi/x@1.0.0", OTHER_UUID),
            ];
            let refusals = run_on_disk(tmp.path(), &others).await;
            assert!(!refusals.contains_key(PURL));
            assert_eq!(
                refusals["pkg:npm/other@2.0.0"].code,
                "vendor_bun_workspace_unsupported"
            );
            assert!(!refusals.contains_key("pkg:pypi/x@1.0.0"));
        }
    }

    mod vlt {
        use super::*;

        const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        const PYPI: &str = "pkg:pypi/x@1.0.0";
        const PKG: &str = r#"{"dependencies":{"left-pad":"1.3.0"}}"#;

        fn lock(nodes: &[&str], edges: &[&str]) -> String {
            let block = |entries: &[&str]| {
                let lines: Vec<String> = entries
                    .iter()
                    .enumerate()
                    .map(|(i, e)| {
                        format!("    {e}{}", if i + 1 < entries.len() { "," } else { "" })
                    })
                    .collect();
                format!("{{\n{}\n  }}", lines.join("\n"))
            };
            format!(
                "{{\n  \"lockfileVersion\": 1,\n  \"options\": {{}},\n  \"nodes\": {},\n  \"edges\": {}\n}}\n",
                block(nodes),
                block(edges)
            )
        }

        fn direct_lock() -> String {
            lock(
                &[r#""~npm~left-pad@1.3.0": [0,"left-pad","sha512-REG=="]"#],
                &[r#""file~_d left-pad": "prod 1.3.0 ~npm~left-pad@1.3.0""#],
            )
        }

        fn project(lock: &str, pkg: &str) -> tempfile::TempDir {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("vlt-lock.json"), lock).unwrap();
            std::fs::write(tmp.path().join("package.json"), pkg).unwrap();
            tmp
        }

        fn flavored(flavor: Option<&str>) -> VendorEntry {
            entry(serde_json::json!({
                "ecosystem": "npm",
                "basePurl": PURL,
                "uuid": UUID,
                "artifact": { "path": format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz") },
                "wiring": [],
                "flavor": flavor,
            }))
        }

        async fn judge(root: &Path, ledger: LedgerLoad<'_>) -> VendorRefusals {
            run(root, &[(PURL, UUID), (PYPI, UUID)], ledger).await
        }

        #[tokio::test]
        async fn a_direct_dependency_passes_and_other_projects_are_never_judged() {
            let empty = HashMap::new();
            let tmp = project(&direct_lock(), PKG);
            assert!(judge(tmp.path(), Ok(&empty)).await.is_empty());

            let pnp = project("not json", PKG);
            std::fs::write(pnp.path().join(".pnp.cjs"), "").unwrap();
            assert!(
                judge(pnp.path(), Ok(&empty)).await.is_empty(),
                "the PnP refusal is not vlt's"
            );
        }

        #[tokio::test]
        async fn every_lock_decidable_refusal_is_reported_per_npm_purl() {
            let empty = HashMap::new();
            let cases = [
                (
                    "\u{feff}{}".to_string(),
                    PKG,
                    "vendor_lockfile_version_unsupported",
                ),
                (
                    direct_lock().replace("\"lockfileVersion\": 1", "\"lockfileVersion\": 2"),
                    PKG,
                    "vendor_lockfile_version_unsupported",
                ),
                (
                    direct_lock().replace("    \"~npm", "  \"~npm"),
                    PKG,
                    "vendor_lockfile_version_unsupported",
                ),
                (
                    direct_lock(),
                    r#"{"dependencies":{"left-pad":"^1.3.0"}}"#,
                    "vendor_vlt_lock_out_of_sync",
                ),
                (
                    direct_lock(),
                    r#"{"dependencies":{"left-pad":"1.3.0"},"devDependencies":{"left-pad":"1.3.0"}}"#,
                    "vendor_lock_entry_unsupported",
                ),
                (
                    lock(
                        &[
                            r#""~npm~has@1.0.0": [0,"has","sha512-H=="]"#,
                            r#""~npm~left-pad@1.3.0": [0,"left-pad","sha512-REG=="]"#,
                        ],
                        &[
                            r#""file~_d has": "prod 1.0.0 ~npm~has@1.0.0""#,
                            r#""~npm~has@1.0.0 left-pad": "prod 1.3.0 ~npm~left-pad@1.3.0""#,
                        ],
                    ),
                    r#"{"dependencies":{"has":"1.0.0"}}"#,
                    "vendor_vlt_transitive_unsupported",
                ),
            ];
            for (lock, pkg, code) in cases {
                let tmp = project(&lock, pkg);
                let refusals = judge(tmp.path(), Ok(&empty)).await;
                assert_eq!(refusals.len(), 1, "{code}: {refusals:?}");
                assert_eq!(refusals[PURL].code, code, "{}", refusals[PURL].detail);
            }
        }

        #[tokio::test]
        async fn the_ledger_decides_before_the_lock() {
            let tmp = project(&direct_lock(), PKG);
            let err = std::io::Error::other("corrupt state.json: synthetic");
            let refusals = judge(tmp.path(), Err(&err)).await;
            assert_eq!(refusals[PURL].code, "vendor_state_unreadable");
            assert_eq!(refusals[PURL].detail, "corrupt state.json: synthetic");

            let pnpm = HashMap::from([(PURL.to_string(), flavored(Some("pnpm")))]);
            let refusals = judge(tmp.path(), Ok(&pnpm)).await;
            assert_eq!(refusals[PURL].code, "vendor_flavor_changed");
            assert!(refusals[PURL].detail.contains("`pnpm`"), "{refusals:?}");

            let vlt = HashMap::from([(PURL.to_string(), flavored(Some("vlt")))]);
            assert!(judge(tmp.path(), Ok(&vlt)).await.is_empty());
        }

        #[tokio::test]
        async fn the_installed_store_copy_is_checked() {
            let tmp = project(&direct_lock(), PKG);
            let store = tmp
                .path()
                .join("node_modules/.vlt/~npm~left-pad@1.3.0/node_modules/left-pad");
            std::fs::create_dir_all(&store).unwrap();
            let empty = HashMap::new();
            for (pkg, code) in [
                (
                    r#"{"name":"left-pad","bundleDependencies":["x"]}"#,
                    "vendor_bundled_deps_unsupported",
                ),
                (
                    r#"{"name":"left-pad","devDependencies":{},"devDependencies":{}}"#,
                    "vendor_lock_entry_unsupported",
                ),
            ] {
                std::fs::write(store.join("package.json"), pkg).unwrap();
                let refusals = judge(tmp.path(), Ok(&empty)).await;
                assert_eq!(refusals[PURL].code, code, "{refusals:?}");
            }
        }

        #[tokio::test]
        async fn a_root_socket_ignore_refuses_before_any_write() {
            let Some(git) = crate::utils::process::resolve_tool("git") else {
                eprintln!("git not found; skipping");
                return;
            };
            let tmp = project(&direct_lock(), PKG);
            let status = std::process::Command::new(git)
                .args(["init", "-q"])
                .current_dir(tmp.path())
                .status()
                .unwrap();
            assert!(status.success());
            let empty = HashMap::new();
            std::fs::write(tmp.path().join(".gitignore"), "dist/\nnode_modules\n").unwrap();
            assert!(judge(tmp.path(), Ok(&empty)).await.is_empty());
            std::fs::write(tmp.path().join(".gitignore"), ".socket/\n").unwrap();
            let refusals = judge(tmp.path(), Ok(&empty)).await;
            assert_eq!(refusals[PURL].code, "vendor_artifact_gitignored");
            assert!(
                refusals[PURL].detail.contains(".gitignore:1:.socket/"),
                "{refusals:?}"
            );
            assert!(!tmp.path().join(".socket").exists());
        }
    }

    mod package_lock {
        use super::*;

        const LEFT_PAD: &str = "pkg:npm/left-pad@1.3.0";
        const IS_NUMBER: &str = "pkg:npm/is-number@7.0.0";
        const CRATE: &str = "pkg:cargo/serde@1.0.0";
        const URL: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        const GIT: &str = "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba";

        fn write(path: &Path, text: &str) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        /// A v3 package-lock project with a registry is-number and left-pad
        /// installed from `left_pad` (a URL with an integrity, or a git
        /// spec without one): the backend refuses left-pad on the lock text
        /// alone (`vendor_lock_entry_not_rewritable`, #1976).
        fn project(root: &Path, spec: &str, left_pad: serde_json::Value) {
            let manifest = serde_json::json!({
                "name": "app", "version": "1.0.0",
                "dependencies": { "is-number": "7.0.0", "left-pad": spec },
            });
            let lock = serde_json::json!({
                "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
                "packages": {
                    "": manifest,
                    "node_modules/is-number": {
                        "version": "7.0.0",
                        "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
                        "integrity": "sha512-AAAA=="
                    },
                    "node_modules/left-pad": left_pad,
                },
            });
            write(&root.join("package.json"), &manifest.to_string());
            write(&root.join("package-lock.json"), &lock.to_string());
        }

        fn url_project(root: &Path) {
            project(
                root,
                URL,
                serde_json::json!({ "version": "1.3.0", "resolved": URL, "integrity": "sha512-orig==" }),
            );
        }

        /// A v1 lock refuses every npm purl of the project, whatever the
        /// entry, and leaves other ecosystems to their own checks.
        #[tokio::test]
        async fn a_v1_lock_refuses_every_npm_purl() {
            let tmp = tempfile::tempdir().unwrap();
            write(
                &tmp.path().join("package.json"),
                r#"{"name":"app","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}"#,
            );
            write(
                &tmp.path().join("package-lock.json"),
                r#"{"name":"app","version":"1.0.0","lockfileVersion":1,"dependencies":{}}"#,
            );
            let empty = HashMap::new();
            let refusals = run(
                tmp.path(),
                &[(LEFT_PAD, UUID), (IS_NUMBER, UUID), (CRATE, UUID)],
                Ok(&empty),
            )
            .await;
            assert_eq!(
                refusals[LEFT_PAD].code,
                "vendor_lockfile_version_unsupported"
            );
            assert_eq!(
                refusals[IS_NUMBER].code,
                "vendor_lockfile_version_unsupported"
            );
            // The crate is not npm's to refuse: it keeps its own backend's
            // answer for a directory with no Cargo project.
            assert_eq!(
                refusals[CRATE].code, "cargo_manifest_unreadable",
                "{refusals:?}"
            );
        }

        #[tokio::test]
        async fn a_lock_text_refusal_is_scoped_like_the_vendor_loop() {
            let tmp = tempfile::tempdir().unwrap();
            url_project(tmp.path());
            let empty = HashMap::new();
            let pairs = [(LEFT_PAD, UUID), (IS_NUMBER, UUID)];
            let refusals = run(tmp.path(), &pairs, Ok(&empty)).await;
            assert_eq!(
                refusals[LEFT_PAD].code, "vendor_lock_entry_not_rewritable",
                "{refusals:?}"
            );
            assert!(!refusals.contains_key(IS_NUMBER), "{refusals:?}");

            // A hosted pin makes it a takeover: the restore rewrites the text
            // the gate reads, so the gate is left to the vendor loop.
            let pin = HostedPin {
                purl: LEFT_PAD.to_string(),
                uuid: OTHER_UUID.to_string(),
                files: vec!["package-lock.json".to_string()],
            };
            let refusals = run_scoped(
                tmp.path(),
                &pairs,
                Ok(&empty),
                std::slice::from_ref(&pin),
                &nothing_installed,
            )
            .await;
            assert!(refusals.is_empty(), "{refusals:?}");

            // A detached ledger entry at this uuid is the idempotency skip.
            let ledger = HashMap::from([(
                LEFT_PAD.to_string(),
                entry(serde_json::json!({
                    "ecosystem": "npm",
                    "basePurl": LEFT_PAD,
                    "uuid": UUID,
                    "artifact": { "path": format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz") },
                    "wiring": [],
                    "detached": true,
                })),
            )]);
            assert!(run(tmp.path(), &pairs, Ok(&ledger)).await.is_empty());
        }

        /// A refused package with no verifiable registry source reaches its
        /// backend only when it is installed.
        #[tokio::test]
        async fn an_unverifiable_refusal_needs_an_installed_copy() {
            let tmp = tempfile::tempdir().unwrap();
            project(
                tmp.path(),
                "github:stevemao/left-pad#v1.3.0",
                serde_json::json!({ "version": "1.3.0", "resolved": GIT }),
            );
            let empty = HashMap::new();
            let pairs = [(LEFT_PAD, UUID)];
            assert!(run(tmp.path(), &pairs, Ok(&empty)).await.is_empty());
            let left_pad_installed = |purls: Vec<String>| -> BoxFuture<'static, HashSet<String>> {
                Box::pin(async move { purls.into_iter().filter(|p| p == LEFT_PAD).collect() })
            };
            let refusals =
                run_scoped(tmp.path(), &pairs, Ok(&empty), &[], &left_pad_installed).await;
            assert_eq!(
                refusals[LEFT_PAD].code, "vendor_lock_entry_not_rewritable",
                "{refusals:?}"
            );
        }
    }

    mod pnpm_takeover {
        use super::*;

        const PURL: &str = "pkg:npm/left-pad@1.3.0";
        const PIN_UUID: &str = "11111111-2222-4333-8444-555555555555";
        /// A hosted pin: the entry's tarball is the patch server's.
        const HOSTED_V9: &str = "lockfileVersion: '9.0'\n\n\
            importers:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\n\
            packages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-x==, tarball: https://patch.socket.dev/patch/npm/left-pad/1.3.0/a/11111111-2222-4333-8444-555555555555/left-pad-1.3.0.tgz}\n\n\
            snapshots:\n\n  left-pad@1.3.0: {}\n";

        /// A hosted pnpm pin's takeover meets the pnpm lock-text gates
        /// (#853); a ledger entry already at the selected uuid is in sync.
        /// The lock mixes CRLF and LF endings, which the pnpm rewriter
        /// cannot write back byte-faithfully (a pure CRLF lock is wired).
        #[tokio::test]
        async fn a_hosted_pin_meets_the_pnpm_gates_before_its_takeover() {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(
                tmp.path().join("package.json"),
                r#"{"name":"c","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}"#,
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("pnpm-lock.yaml"),
                HOSTED_V9.replacen('\n', "\r\n", 1),
            )
            .unwrap();
            let pin = HostedPin {
                purl: PURL.to_string(),
                uuid: PIN_UUID.to_string(),
                files: vec!["pnpm-lock.yaml".to_string()],
            };
            let pins = std::slice::from_ref(&pin);
            let empty = HashMap::new();
            let pairs = [(PURL, UUID)];
            let refusals =
                run_scoped(tmp.path(), &pairs, Ok(&empty), pins, &nothing_installed).await;
            assert_eq!(
                refusals[PURL].code, "vendor_lockfile_crlf_unsupported",
                "{refusals:?}"
            );

            let ledger = HashMap::from([(
                PURL.to_string(),
                entry(serde_json::json!({
                    "ecosystem": "npm",
                    "basePurl": PURL,
                    "uuid": UUID,
                    "artifact": { "path": format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz") },
                    "wiring": [],
                })),
            )]);
            assert!(
                run_scoped(tmp.path(), &pairs, Ok(&ledger), pins, &nothing_installed)
                    .await
                    .is_empty()
            );
        }
    }
}
