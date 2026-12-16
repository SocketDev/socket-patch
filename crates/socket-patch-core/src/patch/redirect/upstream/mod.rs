//! Hosted → upstream restore: the v5 unwind of a hosted redirect.
//!
//! v5 hosted mode keeps no ledger (`scan`/`get --mode hosted` write only
//! lockfile edits), so an unwind cannot replay recorded fragments. Instead,
//! for every hosted pin the lockfiles carry (`vex::discover`'s hosted refs:
//! purl + patch uuid + the files wiring it), this module rewrites the lock
//! entry back to the DEFAULT UPSTREAM registry entry for `name@version`,
//! re-resolving whatever the entry pins (tarball URL, integrity, checksum)
//! from the public registry: the npm registry's version document, the
//! crates.io sparse index, the Go module proxy, and so on.
//!
//! Where that is impossible — a format whose entry carries fields only the
//! package manager can compute, an offline run, a registry that does not
//! answer, a binary `bun.lockb` outside a vendor takeover
//! ([`RestoreOptions::bun_lockb`]) — the pin is REFUSED with a message naming
//! the remedy (`git checkout -- <lockfile>`). A refusal is all-or-nothing
//! per pin: a pin refused in one of its files is restored in none of them,
//! so no pin is ever left half hosted.
//!
//! Nothing reaches disk until every pin resolved (the staged view below),
//! and the flush that follows is all or nothing: every file is checked
//! before the first is written, and a write that fails part-way puts the
//! earlier ones back ([`RestoreOutcome::flush_error`]). A dry run resolves
//! everything exactly like a wet run — network lookups and the flush's
//! checks included — and skips only the writes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::vex::discover::{Discovery, PatchedRef, WiringMode};

mod bazel_maven;
mod bun_lockb;
pub(super) mod cargo;
mod client;
mod composer;
mod gem;
mod golang;
mod gradle;
pub(crate) mod maven;
pub(crate) mod npm;
mod nuget;
mod pypi;
mod pypi_locks;
mod sbt;
mod uv;
mod vlt;

#[cfg(test)]
pub(crate) use client::secure_gem_registry;
pub(crate) use client::UpstreamClient;
pub(crate) use client::{
    compact_index_checksum, is_rubygems_remote, rubygems_base, rubygems_secure_base,
};
pub(crate) use uv::{
    declared_lock_specifier, lock_cutoff, pylock_no_binary, requirements_no_binary,
    respell_lock_specifier, root_uv_settings, LockRequirementArray, UvRestoreSpec,
    UV_REQUIREMENT_CHANGED,
};

use super::staged::{flush, preflight, read_rel, Pending, Staged, StagedBytes};

/// One hosted pin to restore: a `(purl, patch uuid)` pair and the
/// root-relative files lockfile discovery found it wired in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPin {
    /// Canonical base purl (no qualifiers), as discovery spells it.
    pub purl: String,
    /// The hosted patch uuid.
    pub uuid: String,
    /// Root-relative files that wire this pin, sorted and deduplicated.
    pub files: Vec<String>,
}

impl HostedPin {
    /// Group a discovery's HOSTED refs into pins, one per `(purl, uuid)`.
    pub fn from_refs<'a>(refs: impl IntoIterator<Item = &'a PatchedRef>) -> Vec<HostedPin> {
        let mut grouped: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for r in refs {
            if r.mode != WiringMode::Hosted {
                continue;
            }
            grouped
                .entry((r.purl.clone(), r.uuid.clone()))
                .or_default()
                .insert(r.source_file.to_string_lossy().replace('\\', "/"));
        }
        grouped
            .into_iter()
            .map(|((purl, uuid), files)| HostedPin {
                purl,
                uuid,
                files: files.into_iter().collect(),
            })
            .collect()
    }

    /// Every hosted pin a discovery holds: its refs, plus the refs it
    /// withholds from attestation only because an unreachable unpatched
    /// copy installs beside them ([`Discovery::shadowed`], #828) — that
    /// wiring is still one package version's pin, so it is restorable.
    pub fn all(discovery: &Discovery) -> Vec<HostedPin> {
        Self::from_refs(discovery.refs.iter().chain(&discovery.shadowed))
    }

    /// Every hosted pin the project RECORDS: [`HostedPin::all`] plus the
    /// pins discovery withheld because another copy of the same version
    /// that a re-run can rewire still resolves elsewhere
    /// ([`Discovery::rewirable`]: an `npm:` alias added after the pin, an
    /// unpinned twin lock). Such a pin attests nothing and the management
    /// commands do not act on it, but it is still the project's patch for
    /// that package, so the rollout's recorded view reads it as ALREADY (or
    /// an UPGRADE), never NEW: a capped re-scan then rewires the other copy
    /// instead of deferring it forever (#1195).
    pub fn recorded(discovery: &Discovery) -> Vec<HostedPin> {
        Self::from_refs(
            discovery
                .refs
                .iter()
                .chain(&discovery.shadowed)
                .chain(&discovery.rewirable),
        )
    }

    /// THE "is this patch pinned" answer: the attributable hosted pins
    /// lockfile discovery reads through `view` (the disk, a snapshot of it
    /// overlaid with a pending rewrite, or an in-memory project), with
    /// `origins` counting as patch servers besides Socket's own. The
    /// forward rewrite's confirmation, the rollout's recorded view (disk
    /// and in memory) and the management commands' [`HostedInventory`] all
    /// read pins through discovery, so none of them can call a uuid pinned
    /// that another one calls unpinned or contested.
    pub async fn discover(
        view: crate::vendor::lock_inventory::ProjectView<'_>,
        origins: &[String],
    ) -> Vec<HostedPin> {
        Self::all(&Self::discovery(view, origins).await)
    }

    /// [`HostedPin::discover`]'s rollout twin: the pins the project records
    /// ([`HostedPin::recorded`]), rewirable ones included.
    pub async fn discover_recorded(
        view: crate::vendor::lock_inventory::ProjectView<'_>,
        origins: &[String],
    ) -> Vec<HostedPin> {
        Self::recorded(&Self::discovery(view, origins).await)
    }

    async fn discovery(
        view: crate::vendor::lock_inventory::ProjectView<'_>,
        origins: &[String],
    ) -> Discovery {
        let opts = crate::vex::DiscoverOptions {
            patch_server_origins: origins.to_vec(),
        };
        crate::vex::discover::discover_patched_refs_view(view, &opts).await
    }

    /// `(name, version)` of the purl, percent-decoded.
    pub(crate) fn name_version(&self) -> Option<(String, String)> {
        let (_, name, version) = crate::utils::purl::purl_parts(&self.purl)?;
        Some((name, version))
    }
}

/// Hosted wiring the lockfiles mention that is NOT an attributable pin: a
/// Socket-hosted patch identity discovery recognized in `files` but could
/// not tie to one package version (a lock another lock contradicts, a
/// malformed or unattributable reference, a lockless registry pin). It is
/// still hosted state — management commands must refuse around it, never
/// read it as "no hosted patches".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContestedWiring {
    /// The hosted patch uuid the files name.
    pub uuid: String,
    /// Root-relative files naming it, sorted and deduplicated.
    pub files: Vec<String>,
    /// Discovery's own findings for those files (`code: detail`), if any.
    pub details: Vec<String>,
    /// The ecosystems (`cargo`, `nuget`) of a LOCKLESS pin among this
    /// wiring: a registry pin no lockfile records a version for. Nothing
    /// the lockfiles hold can attribute it, so its remedy is to create the
    /// lockfile, not to reconcile one.
    pub lockless: BTreeSet<String>,
}

/// The project's hosted state as raw wiring: the attributable pins (what
/// restores and ejects act on) and the contested wiring (what they must
/// refuse around). VEX eligibility is a separate judgment over the same
/// discovery; this inventory keeps everything the lockfiles wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostedInventory {
    pub pins: Vec<HostedPin>,
    pub contested: Vec<ContestedWiring>,
    /// Leftover hosted wiring no lock installs any more: a yarn berry
    /// `resolutions` selector `yarn remove` / `yarn up` left behind
    /// (#1203), or a uv `override-dependencies` pin and its source a relock
    /// left behind for a dropped transitive package (#1445)
    /// ([`crate::vex::discover::StaleSelector`]), one pin per package
    /// version and patch, wired in the manifest (resp. the lock's paired
    /// metadata and its `[manifest]` record) only. Never listed
    /// as a patch; `rollback` and `remove` retire it with a
    /// `hosted_resolution_orphaned` warning ([`HostedInventory::unwindable`]).
    pub stale: Vec<HostedPin>,
}

impl HostedInventory {
    pub fn of(discovery: &Discovery) -> Self {
        let pins = HostedPin::all(discovery);
        let norm = |p: &Path| p.to_string_lossy().replace('\\', "/");
        let pinned: BTreeSet<&str> = pins.iter().map(|p| p.uuid.as_str()).collect();
        // A hosted URL also carries its grant token as a uuid-shaped
        // segment, so an unpinned recognized uuid in a file that DOES carry
        // pins is contested only when discovery flagged that file.
        let pinned_files: BTreeSet<&str> = pins
            .iter()
            .flat_map(|p| p.files.iter().map(String::as_str))
            .collect();
        let flagged_files: BTreeSet<String> = discovery
            .diagnostics
            .iter()
            .filter(|d| {
                matches!(
                    d.code,
                    crate::vex::discover::DIAG_REF_INVALID
                        | crate::vex::discover::DIAG_REF_UNATTRIBUTABLE
                )
            })
            .map(|d| norm(&d.file))
            .collect();
        // The grant tokens of the attributable pins' own hosted URLs. The
        // sweep recognizes every uuid-shaped segment of a hosted URL, so a
        // file that repeats an attributed pin's URL names its token too:
        // the paired `pyproject.toml` `[tool.uv.sources]` entry of a
        // `uv.lock` pin (no pin file itself), or a `vlt-lock.json` whose pins
        // are refs but withheld from the lock basis (a flagged pin file).
        // Without a ledger that token is NOT unattributed hosted wiring: it
        // is excused in a file that also names the pin's own patch uuid.
        let pin_tokens: BTreeMap<String, BTreeSet<&str>> = {
            let mut tokens: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
            // A lockless pin's index url carries its token the same way.
            let urls = discovery
                .refs
                .iter()
                .chain(&discovery.shadowed)
                .filter(|r| r.mode == WiringMode::Hosted)
                .filter_map(|r| Some((r.url.as_deref()?, r.uuid.as_str())))
                .chain(
                    discovery
                        .unlocked_pins
                        .iter()
                        .filter_map(|p| Some((p.index_url.as_deref()?, p.uuid.as_str()))),
                );
            for (url, uuid) in urls {
                for token in url_uuid_segments(url) {
                    if token != uuid {
                        tokens.entry(token).or_default().insert(uuid);
                    }
                }
            }
            tokens
        };
        let hosted_in_file: BTreeSet<(String, &str)> = discovery
            .recognized
            .iter()
            .filter(|r| r.mode == WiringMode::Hosted)
            .map(|r| (norm(&r.file), r.uuid.as_str()))
            .collect();
        // A leftover selector's URL (its patch uuid and grant token) is
        // retired wiring, not contested wiring, in the manifest naming it —
        // and, for a uv lock's leftover override (#1445), in the paired
        // metadata that carries the override and its source.
        let mut stale_excused: BTreeSet<(String, String)> = BTreeSet::new();
        let mut stale: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for selector in &discovery.stale_selectors {
            if pinned.contains(selector.uuid.as_str()) {
                continue;
            }
            let file = norm(&selector.file);
            let paired = crate::utils::python_lock::paired_metadata_path(&file);
            for segment in url_uuid_segments(&selector.url) {
                stale_excused.insert((file.clone(), segment.clone()));
                if let Some(paired) = &paired {
                    stale_excused.insert((paired.clone(), segment));
                }
            }
            stale
                .entry((selector.purl.clone(), selector.uuid.clone()))
                .or_default()
                .insert(file);
        }
        let stale: Vec<HostedPin> = stale
            .into_iter()
            .map(|((purl, uuid), files)| HostedPin {
                purl,
                uuid,
                files: files.into_iter().collect(),
            })
            .collect();
        let is_pin_token = |uuid: &str, file: &str| {
            pin_tokens.get(uuid).is_some_and(|patches| {
                patches
                    .iter()
                    .any(|patch| hosted_in_file.contains(&(file.to_string(), *patch)))
            })
        };
        let mut contested: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut lockless: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &discovery.recognized {
            let file = norm(&r.file);
            if r.mode == WiringMode::Hosted
                && !pinned.contains(r.uuid.as_str())
                && !is_pin_token(&r.uuid, &file)
                && (!pinned_files.contains(file.as_str()) || flagged_files.contains(&file))
                && !stale_excused.contains(&(file.clone(), r.uuid.clone()))
            {
                contested
                    .entry(r.uuid.clone())
                    .or_default()
                    .insert(norm(&r.file));
            }
        }
        for pin in &discovery.unlocked_pins {
            if !pinned.contains(pin.uuid.as_str()) {
                contested
                    .entry(pin.uuid.clone())
                    .or_default()
                    .insert(norm(&pin.file));
                lockless
                    .entry(pin.uuid.clone())
                    .or_default()
                    .insert(pin.ecosystem.clone());
            }
        }
        let contested = contested
            .into_iter()
            .map(|(uuid, files)| {
                let details = discovery
                    .diagnostics
                    .iter()
                    .filter(|d| files.contains(&norm(&d.file)))
                    .map(|d| format!("{}: {}", d.code, d.detail))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                ContestedWiring {
                    lockless: lockless.remove(&uuid).unwrap_or_default(),
                    uuid,
                    files: files.into_iter().collect(),
                    details,
                }
            })
            .collect();
        HostedInventory {
            pins,
            contested,
            stale,
        }
    }

    /// Whether the lockfiles wire any hosted patch at all.
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty() && self.contested.is_empty() && self.stale.is_empty()
    }

    /// What `rollback` and `remove` unwind: the attributable pins plus the
    /// leftover selectors ([`HostedInventory::stale`]), which the restore
    /// retires from the manifest.
    pub fn unwindable(&self) -> Vec<HostedPin> {
        self.pins.iter().chain(&self.stale).cloned().collect()
    }

    /// The refusal a management command raises while contested wiring
    /// exists: which files, why, and the remedy. `None` when uncontested.
    pub fn contested_refusal(&self) -> Option<String> {
        if self.contested.is_empty() {
            return None;
        }
        let files: BTreeSet<&str> = self
            .contested
            .iter()
            .flat_map(|c| c.files.iter().map(String::as_str))
            .collect();
        let files: Vec<&str> = files.into_iter().collect();
        let details: Vec<&str> = self
            .contested
            .iter()
            .flat_map(|c| c.details.iter().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let lockless: BTreeSet<&str> = self
            .contested
            .iter()
            .flat_map(|c| c.lockless.iter().map(String::as_str))
            .collect();
        let all_lockless = self.contested.iter().all(|c| !c.lockless.is_empty());
        // Files, not uuids: a hosted URL also carries its grant token as a
        // uuid-shaped segment, so the recognized set over-names patches.
        let mut msg = format!(
            "{} wire(s) Socket-hosted patches that cannot be attributed to one package \
             version ({}), so socket-patch cannot manage them safely",
            files.join(", "),
            if all_lockless {
                "no lockfile records which version the pin resolves"
            } else if lockless.is_empty() {
                "the lockfiles disagree, or the reference is malformed"
            } else {
                "the lockfiles disagree, the reference is malformed, or no lockfile records \
                 the pinned version"
            }
        );
        if !details.is_empty() {
            msg.push_str(&format!(" ({})", details.join("; ")));
        }
        // A lockless pin is attributed once its lockfile exists: re-running
        // the hosted scan alone would only write the same pin again.
        let mut remedies: Vec<String> = Vec::new();
        if !all_lockless {
            remedies.push(
                "reconcile the lockfiles (re-run `socket-patch scan --mode hosted`)".to_string(),
            );
        }
        for eco in &lockless {
            match *eco {
                "nuget" => remedies.push(
                    "create packages.lock.json (`dotnet restore --use-lock-file`)".to_string(),
                ),
                "cargo" => {
                    remedies.push("create Cargo.lock (`cargo generate-lockfile`)".to_string())
                }
                _ => {}
            }
        }
        remedies.push(format!(
            "restore them from version control (`git checkout -- {}`)",
            files.join(" ")
        ));
        msg.push_str(&format!("; {}", remedies.join(" or ")));
        Some(msg)
    }
}

/// The origins (`scheme://host[:port]`) of the patch servers `deps` are
/// served from — their artifact and registry index urls, a `sparse+` /
/// `registry+` kind prefix dropped — sorted and deduplicated. Passed as
/// discovery's extra origins, they let it recognize the pins a run writes
/// for them when the server is not the configured one.
pub fn dep_origins<'a>(deps: impl IntoIterator<Item = &'a super::DepOverride>) -> Vec<String> {
    let mut out = BTreeSet::new();
    for dep in deps {
        let index = dep.registry_override.as_ref().map(|r| r.index_url.as_str());
        for url in std::iter::once(dep.artifact_url.as_str()).chain(index) {
            out.extend(dep_origins_of_url(url));
        }
    }
    out.into_iter().collect()
}

/// `scheme://host[:port]` of `url` (a `kind+` scheme prefix dropped, the
/// default port omitted), or `None` when it does not parse.
fn dep_origins_of_url(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, _) = url.split_once("://")?;
    let text = match scheme.rsplit_once('+') {
        Some((kind, _)) => &url[kind.len() + 1..],
        None => url,
    };
    let parsed = reqwest::Url::parse(text).ok()?;
    let host = parsed.host_str()?;
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

/// [`dep_origins`] less the ones discovery already counts: Socket's own
/// patch server and `configured` (the operator's `--patch-server-url`). An
/// empty answer means a discovery over `configured` already recognizes
/// every pin these deps could have.
pub fn foreign_dep_origins<'a>(
    deps: impl IntoIterator<Item = &'a super::DepOverride>,
    configured: &[String],
) -> Vec<String> {
    dep_origins(deps)
        .into_iter()
        .filter(|origin| {
            let known = std::iter::once(format!(
                "https://{}",
                crate::origin::SOCKET_PATCH_SERVER_HOST
            ))
            .chain(configured.iter().cloned());
            !known
                .into_iter()
                .any(|k| dep_origins_of_url(&k).as_deref() == Some(origin.as_str()))
        })
        .collect()
}

/// The canonical-uuid path segments of a hosted URL discovery already
/// accepted (`\/` unescaped; a wholly percent-encoded URL decoded first;
/// each segment percent-decoded after splitting).
fn url_uuid_segments(url: &str) -> Vec<String> {
    use crate::patch::path_safety::is_canonical_uuid;
    use crate::utils::purl::percent_decode_purl_component;
    let unescaped = url.trim().replace("\\/", "/");
    let lower = unescaped.to_ascii_lowercase();
    let decoded = if lower.starts_with("https%3a%2f%2f") || lower.starts_with("http%3a%2f%2f") {
        percent_decode_purl_component(&unescaped).into_owned()
    } else {
        unescaped
    };
    let path = decoded.split(['?', '#']).next().unwrap_or_default();
    path.split('/')
        .map(|s| percent_decode_purl_component(s).into_owned())
        .filter(|s| is_canonical_uuid(s))
        .collect()
}

/// Knobs for [`restore_upstream`].
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Resolve everything, write nothing.
    pub dry_run: bool,
    /// No network: every pin whose restore needs a registry lookup is
    /// refused with the checkout remedy.
    pub offline: bool,
    /// Extra patch-server origins whose URLs count as hosted (the
    /// operator's `--patch-server-url`), exactly as discovery takes them.
    pub patch_server_origins: Vec<String>,
    /// Restore hosted pins in a binary `bun.lockb` by rebuilding the npm
    /// registry record (see `bun_lockb`). Off, they are refused with the
    /// checkout remedy. The rebuild is exact for a lock the hosted rewrite
    /// wrote (a promoted format-1 lock is demoted back; a lock whose
    /// workspace dependency behaviors it normalized is refused), but only a
    /// vendor takeover — which re-records the rebuilt record as its own
    /// pre-vendor original — opts in; `rollback` keeps refusing.
    pub bun_lockb: bool,
    /// The project directories whose own unwind of these pins the same
    /// run makes too, and whose files do not show it: a dry run over
    /// several project directories has previewed them without a failure
    /// and written nothing, and a scan sweeps a withdrawn patch out of
    /// every directory it covers, in an order of its own. A manifest one
    /// of them owns still names the patch sources that unwind takes out:
    /// the gem restore reads such a manifest as already unwound (see
    /// `gem::restore`, a nested project that loads the root `Gemfile`).
    pub unwound_roots: Vec<std::path::PathBuf>,
}

/// What happened to one pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    /// Every file wiring the pin now resolves the upstream registry entry
    /// (or would, on a dry run).
    Restored,
    /// Nothing was changed for this pin. The message names the remedy.
    Refused(String),
    /// The pin resolved, but the restored files were not written (on a dry
    /// run: could not be): [`RestoreOutcome::flush_error`] says why, for
    /// every such pin at once.
    Unwritten,
}

/// One pin's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinResult {
    pub purl: String,
    pub uuid: String,
    pub status: PinStatus,
    /// The files that wired the pin.
    pub files: Vec<String>,
}

/// What [`restore_upstream`] did.
#[derive(Debug, Default)]
pub struct RestoreOutcome {
    /// One entry per input pin, in input order.
    pub pins: Vec<PinResult>,
    /// Root-relative files rewritten or removed (or that would be, on a
    /// dry run or had the flush not failed), sorted.
    pub reverted_files: Vec<String>,
    /// Advisory `(code, detail)` pairs.
    pub warnings: Vec<(&'static str, String)>,
    /// The new text of each root-relative text file the restore rewrote (or
    /// would, on a dry run); `None` for a file it removed. Lets a caller
    /// evaluate the restored project before anything is written.
    pub staged_text: BTreeMap<String, Option<String>>,
    /// Why the restored files were not written, after every pin resolved:
    /// a file the flush must not or cannot write (a symbolic link, an
    /// unwritable directory, an edit since it was read), which a dry run
    /// reports as well, or a write that failed part-way. The flush is all
    /// or nothing, so the files are as they were ([`Self::half_applied`]
    /// aside) and the resolved pins are [`PinStatus::Unwritten`]. `None` on
    /// a clean flush.
    pub flush_error: Option<String>,
    /// Root-relative files a failed flush had written and could not put
    /// back: they hold their restored state, every other file is as it
    /// was. [`Self::flush_error`] names each with the state it is in.
    pub half_applied: Vec<String>,
}

impl RestoreOutcome {
    pub fn restored(&self) -> impl Iterator<Item = &PinResult> {
        self.pins.iter().filter(|p| p.status == PinStatus::Restored)
    }

    pub fn refused(&self) -> impl Iterator<Item = (&PinResult, &str)> {
        self.pins.iter().filter_map(|p| match &p.status {
            PinStatus::Refused(why) => Some((p, why.as_str())),
            PinStatus::Restored | PinStatus::Unwritten => None,
        })
    }
}

/// The remedy every refusal names: restore the file from version control.
/// For a Bun lock it also names `bun install --force`: Bun's hoisted linker
/// keeps the installed patched copy when the restored entry is the registry
/// copy of the same `name@version`, so a plain `bun install` after the
/// checkout reports no changes (#764). A Bundler lock is named with its
/// manifest: a hosted gem is wired in both, and a `Gemfile` left on the
/// Socket source beside a restored lock fails every frozen install.
pub fn checkout_remedy(files: &[String]) -> String {
    if files.is_empty() {
        return "restore the lockfile from version control (`git checkout -- <lockfile>`)"
            .to_string();
    }
    let mut with_manifests: Vec<String> = Vec::new();
    for file in files {
        let (dir, leaf) = match file.rfind(['/', '\\']) {
            Some(at) => file.split_at(at + 1),
            None => ("", file.as_str()),
        };
        let manifest = crate::formats::gem::BUNDLER_LOCKS
            .contains(&leaf)
            .then(|| format!("{dir}{}", crate::formats::gem::bundler_manifest_for(leaf)));
        for name in manifest.into_iter().chain([file.clone()]) {
            if !with_manifests.contains(&name) {
                with_manifests.push(name);
            }
        }
    }
    let files = &with_manifests;
    use crate::constants::npm_family::{BUN_LOCK, BUN_LOCKB};
    let bun = files.iter().any(|f| {
        let name = f.rsplit(['/', '\\']).next().unwrap_or(f);
        name == BUN_LOCK || name == BUN_LOCKB
    });
    format!(
        "restore it from version control instead (`git checkout -- {}`){}",
        files.join(" "),
        if bun {
            ", then run `bun install --force` (a plain `bun install` keeps the patched copy)"
        } else {
            ""
        }
    )
}

/// The files a refused pin's remedy names: the ones wiring it and, for a
/// uv lock, the paired `pyproject.toml` / script the hosted rewrite pointed
/// at the same patch (`[tool.uv.sources]`). Discovery lists only the lock,
/// and a checkout of the lock alone would leave that source live, so the
/// next `uv lock` would wire the patch straight back in.
async fn remedy_files(view: &mut View<'_>, pin: &HostedPin) -> Vec<String> {
    let mut files: BTreeSet<String> = pin.files.iter().cloned().collect();
    for lock in &pin.files {
        let Some(paired) = crate::utils::python_lock::paired_metadata_path(lock) else {
            continue;
        };
        if matches!(view.read(&paired).await, Ok(Some(text)) if text.contains(&pin.uuid)) {
            files.insert(paired);
        }
    }
    files.into_iter().collect()
}

/// The staged project view the restorers work over: reads fall through to
/// disk, writes stay in memory until [`restore_upstream`] flushes them.
pub(crate) struct View<'a> {
    root: &'a Path,
    staged: Staged,
    /// Original on-disk text of every file read, so a write that restores
    /// the exact original bytes is not reported as a change.
    originals: BTreeMap<String, Option<String>>,
    /// Binary files (bun.lockb): staged bytes and their on-disk originals.
    staged_bytes: StagedBytes,
    original_bytes: BTreeMap<String, Option<Vec<u8>>>,
}

impl<'a> View<'a> {
    fn new(root: &'a Path) -> Self {
        View {
            root,
            staged: Staged::new(),
            originals: BTreeMap::new(),
            staged_bytes: StagedBytes::new(),
            original_bytes: BTreeMap::new(),
        }
    }

    /// The current (staged) bytes of the binary file `rel`; `Ok(None)` when
    /// absent. FIFO-guarded like [`Self::read`].
    pub(crate) async fn read_bytes(&mut self, rel: &str) -> Result<Option<Vec<u8>>, String> {
        if let Some(pending) = self.staged_bytes.get(rel) {
            return Ok(Some(pending.clone()));
        }
        if let Some(original) = self.original_bytes.get(rel) {
            return Ok(original.clone());
        }
        let bytes = match crate::utils::fs::read_regular_to_bytes(&self.root.join(rel)).await {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("read {rel}: {e}")),
        };
        self.original_bytes.insert(rel.to_string(), bytes.clone());
        Ok(bytes)
    }

    pub(crate) fn write_bytes(&mut self, rel: &str, content: Vec<u8>) {
        self.staged_bytes.insert(rel.to_string(), content);
    }

    /// Binary files whose staged bytes differ from what was read from disk.
    fn changed_bytes(&self) -> StagedBytes {
        self.staged_bytes
            .iter()
            .filter(|(rel, pending)| {
                self.original_bytes.get(*rel).and_then(Option::as_ref) != Some(*pending)
            })
            .map(|(rel, pending)| (rel.clone(), pending.clone()))
            .collect()
    }

    pub(crate) fn root(&self) -> &Path {
        self.root
    }

    /// The current (staged) text of `rel`; `Ok(None)` when absent.
    pub(crate) async fn read(&mut self, rel: &str) -> Result<Option<String>, String> {
        if let Some(pending) = self.staged.get(rel) {
            return Ok(pending.clone());
        }
        if let Some(original) = self.originals.get(rel) {
            return Ok(original.clone());
        }
        let text = read_rel(self.root, rel).await?;
        self.originals.insert(rel.to_string(), text.clone());
        Ok(text)
    }

    pub(crate) fn write(&mut self, rel: &str, content: String) {
        self.staged.insert(rel.to_string(), Some(content));
    }

    pub(crate) fn remove(&mut self, rel: &str) {
        self.staged.insert(rel.to_string(), None);
    }

    /// Stage `content` for `rel` only when the flush could write it;
    /// `false` when it was left out. For a write that is a courtesy and
    /// must never be the reason a restore is refused: the flush is all or
    /// nothing, and one file it will not write (a symbolic link, a
    /// directory that does not take the write, a file edited since it was
    /// read) leaves every pin unrestored.
    pub(crate) async fn write_if_writable(&mut self, rel: &str, content: String) -> bool {
        self.stage_if_writable(rel, Some(content)).await
    }

    /// [`Self::write_if_writable`] for a removal.
    pub(crate) async fn remove_if_writable(&mut self, rel: &str) -> bool {
        self.stage_if_writable(rel, None).await
    }

    /// Stage `content` for `rel` (`None`: its removal) only when the flush
    /// could carry it out.
    async fn stage_if_writable(&mut self, rel: &str, content: Option<String>) -> bool {
        let read = self
            .originals
            .get(rel)
            .map(|original| original.as_deref().map(str::as_bytes));
        let pending = vec![Pending {
            rel,
            content: content.as_deref().map(str::as_bytes),
            read,
        }];
        if preflight(self.root, pending).await.is_err() {
            return false;
        }
        self.staged.insert(rel.to_string(), content);
        true
    }

    /// Files whose staged state differs from what was read from disk.
    fn changed(&self) -> Staged {
        self.staged
            .iter()
            .filter(|(rel, pending)| self.originals.get(*rel) != Some(*pending))
            .map(|(rel, pending)| (rel.clone(), pending.clone()))
            .collect()
    }

    /// The changed files as the flush takes them, text before binary, each
    /// with what this view read at its path.
    fn pending<'s>(
        &'s self,
        changed: &'s Staged,
        changed_bytes: &'s StagedBytes,
    ) -> Vec<Pending<'s>> {
        let text = changed.iter().map(|(rel, content)| Pending {
            rel,
            content: content.as_deref().map(str::as_bytes),
            read: self
                .originals
                .get(rel)
                .map(|read| read.as_deref().map(str::as_bytes)),
        });
        let binary = changed_bytes.iter().map(|(rel, content)| Pending {
            rel,
            content: Some(content),
            read: self.original_bytes.get(rel).map(Option::as_deref),
        });
        text.chain(binary).collect()
    }
}

/// Per-format restore result, merged across formats by the driver.
#[derive(Debug, Default)]
pub(crate) struct FormatResult {
    /// Pins (by uuid) this format refused, with the reason (the driver
    /// appends the remedy).
    pub refused: BTreeMap<String, String>,
    /// Pins (by uuid) this format found wired and restored in the view.
    pub handled: BTreeSet<String>,
    pub warnings: Vec<(&'static str, String)>,
    /// The refused pins (by uuid) whose reason names its own remedy
    /// ([`Self::refuse_with_remedy`]): the driver appends none.
    pub remedied: BTreeSet<String>,
}

impl FormatResult {
    /// Refuse the pin `uuid` for `why`, unless it is refused already.
    /// Every URL quoted in `why` is redacted: it is the `Cannot restore …`
    /// line and the `error` of a `--json` event, and what it quotes (a
    /// `nuget.config` source, a lock's registry, the URL of a failed
    /// request to a mirror) can carry credentials.
    pub(crate) fn refuse(&mut self, uuid: &str, why: impl Into<String>) {
        self.refused
            .entry(uuid.to_string())
            .or_insert_with(|| crate::utils::redact::redact_message(why.into()));
    }

    /// [`Self::refuse`] for a pin the project's files are right to keep:
    /// `why` ends with what to do instead, and the checkout remedy the
    /// driver appends to a refusal would restore nothing.
    pub(crate) fn refuse_with_remedy(&mut self, uuid: &str, why: impl Into<String>) {
        if !self.refused.contains_key(uuid) {
            self.remedied.insert(uuid.to_string());
        }
        self.refuse(uuid, why);
    }

    fn merge(&mut self, other: FormatResult) {
        for (uuid, why) in other.refused {
            if !self.refused.contains_key(&uuid) && other.remedied.contains(&uuid) {
                self.remedied.insert(uuid.clone());
            }
            self.refused.entry(uuid).or_insert(why);
        }
        self.handled.extend(other.handled);
        self.warnings.extend(other.warnings);
    }
}

fn by_uuid<'p>(pins: &[&'p HostedPin]) -> BTreeMap<&'p str, &'p HostedPin> {
    pins.iter().map(|p| (p.uuid.as_str(), *p)).collect()
}

/// A missing or unreadable file refuses every pin discovery found in it.
async fn read_or_refuse(
    view: &mut View<'_>,
    rel: &str,
    pins: &BTreeMap<&str, &HostedPin>,
    result: &mut FormatResult,
) -> Option<String> {
    let why = match view.read(rel).await {
        Ok(Some(text)) => return Some(text),
        Ok(None) => format!("{rel} no longer exists"),
        Err(e) => e,
    };
    refuse_all_in(pins, rel, result, why);
    None
}

fn refuse_all_in(
    pins: &BTreeMap<&str, &HostedPin>,
    rel: &str,
    result: &mut FormatResult,
    why: String,
) {
    for pin in pins.values() {
        if pin.files.iter().any(|f| f == rel) {
            result.refuse(&pin.uuid, why.clone());
        }
    }
}

/// Shared context handed to every format restorer.
pub(crate) struct Ctx<'a> {
    pub client: &'a UpstreamClient,
    pub origins: &'a [String],
    /// [`RestoreOptions::bun_lockb`].
    pub bun_lockb: bool,
    /// [`RestoreOptions::unwound_roots`].
    pub unwound_roots: &'a [std::path::PathBuf],
}

impl Ctx<'_> {
    /// The hosted patch uuid `url` names, under the same host allowlist
    /// discovery applies.
    pub(crate) fn hosted_uuid(&self, url: &str) -> Option<String> {
        crate::origin::hosted_patch_uuid(url, self.origins)
    }
}

/// The lock formats a pin's files belong to. One restorer per format sees
/// every in-scope pin wired in that format's files at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Format {
    NpmLock,
    YarnLock,
    /// A yarn berry root `package.json` whose only hosted wiring is a
    /// leftover `resolutions` selector ([`HostedInventory::stale`]); after
    /// [`Format::YarnLock`], so it sees the berry restore's own edits.
    PackageJson,
    PnpmLock,
    BunLock,
    /// Binary bun.lockb (restored only under [`RestoreOptions::bun_lockb`]).
    BunLockb,
    Cargo,
    Golang,
    Gem,
    Composer,
    PipfileLock,
    PoetryLock,
    PdmLock,
    Requirements,
    /// Hatch direct references (`pyproject.toml`, `hatch.toml`).
    Hatch,
    /// uv.lock, PEP 723 script locks and PEP 751 pylock files (the uv
    /// restorer also edits their paired `pyproject.toml` / script).
    PythonLock,
    VltLock,
    Maven,
    /// The hosted Gradle index (the restorer edits the settings, lock and
    /// verification files it implies).
    Gradle,
    /// The generated `socket-patch.sbt`.
    Sbt,
    /// The block in the root `MODULE.bazel` of a Bazel workspace.
    BazelMaven,
    NuGet,
    Unsupported,
}

/// Whether the hosted restore reads the root-relative wiring file `rel` as
/// a pip requirements file (the format a plain `pip install -r` installs).
pub fn is_requirements_file(rel: &str) -> bool {
    format_of(rel) == Format::Requirements
}

fn format_of(rel: &str) -> Format {
    let leaf = rel.rsplit('/').next().unwrap_or(rel);
    match leaf {
        "package-lock.json" | "npm-shrinkwrap.json" => Format::NpmLock,
        "yarn.lock" => Format::YarnLock,
        "package.json" => Format::PackageJson,
        "pnpm-lock.yaml" | "shrinkwrap.yaml" => Format::PnpmLock,
        "bun.lock" => Format::BunLock,
        "bun.lockb" => Format::BunLockb,
        "Cargo.toml" | "Cargo.lock" | "config.toml" | "config" => Format::Cargo,
        "go.mod" | "go.sum" | "go.work" => Format::Golang,
        "Gemfile.lock" | "gems.locked" | "Gemfile" | "gems.rb" => Format::Gem,
        "composer.lock" => Format::Composer,
        "Pipfile.lock" => Format::PipfileLock,
        "poetry.lock" => Format::PoetryLock,
        "pdm.lock" => Format::PdmLock,
        "pyproject.toml" | "hatch.toml" => Format::Hatch,
        leaf if crate::utils::python_lock::is_python_lock_name(leaf) => Format::PythonLock,
        // The root requirements.txt and the `-r` includes discovery walks.
        leaf if leaf.ends_with(".txt") => Format::Requirements,
        "vlt-lock.json" => Format::VltLock,
        "pom.xml" => Format::Maven,
        "hosted-index.tsv" => Format::Gradle,
        crate::formats::sbt::owned_file::HOSTED_FILE if !rel.contains('/') => Format::Sbt,
        crate::bazel::maven::FILE if !rel.contains('/') => Format::BazelMaven,
        "nuget.config" | "NuGet.config" | "NuGet.Config" | "packages.lock.json" => Format::NuGet,
        _ => Format::Unsupported,
    }
}

/// The warning code for a patched gem archive left in Bundler's cache dir
/// once its gem is back on the upstream registry entry (#1260, #1594).
pub const GEM_STALE_CACHE: &str = gem::STALE_CACHE;

pub use gem::UpstreamArchive;

/// The [`GEM_STALE_CACHE`] advisories, as `(code, detail)`, for the gem
/// `purl` a vendored unwind just put back on its upstream entry in the
/// project at `root` (#1594): one per archive of a build the lock names.
/// Empty when Bundler's cache dir holds no archive for it, or holds the
/// upstream ones. `offline` skips the
/// rubygems.org lookup a lock without `CHECKSUMS` needs, so the archive is
/// then named as unchecked.
pub async fn gem_stale_cache_after_unwind(
    root: &Path,
    purl: &str,
    offline: bool,
) -> Vec<(&'static str, String)> {
    gem::unwound_stale_cache(root, purl, offline).await
}

pub use gem::GemUpstream;

/// What the lock of the project at `root` says of the gems an unwind put
/// back on their upstream entries ([`GemUpstream`]): the builds it names
/// for each, and each build's upstream `.gem`. `staged` is a restore's
/// [`RestoreOutcome::staged_text`]: the restored lock is read from it when
/// it is there (a dry run's lock is not on disk), else from disk. `offline`
/// skips the rubygems.org lookup a lock without `CHECKSUMS` needs.
/// The directories of the Bundler projects whose manifest the project at
/// `root` loads with `eval_gemfile`, as the gem restore reads them (a
/// loaded `Gemfile` or `gems.rb`, followed through the files it loads; a
/// file above `root` only inside the repository). A run over several
/// project directories unwinds those before `root`: the restore leaves a
/// gem alone while a loaded manifest still names its patch source.
pub async fn gem_loaded_project_roots(root: &Path) -> Vec<std::path::PathBuf> {
    gem::loaded_project_roots(&mut View::new(root)).await
}

pub async fn gem_upstream(
    root: &Path,
    staged: &BTreeMap<String, Option<String>>,
    offline: bool,
) -> GemUpstream {
    let restored = crate::formats::gem::BUNDLER_LOCKS
        .iter()
        .find_map(|lock| staged.get(*lock)?.as_deref());
    GemUpstream::load(root, restored, offline).await
}

/// Restore every pin in `pins` to its default upstream registry entry.
/// See the module docs for the contract.
pub async fn restore_upstream(
    root: &Path,
    pins: &[HostedPin],
    opts: &RestoreOptions,
) -> RestoreOutcome {
    restore_upstream_with(root, pins, opts, async |_: &Resolved<'_>| {}).await
}

/// A restore that resolved its pins and checked its files, and has written
/// nothing yet: what [`restore_upstream_with`] shows its caller.
#[derive(Debug)]
pub struct Resolved<'a> {
    /// The pins the flush restores, in input order (those not refused).
    pub pins: Vec<&'a HostedPin>,
    /// [`RestoreOutcome::staged_text`], as the flush is about to write it.
    pub staged_text: &'a BTreeMap<String, Option<String>>,
}

/// [`restore_upstream`], with `before_flush` run once every pin resolved
/// and every file passed the flush's checks, before the first file is
/// written (on a dry run: where the writes would start). It is not run
/// when the checks refuse the flush.
///
/// For the work that has to follow the restored files and can be stopped
/// part-way (the gem refresh: a download and, for a native gem, minutes of
/// compiling). Done here, a run that dies in it leaves the hosted pins in
/// the project's files, so the next unwind finds them and does the work
/// again. Done after the flush, the files would already name the upstream
/// entries and nothing would say the work is owed (#2500).
///
/// The files are checked again after `before_flush`, so an edit made
/// while it ran is refused like one made before it.
pub async fn restore_upstream_with(
    root: &Path,
    pins: &[HostedPin],
    opts: &RestoreOptions,
    before_flush: impl AsyncFnOnce(&Resolved<'_>),
) -> RestoreOutcome {
    let client = UpstreamClient::new(opts.offline);
    let ctx = Ctx {
        client: &client,
        origins: &opts.patch_server_origins,
        bun_lockb: opts.bun_lockb,
        unwound_roots: &opts.unwound_roots,
    };

    // Pins refused so far (uuid → reason). Each pass restores the pins not
    // yet refused over a FRESH view; a pass that refuses a new pin is rerun
    // without it, so the final view restores exactly the surviving set.
    let mut refused: BTreeMap<String, String> = BTreeMap::new();
    // The refused pins whose reason names its own remedy.
    let mut remedied: BTreeSet<String> = BTreeSet::new();
    let (mut view, result) = loop {
        let active: Vec<&HostedPin> = pins
            .iter()
            .filter(|p| !refused.contains_key(&p.uuid))
            .collect();
        let mut view = View::new(root);
        let result = restore_pass(&mut view, &active, &ctx).await;
        let mut grew = false;
        for (uuid, why) in &result.refused {
            if !refused.contains_key(uuid) {
                refused.insert(uuid.clone(), why.clone());
                if result.remedied.contains(uuid) {
                    remedied.insert(uuid.clone());
                }
                grew = true;
            }
        }
        // A pin no restorer claimed has wiring nothing here can unwind.
        for pin in &active {
            if !result.handled.contains(&pin.uuid) && !refused.contains_key(&pin.uuid) {
                refused.insert(
                    pin.uuid.clone(),
                    format!(
                        "no hosted wiring for {} was found in {} that socket-patch can \
                         restore to the upstream registry entry",
                        pin.purl,
                        if pin.files.is_empty() {
                            "the lockfiles".to_string()
                        } else {
                            pin.files.join(", ")
                        }
                    ),
                );
                grew = true;
            }
        }
        if !grew {
            break (view, result);
        }
    };

    let changed = view.changed();
    let changed_bytes = view.changed_bytes();
    let reverted_files: BTreeSet<String> = changed
        .keys()
        .chain(changed_bytes.keys())
        .cloned()
        .collect();
    // A dry run checks the files like a wet run and stops short of writing
    // them, so its preview predicts a flush the wet run would refuse.
    let (flush_error, half_applied) =
        match preflight(root, view.pending(&changed, &changed_bytes)).await {
            Err(refused) => (Some(refused), Vec::new()),
            Ok(_) => {
                let resolved = Resolved {
                    pins: pins
                        .iter()
                        .filter(|pin| !refused.contains_key(&pin.uuid))
                        .collect(),
                    staged_text: &changed,
                };
                before_flush(&resolved).await;
                // Checked again: `before_flush` can take minutes, and the
                // flush writes only over the bytes its check read.
                match preflight(root, view.pending(&changed, &changed_bytes)).await {
                    Err(refused) => (Some(refused), Vec::new()),
                    Ok(_) if opts.dry_run => (None, Vec::new()),
                    Ok(checked) => match flush(&checked).await {
                        Ok(()) => (None, Vec::new()),
                        Err(failed) => (Some(failed.message), failed.left),
                    },
                }
            }
        };

    let mut pins_out = Vec::with_capacity(pins.len());
    for pin in pins {
        let status = match refused.get(&pin.uuid) {
            Some(why) if remedied.contains(&pin.uuid) => PinStatus::Refused(format!(
                "cannot restore {} to its upstream registry entry: {why}",
                pin.purl
            )),
            Some(why) => PinStatus::Refused(format!(
                "cannot restore {} to its upstream registry entry: {why}; {}",
                pin.purl,
                checkout_remedy(&remedy_files(&mut view, pin).await)
            )),
            None if flush_error.is_some() => PinStatus::Unwritten,
            None => PinStatus::Restored,
        };
        pins_out.push(PinResult {
            purl: pin.purl.clone(),
            uuid: pin.uuid.clone(),
            status,
            files: pin.files.clone(),
        });
    }

    RestoreOutcome {
        pins: pins_out,
        reverted_files: reverted_files.into_iter().collect(),
        warnings: result.warnings,
        staged_text: changed,
        flush_error,
        half_applied,
    }
}

/// What [`sweep_pnpm_registry_route`] did.
#[derive(Debug, Default)]
pub struct RouteSweep {
    /// One edit per entry of the route the sweep changed (or would, on a
    /// dry run or had the flush not failed), in file order.
    pub edits: Vec<super::FileEdit>,
    /// Root-relative files rewritten or removed (or that would be), sorted.
    pub files: Vec<String>,
    /// Why the project was left as it is: its locks or its workspace file
    /// could not be read to tell what still uses the route.
    pub unread: Option<String>,
    /// Why the swept files were not written ([`RestoreOutcome::flush_error`]).
    pub flush_error: Option<String>,
    /// Files a failed flush had written and could not put back
    /// ([`RestoreOutcome::half_applied`]).
    pub half_applied: Vec<String>,
    /// Registries the sweep left alone that have the name and the address
    /// of a patch's registry, on a host outside the run's patch servers:
    /// `(origin, how many)`, by origin. The sweep cannot tell them from the
    /// project's own; a caller says so, since on a patch server it was not
    /// told of they are hosted mode's and nothing of them was tidied.
    pub unknown_hosts: Vec<(String, usize)>,
}

/// Take out of the pnpm project at `root` what is left of hosted mode's
/// registry route that no lock uses any more: an override of ours for a
/// release no governed lock keys by a registry of ours (in
/// pnpm-workspace.yaml and in each lock's record of it), and a registry of
/// ours no lock key names. Each patch has its own registry, so the locks
/// alone say which are in use. A workspace file left as hosted mode
/// created it is deleted.
///
/// From the project's files alone (`opts.offline` is not consulted: nothing
/// is asked of the patch service or a registry), so it is what `repair`
/// and a `--prune` run without `--mode hosted` reconcile with; a hosted
/// scan does the same as part of its rewrite. `opts.dry_run` stages and
/// checks the writes without making them.
pub async fn sweep_pnpm_registry_route(root: &Path, opts: &RestoreOptions) -> RouteSweep {
    let mut view = View::new(root);
    let swept = npm::sweep_registry_route(&mut view, &opts.patch_server_origins).await;
    let (edits, unknown_hosts) = match swept {
        Ok(swept) => swept,
        Err(why) => {
            return RouteSweep {
                unread: Some(why),
                ..RouteSweep::default()
            }
        }
    };
    let changed = view.changed();
    let changed_bytes = view.changed_bytes();
    let (flush_error, half_applied) =
        match preflight(root, view.pending(&changed, &changed_bytes)).await {
            Err(refused) => (Some(refused), Vec::new()),
            Ok(_) if opts.dry_run => (None, Vec::new()),
            Ok(checked) => match flush(&checked).await {
                Ok(()) => (None, Vec::new()),
                Err(failed) => (Some(failed.message), failed.left),
            },
        };
    RouteSweep {
        edits,
        files: changed.keys().cloned().collect(),
        unread: None,
        flush_error,
        half_applied,
        unknown_hosts,
    }
}

/// One restore pass over `view` for the `active` pins.
async fn restore_pass(view: &mut View<'_>, active: &[&HostedPin], ctx: &Ctx<'_>) -> FormatResult {
    let mut by_format: BTreeMap<Format, (Vec<&HostedPin>, BTreeSet<String>)> = BTreeMap::new();
    for pin in active {
        for file in &pin.files {
            let slot = by_format.entry(format_of(file)).or_default();
            if !slot.0.iter().any(|p| p.uuid == pin.uuid) {
                slot.0.push(pin);
            }
            slot.1.insert(file.clone());
        }
    }
    let mut out = FormatResult::default();
    for (format, (pins, files)) in by_format {
        let files: Vec<String> = files.into_iter().collect();
        let result = match format {
            Format::NpmLock => npm::restore_npm_locks(view, &pins, &files, ctx).await,
            Format::YarnLock => npm::restore_yarn_locks(view, &pins, &files, ctx).await,
            Format::PackageJson => npm::retire_stale_selectors(view, &pins, &files, ctx).await,
            Format::PnpmLock => npm::restore_pnpm_locks(view, &pins, &files, ctx).await,
            Format::BunLock => npm::restore_bun_locks(view, &pins, &files, ctx).await,
            Format::BunLockb if ctx.bun_lockb => bun_lockb::restore(view, &pins, &files, ctx).await,
            Format::Cargo => cargo::restore(view, &pins, &files, ctx).await,
            Format::Golang => golang::restore(view, &pins, &files, ctx).await,
            Format::Gem => gem::restore(view, &pins, &files, ctx).await,
            Format::Composer => composer::restore(view, &pins, &files, ctx).await,
            Format::PipfileLock => pypi::restore_pipfile_lock(view, &pins, &files, ctx).await,
            Format::PoetryLock => pypi_locks::restore_poetry(view, &pins, &files, ctx).await,
            Format::PdmLock => pypi_locks::restore_pdm(view, &pins, &files, ctx).await,
            Format::Requirements => pypi::restore_requirements(view, &pins, &files, ctx).await,
            Format::Hatch => pypi::restore_hatch(view, &pins, &files, ctx).await,
            Format::PythonLock => uv::restore(view, &pins, &files, ctx).await,
            Format::VltLock => vlt::restore(view, &pins, &files, ctx).await,
            Format::Maven => maven::restore(view, &pins, &files, ctx).await,
            Format::Gradle => gradle::restore(view, &pins, &files, ctx).await,
            Format::Sbt => sbt::restore(view, &pins, &files, ctx).await,
            Format::BazelMaven => bazel_maven::restore(view, &pins).await,
            Format::NuGet => nuget::restore(view, &pins, &files, ctx).await,
            Format::Unsupported | Format::BunLockb => {
                let mut r = FormatResult::default();
                for pin in &pins {
                    let unsupported: Vec<&str> = pin
                        .files
                        .iter()
                        .filter(|f| format_of(f) == format)
                        .map(String::as_str)
                        .collect();
                    let why = if format == Format::BunLockb {
                        format!(
                            "{} is a binary lock whose rebuilt registry record is not \
                             byte-exact for every lock, so it is not restored here",
                            unsupported.join(", ")
                        )
                    } else {
                        format!(
                            "socket-patch cannot re-derive the upstream entry in {}",
                            unsupported.join(", ")
                        )
                    };
                    r.refuse(&pin.uuid, why);
                }
                r
            }
        };
        out.merge(result);
    }
    // The npm-family side settings a hosted run may have written, once no
    // npm-family lock entry needs them any more.
    npm::cleanup_side_config(view, ctx, &mut out).await;
    out
}

#[cfg(test)]
mod route_sweep_tests;

#[cfg(test)]
mod tests {
    use super::checkout_remedy;

    /// #2287: a restore's refusal quotes what the project's files and the
    /// mirror variables name (a `nuget.config` source, a lock's registry,
    /// the URL of a failed request). It is the `Cannot restore …` line
    /// and the `error` of a `--json` event.
    #[test]
    fn a_refusal_never_quotes_a_credential() {
        let mut result = super::FormatResult::default();
        result.refuse(
            "u1",
            "p resolves from nuget.org (https://api.nuget.org/v3/index.json), corp \
             (https://bot:S3CRET@repo.corp.example/nuget/v3/index.json) under nuget.config",
        );
        result.refuse(
            "u2",
            "pylock.toml: the lock's registry https://repo.corp.example/simple?token=S3CRET is not PyPI",
        );
        assert_eq!(
            result.refused["u1"],
            "p resolves from nuget.org (https://api.nuget.org/v3/index.json), corp \
             (https://<redacted>@repo.corp.example/nuget/v3/index.json) under nuget.config"
        );
        assert_eq!(
            result.refused["u2"],
            "pylock.toml: the lock's registry https://repo.corp.example/simple?token=<redacted> is not PyPI"
        );
    }

    #[test]
    fn bun_lock_remedies_name_the_forced_reinstall() {
        for file in ["bun.lockb", "bun.lock", "packages/app/bun.lockb"] {
            let remedy = checkout_remedy(&[file.to_string()]);
            assert!(
                remedy.contains(&format!("`git checkout -- {file}`")),
                "{remedy}"
            );
            assert!(remedy.ends_with(
                ", then run `bun install --force` (a plain `bun install` keeps the patched copy)"
            ), "{remedy}");
        }
        for file in ["yarn.lock", "package-lock.json", "bun.lock.bak"] {
            assert_eq!(
                checkout_remedy(&[file.to_string()]),
                format!("restore it from version control instead (`git checkout -- {file}`)")
            );
        }
    }

    /// HE-U3: a hosted gem is wired in the manifest and the lock, and
    /// discovery names only the lock. Checking out the lock alone leaves the
    /// Gemfile on the Socket source beside an upstream lock, which bundler
    /// refuses under frozen mode, so the remedy names the pair.
    #[test]
    fn gem_lock_remedies_name_the_manifest_too() {
        for (files, want) in [
            (vec!["Gemfile.lock"], "Gemfile Gemfile.lock"),
            (vec!["gems.locked"], "gems.rb gems.locked"),
            (vec!["api/Gemfile.lock"], "api/Gemfile api/Gemfile.lock"),
            (vec!["Gemfile", "Gemfile.lock"], "Gemfile Gemfile.lock"),
            (
                vec!["Gemfile.lock", "package-lock.json"],
                "Gemfile Gemfile.lock package-lock.json",
            ),
        ] {
            let files: Vec<String> = files.iter().map(|f| f.to_string()).collect();
            assert_eq!(
                checkout_remedy(&files),
                format!("restore it from version control instead (`git checkout -- {want}`)")
            );
        }
    }
}
