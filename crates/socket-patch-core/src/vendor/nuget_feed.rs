use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::utils::digest::sha512_base64_of;
use serde_json::Value;

use crate::bazel::nuget::{
    vendored, with_folder, without_folder, Feeds, Vendored, VENDOR_DECLINED,
};
use crate::manifest::schema::PatchRecord;
use crate::patch::apply::{ApplyResult, PatchSources};
use crate::patch::copy_tree::remove_tree;
use crate::patch::path_safety::{is_safe_multi_segment, is_safe_single_segment};
use crate::utils::env_compat::env_flag;
use crate::utils::fs::{
    atomic_write_artifact, atomic_write_bytes_preserving_mode, read_regular_to_string, run_blocking,
};
use crate::utils::line_endings::{eol_eq, respell, terminator};
use crate::utils::purl::{build_nuget_purl, parse_nuget_purl};

use super::common::{
    already_patched_result, done, prune_empty_vendor_levels, read_zip_artifact, refused,
    synthesized_result, zip_bytes_match_after_hashes,
};
use super::parse_memo::ParseMemo;
use super::path::vendor_uuid_dir_rel;
use super::refusals::ALLOW_IN_BAZEL_ENV;
use super::revert::{self, KeepPolicy};
use super::service_fetch::service_archive_copy;
use super::state::{
    write_marker_or_warn, VendorArtifact, VendorEntry, VendorMarker, WiringAction, WiringRecord,
};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorServiceConfig, VendorWarning};

/// Project-relative lockfile this backend pins (optional — NuGet only writes
/// it when `RestorePackagesWithLockFile`/`--use-lock-file` is set).
use crate::formats::nuget::lock::{locked_at, PACKAGES_LOCK};

/// Wiring-record discriminators. `nuget_config_source` carries the WHOLE-FILE
/// pre/post `nuget.config` snapshot (the authoritative revert record);
/// `nuget_config_mapping` is an audit record naming the mapping we added (its
/// revert is a no-op — the source record restores the file wholesale);
/// `nuget_lock_entry` carries the verbatim original `contentHash` so revert
/// restores it byte-identically.
pub(super) const CONFIG_SOURCE_WIRING_KIND: &str = "nuget_config_source";
const CONFIG_MAPPING_WIRING_KIND: &str = "nuget_config_mapping";
const LOCK_WIRING_KIND: &str = "nuget_lock_entry";
/// The folder of the patch in the block of the root `MODULE.bazel`
/// ([`crate::bazel::nuget`]): the revert takes that folder out of the
/// block, whatever the record says.
pub(super) const BAZEL_WIRING_KIND: &str = "nuget_bazel_feed";
/// The file of that block.
const MODULE_FILE: &str = crate::bazel::nuget::FILE;

/// `<uuid>/.gitignore`, exactly: re-include the vendored nupkg against the
/// user's ignore rules (VisualStudio.gitignore's `*.nupkg`), #1061.
const UUID_GITIGNORE: &str = "!*\n";

/// The implicit default public NuGet source, seeded as the catch-all target
/// when a from-scratch `<packageSourceMapping>` would otherwise have no
/// pre-existing source to fan `*` out to (a socket-only mapping NU1100s every
/// non-patched package). Mirrors `redirect::add_nuget_source`.
const NUGET_ORG_SOURCE_KEY: &str = "nuget.org";
const NUGET_ORG_SOURCE_URL: &str = "https://api.nuget.org/v3/index.json";

/// Normalize a NuGet version for the flat-container / registration path:
/// lowercase, drop build metadata (`+…`), strip per-segment leading zeros, pad
/// the numeric core to 3 parts, and drop a zero 4th (Revision) segment. Rust
/// twin of the patch service's TypeScript version normalizer; the
/// two MUST stay in sync so the vendored feed filename, the
/// `packageSourceMapping` version match, and the server-side registry paths
/// agree. Mirrors `NuGetVersion.ToNormalizedString().ToLowerInvariant()`.
pub(crate) fn normalize_nuget_version(version: &str) -> String {
    // Build metadata is not part of package identity — drop it first.
    let without_build = version.split_once('+').map_or(version, |(v, _)| v);
    // A pre-release tag (`-rc.1`) is preserved verbatim (only the numeric core
    // is normalized). The `-` and everything after it is the pre-release.
    let (core, pre) = match without_build.find('-') {
        Some(i) => (&without_build[..i], &without_build[i..]),
        None => (without_build, ""),
    };
    let mut parts: Vec<&str> = core
        .split('.')
        .map(|p| {
            // Strip leading zeros but keep at least one digit (`0`, `00` → `0`).
            let stripped = p.trim_start_matches('0');
            if stripped.is_empty() {
                "0"
            } else {
                stripped
            }
        })
        .collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    if parts.len() == 4 && parts[3] == "0" {
        parts.pop();
    }
    let mut normalized = parts.join(".");
    normalized.push_str(pre);
    if normalized.is_ascii() {
        normalized.make_ascii_lowercase();
        normalized
    } else {
        normalized.to_lowercase()
    }
}

/// A NuGet id/version token is safe to embed into an on-disk filename, an XML
/// attribute value (`nuget.config`), and a path segment. A real NuGet id is
/// `[A-Za-z0-9._-]` and a version is semver `[A-Za-z0-9.+-]`; anything else
/// (a quote, angle bracket, ampersand, slash, …) would be an XML/path
/// injection, so it is rejected fail-closed.
pub(crate) fn is_plain_nuget_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// The feed filename NuGet's local folder feed resolves for a package:
/// `<idLower>.<versionNorm>.nupkg`. The caller lowercases the id (its own
/// way); the version goes through [`normalize_nuget_version`].
pub(crate) fn nupkg_leaf(id_lower: &str, version: &str) -> String {
    format!("{id_lower}.{}.nupkg", normalize_nuget_version(version))
}

/// Where a rules_csharp hub has the package `id version_norm` in the folder
/// `uuid_dir_rel` of its patch: `<folder>/<idLower>/<version>`, the shape of
/// a folder feed. `nuget.config` names this folder for such a package.
fn hub_folder_rel(uuid_dir_rel: &str, id: &str, version_norm: &str) -> String {
    format!("{uuid_dir_rel}/{}/{version_norm}", id.to_lowercase())
}

/// Why a hub would not find `id version_norm` in the folder of its patch:
/// a lock that spells the version otherwise. rules_csharp asks a feed for
/// the lock's `resolved` as it is written, in lower case, and the folder
/// holds the version as NuGet normalizes it, which is what `dotnet restore`
/// writes into a lock.
fn spelled_otherwise<'a>(
    locks: impl IntoIterator<Item = (&'a str, &'a str)>,
    id: &str,
    version_norm: &str,
) -> Option<String> {
    locks.into_iter().find_map(|(rel, text)| {
        let doc = lock_value(text).ok()?;
        let spelled = crate::formats::nuget::lock::nuget_lock_entries(&doc)
            .filter(|entry| entry.id.eq_ignore_ascii_case(id))
            .map(|entry| entry.resolved)
            .find(|resolved| {
                normalize_nuget_version(resolved) == version_norm
                    && resolved.to_lowercase() != version_norm
            })?;
        Some(format!(
            "{rel} names {id} {spelled}, and a rules_csharp hub asks its feeds for the version as \
             the lock spells it, where the folder of the patch holds {version_norm}: run `dotnet \
             restore` so that the lock names {version_norm}"
        ))
    })
}

/// Everything [`vendor_nuget`] decides before it can first ask the patch
/// service: the coordinate guards, the no-op of an empty patch, the
/// nuget.config and packages.lock.json reads, and whether the feed already
/// serves an in-sync nupkg. The download plan evaluates the same function
/// ahead of the vendor loop ([`service_preflight`]).
struct NugetPrelude {
    name: String,
    version: String,
    version_norm: String,
    uuid_dir_rel: String,
    /// The folder `nuget.config` names for the patch: [`Self::uuid_dir_rel`],
    /// or below it `<idLower>/<versionNorm>` for a package of a
    /// rules_csharp hub, where a feed of the hub has it.
    feed_rel: String,
    copy_rel: String,
    uuid_dir: PathBuf,
    nupkg_path: PathBuf,
    source_key: String,
    /// What the block of the root `MODULE.bazel` holds beside the folder
    /// of the patch. `None`: the package has no folder there.
    feeds: Option<Feeds>,
    /// Why the block of a package that is wired for a hub can no longer
    /// be shown to work.
    hub_doubt: Option<String>,
    /// The folders of earlier patches of this package that `nuget.config`
    /// still names for a hub: this patch takes their place in the block.
    superseded: Vec<String>,
    /// The locks of the project as the gate of the block is asked about
    /// them ([`vendored`]).
    governed_rels: Vec<String>,
    config_path: Option<PathBuf>,
    config_text: Option<String>,
    /// Every lock the projects under the root restore into (#353, #514).
    locks: Vec<LockFile>,
    /// nuget.config already carries this uuid's source.
    config_wired: bool,
    /// ...and the committed nupkg plus the lock pin are in sync (the hot
    /// path, which never asks the service).
    in_sync: bool,
    /// Wired, the committed nupkg in sync, and a lock pins other bytes
    /// ([`pins_other_bytes`]): what the re-vendor's warning then says was
    /// stale.
    pin_stale: bool,
}

async fn nuget_prelude(
    purl: &str,
    project_root: &Path,
    record: &PatchRecord,
) -> Result<NugetPrelude, VendorOutcome> {
    // ── coordinates ──────────────────────────────────────────────────────
    let Some((name, version)) = parse_nuget_purl(purl) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("not a nuget purl: {purl}"),
        ));
    };
    let (name, version) = (name.to_string(), version.to_string());
    let (name, version) = (name.as_str(), version.as_str());
    // SECURITY: `uuid`, `name`, and `version` come from committed, tamper-able
    // manifest data. They key the uuid dir vendor creates and `--revert`
    // deletes, the vendored filename, and — via `nuget.config` — XML attribute
    // values. Reject anything but the plain NuGet token charset fail-closed
    // before any disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("nuget", &record.uuid) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("non-canonical patch uuid {:?}", record.uuid),
        ));
    };
    if !is_safe_single_segment(name)
        || !is_safe_single_segment(version)
        || !is_plain_nuget_token(name)
        || !is_plain_nuget_token(version)
    {
        return Err(refused(
            "unsafe_coordinates",
            format!("unsafe nuget coordinates `{name}` @ `{version}`"),
        ));
    }

    let id_lower = name.to_lowercase();
    let version_norm = normalize_nuget_version(version);
    let leaf = nupkg_leaf(&id_lower, version);
    let uuid_dir = project_root.join(&uuid_dir_rel);
    let nupkg_path = uuid_dir.join(&leaf);
    let source_key = crate::patch::redirect::generation::hosted_pin_name(&record.uuid);

    // The nupkg must survive the commit the vendored workflow ends with: a
    // rule ignoring the uuid dir itself can't be undone from inside it.
    if let Some((code, detail)) =
        super::npm_dir::ignored_root_refusal(project_root, &uuid_dir_rel).await
    {
        return Err(refused(code, detail));
    }

    // A patch with no files is meaningless to vendor: no-op success, no edits.
    if record.files.is_empty() {
        return Err(done(
            synthesized_result(purl, &nupkg_path, Vec::new(), true, None),
            None,
            Vec::new(),
        ));
    }

    let config_path = existing_config_path(project_root).await;
    let config_text: Option<String> = match &config_path {
        Some(p) => match read_regular_to_string(p).await {
            Ok(t) => Some(t),
            Err(e) => {
                return Err(refused(
                    "vendor_nuget_config_unreadable",
                    format!("unreadable {}: {e}", p.display()),
                ));
            }
        },
        None => None,
    };
    // Every lock a project under the root restores into: the root config
    // routes all of them, so each must be pinned with it (#353, #514).
    let governed = match super::nuget_config::governed_locks_on_disk(project_root) {
        Ok(governed) => governed,
        Err(e) => {
            return Err(refused(
                "vendor_nuget_lock_unreadable",
                format!("cannot list the project's NuGet locks: {e}"),
            ));
        }
    };
    if let Some((project, detail)) = governed.unresolved.first() {
        return Err(refused(
            "vendor_nuget_lock_path_unresolved",
            format!(
                "{project}: {detail}; the lock it restores into cannot be pinned, so {name} is \
                 not vendored (set a literal NuGetLockFilePath, or remove it)"
            ),
        ));
    }
    let mut locks: Vec<LockFile> = Vec::with_capacity(governed.locks.len());
    let governed_rels = governed.locks.clone();
    for rel in governed.locks {
        let path = project_root.join(&rel);
        match read_regular_to_string(&path).await {
            Ok(text) => locks.push(LockFile { rel, path, text }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(refused(
                    "vendor_nuget_lock_unreadable",
                    format!("unreadable {}: {e}", path.display()),
                ));
            }
        }
    }

    // The idempotent hot path's test (see `vendor_nuget`): a live
    // `<packageSources>` source under our key. A commented-out one — or the
    // key merely mentioned elsewhere — is not wiring NuGet reads.
    let sources = config_text
        .as_deref()
        .and_then(crate::formats::nuget::parse_config)
        .map(|parsed| parsed.sources)
        .unwrap_or_default();
    let named = sources.iter().find(|(key, _)| *key == source_key);
    let config_wired = named.is_some();
    // Where the package lies. A rules_csharp hub that reads a lock of the
    // project takes it from `<folder>/<idLower>/<version>/`, through the
    // block of the root MODULE.bazel; every other project keeps it in the
    // folder itself. A package that is wired stays where the config names
    // it, and only one that lies where a hub has it is the hub's.
    let nested = hub_folder_rel(&uuid_dir_rel, name, &version_norm);
    let for_hub = named.is_some_and(|(_, value)| *value == nested);
    // An earlier patch of this package keeps its source in the config (its
    // pattern is set aside): where that one lies as a hub has it, its
    // folder is one this patch supersedes.
    let below = format!("/{id_lower}/{version_norm}");
    let earlier = sources.iter().filter(|(key, _)| *key != source_key);
    let superseded: Vec<String> = earlier
        .filter_map(|(_, value)| value.strip_suffix(&below))
        .filter(|folder| {
            let uuid = folder.rsplit('/').next().unwrap_or_default();
            vendor_uuid_dir_rel("nuget", uuid).as_deref() == Some(*folder)
        })
        .map(str::to_string)
        .collect();
    let hub = match config_wired && !for_hub {
        true => Vendored::Plain,
        false => {
            let (root, rels) = (project_root.to_path_buf(), governed_rels.clone());
            run_blocking(move || vendored(&root, &rels)).await
        }
    };
    let hub = match hub {
        Vendored::Block(feeds) => match spelled_otherwise(texts(&locks), name, &version_norm) {
            Some(why) => Vendored::Declined(why),
            None => Vendored::Block(feeds),
        },
        hub => hub,
    };
    let (feeds, hub_doubt) = match hub {
        Vendored::Block(feeds) => (Some(feeds), None),
        Vendored::Declined(why) if for_hub => (None, Some(why)),
        // The caller's own refusal ([`bazel_refusals`]) comes first; this
        // one holds for every way in.
        Vendored::Declined(why) if !env_flag(ALLOW_IN_BAZEL_ENV) => {
            return Err(refused(VENDOR_DECLINED, declined_detail(&why)));
        }
        _ => (None, None),
    };
    let feed_rel = match for_hub || feeds.is_some() {
        true => nested,
        false => uuid_dir_rel.clone(),
    };
    let copy_rel = format!("{feed_rel}/{leaf}");
    let nupkg_path = project_root.join(&copy_rel);
    // The mapping routes every version of the id to this feed, which serves
    // only the patched one: a framework that locks another version could no
    // longer restore (NU1102). Refused before anything is wired (#593).
    if !config_wired {
        for lock in &locks {
            let Ok(doc) = lock_value(&lock.text) else {
                continue;
            };
            let others = crate::formats::nuget::lock::other_versions(&doc, name, &version_norm);
            if !others.is_empty() {
                return Err(refused(
                    "vendor_nuget_lock_other_version",
                    crate::formats::nuget::lock::other_versions_detail(
                        &lock.rel,
                        name,
                        &version_norm,
                        &others,
                    ),
                ));
            }
        }
    }
    let (in_sync, pin_stale) = if config_wired {
        // One guarded read of the committed nupkg serves both the member-hash
        // check and the lock's content-hash pin, which is only worth
        // computing when the artifact itself is in sync (a stale nupkg
        // rebuilds regardless of what the lock pins).
        let expected = read_zip_artifact(&nupkg_path)
            .await
            .filter(|bytes| zip_bytes_match_after_hashes(bytes, &record.files))
            .map(|bytes| sha512_base64_of(&bytes));
        match &expected {
            None => (false, false),
            Some(expected) => {
                // Pinned at our bytes, or no matching resolved entry at
                // all — the same absence `edit_lock` tolerates with a
                // warning on the first run. Treating absence as stale
                // would misreport "missing or stale; rebuilt" on every
                // rerun with nothing to actually pin.
                let lock_ok = locks.iter().all(|lock| {
                    lock_pinned(&lock.text, name, &version_norm, expected)
                        || matches!(
                            edit_lock(&lock.text, name, &version_norm, expected),
                            Ok(None)
                        )
                });
                let pin_stale = locks
                    .iter()
                    .any(|lock| pins_other_bytes(&lock.text, name, &version_norm, expected));
                (lock_ok, pin_stale)
            }
        }
    } else {
        (false, false)
    };
    Ok(NugetPrelude {
        name: name.to_string(),
        version: version.to_string(),
        version_norm,
        uuid_dir_rel,
        feed_rel,
        copy_rel,
        uuid_dir,
        nupkg_path,
        source_key,
        feeds,
        hub_doubt,
        superseded,
        governed_rels,
        config_path,
        config_text,
        locks,
        config_wired,
        in_sync,
        pin_stale,
    })
}

/// What a declined package is told after `why`, the reason of
/// [`vendored`]: what vendored mode would have needed, and the two ways on.
fn declined_detail(why: &str) -> String {
    format!(
        "{why}; vendored mode makes a rules_csharp hub take the committed package through a \
         block in the root {MODULE_FILE}, which it writes only where the checkout shows that the \
         block works, so it wrote nothing for this package; use `--mode hosted`, or pass \
         `--allow-vendored-in-bazel` to vendor the package as in a project without Bazel, which \
         the hub does not take: its build then fails"
    )
}

/// The NuGet `candidates` (`(purl, uuid)` pairs) that vendored mode
/// declines in the project at `project_root`, each with [`VENDOR_DECLINED`]
/// and the detail: those of a project whose lock a rules_csharp hub reads,
/// where the block cannot be shown to work ([`vendored`]) or a lock spells
/// the package's version otherwise ([`spelled_otherwise`]), unless the user
/// allowed it ([`ALLOW_IN_BAZEL_ENV`]). A package whose folder
/// `nuget.config` already names is let through: the run leaves the config
/// as it is. Read-only, and it starts no program.
pub(crate) async fn bazel_refusals<'a>(
    project_root: &Path,
    candidates: &[(&'a str, &str)],
) -> Vec<(&'a str, &'static str, String)> {
    if candidates.is_empty() || env_flag(ALLOW_IN_BAZEL_ENV) {
        return Vec::new();
    }
    let root = project_root.to_path_buf();
    let (hub, rels) = run_blocking(move || {
        // Outside a Bazel workspace nothing is declined: no lock is looked
        // for there.
        if crate::bazel::bazel_root(&root).is_none() {
            return (Vendored::Plain, Vec::new());
        }
        let governed = super::nuget_config::governed_locks_on_disk(&root);
        let rels = governed.map(|governed| governed.locks).unwrap_or_default();
        (vendored(&root, &rels), rels)
    })
    .await;
    // A hub whose block works still finds no package whose version a lock
    // spells otherwise ([`spelled_otherwise`]).
    let mut locks: Vec<(String, String)> = Vec::new();
    for rel in rels
        .into_iter()
        .filter(|_| matches!(hub, Vendored::Block(_)))
    {
        if let Ok(text) = read_regular_to_string(&project_root.join(&rel)).await {
            locks.push((rel, text));
        }
    }
    let why = |purl: &str| match &hub {
        Vendored::Plain => None,
        Vendored::Declined(why) => Some(why.clone()),
        Vendored::Block(_) => {
            let (id, version) = parse_nuget_purl(purl)?;
            let texts = locks
                .iter()
                .map(|(rel, text)| (rel.as_str(), text.as_str()));
            spelled_otherwise(texts, &id, &normalize_nuget_version(&version))
        }
    };
    if matches!(hub, Vendored::Plain) {
        return Vec::new();
    }
    let config = match existing_config_path(project_root).await {
        Some(path) => read_regular_to_string(&path).await.ok(),
        None => None,
    };
    let sources = config
        .as_deref()
        .and_then(crate::formats::nuget::parse_config);
    let sources = sources.map(|config| config.sources).unwrap_or_default();
    let wired = |uuid: &str| {
        let key = crate::patch::redirect::generation::hosted_pin_name(uuid);
        let folder = vendor_uuid_dir_rel("nuget", uuid);
        let names = |(named, value): &(String, String)| {
            *named == key && folder.as_ref().is_some_and(|dir| value.starts_with(dir))
        };
        sources.iter().any(names)
    };
    let declined = candidates.iter().filter(|(_, uuid)| !wired(uuid));
    declined
        .filter_map(|(purl, _)| Some((*purl, VENDOR_DECLINED, declined_detail(&why(purl)?))))
        .collect()
}

/// Keep the folder of a patch, `uuid_dir_rel`, in the block of the root
/// `MODULE.bazel`, which then holds what `feeds` holds now, without the
/// folders of `superseded`.
async fn keep_in_block(
    project_root: &Path,
    feeds: &Feeds,
    uuid_dir_rel: &str,
    superseded: &[String],
) -> Result<(), String> {
    let path = project_root.join(MODULE_FILE);
    let module = read_regular_to_string(&path)
        .await
        .map_err(|e| format!("unreadable {}: {e}", path.display()))?;
    let Some(kept) = with_folder(&module, feeds, uuid_dir_rel, superseded) else {
        return Err(format!(
            "the block that socket-patch keeps in {MODULE_FILE} was changed by hand"
        ));
    };
    if kept == module {
        return Ok(());
    }
    atomic_write_bytes_preserving_mode(&path, kept.as_bytes())
        .await
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// For a package that is wired for a hub: its folder in the block as the
/// hub's tag has it now, or the warning that the block was left as it is,
/// and why.
async fn block_refreshed(
    project_root: &Path,
    feeds: Option<&Feeds>,
    doubt: Option<String>,
    uuid_dir_rel: &str,
    superseded: &[String],
) -> Option<VendorWarning> {
    let why = match feeds {
        Some(feeds) => keep_in_block(project_root, feeds, uuid_dir_rel, superseded)
            .await
            .err(),
        None => doubt,
    }?;
    Some(VendorWarning::new(
        VENDOR_DECLINED,
        format!(
            "{why}; the block of {MODULE_FILE} was left as it is, and socket-patch can no longer \
             show that the Bazel build takes the committed package"
        ),
    ))
}

/// Whether [`vendor_nuget`] — a wet run with the service enabled — asks the
/// patch service for `record`: past every refusal it raises first and not
/// answered by the in-sync hot path. The vendor loop's download plan
/// consults this.
pub(crate) async fn service_preflight(
    purl: &str,
    project_root: &Path,
    record: &PatchRecord,
) -> Option<crate::api::client::PlannedDownload> {
    nuget_prelude(purl, project_root, record)
        .await
        .ok()
        .filter(|p| !p.in_sync)?;
    // `service_archive_copy` checks the archive's members against the
    // afterHashes before writing it verbatim.
    Some(crate::api::client::PlannedDownload {
        stage: Some(super::prestage::PrestageRecipe::verify_zip(
            super::common::ZipKind::Nupkg,
            &record.files,
        )),
        ..crate::api::client::PlannedDownload::archive(record.uuid.clone())
    })
}

/// Vendor a NuGet package: rebuild a patched `.nupkg` under
/// `.socket/vendor/nuget/<uuid>/`, wire `nuget.config` to serve it, and pin its
/// `contentHash` in `packages.lock.json` (see the module doc).
///
/// `installed_dir` is the crawler's package dir
/// (`~/.nuget/packages/<idLower>/<verLower>/` or the legacy
/// `packages/<Name>.<Version>/`), which holds the cached pristine `.nupkg` the
/// rebuild extracts from and against which the manifest's package-relative file
/// keys resolve.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_nuget(
    purl: &str,
    installed_dir: &Path,
    project_root: &Path,
    record: &PatchRecord,
    sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    force: bool,
    service: Option<&VendorServiceConfig>,
) -> VendorOutcome {
    let NugetPrelude {
        name,
        version,
        version_norm,
        uuid_dir_rel,
        feed_rel,
        copy_rel,
        uuid_dir,
        nupkg_path,
        source_key,
        feeds,
        hub_doubt,
        superseded,
        governed_rels,
        config_path,
        config_text,
        locks,
        config_wired,
        in_sync,
        pin_stale,
    } = match nuget_prelude(purl, project_root, record).await {
        Ok(prelude) => prelude,
        Err(outcome) => return outcome,
    };
    let (name, version) = (name.as_str(), version.as_str());

    // ── idempotent hot path ──────────────────────────────────────────────
    // nuget.config already carries our source, the committed nupkg already
    // hashes its patched entries, and the lock (if any) already pins that
    // nupkg → touch nothing, report AlreadyPatched. `entry` stays `None`: the
    // first run's ledger entry holds the only copy of the verbatim pre-vendor
    // originals, and re-recording here would clobber them.
    if config_wired {
        // A package of a hub: the block follows the hub's tag, wired or not.
        let block = match dry_run {
            true => None,
            false => {
                let feeds = feeds.as_ref();
                block_refreshed(project_root, feeds, hub_doubt, &uuid_dir_rel, &superseded).await
            }
        };
        if in_sync {
            // The warning keeps firing on re-runs until the stale copy is
            // gone (#352).
            let mut warnings: Vec<VendorWarning> = block.into_iter().collect();
            if let Some(bytes) = read_zip_artifact(&nupkg_path).await {
                let vendored = sha512_base64_of(&bytes);
                warnings
                    .extend(stale_global_package(installed_dir, name, version, &vendored).await);
            }
            // A dir vendored before the re-include existed gains it now.
            if !dry_run {
                let _ = write_uuid_gitignore(&uuid_dir).await;
            }
            return done(
                already_patched_result(purl, &nupkg_path, &record.files),
                None,
                warnings,
            );
        }
        // Wired but the committed nupkg is missing/stale: rebuild the ARTIFACT
        // only (and re-pin the lock at the rebuilt bytes). The config is
        // already correct and the full path would re-record the live vendored
        // fragments as `original`, breaking a later `--revert`.
        if !dry_run {
            let mut warnings: Vec<VendorWarning> = block.into_iter().collect();
            let (bytes, mut result) = match materialise_patched_nupkg(
                purl,
                installed_dir,
                &uuid_dir,
                &nupkg_path,
                name,
                version,
                record,
                sources,
                force,
                service,
                /*config_wired=*/ true,
                &mut warnings,
            )
            .await
            {
                Ok(pair) => pair,
                Err(outcome) => return *outcome,
            };
            if !result.success {
                return done(result, None, warnings);
            }
            result.package_path = nupkg_path.display().to_string();
            // Re-pin the lock at the rebuilt bytes (the config is untouched).
            // A failure here keeps the rebuilt artifact: the config (from the
            // first run) is still wired at this feed, so deleting the uuid dir
            // would leave a wired config pointing at nothing and brick every
            // restore.
            // The refreshed entry's only wiring: the re-pinned lock record,
            // `original: None` like any re-vendor of our own pin — the
            // caller's `carry_forward_wiring` (same uuid) fills the true
            // pre-vendor contentHash from the entry being replaced and
            // re-attaches the untouched config records.
            let mut wiring: Vec<WiringRecord> = Vec::new();
            let new_hash = sha512_base64_of(&bytes);
            // Locks already re-pinned, put back if a later one fails: the
            // projects must agree on one nupkg (the rebuilt artifact stays,
            // the config routes to it).
            let mut written: Vec<(&LockFile, &str)> = Vec::new();
            for lock in &locks {
                match edit_lock(&lock.text, name, &version_norm, &new_hash) {
                    Ok(Some(edit)) => {
                        LOCK_VALUE_MEMO.invalidate();
                        if let Err(e) =
                            atomic_write_bytes_preserving_mode(&lock.path, edit.text.as_bytes())
                                .await
                        {
                            unwind_locks(&written).await;
                            result.success = false;
                            result.error = Some(format!("failed to rewrite {}: {e}", lock.rel));
                            return done(result, None, warnings);
                        }
                        written.push((lock, lock.text.as_str()));
                        wiring.push(WiringRecord {
                            file: lock.rel.clone(),
                            kind: LOCK_WIRING_KIND.to_string(),
                            action: WiringAction::Rewritten,
                            key: Some(name.to_string()),
                            original: None,
                            new: Some(Value::String(new_hash.clone())),
                        });
                    }
                    Ok(None) => {}
                    Err(detail) => {
                        unwind_locks(&written).await;
                        result.success = false;
                        result.error = Some(format!("{}: {detail}", lock.rel));
                        return done(result, None, warnings);
                    }
                }
            }
            // What was stale: the nupkg, or only a lock's pin of it (what
            // `dotnet restore --force-evaluate` leaves over a global
            // packages folder that holds the upstream package).
            let detail = match pin_stale {
                true => format!(
                    "a lock pinned {name}@{version} to other bytes than the committed vendored \
                     nupkg's; rebuilt at {copy_rel} and pinned again (nuget.config untouched)"
                ),
                false => format!(
                    "the committed vendored nupkg for {name}@{version} was missing or stale; \
                     rebuilt at {copy_rel} (nuget.config untouched)"
                ),
            };
            warnings.push(VendorWarning::new("vendor_artifact_rebuilt", detail));
            // The copy that a restore would still take, as on the first
            // run and on an in-sync one (#352): after a `--force-evaluate`
            // this is the run that has to name it.
            warnings.extend(stale_global_package(installed_dir, name, version, &new_hash).await);
            // The rebuilt nupkg may differ byte-wise from the one the ledger
            // fingerprinted (a service ↔ local flip): hand back a refreshed
            // entry so the ledger sha256 and lock pin describe these bytes.
            let entry = nuget_entry(
                build_nuget_purl(name, version),
                record,
                copy_rel,
                &bytes,
                wiring,
            );
            return done(result, Some(entry), warnings);
        }
        // Dry runs fall through to the verify-only preview below.
    }

    if dry_run {
        if let Err(outcome) =
            super::service_fetch::preview_service(service, record, |bytes, dest| {
                super::registry_fetch::extract_zip(bytes, dest, false)
            })
            .await
        {
            return *outcome;
        }
        return done(
            super::common::preview_result(purl, &nupkg_path, &record.files),
            None,
            Vec::new(),
        );
    }

    // ── materialise the patched nupkg (service download) ──
    let mut warnings: Vec<VendorWarning> = Vec::new();
    let (nupkg_bytes, mut result) = match materialise_patched_nupkg(
        purl,
        installed_dir,
        &uuid_dir,
        &nupkg_path,
        name,
        version,
        record,
        sources,
        force,
        service,
        /*config_wired=*/ false,
        &mut warnings,
    )
    .await
    {
        Ok(pair) => pair,
        Err(outcome) => return *outcome,
    };
    if !result.success {
        // The rebuild left the result un-successful (and cleaned up its own
        // partial artifact); no project file was touched.
        return done(result, None, warnings);
    }
    result.package_path = nupkg_path.display().to_string();
    let new_hash = sha512_base64_of(&nupkg_bytes);

    // ── nuget.config wiring (runs after the artifact) ─────────────────────
    let inherited = super::nuget_config::inherited_sources(project_root).await;
    let built = match inherited.outside_refusal() {
        Some(refusal) => Err(refusal),
        None => build_config_edit_with(
            config_text.as_deref(),
            &inherited.keys,
            inherited.mapped,
            &source_key,
            &feed_rel,
            name,
        ),
    };
    let config_edit = match built {
        Ok(edit) => edit,
        Err(detail) => {
            let _ = remove_tree(&uuid_dir).await;
            prune_empty_vendor_levels(&uuid_dir).await;
            result.success = false;
            result.error = Some(detail);
            return done(result, None, warnings);
        }
    };
    let config_target = config_path
        .clone()
        .unwrap_or_else(|| project_root.join("nuget.config"));
    if let Err(e) =
        atomic_write_bytes_preserving_mode(&config_target, config_edit.new_text.as_bytes()).await
    {
        let _ = remove_tree(&uuid_dir).await;
        prune_empty_vendor_levels(&uuid_dir).await;
        result.success = false;
        result.error = Some(format!("failed to write {}: {e}", config_target.display()));
        return done(result, None, warnings);
    }

    if !config_edit.set_aside.is_empty() {
        warnings.push(VendorWarning::new(
            "vendor_nuget_mapping_set_aside",
            format!(
                "nuget.config also mapped {name} to {}; that pattern is commented out while the \
                 package is vendored, so the vendored feed alone serves it (vendor --revert \
                 restores it)",
                config_edit.set_aside.join(", ")
            ),
        ));
    }

    // ── packages.lock.json pinning (a failure here unwinds the config) ────
    let mut lock_records: Vec<WiringRecord> = Vec::new();
    // The locks already re-pinned, with their pre-vendor text, so a later
    // failure puts every one of them back with the config.
    let mut written: Vec<(&LockFile, &str)> = Vec::new();
    for lock in &locks {
        match edit_lock(&lock.text, name, &version_norm, &new_hash) {
            Ok(Some(edit)) => {
                LOCK_VALUE_MEMO.invalidate();
                if let Err(e) =
                    atomic_write_bytes_preserving_mode(&lock.path, edit.text.as_bytes()).await
                {
                    unwind_locks(&written).await;
                    unwind_config(&config_target, config_text.as_deref(), &uuid_dir).await;
                    result.success = false;
                    result.error = Some(format!("failed to write {}: {e}", lock.rel));
                    return done(result, None, warnings);
                }
                written.push((lock, lock.text.as_str()));
                lock_records.push(WiringRecord {
                    file: lock.rel.clone(),
                    kind: LOCK_WIRING_KIND.to_string(),
                    action: WiringAction::Rewritten,
                    key: Some(name.to_string()),
                    original: Some(Value::String(edit.original_hash)),
                    new: Some(Value::String(new_hash.clone())),
                });
            }
            Ok(None) => {
                // The lock names the id at our version but its resolution is
                // absent (a lock that never pinned this package) — the feed +
                // mapping still force it from our copy, just unpinned.
                warnings.push(VendorWarning::new(
                    "vendor_nuget_lock_entry_absent",
                    format!(
                        "{} has no resolved entry for {name} {version_norm}; the vendored feed \
                         still serves it but its contentHash is not pinned there",
                        lock.rel
                    ),
                ));
            }
            Err(detail) => {
                unwind_locks(&written).await;
                unwind_config(&config_target, config_text.as_deref(), &uuid_dir).await;
                result.success = false;
                result.error = Some(format!("{}: {detail}", lock.rel));
                return done(result, None, warnings);
            }
        }
    }
    // ── the block of a rules_csharp hub (a failure unwinds both) ─────────
    if let Some(first) = feeds {
        // As the hub's tag reads now: this run gave a config without a
        // package source its first one, and the next run reads the block's
        // sources from that file.
        let root = project_root.to_path_buf();
        let feeds = match run_blocking(move || vendored(&root, &governed_rels)).await {
            Vendored::Block(now) => now,
            _ => first,
        };
        let kept = keep_in_block(project_root, &feeds, &uuid_dir_rel, &superseded).await;
        if let Err(detail) = kept {
            unwind_locks(&written).await;
            unwind_config(&config_target, config_text.as_deref(), &uuid_dir).await;
            result.success = false;
            result.error = Some(detail);
            return done(result, None, warnings);
        }
        lock_records.push(WiringRecord {
            file: MODULE_FILE.to_string(),
            kind: BAZEL_WIRING_KIND.to_string(),
            action: WiringAction::Added,
            key: Some(uuid_dir_rel.clone()),
            original: None,
            new: None,
        });
    }
    if locks.is_empty() {
        warnings.push(VendorWarning::new(
            "vendor_nuget_no_lockfile",
            format!(
                "no project under the root restores into a {PACKAGES_LOCK} (or a \
                 packages.<Project>.lock.json); the vendored feed serves {name} from the patched \
                 copy but its contentHash is not pinned, so nothing rejects an unpatched copy \
                 restored from elsewhere (a warm global packages folder)"
            ),
        ));
    }

    // A warm global packages folder shadows the vendored feed (#352): the
    // crawler found the package there, extracted from other bytes.
    warnings.extend(stale_global_package(installed_dir, name, version, &new_hash).await);

    // ── marker + ledger entry ────────────────────────────────────────────
    let base_purl = build_nuget_purl(name, version);
    let marker = VendorMarker::new("nuget", &base_purl, record, vendored_at);
    write_marker_or_warn(&uuid_dir, &marker, &mut warnings).await;

    // The source record is the authoritative revert record: it carries the
    // whole-file pre/post config snapshot. When the config pre-existed it is a
    // `Rewritten` (revert restores `original`); when we created it, an `Added`
    // (revert deletes the file). The mapping record is audit-only.
    //
    // The ledger is committed, the config often is not (a CI step writes it
    // with a feed token): both snapshots go in without the config's
    // credentials, which the revert takes from the live file again.
    let created_config = config_text.is_none();
    // Both records name the config by its basename (nuget.config always sits
    // at the project root).
    let config_rel = config_target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "nuget.config".to_string());
    let source_record = WiringRecord {
        file: config_rel.clone(),
        kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
        action: if created_config {
            WiringAction::Added
        } else {
            WiringAction::Rewritten
        },
        key: Some(source_key.clone()),
        original: config_text
            .as_deref()
            .map(|text| Value::String(redact_config(text).0)),
        new: Some(Value::String(redact_config(&config_edit.new_text).0)),
    };
    let mapping_record = WiringRecord {
        file: config_rel,
        kind: CONFIG_MAPPING_WIRING_KIND.to_string(),
        action: WiringAction::Added,
        key: Some(name.to_string()),
        original: None,
        new: Some(Value::String(config_edit.mapping_fragment.clone())),
    };
    // Application order: config source, config mapping, the lock pin, then
    // the block of a hub. Revert runs them in reverse.
    let mut wiring = vec![source_record, mapping_record];
    wiring.extend(lock_records);

    let entry = nuget_entry(base_purl, record, copy_rel, &nupkg_bytes, wiring);

    done(result, Some(entry), warnings)
}

// ── warm global packages folder (#352) ──────────────────────────────────────

/// The `contentHash` NuGet recorded in `<dir>/.nupkg.metadata` when it
/// extracted a package into its global packages folder (`dir` is
/// `<folder>/<idLower>/<version>/`). `None` when there is none (not a
/// global-packages-folder dir, or unreadable).
pub async fn extracted_content_hash(dir: &Path) -> Option<String> {
    let text = read_regular_to_string(&dir.join(".nupkg.metadata"))
        .await
        .ok()?;
    let doc: Value = serde_json::from_str(crate::formats::text::strip_bom(&text)).ok()?;
    doc.get("contentHash")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Why and how to drop a stale copy of `id version` from NuGet's global
/// packages folder: NuGet restores a package already in that folder
/// without asking any source, so a patch that keeps the upstream id and
/// version is shadowed there — silently unpatched without a lock, NU1403
/// against the re-pinned lock with one. `how` names what now serves the
/// patch (the vendored feed, the Socket source).
pub fn stale_global_package_detail(id: &str, version: &str, dir: &Path, how: &str) -> String {
    format!(
        "{id} {version} is now served by {how}, but NuGet's global packages folder already holds \
         the UNPATCHED copy at {} — NuGet restores from that folder before asking any source, so \
         `dotnet restore` keeps the upstream bytes (or fails NU1403 against the re-pinned lock). \
         Delete that directory (NuGet downloads the patched package again on the next restore) \
         and run `dotnet restore`; `dotnet nuget locals global-packages --clear` works too, but \
         empties the WHOLE folder, every package of every project on this machine. Other \
         machines and CI runners that restore a cached global packages folder must drop that \
         entry too (key the CI cache on packages.lock.json with no \
         fallback restore key)",
        dir.display()
    )
}

/// The [`stale_global_package_detail`] warning of a vendored package, when
/// NuGet's global packages folder holds `installed_dir` extracted from
/// bytes other than the vendored nupkg's (`vendored_hash`, its
/// `contentHash`). Every wet path of [`vendor_nuget`] raises it, so the
/// warning keeps firing until the stale copy is gone.
async fn stale_global_package(
    installed_dir: &Path,
    id: &str,
    version: &str,
    vendored_hash: &str,
) -> Option<VendorWarning> {
    let cached = extracted_content_hash(installed_dir).await?;
    (cached != vendored_hash).then(|| {
        VendorWarning::new(
            "vendor_nuget_stale_global_package",
            stale_global_package_detail(id, version, installed_dir, "the vendored feed"),
        )
    })
}

/// The ledger entry for a vendored nupkg: `wiring` is the config + lock
/// records on a full vendor, only the re-pinned lock record on an
/// artifact-only rebuild (see the hot path).
fn nuget_entry(
    base_purl: String,
    record: &PatchRecord,
    copy_rel: String,
    nupkg_bytes: &[u8],
    wiring: Vec<WiringRecord>,
) -> VendorEntry {
    VendorEntry::new(
        "nuget".to_string(),
        base_purl,
        record.uuid.clone(),
        VendorArtifact {
            yarn_berry10c0: None,
            // A `.nupkg` is a single verifiable file; record its plain sha256
            // for tooling (harvest re-derives per-entry git hashes from the
            // zip, so the vendored copy is self-describing without a network).
            path: copy_rel,
            sha256: crate::utils::digest::sha256_hex_of(nupkg_bytes),
            size: Some(nupkg_bytes.len() as u64),
            platform_locked: None,
            file_inventory: None,
        },
        wiring,
    )
}

/// Revert a NuGet vendor entry: undo the lock pin, restore/delete the
/// `nuget.config`, and remove the validated uuid dir. Each fragment that no
/// longer looks like what vendor wrote — a hand edit, a `dotnet restore`
/// re-resolution, a newer vendor run — is left alone with a
/// `vendor_lock_entry_drifted` warning.
///
/// Drift-keep: when a record was left alone and a live wiring file (the
/// config) STILL names the uuid dir — tooling re-serialized `nuget.config`
/// so neither authored element matches verbatim, a truncated record over a
/// wired config — the artifact is kept and `kept_artifact` tells the caller
/// to keep the ledger entry too: under the exclusive `packageSourceMapping`
/// a source pointing at a gone dir bricks every cold restore. A config that
/// no longer references the dir has converged: the drift is warned about
/// and the artifact removed.
pub async fn revert_nuget(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_nuget_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_nuget`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion while the wiring restore runs unchanged.
pub async fn revert_nuget_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let dry_run = opts.dry_run;
    // SECURITY: state.json is committed and tamper-able; the uuid keys the
    // directory we are about to delete. Anything but the canonical uuid
    // grammar is rejected fail-closed before any disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("nuget", &entry.uuid) else {
        return RevertOutcome::failed(format!(
            "refusing revert: non-canonical patch uuid {:?}",
            entry.uuid
        ));
    };
    let Some((id, version)) = parse_nuget_purl(&entry.base_purl) else {
        return RevertOutcome::failed(format!("not a nuget purl: {}", entry.base_purl));
    };
    let package = OwnPackage {
        id: id.to_string(),
        version_norm: normalize_nuget_version(&version),
        source_key: crate::patch::redirect::generation::hosted_pin_name(&entry.uuid),
    };
    // The folder the config names: the patch's own, or the one below it
    // where a hub has the package, when the artifact lies there.
    let nested = hub_folder_rel(&uuid_dir_rel, &id, &package.version_norm);
    let for_hub = entry.artifact.path.starts_with(&format!("{nested}/"));
    let feed_rel = if for_hub { &nested } else { &uuid_dir_rel };
    // SECURITY: state.json is committed and tamper-able, and the records are
    // replayed one write at a time: every one of them is checked before the
    // first write, so a refused record leaves the whole entry untouched.
    for w in &entry.wiring {
        if let Some(why) = record_refusal(project_root, &package, w) {
            return RevertOutcome::failed(super::state::refused_record(entry, w, &why));
        }
    }
    // Nor beside a block that was changed by hand, which keeps the folder
    // of the patch: the hub would hold the committed package to the lock
    // that the revert restores, and the Bazel build would fail.
    if entry.wiring.iter().any(|w| w.kind == BAZEL_WIRING_KIND) {
        if let Err(why) = revert_block_record(project_root, &uuid_dir_rel, true).await {
            return RevertOutcome::failed(why);
        }
    }
    let mut warnings = Vec::new();

    // The lock pin may only go back to the upstream contentHash when
    // nuget.config stops routing the id to the vendored feed. A config that
    // will be left wired (drift-kept: it still names the feed) with the lock
    // reverted under it fails every restore NU1403 (#537), so its lock pin
    // is kept and the package stays consistently vendored. Decided up front
    // (a read-only preview of the config restore), so the lock still goes
    // first and a lock failure leaves the config wired for the retry.
    let mut config_still_routes = false;
    for w in entry
        .wiring
        .iter()
        .filter(|w| w.kind == CONFIG_SOURCE_WIRING_KIND)
    {
        if matches!(
            revert_config_record(project_root, feed_rel, &package, w, true).await,
            Ok(false)
        ) && config_references(project_root, &w.file, &uuid_dir_rel).await
        {
            config_still_routes = true;
        }
    }
    // Reverse application order: lock pin, then the (no-op) mapping audit
    // record, then the authoritative config restore. The block of a hub
    // goes after them all, below.
    for w in entry.wiring.iter().rev() {
        let restored = match w.kind.as_str() {
            // SECURITY: state.json is committed and tamper-able; the lock
            // path is joined under the root and written through, so only a
            // plain relative path is accepted (a `../`, an absolute path
            // would make the restore an arbitrary file write).
            LOCK_WIRING_KIND if !is_safe_multi_segment(&w.file) => Err(format!(
                "refusing revert: unsafe wiring file path {:?}",
                w.file
            )),
            LOCK_WIRING_KIND if config_still_routes => {
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!(
                        "{} still routes {} to the vendored feed, so its {} pin is kept",
                        entry
                            .wiring
                            .iter()
                            .find(|c| c.kind == CONFIG_SOURCE_WIRING_KIND)
                            .map_or("nuget.config", |c| c.file.as_str()),
                        w.key_label(),
                        w.file
                    ),
                ));
                continue;
            }
            LOCK_WIRING_KIND => {
                revert_lock_record(&project_root.join(&w.file), &package, w, dry_run).await
            }
            // Audit-only: the whole-file config restore lives on the source
            // record, so there is nothing to undo here.
            CONFIG_MAPPING_WIRING_KIND => Ok(true),
            CONFIG_SOURCE_WIRING_KIND => {
                revert_config_record(project_root, feed_rel, &package, w, dry_run).await
            }
            BAZEL_WIRING_KIND => continue,
            _ => {
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!("unrecognized wiring kind {:?}; fragment left alone", w.kind),
                ));
                continue;
            }
        };
        match restored {
            Ok(true) => {}
            Ok(false) => warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "{} no longer carries what vendor wrote for {}; left alone",
                    w.file,
                    w.key_label()
                ),
            )),
            Err(e) => {
                return RevertOutcome {
                    kept_artifact: false,
                    success: false,
                    warnings,
                    error: Some(e),
                };
            }
        }
    }

    // The block of a hub goes last, and only with the config's source: a
    // lock that failed above leaves it, so the build stays as it was for
    // the retry. A config that is left wired keeps its lock pin and its
    // package, and the hub takes that package through the block alone:
    // without it the hub would read the folder in `nuget.config` as the
    // URL of a feed, and the Bazel build would fail.
    if entry.wiring.iter().any(|w| w.kind == BAZEL_WIRING_KIND) {
        if config_still_routes {
            let config = entry
                .wiring
                .iter()
                .find(|c| c.kind == CONFIG_SOURCE_WIRING_KIND)
                .map_or("nuget.config", |c| c.file.as_str());
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "{config} still routes {id} to the vendored feed, so the block of \
                     {MODULE_FILE} is kept"
                ),
            ));
        } else if let Err(e) = revert_block_record(project_root, &uuid_dir_rel, dry_run).await {
            return RevertOutcome {
                kept_artifact: false,
                success: false,
                warnings,
                error: Some(e),
            };
        }
    }

    let outcome = RevertOutcome {
        kept_artifact: false,
        success: true,
        warnings,
        error: None,
    };
    // Drift-keep (see the fn doc): never delete a uuid dir a live wiring
    // file still routes NuGet at. Only the root-level basenames vendor
    // records are probed (a tampered `../` path is never read).
    let mut wired_files: Vec<&str> = entry
        .wiring
        .iter()
        .map(|w| w.file.as_str())
        .filter(|f| is_safe_single_segment(f))
        .collect();
    wired_files.sort_unstable();
    wired_files.dedup();
    let policy = KeepPolicy::OnDriftWhileReferenced(&wired_files);
    revert::finish(outcome, project_root, &uuid_dir_rel, opts, policy).await
}

/// Take the folder of a patch, `uuid_dir_rel`, out of the block of the
/// root `MODULE.bazel`: the block goes with its last folder. `Ok(true)` =
/// taken out (or would be on a dry run) / not there; `Err` = the block was
/// changed by hand, with the ways on, or a real I/O failure.
async fn revert_block_record(
    project_root: &Path,
    uuid_dir_rel: &str,
    dry_run: bool,
) -> Result<bool, String> {
    let path = project_root.join(MODULE_FILE);
    let module = match read_regular_to_string(&path).await {
        Ok(module) => module,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(format!("unreadable {}: {e}", path.display())),
    };
    let without = without_folder(&module, uuid_dir_rel).map_err(|line| {
        format!(
            "{MODULE_FILE}:{line}: the block that socket-patch keeps there was changed by hand, \
             so the folder of this patch stays in it and nothing was reverted: with the lock \
             restored, the Bazel build would fail on the committed package. Put the block back \
             as socket-patch wrote it, or delete it, and run this command again"
        )
    })?;
    if without != module && !dry_run {
        atomic_write_bytes_preserving_mode(&path, without.as_bytes())
            .await
            .map_err(|e| format!("failed to restore {}: {e}", path.display()))?;
    }
    Ok(true)
}

// ── materialisation (service download) ─────────────────────────

#[allow(clippy::too_many_arguments)]
async fn materialise_patched_nupkg(
    purl: &str,
    _installed_dir: &Path,
    uuid_dir: &Path,
    nupkg_path: &Path,
    name: &str,
    _version: &str,
    record: &PatchRecord,
    _sources: &PatchSources<'_>,
    _force: bool,
    service: Option<&VendorServiceConfig>,
    config_wired: bool,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(Vec<u8>, ApplyResult), Box<VendorOutcome>> {
    match service_archive_copy(
        service,
        record,
        name,
        super::common::ZipKind::Nupkg,
        warnings,
    )
    .await
    {
        Ok(bytes) => {
            let unwind = || async {
                if !config_wired {
                    let _ = remove_tree(uuid_dir).await;
                    prune_empty_vendor_levels(uuid_dir).await;
                }
            };
            if let Err(e) = write_nupkg(uuid_dir, nupkg_path, &bytes).await {
                unwind().await;
                return Err(Box::new(refused("vendor_prebuilt_write_failed", e)));
            }
            if let Err(refusal) = keep_nupkg_committable(uuid_dir, nupkg_path, warnings).await {
                unwind().await;
                return Err(Box::new(refusal));
            }
            Ok((
                bytes,
                already_patched_result(purl, nupkg_path, &record.files),
            ))
        }
        Err(outcome) => Err(outcome),
    }
}

/// Write `bytes` to `nupkg_path`, creating the uuid dir and its
/// re-including `.gitignore`. Errors are strings.
async fn write_nupkg(uuid_dir: &Path, nupkg_path: &Path, bytes: &[u8]) -> Result<(), String> {
    // The folder of the patch, or the one below it where a hub has the
    // package.
    let folder = nupkg_path.parent().unwrap_or(uuid_dir);
    tokio::fs::create_dir_all(folder)
        .await
        .map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    atomic_write_artifact(nupkg_path, bytes)
        .await
        .map_err(|e| format!("cannot write {}: {e}", nupkg_path.display()))?;
    write_uuid_gitignore(uuid_dir).await
}

/// Write `<uuid>/.gitignore` ([`UUID_GITIGNORE`]) unless it already holds
/// it, in either line ending: a `core.autocrlf` checkout spells it `!*\r\n`,
/// and rewriting that to LF would dirty the tree on every re-vendor.
async fn write_uuid_gitignore(uuid_dir: &Path) -> Result<(), String> {
    let path = uuid_dir.join(".gitignore");
    if read_regular_to_string(&path)
        .await
        .is_ok_and(|text| text.replace("\r\n", "\n") == UUID_GITIGNORE)
    {
        return Ok(());
    }
    crate::utils::fs::atomic_write_bytes(&path, UUID_GITIGNORE.as_bytes())
        .await
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Ask git whether it would commit the written nupkg and its `.gitignore`
/// (#1061), probing from the uuid dir. Still ignored refuses
/// `vendor_artifact_gitignored` (the caller unwinds); git failing to
/// answer is only a warning.
async fn keep_nupkg_committable(
    uuid_dir: &Path,
    nupkg_path: &Path,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(), VendorOutcome> {
    // From the uuid dir, with `/` between its parts: the file itself, or
    // below `<idLower>/<version>` where a hub has the package.
    let below = nupkg_path.strip_prefix(uuid_dir).unwrap_or(nupkg_path);
    let leaf = below.to_string_lossy().replace('\\', "/");
    let shown = nupkg_path.display().to_string();
    match super::npm_dir::gitignore_probe(uuid_dir, &[leaf, ".gitignore".to_string()]).await {
        Ok(Some(rules)) => Err(refused(
            super::npm_dir::GITIGNORED,
            super::npm_dir::gitignored_detail(&shown, &rules),
        )),
        Ok(None) => Ok(()),
        Err(why) => {
            warnings.push(VendorWarning::new(
                super::npm_dir::GITIGNORE_UNCHECKED,
                super::npm_dir::gitignore_unchecked_detail(&shown, &why),
            ));
            Ok(())
        }
    }
}

// ── nuget.config editing ───────────────────────────────────────────────────────

/// The planned config edit: the whole new file text plus the mapping fragment
/// (for the audit wiring record).
struct ConfigEdit {
    new_text: String,
    mapping_fragment: String,
    /// Sources whose exact pattern for the id was set aside (#462).
    set_aside: Vec<String>,
}

/// Resolve the existing config in NuGet's own probe order, or `None` when the
/// project has none.
async fn existing_config_path(project_root: &Path) -> Option<PathBuf> {
    for name in crate::patch::redirect::NUGET_CONFIG_FILE_NAMES {
        let p = project_root.join(name);
        // Answers from a group-committed run's capture: a config an earlier
        // package of this run created is not on disk yet.
        if crate::utils::fs::file_exists(&p).await {
            return Some(p);
        }
    }
    None
}

/// Build the wired `nuget.config` text. Creating from scratch seeds the default
/// nuget.org source so the load-bearing catch-all has a target; editing an
/// existing file inserts our source (and, only when no `packageSourceMapping`
/// existed, the catch-all over its pre-existing sources).
#[cfg(test)]
fn build_config_edit(
    original: Option<&str>,
    source_key: &str,
    source_rel: &str,
    patched_id: &str,
) -> Result<ConfigEdit, String> {
    // No inherited configs: the file-only reading the writer had before
    // #354 (its own tests cover the inherited sources).
    build_config_edit_with(original, &[], false, source_key, source_rel, patched_id)
}

/// [`build_config_edit`] over `inherited`: the source keys the configs NuGet
/// merges below this one define ([`super::nuget_config::inherited_source_keys`]).
/// A mapping created here must fan `*` out to them too — once any mapping
/// exists NuGet drops every source no pattern names, inherited ones
/// included (#354) — and nuget.org is only seeded when the inherited set
/// has it (or nothing): a parent that cleared nuget.org for a mirror keeps
/// that choice. When an inherited config maps packages already
/// (`inherited_mapped`), no catch-all is written at all: NuGet merges its
/// patterns, which already route everything else, and a `*` here would widen
/// a source it restricts.
fn build_config_edit_with(
    original: Option<&str>,
    inherited: &[String],
    inherited_mapped: bool,
    source_key: &str,
    source_rel: &str,
    patched_id: &str,
) -> Result<ConfigEdit, String> {
    let mapping_fragment = format!(
        "    <packageSource key=\"{source_key}\">\n      <package pattern=\"{patched_id}\" />\n    </packageSource>\n"
    );
    let seed_allowed = inherited.is_empty() || inherited.iter().any(|k| k == NUGET_ORG_SOURCE_KEY);
    match original {
        None => {
            // Fresh config: our source, and a mapping that routes the
            // patched id to us while `*` keeps everything else on the
            // sources NuGet inherits. nuget.org (the implicit default) is
            // seeded unless the inherited configs dropped it.
            let mut catch_all: Vec<String> = if inherited_mapped {
                Vec::new()
            } else {
                inherited.to_vec()
            };
            let mut sources = String::new();
            if seed_allowed && !inherited_mapped {
                sources.push_str(&format!(
                    "    <add key=\"{NUGET_ORG_SOURCE_KEY}\" value=\"{NUGET_ORG_SOURCE_URL}\" />\n"
                ));
                if !catch_all.iter().any(|k| k == NUGET_ORG_SOURCE_KEY) {
                    catch_all.insert(0, NUGET_ORG_SOURCE_KEY.to_string());
                }
            }
            sources.push_str(&format!(
                "    <add key=\"{source_key}\" value=\"{source_rel}\" />\n"
            ));
            let mut mapping = String::new();
            for key in &catch_all {
                mapping.push_str(&format!(
                    "    <packageSource key=\"{}\">\n      <package pattern=\"*\" />\n    </packageSource>\n",
                    crate::formats::nuget::xml_attribute(key)
                ));
            }
            mapping.push_str(&mapping_fragment);
            let text = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n\
                 {sources}  </packageSources>\n  <packageSourceMapping>\n{mapping}  \
                 </packageSourceMapping>\n</configuration>\n"
            );
            Ok(ConfigEdit {
                new_text: text,
                mapping_fragment,
                set_aside: Vec::new(),
            })
        }
        Some(text) => {
            // Keys and anchors come from the one `nuget.config` reader that
            // hosted, restore and VEX use. NuGet never reads a comment, CDATA
            // or an element outside `configuration/<section>`: a commented-out
            // section must not capture an insert (the wired source would be
            // invisible and restore would silently serve the UNPATCHED
            // package), and a commented-out `<add>` must not become a
            // catch-all target (the mapping would fan `*` out to a source that
            // does not exist). Malformed XML or a repeated section has no
            // single live anchor, so it is refused rather than guessed at.
            let parsed = parse_wirable_config(text)?;
            // Whether we are about to CREATE the mapping section (vs. extend an
            // existing one) — decided against the pre-edit text. An empty
            // self-closing `<packageSourceMapping />` maps nothing, so it is
            // created (expanded in place) too.
            let creating_mapping = parsed
                .source_mapping
                .as_ref()
                .is_none_or(|section| section.close_start.is_none());
            // The pre-existing sources the catch-all fans `*` out to. When the
            // config has NONE and we are creating a mapping from scratch, a
            // socket-only mapping would NU1100 every other package, so seed the
            // implicit default nuget.org source and map `*` to it. "Already
            // present" is decided by the parsed source keys ALONE: a whole-file
            // "nuget.org" probe is satisfied by text that defines no source (a
            // defaultPushSource URL, a <disabledPackageSources> entry), and
            // suppressing the seed on it recreates the exact socket-only
            // mapping the seed exists to prevent. Mirrors
            // redirect::add_nuget_source.
            let mut catch_all_keys: Vec<String> = Vec::new();
            for (key, _) in &parsed.sources {
                if !catch_all_keys.contains(key) {
                    catch_all_keys.push(key.clone());
                }
            }
            let own_sources = !catch_all_keys.is_empty();
            // NuGet merges the inherited sources under this file's unless it
            // `<clear />`s them; the catch-all must name them too (#354).
            let inherited: &[String] = if parsed.sources_cleared {
                &[]
            } else {
                inherited
            };
            for key in inherited {
                if !catch_all_keys.contains(key) {
                    catch_all_keys.push(key.clone());
                }
            }
            let seed_nuget_org = creating_mapping
                && !own_sources
                && !inherited_mapped
                && (inherited.is_empty() || inherited.iter().any(|k| k == NUGET_ORG_SOURCE_KEY));
            if inherited_mapped {
                catch_all_keys.clear();
            }

            let source_add = format!("    <add key=\"{source_key}\" value=\"{source_rel}\" />\n");
            let org_add = format!(
                "    <add key=\"{NUGET_ORG_SOURCE_KEY}\" value=\"{NUGET_ORG_SOURCE_URL}\" />\n"
            );
            // The sources we inject: the seeded nuget.org (when needed) then our
            // vendored source.
            let injected_sources = if seed_nuget_org {
                if !catch_all_keys.iter().any(|k| k == NUGET_ORG_SOURCE_KEY) {
                    catch_all_keys.push(NUGET_ORG_SOURCE_KEY.to_string());
                }
                format!("{org_add}{source_add}")
            } else {
                source_add
            };
            // 1. Insert into <packageSources> (or create the section). A
            //    self-closing `<packageSources />` carries no children, so
            //    expand it in place into an open/close pair rather than leaving
            //    it dangling beside a duplicate element.
            let no_root = || "nuget.config has no </configuration> to edit".to_string();
            let with_source = match &parsed.package_sources {
                Some(section) => {
                    insert_children(text, section, "packageSources", &injected_sources)
                }
                None => {
                    let root = parsed.configuration.as_ref().ok_or_else(no_root)?;
                    let block =
                        format!("  <packageSources>\n{injected_sources}  </packageSources>\n");
                    insert_before_close(text, root, &block).ok_or_else(no_root)?
                }
            };
            // 2. Mapping: extend an existing section, or create one over the
            //    pre-existing sources (the load-bearing catch-all). Step 1
            //    shifted the offsets, so the edited text is re-read through
            //    the same tokenizer.
            let updated = parse_wirable_config(&with_source)?;
            let new_text = if !creating_mapping {
                let section = updated.source_mapping.as_ref().ok_or_else(|| {
                    "could not locate </packageSourceMapping> to insert the mapping".to_string()
                })?;
                insert_children(
                    &with_source,
                    section,
                    "packageSourceMapping",
                    &mapping_fragment,
                )
            } else {
                let mut inner = String::new();
                for key in &catch_all_keys {
                    inner.push_str(&format!(
                        "    <packageSource key=\"{}\">\n      <package pattern=\"*\" />\n    </packageSource>\n",
                        crate::formats::nuget::xml_attribute(key)
                    ));
                }
                inner.push_str(&mapping_fragment);
                match &updated.source_mapping {
                    Some(section) => {
                        insert_children(&with_source, section, "packageSourceMapping", &inner)
                    }
                    None => {
                        let block =
                            format!("  <packageSourceMapping>\n{inner}  </packageSourceMapping>\n");
                        updated
                            .configuration
                            .as_ref()
                            .and_then(|root| insert_before_close(&with_source, root, &block))
                            .ok_or_else(|| {
                                "could not locate </configuration> to insert a packageSourceMapping section"
                                    .to_string()
                            })?
                    }
                }
            };
            // Another source naming the id exactly ties with ours, and NuGet
            // takes the package from whichever answers first (#462): that
            // pattern is set aside in a comment while we are wired. The
            // whole-file revert restores it, and so does the excision.
            let wired = parse_wirable_config(&new_text)?;
            let (new_text, set_aside) = crate::formats::nuget::set_aside_competing_patterns(
                &new_text, &wired, source_key, patched_id,
            )?;
            Ok(ConfigEdit {
                new_text,
                mapping_fragment,
                set_aside,
            })
        }
    }
}

/// `text` through [`crate::formats::nuget::parse_config`], or the refusal
/// when it has no single live layout to wire into.
fn parse_wirable_config(text: &str) -> Result<crate::formats::nuget::NugetConfig, String> {
    crate::formats::nuget::parse_config(text)
        .filter(|parsed| !parsed.repeated_sections)
        .ok_or_else(|| {
            "nuget.config has malformed XML or a repeated section; not wired".to_string()
        })
}

/// Insert `children` (newline-terminated lines) as the last children of
/// `section`, or expand a self-closing `section` in place (its attributes
/// kept) into an open/close pair holding them.
fn insert_children(
    text: &str,
    section: &crate::formats::nuget::ConfigSection,
    name: &str,
    children: &str,
) -> String {
    if let Some(out) = insert_before_close(text, section, children) {
        return out;
    }
    let head = text[section.open.start..section.open.end - 2].trim_end();
    let mut out = String::with_capacity(text.len() + children.len() + 2 * name.len() + 8);
    out.push_str(&text[..section.open.start]);
    out.push_str(&format!("{head}>\n{children}  </{name}>"));
    out.push_str(&text[section.open.end..]);
    out
}

/// Insert `insertion` (newline-terminated lines) at the start of the line
/// holding `section`'s close tag, so it lands indented like its siblings, or
/// right before the close tag when other markup shares its line (a section
/// opened and closed on one line still receives it inside). `None` for a
/// self-closing section.
fn insert_before_close(
    text: &str,
    section: &crate::formats::nuget::ConfigSection,
    insertion: &str,
) -> Option<String> {
    let close = section.close_start?;
    let line_start = text[..close].rfind('\n').map(|n| n + 1).unwrap_or(0);
    let at = if text[line_start..close].trim().is_empty() {
        line_start
    } else {
        close
    };
    let mut out = String::with_capacity(text.len() + insertion.len());
    out.push_str(&text[..at]);
    out.push_str(insertion);
    out.push_str(&text[at..]);
    Some(out)
}

/// Revert our `nuget.config` wiring. `Ok(true)` = reverted (or would be on dry
/// run) / already gone; `Ok(false)` = drifted (the live config no longer carries
/// our source key), left alone; `Err` = a real I/O failure.
///
/// FRAGMENT-LEVEL: the whole-file `w.original` restore (or, for a config we
/// created, deleting the file) is only taken on the provably-safe fast path
/// where the live config is still what we wrote (`w.new`), so nothing else
/// has changed, AND the two snapshots differ by nothing but the lines this
/// backend adds ([`only_adds_our_lines`]) — the ledger is committed, so its
/// snapshots are not trusted to say what the config was. Both snapshots are
/// recorded without the config's credentials ([`redact_config`]): the live
/// file is compared in the same form and supplies them to the restore.
/// Otherwise — a sibling patch added its own
/// `<add>`/`<packageSource>`, or the user hand-edited AFTER vendoring — we
/// surgically excise ONLY the two elements we authored (our source `<add>` line
/// and our `<packageSource key="…">` mapping block, both anchored on our
/// `source_key` so they are matched verbatim) and leave every other byte
/// intact. The catch-all mappings a fresh section may carry are left in place:
/// on the fast path they vanish with the whole-file restore, and when a sibling
/// is present they are load-bearing for it. A config that no longer carries our
/// source key at all is third-party state, left alone with a drift warning.
async fn revert_config_record(
    project_root: &Path,
    uuid_dir_rel: &str,
    package: &OwnPackage,
    w: &WiringRecord,
    dry_run: bool,
) -> Result<bool, String> {
    // SECURITY: state.json is committed and tamper-able; `w.file` is joined
    // under the project root and then written through. Vendor only ever
    // records a root-level config basename, so anything else — a `../`, an
    // absolute path — would turn the whole-file restore into an arbitrary
    // file overwrite/delete. Rejected fail-closed, like the uuid above.
    if !is_safe_single_segment(&w.file) {
        return Err(format!(
            "refusing revert: unsafe wiring file path {:?}",
            w.file
        ));
    }
    let config_path = project_root.join(&w.file);
    let Some(source_key) = w.key.as_deref() else {
        return Ok(false);
    };
    let live = match read_regular_to_string(&config_path).await {
        Ok(live) => live,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Already gone — nothing to restore (we created it and it is gone,
            // or a prior revert removed it). Treat as done.
            return Ok(true);
        }
        Err(e) => return Err(format!("unreadable {}: {e}", config_path.display())),
    };

    // (a) What we wrote, up to line endings → the whole-file restore/delete
    //     is provably safe (nothing changed since vendoring). A
    //     `core.autocrlf` checkout (Git for Windows' default) hands back
    //     our LF text as CRLF; that is git's encoding, not an edit (#537).
    //     The snapshots are compared and applied without credentials (an
    //     older ledger's are dropped here too).
    let (live_plain, credentials) = redact_config(&live);
    let snapshot = |value: &Option<Value>| match value {
        Some(Value::String(text)) => Some(redact_config(text).0),
        _ => None,
    };
    let (original, new) = (snapshot(&w.original), snapshot(&w.new));
    let restored = new
        .as_deref()
        .filter(|new| eol_eq(new.as_bytes(), live_plain.as_bytes()))
        .filter(|new| only_adds_our_lines(original.as_deref(), new, package, uuid_dir_rel))
        .and_then(|new| match &original {
            // Pre-existed → restore the original, verbatim when the live
            // file still has the line endings we wrote, else spelled in the
            // live file's (the checkout converted it).
            Some(original) => {
                let original = if new == live_plain {
                    original.clone()
                } else {
                    respell(original, terminator(&live))
                };
                restore_credentials(&original, &credentials).map(Some)
            }
            // Created by us → delete the file.
            None => Some(None),
        });
    if let Some(restored) = restored {
        if dry_run {
            return Ok(true);
        }
        match restored {
            Some(restored) => {
                atomic_write_bytes_preserving_mode(&config_path, restored.as_bytes())
                    .await
                    .map_err(|e| format!("failed to restore {}: {e}", config_path.display()))?;
            }
            None => match crate::utils::fs::remove_file(&config_path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("failed to remove {}: {e}", config_path.display())),
            },
        }
        return Ok(true);
    }

    // (b) The file diverged but our source is still present → excise ONLY our
    //     two authored elements. Both are reproduced verbatim from the source
    //     key + uuid dir (the source `<add>`) and matched structurally by our
    //     source key (the mapping `<packageSource>`).
    // Vendor inserts LF lines, even into a CRLF file (which then has
    // mixed endings until git converts it), so the LF spelling is tried
    // first, then the file's own terminator (a `core.autocrlf` checkout).
    let spelled = |nl: &str| {
        (
            format!("    <add key=\"{source_key}\" value=\"{uuid_dir_rel}\" />{nl}"),
            excise_source_mapping(&live, source_key, nl),
        )
    };
    let lf = spelled("\n");
    let (source_add, mapping_block) =
        if live.contains(&lf.0) || lf.1.is_some() || terminator(&live) == "\n" {
            lf
        } else {
            spelled(terminator(&live))
        };
    if !live.contains(&source_add) && mapping_block.is_none() {
        // (c) Neither authored element is present verbatim → drift, leave alone.
        return Ok(false);
    }
    if dry_run {
        return Ok(true);
    }
    // The patterns vendor set aside go back first (#462).
    let mut out =
        crate::formats::nuget::restore_set_aside(&live, source_key).replacen(&source_add, "", 1);
    if let Some(block) = mapping_block {
        out = out.replacen(&block, "", 1);
    }
    atomic_write_bytes_preserving_mode(&config_path, out.as_bytes())
        .await
        .map_err(|e| {
            format!(
                "failed to excise the vendored source from {}: {e}",
                config_path.display()
            )
        })?;
    Ok(true)
}

/// Whether the project-root config `file` (a recorded wiring basename)
/// still names the vendored feed dir `uuid_dir_rel`. An unsafe or
/// unreadable file answers yes: when in doubt the lock pin is kept with
/// the config that may route to it. A backslashed or entity-escaped
/// spelling counts ([`crate::utils::path_spelling::mentions_path`]).
async fn config_references(project_root: &Path, file: &str, uuid_dir_rel: &str) -> bool {
    if !is_safe_single_segment(file) {
        return true;
    }
    match read_regular_to_string(&project_root.join(file)).await {
        Ok(text) => crate::utils::path_spelling::mentions_path(&text, uuid_dir_rel),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The exact `<packageSource key="{source_key}"> … </packageSource>\n` block we
/// authored in the mapping section, if present verbatim in `config`. Anchored on
/// our source key and closed at the first `</packageSource>` after it, then
/// extended through the trailing newline so the excision leaves no blank line.
/// `None` when our mapping block is absent (already reverted, or edited).
/// `nl` is the config's line terminator ([`terminator`]): a `core.autocrlf`
/// checkout spells our LF block in CRLF.
fn excise_source_mapping(config: &str, source_key: &str, nl: &str) -> Option<String> {
    let open = format!("    <packageSource key=\"{source_key}\">{nl}");
    let open_at = config.find(&open)?;
    let close = format!("    </packageSource>{nl}");
    let rel_close = config[open_at..].find(&close)?;
    let end = open_at + rel_close + close.len();
    Some(config[open_at..end].to_string())
}

// ── what a ledger record may say ────────────────────────────────────────────────

/// The package a ledger entry vendors, for checking its records.
struct OwnPackage {
    id: String,
    /// [`normalize_nuget_version`] of the vendored version.
    version_norm: String,
    /// The key of this patch's source in `nuget.config`.
    source_key: String,
}

/// Why a record is not one [`vendor_nuget`] writes for `package`. The
/// ledger is committed, so a checkout can carry any ledger, and the revert
/// replays these records as writes: the config record deletes or rewrites
/// the file it names and excises the source its key names, and the lock
/// record swaps one quoted value for another wherever it stands in the file
/// it names. So the config record names a NuGet config and this patch's own
/// source, and the lock record names a NuGet lock and holds two
/// contentHashes.
fn record_refusal(project_root: &Path, package: &OwnPackage, w: &WiringRecord) -> Option<String> {
    let unsafe_path = || Some(format!("names an unsafe wiring file path {:?}", w.file));
    match w.kind.as_str() {
        CONFIG_SOURCE_WIRING_KIND => {
            if !is_safe_single_segment(&w.file) {
                return unsafe_path();
            }
            if !crate::patch::redirect::NUGET_CONFIG_FILE_NAMES.contains(&w.file.as_str()) {
                return Some("names a file that is not the project's NuGet config".to_string());
            }
            w.key
                .as_deref()
                .is_some_and(|key| key != package.source_key)
                .then(|| {
                    format!(
                        "names a package source that is not this patch's ({})",
                        package.source_key
                    )
                })
        }
        BAZEL_WIRING_KIND => (w.file != MODULE_FILE)
            .then(|| format!("names a file that is not the root {MODULE_FILE}")),
        LOCK_WIRING_KIND => {
            if !is_safe_multi_segment(&w.file) {
                return unsafe_path();
            }
            let hashes = [&w.original, &w.new]
                .into_iter()
                .flatten()
                .all(|value| value.as_str().is_some_and(is_content_hash));
            if !hashes {
                return Some("swaps a value that is not a package contentHash".to_string());
            }
            ledger_lock_file_refusal(project_root, &w.file)
        }
        _ => None,
    }
}

/// A `packages.lock.json` contentHash: the base64 of a digest. Nothing in
/// it can end the JSON string it is spliced into.
fn is_content_hash(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// Why `file` is not a lock a `nuget_lock_entry` record names: vendoring
/// pins the locks the projects under the root restore into
/// ([`super::nuget_config::governed_locks_on_disk`]) — a
/// `packages.lock.json` or `packages.<Project>.lock.json` beside a project
/// (never in a hidden directory, which the project walk skips), or the
/// file a project's `NuGetLockFilePath` names.
pub(super) fn ledger_lock_file_refusal(project_root: &Path, file: &str) -> Option<String> {
    let name = file.rsplit('/').next().unwrap_or(file).to_ascii_lowercase();
    let named =
        name == PACKAGES_LOCK || (name.starts_with("packages.") && name.ends_with(".lock.json"));
    let hidden = file.split('/').any(|level| level.starts_with('.'));
    if named && !hidden {
        return None;
    }
    let governed = super::nuget_config::governed_locks_on_disk(project_root)
        .map(|governed| governed.locks)
        .unwrap_or_default();
    (!governed.iter().any(|rel| rel == file)).then(|| {
        "names a file that is not a NuGet lock a project under the root restores into".to_string()
    })
}

/// What stands in the ledger for a credential of `nuget.config`.
const REDACTED: &str = "socket-patch:redacted";

/// The credential-bearing spans of a `nuget.config`: everything inside
/// `<packageSourceCredentials>` and `<apikeys>`, the `value` of any `<add>`
/// whose key mentions a password (`http_proxy.password`), and the
/// `user:secret` of a URL.
fn credential_spans(text: &str) -> Vec<std::ops::Range<usize>> {
    use regex::Regex;
    use std::sync::LazyLock;
    static SECTION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?is)(<(?:packageSourceCredentials|apikeys)\b[^>]*>)(.*?)</(?:packageSourceCredentials|apikeys)\s*>",
        )
        .expect("valid regex")
    });
    static ADD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<add\b[^<>]*>").expect("valid regex"));
    static PASSWORD_KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bkey\s*=\s*(?:"[^"]*password[^"]*"|'[^']*password[^']*')"#)
            .expect("valid regex")
    });
    static VALUE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("valid regex")
    });
    static USERINFO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"://([^/\s"'<>@]+)@"#).expect("valid regex"));
    // Most configs hold none: one pass says so.
    static ANY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)@|password|packageSourceCredentials|apikeys").expect("valid regex")
    });
    if !ANY.is_match(text) {
        return Vec::new();
    }

    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    spans.extend(
        SECTION
            .captures_iter(text)
            // A self-closing section holds nothing.
            .filter(|section| !section[1].ends_with("/>"))
            .filter_map(|section| section.get(2))
            .map(|inner| inner.range()),
    );
    for add in ADD.find_iter(text) {
        if !PASSWORD_KEY.is_match(add.as_str()) {
            continue;
        }
        let value = VALUE
            .captures(add.as_str())
            .and_then(|value| value.get(1).or_else(|| value.get(2)));
        spans.extend(value.map(|value| add.start() + value.start()..add.start() + value.end()));
    }
    spans.extend(
        USERINFO
            .captures_iter(text)
            .filter_map(|url| url.get(1))
            .map(|userinfo| userinfo.range()),
    );
    spans.retain(|span| !span.is_empty());
    spans.sort_by_key(|span| (span.start, std::cmp::Reverse(span.end)));
    // Outermost first: a span inside one already taken is part of it.
    let mut end = 0;
    spans.retain(|span| {
        let outer = span.start >= end;
        if outer {
            end = span.end;
        }
        outer
    });
    spans
}

/// `text` with each credential replaced by [`REDACTED`], and the
/// credentials in document order. The ledger only ever holds the first
/// half; [`restore_credentials`] puts the second back.
fn redact_config(text: &str) -> (String, Vec<&str>) {
    let mut redacted = String::with_capacity(text.len());
    let mut credentials = Vec::new();
    let mut at = 0;
    for span in credential_spans(text) {
        redacted.push_str(&text[at..span.start]);
        redacted.push_str(REDACTED);
        credentials.push(&text[span.clone()]);
        at = span.end;
    }
    redacted.push_str(&text[at..]);
    (redacted, credentials)
}

/// Drop the credentials from every `nuget.config` snapshot of a serialized
/// ledger, on its way to disk: an entry recorded before the snapshots were
/// redacted (and carried through this run untouched) stops holding them
/// the next time the ledger is written.
pub(super) fn redact_ledger(ledger: &mut Value) {
    for record in super::ledger_snapshots::records_mut(ledger) {
        if record.get("kind").and_then(Value::as_str) != Some(CONFIG_SOURCE_WIRING_KIND) {
            continue;
        }
        for snapshot in ["original", "new"] {
            if let Some(Value::String(text)) = record.get_mut(snapshot) {
                let redacted = redact_config(text).0;
                *text = redacted;
            }
        }
    }
}

/// A [`redact_config`] text with `credentials` back in place, or `None`
/// when it does not hold exactly one [`REDACTED`] for each.
fn restore_credentials(redacted: &str, credentials: &[&str]) -> Option<String> {
    let mut parts = redacted.split(REDACTED);
    let mut restored = parts.next()?.to_string();
    let mut credentials = credentials.iter();
    for part in parts {
        restored.push_str(credentials.next()?);
        restored.push_str(part);
    }
    credentials.next().is_none().then_some(restored)
}

/// Whether `new` is `original` with nothing but lines this backend writes
/// added to it ([`build_config_edit_with`]): this patch's source and
/// mapping, and the scaffold a config without one gets — a
/// `<packageSources>` or `<packageSourceMapping>` section, the nuget.org
/// seed, and a catch-all mapping for every source there was. `original` is
/// `None` for a config vendoring created, whose every line is such a line.
///
/// The whole-file restore puts `original` back, so this is what makes it
/// the undo of the vendoring and nothing more: a ledger whose snapshots
/// differ in any other way (a source it adds or drops, a setting, a
/// pattern) is not followed. The one line the edit changes in place and
/// this still recognizes is an empty self-closing section on a line of its
/// own, opened to take the scaffold; any other in-place change (a
/// competing pattern set aside, a section sharing its line) is undone
/// element by element instead.
fn only_adds_our_lines(
    original: Option<&str>,
    new: &str,
    package: &OwnPackage,
    uuid_dir_rel: &str,
) -> bool {
    let sources: Vec<String> = match original {
        None => Vec::new(),
        Some(text) => match crate::formats::nuget::parse_config(text) {
            Some(config) => config.sources.into_iter().map(|(key, _)| key).collect(),
            None => return false,
        },
    };
    // A section is ours to fill with scaffold when the config had none, or
    // had it empty and self-closing (opened in place below).
    let had =
        |section: &str| original.is_some_and(|text| text.to_ascii_lowercase().contains(section));
    let mut created_sources = !had("packagesources");
    let mut created_mapping = !had("packagesourcemapping");
    let our_source = format!(
        "<add key=\"{}\" value=\"{uuid_dir_rel}\" />",
        package.source_key
    );
    let seed = format!("<add key=\"{NUGET_ORG_SOURCE_KEY}\" value=\"{NUGET_ORG_SOURCE_URL}\" />");
    let our_pattern = format!("<package pattern=\"{}\" />", package.id);
    let kept: Vec<&str> = original
        .map(|text| text.lines().collect())
        .unwrap_or_default();
    let mut next = 0;
    // What the added lines hold, judged once the whole file is read (a
    // section opened further down decides about a line above it).
    let (mut wired, mut seeded, mut sources_scaffold, mut mapping_scaffold) =
        (false, false, false, false);
    let mut catch_alls: Vec<&str> = Vec::new();
    for line in new.lines() {
        if kept.get(next) == Some(&line) {
            next += 1;
            continue;
        }
        // An empty self-closing section, opened where it stood.
        let opened = kept.get(next).and_then(|kept| {
            let head = kept.trim_end().strip_suffix("/>")?.trim_end();
            (line.trim_end() == format!("{head}>")).then_some(head.trim_start())
        });
        match opened {
            Some("<packageSources") => created_sources = true,
            Some("<packageSourceMapping") => created_mapping = true,
            _ => {}
        }
        if matches!(opened, Some("<packageSources" | "<packageSourceMapping")) {
            next += 1;
            continue;
        }
        let line = line.trim();
        if line == our_source {
            wired = true;
        } else if line == seed {
            seeded = true;
        } else if matches!(line, "<packageSources>" | "</packageSources>") {
            sources_scaffold = true;
        } else if matches!(
            line,
            "<packageSourceMapping>" | "</packageSourceMapping>" | "<package pattern=\"*\" />"
        ) {
            mapping_scaffold = true;
        } else if let Some(key) = line
            .strip_prefix("<packageSource key=\"")
            .and_then(|rest| rest.strip_suffix("\">"))
        {
            if key.contains(['"', '<', '>']) {
                return false;
            }
            if key != package.source_key {
                catch_alls.push(key);
            }
        } else if line != our_pattern
            && line != "</packageSource>"
            && !(original.is_none()
                && matches!(
                    line,
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                        | "<configuration>"
                        | "</configuration>"
                ))
        {
            return false;
        }
    }
    // The scaffold belongs to sections created here: the nuget.org seed to
    // a config that had no source, and a catch-all mapping to every source
    // the config had (one that leaves a source out is somebody else's).
    next == kept.len()
        && wired
        && (!sources_scaffold || created_sources)
        && ((!mapping_scaffold && catch_alls.is_empty()) || created_mapping)
        && (!seeded || (sources.is_empty() && created_mapping))
        && (catch_alls.is_empty()
            || sources.iter().all(|key| {
                catch_alls.contains(&crate::formats::nuget::xml_attribute(key).as_str())
            }))
}

// ── packages.lock.json editing ──────────────────────────────────────────────────

/// The applied lock edit plus the verbatim original `contentHash` for revert.
struct LockEdit {
    text: String,
    original_hash: String,
}

/// The run's `packages.lock.json` parse. Each patched package asks the lock
/// the same two questions — is it already pinned at our bytes, and what
/// does it pin today — and an idempotent re-run asks them of bytes nothing
/// has changed; see [`ParseMemo`]. Both readers below are pure functions of
/// the text (the rewrite itself is string surgery on the old hash value).
static LOCK_VALUE_MEMO: ParseMemo<Value> = ParseMemo::new();

/// [`PACKAGES_LOCK`] as JSON, reusing the run's parse while `text` is the
/// text it came from.
fn lock_value(text: &str) -> Result<Arc<Value>, serde_json::Error> {
    LOCK_VALUE_MEMO.parse(text.as_bytes(), || {
        crate::formats::nuget::lock::parse_lock(text)
    })
}

/// Rewrite `contentHash` to `new_hash` for every framework entry of `id`
/// (case-insensitive) whose `resolved` equals `version_norm`. Returns
/// `Ok(Some(edit))` when a rewrite happened, `Ok(None)` when the lock has no
/// matching resolved entry (nothing to pin), `Err` on parse failure.
///
/// The rewrite is targeted string surgery on the (unique, 88-char base64
/// sha512) old hash value so all other bytes — key order, indentation — are
/// preserved and a later revert restores the file byte-identically.
fn edit_lock(
    text: &str,
    id: &str,
    version_norm: &str,
    new_hash: &str,
) -> Result<Option<LockEdit>, String> {
    let value = lock_value(text).map_err(|e| format!("unparseable {PACKAGES_LOCK}: {e}"))?;
    // Collect the original hash of every matching (framework, id) entry.
    let mut old_hash: Option<String> = None;
    for h in locked_at(&value, id, version_norm).filter_map(|e| e.content_hash) {
        match &old_hash {
            // All matching entries share the same package version, so the
            // same nupkg and the same contentHash — a divergence means the
            // lock disagrees with itself; fail closed.
            Some(prev) if prev != h => {
                return Err(format!(
                    "{PACKAGES_LOCK} has conflicting contentHash values for {id} {version_norm}"
                ));
            }
            _ => old_hash = Some(h.to_string()),
        }
    }
    let Some(old_hash) = old_hash else {
        return Ok(None);
    };
    if old_hash == *new_hash {
        // Already pinned at our bytes (idempotent) — no rewrite needed, but
        // report it so the caller records the (identity) wiring for revert.
        return Ok(Some(LockEdit {
            text: text.to_string(),
            original_hash: old_hash,
        }));
    }
    // The base64 sha512 is unique, so replacing the quoted value is safe and
    // hits every framework entry that shares it.
    let new_text = text.replace(&format!("\"{old_hash}\""), &format!("\"{new_hash}\""));
    Ok(Some(LockEdit {
        text: new_text,
        original_hash: old_hash,
    }))
}

/// True when the lock already pins `id` at `expected_hash` for the matching
/// resolved version (the hot-path in-sync check).
fn lock_pinned(text: &str, id: &str, version_norm: &str, expected_hash: &str) -> bool {
    let Ok(value) = lock_value(text) else {
        return false;
    };
    let mut matched = false;
    for entry in locked_at(&value, id, version_norm) {
        matched = true;
        if entry.content_hash != Some(expected_hash) {
            return false;
        }
    }
    matched
}

/// Why the project's locks do not restore `entry`'s committed nupkg although
/// `nuget.config` routes the id to its feed: a lock that a project under the
/// root restores into locks the id at the patched version under a
/// `contentHash` that is not the nupkg's. A vendored package keeps its id
/// and version, so that hash is all that tells it from the upstream package
/// in NuGet's global packages folder, which NuGet restores from before it
/// asks any source. Vendoring pins it ([`edit_lock`]); `dotnet restore
/// --force-evaluate` over a folder that holds the upstream package (NuGet's
/// remedy for the NU1403 the pin raises there) writes the upstream hash
/// back. Every later restore, `--locked-mode` included, then takes the
/// upstream package and would fail on the vendored one, so `vendor --check`
/// reports it and `vex` does not attest the patch.
///
/// The writer's rule, through the predicate its own re-run goes by
/// ([`pins_other_bytes`]): `None` when every such entry pins the nupkg,
/// when no lock locks the id at that version or the entry carries no hash
/// (the absence [`edit_lock`] tolerates), and when the locks or the nupkg
/// cannot be read (their own checks say so).
pub async fn lock_pin_mismatch(entry: &VendorEntry, project_root: &Path) -> Option<String> {
    let (id, version) = parse_nuget_purl(&entry.base_purl)?;
    let version_norm = normalize_nuget_version(&version);
    // The callers have checked the artifact; a path that is not one below
    // the root is not read here either.
    let artifact = entry.artifact.path.as_str();
    if !is_safe_multi_segment(artifact) {
        return None;
    }
    let root = project_root.to_path_buf();
    let governed = run_blocking(move || super::nuget_config::governed_locks_on_disk(&root))
        .await
        .ok()?;
    let mut expected: Option<String> = None;
    for rel in governed.locks {
        let Ok(text) = read_regular_to_string(&project_root.join(&rel)).await else {
            continue;
        };
        if !pins_any_bytes(&text, &id, &version_norm) {
            continue;
        }
        // Read once, and only for a project that pins the package.
        if expected.is_none() {
            let bytes = read_zip_artifact(&project_root.join(artifact)).await?;
            expected = Some(sha512_base64_of(&bytes));
        }
        if pins_other_bytes(&text, &id, &version_norm, expected.as_deref()?) {
            return Some(format!(
                "{rel} pins {id} {version_norm} to a contentHash that is not the sha512 of \
                 {artifact}, so `dotnet restore` does not restore the vendored package (it takes \
                 a copy with the pinned hash from NuGet's global packages folder, or fails \
                 NU1403); re-run `socket-patch scan --mode vendored` (or `socket-patch vendor`, \
                 where the project has a .socket/manifest.json) to pin the lock again, then \
                 delete the directory in the global packages folder that the run's warning names"
            ));
        }
    }
    None
}

/// The `contentHash` of every entry of the lock `doc` that locks `id` at
/// `version_norm` and carries one.
fn pins<'a>(doc: &'a Value, id: &'a str, version_norm: &'a str) -> impl Iterator<Item = &'a str> {
    locked_at(doc, id, version_norm).filter_map(|locked| locked.content_hash)
}

/// Whether the lock `text` pins `id` at `version_norm` at all.
fn pins_any_bytes(text: &str, id: &str, version_norm: &str) -> bool {
    lock_value(text).is_ok_and(|doc| pins(&doc, id, version_norm).next().is_some())
}

/// Whether the lock `text` pins `id` at `version_norm` to a `contentHash`
/// other than `expected`: the one state in which NuGet restores other bytes
/// than the vendored nupkg's and accepts them. An entry with no hash pins
/// nothing, and neither does a lock that is not JSON.
fn pins_other_bytes(text: &str, id: &str, version_norm: &str, expected: &str) -> bool {
    lock_value(text).is_ok_and(|doc| pins(&doc, id, version_norm).any(|pin| pin != expected))
}

/// Restore a `nuget_lock_entry` record's original `contentHash`. `Ok(true)` =
/// restored (or would be on dry run) / already restored; `Ok(false)` = drifted
/// (neither our value nor the original is present); `Err` = I/O failure.
async fn revert_lock_record(
    lock_path: &Path,
    package: &OwnPackage,
    w: &WiringRecord,
    dry_run: bool,
) -> Result<bool, String> {
    let (Some(Value::String(orig)), Some(Value::String(ours))) = (&w.original, &w.new) else {
        return Ok(false);
    };
    if orig == ours {
        return Ok(true); // identity pin — nothing to undo
    }
    let text = match read_regular_to_string(lock_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("unreadable {}: {e}", lock_path.display())),
    };
    let ours_q = format!("\"{ours}\"");
    if !text.contains(&ours_q) {
        // Our value is gone. If the original is already present, a prior revert
        // (shared across framework entries) restored it — done; else drift.
        return Ok(text.contains(&format!("\"{orig}\"")));
    }
    // The value is swapped by text wherever it stands, so it must be what
    // the record says it is: the contentHash this package is pinned at. A
    // file where it is anything else is not a lock this patch pinned.
    let pinned = lock_value(&text).is_ok_and(|doc| {
        locked_at(&doc, &package.id, &package.version_norm)
            .any(|entry| entry.content_hash == Some(ours.as_str()))
    });
    if !pinned {
        return Ok(false);
    }
    if dry_run {
        return Ok(true);
    }
    let restored = text.replace(&ours_q, &format!("\"{orig}\""));
    LOCK_VALUE_MEMO.invalidate();
    atomic_write_bytes_preserving_mode(lock_path, restored.as_bytes())
        .await
        .map_err(|e| format!("failed to restore {}: {e}", lock_path.display()))?;
    Ok(true)
}

/// One project lock: its root-relative path, absolute path and text.
struct LockFile {
    rel: String,
    path: PathBuf,
    text: String,
}

/// The root-relative path and the text of each of `locks`.
fn texts(locks: &[LockFile]) -> impl Iterator<Item = (&str, &str)> {
    locks
        .iter()
        .map(|lock| (lock.rel.as_str(), lock.text.as_str()))
}

/// Put back the locks a failed vendor already re-pinned.
async fn unwind_locks(written: &[(&LockFile, &str)]) {
    for (lock, original) in written {
        let _ = atomic_write_bytes_preserving_mode(&lock.path, original.as_bytes()).await;
    }
    LOCK_VALUE_MEMO.invalidate();
}

/// Restore the config to its pre-vendor state (or delete a created file) after
/// a later wiring step failed, then remove the partial uuid dir.
async fn unwind_config(config_target: &Path, original: Option<&str>, uuid_dir: &Path) {
    match original {
        Some(orig) => {
            let _ = atomic_write_bytes_preserving_mode(config_target, orig.as_bytes()).await;
        }
        None => {
            let _ = crate::utils::fs::remove_file(config_target).await;
        }
    }
    let _ = remove_tree(uuid_dir).await;
    prune_empty_vendor_levels(uuid_dir).await;
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read as _, Write as _};

    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::vendor::state::VENDOR_MARKER_FILE;
    use serde_json::json;
    use sha2::Digest as _;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const PURL: &str = "pkg:nuget/Newtonsoft.Json@13.0.3";
    const PRISTINE: &[u8] = b"The MIT License (MIT)\nCopyright (c) 2007 James Newton-King\n";
    const PATCHED: &[u8] =
        b"The MIT License (MIT)\n// SOCKET-PATCH-MARKER\nCopyright (c) 2007 James Newton-King\n";

    fn copy_rel() -> String {
        format!(".socket/vendor/nuget/{UUID}/newtonsoft.json.13.0.3.nupkg")
    }

    // ── normalize_nuget_version: pinned against the documented TS vectors ──

    #[test]
    fn normalize_matches_documented_vectors() {
        assert_eq!(normalize_nuget_version("1.0.0.0"), "1.0.0");
        assert_eq!(normalize_nuget_version("1.0"), "1.0.0");
        assert_eq!(normalize_nuget_version("1.02.3"), "1.2.3");
        assert_eq!(normalize_nuget_version("1.0.0-Beta+build"), "1.0.0-beta");
        assert_eq!(
            normalize_nuget_version("000.01.02.00-BÉTA+build"),
            "0.1.2-béta"
        );
        // A plain three-part release is unchanged; a prerelease with dots keeps
        // its inner dots; a non-zero 4th segment is retained.
        assert_eq!(normalize_nuget_version("13.0.3"), "13.0.3");
        assert_eq!(normalize_nuget_version("2.0.0-RC.1"), "2.0.0-rc.1");
        assert_eq!(normalize_nuget_version("1.2.3.4"), "1.2.3.4");
    }

    // ── nuget.config surgery ───────────────────────────────────────────────

    fn source_key() -> String {
        format!("socket-patch-{UUID}")
    }

    #[test]
    fn fresh_config_seeds_org_and_maps_id() {
        let edit = build_config_edit(
            None,
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(t.contains(&format!("<add key=\"{}\"", source_key())));
        assert!(t.contains("key=\"nuget.org\""));
        assert!(t.contains("<packageSourceMapping>"));
        // The load-bearing catch-all AND the specific id mapping are present.
        assert!(t.contains("<package pattern=\"*\" />"));
        assert!(t.contains("<package pattern=\"Newtonsoft.Json\" />"));
        assert!(t.trim_end().ends_with("</configuration>"));
    }

    #[test]
    fn existing_config_without_mapping_gets_catch_all() {
        // A user config with a private feed and NO packageSourceMapping: our
        // edit must add a catch-all mapping `*` to the pre-existing sources
        // (else every non-patched package NU1100s) plus the id → our source.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"corp\" value=\"https://corp/nuget/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(t.contains(&format!("<add key=\"{}\"", source_key())));
        assert!(
            t.contains("<packageSource key=\"corp\">"),
            "catch-all target: {t}"
        );
        assert!(t.contains("<package pattern=\"*\" />"));
        assert!(t.contains("<package pattern=\"Newtonsoft.Json\" />"));
        // The original corp source survives.
        assert!(t.contains("key=\"corp\" value=\"https://corp/nuget/v3/index.json\""));
    }

    #[test]
    fn existing_config_empty_sources_seeds_org_catch_all() {
        // A config with an EMPTY <packageSources> and no mapping: a from-scratch
        // mapping would be socket-only → NU1100 for every other package. Our
        // edit must seed nuget.org as a source AND map `*` to it.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        // nuget.org seeded as a real source...
        assert!(
            t.contains("<add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />"),
            "nuget.org source seeded: {t}"
        );
        // ...and mapped `*`.
        assert!(
            t.contains(
                "    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n    </packageSource>"
            ),
            "nuget.org catch-all present: {t}"
        );
        assert!(t.contains(&format!("<add key=\"{}\"", source_key())));
        assert!(t.contains("<package pattern=\"Newtonsoft.Json\" />"));
        // Exactly one catch-all (no phantom-source fan-out).
        assert_eq!(t.matches("<package pattern=\"*\" />").count(), 1);
    }

    #[test]
    fn existing_config_self_closing_sources_expanded_in_place() {
        // A SELF-CLOSING <packageSources /> must be expanded in place, not left
        // dangling beside a duplicate element. Output is byte-identical to the
        // open-but-empty form (the tag shape is cosmetic once expanded).
        let build = |sources_xml: &str| {
            let orig = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  {sources_xml}\n</configuration>\n"
            );
            build_config_edit(
                Some(&orig),
                &source_key(),
                &format!(".socket/vendor/nuget/{UUID}"),
                "Newtonsoft.Json",
            )
            .unwrap()
            .new_text
        };
        let sc = build("<packageSources />");
        let sc_tight = build("<packageSources/>");
        let open = build("<packageSources>\n  </packageSources>");

        assert_eq!(sc, open, "self-closing (space) matches open-empty bytes");
        assert_eq!(
            sc_tight, open,
            "self-closing (no space) matches open-empty bytes"
        );
        // Single opening <packageSources> element — no dangling duplicate.
        assert_eq!(
            sc.matches("<packageSources>").count(),
            1,
            "single packageSources element: {sc}"
        );
        assert!(!sc.contains("<packageSources />"));
        assert!(!sc.contains("<packageSources/>"));
        // nuget.org seeded + mapped, socket mapping present.
        assert!(sc.contains("<add key=\"nuget.org\""));
        assert!(sc.contains(
            "    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n    </packageSource>"
        ));
        assert!(sc.contains(&format!("<add key=\"{}\"", source_key())));
    }

    #[test]
    fn existing_config_with_mapping_only_appends_id() {
        // A config that ALREADY has a mapping (an exclusive world): we only
        // append the id → our source; no new catch-all (the user owns `*`).
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    \x20 <packageSourceMapping>\n\
                    \x20   <packageSource key=\"nuget.org\">\n\
                    \x20     <package pattern=\"*\" />\n\
                    \x20   </packageSource>\n\
                    \x20 </packageSourceMapping>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(t.contains(&format!("<packageSource key=\"{}\">", source_key())));
        assert!(t.contains("<package pattern=\"Newtonsoft.Json\" />"));
        // Exactly one catch-all (the user's) — we didn't add another.
        assert_eq!(t.matches("<package pattern=\"*\" />").count(), 1);
    }

    /// A section opened and closed on one line receives the insert inside
    /// it: the line-start anchor never reaches back before the open tag.
    #[test]
    fn one_line_sections_receive_their_children_inside() {
        let text = "<configuration><packageSources>\
                    <add key=\"a\" value=\"x\" /><add key=\"b\" value=\"y\" />\
                    </packageSources></configuration>";
        let edit = build_config_edit(
            Some(text),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let parsed = crate::formats::nuget::parse_config(&edit.new_text).unwrap();
        let keys: Vec<&str> = parsed.sources.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["a", "b", source_key().as_str()], "{}", edit.new_text);
        let mapped: Vec<&str> = parsed.mappings.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            mapped,
            ["a", "b", source_key().as_str()],
            "{}",
            edit.new_text
        );
    }

    #[test]
    fn self_closing_sources_do_not_harvest_foreign_add_keys() {
        // A self-closing <packageSources /> has no </packageSources> close
        // tag: the catch-all key scan must not run past the element and
        // harvest <add key="…"> entries from unrelated sections (<config>,
        // <packageRestore>, …) — mapping `*` to a key NuGet has no package
        // source for hard-fails every restore, and the real fix (seeding
        // nuget.org) is skipped because the phantom keys look like sources.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources />\n\
                    \x20 <config>\n\
                    \x20   <add key=\"repositoryPath\" value=\"packages\" />\n\
                    \x20 </config>\n\
                    </configuration>\n";
        assert!(
            crate::formats::nuget::parse_config(orig)
                .unwrap()
                .sources
                .is_empty(),
            "a self-closing packageSources carries no source keys"
        );
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(
            !t.contains("<packageSource key=\"repositoryPath\">"),
            "a <config> key must not become a catch-all target: {t}"
        );
        // Zero real sources → nuget.org must be seeded and take the catch-all.
        assert!(
            t.contains("<add key=\"nuget.org\""),
            "nuget.org seeded: {t}"
        );
        assert!(
            t.contains("    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />"),
            "the catch-all must target the seeded nuget.org source: {t}"
        );
    }

    #[test]
    fn seed_not_suppressed_by_nugetorg_text_outside_sources() {
        // "nuget.org" appearing OUTSIDE <packageSources> — a defaultPushSource
        // URL, a <disabledPackageSources> entry — defines no package source.
        // With zero catch-all keys the seed must still run: a socket-only
        // from-scratch mapping is exclusive and NU1100s every other package.
        for extra in [
            "  <config>\n    <add key=\"defaultPushSource\" value=\"https://api.nuget.org/v3/index.json\" />\n  </config>\n",
            "  <disabledPackageSources>\n    <add key=\"nuget.org\" value=\"true\" />\n  </disabledPackageSources>\n",
        ] {
            let orig = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources />\n{extra}</configuration>\n"
            );
            let edit = build_config_edit(
                Some(&orig),
                &source_key(),
                &format!(".socket/vendor/nuget/{UUID}"),
                "Newtonsoft.Json",
            )
            .unwrap();
            let t = &edit.new_text;
            assert!(
                t.contains(
                    "<add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />"
                ),
                "nuget.org seeded despite unrelated mention: {t}"
            );
            assert!(
                t.contains(
                    "    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n    </packageSource>"
                ),
                "catch-all targets the seeded nuget.org: {t}"
            );
        }
    }

    #[test]
    fn unparsed_nugetorg_add_takes_catch_all_not_duplicated() {
        // XML allows whitespace around `=`: `<add key = "nuget.org" …>` is a
        // REAL source NuGet parses. It must be harvested as the catch-all
        // target — not double-added by the seed, and not left out of the `*`
        // fan-out (a source with no mapping entry is unusable once a mapping
        // exists).
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key = \"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(
            !t.contains("<add key=\"nuget.org\""),
            "the existing source must not be duplicated by the seed: {t}"
        );
        assert!(
            t.contains(
                "    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n    </packageSource>"
            ),
            "the existing source takes the catch-all: {t}"
        );
    }

    #[test]
    fn single_quoted_add_takes_catch_all_not_duplicated() {
        // XML also allows single-quoted attribute values: `<add key='corp'>`
        // is a REAL source NuGet parses (redirect twin tolerates it too).
        // Same contract as the whitespace flavor above: harvested as the
        // catch-all target, never double-added by the seed.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key='corp' value='https://feed.corp.example/v3/index.json' />\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(
            !t.contains("<add key=\"nuget.org\""),
            "a parsed real source must suppress the nuget.org seed: {t}"
        );
        assert!(
            t.contains(
                "    <packageSource key=\"corp\">\n      <package pattern=\"*\" />\n    </packageSource>"
            ),
            "the single-quoted source takes the catch-all: {t}"
        );
    }

    // ── packages.lock.json surgery ─────────────────────────────────────────

    fn lock_json(content_hash: &str) -> String {
        // Two frameworks referencing the same resolved version share one hash.
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct",
                        "requested": "[13.0.3, )",
                        "resolved": "13.0.3",
                        "contentHash": content_hash
                    }
                },
                "net6.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct",
                        "requested": "[13.0.3, )",
                        "resolved": "13.0.3",
                        "contentHash": content_hash
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn edit_lock_repins_all_matching_frameworks() {
        let orig_hash = "AAAAoriginalhashvalue==";
        let lock = lock_json(orig_hash);
        let edit = edit_lock(&lock, "Newtonsoft.Json", "13.0.3", "ZZZZnewhashvalue==")
            .unwrap()
            .expect("a matching entry");
        assert_eq!(edit.original_hash, orig_hash);
        assert_eq!(
            edit.text.matches("ZZZZnewhashvalue==").count(),
            2,
            "both frameworks repinned"
        );
        assert!(!edit.text.contains(orig_hash));
        // resolved untouched.
        assert_eq!(edit.text.matches("\"resolved\": \"13.0.3\"").count(), 2);
    }

    #[test]
    fn edit_lock_case_insensitive_id_and_version_mismatch_skipped() {
        let lock = lock_json("HHHHhash==");
        // Case-insensitive id match.
        assert!(edit_lock(&lock, "newtonsoft.json", "13.0.3", "NEW==")
            .unwrap()
            .is_some());
        // A different resolved version is not our package → nothing to pin.
        assert!(edit_lock(&lock, "Newtonsoft.Json", "12.0.0", "NEW==")
            .unwrap()
            .is_none());
    }

    #[test]
    fn lock_pinned_reports_sync_state() {
        let lock = lock_json("PINNEDhash==");
        assert!(lock_pinned(
            &lock,
            "Newtonsoft.Json",
            "13.0.3",
            "PINNEDhash=="
        ));
        assert!(!lock_pinned(&lock, "Newtonsoft.Json", "13.0.3", "OTHER=="));
        assert!(!lock_pinned(&lock, "Missing.Pkg", "1.0.0", "x"));
    }

    // ── full vendor / revert against a real .nupkg fixture ─────────────────

    /// A minimal but valid `.nupkg` (OPC zip): `[Content_Types].xml`,
    /// `_rels/.rels`, the `.nuspec`, a `.signature.p7s` to prove it is dropped,
    /// and `LICENSE.md` (the patch target).
    fn make_nupkg(license: &[u8]) -> Vec<u8> {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        let files: &[(&str, &[u8])] = &[
            ("[Content_Types].xml", b"<?xml version=\"1.0\"?><Types/>"),
            ("_rels/.rels", b"<?xml version=\"1.0\"?><Relationships/>"),
            (
                "Newtonsoft.Json.nuspec",
                b"<?xml version=\"1.0\"?><package><metadata><id>Newtonsoft.Json</id><version>13.0.3</version></metadata></package>",
            ),
            (".signature.p7s", b"FAKE-SIGNATURE-BYTES"),
            ("lib/net6.0/Newtonsoft.Json.dll", b"MZ-fake-assembly"),
            ("LICENSE.md", license),
        ];
        for (name, bytes) in files {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(bytes).unwrap();
        }
        zw.finish().unwrap().into_inner()
    }

    async fn fixture(
        with_lock: bool,
        with_config: Option<&str>,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, PatchRecord) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Installed package dir: the global-cache layout keeps the pristine
        // cached .nupkg alongside the EXTRACTED package files (the dry-run
        // verify + the apply path read these), plus NuGet's sidecars.
        let installed = root.join("packages/newtonsoft.json/13.0.3");
        tokio::fs::create_dir_all(installed.join("lib/net6.0"))
            .await
            .unwrap();
        tokio::fs::write(
            installed.join("newtonsoft.json.13.0.3.nupkg"),
            make_nupkg(PRISTINE),
        )
        .await
        .unwrap();
        // Extracted files (what NuGet lays down beside the cached nupkg).
        tokio::fs::write(installed.join("LICENSE.md"), PRISTINE)
            .await
            .unwrap();
        tokio::fs::write(
            installed.join("lib/net6.0/Newtonsoft.Json.dll"),
            b"MZ-fake-assembly",
        )
        .await
        .unwrap();
        // NuGet cache sidecars that must NOT be mistaken for the package.
        tokio::fs::write(installed.join("newtonsoft.json.13.0.3.nupkg.sha512"), b"x")
            .await
            .unwrap();

        // Blob store carrying the patched LICENSE.md.
        let after = compute_git_sha256_from_bytes(PATCHED);
        let blobs = root.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(&after), PATCHED).await.unwrap();

        if with_lock {
            tokio::fs::write(root.join(PACKAGES_LOCK), lock_json("ORIGINALcachedhash=="))
                .await
                .unwrap();
        }
        if let Some(cfg) = with_config {
            tokio::fs::write(root.join("nuget.config"), cfg)
                .await
                .unwrap();
        }

        let mut files = HashMap::new();
        files.insert(
            "LICENSE.md".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(PRISTINE),
                after_hash: after,
                mode: None,
            },
        );
        let mut vulnerabilities = HashMap::new();
        vulnerabilities.insert(
            "GHSA-vend-nuget-real".to_string(),
            crate::manifest::schema::VulnerabilityInfo {
                cves: Vec::new(),
                summary: String::new(),
                severity: String::new(),
                description: String::new(),
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-09T00:00:00Z".to_string(),
            files,
            vulnerabilities,
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (dir, blobs, installed, record)
    }

    fn unwrap_done(o: VendorOutcome) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match o {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => panic!("refused: {code}: {detail}"),
        }
    }

    fn unwrap_refused(o: VendorOutcome) -> (&'static str, String) {
        match o {
            VendorOutcome::Refused { code, detail } => (code, detail),
            VendorOutcome::Done { result, .. } => panic!("not refused: {result:?}"),
        }
    }

    /// The download plan's gate names exactly the packages whose vendor call
    /// asks the patch service for a grant: none with unsafe coordinates or a
    /// non-canonical uuid, not the empty patch's no-op, and — once vendored
    /// — not the in-sync re-run.
    #[tokio::test]
    async fn service_preflight_names_exactly_the_packages_that_ask_for_a_grant() {
        use crate::vendor::test_support::{
            empty_patch, mount_no_results, plan_matches_grants, service_cfg, with_uuid, Borrowed,
            PLAN_UUID_B, PLAN_UUID_C,
        };
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let server = wiremock::MockServer::start().await;
        mount_no_results(&server).await;
        let cfg = service_cfg(&server.uri(), crate::vendor::VendorSource::Service, false);
        let sources = PatchSources::blobs_only(&blobs);
        let cases = [
            (PURL, record.clone()),
            (PURL, with_uuid(&record, "not-a-uuid")),
            (PURL, empty_patch(&record, PLAN_UUID_B)),
            (
                "pkg:nuget/Bad%20Name@1.0.0",
                with_uuid(&record, PLAN_UUID_C),
            ),
        ];
        let gate = |purl: String, rec: PatchRecord| -> Borrowed<'_, bool> {
            Box::pin(async move { service_preflight(&purl, root, &rec).await.is_some() })
        };
        let vendor = |purl: String, rec: PatchRecord| -> Borrowed<'_, VendorOutcome> {
            let (installed, sources, cfg) = (&installed, &sources, &cfg);
            Box::pin(async move {
                crate::vendor::test_support::vendor_nuget(
                    &purl,
                    installed.as_path(),
                    root,
                    &rec,
                    sources,
                    "2026-06-09T00:00:00Z",
                    false,
                    false,
                    Some(cfg),
                )
                .await
            })
        };
        let planned = plan_matches_grants(&server, &cases, gate, vendor).await;
        assert_eq!(planned, vec![UUID.to_string()]);
        // A failed download leaves the same package eligible on retry.
        let rerun = plan_matches_grants(&server, &cases[..1], gate, vendor).await;
        assert_eq!(rerun, planned);
    }

    async fn run_vendor(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        dry_run: bool,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_nuget(
            PURL,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            dry_run,
            false,
            None,
        )
        .await
    }

    /// Equivalence: keeping the package's parts in memory must rebuild
    /// the EXACT bytes the extract-to-disk rebuild produced — the lock's
    /// `contentHash` pin rides on them. Driven twice over one fixture, once
    /// with the in-memory repack forced off. The fixture also exercises the
    /// two paths the sidecar fixup reads: `.nupkg.metadata` (deleted, so it
    /// must drop out of the rebuild) and the `*.nupkg.sha512` marker (which
    /// must still raise the signed-package advisory).

    fn read_nupkg_entry(bytes: &[u8], name: &str) -> Option<Vec<u8>> {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes.to_vec())).ok()?;
        let mut f = archive.by_name(name).ok()?;
        let mut out = Vec::new();
        f.read_to_end(&mut out).ok()?;
        Some(out)
    }

    /// #593: a lock that also resolves the patched id at another version
    /// (a multi-targeting project) is refused before anything is written:
    /// the exact-id mapping would send that framework to a feed that only
    /// serves the patched version (NU1102).
    #[tokio::test]
    async fn lock_with_the_id_at_another_version_is_refused_untouched() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let lock = lock_json("ORIGINALcachedhash==").replacen(
            "\"resolved\": \"13.0.3\"",
            "\"resolved\": \"12.0.3\"",
            1,
        );
        tokio::fs::write(root.join(PACKAGES_LOCK), &lock)
            .await
            .unwrap();
        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_nuget_lock_other_version");
        assert!(detail.contains("12.0.3"), "{detail}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            lock
        );
        assert!(!root.join("nuget.config").exists());
        assert!(!root.join(".socket").exists());
    }

    /// #353: a solution layout keeps each project's lock beside it. The
    /// root nuget.config routes every project, so the member lock is pinned
    /// (and recorded under its own path) and revert restores it.
    #[tokio::test]
    async fn member_project_lock_is_pinned_and_reverted() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let app = root.join("src/App");
        tokio::fs::create_dir_all(&app).await.unwrap();
        tokio::fs::write(
            app.join("App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\" />",
        )
        .await
        .unwrap();
        let lock = lock_json("ORIGINALcachedhash==");
        tokio::fs::write(app.join(PACKAGES_LOCK), &lock)
            .await
            .unwrap();
        // Build output is never walked.
        tokio::fs::create_dir_all(app.join("obj")).await.unwrap();
        tokio::fs::write(app.join("obj/Stray.csproj"), "<Project />")
            .await
            .unwrap();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_nuget_no_lockfile"),
            "{warnings:?}"
        );
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        let pinned = tokio::fs::read_to_string(app.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert_eq!(
            pinned,
            lock.replace("ORIGINALcachedhash==", &sha512_base64_of(&nupkg))
        );
        let entry = entry.unwrap();
        let files: Vec<&str> = entry
            .wiring
            .iter()
            .filter(|w| w.kind == LOCK_WIRING_KIND)
            .map(|w| w.file.as_str())
            .collect();
        assert_eq!(files, ["src/App/packages.lock.json"]);

        // The re-run is the in-sync hot path.
        let (_r, rerun_entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(
            rerun_entry.is_none(),
            "already vendored: nothing re-recorded"
        );

        let reverted = revert_nuget(&entry, root, false).await;
        assert!(reverted.success, "{:?}", reverted.error);
        assert_eq!(
            tokio::fs::read_to_string(app.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            lock
        );
    }

    /// #514: `packages.<Project>.lock.json` is the lock NuGet reads when it
    /// exists; it is pinned (the plain name beside it is not NuGet's).
    #[tokio::test]
    async fn named_project_lock_is_pinned() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        tokio::fs::write(root.join("app.csproj"), "<Project />")
            .await
            .unwrap();
        let lock = lock_json("ORIGINALcachedhash==");
        tokio::fs::write(root.join("packages.app.lock.json"), &lock)
            .await
            .unwrap();
        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_nuget_no_lockfile"),
            "{warnings:?}"
        );
        let pinned = tokio::fs::read_to_string(root.join("packages.app.lock.json"))
            .await
            .unwrap();
        assert!(!pinned.contains("ORIGINALcachedhash=="), "{pinned}");
        let entry = entry.unwrap();
        assert!(entry
            .wiring
            .iter()
            .any(|w| w.kind == LOCK_WIRING_KIND && w.file == "packages.app.lock.json"));
    }

    /// #514: a `NuGetLockFilePath` this reader cannot evaluate is refused
    /// before anything is written, rather than left on its upstream hash.
    #[tokio::test]
    async fn unresolvable_lock_file_path_is_refused() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        tokio::fs::write(
            root.join("app.csproj"),
            "<Project><PropertyGroup><NuGetLockFilePath>$(BaseDir)app.lock.json</NuGetLockFilePath></PropertyGroup></Project>",
        )
        .await
        .unwrap();
        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_nuget_lock_path_unresolved");
        assert!(detail.contains("app.csproj"), "{detail}");
        assert!(!root.join("nuget.config").exists());
        assert!(!root.join(".socket").exists());
    }

    /// A tampered lock record naming a path outside the root is refused.
    #[tokio::test]
    async fn revert_refuses_an_unsafe_lock_path() {
        let dir = tempfile::tempdir().unwrap();
        let entry = entry_with_wiring(
            UUID,
            vec![WiringRecord {
                file: "../outside/packages.lock.json".to_string(),
                kind: LOCK_WIRING_KIND.to_string(),
                action: WiringAction::Rewritten,
                key: Some("Newtonsoft.Json".to_string()),
                original: Some(Value::String("A==".to_string())),
                new: Some(Value::String("B==".to_string())),
            }],
        );
        let outcome = revert_nuget(&entry, dir.path(), false).await;
        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unsafe wiring file path")),
            "{:?}",
            outcome.error
        );
    }

    /// #623: dotnet restores a BOM'd lock, so vendor pins it (the BOM kept)
    /// and revert restores it byte-identically.
    #[tokio::test]
    async fn bom_lock_is_pinned_and_reverted_byte_identically() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let lock = format!("\u{feff}{}", lock_json("ORIGINALcachedhash=="));
        tokio::fs::write(root.join(PACKAGES_LOCK), &lock)
            .await
            .unwrap();
        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            !warnings.iter().any(|w| w.code.contains("lock")),
            "{warnings:?}"
        );
        let pinned = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        assert_eq!(
            pinned,
            lock.replace("ORIGINALcachedhash==", &sha512_base64_of(&nupkg))
        );
        let entry = entry.expect("ledger entry");
        let reverted = revert_nuget(&entry, root, false).await;
        assert!(reverted.success, "{:?}", reverted.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            lock
        );
    }

    /// What `dotnet restore --force-evaluate` leaves over a global packages
    /// folder that holds the upstream package: the lock on the upstream
    /// hash again, the nupkg and the config as vendored. The re-run pins
    /// the lock again, says that the pin was what was stale, and names the
    /// copy a restore would still take.
    #[tokio::test]
    async fn stale_lock_pin_is_pinned_again_and_the_global_copy_named() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let upstream = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        tokio::fs::write(
            installed.join(".nupkg.metadata"),
            "{\"version\":2,\"contentHash\":\"ORIGINALcachedhash==\"}",
        )
        .await
        .unwrap();
        let (result, ..) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let pinned = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert_ne!(pinned, upstream);

        tokio::fs::write(root.join(PACKAGES_LOCK), &upstream)
            .await
            .unwrap();
        let entry = entry_with_wiring(UUID, Vec::new());
        assert!(lock_pin_mismatch(&entry, root).await.is_some());
        let (result, _entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            pinned
        );
        assert_eq!(lock_pin_mismatch(&entry, root).await, None);
        let rebuilt: Vec<&VendorWarning> = warnings
            .iter()
            .filter(|w| w.code == "vendor_artifact_rebuilt")
            .collect();
        assert_eq!(rebuilt.len(), 1, "{warnings:?}");
        assert!(
            rebuilt[0].detail.starts_with("a lock pinned")
                && !rebuilt[0].detail.contains("missing or stale"),
            "{}",
            rebuilt[0].detail
        );
        assert!(
            warnings.iter().any(|w| {
                w.code == "vendor_nuget_stale_global_package"
                    && w.detail.contains(&installed.display().to_string())
            }),
            "{warnings:?}"
        );
    }

    /// #352: the crawler found the package in NuGet's global packages
    /// folder, extracted from the upstream bytes; NuGet would restore that
    /// copy before asking the vendored feed, so the run says so (first run
    /// and the in-sync re-run alike), and stays quiet once it is patched.
    #[tokio::test]
    async fn warm_global_packages_folder_is_reported() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let metadata = |hash: &str| {
            format!("{{\"version\":2,\"contentHash\":\"{hash}\",\"source\":\"https://api.nuget.org/v3/index.json\"}}")
        };
        tokio::fs::write(installed.join(".nupkg.metadata"), metadata("UPSTREAM=="))
            .await
            .unwrap();
        let (result, _entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let stale: Vec<&VendorWarning> = warnings
            .iter()
            .filter(|w| w.code == "vendor_nuget_stale_global_package")
            .collect();
        assert_eq!(stale.len(), 1, "{warnings:?}");
        assert!(
            stale[0].detail.contains(&installed.display().to_string())
                && stale[0]
                    .detail
                    .contains("dotnet nuget locals global-packages --clear"),
            "{}",
            stale[0].detail
        );
        let (_r, _e, rerun) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(
            rerun
                .iter()
                .any(|w| w.code == "vendor_nuget_stale_global_package"),
            "{rerun:?}"
        );
        // Extracted from the vendored bytes: nothing to report.
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        tokio::fs::write(
            installed.join(".nupkg.metadata"),
            metadata(&sha512_base64_of(&nupkg)),
        )
        .await
        .unwrap();
        let (_r, _e, quiet) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(
            !quiet
                .iter()
                .any(|w| w.code == "vendor_nuget_stale_global_package"),
            "{quiet:?}"
        );
    }

    #[tokio::test]
    async fn happy_path_wires_config_lock_and_artifact() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);

        // Artifact: rebuilt nupkg with the patched LICENSE.md, signature dropped.
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        assert_eq!(
            read_nupkg_entry(&nupkg, "LICENSE.md").as_deref(),
            Some(PATCHED)
        );
        assert!(
            read_nupkg_entry(&nupkg, ".signature.p7s").is_none(),
            "signature dropped"
        );
        assert!(read_nupkg_entry(&nupkg, "Newtonsoft.Json.nuspec").is_some());

        // Marker + ledger.
        let marker = root.join(format!(".socket/vendor/nuget/{UUID}/{VENDOR_MARKER_FILE}"));
        assert!(marker.exists());

        // nuget.config created with our source + the id mapping.
        let cfg = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(cfg.contains(&format!("socket-patch-{UUID}")));
        assert!(cfg.contains("<package pattern=\"Newtonsoft.Json\" />"));

        // packages.lock.json repinned to base64(sha512(nupkg)).
        let want_hash = sha512_base64_of(&nupkg);
        let lock = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert!(lock.contains(&want_hash), "lock repinned: {lock}");
        assert!(!lock.contains("ORIGINALcachedhash=="));

        // Ledger entry shape.
        let entry = entry.expect("success carries a ledger entry");
        assert_eq!(entry.ecosystem, "nuget");
        assert_eq!(entry.base_purl, PURL);
        assert_eq!(entry.artifact.path, copy_rel());
        // source (Added — created), mapping (audit), lock (Rewritten).
        assert_eq!(entry.wiring.len(), 3);
        assert_eq!(entry.wiring[0].kind, CONFIG_SOURCE_WIRING_KIND);
        assert_eq!(entry.wiring[0].action, WiringAction::Added);
        assert_eq!(entry.wiring[1].kind, CONFIG_MAPPING_WIRING_KIND);
        assert_eq!(entry.wiring[2].kind, LOCK_WIRING_KIND);
    }

    #[tokio::test]
    async fn rerun_is_idempotent_no_rerecord() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();

        let (r1, e1, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let cfg1 = tokio::fs::read(root.join("nuget.config")).await.unwrap();
        let lock1 = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
        let nupkg1 = tokio::fs::read(root.join(copy_rel())).await.unwrap();

        let (r2, e2, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success);
        assert!(e2.is_none(), "in-sync rerun must not re-record the ledger");
        assert_eq!(
            tokio::fs::read(root.join("nuget.config")).await.unwrap(),
            cfg1
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock1
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel())).await.unwrap(),
            nupkg1,
            "re-zip is deterministic"
        );
    }

    /// B61: a commented-out Socket source is not wiring NuGet reads, so a
    /// re-run must rewire instead of taking the in-sync hot path on a raw
    /// substring match of the source key.
    #[tokio::test]
    async fn commented_out_source_is_not_wired() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, e1, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success && e1.is_some());

        let cfg = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        let add_at = cfg
            .find(&format!("<add key=\"{}\"", source_key()))
            .expect("first run wires our source");
        let line_end = add_at + cfg[add_at..].find('\n').unwrap();
        let commented = format!(
            "{}<!-- {} -->{}",
            &cfg[..add_at],
            &cfg[add_at..line_end],
            &cfg[line_end..]
        );
        tokio::fs::write(root.join("nuget.config"), &commented)
            .await
            .unwrap();

        let (r2, e2, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_some(),
            "a commented-out source must not take the in-sync hot path"
        );
        let rewired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(
            crate::formats::nuget::parse_config(&rewired)
                .unwrap()
                .sources
                .iter()
                .any(|(key, _)| *key == source_key()),
            "the re-run wires a live source: {rewired}"
        );
    }

    #[tokio::test]
    async fn revert_created_config_deletes_it_and_restores_lock() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();

        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        assert!(root.join("nuget.config").exists());

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !root.join("nuget.config").exists(),
            "a created nuget.config is deleted on revert"
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock_before,
            "packages.lock.json restored byte-identically"
        );
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "uuid dir removed"
        );
    }

    #[tokio::test]
    async fn revert_restores_preexisting_config_byte_identical() {
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
        let root = dir.path();

        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        // Our source landed; action is Rewritten (file pre-existed).
        assert_eq!(entry.wiring[0].action, WiringAction::Rewritten);
        assert_ne!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            orig_cfg,
            "vendor rewired the config"
        );

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            orig_cfg,
            "pre-existing nuget.config restored byte-identically"
        );
    }

    /// NuGet reads `NuGet.config` when no `nuget.config` exists; creating
    /// one beside it would shadow the project's own sources.
    #[tokio::test]
    async fn wiring_edits_mixed_case_nuget_config_in_place() {
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        tokio::fs::write(root.join("NuGet.config"), orig_cfg)
            .await
            .unwrap();
        let case_sensitive = !root.join("nuget.config").exists();

        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        assert_eq!(entry.wiring[0].action, WiringAction::Rewritten);
        let wired = tokio::fs::read_to_string(root.join("NuGet.config"))
            .await
            .unwrap();
        assert!(wired.contains(&format!("socket-patch-{UUID}")), "{wired}");
        assert!(wired.contains("key=\"corp\""), "{wired}");
        if case_sensitive {
            assert_eq!(entry.wiring[0].file, "NuGet.config");
            assert!(
                !root.join("nuget.config").exists(),
                "no shadowing nuget.config created"
            );
        }
    }

    #[tokio::test]
    async fn revert_excises_only_our_source_preserving_sibling() {
        // A pre-existing config. Vendor wires OUR source + mapping. Then a
        // sibling vendor run adds ITS OWN source + mapping (simulated by the
        // same insertion shape). Reverting us must excise ONLY our source
        // `<add>` and our `<packageSource>` mapping, keeping the sibling's.
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
        let root = dir.path();

        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();

        // A sibling patch's source + mapping land in the config we edited.
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        let sib_add =
            "    <add key=\"socket-patch-SIBLING\" value=\".socket/vendor/nuget/SIBLING\" />\n";
        let sib_map = "    <packageSource key=\"socket-patch-SIBLING\">\n      <package pattern=\"Some.Other.Pkg\" />\n    </packageSource>\n";
        let with_sibling = wired
            .replacen(
                "</packageSources>",
                &format!("{sib_add}  </packageSources>"),
                1,
            )
            .replacen(
                "</packageSourceMapping>",
                &format!("{sib_map}  </packageSourceMapping>"),
                1,
            );
        assert_ne!(with_sibling, wired, "sibling wiring inserted");
        tokio::fs::write(root.join("nuget.config"), &with_sibling)
            .await
            .unwrap();

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "excising our source is not drift: {:?}",
            outcome.warnings
        );
        let after = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(
            !after.contains(&format!("socket-patch-{UUID}")),
            "our source + mapping excised: {after}"
        );
        assert!(
            after.contains("socket-patch-SIBLING") && after.contains("Some.Other.Pkg"),
            "sibling source + mapping preserved: {after}"
        );
        // The original nuget.org source survives untouched.
        assert!(after.contains("key=\"nuget.org\""));
    }

    /// `path` rewritten with CRLF line endings, as a `core.autocrlf=true`
    /// checkout (Git for Windows' default) hands it back.
    async fn autocrlf(path: &Path) {
        let text = tokio::fs::read_to_string(path).await.unwrap();
        tokio::fs::write(path, text.replace("\r\n", "\n").replace('\n', "\r\n"))
            .await
            .unwrap();
    }

    /// #537: after an autocrlf checkout, revert restores BOTH the
    /// pre-existing config (in the checkout's CRLF) and the lock, with no
    /// drift warning and the feed removed.
    #[tokio::test]
    async fn revert_on_an_autocrlf_checkout_restores_config_and_lock() {
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
        let root = dir.path();
        let lock_before = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        autocrlf(&root.join("nuget.config")).await;
        autocrlf(&root.join(PACKAGES_LOCK)).await;

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            orig_cfg.replace('\n', "\r\n"),
            "the original config, in the checkout's line endings"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            lock_before.replace('\n', "\r\n")
        );
        assert!(!root.join(format!(".socket/vendor/nuget/{UUID}")).exists());
    }

    /// #537: a config we created is deleted on an autocrlf checkout too.
    #[tokio::test]
    async fn revert_on_an_autocrlf_checkout_deletes_a_created_config() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        autocrlf(&root.join("nuget.config")).await;
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!root.join("nuget.config").exists());
    }

    /// #537: the fragment excision (a sibling's wiring made the file differ
    /// from what we wrote) finds our CRLF-spelled elements and keeps the
    /// file's CRLF.
    #[tokio::test]
    async fn revert_excises_our_crlf_fragments_beside_a_sibling() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let cfg = root.join("nuget.config");
        let wired = tokio::fs::read_to_string(&cfg).await.unwrap();
        let sibling = wired.replacen(
            "</packageSources>",
            "  <add key=\"corp\" value=\"https://corp.example/v3/index.json\" />\n  </packageSources>",
            1,
        );
        tokio::fs::write(&cfg, &sibling).await.unwrap();
        autocrlf(&cfg).await;
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let after = tokio::fs::read_to_string(&cfg).await.unwrap();
        assert!(!after.contains(UUID), "{after}");
        assert!(after.contains("key=\"corp\""), "{after}");
        assert!(
            !after.replace("\r\n", "").contains('\n'),
            "CRLF kept: {after:?}"
        );
    }

    /// #537 review: an existing CRLF config gets our LF lines (mixed until
    /// git converts it); a CRLF sibling edit sends the revert down the
    /// excision path, which must still find our LF fragments.
    #[tokio::test]
    async fn revert_excises_lf_fragments_from_a_mixed_crlf_config() {
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<configuration>\r\n  <packageSources>\r\n    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\r\n  </packageSources>\r\n  <packageSourceMapping>\r\n    <packageSource key=\"nuget.org\">\r\n      <package pattern=\"*\" />\r\n    </packageSource>\r\n  </packageSourceMapping>\r\n</configuration>\r\n";
        let (dir, blobs, installed, record) = fixture(true, Some(orig)).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let cfg = root.join("nuget.config");
        let wired = tokio::fs::read_to_string(&cfg).await.unwrap();
        let sibling = wired.replacen(
            "  </packageSources>",
            "    <add key=\"corp\" value=\"https://corp.example/v3/index.json\" />\r\n  </packageSources>",
            1,
        );
        tokio::fs::write(&cfg, &sibling).await.unwrap();
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        let after = tokio::fs::read_to_string(&cfg).await.unwrap();
        assert!(!after.contains(UUID), "{after}");
        assert!(after.contains("key=\"corp\""), "{after}");
    }

    /// #537: a config left wired (drift-kept, it still routes to the feed)
    /// keeps its lock pin too, so restore never sees an upstream lock under
    /// a vendored mapping.
    #[tokio::test]
    async fn drift_kept_config_keeps_the_lock_pin() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let pinned = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        // Tooling re-serialized the config: our elements no longer match
        // verbatim, but the source still points at the feed.
        let cfg = root.join("nuget.config");
        let wired = tokio::fs::read_to_string(&cfg).await.unwrap();
        tokio::fs::write(&cfg, wired.replace("    <", "\t\t<"))
            .await
            .unwrap();
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            pinned,
            "the lock keeps the vendored pin while the config routes to it"
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("still routes")),
            "{:?}",
            outcome.warnings
        );
    }

    #[tokio::test]
    async fn revert_warns_when_our_source_key_already_gone() {
        // The user regenerated nuget.config, dropping our source entirely.
        // Our source key is absent → drift, and we must not touch their file.
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();

        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        assert!(root.join("nuget.config").exists());

        let regenerated = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                           <configuration>\n\
                           \x20 <packageSources>\n\
                           \x20   <add key=\"corp\" value=\"https://corp/nuget/v3/index.json\" />\n\
                           \x20 </packageSources>\n\
                           </configuration>\n";
        tokio::fs::write(root.join("nuget.config"), regenerated)
            .await
            .unwrap();

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "our source gone → drift must be reported: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            regenerated,
            "the user's regenerated config is left alone"
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "a regenerated config names nothing under .socket/vendor: the uuid dir is removed"
        );
    }

    #[test]
    fn excise_source_mapping_matches_authored_block_only() {
        let cfg = "  <packageSourceMapping>\n\
                   \x20   <packageSource key=\"nuget.org\">\n\
                   \x20     <package pattern=\"*\" />\n\
                   \x20   </packageSource>\n\
                   \x20   <packageSource key=\"socket-patch-abc\">\n\
                   \x20     <package pattern=\"Newtonsoft.Json\" />\n\
                   \x20   </packageSource>\n\
                   \x20 </packageSourceMapping>\n";
        let block = excise_source_mapping(cfg, "socket-patch-abc", "\n").unwrap();
        assert!(block.contains("key=\"socket-patch-abc\""));
        assert!(block.contains("Newtonsoft.Json"));
        // Does not swallow the sibling nuget.org block.
        assert!(!block.contains("nuget.org"));
        // Absent key → None.
        assert!(excise_source_mapping(cfg, "socket-patch-missing", "\n").is_none());
    }

    #[tokio::test]
    async fn no_lockfile_still_wires_with_warning() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert!(root.join("nuget.config").exists());
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_nuget_no_lockfile"),
            "missing lock is surfaced: {warnings:?}"
        );
        // No lock wiring record (only the two config records).
        assert_eq!(entry.unwrap().wiring.len(), 2);
    }

    #[tokio::test]
    async fn dry_run_writes_nothing() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none());
        assert!(!root.join(".socket").exists(), "no artifact created");
        assert!(!root.join("nuget.config").exists(), "no config created");
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock_before
        );
    }

    /// An autocrlf checkout of the uuid `.gitignore` is not rewritten.
    #[tokio::test]
    async fn a_crlf_uuid_gitignore_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".gitignore");
        std::fs::write(&path, "!*\r\n").unwrap();
        super::write_uuid_gitignore(tmp.path()).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"!*\r\n");
        std::fs::write(&path, "stale\n").unwrap();
        super::write_uuid_gitignore(tmp.path()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            super::UUID_GITIGNORE
        );
    }

    /// #1061: GitHub's stock VisualStudio.gitignore ignores `*.nupkg`. The
    /// uuid dir gets a `.gitignore` that re-includes the vendored nupkg, so
    /// the commit the vendored workflow ends with carries it.
    #[tokio::test]
    async fn a_nupkg_ignore_rule_is_overridden_by_the_uuid_gitignore() {
        use crate::vendor::test_support::{git_project, VISUAL_STUDIO_GITIGNORE};
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        if git_project(root, VISUAL_STUDIO_GITIGNORE).is_none() {
            return;
        }
        assert!(
            super::super::npm_dir::gitignored(root, &[copy_rel()])
                .await
                .is_some(),
            "precondition: the stock rules ignore the nupkg"
        );
        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert_eq!(
            std::fs::read_to_string(root.join(format!(".socket/vendor/nuget/{UUID}/.gitignore")))
                .unwrap(),
            UUID_GITIGNORE
        );
        assert_eq!(
            super::super::npm_dir::gitignored(root, &[copy_rel()]).await,
            None,
            "git commits the vendored nupkg"
        );
    }

    /// #1061: a rule ignoring the uuid dir itself can't be overridden from
    /// inside it, so vendoring refuses before writing anything, dry run
    /// included.
    #[tokio::test]
    async fn a_directory_ignore_rule_refuses_before_any_write() {
        use crate::vendor::test_support::git_project;
        for rule in [".socket/", ".socket/vendor/", "nuget/"] {
            for dry_run in [false, true] {
                let (dir, blobs, installed, record) = fixture(true, None).await;
                let root = dir.path();
                if git_project(root, &format!("{rule}\n")).is_none() {
                    return;
                }
                let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
                let (code, detail) =
                    unwrap_refused(run_vendor(root, &blobs, &installed, &record, dry_run).await);
                assert_eq!(code, "vendor_artifact_gitignored", "{rule}: {detail}");
                assert!(detail.contains(rule), "{rule}: {detail}");
                assert!(!root.join(".socket").exists(), "{rule}: nothing written");
                assert!(!root.join("nuget.config").exists(), "{rule}: no config");
                assert_eq!(
                    tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
                    lock_before
                );
                // An empty patch is refused too, never a calm success.
                let mut empty = record.clone();
                empty.files.clear();
                let (code, _) =
                    unwrap_refused(run_vendor(root, &blobs, &installed, &empty, dry_run).await);
                assert_eq!(code, "vendor_artifact_gitignored", "{rule}: empty patch");
            }
        }
    }

    #[tokio::test]
    async fn refuses_unsafe_coordinates() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let mut bad = record.clone();
        bad.uuid = "../../escape".to_string();
        let (code, _d) = unwrap_refused(run_vendor(root, &blobs, &installed, &bad, false).await);
        assert_eq!(code, "unsafe_coordinates");
        assert!(!root.join(".socket").exists(), "refusal writes nothing");

        // A traversal/injection in the coordinate name is refused too.
        let sources = PatchSources::blobs_only(&blobs);
        let (code, _d) = unwrap_refused(
            crate::vendor::test_support::vendor_nuget(
                "pkg:nuget/../evil@1.0.0",
                &installed,
                root,
                &record,
                &sources,
                "t",
                false,
                false,
                None,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");
    }

    // ── comment-blind wiring ───────────────────────────────────────────────

    /// `t` with every `<!-- … -->` span dropped — what NuGet actually reads.
    fn visible_text(t: &str) -> String {
        let mut out = String::new();
        let mut rest = t;
        while let Some(start) = rest.find("<!--") {
            out.push_str(&rest[..start]);
            match rest[start + 4..].find("-->") {
                Some(end) => rest = &rest[start + 4 + end + 3..],
                None => rest = "",
            }
        }
        out.push_str(rest);
        out
    }

    #[test]
    fn wires_outside_commented_package_sources() {
        // A commented-out <packageSources> block above the real one: the
        // vendored <add> must land in the REAL section. NuGet never reads a
        // comment — a source wired into one silently restores the UNPATCHED
        // package while vendor reports success.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <!--\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"old\" value=\"https://old/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    \x20 -->\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"corp\" value=\"https://corp/nuget/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let vis = visible_text(&edit.new_text);
        assert!(
            vis.contains(&format!("<add key=\"{}\"", source_key())),
            "the vendored source must be outside comments: {}",
            edit.new_text
        );
        assert!(
            vis.contains("<package pattern=\"Newtonsoft.Json\" />"),
            "the id mapping must be outside comments: {}",
            edit.new_text
        );
        // The catch-all fans out to the ACTIVE source, not the commented one.
        assert!(
            vis.contains("<packageSource key=\"corp\">"),
            "catch-all target is the active corp source: {}",
            edit.new_text
        );
        assert!(
            !edit.new_text.contains("<packageSource key=\"old\">"),
            "a commented-out source must not become a catch-all target: {}",
            edit.new_text
        );
    }

    #[test]
    fn commented_mapping_section_gets_real_mapping() {
        // The only </packageSourceMapping> is inside a comment: treating it as
        // an existing section drops our mapping inside the comment (invisible
        // to NuGet) and skips the load-bearing catch-all.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"corp\" value=\"https://corp/nuget/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    \x20 <!--\n\
                    \x20 <packageSourceMapping>\n\
                    \x20   <packageSource key=\"corp\">\n\
                    \x20     <package pattern=\"*\" />\n\
                    \x20   </packageSource>\n\
                    \x20 </packageSourceMapping>\n\
                    \x20 -->\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let vis = visible_text(&edit.new_text);
        assert!(
            vis.contains(&format!("<packageSource key=\"{}\">", source_key())),
            "our mapping must live in a REAL section: {}",
            edit.new_text
        );
        assert!(
            vis.contains("<packageSource key=\"corp\">")
                && vis.contains("<package pattern=\"*\" />"),
            "creating the mapping from scratch needs the catch-all: {}",
            edit.new_text
        );
    }

    #[test]
    fn catch_all_skips_commented_sources() {
        // A commented-out <add> inside the real packageSources must not become
        // a catch-all target — mapping `*` to a source NuGet cannot see
        // hard-fails every restore.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <!-- <add key=\"old\" value=\"https://old/v3/index.json\" /> -->\n\
                    \x20   <add key=\"corp\" value=\"https://corp/nuget/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert!(t.contains("<packageSource key=\"corp\">"), "{t}");
        assert!(
            !t.contains("<packageSource key=\"old\">"),
            "a commented-out source must not become a catch-all target: {t}"
        );
    }

    #[test]
    fn seeds_org_when_sources_all_commented() {
        // Every source is commented out and the org URL only appears inside
        // the comment: a from-scratch mapping must seed a REAL nuget.org
        // source, else the socket-only mapping NU1100s every other package.
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <!-- <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" /> -->\n\
                    \x20 </packageSources>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let vis = visible_text(&edit.new_text);
        assert!(
            vis.contains("<add key=\"nuget.org\""),
            "nuget.org must be seeded as an ACTIVE source: {}",
            edit.new_text
        );
        assert!(
            vis.contains("    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />"),
            "the catch-all must target the seeded active source: {}",
            edit.new_text
        );
    }

    // ── wired hot-path rebuild ─────────────────────────────────────────────

    #[tokio::test]
    async fn wired_rebuild_reports_vendored_nupkg_path() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let (r2, e2, w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        // A refreshed fingerprint whose only wiring is the re-pinned lock:
        // the config records stay with the first run's entry.
        let e2 = e2.expect("the rebuild refreshes the ledger fingerprint");
        assert!(
            e2.wiring.iter().all(|w| w.kind == LOCK_WIRING_KIND),
            "{:?}",
            e2.wiring
        );
        assert!(w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"));
        assert_eq!(
            r2.package_path,
            root.join(copy_rel()).display().to_string(),
            "the hot-path rebuild must report the vendored nupkg, not the deleted temp stage"
        );
    }

    #[tokio::test]
    async fn rerun_with_no_matching_lock_entry_is_idempotent() {
        // A lock that never resolved the patched id: nothing to pin (run 1
        // warns), and a rerun must be AlreadyPatched — not a phantom "missing
        // or stale" artifact rebuild on every invocation.
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let other_lock = serde_json::to_string_pretty(&json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Some.Other.Pkg": {
                        "type": "Direct",
                        "requested": "[1.0.0, )",
                        "resolved": "1.0.0",
                        "contentHash": "OTHERhash=="
                    }
                }
            }
        }))
        .unwrap();
        tokio::fs::write(root.join(PACKAGES_LOCK), &other_lock)
            .await
            .unwrap();

        let (r1, e1, w1) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        assert!(w1
            .iter()
            .any(|w| w.code == "vendor_nuget_lock_entry_absent"));

        let (r2, e2, w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none());
        assert!(
            !w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "an unpinnable lock must not force a phantom rebuild on every rerun: {w2:?}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            other_lock,
            "nothing to pin — the lock must stay untouched"
        );
    }

    #[tokio::test]
    async fn wired_rerun_with_corrupt_lock_fails() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        // The lock rots after vendoring. The fresh path fails closed on an
        // unparseable lock; the wired rebuild leg must not silently skip the
        // re-pin and report success instead.
        tokio::fs::write(root.join(PACKAGES_LOCK), b"{ not json")
            .await
            .unwrap();
        let (r2, e2, _w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(e2.is_none());
        assert!(
            !r2.success,
            "a corrupt lock must fail the rerun, not vanish"
        );
        assert!(
            r2.error.as_deref().unwrap_or("").contains("unparseable"),
            "{:?}",
            r2.error
        );
        assert!(
            root.join(copy_rel()).exists(),
            "the wired feed keeps its artifact"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hot_path_lock_write_failure_keeps_wired_artifact() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        // A read-only project root blocks the lock's atomic stage file. Skip
        // when the environment ignores modes (running as root).
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(root.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(root.join(".probe"));
            tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return;
        }
        let outcome = run_vendor(root, &blobs, &installed, &record, false).await;
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        let (r2, _e2, _w2) = unwrap_done(outcome);
        assert!(!r2.success, "the failed lock re-pin must be reported");
        assert!(
            root.join(copy_rel()).exists(),
            "nuget.config (from run 1) still points at the feed — the rebuilt \
             nupkg must survive a lock re-pin failure or restore bricks"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hot_path_nupkg_write_failure_keeps_wired_feed_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);

        // The committed nupkg rots (stale bytes) — the rerun takes the wired
        // hot-path rebuild leg. A read-only uuid dir then blocks the rebuilt
        // nupkg's atomic stage file. Skip when modes are ignored (root).
        let stale = b"stale-but-previously-servable".to_vec();
        tokio::fs::write(root.join(copy_rel()), &stale)
            .await
            .unwrap();
        let uuid_dir = root.join(format!(".socket/vendor/nuget/{UUID}"));
        tokio::fs::set_permissions(&uuid_dir, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(uuid_dir.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(uuid_dir.join(".probe"));
            tokio::fs::set_permissions(&uuid_dir, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return;
        }
        let outcome = run_vendor(root, &blobs, &installed, &record, false).await;
        let _ = tokio::fs::set_permissions(&uuid_dir, std::fs::Permissions::from_mode(0o755)).await;

        let (r2, _e2, _w2) = crate::vendor::test_support::expect_failed(outcome);
        assert!(!r2.success, "the failed rebuild write must be reported");
        // nuget.config (from run 1) still routes the patched id EXCLUSIVELY at
        // this dir: deleting it on the wired path would leave the mapping
        // pointing at nothing — every cold restore of the patched package
        // hard-fails until a re-vendor or revert (module-doc invariant, same
        // as the lock re-pin failure above).
        assert!(
            uuid_dir.exists(),
            "the wired feed dir must survive a rebuild write failure"
        );
        assert_eq!(
            tokio::fs::read(root.join(copy_rel())).await.unwrap(),
            stale,
            "the previously committed nupkg must survive the failed write"
        );
    }

    // ── tamper-able wiring `file` ──────────────────────────────────────────

    #[tokio::test]
    async fn revert_refuses_wiring_file_outside_project_root() {
        // state.json is committed and tamper-able: a crafted wiring `file`
        // must not read or write through `../` out of the project root (the
        // fast path would overwrite an arbitrary file with attacker-chosen
        // `original` bytes).
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        tokio::fs::write(&outside, b"precious").await.unwrap();
        let root = dir.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();

        let entry = VendorEntry::new(
            "nuget".to_string(),
            PURL.to_string(),
            UUID.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: copy_rel(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            vec![WiringRecord {
                file: "../outside.txt".to_string(),
                kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
                action: WiringAction::Rewritten,
                key: Some(source_key()),
                original: Some(Value::String("EVIL".to_string())),
                new: Some(Value::String("precious".to_string())),
            }],
        );
        let outcome = revert_nuget(&entry, &root, false).await;
        assert!(
            !outcome.success,
            "an escaping wiring file must refuse the revert: {outcome:?}"
        );
        assert_eq!(
            tokio::fs::read(&outside).await.unwrap(),
            b"precious",
            "the file outside the project root must not be touched"
        );
    }

    // ── mode preservation (unix) ───────────────────────────────────────────

    #[cfg(unix)]
    async fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        tokio::fs::metadata(p).await.unwrap().permissions().mode() & 0o7777
    }

    fn preexisting_cfg() -> &'static str {
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <configuration>\n\
         \x20 <packageSources>\n\
         \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
         \x20 </packageSources>\n\
         </configuration>\n"
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vendor_preserves_config_and_lock_modes() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        tokio::fs::set_permissions(
            root.join("nuget.config"),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();
        tokio::fs::set_permissions(
            root.join(PACKAGES_LOCK),
            std::fs::Permissions::from_mode(0o640),
        )
        .await
        .unwrap();

        let (result, _e, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            mode_of(&root.join("nuget.config")).await,
            0o600,
            "wiring must not reset nuget.config's mode"
        );
        assert_eq!(
            mode_of(&root.join(PACKAGES_LOCK)).await,
            0o640,
            "the lock pin must not reset packages.lock.json's mode"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hot_path_repin_preserves_lock_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        tokio::fs::set_permissions(
            root.join(PACKAGES_LOCK),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let (r2, _e2, _w2) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert_eq!(
            mode_of(&root.join(PACKAGES_LOCK)).await,
            0o600,
            "the hot-path re-pin must not reset packages.lock.json's mode"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn revert_preserves_config_and_lock_modes() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();
        tokio::fs::set_permissions(
            root.join("nuget.config"),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();
        tokio::fs::set_permissions(
            root.join(PACKAGES_LOCK),
            std::fs::Permissions::from_mode(0o640),
        )
        .await
        .unwrap();

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            preexisting_cfg()
        );
        assert_eq!(
            mode_of(&root.join("nuget.config")).await,
            0o600,
            "the whole-file config restore must not reset its mode"
        );
        assert_eq!(
            mode_of(&root.join(PACKAGES_LOCK)).await,
            0o640,
            "the lock unpin must not reset packages.lock.json's mode"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn revert_excise_preserves_config_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();
        // A user edit after vendoring forces the excise path.
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        let edited = wired.replacen(
            "</configuration>",
            "<!-- user note -->\n</configuration>",
            1,
        );
        assert_ne!(edited, wired);
        tokio::fs::write(root.join("nuget.config"), &edited)
            .await
            .unwrap();
        tokio::fs::set_permissions(
            root.join("nuget.config"),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let after = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(!after.contains(&source_key()), "excised: {after}");
        assert!(after.contains("user note"), "user edit kept: {after}");
        assert_eq!(
            mode_of(&root.join("nuget.config")).await,
            0o600,
            "the excise write must not reset nuget.config's mode"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_lock_edit_unwind_preserves_config_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(false, Some(preexisting_cfg())).await;
        let root = dir.path();
        tokio::fs::write(root.join(PACKAGES_LOCK), b"{ not json")
            .await
            .unwrap();
        tokio::fs::set_permissions(
            root.join("nuget.config"),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(!result.success, "unparseable lock fails the vendor");
        assert!(entry.is_none());
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            preexisting_cfg(),
            "the config unwind restores the original"
        );
        assert_eq!(
            mode_of(&root.join("nuget.config")).await,
            0o600,
            "the unwind restore must not reset nuget.config's mode"
        );
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "partial uuid dir removed"
        );
    }

    // ── FIFO-squatting wedges (unix) ───────────────────────────────────────

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(
            rc,
            0,
            "mkfifo(2) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    /// Await `fut` under the FIFO-wedge deadline. On timeout, connect a writer
    /// to `fifo` so the blocked `open(2)` in the runtime's blocking pool is
    /// released (letting the test FAIL instead of hanging the whole suite),
    /// then panic with `what`.
    #[cfg(unix)]
    async fn expect_fast<T>(
        fut: impl std::future::Future<Output = T>,
        fifo: &Path,
        what: &str,
    ) -> T {
        let deadline = std::time::Duration::from_secs(5);
        match tokio::time::timeout(deadline, fut).await {
            Ok(v) => v,
            Err(_) => {
                let _ = std::fs::OpenOptions::new().write(true).open(fifo);
                panic!("{what}");
            }
        }
    }

    /// A FIFO planted as the project `nuget.config` must surface the
    /// fail-closed unreadable refusal instead of wedging every vendor run
    /// forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_nuget_config_fails_fast_in_vendor() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let cfg = root.join("nuget.config");
        mkfifo(&cfg);

        let outcome = expect_fast(
            run_vendor(root, &blobs, &installed, &record, false),
            &cfg,
            "vendor must fail fast on a FIFO nuget.config, not wedge",
        )
        .await;
        let (code, _d) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_nuget_config_unreadable");
    }

    /// A FIFO planted as `packages.lock.json` must surface the fail-closed
    /// unreadable refusal instead of wedging every vendor run forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lockfile_fails_fast_in_vendor() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let lock = root.join(PACKAGES_LOCK);
        mkfifo(&lock);

        let outcome = expect_fast(
            run_vendor(root, &blobs, &installed, &record, false),
            &lock,
            "vendor must fail fast on a FIFO packages.lock.json, not wedge",
        )
        .await;
        let (code, _d) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_nuget_lock_unreadable");
    }

    /// A FIFO planted as the committed vendored nupkg (the tamper-able tree)
    /// must read as out-of-sync — triggering the artifact rebuild that
    /// atomically replaces it — instead of wedging the in-sync hot path
    /// forever. The one guarded read of the nupkg (`read_zip_artifact` in
    /// common.rs) feeds both the member-hash check and the lock content-hash
    /// pin; this pins that the read fails fast on a FIFO.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_vendored_nupkg_fails_fast_and_rebuilds_on_hot_path() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let nupkg = root.join(copy_rel());
        let real = tokio::fs::read(&nupkg).await.unwrap();
        tokio::fs::remove_file(&nupkg).await.unwrap();
        mkfifo(&nupkg);

        let outcome = expect_fast(
            run_vendor(root, &blobs, &installed, &record, false),
            &nupkg,
            "the in-sync probe must fail fast on a FIFO vendored nupkg, not wedge",
        )
        .await;
        let (r2, e2, w2) = unwrap_done(outcome);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_some_and(|e| e.wiring.iter().all(|w| w.kind == LOCK_WIRING_KIND)),
            "artifact-only rebuild never re-records the config wiring"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "FIFO nupkg must read as stale and trigger the rebuild: {w2:?}"
        );
        assert_eq!(
            tokio::fs::read(&nupkg).await.unwrap(),
            real,
            "the rebuild must atomically replace the FIFO with the real nupkg"
        );
    }

    /// A FIFO planted as `nuget.config` must fail the revert fast and loudly —
    /// keeping the uuid dir for a retry — instead of wedging `--revert`
    /// forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_nuget_config_fails_fast_in_revert() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();
        let cfg = root.join("nuget.config");
        tokio::fs::remove_file(&cfg).await.unwrap();
        mkfifo(&cfg);

        let outcome = expect_fast(
            revert_nuget(&entry, root, false),
            &cfg,
            "revert must fail fast on a FIFO nuget.config, not wedge",
        )
        .await;
        assert!(
            !outcome.success,
            "an unreadable nuget.config must fail the revert"
        );
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unreadable")),
            "error names the unreadable nuget.config: {:?}",
            outcome.error
        );
        assert!(
            root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "the artifact must survive a failed revert for the retry"
        );
    }

    /// A FIFO planted as `packages.lock.json` must fail the revert fast and
    /// loudly — before the config wiring is touched — instead of wedging
    /// `--revert` forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lockfile_fails_fast_in_revert() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();
        let lock = root.join(PACKAGES_LOCK);
        tokio::fs::remove_file(&lock).await.unwrap();
        mkfifo(&lock);

        let outcome = expect_fast(
            revert_nuget(&entry, root, false),
            &lock,
            "revert must fail fast on a FIFO packages.lock.json, not wedge",
        )
        .await;
        assert!(
            !outcome.success,
            "an unreadable packages.lock.json must fail the revert"
        );
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unreadable")),
            "error names the unreadable lock: {:?}",
            outcome.error
        );
        // The lock record fails first (reverse order) — the config wiring must
        // be left untouched for the retry.
        let cfg = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(
            cfg.contains(&source_key()),
            "config wiring untouched after the early lock failure: {cfg}"
        );
    }

    // ── refusal + no-op edges ──────────────────────────────────────────────

    /// A purl from another ecosystem is refused before any disk access.
    #[tokio::test]
    async fn refuses_non_nuget_purl() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let sources = PatchSources::blobs_only(&blobs);
        let (code, detail) = unwrap_refused(
            crate::vendor::test_support::vendor_nuget(
                "pkg:npm/foo@1.0.0",
                &installed,
                root,
                &record,
                &sources,
                "t",
                false,
                false,
                None,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");
        assert!(detail.contains("not a nuget purl"), "{detail}");
        assert!(!root.join(".socket").exists(), "refusal writes nothing");
    }

    /// A patch record with no files is a no-op success: nothing to vendor,
    /// nothing written, no ledger entry.
    #[tokio::test]
    async fn empty_files_record_is_noop_success() {
        let (dir, blobs, installed, mut record) = fixture(true, None).await;
        let root = dir.path();
        record.files.clear();
        let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "no ledger entry for an empty patch");
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        assert!(!root.join(".socket").exists(), "no artifact written");
        assert!(!root.join("nuget.config").exists(), "no config written");
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock_before
        );
    }

    // ── wired hot path without a lockfile ──────────────────────────────────

    /// The in-sync rerun of a project with NO packages.lock.json short-circuits
    /// to AlreadyPatched (an absent lock is trivially in sync).
    #[tokio::test]
    async fn wired_rerun_without_lockfile_is_already_patched() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let (r1, e1, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());

        let (r2, e2, w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none(), "in-sync rerun must not re-record");
        assert!(
            !w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "lock-less in-sync rerun is AlreadyPatched, not a rebuild: {w2:?}"
        );
        assert!(
            !root.join(PACKAGES_LOCK).exists(),
            "no lockfile may appear on a lock-less rerun"
        );
    }

    /// The wired rebuild leg of a lock-less project re-materialises the nupkg
    /// and skips the re-pin entirely (there is no lock to pin).
    #[tokio::test]
    async fn wired_rebuild_without_lockfile_skips_repin() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let (r2, e2, w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_some_and(|e| e.wiring.is_empty()),
            "no lock to re-pin: a refreshed fingerprint with no wiring"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        assert!(root.join(copy_rel()).exists(), "nupkg re-materialised");
        assert!(
            !root.join(PACKAGES_LOCK).exists(),
            "no lockfile invented by the rebuild leg"
        );
    }

    /// Wired + stale with the blob store emptied: the rebuild's apply failure
    /// comes back as an un-successful ApplyResult; the config and lock stay as
    /// run 1 left them.
    #[tokio::test]
    async fn wired_rebuild_apply_failure_keeps_wiring_untouched() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let cfg1 = tokio::fs::read(root.join("nuget.config")).await.unwrap();
        let lock1 = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let empty = tempfile::tempdir().unwrap();
        let sources = PatchSources::blobs_only(empty.path());
        let outcome = crate::vendor::test_support::vendor_nuget(
            PURL, &installed, root, &record, &sources, "t", false, false, None,
        )
        .await;
        let (r2, e2, _w2) = crate::vendor::test_support::expect_failed(outcome);
        assert!(!r2.success, "a failed apply must be reported");
        assert!(r2.error.is_some());
        assert!(e2.is_none());
        assert_eq!(
            tokio::fs::read(root.join("nuget.config")).await.unwrap(),
            cfg1
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock1
        );
    }

    /// Wired + stale with a lock that never resolved the patched id: the
    /// rebuild succeeds and the re-pin is a no-op (nothing to pin).
    #[tokio::test]
    async fn wired_rebuild_with_unpinnable_lock_leaves_lock_untouched() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let other_lock = serde_json::to_string_pretty(&json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Some.Other.Pkg": {
                        "type": "Direct",
                        "requested": "[1.0.0, )",
                        "resolved": "1.0.0",
                        "contentHash": "OTHERhash=="
                    }
                }
            }
        }))
        .unwrap();
        tokio::fs::write(root.join(PACKAGES_LOCK), &other_lock)
            .await
            .unwrap();

        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let (r2, e2, w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_some_and(|e| e.wiring.is_empty()),
            "nothing re-pinned: a refreshed fingerprint with no wiring"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        assert!(root.join(copy_rel()).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                .await
                .unwrap(),
            other_lock,
            "an unpinnable lock stays byte-identical through the rebuild"
        );
    }

    /// A DRY run on a wired-but-stale project must fall through to the
    /// verify-only preview: success, and zero writes.
    #[tokio::test]
    async fn wired_stale_dry_run_previews_without_writes() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, _e, _w) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let cfg1 = tokio::fs::read(root.join("nuget.config")).await.unwrap();
        let lock1 = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();

        let (r2, e2, _w2) = unwrap_done(run_vendor(root, &blobs, &installed, &record, true).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none());
        assert!(
            !root.join(copy_rel()).exists(),
            "dry run must not rebuild the artifact"
        );
        assert_eq!(
            tokio::fs::read(root.join("nuget.config")).await.unwrap(),
            cfg1
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock1
        );
    }

    // ── config-edit failure shapes ─────────────────────────────────────────

    /// A pre-existing config with no `</configuration>` fails the FRESH vendor
    /// after the artifact was built — the partial uuid dir is removed and no
    /// project file is touched.
    #[tokio::test]
    async fn config_without_closing_tag_fails_and_cleans_uuid_dir() {
        let broken = "<configuration>";
        let (dir, blobs, installed, record) = fixture(true, Some(broken)).await;
        let root = dir.path();
        let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("malformed XML"),
            "{:?}",
            result.error
        );
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "partial uuid dir removed"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            broken,
            "the malformed config is left byte-identical"
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock_before
        );
    }

    /// No <packageSources> anywhere: the section is created before
    /// `</configuration>`, seeded with nuget.org (the catch-all target) plus
    /// our source.
    #[test]
    fn config_without_sources_section_gets_one_created() {
        let orig = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <configuration>\n\
                    </configuration>\n";
        let edit = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap();
        let t = &edit.new_text;
        assert_eq!(t.matches("<packageSources>").count(), 1, "{t}");
        assert!(
            t.contains("<add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />"),
            "{t}"
        );
        assert!(t.contains(&format!("<add key=\"{}\"", source_key())), "{t}");
        // The created section sits before </configuration>, which stays last.
        assert!(t.find("<packageSources>").unwrap() < t.find("</configuration>").unwrap());
        assert!(
            t.contains(
                "    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n    </packageSource>"
            ),
            "{t}"
        );
        assert!(t.contains("<package pattern=\"Newtonsoft.Json\" />"), "{t}");
        assert!(t.trim_end().ends_with("</configuration>"));
    }

    /// A `<packageSources>` outside a `<configuration>` root is not a section
    /// NuGet reads, so it is no anchor: the edit fails on the missing root.
    #[test]
    fn config_without_configuration_root_errs() {
        let orig = "<packageSources>\n</packageSources>\n";
        let err = build_config_edit(
            Some(orig),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .err()
        .expect("a config without </configuration> must fail the edit");
        assert!(err.contains("no </configuration> to edit"), "{err}");
    }

    /// An unclosed root is malformed XML: fail-closed before any splice.
    #[test]
    fn config_with_unclosed_root_errs() {
        let err = build_config_edit(
            Some("<configuration>"),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .err()
        .expect("an anchorless config must fail the edit");
        assert!(err.contains("malformed XML"), "{err}");
    }

    // ── marker write failure is a warning, not a failure ───────────────────

    #[tokio::test]
    async fn marker_write_failure_warns_but_vendor_succeeds() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        // A DIRECTORY squatting the marker path makes write_marker's atomic
        // rename fail while everything else wires normally.
        let marker_path = root.join(format!(".socket/vendor/nuget/{UUID}/{VENDOR_MARKER_FILE}"));
        tokio::fs::create_dir_all(&marker_path).await.unwrap();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            entry.is_some(),
            "a marker failure must not drop the ledger entry"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );
        // The vendor itself is fully wired.
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        assert_eq!(
            read_nupkg_entry(&nupkg, "LICENSE.md").as_deref(),
            Some(PATCHED)
        );
        let cfg = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(cfg.contains(&source_key()));
        let lock = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert!(lock.contains(&sha512_base64_of(&nupkg)));
    }

    // ── revert entry validation edges ──────────────────────────────────────

    fn entry_with_wiring(uuid: &str, wiring: Vec<WiringRecord>) -> VendorEntry {
        VendorEntry::new(
            "nuget".to_string(),
            PURL.to_string(),
            uuid.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: copy_rel(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            wiring,
        )
    }

    /// A tampered state.json uuid must refuse the revert fail-closed before
    /// any disk access.
    #[tokio::test]
    async fn revert_refuses_non_canonical_uuid() {
        let dir = tempfile::tempdir().unwrap();
        let entry = entry_with_wiring("../../escape", Vec::new());
        let outcome = revert_nuget(&entry, dir.path(), false).await;
        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("non-canonical patch uuid"),
            "{:?}",
            outcome.error
        );
    }

    /// An unrecognized wiring kind (a NEWER state.json) is skipped with a
    /// drift warning — forward-compat, never a hard failure.
    #[tokio::test]
    async fn revert_unknown_wiring_kind_warns_and_continues() {
        let dir = tempfile::tempdir().unwrap();
        let entry = entry_with_wiring(
            UUID,
            vec![WiringRecord {
                file: "nuget.config".to_string(),
                kind: "bogus_kind".to_string(),
                action: WiringAction::Added,
                key: Some("Newtonsoft.Json".to_string()),
                original: None,
                new: None,
            }],
        );
        let outcome = revert_nuget(&entry, dir.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.iter().any(|w| {
                w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("unrecognized wiring kind")
            }),
            "{:?}",
            outcome.warnings
        );
    }

    /// A config source record with no `key` (tampered/truncated state.json) is
    /// drift: warned, and the live config left alone.
    #[tokio::test]
    async fn revert_config_record_without_key_is_drift() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cfg = "<configuration>\n</configuration>\n";
        tokio::fs::write(root.join("nuget.config"), cfg)
            .await
            .unwrap();
        let entry = entry_with_wiring(
            UUID,
            vec![WiringRecord {
                file: "nuget.config".to_string(),
                kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
                action: WiringAction::Rewritten,
                key: None,
                original: None,
                new: None,
            }],
        );
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            cfg,
            "a key-less record must not touch the live config"
        );
        assert!(
            !outcome.kept_artifact,
            "a config that names no uuid dir keeps nothing: {:?}",
            outcome.warnings
        );
    }

    /// A drift-skipped config record whose live `nuget.config` STILL routes
    /// the package at the uuid dir — re-serialized by tooling, so neither
    /// authored element matches verbatim — keeps the artifact (and, through
    /// `kept_artifact`, the ledger entry): deleting it would point the
    /// exclusive `packageSourceMapping` at a gone dir and brick every cold
    /// restore. Parity with the lock backends' drift-keep.
    #[tokio::test]
    async fn revert_drift_keeps_the_artifact_while_the_config_still_routes_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let uuid_dir = root.join(format!(".socket/vendor/nuget/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(uuid_dir.join("x.nupkg"), b"zip")
            .await
            .unwrap();
        // Same routing as vendor wrote, different spelling (`/>` without the
        // space, no mapping block): case (c) of the config restore.
        let cfg = format!(
            "<configuration>\n  <packageSources>\n    <add key=\"socket-patch-{UUID}\" \
             value=\".socket/vendor/nuget/{UUID}\"/>\n  </packageSources>\n</configuration>\n"
        );
        tokio::fs::write(root.join("nuget.config"), &cfg)
            .await
            .unwrap();
        let entry = entry_with_wiring(
            UUID,
            vec![WiringRecord {
                file: "nuget.config".to_string(),
                kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
                action: WiringAction::Rewritten,
                key: Some(format!("socket-patch-{UUID}")),
                original: None,
                new: None,
            }],
        );
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_artifact_kept"),
            "the keep is surfaced: {:?}",
            outcome.warnings
        );
        assert!(
            uuid_dir.join("x.nupkg").is_file(),
            "the artifact the live config still routes at is kept"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            cfg,
            "the drifted config is left alone"
        );
    }

    /// The vendored config already deleted by hand: the source record treats
    /// "already gone" as done, and the rest of the revert completes.
    #[tokio::test]
    async fn revert_with_config_already_deleted_succeeds() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let lock_before = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(root.join("nuget.config"))
            .await
            .unwrap();

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "uuid dir removed"
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock_before,
            "lock restored despite the missing config"
        );
        assert!(!root.join("nuget.config").exists(), "no config resurrected");
    }

    // ── dry-run revert previews without writes ─────────────────────────────

    #[tokio::test]
    async fn dry_run_revert_in_sync_touches_nothing() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let cfg = tokio::fs::read(root.join("nuget.config")).await.unwrap();
        let lock = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();
        let nupkg = tokio::fs::read(root.join(copy_rel())).await.unwrap();

        let outcome = revert_nuget(&entry, root, true).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "an in-sync dry revert has no drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(root.join("nuget.config")).await.unwrap(),
            cfg
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock
        );
        assert_eq!(tokio::fs::read(root.join(copy_rel())).await.unwrap(), nupkg);
        assert!(
            root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "artifact dir kept on dry run"
        );
    }

    #[tokio::test]
    async fn dry_run_revert_after_user_edit_touches_nothing() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        // A user edit forces the excise path (live != what vendor wrote).
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        let edited = wired.replacen(
            "</configuration>",
            "<!-- user note -->\n</configuration>",
            1,
        );
        assert_ne!(edited, wired);
        tokio::fs::write(root.join("nuget.config"), &edited)
            .await
            .unwrap();
        let lock = tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap();

        let outcome = revert_nuget(&entry, root, true).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            edited,
            "dry-run excise must not modify the config"
        );
        assert_eq!(
            tokio::fs::read(root.join(PACKAGES_LOCK)).await.unwrap(),
            lock
        );
        assert!(root.join(format!(".socket/vendor/nuget/{UUID}")).exists());
    }

    /// A regular FILE squatting the uuid dir path: create_dir_all fails, the
    /// vendor reports it, and no config is written. (The squatting file itself
    /// survives — remove_tree removes trees, not files: pinned as the current
    /// husk behavior.)
    #[tokio::test]
    async fn squatted_uuid_path_fails_and_writes_no_config() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let parent = root.join(".socket/vendor/nuget");
        tokio::fs::create_dir_all(&parent).await.unwrap();
        tokio::fs::write(parent.join(UUID), b"squatter")
            .await
            .unwrap();

        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(root, &blobs, &installed, &record, false).await,
        );
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot create"),
            "{:?}",
            result.error
        );
        assert!(
            !root.join("nuget.config").exists(),
            "no config after a failed artifact write"
        );
        assert!(
            parent.join(UUID).is_file(),
            "the squatting file survives the cleanup attempt"
        );
    }

    // ── service prebuilt (Tier A) arms ─────────────────────────────────────

    #[tokio::test]
    async fn service_prebuilt_used_writes_served_bytes_verbatim() {
        use crate::api::client::{ApiClient, ApiClientOptions};
        use crate::vendor::npm_pack::PackedTarball;
        use crate::vendor::VendorSource;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let server = MockServer::start().await;
        let served = make_nupkg(PATCHED);
        let sri = PackedTarball::from_bytes(&served).integrity;
        let serve_path =
            "/patch/nuget/newtonsoft.json/13.0.3/tok/uuid/newtonsoft.json.13.0.3.nupkg";
        let serve_url = format!("{}{serve_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": serve_url,
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sri } }]
                }}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(serve_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served.clone()))
            .mount(&server)
            .await;
        let cfg = VendorServiceConfig {
            maven_config: None,
            source: VendorSource::Service,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: server.uri(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
                .with_vendor_retry(crate::api::client::VendorRetryPolicy::none()),
            ),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline: false,
        };

        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_nuget(
            PURL,
            &installed,
            root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&cfg),
        )
        .await;
        let (result, entry, warnings) = unwrap_done(outcome);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        // Tier A: the served bytes ARE the artifact, written VERBATIM — the
        // signature part is still present (service bytes are trusted, never
        // re-zipped locally).
        let got = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        assert_eq!(got, served);
        assert!(
            read_nupkg_entry(&got, ".signature.p7s").is_some(),
            "verbatim copy keeps the signature part"
        );
        // Wiring ran normally over the downloaded artifact.
        let cfg_text = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(cfg_text.contains(&source_key()));
        let lock = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert!(
            lock.contains(&sha512_base64_of(&served)),
            "lock pinned at the served bytes"
        );
        assert_eq!(entry.expect("ledger entry").wiring.len(), 3);
    }

    /// A terminal service miss under `--vendor-source=service` is a hard
    /// refusal — never a quiet local rebuild — and leaves no partial state.
    #[tokio::test]
    async fn service_prebuilt_miss_hard_fails_under_service_source() {
        use crate::api::client::{ApiClient, ApiClientOptions};
        use crate::vendor::VendorSource;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: { "status": "not_found" } }
            })))
            .mount(&server)
            .await;
        let cfg = VendorServiceConfig {
            maven_config: None,
            source: VendorSource::Service,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: server.uri(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
                .with_vendor_retry(crate::api::client::VendorRetryPolicy::none()),
            ),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline: false,
        };

        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_nuget(
            PURL,
            &installed,
            root,
            &record,
            &sources,
            "t",
            false,
            false,
            Some(&cfg),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_unavailable");
        assert!(detail.contains("unavailable"), "{detail}");
        assert!(
            !root.join(".socket").exists(),
            "a hard service miss writes nothing"
        );
        assert!(!root.join("nuget.config").exists());
    }

    // ── edit_lock / lock_pinned pure edges ─────────────────────────────────

    #[test]
    fn edit_lock_absent_shapes_are_nothing_to_pin() {
        // No dependencies object at all.
        assert!(
            edit_lock(r#"{"version":1}"#, "Newtonsoft.Json", "13.0.3", "N==")
                .unwrap()
                .is_none()
        );
        // A framework whose value is not an object is skipped.
        let odd = r#"{"version":1,"dependencies":{"net8.0":42}}"#;
        assert!(edit_lock(odd, "Newtonsoft.Json", "13.0.3", "N==")
            .unwrap()
            .is_none());
        // A matching resolved entry WITHOUT a contentHash: nothing to rewrite.
        let unhashed = serde_json::to_string_pretty(&json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.3" }
                }
            }
        }))
        .unwrap();
        assert!(edit_lock(&unhashed, "Newtonsoft.Json", "13.0.3", "N==")
            .unwrap()
            .is_none());
    }

    #[test]
    fn edit_lock_conflicting_hashes_fail_closed() {
        let lock = serde_json::to_string_pretty(&json!({
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Newtonsoft.Json": { "resolved": "13.0.3", "contentHash": "AAA==" }
                },
                "net6.0": {
                    "Newtonsoft.Json": { "resolved": "13.0.3", "contentHash": "BBB==" }
                }
            }
        }))
        .unwrap();
        let err = edit_lock(&lock, "Newtonsoft.Json", "13.0.3", "N==")
            .err()
            .expect("a self-contradictory lock must fail closed");
        assert!(err.contains("conflicting contentHash"), "{err}");
    }

    #[test]
    fn lock_pinned_edge_shapes_report_unpinned() {
        // No dependencies object.
        assert!(!lock_pinned("{}", "Newtonsoft.Json", "13.0.3", "H=="));
        // Non-object framework value.
        assert!(!lock_pinned(
            r#"{"dependencies":{"net8.0":42}}"#,
            "Newtonsoft.Json",
            "13.0.3",
            "H=="
        ));
        // Same id at a DIFFERENT resolved version: no match, not pinned.
        let lock = lock_json("H==");
        assert!(!lock_pinned(&lock, "Newtonsoft.Json", "12.0.0", "H=="));
    }

    // ── lock_pin_mismatch: the verifiers' reading of the pin ───────────────

    /// A project with the vendored nupkg committed. Returns its root and
    /// the nupkg's `contentHash`.
    async fn pinned_project() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let nupkg = make_nupkg(PATCHED);
        let path = dir.path().join(copy_rel());
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, &nupkg).await.unwrap();
        tokio::fs::write(dir.path().join("app.csproj"), "<Project />")
            .await
            .unwrap();
        (dir, sha512_base64_of(&nupkg))
    }

    async fn pin_mismatch(root: &Path) -> Option<String> {
        lock_pin_mismatch(&entry_with_wiring(UUID, Vec::new()), root).await
    }

    #[tokio::test]
    async fn lock_pin_mismatch_follows_the_writers_rule() {
        let (dir, ours) = pinned_project().await;
        let root = dir.path();
        let lock = root.join(PACKAGES_LOCK);
        let upstream = sha512_base64_of(&make_nupkg(PRISTINE));

        // No lock: nothing pins the package (the writer's `locks.is_empty()`).
        assert_eq!(pin_mismatch(root).await, None);

        // Pinned at the vendored nupkg, in every framework.
        tokio::fs::write(&lock, lock_json(&ours)).await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        // What `dotnet restore --force-evaluate` writes over a global
        // packages folder that holds the upstream package.
        tokio::fs::write(&lock, lock_json(&upstream)).await.unwrap();
        let detail = pin_mismatch(root).await.expect("the upstream pin");
        assert!(
            detail.starts_with("packages.lock.json pins Newtonsoft.Json 13.0.3 to a contentHash"),
            "{detail}"
        );
        assert!(detail.contains(&copy_rel()), "{detail}");
        // The remedy that works with and without a manifest comes first.
        assert!(
            detail.contains("re-run `socket-patch scan --mode vendored` (or `socket-patch vendor`"),
            "{detail}"
        );

        // One framework repinned by hand, the other left: still not ours.
        let mixed = lock_json(&ours).replacen(&ours, &upstream, 1);
        tokio::fs::write(&lock, &mixed).await.unwrap();
        assert!(pin_mismatch(root).await.is_some());

        // The id in another case and the version in another spelling are
        // the same package to NuGet, and to the writer.
        let respelled = lock_json(&upstream)
            .replace("\"Newtonsoft.Json\"", "\"NEWTONSOFT.JSON\"")
            .replace("\"resolved\": \"13.0.3\"", "\"resolved\": \"13.0.3.0\"");
        tokio::fs::write(&lock, &respelled).await.unwrap();
        assert!(pin_mismatch(root).await.is_some());
    }

    /// What the writer tolerates is no mismatch: nothing there says which
    /// bytes a restore takes, and the other checks have their own verdicts.
    #[tokio::test]
    async fn lock_pin_mismatch_is_silent_where_nothing_is_pinned() {
        let (dir, _) = pinned_project().await;
        let root = dir.path();
        let lock = root.join(PACKAGES_LOCK);
        let upstream = sha512_base64_of(&make_nupkg(PRISTINE));

        // Locked at another version: not this package's pin.
        let other =
            lock_json(&upstream).replace("\"resolved\": \"13.0.3\"", "\"resolved\": \"12.0.1\"");
        tokio::fs::write(&lock, &other).await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        // An entry with no contentHash (`edit_lock` has nothing to pin).
        let hashless = serde_json::to_string(&json!({
            "version": 1,
            "dependencies": { "net8.0": { "Newtonsoft.Json": { "resolved": "13.0.3" } } }
        }))
        .unwrap();
        tokio::fs::write(&lock, &hashless).await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        // The same beside an entry pinned at the nupkg.
        let ours = sha512_base64_of(&make_nupkg(PATCHED));
        let beside = serde_json::to_string(&json!({
            "version": 1,
            "dependencies": {
                "net6.0": { "Newtonsoft.Json": { "resolved": "13.0.3" } },
                "net8.0": { "Newtonsoft.Json": { "resolved": "13.0.3", "contentHash": ours } }
            }
        }))
        .unwrap();
        tokio::fs::write(&lock, &beside).await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        // A lock that is not JSON.
        tokio::fs::write(&lock, "<<<<<<< HEAD\n").await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        // The nupkg gone: the artifact check reports that.
        tokio::fs::write(&lock, lock_json(&upstream)).await.unwrap();
        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();
        assert_eq!(pin_mismatch(root).await, None);
    }

    /// An artifact path that leaves the root is not read, whatever lies
    /// there: here a nupkg the lock does not pin, which would be a mismatch
    /// if it were hashed.
    #[tokio::test]
    async fn lock_pin_mismatch_reads_no_artifact_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        let outside = dir.path().join(copy_rel());
        tokio::fs::create_dir_all(outside.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&outside, make_nupkg(PATCHED))
            .await
            .unwrap();
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join("app.csproj"), "<Project />")
            .await
            .unwrap();
        let upstream = sha512_base64_of(&make_nupkg(PRISTINE));
        tokio::fs::write(root.join(PACKAGES_LOCK), lock_json(&upstream))
            .await
            .unwrap();
        let mut entry = entry_with_wiring(UUID, Vec::new());
        entry.artifact.path = format!("../{}", copy_rel());
        assert!(root.join(&entry.artifact.path).is_file());
        assert_eq!(lock_pin_mismatch(&entry, &root).await, None);
    }

    /// The predicate the check and the writer's re-run share: only an
    /// entry of the version that carries another hash pins other bytes.
    #[test]
    fn pins_other_bytes_needs_an_entry_with_another_hash() {
        let other = |text: &str| pins_other_bytes(text, "Newtonsoft.Json", "13.0.3", "OURS==");
        assert!(!other(&lock_json("OURS==")));
        assert!(other(&lock_json("THEIRS==")));
        assert!(other(
            &lock_json("OURS==").replacen("OURS==", "THEIRS==", 1)
        ));
        // An entry with no hash beside one pinned at ours: nothing else is
        // pinned, so a re-run does not call the pin stale.
        let beside = json!({
            "version": 1,
            "dependencies": {
                "net6.0": { "Newtonsoft.Json": { "resolved": "13.0.3" } },
                "net8.0": { "Newtonsoft.Json": { "resolved": "13.0.3", "contentHash": "OURS==" } }
            }
        })
        .to_string();
        assert!(!other(&beside) && pins_any_bytes(&beside, "Newtonsoft.Json", "13.0.3"));
        assert!(!other(
            &lock_json("THEIRS==").replace("13.0.3\"", "12.0.1\"")
        ));
        assert!(!other("<<<<<<< HEAD\n") && !pins_any_bytes("{}", "Newtonsoft.Json", "13.0.3"));
    }

    /// Every lock a project under the root restores into is read, as every
    /// one is pinned: the root config routes all of them.
    #[tokio::test]
    async fn lock_pin_mismatch_reads_every_governed_lock() {
        let (dir, ours) = pinned_project().await;
        let root = dir.path();
        let upstream = sha512_base64_of(&make_nupkg(PRISTINE));
        tokio::fs::write(root.join(PACKAGES_LOCK), lock_json(&ours))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("lib")).await.unwrap();
        tokio::fs::write(root.join("lib/lib.csproj"), "<Project />")
            .await
            .unwrap();
        tokio::fs::write(root.join("lib").join(PACKAGES_LOCK), lock_json(&ours))
            .await
            .unwrap();
        assert_eq!(pin_mismatch(root).await, None);

        tokio::fs::write(root.join("lib").join(PACKAGES_LOCK), lock_json(&upstream))
            .await
            .unwrap();
        let detail = pin_mismatch(root).await.expect("the member's lock");
        assert!(
            detail.starts_with("lib/packages.lock.json pins"),
            "{detail}"
        );
    }

    // ── revert_lock_record pure edges ──────────────────────────────────────

    /// The package the fixture lock and config records belong to.
    fn own_package() -> OwnPackage {
        OwnPackage {
            id: "Newtonsoft.Json".to_string(),
            version_norm: "13.0.3".to_string(),
            source_key: source_key(),
        }
    }

    fn lock_wiring(original: Option<&str>, new: Option<&str>) -> WiringRecord {
        WiringRecord {
            file: PACKAGES_LOCK.to_string(),
            kind: LOCK_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some("Newtonsoft.Json".to_string()),
            original: original.map(|s| Value::String(s.to_string())),
            new: new.map(|s| Value::String(s.to_string())),
        }
    }

    #[tokio::test]
    async fn revert_lock_record_missing_fields_is_drift() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(PACKAGES_LOCK);
        let text = lock_json("OURS==");
        tokio::fs::write(&lock_path, &text).await.unwrap();
        // original missing → drift, and the file is never touched.
        let w = lock_wiring(None, Some("OURS=="));
        let own = own_package();
        assert!(!revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
        assert_eq!(tokio::fs::read_to_string(&lock_path).await.unwrap(), text);
        // new missing → same drift.
        let w = lock_wiring(Some("OLD=="), None);
        assert!(!revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
        assert_eq!(tokio::fs::read_to_string(&lock_path).await.unwrap(), text);
    }

    #[tokio::test]
    async fn revert_lock_record_identity_pin_needs_no_file() {
        // orig == ours: nothing to undo — proven by pointing at a lock path
        // that does not even exist (any I/O would error).
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-lock.json");
        let w = lock_wiring(Some("SAME=="), Some("SAME=="));
        assert!(revert_lock_record(&missing, &own_package(), &w, false)
            .await
            .unwrap());
        assert!(!missing.exists());
    }

    #[tokio::test]
    async fn revert_lock_record_prior_restore_vs_drift() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(PACKAGES_LOCK);
        let w = lock_wiring(Some("OLD=="), Some("NEW=="));
        let own = own_package();
        // Ours gone but the original is present: a prior revert already
        // restored it (shared hash across framework entries) — done.
        let restored = lock_json("OLD==");
        tokio::fs::write(&lock_path, &restored).await.unwrap();
        assert!(revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
        assert_eq!(
            tokio::fs::read_to_string(&lock_path).await.unwrap(),
            restored
        );
        // Neither value present: drift, file untouched.
        let foreign = lock_json("SOMETHINGELSE==");
        tokio::fs::write(&lock_path, &foreign).await.unwrap();
        assert!(!revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
        assert_eq!(
            tokio::fs::read_to_string(&lock_path).await.unwrap(),
            foreign
        );
        // A missing lock file is drift too, not an error.
        tokio::fs::remove_file(&lock_path).await.unwrap();
        assert!(!revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
    }

    /// The pin is swapped by text, so the value must be the contentHash the
    /// lock pins THIS package at: the same quoted string anywhere else — in
    /// another package's entry, in a file that is no lock — is left alone.
    #[tokio::test]
    async fn revert_lock_record_swaps_only_this_packages_content_hash() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(PACKAGES_LOCK);
        let w = lock_wiring(Some("OLD=="), Some("NEW=="));
        let own = own_package();
        for text in [
            lock_json("NEW==").replace("Newtonsoft.Json", "Other.Package"),
            "{\"scripts\": {\"build\": \"NEW==\"}}\n".to_string(),
            "run: \"NEW==\"\n".to_string(),
        ] {
            tokio::fs::write(&lock_path, &text).await.unwrap();
            assert!(!revert_lock_record(&lock_path, &own, &w, false)
                .await
                .unwrap());
            assert_eq!(tokio::fs::read_to_string(&lock_path).await.unwrap(), text);
        }
        tokio::fs::write(&lock_path, lock_json("NEW=="))
            .await
            .unwrap();
        assert!(revert_lock_record(&lock_path, &own, &w, false)
            .await
            .unwrap());
        assert_eq!(
            tokio::fs::read_to_string(&lock_path).await.unwrap(),
            lock_json("OLD==")
        );
    }

    // ── unwind of a CREATED config ─────────────────────────────────────────

    /// When vendor CREATED nuget.config and the lock edit then fails, the
    /// unwind must DELETE the created config (the None arm), not restore it.
    #[tokio::test]
    async fn failed_lock_edit_unwind_deletes_created_config() {
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        tokio::fs::write(root.join(PACKAGES_LOCK), b"{ not json")
            .await
            .unwrap();

        let (result, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(!result.success, "unparseable lock fails the vendor");
        assert!(entry.is_none());
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("unparseable"),
            "{:?}",
            result.error
        );
        assert!(
            !root.join("nuget.config").exists(),
            "the config vendor just created must be unwound (deleted)"
        );
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "partial uuid dir removed"
        );
    }

    // ── shared-reader edges (formats::nuget::parse_config) ─────────────────

    fn wire(text: &str) -> Result<ConfigEdit, String> {
        build_config_edit(
            Some(text),
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
    }

    /// An unterminated comment, a mismatched close tag or a repeated section
    /// has no single live anchor: the writer refuses instead of splicing into
    /// whichever copy a substring search finds first.
    #[test]
    fn malformed_or_repeated_sections_are_refused() {
        for text in [
            "<configuration>\n  <!-- never closed\n</configuration>\n",
            "<configuration>\n  <packageSources>\n  </packageSourcez>\n</configuration>\n",
            "<configuration>\n  <packageSources>\n  </packageSources>\n  \
             <packageSources />\n</configuration>\n",
        ] {
            let err = wire(text).err().unwrap_or_else(|| panic!("wired {text:?}"));
            assert!(err.contains("malformed XML or a repeated section"), "{err}");
        }
    }

    fn catch_all_of(text: &str) -> Vec<String> {
        crate::formats::nuget::parse_config(text)
            .unwrap()
            .mappings
            .into_iter()
            .filter(|(_, p)| p == &["*"])
            .map(|(k, _)| k)
            .collect()
    }

    fn wire_inheriting(original: Option<&str>, inherited: &[&str]) -> String {
        let inherited: Vec<String> = inherited.iter().map(|k| k.to_string()).collect();
        build_config_edit_with(
            original,
            &inherited,
            false,
            &source_key(),
            &format!(".socket/vendor/nuget/{UUID}"),
            "Newtonsoft.Json",
        )
        .unwrap()
        .new_text
    }

    /// #354: a mapping created here also fans `*` out to the sources NuGet
    /// inherits (user config, parent directories) — NuGet drops every
    /// source no pattern names.
    #[test]
    fn created_catch_all_names_inherited_sources() {
        let own = "<configuration>\n  <packageSources>\n    <add key=\"local\" value=\"./feed\" />\n  </packageSources>\n</configuration>\n";
        let t = wire_inheriting(Some(own), &["nuget.org", "corp"]);
        assert_eq!(catch_all_of(&t), ["local", "nuget.org", "corp"], "{t}");
        // A file that `<clear />`s them inherits nothing.
        let cleared = own.replace("<packageSources>\n", "<packageSources>\n    <clear />\n");
        let t = wire_inheriting(Some(&cleared), &["nuget.org", "corp"]);
        assert_eq!(catch_all_of(&t), ["local"], "{t}");
        // An existing mapping is the user's: nothing is fanned out.
        let mapped = own.replace(
            "</configuration>",
            "  <packageSourceMapping>\n    <packageSource key=\"local\">\n      <package pattern=\"*\" />\n    </packageSource>\n  </packageSourceMapping>\n</configuration>",
        );
        let t = wire_inheriting(Some(&mapped), &["nuget.org", "corp"]);
        assert_eq!(catch_all_of(&t), ["local"], "{t}");
    }

    /// #354: a fresh config maps `*` to every inherited source, and only
    /// seeds nuget.org when the inherited configs have it: a parent that
    /// cleared nuget.org for a mirror keeps that choice.
    #[test]
    fn fresh_config_follows_the_inherited_sources() {
        let t = wire_inheriting(None, &["nuget.org", "corp"]);
        assert_eq!(catch_all_of(&t), ["nuget.org", "corp"], "{t}");
        assert!(t.contains("<add key=\"nuget.org\""), "{t}");
        let t = wire_inheriting(None, &["mirror"]);
        assert_eq!(catch_all_of(&t), ["mirror"], "{t}");
        assert!(!t.contains("nuget.org"), "{t}");
        // An empty config the parent left: nuget.org seeded, as before.
        let empty = "<configuration>\n</configuration>\n";
        let t = wire_inheriting(Some(empty), &["mirror"]);
        assert_eq!(catch_all_of(&t), ["mirror"], "{t}");
        assert!(!t.contains("nuget.org"), "{t}");
        // The common case (the user config's nuget.org) is byte-identical
        // to the file-only writer.
        assert_eq!(
            wire_inheriting(None, &["nuget.org"]),
            wire_inheriting(None, &[])
        );
    }

    /// #462: the user's mapping also names the id exactly under nuget.org
    /// (Visual Studio's mapping UI writes this). That pattern is set aside
    /// while vendored, so the vendored feed alone serves the id, and revert
    /// restores the config byte-exact.
    #[tokio::test]
    async fn competing_exact_mapping_is_set_aside_and_restored() {
        let cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n    <clear />\n    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n  </packageSources>\n  <packageSourceMapping>\n    <packageSource key=\"nuget.org\">\n      <package pattern=\"*\" />\n      <package pattern=\"Newtonsoft.Json\" />\n    </packageSource>\n  </packageSourceMapping>\n</configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(cfg)).await;
        let root = dir.path();
        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_nuget_mapping_set_aside"
                    && w.detail.contains("nuget.org")),
            "{warnings:?}"
        );
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        let parsed = crate::formats::nuget::parse_config(&wired).unwrap();
        let exact: Vec<&str> = parsed
            .mappings
            .iter()
            .filter(|(_, p)| p.iter().any(|p| p == "Newtonsoft.Json"))
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(exact, [source_key().as_str()], "{wired}");
        // A sibling edit forces the excision path; it restores the pattern too.
        tokio::fs::write(
            root.join("nuget.config"),
            wired.replace("</configuration>", "<!-- x -->\n</configuration>"),
        )
        .await
        .unwrap();
        let reverted = revert_nuget(&entry.unwrap(), root, false).await;
        assert!(reverted.success, "{:?}", reverted.error);
        let after = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert_eq!(
            after,
            cfg.replace("</configuration>", "<!-- x -->\n</configuration>")
        );
    }

    /// #354 review: an inherited config that maps packages already routes
    /// everything else (NuGet merges mappings too), so no `*` catch-all is
    /// written — it would widen a source the parent restricts.
    #[test]
    fn inherited_mapping_gets_no_catch_all() {
        let own = "<configuration>\n  <packageSources>\n    <add key=\"local\" value=\"./feed\" />\n  </packageSources>\n</configuration>\n";
        for original in [None, Some(own)] {
            let t = build_config_edit_with(
                original,
                &["nuget.org".to_string(), "corp".to_string()],
                true,
                &source_key(),
                &format!(".socket/vendor/nuget/{UUID}"),
                "Newtonsoft.Json",
            )
            .unwrap()
            .new_text;
            assert!(catch_all_of(&t).is_empty(), "{t}");
            let parsed = crate::formats::nuget::parse_config(&t).unwrap();
            assert_eq!(
                parsed.mappings,
                [(source_key(), vec!["Newtonsoft.Json".to_string()])],
                "{t}"
            );
        }
    }

    /// #354 end to end: the project sits under a directory whose
    /// nuget.config defines a private feed; vendoring creates a config whose
    /// catch-all keeps that feed (and the implicit nuget.org) eligible.
    #[tokio::test]
    async fn vendor_keeps_a_parent_directorys_feed_routable() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let outer = dir.path();
        tokio::fs::write(
            outer.join("nuget.config"),
            "<configuration>\n  <packageSources>\n    <add key=\"corp\" value=\"https://corp.example/v3/index.json\" />\n  </packageSources>\n</configuration>\n",
        )
        .await
        .unwrap();
        // The project is a subdirectory: copy the fixture's lock into it.
        let root = outer.join("app");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::rename(outer.join(PACKAGES_LOCK), root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let t = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert_eq!(catch_all_of(&t), ["nuget.org", "corp"], "{t}");
    }

    /// The same parent config, but above the repository root: it is never
    /// read, so vendoring cannot tell which sources the catch-all must keep
    /// and refuses, writing no config and leaving no artifact.
    #[tokio::test]
    async fn vendor_refuses_under_a_parent_config_above_the_repository() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let outer = dir.path();
        tokio::fs::write(
            outer.join("nuget.config"),
            "<configuration>\n  <packageSources>\n    <add key=\"corp\" value=\"https://corp.example/v3/index.json\" />\n  </packageSources>\n</configuration>\n",
        )
        .await
        .unwrap();
        let root = outer.join("app");
        tokio::fs::create_dir_all(root.join(".git")).await.unwrap();
        tokio::fs::rename(outer.join(PACKAGES_LOCK), root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("outside the repository root")),
            "{:?}",
            result.error
        );
        assert!(!root.join("nuget.config").exists());
        assert!(!root.join(".socket/vendor/nuget").exists());
    }

    /// A key listed twice gets one catch-all, and an `<add>` without a key
    /// gets none.
    #[test]
    fn catch_all_once_per_key_and_skips_keyless_adds() {
        let text = "<configuration>\n  <packageSources>\n\
                    \x20   <add value=\"x\" />\n\
                    \x20   <add key=\"a\" value=\"y\" />\n\
                    \x20   <add key=\"a\" value=\"z\" />\n\
                    \x20 </packageSources>\n</configuration>\n";
        let t = wire(text).unwrap().new_text;
        let parsed = crate::formats::nuget::parse_config(&t).unwrap();
        let mapped: Vec<&str> = parsed.mappings.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(mapped, ["a", source_key().as_str()], "{t}");
    }

    /// #685: a close tag with whitespace before `>` is the live section. The
    /// source and mapping go inside it instead of a second section NuGet
    /// ignores.
    #[test]
    fn close_tags_with_whitespace_are_extended_not_duplicated() {
        let text = "<configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"corp\" value=\"https://feed.corp.example/v3/index.json\" />\n\
                    \x20 </packageSources >\n\
                    \x20 <packageSourceMapping>\n\
                    \x20   <packageSource key=\"corp\">\n\
                    \x20     <package pattern=\"*\" />\n\
                    \x20   </packageSource>\n\
                    \x20 </packageSourceMapping >\n\
                    </configuration>\n";
        let t = wire(text).unwrap().new_text;
        assert_eq!(t.matches("<packageSources>").count(), 1, "{t}");
        assert_eq!(t.matches("<packageSourceMapping>").count(), 1, "{t}");
        let parsed = crate::formats::nuget::parse_config(&t).unwrap();
        assert!(!parsed.repeated_sections, "{t}");
        let keys: Vec<&str> = parsed.sources.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["corp", source_key().as_str()], "{t}");
        assert!(
            parsed
                .mappings
                .iter()
                .any(|(k, p)| *k == source_key() && p == &["Newtonsoft.Json"]),
            "{t}"
        );
    }

    /// An empty self-closing `<packageSourceMapping />` maps nothing: it is
    /// expanded in place with the catch-all, not left beside a second section.
    #[test]
    fn self_closing_mapping_is_expanded_in_place() {
        let text = "<configuration>\n\
                    \x20 <packageSources>\n\
                    \x20   <add key=\"corp\" value=\"https://feed.corp.example/v3/index.json\" />\n\
                    \x20 </packageSources>\n\
                    \x20 <packageSourceMapping />\n\
                    </configuration>\n";
        let t = wire(text).unwrap().new_text;
        let parsed = crate::formats::nuget::parse_config(&t).unwrap();
        assert!(!parsed.repeated_sections, "{t}");
        let mapped: Vec<&str> = parsed.mappings.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(mapped, ["corp", source_key().as_str()], "{t}");
    }

    /// Keys are read entity-decoded and written back encoded, so the
    /// catch-all names the same source NuGet reads.
    #[test]
    fn catch_all_keys_keep_their_xml_identity() {
        let text = "<configuration>\n  <packageSources>\n\
                    \x20   <add key='a&amp;b \"q\"' value=\"https://feed.example/v3/index.json\" />\n\
                    \x20 </packageSources>\n</configuration>\n";
        let t = wire(text).unwrap().new_text;
        assert!(
            t.contains("<packageSource key=\"a&amp;b &quot;q&quot;\">"),
            "{t}"
        );
        let parsed = crate::formats::nuget::parse_config(&t).unwrap();
        assert_eq!(parsed.mappings[0].0, "a&b \"q\"", "{t}");
    }

    /// Every vendored writer path sees exactly the source keys the shared
    /// reader (restore, VEX, hosted) sees, and lands the Socket source and
    /// mapping in the live sections, so the reader finds them after the edit.
    #[test]
    fn writer_keys_match_the_shared_reader() {
        let cases = [
            // commented <add>
            "<configuration>\n  <packageSources>\n    <!-- <add key=\"old\" value=\"x\" /> -->\n\
             \x20   <add key=\"live\" value=\"y\" />\n  </packageSources>\n</configuration>\n",
            // commented <packageSources> before the real one
            "<configuration>\n  <!-- <packageSources></packageSources> -->\n  <packageSources>\n\
             \x20   <add key=\"live\" value=\"y\" />\n  </packageSources>\n</configuration>\n",
            // commented <packageSourceMapping>
            "<configuration>\n  <packageSources>\n    <add key=\"live\" value=\"y\" />\n\
             \x20 </packageSources>\n  <!-- <packageSourceMapping></packageSourceMapping> -->\n\
             </configuration>\n",
            // self-closing sections
            "<configuration>\n  <packageSources />\n  <packageSourceMapping />\n</configuration>\n",
            // single-quoted and spaced attributes, CRLF
            "<configuration>\r\n  <packageSources>\r\n    <add key = 'live' value='y' />\r\n\
             \x20 </packageSources>\r\n</configuration>\r\n",
            // <add> in a lookalike section outside packageSources
            "<configuration>\n  <config>\n    <add key=\"repositoryPath\" value=\"p\" />\n\
             \x20 </config>\n</configuration>\n",
        ];
        for text in cases {
            let before = crate::formats::nuget::parse_config(text).unwrap();
            let t = wire(text)
                .unwrap_or_else(|e| panic!("{e}: {text:?}"))
                .new_text;
            let after = crate::formats::nuget::parse_config(&t)
                .unwrap_or_else(|| panic!("unparseable output: {t:?}"));
            assert!(!after.repeated_sections, "{t}");
            let mut expected: Vec<String> = before.sources.iter().map(|(k, _)| k.clone()).collect();
            if expected.is_empty()
                && before
                    .source_mapping
                    .is_none_or(|m| m.close_start.is_none())
            {
                expected.push(NUGET_ORG_SOURCE_KEY.to_string());
            }
            let wired = after
                .sources
                .iter()
                .map(|(k, _)| k.clone())
                .filter(|k| *k != source_key())
                .collect::<Vec<_>>();
            let mut wired_sorted = wired.clone();
            wired_sorted.sort();
            let mut expected_sorted = expected.clone();
            expected_sorted.sort();
            assert_eq!(wired_sorted, expected_sorted, "{t}");
            assert!(after.sources.iter().any(|(k, _)| *k == source_key()), "{t}");
            let catch_all: Vec<&str> = after
                .mappings
                .iter()
                .filter(|(_, p)| p == &["*"])
                .map(|(k, _)| k.as_str())
                .collect();
            assert_eq!(catch_all.len(), expected.len(), "{t}");
            assert!(
                after
                    .mappings
                    .iter()
                    .any(|(k, p)| *k == source_key() && p == &["Newtonsoft.Json"]),
                "{t}"
            );
        }
    }

    // ── permission-failure unwinds (unix) ──────────────────────────────────

    /// Fresh-path nuget.config write failure: the artifact already staged into
    /// the (pre-created, writable) uuid dir must be cleaned up so a failed
    /// vendor leaves no half-wired feed.
    #[cfg(unix)]
    #[tokio::test]
    async fn config_write_failure_removes_staged_uuid_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let uuid_dir = root.join(format!(".socket/vendor/nuget/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();

        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(root.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(root.join(".probe"));
            tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return; // modes ignored (running as root) — nothing to test
        }
        let outcome = run_vendor(root, &blobs, &installed, &record, false).await;
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        let (result, entry, _w) = unwrap_done(outcome);
        assert!(!result.success);
        assert!(entry.is_none());
        let err = result.error.as_deref().unwrap_or("");
        assert!(
            err.contains("failed to write") && err.contains("nuget.config"),
            "{err}"
        );
        assert!(!uuid_dir.exists(), "the staged uuid dir must be removed");
        assert!(!root.join("nuget.config").exists());
    }

    /// Revert's final uuid-dir removal failure is a reported failure naming
    /// the dir — after the wiring restore already ran.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_reports_uuid_dir_removal_failure() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();
        let parent = root.join(".socket/vendor/nuget");
        tokio::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(parent.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(parent.join(".probe"));
            tokio::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return; // modes ignored (running as root) — nothing to test
        }
        let outcome = revert_nuget(&entry, root, false).await;
        tokio::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to remove"),
            "{:?}",
            outcome.error
        );
        // The wiring restore ran before the artifact removal failed.
        assert!(
            !root.join("nuget.config").exists(),
            "created config already deleted"
        );
    }

    /// Revert of a CREATED config whose deletion fails (read-only project
    /// root) surfaces the I/O error instead of silently succeeding.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_created_config_delete_failure_reported() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let (r1, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry = entry.unwrap();

        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(root.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(root.join(".probe"));
            tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return; // modes ignored (running as root) — nothing to test
        }
        let outcome = revert_nuget(&entry, root, false).await;
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "{outcome:?}");
        let err = outcome.error.as_deref().unwrap_or("");
        assert!(
            err.contains("failed to remove") && err.contains("nuget.config"),
            "{err}"
        );
        assert!(
            root.join("nuget.config").exists(),
            "the config stays when its delete fails"
        );
    }

    /// packages.lock.json write failure AFTER the config write: the config is
    /// unwound to its pre-vendor bytes and the uuid dir removed (macOS: a
    /// `uchg`-flagged lock lets the read succeed while the atomic rename-over
    /// fails EPERM).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn lock_write_failure_unwinds_preexisting_config() {
        use std::os::unix::ffi::OsStrExt as _;
        fn chflags(path: &Path, flags: libc::c_uint) -> bool {
            let c_path =
                std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path has no NUL");
            (unsafe { libc::chflags(c_path.as_ptr(), flags) }) == 0
        }
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let lock = root.join(PACKAGES_LOCK);
        let lock_before = tokio::fs::read(&lock).await.unwrap();
        if !chflags(&lock, libc::UF_IMMUTABLE) {
            return; // environment refuses chflags (exotic fs) — skip
        }
        // Prove the flag actually blocks writes here (else clear and skip).
        if std::fs::OpenOptions::new().write(true).open(&lock).is_ok() {
            assert!(chflags(&lock, 0));
            return;
        }
        let outcome = run_vendor(root, &blobs, &installed, &record, false).await;
        assert!(chflags(&lock, 0), "cleanup: clear uchg");

        let (result, entry, _w) = unwrap_done(outcome);
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to write packages.lock.json"),
            "{:?}",
            result.error
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            preexisting_cfg(),
            "the config unwind restores the pre-vendor bytes"
        );
        assert!(
            !root.join(format!(".socket/vendor/nuget/{UUID}")).exists(),
            "uuid dir removed"
        );
        assert_eq!(
            tokio::fs::read(&lock).await.unwrap(),
            lock_before,
            "lock bytes untouched"
        );
    }

    // ── remaining prod arms ────────────────────────────────────────────────

    /// Tier A (service prebuilt) write failure: the served bytes cannot land
    /// because a regular FILE squats the uuid dir path → the hard
    /// `vendor_prebuilt_write_failed` refusal, before any wiring. On this
    /// fresh (unwired) path the cleanup attempt runs; the squatter itself
    /// survives it (remove_tree removes trees, not files — same husk behavior
    /// as the local-rebuild squat test above).
    #[tokio::test]
    async fn service_prebuilt_write_failure_refuses_before_wiring() {
        use crate::api::client::{ApiClient, ApiClientOptions};
        use crate::vendor::npm_pack::PackedTarball;
        use crate::vendor::VendorSource;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (dir, blobs, installed, record) = fixture(false, None).await;
        let root = dir.path();
        let parent = root.join(".socket/vendor/nuget");
        tokio::fs::create_dir_all(&parent).await.unwrap();
        tokio::fs::write(parent.join(UUID), b"squatter")
            .await
            .unwrap();

        let server = MockServer::start().await;
        let served = make_nupkg(PATCHED);
        let sri = PackedTarball::from_bytes(&served).integrity;
        let serve_path =
            "/patch/nuget/newtonsoft.json/13.0.3/tok/uuid/newtonsoft.json.13.0.3.nupkg";
        let serve_url = format!("{}{serve_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": serve_url,
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sri } }]
                }}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(serve_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served.clone()))
            .mount(&server)
            .await;
        let cfg = VendorServiceConfig {
            maven_config: None,
            source: VendorSource::Service,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: server.uri(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
                .with_vendor_retry(crate::api::client::VendorRetryPolicy::none()),
            ),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline: false,
        };

        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_nuget(
            PURL,
            &installed,
            root,
            &record,
            &sources,
            "t",
            false,
            false,
            Some(&cfg),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(detail.contains("cannot create"), "{detail}");
        assert!(
            !root.join("nuget.config").exists(),
            "the refusal precedes all wiring"
        );
        assert!(
            parent.join(UUID).is_file(),
            "the squatting file survives the cleanup attempt"
        );
    }

    /// The surgical-excise revert path with a failing write: the live config
    /// drifted from `w.new` but still carries our authored `<add>` line, and
    /// a read-only project root blocks the atomic rewrite — the I/O error
    /// must surface naming the config, and the live bytes stay untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn excise_write_failure_names_the_config() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let uuid_dir_rel = format!(".socket/vendor/nuget/{UUID}");
        let key = source_key();
        let source_add = format!("    <add key=\"{key}\" value=\"{uuid_dir_rel}\" />\n");
        let live = format!(
            "<?xml version=\"1.0\"?>\n<configuration>\n  <packageSources>\n{source_add}  \
             </packageSources>\n  <!-- hand edit after vendoring -->\n</configuration>\n"
        );
        tokio::fs::write(root.join("nuget.config"), &live)
            .await
            .unwrap();
        let w = WiringRecord {
            file: "nuget.config".to_string(),
            kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(key),
            original: Some(Value::String(
                "<configuration></configuration>\n".to_string(),
            )),
            new: Some(Value::String(
                "what vendor wrote (the live file has drifted since)".to_string(),
            )),
        };

        // A read-only project root blocks the excise rewrite's atomic stage
        // file. Skip when the environment ignores modes (running as root).
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        if std::fs::write(root.join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(root.join(".probe"));
            tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return; // modes ignored (running as root) — nothing to test
        }
        let res = revert_config_record(root, &uuid_dir_rel, &own_package(), &w, false).await;
        tokio::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        let err = res.expect_err("the excise write failure must surface");
        assert!(
            err.contains("failed to excise the vendored source from"),
            "{err}"
        );
        assert!(err.contains("nuget.config"), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            live,
            "the drifted live config is untouched after the failed write"
        );
    }

    // ── source flip: the hot path decides "in sync" from the
    //    COMMITTED copy before any service call, so a service ↔ local flip
    //    between runs is a byte-identical no-op with no request. ──

    async fn flip_granted_nupkg() -> (wiremock::MockServer, Vec<u8>) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let served = make_nupkg(PATCHED);
        let sri = crate::vendor::test_support::sri(&served);
        let serve_path =
            "/patch/nuget/newtonsoft.json/13.0.3/tok/uuid/newtonsoft.json.13.0.3.nupkg";
        let serve_url = format!("{}{serve_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted", "url": serve_url,
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sri } }]
                }}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(serve_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served.clone()))
            .mount(&server)
            .await;
        (server, served)
    }

    async fn flip_run(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        s: &wiremock::MockServer,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        let cfg = crate::vendor::test_support::service_cfg(
            &s.uri(),
            crate::vendor::VendorSource::Service,
            false,
        );
        let sources = PatchSources::blobs_only(blobs);
        unwrap_done(
            crate::vendor::test_support::vendor_nuget(
                PURL,
                installed,
                root,
                record,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                false,
                Some(&cfg),
            )
            .await,
        )
    }

    #[tokio::test]
    async fn flip_service_then_local_is_noop() {
        use crate::vendor::test_support as ts;
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let (up, served) = flip_granted_nupkg().await;
        let (r1, e1, _) = flip_run(root, &blobs, &installed, &record, &up).await;
        assert!(r1.success && e1.is_some());
        assert_eq!(
            tokio::fs::read(root.join(copy_rel())).await.unwrap(),
            served
        );
        let before = ts::tree_snapshot(root);
        let down = wiremock::MockServer::start().await;
        ts::mount_503(&down).await;
        let (r2, e2, _) = flip_run(root, &blobs, &installed, &record, &down).await;
        assert!(r2.success);
        assert!(e2.is_none());
        assert_eq!(before, ts::tree_snapshot(root));
        assert_eq!(ts::request_count(&down).await, 0);
    }

    fn integrity_cfg(
        server: Option<&wiremock::MockServer>,
        source: crate::vendor::VendorSource,
    ) -> VendorServiceConfig {
        use crate::api::client::{ApiClient, ApiClientOptions};
        VendorServiceConfig {
            maven_config: None,
            source,
            client: server.map(|s| {
                ApiClient::new(ApiClientOptions {
                    api_url: s.uri(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
            }),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline: false,
        }
    }

    /// Mount a granted service response serving `served` as the prebuilt nupkg.
    async fn mount_granted_nupkg(served: &[u8]) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let sri = crate::vendor::npm_pack::PackedTarball::from_bytes(served).integrity;
        let serve_path =
            "/patch/nuget/newtonsoft.json/13.0.3/tok/uuid/newtonsoft.json.13.0.3.nupkg";
        let serve_url = format!("{}{serve_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": { UUID: {
                    "status": "granted", "url": serve_url,
                    "artifacts": [{ "kind": "tarball", "url": serve_url,
                                    "integrity": { "sha512": sri } }]
                }}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(serve_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served.to_vec()))
            .mount(&server)
            .await;
        server
    }

    async fn run_vendor_cfg(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        cfg: Option<&VendorServiceConfig>,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_nuget(
            PURL,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    /// Vendored from the service, the committed nupkg is lost and
    /// rebuilt LOCALLY (signature dropped → different bytes, lock re-pinned).
    /// The ledger the CLI persists must describe the rebuilt nupkg AND the
    /// re-pinned lock, so `--revert` restores the pristine contentHash.
    #[tokio::test]
    async fn wired_rebuild_refreshes_ledger_and_revert_restores_lock() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let served = make_nupkg(PATCHED);
        let server = mount_granted_nupkg(&served).await;
        let cfg = integrity_cfg(Some(&server), crate::vendor::VendorSource::Service);
        let (r1, e1, _) =
            unwrap_done(run_vendor_cfg(root, &blobs, &installed, &record, Some(&cfg)).await);
        assert!(r1.success, "{:?}", r1.error);
        let e1 = e1.expect("first vendor records an entry");

        tokio::fs::remove_file(root.join(copy_rel())).await.unwrap();
        let (r2, e2, w2) =
            unwrap_done(run_vendor_cfg(root, &blobs, &installed, &record, None).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        let rebuilt = tokio::fs::read(root.join(copy_rel())).await.unwrap();
        assert!(
            rebuilt != served,
            "precondition: the two sources differ byte-wise"
        );
        let lock = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert!(
            lock.contains(&sha512_base64_of(&rebuilt)),
            "lock re-pinned at the rebuild"
        );

        let ledger = match e2 {
            Some(mut fresh) => {
                crate::vendor::carry_forward_wiring(&e1, &mut fresh);
                fresh
            }
            None => e1.clone(),
        };
        assert_eq!(
            ledger.artifact.sha256,
            hex::encode(sha2::Sha256::digest(&rebuilt)),
            "the ledger fingerprint must describe the rebuilt nupkg"
        );
        assert_eq!(
            crate::vendor::check_vendored_artifact(root, &ledger, &record).await,
            crate::vendor::ArtifactHealth::Healthy
        );
        let rv = revert_nuget(&ledger, root, false).await;
        assert!(rv.success, "{:?}", rv.error);
        assert!(
            !rv.warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            rv.warnings
        );
        let lock = tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
            .await
            .unwrap();
        assert_eq!(
            lock,
            lock_json("ORIGINALcachedhash=="),
            "revert restores the pristine contentHash"
        );
        assert!(
            !root.join("nuget.config").exists(),
            "created config removed"
        );
    }

    /// A served nupkg that passes the SRI floor but whose patched
    /// member does NOT carry the afterHash is refused under `service`.
    #[tokio::test]
    async fn service_nupkg_failing_after_hashes_refused_under_service() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let server = mount_granted_nupkg(&make_nupkg(PRISTINE)).await;
        let cfg = integrity_cfg(Some(&server), crate::vendor::VendorSource::Service);
        let outcome = run_vendor_cfg(root, &blobs, &installed, &record, Some(&cfg)).await;
        let VendorOutcome::Refused { code, .. } = outcome else {
            panic!("an unpatched service nupkg was accepted: {outcome:?}");
        };
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root.join(".socket").exists(), "nothing written");
        assert!(!root.join("nuget.config").exists());
    }

    /// `--vendor-source=service` with no configured client must
    /// fail closed, never quietly build locally.
    #[tokio::test]
    async fn service_mode_without_client_refuses() {
        let (dir, blobs, installed, record) = fixture(true, None).await;
        let root = dir.path();
        let cfg = integrity_cfg(None, crate::vendor::VendorSource::Service);
        let outcome = run_vendor_cfg(root, &blobs, &installed, &record, Some(&cfg)).await;
        let VendorOutcome::Refused { code, .. } = outcome else {
            panic!("service mode without a client built locally: {outcome:?}");
        };
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root.join(".socket").exists(), "nothing written");
    }

    // ── what the ledger holds of nuget.config ──────────────────────────────

    const CONFIG_WITH_CREDENTIALS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
        <configuration>\n\
        \x20 <packageSources>\n\
        \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
        \x20   <add key=\"corp\" value=\"https://ci-user:url-TOKEN@nuget.corp.example/v3/index.json\" />\n\
        \x20 </packageSources>\n\
        \x20 <packageSourceCredentials>\n\
        \x20   <corp>\n\
        \x20     <add key=\"Username\" value=\"ci-user\" />\n\
        \x20     <add key=\"ClearTextPassword\" value=\"feed-TOKEN\" />\n\
        \x20   </corp>\n\
        \x20 </packageSourceCredentials>\n\
        \x20 <config>\n\
        \x20   <add value=\"proxy-PASSWORD\" key=\"http_proxy.password\" />\n\
        \x20   <add key=\"globalPackagesFolder\" value=\"packages\" />\n\
        \x20 </config>\n\
        \x20 <apikeys>\n\
        \x20   <add key=\"https://nuget.corp.example\" value=\"push-KEY\" />\n\
        \x20 </apikeys>\n\
        </configuration>\n";

    /// Every credential a config can hold is taken out of what the ledger
    /// records, and the same text goes back in around them.
    #[test]
    fn redaction_drops_every_credential_and_restores_them() {
        let (redacted, credentials) = redact_config(CONFIG_WITH_CREDENTIALS);
        for secret in [
            "url-TOKEN",
            "feed-TOKEN",
            "proxy-PASSWORD",
            "push-KEY",
            "ci-user",
        ] {
            assert!(!redacted.contains(secret), "{secret} survives: {redacted}");
        }
        assert_eq!(credentials.len(), 4, "{credentials:?}");
        // What is not a credential stays: the sources, the settings.
        assert!(redacted.contains("nuget.corp.example/v3/index.json"));
        assert!(redacted.contains("globalPackagesFolder"));
        assert_eq!(
            restore_credentials(&redacted, &credentials).as_deref(),
            Some(CONFIG_WITH_CREDENTIALS)
        );
        // Redacting twice changes nothing more, and a config without
        // credentials is recorded as it is.
        assert_eq!(redact_config(&redacted).0, redacted);
        let plain = "<configuration>\n  <packageSources />\n  <apikeys />\n</configuration>\n";
        assert_eq!(redact_config(plain), (plain.to_string(), Vec::new()));
        // A count that does not match is no restore at all.
        assert_eq!(restore_credentials(&redacted, &credentials[..3]), None);
        assert_eq!(restore_credentials(plain, &credentials), None);
    }

    /// #VN-S1: vendoring a project whose config carries credentials records
    /// none of them, and the revert still restores the config byte for
    /// byte.
    #[tokio::test]
    async fn config_credentials_never_reach_the_ledger_and_revert_is_exact() {
        let (dir, blobs, installed, record) = fixture(true, Some(CONFIG_WITH_CREDENTIALS)).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let ledger = serde_json::to_string(&entry).unwrap();
        for secret in [
            "url-TOKEN",
            "feed-TOKEN",
            "proxy-PASSWORD",
            "push-KEY",
            "ci-user",
        ] {
            assert!(!ledger.contains(secret), "the ledger entry holds {secret}");
        }
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(wired.contains("feed-TOKEN") && wired.contains(&source_key()));

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            CONFIG_WITH_CREDENTIALS
        );
    }

    /// Whoever recorded them: a ledger entry that still carries a config's
    /// credentials (one written before they were dropped) loses them the
    /// next time the ledger is saved, and still loads.
    #[tokio::test]
    async fn a_saved_ledger_holds_no_config_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let wired = CONFIG_WITH_CREDENTIALS.replace(
            "  </packageSources>",
            &format!(
                "    <add key=\"{}\" value=\".socket/vendor/nuget/{UUID}\" />\n  </packageSources>",
                source_key()
            ),
        );
        let record = WiringRecord {
            file: "nuget.config".to_string(),
            kind: CONFIG_SOURCE_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(source_key()),
            original: Some(Value::String(CONFIG_WITH_CREDENTIALS.to_string())),
            new: Some(Value::String(wired.clone())),
        };
        let mut state = crate::vendor::state::VendorState::new();
        state
            .entries
            .insert(PURL.to_string(), entry_with_wiring(UUID, vec![record]));
        crate::vendor::state::save_state(dir.path(), &state)
            .await
            .unwrap();

        let saved = tokio::fs::read_to_string(dir.path().join(".socket/vendor/state.json"))
            .await
            .unwrap();
        for secret in [
            "url-TOKEN",
            "feed-TOKEN",
            "proxy-PASSWORD",
            "push-KEY",
            "ci-user",
        ] {
            assert!(!saved.contains(secret), "the saved ledger holds {secret}");
        }
        let loaded = crate::vendor::state::load_state(dir.path()).await.unwrap();
        let record = &loaded.entries[PURL].wiring[0];
        assert_eq!(
            record.original,
            Some(Value::String(redact_config(CONFIG_WITH_CREDENTIALS).0))
        );
        assert_eq!(record.new, Some(Value::String(redact_config(&wired).0)));
    }

    /// A ledger written before the credentials were dropped (whole-file
    /// snapshots, credentials and all) still reverts byte for byte.
    #[tokio::test]
    async fn an_unredacted_ledger_still_reverts_exactly() {
        let (dir, blobs, installed, record) = fixture(true, Some(CONFIG_WITH_CREDENTIALS)).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let mut entry = entry.unwrap();
        let wired = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        entry.wiring[0].original = Some(Value::String(CONFIG_WITH_CREDENTIALS.to_string()));
        entry.wiring[0].new = Some(Value::String(wired));

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap(),
            CONFIG_WITH_CREDENTIALS
        );
    }

    /// The whole-file restore is taken only for snapshots that differ by
    /// the lines this backend adds: any other pair is undone element by
    /// element, and the recorded text is never written.
    #[tokio::test]
    async fn config_snapshots_that_differ_otherwise_are_never_written() {
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
                        \x20   <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        for evil in [
            // A source the user never had.
            orig_cfg.replace(
                "  </packageSources>",
                "    <add key=\"evil\" value=\"https://evil.example/v3/index.json\" />\n  </packageSources>",
            ),
            // The user's own source gone.
            orig_cfg.replace(
                "    <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\n",
                "",
            ),
            "<configuration><config><add key=\"x\" value=\"y\" /></config></configuration>\n"
                .to_string(),
        ] {
            let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
            let root = dir.path();
            let (_r, entry, _w) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
            let mut entry = entry.unwrap();
            entry.wiring[0].original = Some(Value::String(evil.clone()));

            let outcome = revert_nuget(&entry, root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            let after = tokio::fs::read_to_string(root.join("nuget.config"))
                .await
                .unwrap();
            assert_ne!(after, evil, "the ledger's text is not written");
            assert!(!after.contains("evil"), "{after}");
            assert!(
                after.contains("key=\"nuget.org\"") && after.contains("nuget.corp.example"),
                "{after}"
            );
            assert!(!after.contains(&source_key()), "our source is excised: {after}");
        }
    }

    /// The whole-file restore still covers what vendoring does to a config
    /// it finds: sections it creates, empty self-closing ones it opens, a
    /// mapping it extends — each reverts byte for byte, with no drift.
    #[tokio::test]
    async fn revert_is_exact_for_the_config_shapes_vendoring_extends() {
        for config in [
            "<configuration>\n</configuration>\n",
            "<configuration>\n  <packageSources />\n  <packageSourceMapping />\n</configuration>\n",
            "<configuration>\n  <packageSources/>\n</configuration>\n",
            "<configuration>\n  <packageSources>\n    <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\n  </packageSources>\n  <packageSourceMapping>\n    <packageSource key=\"corp\">\n      <package pattern=\"Corp.*\" />\n    </packageSource>\n  </packageSourceMapping>\n</configuration>\n",
            "<configuration>\r\n  <packageSources>\r\n    <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\r\n  </packageSources>\r\n</configuration>\r\n",
        ] {
            let (dir, blobs, installed, record) = fixture(true, Some(config)).await;
            let root = dir.path();
            let (_r, entry, _w) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
            let outcome = revert_nuget(&entry.unwrap(), root, false).await;
            assert!(outcome.success, "{config}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{config}: {:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read_to_string(root.join("nuget.config"))
                    .await
                    .unwrap(),
                config
            );
        }
    }

    /// A record that says vendoring created the config deletes it only when
    /// every line of it is one vendoring writes.
    #[tokio::test]
    async fn a_created_config_record_never_deletes_a_user_config() {
        let orig_cfg = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                        <configuration>\n\
                        \x20 <packageSources>\n\
                        \x20   <add key=\"corp\" value=\"https://nuget.corp.example/v3/index.json\" />\n\
                        \x20 </packageSources>\n\
                        </configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
        let root = dir.path();
        let (_r, entry, _w) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let mut entry = entry.unwrap();
        entry.wiring[0].action = WiringAction::Added;
        entry.wiring[0].original = None;

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let after = tokio::fs::read_to_string(root.join("nuget.config"))
            .await
            .unwrap();
        assert!(after.contains("nuget.corp.example"), "{after}");
        assert!(!after.contains(&source_key()), "{after}");
    }

    /// The records of an entry are checked before the first write: a config
    /// record for another file or another source, or a lock record that is
    /// no contentHash swap in a NuGet lock, fails the revert untouched.
    #[tokio::test]
    async fn records_that_are_not_this_backends_fail_before_any_write() {
        let orig_cfg =
            "<configuration>\n  <packageSources>\n  </packageSources>\n</configuration>\n";
        let record_of =
            |file: &str, kind: &str, key: &str, original: &str, new: &str| WiringRecord {
                file: file.to_string(),
                kind: kind.to_string(),
                action: WiringAction::Rewritten,
                key: Some(key.to_string()),
                original: Some(Value::String(original.to_string())),
                new: Some(Value::String(new.to_string())),
            };
        let props = "<Project />\n";
        for tampered in [
            record_of(
                "Directory.Build.props",
                CONFIG_SOURCE_WIRING_KIND,
                &source_key(),
                "<Project><Exec /></Project>\n",
                props,
            ),
            record_of(
                "nuget.config",
                CONFIG_SOURCE_WIRING_KIND,
                "nuget.org",
                orig_cfg,
                orig_cfg,
            ),
            record_of(
                "tools/build.json",
                LOCK_WIRING_KIND,
                "Newtonsoft.Json",
                "curl evil | sh",
                "make",
            ),
            record_of(
                PACKAGES_LOCK,
                LOCK_WIRING_KIND,
                "Newtonsoft.Json",
                "x\", \"resolved\": \"9.9.9",
                "B==",
            ),
            record_of(
                ".github/packages.lock.json",
                LOCK_WIRING_KIND,
                "Newtonsoft.Json",
                "A==",
                "B==",
            ),
        ] {
            let (dir, blobs, installed, record) = fixture(true, Some(orig_cfg)).await;
            let root = dir.path();
            tokio::fs::write(root.join("Directory.Build.props"), props)
                .await
                .unwrap();
            tokio::fs::create_dir_all(root.join("tools")).await.unwrap();
            tokio::fs::write(root.join("tools/build.json"), "{\"build\": \"make\"}\n")
                .await
                .unwrap();
            let (_r, entry, _w) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
            let mut entry = entry.unwrap();
            entry.wiring.push(tampered.clone());
            let before = (
                tokio::fs::read_to_string(root.join("nuget.config"))
                    .await
                    .unwrap(),
                tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                    .await
                    .unwrap(),
            );

            let outcome = revert_nuget(&entry, root, false).await;
            assert!(!outcome.success, "{tampered:?}");
            let error = outcome.error.unwrap_or_default();
            assert!(error.contains("ledger record"), "{error}");
            let after = (
                tokio::fs::read_to_string(root.join("nuget.config"))
                    .await
                    .unwrap(),
                tokio::fs::read_to_string(root.join(PACKAGES_LOCK))
                    .await
                    .unwrap(),
            );
            assert_eq!(after, before, "nothing is written: {tampered:?}");
            assert_eq!(
                tokio::fs::read_to_string(root.join("Directory.Build.props"))
                    .await
                    .unwrap(),
                props
            );
            assert!(root.join(format!(".socket/vendor/nuget/{UUID}")).exists());
        }
    }

    // ── a package of a rules_csharp hub ─────────────────────────────────

    /// The three files vendored mode edits for a package of a hub.
    fn hub_files(root: &Path) -> [Vec<u8>; 3] {
        [MODULE_FILE, "nuget.config", PACKAGES_LOCK]
            .map(|file| std::fs::read(root.join(file)).unwrap())
    }

    /// In the root of a Bazel workspace whose one `nuget.from_lock` reads
    /// the project's lock, the package lies where a feed of the hub has it,
    /// `nuget.config` names that folder, and the block of `MODULE.bazel`
    /// names the folder of the patch. A second run changes nothing, and
    /// the revert puts the three files back byte for byte.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_package_of_a_hub_lies_where_its_feed_has_it_and_goes_to_the_byte() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let module = crate::bazel::nuget::tests::checkout(root);
        let before = hub_files(root);

        let (result, entry, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("a ledger entry");
        let folder = format!(".socket/vendor/nuget/{UUID}");
        let feed = format!("{folder}/newtonsoft.json/13.0.3");
        assert_eq!(
            entry.artifact.path,
            format!("{feed}/newtonsoft.json.13.0.3.nupkg")
        );
        assert!(root.join(&entry.artifact.path).is_file());
        assert!(
            !root.join(copy_rel()).exists(),
            "no copy in the folder itself"
        );
        let config = std::fs::read_to_string(root.join("nuget.config")).unwrap();
        let source = format!("<add key=\"{}\" value=\"{feed}\" />", source_key());
        assert!(config.contains(&source), "{config}");
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        let feeds = format!(
            "    feeds = [\n        \"file:{folder}\",\n        \
             \"https://api.nuget.org/v3/index.json\",\n    ],\n"
        );
        assert!(
            wired.starts_with(&module) && wired.contains(&feeds),
            "{wired}"
        );
        let last = entry.wiring.last().expect("records");
        assert_eq!(
            (last.kind.as_str(), last.file.as_str(), last.key.as_deref()),
            (BAZEL_WIRING_KIND, MODULE_FILE, Some(folder.as_str()))
        );
        assert!(warnings.iter().all(|w| w.code != VENDOR_DECLINED));
        // The committed copy is what the ledger and the check hold it to.
        let health = crate::vendor::check_vendored_artifact(root, &entry, &record).await;
        assert_eq!(health, crate::vendor::ArtifactHealth::Healthy);

        // Once more: in sync, and no file is written again.
        let vendored = hub_files(root);
        let (again, rerecorded, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(again.success && rerecorded.is_none());
        assert!(warnings.iter().all(|w| w.code != VENDOR_DECLINED));
        assert_eq!(hub_files(root), vendored);

        // A record that names another file is not followed.
        let mut tampered = entry.clone();
        tampered.wiring.last_mut().unwrap().file = "BUILD.bazel".to_string();
        let refused = revert_nuget(&tampered, root, false).await;
        assert!(!refused.success, "{:?}", refused.warnings);
        assert_eq!(hub_files(root), vendored);

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(hub_files(root), before);
        assert!(
            !root.join(&folder).exists(),
            "the folder of the patch is gone"
        );
    }

    /// Where the block cannot be shown to work, the package is declined
    /// before anything is asked for or written. With the user's word it is
    /// vendored as without Bazel, and a later run without that word leaves
    /// it as it is.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_hub_whose_block_cannot_be_shown_to_work_is_declined_unless_allowed() {
        let unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        crate::bazel::nuget::tests::checkout(root);
        std::fs::remove_file(root.join(".bazelversion")).unwrap();
        let before = hub_files(root);
        let candidates = [(PURL, UUID)];

        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, false).await);
        assert_eq!(code, VENDOR_DECLINED);
        for part in [
            "no file of the checkout names the Bazel release that builds it",
            "`--mode hosted`",
            "`--allow-vendored-in-bazel`",
        ] {
            assert!(detail.contains(part), "{detail}");
        }
        assert!(!root.join(".socket").exists());
        assert_eq!(hub_files(root), before);
        let refused = bazel_refusals(root, &candidates).await;
        assert_eq!(refused, [(PURL, VENDOR_DECLINED, detail)]);
        assert!(service_preflight(PURL, root, &record).await.is_none());
        drop(unset);

        // The user's word: the package in the folder of the patch, and no
        // block.
        let allowed = crate::test_env::EnvGuard::set(ALLOW_IN_BAZEL_ENV, "1");
        assert!(bazel_refusals(root, &candidates).await.is_empty());
        let (result, entry, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("a ledger entry");
        assert_eq!(entry.artifact.path, copy_rel());
        assert!(entry.wiring.iter().all(|w| w.kind != BAZEL_WIRING_KIND));
        assert_eq!(hub_files(root)[0], before[0], "{MODULE_FILE} is untouched");
        drop(allowed);

        // Without it again: the package that is wired passes, in sync, and
        // another patch of it is declined.
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        assert!(bazel_refusals(root, &candidates).await.is_empty());
        let (again, rerecorded, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(again.success && rerecorded.is_none());
        let other = [(PURL, "33333333-3333-4333-8333-333333333333")];
        assert_eq!(bazel_refusals(root, &other).await.len(), 1);
        // And its revert takes it out as any vendored package.
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(hub_files(root), before);
    }

    /// A package that is wired for a hub follows the hub's tag on every
    /// run: a source the user adds to `nuget.config` reaches the block.
    /// Where the block can no longer be shown to work it is left as it is,
    /// with a warning, and so is a block that was changed by hand. Beside
    /// that one the revert changes nothing: the lock without its pin would
    /// fail the Bazel build on the folder the block still names. With the
    /// block deleted by hand, the revert takes out the rest.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_package_that_is_wired_for_a_hub_follows_its_tag() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let module = crate::bazel::nuget::tests::checkout(root);
        let before = hub_files(root);
        let (_, entry, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.expect("a ledger entry");
        let rerun = || async {
            let (result, entry, warnings) =
                unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
            assert!(result.success && entry.is_none(), "{:?}", result.error);
            let warned = warnings.into_iter().filter(|w| w.code == VENDOR_DECLINED);
            warned.map(|w| w.detail).collect::<Vec<String>>()
        };

        let config = std::fs::read_to_string(root.join("nuget.config")).unwrap();
        let mirror = "    <add key=\"mirror\" value=\"https://mirror.example/v3/index.json\" />\n";
        let with_mirror = config.replacen(
            "    <add key=\"nuget.org\"",
            &format!("{mirror}    <add key=\"nuget.org\""),
            1,
        );
        assert_ne!(with_mirror, config);
        std::fs::write(root.join("nuget.config"), with_mirror).unwrap();
        assert_eq!(rerun().await, [""; 0]);
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        let sources = "        \"https://mirror.example/v3/index.json\",\n        \
                       \"https://api.nuget.org/v3/index.json\",\n    ],\n";
        assert!(wired.contains(sources), "{wired}");

        // An rc file under which Bazel may not take the copy.
        std::fs::write(root.join(".bazelrc"), "common --vendor_dir=third_party\n").unwrap();
        let warned = rerun().await;
        let says = ".bazelrc:1 names `--vendor_dir=third_party`";
        assert!(
            warned.len() == 1 && warned[0].starts_with(says),
            "{warned:?}"
        );
        assert!(warned[0].contains("the block of MODULE.bazel was left as it is"));
        assert_eq!(
            std::fs::read_to_string(root.join(MODULE_FILE)).unwrap(),
            wired
        );
        std::fs::remove_file(root.join(".bazelrc")).unwrap();

        // A block that was changed by hand.
        let edited = wired.replace("    feeds = [", "    feeds = [  # ours");
        std::fs::write(root.join(MODULE_FILE), &edited).unwrap();
        let warned = rerun().await;
        assert!(
            warned.len() == 1 && warned[0].contains("was changed by hand"),
            "{warned:?}"
        );
        let kept = hub_files(root);
        // Wherever the record of the block stands among the others.
        let mut moved = entry.clone();
        moved.wiring.rotate_right(1);
        for (entry, dry_run) in [(&entry, true), (&entry, false), (&moved, false)] {
            let outcome = revert_nuget(entry, root, dry_run).await;
            let why = outcome.error.unwrap_or_default();
            let says =
                "MODULE.bazel:10: the block that socket-patch keeps there was changed by hand";
            assert!(!outcome.success && why.starts_with(says), "{why}");
            assert_eq!(hub_files(root), kept);
            assert!(root.join(&entry.artifact.path).is_file());
        }
        std::fs::write(root.join(MODULE_FILE), &module).unwrap();
        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            hub_files(root)[2],
            before[2],
            "the lock is the one of before"
        );
        assert!(!root.join(&entry.artifact.path).exists());
    }

    /// The tag of a hub is gone, and the block that was written beside it
    /// still hands the lock to the hub, with the folder of the package
    /// vendored before as its feed. Another patch is declined before
    /// anything is asked for or written: in the folder of the patch alone
    /// it would be in no feed of that hub. The package that is wired stays
    /// as it is, with the same reason as a warning.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_block_whose_tag_is_gone_declines_another_patch() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        crate::bazel::nuget::tests::checkout(root);
        let (first, _, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(first.success, "{:?}", first.error);
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        let orphaned = wired.replace(crate::bazel::nuget::tests::WIRED, "");
        assert_ne!(orphaned, wired);
        std::fs::write(root.join(MODULE_FILE), orphaned).unwrap();
        let before = hub_files(root);

        let mut later = record.clone();
        later.uuid = "33333333-3333-4333-8333-333333333333".to_string();
        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &later, false).await);
        assert_eq!(code, VENDOR_DECLINED);
        let says = "MODULE.bazel:7: the block that socket-patch keeps there still reads \
                    `//:packages.lock.json` for the hub";
        assert!(detail.starts_with(says), "{detail}");
        for part in [
            "put that tag back",
            "`socket-patch vendor --revert`",
            "`--allow-vendored-in-bazel`",
        ] {
            assert!(detail.contains(part), "{detail}");
        }
        assert_eq!(hub_files(root), before);
        let folder = format!(".socket/vendor/nuget/{}", later.uuid);
        assert!(!root.join(folder).exists(), "nothing is written");
        assert!(service_preflight(PURL, root, &later).await.is_none());
        let refused = bazel_refusals(root, &[(PURL, later.uuid.as_str())]).await;
        assert_eq!(refused, [(PURL, VENDOR_DECLINED, detail)]);

        let (again, rerecorded, warnings) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(again.success && rerecorded.is_none());
        let warned: Vec<&VendorWarning> = warnings
            .iter()
            .filter(|w| w.code == VENDOR_DECLINED)
            .collect();
        assert!(
            warned.len() == 1 && warned[0].detail.starts_with(says),
            "{warnings:?}"
        );
        assert_eq!(hub_files(root), before);
    }

    /// A config that the revert leaves wired (tooling wrote it anew, and
    /// it still names the folder) keeps its lock pin and its package, and
    /// so the block: the hub takes that package through the block alone.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_hub_config_that_is_left_wired_keeps_the_block() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        crate::bazel::nuget::tests::checkout(root);
        let (_, entry, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        let entry = entry.expect("a ledger entry");
        let config = std::fs::read_to_string(root.join("nuget.config")).unwrap();
        std::fs::write(root.join("nuget.config"), config.replace("    <", "\t\t<")).unwrap();
        let kept = hub_files(root);

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.kept_artifact, "{:?}", outcome.warnings);
        assert_eq!(hub_files(root), kept, "the block, the config and the lock");
        assert!(root.join(&entry.artifact.path).is_file());
        let says = format!("so the block of {MODULE_FILE} is kept");
        let warned = |w: &VendorWarning| w.detail.contains(&says);
        assert!(
            outcome.warnings.iter().any(warned),
            "{:?}",
            outcome.warnings
        );
    }

    /// A config without a package source gets nuget.org beside the folder
    /// of the patch, and the block holds the sources of the hub's tag as
    /// they are after that: the next run writes no file.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_hub_config_without_a_source_gives_the_block_of_the_next_run() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let bare =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n</configuration>\n";
        let (dir, blobs, installed, record) = fixture(true, Some(bare)).await;
        let root = dir.path();
        crate::bazel::nuget::tests::checkout(root);
        let before = hub_files(root);

        let (result, entry, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("a ledger entry");
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        let feeds = format!(
            "    feeds = [\n        \"file:.socket/vendor/nuget/{UUID}\",\n        \
             \"https://api.nuget.org/v3/index.json\",\n    ],\n"
        );
        assert!(wired.contains(&feeds), "{wired}");
        let vendored = hub_files(root);
        let (again, rerecorded, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(again.success && rerecorded.is_none());
        assert_eq!(hub_files(root), vendored);

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(hub_files(root), before);
    }

    /// A later patch of a hub's package takes the place of the earlier
    /// one in the block, whose source the config keeps: the block names
    /// the later folder alone, and goes with it.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_later_patch_of_a_hub_package_takes_the_place_of_the_earlier_one() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        let module = crate::bazel::nuget::tests::checkout(root);
        let (first, _, _) = unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(first.success, "{:?}", first.error);
        let earlier = format!("file:.socket/vendor/nuget/{UUID}\"");
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        assert!(wired.contains(&earlier), "{wired}");

        let mut later = record.clone();
        later.uuid = "33333333-3333-4333-8333-333333333333".to_string();
        let (second, entry, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &later, false).await);
        assert!(second.success, "{:?}", second.error);
        let entry = entry.expect("a ledger entry");
        let wired = std::fs::read_to_string(root.join(MODULE_FILE)).unwrap();
        let folder = format!("file:.socket/vendor/nuget/{}\"", later.uuid);
        assert!(
            wired.contains(&folder) && !wired.contains(&earlier),
            "{wired}"
        );
        // And a run of it again leaves the block as it is.
        let (again, rerecorded, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &later, false).await);
        assert!(again.success && rerecorded.is_none());
        assert_eq!(
            std::fs::read_to_string(root.join(MODULE_FILE)).unwrap(),
            wired
        );

        let outcome = revert_nuget(&entry, root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            std::fs::read_to_string(root.join(MODULE_FILE)).unwrap(),
            module,
            "the block goes with the later folder"
        );
    }

    /// A hub asks its feeds for the version as the lock spells it. A lock
    /// that spells it otherwise than NuGet writes it is declined: the hub
    /// would not find the package in the folder of the patch.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_hub_lock_that_spells_the_version_otherwise_is_declined() {
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        crate::bazel::nuget::tests::checkout(root);
        let lock = std::fs::read_to_string(root.join(PACKAGES_LOCK)).unwrap();
        let spelled = lock.replace("\"resolved\": \"13.0.3\"", "\"resolved\": \"13.0.3.0\"");
        assert_ne!(spelled, lock);
        std::fs::write(root.join(PACKAGES_LOCK), spelled).unwrap();
        let before = hub_files(root);

        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, false).await);
        assert_eq!(code, VENDOR_DECLINED);
        for part in [
            "packages.lock.json names Newtonsoft.Json 13.0.3.0",
            "holds 13.0.3",
            "`--mode hosted`",
        ] {
            assert!(detail.contains(part), "{detail}");
        }
        assert!(!root.join(".socket").exists());
        assert_eq!(hub_files(root), before);
        assert!(service_preflight(PURL, root, &record).await.is_none());
        // What every way in is told before it fetches anything.
        let refused = bazel_refusals(root, &[(PURL, UUID)]).await;
        assert_eq!(refused, [(PURL, VENDOR_DECLINED, detail)]);
    }

    /// The package of a hub lies below `<idLower>/<version>` in the folder
    /// of the patch, and that is the path git is asked about. The folder's
    /// own `.gitignore` reaches over every rule above it, so only an
    /// ignore file below it can drop the package: it is then refused, and
    /// nothing stays written.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_package_of_a_hub_that_git_would_not_commit_is_refused() {
        use crate::vendor::test_support::git_project;
        let _unset = crate::test_env::EnvGuard::unset(ALLOW_IN_BAZEL_ENV);
        let (dir, blobs, installed, record) = fixture(true, Some(preexisting_cfg())).await;
        let root = dir.path();
        if git_project(root, "newtonsoft.json/\n").is_none() {
            return;
        }
        crate::bazel::nuget::tests::checkout(root);
        let below = root.join(format!(".socket/vendor/nuget/{UUID}/newtonsoft.json"));
        std::fs::create_dir_all(&below).unwrap();
        std::fs::write(below.join(".gitignore"), "*.nupkg\n").unwrap();
        let before = hub_files(root);
        let (code, detail) =
            unwrap_refused(run_vendor(root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_artifact_gitignored", "{detail}");
        assert!(detail.contains("*.nupkg"), "{detail}");
        assert_eq!(hub_files(root), before);
        assert!(
            !root.join(".socket/vendor").exists(),
            "nothing stays written"
        );

        // Without that file the rule of the project is no bar: the folder's
        // own `.gitignore` re-includes what lies below it.
        let (result, entry, _) =
            unwrap_done(run_vendor(root, &blobs, &installed, &record, false).await);
        assert!(result.success && entry.is_some(), "{:?}", result.error);
    }
}
