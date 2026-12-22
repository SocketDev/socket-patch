//! Verification of vendored patches for VEX attestation and drift audits.
//!
//! A vendored patch is attested only on **positive file-level evidence**: the
//! committed artifact must exist at its uuid-keyed path and every file the
//! manifest claims the patch modified must hash (git-blob sha256) to its
//! `afterHash` inside that artifact — the same standard `vex::verify` applies
//! to installed trees. Dir-shaped ecosystems are hashed in place; npm
//! tarballs and zip artifacts (`.whl`/`.nupkg`) are decoded in memory
//! (bounded by [`crate::patch::archive_limits`] — the artifacts are
//! committed and tamper-able, so a crafted archive must not OOM an audit).
//! A `.jar` has its record members hashed as they are inflated, within the
//! same limits ([`crate::patch::jar_members`]), and is not held.
//!
//! Fail-closed order (each failure is a stable snake_case routing tag):
//! `no_files` → `vendor_path_unsafe` → `vendor_uuid_mismatch` →
//! `vendor_artifact_missing` → `vendor_artifact_unreadable` /
//! `vendor_artifact_too_large` /
//! `file_not_found` / `vendor_hash_mismatch` / `vendor_inventory_mismatch` /
//! `vendor_manifest_unverifiable`
//! (dir-shaped artifacts with a recorded [`file_inventory`] additionally
//! verify their FULL file tree — missing, extra and modified unpatched
//! files all fail; entries without one keep member-only verification). One
//! extra file is none: the build file cargo-bazel writes into a vendored
//! crate of a Bazel workspace with a hub of the project's crates, where a
//! `.bazelignore` line keeps Bazel from reading it
//! ([`crate::bazel::cargo_bazel`]).
//!
//! [`file_inventory`]: super::state::VendorArtifact::file_inventory

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::bazel::cargo_bazel::{self, BUILD_FILE};
use crate::hash::git_sha256::compute_git_sha256_from_bytes;
use crate::manifest::schema::{PatchFileInfo, PatchRecord};
use crate::patch::apply::{
    is_missing_path, is_safe_relative_subpath, normalize_file_path, verify_file_content,
    VerifyStatus,
};
use crate::patch::archive_limits::{ArchiveLimits, Budget, Unpacked};
use crate::patch::file_hash::compute_file_git_sha256;
use crate::patch::package::read_archive_to_map;

use super::path::parse_vendor_path;
use super::state::VendorEntry;

/// Validate `entry.artifact.path` and resolve it under `project_root`.
///
/// SECURITY: state.json is committed and tamper-able. The artifact path is
/// about to be stat'd/read/hashed, so it must (a) parse as a canonical
/// vendored path (which validates the uuid grammar), (b) be relative with no
/// `..`/absolute/NUL components, and (c) carry the uuid of the patch record
/// being attested — a poisoned path must neither read outside the project
/// tree nor launder one patch's artifact into another's attestation.
pub(crate) fn checked_artifact_path(
    project_root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> Result<PathBuf, String> {
    // The JVM trees are not `<eco>/<uuid>` dirs: the jar must be the
    // entry's own tree jar for this uuid (checked against the layout and
    // the marker).
    if super::jvm::apply::is_jvm_entry(entry) {
        return super::jvm::apply::checked_tree_jar(project_root, entry, &record.uuid)
            .map(|rel| project_root.join(rel));
    }
    let rel = &entry.artifact.path;
    let parts = parse_vendor_path(rel).ok_or_else(|| "vendor_path_unsafe".to_string())?;
    let norm = rel.replace('\\', "/");
    if norm.starts_with('/')
        || norm.contains('\0')
        || !norm.starts_with(".socket/vendor/")
        || norm.split('/').any(|seg| seg == ".." || seg.is_empty())
    {
        return Err("vendor_path_unsafe".to_string());
    }
    // Stale-vendor detection: the path-level uuid IS the staleness signal —
    // a patch update changes record.uuid, so an artifact still sitting at the
    // old uuid path must not attest the new patch.
    //
    // A gem vendored as platform gems holds one tree per platform, each the
    // gem of a patch of its own (`gem_builds`), under the directory named
    // after the patch they were built from (the entry's uuid): the record
    // of a platform's patch is attested against that directory too.
    let own = entry.uuid == record.uuid
        || (entry.ecosystem == "gem"
            && entry
                .gem_builds
                .iter()
                .any(|built| built.uuid == record.uuid));
    if parts.uuid != entry.uuid || !own {
        return Err("vendor_uuid_mismatch".to_string());
    }
    Ok(project_root.join(norm))
}

/// What [`vendored_jar_versioned_copies`] says of a vendored jar that is not
/// known to be clean. Each carries the clause that names the jar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VendoredJarCopies {
    /// The jar holds a versioned copy of a patched member without the
    /// patch, or one that could not be judged.
    Found(String),
    /// The jar could not be checked at all: it is missing, it does not
    /// open as a jar within the jar limits, or the check did not finish.
    /// `vendor` reports a jar it cannot open as degraded. A jar that is not
    /// checked is not attested; [`verify_vendored_patch_record`] refuses
    /// one that is missing or that it cannot open under its own tag, which
    /// stands when it runs.
    Unchecked(String),
}

/// What the vendored jar of `entry` still holds, under
/// `META-INF/versions/<n>/`, of the members `record` changes, without the
/// patch ([`crate::patch::multi_release`]): the clause `vex` withholds the
/// statement with, and why. `None` for a clean jar, for an artifact that is
/// no jar, and for an entry whose artifact path is not one of its own
/// (which [`verify_vendored_patch_record`] refuses under its own tag).
///
/// Kept apart from that function on purpose. It answers "does the artifact
/// hold the patch's files", which `vendor --check` and `repair` read as the
/// artifact's health; a jar with such a copy holds every file of the patch
/// and is not corrupt. The jar is read on the blocking pool.
pub async fn vendored_jar_versioned_copies(
    project_root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> Option<VendoredJarCopies> {
    use crate::patch::multi_release::{check_file_off_thread, Finding};
    let clause = |found: &Finding| {
        let what = found.describe(&entry.artifact.path);
        format!("{what}; {}", found.no_statement())
    };
    let artifact = match checked_artifact_path(project_root, entry, record) {
        Ok(artifact) => artifact,
        // A JVM tree that lacks one of its files, the jar among them, has
        // no path to hand out: its jar was not checked either.
        Err(tag) if tag == "vendor_artifact_missing" && entry.artifact.path.ends_with(".jar") => {
            let unchecked = Finding {
                copies: Vec::new(),
                unchecked: Some("a file of its vendored tree is missing".to_string()),
            };
            return Some(VendoredJarCopies::Unchecked(clause(&unchecked)));
        }
        Err(_) => return None,
    };
    if artifact.extension().is_none_or(|ext| ext != "jar") {
        return None;
    }
    let found = check_file_off_thread(artifact, record.files.clone()).await?;
    Some(match found.copies.is_empty() {
        true => VendoredJarCopies::Unchecked(clause(&found)),
        false => VendoredJarCopies::Found(clause(&found)),
    })
}

/// `Ok(())` iff every `record.files` entry hashes to its `afterHash` inside
/// the vendored artifact named by `entry`. One entry is left out for a
/// vendored tree of a gem: the gem's own `<name>.gemspec`, where the tree
/// carries the stub gemspec (`gem::files_beside_stub`); the ledger's
/// inventory covers that file. The error is a stable routing tag
/// (see module docs) compatible with `vex::verify::FailedPatch.reason`.
pub async fn verify_vendored_patch_record(
    project_root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> Result<(), String> {
    if record.files.is_empty() {
        // Same contract as vex::verify: nothing to hash ⇒ never attested.
        return Err("no_files".to_string());
    }

    let artifact = checked_artifact_path(project_root, entry, record)?;
    let path_str = artifact.to_string_lossy();
    let is_tarball = path_str.ends_with(".tgz") || path_str.ends_with(".tar.gz");
    let vlt_dir = is_vlt_dir_entry(entry);
    let npm_tarball = entry.ecosystem == "npm" && is_tarball && !vlt_dir;
    // The two in-memory readers check presence in the same blocking task
    // as the read. A vlt directory can itself have a tarball suffix.
    if !npm_tarball && entry.ecosystem != "pypi" && tokio::fs::metadata(&artifact).await.is_err() {
        return Err("vendor_artifact_missing".to_string());
    }

    // Archive-shaped artifacts are decoded in memory and their members hashed:
    // npm tarballs via the bomb-capped tarball reader (it strips the
    // `package/` prefix, matching `normalize_file_path`'d keys); `.whl` /
    // `.nupkg` (a plain OPC zip) / `.jar` (a plain zip) via the bounded zip
    // reader — their member paths are package-relative, exactly the manifest
    // key space. Everything else is a dir-shaped copy hashed in place.
    if vlt_dir {
        return verify_vlt_dir(project_root, &artifact, entry, record).await;
    }
    if entry.ecosystem == "pypi" {
        let name = entry.artifact.path.clone();
        let members = tokio::task::spawn_blocking(move || {
            let bytes = read_artifact_bytes(&artifact)?;
            super::pypi_distribution::read_members(&bytes, &name).map_err(unread_tag)
        })
        .await
        .map_err(|e| e.to_string())??;
        return super::pypi_distribution::verify_members(&members, &entry.artifact.path, record);
    }
    // A gem committed as its archive, for a Bazel hub.
    if super::gem::bazel::is_archive(entry) {
        return super::gem::bazel::verify(&artifact, record).await;
    }
    if path_str.ends_with(".jar") {
        let files = record.files.clone();
        tokio::task::spawn_blocking(move || verify_jar_file_members(&artifact, &files))
            .await
            .map_err(|_| "vendor_artifact_unreadable".to_string())??;
        return super::bun_workspace::verify(project_root, entry).await;
    }
    let is_zip = path_str.ends_with(".whl") || path_str.ends_with(".nupkg");
    if !is_tarball && !is_zip {
        let cargo_uuid = (entry.ecosystem == "cargo").then_some(entry.uuid.as_str());
        // A vendored tree of a gem carries the stub gemspec in place of a
        // `<name>.gemspec` the gem ships: a patch that names that file is
        // not held to it there (see `gem::files_beside_stub`).
        let gem_name = match entry.ecosystem.as_str() {
            "gem" => crate::utils::purl::parse_gem_purl(&entry.base_purl).map(|(name, _)| name),
            _ => None,
        };
        let held = |files| held_files(files, gem_name.as_deref());
        match gem_platform_trees(&artifact, entry).await? {
            // A gem vendored as precompiled platform gems: bundler loads
            // the tree of whichever platform it runs on, so every one of
            // them must carry the patch.
            // Each tree is the platform gem of a patch of its own: it is
            // held to the files of that patch, which the ledger embeds
            // (`record`'s own when it is that patch). The trees of an entry
            // that names no patch per platform (an earlier development
            // build's, or one read off a lockfile) all came with the one
            // patch `record`.
            Some(trees) => {
                let voucher = TreeVoucher::Ledger(entry.artifact.file_inventory.as_ref());
                for (tree, platform) in &trees {
                    let built = entry
                        .gem_builds
                        .iter()
                        .find(|built| Some(built.platform.as_str()) == platform.as_deref());
                    let files = match built {
                        Some(built) if built.uuid == record.uuid => &record.files,
                        Some(built) => match &built.record {
                            Some(own) => &own.files,
                            None => &record.files,
                        },
                        None => &record.files,
                    };
                    verify_platform_tree(tree, &held(files), voucher).await?;
                }
            }
            None => {
                let files = held(&record.files);
                // Nothing left to hash and no inventory to vouch for the
                // tree: never attested, like a record with no files.
                if files.is_empty() && entry.artifact.file_inventory.is_none() {
                    return Err("no_files".to_string());
                }
                verify_dir_members(&artifact, &files, cargo_uuid).await?
            }
        }
        // Whole-tree cross-check: a dir-shaped artifact's bytes are covered
        // by NO lockfile integrity (bundler path sources, cargo path deps,
        // …), so the members above are the only thing the record can vouch
        // for — a recorded inventory extends the verdict to every file
        // (missing / extra / modified unpatched files, the stub gemspec).
        // Pre-inventory entries carry `None` and keep member-only behavior.
        if let Some(inventory) = &entry.artifact.file_inventory {
            let mut actual = dir_inventory(&artifact).await?;
            // One file the inventory does not list is no extra file of a
            // cargo copy in its place: the `BUILD.bazel` in the copy's own
            // directory that cargo-bazel wrote there and Bazel does not
            // read. A build file the crate ships is in the inventory and
            // is held to its bytes, like every other recorded file.
            let unlisted = cargo_uuid.is_some()
                && actual.contains_key(BUILD_FILE)
                && !inventory.contains_key(BUILD_FILE);
            if unlisted && cargo_bazel::wrote_build_file(project_root, &artifact).await {
                actual.remove(BUILD_FILE);
            }
            inventory_matches(&artifact, &actual, inventory, cargo_uuid).await?;
        }
        return Ok(());
    }
    // An npm tarball's patched files must be the ones the installers
    // extract: they strip the first path segment whatever it is and let a
    // later entry overwrite an earlier one, so a tarball carrying the
    // patched file under `package/` and the original under another root
    // (or a second spelling of the same name, or a link) would verify here
    // and install unpatched. Only the record's files are judged: an
    // upstream tarball with a link or a non-ASCII name elsewhere, which
    // vendoring accepts, keeps verifying.
    let patched_files: Option<Vec<String>> =
        npm_tarball.then(|| record.files.keys().cloned().collect());
    let map = tokio::task::spawn_blocking(move || {
        if let Some(patched_files) = patched_files {
            let bytes = read_artifact_bytes(&artifact)?;
            match crate::patch::package::shadowed_member(&bytes, &patched_files) {
                Ok(None) => {}
                Ok(Some(_)) => return Err("vendor_artifact_non_canonical".to_string()),
                Err(e) => return Err(tarball_error_tag(&e)),
            }
            crate::patch::package::read_archive_bytes_to_map(&bytes)
                .map_err(|e| tarball_error_tag(&e))
        } else if is_tarball {
            read_archive_to_map(&artifact).map_err(|e| tarball_error_tag(&e))
        } else {
            read_wheel_to_map(&artifact)
        }
    })
    .await
    .map_err(|_| "vendor_artifact_unreadable".to_string())??;
    verify_member_map(&map, record)?;
    super::bun_workspace::verify(project_root, entry).await
}

/// Preserve the distinction between a failed stat and a failed read.
/// Check both the opened file's length and the bytes read in case it grows.
fn read_artifact_bytes(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::metadata(path).map_err(|_| "vendor_artifact_missing")?;
    let (file, meta) =
        crate::utils::fs::open_regular_file_sync(path).map_err(|_| "vendor_artifact_unreadable")?;
    if meta.len() > MAX_HEALTH_HASH_BYTES {
        return Err(ARTIFACT_TOO_LARGE.into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_HEALTH_HASH_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "vendor_artifact_unreadable")?;
    if bytes.len() as u64 > MAX_HEALTH_HASH_BYTES {
        return Err(ARTIFACT_TOO_LARGE.into());
    }
    Ok(bytes)
}

/// The files of a patch a dir-shaped artifact is held to: all of `files`,
/// or for a vendored tree of the gem `gem_name` those beside its stub
/// gemspec.
fn held_files<'f>(
    files: &'f HashMap<String, PatchFileInfo>,
    gem_name: Option<&str>,
) -> std::borrow::Cow<'f, HashMap<String, PatchFileInfo>> {
    match gem_name {
        Some(name) => super::gem::files_beside_stub(files, name),
        None => std::borrow::Cow::Borrowed(files),
    }
}

/// Dir-shaped ecosystems (cargo/golang/composer/gem): hash files in place,
/// reusing the hardened per-file verifier (it normalizes manifest keys and
/// fail-closes on path-escaping keys). A cargo copy's `Cargo.toml` carries
/// the `+socket.<uuid>` version tag written after the patch applied
/// (`vendor::cargo_tag`): a patched `Cargo.toml` verifies with the tag
/// dropped, provided the tag is exactly `cargo_uuid` (the entry's own patch)
/// — the same pin [`verify_dir_inventory`] applies. A copy tagged for ANOTHER
/// patch is a different build than the lock's `<version>+socket.<uuid>` names,
/// so it stays a mismatch here instead of verifying clean while VEX discovery
/// refuses it.
async fn verify_dir_members(
    dir: &Path,
    files: &HashMap<String, PatchFileInfo>,
    cargo_uuid: Option<&str>,
) -> Result<(), String> {
    for (file_name, info) in files {
        let result = verify_file_content(dir, file_name, info).await;
        match result.status {
            VerifyStatus::AlreadyPatched => continue,
            VerifyStatus::Ready | VerifyStatus::HashMismatch
                if match cargo_uuid {
                    Some(uuid) => {
                        super::cargo_tag::is_copy_manifest_key(file_name)
                            && untagged_manifest_matches(dir, uuid, &info.after_hash).await
                    }
                    None => false,
                } =>
            {
                continue
            }
            VerifyStatus::Ready | VerifyStatus::HashMismatch | VerifyStatus::UnreadableMode => {
                return Err("vendor_hash_mismatch".to_string())
            }
            VerifyStatus::NotFound => return Err("file_not_found".to_string()),
        }
    }
    Ok(())
}

/// The prebuild trees of a gem vendored as precompiled platform gems
/// (`<artifact>/<platform>/`, see [`super::gem`]'s module docs); `None`
/// for every other dir-shaped artifact, whose files sit in the artifact dir
/// itself. The ledger entry names the trees. An entry synthesized from a
/// lockfile reference names none, so the layout is then read off the
/// artifact: no `<name>.gemspec` at its root (every gem vendored as its own
/// tree has one there) and one in each platform's subdirectory.
async fn gem_platform_trees(
    artifact: &Path,
    entry: &VendorEntry,
) -> Result<Option<Vec<(PathBuf, Option<String>)>>, String> {
    if entry.ecosystem != "gem" {
        return Ok(None);
    }
    let platforms = entry.gem_tree_platforms();
    if !platforms.is_empty() {
        // SECURITY: state.json is committed and tamper-able, and each
        // platform is about to name a directory that gets stat'd and hashed.
        if !platforms
            .iter()
            .all(|platform| super::gem::is_platform_dir_name(platform))
        {
            return Err("vendor_path_unsafe".to_string());
        }
        let trees = platforms
            .iter()
            .map(|p| (artifact.join(p), Some(p.to_string())));
        return Ok(Some(trees.collect()));
    }
    let Some((name, _)) = crate::utils::purl::parse_gem_purl(&entry.base_purl) else {
        return Ok(None);
    };
    let stub = format!("{name}.gemspec");
    let is_file = |path: PathBuf| async move {
        tokio::fs::symlink_metadata(path)
            .await
            .is_ok_and(|m| m.is_file())
    };
    if is_file(artifact.join(&stub)).await {
        return Ok(None);
    }
    let mut trees = Vec::new();
    let Ok(mut entries) = tokio::fs::read_dir(artifact).await else {
        return Ok(None);
    };
    while let Ok(Some(child)) = entries.next_entry().await {
        // `file_type` does not follow links: a linked tree is no tree.
        if child.file_type().await.is_ok_and(|t| t.is_dir())
            && is_file(child.path().join(&stub)).await
        {
            trees.push((child.path(), None));
        }
    }
    trees.sort();
    Ok((!trees.is_empty()).then_some(trees))
}

/// What vouches for the bytes of a prebuild tree beyond the patched files
/// it holds (see [`verify_platform_tree`]).
#[derive(Clone, Copy)]
pub(crate) enum TreeVoucher<'a> {
    /// The tree was just unpacked from a prebuild archive whose bytes
    /// passed the integrity digest the patch service states for that
    /// platform. No unverified archive is ever unpacked.
    VerifiedDownload,
    /// The ledger's file inventory of the vendored copy (keyed
    /// `<platform>/<path>`), taken when the copy was vendored; `None` for
    /// an entry that records none.
    Ledger(Option<&'a BTreeMap<String, String>>),
}

/// The rule one prebuild tree of a gem vendored as precompiled platform
/// gems must meet (`tree` is `<artifact>/<platform>/`, `files` the patch
/// record's). One rule for every place that judges such a tree: the
/// download gate, the in-sync test of a re-run, and `vendor --check` /
/// `vex` / `repair`.
///
/// * A patched file the tree holds hashes to its `afterHash`.
/// * A patched file the tree does NOT hold is no mismatch, even when it
///   holds none of them. A platform gem ships the compiled extension and
///   often not what it was built from: the usual nokogiri patch adds a
///   file under `patches/` or edits `dependencies.yml`, which no
///   precompiled gem ships, so the patch lives entirely in the binaries
///   the patch service rebuilt. What stands for those bytes is `voucher`:
///   the integrity check of the download while the tree is staged, and
///   afterwards the ledger's inventory, which every file of the tree must
///   match (a file it lists that is gone or changed is a mismatch, and so
///   is one it does not list).
/// * With neither — an entry with no inventory — the tree must hold at
///   least one patched file: otherwise nothing vouches for it.
///
/// The error is a stable routing tag (see the module docs).
pub(crate) async fn verify_platform_tree(
    tree: &Path,
    files: &HashMap<String, PatchFileInfo>,
    voucher: TreeVoucher<'_>,
) -> Result<(), String> {
    if !tokio::fs::symlink_metadata(tree)
        .await
        .is_ok_and(|m| m.is_dir())
    {
        return Err("file_not_found".to_string());
    }
    let mut holds_patched_file = false;
    for (file_name, info) in files {
        let normalized = normalize_file_path(file_name);
        // SECURITY: never hash through a record key that escapes the tree.
        if !is_safe_relative_subpath(normalized) {
            return Err("file_not_found".to_string());
        }
        match compute_file_git_sha256(&tree.join(normalized)).await {
            Ok(hash) if hash == info.after_hash => holds_patched_file = true,
            Ok(_) => return Err("vendor_hash_mismatch".to_string()),
            Err(e) if is_missing_path(&e) => {}
            Err(_) => return Err("file_not_found".to_string()),
        }
    }
    match voucher {
        TreeVoucher::VerifiedDownload => Ok(()),
        TreeVoucher::Ledger(Some(inventory)) => verify_tree_inventory(tree, inventory).await,
        TreeVoucher::Ledger(None) if holds_patched_file => Ok(()),
        TreeVoucher::Ledger(None) => Err("file_not_found".to_string()),
    }
}

/// [`verify_dir_inventory`] for one prebuild tree: the files under `tree`
/// are exactly the ones the copy's `inventory` lists below
/// `<platform>/`, with the recorded bytes.
async fn verify_tree_inventory(
    tree: &Path,
    inventory: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mismatch = || "vendor_inventory_mismatch".to_string();
    let platform = tree
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(mismatch)?;
    let prefix = format!("{platform}/");
    let recorded: BTreeMap<&str, &str> = inventory
        .iter()
        .filter_map(|(file, hash)| Some((file.strip_prefix(&prefix)?, hash.as_str())))
        .collect();
    let actual = compute_dir_inventory(tree)
        .await
        .map_err(|_| "vendor_artifact_unreadable".to_string())?;
    if actual.len() != recorded.len() {
        return Err(mismatch());
    }
    for (file, hash) in recorded {
        match actual.get(file) {
            Some(live) if live.eq_ignore_ascii_case(hash) => {}
            _ => return Err(mismatch()),
        }
    }
    Ok(())
}

/// A vlt package-dir entry: npm, flavor `vlt`, not a tarball. The vendored
/// dir layout decides before the suffix does: the path ends in the package
/// name, which may itself end in one (`lodash.zip`).
pub(crate) fn is_vlt_dir_entry(entry: &VendorEntry) -> bool {
    entry.ecosystem == "npm"
        && entry.flavor.as_deref() == Some(super::vlt_lock::FLAVOR)
        && (!artifact_is_file_shaped(&entry.artifact.path)
            || parse_vendor_path(&entry.artifact.path)
                .and_then(|p| super::vlt_lock_text::parse_vendored_dir_leaf(&p.leaf))
                .is_some())
}

/// The largest afterHash blob the vlt manifest exemption reads.
const MAX_MANIFEST_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// A vlt package dir: the §4.2 structure rule, only links and `.bin/`
/// scripts under its `node_modules/`, every record member at its afterHash
/// with the vlt manifest exemption for `package.json` (§4.4), and the
/// inventory of everything but `node_modules/`.
async fn verify_vlt_dir(
    project_root: &Path,
    dir: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> Result<(), String> {
    let Some((name, _)) = parse_vendor_path(&entry.artifact.path)
        .and_then(|p| super::vlt_lock_text::parse_vendored_dir_leaf(&p.leaf))
    else {
        return Err("vendor_path_unsafe".to_string());
    };
    if !super::npm_dir::structure_rule_holds(dir, &name).await
        || !super::npm_dir::node_modules_holds_only_links(dir).await
    {
        return Err("vendor_inventory_mismatch".to_string());
    }
    let inventory = entry.artifact.file_inventory.as_ref();
    for (file_name, info) in &record.files {
        if normalize_file_path(file_name) == "package.json" {
            if let Some(pin) = inventory.and_then(|inv| inv.get("package.json")) {
                if vlt_manifest_matches(project_root, dir, pin, &info.after_hash).await {
                    continue;
                }
                return Err("vendor_hash_mismatch".to_string());
            }
            unpinned_vlt_manifest(project_root, dir, file_name, info).await?;
            continue;
        }
        match verify_file_content(dir, file_name, info).await.status {
            VerifyStatus::AlreadyPatched => {}
            VerifyStatus::Ready | VerifyStatus::HashMismatch | VerifyStatus::UnreadableMode => {
                return Err("vendor_hash_mismatch".to_string())
            }
            VerifyStatus::NotFound => return Err("file_not_found".to_string()),
        }
    }
    if let Some(inventory) = inventory {
        let actual = compute_package_dir_inventory(dir)
            .await
            .map_err(|_| "vendor_artifact_unreadable".to_string())?;
        let same = actual.len() == inventory.len()
            && inventory
                .iter()
                .all(|(rel, sha)| actual.get(rel).is_some_and(|a| a.eq_ignore_ascii_case(sha)));
        if !same {
            return Err("vendor_inventory_mismatch".to_string());
        }
    }
    Ok(())
}

/// Whether `installed`, an installed copy of the vlt package-dir `entry`,
/// carries `record`. vlt links a `file:` dependency straight to the
/// committed directory, so a copy that resolves to it is the artifact
/// itself; any other copy verifies each member, `package.json` under the
/// vlt manifest exemption.
pub(crate) async fn vlt_installed_copy_matches(
    project_root: &Path,
    installed: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> bool {
    let artifact = project_root.join(normalize_file_path(&entry.artifact.path));
    if let (Ok(a), Ok(b)) = (
        tokio::fs::canonicalize(installed).await,
        tokio::fs::canonicalize(&artifact).await,
    ) {
        if a == b {
            return true;
        }
    }
    let pin = entry
        .artifact
        .file_inventory
        .as_ref()
        .and_then(|inv| inv.get("package.json"));
    for (file_name, info) in &record.files {
        if normalize_file_path(file_name) == "package.json" {
            let matches = match pin {
                Some(pin) => {
                    vlt_manifest_matches(project_root, installed, pin, &info.after_hash).await
                }
                None => unpinned_vlt_manifest(project_root, installed, file_name, info)
                    .await
                    .is_ok(),
            };
            if !matches {
                return false;
            }
            continue;
        }
        if verify_file_content(installed, file_name, info).await.status
            != VerifyStatus::AlreadyPatched
        {
            return false;
        }
    }
    true
}

/// The vlt manifest exemption: the committed `package.json`
/// is post-transform, so it verifies iff it hashes to the inventory pin and,
/// when the afterHash blob is in the local blob store, the blob with its
/// devDependencies stripped hashes to that pin too.
async fn vlt_manifest_matches(
    project_root: &Path,
    dir: &Path,
    pin: &str,
    after_hash: &str,
) -> bool {
    let Ok(on_disk) = crate::utils::fs::read_regular_to_bytes(&dir.join("package.json")).await
    else {
        return false;
    };
    if !crate::utils::digest::sha256_hex_of(&on_disk).eq_ignore_ascii_case(pin) {
        return false;
    }
    let Some(blob) = local_after_blob(project_root, after_hash).await else {
        return true;
    };
    stripped_manifest(blob).is_some_and(|stripped| {
        crate::utils::digest::sha256_hex_of(&stripped).eq_ignore_ascii_case(pin)
    })
}

/// The vlt manifest exemption for an entry with no inventory pin (one
/// built from `vlt-lock.json` alone): `package.json` verifies at its
/// afterHash, or as the local afterHash blob with its devDependencies
/// stripped. Without that blob a transformed manifest cannot be judged
/// (`vendor_manifest_unverifiable`).
async fn unpinned_vlt_manifest(
    project_root: &Path,
    dir: &Path,
    file_name: &str,
    info: &PatchFileInfo,
) -> Result<(), String> {
    match verify_file_content(dir, file_name, info).await.status {
        VerifyStatus::AlreadyPatched => return Ok(()),
        VerifyStatus::NotFound => return Err("file_not_found".to_string()),
        VerifyStatus::Ready | VerifyStatus::HashMismatch | VerifyStatus::UnreadableMode => {}
    }
    let Some(blob) = local_after_blob(project_root, &info.after_hash).await else {
        return Err("vendor_manifest_unverifiable".to_string());
    };
    let Ok(on_disk) = crate::utils::fs::read_regular_to_bytes(&dir.join("package.json")).await
    else {
        return Err("vendor_artifact_unreadable".to_string());
    };
    if stripped_manifest(blob).is_some_and(|stripped| stripped == on_disk) {
        Ok(())
    } else {
        Err("vendor_hash_mismatch".to_string())
    }
}

/// The afterHash blob from the local blob store, when present, bounded and
/// intact.
async fn local_after_blob(project_root: &Path, after_hash: &str) -> Option<Vec<u8>> {
    let blob_path = project_root.join(".socket/blobs").join(after_hash);
    let blob = match tokio::fs::metadata(&blob_path).await {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_MANIFEST_BLOB_BYTES => {
            crate::utils::fs::read_regular_to_bytes(&blob_path)
                .await
                .ok()
        }
        _ => None,
    };
    blob.filter(|b| compute_git_sha256_from_bytes(b).eq_ignore_ascii_case(after_hash))
}

/// `blob` with its top-level devDependencies stripped (§4.4); `None` when
/// the transform refuses it.
fn stripped_manifest(blob: Vec<u8>) -> Option<Vec<u8>> {
    let text = String::from_utf8(blob).ok()?;
    match super::npm_dir::strip_dev_dependencies(&text) {
        Ok(Some(stripped)) => Some(stripped.into_bytes()),
        Ok(None) => Some(text.into_bytes()),
        Err(_) => None,
    }
}

/// Does the cargo copy's `Cargo.toml`, Socket tag dropped, hash to
/// `after_hash` — with the tag being exactly `uuid`'s? A manifest tagged for
/// another patch (a hand edit, a merged vendored tree, a half-applied uuid
/// bump) is NOT this entry's copy, so it never matches.
async fn untagged_manifest_matches(dir: &Path, uuid: &str, after_hash: &str) -> bool {
    let Ok(text) = crate::utils::fs::read_regular_to_string(&dir.join("Cargo.toml")).await else {
        return false;
    };
    if super::cargo_tag::manifest_tag_uuid(&text).as_deref() != Some(uuid) {
        return false;
    }
    super::cargo_tag::untagged_manifest_bytes(text.as_bytes())
        .is_some_and(|b| compute_git_sha256_from_bytes(&b).eq_ignore_ascii_case(after_hash))
}

/// An artifact past the limits it is read within (a jar:
/// [`crate::patch::jar_members`]; a tarball, wheel or `.nupkg`:
/// [`crate::patch::archive_limits`]): its own tag, so the omission says the
/// artifact is too large, not that it cannot be read.
pub(crate) const ARTIFACT_TOO_LARGE: &str = "vendor_artifact_too_large";

/// The tag of a tarball the reader refused.
fn tarball_error_tag(e: &crate::patch::package::ArchiveError) -> String {
    if e.is_too_large() {
        ARTIFACT_TOO_LARGE.to_string()
    } else {
        "vendor_artifact_unreadable".to_string()
    }
}

/// The tag of an artifact that could not be read, from its reader's own:
/// too large stays too large, everything else is unreadable.
fn unread_tag(tag: String) -> String {
    if tag == ARTIFACT_TOO_LARGE {
        tag
    } else {
        "vendor_artifact_unreadable".to_string()
    }
}

/// The limits an archive is read within, in words, for a message that
/// states them.
pub fn archive_limits_summary() -> String {
    crate::patch::archive_limits::summary()
}

/// What to say of an archive past the limits when its reader's words are
/// not at hand.
const PAST_THE_LIMITS: &str = "it holds or unpacks to more than an archive of its size may";

/// Which limit the archive `bytes` is past (`name` tells a tarball from a
/// zip), in the words of its reader. For the message of a caller that
/// holds [`ARTIFACT_TOO_LARGE`], the tag the readers' callers pass on.
pub(crate) fn archive_limit_exceeded(bytes: &[u8], name: &str) -> String {
    let limit = if name.ends_with(".tgz") || name.ends_with(".tar.gz") {
        crate::patch::package::limit_exceeded(bytes)
    } else {
        let budget = ArchiveLimits::IN_MEMORY.budget(bytes.len() as u64);
        match read_zip_within(std::io::Cursor::new(bytes), &budget, false) {
            Err(ZipError::TooLarge(why)) => Some(why),
            _ => None,
        }
    };
    limit.unwrap_or_else(|| PAST_THE_LIMITS.to_string())
}

fn jar_error_tag(e: crate::patch::jar_members::JarError) -> String {
    if e.is_too_large() {
        ARTIFACT_TOO_LARGE.to_string()
    } else {
        "vendor_artifact_unreadable".to_string()
    }
}

/// Every record file at its `afterHash` in the committed jar at `jar`:
/// only those members are inflated, each through the hasher.
fn verify_jar_file_members(
    jar: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> Result<(), String> {
    // The shared guarded opener, as for a wheel: a FIFO planted at the
    // artifact path fails the audit instead of wedging it.
    let (file, metadata) = crate::utils::fs::open_regular_file_sync(jar)
        .map_err(|_| "vendor_artifact_unreadable".to_string())?;
    let jar = crate::patch::jar_members::Jar::open(std::io::BufReader::new(file), metadata.len())
        .map_err(jar_error_tag)?;
    verify_jar_members(jar, files).map_err(|(tag, _)| tag)
}

/// [`verify_jar_file_members`] over a jar already in memory. The error is
/// `(routing tag, what a limit or the archive said)`.
pub(crate) fn verify_jar_bytes_members(
    jar: &[u8],
    files: &HashMap<String, PatchFileInfo>,
) -> Result<(), (String, String)> {
    let jar = crate::patch::jar_members::Jar::of_bytes(jar)
        .map_err(|e| (jar_error_tag(e.clone()), e.to_string()))?;
    verify_jar_members(jar, files)
}

fn verify_jar_members<R: Read + std::io::Seek>(
    mut jar: crate::patch::jar_members::Jar<R>,
    files: &HashMap<String, PatchFileInfo>,
) -> Result<(), (String, String)> {
    for (file_name, info) in files {
        // The two spellings `verify_member_map` looks a member up by.
        let key = normalize_file_path(file_name);
        let mut hash = None;
        for name in [key, file_name.as_str()] {
            hash = jar
                .member_git_sha256(name)
                .map_err(|e| (jar_error_tag(e.clone()), e.to_string()))?;
            if hash.is_some() || key == file_name {
                break;
            }
        }
        let Some(hash) = hash else {
            return Err((
                "file_not_found".to_string(),
                format!("it has no member `{key}`"),
            ));
        };
        if !hash.eq_ignore_ascii_case(&info.after_hash) {
            return Err((
                "vendor_hash_mismatch".to_string(),
                format!("its member `{key}` is not the patched file"),
            ));
        }
    }
    Ok(())
}

/// The committed `.whl` / `.nupkg` at `whl`, read as strictly as
/// [`read_zip_bytes_to_map_strict`]: on a case-insensitive filesystem the
/// installer keeps one of two case-twin entries, so a patched member with
/// a twin would verify here and may install unpatched.
fn read_wheel_to_map(whl: &Path) -> Result<HashMap<String, Vec<u8>>, String> {
    // The shared guarded opener: non-blocking open + regular-file check on
    // the handle, so a FIFO planted at the artifact path fails the audit
    // instead of wedging it in `open(2)` waiting for a writer that never
    // comes (mirrors `read_archive_to_map`). The handle is kept — the zip
    // reader streams from it.
    let (file, metadata) = crate::utils::fs::open_regular_file_sync(whl)
        .map_err(|_| "vendor_artifact_unreadable".to_string())?;
    read_zip_to_map(&file, metadata.len(), true)
}

/// The bounded zip decoder over in-memory bytes — the same entry and
/// decompressed-size caps as [`read_wheel_to_map`], without its
/// canonical-shape gate — for callers that hash and decode the SAME
/// buffer (a committed wheel read exactly once). Jars have their own
/// reader ([`crate::patch::jar_members`]), which leaves this one to the
/// fixtures and the tests.
#[cfg(any(test, feature = "test-fixtures"))]
pub(crate) fn read_zip_bytes_to_map(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
    read_zip_to_map(std::io::Cursor::new(bytes), bytes.len() as u64, false)
}

/// [`read_zip_bytes_to_map`] that also refuses a wheel an installer could
/// extract differently from how it decodes: a symlink entry, a name outside
/// [`canonical_member_key`]'s shape (non-ASCII, backslash, `..`, absolute),
/// or two entries that collide exactly or after ASCII case-folding (a
/// case-insensitive filesystem keeps only one of `six.py` / `SIX.py`, and
/// which one is the installer's choice, not ours). Fails with
/// `vendor_artifact_non_canonical`. For re-verifying a COMMITTED wheel
/// before it is reused unchanged.
///
/// [`canonical_member_key`]: crate::patch::package::canonical_member_key
pub(crate) fn read_zip_bytes_to_map_strict(
    bytes: &[u8],
) -> Result<HashMap<String, Vec<u8>>, String> {
    read_zip_to_map(std::io::Cursor::new(bytes), bytes.len() as u64, true)
}

/// Why the zip reader refused an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ZipError {
    Unreadable,
    NonCanonical,
    /// Past a limit of [`crate::patch::archive_limits`]; the text names it.
    TooLarge(String),
}

impl ZipError {
    /// The stable routing tag.
    fn tag(&self) -> &'static str {
        match self {
            ZipError::Unreadable => "vendor_artifact_unreadable",
            ZipError::NonCanonical => "vendor_artifact_non_canonical",
            ZipError::TooLarge(_) => ARTIFACT_TOO_LARGE,
        }
    }
}

/// The shared bounded zip decoder behind [`read_wheel_to_map`] and
/// [`read_zip_bytes_to_map`] (plus the canonical-shape gate when `strict`),
/// for an archive of `archive_len` bytes. The error is the routing tag;
/// [`archive_limit_exceeded`] says which limit a too-large archive is past.
fn read_zip_to_map<R: Read + std::io::Seek + Clone>(
    reader: R,
    archive_len: u64,
    strict: bool,
) -> Result<HashMap<String, Vec<u8>>, String> {
    let budget = ArchiveLimits::IN_MEMORY.budget(archive_len);
    read_zip_within(reader, &budget, strict).map_err(|e| e.tag().to_string())
}

/// [`read_zip_to_map`] within `budget`.
fn read_zip_within<R: Read + std::io::Seek + Clone>(
    reader: R,
    budget: &Budget,
    strict: bool,
) -> Result<HashMap<String, Vec<u8>>, ZipError> {
    let mut zip = crate::utils::zip_entry::package_archive(reader).map_err(|e| match e {
        zip::result::ZipError::Io(err) if err.kind() == std::io::ErrorKind::FileTooLarge => {
            ZipError::TooLarge(err.to_string())
        }
        _ => ZipError::Unreadable,
    })?;
    if strict && zip.has_duplicate_names() {
        return Err(ZipError::NonCanonical);
    }
    let limits = budget.limits();
    if zip.len() > limits.max_entries {
        return Err(ZipError::TooLarge(limits.too_many_entries(Some(zip.len()))));
    }
    // What the directory says the archive unpacks to, for the text of a
    // limit error; an archive written as a stream records no sizes there.
    let declared_total = zip.decompressed_size().and_then(|n| u64::try_from(n).ok());
    let mut out = HashMap::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut declared: u64 = 0;
    let mut actual: u64 = 0;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|_| ZipError::Unreadable)?;
        // Names and modes as `utils::zip_entry` reads them (a wheel member
        // is at the path pip installs it at), not as the zip reader does.
        let name = crate::utils::zip_entry::name(&entry);
        let is_symlink = crate::utils::zip_entry::is_symlink(&entry);
        if strict {
            let non_canonical = || ZipError::NonCanonical;
            if is_symlink || name.starts_with('/') {
                return Err(non_canonical());
            }
            let key =
                crate::patch::package::canonical_member_key(&name).ok_or_else(non_canonical)?;
            // Directories share the key space: a dir `six.py/` next to a
            // file `SIX.py` collides on disk too.
            if !seen.insert(key) {
                return Err(non_canonical());
            }
        }
        if entry.is_dir() || is_symlink {
            continue;
        }
        // SECURITY: bound the cumulative decompressed size — a
        // committed-but-tampered wheel must not balloon an audit's memory.
        // Check declared sizes to reject oversized wheels before reading.
        // The ZIP reader can reject a member that exceeds its own declared
        // size. Independently cap the actual bytes across all members by
        // what this archive may unpack to (`patch::archive_limits`).
        declared = declared.saturating_add(entry.size());
        if declared > budget.bytes() {
            let unpacked = match declared_total {
                Some(total) if total >= declared => Unpacked::Declared(total),
                _ => Unpacked::AtLeast(declared),
            };
            return Err(ZipError::TooLarge(budget.exceeded(unpacked)));
        }
        let mut bytes = Vec::new();
        // +1 so an entry that would exceed the remaining budget reads one
        // byte past it and is rejected, rather than truncating silently.
        entry
            .by_ref()
            .take(budget.bytes() - actual + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ZipError::Unreadable)?;
        actual = actual.saturating_add(bytes.len() as u64);
        if actual > budget.bytes() {
            return Err(ZipError::TooLarge(budget.exceeded(Unpacked::Unknown)));
        }
        out.insert(name, bytes);
    }
    Ok(out)
}

/// Hard cap on whole-artifact bytes hashed by the health check — committed
/// artifacts are small (a package tarball/wheel); a tampered multi-GiB file
/// must not stall `repair`.
pub(crate) const MAX_HEALTH_HASH_BYTES: u64 = crate::patch::archive_limits::MAX_ON_DISK_BYTES;

/// Hard cap on inventoried files: the entries one package may hold, as an
/// archive or unpacked (the wheel of `ansible` 11.1.0 holds 21,105) — a
/// committed artifact dir is one package; a tampered dir must not stall an
/// audit with a million planted files.
const MAX_INVENTORY_ENTRIES: usize = crate::patch::archive_limits::MAX_ENTRIES;

/// Is this artifact path a single committed FILE (tarball/wheel/nupkg/jar/gem)
/// — whose whole-file drift check is the ledger `sha256` — as opposed to a
/// dir-shaped copy whose counterpart is the `fileInventory`? One suffix
/// rule shared by the health check, repair's fingerprint fill, and the
/// inventory-gap warning.
pub fn artifact_is_file_shaped(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    norm.ends_with(".tgz")
        || norm.ends_with(".tar.gz")
        || norm.ends_with(".whl")
        || norm.ends_with(".zip")
        || norm.ends_with(".nupkg")
        || norm.ends_with(".jar")
        || super::gem::bazel::archive_path(&norm)
}

/// Full-file inventory of a dir-shaped artifact: every regular file under
/// `dir`, as `relative forward-slashed path → plain sha256 hex` (sorted —
/// the exact shape [`super::state::VendorArtifact::file_inventory`]
/// records). Fail-closed `Err` on anything that cannot be faithfully
/// inventoried: a non-regular entry (symlink/FIFO — hashing through one
/// could escape the artifact dir or wedge the audit), a non-UTF-8 name, an
/// unreadable file, or a tree past the entry cap.
pub async fn compute_dir_inventory(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    inventory_walk(dir, false, MAX_INVENTORY_ENTRIES).await
}

/// [`compute_dir_inventory`] of a vlt package dir, leaving out its top-level
/// `node_modules/` (vlt's links, never part of the artifact).
pub async fn compute_package_dir_inventory(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    inventory_walk(dir, true, MAX_INVENTORY_ENTRIES).await
}

async fn inventory_walk(
    dir: &Path,
    skip_node_modules: bool,
    max_entries: usize,
) -> Result<BTreeMap<String, String>, String> {
    let root = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0; 64 * 1024];
        let mut out = BTreeMap::new();
        let mut stack: Vec<(PathBuf, String)> = vec![(root, String::new())];
        while let Some((abs, rel)) = stack.pop() {
            let entries = std::fs::read_dir(&abs)
                .map_err(|e| format!("unreadable artifact dir `{rel}`: {e}"))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("unreadable artifact dir `{rel}`: {e}"))?;
                let name = entry
                    .file_name()
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 file name under `{rel}`"))?
                    .to_string();
                if skip_node_modules && rel.is_empty() && name == "node_modules" {
                    continue;
                }
                let child_rel = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                // symlink_metadata: never follow links — a planted symlink
                // must fail the inventory, not hash bytes outside the dir.
                let meta = std::fs::symlink_metadata(entry.path())
                    .map_err(|e| format!("unreadable `{child_rel}`: {e}"))?;
                if meta.is_dir() {
                    stack.push((entry.path(), child_rel));
                    continue;
                }
                if !meta.is_file() {
                    return Err(format!("`{child_rel}` is not a regular file"));
                }
                if meta.len() > MAX_HEALTH_HASH_BYTES {
                    return Err(format!("`{child_rel}` exceeds the inventory size cap"));
                }
                if out.len() >= max_entries {
                    return Err(format!("artifact dir exceeds {max_entries} files"));
                }
                let hash = std::fs::File::open(entry.path())
                    .and_then(|file| read_sha256_hex(file, &mut buf))
                    .map_err(|e| format!("unreadable `{child_rel}`: {e}"))?;
                out.insert(child_rel, hash);
            }
        }
        Ok(out)
    })
    .await
    .map_err(|_| "artifact inventory task failed".to_string())?
}

/// Compare the live tree under `dir` against the recorded inventory:
/// missing, extra and modified files all fail with the
/// `vendor_inventory_mismatch` routing tag; a tree that cannot be walked
/// (planted symlink/FIFO, unreadable file) is `vendor_artifact_unreadable`.
///
/// `cargo_uuid` (a cargo copy's patch uuid): the copy's root `Cargo.toml`
/// may ALSO match with its Socket version tag dropped, provided the tag is
/// exactly `cargo_uuid` — an inventory recorded over a copy vendored
/// before tagged versions keeps verifying once a re-run / repair tags it,
/// while every other byte (including any other tag) stays pinned. So the
/// tag step never re-baselines the inventory over bytes nobody verified.
pub(super) async fn verify_dir_inventory(
    dir: &Path,
    inventory: &BTreeMap<String, String>,
    cargo_uuid: Option<&str>,
) -> Result<(), String> {
    let actual = dir_inventory(dir).await?;
    inventory_matches(dir, &actual, inventory, cargo_uuid).await
}

/// The files under `dir` ([`compute_dir_inventory`]), or the routing tag
/// of a tree that cannot be walked.
async fn dir_inventory(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let actual = compute_dir_inventory(dir).await;
    actual.map_err(|_| "vendor_artifact_unreadable".to_string())
}

/// [`verify_dir_inventory`] for `actual`, the files found under `dir`.
async fn inventory_matches(
    dir: &Path,
    actual: &BTreeMap<String, String>,
    inventory: &BTreeMap<String, String>,
    cargo_uuid: Option<&str>,
) -> Result<(), String> {
    if actual.len() != inventory.len() {
        return Err("vendor_inventory_mismatch".to_string());
    }
    let untagged_manifest = match cargo_uuid {
        Some(uuid) => untagged_manifest_sha256(dir, uuid).await,
        None => None,
    };
    for (rel, recorded) in inventory {
        match actual.get(rel) {
            Some(live) if live.eq_ignore_ascii_case(recorded) => {}
            Some(_)
                if rel == "Cargo.toml"
                    && untagged_manifest
                        .as_deref()
                        .is_some_and(|h| h.eq_ignore_ascii_case(recorded)) => {}
            _ => return Err("vendor_inventory_mismatch".to_string()),
        }
    }
    Ok(())
}

/// Plain sha256 of the cargo copy manifest `<dir>/Cargo.toml` with its
/// Socket tag dropped — `None` unless the manifest is tagged for exactly
/// `uuid`.
async fn untagged_manifest_sha256(dir: &Path, uuid: &str) -> Option<String> {
    let text = crate::utils::fs::read_regular_to_string(&dir.join("Cargo.toml"))
        .await
        .ok()?;
    if super::cargo_tag::manifest_tag_uuid(&text).as_deref() != Some(uuid) {
        return None;
    }
    super::cargo_tag::untagged_manifest_bytes(text.as_bytes())
        .map(|b| crate::utils::digest::sha256_hex_of(&b))
}

/// Classified health of one ledger entry's committed artifact, for
/// `repair`-style callers that need a DECISION (rebuild or not), not just a
/// routing tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactHealth {
    /// Exists and every record file hashes to its afterHash, as
    /// [`verify_vendored_patch_record`] holds the artifact to them (and,
    /// for file-shaped artifacts, the whole file matches the ledger sha256).
    Healthy,
    /// Nothing at the artifact path: rebuildable.
    Missing,
    /// Present but failing verification: rebuildable. `reason` is the
    /// stable routing tag (`vendor_hash_mismatch`, `file_not_found`,
    /// `vendor_artifact_unreadable`, `vendor_artifact_too_large`,
    /// `vendor_sha256_mismatch`,
    /// `vendor_inventory_mismatch`, `vendor_workspace_artifact_missing`,
    /// `vendor_workspace_artifact_corrupt`).
    Corrupt { reason: String },
    /// The ledger/artifact uuid doesn't match the record: a re-vendor is
    /// pending — not repair's job.
    StaleUuid,
    /// The entry can't be judged (poisoned path, empty record): fail
    /// closed, never rebuild from it.
    Unverifiable { reason: String },
    /// An npm entry wired by a flavor this build has no backend for (a
    /// newer socket-patch): its layout is not ours to judge or rebuild.
    UnknownFlavor { flavor: String },
}

impl ArtifactHealth {
    /// Only a Bun member-relative copy of the canonical tarball is off;
    /// `repair` rewrites it from the committed tarball.
    pub fn is_workspace_copy_issue(&self) -> bool {
        matches!(self, ArtifactHealth::Corrupt { reason }
            if reason == "vendor_workspace_artifact_missing"
                || reason == "vendor_workspace_artifact_corrupt")
    }
}

/// Health-check one vendored artifact against its patch record: the
/// per-file afterHash verification of [`verify_vendored_patch_record`]
/// (which for dir-shaped artifacts includes the whole-tree fileInventory
/// cross-check) plus, for file-shaped artifacts
/// (`.tgz`/`.tar.gz`/`.whl`/`.nupkg`/`.jar`, see [`artifact_is_file_shaped`])
/// with a recorded ledger sha256, a whole-file hash cross-check — the
/// rewired lockfile integrity references those exact bytes, so silent
/// drift breaks the package manager even when the patched members still
/// verify.
pub async fn check_vendored_artifact(
    project_root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
) -> ArtifactHealth {
    if entry.ecosystem == "npm" && !super::npm_flavor::npm_flavor_is_known(entry.flavor.as_deref())
    {
        return ArtifactHealth::UnknownFlavor {
            flavor: entry.flavor.clone().unwrap_or_default(),
        };
    }
    match verify_vendored_patch_record(project_root, entry, record).await {
        Err(tag) => {
            // A broken member copy must not hide a simultaneously corrupt
            // canonical artifact: repair can copy mirrors directly only
            // after the canonical fingerprint has been verified.
            if tag.starts_with("vendor_workspace_artifact_") && !entry.artifact.sha256.is_empty() {
                match file_sha256_hex(&project_root.join(&entry.artifact.path)).await {
                    Some(hex) if hex.eq_ignore_ascii_case(&entry.artifact.sha256) => {}
                    _ => {
                        return ArtifactHealth::Corrupt {
                            reason: "vendor_sha256_mismatch".into(),
                        }
                    }
                }
            }
            match tag.as_str() {
                "vendor_artifact_missing" => ArtifactHealth::Missing,
                "vendor_uuid_mismatch" => ArtifactHealth::StaleUuid,
                "vendor_hash_mismatch"
                | "file_not_found"
                | "vendor_artifact_unreadable"
                | ARTIFACT_TOO_LARGE
                | "vendor_artifact_non_canonical"
                | "vendor_inventory_mismatch"
                | "vendor_workspace_artifact_missing"
                | "vendor_workspace_artifact_corrupt" => ArtifactHealth::Corrupt { reason: tag },
                _ => ArtifactHealth::Unverifiable { reason: tag },
            }
        }
        Ok(()) => {
            let norm = entry.artifact.path.replace('\\', "/");
            // `.nupkg` (NuGet) and `.jar` (Maven) are single committed files
            // whose recorded ledger sha256 the rewired lockfile / `.sha1`
            // sidecar references, so they get the same whole-file drift
            // cross-check as tarballs/wheels. (Dir-shaped artifacts got the
            // fileInventory whole-tree cross-check inside the verification
            // above.)
            if !artifact_is_file_shaped(&norm) || entry.artifact.sha256.is_empty() {
                return ArtifactHealth::Healthy;
            }
            // The path already passed checked_artifact_path inside the
            // verification above.
            match file_sha256_hex(&project_root.join(&norm)).await {
                Some(hex) if hex.eq_ignore_ascii_case(&entry.artifact.sha256) => {
                    ArtifactHealth::Healthy
                }
                Some(_) => ArtifactHealth::Corrupt {
                    reason: "vendor_sha256_mismatch".to_string(),
                },
                None => ArtifactHealth::Corrupt {
                    reason: "vendor_artifact_unreadable".to_string(),
                },
            }
        }
    }
}

/// Say in words why [`check_vendored_artifact`] failed: the cause, the
/// committed path that is off and the step that fixes it, with the stable
/// routing tag kept in parentheses for log searches. `None` for a healthy
/// artifact. The remedy follows what `repair` does for each state: it
/// restores a missing or corrupt artifact, skips a pending re-vendor, and
/// refuses an entry it cannot verify.
pub async fn describe_artifact_failure(
    project_root: &Path,
    entry: &VendorEntry,
    health: &ArtifactHealth,
) -> Option<String> {
    let path = &entry.artifact.path;
    // `repair` restores a damaged artifact from a verified download (or,
    // for a Bun member copy, from the verified canonical tarball); with
    // nothing in the ledger to verify against, it refuses.
    let repair = match super::redownload::ledger_blocks_restore(entry) {
        Some(detail) => format!("`socket-patch repair` cannot restore it: {detail}"),
        None => "run `socket-patch repair` to restore it, then commit it".to_string(),
    };
    Some(match health {
        ArtifactHealth::Healthy => return None,
        // A JVM tree also counts as missing when only its marker is gone.
        ArtifactHealth::Missing if super::jvm::apply::is_jvm_entry(entry) => format!(
            "committed artifact {path} or its tree marker is missing (vendor_artifact_missing); \
             {repair}"
        ),
        ArtifactHealth::Missing => {
            format!("committed artifact {path} is missing (vendor_artifact_missing); {repair}")
        }
        ArtifactHealth::Corrupt { reason } if health.is_workspace_copy_issue() => {
            let mirror = super::bun_workspace::failing_mirror(project_root, entry)
                .await
                .unwrap_or_else(|| format!("of {path}"));
            let cause = if reason == "vendor_workspace_artifact_missing" {
                "is missing"
            } else {
                "has different bytes"
            };
            // The canonical tarball was checked against the ledger only
            // when the ledger records its sha256.
            let canonical = if entry.artifact.sha256.is_empty() {
                String::new()
            } else {
                format!("; the committed artifact {path} it mirrors is intact")
            };
            format!("Bun workspace copy {mirror} {cause} ({reason}){canonical}; {repair}")
        }
        ArtifactHealth::Corrupt { reason }
            if reason == ARTIFACT_TOO_LARGE && !path.ends_with(".jar") =>
        {
            // Which limit: its size on disk, or the one its reader met.
            let (artifact, name) = (project_root.join(path), path.clone());
            let limit = tokio::task::spawn_blocking(move || {
                let (file, metadata) = crate::utils::fs::open_regular_file_sync(&artifact).ok()?;
                if metadata.len() > MAX_HEALTH_HASH_BYTES {
                    return Some(crate::patch::archive_limits::larger_on_disk(
                        metadata.len(),
                        MAX_HEALTH_HASH_BYTES,
                    ));
                }
                let mut bytes = Vec::new();
                file.take(MAX_HEALTH_HASH_BYTES)
                    .read_to_end(&mut bytes)
                    .ok()?;
                Some(archive_limit_exceeded(&bytes, &name))
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| PAST_THE_LIMITS.to_string());
            format!(
                "committed artifact {path} is past the limits archives are read within: {limit} \
                 ({reason}), so its contents were not checked; {repair}"
            )
        }
        ArtifactHealth::Corrupt { reason } if reason == ARTIFACT_TOO_LARGE => {
            // Which limit: the archive's own (entries, central directory),
            // else a patched member's inflated size.
            let jar = project_root.join(path);
            let limit = tokio::task::spawn_blocking(move || {
                let (file, metadata) = crate::utils::fs::open_regular_file_sync(&jar).ok()?;
                let reader = std::io::BufReader::new(file);
                match crate::patch::jar_members::Jar::open(reader, metadata.len()) {
                    Err(e) if e.is_too_large() => Some(e.to_string()),
                    _ => None,
                }
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| {
                "a patched member inflates past what a jar of its size may".to_string()
            });
            format!(
                "committed artifact {path} is past the limits jars are read within: {limit} \
                 ({reason}); {repair}"
            )
        }
        ArtifactHealth::Corrupt { reason } => {
            let cause = match reason.as_str() {
                "vendor_sha256_mismatch" => "does not match the sha256 in the vendor ledger",
                "vendor_hash_mismatch" => "has a patched file that does not match the patch",
                "file_not_found" => "is missing a patched file",
                "vendor_artifact_unreadable" => "cannot be read",
                "vendor_artifact_non_canonical" => {
                    "holds a second entry the package manager would extract over a patched \
                     file (another top-level directory, a second spelling of the name, or a \
                     link)"
                }
                "vendor_inventory_mismatch" => "has files that differ from its recorded inventory",
                _ => "failed verification",
            };
            format!("committed artifact {path} {cause} ({reason}); {repair}")
        }
        ArtifactHealth::StaleUuid => format!(
            "the vendor ledger and the patch manifest name different patches for {path} \
             (vendor_uuid_mismatch); a re-vendor is pending: run `socket-patch vendor`"
        ),
        ArtifactHealth::Unverifiable { reason }
            if reason == "vendor_workspace_artifact_invalid" =>
        {
            let detail = super::bun_workspace::mirror_list_error(project_root, entry)
                .unwrap_or_else(|| "the workspace copies could not be listed".into());
            format!(
                "the Bun workspace copies of {path} cannot be checked: {detail} ({reason}); \
                 `socket-patch repair` will not rebuild them until that is fixed"
            )
        }
        ArtifactHealth::Unverifiable { reason } => format!(
            "committed artifact {path} cannot be verified ({reason}), so `socket-patch repair` \
             will not rebuild it; restore .socket/vendor/state.json and .socket/manifest.json \
             from version control, or re-run `socket-patch vendor`"
        ),
        ArtifactHealth::UnknownFlavor { flavor } => format!(
            "{path} was vendored for the npm flavor `{flavor}`, which this socket-patch release \
             does not understand; upgrade socket-patch"
        ),
    })
}

/// Stream the digest with a reusable buffer, retrying interrupted reads
/// as `io::copy` did when the hasher implemented `Write`.
fn read_sha256_hex(mut reader: impl Read, buf: &mut [u8]) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};

    if buf.is_empty() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut hasher = Sha256::new();
    loop {
        match reader.read(buf) {
            Ok(0) => return Ok(hex::encode(hasher.finalize())),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Plain sha256 hex of a regular file, size-capped; `None` on any read
/// failure or cap breach. Public for repair's ledger re-synthesis (the
/// rebuilt artifact's recorded sha). Opens once through the shared guarded
/// opener (`O_NONBLOCK` + fstat on the handle), so the size gate and the
/// bytes hashed come from the same inode and a FIFO swapped in at the path
/// can never wedge the health check in `open(2)`.
pub async fn file_sha256_hex(path: &Path) -> Option<String> {
    // Open, read and hash in one blocking hop, off the async runtime.
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let (file, meta) = crate::utils::fs::open_regular_file_sync(&path).ok()?;
        if meta.len() > MAX_HEALTH_HASH_BYTES {
            return None;
        }
        read_sha256_hex(file, &mut vec![0; 64 * 1024]).ok()
    })
    .await
    .ok()
    .flatten()
}

pub(crate) fn verify_member_map(
    members: &HashMap<String, Vec<u8>>,
    record: &PatchRecord,
) -> Result<(), String> {
    for (file_name, info) in &record.files {
        let key = normalize_file_path(file_name);
        let bytes = members
            .get(key)
            .or_else(|| members.get(file_name.as_str()))
            .ok_or_else(|| "file_not_found".to_string())?;
        let hash = compute_git_sha256_from_bytes(bytes);
        if !hash.eq_ignore_ascii_case(&info.after_hash) {
            return Err("vendor_hash_mismatch".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::schema::PatchFileInfo;
    use crate::vendor::state::VendorArtifact;
    use flate2::write::GzEncoder;
    use std::io::Write;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const PATCHED: &[u8] = b"patched bytes\n";

    #[test]
    fn streaming_sha256_retries_interrupts_and_propagates_read_errors() {
        use std::io::ErrorKind;

        struct FailsOnce(Option<ErrorKind>);
        impl Read for FailsOnce {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                self.0.take().map_or(Ok(0), |kind| Err(kind.into()))
            }
        }

        let reader = |kind| (&b"ab"[..]).chain(FailsOnce(Some(kind))).chain(&b"c"[..]);
        let mut buf = [0; 2];
        assert_eq!(
            read_sha256_hex(reader(ErrorKind::Interrupted), &mut buf).unwrap(),
            crate::utils::digest::sha256_hex_of(b"abc")
        );
        assert_eq!(
            read_sha256_hex(reader(ErrorKind::InvalidData), &mut buf)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    fn record(uuid: &str, file_key: &str) -> PatchRecord {
        let mut files = HashMap::new();
        files.insert(
            file_key.to_string(),
            PatchFileInfo {
                before_hash: "b".into(),
                after_hash: compute_git_sha256_from_bytes(PATCHED),
                mode: None,
            },
        );
        PatchRecord {
            uuid: uuid.to_string(),
            exported_at: "t".into(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        }
    }

    fn entry(eco: &str, uuid: &str, rel_path: &str) -> VendorEntry {
        VendorEntry::new(
            eco.into(),
            "pkg:npm/x@1.0.0".into(),
            uuid.into(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: rel_path.into(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            Vec::new(),
        )
    }

    #[tokio::test]
    async fn archive_checks_distinguish_missing_from_unreadable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let record = record(UUID, "index.js");
        for (eco, name) in [
            ("npm", "x-1.0.0.tgz"),
            ("npm", "x-1.0.0.tar.gz"),
            ("pypi", "x-1.0.0-py3-none-any.whl"),
        ] {
            let path = format!(".socket/vendor/{eco}/{UUID}/{name}");
            let entry = entry(eco, UUID, &path);
            assert_eq!(
                verify_vendored_patch_record(root, &entry, &record).await,
                Err("vendor_artifact_missing".into())
            );
            std::fs::create_dir_all(root.join(path)).unwrap();
            assert_eq!(
                verify_vendored_patch_record(root, &entry, &record).await,
                Err("vendor_artifact_unreadable".into())
            );
        }
    }

    fn write_tgz(dest: &Path, member: &str, bytes: &[u8]) {
        let mut builder = tar::Builder::new(GzEncoder::new(
            std::fs::File::create(dest).unwrap(),
            flate2::Compression::new(6),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, member, bytes).unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }

    fn write_whl(dest: &Path, member: &str, bytes: &[u8]) {
        let file = std::fs::File::create(dest).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file::<_, ()>(member, Default::default()).unwrap();
        zip.write_all(bytes).unwrap();
        zip.finish().unwrap();
    }

    /// The in-memory zip reader decodes exactly what the path reader does.
    #[test]
    fn zip_bytes_reader_matches_path_reader() {
        let dir = tempfile::tempdir().unwrap();
        let whl = dir.path().join("x-1.0-py3-none-any.whl");
        write_whl(&whl, "x/__init__.py", PATCHED);
        let bytes = std::fs::read(&whl).unwrap();
        let from_bytes = read_zip_bytes_to_map(&bytes).unwrap();
        assert_eq!(from_bytes, read_wheel_to_map(&whl).unwrap());
        assert_eq!(
            from_bytes.get("x/__init__.py").map(Vec::as_slice),
            Some(PATCHED)
        );
        assert_eq!(
            read_zip_bytes_to_map(b"not a zip").unwrap_err(),
            "vendor_artifact_unreadable"
        );
    }

    #[test]
    fn package_readers_agree_on_unicode_path_fields() {
        use crate::utils::zip_entry::testing::with_unicode_path;

        let dir = tempfile::tempdir().unwrap();
        let whl = dir.path().join("test.whl");
        for (path, stale, readable) in [
            (b"alias.txt".as_slice(), false, false),
            (b"before.txt", true, true),
            (b"note.txt", false, true),
            (b"\xff.txt", false, true),
        ] {
            let bytes = with_unicode_path(path, stale);
            std::fs::write(&whl, &bytes).unwrap();
            for result in [
                read_wheel_to_map(&whl),
                read_zip_bytes_to_map(&bytes),
                read_zip_bytes_to_map_strict(&bytes),
            ] {
                assert_eq!(result.is_ok(), readable);
                if let Ok(files) = result {
                    assert_eq!(files["note.txt"], b"notes");
                }
            }
        }
    }

    #[test]
    fn a_strict_inventory_refuses_duplicate_header_names() {
        use crate::patch::jar_members::testing::{jar, rename_raw};

        let bytes = jar(&[("one.txt", b"a"), ("two.txt", b"b")]);
        let bytes = rename_raw(bytes, "two.txt", b"one.txt");
        assert_eq!(
            read_zip_bytes_to_map_strict(&bytes).unwrap_err(),
            "vendor_artifact_non_canonical"
        );
    }

    /// A wheel member is named as pip names it: UTF-8 with the UTF-8 flag,
    /// CP437 without. The zip reader itself reads an unflagged name that is
    /// valid UTF-8 as UTF-8, a path pip does not install the member at, so
    /// a record key spelled that way does not find it.
    #[test]
    fn a_wheel_member_is_named_as_pip_names_it() {
        use crate::patch::jar_members::testing::{rename_raw, without_utf8_flag};
        // `pkg/ünï.py`, and the same bytes read as CP437.
        const NAME: &str = "pkg/\u{fc}n\u{ef}.py";
        const AS_CP437: &str = "pkg/\u{251c}\u{255d}n\u{251c}\u{bb}.py";
        let rec = record(UUID, NAME);
        let names = |zip: &[u8]| -> Vec<String> {
            read_zip_bytes_to_map(zip).unwrap().into_keys().collect()
        };

        let flagged = zip_of(&[(NAME, PATCHED)]);
        assert_eq!(names(&flagged), [NAME]);
        assert_eq!(
            verify_member_map(&read_zip_bytes_to_map(&flagged).unwrap(), &rec),
            Ok(())
        );

        let unflagged = without_utf8_flag(flagged);
        assert_eq!(names(&unflagged), [AS_CP437]);
        assert_eq!(
            verify_member_map(&read_zip_bytes_to_map(&unflagged).unwrap(), &rec),
            Err("file_not_found".to_string())
        );

        // The CP437 spelling of the name, unflagged, is the member pip
        // installs at `NAME`.
        let cp437 = rename_raw(
            zip_of(&[("pkg/LnL.py", PATCHED)]),
            "pkg/LnL.py",
            b"pkg/\x81n\x8b.py",
        );
        assert_eq!(names(&cp437), [NAME]);
        assert_eq!(
            verify_member_map(&read_zip_bytes_to_map(&cp437).unwrap(), &rec),
            Ok(())
        );

        // The strict reader takes no non-ASCII name, however it is spelled.
        for zip in [&unflagged, &cp437] {
            assert_eq!(
                read_zip_bytes_to_map_strict(zip).unwrap_err(),
                "vendor_artifact_non_canonical"
            );
        }
    }

    /// A symlink entry is one whatever host the archive says wrote it: the
    /// plain reader passes it over and the strict one refuses the archive.
    /// The zip reader does not see the link in an archive written on DOS.
    #[test]
    fn a_symlink_entry_written_on_dos_is_still_a_symlink() {
        use crate::utils::zip_entry::testing::written_on_dos;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("x/__init__.py", opts).unwrap();
        zip.write_all(PATCHED).unwrap();
        zip.add_symlink("x/link.py", "__init__.py", opts).unwrap();
        let unix = zip.finish().unwrap().into_inner();
        for whl in [written_on_dos(unix.clone()), unix] {
            let members: Vec<String> = read_zip_bytes_to_map(&whl).unwrap().into_keys().collect();
            assert_eq!(members, ["x/__init__.py"]);
            assert_eq!(
                read_zip_bytes_to_map_strict(&whl).unwrap_err(),
                "vendor_artifact_non_canonical"
            );
        }
    }

    #[tokio::test]
    async fn binary_workspace_health_attests_every_installable_tarball() {
        use base64::Engine as _;
        use sha2::Digest;
        let root = tempfile::tempdir().unwrap();
        // left-pad is the package the fixture's `packages/helper` member
        // depends on, so the one Bun may read from the member's own copy.
        let rel = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        std::fs::create_dir_all(root.path().join(&rel).parent().unwrap()).unwrap();
        write_tgz(&root.path().join(&rel), "package/index.js", PATCHED);
        let bytes = std::fs::read(root.path().join(&rel)).unwrap();
        let mut entry = entry("npm", UUID, &rel);
        entry.base_purl = "pkg:npm/left-pad@1.3.0".into();
        entry.flavor = Some("bun".into());
        entry.artifact.sha256 = hex::encode(sha2::Sha256::digest(&bytes));
        let record = record(UUID, "index.js");
        let mut lock = super::super::bun_lockb::BunLockb::parse(include_bytes!(
            "../../tests/fixtures/bun-lockb/1.1.45-extensions/bun.lockb"
        ))
        .unwrap();
        let id = lock
            .packages()
            .unwrap()
            .into_iter()
            .find(|p| p.name == "left-pad")
            .unwrap()
            .id;
        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&bytes))
        );
        lock.set_package(id, &rel, &sri).unwrap();
        std::fs::write(root.path().join("bun.lockb"), lock.bytes()).unwrap();
        let health = check_vendored_artifact(root.path(), &entry, &record).await;
        assert_eq!(
            health,
            ArtifactHealth::Corrupt {
                reason: "vendor_workspace_artifact_missing".into()
            }
        );
        // #1467: the failure names the member copy, says the canonical
        // artifact is fine and gives the remedy, never Rust Debug syntax.
        let mirror = super::super::bun_workspace::failing_mirror(root.path(), &entry)
            .await
            .unwrap();
        assert!(mirror.ends_with(&rel) && mirror != rel, "{mirror}");
        assert_eq!(
            describe_artifact_failure(root.path(), &entry, &health)
                .await
                .unwrap(),
            format!(
                "Bun workspace copy {mirror} is missing (vendor_workspace_artifact_missing); \
                 the committed artifact {rel} it mirrors is intact; run `socket-patch repair` \
                 to restore it, then commit it"
            )
        );
        entry.wiring = super::super::bun_workspace::repair(root.path(), &entry, false)
            .await
            .unwrap()
            .0;
        assert_eq!(
            check_vendored_artifact(root.path(), &entry, &record).await,
            ArtifactHealth::Healthy
        );
        std::fs::write(root.path().join(&entry.wiring[0].file), b"corrupt mirror").unwrap();
        assert_eq!(
            verify_vendored_patch_record(root.path(), &entry, &record)
                .await
                .unwrap_err(),
            "vendor_workspace_artifact_corrupt"
        );
        let health = check_vendored_artifact(root.path(), &entry, &record).await;
        assert_eq!(
            describe_artifact_failure(root.path(), &entry, &health)
                .await
                .unwrap(),
            format!(
                "Bun workspace copy {} has different bytes (vendor_workspace_artifact_corrupt); \
                 the committed artifact {rel} it mirrors is intact; run `socket-patch repair` \
                 to restore it, then commit it",
                entry.wiring[0].file
            )
        );
        // The archive's patched member remains readable, but the canonical
        // fingerprint must take precedence over the damaged member copy.
        let mut changed = bytes;
        changed.extend_from_slice(b"trailing drift");
        std::fs::write(root.path().join(&rel), changed).unwrap();
        assert_eq!(
            check_vendored_artifact(root.path(), &entry, &record).await,
            ArtifactHealth::Corrupt {
                reason: "vendor_sha256_mismatch".into()
            }
        );
        let health = check_vendored_artifact(root.path(), &entry, &record).await;
        assert_eq!(
            describe_artifact_failure(root.path(), &entry, &health)
                .await
                .unwrap(),
            format!(
                "committed artifact {rel} does not match the sha256 in the vendor ledger \
                 (vendor_sha256_mismatch); run `socket-patch repair` to restore it, then \
                 commit it"
            )
        );
    }

    /// #1467: every failed health state reads as a cause, the committed
    /// path and the step `repair` points at for it, never as Rust Debug.
    #[tokio::test]
    async fn describe_artifact_failure_names_path_and_remedy() {
        let root = tempfile::tempdir().unwrap();
        let rel = format!(".socket/vendor/npm/{UUID}/minimist-1.2.2.tgz");
        let mut entry = entry("npm", UUID, &rel);
        entry.artifact.sha256 = "ab".repeat(32);
        let describe = |health: ArtifactHealth| {
            let (root, entry) = (root.path().to_path_buf(), entry.clone());
            async move { describe_artifact_failure(&root, &entry, &health).await }
        };
        assert_eq!(describe(ArtifactHealth::Healthy).await, None);
        let cases = [
            (
                ArtifactHealth::Missing,
                format!(
                    "committed artifact {rel} is missing (vendor_artifact_missing); run \
                     `socket-patch repair` to restore it, then commit it"
                ),
            ),
            (
                ArtifactHealth::Corrupt {
                    reason: "vendor_hash_mismatch".into(),
                },
                format!(
                    "committed artifact {rel} has a patched file that does not match the patch \
                     (vendor_hash_mismatch); run `socket-patch repair` to restore it, then \
                     commit it"
                ),
            ),
            (
                ArtifactHealth::StaleUuid,
                format!(
                    "the vendor ledger and the patch manifest name different patches for {rel} \
                     (vendor_uuid_mismatch); a re-vendor is pending: run `socket-patch vendor`"
                ),
            ),
            (
                ArtifactHealth::Unverifiable {
                    reason: "vendor_artifact_path_invalid".into(),
                },
                format!(
                    "committed artifact {rel} cannot be verified (vendor_artifact_path_invalid), \
                     so `socket-patch repair` will not rebuild it; restore \
                     .socket/vendor/state.json and .socket/manifest.json from version control, \
                     or re-run `socket-patch vendor`"
                ),
            ),
            (
                ArtifactHealth::UnknownFlavor {
                    flavor: "future".into(),
                },
                format!(
                    "{rel} was vendored for the npm flavor `future`, which this socket-patch \
                     release does not understand; upgrade socket-patch"
                ),
            ),
        ];
        for (health, want) in cases {
            assert_eq!(describe(health).await.unwrap(), want);
        }

        // With no recorded sha256, repair has nothing to verify a download
        // (or the canonical tarball) against and refuses, so the text says
        // so instead of sending the user to it. Without a bun.lockb there is
        // no member copy to name, and the canonical is not claimed intact.
        entry.artifact.sha256.clear();
        let no_sha = describe_artifact_failure(
            root.path(),
            &entry,
            &ArtifactHealth::Corrupt {
                reason: "vendor_workspace_artifact_missing".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            no_sha,
            format!(
                "Bun workspace copy of {rel} is missing (vendor_workspace_artifact_missing); \
                 `socket-patch repair` cannot restore it: {}",
                super::super::redownload::ledger_blocks_restore(&entry).unwrap()
            )
        );
        assert!(no_sha.contains("no archive SHA-256"), "{no_sha}");
        // A dir-shaped artifact with no file inventory: the same refusal.
        let dir = entry_dir_no_inventory();
        let text = describe_artifact_failure(root.path(), &dir, &ArtifactHealth::Missing)
            .await
            .unwrap();
        assert!(
            text.contains("`socket-patch repair` cannot restore it: the ledger has no complete file inventory"),
            "{text}"
        );

        // An unreadable bun.lockb: the workspace copies can't be listed, and
        // the text carries the real cause rather than a guess.
        entry.flavor = Some("bun".into());
        std::fs::write(root.path().join("bun.lockb"), b"not a lockb").unwrap();
        let detail = super::super::bun_workspace::mirror_list_error(root.path(), &entry).unwrap();
        let text = describe_artifact_failure(
            root.path(),
            &entry,
            &ArtifactHealth::Unverifiable {
                reason: "vendor_workspace_artifact_invalid".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            text,
            format!(
                "the Bun workspace copies of {rel} cannot be checked: {detail} \
                 (vendor_workspace_artifact_invalid); `socket-patch repair` will not rebuild \
                 them until that is fixed"
            )
        );
        assert!(!text.contains("Corrupt {"), "{text}");
    }

    fn entry_dir_no_inventory() -> VendorEntry {
        entry(
            "cargo",
            UUID,
            &format!(".socket/vendor/cargo/{UUID}/cfg-if-1.0.4"),
        )
    }

    /// A cargo copy's inventory taken before tagged versions keeps
    /// verifying once its `Cargo.toml` carries THIS entry's tag (the check
    /// drops exactly that tag); a tag for another uuid, a drifted byte in
    /// the manifest beside the tag, or the same tag on a non-cargo entry all
    /// fail.
    #[tokio::test]
    async fn cargo_inventory_accepts_only_this_uuids_manifest_tag() {
        const OTHER: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/cargo/{UUID}/cfg-if-1.0.4");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("src")).await.unwrap();
        tokio::fs::write(dir.join("src/lib.rs"), PATCHED)
            .await
            .unwrap();
        let untagged = "[package]\nname = \"cfg-if\"\nversion = \"1.0.4\"\n";
        tokio::fs::write(dir.join("Cargo.toml"), untagged)
            .await
            .unwrap();

        let rec = record(UUID, "package/src/lib.rs");
        let mut ent = entry("cargo", UUID, &rel);
        ent.base_purl = "pkg:cargo/cfg-if@1.0.4".into();
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());

        let tagged = |uuid: &str| untagged.replace("1.0.4", &format!("1.0.4+socket.{uuid}"));
        tokio::fs::write(dir.join("Cargo.toml"), tagged(UUID))
            .await
            .unwrap();
        assert!(
            verify_vendored_patch_record(root, &ent, &rec).await.is_ok(),
            "this uuid's tag verifies"
        );

        for (why, text) in [
            ("another uuid's tag", tagged(OTHER)),
            (
                "drift beside the tag",
                tagged(UUID) + "build = \"build.rs\"\n",
            ),
        ] {
            tokio::fs::write(dir.join("Cargo.toml"), text)
                .await
                .unwrap();
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec)
                    .await
                    .unwrap_err(),
                "vendor_inventory_mismatch",
                "{why}"
            );
        }

        tokio::fs::write(dir.join("Cargo.toml"), tagged(UUID))
            .await
            .unwrap();
        let rec_gem = record(UUID, "src/lib.rs");
        let mut gem = entry("gem", UUID, &rel);
        gem.artifact.file_inventory = ent.artifact.file_inventory.clone();
        assert_eq!(
            verify_vendored_patch_record(root, &gem, &rec_gem)
                .await
                .unwrap_err(),
            "vendor_inventory_mismatch",
            "the tag allowance is cargo's alone"
        );
    }

    /// In a Bazel workspace with a hub of the project's crates and a
    /// `.bazelignore` line over the copies, the `BUILD.bazel` that
    /// cargo-bazel wrote into the directory of a vendored crate is no extra
    /// file of the copy (first row). Every other row differs from it in one
    /// thing, and is the changed copy it was before. So is the first with
    /// one more change or without the line, and a build file the crate
    /// ships is a recorded file.
    #[tokio::test]
    async fn cargo_inventory_leaves_out_only_the_build_file_cargo_bazel_wrote() {
        use crate::bazel::cargo_bazel::tests::HUB;
        // How the file a build on rules_rust 0.75.0 wrote begins.
        const WRITTEN: &str =
            "###############################################################################\n\
             # @generated\n\
             # DO NOT MODIFY: This file is auto-generated by a crate_universe tool. To \n\
             # regenerate this file, run the following:\n";
        const OWN: &str = "exports_files([\"Cargo.toml\"])\n";
        const BUILD: &str = "BUILD.bazel";
        const BAZEL: &str = "MODULE.bazel";
        const REL: &str = ".socket/vendor/cargo/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/cfg-if-1.0.4";
        const IGNORE: &str = ".bazelignore";
        // A checkout with the file `marks` at its root, which holds
        // `module`, the crate in it, and the line that keeps Bazel out of
        // the copies.
        let checkout = |marks: &str, module: &str| {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join(REL);
            std::fs::create_dir_all(dir.join("src")).unwrap();
            std::fs::create_dir(tmp.path().join(".git")).unwrap();
            std::fs::write(tmp.path().join(marks), module).unwrap();
            std::fs::write(tmp.path().join(IGNORE), ".socket/vendor/cargo\n").unwrap();
            let manifest = "[package]\nname = \"cfg-if\"\nversion = \"1.0.4\"\n";
            std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
            std::fs::write(dir.join("README.md"), "read me\n").unwrap();
            std::fs::write(dir.join("src/lib.rs"), PATCHED).unwrap();
            (tmp, dir)
        };
        let changed = Err("vendor_inventory_mismatch".to_string());

        for (why, marks, module, ecosystem, file, text) in [
            ("cargo-bazel's file", BAZEL, HUB, "cargo", BUILD, WRITTEN),
            (
                "no Bazel workspace",
                "Cargo.lock",
                HUB,
                "cargo",
                BUILD,
                WRITTEN,
            ),
            ("no crate hub", BAZEL, "", "cargo", BUILD, WRITTEN),
            ("another ecosystem", BAZEL, HUB, "gem", BUILD, WRITTEN),
            ("no banner", BAZEL, HUB, "cargo", BUILD, OWN),
            ("Bazel's other name", BAZEL, HUB, "cargo", "BUILD", WRITTEN),
            (
                "a directory",
                BAZEL,
                HUB,
                "cargo",
                "src/BUILD.bazel",
                WRITTEN,
            ),
        ] {
            let (tmp, dir) = checkout(marks, module);
            let key = ["src/lib.rs", "package/src/lib.rs"][usize::from(ecosystem == "cargo")];
            let rec = record(UUID, key);
            let mut ent = entry(ecosystem, UUID, REL);
            let inventory = compute_dir_inventory(&dir).await.unwrap();
            ent.artifact.file_inventory = Some(inventory.clone());
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, Ok(()), "{why}: as the scan left it");
            std::fs::write(dir.join(file), text).unwrap();
            let verdict = match why {
                "cargo-bazel's file" => Ok(()),
                _ => changed.clone(),
            };
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, verdict, "{why}");
            // A download staged for a copy is held to the recorded files
            // alone: its check knows no such file.
            let staged = verify_dir_inventory(&dir, &inventory, Some(UUID)).await;
            assert_eq!(staged, changed, "{why}");
        }

        let (tmp, dir) = checkout(BAZEL, HUB);
        let rec = record(UUID, "package/src/lib.rs");
        let mut ent = entry("cargo", UUID, REL);
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        std::fs::write(dir.join(BUILD), WRITTEN).unwrap();
        // Bazel must not read the file. Without a line that covers the
        // copy, or under one the user commented out, it is a package of
        // the workspace, whoever wrote it, and a change of the copy.
        for (lines, verdict) in [
            ("", changed.clone()),
            ("# .socket/vendor/cargo\n", changed.clone()),
            (".socket/vendor/golang\n", changed.clone()),
            (".socket\n", Ok(())),
        ] {
            std::fs::write(tmp.path().join(IGNORE), lines).unwrap();
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, verdict, "{lines:?}");
        }
        std::fs::remove_file(tmp.path().join(IGNORE)).unwrap();
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(got, changed, "no .bazelignore");
        std::fs::write(tmp.path().join(IGNORE), ".socket/vendor/cargo\n").unwrap();
        for (file, text, back) in [
            ("src/x.rs", "", None),
            ("src/BUILD.bazel", WRITTEN, None),
            ("README.md", "", Some("read me\n")),
        ] {
            std::fs::write(dir.join(file), text).unwrap();
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, changed, "{file} beside cargo-bazel's file");
            match back {
                Some(text) => std::fs::write(dir.join(file), text).unwrap(),
                None => std::fs::remove_file(dir.join(file)).unwrap(),
            }
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, Ok(()), "{file} as recorded again");
        }
        // A link of that name is no file of a copy, wherever it leads.
        #[cfg(unix)]
        {
            std::fs::rename(dir.join(BUILD), tmp.path().join(BUILD)).unwrap();
            std::os::unix::fs::symlink(tmp.path().join(BUILD), dir.join(BUILD)).unwrap();
            let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
            assert_eq!(got, Err("vendor_artifact_unreadable".to_string()));
            std::fs::remove_file(dir.join(BUILD)).unwrap();
        }
        // A build file the crate ships is a recorded file: cargo-bazel's
        // over it is a changed one.
        std::fs::write(dir.join(BUILD), OWN).unwrap();
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(got, Ok(()), "the crate's own build file");
        std::fs::write(dir.join(BUILD), WRITTEN).unwrap();
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(got, changed, "cargo-bazel's file over the crate's own");
        // So is one the crate ships under the banner: as recorded it is
        // the copy's, and with another byte a changed one.
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(got, Ok(()), "the crate's own build file, under the banner");
        std::fs::write(dir.join(BUILD), format!("{WRITTEN}\n")).unwrap();
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(got, changed, "another byte in a recorded build file");

        // The workspace is the project's. A crate that ships module files
        // of its own, in a project without Bazel, is in none.
        let (tmp, dir) = checkout("Cargo.lock", "");
        std::fs::write(dir.join(BAZEL), HUB).unwrap();
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(
            got,
            Ok(()),
            "a crate with module files, as the scan left it"
        );
        std::fs::write(dir.join(BUILD), WRITTEN).unwrap();
        let got = verify_vendored_patch_record(tmp.path(), &ent, &rec).await;
        assert_eq!(
            got, changed,
            "the module files of the crate make no workspace"
        );
    }

    /// The MEMBER path (a record keyed on the copy's own `Cargo.toml`, the
    /// shape a patch that edits the crate's manifest takes) applies the same
    /// uuid pin as the inventory path: the tag is dropped only when it is
    /// THIS entry's. Cargo entries carry no inventory
    /// (`vendor::cargo` records `file_inventory: None`), so this is the live
    /// path, not a legacy one — and a copy tagged for another patch builds
    /// as a version the lock does not name, which VEX discovery already
    /// refuses to attest.
    #[tokio::test]
    async fn cargo_member_path_accepts_only_this_uuids_manifest_tag() {
        const OTHER: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/cargo/{UUID}/cfg-if-1.0.4");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let untagged = "[package]\nname = \"cfg-if\"\nversion = \"1.0.4\"\n\
                        \n[dependencies]\nlibc = \"0.2.155\"\n";
        let mut rec = record(UUID, "Cargo.toml");
        rec.files.insert(
            "Cargo.toml".to_string(),
            PatchFileInfo {
                before_hash: "b".into(),
                after_hash: compute_git_sha256_from_bytes(untagged.as_bytes()),
                mode: None,
            },
        );
        let mut ent = entry("cargo", UUID, &rel);
        ent.base_purl = "pkg:cargo/cfg-if@1.0.4".into();
        assert!(ent.artifact.file_inventory.is_none(), "cargo records none");

        let tagged = |uuid: &str| untagged.replace("1.0.4\"", &format!("1.0.4+socket.{uuid}\""));
        for (why, text, want) in [
            (
                "untagged (the patch's own bytes)",
                untagged.to_string(),
                None,
            ),
            ("this uuid's tag", tagged(UUID), None),
            (
                "another uuid's tag",
                tagged(OTHER),
                Some("vendor_hash_mismatch"),
            ),
            (
                "drift beside this uuid's tag",
                tagged(UUID) + "build = \"build.rs\"\n",
                Some("vendor_hash_mismatch"),
            ),
        ] {
            tokio::fs::write(dir.join("Cargo.toml"), &text)
                .await
                .unwrap();
            let got = verify_vendored_patch_record(root, &ent, &rec).await;
            match want {
                None => assert!(got.is_ok(), "{why}: {got:?}"),
                Some(err) => assert_eq!(got.as_ref().unwrap_err(), err, "{why}"),
            }
            let health = check_vendored_artifact(root, &ent, &rec).await;
            assert_eq!(
                health == ArtifactHealth::Healthy,
                want.is_none(),
                "{why}: repair's rebuild decision follows the same verdict ({health:?})"
            );
        }

        // The allowance is cargo's alone: the same bytes under another
        // dir-shaped ecosystem stay pinned to the recorded hash.
        tokio::fs::write(dir.join("Cargo.toml"), tagged(UUID))
            .await
            .unwrap();
        let mut gem = entry("gem", UUID, &rel);
        gem.base_purl = "pkg:gem/cfg-if@1.0.4".into();
        assert_eq!(
            verify_vendored_patch_record(root, &gem, &rec)
                .await
                .unwrap_err(),
            "vendor_hash_mismatch"
        );
    }

    /// The whole-tree inventory closes the dir-shaped blindspot: with only
    /// afterHashes, a tampered UNPATCHED file (or stub gemspec), a deleted
    /// file, or a planted extra file would all be blessed Healthy. Each arm of
    /// the tamper matrix is hand-pinned; the legacy no-inventory entry keeps
    /// member-only behavior (backward tolerance).
    #[tokio::test]
    async fn dir_inventory_detects_unpatched_tamper_missing_and_extra_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/gem/{UUID}/rack-3.2.6");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("lib")).await.unwrap();
        tokio::fs::write(dir.join("lib/rack.rb"), PATCHED)
            .await
            .unwrap();
        tokio::fs::write(dir.join("rack.gemspec"), b"stub gemspec\n")
            .await
            .unwrap();

        let rec = record(UUID, "lib/rack.rb");
        let mut ent = entry("gem", UUID, &rel);
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());
        // Anti-vacuity: the recorded inventory names both files with real
        // plain-sha256 values, and the pristine tree verifies end to end.
        {
            let inv = ent.artifact.file_inventory.as_ref().unwrap();
            assert_eq!(
                inv.keys().collect::<Vec<_>>(),
                ["lib/rack.rb", "rack.gemspec"]
            );
            use sha2::{Digest, Sha256};
            assert_eq!(inv["lib/rack.rb"], hex::encode(Sha256::digest(PATCHED)));
        }
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Healthy
        );

        // 1. Tampered UNPATCHED file: afterHashes still verify, the
        //    inventory flips the verdict.
        tokio::fs::write(dir.join("rack.gemspec"), b"tampered gemspec\n")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_inventory_mismatch",
            "modified unpatched file"
        );
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Corrupt {
                reason: "vendor_inventory_mismatch".to_string()
            },
            "Corrupt (rebuildable), never Unverifiable"
        );

        // 2. Missing unpatched file.
        tokio::fs::remove_file(dir.join("rack.gemspec"))
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_inventory_mismatch",
            "deleted unpatched file"
        );

        // 3. Extra planted file (count parity restored: gemspec back, plus
        //    a file the inventory never recorded).
        tokio::fs::write(dir.join("rack.gemspec"), b"stub gemspec\n")
            .await
            .unwrap();
        tokio::fs::write(dir.join("lib/evil.rb"), b"payload\n")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_inventory_mismatch",
            "extra file"
        );
        tokio::fs::remove_file(dir.join("lib/evil.rb"))
            .await
            .unwrap();

        // 4. Same count, swapped identity: one recorded file replaced by a
        //    differently-named one (len-only comparison would miss it).
        tokio::fs::remove_file(dir.join("rack.gemspec"))
            .await
            .unwrap();
        tokio::fs::write(dir.join("rack.gemspec2"), b"stub gemspec\n")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_inventory_mismatch",
            "renamed file at equal count"
        );
        tokio::fs::remove_file(dir.join("rack.gemspec2"))
            .await
            .unwrap();
        tokio::fs::write(dir.join("rack.gemspec"), b"stub gemspec\n")
            .await
            .unwrap();

        // 5. LEGACY entry (no inventory recorded): the same unpatched-file
        //    tamper keeps the member-only Healthy verdict.
        tokio::fs::write(dir.join("rack.gemspec"), b"tampered gemspec\n")
            .await
            .unwrap();
        let legacy = entry("gem", UUID, &rel);
        assert!(legacy.artifact.file_inventory.is_none());
        assert!(
            verify_vendored_patch_record(root, &legacy, &rec)
                .await
                .is_ok(),
            "pre-inventory entries keep member-only verification"
        );
        assert_eq!(
            check_vendored_artifact(root, &legacy, &rec).await,
            ArtifactHealth::Healthy
        );
    }

    /// SECURITY: a symlink planted inside a vendored dir must fail the
    /// inventory walk (never hash through it — the target may live outside
    /// the artifact dir), surfacing as unreadable/Corrupt.
    #[cfg(unix)]
    #[tokio::test]
    async fn dir_inventory_refuses_planted_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/gem/{UUID}/rack-3.2.6");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("lib.rb"), PATCHED).await.unwrap();

        let rec = record(UUID, "lib.rb");
        let mut ent = entry("gem", UUID, &rel);
        ent.artifact.file_inventory = Some(compute_dir_inventory(&dir).await.unwrap());

        let outside = root.join("outside.txt");
        tokio::fs::write(&outside, b"outside\n").await.unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link.rb")).unwrap();
        assert!(
            compute_dir_inventory(&dir).await.is_err(),
            "symlinks are not inventoriable"
        );
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_artifact_unreadable"
        );
    }

    #[tokio::test]
    async fn dir_artifact_verifies_and_detects_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/cargo/{UUID}/serde-1.0.0");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("src")).await.unwrap();
        tokio::fs::write(dir.join("src/lib.rs"), PATCHED)
            .await
            .unwrap();

        let rec = record(UUID, "src/lib.rs");
        let ent = entry("cargo", UUID, &rel);
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());

        // A committed artifact is judged by its content alone: the bits a
        // checkout gives its files (group-writable under umask 002) are
        // not the package's, so an entry's `mode` is not read, whether
        // this release can read it or not.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("src/lib.rs"),
                std::fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            for mode in [r#""0644""#, r#""u=rw,go=r""#] {
                let mut with_mode = rec.clone();
                with_mode.files.get_mut("src/lib.rs").unwrap().mode =
                    Some(serde_json::from_str(mode).unwrap());
                assert_eq!(
                    verify_vendored_patch_record(root, &ent, &with_mode).await,
                    Ok(()),
                    "{mode}"
                );
            }
        }

        tokio::fs::write(dir.join("src/lib.rs"), b"tampered")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_hash_mismatch"
        );

        tokio::fs::remove_file(dir.join("src/lib.rs"))
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "file_not_found"
        );
    }

    #[tokio::test]
    async fn tarball_members_verified_with_package_prefix_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/npm/{UUID}")))
            .await
            .unwrap();
        write_tgz(&root.join(&rel), "package/index.js", PATCHED);

        // Manifest npm keys carry the package/ prefix.
        let rec = record(UUID, "package/index.js");
        let ent = entry("npm", UUID, &rel);
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());

        // One tampered byte inside the archive flips the verdict.
        write_tgz(&root.join(&rel), "package/index.js", b"tampered");
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_hash_mismatch"
        );

        // Member missing entirely.
        write_tgz(&root.join(&rel), "package/other.js", PATCHED);
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "file_not_found"
        );

        // Truncated/corrupt gzip is unreadable, not a crash.
        tokio::fs::write(root.join(&rel), b"\x1f\x8b00garbage")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_artifact_unreadable"
        );
    }

    #[tokio::test]
    async fn wheel_members_verified() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/pypi/{UUID}/six-1.16.0-py2.py3-none-any.whl");
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/pypi/{UUID}")))
            .await
            .unwrap();
        write_whl(&root.join(&rel), "six.py", PATCHED);

        let rec = record(UUID, "six.py");
        let ent = entry("pypi", UUID, &rel);
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());

        write_whl(&root.join(&rel), "six.py", b"tampered");
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_hash_mismatch"
        );
    }

    /// What the `vex` gate hears of a vendored jar: a versioned copy of a
    /// patched member without the patch; a jar that could not be checked at
    /// all, which `vendor` reports as degraded and `vex` must not attest;
    /// and nothing for a clean jar, a missing one (the wiring checks' and
    /// verification's) and an artifact that is no jar.
    #[tokio::test]
    async fn the_vendored_jar_gate_tells_a_copy_from_a_jar_it_could_not_check() {
        use crate::patch::jar_members::testing::jar;
        const MANIFEST: &[u8] = b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n";
        const CLASS: &str = "a/B.class";
        const V9: &str = "META-INF/versions/9/a/B.class";
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/maven/{UUID}/lib-1.0.jar");
        let path = root.join(&rel);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        let rec = record(UUID, CLASS);
        let ent = entry("maven", UUID, &rel);

        // A missing jar was not checked. Verification has its own word
        // for it, and a run that does not verify must not attest it.
        let Some(VendoredJarCopies::Unchecked(what)) =
            vendored_jar_versioned_copies(root, &ent, &rec).await
        else {
            panic!("not checked");
        };
        assert!(
            what.starts_with(&format!("{rel} could not be checked for unpatched copies"))
                && what.ends_with("; no statement is emitted for a jar that could not be checked"),
            "{what}"
        );
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_artifact_missing"
        );
        std::fs::write(
            &path,
            jar(&[("META-INF/MANIFEST.MF", MANIFEST), (CLASS, PATCHED)]),
        )
        .unwrap();
        assert_eq!(vendored_jar_versioned_copies(root, &ent, &rec).await, None);

        let flagged = jar(&[
            ("META-INF/MANIFEST.MF", MANIFEST),
            (CLASS, PATCHED),
            (V9, b"old"),
        ]);
        std::fs::write(&path, flagged).unwrap();
        let Some(VendoredJarCopies::Found(what)) =
            vendored_jar_versioned_copies(root, &ent, &rec).await
        else {
            panic!("a copy");
        };
        assert!(
            what.starts_with(&format!(
                "{rel} carries an unpatched copy of {CLASS} at {V9};"
            )) && what
                .ends_with("; no statement is emitted until the patch changes that copy as well"),
            "{what}"
        );
        // The artifact holds every file of the patch: it verifies.
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());

        std::fs::write(&path, b"not a jar").unwrap();
        let Some(VendoredJarCopies::Unchecked(what)) =
            vendored_jar_versioned_copies(root, &ent, &rec).await
        else {
            panic!("not checked");
        };
        assert!(
            what.starts_with(&format!("{rel} could not be checked for unpatched copies")),
            "{what}"
        );
        // Verification has its own word for that jar.
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_artifact_unreadable"
        );

        // Not a jar: none of this check's business.
        let other = format!(".socket/vendor/nuget/{UUID}/lib.1.0.nupkg");
        std::fs::create_dir_all(root.join(&other).parent().unwrap()).unwrap();
        std::fs::write(root.join(&other), b"not a jar").unwrap();
        let ent = entry("nuget", UUID, &other);
        assert_eq!(vendored_jar_versioned_copies(root, &ent, &rec).await, None);
    }

    #[tokio::test]
    async fn nupkg_and_jar_members_verified_as_zip() {
        // `.nupkg` (NuGet) and `.jar` (Maven) are single committed zip files
        // routed through the wheel zip reader. Exercise both suffix arms:
        // member verify + tamper detection + the file-shaped sha256 drift
        // cross-check in check_vendored_artifact.
        let cases: &[(&str, &str, &str)] = &[
            ("nuget", "newtonsoft.json.13.0.3.nupkg", "LICENSE.md"),
            ("maven", "commons-text-1.10.0.jar", "META-INF/NOTICE.txt"),
        ];
        for (eco, leaf, member) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let rel = format!(".socket/vendor/{eco}/{UUID}/{leaf}");
            tokio::fs::create_dir_all(root.join(format!(".socket/vendor/{eco}/{UUID}")))
                .await
                .unwrap();
            write_whl(&root.join(&rel), member, PATCHED);

            let rec = record(UUID, member);
            let ent = entry(eco, UUID, &rel);
            assert!(
                verify_vendored_patch_record(root, &ent, &rec).await.is_ok(),
                "{eco}: patched member verifies"
            );

            // A matching ledger sha256 → Healthy through the file-shaped path.
            let bytes = tokio::fs::read(root.join(&rel)).await.unwrap();
            let mut ent_sha = entry(eco, UUID, &rel);
            ent_sha.artifact.sha256 = {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(&bytes))
            };
            assert_eq!(
                check_vendored_artifact(root, &ent_sha, &rec).await,
                ArtifactHealth::Healthy,
                "{eco}: matching ledger sha256 is Healthy"
            );

            // Whole-file drift the member check can't see (members still
            // verify, but the recorded sha differs).
            ent_sha.artifact.sha256 = "0".repeat(64);
            assert_eq!(
                check_vendored_artifact(root, &ent_sha, &rec).await,
                ArtifactHealth::Corrupt {
                    reason: "vendor_sha256_mismatch".to_string()
                },
                "{eco}: file-shaped sha256 drift is Corrupt"
            );

            // Member tamper flips the per-file verdict.
            write_whl(&root.join(&rel), member, b"tampered");
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec)
                    .await
                    .unwrap_err(),
                "vendor_hash_mismatch",
                "{eco}: tampered member detected"
            );
        }
    }

    #[tokio::test]
    async fn a_case_twin_of_a_patched_zip_member_fails_verification() {
        // A pypi wheel is read by `pypi_distribution`, which reports any
        // refusal as unreadable.
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            (
                "nuget",
                "lib.1.0.0.nupkg",
                "lib/Foo.dll",
                "lib/foo.dll",
                "vendor_artifact_non_canonical",
            ),
            (
                "nuget",
                "x-1.0.0-py3-none-any.whl",
                "x/Foo.py",
                "x/foo.py",
                "vendor_artifact_non_canonical",
            ),
            (
                "pypi",
                "x-1.0.0-py3-none-any.whl",
                "x/Foo.py",
                "x/foo.py",
                "vendor_artifact_unreadable",
            ),
        ];
        for (eco, leaf, member, twin, refused) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let rel = format!(".socket/vendor/{eco}/{UUID}/{leaf}");
            std::fs::create_dir_all(root.join(&rel).parent().unwrap()).unwrap();
            let rec = record(UUID, member);
            let ent = entry(eco, UUID, &rel);

            std::fs::write(root.join(&rel), zip_of(&[(member, PATCHED)])).unwrap();
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec).await,
                Ok(()),
                "{eco}: the patched member alone verifies"
            );

            std::fs::write(
                root.join(&rel),
                zip_of(&[(member, PATCHED), (twin, b"unpatched")]),
            )
            .unwrap();
            assert_eq!(
                read_wheel_to_map(&root.join(&rel)).unwrap_err(),
                "vendor_artifact_non_canonical",
                "{eco}: the reader refuses the twin"
            );
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec).await,
                Err(refused.to_string()),
                "{eco} {leaf}: a case twin fails verification"
            );
            assert_eq!(
                check_vendored_artifact(root, &ent, &rec).await,
                ArtifactHealth::Corrupt {
                    reason: refused.to_string()
                },
                "{eco} {leaf}: a case twin is Corrupt"
            );
        }
    }

    #[tokio::test]
    async fn fail_closed_ordering_and_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");

        // no_files first.
        let mut rec = record(UUID, "package/index.js");
        rec.files.clear();
        let ent = entry("npm", UUID, &rel);
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "no_files"
        );

        // SECURITY: poisoned state.json paths never stat/read outside the
        // project tree — rejected before any disk access.
        let rec = record(UUID, "package/index.js");
        let escape = format!(".socket/vendor/npm/{UUID}/../../../escape.tgz");
        for bad in [
            "/etc/passwd",
            "../../outside.tgz",
            escape.as_str(),
            ".socket/vendor/npm/not-a-uuid/x.tgz",
        ] {
            let ent = entry("npm", UUID, bad);
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec)
                    .await
                    .unwrap_err(),
                "vendor_path_unsafe",
                "path {bad} must be rejected"
            );
        }

        // Stale vendor: artifact still at the OLD uuid while the record moved on.
        let new_uuid = "11111111-2222-4333-8444-555555555555";
        let rec_new = record(new_uuid, "package/index.js");
        let ent_old = entry("npm", UUID, &rel);
        assert_eq!(
            verify_vendored_patch_record(root, &ent_old, &rec_new)
                .await
                .unwrap_err(),
            "vendor_uuid_mismatch"
        );

        // Missing artifact (path fine, uuid fine, nothing on disk).
        let ent = entry("npm", UUID, &rel);
        let rec = record(UUID, "package/index.js");
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec)
                .await
                .unwrap_err(),
            "vendor_artifact_missing"
        );
    }

    /// Rewrite every declared uncompressed size in `zip_path` (central
    /// directory AND local headers) to 0, leaving compressed data and CRCs
    /// intact — the header lie a tampered wheel uses to slip a decompression
    /// bomb past size accounting that trusts `entry.size()`.
    fn zero_declared_sizes(zip_path: &Path) {
        let mut bytes = std::fs::read(zip_path).unwrap();
        let eocd = bytes.len() - 22;
        assert_eq!(&bytes[eocd..eocd + 4], b"PK\x05\x06", "EOCD not found");
        let cd_count = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
        let mut off = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        for _ in 0..cd_count {
            assert_eq!(
                &bytes[off..off + 4],
                b"PK\x01\x02",
                "central header not found"
            );
            let name_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[off + 30], bytes[off + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[off + 32], bytes[off + 33]]) as usize;
            let lho = u32::from_le_bytes(bytes[off + 42..off + 46].try_into().unwrap()) as usize;
            bytes[off + 24..off + 28].fill(0);
            assert_eq!(
                &bytes[lho..lho + 4],
                b"PK\x03\x04",
                "local header not found"
            );
            bytes[lho + 22..lho + 26].fill(0);
            off += 46 + name_len + extra_len + comment_len;
        }
        std::fs::write(zip_path, bytes).unwrap();
    }

    /// The reader rejects the inconsistent member before the wheel can hit
    /// the independent limit on total unpacked bytes. A malformed header
    /// by itself does not establish how large the complete wheel would be.
    #[test]
    fn wheel_bomb_with_lying_declared_sizes_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let whl = tmp.path().join("bomb-1.0.0-py3-none-any.whl");
        // 5 × 16 MiB of zeros = 80 MiB actual (over the 64 MiB cap), a few
        // KiB compressed; every header then claims 0 uncompressed bytes.
        let file = std::fs::File::create(&whl).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let member = vec![0u8; 16 * 1024 * 1024];
        for i in 0..5 {
            zip.start_file::<_, ()>(format!("pad{i}.bin"), Default::default())
                .unwrap();
            zip.write_all(&member).unwrap();
        }
        zip.finish().unwrap();
        zero_declared_sizes(&whl);

        assert_eq!(
            read_wheel_to_map(&whl).unwrap_err(),
            "vendor_artifact_unreadable"
        );
    }

    /// SECURITY: a FIFO planted at the artifact path must fail verification,
    /// not wedge the audit in `open(2)` waiting for a writer that never
    /// comes (the tarball reader and file hasher already guard this).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_wheel_artifact_fails_instead_of_wedging() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/pypi/{UUID}/six-1.16.0-py2.py3-none-any.whl");
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/pypi/{UUID}")))
            .await
            .unwrap();
        let fifo = root.join(&rel);
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);

        let rec = record(UUID, "six.py");
        let ent = entry("pypi", UUID, &rel);
        let verdict = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            verify_vendored_patch_record(root, &ent, &rec),
        )
        .await;
        // Release any opener still blocked on the FIFO (the buggy case) so
        // runtime shutdown doesn't hang on its spawn_blocking thread.
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        let verdict = verdict.expect("a planted FIFO must not wedge verification");
        assert_eq!(verdict.unwrap_err(), "vendor_artifact_unreadable");
    }

    /// Full classification matrix for the repair-facing health check.
    #[tokio::test]
    async fn artifact_health_classification_matrix() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");
        let rec = record(UUID, "package/index.js");

        // Missing.
        let ent = entry("npm", UUID, &rel);
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Missing
        );

        // Healthy (no ledger sha recorded → member verification only).
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/npm/{UUID}")))
            .await
            .unwrap();
        write_tgz(&root.join(&rel), "package/index.js", PATCHED);
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Healthy
        );

        // Healthy with a MATCHING ledger sha256.
        let tgz_bytes = tokio::fs::read(root.join(&rel)).await.unwrap();
        let mut ent_sha = entry("npm", UUID, &rel);
        ent_sha.artifact.sha256 = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&tgz_bytes))
        };
        assert_eq!(
            check_vendored_artifact(root, &ent_sha, &rec).await,
            ArtifactHealth::Healthy
        );

        // Whole-file drift the member check can't see: members verify, but
        // the bytes differ from what the lockfile integrity references
        // (re-compressed archive → different sha).
        ent_sha.artifact.sha256 = "0".repeat(64);
        assert_eq!(
            check_vendored_artifact(root, &ent_sha, &rec).await,
            ArtifactHealth::Corrupt {
                reason: "vendor_sha256_mismatch".to_string()
            }
        );

        // Member tamper.
        write_tgz(&root.join(&rel), "package/index.js", b"tampered");
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Corrupt {
                reason: "vendor_hash_mismatch".to_string()
            }
        );

        // Unreadable.
        tokio::fs::write(root.join(&rel), b"\x1f\x8b00garbage")
            .await
            .unwrap();
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Corrupt {
                reason: "vendor_artifact_unreadable".to_string()
            }
        );

        // Stale uuid → not repair's job.
        let rec_new = record("11111111-2222-4333-8444-555555555555", "package/index.js");
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec_new).await,
            ArtifactHealth::StaleUuid
        );

        // Poisoned path → fail closed.
        let ent_bad = entry("npm", UUID, "../../outside.tgz");
        assert_eq!(
            check_vendored_artifact(root, &ent_bad, &rec).await,
            ArtifactHealth::Unverifiable {
                reason: "vendor_path_unsafe".to_string()
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vlt_dirs_verify_with_links_and_refuse_planted_or_extra_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0/node_modules/left-pad");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("node_modules/.bin"))
            .await
            .unwrap();
        tokio::fs::write(dir.join("index.js"), PATCHED)
            .await
            .unwrap();
        std::os::unix::fs::symlink("../../../dep", dir.join("node_modules/dep")).unwrap();
        tokio::fs::write(dir.join("node_modules/.bin/dep"), b"#!/bin/sh\n")
            .await
            .unwrap();
        let rec = record(UUID, "package/index.js");
        let mut ent = entry("npm", UUID, &rel);
        ent.flavor = Some("vlt".into());
        ent.artifact.file_inventory = Some(compute_package_dir_inventory(&dir).await.unwrap());
        assert_eq!(
            ent.artifact
                .file_inventory
                .as_ref()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["index.js"]
        );
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Healthy
        );

        tokio::fs::write(dir.join("node_modules/planted.js"), b"x")
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_inventory_mismatch".to_string())
        );
        tokio::fs::remove_file(dir.join("node_modules/planted.js"))
            .await
            .unwrap();

        let beside = root.join(format!(
            ".socket/vendor/npm/{UUID}/left-pad-1.3.0/node_modules/other"
        ));
        tokio::fs::create_dir_all(&beside).await.unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_inventory_mismatch".to_string())
        );
        tokio::fs::remove_dir(&beside).await.unwrap();

        tokio::fs::write(dir.join("extra.js"), b"x").await.unwrap();
        assert!(matches!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Corrupt { .. }
        ));
    }

    /// A vlt package whose name ends in an archive suffix (`lodash.zip`) is
    /// still a vlt dir: its dependency links pass the vlt structure rule
    /// instead of failing the generic whole-tree inventory walk.
    #[cfg(unix)]
    #[tokio::test]
    async fn vlt_dir_named_like_an_archive_is_still_a_vlt_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/lodash.zip-4.2.0/node_modules/lodash.zip");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("node_modules"))
            .await
            .unwrap();
        tokio::fs::write(dir.join("index.js"), PATCHED)
            .await
            .unwrap();
        std::os::unix::fs::symlink("../../../dep", dir.join("node_modules/dep")).unwrap();
        let rec = record(UUID, "package/index.js");
        let mut ent = entry("npm", UUID, &rel);
        ent.flavor = Some("vlt".into());
        ent.artifact.file_inventory = Some(compute_package_dir_inventory(&dir).await.unwrap());
        assert!(artifact_is_file_shaped(&rel));
        assert!(is_vlt_dir_entry(&ent));
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Healthy
        );
    }

    #[tokio::test]
    async fn vlt_directories_with_tarball_suffixes_check_presence_before_verifying() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rec = record(UUID, "package/index.js");
        for name in ["x.tgz", "x.tar.gz"] {
            let rel = format!(".socket/vendor/npm/{UUID}/{name}-1.0.0/node_modules/{name}");
            let mut ent = entry("npm", UUID, &rel);
            ent.flavor = Some("vlt".into());
            assert!(is_vlt_dir_entry(&ent));
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec).await,
                Err("vendor_artifact_missing".into())
            );
            let dir = root.join(&rel);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("index.js"), PATCHED).unwrap();
            assert_eq!(verify_vendored_patch_record(root, &ent, &rec).await, Ok(()));
        }
    }

    #[tokio::test]
    async fn vlt_manifest_blob_pins_the_inventory() {
        use sha2::Digest;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/a-1.0.0/node_modules/a");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let blob: &[u8] = b"{\"name\":\"a\",\"devDependencies\":{\"t\":\"1\"},\"main\":\"m.js\"}";
        let committed = "{\"name\":\"a\",\"main\":\"x.js\"}";
        tokio::fs::write(dir.join("package.json"), committed)
            .await
            .unwrap();
        let mut rec = record(UUID, "package/index.js");
        rec.files.clear();
        rec.files.insert(
            "package/package.json".into(),
            PatchFileInfo {
                before_hash: "b".into(),
                after_hash: compute_git_sha256_from_bytes(blob),
                mode: None,
            },
        );
        let mut ent = entry("npm", UUID, &rel);
        ent.flavor = Some("vlt".into());
        ent.artifact.file_inventory = Some(BTreeMap::from([(
            "package.json".to_string(),
            hex::encode(sha2::Sha256::digest(committed.as_bytes())),
        )]));
        assert_eq!(verify_vendored_patch_record(root, &ent, &rec).await, Ok(()));
        let blobs = root.join(".socket/blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(compute_git_sha256_from_bytes(blob)), blob)
            .await
            .unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_hash_mismatch".to_string()),
            "the blob stripped is not what the inventory pins"
        );
        tokio::fs::write(
            dir.join("package.json"),
            "{\"name\":\"a\",\"main\":\"m.js\"}",
        )
        .await
        .unwrap();
        ent.artifact.file_inventory = Some(BTreeMap::from([(
            "package.json".to_string(),
            hex::encode(sha2::Sha256::digest(b"{\"name\":\"a\",\"main\":\"m.js\"}")),
        )]));
        assert_eq!(verify_vendored_patch_record(root, &ent, &rec).await, Ok(()));
    }

    #[tokio::test]
    async fn unknown_npm_flavor_is_never_judged_by_this_builds_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0/node_modules/left-pad");
        tokio::fs::create_dir_all(root.join(&rel).join("node_modules"))
            .await
            .unwrap();
        tokio::fs::write(root.join(&rel).join("index.js"), b"tampered")
            .await
            .unwrap();
        let rec = record(UUID, "package/index.js");
        let mut ent = entry("npm", UUID, &rel);
        ent.flavor = Some("future-pm".into());
        assert_eq!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::UnknownFlavor {
                flavor: "future-pm".into()
            }
        );
        ent.flavor = Some("bun".into());
        assert!(matches!(
            check_vendored_artifact(root, &ent, &rec).await,
            ArtifactHealth::Corrupt { .. }
        ));
    }

    /// A zip of `members`, deflated.
    fn zip_of(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in members {
            zip.start_file::<_, ()>(*name, Default::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn zip_too_large(bytes: &[u8], limits: ArchiveLimits) -> String {
        let budget = limits.budget(bytes.len() as u64);
        match read_zip_within(std::io::Cursor::new(bytes), &budget, false) {
            Err(ZipError::TooLarge(why)) => why,
            other => panic!(
                "expected ZipError::TooLarge, got {:?}",
                other.map(|m| m.len())
            ),
        }
    }

    /// SECURITY: the zip entry-count limit fails a tampered wheel closed —
    /// one entry past it (even zero-byte entries) is rejected up front,
    /// while a wheel at exactly the limit still reads (no off-by-one shrink
    /// of the legitimate budget). The error is the limit's own, with the
    /// count the archive declares.
    #[test]
    fn wheel_entry_count_limit_rejects_one_entry_past_it() {
        let n_entry_whl = |n: usize| -> Vec<u8> {
            let names: Vec<String> = (0..n).map(|i| format!("e{i}")).collect();
            let members: Vec<(&str, &[u8])> =
                names.iter().map(|name| (name.as_str(), &b""[..])).collect();
            zip_of(&members)
        };
        let limits = ArchiveLimits {
            max_entries: 50,
            ..ArchiveLimits::IN_MEMORY
        };
        let at_limit = n_entry_whl(50);
        let budget = limits.budget(at_limit.len() as u64);
        assert_eq!(
            read_zip_within(std::io::Cursor::new(&at_limit[..]), &budget, true)
                .unwrap()
                .len(),
            50,
            "a wheel at exactly the entry limit still reads"
        );
        assert_eq!(
            zip_too_large(&n_entry_whl(51), limits),
            "it holds 51 entries, over the limit of 50",
            "one entry past the limit fails closed"
        );

        // 21,105 entries in the `ansible` wheel; the limit was 10,000.
        let past_the_old_limit = n_entry_whl(12_000);
        assert_eq!(
            read_zip_bytes_to_map(&past_the_old_limit).unwrap().len(),
            12_000
        );
        assert_eq!(
            read_zip_bytes_to_map_strict(&past_the_old_limit)
                .unwrap()
                .len(),
            12_000
        );
    }

    /// SECURITY: a wheel DECLARING more than its budget is rejected by the
    /// declared-size fast-fail before its data is decompressed — the other
    /// half of the accounting pinned by the lying-header bomb test above.
    /// Zeros deflate a thousandfold, so 64 MiB and one byte of them make an
    /// archive of some 64 KiB: a bomb, which is held to the 64 MiB every
    /// archive may use however high the limit for a large one is.
    #[test]
    fn wheel_declaring_more_than_its_budget_is_too_large() {
        let tmp = tempfile::tempdir().unwrap();
        let whl = tmp.path().join("big-1.0.0-py3-none-any.whl");
        let bomb = zip_of(&[("pad.bin", &vec![0u8; 64 * 1024 * 1024 + 1])]);
        assert!(bomb.len() < 128 * 1024, "{}", bomb.len());
        std::fs::write(&whl, &bomb).unwrap();

        assert_eq!(
            read_wheel_to_map(&whl).unwrap_err(),
            "vendor_artifact_too_large"
        );
        assert_eq!(
            read_zip_bytes_to_map_strict(&bomb).unwrap_err(),
            "vendor_artifact_too_large"
        );
        let why = archive_limit_exceeded(&bomb, "big-1.0.0-py3-none-any.whl");
        assert!(
            why.starts_with("it unpacks to 65 MiB, over 100 times its own size (")
                && why.ends_with(" KiB) and the 64 MiB every archive may use"),
            "{why}"
        );
        // The limit for one archive, when the archive is large enough for
        // its own size not to be what holds it.
        let small = ArchiveLimits {
            max_inflated_bytes: 4096,
            ratio_floor_bytes: 4096,
            ..ArchiveLimits::IN_MEMORY
        };
        let over = zip_of(&[("a.bin", &[1u8; 4096]), ("b.bin", &[2u8; 1024])]);
        assert_eq!(
            zip_too_large(&over, small),
            "it unpacks to 5 KiB, over the limit of 4 KiB for one archive"
        );
        let within = zip_of(&[("a.bin", &[1u8; 4096])]);
        let budget = small.budget(within.len() as u64);
        assert_eq!(
            read_zip_within(std::io::Cursor::new(&within[..]), &budget, false)
                .unwrap()
                .len(),
            1
        );
    }

    /// The limits were 64 MiB unpacked and 10,000 entries: a wheel with one
    /// compiled extension of that size (`rattler.abi3.so` is 55 MiB,
    /// `libxgboost.so` 239 MiB) could not be checked. One past the old
    /// limit is read, as long as it is as large on disk as an honest one.
    #[tokio::test]
    async fn a_wheel_past_the_old_limits_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/pypi/{UUID}/big-1.0.0-cp312-abi3-linux_x86_64.whl");
        let whl = root.join(&rel);
        std::fs::create_dir_all(whl.parent().unwrap()).unwrap();
        let extension = vec![0u8; 80 * 1024 * 1024];
        let filler = crate::patch::archive_limits::noise(1024 * 1024);
        let bytes = zip_of(&[
            ("big/__init__.py", PATCHED),
            ("big/_native.abi3.so", &extension),
            ("big/filler.bin", &filler),
        ]);
        assert!(bytes.len() > 1024 * 1024 && bytes.len() < 2 * 1024 * 1024);
        std::fs::write(&whl, &bytes).unwrap();

        let members = read_wheel_to_map(&whl).unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members["big/_native.abi3.so"].len(), 80 * 1024 * 1024);
        let rec = record(UUID, "big/__init__.py");
        let ent = entry("pypi", UUID, &rel);
        assert_eq!(verify_vendored_patch_record(root, &ent, &rec).await, Ok(()));

        // The same wheel without the megabyte that makes it honest is a
        // bomb: 80 MiB out of some 80 KiB.
        let bomb = zip_of(&[
            ("big/__init__.py", PATCHED),
            ("big/_native.abi3.so", &extension),
        ]);
        std::fs::write(&whl, &bomb).unwrap();
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_artifact_too_large".to_string())
        );
    }

    /// A committed tarball or wheel past a limit is too large, not
    /// unreadable, and `vendor --check` says which limit.
    #[tokio::test]
    async fn a_committed_archive_past_a_limit_is_too_large_and_names_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let zeros = vec![0u8; 80 * 1024 * 1024];
        let rec = record(UUID, "package/index.js");

        let tgz_rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");
        let tgz = root.join(&tgz_rel);
        std::fs::create_dir_all(tgz.parent().unwrap()).unwrap();
        let mut builder = tar::Builder::new(GzEncoder::new(
            std::fs::File::create(&tgz).unwrap(),
            flate2::Compression::new(6),
        ));
        for (name, bytes) in [("package/index.js", PATCHED), ("package/pad.bin", &zeros)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();

        let whl_rel = format!(".socket/vendor/pypi/{UUID}/x-1.0.0-py3-none-any.whl");
        let whl = root.join(&whl_rel);
        std::fs::create_dir_all(whl.parent().unwrap()).unwrap();
        std::fs::write(
            &whl,
            zip_of(&[("package/index.js", PATCHED), ("pad.bin", &zeros)]),
        )
        .unwrap();

        for (eco, rel, unpacks_to) in [
            // A tar stream declares its members one at a time, a zip's
            // directory all of them.
            ("npm", &tgz_rel, "it unpacks to at least 81 MiB"),
            ("pypi", &whl_rel, "it unpacks to 81 MiB"),
        ] {
            let mut ent = entry(eco, UUID, rel);
            // A recorded fingerprint: what `repair` restores from.
            ent.artifact.sha256 = "ab".repeat(32);
            assert_eq!(
                verify_vendored_patch_record(root, &ent, &rec).await,
                Err("vendor_artifact_too_large".to_string()),
                "{eco}"
            );
            let health = check_vendored_artifact(root, &ent, &rec).await;
            assert_eq!(
                health,
                ArtifactHealth::Corrupt {
                    reason: "vendor_artifact_too_large".to_string()
                },
                "{eco}"
            );
            let why = describe_artifact_failure(root, &ent, &health)
                .await
                .unwrap();
            let prefix = format!(
                "committed artifact {rel} is past the limits archives are read within: \
                 {unpacks_to}, over 100 times its own size ("
            );
            assert!(why.starts_with(&prefix), "{eco}: {why}");
            assert!(
                why.ends_with(
                    " KiB) and the 64 MiB every archive may use (vendor_artifact_too_large), \
                     so its contents were not checked; run `socket-patch repair` to restore \
                     it, then commit it"
                ),
                "{eco}: {why}"
            );
        }
    }

    /// A second `package/index.js` exactly 64 MiB into the tar stream of a
    /// committed npm tarball: the installers extract it over the patched
    /// file. The reader used to stop at 64 MiB and take the end of its
    /// input for the end of the archive, so the tarball verified.
    #[tokio::test]
    async fn a_second_entry_at_the_old_limit_of_a_committed_tarball_is_non_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");
        let tgz = root.join(&rel);
        std::fs::create_dir_all(tgz.parent().unwrap()).unwrap();
        let filler = crate::patch::archive_limits::noise(1024 * 1024);
        // Two blocks for the patched file, the filler's 2049, and a pad
        // with its header up to the 64 MiB mark.
        let pad = vec![0u8; 64 * 1024 * 1024 - 2 * 512 - (1024 * 1024 + 512) - 512];
        let write = |with_second_entry: bool| {
            let mut builder = tar::Builder::new(GzEncoder::new(
                std::fs::File::create(&tgz).unwrap(),
                flate2::Compression::new(6),
            ));
            let mut members: Vec<(&str, &[u8])> = vec![
                ("package/index.js", PATCHED),
                ("package/filler.bin", &filler),
                ("package/pad.bin", &pad),
            ];
            if with_second_entry {
                members.push(("package/index.js", b"original bytes\n"));
            }
            for (name, bytes) in members {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, bytes).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        };
        let rec = record(UUID, "package/index.js");
        let ent = entry("npm", UUID, &rel);

        write(false);
        assert_eq!(verify_vendored_patch_record(root, &ent, &rec).await, Ok(()));
        write(true);
        let bytes = std::fs::read(&tgz).unwrap();
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
        let second_entry = tar.entries().unwrap().last().unwrap().unwrap();
        assert_eq!(second_entry.raw_header_position(), 64 * 1024 * 1024);
        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_artifact_non_canonical".to_string())
        );
    }

    /// Real wheels carry explicit directory entries; the zip reader must
    /// skip them (they are not hashable members) while still verifying the
    /// file members around them.
    #[tokio::test]
    async fn wheel_with_directory_entries_still_verifies() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/pypi/{UUID}/six-1.16.0-py2.py3-none-any.whl");
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/pypi/{UUID}")))
            .await
            .unwrap();
        let abs = root.join(&rel);
        let file = std::fs::File::create(&abs).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.add_directory::<_, ()>("six/", Default::default())
            .unwrap();
        zip.start_file::<_, ()>("six.py", Default::default())
            .unwrap();
        zip.write_all(PATCHED).unwrap();
        zip.finish().unwrap();

        // The dir entry is excluded from the member map entirely…
        let map = read_wheel_to_map(&abs).unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), ["six.py"]);

        // …and end-to-end verification of the file member still passes.
        let rec = record(UUID, "six.py");
        let ent = entry("pypi", UUID, &rel);
        assert!(verify_vendored_patch_record(root, &ent, &rec).await.is_ok());
    }

    /// SECURITY: the inventory per-file size cap fails closed on a single
    /// over-cap file (sparse, so the fixture is free — the cap trips on
    /// `len()` before any bytes are read), and the whole-file hasher
    /// refuses the same over-cap file and non-regular paths with `None`.
    #[tokio::test]
    async fn dir_inventory_size_cap_and_file_hasher_fail_closed() {
        use sha2::{Digest, Sha256};

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("artifact");
        std::fs::create_dir_all(&dir).unwrap();
        let huge = dir.join("huge.bin");
        std::fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_HEALTH_HASH_BYTES + 1)
            .unwrap();

        let err = compute_dir_inventory(&dir).await.unwrap_err();
        assert!(err.contains("exceeds the inventory size cap"), "got: {err}");

        assert_eq!(file_sha256_hex(&huge).await, None, "over-cap file");
        assert_eq!(file_sha256_hex(&dir).await, None, "non-regular path");
        // Positive control: the Nones above are the cap/non-file arms, not
        // general hasher breakage.
        let small = tmp.path().join("small.txt");
        std::fs::write(&small, b"abc").unwrap();
        assert_eq!(
            file_sha256_hex(&small).await.unwrap(),
            hex::encode(Sha256::digest(b"abc"))
        );
    }

    /// SECURITY: the inventory entry cap refuses a tampered artifact dir
    /// with a planted file flood — exactly at the cap still inventories
    /// (no off-by-one shrink), one more file fails closed.
    #[tokio::test]
    async fn dir_inventory_entry_cap_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("artifact");
        std::fs::create_dir_all(&dir).unwrap();
        // More files than the 10,000 the cap was: ansible's wheel unpacks
        // to 21,105.
        for i in 0..10_001 {
            std::fs::File::create(dir.join(format!("f{i}"))).unwrap();
        }
        assert_eq!(compute_dir_inventory(&dir).await.unwrap().len(), 10_001);
        // The cap is the entries one package may hold. Past it the walk
        // fails, by the count it names: shown at a count of files a test
        // can write.
        assert_eq!(MAX_INVENTORY_ENTRIES, 200_000);
        assert_eq!(
            inventory_walk(&dir, false, 10_001).await.unwrap().len(),
            10_001,
            "a dir at exactly the entry cap still inventories"
        );
        let err = inventory_walk(&dir, false, 10_000).await.unwrap_err();
        assert_eq!(err, "artifact dir exceeds 10000 files");
    }

    /// A committed artifact grown past the 512 MiB an artifact is read up
    /// to, whose TAIL is still a valid wheel (zip readers resolve the
    /// archive offset past leading garbage), is not read at all: it is too
    /// large, and the check says how large it is on disk. It was "cannot be
    /// read", which named no limit.
    #[tokio::test]
    async fn oversize_artifact_with_valid_zip_tail_is_too_large() {
        use std::io::{Seek, SeekFrom};

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/pypi/{UUID}/six-1.16.0-py2.py3-none-any.whl");
        tokio::fs::create_dir_all(root.join(format!(".socket/vendor/pypi/{UUID}")))
            .await
            .unwrap();

        // A valid wheel appended after a 512 MiB sparse zero prefix.
        let scratch = root.join("scratch.whl");
        write_whl(&scratch, "six.py", PATCHED);
        let wheel_bytes = std::fs::read(&scratch).unwrap();
        let abs = root.join(&rel);
        let mut file = std::fs::File::create(&abs).unwrap();
        file.set_len(MAX_HEALTH_HASH_BYTES).unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(&wheel_bytes).unwrap();
        drop(file);

        let rec = record(UUID, "six.py");
        let mut ent = entry("pypi", UUID, &rel);
        ent.artifact.sha256 = "0".repeat(64);

        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_artifact_too_large".to_string())
        );
        let health = check_vendored_artifact(root, &ent, &rec).await;
        assert_eq!(
            health,
            ArtifactHealth::Corrupt {
                reason: "vendor_artifact_too_large".to_string()
            }
        );
        assert_eq!(
            describe_artifact_failure(root, &ent, &health)
                .await
                .unwrap(),
            format!(
                "committed artifact {rel} is past the limits archives are read within: it is \
                 513 MiB on disk, over the 512 MiB a committed artifact is read up to \
                 (vendor_artifact_too_large), so its contents were not checked; run \
                 `socket-patch repair` to restore it, then commit it"
            )
        );
    }

    /// The same for a committed npm tarball: one byte more on disk than an
    /// artifact is read up to.
    #[tokio::test]
    async fn a_committed_tarball_larger_on_disk_than_is_read_is_too_large() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let rel = format!(".socket/vendor/npm/{UUID}/x-1.0.0.tgz");
        let tgz = root.join(&rel);
        std::fs::create_dir_all(tgz.parent().unwrap()).unwrap();
        // Sparse: nothing of it is read.
        std::fs::File::create(&tgz)
            .unwrap()
            .set_len(MAX_HEALTH_HASH_BYTES + 1)
            .unwrap();
        let rec = record(UUID, "package/index.js");
        let mut ent = entry("npm", UUID, &rel);
        ent.artifact.sha256 = "ab".repeat(32);

        assert_eq!(
            verify_vendored_patch_record(root, &ent, &rec).await,
            Err("vendor_artifact_too_large".to_string())
        );
        let health = check_vendored_artifact(root, &ent, &rec).await;
        let why = describe_artifact_failure(root, &ent, &health)
            .await
            .unwrap();
        assert!(
            why.contains(
                "is past the limits archives are read within: it is 513 MiB on disk, over the \
                 512 MiB a committed artifact is read up to (vendor_artifact_too_large)"
            ),
            "{why}"
        );
    }
}
