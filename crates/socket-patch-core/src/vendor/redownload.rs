use std::path::Path;

use sha2::{Digest, Sha256};

use crate::manifest::schema::PatchRecord;
use crate::utils::purl::{
    parse_cargo_purl, parse_composer_purl, parse_gem_purl, parse_golang_purl, parse_maven_purl,
};

use super::common::{copy_matches_after_hashes, swap_stage_into_place};
use super::jvm::layout;
use super::service_fetch::{fetch_verified_archive, ServicePolicy, VerifiedArchive};
use super::state::VendorEntry;
use super::{VendorOutcome, VendorServiceConfig, VendorWarning};

fn detail(outcome: VendorOutcome) -> String {
    match outcome {
        // A restore has no older patch to keep: unserved is the plain miss.
        VendorOutcome::Refused { code, detail } if super::is_unserved(code) => {
            format!("{}: {detail}", super::VENDOR_PREBUILT_REQUIRED)
        }
        VendorOutcome::Refused { code, detail } => format!("{code}: {detail}"),
        VendorOutcome::Done { result, .. } => result
            .error
            .unwrap_or_else(|| "artifact download failed".into()),
    }
}

async fn download_archive(
    service: &VendorServiceConfig,
    record: &PatchRecord,
    noun: &str,
    subject: &str,
) -> Result<VerifiedArchive, String> {
    ServicePolicy::Refused
        .settle(
            fetch_verified_archive(service, &record.uuid).await,
            noun,
            subject,
        )
        .map_err(|outcome| detail(*outcome))
}

// Without the ledger's fingerprint no download can be proven to be the
// recorded artifact. A dir copy with no inventory is rebuilt from a fresh
// verified download by re-running the vendoring command; a file artifact
// with no SHA-256 needs a revert first (it reverts every vendored package),
// so the next vendoring run downloads afresh and records a new fingerprint.
fn no_archive_sha256() -> String {
    format!(
        "the ledger has no archive SHA-256; restore it from version control, or {}",
        super::common::REVERT_ALL_AND_REVENDOR
    )
}
const NO_FILE_INVENTORY: &str = "the ledger has no complete file inventory; restore it from \
     version control, or re-run the vendoring command (`socket-patch vendor`, or `scan --mode \
     vendored`) to rebuild it from a verified download";

/// Why [`restore`] refuses this entry before downloading anything: the
/// ledger records nothing to check a fresh download against.
pub(super) fn ledger_blocks_restore(entry: &VendorEntry) -> Option<String> {
    let file_shaped = !super::verify::is_vlt_dir_entry(entry)
        && super::verify::artifact_is_file_shaped(&entry.artifact.path);
    if file_shaped && entry.artifact.sha256.is_empty() {
        return Some(no_archive_sha256());
    }
    if !file_shaped && entry.artifact.file_inventory.is_none() {
        return Some(NO_FILE_INVENTORY.into());
    }
    None
}

/// Why [`restore`] did not restore an entry's artifact, each with what to
/// say of it (`<code>: <detail>` where the backend names a code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreError {
    /// gem: the copy cannot be restored AS IT WAS VENDORED because the
    /// list of the gem's fix names another build for a platform than the
    /// entry records (`vendor_prebuilt_replaced`). Nothing is wrong with
    /// the service or the download: a run that vendors takes the copy
    /// from the list as it is now, which comes with the refusal so that
    /// the run does not ask for it again.
    ListMoved(String, super::gem::FixList),
    /// Every other reason.
    Failed(String),
}

impl RestoreError {
    /// What to say of it.
    pub fn detail(&self) -> &str {
        match self {
            RestoreError::ListMoved(detail, _) | RestoreError::Failed(detail) => detail,
        }
    }
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail())
    }
}

impl From<String> for RestoreError {
    fn from(detail: String) -> Self {
        RestoreError::Failed(detail)
    }
}

impl From<&str> for RestoreError {
    fn from(detail: &str) -> Self {
        RestoreError::Failed(detail.to_string())
    }
}

/// The list of its gem's fix that [`restore`] of `entry` would be refused
/// over because it moved ([`RestoreError::ListMoved`]): what a dry run
/// asks in place of the restore. ONE request, nothing downloaded or
/// written. `None` when the restore would not be refused for that, for
/// every entry that is not a gem vendored as platform gems, and offline.
pub async fn restore_refused_over(
    entry: &VendorEntry,
    record: &PatchRecord,
    service: &VendorServiceConfig,
) -> Option<super::gem::FixList> {
    if !super::gem::follows_list(entry, &record.uuid)
        || super::common::service_offline_conflict(Some(service)).is_some()
    {
        return None;
    }
    let (name, version) = parse_gem_purl(&entry.base_purl)?;
    super::gem::recorded_list_moved(service, &record.uuid, &name, &version, &entry.gem_builds).await
}

/// Restore only the recorded artifact. Project wiring and ledger are never written.
pub async fn restore(
    root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
    service: &VendorServiceConfig,
) -> Result<Vec<VendorWarning>, RestoreError> {
    let restored = restore_with_list(root, entry, record, service).await;
    restored.map(|(warnings, _)| warnings)
}

/// [`restore`], which also hands back the list of the gem's fix it read
/// for a gem vendored as platform gems (`None` for every other entry). A
/// run that goes on to the gem's backend hands it that list, so the copy
/// is restored and then judged by one answer.
pub async fn restore_with_list(
    root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
    service: &VendorServiceConfig,
) -> Result<(Vec<VendorWarning>, Option<super::gem::FixList>), RestoreError> {
    let mut gem_list = None;
    let ecosystem = super::ecosystem_dir_for_purl(&entry.base_purl);
    if ecosystem != Some(layout::ledger_ecosystem(&entry.ecosystem)) {
        return Err("ledger package identity does not match its artifact ecosystem".into());
    }
    // The download would land in (and repair would vouch for) a store this
    // project does not own; see `path::vendor_dir_symlink`.
    if let Some(link) = super::path::vendor_dir_symlink(root, &entry.ecosystem, Some(&entry.uuid)) {
        return Err(format!(
            "vendor_dir_symlink_unsupported: {}",
            super::path::vendor_dir_symlink_detail(&link)
        )
        .into());
    }
    if let Some(outcome) = super::common::service_offline_conflict(Some(service)) {
        return Err(detail(outcome).into());
    }
    // A JVM tree belongs to its build root: repairing from a subproject
    // would restore it where the real build never looks (#428).
    if entry.ecosystem == layout::LEDGER_ECOSYSTEM {
        if let Some(detail) = super::maven_repo::not_build_root(root) {
            return Err(format!("vendor_jvm_shape_unsupported: {detail}").into());
        }
    }
    let artifact = match super::verify::checked_artifact_path(root, entry, record) {
        Ok(path) => path,
        Err(reason)
            if entry.ecosystem == layout::LEDGER_ECOSYSTEM
                && matches!(
                    reason.as_str(),
                    "vendor_artifact_missing" | "vendor_artifact_unreadable"
                ) =>
        {
            root.join(super::jvm::apply::checked_tree_jar_path(
                root,
                entry,
                &record.uuid,
            )?)
        }
        Err(reason) => return Err(reason.into()),
    };
    if crate::utils::containment::linked_level(root, &root.join(&entry.artifact.path)).is_some() {
        return Err("vendor_path_unsafe: artifact path contains a symlink".into());
    }
    if let Some(detail) = ledger_blocks_restore(entry) {
        return Err(detail.into());
    }
    let file_shaped = !super::verify::is_vlt_dir_entry(entry)
        && super::verify::artifact_is_file_shaped(&entry.artifact.path);
    let socket = root.join(".socket");
    tokio::fs::create_dir_all(&socket)
        .await
        .map_err(|e| e.to_string())?;
    let temporary = tempfile::Builder::new()
        .prefix(".artifact-download-")
        .tempdir_in(&socket)
        .map_err(|e| e.to_string())?;
    let stage = temporary.path().join(&entry.artifact.path);
    let uuid_dir = stage.parent().ok_or("artifact has no parent")?;
    let mut warnings = Vec::new();
    // The JVM tree directories the stage holds besides the artifact's own.
    let mut jvm_trees: Vec<String> = Vec::new();
    // A Maven artifact is a tree with its pom, but for the jar that
    // vendored mode keeps for the hub of a Bazel workspace alone: that one
    // is a file of its directory, beside files that are not the artifact.
    let maven_tree = layout::ledger_ecosystem(&entry.ecosystem) == "maven"
        && entry.flavor.as_deref() != Some(super::maven_repo::HUB_FLAVOR);
    if file_shaped {
        let archive = download_archive(
            service,
            record,
            "archive",
            &format!("archive for {}", entry.base_purl),
        )
        .await?;
        if entry.artifact.sha256.is_empty()
            || !hex::encode(Sha256::digest(&archive.bytes))
                .eq_ignore_ascii_case(&entry.artifact.sha256)
        {
            return Err("the downloaded artifact does not match the recorded SHA-256; the existing artifact, lockfiles and ledger were preserved".into());
        }
        if entry
            .artifact
            .size
            .is_some_and(|size| size != archive.bytes.len() as u64)
        {
            return Err("the downloaded artifact does not match the recorded size".into());
        }
        if super::gem::bazel::is_archive(entry) {
            if !super::gem::bazel::carries(archive.bytes.clone(), &record.files).await {
                return Err("the downloaded gem does not carry the patched files".into());
            }
        } else if entry.artifact.path.ends_with(".jar") {
            // A jar is read by name, case and all, by the JVM: the
            // installer-shaped strictness of the wheel reader (ASCII names,
            // no case-colliding pair) refuses obfuscated jars that hold
            // both `a.class` and `A.class`, and its size caps refuse large
            // ones. The record's members are hashed within the jar limits.
            super::verify::verify_jar_bytes_members(&archive.bytes, &record.files).map_err(
                |(tag, why)| format!("{tag}: the downloaded jar cannot be verified: {why}"),
            )?;
        } else {
            let members = if entry.ecosystem == "pypi" {
                super::pypi_distribution::read_members(&archive.bytes, &entry.artifact.path)?
            } else if entry.artifact.path.ends_with(".tgz")
                || entry.artifact.path.ends_with(".tar.gz")
            {
                crate::patch::package::read_archive_bytes_to_map_strict(&archive.bytes)
                    .map_err(|e| e.to_string())?
            } else {
                super::verify::read_zip_bytes_to_map_strict(&archive.bytes)?
            };
            if entry.ecosystem == "pypi" {
                super::pypi_distribution::verify_members(&members, &entry.artifact.path, record)?;
            } else {
                super::verify::verify_member_map(&members, record)?;
            }
        }
        tokio::fs::create_dir_all(uuid_dir)
            .await
            .map_err(|e| e.to_string())?;
        crate::utils::fs::atomic_write_artifact(&stage, &archive.bytes)
            .await
            .map_err(|e| e.to_string())?;
        if maven_tree {
            jvm_trees = restore_maven_metadata(
                root,
                temporary.path(),
                entry,
                record,
                &archive.bytes,
                service,
            )
            .await?;
        }
    } else {
        match entry.ecosystem.as_str() {
            "cargo" => {
                let (name, version) =
                    parse_cargo_purl(&entry.base_purl).ok_or("invalid cargo coordinates")?;
                super::cargo::cargo_service_copy(
                    Some(service),
                    record,
                    &name,
                    &version,
                    &stage,
                    uuid_dir,
                    &mut warnings,
                )
                .await
                .map_err(|outcome| detail(*outcome))?;
            }
            "composer" => {
                let ((namespace, name), _) =
                    parse_composer_purl(&entry.base_purl).ok_or("invalid composer coordinates")?;
                let package = format!("{namespace}/{name}");
                super::composer_lock::composer_service_copy(
                    Some(service),
                    record,
                    &package,
                    &stage,
                    uuid_dir,
                    &mut warnings,
                )
                .await
                .map_err(|outcome| detail(*outcome))?;
                super::composer_lock::mirror_filters::neutralize_or_conflict(
                    &stage,
                    record,
                    &package,
                    &mut warnings,
                )
                .await?;
            }
            "gem" => {
                let (name, version) =
                    parse_gem_purl(&entry.base_purl).ok_or("invalid gem coordinates")?;
                // A gem vendored as platform gems is restored tree by tree,
                // each from the patch the gem's fix names for its platform
                // today, which must be the one the ledger records, and
                // against the digests recorded with it. The fix's list is
                // read once, here: a refusal over it hands it on.
                match entry.gem_builds.as_slice() {
                    [] => super::gem::gem_service_copy(
                        Some(service),
                        record,
                        &name,
                        &stage,
                        uuid_dir,
                        true,
                        &mut warnings,
                    )
                    .await
                    .map_err(|outcome| detail(*outcome))?,
                    builds => {
                        let fix = record.uuid.as_str();
                        let list = super::gem::restore_list(service, fix, &name, &version)
                            .await
                            .map_err(|outcome| detail(*outcome))?;
                        let trees = super::gem::PlatformTrees {
                            gem: &format!("{name}@{version}"),
                            from: super::gem::BuildsFrom::Recorded(builds, &list),
                            standing: super::gem::Standing::Wired,
                            held: Vec::new(),
                        };
                        let copied = super::gem::gem_platform_service_copy(
                            Some(service),
                            record,
                            &name,
                            &trees,
                            None,
                            &stage,
                            uuid_dir,
                            true,
                            &mut warnings,
                        )
                        .await;
                        if let Err(outcome) = copied {
                            let moved = super::gem::is_list_moved(&outcome);
                            let detail = detail(*outcome);
                            return Err(match moved {
                                true => RestoreError::ListMoved(detail, list),
                                false => RestoreError::Failed(detail),
                            });
                        }
                        gem_list = Some(list);
                    }
                }
            }
            "npm" => {
                let (name, version) = super::npm_common::parse_npm_purl(&entry.base_purl)
                    .ok_or("invalid npm coordinates")?;
                super::npm_dir::try_service_dir(
                    &entry.base_purl,
                    record,
                    service,
                    &stage,
                    &name,
                    &version,
                    &mut warnings,
                )
                .await
                .map_err(|outcome| detail(*outcome))?;
                super::npm_dir::apply_transforms(&stage, &name, &version)
                    .await
                    .map_err(|outcome| detail(*outcome))?;
            }
            "golang" => {
                let (module, version) =
                    parse_golang_purl(&entry.base_purl).ok_or("invalid Go coordinates")?;
                let archive = download_archive(
                    service,
                    record,
                    "module zip",
                    &format!("module zip for {module}"),
                )
                .await?;
                let prefix = format!("{module}@{version}/");
                tokio::fs::create_dir_all(&stage)
                    .await
                    .map_err(|e| e.to_string())?;
                super::registry_fetch::extract_on_blocking_pool(
                    archive.bytes,
                    &stage,
                    move |bytes, dest| {
                        super::registry_fetch::extract_zip_with_prefix(bytes, dest, &prefix)
                    },
                )
                .await?;
                crate::patch::redirect::golang_local::ensure_module_go_mod(&stage, &module)
                    .await
                    .map_err(|e| e.to_string())?;
                if !copy_matches_after_hashes(&stage, &record.files).await {
                    return Err("server module does not carry the patched files".into());
                }
            }
            _ => return Err(format!("unsupported artifact ecosystem {}", entry.ecosystem).into()),
        }
        {
            let inventory = entry
                .artifact
                .file_inventory
                .as_ref()
                .ok_or(NO_FILE_INVENTORY)?;
            let uuid = (entry.ecosystem == "cargo").then_some(entry.uuid.as_str());
            super::verify::verify_dir_inventory(&stage, inventory, uuid).await?;
        }
    }
    if maven_tree {
        let target = artifact.parent().ok_or("artifact has no parent")?;
        tokio::fs::create_dir_all(target.parent().ok_or("artifact tree has no parent")?)
            .await
            .map_err(|e| e.to_string())?;
        swap_stage_into_place(uuid_dir, target)
            .await
            .map_err(|e| e.to_string())?;
        // A mixed root's other tree (the Gradle one beside the Maven jar).
        for rel in &jvm_trees {
            let (stage_dir, target) = (temporary.path().join(rel), root.join(rel));
            if stage_dir == uuid_dir || !stage_dir.is_dir() {
                continue;
            }
            // Same guard as the artifact's own path: never swap a tree
            // reached through a link (the swap deletes what it replaces).
            if crate::utils::containment::linked_level(root, &root.join(rel)).is_some() {
                return Err("vendor_path_unsafe: artifact path contains a symlink".into());
            }
            tokio::fs::create_dir_all(target.parent().ok_or("tree has no parent")?)
                .await
                .map_err(|e| e.to_string())?;
            swap_stage_into_place(&stage_dir, &target)
                .await
                .map_err(|e| e.to_string())?;
        }
        if entry.ecosystem == layout::LEDGER_ECOSYSTEM {
            restore_jvm_owned_files(root, entry).await?;
        }
    } else {
        if let Some(parent) = artifact.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| e.to_string())?;
        }
        let original_uuid =
            super::path::vendor_uuid_dir_rel("npm", &entry.uuid).map(|rel| root.join(rel));
        if let Some(original) = &original_uuid {
            if let Some(warning) =
                super::vlt_lock::keep_vlt_links(entry, original, temporary.path()).await
            {
                warnings.push(warning);
            }
        }
        // A gem vendored as platform gems is finished as on every path
        // that places its trees, before they are moved in: the uuid dir's
        // metadata (a write that fails is a warning), then git's word on
        // the commit. Refused, the copy is as it was.
        if entry.ecosystem == "gem" && !file_shaped && !entry.gem_tree_platforms().is_empty() {
            let copy_rel = entry.artifact.path.replace('\\', "/");
            let placing = super::gem::CopyStep::Placing(&stage);
            let finished =
                super::gem::finish_platform_copy(root, &copy_rel, placing, false, &mut warnings);
            if let Err(refusal) = finished.await {
                if let Some(real_uuid_dir) = artifact.parent() {
                    super::gem::remove_metadata_alone(real_uuid_dir).await;
                }
                return Err(detail(refusal).into());
            }
        }
        let swapped = if file_shaped {
            let result = tokio::fs::rename(&stage, &artifact).await;
            if result.is_ok() {
                crate::utils::durability::moved(&stage, &artifact);
            }
            result
        } else {
            swap_stage_into_place(&stage, &artifact).await
        };
        if let Err(error) = swapped {
            if let Some(rel) = super::path::vendor_uuid_dir_rel("npm", &entry.uuid) {
                let _ =
                    super::vlt_lock::keep_vlt_links(entry, &temporary.path().join(rel), root).await;
            }
            return Err(error.to_string().into());
        }
    }
    restore_npm_uuid_metadata(entry, root)
        .await
        .map_err(|e| format!("cannot restore the vendored dir's git metadata: {e}"))?;
    // The restored uuid dir needs its `.gitignore` / `.gitattributes`
    // again, or a `*.whl` / LFS rule catches the wheel (#1572).
    if entry.ecosystem == "pypi" {
        if let Some(rel) = super::path::vendor_uuid_dir_rel("pypi", &entry.uuid) {
            super::pypi::restore_uuid_metadata(&root.join(rel))
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    // Likewise a gem committed as its archive: only the artifact was
    // swapped in from the stage.
    if entry.ecosystem == "gem" && super::gem::bazel::is_archive(entry) {
        if let Some(rel) = super::path::vendor_uuid_dir_rel("gem", &entry.uuid) {
            super::gem::restore_uuid_metadata(&root.join(rel))
                .await
                .map_err(|e| format!("cannot restore the vendored dir's git metadata: {e}"))?;
        }
    }
    // The jar that vendored mode keeps for the hub of a Bazel workspace
    // alone is one file of a directory that is a repository: the stage held
    // the jar, and a directory that was lost whole needs the rest.
    if entry.flavor.as_deref() == Some(super::maven_repo::HUB_FLAVOR) {
        super::maven_repo::restore_hub_files(root, entry).await?;
    }
    Ok((warnings, gem_list))
}

/// Rewrite an npm-family entry's `<uuid>/.gitignore` and
/// `<uuid>/.gitattributes` when absent or changed: neither is part of the
/// artifact, so repairing them is no rebuild. Every npm flavor (npm, pnpm,
/// yarn, bun, vlt) commits its artifact under that uuid dir, and only these
/// two files keep a repository's `*.tgz` ignore or `filter=lfs` rule off it
/// (#1581). `Ok(true)` when either was rewritten; a no-op for other
/// ecosystems, and for a vendor dir reached through a symlink, which may
/// be another project's store (see `path::vendor_dir_symlink`).
pub async fn restore_npm_uuid_metadata(entry: &VendorEntry, root: &Path) -> std::io::Result<bool> {
    if entry.ecosystem != "npm"
        || super::path::vendor_dir_symlink(root, "npm", Some(&entry.uuid)).is_some()
    {
        return Ok(false);
    }
    let Some(uuid_dir) = super::path::vendor_uuid_dir_rel("npm", &entry.uuid) else {
        return Err(std::io::Error::other(format!(
            "`{}` is not a canonical patch uuid",
            entry.uuid
        )));
    };
    super::npm_dir::restore_uuid_metadata(&root.join(uuid_dir)).await
}

/// Would git commit an npm-family entry's artifact and its uuid-dir
/// metadata? Asked after repair rewrote them, since a rule the
/// `<uuid>/.gitignore` cannot override (`.socket/`) still drops them from
/// the next commit. `Err((code, detail))` is the `vendor_artifact_gitignored`
/// refusal `vendor` gives; `Ok(Some(warning))` means git could not answer.
pub async fn npm_artifact_commit_check(
    entry: &VendorEntry,
    root: &Path,
) -> Result<Option<VendorWarning>, (&'static str, String)> {
    // git cannot answer past a symlinked vendor dir, which `vendor`
    // refuses anyway (`vendor_dir_symlink_unsupported`).
    if entry.ecosystem != "npm"
        || super::path::vendor_dir_symlink(root, "npm", Some(&entry.uuid)).is_some()
    {
        return Ok(None);
    }
    let Some(uuid_dir) = super::path::vendor_uuid_dir_rel("npm", &entry.uuid) else {
        return Ok(None);
    };
    // A directory artifact (vlt) is probed as a directory, so a rule that
    // ignores it whole is seen.
    let artifact = if super::verify::is_vlt_dir_entry(entry)
        || !super::verify::artifact_is_file_shaped(&entry.artifact.path)
    {
        format!("{}/", entry.artifact.path.trim_end_matches('/'))
    } else {
        entry.artifact.path.clone()
    };
    let paths = [
        artifact,
        format!("{uuid_dir}/.gitignore"),
        format!("{uuid_dir}/.gitattributes"),
    ];
    match super::npm_dir::gitignore_probe(root, &paths).await {
        Ok(Some(rules)) => Err((
            super::npm_dir::GITIGNORED,
            super::npm_dir::gitignored_detail(&paths[0], &rules),
        )),
        Ok(None) => Ok(None),
        Err(why) => Ok(Some(VendorWarning::new(
            super::npm_dir::GITIGNORE_UNCHECKED,
            super::npm_dir::gitignore_unchecked_detail(&paths[0], &why),
        ))),
    }
}

/// Stage the entry's whole recorded JVM tree under `stage_root` from the
/// verified jar and freshly downloaded, checksum-verified upstream files,
/// re-planned through the project's builds (both halves of a mixed root).
/// Returns the staged tree directories (project-relative).
async fn restore_maven_metadata(
    root: &Path,
    stage_root: &Path,
    entry: &VendorEntry,
    record: &PatchRecord,
    jar: &[u8],
    service: &VendorServiceConfig,
) -> Result<Vec<String>, String> {
    let (group, artifact, version) =
        parse_maven_purl(&entry.base_purl).ok_or("invalid Maven coordinates")?;
    let empty_cache = stage_root.join("upstream");
    let pom = super::maven_repo::acquire_jvm_metadata(
        &empty_cache,
        &group,
        &artifact,
        &version,
        "pom",
        Some(service),
    )
    .await?;
    let target = stage_root.join(&entry.artifact.path);
    if entry.ecosystem == "maven" {
        super::maven_repo::write_maven_artifact(
            target.parent().ok_or("artifact has no parent")?,
            &format!("{artifact}-{version}.jar"),
            jar,
            &format!("{artifact}-{version}.pom"),
            &pom,
        )
        .await?;
        return Ok(Vec::new());
    }
    let module = if entry
        .wiring
        .iter()
        .any(|w| w.kind == super::jvm::TREE_KIND && w.file.ends_with(".module"))
    {
        Some(
            super::maven_repo::acquire_jvm_metadata(
                &empty_cache,
                &group,
                &artifact,
                &version,
                "module",
                Some(service),
            )
            .await?,
        )
    } else {
        None
    };
    // The classifier artifacts the tree recorded (#533), downloaded again
    // and checked against their upstream checksums.
    let mut extras = Vec::new();
    let gradle_tree = format!("{}/", super::jvm::layout::GRADLE_TREE);
    for w in entry
        .wiring
        .iter()
        .filter(|w| w.kind == super::jvm::TREE_KIND && w.file.starts_with(&gradle_tree))
    {
        let name = w.file.rsplit('/').next().unwrap_or_default();
        let Some(rest) = name.strip_prefix(&format!("{artifact}-{version}-")) else {
            continue;
        };
        let Some((classifier, extension)) = rest.rsplit_once('.') else {
            continue;
        };
        if extras
            .iter()
            .any(|x: &super::jvm::ExtraArtifact| x.classifier == classifier)
        {
            continue;
        }
        let gav = (group.to_string(), artifact.to_string(), version.to_string());
        let bytes = super::maven_repo::acquire_jvm_artifact(
            &super::maven_repo::LocalSources::none(),
            &gav,
            Some(classifier),
            extension,
            Some(service),
        )
        .await?;
        extras.push(super::jvm::ExtraArtifact {
            classifier: classifier.to_string(),
            extension: extension.to_string(),
            bytes,
        });
    }
    let patched: Vec<String> = record.files.keys().cloned().collect();
    let reader = super::jvm::apply::ProjectReader::new(root);
    let read = |rel: &str| {
        if rel.starts_with(".socket/vendor/") {
            None
        } else {
            reader.read(rel)
        }
    };
    let list = |dir: &str| reader.list(dir);
    // Re-planned through every build the root holds (#395).
    let shape = super::jvm::detect(&read, &list);
    let enabled = !entry
        .wiring
        .iter()
        .any(|w| super::jvm::op_of(w) == "config_none");
    let recorded = |rel: &str| {
        entry
            .wiring
            .iter()
            .find(|w| w.kind == super::jvm::TREE_KIND && w.file == rel)
            .and_then(|w| w.new.as_ref())
            .and_then(serde_json::Value::as_str)
    };
    let recorded_files = entry
        .wiring
        .iter()
        .filter(|w| w.kind == super::jvm::TREE_KIND)
        .count();
    // A suffixed pom is the upstream one with its version suffixed and,
    // when its parents name the pom's version, what it inherits from them
    // declared at the base version. Most entries are reproduced without
    // the parents, so those are downloaded only when the pom is not.
    let mut parents: Option<Vec<Vec<u8>>> = None;
    let tree = loop {
        let patch = super::jvm::JvmPatch {
            group_id: &group,
            artifact_id: &artifact,
            version: &version,
            uuid: &record.uuid,
            jar,
            upstream_pom: &pom,
            upstream_parents: parents.as_deref(),
            upstream_module: module.as_deref(),
            extra_artifacts: &extras,
            patched_members: &patched,
        };
        let plan = super::jvm::plan_with_config(shape, &read, &list, &patch, enabled)
            .map_err(|e| e.detail)?;
        if reader.escaped().is_some() {
            return Err("Maven project path escapes the checkout".into());
        }
        let tree: Vec<_> = plan.writes.into_iter().filter(|w| w.tree).collect();
        let mismatch = if tree.len() != recorded_files {
            Some("download did not reproduce the complete recorded JVM tree")
        } else if tree.iter().any(|w| recorded(&w.rel).is_none()) {
            Some("download produced an unrecorded JVM tree file")
        } else if tree
            .iter()
            .any(|w| recorded(&w.rel) != Some(hex::encode(Sha256::digest(&w.bytes)).as_str()))
        {
            Some("downloaded JVM metadata does not match the recorded tree")
        } else {
            None
        };
        match mismatch {
            None => break tree,
            Some(why) if parents.is_none() => {
                let chain = super::maven_repo::upstream_parent_chain(
                    &pom,
                    &super::maven_repo::LocalSources::none(),
                    Some(service),
                )
                .await;
                match chain {
                    Ok(chain) => parents = Some(chain),
                    Err(_) => return Err(why.into()),
                }
            }
            Some(why) => return Err(why.into()),
        }
    };
    let mut dirs: Vec<String> = tree
        .iter()
        .filter_map(|w| w.rel.rsplit_once('/').map(|(d, _)| d.to_string()))
        .collect();
    dirs.sort();
    dirs.dedup();
    for write in tree {
        let path = stage_root.join(&write.rel);
        tokio::fs::create_dir_all(path.parent().ok_or("tree file has no parent")?)
            .await
            .map_err(|e| e.to_string())?;
        crate::utils::fs::atomic_write_artifact(&path, &write.bytes)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(dirs)
}

/// The owned files a Gradle tree needs beside its directory: the derived
/// `maven-metadata.xml` (recomputed from the committed index) and the
/// `.gitattributes` / tree-root `.gitignore` the entry created, rewritten
/// when missing. Needs no
/// download, so `repair` also runs it for a healthy entry.
pub async fn restore_jvm_owned_files(root: &Path, entry: &VendorEntry) -> Result<(), String> {
    use super::jvm::gradle;
    let Some((group, artifact, _)) = parse_maven_purl(&entry.base_purl) else {
        return Ok(());
    };
    let reader = super::jvm::apply::ProjectReader::new(root);
    let read = |rel: &str| reader.read(rel);
    let mut wanted: Vec<(String, String)> = Vec::new();
    if entry
        .wiring
        .iter()
        .any(|w| w.kind == super::jvm::DERIVED_METADATA_KIND)
    {
        if let Some(text) = gradle::derived_metadata_of(&read, &group, &artifact) {
            wanted.push((gradle::derived_metadata_rel(&group, &artifact), text));
        }
    }
    let created = |rel: &str| {
        entry.wiring.iter().any(|w| {
            w.kind == super::jvm::OWNED_FILE_KIND
                && w.file == rel
                && super::jvm::op_of(w) == "create"
        })
    };
    for rel in [gradle::GITATTRIBUTES_REL, gradle::SCRIPT_GITATTRIBUTES_REL] {
        if created(rel) {
            wanted.push((rel.to_string(), "* -text\n".to_string()));
        }
    }
    for rel in [
        gradle::GITIGNORE_REL,
        super::jvm::maven_reactor::GITIGNORE_REL,
    ] {
        if created(rel) {
            wanted.push((
                rel.to_string(),
                super::jvm::coursier_tree::GITIGNORE.to_string(),
            ));
        }
    }
    if created(gradle::VENDOR_GITATTRIBUTES_REL) {
        wanted.push((
            gradle::VENDOR_GITATTRIBUTES_REL.to_string(),
            format!("{}\n", gradle::VENDOR_GITATTRIBUTES_LINE),
        ));
    }
    for (rel, text) in wanted {
        let current = read(&rel);
        if current
            .as_deref()
            .is_some_and(|c| crate::utils::line_endings::eol_eq(c, text.as_bytes()))
        {
            continue;
        }
        // Only a missing file is ours to write; an edited one stays.
        if current.is_some() || reader.escaped().is_some() {
            continue;
        }
        let path = root.join(&rel);
        tokio::fs::create_dir_all(path.parent().ok_or("owned file has no parent")?)
            .await
            .map_err(|e| e.to_string())?;
        crate::utils::fs::atomic_write_bytes_preserving_mode(&path, text.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::vendor::state::VendorArtifact;
    use crate::vendor::test_support::{mount_granted, service_cfg, tree_snapshot};
    use crate::vendor::VendorSource;
    use std::collections::HashMap;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    fn record() -> PatchRecord {
        serde_json::from_value(serde_json::json!({
            "uuid": UUID, "exportedAt": "2026-09-30T00:00:00Z",
            "files": {"index.js": {"beforeHash": "before", "afterHash": compute_git_sha256_from_bytes(b"patched")}},
            "vulnerabilities": {}, "description": "", "license": "", "tier": ""
        })).unwrap()
    }

    fn tgz(prefix: &str, extra: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut tar = tar::Builder::new(Vec::new());
        for (name, bytes) in [("index.js", b"patched".as_slice()), ("extra", extra)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, format!("{prefix}/{name}"), bytes)
                .unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar.into_inner().unwrap()).unwrap();
        gz.finish().unwrap()
    }

    fn entry(bytes: &[u8]) -> VendorEntry {
        VendorEntry {
            detached: true,
            record: Some(record()),
            flavor: Some("npm".into()),
            ..VendorEntry::new(
                "npm".into(),
                "pkg:npm/example@1.0.0".into(),
                UUID.into(),
                VendorArtifact {
                    path: format!(".socket/vendor/npm/{UUID}/example-1.0.0.tgz"),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    size: Some(bytes.len() as u64),
                    platform_locked: None,
                    file_inventory: None,
                    yarn_berry10c0: None,
                },
                Vec::new(),
            )
        }
    }

    #[tokio::test]
    async fn repair_redownloads_exact_bytes_without_changing_wiring_or_ledger() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"original unpatched member");
        let entry = entry(&bytes);
        let path = root.path().join(&entry.artifact.path);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, b"corrupt").await.unwrap();
        tokio::fs::write(root.path().join("package-lock.json"), b"original lock")
            .await
            .unwrap();
        tokio::fs::write(
            root.path().join(".socket/vendor/state.json"),
            serde_json::to_vec(&entry).unwrap(),
        )
        .await
        .unwrap();
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, UUID, "example-1.0.0.tgz", &bytes).await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        restore(root.path(), &entry, &record(), &cfg).await.unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), bytes);
        assert_eq!(
            tokio::fs::read(root.path().join("package-lock.json"))
                .await
                .unwrap(),
            b"original lock"
        );
        assert_eq!(
            tokio::fs::read(root.path().join(".socket/vendor/state.json"))
                .await
                .unwrap(),
            serde_json::to_vec(&entry).unwrap()
        );
        tokio::fs::remove_file(&path).await.unwrap();
        restore(root.path(), &entry, &record(), &cfg).await.unwrap();
        assert_eq!(tokio::fs::read(path).await.unwrap(), bytes);
    }

    /// #1581: a redownloaded npm tarball gets its `<uuid>/.gitignore` and
    /// `.gitattributes` back, or a `*.tgz` ignore or `filter=lfs` rule
    /// drops the repaired bytes from the next commit.
    #[tokio::test]
    async fn npm_redownload_restores_the_uuid_metadata() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"original unpatched member");
        let entry = entry(&bytes);
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, UUID, "example-1.0.0.tgz", &bytes).await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        restore(root.path(), &entry, &record(), &cfg).await.unwrap();
        let uuid_dir = root.path().join(format!(".socket/vendor/npm/{UUID}"));
        assert_eq!(
            tokio::fs::read_to_string(uuid_dir.join(".gitignore"))
                .await
                .unwrap(),
            super::super::npm_dir::UUID_GITIGNORE
        );
        assert_eq!(
            tokio::fs::read_to_string(uuid_dir.join(".gitattributes"))
                .await
                .unwrap(),
            super::super::npm_dir::UUID_GITATTRIBUTES
        );
    }

    /// #1581: the pre-#1541 `* -text` file is upgraded, a current one is
    /// left alone, and other ecosystems are not touched.
    #[tokio::test]
    async fn npm_uuid_metadata_upgrades_a_legacy_gitattributes() {
        let root = tempfile::tempdir().unwrap();
        let mut entry = entry(b"tgz");
        let uuid_dir = root.path().join(format!(".socket/vendor/npm/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(
            uuid_dir.join(".gitignore"),
            super::super::npm_dir::UUID_GITIGNORE,
        )
        .await
        .unwrap();
        tokio::fs::write(
            uuid_dir.join(".gitattributes"),
            super::super::npm_dir::LEGACY_UUID_GITATTRIBUTES,
        )
        .await
        .unwrap();
        assert!(restore_npm_uuid_metadata(&entry, root.path())
            .await
            .unwrap());
        assert_eq!(
            tokio::fs::read_to_string(uuid_dir.join(".gitattributes"))
                .await
                .unwrap(),
            super::super::npm_dir::UUID_GITATTRIBUTES
        );
        assert!(!restore_npm_uuid_metadata(&entry, root.path())
            .await
            .unwrap());

        entry.ecosystem = "cargo".into();
        tokio::fs::remove_dir_all(&uuid_dir).await.unwrap();
        assert!(!restore_npm_uuid_metadata(&entry, root.path())
            .await
            .unwrap());
        assert!(!uuid_dir.exists());
    }

    /// #1581: after repair, a `.socket/` rule the `<uuid>/.gitignore`
    /// cannot override is the `vendor_artifact_gitignored` refusal, while a
    /// file rule such as `*.tgz` is overridden.
    #[tokio::test]
    async fn npm_commit_check_refuses_only_an_unoverridable_rule() {
        if crate::utils::process::resolve_tool("git").is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let entry = entry(b"tgz");
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(root.path())
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        let uuid_dir = root.path().join(format!(".socket/vendor/npm/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(root.path().join(&entry.artifact.path), b"tgz")
            .await
            .unwrap();
        restore_npm_uuid_metadata(&entry, root.path())
            .await
            .unwrap();

        tokio::fs::write(
            root.path().join(".gitignore"),
            "*.tgz
",
        )
        .await
        .unwrap();
        assert!(matches!(
            npm_artifact_commit_check(&entry, root.path()).await,
            Ok(None)
        ));

        tokio::fs::write(
            root.path().join(".gitignore"),
            ".socket/
",
        )
        .await
        .unwrap();
        let (code, detail) = npm_artifact_commit_check(&entry, root.path())
            .await
            .unwrap_err();
        assert_eq!(code, "vendor_artifact_gitignored");
        assert!(detail.contains(&entry.artifact.path), "{detail}");
    }

    /// #664: through a linked eco dir repair neither writes the other
    /// store's uuid metadata nor asks git, which cannot answer past a link.
    #[cfg(unix)]
    #[tokio::test]
    async fn linked_vendor_dir_skips_uuid_metadata_and_commit_check() {
        if crate::utils::process::resolve_tool("git").is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        assert!(std::process::Command::new("git")
            .arg("-C")
            .arg(root.path())
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        let shared = tempfile::tempdir().unwrap();
        let entry = entry(b"tgz");
        tokio::fs::create_dir_all(root.path().join(".socket/vendor"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(shared.path(), root.path().join(".socket/vendor/npm")).unwrap();
        tokio::fs::create_dir_all(shared.path().join(UUID))
            .await
            .unwrap();

        assert!(!restore_npm_uuid_metadata(&entry, root.path())
            .await
            .unwrap());
        assert!(!shared.path().join(UUID).join(".gitignore").exists());
        assert!(matches!(
            npm_artifact_commit_check(&entry, root.path()).await,
            Ok(None)
        ));
    }

    /// #664: repair never downloads into a linked eco dir, whose target
    /// may be another project's vendor store.
    #[cfg(unix)]
    #[tokio::test]
    async fn linked_vendor_dir_refuses_without_downloading() {
        let root = tempfile::tempdir().unwrap();
        let shared = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"pinned");
        let entry = entry(&bytes);
        tokio::fs::create_dir_all(root.path().join(".socket/vendor"))
            .await
            .unwrap();
        std::os::unix::fs::symlink(shared.path(), root.path().join(".socket/vendor/npm")).unwrap();
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, UUID, "example-1.0.0.tgz", &bytes).await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        let error = restore(root.path(), &entry, &record(), &cfg)
            .await
            .unwrap_err();
        assert!(
            error.detail().starts_with("vendor_dir_symlink_unsupported"),
            "{error}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(std::fs::read_dir(shared.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn missing_archive_digest_refuses_without_downloading_or_mutating() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"pinned");
        let mut entry = entry(&bytes);
        entry.artifact.sha256.clear();
        let path = root.path().join(&entry.artifact.path);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, b"existing").await.unwrap();
        let before = tree_snapshot(root.path());
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, UUID, "example-1.0.0.tgz", &bytes).await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        let error = restore(root.path(), &entry, &record(), &cfg)
            .await
            .unwrap_err();
        assert!(error.detail().contains("no archive SHA-256"), "{error}");
        assert!(
            error
                .detail()
                .contains(super::super::common::REVERT_ALL_AND_REVENDOR),
            "the refusal names the remedy that records a new fingerprint: {error}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(tree_snapshot(root.path()), before);
    }

    #[tokio::test]
    async fn changed_archive_and_missing_service_preserve_the_existing_tree() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"pinned");
        let entry = entry(&bytes);
        let path = root.path().join(&entry.artifact.path);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(path, b"corrupt but recoverable")
            .await
            .unwrap();
        let before = tree_snapshot(root.path());
        let server = wiremock::MockServer::start().await;
        mount_granted(
            &server,
            UUID,
            "example-1.0.0.tgz",
            &tgz("package", b"different unpatched content"),
        )
        .await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        assert!(restore(root.path(), &entry, &record(), &cfg)
            .await
            .unwrap_err()
            .detail()
            .contains("recorded SHA-256"));
        assert_eq!(tree_snapshot(root.path()), before);
        server.reset().await;
        crate::vendor::test_support::mount_503(&server).await;
        assert!(restore(root.path(), &entry, &record(), &cfg).await.is_err());
        assert_eq!(tree_snapshot(root.path()), before);
        let offline = service_cfg(&server.uri(), VendorSource::Service, true);
        server.reset().await;
        assert!(restore(root.path(), &entry, &record(), &offline)
            .await
            .is_err());
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(tree_snapshot(root.path()), before);
    }

    #[tokio::test]
    async fn recorded_digest_cannot_override_patch_member_verification() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"pinned");
        let entry = entry(&bytes);
        let mut record = record();
        record.files.get_mut("index.js").unwrap().after_hash =
            compute_git_sha256_from_bytes(b"different patch");
        let server = wiremock::MockServer::start().await;
        mount_granted(&server, UUID, "example-1.0.0.tgz", &bytes).await;
        assert!(restore(
            root.path(),
            &entry,
            &record,
            &service_cfg(&server.uri(), VendorSource::Service, false)
        )
        .await
        .unwrap_err()
        .detail()
        .contains("hash_mismatch"));
        assert!(!root.path().join(&entry.artifact.path).exists());
    }

    #[tokio::test]
    async fn directory_repair_keeps_the_recorded_inventory() {
        let root = tempfile::tempdir().unwrap();
        let bytes = tgz("package", b"pinned");
        let mut entry = entry(&bytes);
        entry.ecosystem = "composer".into();
        entry.base_purl = "pkg:composer/example/library@1.0.0".into();
        entry.flavor = None;
        entry.artifact.path = format!(".socket/vendor/composer/{UUID}/example-library");
        entry.artifact.sha256.clear();
        entry.artifact.size = None;
        entry.artifact.file_inventory = Some(
            HashMap::from([
                ("index.js".into(), hex::encode(Sha256::digest(b"patched"))),
                ("extra".into(), hex::encode(Sha256::digest(b"pinned"))),
            ])
            .into_iter()
            .collect(),
        );
        let path = root.path().join(&entry.artifact.path);
        tokio::fs::create_dir_all(&path).await.unwrap();
        tokio::fs::write(path.join("index.js"), b"broken")
            .await
            .unwrap();
        let before = tree_snapshot(root.path());
        let server = wiremock::MockServer::start().await;
        for (extra, expected_ok) in [(b"changed".as_slice(), false), (b"pinned".as_slice(), true)] {
            server.reset().await;
            let archive = super::super::common::write_zip_entries(&[
                ("package/index.js".into(), b"patched".to_vec(), 0o644),
                ("package/extra".into(), extra.to_vec(), 0o644),
            ])
            .unwrap();
            mount_granted(&server, UUID, "dist.zip", &archive).await;
            let result = restore(
                root.path(),
                &entry,
                &record(),
                &service_cfg(&server.uri(), VendorSource::Service, false),
            )
            .await;
            assert_eq!(result.is_ok(), expected_ok, "{result:?}");
            if !expected_ok {
                assert_eq!(tree_snapshot(root.path()), before);
            }
        }
        assert_eq!(
            tokio::fs::read(path.join("extra")).await.unwrap(),
            b"pinned"
        );
        let before = tree_snapshot(root.path());
        entry.artifact.file_inventory = None;
        server.reset().await;
        let error = restore(
            root.path(),
            &entry,
            &record(),
            &service_cfg(&server.uri(), VendorSource::Service, false),
        )
        .await
        .unwrap_err();
        assert!(
            error.detail().contains("no complete file inventory"),
            "{error}"
        );
        assert!(
            error.detail().contains("re-run the vendoring command"),
            "the refusal names the remedy that rebuilds the copy: {error}"
        );
        assert!(
            !error.detail().contains("--revert"),
            "no revert is needed for a dir copy: {error}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(tree_snapshot(root.path()), before);
        entry.ecosystem = "npm".into();
        assert!(restore(
            root.path(),
            &entry,
            &record(),
            &service_cfg(&server.uri(), VendorSource::Service, false)
        )
        .await
        .unwrap_err()
        .detail()
        .contains("identity"));
        assert_eq!(tree_snapshot(root.path()), before);
    }
    #[tokio::test]
    async fn go_restore_uses_shared_service_policy_without_mutating_the_tree() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let root = tempfile::tempdir().unwrap();
        let mut entry = entry(b"unused");
        entry.ecosystem = "golang".into();
        entry.base_purl = "pkg:golang/example.com/library@v1.0.0".into();
        entry.flavor = None;
        entry.artifact.path = format!(".socket/vendor/golang/{UUID}/example.com/library@v1.0.0");
        entry.artifact.sha256.clear();
        entry.artifact.size = None;
        entry.artifact.file_inventory = Some(Default::default());
        let copy = root.path().join(&entry.artifact.path);
        tokio::fs::create_dir_all(&copy).await.unwrap();
        tokio::fs::write(copy.join("index.js"), b"existing bytes")
            .await
            .unwrap();
        tokio::fs::write(root.path().join("go.mod"), b"module consumer\n")
            .await
            .unwrap();
        let before = tree_snapshot(root.path());
        let server = wiremock::MockServer::start().await;
        let cfg = service_cfg(&server.uri(), VendorSource::Service, false);
        for (status, expected) in [
            (
                "pending_build",
                "vendor_prebuilt_required: prebuilt module zip is still building",
            ),
            (
                "not_found",
                "vendor_prebuilt_required: prebuilt module zip unavailable",
            ),
            (
                "transport",
                "vendor_prebuilt_required: patch service request failed",
            ),
            ("tampered", "vendor_prebuilt_integrity_mismatch"),
        ] {
            server.reset().await;
            if status == "transport" {
                crate::vendor::test_support::mount_503(&server).await;
            } else if status == "tampered" {
                mount_granted(&server, UUID, "v1.0.0.zip", b"promised bytes").await;
                Mock::given(method("GET"))
                    .and(path(format!("/serve/{UUID}/v1.0.0.zip")))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_bytes(b"different bytes".to_vec()),
                    )
                    .with_priority(1)
                    .mount(&server)
                    .await;
            } else {
                Mock::given(method("POST"))
                    .and(path(crate::vendor::test_support::PACKAGE_PATH))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "results": { UUID: { "status": status } }
                    })))
                    .mount(&server)
                    .await;
            }
            let error = restore(root.path(), &entry, &record(), &cfg)
                .await
                .unwrap_err();
            assert!(error.detail().contains(expected), "{status}: {error}");
            assert_eq!(tree_snapshot(root.path()), before, "{status}");
        }
    }
}
