//! One project root's hosted redirect over an in-memory file set: the
//! shared engine ([`crate::hosted::engine`]) over a
//! [`ProjectView::Memory`], split at the two provider round-trips the
//! engine batches across roots (wheel metadata, then patch records).
//! Everything that needs the host machine (the apply lock, vendored
//! takeover reverts, stale install probes, VEX, telemetry, subprocesses) is
//! left out; a vendored takeover is refused instead of performed.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::api::types::PackageVendorResult;
use crate::formats::cargo::source_replacement::CratesIoSource;
use crate::hosted::engine::{
    self, Candidate, CandidateFiles, Refusal, RewriteOptions, SkippedPatch,
};
use crate::hosted::npm_manifest::HostedNpmArtifact;
use crate::patch::redirect::npmrc::OuterAllowRemote;
use crate::patch::redirect::yarnrc::OuterYarnMirror;
use crate::utils::purl::strip_purl_qualifiers;
use crate::vendor::lock_inventory::{MemoryEntry, MemoryProject, ProjectView};
use crate::vendor::VendorState;

use super::select::VENDOR_STATE_REL;

/// Skip reason / warning code for a candidate the disk flow would migrate
/// from vendored to hosted (the migration reverts committed wiring, which
/// the in-memory engine does not do).
pub(crate) const VENDORED_TAKEOVER_UNSUPPORTED: &str = "vendored_takeover_unsupported_in_memory";

/// The engine-level options the per-root stages read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StageOptions {
    pub(crate) dry_run: bool,
    pub(crate) pipenv_major: Option<u32>,
    pub(crate) trust_lockfile_config: bool,
    pub(crate) npm_allow_remote_config: bool,
}

/// The vendored ledger's entries (the disk `vendor::load_state` parse,
/// including its legacy `{mode}`-only shape); `None` when absent or
/// unreadable.
pub(crate) fn vendored_entries(project: &MemoryProject) -> Option<VendorState> {
    let bytes: Vec<u8> = match project.get(VENDOR_STATE_REL)? {
        MemoryEntry::Text(text) => text.as_bytes().to_vec(),
        MemoryEntry::Binary(bytes) => bytes.to_vec(),
        _ => return None,
    };
    match serde_json::from_slice::<VendorState>(&bytes) {
        Ok(state) => Some(state),
        Err(_) => {
            let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            (value.get("mode").is_some() && value.get("entries").is_none()).then(VendorState::new)
        }
    }
}

/// Whether Socket-owned vendored `[patch.crates-io]` wiring for exactly
/// `name@version` is committed in the root manifest or (legacy) the
/// project's cargo config — the disk `socket_wiring_present` probe over
/// the in-memory files. The config cargo reads is `.cargo/config` when it
/// exists, else `.cargo/config.toml`.
fn cargo_vendored_wiring(files: &MemoryProject, name: &str, version: &str) -> bool {
    use crate::vendor::cargo_manifest::{crates_io_patch_entries, entry_wires, parse_manifest};
    let manifest_wired = files
        .text("Cargo.toml")
        .and_then(|text| parse_manifest(text).ok())
        .is_some_and(|doc| {
            crates_io_patch_entries(&doc)
                .iter()
                .any(|e| entry_wires(e, name, version))
        });
    let config_rel = if files.contains(".cargo/config") {
        ".cargo/config"
    } else {
        ".cargo/config.toml"
    };
    let config_wired = files
        .text(config_rel)
        .and_then(|text| parse_manifest(text).ok())
        .is_some_and(|doc| {
            crates_io_patch_entries(&doc)
                .iter()
                .any(|e| e.source == "crates-io" && entry_wires(e, name, version))
        });
    manifest_wired || config_wired
}

/// Refuse (skip, with one warning) every candidate the disk flow would
/// take over from vendored mode.
fn refuse_takeovers(
    project: &MemoryProject,
    candidates: &mut Vec<Candidate>,
    skipped: &mut Vec<SkippedPatch>,
    pre_warnings: &mut Vec<crate::patch::redirect::RewriteWarning>,
) {
    use super::super::takeover;
    if !takeover::any_takeover_ecosystem(candidates.iter().map(|c| c.purl.as_str())) {
        return;
    }
    let vendored = vendored_entries(project);
    let mut refused: BTreeSet<String> = BTreeSet::new();
    for candidate in candidates.iter() {
        let entry = vendored.as_ref().and_then(|s| {
            crate::vendor::lookup_entry(&s.entries, strip_purl_qualifiers(&candidate.purl))
        });
        if !takeover::in_reach(&candidate.purl, entry) {
            continue;
        }
        let has_entry = entry.is_some();
        let cargo_wired = !has_entry
            && candidate.purl.starts_with("pkg:cargo/")
            && cargo_vendored_wiring(project, &candidate.dep.name, &candidate.dep.version);
        if has_entry || cargo_wired {
            refused.insert(candidate.purl.clone());
        }
    }
    if refused.is_empty() {
        return;
    }
    pre_warnings.push(engine::warning(
        VENDORED_TAKEOVER_UNSUPPORTED,
        format!(
            "{} currently vendored ({}); migrating a vendored package to hosted \
             reverts its committed vendored wiring, which the in-memory hosted scan \
             does not do — run `socket-patch scan --mode hosted` in a checkout to \
             migrate, then re-run",
            if refused.len() == 1 {
                "1 package is"
            } else {
                "packages are"
            },
            refused.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
    ));
    for c in candidates.iter().filter(|c| refused.contains(&c.purl)) {
        skipped.push(SkippedPatch::new(
            &c.purl,
            &c.dep.patch_uuid,
            VENDORED_TAKEOVER_UNSUPPORTED,
        ));
    }
    candidates.retain(|c| !refused.contains(&c.purl));
}

/// A project's state between the reference grants and the wheel-metadata
/// fetch.
#[derive(Debug, Clone)]
pub(crate) struct Planned {
    pub(crate) project: MemoryProject,
    pub(crate) candidates: Vec<Candidate>,
    pub(crate) skipped: Vec<SkippedPatch>,
    pub(crate) pre_warnings: Vec<crate::patch::redirect::RewriteWarning>,
    pub(crate) read: CandidateFiles,
    /// The archive metadata the references state for this project's
    /// targets, by artifact URL ([`engine::ReferenceMetadata`]): a wheel's
    /// `[package.metadata]` block, an npm tarball's `package.json`. The
    /// three lists below hold only the targets it does not answer.
    pub(crate) reference_metadata: BTreeMap<String, String>,
    /// `(artifact url, sha256)` of every pypi wheel whose metadata a
    /// native lock rewrite needs.
    pub(crate) wheels: Vec<(String, String)>,
    /// `(artifact url, sha512)` of every npm tarball whose own
    /// package.json a yarn berry pin needs (#718).
    pub(crate) npm_manifests: Vec<(String, Option<String>)>,
    /// Tarballs whose bytes are required by Yarn classic or pnpm.
    pub(crate) npm_artifacts: Vec<(
        (String, String),
        crate::hosted::npm_manifest::NpmArtifactNeeds,
    )>,
    /// The compact-index documents the gem rewriter checks a lock of
    /// platform builds against ([`engine::gem_index_targets`]).
    pub(crate) gem_indexes: Vec<String>,
    /// The uuids the run selected: a candidate outside them was added for
    /// its registry alone ([`engine::quiet_candidates`]).
    pub(crate) selected: Vec<(String, String)>,
}

/// Everything up to the wheel-metadata fetch. `unreadable` are the paths
/// that exist without content.
pub(crate) async fn plan(
    project: MemoryProject,
    unreadable: BTreeSet<String>,
    selected: &[(String, String)],
    references: &HashMap<String, PackageVendorResult>,
    stated: &engine::ReferenceMetadata,
) -> Result<Planned, Refusal> {
    let mut skipped: Vec<SkippedPatch> = Vec::new();
    let mut pre_warnings = Vec::new();
    let mut candidates = if selected.is_empty() {
        Vec::new()
    } else {
        // The in-memory host configures no patch server of its own.
        engine::build_candidates(selected, references, &[], &mut skipped, &mut pre_warnings)
    };
    let view = ProjectView::Memory(&project);
    if engine::bun_lockb_symlinked(&view, &candidates) {
        return Err(engine::bun_lockb_symlink_refusal());
    }
    refuse_takeovers(&project, &mut candidates, &mut skipped, &mut pre_warnings);

    let read = if candidates.is_empty() {
        CandidateFiles::default()
    } else {
        engine::read_candidate_files(&view, &unreadable, &candidates).await
    };
    // A package the project patches itself (pnpm, yarn, patch-package) is
    // never wired: the in-memory engine has no consent knob.
    pre_warnings.extend(
        engine::withhold_user_patched(&view, &read.files, &mut candidates, &mut skipped, false)
            .await,
    );
    // A patch the project already pins through a host these grants do not
    // name (a patch mirror the embedding host knows nothing of) is left
    // alone, as on disk: rewriting it would move a working pin onto the
    // patch server.
    let own_origins = crate::patch::redirect::upstream::foreign_dep_origins(
        candidates.iter().map(|c| &c.dep),
        &[],
    );
    engine::withhold_foreign_host_pins(
        &read.files,
        &own_origins,
        &mut candidates,
        &mut skipped,
        &mut pre_warnings,
    );
    // What the references state about the archives (`stated`, built once
    // for the run) is taken from them; the host downloads only the
    // archives of the targets left (#2625).
    let mut reference_metadata = BTreeMap::new();
    let wheels = stated
        .answer_wheels(
            engine::wheel_targets(&candidates, &read.files),
            &mut reference_metadata,
        )
        .into_iter()
        .map(|(dep, sha256)| (dep.artifact_url.clone(), sha256.to_string()))
        .collect();
    let npm_manifests = stated
        .answer_berry_manifests(
            engine::yarn_berry_manifest_targets(&candidates, &read.files),
            &mut reference_metadata,
        )
        .into_iter()
        .map(|dep| (dep.artifact_url.clone(), dep.integrity.sha512.clone()))
        .collect();
    let npm_artifacts = engine::npm_artifact_targets(
        stated,
        &mut reference_metadata,
        &candidates,
        &read.files,
        &OuterYarnMirror::default(),
    )
    .into_iter()
    .filter_map(|(dep, needs)| {
        Some((
            (dep.artifact_url.clone(), dep.integrity.sha512.clone()?),
            needs,
        ))
    })
    .collect();
    let gem_indexes = engine::gem_index_targets(&candidates, &read.files);
    Ok(Planned {
        project,
        candidates,
        skipped,
        pre_warnings,
        read,
        reference_metadata,
        wheels,
        npm_manifests,
        npm_artifacts,
        gem_indexes,
        selected: selected.to_vec(),
    })
}

/// A project's rewrite, ready for the record fetch and the ledger merge.
#[derive(Debug)]
pub(crate) struct Rewritten {
    pub(crate) project: MemoryProject,
    pub(crate) skipped: Vec<SkippedPatch>,
    pub(crate) pre_warnings: Vec<crate::patch::redirect::RewriteWarning>,
    pub(crate) done: engine::Rewritten,
    /// Granted candidates nothing pins ([`engine::unconfirmed_candidates`]).
    pub(crate) unconfirmed: Vec<(String, String)>,
}

/// A refused rewrite: its refusal and the skips recorded before the
/// wheel-metadata step.
#[derive(Debug)]
pub(crate) struct RewriteRefused {
    pub(crate) refusal: Refusal,
    pub(crate) skipped: Vec<SkippedPatch>,
}

/// Wheel metadata, served npm manifests and the served npm tarballs a
/// Yarn classic or pnpm pin reads (keyed by URL and SHA-512), and what the gem
/// patch registries list (`gem_indexes`, by document URL) → the engine's
/// rewrite → the guard.
pub(crate) async fn rewrite(
    planned: Planned,
    artifact_metadata: &BTreeMap<String, Result<Option<String>, String>>,
    npm_archives: &BTreeMap<(String, String), Result<HostedNpmArtifact, String>>,
    gem_indexes: &BTreeMap<String, Result<String, String>>,
    options: StageOptions,
) -> Result<Rewritten, RewriteRefused> {
    let Planned {
        project,
        mut candidates,
        mut skipped,
        pre_warnings,
        mut read,
        reference_metadata,
        wheels,
        npm_manifests,
        npm_artifacts,
        gem_indexes: gem_index_urls,
        selected,
    } = planned;
    let listed: Vec<(String, Result<String, String>)> = gem_index_urls
        .into_iter()
        .map(|url| {
            let document = gem_indexes
                .get(&url)
                .cloned()
                .unwrap_or_else(|| Err("it was not read".to_string()));
            (url, document)
        })
        .collect();
    engine::record_gem_index(&mut read, &listed);
    let skipped_before = skipped.clone();
    let mut python_metadata: BTreeMap<String, String> = reference_metadata;
    let mut unavailable: BTreeSet<String> = BTreeSet::new();
    for (url, _) in &wheels {
        match artifact_metadata.get(url) {
            Some(Ok(Some(metadata))) => {
                python_metadata.insert(url.clone(), metadata.clone());
            }
            Some(Ok(None)) => {}
            Some(Err(detail)) => {
                if unavailable.insert(url.clone()) {
                    for dep in candidates
                        .iter()
                        .map(|c| &c.dep)
                        .filter(|d| &d.artifact_url == url)
                    {
                        skipped.push(engine::wheel_metadata_unavailable(dep, detail));
                    }
                }
            }
            None => {
                unavailable.insert(url.clone());
            }
        }
    }
    for (url, _) in &npm_manifests {
        match artifact_metadata.get(url) {
            Some(Ok(Some(manifest))) => {
                python_metadata.insert(url.clone(), manifest.clone());
            }
            Some(Err(detail)) => {
                if unavailable.insert(url.clone()) {
                    for dep in candidates
                        .iter()
                        .map(|c| &c.dep)
                        .filter(|d| &d.artifact_url == url)
                    {
                        skipped.push(engine::npm_manifest_unavailable(dep, detail));
                    }
                }
            }
            Some(Ok(None)) | None => {
                unavailable.insert(url.clone());
            }
        }
    }
    for (key, _) in &npm_artifacts {
        let (url, sha512) = key;
        let detail = match npm_archives.get(key) {
            Some(Ok(artifact)) => {
                engine::record_npm_artifact(
                    &mut candidates,
                    &mut python_metadata,
                    url,
                    artifact,
                    &mut skipped,
                );
                continue;
            }
            Some(Err(detail)) => detail,
            None => "the host did not provide the requested npm archive",
        };
        engine::reject_npm_artifact(&mut candidates, url, sha512, detail, &mut skipped);
    }
    candidates.retain(|c| !unavailable.contains(&c.dep.artifact_url));

    let view = ProjectView::Memory(&project);
    let targets_pipenv_lock = engine::pipenv_lock_targets(&read.files, &candidates);
    // The in-memory host sees no user / global npm or yarn config.
    let npm_outer = OuterAllowRemote::default;
    let yarn_classic_outer = OuterYarnMirror::default;
    let done = engine::rewrite(
        &view,
        read,
        &candidates,
        python_metadata,
        RewriteOptions {
            dry_run: options.dry_run,
            targets_pipenv_lock,
            pipenv_major: if targets_pipenv_lock {
                options.pipenv_major
            } else {
                None
            },
            pipenv_unknown_detail: "The scan did not set `pipenvMajor`, so the Pipfile.lock \
                references use the modern `file` form (Pipenv 2018 and later). A project \
                installed with Pipenv 7–11 needs `path` references instead: re-run the scan \
                with `pipenvMajor` set to that Pipenv major version."
                .to_string(),
            trust_lockfile_config: options.trust_lockfile_config,
            npm_allow_remote_config: options.npm_allow_remote_config,
            npm_outer: &npm_outer,
            yarn_classic_outer: &yarn_classic_outer,
            // Match the on-disk source before the first pnpm install,
            // when there is no generated .cargo/config.toml yet.
            cargo_outer: &|| {
                if project.inherited_pnpm_cargo {
                    CratesIoSource::Directory(crate::formats::pnpm::cargo::DIRECTORY.into())
                } else {
                    CratesIoSource::Registry
                }
            },
            // Maven is not rewritten in memory (no local repository).
            maven_selection: &|| None,
            // Nor the environment the project's installs run in.
            pnpm_env: &|_| None,
            blocking: false,
            takeover_uuids: Default::default(),
            patch_server_origins: Vec::new(),
            prior_discovery: None,
        },
    )
    .await;
    if let Some(refusal) = engine::guard(&view, &done, &candidates) {
        return Err(RewriteRefused {
            refusal,
            skipped: skipped_before,
        });
    }
    skipped.extend(done.unattributed.iter().cloned());
    // Gems in place through the project whose manifest the Gemfile loads.
    let through_loaded = engine::loaded_wired_skips(
        &candidates,
        &selected,
        &done.confirmed,
        &skipped,
        &done.rewrite,
    );
    skipped.extend(through_loaded);
    let quiet = engine::quiet_candidates(&candidates, &selected, &done.rewrite);
    let unconfirmed =
        engine::unconfirmed_candidates(&candidates, &done.confirmed, &skipped, &quiet);
    Ok(Rewritten {
        project,
        skipped,
        pre_warnings,
        done,
        unconfirmed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_wiring_probe_is_scoped_to_the_crate_and_version() {
        let mut p = MemoryProject::new();
        p.insert_text(
            "Cargo.toml",
            "[package]\nname = \"app\"\n\n[dependencies]\nlog = \"0.4\"\ncc = \"1\"\n\n\
             [patch.crates-io]\nopenssl-socket-0123abcd = { package = \"openssl\", path = \
             \".socket/vendor/cargo/0123abcd-0000-4000-8000-000000000000/openssl-0.10.66\" }\n",
        );
        assert!(cargo_vendored_wiring(&p, "openssl", "0.10.66"));
        assert!(!cargo_vendored_wiring(&p, "openssl", "0.10.65"));
        assert!(!cargo_vendored_wiring(&p, "log", "0.4.22"));
        assert!(!cargo_vendored_wiring(&p, "cc", "1.1.0"));

        let mut legacy = MemoryProject::new();
        legacy.insert_text("Cargo.toml", "[package]\nname = \"app\"\n");
        let config = "[patch.crates-io]\ncc = { path = \
                      \".socket/vendor/cargo/0123abcd-0000-4000-8000-000000000000/cc-1.1.0\" }\n";
        legacy.insert_text(".cargo/config.toml", config);
        assert!(cargo_vendored_wiring(&legacy, "cc", "1.1.0"));
        // cargo reads the legacy spelling when it exists.
        legacy.insert_text(".cargo/config", "");
        assert!(!cargo_vendored_wiring(&legacy, "cc", "1.1.0"));
    }
}
