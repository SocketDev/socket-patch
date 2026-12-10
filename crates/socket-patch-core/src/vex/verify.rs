//! On-disk verification: which manifest entries are actually applied?
//!
//! A patch is "applied" iff every file the manifest claims it modified
//! currently hashes to its `afterHash`. Anything else — missing file,
//! hash mismatch, even one file ahead of expectations — disqualifies
//! the patch from the VEX document. Callers feed the failures into a
//! stderr warning + `--json` envelope warning list; the spec we agreed
//! on is "never emit `affected` or `under_investigation` — just omit".
//! A failed check shows no more than that this copy is not the patched
//! one. `affected` is for a package the caller knows the build takes
//! unpatched (`vex::build::build_document_with`).
//!
//! The CLI is responsible for resolving PURL → on-disk package path
//! (it already does this for `apply` / `scan` via the ecosystem
//! dispatcher). We accept a pre-built map so this module stays free of
//! ecosystem-crawler dependencies.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::crawlers::Ecosystem;
use crate::manifest::schema::{PatchManifest, PatchRecord};
use crate::patch::apply::{verify_file_content, verify_file_patch, VerifyStatus};
use crate::utils::npm_range::npm_range_admits;
use crate::vendor::state::{lookup_entry, VendorEntry};
use crate::vendor::verify::{
    is_vlt_dir_entry, verify_vendored_patch_record, vlt_installed_copy_matches,
};

/// One entry per manifest PURL that did NOT pass verification. The
/// `reason` is a short snake_case tag the CLI can route on (matches
/// the `error_code` convention used by `json_envelope::PatchEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedPatch {
    pub purl: String,
    pub reason: String,
}

/// Result of partitioning the manifest into applied vs failed sets.
#[derive(Debug, Clone, Default)]
pub struct VerifyOutcome {
    /// PURLs whose on-disk files all hash to their `afterHash`.
    pub applied: Vec<String>,
    /// PURLs whose verification failed (with a routing tag).
    pub failed: Vec<FailedPatch>,
    /// The subset of `applied` that was attested via the committed
    /// vendor artifact (`.socket/vendor/…`) rather than the installed
    /// tree. Every member is also present in `applied`.
    pub vendored: Vec<String>,
    /// The subset of `vendored` whose INSTALLED tree is present on disk
    /// but does NOT hash to the record's `afterHash` (pristine-unpatched,
    /// tampered, or a missing file). The attestation itself is unaffected —
    /// the committed artifact + lock wiring is the product the lockfile
    /// consumes — but callers must disclose the drift: a build that
    /// bypasses the vendor wiring runs unpatched code until the package
    /// manager re-installs. An ABSENT installed tree is the expected
    /// post-vendor state and is never flagged.
    pub vendored_out_of_sync: Vec<String>,
    /// `(purl, copy)` for the installed copies that put a purl in
    /// `vendored_out_of_sync`, in crawl order, so a caller can name the
    /// directories: every drifted copy of a gem, the first one otherwise.
    pub vendored_out_of_sync_copies: Vec<(String, PathBuf)>,
    /// Maven / Gradle: `(purl, copy)` for every installed copy of a failed
    /// purl that does not verify — the copy a build may still load
    /// unpatched. Callers name them (`vex_gradle_unpatched_copy`).
    pub unpatched_copies: Vec<(String, PathBuf)>,
    /// Maven: `(purl, what)` for each installed jar of a failed purl whose
    /// record members all verify while the jar, a multi-release one, holds
    /// one of them again under `META-INF/versions/<n>/` without the patch,
    /// or could not be checked for one ([`MULTI_RELEASE_UNPATCHED_COPY`],
    /// the purl's reason). `what` names the jar, the member and the
    /// versioned paths, and says why no statement is emitted. These are not
    /// in `unpatched_copies`: running `apply` again does not change them.
    pub multi_release_copies: Vec<(String, String)>,
    /// The subset of `applied` that is attested with nothing applied: in
    /// every installed copy, no file of the patch is part of the build
    /// installed there (the JRuby build of a gem, for a patch to its C
    /// extension). The code the patch changes is not present, which is
    /// what the statement must say: it is not a mitigation that was put
    /// in place.
    pub code_not_present: Vec<String>,
}

/// Vendored-patch context for [`applied_patches_with_vendor`].
///
/// Built by the CLI from the committed `.socket/vendor/state.json` ledger
/// (plus the legacy `.socket/go-patches/` redirect synthesis); kept as plain
/// data so this module stays free of state-loading concerns.
#[derive(Debug, Clone, Default)]
pub struct VendorContext {
    /// Project root the vendor artifact paths are relative to.
    pub project_root: PathBuf,
    /// Vendor-state entries, keyed by manifest PURL (a manifest PURL also
    /// matches an entry whose `base_purl` equals it — qualified manifest
    /// keys resolve to the entry recorded under the base PURL).
    pub entries: HashMap<String, VendorEntry>,
    /// Legacy `apply`-redirect copies: PURL → absolute
    /// `.socket/go-patches/<module>@<version>` copy dir. These are verified
    /// with the ordinary dir-hash check (NOT the vendor artifact check —
    /// their paths live outside `.socket/vendor/`) and count as `applied`
    /// but not `vendored`.
    pub go_patches: HashMap<String, PathBuf>,
    /// Hosted-wiring evidence: PURL → the installed copies the BUILD
    /// consumes through its hosted (Socket patch server) wiring, resolved by
    /// the caller per package manager. When present for a PURL it REPLACES
    /// the crawler's `package_paths` entry — see [`HostedCopies`].
    pub hosted: HashMap<String, HostedCopies>,
    /// Every PURL the project wires to a hosted patch, including the ones
    /// `hosted` has no consumed copies for (the caller resolves those for
    /// some ecosystems only). An installer wrote their installed copies
    /// from the patched archive, so they are judged by content
    /// ([`Judge::Content`]) wherever they are found.
    pub hosted_wired: std::collections::HashSet<String>,
}

/// The installed copies a hosted-wired PURL's build consumes — the CLI
/// resolves them per package manager, because a crawler's "first copy of
/// `name@version`" is not always one the build reads:
///
/// * a DISTINCT-STORE ecosystem keeps the hosted artifact apart from the
///   registry's copy of the same `name@version` — Go's replacement module
///   `patch.socket.dev/gopatch/<uuid>@<sver>`, cargo's per-registry
///   `registry/src/<host>-<hash>/`, maven's `<base>-socket.<hex8>` version
///   dir — so the registry copy (e.g. cached before the redirect) is a
///   PRISTINE SIBLING the build never reads: it is left out, never reported
///   as "unpatched";
/// * a SHARED-LOCATION ecosystem installs hosted and registry bytes at one
///   path (`node_modules`, site-packages, gem homes), so a pristine copy
///   there IS what runs — and when the crawler finds several, each may be
///   the one some consumer loads, so every one is listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostedCopies {
    /// Every consumed copy found. EMPTY means none is installed yet: the
    /// PURL is `package_not_found` (which the not-installed lockfile basis
    /// may excuse) — never judged against a pristine sibling. Non-empty:
    /// EVERY copy must verify, the first failure's tag wins.
    pub paths: Vec<PathBuf>,
    /// Maven's suffixed version renames the artifact files: the record's
    /// `<artifactId>-<base>…` file names are found as
    /// `<artifactId>-<base>-socket.<hex8>…` in the consumed dir. `(from, to)`
    /// file-name prefix rewrite, applied to the record's keys.
    pub rename: Option<(String, String)>,
}

/// Walk the manifest and bucket each PURL into `applied` / `failed`.
///
/// `package_paths` is the CLI-supplied `purl -> on-disk package dir`
/// map (the CLI's `find_manifest_package_paths`). A PURL absent from the map is
/// recorded as `package_not_found` and ends up in `failed`.
pub async fn applied_patches(
    manifest: &PatchManifest,
    package_paths: &HashMap<String, PathBuf>,
) -> VerifyOutcome {
    applied_patches_with_vendor(manifest, package_paths, None).await
}

/// [`applied_patches`] with vendored-patch awareness.
///
/// Per-PURL precedence:
/// 1. A vendor-state entry (matched by map key or `base_purl`) means the
///    committed artifact is the SOLE evidence: success lands the PURL in
///    both `applied` and `vendored`; failure lands it in `failed` with the
///    vendor routing tag. There is deliberately no fallback to the
///    installed tree in either direction — an unpatched `node_modules` is
///    EXPECTED after vendoring and must not block attestation, and a
///    patched-looking installed tree must not launder a tampered vendor
///    artifact.
/// 2. A `go_patches` entry verifies the redirect copy dir with the normal
///    dir-hash check (`applied` only, not `vendored`); again no fallback —
///    an active redirect makes the copy dir the consumed bytes, while the
///    module cache stays pristine by design.
/// 3. A `hosted` entry verifies exactly the copies the hosted build consumes
///    ([`HostedCopies`]) — no fallback to `package_paths` either, whose
///    representative may be the pristine sibling the build never reads.
/// 4. Otherwise the installed tree, judged as [`applied_patches_with_copies`]
///    judges it.
///
/// `package_paths` carries ONE representative copy per PURL; see
/// [`applied_patches_with_copies`] for the every-copy form `vex` uses.
pub async fn applied_patches_with_vendor(
    manifest: &PatchManifest,
    package_paths: &HashMap<String, PathBuf>,
    vendor: Option<&VendorContext>,
) -> VerifyOutcome {
    let copies: HashMap<String, Vec<PathBuf>> = package_paths
        .iter()
        .map(|(purl, path)| (purl.clone(), vec![path.clone()]))
        .collect();
    applied_patches_with_copies(manifest, &copies, vendor).await
}

/// [`applied_patches_with_vendor`] over EVERY installed copy the crawler
/// found per PURL (crawl order), not one representative.
///
/// `apply` patches every physical copy (npm nests genuine duplicates of one
/// `name@version`), and any copy may be the one some dependent loads — so an
/// installed-tree record is applied only when EVERY copy verifies; the
/// first failing copy's tag wins, exactly like [`HostedCopies`]. Judging the
/// first copy alone would attest `not_affected` while a later install's
/// fresh, unpatched nested copy runs. An empty copy list is
/// `package_not_found`. The vendored drift probe likewise flags the PURL
/// when ANY installed copy is out of sync.
///
/// Maven: a copy is the `~/.m2` version dir or a Gradle `files-2.1`
/// version dir (expanded into its hash dirs), and a member-keyed record is
/// checked against the jar's members. Every failing Maven copy (not just
/// the first) lands in [`VerifyOutcome::unpatched_copies`] — the caller
/// lists only the copies some build consumes.
pub async fn applied_patches_with_copies(
    manifest: &PatchManifest,
    package_copies: &HashMap<String, Vec<PathBuf>>,
    vendor: Option<&VendorContext>,
) -> VerifyOutcome {
    let mut out = VerifyOutcome::default();

    for (purl, record) in &manifest.patches {
        let vendor_entry =
            vendor.and_then(|ctx| lookup_entry(&ctx.entries, purl).map(|e| (ctx, e)));
        let result = if let Some((ctx, entry)) = vendor_entry {
            match verify_vendored_patch_record(&ctx.project_root, entry, record).await {
                // The artifact holds the patch; a lock that pins its
                // content must also pin these very bytes for an install to
                // deliver it: Bun's lock, and NuGet's, whose pin is all that
                // tells the vendored package from the upstream one of the
                // same id and version in the global packages folder.
                Ok(()) => {
                    let mismatch = if entry.flavor.as_deref() == Some("bun") {
                        crate::vendor::bun_lock::lock_pin_mismatch(entry, &ctx.project_root).await
                    } else if entry.ecosystem == "nuget" {
                        crate::vendor::nuget_feed::lock_pin_mismatch(entry, &ctx.project_root).await
                    } else {
                        None
                    };
                    match mismatch {
                        Some(_) => Err("vendor_lock_pin_mismatch".to_string()),
                        None => Ok(()),
                    }
                }
                verdict => verdict,
            }
        } else if let Some(copy_dir) = vendor.and_then(|ctx| ctx.go_patches.get(purl)) {
            verify_patch_record(copy_dir, record).await
        } else if let Some(copies) = vendor.and_then(|ctx| ctx.hosted.get(purl)) {
            verify_hosted_copies(purl, copies, record).await
        } else if let Some(paths) = package_copies.get(purl).filter(|p| !p.is_empty()) {
            // The installed tree. A copy there was patched where it is
            // installed unless the project wires the package to a hosted
            // patch, whose installer wrote it from the patched archive.
            let judge = if vendor.is_some_and(|ctx| ctx.hosted_wired.contains(purl)) {
                Judge::Content
            } else {
                Judge::InPlace
            };
            // As `apply` refuses it whole: a record with a file mode this
            // release cannot read is not applied in place, whatever its
            // files hold.
            if judge == Judge::InPlace && crate::patch::apply::has_unreadable_mode(&record.files) {
                Err(crate::patch::apply::UNREADABLE_FILE_MODE.to_string())
            } else if Ecosystem::from_purl(purl) == Some(Ecosystem::Maven) {
                let mut first_failure = None;
                for copy in paths {
                    if let Err(reason) = verify_record_for(purl, copy, record, judge).await {
                        out.unpatched_copies.push((purl.clone(), copy.clone()));
                        first_failure.get_or_insert(reason);
                    }
                }
                first_failure.map_or(Ok(()), Err)
            } else if Ecosystem::from_purl(purl) == Some(Ecosystem::Gem) {
                match verify_every_gem_copy(purl, paths, record, judge).await {
                    Ok(GemVerdict::CodeNotPresent) => {
                        out.code_not_present.push(purl.clone());
                        Ok(())
                    }
                    Ok(GemVerdict::Patched) => Ok(()),
                    Err(reason) => Err(reason),
                }
            } else {
                verify_installed_copies(purl, paths, record, judge).await
            }
        } else {
            Err("package_not_found".to_string())
        };
        // Every listed member of every consumed jar is patched. A
        // multi-release jar may hold one of them again per Java release,
        // and a runtime of that release loads that copy instead (#2199): the
        // record has to list it, or it has to be the patched bytes. Judged
        // here, after and apart from the member check, so that the check
        // itself keeps meaning "the record's files are in place" for
        // everything else that asks it (rollback, variant selection, the
        // vendored drift probe). A vendored entry's jar is gated before
        // verification, by the caller that builds the [`VendorContext`].
        let result = match result {
            Ok(())
                if vendor_entry.is_none()
                    && Ecosystem::from_purl(purl) == Some(Ecosystem::Maven) =>
            {
                let hosted = vendor.and_then(|ctx| ctx.hosted.get(purl));
                let (dirs, rename) = match hosted {
                    Some(copies) => (copies.paths.as_slice(), copies.rename.as_ref()),
                    None => (
                        package_copies.get(purl).map_or(&[][..], Vec::as_slice),
                        None,
                    ),
                };
                let found = multi_release_copies(purl, record, dirs, rename).await;
                if found.is_empty() {
                    Ok(())
                } else {
                    out.multi_release_copies
                        .extend(found.into_iter().map(|what| (purl.clone(), what)));
                    Err(MULTI_RELEASE_UNPATCHED_COPY.to_string())
                }
            }
            other => other,
        };

        match result {
            Ok(()) => {
                out.applied.push(purl.clone());
                if let Some((ctx, entry)) = vendor_entry {
                    out.vendored.push(purl.clone());
                    // Disclosure probe: with the vendor artifact healthy,
                    // also check whether the LIVE installed tree (when the
                    // crawler found one) carries the patch. Any mismatch is
                    // recorded in `vendored_out_of_sync` for the caller to
                    // warn about — it never changes the verdict, because
                    // there is deliberately no installed-tree fallback in
                    // either direction (see the precedence note above).
                    //
                    // Go is exempt: a directory `replace` makes the
                    // committed copy the only bytes any build of this
                    // module reads, and the module-cache `M@v` the crawler
                    // finds is immutable, go.sum-verified and therefore
                    // pristine BY CONSTRUCTION — its "drift" is no
                    // bypassing build, and "re-run your install to resync
                    // it" is advice no `go` command can follow.
                    //
                    // So is a Gradle `files-2.1` copy: a vendored Gradle
                    // build resolves the GAV from the committed repository
                    // only (exclusiveContent), so the cache copy is a
                    // pristine sibling the build never reads.
                    let go_cache_copy = Ecosystem::from_purl(purl) == Some(Ecosystem::Golang);
                    let installed = package_copies
                        .get(purl)
                        .filter(|_| !go_cache_copy)
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                        .iter()
                        .filter(|p| !crate::crawlers::gradle_cache::is_gradle_version_dir(p));
                    let every_copy = Ecosystem::from_purl(purl) == Some(Ecosystem::Gem);
                    let mut drifted = false;
                    for pkg_path in installed {
                        let in_sync = if is_vlt_dir_entry(entry) {
                            vlt_installed_copy_matches(&ctx.project_root, pkg_path, entry, record)
                                .await
                        } else {
                            verify_patch_record_for(purl, pkg_path, record)
                                .await
                                .is_ok()
                        };
                        if !in_sync {
                            out.vendored_out_of_sync_copies
                                .push((purl.clone(), pkg_path.clone()));
                            drifted = true;
                            // Only a gem's warning lists each copy (its
                            // remedy is per gem home).
                            if !every_copy {
                                break;
                            }
                        }
                    }
                    if drifted {
                        out.vendored_out_of_sync.push(purl.clone());
                    }
                }
            }
            Err(reason) => out.failed.push(FailedPatch {
                purl: purl.clone(),
                reason,
            }),
        }
    }

    out
}

/// Returns `Ok(())` if every file in `record.files` is `AlreadyPatched`.
/// Otherwise returns a short routing tag describing the first failure.
///
/// A record with **no files** is *not* treated as applied. Verification
/// is the strict counterpart to `--no-verify`: it must produce positive
/// on-disk evidence before a patch is attested as `not_affected`. A
/// zero-file record offers nothing to hash, so — per the module's
/// "omit when unconfirmed" contract — it is reported as `no_files` and
/// dropped from the VEX document rather than vacuously attested.
///
/// `pub`: this is the reference "is this installed tree patched?" oracle
/// (all-files-AlreadyPatched + zero-file semantics); `vendor::pypi` calls it
/// directly. The CLI's gem/python stale-install probes use its one-pass
/// equivalent [`judge_installed_record`], which
/// `judge_installed_record_matches_verify_and_evidence_scan` pins to it.
///
/// A Gradle `files-2.1` version dir is expanded through
/// [`installed_copies`](crate::crawlers::gradle_cache::installed_copies):
/// every hash directory holding a record file must verify.
///
/// The copy is judged by its content alone ([`Judge::Content`]): this is
/// the verdict for a copy an installer wrote from the patched archive or
/// this tool extracted from it (hosted, vendored). A copy patched where it
/// is installed is judged by [`verify_patch_record_in_place`].
pub async fn verify_patch_record(pkg_path: &Path, record: &PatchRecord) -> Result<(), String> {
    verify_patch_files(pkg_path, &record.files, Judge::Content).await
}

/// [`verify_patch_record`] for a copy patched where it is installed (agent
/// mode): a file whose entry has a `mode` is patched by its permission
/// bits as well ([`Judge::InPlace`]).
pub async fn verify_patch_record_in_place(
    pkg_path: &Path,
    record: &PatchRecord,
) -> Result<(), String> {
    verify_patch_files(pkg_path, &record.files, Judge::InPlace).await
}

/// What the files of an installed copy are judged by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judge {
    /// Their content alone
    /// ([`verify_file_content`](crate::patch::apply::verify_file_content)):
    /// a copy an installer wrote from the patched archive, or this tool
    /// extracted from it. Its permission bits are the archive's and the
    /// installer's umask, so an entry's `mode` is not read.
    Content,
    /// Their content, and for an entry with a `mode` their permission
    /// bits ([`verify_file_patch`]): a copy patched where it is installed,
    /// whose bits are still the ones the unpatched release was installed
    /// with until `apply` clears them.
    InPlace,
}

/// [`verify_patch_record`] over a record's `files`.
async fn verify_patch_files(
    pkg_path: &Path,
    files: &HashMap<String, crate::manifest::schema::PatchFileInfo>,
    judge: Judge,
) -> Result<(), String> {
    if files.is_empty() {
        return Err("no_files".to_string());
    }
    for (dir, files) in crate::crawlers::gradle_cache::installed_copies(pkg_path, files) {
        let mut keys: Vec<&String> = files.keys().collect();
        keys.sort();
        for file_name in keys {
            let info = &files[file_name];
            let result = match judge {
                Judge::Content => verify_file_content(&dir, file_name, info).await,
                Judge::InPlace => verify_file_patch(&dir, file_name, info).await,
            };
            status_verdict(result.status)?;
        }
    }
    Ok(())
}

/// The routing tag of a non-`AlreadyPatched` file status.
fn status_verdict(status: VerifyStatus) -> Result<(), String> {
    match status {
        VerifyStatus::AlreadyPatched => Ok(()),
        VerifyStatus::Ready => Err("not_applied".to_string()),
        VerifyStatus::HashMismatch => Err("hash_mismatch".to_string()),
        VerifyStatus::NotFound => Err("file_not_found".to_string()),
        VerifyStatus::UnreadableMode => Err(crate::patch::apply::UNREADABLE_FILE_MODE.to_string()),
    }
}

/// [`verify_patch_record`] for a record of `purl`: a member-keyed Maven
/// record ([`jvm_jar::classify`](crate::patch::jvm_jar::classify)) is
/// checked against the members of every copy of its jar under `pkg_path`
/// (each Gradle hash dir holding it, or the `~/.m2` version dir).
pub async fn verify_patch_record_for(
    purl: &str,
    pkg_path: &Path,
    record: &PatchRecord,
) -> Result<(), String> {
    verify_record_for(purl, pkg_path, record, Judge::Content).await
}

/// [`verify_patch_record_for`] under `judge` (a jar's members have no
/// permission bits, so `judge` is for a leaf-keyed record).
async fn verify_record_for(
    purl: &str,
    pkg_path: &Path,
    record: &PatchRecord,
    judge: Judge,
) -> Result<(), String> {
    use crate::patch::jvm_jar::{self, RecordShape};
    match jvm_jar::classify(purl, &record.files) {
        // As `apply` refuses it: a record with a mode this release cannot
        // read is not applied in place, member-keyed or not.
        RecordShape::Members { .. }
            if judge == Judge::InPlace
                && crate::patch::apply::unreadable_mode_entry(&record.files).is_some() =>
        {
            Err(crate::patch::apply::UNREADABLE_FILE_MODE.to_string())
        }
        RecordShape::Members { jar_leaf } => {
            verify_member_copies(pkg_path, &jar_leaf, record).await
        }
        RecordShape::Leaf => verify_patch_files(pkg_path, &record.files, judge).await,
    }
}

/// Every copy of `jar_leaf` under `pkg_path` must carry the record's
/// patched members; no copy at all is `file_not_found`.
async fn verify_member_copies(
    pkg_path: &Path,
    jar_leaf: &str,
    record: &PatchRecord,
) -> Result<(), String> {
    use crate::patch::jvm_jar;
    if record.files.is_empty() {
        return Err("no_files".to_string());
    }
    let copies = jvm_jar::jar_copies(pkg_path, jar_leaf);
    if copies.is_empty() {
        return Err("file_not_found".to_string());
    }
    for dir in copies {
        status_verdict(jvm_jar::verify_members(&dir, jar_leaf, &record.files).await)?;
    }
    Ok(())
}

/// The omission tag of a Maven purl whose record members all verify while a
/// jar that holds them, a multi-release one, also holds one of them under
/// `META-INF/versions/<n>/` without the patch
/// ([`crate::patch::multi_release`]): a Java runtime of that release or
/// later loads that copy, so the patch is not what runs there.
pub const MULTI_RELEASE_UNPATCHED_COPY: &str = crate::patch::multi_release::UNPATCHED_COPY;

/// One clause per jar of `purl` under `dirs` (version directories, as
/// [`verify_member_copies`] takes them) that holds an unpatched versioned
/// copy of a member `record` changes, or that could not be checked for one.
/// `rename` is a hosted pin's file rename ([`HostedCopies::rename`]).
///
/// Only a member-keyed record names members to look for. A record that
/// replaces the jar file whole says nothing of which classes changed, and
/// its jar is the patch service's build from the first byte to the last.
async fn multi_release_copies(
    purl: &str,
    record: &PatchRecord,
    dirs: &[PathBuf],
    rename: Option<&(String, String)>,
) -> Vec<String> {
    use crate::patch::jvm_jar::{self, RecordShape};
    let RecordShape::Members { jar_leaf } = jvm_jar::classify(purl, &record.files) else {
        return Vec::new();
    };
    let jar_leaf = match rename {
        Some((from, to)) => rename_leaf(&jar_leaf, from, to),
        None => jar_leaf,
    };
    let jars: Vec<PathBuf> = dirs
        .iter()
        .flat_map(|dir| jvm_jar::jar_copies(dir, &jar_leaf))
        .map(|dir| dir.join(&jar_leaf))
        .collect();
    if jars.is_empty() {
        return Vec::new();
    }
    // Off the async workers: a jar's directory is parsed, and its manifest
    // and the copies in question are inflated. A check that does not finish
    // is a jar that was not checked, as it is to `apply`.
    let mut found = Vec::new();
    for jar in jars {
        let shown = jar.display().to_string();
        let checked =
            crate::patch::multi_release::check_file_off_thread(jar, record.files.clone()).await;
        found
            .extend(checked.map(|finding| {
                format!("{}; {}", finding.describe(&shown), finding.no_statement())
            }));
    }
    found
}

/// What one pass over an installed copy's record files proves: the
/// [`verify_patch_record`] verdict plus the stale-install probes' POSITIVE
/// staleness evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstalledRecordJudgment {
    /// [`verify_patch_record`] would return `Ok`: the record has files and
    /// every one hashes to its `afterHash`.
    pub patched: bool,
    /// At least one record file was actually read and hashed to something
    /// other than its `afterHash` (`verify_file_content`'s `Ready` or
    /// `HashMismatch` WITH a `current_hash`). Missing, unreadable and
    /// unsafe-path files are never evidence.
    pub stale_evidence: bool,
}

/// [`verify_patch_record`] and the stale-evidence scan in ONE blocking-pool
/// task, hashing each record file at most once. Stops at the
/// first file that proves staleness — which also settles `patched` —
/// exactly where both scans agree.
///
/// A Gradle `files-2.1` version dir is judged in every hash directory
/// holding a record file ([`installed_copies`]): patched only when every
/// copy is, stale when any copy proves it.
///
/// [`installed_copies`]: crate::crawlers::gradle_cache::installed_copies
pub async fn judge_installed_record(
    pkg_path: &Path,
    record: &PatchRecord,
) -> InstalledRecordJudgment {
    let copies: Vec<(PathBuf, Vec<(String, String)>)> =
        crate::crawlers::gradle_cache::installed_copies(pkg_path, &record.files)
            .into_iter()
            .map(|(dir, files)| {
                let files = files
                    .into_iter()
                    .map(|(name, info)| (name, info.after_hash))
                    .collect();
                (dir, files)
            })
            .collect();
    let has_files = !record.files.is_empty();
    crate::utils::fs::run_blocking(move || {
        let mut out = InstalledRecordJudgment {
            patched: has_files,
            stale_evidence: false,
        };
        for (dir, files) in &copies {
            let judged = judge_installed_files(dir, files);
            if judged.stale_evidence {
                return judged;
            }
            out.patched &= judged.patched;
        }
        out
    })
    .await
}

fn judge_installed_files(pkg_path: &Path, files: &[(String, String)]) -> InstalledRecordJudgment {
    use crate::patch::apply::{is_safe_relative_subpath, normalize_file_path};
    use crate::patch::file_hash::compute_file_git_sha256_sync;

    let mut all_patched = !files.is_empty();
    for (file_name, after_hash) in files {
        let normalized = normalize_file_path(file_name);
        // An unsafe key never resolves (verify_file_patch's NotFound).
        let hashed = is_safe_relative_subpath(normalized)
            .then(|| compute_file_git_sha256_sync(&pkg_path.join(normalized)).ok())
            .flatten();
        match hashed {
            Some(hash) if &hash == after_hash => {}
            // npm's LF-shebang form of the patched bin (see `npm_bin`),
            // which `verify_file_patch` also accepts.
            Some(_)
                if crate::patch::npm_bin::source_hash_sync(&pkg_path.join(normalized))
                    .as_deref()
                    == Some(after_hash.as_str()) => {}
            Some(_) => {
                return InstalledRecordJudgment {
                    patched: false,
                    stale_evidence: true,
                }
            }
            None => all_patched = false,
        }
    }
    InstalledRecordJudgment {
        patched: all_patched,
        stale_evidence: false,
    }
}

/// [`verify_every_copy`] for the copies of `purl` in the installed tree. A
/// copy conda built is judged by its content whatever `judge` says: its
/// permission bits are conda's, and `apply` writes it no `mode`
/// ([`conda_build`](crate::patch::conda_copy::conda_build)).
async fn verify_installed_copies(
    purl: &str,
    paths: &[PathBuf],
    record: &PatchRecord,
    judge: Judge,
) -> Result<(), String> {
    for path in paths {
        let judge = match judge {
            Judge::InPlace
                if crate::patch::conda_copy::conda_build(purl, path)
                    .await
                    .is_some() =>
            {
                Judge::Content
            }
            judge => judge,
        };
        verify_patch_files(path, &record.files, judge).await?;
    }
    Ok(())
}

/// Every copy must pass [`verify_patch_record`]; the first failure's tag
/// wins. The caller guarantees `paths` is non-empty.
async fn verify_every_copy(
    paths: &[PathBuf],
    record: &PatchRecord,
    judge: Judge,
) -> Result<(), String> {
    for path in paths {
        verify_patch_files(path, &record.files, judge).await?;
    }
    Ok(())
}

/// [`verify_every_copy`] for an agent-patched gem: a copy whose record
/// changes its native extension's sources must also run an extension built
/// from them (#1996), which `apply` records when it rebuilds
/// ([`verify_native_build`](crate::patch::gem_ext::verify_native_build)).
/// A copy holding the patched sources over the install-time build is
/// `native_extension_not_rebuilt`. Hosted copies are judged without this:
/// RubyGems compiled the patched gem when Bundler installed it.
///
/// A copy is judged by the files of the record `purl` it takes
/// ([`InstalledGem::record_files`](crate::patch::gem_ext::InstalledGem::record_files)):
/// the JVM build of a gem, which JRuby installs, has no use for what only
/// a C build reads, and `apply` writes none of the ruby-platform record's
/// there. Its gemspec is read once for both questions.
///
/// Two outcomes of that are meant. A JVM copy that takes no file of the
/// record, or only a C source nothing there compiles, passes: the code
/// the patch fixes is not in that build, and a copy installed from the
/// patched `java` gem gets the same verdict. And a C build input that was
/// deleted from the copy is not held against it, because it reads as one
/// the build never had: nothing here knows the `java` gem's file list,
/// and failing a patch that is applied is the worse error. (Any other
/// file the record replaces must be there: a missing Ruby file fails.)
///
/// When no copy takes any file of the record, nothing was applied
/// anywhere and the verdict says so ([`GemVerdict::CodeNotPresent`]): the
/// statement is then about code that is not present, not about a patch
/// that was put in place.
async fn verify_every_gem_copy(
    purl: &str,
    paths: &[PathBuf],
    record: &PatchRecord,
    judge: Judge,
) -> Result<GemVerdict, String> {
    use crate::patch::gem_ext::InstalledGem;
    if record.files.is_empty() {
        return Err("no_files".to_string());
    }
    let mut verdict = GemVerdict::CodeNotPresent;
    for path in paths {
        let gem = InstalledGem::at(path).await;
        let files = gem.record_files(purl, &record.files).await;
        if !files.is_empty() {
            verify_patch_files(path, &files, judge).await?;
            verdict = GemVerdict::Patched;
        }
        gem.verify_native_build(purl, &record.files).await?;
    }
    Ok(verdict)
}

/// Whether the installed copies of a gem (`paths`, every copy the crawl
/// found) hold `record`'s patch as agent mode leaves it: each copy's
/// files of the record are patched, some copy takes one, and a native
/// extension the record changes was rebuilt from them
/// ([`verify_every_gem_copy`], the verdict `vex` and `apply --check`
/// attest an agent-patched gem by). No copy at all holds nothing.
pub async fn gem_copies_patched_in_place(
    purl: &str,
    paths: &[PathBuf],
    record: &PatchRecord,
) -> bool {
    !paths.is_empty()
        && !crate::patch::apply::has_unreadable_mode(&record.files)
        && matches!(
            verify_every_gem_copy(purl, paths, record, Judge::InPlace).await,
            Ok(GemVerdict::Patched)
        )
}

/// Why the installed copies of a gem pass ([`verify_every_gem_copy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GemVerdict {
    /// Some copy holds the patch's files, and every copy that takes any
    /// of them holds them patched.
    Patched,
    /// No copy takes any file of the patch: the code it changes is in no
    /// build installed here.
    CodeNotPresent,
}

/// [`HostedCopies`] verdict: no consumed copy is `package_not_found`; every
/// listed copy must pass [`verify_patch_record`] (under the maven file
/// rename, when set — a Gradle version dir expanded into its hash dirs),
/// the first failure's tag wins. A member-keyed Maven record is checked
/// against the members of the jar under its RENAMED (suffixed) name.
async fn verify_hosted_copies(
    purl: &str,
    copies: &HostedCopies,
    record: &PatchRecord,
) -> Result<(), String> {
    use crate::patch::jvm_jar::{self, RecordShape};
    if copies.paths.is_empty() {
        return Err("package_not_found".to_string());
    }
    if let RecordShape::Members { jar_leaf } = jvm_jar::classify(purl, &record.files) {
        let jar_leaf = match &copies.rename {
            Some((from, to)) => rename_leaf(&jar_leaf, from, to),
            None => jar_leaf,
        };
        for path in &copies.paths {
            verify_member_copies(path, &jar_leaf, record).await?;
        }
        return Ok(());
    }
    let renamed;
    let record = match &copies.rename {
        Some((from, to)) => {
            renamed = rename_record_files(record, from, to);
            &renamed
        }
        None => record,
    };
    verify_every_copy(&copies.paths, record, Judge::Content).await?;
    if Ecosystem::from_purl(purl) == Some(Ecosystem::Npm) && touches_npm_manifest(record) {
        for path in &copies.paths {
            if unresolved_npm_dependency(path).await.is_some() {
                return Err(DEPENDENCY_NOT_INSTALLED.to_string());
            }
        }
    }
    Ok(())
}

/// The omission tag of a hosted npm copy that carries the patched bytes
/// but whose patched `package.json` declares a dependency node cannot
/// resolve from it (#1462): the lock never locked it, so the package was
/// installed without it.
pub const DEPENDENCY_NOT_INSTALLED: &str = "dependency_not_installed";

/// Whether an npm `record` patches the package's own `package.json`, the
/// only way a patch changes the dependencies its package declares.
fn touches_npm_manifest(record: &PatchRecord) -> bool {
    npm_manifest_after_hash(record).is_some()
}

/// The patched `package.json`'s afterHash when an npm `record` patches it.
pub fn npm_manifest_after_hash(record: &PatchRecord) -> Option<&str> {
    record
        .files
        .iter()
        .find(|(key, _)| key.strip_prefix("package/").unwrap_or(key) == "package.json")
        .map(|(_, info)| info.after_hash.as_str())
}

/// The first dependency of the installed npm copy at `pkg_path` that node
/// cannot resolve from it: no `node_modules/<name>` in the copy or in any
/// directory above its real path (node's lookup, which also finds a
/// bundled, hoisted or pnpm/bun store-sibling copy behind a root-linked
/// symlink), or the nearest such copy's version is outside the range the
/// manifest declares (a patch that changed a range the lock never locked
/// installs beside the old dependency, #1538). An optional dependency may
/// be absent, but an installed one is range-checked too. A dependency the
/// project forces itself (npm `overrides`, pnpm `pnpm.overrides`, yarn
/// `resolutions` in the project's `package.json`) is not range-checked:
/// its version is the user's choice. A copy outside a `node_modules` tree
/// (a Plug'n'Play install), an unreadable manifest, a name that is not a
/// safe package name, or a range or installed version this reader does
/// not decide is never evidence.
async fn unresolved_npm_dependency(pkg_path: &Path) -> Option<String> {
    let pkg_path = pkg_path.to_path_buf();
    crate::utils::fs::run_blocking(move || {
        // The project whose `node_modules` holds the copy.
        let project: PathBuf = pkg_path
            .components()
            .take_while(|c| c.as_os_str() != "node_modules")
            .collect();
        if project == pkg_path {
            return None;
        }
        let pkg = crate::vendor::common::read_package_json(&pkg_path)?;
        let real = std::fs::canonicalize(&pkg_path).ok()?;
        // Once per package, not per dependency.
        let bound = crate::utils::repo_root::ReadBoundary::upward(
            crate::utils::repo_root::ReadScope::Workspace,
            &real,
        );
        let map = |field: &str| pkg.get(field).and_then(serde_json::Value::as_object);
        let optional = map("optionalDependencies");
        let overrides = project_overrides(&project);
        let owner = pkg.get("name").and_then(serde_json::Value::as_str);
        let required = map("dependencies")
            .into_iter()
            .flatten()
            .filter(|(name, _)| optional.is_none_or(|o| !o.contains_key(*name)))
            .map(|entry| (entry, false));
        let optional = optional.into_iter().flatten().map(|entry| (entry, true));
        required
            .chain(optional)
            .filter(|((name, _), _)| crate::vendor::npm_common::is_safe_npm_name(name))
            .find(
                |((name, spec), optional)| match node_resolve(&bound, &real, name) {
                    None => !optional,
                    Some(_) if forces(&overrides, owner, name) => false,
                    Some(copy) => spec
                        .as_str()
                        .and_then(declared_npm_range)
                        .is_some_and(|range| !copy_admitted(&copy, range)),
                },
            )
            .map(|((name, _), _)| name.clone())
    })
    .await
}

/// The version overrides the project's own `package.json` declares, as
/// `(parent, target)` package names: npm `overrides`, pnpm
/// `pnpm.overrides` and yarn `resolutions`, each forcing a version (not
/// `*` or empty). `parent` is the package an override is scoped under
/// (npm nesting, pnpm `parent>target`, yarn `parent/target`), `None` for
/// one that applies wherever the target installs (`target`, `**/target`).
/// A nested npm override's parent is itself forced only by its `"."`.
fn project_overrides(project: &Path) -> Vec<(Option<String>, String)> {
    use crate::formats::yarn::patterns::resolution_selector_target as target_of;
    // `*` and an empty value keep the declared range; `$name` pins the
    // root's own spec, which is still the user's choice.
    fn pins(value: &serde_json::Value) -> bool {
        value
            .as_str()
            .is_some_and(|v| !matches!(v.trim(), "" | "*"))
    }
    fn npm(
        value: &serde_json::Value,
        parent: Option<&str>,
        out: &mut Vec<(Option<String>, String)>,
    ) {
        for (key, nested) in value.as_object().into_iter().flatten() {
            let Some(name) = (key != ".").then(|| target_of(key)).flatten() else {
                continue;
            };
            if pins(nested) || nested.get(".").is_some_and(pins) {
                out.push((parent.map(str::to_string), name.to_string()));
            }
            npm(nested, Some(name), out);
        }
    }
    let mut out = Vec::new();
    let Some(pkg) = crate::vendor::common::read_package_json(project) else {
        return out;
    };
    if let Some(overrides) = pkg.get("overrides") {
        npm(overrides, None, &mut out);
    }
    let selectors = |value: Option<&serde_json::Value>| {
        value
            .and_then(serde_json::Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(_, v)| pins(v))
            .map(|(k, _)| k.clone())
            .collect::<Vec<String>>()
    };
    for key in selectors(pkg.pointer("/pnpm/overrides")) {
        let mut chain = key.rsplit('>');
        if let Some(target) = chain.next().and_then(target_of) {
            let parent = chain.next().and_then(target_of).map(str::to_string);
            out.push((parent, target.to_string()));
        }
    }
    for key in selectors(pkg.get("resolutions")) {
        let mut chain = yarn_selector_segments(&key).into_iter().rev();
        if let Some(target) = chain.next().and_then(target_of) {
            // `parent/**/target` is scoped under `parent` like
            // `parent/target`; only a leading `**/` applies everywhere.
            let parent = chain.find(|s| *s != "**").and_then(target_of);
            out.push((parent.map(str::to_string), target.to_string()));
        }
    }
    out
}

/// A yarn `resolutions` selector's `/`-separated segments, a scope's own
/// separator kept inside its segment (`a/@s/b@1` → `a`, `@s/b@1`).
fn yarn_selector_segments(selector: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, _) in selector.match_indices('/') {
        if !selector[start..i].starts_with('@') || selector[start..i].contains('/') {
            out.push(&selector[start..i]);
            start = i + 1;
        }
    }
    out.push(&selector[start..]);
    out
}

/// Whether an override of `overrides` forces the dependency `name` of the
/// package `owner`: one that applies everywhere, or one scoped under
/// `owner` itself.
fn forces(overrides: &[(Option<String>, String)], owner: Option<&str>, name: &str) -> bool {
    overrides.iter().any(|(parent, target)| {
        target == name && parent.as_deref().is_none_or(|p| Some(p) == owner)
    })
}

/// The copy of the package `name` node resolves from the package directory
/// `from`: `<dir>/node_modules/<name>` for the nearest of `from` and its
/// ancestors that is not itself a `node_modules` directory.
///
/// Inside a git checkout a copy above its root is never read: `None`, so
/// the dependency is unresolved rather than verified from outside.
fn node_resolve(
    bound: &crate::utils::repo_root::ReadBoundary,
    from: &Path,
    name: &str,
) -> Option<PathBuf> {
    from.ancestors()
        .filter(|dir| dir.file_name().is_none_or(|n| n != "node_modules"))
        .map(|dir| dir.join("node_modules").join(name))
        .find(|copy| copy.exists())
        .filter(|copy| bound.contains(copy))
}

/// The registry semver range of a `dependencies` value: the value itself,
/// or an `npm:<name>@<range>` alias's range. `None` for any other spec (a
/// path, url, git or workspace dependency, a bare alias).
fn declared_npm_range(spec: &str) -> Option<&str> {
    let range = match spec.strip_prefix("npm:") {
        Some(target) => &target[target.get(1..)?.find('@')? + 2..],
        None => spec,
    };
    (!range.contains([':', '/', '#', '@'])).then_some(range.trim())
}

/// Whether the installed copy's `package.json` version is in `range`; a
/// version or range [`npm_range_admits`] does not decide admits it.
fn copy_admitted(copy: &Path, range: &str) -> bool {
    let version = crate::vendor::common::read_package_json(copy)
        .and_then(|pkg| pkg.get("version")?.as_str().map(str::to_string));
    version.is_none_or(|v| npm_range_admits(range, &v) != Some(false))
}

/// Whether `rest` (what follows a matched `from` prefix) starts a new name
/// component: a classifier (`-`) or an extension (`.` not followed by a
/// digit, so `lib-1.0` + `.1.jar` is a different version).
fn whole_component(rest: &str) -> bool {
    rest.starts_with('-')
        || rest
            .strip_prefix('.')
            .is_some_and(|ext| !ext.is_empty() && !ext.starts_with(|c: char| c.is_ascii_digit()))
}

/// `name` re-prefixed `to` when it starts with the whole component `from`.
fn rename_leaf(name: &str, from: &str, to: &str) -> String {
    match name.strip_prefix(from).filter(|rest| whole_component(rest)) {
        Some(rest) => format!("{to}{rest}"),
        None => name.to_string(),
    }
}

/// `record` with every file key whose name starts with the whole component
/// `from` — followed by `-` (a classifier) or by a `.` that opens an
/// extension, not a version continuation (`lib-1.0` + `.jar`, never
/// `lib-1.0` + `.1.jar`) — re-prefixed `to`; other keys are kept as they
/// are (and so still verify as-is).
fn rename_record_files(record: &PatchRecord, from: &str, to: &str) -> PatchRecord {
    let mut renamed = record.clone();
    renamed.files = record
        .files
        .iter()
        .map(|(key, info)| {
            // An API key's `package/` prefix is kept around the renamed name.
            let (prefix, name) = match key.strip_prefix("package/") {
                Some(name) => ("package/", name),
                None => ("", key.as_str()),
            };
            (
                format!("{prefix}{}", rename_leaf(name, from, to)),
                info.clone(),
            )
        })
        .collect();
    renamed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::{PatchFileInfo, PatchRecord};
    use std::collections::HashMap;

    /// Node resolution never verifies from a copy above the repository
    /// root; without a checkout it resolves as before.
    #[test]
    fn node_resolve_stays_in_the_repository() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = std::fs::canonicalize(tmp.path()).unwrap();
        let from = outer.join("repo/node_modules/a");
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(outer.join("node_modules/dep")).unwrap();
        std::fs::create_dir_all(outer.join("repo/.git")).unwrap();
        let bound = |from: &Path| {
            crate::utils::repo_root::ReadBoundary::upward(
                crate::utils::repo_root::ReadScope::Workspace,
                from,
            )
        };
        assert_eq!(node_resolve(&bound(&from), &from, "dep"), None);
        std::fs::remove_dir(outer.join("repo/.git")).unwrap();
        assert_eq!(
            node_resolve(&bound(&from), &from, "dep"),
            Some(outer.join("node_modules/dep"))
        );
    }

    fn record_with_one_file(after_hash: &str) -> PatchRecord {
        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: after_hash.to_string(),
                mode: None,
            },
        );
        PatchRecord {
            uuid: "u".to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        }
    }

    #[tokio::test]
    async fn applied_when_all_files_match_after_hash() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/x@1.0.0".to_string(), record_with_one_file(&hash));

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()]);
        assert!(out.failed.is_empty());
    }

    /// Regression (#1756): npm drops the `\r` of a bin's CRLF shebang at
    /// install, so a correctly patched hosted install carries the patched
    /// bytes in npm's form. VEX attests it instead of omitting it as
    /// `hash_mismatch`.
    #[tokio::test]
    async fn applied_when_npm_fixed_the_patched_bin_shebang() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let hash = compute_git_sha256_from_bytes(b"#!/usr/bin/env node\r\npatched();\r\n");
        tokio::fs::write(
            pkg_dir.path().join("index.js"),
            b"#!/usr/bin/env node\npatched();\r\n",
        )
        .await
        .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/x@1.0.0".to_string(), record_with_one_file(&hash));
        let paths = HashMap::from([("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf())]);

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()], "{out:?}");
        assert!(out.failed.is_empty(), "{out:?}");
    }

    /// `judge_installed_record` agrees with `verify_patch_record` on npm's
    /// LF-shebang form of a patched bin (#1756): patched, not stale.
    #[tokio::test]
    async fn judge_installed_record_accepts_npm_fixed_bin() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let hash = compute_git_sha256_from_bytes(b"#!/usr/bin/env node\r\npatched();\r\n");
        tokio::fs::write(
            pkg_dir.path().join("index.js"),
            b"#!/usr/bin/env node\npatched();\r\n",
        )
        .await
        .unwrap();
        let record = record_with_one_file(&hash);
        assert!(verify_patch_record(pkg_dir.path(), &record).await.is_ok());
        let judged = judge_installed_record(pkg_dir.path(), &record).await;
        assert!(judged.patched && !judged.stale_evidence, "{judged:?}");
    }

    /// Two nested copies of one `name@version`: `(dir, bytes)` each.
    async fn two_copies(a: &[u8], b: &[u8]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let root = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        for (i, bytes) in [a, b].into_iter().enumerate() {
            let dir = root.path().join(format!("copy{i}"));
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(dir.join("index.js"), bytes).await.unwrap();
            paths.push(dir);
        }
        (root, paths)
    }

    /// Regression (#516): an installed-tree record verifies only when EVERY
    /// copy does, whichever copy the crawler met first; the unpatched
    /// copy's tag is reported.
    #[tokio::test]
    async fn every_installed_copy_must_verify() {
        let patched = b"patched-content";
        let pristine = b"pristine-content";
        let hash = compute_git_sha256_from_bytes(patched);
        let mut record = record_with_one_file(&hash);
        record.files.get_mut("index.js").unwrap().before_hash =
            compute_git_sha256_from_bytes(pristine);
        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/x@1.0.0".to_string(), record);

        for (a, b) in [(&patched[..], &pristine[..]), (&pristine[..], &patched[..])] {
            let (_root, paths) = two_copies(a, b).await;
            let copies = HashMap::from([("pkg:npm/x@1.0.0".to_string(), paths)]);
            let out = applied_patches_with_copies(&manifest, &copies, None).await;
            assert!(
                out.applied.is_empty(),
                "a pristine copy must block attestation"
            );
            assert_eq!(out.failed[0].reason, "not_applied");
        }

        let (_root, paths) = two_copies(patched, patched).await;
        let copies = HashMap::from([("pkg:npm/x@1.0.0".to_string(), paths)]);
        let out = applied_patches_with_copies(&manifest, &copies, None).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()]);
        assert!(out.failed.is_empty());
    }

    /// An empty copy list is `package_not_found`, never a vacuous pass.
    #[tokio::test]
    async fn empty_copy_list_is_package_not_found() {
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            record_with_one_file("deadbeef"),
        );
        let copies = HashMap::from([("pkg:npm/x@1.0.0".to_string(), Vec::new())]);
        let out = applied_patches_with_copies(&manifest, &copies, None).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "package_not_found");
    }

    #[tokio::test]
    async fn missing_path_falls_into_failed() {
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            record_with_one_file("deadbeef"),
        );

        let paths: HashMap<String, PathBuf> = HashMap::new();
        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].reason, "package_not_found");
    }

    #[tokio::test]
    async fn hash_mismatch_falls_into_failed() {
        let pkg_dir = tempfile::tempdir().unwrap();
        tokio::fs::write(pkg_dir.path().join("index.js"), b"not the right content")
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "hash_mismatch");
    }

    #[tokio::test]
    async fn missing_file_falls_into_failed() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.failed[0].reason, "file_not_found");
    }

    #[tokio::test]
    async fn partial_apply_still_fails() {
        // Two files in the patch: only one is patched on disk → patch
        // is not "fully" applied → reported as failed (not_applied for
        // the second file).
        let pkg_dir = tempfile::tempdir().unwrap();
        let patched_a = b"AAA";
        let hash_a = compute_git_sha256_from_bytes(patched_a);
        let original_b = b"original-b";
        let before_b = compute_git_sha256_from_bytes(original_b);

        tokio::fs::write(pkg_dir.path().join("a.js"), patched_a)
            .await
            .unwrap();
        tokio::fs::write(pkg_dir.path().join("b.js"), original_b)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: hash_a,
                mode: None,
            },
        );
        files.insert(
            "b.js".to_string(),
            PatchFileInfo {
                before_hash: before_b,
                after_hash: "deadbeef".to_string(),
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "not_applied");
    }

    // ── Edge-case + degenerate-input coverage ─────────────────────

    /// `VerifyOutcome::default()` is the empty outcome — defaulting
    /// is used by the CLI's `--no-verify` path.
    #[test]
    fn outcome_default_is_empty() {
        let o = VerifyOutcome::default();
        assert!(o.applied.is_empty());
        assert!(o.failed.is_empty());
        assert!(o.vendored.is_empty());
        assert!(o.vendored_out_of_sync.is_empty());
    }

    /// `FailedPatch` equality + clone for downstream consumers
    /// (the CLI emits these in `--json` warnings).
    #[test]
    fn failed_patch_value_semantics() {
        let a = FailedPatch {
            purl: "pkg:npm/x@1".to_string(),
            reason: "hash_mismatch".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    /// Empty manifest → empty outcome. No iteration, no panic.
    #[tokio::test]
    async fn empty_manifest_returns_empty_outcome() {
        let manifest = PatchManifest::new();
        let paths: HashMap<String, PathBuf> = HashMap::new();
        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert!(out.failed.is_empty());
    }

    /// A patch with `files = {}` must NOT be treated as applied.
    /// Verification requires positive on-disk evidence before a patch
    /// is attested as `not_affected`; a zero-file record offers nothing
    /// to hash, so it is omitted with reason `no_files`. Attesting it as
    /// "fixed" would be an evidence-free claim, contradicting the
    /// module's "omit when unconfirmed" contract. (The `--no-verify`
    /// path, which trusts the manifest wholesale, is unaffected — it
    /// never calls this function.)
    #[tokio::test]
    async fn patch_record_with_zero_files_is_not_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/empty@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files: HashMap::new(),
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert(
            "pkg:npm/empty@1.0.0".to_string(),
            pkg_dir.path().to_path_buf(),
        );

        let out = applied_patches(&manifest, &paths).await;
        assert!(
            out.applied.is_empty(),
            "a zero-file patch must not be attested as applied"
        );
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].purl, "pkg:npm/empty@1.0.0");
        assert_eq!(out.failed[0].reason, "no_files");
    }

    /// Extra `package_paths` entries that aren't in the manifest
    /// are ignored — we iterate manifest entries, not the map.
    #[tokio::test]
    async fn extra_package_paths_are_ignored() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let patched = b"patched";
        let hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(pkg_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/x@1.0.0".to_string(), record_with_one_file(&hash));

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());
        // Stray entry not in the manifest.
        paths.insert(
            "pkg:npm/stray@9.9.9".to_string(),
            pkg_dir.path().to_path_buf(),
        );

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied.len(), 1);
        assert_eq!(out.applied[0], "pkg:npm/x@1.0.0");
        assert!(out.failed.is_empty());
    }

    /// Multi-file patch where the FIRST file fails — the iteration
    /// halts after the first failure (we don't keep going to
    /// surface every reason). Lock this in so future refactors
    /// don't accidentally start running the second file's check.
    ///
    /// The patch lists two files. `a.js` has the wrong content (no
    /// match for before_hash or after_hash); `b.js` is fine. Order
    /// is non-deterministic across HashMap iteration, so we only
    /// assert "one failure reason", not which one.
    #[tokio::test]
    async fn multi_file_first_failure_short_circuits() {
        let pkg_dir = tempfile::tempdir().unwrap();
        // a.js: corrupt
        tokio::fs::write(pkg_dir.path().join("a.js"), b"garbage")
            .await
            .unwrap();
        // b.js: at the right after_hash so it would pass.
        let patched_b = b"patched-b";
        let hash_b = compute_git_sha256_from_bytes(patched_b);
        tokio::fs::write(pkg_dir.path().join("b.js"), patched_b)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: "deadbeef".to_string(),
                mode: None,
            },
        );
        files.insert(
            "b.js".to_string(),
            PatchFileInfo {
                before_hash: "cccc".to_string(),
                after_hash: hash_b,
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed.len(), 1, "first failure must short-circuit");
        // Reason depends on iteration order, but it MUST be one of
        // the two failure tags (not the success path).
        let reason = &out.failed[0].reason;
        assert!(
            matches!(reason.as_str(), "hash_mismatch" | "not_applied"),
            "unexpected reason: {reason}"
        );
    }

    /// A new-file patch (empty `beforeHash`) whose file exists on disk
    /// at the `afterHash` content counts as applied. `verify_file_patch`
    /// returns `AlreadyPatched` before its is-new-file `Ready` branch, so
    /// the created-and-applied case is not misreported as `not_applied`.
    #[tokio::test]
    async fn new_file_present_at_after_hash_is_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let created = b"freshly-created-file";
        let hash = compute_git_sha256_from_bytes(created);
        tokio::fs::write(pkg_dir.path().join("new.js"), created)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "new.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(), // new file
                after_hash: hash,
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()]);
        assert!(out.failed.is_empty());
    }

    /// A new-file patch whose file is absent on disk is `not_applied`
    /// (the creation hasn't happened yet) — NOT `file_not_found`. The
    /// empty `beforeHash` routes through the `Ready` branch.
    #[tokio::test]
    async fn new_file_absent_is_not_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let mut files = HashMap::new();
        files.insert(
            "new.js".to_string(),
            PatchFileInfo {
                before_hash: String::new(), // new file, not yet created
                after_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    .to_string(),
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "not_applied");
    }

    /// A no-op patch where `beforeHash == afterHash` and the file is at
    /// that content is applied — `verify_file_patch` checks `afterHash`
    /// first, so it never mistakes the file for the un-patched `Ready`
    /// state.
    #[tokio::test]
    async fn noop_patch_before_equals_after_is_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let content = b"unchanged-content";
        let hash = compute_git_sha256_from_bytes(content);
        tokio::fs::write(pkg_dir.path().join("index.js"), content)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: hash.clone(),
                after_hash: hash,
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()]);
        assert!(out.failed.is_empty());
    }

    /// A multi-file patch where EVERY file is at its `afterHash` is
    /// applied — the loop must run to completion (no early `Ok`) and
    /// bucket the PURL into `applied`.
    #[tokio::test]
    async fn multi_file_all_patched_is_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        let a = b"patched-a";
        let b = b"patched-b";
        let hash_a = compute_git_sha256_from_bytes(a);
        let hash_b = compute_git_sha256_from_bytes(b);
        tokio::fs::write(pkg_dir.path().join("a.js"), a)
            .await
            .unwrap();
        tokio::fs::write(pkg_dir.path().join("b.js"), b)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "a.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: hash_a,
                mode: None,
            },
        );
        files.insert(
            "b.js".to_string(),
            PatchFileInfo {
                before_hash: "bbbb".to_string(),
                after_hash: hash_b,
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/x@1.0.0".to_string()]);
        assert!(out.failed.is_empty());
    }

    /// A manifest with both an applied PURL and a failing PURL splits
    /// cleanly across the two buckets. Order is HashMap-nondeterministic,
    /// so we assert membership, not index.
    #[tokio::test]
    async fn mixed_manifest_splits_into_both_buckets() {
        let ok_dir = tempfile::tempdir().unwrap();
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(ok_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        // Failing package: file present but at the wrong content.
        let bad_dir = tempfile::tempdir().unwrap();
        tokio::fs::write(bad_dir.path().join("index.js"), b"wrong")
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/ok@1.0.0".to_string(), record_with_one_file(&hash));
        manifest.patches.insert(
            "pkg:npm/bad@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/ok@1.0.0".to_string(), ok_dir.path().to_path_buf());
        paths.insert(
            "pkg:npm/bad@1.0.0".to_string(),
            bad_dir.path().to_path_buf(),
        );

        let out = applied_patches(&manifest, &paths).await;
        assert_eq!(out.applied, vec!["pkg:npm/ok@1.0.0".to_string()]);
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].purl, "pkg:npm/bad@1.0.0");
        assert_eq!(out.failed[0].reason, "hash_mismatch");
    }

    /// SECURITY: a path-escaping manifest key (`../evil.js`) must NEVER
    /// be attested as applied — even when the out-of-tree file it points
    /// at happens to hash to the record's `afterHash`. `verify_file_patch`
    /// fail-closes on the `is_safe_relative_subpath` guard *before* reading
    /// anything, so a poisoned manifest cannot launder an arbitrary
    /// on-disk file into a `not_affected` VEX attestation.
    #[tokio::test]
    async fn path_escaping_key_is_never_applied() {
        let root = tempfile::tempdir().unwrap();
        let pkg_dir = root.path().join("pkg");
        tokio::fs::create_dir(&pkg_dir).await.unwrap();

        // An out-of-tree file whose content matches the after_hash we
        // will claim. If the guard were missing, verification would read
        // this and wrongly report the patch as applied.
        let out_of_tree = b"out-of-tree-content";
        let hash = compute_git_sha256_from_bytes(out_of_tree);
        tokio::fs::write(root.path().join("evil.js"), out_of_tree)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "../evil.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: hash, // matches the out-of-tree file
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.clone());

        let out = applied_patches(&manifest, &paths).await;
        assert!(
            out.applied.is_empty(),
            "a path-escaping key must never be attested as applied"
        );
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].reason, "file_not_found");
    }

    /// A directory sitting where the manifest expects a file is reported
    /// as `file_not_found`, not applied — `verify_file_patch` rejects
    /// non-regular files (the hashing step refuses to read a directory).
    #[tokio::test]
    async fn directory_at_file_path_is_not_applied() {
        let pkg_dir = tempfile::tempdir().unwrap();
        // Create a directory named "index.js" where a file is expected.
        tokio::fs::create_dir(pkg_dir.path().join("index.js"))
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].reason, "file_not_found");
    }

    /// Two independently failing PURLs each produce exactly one
    /// `FailedPatch` — the failed bucket accumulates across PURLs (one
    /// failure per PURL, not collapsed or duplicated).
    #[tokio::test]
    async fn multiple_failing_purls_each_recorded() {
        // bad1: file present at wrong content → hash_mismatch.
        let bad1 = tempfile::tempdir().unwrap();
        tokio::fs::write(bad1.path().join("index.js"), b"wrong")
            .await
            .unwrap();
        // bad2: file absent → file_not_found.
        let bad2 = tempfile::tempdir().unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/bad1@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );
        manifest.patches.insert(
            "pkg:npm/bad2@1.0.0".to_string(),
            record_with_one_file(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/bad1@1.0.0".to_string(), bad1.path().to_path_buf());
        paths.insert("pkg:npm/bad2@1.0.0".to_string(), bad2.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed.len(), 2, "one FailedPatch per failing PURL");

        let mut reasons: Vec<&str> = out.failed.iter().map(|f| f.reason.as_str()).collect();
        reasons.sort_unstable();
        assert_eq!(reasons, vec!["file_not_found", "hash_mismatch"]);
    }

    /// At most ONE `FailedPatch` is recorded per PURL even when several
    /// files would fail — `verify_patch_record` returns on the first
    /// failure. Two distinct failing files, single failure recorded.
    #[tokio::test]
    async fn at_most_one_failure_recorded_per_purl() {
        let pkg_dir = tempfile::tempdir().unwrap();
        // a.js: hash mismatch (neither before nor after).
        tokio::fs::write(pkg_dir.path().join("a.js"), b"garbage")
            .await
            .unwrap();
        // b.js: absent → would be file_not_found.

        let mut files = HashMap::new();
        files.insert(
            "a.js".to_string(),
            PatchFileInfo {
                before_hash: "aaaa".to_string(),
                after_hash: "deadbeef".to_string(),
                mode: None,
            },
        );
        files.insert(
            "b.js".to_string(),
            PatchFileInfo {
                before_hash: "bbbb".to_string(),
                after_hash: "deadbeef".to_string(),
                mode: None,
            },
        );

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            "pkg:npm/x@1.0.0".to_string(),
            PatchRecord {
                uuid: "u".to_string(),
                exported_at: String::new(),
                files,
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            },
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/x@1.0.0".to_string(), pkg_dir.path().to_path_buf());

        let out = applied_patches(&manifest, &paths).await;
        assert!(out.applied.is_empty());
        assert_eq!(
            out.failed.len(),
            1,
            "one FailedPatch per PURL, not per file"
        );
        assert!(
            matches!(
                out.failed[0].reason.as_str(),
                "hash_mismatch" | "file_not_found"
            ),
            "unexpected reason: {}",
            out.failed[0].reason
        );
    }

    // ── Vendored-patch awareness (`applied_patches_with_vendor`) ──

    use crate::vendor::state::{VendorArtifact, VendorEntry};

    /// Canonical-grammar patch UUID — `verify_vendored_patch_record`
    /// validates the uuid path level, so vendor fixtures must use a real
    /// uuid (unlike the `"u"` shorthand of the installed-tree tests).
    const VUUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";

    fn vendor_entry(purl: &str, rel_path: &str) -> VendorEntry {
        VendorEntry::new(
            "cargo".to_string(),
            purl.to_string(),
            VUUID.to_string(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: rel_path.to_string(),
                sha256: String::new(),
                size: None,
                platform_locked: None,
                file_inventory: None,
            },
            Vec::new(),
        )
    }

    /// `applied_patches` must be exactly `applied_patches_with_vendor(.., None)`
    /// on a mixed fixture (one applied, one failed) — the wrapper carries the
    /// pre-vendor contract verbatim, with an empty `vendored` set.
    #[tokio::test]
    async fn wrapper_equals_with_vendor_none() {
        let ok_dir = tempfile::tempdir().unwrap();
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);
        tokio::fs::write(ok_dir.path().join("index.js"), patched)
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert("pkg:npm/ok@1.0.0".to_string(), record_with_one_file(&hash));
        manifest.patches.insert(
            "pkg:npm/missing@2.0.0".to_string(),
            record_with_one_file("deadbeef"),
        );

        let mut paths = HashMap::new();
        paths.insert("pkg:npm/ok@1.0.0".to_string(), ok_dir.path().to_path_buf());

        let a = applied_patches(&manifest, &paths).await;
        let b = applied_patches_with_vendor(&manifest, &paths, None).await;
        assert_eq!(a.applied, b.applied);
        assert_eq!(a.failed, b.failed);
        assert!(a.vendored.is_empty());
        assert!(b.vendored.is_empty());
    }

    /// Happy path: a vendor-state entry + healthy vendored dir attests the
    /// PURL with the installed tree entirely ABSENT (`package_paths` empty —
    /// the post-vendor `node_modules`-less checkout). The PURL lands in BOTH
    /// `applied` and `vendored`.
    #[tokio::test]
    async fn vendored_dir_attests_without_installed_tree() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);
        let dir = root.path().join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("index.js"), patched)
            .await
            .unwrap();

        let mut rec = record_with_one_file(&hash);
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };

        let paths: HashMap<String, PathBuf> = HashMap::new(); // no installed tree
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert!(out.failed.is_empty());
        assert!(
            out.vendored_out_of_sync.is_empty(),
            "an ABSENT installed tree is the expected post-vendor state — no drift flag"
        );
    }

    /// A vendored Maven entry's Gradle `files-2.1` copy is a pristine
    /// sibling the vendored build never reads (exclusiveContent on the
    /// committed repository), never `vendored_out_of_sync`; a pristine
    /// `~/.m2` copy still is.
    #[tokio::test]
    async fn vendored_gradle_cache_copy_is_not_out_of_sync() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/com.example/lib@1.0";
        let rel = format!(".socket/vendor/maven/{VUUID}/lib-1.0");
        let patched = b"patched-content";
        let dir = root.path().join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("index.js"), patched)
            .await
            .unwrap();
        let mut rec = record_with_one_file(&compute_git_sha256_from_bytes(patched));
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries: HashMap::from([(purl.to_string(), vendor_entry(purl, &rel))]),
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let version = root
            .path()
            .join("home/.gradle/caches/modules-2/files-2.1/com.example/lib/1.0");
        let hash_dir = version.join("a".repeat(40));
        tokio::fs::create_dir_all(&hash_dir).await.unwrap();
        tokio::fs::write(hash_dir.join("index.js"), b"pristine")
            .await
            .unwrap();
        let copies = HashMap::from([(purl.to_string(), vec![version.clone()])]);
        let out = applied_patches_with_copies(&manifest, &copies, Some(&ctx)).await;
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert!(out.vendored_out_of_sync.is_empty(), "{out:?}");

        let m2 = root.path().join("home/.m2/repository/com/example/lib/1.0");
        tokio::fs::create_dir_all(&m2).await.unwrap();
        tokio::fs::write(m2.join("index.js"), b"pristine")
            .await
            .unwrap();
        let copies = HashMap::from([(purl.to_string(), vec![version, m2])]);
        let out = applied_patches_with_copies(&manifest, &copies, Some(&ctx)).await;
        assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
    }

    /// A manifest PURL matches a vendor entry recorded under a different map
    /// key when `entry.base_purl` equals it (qualified-key manifests resolve
    /// to the base-PURL ledger entry).
    #[tokio::test]
    async fn vendor_entry_matched_by_base_purl() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);
        let dir = root.path().join(&rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("index.js"), patched)
            .await
            .unwrap();

        let mut rec = record_with_one_file(&hash);
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        // Keyed by some other (qualified) string; base_purl carries the match.
        let mut entries = HashMap::new();
        entries.insert(
            "pkg:cargo/serde@1.0.0?qualifier=x".to_string(),
            vendor_entry(purl, &rel),
        );
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };

        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert_eq!(out.vendored, vec![purl.to_string()]);
    }

    /// Precedence, healthy direction: the installed tree still holds the
    /// UN-patched bytes (expected after vendoring — the lockfile points at
    /// the vendored copy now) while the vendor artifact is healthy. The
    /// vendor path must win: applied + vendored, no `not_applied` failure.
    #[tokio::test]
    async fn healthy_vendor_beats_unpatched_installed_tree() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let original = b"original-unpatched";
        let patched = b"patched-content";
        let before = compute_git_sha256_from_bytes(original);
        let after = compute_git_sha256_from_bytes(patched);

        // Vendored copy: patched.
        let vdir = root.path().join(&rel);
        tokio::fs::create_dir_all(&vdir).await.unwrap();
        tokio::fs::write(vdir.join("index.js"), patched)
            .await
            .unwrap();
        // Installed tree: still original.
        let installed = root.path().join("installed");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(installed.join("index.js"), original)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let rec = PatchRecord {
            uuid: VUUID.to_string(),
            exported_at: String::new(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let mut paths = HashMap::new();
        paths.insert(purl.to_string(), installed);

        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(
            out.applied,
            vec![purl.to_string()],
            "the unpatched installed tree must not block a healthy vendor attestation"
        );
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert!(out.failed.is_empty());
        // Disclosure: the live tree is present and pristine-unpatched — the
        // attestation stands (committed artifact is the product) but the
        // drift must be reported so the CLI can advise a re-install.
        assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
    }

    /// Drift disclosure covers EVERY installed copy: a first copy in sync
    /// must not hide an out-of-sync second one (#516).
    #[tokio::test]
    async fn vendored_drift_probe_checks_every_installed_copy() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let original = b"original-unpatched";
        let patched = b"patched-content";
        let before = compute_git_sha256_from_bytes(original);
        let after = compute_git_sha256_from_bytes(patched);

        let vdir = root.path().join(&rel);
        tokio::fs::create_dir_all(&vdir).await.unwrap();
        tokio::fs::write(vdir.join("index.js"), patched)
            .await
            .unwrap();
        let mut installed = Vec::new();
        for (name, bytes) in [("in-sync", &patched[..]), ("drifted", &original[..])] {
            let dir = root.path().join(name);
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(dir.join("index.js"), bytes).await.unwrap();
            installed.push(dir);
        }

        let mut files = HashMap::new();
        files.insert(
            "index.js".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let rec = PatchRecord {
            uuid: VUUID.to_string(),
            exported_at: String::new(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let copies = HashMap::from([(purl.to_string(), installed)]);

        let out = applied_patches_with_copies(&manifest, &copies, Some(&ctx)).await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
        // The copy that drifted is the one named, not the first crawled.
        assert_eq!(
            out.vendored_out_of_sync_copies,
            vec![(purl.to_string(), root.path().join("drifted"))]
        );
    }

    /// #2076: a gem's warning names every gem-home copy that drifted (each
    /// gem home needs its own cleanup), where other ecosystems stop at the
    /// first. The purl is still flagged once.
    #[tokio::test]
    async fn vendored_drift_probe_lists_every_drifted_gem_copy() {
        for (eco, listed) in [("gem", 2), ("cargo", 1)] {
            let purl = &format!("pkg:{eco}/rack@2.2.8");
            let root = tempfile::tempdir().unwrap();
            let rel = format!(".socket/vendor/{eco}/{VUUID}/rack-2.2.8");
            let patched = b"patched-content";
            let vdir = root.path().join(&rel);
            tokio::fs::create_dir_all(&vdir).await.unwrap();
            tokio::fs::write(vdir.join("index.js"), patched)
                .await
                .unwrap();
            let mut installed = Vec::new();
            for home in ["home-a", "home-b"] {
                let dir = root.path().join(home).join("gems/rack-2.2.8");
                tokio::fs::create_dir_all(&dir).await.unwrap();
                tokio::fs::write(dir.join("index.js"), b"pristine")
                    .await
                    .unwrap();
                installed.push(dir);
            }

            let mut rec = record_with_one_file(&compute_git_sha256_from_bytes(patched));
            rec.uuid = VUUID.to_string();
            let mut manifest = PatchManifest::new();
            manifest.patches.insert(purl.to_string(), rec);
            let ctx = VendorContext {
                project_root: root.path().to_path_buf(),
                entries: HashMap::from([(purl.to_string(), vendor_entry(purl, &rel))]),
                go_patches: HashMap::new(),
                hosted: HashMap::new(),
                hosted_wired: Default::default(),
            };
            let copies = HashMap::from([(purl.to_string(), installed.clone())]);

            let out = applied_patches_with_copies(&manifest, &copies, Some(&ctx)).await;
            assert_eq!(out.vendored, vec![purl.to_string()]);
            assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
            let expected: Vec<(String, PathBuf)> = installed
                .into_iter()
                .take(listed)
                .map(|copy| (purl.to_string(), copy))
                .collect();
            assert_eq!(out.vendored_out_of_sync_copies, expected, "{purl}");
        }
    }

    /// Go vendored: the crawler's module-cache `M@v` is pristine by
    /// construction (immutable, go.sum-verified; the directory `replace`
    /// builds the committed copy), so it is never reported out of sync —
    /// every developer machine that ran `vendor` has it.
    #[tokio::test]
    async fn golang_pristine_module_cache_copy_is_not_out_of_sync() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:golang/github.com/foo/bar@v1.4.2";
        let rel = format!(".socket/vendor/golang/{VUUID}/github.com/foo/bar@v1.4.2");
        let patched = b"package bar // patched\n";
        let vdir = root.path().join(&rel);
        tokio::fs::create_dir_all(&vdir).await.unwrap();
        tokio::fs::write(vdir.join("index.js"), patched)
            .await
            .unwrap();
        let cache = root.path().join("gomodcache/github.com/foo/bar@v1.4.2");
        tokio::fs::create_dir_all(&cache).await.unwrap();
        tokio::fs::write(cache.join("index.js"), b"package bar // pristine\n")
            .await
            .unwrap();

        let mut rec = record_with_one_file(&compute_git_sha256_from_bytes(patched));
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);
        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let mut paths = HashMap::new();
        paths.insert(purl.to_string(), cache);

        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert!(
            out.vendored_out_of_sync.is_empty(),
            "the pristine module cache is not drift: {:?}",
            out.vendored_out_of_sync
        );
    }

    /// Disclosure probe, tampered direction: the vendor artifact is healthy
    /// (attest + vendored) while the installed tree is present with bytes
    /// matching NEITHER `beforeHash` nor `afterHash`. The verdict stands but
    /// the purl is flagged `vendored_out_of_sync` — exactly like the
    /// pristine-unpatched case, since either way the live tree is running
    /// different bytes than the attested artifact.
    #[tokio::test]
    async fn tampered_installed_tree_flagged_out_of_sync_but_attested() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);

        // Vendored copy: healthy.
        let vdir = root.path().join(&rel);
        tokio::fs::create_dir_all(&vdir).await.unwrap();
        tokio::fs::write(vdir.join("index.js"), patched)
            .await
            .unwrap();
        // Installed tree: tampered (neither before nor after content).
        let installed = root.path().join("installed");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(installed.join("index.js"), b"tampered live bytes")
            .await
            .unwrap();

        let mut rec = record_with_one_file(&hash);
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let mut paths = HashMap::new();
        paths.insert(purl.to_string(), installed);

        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(
            out.applied,
            vec![purl.to_string()],
            "a tampered LIVE tree must not block the committed-artifact attestation"
        );
        assert_eq!(out.vendored, vec![purl.to_string()]);
        assert!(out.failed.is_empty());
        assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
    }

    /// Precedence, fail-closed direction: a TAMPERED vendor artifact fails
    /// with `vendor_hash_mismatch` even though the installed tree happens to
    /// look patched — a patched-looking tree must not launder a tampered
    /// committed artifact into an attestation.
    #[tokio::test]
    async fn tampered_vendor_not_laundered_by_patched_installed_tree() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:cargo/serde@1.0.0";
        let rel = format!(".socket/vendor/cargo/{VUUID}/serde-1.0.0");
        let patched = b"patched-content";
        let hash = compute_git_sha256_from_bytes(patched);

        // Vendored copy: tampered.
        let vdir = root.path().join(&rel);
        tokio::fs::create_dir_all(&vdir).await.unwrap();
        tokio::fs::write(vdir.join("index.js"), b"tampered")
            .await
            .unwrap();
        // Installed tree: at afterHash (would verify if consulted).
        let installed = root.path().join("installed");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(installed.join("index.js"), patched)
            .await
            .unwrap();

        let mut rec = record_with_one_file(&hash);
        rec.uuid = VUUID.to_string();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);

        let mut entries = HashMap::new();
        entries.insert(purl.to_string(), vendor_entry(purl, &rel));
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries,
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let mut paths = HashMap::new();
        paths.insert(purl.to_string(), installed);

        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert!(
            out.applied.is_empty(),
            "a tampered vendor artifact must never be attested"
        );
        assert!(out.vendored.is_empty());
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].reason, "vendor_hash_mismatch");
    }

    /// The `go_patches` map verifies the redirect copy dir with the normal
    /// dir-hash check: success → `applied` (NOT `vendored`); a stale/
    /// unpatched copy → failed. No installed-tree fallback either way.
    #[tokio::test]
    async fn go_patches_copy_dir_verifies_as_applied_not_vendored() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:golang/github.com/foo/bar@v1.4.2";
        let patched = b"patched-go-source";
        let hash = compute_git_sha256_from_bytes(patched);
        let copy_dir = root
            .path()
            .join(".socket/go-patches/github.com/foo/bar@v1.4.2");
        tokio::fs::create_dir_all(&copy_dir).await.unwrap();
        tokio::fs::write(copy_dir.join("index.js"), patched)
            .await
            .unwrap();

        let mut manifest = PatchManifest::new();
        manifest
            .patches
            .insert(purl.to_string(), record_with_one_file(&hash));

        let mut go_patches = HashMap::new();
        go_patches.insert(purl.to_string(), copy_dir.clone());
        let ctx = VendorContext {
            project_root: root.path().to_path_buf(),
            entries: HashMap::new(),
            go_patches,
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };

        // No installed tree (module cache absent) — the redirect copy is
        // the consumed bytes.
        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert!(
            out.vendored.is_empty(),
            "go-patches redirects are applied, not vendored"
        );
        assert!(out.failed.is_empty());

        // Tamper the copy dir → failed with the dir-hash reason, never
        // attested.
        tokio::fs::write(copy_dir.join("index.js"), b"tampered")
            .await
            .unwrap();
        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].reason, "hash_mismatch");
    }

    /// A package dir holding `index.js` with `bytes`.
    async fn package_dir(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
        let dir = root.join(rel);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("index.js"), bytes).await.unwrap();
        dir
    }

    /// #1462: node's lookup from an installed copy finds a bundled,
    /// hoisted or pnpm-sibling dependency, also through a root-linked
    /// symlink; an optional one may be absent, and a copy outside
    /// `node_modules` is no evidence.
    #[tokio::test]
    async fn unresolved_npm_dependency_follows_node_lookup() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let put = |rel: &str, text: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let manifest = r#"{"name":"lp","dependencies":{"a":"1","@s/b":"1","opt":"1",
            "../../escape":"1"},"optionalDependencies":{"opt":"1"}}"#;

        // Hoisted layout: `a` and `@s/b` at the root; `@s/b` missing first.
        put("node_modules/lp/package.json", manifest);
        put("node_modules/a/package.json", "{}");
        let hoisted = root.join("node_modules/lp");
        assert_eq!(
            unresolved_npm_dependency(&hoisted).await.as_deref(),
            Some("@s/b")
        );
        // Bundled inside the package itself.
        put("node_modules/lp/node_modules/@s/b/package.json", "{}");
        assert_eq!(unresolved_npm_dependency(&hoisted).await, None);

        // pnpm's isolated store: dependencies are siblings of the package.
        let store = "node_modules/.pnpm/lp@1.0.0/node_modules";
        put(&format!("{store}/lp/package.json"), manifest);
        put(&format!("{store}/a/package.json"), "{}");
        let isolated = root.join(store).join("lp");
        assert_eq!(
            unresolved_npm_dependency(&isolated).await.as_deref(),
            Some("@s/b")
        );
        put(&format!("{store}/@s/b/package.json"), "{}");
        assert_eq!(unresolved_npm_dependency(&isolated).await, None);

        // Not in a node_modules tree: never evidence.
        put("unplugged/lp/package.json", manifest);
        assert_eq!(
            unresolved_npm_dependency(&root.join("unplugged/lp")).await,
            None
        );

        // A FIFO where the manifest should be is never opened (it would
        // block): no evidence.
        #[cfg(unix)]
        {
            let fifo_dir = root.join("node_modules/fifo");
            std::fs::create_dir_all(&fifo_dir).unwrap();
            let c =
                std::ffi::CString::new(fifo_dir.join("package.json").to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
            assert_eq!(unresolved_npm_dependency(&fifo_dir).await, None);
        }

        // A root-linked symlink into the store (pnpm, bun isolated, npm
        // linked): the lookup starts from the real path.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join(store).join("lp"), root.join("node_modules/lp2"))
                .unwrap();
            assert_eq!(
                unresolved_npm_dependency(&root.join("node_modules/lp2")).await,
                None
            );
        }
    }

    /// A `package.json` that opens with a BOM is read like its plain twin
    /// (node, npm, pnpm and yarn all read it): the project's, where the
    /// overrides are; the patched copy's, where the dependencies are; and a
    /// dependency's, where its version is.
    #[tokio::test]
    async fn unresolved_npm_dependency_reads_past_a_bom() {
        const BOM: &str = "\u{feff}";
        let lp = r#"{"name":"lp","dependencies":{"minimist":"^0.2.0"}}"#;
        let minimist = r#"{"name":"minimist","version":"1.2.8"}"#;
        let overrides = r#"{"overrides":{"minimist":"1.2.8"}}"#;
        let plain = |text: &str| text.to_string();
        let bom = |text: &str| format!("{BOM}{text}");
        let mut got = Vec::new();
        for (what, project, copy, dependency, want) in [
            (
                "no override, no BOM",
                plain("{}"),
                plain(lp),
                plain(minimist),
                Some("minimist"),
            ),
            (
                "override, no BOM",
                plain(overrides),
                plain(lp),
                plain(minimist),
                None,
            ),
            (
                "override, BOM in the project's manifest",
                bom(overrides),
                plain(lp),
                plain(minimist),
                None,
            ),
            (
                "no override, BOM in the patched copy's manifest",
                plain("{}"),
                bom(lp),
                plain(minimist),
                Some("minimist"),
            ),
            (
                "no override, BOM in the dependency's manifest",
                plain("{}"),
                plain(lp),
                bom(minimist),
                Some("minimist"),
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let put = |rel: &str, text: &str| {
                let path = root.join(rel);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            };
            put("package.json", &project);
            put("node_modules/lp/package.json", &copy);
            put("node_modules/minimist/package.json", &dependency);
            let unresolved = unresolved_npm_dependency(&root.join("node_modules/lp")).await;
            got.push((what, unresolved, want.map(str::to_string)));
        }
        let wrong: Vec<_> = got.iter().filter(|(_, got, want)| got != want).collect();
        assert!(wrong.is_empty(), "(case, got, want): {wrong:#?}");
    }

    /// A patch that changes a dependency's range (#1538): the copy node
    /// resolves (the NEAREST `node_modules/<name>`) must satisfy the range
    /// the patched `package.json` declares, not merely exist.
    #[tokio::test]
    async fn unresolved_npm_dependency_checks_the_declared_range() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let put = |rel: &str, text: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let lp = root.join("node_modules/lp");
        put(
            "node_modules/lp/package.json",
            r#"{"name":"lp","dependencies":{"is-number":"^7.0.0"}}"#,
        );

        // The old dependency the lock still installs: not the declared range.
        put(
            "node_modules/is-number/package.json",
            r#"{"name":"is-number","version":"6.0.0"}"#,
        );
        assert_eq!(
            unresolved_npm_dependency(&lp).await.as_deref(),
            Some("is-number")
        );
        // A nested copy that satisfies it is the one node loads.
        put(
            "node_modules/lp/node_modules/is-number/package.json",
            r#"{"name":"is-number","version":"7.0.0"}"#,
        );
        assert_eq!(unresolved_npm_dependency(&lp).await, None);
        // ...and a nested copy that does not hides a hoisted one that does.
        put(
            "node_modules/is-number/package.json",
            r#"{"name":"is-number","version":"7.1.0"}"#,
        );
        put(
            "node_modules/lp/node_modules/is-number/package.json",
            r#"{"name":"is-number","version":"6.0.0"}"#,
        );
        assert_eq!(
            unresolved_npm_dependency(&lp).await.as_deref(),
            Some("is-number")
        );

        // An `npm:` alias is checked against its target's range.
        let alias = root.join("alias/node_modules/lp");
        put(
            "alias/node_modules/lp/package.json",
            r#"{"name":"lp","dependencies":{"num":"npm:is-number@^7.0.0"}}"#,
        );
        put(
            "alias/node_modules/num/package.json",
            r#"{"name":"is-number","version":"6.0.0"}"#,
        );
        assert_eq!(
            unresolved_npm_dependency(&alias).await.as_deref(),
            Some("num")
        );
        put(
            "alias/node_modules/num/package.json",
            r#"{"name":"is-number","version":"7.0.0"}"#,
        );
        assert_eq!(unresolved_npm_dependency(&alias).await, None);

        // A range this reader does not decide, a non-registry spec or a
        // copy without a readable version is never evidence.
        let other = root.join("other/node_modules/lp");
        put(
            "other/node_modules/lp/package.json",
            r#"{"name":"lp","dependencies":{"a":"latest","b":"file:../b",
                "c":"github:o/c","d":"^2.0.0"}}"#,
        );
        for dep in ["a", "b", "c"] {
            put(
                &format!("other/node_modules/{dep}/package.json"),
                r#"{"version":"1.0.0"}"#,
            );
        }
        put("other/node_modules/d/package.json", r#"{"name":"d"}"#);
        assert_eq!(unresolved_npm_dependency(&other).await, None);

        // An optional dependency may be absent, but an installed one must
        // be in range.
        let opt = root.join("opt/node_modules/lp");
        put(
            "opt/node_modules/lp/package.json",
            r#"{"name":"lp","optionalDependencies":{"fsevents":"^2.0.0"}}"#,
        );
        assert_eq!(unresolved_npm_dependency(&opt).await, None);
        put(
            "opt/node_modules/fsevents/package.json",
            r#"{"name":"fsevents","version":"1.2.0"}"#,
        );
        assert_eq!(
            unresolved_npm_dependency(&opt).await.as_deref(),
            Some("fsevents")
        );

        // A version the project forces itself is the user's choice.
        let forced = root.join("forced/node_modules/lp");
        put(
            "forced/node_modules/lp/package.json",
            r#"{"name":"lp","dependencies":{"minimist":"^0.2.0","@s/b":"^2.0.0"}}"#,
        );
        put(
            "forced/node_modules/minimist/package.json",
            r#"{"name":"minimist","version":"1.2.8"}"#,
        );
        put(
            "forced/node_modules/@s/b/package.json",
            r#"{"name":"@s/b","version":"1.0.0"}"#,
        );
        assert_eq!(
            unresolved_npm_dependency(&forced).await.as_deref(),
            Some("minimist")
        );
        for project in [
            r#"{"overrides":{"minimist":"1.2.8","@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"lp":{"minimist":"1.2.8","@s/b":"1.0.0"}}}"#,
            r#"{"pnpm":{"overrides":{"minimist@<1":"1.2.8","lp>@s/b@^2":"1.0.0"}}}"#,
            r#"{"resolutions":{"**/minimist":"1.2.8","lp/@s/b":"1.0.0"}}"#,
            r#"{"resolutions":{"lp/**/minimist":"1.2.8","@s/b":"1.0.0"}}"#,
        ] {
            put("forced/package.json", project);
            assert_eq!(unresolved_npm_dependency(&forced).await, None, "{project}");
        }
        // Not `minimist` of `lp`: another package, another parent's copy,
        // a nested override's parent (only `"."` forces it), or a no-op.
        for unforced in [
            r#"{"overrides":{"minimist-x":"1","@types/minimist":"1","@s/b":"1.0.0"}}"#,
            r#"{"pnpm":{"overrides":{"lp>minimist-x@1":"1","mkdirp>minimist":"1","@s/b":"1"}}}"#,
            r#"{"resolutions":{"lp/@types/minimist@1":"1","mkdirp/minimist":"1","@s/b":"1"}}"#,
            r#"{"resolutions":{"mkdirp/**/minimist":"1","@s/b":"1"}}"#,
            r#"{"overrides":{"mkdirp":{"minimist":"1.2.8"},"@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"minimist":{"x":"1.0.0"},"@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"minimist":{".":"*"},"@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"minimist":" * ","@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"minimist":"","@s/b":"1.0.0"}}"#,
        ] {
            put("forced/package.json", unforced);
            assert_eq!(
                unresolved_npm_dependency(&forced).await.as_deref(),
                Some("minimist"),
                "{unforced}"
            );
        }
        for forcing in [
            r#"{"overrides":{"minimist":{".":"1.2.8"},"@s/b":"1.0.0"}}"#,
            r#"{"overrides":{"minimist":"$minimist","@s/b":"1.0.0"}}"#,
        ] {
            put("forced/package.json", forcing);
            assert_eq!(unresolved_npm_dependency(&forced).await, None, "{forcing}");
        }
    }

    fn hosted_ctx(purl: &str, copies: HostedCopies) -> VendorContext {
        VendorContext {
            hosted: [(purl.to_string(), copies)].into_iter().collect(),
            ..Default::default()
        }
    }

    /// A hosted entry REPLACES the crawler's representative: a pristine
    /// sibling in `package_paths` (the original Go module beside its
    /// replacement) is never judged — an empty copy list is
    /// `package_not_found` (the lockfile basis's to excuse), a consumed copy
    /// that verifies attests.
    #[tokio::test]
    async fn hosted_copies_replace_the_pristine_sibling() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:golang/github.com/foo/bar@v1.4.2";
        let patched = b"patched";
        let pristine =
            package_dir(root.path(), "modcache/github.com/foo/bar@v1.4.2", b"orig").await;
        let replacement = package_dir(
            root.path(),
            "modcache/patch.socket.dev/gopatch/u@v1.4.2-socketpatch.1",
            patched,
        )
        .await;
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            purl.to_string(),
            record_with_one_file(&compute_git_sha256_from_bytes(patched)),
        );
        let paths: HashMap<String, PathBuf> = [(purl.to_string(), pristine)].into_iter().collect();

        // Without the hosted entry the pristine original fails the patch.
        let out = applied_patches_with_vendor(&manifest, &paths, None).await;
        assert_eq!(out.failed[0].reason, "hash_mismatch");

        let none = hosted_ctx(purl, HostedCopies::default());
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&none)).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "package_not_found");

        let consumed = hosted_ctx(
            purl,
            HostedCopies {
                paths: vec![replacement],
                rename: None,
            },
        );
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&consumed)).await;
        assert_eq!(out.applied, vec![purl.to_string()]);
        assert!(out.vendored.is_empty() && out.failed.is_empty());
    }

    /// Shared-location copies: EVERY listed copy must verify — a patched
    /// root `node_modules` copy must not attest a pristine nested one some
    /// dependent still loads.
    #[tokio::test]
    async fn every_hosted_copy_must_verify() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:npm/x@1.0.0";
        let patched = b"patched";
        let top = package_dir(root.path(), "node_modules/x", patched).await;
        let nested = package_dir(root.path(), "node_modules/y/node_modules/x", b"orig").await;
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            purl.to_string(),
            record_with_one_file(&compute_git_sha256_from_bytes(patched)),
        );
        let ctx = hosted_ctx(
            purl,
            HostedCopies {
                paths: vec![top.clone(), nested.clone()],
                rename: None,
            },
        );
        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "hash_mismatch");

        tokio::fs::write(nested.join("index.js"), patched)
            .await
            .unwrap();
        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert_eq!(out.applied, vec![purl.to_string()]);
    }

    /// Maven's suffixed hosted version renames the artifact files: the
    /// record's `<a>-<base>…` keys are verified as `<a>-<suffixed>…` —
    /// whole components only (`lib-1.0` never re-prefixes `lib-1.0.1.jar`).
    #[tokio::test]
    async fn hosted_copies_verify_renamed_maven_artifacts() {
        let root = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/org.example/lib@1.0";
        let patched = b"patched-jar";
        let dir = root.path().join("lib/1.0-socket.abcdef12");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(dir.join("lib-1.0-socket.abcdef12.jar"), patched)
            .await
            .unwrap();
        let mut record = record_with_one_file(&compute_git_sha256_from_bytes(patched));
        record.files = [(
            "lib-1.0.jar".to_string(),
            record.files.remove("index.js").unwrap(),
        )]
        .into_iter()
        .collect();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), record.clone());
        let ctx = hosted_ctx(
            purl,
            HostedCopies {
                paths: vec![dir.clone()],
                rename: Some(("lib-1.0".into(), "lib-1.0-socket.abcdef12".into())),
            },
        );
        let out =
            applied_patches_with_vendor(&manifest, &HashMap::<String, PathBuf>::new(), Some(&ctx))
                .await;
        assert_eq!(out.applied, vec![purl.to_string()], "{:?}", out.failed);

        let renamed = rename_record_files(&record, "lib-1.0", "lib-1.0-socket.abcdef12");
        assert!(renamed.files.contains_key("lib-1.0-socket.abcdef12.jar"));
        let mut odd = record.clone();
        odd.files.insert(
            "lib-1.0.1.jar".to_string(),
            odd.files["lib-1.0.jar"].clone(),
        );
        let renamed = rename_record_files(&odd, "lib-1.0", "lib-1.0-socket.abcdef12");
        assert!(
            renamed.files.contains_key("lib-1.0.1.jar"),
            "not a whole component"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_vlt_link_to_the_vendored_dir_is_in_sync_under_the_manifest_exemption() {
        use sha2::Digest;
        use std::collections::BTreeMap;
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let purl = "pkg:npm/a@1.0.0";
        let rel = format!(".socket/vendor/npm/{VUUID}/a-1.0.0/node_modules/a");
        let dir = root.join(&rel);
        tokio::fs::create_dir_all(dir.join("node_modules"))
            .await
            .unwrap();
        let blob: &[u8] = b"{\"name\":\"a\",\"devDependencies\":{\"t\":\"1\"}}";
        let stripped: &[u8] = b"{\"name\":\"a\"}";
        let index: &[u8] = b"patched";
        tokio::fs::write(dir.join("package.json"), stripped)
            .await
            .unwrap();
        tokio::fs::write(dir.join("index.js"), index).await.unwrap();
        let mut rec = record_with_one_file(&compute_git_sha256_from_bytes(index));
        rec.uuid = VUUID.to_string();
        rec.files.insert(
            "package.json".to_string(),
            crate::manifest::schema::PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: compute_git_sha256_from_bytes(blob),
                mode: None,
            },
        );
        let mut entry = vendor_entry(purl, &rel);
        entry.ecosystem = "npm".to_string();
        entry.flavor = Some("vlt".to_string());
        entry.artifact.file_inventory = Some(BTreeMap::from([
            (
                "index.js".to_string(),
                hex::encode(sha2::Sha256::digest(index)),
            ),
            (
                "package.json".to_string(),
                hex::encode(sha2::Sha256::digest(stripped)),
            ),
        ]));
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), rec);
        let ctx = VendorContext {
            project_root: root.to_path_buf(),
            entries: HashMap::from([(purl.to_string(), entry)]),
            go_patches: HashMap::new(),
            hosted: HashMap::new(),
            hosted_wired: Default::default(),
        };
        let link = root.join("node_modules/a");
        tokio::fs::create_dir_all(root.join("node_modules"))
            .await
            .unwrap();
        tokio::fs::symlink(&dir, &link).await.unwrap();
        let paths = HashMap::from([(purl.to_string(), link.clone())]);
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(out.vendored, vec![purl.to_string()], "{:?}", out.failed);
        assert!(
            out.vendored_out_of_sync.is_empty(),
            "the link IS the artifact"
        );

        let copy = root.join("copy");
        tokio::fs::create_dir_all(&copy).await.unwrap();
        tokio::fs::write(copy.join("package.json"), stripped)
            .await
            .unwrap();
        tokio::fs::write(copy.join("index.js"), index)
            .await
            .unwrap();
        let paths = HashMap::from([(purl.to_string(), copy.clone())]);
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert!(out.vendored_out_of_sync.is_empty(), "exempt package.json");

        tokio::fs::write(copy.join("index.js"), b"pristine")
            .await
            .unwrap();
        let out = applied_patches_with_vendor(&manifest, &paths, Some(&ctx)).await;
        assert_eq!(out.vendored_out_of_sync, vec![purl.to_string()]);
    }

    // ── judge_installed_record ≡ verify_patch_record + evidence scan ──

    /// The CLI stale-install probes' positive-evidence scan as it was
    /// (per-file `verify_file_content`: a copy's content, never its
    /// entry's `mode`), the oracle for the one-pass judge.
    async fn stale_positive_evidence_oracle(pkg_path: &Path, record: &PatchRecord) -> bool {
        for (file_name, info) in &record.files {
            let result = verify_file_content(pkg_path, file_name, info).await;
            if matches!(
                result.status,
                VerifyStatus::Ready | VerifyStatus::HashMismatch
            ) && result.current_hash.is_some()
            {
                return true;
            }
        }
        false
    }

    #[tokio::test]
    async fn judge_installed_record_matches_verify_and_evidence_scan() {
        use crate::crawlers::oracle_support::{fifo, mkdir, write};
        use crate::test_rng::Rng;

        let patched = compute_git_sha256_from_bytes(b"patched");
        let upstream = compute_git_sha256_from_bytes(b"upstream");
        let (mut seen_patched, mut seen_stale) = (0, 0);
        for seed in 0..200u64 {
            let mut rng = Rng::new(seed);
            let dir = tempfile::tempdir().unwrap();
            let mut files = HashMap::new();
            for i in 0..rng.below(4) {
                let name = match rng.below(10) {
                    0 => "../escape.js".to_string(),
                    1 => format!("./lib/f{i}.js"),
                    2 => format!("/abs{i}.js"),
                    _ => format!("lib/f{i}.js"),
                };
                let path = dir.path().join(normalize_file_path_for_test(&name));
                match rng.below(8) {
                    0 => {}
                    1 => mkdir(&path),
                    2 => fifo(&path),
                    3 => write(&path, "upstream"),
                    4 => write(&path, "something else"),
                    _ => write(&path, "patched"),
                }
                let before_hash = if rng.chance(20) {
                    String::new()
                } else {
                    upstream.clone()
                };
                // An entry's mode and the file's bits are part of neither
                // verdict: both judge a copy by its content alone.
                let mode = rng
                    .chance(40)
                    .then(|| crate::manifest::schema::FileMode::parse("0644").unwrap());
                #[cfg(unix)]
                if rng.chance(40) && std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
                        .unwrap();
                }
                files.insert(
                    name,
                    PatchFileInfo {
                        before_hash,
                        after_hash: patched.clone(),
                        mode,
                    },
                );
            }
            let record = PatchRecord {
                files,
                ..record_with_one_file(&patched)
            };
            let judged = judge_installed_record(dir.path(), &record).await;
            let verified = verify_patch_record(dir.path(), &record).await.is_ok();
            assert_eq!(judged.patched, verified, "seed {seed}: patched");
            // On EVERY seed, verified ones included: `stale_evidence` is
            // the only surviving pin on the CLI probe's old rule (its
            // caller is now a `#[cfg(test)]` view of this judge), and a
            // judge that set it alongside `patched` would change the
            // gem/python warning text with nothing to catch it.
            assert_eq!(
                judged.stale_evidence,
                stale_positive_evidence_oracle(dir.path(), &record).await,
                "seed {seed}: evidence"
            );
            seen_patched += usize::from(judged.patched);
            seen_stale += usize::from(judged.stale_evidence);
        }
        assert!(
            seen_patched > 10 && seen_stale > 10,
            "{seen_patched}/{seen_stale}"
        );
    }

    /// The patched bytes under a write bit the entry's `mode` does not
    /// grant are not the patched file for a copy patched where it is
    /// installed: a copy installed from the upstream archive of a release
    /// whose fix is its permissions holds exactly those bytes. A copy
    /// judged by its content (hosted, vendored) reads neither the mode nor
    /// the bits.
    #[cfg(unix)]
    #[tokio::test]
    async fn patched_bytes_under_excess_write_bits_are_not_applied_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        std::fs::write(&path, b"patched").unwrap();
        let chmod = |mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        let hash = compute_git_sha256_from_bytes(b"patched");
        let mut record = record_with_one_file(&hash);
        let entry = record.files.get_mut("index.js").unwrap();
        // The content is the fix's and the release's alike.
        entry.before_hash = hash.clone();
        entry.mode = crate::manifest::schema::FileMode::parse("0644");
        let patched = InstalledRecordJudgment {
            patched: true,
            stale_evidence: false,
        };

        chmod(0o666);
        assert_eq!(
            verify_patch_record_in_place(dir.path(), &record).await,
            Err("not_applied".to_string())
        );
        assert_eq!(verify_patch_record(dir.path(), &record).await, Ok(()));
        assert_eq!(judge_installed_record(dir.path(), &record).await, patched);

        chmod(0o644);
        assert_eq!(
            verify_patch_record_in_place(dir.path(), &record).await,
            Ok(())
        );
        assert_eq!(verify_patch_record(dir.path(), &record).await, Ok(()));
        assert_eq!(judge_installed_record(dir.path(), &record).await, patched);

        // Without a mode the bits are not part of the patch anywhere.
        chmod(0o666);
        record.files.get_mut("index.js").unwrap().mode = None;
        assert_eq!(
            verify_patch_record_in_place(dir.path(), &record).await,
            Ok(())
        );
        assert_eq!(verify_patch_record(dir.path(), &record).await, Ok(()));
        assert_eq!(judge_installed_record(dir.path(), &record).await, patched);
    }

    /// A record with a file mode this release cannot read is never applied
    /// in place, whatever the file's bits are: the file cannot be judged.
    /// A copy judged by its content does not read the mode, so it is
    /// judged as for any other record, stale content included.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_record_with_a_mode_that_cannot_be_read_is_never_applied_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.js");
        std::fs::write(&path, b"patched").unwrap();
        let hash = compute_git_sha256_from_bytes(b"patched");
        let mut record = record_with_one_file(&hash);
        let entry = record.files.get_mut("index.js").unwrap();
        entry.mode = Some(serde_json::from_str(r#""u=rw,go=r""#).unwrap());

        for mode in [0o666, 0o644, 0o600] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                verify_patch_record_in_place(dir.path(), &record).await,
                Err("unreadable_file_mode".to_string()),
                "{mode:o}"
            );
            assert_eq!(verify_patch_record(dir.path(), &record).await, Ok(()));
            assert_eq!(
                judge_installed_record(dir.path(), &record).await,
                InstalledRecordJudgment {
                    patched: true,
                    stale_evidence: false,
                },
                "{mode:o}"
            );
        }

        // A copy that still holds other content is stale evidence, as for
        // a record without a mode.
        std::fs::write(&path, b"upstream").unwrap();
        assert_eq!(
            verify_patch_record_in_place(dir.path(), &record).await,
            Err("hash_mismatch".to_string())
        );
        assert_eq!(
            judge_installed_record(dir.path(), &record).await,
            InstalledRecordJudgment {
                patched: false,
                stale_evidence: true,
            }
        );
    }

    /// The installed tree of a record with a file mode this release cannot
    /// read is refused as a whole, as `apply` refuses it: the reason is
    /// the mode, whatever its other files hold. A package the project
    /// wires to a hosted patch is judged by its content there, mode or
    /// not: an installer wrote that copy from the patched archive.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_installed_tree_reads_a_mode_only_for_a_copy_patched_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let purl = "pkg:composer/acme/x@1.0.0";
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.js"), b"patched").unwrap();
        std::fs::write(dir.path().join("other.js"), b"upstream").unwrap();
        for name in ["index.js", "other.js"] {
            std::fs::set_permissions(
                dir.path().join(name),
                std::fs::Permissions::from_mode(0o664),
            )
            .unwrap();
        }
        let hash = compute_git_sha256_from_bytes(b"patched");
        let copies = HashMap::from([(purl.to_string(), vec![dir.path().to_path_buf()])]);
        let manifest_of = |record: &PatchRecord| {
            let mut manifest = PatchManifest::new();
            manifest.patches.insert(purl.to_string(), record.clone());
            manifest
        };
        let hosted = VendorContext {
            hosted_wired: [purl.to_string()].into(),
            ..VendorContext::default()
        };

        // One file under a readable mode, group-writable.
        let mut readable = record_with_one_file(&hash);
        readable.files.get_mut("index.js").unwrap().mode =
            crate::manifest::schema::FileMode::parse("0644");
        let out = applied_patches_with_copies(&manifest_of(&readable), &copies, None).await;
        assert_eq!(out.failed[0].reason, "not_applied");
        let out =
            applied_patches_with_copies(&manifest_of(&readable), &copies, Some(&hosted)).await;
        assert_eq!(out.applied, [purl]);

        // A stale file that sorts first, and a mode that cannot be read on
        // the patched one: the mode is the reason in place.
        let mut unreadable = record_with_one_file(&hash);
        unreadable.files.insert(
            "a-first.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(b"upstream"),
                after_hash: compute_git_sha256_from_bytes(b"fixed"),
                mode: None,
            },
        );
        std::fs::write(dir.path().join("a-first.js"), b"upstream").unwrap();
        unreadable.files.get_mut("index.js").unwrap().mode =
            Some(serde_json::from_str(r#""u=rw,go=r""#).unwrap());
        let out = applied_patches_with_copies(&manifest_of(&unreadable), &copies, None).await;
        assert!(out.applied.is_empty());
        assert_eq!(out.failed[0].reason, "unreadable_file_mode");
        // Hosted: content alone, so the stale file is what fails it.
        let out =
            applied_patches_with_copies(&manifest_of(&unreadable), &copies, Some(&hosted)).await;
        assert_eq!(out.failed[0].reason, "not_applied");
    }

    // ── Maven / Gradle copy sets ────────────────────────────────────

    fn stored_jar(members: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in members {
            out.start_file(*name, opts).unwrap();
            out.write_all(bytes).unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    fn sha1_hex(bytes: &[u8]) -> String {
        use sha1::Digest as _;
        hex::encode(sha1::Sha1::digest(bytes))
    }

    fn maven_record(files: &[(&str, &[u8], &[u8])]) -> PatchRecord {
        let mut record = record_with_one_file("unused");
        record.files = files
            .iter()
            .map(|(k, before, after)| {
                (
                    k.to_string(),
                    PatchFileInfo {
                        before_hash: compute_git_sha256_from_bytes(before),
                        after_hash: compute_git_sha256_from_bytes(after),
                        mode: None,
                    },
                )
            })
            .collect();
        record
    }

    /// A Gradle version dir holding the patched jar in one hash dir and a
    /// pristine re-download in another, plus a patched `~/.m2` copy: the
    /// copy set fails as a whole and names the unpatched copy — no
    /// statement while any consumed copy is pristine.
    #[tokio::test]
    async fn maven_copy_set_with_one_pristine_copy_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/com.example/lib@1.0";
        let record = maven_record(&[("package/lib-1.0.pom", b"<pristine/>", b"<patched/>")]);
        let m2 = tmp.path().join("m2/com/example/lib/1.0");
        std::fs::create_dir_all(&m2).unwrap();
        std::fs::write(m2.join("lib-1.0.pom"), b"<patched/>").unwrap();
        let version = tmp
            .path()
            .join(".gradle/caches/modules-2/files-2.1/com.example/lib/1.0");
        for dir in [sha1_hex(b"<pristine/>"), sha1_hex(b"<pristine again/>")] {
            std::fs::create_dir_all(version.join(&dir)).unwrap();
        }
        std::fs::write(
            version.join(sha1_hex(b"<pristine/>")).join("lib-1.0.pom"),
            b"<patched/>",
        )
        .unwrap();
        let stale = version.join(sha1_hex(b"<pristine again/>"));
        std::fs::write(stale.join("lib-1.0.pom"), b"<pristine/>").unwrap();

        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), record);
        let copies = HashMap::from([(purl.to_string(), vec![m2.clone(), version.clone()])]);
        let out = applied_patches_with_copies(&manifest, &copies, None).await;
        assert!(out.applied.is_empty(), "{out:?}");
        assert_eq!(out.failed[0].reason, "not_applied");
        assert_eq!(out.unpatched_copies, [(purl.to_string(), version.clone())]);

        // Patch the re-download too: every copy verifies.
        std::fs::write(stale.join("lib-1.0.pom"), b"<patched/>").unwrap();
        let out = applied_patches_with_copies(&manifest, &copies, None).await;
        assert_eq!(out.applied, [purl.to_string()]);
        assert!(out.unpatched_copies.is_empty());

        // A non-Maven purl also needs every copy (#516), but its failing
        // copies are not listed in `unpatched_copies`.
        let npm = "pkg:npm/x@1.0.0";
        let good = tempfile::tempdir().unwrap();
        std::fs::write(good.path().join("index.js"), b"patched").unwrap();
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(
            npm.to_string(),
            record_with_one_file(&compute_git_sha256_from_bytes(b"patched")),
        );
        let copies = HashMap::from([(
            npm.to_string(),
            vec![good.path().to_path_buf(), tmp.path().join("absent")],
        )]);
        let out = applied_patches_with_copies(&manifest, &copies, None).await;
        assert!(out.applied.is_empty(), "{out:?}");
        assert_eq!(out.failed[0].reason, "file_not_found");
        assert!(out.unpatched_copies.is_empty());
    }

    /// A member-keyed record verifies against the jar's members, in every
    /// hash dir holding the jar.
    #[tokio::test]
    async fn maven_member_record_verifies_every_jar_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/com.example/lib@1.0";
        let record = maven_record(&[("META-INF/NOTICE.txt", b"pristine", b"patched")]);
        let pristine = stored_jar(&[("META-INF/NOTICE.txt", b"pristine")]);
        let patched = stored_jar(&[("META-INF/NOTICE.txt", b"patched")]);
        let version = tmp
            .path()
            .join(".gradle/caches/modules-2/files-2.1/com.example/lib/1.0");
        let dir = version.join(sha1_hex(&pristine));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lib-1.0.jar"), &patched).unwrap();
        assert_eq!(
            verify_patch_record_for(purl, &version, &record).await,
            Ok(())
        );
        // A second (pristine) hash dir of the same jar fails the set.
        let again = version.join("1".repeat(40));
        std::fs::create_dir_all(&again).unwrap();
        std::fs::write(again.join("lib-1.0.jar"), &pristine).unwrap();
        assert_eq!(
            verify_patch_record_for(purl, &version, &record).await,
            Err("not_applied".to_string())
        );
        // No jar at all.
        assert_eq!(
            verify_patch_record_for(purl, tmp.path(), &record).await,
            Err("file_not_found".to_string())
        );
    }

    /// Hosted: a member-keyed record is checked in the jar under its
    /// SUFFIXED name, in a Gradle version dir of the suffixed version.
    #[tokio::test]
    async fn hosted_member_record_verifies_under_suffixed_leaf() {
        let tmp = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/com.example/lib@1.0";
        let record = maven_record(&[("META-INF/NOTICE.txt", b"pristine", b"patched")]);
        let patched = stored_jar(&[("META-INF/NOTICE.txt", b"patched")]);
        let version = tmp
            .path()
            .join(".gradle/caches/modules-2/files-2.1/com.example/lib/1.0-socket.0123abcd");
        let dir = version.join(sha1_hex(&patched));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lib-1.0-socket.0123abcd.jar"), &patched).unwrap();
        let copies = HostedCopies {
            paths: vec![version.clone()],
            rename: Some(("lib-1.0".to_string(), "lib-1.0-socket.0123abcd".to_string())),
        };
        assert_eq!(verify_hosted_copies(purl, &copies, &record).await, Ok(()));
        // The base-named jar is never what a hosted build reads.
        std::fs::rename(
            dir.join("lib-1.0-socket.0123abcd.jar"),
            dir.join("lib-1.0.jar"),
        )
        .unwrap();
        assert_eq!(
            verify_hosted_copies(purl, &copies, &record).await,
            Err("file_not_found".to_string())
        );
    }

    const MULTI_RELEASE_MANIFEST: &[u8] = b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n";

    /// #2199, agent mode: a multi-release jar whose patched class has an
    /// unlisted, unpatched copy under `META-INF/versions/9/` is not
    /// attested, under its own reason and with the jar and the copy named.
    /// The member check itself still passes (rollback, variant selection
    /// and the vendored drift probe ask it "are the record's files in
    /// place"), and the jar is not listed as a copy `apply` could patch. A
    /// copy the record lists, or one equal to the patched class, attests;
    /// so does the same jar without the manifest attribute.
    #[tokio::test]
    async fn maven_multi_release_unpatched_copy_withholds() {
        const CLASS: &str = "a/B.class";
        const V9: &str = "META-INF/versions/9/a/B.class";
        let purl = "pkg:maven/com.example/lib@1.0";
        let record = maven_record(&[(CLASS, b"old", b"fixed")]);
        let judge = |jar: Vec<u8>, record: PatchRecord| async move {
            let tmp = tempfile::tempdir().unwrap();
            let m2 = tmp.path().join("m2/com/example/lib/1.0");
            std::fs::create_dir_all(&m2).unwrap();
            std::fs::write(m2.join("lib-1.0.jar"), jar).unwrap();
            assert_eq!(verify_patch_record_for(purl, &m2, &record).await, Ok(()));
            let mut manifest = PatchManifest::new();
            manifest.patches.insert(purl.to_string(), record);
            let copies = HashMap::from([(purl.to_string(), vec![m2.clone()])]);
            let out = applied_patches_with_copies(&manifest, &copies, None).await;
            (out, m2.join("lib-1.0.jar"))
        };

        let flagged = stored_jar(&[
            ("META-INF/MANIFEST.MF", MULTI_RELEASE_MANIFEST),
            (CLASS, b"fixed"),
            (V9, b"old"),
        ]);
        let (out, jar) = judge(flagged, record.clone()).await;
        assert!(out.applied.is_empty(), "{out:?}");
        assert_eq!(
            out.failed,
            [FailedPatch {
                purl: purl.to_string(),
                reason: MULTI_RELEASE_UNPATCHED_COPY.to_string(),
            }]
        );
        assert_eq!(MULTI_RELEASE_UNPATCHED_COPY, "multi_release_unpatched_copy");
        assert!(out.unpatched_copies.is_empty(), "{out:?}");
        assert_eq!(out.multi_release_copies.len(), 1, "{out:?}");
        let (named, what) = &out.multi_release_copies[0];
        assert_eq!(named, purl);
        assert!(
            what.starts_with(&format!(
                "{} carries an unpatched copy of a/B.class at META-INF/versions/9/a/B.class;",
                jar.display()
            )),
            "{what}"
        );

        for (what, jar, record) in [
            (
                "the copy is the patched class",
                stored_jar(&[
                    ("META-INF/MANIFEST.MF", MULTI_RELEASE_MANIFEST),
                    (CLASS, b"fixed"),
                    (V9, b"fixed"),
                ]),
                record.clone(),
            ),
            (
                "the record lists the copy",
                stored_jar(&[
                    ("META-INF/MANIFEST.MF", MULTI_RELEASE_MANIFEST),
                    (CLASS, b"fixed"),
                    (V9, b"fixed for 9"),
                ]),
                maven_record(&[
                    (CLASS, b"old", b"fixed"),
                    (V9, b"old for 9", b"fixed for 9"),
                ]),
            ),
            (
                "not a multi-release jar",
                stored_jar(&[
                    ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
                    (CLASS, b"fixed"),
                    (V9, b"old"),
                ]),
                record.clone(),
            ),
        ] {
            let (out, _) = judge(jar, record).await;
            assert_eq!(out.applied, [purl.to_string()], "{what}: {out:?}");
            assert!(out.multi_release_copies.is_empty(), "{what}: {out:?}");
        }

        // A record that replaces the jar file whole names no member: its
        // jar is the patch service's from the first byte to the last, and
        // nothing is looked for in it.
        let whole = stored_jar(&[
            ("META-INF/MANIFEST.MF", MULTI_RELEASE_MANIFEST),
            (CLASS, b"fixed"),
            (V9, b"old"),
        ]);
        let leaf = maven_record(&[("package/lib-1.0.jar", b"upstream jar", &whole)]);
        let (out, _) = judge(whole.clone(), leaf).await;
        assert_eq!(out.applied, [purl.to_string()], "{out:?}");
    }

    /// #2199, hosted mode: the jar Maven or Gradle downloaded under the
    /// suffixed version is held to the same rule, under its suffixed name.
    #[tokio::test]
    async fn hosted_multi_release_unpatched_copy_withholds() {
        let tmp = tempfile::tempdir().unwrap();
        let purl = "pkg:maven/com.example/lib@1.0";
        let record = maven_record(&[("a/B.class", b"old", b"fixed")]);
        let served = stored_jar(&[
            ("META-INF/MANIFEST.MF", MULTI_RELEASE_MANIFEST),
            ("a/B.class", b"fixed"),
            ("META-INF/versions/11/a/B.class", b"old"),
        ]);
        let version = tmp
            .path()
            .join(".gradle/caches/modules-2/files-2.1/com.example/lib/1.0-socket.0123abcd");
        let dir = version.join(sha1_hex(&served));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lib-1.0-socket.0123abcd.jar"), &served).unwrap();
        let hosted = HostedCopies {
            paths: vec![version.clone()],
            rename: Some(("lib-1.0".to_string(), "lib-1.0-socket.0123abcd".to_string())),
        };
        assert_eq!(verify_hosted_copies(purl, &hosted, &record).await, Ok(()));
        let mut manifest = PatchManifest::new();
        manifest.patches.insert(purl.to_string(), record);
        let vendor = VendorContext {
            hosted: HashMap::from([(purl.to_string(), hosted)]),
            ..VendorContext::default()
        };
        let out = applied_patches_with_copies(&manifest, &HashMap::new(), Some(&vendor)).await;
        assert!(out.applied.is_empty(), "{out:?}");
        assert_eq!(out.failed[0].reason, MULTI_RELEASE_UNPATCHED_COPY);
        let (_, what) = &out.multi_release_copies[0];
        assert!(
            what.contains("lib-1.0-socket.0123abcd.jar carries an unpatched copy of a/B.class at META-INF/versions/11/a/B.class"),
            "{what}"
        );
    }

    /// Where a (safe) record key lands under the package dir; unsafe keys
    /// land somewhere harmless inside the tempdir.
    fn normalize_file_path_for_test(name: &str) -> String {
        crate::patch::apply::normalize_file_path(name)
            .trim_start_matches(['/', '.'])
            .to_string()
    }

    /// A hand-laid JRuby copy of the gem `a` (its `java` platform build):
    /// a Ruby file and the jar it runs.
    fn jruby_gem(home: &Path) -> PathBuf {
        let gem_dir = home.join("gems/a-1-java");
        std::fs::create_dir_all(gem_dir.join("lib/a")).unwrap();
        std::fs::write(gem_dir.join("lib/a.rb"), b"patched").unwrap();
        std::fs::write(gem_dir.join("lib/a/a.jar"), b"PK jar").unwrap();
        std::fs::create_dir_all(home.join("specifications")).unwrap();
        std::fs::write(
            home.join("specifications/a-1-java.gemspec"),
            "Gem::Specification.new do |s|\n  s.name = \"a\".freeze\n  \
             s.version = \"1\".freeze\n  s.platform = \"java\".freeze\n  \
             s.require_paths = [\"lib\".freeze]\nend\n",
        )
        .unwrap();
        gem_dir
    }

    /// A JRuby copy that takes no file of a ruby-platform record is
    /// attested, and the outcome says on what basis: the code the patch
    /// changes is not present. A copy that holds a patched file of the
    /// record is patched, with one copy of each the package is patched,
    /// and a Ruby file the copy lacks is a missing file, not absent code.
    #[tokio::test]
    async fn a_gem_copy_with_none_of_the_patchs_code_is_code_not_present() {
        let tmp = tempfile::tempdir().unwrap();
        let jruby = jruby_gem(&tmp.path().join("jruby"));
        let purl = "pkg:gem/a@1?platform=ruby".to_string();
        let file = |before: &str, after: &str| PatchFileInfo {
            before_hash: before.to_string(),
            after_hash: after.to_string(),
            mode: None,
        };
        let record_of = |files: &[(&str, PatchFileInfo)]| {
            let mut record = record_with_one_file("unused");
            record.files = files
                .iter()
                .map(|(key, info)| (key.to_string(), info.clone()))
                .collect();
            record
        };
        let outcome = |record: PatchRecord, copies: Vec<PathBuf>| {
            let purl = purl.clone();
            async move {
                let mut manifest = PatchManifest::new();
                manifest.patches.insert(purl.clone(), record);
                let copies = HashMap::from([(purl, copies)]);
                applied_patches_with_copies(&manifest, &copies, None).await
            }
        };
        let patched_hash = compute_git_sha256_from_bytes(b"patched");

        // A patch to the C build alone: nothing of it is in the JRuby gem.
        let c_only = record_of(&[
            ("patches/lib/0001.patch", file("", "bbbb")),
            ("ext/a/a.c", file("aaaa", "bbbb")),
        ]);
        let out = outcome(c_only.clone(), vec![jruby.clone()]).await;
        assert_eq!(out.applied, vec![purl.clone()]);
        assert_eq!(out.code_not_present, vec![purl.clone()]);

        // A record whose Ruby file the copy holds patched: patched.
        let with_ruby = record_of(&[
            ("lib/a.rb", file("aaaa", &patched_hash)),
            ("patches/lib/0001.patch", file("", "bbbb")),
        ]);
        let out = outcome(with_ruby.clone(), vec![jruby.clone()]).await;
        assert_eq!(out.applied, vec![purl.clone()]);
        assert!(out.code_not_present.is_empty());

        // The same package in two homes, one of which holds the patch.
        let mri = tmp.path().join("mri/gems/a-1");
        std::fs::create_dir_all(mri.join("patches/lib")).unwrap();
        std::fs::create_dir_all(mri.join("lib")).unwrap();
        std::fs::write(mri.join("lib/a.rb"), b"patched").unwrap();
        std::fs::write(mri.join("patches/lib/0001.patch"), b"p").unwrap();
        let both = record_of(&[
            ("lib/a.rb", file("aaaa", &patched_hash)),
            (
                "patches/lib/0001.patch",
                file("", &compute_git_sha256_from_bytes(b"p")),
            ),
        ]);
        let out = outcome(both, vec![jruby.clone(), mri]).await;
        assert_eq!(out.applied, vec![purl.clone()]);
        assert!(out.code_not_present.is_empty());

        // A Ruby file the JRuby copy lacks is missing: the patch is not
        // applied, and nothing is said about absent code.
        let deleted = record_of(&[("lib/a/gone.rb", file("aaaa", "bbbb"))]);
        let out = outcome(deleted, vec![jruby]).await;
        assert!(out.applied.is_empty());
        assert!(out.code_not_present.is_empty());
        assert_eq!(
            out.failed,
            vec![FailedPatch {
                purl: purl.clone(),
                reason: "file_not_found".to_string(),
            }]
        );
    }
}
