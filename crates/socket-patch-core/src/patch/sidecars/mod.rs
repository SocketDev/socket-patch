//! Per-ecosystem fixups for the integrity sidecars that package
//! managers verify at build/install time.
//!
//! Patching a file inside a package directory leaves the ecosystem's
//! own checksum metadata pointing at the pre-patch hash. The next
//! `cargo build` or `nuget restore` then either fails ("checksum
//! changed") or flags the install as tampered, and a tool that compares
//! a Python install with its `RECORD` reports the files as modified. This
//! module owns the post-apply rewrites that keep those sidecars
//! consistent with what we just wrote to disk.
//!
//! Coverage:
//!
//! - **Cargo** ([`cargo::fixup`]): rewrite `.cargo-checksum.json` so
//!   `cargo build` accepts the patched sources.
//! - **NuGet** ([`nuget::fixup`]): delete `.nupkg.metadata` (we
//!   cannot honestly recompute `contentHash` without the original
//!   `.nupkg`; deletion is the "unknown" state vs. tampering-flag
//!   for a stale hash). A signed-package `.nupkg.sha512` marker
//!   surfaces an advisory ALONGSIDE the metadata deletion. A replaced
//!   assembly that was strong-name or Authenticode signed gets an Info
//!   advisory on a record of its own ([`nuget_signing`]), which the
//!   agent-mode apply adds around its write.
//! - **PyPI** ([`pypi_record`]): rewrite the `.dist-info/RECORD` rows of
//!   the patched files (and put them back on rollback), so an uninstall
//!   and an integrity check see the files as they are. Only rows that
//!   described the pre-patch bytes; anything else keeps the advisory. The
//!   patch engine stages the new `RECORD` in the package's own write, so
//!   this is the one sidecar that does not go through [`dispatch_fixup`]
//!   there.
//! - **gem / Go**: advisory only — emit a structured advisory so
//!   downstream tooling consequences are programmatic.
//! - **Maven** ([`maven`]): a `~/.m2` artifact's `.sha1` / `.md5`
//!   checksum files are rewritten to the patched bytes — only when
//!   present AND matching the pre-patch bytes, and put back exactly on
//!   rollback. A Gradle `files-2.1` copy has no checksum file (its hash
//!   directory names the download's sha1); it gets Info advisories
//!   ([`maven::gradle_advisories`]) instead. A Coursier cache copy (sbt,
//!   Mill, scala-cli) gets its `.<file>__<algo>` sidecars resynced
//!   ([`coursier::resync`]) after apply and rollback alike; an Ivy copy
//!   has neither.
//!
//! All ecosystems return a [`SidecarRecord`] via [`dispatch_fixup`].
//! The record is the canonical JSON-envelope shape — see
//! [`SidecarRecord`] for field documentation and stability guarantees.

use std::path::Path;

use crate::crawlers::Ecosystem;

pub(crate) mod cargo;
pub mod coursier;
pub mod maven;
pub(crate) mod nuget;
pub mod nuget_signing;
pub mod pypi_record;
mod types;

pub use types::{
    SidecarAdvisory, SidecarAdvisoryCode, SidecarFile, SidecarFileAction, SidecarRecord,
    SidecarSeverity,
};

/// Intermediate payload returned by per-ecosystem fixups. The
/// wrapper [`dispatch_fixup`] adds `purl` + `ecosystem` to form a
/// full [`SidecarRecord`]. Per-ecosystem code doesn't need to know
/// PURL parsing.
#[derive(Debug, Clone)]
pub(crate) struct SidecarPayload {
    pub files: Vec<SidecarFile>,
    pub advisory: Option<SidecarAdvisory>,
}

/// Errors a sidecar fixup can return. Each is best-effort: a failing
/// sidecar does NOT undo the patch (the patched bytes are already on
/// disk). The boundary in `apply_package_patch` converts these to
/// a [`SidecarRecord`] carrying `SidecarAdvisoryCode::SidecarFixupFailed`
/// so consumers see a uniform shape.
#[derive(Debug, thiserror::Error)]
pub enum SidecarError {
    #[error("sidecar I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("malformed sidecar at {path}: {detail}")]
    Malformed { path: String, detail: String },
}

/// Helper for advisory-only ecosystems (gem / Go) — builds a
/// payload with no touched files and a single structured advisory.
fn advisory_only_payload(
    code: SidecarAdvisoryCode,
    severity: SidecarSeverity,
    message: &str,
) -> SidecarPayload {
    SidecarPayload {
        files: Vec::new(),
        advisory: Some(SidecarAdvisory {
            code,
            severity,
            message: message.to_string(),
        }),
    }
}

/// What to tell the operator after an in-place patch of a Python package
/// whose install records still describe the unpatched files (see
/// [`pypi_record`] for when they do): a reinstall by whatever installed it
/// reverts the patch. pixi reinstalls everything
/// in its environments, conda packages and PyPI wheels alike, and usually
/// ships no `pip` to reinstall with. A conda environment may hold packages
/// pip installed beside conda's, so both reinstalls are named.
///
/// No command is named for checking `RECORD`: `pip check` and
/// `uv pip check` compare requirements and never read its hashes, so they
/// report nothing broken over a `RECORD` that is.
pub(super) fn pypi_advisory_message(pkg_path: &Path) -> &'static str {
    use crate::crawlers::pixi_env::{conda_prefix_of, is_pixi_prefix};
    match conda_prefix_of(pkg_path) {
        Some(prefix) if is_pixi_prefix(prefix) => PYPI_STALE_IN_PIXI,
        Some(_) => PYPI_STALE_IN_CONDA,
        None => PYPI_STALE_ELSEWHERE,
    }
}

const PYPI_STALE_IN_PIXI: &str =
    "PyPI: pixi installed these packages, and its records of them (conda-meta, \
     .dist-info/RECORD) still describe the unpatched files. `pixi reinstall`, or an \
     environment pixi rebuilds, will revert these patches; run `socket-patch apply` after it.";
const PYPI_STALE_IN_CONDA: &str =
    "PyPI: these packages are in a conda environment, whose records of them (conda-meta, \
     .dist-info/RECORD) still describe the unpatched files. Reinstalling one (`conda install \
     --force-reinstall`, or `pip install --force-reinstall` for a package pip installed \
     there), or recreating the environment, will revert these patches.";
const PYPI_STALE_ELSEWHERE: &str =
    "PyPI: `pip install --force-reinstall` or `uv pip install --reinstall` will revert these \
     patches.";

/// Whether `advisory` is about the one package it is reported for, and
/// not something every package of its kind in the run would be told in
/// the same words: a PyPI `RECORD` that was not brought in line for a
/// reason of that package's own (it has none, a row was left, the write
/// failed). The advisory of a copy conda built carries no such reason (it
/// is [`pypi_advisory_message`] and nothing more: the environment's
/// records describe the unpatched files, for every copy conda built), and
/// neither does any other ecosystem's.
///
/// A caller that prints advisories for people names the package only for
/// these, and prints each of the others once for the run.
pub fn is_about_one_package(advisory: &SidecarAdvisory) -> bool {
    advisory.code == SidecarAdvisoryCode::PypiRecordStale
        && ![
            PYPI_STALE_IN_PIXI,
            PYPI_STALE_IN_CONDA,
            PYPI_STALE_ELSEWHERE,
        ]
        .contains(&advisory.message.as_str())
}

/// What to tell the operator after an in-place patch of a Python package
/// in a pixi or conda prefix whose `RECORD` was brought in line: what
/// [`pypi_advisory_message`] says there about a reinstall, without the
/// part about the records. `None` for any other copy: a virtualenv gets
/// no note once its `RECORD` describes the patched files.
pub(super) fn pypi_reinstall_note(pkg_path: &Path) -> Option<&'static str> {
    use crate::crawlers::pixi_env::{conda_prefix_of, is_pixi_prefix};
    let prefix = conda_prefix_of(pkg_path)?;
    Some(if is_pixi_prefix(prefix) {
        "PyPI: pixi installed these packages. `pixi reinstall`, or an environment pixi \
         rebuilds, will revert these patches; run `socket-patch apply` after it."
    } else {
        "PyPI: these packages are in a conda environment. Reinstalling one (`conda install \
         --force-reinstall`, or `pip install --force-reinstall` for a package pip installed \
         there), or recreating the environment, will revert these patches."
    })
}

/// Uniform `Error`-severity record for a fixup/resync that raised.
/// Both apply's and rollback's best-effort boundaries convert a
/// [`SidecarError`] into this shape (empty `files`, advisory code
/// `sidecar_fixup_failed`) so consumers see the same JSON regardless
/// of direction; only the message differs.
pub(crate) fn fixup_failed_record(package_key: &str, message: String) -> SidecarRecord {
    SidecarRecord {
        purl: package_key.to_string(),
        ecosystem: Ecosystem::from_purl(package_key)
            .map(|eco| eco.cli_name().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        files: Vec::new(),
        advisory: Some(SidecarAdvisory {
            code: SidecarAdvisoryCode::SidecarFixupFailed,
            severity: SidecarSeverity::Error,
            message,
        }),
    }
}

/// Run the post-apply integrity fixup for the package's ecosystem.
///
/// Returns a fully-formed [`SidecarRecord`] (PURL + ecosystem +
/// payload) when the ecosystem produced any output, `None` when
/// the ecosystem has no sidecar contract at all (e.g. npm), or
/// `Err(SidecarError)` when the fixup tried to do something and
/// failed mid-flight. The caller is responsible for converting
/// the error case into an `Error`-severity record.
///
/// `package_key` is the PURL. `pkg_path` is the package directory
/// on disk. `patched` lists the patch-file keys now at their patched
/// content: the ones written this run (`apply_package_patch.
/// files_patched`) plus any verified `AlreadyPatched` — an earlier
/// apply that failed partway wrote those but never reached this
/// boundary, so their sidecar entries are still stale and the retry
/// must resync them.
pub async fn dispatch_fixup(
    package_key: &str,
    pkg_path: &Path,
    patched: &[String],
) -> Result<Option<SidecarRecord>, SidecarError> {
    dispatch_fixup_with(package_key, pkg_path, patched, None).await
}

/// [`dispatch_fixup`] with the Maven checksum files `maven_pre` captured
/// BEFORE the write ([`maven::snapshot`]): a checksum file is rewritten only
/// when it described the pre-patch bytes, which only a pre-write read can
/// tell. `None` (or a non-Maven package) behaves as [`dispatch_fixup`].
pub async fn dispatch_fixup_with(
    package_key: &str,
    pkg_path: &Path,
    patched: &[String],
    maven_pre: Option<&maven::Snapshot>,
) -> Result<Option<SidecarRecord>, SidecarError> {
    if patched.is_empty() {
        return Ok(None);
    }

    let Some(ecosystem) = Ecosystem::from_purl(package_key) else {
        return Ok(None);
    };

    let payload: Option<SidecarPayload> = match ecosystem {
        Ecosystem::Cargo => cargo::fixup(pkg_path, patched).await?,
        Ecosystem::Nuget => nuget::fixup(pkg_path).await?,
        // A caller outside the patch engine, which took no snapshot of
        // the files before it wrote them: rows are confirmed, none is
        // rewritten (see `pypi_record::fixup`). Never an error.
        Ecosystem::Pypi => return Ok(pypi_record::fixup(package_key, pkg_path, patched).await),
        Ecosystem::Gem => Some(advisory_only_payload(
            SidecarAdvisoryCode::GemBundleInstallReverts,
            SidecarSeverity::Warning,
            "Ruby gem: `bundle install --redownload` will revert these \
             patches by reinstalling from the cached .gem.",
        )),
        Ecosystem::Golang => Some(advisory_only_payload(
            SidecarAdvisoryCode::GoModVerifyFails,
            SidecarSeverity::Warning,
            "Go: `go mod verify` will report a checksum mismatch against \
             go.sum. `go build` works as long as the module cache stays warm.",
        )),
        // One arm for every JVM copy: the `~/.m2` checksum files (Gradle
        // advisories), then a Coursier copy's `.<file>__<algo>` sidecars.
        // Each half has nothing to do (`None`) for the other kinds of copy.
        Ecosystem::Maven => merge_payloads(
            maven::fixup(pkg_path, maven_pre).await?,
            coursier::fixup(pkg_path, patched)?,
        ),
        _ => None,
    };

    Ok(payload.map(|p| SidecarRecord {
        purl: package_key.to_string(),
        ecosystem: ecosystem.cli_name().to_string(),
        files: p.files,
        advisory: p.advisory,
    }))
}

/// Bring the sidecars of a package in line with files that already hold
/// their target bytes: `files` were all already patched (`rolled_back:
/// false`) or already original (`true`) when this run looked, so it writes
/// none of them and never reaches its fixup boundary. A run that was
/// interrupted after its last rename, or whose fixup failed, leaves exactly
/// that: cargo refusing to build a crate whose `.cargo-checksum.json` still
/// describes the other bytes, a `.nupkg.metadata` apply meant to delete, a
/// Coursier checksum that reverts the patch.
///
/// Reports only what it had to change: `None` when the sidecars already
/// agree with the files (one read each), and for ecosystems whose
/// "sidecar" is an advisory about a write that did not happen this run. A
/// PyPI `RECORD` has its own re-check, which reads the stored blobs of the
/// patch ([`pypi_record::recheck`]); the patch engine calls it instead. A
/// failure is the uniform `sidecar_fixup_failed` record, `failed` naming
/// the direction.
pub(crate) async fn recheck(
    package_key: &str,
    pkg_path: &Path,
    files: &[String],
    rolled_back: bool,
    failed: &str,
) -> Option<SidecarRecord> {
    if files.is_empty() {
        return None;
    }
    let ecosystem = Ecosystem::from_purl(package_key)?;
    let payload = match ecosystem {
        Ecosystem::Cargo if rolled_back => cargo::resync_after_rollback(pkg_path, files).await,
        Ecosystem::Cargo => cargo::fixup(pkg_path, files).await,
        // Rollback has nothing to put back: apply deleted the metadata.
        Ecosystem::Nuget if !rolled_back => nuget::fixup(pkg_path)
            .await
            .map(|payload| payload.filter(|p| !p.files.is_empty())),
        Ecosystem::Maven => return coursier::retry_record(package_key, pkg_path, files, failed),
        _ => return None,
    };
    match payload {
        Ok(payload) => payload.map(|p| SidecarRecord {
            purl: package_key.to_string(),
            ecosystem: ecosystem.cli_name().to_string(),
            files: p.files,
            advisory: p.advisory,
        }),
        Err(e) => Some(fixup_failed_record(package_key, format!("{failed}: {e}"))),
    }
}

/// Both halves of a payload: the files of each, the first advisory.
fn merge_payloads(a: Option<SidecarPayload>, b: Option<SidecarPayload>) -> Option<SidecarPayload> {
    match (a, b) {
        (Some(mut a), Some(b)) => {
            a.files.extend(b.files);
            a.advisory = a.advisory.or(b.advisory);
            Some(a)
        }
        (a, b) => a.or(b),
    }
}

/// Run the post-*rollback* integrity resync for the package's ecosystem.
///
/// Apply's [`dispatch_fixup`] rewrote ecosystem sidecars to match the
/// patched bytes; once rollback restores the original bytes those
/// sidecars are stale in the other direction (e.g. `.cargo-checksum.json`
/// carrying patched hashes over original sources wedges `cargo build`).
/// Cargo is the only ecosystem with reversible sidecar state that goes
/// through here: NuGet's `.nupkg.metadata` was *deleted* by apply and its
/// `contentHash` cannot be recomputed without the original `.nupkg`,
/// the gem / Go advisories are apply-oriented — a completed
/// rollback needs none — and a PyPI `RECORD` is put back in the
/// rollback's own write ([`pypi_record::Plan`]). `rolled_back` lists the patch-file keys now at
/// their original state: the ones restored this run plus any verified
/// `AlreadyOriginal` (restored by an earlier partial rollback that
/// never reached this boundary). Same return contract as
/// [`dispatch_fixup`].
pub(crate) async fn dispatch_rollback_fixup(
    package_key: &str,
    pkg_path: &Path,
    rolled_back: &[String],
) -> Result<Option<SidecarRecord>, SidecarError> {
    if rolled_back.is_empty() {
        return Ok(None);
    }

    let Some(ecosystem) = Ecosystem::from_purl(package_key) else {
        return Ok(None);
    };

    let payload: Option<SidecarPayload> = match ecosystem {
        Ecosystem::Cargo => cargo::resync_after_rollback(pkg_path, rolled_back).await?,
        // Coursier copies only: the `~/.m2` checksum files are put back by
        // the rollback itself.
        Ecosystem::Maven => coursier::fixup(pkg_path, rolled_back)?,
        _ => None,
    };

    Ok(payload.map(|p| SidecarRecord {
        purl: package_key.to_string(),
        ecosystem: ecosystem.cli_name().to_string(),
        files: p.files,
        advisory: p.advisory,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_patched_returns_none() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup("pkg:npm/anything@1.0.0", d.path(), &[])
            .await
            .unwrap();
        assert!(out.is_none());
    }

    /// A re-check of files this run did not write reports what it repaired
    /// and nothing else: no advisory about a write that did not happen
    /// (PyPI, a signed NuGet package), a NuGet `.nupkg.metadata` an
    /// earlier run left behind deleted once, and nothing after a rollback
    /// (apply's deletion is not undone).
    #[tokio::test]
    async fn recheck_reports_only_repairs() {
        let files = ["package/lib/a.dll".to_string()];
        let failed = "sidecar fixup failed";
        let d = tempfile::tempdir().unwrap();
        let pkg = d.path();
        assert!(
            recheck("pkg:pypi/requests@2.28.0", pkg, &files, false, failed)
                .await
                .is_none()
        );

        let nuget = "pkg:nuget/Newtonsoft.Json@13.0.3";
        std::fs::write(pkg.join("newtonsoft.json.13.0.3.nupkg.sha512"), b"sig").unwrap();
        assert!(
            recheck(nuget, pkg, &files, false, failed).await.is_none(),
            "the signed-package advisory alone is not a repair"
        );
        std::fs::write(pkg.join(nuget::METADATA_FILE), b"{}").unwrap();
        assert!(recheck(nuget, pkg, &files, true, failed).await.is_none());
        assert!(pkg.join(nuget::METADATA_FILE).exists());
        let record = recheck(nuget, pkg, &files, false, failed)
            .await
            .expect("the deleted metadata is reported");
        assert_eq!(record.files[0].action, SidecarFileAction::Deleted);
        assert!(!pkg.join(nuget::METADATA_FILE).exists());
        assert!(recheck(nuget, pkg, &files, false, failed).await.is_none());
    }

    #[tokio::test]
    async fn npm_has_no_sidecar() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:npm/anything@1.0.0",
            d.path(),
            &["package/x.js".to_string()],
        )
        .await
        .unwrap();
        assert!(out.is_none());
    }

    #[tokio::test]
    async fn pypi_returns_structured_advisory() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:pypi/requests@2.28.0",
            d.path(),
            &["package/foo.py".to_string()],
        )
        .await
        .unwrap();
        let record = out.expect("pypi should return a record");
        assert_eq!(record.ecosystem, "pypi");
        assert_eq!(record.purl, "pkg:pypi/requests@2.28.0");
        assert!(record.files.is_empty());
        let advisory = record.advisory.expect("pypi must carry an advisory");
        assert_eq!(advisory.code, SidecarAdvisoryCode::PypiRecordStale);
        assert_eq!(advisory.severity, SidecarSeverity::Warning);
        // What undoes the patch, then why `RECORD` was left. No tool is
        // named for checking `RECORD`: `pip check` and `uv pip check`
        // compare requirements, not file hashes.
        assert_eq!(
            advisory.message,
            "PyPI: `pip install --force-reinstall` or `uv pip install --reinstall` will revert \
             these patches. RECORD was not rewritten: the distribution has no \
             .dist-info/RECORD."
        );
    }

    /// A package in a conda prefix was installed by pixi or conda, which
    /// has no `pip` to check or reinstall with: the advisory names what
    /// does revert the patch there.
    #[tokio::test]
    async fn pypi_advisory_names_what_reverts_a_conda_or_pixi_install() {
        let d = tempfile::tempdir().unwrap();
        let message_in = |prefix: &Path| {
            let site = prefix.join("lib").join("python3.13").join("site-packages");
            std::fs::create_dir_all(&site).unwrap();
            async move {
                dispatch_fixup(
                    "pkg:pypi/certifi@2026.7.22",
                    &site,
                    &["certifi/cacert.pem".to_string()],
                )
                .await
                .unwrap()
                .and_then(|record| record.advisory)
                .expect("pypi must carry an advisory")
            }
        };

        let pixi = d.path().join(".pixi").join("envs").join("default");
        std::fs::create_dir_all(pixi.join("conda-meta")).unwrap();
        std::fs::write(pixi.join("conda-meta").join("pixi"), "{}").unwrap();
        let advisory = message_in(&pixi).await;
        assert_eq!(advisory.code, SidecarAdvisoryCode::PypiRecordStale);
        assert_eq!(
            advisory.message,
            "PyPI: pixi installed these packages, and its records of them (conda-meta, \
             .dist-info/RECORD) still describe the unpatched files. `pixi reinstall`, or an \
             environment pixi rebuilds, will revert these patches; run `socket-patch apply` \
             after it."
        );

        let conda = d.path().join("miniconda3").join("envs").join("science");
        std::fs::create_dir_all(conda.join("conda-meta")).unwrap();
        let advisory = message_in(&conda).await;
        assert_eq!(
            advisory.message,
            "PyPI: these packages are in a conda environment, whose records of them \
             (conda-meta, .dist-info/RECORD) still describe the unpatched files. Reinstalling \
             one (`conda install --force-reinstall`, or `pip install --force-reinstall` for a \
             package pip installed there), or recreating the environment, will revert these \
             patches."
        );

        let venv = d.path().join(".venv");
        let advisory = message_in(&venv).await;
        assert!(
            advisory.message.starts_with(
                "PyPI: `pip install --force-reinstall` or `uv pip install --reinstall` will \
                 revert these patches. "
            ),
            "{}",
            advisory.message
        );
    }

    /// A `RECORD` advisory that carries a reason is about its package; the
    /// one of a copy conda built, and every other ecosystem's, is about
    /// all the packages of its kind.
    #[tokio::test]
    async fn only_a_record_advisory_with_a_reason_is_about_one_package() {
        let d = tempfile::tempdir().unwrap();
        let files = ["certifi/cacert.pem".to_string()];
        let advisory_in = |site: std::path::PathBuf, purl: &'static str| {
            std::fs::create_dir_all(&site).unwrap();
            let files = files.clone();
            async move {
                dispatch_fixup(purl, &site, &files)
                    .await
                    .unwrap()
                    .and_then(|record| record.advisory)
                    .expect("an advisory")
            }
        };
        let certifi = "pkg:pypi/certifi@2026.7.22";

        // A virtualenv copy with no `RECORD`: a reason of its own.
        let venv = advisory_in(d.path().join(".venv/site-packages"), certifi).await;
        assert!(venv.message.contains("the distribution has no"));
        assert!(is_about_one_package(&venv), "{}", venv.message);

        // Copies conda built, in a pixi and in a conda environment.
        for marker in ["pixi", "conda"] {
            let prefix = d.path().join(marker);
            std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
            if marker == "pixi" {
                std::fs::write(prefix.join("conda-meta").join("pixi"), "{}").unwrap();
            }
            let built = advisory_in(prefix.join("lib/python3.13/site-packages"), certifi).await;
            assert_eq!(built.code, SidecarAdvisoryCode::PypiRecordStale);
            assert!(!is_about_one_package(&built), "{}", built.message);
        }

        let gem = advisory_in(d.path().join("gems"), "pkg:gem/rails@7.1.0").await;
        assert!(!is_about_one_package(&gem), "{}", gem.message);
    }

    #[tokio::test]
    async fn gem_returns_structured_advisory() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:gem/rails@7.1.0",
            d.path(),
            &["lib/rails.rb".to_string()],
        )
        .await
        .unwrap();
        let record = out.expect("gem should return a record");
        assert_eq!(record.ecosystem, "gem");
        let advisory = record.advisory.expect("gem must carry an advisory");
        assert_eq!(advisory.code, SidecarAdvisoryCode::GemBundleInstallReverts);
    }

    #[tokio::test]
    async fn unknown_ecosystem_returns_none() {
        // PURL has no recognized prefix → dispatcher bails with None.
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup("pkg:weirdo/x@1", d.path(), &["x".to_string()])
            .await
            .unwrap();
        assert!(out.is_none());
    }

    /// An empty `patched` list short-circuits to `None`
    /// *before* the PURL is classified, even for an ecosystem that
    /// would otherwise always emit an advisory (pypi). Guards the
    /// `patched.is_empty()` early return at the top of `dispatch_fixup`
    /// against being reordered below the advisory arms (which would
    /// emit spurious advisories for no-op applies).
    #[tokio::test]
    async fn empty_patched_short_circuits_before_advisory() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup("pkg:pypi/requests@2.28.0", d.path(), &[])
            .await
            .unwrap();
        assert!(
            out.is_none(),
            "no files patched ⇒ no sidecar record, even for advisory ecosystems"
        );
    }

    // ── Full-path dispatch coverage ──────────────────────────────────
    // The tests above this point exercise advisory ecosystems and the
    // None paths. The ones below drive `dispatch_fixup` end-to-end for
    // the *file-touching* ecosystems (cargo rewrite, nuget delete) and
    // the error boundary — the wiring between `dispatch_fixup` and the
    // per-ecosystem fixups that the direct `cargo::fixup`/`nuget::fixup`
    // unit tests don't cover.

    /// Cargo PURL routes through `dispatch_fixup` to the checksum
    /// rewriter and the resulting record denormalizes purl + ecosystem
    /// and carries the rewritten-file entry.
    #[tokio::test]
    async fn cargo_dispatch_rewrites_checksum_and_builds_record() {
        let d = tempfile::tempdir().unwrap();
        let pkg = d.path();
        tokio::fs::create_dir_all(pkg.join("src")).await.unwrap();
        tokio::fs::write(pkg.join("src/lib.rs"), b"patched lib")
            .await
            .unwrap();
        let starting = serde_json::json!({
            "files": { "src/lib.rs": "00".repeat(32) },
            "package": "x",
        });
        tokio::fs::write(
            pkg.join(".cargo-checksum.json"),
            serde_json::to_string_pretty(&starting).unwrap(),
        )
        .await
        .unwrap();

        let out = dispatch_fixup("pkg:cargo/mycrate@1.0.0", pkg, &["src/lib.rs".to_string()])
            .await
            .unwrap();

        let record = out.expect("cargo dispatch must produce a record");
        assert_eq!(record.ecosystem, "cargo");
        assert_eq!(record.purl, "pkg:cargo/mycrate@1.0.0");
        assert_eq!(record.files.len(), 1);
        assert_eq!(record.files[0].path, ".cargo-checksum.json");
        assert_eq!(record.files[0].action, SidecarFileAction::Rewritten);
        assert!(record.advisory.is_none());
    }

    /// Cargo crate with no `.cargo-checksum.json` → the sub-fixup
    /// returns `None`, so `dispatch_fixup` produces no record (not an
    /// empty-files record).
    #[tokio::test]
    async fn cargo_dispatch_without_checksum_returns_none() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:cargo/mycrate@1.0.0",
            d.path(),
            &["src/lib.rs".to_string()],
        )
        .await
        .unwrap();
        assert!(out.is_none());
    }

    /// A malformed `.cargo-checksum.json` makes the sub-fixup error;
    /// `dispatch_fixup` must propagate the `SidecarError` (the apply
    /// boundary converts it to a `sidecar_fixup_failed` advisory) and
    /// must NOT swallow it into `Ok(None)`.
    #[tokio::test]
    async fn cargo_dispatch_propagates_malformed_error() {
        let d = tempfile::tempdir().unwrap();
        tokio::fs::write(d.path().join(".cargo-checksum.json"), b"not json")
            .await
            .unwrap();
        let err = dispatch_fixup(
            "pkg:cargo/mycrate@1.0.0",
            d.path(),
            &["src/lib.rs".to_string()],
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SidecarError::Malformed { .. }));
    }

    /// NuGet PURL routes through `dispatch_fixup` to the metadata
    /// neutralizer; the on-disk `.nupkg.metadata` is deleted and the
    /// record records it as `Deleted`.
    #[tokio::test]
    async fn nuget_dispatch_deletes_metadata_and_builds_record() {
        let d = tempfile::tempdir().unwrap();
        tokio::fs::write(d.path().join(".nupkg.metadata"), b"{}")
            .await
            .unwrap();

        let out = dispatch_fixup(
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            d.path(),
            &["lib/x.dll".to_string()],
        )
        .await
        .unwrap();

        let record = out.expect("nuget dispatch must produce a record");
        assert_eq!(record.ecosystem, "nuget");
        assert_eq!(record.files.len(), 1);
        assert_eq!(record.files[0].path, ".nupkg.metadata");
        assert_eq!(record.files[0].action, SidecarFileAction::Deleted);
        assert!(record.advisory.is_none());
        assert!(tokio::fs::metadata(d.path().join(".nupkg.metadata"))
            .await
            .is_err());
    }

    /// NuGet package with neither metadata nor signature → no record.
    #[tokio::test]
    async fn nuget_dispatch_nothing_to_do_returns_none() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:nuget/Newtonsoft.Json@13.0.3",
            d.path(),
            &["lib/x.dll".to_string()],
        )
        .await
        .unwrap();
        assert!(out.is_none());
    }

    /// Go PURL routes through `dispatch_fixup` to the advisory-only
    /// path and denormalizes the ecosystem name to `golang`.
    #[tokio::test]
    async fn golang_dispatch_returns_structured_advisory() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_fixup(
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            d.path(),
            &["gin.go".to_string()],
        )
        .await
        .unwrap();
        let record = out.expect("golang should return a record");
        assert_eq!(record.ecosystem, "golang");
        assert!(record.files.is_empty());
        let advisory = record.advisory.expect("golang must carry an advisory");
        assert_eq!(advisory.code, SidecarAdvisoryCode::GoModVerifyFails);
        assert_eq!(advisory.severity, SidecarSeverity::Warning);
    }

    /// Rollback dispatcher: a cargo PURL routes to the checksum resync
    /// and the record carries the rewritten-file entry; a deleted
    /// (patch-added) file's entry is dropped from the map.
    #[tokio::test]
    async fn cargo_rollback_dispatch_resyncs_checksum() {
        let d = tempfile::tempdir().unwrap();
        let pkg = d.path();
        tokio::fs::write(pkg.join("lib.rs"), b"original")
            .await
            .unwrap();
        let starting = serde_json::json!({
            "files": {
                "lib.rs": "00".repeat(32),
                "added.rs": "22".repeat(32),
            },
            "package": "x",
        });
        tokio::fs::write(
            pkg.join(".cargo-checksum.json"),
            serde_json::to_string_pretty(&starting).unwrap(),
        )
        .await
        .unwrap();

        let out = dispatch_rollback_fixup(
            "pkg:cargo/mycrate@1.0.0",
            pkg,
            &["lib.rs".to_string(), "added.rs".to_string()],
        )
        .await
        .unwrap();

        let record = out.expect("cargo rollback dispatch must produce a record");
        assert_eq!(record.ecosystem, "cargo");
        assert_eq!(record.purl, "pkg:cargo/mycrate@1.0.0");
        assert_eq!(record.files.len(), 1);
        assert_eq!(record.files[0].path, ".cargo-checksum.json");
        assert_eq!(record.files[0].action, SidecarFileAction::Rewritten);

        let post: serde_json::Value = serde_json::from_str(
            &tokio::fs::read_to_string(pkg.join(".cargo-checksum.json"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(post["files"]["lib.rs"].is_string());
        assert_ne!(post["files"]["lib.rs"].as_str().unwrap(), "00".repeat(32));
        assert!(post["files"].get("added.rs").is_none());
    }

    /// Rollback dispatcher: a PyPI `RECORD` is put back by the engine's
    /// own write, not here — no record, no spurious apply-oriented
    /// advisory.
    #[tokio::test]
    async fn pypi_rollback_dispatch_returns_none() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_rollback_fixup(
            "pkg:pypi/requests@2.28.0",
            d.path(),
            &["package/foo.py".to_string()],
        )
        .await
        .unwrap();
        assert!(out.is_none());
    }

    /// Rollback dispatcher: empty rolled-back list short-circuits.
    #[tokio::test]
    async fn empty_rolled_back_returns_none() {
        let d = tempfile::tempdir().unwrap();
        let out = dispatch_rollback_fixup("pkg:cargo/mycrate@1.0.0", d.path(), &[])
            .await
            .unwrap();
        assert!(out.is_none());
    }
}
