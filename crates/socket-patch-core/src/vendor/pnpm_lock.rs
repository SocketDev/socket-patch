//! Shared pnpm vendor/revert lifecycle, with dialect-specific lock splices.
//! Legacy lockfileVersion 5.4/6.0 splices live in [`super::pnpm_lock_legacy`];
//! both dialects use this module's preflight, staging, commit, ledger and
//! revert drivers. The v13 editor updates the JSON project and
//! the workspace override. The v9 wiring is described below.
//!
//! pnpm vendor backend: `package.json` + `pnpm-workspace.yaml` +
//! `pnpm-lock.yaml` surgery.
//!
//! pnpm cross-checks the overrides it reads from config against the
//! lockfile's own `overrides:` section, so a lock-only edit is unsound:
//! `--frozen-lockfile` fails with `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` and a
//! plain `pnpm install` silently strips the section and reinstalls the
//! unpatched registry bytes (spike P3).
//!
//! WHERE pnpm reads overrides moved between majors: pnpm <= 10 reads
//! package.json `pnpm.overrides`; pnpm >= 11 no longer reads the package.json
//! `pnpm` field at all and reads `overrides:` from `pnpm-workspace.yaml`
//! instead (https://pnpm.io/settings). Vendoring writes the override to BOTH
//! surfaces (identical `<name>@<version>` → `file:` value) so the committable
//! artifact installs cleanly on pnpm 9/10/11 without a lockfile/config
//! mismatch: the versioned selector (`<name>@<version>` — only that exact
//! version moves, spike P6) points at the vendored tarball. When the project
//! has no `pnpm-workspace.yaml`, one is created carrying a root-only
//! `packages:` list (pnpm 9 refuses a workspace file with no `packages`
//! field) plus the `overrides:` block; `vendor --revert` deletes it again.
//! The lock still gets the four fragments pnpm itself would emit; the
//! surgery's output was verified byte-identical to pnpm's own lock on BOTH
//! supported majors (9.15.9 / 10.34.1 — they emit byte-identical
//! `lockfileVersion: '9.0'` locks):
//!
//! 1. `overrides:` section — inserted before `importers:` or extended;
//! 2. every importer's dep entry — `specifier:` AND `version:` rewritten to
//!    the `file:` spec, the specifier re-relativized PER IMPORTER
//!    (`file:../../.socket/...` for `packages/app`; spike P7) while
//!    `version:` and the packages/snapshots keys stay lockfile-root-relative;
//! 3. the `packages:` entry — rekeyed `name@version` → `name@file:<rel-tgz>`
//!    with `resolution: {integrity: sha512-<ours>, tarball: file:<rel-tgz>}`
//!    (the recomputed tarball hash — pnpm enforces it even offline, spike
//!    P5), a new `version: X.Y.Z` line, and any `deprecated:` line dropped;
//! 4. `snapshots:` — the entry rekeyed the same way and every other
//!    snapshot's dep reference rewritten to the bare `name: file:<rel-tgz>`
//!    form (no `name@` prefix).
//!
//! The lock is machine-emitted YAML, edited by LINE-BLOCK SPLICES (never a
//! YAML library): untouched lines stay byte-identical, which is what makes
//! the lock byte-stable under pnpm's own re-serialization (spike P2).
//! package.json is written FIRST and the lock second; a lock write failure
//! unwinds package.json to its original bytes so the P3 desync pair is
//! never left behind.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use serde_json::Value;

use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;
use crate::utils::fs::{
    atomic_write_bytes_preserving_mode, read_regular_to_bytes, read_regular_to_string,
};

use super::common::{parse_json_manifest, refused};
use super::npm_common::{
    gate_packages, guard_revert_uuid_dir, refusal_code, tgz_rel_leaf, vendor_npm_family, NpmCommit,
    NpmCoords, NpmLockBackend, NpmStagedPack, NpmVendorRequest, WireCx,
};
use super::npm_dir::splice_manifest;
use super::parse_memo::ParseMemo;
use super::path::{
    parse_vendor_path, parse_vendor_path_from, parse_vendor_path_or_machine_absolute,
    recognize_vendor_path_anywhere, VendorPathParts,
};
use super::pnpm_build_approvals as build_approvals;
use super::pnpm_lock_legacy::swap_block_sorted;
use super::revert::{self, KeepPolicy};
use super::source::PackageSource;
use super::state::{self, PnpmMeta, VendorEntry, VendorState, WiringAction, WiringRecord};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorWarning};
use crate::constants::npm_family::{PNPM_LOCK, PNPM_SHRINKWRAP_LEGACY};
use crate::formats::pnpm::lines::{
    block_headers, indent_of, next_block, parse_key_line, section_bounds, section_end, split_lines,
    split_project_document, unquote_value, yaml_key, yaml_key_like, yaml_value, YamlBlock,
};
use crate::formats::pnpm::plan::{governing_pnpm_lock, match_key, KeyMatch, Target};
use crate::formats::pnpm::sniff_lock_grammar;
use crate::formats::pnpm::workspace;
use crate::formats::pnpm::{override_applies, vendored_npm_uuids, PnpmLockGrammar};

/// The Rush layout of this backend: the same lock fragments, wired through
/// Rush's own config files.
pub(crate) mod rush;
mod tar_overrides;
mod v13;
use crate::formats::pnpm::v13::graph::Graph;

const PACKAGE_JSON: &str = "package.json";
use crate::utils::line_endings::LineEndings;
use crate::utils::pnpm_workspace::{
    governing_workspace_file, member_locks, MemberLocks, PNPM_WORKSPACE,
};

/// Refusal code for a workspace member whose pnpm settings live in an
/// ancestor `pnpm-workspace.yaml` (see [`read_project`]).
pub(crate) const VENDOR_PNPM_SETTINGS_ELSEWHERE: &str = "vendor_pnpm_settings_elsewhere";

/// Refusal code for a multi-document `pnpm-lock.yaml` whose documents are
/// not pnpm's env document followed by the project lock (see
/// [`split_modern_lock`]).
pub(crate) const VENDOR_PNPM_LOCK_MULTI_DOCUMENT: &str = "vendor_pnpm_lock_multi_document";

/// Warning code: the vendored package is also a pnpm config dependency,
/// whose own copy (the lock's env document) vendoring leaves unpatched.
pub(crate) const VENDOR_CONFIG_DEPENDENCY_UNPATCHED: &str = "vendor_config_dependency_unpatched";

/// Warning code: the registry entry was wired, but the lock also installs the same
/// `name@version` from a `file:` directory or tarball, which the override
/// never reaches (#935).
pub(crate) const VENDOR_COPY_UNPATCHED: &str = "vendor_copy_unpatched";

/// The root-only workspace member list written into a freshly created
/// `pnpm-workspace.yaml`. pnpm 9 refuses a workspace file whose `packages`
/// field is missing or empty; `.` (the root, already the sole importer) is a
/// no-op that cannot accidentally glob a stray `packages/` subtree into a
/// workspace the way `packages/*` would. It still makes the project a
/// workspace, so a project pinned to pnpm 9.0–10.4 (which refuse `pnpm add`
/// there) never gets one (#734).
const WS_SCAFFOLD_PACKAGES: [&str; 2] = ["packages:", "  - '.'"];

/// Wiring kinds (the `WiringRecord.kind` discriminators this backend owns).
pub(super) const KIND_PKG_OVERRIDE: &str = "pnpm_pkg_override";
const KIND_WS_OVERRIDE: &str = "pnpm_ws_override";
pub(super) const KIND_LOCK_OVERRIDES: &str = "pnpm_lock_overrides";
const KIND_LOCK_IMPORTER_DEP: &str = "pnpm_lock_importer_dep";
pub(super) const KIND_LOCK_PACKAGE: &str = "pnpm_lock_package";
const KIND_LOCK_SNAPSHOT: &str = "pnpm_lock_snapshot";
const KIND_LOCK_SNAPSHOT_REF: &str = "pnpm_lock_snapshot_ref";

/// SECURITY: revert writes are restricted to exactly the pair vendor edits —
/// a poisoned state.json must not be able to point the rewrite at an
/// arbitrary project file. Records naming anything else are skipped with a
/// warning (fail-closed). The one write beyond these is a workspace
/// member's `package.json` ([`ImporterManifest`]): a file of that name in
/// a directory inside the project, and in it only a dependency line that
/// installs from the entry's own tarball, set to a registry specifier.
const REVERT_ALLOWLIST: [&str; 3] = [PNPM_LOCK, PACKAGE_JSON, PNPM_WORKSPACE];

/// Vendor one installed npm package into a pnpm project (see the module doc
/// for the wiring shape). Same contract as `npm_lock::vendor_npm`:
/// refuse-early / wire-last, `entry` present iff `result.success` and not a
/// dry run, and an in-sync re-run synthesizes AlreadyPatched with no entry.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_pnpm<'a>(
    purl: &str,
    _installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    _sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    _force: bool,
    service: Option<&super::VendorServiceConfig>,
) -> VendorOutcome {
    vendor_pnpm_dialect(
        purl,
        project_root,
        record,
        vendored_at,
        dry_run,
        service,
        PnpmDialect::Modern,
    )
    .await
}

/// The dialect selects format-specific gates and splices. Staging, commits,
/// ledger construction and artifact retention are shared across pnpm versions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PnpmDialect {
    Modern,
    Legacy,
}

impl PnpmDialect {
    fn flavor(self) -> &'static str {
        match self {
            Self::Modern => "pnpm",
            Self::Legacy => super::pnpm_lock_legacy::FLAVOR,
        }
    }

    fn allows_revert_file(self, file: &str) -> bool {
        REVERT_ALLOWLIST.contains(&file) && (self == Self::Modern || file != PNPM_WORKSPACE)
    }

    /// The dialect's dependency-ref records: a v9 snapshot's ref, a legacy
    /// packages block's dep ref.
    fn dep_refs(self) -> DepRefs<'static> {
        match self {
            Self::Modern => DepRefs {
                kind: KIND_LOCK_SNAPSHOT_REF,
                section: "snapshots",
                label: "snapshot ref",
                noun: "snapshot-ref",
                dep_maps_only: false,
                parse: parse_vendor_path,
                registry: None,
            },
            Self::Legacy => DepRefs {
                kind: super::pnpm_lock_legacy::KIND_LOCK_PKG_DEP_REF,
                section: "packages",
                label: "dep ref",
                noun: "dep-ref",
                dep_maps_only: true,
                parse: super::path::parse_vendor_path_or_machine_absolute,
                registry: None,
            },
        }
    }

    /// The grammar of a lock this dialect rewrites: one the vendored target
    /// rewrites ([`sniff_lock_grammar`]: 5.4, 6.0, 9.0 and 13.0) and this
    /// dialect splices.
    pub(super) fn check_lock(self, text: &str) -> Result<PnpmLockGrammar, String> {
        let grammar = sniff_lock_grammar(text)?;
        match (self, grammar) {
            (Self::Modern, PnpmLockGrammar::V9 | PnpmLockGrammar::V13)
            | (Self::Legacy, PnpmLockGrammar::V54 | PnpmLockGrammar::V60) => Ok(grammar),
            _ => Err(format!(
                "{PNPM_LOCK} is a {} lock, which the {} planner does not write",
                grammar.describe(),
                self.flavor()
            )),
        }
    }
}

pub(super) async fn vendor_pnpm_dialect(
    purl: &str,
    project_root: &Path,
    record: &PatchRecord,
    vendored_at: &str,
    dry_run: bool,
    service: Option<&super::VendorServiceConfig>,
    dialect: PnpmDialect,
) -> VendorOutcome {
    vendor_npm_family(
        &PnpmBackend { dialect },
        NpmVendorRequest {
            purl,
            project_root,
            record,
            vendored_at,
            dry_run,
            service,
        },
    )
    .await
}

/// The pnpm half of [`vendor_pnpm`] (both lock dialects).
struct PnpmBackend {
    dialect: PnpmDialect,
}

/// [`PnpmBackend`]'s pre-flight product: the gated project and the
/// override key the wiring writes under.
struct PnpmPlan {
    project: PnpmProject,
    overrides: PnpmOverrides,
}

#[derive(Default)]
struct PnpmOverrides {
    effective_key: String,
    tar_integrity: bool,
    parents: BTreeSet<String>,
    obsolete: BTreeSet<String>,
}

impl PnpmOverrides {
    fn single(key: &str) -> Self {
        Self {
            effective_key: key.to_owned(),
            ..Self::default()
        }
    }

    fn keys(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.effective_key.as_str()).chain(self.parents.iter().map(String::as_str))
    }

    fn wants(&self, key: &str) -> bool {
        key == self.effective_key || self.parents.contains(key)
    }
}

impl NpmLockBackend for PnpmBackend {
    type Plan = PnpmPlan;

    fn flavor(&self) -> Option<&'static str> {
        Some(self.dialect.flavor())
    }

    async fn preflight(
        &self,
        project_root: &Path,
        coords: &NpmCoords,
        warnings: &mut Vec<VendorWarning>,
    ) -> Result<PnpmPlan, Box<VendorOutcome>> {
        let (name, version) = (coords.name.as_str(), coords.version.as_str());
        let override_key = format!("{name}@{version}");

        // ── 2. Read the pair (refuse before any write) ───────────────────
        let project = read_project(project_root, self.dialect).await?;

        // ── 3. Pre-flight refusals (override conflicts, entry present) ───
        let previous = state::lookup_entry(&project.ledger.entries, &coords.base_purl);
        let overrides = preflight_package(&project, coords, &override_key, previous)?;
        // The env document of a two-document lock is never edited, so a
        // config dependency's own copy of the package (installed under
        // `node_modules/.pnpm-config`) keeps the registry bytes.
        if lock_has_target_package(&split_lines(&project.lock_prefix), name, version) {
            warnings.push(VendorWarning::new(
                VENDOR_CONFIG_DEPENDENCY_UNPATCHED,
                format!(
                    "{name}@{version} is also a pnpm config dependency (the first document of \
                     {PNPM_LOCK}); vendoring wires the project's copy only, and the copy pnpm \
                     installs under node_modules/.pnpm-config stays unpatched (hosted mode \
                     leaves it too: pnpm checks a config dependency against the registry)"
                ),
            ));
        }
        // A `file:` directory or tarball copy of the same release elsewhere
        // in the lock: the override reaches only the registry edge, so pnpm
        // keeps installing that copy from the user's bytes (#935). Named,
        // not refused: the registry copy is still patched. The lock is only
        // re-parsed when it may hold such a copy: a v9 key names the
        // package (`name@file:…`), a legacy `file:` key does not.
        let v9_key = format!("{name}@file:");
        let has_file = match &project.lock {
            ProjectLock::V13(graph) => graph
                .packages()
                .any(|(key, _)| key.starts_with(&v9_key) && !key.contains(".socket/vendor/")),
            ProjectLock::V9(lines) => lines
                .iter()
                .any(|l| l.contains(&v9_key) && !l.contains(".socket/vendor/")),
            ProjectLock::Legacy(lock) => lock
                .lines
                .iter()
                .any(|l| l.contains("file:") && !l.contains(".socket/vendor/")),
        };
        if has_file {
            let text = project.lock.render();
            let copies = crate::vex::discover::npm::pnpm_lock_file_copies(
                project_root,
                PNPM_LOCK,
                &text,
                name,
                version,
            )
            .await;
            for copy in copies {
                warnings.push(VendorWarning::new(
                    VENDOR_COPY_UNPATCHED,
                    format!(
                        "{PNPM_LOCK} entry `{}` {}; the override vendoring writes for \
                         {name}@{version} reaches only the registry entry, so that copy stays \
                         UNPATCHED and `vex` attests nothing for the package. Depend on the \
                         registry release instead of that copy to patch it",
                        copy.key, copy.how
                    ),
                ));
            }
        }
        Ok(PnpmPlan { project, overrides })
    }

    async fn wire(
        &self,
        plan: PnpmPlan,
        cx: &WireCx<'_>,
        staged: &mut NpmStagedPack,
        warnings: &mut Vec<VendorWarning>,
    ) -> Result<Option<NpmCommit>, String> {
        let dialect = self.dialect;
        let project_root = cx.project_root;
        let PnpmPlan {
            project:
                PnpmProject {
                    ledger,
                    pkg_bytes,
                    mut pkg,
                    mut lock,
                    lock_prefix,
                    lock_eol,
                    ws_text,
                    ws_eol,
                },
            overrides,
        } = plan;
        let effective_key = &overrides.effective_key;
        let rel_tgz = staged.rel_tgz.as_str();
        // pnpm spells the override target `file:<root-relative path>` with
        // NO `./` (spike P1 fixtures, verbatim).
        let spec = format!("file:{rel_tgz}");

        // ── 5. Compute both edits in memory (nothing written yet) ────────
        let tar_sri;
        let integrity = if overrides.tar_integrity {
            let bytes = match &staged.verified_bytes {
                Some(bytes) => std::borrow::Cow::Borrowed(bytes.as_slice()),
                None => std::borrow::Cow::Owned(
                    read_regular_to_bytes(&project_root.join(rel_tgz))
                        .await
                        .map_err(|e| format!("cannot read vendored tarball: {e}"))?,
                ),
            };
            if crate::utils::digest::sha512_sri_of(&bytes) != staged.packed.integrity {
                return Err("vendored tarball changed before the lockfile edit".into());
            }
            tar_sri = crate::utils::digest::tar_sha512_sri(&bytes)?;
            &tar_sri
        } else {
            &staged.packed.integrity
        };
        let ctx = EditCtx {
            name: &cx.coords.name,
            version: &cx.coords.version,
            rel_tgz,
            spec: &spec,
            integrity,
            override_key: effective_key,
        };
        let mut wiring: Vec<WiringRecord> = Vec::new();

        // The package.json copy is a back-compat surface for pnpm that reads
        // overrides only from package.json. When the lock shows the
        // project's pnpm reads them from pnpm-workspace.yaml, a new
        // package.json `pnpm.overrides` would REPLACE the user's workspace
        // overrides on pnpm 10 (#360), so only the workspace file and the
        // lock are wired.
        let workspace_only = overrides.tar_integrity || matches!(lock, ProjectLock::V13(_));
        let skip_pkg_copy = workspace_only
            || matches!(
                &lock,
                ProjectLock::V9(lines) if workspace_overrides_govern(&pkg, ws_text.as_deref(), lines)
            );
        let (pkg_changed, created_pnpm_table, created_overrides_table) = if skip_pkg_copy {
            let retired = workspace_only
                && state::lookup_entry(&ledger.entries, &cx.coords.base_purl)
                    .is_some_and(|prev| retire_manifest_copy(cx, prev, &mut pkg, warnings));
            (retired, false, false)
        } else {
            apply_pkg_override(&mut pkg, effective_key, &spec, &mut wiring)?
        };
        let directory_spec = if matches!(&lock, ProjectLock::V13(graph) if graph.has_directories())
        {
            let root = tokio::fs::canonicalize(project_root)
                .await
                .map_err(|e| format!("cannot resolve the pnpm project root: {e}"))?;
            let root = super::pnpm_lock_legacy::normalize_canonical_root(
                root.to_str().ok_or("the pnpm project root is not UTF-8")?,
            );
            Some(format!("file:{}/{rel_tgz}", root.trim_end_matches('/')))
        } else {
            None
        };
        // Read before the lock is edited: the tarball this run replaces.
        let leaf = tgz_rel_leaf(ctx.name, ctx.version);
        let replaced = lock.overridden_tarball_uuid(effective_key, &leaf);
        let (lock_changed, lock_warning) = lock
            .edit(&ctx, &mut wiring, directory_spec.as_deref(), &overrides)
            .map_err(|e| format!("{PNPM_LOCK} surgery failed: {e}"))?;
        if lock_changed
            && !lock
                .reads_back(&ctx, directory_spec.as_deref(), &overrides)
                .unwrap_or(false)
        {
            return Err(format!(
                "{PNPM_LOCK} surgery failed: the rewritten lock does not read back as vendored \
                 for {}@{}; nothing was written",
                ctx.name, ctx.version
            ));
        }

        // A dependency line pnpm saved for the tarball of the patch this
        // one replaces moves with the lock's importer entry it mirrors
        // ([`ImporterManifest`]): the replaced uuid's directory is swept
        // once the new wiring is recorded.
        let to = SavedLineMove {
            name: ctx.name,
            leaf: &leaf,
            uuid: cx
                .coords
                .uuid_dir_rel
                .rsplit('/')
                .next()
                .unwrap_or_default(),
            replaced,
        };
        // Nothing can move on a first vendor or an in-sync run, so no
        // manifest is read then.
        let (root_moved, members) = match to.replaces_a_patch() {
            true => {
                let importers = lock.importers_of(ctx.name);
                (
                    move_saved_lines(&mut pkg, ".", &to),
                    move_member_saved_lines(project_root, &importers, &to).await?,
                )
            }
            false => (false, Vec::new()),
        };
        let pkg_changed = pkg_changed | root_moved;

        // Only modern locks mirror overrides into pnpm-workspace.yaml.
        // Legacy pnpm reads package.json alone; creating a workspace changes
        // its mode. So does a project with no workspace file (or one with no
        // keys, which pnpm reads the same, #1096) pinned to pnpm 9.0–10.4: those read package.json `pnpm.overrides` (wired above)
        // and refuse `pnpm add` in the root-only workspace a created file
        // would make (#734). A later run on pnpm >= 10.5 adds the mirror.
        let mut ws_edit = if workspace_only
            || (dialect == PnpmDialect::Modern
                && !(ws_text.as_deref().is_none_or(workspace::is_keyless)
                    && (pinned_pre_10_5(project_root, &pkg_bytes).await
                    // A keyless file the lock was installed from as a
                    // multi-package workspace: pnpm <= 10.4, which reads
                    // package.json overrides and whose members a root-only
                    // scaffold would drop.
                    || (ws_text.is_some() && matches!(&lock, ProjectLock::V9(lines) if workspace::lock_has_member_importers(lines))))))
        {
            apply_workspace_override(ws_text.as_deref(), &overrides, &spec, &mut wiring)
                .map_err(|e| format!("{PNPM_WORKSPACE} surgery failed: {e}"))?
        } else {
            WorkspaceEdit::default()
        };

        // pnpm 10.34.2+ / 11.5.3+ match build decisions against the vendored
        // `name@file:` id, so carry the project's decision over to it
        // (#1597). Legacy locks are installed by pnpm <= 8, which matches
        // by name.
        let mut pkg_changed = pkg_changed;
        if dialect == PnpmDialect::Modern {
            let target = build_approvals::Target::new(&cx.coords.name, &cx.coords.version, rel_tgz);
            let base = ws_edit.new_text.as_deref().or(ws_text.as_deref());
            // Do not add approval keys in a manifest pnpm no longer reads.
            let mut unused = Value::Null;
            let (build_pkg, file_keys) = if workspace_only {
                (&mut unused, Some(true))
            } else {
                (
                    &mut pkg,
                    matches_file_id_build_keys(project_root, &pkg_bytes).await,
                )
            };
            let carried =
                build_approvals::carry(&target, base, build_pkg, file_keys, &mut wiring, warnings);
            pkg_changed |= carried.pkg_changed;
            if carried.ws_text.is_some() {
                ws_edit.new_text = carried.ws_text;
            }
        }

        if !pkg_changed && !lock_changed && ws_edit.new_text.is_none() && members.is_empty() {
            // Everything already carries this uuid + the packed integrity:
            // the project is in sync.
            return Ok(None);
        }

        if let Some(warning) = lock_warning {
            warnings.push(warning);
        }

        // ── 6. Commit: package.json + pnpm-workspace.yaml FIRST, lock
        //    second, unwind the override surfaces on a lock failure (P3
        //    desync safety). package.json is the user's file: the override
        //    goes in as a span edit and every other byte stays as it is.
        let new_pkg_bytes = match pkg_changed {
            true => Some(splice_manifest(PACKAGE_JSON, &pkg_bytes, &pkg)?),
            false => None,
        };
        // An env document ahead of the project lock is carried over verbatim.
        // Each file is written back in its own line endings (`read_pnpm_text`).
        let lock_out = format!("{lock_prefix}{}", lock.render());
        let ws_out = ws_edit.new_text.as_deref().map(|t| ws_eol.restore(t));
        let ws_was = ws_text.as_deref().map(|t| ws_eol.restore(t));
        commit_surfaces(
            project_root,
            new_pkg_bytes.as_deref(),
            &pkg_bytes,
            ws_out.as_deref().map(str::as_bytes),
            ws_was.as_deref().map(str::as_bytes),
            ws_edit.created_file,
            &members,
            lock_changed.then_some(lock_eol.restore(&lock_out).as_bytes()),
        )
        .await?;
        if lock_changed {
            // Re-seed the memo with the lock just written, so the next
            // package reads it back without re-splitting it. Only when the
            // split of those bytes is provably these lines (no line carries
            // a `\n`); otherwise the next read simply misses.
            if let ProjectLock::V9(LockLines::Owned(written)) = lock {
                if !written.iter().any(|l| l.contains('\n')) {
                    LOCK_MEMO.store(lock_out.into_bytes(), LockDoc::new(written));
                }
            }
        }
        Ok(Some(NpmCommit {
            wiring,
            pnpm: Some(PnpmMeta {
                created_overrides_table,
                created_pnpm_table,
                created_workspace_file: ws_edit.created_file,
                created_workspace_overrides: ws_edit.created_overrides,
                created_workspace_packages: ws_edit.created_packages,
            }),
            ..NpmCommit::default()
        }))
    }

    fn manifest_warning(&self, name: &str, version: &str) -> VendorWarning {
        // pnpm snapshots mirror the package's own dependency maps; the spike
        // has no fixture for a manifest-rewriting patch, so the mirrors are
        // preserved verbatim and the user is told to re-resolve.
        VendorWarning::new(
            "vendor_dep_manifest_stale",
            format!(
                "the patch rewrites {name}@{version}'s package.json; pnpm-lock.yaml's \
                 dependency mirrors were preserved verbatim — if the patch changed \
                 dependency ranges, run `pnpm install` to re-resolve them"
            ),
        )
    }
}

/// The pair the pnpm wiring edits, read and structurally gated before any
/// write: `package.json` parsed, `pnpm-lock.yaml` version- and
/// line-ending-checked and split into its lines, and the optional
/// `pnpm-workspace.yaml`. [`vendor_pnpm`] reads it per package; the vendor
/// loop's download plan reads it once and gates every package against the
/// same parse ([`preflight_packages`]).
struct PnpmProject {
    /// A previous vendoring can outlive a change of lockfile format.
    ledger: Arc<VendorState>,
    pkg_bytes: Vec<u8>,
    pkg: Value,
    /// The project document's lines (the whole lock unless it has an env
    /// document, see [`split_modern_lock`]).
    lock: ProjectLock,
    /// Everything ahead of the project document, written back verbatim.
    lock_prefix: String,
    /// The line endings the lock and the workspace file are written back
    /// with; their texts here are LF ([`read_pnpm_text`]).
    lock_eol: LineEndings,
    ws_text: Option<String>,
    ws_eol: LineEndings,
}

enum ProjectLock {
    V13(Graph),
    V9(LockLines),
    Legacy(super::pnpm_lock_legacy::LegacyLock),
}

impl ProjectLock {
    /// [`overridden_tarball_uuid`] for this lock: the `overrides:` section
    /// of a line-based lock, the graph's override settings of a v13 one.
    fn overridden_tarball_uuid(&self, key: &str, leaf: &str) -> Option<String> {
        match self {
            Self::V9(lines) => overridden_tarball_uuid(lines, key, leaf),
            Self::Legacy(lock) => overridden_tarball_uuid(&lock.lines, key, leaf),
            Self::V13(graph) => graph
                .overrides()
                .find(|(entry, _)| *entry == key)
                .and_then(|(_, value)| parse_vendor_path(value))
                .filter(|parts| parts.eco == "npm" && parts.leaf == leaf)
                .map(|parts| parts.uuid),
        }
    }

    /// [`importers_of`] for this lock: a v13 graph lists each project's
    /// declarations by group.
    fn importers_of(&self, name: &str) -> Vec<String> {
        match self {
            Self::V9(lines) => importers_of(Some(lines), PnpmDialect::Modern, name),
            Self::Legacy(_) => importers_of(None, PnpmDialect::Legacy, name),
            Self::V13(graph) => {
                let mut importers = vec![".".to_string()];
                for (project, importer) in graph.declarations() {
                    let declares = MANIFEST_DEP_MAPS
                        .iter()
                        .any(|group| !importer[*group][name].is_null());
                    if project != "." && declares && !importers.iter().any(|have| have == project) {
                        importers.push(project.to_string());
                    }
                }
                importers
            }
        }
    }

    fn render(&self) -> String {
        match self {
            Self::V13(graph) => graph.render(),
            Self::V9(lines) => lines.join("\n"),
            Self::Legacy(lock) => lock.lines.join("\n"),
        }
    }

    fn edit(
        &mut self,
        ctx: &EditCtx<'_>,
        wiring: &mut Vec<WiringRecord>,
        directory_spec: Option<&str>,
        overrides: &PnpmOverrides,
    ) -> Result<(bool, Option<VendorWarning>), String> {
        match self {
            Self::V9(lines) => {
                let mut changed =
                    edit_lock_overrides(lines, overrides, ctx.spec, wiring, PnpmDialect::Modern)?;
                for edit in [
                    edit_importers::<LockLines>,
                    edit_packages::<LockLines>,
                    edit_snapshot_rekey::<LockLines>,
                    edit_snapshot_refs::<LockLines>,
                ] {
                    changed |= edit(lines, ctx, wiring)?;
                }
                if overrides.tar_integrity {
                    // Keep the original verifier's target with its YAML fragment.
                    // Recovery can run while the lock itself points at our file.
                    if let Some(record) = wiring.iter_mut().find(|r| r.kind == KIND_LOCK_PACKAGE) {
                        if let Some(lines) = record.original.take() {
                            record.original =
                                Some(serde_json::json!({"integrityTarget":"tar", "lines":lines}));
                        }
                    }
                }
                Ok((changed, None))
            }
            Self::V13(graph) => v13::edit(graph, ctx, wiring, directory_spec, overrides),
            Self::Legacy(lock) => lock.edit(ctx, wiring),
        }
    }

    /// Whether the edited lock reads back as vendored: the same edit, run
    /// over a copy of the lines it produced, must find nothing left to do,
    /// as the next run's in-sync check will. A splice the line reader does
    /// not see as the entry it wrote would be re-edited on every run, so it
    /// is caught here, before the lock is written.
    fn reads_back(
        &self,
        ctx: &EditCtx<'_>,
        directory_spec: Option<&str>,
        overrides: &PnpmOverrides,
    ) -> Result<bool, String> {
        let mut copy = match self {
            Self::V9(lines) => Self::V9(LockLines::Owned(lines.read().clone())),
            Self::V13(graph) => Self::V13(Graph::parse(&graph.render())?),
            Self::Legacy(lock) => Self::Legacy(lock.clone()),
        };
        Ok(!copy
            .edit(ctx, &mut Vec::new(), directory_spec, overrides)?
            .0)
    }
}

/// The refusal for a project whose `gitBranchLockfile` setting installs
/// the branch from a `pnpm-lock.<branch>.yaml` (#556): the wiring edits
/// `pnpm-lock.yaml` only, and pnpm would then fail every
/// `--frozen-lockfile` install on the branch over the overrides the
/// manifest gained. Also raised by the flavor probe when the branch lock
/// is the only one.
pub(super) async fn git_branch_lock_refusal(
    view: &crate::vendor::lock_inventory::ProjectView<'_>,
) -> Option<(&'static str, String)> {
    use crate::utils::pnpm_workspace::{git_branch_locks, GitBranchLocks};
    let branch = git_branch_locks(view).await?;
    Some((
        "vendor_pnpm_git_branch_lockfile",
        format!(
            "{}; vendoring wires {PNPM_LOCK} only, so nothing was changed — {}",
            branch.describe(),
            GitBranchLocks::REMEDY
        ),
    ))
}

/// Read the pair, refusing (before any write) a file that is missing,
/// unreadable, not the shape the surgery has fixtures for, or that mixes
/// CRLF and LF line endings ([`read_pnpm_text`]).
async fn read_project(
    project_root: &Path,
    dialect: PnpmDialect,
) -> Result<PnpmProject, Box<VendorOutcome>> {
    let pkg_bytes = match read_regular_to_bytes(&project_root.join(PACKAGE_JSON)).await {
        Ok(bytes) => bytes,
        Err(e) => {
            return Err(Box::new(refused(
                "vendor_lockfile_missing",
                format!(
                    "cannot read {PACKAGE_JSON}: {e} — the pnpm wiring edits the \
                     package.json + pnpm-lock.yaml PAIR (a lock-only edit silently \
                     unpatches on the next plain `pnpm install`)"
                ),
            )));
        }
    };
    let pkg: Value = match parse_json_manifest(&pkg_bytes) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(_) | Err(_) => {
            return Err(Box::new(refused(
                "vendor_pkg_json_unsupported",
                format!("{PACKAGE_JSON} is not a JSON object; cannot add pnpm.overrides"),
            )));
        }
    };
    let view = crate::vendor::lock_inventory::ProjectView::Disk(project_root);
    if let Some(refusal) = git_branch_lock_refusal(&view).await {
        return Err(Box::new(refused(refusal.0, refusal.1)));
    }
    // pnpm 1 / 2 read only `shrinkwrap.yaml`, whose grammar the rekey has no
    // fixture for: there `pnpm-lock.yaml` is stray, and wiring it would
    // patch nothing pnpm installs (N11, the choice hosted and discovery make).
    // The pin matters only beside a shrinkwrap, so it is read only then.
    let shrinkwrap = view.exists_no_follow(PNPM_SHRINKWRAP_LEGACY).await;
    let pinned = match shrinkwrap {
        true => crate::utils::pnpm_workspace::pinned_pnpm_major_in(&view).await,
        false => None,
    };
    if governing_pnpm_lock(true, shrinkwrap, pinned) == Some(PNPM_SHRINKWRAP_LEGACY) {
        let why = "the project pins pnpm 1 / 2, which installs from shrinkwrap.yaml and ignores \
                   pnpm-lock.yaml; vendored mode does not write that grammar — upgrade pnpm \
                   and re-lock, or use `--mode hosted`";
        return Err(Box::new(refused(
            "vendor_lockfile_version_unsupported",
            why,
        )));
    }
    let (lock_text, lock_eol) = read_pnpm_text(project_root, PNPM_LOCK)
        .await
        .map_err(|e| read_refusal(PNPM_LOCK, e, "run `pnpm install` first"))?;
    let grammar = match dialect.check_lock(&lock_text) {
        Ok(grammar) => grammar,
        Err(detail) => {
            return Err(Box::new(refused(
                "vendor_lockfile_version_unsupported",
                detail,
            )));
        }
    };
    if dialect == PnpmDialect::Legacy {
        return Ok(PnpmProject {
            ledger: Arc::new(VendorState::new()),
            pkg_bytes,
            pkg,
            lock: ProjectLock::Legacy(super::pnpm_lock_legacy::read_lock(
                &lock_text,
                project_root,
                grammar,
            )?),
            lock_prefix: String::new(),
            lock_eol,
            ws_text: None,
            ws_eol: LineEndings::None,
        });
    }
    let (lock_prefix, project_text) = match split_modern_lock(&lock_text) {
        Ok(split) => split,
        Err(why) => {
            return Err(Box::new(refused(
                VENDOR_PNPM_LOCK_MULTI_DOCUMENT,
                format!(
                    "{why} — vendored mode wires only the project document of a lock in \
                     pnpm's two-document layout (its config-dependency / `packageManager` \
                     document, then the project lock) and will not guess which document \
                     to edit; use `--mode hosted`; nothing was written"
                ),
            )));
        }
    };
    // The split (and its section index) is the run's, while the bytes just
    // read are the ones it came from; see [`LOCK_MEMO`]. The memo maps the
    // whole lock's bytes to its project document's lines.
    let lock = if grammar == PnpmLockGrammar::V13 {
        ProjectLock::V13(Graph::parse(project_text).map_err(|why| {
            Box::new(refused(
                "vendor_lock_entry_unsupported",
                format!("{PNPM_LOCK} {why}"),
            ))
        })?)
    } else {
        ProjectLock::V9(LockLines::Shared(
            LOCK_MEMO.parse_infallible(lock_text.as_bytes(), || {
                LockDoc::new(split_lines(project_text))
            }),
        ))
    };
    let lock_prefix = lock_prefix.to_string();
    // `pnpm-workspace.yaml` is optional (single-package projects have none);
    // its `overrides:` is where pnpm >= 11 reads them. ONLY a missing file
    // counts as "no file": an existing one we cannot read (non-UTF-8
    // encoding, permissions, a FIFO) must refuse — treating it as absent
    // would route into the create path, which OVERWRITES the user's
    // workspace definition with the root-only scaffold.
    let (ws_text, ws_eol) = match read_pnpm_text(project_root, PNPM_WORKSPACE).await {
        Ok((text, eol)) => (Some(text), eol),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, LineEndings::None),
        Err(e) => {
            return Err(read_refusal(
                PNPM_WORKSPACE,
                e,
                "vendoring mirrors the override into it (pnpm >= 11 reads overrides from \
                 pnpm-workspace.yaml); fix the file and retry",
            ))
        }
    };
    // A workspace member with its own lock (`sharedWorkspaceLockfile:
    // false`) and no workspace file of its own: pnpm reads `overrides:`
    // only from the workspace root's file, so the create path below would
    // nest a `packages: ['.']` scaffold pnpm ignores, and every root
    // install then fails (frozen) or drops the override (#881). The
    // override cannot go in the root file either: socket-patch writes only
    // inside the project. Hosted mode pins such a member. A directory the
    // root's `packages:` globs do not list is standalone and takes the
    // create path (#1006).
    if ws_text.is_none() {
        if let Some(file) = governing_workspace_file(project_root) {
            return Err(Box::new(refused(
                VENDOR_PNPM_SETTINGS_ELSEWHERE,
                format!(
                    "{} is a project of the pnpm workspace whose settings live in {}: \
                     pnpm reads `overrides:` only from that file, so an override wired \
                     into this project would be ignored (pnpm >= 11 fails frozen \
                     installs, and a plain `pnpm install` reinstalls the unpatched \
                     package); vendored mode cannot wire a member with its own lockfile \
                     — use `--mode hosted`; nothing was written",
                    project_root.display(),
                    file.display()
                ),
            )));
        }
    } else {
        // A workspace-wide override must be mirrored even into member
        // locks that do not contain the target. This writer only commits
        // and reverts the root lock. Ignore stale locks beside a shared
        // one by using the same inventory as hosted mode.
        let reason = match member_locks(&view).await {
            MemberLocks::Shared => None,
            MemberLocks::PerMember(keys) => keys
                .first()
                .map(|key| format!("{PNPM_WORKSPACE} also governs the separate member lock {key}")),
            MemberLocks::Unresolved(why) => Some(why),
        };
        if let Some(why) = reason {
            return Err(Box::new(refused(
                "vendor_pnpm_member_locks",
                format!(
                    "{why}. A workspace override must appear in every member lock for frozen \
                     installs. Vendored mode edits only the root {PNPM_LOCK}. Use --mode hosted \
                     or enable the shared workspace lock and run pnpm install first"
                ),
            )));
        }
    }
    let ledger = if lock_text.contains(".socket/vendor/npm/")
        || ws_text
            .as_ref()
            .is_some_and(|ws| ws.contains(".socket/vendor/npm/"))
        || pkg.get("pnpm").is_some()
    {
        state::load_state_shared(project_root).await.map_err(|e| {
            Box::new(refused(
                "vendor_state_unreadable",
                format!("cannot read previous pnpm wiring: {e}"),
            ))
        })?
    } else {
        Arc::new(VendorState::new())
    };
    Ok(PnpmProject {
        ledger,
        pkg_bytes,
        pkg,
        lock,
        lock_prefix,
        lock_eol,
        ws_text,
        ws_eol,
    })
}

/// Read `file` under `root` as every vendored pnpm reader does (vendoring,
/// its pre-flight and the revert): its text with LF line endings, and the
/// endings it is written back with. A CRLF file (a Windows autocrlf
/// checkout) is edited like its LF twin and written back CRLF, as hosted
/// mode's byte splices keep it (divergences N15). A file that mixes endings
/// is a [`MixedLineEndings`] error ([`is_mixed_line_endings`]): no one
/// ending writes it back byte-faithfully, so vendoring refuses it and the
/// revert fails before any write.
async fn read_pnpm_text(root: &Path, file: &str) -> std::io::Result<(String, LineEndings)> {
    let text = read_regular_to_string(&root.join(file)).await?;
    match LineEndings::of(&text) {
        LineEndings::Mixed => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            MixedLineEndings(format!(
                "{file} mixes CRLF and LF line endings, which this rewriter cannot write back \
                 byte-faithfully — normalize the file to one line ending and retry"
            )),
        )),
        LineEndings::Crlf => Ok((
            crate::utils::line_endings::to_lf(&text).into_owned(),
            LineEndings::Crlf,
        )),
        eol => Ok((text, eol)),
    }
}

/// [`read_pnpm_text`]'s error for a file that mixes line endings, told
/// apart from an OS read error by its type, not its `io::ErrorKind`.
#[derive(Debug)]
struct MixedLineEndings(String);

impl std::fmt::Display for MixedLineEndings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MixedLineEndings {}

/// Whether `e` is [`read_pnpm_text`]'s mixed-line-ending refusal.
fn is_mixed_line_endings(e: &std::io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<MixedLineEndings>())
}

/// The vendoring refusal for a [`read_pnpm_text`] error other than a
/// missing file: `vendor_lockfile_crlf_unsupported` for mixed endings, else
/// `vendor_lockfile_missing` with `remedy`.
fn read_refusal(file: &str, e: std::io::Error, remedy: &str) -> Box<VendorOutcome> {
    Box::new(match is_mixed_line_endings(&e) {
        true => refused("vendor_lockfile_crlf_unsupported", e.to_string()),
        false => refused(
            "vendor_lockfile_missing",
            format!("cannot read {file}: {e} — {remedy}"),
        ),
    })
}

/// `(prefix, project document)` of a modern lock ([`split_project_document`]),
/// the project document's own head version-checked. `Err` names why the
/// lock's documents are not pnpm's layout.
fn split_modern_lock(text: &str) -> Result<(&str, &str), String> {
    let (prefix, project) =
        split_project_document(text).map_err(|why| format!("{PNPM_LOCK} {why}"))?;
    if !prefix.is_empty() {
        PnpmDialect::Modern.check_lock(project).map_err(|e| {
            format!("the project document of {PNPM_LOCK} fails its version check: {e}")
        })?;
    }
    Ok((prefix, project))
}

/// A hash of the compressed resource cannot authenticate its extracted
/// tar stream or vice versa. Recover with pnpm before changing either
/// the existing wiring or the ledger that records the registry hash.
fn check_recorded_target(record: &WiringRecord, tar: bool) -> Result<(), String> {
    let Some(original) = record.original.as_ref() else {
        return Ok(());
    };
    let was_tar = original["integrityTarget"] == "tar";
    if was_tar == tar {
        return Ok(());
    }
    let target = if was_tar { "tar" } else { "resource" };
    Err(format!(
        "lockfile.integrityTarget changed since vendoring. Set lockfile.integrityTarget to {target} \
         in {PNPM_WORKSPACE}, run pnpm install --no-frozen-lockfile, then run socket-patch vendor \
         --revert before changing the integrity target"
    ))
}

/// The per-package pre-flight against an already-read project: override
/// conflicts on all three surfaces, the packages entry present, every
/// reference to it rewritable. Save the selectors both surfaces edit.
/// The download plan runs this check before reading the package's source
/// or asking the service for an artifact.
fn preflight_package(
    project: &PnpmProject,
    coords: &NpmCoords,
    override_key: &str,
    previous: Option<&VendorEntry>,
) -> Result<PnpmOverrides, Box<VendorOutcome>> {
    let (name, version) = (coords.name.as_str(), coords.version.as_str());
    // A user-authored exact-version pin equal to `version` is TAKEN OVER
    // (the pin's key is rewritten to our spec on every surface and the
    // original value recorded for revert); anything else same-name refuses.
    // The pin may live in package.json or, for modern locks, in
    // pnpm-workspace.yaml (the map pnpm 10.5+ reads; #854).
    let conflict = |detail| Box::new(refused("vendor_override_conflict", detail));
    let unsupported = |why: String| {
        Box::new(refused(
            "vendor_lock_entry_unsupported",
            format!("{PNPM_LOCK} {why}"),
        ))
    };
    let tar_integrity = match &project.lock {
        ProjectLock::V13(graph) => graph.tar_integrity(),
        ProjectLock::V9(lines) => {
            crate::formats::pnpm::yaml_tar_integrity(lines.iter().map(String::as_str))
                .map_err(unsupported)?
        }
        ProjectLock::Legacy(_) => false,
    };
    // Reapplying under a different integrity target would overwrite
    // the verification data needed to undo the original patch.
    if let Some(entry) = previous {
        for record in entry
            .wiring
            .iter()
            .filter(|r| r.file == PNPM_LOCK && r.kind == KIND_LOCK_PACKAGE)
        {
            check_recorded_target(record, tar_integrity).map_err(unsupported)?;
        }
    }
    let pkg_d = if tar_integrity || matches!(project.lock, ProjectLock::V13(_)) {
        OverrideDisposition::Insert
    } else {
        classify_pkg_override(&project.pkg, name, version, override_key).map_err(conflict)?
    };
    let parents = if tar_integrity {
        tar_overrides::parent_keys(&project.lock, name, version).map_err(unsupported)?
    } else {
        BTreeSet::new()
    };
    // Check both surfaces against the union. A stale vendor selector on
    // one side cannot authorize dropping a user's value on the other.
    let obsolete = match project.lock {
        ProjectLock::Legacy(_) => BTreeSet::new(),
        _ => tar_overrides::obsolete_keys(project, name, version, &parents),
    };
    let known: BTreeSet<_> = parents.union(&obsolete).cloned().collect();
    let ws_d = match &project.lock {
        ProjectLock::V9(_) | ProjectLock::V13(_) => classify_ws_override(
            project.ws_text.as_deref(),
            name,
            version,
            override_key,
            &known,
        )
        .map_err(conflict)?,
        ProjectLock::Legacy(_) => OverrideDisposition::Insert,
    };
    let (effective_key, source) = match (&pkg_d, &ws_d) {
        (OverrideDisposition::Insert, OverrideDisposition::Insert) => (override_key, None),
        (OverrideDisposition::Insert, ws) => (ws.effective_key(override_key), Some(PNPM_WORKSPACE)),
        (pkg, ws) => {
            let pkg_key = pkg.effective_key(override_key);
            let ws_key = ws.effective_key(override_key);
            if !matches!(ws, OverrideDisposition::Insert) && ws_key != pkg_key {
                return Err(conflict(format!(
                    "{PNPM_WORKSPACE} carries the override key `{ws_key}` for `{name}` while \
                     {PACKAGE_JSON} carries `{pkg_key}` — make the two agree before vendoring"
                )));
            }
            (pkg_key, Some(PACKAGE_JSON))
        }
    };
    let effective_key = effective_key.to_string();
    if !matches!(project.lock, ProjectLock::Legacy(_)) {
        check_workspace_override(
            project.ws_text.as_deref(),
            name,
            version,
            &effective_key,
            &known,
        )
        .map_err(conflict)?;
    }
    match &project.lock {
        ProjectLock::V13(graph) => {
            check_override_pairs(
                graph.overrides(),
                &known,
                name,
                version,
                &effective_key,
                source,
            )
            .map_err(conflict)?;
            v13::preflight(graph, name, version)?;
        }
        ProjectLock::V9(lines) => {
            lines.note_probe();
            check_lock_override(lines, name, version, &effective_key, source, &known)
                .map_err(conflict)?;
            if !lock_has_target_package(lines, name, version) {
                return Err(Box::new(refused(
                    "vendor_lock_entry_not_found",
                    format!(
                        "{PNPM_LOCK} has no packages entry for {name}@{version} — make sure the \
                 package is installed and locked (`pnpm install`) before vendoring"
                    ),
                )));
            }
            let new_key = format!("{name}@file:{}", coords.rel_tgz());
            if let Err(detail) =
                check_rewritable_refs_with(lines, name, version, lines.index(), Some(&new_key))
            {
                return Err(Box::new(refused("vendor_lock_entry_unsupported", detail)));
            }
            if let Err(detail) = check_overridable_specifiers(lines, name, version, lines.index()) {
                return Err(Box::new(refused("vendor_lock_entry_unsupported", detail)));
            }
            if let Err(detail) = check_hosted_dependents(lines, name, version, lines.index()) {
                return Err(Box::new(refused("vendor_lock_entry_unsupported", detail)));
            }
        }
        ProjectLock::Legacy(lock) => {
            check_lock_override(&lock.lines, name, version, &effective_key, source, &known)
                .map_err(conflict)?;
            super::pnpm_lock_legacy::preflight_package(lock, coords)?;
        }
    }
    Ok(PnpmOverrides {
        effective_key,
        tar_integrity,
        parents,
        obsolete,
    })
}

/// Which of `packages` [`vendor_pnpm`] would refuse before its first
/// service call, from one read of the project; see
/// [`super::npm_flavor::preflight_packages`].
pub(crate) async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    preflight_packages_dialect(project_root, packages, PnpmDialect::Modern).await
}

pub(super) async fn preflight_packages_dialect(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
    dialect: PnpmDialect,
) -> Vec<Result<(), &'static str>> {
    let project = read_project(project_root, dialect).await;
    let previous = project
        .as_ref()
        .ok()
        .map(|p| state::entry_lookup(&p.ledger.entries));
    gate_packages(
        project.as_ref().map_err(|o| refusal_code(o)),
        packages,
        |project, coords| {
            let override_key = format!("{}@{}", coords.name, coords.version);
            let entry = previous
                .as_ref()
                .and_then(|lookup| lookup(&coords.base_purl));
            preflight_package(project, coords, &override_key, entry)
                .map(drop)
                .map_err(|o| refusal_code(&o))
        },
    )
}

/// Is this pnpm-vendored entry still consumed by the lock's dependency
/// graph?
///
/// `Some(true)`: a `packages:`/`snapshots:` block resolves to the entry's
/// artifact (`<name>@file:.socket/vendor/npm/<uuid>/...`) — some importer
/// still depends on the package. `Some(false)`: the lock parses cleanly
/// and carries NO such block — the dependency was removed and re-locked
/// (the `overrides:` declaration alone does NOT count as usage: pnpm
/// keeps it mirrored from package.json even when nothing matches it).
/// `None`: cannot determine (missing/unreadable/unsupported lock) —
/// callers must keep the entry, fail-safe.
pub async fn pnpm_entry_in_use(entry: &VendorEntry, project_root: &Path) -> Option<bool> {
    PnpmDialect::Modern.entry_in_use(entry, project_root).await
}

impl PnpmDialect {
    /// Whether `entry`'s artifact is still consumed by a lock this dialect
    /// reads: `None` when the lock is missing, unreadable or another
    /// dialect's (callers keep the entry, fail-safe).
    pub(super) async fn entry_in_use(
        self,
        entry: &VendorEntry,
        project_root: &Path,
    ) -> Option<bool> {
        let text = read_regular_to_string(&project_root.join(PNPM_LOCK))
            .await
            .ok()?;
        self.check_lock(&text).ok()?;
        // Every `packages:`/`snapshots:` block key resolving into
        // `.socket/vendor/npm/<uuid>/` — the format model's one walk
        // ([`vendored_npm_uuids`], CRLF read like LF), collected once per
        // lock bytes: a revert pass probes once per ledger entry.
        let vendored = IN_USE_MEMO
            .parse(text.as_bytes(), || {
                crate::formats::pnpm::v13::checked_project(&text)?;
                Ok::<_, String>(vendored_npm_uuids(&text))
            })
            .ok()?;
        Some(vendored.contains(&entry.uuid))
    }
}

/// FAIL-CLOSED revert guard for a ledger entry with NO wiring records,
/// shared by both pnpm backends.
///
/// Such entries come out of `repair`'s no-ledger reconstruction (the
/// npm-family pre-vendor lock fragments are not offline-recoverable, so the
/// restored entry carries empty wiring). Revert has nothing to replay for
/// them — it cannot un-wire the lock — so removing the artifact while
/// `pnpm-lock.yaml` still resolves through it bricks every subsequent
/// install (ENOENT on the missing `file:` tarball). `in_use` is the calling
/// backend's own lock probe result ([`pnpm_entry_in_use`] / its legacy
/// twin): `Some(true)` refuses;
/// `Some(false)` (provably orphaned) returns `None` and the caller's
/// removal proceeds unchanged; undeterminable (`None`) refuses too UNLESS
/// the lock is absent altogether — a missing lock cannot reference the
/// artifact, matching the wired revert's own missing-lock tolerance.
pub(super) async fn guard_unwired_revert(
    project_root: &Path,
    in_use: Option<bool>,
    uuid_dir_rel: &str,
) -> Option<RevertOutcome> {
    let clause = match in_use {
        Some(false) => return None,
        Some(true) => format!("{PNPM_LOCK} still resolves through it"),
        None => match tokio::fs::try_exists(project_root.join(PNPM_LOCK)).await {
            Ok(false) => return None,
            // Fail-closed: a lock we cannot read or parse may still
            // resolve through the artifact.
            _ => format!(
                "{PNPM_LOCK} exists but could not be parsed to prove it no longer references it"
            ),
        },
    };
    let detail = format!(
        "refusing to remove {uuid_dir_rel}: the ledger entry records no pre-vendor wiring to \
         replay (it was likely reconstructed by `socket-patch repair`; pnpm's pre-vendor lock \
         fragments are not offline-recoverable) and {clause} — deleting the artifact would make \
         every subsequent install fail; run `socket-patch repair` to keep the vendored artifact \
         healthy, and revert by restoring the pre-vendor {PNPM_LOCK}/{PACKAGE_JSON} (or by \
         removing the override and re-locking) before re-running `vendor --revert`"
    );
    Some(RevertOutcome {
        success: false,
        warnings: vec![VendorWarning::new(
            "vendor_wiring_unknown_revert_blocked",
            detail.clone(),
        )],
        error: Some(detail),
        // Refusal, not a drift-skip: `kept_artifact` is never set on
        // failure (the entry and artifact survive because the whole
        // revert is blocked, not counted as a Skipped keep).
        kept_artifact: false,
    })
}

/// Undo one pnpm-vendored package: restore the recorded pair fragments and
/// remove the artifact dir. Reverse application order; per-record ownership
/// is re-checked against the live fragment (drift ⇒ warning, left alone).
pub async fn revert_pnpm(entry: &VendorEntry, project_root: &Path, dry_run: bool) -> RevertOutcome {
    revert_pnpm_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_pnpm`] with full [`RevertOpts`]: `keep_artifact` skips the
/// artifact deletion — and the refusals that exist only to protect it —
/// while the wiring restore runs unchanged.
pub async fn revert_pnpm_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    revert_pnpm_dialect(entry, project_root, opts, PnpmDialect::Modern).await
}

pub(super) async fn revert_pnpm_dialect(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
    dialect: PnpmDialect,
) -> RevertOutcome {
    let RevertOpts {
        dry_run,
        keep_artifact,
    } = opts;
    // SECURITY: `entry.uuid` comes from the committed, tamper-able
    // state.json and names the directory tree we are about to DELETE.
    // Validate through the same fail-closed grammar vendor used.
    let uuid_dir_rel = match guard_revert_uuid_dir(&entry.uuid) {
        Ok(d) => d,
        Err(outcome) => return outcome,
    };
    // Nothing to replay (a `repair`-reconstructed entry): the artifact may
    // only be removed when the lock provably no longer resolves through it —
    // otherwise refuse, fail-closed, instead of silently bricking installs.
    // Runs before the dry-run return so a preview never advertises a revert
    // the wet run refuses (same precedent as the uuid guard above). Skipped
    // under `keep_artifact`: the refusal exists only to protect the
    // deletion, which a preserve-state revert never performs.
    if !keep_artifact && entry.wiring.is_empty() {
        let in_use = match dialect {
            PnpmDialect::Modern => pnpm_entry_in_use(entry, project_root).await,
            PnpmDialect::Legacy => {
                super::pnpm_lock_legacy::pnpm_legacy_entry_in_use(entry, project_root).await
            }
        };
        if let Some(blocked) = guard_unwired_revert(project_root, in_use, &uuid_dir_rel).await {
            return blocked;
        }
    }
    // Read the lock and the workspace file the records touch up front, as
    // vendoring reads them ([`read_pnpm_text`]), and fail before any surface
    // is touched (the dry run too, so the preview never advertises a revert
    // the wet run refuses) when one mixes CRLF and LF, or when a v9 lock's
    // documents are not pnpm's layout: neither can be reverted without
    // guessing, and reverting package.json and the workspace file around a
    // lock left wired to the artifact would desync them.
    let touches = |kind: fn(&str) -> bool| {
        entry
            .wiring
            .iter()
            .any(|r| dialect.allows_revert_file(&r.file) && kind(&r.file))
    };
    let read = |file| read_pnpm_text(project_root, file);
    let lock_read = match touches(|f| f != PACKAGE_JSON) {
        true => Some(read(PNPM_LOCK).await),
        false => None,
    };
    let ws_read = match touches(|f| f == PNPM_WORKSPACE) {
        true => Some(read(PNPM_WORKSPACE).await),
        false => None,
    };
    for e in [&lock_read, &ws_read]
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_ref().err())
    {
        if is_mixed_line_endings(e) {
            return RevertOutcome::failed(format!("{e}; nothing was reverted"));
        }
    }
    let mut lock_prefix = String::new();
    let mut lock_lines: Option<Vec<String>> = None;
    let mut json_out = None;
    if let Some(Ok((text, _))) = &lock_read {
        // The wiring lives in the project document; an env document ahead
        // of it is written back verbatim.
        let (prefix, project) = match dialect {
            PnpmDialect::Modern => match split_modern_lock(text) {
                Ok(split) => split,
                Err(why) => {
                    return RevertOutcome::failed(format!(
                        "{why}, so the vendored wiring of {} cannot be located; nothing was \
                         reverted — restore the vendored {PNPM_LOCK} (or re-lock it with \
                         pnpm) and re-run the revert",
                        entry.base_purl
                    ))
                }
            },
            PnpmDialect::Legacy => ("", text.as_str()),
        };
        lock_prefix = prefix.to_string();
        if dialect == PnpmDialect::Modern && crate::formats::pnpm::v13::is_json(project) {
            let workspace = ws_read
                .as_ref()
                .and_then(|read| read.as_ref().ok())
                .map(|(text, _)| text.as_str());
            json_out = match v13::restore(project, entry, project_root, workspace).await {
                Ok(restored) => restored,
                Err(why) => {
                    return RevertOutcome::failed(format!(
                        "cannot restore {PNPM_LOCK}: {why}; nothing was reverted"
                    ))
                }
            };
        } else {
            if dialect == PnpmDialect::Modern {
                let tar = match crate::formats::pnpm::yaml_tar_integrity(project.lines()) {
                    Ok(tar) => tar,
                    Err(detail) => {
                        return RevertOutcome::failed(format!(
                            "cannot restore {PNPM_LOCK}: {detail}"
                        ))
                    }
                };
                for record in entry
                    .wiring
                    .iter()
                    .filter(|r| r.file == PNPM_LOCK && r.kind == KIND_LOCK_PACKAGE)
                {
                    // A native v13 record has no v9 snapshot or YAML blocks.
                    // Removing just the overrides would strand file: references.
                    if [record.original.as_ref(), record.new.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(v13::is_metadata)
                    {
                        return RevertOutcome::failed(
                            "cannot restore a pnpm v13 package in a v9 lockfile. Regenerate the vendored lock with lockfile.format set to v13 and retry the revert".to_string(),
                        );
                    }
                    if let Err(why) = check_recorded_target(record, tar) {
                        return RevertOutcome::failed(why);
                    }
                }
            }
            let lines = split_lines(project);
            if dialect == PnpmDialect::Legacy {
                // A converged or removed rekey has no block left to move.
                // Let the record-level revert handle it, even if unrelated
                // packages now contain fields the rekey cannot move.
                let moving: std::collections::HashSet<_> = entry
                    .wiring
                    .iter()
                    .filter(|r| {
                        r.file == PNPM_LOCK && r.kind == KIND_LOCK_PACKAGE && r.key.is_some()
                    })
                    .filter_map(|r| {
                        let original = r.original.as_ref().and_then(value_lines)?;
                        parse_key_line(original.first()?, 2)?;
                        let new = r.new.as_ref().and_then(value_lines)?;
                        let (key, _, _) = parse_key_line(new.first()?, 2)?;
                        key.starts_with("file:").then(|| key.to_owned())
                    })
                    .collect();
                if let Err(why) = super::pnpm_lock_legacy::check_revert_gaps(&lines, &moving) {
                    return RevertOutcome::failed(format!("{why}. Nothing was reverted"));
                }
            }
            lock_lines = Some(lines);
        }
    }
    // The dependency lines pnpm saved for this entry's tarball in each
    // importer's package.json, with the specifier to put back
    // ([`ImporterManifest`]). One with nothing to put back would be left
    // naming a deleted tarball, so it refuses, before the dry-run return
    // and before any write. Under `keep_artifact` nothing is deleted and
    // such a line stays as it is.
    let name = super::npm_common::parse_npm_purl(&entry.base_purl).map(|(name, _)| name);
    let mut importers = importers_of(
        lock_lines.as_deref(),
        dialect,
        name.as_deref().unwrap_or_default(),
    );
    // The importers the entry wired as well: the lock may be gone, and its
    // absence only warns.
    for rec in &entry.wiring {
        let wired = (rec.file == PNPM_LOCK && rec.kind == KIND_LOCK_IMPORTER_DEP)
            .then(|| rec.key.as_deref()?.rsplit_once('|'))
            .flatten();
        if let Some((importer, _)) = wired.filter(|(i, _)| !importers.iter().any(|have| have == i))
        {
            importers.push(importer.to_string());
        }
    }
    let saved = SavedLineRestores::plan(project_root, &importers, dialect, entry).await;
    if !keep_artifact && !saved.stranded.is_empty() {
        let detail = format!(
            "refusing to revert {uuid_dir_rel}: {}; deleting the artifact would make every \
             subsequent `pnpm install` fail; nothing was reverted — set that dependency \
             back to its registry range in {PACKAGE_JSON}, then re-run `vendor --revert`",
            saved.stranded.join("; ")
        );
        let mut outcome = RevertOutcome::failed(detail.clone());
        outcome
            .warnings
            .push(VendorWarning::new(revert::STILL_WIRED_CODE, detail));
        return outcome;
    }
    if dry_run {
        return RevertOutcome::ok();
    }
    let mut outcome = RevertOutcome::ok();

    // Partition by file through the allowlist (fail-closed skip+warning on
    // anything else — see REVERT_ALLOWLIST's security note).
    let mut touches_pkg = false;
    for rec in &entry.wiring {
        if !dialect.allows_revert_file(&rec.file) {
            outcome.warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "ignoring wiring record for non-allowlisted file `{}`",
                    rec.file
                ),
            ));
            continue;
        }
        touches_pkg |= rec.file == PACKAGE_JSON;
    }

    // A missing lock degrades to a warning and the artifact removal still
    // proceeds; an unreadable one fails.
    let lock_eol = match lock_read {
        Some(Ok((_, eol))) => eol,
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            outcome.warnings.push(VendorWarning::new(
                "vendor_lockfile_missing",
                format!("{PNPM_LOCK} is missing; lock fragments cannot be restored"),
            ));
            LineEndings::None
        }
        Some(Err(e)) => return RevertOutcome::failed(format!("cannot read {PNPM_LOCK}: {e}")),
        None => LineEndings::None,
    };
    // The parsed manifest and the bytes it was read from, which the
    // restore is spliced into.
    let mut pkg_state: Option<(Value, Vec<u8>)> = None;
    let (root_saved, member_saved): (Vec<_>, Vec<_>) = saved
        .restores
        .into_iter()
        .partition(|(manifest, _)| manifest.importer == ".");
    if touches_pkg || !root_saved.is_empty() {
        match read_regular_to_bytes(&project_root.join(PACKAGE_JSON)).await {
            Ok(bytes) => match parse_json_manifest(&bytes) {
                Ok(doc) if doc.is_object() => pkg_state = Some((doc, bytes)),
                // Fail-closed: editing a manifest we cannot parse risks
                // destroying it; the user must repair it first.
                _ => {
                    return RevertOutcome::failed(format!(
                        "{PACKAGE_JSON} is not a JSON object; fix it and re-run revert"
                    ))
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                outcome.warnings.push(VendorWarning::new(
                    "vendor_lockfile_missing",
                    format!("{PACKAGE_JSON} is missing; the pnpm override cannot be removed"),
                ));
            }
            Err(e) => return RevertOutcome::failed(format!("cannot read {PACKAGE_JSON}: {e}")),
        }
    }

    let mut lock_dirty = false;
    let mut pkg_dirty = false;
    // One record per dependent of the vendored package: their section's
    // blocks are read once and looked up by key, not walked again for
    // every record (a package most of the lock depends on has that many).
    let refs = dialect.dep_refs();
    let mut ref_blocks: Option<RefBlocks> = None;
    // A reference recorded with no original was already on an older
    // tarball of this package when the patch was updated: pnpm wrote it
    // for a dependent or importer added since vendoring, or the
    // dependent's own block was rekeyed since. The sweep below puts every
    // such reference back, so these records wait for it: only one still
    // on the tarball afterwards was left alone.
    let mut held_back: Vec<&WiringRecord> = Vec::new();
    for rec in entry.wiring.iter().rev() {
        match rec.file.as_str() {
            PNPM_LOCK => {
                if let Some(lines) = lock_lines.as_mut() {
                    let swept = rec.kind == refs.kind
                        || (dialect == PnpmDialect::Modern && rec.kind == KIND_LOCK_IMPORTER_DEP);
                    if swept && rec.original.is_none() && rec.key.is_some() {
                        held_back.push(rec);
                        continue;
                    }
                    if rec.kind == refs.kind {
                        let blocks =
                            ref_blocks.get_or_insert_with(|| RefBlocks::of(lines, refs.section));
                        refs.restore(
                            lines,
                            blocks,
                            rec,
                            &entry.uuid,
                            &mut lock_dirty,
                            &mut outcome.warnings,
                        );
                        continue;
                    }
                    // Any other record may splice blocks in or out; a ref
                    // restore only replaces a line in place.
                    ref_blocks = None;
                    let revert = match dialect {
                        PnpmDialect::Modern => revert_lock_record,
                        PnpmDialect::Legacy => super::pnpm_lock_legacy::revert_lock_record,
                    };
                    revert(
                        lines,
                        rec,
                        &entry.uuid,
                        &mut lock_dirty,
                        &mut outcome.warnings,
                    );
                }
            }
            PACKAGE_JSON => {
                if let Some((doc, _)) = pkg_state.as_mut() {
                    revert_pkg_record(doc, rec, &entry.uuid, &mut pkg_dirty, &mut outcome.warnings);
                }
            }
            _ => {} // warned above
        }
    }

    // References added since vendoring, which no record names, and then
    // the ones whose record holds no original.
    let mut stranded: Vec<String> = Vec::new();
    if let Some(lines) = lock_lines.as_mut() {
        let registry = super::npm_common::parse_npm_purl(&entry.base_purl);
        if let Some((name, version)) = &registry {
            lock_dirty |= restore_unrecorded_refs(
                dialect,
                lines,
                (name, version),
                &entry.uuid,
                project_root,
                &mut stranded,
            )
            .await;
        }
        let version = registry.as_ref().map(|(_, version)| version.as_str());
        // Read only when a record waited: most reverts hold none back.
        let blocks = (!held_back.is_empty()).then(|| RefBlocks::of(lines, refs.section));
        for (rec, blocks) in held_back.into_iter().zip(blocks.iter().cycle()) {
            if rec.kind == refs.kind {
                refs.swept(version).restore(
                    lines,
                    blocks,
                    rec,
                    &entry.uuid,
                    &mut lock_dirty,
                    &mut outcome.warnings,
                );
            } else if let Some(key) = rec.key.as_deref() {
                // An importer the sweep could not restore refuses the
                // revert below, as one with no record does: its record
                // must not turn that refusal into a partial restore.
                let refuses = !stranded.is_empty()
                    && !outcome.drift_skipped()
                    && !outcome.lock_entry_removed();
                if refuses {
                    continue;
                }
                revert_importer_dep(
                    lines,
                    rec,
                    key,
                    &entry.uuid,
                    version,
                    &mut lock_dirty,
                    &mut outcome.warnings,
                );
            }
        }
    }
    // A restore that left no record alone has put the registry entry back,
    // so a reference into the artifact that survives it names an entry the
    // lock no longer holds: pnpm rejects such a lock whether or not the
    // artifact is deleted. Refused before any surface is written. The
    // `overrides:` section is not a reference: pnpm keeps a declaration no
    // entry matches without resolving through it.
    if !outcome.drift_skipped() && !outcome.lock_entry_removed() {
        let uuid = entry.uuid.to_ascii_lowercase();
        let left = lock_lines.as_ref().and_then(|lines| {
            let declared = section_bounds(lines, "overrides").unwrap_or((0, 0));
            lines.iter().enumerate().find_map(|(i, line)| {
                let reference = !(declared.0..declared.1).contains(&i)
                    && line.to_ascii_lowercase().contains(&uuid);
                reference.then_some(line)
            })
        });
        if let Some(line) = left {
            let what = match stranded.is_empty() {
                true => format!("`{}`", line.trim()),
                false => stranded.join("; "),
            };
            let detail = format!(
                "refusing to revert {uuid_dir_rel}: {PNPM_LOCK} would still resolve through \
                 it once the recorded wiring is restored ({what}), and pnpm rejects a lock \
                 whose reference has no entry; nothing was reverted — restore the pre-vendor \
                 {PNPM_LOCK}, or remove that reference and re-lock with `pnpm install`, then \
                 re-run `vendor --revert`"
            );
            outcome.success = false;
            outcome.error = Some(detail.clone());
            outcome
                .warnings
                .push(VendorWarning::new(revert::STILL_WIRED_CODE, detail));
            return outcome;
        }
    }

    if let Some((doc, _)) = pkg_state.as_mut() {
        pkg_dirty |= prune_manifest_tables(doc, entry);
    }

    // The dependency lines pnpm saved go back to the specifier the lock
    // held before vendoring, the root's in the document the override left.
    if let Some((doc, _)) = pkg_state.as_mut() {
        for line in root_saved.iter().flat_map(|(_, lines)| lines) {
            set_dependency(doc, line.map, &line.dep, &line.specifier);
            pkg_dirty = true;
        }
    }

    // Every surface is computed before the first write: a manifest that
    // cannot be edited in place fails here, with nothing reverted yet.
    let pkg_out = match &pkg_state {
        Some((doc, bytes)) if pkg_dirty => match splice_manifest(PACKAGE_JSON, bytes, doc) {
            Ok(out) => Some(out),
            Err(why) => return RevertOutcome::failed(format!("{why}; nothing was reverted")),
        },
        _ => None,
    };
    let mut member_out: Vec<(String, Vec<u8>)> = Vec::new();
    for (mut manifest, lines) in member_saved {
        for line in &lines {
            manifest.set(line.map, &line.dep, &line.specifier);
        }
        let rel = manifest.rel();
        match splice_manifest(&rel, &manifest.bytes, &manifest.doc) {
            Ok(out) => member_out.push((rel, out)),
            Err(why) => return RevertOutcome::failed(format!("{why}; nothing was reverted")),
        }
    }

    // Reverse write order: lock first, package.json second.
    if let Some(project) = json_out.or_else(|| {
        lock_lines
            .filter(|_| lock_dirty)
            .map(|lines| lines.join("\n"))
    }) {
        if let Err(e) = atomic_write_bytes_preserving_mode(
            &project_root.join(PNPM_LOCK),
            lock_eol
                .restore(&format!("{lock_prefix}{project}"))
                .as_bytes(),
        )
        .await
        {
            return RevertOutcome::failed(format!("cannot write {PNPM_LOCK}: {e}"));
        }
    }
    if let Some(bytes) = pkg_out {
        if let Err(e) =
            atomic_write_bytes_preserving_mode(&project_root.join(PACKAGE_JSON), &bytes).await
        {
            return RevertOutcome::failed(format!("cannot write {PACKAGE_JSON}: {e}"));
        }
    }
    for (rel, bytes) in member_out {
        if let Err(e) = atomic_write_bytes_preserving_mode(&project_root.join(&rel), &bytes).await {
            return RevertOutcome::failed(format!("cannot write {rel}: {e}"));
        }
    }

    // pnpm-workspace.yaml override surface (pnpm >= 11): delete a file we
    // created, or splice our override back out of one we edited.
    let mut ws_overrides: Vec<_> = entry
        .wiring
        .iter()
        .filter(|r| {
            dialect == PnpmDialect::Modern && r.file == PNPM_WORKSPACE && r.kind == KIND_WS_OVERRIDE
        })
        .collect();
    // An in-place refresh may have added only parent records before the
    // earlier wiring was carried forward. The scaffold uses the main key.
    ws_overrides.sort_by_key(|r| r.key.as_deref().is_some_and(|k| k.contains('>')));
    let ws_approvals: Vec<&WiringRecord> = entry
        .wiring
        .iter()
        .filter(|r| {
            dialect == PnpmDialect::Modern
                && r.file == PNPM_WORKSPACE
                && build_approvals::is_ws_kind(&r.kind)
        })
        .collect();
    if let Some(read) = ws_read.filter(|_| !ws_overrides.is_empty() || !ws_approvals.is_empty()) {
        if let Err(e) = revert_workspace(
            project_root,
            read,
            &ws_overrides,
            &ws_approvals,
            entry,
            &mut outcome.warnings,
        )
        .await
        {
            return RevertOutcome::failed(e);
        }
    }

    // The artifact goes only once none of the three surfaces resolves
    // through it: a record left alone or vanished keeps it (and lets the
    // CLI keep the ledger entry) while one still names it, and a reference
    // the restore never reached refuses the deletion. See
    // [`KeepPolicy::NpmFamily`].
    let policy = KeepPolicy::NpmFamily {
        locks: &[PNPM_LOCK, PACKAGE_JSON, PNPM_WORKSPACE],
        wired: &[],
        uuid: &entry.uuid,
    };
    revert::finish(outcome, project_root, &uuid_dir_rel, opts, policy).await
}

/// Undo the pnpm-workspace.yaml override: delete a file we created (when it
/// still holds only the vendoring scaffold), or splice our override key back
/// out of a file we edited (restoring the taken-over value, and dropping an
/// `overrides:` section we created once it empties). Drift ⇒ warning, left
/// alone. Build approvals vendoring added (`approvals`) are taken out too.
/// `read` is the file as [`read_pnpm_text`] read it (LF, with the endings
/// it is written back in). `Err` is a genuine read or write failure.
async fn revert_workspace(
    project_root: &Path,
    read: std::io::Result<(String, LineEndings)>,
    overrides: &[&WiringRecord],
    approvals: &[&WiringRecord],
    entry: &VendorEntry,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(), String> {
    let (created_file, created_overrides, created_packages) = match &entry.pnpm {
        Some(meta) => (
            meta.created_workspace_file,
            meta.created_workspace_overrides,
            meta.created_workspace_packages,
        ),
        None => (false, false, false),
    };
    let entry_uuid = entry.uuid.as_str();
    let path = project_root.join(PNPM_WORKSPACE);
    let (text, eol) = match read {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // ALREADY CONVERGED: for an Added override (no recorded
            // original) the reverted state is "no override" — a missing
            // file trivially satisfies it (an earlier partial revert may
            // have deleted the scaffold we created). Not drift. Build
            // approvals we added are gone with the file.
            if overrides.iter().all(|r| r.original.is_none()) {
                return Ok(());
            }
            warnings.push(drifted(format!(
                "{PNPM_WORKSPACE} is missing; the pnpm >= 11 override cannot be removed"
            )));
            return Ok(());
        }
        Err(e) => return Err(format!("cannot read {PNPM_WORKSPACE}: {e}")),
    };

    let mut lines = split_lines(&text);
    let mut dirty = false;
    // A tar-integrity lock can need several parent-scoped declarations.
    // Undo them before comparing the original one-key scaffold.
    for rec in overrides.iter().skip(1).rev() {
        revert_ws_record(&mut lines, rec, entry_uuid, &mut dirty, warnings);
    }
    let rec = overrides.first().copied();
    if let Some(rec) = rec.filter(|_| created_file) {
        let scaffold = match (rec.key.as_deref(), rec.new.as_ref().and_then(Value::as_str)) {
            (Some(key), Some(spec)) => Some(ws_scaffold_text(key, spec)),
            _ => None,
        };
        if scaffold.is_some_and(|s| s == lines.join("\n")) {
            return crate::utils::fs::remove_file(&path)
                .await
                .map_err(|e| format!("cannot remove {PNPM_WORKSPACE}: {e}"));
        }
        // Drifted since vendoring: keep the user's file, remove only our key.
    }

    if let Some(rec) = rec {
        revert_ws_record(&mut lines, rec, entry_uuid, &mut dirty, warnings);
    }
    if dirty && created_overrides {
        remove_empty_ws_overrides_section(&mut lines);
        // The `packages` scaffold added to a file with no keys (#1096)
        // goes once it is the file's only key again.
        if created_packages && ws_overrides_section(&lines).is_none() {
            if let Some(original) =
                workspace::strip_keyless_splice(&lines.join("\n"), &workspace::PACKAGES_SCAFFOLD)
            {
                lines = split_lines(&original);
            }
        }
    }
    dirty |= build_approvals::revert_ws(&mut lines, approvals);
    if dirty {
        atomic_write_bytes_preserving_mode(&path, eol.restore(&lines.join("\n")).as_bytes())
            .await
            .map_err(|e| format!("cannot write {PNPM_WORKSPACE}: {e}"))?;
    }
    Ok(())
}

/// Remove our override key from the pnpm-workspace.yaml `overrides:` section
/// (or restore a taken-over value in place). Fail-closed on drift.
fn revert_ws_record(
    lines: &mut Vec<String>,
    rec: &WiringRecord,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some(key) = rec.key.as_deref() else {
        warnings.push(drifted(format!(
            "wiring record in {PNPM_WORKSPACE} has no key; left alone"
        )));
        return;
    };
    let Some((start, end, indent)) = ws_overrides_section(lines) else {
        // ALREADY CONVERGED: an Added override's reverted state is "no
        // override" — the section being gone satisfies it (an earlier
        // partial revert removed our key and pruned the section). Not drift.
        if rec.original.is_none() {
            return;
        }
        warnings.push(drifted(format!(
            "{PNPM_WORKSPACE} overrides section is gone; `{key}` not removed"
        )));
        return;
    };
    for i in (start + 1)..end {
        let Some((k, repr, rest)) = parse_key_line(&lines[i], indent) else {
            continue;
        };
        if k != key {
            continue;
        }
        // ALREADY CONVERGED: a takeover entry already restored to the
        // user's recorded pin. Not drift.
        if rec.original.as_ref().and_then(Value::as_str) == Some(rest) {
            return;
        }
        let ours = Some(rest) == rec.new.as_ref().and_then(Value::as_str)
            || parse_vendor_path(rest).is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid);
        if !ours {
            warnings.push(drifted(format!(
                "{PNPM_WORKSPACE} override `{key}` was changed since vendoring ({rest}); left alone"
            )));
            return;
        }
        match rec.original.as_ref().and_then(Value::as_str) {
            Some(orig) => {
                lines[i] = format!("{}{}: {orig}", " ".repeat(indent), yaml_key_like(key, repr));
            }
            None => {
                lines.remove(i);
            }
        }
        *dirty = true;
        return;
    }
    // ALREADY CONVERGED: an Added override's reverted state is "no
    // override" — an earlier partial revert already removed our key.
    if rec.original.is_none() {
        return;
    }
    warnings.push(drifted(format!(
        "{PNPM_WORKSPACE} override `{key}` no longer exists; nothing to remove"
    )));
}

/// Drop an `overrides:` section header we created once its last entry is
/// gone (the append added no blank separator, so removing the header alone
/// restores the file's original trailing bytes).
fn remove_empty_ws_overrides_section(lines: &mut Vec<String>) {
    let Some((start, end, indent)) = ws_overrides_section(lines) else {
        return;
    };
    let still_has_entry = lines[start + 1..end]
        .iter()
        .any(|l| parse_key_line(l, indent).is_some());
    if !still_has_entry {
        lines.remove(start);
    }
}

// ───────────────────────────── edit context ──────────────────────────────

pub(super) struct EditCtx<'a> {
    pub(super) name: &'a str,
    pub(super) version: &'a str,
    /// `.socket/vendor/npm/<uuid>/<leaf>` (forward slashes, root-relative).
    pub(super) rel_tgz: &'a str,
    /// `file:<rel_tgz>` — the exact override/lock value spelling (no `./`).
    pub(super) spec: &'a str,
    /// The SHA-512 SRI of the resource or uncompressed tar the lock expects.
    pub(super) integrity: &'a str,
    /// The override key BOTH surfaces edit (see
    /// [`OverrideDisposition::effective_key`]): our canonical
    /// `name@version` on a fresh insert, or the user's existing key on a
    /// takeover / re-run over a taken-over key.
    pub(super) override_key: &'a str,
}

impl EditCtx<'_> {
    /// Registry-shaped key (`name@version`).
    fn reg_key(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    /// Our rekeyed packages/snapshots key (`name@file:<rel-tgz>`).
    fn new_key(&self) -> String {
        format!("{}@{}", self.name, self.spec)
    }

    /// Does `value` point at OUR vendored tarball for THIS name@version
    /// (any uuid — a stale uuid is rewritten to the current one with
    /// `original: None`)? See [`vendor_value_is_for`] on why the leaf
    /// binding is load-bearing.
    fn is_ours(&self, value: &str) -> bool {
        vendor_value_is_for(value, self.name, self.version)
    }

    /// The per-importer `specifier:` spelling: re-relativized for nested
    /// importers, root-relative for `.` (spike P7).
    fn spec_for_importer(&self, importer: &str) -> String {
        if importer == "." {
            self.spec.to_string()
        } else {
            format!(
                "file:{}{}",
                "../".repeat(importer.split('/').count()),
                self.rel_tgz
            )
        }
    }
}

// ─────────────────────────── pre-flight checks ───────────────────────────

/// The package-name component of a pnpm override key
/// (`[@scope/]name[@range]`, possibly behind a `parent>child` selector
/// chain — the override targets the LAST segment).
pub(super) fn override_key_name(key: &str) -> &str {
    let last = key.rsplit('>').next().unwrap_or(key).trim();
    if let Some(rest) = last.strip_prefix('@') {
        match rest.find('@') {
            Some(i) => &last[..i + 1],
            None => last,
        }
    } else {
        match last.find('@') {
            Some(i) => &last[..i],
            None => last,
        }
    }
}

/// Does `value` point into `.socket/vendor/npm/` (ours — any uuid)?
pub(super) fn is_vendor_value(value: &str) -> bool {
    parse_vendor_path(value).is_some_and(|p| p.eco == "npm")
}

/// A vendor value belonging to THIS `name@version`'s tarball (any uuid).
/// The leaf binding matters: a project can vendor the same package at
/// several versions, and edits must never treat a SIBLING version's
/// override/entry as their own.
pub(super) fn vendor_value_is_for(value: &str, name: &str, version: &str) -> bool {
    parse_vendor_path(value)
        .is_some_and(|p| p.eco == "npm" && p.leaf == tgz_rel_leaf(name, version))
}

/// How the package.json `pnpm.overrides` table (or the pnpm-workspace.yaml
/// `overrides:` section) relates to the package being vendored. The
/// lock's `overrides:` section must mirror this map
/// key-for-key (pnpm hard-checks the two and fails
/// `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH` on any drift), so whichever key
/// this classification yields is the one BOTH surfaces edit.
pub(super) enum OverrideDisposition {
    /// No same-name key: insert our canonical `name@version` key.
    Insert,
    /// A same-name key already points into `.socket/vendor/npm/` — ours
    /// (any uuid; possibly a user key an earlier vendor took over).
    /// Rewrite that key's value in place; our own value is never
    /// recorded as an `original`.
    Ours { key: String },
    /// A user-authored exact-version pin equal to the version being
    /// vendored (`"tar-fs": "3.1.0"` or `"tar-fs@3.1.0": "3.1.0"`): take
    /// the key over — rewrite its VALUE to the `file:` spec (the user's
    /// pin already forces every `tar-fs` to this exact version, so
    /// redirecting the same key preserves their semantics). The edit
    /// sites re-read the pin from the live surface and record it as the
    /// wiring `original` so revert restores it exactly.
    Takeover { key: String },
}

impl OverrideDisposition {
    /// The override key both surfaces edit: the matched existing key, or
    /// our canonical `name@version` on a fresh insert.
    pub(super) fn effective_key<'a>(&'a self, our_key: &'a str) -> &'a str {
        match self {
            OverrideDisposition::Insert => our_key,
            OverrideDisposition::Ours { key } | OverrideDisposition::Takeover { key } => key,
        }
    }
}

/// Classify the package.json override state for `name` (see
/// [`OverrideDisposition`]). `Err` is a genuine conflict (fail-closed):
/// a range/different-version value, a `parent>child` selector chain
/// (scoped to one dependent — our whole-graph rewrite has different
/// semantics), a non-string value, or several same-name keys.
pub(super) fn classify_pkg_override(
    pkg: &Value,
    name: &str,
    version: &str,
    our_key: &str,
) -> Result<OverrideDisposition, String> {
    let Some(overrides) = pkg.get("pnpm").and_then(|p| p.get("overrides")) else {
        return Ok(OverrideDisposition::Insert);
    };
    let Some(map) = overrides.as_object() else {
        return Err("package.json pnpm.overrides is not an object".to_string());
    };
    classify_override_entries(
        map.iter().map(|(key, value)| {
            (
                key.as_str(),
                value.as_str().unwrap_or(""),
                value.to_string(),
            )
        }),
        name,
        version,
        our_key,
        PACKAGE_JSON,
    )
}

/// Classify the pnpm-workspace.yaml `overrides:` section for `name` with
/// the same rules as [`classify_pkg_override`] — on pnpm 10.5+ (always on
/// 11/12) it is the authoritative override map, so a user exact pin there
/// is taken over just like one in package.json (#854). Values compare as
/// YAML reads them ([`ws_override_value`]): a quoted pin (`'1.3.0'`) or one
/// with a trailing comment is the same pin as the plain `1.3.0`. A missing
/// file, a missing section and an inline/flow section classify as
/// `Insert`; [`check_workspace_override`] refuses the shapes the surgery
/// cannot edit.
fn classify_ws_override(
    ws_text: Option<&str>,
    name: &str,
    version: &str,
    our_key: &str,
    parents: &BTreeSet<String>,
) -> Result<OverrideDisposition, String> {
    let Some(text) = ws_text else {
        return Ok(OverrideDisposition::Insert);
    };
    let lines = split_lines(text);
    let Some((start, end, indent)) = ws_overrides_section(&lines) else {
        return Ok(OverrideDisposition::Insert);
    };
    classify_override_entries(
        lines[start + 1..end]
            .iter()
            .filter_map(|l| parse_key_line(l, indent))
            .filter(|(key, _, _)| !parents.contains(*key))
            .map(|(key, _repr, rest)| (key, ws_override_value(rest), rest.to_string())),
        name,
        version,
        our_key,
        PNPM_WORKSPACE,
    )
}

/// A pnpm-workspace.yaml override's value as YAML reads it: a trailing
/// ` #` comment and one layer of quotes dropped, so a hand-written
/// `left-pad: '1.3.0'  # CVE-…` pins the same `1.3.0` its lock mirror
/// records. Comparisons only — the raw text is what a takeover records as
/// the original, so revert restores the line byte-for-byte.
fn ws_override_value(rest: &str) -> &str {
    unquote_value(workspace::strip_comment(rest).trim())
}

/// The shared per-entry rules of [`classify_pkg_override`] and
/// [`classify_ws_override`] over `(key, value, value as shown)` entries of
/// the override map `source` carries.
fn classify_override_entries<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str, String)>,
    name: &str,
    version: &str,
    our_key: &str,
    source: &str,
) -> Result<OverrideDisposition, String> {
    let mut found: Option<OverrideDisposition> = None;
    for (key, value_str, shown) in entries {
        if override_key_name(key) != name {
            continue;
        }
        // A SIBLING version's vendored override coexists — not ours to
        // touch (and not a conflict): skip it entirely.
        if is_vendor_value(value_str) && !vendor_value_is_for(value_str, name, version) {
            continue;
        }
        if found.is_some() {
            return Err(format!(
                "{source} carries more than one pnpm override for `{name}`; vendoring \
                 cannot pick one — remove the extras first"
            ));
        }
        let classified = if key.contains('>') {
            None
        } else if is_vendor_value(value_str) {
            Some(OverrideDisposition::Ours {
                key: key.to_string(),
            })
        } else if value_str == version && (key == name || key == our_key) {
            Some(OverrideDisposition::Takeover {
                key: key.to_string(),
            })
        } else {
            None
        };
        match classified {
            Some(d) => found = Some(d),
            None => {
                return Err(format!(
                    "{source} already carries a pnpm override for `{key}` ({shown}); \
                     vendoring would fight it — remove the override (or vendor --revert) \
                     first (an exact-version pin equal to {version} is taken over \
                     automatically)"
                ))
            }
        }
    }
    Ok(found.unwrap_or(OverrideDisposition::Insert))
}

/// Lock-side mirror check against the effective key. Every same-name key
/// in the lock's `overrides:` section must BE `effective_key` (pnpm
/// requires the lock's override map to equal package.json's — a key-shape
/// drift means the pair is already desynced) with a value the edit can
/// own: ours, the exact pinned `version` (takeover), or already our spec.
/// A missing section/key is fine — the edit inserts it, restoring parity.
/// `source` names the file `effective_key` came from (`None`: no override
/// for `name` anywhere, so it is the key vendoring would add).
pub(super) fn check_lock_override(
    lines: &[String],
    name: &str,
    version: &str,
    effective_key: &str,
    source: Option<&str>,
    parents: &BTreeSet<String>,
) -> Result<(), String> {
    let Some((start, end)) = section_bounds(lines, "overrides") else {
        return Ok(());
    };
    check_override_pairs(
        lines[start + 1..end].iter().filter_map(|line| {
            let (key, _, value) = parse_key_line(line, 2)?;
            Some((key, ws_override_value(value)))
        }),
        parents,
        name,
        version,
        effective_key,
        source,
    )
}

fn check_override_pairs<'a>(
    pairs: impl Iterator<Item = (&'a str, &'a str)>,
    parents: &BTreeSet<String>,
    name: &str,
    version: &str,
    effective_key: &str,
    source: Option<&str>,
) -> Result<(), String> {
    for (key, rest) in pairs {
        if parents.contains(key) {
            if !vendor_value_is_for(unquote_value(rest), name, version) {
                return Err(format!(
                    "{PNPM_LOCK} already carries a conflicting override for {key}"
                ));
            }
            continue;
        }
        if override_key_name(key) != name {
            continue;
        }
        // A sibling version's vendored override coexists — skip it.
        if is_vendor_value(rest) && !vendor_value_is_for(rest, name, version) {
            continue;
        }
        if key != effective_key {
            let theirs = match source {
                Some(source) => format!("{source}'s `{effective_key}`"),
                None => format!(
                    "the `{effective_key}` vendoring would add (no override for `{name}` \
                         exists to take over)"
                ),
            };
            return Err(format!(
                "{PNPM_LOCK} carries an override key `{key}` for `{name}` that does not \
                     match {theirs} — the two override maps must agree (run `pnpm install` \
                     to re-sync them) before vendoring"
            ));
        }
        if !(is_vendor_value(rest) || rest == version) {
            return Err(format!(
                "{PNPM_LOCK} already carries an override for `{key}` ({rest}); vendoring \
                     would fight it — remove the override (or vendor --revert) first"
            ));
        }
    }
    Ok(())
}

/// Whether a packages/snapshots `key` is one the vendored edit targets for
/// `name@version` ([`match_key`]): `Some(false)` for the registry entry the
/// rekey repoints ([`Target::repoints`]: no peer suffix), `Some(true)` for a
/// rekey of this release already made (the in-sync / stale-uuid re-run),
/// `None` for every other key. The rekey probe binds to THIS version's leaf
/// and to this project's `.socket/vendor/`.
pub(super) fn target_key(key: &str, name: &str, version: &str) -> Option<bool> {
    // parse_key_line has already removed the YAML quoting. A second
    // pair of quotes is part of the key, not another quoting layer.
    if crate::formats::pnpm::grammar::unquote(key) != key {
        return None;
    }
    match match_key(key, name, version)? {
        KeyMatch::Registry { suffix } => Target::Vendored.repoints(suffix).then_some(false),
        KeyMatch::Rekeyed => Some(true),
    }
}

/// Pre-flight needs only one [`target_key`]. The edit still checks all
/// matches for conflicting registry and vendored keys.
pub(super) fn lock_has_target_package<L: EditLines>(lines: &L, name: &str, version: &str) -> bool {
    let target = |key: &str| target_key(key, name, version).is_some();
    if let Some(index) = lines.index() {
        return index
            .packages
            .candidates(name, version)
            .any(|block| target(&block.key));
    }
    let lines = lines.read();
    section_bounds(lines, "packages")
        .is_some_and(|bounds| block_headers(lines, bounds).any(|block| target(block.key)))
}

/// The same package blocks back both unindexed preflight checks.
fn package_blocks(lines: &[String]) -> impl Iterator<Item = YamlBlock<&str>> {
    section_bounds(lines, "packages")
        .into_iter()
        .flat_map(move |bounds| block_headers(lines, bounds))
}

fn indexed_package_block(index: &LockIndex, key: &str) -> Option<(usize, usize)> {
    // The candidate index groups keys with and without a leading slash.
    // A dependent lookup needs the exact key, just like the unindexed scan.
    let lookup = key.strip_prefix('/').unwrap_or(key);
    let block = index
        .packages
        .by_key
        .get(lookup)?
        .iter()
        .map(|&i| &index.packages.blocks[i])
        .find(|block| block.key == key)?;
    Some((block.header, block.end))
}

/// The writer recognizes quoted `resolution` keys as well as plain
/// ones. Present them to the revision check using the same spelling.
pub(super) fn registry_revision_pinned(key: &str, body: &[String]) -> bool {
    use crate::formats::pnpm::grammar::{pins_revision, Entry};
    if !body.iter().any(|line| line.contains("revision")) {
        return false;
    }
    let mut text = String::new();
    for line in body {
        match parse_key_line(line, 4) {
            Some(("resolution", _, value)) => {
                text.push_str("    resolution: ");
                text.push_str(value);
            }
            _ => text.push_str(line),
        }
        text.push('\n');
    }
    pins_revision(&Entry {
        key,
        body: &text,
        offset: 0,
    })
}

/// Pre-flight fail-closed guard against reference forms the surgery does
/// not rewrite. The five edits move the plain registry forms only — the
/// `name@version` packages/snapshots keys, bare-`version` importer fields
/// and snapshot dep refs. The same package instance can also be referenced
/// through a PEER-SUFFIXED dep path (`name@version(peer@…)`, emitted
/// whenever the package has peerDependencies) or an ALIASED value
/// (`npm:name@version` specs record `name@version` as the dep value).
/// Those spellings would survive the rekey verbatim and dangle — pnpm then
/// hard-rejects the lock (a snapshot/importer referencing a dep path whose
/// packages entry no longer exists) — so refuse before anything is staged
/// or written. The spike has no pnpm-blessed fixtures for either shape;
/// guessing their rewritten spelling risks worse corruption than refusing.
///
/// CATALOG-consumed deps (pnpm >= 9.5: importer `specifier: catalog:…` plus
/// a top-level `catalogs:` snapshot section) also refuse: the real range
/// lives in pnpm-workspace.yaml — a file outside the package.json + lock
/// PAIR this surgery owns — and package.json keeps its `catalog:`
/// specifier, so rewriting the importer entry to `file:` desyncs the lock
/// from the manifest and `pnpm install --frozen-lockfile` rejects it with
/// ERR_PNPM_OUTDATED_LOCKFILE (verified against real pnpm).
///
/// The run itself calls [`check_rewritable_refs_with`] (indexed); this
/// scan-only spelling is the unit tests' entry point and oracle.
#[cfg(test)]
fn check_rewritable_refs(lines: &[String], name: &str, version: &str) -> Result<(), String> {
    check_rewritable_refs_with(lines, name, version, None, None)
}

fn check_package_boundary(
    lines: &[String],
    end: usize,
    reg_key: &str,
    ours: bool,
) -> Result<(), String> {
    // The block reader stops at a blank line. Rebuilding only the
    // first paragraph could leave the rest attached to the version.
    for line in &lines[end..] {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("    ") {
            let remedy = if ours {
                ". Revert the vendored patch before normalizing the entry"
            } else {
                ""
            };
            return Err(format!(
                "The entry for {reg_key} in {PNPM_LOCK} may contain a multiline field after a blank line{remedy}"
            ));
        }
        if !line.trim_start().starts_with('#') {
            break;
        }
    }
    Ok(())
}

/// [`check_rewritable_refs`], answering the `snapshots:` and `importers:`
/// scans from `index` when given — the section index of exactly these
/// lines. The refusal reported is the scan's: each index map yields the
/// FIRST position its condition holds at, the earliest of those is
/// re-checked with the scan's own predicates in the scan's order, and
/// `catalogs:` (rare, small) is always scanned.
fn check_rewritable_refs_with(
    lines: &[String],
    name: &str,
    version: &str,
    index: Option<&LockIndex>,
    new_key: Option<&str>,
) -> Result<(), String> {
    let reg_key = format!("{name}@{version}");
    // Check every registry spelling the edit recognizes. If two coexist,
    // even a pin after the first match would make the next run refuse.
    use crate::formats::pnpm::grammar::REVISION_PIN;
    let check = |key: &str, header: usize, end: usize| {
        let Some(ours) = target_key(key, name, version) else {
            return Ok(());
        };
        if !ours && registry_revision_pinned(&reg_key, &lines[header + 1..end]) {
            return Err(format!(
                "The entry for {reg_key} in {PNPM_LOCK} {REVISION_PIN}"
            ));
        }
        // A changed artifact always requires a rewrite, even when the
        // older key is ours. Only the edit can check the integrity of
        // a resolution that already uses this exact key.
        if !ours || new_key.is_some_and(|new| new != key) {
            check_package_boundary(lines, end, &reg_key, ours)?;
        }
        Ok(())
    };
    match index {
        Some(index) => index
            .packages
            .candidates(name, version)
            .try_for_each(|block| check(&block.key, block.header, block.end))?,
        None => {
            package_blocks(lines).try_for_each(|block| check(block.key, block.header, block.end))?
        }
    }
    let key_peer_prefix = format!("{reg_key}(");
    let val_peer_prefix = format!("{version}(");
    let refuse = |what: &str, spelling: &str| {
        Err(format!(
            "{PNPM_LOCK} references {reg_key} through {what} (`{spelling}`) that the \
             pair surgery cannot rewrite — vendoring would leave a dangling reference \
             pnpm rejects; this lock shape is not supported yet"
        ))
    };
    let refuse_catalog = |where_: &str, spelling: &str| {
        Err(format!(
            "{PNPM_LOCK} resolves {reg_key} through a pnpm catalog ({where_}: \
             `{spelling}`) that the pair surgery cannot rewrite — the catalog range \
             lives in pnpm-workspace.yaml and package.json keeps its `catalog:` \
             specifier, so a rewritten lock fails `pnpm install --frozen-lockfile`; \
             this lock shape is not supported yet"
        ))
    };
    if let Some(bounds) = section_bounds(lines, "catalogs") {
        for catalog in block_headers(lines, bounds) {
            let mut k = catalog.header + 1;
            while k < catalog.end {
                let Some((dep, _repr, rest)) = parse_key_line(&lines[k], 4) else {
                    k += 1;
                    continue;
                };
                if dep != name || !rest.is_empty() {
                    k += 1;
                    continue;
                }
                let mut f = k + 1;
                while f < catalog.end {
                    let Some((field, _repr, fval)) = parse_key_line(&lines[f], 6) else {
                        break;
                    };
                    if field == "version" && (fval == version || fval.starts_with(&val_peer_prefix))
                    {
                        return refuse_catalog(
                            "catalogs: entry",
                            &format!("{}/{name}", catalog.key),
                        );
                    }
                    f += 1;
                }
                k = f;
            }
        }
    }
    // The positions the checks below read: from the index, the earliest
    // position each refusal can hold at; by the scan, every one, read
    // lazily so the scan stops at the first refusal.
    type Refs<'a, T> = Box<dyn Iterator<Item = T> + 'a>;
    let (snapshot_refs, importer_refs): (Refs<SnapshotCandidate>, Refs<ImporterRef>) = match index {
        Some(index) => (
            Box::new(
                index
                    .snapshot_ref_candidates(&reg_key, name, version)
                    .into_iter(),
            ),
            Box::new(
                index
                    .importer_ref_candidates(&reg_key, name, version)
                    .into_iter()
                    .map(ImporterDep::as_ref),
            ),
        ),
        None => (
            Box::new(snapshot_positions(lines)),
            Box::new(importer_refs(lines)),
        ),
    };
    for candidate in snapshot_refs {
        match candidate {
            SnapshotCandidate::Key(header) => {
                let key = parse_key_line(&lines[header], 2).map_or("", |(key, ..)| key);
                if key.starts_with(&key_peer_prefix) {
                    return refuse("a peer-suffixed snapshot key", key);
                }
            }
            SnapshotCandidate::Body(line) => {
                let Some((dep, _repr, rest)) = parse_key_line(&lines[line], 6) else {
                    continue;
                };
                let rest = unquote_value(rest);
                if rest == reg_key || rest.starts_with(&key_peer_prefix) {
                    return refuse("an aliased snapshot reference", rest);
                }
                if dep == name && rest.starts_with(&val_peer_prefix) {
                    return refuse("a peer-suffixed snapshot reference", rest);
                }
            }
        }
    }
    for entry in importer_refs {
        let Some(v) = entry.ver.map(unquote_value) else {
            continue;
        };
        if v == reg_key || v.starts_with(&key_peer_prefix) {
            return refuse("an aliased importer version", v);
        }
        if entry.dep == name && v.starts_with(&val_peer_prefix) {
            return refuse("a peer-suffixed importer version", v);
        }
        // pnpm spells the default catalog `'catalog:'` (quoted) and named
        // ones `catalog:<name>` (bare).
        if let Some(s) = entry.spec.filter(|_| entry.dep == name && v == version) {
            if unquote_value(s).starts_with("catalog:") {
                return refuse_catalog(&format!("importer `{}` specifier", entry.importer), s);
            }
        }
    }
    Ok(())
}

/// Pre-flight guard for a project that declares `name@version` by a
/// specifier pnpm would not override (#2526).
///
/// Vendoring writes an override keyed `name@version` and moves every
/// importer entry that locks the release to the `file:` tarball, as pnpm
/// does when it applies the override. pnpm applies one only to a
/// dependency whose specifier is a semver range that admits the version
/// ([`override_applies`]). A dist-tag, a tarball URL or an `npm:` alias is
/// no range, so pnpm leaves that dependency alone: the rewritten lock then
/// names a specifier package.json does not, `pnpm install
/// --frozen-lockfile` rejects it (ERR_PNPM_OUTDATED_LOCKFILE) and a plain
/// install puts the registry copy back. Verified against pnpm 9.15.9 and
/// 10.28.0; the 13.0 planner refuses the same entry
/// (`formats::pnpm::v13`).
///
/// The specifier read is the lock's, which is the one pnpm compares: under
/// a pin of the project's own (`"left-pad": "1.3.0"`, taken over by
/// vendoring) pnpm records the pin's value there, whatever package.json
/// declares. A specifier this reader cannot judge (`None`: a prerelease
/// range) is wired as before.
///
/// Not asked of a Rush lock: there the dependent's own package.json
/// specifier moves to the `file:` path, so nothing is left to override.
fn check_overridable_specifiers(
    lines: &[String],
    name: &str,
    version: &str,
    index: Option<&LockIndex>,
) -> Result<(), String> {
    let check = |entry: ImporterRef<'_>| {
        let (Some(spec), Some(ver)) = (entry.spec, entry.ver) else {
            return Ok(());
        };
        if entry.dep != name || unquote_value(ver) != version {
            return Ok(());
        }
        let spec = unquote_value(spec);
        if override_applies(spec, version) == Some(false) {
            let importer = format!("importer `{}`", entry.importer);
            return Err(specifier_not_overridden(name, version, &importer, spec));
        }
        Ok(())
    };
    match index {
        Some(index) => index
            .importer_deps
            .iter()
            .map(ImporterDep::as_ref)
            .try_for_each(check),
        None => importer_refs(lines).try_for_each(check),
    }
}

/// The refusal of a dependency pnpm would not apply a `name@version`
/// override to; `declared_by` is the importer (or the project, for a lock
/// without importers) whose package.json declares it.
pub(super) fn specifier_not_overridden(
    name: &str,
    version: &str,
    declared_by: &str,
    spec: &str,
) -> String {
    format!(
        "{PNPM_LOCK} locks {name}@{version} for {declared_by} through the specifier `{spec}`, \
         which pnpm would not override: it applies a `{name}@{version}` override only to a \
         semver range that admits {version}, so the vendored lock would fail `pnpm install \
         --frozen-lockfile` and a plain install would bring the registry copy back. Declare \
         {name} by a version or a range there and run `pnpm install`, or patch it in hosted \
         mode (`--mode hosted`), which writes no override"
    )
}

/// Pre-flight guard for the dependents of `name@version` that a hosted
/// patch pins (#2263).
///
/// Vendoring rewrites every dependent's `name: version` snapshot ref to the
/// `file:` tarball. pnpm 12.23 refuses a lock in which a package that is
/// not local depends on a local file, unless it can tie the workspace
/// override to that package (`ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED`). It does
/// so for a package resolved from the default registry by its integrity
/// alone. It does not for one a hosted patch pins (the tarball of its pin,
/// or of the named registry of its route): every install of the vendored
/// project would then fail, frozen or not. Verified against pnpm 12.23.0;
/// the hosted planner refuses the same pair from its side
/// (`formats::pnpm::hosted::plan_hosted`).
///
/// Only a hosted pin is in the way: a tarball in a Socket patch server's
/// path shape ([`crate::origin::hosted_shape_uuid`], on any origin, since
/// the gate is not handed the run's origins). A dependent that is local
/// itself (a `file:` key, a vendored package among them) is exempt, as
/// pnpm exempts it, and one whose resolution names any other tarball is
/// left as it was before this gate.
///
/// A hosted → vendored takeover reads this gate on the still-hosted lock
/// ([`super::pnpm_takeover_lock_text_refusals`]), so the dependency of a
/// package the same run takes over waits for the next run; the eject
/// restores every pin first.
pub(super) fn check_hosted_dependents(
    lines: &[String],
    name: &str,
    version: &str,
    index: Option<&LockIndex>,
) -> Result<(), String> {
    use crate::formats::pnpm::{classify_pnpm_key, strip_pnpm_peer_suffix, PnpmKey};

    // The snapshot blocks whose body holds a `name: version` ref.
    let is_ref = |line: &String| {
        parse_key_line(line, 6)
            .is_some_and(|(dep, _, rest)| dep == name && unquote_value(rest) == version)
    };
    let dependents: Vec<String> = match index {
        Some(index) => index
            .snapshot_dep_lines
            .get(name)
            .into_iter()
            .flatten()
            .filter(|&&(line, _)| is_ref(&lines[line]))
            .map(|&(_, block)| index.snapshots.blocks[block].key.clone())
            .collect(),
        None => section_blocks(lines, section_bounds(lines, "snapshots"))
            .filter(|block| lines[block.header + 1..block.end].iter().any(is_ref))
            .map(|block| block.key)
            .collect(),
    };
    // On the first probe the lock has no index. Read packages once for
    // all the requested keys, keeping the first block for each, just as
    // an individual lookup would. Check them in snapshot order below
    // so the same dependent still supplies the first refusal.
    let mut scanned = HashMap::new();
    if index.is_none() {
        for dependent in &dependents {
            let key = strip_pnpm_peer_suffix(dependent);
            if matches!(classify_pnpm_key(key), PnpmKey::Registry { .. }) {
                scanned.insert(key, None);
            }
        }
        let mut missing = scanned.len();
        if missing == 0 {
            return Ok(());
        }
        for block in package_blocks(lines) {
            if let Some(slot @ None) = scanned.get_mut(block.key) {
                *slot = Some((block.header, block.end));
                missing -= 1;
                if missing == 0 {
                    break;
                }
            }
        }
    }
    // The `packages:` block of a key: `(header, end)`.
    let package_block = |key: &str| match index {
        Some(index) => indexed_package_block(index, key),
        None => scanned.get(key).copied().flatten(),
    };
    for dependent in &dependents {
        let key = strip_pnpm_peer_suffix(dependent);
        let PnpmKey::Registry {
            name: by,
            version: by_version,
        } = classify_pnpm_key(key)
        else {
            continue;
        };
        let Some((header, end)) = package_block(key) else {
            continue;
        };
        let hosted = crate::formats::pnpm::fragment_resolution(&lines[header..end])
            .and_then(|(_, tarball)| tarball)
            .is_some_and(|tarball| crate::origin::hosted_shape_uuid(&tarball).is_some());
        if hosted {
            return Err(format!(
                "{PNPM_LOCK} installs {by}@{by_version} from a hosted patch (`{key}`) and it \
                 depends on {name}@{version}. pnpm 12.23 and newer refuse a lock in which \
                 such a package depends on a local file \
                 (ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED), so vendoring {name}@{version} would \
                 break every install. Patch {name}@{version} in hosted mode as well, or \
                 vendor {by}@{by_version} first and run this again (`socket-patch vendor` \
                 moves every hosted patch in one run)"
            ));
        }
    }
    Ok(())
}

/// The blocks of a top-level section, in lock order.
fn section_blocks(
    lines: &[String],
    bounds: Option<(usize, usize)>,
) -> impl Iterator<Item = YamlBlock> + '_ {
    bounds.into_iter().flat_map(move |(start, end)| {
        std::iter::successors(next_block(lines, start + 1, end), move |b| {
            next_block(lines, b.end, end)
        })
    })
}

/// Every snapshot block header and body line, in lock order: the scan's
/// [`SnapshotCandidate`]s.
fn snapshot_positions(lines: &[String]) -> impl Iterator<Item = SnapshotCandidate> + '_ {
    section_blocks(lines, section_bounds(lines, "snapshots")).flat_map(|b| {
        std::iter::once(SnapshotCandidate::Key(b.header))
            .chain((b.header + 1..b.end).map(SnapshotCandidate::Body))
    })
}

/// One importer dep entry as the ref gate reads it ([`ImporterDep`],
/// borrowed).
struct ImporterRef<'a> {
    importer: &'a str,
    dep: &'a str,
    spec: Option<&'a str>,
    ver: Option<&'a str>,
}

/// Every importer's [`DepEntry`]s, in lock order, read lazily.
fn importer_refs(lines: &[String]) -> impl Iterator<Item = ImporterRef<'_>> {
    section_blocks(lines, section_bounds(lines, "importers")).flat_map(move |importer| {
        let key = parse_key_line(&lines[importer.header], 2).map_or("", |(key, ..)| key);
        dep_entries(lines, importer.header + 1, importer.end, 6).map(move |e| ImporterRef {
            importer: key,
            dep: e.dep,
            spec: e.spec.map(|(_, s)| s),
            ver: e.ver.map(|(_, v)| v),
        })
    })
}

// ───────────────────────── package.json override ─────────────────────────

/// A v9 patch may have put an override and a build key in package.json.
/// When the lock has migrated and a replacement UUID retires that tarball,
/// the new entry will no longer own either record. Unwind only the previous
/// entry's exact file references in the same commit as the lock edit.
fn retire_manifest_copy(
    cx: &WireCx<'_>,
    prev: &VendorEntry,
    pkg: &mut Value,
    warnings: &mut Vec<VendorWarning>,
) -> bool {
    if pkg.get("pnpm").is_none() || prev.uuid == cx.record.uuid || prev.pnpm.is_none() {
        return false;
    }
    let (name, version) = (&cx.coords.name, &cx.coords.version);
    let spec = format!("file:{}", prev.artifact.path);
    if !parse_vendor_path(&spec).is_some_and(|p| {
        p.eco == "npm" && p.uuid == prev.uuid && p.leaf == tgz_rel_leaf(name, version)
    }) {
        return false;
    }
    let release = format!("{name}@{version}");
    let build = format!("{name}@{spec}");
    let mut dirty = false;
    for rec in prev.wiring.iter().filter(|rec| rec.file == PACKAGE_JSON) {
        let Some(key) = rec.key.as_deref() else {
            continue;
        };
        let owned = if rec.kind == KIND_PKG_OVERRIDE {
            (key == name || key == release)
                && rec.new.as_ref().and_then(Value::as_str) == Some(&spec)
                && pkg["pnpm"]["overrides"][key].as_str() == Some(&spec)
                && rec
                    .original
                    .as_ref()
                    .is_none_or(|v| v.as_str() == Some(version))
        } else {
            build_approvals::is_pkg_kind(&rec.kind) && key == build
        };
        if owned {
            revert_pkg_record(pkg, rec, &prev.uuid, &mut dirty, warnings);
        }
    }
    if dirty {
        prune_manifest_tables(pkg, prev);
    }
    dirty
}

/// Drop a table only when we created it and no user keys remain.
fn prune_manifest_tables(doc: &mut Value, entry: &VendorEntry) -> bool {
    let mut dirty = false;
    let (created_overrides, created_pnpm) = match &entry.pnpm {
        Some(meta) => (meta.created_overrides_table, meta.created_pnpm_table),
        None => (false, false),
    };
    if let Some(obj) = doc.as_object_mut() {
        if let Some(pnpm_tbl) = obj.get_mut("pnpm").and_then(Value::as_object_mut) {
            if created_overrides
                && pnpm_tbl
                    .get("overrides")
                    .and_then(Value::as_object)
                    .is_some_and(serde_json::Map::is_empty)
            {
                pnpm_tbl.shift_remove("overrides");
                dirty = true;
            }
        }
        if created_pnpm
            && obj
                .get("pnpm")
                .and_then(Value::as_object)
                .is_some_and(serde_json::Map::is_empty)
        {
            obj.shift_remove("pnpm");
            dirty = true;
        }
    }
    dirty
}

/// Add/refresh `pnpm.overrides[<name>@<version>] = file:<rel-tgz>` on the
/// parsed (preserve_order) document. Returns
/// `(changed, created_pnpm_table, created_overrides_table)`.
pub(super) fn apply_pkg_override(
    pkg: &mut Value,
    our_key: &str,
    spec: &str,
    wiring: &mut Vec<WiringRecord>,
) -> Result<(bool, bool, bool), String> {
    let obj = pkg
        .as_object_mut()
        .ok_or("package.json root is not an object")?;
    let created_pnpm_table = !obj.contains_key("pnpm");
    let pnpm_tbl = obj
        .entry("pnpm")
        .or_insert_with(|| Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or("package.json `pnpm` is not an object")?;
    let created_overrides_table = !pnpm_tbl.contains_key("overrides");
    let overrides = pnpm_tbl
        .entry("overrides")
        .or_insert_with(|| Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or("package.json `pnpm.overrides` is not an object")?;

    let existing = overrides.get(our_key).and_then(Value::as_str);
    if existing == Some(spec) {
        return Ok((false, false, false)); // in sync, no record
    }
    // The classify pre-flight guarantees an existing value here is either
    // OURS (a stale uuid — never recorded as an "original") or the user's
    // exact-version pin being TAKEN OVER (recorded so revert restores it).
    let was_present = existing.is_some();
    let original = existing
        .filter(|v| !is_vendor_value(v))
        .map(|v| Value::String(v.to_string()));
    overrides.insert(our_key.to_string(), Value::String(spec.to_string()));
    wiring.push(WiringRecord {
        file: PACKAGE_JSON.to_string(),
        kind: KIND_PKG_OVERRIDE.to_string(),
        action: if was_present {
            WiringAction::Rewritten
        } else {
            WiringAction::Added
        },
        key: Some(our_key.to_string()),
        original,
        new: Some(Value::String(spec.to_string())),
    });
    Ok((true, created_pnpm_table, created_overrides_table))
}

/// Does the pnpm that wrote this lock read `overrides:` from
/// pnpm-workspace.yaml (pnpm 10.5+) rather than package.json? True when
/// package.json has no `pnpm.overrides` of its own and the lock's
/// `overrides:` records a key of the workspace file's `overrides:`
/// section. pnpm 9 and 10.0–10.4 ignore the workspace block, so their
/// locks never record it; and with no workspace override both surfaces
/// agree anyway, so the package.json copy stays harmless there. A
/// vendored value counts too: after a workspace-only takeover (#854) or
/// an earlier skipped copy, the lock recording it still shows the
/// workspace file governs, and a copy now would shadow it.
pub(crate) fn workspace_overrides_govern(
    pkg: &Value,
    ws_text: Option<&str>,
    lock: &[String],
) -> bool {
    if pkg.get("pnpm").and_then(|p| p.get("overrides")).is_some() {
        return false;
    }
    let Some(text) = ws_text else {
        return false;
    };
    let ws_lines = split_lines(text);
    let Some((ws_start, ws_end, indent)) = ws_overrides_section(&ws_lines) else {
        return false;
    };
    let Some((lock_start, lock_end)) = section_bounds(lock, "overrides") else {
        return false;
    };
    let lock_keys: Vec<&str> = lock[lock_start + 1..lock_end]
        .iter()
        .filter_map(|l| parse_key_line(l, 2).map(|(key, _, _)| key))
        .collect();
    ws_lines[ws_start + 1..ws_end]
        .iter()
        .filter_map(|l| parse_key_line(l, indent))
        .any(|(key, _, _)| lock_keys.contains(&key))
}

// ─────────────────────── pnpm-workspace.yaml override ─────────────────────
// pnpm >= 11 reads `overrides:` only from pnpm-workspace.yaml, so the same
// `<name>@<version>` → `file:` mapping is mirrored here. Edits are line
// splices (never a YAML library) so untouched lines stay byte-identical and
// revert restores the file byte-for-byte (or deletes a file we created).

/// Whether every pnpm pin of a project (package.json, the installed
/// `node_modules/.modules.yaml`) is a release that refuses `pnpm add` in a
/// root-only workspace, so no pnpm-workspace.yaml is created for it. The
/// install record is advisory: unreadable counts as absent.
async fn pinned_pre_10_5(project_root: &Path, pkg_bytes: &[u8]) -> bool {
    let modules = read_regular_to_string(&project_root.join("node_modules/.modules.yaml"))
        .await
        .ok();
    crate::formats::pnpm::root_only_workspace_breaks_add(
        std::str::from_utf8(pkg_bytes).ok(),
        modules.as_deref(),
    )
    .is_some()
}

/// Whether the project's pnpm pins (package.json, the installed
/// `node_modules/.modules.yaml`) say its pnpm matches build decisions
/// against a vendored `file:` id (#1597); `None` when they don't tell.
async fn matches_file_id_build_keys(project_root: &Path, pkg_bytes: &[u8]) -> Option<bool> {
    let modules = read_regular_to_string(&project_root.join("node_modules/.modules.yaml"))
        .await
        .ok();
    crate::formats::pnpm::matches_file_id_build_keys(
        std::str::from_utf8(pkg_bytes).ok(),
        modules.as_deref(),
    )
}

/// The bytes of a freshly created pnpm-workspace.yaml: a root-only
/// `packages:` list (pnpm 9 refuses a workspace file with no `packages`
/// field) plus the single `overrides:` entry. Kept in one place so the
/// create edit and the revert equality-check cannot drift apart.
fn ws_scaffold_text(key: &str, spec: &str) -> String {
    format!(
        "{}\n{}\noverrides:\n  {}: {spec}\n",
        WS_SCAFFOLD_PACKAGES[0],
        WS_SCAFFOLD_PACKAGES[1],
        yaml_key(key),
    )
}

/// The outcome of applying the override to pnpm-workspace.yaml.
#[derive(Default)]
struct WorkspaceEdit {
    /// New file content to write (`None` ⇒ already in sync, nothing to do).
    new_text: Option<String>,
    /// We created pnpm-workspace.yaml from scratch (revert deletes it).
    created_file: bool,
    /// We created the `overrides:` section in a pre-existing file (revert
    /// removes just that section once emptied).
    created_overrides: bool,
    /// We added the root-only `packages:` scaffold to a pre-existing file
    /// that had no keys (#1096; revert removes it with the section).
    created_packages: bool,
}

/// Locate the top-level `overrides:` block (any key spelling pnpm reads:
/// quoted, `overrides :`, a trailing comment) and the indent its entries use
/// (pnpm's canonical is 2 spaces; a hand-authored file may differ). `None`
/// when there is no block-style `overrides:` section.
fn ws_overrides_section(lines: &[String]) -> Option<(usize, usize, usize)> {
    let (start, end) = workspace::block_section_bounds(lines, "overrides")?;
    // Comment lines (any indent) say nothing about the entries' indent.
    let indent = lines[start + 1..end]
        .iter()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| indent_of(l))
        .filter(|&n| n >= 1)
        .unwrap_or(2);
    Some((start, end, indent))
}

/// The `(key, value)` entries of the block-style top-level `overrides:`
/// section of a pnpm-workspace.yaml, or of one document of a pnpm lock
/// (the same shape), values as YAML reads them ([`ws_override_value`]).
/// Empty for a missing or flow-style section: VEX discovery asks which
/// packages the map routes, and a shape the surgery cannot read routes none
/// it can vouch for.
pub(crate) fn override_section_entries(text: &str) -> Vec<(String, String)> {
    let lines = split_lines(text);
    let Some((start, end, indent)) = ws_overrides_section(&lines) else {
        return Vec::new();
    };
    lines[start + 1..end]
        .iter()
        .filter_map(|l| parse_key_line(l, indent))
        .map(|(key, _repr, rest)| (key.to_string(), ws_override_value(rest).to_string()))
        .collect()
}

/// Whether a top-level `overrides:` key carries an inline value (a flow
/// mapping, an alias): a shape the line reader does not follow.
fn has_inline_overrides(lines: &[String]) -> bool {
    lines.iter().any(|l| {
        workspace::top_level_key(l)
            .is_some_and(|(key, value)| key == "overrides" && !value.is_empty())
    })
}

/// Whether a pnpm-workspace.yaml carries an inline `overrides:` value,
/// which [`check_workspace_override`] refuses to edit, whatever it holds.
pub(crate) fn override_section_inline(text: &str) -> bool {
    has_inline_overrides(&split_lines(text))
}

/// Whether a pnpm-workspace.yaml may declare overrides that
/// [`override_section_entries`] cannot read: the shapes
/// [`check_workspace_override`] refuses to edit (a document that is not a
/// single block mapping, an inline `overrides:` value that holds
/// entries). pnpm reads them all the same, so a reader that finds no entry
/// there cannot say the file declares none.
pub(crate) fn override_section_unreadable(text: &str) -> bool {
    let lines = split_lines(text);
    // An empty mapping or a null declares nothing, inline or not.
    let holds_entries = |value: &str| {
        let value: String = value.split_whitespace().collect();
        !matches!(value.as_str(), "" | "{}" | "~" | "null")
    };
    workspace::block_insert_point(&lines).is_err()
        || lines.iter().any(|l| {
            workspace::top_level_key(l)
                .is_some_and(|(key, value)| key == "overrides" && holds_entries(value))
        })
}

/// Pre-flight mirror check for pnpm-workspace.yaml (analogous to
/// [`check_lock_override`]): a block-style `overrides:` section may only
/// carry a same-name key equal to `effective_key` with an ownable value.
/// A flow-style/inline `overrides:` mapping is refused (the line surgery
/// cannot splice into it). A missing file/section is fine.
fn check_workspace_override(
    ws_text: Option<&str>,
    name: &str,
    version: &str,
    effective_key: &str,
    parents: &BTreeSet<String>,
) -> Result<(), String> {
    let Some(text) = ws_text else {
        return Ok(());
    };
    let lines = split_lines(text);
    // A document the line surgery cannot extend (flow-style root, several
    // documents) would be corrupted by any splice: refuse before writing.
    if let Err(why) = workspace::block_insert_point(&lines) {
        return Err(format!(
            "{PNPM_WORKSPACE} {why}, which the override surgery cannot edit without \
             corrupting it — rewrite it as a single block mapping and re-run"
        ));
    }
    if has_inline_overrides(&lines) {
        return Err(format!(
            "{PNPM_WORKSPACE} has an inline `overrides:` mapping the pair surgery cannot \
             edit — rewrite it as a block mapping (`overrides:` then indented entries) \
             and re-run"
        ));
    }
    let Some((start, end, indent)) = ws_overrides_section(&lines) else {
        return Ok(());
    };
    for line in &lines[start + 1..end] {
        let Some((key, _repr, rest)) = parse_key_line(line, indent) else {
            continue;
        };
        if override_key_name(key) != name {
            continue;
        }
        let value = ws_override_value(rest);
        if parents.contains(key) {
            if !vendor_value_is_for(value, name, version) {
                return Err(format!(
                    "{PNPM_WORKSPACE} already carries a conflicting override for `{key}`"
                ));
            }
            continue;
        }
        // A sibling version's vendored override coexists — skip it.
        if is_vendor_value(value) && !vendor_value_is_for(value, name, version) {
            continue;
        }
        if key != effective_key {
            return Err(format!(
                "{PNPM_WORKSPACE} carries an override key `{key}` for `{name}` that does not \
                 match `{effective_key}` — remove it (or vendor --revert) first"
            ));
        }
        if !(is_vendor_value(value) || value == version) {
            return Err(format!(
                "{PNPM_WORKSPACE} already carries an override for `{key}` ({rest}); vendoring \
                 would fight it — remove the override (or vendor --revert) first"
            ));
        }
    }
    Ok(())
}

/// Reconcile one YAML mapping in document order. A tar-integrity project
/// can require hundreds of parent selectors for the same package. Parse
/// its mapping and splice the edited block only once per surface.
fn update_override_block(
    lines: &mut impl EditLines,
    (start, end, indent): (usize, usize, usize),
    plan: &PnpmOverrides,
    spec: &str,
    wiring: &mut Vec<WiringRecord>,
    record: fn(&str, &str, WiringAction, Option<String>) -> WiringRecord,
) -> bool {
    let pad = " ".repeat(indent);
    let mut seen = HashSet::new();
    let mut next = Vec::with_capacity(end - start);
    let mut changed = false;
    let mut anchor = 0;
    for line in &lines.read()[start + 1..end] {
        let Some((key, repr, rest)) = parse_key_line(line, indent) else {
            next.push(line.clone());
            continue;
        };
        if plan.obsolete.contains(key) {
            changed = true;
            continue;
        }
        if plan.wants(key) {
            seen.insert(key);
            if rest != spec {
                // Preserve the raw pin, including quotes and trailing comments.
                let original =
                    (!is_vendor_value(ws_override_value(rest))).then(|| rest.to_string());
                wiring.push(record(key, spec, WiringAction::Rewritten, original));
                next.push(format!("{pad}{}: {spec}", yaml_key_like(key, repr)));
                changed = true;
                anchor = next.len();
                continue;
            }
        }
        next.push(line.clone());
        anchor = next.len();
    }
    let additions = plan.keys().filter(|key| !seen.contains(key)).map(|key| {
        changed = true;
        wiring.push(record(key, spec, WiringAction::Added, None));
        format!("{pad}{}: {spec}", yaml_key(key))
    });
    next.splice(anchor..anchor, additions);
    if changed {
        lines.write().splice(start + 1..end, next);
    }
    changed
}

/// Create or refresh all the project's pnpm-workspace.yaml overrides.
fn apply_workspace_override(
    ws_text: Option<&str>,
    plan: &PnpmOverrides,
    spec: &str,
    wiring: &mut Vec<WiringRecord>,
) -> Result<WorkspaceEdit, String> {
    let Some(text) = ws_text else {
        let mut text = ws_scaffold_text(&plan.effective_key, spec);
        wiring.push(ws_record(
            &plan.effective_key,
            spec,
            WiringAction::Added,
            None,
        ));
        for key in &plan.parents {
            text.push_str(&format!("  {}: {spec}\n", yaml_key(key)));
            wiring.push(ws_record(key, spec, WiringAction::Added, None));
        }
        return Ok(WorkspaceEdit {
            new_text: Some(text),
            created_file: true,
            ..WorkspaceEdit::default()
        });
    };
    let mut lines = split_lines(text);
    if let Some(block) = ws_overrides_section(&lines) {
        let changed = update_override_block(&mut lines, block, plan, spec, wiring, ws_record);
        return Ok(WorkspaceEdit {
            new_text: changed.then(|| lines.join("\n")),
            ..WorkspaceEdit::default()
        });
    }

    // File exists without an `overrides:` section: append one after the
    // document's last non-empty line, before a `...` end marker (no blank
    // separator, so revert removes exactly two lines and the file's trailing
    // bytes stay put).
    let anchor = workspace::block_insert_point(&lines)
        .map_err(|why| format!("{PNPM_WORKSPACE} {why}; the overrides section cannot be added"))?;
    // A file with no keys is "no workspace" to pnpm, but pnpm 8.x–10.4
    // refuse one holding a key without `packages` (#1096): the root-only
    // scaffold goes in first, as in a created file.
    let created_packages = workspace::is_keyless(text);
    let scaffold = created_packages
        .then_some(workspace::PACKAGES_SCAFFOLD.map(str::to_string))
        .into_iter()
        .flatten();
    let entries = plan.keys().map(|key| {
        wiring.push(ws_record(key, spec, WiringAction::Added, None));
        format!("  {}: {spec}", yaml_key(key))
    });
    lines.splice(
        anchor..anchor,
        scaffold.chain(["overrides:".to_string()]).chain(entries),
    );
    Ok(WorkspaceEdit {
        new_text: Some(lines.join("\n")),
        created_file: false,
        created_overrides: true,
        created_packages,
    })
}

fn ws_record(
    key: &str,
    spec: &str,
    action: WiringAction,
    original: Option<String>,
) -> WiringRecord {
    WiringRecord {
        file: PNPM_WORKSPACE.to_string(),
        kind: KIND_WS_OVERRIDE.to_string(),
        action,
        key: Some(key.to_string()),
        original: original.map(Value::String),
        new: Some(Value::String(spec.to_string())),
    }
}

// ───────────────────────────── lock edits ─────────────────────────────────

pub(super) fn edit_legacy_overrides(
    lines: &mut Vec<String>,
    key: &str,
    spec: &str,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    edit_lock_overrides(
        lines,
        &PnpmOverrides::single(key),
        spec,
        wiring,
        PnpmDialect::Legacy,
    )
}

/// Pass the leading sections, including comments between their fields.
/// A heading comment stays with the next section.
fn overrides_anchor(lines: &[String], leading: &[&str]) -> usize {
    let mut heading = None;
    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            heading.get_or_insert(i);
        } else if line.starts_with(' ') || leading.contains(&line.split(':').next().unwrap_or("")) {
            heading = None;
        } else {
            return heading.unwrap_or(i);
        }
    }
    heading.unwrap_or(lines.len())
}

fn edit_lock_overrides<L: EditLines>(
    lines: &mut L,
    plan: &PnpmOverrides,
    spec: &str,
    wiring: &mut Vec<WiringRecord>,
    dialect: PnpmDialect,
) -> Result<bool, String> {
    if let Some((start, end)) = lines.bounds("overrides") {
        let end = overrides_end(lines.read(), start, end);
        return Ok(update_override_block(
            lines,
            (start, end, 2),
            plan,
            spec,
            wiring,
            overrides_record,
        ));
    }
    // pnpm 9 inserts before importers; pnpm 7/8 uses ROOT_KEYS_ORDER,
    // before the flat root dependency sections. Keep the captured ordering.
    let anchor = match dialect {
        PnpmDialect::Modern => {
            lines
                .bounds("importers")
                .ok_or("no importers: section to anchor on")?
                .0
        }
        PnpmDialect::Legacy => overrides_anchor(
            lines.read(),
            &[
                "lockfileVersion",
                "settings",
                "neverBuiltDependencies",
                "onlyBuiltDependencies",
            ],
        ),
    };
    let entries = plan.keys().map(|key| {
        wiring.push(overrides_record(key, spec, WiringAction::Added, None));
        format!("  {}: {spec}", yaml_key(key))
    });
    lines.write().splice(
        anchor..anchor,
        std::iter::once("overrides:".to_string())
            .chain(entries)
            .chain([String::new()]),
    );
    Ok(true)
}

pub(super) fn overrides_record(
    key: &str,
    spec: &str,
    action: WiringAction,
    original: Option<String>,
) -> WiringRecord {
    WiringRecord {
        file: PNPM_LOCK.to_string(),
        kind: KIND_LOCK_OVERRIDES.to_string(),
        action,
        key: Some(key.to_string()),
        // `Some` only on a takeover (the user's pinned value); Added and
        // rewritten-over-ours never record an original.
        original: original.map(Value::String),
        new: Some(Value::String(spec.to_string())),
    }
}

/// One dependency entry with nested `specifier:` / `version:` fields (each
/// with its line): a v9 importer dep (key at 6, fields at 8) or a legacy
/// 6.0 root dep (2 / 4). Borrowed from the lines.
pub(super) struct DepEntry<'l> {
    pub(super) dep: &'l str,
    pub(super) spec: Option<(usize, &'l str)>,
    pub(super) ver: Option<(usize, &'l str)>,
}

impl DepEntry<'_> {
    /// `(specifier line, specifier, version line, version)`, owned so the
    /// caller can rewrite the lines; `None` unless both fields are present.
    pub(super) fn pair(&self) -> Option<(usize, String, usize, String)> {
        let ((si, spec), (vi, ver)) = (self.spec?, self.ver?);
        Some((si, spec.to_string(), vi, ver.to_string()))
    }
}

/// Every [`DepEntry`] keyed at `indent` in `[start, end)`, in order, read
/// lazily. A key with an inline value is not one; unknown fields are
/// skipped.
pub(super) fn dep_entries(
    lines: &[String],
    start: usize,
    end: usize,
    indent: usize,
) -> impl Iterator<Item = DepEntry<'_>> {
    let mut k = start;
    std::iter::from_fn(move || {
        while k < end {
            k += 1;
            let Some((dep, _repr, "")) = parse_key_line(&lines[k - 1], indent) else {
                continue;
            };
            let mut entry = DepEntry {
                dep,
                spec: None,
                ver: None,
            };
            while k < end {
                if lines[k].trim_start().starts_with('#') {
                    k += 1;
                    continue;
                }
                let Some((field, _repr, value)) = parse_key_line(&lines[k], indent + 2) else {
                    break;
                };
                match field {
                    "specifier" => entry.spec = Some((k, value)),
                    "version" => entry.ver = Some((k, value)),
                    _ => {}
                }
                k += 1;
            }
            return Some(entry);
        }
        None
    })
}

/// The old reader used the last two-space key as the parent. A
/// quoted name such as `'#tools'` is an actual key, never a comment.
fn preceding_comment(lines: &[String], at: usize) -> Option<&str> {
    let (key, repr, _) = lines[..at]
        .iter()
        .rev()
        .find_map(|line| parse_key_line(line, 2))?;
    repr.starts_with('#').then_some(key)
}

/// Keep the usual string for package and snapshot references. On
/// replacement only, retain the old header when a comment split the
/// block, so the ledger can distinguish two references to the same dep.
pub(super) fn dep_update(spec: &str, comment: Option<&str>) -> Value {
    match comment {
        Some(key) => serde_json::json!({ "version": spec, "commentKey": key }),
        None => Value::String(spec.to_string()),
    }
}

fn importer_update(
    lines: &[String],
    first_field: usize,
    was_ours: bool,
    specifier: &str,
    version: &str,
) -> Value {
    let mut update = serde_json::json!({ "specifier": specifier, "version": version });
    if was_ours {
        if let Some(key) = preceding_comment(lines, first_field) {
            update["commentKey"] = Value::String(key.to_string());
        }
    }
    update
}

/// Edit 2: every importer's dep entry for the exact `name@version` —
/// `specifier:` (re-relativized per importer) AND `version:` move to the
/// `file:` spec.
fn edit_importers<L: EditLines>(
    lines: &mut L,
    ctx: &EditCtx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let Some((start, end)) = lines.bounds("importers") else {
        return Ok(false);
    };
    let mut changed = false;
    let mut i = start + 1;
    while let Some(importer) = next_block(lines.read(), i, end) {
        let importer_key = importer.key;
        // Dep entries sit at 6-space indent under the 4-space dep-type
        // headers; their fields at 8.
        let pairs: Vec<_> = dep_entries(lines.read(), importer.header + 1, importer.end, 6)
            .filter(|entry| entry.dep == ctx.name)
            .filter_map(|entry| entry.pair())
            .collect();
        for (si, old_spec, vi, old_ver) in pairs {
            let target = old_ver == ctx.version || (old_ver != ctx.spec && ctx.is_ours(&old_ver));
            if !target {
                continue;
            }
            let importer_spec = ctx.spec_for_importer(&importer_key);
            wiring.push(WiringRecord {
                file: PNPM_LOCK.to_string(),
                kind: KIND_LOCK_IMPORTER_DEP.to_string(),
                action: WiringAction::Rewritten,
                key: Some(format!("{importer_key}|{}", ctx.name)),
                original: (!ctx.is_ours(&old_ver))
                    .then(|| serde_json::json!({ "specifier": old_spec, "version": old_ver })),
                new: Some(importer_update(
                    lines.read(),
                    si.min(vi),
                    ctx.is_ours(&old_ver),
                    &importer_spec,
                    ctx.spec,
                )),
            });
            let lines = lines.write();
            lines[si] = format!("        specifier: {importer_spec}");
            lines[vi] = format!("        version: {}", ctx.spec);
            changed = true;
        }
        i = importer.end;
    }
    Ok(changed)
}

/// Edit 3: rekey the `packages:` entry and rewrite its body —
/// `resolution: {integrity: <ours>, tarball: <spec>}`, a `version:` line
/// inserted after it, `deprecated:` dropped, everything else verbatim.
fn edit_packages<L: EditLines>(
    lines: &mut L,
    ctx: &EditCtx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let bounds = lines.bounds("packages").ok_or("no packages: section")?;
    let reg_key = ctx.reg_key();
    let new_key = ctx.new_key();
    // The first registry-or-ours block is the one rewritten (every path
    // below returns).
    if let Some((block, is_ours_key)) =
        target_block(lines, "packages", bounds, ctx.name, ctx.version)?
    {
        let original_lines: Vec<String> = lines.read()[block.header..block.end].to_vec();
        let expected_resolution = format!(
            "    resolution: {{integrity: {}, tarball: {}}}",
            ctx.integrity, ctx.spec
        );
        // In sync: the entry is ours and resolves to this artifact, by the
        // line this run writes or by that map as a formatter re-flows it
        // onto the lines under its key, which pnpm installs from (#2551).
        let in_sync = original_lines.iter().any(|l| l == &expected_resolution)
            || crate::formats::pnpm::fragment_is_reflowed(&original_lines, ctx.integrity, ctx.spec);
        if block.key == new_key && in_sync {
            return Ok(false); // (only the exact version moves: done)
        }
        if is_ours_key {
            check_package_boundary(lines.read(), block.end, &reg_key, true)?;
        }
        // Rebuild the block (registry → ours, or stale-ours → current).
        let mut new_lines = Vec::with_capacity(original_lines.len() + 1);
        new_lines.push(format!(
            "  {}:{}",
            yaml_key_like(&new_key, &block.repr),
            block.rest_suffix()
        ));
        let mut replaced_resolution = false;
        // Field by field ([`entry_fields`]): `resolution`, `version` and
        // `deprecated` are also real npm package names, and a peer
        // dependency on one puts the same spelling one level deeper, in
        // another field's lines, which stay as they are.
        for (field, lines) in entry_fields(&original_lines[1..]) {
            match field {
                Some("resolution") => {
                    new_lines.push(expected_resolution.clone());
                    new_lines.push(format!("    version: {}", ctx.version));
                    new_lines.extend(field_comments(lines));
                    replaced_resolution = true;
                }
                // deprecated: dropped (pnpm drops it for file: entries),
                // with the lines of a block scalar under it. version:
                // re-inserted canonically after resolution.
                // An older writer may have left this field outside
                // its recorded fragment. Preserve it on a refresh.
                Some("deprecated") if is_ours_key => new_lines.extend(lines.iter().cloned()),
                Some("deprecated" | "version") => new_lines.extend(field_comments(lines)),
                _ => new_lines.extend(lines.iter().cloned()),
            }
        }
        if !replaced_resolution {
            return Err(format!(
                "packages entry `{}` has no resolution line",
                block.key
            ));
        }
        keep_comments_in_entry(&mut new_lines);
        check_rebuilt_entry(
            &original_lines,
            &new_lines,
            &["resolution", "version", "deprecated"],
            (ctx.integrity, ctx.spec),
            &[("version", ctx.version)],
        )
        .map_err(|why| format!("{why} (`{}`)", block.key))?;
        lines
            .write()
            .splice(block.header..block.end, new_lines.clone());
        wiring.push(WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_PACKAGE.to_string(),
            action: WiringAction::Rewritten,
            // Always the registry key: a stale-ours block's key embeds the
            // OLD uuid, and recording it would break the carry-forward
            // original-fill's file+kind+key match against the first
            // vendoring's record (revert locates the live block via `new`'s
            // embedded key, never via `key`).
            key: Some(reg_key.clone()),
            original: if is_ours_key {
                None
            } else {
                Some(lines_value(&original_lines))
            },
            new: Some(lines_value(&new_lines)),
        });
        return Ok(true);
    }
    // Pre-flight proved an entry exists; reaching here means it vanished
    // mid-run (impossible in-process) — fail loudly rather than wire half.
    Err(format!("packages entry for {reg_key} vanished mid-rewrite"))
}

/// Edit 4a: rekey the `snapshots:` entry (`name@version` →
/// `name@file:<rel-tgz>`), body verbatim.
fn edit_snapshot_rekey<L: EditLines>(
    lines: &mut L,
    ctx: &EditCtx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let Some(bounds) = lines.bounds("snapshots") else {
        return Ok(false); // a lock without snapshots has nothing to rekey
    };
    let reg_key = ctx.reg_key();
    let new_key = ctx.new_key();
    // The first registry-or-ours block decides (every path below returns).
    if let Some((block, is_ours_key)) =
        target_block(lines, "snapshots", bounds, ctx.name, ctx.version)?
    {
        if block.key == new_key {
            return Ok(false); // in sync
        }
        let original_lines: Vec<String> = lines.read()[block.header..block.end].to_vec();
        let mut new_lines = original_lines.clone();
        new_lines[0] = format!(
            "  {}:{}",
            yaml_key_like(&new_key, &block.repr),
            block.rest_suffix()
        );
        lines
            .write()
            .splice(block.header..block.end, new_lines.clone());
        wiring.push(WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_SNAPSHOT.to_string(),
            action: WiringAction::Rewritten,
            // Registry key for the same generation-stability reason as the
            // packages record above.
            key: Some(reg_key.clone()),
            original: if is_ours_key {
                None
            } else {
                Some(lines_value(&original_lines))
            },
            new: Some(lines_value(&new_lines)),
        });
        return Ok(true);
    }
    Ok(false)
}

/// Edit 4b: every OTHER snapshot's dep reference to the exact version —
/// `name: <version>` → bare `name: file:<rel-tgz>` (spike P1: dependents
/// reference the override with no `name@` prefix).
fn edit_snapshot_refs<L: EditLines>(
    lines: &mut L,
    ctx: &EditCtx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let Some((start, end)) = lines.bounds("snapshots") else {
        return Ok(false);
    };
    // Every snapshot body line whose 6-space dep key is `ctx.name`, in lock
    // order, with its block's key: from the index while the lines are the
    // memoized split, else by the scan. The rewrites below replace lines in
    // place (never insert or remove), so the positions stay valid.
    let candidates: Vec<(usize, String)> = match lines.index() {
        Some(index) => index
            .snapshot_dep_lines
            .get(ctx.name)
            .into_iter()
            .flatten()
            .map(|&(line, block)| (line, index.snapshots.blocks[block].key.clone()))
            .collect(),
        None => {
            let lines = lines.read();
            let mut found = Vec::new();
            for block in block_headers(lines, (start, end)) {
                for (k, line) in lines
                    .iter()
                    .enumerate()
                    .take(block.end)
                    .skip(block.header + 1)
                {
                    if parse_key_line(line, 6).is_some_and(|(dep, _, _)| dep == ctx.name) {
                        found.push((k, block.key.to_owned()));
                    }
                }
            }
            found
        }
    };
    let mut changed = false;
    for (k, block_key) in candidates {
        let Some((dep, _repr, rest)) = parse_key_line(&lines.read()[k], 6) else {
            continue;
        };
        if dep != ctx.name {
            continue;
        }
        let target = rest == ctx.version || (rest != ctx.spec && ctx.is_ours(rest));
        if !target {
            continue;
        }
        let was_ours = ctx.is_ours(rest);
        // Built before the rewrite below: `dep`/`rest` borrow the line.
        let record = WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_SNAPSHOT_REF.to_string(),
            action: WiringAction::Rewritten,
            key: Some(format!("{block_key}|{dep}")),
            original: if was_ours {
                None
            } else {
                Some(Value::String(rest.to_string()))
            },
            new: Some(dep_update(
                ctx.spec,
                if was_ours {
                    preceding_comment(lines.read(), k)
                } else {
                    None
                },
            )),
        };
        let rewritten = format!("      {}: {}", yaml_key(dep), ctx.spec);
        lines.write()[k] = rewritten;
        wiring.push(record);
        changed = true;
    }
    Ok(changed)
}

/// The blocks of `section` (`[start, end)`, its current bounds) whose key is
/// a [`target_key`] of `name@version`, each with that classification (`true`:
/// a rekey), in lock order — the only blocks the packages/snapshots edits
/// act on. From the index while the lines are the memoized split (its
/// candidates are a superset, filtered by the same predicate), else by the
/// scan.
fn matching_blocks<L: EditLines>(
    lines: &L,
    section: &str,
    start: usize,
    end: usize,
    name: &str,
    version: &str,
) -> Vec<(YamlBlock, bool)> {
    let classify = |block: YamlBlock| Some((target_key(&block.key, name, version)?, block));
    if let Some(section) = lines.index().and_then(|index| index.section(section)) {
        return section
            .candidates(name, version)
            .filter_map(|block| next_block(lines.read(), block.header, block.end))
            .filter_map(classify)
            .map(|(rekeyed, block)| (block, rekeyed))
            .collect();
    }
    section_blocks(lines.read(), Some((start, end)))
        .filter_map(classify)
        .map(|(rekeyed, block)| (block, rekeyed))
        .collect()
}

/// The block the packages/snapshots edit rewrites: the first
/// [`matching_blocks`] entry, with whether it is a rekey already made.
/// Fails closed on a half-drifted lock: when the section carries BOTH the
/// registry entry and a rekey of it, a rekey would splice a DUPLICATE
/// mapping key (pnpm refuses to parse those) and surgery cannot decide
/// which block carries the truth.
pub(super) fn target_block<L: EditLines>(
    lines: &L,
    section: &str,
    (start, end): (usize, usize),
    name: &str,
    version: &str,
) -> Result<Option<(YamlBlock, bool)>, String> {
    let matches = matching_blocks(lines, section, start, end, name, version);
    let registry = matches.iter().find(|(_, rekeyed)| !rekeyed);
    if let Some((registry, _)) = registry.filter(|_| matches.iter().any(|(_, rekeyed)| *rekeyed)) {
        return Err(format!(
            "{section} section carries BOTH `{}` and a vendored `file:` rekey of it (a \
             half-edited lock); run `pnpm install` to re-resolve it, then re-vendor",
            registry.key
        ));
    }
    Ok(matches.into_iter().next())
}

// ─────────────────────── memoized split + section index ────────────────────

/// The run's `pnpm-lock.yaml` split. A vendored run reads the lock once per
/// patched npm package — and a monorepo lock runs to megabytes, so the
/// split into lines and the whole-section scans the pre-flight and the
/// edits make would be paid per package. See [`ParseMemo`]: the read still
/// happens every time, and a lock whose bytes changed between two packages
/// is split afresh. The backend re-seeds the slot with the lock it wrote.
static LOCK_MEMO: ParseMemo<LockDoc> = ParseMemo::new();

/// [`pnpm_entry_in_use`]'s vendored-uuid set, per lock bytes.
static IN_USE_MEMO: ParseMemo<HashSet<String>> = ParseMemo::new();

/// One lock's lines plus their [`LockIndex`] — a pure function of the
/// lines, so of the bytes the memo keys on — built only once the same lines
/// are probed a second time ([`INDEX_AFTER_PROBES`]).
struct LockDoc {
    lines: Vec<String>,
    /// Package probes against these lines so far ([`Self::note_probe`]).
    probes: AtomicUsize,
    index: OnceLock<LockIndex>,
}

/// How many package probes the same lock lines must see before their
/// [`LockIndex`] is built. Building it costs several whole-lock scans, so
/// it pays only when the lines are asked about again: an idempotent re-run
/// (and the download plan's batch pre-flight) probes one unchanged lock
/// once per package, while a fresh run rewrites the lock after every
/// package, so each lock it re-seeds is probed exactly once — and answering
/// that one probe with the scans is cheaper than indexing lines nobody will
/// query again.
const INDEX_AFTER_PROBES: usize = 2;

impl LockDoc {
    fn new(lines: Vec<String>) -> Self {
        Self {
            lines,
            probes: AtomicUsize::new(0),
            index: OnceLock::new(),
        }
    }

    /// Count one package's probe of these lines (one pre-flight, one in-use
    /// check), however many lookups it goes on to make.
    fn note_probe(&self) {
        self.probes.fetch_add(1, Ordering::Relaxed);
    }

    /// The index, once these lines have seen [`INDEX_AFTER_PROBES`] probes;
    /// `None` before that, and every caller then runs the scan it answers
    /// for (the answers are equal either way).
    fn index(&self) -> Option<&LockIndex> {
        if let Some(index) = self.index.get() {
            return Some(index);
        }
        (self.probes.load(Ordering::Relaxed) >= INDEX_AFTER_PROBES)
            .then(|| self.index.get_or_init(|| LockIndex::build(&self.lines)))
    }
}

/// The lock lines a pnpm vendor run works on: the memoized split, shared,
/// until the first edit takes a private copy (and with it leaves the index
/// behind, which describes the unedited lines only).
enum LockLines {
    Shared(Arc<LockDoc>),
    Owned(Vec<String>),
}

impl std::ops::Deref for LockLines {
    type Target = [String];

    fn deref(&self) -> &[String] {
        self.read()
    }
}

/// Read / write access to lock lines for the edits, which run both on the
/// backend's [`LockLines`] and on a plain `Vec` (unit tests). `index` is
/// `Some` only while the lines are exactly the ones it was built from.
pub(super) trait EditLines {
    fn read(&self) -> &Vec<String>;
    fn write(&mut self) -> &mut Vec<String>;
    fn index(&self) -> Option<&LockIndex> {
        None
    }
    /// [`section_bounds`] of `name`, from the index when there is one.
    fn bounds(&self, name: &str) -> Option<(usize, usize)> {
        match self.index() {
            Some(index) => index.bounds(name),
            None => section_bounds(self.read(), name),
        }
    }
}

impl EditLines for Vec<String> {
    fn read(&self) -> &Vec<String> {
        self
    }

    fn write(&mut self) -> &mut Vec<String> {
        self
    }
}

impl LockLines {
    /// [`LockDoc::note_probe`] while the lines are the memoized split.
    fn note_probe(&self) {
        if let LockLines::Shared(doc) = self {
            doc.note_probe();
        }
    }
}

impl EditLines for LockLines {
    fn read(&self) -> &Vec<String> {
        match self {
            LockLines::Shared(doc) => &doc.lines,
            LockLines::Owned(lines) => lines,
        }
    }

    fn write(&mut self) -> &mut Vec<String> {
        if let LockLines::Shared(doc) = self {
            *self = LockLines::Owned(doc.lines.clone());
        }
        match self {
            LockLines::Owned(lines) => lines,
            LockLines::Shared(_) => unreachable!("converted to Owned above"),
        }
    }

    fn index(&self) -> Option<&LockIndex> {
        match self {
            LockLines::Shared(doc) => doc.index(),
            LockLines::Owned(_) => None,
        }
    }
}

/// Keep only the lookup key and line range. Edits read the full block
/// from the same immutable split that supplied the index.
struct IndexedBlock {
    header: usize,
    end: usize,
    key: String,
}

/// The blocks of one top-level section, in lock order, as the scans walk
/// them ([`section_bounds`] + [`next_block`]), with two lookups: blocks by
/// key (one leading `/` dropped, as [`match_key`] reads it), and blocks by
/// the key text before each `@file:` in it (so `name` finds every key
/// starting `name@file:`, and `""` every bare `file:` key).
#[derive(Default)]
struct SectionIndex {
    bounds: Option<(usize, usize)>,
    blocks: Vec<IndexedBlock>,
    by_key: HashMap<String, Vec<usize>>,
    by_file_prefix: HashMap<String, Vec<usize>>,
}

impl SectionIndex {
    fn build(lines: &[String], name: &str) -> Self {
        let mut index = SectionIndex {
            bounds: section_bounds(lines, name),
            ..Default::default()
        };
        let Some(bounds) = index.bounds else {
            return index;
        };
        for block in block_headers(lines, bounds) {
            let at = index.blocks.len();
            let probe = block.key;
            let key = probe.strip_prefix('/').unwrap_or(probe);
            index.by_key.entry(key.to_string()).or_default().push(at);
            // A bare `file:` key files under `""`, a `name@file:` one under `name`.
            let bare = probe.starts_with("file:").then_some(0);
            let named = probe.match_indices("@file:").map(|(p, _)| p);
            for p in bare.into_iter().chain(named) {
                let prefix = probe[..p].to_string();
                index.by_file_prefix.entry(prefix).or_default().push(at);
            }
            index.blocks.push(IndexedBlock {
                header: block.header,
                end: block.end,
                key: block.key.to_owned(),
            });
        }
        index
    }

    /// Every block whose key may name `name@version` without a suffix
    /// ([`match_key`]): its registry key in either separator, or a
    /// `name@file:` / bare `file:` key, in lock order.
    fn candidates(&self, name: &str, version: &str) -> impl Iterator<Item = &IndexedBlock> {
        let mut at = Vec::new();
        for rows in [
            self.by_key.get(&[name, "@", version].concat()),
            self.by_key.get(&[name, "/", version].concat()),
            self.by_file_prefix.get(name),
            self.by_file_prefix.get(""),
        ]
        .into_iter()
        .flatten()
        {
            at.extend_from_slice(rows);
        }
        at.sort_unstable();
        at.dedup();
        at.into_iter().map(|i| &self.blocks[i])
    }
}

/// One importer dep entry as [`check_rewritable_refs`]'s importer scan
/// visits it (a 6-space dep key with an empty inline value, and its
/// 8-space `specifier:`/`version:` fields).
struct ImporterDep {
    importer: String,
    dep: String,
    spec: Option<String>,
    ver: Option<String>,
}

impl ImporterDep {
    fn as_ref(&self) -> ImporterRef<'_> {
        ImporterRef {
            importer: &self.importer,
            dep: &self.dep,
            spec: self.spec.as_deref(),
            ver: self.ver.as_deref(),
        }
    }
}

/// A position the snapshot scan of [`check_rewritable_refs`] may refuse
/// at: a block header or a body line (by line).
enum SnapshotCandidate {
    Key(usize),
    Body(usize),
}

/// Everything the per-package lock probes ask of an unedited lock, built in
/// one pass per lock bytes. Each `first_*` map holds the FIRST position (in
/// the scan's order) at which its condition holds, keyed so a probe looks
/// its package up instead of scanning; `*_paren` maps key on the text
/// before each `(` (so `x` finds everything starting `x(`).
#[derive(Default)]
pub(super) struct LockIndex {
    /// Bounds of the first occurrence of each other section.
    headers: HashMap<String, (usize, usize)>,
    packages: SectionIndex,
    snapshots: SectionIndex,
    /// Snapshot body lines by their 6-space dep key: `(line, block)`.
    snapshot_dep_lines: HashMap<String, Vec<(usize, usize)>>,
    first_snapshot_key_paren: HashMap<String, usize>,
    first_snapshot_rest: HashMap<String, usize>,
    first_snapshot_rest_paren: HashMap<String, usize>,
    first_snapshot_dep_rest_paren: HashMap<(String, String), usize>,
    importer_deps: Vec<ImporterDep>,
    first_importer_ver: HashMap<String, usize>,
    first_importer_ver_paren: HashMap<String, usize>,
    first_importer_dep_ver_paren: HashMap<(String, String), usize>,
    first_importer_catalog: HashMap<(String, String), usize>,
}

/// Every prefix of `s` that ends right before a `(`.
fn paren_prefixes(s: &str) -> impl Iterator<Item = &str> {
    s.match_indices('(').map(move |(p, _)| &s[..p])
}

impl LockIndex {
    fn build(lines: &[String]) -> Self {
        let mut index = LockIndex::default();
        for (i, line) in lines.iter().enumerate() {
            if let Some(name) = line.strip_suffix(':') {
                if !name.starts_with([' ', '#']) && !matches!(name, "packages" | "snapshots") {
                    index
                        .headers
                        .entry(name.to_string())
                        .or_insert_with(|| (i, section_end(lines, i)));
                }
            }
        }
        index.packages = SectionIndex::build(lines, "packages");
        index.snapshots = SectionIndex::build(lines, "snapshots");

        for (at, block) in index.snapshots.blocks.iter().enumerate() {
            for prefix in paren_prefixes(&block.key) {
                index
                    .first_snapshot_key_paren
                    .entry(prefix.to_string())
                    .or_insert(at);
            }
            for (k, line) in lines
                .iter()
                .enumerate()
                .take(block.end)
                .skip(block.header + 1)
            {
                let Some((dep, _repr, rest)) = parse_key_line(line, 6) else {
                    continue;
                };
                index
                    .snapshot_dep_lines
                    .entry(dep.to_string())
                    .or_default()
                    .push((k, at));
                // Keyed like the scan compares: pnpm quotes a value that
                // starts with `@` (a scoped alias target).
                let rest = unquote_value(rest);
                index
                    .first_snapshot_rest
                    .entry(rest.to_string())
                    .or_insert(k);
                for prefix in paren_prefixes(rest) {
                    index
                        .first_snapshot_rest_paren
                        .entry(prefix.to_string())
                        .or_insert(k);
                    index
                        .first_snapshot_dep_rest_paren
                        .entry((dep.to_string(), prefix.to_string()))
                        .or_insert(k);
                }
            }
        }

        index.importer_deps = importer_refs(lines)
            .filter(|entry| entry.ver.is_some())
            .map(|e| ImporterDep {
                importer: e.importer.to_string(),
                dep: e.dep.to_string(),
                spec: e.spec.map(str::to_string),
                ver: e.ver.map(str::to_string),
            })
            .collect();
        for (at, entry) in index.importer_deps.iter().enumerate() {
            let (dep, v) = (
                &entry.dep,
                unquote_value(entry.ver.as_deref().unwrap_or("")),
            );
            index.first_importer_ver.entry(v.to_string()).or_insert(at);
            for prefix in paren_prefixes(v) {
                index
                    .first_importer_ver_paren
                    .entry(prefix.to_string())
                    .or_insert(at);
                index
                    .first_importer_dep_ver_paren
                    .entry((dep.clone(), prefix.to_string()))
                    .or_insert(at);
            }
            if entry
                .spec
                .as_deref()
                .is_some_and(|s| unquote_value(s).starts_with("catalog:"))
            {
                index
                    .first_importer_catalog
                    .entry((dep.clone(), v.to_string()))
                    .or_insert(at);
            }
        }
        index
    }

    /// [`section_bounds`] of `name` over the indexed lines.
    fn bounds(&self, name: &str) -> Option<(usize, usize)> {
        // Use the same boundaries the package and snapshot scans used
        // to index their entries, including comments between packages.
        if let Some(section) = self.section(name) {
            return section.bounds;
        }
        self.headers.get(name).copied()
    }

    fn section(&self, name: &str) -> Option<&SectionIndex> {
        match name {
            "packages" => Some(&self.packages),
            "snapshots" => Some(&self.snapshots),
            _ => None,
        }
    }

    /// The snapshot positions at which [`check_rewritable_refs`] could
    /// first refuse `name@version`, in scan order: the first key starting
    /// `reg_key(`, the first dep value equal to `reg_key` or starting
    /// `reg_key(`, and the first `name:` dep whose value starts
    /// `version(`.
    fn snapshot_ref_candidates(
        &self,
        reg_key: &str,
        name: &str,
        version: &str,
    ) -> Vec<SnapshotCandidate> {
        let mut found: Vec<(usize, SnapshotCandidate)> = Vec::new();
        if let Some(&block) = self.first_snapshot_key_paren.get(reg_key) {
            let header = self.snapshots.blocks[block].header;
            found.push((header, SnapshotCandidate::Key(header)));
        }
        let body = [
            self.first_snapshot_rest.get(reg_key),
            self.first_snapshot_rest_paren.get(reg_key),
            self.first_snapshot_dep_rest_paren
                .get(&(name.to_string(), version.to_string())),
        ];
        for &line in body.into_iter().flatten() {
            found.push((line, SnapshotCandidate::Body(line)));
        }
        found.sort_by_key(|(line, _)| *line);
        found.into_iter().map(|(_, c)| c).collect()
    }

    /// The importer dep entries at which [`check_rewritable_refs`] could
    /// first refuse `name@version`, in scan order (see
    /// [`Self::snapshot_ref_candidates`]).
    fn importer_ref_candidates(
        &self,
        reg_key: &str,
        name: &str,
        version: &str,
    ) -> Vec<&ImporterDep> {
        let pair = (name.to_string(), version.to_string());
        let mut at: Vec<usize> = [
            self.first_importer_ver.get(reg_key),
            self.first_importer_ver_paren.get(reg_key),
            self.first_importer_dep_ver_paren.get(&pair),
            self.first_importer_catalog.get(&pair),
        ]
        .into_iter()
        .flatten()
        .copied()
        .collect();
        at.sort_unstable();
        at.dedup();
        at.into_iter().map(|i| &self.importer_deps[i]).collect()
    }
}

// ───────────────────────────── revert helpers ─────────────────────────────

pub(super) fn revert_pkg_record(
    doc: &mut Value,
    rec: &WiringRecord,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    if build_approvals::is_pkg_kind(&rec.kind) {
        *dirty |= build_approvals::revert_pkg(doc, rec);
        return;
    }
    if rec.kind != KIND_PKG_OVERRIDE {
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!(
                "unknown wiring kind `{}` for {PACKAGE_JSON}; left alone",
                rec.kind
            ),
        ));
        return;
    }
    let Some(key) = rec.key.as_deref() else {
        warnings.push(drifted(
            "package.json override record has no key; left alone",
        ));
        return;
    };
    let overrides = doc
        .get_mut("pnpm")
        .and_then(|p| p.get_mut("overrides"))
        .and_then(Value::as_object_mut);
    let Some(overrides) = overrides else {
        // ALREADY CONVERGED: an Added override's reverted state is "no
        // override" — the table being gone satisfies it (an earlier
        // partial revert removed our key and dropped the empty table).
        // Not drift: stay silent so the drift-skip keep gate can converge.
        if rec.original.is_none() {
            return;
        }
        warnings.push(drifted(format!(
            "pnpm.overrides is gone; `{key}` not removed"
        )));
        return;
    };
    let live = overrides.get(key).and_then(Value::as_str);
    // ALREADY CONVERGED: the live state already equals the reverted state —
    // key absent for an Added entry, or the user's recorded pin restored in
    // place for a takeover. Not drift.
    let converged = match rec.original.as_ref().and_then(Value::as_str) {
        Some(orig) => live == Some(orig),
        None => live.is_none() && !overrides.contains_key(key),
    };
    if converged {
        return;
    }
    let ours = live.is_some_and(|v| {
        Some(v) == rec.new.as_ref().and_then(Value::as_str)
            || parse_vendor_path(v).is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid)
    });
    if !ours {
        warnings.push(drifted(format!(
            "pnpm.overrides[`{key}`] was changed since vendoring ({live:?}); left alone"
        )));
        return;
    }
    // A takeover recorded the user's pinned value as `original`: restore
    // it in place (the key stays). A plain Added/Rewritten-over-ours
    // record has no original — remove the key as before.
    match rec.original.as_ref().and_then(Value::as_str) {
        Some(orig) => {
            overrides.insert(key.to_string(), Value::String(orig.to_string()));
        }
        None => {
            overrides.shift_remove(key);
        }
    }
    *dirty = true;
}

fn revert_lock_record(
    lines: &mut Vec<String>,
    rec: &WiringRecord,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some(key) = rec.key.as_deref() else {
        warnings.push(drifted(format!(
            "wiring record in {PNPM_LOCK} has no key; left alone"
        )));
        return;
    };
    match rec.kind.as_str() {
        KIND_LOCK_OVERRIDES => revert_overrides_line(lines, rec, key, entry_uuid, dirty, warnings),
        KIND_LOCK_IMPORTER_DEP => {
            revert_importer_dep(lines, rec, key, entry_uuid, None, dirty, warnings)
        }
        KIND_LOCK_PACKAGE => revert_block(
            lines,
            rec,
            key,
            "packages",
            entry_uuid,
            parse_vendor_path,
            dirty,
            warnings,
        ),
        KIND_LOCK_SNAPSHOT => revert_block(
            lines,
            rec,
            key,
            "snapshots",
            entry_uuid,
            parse_vendor_path,
            dirty,
            warnings,
        ),
        other => warnings.push(drifted(format!(
            "unknown wiring kind `{other}` for `{key}`; left alone"
        ))),
    }
}

/// Older legacy and Rush writers could put `overrides:` inside settings
/// or catalogs just before a column-zero comment. Treat the continuation
/// as part of the earlier section on both insert and removal, even after
/// adding more overrides. Keep genuine user entries below comments.
fn overrides_end(lines: &[String], start: usize, end: usize) -> usize {
    let Some(blank) = (start + 1..end).find(|&i| lines[i].is_empty()) else {
        return end;
    };
    let [comment, rest @ ..] = &lines[blank + 1..end] else {
        return end;
    };
    if blank == start + 1 || !comment.starts_with('#') {
        return end;
    }
    let header = lines[..start]
        .iter()
        .rev()
        .find(|line| !line.is_empty() && !line.starts_with([' ', '#']))
        .map(String::as_str);
    let mut continuation = false;
    for line in rest {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if header == Some("catalogs:") && line.starts_with("    ") {
            continue;
        }
        let Some((name, _, value)) = parse_key_line(line, 2) else {
            return end;
        };
        // pnpm may quote a scalar and users can annotate any setting.
        // Catalogs have mapping values and must retain their own check.
        let scalar = unquote_value(value.split_once(" #").map_or(value, |(v, _)| v).trim());
        match header {
            Some("settings:")
                if match name {
                    "autoInstallPeers" | "excludeLinksFromLockfile" | "injectWorkspacePackages" => {
                        matches!(scalar, "true" | "false")
                    }
                    "peersSuffixMaxLength" => scalar.parse::<u64>().is_ok(),
                    "integrityTarget" => matches!(scalar, "tar" | "resource"),
                    _ => false,
                } => {}
            Some("catalogs:") if value.is_empty() => {}
            _ => return end,
        }
        continuation = true;
    }
    if continuation {
        blank
    } else {
        end
    }
}

pub(super) fn revert_overrides_line(
    lines: &mut Vec<String>,
    rec: &WiringRecord,
    key: &str,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some((start, end)) = section_bounds(lines, "overrides") else {
        // ALREADY CONVERGED: an Added override's reverted state is "no
        // override" — the section being gone satisfies it (an earlier
        // partial revert removed our line and pruned the section). Not
        // drift: stay silent so the drift-skip keep gate can converge.
        if rec.original.is_none() {
            return;
        }
        warnings.push(drifted(format!(
            "overrides section is gone; `{key}` not removed"
        )));
        return;
    };
    let end = overrides_end(lines, start, end);
    // First pass: locate our line + count the other entries (the section is
    // pruned only when ours was the last one).
    let mut ours_at = None;
    let mut others = 0usize;
    for (i, line) in lines.iter().enumerate().take(end).skip(start + 1) {
        if let Some((k, repr, rest)) = parse_key_line(line, 2) {
            if k == key && ours_at.is_none() {
                ours_at = Some((i, repr, rest));
            } else {
                others += 1;
            }
        }
    }
    let Some((idx, repr, rest)) = ours_at else {
        // ALREADY CONVERGED: an Added override's reverted state is "no
        // override" — an earlier partial revert already removed our line.
        if rec.original.is_none() {
            return;
        }
        warnings.push(drifted(format!("overrides entry `{key}` no longer exists")));
        return;
    };
    // ALREADY CONVERGED: a takeover entry already restored to the user's
    // recorded pin. Not drift.
    if rec.original.as_ref().and_then(Value::as_str) == Some(rest) {
        return;
    }
    let ours = Some(rest) == rec.new.as_ref().and_then(Value::as_str)
        || parse_vendor_path(rest).is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid);
    if !ours {
        warnings.push(drifted(format!(
            "overrides entry `{key}` was changed since vendoring ({rest}); left alone"
        )));
        return;
    }
    // A takeover recorded the user's pinned value: restore it in place
    // (key + quoting preserved; the section obviously stays).
    if let Some(orig) = rec.original.as_ref().and_then(Value::as_str) {
        lines[idx] = format!("  {}: {orig}", yaml_key_like(key, repr));
        *dirty = true;
        return;
    }
    lines.remove(idx);
    *dirty = true;
    if others == 0 {
        // Ours was the last entry: drop the section header (and its blank
        // separator) too — pnpm never emits an empty overrides section.
        lines.remove(start);
        if start < lines.len() && lines[start].is_empty() {
            lines.remove(start);
        }
    }
}

fn revert_importer_dep(
    lines: &mut [String],
    rec: &WiringRecord,
    key: &str,
    entry_uuid: &str,
    registry: Option<&str>,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some((importer_key, dep)) = key.rsplit_once('|') else {
        warnings.push(drifted(format!(
            "malformed importer-dep key `{key}`; left alone"
        )));
        return;
    };
    let Some((start, end)) = section_bounds(lines, "importers") else {
        warnings.push(drifted(
            "importers section is gone; nothing to restore".to_string(),
        ));
        return;
    };
    let pair = DepPair {
        rec,
        key,
        dep,
        entry_uuid,
        registry,
        label: "importer dep",
        parse: parse_vendor_path,
    };
    let mut i = start + 1;
    while let Some(importer) = next_block(lines, i, end) {
        if importer.key == importer_key {
            return pair.restore(lines, importer.header + 1, importer.end, 6, dirty, warnings);
        }
        i = importer.end;
    }
    if let Some((header, stop)) = old_comment_block(lines, start, end, importer_key) {
        return pair.restore(lines, header + 1, stop, 6, dirty, warnings);
    }
    pair.removed(warnings);
}

/// Old writers could record a ref under a two-space comment parsed as
/// its own block. Look only below that exact header, after trying the
/// real keys (including quoted names that happen to start with `#`).
fn old_comment_block(
    lines: &[String],
    start: usize,
    end: usize,
    key: &str,
) -> Option<(usize, usize)> {
    if !key.starts_with('#') {
        return None;
    }
    let at = (start + 1..end).find(|&at| {
        let line = &lines[at];
        line.starts_with("  #") && parse_key_line(line, 2).is_some_and(|(k, _, _)| k == key)
    })?;
    let stop = (at + 1..end)
        .find(|&i| !lines[i].starts_with("    "))
        .unwrap_or(end);
    Some((at, stop))
}

/// One recorded `specifier:` / `version:` pair to restore: a v9 importer
/// dep or a legacy 6.0 root dep.
pub(super) struct DepPair<'a> {
    pub(super) rec: &'a WiringRecord,
    pub(super) key: &'a str,
    pub(super) dep: &'a str,
    pub(super) entry_uuid: &'a str,
    /// The registry version, given when a record with no original is
    /// replayed after the revert's sweep of unrecorded references: such a
    /// record is done once its `version:` is back on it.
    pub(super) registry: Option<&'a str>,
    /// Warning prefix (`importer dep` / `root dep`).
    pub(super) label: &'a str,
    /// The ownership parse: [`parse_vendor_path`], or for pnpm <= 8 locks
    /// [`super::path::parse_vendor_path_or_machine_absolute`].
    pub(super) parse: fn(&str) -> Option<super::path::VendorPathParts>,
}

impl DepPair<'_> {
    fn removed(&self, warnings: &mut Vec<VendorWarning>) {
        warnings.push(removed(format!(
            "{} `{}` no longer exists; nothing to restore",
            self.label, self.key
        )));
    }

    /// Restore the pair of the `dep` entry at `indent` in `[start, end)`
    /// ([`dep_entries`]); a missing entry is "removed".
    pub(super) fn restore(
        &self,
        lines: &mut [String],
        start: usize,
        end: usize,
        indent: usize,
        dirty: &mut bool,
        warnings: &mut Vec<VendorWarning>,
    ) {
        let (rec, key, label) = (self.rec, self.key, self.label);
        let entry = dep_entries(lines, start, end, indent).find(|e| e.dep == self.dep);
        let Some((Some((si, live_spec)), Some((vi, live_ver)))) = entry.map(|e| (e.spec, e.ver))
        else {
            return self.removed(warnings);
        };
        // ALREADY CONVERGED: both fields already equal the recorded
        // pre-vendor original — an earlier partial revert (or the user, by
        // hand) already restored this record. Not drift: stay silent so the
        // drift-skip keep gate can converge.
        fn field<'v>(v: Option<&'v Value>, f: &str) -> Option<&'v str> {
            v.and_then(|v| v.get(f)).and_then(Value::as_str)
        }
        let original = rec.original.as_ref();
        let converged = match original {
            Some(_) => {
                field(original, "specifier") == Some(live_spec)
                    && field(original, "version") == Some(live_ver)
            }
            // Back on the registry release, where the sweep puts it. A
            // specifier still on the tarball is the still-wired guard's.
            None => self.registry == Some(live_ver),
        };
        if converged {
            return;
        }
        let ours = field(rec.new.as_ref(), "version") == Some(live_ver)
            || (self.parse)(live_ver).is_some_and(|p| p.eco == "npm" && p.uuid == self.entry_uuid);
        if !ours {
            return warnings.push(revert::re_resolved(
                format_args!("{label} `{key}`"),
                Some(live_ver),
            ));
        }
        if original.is_none() {
            return warnings.push(drifted(format!(
                "{label} `{key}` has no recorded pre-vendor original; left as-is \
                 (re-run `pnpm install` to re-resolve it)"
            )));
        }
        let (Some(orig_spec), Some(orig_ver)) =
            (field(original, "specifier"), field(original, "version"))
        else {
            return warnings.push(drifted(format!("{label} `{key}` original is malformed")));
        };
        let pad = " ".repeat(indent + 2);
        lines[si] = format!("{pad}specifier: {orig_spec}");
        lines[vi] = format!("{pad}version: {orig_ver}");
        *dirty = true;
    }
}

/// Restore a rekeyed packages/snapshots block: locate the block by the NEW
/// key (from `rec.new`'s first line), verify ownership, splice the original
/// lines back — merged with any dependency ref ANOTHER entry rewrote inside
/// the block since (#830, [`merge_live_dep_refs`]). `parse` is the
/// ownership parse, as on [`DepPair::parse`].
#[allow(clippy::too_many_arguments)]
pub(super) fn revert_block(
    lines: &mut Vec<String>,
    rec: &WiringRecord,
    key: &str,
    section: &str,
    entry_uuid: &str,
    parse: fn(&str) -> Option<super::path::VendorPathParts>,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let new_lines = rec.new.as_ref().and_then(value_lines);
    let Some(new_lines) = new_lines else {
        warnings.push(drifted(format!(
            "record for `{key}` has no `new` fragment; left alone"
        )));
        return;
    };
    let Some((new_key, _repr, _rest)) = new_lines.first().and_then(|l| parse_key_line(l, 2)) else {
        warnings.push(drifted(format!(
            "record for `{key}` has a malformed fragment"
        )));
        return;
    };
    let Some((start, end)) = section_bounds(lines, section) else {
        warnings.push(drifted(format!(
            "{section} section is gone; `{key}` not restored"
        )));
        return;
    };
    let block = block_headers(lines, (start, end)).find(|b| b.key == new_key);
    if let Some(block) = block {
        // Ours iff the live block is exactly what we wrote, or its key still
        // points into OUR uuid dir (a re-serialized but unmoved entry): v9's
        // `name@file:<path>` or legacy's bare `file:<path>`.
        let live = &lines[block.header..block.end];
        let path = new_key.rsplit_once("@file:").map_or(new_key, |(_, p)| p);
        let key_is_ours = parse(path).is_some_and(|v| v.eco == "npm" && v.uuid == entry_uuid);
        if live != new_lines && !key_is_ours {
            warnings.push(drifted(format!(
                "{section} entry `{new_key}` was changed since vendoring; left alone"
            )));
            return;
        }
        let Some(original) = rec.original.as_ref().and_then(value_lines) else {
            warnings.push(drifted(format!(
                "{section} entry `{key}` has no recorded pre-vendor original; left as-is \
                 (re-run `pnpm install` to re-resolve it)"
            )));
            return;
        };
        let saved = owned_fragment(&original, &new_lines);
        let recorded = recorded_prefix(live, saved);
        let restored = merge_live_dep_refs(&original, &new_lines, recorded);
        let stop = block.header + recorded.len();
        // Legacy's bare `file:` rekey moved the block across the `/` vs
        // `file:` sort boundary, so it goes back to its byte-sorted place
        // (byte-identity with the pre-vendor lock); v9 rekeys in place.
        if !new_key.starts_with("file:") {
            lines.splice(block.header..stop, restored);
        } else if let Some(orig_key) = original.first().and_then(|l| parse_key_line(l, 2)) {
            let mut restored = restored;
            let trailer = if stop == block.end {
                None
            } else if block_headers(lines, (block.header, end))
                .all(|b| lines[b.header].starts_with("  #"))
            {
                Some(lines.split_off(stop))
            } else {
                // A later package now follows the old fragment. Keep
                // intervening fields with the package they belong to.
                restored.extend_from_slice(&lines[stop..block.end]);
                None
            };
            let result = swap_block_sorted(lines, section, new_key, orig_key.0, &restored);
            if let Some(trailer) = trailer {
                lines.extend(trailer);
            }
            if result.is_err() {
                warnings.push(drifted(format!(
                    "{section} entry `{new_key}` vanished mid-restore; left alone"
                )));
                return;
            }
        } else {
            warnings.push(drifted(format!(
                "{section} entry `{key}` original is malformed"
            )));
            return;
        }
        *dirty = true;
        return;
    }
    // ALREADY CONVERGED: an earlier partial revert restored this record —
    // the splice rekeys the block back to its pre-vendor key, so the
    // recorded `file:` key no longer matches while the original block is
    // live (up to the dependency refs the merge kept). Not drift: stay
    // silent so the drift-skip keep gate can converge instead of keeping
    // the artifacts forever.
    if let Some(orig) = rec.original.as_ref().and_then(value_lines) {
        if block_headers(lines, (start, end))
            .any(|b| same_modulo_dep_refs(recorded_prefix(&lines[b.header..b.end], &orig), &orig))
        {
            return;
        }
    }
    warnings.push(removed(format!(
        "{section} entry `{new_key}` no longer exists; nothing to restore"
    )));
}

/// The dependency-ref records of a pnpm dialect ([`PnpmDialect::dep_refs`]):
/// one per dependent that resolved the vendored package.
#[derive(Clone, Copy)]
struct DepRefs<'a> {
    /// The `WiringRecord.kind`.
    kind: &'static str,
    /// The section whose blocks hold the refs.
    section: &'static str,
    /// Warning prefix (`snapshot ref` / `dep ref`).
    label: &'static str,
    /// The record key's name in the malformed-key warning.
    noun: &'static str,
    dep_maps_only: bool,
    parse: fn(&str) -> Option<super::path::VendorPathParts>,
    /// As [`DepPair::registry`].
    registry: Option<&'a str>,
}

/// A section's blocks by key, as `[header, end)` line ranges. Valid while
/// lines are only replaced in place.
struct RefBlocks {
    bounds: Option<(usize, usize)>,
    by_key: HashMap<String, (usize, usize)>,
}

impl RefBlocks {
    fn of(lines: &[String], section: &str) -> Self {
        let bounds = section_bounds(lines, section);
        let mut by_key = HashMap::new();
        if let Some(bounds) = bounds {
            for block in block_headers(lines, bounds) {
                // A repeated key reads as its first block, as a scan does.
                by_key
                    .entry(block.key.to_owned())
                    .or_insert((block.header, block.end));
            }
        }
        Self { bounds, by_key }
    }
}

impl DepRefs<'_> {
    /// These records' restore once the revert's sweep has run: one with
    /// no original is done when its reference is back on `version`.
    fn swept(self, version: Option<&str>) -> DepRefs<'_> {
        DepRefs {
            registry: version,
            ..self
        }
    }

    /// Restore one dependent's ref to this entry. The record is keyed by
    /// the dependent's block key AT VENDOR TIME, which a later vendor or
    /// revert of the dependent itself rekeys (`debug@4.3.4` ⇄
    /// `debug@file:…`): when that key is gone, the ref is found in the
    /// block that names the same package under its other key (#830,
    /// [`ref_record_blocks`]).
    fn restore(
        &self,
        lines: &mut [String],
        blocks: &RefBlocks,
        rec: &WiringRecord,
        entry_uuid: &str,
        dirty: &mut bool,
        warnings: &mut Vec<VendorWarning>,
    ) {
        let Some(key) = rec.key.as_deref() else {
            warnings.push(drifted(format!(
                "wiring record in {PNPM_LOCK} has no key; left alone"
            )));
            return;
        };
        let Some((block_key, dep)) = key.rsplit_once('|') else {
            warnings.push(drifted(format!(
                "malformed {} key `{key}`; left alone",
                self.noun
            )));
            return;
        };
        let Some((start, end)) = blocks.bounds else {
            warnings.push(drifted(format!(
                "{} section is gone; nothing to restore",
                self.section
            )));
            return;
        };
        let target = DepRef {
            rec,
            key,
            dep,
            entry_uuid,
            registry: self.registry,
            label: self.label,
            dep_maps_only: self.dep_maps_only,
            parse: self.parse,
        };
        let candidates = match blocks.by_key.get(block_key) {
            Some(&block) => vec![block],
            None => ref_record_blocks(lines, start, end, block_key),
        };
        for (header, block_end) in candidates {
            if target.restore_in(lines, header, block_end, dirty, warnings) {
                return;
            }
        }
        warnings.push(removed(format!(
            "{} `{key}` no longer exists; nothing to restore",
            self.label
        )));
    }
}

/// The `[header, end)` ranges a dependency-ref record keyed by `block_key`
/// may live in: that block itself, else (it was rekeyed since) every block
/// naming the same package ([`key_package_leaves`]).
fn ref_record_blocks(
    lines: &[String],
    start: usize,
    end: usize,
    block_key: &str,
) -> Vec<(usize, usize)> {
    let blocks = || block_headers(lines, (start, end));
    if let Some(block) = blocks().find(|b| b.key == block_key) {
        return vec![(block.header, block.end)];
    }
    if let Some(range) = old_comment_block(lines, start, end, block_key) {
        return vec![range];
    }
    let leaves = key_package_leaves(block_key);
    blocks()
        .filter(|b| key_package_leaves(b.key).iter().any(|l| leaves.contains(l)))
        .map(|b| (b.header, b.end))
        .collect()
}

/// The package a packages/snapshots key names, as its vendored tarball
/// leaves ([`tgz_rel_leaf`]): from the embedded vendor path of a `file:`
/// key, else from a registry key in every dialect's spelling (`name@ver`,
/// `/name@ver`, `/name/ver` — the misparses never equal a real leaf).
/// Peer-suffixed keys match nothing, and are never rekeyed anyway.
fn key_package_leaves(key: &str) -> Vec<String> {
    let path = key.rsplit_once("@file:").map_or(key, |(_, p)| p);
    if let Some(p) = parse_vendor_path(path) {
        return if p.eco == "npm" {
            vec![p.leaf]
        } else {
            Vec::new()
        };
    }
    let bare = key.strip_prefix('/').unwrap_or(key);
    [bare.rsplit_once('@'), bare.rsplit_once('/')]
        .into_iter()
        .flatten()
        .filter(|(name, version)| !name.is_empty() && !version.is_empty())
        .map(|(name, version)| tgz_rel_leaf(name, version))
        .collect()
}

/// One recorded dependency ref to restore (a v9 snapshot ref or a legacy
/// packages dep ref).
struct DepRef<'a> {
    rec: &'a WiringRecord,
    key: &'a str,
    dep: &'a str,
    entry_uuid: &'a str,
    /// As [`DepPair::registry`].
    registry: Option<&'a str>,
    /// Warning prefix (`snapshot ref` / `dep ref`).
    label: &'a str,
    /// Only look inside `dependencies:` / `optionalDependencies:` maps (the
    /// legacy edit's scope; the v9 edit rewrites any 6-space key).
    dep_maps_only: bool,
    /// The ownership parse: [`parse_vendor_path`], or for pnpm <= 8 locks
    /// [`super::path::parse_vendor_path_or_machine_absolute`].
    parse: fn(&str) -> Option<super::path::VendorPathParts>,
}

impl DepRef<'_> {
    /// Restore the ref inside the block `[header, end)`. `false` when the
    /// block has no such ref line (the caller tries the next candidate).
    fn restore_in(
        &self,
        lines: &mut [String],
        header: usize,
        end: usize,
        dirty: &mut bool,
        warnings: &mut Vec<VendorWarning>,
    ) -> bool {
        let at = if self.dep_maps_only {
            dep_map_refs(&lines[header..end])
                .into_iter()
                .find(|&(_, d, _, _)| d == self.dep)
                .map(|(i, ..)| header + i)
        } else {
            (header + 1..end)
                .find(|&k| parse_key_line(&lines[k], 6).is_some_and(|(d, _, _)| d == self.dep))
        };
        let Some(k) = at else {
            return false;
        };
        let Some((_, _, rest)) = parse_key_line(&lines[k], 6) else {
            return false;
        };
        let rec = self.rec;
        // ALREADY CONVERGED: the live ref already equals the recorded
        // pre-vendor original — an earlier partial revert (or the user, by
        // hand) already restored it. Not drift. With no original recorded
        // it is the registry version, where the sweep put it.
        let original = rec.original.as_ref().and_then(Value::as_str);
        if original.or(self.registry) == Some(rest) {
            return true;
        }
        let written = rec
            .new
            .as_ref()
            .and_then(|v| v.as_str().or_else(|| v.get("version")?.as_str()));
        let ours = Some(rest) == written
            || (self.parse)(rest).is_some_and(|p| p.eco == "npm" && p.uuid == self.entry_uuid);
        if !ours {
            warnings.push(revert::re_resolved(
                format_args!("{} `{}`", self.label, self.key),
                Some(rest),
            ));
            return true;
        }
        let Some(original) = original else {
            warnings.push(drifted(format!(
                "{} `{}` has no recorded pre-vendor original; left as-is",
                self.label, self.key
            )));
            return true;
        };
        lines[k] = format!("      {}: {original}", yaml_key(self.dep));
        *dirty = true;
        true
    }
}

/// `(index, dep, repr, value)` for each ref line of a packages/snapshots
/// `block` (header first) inside a 4-space `dependencies:` /
/// `optionalDependencies:` map — the resolution maps the ref edits rewrite
/// (`peerDependencies` holds ranges, `transitivePeerDependencies` a list).
fn dep_map_refs(block: &[String]) -> Vec<(usize, &str, &str, &str)> {
    let mut refs = Vec::new();
    let mut in_dep_map = false;
    for (i, line) in block.iter().enumerate().skip(1) {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some((field, _repr, rest)) = parse_key_line(line, 4) {
            in_dep_map = workspace::strip_comment(rest).trim().is_empty()
                && matches!(field, "dependencies" | "optionalDependencies");
            continue;
        }
        if in_dep_map {
            if let Some((dep, repr, value)) = parse_key_line(line, 6) {
                refs.push((i, dep, repr, value));
            }
        }
    }
    refs
}

/// The block a rekeyed packages/snapshots record restores (#830): its
/// recorded pre-vendor `original`, except a dependency ref whose `live`
/// value moved off what this entry wrote (`new`) — another entry's vendor
/// or revert rewrote it since (a vendored parent's child, vendored or
/// unwound on its own) — keeps that live value, so the lock stays
/// resolvable whichever entry is unwound first. With `live == new` this is
/// `original` verbatim.
fn merge_live_dep_refs(original: &[String], new: &[String], live: &[String]) -> Vec<String> {
    let values = |block| -> HashMap<&str, &str> {
        dep_map_refs(block)
            .into_iter()
            .map(|(_, dep, _, value)| (dep, value))
            .collect()
    };
    let (new_refs, live_refs) = (values(new), values(live));
    let mut merged = original.to_vec();
    for (i, dep, repr, value) in dep_map_refs(original) {
        let Some(&live_value) = live_refs.get(dep) else {
            continue;
        };
        if new_refs.get(dep) != Some(&live_value) && live_value != value {
            merged[i] = format!("      {}: {live_value}", yaml_key_like(dep, repr));
        }
    }
    merged
}

fn low_comment(line: &str) -> bool {
    !line.starts_with("    ") && line.trim_start().starts_with('#')
}

/// Dropping a final field can strand its low-indented heading outside
/// the rebuilt entry. Keep those comments inside, above our version,
/// so the next block scan includes them exactly once.
pub(super) fn keep_comments_in_entry(lines: &mut [String]) {
    let trailing = lines
        .iter()
        .rev()
        .take_while(|line| low_comment(line))
        .count();
    if trailing != 0 {
        if let Some(at) = lines
            .iter()
            .position(|line| line.starts_with("    version: "))
        {
            lines[at..].rotate_right(trailing);
        }
    }
}

/// A second patch can see fields after a comment where the first
/// writer stopped. Its new key still restores the first original.
/// A comment above a field the original includes was added later:
/// cutting there would duplicate the field on revert.
fn owned_fragment<'a>(original: &[String], saved: &'a [String]) -> &'a [String] {
    if !saved.iter().any(|line| low_comment(line)) {
        return saved;
    }

    // A ref can change value, and the same name can occur in different
    // maps. Match the whole path and spend each original key only once.
    fn fields(lines: &[String]) -> impl Iterator<Item = (usize, Vec<(usize, &str)>)> {
        let mut path: Vec<(usize, &str)> = Vec::new();
        lines
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(move |(at, line)| {
                let depth = indent_of(line);
                let text = line.trim_start();
                if depth < 4 || text.is_empty() || text.starts_with('#') {
                    return None;
                }
                let name = parse_key_line(line, depth).map_or(text, |(key, _, _)| key);
                while path.last().is_some_and(|(d, _)| *d >= depth) {
                    path.pop();
                }
                path.push((depth, name));
                Some((at, path.clone()))
            })
    }
    let mut expected: HashSet<_> = fields(original).map(|(_, path)| path).collect();
    // Replacing the resolution writes version, and in legacy locks, name.
    if expected.contains(&[(4, "resolution")][..]) {
        expected.insert(vec![(4, "version")]);
        if saved
            .first()
            .and_then(|line| parse_key_line(line, 2))
            .is_some_and(|(key, _, _)| key.starts_with("file:"))
        {
            expected.insert(vec![(4, "name")]);
        }
    }
    let last = fields(saved)
        .filter_map(|(at, path)| expected.remove(&path).then_some(at))
        .last()
        .unwrap_or(0);
    let Some(offset) = saved[last + 1..].iter().position(|line| low_comment(line)) else {
        return saved;
    };
    let at = last + 1 + offset;
    let prefix = &saved[..at];
    // The blank inserted by an older rekey belongs to the comment.
    if prefix.last().is_some_and(String::is_empty) {
        &prefix[..prefix.len() - 1]
    } else {
        prefix
    }
}

/// A comment less indented than a field stopped the old block reader.
/// Prefer its recorded boundary. If pnpm reflowed the entry, look for
/// the last field we wrote before taking a comment as the boundary.
fn recorded_prefix<'a>(live: &'a [String], saved: &[String]) -> &'a [String] {
    let tail = live.get(saved.len()..).unwrap_or_default();
    let after_blank = usize::from(tail.first().is_some_and(String::is_empty));
    if tail.get(after_blank).is_some_and(|line| low_comment(line))
        && same_modulo_dep_refs(&live[..saved.len()], saved)
    {
        &live[..saved.len()]
    } else if live == saved {
        live
    } else {
        owned_fragment(saved, live)
    }
}

/// Are two blocks equal up to their dependency-ref VALUES (what
/// [`merge_live_dep_refs`] may change)?
fn same_modulo_dep_refs(a: &[String], b: &[String]) -> bool {
    let (refs_a, refs_b) = (dep_map_refs(a), dep_map_refs(b));
    a.len() == b.len()
        && refs_a.len() == refs_b.len()
        && refs_a
            .iter()
            .zip(&refs_b)
            .all(|(x, y)| x.0 == y.0 && x.1 == y.1)
        && a.iter()
            .zip(b)
            .enumerate()
            .all(|(i, (x, y))| x == y || refs_a.iter().any(|r| r.0 == i))
}

/// Point the dependency references that still resolve through `uuid`'s
/// artifact back at the registry release `name@version`, whether or not
/// vendoring recorded them; `true` when a line changed.
///
/// The wiring records one edit per dependent that existed at vendor time.
/// A package or workspace importer added since has its reference to the
/// overridden dependency written by pnpm as the `file:` spec, with no
/// record to replay; left in place it names an entry the restore just
/// rekeyed away, and pnpm rejects the lock ("Broken lockfile: no entry
/// for …"). Runs only once the registry entry is back in `packages:`, so a
/// reference is never pointed at an entry the lock does not hold.
///
/// An importer's `specifier:` goes back to the range its own
/// `package.json` declares, which is what pnpm compares it with. One whose
/// range cannot be read is left alone and named in `stranded`.
async fn restore_unrecorded_refs(
    dialect: PnpmDialect,
    lines: &mut [String],
    (name, version): (&str, &str),
    uuid: &str,
    project_root: &Path,
    stranded: &mut Vec<String>,
) -> bool {
    type Parse = fn(&str) -> Option<super::path::VendorPathParts>;
    let ours = |parse: Parse| {
        move |value: &str| {
            parse(unquote_value(value)).is_some_and(|p| p.eco == "npm" && p.uuid == uuid)
        }
    };
    let has_entry = |lines: &[String], key: &str| {
        section_blocks(lines, section_bounds(lines, "packages")).any(|block| block.key == key)
    };
    match dialect {
        PnpmDialect::Modern => {
            if !has_entry(&*lines, &format!("{name}@{version}")) {
                return false;
            }
            let ours = ours(parse_vendor_path);
            let refs = restore_dep_map_refs(lines, "snapshots", name, version, false, &ours);
            let importers =
                restore_importer_refs(lines, name, version, &ours, project_root, stranded).await;
            refs || importers
        }
        PnpmDialect::Legacy => {
            let keys = [format!("/{name}/{version}"), format!("/{name}@{version}")];
            if !keys.iter().any(|key| has_entry(&*lines, key)) {
                return false;
            }
            let ours = ours(super::path::parse_vendor_path_or_machine_absolute);
            restore_dep_map_refs(lines, "packages", name, version, true, &ours)
        }
    }
}

/// Rewrite every `name: <ours>` reference line of `section`'s blocks to
/// `name: version`. With `dep_maps_only`, only inside a block's
/// `dependencies:` / `optionalDependencies:` maps (the legacy edit's
/// scope); otherwise any 6-space key, as the v9 edit rewrites them.
fn restore_dep_map_refs(
    lines: &mut [String],
    section: &str,
    name: &str,
    version: &str,
    dep_maps_only: bool,
    ours: &impl Fn(&str) -> bool,
) -> bool {
    let Some((start, end)) = section_bounds(lines, section) else {
        return false;
    };
    let mut changed = false;
    let mut in_dep_map = !dep_maps_only;
    for line in lines[start + 1..end].iter_mut() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if dep_maps_only {
            if parse_key_line(line, 2).is_some() {
                in_dep_map = false;
                continue;
            }
            if let Some((field, _repr, rest)) = parse_key_line(line, 4) {
                in_dep_map =
                    rest.is_empty() && matches!(field, "dependencies" | "optionalDependencies");
                continue;
            }
        }
        if !in_dep_map {
            continue;
        }
        let Some((dep, repr, rest)) = parse_key_line(line, 6) else {
            continue;
        };
        if dep != name || !ours(rest) {
            continue;
        }
        // Built before the splice below: `dep`/`repr` borrow `*line`.
        let restored = format!("      {}: {version}", yaml_key_like(dep, repr));
        *line = restored;
        changed = true;
    }
    changed
}

/// The importer half of [`restore_unrecorded_refs`]: every importer dep
/// entry of `name` whose `version:` is still ours gets the registry
/// `version` and the range the importer's `package.json` declares for it.
async fn restore_importer_refs(
    lines: &mut [String],
    name: &str,
    version: &str,
    ours: &impl Fn(&str) -> bool,
    project_root: &Path,
    stranded: &mut Vec<String>,
) -> bool {
    let Some((start, end)) = section_bounds(lines, "importers") else {
        return false;
    };
    // (importer key, dependency map, specifier line, version line).
    let mut found: Vec<(String, String, usize, usize)> = Vec::new();
    let mut i = start + 1;
    while let Some(importer) = next_block(lines, i, end) {
        for entry in dep_entries(lines, importer.header + 1, importer.end, 6) {
            let (Some((si, _)), Some((vi, ver))) = (entry.spec, entry.ver) else {
                continue;
            };
            if entry.dep != name || !ours(ver) {
                continue;
            }
            // The 4-space header the entry sits under names the map.
            let map = lines[importer.header + 1..si.min(vi)]
                .iter()
                .rev()
                .filter(|l| !l.trim_start().starts_with('#'))
                .find_map(|l| parse_key_line(l, 4).map(|(field, _, _)| field.to_string()))
                .unwrap_or_default();
            found.push((importer.key.clone(), map, si, vi));
        }
        i = importer.end;
    }
    let mut changed = false;
    for (importer, map, si, vi) in found {
        let declared = importer_manifest(project_root, &importer)
            .await
            .and_then(|manifest| Some(manifest.get(&map)?.get(name)?.as_str()?.to_string()))
            // A range or tag, not another protocol's spec: only those lock
            // to the registry entry being restored.
            .filter(|spec| !spec.is_empty() && !spec.contains([':', '/']));
        match declared {
            Some(spec) => {
                lines[si] = format!("        specifier: {}", yaml_value(&spec));
                lines[vi] = format!("        version: {version}");
                changed = true;
            }
            None => stranded.push(format!(
                "importer `{importer}` depends on {name} through the vendored tarball, and \
                 its {PACKAGE_JSON} declares no registry range for it under `{map}` to put back"
            )),
        }
    }
    changed
}

/// The `package.json` of the workspace importer `importer` (a lock key: a
/// directory relative to the lock). Only one inside the project is read.
async fn importer_manifest(project_root: &Path, importer: &str) -> Option<Value> {
    Some(ImporterManifest::read(project_root, importer).await?.doc)
}

// ─────────────── dependency lines that name the artifact ───────────────

/// The `package.json` maps pnpm installs an importer's dependencies from.
const MANIFEST_DEP_MAPS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// An importer's `package.json`, held to restore or move the dependency
/// lines that install from a vendored tarball by its path.
///
/// Vendoring wires a package through an override and leaves every
/// importer's own dependency line alone. pnpm 8 to 10 do not: `pnpm
/// update` saves the specifier it resolved, and for an overridden direct
/// dependency that is the override's target. The line then reads
/// `file:.socket/vendor/npm/<uuid>/<leaf>` (re-relativized for a workspace
/// member, machine-absolute on pnpm 8), as the lock's importer
/// `specifier:` does, and pnpm installs through it. An undo or a newer
/// patch that deleted that uuid's directory around the line left every
/// later `pnpm install` failing on the missing tarball (#2756).
struct ImporterManifest {
    /// The lock's importer key: `.` for the root, else its directory.
    importer: String,
    bytes: Vec<u8>,
    doc: Value,
}

/// One dependency line of an [`ImporterManifest`] that installs from a
/// vendored npm tarball.
struct SavedLine {
    map: &'static str,
    dep: String,
    value: String,
    artifact: VendorPathParts,
    /// The path is machine-absolute, as pnpm 8 and 9.0.0 to 9.0.4 save it,
    /// not anchored at this project's root from the importer's directory.
    /// Such a path can name another checkout's store, under the same uuid
    /// (a patch has one uuid everywhere), so it is this project's only on
    /// further evidence: the ledger's record of the dependency, or the
    /// lock's override.
    absolute: bool,
}

impl ImporterManifest {
    /// Read the manifest of `importer`. Only one inside the project that
    /// parses is returned: an absent or unreadable one names nothing.
    async fn read(project_root: &Path, importer: &str) -> Option<Self> {
        let dir = match importer {
            "." => project_root.to_path_buf(),
            _ => {
                let inside = importer.split('/').all(|segment| {
                    !matches!(segment, "" | "." | "..") && !segment.contains(['\\', ':'])
                });
                if !inside {
                    return None;
                }
                project_root.join(importer)
            }
        };
        let bytes = read_regular_to_bytes(&dir.join(PACKAGE_JSON)).await.ok()?;
        let doc = parse_json_manifest(&bytes).ok()?;
        Some(Self {
            importer: importer.to_string(),
            bytes,
            doc,
        })
    }

    /// The file's path relative to the project root, `/`-separated.
    fn rel(&self) -> String {
        match self.importer.as_str() {
            "." => PACKAGE_JSON.to_string(),
            dir => format!("{dir}/{PACKAGE_JSON}"),
        }
    }

    /// Whether a workspace member's file is reached through a symlinked
    /// directory or is a link itself. Such a manifest is read but never
    /// written: the link's target may lie outside the project. The root's
    /// is the file the override is written to already. A level that cannot
    /// be probed counts as linked: a writer fails closed.
    fn linked(&self, project_root: &Path) -> bool {
        self.importer != "."
            && !matches!(
                crate::utils::containment::try_linked_level(
                    project_root,
                    &project_root.join(self.rel())
                ),
                Ok(None)
            )
    }

    /// The dependency lines that install from a vendored npm tarball, in
    /// file order.
    fn saved_lines(&self) -> Vec<SavedLine> {
        saved_lines(&self.doc, &self.importer)
    }

    /// Set the value of `dep` under `map`; both exist (they were read from
    /// this document).
    fn set(&mut self, map: &str, dep: &str, value: &str) {
        set_dependency(&mut self.doc, map, dep, value);
    }
}

/// [`ImporterManifest::saved_lines`] over the parsed manifest `doc` of
/// `importer`.
fn saved_lines(doc: &Value, importer: &str) -> Vec<SavedLine> {
    let base = match importer {
        "." => "",
        dir => dir,
    };
    let mut found = Vec::new();
    for map in MANIFEST_DEP_MAPS {
        let Some(deps) = doc.get(map).and_then(Value::as_object) else {
            continue;
        };
        for (dep, value) in deps {
            let Some(value) = value.as_str() else {
                continue;
            };
            // Root-anchored from the importer's directory, as the lock's
            // importer `specifier:` is; else the machine-absolute spelling.
            // A relative path that does not reach the root's store names
            // another one (a member's own `.socket/vendor`, a sibling
            // checkout's) and is never claimed.
            let (artifact, absolute) = match parse_vendor_path_from(base, value) {
                Some(parts) => (Some(parts), false),
                None if parse_vendor_path(value).is_some() => (None, false),
                None => (parse_vendor_path_or_machine_absolute(value), true),
            };
            if let Some(artifact) = artifact.filter(|parts| parts.eco == "npm") {
                found.push(SavedLine {
                    map,
                    dep: dep.clone(),
                    value: value.to_string(),
                    artifact,
                    absolute,
                });
            }
        }
    }
    found
}

fn set_dependency(doc: &mut Value, map: &str, dep: &str, value: &str) {
    if let Some(slot) = doc.get_mut(map).and_then(|deps| deps.get_mut(dep)) {
        *slot = Value::String(value.to_string());
    }
}

/// The importers whose `package.json` can hold a saved line for the
/// package `name`: the root, then each importer of the lock's project
/// document that lists `name` among its own dependencies (pnpm saves the
/// line where the dependency is declared). A legacy lock holds the root
/// only (its workspace shape is refused).
fn importers_of(lines: Option<&[String]>, dialect: PnpmDialect, name: &str) -> Vec<String> {
    let mut importers = vec![".".to_string()];
    let section = lines
        .filter(|_| dialect != PnpmDialect::Legacy)
        .and_then(|lines| Some((lines, section_bounds(lines, "importers")?)));
    if let Some((lines, (start, end))) = section {
        let mut i = start + 1;
        while let Some(importer) = next_block(lines, i, end) {
            i = importer.end;
            if importer.key != "."
                && dep_entries(lines, importer.header + 1, importer.end, 6)
                    .any(|entry| entry.dep == name)
            {
                importers.push(importer.key);
            }
        }
    }
    importers
}

/// Whether the machine-absolute `file:` path `value` names a vendor store
/// under `project_root` itself, as the two resolve on this machine.
fn resolves_to_project(project_root: &Path, value: &str) -> bool {
    let value = value.trim();
    let path = value
        .strip_prefix("file:")
        .unwrap_or(value)
        .replace('\\', "/");
    let Some(at) = path.rfind("/.socket/vendor/") else {
        return false;
    };
    match (
        std::fs::canonicalize(&path[..at]),
        std::fs::canonicalize(project_root),
    ) {
        (Ok(named), Ok(root)) => named == root,
        _ => false,
    }
}

/// A saved line to put back: `dep` under `map` gets the `specifier` the
/// lock held for it before vendoring.
struct LineRestore {
    map: &'static str,
    dep: String,
    specifier: String,
}

/// What a revert of `entry` does about the dependency lines that install
/// from its tarball ([`ImporterManifest`]).
#[derive(Default)]
struct SavedLineRestores {
    /// Each manifest with a line to put back.
    restores: Vec<(ImporterManifest, Vec<LineRestore>)>,
    /// The lines with nothing to put back, as a refusal names them.
    stranded: Vec<String>,
}

impl SavedLineRestores {
    /// Read the manifest of each of `importers` for the lines that install
    /// from `entry`'s tarball, and pair each with the specifier `entry`
    /// recorded for that importer's dependency.
    async fn plan(
        project_root: &Path,
        importers: &[String],
        dialect: PnpmDialect,
        entry: &VendorEntry,
    ) -> Self {
        let mut plan = Self::default();
        let artifact = parse_vendor_path(&entry.artifact.path);
        for importer in importers {
            let Some(manifest) = ImporterManifest::read(project_root, importer).await else {
                continue;
            };
            // A line that names the release's tarball in this project's
            // store is the entry's, under its uuid or one it replaced (a
            // line an earlier release left behind a re-vendor).
            let lines: Vec<SavedLine> = manifest
                .saved_lines()
                .into_iter()
                .filter(|line| {
                    artifact
                        .as_ref()
                        .is_some_and(|a| a.leaf == line.artifact.leaf)
                })
                .collect();
            if lines.is_empty() {
                continue;
            }
            let rel = manifest.rel();
            let linked = manifest.linked(project_root);
            let mut restores = Vec::new();
            for line in lines {
                let record = dialect.recorded_specifier(entry, importer, line.map, &line.dep);
                // An absolute path is the entry's only where the ledger
                // recorded this very dependency as wired (whether or not
                // its specifier can be put back), or where it resolves to
                // this project's own root on this machine.
                if line.absolute
                    && record.is_none()
                    && !resolves_to_project(project_root, &line.value)
                {
                    continue;
                }
                match record.flatten().filter(|_| !linked) {
                    Some(specifier) => restores.push(LineRestore {
                        map: line.map,
                        dep: line.dep,
                        specifier,
                    }),
                    None => {
                        let why = match linked {
                            true => "the file is reached through a symlink, which is not written through",
                            false => "the vendor ledger records no specifier to put back for it",
                        };
                        plan.stranded.push(format!(
                            "{rel} installs {} from the vendored tarball (`{}`: `{}`, a path \
                             `pnpm update` saves there), and {why}",
                            line.dep, line.map, line.value
                        ));
                    }
                }
            }
            if !restores.is_empty() {
                plan.restores.push((manifest, restores));
            }
        }
        plan
    }
}

impl PnpmDialect {
    /// The ledger's record of `dep` of `importer` (under `map`) as wired
    /// by `entry`: `None` when it holds none, else the specifier the lock
    /// held for the dependency before vendoring, when that can go back
    /// into a manifest. The specifier is the range the importer's
    /// `package.json` declared then, or the target of an override of the
    /// user's that applied to it, which is what `pnpm update` saves there
    /// with no vendoring at all.
    fn recorded_specifier(
        self,
        entry: &VendorEntry,
        importer: &str,
        map: &str,
        dep: &str,
    ) -> Option<Option<String>> {
        let recorded = match self {
            Self::Modern => {
                let key = format!("{importer}|{dep}");
                entry
                    .wiring
                    .iter()
                    .filter(|rec| rec.file == PNPM_LOCK && rec.kind == KIND_LOCK_IMPORTER_DEP)
                    .find(|rec| rec.key.as_deref() == Some(key.as_str()))
                    .map(|rec| {
                        let original = rec.original.as_ref()?.get("specifier")?.as_str()?;
                        Some(original.to_string())
                    })
            }
            Self::Legacy => super::pnpm_lock_legacy::recorded_root_specifier(entry, map, dep),
        }?;
        // The record holds the lock's YAML spelling of the value. The
        // ledger is a committed file: only what locks to a registry
        // release goes back into a manifest (a range or tag, an `npm:`
        // or `catalog:` specifier), never a URL, a path or a git spec.
        Some(recorded.and_then(|recorded| {
            let specifier = unquote_value(recorded.trim());
            let registry = specifier.starts_with("npm:")
                || specifier.starts_with("catalog:")
                || !specifier.contains([':', '/']);
            (!specifier.is_empty()
                && registry
                && recognize_vendor_path_anywhere(specifier).is_none())
            .then(|| specifier.to_string())
        }))
    }
}

/// A workspace member's `package.json` a vendor run rewrites, with the
/// bytes it replaces.
pub(super) struct ManifestWrite {
    /// Path relative to the project root.
    rel: String,
    new: Vec<u8>,
    original: Vec<u8>,
}

/// What a re-vendor moves saved lines by.
struct SavedLineMove<'a> {
    /// The package, and its release's tarball name.
    name: &'a str,
    leaf: &'a str,
    /// The uuid of the patch being wired.
    uuid: &'a str,
    /// The uuid the lock's `overrides:` entry named for the release until
    /// this run ([`overridden_tarball_uuid`]): the patch being replaced.
    replaced: Option<String>,
}

impl SavedLineMove<'_> {
    /// Whether this run replaces another patch's tarball of the release,
    /// the one case in which a saved line can move.
    fn replaces_a_patch(&self) -> bool {
        self.replaced
            .as_deref()
            .is_some_and(|replaced| !replaced.eq_ignore_ascii_case(self.uuid))
    }
}

/// The uuid of the vendored tarball of a release (`leaf`) that the lock's
/// `overrides:` entry `key` names. Read before a re-vendor edits the
/// entry, it is the patch being replaced; the entry is root-relative, so
/// that tarball is in this project's store.
fn overridden_tarball_uuid(lines: &[String], key: &str, leaf: &str) -> Option<String> {
    let (start, end) = section_bounds(lines, "overrides")?;
    let value = lines[start + 1..end].iter().find_map(|line| {
        parse_key_line(line, 2)
            .filter(|(entry, _, _)| *entry == key)
            .map(|(_, _, value)| value)
    })?;
    parse_vendor_path(unquote_value(value))
        .filter(|parts| parts.eco == "npm" && parts.leaf == leaf)
        .map(|parts| parts.uuid)
}

/// Move the dependency lines of the parsed manifest `doc` of `importer`
/// that install from the tarball this run replaces onto the patch being
/// wired: the same move the lock's importer `specifier:` they mirror
/// gets. Only a line that names the tarball the lock's override named
/// until this run moves, and a machine-absolute one only where it is the
/// package's own dependency line. The spelling pnpm saved is kept; only
/// the uuid level changes. Returns whether a line moved.
///
/// A line under any other uuid is left to the undo, which puts the range
/// back: a run that moved such a line with nothing else to write would
/// record an entry with no wiring.
fn move_saved_lines(doc: &mut Value, importer: &str, to: &SavedLineMove<'_>) -> bool {
    let Some(replaced) = to.replaced.as_deref() else {
        return false;
    };
    let mut moved = false;
    for line in saved_lines(doc, importer) {
        let stale = &line.artifact.uuid;
        if line.artifact.leaf != to.leaf
            || !stale.eq_ignore_ascii_case(replaced)
            || stale.eq_ignore_ascii_case(to.uuid)
            || (line.absolute && line.dep != to.name)
        {
            continue;
        }
        // The uuid level is the last occurrence: the leaf below it is the
        // release's own tarball name.
        let Some(at) = line.value.rfind(stale.as_str()) else {
            continue;
        };
        let value = format!(
            "{}{}{}",
            &line.value[..at],
            to.uuid,
            &line.value[at + stale.len()..]
        );
        set_dependency(doc, line.map, &line.dep, &value);
        moved = true;
    }
    moved
}

/// [`move_saved_lines`] over the workspace members among `importers`: the
/// rewritten manifests, to be committed with the lock. `Err` when one
/// cannot be edited in place, before anything is written.
async fn move_member_saved_lines(
    project_root: &Path,
    importers: &[String],
    to: &SavedLineMove<'_>,
) -> Result<Vec<ManifestWrite>, String> {
    let mut writes = Vec::new();
    for importer in importers.iter().filter(|importer| *importer != ".") {
        let Some(mut manifest) = ImporterManifest::read(project_root, importer).await else {
            continue;
        };
        if !move_saved_lines(&mut manifest.doc, importer, to) {
            continue;
        }
        let rel = manifest.rel();
        if manifest.linked(project_root) {
            return Err(format!(
                "{rel} installs the package from the tarball of the patch being replaced (a \
                 path `pnpm update` saves there) and is reached through a symlink, which is \
                 not written through; set that dependency back to its registry range and \
                 re-run"
            ));
        }
        let new = splice_manifest(&rel, &manifest.bytes, &manifest.doc)?;
        writes.push(ManifestWrite {
            rel,
            new,
            original: manifest.bytes,
        });
    }
    Ok(writes)
}

pub(super) fn drifted(detail: impl Into<String>) -> VendorWarning {
    VendorWarning::new("vendor_lock_entry_drifted", detail.into())
}

/// A recorded lock entry that no longer exists (`pnpm remove` dropped the
/// dependency). Not drift (#665): the revert keeps the artifact only while
/// a wired file still resolves through it.
pub(super) fn removed(detail: impl Into<String>) -> VendorWarning {
    VendorWarning::new(super::LOCK_ENTRY_REMOVED_CODE, detail.into())
}

// ────────────────────────── surfaces commit + unwind ──────────────────────

/// Write the override surfaces FIRST (package.json, then pnpm-workspace.yaml),
/// then the workspace members' manifests whose saved dependency line moved
/// (`members`, see [`move_saved_lines`]), the lock LAST; a failure unwinds
/// what was written so the P3 desync (an override with no matching lock
/// entry, which pnpm silently unpatches or rejects as a config mismatch) is
/// never left on disk.
#[allow(clippy::too_many_arguments)]
pub(super) async fn commit_surfaces(
    project_root: &Path,
    new_pkg: Option<&[u8]>,
    original_pkg: &[u8],
    new_ws: Option<&[u8]>,
    original_ws: Option<&[u8]>,
    ws_created: bool,
    members: &[ManifestWrite],
    new_lock: Option<&[u8]>,
) -> Result<(), String> {
    if let Some(bytes) = new_pkg {
        atomic_write_bytes_preserving_mode(&project_root.join(PACKAGE_JSON), bytes)
            .await
            .map_err(|e| format!("cannot write {PACKAGE_JSON}: {e}"))?;
    }
    if let Some(bytes) = new_ws {
        if let Err(e) =
            atomic_write_bytes_preserving_mode(&project_root.join(PNPM_WORKSPACE), bytes).await
        {
            unwind_override_surfaces(project_root, new_pkg, original_pkg, false, None, false).await;
            return Err(format!(
                "cannot write {PNPM_WORKSPACE}: {e} ({PACKAGE_JSON} restored to its original bytes)"
            ));
        }
    }
    // Restores every surface written so far, a member's manifest included.
    let unwind = |written: usize| async move {
        unwind_override_surfaces(
            project_root,
            new_pkg,
            original_pkg,
            new_ws.is_some(),
            original_ws,
            ws_created,
        )
        .await;
        for member in &members[..written] {
            let path = project_root.join(&member.rel);
            let _ = atomic_write_bytes_preserving_mode(&path, &member.original).await;
        }
    };
    for (written, member) in members.iter().enumerate() {
        let path = project_root.join(&member.rel);
        if let Err(e) = atomic_write_bytes_preserving_mode(&path, &member.new).await {
            unwind(written).await;
            return Err(format!(
                "cannot write {}: {e} (override surfaces restored to their original state)",
                member.rel
            ));
        }
    }
    if let Some(bytes) = new_lock {
        if let Err(e) =
            atomic_write_bytes_preserving_mode(&project_root.join(PNPM_LOCK), bytes).await
        {
            // Best effort: a lock write failing usually means the restores
            // fail identically loudly, but we still try so the override
            // surfaces do not outlive the lock they depend on.
            unwind(members.len()).await;
            return Err(format!(
                "cannot write {PNPM_LOCK}: {e} (override surfaces restored to their original state)"
            ));
        }
    }
    Ok(())
}

/// Best-effort restore of the already-written override surfaces after a
/// downstream write failure: package.json back to its original bytes; a
/// created pnpm-workspace.yaml deleted, an edited one rewritten.
async fn unwind_override_surfaces(
    project_root: &Path,
    new_pkg: Option<&[u8]>,
    original_pkg: &[u8],
    ws_written: bool,
    original_ws: Option<&[u8]>,
    ws_created: bool,
) {
    if new_pkg.is_some() {
        let _ = atomic_write_bytes_preserving_mode(&project_root.join(PACKAGE_JSON), original_pkg)
            .await;
    }
    if ws_written {
        let ws_path = project_root.join(PNPM_WORKSPACE);
        if ws_created {
            let _ = crate::utils::fs::remove_file(&ws_path).await;
        } else if let Some(orig) = original_ws {
            let _ = atomic_write_bytes_preserving_mode(&ws_path, orig).await;
        }
    }
}

// ───────────────────────── packages entry rebuild ─────────────────────────

/// A comment at field indentation or above is outside the field's
/// value. More deeply indented `#` lines may be block scalar text.
pub(super) fn field_comments(lines: &[String]) -> impl Iterator<Item = String> + '_ {
    lines
        .iter()
        .filter(|line| !line.starts_with("     ") && line.trim_start().starts_with('#'))
        .cloned()
}

/// The body of a packages entry (its lines after the key line) as fields:
/// each 4-space key line with every line under it — a nested map's
/// entries, a block scalar's continuation lines — so the rebuild carries
/// over, replaces or drops a field whole. Lines ahead of the first key
/// form a field with no name.
pub(super) fn entry_fields(body: &[String]) -> Vec<(Option<&str>, &[String])> {
    let mut fields = Vec::new();
    let mut name = None;
    let mut start = 0;
    for (i, line) in body.iter().enumerate() {
        let Some((field, _repr, _rest)) = parse_key_line(line, 4) else {
            continue;
        };
        if i > start || name.is_some() {
            fields.push((name, &body[start..i]));
        }
        name = Some(field);
        start = i;
    }
    if start < body.len() {
        fields.push((name, &body[start..]));
    }
    fields
}

/// Refuse a rebuilt packages entry that does not read back as the
/// original with only the rebuild's own fields changed. Both blocks are
/// parsed as YAML (the reader pnpm applies, where the splices use a line
/// grammar): the rebuilt one must parse, resolve to `integrity` /
/// `tarball`, read each of `scalars` (`(field, value)`) as written, and
/// hold every field outside `owned` exactly as the original did. An
/// original this parser cannot read is not judged; its unowned lines are
/// carried over as they are either way.
pub(super) fn check_rebuilt_entry(
    original: &[String],
    rebuilt: &[String],
    owned: &[&str],
    (integrity, tarball): (&str, &str),
    scalars: &[(&str, &str)],
) -> Result<(), String> {
    let read = |lines: &[String]| -> Option<serde_json::Map<String, Value>> {
        let doc: Value = serde_saphyr::from_str(&lines.join("\n")).ok()?;
        let mut entries = doc.as_object()?.values();
        match (entries.next()?, entries.next()) {
            (Value::Object(entry), None) => Some(entry.clone()),
            _ => None,
        }
    };
    let Some(before) = read(original) else {
        return Ok(());
    };
    let after = read(rebuilt).ok_or("the rewritten packages entry is not valid YAML")?;
    let resolution = after.get("resolution");
    let field = |name: &str| resolution.and_then(|r| r.get(name)).and_then(Value::as_str);
    if field("integrity") != Some(integrity) || field("tarball") != Some(tarball) {
        return Err(
            "the rewritten packages entry does not resolve to the vendored tarball".to_string(),
        );
    }
    // A line left behind without its key folds into the scalar above it,
    // which still parses: the value is what gives it away.
    for (name, value) in scalars {
        if after.get(*name).and_then(Value::as_str) != Some(*value) {
            return Err(format!(
                "the rewritten packages entry does not read `{name}` back as {value}"
            ));
        }
    }
    let unowned = |name: &&String| !owned.contains(&name.as_str());
    for name in before.keys().chain(after.keys()).filter(unowned) {
        if before.get(name) != after.get(name) {
            return Err(format!(
                "the rewritten packages entry does not carry `{name}` over unchanged"
            ));
        }
    }
    Ok(())
}

// ─────────────────────────── wiring record helpers ──────────────────────────

pub(super) fn lines_value(lines: &[String]) -> Value {
    Value::Array(lines.iter().map(|l| Value::String(l.clone())).collect())
}

fn value_lines(v: &Value) -> Option<Vec<String>> {
    let v = if v.get("integrityTarget").is_some_and(|t| t == "tar") {
        v.get("lines")?
    } else {
        v
    };
    v.as_array().map(|a| {
        a.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    mod tar_tests;
    mod v13_tests;

    fn edit_overrides<L: EditLines>(
        lines: &mut L,
        ctx: &EditCtx<'_>,
        wiring: &mut Vec<WiringRecord>,
    ) -> Result<bool, String> {
        edit_lock_overrides(
            lines,
            &PnpmOverrides::single(ctx.override_key),
            ctx.spec,
            wiring,
            PnpmDialect::Modern,
        )
    }

    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use base64::Engine as _;
    use sha2::{Digest, Sha512};
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
    const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";

    /// The spike tarball's integrity, as committed in the after-fixtures.
    /// Our pack pipeline produces a DIFFERENT (deterministic) tarball, so
    /// fixture comparisons substitute the actual integrity for this token —
    /// everything else must be byte-identical.
    const SPIKE_INTEGRITY: &str =
        "sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==";

    #[test]
    fn revision_guard_checks_the_first_registry_key_the_edit_would_move() {
        for key in ["pkg@1.0.0", "/pkg@1.0.0", "pkg/1.0.0", "/pkg/1.0.0"] {
            let lines = split_lines(&format!(
                "lockfileVersion: '9.0'\npackages:\n  '{key}':\n    resolution: {{integrity: sha512-X, revision: 3}}\n  pkg@1.0.0:\n    resolution: {{integrity: sha512-Y}}\n"
            ));
            let bounds = section_bounds(&lines, "packages").unwrap();
            let (edited, rekeyed) = target_block(&lines, "packages", bounds, "pkg", "1.0.0")
                .unwrap()
                .unwrap();
            assert_eq!(edited.key, key);
            assert!(!rekeyed);
            let index = LockIndex::build(&lines);
            for mode in [None, Some(&index)] {
                let result = check_rewritable_refs_with(&lines, "pkg", "1.0.0", mode, None);
                assert!(
                    result.is_err_and(|e| e.contains("revision-specific")),
                    "{key}"
                );
            }
        }
    }

    #[test]
    fn revision_guard_checks_pinned_registry_aliases_after_the_first_match() {
        let lines = split_lines(
            "lockfileVersion: '9.0'\npackages:\n  /pkg@1.0.0:\n    resolution: {integrity: sha512-Y}\n  pkg@1.0.0:\n    resolution: {integrity: sha512-X, revision: 3}\n"
        );
        let index = LockIndex::build(&lines);
        for mode in [None, Some(&index)] {
            let result = check_rewritable_refs_with(&lines, "pkg", "1.0.0", mode, None);
            assert!(result.is_err_and(|e| e.contains("revision-specific")));
        }
    }

    #[test]
    fn revision_guard_recognizes_the_same_resolution_fields_as_the_writer() {
        for field in ["resolution", "'resolution'", "\"resolution\""] {
            for value in [
                " {integrity: sha512-X, revision: 3}",
                "\n      integrity: sha512-X\n      revision: 3",
            ] {
                let lines = split_lines(&format!(
                    "lockfileVersion: '9.0'\npackages:\n  pkg@1.0.0:\n    {field}:{value}\n"
                ));
                let index = LockIndex::build(&lines);
                for mode in [None, Some(&index)] {
                    let result = check_rewritable_refs_with(&lines, "pkg", "1.0.0", mode, None);
                    assert!(
                        result.is_err_and(|e| e.contains("revision-specific")),
                        "{field}:{value}"
                    );
                }
            }
        }
    }

    #[test]
    fn pnpm_registry_revision_refused_before_vendoring() {
        let lines = split_lines("lockfileVersion: '9.0'\npackages:\n  pkg@1.0.0:\n    resolution: {integrity: sha512-ORIGINAL, revision: 3}\n  other@1.0.0:\n    resolution: {integrity: sha512-OTHER}\n    peerDependencies:\n      revision: 3\n");
        let index = LockIndex::build(&lines);
        for mode in [None, Some(&index)] {
            assert!(
                check_rewritable_refs_with(&lines, "pkg", "1.0.0", mode, None)
                    .unwrap_err()
                    .contains("revision-specific")
            );
            check_rewritable_refs_with(&lines, "other", "1.0.0", mode, None).unwrap();
        }
        let package = serde_json::json!({"revision": 3, "integrity": "sha512-ORIGINAL"});
        assert!(crate::formats::pnpm::v13::graph::repoint(
            &package,
            "sha512-PATCH",
            "file:a.tgz",
            Some("1.0.0")
        )
        .unwrap_err()
        .contains("revision-specific"));
    }

    // ── tool-generated byte-exact oracles ─────────────────────────────────
    // Provenance: spike P1 (multi-dep) before/after — generated by
    // pnpm 9.15.9 AND 10.34.1 (byte-identical on both majors), spike P1/P2.
    const P1_BEFORE_PKG: &str = r#"{
  "name": "vendor-spike",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  }
}
"#;
    const P1_AFTER_PKG: &str = r#"{
  "name": "vendor-spike",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  },
  "pnpm": {
    "overrides": {
      "left-pad@1.3.0": "file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz"
    }
  }
}
"#;
    const P1_BEFORE_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      consumer:
        specifier: file:./consumer
        version: file:consumer
      left-pad:
        specifier: 1.3.0
        version: 1.3.0
      left-pad-old:
        specifier: npm:left-pad@1.2.0
        version: left-pad@1.2.0

packages:

  consumer@file:consumer:
    resolution: {directory: consumer, type: directory}

  left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  consumer@file:consumer:
    dependencies:
      left-pad: 1.3.0

  left-pad@1.2.0: {}

  left-pad@1.3.0: {}
";
    const P1_AFTER_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

importers:

  .:
    dependencies:
      consumer:
        specifier: file:./consumer
        version: file:consumer
      left-pad:
        specifier: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
        version: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
      left-pad-old:
        specifier: npm:left-pad@1.2.0
        version: left-pad@1.2.0

packages:

  consumer@file:consumer:
    resolution: {directory: consumer, type: directory}

  left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz}
    version: 1.3.0

snapshots:

  consumer@file:consumer:
    dependencies:
      left-pad: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

  left-pad@1.2.0: {}

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz: {}
";

    // Provenance: spike P7 (workspace) before/after — the
    // per-importer re-relativized specifier vs root-relative version.
    const P7_BEFORE_PKG: &str = r#"{
  "name": "ws-root",
  "version": "1.0.0",
  "private": true
}
"#;
    const P7_AFTER_PKG: &str = r#"{
  "name": "ws-root",
  "version": "1.0.0",
  "private": true,
  "pnpm": {
    "overrides": {
      "left-pad@1.3.0": "file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz"
    }
  }
}
"#;
    const P7_BEFORE_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .: {}

  packages/app:
    dependencies:
      left-pad:
        specifier: ^1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  left-pad@1.3.0: {}
";
    const P7_AFTER_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

importers:

  .: {}

  packages/app:
    dependencies:
      left-pad:
        specifier: file:../../.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz
        version: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz

packages:

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-VR8nCbFxvOcFX5Rxku2psjaj0+xzKdzFkcuqZJSHf597bMVomG100t6+cJkMBFRLhyVdSVwufbCwVzlCzZkUwg==, tarball: file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz}
    version: 1.3.0

snapshots:

  left-pad@file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz: {}
";

    struct Fixture {
        tmp: tempfile::TempDir,
        record: PatchRecord,
    }

    impl Fixture {
        fn root(&self) -> &Path {
            self.tmp.path()
        }

        fn installed(&self) -> PathBuf {
            self.root().join("node_modules/left-pad")
        }

        fn rel_tgz(&self) -> String {
            format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz")
        }

        async fn read(&self, name: &str) -> String {
            tokio::fs::read_to_string(self.root().join(name))
                .await
                .unwrap()
        }

        /// The actual SRI of the tarball our pack produced.
        async fn actual_integrity(&self) -> String {
            let tgz = tokio::fs::read(self.root().join(self.rel_tgz()))
                .await
                .unwrap();
            format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz))
            )
        }

        async fn vendor(&self, dry_run: bool) -> VendorOutcome {
            let blobs = self.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            crate::vendor::test_support::vendor_pnpm(
                "pkg:npm/left-pad@1.3.0",
                &self.installed(),
                self.root(),
                &self.record,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                None,
            )
            .await
        }
    }

    // ── source-flip / outage idempotence (vendor::test_support::npm_flip_suite) ──

    impl crate::vendor::test_support::FlipFixture for Fixture {
        fn flip_root(&self) -> &Path {
            self.root()
        }
        fn flip_key(&self) -> String {
            "pkg:npm/left-pad@1.3.0".to_string()
        }
        fn flip_uuid(&self) -> String {
            self.record.uuid.clone()
        }
        fn flip_artifact_rel(&self) -> String {
            self.rel_tgz()
        }
        fn flip_files(&self) -> Vec<String> {
            vec![
                PACKAGE_JSON.to_string(),
                PNPM_LOCK.to_string(),
                PNPM_WORKSPACE.to_string(),
            ]
        }
    }

    async fn flip_run(
        fx: &Fixture,
        cfg: Option<&crate::vendor::VendorServiceConfig>,
    ) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_pnpm(
            "pkg:npm/left-pad@1.3.0",
            &fx.installed(),
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    async fn flip_fixture() -> Fixture {
        fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await
    }

    crate::vendor::test_support::npm_flip_suite!(flip_suite, Fixture, flip_fixture, flip_run);

    async fn fixture_with(pkg_json: &str, lock: &str) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        let installed = root.join("node_modules/left-pad");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();

        let blobs = root.join(".socket/blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        let after_hash = compute_git_sha256_from_bytes(PATCHED_INDEX);
        tokio::fs::write(blobs.join(&after_hash), PATCHED_INDEX)
            .await
            .unwrap();

        tokio::fs::write(root.join(PACKAGE_JSON), pkg_json)
            .await
            .unwrap();
        tokio::fs::write(root.join(PNPM_LOCK), lock).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "package/index.js".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(ORIG_INDEX),
                after_hash,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-01T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: "test patch".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };
        Fixture { tmp, record }
    }

    fn expect_done(
        outcome: VendorOutcome,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match outcome {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => {
                panic!("expected Done, got Refused {code}: {detail}")
            }
        }
    }

    fn expect_refused(outcome: VendorOutcome, want_code: &str) -> String {
        match outcome {
            VendorOutcome::Refused { code, detail } => {
                assert_eq!(code, want_code, "wrong refusal code ({detail})");
                detail
            }
            VendorOutcome::Done { result, .. } => {
                panic!(
                    "expected Refused {want_code}, got Done (success={})",
                    result.success
                )
            }
        }
    }

    /// #881: a workspace member with its own lock (`sharedWorkspaceLockfile:
    /// false`) has no `pnpm-workspace.yaml` of its own; pnpm reads
    /// `overrides:` only from the workspace root's. Vendoring used to
    /// create a nested `packages: ['.']` + `overrides:` file pnpm ignores,
    /// so root installs failed (frozen) or silently dropped the patch. It
    /// now refuses before any write, the dry run and the pre-flight
    /// included.
    #[tokio::test]
    async fn workspace_member_with_its_own_lock_is_refused_before_any_write() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let ws_root = fx.root();
        let member = ws_root.join("packages/a");
        tokio::fs::create_dir_all(&member).await.unwrap();
        for name in [PACKAGE_JSON, PNPM_LOCK, "node_modules"] {
            tokio::fs::rename(ws_root.join(name), member.join(name))
                .await
                .unwrap();
        }
        let root_ws = "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n";
        tokio::fs::write(ws_root.join(PNPM_WORKSPACE), root_ws)
            .await
            .unwrap();
        let blobs = ws_root.join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        // As the refusal spells it: canonical (Windows expands 8.3 names),
        // without the verbatim prefix.
        let governing = crate::utils::pnpm_workspace::without_verbatim_prefix(
            std::fs::canonicalize(ws_root).unwrap().join(PNPM_WORKSPACE),
        );
        for dry_run in [true, false] {
            let outcome = crate::vendor::test_support::vendor_pnpm(
                "pkg:npm/left-pad@1.3.0",
                &member.join("node_modules/left-pad"),
                &member,
                &fx.record,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                None,
            )
            .await;
            let detail = expect_refused(outcome, VENDOR_PNPM_SETTINGS_ELSEWHERE);
            assert!(
                detail.contains(&governing.display().to_string()),
                "the detail names the governing workspace file: {detail}"
            );
        }
        let preflight =
            preflight_packages(&member, &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await;
        assert_eq!(preflight, vec![Err(VENDOR_PNPM_SETTINGS_ELSEWHERE)]);
        assert!(!member.join(PNPM_WORKSPACE).exists(), "no nested file");
        assert!(!member.join(".socket").exists(), "nothing staged");
        assert_eq!(
            tokio::fs::read_to_string(member.join(PACKAGE_JSON))
                .await
                .unwrap(),
            P1_BEFORE_PKG
        );
        assert_eq!(
            tokio::fs::read_to_string(member.join(PNPM_LOCK))
                .await
                .unwrap(),
            P1_BEFORE_LOCK
        );
        assert_eq!(
            tokio::fs::read_to_string(ws_root.join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            root_ws
        );

        // The workspace root itself (its own settings file) still vendors.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::write(fx.root().join(PNPM_WORKSPACE), "packages:\n  - '.'\n")
            .await
            .unwrap();
        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
    }

    /// #1006: a project below a `pnpm-workspace.yaml` whose `packages:`
    /// globs do not list it is no workspace member. pnpm 11.28+/12 install
    /// it standalone (its own lock) and read only its own settings file, so
    /// vendoring wires the override into a new nested file, as for any
    /// single project, and leaves the unrelated root file alone.
    #[tokio::test]
    async fn project_outside_the_workspace_globs_vendors_into_its_own_file() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let ws_root = fx.root();
        let project = ws_root.join("examples/demo");
        tokio::fs::create_dir_all(&project).await.unwrap();
        for name in [PACKAGE_JSON, PNPM_LOCK, "node_modules"] {
            tokio::fs::rename(ws_root.join(name), project.join(name))
                .await
                .unwrap();
        }
        let root_ws = "packages:\n  - 'packages/*'\n";
        tokio::fs::write(ws_root.join(PNPM_WORKSPACE), root_ws)
            .await
            .unwrap();
        let blobs = ws_root.join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let preflight =
            preflight_packages(&project, &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await;
        assert_eq!(preflight, vec![Ok(())]);
        let outcome = crate::vendor::test_support::vendor_pnpm(
            "pkg:npm/left-pad@1.3.0",
            &project.join("node_modules/left-pad"),
            &project,
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let (result, entry, _) = expect_done(outcome);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("success carries a ledger entry");
        assert!(entry.pnpm.as_ref().unwrap().created_workspace_file);
        let nested = tokio::fs::read_to_string(project.join(PNPM_WORKSPACE))
            .await
            .unwrap();
        assert!(nested.contains("overrides:"), "{nested}");
        assert_eq!(
            tokio::fs::read_to_string(ws_root.join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            root_ws
        );
    }

    #[tokio::test]
    async fn p1_fixture_oracle_transform_is_byte_identical_for_both_files() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("success carries a ledger entry");

        // package.json: byte-identical to the pnpm-blessed after fixture.
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_AFTER_PKG);

        // Lock: byte-identical modulo the integrity (ours is recomputed from
        // the deterministic tarball we packed — never the spike's bytes).
        let actual = fx.actual_integrity().await;
        assert_ne!(
            actual, SPIKE_INTEGRITY,
            "different tarballs, different hashes"
        );
        let expected_lock = P1_AFTER_LOCK.replace(SPIKE_INTEGRITY, &actual);
        assert_eq!(fx.read(PNPM_LOCK).await, expected_lock);

        // Ledger facts: flavor + meta + wiring kinds.
        assert_eq!(entry.flavor.as_deref(), Some("pnpm"));
        assert_eq!(
            entry.pnpm,
            Some(PnpmMeta {
                created_overrides_table: true,
                created_pnpm_table: true,
                created_workspace_file: true,
                ..Default::default()
            })
        );
        assert_eq!(entry.artifact.path, fx.rel_tgz());
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                KIND_PKG_OVERRIDE,
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_IMPORTER_DEP,
                KIND_LOCK_PACKAGE,
                KIND_LOCK_SNAPSHOT,
                KIND_LOCK_SNAPSHOT_REF,
                KIND_WS_OVERRIDE,
            ],
            "{:?}",
            entry.wiring
        );
        // The transitive consumer snapshot-ref is keyed snapshot|dep.
        let snap_ref = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_SNAPSHOT_REF)
            .unwrap();
        assert_eq!(
            snap_ref.key.as_deref(),
            Some("consumer@file:consumer|left-pad")
        );
        assert_eq!(snap_ref.original, Some(Value::String("1.3.0".into())));

        // Scoping: the 1.2.0 sibling stayed registry (asserted by the byte
        // oracle above, re-asserted explicitly here).
        let lock = fx.read(PNPM_LOCK).await;
        assert!(lock.contains("  left-pad@1.2.0:\n    resolution: {integrity: sha512-OQadpCyF"));
        assert!(
            lock.contains("        version: left-pad@1.2.0\n"),
            "aliased 1.2.0 importer untouched"
        );
    }

    #[tokio::test]
    async fn p7_workspace_fixture_re_relativizes_the_sub_importer_specifier() {
        let fx = fixture_with(P7_BEFORE_PKG, P7_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        assert_eq!(fx.read(PACKAGE_JSON).await, P7_AFTER_PKG);
        let expected_lock = P7_AFTER_LOCK.replace(SPIKE_INTEGRITY, &fx.actual_integrity().await);
        assert_eq!(fx.read(PNPM_LOCK).await, expected_lock);

        let dep = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_IMPORTER_DEP)
            .unwrap();
        assert_eq!(dep.key.as_deref(), Some("packages/app|left-pad"));
        assert_eq!(
            dep.new.as_ref().unwrap()["specifier"],
            Value::String(format!("file:../../{}", fx.rel_tgz())),
            "specifier is re-relativized per importer"
        );
        assert_eq!(
            dep.new.as_ref().unwrap()["version"],
            Value::String(format!("file:{}", fx.rel_tgz())),
            "version stays lockfile-root-relative"
        );
    }

    #[tokio::test]
    async fn existing_user_override_for_the_name_is_refused() {
        // Name-keyed, range-keyed, and exact-key-but-foreign-value overrides
        // all conflict; an override for a DIFFERENT package does not.
        for key in ["left-pad", "left-pad@^1", "left-pad@1.3.0"] {
            let pkg = format!(
                "{{\n  \"name\": \"x\",\n  \"pnpm\": {{\n    \"overrides\": {{\n      \"{key}\": \"1.2.0\"\n    }}\n  }}\n}}\n"
            );
            let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
            assert!(detail.contains(key), "{detail}");
            assert!(
                !fx.root().join(".socket/vendor").exists(),
                "refusal writes nothing"
            );
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        }

        // Lock-side desynced override conflicts too.
        let lock =
            P1_BEFORE_LOCK.replace("importers:", "overrides:\n  left-pad: 1.2.0\n\nimporters:");
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        expect_refused(fx.vendor(false).await, "vendor_override_conflict");

        // Unrelated override: fine.
        let pkg = r#"{
  "name": "x",
  "dependencies": { "left-pad": "1.3.0" },
  "pnpm": {
    "overrides": {
      "other-pkg": "2.0.0"
    }
  }
}
"#;
        let lock =
            P1_BEFORE_LOCK.replace("importers:", "overrides:\n  other-pkg: 2.0.0\n\nimporters:");
        let fx = fixture_with(pkg, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(
            entry.pnpm,
            Some(PnpmMeta {
                created_workspace_file: true,
                ..Default::default()
            })
        );
        // Our entry extends the existing overrides section, theirs intact.
        let live = fx.read(PNPM_LOCK).await;
        assert!(live.contains("overrides:\n  other-pkg: 2.0.0\n  left-pad@1.3.0: file:"));

        // Revert removes only ours, keeping the user's table + section.
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let live: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            live["pnpm"]["overrides"]["other-pkg"],
            Value::String("2.0.0".into())
        );
        assert!(live["pnpm"]["overrides"].get("left-pad@1.3.0").is_none());
        let live_lock = fx.read(PNPM_LOCK).await;
        assert!(live_lock.contains("overrides:\n  other-pkg: 2.0.0\n\nimporters:"));
    }

    // ── in-use probe ───────────────────────────────────────────────────────

    /// The prune-time in-use probe: a packages/snapshots block resolving to
    /// the artifact means in use; an overrides declaration ALONE (the state
    /// pnpm leaves after the dependency is removed and re-locked) does not;
    /// a missing or unsupported-version lock is undeterminable (keep).
    #[tokio::test]
    async fn pnpm_entry_in_use_reflects_lock_graph() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // Freshly vendored: the rekeyed file: blocks are in the graph.
        assert_eq!(pnpm_entry_in_use(&entry, fx.root()).await, Some(true));

        // Dep removed + re-locked: pnpm prunes the file: blocks but keeps
        // the overrides declaration mirrored from package.json.
        let removed_lock = format!(
            "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\
             \noverrides:\n  left-pad@1.3.0: file:{}\n\nimporters:\n\n  .:\n    \
             dependencies:\n      consumer:\n        specifier: file:./consumer\n        \
             version: file:consumer\n\npackages:\n\n  consumer@file:consumer:\n    \
             resolution: {{directory: consumer, type: directory}}\n\nsnapshots:\n\n  \
             consumer@file:consumer: {{}}\n",
            fx.rel_tgz()
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &removed_lock)
            .await
            .unwrap();
        assert_eq!(
            pnpm_entry_in_use(&entry, fx.root()).await,
            Some(false),
            "the lingering overrides declaration alone is not usage"
        );

        // Unsupported lock version: undeterminable.
        tokio::fs::write(fx.root().join(PNPM_LOCK), "lockfileVersion: '6.0'\n")
            .await
            .unwrap();
        assert_eq!(pnpm_entry_in_use(&entry, fx.root()).await, None);

        // Missing lock: undeterminable.
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        assert_eq!(pnpm_entry_in_use(&entry, fx.root()).await, None);
    }

    // ── empty-wiring (reconstructed) revert guard ──────────────────────────

    /// Vendor, then reshape the entry into what `repair`'s no-ledger
    /// reconstruction persists: same uuid/artifact, EMPTY wiring, no meta.
    async fn reconstructed_fixture() -> (Fixture, VendorEntry) {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        entry.pnpm = None;
        (fx, entry)
    }

    /// A `repair`-reconstructed entry carries no wiring records; removing
    /// the artifact dir would leave the lock resolving through a deleted
    /// tarball (every later install fails ENOENT). With nothing to replay,
    /// revert must refuse (fail-closed) while the lock still resolves
    /// through the artifact.
    #[tokio::test]
    async fn empty_wiring_revert_refuses_while_lock_resolves_through_artifact() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.rel_tgz());
        let lock_before = fx.read(PNPM_LOCK).await;

        // The dry-run preview must refuse too (same precedent as the uuid
        // grammar guard: never advertise a revert the wet run refuses).
        for dry_run in [true, false] {
            let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must refuse");
            let err = outcome.error.as_deref().unwrap_or_default();
            assert!(err.contains("socket-patch repair"), "{err}");
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                "{:?}",
                outcome.warnings
            );
            assert!(tgz_path.exists(), "the artifact must survive the refusal");
            assert_eq!(fx.read(PNPM_LOCK).await, lock_before, "lock untouched");
        }
    }

    /// The flip side: when the lock provably no longer resolves through the
    /// artifact (dependency removed and re-locked; only the mirrored
    /// overrides declaration lingers), the empty-wiring revert keeps its
    /// pre-guard behavior and removes the genuinely orphaned artifact.
    #[tokio::test]
    async fn empty_wiring_revert_removes_a_genuinely_orphaned_artifact() {
        let (fx, entry) = reconstructed_fixture().await;
        let removed_lock = format!(
            "lockfileVersion: '9.0'\n\noverrides:\n  left-pad@1.3.0: file:{}\n\nimporters:\n\n  \
             .:\n    dependencies:\n      consumer:\n        specifier: file:./consumer\n        \
             version: file:consumer\n\npackages:\n\n  consumer@file:consumer:\n    \
             resolution: {{directory: consumer, type: directory}}\n\nsnapshots:\n\n  \
             consumer@file:consumer: {{}}\n",
            fx.rel_tgz()
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &removed_lock)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "orphaned artifact dir removed"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            removed_lock,
            "empty wiring replays nothing"
        );
    }

    /// Undeterminable lock (present but unsupported grammar): fail closed —
    /// it may still resolve through the artifact. A lock that is absent
    /// altogether cannot reference anything, so removal proceeds.
    #[tokio::test]
    async fn empty_wiring_revert_fails_closed_on_undeterminable_lock() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.rel_tgz());

        tokio::fs::write(fx.root().join(PNPM_LOCK), "lockfileVersion: '6.0'\n")
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unparseable-lock revert must refuse");
        assert!(tgz_path.exists());

        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!tgz_path.exists(), "no lock, no reference: removal is safe");
    }

    // ── exact-version pin takeover ─────────────────────────────────────────

    /// package.json with a user-authored override pin (`key: value`) plus the
    /// matching lock-side `overrides:` mirror line.
    fn pin_fixture_inputs(key: &str, value: &str) -> (String, String) {
        let pkg = format!(
            "{{\n  \"name\": \"vendor-spike\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"dependencies\": {{\n    \"consumer\": \"file:./consumer\",\n    \"left-pad\": \"1.3.0\",\n    \"left-pad-old\": \"npm:left-pad@1.2.0\"\n  }},\n  \"pnpm\": {{\n    \"overrides\": {{\n      \"{key}\": \"{value}\"\n    }}\n  }}\n}}\n"
        );
        let lock = P1_BEFORE_LOCK.replace(
            "importers:",
            &format!("overrides:\n  {key}: {value}\n\nimporters:"),
        );
        (pkg, lock)
    }

    /// A user-authored EXACT-version pin equal to the patched version is
    /// taken over: the user's key keeps its spelling on both surfaces, its
    /// value moves to our `file:` spec, the wiring records the pin as
    /// `original`, and a full revert restores both files byte-identically.
    #[tokio::test]
    async fn user_exact_pin_bare_key_is_taken_over_and_revert_restores_it() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        // package.json: the USER'S key (`left-pad`) now carries our spec;
        // no `left-pad@1.3.0` key was added; tables pre-existed.
        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        let overrides = &pkg["pnpm"]["overrides"];
        assert_eq!(
            overrides["left-pad"],
            Value::String(format!("file:{}", fx.rel_tgz()))
        );
        assert!(overrides.get("left-pad@1.3.0").is_none());
        assert_eq!(
            entry.pnpm,
            Some(PnpmMeta {
                created_workspace_file: true,
                ..Default::default()
            })
        );

        // Lock: same key, same value (map parity — pnpm hard-checks it).
        let live_lock = fx.read(PNPM_LOCK).await;
        assert!(
            live_lock.contains(&format!("overrides:\n  left-pad: file:{}", fx.rel_tgz())),
            "{live_lock}"
        );

        // Wiring: both override records carry the user's key, action
        // Rewritten, and the pin as `original`.
        for kind in [KIND_PKG_OVERRIDE, KIND_LOCK_OVERRIDES] {
            let rec = entry
                .wiring
                .iter()
                .find(|r| r.kind == kind)
                .unwrap_or_else(|| panic!("no {kind} record: {:?}", entry.wiring));
            assert_eq!(rec.key.as_deref(), Some("left-pad"), "{kind}");
            assert_eq!(rec.action, WiringAction::Rewritten, "{kind}");
            assert_eq!(
                rec.original,
                Some(Value::String("1.3.0".to_string())),
                "{kind}: the user's pin is the original"
            );
        }

        // Full revert restores the pin on both surfaces byte-identically.
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
    }

    /// The versioned key shape (`left-pad@1.3.0: 1.3.0`) is taken over the
    /// same way — the key happens to equal our canonical key.
    #[tokio::test]
    async fn user_exact_pin_versioned_key_is_taken_over() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg["pnpm"]["overrides"]["left-pad@1.3.0"],
            Value::String(format!("file:{}", fx.rel_tgz()))
        );
        let rec = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_PKG_OVERRIDE)
            .unwrap();
        assert_eq!(rec.original, Some(Value::String("1.3.0".to_string())));

        // Revert restores the pin.
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
    }

    /// A second vendor over a taken-over key is the in-sync hot path:
    /// AlreadyPatched, no new ledger entry, bytes stable. (Guards the
    /// `Ours` classification accepting the user-keyed vendor value — the
    /// old `key == our_key` requirement would refuse its own wiring.)
    #[tokio::test]
    async fn takeover_rerun_is_in_sync_and_records_nothing() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let pkg_after = fx.read(PACKAGE_JSON).await;
        let lock_after = fx.read(PNPM_LOCK).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "in-sync rerun records nothing");
        assert!(result
            .files_verified
            .iter()
            .all(|v| v.status == crate::patch::apply::VerifyStatus::AlreadyPatched));
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_after, "bytes stable");
        assert_eq!(fx.read(PNPM_LOCK).await, lock_after, "bytes stable");
    }

    /// Selector chains and duplicate same-name keys still refuse — only a
    /// plain exact pin is taken over. (Range keys and different-version
    /// values are covered by `existing_user_override_for_the_name_is_refused`.)
    #[tokio::test]
    async fn chain_and_duplicate_override_keys_still_refuse() {
        // `parent>child` chain, even with the exact version value.
        let (pkg, lock) = pin_fixture_inputs("consumer>left-pad", "1.3.0");
        let fx = fixture_with(&pkg, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("consumer>left-pad"), "{detail}");

        // Two same-name keys (one ours-shaped pin + one bare pin).
        let pkg = "{\n  \"name\": \"x\",\n  \"pnpm\": {\n    \"overrides\": {\n      \"left-pad\": \"1.3.0\",\n      \"left-pad@1.3.0\": \"1.3.0\"\n    }\n  }\n}\n".to_string();
        let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("more than one"), "{detail}");
    }

    /// pkg↔lock override-key shape drift refuses (pnpm itself would fail
    /// `ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`); a pkg-side pin with NO lock
    /// mirror is fine — the edit inserts the same key, restoring parity.
    #[tokio::test]
    async fn takeover_lock_shape_mismatch_refuses_but_missing_section_inserts() {
        // Shape drift: pkg keys `left-pad`, lock keys `left-pad@1.3.0`.
        let (pkg, _) = pin_fixture_inputs("left-pad", "1.3.0");
        let lock = P1_BEFORE_LOCK.replace(
            "importers:",
            "overrides:\n  left-pad@1.3.0: 1.3.0\n\nimporters:",
        );
        let fx = fixture_with(&pkg, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("must"), "{detail}");

        // No lock overrides section at all: takeover inserts the pkg key.
        let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let live_lock = fx.read(PNPM_LOCK).await;
        assert!(
            live_lock.contains(&format!("overrides:\n  left-pad: file:{}", fx.rel_tgz())),
            "lock key matches the pkg key: {live_lock}"
        );
        assert!(entry.is_some());
    }

    #[tokio::test]
    async fn created_tables_bookkeeping_and_revert_prunes_them() {
        // pnpm table exists (other keys), overrides created by us: revert
        // must remove the emptied overrides table but KEEP the pnpm table.
        let pkg = r#"{
  "name": "x",
  "dependencies": { "left-pad": "1.3.0" },
  "pnpm": {
    "onlyBuiltDependencies": []
  }
}
"#;
        let fx = fixture_with(pkg, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        assert_eq!(
            entry.pnpm,
            Some(PnpmMeta {
                created_overrides_table: true,
                created_workspace_file: true,
                ..Default::default()
            })
        );

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let live: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert!(
            live["pnpm"].get("overrides").is_none(),
            "created overrides table pruned"
        );
        assert!(
            live["pnpm"].get("onlyBuiltDependencies").is_some(),
            "pre-existing pnpm table kept: {live}"
        );

        // Both created (P1): revert prunes pnpm entirely → byte round-trip.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
    }

    #[tokio::test]
    async fn commit_surfaces_unwinds_override_surfaces_on_lock_write_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(root.join(PACKAGE_JSON), P1_BEFORE_PKG)
            .await
            .unwrap();
        // A directory where the lock should be makes the atomic rename fail
        // AFTER package.json and a freshly created pnpm-workspace.yaml were
        // written.
        tokio::fs::create_dir(root.join(PNPM_LOCK)).await.unwrap();

        let err = commit_surfaces(
            root,
            Some(P1_AFTER_PKG.as_bytes()),
            P1_BEFORE_PKG.as_bytes(),
            Some(b"overrides:\n  x: y\n"),
            None,
            true, // ws created from scratch → unwind deletes it
            &[],
            Some(b"lock bytes"),
        )
        .await
        .unwrap_err();
        assert!(err.contains(PNPM_LOCK), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGE_JSON))
                .await
                .unwrap(),
            P1_BEFORE_PKG,
            "package.json restored byte-for-byte after the lock failure"
        );
        assert!(
            !root.join(PNPM_WORKSPACE).exists(),
            "the created pnpm-workspace.yaml is deleted on unwind"
        );
    }

    #[tokio::test]
    async fn rerun_is_in_sync_and_byte_stable() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());
        let pkg_first = fx.read(PACKAGE_JSON).await;
        let lock_first = fx.read(PNPM_LOCK).await;
        let tgz_first = tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success);
        assert!(entry.is_none(), "in-sync re-run records nothing");
        assert!(
            result
                .files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "{:?}",
            result.files_verified
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_first);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_first);
        assert_eq!(
            tokio::fs::read(fx.root().join(fx.rel_tgz())).await.unwrap(),
            tgz_first,
            "tarball byte-identical across re-runs"
        );
    }

    /// A half-edited lock carrying BOTH the registry-keyed packages entry
    /// AND a socket file:-keyed one: a rekey would splice a DUPLICATE
    /// mapping key (pnpm refuses to parse those) — fail closed, nothing
    /// written.
    #[tokio::test]
    async fn half_drifted_duplicate_keys_fail_closed() {
        let dup_lock = P1_BEFORE_LOCK.replace(
            "  left-pad@1.3.0:\n    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}\n    deprecated: use String.prototype.padStart()",
            &format!(
                "  left-pad@1.3.0:\n    resolution: {{integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}}\n    deprecated: use String.prototype.padStart()\n\n  left-pad@file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:\n    resolution: {{integrity: sha512-stale==, tarball: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz}}\n    version: 1.3.0"
            ),
        );
        assert_ne!(dup_lock, P1_BEFORE_LOCK, "fixture edit must apply");
        let fx = fixture_with(P1_BEFORE_PKG, &dup_lock).await;
        let lock_before = fx.read(PNPM_LOCK).await;
        let pkg_before = fx.read(PACKAGE_JSON).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "half-drifted lock must fail closed");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("half-edited lock")),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before, "pkg untouched");
    }

    /// Two VERSIONS of the same package vendored in sequence: each edit
    /// must bind to its own version's entries — a name-only "ours" match
    /// would let the second vendor clobber/rekey the first one's blocks
    /// (identical duplicated mapping keys). 1.2.0 is reachable through a
    /// transitive dependent's snapshot ref — the P1 `npm:` ALIAS shape
    /// refuses fail-closed instead (see
    /// `aliased_same_version_reference_refuses_fail_closed`; the surgery
    /// cannot rewrite alias dep paths).
    #[tokio::test]
    async fn multi_version_vendor_does_not_clobber_sibling_entries() {
        // P1 with the `left-pad-old` alias swapped for a `dep-two`
        // dependent whose snapshot pulls left-pad@1.2.0 transitively.
        let pkg = P1_BEFORE_PKG.replace(
            "\"left-pad-old\": \"npm:left-pad@1.2.0\"",
            "\"dep-two\": \"1.0.0\"",
        );
        assert_ne!(pkg, P1_BEFORE_PKG);
        let lock = P1_BEFORE_LOCK
            .replace(
                "      left-pad-old:\n        specifier: npm:left-pad@1.2.0\n        version: left-pad@1.2.0",
                "      dep-two:\n        specifier: 1.0.0\n        version: 1.0.0",
            )
            .replace(
                "  left-pad@1.2.0:\n    resolution: {integrity: sha512-OQadpCyF",
                "  dep-two@1.0.0:\n    resolution: {integrity: sha512-depTwo==}\n\n  left-pad@1.2.0:\n    resolution: {integrity: sha512-OQadpCyF",
            )
            .replace(
                "  left-pad@1.2.0: {}",
                "  dep-two@1.0.0:\n    dependencies:\n      left-pad: 1.2.0\n\n  left-pad@1.2.0: {}",
            );
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(&pkg, &lock).await;
        let (r1, e1, _) = expect_done(fx.vendor(false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let tgz_13 = fx.rel_tgz();

        // Vendor left-pad@1.2.0 under a DIFFERENT uuid.
        let uuid2 = "22222222-3333-4444-8555-666666666666";
        let installed2 = fx.root().join("node_modules/dep-two/node_modules/left-pad");
        tokio::fs::create_dir_all(&installed2).await.unwrap();
        tokio::fs::write(
            installed2.join("package.json"),
            br#"{"name":"left-pad","version":"1.2.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(installed2.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();
        let mut record2 = fx.record.clone();
        record2.uuid = uuid2.to_string();
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_pnpm(
            "pkg:npm/left-pad@1.2.0",
            &installed2,
            fx.root(),
            &record2,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let (r2, e2, _) = expect_done(outcome);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_some());

        let lock = fx.read(PNPM_LOCK).await;
        let key13 = format!("  left-pad@file:{tgz_13}:");
        let key12 = format!("  left-pad@file:.socket/vendor/npm/{uuid2}/left-pad-1.2.0.tgz:");
        // dep-two's transitive snapshot ref moved to the bare file form.
        assert!(
            lock.contains(&format!(
                "      left-pad: file:.socket/vendor/npm/{uuid2}/left-pad-1.2.0.tgz"
            )),
            "transitive 1.2.0 ref rewritten:\n{lock}"
        );
        // Both versions' packages + snapshots blocks exist exactly once
        // each (snapshot entries may be inline `key: {}`).
        for (key, label) in [(&key13, "1.3.0"), (&key12, "1.2.0")] {
            assert_eq!(
                lock.lines().filter(|l| l.starts_with(key.as_str())).count(),
                2, // packages + snapshots
                "{label} entries intact:\n{lock}"
            );
        }
        // No duplicated mapping keys within a section (what pnpm
        // hard-rejects): each section's 2-space keys are unique.
        for section in ["overrides", "packages", "snapshots"] {
            let Some((start, end)) = section_bounds(&split_lines(&lock), section) else {
                continue;
            };
            let lines = split_lines(&lock);
            let mut keys: Vec<String> = lines[start + 1..end]
                .iter()
                .filter_map(|l| parse_key_line(l, 2).map(|(k, _, _)| k.to_string()))
                .collect();
            let total = keys.len();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(total, keys.len(), "duplicated keys in {section}:\n{lock}");
        }
    }

    /// Re-vendor over a wired lock whose recorded integrity DRIFTED (e.g.
    /// the artifact was rebuilt from a differently-shaped source): the
    /// stale-ours refresh must REPLACE the file:-keyed blocks, never
    /// duplicate them.
    #[tokio::test]
    async fn integrity_drift_refresh_never_duplicates_keys() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());

        // Simulate drift: the lock records a DIFFERENT integrity for OUR
        // file: entry (only) than the tarball the next run will pack.
        let lock = fx.read(PNPM_LOCK).await;
        let drifted = lock
            .lines()
            .map(|l| {
                if l.contains("tarball: file:.socket") {
                    l.replace("integrity: sha512-", "integrity: sha512-DRIFT")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(drifted, lock);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted)
            .await
            .unwrap();

        let (result, _, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let healed = fx.read(PNPM_LOCK).await;
        let ours_key = format!("  left-pad@file:{}:", fx.rel_tgz());
        let count = healed.lines().filter(|l| *l == ours_key.as_str()).count();
        assert_eq!(
            count, 1,
            "exactly one file:-keyed packages/snapshots block per section; lock:
{healed}"
        );
        let snap_count = healed
            .matches(&format!("left-pad@file:{}", fx.rel_tgz()))
            .count();
        assert!(
            !healed.contains("sha512-DRIFT"),
            "drifted integrity healed: {snap_count} refs
{healed}"
        );
    }

    /// The pair are user-owned files the surgery merely edits: vendor and
    /// revert writes must keep their permission bits (a 0600 private lock
    /// must not silently become umask-default 0644) — same contract as
    /// npm_lock's `lock_writes_preserve_file_mode`.
    #[cfg(unix)]
    #[tokio::test]
    async fn pair_writes_preserve_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::set_permissions(
            fx.root().join(PNPM_LOCK),
            std::fs::Permissions::from_mode(0o600),
        )
        .await
        .unwrap();
        tokio::fs::set_permissions(
            fx.root().join(PACKAGE_JSON),
            std::fs::Permissions::from_mode(0o640),
        )
        .await
        .unwrap();
        let mode_of = |name: &str| {
            let path = fx.root().join(name);
            async move {
                tokio::fs::metadata(path)
                    .await
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777
            }
        };

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(mode_of(PNPM_LOCK).await, 0o600, "vendor: lock mode kept");
        assert_eq!(mode_of(PACKAGE_JSON).await, 0o640, "vendor: pkg mode kept");

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(mode_of(PNPM_LOCK).await, 0o600, "revert: lock mode kept");
        assert_eq!(mode_of(PACKAGE_JSON).await, 0o640, "revert: pkg mode kept");
    }

    /// A lock referencing the target through a PEER-SUFFIXED dep path
    /// (`left-pad@1.3.0(react@18.2.0)` — what pnpm emits whenever the
    /// package has peerDependencies): the surgery rewrites only the plain
    /// registry forms, so proceeding would rekey the `packages:` entry
    /// while the suffixed snapshot key and importer version keep pointing
    /// at the now-missing `left-pad@1.3.0` — a lock pnpm hard-rejects.
    /// Must refuse fail-closed BEFORE anything is staged or written.
    #[tokio::test]
    async fn peer_suffixed_target_refuses_fail_closed() {
        let peer_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0(react@18.2.0)
      react:
        specifier: 18.2.0
        version: 18.2.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    peerDependencies:
      react: '>=16'

  react@18.2.0:
    resolution: {integrity: sha512-reactreactreactreactreactreactreactreactreactreactreactreactreactreactreactreactreactre==}

snapshots:

  left-pad@1.3.0(react@18.2.0):
    dependencies:
      react: 18.2.0

  react@18.2.0: {}
";
        let fx = fixture_with(P1_BEFORE_PKG, peer_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("left-pad@1.3.0(react@18.2.0)"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, peer_lock, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages nothing"
        );
    }

    /// A lock referencing the target through an ALIAS at the exact patched
    /// version (`renamed-pad: npm:left-pad@1.3.0` → `version: left-pad@1.3.0`,
    /// same for snapshot dep refs): the surgery leaves those spellings
    /// verbatim, so the rekey would strand them pointing at a
    /// packages/snapshots entry that no longer exists. Must refuse
    /// fail-closed, nothing staged or written.
    #[tokio::test]
    async fn aliased_same_version_reference_refuses_fail_closed() {
        // Importer-level alias.
        let importer_alias_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0
      renamed-pad:
        specifier: npm:left-pad@1.3.0
        version: left-pad@1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

snapshots:

  left-pad@1.3.0: {}
";
        let fx = fixture_with(P1_BEFORE_PKG, importer_alias_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, importer_alias_lock);
        assert!(!fx.root().join(".socket/vendor").exists());

        // Snapshot-level alias ref inside a dependent's block.
        let snapshot_alias_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      host:
        specifier: 1.0.0
        version: 1.0.0
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  host@1.0.0:
    resolution: {integrity: sha512-hosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthosthos==}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

snapshots:

  host@1.0.0:
    dependencies:
      renamed-pad: left-pad@1.3.0

  left-pad@1.3.0: {}
";
        let fx = fixture_with(P1_BEFORE_PKG, snapshot_alias_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, snapshot_alias_lock);
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// pnpm applies a `name@version` override only to a dependency whose
    /// specifier is a semver range that admits the version. A dist-tag or
    /// a tarball URL is no range, so pnpm leaves that dependency alone, and
    /// a lock rewritten to the `file:` specifier fails `pnpm install
    /// --frozen-lockfile` with ERR_PNPM_OUTDATED_LOCKFILE (#2526). Must
    /// refuse before anything is staged or written, the dry run included.
    #[tokio::test]
    async fn a_specifier_pnpm_would_not_override_is_refused() {
        for spec in [
            "latest",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        ] {
            let pkg = P1_BEFORE_PKG.replace(
                r#""left-pad": "1.3.0""#,
                &format!(r#""left-pad": "{spec}""#),
            );
            let lock = P1_BEFORE_LOCK.replace(
                "      left-pad:\n        specifier: 1.3.0",
                &format!("      left-pad:\n        specifier: {spec}"),
            );
            assert_ne!(lock, P1_BEFORE_LOCK);
            for dry in [true, false] {
                let fx = fixture_with(&pkg, &lock).await;
                let detail = expect_refused(fx.vendor(dry).await, "vendor_lock_entry_unsupported");
                assert!(detail.contains(spec), "names the specifier: {detail}");
                assert!(
                    detail.contains("importer `.`"),
                    "names the importer: {detail}"
                );
                assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
                assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "pkg untouched");
                assert!(
                    !fx.root().join(".socket/vendor").exists(),
                    "refusal stages nothing"
                );
            }
        }
    }

    /// package.json declaring the dep through a pnpm catalog. Lock oracles
    /// generated by real pnpm (v11.21.0) from `"left-pad": "catalog:"` +
    /// pnpm-workspace.yaml `catalog:` — the importer carries
    /// `specifier: 'catalog:'` and the lock a top-level `catalogs:`
    /// snapshot. The surgery cannot rewrite these (the range lives in
    /// pnpm-workspace.yaml, outside the pair): rewriting the importer to
    /// `file:` was empirically confirmed to make `pnpm install
    /// --frozen-lockfile` fail with ERR_PNPM_OUTDATED_LOCKFILE. Must refuse
    /// fail-closed BEFORE anything is staged or written.
    #[tokio::test]
    async fn catalog_consumed_target_refuses_fail_closed() {
        let catalog_pkg = r#"{
  "name": "vendor-spike",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "left-pad": "catalog:"
  }
}
"#;
        // Default catalog (importer specifier is the quoted `'catalog:'`).
        let default_catalog_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

catalogs:
  default:
    left-pad:
      specifier: ^1.3.0
      version: 1.3.0

importers:

  .:
    dependencies:
      left-pad:
        specifier: 'catalog:'
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  left-pad@1.3.0: {}
";
        let fx = fixture_with(catalog_pkg, default_catalog_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("catalog"), "{detail}");
        assert!(detail.contains("pnpm-workspace.yaml"), "{detail}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            default_catalog_lock,
            "lock untouched"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, catalog_pkg, "pkg untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages nothing"
        );

        // Named catalog (bare `catalog:tools` specifier, real-pnpm spelling).
        let named_catalog_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

catalogs:
  tools:
    left-pad:
      specifier: ^1.3.0
      version: 1.3.0

importers:

  .:
    dependencies:
      left-pad:
        specifier: catalog:tools
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  left-pad@1.3.0: {}
";
        let fx = fixture_with(catalog_pkg, named_catalog_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("catalog"), "{detail}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            named_catalog_lock,
            "lock untouched"
        );
        assert!(!fx.root().join(".socket/vendor").exists());

        // Drifted shape: catalog importer specifier WITHOUT a `catalogs:`
        // section — the importer-side guard must refuse on its own.
        let importer_only_lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      left-pad:
        specifier: 'catalog:'
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  left-pad@1.3.0: {}
";
        let fx = fixture_with(catalog_pkg, importer_only_lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("catalog"), "{detail}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            importer_only_lock,
            "lock untouched"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// A catalog resolving a SIBLING version (1.2.0) must not block
    /// vendoring 1.3.0 consumed through a plain specifier: the guard binds
    /// to the exact target version, and the sibling's catalog wiring stays
    /// valid because its `left-pad@1.2.0` packages entry is never rekeyed.
    #[test]
    fn sibling_version_catalog_entry_does_not_block_vendoring() {
        let lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

catalogs:
  default:
    left-pad:
      specifier: ^1.2.0
      version: 1.2.0

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

  packages/legacy:
    dependencies:
      left-pad:
        specifier: 'catalog:'
        version: 1.2.0

packages:

  left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

snapshots:

  left-pad@1.2.0: {}

  left-pad@1.3.0: {}
";
        assert!(
            check_rewritable_refs(&split_lines(lock), "left-pad", "1.3.0").is_ok(),
            "sibling-version catalog must not refuse the plain 1.3.0 target"
        );
        let refused = check_rewritable_refs(&split_lines(lock), "left-pad", "1.2.0")
            .expect_err("the catalog-consumed 1.2.0 itself must refuse");
        assert!(refused.contains("catalog"), "{refused}");
    }

    /// A lock whose ONLY same-name entry is a SIBLING version's vendored
    /// key (`left-pad@file:…/left-pad-1.2.0.tgz` while vendoring 1.3.0)
    /// has no entry the surgery can target: pre-flight must refuse
    /// `vendor_lock_entry_not_found` BEFORE staging, not pass a
    /// version-blind ours-probe and then die mid-surgery with a
    /// misleading "vanished mid-rewrite" error + an orphaned artifact dir.
    #[tokio::test]
    async fn sibling_only_vendored_lock_refuses_entry_not_found() {
        let uuid2 = "22222222-3333-4444-8555-666666666666";
        let tgz12 = format!(".socket/vendor/npm/{uuid2}/left-pad-1.2.0.tgz");
        let pkg = format!(
            "{{\n  \"name\": \"x\",\n  \"dependencies\": {{\n    \"left-pad\": \"1.2.0\"\n  }},\n  \"pnpm\": {{\n    \"overrides\": {{\n      \"left-pad@1.2.0\": \"file:{tgz12}\"\n    }}\n  }}\n}}\n"
        );
        let lock = format!(
            "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.2.0: file:{tgz12}

importers:

  .:
    dependencies:
      left-pad:
        specifier: file:{tgz12}
        version: file:{tgz12}

packages:

  left-pad@file:{tgz12}:
    resolution: {{integrity: sha512-sibling==, tarball: file:{tgz12}}}
    version: 1.2.0

snapshots:

  left-pad@file:{tgz12}: {{}}
"
        );
        let fx = fixture_with(&pkg, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock untouched");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "refusal stages no artifact"
        );
    }

    /// `gitBranchLockfile` with a branch lock: pnpm installs the branch from
    /// `pnpm-lock.<branch>.yaml`, so wiring `pnpm-lock.yaml` (stale there)
    /// would break every `--frozen-lockfile` install on an overrides
    /// mismatch. Refused before any write, by the pre-flight too (#556).
    #[tokio::test]
    async fn a_git_branch_lock_refuses_before_any_write() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let workspace = "packages:\n  - '.'\ngitBranchLockfile: true\n";
        tokio::fs::write(fx.root().join(PNPM_WORKSPACE), workspace)
            .await
            .unwrap();
        tokio::fs::write(fx.root().join("pnpm-lock.feature.yaml"), P1_BEFORE_LOCK)
            .await
            .unwrap();
        for dry_run in [true, false] {
            let detail =
                expect_refused(fx.vendor(dry_run).await, "vendor_pnpm_git_branch_lockfile");
            assert!(
                detail.contains("pnpm-lock.feature.yaml")
                    && detail.contains("--merge-git-branch-lockfiles"),
                "{detail}"
            );
        }
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(planned, Err("vendor_pnpm_git_branch_lockfile"));
        assert_eq!(looped, Err("vendor_pnpm_git_branch_lockfile"));
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            workspace,
            "workspace untouched"
        );
        assert!(!fx.root().join(".socket/vendor").exists());

        // The setting with no branch lock installs from pnpm-lock.yaml.
        tokio::fs::remove_file(fx.root().join("pnpm-lock.feature.yaml"))
            .await
            .unwrap();
        assert!(matches!(fx.vendor(false).await, VendorOutcome::Done { .. }));
    }

    /// Divergences N15: a CRLF pnpm-lock.yaml (a Windows autocrlf checkout)
    /// is wired like its LF twin and keeps its CRLF endings, as hosted
    /// mode's byte splices keep them, and the revert restores the CRLF
    /// bytes.
    #[tokio::test]
    async fn crlf_lock_is_wired_like_its_lf_twin_and_stays_crlf() {
        let crlf_lock = P1_BEFORE_LOCK.replace('\n', "\r\n");
        let fx = fixture_with(P1_BEFORE_PKG, &crlf_lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let wired = P1_AFTER_LOCK.replace(SPIKE_INTEGRITY, &fx.actual_integrity().await);
        assert_eq!(fx.read(PNPM_LOCK).await, wired.replace('\n', "\r\n"));
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_AFTER_PKG);

        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, crlf_lock, "CRLF bytes restored");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!fx.root().join(".socket/vendor/npm").join(UUID).exists());
    }

    /// N15's one remaining refusal: a lock mixing CRLF and LF has no single
    /// ending to write back, so it is refused naming the line endings (not
    /// the misleading "no packages entry … run `pnpm install`").
    #[tokio::test]
    async fn mixed_line_ending_lock_refuses_naming_line_endings() {
        let mixed = P1_BEFORE_LOCK.replacen('\n', "\r\n", 1);
        let fx = fixture_with(P1_BEFORE_PKG, &mixed).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lockfile_crlf_unsupported");
        assert!(detail.contains("mixes CRLF and LF"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, mixed, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages no artifact"
        );
    }
    #[tokio::test]
    async fn dry_run_writes_nothing() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none());
        assert!(result.files_patched.is_empty());

        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
        assert!(!fx.root().join(".socket/vendor").exists());
        assert_eq!(
            tokio::fs::read(fx.installed().join("index.js"))
                .await
                .unwrap(),
            ORIG_INDEX,
            "vendor never patches in place"
        );
    }

    #[tokio::test]
    async fn v9_revert_respects_the_old_block_boundary() {
        // An older writer recorded everything before the comment.
        // Simulate the untouched tail on both the package and snapshot.
        let before = P1_BEFORE_LOCK.replace("  left-pad@1.3.0: {}", "  left-pad@1.3.0:");
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let tail = "  # note\n    engines: {node: '>=4'}\n";
        let deps = "# keep\n    dependencies:\n      left-pad: 1.2.0\n";
        let with_tails = |text: &str| {
            format!(
                "{}{deps}",
                text.replace("\n\nsnapshots:", &format!("\n{tail}\nsnapshots:"))
            )
        };
        let current = with_tails(&fx.read(PNPM_LOCK).await);
        std::fs::write(fx.root().join(PNPM_LOCK), current).unwrap();
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(outcome.warnings.is_empty(), "{outcome:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, with_tails(&before));
    }

    #[tokio::test]
    async fn a_reflowed_resolution_does_not_consume_an_unrecorded_tail() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let with_tail = |lock: &str| {
            lock.replace(
                "\n\nsnapshots:",
                "\n  # keep\n    engines: {node: '>=4'}\n\nsnapshots:",
            )
        };
        let current = with_tail(&fx.read(PNPM_LOCK).await);
        let start = current.find("  left-pad@file:").unwrap();
        let line = current[start..].lines().nth(1).unwrap();
        let map = line
            .strip_prefix("    resolution: {")
            .unwrap()
            .strip_suffix('}')
            .unwrap();
        let reflow = format!("    resolution:\n      {}", map.replace(", ", "\n      "));
        std::fs::write(
            fx.root().join(PNPM_LOCK),
            current.replacen(line, &reflow, 1),
        )
        .unwrap();
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, with_tail(P1_BEFORE_LOCK));
    }

    #[tokio::test]
    async fn the_same_nested_name_in_another_map_is_outside_the_original() {
        let before = P1_BEFORE_LOCK.replace(
            "\n\nsnapshots:",
            "\n    peerDependencies:\n      react: '*'\n\nsnapshots:",
        );
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let with_tail = |s: &str| {
            s.replace("\n\nsnapshots:", "\n  # note\n    peerDependenciesMeta:\n      react:\n        optional: true\n\nsnapshots:")
        };
        std::fs::write(
            fx.root().join(PNPM_LOCK),
            with_tail(&fx.read(PNPM_LOCK).await),
        )
        .unwrap();
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut merged = entry.unwrap();
        super::super::state::carry_forward_wiring(&prev.unwrap(), &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, with_tail(&before));
    }

    #[tokio::test]
    async fn a_nested_field_after_a_comment_reverts_once_after_a_second_patch() {
        let before = P1_BEFORE_LOCK.replace(
            "  left-pad@1.3.0: {}",
            "  left-pad@1.3.0:\n    dependencies:\n      react: 1.0.0\n      vue: 2.0.0",
        );
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let changed = fx
            .read(PNPM_LOCK)
            .await
            .replace("      vue:", "  # note\n      vue:");
        std::fs::write(fx.root().join(PNPM_LOCK), changed).unwrap();
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut merged = entry.unwrap();
        super::super::state::carry_forward_wiring(&prev.unwrap(), &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn v9_restores_a_reference_recorded_under_a_keyed_comment() {
        let before = P1_BEFORE_LOCK.replace("      left-pad:", "  # pinned: keep\n      left-pad:");
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        for kind in [KIND_LOCK_SNAPSHOT_REF, KIND_LOCK_IMPORTER_DEP] {
            rec_mut(&mut entry, kind).key = Some("# pinned|left-pad".to_string());
        }
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn replacing_a_patch_keeps_originals_recorded_under_a_keyed_comment() {
        let before = P1_BEFORE_LOCK.replace("      left-pad:", "  # pinned: keep\n      left-pad:");
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut previous = entry.unwrap();
        for kind in [KIND_LOCK_SNAPSHOT_REF, KIND_LOCK_IMPORTER_DEP] {
            rec_mut(&mut previous, kind).key = Some("# pinned|left-pad".to_string());
        }
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, next, _) = expect_done(fx.vendor(false).await);
        let mut merged = next.unwrap();
        super::super::state::carry_forward_wiring(&previous, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn replacing_a_patch_keeps_distinct_ranges_under_two_importer_comments() {
        let before = P1_BEFORE_LOCK
            .replacen("      left-pad:\n        specifier: 1.3.0", "  # a-note: keep\n      left-pad:\n        specifier: ^1.0.0", 1)
            .replace("\npackages:\n", "\n  apps/b:\n    dependencies:\n  # b-note: keep\n      left-pad:\n        specifier: ~1.3.0\n        version: 1.3.0\n\npackages:\n");
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut previous = entry.unwrap();
        for rec in &mut previous.wiring {
            if rec.kind == KIND_LOCK_IMPORTER_DEP {
                rec.key = Some(
                    match rec.key.as_deref().unwrap() {
                        ".|left-pad" => "# a-note|left-pad",
                        "apps/b|left-pad" => "# b-note|left-pad",
                        other => panic!("unexpected key {other}"),
                    }
                    .to_string(),
                );
            }
        }
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, next, _) = expect_done(fx.vendor(false).await);
        let mut merged = next.unwrap();
        super::super::state::carry_forward_wiring(&previous, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn replacing_a_patch_keeps_the_original_under_each_snapshot_comment() {
        let before = P1_BEFORE_LOCK.replace("      left-pad: 1.3.0\n", "  # a-note: keep\n      left-pad: 1.3.0\n\n  other@1.0.0:\n    dependencies:\n  # b-note: keep\n      left-pad: 1.3.0\n");
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut previous = entry.unwrap();
        let mut old = previous
            .wiring
            .iter_mut()
            .filter(|r| r.kind == KIND_LOCK_SNAPSHOT_REF);
        old.next().unwrap().key = Some("# a-note|left-pad".into());
        old.next().unwrap().key = Some("# b-note|left-pad".into());
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, next, _) = expect_done(fx.vendor(false).await);
        let mut merged = next.unwrap();
        super::super::state::carry_forward_wiring(&previous, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[test]
    fn a_comment_added_above_an_owned_field_does_not_duplicate_it() {
        let original = split_lines("  a@1:\n    resolution: {}\n    engines: {}\n");
        let second = split_lines(
            "  a@file:pkg:\n    resolution: {}\n    version: 1\n  # node\n    engines: {}\n",
        );
        assert_eq!(owned_fragment(&original, &second), second);
    }

    #[tokio::test]
    async fn v9_old_fragment_survives_a_second_patch() {
        let before = P1_BEFORE_LOCK.replace("  left-pad@1.3.0: {}", "  left-pad@1.3.0:");
        let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let suffix = |text: &str| {
            let lock = text.replace(
                "\n\nsnapshots:",
                "\n  # note\n    engines: {node: '>=4'}\n\nsnapshots:",
            );
            format!("{lock}# keep\n    dependencies:\n      left-pad: 1.2.0\n")
        };
        std::fs::write(fx.root().join(PNPM_LOCK), suffix(&fx.read(PNPM_LOCK).await)).unwrap();
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut merged = entry.unwrap();
        super::super::state::carry_forward_wiring(&prev.unwrap(), &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, suffix(&before));
    }

    #[tokio::test]
    async fn v9_comment_before_the_last_dropped_field_round_trips() {
        let before = P1_BEFORE_LOCK.replace(
            "    deprecated: use String.prototype.padStart()\n\nsnapshots:",
            "  # note\n    deprecated: use String.prototype.padStart()\n\nsnapshots:",
        );
        assert_ne!(before, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn v9_commented_fields_survive_replacement() {
        let note = "# why this resolution\n    engines: {node: '>=4'}\n";
        let before = P1_BEFORE_LOCK.replace("\n\nsnapshots:", &format!("\n{note}\nsnapshots:"));
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(fx.read(PNPM_LOCK).await.contains(note));
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{outcome:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn v9_an_indented_note_after_an_in_sync_package_does_not_require_a_rewrite() {
        let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        expect_done(fx.vendor(false).await);
        let original = fx.read(PNPM_LOCK).await;
        let live = original.replace("\n\nsnapshots:", "\n\n    # a note\n\nsnapshots:");
        assert_ne!(original, live);
        std::fs::write(fx.root().join(PNPM_LOCK), &live).unwrap();
        for dry in [true, false] {
            let (result, entry, _) = expect_done(fx.vendor(dry).await);
            assert!(result.success && entry.is_none(), "{result:?}");
            assert_eq!(fx.read(PNPM_LOCK).await, live);
        }
        // A different artifact would still have to rebuild the entry.
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        for dry in [true, false] {
            let detail = expect_refused(fx.vendor(dry).await, "vendor_lock_entry_unsupported");
            assert!(detail.contains("multiline"), "{detail}");
            assert_eq!(fx.read(PNPM_LOCK).await, live);
        }
        assert_eq!(
            preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await,
            [Err("vendor_lock_entry_unsupported")]
        );
    }

    #[test]
    fn pnpm_restore_unrecorded_legacy_deps_ignores_keyed_comments() {
        let before = "packages:\n  /a/1:\n    dependencies:\n  # pinned: keep\n      p: file:owned\n  /b/1:\n    optionalDependencies:\n    # pinned: keep\n      p: file:owned\n";
        let mut lines = split_lines(before);
        assert!(restore_dep_map_refs(
            &mut lines,
            "packages",
            "p",
            "1.0.0",
            true,
            &|v| v == "file:owned"
        ));
        assert_eq!(lines.join("\n"), before.replace("file:owned", "1.0.0"));
    }

    #[test]
    fn pnpm_split_integrity_target_is_part_of_the_settings() {
        for target in ["resource", "'resource'", "tar"] {
            let live = format!("settings:\n  autoInstallPeers: true\noverrides:\n  p>left-pad@1.3.0: file:a.tgz\n\n# note\n  integrityTarget: {target}\n\nimporters:\n");
            let lines = split_lines(&live);
            let (start, end) = section_bounds(&lines, "overrides").unwrap();
            assert_eq!(overrides_end(&lines, start, end), 4, "{live}");
        }
    }

    #[tokio::test]
    async fn v9_target_field_with_two_paragraphs_is_refused_before_writing() {
        let before = P1_BEFORE_LOCK.replace(
            "    deprecated: use String.prototype.padStart()\n\nsnapshots:",
            "    deprecated: |-\n      first\n\n      last\n    engines: {node: '>=4'}\n\nsnapshots:",
        );
        assert_ne!(before, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        for dry in [true, false] {
            let detail = expect_refused(fx.vendor(dry).await, "vendor_lock_entry_unsupported");
            assert!(detail.contains("multiline"), "{detail}");
            assert_eq!(fx.read(PNPM_LOCK).await, before);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        }
    }

    #[tokio::test]
    async fn v9_comments_must_not_split_the_lock_edit() {
        for section in ["snapshots", "importers"] {
            let commented = |lock: &str| {
                lock.replacen("packages:\n", "packages:\n# package note\n", 1)
                    .replacen(
                        &format!("{section}:\n"),
                        &format!("{section}:\n# section note\n"),
                        1,
                    )
                    .replacen("      left-pad:\n", "      left-pad:\n# direct\n", 1)
                    .replacen(
                        "    dependencies:\n      left-pad: ",
                        "    dependencies:\n# transitive\n      left-pad: ",
                        1,
                    )
            };
            let before = commented(P1_BEFORE_LOCK);
            let fx = fixture_with(P1_BEFORE_PKG, &before).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let expected = P1_AFTER_LOCK.replace(SPIKE_INTEGRITY, &fx.actual_integrity().await);
            assert_eq!(fx.read(PNPM_LOCK).await, commented(&expected), "{section}");
            let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(fx.read(PNPM_LOCK).await, before);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        }
    }

    #[tokio::test]
    async fn revert_round_trips_both_files_and_removes_the_artifact() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let tgz_path = fx.root().join(fx.rel_tgz());
        assert!(tgz_path.exists());

        // Dry-run revert touches nothing.
        let outcome = revert_pnpm(&entry, fx.root(), true).await;
        assert!(outcome.success);
        assert!(tgz_path.exists());
        assert_ne!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "package.json byte-restored"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK,
            "lock byte-restored"
        );
        assert!(!tgz_path.exists());
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    // ── two-document locks (#466) ──────────────────────────────────────────
    // pnpm >= 11 writes `pnpm-lock.yaml` as two YAML documents when the
    // project has config dependencies (`pnpm add --config`, pnpm 11 and 12)
    // or pins pnpm through `packageManager` (pnpm 12): an env document with
    // its own `importers:` / `packages:` / `snapshots:`, then the project
    // lock. Provenance: captured from pnpm 12.8.1 (`packageManager:
    // "pnpm@12.8.1"`; the 14 `@pnpm/exe.*` platform entries trimmed to one)
    // and pnpm 11.27.0 (`pnpm add --config left-pad@1.3.0`).
    const ENV_DOC_PACKAGE_MANAGER: &str = "lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.8.1
        version: 12.8.1

packages:

  '@pnpm/exe.linux-x64@12.8.1':
    resolution: {integrity: sha512-8bDZ0lZlCdi2rvnFul7EYgcC7zKeWSe76y8JV2oXobaS8p9i9d6PSf6LgLtTM0fI7R9Oh4eLCbveXyNDMmvZ+g==}
    cpu: [x64]
    os: [linux]
    libc: [glibc]

  pnpm@12.8.1:
    resolution: {integrity: sha512-9kupB1B/XOr+BsjTjmBS0BeURFgOwSed3Vv8EctIqoomRLZlmOB+dh2oSHKp/FfV+QK4f6SdAkGY1VhhKqu+RQ==}
    engines: {node: '>=18.*'}
    hasBin: true

snapshots:

  '@pnpm/exe.linux-x64@12.8.1':
    optional: true

  pnpm@12.8.1:
    optionalDependencies:
      '@pnpm/exe.linux-x64': 12.8.1
";
    /// The vendored package is ALSO a config dependency: the env document
    /// carries its registry key (the config dependency's own copy).
    const ENV_DOC_CONFIG_DEP: &str = "lockfileVersion: '9.0'

importers:

  .:
    configDependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

snapshots:

  left-pad@1.3.0: {}
";

    /// A workspace whose member `a` installs `left-pad@1.3.0` from the
    /// registry while member `b` installs a `file:` copy of the same release
    /// (`copy_key` names its packages entry, `copy_entry` the entry's body).
    fn file_copy_lock(copy_key: &str, copy_entry: &str) -> String {
        let copy_version = copy_key.split_once('@').map_or("", |(_, v)| v);
        format!(
            "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .: {{}}

  packages/a:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

  packages/b:
    dependencies:
      left-pad:
        specifier: file:../../{path}
        version: {copy_version}

packages:

  left-pad@1.3.0:
    resolution: {{integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}}
    deprecated: use String.prototype.padStart()

  {copy_key}:
{copy_entry}

snapshots:

  left-pad@1.3.0: {{}}

  {copy_key}: {{}}
",
            path = copy_version.trim_start_matches("file:"),
        )
    }

    /// #935: vendoring writes an override pnpm applies to the registry edge
    /// only, so a `file:` directory or tarball copy of the same
    /// `name@version` elsewhere in the lock keeps installing the user's
    /// unpatched bytes. The run still wires the registry entry, but names
    /// that copy (`vendor_copy_unpatched`) instead of reporting a clean
    /// success. A `file:` copy of another version, or one whose package
    /// can't be read, is not named.
    #[tokio::test]
    async fn file_copy_of_the_vendored_release_is_named() {
        let directory = "    resolution: {directory: forks/left-pad, type: directory}";
        let tarball = "    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==, tarball: file:forks/left-pad-1.3.0.tgz}\n    version: 1.3.0";
        let tarball_old = "    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==, tarball: file:forks/left-pad-1.2.0.tgz}\n    version: 1.2.0";
        // (case, packages key, entry, the copy's package.json, named?)
        let cases = [
            (
                "directory",
                "left-pad@file:forks/left-pad",
                directory,
                Some(r#"{"name":"left-pad","version":"1.3.0"}"#),
                true,
            ),
            (
                "tarball",
                "left-pad@file:forks/left-pad-1.3.0.tgz",
                tarball,
                None,
                true,
            ),
            (
                "directory of another version",
                "left-pad@file:forks/left-pad",
                directory,
                Some(r#"{"name":"left-pad","version":"1.2.0"}"#),
                false,
            ),
            (
                "unreadable directory",
                "left-pad@file:forks/left-pad",
                directory,
                None,
                false,
            ),
            (
                "tarball of another version",
                "left-pad@file:forks/left-pad-1.2.0.tgz",
                tarball_old,
                None,
                false,
            ),
        ];
        for (case, key, entry, manifest, named) in cases {
            let lock = file_copy_lock(key, entry);
            let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
            tokio::fs::write(
                fx.root().join(PNPM_WORKSPACE),
                "packages:\n  - packages/*\n",
            )
            .await
            .unwrap();
            if let Some(manifest) = manifest {
                let dir = fx.root().join("forks/left-pad");
                tokio::fs::create_dir_all(&dir).await.unwrap();
                tokio::fs::write(dir.join(PACKAGE_JSON), manifest)
                    .await
                    .unwrap();
            }
            for dry_run in [true, false] {
                let (result, _, warnings) = expect_done(fx.vendor(dry_run).await);
                assert!(result.success, "{case}: {:?}", result.error);
                let copies: Vec<&VendorWarning> = warnings
                    .iter()
                    .filter(|w| w.code == VENDOR_COPY_UNPATCHED)
                    .collect();
                if named {
                    assert_eq!(copies.len(), 1, "{case} dry_run={dry_run}: {warnings:?}");
                    assert!(
                        copies[0].detail.contains(key)
                            && copies[0].detail.contains("left-pad@1.3.0")
                            && copies[0].detail.contains("UNPATCHED"),
                        "{case}: {}",
                        copies[0].detail
                    );
                } else {
                    assert!(copies.is_empty(), "{case} dry_run={dry_run}: {warnings:?}");
                }
            }
            // The copy's entry is never rewired.
            assert!(
                fx.read(PNPM_LOCK).await.contains(&format!("  {key}:\n")),
                "{case}"
            );
        }
    }

    /// pnpm's two-document layout: `---`, the env document, `---`, the
    /// project lock.
    fn two_doc(env: &str, project: &str) -> String {
        format!("---\n{env}\n---\n{project}")
    }

    /// N11: a project that pins pnpm 1 / 2 installs from `shrinkwrap.yaml`,
    /// so its `pnpm-lock.yaml` is stray. Vendoring refuses it, with nothing
    /// written, instead of wiring a lock pnpm never reads, which is the
    /// choice hosted mode and discovery make (`plan::governing_pnpm_lock`).
    /// With no pin, the `pnpm-lock.yaml` governs and is vendored as before.
    #[tokio::test]
    async fn a_pnpm_2_pin_beside_a_shrinkwrap_refuses() {
        let shrinkwrap = "shrinkwrapVersion: 3\nshrinkwrapMinorVersion: 9\n";
        let pinned = P1_BEFORE_PKG.replacen('{', "{\n  \"packageManager\": \"pnpm@2.25.7\",", 1);
        let fx = fixture_with(&pinned, P1_BEFORE_LOCK).await;
        tokio::fs::write(fx.root().join("shrinkwrap.yaml"), shrinkwrap)
            .await
            .unwrap();
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(
            detail.contains("pnpm 1 / 2") && detail.contains("shrinkwrap.yaml"),
            "{detail}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, pinned, "pkg untouched");
        assert!(!fx.root().join(".socket/vendor").exists());

        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::write(fx.root().join("shrinkwrap.yaml"), shrinkwrap)
            .await
            .unwrap();
        assert!(matches!(fx.vendor(false).await, VendorOutcome::Done { .. }));
    }

    /// N15 on pnpm 11's two-document lock: vendored, then checked out with
    /// autocrlf (`---\r` separators), the lock reverts to its CRLF bytes:
    /// the document check reads the LF form, so `---\r` is a separator.
    #[tokio::test]
    async fn crlf_two_document_lock_reverts() {
        let before = two_doc(ENV_DOC_CONFIG_DEP, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let crlf = fx.read(PNPM_LOCK).await.replace('\n', "\r\n");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &crlf)
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PNPM_LOCK).await, before.replace('\n', "\r\n"));
    }

    /// A revert over a lock or workspace file that MIXES CRLF and LF fails
    /// before any write, dry run included, as vendoring refuses such a
    /// file: every surface and the artifact stay as they are.
    #[tokio::test]
    async fn mixed_line_ending_revert_fails_before_any_write() {
        for file in [PNPM_LOCK, PNPM_WORKSPACE] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let mixed = fx.read(file).await.replacen('\n', "\r\n", 1);
            tokio::fs::write(fx.root().join(file), &mixed)
                .await
                .unwrap();
            let pkg = fx.read(PACKAGE_JSON).await;
            for dry_run in [true, false] {
                let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
                assert!(!outcome.success, "{file}");
                let error = outcome.error.unwrap_or_default();
                assert!(
                    error.contains(&format!("{file} mixes CRLF and LF")),
                    "{error}"
                );
            }
            assert_eq!(fx.read(file).await, mixed, "{file} left alone");
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "{file}: nothing reverted");
            assert!(
                fx.root().join(fx.rel_tgz()).exists(),
                "{file}: artifact kept"
            );
        }
    }

    /// #466: vendoring a two-document lock edits the PROJECT document only —
    /// byte-for-byte the single-document oracle — and leaves the env
    /// document untouched, even when a config dependency shares the
    /// vendored package's registry key (the edits used to land in the env
    /// document, so a frozen install failed). The in-sync re-run is stable
    /// and the revert restores the two-document lock byte-for-byte.
    #[tokio::test]
    async fn two_document_lock_vendors_and_reverts_the_project_document() {
        for (env, config_dep) in [(ENV_DOC_PACKAGE_MANAGER, false), (ENV_DOC_CONFIG_DEP, true)] {
            let before = two_doc(env, P1_BEFORE_LOCK);
            let fx = fixture_with(P1_BEFORE_PKG, &before).await;
            let preflight =
                preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await;
            assert_eq!(preflight, vec![Ok(())], "config_dep={config_dep}");

            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.expect("success carries a ledger entry");
            let actual = fx.actual_integrity().await;
            let after = two_doc(env, &P1_AFTER_LOCK.replace(SPIKE_INTEGRITY, &actual));
            assert_eq!(fx.read(PNPM_LOCK).await, after, "config_dep={config_dep}");
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_AFTER_PKG);
            assert_eq!(
                warnings
                    .iter()
                    .any(|w| w.code == VENDOR_CONFIG_DEPENDENCY_UNPATCHED),
                config_dep,
                "{warnings:?}"
            );

            // In sync: nothing rewritten.
            let (result, entry2, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(entry2.is_none(), "an in-sync re-run records nothing");
            assert_eq!(fx.read(PNPM_LOCK).await, after);

            for dry_run in [true, false] {
                let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            }
            assert_eq!(fx.read(PNPM_LOCK).await, before, "config_dep={config_dep}");
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
            assert!(!fx.root().join(PNPM_WORKSPACE).exists());
            assert!(!fx.root().join(fx.rel_tgz()).exists());
        }
    }

    /// #466: a project vendored on a single-document lock that pnpm later
    /// re-wrote as two documents (`packageManager` added on pnpm 12) reverts
    /// the project document byte-exactly. Every lock record used to read as
    /// drifted, so the revert left the lock wired to the artifact while
    /// still removing the package.json / workspace overrides.
    #[tokio::test]
    async fn revert_after_the_lock_became_two_documents_restores_the_project_document() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = fx.read(PNPM_LOCK).await;
        tokio::fs::write(
            fx.root().join(PNPM_LOCK),
            two_doc(ENV_DOC_PACKAGE_MANAGER, &vendored),
        )
        .await
        .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            two_doc(ENV_DOC_PACKAGE_MANAGER, P1_BEFORE_LOCK)
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!fx.root().join(fx.rel_tgz()).exists());
    }

    /// Multi-document locks the planner cannot classify — three documents,
    /// a first document that is not pnpm's env document, a BOM before the
    /// separator, an end marker — are refused before any write (dry run and
    /// pre-flight included), and a revert over one fails, dry run included,
    /// with every surface untouched: a guessed document would either edit
    /// the wrong copy or half-revert the project.
    #[tokio::test]
    async fn unclassifiable_multi_document_lock_is_refused_and_not_half_reverted() {
        let not_env = ENV_DOC_PACKAGE_MANAGER.replace("configDependencies: {}", "dependencies: {}");
        let unclassifiable = [
            format!(
                "---\n{ENV_DOC_PACKAGE_MANAGER}\n---\n{ENV_DOC_CONFIG_DEP}\n---\n{}",
                P1_BEFORE_LOCK
            ),
            two_doc(&not_env, P1_BEFORE_LOCK),
            format!(
                "\u{feff}{}",
                two_doc(ENV_DOC_PACKAGE_MANAGER, P1_BEFORE_LOCK)
            ),
            format!("{}...\n", two_doc(ENV_DOC_PACKAGE_MANAGER, P1_BEFORE_LOCK)),
            two_doc(
                ENV_DOC_PACKAGE_MANAGER,
                &P1_BEFORE_LOCK.replace("lockfileVersion: '9.0'", "lockfileVersion: '6.0'"),
            ),
        ];
        for lock in &unclassifiable {
            let fx = fixture_with(P1_BEFORE_PKG, lock).await;
            for dry_run in [true, false] {
                let blobs = fx.root().join(".socket/blobs");
                let outcome = crate::vendor::test_support::vendor_pnpm(
                    "pkg:npm/left-pad@1.3.0",
                    &fx.installed(),
                    fx.root(),
                    &fx.record,
                    &PatchSources::blobs_only(&blobs),
                    "2026-06-09T00:00:00Z",
                    dry_run,
                    false,
                    None,
                )
                .await;
                expect_refused(outcome, VENDOR_PNPM_LOCK_MULTI_DOCUMENT);
            }
            let preflight =
                preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await;
            assert_eq!(preflight, vec![Err(VENDOR_PNPM_LOCK_MULTI_DOCUMENT)]);
            assert_eq!(&fx.read(PNPM_LOCK).await, lock);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
            assert!(!fx.root().join(".socket/vendor").exists());
            assert!(!fx.root().join(PNPM_WORKSPACE).exists());
        }

        // Revert: vendored on a single-document lock, then the lock became
        // unclassifiable (three documents).
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendored = fx.read(PNPM_LOCK).await;
        let lock =
            format!("---\n{ENV_DOC_PACKAGE_MANAGER}\n---\n{ENV_DOC_CONFIG_DEP}\n---\n{vendored}");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &lock)
            .await
            .unwrap();
        let ws = fx.read(PNPM_WORKSPACE).await;
        for dry_run in [true, false] {
            let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must fail closed");
            let error = outcome.error.unwrap_or_default();
            assert!(error.contains(PNPM_LOCK), "{error}");
        }
        assert_eq!(fx.read(PNPM_LOCK).await, lock);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_AFTER_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
        assert!(fx.root().join(fx.rel_tgz()).exists());
    }

    /// A CRLF, BOM or BOM+CRLF+tab `package.json` (a Windows / autocrlf
    /// checkout) keeps its layout: the vendored file differs from the
    /// original only in `pnpm.overrides`, and the revert is byte-exact
    /// (#662).
    #[tokio::test]
    async fn vendor_and_revert_keep_package_json_layout() {
        use crate::vendor::test_support::{relayout, JSON_LAYOUTS};
        for (tag, bom, crlf, tab) in JSON_LAYOUTS {
            let before = relayout(P1_BEFORE_PKG, bom, crlf, tab);
            let fx = fixture_with(&before, P1_BEFORE_LOCK).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                relayout(P1_AFTER_PKG, bom, crlf, tab),
                "{tag}: vendored package.json keeps its layout"
            );
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                P1_AFTER_LOCK.replace(SPIKE_INTEGRITY, &fx.actual_integrity().await),
                "{tag}: lock unaffected by the manifest layout"
            );

            let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                before,
                "{tag}: package.json byte-restored"
            );
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "{tag}");
        }
    }

    /// A manifest that is not in `JSON.stringify` form (inline arrays,
    /// `\u` escapes, exponent and oversized numbers, duplicate keys, one
    /// line, …) keeps every byte vendoring does not own: the vendored file
    /// is the original with the override inserted, and the revert restores
    /// the original bytes. A re-serialized manifest reflowed the file and
    /// changed number values (`5.173e28` came back another double).
    #[tokio::test]
    async fn vendor_and_revert_change_only_the_override_bytes_of_package_json() {
        use crate::vendor::test_support::{handwritten_manifests, sole_insertion};
        const PRIVATE: &str = "  \"private\": true,\n";
        let mut cases: Vec<(&str, String, String)> = handwritten_manifests(P1_BEFORE_PKG)
            .into_iter()
            .map(|(tag, pkg)| (tag, pkg, P1_BEFORE_LOCK.to_string()))
            .collect();
        // Override tables the user already had stay theirs: one holding
        // another package's pin (mirrored in the lock, as pnpm keeps it),
        // and empty ones.
        cases.push((
            "existing-overrides",
            P1_BEFORE_PKG.replace(
                PRIVATE,
                &format!("{PRIVATE}  \"pnpm\": {{ \"overrides\": {{ \"zzz\": \"1.0.0\" }} }},\n"),
            ),
            P1_BEFORE_LOCK.replace("importers:\n", "overrides:\n  zzz: 1.0.0\n\nimporters:\n"),
        ));
        for (tag, table) in [
            ("empty-overrides", "{\n    \"overrides\": {}\n  }"),
            ("empty-inline-overrides", "{ \"overrides\": { } }"),
            ("empty-pnpm", "{}"),
        ] {
            cases.push((
                tag,
                P1_BEFORE_PKG.replace(PRIVATE, &format!("{PRIVATE}  \"pnpm\": {table},\n")),
                P1_BEFORE_LOCK.to_string(),
            ));
        }
        for (tag, before, lock) in cases {
            let fx = fixture_with(&before, &lock).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            let vendored = fx.read(PACKAGE_JSON).await;
            let added =
                sole_insertion(before.as_bytes(), vendored.as_bytes()).unwrap_or_else(|| {
                    panic!("{tag}: vendoring changed bytes it does not own:\n{vendored}")
                });
            let added = String::from_utf8(added).unwrap();
            assert!(
                added.contains("left-pad@1.3.0") && added.contains(UUID),
                "{tag}: {added}"
            );
            let doc = parse_json_manifest(vendored.as_bytes()).unwrap();
            assert_eq!(
                doc["pnpm"]["overrides"]["left-pad@1.3.0"],
                format!("file:{}", fx.rel_tgz()),
                "{tag}: {vendored}"
            );

            let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                before,
                "{tag}: package.json byte-restored"
            );
            assert_eq!(fx.read(PNPM_LOCK).await, lock, "{tag}");
        }
    }

    /// A package added after vendoring that depends on the vendored one
    /// gets its reference written as the `file:` spec, with no ledger
    /// record. The revert restores it with the recorded ones: left in
    /// place it names an entry the revert just rekeyed away, and pnpm
    /// fails every install ("Broken lockfile: no entry for …") while the
    /// revert reported success and deleted the artifact.
    #[tokio::test]
    async fn revert_restores_a_dependents_reference_added_after_vendoring() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let rel = fx.rel_tgz();
        let with_dependent = |lock: &str, reference: &str| {
            let lock = lock.replace(
                "\n\nsnapshots:\n",
                "\n\n  newdep@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n\nsnapshots:\n",
            );
            format!("{lock}\n  newdep@1.0.0:\n    dependencies:\n      left-pad: {reference}\n")
        };
        let vendored = with_dependent(&fx.read(PNPM_LOCK).await, &format!("file:{rel}"));
        tokio::fs::write(fx.root().join(PNPM_LOCK), &vendored)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            with_dependent(P1_BEFORE_LOCK, "1.3.0"),
            "every reference to the artifact is back on the registry release"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// A newer patch finds a dependent's reference on the older tarball
    /// and records it with no original. No earlier record gives one when
    /// the dependent was vendored since (its block moved to its tarball's
    /// key) or added since (pnpm wrote the reference). The sweep restores
    /// such a reference, so its record is not drift: before, the revert
    /// put every byte back, then kept the artifact and the ledger entry
    /// for a record it reported as left alone.
    #[tokio::test]
    async fn revert_after_a_newer_patch_restores_refs_recorded_with_no_original() {
        const NEWER_UUID: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        const PARENT_TGZ: &str =
            "file:.socket/vendor/npm/1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e/parent-pkg-1.0.0.tgz";
        let with_dependent = |lock: &str, key: &str, reference: &str| {
            let entry = format!("\n\n  {key}:\n    resolution: {{integrity: sha512-AAAA}}");
            let lock = lock.replace("\n\nsnapshots:\n", &format!("{entry}\n\nsnapshots:\n"));
            format!("{lock}\n  {key}:\n    dependencies:\n      left-pad: {reference}\n")
        };
        // The dependent's key before vendoring (if it was there) and at
        // the newer patch.
        for (tag, at_first, at_newer) in [
            (
                "vendored since",
                Some("parent-pkg@1.0.0"),
                format!("parent-pkg@{PARENT_TGZ}"),
            ),
            ("added since", None, "newdep@1.0.0".to_string()),
        ] {
            let before = match at_first {
                Some(key) => with_dependent(P1_BEFORE_LOCK, key, "1.3.0"),
                None => P1_BEFORE_LOCK.to_string(),
            };
            let mut fx = fixture_with(P1_BEFORE_PKG, &before).await;
            let (_, prev, _) = expect_done(fx.vendor(false).await);
            let prev = prev.unwrap();
            let lock = fx.read(PNPM_LOCK).await;
            let lock = match at_first {
                Some(key) => lock.replace(&format!("{key}:"), &format!("{at_newer}:")),
                None => with_dependent(&lock, &at_newer, &format!("file:{}", fx.rel_tgz())),
            };
            tokio::fs::write(fx.root().join(PNPM_LOCK), &lock)
                .await
                .unwrap();

            fx.record.uuid = NEWER_UUID.to_string();
            let (_, newer, _) = expect_done(fx.vendor(false).await);
            let mut merged = newer.unwrap();
            super::super::state::carry_forward_wiring(&prev, &mut merged);

            let outcome = revert_pnpm(&merged, fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                with_dependent(P1_BEFORE_LOCK, &at_newer, "1.3.0"),
                "{tag}"
            );
            let newer_dir = fx.root().join(".socket/vendor/npm").join(NEWER_UUID);
            assert!(
                !newer_dir.exists(),
                "{tag}: the artifact outlived the revert"
            );
        }
    }

    /// The same for a workspace importer added since: the newer patch
    /// records its entry with no original, and the sweep restores it from
    /// the range its package.json declares. With no range to read the
    /// revert refuses before any write, as it does for an importer with no
    /// record: before, it restored the registry entry under an importer
    /// still on the tarball, a lock pnpm rejects.
    #[tokio::test]
    async fn revert_after_a_newer_patch_restores_an_importer_added_since_or_refuses_whole() {
        const NEWER_UUID: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        let lib = |spec: &str, version: &str| {
            format!(
                "\n\n  packages/lib:\n    dependencies:\n      left-pad:\n        \
                 specifier: {spec}\n        version: {version}\n\npackages:\n"
            )
        };
        for declared in [true, false] {
            let mut fx = fixture_with(P7_BEFORE_PKG, P7_BEFORE_LOCK).await;
            let (_, prev, _) = expect_done(fx.vendor(false).await);
            let prev = prev.unwrap();
            let rel = fx.rel_tgz();
            let vendored = fx.read(PNPM_LOCK).await.replace(
                "\n\npackages:\n",
                &lib(&format!("file:../../{rel}"), &format!("file:{rel}")),
            );
            tokio::fs::write(fx.root().join(PNPM_LOCK), &vendored)
                .await
                .unwrap();
            if declared {
                let dir = fx.root().join("packages/lib");
                tokio::fs::create_dir_all(&dir).await.unwrap();
                let manifest = r#"{"name": "lib", "dependencies": {"left-pad": "^1.3.0"}}"#;
                tokio::fs::write(dir.join(PACKAGE_JSON), manifest)
                    .await
                    .unwrap();
            }

            fx.record.uuid = NEWER_UUID.to_string();
            let (_, newer, _) = expect_done(fx.vendor(false).await);
            let mut merged = newer.unwrap();
            super::super::state::carry_forward_wiring(&prev, &mut merged);
            let (lock, pkg) = (fx.read(PNPM_LOCK).await, fx.read(PACKAGE_JSON).await);
            let ws = fx.read(PNPM_WORKSPACE).await;

            let outcome = revert_pnpm(&merged, fx.root(), false).await;
            let newer_dir = fx.root().join(".socket/vendor/npm").join(NEWER_UUID);
            if declared {
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
                assert_eq!(
                    fx.read(PNPM_LOCK).await,
                    P7_BEFORE_LOCK.replace("\n\npackages:\n", &lib("^1.3.0", "1.3.0"))
                );
                assert_eq!(fx.read(PACKAGE_JSON).await, P7_BEFORE_PKG);
                assert!(!newer_dir.exists(), "the artifact outlived the revert");
                continue;
            }
            assert!(!outcome.success, "an unrestorable reference must refuse");
            assert!(!outcome.kept_artifact);
            let error = outcome.error.unwrap_or_default();
            assert!(
                error.contains("packages/lib") && error.contains("nothing was reverted"),
                "{error}"
            );
            assert!(outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_still_wired_revert_blocked"));
            assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock untouched");
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "manifest untouched");
            assert_eq!(
                fx.read(PNPM_WORKSPACE).await,
                ws,
                "workspace file untouched"
            );
            assert!(newer_dir.exists(), "artifact kept");
        }
    }

    /// The same for a workspace importer added after vendoring: its
    /// `specifier:` goes back to the range its own package.json declares.
    /// When that range cannot be read the revert refuses before any write,
    /// rather than leave a lock that names the vendored tarball beside a
    /// registry entry, or delete the tarball it still installs from.
    #[tokio::test]
    async fn revert_restores_an_importer_added_after_vendoring_or_refuses_whole() {
        let lib = |spec: &str, version: &str| {
            format!(
                "\n\n  packages/lib:\n    dependencies:\n      left-pad:\n        \
                 specifier: {spec}\n        version: {version}\n\npackages:\n"
            )
        };
        for declared in [true, false] {
            let fx = fixture_with(P7_BEFORE_PKG, P7_BEFORE_LOCK).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let rel = fx.rel_tgz();
            let vendored = fx.read(PNPM_LOCK).await.replace(
                "\n\npackages:\n",
                &lib(&format!("file:../../{rel}"), &format!("file:{rel}")),
            );
            tokio::fs::write(fx.root().join(PNPM_LOCK), &vendored)
                .await
                .unwrap();
            if declared {
                let dir = fx.root().join("packages/lib");
                tokio::fs::create_dir_all(&dir).await.unwrap();
                let manifest = r#"{"name": "lib", "dependencies": {"left-pad": "^1.3.0"}}"#;
                tokio::fs::write(dir.join(PACKAGE_JSON), manifest)
                    .await
                    .unwrap();
            }
            let (pkg, ws) = (fx.read(PACKAGE_JSON).await, fx.read(PNPM_WORKSPACE).await);

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            if declared {
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
                assert_eq!(
                    fx.read(PNPM_LOCK).await,
                    P7_BEFORE_LOCK.replace("\n\npackages:\n", &lib("^1.3.0", "1.3.0"))
                );
                assert_eq!(fx.read(PACKAGE_JSON).await, P7_BEFORE_PKG);
                assert!(!fx.root().join(".socket/vendor").exists());
                continue;
            }
            assert!(!outcome.success, "an unrestorable reference must refuse");
            assert!(!outcome.kept_artifact);
            let error = outcome.error.unwrap_or_default();
            assert!(
                error.contains("packages/lib") && error.contains("nothing was reverted"),
                "{error}"
            );
            assert!(outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_still_wired_revert_blocked"));
            assert_eq!(fx.read(PNPM_LOCK).await, vendored, "lock untouched");
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "manifest untouched");
            assert_eq!(
                fx.read(PNPM_WORKSPACE).await,
                ws,
                "workspace file untouched"
            );
            assert!(fx.root().join(&rel).exists(), "artifact kept");
        }
    }

    /// Upgrading past the patched version is the normal end of a vendored
    /// patch. The lock then resolves the dependency from the registry and
    /// nothing references the artifact: the revert removes the override
    /// surfaces, the artifact and (through the caller) the ledger entry,
    /// instead of keeping both on every run as "drift" nobody can undo.
    #[tokio::test]
    async fn revert_finishes_after_the_dependency_was_upgraded() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let rel = fx.rel_tgz();
        // `pnpm update left-pad`: importer, entry and dependents move to
        // 1.3.1; pnpm keeps mirroring the (now unmatched) override.
        let key = format!("left-pad@file:{rel}");
        let upgraded = fx
            .read(PNPM_LOCK)
            .await
            .replace(
                &format!("        specifier: file:{rel}\n        version: file:{rel}\n"),
                "        specifier: ^1.3.1\n        version: 1.3.1\n",
            )
            .replace(
                &format!(
                    "  {key}:\n    resolution: {{integrity: {}, tarball: file:{rel}}}\n    version: 1.3.0\n",
                    fx.actual_integrity().await
                ),
                "  left-pad@1.3.1:\n    resolution: {integrity: sha512-BBBB}\n",
            )
            .replace(&format!("  {key}: {{}}\n"), "  left-pad@1.3.1: {}\n")
            .replace(&format!("      left-pad: file:{rel}\n"), "      left-pad: 1.3.1\n");
        assert_eq!(
            upgraded.matches(UUID).count(),
            1,
            "only the override mirror still names the artifact:\n{upgraded}"
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &upgraded)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_revert_dependency_moved_on"),
            "{:?}",
            outcome.warnings
        );
        assert!(!outcome
            .warnings
            .iter()
            .any(|w| w.code == "vendor_artifact_kept"));
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "artifact removed"
        );
        let lock = fx.read(PNPM_LOCK).await;
        assert!(
            !lock.contains("overrides:") && !lock.contains(UUID),
            "{lock}"
        );
        assert!(
            lock.contains("  left-pad@1.3.1:\n"),
            "the upgrade stays:\n{lock}"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!fx.root().join(PNPM_WORKSPACE).exists());
    }

    /// The packages entry rebuild owns three fields — `resolution`,
    /// `version`, `deprecated` — and carries every other line through as it
    /// is. A deprecation message pnpm wrote as a block scalar goes with its
    /// continuation lines, and a peer dependency NAMED `resolution` (a
    /// deeper line of the same spelling) is not the entry's resolution. The
    /// rebuild used to keep the scalar's continuation lines without their
    /// key and rewrite each deeper `resolution:` line, leaving a lock that
    /// is not YAML while reporting the package vendored.
    #[tokio::test]
    async fn packages_entry_rebuild_carries_untouched_fields_whole() {
        const TAIL: &str = "    deprecated: use String.prototype.padStart()\n\nsnapshots:\n";
        assert_eq!(P1_BEFORE_LOCK.matches(TAIL).count(), 1);
        let lock = P1_BEFORE_LOCK.replace(
            TAIL,
            "    engines: {node: '>=4'}\n    deprecated: |-\n      use String.prototype.padStart()\n      \
             it is in every engine now\n    peerDependencies:\n      resolution: '*'\n    \
             peerDependenciesMeta:\n      resolution:\n        optional: true\n\nsnapshots:\n",
        );
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let rel = fx.rel_tgz();
        let vendored = fx.read(PNPM_LOCK).await;
        let block = format!(
            "  left-pad@file:{rel}:\n    resolution: {{integrity: {}, tarball: file:{rel}}}\n    \
             version: 1.3.0\n    engines: {{node: '>=4'}}\n    peerDependencies:\n      \
             resolution: '*'\n    peerDependenciesMeta:\n      resolution:\n        \
             optional: true\n\nsnapshots:\n",
            fx.actual_integrity().await
        );
        assert!(vendored.contains(&block), "{vendored}");
        assert!(
            !vendored.contains("it is in every engine now"),
            "{vendored}"
        );

        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock byte-restored");
    }

    /// The rebuilt entry is read back as YAML before it is spliced in: it
    /// must parse, carry the resolution it was built for, and hold every
    /// field the rebuild does not own exactly as the original did.
    #[test]
    fn a_rebuilt_packages_entry_that_does_not_read_back_is_refused() {
        let lines = |text: &str| -> Vec<String> { text.lines().map(str::to_string).collect() };
        let original = lines(
            "  left-pad@1.3.0:\n    resolution: {integrity: sha512-AAAA}\n    engines: {node: '>=4'}\n    \
             deprecated: old\n    peerDependencies:\n      resolution: '*'",
        );
        let owned = ["resolution", "version", "deprecated"];
        let check = |rebuilt: &str| {
            check_rebuilt_entry(
                &original,
                &lines(rebuilt),
                &owned,
                ("sha512-BBBB", "file:x.tgz"),
                &[("version", "1.3.0")],
            )
        };
        const HEAD: &str = "  left-pad@file:x.tgz:\n    resolution: {integrity: sha512-BBBB, tarball: file:x.tgz}\n    version: 1.3.0\n";
        let good = format!(
            "{HEAD}    engines: {{node: '>=4'}}\n    peerDependencies:\n      resolution: '*'"
        );
        assert_eq!(check(&good), Ok(()));

        // Not YAML: a continuation line left without its key.
        let orphan = format!("{HEAD}      second line\n    engines: {{node: '>=4'}}\n    peerDependencies:\n      resolution: '*'");
        assert!(check(&orphan).is_err());
        // A field the rebuild does not own, lost and changed.
        let lost = format!("{HEAD}    peerDependencies:\n      resolution: '*'");
        let error = check(&lost).unwrap_err();
        assert!(error.contains("`engines`"), "{error}");
        let changed = format!(
            "{HEAD}    engines: {{node: '>=4'}}\n    peerDependencies:\n      resolution: '^1'"
        );
        let error = check(&changed).unwrap_err();
        assert!(error.contains("`peerDependencies`"), "{error}");
        // A resolution other than the one the entry was rebuilt for.
        let other = good.replace("sha512-BBBB", "sha512-CCCC");
        assert!(check(&other).is_err());
    }

    /// A package most of the lock depends on has one wiring record per
    /// dependent. Restoring them reads the snapshots section once, so the
    /// revert stays linear in the lock. It used to walk the lock again for
    /// every record: a 60,000-package lock vendored in under a second and
    /// took two minutes to revert.
    #[tokio::test]
    async fn revert_of_a_widely_depended_on_package_reads_the_lock_once() {
        const DEPENDENTS: usize = 20_000;
        let mut packages = String::new();
        let mut snapshots = String::new();
        for i in 0..DEPENDENTS {
            packages.push_str(&format!(
                "\n  dep-{i:05}@1.0.0:\n    resolution: {{integrity: sha512-AAAA}}\n"
            ));
            snapshots.push_str(&format!(
                "\n  dep-{i:05}@1.0.0:\n    dependencies:\n      left-pad: 1.3.0\n"
            ));
        }
        let lock = P1_BEFORE_LOCK
            .replace("\n\nsnapshots:\n", &format!("\n{packages}\nsnapshots:\n"))
            + &snapshots;
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert!(entry.wiring.len() > DEPENDENTS, "one record per dependent");

        let started = std::time::Instant::now();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        let took = started.elapsed();
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(fx.read(PNPM_LOCK).await == lock, "lock byte-restored");
        // One read of the section is well under a second here; one walk of
        // the lock per record took over a minute.
        assert!(
            took < std::time::Duration::from_secs(20),
            "the revert took {took:?}"
        );
    }

    #[tokio::test]
    async fn revert_allowlist_is_fail_closed() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        // A poisoned ledger names a file outside the pair.
        tokio::fs::write(fx.root().join("Cargo.toml"), b"[package]\n")
            .await
            .unwrap();
        entry.wiring.push(WiringRecord {
            file: "Cargo.toml".to_string(),
            kind: KIND_LOCK_OVERRIDES.to_string(),
            action: WiringAction::Added,
            key: Some("left-pad@1.3.0".to_string()),
            original: None,
            new: Some(Value::String("evil".to_string())),
        });

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains("Cargo.toml")),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read(fx.root().join("Cargo.toml")).await.unwrap(),
            b"[package]\n",
            "non-allowlisted file never touched"
        );
        // And the real pair still round-tripped.
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
    }

    #[tokio::test]
    async fn revert_leaves_drifted_fragments_alone_with_warnings() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        // The user re-resolved the importer dep behind our back.
        let live = fx.read(PNPM_LOCK).await;
        let drifted_lock = live.replace(
            &format!(
                "      left-pad:\n        specifier: file:{rel}\n        version: file:{rel}\n",
                rel = fx.rel_tgz()
            ),
            "      left-pad:\n        specifier: 1.3.1\n        version: 1.3.1\n",
        );
        assert_ne!(
            drifted_lock, live,
            "test setup must actually drift the entry"
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted_lock)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted" && w.detail.contains(".|left-pad")),
            "{:?}",
            outcome.warnings
        );
        let after = fx.read(PNPM_LOCK).await;
        assert!(
            after.contains("        specifier: 1.3.1\n        version: 1.3.1\n"),
            "drifted importer dep left alone: {after}"
        );
        // Non-drifted fragments still restored.
        assert!(after.contains("  left-pad@1.3.0:\n    resolution: {integrity: sha512-XI5MPzVN"));
        // The re-resolved importer no longer installs from the artifact
        // and every other fragment is restored, so nothing references it:
        // the revert finishes (and says why) instead of keeping the
        // artifact and the ledger entry on this and every later run.
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_revert_dependency_moved_on"),
            "{:?}",
            outcome.warnings
        );
        assert!(!after.contains(UUID), "{after}");
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "package.json byte-restored"
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "an artifact nothing references is removed"
        );
    }

    #[tokio::test]
    async fn preflight_refusals_fire_before_any_write() {
        // Missing lock.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        let detail = expect_refused(fx.vendor(false).await, "vendor_lockfile_missing");
        assert!(detail.contains("pnpm install"), "{detail}");

        // Unsupported lockfileVersion.
        let fx = fixture_with(P1_BEFORE_PKG, &P1_BEFORE_LOCK.replace("'9.0'", "'6.0'")).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("6.0"), "{detail}");

        // Missing package.json (the PAIR requirement).
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PACKAGE_JSON))
            .await
            .unwrap();
        expect_refused(fx.vendor(false).await, "vendor_lockfile_missing");

        // Lock knows only another version of the package.
        let lock = P1_BEFORE_LOCK.replace("1.3.0", "1.4.0");
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusals write nothing"
        );
    }

    /// The unsupported-version remedy must point the right way. The router
    /// sniff is now the ALLOWLIST `sniff_lock_grammar` (5.4 / 6.0 / 9.0 / 13.0 —
    /// the legacy grammars route to their own backend instead of refusing),
    /// so the remedy assertions moved onto it: pre-allowlist locks (pnpm
    /// <= 6's 5.x line) are fixed by upgrading pnpm, but a FUTURE lock
    /// version means pnpm already outgrew this build — "re-lock with
    /// pnpm >= 9" would loop those users back to the lock they have.
    #[test]
    fn lock_version_remedy_is_version_aware() {
        use crate::formats::pnpm::{sniff_lock_grammar, PnpmLockGrammar};

        assert!(PnpmDialect::Modern
            .check_lock("lockfileVersion: '9.0'\n")
            .is_ok());
        assert_eq!(
            sniff_lock_grammar("lockfileVersion: '9.0'\n"),
            Ok(PnpmLockGrammar::V9)
        );

        // The legacy grammars are ALLOWLISTED now (pnpm 7's bare-float 5.4,
        // pnpm 8's quoted 6.0): the router routes them to the legacy
        // backend rather than refusing.
        assert_eq!(
            sniff_lock_grammar("lockfileVersion: 5.4\n"),
            Ok(PnpmLockGrammar::V54)
        );
        assert_eq!(
            sniff_lock_grammar("lockfileVersion: '6.0'\n"),
            Ok(PnpmLockGrammar::V60)
        );
        // …while the v9 BACKEND's own guard still holds them out (they can
        // only reach `vendor_pnpm` through a router bug).
        for head in ["lockfileVersion: 5.4\n", "lockfileVersion: '6.0'\n"] {
            assert!(PnpmDialect::Modern.check_lock(head).is_err(), "{head}");
        }

        // Too old for the allowlist (pnpm 6's 5.3): upgrade pnpm.
        let err = sniff_lock_grammar("lockfileVersion: 5.3\n").unwrap_err();
        assert!(err.contains("re-lock with pnpm >= 9"), "{err}");

        // Future versions: the fix is an allowlisted-emitting pnpm or a
        // newer build, never "pnpm >= 9" (the user's pnpm already is).
        // An unparseable major is not "old" either.
        for head in [
            "lockfileVersion: '9.1'\n",
            "lockfileVersion: '10.0'\n",
            "lockfileVersion: 'v10'\n",
        ] {
            let err = sniff_lock_grammar(head).unwrap_err();
            assert!(err.contains("update socket-patch"), "{err}");
            assert!(!err.contains("re-lock with pnpm >= 9"), "{err}");
            // The v9 backend's guard agrees on the direction.
            let err = PnpmDialect::Modern.check_lock(head).unwrap_err();
            assert!(err.contains("update socket-patch"), "{err}");
        }

        // No version in the head: unrecognizably old — upgrade advice stands.
        let err = sniff_lock_grammar("importers:\n").unwrap_err();
        assert!(err.contains("re-lock with pnpm >= 9"), "{err}");
        assert!(PnpmDialect::Modern.check_lock("importers:\n").is_err());
    }

    #[test]
    fn override_key_name_grammar() {
        assert_eq!(override_key_name("left-pad"), "left-pad");
        assert_eq!(override_key_name("left-pad@1.3.0"), "left-pad");
        assert_eq!(override_key_name("left-pad@^1"), "left-pad");
        assert_eq!(override_key_name("@scope/pkg"), "@scope/pkg");
        assert_eq!(override_key_name("@scope/pkg@2"), "@scope/pkg");
        assert_eq!(override_key_name("parent@1>left-pad@2"), "left-pad");
    }

    #[test]
    fn key_line_parser_handles_both_quote_styles_and_file_specs() {
        assert_eq!(
            parse_key_line("  left-pad@1.3.0:", 2),
            Some(("left-pad@1.3.0", "left-pad@1.3.0", ""))
        );
        assert_eq!(
            parse_key_line("  left-pad@1.3.0: {}", 2),
            Some(("left-pad@1.3.0", "left-pad@1.3.0", "{}"))
        );
        // Keys containing `:` (file: specs) split at the colon+space/EOL.
        assert_eq!(
            parse_key_line("  left-pad@file:x/y.tgz:", 2),
            Some(("left-pad@file:x/y.tgz", "left-pad@file:x/y.tgz", ""))
        );
        // pnpm's quoted @-keys (both majors single-quote them).
        assert_eq!(
            parse_key_line("  '@scope/a@1.0.0':", 2),
            Some(("@scope/a@1.0.0", "'@scope/a@1.0.0'", ""))
        );
        assert_eq!(
            parse_key_line("  \"@scope/a@1.0.0\": {}", 2),
            Some(("@scope/a@1.0.0", "\"@scope/a@1.0.0\"", "{}"))
        );
        // Wrong indent / deeper lines are not keys at this level.
        assert_eq!(parse_key_line("    resolution: {}", 2), None);
        assert_eq!(
            parse_key_line("      - left-pad", 6),
            None,
            "list items are not keys"
        );

        assert_eq!(yaml_key("@scope/a@file:x"), "'@scope/a@file:x'");
        assert_eq!(yaml_key("left-pad@1.3.0"), "left-pad@1.3.0");
        assert_eq!(yaml_key_like("k", "'orig'"), "'k'");
        assert_eq!(yaml_key_like("k", "orig"), "k");
    }

    /// The owning [`parse_key_line`] this module shipped before the
    /// borrowing rewrite, kept verbatim as the equivalence oracle below.
    fn parse_key_line_owning(line: &str, indent: usize) -> Option<(String, String, String)> {
        if line.len() <= indent || !line.as_bytes()[..indent].iter().all(|&b| b == b' ') {
            return None;
        }
        let s = &line[indent..];
        let c0 = s.as_bytes()[0];
        if c0 == b' ' {
            return None;
        }
        if c0 == b'\'' || c0 == b'"' {
            let quote = c0 as char;
            let close = s[1..].find(quote)? + 1;
            let after = &s[close + 1..];
            let rest = after.strip_prefix(':')?;
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            return Some((
                s[1..close].to_string(),
                s[..close + 1].to_string(),
                rest.to_string(),
            ));
        }
        let bytes = s.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] == b':' && (i + 1 == bytes.len() || bytes[i + 1] == b' ') {
                if i == 0 {
                    return None;
                }
                let rest = if i + 1 < bytes.len() { &s[i + 2..] } else { "" };
                return Some((s[..i].to_string(), s[..i].to_string(), rest.to_string()));
            }
        }
        None
    }

    /// The borrowing parser answers EXACTLY what the owning one did, over
    /// every shape a real lock mixes — bare and both quote styles, `file:`
    /// specs whose keys contain `:`, peer suffixes, empty and inline
    /// values, list items, blank and short lines, stray colons, unbalanced
    /// quotes, a stray CR and non-ASCII — at every indent the callers use.
    /// A pure refactor, so any divergence is a bug.
    #[test]
    fn key_line_parser_matches_the_owning_oracle_over_every_shape() {
        let bodies = [
            "left-pad@1.3.0:",
            "left-pad@1.3.0: {}",
            "left-pad@1.3.0: 1.3.0",
            "left-pad@file:x/y.tgz:",
            "left-pad@file:../a b/c.tgz: {}",
            "'@scope/a@1.0.0':",
            "\"@scope/a@1.0.0\": {}",
            "'@scope/a@1.0.0': 'catalog:'",
            "follow-redirects@1.15.11(debug@4.4.0):",
            "resolution: {integrity: sha512-o}",
            "specifier: ^1.0.0",
            "version: 1.3.0",
            "- left-pad",
            "packages:",
            ":",
            ": value",
            ":: x",
            "a:b",
            "a:b: c",
            "'unbalanced:",
            "\"unbalanced: {}",
            "'': {}",
            "\u{e4}\u{f6}\u{fc}@1.0.0: {}",
            "'\u{4e2d}\u{6587}@1.0.0': x",
            "key:\r",
            "key: value\r",
            "",
            " ",
            "  ",
            "x",
            "x:",
        ];
        let mut agreed = 0usize;
        let mut parsed = 0usize;
        for body in bodies {
            for pad in 0..=10usize {
                let line = format!("{}{body}", " ".repeat(pad));
                for indent in 0..=10usize {
                    let want = parse_key_line_owning(&line, indent);
                    let got = parse_key_line(&line, indent);
                    assert_eq!(
                        want.as_ref()
                            .map(|(k, r, v)| (k.as_str(), r.as_str(), v.as_str())),
                        got,
                        "line={line:?} indent={indent}"
                    );
                    agreed += 1;
                    parsed += usize::from(got.is_some());
                }
            }
        }
        // The corpus has to actually exercise both arms, or the sweep
        // would pass over nothing but `None`s.
        assert!(agreed > 3_000, "corpus too small: {agreed}");
        assert!(parsed > 100, "corpus parses too little: {parsed}");
    }

    // ── pnpm-workspace.yaml override surface (pnpm >= 11) ─────────────────

    async fn write_ws(fx: &Fixture, body: &str) {
        tokio::fs::write(fx.root().join(PNPM_WORKSPACE), body)
            .await
            .unwrap();
    }
    async fn ws_exists(fx: &Fixture) -> bool {
        fx.root().join(PNPM_WORKSPACE).exists()
    }

    /// No workspace file: vendor creates the root-only scaffold + our
    /// override; the lock's `overrides:` value equals it (map parity that
    /// pnpm >= 11 hard-checks); revert deletes the file again.
    #[tokio::test]
    async fn workspace_file_is_created_with_root_scaffold_and_revert_deletes_it() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        assert!(
            !ws_exists(&fx).await,
            "fixture starts with no workspace file"
        );

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            ws_scaffold_text("left-pad@1.3.0", &spec),
            "created workspace carries `packages: ['.']` + the override"
        );
        // The three surfaces agree on the same key → value (no config mismatch).
        assert!(fx
            .read(PNPM_WORKSPACE)
            .await
            .contains(&format!("overrides:\n  left-pad@1.3.0: {spec}")));
        assert!(fx
            .read(PNPM_LOCK)
            .await
            .contains(&format!("overrides:\n  left-pad@1.3.0: {spec}")));
        assert!(entry.pnpm.as_ref().unwrap().created_workspace_file);
        assert!(!entry.pnpm.as_ref().unwrap().created_workspace_overrides);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !ws_exists(&fx).await,
            "revert deletes the workspace file it created"
        );
    }

    /// #734: a project with no workspace file whose pnpm is 9.0–10.4 (the
    /// installed `.modules.yaml`, or package.json's pin) gets none: it would
    /// make the project a root-only workspace those releases refuse `pnpm
    /// add` in, and they read package.json `pnpm.overrides`, which is wired
    /// with the lock. Revert restores both byte-for-byte. A later vendor on
    /// pnpm >= 10.5 adds the mirror, and revert then undoes all three.
    #[tokio::test]
    async fn project_pinned_to_pnpm_9_through_10_4_gets_no_workspace_scaffold() {
        let modules = |version: &str| {
            format!("hoistPattern:\n  - '*'\nlayoutVersion: 5\npackageManager: pnpm@{version}\n")
        };
        let pinned_pkg =
            P1_BEFORE_PKG.replacen("{\n", "{\n  \"packageManager\": \"pnpm@10.4.1\",\n", 1);
        assert_ne!(pinned_pkg, P1_BEFORE_PKG);
        for (pkg, modules_yaml) in [
            (P1_BEFORE_PKG.to_string(), Some(modules("9.15.9"))),
            (pinned_pkg.clone(), None),
        ] {
            let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
            if let Some(text) = &modules_yaml {
                tokio::fs::write(fx.root().join("node_modules/.modules.yaml"), text)
                    .await
                    .unwrap();
            }
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let spec = format!("file:{}", fx.rel_tgz());
            assert!(!ws_exists(&fx).await, "no root-only workspace for {pkg}");
            assert!(fx
                .read(PACKAGE_JSON)
                .await
                .contains(&format!("\"left-pad@1.3.0\": \"{spec}\"")));
            assert!(fx
                .read(PNPM_LOCK)
                .await
                .contains(&format!("overrides:\n  left-pad@1.3.0: {spec}")));
            assert!(entry.wiring.iter().all(|r| r.file != PNPM_WORKSPACE));
            assert!(!entry.pnpm.as_ref().unwrap().created_workspace_file);

            // A re-run is in sync: nothing is written, still no workspace.
            let (rerun, rerun_entry, _) = expect_done(fx.vendor(false).await);
            assert!(rerun.success && rerun_entry.is_none());
            assert!(!ws_exists(&fx).await);

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
        }

        // The upgrade: vendored on pnpm 9, then installed with pnpm 11.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let modules_path = fx.root().join("node_modules/.modules.yaml");
        tokio::fs::write(&modules_path, modules("9.15.9"))
            .await
            .unwrap();
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let prev = prev.unwrap();
        assert!(!ws_exists(&fx).await);
        tokio::fs::write(&modules_path, modules("11.0.0"))
            .await
            .unwrap();
        let (_, revendored, _) = expect_done(fx.vendor(false).await);
        let mut merged = revendored.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            ws_scaffold_text("left-pad@1.3.0", &spec),
            "pnpm 11 reads overrides from the workspace file: the mirror is added"
        );
        super::super::state::carry_forward_wiring(&prev, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
        assert!(!ws_exists(&fx).await);
    }

    /// #1096: a pnpm-workspace.yaml with no keys (empty, comments only,
    /// bare document markers) is "no workspace" to pnpm, but pnpm 8.x–10.4
    /// refuse every command once it holds a key without `packages`. The
    /// override mirror therefore brings the root-only `packages` scaffold
    /// with it, and revert takes both back out byte for byte. A project
    /// pinned to pnpm 9.0–10.4 gets no workspace edit at all (#734).
    #[tokio::test]
    async fn keyless_workspace_file_gains_the_packages_scaffold_with_the_override() {
        for user_ws in [
            "",
            "\n",
            "\u{feff}\n",
            "# pnpm settings go here\n",
            "---\n",
            "%YAML 1.2\n---\n",
            "---\n...\n",
        ] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            write_ws(&fx, user_ws).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let spec = format!("file:{}", fx.rel_tgz());
            let ws = fx.read(PNPM_WORKSPACE).await;
            assert_eq!(
                workspace::read_package_globs(&ws),
                Ok(Some(vec![".".to_string()])),
                "{user_ws:?} -> {ws:?}"
            );
            assert!(
                ws.contains(&format!("overrides:\n  left-pad@1.3.0: {spec}\n")),
                "{ws:?}"
            );
            let meta = entry.pnpm.as_ref().unwrap();
            assert!(meta.created_workspace_packages && !meta.created_workspace_file);

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(fx.read(PNPM_WORKSPACE).await, user_ws, "byte-exact revert");
        }

        // A lock with member importers was installed from the keyless file
        // by pnpm <= 10.4 (every nested package): no workspace edit.
        let member_lock = P1_BEFORE_LOCK.replacen("\npackages:", "\n  sub: {}\n\npackages:", 1);
        assert_ne!(member_lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &member_lock).await;
        write_ws(&fx, "# pnpm settings go here\n").await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry
            .unwrap()
            .wiring
            .iter()
            .all(|r| r.file != PNPM_WORKSPACE));
        assert_eq!(fx.read(PNPM_WORKSPACE).await, "# pnpm settings go here\n");

        // Pinned to pnpm 10.4.1: the keyless file is left alone (#734).
        let pinned_pkg =
            P1_BEFORE_PKG.replacen("{\n", "{\n  \"packageManager\": \"pnpm@10.4.1\",\n", 1);
        let fx = fixture_with(&pinned_pkg, P1_BEFORE_LOCK).await;
        write_ws(&fx, "# pnpm settings go here\n").await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry
            .unwrap()
            .wiring
            .iter()
            .all(|r| r.file != PNPM_WORKSPACE));
        assert_eq!(fx.read(PNPM_WORKSPACE).await, "# pnpm settings go here\n");
    }

    /// The #734 gate stays closed on pnpm >= 10.5, and on any pin that does
    /// not agree: the root-only scaffold is created as before.
    #[tokio::test]
    async fn pnpm_10_5_or_a_disagreeing_pin_still_gets_the_workspace_scaffold() {
        for (pkg_pin, modules_pin) in [
            (None, Some("10.5.0")),
            (Some("11.1.0"), Some("9.15.9")),
            (Some("9.15.9"), Some("11.0.0")),
        ] {
            let pkg = match pkg_pin {
                Some(v) => P1_BEFORE_PKG.replacen(
                    "{\n",
                    &format!("{{\n  \"packageManager\": \"pnpm@{v}\",\n"),
                    1,
                ),
                None => P1_BEFORE_PKG.to_string(),
            };
            let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
            if let Some(v) = modules_pin {
                tokio::fs::write(
                    fx.root().join("node_modules/.modules.yaml"),
                    format!("{{\"packageManager\":\"pnpm@{v}\"}}"),
                )
                .await
                .unwrap();
            }
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let spec = format!("file:{}", fx.rel_tgz());
            assert_eq!(
                fx.read(PNPM_WORKSPACE).await,
                ws_scaffold_text("left-pad@1.3.0", &spec),
                "{pkg_pin:?} / {modules_pin:?}"
            );
            assert!(entry.unwrap().pnpm.unwrap().created_workspace_file);
        }
    }

    /// Existing workspace file WITHOUT an `overrides:` section: vendor
    /// appends one, leaving the `packages:` list untouched; revert restores
    /// the file byte-for-byte.
    #[tokio::test]
    async fn workspace_overrides_section_is_appended_and_revert_restores_bytes() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let original = "packages:\n  - 'packages/*'\n";
        write_ws(&fx, original).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            format!("{original}overrides:\n  left-pad@1.3.0: {spec}\n"),
            "override block appended after the existing packages list"
        );
        assert!(!entry.pnpm.as_ref().unwrap().created_workspace_file);
        assert!(entry.pnpm.as_ref().unwrap().created_workspace_overrides);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            original,
            "revert removes the appended section byte-for-byte"
        );
    }

    /// Existing workspace file WITH an `overrides:` section: vendor inserts
    /// our key beside the user's, leaving theirs intact; revert removes only
    /// our key.
    #[tokio::test]
    async fn workspace_override_inserted_beside_existing_and_revert_removes_only_ours() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let original = "packages:\n  - 'packages/*'\noverrides:\n  other-pkg: 2.0.0\n";
        write_ws(&fx, original).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            format!("packages:\n  - 'packages/*'\noverrides:\n  other-pkg: 2.0.0\n  left-pad@1.3.0: {spec}\n"),
        );
        assert!(!entry.pnpm.as_ref().unwrap().created_workspace_file);
        assert!(!entry.pnpm.as_ref().unwrap().created_workspace_overrides);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            original,
            "revert leaves the user's override intact and drops only ours"
        );
    }

    /// #903 / #905 (vendored): a BOM-prefixed lock is the lock pnpm reads.
    /// The flavor sniff used to refuse it as having "no lockfileVersion";
    /// it now vendors like its plain twin, keeps the BOM, and reverts
    /// byte-exact.
    #[tokio::test]
    async fn bom_lock_vendors_and_reverts_byte_exact() {
        let bom_lock = format!("\u{feff}{P1_BEFORE_LOCK}");
        let fx = fixture_with(P1_BEFORE_PKG, &bom_lock).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock = fx.read(PNPM_LOCK).await;
        assert!(lock.starts_with("\u{feff}lockfileVersion:"), "{lock}");
        assert!(lock.contains(&fx.rel_tgz()), "{lock}");
        assert_eq!(lock.matches('\u{feff}').count(), 1, "{lock}");

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PNPM_LOCK).await, bom_lock, "revert is byte-exact");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
    }

    /// #904 (vendored): a BOM-prefixed `overrides:` first line is the
    /// user's existing section. The override goes in beside theirs and the
    /// BOM stays byte-exact; before the fix the section was missed and a
    /// duplicate top-level `overrides:` appended, which pnpm refuses to parse.
    #[tokio::test]
    async fn bom_workspace_override_inserted_beside_existing_not_duplicated() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let original = "\u{feff}overrides:\n  other-pkg: 2.0.0\npackages:\n  - 'packages/*'\n";
        write_ws(&fx, original).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            format!("\u{feff}overrides:\n  other-pkg: 2.0.0\n  left-pad@1.3.0: {spec}\npackages:\n  - 'packages/*'\n"),
        );
        assert!(!entry.pnpm.as_ref().unwrap().created_workspace_overrides);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            original,
            "revert is byte-exact"
        );
    }

    /// [`P1_BEFORE_LOCK`] as pnpm 10.5+ writes it when the user's
    /// `is-number: 6.0.0` override lives in pnpm-workspace.yaml: the lock's
    /// `overrides:` records the workspace-file override.
    fn p1_lock_with_ws_user_override() -> String {
        P1_BEFORE_LOCK.replacen(
            "\nimporters:\n",
            "\noverrides:\n  is-number: 6.0.0\n\nimporters:\n",
            1,
        )
    }
    const WS_WITH_USER_OVERRIDE: &str = "packages:\n  - '.'\noverrides:\n  is-number: 6.0.0\n";

    /// #360: when the lock shows pnpm reads `overrides:` from
    /// pnpm-workspace.yaml (pnpm 10.5+), a new package.json
    /// `pnpm.overrides` would REPLACE the user's workspace overrides on
    /// pnpm 10 (frozen installs fail ERR_PNPM_LOCKFILE_CONFIG_MISMATCH, a
    /// re-lock drops them). Vendor wires the workspace file and the lock
    /// only, leaving package.json byte-identical; revert restores both.
    #[tokio::test]
    async fn workspace_read_overrides_skip_the_package_json_copy() {
        let lock = p1_lock_with_ws_user_override();
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        write_ws(&fx, WS_WITH_USER_OVERRIDE).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "package.json must not gain a pnpm.overrides that shadows the workspace overrides"
        );
        assert!(
            entry.wiring.iter().all(|r| r.kind != KIND_PKG_OVERRIDE),
            "no package.json wiring is recorded"
        );
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            format!("{WS_WITH_USER_OVERRIDE}  left-pad@1.3.0: {spec}\n"),
        );
        let new_lock = fx.read(PNPM_LOCK).await;
        assert!(
            new_lock.contains(&format!(
                "overrides:\n  is-number: 6.0.0\n  left-pad@1.3.0: {spec}\n"
            )),
            "the lock's override map equals the workspace file's: {new_lock}"
        );

        // A re-run is in sync and still leaves package.json alone.
        let (result, again, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(again.is_none(), "in-sync re-run records nothing");
        assert!(result
            .files_verified
            .iter()
            .all(|v| v.status == crate::patch::apply::VerifyStatus::AlreadyPatched));
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, WS_WITH_USER_OVERRIDE);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            lock,
            "lock restored byte-for-byte"
        );
    }

    /// Control for #360: workspace overrides the lock does NOT record were
    /// ignored by the pnpm that wrote it (pnpm 9, 10.0–10.4 read only
    /// package.json), so the package.json copy is still written there.
    #[tokio::test]
    async fn workspace_overrides_unrecorded_in_lock_keep_the_package_json_copy() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        write_ws(&fx, WS_WITH_USER_OVERRIDE).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_AFTER_PKG);
        assert!(entry
            .unwrap()
            .wiring
            .iter()
            .any(|r| r.kind == KIND_PKG_OVERRIDE));
    }

    /// Control for #360: a project that already keeps a package.json
    /// `pnpm.overrides` (which pnpm 10 reads in place of the workspace
    /// block) keeps getting the package.json copy.
    #[tokio::test]
    async fn existing_package_json_overrides_keep_the_package_json_copy() {
        let pkg = P1_BEFORE_PKG.replacen(
            "\n  }\n}\n",
            "\n  },\n  \"pnpm\": {\n    \"overrides\": {\n      \"is-number\": \"6.0.0\"\n    }\n  }\n}\n",
            1,
        );
        let fx = fixture_with(&pkg, &p1_lock_with_ws_user_override()).await;
        write_ws(&fx, WS_WITH_USER_OVERRIDE).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let pkg_after: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg_after["pnpm"]["overrides"]["left-pad@1.3.0"],
            Value::String(format!("file:{}", fx.rel_tgz()))
        );
        assert!(entry
            .unwrap()
            .wiring
            .iter()
            .any(|r| r.kind == KIND_PKG_OVERRIDE));
    }

    /// A flow-style/inline `overrides:` mapping the line surgery cannot
    /// splice into is refused before any write.
    #[tokio::test]
    async fn inline_workspace_overrides_mapping_is_refused() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        write_ws(&fx, "overrides: {other-pkg: 2.0.0}\n").await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("inline"), "{detail}");
    }

    /// A conflicting same-name override already in the workspace file is a
    /// fail-closed refusal.
    #[tokio::test]
    async fn workspace_conflicting_same_name_override_is_refused() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        write_ws(&fx, "overrides:\n  left-pad: 1.4.0\n").await;
        expect_refused(fx.vendor(false).await, "vendor_override_conflict");
    }

    /// The pnpm >= 11 UPGRADE path: a project vendored by the pre-workspace
    /// code (package.json + pnpm-lock.yaml already overridden, NO
    /// pnpm-workspace.yaml) is re-vendored under the current code, which adds
    /// only the workspace mirror. The re-vendor's fresh entry names ONLY the
    /// workspace surface, so replacing the ledger entry wholesale would lose
    /// the package.json + lock originals the first vendoring recorded and
    /// `--revert` could restore only the workspace file. `carry_forward_wiring`
    /// (which `persist_vendor_entry` runs on every re-vendor) reconciles the
    /// two so revert byte-restores ALL THREE surfaces.
    #[tokio::test]
    async fn revendor_upgrade_adds_workspace_and_revert_restores_all_three_surfaces() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;

        // 1. First vendoring, then downgrade the recorded state to what the
        //    pre-workspace code would have left: no pnpm-workspace.yaml, and a
        //    ledger entry carrying only the package.json + lock wiring.
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let mut prev = prev.unwrap();
        tokio::fs::remove_file(fx.root().join(PNPM_WORKSPACE))
            .await
            .unwrap();
        prev.wiring.retain(|r| r.file != PNPM_WORKSPACE);
        if let Some(meta) = prev.pnpm.as_mut() {
            meta.created_workspace_file = false;
            meta.created_workspace_overrides = false;
        }
        // Pre-workspace code created the pnpm/overrides tables (the fixture's
        // package.json had no `pnpm` field), and left both surfaces wired.
        let pnpm_meta = prev.pnpm.clone().unwrap();
        assert!(pnpm_meta.created_pnpm_table && pnpm_meta.created_overrides_table);
        assert!(prev.wiring.iter().any(|r| r.file == PACKAGE_JSON));
        assert!(prev.wiring.iter().any(|r| r.file == PNPM_LOCK));
        assert!(
            !ws_exists(&fx).await,
            "downgraded state has no workspace file"
        );

        // 2. Re-vendor under the current code: package.json + lock are already
        //    in sync, so ONLY the workspace mirror is written and the fresh
        //    entry names ONLY that surface (the bug's precondition).
        let (_, revendored, _) = expect_done(fx.vendor(false).await);
        let mut merged = revendored.unwrap();
        assert!(ws_exists(&fx).await, "re-vendor added the workspace file");
        assert!(
            merged.wiring.iter().all(|r| r.file == PNPM_WORKSPACE),
            "the fresh re-vendor entry names only the workspace surface: {:?}",
            merged.wiring
        );

        // 3. Reconcile with the entry being replaced (as persist_vendor_entry
        //    does), then revert.
        super::super::state::carry_forward_wiring(&prev, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);

        // All three surfaces byte-restored to their pre-vendor originals.
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "package.json byte-restored"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK,
            "lock byte-restored"
        );
        assert!(
            !ws_exists(&fx).await,
            "the workspace file the re-vendor created is deleted"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// A re-vendor under a NEW patch uuid (the patch was updated upstream)
    /// finds every surface already present — the FIRST vendoring created the
    /// package.json `pnpm`/`overrides` tables and pnpm-workspace.yaml — so
    /// the fresh entry records all-false creation flags. Those flags are
    /// historical facts independent of the patch generation:
    /// `carry_forward_wiring` must keep them across the uuid change, or
    /// `--revert` leaves the vendor-created pnpm-workspace.yaml behind (a
    /// workspace-defining file the user never wrote) and an empty
    /// `"pnpm": {"overrides": {}}` husk in package.json.
    #[tokio::test]
    async fn new_uuid_revendor_revert_removes_created_workspace_and_tables() {
        let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;

        // First vendoring under uuid A creates all three surfaces.
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let prev = prev.unwrap();
        let meta = prev.pnpm.as_ref().unwrap();
        assert!(
            meta.created_pnpm_table && meta.created_overrides_table && meta.created_workspace_file,
            "first vendoring created the surfaces: {meta:?}"
        );

        // The patch is updated upstream: same package, new uuid.
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, revendored, _) = expect_done(fx.vendor(false).await);
        let mut merged = revendored.unwrap();
        assert_ne!(merged.uuid, prev.uuid, "re-vendor is a new generation");

        // Reconcile with the entry being replaced (as persist_vendor_entry
        // does), then revert.
        super::super::state::carry_forward_wiring(&prev, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);

        assert!(
            !ws_exists(&fx).await,
            "the pnpm-workspace.yaml vendor created must not survive revert"
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "package.json byte-restored (no empty pnpm/overrides husk)"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK,
            "lock byte-restored"
        );
    }

    /// The packages-block rewrite drops the entry's own 4-indent
    /// `deprecated:`/`version:` FIELDS — but `version` and `deprecated` are
    /// also real npm package names, and a peerDependency on one of them
    /// (optional + uninstalled, so no peer-suffixed snapshot key triggers the
    /// pre-flight refusal) puts the same spellings at 6-space indent inside
    /// `peerDependencies:`/`peerDependenciesMeta:`. Those lines are part of
    /// the "everything else verbatim" contract and must survive the rewrite.
    #[tokio::test]
    async fn packages_rewrite_keeps_peer_deps_named_version_or_deprecated() {
        let pkg = "{\n  \"name\": \"x\",\n  \"dependencies\": { \"left-pad\": \"1.3.0\" }\n}\n";
        let lock = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    peerDependencies:
      deprecated: ^1.0.0
      version: '>=1'
    peerDependenciesMeta:
      deprecated:
        optional: true
      version:
        optional: true

snapshots:

  left-pad@1.3.0: {}
";
        let fx = fixture_with(pkg, lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());

        let healed = fx.read(PNPM_LOCK).await;
        assert!(
            healed.contains(
                "    peerDependencies:\n      deprecated: ^1.0.0\n      version: '>=1'\n"
            ),
            "peer deps named like dropped fields must survive verbatim:\n{healed}"
        );
        assert!(
            healed.contains(
                "    peerDependenciesMeta:\n      deprecated:\n        optional: true\n      version:\n        optional: true"
            ),
            "peerDependenciesMeta keys must survive verbatim:\n{healed}"
        );
        assert!(
            !healed.contains("    deprecated: use String.prototype.padStart()"),
            "the entry's own 4-indent deprecated: field is still dropped:\n{healed}"
        );
        assert!(
            healed.contains("    version: 1.3.0\n"),
            "the canonical version: field is re-inserted:\n{healed}"
        );
    }

    /// An EXISTING pnpm-workspace.yaml that cannot be read (non-UTF-8
    /// encoding — e.g. a UTF-16 save —, permissions, a FIFO) must refuse,
    /// never be mistaken for "no file": the create path would OVERWRITE the
    /// user's workspace definition (their `packages:` globs, catalogs) with
    /// the root-only scaffold.
    #[tokio::test]
    async fn unreadable_workspace_file_refuses_instead_of_scaffold_overwrite() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let junk: &[u8] = b"packages:\n  - 'packages/*'\n\xFF\xFE\n";
        tokio::fs::write(fx.root().join(PNPM_WORKSPACE), junk)
            .await
            .unwrap();

        let detail = expect_refused(fx.vendor(false).await, "vendor_lockfile_missing");
        assert!(detail.contains(PNPM_WORKSPACE), "{detail}");
        assert_eq!(
            tokio::fs::read(fx.root().join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            junk,
            "the unreadable workspace file must survive byte-identical"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
    }

    /// N15 for pnpm-workspace.yaml: a CRLF file (Windows autocrlf checkout)
    /// is read like its LF twin, so the existing `overrides:` section is found
    /// and extended (never a DUPLICATE section, which pnpm rejects), and the
    /// file keeps its CRLF endings.
    #[tokio::test]
    async fn crlf_workspace_file_gains_the_override_in_its_own_section() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let crlf_ws = "packages:\r\n  - 'packages/*'\r\noverrides:\r\n  other-pkg: 2.0.0\r\n";
        write_ws(&fx, crlf_ws).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let ws = fx.read(PNPM_WORKSPACE).await;
        assert_eq!(ws.matches("overrides:").count(), 1, "{ws:?}");
        assert!(ws.contains("  other-pkg: 2.0.0\r\n"), "{ws:?}");
        assert!(
            ws.contains(&format!("left-pad@1.3.0: file:{}\r\n", fx.rel_tgz())),
            "{ws:?}"
        );
        assert!(!ws.replace("\r\n", "").contains('\n'), "stays CRLF: {ws:?}");

        let outcome = revert_pnpm(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            crlf_ws,
            "CRLF bytes restored"
        );
    }

    /// The revert twin: a project vendored with LF files and then checked
    /// out with autocrlf (every text file CRLF) reverts cleanly. The created
    /// workspace scaffold reads as the scaffold and is deleted, the lock is
    /// restored in CRLF, and the artifact goes. Before N15 the CRLF workspace
    /// file was a drift-keep that held the artifact until the user
    /// normalized it.
    #[tokio::test]
    async fn crlf_checkout_of_a_vendored_project_reverts_cleanly() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        for file in [PNPM_WORKSPACE, PNPM_LOCK] {
            let crlf = fx.read(file).await.replace('\n', "\r\n");
            tokio::fs::write(fx.root().join(file), crlf).await.unwrap();
        }

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert!(!fx.root().join(PNPM_WORKSPACE).exists(), "scaffold deleted");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK.replace('\n', "\r\n"),
            "lock restored, still CRLF"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());
    }

    /// A CRLF lock (a Windows autocrlf checkout) must never read as
    /// "provably orphaned" while it still resolves through the artifact —
    /// that would let the unwired-revert guard delete it out from under the
    /// lock. The in-use walk reads CRLF like LF, so it answers `Some(true)`
    /// and the guard refuses.
    #[tokio::test]
    async fn crlf_lock_reads_as_in_use_and_unwired_revert_refuses() {
        let (fx, entry) = reconstructed_fixture().await;
        let crlf_lock = fx.read(PNPM_LOCK).await.replace('\n', "\r\n");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &crlf_lock)
            .await
            .unwrap();

        assert_eq!(
            pnpm_entry_in_use(&entry, fx.root()).await,
            Some(true),
            "a CRLF lock still consuming the artifact reads as in use"
        );
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unwired revert must refuse: {outcome:?}");
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact must survive"
        );
    }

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

    /// A FIFO planted as one of the pair files must fail fast instead of
    /// wedging vendor / revert / the in-use probe forever in an `open(2)`
    /// waiting for a writer that never comes. package.json and
    /// pnpm-workspace.yaml are the FIRST opens in the vendor flow (flavor
    /// detection reads only the lock), and revert's lock/package.json reads
    /// are the first opens of theirs. Same `open_regular_file` guard class
    /// as the vendor siblings (npm_lock.rs, npm_flavor.rs, the
    /// lock_inventory/ readers).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_pair_files_fail_fast_instead_of_wedging_vendor_and_revert() {
        // Vendor half A: package.json is a FIFO.
        let fxa = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::remove_file(fxa.root().join(PACKAGE_JSON))
            .await
            .unwrap();
        mkfifo(&fxa.root().join(PACKAGE_JSON));

        // Vendor half B: pnpm-workspace.yaml is a FIFO.
        let fxb = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        mkfifo(&fxb.root().join(PNPM_WORKSPACE));

        // Revert halves: vendor normally first, then swap one pair file for
        // a FIFO before reverting (probing the in-use scan on the FIFO lock
        // too).
        let fxc = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry_c, _) = expect_done(fxc.vendor(false).await);
        let entry_c = entry_c.unwrap();
        tokio::fs::remove_file(fxc.root().join(PNPM_LOCK))
            .await
            .unwrap();
        mkfifo(&fxc.root().join(PNPM_LOCK));

        let fxd = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry_d, _) = expect_done(fxd.vendor(false).await);
        let entry_d = entry_d.unwrap();
        tokio::fs::remove_file(fxd.root().join(PACKAGE_JSON))
            .await
            .unwrap();
        mkfifo(&fxd.root().join(PACKAGE_JSON));

        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                fxa.vendor(false).await,
                fxb.vendor(false).await,
                pnpm_entry_in_use(&entry_c, fxc.root()).await,
                revert_pnpm(&entry_c, fxc.root(), false).await,
                revert_pnpm(&entry_d, fxd.root(), false).await,
            )
        };
        let Ok((vendored_a, vendored_b, in_use_c, reverted_c, reverted_d)) =
            tokio::time::timeout(deadline, all).await
        else {
            // On timeout the open is wedged in a `spawn_blocking` thread the
            // runtime waits for on shutdown; connect a non-blocking writer to
            // release it so the test can FAIL instead of hanging the suite.
            use std::os::unix::fs::OpenOptionsExt;
            for path in [
                fxa.root().join(PACKAGE_JSON),
                fxb.root().join(PNPM_WORKSPACE),
                fxc.root().join(PNPM_LOCK),
                fxd.root().join(PACKAGE_JSON),
            ] {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path);
            }
            panic!("pnpm pair-file reads must fail fast on FIFOs");
        };
        let detail = expect_refused(vendored_a, "vendor_lockfile_missing");
        assert!(detail.contains(PACKAGE_JSON), "{detail}");
        let detail = expect_refused(vendored_b, "vendor_lockfile_missing");
        assert!(detail.contains(PNPM_WORKSPACE), "{detail}");
        assert_eq!(in_use_c, None, "a FIFO lock is undeterminable");
        assert!(
            !reverted_c.success,
            "revert must fail closed on a FIFO lock: {:?}",
            reverted_c.warnings
        );
        assert!(
            fxc.root().join(fxc.rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
        assert!(
            !reverted_d.success,
            "revert must fail closed on a FIFO package.json: {:?}",
            reverted_d.warnings
        );
        assert!(
            fxd.root().join(fxd.rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
    }

    // ══════════════════ coverage-audit additions (2026-09) ══════════════════
    // Previously unexecuted arms: the pnpm-workspace.yaml takeover/drift/
    // converged revert state machine, the malformed-wiring-record fail-closed
    // guards across all five revert helpers, the per-fragment drift/converged
    // matrix beyond the one importer case, vendor-time refusal edges for
    // corrupt inputs, and the missing/corrupt pair-file tolerance matrix.

    fn assert_warning(warnings: &[VendorWarning], code: &str, substr: &str) {
        assert!(
            warnings
                .iter()
                .any(|w| w.code == code && w.detail.contains(substr)),
            "missing {code} warning containing {substr:?}: {warnings:?}"
        );
    }

    /// Drop one top-level `name:` section (header + body + trailing blank
    /// separator) from a lock/workspace text.
    fn remove_section_text(text: &str, name: &str) -> String {
        let mut lines = split_lines(text);
        let (start, end) = section_bounds(&lines, name).expect("section present");
        lines.drain(start..end);
        lines.join("\n")
    }

    fn rec_mut<'a>(entry: &'a mut VendorEntry, kind: &str) -> &'a mut WiringRecord {
        entry
            .wiring
            .iter_mut()
            .find(|r| r.kind == kind)
            .unwrap_or_else(|| panic!("no {kind} record"))
    }

    fn uuid_dir(fx: &Fixture) -> PathBuf {
        fx.root().join(format!(".socket/vendor/npm/{UUID}"))
    }

    // ── pnpm-workspace.yaml takeover lifecycle (pnpm >= 11 surface) ────────

    /// pnpm-workspace.yaml seeded with a user-authored exact pin (the pnpm
    /// >= 11 takeover surface) plus a comment line the scans must skip.
    const PIN_WS: &str = "packages:\n  - '.'\noverrides:\n  # pinned for a private mirror\n  left-pad@1.3.0: 1.3.0\n";

    /// Pin fixture on ALL THREE surfaces: package.json + lock via
    /// `pin_fixture_inputs`, plus the seeded [`PIN_WS`] workspace file.
    async fn ws_takeover_fixture() -> (Fixture, String, String) {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        write_ws(&fx, PIN_WS).await;
        (fx, pkg_before, lock_before)
    }

    /// A user pin on the pnpm >= 11 surface is TAKEN OVER in place (comment
    /// lines in the section survive verbatim, the pin is recorded as the
    /// wiring `original`) and revert gives the user their pin back — the
    /// workspace file byte-restores.
    #[tokio::test]
    async fn ws_takeover_rewrites_pin_in_place_and_revert_restores_it() {
        let (fx, pkg_before, lock_before) = ws_takeover_fixture().await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            PIN_WS.replace("left-pad@1.3.0: 1.3.0", &format!("left-pad@1.3.0: {spec}")),
            "value rewritten in place; comment + layout preserved"
        );
        let meta = entry.pnpm.as_ref().unwrap();
        assert!(!meta.created_workspace_file && !meta.created_workspace_overrides);
        let rec = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_WS_OVERRIDE)
            .unwrap();
        assert_eq!(rec.action, WiringAction::Rewritten);
        assert_eq!(rec.key.as_deref(), Some("left-pad@1.3.0"));
        assert_eq!(rec.original, Some(Value::String("1.3.0".into())));

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            PIN_WS,
            "pin restored in place"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
        assert!(!uuid_dir(&fx).exists());
    }

    /// The user hand-restored their ws pin before revert: converged, not
    /// drift — no warnings, and the artifact is still pruned.
    #[tokio::test]
    async fn ws_takeover_hand_restored_pin_is_converged_not_drift() {
        let (fx, pkg_before, lock_before) = ws_takeover_fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        write_ws(&fx, PIN_WS).await; // hand-restore the pin

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "converged, never drift: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, PIN_WS);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
        assert!(!uuid_dir(&fx).exists());
    }

    /// The ws override value moved to something foreign since vendoring:
    /// drift warning, value left alone, keep gate holds the artifact.
    #[tokio::test]
    async fn ws_takeover_foreign_value_is_a_drift_keep() {
        let (fx, _, _) = ws_takeover_fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let drifted_ws = fx.read(PNPM_WORKSPACE).await.replace(
            &format!("left-pad@1.3.0: file:{}", fx.rel_tgz()),
            "left-pad@1.3.0: ^2.0.0",
        );
        write_ws(&fx, &drifted_ws).await;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm-workspace.yaml override `left-pad@1.3.0` was changed since vendoring (^2.0.0)",
        );
        assert!(outcome.kept_artifact, "keep gate must hold the artifact");
        assert!(uuid_dir(&fx).exists());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            drifted_ws,
            "foreign value left alone"
        );
    }

    // ── #854: an exact pin carried ONLY by pnpm-workspace.yaml ────────────

    /// [`P1_BEFORE_LOCK`] with an `overrides:` section holding `key: value`
    /// (what pnpm 10.5+ writes when the override lives in the workspace file).
    fn p1_lock_with_override(key: &str, value: &str) -> String {
        P1_BEFORE_LOCK.replacen(
            "\nimporters:\n",
            &format!("\noverrides:\n  {key}: {value}\n\nimporters:\n"),
            1,
        )
    }
    fn ws_with_override(key: &str, value: &str) -> String {
        format!("packages:\n  - '.'\noverrides:\n  {key}: {value}\n")
    }

    /// #854: on pnpm 10.5+/11/12 the workspace file is the authoritative
    /// override map, so a bare-key exact pin there is taken over exactly
    /// like the same pin in package.json: the user's key keeps its
    /// spelling in the workspace file and the lock, package.json is left
    /// alone (#360), a re-run is in sync, and revert restores every byte.
    /// It used to refuse with a detail blaming package.json.
    #[tokio::test]
    async fn ws_bare_key_exact_pin_is_taken_over_and_revert_restores_it() {
        let lock_before = p1_lock_with_override("left-pad", "1.3.0");
        let ws_before = ws_with_override("left-pad", "1.3.0");
        let fx = fixture_with(P1_BEFORE_PKG, &lock_before).await;
        write_ws(&fx, &ws_before).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());

        let ws_after = fx.read(PNPM_WORKSPACE).await;
        assert_eq!(ws_after, ws_with_override("left-pad", &spec));
        let lock_after = fx.read(PNPM_LOCK).await;
        assert!(
            lock_after.contains(&format!("overrides:\n  left-pad: {spec}\n\n")),
            "{lock_after}"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(entry.wiring.iter().all(|r| r.kind != KIND_PKG_OVERRIDE));
        for kind in [KIND_WS_OVERRIDE, KIND_LOCK_OVERRIDES] {
            let rec = entry
                .wiring
                .iter()
                .find(|r| r.kind == kind)
                .unwrap_or_else(|| panic!("no {kind} record: {:?}", entry.wiring));
            assert_eq!(rec.key.as_deref(), Some("left-pad"), "{kind}");
            assert_eq!(rec.action, WiringAction::Rewritten, "{kind}");
            assert_eq!(rec.original, Some(Value::String("1.3.0".into())), "{kind}");
        }

        // Re-run: in sync, nothing recorded, all three files byte-stable
        // (no package.json copy appears once the ws value is ours).
        let (result, again, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(again.is_none(), "in-sync re-run records nothing");
        assert!(result
            .files_verified
            .iter()
            .all(|v| v.status == crate::patch::apply::VerifyStatus::AlreadyPatched));
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_after);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_after);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
    }

    /// #854: a hand-written workspace pin that is quoted or carries a
    /// trailing comment is the same exact pin as the plain value its lock
    /// mirror records (`left-pad: 1.3.0`), so it is taken over too. The raw
    /// text is the recorded original, so revert restores the quotes and the
    /// comment byte-for-byte. It used to refuse, with a detail claiming an
    /// exact pin equal to 1.3.0 is taken over automatically.
    #[tokio::test]
    async fn ws_quoted_or_commented_exact_pin_is_taken_over_and_reverted_verbatim() {
        let lock_before = p1_lock_with_override("left-pad", "1.3.0");
        for value in [
            "'1.3.0'",
            "\"1.3.0\"",
            "1.3.0  # CVE-2099-0001",
            "'1.3.0' # pinned",
        ] {
            let ws_before = ws_with_override("left-pad", value);
            let fx = fixture_with(P1_BEFORE_PKG, &lock_before).await;
            write_ws(&fx, &ws_before).await;

            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{value}: {:?}", result.error);
            let entry = entry.unwrap();
            let spec = format!("file:{}", fx.rel_tgz());
            assert_eq!(
                fx.read(PNPM_WORKSPACE).await,
                ws_with_override("left-pad", &spec),
                "{value}"
            );
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "{value}");
            let rec = entry
                .wiring
                .iter()
                .find(|r| r.kind == KIND_WS_OVERRIDE)
                .unwrap();
            assert_eq!(rec.original, Some(Value::String(value.into())), "{value}");

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{value}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{value}: {:?}",
                outcome.warnings
            );
            assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_before, "{value}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock_before, "{value}");
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "{value}");
        }
    }

    /// The normalization reads a value, not a version: a quoted or
    /// commented range / other version still refuses.
    #[tokio::test]
    async fn ws_quoted_or_commented_non_matching_pin_still_refuses() {
        for value in ["'^1.3.0'", "1.4.0 # 1.3.0", "'1.3.0 # x'"] {
            let lock = p1_lock_with_override("left-pad", "1.3.0");
            let ws = ws_with_override("left-pad", value);
            let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
            write_ws(&fx, &ws).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
            assert!(detail.contains(PNPM_WORKSPACE), "{value}: {detail}");
            assert_eq!(fx.read(PNPM_WORKSPACE).await, ws, "refusal writes nothing");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
        }
    }

    /// #854, pnpm 9 shape: the lock does not record the workspace pin
    /// (pnpm 9 reads overrides from package.json only). The pin is still
    /// taken over in the workspace file, and the package.json copy plus the
    /// lock entry use the same `left-pad` key so all three maps agree.
    #[tokio::test]
    async fn ws_bare_key_exact_pin_without_lock_mirror_is_taken_over() {
        let ws_before = ws_with_override("left-pad", "1.3.0");
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        write_ws(&fx, &ws_before).await;

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let spec = format!("file:{}", fx.rel_tgz());
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            ws_with_override("left-pad", &spec)
        );
        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg["pnpm"]["overrides"]["left-pad"],
            Value::String(spec.clone())
        );
        assert!(pkg["pnpm"]["overrides"].get("left-pad@1.3.0").is_none());
        assert!(fx
            .read(PNPM_LOCK)
            .await
            .contains(&format!("overrides:\n  left-pad: {spec}\n")));

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_before);
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
    }

    /// #854: a genuine workspace-file conflict (a range, another version, a
    /// selector chain) still refuses, and the detail names the file that
    /// actually carries the override.
    #[tokio::test]
    async fn ws_conflicting_pins_refuse_naming_the_workspace_file() {
        for (key, value) in [
            ("left-pad", "^1.3.0"),
            ("left-pad", "1.4.0"),
            ("consumer>left-pad", "1.3.0"),
        ] {
            let lock = p1_lock_with_override(key, value);
            let ws = ws_with_override(key, value);
            let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
            write_ws(&fx, &ws).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
            assert!(detail.contains(PNPM_WORKSPACE), "{key}: {detail}");
            assert!(!detail.contains("package.json"), "{key}: {detail}");
            assert_eq!(fx.read(PNPM_WORKSPACE).await, ws, "refusal writes nothing");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        }
    }

    /// #854: ws↔lock key-shape drift refuses (pnpm itself would fail the
    /// config check), and the detail compares against the workspace file,
    /// not package.json.
    #[tokio::test]
    async fn ws_and_lock_key_shape_drift_refuses_naming_the_workspace_file() {
        let lock = p1_lock_with_override("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        write_ws(&fx, &ws_with_override("left-pad", "1.3.0")).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("does not match"), "{detail}");
        assert!(detail.contains(PNPM_WORKSPACE), "{detail}");
        assert!(!detail.contains("package.json's"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
    }

    /// #854: package.json and the workspace file both pin the version but
    /// under different keys; there is no single key all three maps can
    /// share, so vendoring refuses naming both files.
    #[tokio::test]
    async fn pkg_and_ws_pins_with_different_key_shapes_refuse() {
        let (pkg, lock) = pin_fixture_inputs("left-pad", "1.3.0");
        let ws = ws_with_override("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(&pkg, &lock).await;
        write_ws(&fx, &ws).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains(PNPM_WORKSPACE), "{detail}");
        assert!(detail.contains("package.json"), "{detail}");
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws, "refusal writes nothing");
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
        assert_eq!(fx.read(PNPM_LOCK).await, lock);
    }

    /// #854: the versioned-key pin on the workspace file and the lock only
    /// (package.json has no overrides) was already taken over, but its
    /// re-run added a package.json copy once the ws value became ours.
    /// The re-run is now in sync and byte-stable.
    #[tokio::test]
    async fn ws_versioned_key_pin_only_on_ws_and_lock_rerun_is_byte_stable() {
        let lock_before = p1_lock_with_override("left-pad@1.3.0", "1.3.0");
        let ws_before = ws_with_override("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(P1_BEFORE_PKG, &lock_before).await;
        write_ws(&fx, &ws_before).await;

        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        let ws_after = fx.read(PNPM_WORKSPACE).await;
        let lock_after = fx.read(PNPM_LOCK).await;

        let (result, again, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(again.is_none(), "in-sync re-run records nothing");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_after);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_after);

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
    }

    /// #854 / #360 twin: after a workspace-only takeover every workspace
    /// override can be a vendored value. The lock still records them, so
    /// the workspace file still governs, and vendoring ANOTHER package
    /// must not write a package.json copy that would shadow it on pnpm 10.
    #[test]
    fn vendored_workspace_overrides_recorded_in_the_lock_still_govern() {
        let pkg: Value = serde_json::from_str(P1_BEFORE_PKG).unwrap();
        let spec =
            "file:.socket/vendor/npm/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/left-pad-1.3.0.tgz";
        let ws = ws_with_override("left-pad", spec);
        let lock = p1_lock_with_override("left-pad", spec);
        assert!(workspace_overrides_govern(
            &pkg,
            Some(&ws),
            &split_lines(&lock)
        ));
        // Unrecorded in the lock (pnpm 9): package.json still governs.
        assert!(!workspace_overrides_govern(
            &pkg,
            Some(&ws),
            &split_lines(P1_BEFORE_LOCK)
        ));
    }

    /// pnpm-workspace.yaml deleted since vendoring while the record carries a
    /// takeover original: the pin cannot be given back — warn drifted (the
    /// keep gate holds), never silently converge. The other surfaces still
    /// restore.
    #[tokio::test]
    async fn ws_missing_file_with_takeover_original_warns_drifted() {
        let (fx, pkg_before, lock_before) = ws_takeover_fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.root().join(PNPM_WORKSPACE))
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm-workspace.yaml is missing; the pnpm >= 11 override cannot be removed",
        );
        assert!(outcome.kept_artifact);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
    }

    /// The whole `overrides:` section gone from the ws file while a takeover
    /// original is recorded: drift warning, file left alone.
    #[tokio::test]
    async fn ws_overrides_section_gone_with_takeover_original_warns() {
        let (fx, _, _) = ws_takeover_fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let gutted = remove_section_text(&fx.read(PNPM_WORKSPACE).await, "overrides");
        write_ws(&fx, &gutted).await;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm-workspace.yaml overrides section is gone; `left-pad@1.3.0` not removed",
        );
        assert!(outcome.kept_artifact);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            gutted,
            "gutted file left alone"
        );
    }

    /// Our override line hand-removed from the ws section: a takeover
    /// (recorded pin) warns — the pin has nowhere to go — while a plain Added
    /// override reads the same state as ALREADY CONVERGED and stays silent.
    #[tokio::test]
    async fn ws_override_line_gone_takeover_warns_but_added_is_converged() {
        // Takeover: recorded original, line gone → drift warning + keep.
        let (fx, _, _) = ws_takeover_fixture().await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let live = fx.read(PNPM_WORKSPACE).await;
        let gone = live.replace(&format!("  left-pad@1.3.0: file:{}\n", fx.rel_tgz()), "");
        assert_ne!(gone, live, "the removal edit must hit");
        write_ws(&fx, &gone).await;
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm-workspace.yaml override `left-pad@1.3.0` no longer exists",
        );
        assert!(outcome.kept_artifact);

        // Added: no recorded original, line gone → converged, silent, pruned.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let seeded = "packages:\n  - 'packages/*'\noverrides:\n  other-pkg: 2.0.0\n";
        write_ws(&fx, seeded).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        write_ws(&fx, seeded).await; // hand-remove ours (back to the seed)
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "Added + line gone is converged: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, seeded);
        assert!(!uuid_dir(&fx).exists());
    }

    /// A pnpm-workspace.yaml WE created that the user then edited (no longer
    /// byte-equal to the scaffold): revert must keep the user's file and
    /// splice out only our key. NOTE the documented residue: because
    /// `created_workspace_overrides` is false for created FILES, the emptied
    /// `overrides:` header is left behind (it is not pruned) — this test pins
    /// that shape so any future cleanup shows up as a diff here.
    #[tokio::test]
    async fn ws_created_file_user_edited_keeps_file_and_removes_only_our_key() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        assert!(entry.pnpm.as_ref().unwrap().created_workspace_file);
        let edited = format!("{}# user note\n", fx.read(PNPM_WORKSPACE).await);
        write_ws(&fx, &edited).await;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            "packages:\n  - '.'\noverrides:\n# user note\n",
            "user's edited file kept; only our key removed (header residue stays)"
        );
        assert!(
            !uuid_dir(&fx).exists(),
            "silent removal still prunes the artifact"
        );
    }

    /// Vendor-time: the ws file carries OUR key with a foreign value —
    /// fail-closed conflict naming pnpm-workspace.yaml (the covered ws
    /// conflict test hits only the key-mismatch arm).
    #[tokio::test]
    async fn ws_same_key_foreign_value_conflict_names_the_workspace_file() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let seeded = "packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: ^1.0.0\n";
        write_ws(&fx, seeded).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains(PNPM_WORKSPACE), "{detail}");
        assert!(detail.contains("^1.0.0"), "{detail}");
        assert_eq!(fx.read(PNPM_WORKSPACE).await, seeded, "ws untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages nothing"
        );
    }

    // ── malformed wiring records (tampered state.json posture) ─────────────

    /// A tampered state.json can rename wiring kinds: both surfaces'
    /// dispatchers must fail closed (warn + leave the fragment) instead of
    /// guessing a revert routine.
    #[tokio::test]
    async fn unknown_wiring_kinds_fail_closed_on_both_surfaces() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        rec_mut(&mut entry, KIND_PKG_OVERRIDE).kind = "bogus-pkg-kind".to_string();
        rec_mut(&mut entry, KIND_LOCK_OVERRIDES).kind = "bogus-lock-kind".to_string();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "unknown wiring kind `bogus-pkg-kind` for package.json",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "unknown wiring kind `bogus-lock-kind` for `left-pad@1.3.0`",
        );
        assert!(outcome.kept_artifact);
        // Both skipped fragments are still live.
        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg["pnpm"]["overrides"]["left-pad@1.3.0"],
            Value::String(format!("file:{}", fx.rel_tgz()))
        );
        assert!(fx.read(PNPM_LOCK).await.contains(&format!(
            "overrides:\n  left-pad@1.3.0: file:{}",
            fx.rel_tgz()
        )));
    }

    /// Records stripped of their `key` fail closed on every surface.
    #[tokio::test]
    async fn wiring_records_without_keys_fail_closed_on_all_three_surfaces() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        rec_mut(&mut entry, KIND_PKG_OVERRIDE).key = None;
        rec_mut(&mut entry, KIND_LOCK_SNAPSHOT_REF).key = None;
        rec_mut(&mut entry, KIND_WS_OVERRIDE).key = None;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "package.json override record has no key",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "wiring record in pnpm-lock.yaml has no key",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "wiring record in pnpm-workspace.yaml has no key",
        );
        assert!(outcome.kept_artifact);
        assert!(
            ws_exists(&fx).await,
            "a keyless ws record leaves the file alone"
        );
    }

    /// `entry.pnpm == None` (a pre-meta or tampered ledger): the
    /// created-table and created-file facts default to false, so revert must
    /// NOT prune the package.json tables nor delete pnpm-workspace.yaml — it
    /// only removes the override entries themselves (fail-safe: never delete
    /// what the ledger cannot prove vendor created).
    #[tokio::test]
    async fn missing_pnpm_meta_keeps_created_tables_and_workspace_file() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.pnpm = None;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg["pnpm"]["overrides"],
            Value::Object(serde_json::Map::new()),
            "emptied tables kept without creation facts: {pkg}"
        );
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            "packages:\n  - '.'\noverrides:\n",
            "created ws file kept; only our entry line removed"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK,
            "lock still restored"
        );
        assert!(!uuid_dir(&fx).exists());
    }

    /// KIND_LOCK_PACKAGE records with a missing or malformed `new` fragment
    /// cannot locate their block: warn + leave the rekeyed block alone.
    #[tokio::test]
    async fn lock_package_record_with_missing_or_malformed_new_fragment_is_left_alone() {
        for (mutation, want) in [
            (None, "record for `left-pad@1.3.0` has no `new` fragment"),
            (
                Some(serde_json::json!(["garbage no colon"])),
                "record for `left-pad@1.3.0` has a malformed fragment",
            ),
        ] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let mut entry = entry.unwrap();
            rec_mut(&mut entry, KIND_LOCK_PACKAGE).new = mutation;

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert_warning(&outcome.warnings, "vendor_lock_entry_drifted", want);
            assert!(outcome.kept_artifact);
            assert!(
                fx.read(PNPM_LOCK)
                    .await
                    .contains(&format!("  left-pad@file:{}:", fx.rel_tgz())),
                "the rekeyed packages block was left alone ({want})"
            );
        }
    }

    /// Records stripped of their recorded `original`: the fragment is ours
    /// but there is nothing to splice back — warn "left as-is" for the
    /// importer dep, the packages block, and the snapshot ref. (With the
    /// packages block left, the registry entry is not back, so no sweep
    /// restores the two references either.)
    #[tokio::test]
    async fn stripped_originals_warn_left_as_is_for_importer_package_and_ref() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        rec_mut(&mut entry, KIND_LOCK_IMPORTER_DEP).original = None;
        rec_mut(&mut entry, KIND_LOCK_PACKAGE).original = None;
        rec_mut(&mut entry, KIND_LOCK_SNAPSHOT_REF).original = None;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "importer dep `.|left-pad` has no recorded pre-vendor original",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "packages entry `left-pad@1.3.0` has no recorded pre-vendor original",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "snapshot ref `consumer@file:consumer|left-pad` has no recorded pre-vendor original",
        );
        assert!(outcome.kept_artifact);
        // All three fragments stay vendored.
        let live = fx.read(PNPM_LOCK).await;
        let rel = fx.rel_tgz();
        assert!(
            live.contains(&format!("        version: file:{rel}")),
            "importer left as-is:\n{live}"
        );
        assert!(
            live.contains(&format!("  left-pad@file:{rel}:\n    resolution:")),
            "packages block left as-is:\n{live}"
        );
        assert!(
            live.contains(&format!("      left-pad: file:{rel}")),
            "snapshot ref left as-is:\n{live}"
        );
    }

    /// `importer|dep`-shaped keys with the separator gone are malformed:
    /// warn + leave alone.
    #[tokio::test]
    async fn malformed_pipe_keys_warn_left_alone() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        rec_mut(&mut entry, KIND_LOCK_IMPORTER_DEP).key = Some("no-pipe-importer".to_string());
        rec_mut(&mut entry, KIND_LOCK_SNAPSHOT_REF).key = Some("no-pipe-ref".to_string());

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "malformed importer-dep key `no-pipe-importer`",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "malformed snapshot-ref key `no-pipe-ref`",
        );
        assert!(outcome.kept_artifact);
    }

    /// The lock's `importers:` section deleted wholesale since vendoring.
    #[tokio::test]
    async fn importers_section_gone_warns_nothing_to_restore() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let gutted = remove_section_text(&fx.read(PNPM_LOCK).await, "importers");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gutted)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "importers section is gone; nothing to restore",
        );
        assert!(outcome.kept_artifact);
        // The other lock fragments were still restored.
        assert!(fx
            .read(PNPM_LOCK)
            .await
            .contains("  left-pad@1.3.0:\n    resolution: {integrity: sha512-XI5MPzVN"));
    }

    /// The lock's `snapshots:` section deleted wholesale since vendoring:
    /// BOTH the rekeyed-block record and the snapshot-ref record warn.
    #[tokio::test]
    async fn snapshots_section_gone_warns_for_both_block_and_ref_records() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let gutted = remove_section_text(&fx.read(PNPM_LOCK).await, "snapshots");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gutted)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "snapshots section is gone; nothing to restore",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "snapshots section is gone; `left-pad@1.3.0` not restored",
        );
        assert!(outcome.kept_artifact);
    }

    // ── per-fragment drift/converged matrix (lock + pkg surfaces) ──────────

    /// A record whose `new` fragment embeds an OLDER generation's uuid (the
    /// carry-forward shape) while the live block's BODY also changed: the
    /// ownership gate cannot claim it (key uuid != entry uuid, bytes differ)
    /// and must warn + keep instead of splicing over foreign edits.
    #[tokio::test]
    async fn packages_block_body_drift_under_new_generation_uuid_warns() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let live = fx.read(PNPM_LOCK).await;
        let drifted = live.replace("    version: 1.3.0", "    version: 9.9.9");
        assert_ne!(drifted, live, "the body edit must hit");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "packages entry `left-pad@file:",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "was changed since vendoring; left alone",
        );
        assert!(outcome.kept_artifact);
        assert!(
            fx.read(PNPM_LOCK).await.contains("    version: 9.9.9"),
            "foreign body left alone"
        );
    }

    /// The rekeyed packages block vanished entirely (and no block matching
    /// the recorded original is live either): warn "nothing to restore".
    #[tokio::test]
    async fn vanished_rekeyed_packages_block_warns_nothing_to_restore() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let rel = fx.rel_tgz();
        let block = format!(
            "  left-pad@file:{rel}:\n    resolution: {{integrity: {}, tarball: file:{rel}}}\n    version: 1.3.0\n\n",
            fx.actual_integrity().await
        );
        let gutted = live.replace(&block, "");
        assert_ne!(gutted, live, "the block removal must hit");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gutted)
            .await
            .unwrap();

        // #665: a vanished block is not drift. Once the other recorded
        // fragments are restored nothing resolves through the artifact, so
        // it is removed instead of kept forever.
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_removed",
            "packages entry `left-pad@file:",
        );
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(!uuid_dir(&fx).exists(), "unreferenced artifact removed");
    }

    /// Snapshot dep refs: the re-resolved (foreign value) arm warns as
    /// drift and the line-vanished arm as `vendor_lock_entry_removed`
    /// (#665); either way nothing is left resolving through the artifact,
    /// so it is removed rather than kept for a restore that cannot come.
    #[tokio::test]
    async fn snapshot_ref_drift_and_vanished_arms_warn() {
        // Re-resolved behind our back.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let ours = format!("      left-pad: file:{}", fx.rel_tgz());
        let live = fx.read(PNPM_LOCK).await;
        let drifted = live.replace(&ours, "      left-pad: 1.3.1");
        assert_ne!(drifted, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted)
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "snapshot ref `consumer@file:consumer|left-pad` was re-resolved since vendoring (1.3.1)",
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(!uuid_dir(&fx).exists(), "unreferenced artifact removed");
        assert!(
            fx.read(PNPM_LOCK).await.contains("      left-pad: 1.3.1"),
            "re-resolved ref left alone"
        );

        // Ref line deleted.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let gone = live.replace(&format!("{ours}\n"), "");
        assert_ne!(gone, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gone)
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_removed",
            "snapshot ref `consumer@file:consumer|left-pad` no longer exists; nothing to restore",
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(!uuid_dir(&fx).exists(), "unreferenced artifact removed");
    }

    /// The whole importer dep entry deleted since vendoring: warned as
    /// removed, and the artifact goes once nothing resolves through it
    /// (#665).
    #[tokio::test]
    async fn vanished_importer_dep_entry_warns_nothing_to_restore() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let rel = fx.rel_tgz();
        let live = fx.read(PNPM_LOCK).await;
        let gone = live.replace(
            &format!(
                "      left-pad:\n        specifier: file:{rel}\n        version: file:{rel}\n"
            ),
            "",
        );
        assert_ne!(gone, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gone)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_removed",
            "importer dep `.|left-pad` no longer exists; nothing to restore",
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        assert!(!uuid_dir(&fx).exists(), "unreferenced artifact removed");
    }

    /// The user hand-restored the importer dep to its pre-vendor pair before
    /// revert: converged silently, everything else restores, artifact pruned.
    #[tokio::test]
    async fn hand_restored_importer_dep_is_converged_not_drift() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let rel = fx.rel_tgz();
        let live = fx.read(PNPM_LOCK).await;
        let healed = live.replace(
            &format!(
                "      left-pad:\n        specifier: file:{rel}\n        version: file:{rel}\n"
            ),
            "      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n",
        );
        assert_ne!(healed, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &healed)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert!(!uuid_dir(&fx).exists());
    }

    /// The lock's overrides ENTRY LINE hand-removed: converged (silent) for a
    /// plain Added override, drift for a takeover whose pin has nowhere to go.
    #[tokio::test]
    async fn overrides_entry_gone_is_converged_for_added_but_drift_for_takeover() {
        // Added (P1): entry line hand-removed → converged, silent; only the
        // emptied section header (whose ownership is unprovable) stays.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let gone = live.replace(&format!("  left-pad@1.3.0: file:{}\n", fx.rel_tgz()), "");
        assert_ne!(gone, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gone)
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            P1_BEFORE_LOCK.replace("importers:", "overrides:\n\nimporters:"),
            "everything else restored around the emptied header"
        );
        assert!(!uuid_dir(&fx).exists());

        // Takeover: the recorded pin has nowhere to go → drift warning + keep.
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad@1.3.0", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let gone = live.replace(&format!("  left-pad@1.3.0: file:{}\n", fx.rel_tgz()), "");
        assert_ne!(gone, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gone)
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "overrides entry `left-pad@1.3.0` no longer exists",
        );
        assert!(outcome.kept_artifact);
    }

    /// Takeover revert with the pkg `pnpm` table gone AND the lock overrides
    /// section gone: both surfaces warn (the recorded pin cannot be given
    /// back), keep gate holds.
    #[tokio::test]
    async fn takeover_revert_warns_when_tables_or_sections_are_gone() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(
            fx.root().join(PACKAGE_JSON),
            "{\n  \"name\": \"vendor-spike\"\n}\n",
        )
        .await
        .unwrap();
        let gutted = remove_section_text(&fx.read(PNPM_LOCK).await, "overrides");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &gutted)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm.overrides is gone; `left-pad` not removed",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "overrides section is gone; `left-pad` not removed",
        );
        assert!(outcome.kept_artifact);
    }

    /// Takeover revert with FOREIGN values on both surfaces: warn + leave the
    /// user's values alone.
    #[tokio::test]
    async fn takeover_revert_warns_on_foreign_values_on_both_surfaces() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let mut pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        pkg["pnpm"]["overrides"]["left-pad"] = Value::String("9.9.9".into());
        tokio::fs::write(
            fx.root().join(PACKAGE_JSON),
            serde_json::to_vec_pretty(&pkg).unwrap(),
        )
        .await
        .unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let drifted = live.replace(
            &format!("  left-pad: file:{}", fx.rel_tgz()),
            "  left-pad: 9.9.9",
        );
        assert_ne!(drifted, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "pnpm.overrides[`left-pad`] was changed since vendoring",
        );
        assert_warning(
            &outcome.warnings,
            "vendor_lock_entry_drifted",
            "overrides entry `left-pad` was changed since vendoring (9.9.9)",
        );
        assert!(outcome.kept_artifact);
        // Foreign values left alone.
        let pkg_after: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg_after["pnpm"]["overrides"]["left-pad"],
            Value::String("9.9.9".into())
        );
        assert!(fx.read(PNPM_LOCK).await.contains("  left-pad: 9.9.9"));
    }

    /// Takeover values hand-restored on BOTH surfaces before revert:
    /// converged silently everywhere, full byte round-trip, artifact pruned.
    #[tokio::test]
    async fn takeover_hand_restored_values_are_converged_on_both_surfaces() {
        let (pkg_before, lock_before) = pin_fixture_inputs("left-pad", "1.3.0");
        let fx = fixture_with(&pkg_before, &lock_before).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.root().join(PACKAGE_JSON), &pkg_before)
            .await
            .unwrap();
        let live = fx.read(PNPM_LOCK).await;
        let healed = live.replace(
            &format!("  left-pad: file:{}", fx.rel_tgz()),
            "  left-pad: 1.3.0",
        );
        assert_ne!(healed, live);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &healed)
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before);
        assert_eq!(fx.read(PNPM_LOCK).await, lock_before);
        assert!(!ws_exists(&fx).await, "created ws still deleted");
        assert!(!uuid_dir(&fx).exists());
    }

    // ── vendor-time refusal edges for corrupt inputs ────────────────────────

    /// package.json parses but is not a JSON object: refuse before any write.
    #[tokio::test]
    async fn non_object_package_json_refuses_unsupported() {
        let fx = fixture_with("[]\n", P1_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_pkg_json_unsupported");
        assert!(detail.contains("not a JSON object"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages nothing"
        );
    }

    /// `"pnpm"` being a non-object slips the classify pre-flight (it only
    /// shape-checks pnpm.overrides) and fails in apply_pkg_override AFTER
    /// staging: a loud Done failure that must leave both surfaces unwritten
    /// and no artifact husk behind.
    #[tokio::test]
    async fn non_object_pnpm_field_fails_loudly_without_surface_writes() {
        let pkg =
            "{\n  \"name\": \"x\",\n  \"dependencies\": { \"left-pad\": \"1.3.0\" },\n  \"pnpm\": \"nope\"\n}\n";
        let fx = fixture_with(pkg, P1_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "non-object pnpm must fail the run");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("`pnpm` is not an object")),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "pkg untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "no orphaned artifact husk may remain"
        );
    }

    /// `pnpm.overrides` present but not an object: fail-closed conflict.
    #[tokio::test]
    async fn non_object_pnpm_overrides_refuses_conflict() {
        let pkg = "{\n  \"name\": \"x\",\n  \"pnpm\": {\n    \"overrides\": []\n  }\n}\n";
        let fx = fixture_with(pkg, P1_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(
            detail.contains("pnpm.overrides is not an object"),
            "{detail}"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// The lock's overrides section carries OUR key with a foreign value
    /// while package.json is clean: the value arm of the mirror check refuses
    /// (the covered conflict test fires only the key-mismatch arm).
    #[tokio::test]
    async fn lock_override_same_key_foreign_value_refuses() {
        let lock = P1_BEFORE_LOCK.replace(
            "importers:",
            "overrides:\n  left-pad@1.3.0: ^1.0.0\n\nimporters:",
        );
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(
            detail.contains("already carries an override for `left-pad@1.3.0` (^1.0.0)"),
            "{detail}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock untouched");
    }

    /// A lock with no `packages:` section at all: entry-not-found refusal.
    #[tokio::test]
    async fn lock_without_packages_section_refuses_entry_not_found() {
        let lock = P1_BEFORE_LOCK.replace("\npackages:\n", "\npackages-renamed:\n");
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusal stages nothing"
        );
    }

    /// Peer-suffixed REFERENCES with plain keys (a half-consistent lock):
    /// both the snapshot-ref and importer-version arms must refuse before
    /// staging — the covered peer test fires only the snapshot-KEY arm.
    #[tokio::test]
    async fn peer_suffixed_reference_only_shapes_refuse_fail_closed() {
        // Snapshot dep REFERENCE carries the suffix, key stays plain.
        let lock = P1_BEFORE_LOCK.replace(
            "      left-pad: 1.3.0",
            "      left-pad: 1.3.0(react@18.0.0)",
        );
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(
            detail.contains("a peer-suffixed snapshot reference"),
            "{detail}"
        );
        assert!(detail.contains("1.3.0(react@18.0.0)"), "{detail}");
        assert!(!fx.root().join(".socket/vendor").exists());

        // Importer version carries the suffix, snapshots stay clean.
        let lock = P1_BEFORE_LOCK.replace(
            "      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n",
            "      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0(react@18.0.0)\n",
        );
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(
            detail.contains("a peer-suffixed importer version"),
            "{detail}"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// A merge-mangled packages entry with no `resolution:` line: the rewrite
    /// fails loudly instead of half-wiring, and nothing is written.
    #[tokio::test]
    async fn packages_entry_without_resolution_line_fails_loudly() {
        let lock = P1_BEFORE_LOCK.replace(
            "  left-pad@1.3.0:\n    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}\n",
            "  left-pad@1.3.0:\n",
        );
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(
            !result.success,
            "resolution-less entry must fail, not half-wire"
        );
        assert!(
            result.error.as_deref().is_some_and(
                |e| e.contains("has no resolution line") && e.contains("surgery failed")
            ),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "no orphaned artifact husk may remain"
        );
    }

    /// The catalogs scan must skip unrelated entries, comment/non-field
    /// lines, and inline-rest entries without losing the fail-closed refusal
    /// for the actual target — and a same-name entry at a SIBLING version
    /// followed by a non-field line must fall through cleanly.
    #[test]
    fn catalog_scan_skips_unrelated_entries_and_non_field_lines() {
        let refusing = "lockfileVersion: '9.0'

catalogs:
  default:
    # team-managed catalog
    a-lib:
      specifier: ^2.0.0
      version: 2.0.0
    inline-thing: {}
    left-pad:
      specifier: ^1.3.0
      version: 1.3.0
";
        let err = check_rewritable_refs(&split_lines(refusing), "left-pad", "1.3.0")
            .expect_err("the catalog-consumed target must refuse");
        assert!(err.contains("catalog"), "{err}");
        assert!(err.contains("default/left-pad"), "{err}");

        let passing = "lockfileVersion: '9.0'

catalogs:
  default:
    left-pad:
      specifier: ^1.2.0
      version: 1.2.0
    # a comment ends the field scan
    z-lib:
      specifier: ^3.0.0
      version: 3.0.0
";
        assert!(
            check_rewritable_refs(&split_lines(passing), "left-pad", "1.3.0").is_ok(),
            "a sibling-version catalog entry must not refuse the 1.3.0 target"
        );
    }

    /// #957: pnpm 9+ single-quotes a value that starts with `@`, so a
    /// scoped `npm:` alias reaches the lock as
    /// `version: '@scope/pkg@1.1.0'` (root importer) or
    /// `sl: '@scope/pkg@1.1.0'` (a dependent's snapshot). Both are
    /// references the pair surgery cannot rewrite, and must refuse exactly
    /// as the unquoted unscoped alias does — on the scan AND the indexed
    /// path, peer-suffixed spellings included.
    #[test]
    fn quoted_scoped_alias_references_refuse() {
        let name = "@isaacs/string-locale-compare";
        let importer = "lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      sl:
        specifier: npm:@isaacs/string-locale-compare@1.1.0
        version: '@isaacs/string-locale-compare@1.1.0'

packages:

  '@isaacs/string-locale-compare@1.1.0':
    resolution: {integrity: sha512-x}

snapshots:

  '@isaacs/string-locale-compare@1.1.0': {}
";
        let snapshot = "lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      host:
        specifier: file:./host-1.0.0.tgz
        version: file:host-1.0.0.tgz

packages:

  '@isaacs/string-locale-compare@1.1.0':
    resolution: {integrity: sha512-x}

  host@file:host-1.0.0.tgz:
    resolution: {integrity: sha512-y, tarball: file:host-1.0.0.tgz}
    version: 1.0.0

snapshots:

  '@isaacs/string-locale-compare@1.1.0': {}

  host@file:host-1.0.0.tgz:
    dependencies:
      sl: '@isaacs/string-locale-compare@1.1.0'
";
        let peer_snapshot = snapshot.replace(
            "      sl: '@isaacs/string-locale-compare@1.1.0'\n",
            "      sl: '@isaacs/string-locale-compare@1.1.0(peer@1.0.0)'\n",
        );
        let peer_importer = importer.replace(
            "        version: '@isaacs/string-locale-compare@1.1.0'\n",
            "        version: \"@isaacs/string-locale-compare@1.1.0(peer@1.0.0)\"\n",
        );
        for (text, what) in [
            (importer, "an aliased importer version"),
            (snapshot, "an aliased snapshot reference"),
            (peer_importer.as_str(), "an aliased importer version"),
            (peer_snapshot.as_str(), "an aliased snapshot reference"),
        ] {
            let lines = split_lines(text);
            let index = LockIndex::build(&lines);
            for (indexed, path) in [(None, "scan"), (Some(&index), "indexed")] {
                let err = check_rewritable_refs_with(&lines, name, "1.1.0", indexed, None)
                    .expect_err(&format!("{what} must refuse ({path}):\n{text}"));
                assert!(err.contains(what), "{err}");
                assert!(
                    err.contains("(`@isaacs/string-locale-compare@1.1.0"),
                    "the refusal names the unquoted reference: {err}"
                );
            }
        }
        // The unscoped control and an unrelated version still behave.
        let lines = split_lines(snapshot);
        assert!(check_rewritable_refs(&lines, name, "1.0.0").is_ok());
    }

    /// pnpm 12.23 refuses a lock in which a package a hosted patch pins
    /// depends on a local file (#2263): vendoring `leaf@1.0.0` under such a
    /// dependent (pinned by its tarball, or through the named registry of
    /// its route) is refused, by the scan and by the index alike. A
    /// dependent on the default registry (with or without its tarball URL
    /// in the lock), a local one and one of another `leaf` release are not
    /// in the way.
    #[test]
    fn hosted_dependents_refuse_vendoring_their_dependency() {
        const HOSTED: &str = "https://patch.socket.dev/patch/npm/mid/1.0.0/\
             9ee29ee2-9ee2-49ee-829e-e29ee29ee29e/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/mid-1.0.0.tgz";
        const LOCAL: &str =
            "file:.socket/vendor/npm/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/mid-1.0.0.tgz";
        let lock = |key: &str, resolution: &str, snapshot: &str, leaf: &str| {
            format!(
                "lockfileVersion: '9.0'\n\npackages:\n\n  leaf@1.0.0:\n    resolution: \
                 {{integrity: sha512-LEAF==}}\n\n  {key}:\n    resolution: {resolution}\n\n\
                 snapshots:\n\n  leaf@1.0.0: {{}}\n\n  {snapshot}:\n    dependencies:\n      \
                 leaf: {leaf}\n"
            )
        };
        let pinned = format!("{{integrity: sha512-MID==, tarball: {HOSTED}}}");
        let check = |text: &str| {
            let lines = split_lines(text);
            let index = LockIndex::build(&lines);
            let scan = check_hosted_dependents(&lines, "leaf", "1.0.0", None);
            let indexed = check_hosted_dependents(&lines, "leaf", "1.0.0", Some(&index));
            assert_eq!(scan, indexed, "the index answers as the scan:\n{text}");
            scan
        };
        // A different package key must not shadow an exact match in the
        // index. The first key contains literal quotes or a leading slash.
        for other in ["\"'mid@1.0.0'\"", "/mid@1.0.0"] {
            let key = format!("{other}: {{}}\n\n  mid@1.0.0");
            assert!(check(&lock(&key, &pinned, "mid@1.0.0", "1.0.0")).is_err());
        }
        for (what, key, snapshot) in [
            ("a pinned tarball", "mid@1.0.0", "mid@1.0.0"),
            ("a peer context", "mid@1.0.0", "mid@1.0.0(host@1.0.0)"),
            (
                "a named registry",
                "mid@socket-bbbbbbbb:1.0.0",
                "mid@socket-bbbbbbbb:1.0.0(host@1.0.0)",
            ),
            ("a scoped name", "'@sc/mid@1.0.0'", "'@sc/mid@1.0.0'"),
        ] {
            let err = check(&lock(key, &pinned, snapshot, "1.0.0"))
                .expect_err(&format!("{what} must refuse"));
            let key = key.trim_matches('\'');
            let named = key.replace("socket-bbbbbbbb:", "");
            assert!(
                err.contains(&format!("installs {named} from a hosted patch (`{key}`)"))
                    && err.contains("depends on leaf@1.0.0")
                    && err.contains("ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED")
                    && !err.contains(HOSTED),
                "{what}: {err}"
            );
        }
        for (what, text) in [
            (
                "a dependent on the default registry",
                lock(
                    "mid@1.0.0",
                    "{integrity: sha512-MID==}",
                    "mid@1.0.0",
                    "1.0.0",
                ),
            ),
            (
                "a registry dependent whose tarball URL the lock records",
                lock(
                    "mid@1.0.0",
                    "{integrity: sha512-MID==, tarball: https://registry.npmjs.org/mid/-/mid-1.0.0.tgz}",
                    "mid@1.0.0",
                    "1.0.0",
                ),
            ),
            (
                "a vendored dependent",
                lock(
                    &format!("mid@{LOCAL}"),
                    &format!("{{integrity: sha512-MID==, tarball: {LOCAL}}}"),
                    &format!("mid@{LOCAL}"),
                    "1.0.0",
                ),
            ),
            (
                "a dependent of another release",
                lock("mid@1.0.0", &pinned, "mid@1.0.0", "2.0.0"),
            ),
            (
                "a dependent already on the vendored tarball",
                lock(
                    "mid@1.0.0",
                    &pinned,
                    "mid@1.0.0",
                    "file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz",
                ),
            ),
        ] {
            assert_eq!(check(&text), Ok(()), "{what}:\n{text}");
        }

        // The first packages block wins for a duplicate key. The first
        // refusal follows snapshot order, even with a missing key and two
        // peer contexts sharing a packages block.
        let text = format!(
            "packages:
  allowed@1.0.0:
    resolution: {{integrity: sha512-OK==}}
  allowed@1.0.0:
    resolution: {pinned}
  later@1.0.0:
    resolution: {pinned}
  first@1.0.0:
    resolution: {pinned}
snapshots:
  missing@1.0.0:
    dependencies:
      leaf: 1.0.0
  allowed@1.0.0(peer@1):
    dependencies:
      leaf: '1.0.0'
  allowed@1.0.0(peer@2):
    dependencies:
      leaf: 1.0.0
  first@1.0.0:
    dependencies:
      leaf: 1.0.0
  later@1.0.0:
    dependencies:
      leaf: 1.0.0
"
        );
        let err = check(&text).unwrap_err();
        assert!(
            err.contains("installs first@1.0.0 from a hosted patch"),
            "{err}"
        );
    }

    /// KNOWN GAP (coverage-audit suspected bug, needs triage): an importer
    /// dep entry that lost its `specifier:` field (keeping `version:`) is
    /// neither refused by `check_rewritable_refs` nor rewritten by
    /// `edit_importers` — vendoring succeeds and writes a lock whose
    /// packages/snapshots are rekeyed to `file:` while the importer still
    /// reads `version: 1.3.0`, a dangling reference pnpm rejects. This test
    /// PINS the current behavior so the gap stays visible; if vendoring
    /// starts refusing this shape (the fail-closed fix), flip it to expect
    /// `vendor_lock_entry_unsupported`.
    #[tokio::test]
    async fn importer_entry_missing_specifier_field_currently_writes_dangling_lock() {
        let lock = P1_BEFORE_LOCK.replace(
            "      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n",
            "      left-pad:\n        version: 1.3.0\n",
        );
        assert_ne!(lock, P1_BEFORE_LOCK);
        let fx = fixture_with(P1_BEFORE_PKG, &lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert!(
            !entry
                .wiring
                .iter()
                .any(|r| r.kind == KIND_LOCK_IMPORTER_DEP),
            "the half-shaped importer entry is silently skipped: {:?}",
            entry.wiring
        );
        let live = fx.read(PNPM_LOCK).await;
        assert!(
            live.contains(&format!("  left-pad@file:{}:", fx.rel_tgz())),
            "packages rekeyed:\n{live}"
        );
        assert!(
            live.contains("      left-pad:\n        version: 1.3.0\n"),
            "importer entry left dangling at the registry version:\n{live}"
        );
    }

    // ── exact-version-only invariant (spike P6) — negative assertions ──────

    /// P1-shaped workspace lock extended with a SIBLING version importer
    /// (packages/legacy → left-pad@1.2.0) and a dependent snapshot whose dep
    /// list carries an other-name line before ours.
    const MULTI_BEFORE_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .: {}

  packages/app:
    dependencies:
      left-pad:
        specifier: ^1.3.0
        version: 1.3.0
      zz-dep:
        specifier: 1.0.0
        version: 1.0.0

  packages/legacy:
    dependencies:
      left-pad:
        specifier: ^1.2.0
        version: 1.2.0

packages:

  a-pkg@2.0.0:
    resolution: {integrity: sha512-aPkgaPkgaPkg==}

  left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

  zz-dep@1.0.0:
    resolution: {integrity: sha512-zzDepzzDepzz==}

snapshots:

  a-pkg@2.0.0: {}

  left-pad@1.2.0: {}

  left-pad@1.3.0: {}

  zz-dep@1.0.0:
    dependencies:
      a-pkg: 2.0.0
      left-pad: 1.3.0
";

    /// Spike P6's negative half: ONLY the exact target version moves. A
    /// same-name importer/packages/snapshots family at a SIBLING version and
    /// an other-name dep line inside the rewritten snapshot must stay
    /// byte-verbatim through vendor, and the whole lock must byte-restore on
    /// revert (also exercising the revert helpers' non-matching-importer /
    /// non-matching-block / non-matching-dep skip arms).
    #[tokio::test]
    async fn sibling_version_and_other_name_fragments_stay_verbatim_and_round_trip() {
        let fx = fixture_with(P7_BEFORE_PKG, MULTI_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let live = fx.read(PNPM_LOCK).await;
        let rel = fx.rel_tgz();
        assert!(
            live.contains("  packages/legacy:\n    dependencies:\n      left-pad:\n        specifier: ^1.2.0\n        version: 1.2.0\n"),
            "sibling-version importer verbatim:\n{live}"
        );
        assert!(
            live.contains("  left-pad@1.2.0:\n    resolution: {integrity: sha512-OQadpCyF"),
            "sibling packages block verbatim:\n{live}"
        );
        assert!(
            live.contains("\n  left-pad@1.2.0: {}\n"),
            "sibling snapshot verbatim:\n{live}"
        );
        assert!(
            live.contains(&format!("      a-pkg: 2.0.0\n      left-pad: file:{rel}\n")),
            "other-name dep verbatim beside the rewritten ref:\n{live}"
        );
        assert!(
            live.contains(&format!(
                "        specifier: file:../../{rel}\n        version: file:{rel}\n"
            )),
            "target importer rewritten (re-relativized):\n{live}"
        );
        let dep = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_IMPORTER_DEP)
            .unwrap();
        assert_eq!(dep.key.as_deref(), Some("packages/app|left-pad"));
        let sref = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_SNAPSHOT_REF)
            .unwrap();
        assert_eq!(sref.key.as_deref(), Some("zz-dep@1.0.0|left-pad"));

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            MULTI_BEFORE_LOCK,
            "lock byte-restored"
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P7_BEFORE_PKG,
            "pkg byte-restored"
        );
        assert!(!uuid_dir(&fx).exists());
    }

    // ── missing / corrupt pair files during a wired revert ─────────────────

    /// Wired revert with pnpm-lock.yaml MISSING: degrade to a warning, still
    /// restore package.json, delete the created ws file, and remove the
    /// artifact (a missing lock cannot reference it).
    #[tokio::test]
    async fn wired_revert_with_missing_lock_warns_and_still_restores_the_rest() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lockfile_missing",
            "pnpm-lock.yaml is missing; lock fragments cannot be restored",
        );
        assert!(!outcome.kept_artifact, "a missing lock is not a drift-keep");
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "pkg still restored"
        );
        assert!(!fx.root().join(PNPM_LOCK).exists());
        assert!(!ws_exists(&fx).await, "created ws still deleted");
        assert!(!uuid_dir(&fx).exists(), "artifact removed");
    }

    /// Wired revert with package.json MISSING: warning, lock still restored,
    /// artifact removed.
    #[tokio::test]
    async fn wired_revert_with_missing_package_json_warns_and_still_restores_lock() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::remove_file(fx.root().join(PACKAGE_JSON))
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_warning(
            &outcome.warnings,
            "vendor_lockfile_missing",
            "package.json is missing; the pnpm override cannot be removed",
        );
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock restored");
        assert!(!fx.root().join(PACKAGE_JSON).exists());
        assert!(!uuid_dir(&fx).exists(), "artifact removed");
    }

    /// Wired revert with package.json valid JSON but NOT an object:
    /// fail-closed, both surfaces untouched, artifact kept.
    #[tokio::test]
    async fn wired_revert_fails_closed_on_non_object_package_json() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_after = fx.read(PNPM_LOCK).await;
        tokio::fs::write(fx.root().join(PACKAGE_JSON), "[]\n")
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "must fail closed: {outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("package.json is not a JSON object")),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            lock_after,
            "lock untouched on the fail-closed refusal"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, "[]\n", "pkg untouched");
        assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact kept");
    }

    /// Wired revert with an unreadable (non-UTF-8) pnpm-workspace.yaml:
    /// a genuine read failure, not drift — the revert fails and the artifact
    /// survives.
    #[tokio::test]
    async fn wired_revert_fails_on_unreadable_workspace_file() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        tokio::fs::write(fx.root().join(PNPM_WORKSPACE), b"overrides:\n\xFF\xFE\n")
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(!outcome.success, "must fail: {outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cannot read pnpm-workspace.yaml")),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact must survive the failed revert"
        );
    }

    // ── commit_surfaces failure arms + vendor-level plumbing ───────────────

    /// commit_surfaces: a pnpm-workspace.yaml write failure (path is a
    /// directory) unwinds the already-written package.json and names the
    /// workspace file in the error.
    #[tokio::test]
    async fn commit_surfaces_ws_write_failure_unwinds_package_json() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(root.join(PACKAGE_JSON), P1_BEFORE_PKG)
            .await
            .unwrap();
        tokio::fs::create_dir(root.join(PNPM_WORKSPACE))
            .await
            .unwrap();

        let err = commit_surfaces(
            root,
            Some(P1_AFTER_PKG.as_bytes()),
            P1_BEFORE_PKG.as_bytes(),
            Some(b"packages:\n  - '.'\n"),
            None,
            true,
            &[],
            Some(b"lock bytes"),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains(&format!("cannot write {PNPM_WORKSPACE}")),
            "{err}"
        );
        assert!(err.contains("restored"), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGE_JSON))
                .await
                .unwrap(),
            P1_BEFORE_PKG,
            "package.json unwound to its original bytes"
        );
        assert!(!root.join(PNPM_LOCK).exists(), "lock never written");
    }

    /// commit_surfaces: a lock write failure with an EDITED (not created)
    /// pnpm-workspace.yaml restores the workspace file's original bytes
    /// instead of deleting it.
    #[tokio::test]
    async fn commit_surfaces_lock_failure_restores_edited_workspace_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(root.join(PACKAGE_JSON), P1_BEFORE_PKG)
            .await
            .unwrap();
        let original_ws = "packages:\n  - 'packages/*'\n";
        tokio::fs::write(root.join(PNPM_WORKSPACE), original_ws)
            .await
            .unwrap();
        tokio::fs::create_dir(root.join(PNPM_LOCK)).await.unwrap();

        let err = commit_surfaces(
            root,
            Some(P1_AFTER_PKG.as_bytes()),
            P1_BEFORE_PKG.as_bytes(),
            Some(b"packages:\n  - 'packages/*'\noverrides:\n  k: v\n"),
            Some(original_ws.as_bytes()),
            false, // edited, not created
            &[],
            Some(b"lock bytes"),
        )
        .await
        .unwrap_err();
        assert!(err.contains(&format!("cannot write {PNPM_LOCK}")), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGE_JSON))
                .await
                .unwrap(),
            P1_BEFORE_PKG,
            "package.json unwound"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            original_ws,
            "edited ws restored byte-for-byte (not deleted)"
        );
    }

    /// Vendor-level plumbing of a commit failure: a read-only project root
    /// makes the first surface write fail after staging; the outcome is a
    /// loud Done failure and both surfaces stay untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn vendor_surfaces_commit_failure_is_a_done_failure() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root bypasses permission bits; nothing to test
        }
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        // Pre-create the artifact dir so staging needs no new directories at
        // the read-only level (the tarball itself lands INSIDE the uuid dir,
        // which stays writable).
        tokio::fs::create_dir_all(uuid_dir(&fx)).await.unwrap();
        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        let outcome = fx.vendor(false).await;
        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        let (result, entry, _) = expect_done(outcome);
        assert!(!result.success, "commit failure must fail the run");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("cannot write {PACKAGE_JSON}"))),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
    }

    // ── manifest-rewriting patch ⇒ stale dependency mirrors ────────────────

    /// A patch that rewrites the package's own package.json: the lock's
    /// dependency mirrors are preserved verbatim and the run warns
    /// `vendor_dep_manifest_stale` telling the user to re-resolve.
    #[tokio::test]
    async fn manifest_rewriting_patch_warns_dep_mirrors_stale() {
        let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let installed_manifest: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let patched_manifest: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","sideEffects":false}"#;
        let after_hash = compute_git_sha256_from_bytes(patched_manifest);
        tokio::fs::write(
            fx.root().join(".socket/blobs").join(&after_hash),
            patched_manifest,
        )
        .await
        .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(installed_manifest),
                after_hash,
                mode: None,
            },
        );

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert_warning(&warnings, "vendor_dep_manifest_stale", "left-pad@1.3.0");
        assert_warning(&warnings, "vendor_dep_manifest_stale", "pnpm install");
        // The mirrors were preserved verbatim: the wiring is the plain P1
        // transform, no dependency-map recompute.
        assert!(fx
            .read(PNPM_LOCK)
            .await
            .contains(&format!("  left-pad@file:{}:", fx.rel_tgz())));
    }

    /// #920: the `package.json` advisory is emitted once, by the run that
    /// wires — an in-sync re-run of a manifest-rewriting patch is a quiet
    /// AlreadyPatched.
    #[tokio::test]
    async fn manifest_rewriting_rerun_is_in_sync_without_the_manifest_warning() {
        let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let before: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        let after: &[u8] = br#"{"name":"left-pad","version":"1.3.0","sideEffects":false}"#;
        let after_hash = compute_git_sha256_from_bytes(after);
        tokio::fs::write(fx.root().join(".socket/blobs").join(&after_hash), after)
            .await
            .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(before),
                after_hash,
                mode: None,
            },
        );
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_some(), "{:?}", result.error);
        let manifest_warnings = |w: &[VendorWarning]| {
            w.iter()
                .filter(|w| w.code.starts_with("vendor_dep_manifest"))
                .count()
        };
        assert_eq!(manifest_warnings(&warnings), 1, "{warnings:?}");

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success && entry.is_none(), "{:?}", result.error);
        assert_eq!(manifest_warnings(&warnings), 0, "{warnings:?}");
    }

    // ── parser + revert-uuid guard micro edges ──────────────────────────────

    #[test]
    fn key_line_parser_rejects_empty_keys_and_preserves_double_quotes() {
        assert_eq!(
            parse_key_line("  : value", 2),
            None,
            "an empty key is not a mapping line"
        );
        assert_eq!(parse_key_line("  :", 2), None);
        assert_eq!(
            yaml_key_like("new-key", "\"old\""),
            "\"new-key\"",
            "hand-edited double-quoted repr is preserved on rekeys"
        );
    }

    /// SECURITY: a tampered `entry.uuid` names the tree revert is about to
    /// DELETE — it must be refused by the same fail-closed grammar vendor
    /// used, before any disk access, with every surface untouched.
    #[tokio::test]
    async fn tampered_entry_uuid_refuses_revert_with_everything_untouched() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let pkg_after = fx.read(PACKAGE_JSON).await;
        let lock_after = fx.read(PNPM_LOCK).await;

        for evil in ["../evil", "not-a-uuid", ""] {
            let mut tampered = entry.clone();
            tampered.uuid = evil.to_string();
            let outcome = revert_pnpm(&tampered, fx.root(), false).await;
            assert!(!outcome.success, "{evil:?} must refuse");
            assert!(
                outcome
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("not a canonical patch uuid")),
                "{evil:?}: {:?}",
                outcome.error
            );
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg_after, "pkg untouched");
            assert_eq!(fx.read(PNPM_LOCK).await, lock_after, "lock untouched");
            assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact untouched");
        }
    }

    // ── coverage mop-up 2026-09: remaining vendor/revert edges ─────────────

    /// SECURITY: the coordinates guard is the FIRST gate in `vendor_pnpm` —
    /// a purl the npm grammar cannot parse refuses fail-closed before any
    /// file is even read, let alone written.
    #[tokio::test]
    async fn unparseable_purl_refuses_unsafe_coordinates_before_any_write() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_pnpm(
            "pkg:npm/left-pad", // no @version — the npm purl grammar refuses
            &fx.installed(),
            fx.root(),
            &fx.record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let detail = expect_refused(outcome, "unsafe_coordinates");
        assert!(detail.contains("cannot parse"), "{detail}");
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert!(!ws_exists(&fx).await, "no workspace file scaffolded");
    }

    /// A staging failure (the installed dir is gone between crawl and
    /// vendor) is a LOUD Done failure from the shared stage→patch→pack
    /// pipeline, with the project byte-untouched and no uuid dir created.
    #[tokio::test]
    async fn missing_installed_dir_is_a_loud_staging_failure() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::remove_dir_all(fx.installed()).await.unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "staging failure must fail the run");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|e| e.contains("patch service request failed")),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "pkg untouched");
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "lock untouched");
        assert!(!uuid_dir(&fx).exists(), "no artifact dir left behind");
    }

    /// The vendor marker is informational: a write failure (here: a
    /// directory squatting on the marker path inside the uuid dir) degrades
    /// to a `vendor_marker_write_failed` warning while the vendoring itself
    /// succeeds with the full wiring in place.
    #[tokio::test]
    async fn marker_write_failure_degrades_to_a_warning() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let marker_path = uuid_dir(&fx).join(crate::vendor::state::VENDOR_MARKER_FILE);
        tokio::fs::create_dir_all(&marker_path).await.unwrap();
        tokio::fs::write(marker_path.join("occupied"), b"x")
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the ledger entry is still recorded");
        assert_warning(
            &warnings,
            "vendor_marker_write_failed",
            "informational vendor marker",
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_AFTER_PKG,
            "wiring landed despite the marker failure"
        );
    }

    /// A lock carrying only a `snapshots:` section (no `packages:`) still
    /// resolves the in-use probe: the missing section is skipped, not
    /// treated as "cannot determine".
    #[tokio::test]
    async fn in_use_probe_scans_snapshots_when_packages_section_is_absent() {
        let (fx, entry) = reconstructed_fixture().await;
        let lock = format!(
            "lockfileVersion: '9.0'\n\nsnapshots:\n\n  left-pad@file:{}: {{}}\n",
            fx.rel_tgz()
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &lock)
            .await
            .unwrap();
        assert_eq!(
            pnpm_entry_in_use(&entry, fx.root()).await,
            Some(true),
            "the snapshots-only lock still resolves through the artifact"
        );
    }

    /// Third-party keys added under a vendor-created `pnpm` table since
    /// vendoring keep the table alive on revert: only the emptied
    /// `overrides` sub-table is pruned.
    #[tokio::test]
    async fn revert_keeps_a_created_pnpm_table_that_gained_third_party_keys() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let mut doc: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        doc["pnpm"]["peerDependencyRules"] = serde_json::json!({"allowAny": ["left-pad"]});
        tokio::fs::write(
            fx.root().join(PACKAGE_JSON),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .await
        .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let after: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        let pnpm_tbl = after
            .get("pnpm")
            .and_then(Value::as_object)
            .expect("pnpm table kept alive by the third-party key");
        assert!(
            pnpm_tbl.get("overrides").is_none(),
            "the emptied created overrides table is still pruned: {pnpm_tbl:?}"
        );
        assert!(pnpm_tbl.contains_key("peerDependencyRules"));
    }

    /// A revert whose lock write fails (read-only project root) fails
    /// LOUDLY, and the failed atomic write leaves the vendored lock intact
    /// — never a half-restored pair.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_lock_write_failure_fails_loudly_and_keeps_the_artifact() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root bypasses permission bits; nothing to test
        }
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let lock_after = fx.read(PNPM_LOCK).await;

        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "lock write failure must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("cannot write {PNPM_LOCK}"))),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            lock_after,
            "failed atomic write leaves the vendored lock intact"
        );
        assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact survives");
    }

    /// Same failure class one write later: an entry whose wiring touches
    /// ONLY package.json (so the lock is never written) fails loudly when
    /// the package.json write fails.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_pkg_write_failure_fails_loudly() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root bypasses permission bits; nothing to test
        }
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        // Keep ONLY the package.json record: the first (and only) surface
        // write the revert attempts is then package.json itself.
        entry.wiring.retain(|r| r.file == PACKAGE_JSON);
        assert_eq!(entry.wiring.len(), 1, "{:?}", entry.wiring);
        let pkg_after = fx.read(PACKAGE_JSON).await;

        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        tokio::fs::set_permissions(fx.root(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "pkg write failure must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("cannot write {PACKAGE_JSON}"))),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            pkg_after,
            "failed atomic write leaves the vendored pkg intact"
        );
    }

    /// An artifact-dir removal failure (read-only `.socket/vendor/npm`
    /// parent) fails the revert loudly — but only AFTER the wiring restore,
    /// which has already run and stays restored.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_artifact_removal_failure_fails_loudly_after_restoring_wiring() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root bypasses permission bits; nothing to test
        }
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let vendor_parent = fx.root().join(".socket/vendor/npm");

        tokio::fs::set_permissions(&vendor_parent, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        tokio::fs::set_permissions(&vendor_parent, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "removal failure must fail the revert");
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cannot remove")),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            P1_BEFORE_PKG,
            "wiring restore ran before the removal attempt"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
    }

    /// `--preserve-state` (`keep_artifact`): the wiring restore runs in
    /// full — pair byte-restored, the created workspace file deleted — but
    /// the artifact dir stays, and `kept_artifact` stays false (that flag
    /// is reserved for drift-keeps).
    #[tokio::test]
    async fn preserve_state_revert_restores_wiring_but_keeps_the_artifact() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        let outcome = revert_pnpm_opts(
            &entry,
            fx.root(),
            RevertOpts {
                dry_run: false,
                keep_artifact: true,
            },
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(
            !outcome.kept_artifact,
            "preserve-state never counts as a drift-keep"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
        assert!(
            !ws_exists(&fx).await,
            "the created workspace file is wiring, not artifact — still removed"
        );
        assert!(fx.root().join(fx.rel_tgz()).exists(), "artifact kept");
    }

    /// A created-then-user-rewritten workspace file whose `overrides:`
    /// section is gone entirely is ALREADY CONVERGED for an Added override
    /// (the reverted state is "no override") — no drift warning, the user's
    /// file survives, and the artifact removal proceeds.
    #[tokio::test]
    async fn ws_rewritten_without_overrides_section_is_converged_for_added() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let user_ws = "packages:\n  - '.'\n";
        write_ws(&fx, user_ws).await;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_WORKSPACE).await,
            user_ws,
            "the user's rewritten file survives untouched"
        );
        assert!(
            !uuid_dir(&fx).exists(),
            "converged (not drift): the artifact removal proceeds"
        );
    }

    /// The empty-section pruner is a no-op when there is no `overrides:`
    /// section at all (nothing to prune, nothing disturbed).
    #[test]
    fn remove_empty_ws_overrides_section_is_a_noop_without_a_section() {
        let mut lines = split_lines("packages:\n  - '.'\n");
        let before = lines.clone();
        remove_empty_ws_overrides_section(&mut lines);
        assert_eq!(lines, before);
    }

    /// The pre-flight refusal scan tolerates importer entries the surgery
    /// never targets: an inline-valued line at dep indent and a dep entry
    /// with no `version:` field are both skipped, and the plain registry
    /// target still passes.
    #[test]
    fn refusal_scan_skips_inline_and_fieldless_importer_entries() {
        let lines = split_lines(
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
             inline-extra: 1.0.0\n      fieldless:\n        specifier: ^2.0.0\n      \
             left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n",
        );
        assert_eq!(check_rewritable_refs(&lines, "left-pad", "1.3.0"), Ok(()));
    }

    #[test]
    fn a_sibling_checkouts_rekey_is_not_a_target() {
        // Lock-model 2b (divergence N5, vendored planner): the planner reads
        // its own rekeyed keys with the planning core's `match_key`
        // (`origin::vendor_ref`, root-anchored), as hosted mode and discovery
        // do, so a sibling checkout's `../.socket/vendor/…` rekey is not
        // ours.
        let art = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let target = |key: &str| target_key(key, "left-pad", "1.3.0");
        assert_eq!(target(&format!("left-pad@file:{art}")), Some(true));
        assert_eq!(target(&format!("file:{art}")), Some(true), "legacy rekey");
        assert_eq!(target("left-pad@1.3.0"), Some(false));
        assert_eq!(
            target("/left-pad/1.3.0"),
            Some(false),
            "legacy registry key"
        );
        assert_eq!(target("left-pad@1.3.0(react@18.2.0)"), None, "peer context");
        let sibling = format!("left-pad@file:../{art}");
        assert_eq!(target(&sibling), None);
        let lock = split_lines(&format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  {sibling}:\n    resolution: \
             {{integrity: sha512-x, tarball: file:../{art}}}\n    version: 1.3.0\n"
        ));
        assert!(!lock_has_target_package(&lock, "left-pad", "1.3.0"));
    }

    /// A dep entry carrying a field that is neither `specifier` nor
    /// `version` (hand-edited or future-pnpm) is skipped, not misparsed:
    /// both known fields are still found and the entry ends at the first
    /// non-field line.
    #[test]
    fn dep_entries_ignore_unknown_fields() {
        let lines = split_lines(
            "      dep:\n        specifier: ^1.0.0\n        engines: whatever\n        version: 1.0.0\n      other:\n      inline: 1.0.0",
        );
        let got: Vec<_> = dep_entries(&lines, 0, lines.len(), 6)
            .map(|e| (e.dep, e.spec, e.ver))
            .collect();
        assert_eq!(
            got,
            vec![
                ("dep", Some((1, "^1.0.0")), Some((3, "1.0.0"))),
                ("other", None, None),
            ],
            "fields end at the first non-field line; an inline value is no entry"
        );
    }

    /// The importer/snapshot edits are no-ops on a lock without their
    /// sections (a deps-free lock has no importer dep entries, and a lock
    /// without `snapshots:` has nothing to rekey or re-reference).
    #[test]
    fn lock_edits_are_noops_without_their_sections() {
        let rel_tgz = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let spec = format!("file:{rel_tgz}");
        let ctx = EditCtx {
            name: "left-pad",
            version: "1.3.0",
            rel_tgz: &rel_tgz,
            spec: &spec,
            integrity: SPIKE_INTEGRITY,
            override_key: "left-pad@1.3.0",
        };
        let mut lines =
            split_lines("lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n");
        let before = lines.clone();
        let mut wiring = Vec::new();
        assert_eq!(edit_importers(&mut lines, &ctx, &mut wiring), Ok(false));
        assert_eq!(
            edit_snapshot_rekey(&mut lines, &ctx, &mut wiring),
            Ok(false)
        );
        assert_eq!(edit_snapshot_refs(&mut lines, &ctx, &mut wiring), Ok(false));
        assert_eq!(lines, before, "no-ops leave every byte alone");
        assert!(wiring.is_empty(), "{wiring:?}");

        // A snapshots section with only foreign entries: scanned, untouched.
        let mut lines = split_lines("lockfileVersion: '9.0'\n\nsnapshots:\n\n  other@1.0.0: {}\n");
        let before = lines.clone();
        assert_eq!(
            edit_snapshot_rekey(&mut lines, &ctx, &mut wiring),
            Ok(false)
        );
        assert_eq!(lines, before);
        assert!(wiring.is_empty(), "{wiring:?}");

        // The packages rewrite is fail-LOUD instead: pre-flight proved the
        // entry exists, so scanning past every block means it vanished.
        let mut lines = split_lines(
            "lockfileVersion: '9.0'\n\npackages:\n\n  other@1.0.0:\n    resolution: {integrity: sha512-x}\n",
        );
        let err = edit_packages(&mut lines, &ctx, &mut wiring)
            .expect_err("a missing target entry must fail loudly");
        assert!(err.contains("vanished mid-rewrite"), "{err}");
        assert!(wiring.is_empty(), "{wiring:?}");
    }

    /// An importer dep entry that lost its `specifier:`/`version:` field
    /// lines is "no longer exists" for the revert — warned, left alone.
    #[test]
    fn importer_dep_revert_with_fieldless_entry_warns_nothing_to_restore() {
        let mut lines = split_lines("importers:\n\n  .:\n    dependencies:\n      left-pad:\n");
        let rec = WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_IMPORTER_DEP.to_string(),
            action: WiringAction::Rewritten,
            key: Some(".|left-pad".to_string()),
            original: Some(serde_json::json!({"specifier": "1.3.0", "version": "1.3.0"})),
            new: Some(serde_json::json!({"specifier": "file:x", "version": "file:x"})),
        };
        let mut dirty = false;
        let mut warnings = Vec::new();
        revert_importer_dep(
            &mut lines,
            &rec,
            ".|left-pad",
            UUID,
            None,
            &mut dirty,
            &mut warnings,
        );
        assert!(!dirty);
        assert_warning(&warnings, "vendor_lock_entry_removed", "no longer exists");
    }

    /// A record whose `original` lost its `specifier`/`version` fields
    /// (tampered or truncated state.json) is fail-closed: warned as
    /// malformed, the live (still-ours) entry left alone.
    #[test]
    fn importer_dep_revert_with_malformed_original_warns_left_alone() {
        let spec = format!("file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let text = format!(
            "importers:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: {spec}\n        version: {spec}\n"
        );
        let mut lines = split_lines(&text);
        let before = lines.clone();
        let rec = WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_IMPORTER_DEP.to_string(),
            action: WiringAction::Rewritten,
            key: Some(".|left-pad".to_string()),
            original: Some(serde_json::json!({"bogus": true})),
            new: Some(serde_json::json!({"specifier": spec, "version": spec})),
        };
        let mut dirty = false;
        let mut warnings = Vec::new();
        revert_importer_dep(
            &mut lines,
            &rec,
            ".|left-pad",
            UUID,
            None,
            &mut dirty,
            &mut warnings,
        );
        assert!(!dirty);
        assert_eq!(lines, before, "left alone");
        assert_warning(
            &warnings,
            "vendor_lock_entry_drifted",
            "original is malformed",
        );
    }

    /// A rekeyed block that vanished, where the recorded original ALSO
    /// matches no live block, is warned as removed ("no longer exists") —
    /// the converged silent return applies only when the original block is
    /// live verbatim.
    #[test]
    fn packages_block_revert_with_no_live_or_original_match_warns_vanished() {
        let mut lines =
            split_lines("packages:\n\n  other@1.0.0:\n    resolution: {integrity: sha512-o}\n");
        let rec = WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_PACKAGE.to_string(),
            action: WiringAction::Rewritten,
            key: Some("left-pad@1.3.0".to_string()),
            original: Some(lines_value(&[
                "  left-pad@1.3.0:".to_string(),
                "    resolution: {integrity: sha512-old}".to_string(),
            ])),
            new: Some(lines_value(&[
                format!("  left-pad@file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:"),
                "    resolution: {integrity: sha512-new}".to_string(),
            ])),
        };
        let mut dirty = false;
        let mut warnings = Vec::new();
        revert_block(
            &mut lines,
            &rec,
            "left-pad@1.3.0",
            "packages",
            UUID,
            parse_vendor_path,
            &mut dirty,
            &mut warnings,
        );
        assert!(!dirty);
        assert_warning(&warnings, "vendor_lock_entry_removed", "no longer exists");

        // Same vanish with NO recorded original (a stripped/reconstructed
        // record): the converged probe is skipped — still the same removed
        // warning, never a silent pass.
        let rec = WiringRecord {
            original: None,
            ..rec
        };
        let mut dirty = false;
        let mut warnings = Vec::new();
        revert_block(
            &mut lines,
            &rec,
            "left-pad@1.3.0",
            "packages",
            UUID,
            parse_vendor_path,
            &mut dirty,
            &mut warnings,
        );
        assert!(!dirty);
        assert_warning(&warnings, "vendor_lock_entry_removed", "no longer exists");
    }

    /// The unwind helper restores exactly what was written: with no
    /// package.json write to unwind, only the edited workspace file is
    /// byte-restored — and without recorded original bytes it deliberately
    /// leaves the file alone rather than delete or guess.
    #[tokio::test]
    async fn unwind_restores_edited_ws_and_skips_surfaces_it_never_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(root.join(PACKAGE_JSON), b"pkg untouched")
            .await
            .unwrap();
        tokio::fs::write(root.join(PNPM_WORKSPACE), b"clobbered")
            .await
            .unwrap();

        unwind_override_surfaces(
            root,
            None,
            b"never written",
            true,
            Some(b"original ws\n"),
            false,
        )
        .await;
        assert_eq!(
            tokio::fs::read_to_string(root.join(PACKAGE_JSON))
                .await
                .unwrap(),
            "pkg untouched",
            "no pkg write happened, so none is unwound"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            "original ws\n",
            "edited ws byte-restored"
        );

        // Edited-but-no-original (defensive combination): left alone.
        tokio::fs::write(root.join(PNPM_WORKSPACE), b"clobbered again")
            .await
            .unwrap();
        unwind_override_surfaces(root, None, b"never written", true, None, false).await;
        assert_eq!(
            tokio::fs::read_to_string(root.join(PNPM_WORKSPACE))
                .await
                .unwrap(),
            "clobbered again",
            "no original bytes recorded: the unwind must not delete or guess"
        );
    }

    /// `--preserve-state` with a repair-reconstructed (empty-wiring) entry:
    /// the deletion-protecting refusal — and the lock probe that feeds it —
    /// must be SKIPPED (the fn doc, bun and the legacy backend all promise
    /// it — a preserve-state revert deletes nothing), so the revert
    /// completes as a successful no-op with lock and artifact intact.
    /// Dry-run preview included.
    #[tokio::test]
    async fn empty_wiring_preserve_state_revert_skips_the_deletion_refusal() {
        let (fx, entry) = reconstructed_fixture().await;
        let tgz_path = fx.root().join(fx.rel_tgz());
        let lock_before = fx.read(PNPM_LOCK).await;

        for dry_run in [true, false] {
            let outcome = revert_pnpm_opts(
                &entry,
                fx.root(),
                RevertOpts {
                    dry_run,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(
                outcome.success,
                "dry_run={dry_run}: preserve-state deletes nothing, so the \
                 deletion guard must not fire: {:?}",
                outcome.error
            );
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert!(!outcome.kept_artifact, "preserve-state is not a drift-keep");
            assert!(tgz_path.exists(), "artifact kept");
            assert_eq!(fx.read(PNPM_LOCK).await, lock_before, "lock untouched");
        }
    }

    // ── download-plan pre-flight parity ───────────────────────────────────

    /// `(the plan's verdict, the loop's own outcome)` for the fixture's
    /// package — the pre-flight first, since a successful vendor rewrites
    /// the project it would then read.
    async fn preflight_then_vendor(
        fx: &Fixture,
    ) -> (Result<(), &'static str>, Result<(), &'static str>) {
        let planned = preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)])
            .await
            .remove(0);
        let looped = match fx.vendor(false).await {
            VendorOutcome::Refused { code, .. } => Err(code),
            VendorOutcome::Done { .. } => Ok(()),
        };
        (planned, looped)
    }

    /// The vendor loop's download plan gates each package with this
    /// backend's own pre-flight (`preflight_packages`): every refusal the
    /// loop raises before its first service call, evaluated on the same
    /// project read. The two must agree package for package — the same
    /// code wherever the loop refuses, admitted wherever it vendors —
    /// or a refused package would be granted on the loop's behalf.
    #[tokio::test]
    async fn preflight_agrees_with_the_loop_on_every_pre_service_refusal() {
        let (planned, looped) =
            preflight_then_vendor(&fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await).await;
        assert_eq!(
            (planned, looped),
            (Ok(()), Ok(())),
            "the plain fixture vendors"
        );

        let conflicting_pkg = r#"{
  "name": "vendor-spike",
  "dependencies": { "left-pad": "1.3.0" },
  "pnpm": { "overrides": { "left-pad": "^1.0.0" } }
}
"#;
        let catalog_pkg = r#"{
  "name": "vendor-spike",
  "dependencies": { "left-pad": "catalog:" }
}
"#;
        let catalog_lock = "lockfileVersion: '9.0'

catalogs:
  default:
    left-pad:
      specifier: ^1.3.0
      version: 1.3.0

importers:

  .:
    dependencies:
      left-pad:
        specifier: 'catalog:'
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}

snapshots:

  left-pad@1.3.0: {}
";
        let peer_suffixed =
            P1_BEFORE_LOCK.replace("  left-pad@1.3.0: {}", "  left-pad@1.3.0(react@18.2.0): {}");
        let absent = P1_BEFORE_LOCK.replace("left-pad@1.3.0", "left-pad@1.3.1");
        let mixed = P1_BEFORE_LOCK.replacen('\n', "\r\n", 1);
        let legacy = P1_BEFORE_LOCK.replace("lockfileVersion: '9.0'", "lockfileVersion: '6.0'");
        let cases: [(&str, &str, &str, &str); 6] = [
            (
                "peer-suffixed snapshot key",
                P1_BEFORE_PKG,
                &peer_suffixed,
                "vendor_lock_entry_unsupported",
            ),
            (
                "catalog entry",
                catalog_pkg,
                catalog_lock,
                "vendor_lock_entry_unsupported",
            ),
            (
                "user override",
                conflicting_pkg,
                P1_BEFORE_LOCK,
                "vendor_override_conflict",
            ),
            (
                "absent entry",
                P1_BEFORE_PKG,
                &absent,
                "vendor_lock_entry_not_found",
            ),
            (
                "mixed line-ending lock",
                P1_BEFORE_PKG,
                &mixed,
                "vendor_lockfile_crlf_unsupported",
            ),
            (
                "legacy lock version",
                P1_BEFORE_PKG,
                &legacy,
                "vendor_lockfile_version_unsupported",
            ),
        ];
        for (label, pkg, lock, code) in cases {
            let (planned, looped) = preflight_then_vendor(&fixture_with(pkg, lock).await).await;
            assert_eq!(looped, Err(code), "{label}: the loop's own refusal");
            assert_eq!(
                planned, looped,
                "{label}: the plan must refuse as the loop does"
            );
        }

        // A package the lock lists but the pair files hide altogether.
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(looped, Err("vendor_lockfile_missing"));
        assert_eq!(planned, looped);
    }

    #[tokio::test]
    async fn preflight_leaves_post_service_gates_to_the_loop() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        tokio::fs::write(
            fx.installed().join("package.json"),
            br#"{"name":"left-pad","version":"1.3.0","bundleDependencies":["dep"]}"#,
        )
        .await
        .unwrap();
        let (planned, looped) = preflight_then_vendor(&fx).await;
        assert_eq!(planned, Ok(()), "the plan cannot see a staged-copy gate");
        assert_eq!(looped, Ok(()));
    }

    // ─────────────── V-2: memoized split + section index oracles ───────────────

    /// A tiny deterministic generator (no `rand` dependency).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize
        }
        fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
            xs[self.next() % xs.len()]
        }
        fn chance(&mut self, pct: usize) -> bool {
            self.next() % 100 < pct
        }
    }

    const NAMES: [&str; 4] = ["left-pad", "@s/x", "a", "b"];
    const VERSIONS: [&str; 3] = ["1.3.0", "1.2.0", "2.0.0"];
    const OTHER_UUID: &str = "0a1b2c3d-4e5f-4a6b-8c9d-0e1f2a3b4c5d";

    fn vendor_spec(rng: &mut Lcg, name: &str, version: &str) -> String {
        let uuid = if rng.chance(50) { UUID } else { OTHER_UUID };
        let leaf_version = if rng.chance(70) {
            version
        } else {
            rng.pick(&VERSIONS)
        };
        format!(
            "file:.socket/vendor/npm/{uuid}/{}",
            tgz_rel_leaf(name, leaf_version)
        )
    }

    fn random_key(rng: &mut Lcg) -> String {
        let name = rng.pick(&NAMES);
        let version = rng.pick(&VERSIONS);
        let key = match rng.next() % 5 {
            0 | 1 => format!("{name}@{version}"),
            2 => format!("{name}@{version}(peer@1.0.0)(other@2.0.0)"),
            3 => format!("{name}@{}", vendor_spec(rng, name, version)),
            _ => format!("{name}@{version}(a@1.3.0)"),
        };
        if name.starts_with('@') || rng.chance(15) {
            format!("'{key}'")
        } else {
            key
        }
    }

    fn random_value(rng: &mut Lcg) -> String {
        let name = rng.pick(&NAMES);
        let version = rng.pick(&VERSIONS);
        let value = match rng.next() % 7 {
            0 | 1 => version.to_string(),
            2 => format!("{version}(peer@1.0.0)"),
            3 => format!("{name}@{version}"),
            4 => format!("{name}@{version}(x@1.0.0)"),
            5 => vendor_spec(rng, name, version),
            _ => format!("npm:{name}@{version}"),
        };
        // pnpm quotes a value starting with `@` (a scoped alias target).
        if value.starts_with('@') {
            format!("'{value}'")
        } else {
            value
        }
    }

    fn random_lock(seed: u64) -> String {
        let mut rng = Lcg(seed);
        let mut out = vec!["lockfileVersion: '9.0'".to_string(), String::new()];
        let mut sections = vec!["importers", "packages", "snapshots"];
        if rng.chance(40) {
            sections.insert(0, "overrides");
        }
        if rng.chance(30) {
            sections.insert(0, "catalogs");
        }
        if rng.chance(20) {
            sections.push(rng.pick(&["packages", "snapshots", "importers"]));
        }
        for section in sections {
            out.push(format!("{section}:"));
            out.push(String::new());
            for _ in 0..rng.next() % 7 {
                match section {
                    "overrides" => {
                        let name = rng.pick(&NAMES);
                        let version = rng.pick(&VERSIONS);
                        let value = random_value(&mut rng);
                        out.push(format!(
                            "  {}: {value}",
                            yaml_key(&format!("{name}@{version}"))
                        ));
                    }
                    "catalogs" => {
                        out.push(format!("  {}:", rng.pick(&["default", "named"])));
                        for _ in 0..rng.next() % 3 {
                            out.push(format!("    {}:", yaml_key(rng.pick(&NAMES))));
                            out.push(format!("      specifier: ^{}", rng.pick(&VERSIONS)));
                            out.push(format!("      version: {}", random_value(&mut rng)));
                        }
                    }
                    "importers" => {
                        out.push(format!("  {}:", rng.pick(&[".", "packages/app", "libs/x"])));
                        out.push("    dependencies:".to_string());
                        for _ in 0..rng.next() % 4 {
                            let name = rng.pick(&NAMES);
                            if rng.chance(15) {
                                out.push(format!("      {}: 1.0.0", yaml_key(name)));
                                continue;
                            }
                            out.push(format!("      {}:", yaml_key(name)));
                            if rng.chance(85) {
                                let spec =
                                    rng.pick(&["1.3.0", "'catalog:'", "catalog:named", "^1.0.0"]);
                                out.push(format!("        specifier: {spec}"));
                            }
                            if rng.chance(85) {
                                out.push(format!("        version: {}", random_value(&mut rng)));
                            }
                        }
                        out.push(String::new());
                    }
                    _ => {
                        let key = random_key(&mut rng);
                        if rng.chance(20) {
                            out.push(format!("  {key}: {{}}"));
                        } else {
                            out.push(format!("  {key}:"));
                            if section == "packages" {
                                out.push(format!(
                                    "    resolution: {{integrity: {}}}",
                                    rng.pick(&["sha512-x", "sha512-y"])
                                ));
                                if rng.chance(30) {
                                    out.push("    deprecated: gone".to_string());
                                }
                                if rng.chance(30) {
                                    out.push(format!("    version: {}", rng.pick(&VERSIONS)));
                                }
                            }
                            if rng.chance(70) {
                                out.push("    dependencies:".to_string());
                                for _ in 0..rng.next() % 4 {
                                    let dep = rng.pick(&NAMES);
                                    out.push(format!(
                                        "      {}: {}",
                                        yaml_key(dep),
                                        random_value(&mut rng)
                                    ));
                                }
                            }
                        }
                        if rng.chance(80) {
                            out.push(String::new());
                        }
                    }
                }
            }
            if rng.chance(10) {
                out.push("  # stray".to_string());
            }
        }
        out.join("\n")
    }

    /// One lock edit over `L` lines, as `vendor_pnpm`'s edit array holds it.
    type Edit<L> = fn(&mut L, &EditCtx<'_>, &mut Vec<WiringRecord>) -> Result<bool, String>;

    /// The memoized split of `lines`, already probed often enough that its
    /// index answers (so the indexed paths are the ones exercised).
    fn shared(lines: &[String]) -> LockLines {
        let doc = LockDoc::new(lines.to_vec());
        for _ in 0..INDEX_AFTER_PROBES {
            doc.note_probe();
        }
        assert!(doc.index().is_some());
        LockLines::Shared(Arc::new(doc))
    }

    #[test]
    fn indexed_vendor_matches_preserve_quotes_and_later_conflicts() {
        let mut lines = split_lines("packages:\n  'left-pad@1.3.0': {}\n  other@1.0.0: {}\n");
        let bounds = section_bounds(&lines, "packages").unwrap();
        let (block, rekeyed) =
            target_block(&shared(&lines), "packages", bounds, "left-pad", "1.3.0")
                .unwrap()
                .unwrap();
        assert!(!rekeyed);
        assert_eq!(block.key, "left-pad@1.3.0");
        assert_eq!(block.repr, "'left-pad@1.3.0'");
        assert_eq!(block.rest, "{}");

        lines.push(format!(
            "  left-pad@file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz: {{}}"
        ));
        let bounds = section_bounds(&lines, "packages").unwrap();
        let indexed = shared(&lines);
        assert!(lock_has_target_package(&lines, "left-pad", "1.3.0"));
        assert!(lock_has_target_package(&indexed, "left-pad", "1.3.0"));
        let plain = target_block(&lines, "packages", bounds, "left-pad", "1.3.0");
        let cached = target_block(&indexed, "packages", bounds, "left-pad", "1.3.0");
        assert!(plain.is_err());
        assert_eq!(cached.err(), plain.err());
    }

    #[test]
    fn literal_quotes_in_the_yaml_key_do_not_select_a_release() {
        let lines = split_lines("packages:\n  \"'left-pad@1.3.0'\": {}\n");
        let bounds = section_bounds(&lines, "packages").unwrap();
        let indexed = shared(&lines);
        assert!(!lock_has_target_package(&lines, "left-pad", "1.3.0"));
        assert!(!lock_has_target_package(&indexed, "left-pad", "1.3.0"));
        assert!(
            target_block(&lines, "packages", bounds, "left-pad", "1.3.0")
                .unwrap()
                .is_none()
        );
        assert!(
            target_block(&indexed, "packages", bounds, "left-pad", "1.3.0")
                .unwrap()
                .is_none()
        );
    }

    /// V-2: every indexed answer equals the scan it replaces — section
    /// bounds, the pre-flight's target and refusal probes (the refusal
    /// TEXT, so the first refusing position too), the in-use probe, and
    /// the full edit sequence run over the shared split versus a plain
    /// `Vec` (results, final lines, wiring records) — over generated locks
    /// dense in the shapes those probes discriminate (peer-suffixed and
    /// aliased keys and values, sibling-version and stale-uuid vendored
    /// keys, catalogs, quoted keys, duplicated sections, split entries).
    #[test]
    fn indexed_lock_probes_match_the_scans() {
        let mut refusals = 0usize;
        let mut rewrites = 0usize;
        let mut indexed_rewrites = 0usize;
        for seed in 0..600u64 {
            let text = random_lock(seed);
            let text = if seed % 4 == 0 {
                text.replacen("packages:\n", "packages:\n# comment between entries\n", 1)
                    .replacen("snapshots:\n", "snapshots:\n# snapshot comment\n", 1)
                    .replacen("importers:\n", "importers:\n# importer comment\n", 1)
            } else {
                text
            };
            let lines = split_lines(&text);
            let index = LockIndex::build(&lines);
            for name in [
                "packages",
                "snapshots",
                "importers",
                "overrides",
                "catalogs",
                "settings",
                "nope",
            ] {
                assert_eq!(
                    index.bounds(name),
                    section_bounds(&lines, name),
                    "seed {seed} {name}"
                );
            }
            // The in-use walk reads a CRLF lock like its LF twin.
            assert_eq!(
                vendored_npm_uuids(&text),
                vendored_npm_uuids(&text.replace('\n', "\r\n")),
                "seed {seed} in-use"
            );
            for name in NAMES {
                for version in VERSIONS {
                    let scan = check_rewritable_refs_with(&lines, name, version, None, None);
                    refusals += usize::from(scan.is_err());
                    assert_eq!(
                        check_rewritable_refs_with(&lines, name, version, Some(&index), None),
                        scan,
                        "seed {seed} refs {name}@{version}\n{text}"
                    );
                    assert_eq!(
                        lock_has_target_package(&shared(&lines), name, version),
                        lock_has_target_package(&lines, name, version),
                        "seed {seed} target {name}@{version}\n{text}"
                    );

                    let rel_tgz =
                        format!(".socket/vendor/npm/{UUID}/{}", tgz_rel_leaf(name, version));
                    let spec = format!("file:{rel_tgz}");
                    let override_key = format!("{name}@{version}");
                    let ctx = EditCtx {
                        name,
                        version,
                        rel_tgz: &rel_tgz,
                        spec: &spec,
                        integrity: SPIKE_INTEGRITY,
                        override_key: &override_key,
                    };
                    let mut plain = lines.clone();
                    let mut cow = shared(&lines);
                    let (mut w_plain, mut w_cow) = (Vec::new(), Vec::new());
                    let steps: [(Edit<Vec<String>>, Edit<LockLines>); 5] = [
                        (edit_overrides::<Vec<String>>, edit_overrides::<LockLines>),
                        (edit_importers::<Vec<String>>, edit_importers::<LockLines>),
                        (edit_packages::<Vec<String>>, edit_packages::<LockLines>),
                        (
                            edit_snapshot_rekey::<Vec<String>>,
                            edit_snapshot_rekey::<LockLines>,
                        ),
                        (
                            edit_snapshot_refs::<Vec<String>>,
                            edit_snapshot_refs::<LockLines>,
                        ),
                    ];
                    for (step, (a, b)) in steps.iter().enumerate() {
                        let ra = a(&mut plain, &ctx, &mut w_plain);
                        let rb = b(&mut cow, &ctx, &mut w_cow);
                        assert_eq!(ra, rb, "seed {seed} step {step} {name}@{version}\n{text}");
                        assert_eq!(
                            &plain,
                            cow.read(),
                            "seed {seed} step {step} {name}@{version}"
                        );
                        rewrites += usize::from(ra == Ok(true));
                        if ra.is_err() {
                            break;
                        }
                    }
                    assert_eq!(w_plain, w_cow, "seed {seed} wiring {name}@{version}");
                    // Each edit alone over the unedited split too: in the
                    // sequence the first write leaves the index behind, so
                    // this is what exercises every edit's indexed path.
                    for (step, (a, b)) in steps.iter().enumerate() {
                        let (mut plain, mut cow) = (lines.clone(), shared(&lines));
                        let (mut w_plain, mut w_cow) = (Vec::new(), Vec::new());
                        let ra = a(&mut plain, &ctx, &mut w_plain);
                        assert_eq!(
                            ra,
                            b(&mut cow, &ctx, &mut w_cow),
                            "seed {seed} alone {step}"
                        );
                        assert_eq!(&plain, cow.read(), "seed {seed} alone {step}");
                        assert_eq!(w_plain, w_cow, "seed {seed} alone {step}");
                        indexed_rewrites += usize::from(ra == Ok(true));
                    }
                }
            }
        }
        // The generator must actually reach the refusing and rewriting
        // paths, or the equivalence above proves little.
        assert!(refusals > 1000, "refusals {refusals}");
        assert!(rewrites > 1000, "rewrites {rewrites}");
        assert!(
            indexed_rewrites > 1000,
            "indexed rewrites {indexed_rewrites}"
        );
    }

    /// V-2: a lock probed by ONE package is answered by the scans and never
    /// indexed — the fresh-run shape, where every package re-seeds the memo
    /// with the lock it wrote and the next package probes it exactly once —
    /// and the second package probing the same lines (an idempotent re-run)
    /// builds the index once for every later probe.
    #[test]
    fn lock_index_is_built_only_when_the_same_lines_are_probed_again() {
        let project = || PnpmProject {
            ledger: Arc::new(VendorState::new()),
            pkg_bytes: b"{}".to_vec(),
            pkg: serde_json::json!({}),
            lock: ProjectLock::V9(LockLines::Shared(Arc::new(LockDoc::new(split_lines(
                P1_BEFORE_LOCK,
            ))))),
            lock_prefix: String::new(),
            lock_eol: LineEndings::Lf,
            ws_text: None,
            ws_eol: LineEndings::None,
        };
        let doc_of = |p: &PnpmProject| match &p.lock {
            ProjectLock::V9(LockLines::Shared(doc)) => Arc::clone(doc),
            _ => unreachable!(),
        };

        let coords = NpmCoords {
            name: "left-pad".into(),
            version: "1.3.0".into(),
            uuid_dir_rel: ".socket/vendor/npm/u".into(),
            base_purl: "pkg:npm/left-pad@1.3.0".into(),
        };
        // One package: the pre-flight passes on the scans alone.
        let fresh = project();
        let doc = doc_of(&fresh);
        let key = preflight_package(&fresh, &coords, "left-pad@1.3.0", None)
            .map_err(|_| ())
            .unwrap();
        assert_eq!(key.effective_key, "left-pad@1.3.0");
        assert!(matches!(&fresh.lock, ProjectLock::V9(lines) if lines.index().is_none()));
        assert!(
            doc.index.get().is_none(),
            "one probe must not build the index"
        );
        // Its edits (which take the private copy) leave it unbuilt too.
        let ctx = EditCtx {
            name: "left-pad",
            version: "1.3.0",
            rel_tgz: ".socket/vendor/npm/u/left-pad-1.3.0.tgz",
            spec: "file:.socket/vendor/npm/u/left-pad-1.3.0.tgz",
            integrity: "sha512-x",
            override_key: "left-pad@1.3.0",
        };
        let ProjectLock::V9(mut lines) = fresh.lock else {
            unreachable!()
        };
        let mut wiring = Vec::new();
        assert_eq!(edit_overrides(&mut lines, &ctx, &mut wiring), Ok(true));
        assert!(doc.index.get().is_none());

        // A second package probing the same lines builds it, once.
        let rerun = project();
        let doc = doc_of(&rerun);
        for _ in 0..3 {
            preflight_package(&rerun, &coords, "left-pad@1.3.0", None)
                .map_err(|_| ())
                .unwrap();
        }
        assert!(doc.index.get().is_some());
        assert_eq!(doc.probes.load(Ordering::Relaxed), 3);
    }

    /// V-2: the memoized split is keyed on the bytes read, so a lock edited
    /// between two packages is re-split — the second read sees the edit.
    #[tokio::test]
    async fn lock_memo_misses_when_the_lock_changes_between_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join(PACKAGE_JSON), "{\"name\":\"fx\"}\n").unwrap();
        std::fs::write(root.join(PNPM_LOCK), P1_BEFORE_LOCK).unwrap();
        let first = read_project(root, PnpmDialect::Modern)
            .await
            .map_err(|_| ())
            .unwrap();
        // (The memo is process-wide and tests run concurrently, so which
        // document the slot holds is not asserted — only what a read sees.)
        assert!(matches!(first.lock, ProjectLock::V9(LockLines::Shared(_))));
        assert_eq!(first.lock.render(), P1_BEFORE_LOCK);
        let edited = P1_BEFORE_LOCK.replace("left-pad", "right-pad");
        std::fs::write(root.join(PNPM_LOCK), &edited).unwrap();
        let second = read_project(root, PnpmDialect::Modern)
            .await
            .map_err(|_| ())
            .unwrap();
        assert_eq!(second.lock.render(), edited);
        assert_ne!(first.lock.render(), second.lock.render());
        let ProjectLock::V9(lines) = &second.lock else {
            unreachable!()
        };
        assert!(!lock_has_target_package(lines, "left-pad", "1.3.0"));
        assert!(lock_has_target_package(lines, "right-pad", "1.3.0"));
    }

    /// pnpm-workspace.yaml spellings and document shapes the overrides surgery
    /// must read the way pnpm's YAML parser does (#400, #402).
    mod workspace_yaml_shape_tests {
        use super::*;

        const SPEC: &str = "file:.socket/vendor/npm/u1/left-pad-1.3.0.tgz";

        fn apply(text: &str) -> Result<String, String> {
            check_workspace_override(
                Some(text),
                "left-pad",
                "1.3.0",
                "left-pad@1.3.0",
                &BTreeSet::new(),
            )?;
            let mut wiring = Vec::new();
            let edit = apply_workspace_override(
                Some(text),
                &PnpmOverrides::single("left-pad@1.3.0"),
                SPEC,
                &mut wiring,
            )?;
            Ok(edit.new_text.expect("an edit"))
        }

        /// #402: a quoted or space-before-colon `overrides` key is the section
        /// pnpm reads; the entry goes inside it, never into a duplicate key.
        #[test]
        fn quoted_or_spaced_overrides_key_is_edited_in_place() {
            for header in [
                "\"overrides\":",
                "'overrides':",
                "overrides :",
                "overrides: # pins",
            ] {
                let text = format!("packages:\n  - '.'\n{header}\n  is-number: 7.0.0\n");
                assert_eq!(
                    apply(&text).unwrap(),
                    format!(
                        "packages:\n  - '.'\n{header}\n  is-number: 7.0.0\n  left-pad@1.3.0: {SPEC}\n"
                    ),
                    "{header}"
                );
            }
        }

        /// A column-0 comment inside the section does not hide later
        /// entries from the check, the edit or the revert.
        #[test]
        fn column_zero_comment_inside_the_section_keeps_later_entries() {
            let text = "packages:\n  - '.'\noverrides:\n  is-number: 7.0.0\n# pinned\n  left-pad@1.3.0: 1.3.1\n";
            let err = check_workspace_override(
                Some(text),
                "left-pad",
                "1.3.0",
                "left-pad@1.3.0",
                &BTreeSet::new(),
            )
            .unwrap_err();
            assert!(err.contains("already carries an override"), "{err}");

            let text = format!(
                "overrides:\n  is-number: 7.0.0\n# ours below\n  left-pad@1.3.0: {SPEC}\nnext: x\n"
            );
            // Our entry below the comment is found: already in sync, no edit.
            let mut wiring = Vec::new();
            let edit = apply_workspace_override(
                Some(&text),
                &PnpmOverrides::single("left-pad@1.3.0"),
                SPEC,
                &mut wiring,
            )
            .unwrap();
            assert!(edit.new_text.is_none(), "{:?}", edit.new_text);
            let rec = ws_record("left-pad@1.3.0", SPEC, WiringAction::Added, None);
            let mut lines = split_lines(&text);
            let (mut dirty, mut warnings) = (false, Vec::new());
            revert_ws_record(&mut lines, &rec, "u1", &mut dirty, &mut warnings);
            assert!(dirty && warnings.is_empty(), "{warnings:?}");
            assert_eq!(
                lines.join("\n"),
                "overrides:\n  is-number: 7.0.0\n# ours below\nnext: x\n"
            );
        }

        /// A leading comment does not decide the entries' indent: a
        /// 4-space section is still read, edited and reverted as such.
        #[test]
        fn leading_comment_does_not_set_the_entry_indent() {
            for comment in ["# pins", "  # pins"] {
                let text = format!("overrides:\n{comment}\n    left-pad@1.3.0: 1.3.1\nnext: x\n");
                let err = check_workspace_override(
                    Some(&text),
                    "left-pad",
                    "1.3.0",
                    "left-pad@1.3.0",
                    &BTreeSet::new(),
                )
                .unwrap_err();
                assert!(
                    err.contains("already carries an override"),
                    "{comment:?}: {err}"
                );
                let text = format!("overrides:\n{comment}\n    is-number: 7.0.0\nnext: x\n");
                assert_eq!(
                    apply(&text).unwrap(),
                    format!(
                        "overrides:\n{comment}\n    is-number: 7.0.0\n    left-pad@1.3.0: {SPEC}\nnext: x\n"
                    ),
                    "{comment:?}"
                );
            }
        }

        /// #402: the pre-flight conflict check examines a quoted section too.
        #[test]
        fn quoted_overrides_section_conflict_is_refused() {
            let text = "packages:\n  - '.'\n\"overrides\":\n  left-pad@1.3.0: 1.3.1\n";
            let err = check_workspace_override(
                Some(text),
                "left-pad",
                "1.3.0",
                "left-pad@1.3.0",
                &BTreeSet::new(),
            )
            .unwrap_err();
            assert!(err.contains("already carries an override"), "{err}");
        }

        /// #402: a quoted inline mapping is refused like an unquoted one.
        #[test]
        fn quoted_inline_overrides_mapping_is_refused() {
            for line in [
                "\"overrides\": {is-number: 7.0.0}",
                "overrides : {is-number: 7.0.0}",
            ] {
                let text = format!("packages:\n  - '.'\n{line}\n");
                let err = check_workspace_override(
                    Some(&text),
                    "left-pad",
                    "1.3.0",
                    "left-pad@1.3.0",
                    &BTreeSet::new(),
                )
                .unwrap_err();
                assert!(err.contains("inline `overrides:`"), "{line}: {err}");
            }
        }

        /// #402: revert finds our key inside a quoted section.
        #[test]
        fn revert_removes_our_key_from_a_quoted_section() {
            let rec = ws_record("left-pad@1.3.0", SPEC, WiringAction::Added, None);
            let mut lines = split_lines(&format!(
                "packages:\n  - '.'\n\"overrides\":\n  is-number: 7.0.0\n  left-pad@1.3.0: {SPEC}\n"
            ));
            let (mut dirty, mut warnings) = (false, Vec::new());
            revert_ws_record(&mut lines, &rec, "u1", &mut dirty, &mut warnings);
            assert!(dirty && warnings.is_empty(), "{warnings:?}");
            assert_eq!(
                lines.join("\n"),
                "packages:\n  - '.'\n\"overrides\":\n  is-number: 7.0.0\n"
            );
        }

        /// #400: a `...` document-end marker keeps the new section inside the
        /// document (inserted before the marker).
        #[test]
        fn document_end_marker_keeps_the_section_in_the_document() {
            assert_eq!(
                apply("packages:\n  - '.'\n...\n").unwrap(),
                format!("packages:\n  - '.'\noverrides:\n  left-pad@1.3.0: {SPEC}\n...\n")
            );
            // A leading `---` document start is an ordinary single document.
            assert_eq!(
                apply("---\npackages:\n  - '.'\n").unwrap(),
                format!("---\npackages:\n  - '.'\noverrides:\n  left-pad@1.3.0: {SPEC}\n")
            );
        }

        /// #400: shapes a line splice cannot extend are refused before any write.
        #[test]
        fn unspliceable_document_shapes_are_refused() {
            for text in [
                "{packages: [.]}\n",
                "{\n  packages: [.]\n}\n",
                "--- {packages: [.]}\n",
                "packages:\n  - '.'\n...\n---\ncatalog: {}\n",
                "packages:\n  - '.'\n---\ncatalog: {}\n",
                "  packages:\n    - '.'\n",
            ] {
                let err = check_workspace_override(
                    Some(text),
                    "left-pad",
                    "1.3.0",
                    "left-pad@1.3.0",
                    &BTreeSet::new(),
                )
                .unwrap_err();
                assert!(err.contains(PNPM_WORKSPACE), "{text:?}: {err}");
            }
        }
    }

    // ── two packages sharing created scaffolding (#636) ──────────────────

    const TWO_PKG: &str = r#"{
  "name": "fx",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "left-pad": "1.3.0",
    "is-number": "7.0.0"
  }
}
"#;

    const TWO_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      is-number:
        specifier: 7.0.0
        version: 7.0.0
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  is-number@7.0.0:
    resolution: {integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==}
    engines: {node: '>=0.12.0'}

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()

snapshots:

  is-number@7.0.0: {}

  left-pad@1.3.0: {}
";

    const IS_NUMBER_UUID: &str = "4d5e6f70-8a9b-4c0d-9e1f-2a3b4c5d6e7f";
    const IS_NUMBER: &str = "pkg:npm/is-number@7.0.0";
    const LEFT_PAD: &str = "pkg:npm/left-pad@1.3.0";

    /// Vendor is-number then left-pad (is-number creates every scaffold),
    /// persisting the ledger after each the way the vendor loop does.
    async fn vendor_two(pkg_json: &str, workspace: Option<&str>) -> Fixture {
        let fx = fixture_with(pkg_json, TWO_LOCK).await;
        if let Some(ws) = workspace {
            tokio::fs::write(fx.root().join(PNPM_WORKSPACE), ws)
                .await
                .unwrap();
        }
        let is_number = fx.root().join("node_modules/is-number");
        tokio::fs::create_dir_all(&is_number).await.unwrap();
        tokio::fs::write(
            is_number.join("package.json"),
            br#"{"name":"is-number","version":"7.0.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(is_number.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();
        let mut is_number_record = fx.record.clone();
        is_number_record.uuid = IS_NUMBER_UUID.to_string();

        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let mut state = crate::vendor::state::VendorState::new();
        for (purl, dir, record) in [
            (IS_NUMBER, is_number.clone(), &is_number_record),
            (LEFT_PAD, fx.installed(), &fx.record),
        ] {
            let outcome = crate::vendor::test_support::vendor_pnpm(
                purl,
                &dir,
                fx.root(),
                record,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                false,
                None,
            )
            .await;
            let (result, entry, _) = expect_done(outcome);
            assert!(result.success, "{purl}: {:?}", result.error);
            state.entries.insert(purl.to_string(), entry.unwrap());
            crate::vendor::state::save_state(fx.root(), &state)
                .await
                .unwrap();
        }
        fx
    }

    /// Revert `order` one entry at a time from a freshly loaded ledger,
    /// saving after each removal (`vendor --revert`, `rollback` and
    /// successive `remove` runs all persist per entry).
    async fn revert_in_order(fx: &Fixture, order: [&str; 2]) {
        for key in order {
            let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
            let entry = state.entries.get(key).cloned().unwrap();
            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{key}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{key}: {:?}", outcome.warnings);
            state.entries.remove(key);
            crate::vendor::state::save_state(fx.root(), &state)
                .await
                .unwrap();
        }
    }

    /// #636: the creator (is-number, first in purl order) reverted first
    /// must not leave `"pnpm": { "overrides": {} }` or the scaffolded
    /// pnpm-workspace.yaml behind once left-pad empties them.
    #[tokio::test]
    async fn revert_two_packages_creator_first_removes_created_scaffold() {
        let fx = vendor_two(TWO_PKG, None).await;
        assert!(fx.root().join(PNPM_WORKSPACE).exists());

        revert_in_order(&fx, [IS_NUMBER, LEFT_PAD]).await;
        assert_eq!(fx.read(PACKAGE_JSON).await, TWO_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, TWO_LOCK);
        assert!(
            !fx.root().join(PNPM_WORKSPACE).exists(),
            "scaffolded workspace file left behind"
        );
    }

    /// #636, `remove` in the other order: clean before the fix too.
    #[tokio::test]
    async fn revert_two_packages_creator_last_removes_created_scaffold() {
        let fx = vendor_two(TWO_PKG, None).await;

        revert_in_order(&fx, [LEFT_PAD, IS_NUMBER]).await;
        assert_eq!(fx.read(PACKAGE_JSON).await, TWO_PKG);
        assert!(!fx.root().join(PNPM_WORKSPACE).exists());
    }

    /// The `overrides:` section vendoring added to the user's own
    /// pnpm-workspace.yaml goes too, in creator-first order; the file and
    /// the user's keys stay.
    #[tokio::test]
    async fn revert_two_packages_removes_created_workspace_overrides() {
        let ws = "packages:\n  - '.'\n";
        let fx = vendor_two(TWO_PKG, Some(ws)).await;

        revert_in_order(&fx, [IS_NUMBER, LEFT_PAD]).await;
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
        assert_eq!(fx.read(PACKAGE_JSON).await, TWO_PKG);
    }

    /// A ledger written before the flags were shared (only the creator
    /// flagged) is repaired on load, so it unwinds cleanly too.
    #[tokio::test]
    async fn revert_two_packages_repairs_a_creator_only_ledger() {
        let fx = vendor_two(TWO_PKG, None).await;
        let path = fx.root().join(".socket/vendor/state.json");
        let mut ledger: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        ledger["entries"][LEFT_PAD]["pnpm"] = serde_json::json!({});
        tokio::fs::write(&path, serde_json::to_vec_pretty(&ledger).unwrap())
            .await
            .unwrap();

        revert_in_order(&fx, [IS_NUMBER, LEFT_PAD]).await;
        assert_eq!(fx.read(PACKAGE_JSON).await, TWO_PKG);
        assert!(!fx.root().join(PNPM_WORKSPACE).exists());
    }

    /// A user's own `pnpm` table keeps its keys; only the overrides table
    /// vendoring created goes.
    #[tokio::test]
    async fn revert_two_packages_keeps_a_user_pnpm_table() {
        let pkg = TWO_PKG.replace(
            "  }\n}\n",
            "  },\n  \"pnpm\": {\n    \"onlyBuiltDependencies\": []\n  }\n}\n",
        );
        let fx = vendor_two(&pkg, None).await;

        revert_in_order(&fx, [IS_NUMBER, LEFT_PAD]).await;
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg);
    }

    // ── a vendored parent and its vendored dependency (#830) ─────────────

    const PC_PKG: &str = r#"{
  "name": "fx",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "debug": "4.3.4"
  }
}
"#;

    const PC_LOCK: &str = "lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      debug:
        specifier: 4.3.4
        version: 4.3.4

packages:

  debug@4.3.4:
    resolution: {integrity: sha512-3NN8vD3qzN8YtsF8Mxz4wHinpTcRP71BdOdGhzQk7dVDwXhUjS7O9BXaHGhn7m7Y1hB+L4szF+XwoAhBc2upBw==}
    engines: {node: '>=6.0'}
    peerDependencies:
      supports-color: '*'
    peerDependenciesMeta:
      supports-color:
        optional: true

  ms@2.1.2:
    resolution: {integrity: sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==}

  unrelated@1.0.0:
    resolution: {integrity: sha512-unrelated==}

snapshots:

  debug@4.3.4:
    dependencies:
      ms: 2.1.2

  ms@2.1.2: {}

  unrelated@1.0.0:
    dependencies:
      ms: 2.1.2
";

    const PC_DEBUG: &str = "pkg:npm/debug@4.3.4";
    const PC_MS: &str = "pkg:npm/ms@2.1.2";
    const PC_DEBUG_UUID: &str = "55555555-5555-4555-8555-555555555555";
    const PC_MS_UUID: &str = "66666666-6666-4666-8666-666666666666";

    fn pc_parts(purl: &str) -> (&'static str, &'static str, &'static str) {
        match purl {
            PC_DEBUG => ("debug", "4.3.4", PC_DEBUG_UUID),
            PC_MS => ("ms", "2.1.2", PC_MS_UUID),
            other => panic!("unknown purl {other}"),
        }
    }

    /// Vendor `purl` into `fx` (its own installed dir + patch uuid),
    /// persisting the ledger the way the vendor loop does.
    async fn pc_vendor(fx: &Fixture, purl: &str) {
        let (name, version, uuid) = pc_parts(purl);
        let installed = fx.root().join("node_modules").join(name);
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();
        let mut record = fx.record.clone();
        record.uuid = uuid.to_string();
        let blobs = fx.root().join(".socket/blobs");
        let outcome = crate::vendor::test_support::vendor_pnpm(
            purl,
            &installed,
            fx.root(),
            &record,
            &PatchSources::blobs_only(&blobs),
            "2026-06-09T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let (result, entry, _) = expect_done(outcome);
        assert!(result.success, "{purl}: {:?}", result.error);
        let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
        state.entries.insert(purl.to_string(), entry.unwrap());
        crate::vendor::state::save_state(fx.root(), &state)
            .await
            .unwrap();
    }

    /// Every snapshot dependency ref names an existing snapshots key — the
    /// `ERR_PNPM_LOCKFILE_MISSING_DEPENDENCY` check a frozen install runs.
    fn assert_snapshot_refs_resolve(lock: &str) {
        let lines = split_lines(lock);
        let (start, end) = section_bounds(&lines, "snapshots").unwrap();
        let mut keys = std::collections::HashSet::new();
        let mut refs = Vec::new();
        let mut i = start + 1;
        while let Some(block) = next_block(&lines, i, end) {
            keys.insert(block.key.clone());
            for line in &lines[block.header + 1..block.end] {
                if let Some((dep, _, rest)) = parse_key_line(line, 6) {
                    refs.push(format!("{dep}@{rest}"));
                }
            }
            i = block.end;
        }
        for r in refs {
            assert!(keys.contains(&r), "dangling snapshot ref `{r}`:\n{lock}");
        }
    }

    /// Vendor both packages in `vendor_order`, then unwind them one at a
    /// time in `revert_order`: every step must leave a lock pnpm accepts,
    /// warn nothing, and keep nothing; a re-run of the first revert is a
    /// silent no-op; the end state is byte-identical to the pre-vendor one.
    async fn pc_round_trip(vendor_order: [&str; 2], revert_order: [&str; 2]) {
        let fx = fixture_with(PC_PKG, PC_LOCK).await;
        for purl in vendor_order {
            pc_vendor(&fx, purl).await;
        }
        for (step, purl) in revert_order.into_iter().enumerate() {
            let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
            let entry = state.entries.get(purl).cloned().unwrap();
            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            let label = format!("vendor {vendor_order:?}, revert {purl}");
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{label}: {:?}",
                outcome.warnings
            );
            assert!(!outcome.kept_artifact, "{label}: artifact kept");
            state.entries.remove(purl);
            crate::vendor::state::save_state(fx.root(), &state)
                .await
                .unwrap();
            let lock = fx.read(PNPM_LOCK).await;
            assert_snapshot_refs_resolve(&lock);
            if step == 0 {
                // The other package is still vendored, refs included.
                let (name, version, uuid) = pc_parts(revert_order[1]);
                let spec = format!("file:.socket/vendor/npm/{uuid}/{name}-{version}.tgz");
                assert!(
                    lock.contains(&format!("  {name}@{spec}:")),
                    "{label}:\n{lock}"
                );
                if name == "ms" {
                    assert!(
                        lock.contains(&format!("      ms: {spec}")),
                        "{label}:\n{lock}"
                    );
                }
                // A re-run of the same revert converges silently.
                let again = revert_pnpm(&entry, fx.root(), false).await;
                assert!(again.success, "{label} re-run: {:?}", again.error);
                assert!(
                    again.warnings.is_empty(),
                    "{label} re-run: {:?}",
                    again.warnings
                );
                assert_eq!(fx.read(PNPM_LOCK).await, lock, "{label}: re-run is a no-op");
            }
        }
        assert_eq!(fx.read(PNPM_LOCK).await, PC_LOCK, "lock byte-restored");
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            PC_PKG,
            "package.json byte-restored"
        );
        for uuid in [PC_DEBUG_UUID, PC_MS_UUID] {
            assert!(!fx
                .root()
                .join(format!(".socket/vendor/npm/{uuid}"))
                .exists());
        }
    }

    /// #830: unwinding the parent alone (`remove debug`) must keep the
    /// vendored child's live ref in the parent's restored snapshot; the
    /// child's ref record (keyed by the parent's now-gone `file:` key) must
    /// still find and restore it afterwards.
    #[tokio::test]
    async fn parent_first_revert_keeps_the_vendored_child_ref() {
        pc_round_trip([PC_DEBUG, PC_MS], [PC_DEBUG, PC_MS]).await;
    }

    /// #830, reverse twin: the child vendored first (its ref record keyed by
    /// the parent's registry key), then the parent; unwinding the child
    /// alone must still restore the ref inside the parent's `file:` block.
    #[tokio::test]
    async fn child_first_vendored_child_revert_restores_the_ref_in_the_rekeyed_parent() {
        pc_round_trip([PC_MS, PC_DEBUG], [PC_MS, PC_DEBUG]).await;
    }

    /// Guards: the two orders that already round-tripped stay clean.
    #[tokio::test]
    async fn parent_child_guard_orders_round_trip() {
        pc_round_trip([PC_DEBUG, PC_MS], [PC_MS, PC_DEBUG]).await;
        pc_round_trip([PC_MS, PC_DEBUG], [PC_DEBUG, PC_MS]).await;
    }

    #[test]
    fn merge_live_dep_refs_keeps_only_refs_another_entry_moved() {
        let block = |key: &str, ms: &str, peer: &str| -> Vec<String> {
            [
                format!("  {key}:"),
                "    peerDependencies:".to_string(),
                format!("      supports-color: '{peer}'"),
                "    dependencies:".to_string(),
                format!("      ms: {ms}"),
                "      '@s/x': 1.0.0".to_string(),
            ]
            .to_vec()
        };
        let ms = "file:.socket/vendor/npm/66666666-6666-4666-8666-666666666666/ms-2.1.2.tgz";
        let original = block("debug@4.3.4", "2.1.2", "*");
        let new = block("debug@file:x", "2.1.2", "*");
        // live == new: the original verbatim.
        assert_eq!(merge_live_dep_refs(&original, &new, &new), original);
        // A dep ref another entry moved survives; a peer RANGE edit does
        // not (not a resolution ref), nor does the header.
        let live = block("debug@file:x", ms, ">=1");
        let merged = merge_live_dep_refs(&original, &new, &live);
        assert_eq!(merged, block("debug@4.3.4", ms, "*"));
        assert!(same_modulo_dep_refs(&merged, &original));
        assert!(!same_modulo_dep_refs(
            &block("debug@4.3.4", ms, ">=1"),
            &original
        ));
        assert!(!same_modulo_dep_refs(
            &block("debug@4.3.5", "2.1.2", "*"),
            &original
        ));
    }

    #[test]
    fn same_package_key_pairs_a_registry_key_with_its_vendored_rekey() {
        let same_package_key = |a: &str, b: &str| {
            let leaves = key_package_leaves(a);
            key_package_leaves(b).iter().any(|l| leaves.contains(l))
        };
        let d = "file:.socket/vendor/npm/55555555-5555-4555-8555-555555555555/debug-4.3.4.tgz";
        let s = "file:.socket/vendor/npm/55555555-5555-4555-8555-555555555555/@s/n-1.0.0.tgz";
        for (a, b) in [
            ("debug@4.3.4".to_string(), format!("debug@{d}")),
            ("/debug/4.3.4".to_string(), d.to_string()),
            ("/debug@4.3.4".to_string(), d.to_string()),
            ("@s/n@1.0.0".to_string(), format!("@s/n@{s}")),
            ("/@s/n/1.0.0".to_string(), s.to_string()),
            ("/@s/n@1.0.0".to_string(), s.to_string()),
        ] {
            assert!(same_package_key(&a, &b), "{a} ~ {b}");
            assert!(same_package_key(&b, &a), "{b} ~ {a}");
        }
        for (a, b) in [
            ("debug@4.3.5".to_string(), format!("debug@{d}")),
            ("unrelated@1.0.0".to_string(), format!("debug@{d}")),
            (
                "debug@4.3.4(supports-color@8.1.1)".to_string(),
                format!("debug@{d}"),
            ),
            (
                "consumer@file:consumer".to_string(),
                "debug@4.3.4".to_string(),
            ),
        ] {
            assert!(!same_package_key(&a, &b), "{a} !~ {b}");
        }
    }

    // ── build approvals carried to the vendored key (#1597) ───────────────

    /// Record the pnpm that installed `node_modules`, as pnpm does.
    async fn installed_by(fx: &Fixture, pm: &str) {
        tokio::fs::write(
            fx.root().join("node_modules/.modules.yaml"),
            format!("{{\"packageManager\":\"{pm}\"}}"),
        )
        .await
        .unwrap();
    }

    /// pnpm 10.20–10.34.1 refuse a `file:` build key and older pnpm still
    /// matches the name: a project pinned there gets no key and no warning.
    /// Without any pin nothing is written either, and the warning says
    /// which key a pnpm 10.34.2+ / 11.5.3+ needs.
    #[tokio::test]
    async fn build_approval_key_is_written_only_for_a_pnpm_that_reads_it() {
        let ws = "packages:\n  - '.'\nallowBuilds:\n  left-pad: true\n";
        for pm in [Some("pnpm@10.30.0"), None] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            if let Some(pm) = pm {
                installed_by(&fx, pm).await;
            }
            write_ws(&fx, ws).await;
            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            assert!(
                entry
                    .wiring
                    .iter()
                    .all(|r| !build_approvals::is_ws_kind(&r.kind)),
                "{:?}",
                entry.wiring
            );
            let live = fx.read(PNPM_WORKSPACE).await;
            assert!(!live.contains("left-pad@file:"), "{live}");
            assert_eq!(no_approval_warning(&warnings), pm.is_some(), "{warnings:?}");
        }
    }

    fn no_approval_warning(warnings: &[VendorWarning]) -> bool {
        warnings
            .iter()
            .all(|w| w.code != build_approvals::VENDOR_PNPM_BUILD_APPROVAL_LOST)
    }

    /// pnpm 10.34.2+ / 11.5.3+ match `allowBuilds` / `onlyBuiltDependencies`
    /// against the vendored `left-pad@file:<spec>` id, so a name-only or
    /// pinned decision stops applying (pnpm 11/12 fail every install with
    /// ERR_PNPM_IGNORED_BUILDS). Vendoring adds the same decision under the
    /// vendored key, and revert takes it out again byte-exactly. P1's
    /// `consumer` depends on left-pad too: the key covers that copy.
    #[tokio::test]
    async fn ws_build_approval_is_carried_to_the_vendored_key_and_reverted() {
        for decision in ["true", "false"] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            installed_by(&fx, "pnpm@11.28.7").await;
            let ws = format!(
                "packages:\n  - '.'\nallowBuilds:\n  left-pad: {decision}\n  \
                 esbuild: true\nonlyBuiltDependencies:\n  - left-pad@1.3.0\n"
            );
            write_ws(&fx, &ws).await;
            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(no_approval_warning(&warnings), "{warnings:?}");
            let entry = entry.unwrap();
            let key = format!("left-pad@file:{}", fx.rel_tgz());
            let live = fx.read(PNPM_WORKSPACE).await;
            assert!(
                live.contains(&format!(
                    "  left-pad: {decision}\n  {key}: {decision}\n  esbuild: true\n"
                )),
                "{live}"
            );
            assert!(
                live.contains(&format!("  - left-pad@1.3.0\n  - '{key}'\n")),
                "{live}"
            );
            let added: Vec<_> = entry
                .wiring
                .iter()
                .filter(|r| build_approvals::is_ws_kind(&r.kind))
                .collect();
            assert_eq!(added.len(), 2, "{:?}", entry.wiring);
            assert!(added.iter().all(|r| r.key.as_deref() == Some(key.as_str())));

            // An in-sync re-run adds nothing.
            let (_, again, _) = expect_done(fx.vendor(false).await);
            assert!(again.is_none(), "re-run is in sync");
            assert_eq!(fx.read(PNPM_WORKSPACE).await, live);

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(fx.read(PNPM_WORKSPACE).await, ws, "workspace byte-restored");
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
            assert!(!uuid_dir(&fx).exists());
        }
    }

    /// pnpm 10 also reads `package.json#pnpm.onlyBuiltDependencies`: the
    /// approval is carried there (next to the override) and reverted.
    #[tokio::test]
    async fn package_json_only_built_approval_is_carried_and_reverted() {
        let pkg = P1_BEFORE_PKG.replace(
            "  \"private\": true,\n",
            "  \"private\": true,\n  \"pnpm\": {\n    \"onlyBuiltDependencies\": [\n      \"left-pad\"\n    ]\n  },\n",
        );
        let fx = fixture_with(&pkg, P1_BEFORE_LOCK).await;
        installed_by(&fx, "pnpm@11.28.7").await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(no_approval_warning(&warnings), "{warnings:?}");
        let entry = entry.unwrap();
        let live: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        let key = format!("left-pad@file:{}", fx.rel_tgz());
        assert_eq!(
            live["pnpm"]["onlyBuiltDependencies"],
            serde_json::json!(["left-pad", key])
        );
        assert!(entry
            .wiring
            .iter()
            .any(|r| build_approvals::is_pkg_kind(&r.kind)));

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            pkg,
            "package.json byte-restored"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK);
    }

    /// A superseding patch (new uuid) replaces the older patch's key with
    /// its own, so no dead key piles up, and revert after the supersede
    /// restores the user's file.
    #[tokio::test]
    async fn superseding_patch_replaces_the_older_vendored_approval_key() {
        let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        installed_by(&fx, "pnpm@11.28.7").await;
        let ws = "packages:\n  - '.'\nallowBuilds:\n  left-pad: true\n";
        write_ws(&fx, ws).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let prev = prev.unwrap();
        let old_key = format!("left-pad@file:{}", fx.rel_tgz());

        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, next, _) = expect_done(fx.vendor(false).await);
        let mut merged = next.unwrap();
        let new_key = format!(
            "left-pad@file:.socket/vendor/npm/{}/left-pad-1.3.0.tgz",
            merged.uuid
        );
        let live = fx.read(PNPM_WORKSPACE).await;
        assert!(!live.contains(&old_key), "{live}");
        assert!(
            live.contains(&format!(
                "allowBuilds:\n  left-pad: true\n  {new_key}: true\n"
            )),
            "{live}"
        );

        super::super::state::carry_forward_wiring(&prev, &mut merged);
        let outcome = revert_pnpm(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_WORKSPACE).await, ws);
    }

    /// A flow-style decision can't be extended by the line surgery: the
    /// vendoring still succeeds, leaves the setting alone and says which
    /// key to add.
    #[tokio::test]
    async fn inline_build_approval_warns_with_the_key_to_add() {
        let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
        write_ws(
            &fx,
            "packages:\n  - '.'\nonlyBuiltDependencies: [left-pad]\n",
        )
        .await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let warning = warnings
            .iter()
            .find(|w| w.code == build_approvals::VENDOR_PNPM_BUILD_APPROVAL_LOST)
            .unwrap_or_else(|| panic!("{warnings:?}"));
        assert!(
            warning
                .detail
                .contains(&format!("left-pad@file:{}", fx.rel_tgz())),
            "{}",
            warning.detail
        );
        assert!(fx
            .read(PNPM_WORKSPACE)
            .await
            .contains("onlyBuiltDependencies: [left-pad]\n"));
    }

    // ── dependency lines pnpm saved (#2756) ──────────────────────────────

    const NEWER_UUID: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
    const P7_MEMBER: &str = "packages/app/package.json";
    const P7_MEMBER_PKG: &str = r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": {
    "left-pad": "^1.3.0"
  }
}
"#;

    /// What `pnpm update` (pnpm 8 to 10) does to a vendored project: the
    /// dependency line of `manifest` that reads `from` now names `spec`,
    /// the override's target.
    async fn save_tarball_path(fx: &Fixture, manifest: &str, from: &str, spec: &str) {
        let before = fx.read(manifest).await;
        let after = before.replace(
            &format!("\"left-pad\": \"{from}\""),
            &format!("\"left-pad\": \"{spec}\""),
        );
        assert_ne!(before, after, "{manifest} declares left-pad as {from}");
        tokio::fs::write(fx.root().join(manifest), after)
            .await
            .unwrap();
    }

    /// The P7 workspace with its member's manifest on disk.
    async fn p7_fixture() -> Fixture {
        let fx = fixture_with(P7_BEFORE_PKG, P7_BEFORE_LOCK).await;
        tokio::fs::create_dir_all(fx.root().join("packages/app"))
            .await
            .unwrap();
        tokio::fs::write(fx.root().join(P7_MEMBER), P7_MEMBER_PKG)
            .await
            .unwrap();
        fx
    }

    async fn vendored(fx: &Fixture) -> VendorEntry {
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        entry.unwrap()
    }

    /// The root's dependency line names the tarball after `pnpm update`,
    /// relative to the project or (pnpm 9.0.0 to 9.0.4) by its absolute
    /// path. The revert puts back the specifier the lock held before
    /// vendoring, in the dry run's promise and in the wet run, and the
    /// project is byte for byte the one before vendoring.
    #[tokio::test]
    async fn revert_restores_the_dependency_line_pnpm_update_saved() {
        for root in ["", "/home/ci/checkout/"] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            let entry = vendored(&fx).await;
            let spec = format!("file:{root}{}", fx.rel_tgz());
            save_tarball_path(&fx, PACKAGE_JSON, "1.3.0", &spec).await;
            let saved = fx.read(PACKAGE_JSON).await;

            let dry = revert_pnpm(&entry, fx.root(), true).await;
            assert!(dry.success, "{spec}: {:?}", dry.error);
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                saved,
                "a dry run writes nothing"
            );

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{spec}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "{spec}");
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "{spec}");
            assert!(!fx.root().join(".socket/vendor").exists());
        }
    }

    /// A workspace member's line is spelled relative to the member. It goes
    /// back to the member's own recorded range.
    #[tokio::test]
    async fn revert_restores_a_workspace_members_saved_dependency_line() {
        let fx = p7_fixture().await;
        let entry = vendored(&fx).await;
        let spec = format!("file:../../{}", fx.rel_tgz());
        save_tarball_path(&fx, P7_MEMBER, "^1.3.0", &spec).await;

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(P7_MEMBER).await, P7_MEMBER_PKG);
        assert_eq!(fx.read(PACKAGE_JSON).await, P7_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, P7_BEFORE_LOCK);
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// A line the ledger holds no specifier for (here the root's, which
    /// the lock never listed as depending on the package) would be left
    /// naming a deleted tarball. The revert refuses, dry and wet, with
    /// every file as it was and the artifact in place. `--preserve-state`
    /// deletes nothing, so it restores what it can and leaves that line.
    #[tokio::test]
    async fn revert_refuses_a_saved_dependency_line_with_no_recorded_specifier() {
        let fx = p7_fixture().await;
        let entry = vendored(&fx).await;
        save_tarball_path(
            &fx,
            P7_MEMBER,
            "^1.3.0",
            &format!("file:../../{}", fx.rel_tgz()),
        )
        .await;
        let root_pkg = fx.read(PACKAGE_JSON).await.replacen(
            "\"private\": true,",
            &format!(
                "\"private\": true,\n  \"devDependencies\": {{\n    \"left-pad\": \"file:{}\"\n  }},",
                fx.rel_tgz()
            ),
            1,
        );
        tokio::fs::write(fx.root().join(PACKAGE_JSON), &root_pkg)
            .await
            .unwrap();
        let (member, lock) = (fx.read(P7_MEMBER).await, fx.read(PNPM_LOCK).await);

        for dry_run in [true, false] {
            let outcome = revert_pnpm(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}");
            let refusal = outcome
                .warnings
                .iter()
                .find(|w| w.code == revert::STILL_WIRED_CODE)
                .unwrap_or_else(|| panic!("{:?}", outcome.warnings));
            assert!(
                refusal.detail.contains("package.json installs left-pad")
                    && refusal.detail.contains("devDependencies")
                    && refusal.detail.contains("nothing was reverted")
                    && !refusal.detail.contains("  "),
                "{}",
                refusal.detail
            );
            assert_eq!(fx.read(PACKAGE_JSON).await, root_pkg);
            assert_eq!(fx.read(P7_MEMBER).await, member);
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
            assert!(fx.root().join(fx.rel_tgz()).is_file());
        }

        let opts = RevertOpts {
            dry_run: false,
            keep_artifact: true,
        };
        let outcome = revert_pnpm_opts(&entry, fx.root(), opts).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(P7_MEMBER).await, P7_MEMBER_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, P7_BEFORE_LOCK);
        assert!(
            fx.read(PACKAGE_JSON).await.contains(&fx.rel_tgz()),
            "the line with nothing to put back still names the kept artifact"
        );
        assert!(fx.root().join(fx.rel_tgz()).is_file());
    }

    /// The ledger is a committed file. A recorded specifier that is not a
    /// registry one (a URL here) is never written into a manifest: the
    /// line counts as having nothing to put back, and the undo refuses. The
    /// record still says the dependency is the entry's, so an absolute
    /// line saved on another machine is refused as well, not passed over.
    #[tokio::test]
    async fn revert_never_writes_a_recorded_url_into_a_manifest() {
        for root in ["", "/home/ci/checkout/"] {
            let fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            let mut entry = vendored(&fx).await;
            let spec = format!("file:{root}{}", fx.rel_tgz());
            save_tarball_path(&fx, PACKAGE_JSON, "1.3.0", &spec).await;
            let saved = fx.read(PACKAGE_JSON).await;
            let record = entry
                .wiring
                .iter_mut()
                .find(|r| r.kind == KIND_LOCK_IMPORTER_DEP)
                .unwrap();
            record.original.as_mut().unwrap()["specifier"] =
                Value::String("https://registry.example/left-pad.tgz".to_string());

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(!outcome.success, "{spec}");
            assert!(outcome
                .warnings
                .iter()
                .any(|w| w.code == revert::STILL_WIRED_CODE));
            assert_eq!(fx.read(PACKAGE_JSON).await, saved, "{spec}");
            assert!(fx.root().join(fx.rel_tgz()).is_file(), "{spec}");
        }
    }

    /// An absolute line with no recorded specifier is refused when its path
    /// is this project's own root on this machine, and left alone (the
    /// undo goes through) when it names a root elsewhere.
    #[tokio::test]
    async fn revert_refuses_an_unrecorded_absolute_line_under_its_own_root() {
        for own in [true, false] {
            let fx = p7_fixture().await;
            let entry = vendored(&fx).await;
            let root = match own {
                true => std::fs::canonicalize(fx.root()).unwrap(),
                false => PathBuf::from("/srv/other"),
            };
            let line = format!(
                "\"private\": true,\n  \"devDependencies\": {{\n    \"left-pad\": \"file:{}/{}\"\n  }},",
                root.display().to_string().replace('\\', "/"),
                fx.rel_tgz()
            );
            let pkg = fx
                .read(PACKAGE_JSON)
                .await
                .replacen("\"private\": true,", &line, 1);
            tokio::fs::write(fx.root().join(PACKAGE_JSON), &pkg)
                .await
                .unwrap();

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert_eq!(outcome.success, !own, "own={own}: {:?}", outcome.error);
            assert_eq!(fx.root().join(fx.rel_tgz()).is_file(), own, "own={own}");
        }
    }

    /// A newer patch of the release replaces the tarball the saved lines
    /// name. They move to the new one with the lock: in the root, in a
    /// member, and in the absolute spelling (the path names the tarball the
    /// lock's override named until this run). The undo of the newer patch
    /// still has the ranges.
    #[tokio::test]
    async fn a_newer_patch_moves_the_saved_dependency_lines_to_its_tarball() {
        let cases = [
            ("root", PACKAGE_JSON, "1.3.0", ""),
            ("member", P7_MEMBER, "^1.3.0", "../../"),
            ("absolute", PACKAGE_JSON, "1.3.0", "/home/ci/checkout/"),
        ];
        for (case, manifest, declared, prefix) in cases {
            let workspace = manifest == P7_MEMBER;
            let mut fx = match workspace {
                false => fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await,
                true => p7_fixture().await,
            };
            let prev = vendored(&fx).await;
            let old = format!("file:{prefix}{}", fx.rel_tgz());
            save_tarball_path(&fx, manifest, declared, &old).await;

            fx.record.uuid = NEWER_UUID.to_string();
            let mut entry = vendored(&fx).await;
            let new = old.replace(UUID, NEWER_UUID);
            let text = fx.read(manifest).await;
            assert!(
                text.contains(&format!("\"left-pad\": \"{new}\"")) && !text.contains(UUID),
                "{case}: the line names the newer tarball:\n{text}"
            );
            assert!(
                !fx.read(PNPM_LOCK).await.contains(UUID),
                "{case}: the lock moved with it"
            );

            // A re-run finds the project in sync.
            let (rerun, none, _) = expect_done(fx.vendor(false).await);
            assert!(rerun.success && none.is_none(), "{case}");
            assert_eq!(fx.read(manifest).await, text);

            crate::vendor::state::carry_forward_wiring(&prev, &mut entry);
            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{case}: {:?}", outcome.error);
            let (pkg, lock) = match workspace {
                false => (P1_BEFORE_PKG, P1_BEFORE_LOCK),
                true => (P7_BEFORE_PKG, P7_BEFORE_LOCK),
            };
            assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "{case}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock, "{case}");
            if workspace {
                assert_eq!(fx.read(P7_MEMBER).await, P7_MEMBER_PKG);
            }
        }
    }

    /// A line still names the tarball of a patch that was replaced (an
    /// earlier release re-vendored around it, or a merge kept it). The
    /// vendor run is in sync and leaves it; the undo puts the range back,
    /// in either spelling of the path.
    #[tokio::test]
    async fn revert_restores_a_saved_line_left_at_a_replaced_patch() {
        for root in ["", "/home/ci/checkout/"] {
            let mut fx = fixture_with(P1_BEFORE_PKG, P1_BEFORE_LOCK).await;
            let prev = vendored(&fx).await;
            fx.record.uuid = NEWER_UUID.to_string();
            let mut entry = vendored(&fx).await;
            crate::vendor::state::carry_forward_wiring(&prev, &mut entry);
            let stale = format!("file:{root}{}", fx.rel_tgz());
            save_tarball_path(&fx, PACKAGE_JSON, "1.3.0", &stale).await;
            let saved = fx.read(PACKAGE_JSON).await;

            let (rerun, none, _) = expect_done(fx.vendor(false).await);
            assert!(rerun.success && none.is_none(), "{stale}: in sync");
            assert_eq!(fx.read(PACKAGE_JSON).await, saved, "{stale}");

            let outcome = revert_pnpm(&entry, fx.root(), false).await;
            assert!(outcome.success, "{stale}: {:?}", outcome.error);
            assert_eq!(fx.read(PACKAGE_JSON).await, P1_BEFORE_PKG, "{stale}");
            assert_eq!(fx.read(PNPM_LOCK).await, P1_BEFORE_LOCK, "{stale}");
        }
    }

    /// The lock is gone when the revert runs (deleted, to be regenerated),
    /// which only warns. The member the entry wired is still read, and its
    /// saved line goes back before the artifact does.
    #[tokio::test]
    async fn revert_restores_a_members_saved_line_when_the_lock_is_gone() {
        let fx = p7_fixture().await;
        let entry = vendored(&fx).await;
        let spec = format!("file:../../{}", fx.rel_tgz());
        save_tarball_path(&fx, P7_MEMBER, "^1.3.0", &spec).await;
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();

        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(fx.read(P7_MEMBER).await, P7_MEMBER_PKG);
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// A line that names a tarball of another release of the package,
    /// another project's vendor store (a sibling checkout's by a relative
    /// path, the member's own under this entry's very uuid), or an
    /// absolute path the ledger recorded no dependency for (a sibling
    /// checkout that vendored the same patch has the same uuid) is not
    /// this entry's: neither the vendor run nor the revert touches it, and
    /// the revert is not refused over it.
    #[tokio::test]
    async fn a_dependency_line_of_another_tarball_is_left_alone() {
        let fx = p7_fixture().await;
        let other_release =
            format!("file:../../.socket/vendor/npm/{NEWER_UUID}/left-pad-1.2.0.tgz");
        let other_store = format!("file:../../../{}", fx.rel_tgz());
        let other_patch =
            format!("file:/home/ci/other/.socket/vendor/npm/{NEWER_UUID}/left-pad-1.3.0.tgz");
        let member = P7_MEMBER_PKG.replace(
            "\"left-pad\": \"^1.3.0\"",
            &format!(
                "\"left-pad\": \"^1.3.0\",\n    \"left-pad-old\": \"{other_release}\",\n    \
                 \"left-pad-elsewhere\": \"{other_store}\",\n    \
                 \"left-pad-absolute\": \"{other_patch}\",\n    \
                 \"left-pad-own-store\": \"file:{}\",\n    \
                 \"left-pad-mirror\": \"file:/srv/other/{}\"",
                fx.rel_tgz(),
                fx.rel_tgz()
            ),
        );
        tokio::fs::write(fx.root().join(P7_MEMBER), &member)
            .await
            .unwrap();
        let entry = vendored(&fx).await;
        assert_eq!(fx.read(P7_MEMBER).await, member, "vendoring leaves them");
        let outcome = revert_pnpm(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(P7_MEMBER).await, member, "the revert leaves them");
    }
}
