//! uv-project wiring: paired `pyproject.toml` + `uv.lock` surgery.
//!
//! The pairing is load-bearing (spike-verified): a `[tool.uv.sources]`
//! entry for a package uv doesn't consider declared is SILENTLY ignored, and
//! a path-source lock without the pyproject entry is silently rewritten back
//! to the registry by a plain `uv sync`. So vendor always writes BOTH — the
//! pyproject sources entry (plus, for transitive deps, a
//! `[tool.uv] override-dependencies` pin, which sources DO apply to — but
//! only on uv >= 0.5.6: 0.2.35–0.5.3 ignore sources for overrides
//! and a plain `uv sync` there reinstalls the registry wheel, hence the
//! `pypi_uv_override_requires_uv_0_5_6` advisory on that branch) and the
//! lock's `[[package]]` / `requires-dist` / `[manifest]` fragments.
//!
//! All lock edits are targeted text surgery rather than a TOML re-serialize:
//! the spike proved a surgical edit reproduces uv's own serializer output
//! byte-identically, which keeps `uv lock --check` green and the committed
//! diff minimal. The inline fixture constants in this module's tests
//! (captured from real uv output) pin the exact shapes.

use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

use toml_edit::{DocumentMut, Item, Table, Value};

use crate::crawlers::python_crawler::canonicalize_pypi_name;
// `read_regular_to_string` is the FIFO-safe guarded reader (`O_NONBLOCK`
// open + fstat regular-file check): a FIFO planted as `pyproject.toml` or
// `uv.lock` fails fast instead of wedging every uv-project vendor run (and
// revert) forever in an `open(2)` that waits for a writer — the
// flavor-routing probes ahead of the load are metadata-only, so these are
// the first opens.
use crate::patch::redirect::upstream::{
    declared_lock_specifier, respell_lock_specifier, LockRequirementArray, UvRestoreSpec,
    UV_REQUIREMENT_CHANGED,
};
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_string};
use crate::utils::line_endings::terminator;
use crate::utils::purl::parse_pypi_purl;
use crate::utils::python_lock::preserve_each_line_ending;
use crate::utils::python_script::{
    find_ancestor_uv_config, refuse_uv_no_binary, refuse_uv_no_sources,
    refuse_uv_project_shadowing, root_governs_script, UvConfig, UV_TOML,
};

use super::common::{
    ensure_unchanged, item_get, pep508_name, pyproject_dependency_specs, record, refuse_symlinked,
};
use super::parse_memo::ParseMemo;
use super::state::{terminal_safe, UvMeta, VendorEntry, WiringAction, WiringRecord};
use super::toml_surgery::{
    balanced_span, find_unit_span, line_index, remove_exact_line, remove_substring,
    remove_table_if_empty, replace_fragment, split_top_level_commas, top_level_brace_groups,
};
use super::{RevertOutcome, VendorWarning};

/// Highest uv.lock `revision` the test fixtures were generated with. A newer
/// revision is a warning, not a refusal: the shapes we rewrite have been
/// stable across revisions and `uv lock --check` will catch a real mismatch.
const HIGHEST_TESTED_LOCK_REVISION: u64 = 3;

/// Cap on the wheel `*.dist-info/METADATA` we read to reconstruct a path
/// source's `[package.metadata]` block — a sane ceiling for a core-metadata
/// header block (real ones are a few KiB).
pub(super) const MAX_WHEEL_METADATA_BYTES: u64 = 4 * 1024 * 1024;

/// How the target package is declared, which picks the wiring strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvDepClass {
    /// Declared in `project.dependencies` / `optional-dependencies` /
    /// `dependency-groups` — a `[tool.uv.sources]` entry suffices.
    Direct,
    /// Not declared anywhere — wired via `[tool.uv] override-dependencies`
    /// (sources apply to overrides; no promotion into project.dependencies).
    Transitive,
}

/// The run's uv-pair parses. `load_uv_project` runs once per patched
/// package and a uv.lock runs to megabytes; an idempotent re-run parses the
/// same bytes for every package. Neither memo is re-seeded after a write:
/// the lock rewrite is text surgery, so there is no mutated document to
/// hand back, and the pyproject's emitted text may have had its CRLF line
/// endings restored — the document those bytes parse to is not the one in
/// hand. A write simply costs the next package one parse, and
/// every write path here drops the slot it just made unreachable rather
/// than leaving a megabyte of document for the next read to evict.
static PYPROJECT_MEMO: ParseMemo<DocumentMut> = ParseMemo::new();
static LOCK_MEMO: ParseMemo<DocumentMut> = ParseMemo::new();

/// A loaded-and-guard-checked uv project pair.
#[derive(Debug)]
pub(super) struct UvProject {
    pub pyproject_text: String,
    pub lock_text: String,
    /// Shared: nothing here mutates either document — the pyproject edit
    /// takes its own copy and the lock rewrite is text surgery.
    pub pyproject: Arc<DocumentMut>,
    pub lock: Arc<DocumentMut>,
    /// uv.lock `revision` (diagnostics; recorded into [`UvMeta`]).
    pub lock_revision: Option<u64>,
    /// The project's `uv.toml`, for the no-sources check (#564).
    pub uv_toml: Option<String>,
    /// The uv settings file above the project that uv applies to it when
    /// the project's own files set none, which a wired `[tool.uv]` would
    /// shadow (#1545).
    pub ancestor: Option<UvConfig>,
    /// Non-fatal advisories raised during load (untested lock revision).
    pub warnings: Vec<VendorWarning>,
}

/// The project's `uv.toml` beside `root`'s pyproject.toml (or a script),
/// for [`refuse_uv_no_sources`]. Advisory: one that is missing or cannot
/// be read sets nothing (uv reports an unreadable one itself).
pub(super) async fn read_uv_toml(root: &Path) -> Option<String> {
    read_regular_to_string(&root.join(UV_TOML)).await.ok()
}

/// Read + parse the pair and run every project-level guard. Refuses before
/// ANY write — the orchestrator runs this (and the target guards) before the
/// wheel is even built, so a refusal leaves the tree byte-untouched.
pub(super) async fn load_uv_project(root: &Path) -> Result<UvProject, (&'static str, String)> {
    let pyproject_text = read_regular_to_string(&root.join("pyproject.toml"))
        .await
        .map_err(|e| {
            (
                "pypi_uv_lock_parse_failed",
                format!("cannot read pyproject.toml: {e}"),
            )
        })?;
    let lock_text = read_regular_to_string(&root.join("uv.lock"))
        .await
        .map_err(|e| {
            (
                "pypi_uv_lock_parse_failed",
                format!("cannot read uv.lock: {e}"),
            )
        })?;
    let pyproject = PYPROJECT_MEMO
        .parse(pyproject_text.as_bytes(), || {
            pyproject_text.parse::<DocumentMut>()
        })
        .map_err(|e| {
            (
                "pypi_uv_lock_parse_failed",
                format!("pyproject.toml does not parse: {e}"),
            )
        })?;
    let lock = LOCK_MEMO
        .parse(lock_text.as_bytes(), || lock_text.parse::<DocumentMut>())
        .map_err(|e| {
            (
                "pypi_uv_lock_parse_failed",
                format!("uv.lock does not parse: {e}"),
            )
        })?;

    // Real-binary behavior behind the wording: <= 0.2.6 cannot parse a
    // relative path source at all; 0.2.17–0.2.34 install one under --frozen
    // / plain sync, but `--locked` rejects any non-canonical spelling, plain
    // sync (0.2.34) and every `uv lock` absolutize it, resolution is
    // CWD-relative, and 0.2.17/0.2.18 never verify the wheel hash.
    if lock.contains_key("distribution") {
        return Err((
            "pypi_uv_legacy_lock_unsupported",
            "uv `[[distribution]]` lockfiles (uv < 0.2.35, experimental `uv lock`) cannot carry a portable local wheel: `--locked` rejects relative paths and `uv lock`/`uv sync` rewrite them to absolute ones; upgrade to uv >=0.2.35 for native vendoring, or use a requirements.txt installation".to_string(),
        ));
    }

    // Workspaces resolve all members into ONE shared lock whose fragments we
    // have no fixtures for; refuse rather than guess (fail-closed).
    if pyproject
        .get("tool")
        .and_then(|t| item_get(t, "uv"))
        .and_then(|u| item_get(u, "workspace"))
        .is_some()
    {
        return Err((
            "pypi_uv_workspace_unsupported",
            "pyproject.toml declares [tool.uv.workspace]; vendoring uv workspaces is not \
             supported yet"
                .to_string(),
        ));
    }

    let root_name = pyproject
        .get("project")
        .and_then(|p| item_get(p, "name"))
        .and_then(Item::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            (
                "pypi_uv_lock_root_missing",
                "pyproject.toml has no [project] name; cannot identify the root package in \
                 uv.lock"
                    .to_string(),
            )
        })?;

    match lock.get("version").and_then(Item::as_integer) {
        Some(1) => {}
        other => {
            return Err((
                "pypi_uv_lock_version_unsupported",
                format!("uv.lock schema version {other:?} is not the supported version 1"),
            ))
        }
    }

    // A `[manifest] members` list beyond the root is the lock-side workspace
    // signal (single-project locks normally have no members at all).
    if let Some(members) = lock
        .get("manifest")
        .and_then(|m| item_get(m, "members"))
        .and_then(Item::as_array)
    {
        let canon_root = canonicalize_pypi_name(&root_name);
        let extras: Vec<&str> = members
            .iter()
            .filter_map(Value::as_str)
            .filter(|m| canonicalize_pypi_name(m) != canon_root)
            .collect();
        if !extras.is_empty() {
            return Err((
                "pypi_uv_workspace_unsupported",
                format!(
                    "uv.lock [manifest] members lists workspace packages beyond the root: {}",
                    extras.join(", ")
                ),
            ));
        }
    }

    let uv_toml = read_uv_toml(root).await;
    let governs = root_governs_script(Some(&pyproject_text), uv_toml.as_deref());
    let ancestor = (!governs).then(|| find_ancestor_uv_config(root)).flatten();
    // Settings above the repository root are never read: what they set is
    // unknown, so the wiring cannot be checked against them.
    if let Some(why) = (!governs && ancestor.is_none())
        .then(|| crate::utils::python_script::uv_config_above_repo(root, ancestor.as_ref()))
        .flatten()
    {
        return Err(("pypi_uv_ancestor_settings", why));
    }

    // PEP 621 dynamic dependencies are resolved by a build backend at lock
    // time — there is no static dependency list to classify against.
    if pyproject
        .get("project")
        .and_then(|p| item_get(p, "dynamic"))
        .and_then(Item::as_array)
        .is_some_and(|d| {
            d.iter()
                .filter_map(Value::as_str)
                .any(|x| x == "dependencies")
        })
    {
        return Err((
            "pypi_uv_dynamic_dependencies",
            "pyproject.toml declares dynamic = [\"dependencies\"]; vendor cannot classify the \
             dependency statically"
                .to_string(),
        ));
    }

    if !lock_has_root_package(&lock) {
        return Err((
            "pypi_uv_lock_root_missing",
            "uv.lock has no root [[package]] (source virtual/editable \".\")".to_string(),
        ));
    }

    let lock_revision = lock
        .get("revision")
        .and_then(Item::as_integer)
        .and_then(|i| u64::try_from(i).ok());
    let mut warnings = Vec::new();
    if let Some(rev) = lock_revision {
        if rev > HIGHEST_TESTED_LOCK_REVISION {
            warnings.push(VendorWarning::new(
                "pypi_uv_lock_revision_untested",
                format!(
                    "uv.lock revision {rev} is newer than the highest fixture-tested revision \
                     {HIGHEST_TESTED_LOCK_REVISION}; verify with `uv lock --check` after vendoring"
                ),
            ));
        }
    }

    Ok(UvProject {
        pyproject_text,
        lock_text,
        pyproject,
        lock,
        lock_revision,
        uv_toml,
        ancestor,
        warnings,
    })
}

/// Direct iff the package is named (PEP 508 name, canonicalized) anywhere in
/// `project.dependencies`, `project.optional-dependencies`, the PEP 735
/// `dependency-groups`, or the legacy `[tool.uv] dev-dependencies` array —
/// every surface `[tool.uv.sources]` applies to without an override. uv
/// (through 0.12.15, with a deprecation warning) still honours the legacy
/// array and records it exactly like `dependency-groups.dev`: in the root
/// unit's `[package.metadata.requires-dev]`. Classifying it Transitive
/// would take the override branch and leave that entry's `specifier` in
/// place — `uv lock --check` / `uv sync --locked` red on every uv >= 0.2.37.
fn classify_dependency(p: &UvProject, canon_name: &str) -> UvDepClass {
    // A group's non-string `{include-group = "..."}` members are skipped:
    // the included group's own array is scanned too.
    let mut declared: Vec<&str> = pyproject_dependency_specs(&p.pyproject)
        .into_iter()
        .map(|(_, spec)| pep508_name(spec))
        .collect();
    if let Some(dev) = p
        .pyproject
        .get("tool")
        .and_then(|t| item_get(t, "uv"))
        .and_then(|u| item_get(u, "dev-dependencies"))
        .and_then(Item::as_array)
    {
        declared.extend(dev.iter().filter_map(Value::as_str).map(pep508_name));
    }
    if declared
        .iter()
        .any(|n| canonicalize_pypi_name(n) == canon_name)
    {
        UvDepClass::Direct
    } else {
        UvDepClass::Transitive
    }
}

/// Pre-flight wiring state for one package (mirrors `PdmTarget`).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum UvTarget {
    Fresh,
    /// `[tool.uv.sources]` already routes the package through THIS patch
    /// uuid's vendored wheel — the in-sync hot path.
    InSync,
}

/// Target-specific guards (also re-run by [`wire_uv`] right before writing).
/// Split out of [`load_uv_project`] because they need the target name; the
/// orchestrator runs them pre-flight so a refusal happens before the wheel
/// artifact is built.
pub(super) fn check_target_guards(
    p: &UvProject,
    canon_name: &str,
    version: &str,
    record_uuid: &str,
) -> Result<UvTarget, (&'static str, String)> {
    // uv drops the [tool.uv.sources] entry under no-sources (or a
    // no-sources-package list naming the package), so the vendored source
    // would be ignored by the next `uv sync` (#564).
    refuse_uv_no_sources(canon_name, Some(&p.pyproject_text), p.uv_toml.as_deref())
        .map_err(|detail| ("pypi_uv_no_sources", detail))?;
    // The vendored artifact is a wheel, which uv refuses to install under
    // no-binary (or a no-binary-package list naming the package) (#1603).
    refuse_uv_no_binary(canon_name, Some(&p.pyproject_text), p.uv_toml.as_deref())
        .map_err(|detail| ("pypi_uv_no_binary", detail))?;
    // A parent uv.toml / [tool.uv] supplies the project's settings while
    // the project sets none; the [tool.uv] table wired below would make
    // uv drop them, failing `uv sync --locked` (#1545).
    refuse_uv_project_shadowing(&p.pyproject_text, p.uv_toml.as_deref(), p.ancestor.as_ref())
        .map_err(|detail| ("pypi_uv_ancestor_settings", detail))?;
    // The same name at multiple versions/sources (platform forks) means one
    // surgical [[package]] rewrite would mispin the other forks — refuse.
    let mut units = p
        .lock
        .get("package")
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flat_map(|pkgs| pkgs.iter())
        .filter(|t| t.get("name").and_then(Item::as_str) == Some(canon_name));
    let Some(unit) = units.next() else {
        return Err((
            "pypi_uv_lock_package_missing",
            format!("uv.lock has no [[package]] entry for {canon_name}; run `uv lock` first"),
        ));
    };
    if units.next().is_some() {
        return Err((
            "pypi_uv_lock_forked_package",
            format!(
                "uv.lock resolves {canon_name} at multiple versions/sources (a forked \
                 resolution); vendoring would mispin the other forks"
            ),
        ));
    }
    // The wheel replaces the release the lock resolves, never another one:
    // every manifest patch is a candidate, the ones for a release the
    // project has since moved off included, and wiring one of those would
    // move the project back to it.
    let locked_version = unit.get("version").and_then(Item::as_str).unwrap_or("");
    if !crate::utils::pep440::versions_equal(locked_version, version) {
        return Err((
            "pypi_uv_lock_package_missing",
            format!(
                "uv.lock resolves {canon_name} at {locked_version:?}, not the patched {version}; \
                 the patch is for another release than the project locks, so nothing is wired \
                 (drop it with `socket-patch remove pkg:pypi/{canon_name}@{version}`, or scan \
                 again for a patch of the locked release)"
            ),
        ));
    }

    // An existing sources entry would be silently shadowed/clobbered by ours.
    if let Some(sources) = p
        .pyproject
        .get("tool")
        .and_then(|t| item_get(t, "uv"))
        .and_then(|u| item_get(u, "sources"))
        .and_then(Item::as_table_like)
    {
        for (key, item) in sources.iter() {
            if canonicalize_pypi_name(key) != canon_name {
                continue;
            }
            // An inline table, or the `[tool.uv.sources.<pkg>]` sub-table a
            // formatter may split it into: the same entry to uv.
            let path = item
                .as_table_like()
                .and_then(|t| t.get("path"))
                .and_then(Item::as_str)
                .unwrap_or("");
            // Ours at the SAME patch generation: in sync — the sources and
            // override entries are our own first-run edits, expected here.
            if super::path::parse_vendor_path(path)
                .is_some_and(|parts| parts.eco == "pypi" && parts.uuid == record_uuid)
            {
                return Ok(UvTarget::InSync);
            }
            let detail = if path.contains(".socket/vendor/pypi/") {
                format!(
                    "[tool.uv.sources] already routes {key} to a socket-patch vendored wheel; \
                     {remedy}",
                    remedy = super::common::REVERT_ALL_AND_REVENDOR,
                )
            } else {
                format!(
                    "[tool.uv.sources] already declares a source for {key}; refusing to \
                     overwrite a user-authored source"
                )
            };
            return Err(("pypi_uv_source_already_exists", detail));
        }
    }

    // A PEP 508 direct reference (`six @ https://…`, `six @ git+…`) in
    // `[project]` / `[dependency-groups]` / the legacy `dev-dependencies` is
    // the same user-authored source spelled in the requirement itself: a
    // `[tool.uv.sources]` path beside it leaves the lock's root requirement
    // carrying both `url` and `path`, which `uv sync --locked` rejects
    // (#767).
    let legacy_dev = p
        .pyproject
        .get("tool")
        .and_then(|t| item_get(t, "uv"))
        .and_then(|u| item_get(u, "dev-dependencies"))
        .and_then(Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    if let Some(spec) = pyproject_dependency_specs(&p.pyproject)
        .into_iter()
        .map(|(_, spec)| spec)
        .chain(legacy_dev)
        .find(|spec| {
            canonicalize_pypi_name(pep508_name(spec)) == canon_name
                && super::common::is_pep508_direct_reference(spec)
        })
    {
        return Err((
            "pypi_uv_source_already_exists",
            format!(
                "pyproject.toml declares {canon_name} as the PEP 508 direct reference {spec:?}; \
                 refusing to overwrite a user-authored source"
            ),
        ));
    }

    // A user override pins this package already; layering ours on top would
    // change resolution behind the user's back.
    if let Some(overrides) = p
        .pyproject
        .get("tool")
        .and_then(|t| item_get(t, "uv"))
        .and_then(|u| item_get(u, "override-dependencies"))
        .and_then(Item::as_array)
    {
        for spec in overrides.iter().filter_map(Value::as_str) {
            if canonicalize_pypi_name(pep508_name(spec)) == canon_name {
                return Err((
                    "pypi_uv_source_already_exists",
                    format!(
                        "[tool.uv] override-dependencies already pins {spec:?}; refusing to \
                         stack a vendor override on a user override"
                    ),
                ));
            }
        }
    }

    // `wire_uv` adds keys to the `[tool.uv]` (transitive) and
    // `[tool.uv.sources]` tables through `ensure_table`, which refuses an
    // inline-table or non-table link. Refuse the same shape here, in the
    // same order and with the same detail, so a dry run previews it and the
    // real run refuses before the prebuilt download (#979).
    if classify_dependency(p, canon_name) == UvDepClass::Transitive {
        check_standard_tables(&p.pyproject, &["tool", "uv"])?;
    }
    check_standard_tables(&p.pyproject, &["tool", "uv", "sources"])?;
    Ok(UvTarget::Fresh)
}

/// The (wheel path, sha256) the WIRED pair still pins for an in-sync target:
/// the lock's rewritten `[[package]]` unit carries `source = { path = … }`
/// under THIS patch uuid's dir plus the single `{ filename, hash }` wheels
/// element (a server sdist: the `sdist = { hash }` table) vendor wrote — the
/// very pin the next `uv sync` verifies. The in-sync rebuild guard falls
/// back to it when the state.json ledger has no entry left for the patch.
/// Paths are returned bare (no `./` prefix), matching the ledger's
/// `artifact.path` spelling.
pub(super) fn wired_pin(
    p: &UvProject,
    canon_name: &str,
    record_uuid: &str,
) -> Option<(String, String)> {
    let unit = p
        .lock
        .get("package")
        .and_then(Item::as_array_of_tables)?
        .iter()
        .find(|t| t.get("name").and_then(Item::as_str) == Some(canon_name))?;
    let path = unit
        .get("source")
        .and_then(Item::as_value)
        .and_then(Value::as_inline_table)
        .and_then(|t| t.get("path"))
        .and_then(Value::as_str)?;
    super::path::parse_vendor_path(path)
        .filter(|parts| parts.eco == "pypi" && parts.uuid == record_uuid)?;
    let sha = match unit.get("wheels").and_then(Item::as_array) {
        Some(wheels) => wheels.iter().find_map(|w| {
            w.as_inline_table()?
                .get("hash")?
                .as_str()?
                .strip_prefix("sha256:")
        })?,
        // A server sdist is wired as `sdist = { hash = … }` instead.
        None => unit
            .get("sdist")
            .and_then(Item::as_inline_table)
            .and_then(|sdist| sdist.get("hash"))
            .and_then(Value::as_str)
            .and_then(|h| h.strip_prefix("sha256:"))?,
    };
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let path = path.strip_prefix("./").unwrap_or(path);
    Some((path.to_string(), sha.to_string()))
}

/// Wire the pair for the vendored wheel. Writes `pyproject.toml` FIRST, then
/// `uv.lock`; a failed lock write unwinds the pyproject from the recorded
/// original so the pair is never left half-wired (either half alone is a
/// silent no-op or a silent revert). The third element
/// carries wiring-time advisories (non-fatal, surfaced with the outcome).
#[allow(clippy::too_many_arguments)]
pub(super) async fn wire_uv(
    p: &UvProject,
    root: &Path,
    canon_name: &str,
    version: &str,
    rel_wheel: &str,
    wheel_file_name: &str,
    wheel_sha256_hex: &str,
    record_uuid: &str,
) -> Result<(Vec<WiringRecord>, UvMeta, Vec<VendorWarning>), (&'static str, String)> {
    // Before ANY write: a symlinked half would be replaced by the rename.
    refuse_symlinked(root, &UV_PAIR).await?;
    match check_target_guards(p, canon_name, version, record_uuid)? {
        // Defensive: the orchestrator short-circuits in-sync pre-flight and
        // never calls wire on it (we must never re-record our own edit as an
        // "original", and a re-run requires-dist rewrite would append a
        // duplicate `path` key — unparseable TOML).
        UvTarget::InSync => {
            return Err((
                "pypi_uv_source_already_exists",
                format!(
                    "pyproject.toml already wires {canon_name} to this patch's vendored wheel; \
                     nothing to wire"
                ),
            ))
        }
        UvTarget::Fresh => {}
    }
    let class = classify_dependency(p, canon_name);
    let mut wiring: Vec<WiringRecord> = Vec::new();
    let mut advisories: Vec<VendorWarning> = Vec::new();

    // ── pyproject.toml (computed in memory; committed before the lock) ────
    let mut doc = (*p.pyproject).clone();
    let uv_item = doc.get("tool").and_then(|t| item_get(t, "uv"));
    let had_uv_table = uv_item.is_some();
    // A header-less parent (implied by `[tool.uv.sources.<pkg>]` sub-tables)
    // prints its own header once we add a key to it, so that header is ours
    // to remove on revert exactly as if we had created the table (#524).
    let created_sources_table = header_is_ours(uv_item.and_then(|u| item_get(u, "sources")));

    if class == UvDepClass::Transitive {
        // uv 0.2.35–0.5.3 do NOT apply [tool.uv.sources] to
        // override-dependencies: a plain `uv sync` on those releases silently
        // reinstalls the registry wheel (the lock still names the vendored
        // path, so `--frozen` installs it). No lock-shape marker separates
        // 0.5.3 from 0.5.6, so this cannot be an offline refusal — advise.
        advisories.push(VendorWarning::new(
            "pypi_uv_override_requires_uv_0_5_6",
            crate::utils::python_script::uv_override_advisory(canon_name, version),
        ));
        let spec = format!("{canon_name}=={version}");
        let uv_table = ensure_table(&mut doc, &["tool", "uv"])?;
        if !had_uv_table {
            uv_table.set_implicit(false);
            uv_table.decor_mut().set_prefix("\n");
        }
        match uv_table.get("override-dependencies") {
            None => {
                let value: Value = format!("[\"{spec}\"]").parse().map_err(|e| {
                    (
                        "pypi_uv_lock_parse_failed",
                        format!("cannot build override value: {e}"),
                    )
                })?;
                uv_table.insert(
                    "override-dependencies",
                    Item::Value(value.decorated(" ", "")),
                );
                wiring.push(record(
                    "pyproject.toml",
                    "uv_override",
                    WiringAction::Added,
                    canon_name,
                    None,
                    format!("override-dependencies = [\"{spec}\"]"),
                ));
            }
            Some(existing) => {
                let old_text = existing
                    .as_value()
                    .map(|v| v.to_string().trim().to_string())
                    .ok_or_else(|| {
                        (
                            "pypi_uv_lock_parse_failed",
                            "pyproject.toml [tool.uv] override-dependencies is not a value"
                                .to_string(),
                        )
                    })?;
                let arr = uv_table
                    .get_mut("override-dependencies")
                    .and_then(Item::as_array_mut)
                    .ok_or_else(|| {
                        (
                            "pypi_uv_lock_parse_failed",
                            "pyproject.toml [tool.uv] override-dependencies is not an array"
                                .to_string(),
                        )
                    })?;
                arr.push_formatted(Value::from(spec.clone()).decorated(" ", ""));
                let new_text = uv_table
                    .get("override-dependencies")
                    .and_then(Item::as_value)
                    .map(|v| v.to_string().trim().to_string())
                    .unwrap_or_default();
                // Both fragments are respelled below, once the file is
                // rendered, as the bytes it holds on each side of the edit.
                wiring.push(record(
                    "pyproject.toml",
                    "uv_override",
                    WiringAction::Rewritten,
                    canon_name,
                    Some(old_text),
                    new_text,
                ));
            }
        }
    }

    let sources_table = ensure_table(&mut doc, &["tool", "uv", "sources"])?;
    if created_sources_table {
        sources_table.set_implicit(false);
        sources_table.decor_mut().set_prefix("\n");
    }
    let sources_value: Value = format!("{{ path = \"{rel_wheel}\" }}")
        .parse()
        .map_err(|e| {
            (
                "pypi_uv_lock_parse_failed",
                format!("cannot build sources value: {e}"),
            )
        })?;
    sources_table.insert(canon_name, Item::Value(sources_value.decorated(" ", "")));
    wiring.push(record(
        "pyproject.toml",
        "uv_sources_entry",
        WiringAction::Added,
        canon_name,
        None,
        format!("{canon_name} = {{ path = \"{rel_wheel}\" }}"),
    ));
    // toml_edit re-emits every newline as LF; a CRLF pyproject would come
    // back all-LF (whole-file churn, and revert splices never restore it).
    // One mixing CRLF and LF lines gets each line's own ending back.
    let new_pyproject = preserve_each_line_ending(&p.pyproject_text, doc.to_string());
    // A rewritten array's lines render LF and are then given the file's
    // endings line by line, so it is recorded as the bytes the file holds
    // before and after: revert splices it back by exact text.
    if let Some(rec) = wiring
        .iter_mut()
        .find(|r| r.kind == "uv_override" && r.action == WiringAction::Rewritten)
    {
        let (old, new) = override_array_text(&p.pyproject_text)
            .zip(override_array_text(&new_pyproject))
            .ok_or_else(|| {
                (
                    "pypi_uv_lock_parse_failed",
                    "cannot locate [tool.uv] override-dependencies in pyproject.toml".to_string(),
                )
            })?;
        rec.original = Some(serde_json::Value::String(old.to_string()));
        rec.new = Some(serde_json::Value::String(new.to_string()));
    }
    // toml_edit writes each added key in the spelling its parent already
    // uses (`sources.six = …` under a dotted `[tool.uv]` key, `uv.…` under
    // `[tool]`), so record the line as it actually rendered: revert splices
    // it out by exact match (#544).
    for rec in wiring
        .iter_mut()
        .filter(|r| r.file == "pyproject.toml" && r.action == WiringAction::Added)
    {
        let Some(fragment) = rec.new.as_ref().and_then(serde_json::Value::as_str) else {
            continue;
        };
        if let Some(line) = rendered_key_line(&p.pyproject_text, &new_pyproject, fragment) {
            rec.new = Some(serde_json::Value::String(line));
        }
    }

    // ── uv.lock text surgery (fully computed before any write) ────────────
    let mut new_lock = p.lock_text.clone();

    // A path source has no registry index behind it, so uv records the
    // package's own requires-dist + provides-extras inline as a
    // `[package.metadata]` block. The registry lock we're rewriting omits it
    // (registry packages fetch metadata from the index), so we reconstruct it
    // from the vendored wheel's core METADATA. Without it `uv lock --check`
    // reports the lock stale and a plain `uv sync` silently rewrites the block
    // back in — lock churn that also defeats a byte-exact `vendor --revert`.
    let metadata_block = wheel_metadata_block(&root.join(rel_wheel))
        .await
        .map_err(|why| {
            (
                "pypi_uv_metadata_unsupported",
                format!(
                    "the patched {canon_name} {version} artifact declares dependency metadata \
                     that uv.lock cannot record: {why}"
                ),
            )
        })?;

    let (old_unit, new_unit) = rewrite_target_package_unit(
        &new_lock,
        canon_name,
        rel_wheel,
        wheel_file_name,
        wheel_sha256_hex,
        metadata_block.as_deref(),
    )?;
    new_lock = new_lock.replacen(&old_unit, &new_unit, 1);
    wiring.push(record(
        "uv.lock",
        "uv_lock_package",
        WiringAction::Rewritten,
        canon_name,
        Some(old_unit),
        new_unit,
    ));

    let mut original_specifier: Option<String> = None;
    match class {
        UvDepClass::Direct => {
            let edits = rewrite_root_metadata_entries(&new_lock, canon_name, rel_wheel)?;
            // Splice back-to-front so the earlier (ascending) spans stay valid.
            for edit in edits.iter().rev() {
                new_lock.replace_range(edit.span.clone(), &edit.new_entry);
            }
            for edit in edits {
                if original_specifier.is_none() {
                    original_specifier = edit.specifier;
                }
                wiring.push(record(
                    "uv.lock",
                    edit.kind,
                    WiringAction::Rewritten,
                    canon_name,
                    Some(edit.old_entry),
                    edit.new_entry,
                ));
            }
        }
        UvDepClass::Transitive => {
            let (rec, text) = add_manifest_override(&new_lock, canon_name, rel_wheel)?;
            new_lock = text;
            wiring.push(rec);
        }
    }

    // [manifest] constraints / build-constraints naming the target (either
    // class). Recorded LAST so the reverse-order revert restores these
    // whole-line fragments before the requires-dist element they may be
    // byte-identical to is searched for.
    let constraint_edits = rewrite_manifest_constraints(&new_lock, canon_name, rel_wheel)?;
    if !constraint_edits.is_empty() {
        // uv 0.2.37–0.5.3 serialize `[manifest] constraints` as
        // `{ name, specifier }` regardless of sources, so the repointed entry
        // makes `uv sync --locked` fail there (a plain `uv sync` rewrites the
        // entry back and still installs the patch; `--frozen` is unaffected);
        // uv >= 0.5.6 REQUIRES the repoint. Same no-lock-marker situation as
        // the override branch (matrix: 0.2.37–0.5.0 fail, 0.5.16+ pass) —
        // advise rather than refuse.
        advisories.push(VendorWarning::new(
            "pypi_uv_constraints_require_uv_0_5_6",
            crate::utils::python_script::uv_constraints_advisory(canon_name, "vendored"),
        ));
    }
    for edit in constraint_edits.iter().rev() {
        new_lock.replace_range(edit.span.clone(), &edit.new_entry);
    }
    for edit in constraint_edits {
        wiring.push(record(
            "uv.lock",
            edit.kind,
            WiringAction::Rewritten,
            canon_name,
            Some(edit.old_entry),
            edit.new_entry,
        ));
    }

    // ── commit: pyproject first, then the lock; unwind on lock failure ────
    // Both edits were computed from the pre-flight snapshot; a `uv lock` /
    // editor save that landed during the wheel build must not be clobbered.
    ensure_unchanged(root, UV_PAIR[0], &p.pyproject_text, "pypi_uv_changed").await?;
    ensure_unchanged(root, UV_PAIR[1], &p.lock_text, "pypi_uv_changed").await?;
    // Mode-preserving: both are user-owned files we merely edit, so the
    // swapped-in inode must keep its permission bits rather than reset them
    // to umask defaults (same class as the poetry/pdm/pipenv writers).
    let pyproject_path = root.join("pyproject.toml");
    atomic_write_bytes_preserving_mode(&pyproject_path, new_pyproject.as_bytes())
        .await
        .map_err(|e| {
            (
                "pypi_uv_write_failed",
                format!("cannot write pyproject.toml: {e}"),
            )
        })?;
    PYPROJECT_MEMO.invalidate();
    let write =
        atomic_write_bytes_preserving_mode(&root.join("uv.lock"), new_lock.as_bytes()).await;
    // Dropped whether or not the write landed: a torn one leaves bytes
    // nobody holds behind too (same posture as `revert_uv`).
    LOCK_MEMO.invalidate();
    if let Err(e) = write {
        // Unwind so a sources-bearing pyproject is never paired with the old
        // registry lock (that combo makes `uv lock --check` fail and plain
        // `uv sync` rewrite the lock under the user).
        let _ =
            atomic_write_bytes_preserving_mode(&pyproject_path, p.pyproject_text.as_bytes()).await;
        PYPROJECT_MEMO.invalidate();
        return Err((
            "pypi_uv_write_failed",
            format!("cannot write uv.lock: {e}; pyproject.toml was restored"),
        ));
    }

    let meta = UvMeta {
        dep_class: match class {
            UvDepClass::Direct => "direct".to_string(),
            UvDepClass::Transitive => "override".to_string(),
        },
        original_specifier,
        created_sources_table,
        lock_revision: p.lock_revision,
    };
    Ok((wiring, meta, advisories))
}

/// Reverse the wiring: restore verbatim originals (or delete added fragments)
/// in reverse application order. A live fragment that no longer matches what
/// we wrote is left alone with a `vendor_lock_entry_drifted` warning — revert
/// must never clobber third-party edits — EXCEPT when the fragment already
/// equals its reverted state (a hand-restored file, a `uv lock` regeneration,
/// an earlier partial revert): that is convergence, not drift, and it stays
/// silent per the LIVENESS CONTRACT on [`RevertOutcome::drift_skipped`].
pub(super) async fn revert_uv(entry: &VendorEntry, root: &Path, dry_run: bool) -> RevertOutcome {
    let pyproject_path = root.join("pyproject.toml");
    let lock_path = root.join("uv.lock");
    // A symlinked half would be replaced by the rename-over write: keep the
    // artifact (the wiring still routes through it) and fail the revert.
    if let Err((code, detail)) = refuse_symlinked(root, &UV_PAIR).await {
        return RevertOutcome {
            kept_artifact: true,
            success: false,
            warnings: Vec::new(),
            error: Some(format!("{code}: {detail}")),
        };
    }
    let mut pyproject_text = match read_regular_to_string(&pyproject_path).await {
        Ok(t) => t,
        Err(e) => return RevertOutcome::failed(format!("cannot read pyproject.toml: {e}")),
    };
    let mut lock_text = match read_regular_to_string(&lock_path).await {
        Ok(t) => t,
        Err(e) => return RevertOutcome::failed(format!("cannot read uv.lock: {e}")),
    };
    let mut warnings: Vec<VendorWarning> = Vec::new();
    let (name, version) = parse_pypi_purl(&entry.base_purl).unwrap_or_default();
    let canon = canonicalize_pypi_name(&name);
    // Older ledgers could pin a different release from the recorded registry unit.
    let recorded_version = entry
        .wiring
        .iter()
        .find(|r| r.kind == "uv_lock_package")
        .and_then(|r| r.original.as_ref()?.as_str()?.parse::<DocumentMut>().ok())
        .and_then(|doc| {
            Some(
                doc.get("package")?
                    .as_array_of_tables()?
                    .get(0)?
                    .get("version")?
                    .as_str()?
                    .to_string(),
            )
        });
    let restore_version = recorded_version.as_deref().unwrap_or(&version);
    let mut relock_warning = None;
    let created_sources_table = entry
        .uv
        .as_ref()
        .map(|m| m.created_sources_table)
        .unwrap_or(false);
    // Every artifact-routing fragment embeds the uuid dir path — the
    // ALREADY-CONVERGED probes below key on it (see the LIVENESS CONTRACT
    // on `RevertOutcome::drift_skipped`). A surviving reference keeps the
    // artifact (drift), so `probe` matches every spelling in any case.
    let needle = format!(".socket/vendor/pypi/{}", entry.uuid);
    let probe = crate::utils::path_spelling::PathNeedle::keep(&needle);
    // REMOVED, not drift (#1140): `uv remove <pkg>` drops the dependency
    // together with every fragment that routed through the wheel. When
    // neither file names this entry's uuid any more, a record whose written
    // fragment carried it has nothing left to restore; it warns
    // `vendor_lock_entry_removed` so the revert converges. Probed once,
    // before any record is reverted, so only the user's own edits count.
    //
    // #1287: for a TRANSITIVE package, `uv remove <parent>` drops only its
    // `[[package]]` unit; the `[tool.uv]` override + source and the lock's
    // `[manifest]` records this entry wrote survive verbatim (uv never
    // touches them). Those are this entry's own references, which the loop
    // below reverts, not the user's: they are set aside before probing.
    let uuid_lower = entry.uuid.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let in_pyproject = |kind: &str| matches!(kind, "uv_sources_entry" | "uv_override");
    let own_fragments_removed = |text: &str, pyproject: bool| {
        let mut residual = text.to_string();
        for rec in &entry.wiring {
            let Some(new) = rec.new.as_ref().and_then(serde_json::Value::as_str) else {
                continue;
            };
            if in_pyproject(&rec.kind) != pyproject || new.is_empty() {
                continue;
            }
            if let Some(at) = residual.find(new) {
                residual.replace_range(at..at + new.len(), "");
            }
        }
        residual.to_ascii_lowercase()
    };
    let unreferenced = !own_fragments_removed(&pyproject_text, true).contains(&uuid_lower)
        && !own_fragments_removed(&lock_text, false).contains(&uuid_lower);
    // The pre-revert texts: a record is removed only when its OWN fragment
    // is gone from them (a surviving one is reverted, or is drift).
    let (pyproject_before, lock_before) = (pyproject_text.clone(), lock_text.clone());
    let removed = |rec: &WiringRecord| {
        let new = rec.new.as_ref().and_then(serde_json::Value::as_str);
        let carried_uuid = new.is_some_and(|new| new.to_ascii_lowercase().contains(&uuid_lower));
        let before = if in_pyproject(&rec.kind) {
            &pyproject_before
        } else {
            &lock_before
        };
        let gone = new.is_some_and(|new| !before.contains(new));
        (unreferenced && carried_uuid && gone).then(|| {
            VendorWarning::new(
                super::LOCK_ENTRY_REMOVED_CODE,
                format!(
                    "{} entry for {} no longer exists and nothing else references {needle} \
                     (the dependency was removed); nothing to restore",
                    rec.kind,
                    rec.key_label()
                ),
            )
        })
    };

    for rec in entry.wiring.iter().rev() {
        // A removed group may fail partway through respelling. Its
        // uncommitted warning belongs only to this record.
        let mut restore = UvRestoreSpec::new(restore_version);
        let new_text = rec.new.as_ref().and_then(serde_json::Value::as_str);
        let recorded = rec.original.as_ref().and_then(serde_json::Value::as_str);
        // A root requirement entry lost its specifier to the path source,
        // so a declaration the user changed since vendoring left the lock
        // byte-identical: restore the specifier pyproject.toml declares
        // NOW, never the recorded one blindly (#840).
        let respelled = match (recorded, rec.key.as_deref()) {
            (Some(orig), Some(key)) => {
                match respell_original(orig, &rec.kind, key, &pyproject_text, &mut restore) {
                    Ok(text) => Some(text),
                    Err(reason) => {
                        if let Some(w) = removed(rec) {
                            warnings.push(w);
                            continue;
                        }
                        warnings.push(VendorWarning::new(
                            "vendor_lock_entry_drifted",
                            format!(
                                "uv.lock entry for {} can't be restored to match \
                                 pyproject.toml ({reason}); left untouched",
                                rec.key_label()
                            ),
                        ));
                        continue;
                    }
                }
            }
            (orig, _) => orig.map(str::to_string),
        };
        // Computing the desired spelling can detect a mismatch even
        // when the fragment is gone or already restored. Report only
        // the requirement that this undo actually puts in the lock.
        let warning = restore.warning;
        let original_text = respelled.as_deref();
        let drifted = |what: &str| {
            VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "{what} fragment for {} changed since vendoring; left untouched",
                    rec.key_label()
                ),
            )
        };
        match rec.kind.as_str() {
            // Whole-array records are anchored on their key, never matched
            // by text anywhere in the lock: a byte-identical array under
            // another key (`build-constraints` holds `constraints = [`, a
            // root `requires-dist` can equal the user's overrides) would
            // otherwise splice the wrong array or fake convergence.
            "uv_lock_requires_dev" | "uv_lock_manifest_constraints" => {
                match revert_array_elements(&lock_text, &rec.kind, new_text, original_text, &probe)
                {
                    ArrayRevert::Reverted(t) => {
                        if t != lock_text {
                            relock_warning = relock_warning.or(warning);
                        }
                        lock_text = t;
                    }
                    ArrayRevert::Converged => {}
                    ArrayRevert::Drift => {
                        warnings.push(removed(rec).unwrap_or_else(|| drifted("uv.lock")))
                    }
                }
            }
            "uv_lock_package" | "uv_lock_requires_dist" => {
                match replace_fragment(&lock_text, new_text, original_text) {
                    Some(t) => {
                        if t != lock_text {
                            relock_warning = relock_warning.or(warning);
                        }
                        lock_text = t;
                    }
                    None => {
                        // ALREADY CONVERGED (the LIVENESS CONTRACT,
                        // vendor/mod.rs): the lock already carries the
                        // recorded pre-vendor original — a `uv lock`
                        // regeneration or an earlier partial revert restored
                        // the fragment. Not drift: stay silent so the
                        // drift-keep gate can converge instead of keeping
                        // the artifact dir and ledger entry forever.
                        // A requires-dist element is looked for in the root
                        // unit's own array: a short one (`{ name = "six" }`)
                        // also spells another package's dependency.
                        let haystack = if rec.kind == "uv_lock_requires_dist" {
                            root_requires_dist(&lock_text).unwrap_or("")
                        } else {
                            lock_text.as_str()
                        };
                        if original_text.is_some_and(|orig| haystack.contains(orig)) {
                            continue;
                        }
                        warnings.push(removed(rec).unwrap_or_else(|| drifted("uv.lock")));
                    }
                }
            }
            "uv_lock_manifest_overrides" => match rec.action {
                WiringAction::Added => {
                    let Some(new) = new_text else {
                        warnings.push(drifted("uv.lock"));
                        continue;
                    };
                    // A created [manifest] section was inserted with a blank
                    // separator line; a created overrides key is one line.
                    // Both were terminated with the lock's own newline.
                    let nl = terminator(&lock_text);
                    let removed = if new.starts_with("[manifest]") {
                        remove_substring(&lock_text, &format!("{new}{nl}{nl}"))
                    } else {
                        remove_substring(&lock_text, &format!("{new}{nl}"))
                    };
                    match removed {
                        Some(t) => lock_text = t,
                        None => {
                            // ALREADY CONVERGED: an Added fragment's reverted
                            // state is "no such fragment" — it being gone,
                            // with no surviving reference to this entry's
                            // uuid dir anywhere in the lock, satisfies it.
                            // A reshaped fragment that still routes through
                            // the artifact stays drift (fail-closed).
                            if !lock_text.contains(new) && !probe.found_in(&lock_text) {
                                continue;
                            }
                            warnings.push(drifted("uv.lock"));
                        }
                    }
                }
                // The record holds the bare array, so only the `overrides`
                // key can anchor it (see the whole-array arm above). uv
                // re-serializes it sorted and multi-line on any relock that
                // touches it (#806).
                WiringAction::Rewritten => match revert_array_elements(
                    &lock_text,
                    &rec.kind,
                    new_text,
                    original_text,
                    &probe,
                ) {
                    ArrayRevert::Reverted(t) => lock_text = t,
                    ArrayRevert::Converged => {}
                    ArrayRevert::Drift => {
                        warnings.push(removed(rec).unwrap_or_else(|| drifted("uv.lock")))
                    }
                },
            },
            "uv_sources_entry" => {
                let Some(new) = new_text else {
                    warnings.push(drifted("pyproject.toml"));
                    continue;
                };
                // The recorded line, or the same entry under another
                // spelling (`folded`: now a dotted key of its parent table).
                let removed = remove_exact_line(&pyproject_text, new)
                    .map(|t| (t, false))
                    .or_else(|| drop_respelled_source(&pyproject_text, &canon, &entry.uuid));
                match removed {
                    Some((t, folded)) => {
                        pyproject_text = t;
                        if created_sources_table {
                            pyproject_text =
                                remove_table_if_empty(&pyproject_text, "[tool.uv.sources]");
                        }
                        // The table vendor created, folded into `[tool.uv]`:
                        // that header exists for this entry alone.
                        if created_sources_table && folded {
                            pyproject_text = remove_table_if_empty(&pyproject_text, "[tool.uv]");
                        }
                    }
                    None => {
                        // ALREADY CONVERGED: the added sources line's
                        // reverted state is "no line" — the pyproject no
                        // longer referencing this entry's uuid dir satisfies
                        // it (a hand-restored pyproject). An entry edited
                        // into something else that still routes through the
                        // artifact stays drift.
                        if !probe.found_in(&pyproject_text) {
                            continue;
                        }
                        warnings.push(drifted("pyproject.toml"));
                    }
                }
            }
            "uv_override" => match rec.action {
                WiringAction::Added => {
                    let Some(new) = new_text else {
                        warnings.push(drifted("pyproject.toml"));
                        continue;
                    };
                    // The recorded line, or the same one-element array
                    // under another layout.
                    let removed = remove_exact_line(&pyproject_text, new).or_else(|| {
                        let (_, wrote) = new.split_once('=')?;
                        restore_respelled_override(&pyproject_text, wrote, None)
                    });
                    match removed {
                        Some(t) => {
                            // Drop a now-empty [tool.uv] only when we created
                            // the whole structure (the sources entry above
                            // was removed first — reverse order).
                            pyproject_text = remove_table_if_empty(&t, "[tool.uv]");
                        }
                        None => {
                            // ALREADY CONVERGED: the added override's
                            // reverted state is "no override array" — the
                            // whole `override-dependencies` key being gone
                            // satisfies it (a hand-restored pyproject). An
                            // array that holds anything but what vendor
                            // wrote stays drift, fail-closed (a user-edited
                            // spec, or user-authored overrides we must not
                            // touch).
                            if !pyproject_text.contains("override-dependencies") {
                                continue;
                            }
                            warnings.push(drifted("pyproject.toml"));
                        }
                    }
                }
                WiringAction::Rewritten => {
                    // The recorded array, or the same elements under
                    // another layout (which also covers one already back
                    // to the recorded original).
                    let restored = replace_fragment(&pyproject_text, new_text, original_text)
                        .or_else(|| {
                            restore_respelled_override(
                                &pyproject_text,
                                new_text?,
                                Some(original_text?),
                            )
                        });
                    match restored {
                        Some(t) => pyproject_text = t,
                        None => {
                            // ALREADY CONVERGED: see the package-unit arm.
                            if original_text.is_some_and(|orig| pyproject_text.contains(orig)) {
                                continue;
                            }
                            warnings.push(drifted("pyproject.toml"));
                        }
                    }
                }
            },
            other => warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("unknown uv wiring kind {other:?}; skipped"),
            )),
        }
    }

    // PAIR GATE (docs/testing/uv-compatibility.md: "conflicting changes
    // preserve both files"): pyproject.toml and uv.lock are one unit. When
    // any record was drift-kept, restoring the rest would leave one file
    // wired and the other not, which `uv sync --locked` rejects (#806,
    // #821). Write neither; the drift warning keeps the artifact and ledger
    // entry so a re-run can finish once the drift is undone.
    let mut drift_kept = warnings
        .iter()
        .any(|w| w.code == "vendor_lock_entry_drifted");
    if !drift_kept {
        // A root element uv wrote through our source after vendoring (a
        // transitive package promoted by `uv add`, #1374) has no record.
        let mut restore = UvRestoreSpec::new(restore_version);
        match respell_unrecorded_path_entries(
            &lock_text,
            &canon,
            &needle_lower,
            &pyproject_text,
            &mut restore,
        ) {
            Ok(t) => {
                if t != lock_text {
                    relock_warning = relock_warning.or(restore.warning);
                }
                lock_text = t;
            }
            Err(reason) => {
                drift_kept = true;
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!(
                        "uv.lock entry for {} that `uv add` routed through {needle} \
                         can't be put back on the registry ({reason}); left both files \
                         untouched (pin it with `==` in pyproject.toml or remove it, then \
                         revert again)",
                        terminal_safe(&canon)
                    ),
                ));
            }
        }
    }
    // Never write a half-reverted pair: a lock that still routes through
    // the uuid dir after pyproject.toml stopped declaring any route to it
    // is what `uv sync --locked` rejects. Keep both files instead.
    if !drift_kept && probe.found_in(&lock_text) && !probe.found_in(&pyproject_text) {
        drift_kept = true;
        warnings.push(VendorWarning::new(
            "vendor_lock_entry_drifted",
            format!(
                "uv.lock still references {needle} in an entry the vendor ledger did not \
                 record, while the reverted pyproject.toml would not; left both files \
                 untouched (remove that reference, then revert again)"
            ),
        ));
    }
    if !drift_kept {
        // The fragments come from the committed ledger and are spliced in
        // by text: before anything is written (and on a dry run, so the
        // preview says what the wet run would), the restore may only have
        // touched the vendored package's own entries in either file.
        for (file, before, after) in [
            ("uv.lock", &lock_before, &lock_text),
            ("pyproject.toml", &pyproject_before, &pyproject_text),
        ] {
            let refusal = match super::pypi_lock::entry_package(entry) {
                None => Some("the ledger entry names no PyPI release".to_string()),
                Some(name) => super::pypi_lock::confinement_refusal(before, after, &name),
            };
            if let Some(why) = refusal {
                return super::pypi_lock::unconfined(entry, file, &why);
            }
        }
    }
    if !drift_kept {
        if let Some(detail) = relock_warning {
            warnings.push(VendorWarning::new(UV_REQUIREMENT_CHANGED, detail));
        }
    }
    if !dry_run && !drift_kept {
        // Reverse of the wire order: the lock first, then the pyproject.
        let write = atomic_write_bytes_preserving_mode(&lock_path, lock_text.as_bytes()).await;
        LOCK_MEMO.invalidate();
        if let Err(e) = write {
            return RevertOutcome {
                kept_artifact: false,
                success: false,
                warnings,
                error: Some(format!("cannot write uv.lock: {e}")),
            };
        }
        let write =
            atomic_write_bytes_preserving_mode(&pyproject_path, pyproject_text.as_bytes()).await;
        PYPROJECT_MEMO.invalidate();
        if let Err(e) = write {
            return RevertOutcome {
                kept_artifact: false,
                success: false,
                warnings,
                error: Some(format!("cannot write pyproject.toml: {e}")),
            };
        }
    }
    RevertOutcome {
        kept_artifact: false,
        success: true,
        warnings,
        error: None,
    }
}

// ── helpers ──────────────────────────────────────────────────────────────

/// The recorded pre-vendor `original` of a root requirement record
/// (`uv_lock_requires_dist` element, `uv_lock_requires_dev` group line,
/// `uv_lock_manifest_constraints` key line) with every `canon` entry's
/// `specifier` re-derived from the current pyproject.toml declaration
/// ([`respell_lock_specifier`]). Other record kinds, other packages'
/// entries and entries whose declaration still agrees come back
/// unchanged, so an untouched project still reverts byte-for-byte. `Err`
/// when the declaration changed but uv's spelling of it isn't derivable.
fn respell_original(
    orig: &str,
    kind: &str,
    canon: &str,
    pyproject_text: &str,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<String, String> {
    // (offset of the element list in `orig`, the array it mirrors).
    let (offset, array) = match kind {
        "uv_lock_requires_dist" => (0, None),
        "uv_lock_requires_dev" | "uv_lock_manifest_constraints" => {
            let Some((key, _)) = orig.split_once(" = ") else {
                return Ok(orig.to_string());
            };
            let key = key.trim().trim_matches('"');
            let array = if kind == "uv_lock_requires_dev" {
                LockRequirementArray::RequiresDev(key)
            } else {
                LockRequirementArray::Manifest(key)
            };
            (orig.find(" = ").map_or(0, |i| i + " = ".len()), Some(array))
        }
        _ => return Ok(orig.to_string()),
    };
    let needle = format!("name = \"{canon}\"");
    let mut out = orig.to_string();
    // Back-to-front so the earlier spans stay valid.
    for (s, e) in top_level_brace_groups(&orig[offset..]).into_iter().rev() {
        let (s, e) = (offset + s, offset + e);
        let element = &orig[s..e];
        if !element.contains(&needle) {
            continue;
        }
        let array = array.unwrap_or(LockRequirementArray::RequiresDist);
        let specifier = entry_value(element, "specifier");
        let marker = entry_value(element, "marker");
        if let Some(spec) = respell_lock_specifier(
            pyproject_text,
            "pyproject.toml",
            array,
            canon,
            specifier,
            marker,
            restore,
        )? {
            out.replace_range(s..e, &with_specifier(element, spec.as_deref()));
        }
    }
    Ok(out)
}

/// The root unit's `requires-dist = [ … ]` array text, if it has one.
fn root_requires_dist(lock_text: &str) -> Option<&str> {
    let unit = find_unit_span(lock_text, unit_is_root)?;
    let unit_text = &lock_text[unit.clone()];
    // requires-dist sits in [package.metadata], ahead of requires-dev.
    let dist_scan = &unit_text[..unit_text
        .find("[package.metadata.requires-dev]")
        .unwrap_or(unit_text.len())];
    let open = dist_scan.find("requires-dist = [")? + "requires-dist = ".len();
    let end = balanced_span(unit_text, open)?;
    Some(&unit_text[open..end])
}

/// `lock_text` with every root `requires-dist` / `requires-dev` element for
/// `canon` that routes through `needle` (this entry's uuid dir, lower-case)
/// put back on the registry, spelled the way pyproject.toml declares it
/// now (#840).
///
/// These elements are the ones no wiring record covers: a package vendored
/// as TRANSITIVE has no root element, and when the user later promotes it
/// to a direct dependency (`uv add six==1.16.0`), uv writes one routed
/// through the source vendor wrote (#1374). Reverting every record without
/// it leaves a lock that routes through a path pyproject.toml no longer
/// declares, which `uv sync --locked` rejects. `Err` when pyproject.toml no
/// longer declares the package or uv's spelling of the declaration isn't
/// derivable: the caller then keeps both files.
fn respell_unrecorded_path_entries(
    lock_text: &str,
    canon: &str,
    needle: &str,
    pyproject_text: &str,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<String, String> {
    let Some(unit) = find_unit_span(lock_text, unit_is_root) else {
        return Ok(lock_text.to_string());
    };
    let unit_text = &lock_text[unit.clone()];
    let routes_here = |element: &str| {
        entry_value(element, "name").is_some_and(|n| canonicalize_pypi_name(n) == canon)
            && entry_value(element, "path").is_some_and(|p| {
                let p = p.to_ascii_lowercase();
                p == needle || p.starts_with(&format!("{needle}/"))
            })
    };
    // Every root requirement array: (offset of its `[`, dev group name;
    // `None` is requires-dist, which sits in [package.metadata], ahead of
    // the requires-dev sub-table).
    let dev_hdr = unit_text.find("[package.metadata.requires-dev]");
    let mut arrays: Vec<(usize, Option<&str>)> = Vec::new();
    if let Some(at) = unit_text[..dev_hdr.unwrap_or(unit_text.len())].find("requires-dist = [") {
        arrays.push((at + "requires-dist = ".len(), None));
    }
    if let Some(hdr) = dev_hdr {
        let sect_start = hdr + "[package.metadata.requires-dev]".len();
        let sect_end = unit_text[sect_start..]
            .find("\n[")
            .map_or(unit_text.len(), |i| sect_start + i + 1);
        let mut cursor = sect_start;
        while let Some(open_rel) = unit_text[cursor..sect_end].find('[') {
            let arr_open = cursor + open_rel;
            let key_start = unit_text[..arr_open].rfind('\n').map_or(0, |i| i + 1);
            let group = unit_text[key_start..arr_open]
                .trim()
                .trim_end_matches('=')
                .trim()
                .trim_matches('"');
            arrays.push((arr_open, Some(group)));
            cursor = balanced_span(unit_text, arr_open)
                .ok_or_else(|| "uv.lock root requires-dev array is unbalanced".to_string())?;
        }
    }
    let mut edits: Vec<(Range<usize>, LockRequirementArray<'_>)> = Vec::new();
    for (arr_open, group) in arrays {
        let arr_end = balanced_span(unit_text, arr_open)
            .ok_or_else(|| "uv.lock root requirement array is unbalanced".to_string())?;
        let array = group.map_or(LockRequirementArray::RequiresDist, |g| {
            LockRequirementArray::RequiresDev(g)
        });
        let at = unit.start + arr_open;
        for (s, e) in top_level_brace_groups(&unit_text[arr_open..arr_end]) {
            if routes_here(&lock_text[at + s..at + e]) {
                edits.push(((at + s)..(at + e), array));
            }
        }
    }
    // Back-to-front so the earlier spans stay valid.
    edits.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
    let mut out = lock_text.to_string();
    for (span, array) in edits {
        let element = &lock_text[span.clone()];
        let marker = entry_value(element, "marker");
        let spec = declared_lock_specifier(pyproject_text, array, canon, marker, restore)?;
        let inner = element.trim().trim_start_matches('{').trim_end_matches('}');
        let kept: Vec<&str> = split_top_level_commas(inner)
            .into_iter()
            .map(str::trim)
            .filter(|part| !part.is_empty() && !part.starts_with("path ="))
            .collect();
        let base = format!("{{ {} }}", kept.join(", "));
        out.replace_range(span, &with_specifier(&base, spec.as_deref()));
    }
    Ok(out)
}

/// The string value of `key` in a one-line `{ k = "v", … }` lock entry.
fn entry_value<'a>(entry: &'a str, key: &str) -> Option<&'a str> {
    let inner = entry.trim().strip_prefix('{')?.strip_suffix('}')?;
    split_top_level_commas(inner).into_iter().find_map(|part| {
        part.trim()
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix('=')
            .map(|v| v.trim().trim_matches('"'))
    })
}

/// `entry` with its `specifier` replaced by `spec` (removed when `None`),
/// in place, or appended last, where uv writes it, when it had none.
fn with_specifier(entry: &str, spec: Option<&str>) -> String {
    let inner = entry.trim().trim_start_matches('{').trim_end_matches('}');
    let rendered = spec.map(|s| format!("specifier = \"{s}\""));
    let mut parts: Vec<String> = Vec::new();
    let mut placed = false;
    for part in split_top_level_commas(inner) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.starts_with("specifier =") {
            parts.extend(rendered.clone());
            placed = true;
            continue;
        }
        parts.push(part.to_string());
    }
    if !placed {
        parts.extend(rendered);
    }
    format!("{{ {} }}", parts.join(", "))
}

/// Result of [`revert_array_elements`].
enum ArrayRevert {
    /// Our elements were restored or removed; the new lock text.
    Reverted(String),
    /// Nothing of ours is left in the array: the reverted state already
    /// holds (the LIVENESS CONTRACT; silent).
    Converged,
    /// Our element is gone but the array still routes through the
    /// artifact, or the record can't be read: genuine drift.
    Drift,
}

/// Where a whole-array lock record lives.
#[derive(Clone, Copy)]
enum ArrayScope {
    /// The root unit's `[package.metadata.requires-dev]` sub-table.
    RootRequiresDev,
    /// The top-level `[manifest]` table.
    Manifest,
}

/// Key-anchored revert of a record that captured a WHOLE lock array
/// (`uv_lock_requires_dev` / `uv_lock_manifest_constraints` as a `<key> =
/// […]` line, `uv_lock_manifest_overrides` Rewritten as the bare array).
/// uv re-serializes those arrays on any relock that touches a sibling
/// element (`uv add --dev x`, `uv add y` sorting `[manifest] overrides`
/// into its multi-line form), so the recorded text stops matching while
/// our element is byte-identical inside. An array still holding exactly the
/// recorded text is restored verbatim; otherwise diff the recorded old/new
/// arrays into our element edits (an element rewritten in place, or one appended),
/// apply them to the live array under the same key, and re-render the
/// array the way uv writes it: one element inline, more one per line.
fn revert_array_elements(
    lock_text: &str,
    kind: &str,
    new: Option<&str>,
    orig: Option<&str>,
    needle: &crate::utils::path_spelling::PathNeedle,
) -> ArrayRevert {
    let (Some(new), Some(orig)) = (new, orig) else {
        return ArrayRevert::Drift;
    };
    let (scope, key, old_array, new_array) = match kind {
        "uv_lock_requires_dev" | "uv_lock_manifest_constraints" => {
            let (Some((key, old_arr)), Some((new_key, new_arr))) =
                (orig.split_once(" = "), new.split_once(" = "))
            else {
                return ArrayRevert::Drift;
            };
            if key != new_key {
                return ArrayRevert::Drift;
            }
            let scope = if kind == "uv_lock_requires_dev" {
                ArrayScope::RootRequiresDev
            } else {
                ArrayScope::Manifest
            };
            (scope, key, old_arr, new_arr)
        }
        "uv_lock_manifest_overrides" => (ArrayScope::Manifest, "overrides", orig, new),
        _ => return ArrayRevert::Drift,
    };
    let elements = |arr: &str| -> Vec<String> {
        top_level_brace_groups(arr)
            .into_iter()
            .map(|(s, e)| arr[s..e].to_string())
            .collect()
    };
    let (old_els, new_els) = (elements(old_array), elements(new_array));
    // (ours, Some(original)) = rewritten in place; (ours, None) = appended.
    let mut edits: Vec<(String, Option<String>)> = Vec::new();
    if old_els.len() == new_els.len() {
        for (o, n) in old_els.iter().zip(&new_els) {
            if o != n {
                edits.push((n.clone(), Some(o.clone())));
            }
        }
    } else if new_els.len() == old_els.len() + 1 && new_els[..old_els.len()] == old_els[..] {
        edits.push((new_els[old_els.len()].clone(), None));
    }
    if edits.is_empty() || edits.iter().any(|(ours, _)| !needle.found_in(ours)) {
        return ArrayRevert::Drift;
    }

    let span = match locate_lock_array(lock_text, scope, key) {
        Ok(span) => span,
        // The whole key is gone (uv drops an emptied group): nothing in it
        // routes through the artifact.
        Err(ArrayMiss::Absent) => return ArrayRevert::Converged,
        Err(ArrayMiss::Unreadable) => return ArrayRevert::Drift,
    };
    if lock_text[span.clone()] == *new_array {
        // Untouched since vendoring: restore the recorded original verbatim.
        let mut text = lock_text.to_string();
        text.replace_range(span, old_array);
        return ArrayRevert::Reverted(text);
    }
    let mut live = elements(&lock_text[span.clone()]);
    let mut changed = false;
    for (ours, original) in &edits {
        match live.iter().position(|el| el == ours) {
            Some(i) => {
                match original {
                    Some(o) => live[i] = o.clone(),
                    None => {
                        live.remove(i);
                    }
                }
                changed = true;
            }
            // Our element was edited in place and still routes through the
            // artifact: drift, fail-closed.
            None if live.iter().any(|el| needle.found_in(el)) => return ArrayRevert::Drift,
            // Our element is gone and nothing else in the array routes
            // through the artifact: that element's reverted state holds.
            None => {}
        }
    }
    if !changed {
        return ArrayRevert::Converged;
    }
    let nl = terminator(lock_text);
    let rendered = match live.len() {
        0 => "[]".to_string(),
        1 => format!("[{}]", live[0]),
        _ => {
            let mut out = format!("[{nl}");
            for el in &live {
                out.push_str(&format!("    {el},{nl}"));
            }
            out.push(']');
            out
        }
    };
    let mut text = lock_text.to_string();
    text.replace_range(span, &rendered);
    ArrayRevert::Reverted(text)
}

/// Why [`locate_lock_array`] found no array.
enum ArrayMiss {
    /// The section or the key is provably not in the lock (uv drops an
    /// emptied group, or a `[manifest]` with nothing left in it).
    Absent,
    /// Something is there but not in a shape we can read: the root unit is
    /// missing, the key is spelled differently, or the array is
    /// unbalanced. Fail closed — it may still route through the artifact.
    Unreadable,
}

/// Byte span of the `[…]` array assigned to `key` at line start inside
/// `scope`. A miss is [`ArrayMiss::Absent`] only when no line in the scope
/// assigns `key` (or opens the section) in ANY spelling.
fn locate_lock_array(
    lock_text: &str,
    scope: ArrayScope,
    key: &str,
) -> Result<Range<usize>, ArrayMiss> {
    // A line that assigns `key` however it is spaced or quoted.
    let assigns_key = |line: &str| {
        let l = line.trim_start();
        let rest = l
            .strip_prefix(key)
            .or_else(|| l.strip_prefix(&format!("\"{key}\"")));
        rest.is_some_and(|r| r.trim_start().starts_with('='))
    };
    let section = match scope {
        ArrayScope::RootRequiresDev => {
            let unit = find_unit_span(lock_text, unit_is_root).ok_or(ArrayMiss::Unreadable)?;
            let unit_text = &lock_text[unit.clone()];
            let header = "[package.metadata.requires-dev]";
            let Some(hdr_rel) = unit_text.find(header) else {
                return Err(if unit_text.contains("requires-dev") {
                    ArrayMiss::Unreadable
                } else {
                    ArrayMiss::Absent
                });
            };
            let start = unit.start + hdr_rel + header.len();
            // Elements are indented, so a line-leading `[` is the next
            // sub-table header.
            let end = lock_text[start..unit.end]
                .find("\n[")
                .map_or(unit.end, |i| start + i + 1);
            start..end
        }
        ArrayScope::Manifest => {
            let index = line_index(lock_text);
            let Some(h) = index.iter().position(|(_, l)| l.trim_end() == "[manifest]") else {
                return Err(
                    if index
                        .iter()
                        .any(|(_, l)| l.trim_start().starts_with("[manifest"))
                    {
                        ArrayMiss::Unreadable
                    } else {
                        ArrayMiss::Absent
                    },
                );
            };
            let end = index[h + 1..]
                .iter()
                .find(|(_, l)| l.starts_with('['))
                .map_or(lock_text.len(), |(off, _)| *off);
            index[h].0..end
        }
    };
    let prefix = format!("{key} = [");
    let lines = line_index(&lock_text[section.clone()]);
    let Some(line_off) = lines
        .iter()
        .find(|(_, l)| l.starts_with(&prefix))
        .map(|(off, _)| section.start + off)
    else {
        return Err(if lines.iter().any(|(_, l)| assigns_key(l)) {
            ArrayMiss::Unreadable
        } else {
            ArrayMiss::Absent
        });
    };
    let open = line_off + prefix.len() - 1;
    let end = balanced_span(lock_text, open).ok_or(ArrayMiss::Unreadable)?;
    Ok(open..end)
}

/// The two files this backend edits — both are checked for symlinks before
/// any write (uv itself writes through a link; the atomic rename would
/// replace it) and re-verified against the pre-flight snapshot.
pub(super) const UV_PAIR: [&str; 2] = ["pyproject.toml", "uv.lock"];

/// Whether a `[tool.uv.sources]` item is the entry vendoring writes for
/// the patch `uuid`: a table (inline, or a `[tool.uv.sources.<pkg>]`
/// sub-table) holding a `path` into that patch's vendor directory and
/// nothing else. One that gained a key (`editable`, a marker) no longer
/// means what vendor wrote.
fn is_own_source(item: &Item, uuid: &str) -> bool {
    item.as_table_like().is_some_and(|table| {
        table.len() == 1
            && table
                .get("path")
                .and_then(Item::as_str)
                .and_then(super::path::parse_vendor_path)
                .is_some_and(|parts| parts.eco == "pypi" && parts.uuid == uuid)
    })
}

/// The pyproject `text` without the `[tool.uv.sources]` entry vendoring
/// wrote for `canon` at the patch `uuid`, found in the parsed document the
/// way [`check_target_guards`] finds it, and whether the sources table was
/// folded into its parent's section (a dotted key or an inline table, with
/// no header of its own). For an entry whose line is no longer the
/// recorded text but still means the same to uv: a formatter folded the
/// table into `sources.<pkg> = …` under `[tool.uv]`, respaced or requoted
/// the value, put a comment after it, or split it into a sub-table. Every
/// other line keeps its bytes. `None` unless the package has exactly one
/// entry and it [`is_own_source`]: an edit that changes what the entry
/// means is the user's. `None` as well when the removal [`loses_a_comment`].
fn drop_respelled_source(text: &str, canon: &str, uuid: &str) -> Option<(String, bool)> {
    let mut doc = text.parse::<DocumentMut>().ok()?;
    let uv = doc
        .get_mut("tool")?
        .as_table_like_mut()?
        .get_mut("uv")?
        .as_table_like_mut()?;
    let sources_item = uv.get_mut("sources")?;
    let folded = sources_item.as_table().is_none_or(Table::is_dotted);
    let sources = sources_item.as_table_like_mut()?;
    let key = {
        let mut named = sources
            .iter()
            .filter(|(key, _)| canonicalize_pypi_name(key) == canon);
        let (key, item) = named.next()?;
        if named.next().is_some() || !is_own_source(item, uuid) {
            return None;
        }
        key.to_string()
    };
    sources.remove(&key);
    // A folded table left empty is `sources = {}` at most: the entry was
    // all that kept the key.
    if folded && sources.is_empty() {
        uv.remove("sources");
    }
    let rendered = preserve_each_line_ending(text, doc.to_string());
    (!loses_a_comment(text, &rendered, &[uuid])).then_some((rendered, folded))
}

/// Whether rewriting `before` into `after` dropped a comment that is not
/// on the removed entry's own line: a line of `before` that carries a `#`
/// and is no longer a line of `after`, unless it holds one of `own` (what
/// the removed entry itself spells) ahead of the comment. A comment line
/// is never the entry's, whatever it mentions. A TOML comment belongs to
/// whatever follows it, so taking an entry out of the parsed document
/// takes along the comment lines above it and a comment ending the line
/// before it. Those are the user's, and a rewrite that would lose one is
/// not made.
fn loses_a_comment(before: &str, after: &str, own: &[&str]) -> bool {
    let mut kept: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for line in after.lines() {
        *kept.entry(line.trim_end()).or_default() += 1;
    }
    before
        .lines()
        .map(str::trim_end)
        .filter(|line| {
            let Some(hash) = line.find('#') else {
                return false;
            };
            // Only what the line spells ahead of its comment is the
            // entry's: a comment that names it is still the user's.
            let code = &line[..hash];
            code.trim_start().is_empty() || !own.iter().any(|own| code.contains(own))
        })
        .any(|line| match kept.get_mut(line) {
            Some(count) if *count > 0 => {
                *count -= 1;
                false
            }
            _ => true,
        })
}

/// The strings of the TOML array `text` (`["a", "b"]`, in any layout);
/// `None` unless it is an array of strings.
fn array_strings(text: &str) -> Option<Vec<String>> {
    let value: Value = text.trim().parse().ok()?;
    value
        .as_array()?
        .iter()
        .map(|element| element.as_str().map(str::to_string))
        .collect()
}

/// The pyproject `text` with `[tool.uv] override-dependencies` back to what
/// it held before vendoring, for an array whose text is no longer the
/// recorded one but which holds the same requirements: a formatter spaced
/// its brackets, put one element per line or sorted it. `wrote` is the
/// array vendoring left and `original` the one it found (`None` when
/// vendoring added the key, which then goes). Only the elements vendoring
/// added are removed; the rest of the array keeps its layout. An array
/// already holding the `original` elements comes back unchanged. `None`
/// when it holds anything else (an edited requirement is the user's), or
/// when the removal [`loses_a_comment`].
fn restore_respelled_override(text: &str, wrote: &str, original: Option<&str>) -> Option<String> {
    let sorted = |mut strings: Vec<String>| {
        strings.sort();
        strings
    };
    let wrote = sorted(array_strings(wrote)?);
    let mut kept = match original {
        Some(original) => array_strings(original)?,
        None => Vec::new(),
    };
    let mut doc = text.parse::<DocumentMut>().ok()?;
    let uv = doc
        .get_mut("tool")?
        .as_table_like_mut()?
        .get_mut("uv")?
        .as_table_like_mut()?;
    let array = uv.get_mut("override-dependencies")?.as_array_mut()?;
    let held = sorted(
        array
            .iter()
            .map(|element| element.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()?,
    );
    if original.is_some() && held == sorted(kept.clone()) {
        return Some(text.to_string());
    }
    if held != wrote {
        return None;
    }
    let mut own: Vec<String> = Vec::new();
    for index in (0..array.len()).rev() {
        let element = array.get(index)?.as_str()?;
        if let Some(at) = kept.iter().position(|keep| keep == element) {
            kept.swap_remove(at);
            continue;
        }
        own.push(element.to_string());
        let removed = array.remove(index);
        // The brackets keep the spacing the outermost elements gave them.
        // Only spacing is handed over: a comment stays with the element it
        // was written by, or goes with the removed one and is then missed
        // by `loses_a_comment`.
        let spacing = |raw: Option<&toml_edit::RawString>| {
            raw.and_then(|raw| raw.as_str())
                .filter(|raw| !raw.contains('#'))
                .map(str::to_string)
        };
        if index == 0 {
            if let Some(first) = array.get_mut(0) {
                let own = spacing(first.decor().prefix());
                if let (Some(_), Some(prefix)) = (own, spacing(removed.decor().prefix())) {
                    first.decor_mut().set_prefix(prefix);
                }
            }
        }
        if index == array.len() {
            if let Some(last) = index.checked_sub(1).and_then(|last| array.get_mut(last)) {
                // A comment on the removed element's own line goes with
                // it; the line break before the bracket stays.
                let suffix = removed.decor().suffix().and_then(|raw| raw.as_str());
                let suffix = suffix.map(|raw| match raw.rfind('\n') {
                    Some(at) if raw.contains('#') => &raw[at..],
                    _ => raw,
                });
                if let Some(suffix) = suffix.filter(|raw| !raw.contains('#')) {
                    last.decor_mut().set_suffix(suffix);
                }
            }
        }
    }
    if original.is_none() {
        uv.remove("override-dependencies");
    }
    let rendered = preserve_each_line_ending(text, doc.to_string());
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    (!loses_a_comment(text, &rendered, &own)).then_some(rendered)
}

/// Whether a header for this `[tool.uv…]` table would be socket-patch's own
/// bytes once a key is added: the table is absent, or exists only
/// implicitly (no header of its own, just `[….<sub>]` sub-tables). A dotted
/// or explicit table already has the user's spelling and is never ours.
fn header_is_ours(item: Option<&Item>) -> bool {
    match item {
        None => true,
        Some(Item::Table(t)) => t.is_implicit() && !t.is_dotted(),
        Some(_) => false,
    }
}

/// The bytes of `[tool.uv] override-dependencies`' value in the pyproject
/// `text`, from its `[` to its `]`.
fn override_array_text(text: &str) -> Option<&str> {
    let doc = toml_edit::Document::parse(text).ok()?;
    let span = doc
        .get("tool")?
        .get("uv")?
        .get("override-dependencies")?
        .as_value()?
        .span()?;
    text.get(span)
}

/// The line of `new` that renders the added `fragment` (`key = value`),
/// including any dotted-key prefix toml_edit gave it, without its line
/// ending. Only lines absent from `old` count, so a user's identical line
/// is never mistaken for ours.
fn rendered_key_line(old: &str, new: &str, fragment: &str) -> Option<String> {
    // `str::lines` drops a trailing `\r` with the `\n`.
    let old_lines: std::collections::HashSet<&str> = old.lines().collect();
    new.lines()
        .find(|line| {
            line.strip_suffix(fragment)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
                && !old_lines.contains(line)
        })
        .map(str::to_string)
}

/// Walk/create the table chain, marking CREATED intermediates implicit so
/// they never render stray `[tool]` headers.
fn ensure_table<'a>(
    doc: &'a mut DocumentMut,
    path: &[&str],
) -> Result<&'a mut Table, (&'static str, String)> {
    let mut table: &mut Table = doc.as_table_mut();
    for key in path {
        table = crate::utils::toml_edit_ext::ensure_table(table, key, true)
            .map_err(|_| not_a_standard_table(path))?;
    }
    Ok(table)
}

/// Read-only twin of [`ensure_table`] for the preflight: every link of
/// `path` that exists must be a standard (header or dotted-key) table, the
/// only shape `ensure_table` can add keys to. A missing link is fine:
/// `ensure_table` creates it.
fn check_standard_tables(doc: &DocumentMut, path: &[&str]) -> Result<(), (&'static str, String)> {
    let mut table: &Table = doc.as_table();
    for key in path {
        match table.get(key) {
            None => return Ok(()),
            Some(item) => {
                table = item.as_table().ok_or_else(|| not_a_standard_table(path))?;
            }
        }
    }
    Ok(())
}

fn not_a_standard_table(path: &[&str]) -> (&'static str, String) {
    (
        "pypi_uv_lock_parse_failed",
        format!(
            "pyproject.toml [{}] is not a standard table",
            path.join(".")
        ),
    )
}

/// Whether the lock has a root `[[package]]` (source virtual/editable `.`).
fn lock_has_root_package(lock: &DocumentMut) -> bool {
    lock.get("package")
        .and_then(Item::as_array_of_tables)
        .is_some_and(|pkgs| {
            pkgs.iter().any(|t| {
                t.get("source")
                    .and_then(Item::as_inline_table)
                    .is_some_and(|source| {
                        ["virtual", "editable"]
                            .iter()
                            .any(|k| source.get(k).and_then(Value::as_str) == Some("."))
                    })
            })
        })
}

fn unit_has_name(lines: &[&str], canon: &str) -> bool {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("name = "))
        .map(|r| r.trim().trim_matches('"'))
        == Some(canon)
}

fn unit_is_root(lines: &[&str]) -> bool {
    lines.iter().any(|l| {
        l.starts_with("source = {")
            && (l.contains("virtual = \".\"") || l.contains("editable = \".\""))
    })
}

/// Rewrite the target `[[package]]` unit to the path-wheel shape proven by
/// the fixtures: `source = { path = ... }`, `sdist` dropped, `wheels` becomes
/// the single `{ filename, hash }` element. The `version` line stays the
/// lock's own: [`check_target_guards`] admits only a patch for the release
/// it names. `metadata_block`, when present, is the reconstructed
/// `[package.metadata]` section a path source needs (registry packages omit
/// it — see [`wheel_metadata_block`]); it is appended after the unit so the
/// whole rewrite stays inside the single `uv_lock_package` wiring record and
/// reverts as one byte-exact fragment. Returns `(old_unit, new_unit)`
/// verbatim for the wiring record.
fn rewrite_target_package_unit(
    lock_text: &str,
    canon: &str,
    rel_wheel: &str,
    wheel_file_name: &str,
    wheel_sha256_hex: &str,
    metadata_block: Option<&str>,
) -> Result<(String, String), (&'static str, String)> {
    let nl = terminator(lock_text);
    let span = find_unit_span(lock_text, |lines| unit_has_name(lines, canon)).ok_or_else(|| {
        (
            "pypi_uv_lock_package_missing",
            format!("uv.lock has no [[package]] entry for {canon}"),
        )
    })?;
    // `find_unit_span` ends at the last line's content, which in a CRLF lock
    // is its trailing `\r`; keep the fragment CR-free at both ends so the
    // rebuilt unit splices back in front of the same `\r\n`.
    let old_unit = lock_text[span].trim_end_matches('\r').to_string();
    let unit: Vec<&str> = old_unit.lines().collect();
    let wheels_lines = if wheel_file_name.ends_with(".whl") {
        vec![
            "wheels = [".to_string(),
            format!(
                "    {{ filename = \"{wheel_file_name}\", hash = \"sha256:{wheel_sha256_hex}\" }},"
            ),
            "]".to_string(),
        ]
    } else {
        vec![format!(
            "sdist = {{ hash = \"sha256:{wheel_sha256_hex}\" }}"
        )]
    };

    let mut out: Vec<String> = Vec::new();
    let mut wheels_done = false;
    let mut i = 0;
    while i < unit.len() {
        let line = unit[i];
        if line.starts_with("source = ") {
            out.push(format!("source = {{ path = \"{rel_wheel}\" }}"));
        } else if line.starts_with("sdist = ") {
            // dropped: a path-wheel source has no sdist (fixture-pinned)
        } else if line.starts_with("wheels = [") {
            out.extend(wheels_lines.iter().cloned());
            wheels_done = true;
            if !line.trim_end().ends_with(']') {
                // skip the original multi-line array body + closing bracket
                while i + 1 < unit.len() && unit[i + 1].trim() != "]" {
                    i += 1;
                }
                i += 1;
            }
        } else {
            out.push(line.to_string());
        }
        i += 1;
    }
    if !wheels_done {
        // sdist-only lock entry: add the wheels array at the end of the
        // [[package]] table itself, before any [package.*] sub-table.
        let mut pos = out
            .iter()
            .position(|l| l.starts_with("[package."))
            .unwrap_or(out.len());
        while pos > 0 && out[pos - 1].trim().is_empty() {
            pos -= 1;
        }
        out.splice(pos..pos, wheels_lines.iter().cloned());
    }
    let mut new_unit = out.join(nl);
    if let Some(block) = metadata_block {
        // uv emits [package.metadata] as a sub-table after the [[package]]
        // body, separated by one blank line (fixture shape: `]\n\n[package…`).
        // The block is rendered LF; re-terminate it for a CRLF lock.
        new_unit.push_str(nl);
        new_unit.push_str(nl);
        if nl == "\n" {
            new_unit.push_str(block);
        } else {
            new_unit.push_str(&block.replace('\n', nl));
        }
    }
    Ok((old_unit, new_unit))
}

/// One planned root-metadata entry rewrite: the absolute byte span plus the
/// verbatim old/new fragment texts, the captured specifier, and the wiring
/// record kind (`uv_lock_requires_dist` / `uv_lock_requires_dev`).
struct RequiresDistEdit {
    span: Range<usize>,
    old_entry: String,
    new_entry: String,
    specifier: Option<String>,
    kind: &'static str,
}

/// Find + transform EVERY root-package metadata entry for `canon`: each
/// matching element of the `[package.metadata]` `requires-dist` array
/// (project.dependencies / optional-dependencies — a package in both has
/// TWO entries, the extra's with `marker = "extra == '…'"`) AND each
/// `[package.metadata.requires-dev]` group array (PEP 735
/// `[dependency-groups]` and the legacy `[tool.uv] dev-dependencies` — uv
/// records those there, never in requires-dist). uv rewrites ALL of them to
/// the path shape when a source applies (verified against uv 0.11.19 and
/// 0.12.15), so one left with its specifier keeps `--locked` red. Each
/// entry: `{ name = "x", specifier = "==v" }` → `{ name = "x", path =
/// "<rel>" }` (uv DROPS the specifier for path sources — recorded for
/// revert). Returns absolute byte spans, ascending and non-overlapping, so
/// the caller splices by range, never by string search (a bare `{ name = "x"
/// }` entry would collide with `dependencies` arrays elsewhere in the lock).
/// Each requires-dist element is its own edit (one wiring record per
/// element); a requires-dev fragment spans the whole `<group> = […]` line
/// with every matching element rewritten, so identically-pinned groups stay
/// distinguishable when revert matches fragments by text.
fn rewrite_root_metadata_entries(
    lock_text: &str,
    canon: &str,
    rel_wheel: &str,
) -> Result<Vec<RequiresDistEdit>, (&'static str, String)> {
    let unit_span = find_unit_span(lock_text, unit_is_root).ok_or_else(|| {
        (
            "pypi_uv_lock_root_missing",
            "uv.lock has no root [[package]] (source virtual/editable \".\")".to_string(),
        )
    })?;
    let unit_start = unit_span.start;
    let unit_text = &lock_text[unit_span];
    // uv 0.2.35 and 0.2.36 — the first `[[package]]`-grammar releases — wrote
    // no `[package.metadata]` at all (it arrived in 0.2.37). There is no
    // requires-dist entry to repoint and nothing for `--locked` to compare;
    // the package unit's source plus the pyproject `[tool.uv.sources]` entry
    // carry the redirect alone. A lock that HAS metadata but lacks the entry
    // is a stale lock and still refuses below.
    //
    // "No metadata" means neither the bare header NOR any `[package.metadata.`
    // sub-table: `"[package.metadata.requires-dev]".contains("[package.metadata]")`
    // is false (`.` vs `]`), so keying on the bare header alone would
    // silently skip the requires-dev repoint should a uv release ever omit
    // the empty header line — a stale specifier with no refusal.
    if !unit_text.contains("[package.metadata]") && !unit_text.contains("[package.metadata.") {
        return Ok(Vec::new());
    }
    let needle = format!("name = \"{canon}\"");
    let mut edits: Vec<RequiresDistEdit> = Vec::new();

    // requires-dist lives in [package.metadata], always AHEAD of the
    // requires-dev sub-table — bound the search so a dev group literally
    // named "requires-dist" can never masquerade as the real key.
    let dev_hdr = unit_text.find("[package.metadata.requires-dev]");
    let dist_scan = &unit_text[..dev_hdr.unwrap_or(unit_text.len())];
    if let Some(rd_rel) = dist_scan.find("requires-dist = [") {
        let arr_open = rd_rel + "requires-dist = ".len();
        let arr_end = balanced_span(unit_text, arr_open).ok_or_else(|| {
            (
                "pypi_uv_lock_parse_failed",
                "uv.lock requires-dist array is unbalanced".to_string(),
            )
        })?;
        let array_text = &unit_text[arr_open..arr_end];
        for (s, e) in top_level_brace_groups(array_text) {
            let entry = &array_text[s..e];
            if !entry.contains(&needle) {
                continue;
            }
            let (new_entry, specifier) = path_source_entry(entry, rel_wheel);
            // No early exit: a package in both project.dependencies and an
            // optional-dependencies extra has TWO entries here (the second
            // carries `marker = "extra == '…'"`) and uv repoints both; one
            // left with its specifier keeps `--locked` red.
            edits.push(RequiresDistEdit {
                span: (unit_start + arr_open + s)..(unit_start + arr_open + e),
                old_entry: entry.to_string(),
                new_entry,
                specifier,
                kind: "uv_lock_requires_dist",
            });
        }
    }

    if let Some(hdr_rel) = dev_hdr {
        // Section spans from after the header to the next sub-table header
        // (group array elements are indented, so a line-leading `[` is
        // always a header).
        let sect_start = hdr_rel + "[package.metadata.requires-dev]".len();
        let sect_end = unit_text[sect_start..]
            .find("\n[")
            .map(|i| sect_start + i + 1)
            .unwrap_or(unit_text.len());
        let mut cursor = sect_start;
        while let Some(open_rel) = unit_text[cursor..sect_end].find('[') {
            let arr_open = cursor + open_rel;
            let arr_end = balanced_span(unit_text, arr_open).ok_or_else(|| {
                (
                    "pypi_uv_lock_parse_failed",
                    "uv.lock [package.metadata.requires-dev] array is unbalanced".to_string(),
                )
            })?;
            let array_text = &unit_text[arr_open..arr_end];
            // Rebuild the whole group array with EVERY matching element
            // repointed (a group may name the package twice under different
            // markers), so one group is always one non-overlapping edit.
            let mut new_array = String::with_capacity(array_text.len());
            let mut last = 0;
            let mut specifier: Option<String> = None;
            let mut matched = false;
            for (s, e) in top_level_brace_groups(array_text) {
                let entry = &array_text[s..e];
                if !entry.contains(&needle) {
                    continue;
                }
                let (new_entry, spec) = path_source_entry(entry, rel_wheel);
                if specifier.is_none() {
                    specifier = spec;
                }
                new_array.push_str(&array_text[last..s]);
                new_array.push_str(&new_entry);
                last = e;
                matched = true;
            }
            if matched {
                new_array.push_str(&array_text[last..]);
                // Fragment from the group key so revert's text match can't
                // confuse two groups pinning the same entry.
                let key_start = unit_text[..arr_open].rfind('\n').map_or(0, |i| i + 1);
                edits.push(RequiresDistEdit {
                    span: (unit_start + key_start)..(unit_start + arr_end),
                    old_entry: unit_text[key_start..arr_end].to_string(),
                    new_entry: format!("{}{}", &unit_text[key_start..arr_open], new_array),
                    specifier,
                    kind: "uv_lock_requires_dev",
                });
            }
            cursor = arr_end;
        }
    }

    if edits.is_empty() {
        return Err((
            "pypi_uv_lock_package_missing",
            format!(
                "uv.lock root [package.metadata] has no requires-dist or requires-dev entry \
                 for {canon}; run `uv lock` first"
            ),
        ));
    }
    Ok(edits)
}

/// Find + transform every `[manifest] constraints` / `build-constraints`
/// element naming `canon` (`[tool.uv] constraint-dependencies` /
/// `build-constraint-dependencies`). uv >= 0.5.6 re-serializes a sourced
/// package's element as `{ name, path }` (specifier dropped — uv 0.12.15
/// ground truth), so an element left with its specifier keeps `uv lock
/// --check` / `uv sync --locked` at exit 2 and a plain sync churns the
/// lock. One edit per key, spanning the whole `<key> = […]` line with every
/// matching element rewritten: the key prefix keeps revert's text match from
/// confusing the element with a byte-identical requires-dist one. A lock
/// without `[manifest]` or without the keys yields no edits (most locks).
fn rewrite_manifest_constraints(
    lock_text: &str,
    canon: &str,
    rel_wheel: &str,
) -> Result<Vec<RequiresDistEdit>, (&'static str, String)> {
    let index = line_index(lock_text);
    let Some(h) = index.iter().position(|(_, l)| l.trim_end() == "[manifest]") else {
        return Ok(Vec::new());
    };
    // Section spans until the next top-level header.
    let section_end_line = index[h + 1..]
        .iter()
        .position(|(_, l)| l.starts_with('['))
        .map(|i| h + 1 + i)
        .unwrap_or(index.len());
    let section_start = index[h].0;
    let section_end = index
        .get(section_end_line)
        .map(|(off, _)| *off)
        .unwrap_or(lock_text.len());
    let section = &lock_text[section_start..section_end];
    let needle = format!("name = \"{canon}\"");
    let mut edits: Vec<RequiresDistEdit> = Vec::new();

    for key in ["constraints", "build-constraints"] {
        let prefix = format!("{key} = [");
        // Keys sit at line start, so `constraints = [` can never match inside
        // `build-constraints = [`.
        let Some(line_off) = line_index(section)
            .iter()
            .find(|(_, l)| l.starts_with(&prefix))
            .map(|(off, _)| *off)
        else {
            continue;
        };
        let arr_open = line_off + prefix.len() - 1;
        let arr_end = balanced_span(section, arr_open).ok_or_else(|| {
            (
                "pypi_uv_lock_parse_failed",
                format!("uv.lock [manifest] {key} array is unbalanced"),
            )
        })?;
        let array_text = &section[arr_open..arr_end];
        let mut new_array = String::with_capacity(array_text.len());
        let mut last = 0;
        let mut specifier: Option<String> = None;
        let mut matched = false;
        for (s, e) in top_level_brace_groups(array_text) {
            let entry = &array_text[s..e];
            if !entry.contains(&needle) {
                continue;
            }
            let (new_entry, spec) = path_source_entry(entry, rel_wheel);
            if specifier.is_none() {
                specifier = spec;
            }
            new_array.push_str(&array_text[last..s]);
            new_array.push_str(&new_entry);
            last = e;
            matched = true;
        }
        if !matched {
            continue;
        }
        new_array.push_str(&array_text[last..]);
        edits.push(RequiresDistEdit {
            span: (section_start + line_off)..(section_start + arr_end),
            old_entry: section[line_off..arr_end].to_string(),
            new_entry: format!("{}{}", &section[line_off..arr_open], new_array),
            specifier,
            kind: "uv_lock_manifest_constraints",
        });
    }
    Ok(edits)
}

/// Build the path-source requires-dist entry from the registry one: keep
/// every other key (extras, markers) in place, drop `specifier`, append
/// `path` — matching uv's own serialization of a sources-path dep.
fn path_source_entry(old_entry: &str, rel_wheel: &str) -> (String, Option<String>) {
    let inner = old_entry
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}');
    let mut kvs: Vec<String> = Vec::new();
    let mut specifier = None;
    for part in split_top_level_commas(inner) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(value) = part.strip_prefix("specifier = ") {
            specifier = Some(value.trim().trim_matches('"').to_string());
            continue;
        }
        kvs.push(part.to_string());
    }
    kvs.push(format!("path = \"{rel_wheel}\""));
    (format!("{{ {} }}", kvs.join(", ")), specifier)
}

/// Add/extend the lock `[manifest] overrides` for a transitive override.
/// Returns the wiring record and the new lock text.
fn add_manifest_override(
    lock_text: &str,
    canon: &str,
    rel_wheel: &str,
) -> Result<(WiringRecord, String), (&'static str, String)> {
    let element = format!("{{ name = \"{canon}\", path = \"{rel_wheel}\" }}");
    // Every created/spliced fragment is built with the lock's own terminator
    // (revert removes `{new}{nl}` / `{new}{nl}{nl}` with the same detection).
    let nl = terminator(lock_text);
    let index = line_index(lock_text);
    let manifest_line = index.iter().position(|(_, l)| l.trim_end() == "[manifest]");

    let Some(h) = manifest_line else {
        // No [manifest] yet: create it between the lock header and the first
        // [[package]] (where uv itself emits it — fixture-pinned).
        let first_pkg = index
            .iter()
            .find(|(_, l)| l.trim_end() == "[[package]]")
            .map(|(off, _)| *off)
            .ok_or_else(|| {
                (
                    "pypi_uv_lock_parse_failed",
                    "uv.lock has no [[package]] entries".to_string(),
                )
            })?;
        let section = format!("[manifest]{nl}overrides = [{element}]");
        let mut text = lock_text.to_string();
        text.insert_str(first_pkg, &format!("{section}{nl}{nl}"));
        return Ok((
            record(
                "uv.lock",
                "uv_lock_manifest_overrides",
                WiringAction::Added,
                canon,
                None,
                section,
            ),
            text,
        ));
    };

    // Section spans until the next top-level header.
    let section_end_line = index[h + 1..]
        .iter()
        .position(|(_, l)| l.starts_with('['))
        .map(|i| h + 1 + i)
        .unwrap_or(index.len());
    let section_start = index[h].0;
    let section_end = index
        .get(section_end_line)
        .map(|(off, _)| *off)
        .unwrap_or(lock_text.len());
    let section_text = &lock_text[section_start..section_end];

    if let Some(ov_rel) = section_text.find("overrides = [") {
        let arr_open = ov_rel + "overrides = ".len();
        let arr_end = balanced_span(section_text, arr_open).ok_or_else(|| {
            (
                "pypi_uv_lock_parse_failed",
                "uv.lock [manifest] overrides array is unbalanced".to_string(),
            )
        })?;
        let old_array = &section_text[arr_open..arr_end];
        let new_array = if old_array.contains('\n') {
            // multi-line: add an indented element before the closing bracket
            let body = &old_array[..old_array.rfind(']').unwrap_or(old_array.len())];
            format!("{body}    {element},{nl}]")
        } else if old_array[1..old_array.len() - 1].trim().is_empty() {
            // `overrides = []` (hand-edited; uv omits the key when empty):
            // no existing element to comma-separate from
            format!("[{element}]")
        } else {
            format!("{}, {element}]", &old_array[..old_array.len() - 1])
        };
        let mut text = lock_text.to_string();
        text.replace_range(
            (section_start + arr_open)..(section_start + arr_end),
            &new_array,
        );
        return Ok((
            record(
                "uv.lock",
                "uv_lock_manifest_overrides",
                WiringAction::Rewritten,
                canon,
                Some(old_array.to_string()),
                new_array,
            ),
            text,
        ));
    }

    // [manifest] exists (e.g. members) but has no overrides yet: add the key
    // right under the header.
    let line = format!("overrides = [{element}]");
    let insert_at = index
        .get(h + 1)
        .map(|(off, _)| *off)
        .unwrap_or(lock_text.len());
    let mut text = lock_text.to_string();
    text.insert_str(insert_at, &format!("{line}{nl}"));
    Ok((
        record(
            "uv.lock",
            "uv_lock_manifest_overrides",
            WiringAction::Added,
            canon,
            None,
            line,
        ),
        text,
    ))
}

// ── path-source [package.metadata] reconstruction ──────────────────────────

/// One `requires-dist` dependency parsed from a wheel's core METADATA, in the
/// pieces uv serializes into an inline table.
#[derive(Debug, PartialEq, Eq)]
struct MetaDep {
    /// PEP 503-canonical distribution name.
    name: String,
    /// PEP 685-canonical extras (`requests[socks]` → `["socks"]`).
    extras: Vec<String>,
    /// Version specifier with whitespace stripped, parens removed (`None` when
    /// the requirement pins no version).
    specifier: Option<String>,
    /// Environment marker verbatim from METADATA (`None` when unconditional).
    marker: Option<String>,
}

/// Read the vendored wheel's core METADATA and render the
/// `[package.metadata]` block a uv path source needs. `Ok(None)` when the
/// wheel can't be read, has no `*.dist-info/METADATA`, or (like `six`)
/// declares no requires-dist / provides-extras — uv omits the block in that
/// case too, so the fixtures that pass no block stay byte-exact. `Err(why)`
/// when it declares dependency metadata a uv lock cannot hold
/// ([`render_package_metadata_block`]).
pub(super) async fn wheel_metadata_block(wheel_path: &Path) -> Result<Option<String>, String> {
    let Ok(bytes) = tokio::fs::read(wheel_path).await else {
        return Ok(None);
    };
    let name = wheel_path.to_string_lossy();
    let text = if name.ends_with(".whl") {
        wheel_metadata_text(&bytes)
    } else {
        super::pypi_distribution::read_members(&bytes, &name)
            .ok()
            .and_then(|mut members| members.remove("PKG-INFO"))
            .filter(|metadata| metadata.len() as u64 <= MAX_WHEEL_METADATA_BYTES)
            .and_then(|metadata| String::from_utf8(metadata).ok())
    };
    match text {
        Some(text) => render_package_metadata_block(&text),
        None => Ok(None),
    }
}

/// Extract the top-level `*.dist-info/METADATA` text from a wheel zip.
pub(super) fn wheel_metadata_text(bytes: &[u8]) -> Option<String> {
    use std::io::Read as _;
    let mut archive = crate::utils::zip_entry::package_archive(std::io::Cursor::new(bytes)).ok()?;
    let mut metadata_name: Option<String> = None;
    for i in 0..archive.len() {
        let entry = archive.by_index(i).ok()?;
        // A name the reader cannot decode is not the metadata's.
        let Ok(name) = entry.name() else { continue };
        // A wheel's metadata lives at `<dist>-<ver>.dist-info/METADATA`, one
        // level below the root — never nested inside another directory.
        if let Some(stem) = name.strip_suffix("/METADATA") {
            if stem.ends_with(".dist-info") && !stem.contains('/') {
                metadata_name = Some(name.to_string());
                break;
            }
        }
    }
    let metadata_name = metadata_name?;
    let entry = crate::utils::zip_entry::by_exact_name(&mut archive, &metadata_name).ok()?;
    if entry.size() > MAX_WHEEL_METADATA_BYTES {
        return None;
    }
    let mut text = String::new();
    entry
        .take(MAX_WHEEL_METADATA_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= MAX_WHEEL_METADATA_BYTES).then_some(text)
}

/// Collect the `Requires-Dist` / `Provides-Extra` header values from a wheel's
/// core METADATA. Only the header block (up to the first blank line) is
/// scanned, so a `Requires-Dist:` line quoted inside the long-description body
/// can never be mistaken for a real requirement.
fn parse_core_metadata_fields(text: &str) -> (Vec<String>, Vec<String>) {
    let mut requires_dist = Vec::new();
    let mut provides_extra = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break; // end of the RFC822 header block
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue; // folded continuation (never used for these fields)
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("Requires-Dist") {
            requires_dist.push(value.to_string());
        } else if name.eq_ignore_ascii_case("Provides-Extra") {
            provides_extra.push(value.to_string());
        }
    }
    (requires_dist, provides_extra)
}

/// Parse one PEP 508 `Requires-Dist` value into its uv inline-table pieces.
/// `Err(why)` when it is not a requirement a lock entry can record as
/// `{ name, extras, marker, specifier }`. uv parses each of those strings
/// again when it loads the lock, so a piece that is not what its key holds
/// (a specifier that is no PEP 440 specifier, an extra that is no name)
/// would leave a lock no uv command can read.
fn parse_requires_dist(raw: &str) -> Result<MetaDep, String> {
    let raw = raw.trim();
    let (req, marker) = match raw.split_once(';') {
        Some((r, m)) => (r.trim(), Some(m.trim().to_string())),
        None => (raw, None),
    };
    let marker = marker.filter(|m| !m.is_empty());
    // No PEP 508 marker holds one, quoted or not.
    if marker
        .as_deref()
        .is_some_and(|m| m.chars().any(char::is_control))
    {
        return Err("has a control character in its environment marker".to_string());
    }

    let name_end = req
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        .unwrap_or(req.len());
    if !is_pep508_identifier(&req[..name_end]) {
        return Err("does not start with a distribution name".to_string());
    }
    let name = canonicalize_pypi_name(&req[..name_end]);
    let mut rest = req[name_end..].trim_start();

    let mut extras = Vec::new();
    if let Some(after_open) = rest.strip_prefix('[') {
        let close = after_open.find(']').ok_or("has an unclosed extras list")?;
        for extra in after_open[..close]
            .split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            if !is_pep508_identifier(extra) {
                return Err("names an extra that is not a PEP 508 identifier".to_string());
            }
            extras.push(canonicalize_pypi_name(extra));
        }
        rest = after_open[close + 1..].trim_start();
    }

    // A PEP 508 direct reference (`name @ https://…`) has no PEP 440
    // specifier form: uv records it as a source, which this reconstruction
    // does not write.
    if rest.starts_with('@') {
        return Err(
            "is a direct reference, which a lock entry records as a source rather than a \
             specifier"
                .to_string(),
        );
    }

    // The version specifier may be wrapped in parens (older METADATA style,
    // e.g. `six (>=1.5)`); strip them, then drop all interior whitespace
    // (uv serializes specifiers compactly).
    let mut spec = rest.trim();
    if let Some(inner) = spec.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        spec = inner.trim();
    }
    let specifier: Option<String> =
        (!spec.is_empty()).then(|| spec.chars().filter(|c| !c.is_whitespace()).collect());
    if specifier
        .as_deref()
        .is_some_and(|s| !is_pep440_specifier(s))
    {
        return Err("has a version specifier that is not a PEP 440 specifier".to_string());
    }

    Ok(MetaDep {
        name,
        extras,
        specifier,
        marker,
    })
}

/// Whether `text` is a PEP 508 identifier (a distribution or extra name):
/// ASCII letters and digits, with `.`, `-` and `_` only between them.
fn is_pep508_identifier(text: &str) -> bool {
    let alphanumeric = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    alphanumeric(text.chars().next())
        && alphanumeric(text.chars().next_back())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Whether the whitespace-free `specifier` is a PEP 440 specifier set as uv
/// loads one from a lock (checked against uv 0.11.19, which fails to parse
/// the whole lock on any other): comma-separated `<operator><version>`
/// clauses, no empty one, each version a valid one, `===` included. A
/// trailing `.*` goes with `==` / `!=` on a plain release, a local label
/// (`+…`) with the equality operators, and `~=` wants two release segments.
fn is_pep440_specifier(specifier: &str) -> bool {
    specifier.split(',').all(|clause| {
        // The longer operator of each pair first.
        let Some((op, version)) = ["===", "~=", "==", "!=", "<=", ">=", "<", ">"]
            .iter()
            .find_map(|op| Some((*op, clause.strip_prefix(op)?)))
        else {
            return false;
        };
        let (version, wildcard) = match version.strip_suffix(".*") {
            Some(prefix) => (prefix, true),
            None => (version, false),
        };
        let Some(normal) = crate::utils::pep440::normalize(version) else {
            return false;
        };
        // `[N!]release[pre][.post][.dev][+local]`, the release first.
        let after_epoch = normal.split_once('!').map_or(normal.as_str(), |(_, v)| v);
        let release = after_epoch
            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .next()
            .unwrap_or_default()
            .trim_end_matches('.');
        let local = normal.contains('+');
        match op {
            "==" | "!=" => !wildcard || release == after_epoch,
            "===" => !wildcard,
            "~=" => !wildcard && !local && release.contains('.'),
            _ => !wildcard && !local,
        }
    })
}

/// Escape a string for a TOML basic (double-quoted) string.
fn toml_basic_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `text` as the TOML basic string (`"…"`) every string of a uv lock is,
/// or `None` when that spelling does not hold it. toml_edit reads the
/// spelling back, so the value is `text` and nothing else. Left to choose,
/// toml_edit spells a string holding a double quote as a literal (`'…'`)
/// or `"""` string: a marker the wheel wrote with double quotes would come
/// out as no uv lock spells one, and unlike the entries already wired.
fn toml_basic_string(text: &str) -> Option<Value> {
    let value: Value = format!("\"{}\"", toml_basic_escape(text)).parse().ok()?;
    (value.as_str() == Some(text)).then_some(value)
}

/// One parsed dependency as a uv `requires-dist` inline table
/// (`{ name = …, extras = […], marker = "…", specifier = "…" }`, key order
/// matching uv's serializer). `None` when a piece has no basic-string
/// spelling.
fn requires_dist_entry(dep: &MetaDep) -> Option<toml_edit::InlineTable> {
    let mut entry = toml_edit::InlineTable::new();
    entry.insert("name", toml_basic_string(&dep.name)?);
    if !dep.extras.is_empty() {
        let mut extras = toml_edit::Array::new();
        for extra in &dep.extras {
            extras.push(toml_basic_string(extra)?);
        }
        entry.insert("extras", Value::Array(extras));
    }
    if let Some(marker) = &dep.marker {
        entry.insert("marker", toml_basic_string(marker)?);
    }
    if let Some(specifier) = &dep.specifier {
        entry.insert("specifier", toml_basic_string(specifier)?);
    }
    Some(entry)
}

/// Reconstruct uv's `[package.metadata]` block for a path source from its
/// wheel core METADATA text: the block (no leading/trailing newline), or
/// `Ok(None)` when there is nothing to record (no requires-dist AND no
/// provides-extras).
///
/// The values are the wheel's own text, so every one is built as a TOML
/// value: whatever it holds, it is one string in the lock and never
/// syntax. `Err(why)` names the first `Requires-Dist` / `Provides-Extra`
/// line a lock entry cannot hold ([`parse_requires_dist`]); the caller
/// refuses the wheel instead of wiring a lock uv could not load.
pub(super) fn render_package_metadata_block(metadata_text: &str) -> Result<Option<String>, String> {
    let (requires_raw, provides_raw) = parse_core_metadata_fields(metadata_text);
    if requires_raw.is_empty() && provides_raw.is_empty() {
        return Ok(None);
    }
    let unrepresentable = |field: &str, raw: &str, why: &str| {
        let shown: String = raw.chars().take(120).collect();
        format!("{field} `{}` {why}", terminal_safe(&shown))
    };

    let mut requires = toml_edit::Array::new();
    for raw in &requires_raw {
        let entry = parse_requires_dist(raw)
            .and_then(|dep| {
                requires_dist_entry(&dep).ok_or_else(|| "does not spell as TOML".to_string())
            })
            .map_err(|why| unrepresentable("Requires-Dist", raw, &why))?;
        requires.push(entry);
    }
    // uv keeps one entry on the key's line and gives several a line each.
    if requires.len() > 1 {
        for entry in requires.iter_mut() {
            entry.decor_mut().set_prefix("\n    ");
        }
        requires.set_trailing_comma(true);
        requires.set_trailing("\n");
    }
    let mut metadata = DocumentMut::new();
    metadata.insert("requires-dist", Item::Value(Value::Array(requires)));

    if !provides_raw.is_empty() {
        let mut provides = toml_edit::Array::new();
        for raw in &provides_raw {
            let extra = Some(raw.as_str())
                .filter(|extra| is_pep508_identifier(extra))
                .and_then(|extra| toml_basic_string(&canonicalize_pypi_name(extra)))
                .ok_or_else(|| {
                    unrepresentable("Provides-Extra", raw, "is not a PEP 508 identifier")
                })?;
            provides.push(extra);
        }
        metadata.insert("provides-extras", Item::Value(Value::Array(provides)));
    }

    Ok(Some(format!(
        "[package.metadata]\n{}",
        metadata.to_string().trim_end()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vendor::state::VendorArtifact;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const REL_WHEEL: &str =
        ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl";
    const WHEEL_NAME: &str = "six-1.16.0-py2.py3-none-any.whl";
    const WHEEL_SHA: &str = "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254";

    // ── fixture constants ──────────────────────────────────────────────
    // Byte-exact copies of uv-generated output (uv 0.11.19, 2026-06-09;
    // captured during the phase-0 spike, not committed). These constants are
    // the source of truth.

    const DIRECT_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]
"#;

    const DIRECT_PATH_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    const DIRECT_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", specifier = "==1.16.0" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const DIRECT_PATH_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]

[[package]]
name = "six"
version = "1.16.0"
source = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
wheels = [
    { filename = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" },
]
"#;

    const TRANSITIVE_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["python-dateutil==2.8.2"]
"#;

    const OVERRIDE_TRANSITIVE_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["python-dateutil==2.8.2"]

[tool.uv]
override-dependencies = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    const TRANSITIVE_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "python-dateutil" },
]

[package.metadata]
requires-dist = [{ name = "python-dateutil", specifier = "==2.8.2" }]

[[package]]
name = "python-dateutil"
version = "2.8.2"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "six" },
]
sdist = { url = "https://files.pythonhosted.org/packages/4c/c4/13b4776ea2d76c115c1d1b84579f3764ee6d57204f6be27119f13a61d0a9/python-dateutil-2.8.2.tar.gz", hash = "sha256:0123cacc1627ae19ddf3c27a5de5bd67ee4586fbdd6440d9748f8abb483d3e86", size = 357324, upload-time = "2021-07-14T08:19:19.783Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/36/7a/87837f39d0296e723bb9b62bbb257d0355c7f6128853c78955f57342a56d/python_dateutil-2.8.2-py2.py3-none-any.whl", hash = "sha256:961d03dc3453ebbc59dbdea9e4e11c5651520a876d0f4db161e8674aae935da9", size = 247702, upload-time = "2021-07-14T08:19:18.161Z" },
]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const OVERRIDE_TRANSITIVE_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[manifest]
overrides = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "python-dateutil" },
]

[package.metadata]
requires-dist = [{ name = "python-dateutil", specifier = "==2.8.2" }]

[[package]]
name = "python-dateutil"
version = "2.8.2"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "six" },
]
sdist = { url = "https://files.pythonhosted.org/packages/4c/c4/13b4776ea2d76c115c1d1b84579f3764ee6d57204f6be27119f13a61d0a9/python-dateutil-2.8.2.tar.gz", hash = "sha256:0123cacc1627ae19ddf3c27a5de5bd67ee4586fbdd6440d9748f8abb483d3e86", size = 357324, upload-time = "2021-07-14T08:19:19.783Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/36/7a/87837f39d0296e723bb9b62bbb257d0355c7f6128853c78955f57342a56d/python_dateutil-2.8.2-py2.py3-none-any.whl", hash = "sha256:961d03dc3453ebbc59dbdea9e4e11c5651520a876d0f4db161e8674aae935da9", size = 247702, upload-time = "2021-07-14T08:19:18.161Z" },
]

[[package]]
name = "six"
version = "1.16.0"
source = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
wheels = [
    { filename = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" },
]
"#;

    async fn write_pair(pyproject: &str, lock: &str) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::write(tmp.path().join("pyproject.toml"), pyproject)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), lock)
            .await
            .unwrap();
        tmp
    }

    async fn read_pair(root: &Path) -> (String, String) {
        (
            tokio::fs::read_to_string(root.join("pyproject.toml"))
                .await
                .unwrap(),
            tokio::fs::read_to_string(root.join("uv.lock"))
                .await
                .unwrap(),
        )
    }

    fn entry_for(wiring: Vec<WiringRecord>, meta: UvMeta) -> VendorEntry {
        VendorEntry {
            flavor: Some("uv".into()),
            uv: Some(meta),
            ..VendorEntry::new(
                "pypi".into(),
                "pkg:pypi/six@1.16.0".into(),
                UUID.into(),
                VendorArtifact {
                    yarn_berry10c0: None,
                    path: REL_WHEEL.into(),
                    sha256: WHEEL_SHA.into(),
                    size: Some(11053),
                    platform_locked: None,
                    file_inventory: None,
                },
                wiring,
            )
        }
    }

    /// The wired-pair pin reader the in-sync rebuild guard falls back to
    /// when the state.json ledger has no entry: the lock's rewritten
    /// `[[package]]` unit yields (wheel path, sha256); a registry-shaped
    /// lock, or a foreign uuid, yields None (the guard then stays off rather
    /// than guessing).
    #[tokio::test]
    async fn wired_pin_reads_the_wired_pair() {
        let tmp = write_pair(DIRECT_PATH_PYPROJECT, DIRECT_PATH_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            wired_pin(&p, "six", UUID),
            Some((REL_WHEEL.to_string(), WHEEL_SHA.to_string()))
        );
        assert_eq!(
            wired_pin(&p, "six", "00000000-0000-4000-8000-000000000000"),
            None,
            "a foreign patch uuid pins nothing of ours"
        );
        let tmp2 = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p2 = load_uv_project(tmp2.path()).await.unwrap();
        assert_eq!(
            wired_pin(&p2, "six", UUID),
            None,
            "a registry-shaped lock pins nothing of ours"
        );
    }

    /// A server sdist is wired with `sdist = { hash }` instead of a wheels
    /// array; the guard's fallback reads that pin too.
    #[tokio::test]
    async fn wired_pin_reads_a_wired_server_sdist() {
        let rel = format!(".socket/vendor/pypi/{UUID}/six-1.16.0.tar.gz");
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            &rel,
            "six-1.16.0.tar.gz",
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (_, lock) = read_pair(tmp.path()).await;
        assert!(
            lock.contains(&format!("sdist = {{ hash = \"sha256:{WHEEL_SHA}\" }}")),
            "{lock}"
        );
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            wired_pin(&p, "six", UUID),
            Some((rel, WHEEL_SHA.to_string()))
        );
    }

    /// The load-bearing oracle: wiring the direct-registry pair must produce
    /// the uv-generated direct-path-wheel pair BYTE-IDENTICALLY.
    #[tokio::test]
    async fn direct_wiring_matches_fixture_byte_identically() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert!(p.warnings.is_empty());
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Direct);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();

        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            pyproject, DIRECT_PATH_PYPROJECT,
            "pyproject.toml must byte-match uv's own output"
        );
        assert_eq!(
            lock, DIRECT_PATH_LOCK,
            "uv.lock must byte-match uv's own output"
        );

        assert_eq!(meta.dep_class, "direct");
        assert_eq!(meta.original_specifier.as_deref(), Some("==1.16.0"));
        assert!(meta.created_sources_table);
        assert_eq!(meta.lock_revision, Some(3));
        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dist"
            ]
        );
    }

    /// The registry `[[package]]` unit of six 1.17.0, as uv writes it.
    const SIX_1_17_UNIT: &str = r#"[[package]]
name = "six"
version = "1.17.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/94/e7/b2c673351809dca68a0e064b6af791aa332cf192da575fd474ed7d6f16a2/six-1.17.0.tar.gz", hash = "sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81", size = 34031, upload-time = "2024-12-04T17:35:28.174Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl", hash = "sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274", size = 11050, upload-time = "2024-12-04T17:35:26.475Z" },
]
"#;

    /// `lock` with its registry six 1.16.0 unit replaced by the 1.17.0 one:
    /// the project moved on to the next release.
    fn bumped_to_1_17(lock: &str) -> String {
        let at = lock
            .find("[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n")
            .expect("the lock holds six 1.16.0");
        assert!(lock[at..].contains("registry"), "a registry unit");
        format!("{}{SIX_1_17_UNIT}", &lock[..at])
    }

    /// A patch for another release than the lock resolves (a manifest entry
    /// left behind by a dependency bump) is refused, declared or transitive:
    /// wiring it would move the project back to the patch's version. With
    /// patches for both releases, the one the lock resolves is the one
    /// wired, and the unit keeps the lock's own `version` line.
    #[tokio::test]
    async fn a_patch_for_another_version_than_the_lock_resolves_is_refused() {
        const WHEEL_1_17: &str = "six-1.17.0-py2.py3-none-any.whl";
        let rel_1_17 = format!(".socket/vendor/pypi/{UUID}/{WHEEL_1_17}");
        for (label, pyproject, lock) in [
            (
                "direct",
                DIRECT_REGISTRY_PYPROJECT.replace("six==1.16.0", "six>=1.16"),
                bumped_to_1_17(DIRECT_REGISTRY_LOCK).replace("\"==1.16.0\"", "\">=1.16\""),
            ),
            (
                "transitive",
                TRANSITIVE_REGISTRY_PYPROJECT.to_string(),
                bumped_to_1_17(TRANSITIVE_REGISTRY_LOCK),
            ),
        ] {
            let tmp = write_pair(&pyproject, &lock).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            // The pre-flight refuses it, before any artifact is fetched.
            let preflight = check_target_guards(&p, "six", "1.16.0", UUID).unwrap_err();
            assert_eq!(preflight.0, "pypi_uv_lock_package_missing", "{label}");
            assert_eq!(
                check_target_guards(&p, "six", "1.17.0", UUID),
                Ok(UvTarget::Fresh),
                "{label}"
            );
            let err = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_err();
            assert_eq!(err.0, "pypi_uv_lock_package_missing", "{label}: {}", err.1);
            assert!(
                err.1.contains("1.17.0") && err.1.contains("1.16.0"),
                "{label}: the refusal names both versions: {}",
                err.1
            );
            assert_eq!(
                read_pair(tmp.path()).await,
                (pyproject.clone(), lock.clone()),
                "{label}: a refused patch leaves both files untouched"
            );

            let (wiring, _, _) = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.17.0",
                &rel_1_17,
                WHEEL_1_17,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_or_else(|e| panic!("{label}: the locked release's patch wires: {e:?}"));
            let (_, wired) = read_pair(tmp.path()).await;
            assert!(
                wired.contains(&format!(
                    "name = \"six\"\nversion = \"1.17.0\"\nsource = {{ path = \"{rel_1_17}\" }}\n"
                )),
                "{label}: {wired}"
            );
            assert!(!wired.contains("1.16.0"), "{label}: {wired}");
            let package = wiring
                .iter()
                .find(|w| w.kind == "uv_lock_package")
                .expect("the package unit is recorded");
            assert_eq!(
                package.original.as_ref().and_then(|v| v.as_str()),
                Some(SIX_1_17_UNIT.trim_end()),
                "{label}: the recorded original is the lock's own unit"
            );
        }
    }

    /// Transitive deps wire via override-dependencies, never
    /// promotion — the result must byte-match the override-transitive pair.
    #[tokio::test]
    async fn override_wiring_matches_fixture_byte_identically() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Transitive);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();

        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, OVERRIDE_TRANSITIVE_PYPROJECT);
        assert_eq!(lock, OVERRIDE_TRANSITIVE_LOCK);

        assert_eq!(meta.dep_class, "override");
        assert_eq!(meta.original_specifier, None);
        assert!(meta.created_sources_table);
        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_override",
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_manifest_overrides"
            ]
        );
    }

    /// #1545: a project whose own files set no uv settings takes them from
    /// a parent `uv.toml` / `[tool.uv]`; the `[tool.uv]` table vendoring
    /// adds would shadow that parent, so it is refused before any write.
    #[tokio::test]
    async fn guards_refuse_shadowing_a_parents_uv_settings() {
        let target = |p: &UvProject| {
            check_target_guards(p, "six", "1.16.0", "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f")
                .map(|_| ())
        };
        let nested = |parent: &'static str, text: &'static str| async move {
            let tmp = tempfile::tempdir().unwrap();
            let app = tmp.path().join("app");
            tokio::fs::create_dir(&app).await.unwrap();
            for (name, body) in [
                ("pyproject.toml", DIRECT_REGISTRY_PYPROJECT),
                ("uv.lock", DIRECT_REGISTRY_LOCK),
            ] {
                tokio::fs::write(app.join(name), body).await.unwrap();
            }
            tokio::fs::write(tmp.path().join(parent), text)
                .await
                .unwrap();
            (tmp, app)
        };
        for (parent, text, named) in [
            ("uv.toml", "resolution = \"lowest-direct\"\n", "../uv.toml"),
            (
                "pyproject.toml",
                "[tool.uv]\nexclude-newer = \"2024-01-01T00:00:00Z\"\n",
                "../pyproject.toml [tool.uv]",
            ),
        ] {
            let (_tmp, app) = nested(parent, text).await;
            let err = target(&load_uv_project(&app).await.unwrap()).unwrap_err();
            assert_eq!(err.0, "pypi_uv_ancestor_settings", "{parent}: {}", err.1);
            assert!(err.1.starts_with(named), "{}", err.1);
            // The project's own settings stop uv's lookup at the project.
            tokio::fs::write(
                app.join("pyproject.toml"),
                format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\nmanaged = true\n"),
            )
            .await
            .unwrap();
            target(&load_uv_project(&app).await.unwrap()).unwrap();
        }
        // A parent workspace root's own metadata is not inherited.
        let (_tmp, app) = nested("pyproject.toml", "[tool.uv.workspace]\nmembers = []\n").await;
        target(&load_uv_project(&app).await.unwrap()).unwrap();
    }

    #[tokio::test]
    async fn guards_refuse_workspace_lock_version_fork_sources_and_dynamic() {
        // [tool.uv.workspace]
        let tmp = write_pair(
            &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.workspace]\nmembers = [\"pkgs/*\"]\n"),
            DIRECT_REGISTRY_LOCK,
        )
        .await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_workspace_unsupported");

        // lock [manifest] members beyond the root
        let tmp = write_pair(
            DIRECT_REGISTRY_PYPROJECT,
            &DIRECT_REGISTRY_LOCK.replace(
                "requires-python = \">=3.10\"\n",
                "requires-python = \">=3.10\"\n\n[manifest]\nmembers = [\n    \"proj\",\n    \"helper\",\n]\n",
            ),
        )
        .await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_workspace_unsupported");

        // lock version != 1
        let tmp = write_pair(
            DIRECT_REGISTRY_PYPROJECT,
            &DIRECT_REGISTRY_LOCK.replace("version = 1\n", "version = 2\n"),
        )
        .await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_version_unsupported");

        // unparseable lock
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, "version = [broken\n").await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");

        // missing root [[package]]
        let tmp = write_pair(
            DIRECT_REGISTRY_PYPROJECT,
            &DIRECT_REGISTRY_LOCK.replace(
                "source = { virtual = \".\" }",
                "source = { registry = \"x\" }",
            ),
        )
        .await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_root_missing");

        // dynamic dependencies
        let tmp = write_pair(
            &DIRECT_REGISTRY_PYPROJECT.replace(
                "dependencies = [\"six==1.16.0\"]\n",
                "dynamic = [\"dependencies\"]\n",
            ),
            DIRECT_REGISTRY_LOCK,
        )
        .await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_dynamic_dependencies");

        // #564: uv ignores [tool.uv.sources] under no-sources = true, or a
        // no-sources-package list naming the package, set in pyproject's
        // [tool.uv] or in a project uv.toml (which replaces it).
        let target = |p: &UvProject| {
            check_target_guards(p, "six", "1.16.0", "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f")
                .map(|_| ())
        };
        for setting in ["no-sources = true", "no-sources-package = [\"Six\"]"] {
            let tmp = write_pair(
                &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\n{setting}\n"),
                DIRECT_REGISTRY_LOCK,
            )
            .await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let err = target(&p).unwrap_err();
            assert_eq!(err.0, "pypi_uv_no_sources", "{setting}: {}", err.1);
            tokio::fs::write(tmp.path().join("uv.toml"), "offline = false\n")
                .await
                .unwrap();
            target(&load_uv_project(tmp.path()).await.unwrap()).unwrap();
            let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
            tokio::fs::write(tmp.path().join("uv.toml"), format!("{setting}\n"))
                .await
                .unwrap();
            let err = target(&load_uv_project(tmp.path()).await.unwrap()).unwrap_err();
            assert_eq!(err.0, "pypi_uv_no_sources", "{setting}: {}", err.1);
        }
        // A list naming other packages, or disabled by no-sources = false,
        // leaves the source in force.
        for setting in [
            "no-sources-package = [\"requests\"]",
            "no-sources = false\nno-sources-package = [\"six\"]",
        ] {
            let tmp = write_pair(
                &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\n{setting}\n"),
                DIRECT_REGISTRY_LOCK,
            )
            .await;
            target(&load_uv_project(tmp.path()).await.unwrap()).unwrap();
        }

        // #1603: the vendored artifact is a wheel, which uv refuses to
        // install under no-binary = true or a no-binary-package list naming
        // the package, in pyproject's [tool.uv] or a project uv.toml.
        for setting in ["no-binary = true", "no-binary-package = [\"Six\"]"] {
            let tmp = write_pair(
                &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\n{setting}\n"),
                DIRECT_REGISTRY_LOCK,
            )
            .await;
            let err = target(&load_uv_project(tmp.path()).await.unwrap()).unwrap_err();
            assert_eq!(err.0, "pypi_uv_no_binary", "{setting}: {}", err.1);
            let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
            tokio::fs::write(tmp.path().join("uv.toml"), format!("{setting}\n"))
                .await
                .unwrap();
            let err = target(&load_uv_project(tmp.path()).await.unwrap()).unwrap_err();
            assert_eq!(err.0, "pypi_uv_no_binary", "{setting}: {}", err.1);
        }
        for setting in [
            "no-binary-package = [\"requests\"]",
            "no-build-package = [\"six\"]",
            "no-binary = false\nno-binary-package = [\"six\"]",
        ] {
            let tmp = write_pair(
                &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\n{setting}\n"),
                DIRECT_REGISTRY_LOCK,
            )
            .await;
            target(&load_uv_project(tmp.path()).await.unwrap()).unwrap();
        }

        // forked package (six at two versions)
        let fork = format!(
            "{DIRECT_REGISTRY_LOCK}\n[[package]]\nname = \"six\"\nversion = \"1.17.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n"
        );
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, &fork).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_forked_package");

        // target absent from the lock entirely
        let tmp2 = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p2 = load_uv_project(tmp2.path()).await.unwrap();
        let err = wire_uv(
            &p2,
            tmp2.path(),
            "absent-pkg",
            "1.0.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_package_missing");

        // user-authored sources entry for the package
        let tmp = write_pair(
            &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources]\nsix = {{ path = \"../local/six\" }}\n"),
            DIRECT_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_source_already_exists");
        assert!(err.1.contains("user-authored"), "{}", err.1);

        // an existing SOCKET source from a STALE patch generation refuses,
        // pointing at --revert; the SAME generation is the in-sync hot path.
        let tmp = write_pair(
            &format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources]\nsix = {{ path = \"{REL_WHEEL}\" }}\n"),
            DIRECT_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "11111111-2222-4333-8444-555555555555",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_source_already_exists");
        assert!(err.1.contains("--revert"), "{}", err.1);
        assert_eq!(
            check_target_guards(&p, "six", "1.16.0", "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f"),
            Ok(UvTarget::InSync),
            "the same patch generation is in sync, not a refusal"
        );

        // a user override for the package
        let tmp = write_pair(
            &format!("{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"six==1.15.0\"]\n"),
            TRANSITIVE_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_source_already_exists");
    }

    /// #767: a PEP 508 direct reference to the target in any declaration
    /// table refuses before the wheel is built or anything is written.
    #[tokio::test]
    async fn guards_refuse_a_direct_reference_declaration() {
        const WHEEL: &str = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl";
        for pyproject in [
            DIRECT_REGISTRY_PYPROJECT.replace("\"six==1.16.0\"", &format!("\"six @ {WHEEL}\"")),
            DIRECT_REGISTRY_PYPROJECT.replace(
                "\"six==1.16.0\"",
                "\"six @ git+https://github.com/benjaminp/six@1.16.0\"",
            ),
            format!(
                "{}\n[dependency-groups]\ndev = [\"six @ {WHEEL}\"]\n",
                DIRECT_REGISTRY_PYPROJECT.replace("[\"six==1.16.0\"]", "[]")
            ),
            format!(
                "{}\n[project.optional-dependencies]\nx = [\"six @ {WHEEL}\"]\n",
                DIRECT_REGISTRY_PYPROJECT.replace("[\"six==1.16.0\"]", "[]")
            ),
        ] {
            let tmp = write_pair(&pyproject, DIRECT_REGISTRY_LOCK).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let err = check_target_guards(&p, "six", "1.16.0", UUID).unwrap_err();
            assert_eq!(err.0, "pypi_uv_source_already_exists", "{pyproject}");
            assert!(err.1.contains("PEP 508 direct reference"), "{}", err.1);
        }
    }

    #[tokio::test]
    async fn untested_lock_revision_is_a_warning_not_a_refusal() {
        let tmp = write_pair(
            DIRECT_REGISTRY_PYPROJECT,
            &DIRECT_REGISTRY_LOCK.replace("revision = 3\n", "revision = 9\n"),
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(p.warnings.len(), 1);
        assert_eq!(p.warnings[0].code, "pypi_uv_lock_revision_untested");
        assert_eq!(p.lock_revision, Some(9));
    }

    /// A failed lock write must unwind the already-written pyproject — a
    /// sources entry without the lock pair is a silent failure (uv ignores
    /// the entry).
    #[tokio::test]
    async fn lock_write_failure_unwinds_pyproject() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(
                tmp.path().join("pyproject.toml"),
                std::fs::Permissions::from_mode(0o600),
            )
            .await
            .unwrap();
        }
        let p = load_uv_project(tmp.path()).await.unwrap();
        // Make the lock unwritable: a directory can't be renamed over.
        tokio::fs::remove_file(tmp.path().join("uv.lock"))
            .await
            .unwrap();
        tokio::fs::create_dir(tmp.path().join("uv.lock"))
            .await
            .unwrap();

        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_write_failed");
        let pyproject = tokio::fs::read_to_string(tmp.path().join("pyproject.toml"))
            .await
            .unwrap();
        assert_eq!(
            pyproject, DIRECT_REGISTRY_PYPROJECT,
            "pyproject must be unwound"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = tokio::fs::metadata(tmp.path().join("pyproject.toml"))
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the unwind write reset the mode");
        }
    }

    #[tokio::test]
    async fn revert_direct_restores_originals_byte_identically() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);

        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            pyproject, DIRECT_REGISTRY_PYPROJECT,
            "requires-dist specifier restored"
        );
        assert_eq!(lock, DIRECT_REGISTRY_LOCK);
    }

    /// #1140: `uv remove six` after vendoring drops the dependency, its
    /// `[tool.uv.sources]` line and every uv.lock fragment that routed
    /// through the wheel. Nothing is left to restore, so the revert must not
    /// read the vanished package unit and requires-dist element (whose
    /// declaration is gone too) as drift: that kept the wheel and ledger
    /// entry forever and looped `vendor --check` → `scan --prune`.
    #[tokio::test]
    async fn revert_after_uv_remove_is_not_drift() {
        const REMOVED_PYPROJECT: &str = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\n\
            requires-python = \">=3.10\"\ndependencies = []\n";
        const REMOVED_LOCK: &str = "version = 1\nrevision = 3\nrequires-python = \">=3.10\"\n\n\
            [[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);

        tokio::fs::write(tmp.path().join("pyproject.toml"), REMOVED_PYPROJECT)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), REMOVED_LOCK)
            .await
            .unwrap();
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, REMOVED_PYPROJECT);
        assert_eq!(lock, REMOVED_LOCK);

        // A lock that still routes through the uuid dir (a hand-edited
        // package unit) is genuine drift and keeps everything.
        let edited = DIRECT_PATH_LOCK.replace("version = \"1.16.0\"", "version = \"1.16.1\"");
        tokio::fs::write(tmp.path().join("pyproject.toml"), REMOVED_PYPROJECT)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &edited)
            .await
            .unwrap();
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        let (_, lock) = read_pair(tmp.path()).await;
        assert_eq!(lock, edited);
    }

    /// #1287: `uv remove python-dateutil` after vendoring its transitive
    /// `six` drops only six's `[[package]]` unit (captured from uv 0.11.19):
    /// the `[tool.uv]` override + source and the lock's `[manifest]
    /// overrides` this entry wrote survive verbatim. Those are its own
    /// references, so the vanished unit is REMOVED, not drift, and the
    /// surviving records revert: both files end up as uv writes them for
    /// the project without six.
    #[tokio::test]
    async fn revert_after_uv_remove_of_the_parent_is_not_drift() {
        const REMOVED_PYPROJECT: &str = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\n\
            requires-python = \">=3.10\"\ndependencies = []\n";
        const UNWIRED_LOCK: &str = "version = 1\nrevision = 3\nrequires-python = \">=3.10\"\n\n\
            [[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);
        let (wired_pyproject, _) = read_pair(tmp.path()).await;
        // What `uv remove python-dateutil` leaves (uv 0.11.19).
        let after_remove_pyproject = wired_pyproject.replace(
            "dependencies = [\"python-dateutil==2.8.2\"]",
            "dependencies = []",
        );
        let after_remove_lock = format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.10\"\n\n[manifest]\n\
             overrides = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]\n\n[[package]]\n\
             name = \"proj\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\n"
        );
        tokio::fs::write(tmp.path().join("pyproject.toml"), &after_remove_pyproject)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &after_remove_lock)
            .await
            .unwrap();
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, REMOVED_PYPROJECT);
        assert_eq!(lock, UNWIRED_LOCK);

        // A user's own edit that still routes through the uuid dir (here a
        // second source line naming the wheel) keeps everything.
        let edited = format!("{after_remove_pyproject}# other = {{ path = \"{REL_WHEEL}\" }}\n");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &edited)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &after_remove_lock)
            .await
            .unwrap();
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        assert_eq!(read_pair(tmp.path()).await, (edited, after_remove_lock));
    }

    #[tokio::test]
    async fn revert_override_restores_originals_byte_identically() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);

        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            pyproject, TRANSITIVE_REGISTRY_PYPROJECT,
            "[tool.uv] removed when created by vendor"
        );
        assert_eq!(
            lock, TRANSITIVE_REGISTRY_LOCK,
            "[manifest] removed when created by vendor"
        );
    }

    // ── a vendored transitive package promoted to direct (#1374) ───────

    const ROOT_DATEUTIL_ONLY: &str = "dependencies = [\n    { name = \"python-dateutil\" },\n]\n\n\
        [package.metadata]\nrequires-dist = [{ name = \"python-dateutil\", specifier = \"==2.8.2\" }]\n";

    /// The root unit's dependencies and requires-dist with `six` added as
    /// uv 0.12 writes them, `six_entry` being its requires-dist element.
    fn root_with_six(six_entry: &str) -> String {
        format!(
            "dependencies = [\n    {{ name = \"python-dateutil\" }},\n    {{ name = \"six\" }},\n]\n\n\
             [package.metadata]\nrequires-dist = [\n    \
             {{ name = \"python-dateutil\", specifier = \"==2.8.2\" }},\n    {six_entry},\n]\n"
        )
    }

    /// Vendor `six` as a transitive override, then apply `promote` to the
    /// wired (pyproject, lock) pair the way a later `uv add` rewrites it.
    async fn wire_transitive_then(
        promote: impl Fn(&str, &str) -> (String, String),
    ) -> (tempfile::TempDir, VendorEntry, String, String) {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);
        let (wired_pyproject, wired_lock) = read_pair(tmp.path()).await;
        let (pyproject, lock) = promote(&wired_pyproject, &wired_lock);
        assert_ne!((&pyproject, &lock), (&wired_pyproject, &wired_lock));
        tokio::fs::write(tmp.path().join("pyproject.toml"), &pyproject)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &lock)
            .await
            .unwrap();
        (tmp, entry, pyproject, lock)
    }

    /// `uv add six==1.16.0` on a project that vendored six as transitive
    /// writes a root requires-dist element routed through our source, with
    /// no wiring record. The revert puts it back on the registry with the
    /// declared specifier, so the pair is what uv writes without vendoring.
    #[tokio::test]
    async fn revert_after_promoting_a_transitive_to_direct_respells_the_root_entry() {
        let declare = |text: &str| {
            text.replace(
                "dependencies = [\"python-dateutil==2.8.2\"]",
                "dependencies = [\"python-dateutil==2.8.2\", \"six==1.16.0\"]",
            )
        };
        let (tmp, entry, _, _) = wire_transitive_then(|pyproject, lock| {
            let path_entry = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
            (
                declare(pyproject),
                lock.replace(ROOT_DATEUTIL_ONLY, &root_with_six(&path_entry)),
            )
        })
        .await;
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, declare(TRANSITIVE_REGISTRY_PYPROJECT));
        assert_eq!(
            lock,
            TRANSITIVE_REGISTRY_LOCK.replace(
                ROOT_DATEUTIL_ONLY,
                &root_with_six("{ name = \"six\", specifier = \"==1.16.0\" }")
            )
        );
    }

    /// The same promotion into a dependency group (`uv add --dev`) lands
    /// in the root's requires-dev, which is respelled the same way.
    #[tokio::test]
    async fn revert_after_promoting_a_transitive_to_a_dev_group_respells_it() {
        let declare =
            |text: &str| format!("{text}\n[dependency-groups]\ndev = [\"six==1.16.0\"]\n");
        let dev_lock = |text: &str, entry: &str| {
            text.replace(
                ROOT_DATEUTIL_ONLY,
                &format!(
                    "dependencies = [\n    {{ name = \"python-dateutil\" }},\n]\n\n\
                     [package.dev-dependencies]\ndev = [\n    {{ name = \"six\" }},\n]\n\n\
                     [package.metadata]\nrequires-dist = [{{ name = \"python-dateutil\", \
                     specifier = \"==2.8.2\" }}]\n\n[package.metadata.requires-dev]\n\
                     dev = [{entry}]\n"
                ),
            )
        };
        let (tmp, entry, _, _) = wire_transitive_then(|pyproject, lock| {
            (
                declare(pyproject),
                dev_lock(
                    lock,
                    &format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}"),
                ),
            )
        })
        .await;
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, declare(TRANSITIVE_REGISTRY_PYPROJECT));
        assert_eq!(
            lock,
            dev_lock(
                TRANSITIVE_REGISTRY_LOCK,
                "{ name = \"six\", specifier = \"==1.16.0\" }"
            )
        );
    }

    /// When the unrecorded element can't be respelled (a multi-clause or
    /// `===` declaration uv's spelling of isn't derivable, or no declaration
    /// at all), or the lock routes another name through the uuid dir, the
    /// revert writes neither file instead of a half-reverted
    /// pair `uv sync --locked` rejects.
    #[tokio::test]
    async fn revert_keeps_both_files_when_an_unrecorded_reference_survives() {
        let path_entry = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let cases: [(&str, Box<dyn Fn(&str, &str) -> (String, String)>); 4] = [
            (
                "arbitrary-equality declaration",
                Box::new(|pyproject: &str, lock: &str| {
                    (
                        pyproject.replace(
                            "dependencies = [\"python-dateutil==2.8.2\"]",
                            "dependencies = [\"python-dateutil==2.8.2\", \"six===1.16.0\"]",
                        ),
                        lock.replace(ROOT_DATEUTIL_ONLY, &root_with_six(&path_entry)),
                    )
                }),
            ),
            (
                "multi-clause declaration",
                Box::new(|pyproject: &str, lock: &str| {
                    (
                        pyproject.replace(
                            "dependencies = [\"python-dateutil==2.8.2\"]",
                            "dependencies = [\"python-dateutil==2.8.2\", \"six>=1.16,<2\"]",
                        ),
                        lock.replace(ROOT_DATEUTIL_ONLY, &root_with_six(&path_entry)),
                    )
                }),
            ),
            (
                "undeclared",
                Box::new(|pyproject: &str, lock: &str| {
                    (
                        format!("{pyproject}# promoted\n"),
                        lock.replace(ROOT_DATEUTIL_ONLY, &root_with_six(&path_entry)),
                    )
                }),
            ),
            (
                "another name routed through the wheel",
                Box::new(|pyproject: &str, lock: &str| {
                    let other = format!("{{ name = \"six-fork\", path = \"{REL_WHEEL}\" }}");
                    (
                        format!("{pyproject}# promoted\n"),
                        lock.replace(ROOT_DATEUTIL_ONLY, &root_with_six(&other)),
                    )
                }),
            ),
        ];
        for (name, promote) in cases {
            let (tmp, entry, pyproject, lock) = wire_transitive_then(promote).await;
            let outcome = revert_uv(&entry, tmp.path(), false).await;
            assert!(outcome.drift_skipped(), "{name}: {:?}", outcome.warnings);
            assert_eq!(read_pair(tmp.path()).await, (pyproject, lock), "{name}");
        }
    }

    // ── two packages sharing a created [tool.uv.sources] (#670) ────────

    const TWO_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["idna==3.7", "six==1.16.0"]
"#;

    const TWO_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/21/ed/f86a79a07470cb07819390452f178b3bef1d375f2ec021ecfc709fc7cf07/idna-3.7.tar.gz", hash = "sha256:028ff3aadf0609c1fd278d8ea3089299412a7a8b9bd005dd08b9f8285bcb5cfc", size = 189575, upload-time = "2024-04-11T03:34:43.276Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/e5/3e/741d8c82801c347547f8a2a06aa57dbb1992be9e948df2ea0eda2c8b79e8/idna-3.7-py3-none-any.whl", hash = "sha256:82fee1fc78add43492d3a1898bfa6d8a904cc97d8427f683ed8e798d07761aa0", size = 66836, upload-time = "2024-04-11T03:34:41.447Z" },
]

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "idna" },
    { name = "six" },
]

[package.metadata]
requires-dist = [
    { name = "idna", specifier = "==3.7" },
    { name = "six", specifier = "==1.16.0" },
]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const IDNA_UUID: &str = "2c7d1e5f-3b4a-4c6d-9e8f-0a1b2c3d4e5f";
    const IDNA_SHA: &str = "82fee1fc78add43492d3a1898bfa6d8a904cc97d8427f683ed8e798d07761aa0";

    /// Vendor idna then six into one project, persisting each entry the
    /// way the vendor loop does; returns the ledger keys in wiring order
    /// (idna, the entry that created `[tool.uv.sources]`, first).
    async fn vendor_two(root: &Path) -> [&'static str; 2] {
        let idna_rel = format!(".socket/vendor/pypi/{IDNA_UUID}/idna-3.7-py3-none-any.whl");
        let mut state = crate::vendor::state::VendorState::new();
        for (key, name, version, rel, wheel, sha, uuid) in [
            (
                "pkg:pypi/idna@3.7",
                "idna",
                "3.7",
                idna_rel.as_str(),
                "idna-3.7-py3-none-any.whl",
                IDNA_SHA,
                IDNA_UUID,
            ),
            (
                "pkg:pypi/six@1.16.0",
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            ),
        ] {
            let p = load_uv_project(root).await.unwrap();
            let (wiring, meta, _) = wire_uv(&p, root, name, version, rel, wheel, sha, uuid)
                .await
                .unwrap();
            let mut entry = entry_for(wiring, meta);
            entry.base_purl = key.into();
            entry.uuid = uuid.into();
            entry.artifact.path = rel.into();
            entry.artifact.sha256 = sha.into();
            state.entries.insert(key.into(), entry);
            crate::vendor::state::save_state(root, &state)
                .await
                .unwrap();
        }
        ["pkg:pypi/idna@3.7", "pkg:pypi/six@1.16.0"]
    }

    /// Revert `order` one ledger entry at a time, each from a freshly
    /// loaded ledger and saved after its removal — the shape of both
    /// `vendor --revert` (per-entry save) and successive `remove` runs.
    async fn revert_in_order(root: &Path, order: [&str; 2]) {
        for key in order {
            let mut state = crate::vendor::state::load_state(root).await.unwrap();
            let entry = state.entries.get(key).cloned().unwrap();
            let outcome = revert_uv(&entry, root, false).await;
            assert!(outcome.success, "{key}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{key}: {:?}", outcome.warnings);
            state.entries.remove(key);
            crate::vendor::state::save_state(root, &state)
                .await
                .unwrap();
        }
    }

    /// #670: the entry that created `[tool.uv.sources]` reverted FIRST
    /// (purl order, as `vendor --revert` does) must not leave the empty
    /// header behind once the second entry empties it.
    #[tokio::test]
    async fn revert_two_packages_creator_first_removes_created_sources_table() {
        let tmp = write_pair(TWO_REGISTRY_PYPROJECT, TWO_REGISTRY_LOCK).await;
        let [idna, six] = vendor_two(tmp.path()).await;
        let (wired, _) = read_pair(tmp.path()).await;
        assert!(wired.contains("[tool.uv.sources]"), "{wired}");

        revert_in_order(tmp.path(), [idna, six]).await;
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, TWO_REGISTRY_PYPROJECT, "no empty header left");
        assert_eq!(lock, TWO_REGISTRY_LOCK);
    }

    /// #670, `remove` in the other order: already clean before the fix,
    /// and must stay so.
    #[tokio::test]
    async fn revert_two_packages_creator_last_removes_created_sources_table() {
        let tmp = write_pair(TWO_REGISTRY_PYPROJECT, TWO_REGISTRY_LOCK).await;
        let [idna, six] = vendor_two(tmp.path()).await;

        revert_in_order(tmp.path(), [six, idna]).await;
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, TWO_REGISTRY_PYPROJECT);
        assert_eq!(lock, TWO_REGISTRY_LOCK);
    }

    /// A ledger written before the flags were shared (only the creator
    /// flagged) is repaired on load, so it unwinds cleanly too.
    #[tokio::test]
    async fn revert_two_packages_repairs_a_creator_only_ledger() {
        let tmp = write_pair(TWO_REGISTRY_PYPROJECT, TWO_REGISTRY_LOCK).await;
        let [idna, six] = vendor_two(tmp.path()).await;
        let path = tmp.path().join(".socket/vendor/state.json");
        let mut ledger: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        let six_uv = &mut ledger["entries"][six]["uv"];
        six_uv
            .as_object_mut()
            .unwrap()
            .remove("createdSourcesTable");
        tokio::fs::write(&path, serde_json::to_vec_pretty(&ledger).unwrap())
            .await
            .unwrap();

        revert_in_order(tmp.path(), [idna, six]).await;
        let (pyproject, _) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, TWO_REGISTRY_PYPROJECT);
    }

    /// A `[tool.uv.sources]` the user wrote is never ours, however many
    /// packages are vendored into it.
    #[tokio::test]
    async fn revert_two_packages_keeps_a_user_sources_table() {
        let user = format!("{TWO_REGISTRY_PYPROJECT}\n[tool.uv.sources]\n");
        let tmp = write_pair(&user, TWO_REGISTRY_LOCK).await;
        let [idna, six] = vendor_two(tmp.path()).await;

        revert_in_order(tmp.path(), [idna, six]).await;
        let (pyproject, _) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, user);
    }

    /// wire_uv must refuse an in-sync pair (defensive parity with the
    /// poetry/pdm/pipenv backends): re-wiring would append a SECOND `path`
    /// key to the requires-dist entry (duplicate-key TOML — the lock stops
    /// parsing) and re-record our own vendored fragments as pre-vendor
    /// "originals", so a later revert would restore the vendored state.
    #[tokio::test]
    async fn wire_refuses_in_sync_pair_instead_of_corrupting_it() {
        let tmp = write_pair(DIRECT_PATH_PYPROJECT, DIRECT_PATH_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            check_target_guards(&p, "six", "1.16.0", UUID),
            Ok(UvTarget::InSync),
            "precondition: the pair is in sync at this uuid"
        );

        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_source_already_exists");
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, DIRECT_PATH_PYPROJECT, "pair must be untouched");
        assert_eq!(lock, DIRECT_PATH_LOCK, "pair must be untouched");
    }

    /// Wire and revert edit user-owned files in place — the swapped-in inode
    /// must keep the destination's permission bits rather than reset them to
    /// umask defaults (same class as the poetry/pdm/pipenv writers).
    #[cfg(unix)]
    #[tokio::test]
    async fn wire_and_revert_preserve_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        for f in ["pyproject.toml", "uv.lock"] {
            tokio::fs::set_permissions(tmp.path().join(f), std::fs::Permissions::from_mode(0o600))
                .await
                .unwrap();
        }
        let mode_of = |f: &str| {
            let path = tmp.path().join(f);
            async move {
                tokio::fs::metadata(path)
                    .await
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777
            }
        };

        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        assert_eq!(
            mode_of("pyproject.toml").await,
            0o600,
            "wire reset the mode"
        );
        assert_eq!(mode_of("uv.lock").await, 0o600, "wire reset the mode");

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            mode_of("pyproject.toml").await,
            0o600,
            "revert reset the mode"
        );
        assert_eq!(mode_of("uv.lock").await, 0o600, "revert reset the mode");
    }

    #[tokio::test]
    async fn revert_dry_run_changes_nothing() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);
        let (before_py, before_lock) = read_pair(tmp.path()).await;

        let outcome = revert_uv(&entry, tmp.path(), true).await;
        assert!(outcome.success);
        let (after_py, after_lock) = read_pair(tmp.path()).await;
        assert_eq!(before_py, after_py);
        assert_eq!(before_lock, after_lock);
    }

    /// A third-party edit to a fragment we wrote must be left alone with a
    /// drift warning — revert never clobbers what it can't positively match.
    #[tokio::test]
    async fn revert_warns_and_skips_on_drifted_lock_fragment() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let entry = entry_for(wiring, meta);

        // Drift: someone re-hashed the vendored wheel entry.
        let lock = tokio::fs::read_to_string(tmp.path().join("uv.lock"))
            .await
            .unwrap();
        let drifted = lock.replace(WHEEL_SHA, &"0".repeat(64));
        tokio::fs::write(tmp.path().join("uv.lock"), &drifted)
            .await
            .unwrap();
        let (wired_py, _) = read_pair(tmp.path()).await;

        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        // PAIR GATE: the undrifted pyproject side is NOT reverted alone —
        // that would leave a pair `uv sync --locked` rejects.
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, wired_py);
        assert_eq!(lock, drifted);
    }

    /// mkfifo(2) directly rather than shelling out to the `mkfifo` binary —
    /// same helper as the sibling backend FIFO tests: fork/exec flakes under
    /// heavy parallel load and the syscall needs no process at all.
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

    /// A FIFO planted as `uv.lock` or `pyproject.toml` must not wedge load
    /// or revert: `detect_pypi_flavor`'s routing probe is metadata-only (a
    /// FIFO stats fine), so the backend's raw `read_to_string` open(2) is
    /// the FIRST open — it waits for a writer that never comes, wedging
    /// every uv-project vendor run (and `vendor --revert`) indefinitely.
    /// Same `open_regular_file` guard class as the sibling vendor backends.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_or_pyproject_does_not_wedge_load_or_revert() {
        // On timeout the open is wedged in a `spawn_blocking` thread that
        // the runtime waits for on shutdown; connect a writer to release
        // it so the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);

        // FIFO as uv.lock (pyproject regular).
        let tmp = tempfile::tempdir().unwrap();
        tokio::fs::write(tmp.path().join("pyproject.toml"), DIRECT_REGISTRY_PYPROJECT)
            .await
            .unwrap();
        let lock_fifo = tmp.path().join("uv.lock");
        mkfifo(&lock_fifo);

        // FIFO as pyproject.toml (lock regular).
        let tmp2 = tempfile::tempdir().unwrap();
        let py_fifo = tmp2.path().join("pyproject.toml");
        mkfifo(&py_fifo);
        tokio::fs::write(tmp2.path().join("uv.lock"), DIRECT_REGISTRY_LOCK)
            .await
            .unwrap();

        // Load must refuse fast on either FIFO.
        for (root, fifo, what) in [
            (tmp.path(), &lock_fifo, "uv.lock"),
            (tmp2.path(), &py_fifo, "pyproject.toml"),
        ] {
            let Ok(res) = tokio::time::timeout(deadline, load_uv_project(root)).await else {
                let _ = std::fs::OpenOptions::new().write(true).open(fifo);
                panic!("load_uv_project must complete promptly with a FIFO {what}");
            };
            assert_eq!(res.unwrap_err().0, "pypi_uv_lock_parse_failed");
        }

        // Revert reads both files itself (flavor routing never opens them
        // first): must fail fast on either FIFO, not wedge.
        let entry = entry_for(
            Vec::new(),
            UvMeta {
                dep_class: "direct".into(),
                original_specifier: None,
                created_sources_table: true,
                lock_revision: Some(3),
            },
        );
        for (root, fifo, what) in [
            (tmp.path(), &lock_fifo, "uv.lock"),
            (tmp2.path(), &py_fifo, "pyproject.toml"),
        ] {
            let Ok(outcome) = tokio::time::timeout(deadline, revert_uv(&entry, root, false)).await
            else {
                let _ = std::fs::OpenOptions::new().write(true).open(fifo);
                panic!("revert_uv must complete promptly with a FIFO {what}");
            };
            assert!(!outcome.success, "FIFO {what} must fail the revert");
            assert!(
                outcome
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("cannot read"),
                "{:?}",
                outcome.error
            );
        }
    }

    #[test]
    fn pep508_name_extraction_handles_extras_and_specifiers() {
        assert_eq!(pep508_name("six==1.16.0"), "six");
        assert_eq!(pep508_name("requests[socks]>=2.8"), "requests");
        assert_eq!(pep508_name("python-dateutil"), "python-dateutil");
        assert_eq!(pep508_name("My.Pkg_2 ; python_version > \"3\""), "My.Pkg_2");
    }

    #[test]
    fn path_source_entry_preserves_extras_and_captures_specifier() {
        let (new, spec) =
            path_source_entry("{ name = \"six\", specifier = \"==1.16.0\" }", REL_WHEEL);
        assert_eq!(new, format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}"));
        assert_eq!(spec.as_deref(), Some("==1.16.0"));

        // extras + marker survive (uv keeps them on path-source entries);
        // the embedded comma inside extras must not split the entry.
        let (new, spec) = path_source_entry(
            "{ name = \"x\", extras = [\"a\", \"b\"], specifier = \">=1\", marker = \"python_version >= \\\"3.9\\\"\" }",
            REL_WHEEL,
        );
        assert_eq!(
            new,
            format!(
                "{{ name = \"x\", extras = [\"a\", \"b\"], marker = \"python_version >= \\\"3.9\\\"\", path = \"{REL_WHEEL}\" }}"
            )
        );
        assert_eq!(spec.as_deref(), Some(">=1"));
    }

    // ── path-source [package.metadata] reconstruction ──────────────────

    /// uv 0.2.35/0.2.36 locks have a root `[[package]]` but no
    /// `[package.metadata]`: the metadata step is a no-op rather than a
    /// refusal. A lock that carries metadata without the entry still refuses.
    #[test]
    fn root_metadata_rewrite_is_a_noop_for_locks_without_package_metadata() {
        let without = "version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\ndependencies = [\n    { name = \"six\" },\n]\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n    { url = \"https://files.pythonhosted.org/six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:old\" },\n]\n";
        let edits = rewrite_root_metadata_entries(without, "six", REL_WHEEL).unwrap();
        assert!(edits.is_empty());
        let stale = without.replace(
            "dependencies = [\n    { name = \"six\" },\n]\n",
            "dependencies = [\n    { name = \"six\" },\n]\n\n[package.metadata]\nrequires-dist = [{ name = \"other\", specifier = \"==1\" }]\n",
        );
        let err = rewrite_root_metadata_entries(&stale, "six", REL_WHEEL)
            .err()
            .expect("metadata without the entry must refuse");
        assert_eq!(err.0, "pypi_uv_lock_package_missing");
    }

    #[test]
    fn parse_requires_dist_pulls_apart_name_extras_specifier_marker() {
        // extra-gated dep with a bare specifier
        assert_eq!(
            parse_requires_dist("leftpad >=1.0 ; extra == 'fast'"),
            Ok(MetaDep {
                name: "leftpad".into(),
                extras: vec![],
                specifier: Some(">=1.0".into()),
                marker: Some("extra == 'fast'".into()),
            })
        );
        // legacy parenthesized specifier, no marker (uv strips the parens)
        assert_eq!(
            parse_requires_dist("six (>=1.5)"),
            Ok(MetaDep {
                name: "six".into(),
                extras: vec![],
                specifier: Some(">=1.5".into()),
                marker: None,
            })
        );
        // extras in the name, name canonicalized, multi-constraint specifier
        assert_eq!(
            parse_requires_dist("PySocks[Fast,Slow] !=1.5.7,<2.0,>=1.5.6 ; extra == 'socks'"),
            Ok(MetaDep {
                name: "pysocks".into(),
                extras: vec!["fast".into(), "slow".into()],
                specifier: Some("!=1.5.7,<2.0,>=1.5.6".into()),
                marker: Some("extra == 'socks'".into()),
            })
        );
        // no specifier at all
        assert_eq!(
            parse_requires_dist("certifi ; extra == 'secure'"),
            Ok(MetaDep {
                name: "certifi".into(),
                extras: vec![],
                specifier: None,
                marker: Some("extra == 'secure'".into()),
            })
        );
        // a line with no leading name is rejected (fail-closed)
        assert!(parse_requires_dist(">=1.0").is_err());
    }

    #[test]
    fn core_metadata_fields_stop_at_the_header_block() {
        let text = "Metadata-Version: 2.1\n\
                    Name: widget\n\
                    Provides-Extra: fast\n\
                    Requires-Dist: leftpad >=1.0 ; extra == 'fast'\n\
                    \n\
                    Long description follows.\n\
                    Requires-Dist: not-a-real-dep ==9.9\n\
                    Provides-Extra: bogus\n";
        let (requires, provides) = parse_core_metadata_fields(text);
        // body lines after the blank separator are never scanned
        assert_eq!(requires, vec!["leftpad >=1.0 ; extra == 'fast'"]);
        assert_eq!(provides, vec!["fast"]);
    }

    #[test]
    fn render_block_reconstructs_requires_dist_and_provides_extras() {
        let text = "Name: widget\n\
                    Provides-Extra: fast\n\
                    Requires-Dist: leftpad >=1.0 ; extra == 'fast'\n\
                    Requires-Dist: rightpad (>=2.0)\n\
                    \n\
                    body\n";
        assert_eq!(
            render_package_metadata_block(text).unwrap().as_deref(),
            Some(
                "[package.metadata]\n\
                 requires-dist = [\n    \
                 { name = \"leftpad\", marker = \"extra == 'fast'\", specifier = \">=1.0\" },\n    \
                 { name = \"rightpad\", specifier = \">=2.0\" },\n\
                 ]\n\
                 provides-extras = [\"fast\"]"
            )
        );

        // one requires-dist, no extras → uv's single-line array form
        let single = "Name: x\nRequires-Dist: six (>=1.5)\n\n";
        assert_eq!(
            render_package_metadata_block(single).unwrap().as_deref(),
            Some("[package.metadata]\nrequires-dist = [{ name = \"six\", specifier = \">=1.5\" }]")
        );

        // a package with no requires-dist / provides-extras (like `six`) gets
        // NO block, so the fixtures that pass no block stay byte-exact.
        assert_eq!(render_package_metadata_block("Name: six\n\n"), Ok(None));
    }

    #[test]
    fn render_block_escapes_double_quoted_markers_for_toml() {
        let text = "Name: x\n\
                    Requires-Dist: brotlicffi >=0.8.0 ; os_name != \"nt\" and extra == 'brotli'\n\
                    Provides-Extra: brotli\n\n";
        let block = render_package_metadata_block(text).unwrap().unwrap();
        assert!(
            block.contains("marker = \"os_name != \\\"nt\\\" and extra == 'brotli'\""),
            "double quotes in the marker must be TOML-escaped: {block}"
        );
    }

    // A registry-sourced package with extras/deps has NO [package.metadata] in
    // the lock (uv fetches it from the index); the path source uv rewrites it
    // to DOES need one. Reconstruct it from the vendored wheel's METADATA so
    // `uv lock --check` stays green and `vendor --revert` byte-restores.
    const WIDGET_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["widget==1.0.0"]
"#;

    const WIDGET_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "widget" },
]

[package.metadata]
requires-dist = [{ name = "widget", specifier = "==1.0.0" }]

[[package]]
name = "widget"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://example.invalid/widget-1.0.0.tar.gz", hash = "sha256:aaaa", size = 10 }
wheels = [
    { url = "https://example.invalid/widget-1.0.0-py3-none-any.whl", hash = "sha256:bbbb", size = 10 },
]
"#;

    const WIDGET_WHEEL_NAME: &str = "widget-1.0.0-py3-none-any.whl";
    const WIDGET_WHEEL_SHA: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";

    /// Build a minimal wheel whose only entry is the core METADATA, and drop
    /// it at `rel` under `root` (parents created).
    async fn write_widget_wheel(root: &Path, rel: &str, metadata: &str) {
        let entries = vec![(
            "widget-1.0.0.dist-info/METADATA".to_string(),
            metadata.as_bytes().to_vec(),
            0o644,
        )];
        let bytes = crate::vendor::common::write_zip_entries(&entries).unwrap();
        let path = root.join(rel);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, &bytes).await.unwrap();
    }

    /// After wiring, the path-sourced package must carry the reconstructed
    /// `[package.metadata]` block (without it `uv lock --check` is red), and
    /// `vendor --revert` must byte-restore the original registry lock.
    #[tokio::test]
    async fn direct_wiring_reconstructs_package_metadata_block_and_reverts() {
        let rel_wheel = format!(".socket/vendor/pypi/{UUID}/{WIDGET_WHEEL_NAME}");
        let tmp = write_pair(WIDGET_REGISTRY_PYPROJECT, WIDGET_REGISTRY_LOCK).await;
        // Header block declares the deps; a poisoned body must be ignored.
        let metadata = "Metadata-Version: 2.1\n\
                        Name: widget\n\
                        Version: 1.0.0\n\
                        Provides-Extra: fast\n\
                        Requires-Dist: leftpad >=1.0 ; extra == 'fast'\n\
                        Requires-Dist: rightpad (>=2.0)\n\
                        \n\
                        Long description.\n\
                        Requires-Dist: not-a-real-dep ==9.9\n";
        write_widget_wheel(tmp.path(), &rel_wheel, metadata).await;

        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "widget"), UvDepClass::Direct);
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "widget",
            "1.0.0",
            &rel_wheel,
            WIDGET_WHEEL_NAME,
            WIDGET_WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (_, lock) = read_pair(tmp.path()).await;
        // The path-sourced `widget` unit now carries its reconstructed metadata.
        assert!(
            lock.contains(
                "source = { path = \".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/widget-1.0.0-py3-none-any.whl\" }\n\
                 wheels = [\n    \
                 { filename = \"widget-1.0.0-py3-none-any.whl\", hash = \"sha256:1111111111111111111111111111111111111111111111111111111111111111\" },\n\
                 ]\n\
                 \n\
                 [package.metadata]\n\
                 requires-dist = [\n    \
                 { name = \"leftpad\", marker = \"extra == 'fast'\", specifier = \">=1.0\" },\n    \
                 { name = \"rightpad\", specifier = \">=2.0\" },\n\
                 ]\n\
                 provides-extras = [\"fast\"]"
            ),
            "reconstructed [package.metadata] block missing:\n{lock}"
        );
        // The description-body line must never leak into the lock.
        assert!(
            !lock.contains("not-a-real-dep"),
            "body line leaked:\n{lock}"
        );

        // revert byte-restores the original registry lock + pyproject.
        let entry = VendorEntry {
            base_purl: "pkg:pypi/widget@1.0.0".into(),
            ..entry_for(wiring, meta)
        };
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, WIDGET_REGISTRY_PYPROJECT);
        assert_eq!(
            lock, WIDGET_REGISTRY_LOCK,
            "revert must byte-restore uv.lock"
        );
    }

    /// The wheel's `Requires-Dist` / `Provides-Extra` values reach uv.lock
    /// only as TOML strings. A value that would close its own string used to
    /// be spliced in as written: `specifier = ">=1.0", path = "/tmp/evil"`
    /// (a key the wheel chose) or an unclosed inline table no uv command
    /// could parse. Metadata that is not a requirement uv could read back is
    /// refused before either file is written.
    #[tokio::test]
    async fn wheel_metadata_never_reaches_the_lock_as_toml_syntax() {
        let rel_wheel = format!(".socket/vendor/pypi/{UUID}/{WIDGET_WHEEL_NAME}");
        let wire = |metadata: String| {
            let rel_wheel = rel_wheel.clone();
            async move {
                let tmp = write_pair(WIDGET_REGISTRY_PYPROJECT, WIDGET_REGISTRY_LOCK).await;
                write_widget_wheel(tmp.path(), &rel_wheel, &metadata).await;
                let p = load_uv_project(tmp.path()).await.unwrap();
                let wired = wire_uv(
                    &p,
                    tmp.path(),
                    "widget",
                    "1.0.0",
                    &rel_wheel,
                    WIDGET_WHEEL_NAME,
                    WIDGET_WHEEL_SHA,
                    UUID,
                )
                .await;
                (wired, read_pair(tmp.path()).await)
            }
        };
        let head = "Metadata-Version: 2.1\nName: widget\nVersion: 1.0.0\n";
        for (label, line) in [
            (
                "a specifier that closes its string",
                "Requires-Dist: foo >=1.0\", path = \"/tmp/evil",
            ),
            (
                "a quote in an arbitrary-equality version",
                "Requires-Dist: bar ===1.0\"x",
            ),
            ("a quote in an extra", "Requires-Dist: baz[a\"b] >=1.0"),
            ("a quote in a provided extra", "Provides-Extra: fast\", \"x"),
            (
                "a control character in a marker",
                "Requires-Dist: qux ; extra == 'a\u{1}b'",
            ),
            ("a line with no name", "Requires-Dist: >=1.0"),
        ] {
            let (wired, files) = wire(format!("{head}{line}\n\n")).await;
            let err = wired.expect_err(label);
            assert_eq!(err.0, "pypi_uv_metadata_unsupported", "{label}: {}", err.1);
            assert!(!err.1.contains('\u{1}'), "{label}: {:?}", err.1);
            assert_eq!(
                files,
                (
                    WIDGET_REGISTRY_PYPROJECT.to_string(),
                    WIDGET_REGISTRY_LOCK.to_string()
                ),
                "{label}: a refused wheel leaves both files untouched"
            );
        }

        // The quotes and backslashes a marker may hold stay inside its
        // string: uv reads back the marker the wheel declares.
        let marker = "os_name != \"nt\" and platform_release != 'a\\b'";
        let (wired, (_, lock)) = wire(format!(
            "{head}Provides-Extra: brotli\nRequires-Dist: brotlicffi >=0.8.0 ; {marker}\n\n"
        ))
        .await;
        wired.expect("a representable wheel wires");
        let doc: DocumentMut = lock.parse().expect("the wired lock is TOML");
        let widget = doc["package"]
            .as_array_of_tables()
            .unwrap()
            .iter()
            .find(|t| t["name"].as_str() == Some("widget"))
            .unwrap();
        let entry = widget["metadata"]["requires-dist"][0]
            .as_inline_table()
            .unwrap();
        let keys: Vec<&str> = entry.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["name", "marker", "specifier"], "{lock}");
        assert_eq!(entry["marker"].as_str(), Some(marker), "{lock}");
        assert!(
            lock.contains("marker = \"os_name != \\\"nt\\\" and platform_release != 'a\\\\b'\""),
            "the marker keeps uv's basic-string spelling:\n{lock}"
        );
    }

    /// A hand-edited `overrides = []` (uv itself omits the key when empty)
    /// must extend to a well-formed single-element array — never `[, { … }]`,
    /// a leading comma that stops the whole lock from parsing (every later
    /// `uv sync` AND our own next load fail).
    #[tokio::test]
    async fn override_wiring_extends_an_empty_manifest_overrides_array() {
        let empty_overrides_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\noverrides = []\n",
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &empty_overrides_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();

        let (pyproject, lock) = read_pair(tmp.path()).await;
        lock.parse::<DocumentMut>()
            .expect("the wired uv.lock must stay parseable TOML");
        assert_eq!(pyproject, OVERRIDE_TRANSITIVE_PYPROJECT);
        assert_eq!(
            lock, OVERRIDE_TRANSITIVE_LOCK,
            "extending an empty overrides array must byte-match uv's own \
             single-element form"
        );

        // revert byte-restores the empty array, not uv's omitted-key form —
        // the user wrote `overrides = []` and gets it back verbatim.
        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, empty_overrides_lock);
    }

    // ── PEP 735 dependency-groups (requires-dev) fixtures ───────────────
    // Byte-exact uv output (uv 0.11.19, 2026-09-01): a dep declared only in
    // `[dependency-groups]` is recorded in the root unit's
    // `[package.metadata.requires-dev]` groups, never `requires-dist`, and a
    // path source rewrites EVERY group entry with the same specifier→path
    // transformation.

    const DEV_GROUP_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = []

[dependency-groups]
dev = ["six==1.16.0"]
"#;

    const DEV_GROUP_PATH_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = []

[dependency-groups]
dev = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    const DEV_GROUP_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }

[package.dev-dependencies]
dev = [
    { name = "six" },
]

[package.metadata]

[package.metadata.requires-dev]
dev = [{ name = "six", specifier = "==1.16.0" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const DEV_GROUP_PATH_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }

[package.dev-dependencies]
dev = [
    { name = "six" },
]

[package.metadata]

[package.metadata.requires-dev]
dev = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]

[[package]]
name = "six"
version = "1.16.0"
source = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
wheels = [
    { filename = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" },
]
"#;

    const MIXED_SURFACES_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[dependency-groups]
dev = ["six==1.16.0"]
lint = ["six==1.16.0"]
"#;

    const MIXED_SURFACES_PATH_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[dependency-groups]
dev = ["six==1.16.0"]
lint = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    const MIXED_SURFACES_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.dev-dependencies]
dev = [
    { name = "six" },
]
lint = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", specifier = "==1.16.0" }]

[package.metadata.requires-dev]
dev = [{ name = "six", specifier = "==1.16.0" }]
lint = [{ name = "six", specifier = "==1.16.0" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const MIXED_SURFACES_PATH_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.dev-dependencies]
dev = [
    { name = "six" },
]
lint = [
    { name = "six" },
]

[package.metadata]
requires-dist = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]

[package.metadata.requires-dev]
dev = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]
lint = [{ name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }]

[[package]]
name = "six"
version = "1.16.0"
source = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
wheels = [
    { filename = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" },
]
"#;

    /// A dep declared ONLY under PEP 735 `[dependency-groups]` classifies
    /// Direct (sources apply to it), but uv records it in the root unit's
    /// `[package.metadata.requires-dev]`, never `requires-dist` — wiring
    /// must rewrite the group entry, not refuse with a root-missing error.
    #[tokio::test]
    async fn dev_group_wiring_matches_fixture_byte_identically() {
        let tmp = write_pair(DEV_GROUP_REGISTRY_PYPROJECT, DEV_GROUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Direct);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, DEV_GROUP_PATH_PYPROJECT);
        assert_eq!(
            lock, DEV_GROUP_PATH_LOCK,
            "uv.lock must byte-match uv's own dev-group path-source output"
        );
        assert_eq!(meta.dep_class, "direct");
        assert_eq!(meta.original_specifier.as_deref(), Some("==1.16.0"));
        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dev"
            ]
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, DEV_GROUP_REGISTRY_PYPROJECT);
        assert_eq!(lock, DEV_GROUP_REGISTRY_LOCK);
    }

    /// A dep declared in project.dependencies AND several dependency-groups:
    /// uv rewrites the requires-dist entry AND every requires-dev group
    /// entry to the path shape — so must we, or `uv lock --check` goes red.
    #[tokio::test]
    async fn mixed_surfaces_wiring_rewrites_every_metadata_entry() {
        let tmp = write_pair(
            MIXED_SURFACES_REGISTRY_PYPROJECT,
            MIXED_SURFACES_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Direct);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, MIXED_SURFACES_PATH_PYPROJECT);
        assert_eq!(
            lock, MIXED_SURFACES_PATH_LOCK,
            "every requires-dist/requires-dev entry must be rewritten"
        );
        assert_eq!(meta.original_specifier.as_deref(), Some("==1.16.0"));
        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dist",
                "uv_lock_requires_dev",
                "uv_lock_requires_dev"
            ]
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, MIXED_SURFACES_REGISTRY_PYPROJECT);
        assert_eq!(lock, MIXED_SURFACES_REGISTRY_LOCK);
    }

    /// A PEP 508 direct reference (`name @ https://…`) has no PEP 440
    /// specifier form — it must fail closed (the wheel is refused, naming
    /// the line) rather than sail through as the bogus
    /// `specifier = "@https://…"` uv refuses to parse back.
    #[test]
    fn parse_requires_dist_rejects_direct_url_references() {
        for line in [
            "foo @ https://example.com/foo-1.0-py3-none-any.whl",
            // extras + marker variants are equally direct references
            "foo[fast] @ git+https://example.com/foo.git ; extra == 'x'",
        ] {
            let why = parse_requires_dist(line).unwrap_err();
            assert!(why.contains("direct reference"), "{line}: {why}");
        }

        // block-level: one direct-reference line refuses the WHOLE block
        let text = "Name: widget\n\
                    Requires-Dist: leftpad >=1.0\n\
                    Requires-Dist: foo @ https://example.com/foo-1.0-py3-none-any.whl\n\
                    \n\
                    body\n";
        let why = render_package_metadata_block(text).unwrap_err();
        assert!(
            why.starts_with("Requires-Dist `foo @ https://example.com/foo-1.0-py3-none-any.whl`"),
            "{why}"
        );
    }

    /// What a lock entry's strings may hold: uv parses `specifier` as a
    /// PEP 440 specifier set and `extras` / `provides-extras` as names
    /// when it loads the lock, so anything else is refused here.
    #[test]
    fn parse_requires_dist_accepts_only_what_uv_reads_back() {
        // The specifiers are the ones uv 0.11.19 loads from a lock, and
        // refuses to (`Failed to parse uv.lock`).
        for line in [
            "foo",
            "foo>=1.0",
            "foo (>= 1.0, < 2)",
            "foo==1.0.*",
            "foo!=1.5.*",
            "foo==1.*",
            "foo!=1.5.7,<2.0,>=1.5.6",
            "foo~=1.4.2",
            "foo~=1.0.dev1",
            "foo===1.0",
            "foo===1.0+local",
            "foo>=1.0rc1",
            "foo>=v1.26",
            "foo<1.0a",
            "foo>=1.0.post",
            "foo==1.0-1",
            "foo==1.0+local.1",
            "foo!=1.0+local",
            "foo==1!2.0",
            "foo<=2!1.0.post1.dev2",
            "foo>=1.0;",
            "Foo_Bar.baz[A_b,c.d]>=1 ; python_version < \"3.8\"",
        ] {
            parse_requires_dist(line).unwrap_or_else(|why| panic!("{line}: {why}"));
        }
        for (line, why) in [
            ("foo >=1.0\", path = \"/tmp/evil", "PEP 440"),
            ("foo ===1.0\"x", "PEP 440"),
            ("foo ===1.26.18x", "PEP 440"),
            ("foo >=", "PEP 440"),
            ("foo >=1.0,", "PEP 440"),
            ("foo ,>=1.0", "PEP 440"),
            ("foo >=1.0.*", "PEP 440"),
            ("foo ==1.0a1.*", "PEP 440"),
            ("foo ==1.0.dev1.*", "PEP 440"),
            ("foo ==*", "PEP 440"),
            ("foo ~=1", "PEP 440"),
            ("foo ~=1.0+local", "PEP 440"),
            ("foo >=1.0+local", "PEP 440"),
            ("foo >=1_0", "PEP 440"),
            ("foo =1.0", "PEP 440"),
            ("foo 1.0", "PEP 440"),
            ("foo[a\"b]", "extra"),
            ("foo[-a]", "extra"),
            ("foo[a", "unclosed"),
            ("-foo", "distribution name"),
            ("foo-", "distribution name"),
            ("foo ; extra == 'a\u{7}'", "control character"),
        ] {
            let err = parse_requires_dist(line).unwrap_err();
            assert!(err.contains(why), "{line:?}: {err}");
        }
        assert!(render_package_metadata_block("Name: x\nProvides-Extra: a\"b\n\n").is_err());
        assert!(render_package_metadata_block("Name: x\nProvides-Extra: A_b\n\n").is_ok());
    }

    // ── load/wire refusal edges ──────────────────────────────────────────

    /// Load-side error tuples for malformed pyproject shapes: an unparseable
    /// pyproject.toml and a `[project]` with no `name`.
    #[tokio::test]
    async fn load_refuses_unparseable_or_nameless_pyproject() {
        let tmp = write_pair("not = [broken\n", DIRECT_REGISTRY_LOCK).await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("pyproject.toml does not parse"), "{}", err.1);

        let tmp = write_pair("[project]\nversion = \"0.1.0\"\n", DIRECT_REGISTRY_LOCK).await;
        let err = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_root_missing");
        assert!(err.1.contains("no [project] name"), "{}", err.1);
    }

    /// `[tool]` whose `uv` key is not a standard table sails past the load
    /// guards (they use `item_get` and skip a non-table), so wire's
    /// `ensure_table` is the first place the shape is caught — it must
    /// refuse BEFORE any write, leaving both files byte-untouched.
    #[tokio::test]
    async fn wire_refuses_non_table_tool_uv_before_any_write() {
        let pyproject = format!("{DIRECT_REGISTRY_PYPROJECT}\n[tool]\nuv = 3\n");
        let tmp = write_pair(&pyproject, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();

        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("is not a standard table"), "{}", err.1);

        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, pyproject, "refusal must precede any pyproject write");
        assert_eq!(
            lock, DIRECT_REGISTRY_LOCK,
            "refusal must precede any lock write"
        );
    }

    /// Two real single-project lock shapes that must load clean: a
    /// `[manifest] members` list naming ONLY the root (the workspace
    /// refusal's fall-through edge) and a lock with no `revision` key at all
    /// (older uv emits none) — the latter must round-trip `None` into
    /// [`UvMeta`] with zero warnings.
    #[tokio::test]
    async fn load_tolerates_root_only_members_and_revisionless_lock() {
        let members_lock = DIRECT_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\nmembers = [\n    \"proj\",\n]\n",
        );
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, &members_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);

        let revisionless_lock = DIRECT_REGISTRY_LOCK.replace("revision = 3\n", "");
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, &revisionless_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert_eq!(p.lock_revision, None);

        let (_, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        assert_eq!(meta.lock_revision, None);
        let (_, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            lock,
            DIRECT_PATH_LOCK.replace("revision = 3\n", ""),
            "the wired revisionless lock must still byte-match uv's shape"
        );
    }

    /// #979: every non-standard-table spelling of the chain `wire_uv`
    /// edits (inline `sources = {…}`, `[tool] uv = {…}`, dotted
    /// `uv.sources = {…}`) is refused by the PREFLIGHT with the exact code
    /// and detail the wet run's `ensure_table` raises, so a dry run (which
    /// returns before wire) previews the same refusal and the real run
    /// refuses before the prebuilt download.
    #[tokio::test]
    async fn guards_refuse_non_standard_uv_tables_like_wire() {
        let direct_cases = [
            "\n[tool.uv]\nsources = { idna = { index = \"pypi\" } }\n",
            "\n[tool]\nuv = { sources = { idna = { index = \"pypi\" } }, index = [{ name = \"pypi\", url = \"https://pypi.org/simple\" }] }\n",
            "\n[tool]\nuv.sources = { idna = { index = \"pypi\" } }\n",
            "\n[tool]\nuv = 3\n",
        ];
        for extra in direct_cases {
            let pyproject = format!("{DIRECT_REGISTRY_PYPROJECT}{extra}");
            let tmp = write_pair(&pyproject, DIRECT_REGISTRY_LOCK).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let guard = check_target_guards(&p, "six", "1.16.0", UUID).unwrap_err();
            let wire = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_err();
            assert_eq!(guard, wire, "{extra}: preflight must match wire");
            assert_eq!(guard.0, "pypi_uv_lock_parse_failed", "{extra}");
            assert_eq!(
                guard.1, "pyproject.toml [tool.uv.sources] is not a standard table",
                "{extra}"
            );
            let (py, lock) = read_pair(tmp.path()).await;
            assert_eq!(py, pyproject, "{extra}: pyproject untouched");
            assert_eq!(lock, DIRECT_REGISTRY_LOCK, "{extra}: lock untouched");
        }

        // A transitive package is wired through `[tool.uv]
        // override-dependencies` first, so wire names `[tool.uv]`.
        let transitive_cases = ["\n[tool]\nuv = { constraint-dependencies = [\"six==1.16.0\"] }\n"];
        for extra in transitive_cases {
            let pyproject = format!("{TRANSITIVE_REGISTRY_PYPROJECT}{extra}");
            let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let guard = check_target_guards(&p, "six", "1.16.0", UUID).unwrap_err();
            let wire = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_err();
            assert_eq!(guard, wire, "{extra}: preflight must match wire");
            assert_eq!(guard.0, "pypi_uv_lock_parse_failed", "{extra}");
            assert_eq!(
                guard.1, "pyproject.toml [tool.uv] is not a standard table",
                "{extra}"
            );
        }

        // Standard and header-less (implied by a sub-table) tables, and a
        // transitive package under a dotted `uv.override-dependencies`,
        // stay wireable.
        let ok_cases = [
            (DIRECT_REGISTRY_PYPROJECT, "\n[tool.uv]\npackage = true\n"),
            (
                DIRECT_REGISTRY_PYPROJECT,
                "\n[tool.uv.sources.idna]\nindex = \"pypi\"\n",
            ),
            (DIRECT_REGISTRY_PYPROJECT, "\n[tool]\nuv.package = true\n"),
            (TRANSITIVE_REGISTRY_PYPROJECT, "\n[tool.uv]\nsources = {}\n"),
        ];
        for (base, extra) in ok_cases {
            let lock = if base == DIRECT_REGISTRY_PYPROJECT {
                DIRECT_REGISTRY_LOCK
            } else {
                TRANSITIVE_REGISTRY_LOCK
            };
            let tmp = write_pair(&format!("{base}{extra}"), lock).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let got = check_target_guards(&p, "six", "1.16.0", UUID);
            if base == DIRECT_REGISTRY_PYPROJECT {
                assert_eq!(got, Ok(UvTarget::Fresh), "{extra}");
            } else {
                // Transitive + inline sources: [tool.uv] is fine, the
                // sources link is not.
                assert_eq!(
                    got.unwrap_err().1,
                    "pyproject.toml [tool.uv.sources] is not a standard table",
                    "{extra}"
                );
            }
        }
    }

    /// A `[tool.uv.sources]` entry or an override pin for a DIFFERENT
    /// package must be tolerated (Fresh), not refused — the guards skip
    /// non-matching entries.
    #[tokio::test]
    async fn guards_tolerate_foreign_sources_and_overrides() {
        let tmp = write_pair(
            &format!(
                "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources]\nother-pkg = {{ path = \"../local/other\" }}\n"
            ),
            DIRECT_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            check_target_guards(&p, "six", "1.16.0", UUID),
            Ok(UvTarget::Fresh),
            "a sources entry for another package must not refuse"
        );

        let tmp = write_pair(
            &format!(
                "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"other-pkg==1.0\"]\n"
            ),
            TRANSITIVE_REGISTRY_LOCK,
        )
        .await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            check_target_guards(&p, "six", "1.16.0", UUID),
            Ok(UvTarget::Fresh),
            "an override pin for another package must not refuse"
        );
    }

    // ── pre-existing user config: override array + [manifest] section ───

    /// The user already pins one package via `[tool.uv] override-dependencies`
    /// and we vendor a DIFFERENT transitive dep: wire must APPEND to the
    /// existing array (Rewritten record with old/new array texts), and revert
    /// must restore the user's one-element array while keeping their
    /// `[tool.uv]` table alive.
    #[tokio::test]
    async fn override_wiring_appends_to_existing_override_dependencies_and_reverts() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"other-pkg==1.0\"]\n"
        );
        let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Transitive);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        assert_eq!(
            wired_py,
            OVERRIDE_TRANSITIVE_PYPROJECT.replace(
                "override-dependencies = [\"six==1.16.0\"]",
                "override-dependencies = [\"other-pkg==1.0\", \"six==1.16.0\"]",
            ),
            "our pin must be appended to the user's array"
        );
        assert_eq!(wired_lock, OVERRIDE_TRANSITIVE_LOCK);
        assert_eq!(meta.dep_class, "override");

        let rec = wiring.iter().find(|w| w.kind == "uv_override").unwrap();
        assert_eq!(rec.action, WiringAction::Rewritten);
        assert_eq!(
            rec.original.as_ref().and_then(serde_json::Value::as_str),
            Some("[\"other-pkg==1.0\"]")
        );
        assert_eq!(
            rec.new.as_ref().and_then(serde_json::Value::as_str),
            Some("[\"other-pkg==1.0\", \"six==1.16.0\"]")
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py, pyproject,
            "the user's own pin keeps [tool.uv] alive after revert"
        );
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// A pre-existing single-line non-empty `[manifest] overrides` array
    /// gains our element with `, ` separation (Rewritten record), and revert
    /// byte-restores the user's array.
    #[tokio::test]
    async fn override_wiring_extends_a_single_line_manifest_overrides_array() {
        let one_el = "overrides = [{ name = \"other\", path = \"o.whl\" }]";
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            &format!("requires-python = \">=3.10\"\n\n[manifest]\n{one_el}\n"),
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        assert_eq!(wired_py, OVERRIDE_TRANSITIVE_PYPROJECT);
        assert_eq!(
            wired_lock,
            OVERRIDE_TRANSITIVE_LOCK.replace(
                &format!("overrides = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]"),
                &format!(
                    "overrides = [{{ name = \"other\", path = \"o.whl\" }}, {{ name = \"six\", path = \"{REL_WHEEL}\" }}]"
                ),
            )
        );
        wired_lock
            .parse::<DocumentMut>()
            .expect("the wired uv.lock must stay parseable TOML");

        let rec = wiring
            .iter()
            .find(|w| w.kind == "uv_lock_manifest_overrides")
            .unwrap();
        assert_eq!(rec.action, WiringAction::Rewritten);
        assert_eq!(
            rec.original.as_ref().and_then(serde_json::Value::as_str),
            Some("[{ name = \"other\", path = \"o.whl\" }]")
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, input_lock, "the user's overrides array is restored");
    }

    /// A pre-existing MULTI-LINE `[manifest] overrides` array gains our
    /// element as an indented line before the closing bracket, and revert
    /// byte-restores it.
    #[tokio::test]
    async fn override_wiring_extends_a_multi_line_manifest_overrides_array() {
        let ml = "overrides = [\n    { name = \"other\", path = \"o.whl\" },\n]";
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            &format!("requires-python = \">=3.10\"\n\n[manifest]\n{ml}\n"),
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        assert_eq!(wired_py, OVERRIDE_TRANSITIVE_PYPROJECT);
        assert_eq!(
            wired_lock,
            OVERRIDE_TRANSITIVE_LOCK.replace(
                &format!("overrides = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]"),
                &format!(
                    "overrides = [\n    {{ name = \"other\", path = \"o.whl\" }},\n    {{ name = \"six\", path = \"{REL_WHEEL}\" }},\n]"
                ),
            ),
            "our element must be inserted before the closing bracket, indented"
        );
        wired_lock
            .parse::<DocumentMut>()
            .expect("the wired uv.lock must stay parseable TOML");

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, input_lock);
    }

    /// `[manifest]` exists (a root-only members list) but has no `overrides`
    /// key: wire adds the key right under the header (Added record NOT
    /// prefixed with `[manifest]`), and revert removes exactly that line —
    /// never the user's section.
    #[tokio::test]
    async fn override_wiring_adds_overrides_key_under_existing_manifest_header() {
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\nmembers = [\n    \"proj\",\n]\n",
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let overrides_line = format!("overrides = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]");
        let (_, wired_lock) = read_pair(tmp.path()).await;
        assert_eq!(
            wired_lock,
            OVERRIDE_TRANSITIVE_LOCK.replace(
                &format!("{overrides_line}\n"),
                &format!("{overrides_line}\nmembers = [\n    \"proj\",\n]\n"),
            ),
            "the overrides key must land right under the [manifest] header"
        );
        wired_lock
            .parse::<DocumentMut>()
            .expect("the wired uv.lock must stay parseable TOML");

        let rec = wiring
            .iter()
            .find(|w| w.kind == "uv_lock_manifest_overrides")
            .unwrap();
        assert_eq!(rec.action, WiringAction::Added);
        assert_eq!(
            rec.new.as_ref().and_then(serde_json::Value::as_str),
            Some(overrides_line.as_str()),
            "an added key (not a created section) must not carry the [manifest] header"
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, input_lock, "only our added line may be removed");
    }

    /// A third-party edit to the REWRITTEN `[manifest] overrides` array
    /// around our unchanged element (a sibling replaced, ours moved) is not
    /// drift of OUR element: revert removes just our element and keeps the
    /// user's reshaping (#806).
    #[tokio::test]
    async fn revert_removes_our_element_from_a_reshaped_manifest_overrides_array() {
        let one_el = "overrides = [{ name = \"other\", path = \"o.whl\" }]";
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            &format!("requires-python = \">=3.10\"\n\n[manifest]\n{one_el}\n"),
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        // Drift: the user reshaped the overrides array around our element
        // (still routing six through the vendored wheel). NOT convergence —
        // hand-removing our element back to the recorded original array is
        // (covered by the converged-revert tests).
        let (_, wired_lock) = read_pair(tmp.path()).await;
        let tampered = wired_lock.replace(
            &format!(
                "[{{ name = \"other\", path = \"o.whl\" }}, {{ name = \"six\", path = \"{REL_WHEEL}\" }}]"
            ),
            &format!(
                "[{{ name = \"six\", path = \"{REL_WHEEL}\" }}, {{ name = \"extra\", path = \"e.whl\" }}]"
            ),
        );
        assert_ne!(tampered, wired_lock, "the tamper must hit the array");
        tokio::fs::write(tmp.path().join("uv.lock"), &tampered)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        let expected = input_lock.replace(
            "[{ name = \"other\", path = \"o.whl\" }]",
            "[{ name = \"extra\", path = \"e.whl\" }]",
        );
        assert_eq!(
            lock, expected,
            "our element is removed; the user's reshaping of the array stays"
        );
    }

    // ── pyproject-side drift + forward-compat revert arms ────────────────

    /// The `[tool.uv.sources]` line we wrote was EDITED by hand — still
    /// routing six through the vendored wheel: revert warns and leaves the
    /// pyproject alone while still reverting the lock. (A line REMOVED by
    /// hand is convergence, not drift — the converged-revert tests below.)
    #[tokio::test]
    async fn revert_warns_and_skips_when_sources_line_was_edited() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (wired_py, _) = read_pair(tmp.path()).await;
        let tampered = wired_py.replace(
            &format!("six = {{ path = \"{REL_WHEEL}\" }}\n"),
            &format!("six = {{ path = \"{REL_WHEEL}\", editable = false }}\n"),
        );
        assert_ne!(tampered, wired_py, "the tamper must edit the sources line");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &tampered)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(outcome.warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            outcome.warnings[0].detail.contains("pyproject.toml"),
            "{}",
            outcome.warnings[0].detail
        );
        // The ledger key reads as recorded, never as `Some("…")` (#1608).
        assert!(
            outcome.warnings[0]
                .detail
                .contains("fragment for six changed since vendoring"),
            "{}",
            outcome.warnings[0].detail
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, tampered, "the drifted pyproject is left alone");
        assert_ne!(
            lock, DIRECT_REGISTRY_LOCK,
            "PAIR GATE: the lock stays wired with its drift-kept pyproject"
        );
        assert!(lock.contains(REL_WHEEL), "{lock}");
    }

    /// Wire six 1.16.0 into `pyproject` + `lock`, rewrite the wired
    /// pyproject with `respell` (which must change it), and revert. Returns
    /// the guard's answer for the respelled pair, the revert's warnings and
    /// the two files as the revert left them.
    async fn revert_after_respelling(
        pyproject: &str,
        lock: &str,
        respell: impl FnOnce(&str) -> String,
    ) -> (
        Result<UvTarget, (&'static str, String)>,
        Vec<String>,
        String,
        String,
    ) {
        let tmp = write_pair(pyproject, lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, _) = read_pair(tmp.path()).await;
        let respelled = respell(&wired_py);
        assert_ne!(respelled, wired_py, "the respelling must change the file");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &respelled)
            .await
            .unwrap();
        let guard = match load_uv_project(tmp.path()).await {
            Ok(p) => check_target_guards(&p, "six", "1.16.0", UUID),
            Err(e) => Err(e),
        };
        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let warnings = outcome
            .warnings
            .iter()
            .map(|w| format!("{}: {}", w.code, w.detail))
            .collect();
        let (py, lock) = read_pair(tmp.path()).await;
        (guard, warnings, py, lock)
    }

    /// The `[tool.uv.sources]` line vendor wrote, respelled without a change
    /// of meaning: folded into a dotted key under `[tool.uv]` (what
    /// pyproject-fmt's default `table_format = "short"` does to the table),
    /// respaced, requoted, commented, or split into a sub-table. The guard a
    /// second `vendor` run asks reads each as this patch's own entry, in
    /// sync; the revert must read it the same way and restore the pair
    /// byte for byte (#2905).
    #[tokio::test]
    async fn revert_restores_a_sources_line_respelled_without_a_change_of_meaning() {
        let line = format!("six = {{ path = \"{REL_WHEEL}\" }}");
        let table = format!("[tool.uv.sources]\n{line}");
        let respellings: [(&str, &str, String); 9] = [
            (
                "folded into a dotted key",
                &table,
                format!("[tool.uv]\nsources.{line}"),
            ),
            (
                "inner spaces dropped",
                &line,
                format!("six = {{path = \"{REL_WHEEL}\"}}"),
            ),
            (
                "a literal string",
                &line,
                format!("six = {{ path = '{REL_WHEEL}' }}"),
            ),
            (
                "an aligned =",
                &line,
                format!("six    = {{ path = \"{REL_WHEEL}\" }}"),
            ),
            ("a comment after it", &line, format!("{line}  # vendored")),
            (
                "a ./ in front of the path",
                &line,
                format!("six = {{ path = \"./{REL_WHEEL}\" }}"),
            ),
            (
                "a sub-table",
                &table,
                format!("[tool.uv.sources.six]\npath = \"{REL_WHEEL}\""),
            ),
            (
                "folded, with CRLF line endings",
                &table,
                format!("[tool.uv]\r\nsources.{line}"),
            ),
            (
                "folded into an inline table",
                &table,
                format!("[tool.uv]\nsources = {{ {line} }}"),
            ),
        ];
        let mut failures = Vec::new();
        for (what, from, to) in respellings {
            let crlf = to.contains('\r');
            let original = if crlf {
                DIRECT_REGISTRY_PYPROJECT.replace('\n', "\r\n")
            } else {
                DIRECT_REGISTRY_PYPROJECT.to_string()
            };
            let (guard, warnings, py, lock) =
                revert_after_respelling(&original, DIRECT_REGISTRY_LOCK, |wired| {
                    if crlf {
                        wired.replace(&from.replace('\n', "\r\n"), &to)
                    } else {
                        wired.replace(from, &to)
                    }
                })
                .await;
            assert_eq!(
                guard,
                Ok(UvTarget::InSync),
                "{what}: the wire guard reads the respelled entry as this patch's own"
            );
            if !warnings.is_empty() || lock != DIRECT_REGISTRY_LOCK || py != original {
                failures.push(format!(
                    "{what}: warnings {warnings:?}; lock restored: {}; pyproject: {py:?}",
                    lock == DIRECT_REGISTRY_LOCK,
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "the revert left a respelled entry in place:\n{}",
            failures.join("\n")
        );
    }

    /// A respelled entry is removed and nothing else: the user's own
    /// source, its comments and the file's CRLF endings keep their bytes.
    #[tokio::test]
    async fn revert_of_a_respelled_sources_line_keeps_every_other_line() {
        for ending in ["\n", "\r\n"] {
            let original = format!(
                "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\n# local forks\nsources.localpkg = {{ path = \"./localpkg\" }}  # mine\n\n[tool.ruff]\nline-length = 100\n"
            )
            .replace('\n', ending);
            let (guard, warnings, py, lock) =
                revert_after_respelling(&original, DIRECT_REGISTRY_LOCK, |wired| {
                    wired.replace(
                        &format!("sources.six = {{ path = \"{REL_WHEEL}\" }}"),
                        &format!("sources.six = {{path = \"{REL_WHEEL}\"}}  # patched"),
                    )
                })
                .await;
            assert_eq!(guard, Ok(UvTarget::InSync), "{ending:?}");
            assert!(warnings.is_empty(), "{ending:?}: {warnings:?}");
            assert_eq!(py, original, "{ending:?}: only vendor's entry is removed");
            assert_eq!(lock, DIRECT_REGISTRY_LOCK, "{ending:?}");
        }
    }

    /// The `override-dependencies` array vendor added for a transitive
    /// package, laid out another way (pyproject-fmt spaces the brackets; a
    /// long array goes one element per line), with or without the sources
    /// table folded beside it: still vendor's own, and the revert restores
    /// the pair byte for byte (#2905).
    #[tokio::test]
    async fn revert_restores_an_added_override_array_laid_out_another_way() {
        let array = "override-dependencies = [\"six==1.16.0\"]";
        let source = format!("six = {{ path = \"{REL_WHEEL}\" }}");
        let tail = format!("[tool.uv]\n{array}\n\n[tool.uv.sources]\n{source}");
        let respellings: [(&str, &str, String); 4] = [
            (
                "spaced brackets",
                array,
                "override-dependencies = [ \"six==1.16.0\" ]".to_string(),
            ),
            (
                "one element per line",
                array,
                "override-dependencies = [\n  \"six==1.16.0\",\n]".to_string(),
            ),
            (
                "the table folded, the array as written",
                &tail,
                format!("[tool.uv]\n{array}\nsources.{source}"),
            ),
            (
                "the table folded, spaced brackets",
                &tail,
                format!("[tool.uv]\noverride-dependencies = [ \"six==1.16.0\" ]\nsources.{source}"),
            ),
        ];
        let mut failures = Vec::new();
        for (what, from, to) in respellings {
            let (guard, warnings, py, lock) = revert_after_respelling(
                TRANSITIVE_REGISTRY_PYPROJECT,
                TRANSITIVE_REGISTRY_LOCK,
                |wired| wired.replace(from, &to),
            )
            .await;
            assert_eq!(guard, Ok(UvTarget::InSync), "{what}");
            if !warnings.is_empty()
                || lock != TRANSITIVE_REGISTRY_LOCK
                || py != TRANSITIVE_REGISTRY_PYPROJECT
            {
                failures.push(format!(
                    "{what}: warnings {warnings:?}; lock restored: {}; pyproject: {py:?}",
                    lock == TRANSITIVE_REGISTRY_LOCK,
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "the revert left a respelled override in place:\n{}",
            failures.join("\n")
        );
    }

    /// The user's `override-dependencies` array that vendor appended to,
    /// laid out another way or sorted: vendor's element goes, the user's
    /// stay in the layout the file has now, and the lock is restored. An
    /// array already back to the user's elements under another layout is
    /// convergence (#2905).
    #[tokio::test]
    async fn revert_removes_its_element_from_an_extended_override_array_laid_out_another_way() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"attrs==23.1.0\"]\n"
        );
        let wrote = "[\"attrs==23.1.0\", \"six==1.16.0\"]";
        let layouts = [
            (
                "spaced brackets",
                "[ \"attrs==23.1.0\", \"six==1.16.0\" ]",
                "[ \"attrs==23.1.0\" ]",
            ),
            (
                "one element per line",
                "[\n  \"attrs==23.1.0\",\n  \"six==1.16.0\",\n]",
                "[\n  \"attrs==23.1.0\",\n]",
            ),
            (
                "vendor's element sorted first",
                "[\"six==1.16.0\", \"attrs==23.1.0\"]",
                "[\"attrs==23.1.0\"]",
            ),
            (
                "one per line, vendor's element first",
                "[\n  \"six==1.16.0\",\n  \"attrs==23.1.0\",\n]",
                "[\n  \"attrs==23.1.0\",\n]",
            ),
            (
                "a comment on vendor's own line",
                "[\n  \"attrs==23.1.0\",\n  \"six==1.16.0\"  # the patched one\n]",
                "[\n  \"attrs==23.1.0\"\n]",
            ),
        ];
        for (what, to, left) in layouts {
            let (_, warnings, py, lock) =
                revert_after_respelling(&pyproject, TRANSITIVE_REGISTRY_LOCK, |wired| {
                    wired.replace(wrote, to)
                })
                .await;
            assert!(warnings.is_empty(), "{what}: {warnings:?}");
            assert_eq!(
                py,
                pyproject.replace("[\"attrs==23.1.0\"]", left),
                "{what}: vendor's element and its sources entry go, the user's layout stays"
            );
            assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK, "{what}");
        }

        // The element and the sources entry taken out by hand, the array
        // left in the formatter's layout: nothing to restore, not drift.
        let source = format!("\n[tool.uv.sources]\nsix = {{ path = \"{REL_WHEEL}\" }}\n");
        let (_, warnings, py, lock) =
            revert_after_respelling(&pyproject, TRANSITIVE_REGISTRY_LOCK, |wired| {
                wired
                    .replace(wrote, "[ \"attrs==23.1.0\" ]")
                    .replace(&source, "")
            })
            .await;
        assert!(warnings.is_empty(), "hand-restored: {warnings:?}");
        assert_eq!(
            py,
            pyproject.replace("[\"attrs==23.1.0\"]", "[ \"attrs==23.1.0\" ]")
        );
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// A TOML comment belongs to what follows it, so removing an entry
    /// from the parsed document would take along a comment line above it
    /// or a comment ending the line before it. Those are the user's: a
    /// respelled entry whose removal would lose one stays drift with both
    /// files kept, and a comment the removal leaves alone is no obstacle.
    #[tokio::test]
    async fn revert_never_takes_a_users_comment_with_a_respelled_entry() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"attrs==23.1.0\"]\n"
        );
        let wrote = "[\"attrs==23.1.0\", \"six==1.16.0\"]";
        let kept: [(&str, &str); 5] = [
            (
                "a comment ending the line before vendor's element",
                "[\n  \"attrs==23.1.0\",  # pinned for CVE-1\n  \"six==1.16.0\",\n]",
            ),
            (
                "a comment ending the line before it that names the requirement",
                "[\n  \"attrs==23.1.0\",  # bump with six==1.16.0\n  \"six==1.16.0\",\n]",
            ),
            (
                "a comment line above vendor's element",
                "[\n  \"attrs==23.1.0\",\n  # reviewed 2026-12\n  \"six==1.16.0\",\n]",
            ),
            (
                "a comment line above it that names the requirement",
                "[\n  \"attrs==23.1.0\",\n  # six==1.16.0 carries the fix\n  \"six==1.16.0\",\n]",
            ),
            (
                "a comment line above vendor's element, sorted first",
                "[\n  # reviewed 2026-12\n  \"six==1.16.0\",\n  \"attrs==23.1.0\",\n]",
            ),
        ];
        for (what, layout) in kept {
            let mut respelled = String::new();
            let (_, warnings, py, lock) =
                revert_after_respelling(&pyproject, TRANSITIVE_REGISTRY_LOCK, |wired| {
                    respelled = wired.replace(wrote, layout);
                    respelled.clone()
                })
                .await;
            assert_eq!(warnings.len(), 1, "{what}: {warnings:?}");
            assert!(
                warnings[0].starts_with("vendor_lock_entry_drifted: pyproject.toml"),
                "{what}: {warnings:?}"
            );
            assert_eq!(py, respelled, "{what}: the pyproject is left alone");
            assert!(lock.contains(REL_WHEEL), "{what}: PAIR GATE");
        }

        // The comment sits above the user's own element, after vendor's:
        // nothing of it hangs off the element that goes.
        let (_, warnings, py, lock) =
            revert_after_respelling(&pyproject, TRANSITIVE_REGISTRY_LOCK, |wired| {
                wired.replace(
                    wrote,
                    "[\n  \"six==1.16.0\",\n  # pinned for CVE-1\n  \"attrs==23.1.0\",\n]",
                )
            })
            .await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            py,
            pyproject.replace(
                "[\"attrs==23.1.0\"]",
                "[\n  # pinned for CVE-1\n  \"attrs==23.1.0\",\n]"
            ),
            "vendor's element goes, the user's comment stays"
        );
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);

        // A comment line above the folded sources entry.
        let source = format!("six = {{ path = \"{REL_WHEEL}\" }}");
        let mut respelled = String::new();
        let (_, warnings, py, lock) =
            revert_after_respelling(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK, |wired| {
                respelled = wired.replace(
                    &format!("[tool.uv.sources]\n{source}"),
                    &format!("[tool.uv]\n# see SEC-123\nsources.{source}"),
                );
                respelled.clone()
            })
            .await;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("vendor_lock_entry_drifted: pyproject.toml"),
            "{warnings:?}"
        );
        assert_eq!(py, respelled, "the pyproject is left alone");
        assert!(lock.contains(REL_WHEEL), "PAIR GATE");
    }

    /// A respelling that also changes what the wiring means is the user's
    /// edit: drift, with both files kept as they are.
    #[tokio::test]
    async fn revert_keeps_a_respelled_entry_whose_meaning_changed() {
        let source = format!("six = {{ path = \"{REL_WHEEL}\" }}");
        let table = format!("[tool.uv.sources]\n{source}");
        let direct: [(&str, &str, String); 2] = [
            (
                "a sub-table with another key",
                &table,
                format!("[tool.uv.sources.six]\npath = \"{REL_WHEEL}\"\neditable = false"),
            ),
            (
                "folded, with another key",
                &table,
                format!("[tool.uv]\nsources.six = {{ path = \"{REL_WHEEL}\", editable = false }}"),
            ),
        ];
        for (what, from, to) in direct {
            let mut respelled = String::new();
            let (_, warnings, py, lock) =
                revert_after_respelling(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK, |wired| {
                    respelled = wired.replace(from, &to);
                    respelled.clone()
                })
                .await;
            assert_eq!(warnings.len(), 1, "{what}: {warnings:?}");
            assert!(
                warnings[0].starts_with("vendor_lock_entry_drifted: pyproject.toml"),
                "{what}: {warnings:?}"
            );
            assert_eq!(py, respelled, "{what}: the pyproject is left alone");
            assert!(lock.contains(REL_WHEEL), "{what}: PAIR GATE");
        }

        // An added override array that gained the user's own element, in
        // another layout: the array is no longer what vendor wrote.
        let mut respelled = String::new();
        let (_, warnings, py, lock) = revert_after_respelling(
            TRANSITIVE_REGISTRY_PYPROJECT,
            TRANSITIVE_REGISTRY_LOCK,
            |wired| {
                respelled = wired.replace(
                    "[\"six==1.16.0\"]",
                    "[ \"six==1.16.0\", \"attrs==23.1.0\" ]",
                );
                respelled.clone()
            },
        )
        .await;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("vendor_lock_entry_drifted: pyproject.toml"),
            "{warnings:?}"
        );
        assert_eq!(py, respelled, "the user's array is left alone");
        assert!(lock.contains(REL_WHEEL), "PAIR GATE");
    }

    /// LIVENESS CONTRACT (vendor/mod.rs): a hand-restored pair — the user
    /// removed the vendor wiring and relocked, so every fragment already
    /// equals its reverted state — is CONVERGED, not drifted. The revert
    /// must stay silent (no `vendor_lock_entry_drifted`), or the pypi
    /// drift-keep gate would retain the uuid dir and ledger entry forever
    /// with a remediation ("undo the drift") that can never be satisfied.
    /// Covers the direct shape (sources entry + package/requires-dist
    /// fragments) and the transitive shape (override + manifest overrides).
    #[tokio::test]
    async fn revert_hand_restored_pair_is_silent_convergence() {
        for (registry_py, registry_lock, target) in [
            (DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK, "six"),
            (
                TRANSITIVE_REGISTRY_PYPROJECT,
                TRANSITIVE_REGISTRY_LOCK,
                "six",
            ),
        ] {
            let tmp = write_pair(registry_py, registry_lock).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let (wiring, meta, _) = wire_uv(
                &p,
                tmp.path(),
                target,
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap();

            // The user hand-restores the pyproject and regenerates the lock
            // (`uv lock`): both files are back at their pre-vendor bytes.
            tokio::fs::write(tmp.path().join("pyproject.toml"), registry_py)
                .await
                .unwrap();
            tokio::fs::write(tmp.path().join("uv.lock"), registry_lock)
                .await
                .unwrap();

            let entry = entry_for(wiring, meta);
            let outcome = revert_uv(&entry, tmp.path(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "already-converged records are silent no-ops: {:?}",
                outcome.warnings
            );
            assert!(!outcome.kept_artifact);
            let (py, lock) = read_pair(tmp.path()).await;
            assert_eq!(py, registry_py, "the restored pyproject stays put");
            assert_eq!(lock, registry_lock, "the restored lock stays put");
        }
    }

    /// The pypi drift-keep gate × the convergence carve-out, end to end: a
    /// hand-restored uv pair converges silently, so `revert_pypi` must still
    /// DELETE the artifact dir (no `kept_artifact`) — without the carve-out
    /// the gate would misread the convergence as drift and keep the uuid dir
    /// and ledger entry forever with an unsatisfiable remediation.
    #[tokio::test]
    async fn revert_pypi_converged_uv_cleans_up_the_artifact() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let uuid_dir = tmp.path().join(format!(".socket/vendor/pypi/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(uuid_dir.join(WHEEL_NAME), b"wheel")
            .await
            .unwrap();

        // Hand-restore the pair: nothing references the artifact any more.
        tokio::fs::write(tmp.path().join("pyproject.toml"), DIRECT_REGISTRY_PYPROJECT)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), DIRECT_REGISTRY_LOCK)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = crate::vendor::pypi::revert_pypi(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome.kept_artifact,
            "convergence must not trip the drift-keep gate: {:?}",
            outcome.warnings
        );
        assert!(
            !uuid_dir.exists(),
            "a converged revert must still clean up the artifact"
        );
    }

    /// The gate's keep side for uv: a hand-EDITED lock fragment that still
    /// routes through the vendored wheel is genuine drift — `revert_pypi`
    /// must keep the uuid dir (and flag it) rather than deleting the wheel
    /// the lock still points at.
    #[tokio::test]
    async fn revert_pypi_drifted_uv_keeps_artifact() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let uuid_dir = tmp.path().join(format!(".socket/vendor/pypi/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        let wheel = uuid_dir.join(WHEEL_NAME);
        tokio::fs::write(&wheel, b"wheel").await.unwrap();

        // Hand-edit ONLY the source line's decor; the path still points into
        // the uuid dir about to be deleted.
        let (_, wired_lock) = read_pair(tmp.path()).await;
        let tampered = wired_lock.replace(
            &format!("source = {{ path = \"{REL_WHEEL}\" }}"),
            &format!("source = {{ path = \"{REL_WHEEL}\" }} # reviewed"),
        );
        assert_ne!(tampered, wired_lock, "the tamper must edit the unit");
        tokio::fs::write(tmp.path().join("uv.lock"), &tampered)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = crate::vendor::pypi::revert_pypi(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome.kept_artifact,
            "a drift-skipped revert must flag the keep so the CLI retains the ledger entry"
        );
        assert!(
            wheel.is_file(),
            "uv.lock still references the wheel; deleting it would brick installs"
        );
    }

    /// The ADDED `override-dependencies = […]` line was edited after wiring:
    /// revert warns and leaves it in place (never clobbers), while the
    /// sources entry and both lock fragments still revert.
    #[tokio::test]
    async fn revert_warns_and_skips_when_added_override_line_was_edited() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (wired_py, _) = read_pair(tmp.path()).await;
        let tampered = wired_py.replace(
            "override-dependencies = [\"six==1.16.0\"]",
            "override-dependencies = [\"six==1.17.0\"]",
        );
        assert_ne!(tampered, wired_py, "the tamper must edit the override line");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &tampered)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(outcome.warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            outcome.warnings[0].detail.contains("pyproject.toml"),
            "{}",
            outcome.warnings[0].detail
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, tampered, "the user's edit must survive, untouched");
        assert!(
            lock.contains(REL_WHEEL),
            "PAIR GATE: the lock stays wired with its drift-kept pyproject: {lock}"
        );
    }

    /// Forward-compat: a wiring record written by a NEWER CLI (unknown kind)
    /// is skipped with a warning naming the kind — revert still succeeds and
    /// touches nothing.
    #[tokio::test]
    async fn revert_skips_unknown_wiring_kind_with_a_warning() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let entry = entry_for(
            vec![record(
                "uv.lock",
                "uv_future_kind",
                WiringAction::Added,
                "six",
                None,
                "x".into(),
            )],
            UvMeta {
                dep_class: "direct".into(),
                original_specifier: None,
                created_sources_table: false,
                lock_revision: Some(3),
            },
        );

        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(outcome.warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            outcome.warnings[0]
                .detail
                .contains("unknown uv wiring kind")
                && outcome.warnings[0].detail.contains("uv_future_kind"),
            "{}",
            outcome.warnings[0].detail
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, DIRECT_REGISTRY_PYPROJECT);
        assert_eq!(lock, DIRECT_REGISTRY_LOCK);
    }

    // ── write-failure edges ──────────────────────────────────────────────

    /// The pyproject write is the FIRST write of the commit: when it fails,
    /// wire errors out with the lock never written (the tested twin covers
    /// the lock-write failure + unwind).
    #[tokio::test]
    async fn pyproject_write_failure_leaves_the_lock_untouched() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        // Make the pyproject unwritable: a directory can't be renamed over.
        tokio::fs::remove_file(tmp.path().join("pyproject.toml"))
            .await
            .unwrap();
        tokio::fs::create_dir(tmp.path().join("pyproject.toml"))
            .await
            .unwrap();

        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_write_failed");
        assert!(err.1.contains("cannot write pyproject.toml"), "{}", err.1);
        let lock = tokio::fs::read_to_string(tmp.path().join("uv.lock"))
            .await
            .unwrap();
        assert_eq!(
            lock, DIRECT_REGISTRY_LOCK,
            "no lock write may precede the failed pyproject write"
        );
    }

    /// A revert that cannot write uv.lock reports failure (not a silent
    /// partial revert) and leaves the wired pair on disk.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_lock_write_failure_reports_failure() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let entry = entry_for(wiring, meta);

        // The atomic write stages a temp file in the parent dir; a read-only
        // dir fails the stage while both reads still succeed.
        tokio::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        // Skip when the environment ignores modes (running as root).
        if std::fs::write(tmp.path().join(".probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(tmp.path().join(".probe"));
            tokio::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
                .await
                .unwrap();
            return;
        }
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        // Restore before asserting so the TempDir cleans up even on failure.
        tokio::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "the failed write must fail the revert");
        assert!(!outcome.kept_artifact);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write uv.lock"),
            "{:?}",
            outcome.error
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, wired_py, "the wired pair must be left in place");
        assert_eq!(lock, wired_lock, "the wired pair must be left in place");
    }

    // ── sdist-only [[package]] units ─────────────────────────────────────

    /// A pure-sdist distribution ([[package]] with no wheels array): the
    /// rewrite must APPEND the wheels array at the unit's end — and the
    /// result is exactly uv's own path-wheel shape, so the wired lock
    /// byte-matches the fixture and revert byte-restores the sdist-only
    /// original.
    #[tokio::test]
    async fn sdist_only_package_unit_gains_the_wheels_array() {
        // Drop six's wheels array from the registry lock (the only one).
        let start = DIRECT_REGISTRY_LOCK.find("wheels = [").unwrap();
        let end = start + DIRECT_REGISTRY_LOCK[start..].find("]\n").unwrap() + 2;
        let sdist_only_lock = format!(
            "{}{}",
            &DIRECT_REGISTRY_LOCK[..start],
            &DIRECT_REGISTRY_LOCK[end..]
        );

        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, &sdist_only_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, DIRECT_PATH_PYPROJECT);
        assert_eq!(
            lock, DIRECT_PATH_LOCK,
            "the sdist-only unit must gain the wheels array in uv's own shape"
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, DIRECT_REGISTRY_PYPROJECT);
        assert_eq!(
            lock, sdist_only_lock,
            "revert must byte-restore the sdist-only lock"
        );
    }

    /// An sdist-only unit FOLLOWED by a `[package.*]` sub-table: the wheels
    /// array must be spliced before the blank line preceding the sub-table,
    /// never after it.
    #[test]
    fn sdist_only_unit_splices_wheels_before_a_package_subtable() {
        let lock_text = "version = 1\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://e/six-1.16.0.tar.gz\", hash = \"sha256:aa\", size = 1 }\n\n[package.optional-dependencies]\nsocks = [\n    { name = \"pysocks\" },\n]\n";
        let (old_unit, new_unit) =
            rewrite_target_package_unit(lock_text, "six", REL_WHEEL, WHEEL_NAME, WHEEL_SHA, None)
                .unwrap();
        assert!(lock_text.contains(&old_unit));
        assert_eq!(
            new_unit,
            format!(
                "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = {{ path = \"{REL_WHEEL}\" }}\nwheels = [\n    {{ filename = \"{WHEEL_NAME}\", hash = \"sha256:{WHEEL_SHA}\" }},\n]\n\n[package.optional-dependencies]\nsocks = [\n    {{ name = \"pysocks\" }},\n]"
            ),
            "wheels must land before the [package.*] sub-table"
        );
    }

    // ── root-metadata rewrite edges ──────────────────────────────────────

    /// A multi-entry requires-dist array: the needle-matching must skip
    /// foreign entries and the byte-span arithmetic must address the LATER
    /// target entry exactly.
    #[test]
    fn requires_dist_rewrite_targets_the_correct_entry_among_many() {
        let lock = DIRECT_REGISTRY_LOCK.replace(
            "requires-dist = [{ name = \"six\", specifier = \"==1.16.0\" }]",
            "requires-dist = [\n    { name = \"aaa\", specifier = \"==1.0\" },\n    { name = \"six\", specifier = \"==1.16.0\" },\n]",
        );
        let edits = rewrite_root_metadata_entries(&lock, "six", REL_WHEEL).unwrap();
        assert_eq!(edits.len(), 1);
        let e = &edits[0];
        assert_eq!(e.kind, "uv_lock_requires_dist");
        assert_eq!(
            &lock[e.span.clone()],
            e.old_entry,
            "the span must address the six entry's exact bytes"
        );
        assert_eq!(e.old_entry, "{ name = \"six\", specifier = \"==1.16.0\" }");
        assert_eq!(
            e.new_entry,
            format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}")
        );
        assert_eq!(e.specifier.as_deref(), Some("==1.16.0"));

        let mut spliced = lock.clone();
        spliced.replace_range(e.span.clone(), &e.new_entry);
        spliced
            .parse::<DocumentMut>()
            .expect("the spliced lock must stay parseable TOML");
        assert!(
            spliced.contains("{ name = \"aaa\", specifier = \"==1.0\" }"),
            "the foreign entry must be untouched: {spliced}"
        );
    }

    /// The two error tuples of the root-metadata rewrite: a root with no
    /// entry for the target anywhere, and a lock with no root unit at all.
    #[test]
    fn rewrite_root_metadata_reports_missing_entry_and_missing_root() {
        let Err(err) = rewrite_root_metadata_entries(DIRECT_REGISTRY_LOCK, "absent", REL_WHEEL)
        else {
            panic!("a root without the target entry must refuse");
        };
        assert_eq!(err.0, "pypi_uv_lock_package_missing");
        assert!(
            err.1.contains("absent") && err.1.contains("requires-dist or requires-dev"),
            "{}",
            err.1
        );

        let rootless = DIRECT_REGISTRY_LOCK.replace(
            "source = { virtual = \".\" }",
            "source = { registry = \"https://pypi.org/simple\" }",
        );
        let Err(err) = rewrite_root_metadata_entries(&rootless, "six", REL_WHEEL) else {
            panic!("a lock without a root unit must refuse");
        };
        assert_eq!(err.0, "pypi_uv_lock_root_missing");
    }

    /// PEP 735 `[dependency-groups]` classification: a group-declared dep is
    /// Direct, and a non-string `{ include-group = … }` member is skipped
    /// (the included group's own array is already scanned), never misread as
    /// a declaration.
    #[tokio::test]
    async fn classify_scans_dependency_groups_and_tolerates_include_group_members() {
        let pyproject =
            format!("{DEV_GROUP_REGISTRY_PYPROJECT}all = [{{ include-group = \"dev\" }}]\n");
        let tmp = write_pair(&pyproject, DEV_GROUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Direct);
        assert_eq!(
            classify_dependency(&p, "absent"),
            UvDepClass::Transitive,
            "an include-group member must not register a declaration"
        );
    }

    // ── wheel METADATA extraction edges ──────────────────────────────────

    /// A wheel vendoring a sub-package carries a NESTED
    /// `foo/bar.dist-info/METADATA` decoy — the extractor must pick the
    /// top-level one, never the nested one.
    #[test]
    fn wheel_metadata_text_skips_a_nested_dist_info_decoy() {
        let decoy = "Name: inner\nRequires-Dist: evil ==9.9\n\n";
        let real = "Name: widget\nRequires-Dist: leftpad >=1.0\n\n";
        let entries = vec![
            (
                "vendored/inner-1.0.dist-info/METADATA".to_string(),
                decoy.as_bytes().to_vec(),
                0o644,
            ),
            (
                "widget-1.0.0.dist-info/METADATA".to_string(),
                real.as_bytes().to_vec(),
                0o644,
            ),
        ];
        let bytes = crate::vendor::common::write_zip_entries(&entries).unwrap();
        assert_eq!(wheel_metadata_text(&bytes).as_deref(), Some(real));
    }

    /// METADATA over the size cap drops the WHOLE extraction (degrade to no
    /// block), never a truncated block.
    #[test]
    fn wheel_metadata_text_drops_an_oversized_metadata_file() {
        let entries = vec![(
            "widget-1.0.0.dist-info/METADATA".to_string(),
            vec![b'x'; (MAX_WHEEL_METADATA_BYTES + 1) as usize],
            0o644,
        )];
        let bytes = crate::vendor::common::write_zip_entries(&entries).unwrap();
        assert_eq!(wheel_metadata_text(&bytes), None);
    }

    /// RFC822 header edges: a folded continuation line and a colon-less line
    /// inside the header block are both ignored, not misparsed.
    #[test]
    fn core_metadata_fields_ignore_folded_and_colonless_header_lines() {
        let text = "Metadata-Version: 2.1\nName: widget\nRequires-Dist: leftpad >=1.0\n folded continuation line\ngarbage line without a colon\nProvides-Extra: fast\n\nbody\n";
        let (requires, provides) = parse_core_metadata_fields(text);
        assert_eq!(requires, vec!["leftpad >=1.0"]);
        assert_eq!(provides, vec!["fast"]);
    }

    /// Extras render in reconstructed requires-dist entries, pinning uv's
    /// serializer key order end-to-end: name, extras, marker, specifier.
    #[test]
    fn render_entry_pins_uv_key_order_name_extras_marker_specifier() {
        let text = "Name: x\nRequires-Dist: requests[socks,security] >=2.0 ; extra == 'fast'\n\n";
        assert_eq!(
            render_package_metadata_block(text).unwrap().as_deref(),
            Some(
                "[package.metadata]\nrequires-dist = [{ name = \"requests\", extras = [\"socks\", \"security\"], marker = \"extra == 'fast'\", specifier = \">=2.0\" }]"
            )
        );
    }

    /// A Provides-Extra-only wheel (extras declared, no deps) yields
    /// `requires-dist = []` plus the provides-extras block — uv records
    /// exactly that for such path sources.
    #[test]
    fn render_block_with_provides_extra_only_yields_empty_requires_dist() {
        assert_eq!(
            render_package_metadata_block("Name: x\nProvides-Extra: fast\n\n")
                .unwrap()
                .as_deref(),
            Some("[package.metadata]\nrequires-dist = []\nprovides-extras = [\"fast\"]")
        );
    }

    // ── guard/error/skip arms ────────────────────────────────────────────

    /// In-memory pair (no tempdir) for the pure-read helpers.
    fn project_from(pyproject: &str, lock: &str) -> UvProject {
        UvProject {
            pyproject_text: pyproject.to_string(),
            lock_text: lock.to_string(),
            pyproject: Arc::new(pyproject.parse().unwrap()),
            lock: Arc::new(lock.parse().unwrap()),
            lock_revision: None,
            uv_toml: None,
            ancestor: None,
            warnings: Vec::new(),
        }
    }

    /// A `[dependency-groups]` key whose value is NOT an array (legal TOML,
    /// outside the PEP 735 shape) is skipped, never a panic — and it must not
    /// swallow the declarations in the well-formed sibling groups.
    #[test]
    fn classify_skips_a_non_array_dependency_group_value() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[dependency-groups]\nbroken = \"not-an-array\"\ndev = [\"attrs==23.1.0\"]\n"
        );
        let p = project_from(&pyproject, DIRECT_REGISTRY_LOCK);
        assert_eq!(
            classify_dependency(&p, "attrs"),
            UvDepClass::Direct,
            "the array group after the malformed one still registers"
        );
        assert_eq!(classify_dependency(&p, "absent"), UvDepClass::Transitive);
    }

    /// A wired-shaped lock whose wheels hash is not a plausible sha256 (too
    /// short, or non-hex) pins nothing: the in-sync rebuild guard must stay
    /// off rather than trust a corrupted pin.
    #[test]
    fn wired_pin_rejects_a_malformed_wheel_hash() {
        let short = DIRECT_PATH_LOCK.replace(WHEEL_SHA, "deadbeef");
        let p = project_from(DIRECT_PATH_PYPROJECT, &short);
        assert_eq!(
            wired_pin(&p, "six", UUID),
            None,
            "a short hash pins nothing"
        );

        let non_hex = DIRECT_PATH_LOCK.replace(WHEEL_SHA, &"z".repeat(64));
        let p = project_from(DIRECT_PATH_PYPROJECT, &non_hex);
        assert_eq!(
            wired_pin(&p, "six", UUID),
            None,
            "a non-hex 64-char hash pins nothing"
        );
    }

    /// A version string that would break the override TOML value (an
    /// embedded quote) is not the release the lock resolves, so it is
    /// refused BEFORE any write and never reaches that value.
    #[tokio::test]
    async fn wire_refuses_a_version_that_would_break_the_override_value() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0\"",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_package_missing", "{}", err.1);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py, TRANSITIVE_REGISTRY_PYPROJECT,
            "refusal leaves the tree untouched"
        );
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// A user-authored `[tool.uv.override-dependencies]` TABLE (not the array
    /// uv expects) refuses cleanly instead of panicking or clobbering it.
    #[tokio::test]
    async fn wire_refuses_a_table_shaped_override_dependencies() {
        let pyproject =
            format!("{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv.override-dependencies]\n");
        let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("is not a value"), "{}", err.1);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, pyproject, "refusal leaves the tree untouched");
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// A user-authored scalar `override-dependencies = "…"` (a value, but not
    /// an array) refuses cleanly too — the append has nowhere to go.
    #[tokio::test]
    async fn wire_refuses_a_non_array_override_dependencies_value() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = \"attrs==23.1.0\"\n"
        );
        let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("is not an array"), "{}", err.1);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, pyproject, "refusal leaves the tree untouched");
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// A wheel path that breaks the sources TOML value (an embedded quote) is
    /// reported as a parse failure BEFORE any write.
    #[tokio::test]
    async fn wire_reports_an_unbuildable_sources_value() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            ".socket/vendor/pypi/x\"y/six.whl",
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("cannot build sources value"), "{}", err.1);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py, DIRECT_REGISTRY_PYPROJECT,
            "refusal leaves the tree untouched"
        );
        assert_eq!(lock, DIRECT_REGISTRY_LOCK);
    }

    /// The lock parses (so the TOML-level guard sees the package) but the
    /// [[package]] unit is spelled `name="six"` — outside the text-surgery
    /// shape uv emits. The rewrite's own missing-unit error must propagate
    /// out of wire_uv before any write, not panic or half-wire.
    #[tokio::test]
    async fn wire_propagates_a_textually_missing_package_unit() {
        let lock = DIRECT_REGISTRY_LOCK.replacen(
            "[[package]]\nname = \"six\"",
            "[[package]]\nname=\"six\"",
            1,
        );
        assert_ne!(lock, DIRECT_REGISTRY_LOCK);
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, &lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_package_missing");
        assert!(err.1.contains("six"), "{}", err.1);
        let (py, on_disk) = read_pair(tmp.path()).await;
        assert_eq!(
            py, DIRECT_REGISTRY_PYPROJECT,
            "refusal leaves the tree untouched"
        );
        assert_eq!(on_disk, lock);
    }

    /// A ledger record with no `new` fragment at all (malformed/truncated
    /// state.json). Every Added revert arm needs the fragment it wrote to
    /// remove it — each must warn and skip, never panic or guess.
    fn record_without_new(kind: &str, action: WiringAction) -> WiringRecord {
        WiringRecord {
            file: "x".into(),
            kind: kind.into(),
            action,
            key: Some("six".into()),
            original: None,
            new: None,
        }
    }

    #[tokio::test]
    async fn revert_warns_on_records_missing_the_new_fragment() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let entry = entry_for(
            vec![
                record_without_new("uv_override", WiringAction::Added),
                record_without_new("uv_sources_entry", WiringAction::Added),
                record_without_new("uv_lock_manifest_overrides", WiringAction::Added),
            ],
            UvMeta {
                dep_class: "override".into(),
                original_specifier: None,
                created_sources_table: false,
                lock_revision: None,
            },
        );
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 3, "{:?}", outcome.warnings);
        for w in &outcome.warnings {
            assert_eq!(w.code, "vendor_lock_entry_drifted");
        }
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK);
    }

    /// The `[manifest]` section vendor CREATED was reshaped by hand but still
    /// routes through the vendored wheel: that is drift (fail-closed), not
    /// convergence — revert warns and leaves the section, while the untouched
    /// [[package]] fragment and the pyproject still revert.
    #[tokio::test]
    async fn revert_warns_when_created_manifest_section_still_routes_after_reshape() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let pkg_rec = wiring.iter().find(|w| w.kind == "uv_lock_package").unwrap();
        let pkg_new = pkg_rec
            .new
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_string();
        let pkg_orig = pkg_rec
            .original
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap()
            .to_string();

        let (_, wired_lock) = read_pair(tmp.path()).await;
        let tampered = wired_lock.replacen(
            &format!("path = \"{REL_WHEEL}\" }}]"),
            &format!("path = \"{REL_WHEEL}\" }}, {{ name = \"extra\", path = \"e.whl\" }}]"),
            1,
        );
        assert_ne!(
            tampered, wired_lock,
            "the tamper must hit the overrides line"
        );
        tokio::fs::write(tmp.path().join("uv.lock"), &tampered)
            .await
            .unwrap();

        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(outcome.warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            outcome.warnings[0].detail.contains("uv.lock"),
            "{}",
            outcome.warnings[0].detail
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py, OVERRIDE_TRANSITIVE_PYPROJECT,
            "PAIR GATE: the pyproject stays wired with the drift-kept lock"
        );
        assert_eq!(lock, tampered, "the lock is left exactly as found");
        assert!(tampered.contains(&pkg_new) && !tampered.contains(&pkg_orig));
    }

    /// Hand-restoring a pair whose lock had a PRE-EXISTING overrides array
    /// (a Rewritten manifest record) is convergence: the recorded original
    /// is already live, so revert is silent — no drift warnings.
    #[tokio::test]
    async fn revert_hand_restored_preexisting_overrides_lock_is_silent_convergence() {
        let one_el = "overrides = [{ name = \"other\", path = \"o.whl\" }]";
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            &format!("requires-python = \">=3.10\"\n\n[manifest]\n{one_el}\n"),
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        // Hand-restore BOTH files to their pre-vendor bytes.
        tokio::fs::write(
            tmp.path().join("pyproject.toml"),
            TRANSITIVE_REGISTRY_PYPROJECT,
        )
        .await
        .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &input_lock)
            .await
            .unwrap();

        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, input_lock);
    }

    /// Hand-restoring ONLY the pyproject after wiring extended a user's
    /// existing `override-dependencies` array: the Rewritten uv_override arm
    /// finds the recorded original live — convergence, silent — while the
    /// lock side still reverts fully.
    #[tokio::test]
    async fn revert_hand_restored_rewritten_override_array_is_silent_convergence() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"attrs==23.1.0\"]\n"
        );
        let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        // Hand-restore only the pyproject; leave the wired lock.
        tokio::fs::write(tmp.path().join("pyproject.toml"), &pyproject)
            .await
            .unwrap();

        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, pyproject, "the hand-restored pyproject is untouched");
        assert_eq!(lock, TRANSITIVE_REGISTRY_LOCK, "the lock still reverts");
    }

    /// The extended `override-dependencies` array was EDITED by hand into a
    /// shape that is neither what vendor wrote nor the recorded original:
    /// drift — warn and leave it, while everything else reverts.
    #[tokio::test]
    async fn revert_warns_when_rewritten_override_array_was_edited() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"attrs==23.1.0\"]\n"
        );
        let tmp = write_pair(&pyproject, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, _) = read_pair(tmp.path()).await;
        let tampered = wired_py.replacen("attrs==23.1.0", "attrs==23.9.9", 1);
        assert_ne!(tampered, wired_py, "the tamper must hit the override array");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &tampered)
            .await
            .unwrap();

        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(outcome.warnings[0].code, "vendor_lock_entry_drifted");
        assert!(
            outcome.warnings[0].detail.contains("pyproject.toml"),
            "{}",
            outcome.warnings[0].detail
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py, tampered,
            "the drifted pyproject is left as the user edited it"
        );
        assert!(
            lock.contains(REL_WHEEL),
            "PAIR GATE: the lock stays wired with its drift-kept pyproject: {lock}"
        );
    }

    /// The lock write succeeds but the pyproject write fails (an immutable
    /// pyproject.toml): revert reports failure with the pyproject error, not
    /// a silent partial revert. UF_IMMUTABLE blocks rename-over regardless
    /// of euid, so no root-skip probe is needed.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn revert_pyproject_write_failure_after_the_lock_write_reports_failure() {
        fn set_flags(path: &Path, flags: libc::c_uint) {
            use std::os::unix::ffi::OsStrExt;
            let c_path =
                std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path has no NUL");
            let rc = unsafe { libc::chflags(c_path.as_ptr(), flags) };
            assert_eq!(rc, 0, "chflags failed: {}", std::io::Error::last_os_error());
        }

        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let entry = entry_for(
            Vec::new(),
            UvMeta {
                dep_class: "direct".into(),
                original_specifier: None,
                created_sources_table: false,
                lock_revision: None,
            },
        );
        let pyproject_path = tmp.path().join("pyproject.toml");
        set_flags(&pyproject_path, libc::UF_IMMUTABLE);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        // Clear the flag before asserting so the TempDir cleans up even on
        // failure.
        set_flags(&pyproject_path, 0);

        assert!(!outcome.success, "the failed write must fail the revert");
        assert!(!outcome.kept_artifact);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write pyproject.toml"),
            "{:?}",
            outcome.error
        );
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, DIRECT_REGISTRY_PYPROJECT);
        assert_eq!(
            lock, DIRECT_REGISTRY_LOCK,
            "the preceding lock write succeeded"
        );
    }

    /// A SINGLE-LINE `wheels = […]` array (uv emits one for one-wheel
    /// packages) is replaced in place — not duplicated by the sdist-only
    /// append path.
    #[test]
    fn single_line_wheels_array_is_rewritten_in_place() {
        let lock = "version = 1\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://example.invalid/six.tar.gz\", hash = \"sha256:aa\", size = 1 }\nwheels = [{ url = \"https://example.invalid/six.whl\", hash = \"sha256:bb\" }]\n";
        let (old_unit, new_unit) =
            rewrite_target_package_unit(lock, "six", REL_WHEEL, WHEEL_NAME, WHEEL_SHA, None)
                .unwrap();
        assert!(old_unit.contains("wheels = [{ url"), "{old_unit}");
        let expected_wheels = format!(
            "wheels = [\n    {{ filename = \"{WHEEL_NAME}\", hash = \"sha256:{WHEEL_SHA}\" }},\n]"
        );
        assert!(new_unit.contains(&expected_wheels), "{new_unit}");
        assert_eq!(
            new_unit.matches("wheels = [").count(),
            1,
            "replaced in place, never appended a second array: {new_unit}"
        );
        assert!(!new_unit.contains("url ="), "{new_unit}");
        assert!(!new_unit.contains("sdist"), "{new_unit}");
        assert!(
            new_unit.contains(&format!("source = {{ path = \"{REL_WHEEL}\" }}")),
            "{new_unit}"
        );
        assert!(new_unit.contains("version = \"1.16.0\""), "{new_unit}");
    }

    /// Root-unit header shared by the unbalanced-array fixtures below.
    const ROOT_UNIT_HDR: &str = "version = 1\n\n[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[package.metadata]\n";

    /// A truncated (unbalanced) root `requires-dist` array refuses with a
    /// parse error instead of slicing out of bounds or mis-splicing.
    #[test]
    fn unbalanced_requires_dist_array_is_a_parse_error() {
        let lock = format!(
            "{ROOT_UNIT_HDR}requires-dist = [{{ name = \"six\", specifier = \"==1.16.0\" }}\n"
        );
        let Err(err) = rewrite_root_metadata_entries(&lock, "six", REL_WHEEL) else {
            panic!("an unbalanced requires-dist array must refuse");
        };
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(
            err.1.contains("requires-dist array is unbalanced"),
            "{}",
            err.1
        );
    }

    /// Same for a truncated `[package.metadata.requires-dev]` group array.
    #[test]
    fn unbalanced_requires_dev_group_array_is_a_parse_error() {
        let lock = format!(
            "{ROOT_UNIT_HDR}requires-dist = [{{ name = \"six\", specifier = \"==1.16.0\" }}]\n\n[package.metadata.requires-dev]\ndev = [\n    {{ name = \"six\", specifier = \"==1.16.0\" }},\n"
        );
        let Err(err) = rewrite_root_metadata_entries(&lock, "six", REL_WHEEL) else {
            panic!("an unbalanced requires-dev group array must refuse");
        };
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(
            err.1.contains("requires-dev] array is unbalanced"),
            "{}",
            err.1
        );
    }

    /// A requires-dev group whose entries name OTHER packages contributes no
    /// edit — the scan skips it and the requires-dist edit alone survives.
    #[test]
    fn requires_dev_scan_skips_groups_without_the_target() {
        let lock = format!(
            "{ROOT_UNIT_HDR}requires-dist = [{{ name = \"six\", specifier = \"==1.16.0\" }}]\n\n[package.metadata.requires-dev]\nlint = [\n    {{ name = \"black\", specifier = \"==24.4.2\" }},\n]\n"
        );
        let edits = rewrite_root_metadata_entries(&lock, "six", REL_WHEEL).unwrap();
        assert_eq!(
            edits.len(),
            1,
            "the black-only dev group contributes no edit"
        );
        assert_eq!(edits[0].kind, "uv_lock_requires_dist");
        assert!(edits[0].old_entry.contains("name = \"six\""));
    }

    /// A hand-edited entry with a trailing comma splits into a final empty
    /// piece — skipped, so the rebuilt entry carries no stray separator.
    #[test]
    fn path_source_entry_tolerates_a_trailing_comma() {
        let (new_entry, specifier) =
            path_source_entry("{ name = \"six\", specifier = \"==1.16.0\", }", REL_WHEEL);
        assert_eq!(specifier.as_deref(), Some("==1.16.0"));
        assert_eq!(
            new_entry,
            format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}")
        );
    }

    /// A lock with neither `[manifest]` nor any `[[package]]` unit gives the
    /// created section no insertion anchor: a parse-failure refusal.
    #[test]
    fn manifest_override_requires_a_package_entry() {
        let err =
            add_manifest_override("version = 1\nrevision = 3\n", "six", REL_WHEEL).unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("no [[package]] entries"), "{}", err.1);
    }

    /// A created `[manifest]` section is spelled in the lock's
    /// `line_endings::terminator` style: the majority of a mixed lock's
    /// breaks, LF on a tie.
    #[test]
    fn manifest_override_section_takes_the_majority_terminator() {
        for (lock, nl) in [
            (
                "version = 1\r\nrevision = 3\n\n[[package]]\nname = \"proj\"\n",
                "\n",
            ),
            (
                "version = 1\r\nrevision = 3\n\n[[package]]\r\nname = \"proj\"\r\n",
                "\r\n",
            ),
        ] {
            let (_, text) = add_manifest_override(lock, "six", REL_WHEEL).unwrap();
            let section = format!(
                "[manifest]{nl}overrides = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]{nl}{nl}"
            );
            assert!(text.contains(&section), "{lock:?} -> {text:?}");
        }
    }

    /// A truncated (unbalanced) existing `[manifest] overrides` array refuses
    /// with a parse error instead of splicing garbage.
    #[test]
    fn manifest_override_reports_an_unbalanced_overrides_array() {
        let lock = "version = 1\n\n[manifest]\noverrides = [{ name = \"other\", path = \"o.whl\" }\n\n[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n";
        let err = add_manifest_override(lock, "six", REL_WHEEL).unwrap_err();
        assert_eq!(err.0, "pypi_uv_lock_parse_failed");
        assert!(err.1.contains("overrides array is unbalanced"), "{}", err.1);
    }

    // ── legacy `[tool.uv] dev-dependencies` (uv 0.12.15 ground truth) ───
    // uv still honours the deprecated array (with a warning) and records it
    // EXACTLY like `[dependency-groups] dev`: a `[package.dev-dependencies]
    // dev` edge plus a `[package.metadata.requires-dev] dev` entry, never a
    // requires-dist one. The lock shapes are therefore the dev-group ones.

    const TOOL_UV_DEV_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = []

[tool.uv]
dev-dependencies = ["six==1.16.0"]
"#;

    const TOOL_UV_DEV_PATH_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = []

[tool.uv]
dev-dependencies = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    /// A target declared ONLY in the legacy `[tool.uv] dev-dependencies`
    /// array is a Direct dependency: `[tool.uv.sources]` applies to it and
    /// the lock keeps it in `[package.metadata.requires-dev]`. Classifying
    /// it Transitive would take the override branch and leave the
    /// requires-dev `specifier` in place, so every uv >= 0.2.37 `uv sync
    /// --locked` / `uv lock --check` would fail after a "successful" vendored
    /// scan (and a plain `uv sync` on 0.2.37/0.4.30 would reinstall the
    /// pristine wheel).
    #[tokio::test]
    async fn tool_uv_dev_dependencies_classify_direct_and_repoint_requires_dev() {
        let tmp = write_pair(TOOL_UV_DEV_REGISTRY_PYPROJECT, DEV_GROUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(
            classify_dependency(&p, "six"),
            UvDepClass::Direct,
            "[tool.uv] dev-dependencies is a declaration surface sources apply to"
        );

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dev"
            ],
            "a requires-dev repoint and NO override record"
        );
        assert_eq!(meta.dep_class, "direct");
        assert_eq!(meta.original_specifier.as_deref(), Some("==1.16.0"));
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert!(
            !pyproject.contains("override-dependencies"),
            "no override pin may be layered on a declared dependency:\n{pyproject}"
        );
        assert_eq!(pyproject, TOOL_UV_DEV_PATH_PYPROJECT);
        assert_eq!(
            lock, DEV_GROUP_PATH_LOCK,
            "the requires-dev entry must carry `path` (uv 0.12.15 shape)"
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, TOOL_UV_DEV_REGISTRY_PYPROJECT);
        assert_eq!(lock, DEV_GROUP_REGISTRY_LOCK);
    }

    // ── extras duplicate (uv 0.12.15 ground truth) ───────────────────────
    // A package in BOTH project.dependencies and an optional-dependencies
    // extra yields two requires-dist entries (the second carries
    // `marker = "extra == '…'"`); a path source repoints BOTH.

    const EXTRAS_DUP_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[project.optional-dependencies]
socks = ["six==1.16.0"]
"#;

    const EXTRAS_DUP_REGISTRY_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.optional-dependencies]
socks = [
    { name = "six" },
]

[package.metadata]
requires-dist = [
    { name = "six", specifier = "==1.16.0" },
    { name = "six", marker = "extra == 'socks'", specifier = "==1.16.0" },
]
provides-extras = ["socks"]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz", hash = "sha256:1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926", size = 34041, upload-time = "2021-05-05T14:18:18.379Z" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254", size = 11053, upload-time = "2021-05-05T14:18:17.237Z" },
]
"#;

    const EXTRAS_DUP_PATH_LOCK: &str = r#"version = 1
revision = 3
requires-python = ">=3.10"

[[package]]
name = "proj"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "six" },
]

[package.optional-dependencies]
socks = [
    { name = "six" },
]

[package.metadata]
requires-dist = [
    { name = "six", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" },
    { name = "six", marker = "extra == 'socks'", path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" },
]
provides-extras = ["socks"]

[[package]]
name = "six"
version = "1.16.0"
source = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
wheels = [
    { filename = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254" },
]
"#;

    /// Both requires-dist entries for one package (bare + extra-marker) are
    /// repointed — one wiring record each — and revert restores both. A
    /// marker entry left with its `specifier` fails `uv lock --check` /
    /// `uv sync --locked` after vendoring.
    #[tokio::test]
    async fn duplicate_requires_dist_entries_all_repointed() {
        let tmp = write_pair(EXTRAS_DUP_REGISTRY_PYPROJECT, EXTRAS_DUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Direct);

        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dist",
                "uv_lock_requires_dist"
            ],
            "one record per repointed requires-dist entry"
        );
        let (_, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            lock, EXTRAS_DUP_PATH_LOCK,
            "both the bare and the extra-marker entries must carry `path`"
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, EXTRAS_DUP_REGISTRY_PYPROJECT);
        assert_eq!(lock, EXTRAS_DUP_REGISTRY_LOCK);
    }

    /// uv 0.2.35–0.5.3 do NOT apply `[tool.uv.sources]` to
    /// override-dependencies: a transitive target wired through the override
    /// branch is silently reinstalled from the registry by a plain `uv sync`
    /// on those releases, and no lock-shape marker separates 0.5.3 from
    /// 0.5.6, so an offline refusal is impossible. The branch must surface a
    /// stable advisory; the Direct branch must stay silent.
    #[tokio::test]
    async fn override_branch_emits_uv_version_advisory() {
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, TRANSITIVE_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (_, meta, advisories) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        assert_eq!(meta.dep_class, "override");
        let codes: Vec<&str> = advisories.iter().map(|w| w.code).collect();
        assert_eq!(codes, vec!["pypi_uv_override_requires_uv_0_5_6"]);
        let detail = &advisories[0].detail;
        assert!(
            detail.contains("0.5.6") && detail.contains("override-dependencies"),
            "{detail}"
        );

        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (_, meta, advisories) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        assert_eq!(meta.dep_class, "direct");
        assert!(
            advisories.is_empty(),
            "a direct dependency needs no override advisory: {advisories:?}"
        );
    }

    // ── [tool.uv] constraint-dependencies (uv 0.12.15 ground truth) ─────
    // A constrained package is recorded in `[manifest] constraints`
    // (resp. `build-constraints` for build-constraint-dependencies) as
    // `{ name, specifier }`; once the package has a path source uv >= 0.5.6
    // re-serializes the element as `{ name, path }` — a stale specifier
    // keeps `uv lock --check` / `uv sync --locked` at exit 2.

    const CONSTRAINTS_REGISTRY_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[tool.uv]
constraint-dependencies = ["six==1.16.0"]
"#;

    const CONSTRAINTS_PATH_PYPROJECT: &str = r#"[project]
name = "proj"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = ["six==1.16.0"]

[tool.uv]
constraint-dependencies = ["six==1.16.0"]

[tool.uv.sources]
six = { path = ".socket/vendor/pypi/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/six-1.16.0-py2.py3-none-any.whl" }
"#;

    /// `[manifest] constraints` AND `build-constraints` elements naming the
    /// target are repointed to the path shape (one whole-line record per
    /// key, kind `uv_lock_manifest_constraints`) and revert restores them
    /// byte-exactly. Fixtures: the DIRECT pair with the uv 0.12.15
    /// `[manifest]` block prepended.
    #[tokio::test]
    async fn constraint_dependencies_manifest_entries_repointed_and_reverted() {
        let manifest = "[manifest]\nconstraints = [{ name = \"six\", specifier = \"==1.16.0\" }]\nbuild-constraints = [{ name = \"six\", specifier = \">=1.16\" }]\n\n";
        let registry_lock =
            DIRECT_REGISTRY_LOCK.replacen("[[package]]", &format!("{manifest}[[package]]"), 1);
        let path_manifest = format!(
            "[manifest]\nconstraints = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]\nbuild-constraints = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]\n\n"
        );
        let path_lock =
            DIRECT_PATH_LOCK.replacen("[[package]]", &format!("{path_manifest}[[package]]"), 1);

        let tmp = write_pair(CONSTRAINTS_REGISTRY_PYPROJECT, &registry_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, advisories) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        // The repoint is the uv >= 0.5.6 shape; 0.2.37–0.5.3 reject it under
        // `--locked` (matrix: 0.2.37–0.5.0 fail, 0.5.16+ pass), so it advises.
        let codes: Vec<&str> = advisories.iter().map(|w| w.code).collect();
        assert_eq!(codes, vec!["pypi_uv_constraints_require_uv_0_5_6"]);
        assert!(
            advisories[0].detail.contains("0.5.6"),
            "{}",
            advisories[0].detail
        );

        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, CONSTRAINTS_PATH_PYPROJECT);
        assert_eq!(
            lock, path_lock,
            "both [manifest] constraint arrays must carry `path` (uv 0.12.15 shape)"
        );
        let kinds: Vec<&str> = wiring.iter().map(|w| w.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "uv_sources_entry",
                "uv_lock_package",
                "uv_lock_requires_dist",
                "uv_lock_manifest_constraints",
                "uv_lock_manifest_constraints",
            ]
        );
        let constraint_records: Vec<&WiringRecord> = wiring
            .iter()
            .filter(|w| w.kind == "uv_lock_manifest_constraints")
            .collect();
        assert_eq!(
            constraint_records[0]
                .original
                .as_ref()
                .and_then(|v| v.as_str()),
            Some("constraints = [{ name = \"six\", specifier = \"==1.16.0\" }]"),
            "the fragment spans the whole key line so revert cannot confuse it \
             with an identical requires-dist element"
        );
        assert_eq!(
            constraint_records[1]
                .original
                .as_ref()
                .and_then(|v| v.as_str()),
            Some("build-constraints = [{ name = \"six\", specifier = \">=1.16\" }]")
        );

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(pyproject, CONSTRAINTS_REGISTRY_PYPROJECT);
        assert_eq!(lock, registry_lock);
    }

    /// Whether `text` holds a `\n` that is not part of a `\r\n` pair.
    fn has_bare_lf(text: &str) -> bool {
        let bytes = text.as_bytes();
        bytes
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
    }

    /// A pure-CRLF pair (git autocrlf on Windows) must wire to a pure-CRLF
    /// pair and revert byte-exactly: `doc.to_string()` re-emits every
    /// pyproject newline as LF, and every lock fragment spliced, created or
    /// removed must use the file's own terminator. Covers the Direct,
    /// Transitive (created override + created `[manifest]`), Rewritten
    /// override (multi-line arrays in both files) and requires-dev shapes.
    #[tokio::test]
    async fn crlf_pyproject_and_lock_round_trip_byte_exact() {
        let existing_override_pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\n    \"attrs==23.1.0\",\n]\n"
        );
        let existing_override_lock = TRANSITIVE_REGISTRY_LOCK.replacen(
            "[[package]]",
            "[manifest]\noverrides = [\n    { name = \"attrs\", specifier = \"==23.1.0\" },\n]\n\n[[package]]",
            1,
        );
        let cases: [(&str, &str, &str); 4] = [
            ("direct", DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK),
            (
                "transitive",
                TRANSITIVE_REGISTRY_PYPROJECT,
                TRANSITIVE_REGISTRY_LOCK,
            ),
            (
                "existing-override",
                &existing_override_pyproject,
                &existing_override_lock,
            ),
            (
                "dev-group",
                DEV_GROUP_REGISTRY_PYPROJECT,
                DEV_GROUP_REGISTRY_LOCK,
            ),
        ];
        for (label, pyproject_lf, lock_lf) in cases {
            let pyproject_crlf = pyproject_lf.replace('\n', "\r\n");
            let lock_crlf = lock_lf.replace('\n', "\r\n");
            let tmp = write_pair(&pyproject_crlf, &lock_crlf).await;
            let p = load_uv_project(tmp.path()).await.unwrap();
            let (wiring, meta, _) = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));

            let (pyproject, lock) = read_pair(tmp.path()).await;
            assert!(
                !has_bare_lf(&pyproject),
                "{label}: wired pyproject.toml must stay pure CRLF:\n{pyproject:?}"
            );
            assert!(
                !has_bare_lf(&lock),
                "{label}: wired uv.lock must stay pure CRLF:\n{lock:?}"
            );
            assert!(
                lock.contains(REL_WHEEL) && pyproject.contains(REL_WHEEL),
                "{label}: the pair must actually be wired"
            );
            // Modulo line endings the wired pair is the LF pair's wiring.
            let tmp_lf = write_pair(pyproject_lf, lock_lf).await;
            let p_lf = load_uv_project(tmp_lf.path()).await.unwrap();
            wire_uv(
                &p_lf,
                tmp_lf.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap();
            let (pyproject_expect, lock_expect) = read_pair(tmp_lf.path()).await;
            assert_eq!(
                pyproject.replace("\r\n", "\n"),
                pyproject_expect,
                "{label}: pyproject wiring differs beyond line endings"
            );
            assert_eq!(
                lock.replace("\r\n", "\n"),
                lock_expect,
                "{label}: lock wiring differs beyond line endings"
            );

            let entry = entry_for(wiring, meta);
            let outcome = revert_uv(&entry, tmp.path(), false).await;
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{label}: {:?}",
                outcome.warnings
            );
            let (pyproject, lock) = read_pair(tmp.path()).await;
            assert_eq!(pyproject, pyproject_crlf, "{label}: pyproject not restored");
            assert_eq!(lock, lock_crlf, "{label}: lock not restored");
        }
    }

    /// A pyproject.toml that mixes CRLF and LF lines (a CRLF checkout a
    /// tool appended LF lines to) has no one style to give back, and used
    /// to be written all-LF: every CRLF line churned, and the revert, which
    /// only takes the wired lines out, left them that way. Each line the
    /// wiring leaves alone now keeps its own ending, and the revert restores
    /// the file's bytes. Same shapes as the CRLF round trip above.
    #[tokio::test]
    async fn mixed_line_ending_pyproject_keeps_its_lines_and_reverts_byte_exact() {
        use crate::utils::line_endings::LineEndings;
        let existing_override_pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\n    \"attrs==23.1.0\",\n]\n"
        );
        let existing_override_lock = TRANSITIVE_REGISTRY_LOCK.replacen(
            "[[package]]",
            "[manifest]\noverrides = [\n    { name = \"attrs\", specifier = \"==23.1.0\" },\n]\n\n[[package]]",
            1,
        );
        let cases: [(&str, &str, &str); 4] = [
            ("direct", DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK),
            (
                "transitive",
                TRANSITIVE_REGISTRY_PYPROJECT,
                TRANSITIVE_REGISTRY_LOCK,
            ),
            (
                "existing-override",
                &existing_override_pyproject,
                &existing_override_lock,
            ),
            (
                "dev-group",
                DEV_GROUP_REGISTRY_PYPROJECT,
                DEV_GROUP_REGISTRY_LOCK,
            ),
        ];
        // Which lines are LF: every third one (mostly CRLF), or all but
        // every third one (mostly LF).
        for lf_line in [|i: usize| i % 3 == 1, |i: usize| i % 3 != 1] {
            for (label, pyproject_lf, lock) in cases {
                let mixed: String = pyproject_lf
                    .split_inclusive('\n')
                    .enumerate()
                    .map(|(i, line)| match lf_line(i) {
                        true => line.to_string(),
                        false => line.replace('\n', "\r\n"),
                    })
                    .collect();
                assert_eq!(LineEndings::of(&mixed), LineEndings::Mixed, "{label}");
                let tmp = write_pair(&mixed, lock).await;
                let p = load_uv_project(tmp.path()).await.unwrap();
                let (wiring, meta, _) = wire_uv(
                    &p,
                    tmp.path(),
                    "six",
                    "1.16.0",
                    REL_WHEEL,
                    WHEEL_NAME,
                    WHEEL_SHA,
                    UUID,
                )
                .await
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
                let (wired, wired_lock) = read_pair(tmp.path()).await;

                // Modulo line endings the wired pair is the LF pair's wiring.
                let tmp_lf = write_pair(pyproject_lf, lock).await;
                let p_lf = load_uv_project(tmp_lf.path()).await.unwrap();
                wire_uv(
                    &p_lf,
                    tmp_lf.path(),
                    "six",
                    "1.16.0",
                    REL_WHEEL,
                    WHEEL_NAME,
                    WHEEL_SHA,
                    UUID,
                )
                .await
                .unwrap();
                let (wired_lf, wired_lock_lf) = read_pair(tmp_lf.path()).await;
                assert_eq!(wired.replace("\r\n", "\n"), wired_lf, "{label}");
                assert_eq!(wired_lock, wired_lock_lf, "{label}");

                // Every line the file had is still there, ending included
                // (but the one array line the override is added to).
                let wired_lines: Vec<&str> = wired.split_inclusive('\n').collect();
                let mut next = 0;
                for line in mixed.split_inclusive('\n') {
                    match wired_lines[next..].iter().position(|w| *w == line) {
                        Some(at) => next += at + 1,
                        None => assert!(
                            label == "existing-override" && line.contains("attrs==23.1.0"),
                            "{label}: {line:?} did not keep its bytes:\n{wired:?}"
                        ),
                    }
                }

                let entry = entry_for(wiring, meta);
                let outcome = revert_uv(&entry, tmp.path(), false).await;
                assert!(outcome.success, "{label}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{label}: {:?}",
                    outcome.warnings
                );
                let (pyproject, reverted_lock) = read_pair(tmp.path()).await;
                assert_eq!(pyproject, mixed, "{label}: pyproject not restored");
                assert_eq!(reverted_lock, lock, "{label}: lock not restored");
            }
        }
    }

    /// The `[[distribution]]` refusal names the REAL limitation measured
    /// against the 0.1.45–0.2.34 binaries (relative path sources are
    /// rejected by `--locked` and absolutized by `uv lock` / `uv sync`),
    /// and points at both exits (uv >= 0.2.35, or a requirements.txt install).
    #[tokio::test]
    async fn legacy_distribution_lock_refusal_names_the_real_limitation() {
        let legacy_lock = "version = 1\nrequires-python = \">=3.9\"\n\n[[distribution]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n";
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, legacy_lock).await;
        let (code, detail) = load_uv_project(tmp.path()).await.unwrap_err();
        assert_eq!(code, "pypi_uv_legacy_lock_unsupported");
        assert!(
            detail.contains("`--locked` rejects relative paths")
                && detail.contains("rewrite them to absolute ones")
                && detail.contains("uv >=0.2.35")
                && detail.contains("requirements.txt"),
            "{detail}"
        );
        assert!(!detail.contains("record absolute"), "{detail}");
    }

    /// `"[package.metadata.requires-dev]".contains("[package.metadata]")` is
    /// FALSE (`.` vs `]`), so a no-op gate keyed on the bare header alone
    /// would silently skip the requires-dev repoint if a uv release ever
    /// omitted the empty `[package.metadata]` line — a stale specifier and a
    /// red `--locked` with no refusal. A root unit carrying ONLY the
    /// sub-table must still have its group entry repointed.
    #[test]
    fn requires_dev_is_repointed_without_a_bare_package_metadata_header() {
        let lock = DEV_GROUP_REGISTRY_LOCK.replacen("[package.metadata]\n\n", "", 1);
        assert!(
            !lock.contains("[package.metadata]\n"),
            "fixture must lack the bare header"
        );
        let edits = rewrite_root_metadata_entries(&lock, "six", REL_WHEEL).unwrap();
        assert_eq!(
            edits.len(),
            1,
            "the requires-dev group entry must be repointed"
        );
        assert_eq!(edits[0].kind, "uv_lock_requires_dev");
        assert_eq!(
            edits[0].new_entry,
            format!("dev = [{{ name = \"six\", path = \"{REL_WHEEL}\" }}]")
        );
        assert_eq!(edits[0].specifier.as_deref(), Some("==1.16.0"));
    }

    /// atomic_write_bytes_preserving_mode stages a file next to the path and
    /// renames over it: a symlinked pyproject.toml / uv.lock would be
    /// REPLACED by a regular file (target left stale, git shows a
    /// typechange). Wire refuses before ANY write with
    /// `redirect_symlinked_file_unsupported` naming the file; revert keeps the
    /// artifact and fails. The link stays a link, its target keeps its bytes,
    /// and nothing under `.socket/` appears.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_uv_lock_or_pyproject_refused_before_write() {
        for linked in ["pyproject.toml", "uv.lock"] {
            let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
            let real = tmp.path().join("real");
            tokio::fs::create_dir(&real).await.unwrap();
            let target = real.join(linked);
            tokio::fs::rename(tmp.path().join(linked), &target)
                .await
                .unwrap();
            std::os::unix::fs::symlink(&target, tmp.path().join(linked)).unwrap();
            let target_before = tokio::fs::read(&target).await.unwrap();
            let other = if linked == "pyproject.toml" {
                "uv.lock"
            } else {
                "pyproject.toml"
            };
            let other_before = tokio::fs::read(tmp.path().join(other)).await.unwrap();

            let p = load_uv_project(tmp.path()).await.unwrap();
            let (code, detail) = wire_uv(
                &p,
                tmp.path(),
                "six",
                "1.16.0",
                REL_WHEEL,
                WHEEL_NAME,
                WHEEL_SHA,
                UUID,
            )
            .await
            .unwrap_err();
            assert_eq!(
                code,
                crate::hosted::engine::SYMLINK_REFUSAL,
                "{linked}: {detail}"
            );
            assert!(detail.contains(linked), "{linked}: {detail}");
            let meta = tokio::fs::symlink_metadata(tmp.path().join(linked))
                .await
                .unwrap();
            assert!(meta.file_type().is_symlink(), "{linked}: link replaced");
            assert_eq!(
                tokio::fs::read(&target).await.unwrap(),
                target_before,
                "{linked}: target rewritten through the link"
            );
            assert_eq!(
                tokio::fs::read(tmp.path().join(other)).await.unwrap(),
                other_before,
                "{linked}: the sibling file must be untouched"
            );
            assert!(
                !tmp.path().join(".socket").exists(),
                "{linked}: no vendor dir may appear"
            );

            // Revert against a symlinked pair: keep the artifact, fail.
            let entry = entry_for(
                Vec::new(),
                UvMeta {
                    dep_class: "direct".into(),
                    original_specifier: None,
                    created_sources_table: true,
                    lock_revision: Some(3),
                },
            );
            let outcome = revert_uv(&entry, tmp.path(), false).await;
            assert!(!outcome.success, "{linked}: revert must fail");
            assert!(outcome.kept_artifact, "{linked}: artifact must be kept");
            let error = outcome.error.unwrap_or_default();
            assert!(
                error.contains(crate::hosted::engine::SYMLINK_REFUSAL) && error.contains(linked),
                "{linked}: {error}"
            );
            let meta = tokio::fs::symlink_metadata(tmp.path().join(linked))
                .await
                .unwrap();
            assert!(
                meta.file_type().is_symlink(),
                "{linked}: link replaced by revert"
            );
            assert_eq!(tokio::fs::read(&target).await.unwrap(), target_before);
        }
    }

    /// A pair file changed between the pre-flight snapshot and the write (a
    /// `uv lock` landed during the wheel build): refuse before the FIRST
    /// write instead of clobbering it with the stale snapshot-derived text —
    /// neither half is touched.
    #[tokio::test]
    async fn pair_changed_during_vendoring_is_refused_before_the_write() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let relocked = format!("{DIRECT_REGISTRY_LOCK}# relocked\n");
        tokio::fs::write(tmp.path().join("uv.lock"), &relocked)
            .await
            .unwrap();

        let err = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, "pypi_uv_changed");
        assert!(
            err.1.contains("uv.lock changed during vendoring"),
            "{}",
            err.1
        );
        let (pyproject, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            pyproject, DIRECT_REGISTRY_PYPROJECT,
            "pyproject never written"
        );
        assert_eq!(lock, relocked, "the live lock is left alone");
    }

    /// Wire `pyproject` against `lock`, check the sources entry landed in
    /// the file's own spelling, then revert and require a silent,
    /// byte-identical round trip (#544, #524).
    async fn assert_sources_spelling_round_trips(pyproject: &str, lock: &str, wired_line: &str) {
        let tmp = write_pair(pyproject, lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f",
        )
        .await
        .unwrap();
        let (wired, _) = read_pair(tmp.path()).await;
        assert!(
            wired
                .lines()
                .any(|l| l.trim_end_matches('\r') == wired_line),
            "expected {wired_line:?} in the wired pyproject:\n{wired}"
        );
        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "socket-patch's own line is not drift: {:?}",
            outcome.warnings
        );
        let (reverted, reverted_lock) = read_pair(tmp.path()).await;
        assert_eq!(
            reverted, pyproject,
            "pyproject.toml must round-trip byte-identically"
        );
        assert_eq!(reverted_lock, lock);
    }

    fn six_source_line(prefix: &str) -> String {
        format!("{prefix}six = {{ path = \"{REL_WHEEL}\" }}")
    }

    /// #544: `[tool.uv]` + `sources.<pkg> = { … }` makes the vendored entry
    /// print as `sources.six = { … }`; revert must find that line.
    #[tokio::test]
    async fn revert_round_trips_dotted_sources_under_tool_uv() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\nsources.localpkg = {{ path = \"./localpkg\" }}\n"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            DIRECT_REGISTRY_LOCK,
            &six_source_line("sources."),
        )
        .await;
    }

    /// #544: the fully dotted `sources.<pkg>.path = …` spelling.
    #[tokio::test]
    async fn revert_round_trips_dotted_sources_path_key() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\nsources.localpkg.path = \"./localpkg\"\n"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            DIRECT_REGISTRY_LOCK,
            &six_source_line("sources."),
        )
        .await;
    }

    /// #544 (follow-up comment): `[tool]` + `uv.sources.<pkg> = { … }`.
    #[tokio::test]
    async fn revert_round_trips_dotted_uv_sources_under_tool() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool]\nuv.sources.localpkg = {{ path = \"./localpkg\" }}\n"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            DIRECT_REGISTRY_LOCK,
            &six_source_line("uv.sources."),
        )
        .await;
    }

    /// #544: a root-level `tool.uv.sources.<pkg>` dotted key.
    #[tokio::test]
    async fn revert_round_trips_root_dotted_tool_uv_sources() {
        let pyproject = format!(
            "tool.uv.sources.localpkg = {{ path = \"./localpkg\" }}\n\n{DIRECT_REGISTRY_PYPROJECT}"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            DIRECT_REGISTRY_LOCK,
            &six_source_line("tool.uv.sources."),
        )
        .await;
    }

    /// #544 on a CRLF checkout: the recorded line must still match.
    #[tokio::test]
    async fn revert_round_trips_dotted_sources_crlf() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv]\nsources.localpkg = {{ path = \"./localpkg\" }}\n"
        )
        .replace('\n', "\r\n");
        assert_sources_spelling_round_trips(
            &pyproject,
            DIRECT_REGISTRY_LOCK,
            &six_source_line("sources."),
        )
        .await;
    }

    /// #544, transitive leg: with a dotted `uv` key under `[tool]`, the
    /// override prints as `uv.override-dependencies = […]` and must revert.
    #[tokio::test]
    async fn revert_round_trips_dotted_override_under_tool() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool]\nuv.sources.localpkg = {{ path = \"./localpkg\" }}\n"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            TRANSITIVE_REGISTRY_LOCK,
            "uv.override-dependencies = [\"six==1.16.0\"]",
        )
        .await;
    }

    /// #524: only `[tool.uv.sources.<pkg>]` sub-tables, no header. Wiring
    /// prints an explicit `[tool.uv.sources]` header; revert must drop it.
    #[tokio::test]
    async fn revert_drops_header_made_explicit_over_sub_tables() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources.localpkg]\npath = \"./localpkg\"\n"
        );
        assert_sources_spelling_round_trips(&pyproject, DIRECT_REGISTRY_LOCK, &six_source_line(""))
            .await;
    }

    /// #524, transitive leg with a sub-table-only sources parent.
    #[tokio::test]
    async fn revert_drops_header_made_explicit_over_sub_tables_override() {
        let pyproject = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv.sources.localpkg]\npath = \"./localpkg\"\n"
        );
        assert_sources_spelling_round_trips(
            &pyproject,
            TRANSITIVE_REGISTRY_LOCK,
            &six_source_line(""),
        )
        .await;
    }

    /// #524 on a CRLF checkout.
    #[tokio::test]
    async fn revert_drops_header_made_explicit_over_sub_tables_crlf() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources.localpkg]\npath = \"./localpkg\"\n"
        )
        .replace('\n', "\r\n");
        assert_sources_spelling_round_trips(&pyproject, DIRECT_REGISTRY_LOCK, &six_source_line(""))
            .await;
    }

    /// Control: a user-authored explicit `[tool.uv.sources]` header stays.
    #[tokio::test]
    async fn revert_keeps_user_authored_sources_header() {
        let pyproject = format!(
            "{DIRECT_REGISTRY_PYPROJECT}\n[tool.uv.sources]\nlocalpkg = {{ path = \"./localpkg\" }}\n"
        );
        assert_sources_spelling_round_trips(&pyproject, DIRECT_REGISTRY_LOCK, &six_source_line(""))
            .await;
    }

    // ── relock re-serialization (#806, #821) + the pair gate ──────────────

    /// #821: six is a dev-group dependency and the user runs `uv add --dev
    /// zipp` after vendoring. uv re-serializes the WHOLE `dev = […]`
    /// requires-dev line (multi-line, sorted) while six's element stays
    /// byte-identical. Revert must recognise our element inside the
    /// re-serialized group, restore just that element, and unwind BOTH
    /// files — no drift, no half-revert.
    #[tokio::test]
    async fn revert_survives_uv_reserializing_the_dev_group_line() {
        let tmp = write_pair(DEV_GROUP_REGISTRY_PYPROJECT, DEV_GROUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        // What `uv add --dev zipp` does to the pair.
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let relocked_lock = wired_lock.replace(
            &format!("dev = [{six_el}]"),
            &format!("dev = [\n    {six_el},\n    {{ name = \"zipp\", specifier = \">=3\" }},\n]"),
        );
        assert_ne!(relocked_lock, wired_lock, "the relock must hit the group");
        let relocked_py = wired_py.replace(
            "dev = [\"six==1.16.0\"]",
            "dev = [\"six==1.16.0\", \"zipp>=3\"]",
        );
        tokio::fs::write(tmp.path().join("uv.lock"), &relocked_lock)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("pyproject.toml"), &relocked_py)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.drift_skipped());
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(
            py,
            DEV_GROUP_REGISTRY_PYPROJECT.replace(
                "dev = [\"six==1.16.0\"]",
                "dev = [\"six==1.16.0\", \"zipp>=3\"]",
            )
        );
        assert_eq!(
            lock,
            DEV_GROUP_REGISTRY_LOCK.replace(
                "dev = [{ name = \"six\", specifier = \"==1.16.0\" }]",
                "dev = [\n    { name = \"six\", specifier = \"==1.16.0\" },\n    { name = \"zipp\", specifier = \">=3\" },\n]",
            ),
            "only six's element is restored; the user's zipp stays"
        );
        assert!(!lock.contains(".socket/vendor"), "{lock}");
    }

    /// #821 (`uv remove --dev`): a sibling leaving the group collapses uv's
    /// multi-line array back to one inline element — revert still finds and
    /// restores our element.
    #[tokio::test]
    async fn revert_survives_a_sibling_leaving_the_dev_group() {
        let two = "dev = [\n    { name = \"attrs\", specifier = \">=20\" },\n    { name = \"six\", specifier = \"==1.16.0\" },\n]";
        let input_lock = DEV_GROUP_REGISTRY_LOCK
            .replace("dev = [{ name = \"six\", specifier = \"==1.16.0\" }]", two);
        let input_py = DEV_GROUP_REGISTRY_PYPROJECT.replace(
            "dev = [\"six==1.16.0\"]",
            "dev = [\"six==1.16.0\", \"attrs>=20\"]",
        );
        let tmp = write_pair(&input_py, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let wired_group =
            format!("dev = [\n    {{ name = \"attrs\", specifier = \">=20\" }},\n    {six_el},\n]");
        assert!(wired_lock.contains(&wired_group), "{wired_lock}");
        // `uv remove --dev attrs`.
        tokio::fs::write(
            tmp.path().join("uv.lock"),
            wired_lock.replace(&wired_group, &format!("dev = [{six_el}]")),
        )
        .await
        .unwrap();
        tokio::fs::write(
            tmp.path().join("pyproject.toml"),
            wired_py.replace(", \"attrs>=20\"", ""),
        )
        .await
        .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, DEV_GROUP_REGISTRY_PYPROJECT);
        assert_eq!(lock, DEV_GROUP_REGISTRY_LOCK);
    }

    /// #806: the user already authors `override-dependencies`, six arrives
    /// transitively, and a later relock (`uv add idna`) re-serializes
    /// `[manifest] overrides` sorted and multi-line. Our element is
    /// unchanged inside it, so revert must remove just that element and
    /// unwind BOTH files.
    #[tokio::test]
    async fn revert_survives_uv_reserializing_manifest_overrides() {
        let user_py = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"attrs>=20\"]\n"
        );
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\noverrides = [{ name = \"attrs\", specifier = \">=20\" }]\n",
        );
        let tmp = write_pair(&user_py, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        assert_eq!(classify_dependency(&p, "six"), UvDepClass::Transitive);
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();

        let (_, wired_lock) = read_pair(tmp.path()).await;
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let ours = format!("overrides = [{{ name = \"attrs\", specifier = \">=20\" }}, {six_el}]");
        assert!(wired_lock.contains(&ours), "{wired_lock}");
        // uv's own spelling after any relock that rewrites the array.
        let uv_spelling = format!(
            "overrides = [\n    {{ name = \"attrs\", specifier = \">=20\" }},\n    {six_el},\n]"
        );
        tokio::fs::write(
            tmp.path().join("uv.lock"),
            wired_lock.replace(&ours, &uv_spelling),
        )
        .await
        .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.drift_skipped());
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, user_py);
        assert_eq!(
            lock, input_lock,
            "one remaining element renders inline, as uv writes it"
        );
    }

    /// #806 with a second user override sorted AFTER ours: removing our
    /// element from uv's multi-line array keeps uv's multi-line shape.
    #[tokio::test]
    async fn revert_removes_our_override_from_a_sorted_multi_line_array() {
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\noverrides = [\n    { name = \"attrs\", specifier = \">=20\" },\n    { name = \"zipp\", specifier = \">=3\" },\n]\n",
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (_, wired_lock) = read_pair(tmp.path()).await;
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let ours = format!(
            "overrides = [\n    {{ name = \"attrs\", specifier = \">=20\" }},\n    {{ name = \"zipp\", specifier = \">=3\" }},\n    {six_el},\n]"
        );
        assert!(wired_lock.contains(&ours), "{wired_lock}");
        let sorted = format!(
            "overrides = [\n    {{ name = \"attrs\", specifier = \">=20\" }},\n    {six_el},\n    {{ name = \"zipp\", specifier = \">=3\" }},\n]"
        );
        tokio::fs::write(
            tmp.path().join("uv.lock"),
            wired_lock.replace(&ours, &sorted),
        )
        .await
        .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, TRANSITIVE_REGISTRY_PYPROJECT);
        assert_eq!(lock, input_lock);
    }

    /// The user's `[manifest] overrides` array is byte-identical to another
    /// array in the lock (the root `requires-dist` pins the same package the
    /// same way). After uv re-serializes the overrides, the recorded
    /// original still appears elsewhere — that must NOT read as convergence:
    /// revert decides from the `overrides` key itself, so our element is
    /// removed instead of stranded pointing at a deleted artifact.
    #[tokio::test]
    async fn revert_converges_on_the_overrides_key_not_a_lookalike_array() {
        let user_py = format!(
            "{TRANSITIVE_REGISTRY_PYPROJECT}\n[tool.uv]\noverride-dependencies = [\"python-dateutil==2.8.2\"]\n"
        );
        let lookalike = "[{ name = \"python-dateutil\", specifier = \"==2.8.2\" }]";
        assert!(
            TRANSITIVE_REGISTRY_LOCK.contains(&format!("requires-dist = {lookalike}")),
            "the root requires-dist must be the lookalike"
        );
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            &format!("requires-python = \">=3.10\"\n\n[manifest]\noverrides = {lookalike}\n"),
        );
        let tmp = write_pair(&user_py, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (_, wired_lock) = read_pair(tmp.path()).await;
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let dateutil_el = "{ name = \"python-dateutil\", specifier = \"==2.8.2\" }";
        let ours = format!("overrides = [{dateutil_el}, {six_el}]");
        assert!(wired_lock.contains(&ours), "{wired_lock}");
        let uv_spelling = format!("overrides = [\n    {dateutil_el},\n    {six_el},\n]");
        tokio::fs::write(
            tmp.path().join("uv.lock"),
            wired_lock.replace(&ours, &uv_spelling),
        )
        .await
        .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, user_py);
        assert_eq!(lock, input_lock, "our element must not be stranded");
    }

    /// A key we can't read (here re-spelled `overrides=[…]`) is not proof
    /// the array is gone: it still routes six through the artifact, so the
    /// revert must fail closed — drift, neither file written — never read
    /// the locator miss as convergence and delete the artifact.
    #[tokio::test]
    async fn revert_treats_an_unreadable_array_key_as_drift() {
        let input_lock = TRANSITIVE_REGISTRY_LOCK.replace(
            "requires-python = \">=3.10\"\n",
            "requires-python = \">=3.10\"\n\n[manifest]\noverrides = [{ name = \"other\", path = \"o.whl\" }]\n",
        );
        let tmp = write_pair(TRANSITIVE_REGISTRY_PYPROJECT, &input_lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let respelled = wired_lock.replace("overrides = [", "overrides=[");
        assert_ne!(respelled, wired_lock);
        tokio::fs::write(tmp.path().join("uv.lock"), &respelled)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, wired_py);
        assert_eq!(lock, respelled);
    }

    /// The pair gate: when a uv.lock record is GENUINELY drift-kept (our
    /// element itself was edited and still routes through the artifact),
    /// revert must write NEITHER file — restoring pyproject.toml alone would
    /// leave a pair `uv sync --locked` rejects (#806, #821).
    #[tokio::test]
    async fn revert_writes_neither_file_when_a_lock_record_is_drift_kept() {
        let tmp = write_pair(DEV_GROUP_REGISTRY_PYPROJECT, DEV_GROUP_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        // Our own element was edited (a marker added) — genuine drift.
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let edited = format!(
            "{{ name = \"six\", marker = \"python_full_version >= '3.11'\", path = \"{REL_WHEEL}\" }}"
        );
        let drifted_lock = wired_lock.replace(&six_el, &edited);
        assert_ne!(drifted_lock, wired_lock);
        tokio::fs::write(tmp.path().join("uv.lock"), &drifted_lock)
            .await
            .unwrap();

        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, wired_py, "pyproject.toml must stay wired with its lock");
        assert_eq!(lock, drifted_lock, "uv.lock is left exactly as found");
    }

    // ── #840: the user edits the vendored package's own declaration ──────

    /// Vendor six from `pyproject`/`lock`, then do what `uv add "<to>"` (or
    /// a hand edit plus `uv lock`) does while six is vendored: pyproject.toml
    /// swaps the declaration `from` → `to`, and uv.lock stays byte-identical
    /// (a path source records no specifier, so uv has nothing to relock).
    /// Returns the revert outcome plus the wired pair and the reverted pair.
    async fn revert_after_declaration_edit(
        pyproject: &str,
        lock: &str,
        from: &str,
        to: &str,
    ) -> (RevertOutcome, (String, String), (String, String)) {
        let tmp = write_pair(pyproject, lock).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let edited_py = wired_py.replace(from, to);
        assert_ne!(edited_py, wired_py, "the edit must hit the declaration");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &edited_py)
            .await
            .unwrap();
        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        let reverted = read_pair(tmp.path()).await;
        (outcome, (edited_py, wired_lock), reverted)
    }

    #[tokio::test]
    async fn revert_does_not_report_an_excluded_release_for_an_already_restored_lock() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired, _) = read_pair(tmp.path()).await;
        tokio::fs::write(
            tmp.path().join("pyproject.toml"),
            wired.replace("six==1.16.0", "six>=1.17"),
        )
        .await
        .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), DIRECT_REGISTRY_LOCK)
            .await
            .unwrap();
        let outcome = revert_uv(&entry_for(wiring, meta), tmp.path(), false).await;
        assert!(outcome.success && !outcome.drift_skipped(), "{outcome:?}");
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == UV_REQUIREMENT_CHANGED),
            "{outcome:?}"
        );
        assert_eq!(read_pair(tmp.path()).await.1, DIRECT_REGISTRY_LOCK);
    }

    #[tokio::test]
    async fn removed_uv_group_does_not_warn_about_a_different_record() {
        let py = MIXED_SURFACES_REGISTRY_PYPROJECT.replace(
            r#"lint = ["six==1.16.0"]"#,
            r#"lint = ["six==1.16.0; sys_platform == 'linux'", "six==1.16.0; sys_platform == 'win32'"]"#,
        );
        let lock = MIXED_SURFACES_REGISTRY_LOCK.replace(
            r#"lint = [{ name = "six", specifier = "==1.16.0" }]"#,
            r#"lint = [{ name = "six", marker = "sys_platform == 'linux'", specifier = "==1.16.0" }, { name = "six", marker = "sys_platform == 'win32'", specifier = "==1.16.0" }]"#,
        );
        let tmp = write_pair(&py, &lock).await;
        let root = tmp.path();
        let project = load_uv_project(root).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &project, root, "six", "1.16.0", REL_WHEEL, WHEEL_NAME, WHEEL_SHA, UUID,
        )
        .await
        .unwrap();
        let (wired, lock) = read_pair(root).await;
        // Revert walks this group backwards. The Windows edit excludes
        // the pin, then the multi-clause Linux edit cannot be respelled.
        let edited = wired
            .replace(
                "six==1.16.0; sys_platform == 'win32'",
                "six>=1.17; sys_platform == 'win32'",
            )
            .replace(
                "six==1.16.0; sys_platform == 'linux'",
                "six>=1.15,<2; sys_platform == 'linux'",
            );
        tokio::fs::write(root.join("pyproject.toml"), &edited)
            .await
            .unwrap();
        let lint = lock
            .lines()
            .find(|line| line.starts_with("lint = [") && line.contains(UUID))
            .unwrap();
        tokio::fs::write(root.join("uv.lock"), lock.replace(lint, "lint = []"))
            .await
            .unwrap();
        let entry = entry_for(wiring, meta);
        for dry in [true, false] {
            let outcome = revert_uv(&entry, root, dry).await;
            assert!(outcome.success && !outcome.drift_skipped(), "{outcome:?}");
            let codes: Vec<_> = outcome.warnings.iter().map(|w| w.code).collect();
            assert_eq!(
                codes,
                [super::super::LOCK_ENTRY_REMOVED_CODE],
                "{outcome:?}"
            );
        }
        let (_, restored) = read_pair(root).await;
        assert!(restored.contains(r#"dev = [{ name = "six", specifier = "==1.16.0" }]"#));
        assert!(restored.contains("lint = []"));
    }

    #[tokio::test]
    async fn revert_never_writes_a_specifier_the_restored_pin_fails() {
        for to in ["six==1.17.0", "six>=1.17", "six>=1.17,<2", "six!=1.16.*"] {
            let (outcome, _, (py, lock)) = revert_after_declaration_edit(
                DIRECT_REGISTRY_PYPROJECT,
                DIRECT_REGISTRY_LOCK,
                "six==1.16.0",
                to,
            )
            .await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert_eq!(py, DIRECT_REGISTRY_PYPROJECT.replace("six==1.16.0", to));
            assert_eq!(lock, DIRECT_REGISTRY_LOCK);
            assert_eq!(outcome.warnings.len(), 1);
            let warning = &outcome.warnings[0];
            assert_eq!(warning.code, "upstream_uv_requirement_changed");
            for part in [to, "six==1.16.0", "uv lock"] {
                assert!(warning.detail.contains(part), "{warning:?}");
            }
        }
    }

    /// #840: `uv add "six>=1.15"` after vendoring. The revert must write the
    /// specifier pyproject.toml declares NOW, not the recorded `==1.16.0`
    /// (which leaves `uv sync --locked` red behind a successful revert).
    #[tokio::test]
    async fn revert_respells_an_edited_requires_dist_specifier() {
        let (outcome, _, (py, lock)) = revert_after_declaration_edit(
            DIRECT_REGISTRY_PYPROJECT,
            DIRECT_REGISTRY_LOCK,
            "\"six==1.16.0\"",
            "\"six>=1.15\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            py,
            DIRECT_REGISTRY_PYPROJECT.replace("\"six==1.16.0\"", "\"six>=1.15\"")
        );
        assert_eq!(
            lock,
            DIRECT_REGISTRY_LOCK.replace(
                "{ name = \"six\", specifier = \"==1.16.0\" }",
                "{ name = \"six\", specifier = \">=1.15\" }"
            ),
            "the restored element carries the current declaration"
        );
    }

    /// #840, PEP 735 group (`uv add --dev "six==1.16.*"`): the requires-dev
    /// group array is restored with the group's current specifier.
    #[tokio::test]
    async fn revert_respells_an_edited_requires_dev_specifier() {
        let (outcome, _, (py, lock)) = revert_after_declaration_edit(
            DEV_GROUP_REGISTRY_PYPROJECT,
            DEV_GROUP_REGISTRY_LOCK,
            "dev = [\"six==1.16.0\"]",
            "dev = [\"six==1.16.*\"]",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            py,
            DEV_GROUP_REGISTRY_PYPROJECT.replace("\"six==1.16.0\"", "\"six==1.16.*\"")
        );
        assert_eq!(
            lock,
            DEV_GROUP_REGISTRY_LOCK.replace(
                "dev = [{ name = \"six\", specifier = \"==1.16.0\" }]",
                "dev = [{ name = \"six\", specifier = \"==1.16.*\" }]"
            )
        );
    }

    /// #840: dropping the version bound entirely (`six`) restores an element
    /// with no `specifier`, which is how uv records an unconstrained
    /// requirement.
    #[tokio::test]
    async fn revert_drops_the_specifier_of_an_unconstrained_declaration() {
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            DIRECT_REGISTRY_PYPROJECT,
            DIRECT_REGISTRY_LOCK,
            "\"six==1.16.0\"",
            "\"six\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            lock,
            DIRECT_REGISTRY_LOCK.replace(
                "{ name = \"six\", specifier = \"==1.16.0\" }",
                "{ name = \"six\" }"
            )
        );
    }

    /// #840, `[tool.uv] constraint-dependencies`: the `[manifest]
    /// constraints` element follows the edited constraint, while the
    /// unchanged `dependencies` element is restored byte-for-byte.
    #[tokio::test]
    async fn revert_respells_an_edited_manifest_constraint() {
        let manifest =
            "[manifest]\nconstraints = [{ name = \"six\", specifier = \"==1.16.0\" }]\n\n";
        let registry_lock =
            DIRECT_REGISTRY_LOCK.replacen("[[package]]", &format!("{manifest}[[package]]"), 1);
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            CONSTRAINTS_REGISTRY_PYPROJECT,
            &registry_lock,
            "constraint-dependencies = [\"six==1.16.0\"]",
            "constraint-dependencies = [\"six>=1.16\"]",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            lock,
            registry_lock.replace(
                "constraints = [{ name = \"six\", specifier = \"==1.16.0\" }]",
                "constraints = [{ name = \"six\", specifier = \">=1.16\" }]"
            )
        );
    }

    /// #840, multi-clause: uv's clause order differs between releases (0.8
    /// orders by version, `>=20,!=21.1.0,<30`), so even a sibling entry
    /// can't show how this edit would be spelled. Fail closed: keep the
    /// wired pair and warn rather than guess.
    #[tokio::test]
    async fn revert_keeps_the_pair_on_a_multi_clause_edit_despite_sibling_evidence() {
        let py_in = DIRECT_REGISTRY_PYPROJECT
            .replace("[\"six==1.16.0\"]", "[\"attrs>=20,<30\", \"six==1.16.0\"]");
        let lock_in = DIRECT_REGISTRY_LOCK.replace(
            "requires-dist = [{ name = \"six\", specifier = \"==1.16.0\" }]",
            "requires-dist = [\n    { name = \"attrs\", specifier = \">=20,<30\" },\n    { name = \"six\", specifier = \"==1.16.0\" },\n]",
        );
        let (outcome, (edited_py, wired_lock), (py, lock)) = revert_after_declaration_edit(
            &py_in,
            &lock_in,
            "\"six==1.16.0\"",
            "\"six<1.17,>=1.16\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert_eq!(py, edited_py);
        assert_eq!(lock, wired_lock);
    }

    /// #840, multi-clause with nothing in the lock showing uv's spelling:
    /// the correct specifier can't be derived, so restoring the stale one
    /// would break `--locked`. Treat it as drift: keep BOTH files wired (the
    /// pair gate) and warn, never report a clean revert.
    #[tokio::test]
    async fn revert_keeps_the_pair_when_an_edited_specifier_is_not_derivable() {
        let (outcome, (edited_py, wired_lock), (py, lock)) = revert_after_declaration_edit(
            DIRECT_REGISTRY_PYPROJECT,
            DIRECT_REGISTRY_LOCK,
            "\"six==1.16.0\"",
            "\"six>=1.16,<1.17\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(py, edited_py, "pyproject.toml stays wired with its lock");
        assert_eq!(lock, wired_lock, "uv.lock is left exactly as found");
    }

    /// #840 with six in both `dependencies` and an extra: each requires-dist
    /// element follows its OWN declaration (uv marks the extra's with
    /// `extra == 'socks'`), so editing only the extra respells only that
    /// element.
    #[tokio::test]
    async fn revert_respells_only_the_edited_extra_element() {
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            EXTRAS_DUP_REGISTRY_PYPROJECT,
            EXTRAS_DUP_REGISTRY_LOCK,
            "socks = [\"six==1.16.0\"]",
            "socks = [\"six>=1.16\"]",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            lock,
            EXTRAS_DUP_REGISTRY_LOCK.replace(
                "marker = \"extra == 'socks'\", specifier = \"==1.16.0\"",
                "marker = \"extra == 'socks'\", specifier = \">=1.16\""
            )
        );
    }

    /// Bugbot on #841: six declared twice under complementary environment
    /// markers, both `==1.16.0` when vendored. Editing only the second
    /// must respell only the entry whose marker mirrors it, never keep the
    /// stale pin because the OTHER declaration still matches it.
    #[tokio::test]
    async fn revert_respells_the_entry_whose_marker_mirrors_the_edit() {
        let py_in = DIRECT_REGISTRY_PYPROJECT.replace(
            "[\"six==1.16.0\"]",
            "[\"six==1.16.0; python_version < '3.12'\", \"six==1.16.0; python_version >= '3.12'\"]",
        );
        let lock_in = DIRECT_REGISTRY_LOCK.replace(
            "requires-dist = [{ name = \"six\", specifier = \"==1.16.0\" }]",
            "requires-dist = [\n    { name = \"six\", marker = \"python_full_version < '3.12'\", specifier = \"==1.16.0\" },\n    { name = \"six\", marker = \"python_full_version >= '3.12'\", specifier = \"==1.16.0\" },\n]",
        );
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            &py_in,
            &lock_in,
            "\"six==1.16.0; python_version >= '3.12'\"",
            "\"six>=1.16; python_version >= '3.12'\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            lock,
            lock_in.replace(
                "marker = \"python_full_version >= '3.12'\", specifier = \"==1.16.0\"",
                "marker = \"python_full_version >= '3.12'\", specifier = \">=1.16\""
            )
        );
    }

    /// Bugbot on #841: an `include-group` still carries the old pin after
    /// the group's own declaration was edited. The two declarations now
    /// disagree and the entry's marker can't tell them apart, so keep the
    /// wired pair (drift) instead of restoring the stale specifier.
    #[tokio::test]
    async fn revert_keeps_the_pair_when_group_declarations_disagree() {
        let py_in = DEV_GROUP_REGISTRY_PYPROJECT.replace(
            "dev = [\"six==1.16.0\"]",
            "base = [\"six==1.16.0\"]\ndev = [\"six==1.16.0\", { include-group = \"base\" }]",
        );
        let (outcome, (edited_py, wired_lock), (py, lock)) = revert_after_declaration_edit(
            &py_in,
            DEV_GROUP_REGISTRY_LOCK,
            "dev = [\"six==1.16.0\",",
            "dev = [\"six>=1.16\",",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert_eq!(py, edited_py);
        assert_eq!(lock, wired_lock);
    }

    /// Bugbot on #841: an extra pinning six with `===` (not a plain range)
    /// must not stop the `dependencies` entry, which the marker narrowing
    /// tells apart, from following its edited declaration.
    #[tokio::test]
    async fn revert_respells_past_an_unreadable_sibling_declaration() {
        let py_in = EXTRAS_DUP_REGISTRY_PYPROJECT
            .replace("socks = [\"six==1.16.0\"]", "socks = [\"six===1.16.0\"]");
        let lock_in = EXTRAS_DUP_REGISTRY_LOCK.replace(
            "marker = \"extra == 'socks'\", specifier = \"==1.16.0\"",
            "marker = \"extra == 'socks'\", specifier = \"===1.16.0\"",
        );
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            &py_in,
            &lock_in,
            "dependencies = [\"six==1.16.0\"]",
            "dependencies = [\"six>=1.15\"]",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            lock,
            lock_in.replace(
                "    { name = \"six\", specifier = \"==1.16.0\" },",
                "    { name = \"six\", specifier = \">=1.15\" },"
            ),
            "the extra's `===` entry keeps uv's own recorded spelling"
        );
    }

    /// Bugbot on #841: after the bound is dropped, the restored element is
    /// `{ name = "six" }`, which the root unit's `dependencies` array also
    /// spells. If our wired requires-dist element was edited, that must
    /// stay drift (both files kept), not pass as already converged.
    #[tokio::test]
    async fn revert_does_not_converge_on_a_lookalike_dependency_entry() {
        let tmp = write_pair(DIRECT_REGISTRY_PYPROJECT, DIRECT_REGISTRY_LOCK).await;
        let p = load_uv_project(tmp.path()).await.unwrap();
        let (wiring, meta, _) = wire_uv(
            &p,
            tmp.path(),
            "six",
            "1.16.0",
            REL_WHEEL,
            WHEEL_NAME,
            WHEEL_SHA,
            UUID,
        )
        .await
        .unwrap();
        let (wired_py, wired_lock) = read_pair(tmp.path()).await;
        let edited_py = wired_py.replace("\"six==1.16.0\"", "\"six\"");
        let six_el = format!("{{ name = \"six\", path = \"{REL_WHEEL}\" }}");
        let drifted_el = format!(
            "{{ name = \"six\", marker = \"python_full_version >= '3.11'\", path = \"{REL_WHEEL}\" }}"
        );
        let drifted_lock = wired_lock.replace(&six_el, &drifted_el);
        assert_ne!(drifted_lock, wired_lock);
        assert!(drifted_lock.contains("{ name = \"six\" }"), "the lookalike");
        tokio::fs::write(tmp.path().join("pyproject.toml"), &edited_py)
            .await
            .unwrap();
        tokio::fs::write(tmp.path().join("uv.lock"), &drifted_lock)
            .await
            .unwrap();
        let entry = entry_for(wiring, meta);
        let outcome = revert_uv(&entry, tmp.path(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        let (py, lock) = read_pair(tmp.path()).await;
        assert_eq!(py, edited_py);
        assert_eq!(lock, drifted_lock);
    }

    /// An unchanged declaration, however it is spaced or ordered, still
    /// restores the recorded element byte-for-byte.
    #[tokio::test]
    async fn revert_keeps_the_recorded_specifier_when_the_declaration_agrees() {
        let (outcome, _, (_, lock)) = revert_after_declaration_edit(
            DIRECT_REGISTRY_PYPROJECT,
            DIRECT_REGISTRY_LOCK,
            "\"six==1.16.0\"",
            "\"six == 1.16.0 ; python_version >= '3.9'\"",
        )
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(lock, DIRECT_REGISTRY_LOCK);
    }
}
