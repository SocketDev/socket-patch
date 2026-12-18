//! pnpm legacy lockfile dialect for the shared vendor/revert lifecycle: the pre-9 lock grammars — `lockfileVersion:
//! 5.4` (pnpm 7) and `'6.0'` (pnpm 8) — wired through the same
//! `package.json pnpm.overrides` + `pnpm-lock.yaml` pair surgery as the v9
//! backend ([`super::pnpm_lock`]), with the legacy serialization shapes.
//!
//! Every splice below is a faithful port of REAL captured pnpm output
//! (pnpm 7.33.5 / 8.15.9): a `file:` tarball override was added to
//! `package.json` and THAT pnpm's own `install` re-serialized the lock; the
//! unit-test fixtures quote those locks verbatim. Both majors were also
//! proven byte-stable across an install re-run of the captured shape.
//!
//! ## The legacy shapes (vs the v9 grammar)
//!
//! 1. `overrides:` — same `<name>@<version>: file:<rel-tgz>` entry, but the
//!    section sits after `lockfileVersion:`/`settings:` (pnpm's
//!    ROOT_KEYS_ORDER puts `overrides` at priority 4, before
//!    `specifiers:`/`dependencies:`/`packages:`).
//! 2. root dependency — v5.4 keeps flat top-level maps (`specifiers:` +
//!    `dependencies:`/`devDependencies:`/`optionalDependencies:` with bare
//!    values); v6.0 nests `specifier:`/`version:` under each dep. The
//!    resolved value moves to `file:<rel-tgz>` in both.
//! 3. the SPECIFIER is ABSOLUTE: pnpm <= 8 absolutizes `file:` override
//!    prefs against the project root before recording them (verified in the
//!    bundled `createVersionsOverrider`: `path.join(rootDir, pkgPath)`), so
//!    the captured locks carry `file:/abs/project/.socket/...`. This makes
//!    the frozen check path-bound: `pnpm install --frozen-lockfile` only
//!    passes in a checkout at that exact absolute path,
//!    while a `pnpm install --offline --no-frozen-lockfile` at any path installs the
//!    patched tarball and re-resolves only that specifier line.
//!    Vendoring writes the absolute spelling pnpm itself emits and surfaces
//!    the portability limit as `vendor_pnpm_legacy_absolute_specifier`.
//! 4. `packages:` — the registry entry (`/name/version` in v5.4,
//!    `/name@version` in v6.0) is REKEYED to the bare `file:<rel-tgz>` key
//!    (no `name@` prefix, unlike v9), its `resolution:` replaced with
//!    `{integrity: <ours>, tarball: file:<rel-tgz>}`, `name:`/`version:`
//!    lines inserted after it (legacy registry entries derive both from the
//!    key; file: entries spell them out), and `deprecated:` dropped —
//!    everything else (`dev: false`, engines, …) verbatim. The rekey MOVES
//!    the block to its byte-sorted position (pnpm sorts package keys with
//!    the default code-unit compare; `/`-keys sort before `file:`-keys).
//! 5. other packages' `dependencies:`/`optionalDependencies:` refs to the
//!    exact version become `name: file:<rel-tgz>`.
//!
//! No `pnpm-workspace.yaml` is written for legacy locks: pnpm <= 8 reads
//! overrides ONLY from package.json `pnpm.overrides` (the override applies
//! with no workspace file present), and creating one
//! would flip the project into workspace mode. Legacy WORKSPACE locks
//! (an `importers:` section) are refused fail-closed: the flat-map surgery
//! has no captured fixtures for them.
//!
//! Same commit discipline as v9: package.json first, lock second, unwind on
//! a lock write failure; wiring fragments recorded for byte-identical
//! revert; peer-suffixed / aliased reference spellings refuse before any
//! write.

use std::path::Path;

use serde_json::Value;

use crate::manifest::schema::PatchRecord;
use crate::patch::apply::PatchSources;

use super::common::refused;
use super::path::parse_vendor_path_or_machine_absolute;
use super::pnpm_lock::{
    check_rebuilt_entry, dep_entries, drifted, entry_fields, field_comments, lines_value,
    lock_has_target_package, removed, revert_block, revert_overrides_line, target_block, DepPair,
    EditCtx, PnpmDialect, KIND_LOCK_OVERRIDES, KIND_LOCK_PACKAGE,
};
use super::source::PackageSource;
use super::state::{VendorEntry, WiringAction, WiringRecord};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorWarning};
use crate::constants::npm_family::PNPM_LOCK;
use crate::formats::pnpm::lines::{
    block_headers, next_block, parse_key_line, section_bounds, split_lines, unquote_value,
    yaml_key, yaml_key_like, yaml_value,
};
use crate::formats::pnpm::{override_applies, PnpmLockGrammar};

/// The [`VendorEntry::flavor`] string legacy wirings are stamped with.
/// Distinct from the v9 backend's `"pnpm"` so an older binary (which has no
/// legacy backend) fails CLOSED on revert instead of misreading the records.
pub(super) const FLAVOR: &str = "pnpm-legacy";

/// Wiring kinds. `pnpm_pkg_override`/`pnpm_lock_overrides` are shared with
/// the v9 backend (identical fragment shapes); the rest are legacy-only.
const KIND_LOCK_SPECIFIER: &str = "pnpm_lock_specifier";
const KIND_LOCK_ROOT_DEP: &str = "pnpm_lock_root_dep";
const KIND_LOCK_ROOT_DEP_PAIR: &str = "pnpm_lock_root_dep_pair";
pub(super) const KIND_LOCK_PKG_DEP_REF: &str = "pnpm_lock_pkg_dep_ref";

/// The flat root-dependency sections a v5.4/v6.0 single-package lock keys
/// its direct deps under.
const ROOT_DEP_SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// Normalize a `std::fs::canonicalize`d project-root path for embedding in
/// the pnpm <= 8 absolute `file:` override specifier.
///
/// On Windows `canonicalize` returns a VERBATIM path — `\\?\C:\dir` (or
/// `\\?\UNC\server\share\dir` for network paths) with backslash separators
/// — a spelling pnpm itself never emits (its `path.join(rootDir, pkgPath)`
/// records `C:/dir`-shaped, forward-slashed specifiers). Embedding the
/// verbatim spelling makes the very next `pnpm install` re-serialize the
/// specifier line (lock churn) and `pnpm install --frozen-lockfile` fail
/// even in a checkout at the recorded path — contradicting the
/// `vendor_pnpm_legacy_absolute_specifier` warning. So: strip the verbatim
/// prefix (`\\?\` → drive path, `\\?\UNC\` → `\\`-rooted UNC path) and
/// forward-slash the separators of Windows-shaped inputs.
///
/// Unix paths pass through BYTE-UNCHANGED — including any literal `\` in a
/// unix file name, which is only a separator on Windows-shaped inputs.
/// Pure string-level so the transformation is unit-testable on any host;
/// a real Windows CI leg should confirm pnpm 7/8's own emission spelling.
///
/// `pub` because the e2e capstone's byte-exact lock oracle must build its
/// expected absolute specifier with THIS transformation — a hand-copied
/// oracle drifts on Windows wherever the real spelling differs.
pub fn normalize_canonical_root(path: &str) -> String {
    /// Drive-letter (`C:\...` / `C:/...`) or UNC (`\\server\...`) shape.
    fn is_windows_shaped(path: &str) -> bool {
        let b = path.as_bytes();
        let drive_letter = b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/');
        drive_letter || path.starts_with(r"\\")
    }

    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        // Verbatim UNC: `\\?\UNC\server\share\dir` → `//server/share/dir`.
        format!("//{}", rest.replace('\\', "/"))
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        // Verbatim drive: `\\?\C:\dir` → `C:/dir`.
        rest.replace('\\', "/")
    } else if is_windows_shaped(path) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

// ───────────────────────────── edit context ──────────────────────────────

struct Ctx<'a> {
    grammar: PnpmLockGrammar,
    name: &'a str,
    version: &'a str,
    /// `.socket/vendor/npm/<uuid>/<leaf>` (forward slashes, root-relative).
    rel_tgz: &'a str,
    /// `file:<rel_tgz>` — override values, root-dep values, packages key.
    spec: &'a str,
    /// `file:<abs-project-root>/<rel_tgz>` — the SPECIFIER spelling pnpm
    /// <= 8 itself emits (module doc §3).
    abs_spec: &'a str,
    /// `sha512-<base64>` of the packed tarball.
    integrity: &'a str,
    /// The override key both surfaces edit (canonical `name@version`, or a
    /// taken-over user key).
    override_key: &'a str,
}

impl Ctx<'_> {
    /// The registry packages key this grammar spells for `name@version`.
    fn reg_key(&self) -> String {
        match self.grammar {
            PnpmLockGrammar::V54 => format!("/{}/{}", self.name, self.version),
            _ => format!("/{}@{}", self.name, self.version),
        }
    }

    /// Our rekeyed packages key (`file:<rel-tgz>` — bare, no `name@`).
    fn new_key(&self) -> String {
        format!("file:{}", self.rel_tgz)
    }

    /// Does `value` point at OUR vendored tarball for THIS name@version
    /// (any uuid; root-relative, or the machine-absolute specifier spelling
    /// pnpm <= 8 records — never a relative `../` escape)?
    fn is_ours(&self, value: &str) -> bool {
        parse_vendor_path_or_machine_absolute(value).is_some_and(|p| {
            p.eco == "npm" && p.leaf == super::npm_common::tgz_rel_leaf(self.name, self.version)
        })
    }

    /// The peer-suffix marker this grammar appends to a version/key
    /// (`1.3.0_peer@1.0.0` in v5.4, `1.3.0(peer@1.0.0)` in v6.0).
    fn peer_sep(&self) -> char {
        match self.grammar {
            PnpmLockGrammar::V54 => '_',
            _ => '(',
        }
    }
}

// ─────────────────────────────── vendor ───────────────────────────────────

/// Vendor one installed npm package into a pnpm 7/8 project. Same contract
/// as [`super::pnpm_lock::vendor_pnpm`]: refuse-early / wire-last, `entry`
/// present iff success and not a dry run, in-sync re-runs synthesize
/// AlreadyPatched.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_pnpm_legacy<'a>(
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
    super::pnpm_lock::vendor_pnpm_dialect(
        purl,
        project_root,
        record,
        vendored_at,
        dry_run,
        service,
        PnpmDialect::Legacy,
    )
    .await
}

/// Legacy-only lock state: its captured grammar and the canonical root
/// that pnpm 7/8 embeds in direct dependency specifiers.
#[derive(Clone)]
pub(super) struct LegacyLock {
    pub(super) lines: Vec<String>,
    grammar: PnpmLockGrammar,
    abs_root: String,
}

pub(super) fn read_lock(
    lock_text: &str,
    project_root: &Path,
    grammar: PnpmLockGrammar,
) -> Result<LegacyLock, Box<VendorOutcome>> {
    let lines = split_lines(lock_text);

    // Legacy WORKSPACE locks nest everything under `importers:` — a shape
    // with no captured fixtures. Fail closed with the upgrade path.
    if section_bounds(&lines, "importers").is_some() {
        return Err(Box::new(refused(
            "vendor_lock_entry_unsupported",
            format!(
                "{PNPM_LOCK} is a {} WORKSPACE lock (importers: section); the legacy \
                 pair surgery only supports single-package locks — upgrade to pnpm >= 9 \
                 (its lockfileVersion 9.0 workspace grammar is supported) and re-lock",
                grammar.describe()
            ),
        )));
    }

    // pnpm <= 8 absolutizes file: override prefs against the project root
    // (module doc §3), so the specifier splice needs the canonical absolute
    // path — the same one pnpm's own process.cwd() yields. On Windows,
    // `canonicalize` returns a VERBATIM path (`\\?\C:\...`) that pnpm never
    // emits; `normalize_canonical_root` rewrites it to the pnpm spelling so
    // the embedded specifier doesn't churn the lock on the next install
    // (which would fail `--frozen-lockfile`, contradicting the
    // `vendor_pnpm_legacy_absolute_specifier` warning below).
    let abs_root = match std::fs::canonicalize(project_root) {
        Ok(p) => p,
        Err(e) => {
            return Err(Box::new(refused(
                "vendor_lock_entry_unsupported",
                format!(
                    "cannot canonicalize the project root ({e}) — the pnpm <= 8 lock \
                     records the override specifier as an absolute path"
                ),
            )));
        }
    };
    let abs_root = normalize_canonical_root(&abs_root.display().to_string());
    Ok(LegacyLock {
        lines,
        grammar,
        abs_root,
    })
}

/// Preserve the legacy refusal order: peer/alias references are diagnosed
/// before a missing plain package key.
pub(super) fn preflight_package(
    lock: &LegacyLock,
    coords: &super::npm_common::NpmCoords,
) -> Result<(), Box<VendorOutcome>> {
    let (name, version) = (coords.name.as_str(), coords.version.as_str());
    let ctx = Ctx {
        grammar: lock.grammar,
        name,
        version,
        rel_tgz: &coords.rel_tgz(),
        spec: "",
        abs_spec: "",
        integrity: "",
        override_key: "",
    };
    // Refs guard FIRST: a peer-suffixed packages key is also not the plain
    // registry key, and "entry not found" would misdiagnose that shape.
    if let Err(detail) = check_rewritable_refs(&lock.lines, &ctx) {
        return Err(Box::new(refused("vendor_lock_entry_unsupported", detail)));
    }
    if !lock_has_target_package(&lock.lines, name, version) {
        return Err(Box::new(refused(
            "vendor_lock_entry_not_found",
            format!(
                "{PNPM_LOCK} has no packages entry for {name}@{version} — make sure the \
                 package is installed and locked (`pnpm install`) before vendoring"
            ),
        )));
    }
    if let Err(detail) = check_overridable_specifier(&lock.lines, &ctx) {
        return Err(Box::new(refused("vendor_lock_entry_unsupported", detail)));
    }
    Ok(())
}

/// Fail-closed guard for a root dependency declared by a specifier pnpm
/// would not override (#2526): a dist-tag, a tarball URL or an `npm:`
/// alias is no semver range, so pnpm leaves the dependency alone, and the
/// lock rewritten to the `file:` specifier fails `pnpm install
/// --frozen-lockfile` at the project's own path too
/// (ERR_PNPM_OUTDATED_LOCKFILE; pnpm 7.33.7, 8.5.1 and 8.15.9). The
/// specifier is the lock's: the flat `specifiers:` map in v5.4, the nested
/// `specifier:` field in v6.0. See the v9 gate,
/// `pnpm_lock::check_overridable_specifiers`.
fn check_overridable_specifier(lines: &[String], ctx: &Ctx<'_>) -> Result<(), String> {
    let flat_specifier = || {
        let (start, end) = section_bounds(lines, "specifiers")?;
        lines[start + 1..end]
            .iter()
            .filter_map(|line| parse_key_line(line, 2))
            .find(|(dep, ..)| *dep == ctx.name)
            .map(|(_, _, spec)| spec)
    };
    for section in ROOT_DEP_SECTIONS {
        let Some((start, end)) = section_bounds(lines, section) else {
            continue;
        };
        // v5.4 keeps the version here and the specifier in its own map.
        let flat = lines[start + 1..end]
            .iter()
            .filter_map(|line| parse_key_line(line, 2))
            .filter(|(dep, _, value)| *dep == ctx.name && *value == ctx.version)
            .filter_map(|_| flat_specifier());
        let nested = dep_entries(lines, start + 1, end, 2)
            .filter(|entry| entry.dep == ctx.name)
            .filter(|entry| entry.ver.is_some_and(|(_, ver)| ver == ctx.version))
            .filter_map(|entry| Some(entry.spec?.1));
        for spec in flat.chain(nested) {
            let spec = unquote_value(spec);
            if override_applies(spec, ctx.version) == Some(false) {
                return Err(super::pnpm_lock::specifier_not_overridden(
                    ctx.name,
                    ctx.version,
                    "the project",
                    spec,
                ));
            }
        }
    }
    Ok(())
}

/// Which of `packages` [`vendor_pnpm_legacy`] would refuse before its
/// first service call, from one read of the project; see
/// [`super::npm_flavor::preflight_packages`].
pub(crate) async fn preflight_packages(
    project_root: &Path,
    packages: &[(&str, &PatchRecord)],
) -> Vec<Result<(), &'static str>> {
    super::pnpm_lock::preflight_packages_dialect(project_root, packages, PnpmDialect::Legacy).await
}

/// Is this legacy-vendored entry still consumed by the lock? `Some(true)`
/// when a `packages:` block is keyed by the entry's artifact path;
/// `Some(false)` when the lock parses as a legacy grammar and carries none
/// (the `overrides:` declaration alone never counts); `None` when
/// undeterminable — callers keep the entry, fail-safe.
pub async fn pnpm_legacy_entry_in_use(entry: &VendorEntry, project_root: &Path) -> Option<bool> {
    PnpmDialect::Legacy.entry_in_use(entry, project_root).await
}

impl LegacyLock {
    pub(super) fn edit(
        &mut self,
        edit: &EditCtx<'_>,
        wiring: &mut Vec<WiringRecord>,
    ) -> Result<(bool, Option<VendorWarning>), String> {
        let abs_spec = format!("file:{}/{}", self.abs_root, edit.rel_tgz);
        let ctx = Ctx {
            grammar: self.grammar,
            name: edit.name,
            version: edit.version,
            rel_tgz: edit.rel_tgz,
            spec: edit.spec,
            abs_spec: &abs_spec,
            integrity: edit.integrity,
            override_key: edit.override_key,
        };
        let lines = &mut self.lines;
        let mut changed = edit_overrides(lines, &ctx, wiring)?;
        let (root_changed, root_dep_hit) = match self.grammar {
            PnpmLockGrammar::V54 => edit_root_deps_v54(lines, &ctx, wiring)?,
            _ => edit_root_deps_v60(lines, &ctx, wiring)?,
        };
        changed |= root_changed;
        if self.grammar == PnpmLockGrammar::V54 && root_dep_hit {
            changed |= edit_specifier_v54(lines, &ctx, wiring)?;
        }
        changed |= edit_packages(lines, &ctx, wiring)?;
        changed |= edit_pkg_dep_refs(lines, &ctx, wiring)?;
        let warning = root_dep_hit.then(|| {
            VendorWarning::new(
                "vendor_pnpm_legacy_absolute_specifier",
                format!(
                    "{} records the override specifier as an absolute path \
                 (pnpm <= 8 absolutizes file: overrides itself), so `pnpm install \
                 --frozen-lockfile` only passes in a checkout at exactly \
                 {} — checkouts at other paths must run `pnpm install --offline \
                 --no-frozen-lockfile` once (the flag matters on CI, where pnpm \
                 defaults --frozen-lockfile on), which installs the vendored \
                 tarball and re-resolves only that specifier line",
                    self.grammar.describe(),
                    self.abs_root
                ),
            )
        });
        Ok((changed, warning))
    }
}

// ─────────────────────────── pre-flight checks ───────────────────────────

/// A blank line can end a legacy package or split a multiline field.
/// Moving just the first paragraph could discard a dependency or attach
/// it to a different package. Only separators are safe outside a block.
fn check_gap(gap: &[String]) -> Result<(), String> {
    if gap.iter().any(|line| {
        !line.trim().is_empty() && (line.starts_with("    ") || !line.trim_start().starts_with('#'))
    }) {
        return Err(format!(
            "{PNPM_LOCK} contains unexpected content between package entries. \
             Check for a multiline field or an indented comment after a blank line before rewriting the lock"
        ));
    }
    Ok(())
}

/// Inspect each live package before editing, including on a dry run.
/// Only enforce separator checks if a block will actually move. This
/// keeps an already-converged revert and an in-sync vendor idempotent.
fn check_rekey(
    lines: &[String],
    restoring: bool,
    mut inspect: impl FnMut(crate::formats::pnpm::lines::YamlBlock<&str>) -> Result<bool, String>,
) -> Result<(), String> {
    let Some(bounds) = section_bounds(lines, "packages") else {
        return Ok(());
    };
    let mut last = bounds.0 + 1;
    let mut moves = false;
    let mut safe = Ok(());
    for block in block_headers(lines, bounds) {
        if lines[block.header].starts_with("  #") {
            continue;
        }
        // Nothing is moved out of the prefix before the first package.
        if last != bounds.0 + 1 {
            safe = safe.and_then(|_| check_gap(&lines[last..block.header]));
        }
        last = block.end;
        moves |= inspect(block)?;
    }
    if moves {
        safe?;
        // An older ledger can end before a continuation at the very
        // end of the section. Restore it with the trailer in place.
        if !restoring {
            check_gap(&lines[last..bounds.1])?;
        }
    }
    Ok(())
}

pub(super) fn check_revert_gaps(
    lines: &[String],
    moving: &std::collections::HashSet<String>,
) -> Result<(), String> {
    if moving.is_empty() {
        return Ok(());
    }
    check_rekey(lines, true, |block| Ok(moving.contains(block.key)))
}

/// Fail-closed guard against legacy reference forms the surgery does not
/// rewrite: PEER-SUFFIXED dep paths (`/name/version_peer…` in v5.4,
/// `/name@version(peer…)` in v6.0) and ALIASED references (a dep whose
/// recorded value IS the registry dep path). Both would survive the rekey
/// verbatim and dangle — pnpm then hard-rejects the lock — and neither has
/// a pnpm-blessed fixture. Scans the root dep maps and every packages
/// block's dep maps.
fn check_rewritable_refs(lines: &[String], ctx: &Ctx<'_>) -> Result<(), String> {
    let reg_key = ctx.reg_key();
    let key_peer_prefix = format!("{reg_key}{}", ctx.peer_sep());
    let val_peer_prefix = format!("{}{}", ctx.version, ctx.peer_sep());
    let refuse = |what: &str, spelling: &str| {
        format!(
            "{PNPM_LOCK} references {}@{} through {what} (`{spelling}`) that the \
             pair surgery cannot rewrite — vendoring would leave a dangling reference \
             pnpm rejects; this lock shape is not supported yet",
            ctx.name, ctx.version
        )
    };
    // Root dep maps: v5.4 bare values, v6.0 nested `version:` fields.
    for section in ROOT_DEP_SECTIONS {
        let Some((start, end)) = section_bounds(lines, section) else {
            continue;
        };
        let bare = lines[start + 1..end]
            .iter()
            .filter_map(|line| parse_key_line(line, 2))
            .filter(|(_, _, value)| !value.is_empty())
            .map(|(dep, _, value)| (dep, value));
        let nested = dep_entries(lines, start + 1, end, 2)
            .filter_map(|entry| Some((entry.dep, entry.ver?.1)));
        for (dep, value) in bare.chain(nested) {
            if value == reg_key || value.starts_with(&key_peer_prefix) {
                return Err(refuse("an aliased root dependency", value));
            }
            if dep == ctx.name && value.starts_with(&val_peer_prefix) {
                return Err(refuse("a peer-suffixed root dependency", value));
            }
        }
    }
    // packages blocks: peer-suffixed keys + aliased/peer-suffixed dep refs.
    check_rekey(lines, false, |block| {
        let target = super::pnpm_lock::target_key(block.key, ctx.name, ctx.version);
        if target == Some(false)
            && super::pnpm_lock::registry_revision_pinned(
                block.key,
                &lines[block.header + 1..block.end],
            )
        {
            let reason = crate::formats::pnpm::grammar::REVISION_PIN;
            return Err(format!("The entry for {reg_key} in {PNPM_LOCK} {reason}"));
        }
        if block.key.starts_with(&key_peer_prefix) {
            return Err(refuse("a peer-suffixed packages key", block.key));
        }
        for line in &lines[block.header + 1..block.end] {
            let Some((dep, _repr, rest)) = parse_key_line(line, 6) else {
                continue;
            };
            if rest == reg_key || rest.starts_with(&key_peer_prefix) {
                return Err(refuse("an aliased dependency reference", rest));
            }
            if dep == ctx.name && rest.starts_with(&val_peer_prefix) {
                return Err(refuse("a peer-suffixed dependency reference", rest));
            }
        }
        // Updating a previously vendored patch to a different UUID
        // also moves its block. Refuse before a dry run or batch can
        // promise that the edit is possible.
        Ok(target.is_some() && block.key != ctx.new_key())
    })
}

// ───────────────────────────── lock edits ─────────────────────────────────

/// Edit 1: the `overrides:` section — splice our entry into an existing one,
/// or insert the section at pnpm's ROOT_KEYS_ORDER slot (after
/// `lockfileVersion:`/`settings:`, before everything else — byte-identical
/// to the pnpm 7/8 captures).
fn edit_overrides(
    lines: &mut Vec<String>,
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    super::pnpm_lock::edit_legacy_overrides(lines, ctx.override_key, ctx.spec, wiring)
}

/// Edit 2a (v5.4): the flat root dep maps — `name: <version>` moves to
/// `name: file:<rel-tgz>`. Returns `(changed, root_dep_hit)`; `root_dep_hit`
/// is true when the root depends on the package directly (in-sync re-runs
/// included), which is what gates the specifier edit.
fn edit_root_deps_v54(
    lines: &mut [String],
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<(bool, bool), String> {
    let mut changed = false;
    let mut hit = false;
    for section in ROOT_DEP_SECTIONS {
        let Some((start, end)) = section_bounds(lines, section) else {
            continue;
        };
        for line in lines.iter_mut().take(end).skip(start + 1) {
            let Some((dep, repr, rest)) = parse_key_line(line, 2) else {
                continue;
            };
            if dep != ctx.name {
                continue;
            }
            if rest == ctx.spec {
                hit = true; // in sync
                continue;
            }
            let target = rest == ctx.version || ctx.is_ours(rest);
            if !target {
                continue;
            }
            hit = true;
            let was_ours = ctx.is_ours(rest);
            let original = (!was_ours).then(|| Value::String(rest.to_string()));
            // Built before the splice below: `dep`/`repr` borrow `*line`.
            let record = WiringRecord {
                file: PNPM_LOCK.to_string(),
                kind: KIND_LOCK_ROOT_DEP.to_string(),
                action: WiringAction::Rewritten,
                key: Some(format!("{section}|{dep}")),
                original,
                new: Some(Value::String(ctx.spec.to_string())),
            };
            let rewritten = format!("  {}: {}", yaml_key_like(dep, repr), ctx.spec);
            *line = rewritten;
            wiring.push(record);
            changed = true;
        }
    }
    Ok((changed, hit))
}

/// Edit 2b (v5.4): the `specifiers:` entry — whatever range the user wrote
/// moves to the machine-absolute `file:` spelling pnpm itself records
/// (module doc §3). Only runs when the root depends on the package.
fn edit_specifier_v54(
    lines: &mut [String],
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let Some((start, end)) = section_bounds(lines, "specifiers") else {
        return Ok(false);
    };
    for line in lines.iter_mut().take(end).skip(start + 1) {
        let Some((key, repr, rest)) = parse_key_line(line, 2) else {
            continue;
        };
        if key != ctx.name {
            continue;
        }
        // The absolute root can hold YAML indicators (` #`, `: `); spell it
        // the way pnpm does, or YAML truncates or rejects the line (#754).
        let abs_yaml = yaml_value(ctx.abs_spec);
        if rest == abs_yaml {
            return Ok(false); // in sync
        }
        // Ours at a stale root/uuid (a moved checkout being re-vendored, or
        // an unquoted spelling an older release wrote) has no original;
        // anything else is the user's range, recorded.
        let original = (!ctx.is_ours(unquote_value(rest))).then(|| Value::String(rest.to_string()));
        // Built before the splice below: `key`/`repr` borrow `*line`.
        let record = WiringRecord {
            file: PNPM_LOCK.to_string(),
            kind: KIND_LOCK_SPECIFIER.to_string(),
            action: WiringAction::Rewritten,
            key: Some(key.to_string()),
            original,
            new: Some(Value::String(ctx.abs_spec.to_string())),
        };
        let rewritten = format!("  {}: {abs_yaml}", yaml_key_like(key, repr));
        *line = rewritten;
        wiring.push(record);
        return Ok(true);
    }
    Ok(false)
}

/// Edit 2 (v6.0): the nested root dep entries — `specifier:` moves to the
/// machine-absolute spelling, `version:` to the relative `file:` spec (both
/// captured verbatim from pnpm 8.15.9). Returns `(changed, root_dep_hit)`.
fn edit_root_deps_v60(
    lines: &mut [String],
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<(bool, bool), String> {
    let mut changed = false;
    let mut hit = false;
    // Quoted the way pnpm writes it when the root holds YAML indicators.
    let abs_yaml = yaml_value(ctx.abs_spec);
    for section in ROOT_DEP_SECTIONS {
        let Some((start, end)) = section_bounds(lines, section) else {
            continue;
        };
        let pairs: Vec<_> = dep_entries(lines, start + 1, end, 2)
            .filter(|entry| entry.dep == ctx.name)
            .filter_map(|entry| entry.pair())
            .collect();
        for (si, old_spec, vi, old_ver) in pairs {
            if !(old_ver == ctx.version || ctx.is_ours(&old_ver)) {
                continue;
            }
            hit = true;
            if old_ver == ctx.spec && old_spec == abs_yaml {
                continue; // in sync
            }
            wiring.push(WiringRecord {
                file: PNPM_LOCK.to_string(),
                kind: KIND_LOCK_ROOT_DEP_PAIR.to_string(),
                action: WiringAction::Rewritten,
                key: Some(format!("{section}|{}", ctx.name)),
                original: (!ctx.is_ours(&old_ver))
                    .then(|| serde_json::json!({ "specifier": old_spec, "version": old_ver })),
                new: Some(serde_json::json!({
                    "specifier": ctx.abs_spec,
                    "version": ctx.spec,
                })),
            });
            lines[si] = format!("    specifier: {abs_yaml}");
            lines[vi] = format!("    version: {}", ctx.spec);
            changed = true;
        }
    }
    Ok((changed, hit))
}

/// Edit 3: rekey the `packages:` entry to the bare `file:<rel-tgz>` key at
/// its byte-sorted position — resolution replaced with our integrity +
/// tarball, `name:`/`version:` inserted after it, `deprecated:` dropped,
/// everything else verbatim (module doc §4).
fn edit_packages(
    lines: &mut Vec<String>,
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let bounds = section_bounds(lines, "packages").ok_or("no packages: section")?;
    let reg_key = ctx.reg_key();
    let new_key = ctx.new_key();
    // The first registry-or-ours block is the one rewritten (every path
    // below returns).
    if let Some((block, is_ours_key)) =
        target_block(&*lines, "packages", bounds, ctx.name, ctx.version)?
    {
        let original_lines: Vec<String> = lines[block.header..block.end].to_vec();
        let expected_resolution = format!(
            "    resolution: {{integrity: {}, tarball: {}}}",
            ctx.integrity, ctx.spec
        );
        // pnpm quotes a scoped `@scope/pkg` name: a bare `@` can't start a
        // plain YAML scalar (#956). An older release wrote it unquoted, so a
        // lock carrying that spelling is stale, not in sync.
        let expected_name = format!("    name: {}", yaml_value(ctx.name));
        if block.key == new_key
            && original_lines.iter().any(|l| l == &expected_resolution)
            && original_lines.iter().any(|l| l == &expected_name)
        {
            return Ok(false); // in sync
        }
        let moves = block.key != new_key;
        if is_ours_key && moves {
            // A stale rekey still needs a complete final block. The
            // sorted splice checks every gap between blocks itself.
            let last = block_headers(lines, bounds)
                .filter(|b| !lines[b.header].starts_with("  #"))
                .last()
                .map_or(bounds.0 + 1, |b| b.end);
            check_gap(&lines[last..bounds.1])?;
        }
        let mut new_lines = Vec::with_capacity(original_lines.len() + 2);
        // file: keys are emitted bare by pnpm (never quoted) — captured.
        new_lines.push(format!("  {new_key}:"));
        let mut replaced_resolution = false;
        // Field by field ([`entry_fields`]), so a dropped field goes with
        // the lines under it (a `deprecated:` block scalar).
        for (field, lines) in entry_fields(&original_lines[1..]) {
            match field {
                Some("resolution") => {
                    new_lines.push(expected_resolution.clone());
                    new_lines.push(expected_name.clone());
                    new_lines.push(format!("    version: {}", ctx.version));
                    new_lines.extend(field_comments(lines));
                    replaced_resolution = true;
                }
                // Re-emitted canonically after resolution / dropped
                // (pnpm drops `deprecated:` for file: entries — captured).
                // An older writer may have left this field outside
                // its recorded fragment. Preserve it on a refresh.
                Some("deprecated") if is_ours_key => new_lines.extend(lines.iter().cloned()),
                Some("name" | "version" | "deprecated") => new_lines.extend(field_comments(lines)),
                _ => new_lines.extend(lines.iter().cloned()),
            }
        }
        if !replaced_resolution {
            return Err(format!(
                "packages entry `{}` has no resolution line",
                block.key
            ));
        }
        super::pnpm_lock::keep_comments_in_entry(&mut new_lines);
        check_rebuilt_entry(
            &original_lines,
            &new_lines,
            &["resolution", "name", "version", "deprecated"],
            (ctx.integrity, ctx.spec),
            &[("name", ctx.name), ("version", ctx.version)],
        )
        .map_err(|why| format!("{why} (`{}`)", block.key))?;
        if moves {
            swap_block_sorted(lines, "packages", &block.key, &new_key, &new_lines)?;
        } else {
            // Healing the same key does not reorder any entries. In
            // particular, leave other packages' multiline fields intact.
            lines.splice(block.header..block.end, new_lines.iter().cloned());
        }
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
    Err(format!("packages entry for {reg_key} vanished mid-rewrite"))
}

/// Edit 4: every OTHER packages block's `dependencies:` /
/// `optionalDependencies:` reference to the exact version — `name:
/// <version>` → `name: file:<rel-tgz>` (captured: the `file:consumer`
/// directory dep's map). `peerDependencies` values are RANGES, never
/// resolutions, so only the two resolution maps are touched.
// &mut Vec keeps both edit functions' signatures unifiable into the one fn
// array `vendor_pnpm_legacy` iterates (edit_packages needs the Vec).
#[allow(clippy::ptr_arg)]
fn edit_pkg_dep_refs(
    lines: &mut Vec<String>,
    ctx: &Ctx<'_>,
    wiring: &mut Vec<WiringRecord>,
) -> Result<bool, String> {
    let Some((start, end)) = section_bounds(lines, "packages") else {
        return Ok(false);
    };
    let mut changed = false;
    let mut i = start + 1;
    while let Some(block) = next_block(lines, i, end) {
        let mut in_dep_map = false;
        let mut comment = None;
        for line in lines[block.header + 1..block.end].iter_mut() {
            if line.trim_start().starts_with('#') {
                if let Some((key, _, _)) = parse_key_line(line, 2) {
                    comment = Some(key.to_string());
                }
                continue;
            }
            if let Some((field, _repr, rest)) = parse_key_line(line, 4) {
                in_dep_map =
                    rest.is_empty() && matches!(field, "dependencies" | "optionalDependencies");
                continue;
            }
            if !in_dep_map {
                continue;
            }
            let Some((dep, _repr, rest)) = parse_key_line(line, 6) else {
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
            // Built before the splice below: `dep`/`rest` borrow `*line`.
            let record = WiringRecord {
                file: PNPM_LOCK.to_string(),
                kind: KIND_LOCK_PKG_DEP_REF.to_string(),
                action: WiringAction::Rewritten,
                key: Some(format!("{}|{dep}", block.key)),
                original: if was_ours {
                    None
                } else {
                    Some(Value::String(rest.to_string()))
                },
                new: Some(super::pnpm_lock::dep_update(
                    ctx.spec,
                    if was_ours { comment.as_deref() } else { None },
                )),
            };
            let rewritten = format!("      {}: {}", yaml_key(dep), ctx.spec);
            *line = rewritten;
            wiring.push(record);
            changed = true;
        }
        i = block.end;
    }
    Ok(changed)
}

/// Replace `old_key`'s block with `new_block` at `new_block`'s byte-sorted
/// position inside a top-level section, preserving the blank-line-separated
/// shape pnpm emits (a rekey can MOVE across the sort boundary — `/`-keys
/// sort before `file:`-keys). pnpm sorts package keys with the `sort-keys`
/// default compare (JS code-unit order), which plain Rust `str` ordering
/// matches for these ASCII keys.
pub(super) fn swap_block_sorted(
    lines: &mut Vec<String>,
    section: &str,
    old_key: &str,
    new_key: &str,
    new_block: &[String],
) -> Result<(), String> {
    let (start, end) = section_bounds(lines, section).ok_or("section vanished mid-rewrite")?;
    // Plan the whole edit before moving any lines. Remove only the first
    // old key and insert before the first remaining key greater than new_key.
    let mut blocks = Vec::new();
    let mut removed = false;
    let mut insert_at = None;
    let mut first = start + 1;
    let mut last = first;
    // Only hand-edited locks need extra ranges. Keep comments in their
    // separator slots so moving a package back also restores the comments.
    let mut separators = Vec::new();
    let headers =
        block_headers(lines, (start, end)).filter(|block| !lines[block.header].starts_with("  #"));
    for (slot, block) in headers.enumerate() {
        if slot == 0 {
            // The separator before the first package is a prefix of the
            // section. Leave it in place even if it is empty or a comment.
            first = block.header;
        } else {
            let gap = &lines[last..block.header];
            if gap.len() != 1 || !gap[0].is_empty() {
                check_gap(gap)?;
                separators.push((slot, last..block.header));
            }
        }
        last = block.end;
        if !removed && block.key == old_key {
            removed = true;
            continue;
        }
        if block.key > new_key {
            insert_at.get_or_insert(blocks.len());
        }
        blocks.push(Some(block.header..last));
    }
    if !removed {
        return Err(format!("{section} entry `{old_key}` vanished mid-rewrite"));
    }
    blocks.insert(insert_at.unwrap_or(blocks.len()), None);

    // Only the replacement needs copies. Leave the section trailer in place.
    let mut rebuilt = Vec::with_capacity(last - start);
    let mut separators = separators.into_iter().peekable();
    for (slot, block) in blocks.into_iter().enumerate() {
        if let Some((_, gap)) = separators.next_if(|(at, _)| *at == slot) {
            rebuilt.extend(lines[gap].iter_mut().map(std::mem::take));
        } else if slot != 0 {
            rebuilt.push(String::new());
        }
        match block {
            Some(range) => rebuilt.extend(lines[range].iter_mut().map(std::mem::take)),
            None => rebuilt.extend_from_slice(new_block),
        }
    }
    lines.splice(first..last, rebuilt);
    Ok(())
}

// ─────────────────────────────── revert ───────────────────────────────────

/// Undo one legacy-vendored package: restore the recorded pair fragments
/// and remove the artifact dir. Reverse application order; per-record
/// ownership re-checked against the live fragment (drift ⇒ warning, left
/// alone) — same discipline as [`super::pnpm_lock::revert_pnpm`].
pub async fn revert_pnpm_legacy(
    entry: &VendorEntry,
    project_root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    revert_pnpm_legacy_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_pnpm_legacy`] with full [`RevertOpts`]: `keep_artifact` skips
/// the artifact deletion — and the refusals that exist only to protect it —
/// while the wiring restore runs unchanged.
pub async fn revert_pnpm_legacy_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    super::pnpm_lock::revert_pnpm_dialect(entry, project_root, opts, PnpmDialect::Legacy).await
}

pub(super) fn revert_lock_record(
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
        KIND_LOCK_SPECIFIER => {
            revert_value_line(lines, rec, "specifiers", key, entry_uuid, dirty, warnings)
        }
        KIND_LOCK_ROOT_DEP => match key.rsplit_once('|') {
            Some((section, dep)) => {
                revert_value_line(lines, rec, section, dep, entry_uuid, dirty, warnings)
            }
            None => warnings.push(drifted(format!(
                "malformed root-dep key `{key}`; left alone"
            ))),
        },
        KIND_LOCK_ROOT_DEP_PAIR => {
            revert_root_dep_pair(lines, rec, key, entry_uuid, dirty, warnings)
        }
        KIND_LOCK_PACKAGE => revert_block(
            lines,
            rec,
            key,
            "packages",
            entry_uuid,
            parse_vendor_path_or_machine_absolute,
            dirty,
            warnings,
        ),
        other => warnings.push(drifted(format!(
            "unknown wiring kind `{other}` for `{key}`; left alone"
        ))),
    }
}

/// Restore one flat `key: value` line (v5.4 specifiers / root dep maps) to
/// its recorded original. Fail-closed on drift.
fn revert_value_line(
    lines: &mut [String],
    rec: &WiringRecord,
    section: &str,
    dep: &str,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some((start, end)) = section_bounds(lines, section) else {
        warnings.push(drifted(format!(
            "{section} section is gone; `{dep}` not restored"
        )));
        return;
    };
    for line in lines.iter_mut().take(end).skip(start + 1) {
        let Some((k, repr, rest)) = parse_key_line(line, 2) else {
            continue;
        };
        if k != dep {
            continue;
        }
        // ALREADY CONVERGED: the live value already equals the recorded
        // pre-vendor original — an earlier partial revert (or the user, by
        // hand) already restored it. Not drift: stay silent so the
        // drift-skip keep gate can converge.
        if rec.original.as_ref().and_then(Value::as_str) == Some(rest) {
            return;
        }
        // `new` holds the value; the line may spell it YAML-quoted.
        let ours = rec
            .new
            .as_ref()
            .and_then(Value::as_str)
            .is_some_and(|new| rest == new || rest == yaml_value(new))
            || parse_vendor_path_or_machine_absolute(unquote_value(rest))
                .is_some_and(|p| p.eco == "npm" && p.uuid == entry_uuid);
        if !ours {
            // Built before the push: `dep`/`rest` borrow `*line`.
            let warning =
                super::revert::re_resolved(format_args!("{section} entry `{dep}`"), Some(rest));
            warnings.push(warning);
            return;
        }
        let Some(orig) = rec.original.as_ref().and_then(Value::as_str) else {
            warnings.push(drifted(format!(
                "{section} entry `{dep}` has no recorded pre-vendor original; left as-is \
                 (re-run `pnpm install` to re-resolve it)"
            )));
            return;
        };
        *line = format!("  {}: {orig}", yaml_key_like(dep, repr));
        *dirty = true;
        return;
    }
    warnings.push(removed(format!(
        "{section} entry `{dep}` no longer exists; nothing to restore"
    )));
}

/// The ledger's record of the root's `dep` under `section` as wired by
/// `entry` (a v6.0 root dep pair, or the v5.4 `specifiers:` line): `None`
/// when it holds none, else the specifier the lock held before vendoring,
/// if the record kept one.
pub(super) fn recorded_root_specifier(
    entry: &VendorEntry,
    section: &str,
    dep: &str,
) -> Option<Option<String>> {
    let pair_key = format!("{section}|{dep}");
    entry
        .wiring
        .iter()
        .filter(|rec| rec.file == PNPM_LOCK)
        .find_map(|rec| {
            let key = rec.key.as_deref()?;
            let original = rec.original.as_ref();
            match rec.kind.as_str() {
                KIND_LOCK_ROOT_DEP_PAIR if key == pair_key => {
                    Some(original.and_then(|o| o.get("specifier")?.as_str()))
                }
                KIND_LOCK_SPECIFIER if key == dep => Some(original.and_then(Value::as_str)),
                _ => None,
            }
            .map(|specifier| specifier.map(str::to_string))
        })
}

/// Restore a v6.0 root dep's `specifier:`/`version:` pair.
fn revert_root_dep_pair(
    lines: &mut [String],
    rec: &WiringRecord,
    key: &str,
    entry_uuid: &str,
    dirty: &mut bool,
    warnings: &mut Vec<VendorWarning>,
) {
    let Some((section, dep)) = key.rsplit_once('|') else {
        warnings.push(drifted(format!(
            "malformed root-dep key `{key}`; left alone"
        )));
        return;
    };
    let Some((start, end)) = section_bounds(lines, section) else {
        warnings.push(drifted(format!(
            "{section} section is gone; `{dep}` not restored"
        )));
        return;
    };
    let pair = DepPair {
        rec,
        key,
        dep,
        entry_uuid,
        registry: None,
        label: "root dep",
        parse: parse_vendor_path_or_machine_absolute,
    };
    pair.restore(lines, start + 1, end, 2, dirty, warnings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::{ApplyResult, VerifyStatus};
    use crate::vendor::state::PnpmMeta;
    use base64::Engine as _;
    use sha2::{Digest, Sha512};
    use std::collections::HashMap;
    use std::path::PathBuf;

    const PACKAGE_JSON: &str = "package.json";

    #[test]
    fn sorted_rekey_keeps_nonstandard_package_separators() {
        for gap in ["", "\n\n", "\n# retained\n\n", "\n  # retained\n\n"] {
            let mut lines = split_lines(&format!(
                "packages:\n  /a/1: {{}}\n{gap}  /b/1: {{}}\n\n  /c/1: {{}}\n"
            ));
            let original = lines.clone();
            swap_block_sorted(
                &mut lines,
                "packages",
                "/a/1",
                "file:a",
                &["  file:a: {}".into()],
            )
            .unwrap();
            assert_eq!(
                lines,
                split_lines(&format!(
                    "packages:\n  /b/1: {{}}\n{gap}  /c/1: {{}}\n\n  file:a: {{}}\n"
                ))
            );
            swap_block_sorted(
                &mut lines,
                "packages",
                "file:a",
                "/a/1",
                &["  /a/1: {}".into()],
            )
            .unwrap();
            assert_eq!(lines, original);
        }
    }

    #[tokio::test]
    async fn legacy_converged_revert_does_not_require_a_block_move() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let (fx, entry) = vendored(before).await;
            let lock = before.replacen(
                "    dev: false",
                "    note: |-\n      first\n\n      last\n    dev: false",
                1,
            );
            assert_ne!(lock, before);
            rewire(&fx, T_BEFORE_PKG, &lock).await;
            for dry in [true, false] {
                let outcome = revert_pnpm_legacy(&entry, fx.root(), dry).await;
                assert!(outcome.success, "{:?}", outcome.error);
                assert_eq!(fx.read(PNPM_LOCK).await, lock);
            }
        }
    }

    #[tokio::test]
    async fn a_same_key_heal_leaves_another_packages_paragraphs_in_place() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let (fx, _) = vendored(before).await;
            let lock = fx.read(PNPM_LOCK).await.replacen(
                "    dev: false",
                "    note: |-\n      first\n\n      last\n    dev: false",
                1,
            );
            let stale = lock.replace("    name: left-pad", "    name: 'left-pad'");
            assert_ne!(stale, lock);
            tokio::fs::write(fx.root().join(PNPM_LOCK), &stale)
                .await
                .unwrap();
            let (plan, actual) = preflight_then_vendor(&fx).await;
            assert_eq!(plan, Ok(()));
            assert_eq!(actual, Ok(()));
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
        }
    }

    #[tokio::test]
    async fn a_settings_comment_is_not_an_overrides_anchor() {
        let before = T8_BEFORE_LOCK.replace("  excludeLinks", "# settings note\n  excludeLinks");
        let (fx, entry) = vendored(&before).await;
        let current = fx.read(PNPM_LOCK).await;
        assert!(current.find("  excludeLinks").unwrap() < current.find("overrides:").unwrap());
        let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(result.success, "{result:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn legacy_override_before_a_settings_comment_reverts() {
        let (fx, entry) = vendored(T8_BEFORE_LOCK).await;
        let lock = fx.read(PNPM_LOCK).await;
        let start = lock.find("overrides:\n").unwrap();
        let end = lock.find("dependencies:\n").unwrap();
        let before = T8_BEFORE_LOCK.replace("  excludeLinks", "# settings note\n  excludeLinks");
        let older = format!("{}{}", &lock[..start], &lock[end..]).replace(
            "  excludeLinks",
            &format!("{}# settings note\n  excludeLinks", &lock[start..end]),
        );
        std::fs::write(fx.root().join(PNPM_LOCK), older).unwrap();
        let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(result.success && result.warnings.is_empty(), "{result:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[test]
    fn later_overrides_do_not_swallow_a_settings_continuation() {
        for setting in [
            "excludeLinksFromLockfile: false",
            "excludeLinksFromLockfile: false # keep",
            "injectWorkspacePackages: 'true' # keep",
            "peersSuffixMaxLength: \"12\"   # keep",
            "integrityTarget: 'tar' # keep",
        ] {
            let before = T8_BEFORE_LOCK.replace(
                "  excludeLinksFromLockfile: false",
                &format!("# settings note\n  {setting}"),
            );
            check_later_overrides(&before);
        }
    }

    fn check_later_overrides(before: &str) {
        use super::super::pnpm_lock::edit_legacy_overrides;
        let old = before.replace(
            "# settings note",
            "overrides:\n  a@1: file:a.tgz\n\n# settings note",
        );
        let mut lines = split_lines(&old);
        let mut records = vec![super::super::pnpm_lock::overrides_record(
            "a@1",
            "file:a.tgz",
            WiringAction::Added,
            None,
        )];
        for (key, spec) in [("b@1", "file:b.tgz"), ("c@1", "file:c.tgz")] {
            assert!(edit_legacy_overrides(&mut lines, key, spec, &mut records).unwrap());
        }
        for order in [[0, 1, 2], [2, 1, 0]] {
            let mut live = lines.clone();
            let mut warnings = Vec::new();
            for i in order {
                let rec = &records[i];
                let mut dirty = false;
                revert_overrides_line(
                    &mut live,
                    rec,
                    rec.key.as_deref().unwrap(),
                    "unused",
                    &mut dirty,
                    &mut warnings,
                );
                assert!(dirty && warnings.is_empty(), "{warnings:?}");
            }
            assert_eq!(live.join("\n"), before);
        }
    }

    #[tokio::test]
    async fn legacy_override_keeps_genuine_user_entries_below_a_comment() {
        let (fx, entry) = vendored(T8_BEFORE_LOCK).await;
        let tail = "# other packages\n  autoInstallPeers: 1.2.3\n\ndependencies:\n";
        let live = fx
            .read(PNPM_LOCK)
            .await
            .replace("\ndependencies:\n", &format!("\n{tail}"));
        std::fs::write(fx.root().join(PNPM_LOCK), live).unwrap();
        let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(result.success && result.warnings.is_empty(), "{result:?}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T8_BEFORE_LOCK.replace("\ndependencies:\n", &format!("\noverrides:\n\n{tail}"))
        );
    }

    #[tokio::test]
    async fn legacy_overrides_go_before_the_heading_comment() {
        let before = T8_BEFORE_LOCK.replace("\ndependencies:\n", "\n# direct\ndependencies:\n");
        let (fx, entry) = vendored(&before).await;
        assert!(fx
            .read(PNPM_LOCK)
            .await
            .contains("# direct\ndependencies:\n"));
        let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(result.success, "{result:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn legacy_old_fragment_survives_a_second_patch() {
        for (before, sibling) in [(T7_BEFORE_LOCK, "/z/2.0.0"), (T8_BEFORE_LOCK, "/z@2.0.0")] {
            let before = before.replace("  file:consumer:\n", &format!("  {sibling}:\n"));
            // A field name can already occur in the recorded package.
            for tail in [
                "  # end note: keep\n    extra: true\n",
                "  # end note\n    dev: false\n",
            ] {
                let (mut fx, prev) = vendored(&before).await;
                std::fs::write(
                    fx.root().join(PNPM_LOCK),
                    format!("{}{tail}", fx.read(PNPM_LOCK).await),
                )
                .unwrap();
                fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
                let (_, entry, _) = expect_done(fx.vendor(false).await);
                let mut merged = entry.unwrap();
                super::super::state::carry_forward_wiring(&prev, &mut merged);
                let result = revert_pnpm_legacy(&merged, fx.root(), false).await;
                assert!(result.success && result.warnings.is_empty(), "{result:?}");
                assert_eq!(fx.read(PNPM_LOCK).await, format!("{before}{tail}"));
            }
        }
    }

    #[tokio::test]
    async fn a_keyed_comment_in_a_dependency_map_does_not_hide_the_reference() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let marker = "    dependencies:\n      left-pad: 1.3.0";
            let before = before.replace(
                marker,
                "    dependencies:\n    # pinned: see notes\n      left-pad: 1.3.0",
            );
            assert!(before.contains("# pinned"));
            let (fx, entry) = vendored(&before).await;
            assert!(fx
                .read(PNPM_LOCK)
                .await
                .contains("# pinned: see notes\n      left-pad: file:"));
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(
                outcome.success && outcome.warnings.is_empty(),
                "{outcome:?}"
            );
            assert_eq!(fx.read(PNPM_LOCK).await, before);
        }
    }

    #[tokio::test]
    async fn a_legacy_replacement_keeps_dependencies_under_distinct_comments() {
        let before = T7_BEFORE_LOCK.replace("      left-pad: 1.3.0\n", "  # a-note: keep\n      left-pad: 1.3.0\n\n  /other/1.0.0:\n    dependencies:\n  # b-note: keep\n      left-pad: 1.3.0\n");
        let (mut fx, mut previous) = vendored(&before).await;
        let mut old = previous
            .wiring
            .iter_mut()
            .filter(|r| r.kind == KIND_LOCK_PKG_DEP_REF);
        old.next().unwrap().key = Some("# a-note|left-pad".into());
        old.next().unwrap().key = Some("# b-note|left-pad".into());
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, next, _) = expect_done(fx.vendor(false).await);
        let mut merged = next.unwrap();
        super::super::state::carry_forward_wiring(&previous, &mut merged);
        let result = revert_pnpm_legacy(&merged, fx.root(), false).await;
        assert!(result.success && result.warnings.is_empty(), "{result:?}");
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[tokio::test]
    async fn legacy_commented_fields_survive_replacement() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let note = "  # keep this note\n    dev: false";
            let lock = before.replace("    dev: false", note);
            let (fx, entry) = vendored(&lock).await;
            assert_eq!(
                fx.read(PNPM_LOCK).await.matches(note).count(),
                lock.matches(note).count()
            );
            let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(result.success, "{result:?}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
        }
    }

    #[tokio::test]
    async fn legacy_revert_respects_the_old_block_boundary() {
        // An older writer kept the trailer after the last sorted entry.
        for (before, sibling) in [(T7_BEFORE_LOCK, "/z/2.0.0"), (T8_BEFORE_LOCK, "/z@2.0.0")] {
            // Keep only registry siblings, so the file key sorts last.
            let last = format!("  {sibling}:\n");
            let before = before.replace("  file:consumer:\n", &last);
            for later in ["", "\n  file:z: {}\n"] {
                let (fx, entry) = vendored(&before).await;
                let tail = "  # end note: keep\n    extra: true\n";
                let live = format!("{}{tail}{later}", fx.read(PNPM_LOCK).await);
                std::fs::write(fx.root().join(PNPM_LOCK), live).unwrap();
                let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
                assert!(result.success, "{result:?}");
                let expected = if later.is_empty() {
                    format!("{before}{tail}")
                } else {
                    let lock = before.replace(&format!("\n{last}"), &format!("{tail}\n{last}"));
                    format!("{lock}{later}")
                };
                assert_eq!(fx.read(PNPM_LOCK).await, expected);
            }
        }
    }

    #[tokio::test]
    async fn comments_before_the_first_package_are_outside_the_edit() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let prefix = "packages:\n    # a note before the first package\n";
            let lock = before.replacen("packages:\n", prefix, 1);
            let (fx, entry) = vendored(&lock).await;
            assert!(fx.read(PNPM_LOCK).await.contains(prefix));
            let result = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(result.success, "{result:?}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
        }
    }

    #[tokio::test]
    async fn a_package_after_a_comment_still_guards_an_unwired_revert() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let (fx, mut entry) = vendored(before).await;
            let current = fx.read(PNPM_LOCK).await;
            let lock = current.replacen("packages:\n", "packages:\n# packages follow\n", 1);
            assert_ne!(current, lock);
            for text in [&lock, &lock.replace('\n', "\r\n")] {
                tokio::fs::write(fx.root().join(PNPM_LOCK), text)
                    .await
                    .unwrap();
                assert_eq!(
                    pnpm_legacy_entry_in_use(&entry, fx.root()).await,
                    Some(true)
                );
            }
            entry.wiring.clear();
            entry.pnpm = None;
            assert!(!revert_pnpm_legacy(&entry, fx.root(), false).await.success);
        }
    }

    #[tokio::test]
    async fn legacy_synced_vendor_does_not_require_a_block_move() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let (fx, _) = vendored(before).await;
            let wired = fx.read(PNPM_LOCK).await;
            let lock = wired.replacen(
                "    dev: false",
                "    note: |-\n      first\n\n      last\n    dev: false",
                1,
            );
            assert_ne!(lock, wired);
            tokio::fs::write(fx.root().join(PNPM_LOCK), &lock)
                .await
                .unwrap();
            let (result, _, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
        }
    }

    #[tokio::test]
    async fn a_new_patch_uuid_preflights_legacy_rekey_gaps() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let (mut fx, _) = vendored(before).await;
            let wired = fx.read(PNPM_LOCK).await;
            let lock = wired.replacen(
                "    dev: false",
                "    note: |-\n      first\n\n      last\n    dev: false",
                1,
            );
            assert_ne!(lock, wired);
            tokio::fs::write(fx.root().join(PNPM_LOCK), &lock)
                .await
                .unwrap();
            let package = fx.read(PACKAGE_JSON).await;
            fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_owned();
            let refused = Err("vendor_lock_entry_unsupported");
            assert_eq!(preflight_then_vendor(&fx).await, (refused, refused));
            expect_refused(fx.vendor(true).await, "vendor_lock_entry_unsupported");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
            assert_eq!(fx.read(PACKAGE_JSON).await, package);
        }
    }

    #[tokio::test]
    async fn legacy_registry_revision_is_refused_before_rekeying() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let lock = before.replace(
                "    resolution: {integrity:",
                "    'resolution': {revision: 1, integrity:",
            );
            let fx = fixture_with(T_BEFORE_PKG, &lock).await;
            let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
            assert!(detail.contains("revision-specific"), "{detail}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        }
    }

    #[test]
    fn sorted_rekey_preserves_the_prefix_before_the_first_package() {
        for prefix in ["packages:\n", "packages:\n\n  # first\n", "packages:\n\n\n"] {
            let mut lines = split_lines(&format!("{prefix}  /a/1: {{}}\n\n  /b/1: {{}}\n"));
            let original = lines.clone();
            swap_block_sorted(
                &mut lines,
                "packages",
                "/a/1",
                "file:a",
                &["  file:a: {}".into()],
            )
            .unwrap();
            assert_eq!(
                lines,
                split_lines(&format!("{prefix}  /b/1: {{}}\n\n  file:a: {{}}\n"))
            );
            swap_block_sorted(
                &mut lines,
                "packages",
                "file:a",
                "/a/1",
                &["  /a/1: {}".into()],
            )
            .unwrap();
            assert_eq!(lines, original);
        }
    }

    #[tokio::test]
    async fn revert_keeps_the_wiring_intact_if_the_package_cannot_be_moved() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let manifest = fx.read(PACKAGE_JSON).await;
        let lock = fx.read(PNPM_LOCK).await;
        let changed = lock.replace(
            "\n  file:consumer:",
            "\n  ? key\n  : value\n\n  file:consumer:",
        );
        assert_ne!(lock, changed);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &changed)
            .await
            .unwrap();
        for dry_run in [true, false] {
            let outcome = revert_pnpm_legacy(&entry, fx.root(), dry_run).await;
            assert!(!outcome.success, "{:?}", outcome.warnings);
            let error = outcome.error.unwrap();
            assert!(error.contains("unexpected content"), "{error}");
            assert_eq!(fx.read(PNPM_LOCK).await, changed);
            assert_eq!(fx.read(PACKAGE_JSON).await, manifest);
            assert!(fx.root().join(fx.rel_tgz()).exists());
        }
    }

    #[tokio::test]
    async fn a_legacy_writer_split_at_a_keyed_comment_can_still_revert() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        // Older versions read the comment as its own block and
        // inserted a blank before it when sorting the two file keys.
        let tail = "  /z/2.0.0:\n    dev: false\n\n  # note: keep\n\n  # second: keep\n    extra: true\n\n";
        let at = |lock: &str| lock.replacen("\n  file:", &format!("\n{tail}  file:"), 1);
        let lock = at(&fx.read(PNPM_LOCK).await);
        assert_ne!(lock, fx.read(PNPM_LOCK).await);
        std::fs::write(fx.root().join(PNPM_LOCK), &lock).unwrap();
        for dry_run in [true, false] {
            let outcome = revert_pnpm_legacy(&entry, fx.root(), dry_run).await;
            assert!(
                outcome.success && outcome.warnings.is_empty(),
                "{outcome:?}"
            );
        }
        let before = at(T7_BEFORE_LOCK);
        assert_eq!(fx.read(PNPM_LOCK).await, before);
        let (_, next, _) = expect_done(fx.vendor(false).await);
        assert_eq!(fx.read(PNPM_LOCK).await, lock);
        let outcome = revert_pnpm_legacy(&next.unwrap(), fx.root(), false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, before);
    }

    #[test]
    fn sorted_rekey_keeps_comments_and_an_older_ledgers_trailer() {
        // Older releases stored the package up to the first blank line,
        // leaving the rest of the last entry at the end of the section.
        let tail = "\n\n      more text\n    dev: false\n";
        let mut lines = split_lines(&format!(
            "packages:\n\n  /z/1:\n    deprecated: |-\n      one\n  # keep: comment\n\n  file:a: {{}}{tail}"
        ));
        swap_block_sorted(
            &mut lines,
            "packages",
            "file:a",
            "/a/1",
            &["  /a/1: {}".to_owned()],
        )
        .unwrap();
        assert_eq!(
            lines,
            split_lines(&format!(
            "packages:\n\n  /a/1: {{}}\n  # keep: comment\n\n  /z/1:\n    deprecated: |-\n      one{tail}"
        ))
        );
    }

    #[tokio::test]
    async fn legacy_packages_with_paragraph_breaks_are_refused_before_wiring() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            for marker in [
                "    name: consumer\n",
                "    deprecated: use String.prototype.padStart()\n",
            ] {
                let lock = before.replace(
                    marker,
                    &format!("{marker}    note: |-\n      first\n\n      last\n"),
                );
                assert_ne!(lock, before);
                let fx = fixture_with(T_BEFORE_PKG, &lock).await;
                for dry in [true, false] {
                    let detail =
                        expect_refused(fx.vendor(dry).await, "vendor_lock_entry_unsupported");
                    assert!(detail.contains("unexpected content"), "{detail}");
                    assert_eq!(fx.read(PNPM_LOCK).await, lock);
                    assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
                    assert!(!fx.root().join(fx.rel_tgz()).exists());
                }
            }
        }
    }

    #[test]
    fn sorted_rekey_moves_the_first_match_and_preserves_the_trailer() {
        let mut lines = split_lines("packages:\n\n  '/b/1': {}\n\n  '/b/1':\n    keep: true\n  /z/1: {}\n  # trailer\n\nother:\n  a: {}\n");
        let replacement = ["  file:b:".to_owned(), "    version: 1".to_owned()];
        let original = lines.clone();
        assert!(
            swap_block_sorted(&mut lines, "packages", "/missing/1", "file:b", &replacement)
                .is_err()
        );
        assert_eq!(lines, original);

        swap_block_sorted(&mut lines, "packages", "/b/1", "file:b", &replacement).unwrap();
        assert_eq!(lines, split_lines("packages:\n\n  '/b/1':\n    keep: true\n\n  /z/1: {}\n  file:b:\n    version: 1\n  # trailer\n\nother:\n  a: {}\n"));

        swap_block_sorted(
            &mut lines,
            "packages",
            "file:b",
            "/a/1",
            &["  /a/1: {}".to_owned()],
        )
        .unwrap();
        assert_eq!(lines, split_lines("packages:\n\n  /a/1: {}\n\n  '/b/1':\n    keep: true\n  /z/1: {}\n  # trailer\n\nother:\n  a: {}\n"));
    }

    // ── normalize_canonical_root (pure string level; no Windows host) ─────
    // The synthetic inputs mirror what `std::fs::canonicalize` returns on
    // Windows (verbatim paths); a real Windows CI leg should confirm pnpm
    // 7/8's own emission spelling.

    #[test]
    fn normalize_strips_windows_verbatim_drive_prefix_and_forward_slashes() {
        assert_eq!(
            normalize_canonical_root(r"\\?\C:\Users\dev\proj"),
            "C:/Users/dev/proj"
        );
        // The full specifier shape the lock embeds — never `\\?\`-prefixed,
        // never backslashed.
        let spec = format!(
            "file:{}/{}",
            normalize_canonical_root(r"\\?\C:\proj"),
            ".socket/vendor/npm/uuid/left-pad-1.3.0.tgz"
        );
        assert_eq!(
            spec,
            "file:C:/proj/.socket/vendor/npm/uuid/left-pad-1.3.0.tgz"
        );
    }

    #[test]
    fn normalize_strips_windows_verbatim_unc_prefix() {
        assert_eq!(
            normalize_canonical_root(r"\\?\UNC\srv\share\proj"),
            "//srv/share/proj"
        );
    }

    #[test]
    fn normalize_forward_slashes_plain_windows_shapes() {
        // Non-verbatim spellings (defensive: canonicalize is verbatim on
        // Windows today, but the splice must never emit a backslash).
        assert_eq!(normalize_canonical_root(r"C:\proj"), "C:/proj");
        assert_eq!(
            normalize_canonical_root(r"\\srv\share\proj"),
            "//srv/share/proj"
        );
    }

    #[test]
    fn normalize_leaves_unix_paths_byte_unchanged() {
        assert_eq!(normalize_canonical_root("/home/dev/proj"), "/home/dev/proj");
        // A literal backslash inside a unix file name is NOT a separator
        // and must survive untouched.
        assert_eq!(
            normalize_canonical_root(r"/home/we\ird/proj"),
            r"/home/we\ird/proj"
        );
    }

    /// The uuid the captured locks were vendored under (they quote it
    /// verbatim).
    const UUID: &str = "1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab";
    const ORIG_INDEX: &[u8] = b"module.exports = () => 'orig';\n";
    const PATCHED_INDEX: &[u8] = b"module.exports = () => 'patched';\n";

    /// The captured tarball's integrity as the after-locks record it.
    /// Our pack pipeline produces a DIFFERENT (deterministic) tarball, so
    /// fixture comparisons substitute the actual integrity for this token —
    /// everything else must be byte-identical.
    const SPIKE_INTEGRITY: &str =
        "sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==";

    /// The absolute project root the captured locks embedded (pnpm <= 8
    /// absolutizes the override specifier). Fixtures carry this token; the
    /// tests substitute the tempdir's canonical path.
    const ROOT_TOKEN: &str = "__PROJECT_ROOT__";

    // ── tool-generated byte-exact oracles ─────────────────────────────────
    // Provenance: a `file:` tarball pnpm.overrides entry added to the
    // fixture below, then serialized by REAL `corepack pnpm@7.33.5` /
    // `pnpm@8.15.9` installs and proven byte-stable across an install
    // re-run. Only the machine path and the tarball integrity are
    // tokenized.
    const T_BEFORE_PKG: &str = r#"{
  "name": "legacy-spike2",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  }
}
"#;
    const T_AFTER_PKG: &str = r#"{
  "name": "legacy-spike2",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  },
  "pnpm": {
    "overrides": {
      "left-pad@1.3.0": "file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz"
    }
  }
}
"#;
    const T7_BEFORE_LOCK: &str = "lockfileVersion: 5.4

specifiers:
  consumer: file:./consumer
  left-pad: 1.3.0
  left-pad-old: npm:left-pad@1.2.0

dependencies:
  consumer: file:consumer
  left-pad: 1.3.0
  left-pad-old: /left-pad/1.2.0

packages:

  /left-pad/1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: 1.3.0
    dev: false
";
    const T7_AFTER_LOCK: &str = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

specifiers:
  consumer: file:./consumer
  left-pad: file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old: npm:left-pad@1.2.0

dependencies:
  consumer: file:consumer
  left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old: /left-pad/1.2.0

packages:

  /left-pad/1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";
    const T8_BEFORE_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  consumer:
    specifier: file:./consumer
    version: file:consumer
  left-pad:
    specifier: 1.3.0
    version: 1.3.0
  left-pad-old:
    specifier: npm:left-pad@1.2.0
    version: /left-pad@1.2.0

packages:

  /left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  /left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    dependencies:
      left-pad: 1.3.0
    dev: false
";
    const T8_AFTER_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

dependencies:
  consumer:
    specifier: file:./consumer
    version: file:consumer
  left-pad:
    specifier: file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    version: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
  left-pad-old:
    specifier: npm:left-pad@1.2.0
    version: /left-pad@1.2.0

packages:

  /left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";

    // Provenance: a real pnpm 7.33.5 capture of the transitive-ONLY shape
    // (root depends on `consumer` only): pnpm rekeys the packages entry and
    // the consumer's dep ref but touches NO root section — no absolute path
    // appears anywhere.
    const X7_BEFORE_PKG: &str = r#"{
  "name": "legacy-spike3",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer"
  }
}
"#;
    const X7_BEFORE_LOCK: &str = "lockfileVersion: 5.4

specifiers:
  consumer: file:./consumer

dependencies:
  consumer: file:consumer

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: 1.3.0
    dev: false
";
    const X7_AFTER_LOCK: &str = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

specifiers:
  consumer: file:./consumer

dependencies:
  consumer: file:consumer

packages:

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz}
    name: left-pad
    version: 1.3.0
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz
    dev: false
";

    struct Fixture {
        // Held only to keep the tempdir alive for the fixture's lifetime.
        _tmp: tempfile::TempDir,
        root: PathBuf,
        record: PatchRecord,
    }

    impl Fixture {
        fn root(&self) -> &Path {
            &self.root
        }

        /// The canonical root — what the backend embeds in the absolute
        /// specifier (macOS tempdirs are symlinks; pnpm's process.cwd() and
        /// our canonicalize agree on the physical path).
        fn canon_root(&self) -> PathBuf {
            std::fs::canonicalize(self.root()).unwrap()
        }

        /// The root as the BACKEND spells it into locks — the raw
        /// `canonicalize().display()` form differs on Windows (`\\?\C:\...`),
        /// so every oracle/fixture must go through the same normalizer the
        /// splice uses or the byte-exact asserts diverge there.
        fn canon_root_str(&self) -> String {
            normalize_canonical_root(&self.canon_root().display().to_string())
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

        /// Instantiate a captured after-lock for THIS tempdir: the captured
        /// integrity and absolute-root tokens swapped for the live values.
        async fn expected_lock(&self, fixture: &str) -> String {
            fixture
                .replace(SPIKE_INTEGRITY, &self.actual_integrity().await)
                .replace(ROOT_TOKEN, &self.canon_root_str())
        }

        async fn vendor(&self, dry_run: bool) -> VendorOutcome {
            let blobs = self.root().join(".socket/blobs");
            let sources = PatchSources::blobs_only(&blobs);
            crate::vendor::test_support::vendor_pnpm_legacy(
                "pkg:npm/left-pad@1.3.0",
                &self.installed(),
                self.root(),
                &self.record,
                &sources,
                "2026-08-18T00:00:00Z",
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
            vec![PACKAGE_JSON.to_string(), PNPM_LOCK.to_string()]
        }
    }

    async fn flip_run(
        fx: &Fixture,
        cfg: Option<&crate::vendor::VendorServiceConfig>,
    ) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_pnpm_legacy(
            "pkg:npm/left-pad@1.3.0",
            &fx.installed(),
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-08-18T00:00:00Z",
            false,
            false,
            cfg,
        )
        .await
    }

    async fn flip_fixture_v5() -> Fixture {
        fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await
    }

    async fn flip_fixture_v6() -> Fixture {
        fixture_with(T_BEFORE_PKG, T8_BEFORE_LOCK).await
    }

    crate::vendor::test_support::npm_flip_suite!(flip_suite_v5, Fixture, flip_fixture_v5, flip_run);
    crate::vendor::test_support::npm_flip_suite!(flip_suite_v6, Fixture, flip_fixture_v6, flip_run);

    async fn fixture_with(pkg_json: &str, lock: &str) -> Fixture {
        fixture_in(None, pkg_json, lock).await
    }

    /// [`fixture_with`], with the project in a `dir_name` subdirectory of
    /// the tempdir — for project paths whose spelling matters to the lock.
    async fn fixture_in(dir_name: Option<&str>, pkg_json: &str, lock: &str) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root_buf = match dir_name {
            Some(d) => tmp.path().join(d),
            None => tmp.path().to_path_buf(),
        };
        let root = root_buf.as_path();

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
            exported_at: "2026-08-01T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: "test patch".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };
        Fixture {
            _tmp: tmp,
            root: root_buf,
            record,
        }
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

    // ── oracle transforms ─────────────────────────────────────────────────

    /// pnpm 7 (5.4): the whole captured transform — overrides inserted at
    /// the ROOT_KEYS_ORDER slot, specifier absolutized, root dep + the
    /// consumer's dep ref moved to the relative file: spec, the packages
    /// entry rekeyed ACROSS the `/` vs `file:` sort boundary — byte-identical
    /// to what pnpm 7.33.5 itself serialized.
    #[tokio::test]
    async fn v54_oracle_transform_is_byte_identical_for_both_files() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("success carries a ledger entry");

        assert_eq!(fx.read(PACKAGE_JSON).await, T_AFTER_PKG);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            fx.expected_lock(T7_AFTER_LOCK).await
        );

        // Ledger facts: flavor + meta (NO workspace surface for legacy).
        assert_eq!(entry.flavor.as_deref(), Some("pnpm-legacy"));
        assert_eq!(
            entry.pnpm,
            Some(PnpmMeta {
                created_overrides_table: true,
                created_pnpm_table: true,
                created_workspace_file: false,
                created_workspace_overrides: false,
                created_workspace_packages: false,
            })
        );
        assert_eq!(entry.artifact.path, fx.rel_tgz());
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pnpm_pkg_override",
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_ROOT_DEP,
                KIND_LOCK_SPECIFIER,
                KIND_LOCK_PACKAGE,
                KIND_LOCK_PKG_DEP_REF,
            ],
            "{:?}",
            entry.wiring
        );
        // The consumer's dep ref is keyed pkg|dep with the bare-version
        // original recorded for revert.
        let dep_ref = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_PKG_DEP_REF)
            .unwrap();
        assert_eq!(dep_ref.key.as_deref(), Some("file:consumer|left-pad"));
        assert_eq!(dep_ref.original, Some(Value::String("1.3.0".into())));

        // The absolute-specifier portability caveat is surfaced.
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
            "{warnings:?}"
        );
        // …and no workspace file appeared.
        assert!(!fx.root().join("pnpm-workspace.yaml").exists());
    }

    /// pnpm 8 (6.0): same transform through the nested specifier/version
    /// grammar — byte-identical to what pnpm 8.15.9 itself serialized.
    #[tokio::test]
    async fn v60_oracle_transform_is_byte_identical_for_both_files() {
        let fx = fixture_with(T_BEFORE_PKG, T8_BEFORE_LOCK).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("success carries a ledger entry");

        assert_eq!(fx.read(PACKAGE_JSON).await, T_AFTER_PKG);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            fx.expected_lock(T8_AFTER_LOCK).await
        );

        assert_eq!(entry.flavor.as_deref(), Some("pnpm-legacy"));
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pnpm_pkg_override",
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_ROOT_DEP_PAIR,
                KIND_LOCK_PACKAGE,
                KIND_LOCK_PKG_DEP_REF,
            ],
            "{:?}",
            entry.wiring
        );
        let pair = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_ROOT_DEP_PAIR)
            .unwrap();
        assert_eq!(pair.key.as_deref(), Some("dependencies|left-pad"));
        assert_eq!(
            pair.original,
            Some(serde_json::json!({"specifier": "1.3.0", "version": "1.3.0"}))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
            "{warnings:?}"
        );
        assert!(!fx.root().join("pnpm-workspace.yaml").exists());
    }

    // ── scoped package (#956) ─────────────────────────────────────────────
    // Provenance: `@isaacs/string-locale-compare@1.1.0` installed by REAL
    // `pnpm@7.33.7` / `pnpm@8.15.9`, then a `file:` tarball pnpm.overrides
    // entry added and re-installed. pnpm quotes the `@`-leading `name:` of
    // the rekeyed packages entry; a bare `name: @isaacs/…` is not valid
    // YAML and pnpm refuses the whole lock (ERR_PNPM_BROKEN_LOCKFILE).

    const SCOPED_PURL: &str = "pkg:npm/@isaacs/string-locale-compare@1.1.0";
    const SCOPED_PKG: &str = r#"{
  "name": "cell",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "@isaacs/string-locale-compare": "1.1.0"
  }
}
"#;
    const S7_BEFORE_LOCK: &str = "lockfileVersion: 5.4

specifiers:
  '@isaacs/string-locale-compare': 1.1.0

dependencies:
  '@isaacs/string-locale-compare': 1.1.0

packages:

  /@isaacs/string-locale-compare/1.1.0:
    resolution: {integrity: sha512-SQ7Kzhh9+D+ZW9MA0zkYv3VXhIDNx+LzM6EJ+/65I3QY+enU6Itte7E5XX7EWrqLW2FN4n06GWzBnPoC3th2aQ==}
    dev: false
";
    const S7_AFTER_LOCK: &str = "lockfileVersion: 5.4

overrides:
  '@isaacs/string-locale-compare@1.1.0': file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz

specifiers:
  '@isaacs/string-locale-compare': file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz

dependencies:
  '@isaacs/string-locale-compare': file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz

packages:

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz}
    name: '@isaacs/string-locale-compare'
    version: 1.1.0
    dev: false
";
    const S8_BEFORE_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  '@isaacs/string-locale-compare':
    specifier: 1.1.0
    version: 1.1.0

packages:

  /@isaacs/string-locale-compare@1.1.0:
    resolution: {integrity: sha512-SQ7Kzhh9+D+ZW9MA0zkYv3VXhIDNx+LzM6EJ+/65I3QY+enU6Itte7E5XX7EWrqLW2FN4n06GWzBnPoC3th2aQ==}
    dev: false
";
    const S8_AFTER_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

overrides:
  '@isaacs/string-locale-compare@1.1.0': file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz

dependencies:
  '@isaacs/string-locale-compare':
    specifier: file:__PROJECT_ROOT__/.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz
    version: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz

packages:

  file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz:
    resolution: {integrity: sha512-pceaN98Av+E8ugNGKlqbfzvbJWVAdWx3RKI7kc7jPThP6QHZg7c2xbZhCqV8N42Jf9hKWdLW4ZNDnFHQinZ0Hw==, tarball: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/@isaacs/string-locale-compare-1.1.0.tgz}
    name: '@isaacs/string-locale-compare'
    version: 1.1.0
    dev: false
";

    /// A project whose only dependency is the scoped package, installed
    /// under `node_modules/@isaacs/string-locale-compare`.
    async fn scoped_fixture(lock: &str) -> Fixture {
        let fx = fixture_with(SCOPED_PKG, lock).await;
        let installed = fx.root().join("node_modules/@isaacs/string-locale-compare");
        tokio::fs::create_dir_all(&installed).await.unwrap();
        tokio::fs::write(
            installed.join("package.json"),
            br#"{"name":"@isaacs/string-locale-compare","version":"1.1.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(installed.join("index.js"), ORIG_INDEX)
            .await
            .unwrap();
        fx
    }

    async fn vendor_scoped(fx: &Fixture) -> VendorOutcome {
        let blobs = fx.root().join(".socket/blobs");
        crate::vendor::test_support::vendor_pnpm_legacy(
            SCOPED_PURL,
            &fx.root().join("node_modules/@isaacs/string-locale-compare"),
            fx.root(),
            &fx.record,
            &PatchSources::blobs_only(&blobs),
            "2026-08-18T00:00:00Z",
            false,
            false,
            None,
        )
        .await
    }

    /// [`Fixture::expected_lock`] for the scoped tarball.
    async fn expected_scoped_lock(fx: &Fixture, fixture: &str) -> String {
        let rel = format!(".socket/vendor/npm/{UUID}/@isaacs/string-locale-compare-1.1.0.tgz");
        let tgz = tokio::fs::read(fx.root().join(rel)).await.unwrap();
        let integrity = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz))
        );
        fixture
            .replace(SPIKE_INTEGRITY, &integrity)
            .replace(ROOT_TOKEN, &fx.canon_root_str())
    }

    /// #956: a scoped package's rekeyed packages entry carries a quoted
    /// `name: '@scope/pkg'`, byte-identical to pnpm's own serialization, on
    /// both legacy grammars — and the lock round-trips on revert.
    #[tokio::test]
    async fn scoped_package_name_is_yaml_quoted_both_grammars() {
        for (before, after) in [
            (S7_BEFORE_LOCK, S7_AFTER_LOCK),
            (S8_BEFORE_LOCK, S8_AFTER_LOCK),
        ] {
            let fx = scoped_fixture(before).await;
            let (result, entry, _warnings) = expect_done(vendor_scoped(&fx).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.expect("success carries a ledger entry");

            let lock = fx.read(PNPM_LOCK).await;
            assert!(
                !lock.lines().any(|l| l.trim_start().starts_with("name: @")),
                "unquoted scoped name is invalid YAML:\n{lock}"
            );
            assert_eq!(lock, expected_scoped_lock(&fx, after).await);

            // A re-run is in sync and leaves the lock byte-stable.
            let (rerun, _, _) = expect_done(vendor_scoped(&fx).await);
            assert!(rerun.success, "{:?}", rerun.error);
            assert_eq!(fx.read(PNPM_LOCK).await, lock);

            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert_eq!(fx.read(PNPM_LOCK).await, before);
            assert_eq!(fx.read(PACKAGE_JSON).await, SCOPED_PKG);
        }
    }

    /// A lock vendored by a release before #956 carries the unquoted
    /// `name: @scope/pkg` that pnpm can't load. A re-vendor must treat it
    /// as stale and rewrite it, not report the wiring in sync.
    #[tokio::test]
    async fn revendor_heals_an_unquoted_scoped_name() {
        for (before, after) in [
            (S7_BEFORE_LOCK, S7_AFTER_LOCK),
            (S8_BEFORE_LOCK, S8_AFTER_LOCK),
        ] {
            let fx = scoped_fixture(before).await;
            let (result, _, _) = expect_done(vendor_scoped(&fx).await);
            assert!(result.success, "{:?}", result.error);
            let vendored = fx.read(PNPM_LOCK).await;

            let quoted = "    name: '@isaacs/string-locale-compare'";
            assert!(vendored.contains(quoted), "{vendored}");
            let stale = vendored.replace(quoted, "    name: @isaacs/string-locale-compare");
            tokio::fs::write(fx.root().join(PNPM_LOCK), &stale)
                .await
                .unwrap();

            let (rerun, _, _) = expect_done(vendor_scoped(&fx).await);
            assert!(rerun.success, "{:?}", rerun.error);
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                expected_scoped_lock(&fx, after).await
            );
        }
    }

    /// The transitive-ONLY capture (x7): no root section mentions the
    /// package, so nothing absolute is written and no portability warning
    /// fires — overrides + rekeyed packages entry + the consumer's dep ref
    /// only, byte-identical to pnpm 7.33.5's own serialization.
    #[tokio::test]
    async fn v54_transitive_only_writes_no_absolute_specifier() {
        let fx = fixture_with(X7_BEFORE_PKG, X7_BEFORE_LOCK).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("entry");

        let lock_after = fx.read(PNPM_LOCK).await;
        assert_eq!(lock_after, fx.expected_lock(X7_AFTER_LOCK).await);
        assert!(
            !lock_after.contains(&fx.canon_root_str()),
            "no machine path may leak into a transitive-only wiring:\n{lock_after}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
            "{warnings:?}"
        );
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pnpm_pkg_override",
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_PACKAGE,
                KIND_LOCK_PKG_DEP_REF,
            ],
            "{:?}",
            entry.wiring
        );
    }

    // ── idempotency + revert ──────────────────────────────────────────────

    /// A second vendor over an in-sync legacy wiring is AlreadyPatched: no
    /// new ledger entry, every byte stable — for BOTH grammars.
    #[tokio::test]
    async fn rerun_is_already_patched_and_byte_stable() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let fx = fixture_with(T_BEFORE_PKG, before_lock).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            assert!(entry.is_some(), "{tag}");
            let pkg_after = fx.read(PACKAGE_JSON).await;
            let lock_after = fx.read(PNPM_LOCK).await;

            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            assert!(entry.is_none(), "{tag}: in-sync rerun records nothing");
            assert!(
                result
                    .files_verified
                    .iter()
                    .all(|v| v.status == VerifyStatus::AlreadyPatched),
                "{tag}"
            );
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                pkg_after,
                "{tag}: bytes stable"
            );
            assert_eq!(fx.read(PNPM_LOCK).await, lock_after, "{tag}: bytes stable");
        }
    }

    /// Project dir names holding a YAML indicator (#754). Windows forbids
    /// `:` in a path component, so the `: ` case runs on unix only.
    #[cfg(not(windows))]
    const YAML_INDICATOR_DIRS: &[&str] = &["hash #x", "colon: x"];
    #[cfg(windows)]
    const YAML_INDICATOR_DIRS: &[&str] = &["hash #x"];

    /// #754: a project root holding a YAML indicator (` #` truncates a
    /// plain scalar into a comment, `: ` makes the line invalid) gets the
    /// absolute specifier single-quoted exactly as pnpm 7/8 write it, so a
    /// frozen install at that path reads the specifier socket-patch meant.
    /// The re-run is in sync (what `vendor --check` relies on) and revert
    /// restores the lock byte-for-byte — for BOTH grammars.
    #[tokio::test]
    async fn absolute_specifier_is_yaml_quoted_under_indicator_paths() {
        for dir in YAML_INDICATOR_DIRS {
            for (before_lock, after_lock, tag) in [
                (T7_BEFORE_LOCK, T7_AFTER_LOCK, "5.4"),
                (T8_BEFORE_LOCK, T8_AFTER_LOCK, "6.0"),
            ] {
                let fx = fixture_in(Some(dir), T_BEFORE_PKG, before_lock).await;
                let (result, entry, _) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{tag} {dir}: {:?}", result.error);
                let entry = entry.expect("entry");

                let plain = format!("file:{ROOT_TOKEN}/{}", fx.rel_tgz());
                let abs = format!("file:{}/{}", fx.canon_root_str(), fx.rel_tgz());
                let quoted = format!("'{}'", abs.replace('\'', "''"));
                let want = after_lock
                    .replace(&plain, &quoted)
                    .replace(SPIKE_INTEGRITY, &fx.actual_integrity().await);
                let lock_after = fx.read(PNPM_LOCK).await;
                assert_eq!(lock_after, want, "{tag} {dir}");
                let want_line = match tag {
                    "5.4" => format!("  left-pad: {quoted}"),
                    _ => format!("    specifier: {quoted}"),
                };
                assert!(
                    lock_after.lines().any(|l| l == want_line),
                    "{tag} {dir}: {want_line}\n{lock_after}"
                );

                // In sync on re-run: nothing recorded, bytes stable.
                let (result, again, _) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{tag} {dir}: {:?}", result.error);
                assert!(
                    again.is_none(),
                    "{tag} {dir}: in-sync rerun records nothing"
                );
                assert!(
                    result
                        .files_verified
                        .iter()
                        .all(|v| v.status == VerifyStatus::AlreadyPatched),
                    "{tag} {dir}"
                );
                assert_eq!(fx.read(PNPM_LOCK).await, lock_after, "{tag} {dir}");

                let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
                assert!(outcome.success, "{tag} {dir}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{tag} {dir}: {:?}",
                    outcome.warnings
                );
                assert_eq!(fx.read(PNPM_LOCK).await, before_lock, "{tag} {dir}");
                assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG, "{tag} {dir}");
            }
        }
    }

    /// #754: a lock an earlier release left broken (the absolute specifier
    /// spliced unquoted under a ` #` path) is not "in sync" — re-vendoring
    /// rewrites it to the quoted spelling and records no original for our
    /// own stale value; the first entry's revert still restores the user's
    /// range.
    #[tokio::test]
    async fn unquoted_absolute_specifier_from_an_older_release_is_healed() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let fx = fixture_in(Some("hash #x"), T_BEFORE_PKG, before_lock).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.expect("entry");
            let abs = format!("file:{}/{}", fx.canon_root_str(), fx.rel_tgz());
            let quoted = format!("'{}'", abs.replace('\'', "''"));
            let healthy = fx.read(PNPM_LOCK).await;
            // What releases before the fix wrote.
            let broken = healthy.replace(&quoted, &abs);
            assert_ne!(broken, healthy, "{tag}");
            tokio::fs::write(fx.root().join(PNPM_LOCK), &broken)
                .await
                .unwrap();

            let (result, again, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            assert_eq!(fx.read(PNPM_LOCK).await, healthy, "{tag}: healed");
            let again = again.expect("a healing re-run records its wiring");
            let rec = again
                .wiring
                .iter()
                .find(|r| r.kind == KIND_LOCK_SPECIFIER || r.kind == KIND_LOCK_ROOT_DEP_PAIR)
                .expect("specifier record");
            assert!(
                rec.original.is_none(),
                "{tag}: our own stale value is never recorded as the user's original: {:?}",
                rec.original
            );
            // The first vendor's ledger entry (the one carrying the user's
            // original) still reverts the healed lock byte-for-byte.
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(fx.read(PNPM_LOCK).await, before_lock, "{tag}");
        }
    }

    /// Revert restores BOTH files byte-identical (the packages block moves
    /// back across the sort boundary to its original slot) and removes the
    /// artifact dir — for BOTH grammars.
    #[tokio::test]
    async fn revert_round_trips_both_files_and_removes_the_artifact() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let fx = fixture_with(T_BEFORE_PKG, before_lock).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();
            let tgz_path = fx.root().join(fx.rel_tgz());
            assert!(tgz_path.exists(), "{tag}");

            // Dry-run revert touches nothing.
            let outcome = revert_pnpm_legacy(&entry, fx.root(), true).await;
            assert!(outcome.success, "{tag}");
            assert!(tgz_path.exists(), "{tag}");
            assert_ne!(fx.read(PNPM_LOCK).await, before_lock, "{tag}");

            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert_eq!(
                fx.read(PACKAGE_JSON).await,
                T_BEFORE_PKG,
                "{tag}: package.json byte-restored"
            );
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                before_lock,
                "{tag}: lock byte-restored"
            );
            assert!(!tgz_path.exists(), "{tag}");
            assert!(
                !fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}"))
                    .exists(),
                "{tag}"
            );
        }
    }

    /// A CRLF, BOM or BOM+CRLF+tab `package.json` keeps its layout through
    /// vendor and a byte-exact revert, for BOTH legacy grammars (#662).
    #[tokio::test]
    async fn vendor_and_revert_keep_package_json_layout() {
        use crate::vendor::test_support::{relayout, JSON_LAYOUTS};
        for (before_lock, after_lock, grammar) in [
            (T7_BEFORE_LOCK, T7_AFTER_LOCK, "5.4"),
            (T8_BEFORE_LOCK, T8_AFTER_LOCK, "6.0"),
        ] {
            for (layout, bom, crlf, tab) in JSON_LAYOUTS {
                let tag = format!("{grammar} {layout}");
                let before = relayout(T_BEFORE_PKG, bom, crlf, tab);
                let fx = fixture_with(&before, before_lock).await;
                let (result, entry, _) = expect_done(fx.vendor(false).await);
                assert!(result.success, "{tag}: {:?}", result.error);
                assert_eq!(
                    fx.read(PACKAGE_JSON).await,
                    relayout(T_AFTER_PKG, bom, crlf, tab),
                    "{tag}: vendored package.json keeps its layout"
                );
                assert_eq!(
                    fx.read(PNPM_LOCK).await,
                    fx.expected_lock(after_lock).await,
                    "{tag}: lock unaffected by the manifest layout"
                );

                let outcome = revert_pnpm_legacy(&entry.unwrap(), fx.root(), false).await;
                assert!(outcome.success, "{tag}: {:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
                assert_eq!(
                    fx.read(PACKAGE_JSON).await,
                    before,
                    "{tag}: package.json byte-restored"
                );
                assert_eq!(fx.read(PNPM_LOCK).await, before_lock, "{tag}");
            }
        }
    }

    #[tokio::test]
    async fn legacy_lifecycle_leaves_an_unreadable_workspace_file_untouched() {
        for lock in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let fx = fixture_with(T_BEFORE_PKG, lock).await;
            let workspace = fx.root().join("pnpm-workspace.yaml");
            // Modern pnpm must refuse this file; legacy pnpm never reads it.
            let bytes = b"\xffpackages:\r\n  - unrelated\r\n";
            std::fs::write(&workspace, bytes).unwrap();
            assert_eq!(
                preflight_packages(fx.root(), &[("pkg:npm/left-pad@1.3.0", &fx.record)]).await,
                vec![Ok(())]
            );
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            assert_eq!(entry.flavor.as_deref(), Some(FLAVOR));
            assert_eq!(std::fs::read(&workspace).unwrap(), bytes);
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(std::fs::read(&workspace).unwrap(), bytes);
            assert_eq!(fx.read(PNPM_LOCK).await, lock);
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        }
    }

    // ── empty-wiring (reconstructed) revert guard ─────────────────────────

    /// Same guard as the v9 backend: a `repair`-reconstructed
    /// entry (empty wiring — the legacy fragments are just as
    /// offline-unrecoverable) must not have its artifact deleted while the
    /// legacy lock still resolves through it; a provably orphaned artifact
    /// still gets removed. Both grammars.
    #[tokio::test]
    async fn empty_wiring_revert_refuses_then_removes_orphan_both_grammars() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let fx = fixture_with(T_BEFORE_PKG, before_lock).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let mut entry = entry.unwrap();
            entry.wiring.clear();
            entry.pnpm = None;
            let tgz_path = fx.root().join(fx.rel_tgz());
            let lock_wired = fx.read(PNPM_LOCK).await;

            // Wired lock (dry and wet): refuse, artifact + lock untouched.
            for dry_run in [true, false] {
                let outcome = revert_pnpm_legacy(&entry, fx.root(), dry_run).await;
                assert!(!outcome.success, "{tag} dry_run={dry_run}: must refuse");
                assert!(
                    outcome
                        .warnings
                        .iter()
                        .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
                    "{tag}: {:?}",
                    outcome.warnings
                );
                assert!(tgz_path.exists(), "{tag}: artifact survives the refusal");
                assert_eq!(
                    fx.read(PNPM_LOCK).await,
                    lock_wired,
                    "{tag}: lock untouched"
                );
            }

            // Undeterminable grammar (a v9 re-lock): still fail-closed.
            tokio::fs::write(fx.root().join(PNPM_LOCK), "lockfileVersion: '9.0'\n")
                .await
                .unwrap();
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(!outcome.success, "{tag}: unparseable grammar must refuse");
            assert!(tgz_path.exists(), "{tag}");

            // Pre-vendor lock restored: provably orphaned → removal proceeds.
            tokio::fs::write(fx.root().join(PNPM_LOCK), before_lock)
                .await
                .unwrap();
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(
                !fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}"))
                    .exists(),
                "{tag}: orphaned artifact dir removed"
            );
            assert_eq!(
                fx.read(PNPM_LOCK).await,
                before_lock,
                "{tag}: empty wiring replays nothing"
            );
        }
    }

    // ── takeover / conflict ───────────────────────────────────────────────

    /// A user-authored exact-version pin is TAKEN OVER on both surfaces and
    /// restored verbatim on revert (v6.0 grammar; the package.json handling
    /// is grammar-independent and shared with the v9 backend).
    #[tokio::test]
    async fn exact_pin_takeover_round_trips() {
        let pkg_before = r#"{
  "name": "legacy-spike2",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  },
  "pnpm": {
    "overrides": {
      "left-pad": "1.3.0"
    }
  }
}
"#;
        let fx = fixture_with(pkg_before, T8_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        // The USER's key carries our spec now (never a second key).
        let pkg: Value = serde_json::from_str(&fx.read(PACKAGE_JSON).await).unwrap();
        assert_eq!(
            pkg["pnpm"]["overrides"]["left-pad"].as_str(),
            Some(format!("file:{}", fx.rel_tgz()).as_str())
        );
        assert!(pkg["pnpm"]["overrides"]
            .as_object()
            .unwrap()
            .get("left-pad@1.3.0")
            .is_none());
        // The lock's overrides section mirrors the taken-over key.
        let lock = fx.read(PNPM_LOCK).await;
        assert!(
            lock.contains(&format!("\n  left-pad: file:{}\n", fx.rel_tgz())),
            "{lock}"
        );

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_before, "pin restored");
        assert_eq!(fx.read(PNPM_LOCK).await, T8_BEFORE_LOCK);
    }

    /// A re-vendor under a NEW patch uuid rewrites the stale ours-keyed
    /// packages block, and the record must carry the generation-STABLE
    /// registry key (`/left-pad/1.3.0`) — not the stale `file:` key, whose
    /// embedded old uuid breaks `carry_forward_wiring`'s file+kind+key
    /// original-fill against the first vendoring's record and leaves the
    /// merged record with `original: None`: revert then warns "no recorded
    /// pre-vendor original" and the lock stays wired forever.
    #[tokio::test]
    async fn new_uuid_revendor_revert_restores_the_packages_block() {
        let mut fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let prev = prev.unwrap();

        // The patch is updated upstream: same package, new uuid.
        fx.record.uuid = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d".to_string();
        let (_, revendored, _) = expect_done(fx.vendor(false).await);
        let mut merged = revendored.unwrap();
        assert_ne!(merged.uuid, prev.uuid, "re-vendor is a new generation");

        // Reconcile with the entry being replaced (as persist_vendor_entry
        // does), then revert.
        super::super::state::carry_forward_wiring(&prev, &mut merged);
        let outcome = revert_pnpm_legacy(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            T_BEFORE_PKG,
            "package.json byte-restored"
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T7_BEFORE_LOCK,
            "lock byte-restored"
        );
    }

    /// A dependent added after vendoring has its reference written by
    /// pnpm as the `file:` spec. A newer patch records it with no original,
    /// and no earlier record gives one. The reference still goes back with
    /// the entry and the revert finishes: before, it restored the lock and
    /// then kept the artifact for a record it reported as left alone.
    #[tokio::test]
    async fn revert_after_a_newer_patch_restores_a_dep_ref_added_since() {
        const NEWER_UUID: &str = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";
        let newdep = |reference: &str| {
            format!(
                "  /newdep/1.0.0:\n    resolution: {{integrity: sha512-AAAA}}\n    \
                 dependencies:\n      left-pad: {reference}\n    dev: false\n\n"
            )
        };
        let mut fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, prev, _) = expect_done(fx.vendor(false).await);
        let prev = prev.unwrap();
        let wired = fx.read(PNPM_LOCK).await;
        let spec = wired
            .lines()
            .find_map(|l| l.strip_prefix("      left-pad: "))
            .expect("the consumer's ref is vendored")
            .to_string();
        let first_entry_end = "    dev: false\n\n";
        let with_newdep = wired.replacen(
            first_entry_end,
            &format!("{first_entry_end}{}", newdep(&spec)),
            1,
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &with_newdep)
            .await
            .unwrap();

        fx.record.uuid = NEWER_UUID.to_string();
        let (_, newer, _) = expect_done(fx.vendor(false).await);
        let mut merged = newer.unwrap();
        super::super::state::carry_forward_wiring(&prev, &mut merged);

        let outcome = revert_pnpm_legacy(&merged, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T7_BEFORE_LOCK.replace(
                "  file:consumer:\n",
                &format!("{}  file:consumer:\n", newdep("1.3.0"))
            )
        );
        assert!(!fx
            .root()
            .join(".socket/vendor/npm")
            .join(NEWER_UUID)
            .exists());
    }

    /// A same-name override that is NOT an ownable pin refuses fail-closed.
    #[tokio::test]
    async fn conflicting_override_refuses() {
        let pkg = r#"{
  "name": "x",
  "dependencies": { "left-pad": "1.3.0" },
  "pnpm": { "overrides": { "left-pad": "^1.0.0" } }
}
"#;
        let fx = fixture_with(pkg, T8_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("left-pad"), "{detail}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T8_BEFORE_LOCK,
            "refusal writes nothing"
        );
    }

    // ── fail-closed refusals ──────────────────────────────────────────────

    /// Both grammars' PEER-SUFFIXED packages keys and ALIASED references
    /// refuse before any write (the rekey cannot follow those spellings —
    /// they would dangle).
    #[tokio::test]
    async fn peer_suffixed_and_aliased_spellings_refuse() {
        // v5.4 peer-suffixed key (`_peer` spelling).
        let lock = T7_BEFORE_LOCK.replace("/left-pad/1.3.0:", "/left-pad/1.3.0_react@18.2.0:");
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("_react@18.2.0"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");

        // v6.0 peer-suffixed key (`(peer)` spelling).
        let lock = T8_BEFORE_LOCK.replace("/left-pad@1.3.0:", "/left-pad@1.3.0(react@18.2.0):");
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("(react@18.2.0)"), "{detail}");

        // v5.4 aliased root dep resolving to the SAME version (`npm:` spec
        // records the registry dep path as its value).
        let lock = T7_BEFORE_LOCK.replace(
            "  left-pad-old: /left-pad/1.2.0",
            "  left-pad-old: /left-pad/1.3.0",
        );
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("aliased"), "{detail}");

        // v6.0 aliased root dep, nested grammar.
        let lock = T8_BEFORE_LOCK.replace(
            "    version: /left-pad@1.2.0",
            "    version: /left-pad@1.3.0",
        );
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("aliased"), "{detail}");
    }

    /// No pnpm applies a `name@version` override to a root dependency
    /// declared by a dist-tag or a tarball URL (it intersects the two as
    /// semver ranges), so the rewritten lock fails `pnpm install
    /// --frozen-lockfile` (#2526). Both grammars refuse before any write.
    #[tokio::test]
    async fn a_specifier_pnpm_would_not_override_is_refused() {
        for spec in [
            "latest",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        ] {
            let pkg = T_BEFORE_PKG.replace(
                r#""left-pad": "1.3.0""#,
                &format!(r#""left-pad": "{spec}""#),
            );
            // v5.4: the flat `specifiers:` map.
            let v54 = T7_BEFORE_LOCK.replace(
                "  left-pad: 1.3.0\n  left-pad-old: npm",
                &format!("  left-pad: {spec}\n  left-pad-old: npm"),
            );
            // v6.0: the nested `specifier:` field.
            let v60 = T8_BEFORE_LOCK.replace(
                "  left-pad:\n    specifier: 1.3.0",
                &format!("  left-pad:\n    specifier: {spec}"),
            );
            for (before, lock) in [(T7_BEFORE_LOCK, v54), (T8_BEFORE_LOCK, v60)] {
                assert_ne!(lock, before);
                for dry in [true, false] {
                    let fx = fixture_with(&pkg, &lock).await;
                    let detail =
                        expect_refused(fx.vendor(dry).await, "vendor_lock_entry_unsupported");
                    assert!(detail.contains(spec), "names the specifier: {detail}");
                    assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
                    assert_eq!(fx.read(PACKAGE_JSON).await, pkg, "pkg untouched");
                    assert!(
                        !fx.root().join(".socket/vendor").exists(),
                        "refusal stages nothing"
                    );
                }
            }
        }
    }

    /// Legacy WORKSPACE locks (importers:) have no captured fixtures —
    /// refuse with the pnpm >= 9 upgrade path.
    #[tokio::test]
    async fn legacy_workspace_lock_refuses() {
        let lock = "lockfileVersion: 5.4

importers:

  .:
    specifiers:
      left-pad: 1.3.0
    dependencies:
      left-pad: 1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("WORKSPACE"), "{detail}");
        assert!(detail.contains("pnpm >= 9"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
    }

    /// Divergences N15 on a legacy lock: a CRLF 5.4 lock is wired like its
    /// LF twin (the captured pnpm 7 shape) and stays CRLF; vendoring used to
    /// refuse it. Non-allowlisted lock versions still refuse, with
    /// byte-untouched files, as the v9 backend does (N16, target-specific).
    #[tokio::test]
    async fn crlf_is_wired_and_foreign_versions_refuse() {
        let crlf = T7_BEFORE_LOCK.replace('\n', "\r\n");
        let fx = fixture_with(T_BEFORE_PKG, &crlf).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let wired = fx.expected_lock(T7_AFTER_LOCK).await;
        assert_eq!(fx.read(PNPM_LOCK).await, wired.replace('\n', "\r\n"));
        let outcome = revert_pnpm_legacy(&entry.unwrap(), fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(fx.read(PNPM_LOCK).await, crlf, "CRLF bytes restored");

        // pnpm 6's 5.3 is NOT allowlisted.
        let old = T7_BEFORE_LOCK.replace("lockfileVersion: 5.4", "lockfileVersion: 5.3");
        let fx = fixture_with(T_BEFORE_PKG, &old).await;
        let detail = expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
        assert!(detail.contains("5.3"), "{detail}");

        // A 9.0 lock reaching the legacy backend directly is a router bug —
        // still refused, never mis-spliced.
        let fx = fixture_with(
            T_BEFORE_PKG,
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n",
        )
        .await;
        expect_refused(
            fx.vendor(false).await,
            "vendor_lockfile_version_unsupported",
        );
    }

    /// #935 on a legacy (pnpm 7/8) lock: a `file:` directory dependency
    /// that installs a copy of the vendored release (its key names only the
    /// path; the name is the entry's `name:`, the version the directory's
    /// `package.json`) is named with `vendor_copy_unpatched`, and the
    /// registry entry is still vendored. A copy of another version is not.
    #[tokio::test]
    async fn file_copy_of_the_vendored_release_is_named() {
        let lock = T8_BEFORE_LOCK
            .replace(
                "  left-pad-old:\n",
                "  lp2:\n    specifier: file:forks/left-pad\n    version: file:forks/left-pad\n  left-pad-old:\n",
            )
            .replace(
                "  file:consumer:\n",
                "  file:forks/left-pad:\n    resolution: {directory: forks/left-pad, type: directory}\n    name: left-pad\n    dev: false\n\n  file:consumer:\n",
            );
        for (copy_version, named) in [("1.3.0", true), ("1.2.0", false)] {
            let fx = fixture_with(T_BEFORE_PKG, &lock).await;
            let dir = fx.root().join("forks/left-pad");
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(
                dir.join(PACKAGE_JSON),
                format!(r#"{{"name":"left-pad","version":"{copy_version}"}}"#),
            )
            .await
            .unwrap();
            let (result, _, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{copy_version}: {:?}", result.error);
            let copies: Vec<&VendorWarning> = warnings
                .iter()
                .filter(|w| w.code == "vendor_copy_unpatched")
                .collect();
            assert_eq!(
                copies.len(),
                usize::from(named),
                "{copy_version}: {warnings:?}"
            );
            if named {
                assert!(
                    copies[0].detail.contains("`file:forks/left-pad`"),
                    "{}",
                    copies[0].detail
                );
            }
            assert!(fx
                .read(PNPM_LOCK)
                .await
                .contains("  file:forks/left-pad:\n"));
        }
    }

    /// No packages entry for the target → the not-found refusal, nothing
    /// written.
    #[tokio::test]
    async fn missing_lock_entry_refuses() {
        let lock = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  ms:
    specifier: 2.1.3
    version: 2.1.3

packages:

  /ms@2.1.3:
    resolution: {integrity: sha512-abc==}
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "refusals write nothing"
        );
    }

    // ── moved checkout / stale absolute specifier ─────────────────────────

    /// Re-vendoring a project whose lock still carries ANOTHER machine's
    /// absolute specifier (a moved checkout) heals just that line to the
    /// current root — the stale path parses as ours through the
    /// `.socket/vendor/` anchor.
    #[tokio::test]
    async fn moved_checkout_revendor_heals_the_absolute_specifier() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());

        // Simulate the moved checkout: swap the live absolute root for a
        // foreign machine's path.
        let here = fx.canon_root_str();
        let lock = fx.read(PNPM_LOCK).await;
        let foreign = lock.replace(&here, "/home/other/checkout");
        assert_ne!(lock, foreign, "fixture must embed the absolute root");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &foreign)
            .await
            .unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the heal is a real rewrite, recorded");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            lock,
            "only the specifier line moves back to this machine's root"
        );
    }

    // ── in-use probe ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn entry_in_use_probe_reads_the_packages_keys() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();

        assert_eq!(
            pnpm_legacy_entry_in_use(&entry, fx.root()).await,
            Some(true)
        );

        // Dep removed + re-locked: unused (the overrides declaration alone
        // never counts).
        let relocked = "lockfileVersion: 5.4

overrides:
  left-pad@1.3.0: file:.socket/vendor/npm/1a2b3c4d-5e6f-4a1b-8c2d-0123456789ab/left-pad-1.3.0.tgz

specifiers:
  consumer: file:./consumer

dependencies:
  consumer: file:consumer

packages:

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dev: false
";
        tokio::fs::write(fx.root().join(PNPM_LOCK), relocked)
            .await
            .unwrap();
        assert_eq!(
            pnpm_legacy_entry_in_use(&entry, fx.root()).await,
            Some(false)
        );

        // Unsupported grammar / missing lock: undeterminable, fail-safe.
        tokio::fs::write(fx.root().join(PNPM_LOCK), "lockfileVersion: '9.0'\n")
            .await
            .unwrap();
        assert_eq!(pnpm_legacy_entry_in_use(&entry, fx.root()).await, None);
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        assert_eq!(pnpm_legacy_entry_in_use(&entry, fx.root()).await, None);
    }

    /// A CRLF-converted lock (a Windows autocrlf checkout) must never read
    /// as "provably orphaned" while it still resolves through the artifact
    /// (the unwired-revert guard would delete it): the in-use walk reads
    /// CRLF like LF and answers `Some(true)`.
    #[tokio::test]
    async fn crlf_lock_reads_as_in_use_and_unwired_revert_refuses() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        let crlf = fx.read(PNPM_LOCK).await.replace('\n', "\r\n");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &crlf)
            .await
            .unwrap();

        assert_eq!(
            pnpm_legacy_entry_in_use(&entry, fx.root()).await,
            Some(true),
            "a CRLF lock still consuming the artifact reads as in use"
        );

        // The empty-wiring (repair-reconstructed) revert rides that verdict.
        entry.wiring.clear();
        entry.pnpm = None;
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(!outcome.success, "unwired revert must refuse: {outcome:?}");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_wiring_unknown_revert_blocked"),
            "{:?}",
            outcome.warnings
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact must survive"
        );
    }

    /// A root dep re-resolved since vendoring (`pnpm update` moved it to
    /// 1.3.1) is left alone with a drift warning. Every other fragment is
    /// restored, so nothing resolves through the tarball any more: the
    /// revert removes it instead of keeping the artifact and the ledger
    /// entry for a drift that cannot be undone.
    #[tokio::test]
    async fn revert_finishes_after_the_root_dep_was_re_resolved() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let entry = entry.unwrap();
        let drifted = fx.read(PNPM_LOCK).await.replacen(
            &format!("  left-pad: file:{}\n", fx.rel_tgz()),
            "  left-pad: 1.3.1\n",
            1,
        );
        tokio::fs::write(fx.root().join(PNPM_LOCK), &drifted)
            .await
            .unwrap();

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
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
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_revert_dependency_moved_on"),
            "{:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact, "{:?}", outcome.warnings);
        let lock = fx.read(PNPM_LOCK).await;
        assert!(
            lock.contains("  left-pad: 1.3.1\n"),
            "the re-resolved line is left alone"
        );
        assert!(!lock.contains(&entry.uuid), "{lock}");
        assert!(
            !fx.root().join(fx.rel_tgz()).exists(),
            "an artifact nothing references is removed"
        );
    }

    /// The legacy rebuild drops `deprecated:` whole: a message pnpm wrote
    /// as a block scalar goes with its continuation lines, which used to
    /// stay behind without their key and leave a lock that is not YAML.
    #[tokio::test]
    async fn packages_entry_rebuild_drops_a_multi_line_deprecation_whole() {
        const ONE_LINE: &str = "CoEA==}\n    deprecated: use String.prototype.padStart()\n";
        for (before, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            assert_eq!(before.matches(ONE_LINE).count(), 1, "{tag}");
            let lock = before.replace(
                ONE_LINE,
                "CoEA==}\n    deprecated: |-\n      use String.prototype.padStart()\n      \
                 it is in every engine now\n",
            );
            let fx = fixture_with(T_BEFORE_PKG, &lock).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            let vendored = fx.read(PNPM_LOCK).await;
            assert!(
                !vendored.contains("it is in every engine now"),
                "{tag}: {vendored}"
            );
            assert!(
                vendored.contains("    name: left-pad\n    version: 1.3.0\n    dev: false\n"),
                "{tag}: {vendored}"
            );

            let outcome = revert_pnpm_legacy(&entry.unwrap(), fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert_eq!(fx.read(PNPM_LOCK).await, lock, "{tag}: lock byte-restored");
        }
    }

    /// LIVENESS CONTRACT ([`RevertOutcome::drift_skipped`]): a pair already
    /// back at its pre-vendor state (a `git checkout`, or an earlier partial
    /// revert) is CONVERGED, not drifted — revert must no-op silently and
    /// still remove the artifact, exactly like the v9 backend, instead of
    /// keeping artifact + ledger entry forever behind an "undo the drift"
    /// remediation the reverted state can never satisfy. Both grammars
    /// (covers all four legacy-only revert helpers).
    #[tokio::test]
    async fn converged_pair_revert_is_silent_and_removes_the_artifact() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let fx = fixture_with(T_BEFORE_PKG, before_lock).await;
            let (_, entry, _) = expect_done(fx.vendor(false).await);
            let entry = entry.unwrap();

            // The pair reaches its pre-vendor state while the ledger entry
            // survives (`git checkout pnpm-lock.yaml package.json`).
            tokio::fs::write(fx.root().join(PACKAGE_JSON), T_BEFORE_PKG)
                .await
                .unwrap();
            tokio::fs::write(fx.root().join(PNPM_LOCK), before_lock)
                .await
                .unwrap();

            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{tag}: converged records are silent no-ops, not drift: {:?}",
                outcome.warnings
            );
            assert!(!outcome.kept_artifact, "{tag}");
            assert!(
                !fx.root()
                    .join(format!(".socket/vendor/npm/{UUID}"))
                    .exists(),
                "{tag}: the artifact dir is removed"
            );
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG, "{tag}");
            assert_eq!(fx.read(PNPM_LOCK).await, before_lock, "{tag}");
        }
    }

    /// A wiring failure AFTER `stage_patch_pack` packed the tarball into the
    /// project must unstage the uuid dir ([`done_failure_unstage`]) — plain
    /// `done_failure` leaves an untracked artifact husk with NO ledger entry,
    /// breaking the "a failure leaves the project byte-untouched" contract
    /// (yarn classic/berry precedent). Reachable shape: a non-object `pnpm`
    /// value passes classify's pre-flight (`Value::get` on a string is None)
    /// and errs in `apply_pkg_override`, after the pack.
    #[tokio::test]
    async fn post_pack_wiring_failure_unstages_the_artifact_husk() {
        let pkg_bad_pnpm = r#"{
  "name": "legacy-spike2",
  "version": "0.0.0",
  "private": true,
  "dependencies": {
    "consumer": "file:./consumer",
    "left-pad": "1.3.0",
    "left-pad-old": "npm:left-pad@1.2.0"
  },
  "pnpm": "not-an-object"
}
"#;
        let fx = fixture_with(pkg_bad_pnpm, T7_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(!result.success, "the wiring failure is reported");
        assert!(entry.is_none(), "no ledger entry for a failed wiring");
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "no orphaned artifact husk may remain (nothing tracks it)"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, pkg_bad_pnpm);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);

        // A same-uuid re-vendor's PRE-EXISTING dir must survive the failure
        // (live wiring may still reference it).
        let fx2 = fixture_with(pkg_bad_pnpm, T7_BEFORE_LOCK).await;
        let uuid_dir = fx2.root().join(format!(".socket/vendor/npm/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        let (result, entry, _) = expect_done(fx2.vendor(false).await);
        assert!(!result.success);
        assert!(entry.is_none());
        assert!(
            uuid_dir.exists(),
            "a pre-existing uuid dir is never unstaged"
        );
    }

    /// `keep_artifact` (rollback/remove --preserve-state) never deletes the
    /// artifact, so the empty-wiring refusal that exists only to protect the
    /// deletion must be SKIPPED (its own documented contract): a
    /// repair-reconstructed entry over a still-wired lock preserve-state
    /// reverts as a clean no-op instead of a hard per-entry failure.
    #[tokio::test]
    async fn empty_wiring_preserve_state_revert_skips_the_deletion_guard() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        let mut entry = entry.unwrap();
        entry.wiring.clear();
        entry.pnpm = None;
        let lock_wired = fx.read(PNPM_LOCK).await;

        let opts = RevertOpts {
            dry_run: false,
            keep_artifact: true,
        };
        let outcome = revert_pnpm_legacy_opts(&entry, fx.root(), opts).await;
        assert!(
            outcome.success,
            "a preserve-state revert performs no deletion, so nothing needs guarding: {:?} {:?}",
            outcome.error, outcome.warnings
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact stays (preserve-state)"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, lock_wired, "lock untouched");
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
    /// waiting for a writer that never comes. package.json is the FIRST open
    /// in the legacy vendor flow, and revert's lock/package.json reads are
    /// the first opens of theirs. Same `open_regular_file` guard class as
    /// the v9 backend and the other vendor siblings.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_pair_files_fail_fast_instead_of_wedging_vendor_and_revert() {
        // Vendor half A: package.json is a FIFO.
        let fxa = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fxa.root().join(PACKAGE_JSON))
            .await
            .unwrap();
        mkfifo(&fxa.root().join(PACKAGE_JSON));

        // Vendor half B: pnpm-lock.yaml is a FIFO.
        let fxb = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fxb.root().join(PNPM_LOCK))
            .await
            .unwrap();
        mkfifo(&fxb.root().join(PNPM_LOCK));

        // Revert halves: vendor normally first, then swap one pair file for
        // a FIFO before reverting (probing the in-use scan on the FIFO lock
        // too).
        let fxc = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (_, entry_c, _) = expect_done(fxc.vendor(false).await);
        let entry_c = entry_c.unwrap();
        tokio::fs::remove_file(fxc.root().join(PNPM_LOCK))
            .await
            .unwrap();
        mkfifo(&fxc.root().join(PNPM_LOCK));

        let fxd = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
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
                pnpm_legacy_entry_in_use(&entry_c, fxc.root()).await,
                revert_pnpm_legacy(&entry_c, fxc.root(), false).await,
                revert_pnpm_legacy(&entry_d, fxd.root(), false).await,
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
                fxb.root().join(PNPM_LOCK),
                fxc.root().join(PNPM_LOCK),
                fxd.root().join(PACKAGE_JSON),
            ] {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path);
            }
            panic!("legacy pnpm pair-file reads must fail fast on FIFOs");
        };
        let detail = expect_refused(vendored_a, "vendor_lockfile_missing");
        assert!(detail.contains(PACKAGE_JSON), "{detail}");
        let detail = expect_refused(vendored_b, "vendor_lockfile_missing");
        assert!(detail.contains(PNPM_LOCK), "{detail}");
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

    // ── revert drift/degradation matrices, dry run,
    //    pre-flight refusal variants, and write-failure paths ──────────────

    /// A foreign checkout root every drift fixture below pretends the lock
    /// was vendored under.
    const FOREIGN_ROOT: &str = "/home/other/checkout";

    /// Vendor `lock` under the standard package.json and hand back the
    /// fixture plus its ledger entry — the shared setup of the matrices
    /// below.
    async fn vendored(lock: &str) -> (Fixture, VendorEntry) {
        let fx = fixture_with(T_BEFORE_PKG, lock).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        (fx, entry.expect("success carries a ledger entry"))
    }

    /// Re-write both pair files (the wired snapshots) between sub-cases.
    async fn rewire(fx: &Fixture, pkg: &str, lock: &str) {
        tokio::fs::write(fx.root().join(PACKAGE_JSON), pkg)
            .await
            .unwrap();
        tokio::fs::write(fx.root().join(PNPM_LOCK), lock)
            .await
            .unwrap();
    }

    /// Revert and assert the drift-keep contract: success, exactly
    /// `drifted_count` `vendor_lock_entry_drifted` warnings (one containing
    /// `want`), and the artifact kept on disk.
    async fn assert_drift_keep(
        fx: &Fixture,
        entry: &VendorEntry,
        want: &str,
        drifted_count: usize,
    ) {
        let outcome = revert_pnpm_legacy(entry, fx.root(), false).await;
        assert!(outcome.success, "{want}: {:?}", outcome.error);
        let drifted: Vec<&VendorWarning> = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .collect();
        assert_eq!(
            drifted.len(),
            drifted_count,
            "{want}: {:?}",
            outcome.warnings
        );
        assert!(
            drifted.iter().any(|w| w.detail.contains(want)),
            "expected a drifted warning containing `{want}`: {:?}",
            outcome.warnings
        );
        assert!(
            outcome.kept_artifact,
            "{want}: a drift-skip must keep the artifact"
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "{want}: the artifact must survive a drift-keep revert"
        );
    }

    /// Revert and assert the #665 removed-entry contract: success, no
    /// drift, one `vendor_lock_entry_removed` warning containing `want`,
    /// and the artifact kept exactly while the lock still resolves through
    /// it (`still_referenced`). A removed artifact is put back afterwards
    /// so the caller's next matrix case starts from the vendored state.
    async fn assert_removed(fx: &Fixture, entry: &VendorEntry, want: &str, still_referenced: bool) {
        let uuid_dir = fx.root().join(fx.rel_tgz()).parent().unwrap().to_path_buf();
        let mut saved = Vec::new();
        for file in std::fs::read_dir(&uuid_dir).unwrap() {
            let path = file.unwrap().path();
            saved.push((path.clone(), std::fs::read(&path).unwrap()));
        }

        let outcome = revert_pnpm_legacy(entry, fx.root(), false).await;
        assert!(outcome.success, "{want}: {:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{want}: {:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_removed" && w.detail.contains(want)),
            "expected a removed warning containing `{want}`: {:?}",
            outcome.warnings
        );
        assert_eq!(
            outcome.kept_artifact, still_referenced,
            "{want}: {:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.root().join(fx.rel_tgz()).exists(),
            still_referenced,
            "{want}: the artifact goes once nothing resolves through it"
        );

        std::fs::create_dir_all(&uuid_dir).unwrap();
        for (path, bytes) in saved {
            std::fs::write(path, bytes).unwrap();
        }
    }

    /// Revert and assert the moved-on contract: one drift warning (containing
    /// `want`) for a fragment re-resolved elsewhere, nothing left resolving
    /// through the artifact, so it is removed and the outcome says why. The
    /// artifact is put back for the next sub-case.
    async fn assert_moved_on(fx: &Fixture, entry: &VendorEntry, want: &str) {
        let uuid_dir = fx.root().join(fx.rel_tgz()).parent().unwrap().to_path_buf();
        let mut saved = Vec::new();
        for file in std::fs::read_dir(&uuid_dir).unwrap() {
            let path = file.unwrap().path();
            saved.push((path.clone(), std::fs::read(&path).unwrap()));
        }

        let outcome = revert_pnpm_legacy(entry, fx.root(), false).await;
        assert!(outcome.success, "{want}: {:?}", outcome.error);
        let drifted: Vec<&VendorWarning> = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .collect();
        assert_eq!(drifted.len(), 1, "{want}: {:?}", outcome.warnings);
        assert!(drifted[0].detail.contains(want), "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_revert_dependency_moved_on"),
            "{want}: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact, "{want}: {:?}", outcome.warnings);
        assert!(
            !fx.root().join(fx.rel_tgz()).exists(),
            "{want}: the artifact goes once nothing resolves through it"
        );

        std::fs::create_dir_all(&uuid_dir).unwrap();
        for (path, bytes) in saved {
            std::fs::write(path, bytes).unwrap();
        }
    }

    /// A dry run previews and records NOTHING through the legacy entry
    /// point, and a missing patch-target file fails the vendor before any
    /// pack — both land in the `staged == None` early return with the
    /// project byte-untouched.
    #[tokio::test]
    async fn dry_run_and_missing_target_file_write_nothing() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let (result, entry, _) = expect_done(fx.vendor(true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "a dry run records nothing");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "a dry run packs nothing"
        );

        // The patch target is gone from the installed package: the staged
        // apply fails closed (no --force) and nothing is packed or wired.
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.installed().join("index.js"))
            .await
            .unwrap();
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert!(fx.root().join(fx.rel_tgz()).is_file());
        assert!(
            !fx.installed().join("index.js").exists(),
            "installed bytes are untouched"
        );
    }

    /// A patch that rewrites the package's own package.json surfaces the
    /// `vendor_dep_manifest_stale` caveat (the lock's dependency mirrors
    /// were preserved verbatim).
    #[tokio::test]
    async fn patch_rewriting_the_package_manifest_warns_dep_manifest_stale() {
        const ORIG_MANIFEST: &[u8] = br#"{"name":"left-pad","version":"1.3.0"}"#;
        const PATCHED_MANIFEST: &[u8] =
            br#"{"name":"left-pad","version":"1.3.0","sideEffects":false}"#;
        let mut fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let after_hash = compute_git_sha256_from_bytes(PATCHED_MANIFEST);
        tokio::fs::write(
            fx.root().join(".socket/blobs").join(&after_hash),
            PATCHED_MANIFEST,
        )
        .await
        .unwrap();
        fx.record.files.insert(
            "package/package.json".to_string(),
            PatchFileInfo {
                before_hash: compute_git_sha256_from_bytes(ORIG_MANIFEST),
                after_hash,
                mode: None,
            },
        );

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the wiring itself succeeds");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_dep_manifest_stale"),
            "{warnings:?}"
        );
    }

    /// #920: the `package.json` advisory is emitted once, by the run that
    /// wires — an in-sync re-run of a manifest-rewriting patch is a quiet
    /// AlreadyPatched.
    #[tokio::test]
    async fn manifest_rewriting_rerun_is_in_sync_without_the_manifest_warning() {
        let mut fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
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

    /// A non-object package.json refuses before any write.
    #[tokio::test]
    async fn non_object_package_json_refuses() {
        let fx = fixture_with("[]", T7_BEFORE_LOCK).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_pkg_json_unsupported");
        assert!(detail.contains("not a JSON object"), "{detail}");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T7_BEFORE_LOCK,
            "refusal writes nothing"
        );
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// LOCK-side override conflicts (the desynced-pair shapes) refuse: a
    /// foreign pinned value for our exact key, and a key spelling that does
    /// not match package.json's.
    #[tokio::test]
    async fn lock_side_override_conflicts_refuse() {
        // The lock already pins our key to something else entirely.
        let lock = T8_BEFORE_LOCK.replace(
            "\n\ndependencies:",
            "\n\noverrides:\n  left-pad@1.3.0: 2.0.0\n\ndependencies:",
        );
        assert_ne!(lock, T8_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("vendoring would fight it"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);

        // The lock's override key disagrees with package.json's canonical
        // spelling (package.json has NO override, so ours is `name@version`).
        let lock = T8_BEFORE_LOCK.replace(
            "\n\ndependencies:",
            "\n\noverrides:\n  left-pad: 1.3.0\n\ndependencies:",
        );
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_override_conflict");
        assert!(detail.contains("does not match"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
    }

    /// A legacy lock with NO packages: section refuses through the
    /// not-found path (the refs guard's no-packages edge included).
    #[tokio::test]
    async fn no_packages_section_refuses_not_found() {
        let lock =
            "lockfileVersion: 5.4\n\nspecifiers:\n  left-pad: 1.3.0\n\ndependencies:\n  left-pad: 1.3.0\n";
        let fx = fixture_with(T_BEFORE_PKG, lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_not_found");
        assert!(detail.contains("left-pad@1.3.0"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");
    }

    /// The remaining unsupported reference spellings refuse fail-closed:
    /// peer-suffixed ROOT dependency values (both grammars) and aliased /
    /// peer-suffixed dep references inside a packages block's dep map.
    #[tokio::test]
    async fn peer_suffixed_root_deps_and_pkg_dep_refs_refuse() {
        // v5.4 peer-suffixed ROOT dependency value.
        let lock = T7_BEFORE_LOCK.replace(
            "dependencies:\n  consumer: file:consumer\n  left-pad: 1.3.0\n",
            "dependencies:\n  consumer: file:consumer\n  left-pad: 1.3.0_react@18.2.0\n",
        );
        assert_ne!(lock, T7_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("peer-suffixed root dependency"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");

        // v6.0 peer-suffixed ROOT dependency (nested version: field).
        let lock = T8_BEFORE_LOCK.replace(
            "  left-pad:\n    specifier: 1.3.0\n    version: 1.3.0\n",
            "  left-pad:\n    specifier: 1.3.0\n    version: 1.3.0(react@18.2.0)\n",
        );
        assert_ne!(lock, T8_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("peer-suffixed root dependency"), "{detail}");

        // v5.4 ALIASED dep reference inside the consumer's dep map.
        let lock = T7_BEFORE_LOCK.replace(
            "    dependencies:\n      left-pad: 1.3.0\n",
            "    dependencies:\n      left-pad: 1.3.0\n      left-pad-x: /left-pad/1.3.0\n",
        );
        assert_ne!(lock, T7_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(detail.contains("aliased dependency reference"), "{detail}");
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "refusal writes nothing");

        // v5.4 peer-suffixed dep reference inside the consumer's dep map.
        let lock = T7_BEFORE_LOCK.replace(
            "    dependencies:\n      left-pad: 1.3.0\n",
            "    dependencies:\n      left-pad: 1.3.0_react@18.2.0\n",
        );
        assert_ne!(lock, T7_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &lock).await;
        let detail = expect_refused(fx.vendor(false).await, "vendor_lock_entry_unsupported");
        assert!(
            detail.contains("peer-suffixed dependency reference"),
            "{detail}"
        );
    }

    /// A second override entering a lock that ALREADY carries an overrides:
    /// section is APPENDED after the last entry — no duplicate section — and
    /// revert removes only our line, keeping the user's.
    #[tokio::test]
    async fn existing_overrides_section_appends_without_duplicating_and_reverts() {
        let before = T8_BEFORE_LOCK.replace(
            "\n\ndependencies:",
            "\n\noverrides:\n  other-pkg: 2.0.0\n\ndependencies:",
        );
        assert_ne!(before, T8_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &before).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let lock = fx.read(PNPM_LOCK).await;
        assert_eq!(
            lock.matches("overrides:").count(),
            1,
            "no duplicate overrides section:\n{lock}"
        );
        assert!(
            lock.contains(&format!(
                "\noverrides:\n  other-pkg: 2.0.0\n  left-pad@1.3.0: file:{}\n\ndependencies:",
                fx.rel_tgz()
            )),
            "ours is appended after the existing entry:\n{lock}"
        );
        let rec = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_OVERRIDES)
            .unwrap();
        assert_eq!(rec.action, WiringAction::Added);
        assert!(rec.original.is_none());

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            before,
            "only our line is removed; the user's section survives"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
    }

    /// A root dependency resolved to a DIFFERENT version of the target
    /// package is left byte-untouched in both grammars: no root-dep /
    /// specifier records, no absolute path, no portability warning — only
    /// the transitive consumer's 1.3.0 resolution is rewired.
    #[tokio::test]
    async fn other_version_root_dep_left_byte_untouched_both_grammars() {
        let lock54 = "lockfileVersion: 5.4

specifiers:
  consumer: file:./consumer
  left-pad: 1.2.0

dependencies:
  consumer: file:consumer
  left-pad: 1.2.0

packages:

  /left-pad/1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    dev: false

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    dependencies:
      left-pad: 1.3.0
    dev: false
";
        let lock60 = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  consumer:
    specifier: file:./consumer
    version: file:consumer
  left-pad:
    specifier: 1.2.0
    version: 1.2.0

packages:

  /left-pad@1.2.0:
    resolution: {integrity: sha512-OQadpCyFCT/VLniZQgym8d3/ofIJtuZyw2ibsVeIUOexKgW/osn8+mMFJbwGMPeDC4GnLzD8q115WPCDx4YRWg==}
    dev: false

  /left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    dependencies:
      left-pad: 1.3.0
    dev: false
";
        for (lock, reg_130, untouched, tag) in [
            (
                lock54,
                "\n  /left-pad/1.3.0:",
                "\ndependencies:\n  consumer: file:consumer\n  left-pad: 1.2.0\n",
                "5.4",
            ),
            (
                lock60,
                "\n  /left-pad@1.3.0:",
                "\n  left-pad:\n    specifier: 1.2.0\n    version: 1.2.0\n",
                "6.0",
            ),
        ] {
            let fx = fixture_with(T_BEFORE_PKG, lock).await;
            let (result, entry, warnings) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{tag}: {:?}", result.error);
            let entry = entry.unwrap();
            let after = fx.read(PNPM_LOCK).await;

            assert!(
                after.contains(untouched),
                "{tag}: root dep untouched:\n{after}"
            );
            assert!(
                !after.contains(&fx.canon_root_str()),
                "{tag}: no machine path may be written:\n{after}"
            );
            assert!(
                !warnings
                    .iter()
                    .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
                "{tag}: {warnings:?}"
            );
            let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
            assert!(
                !kinds.contains(&KIND_LOCK_ROOT_DEP)
                    && !kinds.contains(&KIND_LOCK_SPECIFIER)
                    && !kinds.contains(&KIND_LOCK_ROOT_DEP_PAIR),
                "{tag}: no root-surface records: {kinds:?}"
            );
            assert!(
                !after.contains(reg_130),
                "{tag}: the 1.3.0 entry is rekeyed:\n{after}"
            );
            assert!(
                after.contains("1.2.0:"),
                "{tag}: the sibling version's entry survives:\n{after}"
            );
        }
    }

    /// v6.0 twin of the moved-checkout heal: the was_ours pair rewrite
    /// records NO original (a stale-ours value is never a user value) and
    /// heals only the specifier line back to this machine's root.
    #[tokio::test]
    async fn v60_moved_checkout_revendor_heals_and_records_no_original() {
        let fx = fixture_with(T_BEFORE_PKG, T8_BEFORE_LOCK).await;
        let (_, entry, _) = expect_done(fx.vendor(false).await);
        assert!(entry.is_some());
        let here = fx.canon_root_str();
        let lock = fx.read(PNPM_LOCK).await;
        let foreign = lock.replace(&here, FOREIGN_ROOT);
        assert_ne!(lock, foreign, "fixture must embed the absolute root");
        tokio::fs::write(fx.root().join(PNPM_LOCK), &foreign)
            .await
            .unwrap();

        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("the heal is a real rewrite, recorded");
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            lock,
            "only the specifier line moves back to this machine's root"
        );
        let pair = entry
            .wiring
            .iter()
            .find(|r| r.kind == KIND_LOCK_ROOT_DEP_PAIR)
            .expect("the pair rewrite is recorded");
        assert!(
            pair.original.is_none(),
            "a stale-ours pair records no original: {:?}",
            pair.original
        );
    }

    /// Everything-else-verbatim: a nested dependencies: map inside the
    /// TARGET block survives the rekey byte-for-byte, and revert restores
    /// the whole custom lock byte-identically.
    #[tokio::test]
    async fn nested_target_block_dependencies_pass_through_verbatim() {
        let before = T7_BEFORE_LOCK.replace(
            "    deprecated: use String.prototype.padStart()\n    dev: false\n\n  file:consumer:",
            "    deprecated: use String.prototype.padStart()\n    dependencies:\n      ms: 2.1.3\n    dev: false\n\n  /ms/2.1.3:\n    resolution: {integrity: sha512-mszip==}\n    dev: false\n\n  file:consumer:",
        );
        assert_ne!(before, T7_BEFORE_LOCK);
        let fx = fixture_with(T_BEFORE_PKG, &before).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let after = fx.read(PNPM_LOCK).await;
        let expected_block = format!(
            "  file:{tgz}:\n    resolution: {{integrity: {integrity}, tarball: file:{tgz}}}\n    name: left-pad\n    version: 1.3.0\n    dependencies:\n      ms: 2.1.3\n    dev: false\n",
            tgz = fx.rel_tgz(),
            integrity = fx.actual_integrity().await,
        );
        assert!(
            after.contains(&expected_block),
            "the nested dep map rides the rekey verbatim:\n{after}"
        );
        assert!(
            after.contains("\n  /ms/2.1.3:\n"),
            "the nested dep's own entry is untouched:\n{after}"
        );

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, before, "lock byte-restored");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
    }

    /// Both reachable `edit_packages` failures — a half-edited lock carrying
    /// BOTH key spellings, and a target entry with no resolution: line —
    /// fail the vendor AFTER packing with the project byte-untouched and no
    /// artifact husk left behind.
    #[tokio::test]
    async fn half_edited_and_missing_resolution_locks_fail_post_pack_without_a_husk() {
        // (a) BOTH the registry key and an ours-keyed file: entry.
        let ours_block = format!(
            "  file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:\n    resolution: {{integrity: {SPIKE_INTEGRITY}, tarball: file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz}}\n    name: left-pad\n    version: 1.3.0\n    dev: false\n\n"
        );
        let both =
            T7_BEFORE_LOCK.replace("  file:consumer:", &format!("{ours_block}  file:consumer:"));
        assert_ne!(both, T7_BEFORE_LOCK);
        // (b) the registry entry has no resolution: line.
        let no_resolution = T7_BEFORE_LOCK.replace(
            "  /left-pad/1.3.0:\n    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}\n",
            "  /left-pad/1.3.0:\n",
        );
        assert_ne!(no_resolution, T7_BEFORE_LOCK);

        for (lock, want) in [(both, "BOTH"), (no_resolution, "no resolution line")] {
            let fx = fixture_with(T_BEFORE_PKG, &lock).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(!result.success, "{want}: the surgery failure is reported");
            assert!(
                result.error.as_deref().unwrap_or("").contains(want),
                "{want}: {:?}",
                result.error
            );
            assert!(entry.is_none(), "{want}: no ledger entry");
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG, "{want}");
            assert_eq!(fx.read(PNPM_LOCK).await, lock, "{want}: lock untouched");
            assert!(
                !fx.root().join(".socket/vendor").exists(),
                "{want}: no orphaned artifact husk may remain"
            );
        }
    }

    /// `--preserve-state` over a NORMAL wired entry: the pair is restored
    /// byte-identically while the artifact dir and tarball survive — and
    /// `kept_artifact` stays false (reserved for drift-keeps).
    #[tokio::test]
    async fn preserve_state_revert_restores_pair_and_keeps_artifact() {
        for (before_lock, tag) in [(T7_BEFORE_LOCK, "5.4"), (T8_BEFORE_LOCK, "6.0")] {
            let (fx, entry) = vendored(before_lock).await;
            let outcome = revert_pnpm_legacy_opts(
                &entry,
                fx.root(),
                RevertOpts {
                    dry_run: false,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(outcome.success, "{tag}: {:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{tag}: {:?}", outcome.warnings);
            assert!(
                !outcome.kept_artifact,
                "{tag}: kept_artifact is reserved for drift-keeps"
            );
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG, "{tag}");
            assert_eq!(fx.read(PNPM_LOCK).await, before_lock, "{tag}");
            assert!(
                fx.root().join(fx.rel_tgz()).exists(),
                "{tag}: the artifact survives a preserve-state revert"
            );
        }
    }

    /// The uuid-anchored ours fallback: values rewritten to ANOTHER
    /// checkout's absolute spelling of OUR artifact (same uuid) are still
    /// ours — revert restores the recorded originals silently in both
    /// grammars instead of flagging drift.
    #[tokio::test]
    async fn foreign_absolute_ours_values_restore_via_the_uuid_anchor() {
        // v5.4: specifier (via the root swap) + flat root dep + consumer ref.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let rel = fx.rel_tgz();
        let here = fx.canon_root_str();
        let wired = fx.read(PNPM_LOCK).await;
        let tampered = wired
            .replace(&here, FOREIGN_ROOT)
            .replace(
                &format!("\n  left-pad: file:{rel}\n"),
                &format!("\n  left-pad: file:{FOREIGN_ROOT}/{rel}\n"),
            )
            .replace(
                &format!("\n      left-pad: file:{rel}\n"),
                &format!("\n      left-pad: file:{FOREIGN_ROOT}/{rel}\n"),
            );
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "foreign ours values are not drift: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T7_BEFORE_LOCK,
            "lock byte-restored"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the artifact dir is removed"
        );

        // v6.0: nested pair version + consumer ref.
        let (fx, entry) = vendored(T8_BEFORE_LOCK).await;
        let rel = fx.rel_tgz();
        let here = fx.canon_root_str();
        let wired = fx.read(PNPM_LOCK).await;
        let tampered = wired
            .replace(&here, FOREIGN_ROOT)
            .replace(
                &format!("\n    version: file:{rel}\n"),
                &format!("\n    version: file:{FOREIGN_ROOT}/{rel}\n"),
            )
            .replace(
                &format!("\n      left-pad: file:{rel}\n"),
                &format!("\n      left-pad: file:{FOREIGN_ROOT}/{rel}\n"),
            );
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "foreign ours values are not drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T8_BEFORE_LOCK,
            "lock byte-restored"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
    }

    /// v5.4 drift matrix: third-party re-resolutions are left alone with ONE
    /// precise warning each; vanished sections warn and keep; a vanished
    /// fragment warns as removed (#665). A re-resolved or vanished fragment
    /// has nothing left to restore, so the artifact goes once nothing
    /// resolves through it.
    #[tokio::test]
    async fn reresolved_and_vanished_fragments_drift_keep_v54() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let rel = fx.rel_tgz();
        let here = fx.canon_root_str();
        let wired_pkg = fx.read(PACKAGE_JSON).await;
        let wired = fx.read(PNPM_LOCK).await;

        // (a) root dep re-resolved by the user.
        let dep_line = format!("\n  left-pad: file:{rel}\n");
        let tampered = wired.replace(&dep_line, "\n  left-pad: 2.0.0\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_moved_on(
            &fx,
            &entry,
            "dependencies entry `left-pad` was re-resolved since vendoring (2.0.0)",
        )
        .await;
        assert!(
            fx.read(PNPM_LOCK).await.contains("\n  left-pad: 2.0.0\n"),
            "the re-resolved value stays"
        );
        rewire(&fx, &wired_pkg, &wired).await;

        // (b) the specifiers line vanished.
        let spec_line = format!("\n  left-pad: file:{here}/{rel}\n");
        let tampered = wired.replace(&spec_line, "\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_removed(
            &fx,
            &entry,
            "specifiers entry `left-pad` no longer exists",
            false,
        )
        .await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (c) the consumer's dep ref re-resolved.
        let ref_line = format!("\n      left-pad: file:{rel}\n");
        let tampered = wired.replace(&ref_line, "\n      left-pad: 2.0.0\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_moved_on(
            &fx,
            &entry,
            "dep ref `file:consumer|left-pad` was re-resolved since vendoring (2.0.0)",
        )
        .await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (d) the consumer's dep ref vanished.
        let tampered = wired.replace(&ref_line, "\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_removed(
            &fx,
            &entry,
            "dep ref `file:consumer|left-pad` no longer exists",
            false,
        )
        .await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (e) our rekeyed packages block vanished (user re-locked).
        let i = wired.find(&format!("\n\n  file:{rel}:")).unwrap();
        let j = wired.find("\n\n  file:consumer:").unwrap();
        assert!(i < j);
        let tampered = format!("{}{}", &wired[..i], &wired[j..]);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        let want_block_gone = format!("packages entry `file:{rel}` no longer exists");
        assert_removed(&fx, &entry, &want_block_gone, false).await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (f) the whole specifiers section is gone.
        let i = wired.find("specifiers:\n").unwrap();
        let j = wired.find("\ndependencies:\n").unwrap();
        let tampered = format!("{}{}", &wired[..i], &wired[j + 1..]);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_drift_keep(&fx, &entry, "specifiers section is gone", 1).await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (g) the whole packages section is gone: BOTH the packages block
        // and the consumer dep-ref records warn.
        let i = wired.find("\npackages:").unwrap();
        let tampered = wired[..i + 1].to_string();
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_drift_keep(&fx, &entry, "packages section is gone", 2).await;
    }

    /// v6.0 pair matrix: re-resolved / vanished pair fields and tampered
    /// pair records all warn precisely and keep the artifact.
    #[tokio::test]
    async fn pair_record_drift_and_malformed_matrix_v60() {
        let (fx, entry) = vendored(T8_BEFORE_LOCK).await;
        let rel = fx.rel_tgz();
        let wired_pkg = fx.read(PACKAGE_JSON).await;
        let wired = fx.read(PNPM_LOCK).await;

        // (a) the version: field re-resolved by the user.
        let ver_line = format!("\n    version: file:{rel}\n");
        let tampered = wired.replace(&ver_line, "\n    version: 2.0.0\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_drift_keep(&fx, &entry, "re-resolved since vendoring (2.0.0)", 1).await;
        assert!(
            fx.read(PNPM_LOCK).await.contains("\n    version: 2.0.0\n"),
            "the re-resolved field stays"
        );
        rewire(&fx, &wired_pkg, &wired).await;

        // (b) the version: field vanished — the pair entry is unreadable.
        let tampered = wired.replace(&ver_line, "\n");
        assert_ne!(tampered, wired);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        // The surviving `specifier:` line still names the artifact, so it
        // is kept.
        assert_removed(
            &fx,
            &entry,
            "root dep `dependencies|left-pad` no longer exists",
            true,
        )
        .await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (c) the whole root dependencies section is gone.
        let i = wired.find("\ndependencies:\n").unwrap();
        let j = wired.find("\npackages:").unwrap();
        let tampered = format!("{}{}", &wired[..i], &wired[j..]);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered)
            .await
            .unwrap();
        assert_drift_keep(&fx, &entry, "dependencies section is gone", 1).await;
        rewire(&fx, &wired_pkg, &wired).await;

        // (d–f) tampered pair records over an intact wired lock.
        type Mutate = fn(&mut WiringRecord);
        let cases: [(Mutate, &str); 3] = [
            (
                |r| r.key = Some("no-pipe".to_string()),
                "malformed root-dep key `no-pipe`",
            ),
            (|r| r.original = None, "no recorded pre-vendor original"),
            (
                |r| r.original = Some(serde_json::json!({})),
                "original is malformed",
            ),
        ];
        for (mutate, want) in cases {
            let mut tampered = entry.clone();
            let rec = tampered
                .wiring
                .iter_mut()
                .find(|r| r.kind == KIND_LOCK_ROOT_DEP_PAIR)
                .unwrap();
            mutate(rec);
            assert_drift_keep(&fx, &tampered, want, 1).await;
            rewire(&fx, &wired_pkg, &wired).await;
        }
    }

    /// Tampered/malformed wiring records (a corrupted state.json) each warn
    /// once, leave their fragment alone, and keep the artifact — the
    /// fail-closed left-alone contract for every v5.4 record kind.
    #[tokio::test]
    async fn malformed_wiring_records_warn_and_keep_the_artifact_v54() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let wired_pkg = fx.read(PACKAGE_JSON).await;
        let wired_lock = fx.read(PNPM_LOCK).await;

        type Mutate = fn(&mut WiringRecord);
        let cases: [(&str, Mutate, &str); 9] = [
            (KIND_LOCK_ROOT_DEP, |r| r.key = None, "has no key"),
            (
                KIND_LOCK_ROOT_DEP,
                |r| r.key = Some("no-pipe".to_string()),
                "malformed root-dep key `no-pipe`",
            ),
            (
                KIND_LOCK_ROOT_DEP,
                |r| r.kind = "bogus_kind".to_string(),
                "unknown wiring kind `bogus_kind`",
            ),
            (
                KIND_LOCK_SPECIFIER,
                |r| r.original = None,
                "no recorded pre-vendor original",
            ),
            (KIND_LOCK_PACKAGE, |r| r.new = None, "has no `new` fragment"),
            (
                KIND_LOCK_PACKAGE,
                |r| r.new = Some(serde_json::json!(["garbage"])),
                "has a malformed fragment",
            ),
            (
                KIND_LOCK_PACKAGE,
                |r| r.original = None,
                "no recorded pre-vendor original",
            ),
            (
                KIND_LOCK_PACKAGE,
                |r| r.original = Some(serde_json::json!(["garbage"])),
                "original is malformed",
            ),
            (
                KIND_LOCK_PKG_DEP_REF,
                |r| r.key = Some("no-pipe".to_string()),
                "malformed dep-ref key `no-pipe`",
            ),
        ];
        for (kind, mutate, want) in cases {
            let mut tampered = entry.clone();
            let rec = tampered
                .wiring
                .iter_mut()
                .find(|r| r.kind == kind)
                .unwrap_or_else(|| panic!("no {kind} record"));
            mutate(rec);
            assert_drift_keep(&fx, &tampered, want, 1).await;
            rewire(&fx, &wired_pkg, &wired_lock).await;
        }
    }

    /// A dep-ref record that lost its original is the one tampered record
    /// that is not left alone: with the entry's other records intact the
    /// registry entry comes back, and the reference goes back with it, as
    /// one no record names does. Nothing then needs the artifact.
    #[tokio::test]
    async fn a_dep_ref_record_with_no_original_goes_back_with_the_entry_v54() {
        let (fx, mut entry) = vendored(T7_BEFORE_LOCK).await;
        let rec = entry
            .wiring
            .iter_mut()
            .find(|r| r.kind == KIND_LOCK_PKG_DEP_REF)
            .unwrap();
        rec.original = None;
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
        assert!(!fx.root().join(fx.rel_tgz()).exists());
    }

    /// SECURITY + allowlist guards: a path-traversal-shaped uuid refuses
    /// before touching anything, and a wiring record naming a
    /// non-allowlisted file is warned about and skipped — the file is never
    /// created.
    #[tokio::test]
    async fn revert_refuses_a_tampered_uuid_and_skips_non_allowlisted_files() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let wired_pkg = fx.read(PACKAGE_JSON).await;
        let wired_lock = fx.read(PNPM_LOCK).await;

        // (a) tampered state.json uuid.
        let mut evil = entry.clone();
        evil.uuid = "../../evil".to_string();
        let outcome = revert_pnpm_legacy(&evil, fx.root(), false).await;
        assert!(!outcome.success, "a tampered uuid must refuse");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("not a canonical patch uuid"),
            "{:?}",
            outcome.error
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, wired_pkg, "nothing touched");
        assert_eq!(fx.read(PNPM_LOCK).await, wired_lock, "nothing touched");
        assert!(fx.root().join(fx.rel_tgz()).exists());

        // (b) a wiring record for a file legacy never writes (a misflavored
        // v9 entry / tampered ledger): warned, skipped, never edited — and
        // the skip is a drift-keep.
        let spec = format!("file:{}", entry.artifact.path);
        let workspace = format!("packages:\n  - '.'\n\noverrides:\n  left-pad@1.3.0: {spec}\n");
        std::fs::write(fx.root().join("pnpm-workspace.yaml"), &workspace).unwrap();
        let mut misflavored = entry.clone();
        misflavored.pnpm.as_mut().unwrap().created_workspace_file = true;
        misflavored.wiring.push(WiringRecord {
            file: "pnpm-workspace.yaml".to_string(),
            kind: "pnpm_ws_override".to_string(),
            action: WiringAction::Added,
            key: Some("left-pad@1.3.0".to_string()),
            original: None,
            new: Some(Value::String(spec)),
        });
        let outcome = revert_pnpm_legacy(&misflavored, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"
                    && w.detail.contains("non-allowlisted")
                    && w.detail.contains("pnpm-workspace.yaml")),
            "{:?}",
            outcome.warnings
        );
        assert!(
            outcome.kept_artifact,
            "an allowlist skip keeps the artifact"
        );
        assert_eq!(fx.read("pnpm-workspace.yaml").await, workspace);
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            T_BEFORE_PKG,
            "the allowlisted records still restore"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
    }

    /// Revert resilience across degraded pair files: a missing lock warns
    /// and still restores package.json, a missing package.json warns and
    /// still restores the lock (both then remove the artifact), and a
    /// non-object package.json hard-fails before any write.
    #[tokio::test]
    async fn revert_survives_missing_pair_files_and_fails_on_a_non_object_package_json() {
        // (a) missing lock.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing" && w.detail.contains(PNPM_LOCK)),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            T_BEFORE_PKG,
            "package.json is still restored"
        );
        assert!(!fx.root().join(PNPM_LOCK).exists());
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "a missing lock is not drift; the artifact is removed"
        );

        // (b) missing package.json.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PACKAGE_JSON))
            .await
            .unwrap();
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing" && w.detail.contains(PACKAGE_JSON)),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            T7_BEFORE_LOCK,
            "the lock is still restored"
        );
        assert!(!fx
            .root()
            .join(format!(".socket/vendor/npm/{UUID}"))
            .exists());

        // (c) non-object package.json: hard failure, nothing written.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let wired_lock = fx.read(PNPM_LOCK).await;
        tokio::fs::write(fx.root().join(PACKAGE_JSON), "[]")
            .await
            .unwrap();
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(
            !outcome.success,
            "a broken package.json must fail the revert"
        );
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("not a JSON object"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            wired_lock,
            "the failure precedes any write"
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact survives the failure"
        );
    }

    /// A legacy lock with NO packages: section is PROVABLY unused for the
    /// in-use probe (`Some(false)`), not undeterminable.
    #[tokio::test]
    async fn entry_in_use_no_packages_section_is_provably_unused() {
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        tokio::fs::write(
            fx.root().join(PNPM_LOCK),
            "lockfileVersion: 5.4\n\ndependencies:\n  consumer: file:consumer\n",
        )
        .await
        .unwrap();
        assert_eq!(
            pnpm_legacy_entry_in_use(&entry, fx.root()).await,
            Some(false)
        );
    }

    /// Restore a path's mode to 0o755 on drop so a failed assert can never
    /// leave the tempdir undeletable.
    #[cfg(unix)]
    struct ModeGuard(PathBuf);
    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    #[cfg(unix)]
    fn chmod_readonly(path: &Path) -> ModeGuard {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o555)).unwrap();
        ModeGuard(path.to_path_buf())
    }

    /// A commit-phase write failure (read-only project root) fails the
    /// vendor with the project byte-untouched and unstages the packed
    /// artifact husk.
    #[cfg(unix)]
    #[tokio::test]
    async fn commit_write_failure_fails_the_vendor_and_unstages_the_husk() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits; the dance proves nothing
        }
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let guard = chmod_readonly(fx.root());
        let outcome = fx.vendor(false).await;
        drop(guard);
        let (result, entry, _) = expect_done(outcome);
        assert!(!result.success, "the commit failure is reported");
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write package.json"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
        assert!(
            !fx.root().join(".socket/vendor").exists(),
            "the failed commit unstages the artifact husk"
        );
    }

    /// Revert write failures fail closed with the artifact intact: the lock
    /// write first (reverse write order), and the package.json write when
    /// only that surface is dirty (lock already gone).
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_write_failures_fail_closed_and_keep_the_artifact() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // (a) the lock write fails.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let wired_pkg = fx.read(PACKAGE_JSON).await;
        let wired_lock = fx.read(PNPM_LOCK).await;
        let guard = chmod_readonly(fx.root());
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        drop(guard);
        assert!(!outcome.success, "the write failure is reported");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write pnpm-lock.yaml"),
            "{:?}",
            outcome.error
        );
        assert_eq!(fx.read(PNPM_LOCK).await, wired_lock, "lock untouched");
        assert_eq!(fx.read(PACKAGE_JSON).await, wired_pkg, "pkg untouched");
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact survives the failed revert"
        );

        // (b) only package.json is dirty (the lock is missing) and its
        // write fails.
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        tokio::fs::remove_file(fx.root().join(PNPM_LOCK))
            .await
            .unwrap();
        let guard = chmod_readonly(fx.root());
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        drop(guard);
        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot write package.json"),
            "{:?}",
            outcome.error
        );
        assert!(
            fx.root().join(fx.rel_tgz()).exists(),
            "the artifact survives the failed revert"
        );
    }

    /// A remove_tree failure AFTER the pair was restored fails the revert
    /// (the partial-revert state a later re-run converges from) — forced by
    /// a read-only PARENT of the uuid dir, which the removal's own
    /// perm-relax retry (scoped to the tree being removed) cannot fix.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_remove_tree_failure_fails_after_restoring_the_pair() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (fx, entry) = vendored(T7_BEFORE_LOCK).await;
        let npm_dir = fx.root().join(".socket/vendor/npm");
        let guard = chmod_readonly(&npm_dir);
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        drop(guard);
        assert!(!outcome.success, "the removal failure is reported");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("cannot remove"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            fx.read(PACKAGE_JSON).await,
            T_BEFORE_PKG,
            "the pair was already restored before the removal failed"
        );
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
        assert!(
            fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the artifact dir is left behind for a re-run to clean up"
        );
    }

    // ── grammar naming, coordinate guard routing,
    //    marker degradation, malformed/hand-edited lock tolerance, and the
    //    remaining revert left-alone shapes ─────────────────────────────────

    /// The grammar names quoted in user-facing refusals/warnings each carry
    /// their lockfileVersion (the V9 spelling is only reachable through
    /// diagnostics, never the legacy surgery — pinned here directly).
    #[test]
    fn grammar_describe_names_each_lockfile_version() {
        assert_eq!(
            PnpmLockGrammar::V9.describe(),
            "pnpm >= 9 (lockfileVersion 9.0)"
        );
        assert_eq!(
            PnpmLockGrammar::V54.describe(),
            "pnpm 7 (lockfileVersion 5.4)"
        );
        assert_eq!(
            PnpmLockGrammar::V60.describe(),
            "pnpm 8 (lockfileVersion 6.0)"
        );
    }

    /// SECURITY: a tampered manifest uuid (the artifact-path escape class)
    /// refuses through the shared coordinate guard BEFORE the pair is even
    /// read — nothing on disk changes.
    #[tokio::test]
    async fn unsafe_coordinates_refuse_before_any_write() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let blobs = fx.root().join(".socket/blobs");
        let sources = PatchSources::blobs_only(&blobs);
        let mut record = fx.record.clone();
        record.uuid = "../escape".to_string();
        let outcome = crate::vendor::test_support::vendor_pnpm_legacy(
            "pkg:npm/left-pad@1.3.0",
            &fx.installed(),
            fx.root(),
            &record,
            &sources,
            "2026-08-18T00:00:00Z",
            false,
            false,
            None,
        )
        .await;
        let detail = expect_refused(outcome, "unsafe_coordinates");
        assert!(detail.contains("non-canonical patch uuid"), "{detail}");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK);
        assert!(!fx.root().join(".socket/vendor").exists());
    }

    /// The marker is informational only: a marker that cannot be written
    /// (its path squatted by a non-empty directory) degrades to the
    /// `vendor_marker_write_failed` warning AFTER the pair committed — the
    /// vendor still succeeds and records its ledger entry.
    #[tokio::test]
    async fn marker_write_failure_degrades_to_a_warning_after_commit() {
        let fx = fixture_with(T_BEFORE_PKG, T7_BEFORE_LOCK).await;
        let marker_path = fx.root().join(format!(
            ".socket/vendor/npm/{UUID}/{}",
            crate::vendor::state::VENDOR_MARKER_FILE
        ));
        tokio::fs::create_dir_all(marker_path.join("squatter"))
            .await
            .unwrap();

        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "the wiring itself succeeded");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );
        assert_eq!(fx.read(PACKAGE_JSON).await, T_AFTER_PKG);
        assert_eq!(
            fx.read(PNPM_LOCK).await,
            fx.expected_lock(T7_AFTER_LOCK).await
        );
    }

    /// A v6.0 root dep entry for the TARGET that lost its `version:` field
    /// (a truncated / hand-edited lock) is tolerated, not corrupted: the
    /// refs guard skips it, the root-dep surgery leaves it byte-untouched
    /// (unknown fields like `extra:` included), and with no root-dep hit
    /// neither the absolute specifier nor its portability warning appears —
    /// while the packages rekey and the consumer ref still wire, and revert
    /// restores the original bytes.
    #[tokio::test]
    async fn v60_root_dep_entry_missing_its_version_field_is_left_alone() {
        const MALFORMED: &str = "lockfileVersion: '6.0'

dependencies:
  consumer:
    specifier: file:./consumer
    version: file:consumer
  left-pad:
    specifier: 1.3.0
    extra: x

packages:

  /left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    dependencies:
      left-pad: 1.3.0
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, MALFORMED).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("the lock still wires through packages + refs");
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
            "no root-dep hit ⇒ no absolute specifier caveat: {warnings:?}"
        );
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pnpm_pkg_override",
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_PACKAGE,
                KIND_LOCK_PKG_DEP_REF,
            ],
            "{:?}",
            entry.wiring
        );

        let rel = fx.rel_tgz();
        let expected = MALFORMED
            .replace(
                "lockfileVersion: '6.0'\n\ndependencies:",
                &format!(
                    "lockfileVersion: '6.0'\n\noverrides:\n  left-pad@1.3.0: file:{rel}\n\ndependencies:"
                ),
            )
            .replace(
                "  /left-pad@1.3.0:\n    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}\n    dev: false\n",
                &format!(
                    "  file:{rel}:\n    resolution: {{integrity: {}, tarball: file:{rel}}}\n    name: left-pad\n    version: 1.3.0\n    dev: false\n",
                    fx.actual_integrity().await
                ),
            )
            .replace(
                "\n      left-pad: 1.3.0\n",
                &format!("\n      left-pad: file:{rel}\n"),
            );
        assert_eq!(fx.read(PNPM_LOCK).await, expected);

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, MALFORMED, "lock byte-restored");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
    }

    /// The v5.4 specifier splice degrades quietly on hand-degraded locks:
    /// with NO `specifiers:` section, and with a section that carries a
    /// non-entry line plus no entry for the target, the root-dep wiring
    /// (and its absolute-path caveat) still lands with no specifier record.
    #[tokio::test]
    async fn v54_specifier_surgery_degrades_when_the_section_or_entry_is_missing() {
        // (a) no specifiers section at all.
        const NO_SECTION: &str = "lockfileVersion: 5.4

dependencies:
  left-pad: 1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, NO_SECTION).await;
        let (result, entry, warnings) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let kinds: Vec<&str> = entry.wiring.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pnpm_pkg_override",
                KIND_LOCK_OVERRIDES,
                KIND_LOCK_ROOT_DEP,
                KIND_LOCK_PACKAGE,
            ],
            "{:?}",
            entry.wiring
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_pnpm_legacy_absolute_specifier"),
            "the root dep DID move: {warnings:?}"
        );
        let lock = fx.read(PNPM_LOCK).await;
        assert!(
            lock.contains(&format!("\n  left-pad: file:{}\n", fx.rel_tgz())),
            "{lock}"
        );
        assert!(!lock.contains("specifiers:"), "{lock}");

        // (b) a specifiers section with a stray non-entry line and NO entry
        // for the target — both skipped, the section byte-untouched.
        const NO_ENTRY: &str = "lockfileVersion: 5.4

specifiers:
  # pruned by hand
  consumer: file:./consumer

dependencies:
  consumer: file:consumer
  left-pad: 1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, NO_ENTRY).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert!(
            !entry.wiring.iter().any(|r| r.kind == KIND_LOCK_SPECIFIER),
            "no specifier entry ⇒ no specifier record: {:?}",
            entry.wiring
        );
        let lock = fx.read(PNPM_LOCK).await;
        assert!(
            lock.contains("specifiers:\n  # pruned by hand\n  consumer: file:./consumer\n\n"),
            "the degraded section is byte-untouched:\n{lock}"
        );
    }

    /// Direct editor contracts when the pre-flighted target is missing:
    /// `edit_packages` fails CLOSED (a silent success would wire a tarball
    /// nothing resolves through), while `edit_pkg_dep_refs` is a benign
    /// no-op (transitive refs are optional).
    #[test]
    fn packages_editors_fail_closed_or_noop_without_their_target() {
        let rel_tgz = format!(".socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz");
        let spec = format!("file:{rel_tgz}");
        let abs_spec = format!("file:/checkout/{rel_tgz}");
        let ctx = Ctx {
            grammar: PnpmLockGrammar::V54,
            name: "left-pad",
            version: "1.3.0",
            rel_tgz: &rel_tgz,
            spec: &spec,
            abs_spec: &abs_spec,
            integrity: SPIKE_INTEGRITY,
            override_key: "left-pad@1.3.0",
        };
        let mut wiring = Vec::new();

        let mut lines = split_lines(
            "lockfileVersion: 5.4\n\npackages:\n\n  /other/1.0.0:\n    resolution: {integrity: sha512-AAA}\n    dev: false\n",
        );
        let err = edit_packages(&mut lines, &ctx, &mut wiring).unwrap_err();
        assert!(err.contains("vanished mid-rewrite"), "{err}");
        assert!(wiring.is_empty(), "a failed edit records no wiring");

        let mut lines = split_lines("lockfileVersion: 5.4\n\ndependencies:\n  left-pad: 1.3.0\n");
        assert_eq!(edit_pkg_dep_refs(&mut lines, &ctx, &mut wiring), Ok(false));
        assert!(wiring.is_empty());
    }

    /// Everything the surgery must NOT rewrite rides vendor + revert
    /// byte-untouched: a `peerDependencies:` ref to the exact target (peer
    /// values are ranges, never resolutions), a stray non-entry line inside
    /// a dep map, and a foreign dep entry — while the real resolution ref
    /// on the same map still wires and reverts. Full byte oracles both ways.
    #[tokio::test]
    async fn peer_maps_comments_and_foreign_deps_ride_vendor_and_revert_untouched() {
        const TOLERANT: &str = "lockfileVersion: 5.4

specifiers:
  consumer: file:./consumer
  left-pad: ^1.3.0

dependencies:
  consumer: file:consumer
  left-pad: 1.3.0

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}
    deprecated: use String.prototype.padStart()
    dev: false

  file:consumer:
    resolution: {directory: consumer, type: directory}
    name: consumer
    version: 1.0.0
    peerDependencies:
      left-pad: '>=1'
    dependencies:
      # hand-pinned
      another: 1.0.0
      left-pad: 1.3.0
    dev: false
";
        let fx = fixture_with(T_BEFORE_PKG, TOLERANT).await;
        let (result, entry, _) = expect_done(fx.vendor(false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();

        let rel = fx.rel_tgz();
        let here = fx.canon_root_str();
        let expected = TOLERANT
            .replace(
                "lockfileVersion: 5.4\n\nspecifiers:",
                &format!(
                    "lockfileVersion: 5.4\n\noverrides:\n  left-pad@1.3.0: file:{rel}\n\nspecifiers:"
                ),
            )
            .replace(
                "\n  left-pad: ^1.3.0\n",
                &format!("\n  left-pad: file:{here}/{rel}\n"),
            )
            .replace(
                "\n  left-pad: 1.3.0\n",
                &format!("\n  left-pad: file:{rel}\n"),
            )
            .replace(
                "  /left-pad/1.3.0:\n    resolution: {integrity: sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==}\n    deprecated: use String.prototype.padStart()\n    dev: false\n",
                &format!(
                    "  file:{rel}:\n    resolution: {{integrity: {}, tarball: file:{rel}}}\n    name: left-pad\n    version: 1.3.0\n    dev: false\n",
                    fx.actual_integrity().await
                ),
            )
            .replace(
                "\n      left-pad: 1.3.0\n",
                &format!("\n      left-pad: file:{rel}\n"),
            );
        // The peer ref, the stray line, and the foreign dep survive verbatim
        // by construction of `expected` (only the four wired lines moved).
        assert_eq!(fx.read(PNPM_LOCK).await, expected);
        assert!(
            expected.contains("    peerDependencies:\n      left-pad: '>=1'\n"),
            "oracle sanity: the peer range is present and untouched"
        );

        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, TOLERANT, "lock byte-restored");
        assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "a clean revert removes the artifact dir"
        );
    }

    /// An entry with NO pnpm meta (an older/foreign ledger shape) reverts
    /// the wiring but NEVER deletes the override tables — without creation
    /// provenance they might be the user's, so the emptied tables stay.
    #[tokio::test]
    async fn revert_without_pnpm_meta_keeps_the_emptied_tables() {
        let (fx, mut entry) = vendored(T7_BEFORE_LOCK).await;
        entry.pnpm = None;
        let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(fx.read(PNPM_LOCK).await, T7_BEFORE_LOCK, "lock restored");
        let pkg = fx.read(PACKAGE_JSON).await;
        assert!(
            pkg.contains("\"pnpm\": {"),
            "the pnpm table stays without creation provenance: {pkg}"
        );
        assert!(
            pkg.contains("\"overrides\": {}"),
            "the overrides table stays, emptied: {pkg}"
        );
        assert!(
            !fx.root()
                .join(format!(".socket/vendor/npm/{UUID}"))
                .exists(),
            "the artifact dir is still removed"
        );
    }

    /// A packages record whose `new` fragment names a block we cannot prove
    /// ours (no vendor-path key) and whose live bytes differ is left alone
    /// with a drift warning — the fail-closed ownership check for a
    /// tampered/corrupted state.json record.
    #[tokio::test]
    async fn package_record_pointing_at_an_unowned_block_is_left_alone() {
        let (fx, mut entry) = vendored(T7_BEFORE_LOCK).await;
        let rec = entry
            .wiring
            .iter_mut()
            .find(|r| r.kind == KIND_LOCK_PACKAGE)
            .unwrap();
        rec.new = Some(lines_value(&[
            "  file:consumer:".to_string(),
            "    resolution: {directory: consumer, type: directory}".to_string(),
        ]));
        assert_drift_keep(
            &fx,
            &entry,
            "packages entry `file:consumer` was changed since vendoring",
            1,
        )
        .await;
        assert!(
            fx.read(PNPM_LOCK).await.contains(
                "\n  file:consumer:\n    resolution: {directory: consumer, type: directory}\n    name: consumer\n"
            ),
            "the unowned block survives verbatim"
        );
    }

    /// Our rekeyed block gone (user re-locked) AND the record's original
    /// stripped (corrupted ledger): with neither the live block nor a
    /// converged original to anchor on, the record warns `no longer exists`
    /// (removed), and with nothing left resolving through the artifact it is
    /// removed (#665).
    #[tokio::test]
    async fn missing_block_with_no_recorded_original_warns_no_longer_exists() {
        let (fx, mut entry) = vendored(T7_BEFORE_LOCK).await;
        let rel = fx.rel_tgz();
        let wired = fx.read(PNPM_LOCK).await;
        let i = wired.find(&format!("\n\n  file:{rel}:")).unwrap();
        let j = wired.find("\n\n  file:consumer:").unwrap();
        assert!(i < j);
        let tampered_lock = format!("{}{}", &wired[..i], &wired[j..]);
        tokio::fs::write(fx.root().join(PNPM_LOCK), &tampered_lock)
            .await
            .unwrap();
        let rec = entry
            .wiring
            .iter_mut()
            .find(|r| r.kind == KIND_LOCK_PACKAGE)
            .unwrap();
        rec.original = None;
        assert_removed(
            &fx,
            &entry,
            &format!("packages entry `file:{rel}` no longer exists"),
            false,
        )
        .await;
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
    /// backend's own pre-flight (`preflight_packages`); see the v9 twin.
    /// Same code wherever the loop refuses, admitted wherever it vendors.
    #[tokio::test]
    async fn preflight_agrees_with_the_loop_on_every_pre_service_refusal() {
        let (planned, looped) =
            preflight_then_vendor(&fixture_with(T_BEFORE_PKG, T8_BEFORE_LOCK).await).await;
        assert_eq!(
            (planned, looped),
            (Ok(()), Ok(())),
            "the plain fixture vendors"
        );

        let conflicting_pkg = r#"{
  "name": "legacy-spike2",
  "dependencies": { "left-pad": "1.3.0" },
  "pnpm": { "overrides": { "left-pad": "^1.0.0" } }
}
"#;
        let peer_suffixed =
            T8_BEFORE_LOCK.replace("/left-pad@1.3.0:", "/left-pad@1.3.0(react@18.2.0):");
        let aliased = T8_BEFORE_LOCK.replace(
            "    version: /left-pad@1.2.0",
            "    version: /left-pad@1.3.0",
        );
        let absent = T8_BEFORE_LOCK.replace("/left-pad@1.3.0:", "/left-pad@1.3.1:");
        let v9 = T8_BEFORE_LOCK.replace("lockfileVersion: '6.0'", "lockfileVersion: '9.0'");
        let workspace = "lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0
";
        let cases: [(&str, &str, &str, &str); 6] = [
            (
                "peer-suffixed packages key",
                T_BEFORE_PKG,
                &peer_suffixed,
                "vendor_lock_entry_unsupported",
            ),
            (
                "aliased root dep",
                T_BEFORE_PKG,
                &aliased,
                "vendor_lock_entry_unsupported",
            ),
            (
                "user override",
                conflicting_pkg,
                T8_BEFORE_LOCK,
                "vendor_override_conflict",
            ),
            (
                "absent entry",
                T_BEFORE_PKG,
                &absent,
                "vendor_lock_entry_not_found",
            ),
            (
                "workspace lock",
                T_BEFORE_PKG,
                workspace,
                "vendor_lock_entry_unsupported",
            ),
            (
                "v9 lock routed here",
                T_BEFORE_PKG,
                &v9,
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

    const PC7_LOCK: &str = "lockfileVersion: 5.4

specifiers:
  debug: 4.3.4

dependencies:
  debug: 4.3.4

packages:

  /debug/4.3.4:
    resolution: {integrity: sha512-3NN8vD3qzN8YtsF8Mxz4wHinpTcRP71BdOdGhzQk7dVDwXhUjS7O9BXaHGhn7m7Y1hB+L4szF+XwoAhBc2upBw==}
    engines: {node: '>=6.0'}
    peerDependencies:
      supports-color: '*'
    peerDependenciesMeta:
      supports-color:
        optional: true
    dependencies:
      ms: 2.1.2
    dev: false

  /ms/2.1.2:
    resolution: {integrity: sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==}
    dev: false

  /unrelated/1.0.0:
    resolution: {integrity: sha512-unrelated==}
    dependencies:
      ms: 2.1.2
    dev: false
";

    const PC8_LOCK: &str = "lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  debug:
    specifier: 4.3.4
    version: 4.3.4

packages:

  /debug@4.3.4:
    resolution: {integrity: sha512-3NN8vD3qzN8YtsF8Mxz4wHinpTcRP71BdOdGhzQk7dVDwXhUjS7O9BXaHGhn7m7Y1hB+L4szF+XwoAhBc2upBw==}
    engines: {node: '>=6.0'}
    peerDependencies:
      supports-color: '*'
    peerDependenciesMeta:
      supports-color:
        optional: true
    dependencies:
      ms: 2.1.2
    dev: false

  /ms@2.1.2:
    resolution: {integrity: sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==}
    dev: false

  /unrelated@1.0.0:
    resolution: {integrity: sha512-unrelated==}
    dependencies:
      ms: 2.1.2
    dev: false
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
        let outcome = crate::vendor::test_support::vendor_pnpm_legacy(
            purl,
            &installed,
            fx.root(),
            &record,
            &PatchSources::blobs_only(&blobs),
            "2026-08-18T00:00:00Z",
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

    /// Every packages dep ref names an existing packages key (the dep path
    /// a frozen install resolves: `/name/ver`, `/name@ver` or the bare
    /// `file:` key).
    fn assert_pkg_refs_resolve(lock: &str, v54: bool) {
        let lines = split_lines(lock);
        let (start, end) = section_bounds(&lines, "packages").unwrap();
        let mut keys = std::collections::HashSet::new();
        let mut refs = Vec::new();
        let mut i = start + 1;
        while let Some(block) = next_block(&lines, i, end) {
            keys.insert(block.key.clone());
            let mut in_dep_map = false;
            for line in &lines[block.header + 1..block.end] {
                if let Some((field, _, rest)) = parse_key_line(line, 4) {
                    in_dep_map = rest.is_empty() && field == "dependencies";
                    continue;
                }
                if let Some((dep, _, rest)) = parse_key_line(line, 6).filter(|_| in_dep_map) {
                    refs.push(if rest.starts_with("file:") {
                        rest.to_string()
                    } else if v54 {
                        format!("/{dep}/{rest}")
                    } else {
                        format!("/{dep}@{rest}")
                    });
                }
            }
            i = block.end;
        }
        for r in refs {
            assert!(keys.contains(&r), "dangling dep ref `{r}`:\n{lock}");
        }
    }

    /// The v9 `pc_round_trip` for the legacy grammars (#830).
    async fn pc_round_trip(lock: &str, vendor_order: [&str; 2], revert_order: [&str; 2]) {
        let v54 = lock.starts_with("lockfileVersion: 5.4");
        let fx = fixture_with(PC_PKG, lock).await;
        for purl in vendor_order {
            pc_vendor(&fx, purl).await;
        }
        for (step, purl) in revert_order.into_iter().enumerate() {
            let mut state = crate::vendor::state::load_state(fx.root()).await.unwrap();
            let entry = state.entries.get(purl).cloned().unwrap();
            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            let label = format!("v54={v54} vendor {vendor_order:?}, revert {purl}");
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
            let live = fx.read(PNPM_LOCK).await;
            assert_pkg_refs_resolve(&live, v54);
            if step == 0 {
                let (name, version, uuid) = pc_parts(revert_order[1]);
                let spec = format!("file:.socket/vendor/npm/{uuid}/{name}-{version}.tgz");
                assert!(live.contains(&format!("  {spec}:")), "{label}:\n{live}");
                let again = revert_pnpm_legacy(&entry, fx.root(), false).await;
                assert!(again.success, "{label} re-run: {:?}", again.error);
                assert!(
                    again.warnings.is_empty(),
                    "{label} re-run: {:?}",
                    again.warnings
                );
                assert_eq!(fx.read(PNPM_LOCK).await, live, "{label}: re-run is a no-op");
            }
        }
        assert_eq!(fx.read(PNPM_LOCK).await, lock, "lock byte-restored");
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

    /// #830: unwinding the vendored parent alone keeps its vendored child's
    /// dep ref; the child's ref record (keyed by the parent's now-gone
    /// `file:` key) still restores it afterwards. Lockfile 5.4 and 6.0.
    #[tokio::test]
    async fn parent_first_revert_keeps_the_vendored_child_ref() {
        for lock in [PC7_LOCK, PC8_LOCK] {
            pc_round_trip(lock, [PC_DEBUG, PC_MS], [PC_DEBUG, PC_MS]).await;
        }
    }

    /// #830, reverse twin: child vendored first, then the parent; unwinding
    /// the child alone restores the ref inside the parent's `file:` block.
    #[tokio::test]
    async fn child_first_vendored_child_revert_restores_the_ref_in_the_rekeyed_parent() {
        for lock in [PC7_LOCK, PC8_LOCK] {
            pc_round_trip(lock, [PC_MS, PC_DEBUG], [PC_MS, PC_DEBUG]).await;
        }
    }

    /// Guards: the two orders that already round-tripped stay clean.
    #[tokio::test]
    async fn parent_child_guard_orders_round_trip() {
        for lock in [PC7_LOCK, PC8_LOCK] {
            pc_round_trip(lock, [PC_DEBUG, PC_MS], [PC_MS, PC_DEBUG]).await;
            pc_round_trip(lock, [PC_MS, PC_DEBUG], [PC_DEBUG, PC_MS]).await;
        }
    }

    /// pnpm 8 saves the override's target, absolute, as the dependency's
    /// specifier on `pnpm update` (#2756). The revert puts back the
    /// specifier each legacy grammar recorded: the 5.4 `specifiers:` line,
    /// the 6.0 root dep pair.
    #[tokio::test]
    async fn revert_restores_the_absolute_dependency_line_pnpm_update_saved() {
        for before in [T7_BEFORE_LOCK, T8_BEFORE_LOCK] {
            let fx = fixture_with(T_BEFORE_PKG, before).await;
            let (result, entry, _) = expect_done(fx.vendor(false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let saved = fx.read(PACKAGE_JSON).await.replace(
                "\"left-pad\": \"1.3.0\"",
                &format!(
                    "\"left-pad\": \"file:{}/{}\"",
                    fx.canon_root_str(),
                    fx.rel_tgz()
                ),
            );
            assert!(saved.contains(&fx.canon_root_str()));
            tokio::fs::write(fx.root().join(PACKAGE_JSON), &saved)
                .await
                .unwrap();

            let outcome = revert_pnpm_legacy(&entry, fx.root(), false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert_eq!(fx.read(PACKAGE_JSON).await, T_BEFORE_PKG);
            assert_eq!(fx.read(PNPM_LOCK).await, before);
            assert!(!fx.root().join(".socket/vendor").exists());
        }
    }
}
