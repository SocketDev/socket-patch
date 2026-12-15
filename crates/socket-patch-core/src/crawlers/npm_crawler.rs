use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::FileType;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Deserialize;

use super::pnpm_layout::MODULES_YAML as PNPM_MODULES_YAML;
use super::types::{CrawledPackage, CrawlerOptions, Ecosystem};
use super::walk_pool::{par_map, run_walk};
use crate::formats::yarn::classic_rc;
use crate::patch::path_safety;
use crate::utils::fs::{is_dir_sync, read_dir_entries_sync};
use crate::utils::purl::{percent_decode_purl_component, strip_purl_qualifiers};
use crate::vendor::vlt_lock_text::decode_vlt_dep_id;

#[cfg(test)]
mod oracle;

/// Directories to skip when searching for workspace node_modules.
const SKIP_DIRS: &[&str] = &[
    "dist",
    "build",
    "coverage",
    "tmp",
    "temp",
    "__pycache__",
    "vendor",
];

// ---------------------------------------------------------------------------
// Helper: package-manager-configured install roots
// ---------------------------------------------------------------------------

/// The `node_modules`-equivalent dirs a package manager is CONFIGURED to
/// install the project at `start_path` into, which the workspace walk
/// cannot find by name (it only collects dirs literally named
/// `node_modules`, and prunes `temp`):
/// - yarn classic's effective modules folder from the `.yarnrc` files at
///   or above the project (see [`yarnrc_modules_folder`]);
/// - Rush's `common/temp/node_modules` when `rush.json` is at the root:
///   rush runs pnpm there, so every transitive dep lives in its `.pnpm`
///   store and the projects' own `node_modules` hold only links to their
///   direct deps.
///
/// - pnpm's `modulesDir` (see
///   [`super::pnpm_layout::configured_modules_dirs`]): pnpm installs the
///   project there instead of `node_modules`, and from pnpm 10.12 its
///   virtual store follows (`<modulesDir>/.pnpm`), so nothing of the
///   install is under a dir named `node_modules` (#661).
///
/// Only existing directories are returned.
pub(super) fn configured_install_roots(start_path: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(folder) = yarnrc_modules_folder(start_path) {
        roots.push(start_path.join(folder));
    }
    if start_path.join("rush.json").is_file() {
        roots.push(start_path.join("common").join("temp").join("node_modules"));
    }
    roots.extend(super::pnpm_layout::configured_modules_dirs(start_path));
    roots.retain(|root| root.is_dir());
    let mut seen = HashSet::new();
    roots.retain(|root| seen.insert(root.clone()));
    roots
}

/// The `node_modules` dirs of declared workspace members that the
/// workspace walk prunes by name: members whose path crosses a
/// [`SKIP_DIRS`] name (`packages/build`, `vendor/lib`, #1627) or a hidden
/// one (`.github/actions/x`, `.config/tool`, #1827). npm, yarn and Bun
/// install a member's unhoistable deps into `<member>/node_modules` from
/// the root lock, so such a copy is as live as any other member's. The
/// workspace roots are `start_path` and the project of every `walked`
/// root (`<project>/node_modules`), so a workspace nested below the scan
/// root counts too. Sorted and deduplicated.
pub(super) fn skipped_workspace_member_roots(
    start_path: &Path,
    walked: &[PathBuf],
) -> Vec<PathBuf> {
    let mut projects = vec![start_path];
    projects.extend(
        walked
            .iter()
            .filter(|nm| nm.file_name().is_some_and(|n| n == "node_modules"))
            .filter_map(|nm| nm.parent()),
    );
    let mut roots: Vec<PathBuf> = projects
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .flat_map(skipped_members_of)
        .collect();
    roots.sort();
    roots.dedup();
    roots
}

/// Whether the workspace walk prunes a dir by its name alone: a hidden dir
/// or a well-known build dir ([`SKIP_DIRS`]). Declared workspace members
/// under such a name are added back by [`skipped_workspace_member_roots`].
fn walk_prunes_name(name: &str) -> bool {
    name.starts_with('.') || SKIP_DIRS.contains(&name)
}

/// [`skipped_workspace_member_roots`] for the one workspace root `root`. A
/// member is a dir the root `package.json` `workspaces` patterns list in
/// any package manager's reading ([`WorkspacesDialect::ALL`]: an extra root
/// can only keep a copy, never drop one) that holds a `package.json`. Each
/// pattern is walked from its literal prefix to the depth its segments
/// allow (any depth for `**`, within [`WORKSPACE_GLOB_DIR_BUDGET`] dirs per
/// pattern), with the walk's own rules: real dirs only (never a symlink),
/// never a `node_modules` or a tagged cache dir below the root, literal
/// prefix included. A hidden dir counts only where the pattern spells the
/// dot (`.github/actions/*`, `.config/tool`): the glob part descends into
/// one only when it names a dot, and a path through one is read with no
/// wildcard matching a dot component, as pnpm, Bun and vlt read it. So a
/// `**` never spends its budget on `.git` or `.next`, and build output
/// such as `.output/server` never becomes a member. Names are read from
/// the listings, so the pruned-name test sees each dir as the walk does
/// even when a pattern spells it in another case.
fn skipped_members_of(root: &Path) -> Vec<PathBuf> {
    use crate::utils::workspace_globs::{expand_braces, workspaces_include_as, WorkspacesDialect};

    let Some(patterns) = crate::utils::fs::read_regular_to_string_sync(&root.join("package.json"))
        .ok()
        // As Bun reads it too: an extra root can only keep a copy.
        .and_then(|text| crate::formats::package_json::Workspaces::listed_patterns_as_bun(&text))
    else {
        return Vec::new();
    };
    let walkable = |entry: &ListedEntry| {
        entry.file_type.is_some_and(|ft| ft.is_dir()) && entry.name_str != "node_modules"
    };
    let mut roots = Vec::new();
    // A leading `!` is a negation in some readings and part of an extglob
    // or a literal name in others; the dirs it can reach are walked either
    // way, and `workspaces_include_as` decides. Braces are expanded first,
    // so each alternative walks from its own literal prefix and only an
    // alternative that spells a dot descends into hidden dirs; the
    // alternatives of one pattern share its dir budget.
    for pattern in &patterns {
        let mut budget = WORKSPACE_GLOB_DIR_BUDGET;
        for alternative in expand_braces(pattern.trim_start_matches('!')) {
            let segments: Vec<&str> = alternative
                .split(['/', '\\'])
                .filter(|s| !s.is_empty() && *s != ".")
                .collect();
            let is_glob =
                |s: &str| s.contains(['*', '?', '[', ']', '{', '}', '(', ')', '!', '+', '@']);
            let literal = segments.iter().take_while(|s| !is_glob(s)).count();
            // The literal prefix, each component as its parent lists it (an
            // exact name first, else the ASCII-case-insensitive match a
            // case-insensitive filesystem resolves). A prefix that climbs out
            // (`..`) or is not walkable names nothing here.
            let mut dir = root.to_path_buf();
            let mut rel: Vec<String> = Vec::new();
            let mut reachable = true;
            for segment in &segments[..literal] {
                let entries: Vec<ListedEntry> = list_dir_sync(&dir)
                    .entries
                    .into_iter()
                    .filter(|e| walkable(e))
                    .collect();
                let found = entries.iter().find(|e| e.name_str == *segment).or_else(|| {
                    entries
                        .iter()
                        .find(|e| e.name_str.eq_ignore_ascii_case(segment))
                });
                let Some(entry) = found else {
                    reachable = false;
                    break;
                };
                dir.push(&entry.name);
                rel.push(entry.name_str.clone());
                if is_tagged_cache_dir(&dir, &list_dir_sync(&dir)) {
                    reachable = false;
                    break;
                }
            }
            if !reachable {
                continue;
            }
            let rest = &segments[literal..];
            let rest_names_dot = rest
                .iter()
                .any(|s| s.starts_with('.') || s.contains("(.") || s.contains("|."));
            let max_depth = if rest.contains(&"**") {
                usize::MAX
            } else {
                rest.len()
            };
            let mut stack = vec![(dir, rel, 0usize)];
            while let Some((dir, rel, depth)) = stack.pop() {
                let listing = list_dir_sync(&dir);
                // The workspace root itself is exempt, as the walk always
                // crawls the scan root (and never reaches a nested project
                // inside a tagged dir).
                if !rel.is_empty() && is_tagged_cache_dir(&dir, &listing) {
                    continue;
                }
                let hidden = rel.iter().any(|seg| seg.starts_with('.'));
                if rel.iter().any(|seg| walk_prunes_name(seg))
                    && has_node_modules_dir(&dir, &listing)
                    && dir.join("package.json").is_file()
                    && WorkspacesDialect::ALL.iter().any(|&dialect| {
                        let dialect = WorkspacesDialect {
                            dot: dialect.dot && !hidden,
                            ..dialect
                        };
                        workspaces_include_as(&patterns, &rel, dialect)
                    })
                {
                    roots.push(dir.join("node_modules"));
                }
                if depth >= max_depth {
                    continue;
                }
                for entry in listing
                    .entries
                    .into_iter()
                    .filter(|e| walkable(e) && (rest_names_dot || !e.name_str.starts_with('.')))
                {
                    let Some(left) = budget.checked_sub(1) else {
                        break;
                    };
                    budget = left;
                    let mut child_rel = rel.clone();
                    child_rel.push(entry.name_str.clone());
                    stack.push((dir.join(&entry.name), child_rel, depth + 1));
                }
            }
        }
    }
    roots
}

/// Whether the installed pnpm tree of the project at `project` keeps its
/// virtual store where the crawler does not look: a `.modules.yaml` in
/// `node_modules` or a pnpm modules dir
/// ([`super::pnpm_layout::configured_modules_dirs`]) records a
/// `virtualStoreDir` outside the project, as pnpm's global virtual store
/// (`enableGlobalVirtualStore`) and a `virtualStoreDir` that climbs out
/// do. Only direct deps are linked into the project then, so a package
/// the crawler does not find may still be installed (as a transitive dep)
/// and must not be read as absent (#696). `false` with no pnpm install.
pub fn pnpm_store_outside_project(project: &Path) -> bool {
    let mut modules_dirs = vec![project.join("node_modules")];
    modules_dirs.extend(super::pnpm_layout::configured_modules_dirs(project));
    modules_dirs.iter().any(|nm| {
        let Ok(text) = crate::utils::fs::read_regular_to_string_sync(&nm.join(PNPM_MODULES_YAML))
        else {
            return false;
        };
        let Some(recorded) = parse_modules_yaml_virtual_store_dir(&text) else {
            return false;
        };
        let importer = crate::utils::relpath::normalize_lexically_keeping_escapes(project);
        let store = crate::utils::relpath::normalize_lexically_keeping_escapes(&nm.join(recorded));
        store_below_importer(&importer, &store).is_none()
    })
}

/// Append the `configured` roots to the walk's `walked` roots. A walked
/// root inside a configured one is a package's nested `node_modules` the
/// walk mistook for a workspace (the walk descends into a modules folder
/// that is not named `node_modules`); it is dropped, since crawling the
/// configured root inventories it as a nested tree. A configured root the
/// walk already found is not repeated.
pub(super) fn merge_configured_install_roots(
    mut walked: Vec<PathBuf>,
    configured: Vec<PathBuf>,
) -> Vec<PathBuf> {
    if configured.is_empty() {
        return walked;
    }
    walked.retain(|root| configured.iter().all(|c| root == c || !root.starts_with(c)));
    for root in configured {
        if !walked.contains(&root) {
            walked.push(root);
        }
    }
    walked
}

/// The modules folder yarn classic installs the project at `start_path`
/// into, as a path relative to the project, from the `.yarnrc` files at or
/// above it. Mirrors yarn 1.x's rc handling:
/// - each key merges through the rc hierarchy on its own, the nearest
///   `.yarnrc` defining it winning;
/// - a path value is resolved against the directory of the `.yarnrc` that
///   defines it, not the project (`/repo/.yarnrc` with
///   `--modules-folder project/deps` installs `/repo/project` into
///   `/repo/project/deps`);
/// - `--install.modules-folder` wins over `--modules-folder` wherever
///   either is defined, since yarn appends command-scoped args after the
///   general ones.
///
/// The resolved folder must lie strictly inside the project (see
/// [`resolve_modules_folder`]), else `None`. Read with
/// [`crate::utils::fs::read_regular_to_string_sync`]: the files belong to
/// the (untrusted) project, and a FIFO planted there would wedge a plain
/// read forever.
fn yarnrc_modules_folder(start_path: &Path) -> Option<String> {
    // Walk the absolute spelling: the default `--cwd .` has no lexical
    // parents, so a parent `.yarnrc` would never be read (#1902).
    let start_path = &crate::utils::relpath::absolute_lexically(start_path);
    let mut general: Option<(&Path, String)> = None;
    let mut install: Option<(&Path, String)> = None;
    for dir in start_path.ancestors() {
        if general.is_some() && install.is_some() {
            break;
        }
        let Ok(rc) = crate::utils::fs::read_regular_to_string_sync(&dir.join(".yarnrc")) else {
            continue;
        };
        let found = parse_yarnrc_modules_folder(&rc);
        if general.is_none() {
            general = found.general.map(|value| (dir, value));
        }
        if install.is_none() {
            install = found.install.map(|value| (dir, value));
        }
    }
    let (rc_dir, value) = install.or(general)?;
    let project_in_rc_dir = start_path
        .strip_prefix(rc_dir)
        .ok()?
        .components()
        .map(|c| c.as_os_str().to_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    resolve_modules_folder(&project_in_rc_dir, &value)
}

/// Resolve a `.yarnrc` modules-folder `raw` value against the directory of
/// the `.yarnrc` that defines it, given the project's path below that
/// directory (`project_in_rc_dir`, empty when the `.yarnrc` is the
/// project's own), into plain `a/b` segments relative to the project, or
/// `None`. The value comes from the project being scanned and names a
/// tree apply later WRITES patch content into, so (like composer's
/// `config.vendor-dir`) only a relative value resolving strictly inside
/// the project is honored: `./deps` and `lib/./deps` resolve, `..` is
/// resolved lexically, and a value that is absolute, drive-qualified, or
/// resolves outside the project or to the project itself fails closed —
/// the project then discovers nothing there, as before.
pub(super) fn resolve_modules_folder(project_in_rc_dir: &[String], raw: &str) -> Option<String> {
    if raw.starts_with(['/', '\\']) {
        return None;
    }
    let resolved = crate::utils::relpath::resolve_rel("", raw, 0)?;
    let segments: Vec<&str> = resolved.split('/').filter(|s| !s.is_empty()).collect();
    let inside = segments.get(project_in_rc_dir.len()..)?;
    let at_project = segments.iter().zip(project_in_rc_dir).all(|(s, p)| s == p);
    if !at_project || inside.is_empty() {
        return None;
    }
    let joined = inside.join("/");
    path_safety::is_safe_multi_segment(&joined).then_some(joined)
}

/// The modules-folder settings of one yarn classic `.yarnrc`, kept apart
/// because yarn merges and applies them separately.
#[derive(Debug, Default, PartialEq)]
struct YarnrcModulesFolder {
    /// `--modules-folder`.
    general: Option<String>,
    /// `--install.modules-folder`.
    install: Option<String>,
}

/// The `--modules-folder` and command-scoped `--install.modules-folder`
/// values of a yarn classic `.yarnrc`, read as yarn 1 reads the file
/// ([`crate::formats::yarn::classic_rc`]). A key whose value is empty, not
/// a string, or in a file yarn can't read is unset (an empty value set
/// last still overrides an earlier one, as in yarn).
fn parse_yarnrc_modules_folder(rc: &str) -> YarnrcModulesFolder {
    let Some(mut settings) = classic_rc::settings(rc) else {
        return YarnrcModulesFolder::default();
    };
    let mut read = |key| classic_rc::take_str(&mut settings, key).filter(|v| !v.is_empty());
    YarnrcModulesFolder {
        general: read("--modules-folder"),
        install: read("--install.modules-folder"),
    }
}

// ---------------------------------------------------------------------------
// Helper: read and parse package.json
// ---------------------------------------------------------------------------

/// Minimal fields we need from package.json.
#[derive(Deserialize)]
struct PackageJsonPartial {
    name: Option<String>,
    version: Option<String>,
}

/// Read and parse a `package.json` file, returning `(name, version)` if valid.
pub async fn read_package_json(pkg_json_path: &Path) -> Option<(String, String)> {
    // The path lives inside the (untrusted) package tree: a planted FIFO
    // would make a plain `read_to_string` open block forever waiting for a
    // writer, wedging scan (crawl_all) and apply (find_by_purls). Read via
    // `read_regular_to_string` — non-blocking open on Unix, rejecting
    // FIFOs/devices/directories (see its docs).
    let content = crate::utils::fs::read_regular_to_string(pkg_json_path)
        .await
        .ok()?;
    parse_package_json_identity(&content).ok().flatten()
}

/// Blocking twin of [`read_package_json`] for the walks that run whole on
/// the blocking pool: the same FIFO-safe `read_regular_to_string_sync`
/// open and the same parse.
fn read_package_json_sync(pkg_json_path: &Path) -> Option<(String, String)> {
    try_read_package_json_sync(pkg_json_path).ok().flatten()
}

/// Keep a failed open or a truncated document distinct from a manifest
/// without a package identity for the resolver's second pass.
fn try_read_package_json_sync(pkg_json_path: &Path) -> std::io::Result<Option<(String, String)>> {
    let content = crate::utils::fs::read_regular_to_string_sync(pkg_json_path)?;
    parse_package_json_identity(&content)
}

/// `(name, version)` from package.json text, if both are present and
/// non-empty.
fn parse_package_json_identity(content: &str) -> std::io::Result<Option<(String, String)>> {
    // npm and Node both tolerate a leading UTF-8 BOM in package.json
    // (Windows-authored packages ship them), but serde_json rejects it —
    // a BOM'd install would be invisible to scan and unpatchable.
    let pkg: PackageJsonPartial =
        match serde_json::from_str(crate::formats::text::strip_bom(content)) {
            Ok(pkg) => pkg,
            // Only an unfinished document could become valid by appending
            // more bytes. A bad identity or syntax is a complete miss.
            Err(e) if e.is_eof() => return Err(e.into()),
            Err(_) => return Ok(None),
        };
    Ok(pkg
        .name
        .zip(pkg.version)
        .filter(|(name, version)| !name.is_empty() && !version.is_empty()))
}

// ---------------------------------------------------------------------------
// Helper: parse package name into (namespace, name)
// ---------------------------------------------------------------------------

/// Parse a full npm package name into optional namespace and bare name.
///
/// Examples:
/// - `"@types/node"` -> `(Some("@types"), "node")`
/// - `"lodash"` -> `(None, "lodash")`
pub fn parse_package_name(full_name: &str) -> (Option<String>, String) {
    if full_name.starts_with('@') {
        if let Some(slash_idx) = full_name.find('/') {
            let namespace = full_name[..slash_idx].to_string();
            let name = full_name[slash_idx + 1..].to_string();
            return (Some(namespace), name);
        }
    }
    (None, full_name.to_string())
}

// ---------------------------------------------------------------------------
// Helper: build PURL
// ---------------------------------------------------------------------------

/// Build a PURL string for an npm package.
pub fn build_npm_purl(namespace: Option<&str>, name: &str, version: &str) -> String {
    match namespace {
        Some(ns) => format!("pkg:npm/{ns}/{name}@{version}"),
        None => format!("pkg:npm/{name}@{version}"),
    }
}

// ---------------------------------------------------------------------------
// Helper: decode a pnpm virtual-store entry directory name
// ---------------------------------------------------------------------------

/// Decode a `.pnpm` virtual-store entry directory name into the
/// `(package_name, version)` it advertises.
///
/// Store entry names follow `<escaped-name>@<version><suffix>` where:
/// - a scoped name's `/` is written as `+` (`@scope+leaf@2.0.0`),
/// - pnpm 9+ appends peer/qualifier suffixes in parentheses
///   (`foo@1.0.0(bar@2.0.0)(@babel+core@7.21.0)`),
/// - pnpm 6–8 appended peer suffixes after `_` (`foo@1.0.0_bar@2.0.0`),
/// - over-long names are truncated (the cut can land ANYWHERE, even
///   mid-name or mid-version) and end in `_<hash>`.
///
/// Returns `None` for anything that does not cleanly parse as
/// `name@X.Y.Z…`: store metadata files (`lock.yaml`), git/URL dependency
/// entries (`foo@github.com+user+repo@<sha>` — a sha is not a semver
/// triple), truncated long-name dirs, and names containing a literal `_`
/// (indistinguishable from a legacy peer suffix). Callers MUST treat
/// `None` as "identity unknowable from the dir name", not "no package
/// here", and keep such entries probeable/scannable. A `Some` can still
/// be a truncation artifact (a cut that happens to land after a
/// `name@X.Y.Z` prefix is undetectable), so the decoded pair is
/// advisory: resolution authority stays with the package.json probe.
pub fn decode_pnpm_store_entry_name(entry_name: &str) -> Option<(String, String)> {
    // pnpm 9+ peer/qualifier suffix: everything from the first `(`.
    let base = &entry_name[..entry_name.find('(').unwrap_or(entry_name.len())];
    // Legacy (pnpm 6–8) `_` peer suffix, doubling as the long-name
    // truncation hash separator. Real package names may contain `_` too
    // — those then fail the version parse below and fall to the
    // conservative `None` path, which is the safe direction.
    let base = &base[..base.find('_').unwrap_or(base.len())];

    let at = base.rfind('@')?;
    // `at == 0` would leave an empty name (`@1.0.0`).
    if at == 0 {
        return None;
    }
    let version = &base[at + 1..];
    if !is_semver_triple(version) {
        return None;
    }
    // Scope escaping: `/` in the (possibly scoped) name is written `+`.
    // `+` cannot appear in a real npm name, so a bare replace is exact.
    let name = base[..at].replace('+', "/");
    Some((name, version.to_string()))
}

/// Whether `v` starts with a numeric `MAJOR.MINOR.PATCH` triple
/// (pre-release/build tails allowed). Registry versions — the only kind
/// pnpm writes into decodable store entry names — always do; git shas
/// and URL fragments never do, so requiring the triple keeps those
/// entries on `decode_pnpm_store_entry_name`'s conservative `None` path.
fn is_semver_triple(v: &str) -> bool {
    let mut parts = v.splitn(3, '.');
    let (Some(major), Some(minor), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let patch = &rest[..rest.find(['-', '+']).unwrap_or(rest.len())];
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    all_digits(major) && all_digits(minor) && all_digits(patch)
}

// ---------------------------------------------------------------------------
// Helpers: pnpm virtual-store layout knowledge
// ---------------------------------------------------------------------------

/// Maximum directory depth probed below a *nested* virtual-store host dir.
/// pnpm 4/5 (layoutVersion 3) nest store entries by registry host —
/// `.pnpm/<registry-host>/<name>/<version>/node_modules/<name>` — and
/// pnpm <=3 (layoutVersion <=2) use the same shape directly under a hidden
/// `node_modules/.<registry-host>` dir (both confirmed against captured
/// real installs). Relative to the host dir the deepest package home is
/// `@scope/<name>/<version>` — three levels.
const NESTED_STORE_MAX_DEPTH: usize = 3;

/// Upper bound on directories visited while descending one nested-store
/// host, so a corrupted (or adversarial) tree cannot turn the bounded
/// descent into an unbounded readdir storm. A real store holds one dir per
/// scope/name and one per version — orders of magnitude below this.
/// Hitting the cap can only make the walk miss packages (fail toward "not
/// installed", the same answer the pre-descent code gave for every nested
/// entry), never patch the wrong one: the package.json probe stays the
/// authority.
const NESTED_STORE_MAX_DIRS: usize = 16_384;

/// Whether a hidden `node_modules` child is a pnpm <=3 virtual store.
/// Before the `.pnpm` dir existed (layoutVersion <=2: pnpm 1/2/3) the
/// store lived at `node_modules/.<registry-host>` — `.registry.npmjs.org`
/// for the default registry (confirmed byte-for-byte in captured pnpm
/// 1.x/2.x/3.8 trees, whose `.modules.yaml` names
/// `registries.default: https://registry.npmjs.org/`). Matching the
/// `.registry.` prefix also covers other `registry.*` hosts while never
/// mistaking unrelated hidden dirs (`.bin`, `.cache`, `.git`) for a store;
/// a custom registry on a host not starting with `registry.` would need
/// its own entry here — deliberately NOT "any hidden dir", which would
/// walk arbitrary tool caches.
fn is_legacy_pnpm_store_dir_name(name: &str) -> bool {
    name.starts_with(".registry.")
}

/// The `node_modules` child that is vlt's per-project package store.
const VLT_STORE_NAME: &str = ".vlt";

/// The `node_modules` children that are pnpm-shaped isolated stores:
/// every package lives at `<store>/<name>@<version><suffix>/node_modules/<name>`
/// (a scoped name's `/` written `+`), the importer links direct deps only,
/// and a transitive dependency's only physical home is its entry. pnpm's
/// virtual store, Bun's isolated linker (`.bun`, Bun >= 1.2) and Deno's
/// isolated `nodeModulesDir` (`.deno`) all write this shape; each store
/// also holds a `node_modules` hoist dir of links and hidden metadata,
/// which the entry enumeration skips.
const PNPM_SHAPED_STORES: [(&str, StoreLayout); 3] = [
    (".pnpm", StoreLayout::Pnpm),
    (".bun", StoreLayout::Bun),
    (".deno", StoreLayout::Deno),
];

/// The entry dirs of a pnpm-shaped store: every real dir but the hidden
/// metadata and the `node_modules` hoist dir, and for Bun each link into
/// its global store (#635).
fn pnpm_shaped_store_candidates_sync(store_path: &Path, layout: StoreLayout) -> Vec<ListedEntry> {
    list_dir_sync(store_path)
        .entries
        .into_iter()
        .filter(|entry| {
            !(entry.name_str.starts_with('.') || entry.name_str == "node_modules")
                && entry.file_type.is_some_and(|ft| {
                    ft.is_dir()
                        || (ft.is_symlink()
                            && layout == StoreLayout::Bun
                            && is_bun_global_store_link_sync(store_path, &entry.name_str))
                })
        })
        .collect()
}

/// The pnpm-shaped store layout a `node_modules` child named `name` is.
fn pnpm_shaped_store_layout(name: &str) -> Option<StoreLayout> {
    PNPM_SHAPED_STORES
        .iter()
        .find(|(store, _)| *store == name)
        .map(|(_, layout)| *layout)
}

/// Whether `store` sits inside another store: below a `node_modules`
/// child whose name makes it a store (pnpm-shaped, `.vlt`, pnpm <=3's
/// `.registry.*`, npm's `.store`), or below one of `stores` that has no
/// such name (a store relocated by `virtualStoreDir`). Such a "store"
/// lives in a store entry's own `node_modules`, which never holds a store
/// (see [`StoreKind::classify`]), so the peer fan-out skips it as the scan
/// and the resolver do. A store-named dir that is not a `node_modules`
/// child (Bun's `~/.bun` install root, a project under `~/.deno`) is no
/// store, even though the ancestor walk collects it into `stores`, so it
/// never hides one. Scoped and legacy entries nest deeper than
/// `<store>/<entry>/node_modules`, and a relocated store has no fixed
/// name, hence the walk up every ancestor.
fn is_inside_another_store(store: &Path, stores: &HashSet<PathBuf>) -> bool {
    store.ancestors().skip(1).any(|dir| {
        let fixed_name = dir.file_name().and_then(OsStr::to_str).is_some_and(|name| {
            pnpm_shaped_store_layout(name).is_some()
                || name == VLT_STORE_NAME
                || is_legacy_pnpm_store_dir_name(name)
                || name == NPM_LINKED_STORE_NAME
        });
        if fixed_name {
            dir.parent().and_then(Path::file_name) == Some(OsStr::new("node_modules"))
        } else {
            stores.contains(dir)
        }
    })
}

/// Which package-manager store a `node_modules` child is. The resolver
/// (`find_by_purls`) and the scan (`crawl_all`) both classify a child
/// through [`StoreKind::classify`], so they agree on which children are
/// stores and on the store-entry rule below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StoreKind {
    /// pnpm's `.pnpm`, Bun's `.bun` or Deno's `.deno` (see
    /// [`PNPM_SHAPED_STORES`]).
    PnpmShaped(StoreLayout),
    /// vlt's `.vlt` store.
    Vlt,
    /// npm's `install-strategy=linked` `.store`.
    NpmLinked,
    /// pnpm's `.modules.yaml`: it names a store relocated by
    /// `virtualStoreDir`, or else the global virtual store's entries are
    /// reached through it.
    PnpmModulesYaml,
    /// A pnpm <=3 `.<registry-host>` store (see
    /// [`is_legacy_pnpm_store_dir_name`]).
    LegacyPnpm,
}

impl StoreKind {
    /// The store a `node_modules` child named `name` of type `file_type`
    /// is, or `None` for anything else.
    ///
    /// Inside a store entry's own `node_modules` (`in_store_entry`) no
    /// child is a store: a store entry holds packages and links to sibling
    /// entries, never a nested store, so a hidden child there is skipped
    /// like any other hidden entry. A store name with the wrong file type
    /// (a `.pnpm` file, a `.modules.yaml` dir) is not a store either; every
    /// store name is hidden, so callers skip it too.
    fn classify(name: &str, file_type: Option<FileType>, in_store_entry: bool) -> Option<Self> {
        if in_store_entry {
            return None;
        }
        let kind = if let Some(layout) = pnpm_shaped_store_layout(name) {
            StoreKind::PnpmShaped(layout)
        } else if name == VLT_STORE_NAME {
            StoreKind::Vlt
        } else if name == NPM_LINKED_STORE_NAME {
            StoreKind::NpmLinked
        } else if name == PNPM_MODULES_YAML {
            StoreKind::PnpmModulesYaml
        } else if is_legacy_pnpm_store_dir_name(name) {
            StoreKind::LegacyPnpm
        } else {
            return None;
        };
        let file_type = file_type?;
        let shaped = match kind {
            StoreKind::PnpmModulesYaml => file_type.is_file(),
            _ => file_type.is_dir(),
        };
        shaped.then_some(kind)
    }
}

/// Decode a `.bun` store entry name (`<name>@<version>`, a peer set
/// appended as `+<hash>`, scoped `@scope+leaf@…`). The pnpm decoder reads
/// the name exactly, but would keep a `+<hash>` tail as part of the
/// version, and a `+` is also how a real build-metadata version is
/// spelled: such names are left undecoded (probeable), never guessed.
fn decode_bun_store_entry_name(entry_name: &str) -> Option<(String, String)> {
    decode_pnpm_store_entry_name(entry_name).filter(|(_, version)| !version.contains('+'))
}

/// Whether the `.bun` entry `entry_name` of `store` is a link into Bun's
/// global store (`[install] globalStore`, Bun >= 1.3.14, #635): every
/// entry is then a link to `<cache>/links/<entry_name>-<hash>`, a dir
/// shared by every project on the machine. The entry is still this
/// project's installed copy (its transitive dependencies live nowhere
/// else), so it is walked: VEX must see its bytes, and agent apply and
/// rollback refuse it as shared (see [`crate::patch::shared_store`])
/// instead of reporting it as not installed. Other links are skipped.
fn is_bun_global_store_link_sync(store: &Path, entry_name: &str) -> bool {
    std::fs::canonicalize(store.join(entry_name)).is_ok_and(|real| {
        real.is_dir() && crate::patch::shared_store::is_bun_global_store_entry(&real, entry_name)
    })
}

/// Whether `project_root` was installed with Bun's global store (#635):
/// some `node_modules/.bun/<entry>` is a link into
/// `<cache>/links/<entry>-<hash>`. Read from the installed tree rather
/// than bunfig.toml or `BUN_INSTALL_GLOBAL_STORE`, which may not match
/// the layout the last install actually wrote. Stops at the first such
/// link; only links are resolved.
pub fn bun_uses_global_store(project_root: &Path) -> bool {
    let store = project_root.join("node_modules").join(".bun");
    let Ok(entries) = std::fs::read_dir(&store) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.file_type().is_ok_and(|ft| ft.is_symlink())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| is_bun_global_store_link_sync(&store, name))
    })
}

/// The `.bun` store entries an install can still load (#599), with the
/// `node_modules` listings of the entries the walk read (by entry name,
/// so the scan does not list them a second time); `None` when the walk
/// cannot tell, and every entry must be kept. Bun never prunes its store:
/// an in-place `bun install` that re-resolves a package (a hosted tarball
/// rewire, a version bump) writes a new entry, re-links every dependent
/// to it and leaves the old `<name>@<version>` dir behind with nothing
/// pointing at it. Such an orphan is not an installed copy, and a
/// judgement of the live install (the scan, `vex`) must not count it.
/// Restoring operations still must (rollback, remove): a later install
/// that resolves back to that version re-links the orphan as it is, so
/// only those judgement callers use this.
///
/// An entry is live when a link reaches it from the `node_modules`
/// holding the store, from Bun's hidden hoist dir `.bun/node_modules`
/// (every store package resolves through it), from a workspace member's
/// `node_modules`, or from a live entry's `node_modules`. The members are
/// the ones Bun itself installs (see
/// [`bun_workspace_member_node_modules_sync`]), read only when the cheaper
/// seeds leave some entry unreached; when they cannot be read, nothing
/// is dropped. A stale link Bun left behind still counts: the runtime
/// resolves through it. A store no link reaches at all gives no evidence
/// either way, so every entry is kept.
///
/// A first, quick walk guesses link targets by name (see
/// [`BunStoreNames`]), which keeps a clean store's walk to the listings
/// the scan reads anyway. The guesses only ever over-reach, except that an
/// alias link can defeat one (`lp` linking `left-pad@…` while an `lp@…`
/// entry exists), so when the quick walk leaves any entry unreached, the
/// store is walked again reading every link before anything is dropped.
///
/// With Bun's global store (#635) the entries are links into the shared
/// `<cache>/links`, whose entries link their dependencies to one another
/// there, never back into this `.bun`: the walk follows them through the
/// cache, mapping each cache entry back to the `.bun` link naming it (see
/// [`BunStoreDirs`]). Bun leaves an orphaned link behind exactly as it
/// leaves an orphaned dir, and judges liveness the same way.
fn live_bun_store_entries_sync(
    store_path: &Path,
    candidates: &[ListedEntry],
) -> Option<LiveBunStore> {
    if candidates.is_empty() {
        return None;
    }
    let dirs = BunStoreDirs::new(store_path, candidates)?;
    let importer = store_path.parent()?;
    let root = match importer.parent() {
        Some(root) if !root.as_os_str().is_empty() => root,
        _ => Path::new("."),
    };
    let names = BunStoreNames::new(candidates);
    // The quick walk reads every entry's listing (the scan reads them
    // anyway) in one parallel pass up front, instead of one pass per
    // frontier: each pass costs a round of the walk pool waking and
    // parking for little work (#578).
    let mut quick_reads: Vec<Option<BunStoreRead>> =
        par_map((0..candidates.len()).collect::<Vec<usize>>(), |index| {
            let nm = dirs.entry_node_modules(&Reached::Entry(index));
            Some(read_bun_store_node_modules_sync(&nm, &dirs, Some(&names)))
        });
    // Read at most once, shared by both walks.
    let mut members: Option<Option<Vec<PathBuf>>> = None;
    let mut walk = |unique: Option<&BunStoreNames>,
                    mut read: Option<&mut [Option<BunStoreRead>]>| {
        let mut live = LiveBunStore::new(candidates.len());
        let seeds = [store_path.join("node_modules"), importer.to_path_buf()];
        reach_bun_store_entries_sync(&seeds, &dirs, unique, &mut live, read.as_deref_mut())?;
        if live.unreached() {
            let members = members
                .get_or_insert_with(|| bun_workspace_member_node_modules_sync(root))
                .as_deref()?;
            reach_bun_store_entries_sync(members, &dirs, unique, &mut live, read)?;
        }
        live.any().then_some(live)
    };
    let quick = walk(Some(&names), Some(&mut quick_reads))?;
    if !quick.unreached() {
        return Some(quick);
    }
    walk(None, None)
}

/// The packages pnpm's current lockfile (`<virtual store>/lock.yaml`,
/// rewritten on every install) says the install uses; `None` when there
/// is none or it cannot be read in full, and then no entry is dropped.
fn pnpm_current_lockfile_sync(
    store_path: &Path,
) -> Option<crate::formats::pnpm::InstalledPackages> {
    let text = crate::utils::fs::read_regular_to_string_sync(&store_path.join("lock.yaml")).ok()?;
    crate::formats::pnpm::InstalledPackages::from_lock_text(&text)
}

/// Whether the pnpm store entry `entry_name` is an orphan (#1197): pnpm
/// 7–11 keep a removed or upgraded-away package's entry until
/// `modules-cache-max-age` (7 days) expires and pnpm 12 until `pnpm prune`,
/// with nothing linking to it. It is one when the package it holds — named
/// by the entry (a registry `name@version` entry, or a `name@file+…`
/// tarball entry) and confirmed by its package.json — is not in the
/// current lockfile. An entry that cannot be named or read stays.
///
/// This tells which packages the install holds, by name and version,
/// which is what the scan lists. Which of two entries holding the same
/// name and version the install loads is another question, answered by
/// [`live_pnpm_store_entries_under_sync`].
fn orphaned_pnpm_store_entry_sync(
    store_path: &Path,
    entry_name: &str,
    installed: &crate::formats::pnpm::InstalledPackages,
) -> bool {
    let (name, version) = match decode_pnpm_store_entry_name(entry_name) {
        Some((name, version)) => (name, Some(version)),
        None => match entry_name.get(1..).and_then(|rest| rest.find("@file+")) {
            Some(at) => (entry_name[..at + 1].replace('+', "/"), None),
            None => return false,
        },
    };
    // The common case, a live registry entry, costs no read.
    if version
        .as_deref()
        .is_some_and(|version| installed.contains(&name, version))
    {
        return false;
    }
    let manifest = store_path
        .join(entry_name)
        .join("node_modules")
        .join(&name)
        .join("package.json");
    let Some((found_name, found_version)) = read_package_json_sync(&manifest) else {
        return false;
    };
    found_name == name
        && version.is_none_or(|version| version == found_version)
        && !installed.contains(&name, &found_version)
}

/// The `.pnpm` store entries an install can still load, by name (#2353);
/// `None` when that cannot be told, and every entry must be kept. pnpm
/// keeps an entry it no longer uses (see
/// [`orphaned_pnpm_store_entry_sync`]), and an in-place `pnpm install`
/// that takes a package from another source under the same name and
/// version (a hosted patch routed through its own registry, a vendored
/// `file:` tarball) writes a new entry, links the project to it and
/// leaves the old `<name>@<version>` dir behind. The current lockfile
/// still lists that name and version, so a check of each installed copy
/// (`vex`) judges an entry by the links instead, as for Bun (see
/// [`live_bun_store_entries_sync`]); rollback and remove still restore
/// the orphan.
///
/// The links read are all the links there are, not the ones pnpm should
/// have written: every symbolic link below `tree`, whatever its directory
/// is named, and below what a link leads to outside it (see
/// [`links_reached_from_sync`]; `sweeps` holds what was read so far). An
/// entry is live when a link that sits outside the store's
/// entries resolves into it, or a link inside a live entry does. So an
/// entry left out is one that only other left-out entries link, and no
/// path that starts outside them leads into it. Such chains are what a
/// hosted scan leaves: a dependent that names the patched package as a
/// peer gets a new entry of its own
/// (`<dependent>_<name>@socket-<id>+<version>`), and its old entry keeps
/// its link to the old one (measured on pnpm 11.29.0 and 12.25.1).
///
/// `tree` is the outer of the directory `scanned` and the workspace's
/// root (the directory that holds the store's `node_modules`, or the one
/// a `modulesDir` setting points from). Nothing above it is read for its
/// own sake: pnpm writes no link there into a store below it.
///
/// A link that leads out of `tree` is followed (see
/// [`links_reached_from_sync`]): the directory behind it is read, and
/// each `node_modules` above that directory, up to the home directory.
/// Only so is a directory above `tree` read: when a link leads to it, or
/// to a directory below it. Not on Windows, where a directory outside
/// `tree` is not read.
///
/// Every entry is kept wherever a link may have gone unread:
///
/// - when neither of the two directories holds the other (a
///   `node_modules` that is a link to another checkout's, a global
///   install), or the directory that holds the store's `node_modules`
///   lies above the git checkout the scan runs in, or above the scanned
///   directory at or above the home directory, which a project run does
///   not read
///   ([`upward_readable`](crate::utils::repo_root::upward_readable));
/// - when the install record beside the store (`.modules.yaml`) does not
///   name it, or there is none and neither does the one in the modules
///   dir that the settings beside the store name (pnpm before 10.12
///   leaves the store where it is under a `modulesDir`), or the record
///   is not of the isolated linker over a flat store (see
///   [`Layout::is_isolated`](crate::formats::pnpm::modules_yaml::Layout::is_isolated):
///   `node-linker=hoisted` and `pnp`, whose loaders name store paths
///   without a link, `shamefully-hoist`, another layout version);
/// - without the lockfile pnpm writes in the store, or when it or
///   `pnpm-lock.yaml` cannot be read or lays its importers out in a way
///   pnpm does not write;
/// - when a workspace member one of the two lockfiles names is not a
///   directory inside the workspace's root. pnpm links each member's
///   dependencies below the member, so a member outside has links the
///   sweep does not read. The root is the directory that holds the
///   store's `node_modules`, or, under a `modulesDir` of more than one
///   level, the nearest directory above it whose `modulesDir` setting
///   names that `node_modules` (pnpm 10.12 and later put the store
///   there); with members found at neither, the root is not known;
/// - when a directory that is read, the type of one of its children or
///   the target of a link cannot be read, or what is read comes to more
///   than [`LINK_SWEEP_BUDGET`] directories and links;
/// - when a link leads to the home directory or a directory above it, or
///   to a file outside what is read that has a `node_modules` in a
///   directory above it: what that file loads by paths of its own is not
///   read;
/// - on Windows, when a link leads to a directory outside `tree`;
/// - when a link resolves to the store itself, into it by a path that is
///   spelled another way than the store's (macOS reaches a volume under
///   `/System/Volumes/Data` as well, and a file system that folds case
///   need not give one spelling back), or to a child of the store that
///   could be an entry and is not one of those listed, so that its entry
///   cannot be named;
/// - when no link reaches any entry (`symlink=false`).
fn live_pnpm_store_entries_under_sync(
    store_path: &Path,
    scanned: &Path,
    home: Option<&Path>,
    budget: usize,
    sweeps: &mut HashMap<PathBuf, Option<Arc<Vec<SweptLink>>>>,
) -> Option<HashSet<OsString>> {
    use crate::constants::npm_family::PNPM_LOCK;
    use crate::formats::pnpm::grammar::is_pnpm_lock_text;
    use crate::formats::pnpm::modules_yaml::Layout;
    use crate::formats::pnpm::workspace::lock_text_member_importers_exact;
    use crate::utils::fs::read_regular_to_string_sync;
    use crate::utils::relpath::normalize_lexically;
    use crate::utils::repo_root::{upward_readable, ReadScope};

    let store = std::fs::canonicalize(store_path).ok()?;
    let nm = store.parent()?;
    let beside = nm.parent()?;
    let scanned = std::fs::canonicalize(scanned).ok()?;
    // A directory of the project is read when it lies below the scanned
    // directory, or holds it and may be read from there: like any other
    // file a project run looks up above the scanned directory, not past
    // the checkout, and not at the home directory.
    let readable = |dir: &Path| {
        dir.starts_with(&scanned)
            || (scanned.starts_with(dir)
                && (dir == scanned
                    || (!crate::utils::repo_root::at_or_above_home(dir, home)
                        && upward_readable(ReadScope::Workspace, &scanned, dir))))
    };
    // The workspace's root, which the lockfiles name their importers
    // from: the directory beside `node_modules`, where `pnpm-lock.yaml`
    // is. Under a `modulesDir` of more than one level there is none
    // there (pnpm 10.12 and later put the store in `<modulesDir>/.pnpm`),
    // and the root is the nearest directory above whose own settings
    // name that `node_modules` as its `modulesDir`. Nothing of a store
    // is read before a root that may be read is found.
    let beside_readable = readable(beside);
    let lock_beside = beside_readable
        && std::fs::metadata(beside.join(PNPM_LOCK)).is_ok_and(|lock| lock.is_file());
    let mut project = lock_beside.then_some(beside);
    if project.is_none() {
        for above in beside.ancestors().skip(1) {
            // A level that neither holds the scanned directory nor lies
            // below it says nothing: the root may be further up.
            if !above.starts_with(&scanned) && !scanned.starts_with(above) {
                continue;
            }
            if !readable(above) {
                break;
            }
            let installs_here = super::pnpm_layout::declared_modules_dir(above)
                .and_then(|dir| std::fs::canonicalize(dir).ok())
                .is_some_and(|dir| dir == nm);
            if installs_here {
                project = Some(above);
                break;
            }
        }
    }
    let project = match project {
        Some(project) => project,
        None if beside_readable => beside,
        None => return None,
    };
    // The install record of this store: the one beside it, which rules
    // the store out when it is of another linker or names another store.
    // Only where there is none beside it may a `modulesDir` have moved
    // the links and the record but not the store (pnpm before 10.12):
    // the record is then the one in the modules dir that the settings of
    // the directory beside the store name.
    let record_names_store = |modules_dir: &Path| -> Option<bool> {
        let record = match read_regular_to_string_sync(&modules_dir.join(PNPM_MODULES_YAML)) {
            Ok(record) => record,
            Err(e) if not_there(&e) => return None,
            Err(_) => return Some(false),
        };
        Some(
            Layout::parse(&record)
                .filter(Layout::is_isolated)
                .and_then(|layout| layout.virtual_store_dir)
                .and_then(|dir| std::fs::canonicalize(modules_dir.join(dir)).ok())
                .is_some_and(|recorded| recorded == store),
        )
    };
    let recorded = record_names_store(nm).unwrap_or_else(|| {
        super::pnpm_layout::declared_modules_dir(beside)
            .is_some_and(|dir| record_names_store(&dir) == Some(true))
    });
    if !recorded {
        return None;
    }
    let current = read_regular_to_string_sync(&store.join("lock.yaml"))
        .ok()
        .filter(|text| is_pnpm_lock_text(text))?;
    // Every importer of both lockfiles is a directory inside the root.
    let wanted = match read_regular_to_string_sync(&project.join(PNPM_LOCK)) {
        Ok(wanted) => Some(wanted),
        Err(e) if not_there(&e) => None,
        Err(_) => return None,
    };
    for lock in [Some(&current), wanted.as_ref()].into_iter().flatten() {
        for member in lock_text_member_importers_exact(lock)? {
            let member = Path::new(&member);
            if member.is_absolute() {
                return None;
            }
            // A member that climbs out of `project` does not normalize.
            let member = std::fs::canonicalize(project.join(normalize_lexically(member)?)).ok()?;
            if !member.starts_with(project) || !std::fs::metadata(&member).ok()?.is_dir() {
                return None;
            }
        }
    }
    let tree = if project.starts_with(&scanned) {
        scanned.as_path()
    } else if scanned.starts_with(project) {
        // The project above the scanned directory is read like any other
        // file a project run looks up above it: not past the checkout.
        if !upward_readable(ReadScope::Workspace, &scanned, project) {
            return None;
        }
        project
    } else {
        return None;
    };
    let entries = pnpm_store_entry_names(list_dir_sync(&store))?;
    // Every link below `tree` and below what its links lead to: the same
    // for each store of the tree, so it is read once.
    let links = sweeps
        .entry(tree.to_path_buf())
        .or_insert_with(|| links_reached_from_sync(tree, home, budget).map(Arc::new))
        .clone()?;

    // Wherever a link leads, it may lie in the store by another spelling
    // of the store's path: each directory above its target is held
    // against the store by identity, once (nothing is read or waited on:
    // a target may be a pipe).
    let store_id = file_id(&store)?;
    let mut elsewhere: HashSet<&Path> = HashSet::new();
    for link in links.iter() {
        if link.target.starts_with(&store) {
            // The store itself: a path through the link names any entry.
            if link.target == store {
                return None;
            }
            continue;
        }
        for dir in link.target.ancestors() {
            // A directory above the store is not the store, and neither
            // is any above that: they need not be asked (Windows opens a
            // directory to tell, which a file server may not allow).
            if store.starts_with(dir) || !elsewhere.insert(dir) {
                break;
            }
            if file_id(dir).is_none_or(|id| id == store_id) {
                return None;
            }
        }
    }

    // The entry of this store that a real path lies in.
    let entry_of = |path: &Path| -> Option<&OsStr> {
        match path.strip_prefix(&store).ok()?.components().next()? {
            std::path::Component::Normal(name) => entries.get(name).map(OsString::as_os_str),
            _ => None,
        }
    };
    // Whether a real path lies in a child of this store that could be an
    // entry and is not one of the listed ones: a file, or an entry spelled
    // another way than it is listed (not every file system that folds
    // case gives the one spelling back).
    let in_unlisted_child = |path: &Path| {
        let child = path.strip_prefix(&store).ok();
        match child.and_then(|rest| rest.components().next()) {
            Some(std::path::Component::Normal(name)) => {
                is_pnpm_store_entry_name(name) && !entries.contains(name)
            }
            _ => false,
        }
    };
    let mut live: HashSet<&OsStr> = HashSet::new();
    let mut frontier: Vec<&OsStr> = Vec::new();
    // The entries each entry's own links resolve into.
    let mut linked: HashMap<&OsStr, Vec<&OsStr>> = HashMap::new();
    for link in links.iter() {
        let Some(target) = entry_of(&link.target) else {
            if in_unlisted_child(&link.target) {
                return None;
            }
            continue;
        };
        match entry_of(&link.path) {
            Some(source) if source == target => {}
            Some(source) => linked.entry(source).or_default().push(target),
            None => {
                if live.insert(target) {
                    frontier.push(target);
                }
            }
        }
    }
    while let Some(entry) = frontier.pop() {
        for target in linked.remove(entry).into_iter().flatten() {
            if live.insert(target) {
                frontier.push(target);
            }
        }
    }
    (!live.is_empty()).then(|| live.into_iter().map(OsStr::to_os_string).collect())
}

/// Every link below `tree` and below what a link leads to outside it,
/// with the real path each resolves to; `None` when they cannot all be
/// read.
///
/// Node loads what a link leads to from where it really is. So a
/// directory behind a link that leads out of what was read is read like
/// `tree`, and so is each `node_modules` in a directory above it, which
/// is where node looks up the packages of what it loads from there (a
/// member that left the workspace keeps the links pnpm wrote for it, and
/// Bazel's `bazel-*` links lead into an output tree with links of its
/// own). A `node_modules` that is a link itself is one more link, and
/// what it leads to is read the same way. A directory is read once: one
/// that holds directories already read is read around them.
///
/// The home directory and what lies above it are not read (git's own
/// home rule, see [`at_or_above_home`](crate::utils::repo_root::at_or_above_home)):
/// a `node_modules` there is not looked at, and a link to a directory
/// there leaves the answer unknown. So does a link to a file outside
/// with a `node_modules` in a directory above it: what that file loads
/// by paths of its own is not read. The home directory is told by what
/// names it however its path is spelled ([`file_id`]), not by its path
/// alone. `budget` holds for all the directories and links read, and for
/// each `node_modules` looked for.
///
/// On Windows a directory outside `tree` is not read: a link that leads
/// to one leaves the answer unknown, and only `tree` is read there. A
/// link to a file outside is judged there as everywhere.
fn links_reached_from_sync(
    tree: &Path,
    home: Option<&Path>,
    budget: usize,
) -> Option<Vec<SweptLink>> {
    use crate::utils::repo_root::at_or_above_home;
    use std::ops::Bound;

    // The home directory and the ones above it, by path and by identity:
    // a link may spell one another way (macOS reaches a volume under
    // `/System/Volumes/Data` as well).
    let home_ids: Vec<_> = home
        .into_iter()
        .flat_map(Path::ancestors)
        .filter_map(file_id)
        .collect();
    let not_read = |dir: &Path| {
        at_or_above_home(dir, home)
            || (!home_ids.is_empty() && file_id(dir).is_some_and(|id| home_ids.contains(&id)))
    };

    let mut links: Vec<SweptLink> = Vec::new();
    // The directories read (in order, so that those below one are found
    // without going through them all), and those still to read.
    let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::from([tree.to_path_buf()]);
    let mut queued: HashSet<PathBuf> = queue.iter().cloned().collect();
    // Directories whose `node_modules` was looked for.
    let mut above: HashSet<PathBuf> = HashSet::new();
    // The files that links lead to outside what was read at the time.
    let mut files: Vec<PathBuf> = Vec::new();
    let mut left = budget;
    let inside =
        |roots: &BTreeSet<PathBuf>, path: &Path| path.ancestors().any(|dir| roots.contains(dir));
    while let Some(root) = queue.pop_front() {
        if inside(&roots, &root) {
            continue;
        }
        // Read around what was read already: the directories below
        // `root` sort right after it.
        let read: HashSet<PathBuf> = roots
            .range::<Path, _>((Bound::Excluded(root.as_path()), Bound::Unbounded))
            .take_while(|done| done.starts_with(&root))
            .cloned()
            .collect();
        let sweep = sweep_tree_sync(&root, left, &read).ok()?;
        left -= sweep.cost;
        roots.insert(root);
        // What the links of this directory lead to outside what is read.
        let mut targets: VecDeque<PathBuf> =
            sweep.links.iter().map(|link| link.target.clone()).collect();
        links.extend(sweep.links);
        while let Some(target) = targets.pop_front() {
            if inside(&roots, &target) || queued.contains(&target) {
                continue;
            }
            if !target.is_dir() {
                files.push(target);
                continue;
            }
            // Windows: a directory outside is not read there, where links
            // are made and resolved another way and this was not run.
            if cfg!(windows) || not_read(&target) {
                return None;
            }
            for dir in target.ancestors().skip(1) {
                if above.contains(dir) || not_read(dir) {
                    break;
                }
                above.insert(dir.to_path_buf());
                left = left.checked_sub(1)?;
                let nm = dir.join("node_modules");
                let real = match std::fs::canonicalize(&nm) {
                    Ok(real) if real.is_dir() => real,
                    Ok(_) => continue,
                    Err(e) if leads_nowhere(&e) => continue,
                    Err(_) => return None,
                };
                if real == nm {
                    if queued.insert(real.clone()) {
                        queue.push_back(real);
                    }
                } else {
                    // A link like any other: it may lead into a store,
                    // and what it leads to is read in its turn.
                    links.push(SweptLink {
                        path: nm,
                        target: real.clone(),
                    });
                    targets.push_back(real);
                }
            }
            if queued.insert(target.clone()) {
                queue.push_back(target);
            }
        }
    }
    // A file outside everything that was read: what it loads by paths of
    // its own is not read, so it must have no `node_modules` to load
    // packages from. One inside what was read in the end is like any
    // other file there.
    let mut above_files: HashSet<&Path> = HashSet::new();
    for file in &files {
        if inside(&roots, file) {
            continue;
        }
        for dir in file.ancestors().skip(1) {
            if above_files.contains(dir) || not_read(dir) {
                break;
            }
            above_files.insert(dir);
            left = left.checked_sub(1)?;
            match std::fs::metadata(dir.join("node_modules")) {
                Ok(meta) if meta.is_dir() => return None,
                Ok(_) => {}
                Err(e) if leads_nowhere(&e) => {}
                Err(_) => return None,
            }
        }
    }
    Some(links)
}

/// Whether a link failed to resolve because it leads nowhere: its target
/// is not there, a level of its path is a file, or it loops. Nothing is
/// loaded through such a link, so it is left out; any other failure (a
/// directory that cannot be searched) leaves the answer unknown.
///
/// Windows is read by its own error codes, not by the kinds `std` folds
/// them into: `NotFound` also holds a drive or a network path that cannot
/// be reached, which says nothing of what is there. The codes are the
/// ones a junction of each kind fails with (measured on Windows Server
/// 2025: see `test_links_that_lead_nowhere_fail_with_the_errors_read_as_such`).
fn leads_nowhere(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            ERROR_CANT_RESOLVE_FILENAME, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
        };
        // No such name, no such directory on the way to it (a level that
        // is a file reads the same), and a loop.
        const NOWHERE: [u32; 3] = [
            ERROR_FILE_NOT_FOUND,
            ERROR_PATH_NOT_FOUND,
            ERROR_CANT_RESOLVE_FILENAME,
        ];
        error
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
            .is_some_and(|code| NOWHERE.contains(&code))
    }
    #[cfg(not(windows))]
    {
        use std::io::ErrorKind;
        if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
            return true;
        }
        #[cfg(unix)]
        {
            error.raw_os_error() == Some(libc::ELOOP)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// Whether the link at `link`, which failed to resolve with `error`,
/// leads nowhere ([`leads_nowhere`]).
///
/// Resolving a link opens what it leads to and then names it, and the
/// name can fail where the target is there: on Windows a volume without a
/// drive letter has no path of the kind `canonicalize` gives, and the
/// failure reads like a directory that is missing. So the target is asked
/// for by itself as well, and the link leads nowhere only when that fails
/// the same way.
///
/// On Windows a drive letter or a share is there for one session and not
/// for another (a mapped drive is not seen by an elevated process), and a
/// link into one that is not there fails like a link to a directory that
/// is missing. What it leads to cannot be told then, so the drive or
/// share that the link's own target names must be there.
fn link_leads_nowhere(link: &Path, error: &std::io::Error) -> bool {
    if !leads_nowhere(error) || !std::fs::metadata(link).is_err_and(|e| leads_nowhere(&e)) {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::Component;
        let Ok(target) = std::fs::read_link(link) else {
            return false;
        };
        match target.components().next() {
            // A relative target is on the volume of the link itself.
            Some(prefix @ Component::Prefix(_)) => {
                let root: PathBuf = [prefix, Component::RootDir].into_iter().collect();
                std::fs::metadata(root).is_ok()
            }
            _ => true,
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Whether a read failed because nothing is there by that name. An error
/// of the system is read by its own code on Windows, as [`leads_nowhere`]
/// reads one: the `NotFound` kind also holds a network path that cannot
/// be reached, which says nothing of what is there.
fn not_there(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        return u32::try_from(code)
            .is_ok_and(|code| code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND);
    }
    error.kind() == std::io::ErrorKind::NotFound
}

/// What names one file however its path is spelled: two paths lead to one
/// file when their ids are equal.
#[derive(PartialEq)]
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
struct FileId {
    /// The device and the inode.
    #[cfg(unix)]
    inode: (u64, u64),
    /// A handle to the file. Windows names a file by the serial number
    /// of its volume and its index there, which it reads from a handle
    /// and keeps unchanged only for as long as one is open.
    #[cfg(windows)]
    handle: same_file::Handle,
}

/// The [`FileId`] of the file at `path`; `None` when it cannot be read,
/// and on a platform that has none. Unix reads it with `stat`, so nothing
/// is opened (a link may lead to a named pipe). Windows has no `stat`:
/// the file is opened the way `std::fs::metadata` opens it there, with no
/// access to what it holds, which reads nothing and waits on nothing.
fn file_id(path: &Path) -> Option<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        Some(FileId {
            inode: (meta.dev(), meta.ino()),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        // The flag is what lets a directory be opened.
        let file = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .ok()?;
        let handle = same_file::Handle::from_file(file).ok()?;
        Some(FileId { handle })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// Whether a child of a pnpm store named `name` can be an entry dir: not
/// the hidden metadata, and not the `node_modules` hoist dir.
fn is_pnpm_store_entry_name(name: &OsStr) -> bool {
    !name.as_encoded_bytes().starts_with(b".") && name != "node_modules"
}

/// The names of the entry dirs of a pnpm store, from its listing: every
/// real dir but the hidden metadata and the `node_modules` hoist dir.
/// `None` when the listing is cut short or the type of a child that is
/// not hidden cannot be read: an entry left out would read as one nothing
/// links.
fn pnpm_store_entry_names(listing: Listing) -> Option<HashSet<OsString>> {
    if !listing.complete {
        return None;
    }
    let mut entries = HashSet::new();
    for child in listing.entries {
        if child.name_str.starts_with('.') {
            continue;
        }
        if child.file_type?.is_dir() && is_pnpm_store_entry_name(&child.name) {
            entries.insert(child.name);
        }
    }
    Some(entries)
}

/// A symbolic link [`sweep_tree_sync`] found.
struct SweptLink {
    /// Where the link is: a path below the swept tree, through real
    /// directories alone.
    path: PathBuf,
    /// The real path it resolves to.
    target: PathBuf,
}

/// How many directories and links [`links_reached_from_sync`] reads
/// before it gives up, in the project and in what its links lead to: more
/// than this is no single project (a home directory, a disk), and the
/// caller keeps every store entry instead of waiting on it. A monorepo
/// with a store of 5,200 entries holds about 98,000 directories and
/// 20,000 links; the output tree of a Bazel workspace of 1,200 packages
/// adds about 16,000 directories and 7,000 links. The links are kept, so
/// this bounds the memory as well.
const LINK_SWEEP_BUDGET: usize = 500_000;

/// The links of one tree ([`sweep_tree_sync`]).
struct Sweep {
    links: Vec<SweptLink>,
    /// The directories and links read for it.
    cost: usize,
}

/// Why a tree has no [`Sweep`].
enum NoSweep {
    /// A directory, the type of a child or the target of a link cannot be
    /// read: so it is on every read.
    Unreadable,
    /// It holds more than the budget that was left.
    OverBudget,
}

/// [`sweep_tree_sync`]'s links, for a caller with one tree.
#[cfg(test)]
fn links_below_within_sync(tree: &Path, budget: usize) -> Option<Vec<SweptLink>> {
    sweep_tree_sync(tree, budget, &HashSet::new())
        .ok()
        .map(|sweep| sweep.links)
}

/// [`links_below_within_sync`] under [`LINK_SWEEP_BUDGET`].
#[cfg(test)]
fn links_below_sync(tree: &Path) -> Option<Vec<SweptLink>> {
    links_below_within_sync(tree, LINK_SWEEP_BUDGET)
}

/// Every symbolic link below the real directory `tree` that resolves,
/// with the real path it resolves to. No directory is skipped by name
/// (hidden ones, `vendor`, `dist`, a package's own `node_modules`: a
/// loader can start in any of them), and a link is listed, never
/// followed: what lies behind it is either in the tree, and read there,
/// or outside it. A link that leads nowhere (see [`leads_nowhere`]) is
/// left out.
///
/// The directories in `read` are not entered: they were read already.
///
/// No answer when it would not be complete: a directory, the type of a
/// child or the target of a link cannot be read, or the tree holds more
/// than `budget` directories (itself included) and links. Each level of
/// the tree is read in parallel.
fn sweep_tree_sync(tree: &Path, budget: usize, read: &HashSet<PathBuf>) -> Result<Sweep, NoSweep> {
    let mut links = Vec::new();
    let mut frontier = vec![tree.to_path_buf()];
    let mut left = budget;
    while !frontier.is_empty() {
        left = left
            .checked_sub(frontier.len())
            .ok_or(NoSweep::OverBudget)?;
        let reads = par_map(frontier, |dir| {
            let mut links = Vec::new();
            let mut dirs = Vec::new();
            let children = match std::fs::read_dir(&dir) {
                Ok(children) => children,
                // Removed since the directory above it was listed (a
                // build's temp dir): it holds no link any more.
                Err(e) if not_there(&e) && dir != tree => {
                    return Some((links, dirs));
                }
                Err(_) => return None,
            };
            for child in children {
                let child = child.ok()?;
                let file_type = child.file_type().ok()?;
                if file_type.is_dir() {
                    let path = child.path();
                    if !read.contains(&path) {
                        dirs.push(path);
                    }
                } else if file_type.is_symlink() {
                    let path = child.path();
                    match std::fs::canonicalize(&path) {
                        Ok(target) => links.push(SweptLink { path, target }),
                        Err(e) if link_leads_nowhere(&path, &e) => {}
                        Err(_) => return None,
                    }
                }
            }
            Some((links, dirs))
        });
        frontier = Vec::new();
        for read in reads {
            let (found, dirs) = read.ok_or(NoSweep::Unreadable)?;
            left = left.checked_sub(found.len()).ok_or(NoSweep::OverBudget)?;
            links.extend(found);
            frontier.extend(dirs);
        }
    }
    Ok(Sweep {
        links,
        cost: budget - left,
    })
}

/// How much of one copy [`package_bytes_digest_sync`] reads before it
/// gives up, in bytes and in files and links.
const SAME_BYTES_BUDGET: (u64, usize) = (64 * 1024 * 1024, 50_000);

/// Whether the package dirs `copies` hold the same files with the same
/// bytes. Copies of one release that came from one tarball do, as the
/// peer variants of a package; a copy that an install left behind and
/// the one it wrote from another source do not. `false` as well when a
/// copy cannot be read through, so that it is never taken for the same.
fn same_package_bytes_sync<'a>(copies: impl IntoIterator<Item = &'a Path>) -> bool {
    let mut digests = copies.into_iter().map(package_bytes_digest_sync);
    let Some(Some(first)) = digests.next() else {
        return false;
    };
    digests.all(|digest| digest == Some(first))
}

/// A digest of every file and link below the package dir `package`, by
/// path and bytes, the `.bin` of the package's own `node_modules` left
/// aside: pnpm writes the launchers of the package's commands there (and
/// nothing else, on 11.29.0 and 12.25.1), and those name the entry. The
/// dependencies a package bundles sit beside it and count. `None` when a
/// directory, a file or a link cannot be read, when a child is none of
/// the three, or past [`SAME_BYTES_BUDGET`].
fn package_bytes_digest_sync(package: &Path) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let (mut bytes_left, mut files_left) = SAME_BYTES_BUDGET;
    // Every file and link, by its path from `package`.
    let mut files: Vec<(PathBuf, bool)> = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(dir) = dirs.pop() {
        for child in std::fs::read_dir(package.join(&dir)).ok()? {
            let child = child.ok()?;
            let kind = child.file_type().ok()?;
            let path = dir.join(child.file_name());
            if kind.is_dir() {
                if !(dir == Path::new("node_modules") && child.file_name() == ".bin") {
                    dirs.push(path);
                }
            } else if kind.is_file() || kind.is_symlink() {
                files_left = files_left.checked_sub(1)?;
                files.push((path, kind.is_symlink()));
            } else {
                return None;
            }
        }
    }
    files.sort();
    let mut hasher = Sha256::new();
    for (path, is_link) in files {
        let bytes = if is_link {
            std::fs::read_link(package.join(&path))
                .ok()?
                .into_os_string()
                .into_encoded_bytes()
        } else {
            let file = package.join(&path);
            bytes_left = bytes_left.checked_sub(std::fs::metadata(&file).ok()?.len())?;
            crate::utils::fs::read_regular_to_bytes_sync(&file).ok()?
        };
        let name = path.as_os_str().as_encoded_bytes();
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name);
        hasher.update([u8::from(is_link)]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Some(hasher.finalize().into())
}

/// What [`live_bun_store_entries_sync`] found, by index into the
/// candidates it was given: the scan walks thousands of entries, so they
/// are tracked by position instead of hashed and cloned by name (#578).
struct LiveBunStore {
    /// Whether each candidate is live.
    live: Vec<bool>,
    /// How many of `live` are set.
    count: usize,
    /// Reached names that are no candidate (walked all the same).
    other: HashSet<OsString>,
    /// The `node_modules` listing of each candidate the walk read.
    listings: Vec<Option<Listing>>,
}

impl LiveBunStore {
    fn new(candidates: usize) -> Self {
        Self {
            live: vec![false; candidates],
            count: 0,
            other: HashSet::new(),
            listings: std::iter::repeat_with(|| None).take(candidates).collect(),
        }
    }

    /// Mark `entry` live: whether it was not already.
    fn insert(&mut self, entry: &Reached) -> bool {
        match entry {
            Reached::Entry(index) => {
                let fresh = !std::mem::replace(&mut self.live[*index], true);
                self.count += usize::from(fresh);
                fresh
            }
            Reached::Other(name) => !self.other.contains(name) && self.other.insert(name.clone()),
        }
    }

    /// Some candidate is not live.
    fn unreached(&self) -> bool {
        self.count < self.live.len()
    }

    /// Anything is live.
    fn any(&self) -> bool {
        self.count > 0 || !self.other.is_empty()
    }

    /// The names of every live entry.
    fn into_names(self, candidates: &[ListedEntry]) -> HashSet<OsString> {
        let mut names = self.other;
        names.extend(
            candidates
                .iter()
                .zip(self.live)
                .filter(|(_, live)| *live)
                .map(|(entry, _)| entry.name.clone()),
        );
        names
    }
}

/// A `.bun` entry a link reaches: a candidate (by index) or some other
/// name in the store.
enum Reached {
    Entry(usize),
    Other(OsString),
}

/// The `node_modules` dirs of the workspace members a Bun install at
/// `root` links: every member `bun.lock` lists under `workspaces`, plus
/// every dir the root `package.json` `workspaces` patterns match (the only
/// source for a binary `bun.lockb`). A pattern's `*` and `?` match any
/// name, dot-names included, and `!` exclusions are ignored: an extra
/// member can only keep an entry, never drop one. When the patterns cannot
/// be read (an unreadable or unparseable `package.json`, a `workspaces`
/// field of another shape, a `**` walk past its budget), a `bun.lock`
/// whose `workspaces` section parses is the member set on its own: Bun
/// rewrites it on every install, so it names every member the install
/// linked. Without one the member set cannot be known: `None`, and the
/// caller keeps every entry.
fn bun_workspace_member_node_modules_sync(root: &Path) -> Option<Vec<PathBuf>> {
    use crate::vendor::bun_lock_text::{is_plain_member_dir, workspace_member_dirs};

    // `Some` once the lock's `workspaces` section parsed (it always lists
    // the root, `""`).
    let locked: Option<Vec<PathBuf>> =
        match crate::utils::fs::read_regular_to_string_sync(&root.join("bun.lock")) {
            Ok(text) => {
                let lines: Vec<String> = text.lines().map(str::to_string).collect();
                let dirs = workspace_member_dirs(&lines);
                (!dirs.is_empty()).then(|| {
                    dirs.into_iter()
                        .filter(|dir| !dir.is_empty() && is_plain_member_dir(dir))
                        .map(|dir| root.join(dir))
                        .collect()
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
    let members = match bun_workspace_pattern_members_sync(root) {
        Some(mut members) => {
            members.extend(locked.into_iter().flatten());
            members
        }
        None => locked?,
    };
    let mut seen = HashSet::new();
    Some(
        members
            .into_iter()
            .map(|member| member.join("node_modules"))
            .filter(|nm| seen.insert(nm.clone()) && is_dir_sync(nm))
            .collect(),
    )
}

/// The dirs the root `package.json` `workspaces` patterns match (see
/// [`bun_workspace_member_node_modules_sync`]); `None` when they cannot be
/// read. No `package.json` has no members.
fn bun_workspace_pattern_members_sync(root: &Path) -> Option<Vec<PathBuf>> {
    let text = match crate::utils::fs::read_regular_to_string_sync(&root.join("package.json")) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    use crate::formats::package_json::Workspaces;

    // Bun refuses to install from a malformed field (#1900), so it names
    // no member set.
    let patterns = match Workspaces::parse_as_bun(&text)? {
        Workspaces::None => Vec::new(),
        Workspaces::Patterns(patterns) => patterns,
        Workspaces::Malformed(_) => return None,
    };
    let mut members = Vec::new();
    for pattern in &patterns {
        if pattern.starts_with('!') {
            continue;
        }
        members.extend(expand_workspace_pattern_sync(root, pattern)?);
    }
    Some(members)
}

/// The dirs below `root` a `workspaces` glob matches (`/`-separated; `*`,
/// `?` and `[...]` classes within one component, `**` any number of them), never inside a
/// `node_modules` and never through a link for `**`. `None` when a `**`
/// walk passes [`WORKSPACE_GLOB_DIR_BUDGET`] dirs.
fn expand_workspace_pattern_sync(root: &Path, pattern: &str) -> Option<Vec<PathBuf>> {
    let segments: Vec<&str> = pattern
        .trim()
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let mut dirs = vec![root.to_path_buf()];
    let mut budget = WORKSPACE_GLOB_DIR_BUDGET;
    for segment in segments {
        let mut next = Vec::new();
        for dir in dirs {
            if segment == "**" {
                // Zero or more components: `dir` itself and every real dir
                // below it.
                let mut stack = vec![dir];
                while let Some(dir) = stack.pop() {
                    budget = budget.checked_sub(1)?;
                    for entry in list_dir_sync(&dir).entries {
                        if entry.name_str != "node_modules"
                            && entry.file_type.is_some_and(|ft| ft.is_dir())
                        {
                            stack.push(dir.join(&entry.name));
                        }
                    }
                    next.push(dir);
                }
            } else if segment.contains(['*', '?', '[']) {
                let pattern: Vec<char> = segment.chars().collect();
                for entry in list_dir_sync(&dir).entries {
                    let name: Vec<char> = entry.name_str.chars().collect();
                    if entry.name_str != "node_modules"
                        && crate::utils::workspace_globs::segment_glob_matches(&pattern, &name)
                        && is_dir_sync(&dir.join(&entry.name))
                    {
                        next.push(dir.join(&entry.name));
                    }
                }
            } else {
                next.push(dir.join(segment));
            }
        }
        dirs = next;
    }
    Some(dirs)
}

/// How many dirs one `workspaces` `**` pattern may walk before the member
/// set is called unknown (see [`bun_workspace_member_node_modules_sync`]).
const WORKSPACE_GLOB_DIR_BUDGET: usize = 20_000;

/// Which entries of the Bun and pnpm stores of a crawled tree the install
/// still links (#599, #2353): an entry no link leads to is no installed
/// copy (see [`live_bun_store_entries_sync`] and
/// [`live_pnpm_store_entries_under_sync`]; a path to an entry that a file
/// spells out is not read), so a check of the live install
/// (`vex`, `apply --check`) drops the copies in it. Never for an
/// operation that restores copies. Each store is judged once, by the
/// same links whichever copies are asked about.
///
/// A pnpm store is judged only for a package version whose copies sit in
/// two or more of its entries and do not hold the same bytes in each (see
/// [`same_package_bytes_sync`]), which is what an in-place install that
/// changed the package's source leaves. Any other copy is kept as it is,
/// and the project is not read for it: one entry cannot hide a leftover,
/// and leaving out a copy that holds the same bytes as the others changes
/// no verdict (the peer variants of a package).
#[derive(Default)]
pub struct LiveStoreEntries {
    /// The directory the crawl scanned: the links below it decide which
    /// pnpm entries are live. `None` when there is none (a global
    /// install), and no pnpm entry is dropped.
    scanned: Option<PathBuf>,
    /// The stores judged so far, by real path: the names of their live
    /// entries, or `None` where that could not be told.
    stores: HashMap<PathBuf, Option<HashSet<OsString>>>,
    /// The links reached from each tree read so far (see
    /// [`links_reached_from_sync`]), so that several pnpm stores below one
    /// scanned directory share one read of it.
    sweeps: HashMap<PathBuf, Option<Arc<Vec<SweptLink>>>>,
    /// The home directory, which is not read, nor is anything above it
    /// (see [`links_reached_from_sync`]).
    home: Option<PathBuf>,
}

impl LiveStoreEntries {
    /// For a crawl of the project at `scanned` (the crawl's `cwd`); `None`
    /// for one that scans no project directory.
    pub fn new(scanned: Option<PathBuf>) -> Self {
        Self {
            scanned,
            home: crate::utils::repo_root::home(),
            ..Self::default()
        }
    }

    /// Drop from each list, the copies of one package version, every copy
    /// that sits in an orphaned store entry. Each store is judged once,
    /// however many lists and calls name it.
    pub async fn retain_live_copies<'a>(
        &mut self,
        lists: impl IntoIterator<Item = &'a mut Vec<PathBuf>>,
    ) {
        let lists: Vec<&mut Vec<PathBuf>> = lists.into_iter().collect();
        let copies: Vec<Vec<PathBuf>> = lists.iter().map(|list| list.to_vec()).collect();
        if copies.iter().all(Vec::is_empty) {
            return;
        }
        let mut judged = std::mem::take(self);
        let (orphans, judged) = run_walk(move || {
            let orphans: Vec<HashSet<PathBuf>> = copies
                .iter()
                .map(|copies| judged.orphaned_copies_sync(copies))
                .collect();
            (orphans, judged)
        })
        .await;
        *self = judged;
        for (list, orphans) in lists.into_iter().zip(orphans) {
            if !orphans.is_empty() {
                list.retain(|path| !orphans.contains(path));
            }
        }
    }

    /// Paths among `paths`, the copies of one package version, that are
    /// copies inside an orphaned `.bun` or `.pnpm` store entry, judged by
    /// where each canonicalizes, or, when that is out of every store (a
    /// Bun global store entry's shared dir, #635), by the `.bun` entry the
    /// path itself names.
    fn orphaned_copies_sync(&mut self, paths: &[PathBuf]) -> HashSet<PathBuf> {
        let located: Vec<(&PathBuf, StoreLayout, PathBuf, OsString, PathBuf)> = paths
            .iter()
            .filter_map(|path| {
                let real = std::fs::canonicalize(path).ok()?;
                let (layout, store, entry) = unpruned_store_entry_of(&real).or_else(|| {
                    let (layout, store, entry) = unpruned_store_entry_of(
                        &crate::utils::relpath::normalize_lexically_keeping_escapes(path),
                    )?;
                    if layout != StoreLayout::Bun {
                        return None;
                    }
                    Some((layout, std::fs::canonicalize(store).ok()?, entry))
                })?;
                Some((path, layout, store, entry, real))
            })
            .collect();
        // The pnpm stores that hold these copies in more than one entry
        // dir, and not as the same bytes in each.
        let mut entry_copies: HashMap<&Path, HashMap<&OsStr, &Path>> = HashMap::new();
        for (_, layout, store, entry, real) in &located {
            if *layout == StoreLayout::Pnpm && is_pnpm_store_entry_name(entry) {
                entry_copies
                    .entry(store.as_path())
                    .or_default()
                    .entry(entry.as_os_str())
                    .or_insert(real.as_path());
            }
        }
        // Nothing is read for a store that cannot be judged in any case.
        let judged = self.scanned.is_some();
        let split: HashSet<&Path> = entry_copies
            .into_iter()
            .filter(|(store, copies)| {
                judged
                    && copies.len() > 1
                    && !matches!(self.stores.get(*store), Some(None))
                    && !same_package_bytes_sync(copies.values().copied())
            })
            .map(|(store, _)| store)
            .collect();
        // A pnpm entry is left out only beside a linked entry of the same
        // version: with none linked, the version is judged as it stands.
        let mut orphans = HashSet::new();
        let mut unlinked: HashMap<&Path, Vec<&PathBuf>> = HashMap::new();
        let mut linked: HashSet<&Path> = HashSet::new();
        for (path, layout, store, entry, _) in &located {
            // Only an entry dir is judged: a copy that the hoist dir or a
            // hidden child of the store holds is in no entry.
            if *layout == StoreLayout::Pnpm
                && !(split.contains(store.as_path()) && is_pnpm_store_entry_name(entry))
            {
                continue;
            }
            let live = match self.stores.get(store) {
                Some(live) => live,
                None => {
                    let live = if *layout == StoreLayout::Pnpm {
                        self.scanned.as_deref().and_then(|scanned| {
                            live_pnpm_store_entries_under_sync(
                                store,
                                scanned,
                                self.home.as_deref(),
                                LINK_SWEEP_BUDGET,
                                &mut self.sweeps,
                            )
                        })
                    } else {
                        let candidates = pnpm_shaped_store_candidates_sync(store, StoreLayout::Bun);
                        live_bun_store_entries_sync(store, &candidates)
                            .map(|live| live.into_names(&candidates))
                    };
                    self.stores.entry(store.clone()).or_insert(live)
                }
            };
            let Some(orphaned) = live.as_ref().map(|live| !live.contains(entry)) else {
                continue;
            };
            if *layout != StoreLayout::Pnpm {
                if orphaned {
                    orphans.insert((*path).clone());
                }
            } else if orphaned {
                unlinked.entry(store.as_path()).or_default().push(*path);
            } else {
                linked.insert(store.as_path());
            }
        }
        for (store, paths) in unlinked {
            if linked.contains(store) {
                orphans.extend(paths.into_iter().cloned());
            }
        }
        orphans
    }
}

/// The `node_modules/.bun` or `node_modules/.pnpm` store a real path lies
/// in (the stores that keep entries nothing links any more), its layout,
/// and the name of the entry holding the path.
fn unpruned_store_entry_of(real: &Path) -> Option<(StoreLayout, PathBuf, OsString)> {
    let mut child: Option<&OsStr> = None;
    for dir in real.ancestors() {
        let layout = dir
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(pnpm_shaped_store_layout)
            .filter(|layout| matches!(layout, StoreLayout::Bun | StoreLayout::Pnpm));
        if let Some(layout) = layout {
            if dir.parent().and_then(Path::file_name) == Some(OsStr::new("node_modules")) {
                return Some((layout, dir.to_path_buf(), child?.to_os_string()));
            }
        }
        child = dir.file_name();
    }
    None
}

/// The quick walk's guesses: a link named for a package only one `.bun`
/// entry holds points at that entry, and a `@scope` dir none of whose
/// packages has a second entry links (at most) that scope's entries, so
/// neither is read. Only a package with several entries (where an orphan
/// hides) needs its links read.
struct BunStoreNames {
    /// Package name to the one candidate (by index) holding it.
    unique: HashMap<String, usize>,
    scopes: HashMap<String, Vec<usize>>,
}

impl BunStoreNames {
    fn new(candidates: &[ListedEntry]) -> Self {
        let mut by_package: HashMap<String, Option<usize>> = HashMap::new();
        for (index, entry) in candidates.iter().enumerate() {
            if let Some(package) = bun_store_entry_package(&entry.name_str) {
                by_package
                    .entry(package)
                    .and_modify(|only| *only = None)
                    .or_insert(Some(index));
            }
        }
        let mut unique = HashMap::new();
        let mut scopes: HashMap<String, Option<Vec<usize>>> = HashMap::new();
        for (package, only) in by_package {
            let scope = package.split_once('/').map(|(scope, _)| scope.to_string());
            match only {
                Some(entry) => {
                    if let Some(scope) = scope {
                        if let Some(entries) = scopes.entry(scope).or_insert(Some(Vec::new())) {
                            entries.push(entry);
                        }
                    }
                    unique.insert(package, entry);
                }
                None => {
                    if let Some(scope) = scope {
                        scopes.insert(scope, None);
                    }
                }
            }
        }
        let scopes = scopes
            .into_iter()
            .filter_map(|(scope, entries)| Some((scope, entries?)))
            .collect();
        Self { unique, scopes }
    }
}

/// The package a `.bun` entry name is for, spelled the way a link to it
/// is named (`@scope+leaf@…` is `@scope/leaf`); `None` without a version.
fn bun_store_entry_package(entry_name: &str) -> Option<String> {
    let skip = usize::from(entry_name.starts_with('@'));
    let at = skip + entry_name.get(skip..)?.find('@')?;
    let package = entry_name.get(..at).filter(|p| p.len() > skip)?;
    Some(if skip == 1 {
        package.replacen('+', "/", 1)
    } else {
        package.to_string()
    })
}

/// A `node_modules` dir's listing and the `.bun` entries its links reach
/// (see [`bun_store_link_targets_sync`]).
type BunStoreRead = (Option<Listing>, Option<Vec<Reached>>);

/// Read the `node_modules` dir `nm` for the orphan walk.
fn read_bun_store_node_modules_sync(
    nm: &Path,
    dirs: &BunStoreDirs,
    names: Option<&BunStoreNames>,
) -> BunStoreRead {
    let listing = read_dir_entries_sync(nm)
        .map(|(entries, complete)| Listing::from_entries(entries, complete));
    let targets = match &listing {
        Some(listing) => bun_store_link_targets_sync(nm, listing, dirs, names),
        None => Some(Vec::new()),
    };
    (listing, targets)
}

/// Add to `live` every `.bun` entry reachable through links from the
/// `seeds` dirs, following each reached entry's own `node_modules` links,
/// and record each candidate's listing. A candidate already read into
/// `read` is taken from there; the rest are read one frontier at a time,
/// each frontier's dirs in parallel. With `names`, targets are guessed by
/// name where they can be. `None` when a link reaches a global store
/// entry this store does not link (see [`BunStoreDirs::entry_of`]): what
/// lies past it cannot be told.
fn reach_bun_store_entries_sync(
    seeds: &[PathBuf],
    dirs: &BunStoreDirs,
    names: Option<&BunStoreNames>,
    live: &mut LiveBunStore,
    mut read: Option<&mut [Option<BunStoreRead>]>,
) -> Option<()> {
    let mut frontier: Vec<(Option<Reached>, Option<PathBuf>)> = seeds
        .iter()
        .filter_map(|nm| Some((None, Some(std::fs::canonicalize(nm).ok()?))))
        .collect();
    while !frontier.is_empty() {
        let mut visited = Vec::with_capacity(frontier.len());
        let mut unread = Vec::new();
        for (entry, nm) in frontier {
            let cached = match (&entry, read.as_deref_mut()) {
                (Some(Reached::Entry(index)), Some(read)) => read[*index].take(),
                _ => None,
            };
            match cached {
                Some((listing, targets)) => visited.push((entry, listing, targets)),
                None => {
                    let nm = match (nm, &entry) {
                        (Some(nm), _) => nm,
                        (None, Some(entry)) => dirs.entry_node_modules(entry),
                        (None, None) => continue,
                    };
                    unread.push((entry, nm));
                }
            }
        }
        visited.extend(par_map(unread, |(entry, nm)| {
            let (listing, targets) = read_bun_store_node_modules_sync(&nm, dirs, names);
            (entry, listing, targets)
        }));
        frontier = Vec::new();
        for (entry, listing, targets) in visited {
            if let (Some(Reached::Entry(index)), Some(listing)) = (entry, listing) {
                live.listings[index] = Some(listing);
            }
            for target in targets? {
                if live.insert(&target) {
                    frontier.push((Some(target), None));
                }
            }
        }
    }
    Some(())
}

/// Where a `.bun` store's entries really live, for the orphan walk: in the
/// (canonical) store dir itself, or, for each entry that is a link into
/// Bun's global store (#635), in its shared `<cache>/links/<entry>-<hash>`
/// dir, whose dependency links point at sibling cache dirs.
struct BunStoreDirs<'a> {
    real_store: PathBuf,
    /// The store's candidate entries, which [`Reached::Entry`] indexes.
    candidates: &'a [ListedEntry],
    /// Each candidate's index, by name.
    index: HashMap<&'a OsStr, usize>,
    /// The real dir of each global store entry, and the entry linking it.
    global: HashMap<PathBuf, usize>,
    /// The same, by entry.
    global_dirs: HashMap<usize, PathBuf>,
    /// The `links` dirs those real dirs sit in.
    global_links: HashSet<PathBuf>,
}

impl<'a> BunStoreDirs<'a> {
    /// `None` when the store or one of its global store links does not
    /// resolve.
    fn new(store_path: &Path, candidates: &'a [ListedEntry]) -> Option<Self> {
        let real_store = std::fs::canonicalize(store_path).ok()?;
        let mut global = HashMap::new();
        let mut global_dirs = HashMap::new();
        let mut global_links = HashSet::new();
        for (index, entry) in candidates.iter().enumerate() {
            if entry.file_type.is_some_and(|ft| ft.is_symlink()) {
                let real = std::fs::canonicalize(store_path.join(&entry.name)).ok()?;
                global_links.insert(real.parent()?.to_path_buf());
                global.insert(real.clone(), index);
                global_dirs.insert(index, real);
            }
        }
        let index = candidates
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.name.as_os_str(), index))
            .collect();
        Some(Self {
            real_store,
            candidates,
            index,
            global,
            global_dirs,
            global_links,
        })
    }

    /// The real `node_modules` dir of `entry`.
    fn entry_node_modules(&self, entry: &Reached) -> PathBuf {
        let name = match entry {
            Reached::Entry(index) => {
                if let Some(dir) = self.global_dirs.get(index) {
                    return dir.join("node_modules");
                }
                self.candidates[*index].name.as_os_str()
            }
            Reached::Other(name) => name.as_os_str(),
        };
        let mut nm = PathBuf::with_capacity(
            self.real_store.as_os_str().len() + name.len() + "/node_modules".len() + 1,
        );
        nm.push(&self.real_store);
        nm.push(name);
        nm.push("node_modules");
        nm
    }

    /// The entry named `name` of this store.
    fn reached(&self, name: &OsStr) -> Reached {
        match self.index.get(name) {
            Some(&index) => Reached::Entry(index),
            None => Reached::Other(name.to_os_string()),
        }
    }

    /// The entry a (lexical or real) path lies in: `Some(Some(entry))` in
    /// this store or one of its global store entries, `Some(None)` in some
    /// other entry of the same global store (not linked from this store,
    /// so its reach is unknown), `None` anywhere else.
    fn entry_of(&self, path: &Path) -> Option<Option<Reached>> {
        if let Ok(below) = path.strip_prefix(&self.real_store) {
            return match below.components().next() {
                Some(std::path::Component::Normal(name)) => Some(Some(self.reached(name))),
                _ => None,
            };
        }
        if self.global.is_empty() {
            return None;
        }
        for dir in path.ancestors() {
            if let Some(&entry) = self.global.get(dir) {
                return Some(Some(Reached::Entry(entry)));
            }
            if dir
                .parent()
                .is_some_and(|links| self.global_links.contains(links))
            {
                return Some(None);
            }
        }
        None
    }
}

/// The `.bun` entries the package links in `listing` (of the real dir
/// `nm`; scoped ones under `@scope/`) point into. With `names`, a link
/// or scope dir it can guess is not read (see [`BunStoreNames`]); any
/// other link is read and
/// resolved lexically first (Bun writes relative targets, and `nm` is
/// real, so each `..` climbs a real dir), and one that lands outside the
/// store's entries that way (an absolute Windows junction, a linked
/// `node_modules`) is canonicalized instead. `None` when a link reaches
/// an unknown global store entry (see [`BunStoreDirs::entry_of`]).
fn bun_store_link_targets_sync(
    nm: &Path,
    listing: &Listing,
    dirs: &BunStoreDirs,
    names: Option<&BunStoreNames>,
) -> Option<Vec<Reached>> {
    let mut targets = Vec::new();
    // A link whose package name guesses its entry is never read, and is
    // looked up before any path is built: a quick walk visits every link
    // of every live entry, so the allocations add up (#578).
    let guess = |package: &str| names.and_then(|names| names.unique.get(package));
    let mut links: Vec<PathBuf> = Vec::new();
    for entry in &listing.entries {
        let Some(file_type) = entry.file_type else {
            continue;
        };
        if entry.name_str.starts_with('.') {
            continue;
        }
        if file_type.is_symlink() {
            match guess(&entry.name_str) {
                Some(&target) => targets.push(Reached::Entry(target)),
                None => links.push(nm.join(&entry.name)),
            }
        } else if file_type.is_dir() && entry.name_str.starts_with('@') {
            if let Some(entries) = names.and_then(|names| names.scopes.get(&entry.name_str)) {
                targets.extend(entries.iter().map(|&entry| Reached::Entry(entry)));
                continue;
            }
            let scope = nm.join(&entry.name);
            for scoped in list_dir_sync(&scope).entries {
                if scoped.file_type.is_some_and(|ft| ft.is_symlink()) {
                    let package = format!("{}/{}", entry.name_str, scoped.name_str);
                    match guess(&package) {
                        Some(&target) => targets.push(Reached::Entry(target)),
                        None => links.push(scope.join(&scoped.name)),
                    }
                }
            }
        }
    }
    for link in &links {
        let lexical = std::fs::read_link(link)
            .ok()
            .and_then(|target| {
                Some(crate::utils::relpath::normalize_lexically_keeping_escapes(
                    &link.parent()?.join(target),
                ))
            })
            .and_then(|path| dirs.entry_of(&path));
        if let Some(Some(entry)) = lexical {
            targets.push(entry);
            continue;
        }
        let real = std::fs::canonicalize(link)
            .ok()
            .and_then(|path| dirs.entry_of(&path));
        match real.or(lexical) {
            Some(Some(entry)) => targets.push(entry),
            Some(None) => return None,
            None => {}
        }
    }
    Some(targets)
}

/// The `node_modules` child that is npm's `install-strategy=linked` store,
/// also written by Yarn 4's pnpm linker (see
/// [`store_entry_own_package_sync`]).
const NPM_LINKED_STORE_NAME: &str = ".store";

/// Length of the hash suffix npm's linked strategy appends to a store key:
/// the base64url of a 16-byte shake256 digest, unpadded (arborist's
/// `isolated-reifier.js` `getKey`).
const NPM_STORE_KEY_HASH_LEN: usize = 22;

/// Decode an npm linked-store key (`<name>@<version>-<hash>`, scoped
/// `@scope/<leaf>@<version>-<hash>`) into the `(package_name, version)` it
/// advertises. The hash is base64url, so it may itself hold `-`/`_`: it
/// is cut by its fixed length, never by searching for a separator.
///
/// `None` for anything else, e.g. the un-hashed `<name>@<version>` dir
/// npm extracts a shrinkwrapped dependency into, or a non-semver version.
/// Like the pnpm decoder the result is advisory: the package.json probe
/// stays the authority, and `None` means "unknowable", never "empty".
fn decode_npm_store_entry_name(entry_name: &str) -> Option<(String, String)> {
    let cut = entry_name.len().checked_sub(NPM_STORE_KEY_HASH_LEN + 1)?;
    let (key, hash) = (entry_name.get(..cut)?, entry_name.get(cut..)?);
    let hash = hash.strip_prefix('-')?;
    if !hash
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let at = key.rfind('@')?;
    if at == 0 || key[..at].ends_with('/') {
        return None;
    }
    let version = &key[at + 1..];
    if !is_semver_triple(version) {
        return None;
    }
    Some((key[..at].to_string(), version.to_string()))
}

/// The non-empty `virtualStoreDir` value of a `.modules.yaml`.
fn parse_modules_yaml_virtual_store_dir(text: &str) -> Option<String> {
    crate::formats::pnpm::modules_yaml::field(text, "virtualStoreDir").filter(|s| !s.is_empty())
}

/// `store` relative to `importer`, when it names a directory strictly
/// below it by plain child names only. A bare `strip_prefix` is not
/// enough: the CLI's default `--cwd .` makes the importer the empty path,
/// which is a prefix of everything, including an absolute store (`/…`,
/// `C:\…`) or one that climbs out (`../…`).
fn path_below(importer: &Path, store: &Path) -> Option<PathBuf> {
    let below = store.strip_prefix(importer).ok()?;
    let plain = below
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)));
    (plain && !below.as_os_str().is_empty()).then(|| below.to_path_buf())
}

/// [`path_below`] for a recorded `virtualStoreDir`, which old pnpm writes
/// as an absolute path. A relative importer (the default `--cwd .` makes
/// it the empty path) is never a lexical prefix of an absolute store, and
/// an absolute one may be spelled through a link (macOS `/var` →
/// `/private/var`), so an absolute store is also compared with both sides
/// canonicalized. A store that resolves outside the importer, such as
/// pnpm's global virtual store or a link planted at the recorded path,
/// still gets `None`.
fn store_below_importer(importer: &Path, store: &Path) -> Option<PathBuf> {
    if let Some(below) = path_below(importer, store) {
        return Some(below);
    }
    if !store.is_absolute() {
        return None;
    }
    let importer = if importer.as_os_str().is_empty() {
        Path::new(".")
    } else {
        importer
    };
    path_below(
        &std::fs::canonicalize(importer).ok()?,
        &std::fs::canonicalize(store).ok()?,
    )
}

/// A pnpm virtual store that `node_modules/.modules.yaml` relocates away
/// from the default `node_modules/.pnpm` (pnpm's `virtualStoreDir`
/// setting, stored relative to `node_modules`, or absolute on old pnpm).
///
/// Only a store INSIDE the importer (the directory holding `nm`) counts,
/// reached through real directories only. Anything else, notably pnpm's
/// global virtual store (`<store-dir>/v10/links`), is shared by other
/// projects on the machine: patching it would patch them too, so agent
/// mode leaves it alone. `None` also for the default location, which the
/// walks already handle by name.
fn relocated_pnpm_virtual_store_sync(nm: &Path) -> Option<PathBuf> {
    let text = crate::utils::fs::read_regular_to_string_sync(&nm.join(PNPM_MODULES_YAML)).ok()?;
    let recorded = parse_modules_yaml_virtual_store_dir(&text)?;
    let importer = crate::utils::relpath::normalize_lexically_keeping_escapes(nm.parent()?);
    let store = crate::utils::relpath::normalize_lexically_keeping_escapes(&nm.join(recorded));
    let below = store_below_importer(&importer, &store)?;
    // The default location (or `node_modules` itself), however it is
    // spelled: compared on the importer-relative tail, so an absolute
    // recording of `<importer>/node_modules/.pnpm` is not walked a second
    // time beside the by-name `.pnpm` handling.
    let nm_name = Path::new(nm.file_name()?);
    if below == nm_name || below == nm_name.join(".pnpm") {
        return None;
    }
    let mut dir = importer;
    for component in below.components() {
        dir.push(component);
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return None;
        }
    }
    Some(dir)
}

/// The store of Yarn's pnpm linker for the project `nm` belongs to, when
/// `pnpmStoreFolder` moved it out of `node_modules/.store` (#859):
/// `.cache/.store`, `store`, set in an rc file, the home rc file or
/// `YARN_PNPM_STORE_FOLDER`. Yarn then keeps every package there, at
/// `<store>/<slug>/package`, and the `node_modules` dirs hold only links
/// to the direct dependencies: the store is the only home of the
/// transitive ones, which a walk of `nm` alone never reaches (or a hidden
/// name hides from the workspace walk). Its entries have the
/// `node_modules/.store` shape, so the same enumeration applies
/// ([`NpmCrawler::list_npm_store_entries_sync`]).
///
/// The project is the nearest folder at or above `nm`'s parent holding a
/// `yarn.lock` (a workspace member's `node_modules` uses the root's
/// store), and its active linker must be pnpm. Like a relocated pnpm
/// virtual store ([`relocated_pnpm_virtual_store_sync`]), only a store
/// strictly inside the project, reached through real directories, counts:
/// one elsewhere (a home rc's folder) may be shared with other projects,
/// and patching it would patch them too. `None` for the default location,
/// which the walks find by name. The path keeps the project's spelling.
fn relocated_yarn_pnpm_store_sync(
    scope: crate::utils::repo_root::ReadScope,
    nm: &Path,
) -> Option<PathBuf> {
    probe_yarn_pnpm_store(scope, nm, &AtomicBool::default())
}

fn probe_yarn_pnpm_store(
    scope: crate::utils::repo_root::ReadScope,
    nm: &Path,
    incomplete: &AtomicBool,
) -> Option<PathBuf> {
    if nm.file_name() != Some(OsStr::new("node_modules")) || !resolver_dir(nm, incomplete) {
        return None;
    }
    let importer = nm.parent()?;
    let (abs_project, project) =
        crate::utils::relpath::ancestors_keeping_spelling(importer).find(|(abs, dir)| {
            let marker = abs.join("yarn.lock").metadata();
            let metadata = if dir == importer {
                resolver_probe(marker, incomplete)
            } else {
                ancestor_marker(marker, incomplete)
            };
            metadata.is_some_and(|m| m.is_file())
        })?;
    let store = super::pkg_managers::active_yarn_pnpm_store(scope, &abs_project)?;
    let real_store = resolver_probe(std::fs::canonicalize(store), incomplete)?;
    let real_project = resolver_probe(std::fs::canonicalize(&abs_project), incomplete)?;
    let below = path_below(&real_project, &real_store)?;
    if below == Path::new("node_modules").join(NPM_LINKED_STORE_NAME)
        || resolver_probe(
            std::fs::canonicalize(nm.join(NPM_LINKED_STORE_NAME)),
            incomplete,
        )
        .is_some_and(|d| d == real_store)
    {
        return None;
    }
    let mut dir = project;
    for component in below.components() {
        dir.push(component);
        if !resolver_probe(std::fs::symlink_metadata(&dir), incomplete)?.is_dir() {
            return None;
        }
    }
    Some(dir)
}

/// The entries of pnpm's global virtual store (`enableGlobalVirtualStore`)
/// that the importer holding `nm` actually loads (#362).
///
/// `.modules.yaml` then records `virtualStoreDir` as `<store>/v<N>/links`,
/// outside the project, which [`relocated_pnpm_virtual_store_sync`]
/// rightly refuses to walk: the dir is shared by every project on the
/// machine, so listing it would report other projects' packages. But a
/// transitive dependency lives ONLY there, at
/// `links/<scope|@>/<name>/<version>/<hash>/node_modules/<name>`, so
/// skipping the store makes it read as "not installed", which apply takes
/// for a calm lockfile-only skip while Node loads the unpatched copy.
///
/// So walk just this project's part of the store: start from the
/// importer's links into it (its direct deps), then follow each entry's
/// dependency links to sibling entries. Every entry found is returned
/// (its `node_modules`, and the `(name, version)` its path advertises),
/// so the walks report each copy at its real path in the store, where
/// apply and rollback refuse it as shared (see
/// [`crate::patch::shared_store`]) instead of passing it by.
fn reachable_pnpm_global_virtual_store_entries_sync(nm: &Path) -> Vec<StoreEntry> {
    let Some(links) = pnpm_global_virtual_store_of_sync(nm, &AtomicBool::default()) else {
        return Vec::new();
    };
    linked_store_entries(nm, &links)
}

fn linked_store_entries(nm: &Path, links: &Path) -> Vec<StoreEntry> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut entries: Vec<StoreEntry> = Vec::new();
    let mut queue: VecDeque<PathBuf> = gvs_link_targets_sync(nm, links).into();
    while let Some(entry_nm) = queue.pop_front() {
        if !seen.insert(entry_nm.clone()) {
            continue;
        }
        queue.extend(gvs_link_targets_sync(&entry_nm, links));
        entries.push(StoreEntry {
            advertised: gvs_entry_advertised(&entry_nm, links),
            node_modules: entry_nm,
        });
    }
    entries
}

/// The real `links` dir of pnpm's global virtual store when `nm`'s
/// `.modules.yaml` records one as its `virtualStoreDir`; `None` for the
/// default store, a store inside the project, or any other outside dir.
///
/// A workspace member's `node_modules` has no `.modules.yaml`: pnpm
/// writes it only at the workspace root. So when `nm` has none, the
/// nearest enclosing `node_modules/.modules.yaml` is read instead. That
/// record only names the store; the walk is still seeded from `nm`'s own
/// links, so a record from some unrelated enclosing project can at worst
/// let `nm`'s real links into a real global store be followed.
fn pnpm_global_virtual_store_of_sync(nm: &Path, incomplete: &AtomicBool) -> Option<PathBuf> {
    let own = nm.join(PNPM_MODULES_YAML);
    let modules_yaml = if resolver_probe(std::fs::symlink_metadata(&own), incomplete).is_some() {
        own
    } else {
        enclosing_pnpm_modules_yaml_sync(nm, incomplete)?
    };
    let text = resolver_probe(
        crate::utils::fs::read_regular_to_string_sync(&modules_yaml),
        incomplete,
    )?;
    let recorded = parse_modules_yaml_virtual_store_dir(&text)?;
    let links = resolver_probe(
        std::fs::canonicalize(modules_yaml.parent()?.join(recorded)),
        incomplete,
    )?;
    crate::patch::shared_store::is_pnpm_global_virtual_store_dir(&links).then_some(links)
}

/// The nearest `<ancestor>/node_modules/.modules.yaml` above the importer
/// holding `nm` (a pnpm workspace root's record, for a member). The
/// importer is resolved to its real path first: under the default
/// `--cwd .` `nm` is the relative `node_modules`, whose lexical
/// ancestors never reach the workspace root.
fn enclosing_pnpm_modules_yaml_sync(nm: &Path, incomplete: &AtomicBool) -> Option<PathBuf> {
    let parent = nm.parent()?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let importer = ancestor_marker(std::fs::canonicalize(parent), incomplete)?;
    importer.ancestors().skip(1).find_map(|dir| {
        let candidate = dir.join("node_modules").join(PNPM_MODULES_YAML);
        ancestor_marker(std::fs::symlink_metadata(&candidate), incomplete)?
            .is_file()
            .then_some(candidate)
    })
}

/// Whether an importer `node_modules` listing without a `.modules.yaml`
/// may still be a pnpm workspace member linked into the global virtual
/// store (see [`pnpm_global_virtual_store_of_sync`]): it holds a package
/// link or a scope dir. Keeps the enclosing-record lookup off plain
/// npm/yarn trees, whose nested `node_modules` hold real dirs only.
fn may_be_gvs_workspace_member(listing: &Listing) -> bool {
    !listing
        .entries
        .iter()
        .any(|e| e.name_str == PNPM_MODULES_YAML)
        && listing.entries.iter().any(|e| {
            !e.name_str.starts_with('.')
                && e.file_type.is_some_and(|ft| {
                    ft.is_symlink() || (ft.is_dir() && e.name_str.starts_with('@'))
                })
        })
}

/// The global-virtual-store entries `nm`'s package links point into: for
/// each link (scoped ones under `@scope/`), the `node_modules` of the
/// entry holding its real target. Real dirs (an entry's own package) and
/// links resolving anywhere else are skipped.
fn gvs_link_targets_sync(nm: &Path, links: &Path) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    for entry in list_dir_sync(nm).entries {
        let Some(file_type) = entry.file_type else {
            continue;
        };
        if entry.name_str.starts_with('@') && file_type.is_dir() && !file_type.is_symlink() {
            for scoped in list_dir_sync(&nm.join(&entry.name)).entries {
                if scoped.file_type.is_some_and(|ft| ft.is_symlink()) {
                    let path = nm.join(&entry.name).join(&scoped.name);
                    targets.extend(gvs_entry_node_modules(&path, links));
                }
            }
        } else if file_type.is_symlink() && !entry.name_str.starts_with('.') {
            targets.extend(gvs_entry_node_modules(&nm.join(&entry.name), links));
        }
    }
    targets
}

/// The `links/<scope|@>/<name>/<version>/<hash>/node_modules` dir that
/// `link`'s real target sits in, when it is inside `links`.
fn gvs_entry_node_modules(link: &Path, links: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(link).ok()?;
    let below = real.strip_prefix(links).ok()?;
    let parts: Vec<_> = below.components().take(5).collect();
    let [scope, name, version, hash, nm] = parts.as_slice() else {
        return None;
    };
    if nm.as_os_str() != "node_modules" {
        return None;
    }
    let entry_nm = links
        .join(scope)
        .join(name)
        .join(version)
        .join(hash)
        .join(nm);
    is_dir_sync(&entry_nm).then_some(entry_nm)
}

/// `(name, version)` a global-virtual-store entry's path advertises:
/// `links/@/<name>/<version>/…` or `links/@scope/<name>/<version>/…`.
fn gvs_entry_advertised(entry_nm: &Path, links: &Path) -> Option<(String, String)> {
    let below = entry_nm.strip_prefix(links).ok()?;
    let mut parts = below.components().map(|c| c.as_os_str().to_str());
    let (scope, name, version) = (parts.next()??, parts.next()??, parts.next()??);
    let full_name = if scope == "@" {
        name.to_string()
    } else {
        format!("{scope}/{name}")
    };
    Some((full_name, version.to_string()))
}

/// `(name, version)` a `.vlt/<DepID>` entry name advertises: the vlt store
/// decoder over the lossless name, `None` for git/file/remote/workspace
/// ids and for anything undecodable (which stays probeable). The pnpm
/// decoder must never see these names: it reads `··foo@1.0.0` as a package
/// named `··foo`, so the pending-name filter would skip the real `foo`.
fn decode_vlt_store_entry_name(entry_name: &OsStr) -> Option<(String, String)> {
    entry_name.to_str().and_then(decode_vlt_dep_id)
}

/// One virtual-store entry (pnpm or vlt): the `node_modules` holding its
/// package, and the `(name, version)` its dir name advertises. The
/// advertisement is advisory (the package.json probe is the authority), and
/// `None` means "unknowable from the name", never "empty".
struct StoreEntry {
    advertised: Option<(String, String)>,
    node_modules: PathBuf,
}

impl StoreEntry {
    /// The entries of a store enumeration, keeping what each advertises.
    fn from_dirs(dirs: Vec<StoreEntryDir>) -> Vec<StoreEntry> {
        dirs.into_iter()
            .map(|e| StoreEntry {
                advertised: e.advertised,
                node_modules: e.node_modules,
            })
            .collect()
    }

    fn pnpm(entries: Vec<(String, PathBuf)>) -> Vec<StoreEntry> {
        entries
            .into_iter()
            .map(|(name, node_modules)| StoreEntry {
                advertised: decode_pnpm_store_entry_name(&name),
                node_modules,
            })
            .collect()
    }

    fn vlt(entries: Vec<(OsString, PathBuf)>) -> Vec<StoreEntry> {
        entries
            .into_iter()
            .map(|(name, node_modules)| StoreEntry {
                advertised: decode_vlt_store_entry_name(&name),
                node_modules,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Blocking-pool walk primitives
// ---------------------------------------------------------------------------

/// One entry of a directory listing read on the blocking pool.
struct ListedEntry {
    /// The raw name — what the walks join wherever they always joined the
    /// `OsString`.
    name: OsString,
    /// The lossy UTF-8 spelling every name test (and the joins that always
    /// used it) goes through.
    name_str: String,
    /// The entry's own, symlink-unaware kind; `None` when that stat failed,
    /// which every walk treats as "skip this entry".
    file_type: Option<FileType>,
}

/// A directory listing plus whether it is known complete (see
/// [`read_dir_entries_sync`]). A directory that cannot be opened lists as
/// empty and incomplete.
#[derive(Default)]
struct Listing {
    entries: Vec<ListedEntry>,
    complete: bool,
}

impl Listing {
    fn from_entries(entries: Vec<std::fs::DirEntry>, complete: bool) -> Self {
        let entries = entries
            .into_iter()
            .map(|entry| {
                let name = entry.file_name();
                ListedEntry {
                    name_str: name.to_string_lossy().into_owned(),
                    file_type: entry.file_type().ok(),
                    name,
                }
            })
            .collect();
        Self { entries, complete }
    }
}

/// The file a [Cache Directory Tagging](https://bford.info/cachedir/)
/// cache directory carries, and the signature it must begin with.
const CACHEDIR_TAG: &str = "CACHEDIR.TAG";
const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Whether `dir` (whose `listing` the walk already holds) is a tagged cache
/// directory: its listing names a regular `CACHEDIR.TAG` that begins with
/// the standard signature. Only a dir whose listing carries the name costs
/// a read; the name alone is not enough (the specification asks readers to
/// check the signature, so an unrelated file of that name prunes nothing).
fn is_tagged_cache_dir(dir: &Path, listing: &Listing) -> bool {
    let tagged = listing
        .entries
        .iter()
        .any(|e| e.name_str == CACHEDIR_TAG && e.file_type.is_some_and(|t| t.is_file()));
    if !tagged {
        return false;
    }
    // FIFO-safe open (a FIFO planted under the name must not wedge the
    // walk), and only the signature's bytes are read.
    let mut head = [0u8; CACHEDIR_TAG_SIGNATURE.len()];
    crate::utils::fs::open_regular_file_sync(&dir.join(CACHEDIR_TAG))
        .and_then(|(mut f, _)| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok_and(|()| head == CACHEDIR_TAG_SIGNATURE)
}

/// List `path` (empty when it cannot be read — the walks' long-standing
/// tolerate-and-skip contract).
fn list_dir_sync(path: &Path) -> Listing {
    match read_dir_entries_sync(path) {
        Some((entries, complete)) => Listing::from_entries(entries, complete),
        None => Listing::default(),
    }
}

/// How many levels below `$DENO_DIR/npm` a registry dir may sit. Deno
/// maps a registry URL to `<host>[_<port>]` plus one dir per path segment,
/// so `https://host/api/npm/` lands three levels down; this leaves room
/// for longer paths without walking the cache's package dirs.
const DENO_NPM_REGISTRY_MAX_DEPTH: usize = 8;

/// The registry dirs of Deno's npm cache (#444): every dir under
/// `$DENO_DIR/npm` that holds packages in Deno's layout
/// ([`holds_deno_packages`]), `<host>` for a registry at a host's root
/// (`registry.npmjs.org`) and `<host>/<path...>` for one served below a
/// path (`https://host/api/npm/` → `<host>/api/npm`, as Artifactory,
/// CodeArtifact and GitLab registries are). `deno install -g` tools load
/// their npm dependencies from there, in Deno's own layout (see
/// [`is_deno_npm_cache_root`]), so these are global roots beside the npm,
/// pnpm, yarn and bun `node_modules`. Below a registry dir only the
/// non-version subdirs of its children are walked (a nested registry
/// can sit there, not a package's copy); a package dir whose other
/// subdirs hold packages is itself a registry one path segment down
/// (#1784). `jsr.io` is skipped: it is the
/// Deno crawler's JSR root, not an npm registry. Sorted, for a stable
/// scan order.
fn deno_npm_cache_roots() -> Vec<PathBuf> {
    match super::deno_crawler::deno_dir() {
        Some(dir) => deno_npm_registry_dirs(&dir.join("npm")),
        None => Vec::new(),
    }
}

/// The registry dirs a `--global-prefix` naming a parent of Deno's npm
/// cache stands for (#444): `$DENO_DIR` (its `npm` child) or
/// `$DENO_DIR/npm` itself, walked the way [`deno_npm_cache_roots`] walks
/// the `-g` one. Empty for anything else: a `node_modules`, a dir that is
/// itself a package (an `npm` with a `package.json` is the npm CLI, not
/// Deno's cache), an `npm` holding a `node_modules` (npm's own global
/// prefix on Windows, `%APPDATA%\npm`), or one with no registry dir below
/// it, so every other prefix keeps its `node_modules` walk.
fn deno_cache_parent_registry_dirs(prefix: &Path) -> Vec<PathBuf> {
    let prefix = std::path::absolute(prefix).unwrap_or_else(|_| prefix.to_path_buf());
    let prefix = prefix.as_path();
    let is_cache_npm_dir = |dir: &Path| {
        dir.file_name().is_some_and(|name| name == "npm")
            && dir.is_dir()
            && !dir.join("package.json").exists()
            && !dir.join("node_modules").exists()
    };
    if prefix
        .file_name()
        .is_some_and(|name| name == "node_modules")
        || prefix.join("package.json").exists()
    {
        return Vec::new();
    }
    let npm = if is_cache_npm_dir(prefix) {
        prefix.to_path_buf()
    } else if is_cache_npm_dir(&prefix.join("npm")) {
        prefix.join("npm")
    } else {
        return Vec::new();
    };
    deno_npm_registry_dirs(&npm)
}

/// Every registry dir below `npm`, a Deno npm cache dir
/// (`$DENO_DIR/npm`); see [`deno_npm_cache_roots`].
fn deno_npm_registry_dirs(npm: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut level: Vec<PathBuf> = sorted_subdirs_sync(npm)
        .into_iter()
        .filter(|name| name != "jsr.io")
        .map(|name| npm.join(name))
        .collect();
    for _ in 0..DENO_NPM_REGISTRY_MAX_DEPTH {
        let mut next = Vec::new();
        for dir in level {
            let children = sorted_subdirs_sync(&dir);
            if holds_deno_packages(&dir) {
                // A registry dir's children are mostly its packages, but the
                // same host can also serve a registry below a path
                // (`<host>/npm/<pkg>/` or `<host>/api/npm/<pkg>/` beside
                // `<host>/<pkg>/`). A child that is not a package is walked
                // like any other dir; one that is (a package named like
                // the path's first segment, `<host>/api/`) holds version
                // dirs of its own, so only its other subdirs are walked.
                // When those subdirs are packages themselves
                // (`https://host/npm/` caches `<host>/npm/<pkg>/` beside
                // the root registry's package `npm`), the package dir is
                // also a registry (#1784), whose own version dirs (those
                // of the outer package) are skipped.
                for name in children.into_iter().filter(|name| !name.starts_with('@')) {
                    if is_deno_version_dir(&dir, &name) {
                        continue;
                    }
                    let child = dir.join(name);
                    if !is_deno_package_dir(&child) {
                        next.push(child);
                        continue;
                    }
                    let others: Vec<String> = sorted_subdirs_sync(&child)
                        .into_iter()
                        .filter(|name| !is_deno_version_dir(&child, name))
                        .collect();
                    if holds_deno_packages_among(&child, &others) {
                        next.push(child);
                    } else {
                        next.extend(others.into_iter().map(|name| child.join(name)));
                    }
                }
                roots.push(dir);
            } else {
                next.extend(children.into_iter().map(|name| dir.join(name)));
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    roots.sort();
    roots
}

/// Whether `root` is a registry dir of Deno's npm cache
/// (`$DENO_DIR/npm/registry.npmjs.org`, or a nested
/// `$DENO_DIR/npm/<host>/<path...>` for a registry served below a path)
/// rather than a `node_modules` tree: a dir below one named `npm`, other
/// than a `node_modules` and Deno's `jsr.io` root, with at least one
/// package dir in Deno's layout ([`is_deno_package_dir`]). A
/// `node_modules` package dir has its own `package.json`, so a project
/// root that merely sits under a dir named `npm` keeps its usual walk. Deno lays a package
/// out at `<name>/<version>/` (scoped: `@scope/name/<version>/`), and each
/// further copy it makes for a different peer-dependency resolution at
/// `<version>_<n>/`. A relative `--global-prefix` is judged by its
/// absolute spelling.
pub(super) fn is_deno_npm_cache_root(root: &Path) -> bool {
    let root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
    let named = root
        .file_name()
        .is_some_and(|name| name != "node_modules" && name != "jsr.io")
        && root
            .ancestors()
            .skip(1)
            .any(|dir| dir.file_name().is_some_and(|name| name == "npm"));
    named && holds_deno_packages(&root)
}

/// Whether some package dir of `root` (`<name>` or `@scope/<name>`) is laid
/// out the way Deno's npm cache lays one out ([`is_deno_package_dir`]),
/// stopping at the first that is.
fn holds_deno_packages(root: &Path) -> bool {
    holds_deno_packages_among(root, &sorted_subdirs_sync(root))
}

/// [`holds_deno_packages`] over only the subdirs `names` of `root`.
fn holds_deno_packages_among(root: &Path, names: &[String]) -> bool {
    names.iter().any(|name| {
        let dir = root.join(name);
        if name.starts_with('@') {
            sorted_subdirs_sync(&dir)
                .into_iter()
                .any(|child| is_deno_package_dir(&dir.join(child)))
        } else {
            is_deno_package_dir(&dir)
        }
    })
}

/// Whether `parent/name` is a version dir of a package in Deno's npm
/// cache (`<version>/` or `<version>_<n>/`, named from a digit, with the
/// package's `package.json`) rather than a package dir: a package named
/// from a digit (`7zip-bin`) has no `package.json` of its own. Only a
/// digit-named dir is stat'ed.
fn is_deno_version_dir(parent: &Path, name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_digit())
        && parent.join(name).join("package.json").is_file()
}

/// Whether `dir` is a package dir of Deno's npm cache: it has no
/// `package.json` of its own (a `node_modules` package dir always does)
/// and holds Deno's cached packument (`registry.json`) or a version dir
/// (a name starting with a digit) with a `package.json`. Deno skips the
/// packument when a `deno.lock` already pins the tarball, so the version
/// dirs alone must count.
fn is_deno_package_dir(dir: &Path) -> bool {
    if dir.join("package.json").exists() {
        return false;
    }
    dir.join("registry.json").is_file()
        || sorted_subdirs_sync(dir)
            .into_iter()
            .any(|version| is_deno_version_dir(dir, &version))
}

/// The copy index of the Deno npm cache dir `dir_name` when it holds
/// `version`: 0 for `<version>`, `n` for `<version>_<n>`, `None` for a dir
/// of any other version.
fn deno_npm_copy_index(dir_name: &str, version: &str) -> Option<u64> {
    let rest = dir_name.strip_prefix(version)?;
    if rest.is_empty() {
        return Some(0);
    }
    let digits = rest.strip_prefix('_')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The non-hidden subdirectories of `dir`, sorted by name.
fn sorted_subdirs_sync(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = list_dir_sync(dir)
        .entries
        .into_iter()
        .filter(|entry| {
            !entry.name_str.starts_with('.') && entry.file_type.is_some_and(|t| t.is_dir())
        })
        .map(|entry| entry.name_str)
        .collect();
    names.sort();
    names
}

/// Every package dir (`<name>` or `@scope/<name>`) of the Deno npm cache
/// registry dir `root`.
fn deno_npm_cache_package_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for name in sorted_subdirs_sync(root) {
        // A registry that is also a package dir of the registry above it
        // (#1784) holds that package's version dirs, which are not
        // packages of its own.
        if is_deno_version_dir(root, &name) {
            continue;
        }
        if name.starts_with('@') {
            let scope = root.join(&name);
            dirs.extend(
                sorted_subdirs_sync(&scope)
                    .into_iter()
                    .map(|n| scope.join(n)),
            );
        } else {
            dirs.push(root.join(name));
        }
    }
    dirs
}

/// The `node_modules` roots a global prefix stands for. pnpm 11+ gives
/// every `pnpm add -g` its own install, `$PNPM_HOME/global/v11/<hash>/`,
/// each with its own `node_modules` (and its own `.pnpm` on pnpm 12, or
/// with `enableGlobalVirtualStore: false`), and `pnpm root -g` prints
/// their parent. Walked as one root, the installs share one
/// `resolve_pending_targets` pass, whose store-entry filter drops a
/// target from every later `.pnpm` once any install matched it, so the
/// other installs' copies were silently missed (#435). Each install is
/// therefore its own root.
///
/// `prefix` splits only when it is a layout-version dir (`v<N>`) that is
/// not itself a `node_modules` (no `.modules.yaml` or `.pnpm`) and at
/// least one child's `node_modules` carries pnpm's `.modules.yaml`. Every
/// child `node_modules` is then a root, marked or not, so an interrupted
/// install is still walked, in sorted order and deduplicated by real
/// path. Anything else (pnpm <= 10's `global/5/node_modules`, an npm or
/// custom prefix) is returned as the single root it always was.
fn pnpm_isolated_global_install_roots(prefix: &Path) -> Vec<PathBuf> {
    let single = || vec![prefix.to_path_buf()];
    let is_version_dir = prefix
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(crate::patch::shared_store::is_pnpm_store_version_dir);
    if !is_version_dir || prefix.join(".modules.yaml").exists() || prefix.join(".pnpm").exists() {
        return single();
    }
    let mut installs: Vec<PathBuf> = list_dir_sync(prefix)
        .entries
        .into_iter()
        .map(|entry| prefix.join(entry.name).join("node_modules"))
        .filter(|nm| is_dir_sync(nm))
        .collect();
    if !installs.iter().any(|nm| nm.join(".modules.yaml").is_file()) {
        return single();
    }
    installs.sort();
    let mut seen = HashSet::new();
    installs.retain(|nm| seen.insert(std::fs::canonicalize(nm).unwrap_or_else(|_| nm.clone())));
    installs
}

/// Whether `dir/node_modules` is a directory, following symlinks — the
/// workspace roots walk's `is_dir` probe — skipping the stat when `dir`'s
/// own listing (which the walk reads anyway) already proves the answer is
/// no: the listing is complete and holds no entry that could be
/// `node_modules`, even on a case-insensitive filesystem (APFS, NTFS; see
/// [`may_alias_ascii_name`]). The stat then could only have failed.
///
/// Every other case stats, including a listed real-directory
/// `node_modules`: a directory readable but not searchable (mode `r--`)
/// lists its entries' kinds while a stat through it still fails, so a
/// positive answer is never taken from the listing. Only the negative
/// case is common (most walked dirs have no `node_modules`).
fn has_node_modules_dir(dir: &Path, listing: &Listing) -> bool {
    if listing.complete
        && !listing
            .entries
            .iter()
            .any(|e| may_alias_ascii_name(&e.name, "node_modules"))
    {
        return false;
    }
    is_dir_sync(&dir.join("node_modules"))
}

/// Whether a directory entry called `name` could be what a lookup of the
/// plain-ASCII `target` resolves to on a case-insensitive filesystem: an
/// ASCII-case-insensitive match — or, conservatively, any name that is not
/// plain ASCII (Unicode case folding and normalization can map non-ASCII
/// spellings such as `ſ` or the Kelvin sign onto ASCII letters) or not
/// UTF-8 at all.
fn may_alias_ascii_name(name: &OsStr, target: &str) -> bool {
    match name.to_str() {
        Some(name) if name.is_ascii() => name.eq_ignore_ascii_case(target),
        _ => true,
    }
}

/// Which first path components a `nm_path.join(dir_key)` lookup could
/// resolve through, given `nm_path`'s listing — lets the resolver skip the
/// package.json probes that could only fail, instead of opening
/// `<nm>/<target>/package.json` for every pending target in every visited
/// `node_modules`.
///
/// A superset by construction: filtering is on only for a complete listing
/// whose names are all plain ASCII, and then matches
/// ASCII-case-insensitively (so APFS/NTFS case-insensitive lookups are
/// covered). Components a filesystem may resolve to a differently spelled
/// entry — non-ASCII (Unicode folding / normalization), `~` (Windows 8.3
/// short-name aliases) or a trailing `.`/space (stripped by Win32 path
/// normalization) — are always probed.
struct ProbeFilter {
    /// `None` = the listing cannot prove absence; probe everything.
    lower_names: Option<HashSet<String>>,
}

impl ProbeFilter {
    fn new(listing: &Listing) -> Self {
        let exhaustive = listing.complete
            && listing
                .entries
                .iter()
                .all(|e| e.name.to_str().is_some_and(|name| name.is_ascii()));
        let lower_names = exhaustive.then(|| {
            listing
                .entries
                .iter()
                .map(|e| e.name_str.to_ascii_lowercase())
                .collect()
        });
        Self { lower_names }
    }

    fn may_resolve(&self, component: &str) -> bool {
        let Some(lower_names) = &self.lower_names else {
            return true;
        };
        if !component.is_ascii() || component.contains('~') || component.ends_with(['.', ' ']) {
            return true;
        }
        lower_names.contains(&component.to_ascii_lowercase())
    }
}

/// An absent optional path or a non-directory along it is a normal miss.
/// Other failures leave the walk incomplete even if every listing succeeded.
fn resolver_probe<T>(result: std::io::Result<T>, incomplete: &AtomicBool) -> Option<T> {
    result
        .inspect_err(|e| {
            if !not_there(e) && e.kind() != std::io::ErrorKind::NotADirectory {
                incomplete.store(true, Ordering::Relaxed);
            }
        })
        .ok()
}

/// The optional workspace search can climb past the directories a
/// sandbox lets us inspect. Denied access there says nothing about the
/// install we just walked. A local marker or the contents of a marker
/// already found still go through `resolver_probe`.
fn ancestor_marker<T>(result: std::io::Result<T>, incomplete: &AtomicBool) -> Option<T> {
    match result {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
        other => resolver_probe(other, incomplete),
    }
}

fn resolver_dir(path: &Path, incomplete: &AtomicBool) -> bool {
    resolver_probe(path.metadata(), incomplete).is_some_and(|m| m.is_dir())
}

/// Remember partial reads under both a node_modules and its scopes.
/// The scope searches for nested installs run in parallel within a visit.
fn resolver_listing(path: &Path, incomplete: &AtomicBool) -> Listing {
    let listing = list_dir_sync(path);
    if !listing.complete || listing.entries.iter().any(|e| e.file_type.is_none()) {
        incomplete.store(true, Ordering::Relaxed);
    }
    listing
}

/// The read-only result of one `find_by_purls` resolver visit (see
/// [`NpmCrawler::visit_resolver_dir`]). `matched` indexes the pending
/// targets this dir holds a copy of, in target order — sparse, because
/// every dir of a BFS level carries one of these at once.
struct ResolverVisit {
    incomplete: bool,
    /// The visited dir is a store entry's `node_modules`.
    store_entry: bool,
    /// Each matched target's index and the path of its copy: below the
    /// visited dir, or its store entry's own `package` dir (Yarn 4).
    matched: Vec<(usize, PathBuf)>,
    nested: Vec<NestedNodeModules>,
}

/// One contribution to the resolver's next BFS level: a nested importer
/// `node_modules`, or a virtual store's entries, still to be narrowed by
/// the pending-name filter when the visit is replayed.
enum NestedNodeModules {
    Dir(PathBuf),
    StoreEntries(Vec<StoreEntry>),
}

/// What the blocking-pool scan of one `node_modules` tree records, in the
/// exact order the sequential walk visits it;
/// [`NpmCrawler::merge_scan_events`] then replays the order-dependent
/// `seen` dedup single-threaded.
enum ScanEvent {
    /// A `check_package` candidate: the package dir, its package.json
    /// identity (`None` = unreadable/invalid), and — for a direct child of
    /// a virtual-store entry's `node_modules` only — the dir's package key
    /// (`name` or `@scope/name`), which the entry's `identity_seen` skip
    /// compares against.
    Package {
        path: PathBuf,
        identity: Option<(String, String)>,
        entry_key: Option<String>,
    },
    /// One virtual-store entry: its dir name decoded, and the events of its
    /// `node_modules` walked under the store-entry policy.
    StoreEntry {
        decoded: Option<(String, String)>,
        events: Vec<ScanEvent>,
    },
}

/// A virtual-store entry found by
/// [`NpmCrawler::list_pnpm_store_entries_sync`] or
/// [`NpmCrawler::vlt_store_entry_dirs`]. Keep the identity advertised by
/// the entry name, its `node_modules` path and, when requested and
/// available, the directory listing.
struct StoreEntryDir {
    /// Raw or synthesized name for the store enumeration oracle.
    #[cfg(test)]
    name: String,
    advertised: Option<(String, String)>,
    node_modules: PathBuf,
    listing: Option<Listing>,
}

// ---------------------------------------------------------------------------
// Global prefix detection helpers
// ---------------------------------------------------------------------------

use crate::utils::process::{CommandRunner, GlobalProbeRunner};

/// Get the npm global `node_modules` path via `npm root -g`.
///
/// This and the yarn / pnpm / bun probes below run through
/// [`GlobalProbeRunner`]: the tool is resolved through `PATHEXT` (the
/// Windows `npm.cmd` shim) and asked from a neutral directory, never from
/// the scanned project, whose own scripts and config must not answer a
/// question about the machine-wide install.
pub fn get_npm_global_prefix() -> Result<String, String> {
    get_npm_global_prefix_with(&GlobalProbeRunner)
}

/// Version of `get_npm_global_prefix` that accepts an injected
/// `CommandRunner`. Tests use this with a `MockCommandRunner` to
/// exercise the success arm (binary present, stdout parsed) without
/// requiring npm on the host's PATH.
pub fn get_npm_global_prefix_with(runner: &dyn CommandRunner) -> Result<String, String> {
    parse_npm_root_output(runner.run("npm", &["root", "-g"]).as_deref().unwrap_or("")).ok_or_else(
        || {
            "Failed to determine npm global prefix. Ensure npm is installed and in PATH."
                .to_string()
        },
    )
}

/// Pure parser for `npm root -g` stdout. Returns the trimmed path or
/// `None` on empty input. Extracted so the helper logic is unit-
/// testable without shelling out.
pub fn parse_npm_root_output(stdout: &str) -> Option<String> {
    let path = stdout.trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Get the yarn global `node_modules` path via `yarn global dir`.
pub fn get_yarn_global_prefix() -> Option<String> {
    get_yarn_global_prefix_with(&GlobalProbeRunner)
}

/// Version of `get_yarn_global_prefix` that accepts an injected
/// `CommandRunner`. See `get_npm_global_prefix_with`.
pub fn get_yarn_global_prefix_with(runner: &dyn CommandRunner) -> Option<String> {
    get_yarn_global_prefix_or(
        runner,
        crate::patch::redirect::yarnrc::yarn_1_0_global_folders_for_process,
    )
}

/// [`get_yarn_global_prefix_with`] with the yarn 1.0.x global folder
/// candidates injected. Yarn 1.0.0 - 1.0.2 has no `yarn global dir` (it
/// exits 1 with "Invalid subcommand"), so the first candidate that holds
/// a `node_modules` stands in for its answer when `yarn --version`
/// reports 1.0.x (#437). The version is asked only once such a folder
/// exists, so a yarn without the subcommand for another reason (Berry
/// has no `global`) costs no second spawn.
pub fn get_yarn_global_prefix_or(
    runner: &dyn CommandRunner,
    yarn_1_0_folders: impl FnOnce() -> Vec<PathBuf>,
) -> Option<String> {
    let reported = parse_yarn_dir_output(
        runner
            .run("yarn", &["global", "dir"])
            .as_deref()
            .unwrap_or(""),
    );
    if reported.is_some() {
        return reported;
    }
    let node_modules = yarn_1_0_folders()
        .into_iter()
        .map(|dir| dir.join("node_modules"))
        .find(|dir| is_dir_sync(dir))?;
    let version = runner.run("yarn", &["--version"])?;
    is_yarn_1_0(&version).then(|| node_modules.to_string_lossy().to_string())
}

/// Whether `yarn --version` stdout names a 1.0.x release.
fn is_yarn_1_0(version: &str) -> bool {
    version
        .trim()
        .strip_prefix("1.0.")
        .and_then(|patch| patch.split(['-', '+']).next())
        .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
}

/// Pure parser for `yarn global dir` stdout. Returns `<dir>/node_modules`
/// or `None` on empty input. Extracted so the path-derivation logic is
/// unit-testable without shelling out.
pub fn parse_yarn_dir_output(stdout: &str) -> Option<String> {
    let dir = stdout.trim().to_string();
    if dir.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(dir)
            .join("node_modules")
            .to_string_lossy()
            .to_string(),
    )
}

/// Get the pnpm global `node_modules` path via `pnpm root -g`.
pub fn get_pnpm_global_prefix() -> Option<String> {
    get_pnpm_global_prefix_with(&GlobalProbeRunner)
}

/// Version of `get_pnpm_global_prefix` that accepts an injected
/// `CommandRunner`. See `get_npm_global_prefix_with`.
pub fn get_pnpm_global_prefix_with(runner: &dyn CommandRunner) -> Option<String> {
    parse_pnpm_root_output(runner.run("pnpm", &["root", "-g"]).as_deref().unwrap_or(""))
}

/// Pure parser for `pnpm root -g` stdout. Returns the trimmed path or
/// `None` on empty input.
pub fn parse_pnpm_root_output(stdout: &str) -> Option<String> {
    let path = stdout.trim().to_string();
    if path.is_empty() {
        return None;
    }
    Some(path)
}

/// Get the bun global `node_modules` path: the global dir `bun pm ls -g`
/// reports, else (no `bun` to ask, or an answer we can't read) the one
/// Bun's own resolution picks from the environment, see
/// [`bun_global_dir_from_env`]. `None` when neither names a dir; see
/// [`resolve_bun_global_prefix`] for why.
///
/// The packages' dir is never derived from `bun pm bin -g` (#443): Bun
/// moves its bin dir (`BUN_INSTALL_BIN`, bunfig `globalBinDir`) and its
/// global dir (`BUN_INSTALL_GLOBAL_DIR`) independently, so `<bin>/..`
/// named a dir that didn't exist and every Bun global vanished from a
/// global scan.
pub fn get_bun_global_prefix() -> Option<String> {
    resolve_bun_global_prefix().ok().flatten()
}

/// [`get_bun_global_prefix`], telling "Bun is not in use" (`Ok(None)`)
/// apart from "Bun is in use but its global dir can't be told" (`Err` with
/// the reason, #443), so a global scan can say so instead of reporting a
/// clean, empty result.
pub fn resolve_bun_global_prefix() -> Result<Option<String>, String> {
    resolve_bun_global_prefix_with(
        &GlobalProbeRunner,
        &|var| std::env::var_os(var),
        crate::utils::process::resolve_tool("bun").is_some(),
    )
}

/// [`resolve_bun_global_prefix`] over an injected runner and environment.
/// Bun counts as in use when `bun_on_path`, or when `BUN_INSTALL_GLOBAL_DIR`
/// or `BUN_INSTALL` is set; otherwise an undeterminable dir is `Ok(None)`.
pub fn resolve_bun_global_prefix_with(
    runner: &dyn CommandRunner,
    var: &impl Fn(&str) -> Option<OsString>,
    bun_on_path: bool,
) -> Result<Option<String>, String> {
    if let Some(prefix) = get_bun_global_prefix_with(runner) {
        return Ok(Some(prefix));
    }
    match bun_global_dir_from_env(var) {
        Ok(dir) => Ok(Some(dir.join("node_modules").to_string_lossy().to_string())),
        Err(why)
            if bun_on_path
                || var("BUN_INSTALL_GLOBAL_DIR").is_some()
                || var("BUN_INSTALL").is_some() =>
        {
            Err(why)
        }
        Err(_) => Ok(None),
    }
}

/// Version of `get_bun_global_prefix` that accepts an injected
/// `CommandRunner` and only asks `bun` (no environment fallback). See
/// `get_npm_global_prefix_with`.
pub fn get_bun_global_prefix_with(runner: &dyn CommandRunner) -> Option<String> {
    parse_bun_ls_global_output(
        runner
            .run("bun", &["pm", "ls", "-g"])
            .as_deref()
            .unwrap_or(""),
    )
}

/// Pure parser for `bun pm ls -g` stdout, whose first line names the
/// global dir: `<dir> node_modules (N)` (Bun 1.0 - 1.3) or
/// `<dir> node_modules (N installed)` (1.4). Returns `<dir>/node_modules`,
/// or `None` when the first line has no such shape. The dir may itself
/// contain spaces, so the LAST ` node_modules (` splits it off.
pub fn parse_bun_ls_global_output(stdout: &str) -> Option<String> {
    let first = stdout.trim().lines().next()?;
    let (dir, _) = first.rsplit_once(" node_modules (")?;
    let dir = dir.trim();
    if dir.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(dir)
            .join("node_modules")
            .to_string_lossy()
            .to_string(),
    )
}

/// The global dir Bun installs `bun add -g` packages into, resolved the way
/// Bun does it (`openGlobalDir`): `BUN_INSTALL_GLOBAL_DIR`, else
/// `$BUN_INSTALL/install/global`, else `.bun/install/global` under
/// `XDG_CACHE_HOME` or the home dir (`USERPROFILE` on Windows).
///
/// Bunfig is not consulted: measured on Bun 1.0.36 - 1.4.2, `bun add -g`
/// ignores `install.globalDir` in the global (`~/.bunfig.toml`,
/// `$XDG_CONFIG_HOME/.bunfig.toml`) and the local bunfig alike (it does
/// honor `globalBinDir`, which moves only the bins), and so does
/// `bun pm ls -g`.
///
/// Bun uses a set variable as it is, so the first one set decides. One that
/// is empty or relative names a dir relative to wherever `bun add -g` ran,
/// which can't be known here: that is an `Err` naming the variable, as is
/// having no home dir at all.
pub fn bun_global_dir_from_env(var: &impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, String> {
    let lookup = |name: &str| {
        let value = var(name)?;
        let path = PathBuf::from(&value);
        Some(if path.is_absolute() {
            Ok(path)
        } else {
            Err(format!("{name} is {value:?}, not an absolute path"))
        })
    };
    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    if let Some(dir) = lookup("BUN_INSTALL_GLOBAL_DIR") {
        return dir;
    }
    if let Some(dir) = lookup("BUN_INSTALL") {
        return dir.map(|dir| dir.join("install").join("global"));
    }
    lookup("XDG_CACHE_HOME")
        .or_else(|| lookup(home_var))
        .unwrap_or_else(|| Err(format!("neither XDG_CACHE_HOME nor {home_var} is set")))
        .map(|dir| dir.join(".bun").join("install").join("global"))
}

/// Say once (muted only by `--silent`) that a global scan left Bun's global
/// packages out because their dir can't be told (#443), instead of
/// reporting a clean, empty result for them.
fn warn_bun_global_dir_undetermined(why: &str) {
    static SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    crate::utils::notice::notice_once(crate::utils::notice::Notice::Warning, &SHOWN, || {
        format!(
            "Warning: could not determine Bun's global package directory ({why}), so Bun's \
             global packages were not scanned. Pass --global-prefix <dir>/node_modules to scan \
             them."
        )
    });
}

// ---------------------------------------------------------------------------
// Helpers: synchronous wildcard directory resolver
// ---------------------------------------------------------------------------

/// Resolve a path with `"*"` wildcard segments synchronously.
///
/// Each segment is either a literal directory name or `"*"` which matches any
/// directory entry. Symlinks are followed via `std::fs::metadata`.
///
/// Production callers live inside `#[cfg(target_os = "macos")]` blocks of
/// `get_global_node_modules_paths` (Homebrew/nvm/volta/fnm fallbacks).
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn find_node_dirs_sync(base: &Path, segments: &[&str]) -> Vec<PathBuf> {
    if !base.is_dir() {
        return Vec::new();
    }
    if segments.is_empty() {
        return vec![base.to_path_buf()];
    }

    let first = segments[0];
    let rest = &segments[1..];

    if first == "*" {
        let mut results = Vec::new();
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                // Follow symlinks: `DirEntry::metadata()` does NOT traverse
                // symlinks (it stats the link itself), so a symlinked version
                // dir — fnm's per-version layout, nvm `default`/`current`
                // aliases — would be missed. Stat the joined path with the
                // free `std::fs::metadata`, which resolves the link target.
                let child = base.join(entry.file_name());
                let is_dir = std::fs::metadata(&child)
                    .map(|m| m.is_dir())
                    .unwrap_or(false);
                if is_dir {
                    results.extend(find_node_dirs_sync(&child, rest));
                }
            }
        }
        results
    } else {
        find_node_dirs_sync(&base.join(first), rest)
    }
}

// ---------------------------------------------------------------------------
// NpmCrawler
// ---------------------------------------------------------------------------

/// NPM ecosystem crawler for discovering packages in `node_modules`.
///
/// It carries its run's read scope ([`NpmCrawler::for_options`]): a
/// global run's lookups (a relocated yarn store's settings) read
/// anywhere, a workspace run's stay inside the repository root.
#[derive(Debug, Clone, Copy)]
pub struct NpmCrawler {
    scope: crate::utils::repo_root::ReadScope,
}

/// One still-unresolved `find_by_purls` lookup.
///
/// `purl` is the *verbatim* caller-supplied PURL, including any
/// `?qualifiers`. The result map is keyed by this exact string: the
/// dispatcher drives npm with `passthrough_purls` + `merge_npm_copies`,
/// so it looks results back up under the PURL it handed in. Keying by a
/// reconstructed/stripped PURL silently loses every qualified PURL
/// (e.g. `pkg:npm/foo@1.0.0?vcs_url=...`).
struct Target {
    namespace: Option<String>,
    name: String,
    version: String,
    purl: String,
    /// Install dir relative to a `node_modules` root
    /// (`@scope/name` or `name`) — which is also exactly what the
    /// package.json `name` field must say for this dir to BE that
    /// package.
    dir_key: String,
}

impl NpmCrawler {
    /// A crawler for a workspace (project) run.
    pub fn new() -> Self {
        Self::with_scope(crate::utils::repo_root::ReadScope::Workspace)
    }

    /// A crawler for a run whose scope is `scope`.
    pub fn with_scope(scope: crate::utils::repo_root::ReadScope) -> Self {
        Self { scope }
    }

    /// A crawler for the run `options` describes: global under
    /// `--global` / `--global-prefix`, else workspace.
    pub fn for_options(options: &CrawlerOptions) -> Self {
        Self::with_scope(options.read_scope())
    }

    /// The one scope source is the crawler's own: a crawler built for a
    /// workspace run must never crawl a global run's options (its
    /// lookups would be bounded where the run is not).
    fn debug_assert_scope_of(&self, options: &CrawlerOptions) {
        debug_assert!(
            self.scope == crate::utils::repo_root::ReadScope::Global
                || options.read_scope() == crate::utils::repo_root::ReadScope::Workspace,
            "a workspace NpmCrawler crawls global options; build it with NpmCrawler::for_options"
        );
    }

    /// The run's read scope.
    pub fn scope(&self) -> crate::utils::repo_root::ReadScope {
        self.scope
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /// Get `node_modules` paths based on options.
    ///
    /// In global mode returns well-known global paths; in local mode walks
    /// the project tree looking for `node_modules` directories (including
    /// workspace packages).
    pub async fn get_node_modules_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        self.debug_assert_scope_of(options);
        let options = options.clone();
        let scope = self.scope;
        Ok(run_walk(move || Self::node_modules_paths_sync(scope, &options)).await)
    }

    /// Crawl all discovered `node_modules` and return every package found.
    ///
    /// The whole walk runs as ONE task on the walk pool (instead of one
    /// `spawn_blocking` round trip per readdir/stat/read; see
    /// [`super::walk_pool`]): directory I/O is
    /// gathered in parallel into per-root [`ScanEvent`] trees that record
    /// the sequential visit order, then [`Self::merge_scan_events`] replays
    /// them single-threaded so the order-dependent `seen` dedup (and the
    /// store entries' `identity_seen` decisions) see exactly the state the
    /// sequential walk would have — same packages, same paths, same order.
    ///
    /// Buffering costs memory the sequential walk did not pay: every root's
    /// events are resident before the merge starts, so peak memory scales
    /// with dirs VISITED (duplicates included) rather than with the unique
    /// packages that survive the dedup — about +18% on one large monorepo's
    /// tree. Merging each root as its gather finishes would barely help,
    /// because the tree is one root: 5,080 of that tree's 5,520 packages
    /// live in the root's virtual store, so the largest root's events —
    /// which no per-root scheme shrinks — are the peak. The resolver's
    /// per-level buffering is the one that grew without bound, and that is
    /// [`Self::visit_resolver_dir`]'s to keep sparse.
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        self.crawl_all_with_roots(options).await.0
    }

    /// [`Self::crawl_all`], also handing back the `node_modules` roots it
    /// walked — exactly what [`Self::get_node_modules_paths`] returns for
    /// the same options and tree — so a caller that resolves purls against
    /// the same untouched tree later in the process can skip rediscovering
    /// them.
    pub async fn crawl_all_with_roots(
        &self,
        options: &CrawlerOptions,
    ) -> (Vec<CrawledPackage>, Vec<PathBuf>) {
        self.debug_assert_scope_of(options);
        let options = options.clone();
        let scope = self.scope;
        run_walk(move || Self::crawl_all_sync(scope, &options)).await
    }

    fn crawl_all_sync(
        scope: crate::utils::repo_root::ReadScope,
        options: &CrawlerOptions,
    ) -> (Vec<CrawledPackage>, Vec<PathBuf>) {
        let nm_paths = Self::node_modules_paths_sync(scope, options);
        // Yarn's relocated pnpm-linker store (#859), walked once, from the
        // first root of its project, after that root's own entries like
        // the stores found by name.
        let mut seen_stores = HashSet::new();
        let roots: Vec<(&PathBuf, Option<PathBuf>)> = nm_paths
            .iter()
            .map(|nm| {
                let store = relocated_yarn_pnpm_store_sync(scope, nm)
                    .filter(|store| seen_stores.insert(store.clone()));
                (nm, store)
            })
            .collect();
        let gathered: Vec<Vec<ScanEvent>> = par_map(roots, |(nm_path, store)| {
            // A Deno npm cache root (#444) has its own layout and no
            // relocated store (it is not a `node_modules`).
            if is_deno_npm_cache_root(nm_path) {
                return Self::gather_deno_npm_cache(nm_path);
            }
            let mut events = Self::gather_node_modules(nm_path, None, false);
            if let Some(store) = store {
                let entries = Self::list_npm_store_entries_sync(&store, true);
                events.extend(Self::gather_store_entries(entries));
            }
            events
        });

        let mut packages = Vec::new();
        let mut seen = HashSet::new();
        for events in gathered {
            Self::merge_scan_events(events, None, &mut seen, &mut packages);
        }
        (packages, nm_paths)
    }

    /// Find specific packages by PURL inside a single `node_modules` tree.
    ///
    /// Returns **every** physical copy of each PURL, keyed by the verbatim
    /// input PURL. npm genuinely materializes more than one on-disk copy of
    /// a single `name@version` — a nested duplicate (npm 2's always-nested
    /// layout), a diamond dependency that cannot hoist past a conflicting
    /// top slot, or a `file:` dup — and a security tool MUST patch (and
    /// later restore) all of them: patching only one leaves a live,
    /// vulnerable copy while reporting success (a silent partial). The
    /// per-PURL `Vec` is ordered root-copy-first (breadth-first), so callers
    /// that only need one representative (`vendor`, `vex`) can take
    /// the first and get the root copy.
    ///
    /// pnpm's and vlt's store peer-variant copies are deliberately NOT
    /// enumerated here for a copy already found in an importer tree (a
    /// symlinked direct dep): those are handled by the apply engine's
    /// [`find_store_peer_variant_copies`] fan-out, and a caller that checks
    /// every copy without applying (`vex`) adds them with
    /// [`with_store_peer_variant_copies`]. A transitive-only package
    /// that lives ONLY in the store is still resolved (its store copies are
    /// probed because no importer-tree copy was found). A copy BUNDLED
    /// inside another package's store entry is always returned, found or
    /// not elsewhere: no fan-out reaches it (#601).
    pub async fn find_by_purls(
        &self,
        node_modules_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, Vec<CrawledPackage>>, std::io::Error> {
        let mut pending: Vec<Target> = Vec::new();
        for purl in purls {
            let Some((namespace, name, version)) = Self::parse_purl_components(purl) else {
                continue;
            };

            // SECURITY: `namespace`/`name` come straight from the (untrusted)
            // manifest PURL and are joined onto `node_modules_path` below,
            // then patched in place. A real npm scope/name is a single
            // path segment, so reject any that could traverse out of the
            // tree (`pkg:npm/../../evil@1.0.0`). Fail closed — twin of the
            // deno/go/maven coordinate gates.
            let ns_safe = namespace
                .as_deref()
                .map(is_safe_npm_component)
                .unwrap_or(true);
            if !ns_safe || !is_safe_npm_component(&name) {
                continue;
            }

            let dir_key = match &namespace {
                Some(ns) => format!("{ns}/{name}"),
                None => name.clone(),
            };
            pending.push(Target {
                namespace,
                name,
                version,
                purl: purl.clone(),
                dir_key,
            });
        }

        if is_deno_npm_cache_root(node_modules_path) {
            let root = node_modules_path.to_path_buf();
            return Ok(run_walk(move || Self::resolve_deno_npm_cache(&root, pending)).await);
        }

        // Both passes run as one walk-pool task: each visited dir is
        // listed once, and that listing both bounds which targets are
        // probed there and drives the descent (see
        // `resolve_pending_targets`).
        let node_modules_path = node_modules_path.to_path_buf();
        let scope = self.scope;
        Ok(run_walk(move || {
            let mut result: HashMap<String, Vec<CrawledPackage>> = HashMap::new();

            // Pass 1 — filtered: `.pnpm` virtual-store entries are enqueued
            // only when their dir name decodes to a still-pending target's
            // name (a manifest routinely lists packages that simply aren't
            // installed here, and probing every entry of a large monorepo
            // store for them would add a readdir+stat storm to every
            // apply/rollback run).
            let pending = Self::resolve_pending_targets(
                scope,
                &node_modules_path,
                pending,
                &mut result,
                true,
            );

            // Pass 2 also retries incomplete importer reads: a failed
            // manifest could be another copy of an already resolved PURL.
            // Only unresolved targets need the unfiltered store fallback.
            // A target can physically exist ONLY inside another
            // package's store entry (a bundled dependency at
            // `.pnpm/host@1.0.0/node_modules/host/node_modules/<target>`),
            // whose entry name decodes to the HOST's name — the pass-1 filter
            // skips it, leaving an installed, scan-visible package invisible
            // to apply (fail-open: apply reported it not installed). Probe
            // every store entry for just the leftovers. A complete walk
            // that found every target never reaches this pass.
            if !pending.is_empty() {
                Self::resolve_pending_targets(
                    scope,
                    &node_modules_path,
                    pending,
                    &mut result,
                    false,
                );
            }

            result
        })
        .await)
    }

    /// One breadth-first resolution pass over the tree rooted at
    /// `node_modules_path`: the root `node_modules` first (so a root-level
    /// install always wins), then each nested `node_modules`. npm nests
    /// a conflicting version under the dependent package, so a patched
    /// version can exist *only* nested. CLI_CONTRACT ("Deeply nested
    /// transitive dependencies are fully supported") promises those are
    /// patched identically to direct deps, and `crawl_all` (scan) already
    /// discovers them at unbounded depth.
    ///
    /// EVERY matching physical copy of each target lands in `result`
    /// (keyed by the target's verbatim PURL, root-copy-first). Targets are
    /// kept live across the whole walk. Incomplete reads can hide a
    /// duplicate of any target. A store alone needs a retry only for
    /// unmatched targets, since store discovery may filter entries.
    /// `filter_store_entries` selects whether pnpm virtual-store entries are
    /// bounded by the still-unmatched-name filter (pass 1) or all probed
    /// (the pass-2 fallback) — see `find_by_purls`.
    ///
    /// Each visited dir is listed ONCE: a target is probed there only if
    /// the listing could hold its first path component (see
    /// [`ProbeFilter`]; a skipped probe could only have failed), and the
    /// same listing drives the descent.
    ///
    /// The walk runs level by level — exactly the FIFO queue's order, since
    /// everything a dir enqueues lands behind the rest of its level. What a
    /// visit READS depends only on the dir and the (fixed) target list, not
    /// on what earlier dirs resolved, so each level's visits are gathered
    /// in parallel ([`Self::visit_resolver_dir`]); the order-dependent part
    /// — folding matches into `result` and the unmatched-name store filter
    /// — is then replayed sequentially in queue order.
    fn resolve_pending_targets(
        scope: crate::utils::repo_root::ReadScope,
        node_modules_path: &Path,
        mut pending: Vec<Target>,
        result: &mut HashMap<String, Vec<CrawledPackage>>,
        filter_store_entries: bool,
    ) -> Vec<Target> {
        if pending.is_empty() {
            return pending;
        }
        // The second pass revisits importers for every target whose copies
        // were uncertain. Only PURLs with no copy at all may probe all store
        // entries: keep them in a prefix so visit indices still address
        // `pending` without allocating another target list.
        let mut store_targets = pending.len();
        if !filter_store_entries && !result.is_empty() {
            store_targets = 0;
            for index in 0..pending.len() {
                if !result.contains_key(&pending[index].purl) {
                    pending.swap(index, store_targets);
                    store_targets += 1;
                }
            }
        }
        // Replay a partial walk in queue order. A recovered root alias
        // must precede a nested copy found on the first pass.
        let previous = (store_targets < pending.len()).then(|| std::mem::take(result));
        let incomplete = AtomicBool::new(false);
        let mut saw_store = false;
        // Each dir is tagged `true` when it is a store entry's
        // `node_modules` (see `StoreKind::classify`).
        let mut level: Vec<(PathBuf, bool)> = vec![(node_modules_path.to_path_buf(), false)];
        let mut visited = HashSet::new();
        // The root's relocated Yarn pnpm-linker store (#859), contributed
        // by the root's visit like a store found there by name.
        let mut yarn_store =
            probe_yarn_pnpm_store(scope, node_modules_path, &incomplete).map(|store| {
                NestedNodeModules::StoreEntries(StoreEntry::from_dirs(
                    Self::list_npm_store_entries_sync(&store, false),
                ))
            });
        while !level.is_empty() {
            // A bundled node_modules may link back to an ancestor (or to
            // another already-visited tree). Keep the first/root-first
            // spelling without traversing the same physical tree again.
            // Store and importer visits have different link policies, so
            // retain both modes; each resolution pass gets its own set.
            level.retain(|(path, store_entry)| {
                // A missing dedup key loses no read. The visit itself
                // records any actual listing or package failure.
                let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                visited.insert((canonical, *store_entry))
            });
            let mut visits: Vec<ResolverVisit> = par_map(level, |(nm_path, store_entry)| {
                let targets = if store_entry {
                    &pending[..store_targets]
                } else {
                    &pending
                };
                Self::visit_resolver_dir(nm_path, store_entry, targets)
            });
            if let Some(store) = yarn_store.take() {
                if let Some(root) = visits.first_mut() {
                    root.nested.push(store);
                }
            }
            let mut next_level: Vec<(PathBuf, bool)> = Vec::new();
            for visit in visits {
                if visit.incomplete {
                    incomplete.store(true, Ordering::Relaxed);
                }
                for (index, pkg_path) in visit.matched {
                    let target = &pending[index];
                    let copies = result.entry(target.purl.clone()).or_default();
                    // Record each physical copy once — a path reached twice
                    // (defensive against overlapping walks) is not
                    // double-counted, and a store copy an importer link
                    // already resolves to keeps the importer path.
                    let recorded = copies.iter().any(|c| c.path == pkg_path)
                        || (visit.store_entry && resolves_to_any_sync(&pkg_path, copies));
                    if !recorded {
                        copies.push(CrawledPackage {
                            name: target.name.clone(),
                            // The probe matched it verbatim (see
                            // `visit_resolver_dir`).
                            version: target.version.clone(),
                            namespace: target.namespace.clone(),
                            purl: target.purl.clone(),
                            path: pkg_path,
                        });
                    }
                }
                // Descend importer-tree nested `node_modules` for ALL targets
                // (a duplicate copy lives at an unknown depth), but probe the
                // pnpm virtual store only for targets NOT YET found anywhere: a
                // matched direct dep's store peer-variants are the apply
                // engine's fan-out job, and re-probing the store for it would
                // add a readdir storm. A target with no importer-tree copy
                // (transitive-only) still gets its store entries probed.
                // The filter is walk-wide, so it is only sound within ONE
                // install: separate pnpm installs must be separate roots
                // (see `pnpm_isolated_global_install_roots`, #435).
                let unmatched_names: HashSet<&str> = pending[..store_targets]
                    .iter()
                    .filter(|t| !result.contains_key(&t.purl))
                    .map(|t| t.dir_key.as_str())
                    .collect();
                let filter =
                    (filter_store_entries || store_targets == 0).then_some(&unmatched_names);
                for nested in visit.nested {
                    match nested {
                        NestedNodeModules::Dir(dir) => next_level.push((dir, false)),
                        NestedNodeModules::StoreEntries(entries) => {
                            let (probed, skipped): (Vec<StoreEntry>, Vec<StoreEntry>) = entries
                                .into_iter()
                                .partition(|entry| Self::store_entry_may_hold(entry, filter));
                            // An empty store list can also mean a failed read.
                            saw_store = true;
                            next_level.extend(probed.into_iter().map(|e| (e.node_modules, true)));
                            // A skipped entry's own package can still
                            // carry a BUNDLED copy of a target that was
                            // already found elsewhere (#601): Node loads
                            // that copy for the host, so apply and vex
                            // need it too. Only the bundled tree is
                            // walked, and only where one exists.
                            next_level.extend(
                                par_map(skipped, Self::skipped_entry_bundled_tree)
                                    .into_iter()
                                    .flatten()
                                    .map(|dir| (dir, false)),
                            );
                        }
                    }
                }
            }
            level = next_level;
        }
        // Keep a copy seen only on the first pass. A recovered importer
        // link can already represent that physical store copy, in which
        // case its importer path wins as in a single complete walk.
        if let Some(previous) = previous {
            for (purl, first) in previous {
                let Some(copies) = result.get_mut(&purl) else {
                    result.insert(purl, first);
                    continue;
                };
                // If the retry found no new path, keep the original walk
                // exactly, including any entries the retry didn't probe.
                let mut prior = first.iter();
                if copies.iter().all(|c| prior.any(|old| old.path == c.path)) {
                    *copies = first;
                    continue;
                }
                // The retry skips already matched store entries. Put an
                // omitted copy back before its next known neighbor, so a
                // store copy stays ahead of a deeper importer. Matching
                // from the end consumes unchanged runs in linear time.
                let mut before = copies.len();
                for copy in first.into_iter().rev() {
                    if let Some(index) = copies[..before].iter().rposition(|c| c.path == copy.path)
                    {
                        before = index;
                    } else if !copies[before..].iter().any(|c| c.path == copy.path)
                        // Only an earlier importer can stand in for a store
                        // copy, just as when folding a single complete walk.
                        && !resolves_to_any_sync(&copy.path, &copies[..before])
                    {
                        copies.insert(before, copy);
                    }
                }
            }
        }
        // No third pass, even if the retry itself saw an incomplete read.
        if filter_store_entries && incomplete.into_inner() {
            return pending;
        }
        if !filter_store_entries || !saw_store {
            return Vec::new();
        }
        pending.retain(|t| !result.contains_key(&t.purl));
        pending
    }

    /// The read-only half of one resolver visit to `nm_path`: which of
    /// `pending` this dir holds a copy of (indices, in target order), and
    /// the nested `node_modules` the dir contributes, in listing order.
    ///
    /// Whether a probe matches depends only on the dir and the target, so
    /// it is decided HERE rather than handed to the sequential fold: a
    /// visit then carries one `usize` per MATCH instead of one probe slot
    /// per target. Every level's visits are live at once, so per-target
    /// slots made the resolver's peak memory
    /// `level_dirs × pending_targets` — hundreds of megabytes on a big
    /// pnpm store probed by pass 2, which enqueues every entry.
    ///
    /// Inside a store entry (`store_entry`) a link is a dependency edge into
    /// a sibling entry, whose own visit records that copy, so only a real
    /// directory there matches, or a link to the entry's own `package` dir
    /// (Yarn 4, see [`store_entry_own_package_sync`]), recorded at that dir.
    /// That `package` dir's own `node_modules` (its bundled dependencies,
    /// which the scan reaches through the same link) is enqueued too: the
    /// link-free walk below would never descend into it.
    fn visit_resolver_dir(
        nm_path: PathBuf,
        store_entry: bool,
        pending: &[Target],
    ) -> ResolverVisit {
        let incomplete = AtomicBool::new(false);
        let listing = resolver_listing(&nm_path, &incomplete);
        let probe_filter = ProbeFilter::new(&listing);
        let mut matched: Vec<(usize, PathBuf)> = pending
            .iter()
            .enumerate()
            .filter_map(|(index, target)| {
                let first_component = target.namespace.as_deref().unwrap_or(&target.name);
                if !probe_filter.may_resolve(first_component) {
                    return None;
                }
                let pkg_path =
                    if !store_entry || is_real_package_dir_sync(&nm_path, &target.dir_key) {
                        nm_path.join(&target.dir_key)
                    } else {
                        store_entry_own_package_sync(&nm_path, &target.dir_key)?
                    };
                // The on-disk *name* must match too: an alias install
                // (`npm i foo@npm:bar@1.0.0`) puts a different package in
                // `node_modules/foo`, so matching on version alone would
                // misidentify it and patch the wrong package's files.
                resolver_probe(
                    try_read_package_json_sync(&pkg_path.join("package.json")),
                    &incomplete,
                )?
                .is_some_and(|(found_name, found_version)| {
                    found_name == target.dir_key && found_version == target.version
                })
                .then_some((index, pkg_path))
            })
            .collect();
        // npm's linked store keeps an alias install in an entry named after
        // the alias, its real dir `node_modules/<alias>` (#852), so those
        // entries are searched for alias copies like an importer tree.
        if !store_entry || is_npm_linked_store_entry(&nm_path) {
            let aliases = Self::alias_copies(&nm_path, &listing, pending, &matched, &incomplete);
            matched.extend(aliases);
        }
        let gvs_member = !store_entry && may_be_gvs_workspace_member(&listing);
        let mut nested =
            Self::collect_nested_node_modules(&nm_path, listing, store_entry, &incomplete);
        if store_entry {
            nested.extend(own_package_nested_node_modules_sync(&nm_path));
        }
        if gvs_member {
            if let Some(links) = pnpm_global_virtual_store_of_sync(&nm_path, &incomplete) {
                nested.push(NestedNodeModules::StoreEntries(linked_store_entries(
                    &nm_path, &links,
                )));
            }
        }
        ResolverVisit {
            incomplete: incomplete.into_inner(),
            store_entry,
            matched,
            nested,
        }
    }

    /// The alias installs in an importer-tree `node_modules` that are copies
    /// of a pending target: `"lp": "npm:left-pad@1.3.0"` puts the real
    /// `left-pad@1.3.0` (its own `package.json` says so) at
    /// `node_modules/lp`, and npm, yarn, Bun and pnpm's hoisted linker
    /// all do this. `require('lp')` loads those bytes, so the dir is an
    /// installed copy of `pkg:npm/left-pad@1.3.0` that apply must patch
    /// and VEX must verify, beside any plain `node_modules/left-pad` copy.
    ///
    /// Only real package dirs count (links are dependency edges into a
    /// store or into first-party source, never copies of their own), and
    /// a dir whose name is its package's own name is the direct probe's
    /// job, so it is skipped here. A dir whose name differs only by case
    /// (`node_modules/Left-Pad` holding `left-pad`) is an alias on a
    /// case-sensitive file system, where the probe misses it; it is skipped
    /// only when it IS the dir the probe already returned (`probed`, a
    /// case-insensitive file system folding the probe's path onto it), so
    /// one physical dir is never recorded twice (#856).
    fn alias_copies(
        nm_path: &Path,
        listing: &Listing,
        pending: &[Target],
        probed: &[(usize, PathBuf)],
        incomplete: &AtomicBool,
    ) -> Vec<(usize, PathBuf)> {
        let mut by_identity: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
        for (index, target) in pending.iter().enumerate() {
            by_identity
                .entry((target.dir_key.as_str(), target.version.as_str()))
                .or_default()
                .push(index);
        }
        if by_identity.is_empty() {
            return Vec::new();
        }
        let is_package_dir = |entry: &ListedEntry| {
            !entry.name_str.starts_with('.')
                && entry.name_str != "node_modules"
                && entry.file_type.is_some_and(|ft| ft.is_dir())
        };
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry in listing.entries.iter().filter(|e| is_package_dir(e)) {
            let entry_path = nm_path.join(&entry.name);
            if entry.name_str.starts_with('@') {
                for scoped in resolver_listing(&entry_path, incomplete).entries {
                    if is_package_dir(&scoped) {
                        candidates.push((
                            format!("{}/{}", entry.name_str, scoped.name_str),
                            entry_path.join(&scoped.name),
                        ));
                    }
                }
            } else {
                candidates.push((entry.name_str.clone(), entry_path));
            }
        }
        let mut found = Vec::new();
        for (dir_key, pkg_path) in candidates {
            let Some((name, version)) = resolver_probe(
                try_read_package_json_sync(&pkg_path.join("package.json")),
                incomplete,
            )
            .flatten() else {
                continue;
            };
            if name == dir_key {
                continue;
            }
            let case_only = name.eq_ignore_ascii_case(&dir_key);
            if let Some(indices) = by_identity.get(&(name.as_str(), version.as_str())) {
                for &index in indices {
                    let already_probed = case_only
                        && probed.iter().any(|(probed_index, probed_path)| {
                            *probed_index == index
                                && same_file::is_same_file(probed_path, &pkg_path).unwrap_or(false)
                        });
                    if !already_probed {
                        found.push((index, pkg_path.clone()));
                    }
                }
            }
        }
        found
    }

    /// The `node_modules` dirs living one level below `nm_path` (inside each
    /// of its package dirs, scoped or not), given `nm_path`'s listing.
    /// Mirrors the scan's traversal policy: hidden entries are skipped and
    /// symlinked packages are never traversed — a symlink here points into
    /// pnpm's content-addressed store or an `npm link` target outside the
    /// project. The one exception is pnpm's virtual store (see below),
    /// whose entries are returned whole: which of them get enqueued is
    /// decided by the caller's pending-name filter
    /// ([`Self::store_entry_may_hold`]) at replay time.
    ///
    /// Entries are examined in parallel; their contributions keep listing
    /// order.
    fn collect_nested_node_modules(
        nm_path: &Path,
        listing: Listing,
        store_entry: bool,
        incomplete: &AtomicBool,
    ) -> Vec<NestedNodeModules> {
        let found: Vec<Vec<NestedNodeModules>> = par_map(listing.entries, |entry| {
            Self::nested_node_modules_of(nm_path, entry, store_entry, incomplete)
        });
        found.into_iter().flatten().collect()
    }

    /// What one listing entry of `nm_path` contributes to the resolver's
    /// next level (see [`Self::collect_nested_node_modules`]). `store_entry`
    /// says `nm_path` is a store entry's own `node_modules`, whose children
    /// are never stores (see [`StoreKind::classify`]), as in the scan.
    fn nested_node_modules_of(
        nm_path: &Path,
        entry: ListedEntry,
        store_entry: bool,
        incomplete: &AtomicBool,
    ) -> Vec<NestedNodeModules> {
        let name_str = entry.name_str.as_str();
        if let Some(kind) = StoreKind::classify(name_str, entry.file_type, store_entry) {
            let entries = Self::resolver_store_entries(nm_path, &entry.name, kind);
            return vec![NestedNodeModules::StoreEntries(entries)];
        }
        if name_str.starts_with('.') || name_str == "node_modules" {
            return Vec::new();
        }
        if !entry.file_type.is_some_and(|ft| ft.is_dir()) {
            return Vec::new();
        }
        let entry_path = nm_path.join(&entry.name);

        if name_str.starts_with('@') {
            resolver_listing(&entry_path, incomplete)
                .entries
                .into_iter()
                .filter(|scoped| {
                    !scoped.name_str.starts_with('.')
                        && scoped.file_type.is_some_and(|ft| ft.is_dir())
                })
                .map(|scoped| entry_path.join(&scoped.name).join("node_modules"))
                .filter(|nested| resolver_dir(nested, incomplete))
                .map(NestedNodeModules::Dir)
                .collect()
        } else {
            let nested = entry_path.join("node_modules");
            if resolver_dir(&nested, incomplete) {
                vec![NestedNodeModules::Dir(nested)]
            } else {
                Vec::new()
            }
        }
    }

    /// The entries of the store `kind` that `nm_path`'s child `name` is,
    /// for the resolver to probe.
    ///
    /// Under the isolated linkers a store is the ONLY physical home of
    /// transitive dependencies: the importer's `node_modules` holds links
    /// for direct deps only, so a transitive-only target (installed at
    /// `.pnpm/<x>/node_modules/<name>`, runtime-loaded) is unreachable
    /// through the link-free walk, and its REAL store entries are probed
    /// instead. The name+version match in `find_by_purls` keeps aliases and
    /// multi-version store entries distinct, and BFS order guarantees a
    /// root-linked install has already been probed (and removed from
    /// `pending`) before these are dequeued, so a package is never
    /// resolved twice. pnpm's, Bun's and Deno's stores, vlt's
    /// `.vlt/<DepID>/node_modules/<name>`, npm's linked
    /// `.store/<name>@<version>-<hash>/node_modules/<name>`, a pnpm store
    /// relocated by `virtualStoreDir` (found through `.modules.yaml`, it may
    /// sit outside this `node_modules`) and pnpm <=3's hidden
    /// `.<registry-host>` store all have this property.
    fn resolver_store_entries(nm_path: &Path, name: &OsStr, kind: StoreKind) -> Vec<StoreEntry> {
        let store = nm_path.join(name);
        match kind {
            StoreKind::PnpmShaped(layout) => layout.entries(&store),
            StoreKind::Vlt => StoreLayout::Vlt.entries(&store),
            StoreKind::NpmLinked => StoreLayout::NpmLinked.entries(&store),
            StoreKind::PnpmModulesYaml => match relocated_pnpm_virtual_store_sync(nm_path) {
                Some(store) => {
                    StoreEntry::from_dirs(Self::list_pnpm_store_entries_sync(&store, false))
                }
                None => reachable_pnpm_global_virtual_store_entries_sync(nm_path),
            },
            StoreKind::LegacyPnpm => {
                StoreEntry::pnpm(Self::collect_nested_store_entries_sync(&store))
            }
        }
    }

    /// Whether a virtual-store entry can still hold a pending target.
    /// A manifest routinely lists packages that simply aren't installed
    /// here, and probing every entry of a large monorepo store for them
    /// would add a readdir+stat storm to every apply/rollback run. The
    /// entry name advertises the entry's package, so filter by PENDING
    /// NAME only — the version is deliberately NOT matched at this stage
    /// (dir-name versions can carry peer/build decorations; the
    /// package.json probe stays the authority). An undecodable name
    /// (truncated/hash-suffixed dirs, git/URL deps, `_`-bearing names)
    /// reveals nothing about what's inside, so it stays probeable.
    ///
    /// `pending_names = None` disables the filter entirely: the entry name
    /// only advertises the entry's OWN package, so a target present solely
    /// as a bundled dependency INSIDE another package's entry hides behind
    /// a non-matching name — `find_by_purls`' pass-2 fallback probes every
    /// entry for exactly those. (An entry skipped here still has its own
    /// package's bundled tree walked, see
    /// [`Self::skipped_entry_bundled_tree`].)
    fn store_entry_may_hold(entry: &StoreEntry, pending_names: Option<&HashSet<&str>>) -> bool {
        match (pending_names, &entry.advertised) {
            (Some(filter), Some((entry_pkg, _version))) => filter.contains(entry_pkg.as_str()),
            _ => true,
        }
    }

    /// The bundled-dependency tree of a store entry the pending-name filter
    /// skipped: `<entry>/node_modules/<own package>/node_modules`, the same
    /// dir an unfiltered visit of the entry would enqueue. The entry's own
    /// package is the one its name advertises, a real dir there (pnpm, vlt,
    /// Bun, Deno) or a link to the entry's `package` dir (Yarn 4). One stat
    /// for an entry without bundled dependencies, which is nearly all of
    /// them.
    fn skipped_entry_bundled_tree(entry: StoreEntry) -> Option<PathBuf> {
        let (own_name, _version) = entry.advertised?;
        if !own_name.split('/').all(is_safe_npm_component) {
            return None;
        }
        let own = if is_real_package_dir_sync(&entry.node_modules, &own_name) {
            entry.node_modules.join(&own_name)
        } else {
            store_entry_own_package_sync(&entry.node_modules, &own_name)?
        };
        let nested = own.join("node_modules");
        is_dir_sync(&nested).then_some(nested)
    }

    // ------------------------------------------------------------------
    // Private helpers – global paths
    // ------------------------------------------------------------------

    /// Collect global `node_modules` paths from all known package managers.
    fn get_global_node_modules_paths(&self) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut paths = Vec::new();

        let mut add = |p: PathBuf| {
            if p.is_dir() && seen.insert(p.clone()) {
                paths.push(p);
            }
        };

        if let Ok(npm_path) = get_npm_global_prefix() {
            add(PathBuf::from(npm_path));
        }
        if let Some(pnpm_path) = get_pnpm_global_prefix() {
            for root in pnpm_isolated_global_install_roots(Path::new(&pnpm_path)) {
                add(root);
            }
        }
        if let Some(yarn_path) = get_yarn_global_prefix() {
            add(PathBuf::from(yarn_path));
        }
        match resolve_bun_global_prefix() {
            Ok(Some(bun_path)) => add(PathBuf::from(bun_path)),
            Ok(None) => {}
            Err(why) => warn_bun_global_dir_undetermined(&why),
        }

        // macOS-specific fallback paths
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_default();

            // Homebrew Apple Silicon
            add(PathBuf::from("/opt/homebrew/lib/node_modules"));
            // Homebrew Intel / default npm
            add(PathBuf::from("/usr/local/lib/node_modules"));

            if !home.is_empty() {
                // nvm
                for p in find_node_dirs_sync(
                    &PathBuf::from(&home).join(".nvm/versions/node"),
                    &["*", "lib", "node_modules"],
                ) {
                    add(p);
                }
                // volta
                for p in find_node_dirs_sync(
                    &PathBuf::from(&home).join(".volta/tools/image/node"),
                    &["*", "lib", "node_modules"],
                ) {
                    add(p);
                }
                // fnm
                for p in find_node_dirs_sync(
                    &PathBuf::from(&home).join(".fnm/node-versions"),
                    &["*", "installation", "lib", "node_modules"],
                ) {
                    add(p);
                }
            }
        }

        // Deno's npm cache, last: a copy another manager's global root
        // also holds keeps being reported there.
        for root in deno_npm_cache_roots() {
            add(root);
        }

        paths
    }

    // ------------------------------------------------------------------
    // Private helpers – local node_modules discovery
    // ------------------------------------------------------------------

    /// Blocking body of [`Self::get_node_modules_paths`].
    fn node_modules_paths_sync(
        scope: crate::utils::repo_root::ReadScope,
        options: &CrawlerOptions,
    ) -> Vec<PathBuf> {
        if options.global || options.global_prefix.is_some() {
            if let Some(ref custom) = options.global_prefix {
                if is_deno_npm_cache_root(custom) {
                    return vec![custom.clone()];
                }
                let registries = deno_cache_parent_registry_dirs(custom);
                if !registries.is_empty() {
                    return registries;
                }
                return pnpm_isolated_global_install_roots(custom);
            }
            return NpmCrawler::with_scope(scope).get_global_node_modules_paths();
        }

        Self::find_local_node_modules_dirs(scope, &options.cwd)
    }

    /// Find `node_modules` directories within the project root.
    /// Recursively searches for workspace `node_modules` but stays within the
    /// project.
    fn find_local_node_modules_dirs(
        scope: crate::utils::repo_root::ReadScope,
        start_path: &Path,
    ) -> Vec<PathBuf> {
        let mut results = Vec::new();
        let listing = list_dir_sync(start_path);

        // Direct node_modules in start_path
        if has_node_modules_dir(start_path, &listing) {
            results.push(start_path.join("node_modules"));
        }

        // Recursively search for workspace node_modules
        results.extend(Self::find_workspace_node_modules(start_path, listing));
        // Plus the declared members the walk prunes by name (#1627, #1827).
        let members = skipped_workspace_member_roots(start_path, &results);
        results.extend(members);

        let mut results =
            merge_configured_install_roots(results, configured_install_roots(start_path));
        // A Yarn pnpm-linker store relocated into the project (#859) is
        // walked as a store from its project's `node_modules`; the
        // `node_modules` of its entries are not importers of their own.
        let stores: Vec<PathBuf> = results
            .iter()
            .filter_map(|nm| relocated_yarn_pnpm_store_sync(scope, nm))
            .filter_map(|store| std::fs::canonicalize(store).ok())
            .collect();
        if !stores.is_empty() {
            results.retain(|nm| {
                let real = std::fs::canonicalize(nm).unwrap_or_else(|_| nm.clone());
                !stores.iter().any(|store| real.starts_with(store))
            });
        }
        results
    }

    /// Find `node_modules` in subdirectories (for monorepos / workspaces),
    /// at any depth, given `dir`'s own listing ([`Self::walk_workspace`]).
    /// A child whose listing (which the walk needs anyway) proves it has
    /// no `node_modules` skips the stat; see [`has_node_modules_dir`].
    fn find_workspace_node_modules(dir: &Path, listing: Listing) -> Vec<PathBuf> {
        Self::walk_workspace(dir, listing, |dir, listing| {
            has_node_modules_dir(dir, listing).then(|| dir.join("node_modules"))
        })
    }

    /// The directories below `start_path` that hold a file (or a link to
    /// one) `marks` names, among the ones the workspace walk visits
    /// ([`Self::walk_workspace`]). With the names of a project's lockfiles
    /// they are the project directories whose own `node_modules` a crawl
    /// from `start_path` reads once it exists. `start_path` itself is not
    /// among them. In walk order.
    pub async fn dirs_below_holding(start_path: &Path, marks: fn(&str) -> bool) -> Vec<PathBuf> {
        let start = start_path.to_path_buf();
        run_walk(move || {
            Self::walk_workspace(&start, list_dir_sync(&start), |dir, listing| {
                let held = listing.entries.iter().any(|entry| {
                    marks(&entry.name_str)
                        && entry
                            .file_type
                            .is_some_and(|kind| kind.is_file() || kind.is_symlink())
                });
                held.then(|| dir.to_path_buf())
            })
        })
        .await
    }

    /// What `found` makes of each subdirectory of `dir` the workspace walk
    /// visits, at any depth, given `dir`'s own listing. `found` is handed
    /// a visited dir and its listing. Skips symlinks, hidden dirs,
    /// well-known non-workspace dirs and tagged cache dirs.
    ///
    /// The result is in the sequential depth-first order: children in
    /// listing order, each contributing its own find first and then its
    /// subtree's. The tree is read one level at a time, each level's dirs
    /// in parallel, and the order is reassembled from the recorded child
    /// ranges afterwards — no recursion, so an arbitrarily deep directory
    /// chain cannot exhaust a thread's stack.
    fn walk_workspace<T: Send>(
        dir: &Path,
        listing: Listing,
        found: impl Fn(&Path, &Listing) -> Option<T> + Sync + Send,
    ) -> Vec<T> {
        /// One walked dir: what was found in it (if anything) and the
        /// indices of its walked children in `nodes`.
        struct WalkedDir<T> {
            found: Option<T>,
            children: std::ops::Range<usize>,
        }

        // Dirs are numbered in visit order, level by level, so each dir's
        // children occupy a contiguous range of the next level.
        let mut nodes: Vec<WalkedDir<T>> = Vec::new();
        let mut level = Self::workspace_children(dir, listing);
        let roots = 0..level.len();
        while !level.is_empty() {
            let visits: Vec<(Option<T>, Vec<PathBuf>)> = par_map(level, |full_path| {
                let listing = list_dir_sync(&full_path);
                // A tagged cache directory (a cargo `target/`, a tool's
                // cache) is pruned whole: neither its `node_modules` nor
                // anything below it is a workspace.
                if is_tagged_cache_dir(&full_path, &listing) {
                    return (None, Vec::new());
                }
                let found = found(&full_path, &listing);
                (found, Self::workspace_children(&full_path, listing))
            });
            let next_base = nodes.len() + visits.len();
            let mut next_level = Vec::new();
            for (found, children) in visits {
                let start = next_base + next_level.len();
                next_level.extend(children);
                nodes.push(WalkedDir {
                    found,
                    children: start..next_base + next_level.len(),
                });
            }
            level = next_level;
        }

        // Pre-order emission with an explicit stack.
        let mut results = Vec::new();
        let mut stack: Vec<usize> = roots.rev().collect();
        while let Some(index) = stack.pop() {
            let node = &mut nodes[index];
            results.extend(node.found.take());
            stack.extend(node.children.clone().rev());
        }
        results
    }

    /// The subdirectories of `dir` the workspace walk descends into, in
    /// listing order: real dirs only (symlinks are never followed), minus
    /// `node_modules`, hidden dirs and well-known build dirs.
    fn workspace_children(dir: &Path, listing: Listing) -> Vec<PathBuf> {
        listing
            .entries
            .into_iter()
            .filter(|entry| {
                entry.file_type.is_some_and(|ft| ft.is_dir())
                    && !(entry.name_str == "node_modules" || walk_prunes_name(&entry.name_str))
            })
            .map(|entry| dir.join(&entry.name))
            .collect()
    }

    // ------------------------------------------------------------------
    // Private helpers – scanning
    // ------------------------------------------------------------------

    /// Gather one `node_modules` directory's scan into [`ScanEvent`]s, in
    /// the exact order the sequential walk visits it: the directory's own
    /// entries (each package followed by its nested `node_modules`), then
    /// the deferred store(s). `listing` is the directory's listing when the
    /// caller already read it. `store_entry` selects the one policy bit
    /// distinguishing an importer/package tree from a store entry's
    /// `node_modules`:
    /// - importer trees accept both directories and symlinks (pnpm and vlt
    ///   link direct deps; `npm link` targets) but never traverse a symlink,
    ///   and a store child (see [`StoreKind::classify`]) is walked after
    ///   the loop;
    /// - a store entry accepts REAL directories only — a symlinked (or, on
    ///   Windows, junctioned) entry there is the package's dependency
    ///   pointing at a sibling store entry, inventoried via that entry, and
    ///   following it would record the same package under a path owned by a
    ///   different store entry — and its direct children carry
    ///   their package key so the merge can apply the entry's
    ///   `identity_seen` skip.
    ///
    /// Sibling packages (and their subtrees) are gathered in parallel; the
    /// results are concatenated back in listing order.
    fn gather_node_modules(
        node_modules_path: &Path,
        listing: Option<Listing>,
        store_entry: bool,
    ) -> Vec<ScanEvent> {
        let listing = listing.unwrap_or_else(|| list_dir_sync(node_modules_path));
        let gvs_member = !store_entry && may_be_gvs_workspace_member(&listing);
        let mut pnpm_shaped_stores: Vec<(PathBuf, StoreLayout)> = Vec::new();
        let mut vlt_store: Option<PathBuf> = None;
        let mut npm_store: Option<PathBuf> = None;
        let mut relocated_pnpm_store: Option<PathBuf> = None;
        let mut global_store_entries: Vec<StoreEntry> = Vec::new();
        let mut legacy_stores: Vec<PathBuf> = Vec::new();
        let mut children: Vec<(PathBuf, String, FileType)> = Vec::new();
        // A store entry's links, kept only to find a link to the entry's
        // own `package` dir (Yarn 4, see `store_entry_own_package_sync`).
        let mut own_packages: Vec<String> = Vec::new();

        for entry in listing.entries {
            let name_str = entry.name_str;

            // A store: under the isolated linkers it is the ONLY physical
            // home of transitive dependencies (the importer's node_modules
            // links direct deps only), so skipping it as
            // just-another-hidden-dir would leave every transitive-only
            // install invisible to scan. Every store is deferred until
            // after this loop so root-level entries are inventoried first
            // and win the `seen` name@version dedup at their importer-root
            // paths. A store entry's own children are never stores (see
            // `StoreKind::classify`), so under the store-entry policy the
            // names fall through to the hidden-entry skip below.
            if let Some(kind) = StoreKind::classify(&name_str, entry.file_type, store_entry) {
                let store = node_modules_path.join(&name_str);
                match kind {
                    StoreKind::PnpmShaped(layout) => pnpm_shaped_stores.push((store, layout)),
                    StoreKind::Vlt => vlt_store = Some(store),
                    StoreKind::NpmLinked => npm_store = Some(store),
                    StoreKind::PnpmModulesYaml => {
                        relocated_pnpm_store = relocated_pnpm_virtual_store_sync(node_modules_path);
                        if relocated_pnpm_store.is_none() {
                            global_store_entries =
                                reachable_pnpm_global_virtual_store_entries_sync(node_modules_path);
                        }
                    }
                    StoreKind::LegacyPnpm => legacy_stores.push(store),
                }
                continue;
            }

            // Skip hidden files and node_modules
            if name_str.starts_with('.') || name_str == "node_modules" {
                continue;
            }

            let Some(file_type) = entry.file_type else {
                continue;
            };
            if !Self::acceptable_package_entry(file_type, store_entry) {
                if store_entry && file_type.is_symlink() {
                    own_packages.push(name_str);
                }
                continue;
            }

            children.push((node_modules_path.join(&name_str), name_str, file_type));
        }

        let mut events: Vec<ScanEvent> = par_map(children, |(entry_path, name_str, file_type)| {
            if name_str.starts_with('@') {
                // Scoped packages
                Self::gather_scoped_packages(&entry_path, &name_str, store_entry)
            } else {
                Self::gather_package(
                    entry_path,
                    store_entry.then_some(name_str),
                    file_type.is_dir(),
                )
            }
        })
        .into_iter()
        .flatten()
        .collect();
        events.extend(Self::gather_own_packages(node_modules_path, own_packages));
        if gvs_member {
            global_store_entries =
                reachable_pnpm_global_virtual_store_entries_sync(node_modules_path);
        }

        for (store_path, layout) in pnpm_shaped_stores {
            let entries =
                Self::list_pnpm_shaped_store_entries_sync(&store_path, layout, true, true);
            events.extend(Self::gather_store_entries(entries));
        }
        for store_path in legacy_stores {
            let entries = Self::collect_nested_store_entries_sync(&store_path)
                .into_iter()
                .map(|(name, node_modules)| StoreEntryDir {
                    advertised: decode_pnpm_store_entry_name(&name),
                    #[cfg(test)]
                    name,
                    node_modules,
                    listing: None,
                })
                .collect();
            events.extend(Self::gather_store_entries(entries));
        }
        if let Some(store_path) = relocated_pnpm_store {
            let entries = Self::list_pnpm_shaped_store_entries_sync(
                &store_path,
                StoreLayout::Pnpm,
                true,
                true,
            );
            events.extend(Self::gather_store_entries(entries));
        }
        if !global_store_entries.is_empty() {
            let entries = global_store_entries
                .into_iter()
                .map(|e| StoreEntryDir {
                    #[cfg(test)]
                    name: e.node_modules.display().to_string(),
                    advertised: e.advertised,
                    node_modules: e.node_modules,
                    listing: None,
                })
                .collect();
            events.extend(Self::gather_store_entries(entries));
        }
        if let Some(store_path) = vlt_store {
            let entries = Self::vlt_store_entry_dirs(&store_path);
            events.extend(Self::gather_store_entries(entries));
        }
        if let Some(store_path) = npm_store {
            let entries = Self::list_npm_store_entries_sync(&store_path, true);
            events.extend(Self::gather_store_entries(entries));
        }

        events
    }

    /// Importer trees allow both directories and symlinks (pnpm links
    /// direct deps); a store entry accepts REAL dirs only (see
    /// [`Self::gather_node_modules`]).
    fn acceptable_package_entry(file_type: FileType, store_entry: bool) -> bool {
        if store_entry {
            file_type.is_dir()
        } else {
            file_type.is_dir() || file_type.is_symlink()
        }
    }

    /// One package dir: its `check_package` candidate event, then — only
    /// for a real directory (`recurse`), never a symlink, which would walk
    /// into pnpm's content-addressed store or an `npm link` target outside
    /// the project — its nested `node_modules`, always an importer-style
    /// tree. `entry_key` is set for a store entry's direct children (see
    /// [`ScanEvent::Package`]); the dir is still descended when the merge
    /// skips its package.json, because bundled dependencies are real dirs
    /// nested inside the package itself (pnpm cannot link them out),
    /// physically present only there.
    ///
    /// The identity is read even for the child the merge will skip, which
    /// the sequential walk avoided (it knew `identity_seen` as it went).
    /// The gather cannot: the skip depends on the dedup state at merge
    /// time. Deferring that one read to the merge thread would move the
    /// store's transitive-only reads — the ones that are NEVER skipped,
    /// and the bulk of a virtual store — onto the serial path, to save one
    /// open per root-linked direct dep. So the read stays here.
    fn gather_package(path: PathBuf, entry_key: Option<String>, recurse: bool) -> Vec<ScanEvent> {
        let identity = read_package_json_sync(&path.join("package.json"));
        let nested = recurse.then(|| path.join("node_modules"));
        let mut events = vec![ScanEvent::Package {
            path,
            identity,
            entry_key,
        }];
        if let Some(nested) = nested {
            events.extend(Self::gather_node_modules(&nested, None, false));
        }
        events
    }

    /// Gather a scoped packages directory (`@scope/`). `store_entry`
    /// carries the caller's traversal policy; nested `node_modules` below a
    /// scoped package are always regular importer-style trees. A store
    /// entry's `identity_seen` names the full `@scope/name`, so that is the
    /// key recorded for its direct children.
    fn gather_scoped_packages(
        scope_path: &Path,
        scope_name: &str,
        store_entry: bool,
    ) -> Vec<ScanEvent> {
        let mut own_packages: Vec<String> = Vec::new();
        let children: Vec<(String, FileType)> = list_dir_sync(scope_path)
            .entries
            .into_iter()
            .filter_map(|entry| {
                if entry.name_str.starts_with('.') {
                    return None;
                }
                let file_type = entry.file_type?;
                if !Self::acceptable_package_entry(file_type, store_entry) {
                    if store_entry && file_type.is_symlink() {
                        own_packages.push(format!("{scope_name}/{}", entry.name_str));
                    }
                    return None;
                }
                Some((entry.name_str, file_type))
            })
            .collect();

        let mut events: Vec<ScanEvent> = par_map(children, |(name_str, file_type)| {
            Self::gather_package(
                scope_path.join(&name_str),
                store_entry.then(|| format!("{scope_name}/{name_str}")),
                file_type.is_dir(),
            )
        })
        .into_iter()
        .flatten()
        .collect();
        if let Some(entry_nm) = scope_path.parent() {
            events.extend(Self::gather_own_packages(entry_nm, own_packages));
        }
        events
    }

    /// The store entry's own package (Yarn 4): of the links `dir_keys`
    /// found in the entry's `node_modules`, the one that resolves to the
    /// entry's `package` dir is gathered there, a real dir, with its key;
    /// the rest are dependency edges into other entries.
    fn gather_own_packages(entry_nm: &Path, dir_keys: Vec<String>) -> Vec<ScanEvent> {
        if dir_keys.is_empty() {
            return Vec::new();
        }
        let Some((own, canonical_own)) = store_entry_package_dir_sync(entry_nm) else {
            return Vec::new();
        };
        dir_keys
            .into_iter()
            .find(|key| std::fs::canonicalize(entry_nm.join(key)).is_ok_and(|t| t == canonical_own))
            .map(|key| Self::gather_package(own, Some(key), true))
            .unwrap_or_default()
    }

    /// Gather each virtual-store entry's `node_modules` (entries come from
    /// [`Self::list_pnpm_store_entries_sync`],
    /// [`Self::collect_nested_store_entries_sync`] or
    /// [`Self::vlt_store_entry_dirs`]) under the store-entry
    /// policy, in parallel, preserving entry order.
    fn gather_store_entries(entries: Vec<StoreEntryDir>) -> Vec<ScanEvent> {
        par_map(entries, |entry| ScanEvent::StoreEntry {
            decoded: entry.advertised,
            events: Self::gather_node_modules(&entry.node_modules, entry.listing, true),
        })
    }

    /// Gather every package in the Deno npm cache registry dir `root`
    /// (`<name>/<version>/`, see [`is_deno_npm_cache_root`]), each
    /// identified by its own package.json like any other package. A
    /// `<version>_<n>` peer-dependency copy is read only when no
    /// `<version>` dir sits beside it: the scan keeps one copy per purl,
    /// and that one comes first.
    fn gather_deno_npm_cache(root: &Path) -> Vec<ScanEvent> {
        par_map(deno_npm_cache_package_dirs(root), |pkg_dir| {
            let dirs = sorted_subdirs_sync(&pkg_dir);
            let is_extra_copy = |dir: &String| {
                dir.rsplit_once('_').is_some_and(|(base, n)| {
                    !n.is_empty()
                        && n.bytes().all(|b| b.is_ascii_digit())
                        && dirs.binary_search_by(|d| d.as_str().cmp(base)).is_ok()
                })
            };
            dirs.iter()
                .filter(|dir| !is_extra_copy(dir))
                .map(|dir| {
                    let path = pkg_dir.join(dir);
                    ScanEvent::Package {
                        identity: read_package_json_sync(&path.join("package.json")),
                        path,
                        entry_key: None,
                    }
                })
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// [`Self::find_by_purls`] over the Deno npm cache registry dir `root`:
    /// every copy of each target, `<dir_key>/<version>` first, then its
    /// `<version>_<n>` peer-dependency copies in index order, each kept
    /// only when its package.json names the target and recorded once.
    /// Deno stores a name with capitals under an encoded `_<...>` dir at
    /// the registry root, so a target with one that the direct lookup
    /// misses is matched by package.json identity against those dirs only.
    fn resolve_deno_npm_cache(
        root: &Path,
        targets: Vec<Target>,
    ) -> HashMap<String, Vec<CrawledPackage>> {
        let is_target = |path: &Path, target: &Target| {
            read_package_json_sync(&path.join("package.json"))
                .is_some_and(|(name, version)| name == target.dir_key && version == target.version)
        };
        let mut result: HashMap<String, Vec<CrawledPackage>> = HashMap::new();
        let mut record = |path: PathBuf, target: &Target| {
            let copies = result.entry(target.purl.clone()).or_default();
            if !copies.iter().any(|c| c.path == path) {
                copies.push(CrawledPackage {
                    name: target.name.clone(),
                    version: target.version.clone(),
                    namespace: target.namespace.clone(),
                    purl: target.purl.clone(),
                    path,
                });
            }
        };
        let mut unmatched = Vec::new();
        for target in targets {
            let pkg_dir = root.join(&target.dir_key);
            let mut copies: Vec<(u64, String)> = sorted_subdirs_sync(&pkg_dir)
                .into_iter()
                .filter_map(|dir| Some((deno_npm_copy_index(&dir, &target.version)?, dir)))
                .collect();
            copies.sort();
            let mut found = false;
            for (_, dir) in copies {
                let path = pkg_dir.join(dir);
                if is_target(&path, &target) {
                    record(path, &target);
                    found = true;
                }
            }
            if !found && target.dir_key.bytes().any(|b| b.is_ascii_uppercase()) {
                unmatched.push(target);
            }
        }
        if !unmatched.is_empty() {
            for encoded in sorted_subdirs_sync(root)
                .into_iter()
                .filter(|name| name.starts_with('_'))
            {
                let pkg_dir = root.join(encoded);
                for dir in sorted_subdirs_sync(&pkg_dir) {
                    let path = pkg_dir.join(dir);
                    for target in unmatched.iter().filter(|t| is_target(&path, t)) {
                        record(path.clone(), target);
                    }
                }
            }
        }
        result
    }

    /// Replay gathered [`ScanEvent`]s in order against `seen`, exactly as
    /// the sequential walk's `check_package` calls would have: a package
    /// is recorded only if its package.json parsed and its PURL is new.
    ///
    /// A store entry whose name decodes to a name@version already
    /// inventoried (every root-linked direct dep — the importer pass wins
    /// the `seen` dedup) gets `identity_seen` = that name, decided HERE,
    /// against the dedup state at this point of the replay: its matching
    /// direct child is skipped — its gathered identity discarded unread,
    /// the one read the parallel gather cannot avoid (see
    /// [`Self::gather_package`]); the sequential walk did not even open
    /// that package.json. Everything below the entry is still replayed.
    fn merge_scan_events(
        events: Vec<ScanEvent>,
        identity_seen: Option<&str>,
        seen: &mut HashSet<String>,
        packages: &mut Vec<CrawledPackage>,
    ) {
        for event in events {
            match event {
                ScanEvent::Package {
                    path,
                    identity,
                    entry_key,
                } => {
                    if identity_seen.is_some() && entry_key.as_deref() == identity_seen {
                        continue;
                    }
                    let Some((full_name, version)) = identity else {
                        continue;
                    };
                    let (namespace, name) = parse_package_name(&full_name);
                    let purl = build_npm_purl(namespace.as_deref(), &name, &version);
                    if !seen.insert(purl.clone()) {
                        continue;
                    }
                    packages.push(CrawledPackage {
                        name,
                        version,
                        namespace,
                        purl,
                        path,
                    });
                }
                ScanEvent::StoreEntry { decoded, events } => {
                    let identity_seen = decoded
                        .filter(|(full_name, version)| {
                            let (ns, bare) = parse_package_name(full_name);
                            seen.contains(&build_npm_purl(ns.as_deref(), &bare, version))
                        })
                        .map(|(full_name, _version)| full_name);
                    Self::merge_scan_events(events, identity_seen.as_deref(), seen, packages);
                }
            }
        }
    }

    /// Enumerate pnpm virtual-store (`node_modules/.pnpm`) entries,
    /// yielding `(entry_name, <entry>/node_modules)` for every entry whose
    /// `node_modules` actually exists. The child literally named
    /// `node_modules` is pnpm's internal hoist dir (nothing but symlinks
    /// into sibling entries) and hidden children are store metadata — both
    /// skipped. A REAL directory child with a `node_modules` of its own is
    /// a flat (pnpm 6+) entry; one *without* is the pnpm 4/5 nested layout
    /// — the child is a registry-host dir
    /// (`.pnpm/<registry-host>/<name>/<version>/node_modules/<name>`), so
    /// treating it as an empty entry silently hid every transitive-only
    /// install (apply exited 0 claiming success with nothing written) —
    /// descend it instead. Shared by the resolver
    /// (`collect_nested_node_modules`), the scan pass and the peer-variant
    /// finder so the store-layout policy lives once.
    ///
    /// Entries are probed in parallel and yielded in listing order. With
    /// `read_listings` (the scan, which lists every entry's `node_modules`
    /// next anyway) the existence probe IS that readdir: a `node_modules`
    /// that opens as a directory is one, and its listing rides along in
    /// [`StoreEntryDir::listing`]; one that does not open falls back to
    /// the `is_dir` stat so an unreadable-but-present dir keeps its
    /// flat-entry classification.
    fn list_pnpm_store_entries_sync(store_path: &Path, read_listings: bool) -> Vec<StoreEntryDir> {
        Self::list_pnpm_shaped_store_entries_sync(
            store_path,
            StoreLayout::Pnpm,
            read_listings,
            false,
        )
    }

    /// [`Self::list_pnpm_store_entries_sync`] for any pnpm-shaped store
    /// (see [`PNPM_SHAPED_STORES`]), entry names decoded under `layout`.
    ///
    /// With `live_only` (the scan) a Bun store's orphaned entries are
    /// skipped (see [`live_bun_store_entries_sync`]), and so are the pnpm
    /// store entries its current lockfile no longer installs (see
    /// [`orphaned_pnpm_store_entry_sync`]); the resolver and the
    /// peer-variant finder keep them, since rollback must still restore a
    /// patched orphan a later install can re-link.
    fn list_pnpm_shaped_store_entries_sync(
        store_path: &Path,
        layout: StoreLayout,
        read_listings: bool,
        live_only: bool,
    ) -> Vec<StoreEntryDir> {
        let decode = |name: &str| layout.decode_pnpm_shaped(name);
        let candidates = pnpm_shaped_store_candidates_sync(store_path, layout);
        // Bun never prunes its store (#599), and pnpm 7–12 keep a removed
        // or upgraded-away entry for a while (#1197), so the scan, a
        // judgement of the live install, skips their orphans.
        let mut candidates = candidates;
        if layout == StoreLayout::Pnpm && live_only {
            if let Some(installed) = pnpm_current_lockfile_sync(store_path) {
                candidates.retain(|entry| {
                    !orphaned_pnpm_store_entry_sync(store_path, &entry.name_str, &installed)
                });
            }
        }
        let live = (layout == StoreLayout::Bun && live_only)
            .then(|| live_bun_store_entries_sync(store_path, &candidates))
            .flatten();
        let candidates: Vec<(ListedEntry, Option<Listing>)> = match live {
            Some(walked) => candidates
                .into_iter()
                .zip(walked.live)
                .zip(walked.listings)
                .filter(|((_, live), _)| *live)
                .map(|((entry, _), listing)| (entry, listing.filter(|_| read_listings)))
                .collect(),
            None => candidates.into_iter().map(|entry| (entry, None)).collect(),
        };

        let entry_dirs = |(entry, listing): (ListedEntry, Option<Listing>)| {
            let entry_path = store_path.join(&entry.name);
            let entry_nm = entry_path.join("node_modules");
            if read_listings {
                let listing = listing.or_else(|| {
                    read_dir_entries_sync(&entry_nm)
                        .map(|(entries, complete)| Listing::from_entries(entries, complete))
                });
                if let Some(listing) = listing {
                    return vec![StoreEntryDir {
                        advertised: decode(&entry.name_str),
                        #[cfg(test)]
                        name: entry.name_str,
                        node_modules: entry_nm,
                        listing: Some(listing),
                    }];
                }
            }
            if is_dir_sync(&entry_nm) {
                vec![StoreEntryDir {
                    advertised: decode(&entry.name_str),
                    #[cfg(test)]
                    name: entry.name_str,
                    node_modules: entry_nm,
                    listing: None,
                }]
            } else {
                Self::collect_nested_store_entries_sync(&entry_path)
                    .into_iter()
                    .map(|(name, node_modules)| StoreEntryDir {
                        advertised: decode(&name),
                        #[cfg(test)]
                        name,
                        node_modules,
                        listing: None,
                    })
                    .collect()
            }
        };
        // With every listing already read (a live Bun walk) nothing is
        // left to read, and a parallel pass would only wake the pool.
        if read_listings && candidates.iter().all(|(_, listing)| listing.is_some()) {
            return candidates.into_iter().flat_map(entry_dirs).collect();
        }
        par_map(candidates, entry_dirs)
            .into_iter()
            .flatten()
            .collect()
    }

    /// Async `(name, node_modules)` view of
    /// [`Self::list_pnpm_store_entries_sync`] (the oracle tests' view).
    #[cfg(test)]
    async fn list_pnpm_store_entries(store_path: &Path) -> Vec<(String, PathBuf)> {
        let store_path = store_path.to_path_buf();
        run_walk(move || {
            Self::list_pnpm_store_entries_sync(&store_path, false)
                .into_iter()
                .map(|entry| (entry.name, entry.node_modules))
                .collect()
        })
        .await
    }

    /// Enumerate vlt's store (`node_modules/.vlt`), yielding the lossless
    /// entry name and `<entry>/node_modules` for every REAL entry dir whose
    /// `node_modules` is a real dir. Skipped: dot-names (store metadata and
    /// the `.VLT.DELETE.<key>.<DepID>` rollback staging that lingers on
    /// Windows), the `node_modules` child (vlt's internal hoist dir: links
    /// plus real `@scope` dirs holding links), files (`vlt.json`) and links.
    /// The store is always flat; every entry holds exactly one real package
    /// dir named after the package (never the alias). Entries are probed in
    /// parallel and yielded in listing order.
    fn list_vlt_store_entries_sync(store_path: &Path) -> Vec<(OsString, PathBuf)> {
        let candidates: Vec<ListedEntry> = list_dir_sync(store_path)
            .entries
            .into_iter()
            .filter(|entry| {
                !(entry.name.as_encoded_bytes().starts_with(b".") || entry.name == "node_modules")
                    && entry.file_type.is_some_and(|ft| ft.is_dir())
            })
            .collect();
        par_map(candidates, |entry| {
            let entry_nm = store_path.join(&entry.name).join("node_modules");
            std::fs::symlink_metadata(&entry_nm)
                .is_ok_and(|m| m.is_dir())
                .then_some((entry.name, entry_nm))
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// [`Self::list_vlt_store_entries_sync`] as the scan's
    /// [`StoreEntryDir`]s, each with its `node_modules`' listing (the scan
    /// lists every entry's `node_modules` next anyway).
    fn vlt_store_entry_dirs(store_path: &Path) -> Vec<StoreEntryDir> {
        par_map(
            Self::list_vlt_store_entries_sync(store_path),
            |(name, node_modules)| StoreEntryDir {
                advertised: decode_vlt_store_entry_name(&name),
                #[cfg(test)]
                name: name.to_string_lossy().into_owned(),
                listing: Some(list_dir_sync(&node_modules)),
                node_modules,
            },
        )
    }

    /// Async view of [`Self::list_vlt_store_entries_sync`].
    #[cfg(test)]
    async fn list_vlt_store_entries(store_path: &Path) -> Vec<(OsString, PathBuf)> {
        let store_path = store_path.to_path_buf();
        run_walk(move || Self::list_vlt_store_entries_sync(&store_path)).await
    }

    /// Enumerate npm's linked store (`node_modules/.store`, written by
    /// `install-strategy=linked`), yielding every REAL entry dir whose
    /// `node_modules` is a real dir, named by its store key. A scoped
    /// package's entry sits one level down (`.store/@scope/<leaf>@<v>-<h>`),
    /// so a real `@scope` dir is descended once and its entries are named
    /// `@scope/<leaf>@<v>-<h>`. Skipped: dot-names, a `node_modules` child,
    /// files and links (a link is never a store entry). Entries are probed
    /// in parallel and yielded in listing order; with `read_listings` each
    /// entry's `node_modules` listing rides along, as for pnpm.
    fn list_npm_store_entries_sync(store_path: &Path, read_listings: bool) -> Vec<StoreEntryDir> {
        let is_candidate = |entry: &ListedEntry| {
            !(entry.name_str.starts_with('.') || entry.name_str == "node_modules")
                && entry.file_type.is_some_and(|ft| ft.is_dir())
        };
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry in list_dir_sync(store_path).entries {
            if !is_candidate(&entry) {
                continue;
            }
            let path = store_path.join(&entry.name);
            // Yarn 4 names a scoped entry `@scope-leaf-npm-<v>-<h>`: an
            // entry itself (it has a `node_modules`, which an npm scope
            // dir never holds, `node_modules` being no valid package name).
            if entry.name_str.starts_with('@') && !is_dir_sync(&path.join("node_modules")) {
                for scoped in list_dir_sync(&path).entries {
                    if is_candidate(&scoped) && !scoped.name_str.starts_with('@') {
                        let name = format!("{}/{}", entry.name_str, scoped.name_str);
                        candidates.push((name, path.join(&scoped.name)));
                    }
                }
            } else {
                candidates.push((entry.name_str, path));
            }
        }
        par_map(candidates, |(name, entry_path)| {
            let node_modules = entry_path.join("node_modules");
            if !std::fs::symlink_metadata(&node_modules).is_ok_and(|m| m.is_dir()) {
                return None;
            }
            Some(StoreEntryDir {
                advertised: decode_npm_store_entry_name(&name),
                #[cfg(test)]
                name,
                listing: read_listings.then(|| list_dir_sync(&node_modules)),
                node_modules,
            })
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// Descend a *nested* virtual-store host dir, yielding
    /// `(name@version, <version-dir>/node_modules)` for each package home
    /// found. Covers the two pre-flat layouts (both confirmed against
    /// captured real installs):
    /// - pnpm 4/5: `.pnpm/<registry-host>/…` — called on a `.pnpm` child
    ///   that has no `node_modules` of its own;
    /// - pnpm <=3: `node_modules/.<registry-host>/…` — called on the
    ///   hidden store root directly.
    ///
    /// Below the host, path components are registry coordinates (`@scope`,
    /// name, version), NOT package dirs, so the importer-walk hidden-name
    /// skip does not apply here — but symlinks are never traversed (a link
    /// inside the store points at a sibling entry or out of tree, and
    /// following one could cycle), and both depth and total fan-out are
    /// bounded. Each found dir's host-relative path is synthesized into
    /// the flat `name@version` entry-name form so downstream consumers
    /// (the pending-name filter, the `identity_seen` dedup) treat nested
    /// and flat entries identically; a shape that doesn't fit stays an
    /// undecodable — always-probed — name, the conservative direction.
    ///
    /// Deliberately sequential: the `NESTED_STORE_MAX_DIRS` budget is
    /// spent in breadth-first listing order, which decides exactly which
    /// entries survive when it runs out.
    fn collect_nested_store_entries_sync(host_path: &Path) -> Vec<(String, PathBuf)> {
        let mut entries = Vec::new();
        let mut remaining = NESTED_STORE_MAX_DIRS;
        let mut queue: VecDeque<(PathBuf, String, usize)> =
            VecDeque::from([(host_path.to_path_buf(), String::new(), 0)]);
        while let Some((dir, rel, depth)) = queue.pop_front() {
            for entry in list_dir_sync(&dir).entries {
                let name_str = entry.name_str;
                // A `node_modules` here belongs to a parent entry (already
                // yielded), never a name/version coordinate.
                if name_str == "node_modules" {
                    continue;
                }
                let Some(file_type) = entry.file_type else {
                    continue;
                };
                if !file_type.is_dir() {
                    continue;
                }
                if remaining == 0 {
                    return entries;
                }
                remaining -= 1;
                let child = dir.join(&entry.name);
                let child_rel = if rel.is_empty() {
                    name_str
                } else {
                    format!("{rel}/{name_str}")
                };
                let child_nm = child.join("node_modules");
                if is_dir_sync(&child_nm) {
                    // `<name>/<version>/node_modules` — a package home.
                    // Anything deeper belongs to that package's own tree,
                    // which the store-entry scan walks itself.
                    let entry_name = match child_rel.rsplit_once('/') {
                        Some((pkg, version)) => format!("{pkg}@{version}"),
                        // Directly under the host there is no name/version
                        // split; the raw component stays the entry name
                        // (undecodable ⇒ probed).
                        None => child_rel,
                    };
                    entries.push((entry_name, child_nm));
                    continue;
                }
                if depth + 1 < NESTED_STORE_MAX_DEPTH {
                    queue.push_back((child, child_rel, depth + 1));
                }
            }
        }
        entries
    }

    /// Async view of [`Self::collect_nested_store_entries_sync`], appending
    /// to `entries`.
    #[cfg(test)]
    async fn collect_nested_store_entries(host_path: &Path, entries: &mut Vec<(String, PathBuf)>) {
        let host_path = host_path.to_path_buf();
        entries.extend(run_walk(move || Self::collect_nested_store_entries_sync(&host_path)).await);
    }

    // ------------------------------------------------------------------
    // Private helpers – PURL parsing
    // ------------------------------------------------------------------

    /// Parse a PURL string to extract namespace, name, and version.
    fn parse_purl_components(purl: &str) -> Option<(Option<String>, String, String)> {
        let base = strip_purl_qualifiers(purl);

        let rest = base.strip_prefix("pkg:npm/")?;
        let at_idx = rest.rfind('@')?;
        let name_part = &rest[..at_idx];
        let version = &rest[at_idx + 1..];

        if name_part.is_empty() || version.is_empty() {
            return None;
        }

        // SECURITY: components are percent-decoded AFTER the `/`/`@` splits
        // above (so an encoded `%2f` cannot create a new path segment here)
        // and BEFORE the `is_safe_npm_component` guards in `find_by_purls`
        // (so `%2e%2e` cannot smuggle a traversal past them). The API serves
        // scoped purls as `pkg:npm/%40scope/name@version`, which must match
        // the literal `node_modules/@scope/name` install.
        let version = percent_decode_purl_component(version);

        if let Some(slash_idx) = name_part.find('/') {
            let namespace = percent_decode_purl_component(&name_part[..slash_idx]);
            let name = percent_decode_purl_component(&name_part[slash_idx + 1..]);
            // An npm namespace is always an `@scope` (checked post-decode).
            if name.is_empty() || !namespace.starts_with('@') {
                return None;
            }
            Some((
                Some(namespace.into_owned()),
                name.into_owned(),
                version.into_owned(),
            ))
        } else {
            let name = percent_decode_purl_component(name_part);
            // A bare `@scope` with no `/name` is not a package name.
            if name.starts_with('@') {
                return None;
            }
            Some((None, name.into_owned(), version.into_owned()))
        }
    }
}

impl Default for NpmCrawler {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Store peer-variant duplicate discovery (used by the apply engine)
// ---------------------------------------------------------------------------

/// Which store layout a candidate store directory uses.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum StoreLayout {
    Pnpm,
    Bun,
    Deno,
    Vlt,
    NpmLinked,
}

impl StoreLayout {
    /// The resolver and peer discovery use the same entry advertisements.
    fn entries(self, store: &Path) -> Vec<StoreEntry> {
        match self {
            Self::Pnpm | Self::Bun | Self::Deno => StoreEntry::from_dirs(
                NpmCrawler::list_pnpm_shaped_store_entries_sync(store, self, false, false),
            ),
            Self::Vlt => StoreEntry::vlt(NpmCrawler::list_vlt_store_entries_sync(store)),
            Self::NpmLinked => {
                StoreEntry::from_dirs(NpmCrawler::list_npm_store_entries_sync(store, false))
            }
        }
    }

    /// The `(name, version)` a pnpm-shaped store's entry name advertises
    /// (see [`PNPM_SHAPED_STORES`]); `None` = unknowable, stays probeable.
    fn decode_pnpm_shaped(self, entry_name: &str) -> Option<(String, String)> {
        match self {
            StoreLayout::Bun => decode_bun_store_entry_name(entry_name),
            _ => decode_pnpm_store_entry_name(entry_name),
        }
    }
}

/// Find every OTHER physical copy of the package installed at `pkg_path`
/// inside the pnpm or vlt store(s) reachable from it.
///
/// Both managers materialize one store copy PER PEER (or modifier)
/// COMBINATION: `.pnpm/foo@1.0.0(react@17…)/` and `…(react@18…)/`, or
/// `.vlt/~npm~foo@1.0.0~peer.2/` and `~peer.3/` (plus vlt's modifier
/// `~_croot…` extras and the legacy `··foo@1.0.0` / `·npm·foo@1.0.0` pair),
/// are all real directories holding the same `foo@1.0.0`, each
/// runtime-loaded by whichever importer resolves to it. The purl-keyed
/// resolver hands apply exactly ONE primary path (root-install-wins), so
/// the apply engine calls this to fan every write out to the remaining
/// physical copies — patching (or restoring) only one of them would leave
/// a live vulnerable copy behind while reporting success (fail-open).
///
/// Discovery, all bounded and read-only:
/// 1. Candidate stores come from the ancestor chains of `pkg_path` AND of
///    its canonicalized form (the root-linked primary is a link into the
///    store, and in a workspace the store lives beside the ROOT
///    `node_modules`, on the canonical chain only): any ancestor named
///    `.pnpm` or `.vlt`, plus any `node_modules` ancestor's `.pnpm` and
///    `.vlt` children. Other layouts (npm/yarn trees, cargo/go/vendor dirs)
///    have neither and return early — the cheap common case. pnpm <=3
///    legacy stores are keyed by plain `name/version` and cannot hold
///    peer-variant duplicates, so they are deliberately not probed.
/// 2. The resolver's layout walker finds both flat and nested pnpm
///    entries. An entry whose name decodes to a different name@version
///    is skipped and an undecodable name stays probeable. vlt entries
///    must decode to exactly the primary's name@version. An undecodable
///    vlt id (git, remote, `file:`) is never a peer variant.
///    A matching copy inside one is still installed, and
///    `NpmCrawler::find_by_purls` returns it as a primary of its own (it
///    probes every undecodable entry), so it is patched like any other.
///    The package.json probe is the authority either way.
/// 3. Only REAL directories count (a link inside a store entry is another
///    entry's copy, already yielded via that entry), the copy `pkg_path`
///    itself canonicalizes to is excluded, and results are deduped by
///    canonical path (both sides canonicalized, so Windows `\\?\` paths
///    compare consistently).
///
/// The returned paths are the copies' package roots (each in its own
/// store entry). Callers write through the hardened per-file pipeline,
/// which breaks content-store hardlinks per copy — CoW safety holds for
/// every copy independently.
pub async fn find_store_peer_variant_copies(
    scope: crate::utils::repo_root::ReadScope,
    pkg_path: &Path,
) -> Vec<PathBuf> {
    let pkg_path = pkg_path.to_path_buf();
    run_walk(move || {
        let mut variants = PeerVariants::default();
        let group = variants.plan(scope, &[pkg_path], false);
        variants.resolve();
        group.paths(&variants).cloned().collect()
    })
    .await
}

/// Search both spellings. An alias can expose stores absent from the
/// canonical ancestry. A store found by name takes precedence over a
/// relocated pnpm store, which in turn precedes Yarn's pnpm linker.
fn peer_stores(
    scope: crate::utils::repo_root::ReadScope,
    pkg_path: &Path,
    canonical: Option<&Path>,
) -> Vec<(StoreLayout, PathBuf)> {
    let chains = [
        Some(pkg_path),
        canonical.filter(|p| p.as_os_str() != pkg_path.as_os_str()),
    ];
    let mut stores = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |layout, store: PathBuf| {
        if seen.insert(store.clone()) {
            stores.push((layout, store));
        }
    };
    for start in chains.into_iter().flatten() {
        for dir in start.ancestors().skip(1) {
            let name = dir.file_name().and_then(OsStr::to_str);
            if let Some(layout) = name.and_then(pnpm_shaped_store_layout) {
                add(layout, dir.to_path_buf());
                continue;
            }
            match name {
                Some(VLT_STORE_NAME) => add(StoreLayout::Vlt, dir.to_path_buf()),
                // `.store` is npm's only when it sits in a `node_modules`.
                Some(NPM_LINKED_STORE_NAME)
                    if dir.parent().and_then(Path::file_name)
                        == Some(OsStr::new("node_modules")) =>
                {
                    add(StoreLayout::NpmLinked, dir.to_path_buf());
                }
                Some("node_modules") => {
                    let others = [
                        (VLT_STORE_NAME, StoreLayout::Vlt),
                        (NPM_LINKED_STORE_NAME, StoreLayout::NpmLinked),
                    ];
                    for (child, layout) in PNPM_SHAPED_STORES.into_iter().chain(others) {
                        let store = dir.join(child);
                        if is_dir_sync(&store) {
                            add(layout, store);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // An enclosing project's `.modules.yaml` can name a store the
    // primary does not use. Check containment through links too.
    for start in chains.into_iter().flatten() {
        for dir in start.ancestors().skip(1) {
            let Some(store) = relocated_pnpm_virtual_store_sync(&dir.join("node_modules")) else {
                continue;
            };
            if start.starts_with(&store)
                || canonical
                    .is_some_and(|p| store.canonicalize().is_ok_and(|real| p.starts_with(real)))
            {
                add(StoreLayout::Pnpm, store);
            }
        }
    }
    // Yarn's `pnpmStoreFolder` comes from project settings (#859).
    // Only a store physically holding the primary counts.
    if let Some(canonical) = canonical {
        let mut projects = HashSet::new();
        for start in chains.into_iter().flatten() {
            for dir in start.ancestors().skip(1) {
                if !projects.insert(dir) {
                    continue;
                }
                let Some(store) = relocated_yarn_pnpm_store_sync(scope, &dir.join("node_modules"))
                else {
                    continue;
                };
                if store
                    .canonicalize()
                    .is_ok_and(|real| canonical.starts_with(real))
                {
                    add(StoreLayout::NpmLinked, store);
                }
            }
        }
    }
    // A store nested in another store's entry is not a store (#1899).
    stores.retain(|(_, store)| !is_inside_another_store(store, &seen));
    stores
}

/// The primaries and searches of one package. Each group keeps its own
/// discovery order even when several groups share a store listing.
#[derive(Default)]
struct PeerGroup {
    seen: HashSet<PathBuf>,
    searches: Vec<usize>,
}

impl PeerGroup {
    fn paths(self, variants: &PeerVariants) -> impl Iterator<Item = &PathBuf> {
        let mut seen = self.seen;
        self.searches
            .into_iter()
            .flat_map(move |index| &variants.copies[index])
            .filter_map(move |(path, real)| seen.insert(real.clone()).then_some(path))
    }
}

type RequestedPeers = HashMap<(String, String), usize>;

/// One read-only walk. Each requested (store, name, version) has a
/// separate slot in `copies` for the paths and their canonical forms.
#[derive(Default)]
struct PeerVariants {
    stores: HashMap<(StoreLayout, OsString), RequestedPeers>,
    copies: Vec<Vec<(PathBuf, PathBuf)>>,
    #[cfg(test)]
    scans: Vec<PathBuf>,
}

impl PeerVariants {
    fn expand<'a>(
        &mut self,
        scope: crate::utils::repo_root::ReadScope,
        groups: impl IntoIterator<Item = &'a mut Vec<PathBuf>>,
    ) {
        let mut plans = Vec::new();
        for paths in groups {
            let plan = self.plan(scope, paths, true);
            if !plan.searches.is_empty() {
                plans.push((paths, plan));
            }
        }
        self.resolve();
        for (paths, plan) in plans {
            paths.extend(plan.paths(self).cloned());
        }
    }

    fn plan(
        &mut self,
        scope: crate::utils::repo_root::ReadScope,
        paths: &[PathBuf],
        keep_primaries: bool,
    ) -> PeerGroup {
        let mut group = PeerGroup::default();
        let mut scanned = HashSet::new();
        for path in paths {
            let canonical = path.canonicalize().ok();
            let stores = peer_stores(scope, path, canonical.as_deref());
            if stores.is_empty() && paths.len() == 1 {
                return group;
            }
            if let Some(real) = canonical {
                group.seen.insert(real);
            } else if keep_primaries {
                group.seen.insert(path.clone());
            }
            if stores.is_empty() {
                continue;
            }
            let Some(release) = read_package_json_sync(&path.join("package.json")) else {
                continue;
            };
            for (layout, store) in stores {
                // A group's first route to a physical store wins. Across
                // groups, preserve the store spelling each caller used.
                let real = store.canonicalize().unwrap_or_else(|_| store.clone());
                if !scanned.insert((real, layout, release.clone())) {
                    continue;
                }
                let wanted = self
                    .stores
                    .entry((layout, store.into_os_string()))
                    .or_default();
                let slot = wanted.entry(release.clone()).or_insert_with(|| {
                    self.copies.push(Vec::new());
                    self.copies.len() - 1
                });
                group.searches.push(*slot);
            }
        }
        group
    }

    fn resolve(&mut self) {
        for ((layout, store), wanted) in self.stores.drain() {
            #[cfg(test)]
            self.scans.push(PathBuf::from(&store));
            let mut linked_versions = HashSet::new();
            if layout == StoreLayout::NpmLinked {
                linked_versions.extend(wanted.keys().map(|(_, version)| version));
            }
            for entry in layout.entries(Path::new(&store)) {
                let mut probe = |id: &(String, String), alias: bool| {
                    if let Some((index, path)) = peer_copy(&entry.node_modules, id, alias, &wanted)
                    {
                        let real = path.canonicalize().unwrap_or_else(|_| path.clone());
                        self.copies[index].push((path, real));
                    }
                };
                if let Some(id) = &entry.advertised {
                    // npm linked stores name alias entries for the alias,
                    // e.g. lp@1.3.0-<hash> for left-pad@1.3.0 (#852).
                    let alias = linked_versions.contains(&id.1)
                        && id.0.split('/').all(is_safe_npm_component);
                    probe(id, alias);
                } else if layout != StoreLayout::Vlt {
                    // Undecodable vlt ids are never variants. Other layouts
                    // still require a probe at each requested name.
                    for id in wanted.keys() {
                        probe(id, false);
                    }
                }
            }
        }
    }
}

/// The entry advertises a name and version, but its package.json decides
/// which request (if any) it actually satisfies.
fn peer_copy(
    entry_nm: &Path,
    id: &(String, String),
    allow_alias: bool,
    wanted: &RequestedPeers,
) -> Option<(usize, PathBuf)> {
    let direct = wanted.get(id);
    if direct.is_none() && !allow_alias {
        return None;
    }
    let mut path = entry_nm.join(&id.0);
    let real_dir = std::fs::symlink_metadata(&path).ok()?.is_dir();
    if !real_dir {
        // Only a direct match may follow a link to the entry's own
        // physical `package` directory (Yarn 4).
        direct?;
        path = store_entry_own_package_sync(entry_nm, &id.0)?;
    }
    let release = read_package_json_sync(&path.join("package.json"))?;
    let slot = if release == *id {
        direct?
    } else if allow_alias && real_dir && release.1 == id.1 {
        wanted.get(&release)?
    } else {
        return None;
    };
    Some((*slot, path))
}

/// `paths` plus every store variant of each (a pnpm peer suffix, a Deno
/// copy index, a vlt peer or modifier extra, a vlt registry-alias instance
/// of the same `name@version`), deduped by canonical path. This is the
/// copy set `apply` writes: [`NpmCrawler::find_by_purls`] resolves a store
/// copy only for a package with no importer copy and leaves the variants
/// to apply's [`find_store_peer_variant_copies`] fan-out, but each variant
/// is what some dependent loads, so a check of "every installed copy"
/// (`vex`) must see them too.
pub async fn with_store_peer_variant_copies(
    scope: crate::utils::repo_root::ReadScope,
    paths: Vec<PathBuf>,
) -> Vec<PathBuf> {
    if paths.is_empty() {
        return paths;
    }
    run_walk(move || {
        let mut paths = paths;
        PeerVariants::default().expand(scope, [&mut paths]);
        paths
    })
    .await
}

/// Expand every npm package's copies for one read-only verification.
/// Store listings are local to this call. Apply and rollback still
/// discover peers afresh for each write.
pub async fn with_manifest_peer_variants(
    scope: crate::utils::repo_root::ReadScope,
    mut copies: HashMap<String, Vec<PathBuf>>,
) -> HashMap<String, Vec<PathBuf>> {
    if !copies
        .keys()
        .any(|purl| Ecosystem::from_purl(purl) == Some(Ecosystem::Npm))
    {
        return copies;
    }
    run_walk(move || {
        let npm = copies
            .iter_mut()
            .filter(|(purl, _)| Ecosystem::from_purl(purl) == Some(Ecosystem::Npm))
            .map(|(_, paths)| paths);
        PeerVariants::default().expand(scope, npm);
        copies
    })
    .await
}

/// Additional npm paths to probe for missing rollback sources. As in
/// [`find_store_peer_variant_copies`], each importer excludes its own
/// canonical directory. Across importers the gate compares the paths
/// themselves, so an alias may still contribute a different spelling.
/// Share the store listings only for this read-only pass.
pub async fn rollback_store_peers(
    scope: crate::utils::repo_root::ReadScope,
    mut packages: HashMap<String, Vec<PathBuf>>,
) -> HashMap<String, Vec<PathBuf>> {
    if packages.is_empty() {
        return packages;
    }
    run_walk(move || {
        let mut variants = PeerVariants::default();
        let mut plans = Vec::new();
        for paths in packages.values_mut() {
            let groups: Vec<_> = paths
                .iter()
                .map(|path| variants.plan(scope, std::slice::from_ref(path), false))
                .collect();
            plans.push((paths, groups));
        }
        variants.resolve();
        for (paths, groups) in plans {
            let mut seen: HashSet<_> = paths.iter().collect();
            *paths = groups
                .into_iter()
                .flat_map(|group| group.paths(&variants))
                .filter(|&path| seen.insert(path))
                .cloned()
                .collect();
        }
        packages
    })
    .await
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

/// Whether every component of `dir_key` (`name` or `@scope/name`) below
/// `nm_path` is a real directory: links and junctions do not count.
fn is_real_package_dir_sync(nm_path: &Path, dir_key: &str) -> bool {
    let mut path = nm_path.to_path_buf();
    for component in dir_key.split('/') {
        path.push(component);
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return false;
        }
    }
    true
}

/// The physical copy behind a store entry's link to its OWN package, the
/// way Yarn 4's pnpm linker lays out `node_modules/.store`: the entry
/// holds the package at `<entry>/package` (its only physical copy) and
/// `<entry>/node_modules/<dir_key>` is a link to it, beside links to the
/// entry's dependencies in OTHER entries. Returns `<entry>/package` when
/// it is a real dir that `entry_nm/<dir_key>` resolves to; any other link
/// (a dependency edge, inventoried via its own entry) gives `None`.
fn store_entry_own_package_sync(entry_nm: &Path, dir_key: &str) -> Option<PathBuf> {
    let (own, canonical_own) = store_entry_package_dir_sync(entry_nm)?;
    let target = std::fs::canonicalize(entry_nm.join(dir_key)).ok()?;
    (target == canonical_own).then_some(own)
}

/// The `node_modules` inside a store entry's own `package` dir (Yarn 4),
/// where that package's bundled dependencies live. The entry's
/// `node_modules/<name>` is a link to `package`, so a walk that never
/// follows links misses this tree, though Node loads a bundled copy from
/// it. `None` on every other layout, or when the entry holds no link to
/// its own package.
fn own_package_nested_node_modules_sync(entry_nm: &Path) -> Option<NestedNodeModules> {
    let (own, _) = store_entry_package_dir_sync(entry_nm)?;
    let (name, _version) = read_package_json_sync(&own.join("package.json"))?;
    if !name.split('/').all(is_safe_npm_component) {
        return None;
    }
    store_entry_own_package_sync(entry_nm, &name)?;
    let nested = own.join("node_modules");
    is_dir_sync(&nested).then_some(NestedNodeModules::Dir(nested))
}

/// A store entry's real `package` dir beside `entry_nm` (Yarn 4's
/// layout), with its canonical path; `None` on every other layout.
fn store_entry_package_dir_sync(entry_nm: &Path) -> Option<(PathBuf, PathBuf)> {
    let own = entry_nm.parent()?.join("package");
    if !std::fs::symlink_metadata(&own).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let canonical = std::fs::canonicalize(&own).ok()?;
    Some((own, canonical))
}

/// Whether `entry_nm` is the `node_modules` of an entry in npm's
/// `install-strategy=linked` store: `node_modules/.store/<entry>/node_modules`,
/// or `node_modules/.store/@scope/<entry>/node_modules` for a scoped package.
fn is_npm_linked_store_entry(entry_nm: &Path) -> bool {
    let is_named =
        |dir: Option<&Path>, name: &str| dir.and_then(Path::file_name) == Some(OsStr::new(name));
    let Some(mut parent) = entry_nm.parent().and_then(Path::parent) else {
        return false;
    };
    if parent
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.starts_with('@'))
    {
        match parent.parent() {
            Some(store) => parent = store,
            None => return false,
        }
    }
    is_named(Some(entry_nm), "node_modules")
        && is_named(Some(parent), NPM_LINKED_STORE_NAME)
        && is_named(parent.parent(), "node_modules")
}

/// Whether `pkg_path` is the physical dir one of `copies` resolves to.
fn resolves_to_any_sync(pkg_path: &Path, copies: &[CrawledPackage]) -> bool {
    let Ok(canon) = std::fs::canonicalize(pkg_path) else {
        return false;
    };
    copies
        .iter()
        .any(|copy| std::fs::canonicalize(&copy.path).ok().as_ref() == Some(&canon))
}

/// Whether a PURL-derived path component is safe to join onto the
/// `node_modules` root. An npm package's scope (`@types`) and bare name
/// (`node`) are each a single path segment, so a real one never contains a
/// separator, a `.`/`..` segment, a backslash, a colon, or a NUL.
/// `find_by_purls` joins these straight from the (untrusted) manifest PURL
/// onto the `node_modules` root and then patches the resolved package in
/// place, so a tampered PURL like `pkg:npm/../../evil@1.0.0` would otherwise
/// read (and later write) out of tree. Delegates to
/// [`path_safety::is_safe_single_segment`], which also rejects `:` — a
/// Windows drive-relative component (`C:evil`) joins as an absolute path.
/// Fails closed. Twin of the deno (`is_safe_jsr_component`), go, and maven
/// coordinate gates.
fn is_safe_npm_component(component: &str) -> bool {
    path_safety::is_safe_single_segment(component)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1918: `.modules.yaml`'s `virtualStoreDir` is read through the shared
    /// pnpm settings reader: every key spelling, the last key, no comment.
    #[test]
    fn modules_yaml_virtual_store_dir_uses_the_shared_reader() {
        let read = parse_modules_yaml_virtual_store_dir;
        assert_eq!(read("virtualStoreDir: .pnpm\n").as_deref(), Some(".pnpm"));
        assert_eq!(
            read("virtualStoreDir: .pnpm # default\n").as_deref(),
            Some(".pnpm")
        );
        assert_eq!(
            read("virtualStoreDir: a\nvirtualStoreDir: 'b''c'\n").as_deref(),
            Some("b'c")
        );
        assert_eq!(read("\"virtualStoreDir\": \"x\"\n").as_deref(), Some("x"));
        assert_eq!(read("virtualStoreDir: ''\n"), None);
        assert_eq!(
            read("{\"virtualStoreDir\":\"/abs/.pnpm\"}").as_deref(),
            Some("/abs/.pnpm")
        );
    }

    async fn tracked_store_expansion<const N: usize>(
        mut groups: [Vec<PathBuf>; N],
    ) -> ([Vec<PathBuf>; N], Vec<PathBuf>) {
        run_walk(move || {
            let mut variants = PeerVariants::default();
            variants.expand(crate::utils::repo_root::ReadScope::Workspace, &mut groups);
            (groups, variants.scans)
        })
        .await
    }

    fn listing_of(names: &[&str], complete: bool) -> Listing {
        Listing {
            entries: names
                .iter()
                .map(|name| ListedEntry {
                    name: OsString::from(name),
                    name_str: name.to_string(),
                    file_type: None,
                })
                .collect(),
            complete,
        }
    }

    /// A complete all-ASCII listing proves plain-ASCII absence (matched
    /// ASCII-case-insensitively), but components a filesystem may resolve
    /// to a differently spelled entry — `~` (8.3 short names), a trailing
    /// `.`/space (Win32 stripping), non-ASCII (Unicode folding) — are
    /// probed even when absent.
    #[test]
    fn probe_filter_only_skips_provably_absent_plain_ascii_names() {
        let filter = ProbeFilter::new(&listing_of(&["foo", "Bar", "@scope"], true));
        assert!(filter.may_resolve("foo"));
        assert!(filter.may_resolve("FOO"));
        assert!(filter.may_resolve("bar"));
        assert!(filter.may_resolve("@Scope"));
        assert!(!filter.may_resolve("absent"));
        assert!(!filter.may_resolve("fo"));
        for alias in [
            "FOO~1",
            "absent~2",
            "absent.",
            "absent ",
            "foo.",
            "caf\u{e9}",
            "\u{212a}elvin",
        ] {
            assert!(filter.may_resolve(alias), "{alias:?} must be probed");
        }

        // An incomplete listing, or one holding a non-ASCII name, proves
        // nothing: everything is probed.
        let partial = ProbeFilter::new(&listing_of(&["foo"], false));
        assert!(partial.may_resolve("absent"));
        let unicode = ProbeFilter::new(&listing_of(&["foo", "caf\u{e9}"], true));
        assert!(unicode.may_resolve("absent"));
    }

    fn target_of(dir_key: &str, version: &str) -> Target {
        let (namespace, name) = parse_package_name(dir_key);
        Target {
            purl: build_npm_purl(namespace.as_deref(), &name, version),
            namespace,
            name,
            version: version.to_string(),
            dir_key: dir_key.to_string(),
        }
    }

    #[test]
    fn denied_access_above_the_importer_does_not_retry_the_install() {
        use std::io::ErrorKind::{Interrupted, PermissionDenied};
        let incomplete = AtomicBool::new(false);
        assert!(ancestor_marker::<()>(Err(PermissionDenied.into()), &incomplete).is_none());
        assert!(!incomplete.load(Ordering::Relaxed));
        assert!(ancestor_marker::<()>(Err(Interrupted.into()), &incomplete).is_none());
        assert!(incomplete.swap(false, Ordering::Relaxed));
        assert!(resolver_probe::<()>(Err(PermissionDenied.into()), &incomplete).is_none());
        assert!(incomplete.into_inner());
    }

    #[test]
    fn unresolved_targets_skip_a_retry_only_after_a_complete_non_store_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let unresolved = || {
            NpmCrawler::resolve_pending_targets(
                crate::utils::repo_root::ReadScope::Workspace,
                &nm,
                vec![target_of("absent", "1.0.0")],
                &mut HashMap::new(),
                true,
            )
        };
        assert_eq!(unresolved().len(), 1);
        std::fs::create_dir_all(nm.join("host/node_modules")).unwrap();
        assert!(unresolved().is_empty());
        let scope = nm.join("@scope");
        std::fs::create_dir_all(&scope).unwrap();
        assert!(unresolved().is_empty());
        // The scope disappears between the parent read and each of the
        // independent reads for aliases and nested installs.
        let listing = list_dir_sync(&nm);
        std::fs::remove_dir(&scope).unwrap();
        let incomplete = AtomicBool::new(false);
        NpmCrawler::alias_copies(
            &nm,
            &listing,
            &[target_of("absent", "1.0.0")],
            &[],
            &incomplete,
        );
        assert!(incomplete.swap(false, Ordering::Relaxed));
        NpmCrawler::collect_nested_node_modules(&nm, listing, false, &incomplete);
        assert!(incomplete.into_inner());

        std::fs::create_dir_all(nm.join(".pnpm")).unwrap();
        assert_eq!(unresolved().len(), 1);
        std::fs::create_dir_all(nm.join(".pnpm/other@1.0.0/node_modules/other")).unwrap();
        assert_eq!(unresolved().len(), 1);
    }

    #[test]
    fn a_failed_package_probe_keeps_the_retry_for_direct_and_alias_installs() {
        use crate::utils::repo_root::ReadScope;
        for dir in ["widget", "renamed"] {
            let tmp = tempfile::tempdir().unwrap();
            let nm = tmp.path().join("node_modules");
            let path = nm.join(dir);
            let manifest = path.join("package.json");
            // A directory here fails the regular-file read deterministically.
            std::fs::create_dir_all(&manifest).unwrap();
            let mut result = HashMap::new();
            let target = target_of("widget", "1.0.0");
            let purl = target.purl.clone();
            let pending = NpmCrawler::resolve_pending_targets(
                ReadScope::Workspace,
                &nm,
                vec![target],
                &mut result,
                true,
            );
            assert!(result.is_empty());
            assert_eq!(pending.len(), 1, "{dir}");
            std::fs::remove_dir(&manifest).unwrap();
            std::fs::write(&manifest, r#"{"name":"widget","version":"1.0.0"}"#).unwrap();
            NpmCrawler::resolve_pending_targets(
                ReadScope::Workspace,
                &nm,
                pending,
                &mut result,
                false,
            );
            assert_eq!(result[&purl][0].path, path);
        }
    }

    /// A manifest cut off during a rewrite, then the same install after
    /// `between` runs. Observe both passes without racing a filesystem edit.
    fn retry_with_truncated_alias(
        nm: &Path,
        first_copies: &[&Path],
        targets: Vec<Target>,
        between: impl FnOnce(&Path),
    ) -> HashMap<String, Vec<CrawledPackage>> {
        use crate::utils::repo_root::ReadScope;
        let alias = nm.join("renamed");
        std::fs::create_dir_all(&alias).unwrap();
        std::fs::write(alias.join("package.json"), r#"{"name":"widget","#).unwrap();
        let mut result = HashMap::new();
        let count = targets.len();
        let purl = targets[0].purl.clone();
        let pending = NpmCrawler::resolve_pending_targets(
            ReadScope::Workspace,
            nm,
            targets,
            &mut result,
            true,
        );
        assert_eq!(result.len(), 1);
        assert_eq!(copy_paths(&result, &purl), first_copies);
        assert_eq!(pending.len(), count, "the alias may be another copy");
        between(&alias);
        let pending = NpmCrawler::resolve_pending_targets(
            ReadScope::Workspace,
            nm,
            pending,
            &mut result,
            false,
        );
        assert!(pending.is_empty(), "never schedule a third pass");
        result
    }

    #[test]
    fn a_truncated_alias_is_retried_even_after_the_direct_copy_resolves() {
        for dir in ["widget", "parent/node_modules/widget"] {
            let tmp = tempfile::tempdir().unwrap();
            let nm = tmp.path().join("node_modules");
            let direct = nm.join(dir);
            write_pkg(&direct, "widget", "1.0.0");
            let target = target_of("widget", "1.0.0");
            let purl = target.purl.clone();
            let found = retry_with_truncated_alias(&nm, &[&direct], vec![target], |alias| {
                write_pkg(alias, "widget", "1.0.0");
            });
            let alias = nm.join("renamed");
            let expected = if dir == "widget" {
                [direct, alias]
            } else {
                [alias, direct]
            };
            assert_eq!(copy_paths(&found, &purl), expected);
        }
    }

    #[test]
    fn retrying_a_link_does_not_report_its_store_copy_twice() {
        for direct in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let nm = tmp.path().join("node_modules");
            let store = nm.join(".pnpm/widget@1.0.0/node_modules/widget");
            write_pkg(&store, "widget", "1.0.0");
            let target = target_of("widget", "1.0.0");
            let purl = target.purl.clone();
            let found = retry_with_truncated_alias(&nm, &[&store], vec![target], |alias| {
                std::fs::remove_dir_all(alias).unwrap();
                link_dir(&store, alias);
                if direct {
                    link_dir(&store, &nm.join("widget"));
                }
            });
            let expected = if direct { nm.join("widget") } else { store };
            assert_eq!(copy_paths(&found, &purl), [expected]);
        }
    }

    #[test]
    fn retry_preserves_the_order_of_store_and_nested_copies() {
        for (recover, linked) in [(false, false), (true, false), (false, true), (true, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let nm = tmp.path().join("node_modules");
            let store = nm.join(".pnpm/widget@1.0.0/node_modules/widget");
            let deep = nm.join("a/node_modules/b/node_modules/widget");
            write_pkg(&store, "widget", "1.0.0");
            if linked {
                // A later importer can link to an earlier store entry.
                // A retry must not remove either first-pass spelling.
                std::fs::create_dir_all(deep.parent().unwrap()).unwrap();
                link_dir(&store, &deep);
            } else {
                write_pkg(&deep, "widget", "1.0.0");
            }
            let target = target_of("widget", "1.0.0");
            let purl = target.purl.clone();
            let found = retry_with_truncated_alias(&nm, &[&store, &deep], vec![target], |alias| {
                if recover {
                    write_pkg(alias, "widget", "1.0.0");
                }
            });
            let mut expected = vec![store, deep];
            if recover {
                expected.insert(0, nm.join("renamed"));
            }
            assert_eq!(copy_paths(&found, &purl), expected);
        }
    }

    #[test]
    fn retrying_importer_copies_only_expands_the_store_for_unmatched_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let direct = nm.join("widget");
        let store = nm.join(".pnpm/host@1.0.0/node_modules");
        write_pkg(&direct, "widget", "1.0.0");
        for name in ["host", "widget", "other"] {
            write_pkg(&store.join(name), name, "1.0.0");
        }
        let target = || target_of("widget", "1.0.0");
        let complete = NpmCrawler::resolve_pending_targets(
            crate::utils::repo_root::ReadScope::Workspace,
            &nm,
            vec![target()],
            &mut HashMap::new(),
            true,
        );
        assert!(complete.is_empty(), "a store alone does not retry a hit");
        // Leave the alias unreadable on the second pass.
        let other = target_of("other", "1.0.0");
        let purl = other.purl.clone();
        let found = retry_with_truncated_alias(&nm, &[&direct], vec![target(), other], |_| {});
        assert_eq!(copy_paths(&found, &target().purl), [direct]);
        assert_eq!(copy_paths(&found, &purl), [store.join("other")]);
    }

    #[test]
    fn a_truncated_manifest_retries_but_an_invalid_identity_is_a_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(nm.join("widget")).unwrap();
        let manifest = nm.join("widget/package.json");
        let incomplete = || {
            NpmCrawler::visit_resolver_dir(nm.clone(), false, &[target_of("widget", "1.0.0")])
                .incomplete
        };
        for invalid in [
            r#"{"name":"widget"}"#,
            r#"{"name":"widget","version":1}"#,
            r#"{"name":"widget","name":"widget","version":"1.0.0"}"#,
            "not json",
        ] {
            std::fs::write(&manifest, invalid).unwrap();
            assert!(!incomplete(), "invalid identity: {invalid}");
        }
        for partial in ["", r#"{"name":"widget","#] {
            std::fs::write(&manifest, partial).unwrap();
            assert!(incomplete(), "document cut off during a rewrite: {partial}");
        }
    }

    #[test]
    fn a_regular_file_in_place_of_a_package_is_a_complete_miss() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir(&nm).unwrap();
        std::fs::write(nm.join("widget"), b"not a directory").unwrap();
        let visit = NpmCrawler::visit_resolver_dir(nm, false, &[target_of("widget", "1.0.0")]);
        assert!(visit.matched.is_empty());
        assert!(!visit.incomplete);
    }

    #[test]
    fn a_failed_workspace_store_probe_keeps_the_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("member/node_modules");
        std::fs::create_dir_all(nm.join("@scope")).unwrap();
        let record = tmp.path().join("node_modules/.modules.yaml");
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        let incomplete = || {
            NpmCrawler::visit_resolver_dir(nm.clone(), false, &[target_of("pkg", "1.0.0")])
                .incomplete
        };
        assert!(!incomplete(), "an absent workspace record is normal");
        std::fs::write(&record, [0xff]).unwrap();
        assert!(incomplete(), "the workspace record could not be read");
    }

    #[cfg(unix)]
    #[test]
    fn failed_direct_link_and_yarn_store_probes_keep_the_retry() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let unresolved = || {
            NpmCrawler::resolve_pending_targets(
                crate::utils::repo_root::ReadScope::Workspace,
                &nm,
                vec![target_of("widget", "1.0.0")],
                &mut HashMap::new(),
                true,
            )
        };
        assert!(unresolved().is_empty());
        // Only the direct probe follows a link. Alias discovery skips it.
        let link = nm.join("widget");
        symlink("widget", &link).unwrap();
        assert_eq!(unresolved().len(), 1);
        std::fs::remove_file(&link).unwrap();
        assert!(unresolved().is_empty());
        symlink("yarn.lock", tmp.path().join("yarn.lock")).unwrap();
        assert_eq!(unresolved().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_nested_stat_keeps_the_retry_under_both_kinds_of_package() {
        for dir in ["parent", "@scope/parent"] {
            let tmp = tempfile::tempdir().unwrap();
            let nm = tmp.path().join("node_modules");
            let nested = nm.join(dir).join("node_modules");
            std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
            let incomplete = || {
                NpmCrawler::visit_resolver_dir(nm.clone(), false, &[target_of("pkg", "1.0.0")])
                    .incomplete
            };
            assert!(!incomplete(), "an absent nested install is normal");
            std::os::unix::fs::symlink("node_modules", nested).unwrap();
            assert!(incomplete(), "stat failed on a symlink loop under {dir}");
        }
    }

    /// A resolver visit records one entry per MATCH, not one probe slot
    /// per pending target: every dir of a BFS level holds its visit at
    /// once, so per-target slots made peak memory `dirs × targets` —
    /// hundreds of megabytes on a large pnpm store, which pass 2 enqueues
    /// whole. The match itself is unchanged: the dir name, the
    /// package.json `name` and the version must all agree.
    #[test]
    fn a_resolver_visit_records_only_the_targets_it_matched() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        for (dir, name, version) in [
            ("present", "present", "1.0.0"),
            ("other-version", "other-version", "1.0.0"),
            // An alias install: a different package under this dir name.
            ("aliased", "underlying", "1.0.0"),
        ] {
            std::fs::create_dir_all(nm.join(dir)).unwrap();
            std::fs::write(
                nm.join(dir).join("package.json"),
                format!(r#"{{"name":"{name}","version":"{version}"}}"#),
            )
            .unwrap();
        }

        let mut pending: Vec<Target> = (0..200)
            .map(|i| target_of(&format!("absent{i}"), "1.0.0"))
            .collect();
        pending.push(target_of("other-version", "2.0.0"));
        pending.push(target_of("aliased", "1.0.0"));
        pending.push(target_of("present", "1.0.0"));
        let matched_index = pending.len() - 1;

        let visit = NpmCrawler::visit_resolver_dir(nm.clone(), false, &pending);
        assert_eq!(visit.matched, vec![(matched_index, nm.join("present"))]);
    }

    #[test]
    fn test_parse_package_name_scoped() {
        let (ns, name) = parse_package_name("@types/node");
        assert_eq!(ns.as_deref(), Some("@types"));
        assert_eq!(name, "node");
    }

    #[test]
    fn test_parse_package_name_unscoped() {
        let (ns, name) = parse_package_name("lodash");
        assert!(ns.is_none());
        assert_eq!(name, "lodash");
    }

    #[test]
    fn test_build_npm_purl_scoped() {
        assert_eq!(
            build_npm_purl(Some("@types"), "node", "20.0.0"),
            "pkg:npm/@types/node@20.0.0"
        );
    }

    #[test]
    fn test_build_npm_purl_unscoped() {
        assert_eq!(
            build_npm_purl(None, "lodash", "4.17.21"),
            "pkg:npm/lodash@4.17.21"
        );
    }

    #[test]
    fn test_parse_purl_components_scoped() {
        let (ns, name, ver) =
            NpmCrawler::parse_purl_components("pkg:npm/@types/node@20.0.0").unwrap();
        assert_eq!(ns.as_deref(), Some("@types"));
        assert_eq!(name, "node");
        assert_eq!(ver, "20.0.0");
    }

    #[test]
    fn test_parse_purl_components_unscoped() {
        let (ns, name, ver) = NpmCrawler::parse_purl_components("pkg:npm/lodash@4.17.21").unwrap();
        assert!(ns.is_none());
        assert_eq!(name, "lodash");
        assert_eq!(ver, "4.17.21");
    }

    #[test]
    fn test_parse_purl_components_invalid() {
        assert!(NpmCrawler::parse_purl_components("pkg:pypi/requests@2.0").is_none());
        assert!(NpmCrawler::parse_purl_components("not-a-purl").is_none());
    }

    /// The `?qualifier` is stripped *before* `rfind('@')` splits the
    /// version, so an `@` living inside a qualifier value
    /// (`vcs_url=git@github.com:...`) must not be mistaken for the
    /// version separator. Reordering those two steps would parse the
    /// version as `github.com:...` and break apply/rollback for any
    /// PURL whose qualifier carries an `@`.
    #[test]
    fn test_parse_purl_components_qualifier_with_at_sign() {
        let (ns, name, ver) =
            NpmCrawler::parse_purl_components("pkg:npm/foo@1.0.0?vcs_url=git@github.com:x/y.git")
                .unwrap();
        assert!(ns.is_none());
        assert_eq!(name, "foo");
        assert_eq!(ver, "1.0.0");

        let (ns, name, ver) =
            NpmCrawler::parse_purl_components("pkg:npm/@types/node@20.0.0?maintainer=a@b.com")
                .unwrap();
        assert_eq!(ns.as_deref(), Some("@types"));
        assert_eq!(name, "node");
        assert_eq!(ver, "20.0.0");
    }

    #[tokio::test]
    async fn test_read_package_json_valid() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_json = dir.path().join("package.json");
        tokio::fs::write(&pkg_json, r#"{"name": "test-pkg", "version": "1.0.0"}"#)
            .await
            .unwrap();

        let result = read_package_json(&pkg_json).await;
        assert!(result.is_some());
        let (name, version) = result.unwrap();
        assert_eq!(name, "test-pkg");
        assert_eq!(version, "1.0.0");
    }

    #[tokio::test]
    async fn test_read_package_json_missing() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_json = dir.path().join("package.json");
        assert!(read_package_json(&pkg_json).await.is_none());
    }

    #[tokio::test]
    async fn test_read_package_json_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_json = dir.path().join("package.json");
        tokio::fs::write(&pkg_json, "not json").await.unwrap();
        assert!(read_package_json(&pkg_json).await.is_none());
    }

    #[tokio::test]
    async fn test_crawl_all_basic() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let pkg_dir = nm.join("foo");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.2.3"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "foo");
        assert_eq!(packages[0].version, "1.2.3");
        assert_eq!(packages[0].purl, "pkg:npm/foo@1.2.3");
        assert!(packages[0].namespace.is_none());
    }

    #[tokio::test]
    async fn test_crawl_all_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let scope_dir = nm.join("@types").join("node");
        tokio::fs::create_dir_all(&scope_dir).await.unwrap();
        tokio::fs::write(
            scope_dir.join("package.json"),
            r#"{"name": "@types/node", "version": "20.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "node");
        assert_eq!(packages[0].namespace.as_deref(), Some("@types"));
        assert_eq!(packages[0].purl, "pkg:npm/@types/node@20.0.0");
    }

    #[test]
    fn test_find_node_dirs_sync_wildcard() {
        // Create an nvm-like layout: base/v18.0.0/lib/node_modules
        let dir = tempfile::tempdir().unwrap();
        let nm1 = dir.path().join("v18.0.0/lib/node_modules");
        let nm2 = dir.path().join("v20.1.0/lib/node_modules");
        std::fs::create_dir_all(&nm1).unwrap();
        std::fs::create_dir_all(&nm2).unwrap();

        let results = find_node_dirs_sync(dir.path(), &["*", "lib", "node_modules"]);
        assert_eq!(results.len(), 2);
        assert!(results.contains(&nm1));
        assert!(results.contains(&nm2));
    }

    #[test]
    fn test_find_node_dirs_sync_empty() {
        // Non-existent base path should return empty
        let results = find_node_dirs_sync(Path::new("/nonexistent/path/xyz"), &["*", "lib"]);
        assert!(results.is_empty());
    }

    /// Regression: a wildcard segment that matches a *symlinked*
    /// directory must be followed. `DirEntry::metadata()` stats the link
    /// itself (reports `is_dir == false`), which would skip symlinked
    /// version dirs — exactly the layout fnm produces and the
    /// `current`/`default` aliases nvm creates. The resolver stats the
    /// joined path with `std::fs::metadata`, which resolves the target.
    #[cfg(unix)]
    #[test]
    fn test_find_node_dirs_sync_follows_symlinked_segment() {
        use std::os::unix::fs::symlink;

        // Real version layout lives in its own tree, away from `base`,
        // so the only way to reach it is through the symlink.
        let real = tempfile::tempdir().unwrap();
        let real_nm = real.path().join("lib").join("node_modules");
        std::fs::create_dir_all(&real_nm).unwrap();

        // `base` holds only a symlink standing in for a version dir.
        let base = tempfile::tempdir().unwrap();
        let alias = base.path().join("current");
        symlink(real.path(), &alias).unwrap();

        let results = find_node_dirs_sync(base.path(), &["*", "lib", "node_modules"]);
        assert_eq!(
            results.len(),
            1,
            "a symlinked version dir must be followed, not skipped"
        );
        assert_eq!(results[0], alias.join("lib").join("node_modules"));
    }

    #[test]
    fn test_find_node_dirs_sync_literal() {
        // All literal segments (no wildcard)
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("lib/node_modules");
        std::fs::create_dir_all(&target).unwrap();

        let results = find_node_dirs_sync(dir.path(), &["lib", "node_modules"]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], target);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_get_global_node_modules_paths_no_panic() {
        let crawler = NpmCrawler::new();
        // Should not panic, even if no package managers are installed
        let _paths = crawler.get_global_node_modules_paths();
    }

    #[tokio::test]
    async fn test_find_by_purls() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");

        // Create foo@1.0.0
        let foo_dir = nm.join("foo");
        tokio::fs::create_dir_all(&foo_dir).await.unwrap();
        tokio::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        // Create @types/node@20.0.0
        let types_dir = nm.join("@types").join("node");
        tokio::fs::create_dir_all(&types_dir).await.unwrap();
        tokio::fs::write(
            types_dir.join("package.json"),
            r#"{"name": "@types/node", "version": "20.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let purls = vec![
            "pkg:npm/foo@1.0.0".to_string(),
            "pkg:npm/@types/node@20.0.0".to_string(),
            "pkg:npm/not-installed@0.0.1".to_string(),
        ];

        let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

        assert_eq!(result.len(), 2);
        assert!(result.contains_key("pkg:npm/foo@1.0.0"));
        assert!(result.contains_key("pkg:npm/@types/node@20.0.0"));
        assert!(!result.contains_key("pkg:npm/not-installed@0.0.1"));
    }

    fn copy_paths(found: &HashMap<String, Vec<CrawledPackage>>, purl: &str) -> Vec<PathBuf> {
        found
            .get(purl)
            .map(|copies| copies.iter().map(|c| c.path.clone()).collect())
            .unwrap_or_default()
    }

    /// #356: an npm alias (`"lp": "npm:left-pad@1.3.0"`) installs the real
    /// `left-pad@1.3.0` at `node_modules/lp`. With no plain copy beside
    /// it, that dir is the purl's only installed copy, so apply must not
    /// report it `package_not_installed`.
    #[tokio::test]
    async fn find_by_purls_resolves_an_alias_only_install() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        write_pkg(&nm.join("lp"), "left-pad", "1.3.0");

        let purl = "pkg:npm/left-pad@1.3.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert_eq!(copy_paths(&found, &purl), vec![nm.join("lp")]);
        let copy = &found[&purl][0];
        assert_eq!(
            (copy.name.as_str(), copy.version.as_str()),
            ("left-pad", "1.3.0")
        );
    }

    /// #356: a plain copy plus an alias of the same `name@version` are two
    /// copies of the purl. Resolving only the plain one left `require('lp')`
    /// loading unpatched bytes while apply reported success and VEX
    /// attested `not_affected`. The plain copy stays first.
    #[tokio::test]
    async fn find_by_purls_returns_alias_copies_beside_the_plain_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        write_pkg(&nm.join("left-pad"), "left-pad", "1.3.0");
        write_pkg(&nm.join("lp"), "left-pad", "1.3.0");
        // A nested alias under another package is a copy too.
        write_pkg(&nm.join("host"), "host", "1.0.0");
        write_pkg(&nm.join("host/node_modules/pad"), "left-pad", "1.3.0");
        // Another version under an alias is not.
        write_pkg(&nm.join("lp2"), "left-pad", "1.2.0");

        let purl = "pkg:npm/left-pad@1.3.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert_eq!(
            copy_paths(&found, &purl),
            vec![
                nm.join("left-pad"),
                nm.join("lp"),
                nm.join("host/node_modules/pad"),
            ]
        );
    }

    /// #356: a scoped alias dir (`"@x/pad": "npm:left-pad@1.3.0"`) and an
    /// unscoped alias of a scoped package (`"sp": "npm:@s/pkg@2.0.0"`).
    #[tokio::test]
    async fn find_by_purls_resolves_scoped_alias_installs() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        write_pkg(&nm.join("@x/pad"), "left-pad", "1.3.0");
        write_pkg(&nm.join("sp"), "@s/pkg", "2.0.0");

        let pad = "pkg:npm/left-pad@1.3.0".to_string();
        let scoped = "pkg:npm/%40s/pkg@2.0.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, &[pad.clone(), scoped.clone()])
            .await
            .unwrap();
        assert_eq!(copy_paths(&found, &pad), vec![nm.join("@x/pad")]);
        assert_eq!(copy_paths(&found, &scoped), vec![nm.join("sp")]);
        let copy = &found[&scoped][0];
        assert_eq!(copy.namespace.as_deref(), Some("@s"));
        assert_eq!(copy.name, "pkg");
    }

    /// #856: a key differing from the package's name only by case
    /// (`node_modules/Left-Pad` holding `left-pad@1.3.0`, a legacy-valid
    /// npm name) is an alias copy. On a case-sensitive file system the
    /// direct probe of `node_modules/left-pad` misses it, so the alias pass
    /// must return it; where the file system folds case the probe already
    /// returned that physical dir, and it is reported exactly once.
    #[tokio::test]
    async fn find_by_purls_resolves_a_case_only_alias_once() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        write_pkg(&nm.join("Left-Pad"), "left-pad", "1.3.0");
        write_pkg(&nm.join("mm"), "minimist", "1.2.2");
        let case_folding = nm.join("left-pad").exists();

        let pad = "pkg:npm/left-pad@1.3.0".to_string();
        let mm = "pkg:npm/minimist@1.2.2".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, &[pad.clone(), mm.clone()])
            .await
            .unwrap();
        let pad_copies = copy_paths(&found, &pad);
        assert_eq!(pad_copies.len(), 1, "{pad_copies:?}");
        if !case_folding {
            assert_eq!(pad_copies, vec![nm.join("Left-Pad")]);
        }
        assert_eq!(copy_paths(&found, &mm), vec![nm.join("mm")]);

        // Beside a plain copy (case-sensitive file systems only: a folding
        // one cannot hold both names), both dirs are copies.
        if !case_folding {
            write_pkg(&nm.join("left-pad"), "left-pad", "1.3.0");
            let found = NpmCrawler::new()
                .find_by_purls(&nm, std::slice::from_ref(&pad))
                .await
                .unwrap();
            assert_eq!(
                copy_paths(&found, &pad),
                vec![nm.join("left-pad"), nm.join("Left-Pad")]
            );
        }
    }

    /// A link is a dependency edge (into a store, a workspace member or an
    /// `npm link` target), never an alias copy of its own; pnpm's isolated
    /// alias link resolves through the store entry instead.
    #[cfg(unix)]
    #[tokio::test]
    async fn find_by_purls_does_not_take_a_link_as_an_alias_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let elsewhere = tmp.path().join("src/left-pad");
        write_pkg(&elsewhere, "left-pad", "1.3.0");
        std::fs::create_dir_all(&nm).unwrap();
        std::os::unix::fs::symlink(&elsewhere, nm.join("lp")).unwrap();

        let purl = "pkg:npm/left-pad@1.3.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert!(copy_paths(&found, &purl).is_empty());
    }

    /// Regression: the patches API serves scoped purls percent-encoded
    /// (`pkg:npm/%40scope/name@version`) and `scan` stores them verbatim as
    /// manifest keys. `find_by_purls` must decode the components to match
    /// the literal `node_modules/@scope/name` install — while keeping the
    /// result keyed by the *verbatim* encoded input (downstream contract).
    #[test]
    fn test_parse_purl_components_percent_encoded_scope() {
        let (ns, name, ver) =
            NpmCrawler::parse_purl_components("pkg:npm/%40modelcontextprotocol/sdk@1.12.0")
                .unwrap();
        assert_eq!(ns.as_deref(), Some("@modelcontextprotocol"));
        assert_eq!(name, "sdk");
        assert_eq!(ver, "1.12.0");
        // An encoded bare scope with no `/name` is still not a package.
        assert!(NpmCrawler::parse_purl_components("pkg:npm/%40scope@1.0.0").is_none());
        // A `#subpath` without a qualifier must not bleed into the version.
        let (_, name, ver) =
            NpmCrawler::parse_purl_components("pkg:npm/foo@1.0.0#lib/util").unwrap();
        assert_eq!(name, "foo");
        assert_eq!(ver, "1.0.0");
    }

    #[tokio::test]
    async fn test_find_by_purls_percent_encoded_scope_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");

        let sdk_dir = nm.join("@modelcontextprotocol").join("sdk");
        tokio::fs::create_dir_all(&sdk_dir).await.unwrap();
        tokio::fs::write(
            sdk_dir.join("package.json"),
            r#"{"name": "@modelcontextprotocol/sdk", "version": "1.12.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let encoded = "pkg:npm/%40modelcontextprotocol/sdk@1.12.0".to_string();
        let result = crawler
            .find_by_purls(&nm, std::slice::from_ref(&encoded))
            .await
            .unwrap();

        assert_eq!(result.len(), 1, "encoded scope must resolve: {result:?}");
        let pkg = &result
            .get(&encoded)
            .expect("result keyed by the verbatim encoded input purl")[0];
        assert_eq!(pkg.path, sdk_dir);
        assert_eq!(pkg.name, "sdk");
        assert_eq!(pkg.namespace.as_deref(), Some("@modelcontextprotocol"));
    }

    /// SECURITY regression: percent-encoded traversal sequences must be
    /// rejected by the post-decode guards — `%2e%2e` decodes to `..` and
    /// `%2f` to `/`, so guarding the *encoded* form would be a bypass.
    #[tokio::test]
    async fn test_find_by_purls_rejects_encoded_traversal() {
        let root = tempfile::tempdir().unwrap();
        let nm = root.path().join("node_modules");
        // A real scope dir so a scoped traversal's kernel walk could resolve.
        tokio::fs::create_dir_all(nm.join("@x")).await.unwrap();

        // A victim package OUTSIDE node_modules, reachable only via `..`.
        let evil_dir = root.path().join("evil");
        tokio::fs::create_dir_all(&evil_dir).await.unwrap();
        tokio::fs::write(
            evil_dir.join("package.json"),
            r#"{"name": "evil", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let purls = vec![
            "pkg:npm/%2e%2e/evil@1.0.0".to_string(),
            "pkg:npm/@x/%2e%2e@1.0.0".to_string(),
            "pkg:npm/@x/%2e%2e%2f%2e%2e%2fevil@1.0.0".to_string(),
            "pkg:npm/..%2fevil@1.0.0".to_string(),
        ];
        let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

        assert!(
            result.is_empty(),
            "encoded traversal must not escape node_modules; got {result:?}"
        );
    }

    /// A qualified PURL (carrying `?qualifiers`) must resolve and be keyed by
    /// the *verbatim* input PURL — not a reconstructed, stripped form. The
    /// dispatcher drives npm with `passthrough_purls` + `merge_npm_copies`,
    /// so it looks the result back up under the exact PURL it passed in.
    /// Keying by the stripped PURL drops every qualified npm PURL from
    /// apply/rollback.
    #[tokio::test]
    async fn test_find_by_purls_resolves_qualified_purl_keyed_by_input() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");

        let foo_dir = nm.join("foo");
        tokio::fs::create_dir_all(&foo_dir).await.unwrap();
        tokio::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        // Scoped package with a qualifier too.
        let types_dir = nm.join("@types").join("node");
        tokio::fs::create_dir_all(&types_dir).await.unwrap();
        tokio::fs::write(
            types_dir.join("package.json"),
            r#"{"name": "@types/node", "version": "20.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let unscoped_q = "pkg:npm/foo@1.0.0?vcs_url=https://github.com/x/foo".to_string();
        let scoped_q = "pkg:npm/@types/node@20.0.0?repository_url=https://npmjs.org".to_string();
        let purls = vec![unscoped_q.clone(), scoped_q.clone()];

        let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

        assert_eq!(result.len(), 2);
        // Keyed by the verbatim qualified input, and the stored PURL matches.
        let foo = &result
            .get(&unscoped_q)
            .expect("qualified unscoped resolved")[0];
        assert_eq!(foo.purl, unscoped_q);
        assert_eq!(foo.name, "foo");
        assert_eq!(foo.version, "1.0.0");

        let node = &result.get(&scoped_q).expect("qualified scoped resolved")[0];
        assert_eq!(node.purl, scoped_q);
        assert_eq!(node.namespace.as_deref(), Some("@types"));
        assert_eq!(node.name, "node");
    }

    /// Two distinct qualifiers over the same base package must each resolve
    /// to their own entry (the dispatcher passes them through verbatim).
    #[tokio::test]
    async fn test_find_by_purls_distinct_qualifiers_same_base() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let foo_dir = nm.join("foo");
        tokio::fs::create_dir_all(&foo_dir).await.unwrap();
        tokio::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let q1 = "pkg:npm/foo@1.0.0?a=1".to_string();
        let q2 = "pkg:npm/foo@1.0.0?b=2".to_string();

        let crawler = NpmCrawler::new();
        let result = crawler
            .find_by_purls(&nm, &[q1.clone(), q2.clone()])
            .await
            .unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result.get(&q1).unwrap()[0].path, foo_dir);
        assert_eq!(result.get(&q2).unwrap()[0].path, foo_dir);
    }

    /// SECURITY regression: a tampered manifest PURL whose *name* carries a
    /// `..` traversal must not let `find_by_purls` resolve a package outside
    /// the `node_modules` root. The crawler joins the PURL-derived directory
    /// key straight onto `node_modules_path` and the resolved path is then
    /// patched in place, so an unguarded join would read (and later write)
    /// out of tree. Twin of the deno/go/maven `is_safe_*_coordinate` gates.
    #[tokio::test]
    async fn test_find_by_purls_rejects_traversal_in_name() {
        let root = tempfile::tempdir().unwrap();
        let nm = root.path().join("node_modules");
        tokio::fs::create_dir_all(&nm).await.unwrap();

        // A victim package living OUTSIDE node_modules, reachable only via
        // `..`. `node_modules/../evil` == `<root>/evil`.
        let evil_dir = root.path().join("evil");
        tokio::fs::create_dir_all(&evil_dir).await.unwrap();
        tokio::fs::write(
            evil_dir.join("package.json"),
            r#"{"name": "evil", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let traversal = "pkg:npm/../evil@1.0.0".to_string();
        let result = crawler
            .find_by_purls(&nm, std::slice::from_ref(&traversal))
            .await
            .unwrap();

        assert!(
            result.is_empty(),
            "a `..` in the PURL name must not escape node_modules; got {result:?}"
        );
    }

    /// SECURITY regression: a `..` smuggled through the *name* half of a
    /// scoped PURL must also be rejected. `@x/../../evil` parses to scope
    /// `@x` + name `../../evil`; with a real `@x` dir on disk for the kernel
    /// to walk, the join climbs clean out of node_modules to `<root>/evil`.
    #[tokio::test]
    async fn test_find_by_purls_rejects_traversal_via_scope() {
        let root = tempfile::tempdir().unwrap();
        let nm = root.path().join("node_modules");
        // A real scope dir so the kernel can resolve the leading `@x` before
        // the `..` segments climb — otherwise the walk would ENOENT and the
        // test would pass vacuously.
        tokio::fs::create_dir_all(nm.join("@x")).await.unwrap();

        let evil_dir = root.path().join("evil");
        tokio::fs::create_dir_all(&evil_dir).await.unwrap();
        tokio::fs::write(
            evil_dir.join("package.json"),
            r#"{"name": "evil", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let traversal = "pkg:npm/@x/../../evil@1.0.0".to_string();
        let result = crawler
            .find_by_purls(&nm, std::slice::from_ref(&traversal))
            .await
            .unwrap();

        assert!(
            result.is_empty(),
            "a `..` smuggled through the scope must not escape node_modules; got {result:?}"
        );
    }

    #[test]
    fn test_is_safe_npm_component() {
        // Legitimate components.
        assert!(is_safe_npm_component("lodash"));
        assert!(is_safe_npm_component("@types"));
        assert!(is_safe_npm_component("node"));
        assert!(is_safe_npm_component("some.pkg"));

        // Traversal / separator / NUL / empty.
        assert!(!is_safe_npm_component(""));
        assert!(!is_safe_npm_component("."));
        assert!(!is_safe_npm_component(".."));
        assert!(!is_safe_npm_component("../evil"));
        assert!(!is_safe_npm_component("a/b"));
        assert!(!is_safe_npm_component("a\\b"));
        assert!(!is_safe_npm_component("a\0b"));
        // Windows drive-relative escape: a `:` (e.g. `C:evil`) makes the
        // joined path absolute under `Path::join`.
        assert!(!is_safe_npm_component("C:evil"));
        assert!(!is_safe_npm_component("c:"));
    }

    // ── decode_pnpm_store_entry_name ───────────────────────────────

    /// Helper: decode and unwrap into owned strings for terse asserts.
    fn decoded(entry: &str) -> Option<(String, String)> {
        decode_pnpm_store_entry_name(entry)
    }

    #[test]
    fn test_decode_pnpm_store_entry_plain() {
        assert_eq!(
            decoded("mkdirp@0.5.5"),
            Some(("mkdirp".into(), "0.5.5".into()))
        );
    }

    #[test]
    fn test_decode_pnpm_store_entry_scoped_plus_escape() {
        assert_eq!(
            decoded("@scope+leaf@2.0.0"),
            Some(("@scope/leaf".into(), "2.0.0".into()))
        );
    }

    #[test]
    fn test_decode_pnpm_store_entry_v9_peer_parens() {
        // Single and stacked peer suffixes, including a scoped peer whose
        // own name carries `@`/`+` — everything from the first `(` goes.
        assert_eq!(
            decoded("foo@1.0.0(bar@2.0.0)"),
            Some(("foo".into(), "1.0.0".into()))
        );
        assert_eq!(
            decoded("foo@1.0.0(bar@2.0.0)(@babel+core@7.21.0)"),
            Some(("foo".into(), "1.0.0".into()))
        );
        assert_eq!(
            decoded("@scope+leaf@2.0.0(@peer+dep@3.0.0)"),
            Some(("@scope/leaf".into(), "2.0.0".into()))
        );
    }

    #[test]
    fn test_decode_pnpm_store_entry_legacy_underscore_suffix() {
        // pnpm 6–8 peer suffix — everything from the first `_` goes, even
        // when the suffix itself carries `@version` fragments that would
        // otherwise confuse the rfind('@') split.
        assert_eq!(
            decoded("foo@1.0.0_bar@2.0.0"),
            Some(("foo".into(), "1.0.0".into()))
        );
        assert_eq!(
            decoded("@scope+name@1.0.0_@peer+dep@2.0.0"),
            Some(("@scope/name".into(), "1.0.0".into()))
        );
    }

    #[test]
    fn test_decode_pnpm_store_entry_prerelease_version() {
        assert_eq!(
            decoded("foo@1.0.0-rc.1(bar@2.0.0)"),
            Some(("foo".into(), "1.0.0-rc.1".into()))
        );
    }

    /// pnpm truncates over-long dir names ANYWHERE and appends `_<hash>`.
    /// A cut mid-name leaves no `@X.Y.Z` tail → None (conservative: the
    /// entry stays probeable). A cut that lands after a `name@X.Y.Z`
    /// prefix is an undetectable artifact — it decodes, pinned here so
    /// the contract ("decoded is advisory, probe is authority") is
    /// explicit. A cut mid-version (`@1.2`) fails the semver-triple
    /// check → None.
    #[test]
    fn test_decode_pnpm_store_entry_truncation_hash_tail() {
        assert_eq!(decoded("some-truncated-name-prefix_abc123def456"), None);
        assert_eq!(decoded("foo@1.2_abc123def456"), None);
        assert_eq!(
            decoded("foo@1.2.3_abc123def456"),
            Some(("foo".into(), "1.2.3".into())),
            "truncation after a full name@X.Y.Z prefix is indistinguishable \
             from a legacy peer suffix — decodes, and that is acceptable \
             because the package.json probe stays the authority"
        );
    }

    /// Names that are not registry package entries at all.
    #[test]
    fn test_decode_pnpm_store_entry_non_package_names() {
        // Store metadata file.
        assert_eq!(decoded("lock.yaml"), None);
        // The internal hoist dir (also skipped by the enumerator).
        assert_eq!(decoded("node_modules"), None);
        // No version at all.
        assert_eq!(decoded("foo"), None);
        // Empty name half.
        assert_eq!(decoded("@1.0.0"), None);
        // Empty version half.
        assert_eq!(decoded("foo@"), None);
    }

    /// A real npm name containing `_` is indistinguishable from a legacy
    /// peer suffix, so it must fall to the conservative None (the entry
    /// stays reachable via the fallback rule).
    #[test]
    fn test_decode_pnpm_store_entry_underscore_name_falls_back() {
        assert_eq!(decoded("lodash._baseclone@1.0.0"), None);
    }

    /// Git/URL dependency entries carry a sha or URL fragment where the
    /// version would be — not a semver triple → None → still probeable.
    #[test]
    fn test_decode_pnpm_store_entry_git_url_deps_fall_back() {
        assert_eq!(decoded("foo@github.com+user+repo@4a3b2c1d9e8f"), None);
        assert_eq!(
            decoded("foo@https+++codeload.github.com+x+tar.gz+abc"),
            None
        );
    }

    /// A PURL whose version is not the one on disk must be skipped, while a
    /// sibling PURL for the installed version is kept.
    #[tokio::test]
    async fn test_find_by_purls_skips_absent_version_keeps_present() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let foo_dir = nm.join("foo");
        tokio::fs::create_dir_all(&foo_dir).await.unwrap();
        tokio::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let result = crawler
            .find_by_purls(
                &nm,
                &[
                    "pkg:npm/foo@1.0.0".to_string(),
                    "pkg:npm/foo@9.9.9".to_string(),
                ],
            )
            .await
            .unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:npm/foo@1.0.0"));
        assert!(!result.contains_key("pkg:npm/foo@9.9.9"));
    }

    /// Multi-copy P0: two REAL on-disk copies of the SAME `name@version`
    /// (a root/hoisted copy and a nested duplicate) must BOTH be returned
    /// under the one PURL, root-copy-first. Returning only the root copy is
    /// the silent partial that leaves a live vulnerable copy on disk.
    #[tokio::test]
    async fn test_find_by_purls_returns_every_copy_root_first() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");

        // Root/hoisted copy.
        let root_copy = nm.join("dup");
        tokio::fs::create_dir_all(&root_copy).await.unwrap();
        tokio::fs::write(
            root_copy.join("package.json"),
            r#"{"name": "dup", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        // Nested duplicate under another package (npm's conflict-nesting).
        let nested_copy = nm.join("parent").join("node_modules").join("dup");
        tokio::fs::create_dir_all(&nested_copy).await.unwrap();
        tokio::fs::write(
            nested_copy.join("package.json"),
            r#"{"name": "dup", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(
            nm.join("parent").join("package.json"),
            r#"{"name": "parent", "version": "1.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let purl = "pkg:npm/dup@1.0.0".to_string();
        let result = crawler
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();

        let copies = result.get(&purl).expect("dup must resolve");
        assert_eq!(
            copies.len(),
            2,
            "both physical copies must be returned; got {copies:?}"
        );
        // Root-copy-first ordering (breadth-first): callers needing one
        // representative take [0] and get the root copy.
        assert_eq!(copies[0].path, root_copy, "root copy must be first");
        let paths: HashSet<&Path> = copies.iter().map(|c| c.path.as_path()).collect();
        assert!(paths.contains(root_copy.as_path()));
        assert!(paths.contains(nested_copy.as_path()));
    }

    /// A single (non-duplicated) install resolves to a one-element Vec — the
    /// common case must not regress into a spurious duplicate.
    #[tokio::test]
    async fn test_find_by_purls_single_copy_is_one_element() {
        let dir = tempfile::tempdir().unwrap();
        let nm = dir.path().join("node_modules");
        let foo = nm.join("solo");
        tokio::fs::create_dir_all(&foo).await.unwrap();
        tokio::fs::write(
            foo.join("package.json"),
            r#"{"name": "solo", "version": "2.0.0"}"#,
        )
        .await
        .unwrap();

        let crawler = NpmCrawler::new();
        let purl = "pkg:npm/solo@2.0.0".to_string();
        let result = crawler
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        let copies = result.get(&purl).expect("solo must resolve");
        assert_eq!(copies.len(), 1, "single install must be one copy");
        assert_eq!(copies[0].path, foo);
    }

    /// The `NESTED_STORE_MAX_DIRS` cap must terminate a nested-store
    /// descent over a corrupted/adversarial tree instead of turning it
    /// into an unbounded readdir storm. Stages one more child than the
    /// cap (each shaped as a depth-1 package home so every one passes the
    /// filters and consumes cap budget) and pins that the walk stops at
    /// exactly the cap — failing toward "not installed", never patching
    /// the wrong package. Deliberately does NOT assert WHICH entries
    /// survive: readdir order is unspecified. (~16.4k staged dirs; a
    /// couple of seconds of mkdir churn is the price of firing the cap.)
    #[tokio::test]
    async fn test_collect_nested_store_entries_respects_dir_cap() {
        let host = tempfile::tempdir().unwrap();
        let over = NESTED_STORE_MAX_DIRS + 16;
        for i in 0..over {
            std::fs::create_dir_all(host.path().join(format!("d{i:05}")).join("node_modules"))
                .unwrap();
        }

        let mut entries = Vec::new();
        NpmCrawler::collect_nested_store_entries(host.path(), &mut entries).await;

        assert_eq!(
            entries.len(),
            NESTED_STORE_MAX_DIRS,
            "the walk must stop at exactly the dir cap"
        );
        // Every yielded entry is a real staged package home.
        for (name, nm) in &entries {
            assert!(name.starts_with('d'), "unexpected entry name {name:?}");
            assert_eq!(nm, &host.path().join(name).join("node_modules"));
        }
    }

    #[cfg(target_os = "macos")]
    use crate::test_env::EnvGuard;

    /// Pins the literal volta (`.volta/tools/image/node/*/lib/
    /// node_modules`) and fnm (`.fnm/node-versions/*/installation/lib/
    /// node_modules`) global-install layouts on macOS — the nvm sibling
    /// loop is exercised on any nvm-carrying host, but nothing pins these
    /// two unless the dev machine happens to have the tools installed.
    /// `HOME` is process-global, hence `serial` + guard.
    #[cfg(target_os = "macos")]
    #[test]
    #[serial_test::serial]
    fn test_macos_global_paths_pick_up_volta_and_fnm_layouts() {
        let home = tempfile::tempdir().unwrap();
        let volta_nm = home
            .path()
            .join(".volta/tools/image/node/v20.0.0/lib/node_modules");
        let fnm_nm = home
            .path()
            .join(".fnm/node-versions/v20.0.0/installation/lib/node_modules");
        std::fs::create_dir_all(&volta_nm).unwrap();
        std::fs::create_dir_all(&fnm_nm).unwrap();

        let _home_guard = EnvGuard::set("HOME", home.path().as_os_str());
        let paths = NpmCrawler::new().get_global_node_modules_paths();

        // `contains`, not equality: host npm/nvm/homebrew paths may also
        // appear.
        assert!(
            paths.contains(&volta_nm),
            "volta layout must be discovered under $HOME; got {paths:?}"
        );
        assert!(
            paths.contains(&fnm_nm),
            "fnm layout must be discovered under $HOME; got {paths:?}"
        );
    }

    /// The workspace roots walk is iterative: a directory chain far deeper
    /// than a small stack can recurse through completes on walk threads
    /// with only 256 KiB of stack (the recursive walk overflowed there),
    /// and still yields depth-first order — each dir's `node_modules`
    /// before anything below it.
    #[test]
    fn test_workspace_walk_deep_chain_small_stack() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // Stay well inside macOS's 1024-byte PATH_MAX.
        let depth = 400.min(900usize.saturating_sub(root.as_os_str().len()) / 2);
        assert!(depth >= 200, "temp dir path too long: {}", root.display());

        let mut expected = vec![root.join("node_modules")];
        let mut chain = root.clone();
        for level in 1..=depth {
            chain.push("a");
            if level == depth / 2 || level == depth {
                expected.push(chain.join("node_modules"));
            }
        }
        std::fs::create_dir_all(&chain).unwrap();
        for nm in &expected {
            std::fs::create_dir_all(nm).unwrap();
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .stack_size(256 * 1024)
            .build()
            .unwrap();
        let found = pool.install(|| {
            NpmCrawler::find_local_node_modules_dirs(
                crate::utils::repo_root::ReadScope::Workspace,
                &root,
            )
        });
        assert_eq!(found, expected);
    }

    /// The marked directories below a root are ones whose `node_modules`
    /// the crawl from that root reads: found at any depth, and never the
    /// root itself, an installed tree, a hidden or build directory, a
    /// tagged cache or a link. A directory of the marker's name marks
    /// none.
    #[tokio::test]
    async fn test_dirs_below_holding_are_where_the_workspace_walk_goes() {
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n";
        fn is_lock(name: &str) -> bool {
            matches!(name, "package-lock.json" | "yarn.lock")
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let lock = |rel: &str, name: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join(name), b"").unwrap();
            path
        };
        lock("", "package-lock.json");
        let app = lock("app1", "package-lock.json");
        let deep = lock("packages/deep/a", "yarn.lock");
        // Where the walk does not go.
        lock("node_modules/dep", "package-lock.json");
        lock("app1/node_modules/dep", "yarn.lock");
        lock(".github/actions/lint", "package-lock.json");
        lock("tmp/old", "package-lock.json");
        lock("dist/app", "yarn.lock");
        lock("target/doc", "package-lock.json");
        std::fs::write(root.join("target/CACHEDIR.TAG"), TAG).unwrap();
        // Not a marker, and a marker's name on a directory.
        lock("docs", "package.json");
        std::fs::create_dir_all(root.join("odd/yarn.lock")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("app1"), root.join("linked")).unwrap();

        let mut found = NpmCrawler::dirs_below_holding(&root, is_lock).await;
        found.sort();
        let mut want = vec![app.clone(), deep];
        want.sort();
        assert_eq!(found, want);

        // The same walk finds the node_modules: a marked directory's is
        // crawled, and one in a pruned directory is not.
        std::fs::create_dir_all(app.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join("tmp/old/node_modules")).unwrap();
        let crawled = NpmCrawler::new()
            .get_node_modules_paths(&CrawlerOptions {
                cwd: root.clone(),
                global: false,
                global_prefix: None,
            })
            .await
            .unwrap();
        assert!(crawled.contains(&app.join("node_modules")), "{crawled:?}");
        assert!(
            !crawled.contains(&root.join("tmp/old/node_modules")),
            "{crawled:?}"
        );
    }

    /// A directory carrying a signed `CACHEDIR.TAG` (a cargo `target/`, a
    /// tool cache) is pruned from the workspace roots walk whole: its own
    /// `node_modules` and every workspace below it. An untagged sibling,
    /// the scan root itself, and a tag that is not a valid one (no
    /// signature, a directory, a symlink) prune nothing.
    #[tokio::test]
    async fn test_workspace_walk_prunes_tagged_cache_dirs() {
        const TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n# a cache\n";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let nm = |rel: &str| {
            let path = root.join(rel).join("node_modules");
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        // The scan root is tagged too: it is still scanned.
        std::fs::write(root.join("CACHEDIR.TAG"), TAG).unwrap();
        let root_nm = nm("");
        let app = nm("apps/web");
        // Pruned: the tagged dir's own node_modules and everything below.
        nm("target");
        nm("target/debug/deps/pkg");
        std::fs::write(root.join("target/CACHEDIR.TAG"), TAG).unwrap();
        nm("apps/web/cache");
        nm("apps/web/cache/deep/ws");
        std::fs::write(root.join("apps/web/cache/CACHEDIR.TAG"), TAG).unwrap();
        // Not tags: kept.
        let unsigned = nm("libs/unsigned");
        std::fs::write(root.join("libs/unsigned/CACHEDIR.TAG"), b"not a tag\n").unwrap();
        let short = nm("libs/short");
        std::fs::write(root.join("libs/short/CACHEDIR.TAG"), &TAG[..10]).unwrap();
        let as_dir = nm("libs/as-dir");
        std::fs::create_dir_all(root.join("libs/as-dir/CACHEDIR.TAG")).unwrap();
        #[cfg(unix)]
        let linked = {
            let linked = nm("libs/linked");
            std::fs::write(root.join("real.tag"), TAG).unwrap();
            std::os::unix::fs::symlink(
                root.join("real.tag"),
                root.join("libs/linked/CACHEDIR.TAG"),
            )
            .unwrap();
            linked
        };

        let options = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: None,
        };
        let mut found = NpmCrawler::new()
            .get_node_modules_paths(&options)
            .await
            .unwrap();
        found.sort();
        let mut want = vec![root_nm, app, unsigned, short, as_dir];
        #[cfg(unix)]
        want.push(linked);
        want.sort();
        assert_eq!(found, want);

        // Removing the tag un-prunes the directory.
        std::fs::remove_file(root.join("target/CACHEDIR.TAG")).unwrap();
        let found = NpmCrawler::new()
            .get_node_modules_paths(&options)
            .await
            .unwrap();
        assert!(
            found.contains(&root.join("target/node_modules")),
            "{found:?}"
        );
        assert!(
            found.contains(&root.join("target/debug/deps/pkg/node_modules")),
            "{found:?}"
        );
    }
    /// and undecodable ids are `None` (still probed by package.json).
    #[test]
    fn test_decode_vlt_dep_id_table() {
        let some = |n: &str, v: &str| Some((n.to_string(), v.to_string()));
        let rows: &[(&str, Option<(String, String)>)] = &[
            ("··ms@2.1.3", some("ms", "2.1.3")),
            (
                "·npm·@isaacs§string-locale-compare@1.1.0",
                some("@isaacs/string-locale-compare", "1.1.0"),
            ),
            (
                "··@sindresorhus§is@4.6.0",
                some("@sindresorhus/is", "4.6.0"),
            ),
            ("·npm·u@1.0.0%2Bbuild.1", some("u", "1.0.0+build.1")),
            (
                "··ms@2.1.3·%3Aroot%20%3E%20%23debug%20%3E%20%23ms",
                some("ms", "2.1.3"),
            ),
            ("·npm·x@1.0.0·%E1%B9%97%3A3", some("x", "1.0.0")),
            ("~npm~@a+b@1.0.0", some("@a/b", "1.0.0")),
            ("~npm~a__b@1.0.0", some("a_b", "1.0.0")),
            ("~npm~u@1.0.0_pbuild.1", some("u", "1.0.0+build.1")),
            (
                "~npm~is-number@6.0.0~_croot_s_g_s#to-regex-range_s_g_s#is-number",
                some("is-number", "6.0.0"),
            ),
            (
                "~npm~react-dom@18.2.0~peer.ace93b147498ef7a",
                some("react-dom", "18.2.0"),
            ),
            ("~npm~x@1.0.0~peer.2", some("x", "1.0.0")),
            ("~npm~x@1~peer.2", None),
            ("~acme~left-pad@1.3.0", some("left-pad", "1.3.0")),
            ("~http_c++127.0.0.1_c4873+~x@1.0.0", some("x", "1.0.0")),
            ("·http%3A§§127.0.0.1%3A4873§·x@1.0.0", some("x", "1.0.0")),
            (
                "~jsr~@jsr+std____semver@1.0.8",
                some("@jsr/std__semver", "1.0.8"),
            ),
            ("git~github_cisaacs+string-locale-compare~v1.1.0", None),
            ("git·github%3Aisaacs§string-locale-compare·v1.1.0", None),
            ("file~vendor+ms-2.1.2.tgz", None),
            ("file·vendor§ms-2.1.2.tgz", None),
            (
                "remote~https_c++registry.npmjs.org+left-pad+-+left-pad-1.2.0.tgz",
                None,
            ),
            ("workspace~packages+a", None),
            ("workspace·packages§a", None),
            ("··m%ZZs@1.0.0", None),
            ("·npm·ms@2.1.3·%4", None),
            ("ms@2.1.3", None),
            ("node_modules", None),
        ];
        for (id, want) in rows {
            assert_eq!(&decode_vlt_store_entry_name(OsStr::new(id)), want, "{id}");
        }
    }

    /// The hazard the separate decoders exist for: the pnpm decoder reads
    /// legacy vlt names as packages named `··foo` / `·npm·@s§p`, so a vlt
    /// entry run through it would be skipped by the pending-name filter.
    /// vlt entries are advertised through the vlt decoder only.
    #[test]
    fn test_vlt_store_entries_never_reach_the_pnpm_decoder() {
        assert_eq!(
            decode_pnpm_store_entry_name("··foo@1.0.0"),
            Some(("··foo".to_string(), "1.0.0".to_string()))
        );
        let entries = || {
            vec![
                (OsString::from("··foo@1.0.0"), PathBuf::from("a")),
                (OsString::from("·npm·@s§p@2.0.0"), PathBuf::from("b")),
                (OsString::from("~npm~@s+p@2.0.0~peer.1"), PathBuf::from("c")),
            ]
        };
        let pending: HashSet<&str> = ["foo", "@s/p"].into_iter().collect();
        let kept = |entries: Vec<StoreEntry>| -> Vec<PathBuf> {
            entries
                .into_iter()
                .filter(|e| NpmCrawler::store_entry_may_hold(e, Some(&pending)))
                .map(|e| e.node_modules)
                .collect()
        };
        assert_eq!(
            kept(StoreEntry::vlt(entries())),
            vec![PathBuf::from("a"), PathBuf::from("b"), PathBuf::from("c")]
        );
        let as_pnpm = entries()
            .into_iter()
            .map(|(n, p)| (n.into_string().unwrap(), p))
            .collect();
        assert!(
            !kept(StoreEntry::pnpm(as_pnpm)).contains(&PathBuf::from("a")),
            "the pnpm decoder misreads the legacy name"
        );
    }

    #[test]
    fn test_vlt_store_is_not_a_legacy_pnpm_store() {
        for name in [".vlt", ".vlt-lock.json", ".VLT.DELETE.1.~npm~a@1.0.0"] {
            assert!(!is_legacy_pnpm_store_dir_name(name), "{name}");
        }
    }

    /// `list_vlt_store_entries` yields only real entry dirs with a real
    /// `node_modules`, keeping the raw (legacy `·`/`§`) names.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_list_vlt_store_entries_skips_hoist_meta_links_and_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join(".vlt");
        for dir in [
            "··ms@2.1.3/node_modules/ms",
            "~npm~a@1.0.0/node_modules/a",
            "node_modules/@scope",
            "node_modules/node_modules/hoist-decoy",
            ".VLT.DELETE.9.~npm~b@1.0.0/node_modules/b",
            "~npm~no-nm@1.0.0/no-nm",
            "elsewhere/node_modules",
            "~npm~nm-link@1.0.0",
        ] {
            std::fs::create_dir_all(store.join(dir)).unwrap();
        }
        std::fs::write(store.join("vlt.json"), "{}").unwrap();
        std::os::unix::fs::symlink(store.join("~npm~a@1.0.0"), store.join("~npm~linked@1.0.0"))
            .unwrap();
        std::os::unix::fs::symlink(
            store.join("elsewhere/node_modules"),
            store.join("~npm~nm-link@1.0.0/node_modules"),
        )
        .unwrap();

        let mut got: Vec<(OsString, PathBuf)> = NpmCrawler::list_vlt_store_entries(&store).await;
        got.sort();
        assert_eq!(
            got,
            vec![
                (
                    OsString::from("elsewhere"),
                    store.join("elsewhere/node_modules")
                ),
                (
                    OsString::from("~npm~a@1.0.0"),
                    store.join("~npm~a@1.0.0/node_modules")
                ),
                (
                    OsString::from("··ms@2.1.3"),
                    store.join("··ms@2.1.3/node_modules")
                ),
            ]
        );
    }

    fn write_pkg(dir: &Path, name: &str, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .unwrap();
    }

    /// A directory link the way vlt writes it: a symlink on Unix, an
    /// absolute-target NTFS junction on Windows (vlt >= 1.0.0-rc.22).
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            // Rebuilt from components so every separator is `\`: `mklink`
            // reads a `/` inside a path (`a@1/node_modules/b`) as a switch.
            // It does not take the `\\?\` form of a canonical path either.
            let link: PathBuf = unverbatim(link).components().collect();
            let target: PathBuf = unverbatim(target).components().collect();
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J {link:?} {target:?} failed");
        }
    }

    /// `path` without the `\\?\` that `canonicalize` puts before a drive
    /// letter.
    #[cfg(windows)]
    fn unverbatim(path: &Path) -> PathBuf {
        let text = path.to_str().unwrap();
        match text.strip_prefix(r"\\?\") {
            Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
            _ => path.to_path_buf(),
        }
    }

    /// Whether a link to a file can be made here. Windows has no junction
    /// to a file, and a symbolic link takes a privilege there: Developer
    /// Mode, or an elevated process, as on a CI runner.
    fn can_link_files() -> bool {
        #[cfg(windows)]
        {
            static CAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *CAN.get_or_init(|| {
                let tmp = tempfile::tempdir().unwrap();
                let file = tmp.path().join("file");
                std::fs::write(&file, "").unwrap();
                std::os::windows::fs::symlink_file(&file, tmp.path().join("link")).is_ok()
            })
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    /// Take the link at `link` away, whatever it leads to: Windows removes
    /// a link to a directory as a directory.
    fn unlink(link: &Path) {
        std::fs::remove_file(link)
            .or_else(|_| std::fs::remove_dir(link))
            .unwrap_or_else(|e| panic!("{link:?}: {e}"));
    }

    /// A small vlt tree on the host's own link kind (junctions on Windows):
    /// the importer link resolves at the importer root, a dependency link
    /// inside a store entry is an edge (never a second inventory entry),
    /// the legacy `·npm·@scope§bar@2.0.0` name round-trips through the
    /// filesystem, and the fan-out finds the peer twin from the link.
    #[tokio::test]
    async fn test_vlt_store_links_are_edges_on_every_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".vlt");
        let bar = store
            .join("·npm·@scope§bar@2.0.0")
            .join("node_modules")
            .join("@scope")
            .join("bar");
        write_pkg(&bar, "@scope/bar", "2.0.0");
        let foo_entry = store.join("~npm~foo@1.0.0~peer.2").join("node_modules");
        write_pkg(&foo_entry.join("foo"), "foo", "1.0.0");
        std::fs::create_dir_all(foo_entry.join("@scope")).unwrap();
        link_dir(&bar, &foo_entry.join("@scope").join("bar"));
        let twin = store
            .join("~npm~foo@1.0.0~peer.3")
            .join("node_modules")
            .join("foo");
        write_pkg(&twin, "foo", "1.0.0");
        link_dir(&foo_entry.join("foo"), &nm.join("foo"));

        let options = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: None,
        };
        let mut scanned: Vec<(String, PathBuf)> = NpmCrawler::new()
            .crawl_all(&options)
            .await
            .into_iter()
            .map(|p| (p.purl, p.path))
            .collect();
        scanned.sort();
        assert_eq!(
            scanned,
            vec![
                ("pkg:npm/@scope/bar@2.0.0".to_string(), bar.clone()),
                ("pkg:npm/foo@1.0.0".to_string(), nm.join("foo")),
            ]
        );

        let found = NpmCrawler::new()
            .find_by_purls(&nm, &["pkg:npm/foo@1.0.0".to_string()])
            .await
            .unwrap();
        let primary = &found["pkg:npm/foo@1.0.0"][0].path;
        assert_eq!(primary, &nm.join("foo"));
        assert_eq!(
            find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, primary)
                .await,
            vec![twin]
        );
    }

    /// vlt fan-out gates: every real copy whose DepID decodes to the
    /// primary's `name@version` (peer counters, hashed peers, modifier
    /// extras, the legacy `··`/`·npm·` pair) is returned once; the primary,
    /// dependency links, the hoist dir, rollback staging, an imposter
    /// package.json and git/remote/file ids (distinct artifacts, not
    /// variants) are not.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_find_store_peer_variant_copies_vlt_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        let store = nm.join(".vlt");
        let copy = |id: &str| store.join(id).join("node_modules").join("foo");
        let primary = copy("~npm~foo@1.0.0~peer.2");
        let twins = [
            copy("~npm~foo@1.0.0~peer.3"),
            copy("~npm~foo@1.0.0~peer.dbd5ca8b03a66489"),
            copy("~npm~foo@1.0.0~_croot_s_g_s#foo"),
            copy("··foo@1.0.0"),
            copy("·npm·foo@1.0.0"),
        ];
        for dir in std::iter::once(&primary).chain(&twins) {
            write_pkg(dir, "foo", "1.0.0");
        }
        for id in [
            "git~github_cu+foo~v1.0.0",
            "remote~https_c++e.com+foo-1.0.0.tgz",
            "file~vendor+foo-1.0.0.tgz",
            ".VLT.DELETE.1.~npm~foo@1.0.0",
        ] {
            write_pkg(&copy(id), "foo", "1.0.0");
        }
        write_pkg(&copy("~npm~foo@1.0.0~peer.9"), "foo", "1.0.1");
        write_pkg(&store.join("node_modules/foo"), "foo", "1.0.0");
        let dependent = store.join("~npm~dep@1.0.0/node_modules");
        write_pkg(&dependent.join("dep"), "dep", "1.0.0");
        std::os::unix::fs::symlink(&twins[0], dependent.join("foo")).unwrap();
        std::os::unix::fs::symlink(&primary, nm.join("foo")).unwrap();

        for start in [primary.clone(), nm.join("foo")] {
            let mut got = find_store_peer_variant_copies(
                crate::utils::repo_root::ReadScope::Workspace,
                &start,
            )
            .await;
            got.sort();
            let mut want = twins.to_vec();
            want.sort();
            assert_eq!(got, want, "from {}", start.display());
        }
    }

    #[tokio::test]
    async fn test_store_expansion_scans_transitive_peer_store_once() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().canonicalize().unwrap().join("node_modules");
        let store = nm.join(".pnpm");
        let peers: Vec<_> = (0..8)
            .map(|i| store.join(format!("foo@1.0.0(peer@1.0.{i})/node_modules/foo")))
            .collect();
        for path in &peers {
            write_pkg(path, "foo", "1.0.0");
        }
        // Without an importer link the resolver already returns every
        // peer. Agent VEX passes this entire set to variant expansion.
        let purl = "pkg:npm/foo@1.0.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        let paths: Vec<_> = found[&purl].iter().map(|pkg| pkg.path.clone()).collect();
        assert_eq!(paths.len(), peers.len());
        let ([expanded], scans) = tracked_store_expansion([paths.clone()]).await;
        assert_eq!(
            expanded, paths,
            "all original copies and their order survive"
        );
        assert_eq!(scans.len(), 1, "one enumeration per store: {scans:?}");

        // Without the walk pool, keep even repeated primaries in place
        // and add each other physical peer once.
        let _off = crate::crawlers::walk_pool::test_hooks::DisablePool::new();
        let inputs = vec![peers[0].clone(), peers[0].clone()];
        let mut expanded = with_store_peer_variant_copies(
            crate::utils::repo_root::ReadScope::Workspace,
            inputs.clone(),
        )
        .await;
        assert_eq!(&expanded[..2], inputs);
        expanded[2..].sort();
        assert_eq!(&expanded[2..], &peers[1..]);
    }

    #[tokio::test]
    async fn manifest_peers_route_aliases_to_the_installed_release_only() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().canonicalize().unwrap().join("node_modules");
        let store = nm.join(".store");
        let foo = nm.join("foo");
        let bar = nm.join("bar");
        let newer = nm.join("newer");
        write_pkg(&foo, "foo", "1.0.0");
        write_pkg(&bar, "bar", "1.0.0");
        write_pkg(&newer, "bar", "2.0.0");

        // The store key names foo, but this is a physical copy of bar.
        let entry = |id: &str, n| store.join(format!("{id}-{n:022}"));
        let alias = entry("foo@1.0.0", 1).join("node_modules/foo");
        write_pkg(&alias, "bar", "1.0.0");
        // A different advertised version or a link under the alias
        // never qualifies, even with both foo and bar requested.
        write_pkg(
            &entry("bar@2.0.0", 2).join("node_modules/bar"),
            "bar",
            "1.0.0",
        );
        let linked = entry("foo@1.0.0", 3);
        write_pkg(&linked.join("package"), "bar", "1.0.0");
        link_own_package(&linked, "foo");
        let copies = HashMap::from([
            ("pkg:npm/foo@1.0.0".to_string(), vec![foo.clone()]),
            ("pkg:npm/bar@1.0.0".to_string(), vec![bar.clone()]),
            ("pkg:npm/bar@1.0.0?x=y".to_string(), vec![bar.clone()]),
            ("pkg:npm/bar@2.0.0".to_string(), vec![newer.clone()]),
            ("pkg:gem/bar@1.0.0".to_string(), vec![bar.clone()]),
        ]);
        // Different releases and a qualified PURL share one enumeration.
        let npm = [
            "pkg:npm/foo@1.0.0",
            "pkg:npm/bar@1.0.0",
            "pkg:npm/bar@1.0.0?x=y",
            "pkg:npm/bar@2.0.0",
        ];
        let (expanded, scans) = tracked_store_expansion(npm.map(|purl| copies[purl].clone())).await;
        assert_eq!(scans, [store]);
        let found =
            with_manifest_peer_variants(crate::utils::repo_root::ReadScope::Workspace, copies)
                .await;
        assert_eq!(expanded, npm.map(|purl| found[purl].clone()));
        assert_eq!(found["pkg:npm/foo@1.0.0"], [foo]);
        assert_eq!(found["pkg:npm/bar@1.0.0"], [bar.clone(), alias]);
        assert_eq!(found["pkg:npm/bar@1.0.0?x=y"], found["pkg:npm/bar@1.0.0"]);
        assert_eq!(found["pkg:npm/bar@2.0.0"], [newer]);
        assert_eq!(found["pkg:gem/bar@1.0.0"], [bar]);
    }

    #[tokio::test]
    async fn rollback_peers_exclude_each_importer_separately() {
        let tmp = tempfile::tempdir().unwrap();
        let nm = tmp.path().canonicalize().unwrap().join("node_modules");
        let copy = |i| nm.join(format!(".pnpm/foo@1.0.0(peer@1.0.{i})/node_modules/foo"));
        let (first, second) = (copy(1), copy(2));
        write_pkg(&first, "foo", "1.0.0");
        write_pkg(&second, "foo", "1.0.0");
        let link = nm.join("foo");
        link_dir(&first, &link);

        let paths = HashMap::from([
            ("alias".to_owned(), vec![link.clone(), second.clone()]),
            ("both".to_owned(), vec![first.clone(), second.clone()]),
            ("repeated".to_owned(), vec![link.clone(), link]),
        ]);
        let peers =
            rollback_store_peers(crate::utils::repo_root::ReadScope::Workspace, paths).await;
        // The second copy sees the physical path behind the alias.
        assert_eq!(peers["alias"], [first]);
        assert!(peers["both"].is_empty());
        assert_eq!(peers["repeated"], [second]);
    }

    #[tokio::test]
    async fn test_store_expansion_keeps_distinct_identities_and_alias_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let store = root.join("main/node_modules/.pnpm");
        let mut inputs = Vec::new();
        let mut expected = HashSet::new();
        for (name, version) in [("foo", "1.0.0"), ("foo", "2.0.0"), ("bar", "1.0.0")] {
            for i in 0..2 {
                let path = store.join(format!(
                    "{name}@{version}(peer@1.0.{i})/node_modules/{name}"
                ));
                write_pkg(&path, name, version);
                expected.insert(path.canonicalize().unwrap());
                if i == 0 {
                    inputs.push(path);
                }
            }
        }
        let alias_nm = root.join("alias/node_modules");
        let alias_store = alias_nm.join(".pnpm");
        for i in 0..2 {
            let path = alias_store.join(format!("foo@1.0.0(peer@1.0.{i})/node_modules/foo"));
            write_pkg(&path, "foo", "1.0.0");
            expected.insert(path.canonicalize().unwrap());
        }
        let alias = alias_nm.join("foo");
        link_dir(&inputs[0], &alias);
        inputs.push(alias);
        // Another lexical route to the same primary AND alias store.
        // Candidate discovery must run, but this physical store/identity
        // has already been scanned through the preceding alias.
        let linked_nm = root.join("linked/node_modules");
        std::fs::create_dir_all(&linked_nm).unwrap();
        link_dir(&alias_store, &linked_nm.join(".pnpm"));
        let linked_alias = linked_nm.join("foo");
        link_dir(&inputs[0], &linked_alias);
        inputs.push(linked_alias);

        let ([expanded], scans) = tracked_store_expansion([inputs.clone()]).await;
        assert_eq!(&expanded[..inputs.len()], inputs);
        assert_eq!(
            expanded.len(),
            expected.len() + 2,
            "retain initial alias paths"
        );
        assert_eq!(
            expanded
                .iter()
                .map(|p| p.canonicalize().unwrap())
                .collect::<HashSet<_>>(),
            expected
        );
        let scans: Vec<_> = scans.iter().map(|p| p.canonicalize().unwrap()).collect();
        assert_eq!(scans.iter().filter(|p| **p == store).count(), 1);
        assert_eq!(scans.iter().filter(|p| **p == alias_store).count(), 1);

        // Standalone apply/rollback discovery gets a fresh scan and still
        // excludes only its own primary copy.
        let copies = find_store_peer_variant_copies(
            crate::utils::repo_root::ReadScope::Workspace,
            &inputs[0],
        )
        .await;
        assert_eq!(copies.len(), 1);
        assert_ne!(
            copies[0].canonicalize().unwrap(),
            inputs[0].canonicalize().unwrap()
        );
    }

    /// D19: a vendored copy's `.socket/vendor/npm/<uuid>/<leaf>/node_modules`
    /// is never a crawl root (hidden dirs are skipped), so the only
    /// inventory entry is the importer link that points at it.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_socket_vendor_node_modules_is_never_crawled() {
        let tmp = tempfile::tempdir().unwrap();
        let vendored = tmp.path().join(
            ".socket/vendor/npm/0b6f8a1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b/left-pad-1.3.0/node_modules/left-pad",
        );
        write_pkg(&vendored, "left-pad", "1.3.0");
        write_pkg(&vendored.join("node_modules/inner"), "inner", "1.0.0");
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(nm.join(".vlt")).unwrap();
        std::os::unix::fs::symlink(&vendored, nm.join("left-pad")).unwrap();
        let options = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        assert_eq!(
            NpmCrawler::new()
                .get_node_modules_paths(&options)
                .await
                .unwrap(),
            vec![nm.clone()]
        );
        let scanned: Vec<(String, PathBuf)> = NpmCrawler::new()
            .crawl_all(&options)
            .await
            .into_iter()
            .map(|p| (p.purl, p.path))
            .collect();
        assert_eq!(
            scanned,
            vec![("pkg:npm/left-pad@1.3.0".to_string(), nm.join("left-pad"))]
        );
    }

    fn scan_paths(root: &Path) -> impl std::future::Future<Output = Vec<(String, PathBuf)>> {
        let options = CrawlerOptions {
            cwd: root.to_path_buf(),
            global: false,
            global_prefix: None,
        };
        async move {
            let mut scanned: Vec<(String, PathBuf)> = NpmCrawler::new()
                .crawl_all(&options)
                .await
                .into_iter()
                .map(|p| (p.purl, p.path))
                .collect();
            scanned.sort();
            scanned
        }
    }

    #[test]
    fn test_decode_npm_store_entry_name() {
        let hash = "Pqc5my552wJdjE6sp0MCIg";
        assert_eq!(
            decode_npm_store_entry_name(&format!("is-number@6.0.0-{hash}")),
            Some(("is-number".to_string(), "6.0.0".to_string()))
        );
        // The hash is base64url, so it can hold `-` and `_` itself.
        assert_eq!(
            decode_npm_store_entry_name("escape-string-regexp@1.0.5-YUOzcg-PmWvuNTSNPuN4qw"),
            Some(("escape-string-regexp".to_string(), "1.0.5".to_string()))
        );
        assert_eq!(
            decode_npm_store_entry_name(&format!("@babel/code-frame@7.0.0-beta.1-{hash}")),
            Some(("@babel/code-frame".to_string(), "7.0.0-beta.1".to_string()))
        );
        // A shrinkwrapped dependency's un-hashed `name@version` dir, a
        // missing hash, and a non-semver version stay undecodable.
        assert_eq!(decode_npm_store_entry_name("foo@1.0.0"), None);
        assert_eq!(decode_npm_store_entry_name(&format!("foo-{hash}")), None);
        assert_eq!(
            decode_npm_store_entry_name(&format!("foo@abc-{hash}")),
            None
        );
        assert_eq!(decode_npm_store_entry_name(&format!("@1.0.0-{hash}")), None);
    }

    /// #359: npm's `install-strategy=linked` keeps every package in
    /// `node_modules/.store/<name>@<version>-<hash>/node_modules/<name>`
    /// (scoped: `.store/@scope/<leaf>@…/node_modules/@scope/<leaf>`). The
    /// importer links direct deps only, so a transitive package is a real
    /// dir ONLY inside the store. Scan, the resolver and the peer-variant
    /// fan-out must all see it; dependency links inside an entry stay
    /// edges.
    #[tokio::test]
    async fn test_npm_linked_store_transitive_packages_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".store");

        let odd_entry = store.join("is-odd@3.0.1-6I_Y0S8g8dpI-_3nzyUbcQ/node_modules");
        write_pkg(&odd_entry.join("is-odd"), "is-odd", "3.0.1");
        let number = store.join("is-number@6.0.0-Pqc5my552wJdjE6sp0MCIg/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");
        // Same name@version, different dependency graph: a second hash.
        let number_twin =
            store.join("is-number@6.0.0-AAAAAAAAAAAAAAAAAAAAAA/node_modules/is-number");
        write_pkg(&number_twin, "is-number", "6.0.0");
        link_dir(&number, &odd_entry.join("is-number"));
        let frame = store
            .join("@babel/code-frame@7.0.0-wERilBtYXgdUWVgsD7hGnw/node_modules/@babel/code-frame");
        write_pkg(&frame, "@babel/code-frame", "7.0.0");
        link_dir(&odd_entry.join("is-odd"), &nm.join("is-odd"));

        let scanned = scan_paths(&root).await;
        let purls: Vec<&str> = scanned.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            purls,
            vec![
                "pkg:npm/@babel/code-frame@7.0.0",
                "pkg:npm/is-number@6.0.0",
                "pkg:npm/is-odd@3.0.1",
            ],
            "{scanned:?}"
        );
        assert!(scanned.contains(&("pkg:npm/is-odd@3.0.1".to_string(), nm.join("is-odd"))));

        let targets = [
            "pkg:npm/is-number@6.0.0".to_string(),
            "pkg:npm/@babel/code-frame@7.0.0".to_string(),
        ];
        let found = NpmCrawler::new()
            .find_by_purls(&nm, &targets)
            .await
            .unwrap();
        let mut numbers: Vec<PathBuf> = found["pkg:npm/is-number@6.0.0"]
            .iter()
            .map(|p| p.path.clone())
            .collect();
        numbers.sort();
        let mut want = vec![number.clone(), number_twin.clone()];
        want.sort();
        assert_eq!(numbers, want);
        assert_eq!(found["pkg:npm/@babel/code-frame@7.0.0"][0].path, frame);

        assert_eq!(
            find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, &number)
                .await,
            vec![number_twin.clone()]
        );
    }

    /// #852: under `install-strategy=linked`, npm 9–11 store an alias
    /// install (`"lp": "npm:left-pad@1.3.0"`) in an entry named after the
    /// ALIAS: `.store/lp@1.3.0-<hash>/node_modules/lp` holds the real
    /// `left-pad@1.3.0`, and the importer's `node_modules/lp` links to it.
    /// Beside a plain copy, the plain copy is the resolver's primary and
    /// the alias entry is the peer-variant fan-out's to find, or apply
    /// leaves `require('lp')` unpatched while VEX attests `not_affected`.
    #[tokio::test]
    async fn test_npm_linked_store_alias_entry_beside_a_plain_copy_is_a_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".store");

        let plain = store.join("left-pad@1.3.0-iv4j8hdajpqgDc7lVr5hdA/node_modules/left-pad");
        write_pkg(&plain, "left-pad", "1.3.0");
        let alias = store.join("lp@1.3.0-NCKE2NXgCY5tgWWRE6qdYA/node_modules/lp");
        write_pkg(&alias, "left-pad", "1.3.0");
        // A scoped alias name, and an unscoped alias of a scoped package.
        let scoped_alias = store.join("@x/pad@1.3.0-AAAAAAAAAAAAAAAAAAAAAA/node_modules/@x/pad");
        write_pkg(&scoped_alias, "left-pad", "1.3.0");
        // An alias of another version, and an alias entry whose own dir is
        // a link (a dependency edge), are not copies.
        let other = store.join("lp2@1.2.0-BBBBBBBBBBBBBBBBBBBBBB/node_modules/lp2");
        write_pkg(&other, "left-pad", "1.2.0");
        let edge_entry = store.join("lp3@1.3.0-CCCCCCCCCCCCCCCCCCCCCC/node_modules");
        std::fs::create_dir_all(&edge_entry).unwrap();
        link_dir(&plain, &edge_entry.join("lp3"));
        link_dir(&plain, &nm.join("left-pad"));
        link_dir(&alias, &nm.join("lp"));

        let purl = "pkg:npm/left-pad@1.3.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert_eq!(copy_paths(&found, &purl), vec![nm.join("left-pad")]);

        let mut variants = find_store_peer_variant_copies(
            crate::utils::repo_root::ReadScope::Workspace,
            &nm.join("left-pad"),
        )
        .await;
        variants.sort();
        let mut want = vec![alias.clone(), scoped_alias.clone()];
        want.sort();
        assert_eq!(variants, want);

        // VEX's every-installed-copy set sees the alias entries too.
        let mut all = with_store_peer_variant_copies(
            crate::utils::repo_root::ReadScope::Workspace,
            vec![nm.join("left-pad")],
        )
        .await;
        all.sort();
        let mut want = vec![nm.join("left-pad"), alias.clone(), scoped_alias.clone()];
        want.sort();
        assert_eq!(all, want);
    }

    /// #852: with only the alias installed, the alias-named linked store
    /// entry is the purl's only copy. Apply reported it "not found on
    /// disk" (exit 0) and VEX refused with `package_not_found`.
    #[tokio::test]
    async fn test_npm_linked_store_alias_only_install_is_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".store");

        let alias = store.join("lp@1.3.0-NCKE2NXgCY5tgWWRE6qdYA/node_modules/lp");
        write_pkg(&alias, "left-pad", "1.3.0");
        let scoped = store.join("sp@2.0.0-DDDDDDDDDDDDDDDDDDDDDD/node_modules/sp");
        write_pkg(&scoped, "@s/pkg", "2.0.0");
        link_dir(&alias, &nm.join("lp"));
        link_dir(&scoped, &nm.join("sp"));

        let pad = "pkg:npm/left-pad@1.3.0".to_string();
        let scoped_purl = "pkg:npm/%40s/pkg@2.0.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, &[pad.clone(), scoped_purl.clone()])
            .await
            .unwrap();
        assert_eq!(copy_paths(&found, &pad), vec![alias.clone()]);
        let copy = &found[&pad][0];
        assert_eq!(
            (copy.name.as_str(), copy.version.as_str()),
            ("left-pad", "1.3.0")
        );
        assert_eq!(copy_paths(&found, &scoped_purl), vec![scoped.clone()]);
        assert_eq!(found[&scoped_purl][0].namespace.as_deref(), Some("@s"));
    }

    /// #1899: a store entry's own `node_modules` holds packages and links
    /// to sibling entries, never a nested store. Scan always skipped a
    /// store-named child there as a hidden entry, but the resolver walked
    /// it as a store, so `apply` could patch a copy `scan` never reported.
    /// Both now classify through `StoreKind::classify` and agree: such a
    /// copy is neither reported, resolved nor reached by the apply peer
    /// fan-out, for every store name.
    #[tokio::test]
    async fn test_store_named_child_of_a_store_entry_is_not_a_store() {
        for (store_name, nested_entry) in [
            (".pnpm", "hidden@1.0.0/node_modules/hidden"),
            (".bun", "hidden@1.0.0/node_modules/hidden"),
            (".deno", "hidden@1.0.0/node_modules/hidden"),
            (".store", "hidden@1.0.0-abcdef/node_modules/hidden"),
            (".registry.npmjs.org", "hidden/1.0.0/node_modules/hidden"),
            (".vlt", "··hidden@1.0.0/node_modules/hidden"),
            // `.modules.yaml` names a relocated store, `.vs` here.
            (".vs", "hidden@1.0.0/node_modules/hidden"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root: PathBuf = tmp.path().components().collect();
            let nm = root.join("node_modules");
            let entry_nm = nm.join(".pnpm/outer@1.0.0/node_modules");
            let outer = entry_nm.join("outer");
            write_pkg(&outer, "outer", "1.0.0");
            link_dir(&outer, &nm.join("outer"));
            let hidden = entry_nm.join(store_name).join(nested_entry);
            write_pkg(&hidden, "hidden", "1.0.0");
            if store_name == ".vs" {
                std::fs::write(
                    entry_nm.join(".modules.yaml"),
                    "layoutVersion: 5\nvirtualStoreDir: '.vs'\n",
                )
                .unwrap();
            }
            // A peer variant of `outer` in the nested store: the apply
            // fan-out must not reach it either.
            let nested_twin = entry_nm.join(".pnpm/outer@1.0.0(react@18.2.0)/node_modules/outer");
            if store_name == ".pnpm" {
                write_pkg(&nested_twin, "outer", "1.0.0");
            }

            let scanned = scan_paths(&root).await;
            assert!(
                scanned
                    .iter()
                    .any(|(purl, _)| purl == "pkg:npm/outer@1.0.0"),
                "{store_name}: {scanned:?}"
            );
            assert!(
                !scanned
                    .iter()
                    .any(|(purl, _)| purl == "pkg:npm/hidden@1.0.0"),
                "{store_name}: scan reported a nested store's copy: {scanned:?}"
            );

            let found = NpmCrawler::new()
                .find_by_purls(&nm, &["pkg:npm/hidden@1.0.0".to_string()])
                .await
                .unwrap();
            assert!(
                found.is_empty(),
                "{store_name}: resolver walked a nested store: {found:?}"
            );
            assert!(
                !find_store_peer_variant_copies(
                    crate::utils::repo_root::ReadScope::Workspace,
                    &outer
                )
                .await
                .contains(&nested_twin),
                "{store_name}: peer fan-out walked a nested store"
            );
        }
    }

    /// #1899: apply's peer fan-out skips a store nested in a store entry's
    /// own `node_modules`, whatever shape the outer entry has: a pnpm
    /// entry, a scoped npm `.store` entry, a pnpm <=3 `.registry.*` entry
    /// (both nest deeper than `<store>/<entry>/node_modules`) or an entry
    /// of a store relocated by `virtualStoreDir`.
    #[tokio::test]
    async fn test_peer_fan_out_skips_a_store_nested_in_any_store_entry() {
        for (outer_entry_nm, modules_yaml) in [
            ("node_modules/.pnpm/@s+outer@1.0.0/node_modules", None),
            (
                "node_modules/.store/@s+outer@1.0.0-abcdef/node_modules",
                None,
            ),
            (
                "node_modules/.registry.npmjs.org/@s/outer/1.0.0/node_modules",
                None,
            ),
            (
                ".vs/@s+outer@1.0.0/node_modules",
                Some("layoutVersion: 5\nvirtualStoreDir: '../.vs'\n"),
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root: PathBuf = tmp.path().components().collect();
            let entry_nm = root.join(outer_entry_nm);
            let outer = entry_nm.join("@s/outer");
            write_pkg(&outer, "@s/outer", "1.0.0");
            if let Some(yaml) = modules_yaml {
                std::fs::create_dir_all(root.join("node_modules")).unwrap();
                std::fs::write(root.join("node_modules/.modules.yaml"), yaml).unwrap();
            }
            let nested_twin =
                entry_nm.join(".pnpm/@s+outer@1.0.0(react@18.2.0)/node_modules/@s/outer");
            write_pkg(&nested_twin, "@s/outer", "1.0.0");

            let copies = find_store_peer_variant_copies(
                crate::utils::repo_root::ReadScope::Workspace,
                &outer,
            )
            .await;
            assert!(
                !copies.contains(&nested_twin),
                "{outer_entry_nm}: peer fan-out walked a nested store: {copies:?}"
            );
        }
    }

    /// #1986 review: a store-named dir above the project (Bun's `~/.bun`
    /// install root holding the global `node_modules`, a project under
    /// `~/.deno` or `~/.vlt`) is not a `node_modules` child, so it is no
    /// store and the peer fan-out still walks the project's own store.
    #[tokio::test]
    async fn test_peer_fan_out_keeps_a_store_below_a_store_named_ancestor() {
        for project in [
            "home/plain/proj",
            "home/.deno/proj",
            "home/.vlt/proj",
            ".bun/install/global",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root: PathBuf = tmp.path().components().collect();
            let store = root.join(project).join("node_modules/.pnpm");
            let primary = store.join("a@1.0.0(react@17.0.2)/node_modules/a");
            let twin = store.join("a@1.0.0(react@18.2.0)/node_modules/a");
            write_pkg(&primary, "a", "1.0.0");
            write_pkg(&twin, "a", "1.0.0");

            let copies = find_store_peer_variant_copies(
                crate::utils::repo_root::ReadScope::Workspace,
                &primary,
            )
            .await;
            assert!(
                copies.contains(&twin),
                "{project}: peer fan-out dropped the project's store: {copies:?}"
            );
        }
    }

    /// #362: pnpm's `virtualStoreDir` moves the virtual store, and
    /// `node_modules/.modules.yaml` records where (relative to
    /// `node_modules`: JSON on pnpm 10+, YAML before). A relocated store
    /// inside the project is walked like `.pnpm`, wherever it sits.
    #[tokio::test]
    async fn test_pnpm_relocated_virtual_store_dir_is_walked() {
        for (modules_yaml, store_rel) in [
            (
                "{\n  \"layoutVersion\": 5,\n  \"virtualStoreDir\": \"../.vstore\"\n}",
                ".vstore",
            ),
            // Older pnpm wrote an absolute path.
            (
                "layoutVersion: 5\nvirtualStoreDir: \"<ROOT>/.abs-store\"\n",
                ".abs-store",
            ),
            (
                "layoutVersion: 5\nvirtualStoreDir: '.custom'\n",
                "node_modules/.custom",
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let base: PathBuf = tmp.path().components().collect();
            // Reach the project through a linked ancestor, as macOS's
            // `/var` → `/private/var` temp dirs do: reported copies keep
            // the spelling the caller used.
            let real = base.join("real");
            std::fs::create_dir_all(&real).unwrap();
            let root = base.join("linked");
            link_dir(&real, &root);
            let nm = root.join("node_modules");
            let store = root.join(store_rel);
            let odd_entry = store.join("is-odd@3.0.1/node_modules");
            write_pkg(&odd_entry.join("is-odd"), "is-odd", "3.0.1");
            let number = store.join("is-number@6.0.0/node_modules/is-number");
            write_pkg(&number, "is-number", "6.0.0");
            link_dir(&number, &odd_entry.join("is-number"));
            let foo = store.join("foo@1.0.0(react@17.0.2)/node_modules/foo");
            let foo_twin = store.join("foo@1.0.0(react@18.2.0)/node_modules/foo");
            write_pkg(&foo, "foo", "1.0.0");
            write_pkg(&foo_twin, "foo", "1.0.0");
            std::fs::create_dir_all(nm.join(".pnpm")).unwrap();
            let modules_yaml =
                modules_yaml.replace("<ROOT>", &root.display().to_string().replace('\\', "\\\\"));
            std::fs::write(nm.join(".modules.yaml"), modules_yaml).unwrap();
            link_dir(&odd_entry.join("is-odd"), &nm.join("is-odd"));

            let scanned = scan_paths(&root).await;
            assert!(
                scanned.contains(&("pkg:npm/is-number@6.0.0".to_string(), number.clone())),
                "{store_rel}: {scanned:?}"
            );
            assert!(scanned.iter().any(|(p, _)| p == "pkg:npm/foo@1.0.0"));

            let found = NpmCrawler::new()
                .find_by_purls(&nm, &["pkg:npm/is-number@6.0.0".to_string()])
                .await
                .unwrap();
            assert_eq!(
                found
                    .get("pkg:npm/is-number@6.0.0")
                    .map(|c| c.iter().map(|p| p.path.clone()).collect::<Vec<_>>()),
                Some(vec![number.clone()]),
                "{store_rel}"
            );

            let mut variants =
                find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, &foo)
                    .await;
            variants.sort();
            assert_eq!(variants, vec![foo_twin.clone()], "{store_rel}");
            // From a direct dep's importer link into the store too.
            link_dir(&foo, &nm.join("foo"));
            assert_eq!(
                find_store_peer_variant_copies(
                    crate::utils::repo_root::ReadScope::Workspace,
                    &nm.join("foo")
                )
                .await,
                vec![foo_twin.clone()],
                "{store_rel}"
            );
        }
    }

    /// The peer-variant fan-out only uses a relocated store that holds
    /// the primary: an ENCLOSING project's `.modules.yaml` names a store
    /// this project never loads from, and its copies are not ours to
    /// patch.
    #[tokio::test]
    async fn test_enclosing_projects_relocated_store_is_not_a_peer_variant_source() {
        let tmp = tempfile::tempdir().unwrap();
        let outer: PathBuf = tmp.path().components().collect();
        let outer_nm = outer.join("node_modules");
        std::fs::create_dir_all(&outer_nm).unwrap();
        std::fs::write(
            outer_nm.join(".modules.yaml"),
            "{\"virtualStoreDir\": \"../.vstore\"}",
        )
        .unwrap();
        write_pkg(
            &outer.join(".vstore/foo@1.0.0(react@18.2.0)/node_modules/foo"),
            "foo",
            "1.0.0",
        );

        let inner_store = outer.join("app/node_modules/.pnpm");
        let primary = inner_store.join("foo@1.0.0(react@17.0.2)/node_modules/foo");
        let twin = inner_store.join("foo@1.0.0(react@16.14.0)/node_modules/foo");
        write_pkg(&primary, "foo", "1.0.0");
        write_pkg(&twin, "foo", "1.0.0");
        assert_eq!(
            find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, &primary)
                .await,
            vec![twin]
        );
    }

    /// A relocated store counts only when it sits strictly below the
    /// importer by plain child names. With the CLI's default `--cwd .` the
    /// importer is the empty path, which `strip_prefix` accepts as a
    /// prefix of anything, absolute or climbing out.
    #[test]
    fn test_path_below_accepts_only_plain_children() {
        let p = Path::new;
        assert_eq!(
            path_below(p(""), p(".vstore")),
            Some(PathBuf::from(".vstore"))
        );
        assert_eq!(
            path_below(p(""), p("node_modules/.custom")),
            Some(PathBuf::from("node_modules/.custom"))
        );
        assert_eq!(
            path_below(p("/proj"), p("/proj/.vstore")),
            Some(PathBuf::from(".vstore"))
        );
        for (importer, store) in [
            ("", "/home/u/.local/share/pnpm/store/v10/links"),
            ("", "../other/.vstore"),
            ("", ""),
            ("/proj", "/proj"),
            ("/proj", "/other/.vstore"),
            ("../proj", "../other"),
        ] {
            assert_eq!(
                path_below(p(importer), p(store)),
                None,
                "{importer:?} {store:?}"
            );
        }
        #[cfg(windows)]
        assert_eq!(path_below(p(""), p(r"C:\pnpm\links")), None);
    }

    /// A `virtualStoreDir` outside the project (pnpm's global virtual
    /// store, `<store>/v10/links`, is shared by every project on the
    /// machine) is NOT walked: agent mode must not patch a shared store
    /// (#361). Nor is a link planted at the recorded path.
    #[tokio::test]
    async fn test_pnpm_virtual_store_dir_outside_project_is_ignored() {
        let outside = tempfile::tempdir().unwrap();
        let shared: PathBuf = outside.path().components().collect();
        let number = shared.join("is-number@6.0.0/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");

        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let rel = format!("{}", shared.display()).replace('\\', "\\\\");
        std::fs::write(
            nm.join(".modules.yaml"),
            format!("{{\"virtualStoreDir\": \"{rel}\"}}"),
        )
        .unwrap();
        assert!(scan_paths(&root).await.is_empty());

        // A link inside the project pointing at the shared store.
        std::fs::write(
            nm.join(".modules.yaml"),
            "{\"virtualStoreDir\": \"../.vstore\"}",
        )
        .unwrap();
        link_dir(&shared, &root.join(".vstore"));
        assert!(scan_paths(&root).await.is_empty());
        let found = NpmCrawler::new()
            .find_by_purls(&nm, &["pkg:npm/is-number@6.0.0".to_string()])
            .await
            .unwrap();
        assert!(found.is_empty(), "{found:?}");

        // The same link recorded as an absolute path, the form old pnpm
        // writes, is still refused.
        let abs = format!("{}", root.join(".vstore").display()).replace('\\', "\\\\");
        std::fs::write(
            nm.join(".modules.yaml"),
            format!("{{\"virtualStoreDir\": \"{abs}\"}}"),
        )
        .unwrap();
        assert!(scan_paths(&root).await.is_empty());
    }

    /// #362: pnpm's global virtual store (`enableGlobalVirtualStore`)
    /// records `virtualStoreDir` as `<store>/v<N>/links`, outside the
    /// project. A transitive dependency lives only there, so the walks
    /// follow this project's links into the store (and each entry's
    /// dependency links on to sibling entries) and report every copy at
    /// its real store path, where apply refuses it as shared. Entries no
    /// link of this project reaches (another project's packages) stay
    /// invisible.
    #[tokio::test]
    async fn test_pnpm_global_virtual_store_reachable_entries_are_walked() {
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = std::fs::canonicalize(tmp.path())
            .unwrap()
            .components()
            .collect();
        let v10 = base.join("store").join("v10");
        std::fs::create_dir_all(v10.join("files")).unwrap();
        let links = v10.join("links");
        let odd_nm = links.join("@/is-odd/3.0.1/aaa/node_modules");
        write_pkg(&odd_nm.join("is-odd"), "is-odd", "3.0.1");
        let number_nm = links.join("@/is-number/6.0.0/bbb/node_modules");
        let number = number_nm.join("is-number");
        write_pkg(&number, "is-number", "6.0.0");
        link_dir(&number, &odd_nm.join("is-number"));
        // A scoped transitive dep, linked back to is-odd (a cycle).
        let frame = links.join("@babel/code-frame/7.0.0/ccc/node_modules/@babel/code-frame");
        write_pkg(&frame, "@babel/code-frame", "7.0.0");
        std::fs::create_dir_all(number_nm.join("@babel")).unwrap();
        link_dir(&frame, &number_nm.join("@babel/code-frame"));
        let frame_nm = links.join("@babel/code-frame/7.0.0/ccc/node_modules");
        link_dir(&odd_nm.join("is-odd"), &frame_nm.join("is-odd"));
        // Another project's package in the same store.
        let other = links.join("@/left-pad/1.3.0/ddd/node_modules/left-pad");
        write_pkg(&other, "left-pad", "1.3.0");

        let root = base.join("proj");
        let nm = root.join("node_modules");
        std::fs::create_dir_all(nm.join(".pnpm/node_modules")).unwrap();
        std::fs::write(
            nm.join(".modules.yaml"),
            "{\"layoutVersion\": 5, \"virtualStoreDir\": \"../../store/v10/links\"}",
        )
        .unwrap();
        link_dir(&odd_nm.join("is-odd"), &nm.join("is-odd"));

        let scanned = scan_paths(&root).await;
        let purls: Vec<&str> = scanned.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            scanned.contains(&("pkg:npm/is-number@6.0.0".to_string(), number.clone())),
            "{scanned:?}"
        );
        assert!(
            scanned.contains(&("pkg:npm/@babel/code-frame@7.0.0".to_string(), frame.clone())),
            "{scanned:?}"
        );
        assert_eq!(
            purls
                .iter()
                .filter(|p| **p == "pkg:npm/is-odd@3.0.1")
                .count(),
            1,
            "{scanned:?}"
        );
        assert!(!purls.contains(&"pkg:npm/left-pad@1.3.0"), "{scanned:?}");

        let found = NpmCrawler::new()
            .find_by_purls(
                &nm,
                &[
                    "pkg:npm/is-number@6.0.0".to_string(),
                    "pkg:npm/@babel/code-frame@7.0.0".to_string(),
                    "pkg:npm/left-pad@1.3.0".to_string(),
                ],
            )
            .await
            .unwrap();
        let paths = |purl: &str| {
            found
                .get(purl)
                .map(|c| c.iter().map(|p| p.path.clone()).collect::<Vec<_>>())
        };
        assert_eq!(paths("pkg:npm/is-number@6.0.0"), Some(vec![number]));
        assert_eq!(paths("pkg:npm/@babel/code-frame@7.0.0"), Some(vec![frame]));
        assert_eq!(paths("pkg:npm/left-pad@1.3.0"), None);

        // Without the store's `files/` beside `links` it is not pnpm's
        // global virtual store, so the outside dir is not walked at all.
        std::fs::remove_dir(v10.join("files")).unwrap();
        let scanned = scan_paths(&root).await;
        assert!(
            !scanned.iter().any(|(p, _)| p == "pkg:npm/is-number@6.0.0"),
            "{scanned:?}"
        );
    }

    /// #362 in a workspace: pnpm writes `.modules.yaml` only at the
    /// workspace root, so a member's `node_modules` (holding just its
    /// own links into the global virtual store) has none. The member's
    /// transitive deps must still be found through the root's record,
    /// seeded from the member's own links only.
    #[tokio::test]
    async fn test_pnpm_global_virtual_store_workspace_member_entries_are_walked() {
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = std::fs::canonicalize(tmp.path())
            .unwrap()
            .components()
            .collect();
        let v11 = base.join("store").join("v11");
        std::fs::create_dir_all(v11.join("files")).unwrap();
        let links = v11.join("links");
        let odd_nm = links.join("@/is-odd/3.0.1/aaa/node_modules");
        write_pkg(&odd_nm.join("is-odd"), "is-odd", "3.0.1");
        let number = links.join("@/is-number/6.0.0/bbb/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");
        link_dir(&number, &odd_nm.join("is-number"));
        // Another project's package in the same store.
        let other = links.join("@/left-pad/1.3.0/ddd/node_modules/left-pad");
        write_pkg(&other, "left-pad", "1.3.0");

        let root = base.join("proj");
        let root_nm = root.join("node_modules");
        std::fs::create_dir_all(root_nm.join(".pnpm/node_modules")).unwrap();
        std::fs::write(
            root_nm.join(".modules.yaml"),
            "{\"layoutVersion\": 5, \"virtualStoreDir\": \"../../store/v11/links\"}",
        )
        .unwrap();
        // The root's hoisted links live under `.pnpm/node_modules`.
        link_dir(&other, &root_nm.join(".pnpm/node_modules/left-pad"));
        std::fs::write(root.join("package.json"), "{\"name\": \"root\"}").unwrap();
        let member_nm = root.join("packages/a/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        link_dir(&odd_nm.join("is-odd"), &member_nm.join("is-odd"));

        let scanned = scan_paths(&root).await;
        assert!(
            scanned.contains(&("pkg:npm/is-number@6.0.0".to_string(), number.clone())),
            "{scanned:?}"
        );
        assert!(
            !scanned.iter().any(|(p, _)| p == "pkg:npm/left-pad@1.3.0"),
            "{scanned:?}"
        );

        let found = NpmCrawler::new()
            .find_by_purls(
                &member_nm,
                &[
                    "pkg:npm/is-number@6.0.0".to_string(),
                    "pkg:npm/left-pad@1.3.0".to_string(),
                ],
            )
            .await
            .unwrap();
        let paths = |purl: &str| {
            found
                .get(purl)
                .map(|c| c.iter().map(|p| p.path.clone()).collect::<Vec<_>>())
        };
        assert_eq!(paths("pkg:npm/is-number@6.0.0"), Some(vec![number]));
        assert_eq!(paths("pkg:npm/left-pad@1.3.0"), None);
    }

    /// Old pnpm records `virtualStoreDir` as an absolute path. A store
    /// inside the project must still be walked when the project is
    /// reached through a different spelling than the recorded one (a
    /// linked ancestor, like macOS's `/var` → `/private/var`), which no
    /// lexical prefix check can match.
    #[tokio::test]
    async fn test_absolute_in_project_store_is_walked_through_any_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let real: PathBuf = std::fs::canonicalize(tmp.path())
            .unwrap()
            .join("real")
            .components()
            .collect();
        let store = real.join(".vstore");
        write_pkg(
            &store.join("is-number@6.0.0/node_modules/is-number"),
            "is-number",
            "6.0.0",
        );
        let nm = real.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let abs = format!("{}", store.display()).replace('\\', "\\\\");
        std::fs::write(
            nm.join(".modules.yaml"),
            format!("{{\"virtualStoreDir\": \"{abs}\"}}"),
        )
        .unwrap();

        // Recorded and walked spellings agree.
        let scanned = scan_paths(&real).await;
        assert_eq!(scanned.len(), 1, "{scanned:?}");

        // Walked through a linked ancestor: the recorded absolute path is
        // no lexical prefix match, but both resolve to the same store.
        let alias = tmp.path().join("alias");
        link_dir(&real, &alias);
        let scanned = scan_paths(&alias).await;
        assert_eq!(scanned.len(), 1, "{scanned:?}");
        assert!(scanned[0].1.starts_with(&alias), "{scanned:?}");
        let found = NpmCrawler::new()
            .find_by_purls(
                &alias.join("node_modules"),
                &["pkg:npm/is-number@6.0.0".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// An absolute recording of the DEFAULT store (`node_modules/.pnpm`),
    /// or of `node_modules` itself, is not a relocated store, however the
    /// project path is spelled: the by-name `.pnpm` handling already walks
    /// it, and a second walk would report every store copy twice.
    #[test]
    fn test_absolute_default_store_is_not_a_relocated_store() {
        let tmp = tempfile::tempdir().unwrap();
        let real: PathBuf = std::fs::canonicalize(tmp.path())
            .unwrap()
            .join("real")
            .components()
            .collect();
        let real_nm = real.join("node_modules");
        std::fs::create_dir_all(real_nm.join(".pnpm")).unwrap();
        let alias = tmp.path().join("alias");
        link_dir(&real, &alias);
        for recorded in [real_nm.join(".pnpm"), real_nm.clone()] {
            let abs = format!("{}", recorded.display()).replace('\\', "\\\\");
            std::fs::write(
                real_nm.join(".modules.yaml"),
                format!("{{\"virtualStoreDir\": \"{abs}\"}}"),
            )
            .unwrap();
            for nm in [real_nm.clone(), alias.join("node_modules")] {
                assert_eq!(
                    relocated_pnpm_virtual_store_sync(&nm),
                    None,
                    "{recorded:?} via {nm:?}"
                );
            }
        }
    }

    /// The scan, the resolver and the peer-variant fan-out over one store
    /// tree: every expected purl is scanned, each `targets` purl resolves to
    /// exactly its `want` copies, and the fan-out from `primary` finds
    /// `twins`.
    async fn assert_store_copies_found(
        root: &Path,
        want_scan: &[&str],
        targets: &[(&str, Vec<PathBuf>)],
        primary: &Path,
        twins: Vec<PathBuf>,
    ) {
        let nm = root.join("node_modules");
        let scanned = scan_paths(root).await;
        let purls: Vec<&str> = scanned.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(purls, want_scan, "{scanned:?}");

        let purls: Vec<String> = targets.iter().map(|(p, _)| p.to_string()).collect();
        let found = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
        for (purl, want) in targets {
            let mut got: Vec<PathBuf> = found
                .get(*purl)
                .map(|copies| copies.iter().map(|p| p.path.clone()).collect())
                .unwrap_or_default();
            got.sort();
            let mut want = want.clone();
            want.sort();
            assert_eq!(got, want, "{purl}");
        }

        assert_eq!(
            find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, primary)
                .await,
            twins
        );
    }

    /// #366 / #405: Bun's isolated linker keeps every package in
    /// `node_modules/.bun/<name>@<version>[+<hash>]/node_modules/<name>`
    /// (scoped `@scope+leaf@…/node_modules/@scope/leaf`), pnpm-shaped. The
    /// importer links direct deps only, so a transitive package is a real
    /// dir ONLY in the store; `.bun/node_modules` is Bun's hoist dir of
    /// links, and a hosted tarball entry's name (`is-number@http+++…`)
    /// does not decode but must stay probeable.
    #[tokio::test]
    async fn test_bun_isolated_store_transitive_packages_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".bun");

        let odd_entry = store.join("is-odd@3.0.1/node_modules");
        write_pkg(&odd_entry.join("is-odd"), "is-odd", "3.0.1");
        let number = store.join("is-number@6.0.0/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");
        let number_twin = store.join("is-number@6.0.0+3c4e1d2a/node_modules/is-number");
        write_pkg(&number_twin, "is-number", "6.0.0");
        let hosted =
            store.join("to-regex-range@http+++127.0.0.1+t.tgz/node_modules/to-regex-range");
        write_pkg(&hosted, "to-regex-range", "5.0.1");
        link_dir(&number, &odd_entry.join("is-number"));
        let frame = store.join("@babel+code-frame@7.0.0/node_modules/@babel/code-frame");
        write_pkg(&frame, "@babel/code-frame", "7.0.0");
        std::fs::create_dir_all(store.join("node_modules/@babel")).unwrap();
        link_dir(&number, &store.join("node_modules/is-number"));
        link_dir(&hosted, &store.join("node_modules/to-regex-range"));
        link_dir(&frame, &store.join("node_modules/@babel/code-frame"));
        link_dir(&odd_entry.join("is-odd"), &nm.join("is-odd"));
        // Every entry is linked from somewhere, as Bun writes it (an
        // unlinked one is an orphan, #599); the peer twin from a workspace
        // member's importer.
        std::fs::write(
            root.join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member_nm = root.join("packages/a/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        link_dir(&number_twin, &member_nm.join("is-number"));

        assert_store_copies_found(
            &root,
            &[
                "pkg:npm/@babel/code-frame@7.0.0",
                "pkg:npm/is-number@6.0.0",
                "pkg:npm/is-odd@3.0.1",
                "pkg:npm/to-regex-range@5.0.1",
            ],
            &[
                (
                    "pkg:npm/is-number@6.0.0",
                    vec![number.clone(), number_twin.clone()],
                ),
                ("pkg:npm/@babel/code-frame@7.0.0", vec![frame.clone()]),
                ("pkg:npm/to-regex-range@5.0.1", vec![hosted.clone()]),
                ("pkg:npm/is-odd@3.0.1", vec![nm.join("is-odd")]),
            ],
            &number,
            vec![number_twin.clone()],
        )
        .await;
    }

    /// #635: with Bun's global store (`[install] globalStore`, Bun >=
    /// 1.3.14) every `.bun/<entry>` is a link to
    /// `<cache>/links/<entry>-<hash>`, shared across projects. The project's
    /// transitive packages live only there, so the walks follow those links
    /// (reporting each copy under `.bun`, where apply then refuses it as
    /// shared), and still skip a `.bun` link to anything else.
    #[tokio::test]
    async fn test_bun_global_store_transitive_packages_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let tmp: PathBuf = dir.path().components().collect();
        let root = tmp.join("proj");
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        std::fs::create_dir_all(&store).unwrap();
        let links = tmp.join("bun-cache").join("links");
        let link_entry = |entry: &str, name: &str, version: &str| {
            let shared = links.join(format!("{entry}-6a490709ba3c5c8f"));
            write_pkg(&shared.join("node_modules").join(name), name, version);
            link_dir(&shared, &store.join(entry));
            store.join(entry).join("node_modules").join(name)
        };

        let odd = link_entry("is-odd@3.0.1", "is-odd", "3.0.1");
        let number = link_entry("is-number@6.0.0", "is-number", "6.0.0");
        let number_twin = link_entry("is-number@6.0.0+3c4e1d2a", "is-number", "6.0.0");
        let frame = link_entry("@babel+code-frame@7.0.0", "@babel/code-frame", "7.0.0");
        link_dir(&number, &odd.parent().unwrap().join("is-number"));
        link_dir(&odd, &nm.join("is-odd"));
        // Bun's hoist dir links every package (#599: an entry nothing
        // links is an orphan).
        let hoist_scope = store.join("node_modules/@babel");
        std::fs::create_dir_all(&hoist_scope).unwrap();
        link_dir(&frame, &hoist_scope.join("code-frame"));
        // A `.bun` link that is not into a global store entry.
        let elsewhere = tmp.join("elsewhere");
        write_pkg(
            &elsewhere.join("node_modules/left-pad"),
            "left-pad",
            "1.3.0",
        );
        link_dir(&elsewhere, &store.join("left-pad@1.3.0"));

        assert_store_copies_found(
            &root,
            &[
                "pkg:npm/@babel/code-frame@7.0.0",
                "pkg:npm/is-number@6.0.0",
                "pkg:npm/is-odd@3.0.1",
            ],
            &[
                (
                    "pkg:npm/is-number@6.0.0",
                    vec![number.clone(), number_twin.clone()],
                ),
                ("pkg:npm/@babel/code-frame@7.0.0", vec![frame.clone()]),
                ("pkg:npm/is-odd@3.0.1", vec![nm.join("is-odd")]),
                ("pkg:npm/left-pad@1.3.0", vec![]),
            ],
            &number,
            vec![number_twin.clone()],
        )
        .await;
    }

    /// A link at `link` to `target`, relative where the platform allows
    /// (Bun writes its `node_modules` links relative); a junction to the
    /// resolved target on Windows, or a symbolic link when that target is
    /// a file (see [`can_link_files`]).
    fn rel_link(target: &str, link: &Path) {
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        abs_link(
            &crate::utils::relpath::normalize_lexically_keeping_escapes(
                &link.parent().unwrap().join(target),
            ),
            link,
        );
    }

    /// #599 with #635: Bun's global store (`globalStore = true`) never
    /// prunes `.bun` either. The layout real Bun 1.3.14 and 1.4.2 write
    /// after member `a` goes from `{is-odd 3.0.1, left-pad 1.3.0}` to
    /// `{is-odd 3.0.1, is-number 7.0.0, left-pad 1.2.0}` with an in-place
    /// `bun install`: every `.bun` entry is an absolute link into
    /// `<cache>/links/<entry>-<hash>`, the member and hoist links are
    /// relative into `.bun`, and is-odd's cache entry links is-number
    /// 6.0.0 at its sibling cache dir, never back into `.bun`. The hoist
    /// names is-number 7.0.0, so 6.0.0 is reached only through the cache;
    /// the `left-pad@1.3.0` link is left behind with nothing reaching it.
    /// The walk follows the cache links: the transitive 6.0.0 stays live,
    /// and the orphan is dropped by the scan and the live-copy filter.
    #[tokio::test]
    async fn test_bun_global_store_orphaned_entries_are_not_live_copies() {
        let dir = tempfile::tempdir().unwrap();
        let tmp: PathBuf = dir.path().components().collect();
        let root = tmp.join("proj");
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let links = tmp.join("bun-cache").join("links");
        let link_entry = |entry: &str, hash: &str, name: &str, version: &str| {
            let shared = links.join(format!("{entry}-{hash}"));
            write_pkg(&shared.join("node_modules").join(name), name, version);
            link_dir(&shared, &store.join(entry));
            store.join(entry).join("node_modules").join(name)
        };
        let odd = link_entry("is-odd@3.0.1", "630ebdaa4b425d00", "is-odd", "3.0.1");
        let number6 = link_entry("is-number@6.0.0", "fe514fa0667977a7", "is-number", "6.0.0");
        let number7 = link_entry("is-number@7.0.0", "d7644ee3a163df00", "is-number", "7.0.0");
        let pad12 = link_entry("left-pad@1.2.0", "4791bc564980741c", "left-pad", "1.2.0");
        let pad13 = link_entry("left-pad@1.3.0", "6a490709ba3c5c8f", "left-pad", "1.3.0");
        rel_link(
            "../../is-number@6.0.0-fe514fa0667977a7/node_modules/is-number",
            &links.join("is-odd@3.0.1-630ebdaa4b425d00/node_modules/is-number"),
        );
        let member = root.join("packages/a");
        write_pkg(&member, "a", "1.0.0");
        for (name, entry) in [
            ("is-odd", "is-odd@3.0.1"),
            ("is-number", "is-number@7.0.0"),
            ("left-pad", "left-pad@1.2.0"),
        ] {
            rel_link(
                &format!("../{entry}/node_modules/{name}"),
                &store.join("node_modules").join(name),
            );
            rel_link(
                &format!("../../../node_modules/.bun/{entry}/node_modules/{name}"),
                &member.join("node_modules").join(name),
            );
        }

        let candidates = pnpm_shaped_store_candidates_sync(&store, StoreLayout::Bun);
        assert_eq!(candidates.len(), 5);
        let live = live_bun_store_entries_sync(&store, &candidates).unwrap();
        let mut live: Vec<String> = live
            .into_names(&candidates)
            .into_iter()
            .map(|e| e.into_string().unwrap())
            .collect();
        live.sort();
        assert_eq!(
            live,
            [
                "is-number@6.0.0",
                "is-number@7.0.0",
                "is-odd@3.0.1",
                "left-pad@1.2.0"
            ]
        );
        let scanned = scan_paths(&root).await;
        let purls: Vec<&str> = scanned.iter().map(|(p, _)| p.as_str()).collect();
        for purl in [
            "pkg:npm/is-number@6.0.0",
            "pkg:npm/is-number@7.0.0",
            "pkg:npm/is-odd@3.0.1",
            "pkg:npm/left-pad@1.2.0",
        ] {
            assert!(purls.contains(&purl), "{purl}: {scanned:?}");
        }
        assert!(!purls.contains(&"pkg:npm/left-pad@1.3.0"), "{scanned:?}");

        // vex's filter judges a copy by the `.bun` entry its path names.
        let mut copies = vec![
            number6.clone(),
            number7.clone(),
            pad13,
            pad12.clone(),
            odd.clone(),
        ];
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut copies])
            .await;
        assert_eq!(copies, vec![number6, number7, pad12, odd]);
    }

    /// #599 with #635: a cache entry linking a dependency at a global store
    /// entry this project's `.bun` does not link cannot be followed (what
    /// it reaches is unknown), so nothing is dropped.
    #[tokio::test]
    async fn test_bun_global_store_unknown_cache_entry_keeps_every_entry() {
        let dir = tempfile::tempdir().unwrap();
        let tmp: PathBuf = dir.path().components().collect();
        let root = tmp.join("proj");
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        std::fs::create_dir_all(&store).unwrap();
        let links = tmp.join("bun-cache").join("links");
        for (entry, hash, name) in [
            ("is-odd@3.0.1", "630ebdaa4b425d00", "is-odd"),
            ("is-number@6.0.0", "fe514fa0667977a7", "is-number"),
        ] {
            let shared = links.join(format!("{entry}-{hash}"));
            write_pkg(&shared.join("node_modules").join(name), name, "1.0.0");
            link_dir(&shared, &store.join(entry));
        }
        let foreign = links.join("x@1.0.0-0123456789abcdef/node_modules/x");
        write_pkg(&foreign, "x", "1.0.0");
        rel_link(
            "../../x@1.0.0-0123456789abcdef/node_modules/x",
            &links.join("is-odd@3.0.1-630ebdaa4b425d00/node_modules/x"),
        );
        rel_link(".bun/is-odd@3.0.1/node_modules/is-odd", &nm.join("is-odd"));

        let candidates = pnpm_shaped_store_candidates_sync(&store, StoreLayout::Bun);
        assert_eq!(candidates.len(), 2);
        assert!(live_bun_store_entries_sync(&store, &candidates).is_none());
    }

    /// #1197: pnpm 7–11 keep a removed (or upgraded-away) package's
    /// `.pnpm/<name>@<version>` entry for days, and pnpm 12 keeps an
    /// upgraded-away one until `pnpm prune`. The current lockfile pnpm
    /// writes beside the entries (`.pnpm/lock.yaml`) no longer lists it, so
    /// the scan skips it; a vendored entry it lists by its `version:` stays,
    /// as does every entry when there is no current lockfile. Restoring
    /// operations still reach the orphan.
    #[tokio::test]
    async fn test_pnpm_store_entries_the_current_lockfile_drops_are_not_scanned() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".pnpm");
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        let number = store.join("is-number@7.0.0/node_modules/is-number");
        write_pkg(&number, "is-number", "7.0.0");
        link_dir(&number, &nm.join("is-number"));
        let vendored =
            store.join("@s+lp@file+.socket+vendor+npm+u+s-lp-1.0.0.tgz/node_modules/@s/lp");
        write_pkg(&vendored, "@s/lp", "1.0.0");
        std::fs::create_dir_all(nm.join("@s")).unwrap();
        link_dir(&vendored, &nm.join("@s/lp"));
        // Orphans: a removed package, an upgraded-away version and a
        // vendored entry of the old version.
        let removed = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&removed, "left-pad", "1.3.0");
        let old = store.join("@s+lp@0.9.0/node_modules/@s/lp");
        write_pkg(&old, "@s/lp", "0.9.0");
        let old_vendored = store.join("ms@file+.socket+vendor+npm+v+ms-2.1.3.tgz/node_modules/ms");
        write_pkg(&old_vendored, "ms", "2.1.3");
        let ms = store.join("ms@2.1.2/node_modules/ms");
        write_pkg(&ms, "ms", "2.1.2");
        link_dir(&ms, &nm.join("ms"));

        let unfiltered = scan_paths(&root).await;
        for orphan in [&removed, &old, &old_vendored] {
            assert!(
                unfiltered.iter().any(|(_, path)| path == orphan),
                "no current lockfile, nothing dropped: {unfiltered:?}"
            );
        }

        std::fs::write(
            store.join("lock.yaml"),
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      \
             is-number:\n        specifier: 7.0.0\n        version: 7.0.0\n\npackages:\n\n  \
             '@s/lp@file:.socket/vendor/npm/u/s-lp-1.0.0.tgz':\n    resolution: {integrity: \
             sha512-x, tarball: file:.socket/vendor/npm/u/s-lp-1.0.0.tgz}\n    version: 1.0.0\n\n  \
             is-number@7.0.0:\n    resolution: {integrity: sha512-y}\n\n  \
             ms@2.1.2:\n    resolution: {integrity: sha512-z}\n\nsnapshots:\n\n  \
             '@s/lp@file:.socket/vendor/npm/u/s-lp-1.0.0.tgz': {}\n\n  is-number@7.0.0: {}\n\n  \
             ms@2.1.2: {}\n",
        )
        .unwrap();
        let scanned = scan_paths(&root).await;
        assert_eq!(
            scanned,
            vec![
                ("pkg:npm/@s/lp@1.0.0".to_string(), nm.join("@s/lp")),
                ("pkg:npm/is-number@7.0.0".to_string(), nm.join("is-number")),
                ("pkg:npm/ms@2.1.2".to_string(), nm.join("ms")),
            ]
        );

        // The pnpm 7 (v5.4) and pnpm 8 (v6.0) key grammars read the same.
        for packages in [
            "packages:\n\n  /is-number/7.0.0:\n    resolution: {integrity: sha512-y}\n\n  \
             /ms/2.1.2:\n    resolution: {integrity: sha512-z}\n\n  \
             file:.socket/vendor/npm/u/s-lp-1.0.0.tgz:\n    resolution: {integrity: sha512-x}\n    \
             name: '@s/lp'\n    version: 1.0.0\n",
            "packages:\n\n  /is-number@7.0.0:\n    resolution: {integrity: sha512-y}\n\n  \
             /ms@2.1.2:\n    resolution: {integrity: sha512-z}\n\n  \
             file:.socket/vendor/npm/u/s-lp-1.0.0.tgz:\n    resolution: {integrity: sha512-x}\n    \
             name: '@s/lp'\n    version: 1.0.0\n",
        ] {
            std::fs::write(
                store.join("lock.yaml"),
                format!("lockfileVersion: '6.0'\n\n{packages}"),
            )
            .unwrap();
            assert_eq!(scan_paths(&root).await, scanned, "{packages}");
        }

        // Restoring operations still reach the orphan.
        let purls = vec!["pkg:npm/left-pad@1.3.0".to_string()];
        let found = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
        assert_eq!(
            found
                .get("pkg:npm/left-pad@1.3.0")
                .map(|copies| copies.iter().map(|p| p.path.clone()).collect::<Vec<_>>()),
            Some(vec![removed.clone()])
        );
    }

    /// The record pnpm 12 leaves in `node_modules/.modules.yaml` for an
    /// install with the isolated linker.
    const PNPM_ISOLATED_RECORD: &str = r#"{"hoistedDependencies":{},"hoistPattern":["*"],"layoutVersion":5,"nodeLinker":"isolated","packageManager":"pnpm@12.25.1","publicHoistPattern":[],"virtualStoreDir":".pnpm","virtualStoreDirMaxLength":120}"#;

    /// A pnpm lock (lockfileVersion 9.0) whose importers are the root and
    /// `members`.
    fn pnpm_lock_of(members: &[&str]) -> String {
        let importers: String = std::iter::once(&".")
            .chain(members)
            .map(|importer| {
                format!(
                    "  {importer}:\n    dependencies:\n      dep:\n        specifier: 1.0.0\n        \
                     version: 1.0.0\n\n"
                )
            })
            .collect();
        format!(
            "lockfileVersion: '9.0'\n\nimporters:\n\n{importers}packages:\n\n  dep@1.0.0:\n    \
             resolution: {{integrity: sha512-x}}\n\nsnapshots:\n\n  dep@1.0.0: {{}}\n"
        )
    }

    /// What a pnpm install leaves below `root` besides the packages: the
    /// install record and the current lockfile, naming the root and
    /// `members` as importers. Returns `node_modules` and its store.
    fn pnpm_install(root: &Path, members: &[&str]) -> (PathBuf, PathBuf) {
        let nm = root.join("node_modules");
        let store = pnpm_install_into(&nm, members);
        (nm, store)
    }

    /// [`pnpm_install`] into the modules dir `nm`. Returns its store.
    fn pnpm_install_into(nm: &Path, members: &[&str]) -> PathBuf {
        let store = nm.join(".pnpm");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(nm.join(".modules.yaml"), PNPM_ISOLATED_RECORD).unwrap();
        std::fs::write(store.join("lock.yaml"), pnpm_lock_of(members)).unwrap();
        store
    }

    /// The package dir of `name@version` in the entry `entry` of `store`.
    /// Its `index.js` names the entry, so two entries of one version hold
    /// other bytes, as a leftover and the copy that replaced it do.
    fn pnpm_entry(store: &Path, entry: &str, name: &str, version: &str) -> PathBuf {
        let dir = store.join(entry).join("node_modules").join(name);
        write_pkg(&dir, name, version);
        std::fs::write(dir.join("index.js"), format!("// {entry}\n")).unwrap();
        dir
    }

    /// A fresh temp dir, its path, and a project directory two levels
    /// below it (`ws/app`), so that a test owns the directories above the
    /// project.
    fn pnpm_project_dir() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = tmp.path().components().collect();
        let root = base.join("ws/app");
        std::fs::create_dir_all(&root).unwrap();
        (tmp, base, root)
    }

    /// A link at `link` to the absolute path `target`, in a directory made
    /// for it: a symbolic link on Unix; on Windows a junction, or a
    /// symbolic link when `target` is a file (see [`can_link_files`]).
    /// Returns `link`.
    fn abs_link(target: &Path, link: &Path) -> PathBuf {
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        if target.is_file() {
            // A link keeps its target as written, and Windows takes no
            // `/` there.
            let target: PathBuf = unverbatim(target).components().collect();
            std::os::windows::fs::symlink_file(target, link).unwrap();
        } else {
            link_dir(target, link);
        }
        link.to_path_buf()
    }

    /// A symbolic link at `link` to the file at the relative path `target`,
    /// which need not be there (see [`can_link_files`]).
    fn file_link(target: &str, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        {
            // A link keeps its target as written, and Windows takes no
            // `/` there.
            let target: PathBuf = Path::new(target).components().collect();
            std::os::windows::fs::symlink_file(target, link).unwrap();
        }
    }

    /// What `vex`'s live-copy filter keeps of each list of `lists` (the
    /// copies of one package version each) for a crawl of the directory
    /// `scanned`, and the judgement it made.
    async fn judge_lists(
        scanned: &Path,
        lists: &[&[&PathBuf]],
    ) -> (Vec<Vec<PathBuf>>, LiveStoreEntries) {
        let mut lists: Vec<Vec<PathBuf>> = lists
            .iter()
            .map(|copies| copies.iter().map(|path| (*path).clone()).collect())
            .collect();
        // Nothing at the temp dir or above it is read, whatever the
        // machine keeps there: it stands in for the home directory.
        let mut live = LiveStoreEntries {
            home: Some(std::fs::canonicalize(std::env::temp_dir()).unwrap()),
            ..LiveStoreEntries::new(Some(scanned.to_path_buf()))
        };
        live.retain_live_copies(lists.iter_mut()).await;
        (lists, live)
    }

    /// An `assert_eq!` that goes on: a difference is added to `$failed`,
    /// so that one run of a table names every case that went wrong.
    macro_rules! expect_eq {
        ($failed:ident, $left:expr, $right:expr, $($arg:tt)+) => {{
            let (left, right) = (&$left, &$right);
            if left != right {
                $failed.push(format!("{}: {left:?} != {right:?}", format!($($arg)+)));
            }
        }};
    }

    /// [`judge_lists`] for the copies of one package version.
    async fn live_copies(scanned: &Path, copies: &[&PathBuf]) -> Vec<PathBuf> {
        judge_lists(scanned, &[copies]).await.0.remove(0)
    }

    /// The trees `live` read the links of that lie below `base`, sorted.
    fn swept_below(live: &LiveStoreEntries, base: &Path) -> Vec<PathBuf> {
        let base = std::fs::canonicalize(base).unwrap();
        let mut trees: Vec<PathBuf> = live
            .sweeps
            .keys()
            .filter(|tree| tree.starts_with(&base))
            .cloned()
            .collect();
        trees.sort();
        trees
    }

    /// The upstream copy a hosted scan leaves behind, below the project.
    const LEFTOVER: &str = "node_modules/.pnpm/minimist@1.2.2/node_modules/minimist";
    /// The entry of the registry of the patch of `minimist@1.2.2`.
    const ROUTED_ENTRY: &str = "minimist@socket-642d7f02+1.2.2";

    /// The store a hosted scan and the in-place `pnpm install` it asks for
    /// leave (real pnpm 12.25.1 and 11.29.0): the importer links the entry
    /// of the patch's registry, and the upstream `minimist@1.2.2` entry
    /// stays behind with nothing linking to it. Returns `node_modules`,
    /// the leftover copy and the linked one.
    fn pnpm_hosted_route_leftover(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let (nm, store) = pnpm_install(root, &[]);
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        assert_eq!(stale, root.join(LEFTOVER));
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        rel_link(
            &format!(".pnpm/{ROUTED_ENTRY}/node_modules/minimist"),
            &nm.join("minimist"),
        );
        (nm, stale, routed)
    }

    /// #2353: on pnpm 11.20 and later a hosted scan routes a patched
    /// release through the registry of its patch, so the in-place install
    /// writes `minimist@socket-<id>+1.2.2`, links the importer to it and
    /// leaves the upstream `minimist@1.2.2` entry behind (a one-package
    /// project has no hoist dir). The leftover is no installed copy for
    /// `vex`, whatever it holds, and the entry the importer links stays
    /// one; the resolver still finds the leftover, so rollback restores
    /// it, and the scan still lists the package once.
    #[tokio::test]
    async fn test_pnpm_store_entry_a_hosted_route_leaves_behind_is_not_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);

        assert_eq!(
            live_copies(&root, &[&nm.join("minimist"), &stale, &routed]).await,
            vec![nm.join("minimist"), routed.clone()]
        );
        assert_eq!(
            live_copies(&root, &[&stale, &routed]).await,
            vec![routed.clone()]
        );

        let purls = vec!["pkg:npm/minimist@1.2.2".to_string()];
        let found = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
        let mut copies: Vec<PathBuf> = found["pkg:npm/minimist@1.2.2"]
            .iter()
            .map(|copy| copy.path.clone())
            .collect();
        for copy in copies.clone() {
            copies.extend(
                find_store_peer_variant_copies(
                    crate::utils::repo_root::ReadScope::Workspace,
                    &copy,
                )
                .await,
            );
        }
        assert!(copies.contains(&stale), "{copies:?}");
        assert_eq!(
            scan_paths(&root).await,
            vec![("pkg:npm/minimist@1.2.2".to_string(), nm.join("minimist"))]
        );
    }

    /// #2353: a vendored scan re-keys the package to its `file:` tarball on
    /// every pnpm, so the in-place install links the importer to
    /// `minimist@file+.socket+vendor+npm+<uuid>+minimist-1.2.2.tgz` and
    /// leaves the upstream entry behind the same way.
    #[tokio::test]
    async fn test_pnpm_store_entry_a_vendored_tarball_leaves_behind_is_not_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, store) = pnpm_install(&root, &[]);
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let entry =
            "minimist@file+.socket+vendor+npm+642d7f02-ebc1-4ab0-99e2-07f5dd8463cb+minimist-1.2.2.tgz";
        let vendored = pnpm_entry(&store, entry, "minimist", "1.2.2");
        rel_link(
            &format!(".pnpm/{entry}/node_modules/minimist"),
            &nm.join("minimist"),
        );

        assert_eq!(
            live_copies(&root, &[&stale, &vendored, &nm.join("minimist")]).await,
            vec![vendored, nm.join("minimist")]
        );
    }

    /// #2353: a linked entry is an installed copy whatever its name. Before
    /// the in-place install the importer still links the upstream
    /// `minimist@1.2.2` entry, so that copy is the one `vex` must judge,
    /// and an entry of the patch's registry that nothing links (a later
    /// rollback's leftover) is the one left out.
    #[tokio::test]
    async fn test_pnpm_store_entry_the_importer_links_stays_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, store) = pnpm_install(&root, &[]);
        let upstream = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        rel_link(
            ".pnpm/minimist@1.2.2/node_modules/minimist",
            &nm.join("minimist"),
        );

        assert_eq!(
            live_copies(&root, &[&nm.join("minimist"), &upstream, &routed]).await,
            vec![nm.join("minimist"), upstream]
        );
    }

    /// The workspace real pnpm 12.25.1 leaves after a hosted scan and the
    /// in-place install: the root depends on `mkdirp`, member `a` on
    /// `minimist@1.2.2` and member `b` on `minimist@1.2.5` and on `a`.
    /// Each routed `minimist` entry is linked from one place only: 1.2.2
    /// from member `a` (and the hoist dir), 1.2.5 from member `b` alone,
    /// 0.0.8 from `mkdirp`'s entry alone. The three upstream entries are
    /// left behind. Returns the root's store, and the routed and the
    /// leftover copy of each version in that order.
    fn pnpm_workspace_route_leftovers(root: &Path) -> (PathBuf, [PathBuf; 3], [PathBuf; 3]) {
        let (nm, store) = pnpm_install(root, &["packages/a", "packages/b"]);
        let entry = |entry: &str, version: &str| pnpm_entry(&store, entry, "minimist", version);
        let routed = [
            entry("minimist@socket-642d7f02+1.2.2", "1.2.2"),
            entry("minimist@socket-a8b05a61+1.2.5", "1.2.5"),
            entry("minimist@socket-8cccd65b+0.0.8", "0.0.8"),
        ];
        let stale = [
            entry("minimist@1.2.2", "1.2.2"),
            entry("minimist@1.2.5", "1.2.5"),
            entry("minimist@0.0.8", "0.0.8"),
        ];
        pnpm_entry(&store, "mkdirp@0.5.1", "mkdirp", "0.5.1");
        rel_link(".pnpm/mkdirp@0.5.1/node_modules/mkdirp", &nm.join("mkdirp"));
        rel_link(
            "../../minimist@socket-8cccd65b+0.0.8/node_modules/minimist",
            &store.join("mkdirp@0.5.1/node_modules/minimist"),
        );
        let hoist = store.join("node_modules");
        rel_link(
            "../minimist@socket-642d7f02+1.2.2/node_modules/minimist",
            &hoist.join("minimist"),
        );
        for member in ["a", "b"] {
            write_pkg(&root.join("packages").join(member), member, "1.0.0");
            rel_link(&format!("../../../packages/{member}"), &hoist.join(member));
        }
        rel_link(
            "../../../node_modules/.pnpm/minimist@socket-642d7f02+1.2.2/node_modules/minimist",
            &root.join("packages/a/node_modules/minimist"),
        );
        rel_link(
            "../../../node_modules/.pnpm/minimist@socket-a8b05a61+1.2.5/node_modules/minimist",
            &root.join("packages/b/node_modules/minimist"),
        );
        rel_link("../../a", &root.join("packages/b/node_modules/a"));
        (store, routed, stale)
    }

    /// What the filter keeps of the leftover and the routed copy of each
    /// version of [`pnpm_workspace_route_leftovers`], one list a version.
    async fn live_route_pairs(
        scanned: &Path,
        routed: &[PathBuf; 3],
        stale: &[PathBuf; 3],
    ) -> Vec<Vec<PathBuf>> {
        let pairs: Vec<[&PathBuf; 2]> = stale.iter().zip(routed).map(|(s, r)| [s, r]).collect();
        let lists: Vec<&[&PathBuf]> = pairs.iter().map(|pair| pair.as_slice()).collect();
        judge_lists(scanned, &lists).await.0
    }

    /// #2353: in a workspace an entry may be linked from one member alone,
    /// or from another entry alone. Every link below the project is read,
    /// so the entry only member `b` links and the one only `mkdirp`'s
    /// entry links stay live, and the three upstream entries nothing links
    /// are left out. It makes no difference which of the two lockfiles
    /// names a member.
    #[tokio::test]
    async fn test_pnpm_store_entry_only_a_workspace_member_links_is_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (store, routed, stale) = pnpm_workspace_route_leftovers(&root);
        let kept: Vec<Vec<PathBuf>> = routed.iter().map(|copy| vec![copy.clone()]).collect();

        assert_eq!(live_route_pairs(&root, &routed, &stale).await, kept);

        std::fs::write(store.join("lock.yaml"), pnpm_lock_of(&["packages/a"])).unwrap();
        std::fs::write(
            root.join("pnpm-lock.yaml"),
            pnpm_lock_of(&["packages/a", "packages/b"]),
        )
        .unwrap();
        assert_eq!(live_route_pairs(&root, &routed, &stale).await, kept);
    }

    /// #2353: a transitive dependency has no link but the one in its
    /// dependent's entry. `minimist@socket-8cccd65b+0.0.8` is reached only
    /// through `mkdirp@0.5.1/node_modules/minimist`, and stays live for as
    /// long as that entry is. Once nothing links `mkdirp`'s entry either,
    /// no copy of `minimist@0.0.8` is linked: an entry is left out only
    /// beside a linked one of its version, so both are judged as before.
    #[tokio::test]
    async fn test_pnpm_store_entry_only_a_live_entry_links_is_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (_, routed, stale) = pnpm_workspace_route_leftovers(&root);
        let [_, _, transitive] = &routed;
        let [_, _, stale_transitive] = &stale;

        assert_eq!(
            live_copies(&root, &[stale_transitive, transitive]).await,
            vec![transitive.clone()]
        );

        unlink(&root.join("node_modules/mkdirp"));
        assert_eq!(
            live_copies(&root, &[stale_transitive, transitive]).await,
            vec![stale_transitive.clone(), transitive.clone()]
        );
    }

    /// #2353: a `node_modules` that no lockfile names still loads what it
    /// links. Member `b` (on `mkdirp@0.5.1`) left the workspace, and member
    /// `a`'s `minimist@0.0.8` was installed again from the registry of its
    /// patch (real pnpm 11.27.0): `a` and the hoist dir link the routed
    /// entry, and neither lockfile names `packages/b`. Yet
    /// `packages/b/node_modules/mkdirp` still links `mkdirp@0.5.1`, whose
    /// `minimist` link still points at the upstream entry, and node run
    /// from `packages/b` loads that copy. It stays live for as long as
    /// that link is there; without it, the upstream entry is left out.
    #[tokio::test]
    async fn test_pnpm_store_entry_a_former_member_reaches_is_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (_, store) = pnpm_install(&root, &["packages/a"]);
        std::fs::write(root.join("pnpm-lock.yaml"), pnpm_lock_of(&["packages/a"])).unwrap();
        let upstream = pnpm_entry(&store, "minimist@0.0.8", "minimist", "0.0.8");
        let routed = pnpm_entry(
            &store,
            "minimist@socket-8cccd65b+0.0.8",
            "minimist",
            "0.0.8",
        );
        pnpm_entry(&store, "mkdirp@0.5.1", "mkdirp", "0.5.1");
        rel_link(
            "../../minimist@0.0.8/node_modules/minimist",
            &store.join("mkdirp@0.5.1/node_modules/minimist"),
        );
        rel_link(
            "../minimist@socket-8cccd65b+0.0.8/node_modules/minimist",
            &store.join("node_modules/minimist"),
        );
        for member in ["a", "b"] {
            write_pkg(&root.join("packages").join(member), member, "1.0.0");
        }
        rel_link(
            "../../../node_modules/.pnpm/minimist@socket-8cccd65b+0.0.8/node_modules/minimist",
            &root.join("packages/a/node_modules/minimist"),
        );
        rel_link(
            "../../../node_modules/.pnpm/mkdirp@0.5.1/node_modules/mkdirp",
            &root.join("packages/b/node_modules/mkdirp"),
        );

        // Named by their store paths: no copy's own path leads to an entry.
        assert_eq!(
            live_copies(&root, &[&upstream, &routed]).await,
            vec![upstream.clone(), routed.clone()]
        );

        std::fs::remove_dir_all(root.join("packages/b/node_modules")).unwrap();
        assert_eq!(
            live_copies(&root, &[&upstream, &routed]).await,
            vec![routed]
        );
    }

    /// #2353: when the patched package is a peer dependency of another
    /// package, a hosted scan gives the dependent a new entry as well, and
    /// the dependent's old entry keeps its link to the old `minimist` entry
    /// (real pnpm 12.25.1 and 11.29.0). Neither old entry is linked from
    /// outside the store's entries, so both are left out: a link inside an
    /// entry nothing reaches keeps nothing. One link to the old dependent
    /// from outside brings both back.
    #[tokio::test]
    async fn test_pnpm_store_entries_only_each_other_links_are_not_live_copies() {
        const OLD: &str = "needs-minimist@file+needs-minimist-1.0.0.tgz_minimist@1.2.2";
        const NEW: &str =
            "needs-minimist@file+needs-minimist-1.0.0.tgz_minimist@socket-642d7f02+1.2.2";
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);
        let store = nm.join(".pnpm");
        let dependent = |entry: &str, peer_entry: &str| {
            let dir = pnpm_entry(&store, entry, "needs-minimist", "1.0.0");
            rel_link(
                &format!("../../{peer_entry}/node_modules/minimist"),
                &store.join(entry).join("node_modules/minimist"),
            );
            dir
        };
        let old_dependent = dependent(OLD, "minimist@1.2.2");
        let new_dependent = dependent(NEW, ROUTED_ENTRY);
        rel_link(
            &format!(".pnpm/{NEW}/node_modules/needs-minimist"),
            &nm.join("needs-minimist"),
        );
        let lists: [&[&PathBuf]; 2] = [&[&stale, &routed], &[&old_dependent, &new_dependent]];

        assert_eq!(
            judge_lists(&root, &lists).await.0,
            vec![vec![routed.clone()], vec![new_dependent.clone()]]
        );

        abs_link(
            &old_dependent,
            &root.join("tools/node_modules/needs-minimist"),
        );
        assert_eq!(
            judge_lists(&root, &lists).await.0,
            vec![vec![stale, routed], vec![old_dependent, new_dependent]]
        );
    }

    /// #2353: every link there is counts, wherever it sits and whatever it
    /// points at inside the entry: node, or any other loader, started from
    /// that path loads the leftover copy. Each case adds one link to the
    /// store of [`pnpm_hosted_route_leftover`], whose leftover is left out
    /// as it stands, and the leftover is a live copy for as long as that
    /// link is there.
    #[tokio::test]
    async fn test_pnpm_store_entry_any_link_reaches_is_a_live_copy() {
        // Adds the link; returns the path that takes it away again.
        type AddLink = Box<dyn Fn(&Path) -> PathBuf>;
        let to_the_package = |at: &'static str| -> AddLink {
            Box::new(move |root: &Path| abs_link(&root.join(LEFTOVER), &root.join(at)))
        };
        let cases: Vec<(&str, AddLink)> = vec![
            ("vendor/", to_the_package("vendor/x")),
            ("dist/", to_the_package("dist/x")),
            ("build/", to_the_package("build/x")),
            ("a hidden directory", to_the_package(".cache/tool/x")),
            (
                "a former member's node_modules",
                to_the_package("packages/gone/node_modules/minimist"),
            ),
            (
                "the hoist directory",
                to_the_package("node_modules/.pnpm/node_modules/minimist"),
            ),
            ("a scoped link", to_the_package("node_modules/@s/pkg")),
            (
                "a real package's node_modules in a live entry",
                Box::new(|root: &Path| {
                    let nested = format!(
                        "node_modules/.pnpm/{ROUTED_ENTRY}/node_modules/minimist/node_modules/old"
                    );
                    abs_link(&root.join(LEFTOVER), &root.join(nested))
                }),
            ),
            (
                "a real package's node_modules in a member",
                Box::new(|root: &Path| {
                    std::fs::write(
                        root.join("node_modules/.pnpm/lock.yaml"),
                        pnpm_lock_of(&["packages/a"]),
                    )
                    .unwrap();
                    let real = root.join("packages/a/node_modules/real");
                    write_pkg(&real, "real", "1.0.0");
                    abs_link(&root.join(LEFTOVER), &real.join("node_modules/minimist"))
                }),
            ),
            (
                "a nested project's node_modules",
                Box::new(|root: &Path| {
                    let (nm, _) = pnpm_install(&root.join("apps/web"), &[]);
                    abs_link(&root.join(LEFTOVER), &nm.join("minimist"))
                }),
            ),
            (
                "a link that is a child of the store",
                Box::new(|root: &Path| {
                    let store = root.join("node_modules/.pnpm");
                    abs_link(&store.join("minimist@1.2.2"), &store.join("alias"))
                }),
            ),
            // Node loads what a link leads to from where it really is: a
            // directory outside the project is read like the project, and
            // so is each `node_modules` above it, or above a file outside.
            // Windows does not read what such a link leads to, and keeps
            // every entry for as long as the link is there.
            (
                "a link to a directory outside the project that links the leftover",
                Box::new(|root: &Path| {
                    let shared = root.parent().unwrap().join("shared");
                    abs_link(&root.join(LEFTOVER), &shared.join("node_modules/minimist"));
                    abs_link(&shared, &root.join("tools/shared"))
                }),
            ),
            (
                "a link to a directory below the node_modules of one outside the project",
                Box::new(|root: &Path| {
                    let shared = root.parent().unwrap().join("shared");
                    abs_link(&root.join(LEFTOVER), &shared.join("node_modules/@s/mini"));
                    std::fs::create_dir_all(shared.join("lib/deep")).unwrap();
                    abs_link(&shared.join("lib/deep"), &root.join("tools/deep"))
                }),
            ),
            (
                "a directory outside the project whose node_modules is a link into the leftover",
                Box::new(|root: &Path| {
                    let shared = root.parent().unwrap().join("shared");
                    std::fs::create_dir_all(shared.join("lib")).unwrap();
                    abs_link(
                        root.join(LEFTOVER).parent().unwrap(),
                        &shared.join("node_modules"),
                    );
                    abs_link(&shared.join("lib"), &root.join("tools/lib"))
                }),
            ),
            (
                "a chain of two directories outside the project",
                Box::new(|root: &Path| {
                    let (x, y) = (
                        root.parent().unwrap().join("x"),
                        root.parent().unwrap().join("y"),
                    );
                    abs_link(&root.join(LEFTOVER), &y.join("vendor/minimist"));
                    abs_link(&y, &x.join("deps/y"));
                    abs_link(&x, &root.join("tools/x"))
                }),
            ),
            (
                "a link to the entry's node_modules",
                Box::new(|root: &Path| {
                    abs_link(
                        root.join(LEFTOVER).parent().unwrap(),
                        &root.join("vendor/modules"),
                    )
                }),
            ),
            (
                "a chain of two links, the second outside the project",
                Box::new(|root: &Path| {
                    let hop = root.ancestors().nth(2).unwrap().join("hop");
                    abs_link(&root.join(LEFTOVER), &hop);
                    abs_link(&hop, &root.join("tools/x"))
                }),
            ),
            (
                "a chain through the link of an entry nothing reaches",
                Box::new(|root: &Path| {
                    let store = root.join("node_modules/.pnpm");
                    pnpm_entry(&store, "dep@0.9.0", "dep", "0.9.0");
                    let inner = store.join("dep@0.9.0/node_modules/minimist");
                    rel_link("../../minimist@1.2.2/node_modules/minimist", &inner);
                    abs_link(&inner, &root.join("vendor/x"))
                }),
            ),
        ];
        let mut cases = cases;
        if can_link_files() {
            let to_a_file: Vec<(&str, AddLink)> = vec![
                // Node loads a linked file from where it is: beside the
                // `node_modules` of a member that left the workspace, which is
                // not read, so every entry is kept while the link is there.
                (
                    "a link to a file of a former member outside the project",
                    Box::new(|root: &Path| {
                        let shared = root.parent().unwrap().join("shared");
                        abs_link(&root.join(LEFTOVER), &shared.join("node_modules/minimist"));
                        std::fs::write(shared.join("gen.js"), "").unwrap();
                        abs_link(&shared.join("gen.js"), &root.join("scripts/gen.js"))
                    }),
                ),
                (
                    "a link to a file two directories below a former member's scoped link",
                    Box::new(|root: &Path| {
                        let shared = root.parent().unwrap().join("shared");
                        abs_link(&root.join(LEFTOVER), &shared.join("node_modules/@s/mini"));
                        std::fs::create_dir_all(shared.join("lib/deep")).unwrap();
                        std::fs::write(shared.join("lib/deep/gen.js"), "").unwrap();
                        abs_link(
                            &shared.join("lib/deep/gen.js"),
                            &root.join("scripts/gen.js"),
                        )
                    }),
                ),
                (
                    "a link to a file beside a node_modules that is a link into the entry",
                    Box::new(|root: &Path| {
                        let shared = root.parent().unwrap().join("shared");
                        abs_link(
                            root.join(LEFTOVER).parent().unwrap(),
                            &shared.join("node_modules"),
                        );
                        std::fs::write(shared.join("gen.js"), "").unwrap();
                        abs_link(&shared.join("gen.js"), &root.join("scripts/gen.js"))
                    }),
                ),
                (
                    "a link to a file of the package",
                    Box::new(|root: &Path| {
                        abs_link(
                            &root.join(LEFTOVER).join("package.json"),
                            &root.join("vendor/minimist.json"),
                        )
                    }),
                ),
            ];
            cases.extend(to_a_file);
        }
        let mut failed = Vec::new();
        for (case, add_link) in cases {
            let (_tmp, _, root) = pnpm_project_dir();
            let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
            let copies = [&stale, &routed];
            expect_eq!(
                failed,
                live_copies(&root, &copies).await,
                vec![routed.clone()],
                "{case}: before the link"
            );
            let link = add_link(&root);
            expect_eq!(
                failed,
                live_copies(&root, &copies).await,
                vec![stale.clone(), routed.clone()],
                "{case}"
            );
            // The link kept it, not a store that could no longer be judged.
            unlink(&link);
            expect_eq!(
                failed,
                live_copies(&root, &copies).await,
                vec![routed.clone()],
                "{case}: without the link"
            );
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// #2353: a link may spell an entry in another case than the store
    /// lists it. On a file system that folds case the link resolves, and
    /// the entry is a live copy (`canonicalize` gives the listed spelling
    /// back on macOS; where it does not, the entry cannot be named and
    /// every entry is kept). Where case is kept, the link leads nowhere.
    #[tokio::test]
    async fn test_pnpm_store_entry_a_link_in_another_case_reaches_is_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
        let link = root.join("vendor/x");
        rel_link(
            "../node_modules/.PNPM/Minimist@1.2.2/node_modules/minimist",
            &link,
        );
        let kept = live_copies(&root, &[&stale, &routed]).await;
        if link.join("package.json").is_file() {
            assert_eq!(kept, vec![stale, routed], "the file system folds case");
        } else {
            assert_eq!(kept, vec![routed], "the link leads nowhere");
        }
    }

    /// #2353: what does not reach the leftover entry does not keep it, and
    /// does not stop the store from being judged. Each case changes one
    /// thing about the store of [`pnpm_hosted_route_leftover`], and the
    /// leftover is left out all the same.
    #[tokio::test]
    async fn test_pnpm_store_entry_no_link_reaches_from_outside_is_not_a_live_copy() {
        type Change = Box<dyn Fn(&Path)>;
        let member = |key: &'static str, dir: &'static str, wanted: bool| -> Change {
            Box::new(move |root: &Path| {
                write_pkg(&root.join(dir), "member", "1.0.0");
                let lock = if wanted {
                    root.join("pnpm-lock.yaml")
                } else {
                    root.join("node_modules/.pnpm/lock.yaml")
                };
                std::fs::write(lock, pnpm_lock_of(&[key])).unwrap();
            })
        };
        let real_dir = |at: &'static str, name: &'static str| -> Change {
            Box::new(move |root: &Path| write_pkg(&root.join(at), name, "1.3.0"))
        };
        let cases: Vec<(&str, Change)> = vec![
            (
                "a link inside an entry nothing reaches",
                Box::new(|root: &Path| {
                    let store = root.join("node_modules/.pnpm");
                    pnpm_entry(&store, "dep@0.9.0", "dep", "0.9.0");
                    rel_link(
                        "../../minimist@1.2.2/node_modules/minimist",
                        &store.join("dep@0.9.0/node_modules/minimist"),
                    );
                }),
            ),
            (
                "links inside the leftover entry to itself",
                Box::new(|root: &Path| {
                    let package = root.join(LEFTOVER);
                    rel_link(".", &package.join("self"));
                    rel_link("../..", &package.join("node_modules/up"));
                }),
            ),
            (
                "a link to a directory inside the project",
                Box::new(|root: &Path| {
                    abs_link(root, &root.join("packages/a/node_modules/root"));
                    abs_link(&root.join("node_modules"), &root.join("vendor/modules"));
                }),
            ),
            (
                "a package as a real directory of the importer",
                real_dir("node_modules/left-pad", "left-pad"),
            ),
            (
                "a package as a real directory of an importer's scope",
                real_dir("node_modules/@s/lp", "@s/lp"),
            ),
            (
                "a linked entry whose node_modules is a link",
                Box::new(|root: &Path| {
                    let entry = root.join("node_modules/.pnpm").join(ROUTED_ENTRY);
                    std::fs::rename(entry.join("node_modules"), entry.join("moved")).unwrap();
                    rel_link("moved", &entry.join("node_modules"));
                }),
            ),
            (
                "a member the lockfile in the store names",
                member("packages/a", "packages/a", false),
            ),
            (
                "a member pnpm-lock.yaml names",
                member("packages/a", "packages/a", true),
            ),
            (
                "a member under a key in single quotes",
                member("'@apps/vendor/web'", "@apps/vendor/web", false),
            ),
            (
                "a member under a key in double quotes",
                member("\"@apps/vendor/web\"", "@apps/vendor/web", true),
            ),
            (
                "a member that is a link to a directory inside the project",
                Box::new(|root: &Path| {
                    write_pkg(&root.join("real/member"), "member", "1.0.0");
                    abs_link(&root.join("real/member"), &root.join("packages/linked"));
                    std::fs::write(
                        root.join("node_modules/.pnpm/lock.yaml"),
                        pnpm_lock_of(&["packages/linked"]),
                    )
                    .unwrap();
                }),
            ),
            // Nothing above the scanned directory is read: pnpm writes no
            // link there into a store below it.
            (
                "a link in the node_modules of a directory above the project",
                Box::new(|root: &Path| {
                    let above = root.parent().unwrap().join("node_modules");
                    abs_link(&root.join(LEFTOVER), &above.join("@up/minimist"));
                    abs_link(root.parent().unwrap(), &above.join("out"));
                    std::fs::create_dir_all(above.join("private")).unwrap();
                }),
            ),
        ];
        let mut cases = cases;
        if can_link_files() {
            cases.push((
                "a link inside the leftover entry to a file of it",
                Box::new(|root: &Path| {
                    rel_link(
                        "../minimist/package.json",
                        &root.join(LEFTOVER).join("../.bin/minimist"),
                    );
                }),
            ));
        }
        // Opening a pipe nothing writes to never returns.
        #[cfg(unix)]
        cases.push((
            "a link to a named pipe",
            Box::new(|root: &Path| {
                let pipe = root.join("run/pipe");
                std::fs::create_dir_all(pipe.parent().unwrap()).unwrap();
                mkfifo(&pipe);
                abs_link(&pipe, &root.join("tools/own"));
            }),
        ));
        // A link to a file outside the project, with no `node_modules` in
        // a directory above the file: a file named so, and a link named
        // so whose target is not there, are none.
        if can_link_files() {
            cases.push((
                "a link to a file outside the project",
                Box::new(|root: &Path| {
                    let outside = root.ancestors().nth(2).unwrap().join("elsewhere");
                    std::fs::create_dir_all(outside.join("deep")).unwrap();
                    std::fs::write(outside.join("deep/file"), "").unwrap();
                    abs_link(&outside.join("deep/file"), &root.join("tools/file"));
                    std::fs::write(outside.join("node_modules"), "").unwrap();
                    rel_link("nowhere", &outside.join("deep/node_modules"));
                }),
            ));
        }
        #[cfg(unix)]
        cases.push((
            "a link to a named pipe outside the project",
            Box::new(|root: &Path| {
                let pipe = root.ancestors().nth(2).unwrap().join("pipe");
                mkfifo(&pipe);
                abs_link(&pipe, &root.join("tools/ctl"));
            }),
        ));
        // What a link leads to outside the project is read, and links
        // nothing of the store: a file with a `node_modules` above it,
        // in a directory that another link leads to, and directories
        // that link each other and the project. Not on Windows, which
        // does not read them and keeps every entry (see
        // `test_pnpm_store_that_cannot_be_judged_keeps_every_entry`).
        #[cfg(not(windows))]
        {
            // A file that a link leads to is judged once every directory is
            // read: this one lies in a directory another link leads to, which
            // is found after it.
            cases.push((
                "a link to a file in a directory outside the project that is read",
                Box::new(|root: &Path| {
                    let out = root.parent().unwrap().join("out");
                    write_pkg(&out.join("node_modules/real"), "real", "1.0.0");
                    std::fs::create_dir_all(out.join("lib")).unwrap();
                    std::fs::write(out.join("lib/gen.js"), "").unwrap();
                    abs_link(&out.join("lib/gen.js"), &root.join("a-file.js"));
                    abs_link(&out, &root.join("z-dir"));
                }),
            ));
            cases.push((
                "links to directories outside the project",
                Box::new(|root: &Path| {
                    let (x, y) = (
                        root.parent().unwrap().join("x"),
                        root.parent().unwrap().join("y"),
                    );
                    write_pkg(&y.join("node_modules/real"), "real", "1.0.0");
                    abs_link(&y, &x.join("deps/y"));
                    abs_link(&x, &y.join("deps/x"));
                    abs_link(root, &y.join("app"));
                    abs_link(&x, &root.join("node_modules/linked"));
                    abs_link(&x.join("deps"), &root.join("bazel-bin"));
                }),
            ));
        }
        // The links that lead nowhere, last: a platform that cannot make
        // one ends the table there.
        let nowhere: Vec<(&str, Change)> = vec![
            (
                "a link whose target is not there",
                Box::new(|root: &Path| {
                    abs_link(&root.join(LEFTOVER).join("gone"), &root.join("vendor/x"));
                    rel_link("nowhere", &root.join("dist/x"));
                }),
            ),
            (
                "a link that loops",
                Box::new(|root: &Path| rel_link("loop", &root.join("vendor/loop"))),
            ),
            (
                "a link through a file",
                Box::new(|root: &Path| {
                    std::fs::write(root.join("file"), "").unwrap();
                    rel_link("../file/child", &root.join("vendor/x"));
                }),
            ),
        ];
        cases.extend(nowhere);
        let mut failed = Vec::new();
        for (case, change) in cases {
            let (_tmp, _, root) = pnpm_project_dir();
            let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
            change(&root);
            expect_eq!(
                failed,
                live_copies(&root, &[&stale, &routed]).await,
                vec![routed],
                "{case}"
            );
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// A named pipe at `path`, which nothing writes to.
    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo {path:?}");
    }

    /// #2353: node looks up the packages of a file in the `node_modules`
    /// of each directory above it, so a link to a file outside the project
    /// keeps every entry when one is there: up to the home directory,
    /// which is not looked at, nor is anything above it. A file or a
    /// dangling link named `node_modules` is none.
    #[test]
    fn test_pnpm_store_link_to_a_file_outside_is_judged_by_the_node_modules_above_it() {
        if !can_link_files() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = tmp.path().components().collect();
        let home = base.join("home");
        let root = home.join("projects/app");
        std::fs::create_dir_all(&root).unwrap();
        let (nm, _, _) = pnpm_hosted_route_leftover(&root);
        let store = nm.join(".pnpm");
        let file = home.join("projects/shared/lib/gen.js");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "").unwrap();
        abs_link(&file, &root.join("scripts/gen.js"));
        // The home directory as the temp dir spells it, and as the real
        // path of a link does: macOS reaches the temp dir through a link,
        // and Windows may name it by a short name, without `\\?\`.
        let spelled_home = home;
        let base = std::fs::canonicalize(&base).unwrap();
        let home = base.join("home");
        let judged = |home: &Path| {
            live_pnpm_store_entries_under_sync(
                &store,
                &root,
                Some(home),
                LINK_SWEEP_BUDGET,
                &mut HashMap::new(),
            )
            .is_some()
        };

        assert!(judged(&home));
        std::fs::write(home.join("projects/shared/lib/node_modules"), "").unwrap();
        rel_link("nowhere", &home.join("projects/shared/node_modules"));
        std::fs::create_dir_all(home.join("node_modules")).unwrap();
        std::fs::create_dir_all(base.join("node_modules")).unwrap();
        assert!(judged(&home), "not in the home directory");
        assert!(
            judged(&spelled_home),
            "the home directory by another spelling of its path"
        );
        assert!(
            !judged(&base.join("elsewhere")),
            "with the home directory elsewhere"
        );
        std::fs::create_dir_all(home.join("projects/node_modules")).unwrap();
        assert!(!judged(&home), "below the home directory");
    }

    /// #2353: what a link leads to outside the project is read up to the
    /// home directory. A `node_modules` there or above it is not looked
    /// at, and a link to the home directory, or to one above it, leaves the
    /// answer unknown. A `node_modules` that is a link itself is followed
    /// like any other link.
    #[cfg(unix)]
    #[test]
    fn test_pnpm_store_links_outside_are_read_below_the_home_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let root = home.join("projects/app");
        std::fs::create_dir_all(&root).unwrap();
        let (nm, _, _) = pnpm_hosted_route_leftover(&root);
        let store = nm.join(".pnpm");
        let outside = home.join("projects/shared/lib");
        std::fs::create_dir_all(&outside).unwrap();
        abs_link(&outside, &root.join("tools/lib"));
        let leftover = OsString::from("minimist@1.2.2");
        let live = |home: &Path| {
            live_pnpm_store_entries_under_sync(
                &store,
                &root,
                Some(home),
                LINK_SWEEP_BUDGET,
                &mut HashMap::new(),
            )
        };
        let reaches_leftover =
            |home: &Path| live(home).expect("the store is judged").contains(&leftover);

        // In the home directory itself, and above it: not looked at.
        abs_link(&root.join(LEFTOVER), &home.join("node_modules/minimist"));
        abs_link(&root.join(LEFTOVER), &base.join("node_modules/minimist"));
        assert!(!reaches_leftover(&home));
        assert!(
            reaches_leftover(&base.join("elsewhere")),
            "with another home"
        );
        // Below the home directory: read.
        let below = abs_link(
            &root.join(LEFTOVER),
            &home.join("projects/node_modules/minimist"),
        );
        assert!(reaches_leftover(&home));
        std::fs::remove_file(below).unwrap();
        std::fs::remove_dir(home.join("projects/node_modules")).unwrap();
        assert!(!reaches_leftover(&home));

        // A `node_modules` above the directory that is a link: what it
        // leads to is read, and the `node_modules` above that as well.
        let real = home.join("real/deps/nm");
        std::fs::create_dir_all(&real).unwrap();
        let linked = abs_link(&real, &home.join("projects/shared/node_modules"));
        assert!(!reaches_leftover(&home));
        let behind = abs_link(
            &root.join(LEFTOVER),
            &home.join("real/node_modules/minimist"),
        );
        assert!(reaches_leftover(&home));
        std::fs::remove_file(behind).unwrap();
        std::fs::remove_file(linked).unwrap();

        // A link to the home directory, or to a directory above it.
        for (name, target) in [("home", &home), ("above", &base)] {
            let link = abs_link(target, &root.join("tools").join(name));
            assert!(live(&home).is_none(), "{name}");
            std::fs::remove_file(link).unwrap();
        }
        assert!(!reaches_leftover(&home));

        // The home directory by another spelling of its path is the home
        // directory still: macOS reaches the data volume under
        // `/System/Volumes/Data` as well, and `canonicalize` keeps that
        // spelling. Only where the temp dir is on that volume.
        #[cfg(target_os = "macos")]
        {
            let spelled = Path::new("/System/Volumes/Data").join(home.strip_prefix("/").unwrap());
            if spelled.is_dir() {
                let link = abs_link(&spelled, &root.join("tools/home"));
                assert!(live(&home).is_none(), "a link to the home directory");
                std::fs::remove_file(link).unwrap();
                // The `node_modules` in it still links the leftover.
                let link = abs_link(
                    &spelled.join("projects/shared/lib"),
                    &root.join("tools/spelled"),
                );
                assert!(!reaches_leftover(&home), "a directory below it");
                std::fs::remove_file(link).unwrap();
            }
        }

        // The home rule holds above the scanned directory, not at it: a
        // project whose root is the home directory is judged.
        let at_home = home.join("app");
        std::fs::create_dir_all(&at_home).unwrap();
        std::fs::write(
            at_home.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nmodulesDir: sub/node_modules\n",
        )
        .unwrap();
        let nested = pnpm_install_into(&at_home.join("sub/node_modules"), &["packages/a"]);
        pnpm_entry(&nested, "minimist@1.2.2", "minimist", "1.2.2");
        let nested_routed = pnpm_entry(&nested, ROUTED_ENTRY, "minimist", "1.2.2");
        write_pkg(&at_home.join("packages/a"), "a", "1.0.0");
        abs_link(
            &nested_routed,
            &at_home.join("packages/a/sub/node_modules/minimist"),
        );
        let judged = live_pnpm_store_entries_under_sync(
            &nested,
            &at_home,
            Some(&at_home),
            LINK_SWEEP_BUDGET,
            &mut HashMap::new(),
        )
        .expect("a root at the home directory is judged");
        assert!(!judged.contains(&leftover) && judged.len() == 1);
    }

    /// #2353: one budget holds for the project and what its links lead
    /// to, and a directory is read once however many links lead into it
    /// and in whatever order: the links of Bazel's `bazel-bin`,
    /// `bazel-out` and `bazel-<name>` lead to directories inside each
    /// other, and a link may lead to a directory above the project.
    #[cfg(unix)]
    #[test]
    fn test_pnpm_store_links_outside_are_read_once_within_one_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("ws/app");
        std::fs::create_dir_all(&root).unwrap();
        let (nm, _, _) = pnpm_hosted_route_leftover(&root);
        let store = nm.join(".pnpm");
        let out = base.join("out/execroot");
        std::fs::create_dir_all(out.join("bazel-out/cfg/bin/pkg")).unwrap();
        std::fs::create_dir_all(out.join("bazel-out/cfg/testlogs")).unwrap();
        let live = |budget: usize| {
            live_pnpm_store_entries_under_sync(
                &store,
                &root,
                Some(&base),
                budget,
                &mut HashMap::new(),
            )
        };
        let cost = |tree: &Path| {
            sweep_tree_sync(tree, LINK_SWEEP_BUDGET, &HashSet::new())
                .ok()
                .unwrap()
                .cost
        };
        let project = cost(&root);
        assert!(live(project).is_some() && live(project - 1).is_none());

        // The innermost directory first, then two that hold it: each is
        // read once, so the whole comes to the project (with its three
        // new links) and the output tree.
        abs_link(&out.join("bazel-out/cfg/bin"), &root.join("bazel-bin"));
        abs_link(&out.join("bazel-out"), &root.join("bazel-out"));
        abs_link(&out, &root.join("bazel-ws"));
        // A `node_modules` is looked for in the four directories above
        // them (`cfg`, `bazel-out`, `execroot`, `out`), once each.
        let whole = project + 3 + cost(&out) + 4;
        assert!(live(whole).is_some());
        assert!(live(whole - 1).is_none());

        // A link back to the project, and one to the directory above it,
        // read nothing twice either: only `ws` itself is new.
        abs_link(&root, &out.join("app"));
        abs_link(root.parent().unwrap(), &root.join("up"));
        assert!(live(whole + 2 + 1).is_some());
        assert!(live(whole + 2).is_none());
    }

    /// #2353: a pnpm store is judged for a package version only when its
    /// copies sit in two or more entries of the store, which is what an
    /// in-place install that changed the package's source leaves. A
    /// removed package and an upgraded-away version (#1197) hold their
    /// version in one entry: each is kept though nothing links it, and
    /// the project is not read for them. Where one version does sit in
    /// two entries, the others are still kept as they are.
    #[tokio::test]
    async fn test_pnpm_store_is_judged_only_for_a_version_in_two_of_its_entries() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, store) = pnpm_install(&root, &[]);
        let linked = pnpm_entry(&store, "is-number@7.0.0", "is-number", "7.0.0");
        let link = nm.join("is-number");
        rel_link(".pnpm/is-number@7.0.0/node_modules/is-number", &link);
        let removed = pnpm_entry(&store, "left-pad@1.3.0", "left-pad", "1.3.0");
        let upgraded = pnpm_entry(&store, "is-number@6.0.0", "is-number", "6.0.0");

        let lists: [&[&PathBuf]; 3] = [&[&removed], &[&upgraded], &[&linked, &link]];
        let (kept, live) = judge_lists(&root, &lists).await;
        assert_eq!(
            kept,
            vec![
                vec![removed.clone()],
                vec![upgraded.clone()],
                vec![linked.clone(), link.clone()]
            ]
        );
        assert!(
            live.stores.is_empty() && live.sweeps.is_empty(),
            "no store is judged and no tree is read"
        );

        // Two peer variants of one version come from one tarball and hold
        // the same bytes: leaving one out would change no verdict, so
        // neither is judged and the project is not read, linked or not.
        // The launcher pnpm writes into a package's own `node_modules`
        // names the entry, and does not count.
        let peers = [
            pnpm_entry(&store, "dep@1.0.0_peer@1.0.0", "dep", "1.0.0"),
            pnpm_entry(&store, "dep@1.0.0_peer@2.0.0", "dep", "1.0.0"),
        ];
        for (peer, entry) in peers.iter().zip(["peer@1.0.0", "peer@2.0.0"]) {
            std::fs::write(peer.join("index.js"), "module.exports = 'dep'\n").unwrap();
            let bin = peer.join("node_modules/.bin");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("dep"), format!("exec node dep@1.0.0_{entry}\n")).unwrap();
        }
        let (kept, live) = judge_lists(&root, &[&[&peers[0], &peers[1]], &[&removed]]).await;
        assert_eq!(kept, vec![peers.to_vec(), vec![removed.clone()]]);
        assert!(
            live.stores.is_empty() && live.sweeps.is_empty(),
            "copies that hold the same bytes are not judged"
        );

        // With other bytes in one of them they are judged by the links:
        // both are kept while both are linked, and the project is read.
        std::fs::write(peers[1].join("index.js"), "module.exports = 'other'\n").unwrap();
        rel_link(
            ".pnpm/dep@1.0.0_peer@1.0.0/node_modules/dep",
            &nm.join("dep"),
        );
        let hoisted = store.join("node_modules/dep");
        rel_link("../dep@1.0.0_peer@2.0.0/node_modules/dep", &hoisted);
        let (kept, live) = judge_lists(&root, &[&[&peers[0], &peers[1]], &[&removed]]).await;
        assert_eq!(kept, vec![peers.to_vec(), vec![removed.clone()]]);
        assert_eq!(
            swept_below(&live, &root),
            vec![std::fs::canonicalize(&root).unwrap()]
        );
        unlink(&hoisted);
        assert_eq!(
            live_copies(&root, &[&peers[0], &peers[1]]).await,
            vec![peers[0].clone()]
        );

        // The leftover of an in-place install is left out, and the store's
        // judgement is not turned on the versions that sit in one entry.
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        rel_link(
            &format!(".pnpm/{ROUTED_ENTRY}/node_modules/minimist"),
            &nm.join("minimist"),
        );
        let lists: [&[&PathBuf]; 3] = [&[&removed], &[&stale, &routed], &[&upgraded]];
        let (kept, live) = judge_lists(&root, &lists).await;
        assert_eq!(kept, vec![vec![removed], vec![routed], vec![upgraded]]);
        assert_eq!(live.stores.len(), 1);
    }

    /// #2353: a copy that sits in the store but in none of its entry dirs
    /// is never left out. Every package of the store resolves through the
    /// hoist dir `.pnpm/node_modules`, so a package that is a real
    /// directory there loads without any link, and a hidden child of the
    /// store is not judged at all.
    #[tokio::test]
    async fn test_pnpm_store_copy_in_none_of_its_entries_is_always_a_live_copy() {
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);
        let hoisted = nm.join(".pnpm/node_modules/minimist");
        write_pkg(&hoisted, "minimist", "1.2.2");
        let hidden = nm.join(".pnpm/.staging/node_modules/minimist");
        write_pkg(&hidden, "minimist", "1.2.2");
        let through = abs_link(&hoisted, &root.join("vendor/hoisted"));

        assert_eq!(
            live_copies(&root, &[&stale, &hoisted, &hidden, &through, &routed]).await,
            vec![hoisted.clone(), hidden.clone(), through, routed]
        );
        // A copy in no entry is no second entry: with the leftover's the
        // only entry that holds the version, nothing is judged.
        let (kept, live) = judge_lists(&root, &[&[&stale, &hoisted, &hidden]]).await;
        assert_eq!(kept, vec![vec![stale, hoisted, hidden]]);
        assert!(live.stores.is_empty() && live.sweeps.is_empty());
    }

    /// #2353: the links are read below the outer of the scanned directory
    /// and the project that holds the store. A run from inside a workspace
    /// member reads the whole project, and a run from a directory above
    /// the project reads everything below that directory, so a link in
    /// another checkout there counts. The same link is out of reach of a
    /// scan of the project alone.
    #[tokio::test]
    async fn test_pnpm_store_is_judged_by_the_links_below_the_outer_directory() {
        let (_tmp, base, root) = pnpm_project_dir();
        let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);
        std::fs::write(nm.join(".pnpm/lock.yaml"), pnpm_lock_of(&["packages/a"])).unwrap();
        let member = root.join("packages/a");
        write_pkg(&member, "a", "1.0.0");
        let copies: [&PathBuf; 2] = [&stale, &routed];
        let both = vec![stale.clone(), routed.clone()];

        let (kept, live) = judge_lists(&member, &[&copies]).await;
        assert_eq!(kept, vec![vec![routed.clone()]]);
        assert_eq!(
            swept_below(&live, &base),
            vec![std::fs::canonicalize(&root).unwrap()]
        );
        let link = abs_link(&stale, &root.join("vendor/x"));
        assert_eq!(live_copies(&member, &copies).await, both);
        unlink(&link);

        // A project run reads no project file above its git checkout. With
        // the member a checkout of its own, the project above it is not
        // read and every entry is kept; with the checkout at the project,
        // it is.
        std::fs::create_dir(member.join(".git")).unwrap();
        let (kept, live) = judge_lists(&member, &[&copies]).await;
        assert_eq!(kept, vec![both.clone()]);
        assert!(live.sweeps.is_empty(), "nothing above the checkout is read");
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::remove_dir(member.join(".git")).unwrap();
        assert_eq!(live_copies(&member, &copies).await, vec![routed.clone()]);
        std::fs::remove_dir(root.join(".git")).unwrap();

        let (kept, live) = judge_lists(&base, &[&copies]).await;
        assert_eq!(kept, vec![vec![routed.clone()]]);
        assert_eq!(
            swept_below(&live, &base),
            vec![std::fs::canonicalize(&base).unwrap()]
        );
        abs_link(&stale, &base.join("other/checkout/dist/x"));
        assert_eq!(live_copies(&base, &copies).await, both);
        assert_eq!(live_copies(&root, &copies).await, vec![routed.clone()]);
        assert_eq!(live_copies(&member, &copies).await, vec![routed]);
    }

    /// #2353: several pnpm stores below one scanned directory are judged
    /// from one read of its links, and a link in one project's
    /// `node_modules` keeps an entry of the other's store.
    #[tokio::test]
    async fn test_pnpm_stores_below_one_scanned_directory_share_one_sweep() {
        let (_tmp, base, root) = pnpm_project_dir();
        let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
        let nested = root.join("apps/web");
        let (nested_nm, nested_stale, nested_routed) = pnpm_hosted_route_leftover(&nested);
        let lists: [&[&PathBuf]; 2] = [&[&stale, &routed], &[&nested_stale, &nested_routed]];

        let (kept, live) = judge_lists(&root, &lists).await;
        assert_eq!(
            kept,
            vec![vec![routed.clone()], vec![nested_routed.clone()]]
        );
        assert_eq!(live.stores.len(), 2);
        assert_eq!(
            swept_below(&live, &base),
            vec![std::fs::canonicalize(&root).unwrap()]
        );

        abs_link(&stale, &nested_nm.join("old-minimist"));
        assert_eq!(
            judge_lists(&root, &lists).await.0,
            vec![vec![stale, routed], vec![nested_routed]]
        );
    }

    /// #2353: the sweep lists every link below a tree, in whatever
    /// directory, with the real path it resolves to, and follows none: a
    /// link behind a link to a directory outside the tree is not read. A
    /// link whose target is not there is left out. One directory or link
    /// more than the budget, and there is no answer. The link to a file
    /// is made where one can be (see [`can_link_files`]).
    #[test]
    fn test_links_below_lists_every_link_and_follows_none() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (tree, outside) = (base.join("tree"), base.join("outside"));
        std::fs::create_dir_all(outside.join("deep")).unwrap();
        abs_link(&outside, &outside.join("deep/unread"));
        // Ten directories, the tree itself among them.
        for dir in [
            "vendor",
            "dist/a/b",
            ".hidden",
            "node_modules/pkg/node_modules/@s",
        ] {
            std::fs::create_dir_all(tree.join(dir)).unwrap();
        }
        std::fs::write(tree.join("file"), "").unwrap();
        let mut expected = vec![
            (tree.join(".hidden/up"), tree.clone()),
            (tree.join("chain"), outside.clone()),
            (
                tree.join("node_modules/pkg/node_modules/@s/x"),
                tree.join("vendor"),
            ),
            (tree.join("vendor/dir"), outside.clone()),
        ];
        abs_link(&tree, &tree.join(".hidden/up"));
        abs_link(&tree.join("vendor/dir"), &tree.join("chain"));
        if can_link_files() {
            abs_link(&tree.join("file"), &tree.join("dist/a/b/file"));
            expected.push((tree.join("dist/a/b/file"), tree.join("file")));
        }
        abs_link(
            &tree.join("vendor"),
            &tree.join("node_modules/pkg/node_modules/@s/x"),
        );
        abs_link(&outside, &tree.join("vendor/dir"));
        rel_link("nowhere", &tree.join("dangling"));

        let found = |budget: usize| {
            let mut links: Vec<(PathBuf, PathBuf)> = links_below_within_sync(&tree, budget)?
                .into_iter()
                .map(|link| (link.path, link.target))
                .collect();
            links.sort();
            Some(links)
        };
        expected.sort();
        // Ten directories and the links that resolve.
        let all = 10 + expected.len();
        assert_eq!(found(all), Some(expected.clone()));
        assert_eq!(found(all - 1), None);
        assert_eq!(
            links_below_sync(&tree).map(|links| links.len()),
            Some(expected.len())
        );
        assert!(links_below_sync(&tree.join("missing")).is_none());
    }

    /// #2353: two copies of a package hold the same bytes when every file
    /// and link below them does, by path and content, whatever launchers
    /// sit in the `.bin` of each package's own `node_modules`. A copy that
    /// cannot be read through is never the same as another. The link is
    /// made where one to a file can be (see [`can_link_files`]).
    #[test]
    fn test_same_package_bytes_compares_every_file_and_link() {
        let tmp = tempfile::tempdir().unwrap();
        let copy = |name: &str| {
            let dir = tmp.path().join(name);
            write_pkg(&dir, "dep", "1.0.0");
            std::fs::create_dir_all(dir.join("lib/node_modules/inner")).unwrap();
            std::fs::write(dir.join("lib/index.js"), "module.exports = 1\n").unwrap();
            std::fs::write(dir.join("lib/node_modules/inner/index.js"), "inner\n").unwrap();
            if can_link_files() {
                file_link("lib/index.js", &dir.join("main.js"));
            }
            std::fs::create_dir_all(dir.join("node_modules/.bin")).unwrap();
            std::fs::write(dir.join("node_modules/.bin/dep"), name).unwrap();
            std::fs::create_dir_all(dir.join("node_modules/bundled")).unwrap();
            std::fs::write(dir.join("node_modules/bundled/index.js"), "bundled\n").unwrap();
            dir
        };
        let (a, b) = (copy("a"), copy("b"));
        let same = |a: &Path, b: &Path| same_package_bytes_sync([a, b]);
        assert!(same(&a, &b));
        assert!(same_package_bytes_sync([a.as_path()]));
        assert!(!same_package_bytes_sync(std::iter::empty::<&Path>()));

        type Change = fn(&Path);
        let mut changes: Vec<(&str, Change)> = vec![
            ("other bytes in a dependency the package bundles", |b| {
                std::fs::write(b.join("node_modules/bundled/index.js"), "other\n").unwrap()
            }),
            ("other bytes in a file", |b| {
                std::fs::write(b.join("lib/index.js"), "module.exports = 2\n").unwrap()
            }),
            ("other bytes in a nested node_modules", |b| {
                std::fs::write(b.join("lib/node_modules/inner/index.js"), "other\n").unwrap()
            }),
            ("one file more", |b| {
                std::fs::write(b.join("lib/extra.js"), "").unwrap()
            }),
            ("a file under another name", |b| {
                std::fs::rename(b.join("lib/index.js"), b.join("lib/main.js")).unwrap()
            }),
        ];
        if can_link_files() {
            changes.push(("a link to another target", |b| {
                std::fs::remove_file(b.join("main.js")).unwrap();
                file_link("lib/other.js", &b.join("main.js"));
            }));
            changes.push(("a file in place of a link", |b| {
                std::fs::remove_file(b.join("main.js")).unwrap();
                std::fs::write(b.join("main.js"), "lib/index.js").unwrap();
            }));
        }
        // Last: it leaves no copy to take away before the next one.
        changes.push(("a copy that is not there", |b| {
            std::fs::remove_dir_all(b).unwrap()
        }));
        for (case, change) in changes {
            std::fs::remove_dir_all(&b).unwrap();
            let b = copy("b");
            assert!(same(&a, &b), "{case}: before the change");
            change(&b);
            assert!(!same(&a, &b), "{case}");
            assert!(!same(&b, &a), "{case}, the other way round");
        }
    }

    /// #2353: the entries of a store are its real dirs, read from a whole
    /// listing with the type of every child that is not hidden. A child
    /// whose type cannot be read may be an entry, and a listing cut short
    /// may lack one: neither names the entries.
    #[test]
    fn test_pnpm_store_entry_names_need_the_type_of_every_child() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("file"), "").unwrap();
        let type_of = |path: &Path| std::fs::symlink_metadata(path).unwrap().file_type();
        let (dir, file) = (type_of(tmp.path()), type_of(&tmp.path().join("file")));
        let names = |children: &[(&str, Option<FileType>)], complete: bool| {
            pnpm_store_entry_names(Listing {
                entries: children
                    .iter()
                    .map(|(name, file_type)| ListedEntry {
                        name: OsString::from(name),
                        name_str: name.to_string(),
                        file_type: *file_type,
                    })
                    .collect(),
                complete,
            })
        };
        let store = [
            ("a@1.0.0", Some(dir)),
            ("lock.yaml", Some(file)),
            ("node_modules", Some(dir)),
            (".hidden", None),
        ];
        assert_eq!(
            names(&store, true),
            Some(HashSet::from([OsString::from("a@1.0.0")]))
        );
        assert_eq!(names(&store, false), None);
        for unread in ["b@1.0.0", "node_modules"] {
            let mut store = store.to_vec();
            store.retain(|(name, _)| *name != unread);
            store.push((unread, None));
            assert_eq!(names(&store, true), None, "{unread}");
        }
    }

    /// #2353: wherever a link that reaches an entry may have gone unread,
    /// nothing is left out. Each case changes one thing about the store of
    /// [`pnpm_hosted_route_leftover`], whose leftover is left out as it
    /// stands.
    #[tokio::test]
    async fn test_pnpm_store_that_cannot_be_judged_keeps_every_entry() {
        type Change = Box<dyn Fn(&Path)>;
        let record = |from: &'static str, to: &'static str| -> Change {
            Box::new(move |root: &Path| {
                let path = root.join("node_modules/.modules.yaml");
                let text = std::fs::read_to_string(&path).unwrap();
                assert!(text.contains(from), "{from}");
                std::fs::write(path, text.replace(from, to)).unwrap();
            })
        };
        // `lock` in place of the lockfile in the store, or of
        // `pnpm-lock.yaml`.
        fn write_lock(root: &Path, wanted: bool, lock: &str) {
            let path = if wanted {
                root.join("pnpm-lock.yaml")
            } else {
                root.join("node_modules/.pnpm/lock.yaml")
            };
            std::fs::write(path, lock).unwrap();
        }
        // The directory `ws/x`, beside the project.
        fn beside(root: &Path) -> PathBuf {
            let dir = root.parent().unwrap().join("x");
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }
        let misplaced_importers = |wanted: bool| -> Change {
            Box::new(move |root: &Path| {
                let lock = pnpm_lock_of(&[]).replace("\n  .:\n", "\n    .:\n");
                assert!(lock.contains("\n    .:\n"));
                write_lock(root, wanted, &lock);
            })
        };
        let member_missing = |wanted: bool| -> Change {
            Box::new(move |root: &Path| write_lock(root, wanted, &pnpm_lock_of(&["packages/gone"])))
        };
        let member_a_file = |wanted: bool| -> Change {
            Box::new(move |root: &Path| {
                std::fs::write(root.join("member"), "").unwrap();
                write_lock(root, wanted, &pnpm_lock_of(&["member"]));
            })
        };
        let member_climbing_out = |wanted: bool| -> Change {
            Box::new(move |root: &Path| {
                beside(root);
                write_lock(root, wanted, &pnpm_lock_of(&["../x"]));
            })
        };
        let mut cases: Vec<(&str, Change)> = vec![
            (
                "no install record",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("node_modules/.modules.yaml")).unwrap()
                }),
            ),
            (
                "an install record that does not parse",
                Box::new(|root: &Path| {
                    std::fs::write(root.join("node_modules/.modules.yaml"), "{ not json").unwrap()
                }),
            ),
            (
                "node-linker=hoisted",
                record(r#""nodeLinker":"isolated""#, r#""nodeLinker":"hoisted""#),
            ),
            (
                "shamefully-hoist",
                record(
                    r#""publicHoistPattern":[]"#,
                    r#""publicHoistPattern":["*"]"#,
                ),
            ),
            (
                "another layout version",
                record(r#""layoutVersion":5"#, r#""layoutVersion":4"#),
            ),
            (
                "a record of another virtual store",
                record(
                    r#""virtualStoreDir":".pnpm""#,
                    r#""virtualStoreDir":"../.store""#,
                ),
            ),
            (
                "no lockfile in the store",
                Box::new(|root: &Path| {
                    std::fs::remove_file(root.join("node_modules/.pnpm/lock.yaml")).unwrap()
                }),
            ),
            (
                "a lockfile in the store that is no pnpm lock",
                Box::new(|root: &Path| write_lock(root, false, "not: a lock\n")),
            ),
            (
                "a lockfile in the store laid out as pnpm does not write it",
                misplaced_importers(false),
            ),
            (
                "a pnpm-lock.yaml laid out as pnpm does not write it",
                misplaced_importers(true),
            ),
            (
                "a pnpm-lock.yaml that cannot be read",
                Box::new(|root: &Path| std::fs::create_dir(root.join("pnpm-lock.yaml")).unwrap()),
            ),
            (
                "a member of the lockfile in the store that climbs out",
                member_climbing_out(false),
            ),
            (
                "a member of pnpm-lock.yaml that climbs out",
                member_climbing_out(true),
            ),
            (
                "a member named by an absolute path",
                Box::new(|root: &Path| {
                    let member = beside(root);
                    let member = member.to_str().unwrap();
                    let lock = pnpm_lock_of(&[member]);
                    assert_eq!(
                        crate::formats::pnpm::workspace::lock_text_member_importers_exact(&lock),
                        Some(vec![member.to_string()])
                    );
                    write_lock(root, false, &lock);
                }),
            ),
            (
                "a member of the lockfile in the store that is not on disk",
                member_missing(false),
            ),
            (
                "a member of pnpm-lock.yaml that is not on disk",
                member_missing(true),
            ),
            (
                "a member of the lockfile in the store that is a file",
                member_a_file(false),
            ),
            (
                "a member of pnpm-lock.yaml that is a file",
                member_a_file(true),
            ),
            (
                "a member that is a link to a directory outside the project",
                Box::new(|root: &Path| {
                    abs_link(&beside(root), &root.join("packages/out"));
                    write_lock(root, false, &pnpm_lock_of(&["packages/out"]));
                }),
            ),
            (
                "a link to the store itself",
                Box::new(|root: &Path| {
                    abs_link(&root.join("node_modules/.pnpm"), &root.join("vendor/store"));
                }),
            ),
            (
                "a link to a directory outside the project that is a link to the store",
                Box::new(|root: &Path| {
                    let shared = beside(root);
                    abs_link(
                        &root.join("node_modules/.pnpm"),
                        &shared.join("node_modules"),
                    );
                    std::fs::create_dir_all(shared.join("lib")).unwrap();
                    abs_link(&shared.join("lib"), &root.join("tools/lib"));
                }),
            ),
            (
                "no link into the store",
                Box::new(|root: &Path| unlink(&root.join("node_modules/minimist"))),
            ),
        ];
        if can_link_files() {
            let to_a_file: Vec<(&str, Change)> = vec![
                (
                    "a link to a file outside the project below a node_modules",
                    Box::new(|root: &Path| {
                        let shared = beside(root);
                        write_pkg(&shared.join("node_modules/real"), "real", "1.0.0");
                        std::fs::create_dir_all(shared.join("lib/deep")).unwrap();
                        std::fs::write(shared.join("lib/deep/gen.js"), "").unwrap();
                        abs_link(
                            &shared.join("lib/deep/gen.js"),
                            &root.join("scripts/gen.js"),
                        );
                    }),
                ),
                (
                    "a link into the store that names none of its entries",
                    Box::new(|root: &Path| {
                        abs_link(
                            &root.join("node_modules/.pnpm/lock.yaml"),
                            &root.join("vendor/lock.yaml"),
                        );
                    }),
                ),
            ];
            cases.extend(to_a_file);
        }
        // Windows does not read what a link leads to outside the project:
        // a directory there keeps every entry, whatever it holds.
        #[cfg(windows)]
        {
            cases.push((
                "a link to a directory outside the project",
                Box::new(|root: &Path| {
                    abs_link(&beside(root), &root.join("node_modules/linked"));
                }),
            ));
            cases.push((
                "a link to a directory above the project",
                Box::new(|root: &Path| {
                    abs_link(root.parent().unwrap(), &root.join("tools/up"));
                }),
            ));
        }
        // macOS reaches the data volume under `/System/Volumes/Data` as
        // well, and `canonicalize` keeps that spelling. Only where the
        // temp dir is on that volume.
        #[cfg(target_os = "macos")]
        {
            let data = Path::new("/System/Volumes/Data");
            let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            if data.join(tmp.strip_prefix("/").unwrap()).is_dir() {
                cases.push((
                    "a link into the leftover entry spelled through /System/Volumes/Data",
                    Box::new(move |root: &Path| {
                        let real = std::fs::canonicalize(root.join(LEFTOVER)).unwrap();
                        let spelled = data
                            .join(real.strip_prefix("/").unwrap())
                            .join("package.json");
                        assert!(spelled.is_file(), "{spelled:?}");
                        abs_link(&spelled, &root.join("vendor/minimist.json"));
                    }),
                ));
            }
        }
        let mut failed = Vec::new();
        for (case, change) in cases {
            let (_tmp, _, root) = pnpm_project_dir();
            let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);
            expect_eq!(
                failed,
                live_copies(&root, &[&stale, &routed]).await,
                vec![routed.clone()],
                "{case}: before the change"
            );
            change(&root);
            let copies = [&stale, &routed, &nm.join("minimist")];
            let kept: Vec<PathBuf> = copies
                .iter()
                .filter(|copy| copy.exists())
                .map(|copy| (*copy).clone())
                .collect();
            expect_eq!(
                failed,
                live_copies(&root, &kept.iter().collect::<Vec<_>>()).await,
                kept,
                "{case}"
            );
        }
        assert!(failed.is_empty(), "{failed:#?}");

        // A scanned directory that neither holds the project nor lies in
        // it, and a crawl that scans no project directory (`--global`).
        let (_tmp, base, root) = pnpm_project_dir();
        let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
        let copies: [&PathBuf; 2] = [&stale, &routed];
        let both = vec![stale.clone(), routed.clone()];
        let other = base.join("ws/other");
        std::fs::create_dir_all(&other).unwrap();
        assert_eq!(live_copies(&other, &copies).await, both);
        assert_eq!(live_copies(&base.join("missing"), &copies).await, both);
        let mut global = both.clone();
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut global])
            .await;
        assert_eq!(global, both);

        // Directories that cannot be read (not as root, which reads them
        // all the same): one below the project, one that the target of a
        // link lies behind, and one below a directory outside the project
        // that a link leads to. Unix alone: Windows has no mode bits to
        // take a directory away with.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let locked_dirs = [
                (
                    "an unreadable directory below the project",
                    "ws/app/dist/private",
                    None,
                ),
                (
                    "a link whose target lies behind an unreadable directory",
                    "locked",
                    Some(("locked/file", "ws/app/vendor/x")),
                ),
                (
                    "an unreadable directory below one outside the project",
                    "ws/out/private",
                    Some(("ws/out", "ws/app/tools/out")),
                ),
            ];
            for (case, locked, link) in locked_dirs {
                let (_tmp, base, root) = pnpm_project_dir();
                let (_, stale, routed) = pnpm_hosted_route_leftover(&root);
                let locked = base.join(locked);
                std::fs::create_dir_all(&locked).unwrap();
                std::fs::write(locked.join("file"), "").unwrap();
                if let Some((target, link)) = link {
                    if !base.join(target).is_dir() {
                        std::fs::write(base.join(target), "").unwrap();
                    }
                    abs_link(&base.join(target), &base.join(link));
                }
                assert_eq!(
                    live_copies(&root, &[&stale, &routed]).await,
                    vec![routed.clone()],
                    "{case}: while it can be read"
                );
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
                let unreadable = std::fs::read_dir(&locked).is_err();
                let kept = live_copies(&root, &[&stale, &routed]).await;
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
                if unreadable {
                    assert_eq!(kept, vec![stale, routed], "{case}");
                }
            }
        }
    }

    /// #2353: under a `modulesDir` of more than one level, pnpm 10.12 and
    /// later put the store in `<modulesDir>/.pnpm` and each member's links
    /// in `<member>/<modulesDir>` (measured with `sub/node_modules` on
    /// 10.12.1, 10.34.9, 11.29.0 and 12.25.1). The lockfile in the store
    /// names the members from the workspace's root, which is the directory
    /// whose `modulesDir` setting names that `node_modules`, not the one
    /// beside it. The store is judged from there: the leftover is left
    /// out, and a link in a member's own modules dir keeps it. Without the
    /// setting the root is not known, and every entry is kept.
    #[tokio::test]
    async fn test_pnpm_store_under_a_nested_modules_dir_is_judged_from_the_root() {
        for (settings, text) in [
            (
                "pnpm-workspace.yaml",
                "packages:\n  - packages/*\nmodulesDir: sub/node_modules\n",
            ),
            (".npmrc", "modules-dir=sub/node_modules\n"),
        ] {
            let (_tmp, _, root) = pnpm_project_dir();
            std::fs::write(root.join(settings), text).unwrap();
            let nm = root.join("sub/node_modules");
            let store = pnpm_install_into(&nm, &["packages/a"]);
            let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
            let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
            write_pkg(&root.join("packages/a"), "a", "1.0.0");
            let member_nm = root.join("packages/a/sub/node_modules");
            abs_link(&routed, &member_nm.join("minimist"));
            let copies: [&PathBuf; 2] = [&stale, &routed];
            let both = vec![stale.clone(), routed.clone()];

            assert_eq!(
                live_copies(&root, &copies).await,
                vec![routed.clone()],
                "{settings}"
            );
            let link = abs_link(&stale, &member_nm.join("old"));
            assert_eq!(
                live_copies(&root, &copies).await,
                both,
                "{settings}: linked"
            );
            unlink(&link);

            // A member that is not on disk at the root either.
            std::fs::write(
                store.join("lock.yaml"),
                pnpm_lock_of(&["packages/a", "packages/gone"]),
            )
            .unwrap();
            assert_eq!(
                live_copies(&root, &copies).await,
                both,
                "{settings}: a member gone"
            );
            std::fs::write(store.join("lock.yaml"), pnpm_lock_of(&["packages/a"])).unwrap();

            // A member that either lockfile names outside the root. The
            // lockfile in the store may name the root alone: the one at
            // the root is still read.
            std::fs::create_dir_all(root.parent().unwrap().join("shared")).unwrap();
            std::fs::write(store.join("lock.yaml"), pnpm_lock_of(&[])).unwrap();
            assert_eq!(
                live_copies(&root, &copies).await,
                vec![routed.clone()],
                "{settings}: the root alone"
            );
            std::fs::write(root.join("pnpm-lock.yaml"), pnpm_lock_of(&["../shared"])).unwrap();
            assert_eq!(
                live_copies(&root, &copies).await,
                both,
                "{settings}: a member outside"
            );
            std::fs::remove_file(root.join("pnpm-lock.yaml")).unwrap();
            std::fs::write(store.join("lock.yaml"), pnpm_lock_of(&["packages/a"])).unwrap();

            // The setting in a file above the root says nothing of it.
            let text = std::fs::read_to_string(root.join(settings)).unwrap();
            std::fs::remove_file(root.join(settings)).unwrap();
            std::fs::write(root.parent().unwrap().join(settings), &text).unwrap();
            assert_eq!(
                live_copies(&root, &copies).await,
                both,
                "{settings}: set above the root"
            );
            std::fs::remove_file(root.parent().unwrap().join(settings)).unwrap();

            // No setting names the modules dir: the root is not known.
            assert_eq!(
                live_copies(&root, &copies).await,
                both,
                "{settings}: no setting"
            );
        }
    }

    /// #2353: a `modulesDir` of three levels, and a scan that starts in a
    /// directory of the workspace that neither holds the store nor lies
    /// beside it. The root is still the directory whose setting names the
    /// store's `node_modules`, however many levels lie between.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_pnpm_store_under_a_deep_modules_dir_is_judged_from_a_member() {
        let (_tmp, _, root) = pnpm_project_dir();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nmodulesDir: a/b/node_modules\n",
        )
        .unwrap();
        let store = pnpm_install_into(&root.join("a/b/node_modules"), &["packages/a"]);
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        write_pkg(&root.join("packages/a"), "a", "1.0.0");
        let member_nm = root.join("packages/a/a/b/node_modules");
        abs_link(&routed, &member_nm.join("minimist"));
        let copies: [&PathBuf; 2] = [&stale, &routed];

        for scanned in [root.clone(), root.join("packages"), root.join("packages/a")] {
            assert_eq!(
                live_copies(&scanned, &copies).await,
                vec![routed.clone()],
                "{scanned:?}"
            );
        }
        abs_link(&stale, &member_nm.join("old"));
        assert_eq!(
            live_copies(&root.join("packages"), &copies).await,
            vec![stale, routed]
        );
    }

    /// #2353: before pnpm 10.12 a `modulesDir` moves the links and the
    /// install record, and the store stays in `node_modules/.pnpm`
    /// (measured with `sub/node_modules` on 9.15.9 and 10.11.1). The record
    /// in the modules dir names the store, so the store is judged; a
    /// record that names another one, or none, keeps every entry.
    #[tokio::test]
    async fn test_pnpm_store_beside_a_modules_dir_that_holds_its_record_is_judged() {
        let (_tmp, _, root) = pnpm_project_dir();
        std::fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nmodulesDir: sub/node_modules\n",
        )
        .unwrap();
        let store = pnpm_install_into(&root.join("node_modules"), &["packages/a"]);
        std::fs::remove_file(root.join("node_modules/.modules.yaml")).unwrap();
        let record = |store_dir: &str| {
            let record = PNPM_ISOLATED_RECORD.replace(
                r#""virtualStoreDir":".pnpm""#,
                &format!(r#""virtualStoreDir":"{store_dir}""#),
            );
            assert_ne!(record, PNPM_ISOLATED_RECORD);
            let modules_dir = root.join("sub/node_modules");
            std::fs::create_dir_all(&modules_dir).unwrap();
            std::fs::write(modules_dir.join(".modules.yaml"), record).unwrap();
        };
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        write_pkg(&root.join("packages/a"), "a", "1.0.0");
        let member_nm = root.join("packages/a/sub/node_modules");
        abs_link(&routed, &member_nm.join("minimist"));
        abs_link(&routed, &root.join("sub/node_modules/minimist"));
        let copies: [&PathBuf; 2] = [&stale, &routed];
        let both = vec![stale.clone(), routed.clone()];

        // No record anywhere yet.
        assert_eq!(live_copies(&root, &copies).await, both);
        record("../../node_modules/.pnpm");
        assert_eq!(live_copies(&root, &copies).await, vec![routed.clone()]);
        let link = abs_link(&stale, &member_nm.join("old"));
        assert_eq!(live_copies(&root, &copies).await, both);
        unlink(&link);
        record("../../elsewhere/.pnpm");
        assert_eq!(live_copies(&root, &copies).await, both);

        // A record beside the store decides, whatever an older one in the
        // modules dir says: one of another linker rules the store out.
        record("../../node_modules/.pnpm");
        assert_eq!(live_copies(&root, &copies).await, vec![routed.clone()]);
        std::fs::write(
            root.join("node_modules/.modules.yaml"),
            PNPM_ISOLATED_RECORD.replace(r#""nodeLinker":"isolated""#, r#""nodeLinker":"pnp""#),
        )
        .unwrap();
        assert_eq!(live_copies(&root, &copies).await, both);
    }

    /// #2353: a `node_modules` that is a link to another checkout's (a git
    /// worktree that shares the main checkout's install) belongs to a
    /// project elsewhere. Its store is in neither the scanned worktree nor
    /// a directory that holds it, so every entry is kept there, and the
    /// leftover that only the worktree's member links stays a copy. From
    /// the main checkout, which the worktree is no part of, nothing links
    /// the leftover.
    #[tokio::test]
    async fn test_pnpm_store_of_another_checkout_keeps_every_entry() {
        let (_tmp, base, main) = pnpm_project_dir();
        let (_, stale, routed) = pnpm_hosted_route_leftover(&main);
        // The worktree: the main checkout's install, its own member links.
        let worktree = base.join("ws/worktree");
        write_pkg(&worktree.join("packages/a"), "a", "1.0.0");
        rel_link("../app/node_modules", &worktree.join("node_modules"));
        rel_link(
            "../../../node_modules/.pnpm/minimist@1.2.2/node_modules/minimist",
            &worktree.join("packages/a/node_modules/minimist"),
        );
        let copies: [&PathBuf; 2] = [&stale, &routed];
        let both = vec![stale.clone(), routed.clone()];

        assert_eq!(live_copies(&main, &copies).await, vec![routed.clone()]);
        assert_eq!(live_copies(&worktree, &copies).await, both);
        assert_eq!(
            live_copies(&worktree.join("packages/a"), &copies).await,
            both
        );
    }

    /// #2353: pnpm on Windows records the virtual store by its absolute
    /// path, where every other platform gets the path from the modules
    /// dir (`writeModulesManifest` of pnpm 9.15.9 and 11.27.0). A record
    /// that names the store that way is the store's, however the path is
    /// spelled (a temp dir is often spelled by a short name there), and
    /// one that names another directory is not.
    #[tokio::test]
    async fn test_pnpm_store_its_record_names_by_an_absolute_path_is_judged() {
        let (_tmp, base, root) = pnpm_project_dir();
        let (nm, stale, routed) = pnpm_hosted_route_leftover(&root);
        let record = |store: &Path| {
            let named = serde_json::to_string(store.to_str().unwrap()).unwrap();
            let record = PNPM_ISOLATED_RECORD.replace(
                r#""virtualStoreDir":".pnpm""#,
                &format!(r#""virtualStoreDir":{named}"#),
            );
            assert_ne!(record, PNPM_ISOLATED_RECORD);
            std::fs::write(nm.join(".modules.yaml"), record).unwrap();
        };
        let copies: [&PathBuf; 2] = [&stale, &routed];

        record(&nm.join(".pnpm"));
        assert_eq!(live_copies(&root, &copies).await, vec![routed.clone()]);
        let elsewhere = base.join("elsewhere/.pnpm");
        std::fs::create_dir_all(&elsewhere).unwrap();
        record(&elsewhere);
        assert_eq!(live_copies(&root, &copies).await, vec![stale, routed]);
    }

    /// #2353: pnpm links a directory on Windows with a symbolic link where
    /// it may make one and with a junction where it may not (pnpm 11 and
    /// 12 write relative symbolic links on a CI runner). The stores of the
    /// other tests are linked with junctions there; this one is linked as
    /// that runner's are, and its record names the store by its absolute
    /// path. The leftover is left out, and a link to it keeps it.
    ///
    /// Needs the privilege to make a symbolic link, as every case that
    /// links a file does (see [`can_link_files`]). A GitHub runner has
    /// it: a run there that cannot make one fails here, where it would
    /// otherwise pass with those cases left out.
    #[cfg(windows)]
    #[tokio::test]
    async fn test_pnpm_store_linked_with_symbolic_links_is_judged_on_windows() {
        use std::os::windows::fs::symlink_dir;

        let on_a_runner = std::env::var_os("GITHUB_ACTIONS").is_some();
        assert!(
            !on_a_runner || can_link_files(),
            "this runner cannot link a file: the cases that link one do not run"
        );
        let (_tmp, _, root) = pnpm_project_dir();
        let (nm, store) = pnpm_install(&root, &[]);
        let named = serde_json::to_string(store.to_str().unwrap()).unwrap();
        std::fs::write(
            nm.join(".modules.yaml"),
            PNPM_ISOLATED_RECORD.replace(
                r#""virtualStoreDir":".pnpm""#,
                &format!(r#""virtualStoreDir":{named}"#),
            ),
        )
        .unwrap();
        let stale = pnpm_entry(&store, "minimist@1.2.2", "minimist", "1.2.2");
        let routed = pnpm_entry(&store, ROUTED_ENTRY, "minimist", "1.2.2");
        let importer = nm.join("minimist");
        let linked = format!(r".pnpm\{ROUTED_ENTRY}\node_modules\minimist");
        if let Err(e) = symlink_dir(linked, &importer) {
            assert!(!on_a_runner, "this runner cannot link a directory: {e}");
            eprintln!("no privilege to make a symbolic link: nothing to judge");
            return;
        }
        let copies: [&PathBuf; 3] = [&importer, &stale, &routed];

        assert_eq!(
            live_copies(&root, &copies).await,
            vec![importer.clone(), routed.clone()]
        );
        let stray = root.join("vendor").join("old");
        std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
        symlink_dir(
            r"..\node_modules\.pnpm\minimist@1.2.2\node_modules\minimist",
            &stray,
        )
        .unwrap();
        assert_eq!(
            live_copies(&root, &copies).await,
            vec![importer.clone(), stale.clone(), routed.clone()]
        );
        unlink(&stray);
        assert_eq!(
            live_copies(&root, &copies).await,
            vec![importer.clone(), routed.clone()]
        );
    }

    /// #2353: a link leads nowhere when its target is not there, when a
    /// level of the path to it is a file, and when it loops. Each is made
    /// here and resolved, and the error is the one named: the links are
    /// symbolic links on Unix and junctions on Windows, where the codes
    /// are `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND` (twice) and
    /// `ERROR_CANT_RESOLVE_FILENAME`.
    #[cfg(any(unix, windows))]
    #[test]
    fn test_links_that_lead_nowhere_fail_with_the_errors_read_as_such() {
        #[cfg(unix)]
        let (missing, no_directory, through_a_file, looping) =
            (libc::ENOENT, libc::ENOENT, libc::ENOTDIR, libc::ELOOP);
        #[cfg(windows)]
        let (missing, no_directory, through_a_file, looping) = (2, 3, 3, 1921);
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = tmp.path().components().collect();
        std::fs::write(base.join("file"), "").unwrap();
        let mut failed = Vec::new();
        for (case, link, target, code) in [
            ("a target that is not there", "missing", "nowhere", missing),
            (
                "a target in a directory that is not there",
                "no-directory",
                "gone/nowhere",
                no_directory,
            ),
            (
                "a path through a file",
                "through-a-file",
                "file/child",
                through_a_file,
            ),
            ("a link to itself", "loop", "loop", looping),
        ] {
            let link = base.join(link);
            rel_link(target, &link);
            let error = std::fs::canonicalize(&link).unwrap_err();
            expect_eq!(
                failed,
                error.raw_os_error(),
                Some(code),
                "{case}: {error:?}"
            );
            expect_eq!(failed, leads_nowhere(&error), true, "{case}: {error:?}");
            // What it leads to fails the same way when asked for by
            // itself, so the link is one that leads nowhere.
            expect_eq!(
                failed,
                link_leads_nowhere(&link, &error),
                true,
                "{case}: {error:?}"
            );
        }
        assert!(failed.is_empty(), "{failed:#?}");

        // A link whose target is there is none that leads nowhere,
        // whatever resolving it failed with: the name of a target can
        // fail where the target is there.
        std::fs::create_dir_all(base.join("there")).unwrap();
        let live = abs_link(&base.join("there"), &base.join("live"));
        let error = std::io::Error::from_raw_os_error(missing);
        assert!(leads_nowhere(&error) && !link_leads_nowhere(&live, &error));
    }

    /// #2353: on Windows a link into a drive that is not there is no link
    /// that leads nowhere, whatever resolving it fails with (the code is
    /// printed): the drive may be there for another session. Where a
    /// junction to such a drive cannot be made, nothing is tested.
    #[cfg(windows)]
    #[test]
    fn test_link_into_a_drive_that_is_not_there_does_not_lead_nowhere() {
        let Some(letter) = ('D'..='Z')
            .rev()
            .find(|letter| std::fs::metadata(format!(r"{letter}:\")).is_err())
        else {
            eprintln!("every drive letter is taken: nothing to test");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let base: PathBuf = unverbatim(&std::fs::canonicalize(tmp.path()).unwrap())
            .components()
            .collect();
        let link = base.join("gone");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(format!(r"{letter}:\gone"))
            .output()
            .unwrap();
        if !made.status.success() {
            eprintln!("no junction to {letter}: can be made: {made:?}");
            return;
        }
        let error = std::fs::canonicalize(&link).unwrap_err();
        eprintln!(
            "a junction to {letter}:, which is not there, fails with {:?} ({error})",
            error.raw_os_error()
        );
        assert!(!link_leads_nowhere(&link, &error), "{error:?}");
        // A sweep that meets it has no answer.
        assert!(links_below_sync(&base).is_none());
    }

    /// #2353: no other failure says that a link leads nowhere. One that
    /// cannot be told (a directory this user may not search, a drive or a
    /// network path that cannot be reached, a link Windows may not follow)
    /// leaves the answer unknown, and every entry is kept.
    #[cfg(any(unix, windows))]
    #[test]
    fn test_leads_nowhere_is_no_other_failure() {
        #[cfg(unix)]
        let (nowhere, unknown) = (
            vec![libc::ENOENT, libc::ENOTDIR, libc::ELOOP],
            vec![libc::EACCES, libc::EIO, libc::ENAMETOOLONG, libc::ETIMEDOUT],
        );
        // By name: not found (file, path) and a loop; then access denied,
        // no such drive, a sharing violation, a network path and a share
        // that cannot be reached, a name that is no name, a name that is
        // no directory, a link the system may not follow, and a link of a
        // kind that is switched off.
        #[cfg(windows)]
        let (nowhere, unknown) = (
            vec![2, 3, 1921],
            vec![5, 15, 32, 53, 67, 123, 267, 1920, 1463],
        );
        for code in nowhere {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(leads_nowhere(&error), "{error:?}");
        }
        for code in unknown {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(!leads_nowhere(&error), "{error:?}");
        }
        // Windows goes by the code alone, not by the kind `std` gives it.
        let unnamed = std::io::Error::new(std::io::ErrorKind::NotFound, "no code");
        assert_eq!(leads_nowhere(&unnamed), cfg!(not(windows)));

        // A read that finds nothing: by the code where the system gave
        // one, so a network path that cannot be reached is no file that
        // is missing on Windows, and by the kind where it gave none.
        assert!(not_there(&unnamed));
        #[cfg(unix)]
        let (missing, unknown) = (vec![libc::ENOENT], vec![libc::EACCES, libc::ENOTDIR]);
        #[cfg(windows)]
        let (missing, unknown) = (vec![2, 3], vec![5, 15, 53, 67, 1921]);
        for code in missing {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(not_there(&error), "{error:?}");
        }
        for code in unknown {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(!not_there(&error), "{error:?}");
        }
    }

    /// #599: Bun never prunes `.bun`. After an in-place `bun install` that
    /// rewires packages to hosted tarballs (or bumps a version), the old
    /// `<name>@<version>` entries stay on disk with nothing linking to
    /// them, while the importers, the `.bun/node_modules` hoist links and
    /// the dependents' entries all point at the new entries (the layout
    /// real Bun 1.3.14 / 1.4.2 writes). An orphan is no installed copy, so
    /// the scan and the live-copy filter `vex` uses skip it. The resolver
    /// and the peer-variant finder keep it: rollback must restore a patched
    /// orphan, which a later install that resolves back re-links as is.
    ///
    /// A live entry linked only from a workspace member (an unhoisted
    /// second version) stays live wherever the member sits: under a dir
    /// the workspace walk skips (`vendor/`), under a hidden dir listed only
    /// by `bun.lock`'s `workspaces`, or under `packages/`.
    #[tokio::test]
    async fn test_bun_isolated_store_orphaned_entries_are_not_live_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        let hoist = store.join("node_modules");
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"app","workspaces":["packages/*","vendor/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("bun.lock"),
            "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \
             \"name\": \"app\",\n    },\n    \".internal/c\": {\n      \"name\": \"c\",\n    \
             },\n  },\n  \"packages\": {\n  }\n}\n",
        )
        .unwrap();
        let member_a = root.join("packages/a/node_modules");
        let member_b = root.join("vendor/b/node_modules");
        let member_c = root.join(".internal/c/node_modules");
        for dir in [&hoist.join("@s"), &member_a, &member_b, &member_c] {
            std::fs::create_dir_all(dir).unwrap();
        }

        // Live: the hosted rewires, and three left-pad versions (1.3.0
        // hoisted, 1.2.0 and 1.0.0 each linked only from one member).
        let odd = store.join("is-odd@http+++127.0.0.1+is-odd.tgz/node_modules");
        write_pkg(&odd.join("is-odd"), "is-odd", "3.0.1");
        let number = store.join("is-number@http+++127.0.0.1+is-number.tgz/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");
        link_dir(&number, &odd.join("is-number"));
        let pad = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&pad, "left-pad", "1.3.0");
        let vendor_pad = store.join("left-pad@1.2.0/node_modules/left-pad");
        write_pkg(&vendor_pad, "left-pad", "1.2.0");
        let hidden_pad = store.join("left-pad@1.0.0/node_modules/left-pad");
        write_pkg(&hidden_pad, "left-pad", "1.0.0");
        link_dir(&odd.join("is-odd"), &nm.join("is-odd"));
        link_dir(&odd.join("is-odd"), &hoist.join("is-odd"));
        link_dir(&number, &hoist.join("is-number"));
        link_dir(&pad, &hoist.join("left-pad"));
        link_dir(&number, &member_a.join("is-number"));
        link_dir(&pad, &member_a.join("left-pad"));
        link_dir(&vendor_pad, &member_b.join("left-pad"));
        link_dir(&hidden_pad, &member_c.join("left-pad"));
        let frame = store.join("@s+frame@http+++127.0.0.1+frame.tgz/node_modules/@s/frame");
        write_pkg(&frame, "@s/frame", "7.0.0");
        link_dir(&frame, &hoist.join("@s/frame"));

        // Orphans: the pre-rewire registry entries (still linked to each
        // other) and a churned-away version.
        let stale_odd = store.join("is-odd@3.0.1/node_modules");
        write_pkg(&stale_odd.join("is-odd"), "is-odd", "3.0.1");
        let stale_number = store.join("is-number@6.0.0/node_modules/is-number");
        write_pkg(&stale_number, "is-number", "6.0.0");
        link_dir(&stale_number, &stale_odd.join("is-number"));
        let stale_frame = store.join("@s+frame@7.0.0/node_modules/@s/frame");
        write_pkg(&stale_frame, "@s/frame", "7.0.0");
        let churned = store.join("left-pad@1.1.0/node_modules/left-pad");
        write_pkg(&churned, "left-pad", "1.1.0");

        let scanned = scan_paths(&root).await;
        for (purl, path) in &scanned {
            assert!(
                !path.starts_with(&stale_odd)
                    && !path.starts_with(stale_number.parent().unwrap())
                    && !path.starts_with(&stale_frame)
                    && purl != "pkg:npm/left-pad@1.1.0",
                "an orphaned entry was scanned: {scanned:?}"
            );
        }
        for (purl, path) in [
            ("pkg:npm/left-pad@1.2.0", &vendor_pad),
            ("pkg:npm/left-pad@1.0.0", &hidden_pad),
        ] {
            assert!(
                scanned.contains(&(purl.to_string(), path.clone())),
                "{purl}: {scanned:?}"
            );
        }

        // Restoring operations still reach the orphans.
        let purls: Vec<String> = ["pkg:npm/is-number@6.0.0", "pkg:npm/left-pad@1.1.0"]
            .map(String::from)
            .to_vec();
        let found = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
        let paths = |purl: &str| -> Vec<PathBuf> {
            found
                .get(purl)
                .map(|copies| copies.iter().map(|p| p.path.clone()).collect())
                .unwrap_or_default()
        };
        assert!(
            paths("pkg:npm/is-number@6.0.0").contains(&stale_number),
            "{found:?}"
        );
        assert_eq!(paths("pkg:npm/left-pad@1.1.0"), vec![churned.clone()]);
        assert_eq!(
            find_store_peer_variant_copies(crate::utils::repo_root::ReadScope::Workspace, &number)
                .await,
            vec![stale_number.clone()]
        );

        // The live-copy filter drops exactly the orphans.
        let mut copies = vec![
            number.clone(),
            stale_number.clone(),
            churned.clone(),
            vendor_pad.clone(),
            hidden_pad.clone(),
            stale_frame.clone(),
            frame.clone(),
            nm.join("is-odd"),
            stale_odd.join("is-odd"),
        ];
        let mut other = vec![pad.clone(), churned.clone()];
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut copies, &mut other])
            .await;
        assert_eq!(
            copies,
            vec![
                number.clone(),
                vendor_pad.clone(),
                hidden_pad.clone(),
                frame.clone(),
                nm.join("is-odd"),
            ]
        );
        assert_eq!(other, vec![pad.clone()]);
    }

    /// #599: when the workspace members cannot be known (a root
    /// `package.json` that does not parse), an entry no other seed reaches
    /// may be a member's, so nothing is dropped.
    #[tokio::test]
    async fn test_bun_isolated_store_unknown_members_keep_every_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        std::fs::create_dir_all(store.join("node_modules")).unwrap();
        std::fs::write(root.join("package.json"), "{ not json").unwrap();
        let pad = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&pad, "left-pad", "1.3.0");
        let member_pad = store.join("left-pad@1.2.0/node_modules/left-pad");
        write_pkg(&member_pad, "left-pad", "1.2.0");
        link_dir(&pad, &store.join("node_modules/left-pad"));
        let member_nm = root.join("weird/place/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        link_dir(&member_pad, &member_nm.join("left-pad"));

        let scanned = scan_paths(&root).await;
        assert!(
            scanned.contains(&("pkg:npm/left-pad@1.2.0".to_string(), member_pad.clone())),
            "{scanned:?}"
        );
        let mut copies = vec![pad.clone(), member_pad.clone()];
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut copies])
            .await;
        assert_eq!(copies, vec![pad, member_pad]);
    }

    /// #599: a root `package.json` that does not parse leaves the
    /// `bun.lock` `workspaces` section, which Bun rewrites on every
    /// install, as the member set: an entry linked only from a member it
    /// lists stays live, and an orphan is still dropped.
    #[tokio::test]
    async fn test_bun_isolated_store_lock_members_stand_in_for_package_json() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        std::fs::create_dir_all(store.join("node_modules")).unwrap();
        std::fs::write(root.join("package.json"), "{ not json").unwrap();
        std::fs::write(
            root.join("bun.lock"),
            "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \
             \"name\": \"app\",\n    },\n    \"weird/place\": {\n      \"name\": \"w\",\n    \
             },\n  },\n  \"packages\": {\n  }\n}\n",
        )
        .unwrap();
        let pad = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&pad, "left-pad", "1.3.0");
        let member_pad = store.join("left-pad@1.2.0/node_modules/left-pad");
        write_pkg(&member_pad, "left-pad", "1.2.0");
        let churned = store.join("left-pad@1.1.0/node_modules/left-pad");
        write_pkg(&churned, "left-pad", "1.1.0");
        link_dir(&pad, &store.join("node_modules/left-pad"));
        let member_nm = root.join("weird/place/node_modules");
        std::fs::create_dir_all(&member_nm).unwrap();
        link_dir(&member_pad, &member_nm.join("left-pad"));

        let mut copies = vec![pad.clone(), member_pad.clone(), churned];
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut copies])
            .await;
        assert_eq!(copies, vec![pad, member_pad]);
    }

    /// #599: the orphan filter's quick walk takes a link named for a
    /// package only one entry holds to be that entry. An alias link
    /// (`node_modules/lp` -> `left-pad@1.3.0`) beside an unrelated `lp@…`
    /// entry defeats the guess, so the entry it really reaches must still
    /// count as live (by the exact re-walk) and the never-linked `lp@`
    /// not.
    #[tokio::test]
    async fn test_bun_isolated_store_alias_link_is_resolved_exactly() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".bun");
        let pad = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&pad, "left-pad", "1.3.0");
        let lp = store.join("lp@2.0.0/node_modules/lp");
        write_pkg(&lp, "lp", "2.0.0");
        std::fs::create_dir_all(store.join("node_modules")).unwrap();
        link_dir(&pad, &nm.join("lp"));

        let scanned = scan_paths(&root).await;
        assert!(
            scanned.iter().all(|(purl, _)| purl != "pkg:npm/lp@2.0.0"),
            "{scanned:?}"
        );
        assert!(
            scanned
                .iter()
                .any(|(purl, _)| purl == "pkg:npm/left-pad@1.3.0"),
            "{scanned:?}"
        );
        let mut copies = vec![pad.clone(), lp];
        LiveStoreEntries::new(None)
            .retain_live_copies([&mut copies])
            .await;
        assert_eq!(copies, vec![pad]);
    }

    #[test]
    fn test_expand_workspace_pattern() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for dir in [
            "packages/a",
            "packages/b",
            ".github/actions/x",
            "apps/web/sub",
            "apps/node_modules/skip",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("packages/file"), "").unwrap();
        let expand = |pattern: &str| {
            let mut got: Vec<PathBuf> = expand_workspace_pattern_sync(root, pattern)
                .unwrap()
                .into_iter()
                .map(|p| p.strip_prefix(root).unwrap().to_path_buf())
                .collect();
            got.sort();
            got
        };
        assert_eq!(
            expand("packages/*"),
            ["packages/a", "packages/b"].map(PathBuf::from)
        );
        assert_eq!(expand("./packages/a"), [PathBuf::from("packages/a")]);
        assert_eq!(expand(".github/*/*"), [PathBuf::from(".github/actions/x")]);
        assert_eq!(
            expand("apps/**"),
            ["apps", "apps/web", "apps/web/sub"].map(PathBuf::from)
        );
    }

    #[test]
    fn test_bun_store_entry_package() {
        for (entry, want) in [
            ("is-number@6.0.0", Some("is-number")),
            ("is-number@http+++127.0.0.1+t.tgz", Some("is-number")),
            ("@babel+code-frame@7.0.0", Some("@babel/code-frame")),
            (
                "@babel+code-frame@7.0.0+3c4e1d2a",
                Some("@babel/code-frame"),
            ),
            ("no-version", None),
            ("@scope+only", None),
            ("@1.0.0", None),
        ] {
            assert_eq!(bun_store_entry_package(entry).as_deref(), want, "{entry}");
        }
    }

    /// #373: Deno's isolated `nodeModulesDir` keeps every npm package in
    /// `node_modules/.deno/<name>@<version>[_<peers>]/node_modules/<name>`
    /// (scoped `@scope+leaf@…`), beside `.deno/.deno.lock` and the
    /// `.deno/node_modules` hoist dir of links.
    #[tokio::test]
    async fn test_deno_node_modules_store_transitive_packages_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".deno");

        let odd_entry = store.join("is-odd@3.0.1/node_modules");
        write_pkg(&odd_entry.join("is-odd"), "is-odd", "3.0.1");
        let number = store.join("is-number@6.0.0/node_modules/is-number");
        write_pkg(&number, "is-number", "6.0.0");
        let number_twin = store.join("is-number@6.0.0_react@18.2.0/node_modules/is-number");
        write_pkg(&number_twin, "is-number", "6.0.0");
        link_dir(&number, &odd_entry.join("is-number"));
        let frame = store.join("@babel+code-frame@7.0.0/node_modules/@babel/code-frame");
        write_pkg(&frame, "@babel/code-frame", "7.0.0");
        std::fs::write(store.join(".deno.lock"), "").unwrap();
        std::fs::create_dir_all(store.join("node_modules")).unwrap();
        link_dir(&number, &store.join("node_modules/is-number"));
        link_dir(&odd_entry.join("is-odd"), &nm.join("is-odd"));

        assert_store_copies_found(
            &root,
            &[
                "pkg:npm/@babel/code-frame@7.0.0",
                "pkg:npm/is-number@6.0.0",
                "pkg:npm/is-odd@3.0.1",
            ],
            &[
                (
                    "pkg:npm/is-number@6.0.0",
                    vec![number.clone(), number_twin.clone()],
                ),
                ("pkg:npm/@babel/code-frame@7.0.0", vec![frame.clone()]),
            ],
            &number,
            vec![number_twin.clone()],
        )
        .await;
    }

    /// A store-entry self-link the way Yarn 4 writes it: relative
    /// (`../package`) on Unix, a junction on Windows.
    fn link_own_package(entry: &Path, dir_key: &str) {
        let link = entry.join("node_modules").join(dir_key);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            let up = "../".repeat(dir_key.split('/').count());
            std::os::unix::fs::symlink(format!("{up}package"), &link).unwrap();
        }
        #[cfg(windows)]
        link_dir(&entry.join("package"), &link);
    }

    /// #495: Yarn 4's pnpm linker reuses npm's `.store` name, but the only
    /// physical copy is `.store/<slug>-npm-<version>-<hash>/package`; the
    /// entry's `node_modules/<name>` is a link to that sibling `package`
    /// dir, and its other `node_modules` links are edges into other
    /// entries. The copy is found at its `package` path, never twice.
    #[tokio::test]
    async fn test_yarn4_pnpm_linker_store_transitive_packages_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".store");

        let odd_entry = store.join("is-odd-npm-3.0.1-3e1a2b4c5d");
        write_pkg(&odd_entry.join("package"), "is-odd", "3.0.1");
        link_own_package(&odd_entry, "is-odd");
        let number_entry = store.join("is-number-npm-6.0.0-9f8e7d6c5b");
        let number = number_entry.join("package");
        write_pkg(&number, "is-number", "6.0.0");
        link_own_package(&number_entry, "is-number");
        let twin_entry = store.join("is-number-npm-6.0.0-0a1b2c3d4e");
        let number_twin = twin_entry.join("package");
        write_pkg(&number_twin, "is-number", "6.0.0");
        link_own_package(&twin_entry, "is-number");
        link_dir(&number, &odd_entry.join("node_modules/is-number"));
        let frame_entry = store.join("@babel-code-frame-npm-7.0.0-1234567890");
        let frame = frame_entry.join("package");
        write_pkg(&frame, "@babel/code-frame", "7.0.0");
        link_own_package(&frame_entry, "@babel/code-frame");
        link_dir(&odd_entry.join("package"), &nm.join("is-odd"));

        assert_store_copies_found(
            &root,
            &[
                "pkg:npm/@babel/code-frame@7.0.0",
                "pkg:npm/is-number@6.0.0",
                "pkg:npm/is-odd@3.0.1",
            ],
            &[
                (
                    "pkg:npm/is-number@6.0.0",
                    vec![number.clone(), number_twin.clone()],
                ),
                ("pkg:npm/@babel/code-frame@7.0.0", vec![frame.clone()]),
                ("pkg:npm/is-odd@3.0.1", vec![nm.join("is-odd")]),
            ],
            &number,
            vec![number_twin.clone()],
        )
        .await;
        // The fan-out from the importer link reaches the same store.
        assert_eq!(
            find_store_peer_variant_copies(
                crate::utils::repo_root::ReadScope::Workspace,
                &nm.join("is-odd")
            )
            .await,
            Vec::<PathBuf>::new()
        );
    }

    /// A yarn project inside a git checkout whose `nodeLinker: pnpm` and
    /// `pnpmStoreFolder` come from a `.yarnrc.yml` ABOVE the checkout. A
    /// global run reads that rc (it is unbounded), so its crawl, its
    /// resolver, its peer fan-out and the shared-store write guard all see
    /// the relocated store. A workspace run never reads it, so none of
    /// them sees the store: the transitive copy is not found, and the
    /// guard refuses the link into it as a source outside every
    /// `node_modules` tree.
    #[tokio::test]
    async fn global_scope_reads_a_yarn_store_configured_above_the_repository() {
        use crate::utils::repo_root::ReadScope;
        let tmp = tempfile::tempdir().unwrap();
        let outer = std::fs::canonicalize(tmp.path()).unwrap();
        let repo = outer.join("repo");
        let root = repo.join("proj");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("yarn.lock"), "").unwrap();
        std::fs::write(
            outer.join(".yarnrc.yml"),
            "nodeLinker: pnpm\npnpmStoreFolder: repo/proj/store\n",
        )
        .unwrap();
        let store = root.join("store");
        let nm = root.join("node_modules");
        let odd_entry = store.join("is-odd-npm-3.0.1-3e1a2b4c5d");
        write_pkg(&odd_entry.join("package"), "is-odd", "3.0.1");
        link_own_package(&odd_entry, "is-odd");
        let number_entry = store.join("is-number-npm-6.0.0-9f8e7d6c5b");
        let number = number_entry.join("package");
        write_pkg(&number, "is-number", "6.0.0");
        link_own_package(&number_entry, "is-number");
        let twin_entry = store.join("is-number-npm-6.0.0-0a1b2c3d4e");
        let number_twin = twin_entry.join("package");
        write_pkg(&number_twin, "is-number", "6.0.0");
        link_own_package(&twin_entry, "is-number");
        link_dir(&number, &odd_entry.join("node_modules/is-number"));
        std::fs::create_dir_all(&nm).unwrap();
        link_dir(&odd_entry.join("package"), &nm.join("is-odd"));
        let purls = vec!["pkg:npm/is-number@6.0.0".to_string()];

        // Global: unbounded.
        assert_eq!(
            relocated_yarn_pnpm_store_sync(ReadScope::Global, &nm),
            Some(store.clone())
        );
        let found = NpmCrawler::with_scope(ReadScope::Global)
            .find_by_purls(&nm, &purls)
            .await
            .unwrap();
        let mut got: Vec<PathBuf> = found["pkg:npm/is-number@6.0.0"]
            .iter()
            .map(|p| p.path.clone())
            .collect();
        got.sort();
        let mut want = vec![number.clone(), number_twin.clone()];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(
            find_store_peer_variant_copies(ReadScope::Global, &number).await,
            vec![number_twin.clone()]
        );
        // Review finding 4: `apply --check` (and `vex`) expand copies with
        // the run's scope, so a global check sees what a global apply
        // writes.
        assert_eq!(
            with_store_peer_variant_copies(ReadScope::Global, vec![number.clone()]).await,
            vec![number.clone(), number_twin.clone()]
        );
        assert_eq!(
            with_store_peer_variant_copies(ReadScope::Workspace, vec![number.clone()]).await,
            vec![number.clone()]
        );
        assert_eq!(
            crate::patch::shared_store::shared_store_of(ReadScope::Global, &nm.join("is-odd"))
                .await,
            None,
            "a link into the yarn store is an installed copy"
        );
        let global = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: Some(nm.clone()),
        };
        let crawled = NpmCrawler::for_options(&global).crawl_all(&global).await;
        // The store-only transitive copy (one per purl).
        assert!(
            crawled
                .iter()
                .any(|p| p.purl == "pkg:npm/is-number@6.0.0" && p.path.starts_with(&store)),
            "{crawled:?}"
        );

        // Workspace: the rc above the checkout is never read.
        assert_eq!(
            relocated_yarn_pnpm_store_sync(ReadScope::Workspace, &nm),
            None
        );
        let found = NpmCrawler::with_scope(ReadScope::Workspace)
            .find_by_purls(&nm, &purls)
            .await
            .unwrap();
        assert!(found
            .get("pkg:npm/is-number@6.0.0")
            .is_none_or(Vec::is_empty));
        assert!(
            find_store_peer_variant_copies(ReadScope::Workspace, &number)
                .await
                .is_empty()
        );
        assert!(
            crate::patch::shared_store::shared_store_of(ReadScope::Workspace, &nm.join("is-odd"))
                .await
                .is_some(),
            "unknown store: the link is refused as a source outside every node_modules tree"
        );
    }

    /// #859: `pnpmStoreFolder` moves Yarn 4's pnpm-linker store out of
    /// `node_modules`, to a hidden folder (`.cache/.store`, which the
    /// workspace walk skips) or a plain one (`store`, whose entries'
    /// `node_modules` the walk would otherwise take for importers). Either
    /// way the transitive copies live only there: scan, the resolver and
    /// the peer fan-out must find each at its `package` dir, once.
    #[tokio::test]
    async fn test_yarn4_pnpm_linker_relocated_store_transitive_packages_are_found() {
        for folder in [".cache/.store", "store"] {
            let tmp = tempfile::tempdir().unwrap();
            let root: PathBuf = tmp.path().join("proj").components().collect();
            std::fs::create_dir_all(&root).unwrap();
            let nm = root.join("node_modules");
            let store = root.join(folder);
            std::fs::write(root.join("yarn.lock"), "").unwrap();
            std::fs::write(
                root.join(".yarnrc.yml"),
                format!("nodeLinker: pnpm\npnpmStoreFolder: {folder}\n"),
            )
            .unwrap();

            let odd_entry = store.join("is-odd-npm-3.0.1-3e1a2b4c5d");
            write_pkg(&odd_entry.join("package"), "is-odd", "3.0.1");
            link_own_package(&odd_entry, "is-odd");
            let number_entry = store.join("is-number-npm-6.0.0-9f8e7d6c5b");
            let number = number_entry.join("package");
            write_pkg(&number, "is-number", "6.0.0");
            link_own_package(&number_entry, "is-number");
            let twin_entry = store.join("is-number-npm-6.0.0-0a1b2c3d4e");
            let number_twin = twin_entry.join("package");
            write_pkg(&number_twin, "is-number", "6.0.0");
            link_own_package(&twin_entry, "is-number");
            link_dir(&number, &odd_entry.join("node_modules/is-number"));
            std::fs::create_dir_all(&nm).unwrap();
            link_dir(&odd_entry.join("package"), &nm.join("is-odd"));

            assert_store_copies_found(
                &root,
                &["pkg:npm/is-number@6.0.0", "pkg:npm/is-odd@3.0.1"],
                &[
                    (
                        "pkg:npm/is-number@6.0.0",
                        vec![number.clone(), number_twin.clone()],
                    ),
                    ("pkg:npm/is-odd@3.0.1", vec![nm.join("is-odd")]),
                ],
                &number,
                vec![number_twin.clone()],
            )
            .await;

            // A workspace member's `node_modules` uses the root's store.
            let member_nm = root.join("packages").join("a").join("node_modules");
            std::fs::create_dir_all(&member_nm).unwrap();
            assert_eq!(
                relocated_yarn_pnpm_store_sync(
                    crate::utils::repo_root::ReadScope::Workspace,
                    &member_nm
                ),
                Some(store.clone()),
                "{folder}: member"
            );
            // A store outside the project may be shared: never walked.
            std::fs::write(
                root.join(".yarnrc.yml"),
                "nodeLinker: pnpm\npnpmStoreFolder: ../shared\n",
            )
            .unwrap();
            std::fs::create_dir_all(root.join("../shared")).unwrap();
            assert!(
                relocated_yarn_pnpm_store_sync(crate::utils::repo_root::ReadScope::Workspace, &nm)
                    .is_none(),
                "{folder}: outside the project"
            );

            // An inactive linker leaves the folder alone.
            std::fs::write(
                root.join(".yarnrc.yml"),
                format!("nodeLinker: node-modules\npnpmStoreFolder: {folder}\n"),
            )
            .unwrap();
            assert!(
                relocated_yarn_pnpm_store_sync(crate::utils::repo_root::ReadScope::Workspace, &nm)
                    .is_none(),
                "{folder}: node-modules linker"
            );
        }
    }

    /// #496 review: a Yarn 4 store entry's `package` dir carries the
    /// package's bundled dependencies in `package/node_modules`, which Node
    /// loads in preference to the regular store copy. The entry reaches
    /// that tree only through its `node_modules/<name> -> ../package`
    /// link, so the resolver must enqueue it like the scan does, or apply
    /// patches the regular copy and leaves the loaded one untouched.
    #[tokio::test]
    async fn test_yarn4_pnpm_linker_bundled_copy_inside_store_package_is_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let store = nm.join(".store");

        let number_entry = store.join("is-number-npm-7.0.0-9f8e7d6c5b");
        let number = number_entry.join("package");
        write_pkg(&number, "is-number", "7.0.0");
        link_own_package(&number_entry, "is-number");
        let parent_entry = store.join("parent-file-1.0.0-1234567890");
        let parent = parent_entry.join("package");
        write_pkg(&parent, "parent", "1.0.0");
        link_own_package(&parent_entry, "parent");
        let bundled = parent.join("node_modules/is-number");
        write_pkg(&bundled, "is-number", "7.0.0");
        let scoped_entry = store.join("@acme-tool-file-2.0.0-abcdef0123");
        let scoped = scoped_entry.join("package");
        write_pkg(&scoped, "@acme/tool", "2.0.0");
        link_own_package(&scoped_entry, "@acme/tool");
        let scoped_bundled = scoped.join("node_modules/is-number");
        write_pkg(&scoped_bundled, "is-number", "7.0.0");
        link_dir(&parent, &nm.join("parent"));
        link_dir(&number, &nm.join("is-number"));

        let scanned = scan_paths(&root).await;
        let mut scan_purls: Vec<&str> = scanned.iter().map(|(p, _)| p.as_str()).collect();
        scan_purls.sort();
        assert_eq!(
            scan_purls,
            [
                "pkg:npm/@acme/tool@2.0.0",
                "pkg:npm/is-number@7.0.0",
                "pkg:npm/parent@1.0.0",
            ],
            "{scanned:?}"
        );

        let found = NpmCrawler::new()
            .find_by_purls(&nm, &["pkg:npm/is-number@7.0.0".to_string()])
            .await
            .unwrap();
        let mut got: Vec<PathBuf> = found["pkg:npm/is-number@7.0.0"]
            .iter()
            .map(|p| p.path.clone())
            .collect();
        got.sort();
        let mut want = vec![nm.join("is-number"), bundled, scoped_bundled];
        want.sort();
        assert_eq!(got, want);
    }

    /// A sibling `package` dir alone does not make an entry Yarn 4's: with
    /// no link from the entry's `node_modules` to it, its tree is not
    /// walked.
    #[tokio::test]
    async fn test_store_package_dir_without_own_link_is_not_walked() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        let nm = root.join("node_modules");
        let entry = nm.join(".store/parent-file-1.0.0-1234567890");
        write_pkg(&entry.join("node_modules/parent"), "parent", "1.0.0");
        write_pkg(
            &entry.join("package/node_modules/is-number"),
            "is-number",
            "7.0.0",
        );
        write_pkg(&entry.join("package"), "parent", "1.0.0");

        let found = NpmCrawler::new()
            .find_by_purls(&nm, &["pkg:npm/is-number@7.0.0".to_string()])
            .await
            .unwrap();
        assert!(
            found
                .get("pkg:npm/is-number@7.0.0")
                .is_none_or(|copies| copies.is_empty()),
            "{found:?}"
        );
    }

    /// The `.yarnrc` and Bun `package.json` workspace readers skip one
    /// leading BOM (`formats::text`); a second one is content.
    #[test]
    fn yarnrc_and_bun_workspaces_read_past_one_bom_only() {
        let rc = "--modules-folder deps\n";
        for bom in ["", "\u{feff}"] {
            assert_eq!(
                parse_yarnrc_modules_folder(&format!("{bom}{rc}"))
                    .general
                    .as_deref(),
                Some("deps")
            );
        }
        assert_eq!(
            parse_yarnrc_modules_folder(&format!("\u{feff}\u{feff}{rc}")),
            YarnrcModulesFolder::default()
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        let manifest = r#"{"workspaces":["a"]}"#;
        for bom in ["", "\u{feff}"] {
            std::fs::write(dir.path().join("package.json"), format!("{bom}{manifest}")).unwrap();
            assert_eq!(
                bun_workspace_pattern_members_sync(dir.path()),
                Some(vec![dir.path().join("a")])
            );
        }
        std::fs::write(
            dir.path().join("package.json"),
            format!("\u{feff}\u{feff}{manifest}"),
        )
        .unwrap();
        assert_eq!(bun_workspace_pattern_members_sync(dir.path()), None);

        // #1900: Bun refuses to install from a `null` or non-string
        // `workspaces`, so the patterns cannot name the member set.
        for manifest in [r#"{"workspaces":null}"#, r#"{"workspaces":["a",1]}"#] {
            std::fs::write(dir.path().join("package.json"), manifest).unwrap();
            assert_eq!(
                bun_workspace_pattern_members_sync(dir.path()),
                None,
                "{manifest}"
            );
        }
        std::fs::write(dir.path().join("package.json"), r#"{"name":"x"}"#).unwrap();
        assert_eq!(bun_workspace_pattern_members_sync(dir.path()), Some(vec![]));
    }

    /// `.yarnrc` `--modules-folder` parsing: bare and quoted keys and
    /// values, an optional `:`, the command-scoped form, comments, a BOM,
    /// CRLF, a Windows drive path, and last-setting-wins.
    #[test]
    fn test_parse_yarnrc_modules_folder() {
        let parse = |rc: &str| parse_yarnrc_modules_folder(rc).general;
        assert_eq!(parse("--modules-folder deps\n").as_deref(), Some("deps"));
        assert_eq!(
            parse("\"--modules-folder\" \"./my deps\"\n").as_deref(),
            Some("./my deps")
        );
        assert_eq!(parse("--modules-folder: lib\n").as_deref(), Some("lib"));
        // The command-scoped key is kept apart from the general one, in
        // either line order: yarn merges and applies them separately.
        for rc in [
            "--install.modules-folder specific\n--modules-folder general\n",
            "--modules-folder general\n--install.modules-folder specific\n",
        ] {
            assert_eq!(
                parse_yarnrc_modules_folder(rc),
                YarnrcModulesFolder {
                    general: Some("general".into()),
                    install: Some("specific".into()),
                },
                "{rc:?}"
            );
        }
        assert_eq!(
            parse_yarnrc_modules_folder("--install.modules-folder vendor_modules"),
            YarnrcModulesFolder {
                general: None,
                install: Some("vendor_modules".into()),
            }
        );
        // Other command scopes are not the install's.
        assert_eq!(
            parse_yarnrc_modules_folder("--add.modules-folder x\n"),
            YarnrcModulesFolder::default()
        );
        assert_eq!(
            parse("\u{feff}# comment\r\nyarn-offline-mirror \"./m\"\r\n--modules-folder deps\r\n")
                .as_deref(),
            Some("deps")
        );
        assert_eq!(
            parse("--modules-folder \"C:\\\\deps\"\n").as_deref(),
            Some("C:\\deps")
        );
        // An unquoted `C:\deps` is a token yarn can't read (a bare word
        // ends at `:`, and `\` starts no token): not a setting.
        assert_eq!(parse("--modules-folder C:\\deps\n"), None);
        assert_eq!(
            parse("--modules-folder a\n--modules-folder b\n").as_deref(),
            Some("b")
        );
        // Not the key, a comment, or no value.
        for rc in [
            "",
            "# --modules-folder deps\n",
            "--modules-folder-x deps\n",
            "modules-folder deps\n",
            "--modules-folder\n",
            "--modules-folder \"unterminated\n",
        ] {
            assert_eq!(
                parse_yarnrc_modules_folder(rc),
                YarnrcModulesFolder::default(),
                "{rc:?}"
            );
        }
    }

    /// REGRESSION (#1901): the crawler reads a `.yarnrc` line the way
    /// yarn 1.22.22 (and the hosted redirect's reader) does. A
    /// single-quoted value loses its quotes in a `key: '…'` pair and sets
    /// nothing in a `key '…'` line (yarn installs into `node_modules`
    /// then), and a value yarn can't tokenize (`~/x`) sets nothing, so the
    /// crawl never roots at a folder yarn does not install into.
    #[test]
    fn yarnrc_modules_folder_reads_like_yarn() {
        let parse = |rc: &str| parse_yarnrc_modules_folder(rc).general;
        assert_eq!(parse("--modules-folder: 'deps'\n").as_deref(), Some("deps"));
        assert_eq!(
            parse("\"--modules-folder\": 'my deps'\n").as_deref(),
            Some("my deps")
        );
        assert_eq!(
            parse_yarnrc_modules_folder("--install.modules-folder: 'vm'\n").install,
            Some("vm".into())
        );
        for rc in [
            "--modules-folder 'deps'\n",
            "--modules-folder ~/x\n",
            "--modules-folder deps\n--modules-folder ~/x\n",
            "--modules-folder deps, x\n",
            "--modules-folder: 'unterminated\n",
        ] {
            assert_eq!(parse(rc), None, "{rc:?}");
        }
        // A double-quoted value is JSON: its escapes are decoded.
        assert_eq!(
            parse("--modules-folder \"a\\u0062\"\n").as_deref(),
            Some("ab")
        );
    }

    /// REGRESSION (#1901): a single-quoted `--modules-folder: 'deps'` is a
    /// crawl root at its unquoted path, and `--modules-folder 'deps'`
    /// (which yarn does not read) leaves `node_modules` the root.
    #[tokio::test]
    async fn test_yarnrc_single_quoted_modules_folder_is_a_crawl_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        write_pkg(&root.join("deps/left-pad"), "left-pad", "1.3.0");
        write_pkg(&root.join("node_modules/is-number"), "is-number", "7.0.0");
        let crawl = |rc: &'static str| async move {
            std::fs::write(root.join(".yarnrc"), rc).unwrap();
            let mut purls: Vec<String> = NpmCrawler::new()
                .crawl_all(&local_options(root))
                .await
                .into_iter()
                .map(|p| p.purl)
                .collect();
            purls.sort();
            purls
        };
        let left_pad = "pkg:npm/left-pad@1.3.0".to_string();
        assert!(crawl("--modules-folder: 'deps'\n")
            .await
            .contains(&left_pad));
        assert_eq!(
            crawl("--modules-folder 'deps'\n").await,
            vec!["pkg:npm/is-number@7.0.0".to_string()]
        );
    }

    fn local_options(cwd: &Path) -> CrawlerOptions {
        CrawlerOptions {
            cwd: cwd.to_path_buf(),
            global: false,
            global_prefix: None,
        }
    }

    /// REGRESSION (#493): yarn classic's `.yarnrc` `--modules-folder deps`
    /// installs into `deps/`, which is a crawl root: its packages (and
    /// their nested `node_modules`) are inventoried at their real paths.
    /// The walk used to skip it, so agent mode reported them not installed
    /// and hosted `vex` read the unpatched copy as absent. A nested
    /// `deps/<pkg>/node_modules` is not reported as a workspace root.
    #[tokio::test]
    async fn test_yarnrc_modules_folder_is_a_crawl_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        write_pkg(&root.join("deps/left-pad"), "left-pad", "1.3.0");
        write_pkg(
            &root.join("deps/outer/node_modules/inner"),
            "inner",
            "2.0.0",
        );
        write_pkg(&root.join("deps/outer"), "outer", "1.0.0");

        let crawler = NpmCrawler::new();
        let options = local_options(root);
        let names = |pkgs: &[CrawledPackage]| {
            let mut v: Vec<String> = pkgs.iter().map(|p| p.purl.clone()).collect();
            v.sort();
            v
        };
        // Control: without the .yarnrc, deps/ is not an install root.
        assert!(!names(&crawler.crawl_all(&options).await)
            .contains(&"pkg:npm/left-pad@1.3.0".to_string()));

        std::fs::write(root.join(".yarnrc"), "--modules-folder deps\n").unwrap();
        let roots = crawler.get_node_modules_paths(&options).await.unwrap();
        assert_eq!(roots, vec![root.join("deps")]);
        let pkgs = crawler.crawl_all(&options).await;
        assert_eq!(
            names(&pkgs),
            vec![
                "pkg:npm/inner@2.0.0".to_string(),
                "pkg:npm/left-pad@1.3.0".to_string(),
                "pkg:npm/outer@1.0.0".to_string(),
            ]
        );
        let left_pad = pkgs.iter().find(|p| p.name == "left-pad").unwrap();
        assert_eq!(left_pad.path, root.join("deps/left-pad"));
        let found = crawler
            .find_by_purls(&root.join("deps"), &["pkg:npm/left-pad@1.3.0".to_string()])
            .await
            .unwrap();
        assert_eq!(found.len(), 1);

        // An ancestor's .yarnrc applies too (its value resolved against
        // its own directory); the nearest one wins.
        let member = root.join("packages/member");
        write_pkg(&member.join("lib/ms"), "ms", "2.1.3");
        std::fs::write(member.join("package.json"), r#"{"name":"member"}"#).unwrap();
        std::fs::write(
            root.join(".yarnrc"),
            "--modules-folder packages/member/lib\n",
        )
        .unwrap();
        let roots = crawler
            .get_node_modules_paths(&local_options(&member))
            .await
            .unwrap();
        assert_eq!(roots, vec![member.join("lib")]);
        std::fs::write(member.join(".yarnrc"), "--modules-folder deps\n").unwrap();
        let roots = crawler
            .get_node_modules_paths(&local_options(&member))
            .await
            .unwrap();
        assert!(roots.is_empty(), "member/deps does not exist: {roots:?}");
    }

    /// REGRESSION (#518): in a Rush repo pnpm installs into
    /// `common/temp/node_modules` (the walk prunes `temp`), so a
    /// TRANSITIVE dep lives only in its `.pnpm` store. It is a crawl root
    /// when `rush.json` is present, and only then.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_rush_common_temp_is_a_crawl_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let temp_nm = root.join("common/temp/node_modules");
        let store = temp_nm.join(".pnpm");
        let direct = store.join("to-regex-range@5.0.1/node_modules/to-regex-range");
        write_pkg(&direct, "to-regex-range", "5.0.1");
        write_pkg(
            &store.join("is-number@7.0.0/node_modules/is-number"),
            "is-number",
            "7.0.0",
        );
        std::os::unix::fs::symlink(
            store.join("is-number@7.0.0/node_modules/is-number"),
            store.join("to-regex-range@5.0.1/node_modules/is-number"),
        )
        .unwrap();
        let app_nm = root.join("apps/app/node_modules");
        std::fs::create_dir_all(&app_nm).unwrap();
        std::os::unix::fs::symlink(&direct, app_nm.join("to-regex-range")).unwrap();

        let crawler = NpmCrawler::new();
        let options = local_options(root);
        let has = |pkgs: &[CrawledPackage], purl: &str| pkgs.iter().any(|p| p.purl == purl);
        // Control: not a Rush repo, common/temp stays pruned.
        let pkgs = crawler.crawl_all(&options).await;
        assert!(has(&pkgs, "pkg:npm/to-regex-range@5.0.1"));
        assert!(!has(&pkgs, "pkg:npm/is-number@7.0.0"));

        std::fs::write(root.join("rush.json"), "{}").unwrap();
        let roots = crawler.get_node_modules_paths(&options).await.unwrap();
        assert_eq!(roots, vec![app_nm.clone(), temp_nm.clone()]);
        let pkgs = crawler.crawl_all(&options).await;
        assert!(has(&pkgs, "pkg:npm/to-regex-range@5.0.1"), "{pkgs:?}");
        let is_number: Vec<_> = pkgs.iter().filter(|p| p.name == "is-number").collect();
        assert_eq!(is_number.len(), 1, "{pkgs:?}");
        assert_eq!(
            std::fs::canonicalize(&is_number[0].path).unwrap(),
            std::fs::canonicalize(store.join("is-number@7.0.0/node_modules/is-number")).unwrap()
        );
        let found = crawler
            .find_by_purls(&temp_nm, &["pkg:npm/is-number@7.0.0".to_string()])
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// The configured roots merge: a walked root inside one is dropped,
    /// one the walk already found is not repeated, and order is kept.
    #[test]
    fn test_merge_configured_install_roots() {
        let p = PathBuf::from;
        assert_eq!(
            merge_configured_install_roots(vec![p("/r/node_modules")], vec![]),
            vec![p("/r/node_modules")]
        );
        assert_eq!(
            merge_configured_install_roots(
                vec![
                    p("/r/node_modules"),
                    p("/r/deps/a/node_modules"),
                    p("/r/deps-x/node_modules"),
                    p("/r/lib/node_modules"),
                ],
                vec![p("/r/deps"), p("/r/lib/node_modules")],
            ),
            vec![
                p("/r/node_modules"),
                p("/r/deps-x/node_modules"),
                p("/r/lib/node_modules"),
                p("/r/deps"),
            ]
        );
    }

    /// `--modules-folder` names a patch WRITE target, so only a relative
    /// subpath of the project is honored (the composer `vendor-dir` rule):
    /// `.`/`..` resolve lexically, and an absolute, drive-qualified,
    /// escaping or empty value is refused.
    #[test]
    fn test_resolve_modules_folder() {
        let n = |raw: &str| resolve_modules_folder(&[], raw);
        assert_eq!(n("deps").as_deref(), Some("deps"));
        assert_eq!(n("./deps/").as_deref(), Some("deps"));
        assert_eq!(n("lib/./deps").as_deref(), Some("lib/deps"));
        assert_eq!(n("lib\\deps").as_deref(), Some("lib/deps"));
        assert_eq!(n("a/../deps").as_deref(), Some("deps"));
        for raw in [
            "/abs/deps",
            "\\abs",
            "..",
            "../outside",
            "a/../..",
            ".",
            "./",
            "",
            "C:\\deps",
            "C:deps",
        ] {
            assert_eq!(n(raw), None, "{raw:?}");
        }
        // Defined by an ancestor `.yarnrc`: resolved against that file's
        // directory, then kept only when strictly inside the project.
        let project = ["project".to_string()];
        let a = |raw: &str| resolve_modules_folder(&project, raw);
        assert_eq!(a("project/deps").as_deref(), Some("deps"));
        assert_eq!(a("./project/./lib\\deps").as_deref(), Some("lib/deps"));
        assert_eq!(a("x/../project/deps").as_deref(), Some("deps"));
        for raw in [
            "deps",
            "project",
            "project/..",
            "../project/deps",
            "projectx/deps",
            "..",
        ] {
            assert_eq!(a(raw), None, "{raw:?}");
        }
    }

    /// REVIEW (#520): a modules folder inherited from an ancestor
    /// `.yarnrc` resolves against that file's directory, as yarn 1.x does:
    /// `/repo/.yarnrc` `--modules-folder project/deps` installs
    /// `/repo/project` into `/repo/project/deps`, not
    /// `/repo/project/project/deps`. A value resolving outside the project
    /// (here the sibling `/repo/deps`) is still refused.
    #[tokio::test]
    async fn test_inherited_yarnrc_modules_folder_resolves_against_its_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let project = repo.join("project");
        write_pkg(&project.join("deps/ms"), "ms", "2.1.3");
        write_pkg(&repo.join("deps/ms"), "ms", "2.1.3");
        let crawler = NpmCrawler::new();

        std::fs::write(repo.join(".yarnrc"), "--modules-folder project/deps\n").unwrap();
        let roots = crawler
            .get_node_modules_paths(&local_options(&project))
            .await
            .unwrap();
        assert_eq!(roots, vec![project.join("deps")]);

        std::fs::write(repo.join(".yarnrc"), "--modules-folder deps\n").unwrap();
        let roots = crawler
            .get_node_modules_paths(&local_options(&project))
            .await
            .unwrap();
        assert!(roots.is_empty(), "{roots:?}");
    }

    /// REGRESSION (#661, #696): pnpm's `modulesDir` (`modulesDir:` in
    /// `pnpm-workspace.yaml`, `modules-dir=` in `.npmrc` up to pnpm 10)
    /// renames `node_modules`, and from pnpm 10.12 the virtual store moves
    /// with it to `<modulesDir>/.pnpm`. The walk only collects dirs named
    /// `node_modules`, so agent mode read the install as absent and hosted
    /// `vex` attested the lock over it. The configured dir is a crawl root,
    /// as is a project child holding pnpm's `.modules.yaml` (a value from
    /// pnpm's global config or the environment).
    #[tokio::test]
    async fn test_pnpm_modules_dir_is_a_crawl_root() {
        let configs = [
            ("pnpm-workspace.yaml", "modulesDir: deps\n"),
            (
                "pnpm-workspace.yaml",
                "packages:\n  - packages/*\n'modulesDir' : \"./deps\" # moved\n",
            ),
            (".npmrc", "modules-dir=deps\n"),
            ("deps/.modules.yaml", "{\"virtualStoreDir\": \".pnpm\"}"),
        ];
        for (file, text) in configs {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
            let store_copy = root.join("deps/.pnpm/left-pad@1.3.0/node_modules/left-pad");
            write_pkg(&store_copy, "left-pad", "1.3.0");
            let crawler = NpmCrawler::new();
            let options = local_options(root);
            let has_left_pad = |pkgs: &[CrawledPackage]| {
                pkgs.iter()
                    .any(|p| p.purl == "pkg:npm/left-pad@1.3.0" && p.path == store_copy)
            };
            // Control: unconfigured, deps/ is not an install root.
            assert!(!has_left_pad(&crawler.crawl_all(&options).await), "{file}");

            std::fs::write(root.join(file), text).unwrap();
            let roots = crawler.get_node_modules_paths(&options).await.unwrap();
            assert_eq!(roots, vec![root.join("deps")], "{file}: {text}");
            assert!(has_left_pad(&crawler.crawl_all(&options).await), "{file}");
            let found = crawler
                .find_by_purls(&root.join("deps"), &["pkg:npm/left-pad@1.3.0".to_string()])
                .await
                .unwrap();
            assert_eq!(found.len(), 1, "{file}: {found:?}");
        }
    }

    /// The `modulesDir` setting is read from the nearest
    /// `pnpm-workspace.yaml` (pnpm resolves it against each project, so a
    /// workspace member installs into its own `deps/`), wins over `.npmrc`,
    /// and fails closed when it leaves the project.
    #[test]
    fn test_pnpm_modules_dir_setting_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let member = repo.join("packages/member");
        std::fs::create_dir_all(member.join("deps")).unwrap();
        std::fs::create_dir_all(member.join("lib")).unwrap();
        std::fs::create_dir_all(repo.join("deps")).unwrap();
        std::fs::write(repo.join("pnpm-workspace.yaml"), "modulesDir: deps\n").unwrap();
        assert_eq!(configured_install_roots(&member), vec![member.join("deps")]);
        assert_eq!(configured_install_roots(repo), vec![repo.join("deps")]);

        std::fs::write(member.join(".npmrc"), "modules-dir=lib\n").unwrap();
        assert_eq!(configured_install_roots(&member), vec![member.join("deps")]);
        std::fs::write(repo.join("pnpm-workspace.yaml"), "packages: [packages/*]\n").unwrap();
        assert_eq!(configured_install_roots(&member), vec![member.join("lib")]);

        for outside in ["../deps", "/tmp/deps", "."] {
            std::fs::write(member.join(".npmrc"), format!("modules-dir={outside}\n")).unwrap();
            assert!(configured_install_roots(&member).is_empty(), "{outside}");
        }
    }

    /// REGRESSION (#696): an installed pnpm tree whose virtual store pnpm
    /// recorded OUTSIDE the project (the global virtual store, or a
    /// `virtualStoreDir` that climbs out) holds copies the crawler never
    /// sees, so "not found" there does not mean "not installed". A store
    /// inside the project, or no install at all, is not such a blind spot.
    #[test]
    fn test_pnpm_store_outside_project() {
        let outside = tempfile::tempdir().unwrap();
        let shared: PathBuf = outside.path().components().collect();
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().components().collect();
        assert!(!pnpm_store_outside_project(&root), "nothing installed");

        let nm = root.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        assert!(!pnpm_store_outside_project(&root), "not a pnpm install");
        let record = |dir: &Path, store: &str| {
            let store = store.replace('\\', "\\\\");
            std::fs::write(
                dir.join(".modules.yaml"),
                format!("{{\"virtualStoreDir\": \"{store}\"}}"),
            )
            .unwrap();
        };
        record(&nm, ".pnpm");
        assert!(!pnpm_store_outside_project(&root), "default store");
        std::fs::create_dir_all(root.join(".vstore")).unwrap();
        record(&nm, "../.vstore");
        assert!(
            !pnpm_store_outside_project(&root),
            "store inside the project"
        );
        record(&nm, &format!("{}", shared.join("v11/links").display()));
        assert!(pnpm_store_outside_project(&root), "global virtual store");
        record(&nm, "../../outside-vs");
        assert!(
            pnpm_store_outside_project(&root),
            "virtualStoreDir climbs out"
        );
        std::fs::write(
            nm.join(".modules.yaml"),
            "layoutVersion: 5\nvirtualStoreDir: ../../outside-vs\n",
        )
        .unwrap();
        assert!(pnpm_store_outside_project(&root), "YAML .modules.yaml");

        // The same record under a configured `modulesDir`.
        std::fs::remove_dir_all(&nm).unwrap();
        std::fs::write(root.join("pnpm-workspace.yaml"), "modulesDir: deps\n").unwrap();
        let deps = root.join("deps");
        std::fs::create_dir_all(&deps).unwrap();
        record(&deps, ".pnpm");
        assert!(
            !pnpm_store_outside_project(&root),
            "modulesDir default store"
        );
        record(&deps, "../../outside-vs");
        assert!(
            pnpm_store_outside_project(&root),
            "modulesDir, store outside"
        );
    }

    /// REVIEW (#520): `--install.modules-folder` wins over
    /// `--modules-folder` whatever their line order, and when they come
    /// from different `.yarnrc` files (yarn merges each key through the
    /// hierarchy on its own, then appends install-scoped args after the
    /// general ones).
    #[test]
    fn test_install_scoped_modules_folder_takes_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let project = repo.join("project");
        write_pkg(&project.join("specific/ms"), "ms", "2.1.3");
        write_pkg(&project.join("general/ms"), "ms", "2.1.3");
        let roots_for = |project_rc: Option<&str>, repo_rc: Option<&str>| {
            for (dir, rc) in [(&project, project_rc), (&repo.to_path_buf(), repo_rc)] {
                let path = dir.join(".yarnrc");
                match rc {
                    Some(rc) => std::fs::write(&path, rc).unwrap(),
                    None => {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
            NpmCrawler::find_local_node_modules_dirs(
                crate::utils::repo_root::ReadScope::Workspace,
                &project,
            )
        };
        let want = vec![project.join("specific")];
        for (project_rc, repo_rc) in [
            (
                Some("--install.modules-folder specific\n--modules-folder general\n"),
                None,
            ),
            (
                Some("--modules-folder general\n--install.modules-folder specific\n"),
                None,
            ),
            (
                Some("--modules-folder general\n"),
                Some("--install.modules-folder project/specific\n"),
            ),
            (
                Some("--install.modules-folder specific\n"),
                Some("--modules-folder project/general\n"),
            ),
        ] {
            assert_eq!(
                roots_for(project_rc, repo_rc),
                want,
                "{project_rc:?} / {repo_rc:?}"
            );
        }
    }

    /// An escaping or absolute `--modules-folder` is not a crawl root
    /// even when the directory exists: the crawl (and apply's writes)
    /// stays inside the project.
    #[tokio::test]
    async fn test_escaping_modules_folder_is_not_a_crawl_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let outside = tmp.path().join("outside");
        write_pkg(&outside.join("left-pad"), "left-pad", "1.3.0");
        std::fs::create_dir_all(&root).unwrap();
        let crawler = NpmCrawler::new();
        let abs = format!("{}", outside.display()).replace('\\', "\\\\");
        for rc in [
            "--modules-folder ../outside\n".to_string(),
            format!("--modules-folder \"{abs}\"\n"),
        ] {
            std::fs::write(root.join(".yarnrc"), &rc).unwrap();
            let roots = crawler
                .get_node_modules_paths(&local_options(&root))
                .await
                .unwrap();
            assert!(roots.is_empty(), "{rc:?}: {roots:?}");
            assert!(crawler.crawl_all(&local_options(&root)).await.is_empty());
        }
    }

    /// A FIFO planted at `.yarnrc` must not wedge the crawl: it is read
    /// with the regular-file guard and ignored.
    #[cfg(unix)]
    #[test]
    fn test_fifo_yarnrc_does_not_block_the_crawl() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        write_pkg(&root.join("node_modules/ms"), "ms", "2.1.3");
        let c_path = std::ffi::CString::new(root.join(".yarnrc").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = root.clone();
        std::thread::spawn(move || {
            let _ = tx.send(NpmCrawler::find_local_node_modules_dirs(
                crate::utils::repo_root::ReadScope::Workspace,
                &probe,
            ));
        });
        let roots = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO .yarnrc must not block root discovery");
        assert_eq!(roots, vec![root.join("node_modules")]);
    }

    /// One pnpm 11+ isolated global install, `<v11>/<hash>/node_modules`,
    /// with its `.modules.yaml` marker (when `marked`) and its own
    /// `.pnpm` virtual store holding a real `left-pad@1.3.0`. `direct`
    /// links `left-pad` at the install's top level; otherwise it is
    /// reached only through `lp-wrapper` (a transitive-only copy).
    fn write_pnpm_global_install(v11: &Path, hash: &str, direct: bool, marked: bool) -> PathBuf {
        let nm = v11.join(hash).join("node_modules");
        let store = nm.join(".pnpm");
        let pad = store.join("left-pad@1.3.0/node_modules/left-pad");
        write_pkg(&pad, "left-pad", "1.3.0");
        std::fs::write(v11.join(hash).join("package.json"), "{}").unwrap();
        if marked {
            std::fs::write(nm.join(".modules.yaml"), "layoutVersion: 5\n").unwrap();
        }
        if direct {
            link_dir(&pad, &nm.join("left-pad"));
        } else {
            let wrapper = store.join("lp-wrapper@1.0.0/node_modules/lp-wrapper");
            write_pkg(&wrapper, "lp-wrapper", "1.0.0");
            link_dir(&pad, &store.join("lp-wrapper@1.0.0/node_modules/left-pad"));
            link_dir(&wrapper, &nm.join("lp-wrapper"));
        }
        nm
    }

    fn global_prefix_options(prefix: &Path) -> CrawlerOptions {
        CrawlerOptions {
            cwd: prefix.to_path_buf(),
            global: true,
            global_prefix: Some(prefix.to_path_buf()),
        }
    }

    /// #435: pnpm 11+ gives every `pnpm add -g` its own install dir under
    /// `pnpm root -g` (`$PNPM_HOME/global/v11`). Each install is its own
    /// root, so one walk's matches can never hide another install's copy;
    /// an unmarked sibling (an interrupted install) is still walked.
    #[test]
    fn global_prefix_splits_pnpm_isolated_global_installs() {
        let tmp = tempfile::tempdir().unwrap();
        let v11 = tmp.path().join("global").join("v11");
        let b = write_pnpm_global_install(&v11, "bbb", true, true);
        let a = write_pnpm_global_install(&v11, "aaa", false, true);
        let c = write_pnpm_global_install(&v11, "ccc", false, false);
        // Neither a stray file nor a dir without `node_modules` is a root.
        std::fs::write(v11.join("stray"), "").unwrap();
        std::fs::create_dir_all(v11.join("empty")).unwrap();
        let roots = NpmCrawler::node_modules_paths_sync(
            crate::utils::repo_root::ReadScope::Global,
            &global_prefix_options(&v11),
        );
        assert_eq!(roots, vec![a, b, c]);
    }

    /// The split only applies to pnpm's layout-version dir: pnpm <= 10's
    /// `global/5/node_modules`, an npm prefix and a `v1` dir with no
    /// marked install are each still the single root they always were.
    #[test]
    fn global_prefix_keeps_non_isolated_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("global/5/node_modules");
        write_pkg(&legacy.join("left-pad"), "left-pad", "1.3.0");
        std::fs::write(legacy.join(".modules.yaml"), "layoutVersion: 5\n").unwrap();
        let npm = tmp.path().join("npm/lib/node_modules");
        write_pkg(&npm.join("left-pad"), "left-pad", "1.3.0");
        let v1 = tmp.path().join("other/v1");
        write_pkg(&v1.join("pkg/node_modules/left-pad"), "left-pad", "1.3.0");
        // A `v<N>` dir that IS a pnpm node_modules is never split.
        let nm_v2 = tmp.path().join("nm/v2");
        write_pnpm_global_install(&nm_v2, "aaa", true, true);
        std::fs::write(nm_v2.join(".modules.yaml"), "layoutVersion: 5\n").unwrap();
        for root in [legacy, npm, v1, nm_v2] {
            let roots = NpmCrawler::node_modules_paths_sync(
                crate::utils::repo_root::ReadScope::Global,
                &global_prefix_options(&root),
            );
            assert_eq!(roots, vec![root]);
        }
    }

    /// #435 end to end through the crawler: one install links `left-pad`
    /// directly and the other holds it only transitively in its own
    /// `.pnpm`. Walking `global/v11` as one root let whichever install
    /// listed first remove `left-pad` from the store filter, so the other
    /// install's copy was silently skipped. Both orientations are built
    /// so the guard fails whatever the directory listing order.
    #[tokio::test]
    async fn global_prefix_finds_every_pnpm_isolated_install_copy() {
        for direct_first in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let v11 = tmp.path().join("global").join("v11");
            let a = write_pnpm_global_install(&v11, "aaa", direct_first, true);
            let b = write_pnpm_global_install(&v11, "bbb", !direct_first, true);
            let crawler = NpmCrawler::with_scope(crate::utils::repo_root::ReadScope::Global);
            let purl = "pkg:npm/left-pad@1.3.0".to_string();
            let mut real: Vec<PathBuf> = Vec::new();
            for root in crawler
                .get_node_modules_paths(&global_prefix_options(&v11))
                .await
                .unwrap()
            {
                let found = crawler
                    .find_by_purls(&root, std::slice::from_ref(&purl))
                    .await
                    .unwrap();
                for pkg in found.get(&purl).into_iter().flatten() {
                    let canon = std::fs::canonicalize(&pkg.path).unwrap();
                    if !real.contains(&canon) {
                        real.push(canon);
                    }
                }
            }
            real.sort();
            let want = |nm: &Path| {
                std::fs::canonicalize(nm.join(".pnpm/left-pad@1.3.0/node_modules/left-pad"))
                    .unwrap()
            };
            let mut expected = vec![want(&a), want(&b)];
            expected.sort();
            assert_eq!(real, expected, "direct_first={direct_first}");
        }
    }
}
