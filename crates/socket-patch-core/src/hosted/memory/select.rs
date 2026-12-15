//! Which repository files the in-memory engine needs: root detection plus,
//! per root, the same root-relative candidate set the disk hosted flow
//! reads (`REDIRECT_CANDIDATE_FILES`, Python lock / script pairs, Cargo
//! member manifests, Rush locks, pnpm workspace members' own locks, the
//! install-policy configs, the uv settings beside and above a Python lock
//! or requirements file, Bundler's app config, the
//! Plug'n'Play markers, the files of a Bazel workspace beside a pnpm lock and the
//! vendored ledger), plus one
//! presence-only Maven / NuGet marker per ecosystem so a repo holding only
//! those still gets its `ecosystem_unsupported_in_memory` warning.

use std::collections::{BTreeMap, BTreeSet};

use crate::constants::npm_family::{
    BUN_LOCKB, PNP_MARKERS, RUSH_COMMON_LOCK_REL, RUSH_SUBSPACES_DIR,
};
use crate::formats::governing_locks::PYPI_REQUIREMENTS;
use crate::patch::redirect::npmrc::NPMRC_REL;
use crate::utils::python_lock::is_python_lock_name;

use crate::policy::{
    MemoryPolicyFs, PolicyOverrides, PolicySource, Root, RootFile, SelectionPolicy,
    POLICY_FILE_NAMES, SOCKET_YML_INVALID,
};

use super::roots::{
    detect_roots, join_root, pnpm_member_candidates, root_markers, split_path, strict_ancestors,
    strip_root, EXCLUDED_ROOT_SEGMENTS, UNSUPPORTED_MARKERS, UV_SETTINGS_NAMES, YARNRC_NAME,
};
use super::types::{
    IgnoredPath, PathSelection, PolicyErrorInfo, PolicyFileInput, SelectOptions, TreeEntryInput,
};
use crate::hosted::engine::{GEM_MANIFEST_FILES, REDIRECT_CANDIDATE_FILES, RUSH_REPO_STATE_REL};
use crate::hosted::guidance::PNPM_WORKSPACE_REL;

/// Most entries [`PathSelection::ignored_sample`] carries.
pub const IGNORED_SAMPLE_MAX: usize = 100;

/// Longest path accepted, in bytes.
const MAX_PATH_LEN: usize = 1024;

/// Deepest path accepted, in segments.
const MAX_PATH_DEPTH: usize = 64;

/// The vendored-mode ledger (its presence refuses a vendored takeover).
pub(crate) const VENDOR_STATE_REL: &str = ".socket/vendor/state.json";

/// The agent-mode manifest: part of the recorded view the rollout cap
/// classifies against (a package it records is not NEW).
pub(crate) const MANIFEST_REL: &str = ".socket/manifest.json";

/// The root manifest: its `overrides` decide which npm lock entries are
/// registry installs (#490). Read as advisory input, never edited.
pub(crate) const NPM_MANIFEST_REL: &str = "package.json";

/// Root-relative text files read beyond `REDIRECT_CANDIDATE_FILES`.
/// `deno.lock` is advisory: an npm pin it also locks is warned about and
/// left out of VEX (#406).
const EXTRA_TEXT_FILES: [&str; 7] = [
    PNPM_WORKSPACE_REL,
    NPMRC_REL,
    crate::patch::redirect::YARNRC_REL,
    VENDOR_STATE_REL,
    MANIFEST_REL,
    NPM_MANIFEST_REL,
    crate::patch::redirect::DENO_LOCK,
];

/// Bundler's app config: it can send the patch registry to a mirror
/// (#681) and name the `Gemfile` or the lock Bundler loads (#341, #749),
/// and the gem rewriter refuses on each. Read as advisory input, never
/// edited.
const BUNDLE_CONFIG_REL: &str = ".bundle/config";

/// Whether uv, or `uv pip` over a PEP 751 lock, installs the root that
/// holds `root_files`: the reader then asks for the uv settings that rule
/// a pin out (`no-sources`, #564; `no-binary`, #1603).
fn has_uv_lock(root_files: &BTreeSet<&str>) -> bool {
    root_files
        .iter()
        .any(|rel| !rel.contains('/') && is_python_lock_name(rel))
}

/// The one directory name the disk Cargo member walk never enters (it
/// follows `members`, `exclude`, path dependencies and `[patch]` paths
/// anywhere else, `vendor/` included); which manifests it reaches depends
/// on their content, so every other `Cargo.toml` under a Cargo root is
/// fetched and the engine repeats the walk over them.
const CARGO_SKIP_SEGMENT: &str = "target";

/// The file `cargo vendor` writes into every crate it copies. The disk walk
/// reads vendored crates only when a path dependency or `[patch]` path
/// names one; without their manifests the engine fails closed
/// (`redirect_cargo_transitive_dependents`), which beats streaming
/// thousands of registry manifests into the file limits.
const CARGO_VENDOR_CHECKSUM: &str = ".cargo-checksum.json";

/// Whether `manifest_dir` (root-relative) or a directory above it, below
/// the root, holds a `cargo vendor` checksum file.
fn is_cargo_vendored(manifest_dir: &str, root_files: &BTreeSet<&str>) -> bool {
    let mut dir = manifest_dir;
    loop {
        if root_files.contains(format!("{dir}/{CARGO_VENDOR_CHECKSUM}").as_str()) {
            return true;
        }
        match dir.rsplit_once('/') {
            Some((parent, _)) => dir = parent,
            None => return false,
        }
    }
}

/// A normalized repo-relative file path, or `None` when it is unsafe:
/// absolute, `..`/`.`/empty segments, backslashes, control characters,
/// overlong or overdeep.
pub fn safe_repo_path(path: &str) -> Option<String> {
    if path.is_empty()
        || path.len() > MAX_PATH_LEN
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return None;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_PATH_DEPTH
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return None;
    }
    Some(path.to_string())
}

/// A normalized repo-relative directory (`""` is the repo root; a trailing
/// `/` is dropped), or `None` when unsafe.
pub fn safe_root_path(root: &str) -> Option<String> {
    let trimmed = root.strip_suffix('/').unwrap_or(root);
    if trimmed.is_empty() || trimmed == "." {
        return Some(String::new());
    }
    safe_repo_path(trimmed)
}

/// Whether the engine keeps `path` as raw bytes rather than UTF-8 text.
pub fn is_binary_candidate(path: &str) -> bool {
    split_path(path).1 == BUN_LOCKB
}

/// How a root-relative file is consumed, when it is a candidate at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Need {
    Text,
    Binary,
    Present,
}

/// Whether `rel` is `common/config/subspaces/<name>/<basename>`.
fn is_rush_subspace_file(rel: &str, basename: &str) -> bool {
    let Some(rest) = rel
        .strip_prefix(RUSH_SUBSPACES_DIR)
        .and_then(|r| r.strip_prefix('/'))
    else {
        return false;
    };
    matches!(rest.split_once('/'), Some((name, file)) if !name.is_empty() && file == basename)
}

/// What `rel` (relative to a root whose files are `root_files`) is needed
/// for. `user_patches` says whether npm is selected, so the files only the
/// npm user-patch walk reads ([`user_patch_need`]) are fetched at all, and
/// `gems` whether gem is, for the files only the gem rewriter is handed.
fn classify(
    rel: &str,
    root_files: &BTreeSet<&str>,
    (user_patches, gems): (bool, bool),
) -> Option<Need> {
    if rel == BUN_LOCKB {
        return Some(Need::Binary);
    }
    if REDIRECT_CANDIDATE_FILES.contains(&rel) || EXTRA_TEXT_FILES.contains(&rel) {
        return Some(Need::Text);
    }
    if PNP_MARKERS.contains(&rel) || rel == "rush.json" {
        return Some(Need::Present);
    }
    if gems && rel == BUNDLE_CONFIG_REL && GEM_MANIFEST_FILES.iter().any(|f| root_files.contains(f))
    {
        return Some(Need::Text);
    }
    // Beside a gem lock, the files of a Bazel workspace at this root: they
    // say whether a rules_ruby hub holds a gem of the lock to a sha256 of
    // its own (`bazel::ruby`). None of them for a user who switched the
    // Bazel support off (`is_workspace_file`): no file is then asked for
    // that nothing judges, and the selection is the one of the tree
    // without its Bazel files.
    let locks = ["Gemfile.lock", "gems.locked"];
    if gems
        && locks.iter().any(|lock| root_files.contains(lock))
        && crate::bazel::ruby::is_workspace_file(rel)
    {
        return Some(Need::Text);
    }
    // Beside a pnpm lock, the same files: a rules_js hub in one of them
    // can stand against a pin in the lock, and against routing it through
    // a named registry, which is done only where every file that can hold
    // a hub was read ([`crate::bazel::pnpm`]). Beside a pnpm-workspace.yaml
    // too: a workspace that keeps one lock per member can have no lock at
    // its root, and a hub can read a member's own.
    let pnpm = root_files.contains("pnpm-lock.yaml") || root_files.contains(PNPM_WORKSPACE_REL);
    if pnpm && crate::bazel::ruby::is_workspace_file(rel) {
        return Some(Need::Text);
    }
    if !rel.contains('/') {
        if is_python_lock_name(rel) {
            return Some(Need::Text);
        }
        if rel.ends_with(".py") && root_files.contains(format!("{rel}.lock").as_str()) {
            return Some(Need::Text);
        }
        // A pnpm branch lock refuses the pnpm pins under
        // `gitBranchLockfile` (#556); only its presence matters.
        if crate::utils::pnpm_workspace::is_git_branch_lock_name(rel) {
            return Some(Need::Present);
        }
        // A patch-package file of a `--patch-dir .` (see
        // [`user_patch_need`]).
        if user_patches && rel.ends_with(".patch") {
            return Some(Need::Present);
        }
        return None;
    }
    if let Some(need) = user_patch_need(rel).filter(|_| user_patches) {
        return Some(need);
    }
    let rush = root_files.contains("rush.json");
    if rush && (rel == RUSH_COMMON_LOCK_REL || is_rush_subspace_file(rel, "pnpm-lock.yaml")) {
        return Some(Need::Text);
    }
    // Presence-only: the stale-hash warning keys on the repo-state.json
    // beside each rewritten lock (per subspace when subspaces are enabled).
    if rush && (rel == RUSH_REPO_STATE_REL || is_rush_subspace_file(rel, "repo-state.json")) {
        return Some(Need::Present);
    }
    if root_files.contains(PNPM_WORKSPACE_REL) {
        if let Some(need) = pnpm_member_need(rel, root_files) {
            return Some(need);
        }
    }
    if let Some(manifest_dir) = rel.strip_suffix("/Cargo.toml") {
        if root_files.contains("Cargo.toml")
            && !manifest_dir.split('/').any(|seg| seg == CARGO_SKIP_SEGMENT)
            && !is_cargo_vendored(manifest_dir, root_files)
        {
            return Some(Need::Text);
        }
    }
    None
}

/// What the engine's user-patch walk
/// ([`crate::patch::user_patches::UserPatchIndex::npm_family_in`]) needs
/// of the nested file `rel`, outside the directories it never enters:
/// which directories are workspace members, and which a `--patch-dir`
/// names, is only known from content, so every file it could read is
/// selected by name. A `package.json`, `pnpm-workspace.yaml`,
/// `pnpm-lock.yaml` or `yarn.lock` is read (text); a patch-package file
/// counts by its name alone (present), in every directory, including
/// those the walk never enters (a `--patch-dir target/patches`) and the
/// root ([`classify`]). With every such file selected, a patch directory
/// the engine finds no `.patch` file in holds none.
fn user_patch_need(rel: &str) -> Option<Need> {
    use crate::patch::user_patches::WALK_SKIP;
    let (dir, base) = split_path(rel);
    if base.ends_with(".patch") {
        return Some(Need::Present);
    }
    if dir.split('/').any(|seg| WALK_SKIP.contains(&seg)) {
        return None;
    }
    match base {
        "package.json" | "pnpm-workspace.yaml" | "pnpm-lock.yaml" | "yarn.lock" => Some(Need::Text),
        _ => None,
    }
}

/// What a pnpm workspace root (one with a `pnpm-workspace.yaml`) needs of
/// its nested file `rel` to read its members' own locks (#492, see
/// `utils::pnpm_workspace::member_locks`): in a directory holding a package
/// manifest (pnpm's test for a project; a lock in any other directory is
/// one pnpm never installs from), the `pnpm-lock.yaml`, the branch locks
/// (#556) and the manifest itself, outside the trees pnpm's project finder
/// skips. The `packages:` globs decide the members once the text is in;
/// like Cargo member manifests, a lock the globs do not list is fetched and
/// ignored (see the module docs of [`super`]).
fn pnpm_member_need(rel: &str, root_files: &BTreeSet<&str>) -> Option<Need> {
    use crate::utils::pnpm_workspace::{is_git_branch_lock_name, MEMBER_SKIP, PROJECT_MANIFESTS};
    let (dir, base) = split_path(rel);
    if dir.split('/').any(|seg| MEMBER_SKIP.contains(&seg)) {
        return None;
    }
    let lock = base == "pnpm-lock.yaml";
    let branch = is_git_branch_lock_name(base);
    let manifest = PROJECT_MANIFESTS.contains(&base);
    if !(lock || branch || manifest) {
        return None;
    }
    let beside = |name: &str| root_files.contains(format!("{dir}/{name}").as_str());
    if !PROJECT_MANIFESTS.iter().any(|m| beside(m)) {
        return None;
    }
    if lock {
        return Some(Need::Text);
    }
    if branch {
        return Some(Need::Present);
    }
    let prefix = format!("{dir}/");
    root_files
        .range::<&str, _>(prefix.as_str()..)
        .take_while(|path| path.starts_with(prefix.as_str()))
        .filter_map(|path| path.strip_prefix(prefix.as_str()))
        .any(|name| {
            !name.contains('/') && (name == "pnpm-lock.yaml" || is_git_branch_lock_name(name))
        })
        .then_some(Need::Present)
}

/// The listed root policy files with the text the caller fetched first. A
/// listed file with no text (not passed, `missing`, or a symlink) is present
/// without content, so loading it fails closed.
fn selection_policy_fs(
    blobs: &BTreeMap<String, bool>,
    supplied: &[PolicyFileInput],
) -> MemoryPolicyFs {
    let mut fs = MemoryPolicyFs::default();
    for name in POLICY_FILE_NAMES {
        let Some(&symlink) = blobs.get(name) else {
            continue;
        };
        let text = supplied
            .iter()
            .find(|f| f.path == name && !f.missing.unwrap_or(false))
            .and_then(|f| f.text.as_ref());
        let file = match text {
            Some(text) if !symlink => RootFile::Present(text.as_bytes().to_vec()),
            _ => RootFile::PresentWithoutContent,
        };
        fs.files.insert(name.to_string(), file);
        fs.root_names.push(name.to_string());
    }
    fs
}

/// The policy path selection applies, or why it cannot be honored.
fn selection_policy(
    blobs: &BTreeMap<String, bool>,
    options: &SelectOptions,
) -> Result<SelectionPolicy, PolicyErrorInfo> {
    let supplied = options.policy_files.as_deref().unwrap_or_default();
    if let Some(bad) = supplied
        .iter()
        .find(|f| !POLICY_FILE_NAMES.contains(&f.path.as_str()))
    {
        return Err(PolicyErrorInfo {
            code: SOCKET_YML_INVALID.to_string(),
            detail: format!(
                "policyFiles entry `{}` is not a root socket.yml or socket.yaml",
                crate::policy::sanitize(&bad.path)
            ),
        });
    }
    let overrides = PolicyOverrides {
        bypass: options.no_socket_yml.unwrap_or(false),
        min_severity: None,
    };
    SelectionPolicy::load(&selection_policy_fs(blobs, supplied), &overrides)
        .map(|(policy, _)| policy)
        .map_err(|e| PolicyErrorInfo {
            code: e.code().to_string(),
            detail: e.detail(),
        })
}

/// A tree listing cannot follow `-r` directives before it has the file
/// contents. Include common requirements layouts without fetching unrelated
/// text files across the checkout. The policy reader follows actual includes
/// only. It still reports any file the host did not supply.
fn requirements_candidate(rel: &str) -> bool {
    let Some((stem, extension)) = rel.rsplit_once('.') else {
        return false;
    };
    if !matches!(extension, "txt" | "in") {
        return false;
    }
    if let Some((dir, file)) = rel.split_once('/') {
        return matches!(dir, "requirements" | "requirements.d")
            && file.matches('/').count() <= 1
            && !rel
                .split('/')
                .any(|part| EXCLUDED_ROOT_SEGMENTS.contains(&part));
    }
    // A root-level .in may be a build template (Makefile.in, MANIFEST.in).
    stem.starts_with("requirements-")
        || stem.starts_with("requirements_")
        || stem.ends_with("_requirements")
        || stem.starts_with("requirements.")
        || stem.ends_with("-requirements")
        || matches!(
            stem,
            "requirements"
                | "flags"
                | "constraints"
                | "base"
                | "common"
                | "dev"
                | "development"
                | "prod"
                | "production"
                | "test"
                | "testing"
        )
}

/// Keep speculative includes separate from known manifests. A large fixture
/// or generated requirements tree must not use up the whole scan budget.
/// Size is optional in the listing. Reserve an equal share for unknown sizes.
/// Use one budget across all roots, in path order, independent of tree order.
fn select_possible_includes(
    entries: &[TreeEntryInput],
    mut candidates: BTreeMap<String, u64>,
    needs: &mut BTreeMap<String, Need>,
) {
    const MAX_FILES: usize = 64;
    const MAX_BYTES: u64 = 8 * 1024 * 1024;
    if candidates.is_empty() {
        return;
    }
    for entry in entries {
        if let Some(size) = candidates.get_mut(&entry.path) {
            *size = entry.size.unwrap_or(MAX_BYTES / MAX_FILES as u64);
        }
    }
    let mut remaining = MAX_BYTES;
    let mut count = 0;
    for (path, size) in candidates {
        if count == MAX_FILES {
            break;
        }
        if size > remaining {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = needs.entry(path) {
            slot.insert(Need::Text);
            remaining -= size;
            count += 1;
        }
    }
}

/// `selectHostedScanPaths`: roots (detected, or `options.projectRoots`)
/// that the repo's socket.yml path policy admits, plus the files to stream
/// for them. Only `blob` entries are files; mode `120000` is a symbolic link
/// and is reported, never fetched.
pub fn select_paths(entries: &[TreeEntryInput], options: &SelectOptions) -> PathSelection {
    let mut ignored: Vec<IgnoredPath> = Vec::new();
    let mut blobs: BTreeMap<String, bool> = BTreeMap::new();
    for entry in entries {
        if entry.kind != "blob" {
            continue;
        }
        match safe_repo_path(&entry.path) {
            Some(path) => {
                blobs.insert(path, entry.mode == "120000");
            }
            None => ignored.push(IgnoredPath {
                path: entry.path.chars().take(MAX_PATH_LEN).collect(),
                reason: "unsafe_path".to_string(),
            }),
        }
    }

    let policy_paths: Vec<String> = POLICY_FILE_NAMES
        .iter()
        .filter(|name| blobs.contains_key(**name))
        .map(|name| name.to_string())
        .collect();
    let policy = match selection_policy(&blobs, options) {
        Ok(policy) => policy,
        Err(error) => {
            return PathSelection {
                policy_paths,
                policy_error: Some(error),
                ..PathSelection::default()
            }
        }
    };
    let policy_sha256 = match policy.source() {
        PolicySource::File { sha256, .. } => Some(sha256.clone()),
        PolicySource::None | PolicySource::Bypassed => None,
    };

    let candidate_roots: Vec<String> = match &options.project_roots {
        Some(requested) => {
            let mut out: BTreeSet<String> = BTreeSet::new();
            for root in requested {
                match safe_root_path(root) {
                    Some(r) => {
                        out.insert(r);
                    }
                    None => ignored.push(IgnoredPath {
                        path: root.clone(),
                        reason: "invalid_project_root".to_string(),
                    }),
                }
            }
            out.into_iter().collect()
        }
        None => {
            let (found, skipped) = detect_roots(
                blobs.keys().map(String::as_str),
                options.ecosystems.as_deref(),
            );
            ignored.extend(skipped);
            // A pnpm workspace member's lock is read from its workspace
            // root (#492), which becomes a root of its own even with no
            // lock there (pnpm 7 writes none). Without content every root
            // a workspace file sits above is a candidate member: its
            // workspace root is added (and fetched) and the candidate kept.
            // The session confirms members from the files, and given these
            // roots as `projectRoots` it drops a confirmed member beside its
            // workspace root and a lockless workspace root that pins none,
            // so it detects the same roots either way.
            let mut found = found;
            let candidates = pnpm_member_candidates(
                &found,
                |p| blobs.contains_key(p),
                options.ecosystems.as_deref(),
            );
            found.extend(candidates.into_iter().map(|(_, workspace)| workspace));
            found.sort();
            found.dedup();
            found
        }
    };
    // The same root filter the session applies, so a socket.yml negation
    // of a built-in ignore brings that tree's files in here too. An
    // excluded root is reported here, not streamed: its markers would
    // count against the session's file limit.
    let explicit = options.project_roots.is_some();
    let mut roots: Vec<String> = Vec::with_capacity(candidate_roots.len());
    for root in candidate_roots {
        let markers = root_markers(&root, blobs.keys().map(String::as_str));
        match policy.admits_root(&Root {
            rel_dir: &root,
            markers: &markers,
            explicit,
        }) {
            Ok(()) => roots.push(root),
            Err(reason) => {
                let paths: Vec<String> = if markers.is_empty() {
                    vec![root.clone()]
                } else {
                    markers.iter().map(|m| join_root(&root, m)).collect()
                };
                for path in paths {
                    ignored.push(IgnoredPath {
                        path,
                        reason: reason.code().to_string(),
                    });
                }
            }
        }
    }
    let root_set: BTreeSet<&str> = roots.iter().map(String::as_str).collect();

    let mut per_root: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for path in blobs.keys() {
        let mut dir = path.as_str();
        loop {
            dir = match dir.rsplit_once('/') {
                Some((parent, _)) => parent,
                None => "",
            };
            if let Some(root) = root_set.get(dir) {
                if let Some(rel) = strip_root(root, path) {
                    per_root.entry(root).or_default().insert(rel);
                }
            }
            if dir.is_empty() {
                break;
            }
        }
    }

    // The user-patch walk only protects npm packages: without npm, its
    // nested manifests and `.patch` files would only count against the
    // session's file and byte limits.
    let selected = |ecosystem: &str| {
        let list = options.ecosystems.as_deref();
        list.is_none_or(|list| list.iter().any(|e| e == ecosystem))
    };
    // The same for the files of a Bazel workspace, which only the gem
    // rewriter is handed.
    let wanted = (selected("npm"), selected("gem"));
    let pypi = selected("pypi");
    let mut needs: BTreeMap<String, Need> = BTreeMap::new();
    let mut includes = BTreeMap::new();
    for (root, files) in &per_root {
        // A symlink is reported without content, so it cannot read includes.
        let requirements = pypi
            && files.contains(PYPI_REQUIREMENTS)
            && blobs.get(&join_root(root, PYPI_REQUIREMENTS)) == Some(&false);
        for rel in files {
            let Some(need) = classify(rel, files, wanted) else {
                if requirements && requirements_candidate(rel) {
                    let path = join_root(root, rel);
                    if blobs.get(&path) == Some(&true) {
                        needs.entry(path).or_insert(Need::Present);
                    } else {
                        includes.insert(path, 0);
                    }
                }
                continue;
            };
            let full = join_root(root, rel);
            let slot = needs.entry(full).or_insert(need);
            *slot = (*slot).min(need);
        }
        // A PnP loader is live only under yarn berry's configured
        // `nodeLinker`, which yarn also reads from the rc files above the
        // project (#975), so a nested root fetches those too.
        if PNP_MARKERS.iter().any(|m| files.contains(m)) {
            for dir in strict_ancestors(root) {
                let rc = join_root(dir, YARNRC_NAME);
                if blobs.contains_key(&rc) {
                    needs.insert(rc, Need::Text);
                }
            }
        }
        // A requirements-only project can use `uv pip` too. Apply the
        // same test to the project's own settings and its ancestors.
        // Only the file contents tell us which directory governs (#1545).
        if pypi && (requirements || has_uv_lock(files)) {
            for dir in std::iter::once(*root).chain(strict_ancestors(root)) {
                for name in UV_SETTINGS_NAMES {
                    let path = join_root(dir, name);
                    if blobs.contains_key(&path) {
                        needs.insert(path, Need::Text);
                    }
                }
            }
        }
    }

    // A pnpm root with no pnpm-workspace.yaml of its own reads its settings
    // from the nearest ancestor one when that file lists it (#492): the
    // session needs that file to tell a workspace member, whose lock it
    // demotes into the workspace root, from a standalone project (see
    // `roots::pnpm_member_candidates`), also when the caller named the
    // roots. A standalone Cargo project can also inherit pnpm's Cargo
    // installer, even when there is no JavaScript lock in the repository.
    for (root, files) in &per_root {
        if files.contains(PNPM_WORKSPACE_REL)
            || !(files.contains("pnpm-lock.yaml") || files.contains("Cargo.lock"))
        {
            continue;
        }
        let mut dir: &str = root;
        while !dir.is_empty() {
            dir = split_path(dir).0;
            let path = join_root(dir, PNPM_WORKSPACE_REL);
            if blobs.contains_key(&path) {
                let slot = needs.entry(path).or_insert(Need::Text);
                *slot = (*slot).min(Need::Text);
                break;
            }
        }
    }

    for (eco, markers) in UNSUPPORTED_MARKERS {
        if !options
            .ecosystems
            .as_deref()
            .is_none_or(|list| list.iter().any(|e| e == eco))
        {
            continue;
        }
        let first = blobs.keys().find(|path| {
            let (dir, base) = split_path(path);
            markers.contains(&base)
                && !dir
                    .split('/')
                    .any(|seg| EXCLUDED_ROOT_SEGMENTS.contains(&seg))
                && policy
                    .admits_root(&Root {
                        rel_dir: dir,
                        markers: &[base.to_string()],
                        explicit: false,
                    })
                    .is_ok()
        });
        if let Some(path) = first {
            needs.entry(path.clone()).or_insert(Need::Present);
        }
    }

    select_possible_includes(entries, includes, &mut needs);

    // The session reads the same policy text again.
    for name in &policy_paths {
        needs.entry(name.clone()).or_insert(Need::Text);
    }

    let mut selection = PathSelection {
        roots,
        policy_paths,
        policy_sha256,
        ..PathSelection::default()
    };
    for (path, need) in needs {
        if blobs.get(&path).copied().unwrap_or(false) {
            selection.symlinks.push(path);
            continue;
        }
        match need {
            Need::Text => selection.fetch_text.push(path),
            Need::Binary => selection.fetch_binary.push(path),
            Need::Present => selection.present_only.push(path),
        }
    }
    ignored.sort_by(|a, b| a.path.cmp(&b.path));
    selection.ignored_count = ignored.len() as u64;
    ignored.truncate(IGNORED_SAMPLE_MAX);
    selection.ignored_sample = ignored;
    selection
}

/// `hostedScanCandidateFiles`: the root-relative candidate names and
/// patterns, for debugging only (selection is [`select_paths`]).
pub fn candidate_files() -> Vec<String> {
    let mut out: BTreeSet<String> = REDIRECT_CANDIDATE_FILES
        .iter()
        .chain(EXTRA_TEXT_FILES.iter())
        .chain(PNP_MARKERS.iter())
        .map(|s| s.to_string())
        .collect();
    for pattern in [
        "rush.json",
        RUSH_COMMON_LOCK_REL,
        RUSH_REPO_STATE_REL,
        "common/config/subspaces/*/pnpm-lock.yaml",
        "common/config/subspaces/*/repo-state.json",
        "*.py.lock",
        "*.py (beside *.py.lock)",
        "pylock.toml",
        "pylock.*.toml",
        crate::utils::python_script::UV_TOML,
        ".bundle/config (beside a gem manifest or lock)",
        "pnpm-lock.*.yaml (presence only)",
        "MODULE.bazel, **/*.MODULE.bazel and WORKSPACE files (beside pnpm-lock.yaml or \
         pnpm-workspace.yaml)",
        "**/Cargo.toml (Cargo workspaces)",
        "MODULE.bazel, **/*.MODULE.bazel and WORKSPACE files (beside a gem lock)",
    ] {
        out.insert(pattern.to_string());
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(path: &str) -> TreeEntryInput {
        TreeEntryInput {
            path: path.into(),
            mode: "100644".into(),
            kind: "blob".into(),
            size: Some(10),
        }
    }

    #[test]
    fn selects_requirements_includes_only_for_requirements_projects() {
        let mut entries = vec![
            blob("app/requirements.txt"),
            blob("app/uv.toml"),
            blob("app/requirements/base.in"),
            blob("app/requirements/dev/python.txt"),
            blob("app/base.txt"),
            blob("app/requirements-dev.txt"),
            blob("app/flags.in"),
            blob("app/docs/index.txt"),
            blob("app/notes.txt"),
            blob("app/requirements/test.json"),
            blob("lib/flags.in"),
            blob("lib/uv.lock"),
        ];
        let mut link = blob("app/requirements/link.txt");
        link.mode = "120000".into();
        entries.push(link);
        let options = SelectOptions {
            project_roots: Some(vec!["app".into(), "lib".into()]),
            ..Default::default()
        };
        let selected = select_paths(&entries, &options);
        let paths: Vec<_> = selected.fetch_text.iter().map(String::as_str).collect();
        for wanted in [
            "app/requirements/base.in",
            "app/requirements/dev/python.txt",
            "app/base.txt",
            "app/requirements-dev.txt",
            "app/flags.in",
        ] {
            assert!(paths.contains(&wanted), "{wanted} missing from {paths:?}");
        }
        for unwanted in [
            "app/docs/index.txt",
            "app/notes.txt",
            "app/requirements/test.json",
            "lib/flags.in",
            "app/requirements/link.txt",
        ] {
            assert!(!paths.contains(&unwanted), "{unwanted} in {paths:?}");
        }
        let selected = select_paths(
            &entries,
            &SelectOptions {
                ecosystems: Some(vec!["npm".into()]),
                ..options
            },
        );
        assert!(!selected.fetch_text.iter().any(|s| s.ends_with("base.in")));
    }

    #[test]
    fn requirements_candidates_preserve_underscore_names_and_skip_oversize_or_deep_files() {
        let mut entries = [
            "requirements.txt",
            "requirements_base.txt",
            "dev_requirements.in",
            "requirements/dev/nested/fixture.txt",
            "test.txt",
            "requirements/large.in",
        ]
        .map(blob);
        entries[4].size = Some(25 * 1024 * 1024);
        entries[5].size = Some(u64::MAX);
        let selected = select_paths(&entries, &SelectOptions::default());
        assert_eq!(
            selected.fetch_text,
            [
                "dev_requirements.in",
                "requirements.txt",
                "requirements_base.txt"
            ]
        );
    }

    #[test]
    fn requirements_candidates_have_a_shared_budget_independent_of_listing_order() {
        let mut entries = vec![
            blob("app/requirements.txt"),
            blob("lib/requirements.txt"),
            blob("lib/uv.toml"),
        ];
        for root in ["app", "lib"] {
            for i in 0..100 {
                entries.push(blob(&format!("{root}/requirements/{i}.txt")));
            }
        }
        let select =
            |files: &[TreeEntryInput]| select_paths(files, &SelectOptions::default()).fetch_text;
        let selected = select(&entries);
        assert_eq!(selected.len(), 64 + 3);
        entries.reverse();
        assert_eq!(select(&entries), selected);
        for entry in &mut entries {
            if entry.path.contains("/requirements/") {
                entry.size = Some(1024 * 1024);
            }
        }
        let limited = select(&entries);
        assert_eq!(limited.len(), 8 + 3);
        for wanted in [
            "app/requirements.txt",
            "lib/requirements.txt",
            "lib/uv.toml",
        ] {
            assert!(limited.iter().any(|path| path == wanted));
        }
    }

    #[test]
    fn requirements_includes_skip_unrelated_input_files() {
        let entries = [
            "requirements.txt",
            "requirements.in",
            "dev-requirements.in",
            "requirements.test.in",
            "flags.in",
            "constraints.in",
            "constraints.txt",
            "requirements.d/extra.in",
            "MANIFEST.in",
            "Makefile.in",
            "configure.in",
            "input-23.in",
        ]
        .map(blob);
        let selected = select_paths(&entries, &SelectOptions::default());
        assert_eq!(
            selected.fetch_text,
            [
                "constraints.in",
                "constraints.txt",
                "dev-requirements.in",
                "flags.in",
                "requirements.d/extra.in",
                "requirements.in",
                "requirements.test.in",
                "requirements.txt",
            ]
        );
    }

    #[test]
    fn nested_requirements_select_ancestor_settings_without_a_lock() {
        let mut entries = [
            "uv.toml",
            "apps/pyproject.toml",
            "apps/svc/requirements.txt",
            "other/uv.toml",
        ]
        .map(blob);
        let options = SelectOptions {
            project_roots: Some(vec!["apps/svc".into()]),
            ..Default::default()
        };
        let selected = select_paths(&entries, &options);
        assert_eq!(
            selected.fetch_text,
            [
                "apps/pyproject.toml",
                "apps/svc/requirements.txt",
                "uv.toml"
            ]
        );

        entries[0].mode = "120000".into();
        let selected = select_paths(&entries, &options);
        assert_eq!(selected.symlinks, ["uv.toml"]);
        assert_eq!(
            selected.fetch_text,
            ["apps/pyproject.toml", "apps/svc/requirements.txt"]
        );

        entries[2].mode = "120000".into();
        let selected = select_paths(&entries, &options);
        assert_eq!(selected.symlinks, ["apps/svc/requirements.txt"]);
        assert!(selected.fetch_text.is_empty());
    }

    #[test]
    fn a_mixed_root_skips_uv_settings_without_pypi() {
        let entries = [
            "uv.toml",
            "app/package-lock.json",
            "app/uv.lock",
            "app/requirements.txt",
            "app/uv.toml",
        ]
        .map(blob);
        let options = SelectOptions {
            project_roots: Some(vec!["app".into()]),
            ecosystems: Some(vec!["npm".into()]),
            ..Default::default()
        };
        let selected = select_paths(&entries, &options);
        assert!(!selected.fetch_text.iter().any(|p| p.ends_with("uv.toml")));
    }

    #[test]
    fn symlinked_requirements_do_not_request_includes_or_settings() {
        let mut link = blob("app/requirements.txt");
        link.mode = "120000".into();
        let mut entries = vec![
            link,
            blob("app/uv.toml"),
            blob("app/flags.in"),
            blob("app/requirements/base.txt"),
        ];
        let selected = select_paths(&entries, &SelectOptions::default());
        assert_eq!(selected.symlinks, ["app/requirements.txt"]);
        assert!(selected.fetch_text.is_empty(), "{:?}", selected.fetch_text);

        entries.push(blob("app/uv.lock"));
        let selected = select_paths(&entries, &SelectOptions::default());
        assert_eq!(selected.fetch_text, ["app/uv.lock", "app/uv.toml"]);
    }

    #[test]
    fn selects_uv_settings_for_all_python_installer_inputs() {
        assert!(candidate_files().contains(&"uv.toml".into()));
        for name in [
            "requirements.txt",
            "uv.lock",
            "job.py.lock",
            "pylock.toml",
            "pylock.dev.toml",
        ] {
            let options = SelectOptions {
                project_roots: Some(vec![String::new()]),
                ..Default::default()
            };
            let selected = select_paths(&[blob(name), blob("uv.toml")], &options);
            assert!(
                selected.fetch_text.iter().any(|rel| rel == "uv.toml"),
                "{name}"
            );
        }
    }

    #[test]
    fn selects_root_candidates_only() {
        let mut entries = vec![
            blob("package-lock.json"),
            blob("package.json"),
            blob("deno.lock"),
            blob("src/index.js"),
            blob(".npmrc"),
            blob("bun.lockb"),
            blob(".pnp.cjs"),
            blob("tool.py.lock"),
            blob("tool.py"),
            blob("other.py"),
            blob(".socket/vendor/redirect-state.json"),
            blob("web/yarn.lock"),
            blob("web/.yarnrc.yml"),
            blob("web/node_modules/x/package-lock.json"),
            blob("pnpm-lock.feature.yaml"),
        ];
        entries.push(TreeEntryInput {
            path: "pnpm-workspace.yaml".into(),
            mode: "120000".into(),
            kind: "blob".into(),
            size: None,
        });
        entries.push(TreeEntryInput {
            path: "sub".into(),
            mode: "160000".into(),
            kind: "commit".into(),
            size: None,
        });
        entries.push(blob("../escape/package-lock.json"));
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(s.roots, vec!["", "web"]);
        assert_eq!(
            s.fetch_text,
            vec![
                ".npmrc",
                "deno.lock",
                "package-lock.json",
                "package.json",
                "tool.py",
                "tool.py.lock",
                "web/.yarnrc.yml",
                "web/yarn.lock"
            ]
        );
        assert_eq!(s.fetch_binary, vec!["bun.lockb"]);
        assert_eq!(s.present_only, vec![".pnp.cjs", "pnpm-lock.feature.yaml"]);
        assert_eq!(s.symlinks, vec!["pnpm-workspace.yaml"]);
        assert_eq!(s.ignored_count, 2);
    }

    /// A patch-package directory anywhere (`--patch-dir .`, or one under a
    /// directory the user-patch walk never enters) has its `.patch` files
    /// selected, so the engine never reads the gap as "no patches".
    #[test]
    fn patch_package_files_are_selected_in_every_directory() {
        let entries = vec![
            blob("package.json"),
            blob("package-lock.json"),
            blob("left-pad+1.3.0.patch"),
            blob("target/patches/left-pad+1.3.0.patch"),
            blob(".venv/patches/a+1.0.0.patch"),
            blob("patches/b+1.0.0.patch"),
            blob("target/notes.txt"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(
            s.present_only,
            vec![
                ".venv/patches/a+1.0.0.patch",
                "left-pad+1.3.0.patch",
                "patches/b+1.0.0.patch",
                "target/patches/left-pad+1.3.0.patch"
            ]
        );
    }

    /// Final review (#2018): without npm, the user-patch walk never runs,
    /// so its nested manifests and `.patch` files (a `debian/patches`
    /// series) are not fetched against the session's limits.
    #[test]
    fn user_patch_files_are_not_selected_without_npm() {
        let entries = vec![
            blob("poetry.lock"),
            blob("pyproject.toml"),
            blob("fix+1.0.0.patch"),
            blob("debian/patches/a+1.0.0.patch"),
            blob("docs/example/package.json"),
        ];
        let s = select_paths(
            &entries,
            &SelectOptions {
                ecosystems: Some(vec!["pypi".into()]),
                ..SelectOptions::default()
            },
        );
        assert!(s.present_only.is_empty(), "{:?}", s.present_only);
        assert!(
            !s.fetch_text.iter().any(|f| f.ends_with("package.json")),
            "{:?}",
            s.fetch_text
        );
        let all = select_paths(&entries, &SelectOptions::default());
        assert!(
            all.present_only.iter().any(|f| f.ends_with(".patch")),
            "{:?}",
            all.present_only
        );
    }

    /// #2689: the reader asks a uv or PEP 751 project for its `uv.toml`
    /// (`no-sources`, `no-binary`), so selection hands it in; a `uv.toml`
    /// beside no such lock is left out.
    #[test]
    fn a_uv_toml_is_fetched_beside_a_uv_or_pep751_lock() {
        let entries = vec![
            blob("uv.lock"),
            blob("uv.toml"),
            blob("pep/pylock.toml"),
            blob("pep/uv.toml"),
            blob("script/tool.py.lock"),
            blob("script/uv.toml"),
            blob("node/package-lock.json"),
            blob("node/uv.toml"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        let asked: Vec<&str> = s
            .fetch_text
            .iter()
            .map(String::as_str)
            .filter(|path| path.ends_with("uv.toml"))
            .collect();
        assert_eq!(asked, vec!["pep/uv.toml", "script/uv.toml", "uv.toml"]);
        // With PyPI left out nothing reads them.
        let no_pypi = SelectOptions {
            ecosystems: Some(vec!["npm".into(), "gem".into()]),
            ..SelectOptions::default()
        };
        let s = select_paths(&entries, &no_pypi);
        assert!(
            !s.fetch_text.iter().any(|path| path.ends_with("uv.toml")),
            "{:?}",
            s.fetch_text
        );
    }

    /// #2689: Bundler's app config decides which Gemfile and lock Bundler
    /// loads and whether a mirror answers for the patch registry, so it is
    /// fetched beside a gem manifest or lock, and only when gems are
    /// selected.
    #[test]
    fn a_bundle_config_is_fetched_beside_a_gem_manifest() {
        let entries = vec![
            blob("Gemfile"),
            blob("Gemfile.lock"),
            blob(".bundle/config"),
            blob("lib/gems.locked"),
            blob("lib/.bundle/config"),
            blob("node/package-lock.json"),
            blob("node/.bundle/config"),
        ];
        let config = |s: &PathSelection| -> Vec<String> {
            let asked = s.fetch_text.iter();
            asked.filter(|p| p.ends_with("config")).cloned().collect()
        };
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(config(&s), vec![".bundle/config", "lib/.bundle/config"]);
        let no_gems = SelectOptions {
            ecosystems: Some(vec!["npm".into(), "pypi".into()]),
            ..SelectOptions::default()
        };
        let s = select_paths(&entries, &no_gems);
        assert_eq!(config(&s), Vec::<String>::new());
    }

    /// #2689: uv applies the settings file above a project that holds
    /// none, and which file holds settings is only known from content, so
    /// a nested uv root fetches every `uv.toml` and `pyproject.toml` above
    /// it; a root with no uv lock, or a file beside no root, pulls none in.
    #[test]
    fn a_nested_uv_root_fetches_the_uv_settings_files_above_it() {
        let entries = vec![
            blob("uv.toml"),
            blob("pyproject.toml"),
            blob("apps/pyproject.toml"),
            blob("apps/svc/uv.lock"),
            blob("apps/svc/pyproject.toml"),
            blob("other/uv.toml"),
            blob("tools/yarn.lock"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(s.roots, vec!["apps/svc", "tools"]);
        assert_eq!(
            s.fetch_text,
            vec![
                "apps/pyproject.toml",
                "apps/svc/pyproject.toml",
                "apps/svc/uv.lock",
                "pyproject.toml",
                "tools/yarn.lock",
                "uv.toml",
            ]
        );
    }

    /// #975: a nested root's PnP loader is judged by the `nodeLinker` of the
    /// rc files above it too, so those are fetched; a root without a loader
    /// (or an rc beside no root) does not pull them in.
    #[test]
    fn a_nested_pnp_root_fetches_the_yarnrc_files_above_it() {
        let entries = vec![
            blob(".yarnrc.yml"),
            blob("apps/.yarnrc.yml"),
            blob("apps/web/yarn.lock"),
            blob("apps/web/.pnp.cjs"),
            blob("other/.yarnrc.yml"),
            blob("tools/yarn.lock"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(s.roots, vec!["apps/web", "tools"]);
        assert_eq!(
            s.fetch_text,
            vec![
                ".yarnrc.yml",
                "apps/.yarnrc.yml",
                "apps/web/yarn.lock",
                "tools/yarn.lock"
            ]
        );
        assert_eq!(s.present_only, vec!["apps/web/.pnp.cjs"]);
    }

    #[test]
    fn rush_and_cargo_members_are_fetched_under_their_root() {
        let entries = vec![
            blob("rush.json"),
            blob("common/config/rush/pnpm-lock.yaml"),
            blob("common/config/rush/repo-state.json"),
            blob("common/config/subspaces/a/pnpm-lock.yaml"),
            blob("common/config/subspaces/a/repo-state.json"),
            blob("common/config/subspaces/a/b/repo-state.json"),
            blob("rs/Cargo.toml"),
            blob("rs/Cargo.lock"),
            blob("rs/crates/x/Cargo.toml"),
            blob("rs/vendor/foo/Cargo.toml"),
            blob("rs/target/debug/Cargo.toml"),
            blob("rs/vendor/serde/Cargo.toml"),
            blob("rs/vendor/serde/.cargo-checksum.json"),
            blob("rs/vendor/serde/tests/ui/Cargo.toml"),
            blob("rs/third_party/.cargo-checksum.json"),
            blob("rs/third_party/Cargo.toml"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(s.roots, vec!["", "rs"]);
        assert_eq!(
            s.fetch_text,
            vec![
                "common/config/rush/pnpm-lock.yaml",
                "common/config/subspaces/a/pnpm-lock.yaml",
                "rs/Cargo.lock",
                "rs/Cargo.toml",
                "rs/crates/x/Cargo.toml",
                "rs/vendor/foo/Cargo.toml"
            ]
        );
        assert_eq!(
            s.present_only,
            vec![
                "common/config/rush/repo-state.json",
                "common/config/subspaces/a/repo-state.json",
                "rush.json"
            ]
        );
    }

    #[test]
    fn a_maven_or_nuget_only_repo_still_names_one_marker_per_ecosystem() {
        let entries = vec![
            blob("svc/b/pom.xml"),
            blob("svc/a/pom.xml"),
            blob("test/pom.xml"),
            blob("app/nuget.config"),
            blob("src/Main.java"),
        ];
        let s = select_paths(&entries, &SelectOptions::default());
        assert!(s.roots.is_empty());
        assert!(s.fetch_text.is_empty());
        assert_eq!(s.present_only, vec!["app/nuget.config", "svc/a/pom.xml"]);
        let s = select_paths(
            &entries,
            &SelectOptions {
                project_roots: None,
                ecosystems: Some(vec!["npm".into()]),
                ..SelectOptions::default()
            },
        );
        assert!(s.present_only.is_empty());
    }

    #[test]
    fn explicit_roots_override_detection() {
        let entries = vec![blob("a/package-lock.json"), blob("b/yarn.lock")];
        let s = select_paths(
            &entries,
            &SelectOptions {
                project_roots: Some(vec!["b/".into(), "../x".into()]),
                ecosystems: None,
                ..SelectOptions::default()
            },
        );
        assert_eq!(s.roots, vec!["b"]);
        assert_eq!(s.fetch_text, vec!["b/yarn.lock"]);
        assert_eq!(s.ignored_sample[0].reason, "invalid_project_root");
    }

    #[test]
    fn path_safety() {
        for bad in [
            "", "/abs", "a/../b", "a//b", "./a", "a\\b", "a\u{0}b", "a\nb",
        ] {
            assert_eq!(safe_repo_path(bad), None, "{bad:?}");
        }
        assert_eq!(safe_repo_path("a/b.json").as_deref(), Some("a/b.json"));
        assert_eq!(safe_root_path("").as_deref(), Some(""));
        assert_eq!(safe_root_path("a/").as_deref(), Some("a"));
    }

    /// Beside a pnpm lock, the files of a Bazel workspace at that root are
    /// fetched, with the files a `MODULE.bazel` can include and the names
    /// of the `WORKSPACE` file: a rules_js hub in any of them can read the
    /// lock, and the engine routes a lock through a named registry only
    /// where it read every one. A pnpm root below the Bazel root has none.
    #[test]
    fn a_pnpm_root_fetches_the_files_of_its_bazel_workspace() {
        let bazel = [
            "MODULE.bazel",
            "WORKSPACE",
            "WORKSPACE.bazel",
            "WORKSPACE.bzlmod",
            "tools/npm.MODULE.bazel",
        ];
        let others = ["MODULE.bazel.lock", "BUILD.bazel", "tools/MODULE.bazel"];
        let files = bazel.iter().chain(&others).copied();
        let entries: Vec<_> = files.chain(["pnpm-lock.yaml"]).map(blob).collect();
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(s.roots, vec![""]);
        let mut wanted = bazel.to_vec();
        wanted.push("pnpm-lock.yaml");
        wanted.sort_unstable();
        assert_eq!(s.fetch_text, wanted);

        let entries: Vec<_> = ["MODULE.bazel", "WORKSPACE", "web/pnpm-lock.yaml"]
            .map(blob)
            .to_vec();
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(
            (s.roots, s.fetch_text),
            (vec!["web".into()], vec!["web/pnpm-lock.yaml".into()])
        );
    }

    /// A workspace that keeps one lock per member can have no lock at its
    /// root, and a hub can read a member's own lock: the root is known by
    /// its `pnpm-workspace.yaml`, and fetches the Bazel files beside it.
    #[test]
    fn a_pnpm_workspace_root_without_a_lock_fetches_its_bazel_files_too() {
        let files = [
            "MODULE.bazel",
            "WORKSPACE",
            "package.json",
            "packages/a/package.json",
            "packages/a/pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "tools/npm.MODULE.bazel",
        ];
        let entries: Vec<_> = files.map(blob).to_vec();
        let s = select_paths(&entries, &SelectOptions::default());
        for file in ["MODULE.bazel", "WORKSPACE", "tools/npm.MODULE.bazel"] {
            assert!(
                s.fetch_text.iter().any(|path| path == file),
                "{file}: roots {:?}, fetched {:?}",
                s.roots,
                s.fetch_text
            );
        }
    }

    /// Beside a gem lock, the files of a Bazel workspace at that root are
    /// fetched, with the files a `MODULE.bazel` can include: the engine
    /// reads which sha256 a rules_ruby hub holds a gem to. A root with
    /// neither a gem lock nor a pnpm lock fetches none of them.
    #[test]
    fn a_gem_root_fetches_the_files_of_its_bazel_workspace() {
        let bazel = [
            "MODULE.bazel",
            "WORKSPACE",
            "WORKSPACE.bazel",
            "WORKSPACE.bzlmod",
            "tools/gems.MODULE.bazel",
        ];
        let others = ["MODULE.bazel.lock", "BUILD.bazel", "tools/MODULE.bazel"];
        let files = bazel.iter().chain(&others).copied();
        for (lock, fetched) in [
            ("Gemfile.lock", true),
            ("gems.locked", true),
            ("package-lock.json", false),
        ] {
            let entries: Vec<_> = files.clone().chain([lock]).map(blob).collect();
            let s = select_paths(&entries, &SelectOptions::default());
            assert_eq!(s.roots, vec![""], "{lock}");
            let mut wanted: Vec<&str> = if fetched { bazel.to_vec() } else { Vec::new() };
            wanted.push(lock);
            wanted.sort_unstable();
            assert_eq!(s.fetch_text, wanted, "{lock}");
        }
        // Nor does a run that leaves gem out, whose rewriter is not asked.
        let both = files.clone().chain(["Gemfile.lock", "package-lock.json"]);
        let entries: Vec<_> = both.map(blob).collect();
        let only = |ecosystem: &str| SelectOptions {
            ecosystems: Some(vec![ecosystem.into()]),
            ..SelectOptions::default()
        };
        let fetched = |ecosystem: &str| {
            let fetched = select_paths(&entries, &only(ecosystem)).fetch_text;
            fetched.iter().any(|path| path == "MODULE.bazel")
        };
        assert!(fetched("gem") && !fetched("npm"));
        // A gem root below the Bazel root has no file of the workspace.
        let entries: Vec<_> = ["MODULE.bazel", "svc/Gemfile.lock"].map(blob).to_vec();
        let s = select_paths(&entries, &SelectOptions::default());
        assert_eq!(
            (s.roots, s.fetch_text),
            (vec!["svc".into()], vec!["svc/Gemfile.lock".into()])
        );
    }

    #[test]
    fn candidate_listing_is_sorted_and_names_the_vendored_ledger_only() {
        let listed = candidate_files();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        assert!(listed.iter().any(|f| f == ".socket/vendor/state.json"));
        // v5 hosted mode keeps no ledger, so the pre-v5 one is never read.
        assert!(!listed
            .iter()
            .any(|f| f == ".socket/vendor/redirect-state.json"));
        assert!(listed.iter().any(|f| f == "package-lock.json"));
    }
}
