use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::listing::{list_dir_sync, ListedEntry};
use super::types::{CrawledPackage, CrawlerOptions};
use crate::patch::path_safety;
use crate::utils::fs::{is_dir_sync, read_regular_to_string, run_blocking};
use crate::vendor::go_build_list::{self, Selection};
use crate::vendor::go_sum_edit::go_sum_lines;
use crate::vendor::{go_mod_edit, go_workspace};

#[cfg(test)]
mod oracle;

// ---------------------------------------------------------------------------
// Case-encoding helpers
// ---------------------------------------------------------------------------

/// Encode a Go module path for the filesystem.
///
/// Go's module cache uses case-encoding: uppercase letters are replaced
/// with `!` followed by the lowercase letter.
/// e.g., `"github.com/Azure/azure-sdk"` -> `"github.com/!azure/azure-sdk"`
pub fn encode_module_path(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for ch in path.chars() {
        if ch.is_ascii_uppercase() {
            encoded.push('!');
            encoded.push(ch.to_ascii_lowercase());
        } else {
            encoded.push(ch);
        }
    }
    encoded
}

/// Decode a case-encoded Go module path.
///
/// Reverses the encoding: `!` followed by a lowercase letter becomes the
/// uppercase letter.
/// e.g., `"github.com/!azure/azure-sdk"` -> `"github.com/Azure/azure-sdk"`
pub fn decode_module_path(encoded: &str) -> String {
    let mut decoded = String::with_capacity(encoded.len());
    let mut chars = encoded.chars();
    while let Some(ch) = chars.next() {
        if ch == '!' {
            if let Some(next) = chars.next() {
                decoded.push(next.to_ascii_uppercase());
            } else {
                // A lone trailing `!` is not a valid escape — Go's encoder
                // never emits one. Preserve it rather than silently dropping
                // it, so decoding an unexpected/corrupt directory name never
                // loses bytes from the path.
                decoded.push('!');
            }
        } else {
            decoded.push(ch);
        }
    }
    decoded
}

// ---------------------------------------------------------------------------
// GoCrawler
// ---------------------------------------------------------------------------

/// Go module ecosystem crawler for discovering modules in the Go module cache
/// (`$GOMODCACHE` or `$GOPATH/pkg/mod/`).
pub struct GoCrawler;

impl GoCrawler {
    /// Create a new `GoCrawler`.
    pub fn new() -> Self {
        Self
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /// Get the Go module cache paths.
    ///
    /// In global mode (or with `--global-prefix`), returns the module cache
    /// directory directly.
    ///
    /// In local mode, only returns the cache path if the cwd contains a
    /// `go.mod` or `go.sum` file, or the `go.work` in effect (i.e., is a Go
    /// project).
    pub async fn get_module_cache_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        if options.global || options.global_prefix.is_some() {
            if let Some(ref custom) = options.global_prefix {
                return Ok(vec![custom.clone()]);
            }
            return Ok(Self::get_gomodcache().map_or_else(Vec::new, |p| vec![p]));
        }

        // Local mode: only scan if this looks like a Go project
        let has_go_mod = tokio::fs::metadata(options.cwd.join("go.mod"))
            .await
            .is_ok();
        let has_go_sum = tokio::fs::metadata(options.cwd.join("go.sum"))
            .await
            .is_ok();

        // A go.work root with no module of its own builds its members.
        let has_go_work = go_workspace::root_work_file(&options.cwd).is_some();

        if has_go_mod || has_go_sum || has_go_work {
            return Ok(Self::get_gomodcache().map_or_else(Vec::new, |p| vec![p]));
        }

        // Not a Go project — return empty
        Ok(Vec::new())
    }

    /// Crawl the Go module cache and return all discovered packages.
    ///
    /// A local project only gets the modules its build's sum files record
    /// and its go.mod files require, each looked up in the cache
    /// ([`go_sum_scope`], [`locate_module`]), so a module another project
    /// left in `GOMODCACHE` is never crawled and the cache tree is not
    /// walked. `--global`, `--global-prefix` and a project those files do
    /// not speak for ([`go_sum_scope`] lists the cases) walk the whole
    /// cache.
    ///
    /// Once the scope is read, the lookup or the walk is one blocking-pool
    /// task (a module cache holds tens of thousands of directories; one
    /// runtime hop per readdir and stat dominated the crawl). The walk
    /// visits entries in the same
    /// depth-first, readdir order as before so the first-seen PURL dedup
    /// keeps the same winners; located modules come out in sum-file order.
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        let cache_paths = self
            .get_module_cache_paths(options)
            .await
            .unwrap_or_default();
        if cache_paths.is_empty() {
            return Vec::new();
        }
        let scope = if options.global || options.global_prefix.is_some() {
            None
        } else {
            go_sum_scope(&options.cwd).await
        };

        run_blocking(move || {
            let mut packages = Vec::new();
            let mut seen = HashSet::new();
            for cache_path in &cache_paths {
                match &scope {
                    Some(recorded) => {
                        locate_recorded(cache_path, recorded, &mut seen, &mut packages)
                    }
                    None => scan_cache_sync(cache_path, &mut seen, &mut packages),
                }
            }
            packages
        })
        .await
    }

    /// Find specific packages by PURL in the module cache.
    ///
    /// The per-PURL probes (a stat plus the partial-extraction marker stat)
    /// run together as one blocking-pool task.
    pub async fn find_by_purls(
        &self,
        cache_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        if purls.is_empty() {
            return Ok(HashMap::new());
        }
        let cache_path = cache_path.to_path_buf();
        let purls = purls.to_vec();
        Ok(run_blocking(move || find_by_purls_sync(&cache_path, &purls)).await)
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// The module cache go itself uses ([`crate::utils::go_env::gomodcache`]):
    /// `GOMODCACHE`, else the first `GOPATH` entry's `pkg/mod`, else
    /// `$HOME/go/pkg/mod`. Each setting resolves as go resolves it: the
    /// environment, then the `go env -w` file ([`crate::utils::go_env`]), so
    /// a cache configured with `go env -w GOMODCACHE=…` is the one crawled
    /// (#344). `None` when go has no module cache.
    pub(crate) fn get_gomodcache() -> Option<PathBuf> {
        crate::utils::go_env::gomodcache(
            &crate::utils::go_env::go_env,
            crate::utils::fs::home_dir().as_deref(),
        )
    }

    /// The unit tests' entry point to [`parse_versioned_dir`] (the walk
    /// itself calls the free function on the blocking pool).
    #[cfg(test)]
    async fn parse_versioned_dir(
        &self,
        base_path: &Path,
        dir_path: &Path,
        seen: &mut HashSet<String>,
    ) -> Option<CrawledPackage> {
        parse_versioned_dir(base_path, dir_path, seen)
    }
}

impl Default for GoCrawler {
    fn default() -> Self {
        Self::new()
    }
}

/// Blocking body of [`GoCrawler::find_by_purls`].
fn find_by_purls_sync(cache_path: &Path, purls: &[String]) -> HashMap<String, CrawledPackage> {
    let mut result: HashMap<String, CrawledPackage> = HashMap::new();

    for purl in purls {
        if let Some((module_path, version)) = crate::utils::purl::parse_golang_purl(purl) {
            if let Some(pkg) = locate_module(cache_path, &module_path, &version, purl.clone()) {
                result.insert(purl.clone(), pkg);
            }
        }
    }

    result
}

/// The extracted cache directory of `module_path@version` under
/// `cache_path`, reported under `purl`: the one lookup behind
/// [`GoCrawler::find_by_purls`] and the `go.sum`-scoped crawl.
fn locate_module(
    cache_path: &Path,
    module_path: &str,
    version: &str,
    purl: String,
) -> Option<CrawledPackage> {
    // SECURITY: `module_path`/`version` come straight from an untrusted
    // manifest PURL or project `go.sum` and are joined onto the cache root
    // below. In global mode the resolved directory is patched IN PLACE (no
    // `replace`-redirect backend stands between the crawler and disk), so
    // a tampered coordinate with a `..` segment must not be able to escape
    // the cache. Reject fail-closed before the `is_dir` probe — the twin
    // of the deno crawler's `is_safe_jsr_component` gate.
    if !is_safe_module_coordinate(module_path, version) {
        return None;
    }
    // Encode the module path AND the version for the filesystem.
    // Go case-escapes both halves of the directory name, so a
    // version like `v1.0.0-RC1` must be looked up as
    // `v1.0.0-!r!c1` or the directory is never found.
    let encoded = encode_module_path(module_path);
    let encoded_version = encode_module_path(version);

    // Go module cache layout: <encoded-module-path>@<encoded-version>/
    let module_dir = cache_path.join(format!("{encoded}@{encoded_version}"));

    if !is_dir_sync(&module_dir) || is_partially_extracted(cache_path, &encoded, &encoded_version) {
        return None;
    }
    let (namespace, name) = split_module_path(module_path);
    Some(CrawledPackage {
        name: name.to_string(),
        version: version.to_string(),
        namespace: Some(namespace.to_string()),
        purl,
        path: module_dir,
    })
}

/// The `(module, version)` pairs a local project's crawl looks up in the
/// cache: [`module_scope`] of every module go builds for it, and for a
/// workspace the zip lines of its sum file as well.
///
/// The modules built are the project's own in module mode, and every
/// `use` member of the workspace in effect otherwise
/// ([`go_workspace::load`], the reader hosted and vendored modes use): a
/// workspace build selects one version of a module for all its members,
/// whichever of them the scan runs in. go checks each module zip it links
/// against those members' `go.sum` files and the workspace's sum file
/// (the work file's name with `.sum` appended: `go.work.sum`, or
/// `ci.work.sum` under `GOWORK=/x/ci.work`), and records there one no
/// member's `go.sum` lists. So a module that provides a package to the
/// build has a zip line in one of them or is required by a member.
///
/// Two states leave a module the build links out of those files, and the
/// module graph ([`go_workspace::GoWorkspace::read_graph`], the go.mod
/// files `apply` reads) answers for both:
///
/// - A workspace whose sum file is missing or behind (go writes it at the
///   first build that needs it, and git often ignores it) may link a
///   version a dependency raised past every member's require. The
///   version the workspace's graph selects of each module the files name
///   is added, and every version it selects where the sum files do not
///   list what the build links.
/// - A module Socket replaced that only a dependency requires: go records
///   no zip line for a version a replace takes over (`go mod tidy` drops
///   the line, and a workspace sum file written anew never gets it), and
///   an unpruned go.mod or an untidy workspace member does not require
///   it. Each version a Socket replace names is added while the build
///   selects it, or the files cannot say (the answer `apply` goes by), so
///   a patch the build still links is never lost to the scope.
///
/// A `use` member another member requires is left out: go builds it from
/// its directory, never from the cache. `cwd` under a workspace that does
/// not `use` its go.mod is scoped as the module it is: go refuses to
/// build it there, and its own files are what `GOWORK=off` builds.
///
/// `None`, and the crawl walks the whole cache, when those files are not
/// the build's or cannot be read:
///
/// - `-modfile` names another file, with its own `.sum` (go refuses it in
///   a workspace);
/// - go refuses the workspace: an invalid `GOWORK`, a work file it cannot
///   read or parse, or one that uses no module;
/// - a member's go.mod cannot be read, or the member is outside the
///   repository root, where no project file is read;
/// - a sum file is there but cannot be read;
/// - a workspace's sum files do not list what it links (it has no sum
///   file, or a member has no `go.sum` and is one [`module_scope`] cannot
///   speak for) and a go.mod its module graph needs is not in the module
///   cache;
/// - in module mode, the module has no `go.sum` and is one
///   [`module_scope`] cannot speak for.
async fn go_sum_scope(cwd: &Path) -> Option<Vec<(String, String)>> {
    if go_workspace::modfile_setting(cwd).is_some() {
        return None;
    }
    let mut ws = match go_workspace::load(cwd).await {
        go_workspace::Loaded::Invalid(_) => return None,
        go_workspace::Loaded::Workspace(ws)
            if ws.member_at(cwd).is_some()
                || tokio::fs::metadata(cwd.join("go.mod")).await.is_err() =>
        {
            ws
        }
        go_workspace::Loaded::None | go_workspace::Loaded::Workspace(_) => {
            return own_module_scope(cwd).await
        }
    };
    if ws.members.is_empty() {
        return None;
    }
    let mut scope = Vec::new();
    let mut replaces = ws.replaces();
    // Whether the sum files list what the build links. A member with no
    // go.sum whose unpruned go.mod has requires is not listed by its own
    // files: what its requires need in turn is named by the module graph.
    let mut listed = true;
    for member in &ws.members {
        let go_mod = member.go_mod.as_deref()?;
        let go_sum = match &member.go_sum {
            Some(text) => SumFile::Text(text.clone()),
            None => read_sum(&member.dir.join("go.sum")).await,
        };
        if matches!(go_sum, SumFile::Unreadable) {
            return None;
        }
        match module_scope(Some(go_mod), go_sum) {
            Some(pairs) => scope.extend(pairs),
            None => {
                listed = false;
                scope.extend(go_mod_edit::parse_required_versions(go_mod));
            }
        }
        replaces.extend(go_mod_edit::parse_replace_entries(go_mod));
    }
    let mut work_sum = ws.work_file.clone().into_os_string();
    work_sum.push(".sum");
    match read_sum(Path::new(&work_sum)).await {
        SumFile::Text(text) => scope.extend(zip_lines(&text)),
        SumFile::Absent => listed = false,
        SumFile::Unreadable => return None,
    }
    ws.read_graph().await;
    let graph = ws.module_graph()?;
    if !listed && !graph.complete {
        return None;
    }
    // Sum files that list what the build links leave the graph only the
    // version of a module they name to correct; otherwise the build list
    // is the bound.
    let named: HashSet<String> = scope.iter().map(|(module, _)| module.clone()).collect();
    scope.extend(
        graph
            .selected
            .into_iter()
            .filter(|(module, _)| !listed || named.contains(module)),
    );
    let replaced = socket_replaced(replaces, &scope);
    scope.extend(
        replaced
            .into_iter()
            .filter(|(module, version)| may_be_built(&ws.selection(module, version))),
    );
    // go builds a `use` member from its directory, at no version.
    let members: HashSet<String> = ws
        .members
        .iter()
        .filter_map(|member| go_mod_edit::module_path(member.go_mod.as_deref()?))
        .collect();
    scope.retain(|(module, _)| !members.contains(module));
    Some(scope)
}

/// Whether a Socket-replaced version stays in the scope: the build selects
/// it, or the files cannot say which version it selects. Only a definite
/// answer that it is not built drops it.
fn may_be_built(selection: &Selection) -> bool {
    matches!(
        selection,
        Selection::Selected | Selection::Unknown | Selection::Unproven
    )
}

/// [`go_sum_scope`] of the module at `cwd` on its own.
async fn own_module_scope(cwd: &Path) -> Option<Vec<(String, String)>> {
    let go_mod = read_regular_to_string(&cwd.join("go.mod"))
        .await
        .ok()
        .map(|text| go_mod_edit::normalize_for_read(&text));
    let mut scope = module_scope(go_mod.as_deref(), read_sum(&cwd.join("go.sum")).await)?;
    let replaces = go_mod
        .as_deref()
        .map(go_mod_edit::parse_replace_entries)
        .unwrap_or_default();
    for (module, version) in socket_replaced(replaces, &scope) {
        if go_build_list::module_selection(cwd, &module, &version)
            .await
            .is_some_and(|selection| may_be_built(&selection))
        {
            scope.push((module, version));
        }
    }
    Some(scope)
}

/// Each `(module, version)` a Socket replace of `replaces` names that
/// `scope` does not list, once.
fn socket_replaced(
    replaces: Vec<go_mod_edit::ReplaceEntry>,
    scope: &[(String, String)],
) -> Vec<(String, String)> {
    let mut listed: HashSet<(String, String)> = scope.iter().cloned().collect();
    replaces
        .into_iter()
        .filter(|entry| entry.socket_owned())
        .filter_map(|entry| Some((entry.module, entry.version?)))
        .filter(|pair| listed.insert(pair.clone()))
        .collect()
}

/// A sum file as the scope reads it: its text, or why there is none.
enum SumFile {
    Text(String),
    Absent,
    /// There, but not readable: it may record more than the scope knows.
    Unreadable,
}

async fn read_sum(path: &Path) -> SumFile {
    match read_regular_to_string(path).await {
        Ok(text) => SumFile::Text(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SumFile::Absent,
        Err(_) => SumFile::Unreadable,
    }
}

/// The `(module, version)` of every module-zip line of a sum file
/// (`/go.mod` lines hash only a manifest and are skipped), in file order.
fn zip_lines(sum: &str) -> impl Iterator<Item = (String, String)> + '_ {
    go_sum_lines(sum)
        .filter(|line| !line.go_mod)
        .map(|line| (line.module.to_string(), line.version.to_string()))
}

/// One module's share of [`go_sum_scope`]: the [`zip_lines`] of its
/// `go.sum`, then every `require` of its go.mod (`go_mod`, normalized for
/// reading; `None` when it cannot be read) not already listed, sorted. The
/// requires keep a module the project still builds against when its own
/// go.sum lines are gone: a `replace`d module's go.sum records only the
/// replacement (the hosted rewrite drops the original's lines, as
/// `go mod tidy` does).
///
/// A module with no `go.sum` is scoped to its requires alone when they
/// are its build list: a go.mod that prunes the module graph (go 1.17 or
/// later) requires every module that provides a package to the build, and
/// one with no requires has no module graph. So a module on the standard
/// library alone crawls nothing: the modules other projects left in the
/// cache are not this project's.
///
/// `None` when the two files do not speak for the module's build: its
/// `go.sum` is there but cannot be read, or there is none and go.mod
/// cannot be read, or is an older one with requires (their own
/// requirements are part of its build, and only the go.mod files in the
/// cache name them).
fn module_scope(go_mod: Option<&str>, go_sum: SumFile) -> Option<Vec<(String, String)>> {
    let required = go_mod.map(go_mod_edit::parse_required_versions);
    let text = match go_sum {
        SumFile::Text(text) => text,
        SumFile::Absent => {
            let (go_mod, required) = (go_mod?, required.as_ref()?);
            if !required.is_empty() && !go_mod_edit::prunes_module_graph(go_mod) {
                return None;
            }
            String::new()
        }
        SumFile::Unreadable => return None,
    };
    let mut scope: Vec<(String, String)> = zip_lines(&text).collect();
    if let Some(required) = required {
        let listed: HashSet<(String, String)> = scope.iter().cloned().collect();
        let mut required: Vec<(String, String)> = required
            .into_iter()
            .filter(|pair| !listed.contains(pair))
            .collect();
        required.sort();
        scope.extend(required);
    }
    Some(scope)
}

/// Look up each `recorded` module in cache root `cache_path` instead of
/// walking it. A coordinate the walk could never report
/// ([`walk_reaches`]) is skipped, so the result is a subset of
/// [`scan_cache_sync`]'s.
fn locate_recorded(
    cache_path: &Path,
    recorded: &[(String, String)],
    seen: &mut HashSet<String>,
    results: &mut Vec<CrawledPackage>,
) {
    for (module_path, version) in recorded {
        if !walk_reaches(module_path, version) {
            continue;
        }
        let purl = crate::utils::purl::build_golang_purl(module_path, version);
        if seen.contains(&purl) {
            continue;
        }
        if let Some(pkg) = locate_module(cache_path, module_path, version, purl.clone()) {
            seen.insert(purl);
            results.push(pkg);
        }
    }
}

/// Whether [`scan_cache_sync`] can report `module_path@version`: no
/// segment is hidden, the first is not the root `cache/` metadata
/// directory, and neither half holds the `@` the walk splits on (Go allows
/// none of these in a real module coordinate).
fn walk_reaches(module_path: &str, version: &str) -> bool {
    !module_path.split('/').any(|s| s.starts_with('.'))
        && module_path.split('/').next() != Some("cache")
        && !module_path.contains('@')
        && !version.contains('@')
}

/// Walk one module cache root.
///
/// Go module cache has a hierarchical structure:
/// `<cache>/github.com/user/project@v1.0.0/`
///
/// We walk the tree looking for directories whose name contains `@`
/// (the version separator), which marks a versioned module. Depth-first
/// in readdir order with an explicit stack (each frame is one directory's
/// listing and the index of its next entry), so packages come out in the
/// order the recursive walk produced them.
fn scan_cache_sync(
    base_path: &Path,
    seen: &mut HashSet<String>,
    results: &mut Vec<CrawledPackage>,
) {
    let mut stack: Vec<(std::path::PathBuf, Vec<ListedEntry>, usize)> =
        vec![(base_path.to_path_buf(), list_dir_sync(base_path), 0)];
    while let Some((current_path, entries, next)) = stack.last_mut() {
        let Some(entry) = entries.get(*next) else {
            stack.pop();
            continue;
        };
        *next += 1;
        if !entry.is_dir(current_path) {
            continue;
        }

        let name = &entry.name;
        let dir_name_str = name.to_string_lossy();

        // Skip hidden directories anywhere, and the module cache's
        // `cache/` metadata directory — but ONLY at the cache root.
        // The download cache lives at `<root>/cache`; a `cache` path
        // component deeper in the tree is a legitimate module name
        // (e.g. `github.com/go-redis/cache/v9@v9.0.0`) and must not be
        // pruned, or the versioned dir beneath it is never discovered.
        if dir_name_str.starts_with('.')
            || (dir_name_str == "cache" && current_path.as_path() == base_path)
        {
            continue;
        }

        // Build the child path from the raw `OsStr` rather than the
        // lossy UTF-8 rendering, so non-UTF-8 directory names still
        // resolve to the correct on-disk path.
        let full_path = current_path.join(name);

        // Check if this directory has `@` in its name (versioned module)
        let versioned = dir_name_str.contains('@');
        drop(dir_name_str);
        if versioned {
            if let Some(pkg) = parse_versioned_dir(base_path, &full_path, seen) {
                results.push(pkg);
            }
        } else {
            // Descend into subdirectories
            let listing = list_dir_sync(&full_path);
            stack.push((full_path, listing, 0));
        }
    }
}

/// Parse a versioned directory (containing `@`) into a `CrawledPackage`.
fn parse_versioned_dir(
    base_path: &Path,
    dir_path: &Path,
    seen: &mut HashSet<String>,
) -> Option<CrawledPackage> {
    // Get the relative path from the cache root.
    // Normalize to forward slashes so PURLs are correct on Windows.
    let rel_path = dir_path.strip_prefix(base_path).ok()?;
    let rel_str = rel_path.to_string_lossy().replace('\\', "/");

    // Find the last `@` to split module path and version
    let at_idx = rel_str.rfind('@')?;
    let encoded_module_path = &rel_str[..at_idx];
    let version = &rel_str[at_idx + 1..];

    if encoded_module_path.is_empty() || version.is_empty() {
        return None;
    }

    // `version` is still the ENCODED on-disk form here, which is what
    // the marker path is keyed by.
    if is_partially_extracted(base_path, encoded_module_path, version) {
        return None;
    }

    // Decode case-encoding. Go escapes uppercase letters in BOTH the
    // module path and the version, so a pre-release tag such as
    // `v1.0.0-RC1` lands on disk as `v1.0.0-!r!c1`. Decoding only the
    // path would leave an escaped version in the PURL.
    let module_path = decode_module_path(encoded_module_path);
    let version = decode_module_path(version);

    let purl = crate::utils::purl::build_golang_purl(&module_path, &version);

    if seen.contains(&purl) {
        return None;
    }
    seen.insert(purl.clone());

    let (namespace, name) = split_module_path(&module_path);

    Some(CrawledPackage {
        name: name.to_string(),
        version: version.to_string(),
        namespace: Some(namespace.to_string()),
        purl,
        path: dir_path.to_path_buf(),
    })
}

/// Split a module path into (namespace, name).
///
/// e.g., `"github.com/gin-gonic/gin"` -> `("github.com/gin-gonic", "gin")`
/// e.g., `"golang.org/x/text"` -> `("golang.org/x", "text")`
fn split_module_path(module_path: &str) -> (&str, &str) {
    match module_path.rfind('/') {
        Some(idx) => (&module_path[..idx], &module_path[idx + 1..]),
        None => ("", module_path),
    }
}

/// Whether a `(module_path, version)` pair parsed from an untrusted PURL is
/// safe to join onto the module-cache root in [`GoCrawler::find_by_purls`].
///
/// A Go module path legitimately contains `/` separators
/// (`github.com/foo/bar`), so it is validated per segment via
/// [`path_safety::is_safe_multi_segment`] — a real path never has an empty,
/// `.`, or `..` segment, and absolute paths are rejected too. A version is a
/// single segment ([`path_safety::is_safe_single_segment`]). Both helpers
/// reject backslashes, NULs, and `:` — a Windows drive-relative coordinate
/// (`C:evil`, `C:/evil`) joins as an absolute path. This mirrors the
/// `go_redirect` coordinate guard and fails closed so a tampered manifest PURL
/// cannot traverse out of the cache.
fn is_safe_module_coordinate(module_path: &str, version: &str) -> bool {
    path_safety::is_safe_multi_segment(module_path) && path_safety::is_safe_single_segment(version)
}

/// Whether Go's partial-extraction marker exists for an (encoded) module
/// coordinate under `cache_path`.
///
/// Go (≥1.14.2) extracts a module zip in place at its final
/// `<path>@<version>` location, creating
/// `cache/download/<path>/@v/<version>.partial` first and removing it only
/// after extraction succeeds (`cmd/go/internal/modfetch/fetch.go` — the
/// marker exists "to prevent other processes from reading the directory if
/// we crash"). A dir whose marker survives is incomplete: Go treats it as
/// not downloaded (`DownloadDirPartialError`) and deletes + re-extracts it
/// on next use, destroying anything patched into it. Both the scan and the
/// PURL lookup must therefore skip it. Mirrors Go's `os.Stat(partialPath)`
/// succeeded check in `DownloadDir`; both halves of the coordinate are the
/// case-ENCODED on-disk forms, matching Go's `CachePath(mod, "partial")`.
fn is_partially_extracted(cache_path: &Path, encoded_module: &str, encoded_version: &str) -> bool {
    let marker = cache_path
        .join("cache")
        .join("download")
        .join(encoded_module)
        .join("@v")
        .join(format!("{encoded_version}.partial"));
    std::fs::metadata(&marker).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_module_path_no_uppercase() {
        assert_eq!(
            encode_module_path("github.com/gin-gonic/gin"),
            "github.com/gin-gonic/gin"
        );
    }

    #[test]
    fn test_encode_module_path_with_uppercase() {
        assert_eq!(
            encode_module_path("github.com/Azure/azure-sdk-for-go"),
            "github.com/!azure/azure-sdk-for-go"
        );
    }

    #[test]
    fn test_encode_module_path_multiple_uppercase() {
        assert_eq!(
            encode_module_path("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
    }

    #[test]
    fn test_decode_module_path_no_encoding() {
        assert_eq!(
            decode_module_path("github.com/gin-gonic/gin"),
            "github.com/gin-gonic/gin"
        );
    }

    #[test]
    fn test_decode_module_path_with_encoding() {
        assert_eq!(
            decode_module_path("github.com/!azure/azure-sdk-for-go"),
            "github.com/Azure/azure-sdk-for-go"
        );
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let original = "github.com/Azure/azure-sdk-for-go";
        assert_eq!(decode_module_path(&encode_module_path(original)), original);

        let original2 = "github.com/BurntSushi/toml";
        assert_eq!(
            decode_module_path(&encode_module_path(original2)),
            original2
        );

        let original3 = "github.com/gin-gonic/gin";
        assert_eq!(
            decode_module_path(&encode_module_path(original3)),
            original3
        );
    }

    #[test]
    fn test_decode_module_path_lone_trailing_bang_preserved() {
        // A lone trailing `!` is not a valid Go escape. Decoding must not
        // silently drop it (data loss on a corrupt directory name) — it is
        // preserved verbatim instead.
        assert_eq!(decode_module_path("foo!"), "foo!");
        assert_eq!(decode_module_path("github.com/foo!"), "github.com/foo!");
        // A valid escape followed by a lone trailing `!` keeps both.
        assert_eq!(decode_module_path("!azure!"), "Azure!");
    }

    #[test]
    fn test_split_module_path() {
        let (ns, name) = split_module_path("github.com/gin-gonic/gin");
        assert_eq!(ns, "github.com/gin-gonic");
        assert_eq!(name, "gin");

        let (ns, name) = split_module_path("golang.org/x/text");
        assert_eq!(ns, "golang.org/x");
        assert_eq!(name, "text");

        let (ns, name) = split_module_path("gopkg.in/yaml.v3");
        assert_eq!(ns, "gopkg.in");
        assert_eq!(name, "yaml.v3");

        // A module path with NO slash is legal (e.g. `gotest.tools` through
        // v2): the whole path is the name and the namespace is empty.
        let (ns, name) = split_module_path("gotest.tools");
        assert_eq!(ns, "");
        assert_eq!(name, "gotest.tools");
    }

    #[tokio::test]
    async fn test_find_by_purls_basic() {
        let dir = tempfile::tempdir().unwrap();

        // Create a fake module directory: github.com/gin-gonic/gin@v1.9.1
        let module_dir = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let purls = vec![
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1".to_string(),
            "pkg:golang/github.com/missing/pkg@v0.1.0".to_string(),
        ];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:golang/github.com/gin-gonic/gin@v1.9.1"));
        assert!(!result.contains_key("pkg:golang/github.com/missing/pkg@v0.1.0"));

        let pkg = &result["pkg:golang/github.com/gin-gonic/gin@v1.9.1"];
        assert_eq!(pkg.name, "gin");
        assert_eq!(pkg.version, "v1.9.1");
        assert_eq!(pkg.namespace, Some("github.com/gin-gonic".to_string()));
    }

    #[tokio::test]
    async fn test_find_by_purls_case_encoded() {
        let dir = tempfile::tempdir().unwrap();

        // Create a case-encoded module directory
        let module_dir = dir
            .path()
            .join("github.com")
            .join("!azure")
            .join("azure-sdk-for-go@v1.0.0");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let purls = vec!["pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        let pkg = &result["pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0"];
        assert_eq!(pkg.name, "azure-sdk-for-go");
        assert_eq!(pkg.namespace, Some("github.com/Azure".to_string()));
    }

    #[tokio::test]
    async fn test_crawl_all_tempdir() {
        let dir = tempfile::tempdir().unwrap();

        // Create fake module directories
        let gin_dir = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&gin_dir).await.unwrap();

        let text_dir = dir.path().join("golang.org").join("x").join("text@v0.14.0");
        tokio::fs::create_dir_all(&text_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 2);

        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert!(purls.contains("pkg:golang/github.com/gin-gonic/gin@v1.9.1"));
        assert!(purls.contains("pkg:golang/golang.org/x/text@v0.14.0"));
    }

    #[tokio::test]
    async fn test_crawl_all_deduplication() {
        let dir = tempfile::tempdir().unwrap();

        // Create a single module
        let gin_dir = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&gin_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(
            packages[0].purl,
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1"
        );
    }

    #[tokio::test]
    async fn test_crawl_all_skips_cache_dir() {
        let dir = tempfile::tempdir().unwrap();

        // Create a real module
        let gin_dir = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&gin_dir).await.unwrap();

        // Create a "cache" dir (should be skipped)
        let cache_dir = dir.path().join("cache").join("download").join("sumdb");
        tokio::fs::create_dir_all(&cache_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
    }

    #[tokio::test]
    async fn test_local_mode_no_go_mod_returns_empty() {
        let dir = tempfile::tempdir().unwrap();

        // No go.mod or go.sum in cwd
        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let paths = crawler.get_module_cache_paths(&options).await.unwrap();
        assert!(paths.is_empty());
    }

    #[tokio::test]
    async fn test_crawl_case_encoded_modules() {
        let dir = tempfile::tempdir().unwrap();

        // Create case-encoded module
        let azure_dir = dir
            .path()
            .join("github.com")
            .join("!azure")
            .join("azure-sdk-for-go@v1.0.0");
        tokio::fs::create_dir_all(&azure_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(
            packages[0].purl,
            "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0"
        );
        assert_eq!(packages[0].name, "azure-sdk-for-go");
        assert_eq!(packages[0].namespace, Some("github.com/Azure".to_string()));
    }

    /// `rel_str = "@v1.0.0"` — the dir literally lives at the cache
    /// root with a leading `@`. `rfind('@')` returns 0,
    /// `encoded_module_path = ""`. The empty-prefix guard in
    /// parse_versioned_dir must return None rather than emit a
    /// `("", "v1.0.0")` ghost package with an empty module path.
    #[tokio::test]
    async fn test_parse_versioned_dir_empty_module_path_guard() {
        let base = std::path::Path::new("/cache");
        let dir = std::path::Path::new("/cache/@v1.0.0");
        let mut seen = HashSet::new();
        let crawler = GoCrawler;
        let result = crawler.parse_versioned_dir(base, dir, &mut seen).await;
        assert!(
            result.is_none(),
            "empty encoded module path must yield None"
        );
    }

    // -- Regression tests -------------------------------------------------

    #[tokio::test]
    async fn test_crawl_finds_module_with_cache_path_component() {
        // The `cache` skip must only apply at the cache root, not to a
        // legitimate `cache` segment inside a module path. Without the
        // fix, `github.com/go-redis/cache/v9@v9.0.0` is pruned entirely.
        let dir = tempfile::tempdir().unwrap();

        let cache_module = dir
            .path()
            .join("github.com")
            .join("go-redis")
            .join("cache")
            .join("v9@v9.0.0");
        tokio::fs::create_dir_all(&cache_module).await.unwrap();

        // And the real top-level `cache/` metadata dir must still be skipped.
        let metadata = dir.path().join("cache").join("download").join("sumdb");
        tokio::fs::create_dir_all(&metadata).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(packages.len(), 1, "only the real module should be found");
        assert!(purls.contains("pkg:golang/github.com/go-redis/cache/v9@v9.0.0"));
    }

    #[tokio::test]
    async fn test_crawl_decodes_uppercase_version() {
        // Go case-escapes uppercase letters in the version too. A pre-release
        // tag `v1.0.0-RC1` is stored on disk as `v1.0.0-!r!c1` and must be
        // decoded back when forming the PURL.
        let dir = tempfile::tempdir().unwrap();

        let module_dir = dir
            .path()
            .join("github.com")
            .join("foo")
            .join("bar@v1.0.0-!r!c1");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].version, "v1.0.0-RC1");
        assert_eq!(packages[0].purl, "pkg:golang/github.com/foo/bar@v1.0.0-RC1");
    }

    #[tokio::test]
    async fn test_find_by_purls_uppercase_version() {
        // Lookup must escape the version to match the on-disk directory.
        let dir = tempfile::tempdir().unwrap();

        let module_dir = dir
            .path()
            .join("github.com")
            .join("foo")
            .join("bar@v1.0.0-!r!c1");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let purls = vec!["pkg:golang/github.com/foo/bar@v1.0.0-RC1".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        let pkg = &result["pkg:golang/github.com/foo/bar@v1.0.0-RC1"];
        assert_eq!(pkg.name, "bar");
        assert_eq!(pkg.version, "v1.0.0-RC1");
    }

    #[tokio::test]
    async fn test_crawl_finds_v2_submodule_beside_v1() {
        // A `/vN` major-version submodule lives at
        // `<mod>/v2@<ver>/`, which forces a *plain* `<mod>` directory to
        // exist alongside the versioned `<mod>@<ver>` leaf. The walk must
        // descend into the plain `bar/` dir (no `@`) to reach `v2@v2.0.0`
        // while still parsing the sibling `bar@v1.0.0` leaf — i.e. hitting
        // a versioned directory must not abort the walk of its siblings.
        let dir = tempfile::tempdir().unwrap();

        let v1 = dir.path().join("github.com").join("foo").join("bar@v1.0.0");
        tokio::fs::create_dir_all(&v1).await.unwrap();

        let v2 = dir
            .path()
            .join("github.com")
            .join("foo")
            .join("bar")
            .join("v2@v2.0.0");
        tokio::fs::create_dir_all(&v2).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(packages.len(), 2, "both v1 leaf and v2 submodule found");
        assert!(purls.contains("pkg:golang/github.com/foo/bar@v1.0.0"));
        assert!(purls.contains("pkg:golang/github.com/foo/bar/v2@v2.0.0"));
    }

    #[tokio::test]
    async fn test_crawl_finds_multiple_versions_of_same_module() {
        // Two versions of one module are distinct sibling directories and
        // must both surface as separate packages (dedup keys on the full
        // versioned PURL, not the module path).
        let dir = tempfile::tempdir().unwrap();

        for v in ["gin@v1.9.0", "gin@v1.9.1"] {
            let d = dir.path().join("github.com").join("gin-gonic").join(v);
            tokio::fs::create_dir_all(&d).await.unwrap();
        }

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(packages.len(), 2);
        assert!(purls.contains("pkg:golang/github.com/gin-gonic/gin@v1.9.0"));
        assert!(purls.contains("pkg:golang/github.com/gin-gonic/gin@v1.9.1"));
    }

    #[tokio::test]
    async fn test_parse_versioned_dir_empty_version_guard() {
        // A dir name with a trailing `@` and no version (`foo@`) is
        // malformed metadata: the empty-version guard must yield None
        // rather than emit a package with an empty version that would
        // build a dangling `pkg:golang/foo@` PURL.
        let base = std::path::Path::new("/cache");
        let dir = std::path::Path::new("/cache/github.com/foo/bar@");
        let mut seen = HashSet::new();
        let crawler = GoCrawler;
        let result = crawler.parse_versioned_dir(base, dir, &mut seen).await;
        assert!(result.is_none(), "empty version must yield None");
    }

    /// Canonical purls percent-encode `+` in a version
    /// (`v2.0.0%2Bincompatible`); the lookup must decode it before
    /// case-escaping, or a `+incompatible` module is never found.
    #[tokio::test]
    async fn test_find_by_purls_percent_encoded_version() {
        let dir = tempfile::tempdir().unwrap();
        let module_dir = dir
            .path()
            .join("github.com")
            .join("foo")
            .join("bar@v2.0.0+incompatible");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let purl = "pkg:golang/github.com/foo/bar@v2.0.0%2Bincompatible".to_string();
        let result = crawler
            .find_by_purls(dir.path(), std::slice::from_ref(&purl))
            .await
            .unwrap();

        assert_eq!(result.len(), 1, "encoded purl must resolve: {result:?}");
        assert_eq!(result[&purl].version, "v2.0.0+incompatible");
        assert_eq!(result[&purl].path, module_dir);
    }

    #[tokio::test]
    async fn test_find_by_purls_qualified_purl_keys_by_input() {
        // A PURL carrying `?` qualifiers must still resolve the on-disk
        // dir (qualifiers stripped before parsing) AND be keyed in the
        // result map by the *exact* input string the caller passed.
        let dir = tempfile::tempdir().unwrap();
        let module_dir = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let qualified = "pkg:golang/github.com/gin-gonic/gin@v1.9.1?type=module".to_string();
        let result = crawler
            .find_by_purls(dir.path(), std::slice::from_ref(&qualified))
            .await
            .unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key(&qualified));
        assert_eq!(result[&qualified].name, "gin");
    }

    #[tokio::test]
    async fn test_find_by_purls_rejects_module_path_traversal() {
        // SECURITY: `module_path`/`version` come straight from the (untrusted)
        // manifest PURL and are joined onto the module-cache root. In global
        // mode the resolved directory is patched IN PLACE (no `replace`
        // redirect backend guards it), so a `..` segment must be rejected
        // fail-closed — otherwise a tampered PURL escapes the cache. Twin of
        // the deno crawler's `is_safe_jsr_component` gate.
        let parent = tempfile::tempdir().unwrap();
        let cache = parent.path().join("cache");
        tokio::fs::create_dir_all(&cache).await.unwrap();

        // A real directory one level ABOVE the cache root. With no guard,
        // `cache.join("../outside/evil@v1.0.0")` resolves straight to it, and
        // every intermediate component exists so the `is_dir` probe succeeds.
        let outside = parent.path().join("outside").join("evil@v1.0.0");
        tokio::fs::create_dir_all(&outside).await.unwrap();

        let crawler = GoCrawler::new();
        let purls = vec!["pkg:golang/../outside/evil@v1.0.0".to_string()];
        let result = crawler.find_by_purls(&cache, &purls).await.unwrap();

        assert!(
            result.is_empty(),
            "a `..` segment in the module path must be rejected, not resolved \
             to a directory outside the cache root"
        );
    }

    /// Unit contract for the coordinate gate: real module paths/versions
    /// pass; a `:` is rejected because a Windows drive-relative coordinate
    /// (`C:evil`, `C:/evil`) joins as an absolute path under `Path::join`.
    #[test]
    fn test_is_safe_module_coordinate_rejects_colon() {
        assert!(is_safe_module_coordinate("github.com/foo/bar", "v1.2.3"));
        assert!(!is_safe_module_coordinate("C:/evil", "v1.0.0"));
        assert!(!is_safe_module_coordinate(
            "github.com/C:evil/bar",
            "v1.0.0"
        ));
        assert!(!is_safe_module_coordinate("github.com/foo/bar", "C:v1.0.0"));
    }

    #[tokio::test]
    async fn test_crawl_skips_partially_extracted_module() {
        // Go (≥1.14.2) extracts a module zip IN PLACE at its final
        // `<path>@<version>` location, creating a
        // `cache/download/<path>/@v/<version>.partial` marker first and
        // removing it only after extraction succeeds. Per
        // `cmd/go/internal/modfetch/fetch.go`, the marker exists "to prevent
        // other processes from reading the directory if we crash" — a dir
        // whose marker survives is incomplete, and Go deletes + re-extracts
        // it on next use, destroying anything patched into it. The crawler
        // must treat it like Go does: not installed.
        let dir = tempfile::tempdir().unwrap();

        let complete = dir.path().join("github.com").join("foo").join("ok@v1.0.0");
        tokio::fs::create_dir_all(&complete).await.unwrap();

        let partial = dir.path().join("github.com").join("foo").join("bad@v2.0.0");
        tokio::fs::create_dir_all(&partial).await.unwrap();
        let marker_dir = dir
            .path()
            .join("cache")
            .join("download")
            .join("github.com")
            .join("foo")
            .join("bad")
            .join("@v");
        tokio::fs::create_dir_all(&marker_dir).await.unwrap();
        tokio::fs::write(marker_dir.join("v2.0.0.partial"), b"")
            .await
            .unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert!(
            purls.contains("pkg:golang/github.com/foo/ok@v1.0.0"),
            "the completely extracted module must still be found"
        );
        assert!(
            !purls.contains("pkg:golang/github.com/foo/bad@v2.0.0"),
            "a module dir with a surviving .partial marker is incomplete \
             and must be skipped"
        );
        assert_eq!(packages.len(), 1);
    }

    #[tokio::test]
    async fn test_find_by_purls_skips_partially_extracted_module() {
        // Same marker protocol as the scan test, exercised through the
        // lookup path — and with case-escaped coordinates, pinning that the
        // marker is probed at the ENCODED path and version
        // (`.../!azure/bar/@v/v1.0.0-!r!c1.partial`), exactly where Go's
        // `CachePath(mod, "partial")` writes it.
        let dir = tempfile::tempdir().unwrap();

        let module_dir = dir
            .path()
            .join("github.com")
            .join("!azure")
            .join("bar@v1.0.0-!r!c1");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();
        let marker_dir = dir
            .path()
            .join("cache")
            .join("download")
            .join("github.com")
            .join("!azure")
            .join("bar")
            .join("@v");
        tokio::fs::create_dir_all(&marker_dir).await.unwrap();
        tokio::fs::write(marker_dir.join("v1.0.0-!r!c1.partial"), b"")
            .await
            .unwrap();

        let crawler = GoCrawler::new();
        let purls = vec!["pkg:golang/github.com/Azure/bar@v1.0.0-RC1".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert!(
            result.is_empty(),
            "a half-extracted module (surviving .partial marker) must not \
             be returned as a patch target — Go will delete and re-extract \
             the dir, silently destroying any patch applied there"
        );
    }

    #[tokio::test]
    async fn test_find_by_purls_absent_returns_empty_ok() {
        // No matching directory on disk → Ok(empty map), never an Err.
        let dir = tempfile::tempdir().unwrap();
        let crawler = GoCrawler::new();
        let result = crawler
            .find_by_purls(
                dir.path(),
                &["pkg:golang/github.com/none/here@v0.0.1".to_string()],
            )
            .await
            .unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_crawl_ignores_stray_file_with_at_sign() {
        // Only directories are modules. A stray *file* whose name contains
        // `@` at the cache root (e.g. a leftover lock/marker) must not be
        // parsed into a ghost package.
        let dir = tempfile::tempdir().unwrap();

        let real = dir
            .path()
            .join("github.com")
            .join("gin-gonic")
            .join("gin@v1.9.1");
        tokio::fs::create_dir_all(&real).await.unwrap();
        tokio::fs::write(dir.path().join("stray@v0.0.0"), b"junk")
            .await
            .unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1, "the stray file must be ignored");
        assert_eq!(
            packages[0].purl,
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1"
        );
    }

    // ---- Project-mode go.sum scope (#595) ----

    mod go_sum_scope {
        use super::*;
        use crate::crawlers::oracle_support::{mkdir, write};

        const H1: &str = "h1:mU9vN/n1hbXktM62lJ6MbRKOk3aI8NDH+szCf62RXtE=";

        /// A project dir and a module cache, with `GOMODCACHE` pointed at
        /// the cache and `GOWORK`, `GOFLAGS` and the `go env -w` file out
        /// of the picture for the test's lifetime.
        struct Fixture {
            _tmp: tempfile::TempDir,
            project: PathBuf,
            cache: PathBuf,
            _env: EnvGuard,
        }

        impl Fixture {
            fn new() -> Self {
                let tmp = tempfile::tempdir().unwrap();
                let project = tmp.path().join("project");
                let cache = tmp.path().join("modcache");
                mkdir(&project);
                mkdir(&cache);
                write(&project.join("go.mod"), "module example.com/app\n");
                let env = EnvGuard::many([
                    ("GOMODCACHE", Some(cache.as_os_str())),
                    ("GOWORK", None),
                    ("GOFLAGS", None),
                    ("GOENV", Some(std::ffi::OsStr::new("off"))),
                ]);
                Fixture {
                    _tmp: tmp,
                    project,
                    cache,
                    _env: env,
                }
            }

            /// Extract `<encoded module>@<encoded version>/` into the cache.
            fn stage(&self, module: &str, version: &str) -> &Self {
                let dir = self.cache.join(format!(
                    "{}@{}",
                    encode_module_path(module),
                    encode_module_path(version)
                ));
                write(&dir.join("go.mod"), &format!("module {module}\n"));
                self
            }

            /// Write `go.sum` with a zip and a `/go.mod` line per module,
            /// plus `/go.mod`-only lines for `manifest_only`.
            fn go_sum(&self, modules: &[(&str, &str)], manifest_only: &[(&str, &str)]) -> &Self {
                let mut text = String::new();
                for (m, v) in modules {
                    text.push_str(&format!("{m} {v} {H1}\n{m} {v}/go.mod {H1}\n"));
                }
                for (m, v) in manifest_only {
                    text.push_str(&format!("{m} {v}/go.mod {H1}\n"));
                }
                write(&self.project.join("go.sum"), &text);
                self
            }

            async fn crawl(&self) -> Vec<String> {
                self.crawl_at(&self.project).await
            }

            /// The sorted purls of a project crawl run in `cwd`.
            async fn crawl_at(&self, cwd: &Path) -> Vec<String> {
                let options = CrawlerOptions {
                    cwd: cwd.to_path_buf(),
                    global: false,
                    global_prefix: None,
                };
                let mut purls: Vec<String> = GoCrawler::new()
                    .crawl_all(&options)
                    .await
                    .into_iter()
                    .map(|p| p.purl)
                    .collect();
                purls.sort();
                purls
            }
        }

        fn sorted(purls: &[&str]) -> Vec<String> {
            let mut v: Vec<String> = purls.iter().map(|p| p.to_string()).collect();
            v.sort();
            v
        }

        /// The cache holds modules of other projects, another version of a
        /// recorded module and a module go.sum only hashes the go.mod of;
        /// only the recorded zips are crawled.
        fn stage_shared_cache(f: &Fixture) {
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("github.com/gin-gonic/gin", "v1.8.0")
                .stage("github.com/Azure/azure-sdk-for-go", "v1.0.0-RC1")
                .stage("golang.org/x/text", "v0.14.0")
                .stage("example.com/unrelated", "v0.1.0")
                .go_sum(
                    &[
                        ("github.com/gin-gonic/gin", "v1.9.1"),
                        ("github.com/Azure/azure-sdk-for-go", "v1.0.0-RC1"),
                        ("example.com/not-downloaded", "v1.0.0"),
                    ],
                    &[("golang.org/x/text", "v0.14.0")],
                );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn a_project_crawls_only_the_modules_its_go_sum_records() {
            let f = Fixture::new();
            stage_shared_cache(&f);
            assert_eq!(
                f.crawl().await,
                sorted(&[
                    "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0-RC1",
                    "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
                ])
            );
        }

        /// The scoped crawl and `find_by_purls` share `locate_module`:
        /// for every recorded coordinate they report the same directory
        /// and identity, including the case-encoded ones.
        #[tokio::test]
        #[serial_test::serial]
        async fn the_scoped_crawl_reports_what_find_by_purls_finds() {
            let f = Fixture::new();
            stage_shared_cache(&f);
            let options = CrawlerOptions {
                cwd: f.project.clone(),
                global: false,
                global_prefix: None,
            };
            let crawled = GoCrawler::new().crawl_all(&options).await;
            let purls: Vec<String> = crawled.iter().map(|p| p.purl.clone()).collect();
            let found = GoCrawler::new()
                .find_by_purls(&f.cache, &purls)
                .await
                .unwrap();
            assert_eq!(found.len(), crawled.len());
            for pkg in &crawled {
                let hit = &found[&pkg.purl];
                assert_eq!(
                    (&hit.name, &hit.version, &hit.namespace, &hit.path),
                    (&pkg.name, &pkg.version, &pkg.namespace, &pkg.path)
                );
            }
            // And the walk reports the same rows for those directories.
            let walked = GoCrawler::new()
                .crawl_all(&CrawlerOptions {
                    cwd: f.project.clone(),
                    global: false,
                    global_prefix: Some(f.cache.clone()),
                })
                .await;
            for pkg in &crawled {
                let w = walked.iter().find(|w| w.purl == pkg.purl).unwrap();
                assert_eq!(
                    (&w.name, &w.version, &w.namespace, &w.path),
                    (&pkg.name, &pkg.version, &pkg.namespace, &pkg.path)
                );
            }
        }

        /// A project with no go.sum takes nothing from the cache that its
        /// go.mod does not require: one on the standard library alone
        /// crawls nothing, whatever other projects left in the cache.
        #[tokio::test]
        #[serial_test::serial]
        async fn without_a_go_sum_only_the_requires_of_go_mod_are_crawled() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("github.com/gin-gonic/gin", "v1.8.0")
                .stage("example.com/unrelated", "v0.1.0");
            assert_eq!(f.crawl().await, Vec::<String>::new());

            write(
                &f.project.join("go.mod"),
                "module example.com/app\n\ngo 1.17\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
            );
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
        }

        /// A go.mod older than go 1.17 (or with no `go` directive) only
        /// lists lower bounds: what its requires need in turn is part of
        /// the build and is named only by go.mod files in the cache. With
        /// no go.sum to record those modules, the walk is kept.
        #[tokio::test]
        #[serial_test::serial]
        async fn an_older_go_mod_with_requires_and_no_go_sum_keeps_the_walk() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("golang.org/x/net", "v0.17.0");
            let walked = sorted(&[
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
                "pkg:golang/golang.org/x/net@v0.17.0",
            ]);
            for go in ["", "go 1.16\n\n"] {
                write(
                    &f.project.join("go.mod"),
                    &format!(
                        "module example.com/app\n\n{go}require github.com/gin-gonic/gin v1.9.1\n"
                    ),
                );
                assert_eq!(f.crawl().await, walked, "{go:?}");
            }
            // Its go.sum records what the build loads, and scopes it again.
            f.go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
        }

        /// The walk is kept where go.mod and go.sum may not be the
        /// build's: a `-modfile` makes go build from another file (with
        /// its own `.sum`), whether or not a go.sum is there, and a go.sum
        /// that is there but cannot be read may record more.
        #[tokio::test]
        #[serial_test::serial]
        async fn another_modfile_or_an_unreadable_go_sum_keeps_the_walk() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("example.com/unrelated", "v0.1.0");
            let walked = sorted(&[
                "pkg:golang/example.com/unrelated@v0.1.0",
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            ]);
            {
                let _modfile = EnvGuard::set("GOFLAGS", "-modfile=alt.mod");
                assert_eq!(f.crawl().await, walked);
                f.go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
                assert_eq!(f.crawl().await, walked);
            }
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
            std::fs::remove_file(f.project.join("go.sum")).unwrap();
            assert_eq!(f.crawl().await, Vec::<String>::new());

            // A directory where go.sum belongs: there, and not readable.
            mkdir(&f.project.join("go.sum"));
            assert_eq!(f.crawl().await, walked);
        }

        /// `GOWORK` decides whose files are the build's: off, the module's
        /// own; a go.work in cwd or an ancestor (unset or `auto`) or a
        /// `GOWORK` file, the workspace's. The walk is kept where go refuses
        /// the workspace or one of its files cannot be read.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_workspace_go_refuses_or_that_cannot_be_read_keeps_the_walk() {
            let f = Fixture::new();
            let root = f.project.parent().unwrap().to_path_buf();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("example.com/raised", "v1.2.0")
                .stage("example.com/unrelated", "v0.1.0")
                .go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
            let module = sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"]);
            let workspace = sorted(&[
                "pkg:golang/example.com/raised@v1.2.0",
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            ]);
            let walked = sorted(&[
                "pkg:golang/example.com/raised@v1.2.0",
                "pkg:golang/example.com/unrelated@v0.1.0",
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            ]);
            assert_eq!(f.crawl().await, module);
            {
                // `auto` searches like unset: no go.work, no workspace.
                let _auto = EnvGuard::set("GOWORK", "auto");
                assert_eq!(f.crawl().await, module);
            }

            // go.work in an ancestor of cwd, with a go.work.sum beside it.
            let work = root.join("go.work");
            let work_sum = root.join("go.work.sum");
            write(&work, "go 1.22\nuse ./project\n");
            write(&work_sum, &format!("example.com/raised v1.2.0 {H1}\n"));
            assert_eq!(f.crawl().await, workspace);
            {
                let _auto = EnvGuard::set("GOWORK", "auto");
                assert_eq!(f.crawl().await, workspace);
            }
            {
                let _off = EnvGuard::set("GOWORK", "off");
                assert_eq!(f.crawl().await, module);
            }
            {
                // A GOWORK file elsewhere is the workspace, not the go.work
                // above cwd (absolute on every platform: `/x` has no drive
                // on Windows, so go rejects it as relative).
                let elsewhere = root.join("elsewhere/go.work");
                write(&elsewhere, "go 1.22\nuse ../project\n");
                let _gowork = EnvGuard::set("GOWORK", &elsewhere);
                assert_eq!(f.crawl().await, module);
                // go refuses a GOWORK file that is not there.
                std::fs::remove_file(&elsewhere).unwrap();
                assert_eq!(f.crawl().await, walked);
            }
            {
                // And a relative one.
                let _relative = EnvGuard::set("GOWORK", "go.work");
                assert_eq!(f.crawl().await, walked);
            }
            {
                // go names the sum file after the work file: a `ci.work`
                // beside go.work reads `ci.work.sum`, not go.work.sum.
                let ci = root.join("ci.work");
                write(&ci, "go 1.22\nuse ./project\n");
                write(
                    &root.join("ci.work.sum"),
                    &format!("example.com/unrelated v0.1.0 {H1}\n"),
                );
                let _gowork = EnvGuard::set("GOWORK", &ci);
                assert_eq!(
                    f.crawl().await,
                    sorted(&[
                        "pkg:golang/example.com/unrelated@v0.1.0",
                        "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
                    ])
                );
            }

            // go.work in cwd.
            write(&f.project.join("go.work"), "go 1.22\nuse .\n");
            assert_eq!(f.crawl().await, module);
            std::fs::remove_file(f.project.join("go.work")).unwrap();

            // A go.work go cannot parse, and one that uses no module.
            write(&work, "go 1.22\nuse (\n\t./project\n");
            assert_eq!(f.crawl().await, walked);
            write(&work, "go 1.22\n");
            assert_eq!(f.crawl_at(&root).await, walked);

            // cwd holds a go.mod the workspace does not `use`: go refuses
            // to build it there, and its own files are what it is.
            write(&root.join("lib/go.mod"), "module example.com/lib\n");
            write(&work, "go 1.22\nuse ./lib\n");
            assert_eq!(f.crawl().await, module);

            // A member with no go.mod.
            write(&work, "go 1.22\nuse (\n\t./project\n\t./gone\n)\n");
            assert_eq!(f.crawl().await, walked);

            // A member's go.sum, then go.work.sum, there and not readable.
            write(&work, "go 1.22\nuse (\n\t./project\n\t./lib\n)\n");
            assert_eq!(f.crawl().await, workspace);
            mkdir(&root.join("lib/go.sum"));
            assert_eq!(f.crawl().await, walked);
            std::fs::remove_dir(root.join("lib/go.sum")).unwrap();
            std::fs::remove_file(&work_sum).unwrap();
            mkdir(&work_sum);
            assert_eq!(f.crawl().await, walked);
            std::fs::remove_dir(&work_sum).unwrap();
            assert_eq!(f.crawl().await, module);

            // A member with no go.sum whose older go.mod has requires:
            // what they need in turn is named only by the module graph.
            // With a go.mod of it out of the cache the walk is kept; with
            // the graph whole, it bounds the build.
            write(
                &root.join("lib/go.mod"),
                "module example.com/lib\n\nrequire example.com/raised v1.2.0\n",
            );
            assert_eq!(f.crawl().await, walked);
            write(
                &work_sum,
                &format!("example.com/other v1.0.0/go.mod {H1}\n"),
            );
            assert_eq!(f.crawl().await, walked);
            write(
                &f.cache
                    .join("cache/download/example.com/raised/@v/v1.2.0.mod"),
                "module example.com/raised\n",
            );
            assert_eq!(f.crawl().await, workspace);
            std::fs::remove_file(&work_sum).unwrap();
            assert_eq!(f.crawl().await, workspace);
        }

        /// A workspace is scoped as a module is, to the sum files go reads
        /// for it: each `use` member's go.sum and go.work.sum (where a
        /// workspace build records the modules no member's go.sum lists),
        /// plus each member's requires. What other projects left in the
        /// cache is not crawled, from the workspace root or from a member.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_workspace_crawls_only_the_modules_its_sum_files_record() {
            let f = Fixture::new();
            let root = f.project.parent().unwrap();
            write(
                &root.join("go.work"),
                "go 1.22\n\nuse (\n\t./project\n\t./lib\n)\n",
            );
            // `project`: one zip line, one `/go.mod`-only line.
            f.go_sum(
                &[("github.com/gin-gonic/gin", "v1.9.1")],
                &[("golang.org/x/text", "v0.14.0")],
            );
            // `lib`: a zip line of its own, and a require whose sum lines a
            // replace took away.
            write(
                &root.join("lib/go.mod"),
                "module example.com/lib\n\ngo 1.22\n\nrequire github.com/Azure/azure-sdk-for-go v1.0.0-RC1\n",
            );
            write(
                &root.join("lib/go.sum"),
                &format!(
                    "example.com/lib-dep v1.0.0 {H1}\nexample.com/lib-dep v1.0.0/go.mod {H1}\n"
                ),
            );
            // go.work.sum: a module a dependency raised past both members.
            write(
                &root.join("go.work.sum"),
                &format!(
                    "example.com/raised v1.2.0 {H1}\nexample.com/raised v1.2.0/go.mod {H1}\n\
                     golang.org/x/net v0.17.0/go.mod {H1}\n"
                ),
            );
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("github.com/gin-gonic/gin", "v1.8.0")
                .stage("github.com/Azure/azure-sdk-for-go", "v1.0.0-RC1")
                .stage("golang.org/x/text", "v0.14.0")
                .stage("golang.org/x/net", "v0.17.0")
                .stage("example.com/lib-dep", "v1.0.0")
                .stage("example.com/raised", "v1.2.0")
                .stage("example.com/unrelated", "v0.1.0");
            let built = sorted(&[
                "pkg:golang/example.com/lib-dep@v1.0.0",
                "pkg:golang/example.com/raised@v1.2.0",
                "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0-RC1",
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
            ]);
            for cwd in [root.to_path_buf(), f.project.clone(), root.join("lib")] {
                assert_eq!(f.crawl_at(&cwd).await, built, "from {}", cwd.display());
            }
        }

        /// A module Socket replaced that only a dependency requires: go
        /// records no zip line for it and no go.mod of the project names
        /// it. It is crawled while the build selects it, and while nothing
        /// read says otherwise; one the build has dropped is not.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_socket_replaced_module_only_a_dependency_requires_is_crawled() {
            let f = Fixture::new();
            let root = f.project.parent().unwrap();
            const DEP: &str = "pkg:golang/example.com/dep@v1.0.0";
            const GIN: &str = "pkg:golang/github.com/gin-gonic/gin@v1.9.1";
            const SOCKET: &str =
                "replace example.com/dep v1.0.0 => ./.socket/go-patches/example.com/dep@v1.0.0\n";
            const FORK: &str = "replace example.com/dep v1.0.0 => ../fork\n";
            let gin_mod = f
                .cache
                .join("cache/download/github.com/gin-gonic/gin/@v/v1.9.1.mod");
            let member = |go: &str, replace: &str| {
                write(
                    &f.project.join("go.mod"),
                    &format!(
                        "module example.com/app\n\ngo {go}\n\nrequire github.com/gin-gonic/gin v1.9.1\n\n{replace}"
                    ),
                )
            };
            let work = |replace: &str| {
                write(
                    &root.join("go.work"),
                    &format!("go 1.22\n\nuse ./project\n\n{replace}"),
                )
            };
            member("1.22", "");
            f.go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("example.com/dep", "v1.0.0")
                .stage("example.com/unrelated", "v0.1.0");
            // A sum file go wrote after the replace: no zip line of it.
            write(
                &root.join("go.work.sum"),
                &format!("example.com/dep v1.0.0/go.mod {H1}\n"),
            );

            // The dependency's go.mod is not in the cache, so nothing read
            // says whether the build still needs the module. Socket's
            // replace of it, in go.work or in the member, keeps it; a
            // replace of the user's is not Socket's to vouch for.
            work(SOCKET);
            assert_eq!(f.crawl().await, sorted(&[DEP, GIN]));
            work("");
            member("1.22", SOCKET);
            assert_eq!(f.crawl().await, sorted(&[DEP, GIN]));
            member("1.22", FORK);
            assert_eq!(f.crawl().await, sorted(&[GIN]));

            // The dependency requires it: the build selects it.
            member("1.22", SOCKET);
            write(
                &gin_mod,
                "module github.com/gin-gonic/gin\n\ngo 1.20\n\nrequire example.com/dep v1.0.0\n",
            );
            assert_eq!(f.crawl().await, sorted(&[DEP, GIN]));

            // The build dropped it, or moved past the replaced version.
            for gin in [
                "module github.com/gin-gonic/gin\n\ngo 1.20\n",
                "module github.com/gin-gonic/gin\n\ngo 1.20\n\nrequire example.com/dep v1.1.0\n",
            ] {
                write(&gin_mod, gin);
                assert_eq!(f.crawl().await, sorted(&[GIN]), "{gin:?}");
            }

            // Module mode. An unpruned go.mod requires only what the
            // project imports, so nothing says the build dropped the
            // module; a pruned one requires every module it builds, so
            // one it does not require is not built.
            std::fs::remove_file(root.join("go.work")).unwrap();
            for (go, built) in [("1.16", sorted(&[DEP, GIN])), ("1.22", sorted(&[GIN]))] {
                member(go, SOCKET);
                assert_eq!(f.crawl().await, built, "go {go}");
            }

            // An unpruned go.mod that requires the module below a leftover
            // zip line, with a go.mod its graph needs out of the cache:
            // nothing shows which version is built, so the replaced one
            // stays.
            std::fs::remove_file(&gin_mod).unwrap();
            write(
                &f.project.join("go.mod"),
                &format!(
                    "module example.com/app\n\ngo 1.16\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\texample.com/dep v0.9.0\n)\n\n{SOCKET}"
                ),
            );
            f.go_sum(
                &[
                    ("github.com/gin-gonic/gin", "v1.9.1"),
                    ("example.com/dep", "v0.9.5"),
                ],
                &[],
            );
            assert_eq!(f.crawl().await, sorted(&[DEP, GIN]));
        }

        /// A workspace's sum file can be missing or behind (go writes it
        /// at the first build that needs it, and git often ignores it)
        /// while the build links a version a dependency raised past every
        /// member's require. The module graph names that version. Where a
        /// go.mod the graph needs is not in the cache, a sum file still
        /// bounds the build; with none, nothing does and the walk is kept.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_workspace_crawls_what_its_module_graph_selects_past_the_sum_files() {
            let f = Fixture::new();
            let root = f.project.parent().unwrap();
            const GIN: &str = "pkg:golang/github.com/gin-gonic/gin@v1.9.1";
            const DEP_1_0: &str = "pkg:golang/example.com/dep@v1.0.0";
            const DEP_1_2: &str = "pkg:golang/example.com/dep@v1.2.0";
            let gin_mod = f
                .cache
                .join("cache/download/github.com/gin-gonic/gin/@v/v1.9.1.mod");
            let work_sum = root.join("go.work.sum");
            write(&root.join("go.work"), "go 1.22\n\nuse ./project\n");
            write(
                &f.project.join("go.mod"),
                "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\texample.com/dep v1.0.0\n)\n",
            );
            f.go_sum(
                &[
                    ("github.com/gin-gonic/gin", "v1.9.1"),
                    ("example.com/dep", "v1.0.0"),
                ],
                &[],
            );
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("example.com/dep", "v1.0.0")
                .stage("example.com/dep", "v1.2.0")
                .stage("example.com/unrelated", "v0.1.0");
            for version in ["v1.0.0", "v1.2.0"] {
                write(
                    &f.cache
                        .join(format!("cache/download/example.com/dep/@v/{version}.mod")),
                    "module example.com/dep\n\ngo 1.20\n",
                );
            }
            f.stage("example.com/testonly", "v1.0.0");
            const TESTONLY: &str = "pkg:golang/example.com/testonly@v1.0.0";
            let stale = format!("example.com/other v1.0.0/go.mod {H1}\n");

            // gin raises dep past the member's require, and requires a
            // module no file of the workspace names. With no sum file the
            // build list is the bound; a sum file (here one written before
            // the raise) lists what is linked, so only dep's version moves.
            write(
                &gin_mod,
                "module github.com/gin-gonic/gin\n\ngo 1.20\n\nrequire (\n\texample.com/dep v1.2.0\n\texample.com/testonly v1.0.0\n)\n",
            );
            assert_eq!(f.crawl().await, sorted(&[DEP_1_0, DEP_1_2, TESTONLY, GIN]));
            write(&work_sum, &stale);
            assert_eq!(f.crawl().await, sorted(&[DEP_1_0, DEP_1_2, GIN]));

            // gin's go.mod is not in the cache.
            std::fs::remove_file(&gin_mod).unwrap();
            assert_eq!(f.crawl().await, sorted(&[DEP_1_0, GIN]));
            std::fs::remove_file(&work_sum).unwrap();
            assert_eq!(
                f.crawl().await,
                sorted(&[
                    DEP_1_0,
                    DEP_1_2,
                    TESTONLY,
                    "pkg:golang/example.com/unrelated@v0.1.0",
                    GIN,
                ])
            );
        }

        /// Members that require each other, the layout workspaces exist
        /// for, through the directory replace go needs for an unpublished
        /// version. The graph reads the member's own go.mod, so a
        /// workspace with no sum file is still scoped; and a copy of the
        /// member in the cache (a `GOWORK=off` build's) is not crawled,
        /// since go builds a member from its directory.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_workspace_whose_members_require_each_other_is_scoped() {
            let f = Fixture::new();
            let root = f.project.parent().unwrap();
            write(
                &root.join("go.work"),
                "go 1.22\n\nuse (\n\t./project\n\t./lib\n)\n",
            );
            write(
                &f.project.join("go.mod"),
                "module example.com/app\n\ngo 1.22\n\nrequire (\n\texample.com/lib v0.0.0\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n\nreplace example.com/lib => ../lib\n",
            );
            write(
                &root.join("lib/go.mod"),
                "module example.com/lib\n\ngo 1.22\n",
            );
            f.go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("example.com/lib", "v0.0.0")
                .stage("example.com/unrelated", "v0.1.0");
            write(
                &f.cache
                    .join("cache/download/github.com/gin-gonic/gin/@v/v1.9.1.mod"),
                "module github.com/gin-gonic/gin\n\ngo 1.20\n",
            );
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
        }

        /// go.sum is project content joined onto the cache root: traversal
        /// coordinates are refused, and a partially extracted module, a
        /// hidden segment or the root `cache/` directory is not reported
        /// (the walk never reports them either).
        #[tokio::test]
        #[serial_test::serial]
        async fn unsafe_unreachable_and_partial_coordinates_are_not_located() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("github.com/half/done", "v1.0.0")
                .stage("cache/download/x", "v1.0.0")
                .stage("github.com/.hidden/mod", "v1.0.0");
            write(
                &f.cache
                    .join("cache/download/github.com/half/done/@v/v1.0.0.partial"),
                "",
            );
            // A directory outside the cache that `..` would reach.
            mkdir(&f.cache.parent().unwrap().join("escape@v1.0.0"));
            f.go_sum(
                &[
                    ("github.com/gin-gonic/gin", "v1.9.1"),
                    ("github.com/half/done", "v1.0.0"),
                    ("cache/download/x", "v1.0.0"),
                    ("github.com/.hidden/mod", "v1.0.0"),
                    ("../escape", "v1.0.0"),
                    ("github.com/gin-gonic/gin", "../../escape"),
                ],
                &[],
            );
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
        }

        /// A `replace`d module's go.sum records only its replacement (the
        /// hosted rewrite drops the original's lines, as `go mod tidy`
        /// does), but go.mod still requires it: its cached copy is still
        /// crawled, as the whole-cache walk did.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_required_module_without_go_sum_lines_is_still_crawled() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1")
                .stage("github.com/Azure/azure-sdk-for-go", "v1.0.0-RC1")
                .stage("example.com/unrelated", "v0.1.0")
                .go_sum(&[("github.com/gin-gonic/gin", "v1.9.1")], &[]);
            write(
                &f.project.join("go.mod"),
                "\u{feff}module example.com/app\n\nrequire (\n\t\"github.com/gin-gonic/gin\" v1.9.1\n\tgithub.com/Azure/azure-sdk-for-go v1.0.0-RC1 // indirect\n)\n\nreplace github.com/Azure/azure-sdk-for-go v1.0.0-RC1 => patch.socket.dev/gopatch/x v1.0.0-RC1-socketpatch.1\n",
            );
            assert_eq!(
                f.crawl().await,
                sorted(&[
                    "pkg:golang/github.com/Azure/azure-sdk-for-go@v1.0.0-RC1",
                    "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
                ])
            );
        }

        /// A duplicated go.sum line (a union merge) yields one package.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_repeated_go_sum_line_is_crawled_once() {
            let f = Fixture::new();
            f.stage("github.com/gin-gonic/gin", "v1.9.1").go_sum(
                &[
                    ("github.com/gin-gonic/gin", "v1.9.1"),
                    ("github.com/gin-gonic/gin", "v1.9.1"),
                ],
                &[],
            );
            assert_eq!(
                f.crawl().await,
                sorted(&["pkg:golang/github.com/gin-gonic/gin@v1.9.1"])
            );
        }
    }

    // ---- get_gomodcache env tests ----

    use crate::test_env::EnvGuard;

    #[test]
    #[serial_test::serial]
    fn test_get_gomodcache_empty_env_fallback_chain() {
        // `std::env::var` yields `Ok("")` for a set-but-empty var (a CI
        // script exporting an unset variable). Every arm of the discovery
        // chain must treat empty as unset — honoring `""` would yield a
        // CWD-RELATIVE cache path (`go/pkg/mod` or `pkg/mod`), pointing the
        // crawl (and the in-place patcher) at a directory inside the user's
        // own project. Twin of `m2_repo_path`'s / `nuget_home`'s guards.
        let gopath_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();
        // No `go env -w` file: the developer's own must not leak in.
        let _goenv = EnvGuard::set("GOENV", "off");

        // Case A: empty GOMODCACHE falls through to GOPATH. go reads only
        // the FIRST GOPATH entry for the module cache, so a non-empty first
        // entry locates it and an empty one leaves go with no module cache
        // at all ("module cache not found"): never the next entry (#1834).
        let _gomodcache = EnvGuard::set("GOMODCACHE", "");
        let _home = EnvGuard::set("HOME", "/nonexistent-home-unused");
        let _userprofile = EnvGuard::unset("USERPROFILE");
        let first_a =
            std::env::join_paths([gopath_a.path().as_os_str(), home_b.path().as_os_str()]).unwrap();
        let _gopath = EnvGuard::set("GOPATH", &first_a);
        assert_eq!(
            GoCrawler::get_gomodcache(),
            Some(gopath_a.path().join("pkg").join("mod")),
            "empty GOMODCACHE must fall through to the first GOPATH entry"
        );
        for list in [
            std::env::join_paths(["".as_ref(), gopath_a.path().as_os_str()]).unwrap(),
            std::env::join_paths(["", ""]).unwrap(),
        ] {
            let _gopath = EnvGuard::set("GOPATH", list.to_str().unwrap());
            assert_eq!(
                GoCrawler::get_gomodcache(),
                None,
                "an empty first GOPATH entry ({list:?}) leaves go no module cache"
            );
        }

        // Case B: GOMODCACHE and GOPATH both set-but-empty fall all the way
        // through to the $HOME/go/pkg/mod default.
        let _gopath_empty = EnvGuard::set("GOPATH", "");
        let _home_b = EnvGuard::set("HOME", home_b.path());
        assert_eq!(
            GoCrawler::get_gomodcache(),
            Some(home_b.path().join("go").join("pkg").join("mod")),
            "set-but-empty GOPATH must fall through to the HOME default"
        );

        // Case C: with HOME empty too (and USERPROFILE unset), discovery
        // must report NO cache rather than fabricate a relative path.
        let _home_empty = EnvGuard::set("HOME", "");
        assert_eq!(
            GoCrawler::get_gomodcache(),
            None,
            "all-empty env must yield None, never a CWD-relative path"
        );

        // Case D: go refuses a relative GOMODCACHE ("must be absolute
        // path"), so there is no cache to crawl rather than one under CWD.
        let _home_d = EnvGuard::set("HOME", home_b.path().to_str().unwrap());
        let _relative = EnvGuard::set("GOMODCACHE", "rel/cache");
        assert_eq!(GoCrawler::get_gomodcache(), None);
    }

    /// #344: GOMODCACHE / GOPATH written with `go env -w` (the `$GOENV`
    /// file) locate the cache go itself uses; the environment still wins.
    #[test]
    #[serial_test::serial]
    fn test_get_gomodcache_reads_the_go_env_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");
        let cache = dir.path().join("custom-cache");
        let gopath = dir.path().join("gopath");
        let _gomodcache = EnvGuard::unset("GOMODCACHE");
        let _gopath = EnvGuard::unset("GOPATH");
        let _goenv = EnvGuard::set("GOENV", &file);

        std::fs::write(&file, format!("GOMODCACHE={}\n", cache.display())).unwrap();
        assert_eq!(GoCrawler::get_gomodcache(), Some(cache.clone()));

        std::fs::write(&file, format!("GOPATH={}\n", gopath.display())).unwrap();
        assert_eq!(
            GoCrawler::get_gomodcache(),
            Some(gopath.join("pkg").join("mod"))
        );

        let env_cache = dir.path().join("env-cache");
        let _env = EnvGuard::set("GOMODCACHE", &env_cache);
        assert_eq!(GoCrawler::get_gomodcache(), Some(env_cache));
    }

    #[tokio::test]
    async fn test_parse_versioned_dir_second_visit_same_purl_returns_none() {
        // The `seen` dedup contract: crawl_all threads one HashSet through
        // every parse so a module reachable twice (e.g. via multiple cache
        // roots) surfaces exactly once. The second visit of the SAME purl
        // must hit the seen-contains early-return and yield None.
        let base = std::path::Path::new("/cache");
        let dir = std::path::Path::new("/cache/github.com/foo/bar@v1.0.0");
        let mut seen = HashSet::new();
        let crawler = GoCrawler;

        let first = crawler.parse_versioned_dir(base, dir, &mut seen).await;
        let pkg = first.expect("first visit must parse the module");
        assert_eq!(pkg.purl, "pkg:golang/github.com/foo/bar@v1.0.0");

        let second = crawler.parse_versioned_dir(base, dir, &mut seen).await;
        assert!(
            second.is_none(),
            "second visit of an already-seen purl must be deduplicated"
        );
    }

    #[tokio::test]
    async fn test_crawl_all_slashless_module_path() {
        // A single-segment module path with no `/` is real: `gotest.tools`
        // (a widely-used assertion library) has a slashless module path
        // through v2, so its versioned dir sits directly at the cache root.
        let dir = tempfile::tempdir().unwrap();
        let module_dir = dir.path().join("gotest.tools@v2.3.0");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:golang/gotest.tools@v2.3.0");
        assert_eq!(packages[0].name, "gotest.tools");
        assert_eq!(packages[0].version, "v2.3.0");
        // Pins CURRENT behavior: split_module_path's no-slash arm returns an
        // empty namespace, which the CrawledPackage construction wraps as
        // `Some("")` rather than mapping to `None` (crawled_from_purl's
        // convention for namespace-less packages).
        assert_eq!(packages[0].namespace, Some(String::new()));
        assert_eq!(packages[0].path, module_dir);
    }

    #[tokio::test]
    async fn test_find_by_purls_slashless_module_path() {
        // Same slashless module path through the PURL lookup:
        // `parse_golang_purl` splits at the LAST `@`, so a no-slash name is
        // accepted and must resolve to the root-level versioned dir.
        let dir = tempfile::tempdir().unwrap();
        let module_dir = dir.path().join("gotest.tools@v2.3.0");
        tokio::fs::create_dir_all(&module_dir).await.unwrap();

        let crawler = GoCrawler::new();
        let purls = vec!["pkg:golang/gotest.tools@v2.3.0".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        let pkg = &result["pkg:golang/gotest.tools@v2.3.0"];
        assert_eq!(pkg.name, "gotest.tools");
        assert_eq!(pkg.version, "v2.3.0");
        // Same Some("") pin as the crawl-side test above.
        assert_eq!(pkg.namespace, Some(String::new()));
        assert_eq!(pkg.path, module_dir);
    }

    // ── Equivalence with the per-call async walk (oracle) ─────────────

    mod equivalence {
        use super::super::oracle::LegacyGoCrawler;
        use super::*;
        use crate::crawlers::oracle_support::{map_rows, mkdir, rows, symlink, write, PermGuard};
        use crate::test_rng::Rng;

        const NAMES: &[&str] = &[
            "github.com",
            "golang.org",
            "x",
            "sub",
            "cache",
            ".hidden",
            "!azure",
            "Azure",
            "mod@v1.0.0",
            "mod@v1.0.0-!r!c1",
            "A@v1.2.0",
            "!a@v1.2.0",
            "a@b@v3.0.0",
            "x@",
            "@v2.0.0",
            "text@v0.14.0",
            "cache@v9.0.0",
        ];

        struct Gen {
            rng: Rng,
            root: PathBuf,
            outside: PathBuf,
            perms: PermGuard,
            versioned: Vec<String>,
        }

        impl Gen {
            fn dir(&mut self, dir: &Path, depth: usize) {
                mkdir(dir);
                for _ in 0..self.rng.below(6) {
                    let name = self.rng.pick(NAMES).to_string();
                    let child = dir.join(&name);
                    match self.rng.below(12) {
                        // A plain file (never a module, even with `@`).
                        0 => write(&child, "x"),
                        // A symlink to a real directory outside the root
                        // (holding modules), or a dangling one.
                        1 => {
                            let target = if self.rng.chance(70) {
                                let t = self.outside.join(format!("t{}", self.rng.next()));
                                mkdir(&t.join("linked@v1.0.0"));
                                mkdir(&t.join("deep").join("m@v0.1.0"));
                                t
                            } else {
                                self.outside.join("missing")
                            };
                            symlink(&target, &child);
                        }
                        // An unreadable or unsearchable directory.
                        2 if depth > 0 => {
                            mkdir(&child.join("in@v1.0.0"));
                            let mode = if self.rng.chance(50) { 0o000 } else { 0o600 };
                            self.perms.plan(&child, mode);
                        }
                        _ if name.contains('@') => {
                            mkdir(&child);
                            if let Ok(rel) = child.strip_prefix(&self.root) {
                                let rel = rel.to_string_lossy().replace('\\', "/");
                                self.versioned.push(rel.clone());
                                if self.rng.chance(20) {
                                    if let Some(at) = rel.rfind('@') {
                                        write(
                                            &self
                                                .root
                                                .join("cache")
                                                .join("download")
                                                .join(&rel[..at])
                                                .join("@v")
                                                .join(format!("{}.partial", &rel[at + 1..])),
                                            "",
                                        );
                                    }
                                }
                            }
                        }
                        _ if depth < 4 => self.dir(&child, depth + 1),
                        _ => mkdir(&child),
                    }
                }
                #[cfg(unix)]
                if self.rng.chance(5) {
                    use std::os::unix::ffi::OsStrExt as _;
                    let raw = std::ffi::OsStr::from_bytes(b"bad\xffname@v1.0.0");
                    let _ = std::fs::create_dir_all(dir.join(raw));
                }
            }
        }

        /// PURLs to probe: every versioned dir seen (decoded), plus
        /// case-variant and unsafe coordinates.
        fn probe_purls(gen: &Gen, crawled: &[CrawledPackage]) -> Vec<String> {
            let mut purls: Vec<String> = crawled.iter().map(|p| p.purl.clone()).collect();
            for rel in &gen.versioned {
                if let Some(at) = rel.rfind('@') {
                    purls.push(crate::utils::purl::build_golang_purl(
                        &decode_module_path(&rel[..at]),
                        &decode_module_path(&rel[at + 1..]),
                    ));
                }
            }
            purls.push("pkg:golang/github.com/../escape@v1.0.0".to_string());
            purls.push("pkg:golang/mod@v1.0.0-RC1".to_string());
            purls.push("pkg:golang/missing@v1.0.0".to_string());
            purls.push("pkg:npm/lodash@1.0.0".to_string());
            purls
        }

        /// Returns (packages crawled, PURLs found) so the caller can check
        /// the fixtures are not vacuous.
        async fn assert_equivalent(gen: &Gen, label: &str) -> (usize, usize) {
            let options = CrawlerOptions {
                cwd: gen.root.clone(),
                global: false,
                global_prefix: Some(gen.root.clone()),
            };
            let new = GoCrawler::new().crawl_all(&options).await;
            let old = LegacyGoCrawler::crawl_all(&options).await;
            assert_eq!(rows(&new), rows(&old), "{label}: crawl_all");

            let purls = probe_purls(gen, &old);
            let new_found = GoCrawler::new()
                .find_by_purls(&gen.root, &purls)
                .await
                .unwrap();
            let old_found = LegacyGoCrawler::find_by_purls(&gen.root, &purls).await;
            assert_eq!(
                map_rows(&new_found),
                map_rows(&old_found),
                "{label}: find_by_purls"
            );
            (old.len(), old_found.len())
        }

        #[tokio::test]
        async fn randomized_caches_match_the_async_oracle() {
            let (mut crawled, mut found) = (0, 0);
            // At least 48 seeds, and more until the fixtures clear the
            // non-vacuity bar below: a case-insensitive filesystem folds
            // `Azure`/`!azure`-style siblings together and Windows ignores
            // the permission modes (and may refuse the symlinks), so the
            // same seeds yield fewer modules there than on Unix.
            let mut seed = 0u64;
            while seed < 48 || ((crawled <= 100 || found <= 100) && seed < 480) {
                let tmp = tempfile::tempdir().unwrap();
                let mut gen = Gen {
                    rng: Rng::new(seed),
                    root: tmp.path().join("mod"),
                    outside: tmp.path().join("outside"),
                    perms: PermGuard::default(),
                    versioned: Vec::new(),
                };
                let root = gen.root.clone();
                gen.dir(&root, 0);
                gen.perms.apply();
                let (c, f) = assert_equivalent(&gen, &format!("seed {seed}")).await;
                crawled += c;
                found += f;
                seed += 1;
            }
            assert!(
                crawled > 100 && found > 100,
                "vacuous fixtures: {crawled}/{found}"
            );
        }

        #[tokio::test]
        async fn missing_cache_root_matches_the_async_oracle() {
            let tmp = tempfile::tempdir().unwrap();
            let gen = Gen {
                rng: Rng::new(0),
                root: tmp.path().join("absent"),
                outside: tmp.path().join("outside"),
                perms: PermGuard::default(),
                versioned: vec!["mod@v1.0.0".to_string()],
            };
            assert_equivalent(&gen, "absent root").await;
        }
    }
}
