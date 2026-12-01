//! Build-output copies of a NuGet package's files that an in-place
//! (agent-mode) apply or rollback left behind (#2198).
//!
//! Agent mode patches a NuGet package where NuGet restored it: the global
//! packages folder, a restore's `packageFolders`, a packages.config folder.
//! A .NET application never runs from there. A build copies every
//! referenced assembly into the project's output (`bin/<Configuration>/
//! <tfm>/`, and a publish directory), and that copy is what gets loaded. A
//! project built before `apply` keeps running the unpatched file until it
//! is built again, and after `rollback` it keeps the patched one.
//!
//! The build copies a referenced file again when its size or timestamp
//! differs from the output's. A patch is written by stage and rename, so
//! the patched file is new and an ordinary `dotnet build` or `dotnet
//! publish` refreshes the output it writes, one configuration per run.
//! Nothing here writes: the copies are found and reported.
//!
//! Searched: every directory named `bin` or `publish` under the project
//! (`--cwd`), down to [`OUTPUT_DEPTH`] levels. That covers
//! `bin/<Configuration>/<tfm>/[<rid>/][publish/]`, `dotnet publish -o
//! publish`, and the `artifacts/bin` and `artifacts/publish` trees of the
//! SDK's artifacts layout. An output path set in a project file
//! (`OutputPath`, `PublishDir`, …) is an MSBuild property with conditions
//! and imports; it is not evaluated, so output written elsewhere is out of
//! reach, and the warning says so. A global run has no project and is not
//! searched at all.
//!
//! A copy is matched by file name, then by content. One that hashes to
//! bytes the package held before the run is stale, and the warning says
//! which bytes ([`Held`]): the unpatched file, the patched file, or a file
//! the run replaced in the package (an earlier patch's, when one patch
//! replaces another). One holding the package's current bytes is fine; one
//! with any other bytes (another version of the assembly, an earlier
//! patch's file, a trimmed or ReadyToRun-compiled output) is not judged.
//!
//! The search is bounded. The project tree is walked breadth-first, and an
//! output directory is searched as soon as its parent is listed, so a
//! shallow `src/App/bin` is reached before a deep `docs/` tree is. The two
//! walks have a budget each ([`DIR_BUDGET`], [`OUTPUT_DIR_BUDGET`]), and at
//! most [`HASH_BUDGET`] same-named files are hashed. Symbolic links are
//! never followed, and `obj`, `packages`, `node_modules`, hidden
//! directories and the package folder itself are never entered, inside an
//! output directory or outside one. A search that stops at a budget says
//! so, whether or not it had found a stale copy by then.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use crate::hash::git_sha256::compute_git_sha256_from_std_reader;
use crate::patch::apply::normalize_file_path;
use crate::utils::repo_root::ReadScope;

/// Run-warning code of `apply` and `rollback` for stale output copies.
pub const STALE_WARNING: &str = "nuget_stale_output_copies";

/// Project-tree directories listed before the search gives up.
pub const DIR_BUDGET: usize = 10_000;

/// Directories listed inside `bin` and `publish` trees before the search
/// gives up.
pub const OUTPUT_DIR_BUDGET: usize = 10_000;

/// Same-named files hashed before the search gives up.
pub const HASH_BUDGET: usize = 512;

/// Levels searched below a `bin` or `publish` directory.
pub const OUTPUT_DEPTH: usize = 8;

/// Levels of the project tree walked to find output directories.
const PROJECT_DEPTH: usize = 32;

/// Paths listed in a warning before a `+N more` tail.
const MAX_LISTED: usize = 5;

/// Unsearched directories named when a search stops at a budget.
const MAX_UNSEARCHED_LISTED: usize = 3;

/// A file larger than this is not hashed.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Build output directories, matched without regard to ASCII case.
const OUTPUT_DIRS: [&str; 2] = ["bin", "publish"];

/// Directories never entered, matched without regard to ASCII case: the
/// restore's `obj/` (its intermediate copies are not what runs), a
/// packages.config `packages/` folder and JS dependencies, as the NuGet
/// crawler's restore walk skips them. Hidden directories are skipped too.
const SKIPPED_DIRS: [&str; 3] = ["obj", "packages", "node_modules"];

/// Whether the search enters a directory of this name, in the project tree
/// and inside an output directory alike.
fn is_skipped(name: &str) -> bool {
    name.starts_with('.')
        || SKIPPED_DIRS
            .iter()
            .any(|dir| name.eq_ignore_ascii_case(dir))
}

/// What a stale copy holds: the bytes the package had before the run, by
/// what the run did to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Held {
    /// The unpatched file: `apply` patched the package.
    Unpatched,
    /// The patched file: `rollback` / `remove` restored the package.
    Patched,
    /// A file this run replaced in the package with another one: the file
    /// of a patch that another patch replaces (an agent-mode `scan` / `get`
    /// rolls the recorded patch back first, or `apply` writes over it), or
    /// content `apply` was told to overwrite. The package may be patched
    /// again in the same run, so the wording claims neither "unpatched"
    /// nor "restored".
    Replaced,
}

/// One file of a package the run left at its target bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedFile {
    /// The file's name, as the build copies it into its output.
    name: String,
    /// What a copy with `stale_hash` holds.
    held: Held,
    /// Git-SHA256 of the bytes a stale copy holds.
    stale_hash: String,
    /// Git-SHA256 of the bytes the package holds now.
    current_hash: String,
}

/// A package whose files the run patched (or restored), or found that way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedPackage {
    purl: String,
    dir: PathBuf,
    files: Vec<TrackedFile>,
}

impl PatchedPackage {
    /// The package `purl` installed at `dir`.
    pub fn new(purl: &str, dir: &Path) -> Self {
        Self {
            purl: purl.to_string(),
            dir: dir.to_path_buf(),
            files: Vec::new(),
        }
    }

    /// Track the patch file `key` (a record key, with or without its
    /// `package/` prefix): a copy hashing to `stale_hash` is stale and
    /// holds `held`, one hashing to `current_hash` is in step with the
    /// package. A file with no stale bytes (one the patch added) has
    /// nothing to compare. One file can be tracked for several stale
    /// hashes.
    pub fn track(&mut self, key: &str, held: Held, stale_hash: &str, current_hash: &str) {
        let name = Path::new(normalize_file_path(key))
            .file_name()
            .and_then(|name| name.to_str());
        if let Some(name) = name {
            if !stale_hash.is_empty() && stale_hash != current_hash {
                self.files.push(TrackedFile {
                    name: name.to_string(),
                    held,
                    stale_hash: stale_hash.to_ascii_lowercase(),
                    current_hash: current_hash.to_ascii_lowercase(),
                });
            }
        }
    }

    /// Nothing of this package can be stale in an output directory.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The directory holding the package folders this package is in, which
    /// is a package store, never a project: `<root>/<id>/<version>` in the
    /// global layout, `<root>/<Id>.<Version>` in a packages.config folder.
    ///
    /// Canonical, as the walked paths are: the crawler spells a package
    /// path as the restore's assets file, a NuGet config or `--cwd` does,
    /// so the same folder can reach here through a symbolic link (`/var`
    /// and `/private/var` on macOS), with a `..` segment or relative.
    fn store_root(&self) -> Option<PathBuf> {
        let dir = canonical(&self.dir);
        let parent = dir.parent()?;
        let id = crate::utils::purl::parse_nuget_purl(&self.purl).map(|(name, _)| name);
        let global_layout = parent
            .file_name()
            .and_then(|name| name.to_str())
            .zip(id)
            .is_some_and(|(dir, id)| dir.eq_ignore_ascii_case(&id));
        if global_layout {
            parent.parent().map(Path::to_path_buf)
        } else {
            Some(parent.to_path_buf())
        }
    }
}

/// `path` with its symbolic links resolved, or as given when it cannot be
/// (a directory that is gone).
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The stale output copies of one package that hold the same thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleOutput {
    pub purl: String,
    /// What the copies hold.
    pub held: Held,
    /// The stale copies, absolute, in search order.
    pub copies: Vec<PathBuf>,
    /// The distinct file names among `copies`, in search order.
    names: Vec<String>,
    /// Same-named files in the output directories whose bytes are neither
    /// stale nor the current ones: not judged. Counted once per package,
    /// on its first entry.
    unjudged: usize,
}

/// The budget a search stopped at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    /// [`Limits::project_dirs`] project-tree directories were listed.
    ProjectDirs(usize),
    /// [`Limits::output_dirs`] directories of output trees were listed.
    OutputDirs(usize),
    /// [`Limits::hashes`] same-named files were hashed.
    Hashes(usize),
}

/// A search that stopped at a budget with something left to search.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Incomplete {
    limit: Limit,
    /// The first directories left unsearched, in search order. An output
    /// directory the search stopped inside comes first: part of it was
    /// searched.
    unsearched: Vec<PathBuf>,
    /// How many directories were known and left unsearched; what lies
    /// below them was never listed.
    unsearched_count: usize,
}

/// What [`audit`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Audit {
    /// The directory searched (the project, canonical).
    root: PathBuf,
    /// One entry per package and [`Held`] with at least one stale copy.
    stale: Vec<StaleOutput>,
    /// The file names searched for, in the order they were tracked.
    names: Vec<String>,
    /// What a copy the search did not reach may hold: the first of
    /// [`Held::Unpatched`] and [`Held::Patched`] that was tracked.
    sought: Option<Held>,
    /// Set when the search stopped at a budget: more copies may exist.
    incomplete: Option<Incomplete>,
}

/// The budgets of one search (the defaults, unless a test narrows them).
#[derive(Debug, Clone, Copy)]
struct Limits {
    project_dirs: usize,
    output_dirs: usize,
    hashes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            project_dirs: DIR_BUDGET,
            output_dirs: OUTPUT_DIR_BUDGET,
            hashes: HASH_BUDGET,
        }
    }
}

/// Search the output directories of the project at `cwd` for stale copies
/// of the files in `packages`. A global run ([`ReadScope::Global`]) has no
/// project: nothing is searched. Read errors only mean less is found.
pub async fn audit(scope: ReadScope, cwd: &Path, packages: Vec<PatchedPackage>) -> Audit {
    if scope == ReadScope::Global || packages.iter().all(PatchedPackage::is_empty) {
        return Audit::default();
    }
    let root = crate::utils::relpath::normalize_lexically_keeping_escapes(
        &std::path::absolute(cwd).unwrap_or_else(|_| cwd.to_path_buf()),
    );
    crate::utils::fs::run_blocking(move || search(&root, &packages, Limits::default())).await
}

/// The entries of `dir` as `(name, type)`, in name order so that what a
/// warning lists does not depend on the file system. The type is the
/// entry's own: a symbolic link (or junction) is neither a directory nor a
/// file here, wherever it points. An unreadable directory lists as empty.
fn sorted_entries(dir: &Path) -> Vec<(std::ffi::OsString, std::fs::FileType)> {
    let mut entries: Vec<(std::ffi::OsString, std::fs::FileType)> =
        crate::utils::fs::read_dir_entries_sync(dir)
            .map(|(entries, _)| entries)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| Some((entry.file_name(), entry.file_type().ok()?)))
            .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

/// The state of one search.
struct Search<'a> {
    limits: Limits,
    /// File name (ASCII lowercase) to the tracked files bearing it, each
    /// with the index of its package.
    by_name: HashMap<String, Vec<(usize, &'a TrackedFile)>>,
    /// Per package, in `packages` order: its stale copies by what they
    /// hold, and its count of same-named files that were not judged.
    found: Vec<(Vec<StaleOutput>, usize)>,
    /// The packages' purls, in `packages` order.
    purls: Vec<&'a str>,
    output_dirs_listed: usize,
    hashed: usize,
}

impl Search<'_> {
    /// Search the output tree at `output`. `Err` carries the budget that
    /// stopped it and how many of its directories were still to list.
    fn output(&mut self, output: &Path) -> Result<(), (Limit, usize)> {
        let mut pending = vec![(output.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = pending.pop() {
            if self.output_dirs_listed >= self.limits.output_dirs {
                return Err((
                    Limit::OutputDirs(self.limits.output_dirs),
                    pending.len() + 1,
                ));
            }
            self.output_dirs_listed += 1;
            let mut subdirs = Vec::new();
            for (entry_name, kind) in sorted_entries(&dir) {
                let Some(name) = entry_name.to_str() else {
                    continue;
                };
                let path = dir.join(&entry_name);
                if kind.is_dir() {
                    if depth < OUTPUT_DEPTH && !is_skipped(name) {
                        subdirs.push((path, depth + 1));
                    }
                } else if kind.is_file() {
                    let Some(candidates) = self.by_name.get(&name.to_ascii_lowercase()) else {
                        continue;
                    };
                    if self.hashed >= self.limits.hashes {
                        return Err((
                            Limit::Hashes(self.limits.hashes),
                            pending.len() + subdirs.len() + 1,
                        ));
                    }
                    self.hashed += 1;
                    let Some(hash) = hash_file(&path) else {
                        continue;
                    };
                    if let Some((index, file)) =
                        candidates.iter().find(|(_, f)| f.stale_hash == hash)
                    {
                        let by_held = &mut self.found[*index].0;
                        let at = match by_held.iter().position(|s| s.held == file.held) {
                            Some(at) => at,
                            None => {
                                by_held.push(StaleOutput {
                                    purl: self.purls[*index].to_string(),
                                    held: file.held,
                                    copies: Vec::new(),
                                    names: Vec::new(),
                                    unjudged: 0,
                                });
                                by_held.len() - 1
                            }
                        };
                        let stale = &mut by_held[at];
                        if !stale.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                            stale.names.push(name.to_string());
                        }
                        stale.copies.push(path);
                    } else if !candidates.iter().any(|(_, f)| f.current_hash == hash) {
                        let mut counted: Vec<usize> = Vec::new();
                        for (index, _) in candidates {
                            if !counted.contains(index) {
                                counted.push(*index);
                                self.found[*index].1 += 1;
                            }
                        }
                    }
                }
            }
            // Reversed so the stack pops them in name order.
            pending.extend(subdirs.into_iter().rev());
        }
        Ok(())
    }
}

/// [`audit`] over `root` within `limits`. Blocking.
fn search(root: &Path, packages: &[PatchedPackage], limits: Limits) -> Audit {
    let mut by_name: HashMap<String, Vec<(usize, &TrackedFile)>> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    for (index, package) in packages.iter().enumerate() {
        for file in &package.files {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(&file.name)) {
                names.push(file.name.clone());
            }
            by_name
                .entry(file.name.to_ascii_lowercase())
                .or_default()
                .push((index, file));
        }
    }
    // Canonical, like the package folders it is compared with: below it
    // no link is followed, so every walked path stays canonical.
    let root = canonical(root);
    let tracked = |held: Held| {
        packages
            .iter()
            .flat_map(|package| &package.files)
            .any(|file| file.held == held)
    };
    let mut audit = Audit {
        root: root.clone(),
        names,
        sought: [Held::Unpatched, Held::Patched]
            .into_iter()
            .find(|held| tracked(*held)),
        ..Audit::default()
    };
    if by_name.is_empty() {
        return audit;
    }
    let stores: Vec<PathBuf> = packages
        .iter()
        .filter_map(PatchedPackage::store_root)
        .collect();
    let mut search = Search {
        limits,
        by_name,
        found: packages.iter().map(|_| (Vec::new(), 0)).collect(),
        purls: packages
            .iter()
            .map(|package| package.purl.as_str())
            .collect(),
        output_dirs_listed: 0,
        hashed: 0,
    };

    // Breadth-first: the output of a project near the root is reached
    // before the budget goes to a deep tree that sorts ahead of it.
    let mut project_dirs_listed = 0usize;
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::from([(root, 0)]);
    while let Some((dir, depth)) = queue.pop_front() {
        if project_dirs_listed >= limits.project_dirs {
            audit.incomplete = Some(Incomplete::new(
                Limit::ProjectDirs(limits.project_dirs),
                std::iter::once(dir).chain(queue.into_iter().map(|(dir, _)| dir)),
                0,
            ));
            break;
        }
        project_dirs_listed += 1;
        let (mut outputs, mut subdirs) = (Vec::new(), Vec::new());
        for (entry_name, kind) in sorted_entries(&dir) {
            let Some(name) = entry_name.to_str() else {
                continue;
            };
            if !kind.is_dir() || is_skipped(name) {
                continue;
            }
            let path = dir.join(&entry_name);
            if OUTPUT_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d)) {
                outputs.push(path);
            } else if depth < PROJECT_DEPTH && !stores.contains(&path) {
                subdirs.push((path, depth + 1));
            }
        }
        // This directory's output first, then the rest of the tree.
        let mut stopped = None;
        for (index, output) in outputs.iter().enumerate() {
            if let Err((limit, left_inside)) = search.output(output) {
                stopped = Some((limit, index, left_inside));
                break;
            }
        }
        if let Some((limit, index, left_inside)) = stopped {
            audit.incomplete = Some(Incomplete::new(
                limit,
                outputs
                    .into_iter()
                    .skip(index)
                    .chain(subdirs.into_iter().map(|(dir, _)| dir))
                    .chain(queue.into_iter().map(|(dir, _)| dir)),
                // The output it stopped in is listed once, not per
                // directory still pending inside it.
                left_inside.saturating_sub(1),
            ));
            break;
        }
        queue.extend(subdirs);
    }
    for (mut by_held, unjudged) in search.found {
        by_held.sort_by_key(|stale| stale.held);
        if let Some(first) = by_held.first_mut() {
            first.unjudged = unjudged;
        }
        audit.stale.extend(by_held);
    }
    audit
}

impl Incomplete {
    /// `unsearched` are the directories left, in search order; `more` the
    /// ones pending inside the first of them.
    fn new(limit: Limit, unsearched: impl Iterator<Item = PathBuf>, more: usize) -> Self {
        let mut listed = Vec::new();
        let mut count = more;
        for dir in unsearched {
            count += 1;
            if listed.len() < MAX_UNSEARCHED_LISTED {
                listed.push(dir);
            }
        }
        Self {
            limit,
            unsearched: listed,
            unsearched_count: count,
        }
    }
}

/// Git-SHA256 of the regular file at `path`; `None` when it cannot be
/// read, is not a regular file, or is too large to be an assembly.
fn hash_file(path: &Path) -> Option<String> {
    let (file, metadata) = crate::utils::fs::open_regular_file_sync(path).ok()?;
    if metadata.len() > MAX_FILE_BYTES {
        return None;
    }
    compute_git_sha256_from_std_reader(metadata.len(), std::io::BufReader::new(file)).ok()
}

impl Audit {
    /// The stale copies found, by package and by what they hold.
    pub fn stale(&self) -> &[StaleOutput] {
        &self.stale
    }

    /// Whether the search stopped at a budget with directories left
    /// unsearched: finding no stale copy then proves nothing.
    pub fn is_incomplete(&self) -> bool {
        self.incomplete.is_some()
    }

    /// The run warnings `(code, detail)` to report: one per package and
    /// kind of stale copy, naming the copies and the commands that refresh
    /// them. A search that stopped at a budget before it found any reports
    /// that instead, once for the run, with what it left unsearched.
    ///
    /// A search for [`Held::Replaced`] copies alone (the rollback of a
    /// patch another one replaces) does not report an unfinished search:
    /// the apply that normally follows in the same run searches the same
    /// tree and does, and the line is not printed twice. (A `--save-only`
    /// replacement runs no apply, and then prints none.)
    pub fn warnings(&self) -> Vec<(String, String)> {
        let mut warnings: Vec<(String, String)> = self
            .stale
            .iter()
            .map(|stale| (STALE_WARNING.to_string(), self.detail(stale)))
            .collect();
        if warnings.is_empty() {
            if let (Some(incomplete), Some(sought)) = (&self.incomplete, self.sought) {
                warnings.push((
                    STALE_WARNING.to_string(),
                    self.incomplete_detail(incomplete, sought),
                ));
            }
        }
        warnings
    }

    /// `path` as a warning shows it: relative to the project.
    fn shown(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
    }

    /// The warning detail for one package's stale copies of one kind.
    fn detail(&self, stale: &StaleOutput) -> String {
        let count = stale.copies.len();
        let one = count == 1;
        let mut listed: Vec<String> = stale
            .copies
            .iter()
            .take(MAX_LISTED)
            .map(|path| self.shown(path))
            .collect();
        if count > listed.len() {
            listed.push(format!("+{} more", count - listed.len()));
        }
        let (held, cause) = match stale.held {
            Held::Unpatched => (
                "the unpatched file",
                "An application run from that output loads the unpatched code.",
            ),
            Held::Patched => (
                "the patched file",
                "The package was restored, not what was built from it.",
            ),
            Held::Replaced => (
                "the file this run replaced in the package",
                "The package's file was replaced, not what was built from it.",
            ),
        };
        let mut detail = format!(
            "{}: {count} {} of {} under this project's bin and publish directories still {} \
             {held}: {}. {cause} `dotnet build` (or `dotnet publish`) copies the package's file \
             into the output it writes, one configuration per run: rebuild or republish each \
             output listed, or delete it. Output written to another directory was not searched.",
            crate::utils::purl::normalize_purl(&stale.purl),
            if one { "copy" } else { "copies" },
            join_names(&stale.names),
            if one { "holds" } else { "hold" },
            listed.join(", "),
        );
        if stale.unjudged > 0 {
            let one = stale.unjudged == 1;
            detail.push_str(&format!(
                " {} more {} with that name {} other bytes (another version, an earlier \
                 patch's file, or a trimmed or ReadyToRun-compiled output) and {} not judged.",
                stale.unjudged,
                if one { "file" } else { "files" },
                if one { "holds" } else { "hold" },
                if one { "was" } else { "were" },
            ));
        }
        if self.incomplete.is_some() {
            detail.push_str(" The search stopped at its limit, so more copies may exist.");
        }
        detail
    }

    /// The warning detail of a search that stopped at a budget before it
    /// found a stale copy: what it looked for, where it stopped and what
    /// it left, since "none found" is then no evidence that none exists.
    fn incomplete_detail(&self, incomplete: &Incomplete, sought: Held) -> String {
        let limit = match incomplete.limit {
            Limit::ProjectDirs(n) => format!("{n} directories"),
            Limit::OutputDirs(n) => format!("{n} bin and publish directories"),
            Limit::Hashes(n) => format!("{n} files of that name"),
        };
        let mut left: Vec<String> = incomplete
            .unsearched
            .iter()
            .map(|path| self.shown(path))
            .collect();
        if incomplete.unsearched_count > left.len() {
            left.push(format!(
                "+{} more",
                incomplete.unsearched_count - left.len()
            ));
        }
        let held = match sought {
            Held::Unpatched => "the unpatched file",
            Held::Patched | Held::Replaced => "the patched file",
        };
        format!(
            "NuGet: the search of this project's bin and publish directories for stale copies \
             of {} stopped at its limit of {limit} and found none in the part it searched. Not \
             searched, with what is below them: {}. Output built before this run may still \
             hold {held}: rebuild or republish it (`dotnet build`, `dotnet publish`).",
            join_names(&self.names),
            left.join(", "),
        )
    }
}

/// `a`, `a and b`, `a, b and c`, or the first three and a count.
fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [first, second, third] => format!("{first}, {second} and {third}"),
        [first, second, third, rest @ ..] => {
            format!("{first}, {second}, {third} and {} more", rest.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;

    const ORIGINAL: &[u8] = b"the unpatched assembly";
    const PATCHED: &[u8] = b"the patched assembly";
    const PURL: &str = "pkg:nuget/newtonsoft.json@13.0.3";

    /// A project at `<tmp>/app` whose restore put the package in
    /// `<tmp>/app/pkgs` (global layout), patched.
    struct Project {
        _tmp: tempfile::TempDir,
        /// Canonical, as the search reports its paths.
        root: PathBuf,
    }

    impl Project {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap().join("app");
            let project = Self { _tmp: tmp, root };
            project.write("app.csproj", b"<Project/>");
            project.write(
                "pkgs/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll",
                PATCHED,
            );
            project
        }

        fn path(&self, rel: &str) -> PathBuf {
            rel.split('/')
                .fold(self.root.clone(), |p, part| p.join(part))
        }

        fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let path = self.path(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
            path
        }

        fn mkdir(&self, rel: &str) {
            std::fs::create_dir_all(self.path(rel)).unwrap();
        }

        /// The package at `dir` (as `dir` spells it): a copy with the
        /// `ORIGINAL` bytes is stale and holds `held`.
        fn package_holding(&self, dir: &Path, held: Held) -> PatchedPackage {
            let mut package = PatchedPackage::new(PURL, dir);
            package.track(
                "package/lib/net6.0/Newtonsoft.Json.dll",
                held,
                &compute_git_sha256_from_bytes(ORIGINAL),
                &compute_git_sha256_from_bytes(PATCHED),
            );
            package
        }

        /// The package after an apply, its directory spelled as `dir`.
        fn package_at(&self, dir: &Path) -> PatchedPackage {
            self.package_holding(dir, Held::Unpatched)
        }

        fn package(&self) -> PatchedPackage {
            self.package_at(&self.path("pkgs/newtonsoft.json/13.0.3"))
        }

        fn audit(&self) -> Audit {
            search(&self.root, &[self.package()], Limits::default())
        }

        /// The search for copies that hold `held`, within `limits`.
        fn audit_holding(&self, held: Held, limits: Limits) -> Audit {
            let package = self.package_holding(&self.path("pkgs/newtonsoft.json/13.0.3"), held);
            search(&self.root, &[package], limits)
        }

        fn audit_within(&self, limits: Limits) -> Audit {
            search(&self.root, &[self.package()], limits)
        }
    }

    /// The paths of the one package's stale copies.
    fn copies(audit: &Audit) -> Vec<PathBuf> {
        audit
            .stale
            .first()
            .map(|stale| stale.copies.clone())
            .unwrap_or_default()
    }

    #[test]
    fn finds_stale_copies_in_bin_and_publish_trees() {
        let project = Project::new();
        let debug = project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let publish = project.write(
            "bin/Release/net8.0/linux-x64/publish/Newtonsoft.Json.dll",
            ORIGINAL,
        );
        let out = project.write("publish/Newtonsoft.Json.dll", ORIGINAL);
        let sub = project.write("src/Api/bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let artifacts = project.write(
            "artifacts/publish/Api/release/Newtonsoft.Json.dll",
            ORIGINAL,
        );
        // Not output: the project tree itself, `obj/`, a hidden directory.
        project.write("lib/Newtonsoft.Json.dll", ORIGINAL);
        project.write("obj/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        project.write(".cache/bin/Newtonsoft.Json.dll", ORIGINAL);
        project.write("node_modules/x/bin/Newtonsoft.Json.dll", ORIGINAL);

        let audit = project.audit();
        assert!(!audit.is_incomplete());
        assert_eq!(audit.stale.len(), 1);
        let stale = &audit.stale[0];
        assert_eq!(stale.purl, PURL);
        assert_eq!(stale.names, ["Newtonsoft.Json.dll"]);
        assert_eq!(stale.unjudged, 0);
        // The project's own output first, then one level down.
        assert_eq!(stale.copies, [debug, publish, out, artifacts, sub]);
    }

    #[test]
    fn a_copy_already_patched_or_with_other_bytes_is_not_stale() {
        let project = Project::new();
        project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", PATCHED);
        project.write("bin/Release/net8.0/Newtonsoft.Json.dll", b"another version");
        assert_eq!(project.audit().stale, [], "nothing stale: nothing reported");
        assert_eq!(project.audit().warnings(), []);

        // Beside a stale copy, the unjudged one is counted.
        let stale = project.write("bin/x64/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let audit = project.audit();
        assert_eq!(audit.stale[0].copies, [stale]);
        assert_eq!(audit.stale[0].unjudged, 1);
    }

    #[test]
    fn the_name_match_ignores_ascii_case_and_other_names_are_not_hashed() {
        let project = Project::new();
        let lower = project.write("Bin/Debug/net48/newtonsoft.json.dll", ORIGINAL);
        project.write("Bin/Debug/net48/Other.dll", ORIGINAL);
        // One hash: only the same-named file may spend it.
        let audit = project.audit_within(Limits {
            hashes: 1,
            ..Limits::default()
        });
        assert_eq!(copies(&audit), [lower]);
        assert!(!audit.is_incomplete());
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_neither_entered_nor_hashed() {
        let project = Project::new();
        // Real output outside the project, reached only through links.
        let outside = project.root.parent().unwrap().join("outside");
        std::fs::create_dir_all(outside.join("Debug")).unwrap();
        std::fs::write(outside.join("Debug").join("Newtonsoft.Json.dll"), ORIGINAL).unwrap();
        std::os::unix::fs::symlink(&outside, project.path("bin")).unwrap();
        project.mkdir("publish");
        std::os::unix::fs::symlink(
            outside.join("Debug").join("Newtonsoft.Json.dll"),
            project.path("publish/Newtonsoft.Json.dll"),
        )
        .unwrap();
        project.mkdir("src");
        std::os::unix::fs::symlink(&outside, project.path("src/publish")).unwrap();
        assert_eq!(project.audit().stale, []);
    }

    /// On Windows a junction and a directory symbolic link are links by
    /// the entry's own type, not directories: neither is entered, as an
    /// output directory or as a project directory.
    #[cfg(windows)]
    #[test]
    fn windows_junctions_and_directory_links_are_not_entered() {
        let project = Project::new();
        // `mklink` gets its paths as the temporary directory spells them,
        // not in the `\\?\` form of the canonical root.
        let tmp = project._tmp.path().to_path_buf();
        let app = tmp.join("app");
        // Real output and a real project outside, reached only by links.
        let outside = tmp.join("outside");
        std::fs::create_dir_all(outside.join("Debug")).unwrap();
        std::fs::write(outside.join("Debug").join("Newtonsoft.Json.dll"), ORIGINAL).unwrap();
        let other = tmp.join("other");
        std::fs::create_dir_all(other.join("bin")).unwrap();
        std::fs::write(other.join("bin").join("Newtonsoft.Json.dll"), ORIGINAL).unwrap();
        let junction = |link: PathBuf, target: &Path| {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(target)
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        };
        // Output directories that are a junction and a directory link.
        junction(app.join("bin"), &outside);
        project.mkdir("src");
        std::os::windows::fs::symlink_dir(&outside, app.join("src").join("publish")).unwrap();
        // Project directories that are a junction and a directory link.
        junction(app.join("linked"), &other);
        std::os::windows::fs::symlink_dir(&other, app.join("sym")).unwrap();
        // The links resolve: each one's target is read through it.
        for through in [
            app.join("bin").join("Debug"),
            app.join("src").join("publish").join("Debug"),
            app.join("linked").join("bin"),
            app.join("sym").join("bin"),
        ] {
            assert_eq!(
                std::fs::read(through.join("Newtonsoft.Json.dll")).unwrap(),
                ORIGINAL
            );
        }
        // A real output directory beside them is still searched.
        let real = project.write("web/bin/Debug/Newtonsoft.Json.dll", ORIGINAL);
        assert_eq!(copies(&project.audit()), [real]);
    }

    #[test]
    fn the_package_store_is_not_walked_as_a_project() {
        let project = Project::new();
        // A `bin` directory inside the store is a package's content.
        project.write(
            "pkgs/some.tool/1.0.0/tools/bin/Newtonsoft.Json.dll",
            ORIGINAL,
        );
        assert_eq!(project.audit().stale, []);

        // A packages.config folder: `<root>/<Id>.<Version>`.
        let legacy = project.path("deps/Newtonsoft.Json.13.0.3");
        std::fs::create_dir_all(&legacy).unwrap();
        project.write("deps/Other.1.0.0/bin/Newtonsoft.Json.dll", ORIGINAL);
        let mut package = PatchedPackage::new("pkg:nuget/Newtonsoft.Json@13.0.3", &legacy);
        package.track(
            "lib/net45/Newtonsoft.Json.dll",
            Held::Unpatched,
            &compute_git_sha256_from_bytes(ORIGINAL),
            &compute_git_sha256_from_bytes(PATCHED),
        );
        assert_eq!(package.store_root(), Some(project.path("deps")));
        assert_eq!(
            project.package().store_root(),
            Some(project.path("pkgs")),
            "global layout: two levels up"
        );
        let audit = search(
            &project.root,
            &[project.package(), package],
            Limits::default(),
        );
        assert_eq!(audit.stale, []);
    }

    /// The crawler spells a package path as the restore's assets file or a
    /// NuGet config does, which need not be how `--cwd` is spelled. The
    /// package folder is skipped all the same.
    #[test]
    fn a_store_spelled_with_a_dot_dot_segment_is_still_skipped() {
        let project = Project::new();
        project.write(
            "pkgs/some.tool/1.0.0/tools/bin/Newtonsoft.Json.dll",
            ORIGINAL,
        );
        project.mkdir("src");
        let spelled = project
            .root
            .join("src")
            .join("..")
            .join("pkgs")
            .join("newtonsoft.json")
            .join("13.0.3");
        let audit = search(
            &project.root,
            &[project.package_at(&spelled)],
            Limits::default(),
        );
        assert_eq!(audit.stale, []);
    }

    /// `/var` and `/private/var` on macOS: the project is walked through a
    /// link while the package path is the real one, and the other way
    /// round.
    #[cfg(unix)]
    #[test]
    fn a_store_reached_through_a_symlinked_prefix_is_still_skipped() {
        let project = Project::new();
        project.write(
            "pkgs/some.tool/1.0.0/tools/bin/Newtonsoft.Json.dll",
            ORIGINAL,
        );
        let stale = project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let link = project.root.parent().unwrap().join("link");
        std::os::unix::fs::symlink(&project.root, &link).unwrap();

        let through_link = search(&link, &[project.package()], Limits::default());
        assert_eq!(copies(&through_link), [stale.clone()]);

        let linked_package = project.package_at(&link.join("pkgs/newtonsoft.json/13.0.3"));
        let through_package = search(&project.root, &[linked_package], Limits::default());
        assert_eq!(copies(&through_package), [stale]);
    }

    /// The skipped names ignore ASCII case, like the output names, and
    /// hold inside an output directory as they do outside one.
    #[test]
    fn skipped_directories_ignore_case_and_hold_inside_output() {
        let project = Project::new();
        for rel in [
            "Obj/bin/Newtonsoft.Json.dll",
            "Packages/Some.Tool.1.0.0/tools/bin/Newtonsoft.Json.dll",
            "Node_Modules/x/bin/Newtonsoft.Json.dll",
            "bin/Debug/obj/Newtonsoft.Json.dll",
            "bin/Debug/Packages/Newtonsoft.Json.dll",
            "bin/Debug/.cache/Newtonsoft.Json.dll",
            "publish/node_modules/x/Newtonsoft.Json.dll",
        ] {
            project.write(rel, ORIGINAL);
        }
        assert_eq!(project.audit().stale, []);
    }

    /// A deep tree that sorts first does not spend the budget before a
    /// shallow output directory is listed: the walk is breadth-first and
    /// searches a directory's output before the rest of the tree. (Depth
    /// first in name order, 20 directories end inside `docs/`.)
    #[test]
    fn a_deep_tree_that_sorts_first_does_not_hide_a_shallow_output() {
        let project = Project::new();
        for i in 0..5 {
            project.mkdir(&format!("docs/chapter{i}/a/b/c/d/e/f/g/h"));
        }
        let copy = project.write("src/App/bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let audit = project.audit_within(Limits {
            project_dirs: 20,
            ..Limits::default()
        });
        assert_eq!(copies(&audit), [copy]);
        assert!(
            audit.is_incomplete(),
            "the rest of docs/ was left unsearched"
        );
    }

    /// The output walk has a budget of its own: a large project tree does
    /// not take it, and a large output tree does not stop the project walk
    /// before it starts.
    #[test]
    fn the_project_and_output_walks_are_budgeted_apart() {
        let project = Project::new();
        for i in 0..10 {
            project.mkdir(&format!("docs/chapter{i}"));
        }
        let copy = project.write("zz/bin/a/b/c/d/Newtonsoft.Json.dll", ORIGINAL);
        // 13 project directories (root, docs, zz, 10 chapters), 5 of output.
        let audit = project.audit_within(Limits {
            project_dirs: 13,
            output_dirs: 5,
            ..Limits::default()
        });
        assert_eq!(copies(&audit), [copy]);
        assert!(!audit.is_incomplete());
    }

    /// A search cut short says so even when it had found nothing: once for
    /// the run, with what it left. Before, the run read as "no stale copy".
    #[test]
    fn a_search_cut_short_with_nothing_found_says_so_once() {
        let project = Project::new();
        for i in 0..6 {
            project.mkdir(&format!("a{i}/sub"));
        }
        project.write("a5/sub/bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        // Root and a0..a5: the seven `sub` directories below are left.
        let audit = project.audit_within(Limits {
            project_dirs: 7,
            ..Limits::default()
        });
        assert!(audit.is_incomplete());
        assert_eq!(audit.stale, [], "the stale copy was not reached");
        let sub = |i: usize| {
            Path::new(&format!("a{i}"))
                .join("sub")
                .display()
                .to_string()
        };
        assert_eq!(
            audit.warnings(),
            [(
                "nuget_stale_output_copies".to_string(),
                format!(
                    "NuGet: the search of this project's bin and publish directories for stale \
                     copies of Newtonsoft.Json.dll stopped at its limit of 7 directories and \
                     found none in the part it searched. Not searched, with what is below them: \
                     {}, {}, {}, +3 more. Output built before this run may still hold the \
                     unpatched file: rebuild or republish it (`dotnet build`, `dotnet publish`).",
                    sub(0),
                    sub(1),
                    sub(2)
                )
            )]
        );
        let limits = Limits {
            project_dirs: 7,
            ..Limits::default()
        };
        let rolled_back = project.audit_holding(Held::Patched, limits).warnings();
        assert_eq!(rolled_back.len(), 1);
        assert!(
            rolled_back[0].1.contains("may still hold the patched file"),
            "{}",
            rolled_back[0].1
        );
        // The rollback of a patch another one replaces is followed by an
        // apply that searches the same tree and reports it: not twice.
        let replaced = project.audit_holding(Held::Replaced, limits);
        assert!(replaced.is_incomplete());
        assert_eq!(replaced.warnings(), []);
    }

    /// Exactly enough budget is a complete search: nothing was left.
    #[test]
    fn a_search_that_ends_at_its_budget_is_complete() {
        let project = Project::new();
        project.mkdir("a/sub");
        let copy = project.write("b/bin/x/Newtonsoft.Json.dll", ORIGINAL);
        // Project: root, a, b, a/sub. Output: b/bin, b/bin/x. One hash.
        let exact = Limits {
            project_dirs: 4,
            output_dirs: 2,
            hashes: 1,
        };
        let audit = project.audit_within(exact);
        assert_eq!(copies(&audit), [copy]);
        assert!(!audit.is_incomplete());
        for short in [
            Limits {
                project_dirs: 3,
                ..exact
            },
            Limits {
                output_dirs: 1,
                ..exact
            },
            Limits { hashes: 0, ..exact },
        ] {
            assert!(project.audit_within(short).is_incomplete(), "{short:?}");
        }
    }

    #[test]
    fn a_search_cut_short_after_a_find_says_so_in_that_warning() {
        let project = Project::new();
        for i in 0..6 {
            project.write(&format!("bin/c{i}/net8.0/Newtonsoft.Json.dll"), ORIGINAL);
        }
        let audit = project.audit_within(Limits {
            hashes: 4,
            ..Limits::default()
        });
        assert!(audit.is_incomplete());
        assert_eq!(audit.stale[0].copies.len(), 4);
        let warnings = audit.warnings();
        assert_eq!(
            warnings.len(),
            1,
            "no second line for the unfinished search"
        );
        assert!(
            warnings[0]
                .1
                .ends_with("The search stopped at its limit, so more copies may exist."),
            "{}",
            warnings[0].1
        );
    }

    /// The budget an unfinished search names, and the output directory it
    /// stopped inside.
    #[test]
    fn an_unfinished_search_names_its_limit_and_where_it_stopped() {
        let project = Project::new();
        project.write("bin/Debug/a/Newtonsoft.Json.dll", PATCHED);
        project.write("bin/Debug/b/Newtonsoft.Json.dll", PATCHED);
        project.mkdir("src");
        let bin = Path::new("bin").display().to_string();
        let hashes = project
            .audit_within(Limits {
                hashes: 1,
                ..Limits::default()
            })
            .warnings();
        assert!(
            hashes[0].1.contains(&format!(
                "stopped at its limit of 1 files of that name and found none in the part it \
                 searched. Not searched, with what is below them: {bin}, src."
            )),
            "{}",
            hashes[0].1
        );
        let outputs = project
            .audit_within(Limits {
                output_dirs: 2,
                ..Limits::default()
            })
            .warnings();
        assert!(
            outputs[0].1.contains(&format!(
                "stopped at its limit of 2 bin and publish directories and found none in the \
                 part it searched. Not searched, with what is below them: {bin}, src, +1 more."
            )),
            "{}",
            outputs[0].1
        );
    }

    #[test]
    fn output_deeper_than_the_depth_limit_is_not_searched() {
        let project = Project::new();
        let deep = (0..=OUTPUT_DEPTH)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>();
        let within = format!("bin/{}/Newtonsoft.Json.dll", deep[..OUTPUT_DEPTH].join("/"));
        let beyond = format!("bin/{}/Newtonsoft.Json.dll", deep.join("/"));
        let found = project.write(&within, ORIGINAL);
        project.write(&beyond, ORIGINAL);
        assert_eq!(copies(&project.audit()), [found]);
    }

    #[tokio::test]
    async fn a_global_run_searches_nothing() {
        let project = Project::new();
        project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let global = audit(ReadScope::Global, &project.root, vec![project.package()]).await;
        assert_eq!(global, Audit::default());
        let local = audit(ReadScope::Workspace, &project.root, vec![project.package()]).await;
        assert_eq!(local.stale().len(), 1);
        assert_eq!(local.root, project.root);
    }

    #[test]
    fn a_file_the_patch_added_or_left_alone_is_not_tracked() {
        let mut package = PatchedPackage::new(PURL, Path::new("/pkgs/newtonsoft.json/13.0.3"));
        package.track("package/lib/New.dll", Held::Unpatched, "", "aa");
        package.track("package/lib/Same.dll", Held::Unpatched, "bb", "bb");
        assert!(package.is_empty());
        package.track("package/lib/Changed.dll", Held::Unpatched, "CC", "dd");
        assert_eq!(package.files[0].name, "Changed.dll");
        assert_eq!(package.files[0].stale_hash, "cc");
    }

    #[test]
    fn two_packages_sharing_a_file_name_are_told_apart_by_content() {
        let project = Project::new();
        let other_original: &[u8] = b"the unpatched 12.0.3";
        let other_patched: &[u8] = b"the patched 12.0.3";
        let mut older = PatchedPackage::new(
            "pkg:nuget/newtonsoft.json@12.0.3",
            &project.path("pkgs/newtonsoft.json/12.0.3"),
        );
        older.track(
            "lib/net45/Newtonsoft.Json.dll",
            Held::Unpatched,
            &compute_git_sha256_from_bytes(other_original),
            &compute_git_sha256_from_bytes(other_patched),
        );
        let newer_copy = project.write("a/bin/Debug/Newtonsoft.Json.dll", ORIGINAL);
        let older_copy = project.write("b/bin/Debug/Newtonsoft.Json.dll", other_original);
        project.write("c/bin/Debug/Newtonsoft.Json.dll", other_patched);
        let audit = search(
            &project.root,
            &[project.package(), older],
            Limits::default(),
        );
        assert_eq!(audit.stale.len(), 2);
        assert_eq!(audit.stale[0].copies, [newer_copy]);
        assert_eq!(audit.stale[1].copies, [older_copy]);
        // The other package's copies are known bytes, not unjudged ones.
        assert_eq!((audit.stale[0].unjudged, audit.stale[1].unjudged), (0, 0));
    }

    #[test]
    fn the_warning_names_the_copies_relative_to_the_project() {
        let project = Project::new();
        for config in ["Debug", "Release"] {
            project.write(
                &format!("bin/{config}/net8.0/Newtonsoft.Json.dll"),
                ORIGINAL,
            );
        }
        project.write("bin/Release/net8.0/publish/Newtonsoft.Json.dll", b"trimmed");
        let debug = Path::new("bin")
            .join("Debug")
            .join("net8.0")
            .join("Newtonsoft.Json.dll");
        let release = Path::new("bin")
            .join("Release")
            .join("net8.0")
            .join("Newtonsoft.Json.dll");
        let listed = format!("{}, {}", debug.display(), release.display());
        let remedy = "`dotnet build` (or `dotnet publish`) copies the package's file into the \
                      output it writes, one configuration per run: rebuild or republish each \
                      output listed, or delete it. Output written to another directory was not \
                      searched. 1 more file with that name holds other bytes (another version, \
                      an earlier patch's file, or a trimmed or ReadyToRun-compiled output) and \
                      was not judged.";
        let detail = |held| {
            let warnings = project.audit_holding(held, Limits::default()).warnings();
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].0, "nuget_stale_output_copies");
            warnings[0].1.clone()
        };
        assert_eq!(
            detail(Held::Unpatched),
            format!(
                "pkg:nuget/newtonsoft.json@13.0.3: 2 copies of Newtonsoft.Json.dll under this \
                 project's bin and publish directories still hold the unpatched file: {listed}. \
                 An application run from that output loads the unpatched code. {remedy}"
            )
        );
        assert_eq!(
            detail(Held::Patched),
            format!(
                "pkg:nuget/newtonsoft.json@13.0.3: 2 copies of Newtonsoft.Json.dll under this \
                 project's bin and publish directories still hold the patched file: {listed}. \
                 The package was restored, not what was built from it. {remedy}"
            )
        );
        assert_eq!(
            detail(Held::Replaced),
            format!(
                "pkg:nuget/newtonsoft.json@13.0.3: 2 copies of Newtonsoft.Json.dll under this \
                 project's bin and publish directories still hold the file this run replaced \
                 in the package: {listed}. The package's file was replaced, not what was built \
                 from it. {remedy}"
            )
        );
    }

    /// One file tracked for two stale contents (the unpatched file, and
    /// an earlier patch's file that this run wrote over): each output copy
    /// is named once, by what it holds, and the files that were not judged
    /// are counted once for the package.
    #[test]
    fn copies_of_one_file_are_reported_by_what_they_hold() {
        let project = Project::new();
        let earlier: &[u8] = b"an earlier patch's assembly";
        let mut package = project.package();
        package.track(
            "package/lib/net6.0/Newtonsoft.Json.dll",
            Held::Replaced,
            &compute_git_sha256_from_bytes(earlier),
            &compute_git_sha256_from_bytes(PATCHED),
        );
        let unpatched = project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let replaced = project.write("bin/Release/net8.0/Newtonsoft.Json.dll", earlier);
        project.write("bin/Release/net8.0/publish/Newtonsoft.Json.dll", b"trimmed");
        project.write("publish/Newtonsoft.Json.dll", PATCHED);

        let audit = search(&project.root, &[package], Limits::default());
        let found: Vec<(Held, &[PathBuf], usize)> = audit
            .stale()
            .iter()
            .map(|stale| (stale.held, stale.copies.as_slice(), stale.unjudged))
            .collect();
        assert_eq!(
            found,
            [
                (Held::Unpatched, &[unpatched][..], 1),
                (Held::Replaced, &[replaced][..], 0)
            ]
        );
        let warnings = audit.warnings();
        assert_eq!(warnings.len(), 2);
        assert!(
            warnings[0].1.contains("still holds the unpatched file: ")
                && warnings[0]
                    .1
                    .contains("1 more file with that name holds other bytes"),
            "{}",
            warnings[0].1
        );
        assert!(
            warnings[1]
                .1
                .contains("still holds the file this run replaced in the package: ")
                && !warnings[1].1.contains("other bytes"),
            "{}",
            warnings[1].1
        );
    }

    #[test]
    fn a_long_list_of_copies_ends_in_a_count() {
        let project = Project::new();
        for i in 0..8 {
            project.write(&format!("bin/c{i}/Newtonsoft.Json.dll"), ORIGINAL);
        }
        let detail = &project.audit().warnings()[0].1;
        assert!(
            detail.contains("8 copies of Newtonsoft.Json.dll"),
            "{detail}"
        );
        let last = Path::new("bin").join("c4").join("Newtonsoft.Json.dll");
        assert!(
            detail.contains(&format!("{}, +3 more. ", last.display())),
            "{detail}"
        );
    }

    #[test]
    fn names_are_joined_for_reading() {
        let names = |n: usize| -> Vec<String> { (0..n).map(|i| format!("{i}.dll")).collect() };
        assert_eq!(join_names(&names(1)), "0.dll");
        assert_eq!(join_names(&names(2)), "0.dll and 1.dll");
        assert_eq!(join_names(&names(3)), "0.dll, 1.dll and 2.dll");
        assert_eq!(join_names(&names(5)), "0.dll, 1.dll, 2.dll and 2 more");
    }
}
