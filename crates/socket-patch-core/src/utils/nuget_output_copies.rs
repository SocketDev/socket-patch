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
//! the bytes the package held before the run is stale; one holding the
//! package's current bytes is fine; one with any other bytes (another
//! version of the assembly, a trimmed or ReadyToRun-compiled output) is
//! not judged. Symbolic links are never followed, so the search stays
//! inside the project, and it stops at [`DIR_BUDGET`] directories and
//! [`HASH_BUDGET`] hashed files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::hash::git_sha256::compute_git_sha256_from_std_reader;
use crate::patch::apply::normalize_file_path;
use crate::utils::repo_root::ReadScope;

/// Run-warning code of `apply` and `rollback` for stale output copies.
pub const STALE_WARNING: &str = "nuget_stale_output_copies";

/// Directories listed before the search gives up.
pub const DIR_BUDGET: usize = 10_000;

/// Same-named files hashed before the search gives up.
pub const HASH_BUDGET: usize = 512;

/// Levels searched below a `bin` or `publish` directory.
pub const OUTPUT_DEPTH: usize = 8;

/// Levels of the project tree walked to find output directories.
const PROJECT_DEPTH: usize = 32;

/// Paths listed in a warning before a `+N more` tail.
const MAX_LISTED: usize = 5;

/// A file larger than this is not hashed.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Build output directories, matched without regard to ASCII case.
const OUTPUT_DIRS: [&str; 2] = ["bin", "publish"];

/// Project-tree directories never entered: the restore's `obj/` (its
/// intermediate copies are not what runs), a packages.config `packages/`
/// folder and JS dependencies, as the NuGet crawler's restore walk skips
/// them. Hidden directories are skipped too.
const SKIPPED_DIRS: [&str; 3] = ["obj", "packages", "node_modules"];

/// Which way the run moved the package's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `apply`: a stale copy holds the unpatched file.
    Applied,
    /// `rollback`: a stale copy holds the patched file.
    RolledBack,
}

/// One file of a package the run left at its target bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedFile {
    /// The file's name, as the build copies it into its output.
    name: String,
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
    /// `package/` prefix): a copy hashing to `stale_hash` is stale, one
    /// hashing to `current_hash` is in step with the package. A file with
    /// no stale bytes (one the patch added) has nothing to compare.
    pub fn track(&mut self, key: &str, stale_hash: &str, current_hash: &str) {
        let name = Path::new(normalize_file_path(key))
            .file_name()
            .and_then(|name| name.to_str());
        if let Some(name) = name {
            if !stale_hash.is_empty() && stale_hash != current_hash {
                self.files.push(TrackedFile {
                    name: name.to_string(),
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
    fn store_root(&self) -> Option<PathBuf> {
        let parent = self.dir.parent()?;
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

/// The stale output copies of one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleOutput {
    pub purl: String,
    /// The stale copies, absolute, in search order.
    pub copies: Vec<PathBuf>,
    /// The distinct file names among `copies`, in search order.
    pub names: Vec<String>,
    /// Same-named files in the output directories whose bytes are neither
    /// the stale nor the current ones: not judged.
    pub unjudged: usize,
}

/// What [`audit`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Audit {
    /// The directory searched (the project, absolute).
    pub root: PathBuf,
    /// One entry per package with at least one stale copy.
    pub stale: Vec<StaleOutput>,
    /// The search stopped at a budget: more copies may exist.
    pub truncated: bool,
}

/// The budgets of one search (the defaults, unless a test narrows them).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub dirs: usize,
    pub hashes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            dirs: DIR_BUDGET,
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
    crate::utils::fs::run_blocking(move || audit_sync(&root, &packages, Limits::default())).await
}

/// A directory still to list.
enum Pending {
    /// Part of the project tree, at this depth below the root.
    Project(PathBuf, usize),
    /// Inside an output directory, at this depth below it.
    Output(PathBuf, usize),
}

/// [`audit`] over `root` (absolute) within `limits`. Blocking.
pub fn audit_sync(root: &Path, packages: &[PatchedPackage], limits: Limits) -> Audit {
    // File name (ASCII lowercase) to the tracked files bearing it.
    let mut by_name: HashMap<String, Vec<(usize, &TrackedFile)>> = HashMap::new();
    for (index, package) in packages.iter().enumerate() {
        for file in &package.files {
            by_name
                .entry(file.name.to_ascii_lowercase())
                .or_default()
                .push((index, file));
        }
    }
    let mut audit = Audit {
        root: root.to_path_buf(),
        ..Audit::default()
    };
    if by_name.is_empty() {
        return audit;
    }
    let stores: Vec<PathBuf> = packages
        .iter()
        .filter_map(PatchedPackage::store_root)
        .collect();
    let mut found: Vec<StaleOutput> = packages
        .iter()
        .map(|package| StaleOutput {
            purl: package.purl.clone(),
            copies: Vec::new(),
            names: Vec::new(),
            unjudged: 0,
        })
        .collect();

    let (mut listed, mut hashed) = (0usize, 0usize);
    let mut pending = vec![Pending::Project(root.to_path_buf(), 0)];
    'search: while let Some(next) = pending.pop() {
        let (dir, depth, in_output) = match next {
            Pending::Project(dir, depth) => (dir, depth, false),
            Pending::Output(dir, depth) => (dir, depth, true),
        };
        if listed >= limits.dirs {
            audit.truncated = true;
            break;
        }
        listed += 1;
        // An unreadable directory lists as empty: less is found.
        let mut entries: Vec<(std::ffi::OsString, Option<std::fs::FileType>)> =
            crate::utils::fs::read_dir_entries_sync(&dir)
                .map(|(entries, _)| entries)
                .unwrap_or_default()
                .into_iter()
                .map(|entry| (entry.file_name(), entry.file_type().ok()))
                .collect();
        // A stable order, so the copies a warning lists do not depend on
        // the file system's.
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        // Pushed in reverse so the stack pops them in name order.
        let mut subdirs = Vec::new();
        for (entry_name, kind) in &entries {
            // The entry's own type: a symbolic link (or junction) is
            // neither entered nor hashed, wherever it points.
            let Some(kind) = kind else {
                continue;
            };
            let Some(name) = entry_name.to_str() else {
                continue;
            };
            let path = dir.join(entry_name);
            if kind.is_dir() {
                if name.eq_ignore_ascii_case("node_modules") {
                    continue;
                }
                if in_output {
                    if depth < OUTPUT_DEPTH {
                        subdirs.push(Pending::Output(path, depth + 1));
                    }
                } else if OUTPUT_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d)) {
                    subdirs.push(Pending::Output(path, 0));
                } else if !name.starts_with('.')
                    && !SKIPPED_DIRS.contains(&name)
                    && !stores.contains(&path)
                    && depth < PROJECT_DEPTH
                {
                    subdirs.push(Pending::Project(path, depth + 1));
                }
            } else if in_output && kind.is_file() {
                let Some(candidates) = by_name.get(&name.to_ascii_lowercase()) else {
                    continue;
                };
                if hashed >= limits.hashes {
                    audit.truncated = true;
                    break 'search;
                }
                hashed += 1;
                let Some(hash) = hash_file(&path) else {
                    continue;
                };
                if let Some((index, _)) = candidates.iter().find(|(_, f)| f.stale_hash == hash) {
                    let stale = &mut found[*index];
                    if !stale.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                        stale.names.push(name.to_string());
                    }
                    stale.copies.push(path);
                } else if !candidates.iter().any(|(_, f)| f.current_hash == hash) {
                    let mut counted: Vec<usize> = Vec::new();
                    for (index, _) in candidates {
                        if !counted.contains(index) {
                            counted.push(*index);
                            found[*index].unjudged += 1;
                        }
                    }
                }
            }
        }
        pending.extend(subdirs.into_iter().rev());
    }
    audit.stale = found
        .into_iter()
        .filter(|stale| !stale.copies.is_empty())
        .collect();
    audit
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
    /// The run warnings `(code, detail)` to report: one per package with
    /// stale copies, naming them and the commands that refresh them.
    pub fn warnings(&self, direction: Direction) -> Vec<(String, String)> {
        self.stale
            .iter()
            .map(|stale| (STALE_WARNING.to_string(), self.detail(stale, direction)))
            .collect()
    }

    /// The warning detail for one package's stale copies.
    fn detail(&self, stale: &StaleOutput, direction: Direction) -> String {
        let count = stale.copies.len();
        let one = count == 1;
        let mut listed: Vec<String> = stale
            .copies
            .iter()
            .take(MAX_LISTED)
            .map(|path| {
                path.strip_prefix(&self.root)
                    .unwrap_or(path)
                    .display()
                    .to_string()
            })
            .collect();
        if count > listed.len() {
            listed.push(format!("+{} more", count - listed.len()));
        }
        let (held, cause) = match direction {
            Direction::Applied => (
                "unpatched",
                "An application run from that output loads the unpatched code.",
            ),
            Direction::RolledBack => (
                "patched",
                "The rollback restored the package, not what was built from it.",
            ),
        };
        let mut detail = format!(
            "{}: {count} {} of {} under this project's bin and publish directories still {} \
             the {held} file: {}. {cause} `dotnet build` (or `dotnet publish`) copies the \
             package's file into the output it writes, one configuration per run: rebuild or \
             republish each output listed, or delete it. Output written to another directory \
             was not searched.",
            crate::utils::purl::normalize_purl(&stale.purl),
            if one { "copy" } else { "copies" },
            join_names(&stale.names),
            if one { "holds" } else { "hold" },
            listed.join(", "),
        );
        if stale.unjudged > 0 {
            let one = stale.unjudged == 1;
            detail.push_str(&format!(
                " {} more {} with that name {} other bytes (another version, or a trimmed or \
                 ReadyToRun-compiled output) and {} not judged.",
                stale.unjudged,
                if one { "file" } else { "files" },
                if one { "holds" } else { "hold" },
                if one { "was" } else { "were" },
            ));
        }
        if self.truncated {
            detail.push_str(" The search stopped at its limit, so more copies may exist.");
        }
        detail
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

        fn package(&self) -> PatchedPackage {
            let mut package = PatchedPackage::new(PURL, &self.path("pkgs/newtonsoft.json/13.0.3"));
            package.track(
                "package/lib/net6.0/Newtonsoft.Json.dll",
                &compute_git_sha256_from_bytes(ORIGINAL),
                &compute_git_sha256_from_bytes(PATCHED),
            );
            package
        }

        fn audit(&self) -> Audit {
            audit_sync(&self.root, &[self.package()], Limits::default())
        }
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
        assert!(!audit.truncated);
        assert_eq!(audit.stale.len(), 1);
        let stale = &audit.stale[0];
        assert_eq!(stale.purl, PURL);
        assert_eq!(stale.names, ["Newtonsoft.Json.dll"]);
        assert_eq!(stale.unjudged, 0);
        let mut copies = stale.copies.clone();
        copies.sort();
        let mut expected = vec![debug, publish, out, sub, artifacts];
        expected.sort();
        assert_eq!(copies, expected);
    }

    #[test]
    fn a_copy_already_patched_or_with_other_bytes_is_not_stale() {
        let project = Project::new();
        project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", PATCHED);
        project.write("bin/Release/net8.0/Newtonsoft.Json.dll", b"another version");
        assert_eq!(project.audit().stale, [], "nothing stale: nothing reported");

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
        let audit = audit_sync(
            &project.root,
            &[project.package()],
            Limits {
                dirs: DIR_BUDGET,
                // One hash: only the same-named file may spend it.
                hashes: 1,
            },
        );
        assert_eq!(audit.stale[0].copies, [lower]);
        assert!(!audit.truncated);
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
        std::fs::create_dir_all(project.path("publish")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("Debug").join("Newtonsoft.Json.dll"),
            project.path("publish/Newtonsoft.Json.dll"),
        )
        .unwrap();
        std::fs::create_dir_all(project.path("src")).unwrap();
        std::os::unix::fs::symlink(&outside, project.path("src/publish")).unwrap();
        assert_eq!(project.audit().stale, []);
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
            &compute_git_sha256_from_bytes(ORIGINAL),
            &compute_git_sha256_from_bytes(PATCHED),
        );
        assert_eq!(package.store_root(), Some(project.path("deps")));
        assert_eq!(
            project.package().store_root(),
            Some(project.path("pkgs")),
            "global layout: two levels up"
        );
        let audit = audit_sync(
            &project.root,
            &[project.package(), package],
            Limits::default(),
        );
        assert_eq!(audit.stale, []);
    }

    #[test]
    fn the_search_stops_at_its_budgets_and_says_so() {
        let project = Project::new();
        for i in 0..6 {
            project.write(&format!("bin/c{i}/net8.0/Newtonsoft.Json.dll"), ORIGINAL);
        }
        let hashes = audit_sync(
            &project.root,
            &[project.package()],
            Limits {
                dirs: DIR_BUDGET,
                hashes: 4,
            },
        );
        assert!(hashes.truncated);
        assert_eq!(hashes.stale[0].copies.len(), 4);

        let dirs = audit_sync(
            &project.root,
            &[project.package()],
            Limits {
                dirs: 4,
                hashes: HASH_BUDGET,
            },
        );
        assert!(dirs.truncated);
        assert!(dirs.stale.iter().all(|s| s.copies.len() < 6));
        let warnings = hashes.warnings(Direction::Applied);
        assert!(
            warnings[0]
                .1
                .ends_with("The search stopped at its limit, so more copies may exist."),
            "{}",
            warnings[0].1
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
        assert_eq!(project.audit().stale[0].copies, [found]);
    }

    #[tokio::test]
    async fn a_global_run_searches_nothing() {
        let project = Project::new();
        project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", ORIGINAL);
        let global = audit(ReadScope::Global, &project.root, vec![project.package()]).await;
        assert_eq!(global, Audit::default());
        let local = audit(ReadScope::Workspace, &project.root, vec![project.package()]).await;
        assert_eq!(local.stale.len(), 1);
        assert_eq!(local.root, project.root);
    }

    #[test]
    fn a_file_the_patch_added_or_left_alone_is_not_tracked() {
        let mut package = PatchedPackage::new(PURL, Path::new("/pkgs/newtonsoft.json/13.0.3"));
        package.track("package/lib/New.dll", "", "aa");
        package.track("package/lib/Same.dll", "bb", "bb");
        assert!(package.is_empty());
        package.track("package/lib/Changed.dll", "CC", "dd");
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
            &compute_git_sha256_from_bytes(other_original),
            &compute_git_sha256_from_bytes(other_patched),
        );
        let newer_copy = project.write("a/bin/Debug/Newtonsoft.Json.dll", ORIGINAL);
        let older_copy = project.write("b/bin/Debug/Newtonsoft.Json.dll", other_original);
        project.write("c/bin/Debug/Newtonsoft.Json.dll", other_patched);
        let audit = audit_sync(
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
        let audit = project.audit();
        let debug = Path::new("bin")
            .join("Debug")
            .join("net8.0")
            .join("Newtonsoft.Json.dll");
        let release = Path::new("bin")
            .join("Release")
            .join("net8.0")
            .join("Newtonsoft.Json.dll");
        let applied = audit.warnings(Direction::Applied);
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].0, "nuget_stale_output_copies");
        assert_eq!(
            applied[0].1,
            format!(
                "pkg:nuget/newtonsoft.json@13.0.3: 2 copies of Newtonsoft.Json.dll under this \
                 project's bin and publish directories still hold the unpatched file: {}, {}. \
                 An application run from that output loads the unpatched code. `dotnet build` \
                 (or `dotnet publish`) copies the package's file into the output it writes, \
                 one configuration per run: rebuild or republish each output listed, or delete \
                 it. Output written to another directory was not searched. 1 more file with \
                 that name holds other bytes (another version, or a trimmed or \
                 ReadyToRun-compiled output) and was not judged.",
                debug.display(),
                release.display()
            )
        );
        let rolled_back = audit.warnings(Direction::RolledBack);
        assert!(
            rolled_back[0].1.contains("still hold the patched file: ")
                && rolled_back[0]
                    .1
                    .contains("The rollback restored the package, not what was built from it."),
            "{}",
            rolled_back[0].1
        );
    }

    #[test]
    fn a_long_list_of_copies_ends_in_a_count() {
        let project = Project::new();
        for i in 0..8 {
            project.write(&format!("bin/c{i}/Newtonsoft.Json.dll"), ORIGINAL);
        }
        let detail = &project.audit().warnings(Direction::Applied)[0].1;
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
