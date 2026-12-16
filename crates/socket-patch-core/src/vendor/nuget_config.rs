//! NuGet config file selection: the per-directory names NuGet probes and a
//! stat-only same-file check (the routing reader is `formats::nuget`).

// ── file selection ──

/// The per-directory config names NuGet probes, in its own order (NuGet
/// `Settings.OrderedSettingsFileNames`); the first present one is read.
pub(crate) const CONFIG_NAMES: [&str; 3] = ["nuget.config", "NuGet.config", "NuGet.Config"];

/// Whether `a` and `b` are one file (a case-insensitive filesystem's two
/// spellings of it). Unix compares device + inode (stat only: never opens
/// a FIFO planted under a config name); Windows compares volume serial +
/// file index, which needs a handle, so it first refuses (answers `false`
/// for) anything but two regular, non-reparse-point files: opening a
/// device, pipe or link planted under a config name could block discovery
/// indefinitely. Elsewhere `false`. The worst case of a `false` is a
/// duplicate file name in recognition, never a lost one.
pub(crate) async fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (tokio::fs::metadata(a).await, tokio::fs::metadata(b).await) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
        false
    }
    #[cfg(windows)]
    {
        let (a, b) = (a.to_path_buf(), b.to_path_buf());
        tokio::task::spawn_blocking(move || {
            regular_file(&a) && regular_file(&b) && same_file::is_same_file(a, b).unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
}

/// `path` is a regular file itself (`lstat`: a symlink or junction to one
/// is not), so opening it cannot reach a pipe or device.
#[cfg(windows)]
fn regular_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

// ── inherited sources ──

/// The user-level `NuGet.Config` NuGet merges under every project config:
/// `%APPDATA%\\NuGet\\NuGet.Config` on Windows, else
/// `<home>/.nuget/NuGet/NuGet.Config`, where home is `DOTNET_CLI_HOME`
/// when set (the dotnet CLI's override) and `HOME` otherwise.
fn user_config_path() -> Option<std::path::PathBuf> {
    #[cfg(test)]
    {
        // Unit tests never read the developer's own user config.
        tests_support::USER_CONFIG.with(|c| c.borrow().clone())
    }
    #[cfg(not(test))]
    {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        if cfg!(windows) {
            return var("APPDATA").map(|d| {
                std::path::PathBuf::from(d)
                    .join("NuGet")
                    .join("NuGet.Config")
            });
        }
        var("DOTNET_CLI_HOME")
            .or_else(|| var("HOME"))
            .map(|h| std::path::PathBuf::from(h).join(".nuget/NuGet/NuGet.Config"))
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    thread_local! {
        /// The user config [`super::user_config_path`] answers in unit
        /// tests (`None`: none, so NuGet's implicit default).
        pub(crate) static USER_CONFIG: std::cell::RefCell<Option<std::path::PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }
}

/// The package source keys every config NuGet merges BELOW the one in
/// `project_root` defines (#354): the user config (absent, NuGet's implicit
/// default — the `nuget.org` source it writes on first run), then each
/// parent directory's config from the filesystem root down, each `<clear />`
/// dropping the farther ones. A file that cannot be read or parsed is
/// skipped: it contributes nothing NuGet could use either. A parent config
/// above the repository root is not read ([`Inherited::outside`]).
#[cfg(test)]
pub(crate) async fn inherited_source_keys(project_root: &std::path::Path) -> Vec<String> {
    inherited_source_keys_traced(project_root).await.0.keys
}

/// What the configs NuGet merges below the project's own contribute.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Inherited {
    /// Their package source keys ([`inherited_source_keys`]).
    pub(crate) keys: Vec<String>,
    /// One of them maps packages already: NuGet merges
    /// `packageSourceMapping` across the chain too, so their patterns
    /// already route every other package, and a `*` catch-all written here
    /// would WIDEN a source they restrict.
    pub(crate) mapped: bool,
    /// The nearest parent config above the repository root
    /// ([`crate::utils::repo_root::ReadBoundary`]): NuGet merges it, but it
    /// is never read, so `keys` and `mapped` cannot account for it and a
    /// writer refuses ([`Inherited::outside_refusal`]).
    pub(crate) outside: Option<std::path::PathBuf>,
}

impl Inherited {
    /// Why a writer cannot wire `nuget.config` under a parent config it may
    /// not read, if there is one.
    pub(crate) fn outside_refusal(&self) -> Option<String> {
        self.outside.as_ref().map(|path| {
            format!(
                "NuGet also merges {}, which is outside the repository root, so socket-patch \
                 does not read it and cannot tell which sources and mappings it adds; move \
                 the settings into the repository's nuget.config",
                path.display()
            )
        })
    }
}

/// [`Inherited`] for `project_root`.
pub(crate) async fn inherited_sources(project_root: &std::path::Path) -> Inherited {
    inherited_source_keys_traced(project_root).await.0
}

/// [`inherited_source_keys`] plus every path it probed or read (absolute),
/// for a read cache that fingerprints reads it did not mediate.
pub(crate) async fn inherited_source_keys_traced(
    project_root: &std::path::Path,
) -> (Inherited, Vec<std::path::PathBuf>) {
    use crate::formats::nuget::{effective_source_keys, parse_config, NugetConfig};
    let mut touched: Vec<std::path::PathBuf> = Vec::new();
    let mut chain: Vec<NugetConfig> = Vec::new();
    let user = match user_config_path() {
        Some(path) => {
            let read = crate::utils::fs::read_regular_to_string(&path).await;
            touched.push(path);
            read.ok()
                .and_then(|t| parse_config(crate::formats::text::strip_bom(&t)))
        }
        None => None,
    };
    chain.push(user.unwrap_or_else(|| NugetConfig {
        sources: vec![(
            "nuget.org".to_string(),
            "https://api.nuget.org/v3/index.json".to_string(),
        )],
        ..NugetConfig::default()
    }));
    let bound = crate::utils::repo_root::ReadBoundary::upward(
        crate::utils::repo_root::ReadScope::Workspace,
        project_root,
    );
    let mut outside = None;
    // The real parents: the default `--cwd .` has one lexical parent, the
    // empty path, which names the project's own config and never a
    // parent's (#2859).
    let mut ancestors: Vec<std::path::PathBuf> =
        crate::utils::relpath::real_ancestors(project_root)
            .skip(1)
            .collect();
    ancestors.reverse();
    for dir in ancestors {
        for name in CONFIG_NAMES {
            let path = dir.join(name);
            let exists = crate::utils::fs::file_exists(&path).await;
            touched.push(path.clone());
            if !exists {
                continue;
            }
            // Above the repository root: never read, only noted (nearest
            // wins), so a writer can refuse instead of guessing.
            if !bound.contains(&path) {
                outside = Some(path);
                break;
            }
            if let Some(cfg) = crate::utils::fs::read_regular_to_string(&path)
                .await
                .ok()
                .and_then(|t| parse_config(crate::formats::text::strip_bom(&t)))
            {
                chain.push(cfg);
            }
            break;
        }
    }
    let mapped = chain.iter().any(|cfg| !cfg.mappings.is_empty());
    (
        Inherited {
            keys: effective_source_keys(&chain),
            mapped,
            outside,
        },
        touched,
    )
}

// ── package folder settings ──

/// The configs NuGet merges for a build in `start` (every directory from
/// `start` up to the filesystem root, then the user config), NEAREST
/// first, each with the directory its relative paths resolve against
/// ([`settings_chain`]).
pub(crate) struct SettingsChain(Vec<(std::path::PathBuf, crate::formats::nuget::NugetConfig)>);

/// [`SettingsChain`] for `start`. A relative `start` (the default `--cwd`
/// is `.`) is made absolute first, so its parents' configs are read, and
/// its real parents are walked
/// ([`crate::utils::relpath::real_ancestors`]), so a `..` in it never
/// makes a directory below it a parent. Each directory keeps `start`'s
/// spelling, and so does a folder a relative value names. A file
/// that cannot be read or parsed is skipped, as in
/// [`inherited_source_keys_traced`]. `None` reads the user config alone
/// (global mode: no project directory takes part).
pub(crate) async fn settings_chain(start: Option<&std::path::Path>) -> SettingsChain {
    use crate::formats::nuget::parse_config;
    async fn read(path: &std::path::Path) -> Option<crate::formats::nuget::NugetConfig> {
        let text = crate::utils::fs::read_regular_to_string(path).await.ok()?;
        parse_config(crate::formats::text::strip_bom(&text))
    }
    let mut chain = Vec::new();
    for dir in start
        .into_iter()
        .flat_map(crate::utils::relpath::real_ancestors)
    {
        for name in CONFIG_NAMES {
            let path = dir.join(name);
            if !crate::utils::fs::file_exists(&path).await {
                continue;
            }
            if let Some(cfg) = read(&path).await {
                chain.push((dir.clone(), cfg));
            }
            break;
        }
    }
    if let Some(path) = user_config_path() {
        if let (Some(cfg), Some(dir)) = (read(&path).await, path.parent()) {
            chain.push((dir.to_path_buf(), cfg));
        }
    }
    SettingsChain(chain)
}

impl SettingsChain {
    /// The folder the `config` setting `key` (`globalPackagesFolder`,
    /// `repositoryPath`) names: the nearest config defining it wins,
    /// `%VAR%` references are expanded as .NET does (NuGet expands them on
    /// every OS; an unset one stays literal), and a relative value resolves
    /// against the directory of the config that set it. `None` when no
    /// config sets it or its value is empty.
    pub(crate) fn folder(&self, key: &str) -> Option<std::path::PathBuf> {
        let (idx, value) =
            crate::formats::nuget::effective_setting(self.0.iter().map(|(_, c)| c), key)?;
        let value = expand_env_vars(value.trim());
        if value.is_empty() {
            return None;
        }
        let path = std::path::PathBuf::from(value);
        Some(if path.is_absolute() {
            path
        } else {
            self.0[idx].0.join(path)
        })
    }
}

/// Expand every `%NAME%` naming a set variable in `value`, as .NET's
/// `Environment.ExpandEnvironmentVariables` does: an unset name is kept
/// literally, and its closing `%` may open the next reference.
fn expand_env_vars(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(len) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        match std::env::var(&after[..len]).ok().filter(|_| len > 0) {
            Some(v) => {
                out.push_str(&v);
                rest = &after[len + 1..];
            }
            None => {
                out.push('%');
                out.push_str(&after[..len]);
                rest = &after[len..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod settings_tests {
    /// A set `%VAR%` expands; an unset or empty-named one stays literal,
    /// as in .NET.
    #[test]
    #[serial_test::serial]
    fn env_vars_expand_like_dotnet() {
        std::env::set_var("SP_NUGET_TEST_ROOT", "/r");
        std::env::remove_var("SP_NUGET_TEST_UNSET");
        assert_eq!(
            super::expand_env_vars("%SP_NUGET_TEST_ROOT%/pkgs"),
            "/r/pkgs"
        );
        assert_eq!(
            super::expand_env_vars("%SP_NUGET_TEST_UNSET%/x"),
            "%SP_NUGET_TEST_UNSET%/x"
        );
        assert_eq!(
            super::expand_env_vars("a%SP_NUGET_TEST_UNSET%SP_NUGET_TEST_ROOT%"),
            "a%SP_NUGET_TEST_UNSET/r"
        );
        assert_eq!(super::expand_env_vars("100%%"), "100%%");
        assert_eq!(super::expand_env_vars("50%"), "50%");
        std::env::remove_var("SP_NUGET_TEST_ROOT");
    }

    /// #2859: a config below the start is not one NuGet merges for it. A
    /// start that reaches the project through `..` (`--cwd ..` from a
    /// nested project) has that nested directory as a lexical parent.
    #[tokio::test]
    async fn a_start_through_dotdot_reads_no_config_below_it() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(
            nested.join("nuget.config"),
            r#"<configuration><config><add key="globalPackagesFolder" value="pkgs" /></config></configuration>"#,
        )
        .unwrap();
        let chain = super::settings_chain(Some(&nested.join(".."))).await;
        assert_eq!(chain.folder("globalPackagesFolder"), None);
        // The nested project itself still reads it.
        let chain = super::settings_chain(Some(&nested)).await;
        assert_eq!(
            chain.folder("globalPackagesFolder"),
            Some(nested.join("pkgs"))
        );
        // The start's own config is read through `..`, and the folder a
        // relative value names stays under the start as the OS makes it
        // absolute: the crawl of that start skips the folder by that
        // spelling.
        std::fs::write(
            dir.path().join("nuget.config"),
            r#"<configuration><config><add key="globalPackagesFolder" value="own" /></config></configuration>"#,
        )
        .unwrap();
        let start = nested.join("..");
        let chain = super::settings_chain(Some(&start)).await;
        assert_eq!(
            chain.folder("globalPackagesFolder"),
            Some(std::path::absolute(&start).unwrap().join("own"))
        );
    }

    /// The default `--cwd .` still reads its parents' configs.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_relative_start_reads_parent_configs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nuget.config"),
            r#"<configuration><config><add key="repositoryPath" value="lib/pkgs" /></config></configuration>"#,
        )
        .unwrap();
        let app = dir.path().join("App");
        std::fs::create_dir(&app).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&app).unwrap();
        let folder = super::settings_chain(Some(std::path::Path::new(".")))
            .await
            .folder("repositoryPath");
        std::env::set_current_dir(prev).unwrap();
        let folder = folder.expect("the parent config's repositoryPath");
        assert!(
            folder.is_absolute() && folder.ends_with("lib/pkgs"),
            "{folder:?}"
        );
    }
}

// ── project walk ──

/// Directories the project walk never enters: build output, the restore's
/// `obj/`, a legacy `packages/` folder and JS dependencies (hidden ones —
/// `.git`, `.socket` — are skipped too). The NuGet crawler's restore scope
/// skips the same set.
const SKIPPED_DIRS: [&str; 4] = ["bin", "obj", "packages", "node_modules"];

/// Directories the walk lists before giving up.
const WALK_DIR_BUDGET: usize = 10_000;

/// A project file larger than this is not an MSBuild project anyone wrote.
const MAX_PROJECT_BYTES: u64 = 4 * 1024 * 1024;

/// Every MSBuild project file under `root` (root-relative, `/`-separated,
/// sorted) with its text. Symlinked directories are not followed. `Err`
/// when the walk cannot see the whole tree (an unreadable directory or
/// project file, or more than [`WALK_DIR_BUDGET`] directories): a lock the
/// walk missed would keep its upstream hash under the wired mapping.
pub(crate) fn project_files(root: &std::path::Path) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut pending = vec![String::new()];
    let mut listed = 0usize;
    while let Some(rel) = pending.pop() {
        listed += 1;
        if listed > WALK_DIR_BUDGET {
            return Err(format!(
                "more than {WALK_DIR_BUDGET} directories under the project root"
            ));
        }
        let dir = if rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&rel)
        };
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("unreadable {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("unreadable {}: {e}", dir.display()))?;
            let raw = entry.file_name();
            let Some(name) = raw.to_str().map(str::to_string) else {
                // A project (or a directory that may hold one) this walk
                // cannot name is a lock it would miss: fail closed.
                let lossy = raw.to_string_lossy();
                if crate::formats::nuget::lock::is_project_file(&lossy)
                    || entry.file_type().is_ok_and(|k| k.is_dir())
                {
                    return Err(format!(
                        "{} has a name that is not UTF-8",
                        dir.join(&raw).display()
                    ));
                }
                continue;
            };
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let kind = entry
                .file_type()
                .map_err(|e| format!("unreadable {}: {e}", entry.path().display()))?;
            // A symlinked directory is not entered (it may lead outside the
            // tree, or back into it); a symlinked project file is read
            // through the link, like MSBuild opens it.
            let is_project = crate::formats::nuget::lock::is_project_file(&name)
                && (kind.is_file()
                    || (kind.is_symlink()
                        && std::fs::metadata(entry.path()).is_ok_and(|m| m.is_file())));
            if kind.is_dir() {
                if !name.starts_with('.') && !SKIPPED_DIRS.contains(&name.as_str()) {
                    pending.push(child);
                }
            } else if is_project {
                let path = entry.path();
                if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_PROJECT_BYTES) {
                    return Err(format!("{} is too large to read", path.display()));
                }
                let text = crate::utils::fs::read_regular_to_string_sync(&path)
                    .map_err(|e| format!("unreadable {}: {e}", path.display()))?;
                out.push((child, text));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// [`crate::formats::nuget::lock::governed_locks`] of the project tree on
/// disk under `root`.
pub(crate) fn governed_locks_on_disk(
    root: &std::path::Path,
) -> Result<crate::formats::nuget::lock::GovernedLocks, String> {
    let projects = project_files(root)?;
    Ok(crate::formats::nuget::lock::governed_locks(
        &projects,
        |rel| lock_present(root, rel),
    ))
}

/// [`governed_locks_on_disk`] through a [`ProjectView`]: every listing, read
/// and probe goes through the view, so a recording [`DiskSnapshot`] read
/// cache fingerprints them like its own reads (asking it for its raw root
/// would end its recording, and with it the re-scan's reuse of the
/// discovery it guards). Same walk rules as [`project_files`].
///
/// [`ProjectView`]: crate::vendor::lock_inventory::ProjectView
/// [`DiskSnapshot`]: crate::vendor::lock_inventory::DiskSnapshot
pub(crate) async fn governed_locks_in(
    view: &crate::vendor::lock_inventory::ProjectView<'_>,
) -> Result<crate::formats::nuget::lock::GovernedLocks, String> {
    use crate::formats::nuget::lock::{governed_locks, is_project_file};
    let mut projects: Vec<(String, String)> = Vec::new();
    let mut pending = vec![String::new()];
    let mut listed = 0usize;
    while let Some(rel) = pending.pop() {
        listed += 1;
        if listed > WALK_DIR_BUDGET {
            return Err(format!(
                "more than {WALK_DIR_BUDGET} directories under the project root"
            ));
        }
        let entries = view.list_dir_strict(&rel).await.map_err(|e| {
            format!(
                "unreadable {}: {e}",
                if rel.is_empty() { "." } else { &rel }
            )
        })?;
        for entry in entries {
            let child = if rel.is_empty() {
                entry.name.clone()
            } else {
                format!("{rel}/{}", entry.name)
            };
            if entry.is_dir {
                if !entry.name.starts_with('.') && !SKIPPED_DIRS.contains(&entry.name.as_str()) {
                    pending.push(child);
                }
            } else if is_project_file(&entry.name) {
                let text = view
                    .read_text(&child)
                    .await
                    .map_err(|e| format!("unreadable {child}: {e}"))?;
                if text.len() as u64 > MAX_PROJECT_BYTES {
                    return Err(format!("{child} is too large to read"));
                }
                projects.push((child, text));
            }
        }
    }
    projects.sort();
    // Which lock paths the discovery asks about, then their answers.
    let asked = std::cell::RefCell::new(Vec::<String>::new());
    governed_locks(&projects, |rel| {
        asked.borrow_mut().push(rel.to_string());
        false
    });
    let mut present = std::collections::BTreeSet::new();
    for rel in asked.into_inner() {
        if !present.contains(&rel) && view.exists_no_follow(&rel).await {
            present.insert(rel);
        }
    }
    Ok(governed_locks(&projects, |rel| present.contains(rel)))
}

/// Whether something other than a directory sits at `root/rel` (`lstat`):
/// a FIFO or link under a lock name is then read, and refused, by the
/// FIFO-safe reader rather than taken for an absent lock.
pub(crate) fn lock_present(root: &std::path::Path, rel: &str) -> bool {
    std::fs::symlink_metadata(root.join(rel)).is_ok_and(|m| !m.is_dir())
}

#[cfg(test)]
mod tests {
    use super::same_file;

    /// Two names of one regular file are one file; distinct files are not.
    #[tokio::test]
    async fn two_names_of_one_regular_file_are_the_same_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            tmp.path().join("nuget.config"),
            tmp.path().join("NuGet.Config.link"),
            tmp.path().join("other.config"),
        );
        std::fs::write(&a, "<configuration/>").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        std::fs::write(&c, "<configuration/>").unwrap();
        assert_eq!(same_file(&a, &b).await, cfg!(any(unix, windows)));
        assert!(!same_file(&a, &c).await);
        assert!(!same_file(&a, &tmp.path().join("missing")).await);
    }

    /// Windows opens a handle to compare identities, so it compares only
    /// regular files: a directory (like a pipe, a device or a link planted
    /// under a config name) is never opened and never the same file. Unix
    /// compares by `stat` alone and needs no such guard.
    #[tokio::test]
    async fn windows_never_opens_a_non_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("nuget.config");
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(same_file(&dir, &dir).await, cfg!(unix));
    }

    /// #354: the user config, then each parent directory's config from the
    /// root down; a `<clear />` drops the farther ones.
    #[tokio::test]
    async fn inherited_sources_follow_nugets_merge_order() {
        use super::{inherited_source_keys, tests_support::USER_CONFIG};
        let tmp = tempfile::tempdir().unwrap();
        // Not an ancestor of the project: the user config is only read as one.
        std::fs::create_dir_all(tmp.path().join("home")).unwrap();
        let user = tmp.path().join("home/NuGet.Config");
        std::fs::write(
            &user,
            "\u{feff}<configuration><packageSources><add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" /><add key=\"corp\" value=\"https://corp/v3/index.json\" /></packageSources></configuration>",
        )
        .unwrap();
        let project = tmp.path().join("repo/app");
        std::fs::create_dir_all(&project).unwrap();
        USER_CONFIG.with(|c| *c.borrow_mut() = Some(user.clone()));
        assert_eq!(inherited_source_keys(&project).await, ["nuget.org", "corp"]);
        // A repo-root config adds its own feed.
        std::fs::write(
            tmp.path().join("repo/NuGet.Config"),
            "<configuration><packageSources><add key=\"team\" value=\"https://team/\" /></packageSources></configuration>",
        )
        .unwrap();
        assert_eq!(
            inherited_source_keys(&project).await,
            ["nuget.org", "corp", "team"]
        );
        // ...or clears the user's for a mirror.
        std::fs::write(
            tmp.path().join("repo/NuGet.Config"),
            "<configuration><packageSources><clear /><add key=\"mirror\" value=\"https://mirror/\" /></packageSources></configuration>",
        )
        .unwrap();
        assert_eq!(inherited_source_keys(&project).await, ["mirror"]);
        // No user config at all: NuGet's implicit default.
        USER_CONFIG.with(|c| *c.borrow_mut() = None);
        std::fs::remove_file(tmp.path().join("repo/NuGet.Config")).unwrap();
        assert_eq!(inherited_source_keys(&project).await, ["nuget.org"]);
    }

    /// An inherited `packageSourceMapping` is reported (NuGet merges it).
    #[tokio::test]
    async fn inherited_mapping_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("repo/app");
        std::fs::create_dir_all(&project).unwrap();
        assert!(!super::inherited_sources(&project).await.mapped);
        std::fs::write(
            tmp.path().join("repo/nuget.config"),
            "<configuration><packageSources><add key=\"corp\" value=\"https://corp/\" /></packageSources><packageSourceMapping><packageSource key=\"corp\"><package pattern=\"*\" /></packageSource></packageSourceMapping></configuration>",
        )
        .unwrap();
        let got = super::inherited_sources(&project).await;
        assert!(got.mapped);
        assert_eq!(got.keys, ["nuget.org", "corp"]);
        assert_eq!(got.outside, None);
    }

    /// #2859: a relative project root still inherits from its real
    /// parents. The default `--cwd .` has one lexical parent, the empty
    /// path, so the project's own config was read as a parent's and the
    /// real parents were never reached.
    #[tokio::test]
    #[serial_test::serial]
    async fn inherited_sources_are_read_above_a_relative_root() {
        use super::inherited_source_keys;
        let source = |key: &str| {
            format!(
                "<configuration><packageSources><add key=\"{key}\" value=\"https://{key}/\" /></packageSources></configuration>"
            )
        };
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let project = repo.join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        std::fs::write(repo.join("nuget.config"), source("team")).unwrap();
        // The project's own config is not one it inherits.
        std::fs::write(project.join("nuget.config"), source("own")).unwrap();
        let absolute = inherited_source_keys(&project).await;
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&project).unwrap();
        let dot = inherited_source_keys(std::path::Path::new(".")).await;
        std::env::set_current_dir(&repo).unwrap();
        let named = inherited_source_keys(std::path::Path::new("app")).await;
        std::env::set_current_dir(prev).unwrap();
        assert_eq!(absolute, ["nuget.org", "team"]);
        assert_eq!(dot, absolute, "the default `--cwd .`");
        assert_eq!(named, absolute, "`--cwd app` from the repository root");
    }

    /// A parent config above the repository root is never read: its
    /// sources and mappings do not show, and it is named so writers refuse.
    #[tokio::test]
    async fn a_parent_config_above_the_repository_is_never_read() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("repo/app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(tmp.path().join("repo/.git")).unwrap();
        let above = tmp.path().join("nuget.config");
        std::fs::write(
            &above,
            "<configuration><packageSources><clear /><add key=\"corp\" value=\"https://corp/\" /></packageSources><packageSourceMapping><packageSource key=\"corp\"><package pattern=\"*\" /></packageSource></packageSourceMapping></configuration>",
        )
        .unwrap();
        let got = super::inherited_sources(&project).await;
        assert_eq!(got.keys, ["nuget.org"], "never read");
        assert!(!got.mapped);
        assert_eq!(got.outside.as_deref(), Some(above.as_path()));
        assert!(got
            .outside_refusal()
            .is_some_and(|why| why.contains("outside the repository root")));
    }

    /// The walk reads a symlinked project file, never enters build output
    /// or hidden dirs, and finds projects at any depth.
    #[cfg(unix)]
    #[test]
    fn project_walk_follows_project_links_and_skips_output() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for dir in ["src/App/obj", "src/Lib", ".git", "shared"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("src/App/App.csproj"), "<Project />").unwrap();
        std::fs::write(root.join("src/App/obj/Gen.csproj"), "<Project />").unwrap();
        std::fs::write(root.join(".git/X.csproj"), "<Project />").unwrap();
        std::fs::write(root.join("shared/Lib.csproj"), "<Project>lib</Project>").unwrap();
        std::os::unix::fs::symlink(
            root.join("shared/Lib.csproj"),
            root.join("src/Lib/Lib.csproj"),
        )
        .unwrap();
        let found: Vec<String> = super::project_files(root)
            .unwrap()
            .into_iter()
            .map(|(rel, _)| rel)
            .collect();
        assert_eq!(
            found,
            [
                "shared/Lib.csproj",
                "src/App/App.csproj",
                "src/Lib/Lib.csproj"
            ]
        );
    }

    /// The view walk fails closed on a directory name it cannot spell, like
    /// the disk walk: a member project under it would otherwise drop out of
    /// the governed locks. (Linux: APFS refuses non-UTF-8 names.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn view_walk_fails_closed_on_a_non_utf8_dir() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let odd = root.join(std::ffi::OsStr::from_bytes(b"m\xffember"));
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::write(odd.join("M.csproj"), "<Project />").unwrap();
        std::fs::write(root.join("App.csproj"), "<Project />").unwrap();
        assert!(super::project_files(root).is_err());
        let view = crate::vendor::lock_inventory::ProjectView::Disk(root);
        assert!(super::governed_locks_in(&view).await.is_err());
    }
}
