use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::listing::list_dir_sync;
use super::types::{CrawledPackage, CrawlerOptions};
use crate::utils::fs::{
    is_dir, is_dir_sync, read_regular_to_string, read_regular_to_string_sync, run_blocking,
};
use crate::utils::pep440::same_release;
use crate::utils::process::{CommandRunner, EnvKeyedMemo, ProbeRunner};

#[cfg(test)]
mod oracle;

#[cfg(target_os = "macos")]
mod pdm_site;

mod scope;

// ---------------------------------------------------------------------------
// Python command discovery
// ---------------------------------------------------------------------------

/// Find a working Python command on the system.
///
/// Tries `python3`, `python`, and `py` (Windows launcher) in order,
/// returning the first one that responds to `--version` when asked through
/// `runner` (a [`ProbeRunner`] in production; tests inject a
/// `MockCommandRunner` that answers `python3 --version` to exercise the
/// success arm without a real Python on PATH).
pub fn find_python_command_with(runner: &dyn CommandRunner) -> Option<&'static str> {
    ["python3", "python", "py"]
        .into_iter()
        .find(|cmd| runner.run(cmd, &["--version"]).is_some())
}

// ---------------------------------------------------------------------------
// PEP 503 name canonicalization
// ---------------------------------------------------------------------------

/// Common PEP 503 names that need no case or separator folding.
pub(crate) fn is_canonical_pypi_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.as_bytes().windows(2).any(|pair| pair == b"--")
}

/// Canonicalize a Python package name per PEP 503.
///
/// Lowercases, trims, and replaces runs of `[-_.]` with a single `-`.
pub(crate) fn canonicalize_pypi_name(name: &str) -> String {
    let name = name.trim();
    // Fold ASCII while copying. Unicode lowercasing can depend on the
    // surrounding characters, so keep the whole-string operation there.
    let lower = (!name.is_ascii()).then(|| name.to_lowercase());
    let name = lower.as_deref().unwrap_or(name);
    let mut result = String::with_capacity(name.len());
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !result.ends_with('-') {
                result.push('-');
            }
        } else {
            result.push(ch.to_ascii_lowercase());
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Helpers: read Python metadata from dist-info
// ---------------------------------------------------------------------------

/// Read `Name` and `Version` for a `.dist-info` directory.
///
/// Primary source is the `.dist-info/METADATA` header block. When that
/// file is missing or malformed (no usable `Name`/`Version`), fall back
/// to the `<name>-<version>.dist-info` directory name so a corrupt or
/// partially-written install does not make the package invisible to the
/// crawler — a real risk for a tool whose job is to find and patch
/// packages. The fallback only fires for an actual directory, guarding
/// against a stray `*.dist-info` file masquerading as an install.
pub async fn read_python_metadata(dist_info_path: &Path) -> Option<(String, String)> {
    if let Some(found) = parse_metadata_headers(dist_info_path).await {
        return Some(found);
    }
    dist_info_dir_name_fallback(dist_info_path, is_dir(dist_info_path).await)
}

/// Parse the `Name`/`Version` headers from `<dist-info>/METADATA`.
///
/// Returns `None` if the file is absent, unreadable, or does not yield a
/// non-empty `Name` and `Version` before the header/body separator.
async fn parse_metadata_headers(dist_info_path: &Path) -> Option<(String, String)> {
    let metadata_path = dist_info_path.join("METADATA");
    // The path lives inside the (untrusted) package tree: a planted FIFO
    // would make a plain `read_to_string` open block forever waiting for a
    // writer, wedging scan (crawl_all) and apply (find_by_purls). Read via
    // `read_regular_to_string` — non-blocking open on Unix, rejecting
    // FIFOs/devices/directories (see its docs).
    let content = read_regular_to_string(&metadata_path).await.ok()?;
    parse_metadata_text(&content)
}

/// Blocking twin of [`read_python_metadata`] for the walk-pool scan: the
/// same FIFO-safe METADATA read, header parse and directory-name fallback.
fn read_python_metadata_sync(dist_info_path: &Path) -> Option<(String, String)> {
    let metadata_path = dist_info_path.join("METADATA");
    if let Some(found) = read_regular_to_string_sync(&metadata_path)
        .ok()
        .and_then(|content| parse_metadata_text(&content))
    {
        return Some(found);
    }
    dist_info_dir_name_fallback(dist_info_path, is_dir_sync(dist_info_path))
}

/// The `<name>-<version>.dist-info` directory-name fallback both readers
/// take once METADATA has yielded nothing — written once so a change to
/// the rule cannot split the wheel-verification path from the crawl path.
/// `is_dir` is the caller's own (symlink-following) stat of
/// `dist_info_path`: the fallback fires only for an actual directory, so
/// a stray `*.dist-info` FILE cannot masquerade as an install.
fn dist_info_dir_name_fallback(dist_info_path: &Path, is_dir: bool) -> Option<(String, String)> {
    if !is_dir {
        return None;
    }
    let dir_name = dist_info_path.file_name()?.to_string_lossy();
    parse_dist_info_dir_name(&dir_name)
}

/// Read `Name` and `Version` for a legacy `.egg-info` entry: the layout
/// pip < 23.1 writes when it builds an sdist without `wheel`
/// (`setup.py install`), and the one distutils and distro packages
/// (Debian's `python3-*`) ship. Two shapes:
///
/// * a DIRECTORY holding `PKG-INFO` (the same `Name:`/`Version:` header
///   block as `METADATA`), falling back to the
///   `<name>-<version>[-pyX.Y].egg-info` directory name like the
///   `.dist-info` reader does;
/// * a bare FILE that IS the `PKG-INFO` (distutils). It has no directory
///   to vouch for it, so it counts only when its headers parse.
pub async fn read_egg_info_metadata(egg_info_path: &Path) -> Option<(String, String)> {
    if is_dir(egg_info_path).await {
        let content = read_regular_to_string(&egg_info_path.join("PKG-INFO"))
            .await
            .ok();
        return content
            .and_then(|c| parse_metadata_text(&c))
            .or_else(|| parse_egg_info_dir_name(&egg_info_path.file_name()?.to_string_lossy()));
    }
    // FIFO-safe like the METADATA read: the regular-file reader rejects
    // FIFOs, devices and directories.
    let content = read_regular_to_string(egg_info_path).await.ok()?;
    parse_metadata_text(&content)
}

/// Blocking twin of [`read_egg_info_metadata`] for the walk-pool scan.
fn read_egg_info_metadata_sync(egg_info_path: &Path) -> Option<(String, String)> {
    if is_dir_sync(egg_info_path) {
        let content = read_regular_to_string_sync(&egg_info_path.join("PKG-INFO")).ok();
        return content
            .and_then(|c| parse_metadata_text(&c))
            .or_else(|| parse_egg_info_dir_name(&egg_info_path.file_name()?.to_string_lossy()));
    }
    let content = read_regular_to_string_sync(egg_info_path).ok()?;
    parse_metadata_text(&content)
}

/// Derive `(name, version)` from a `<name>-<version>[-pyX.Y].egg-info`
/// name. setuptools and distutils escape `-` to `_` in both the name and
/// the version (`to_filename`), so the FIRST `-` ends the name and the
/// second one (if any) starts the `-pyX.Y` interpreter tag.
fn parse_egg_info_dir_name(dir_name: &str) -> Option<(String, String)> {
    let base = dir_name.strip_suffix(".egg-info")?;
    let mut parts = base.split('-');
    let name = parts.next()?;
    let version = parts.next()?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// The `Name`/`Version` header parse of a METADATA body (see
/// [`parse_metadata_headers`]).
fn parse_metadata_text(content: &str) -> Option<(String, String)> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for line in content.lines() {
        // The header block ends at the first blank line; everything after
        // it is the free-text description (commonly a README that can
        // contain literal `Name:`/`Version:` lines). Stop unconditionally
        // so a malformed METADATA missing both headers falls back to the
        // reliable `<name>-<version>.dist-info` directory name rather than
        // mis-parsing prose into a bogus package identity.
        if line.trim().is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("Name:") {
            name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Version:") {
            version = Some(rest.trim().to_string());
        }
        if name.is_some() && version.is_some() {
            break;
        }
    }

    match (name, version) {
        (Some(n), Some(v)) if !n.is_empty() && !v.is_empty() => Some((n, v)),
        _ => None,
    }
}

/// Derive `(name, version)` from a `<name>-<version>.dist-info` directory
/// name. A PEP 440 version never contains `-` (pre-release and local
/// segments normalize to `aN`/`+local`), so the final `-` is the
/// name/version boundary even when the distribution name itself contains
/// a `-` (older pip kept the raw name; newer pip escapes it to `_`).
/// Either way the caller canonicalizes the name. Returns `None` when the
/// directory name carries no version segment.
fn parse_dist_info_dir_name(dir_name: &str) -> Option<(String, String)> {
    let base = dir_name.strip_suffix(".dist-info")?;
    let idx = base.rfind('-')?;
    let name = &base[..idx];
    let version = &base[idx + 1..];
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

// ---------------------------------------------------------------------------
// Helpers: find Python directories with wildcard matching
// ---------------------------------------------------------------------------

/// Find directories matching a path pattern with wildcard segments.
///
/// Supported wildcards:
/// - `"python3.*"` — matches the minor-versioned interpreter dirs
///   (`python3.11`, `python3.12`, …) AND the bare `python3` dir.
///   The bare form is what Debian/Ubuntu use for apt-installed system
///   modules (`/usr/lib/python3/dist-packages`); a `python3.`-prefix
///   test (requiring the dot) would silently skip it, hiding every
///   distro-packaged module from a crawler whose job is to patch them.
/// - `"*"` — matches any directory entry
///
/// All other segments are treated as literal path components.
pub async fn find_python_dirs(base_path: &Path, segments: &[&str]) -> Vec<PathBuf> {
    let mut results = Vec::new();

    // Check that base_path is a directory
    match tokio::fs::metadata(base_path).await {
        Ok(m) if m.is_dir() => {}
        _ => return results,
    }

    if segments.is_empty() {
        results.push(base_path.to_path_buf());
        return results;
    }

    let first = segments[0];
    let rest = &segments[1..];

    if first == "python3.*" {
        // Wildcard: list directory and match `python3.X` entries plus the
        // bare `python3` dir (Debian/Ubuntu `dist-packages` layout). The
        // exact-match arm avoids over-matching `python3foo` while still
        // catching the dotless distro form.
        for entry in crate::utils::fs::list_dir_entries(base_path).await {
            if !crate::utils::fs::entry_is_dir(&entry).await {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "python3" || name_str.starts_with("python3.") {
                let sub =
                    Box::pin(find_python_dirs(&base_path.join(entry.file_name()), rest)).await;
                results.extend(sub);
            }
        }
    } else if first == "*" {
        // Generic wildcard: match any directory entry
        for entry in crate::utils::fs::list_dir_entries(base_path).await {
            if !crate::utils::fs::entry_is_dir(&entry).await {
                continue;
            }
            let sub = Box::pin(find_python_dirs(&base_path.join(entry.file_name()), rest)).await;
            results.extend(sub);
        }
    } else {
        // Literal segment: just check if it exists
        let sub = Box::pin(find_python_dirs(&base_path.join(first), rest)).await;
        results.extend(sub);
    }

    results
}

// ---------------------------------------------------------------------------
// Helpers: site-packages discovery
// ---------------------------------------------------------------------------

/// Find `site-packages` (or `dist-packages`) directories under a base dir.
///
/// Handles both Unix (`lib/python3.X/site-packages`) and macOS/Linux layouts.
async fn find_site_packages_under(
    base_dir: &Path,
    sub_dir_type: &str, // "site-packages" or "dist-packages"
) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        find_python_dirs(base_dir, &["Lib", sub_dir_type]).await
    }
    #[cfg(not(windows))]
    {
        find_python_dirs(base_dir, &["lib", "python3.*", sub_dir_type]).await
    }
}

// ---------------------------------------------------------------------------
// Helpers: a `--system-site-packages` venv's base interpreter
// ---------------------------------------------------------------------------

/// What a venv's `pyvenv.cfg` says about the interpreter behind it.
#[derive(Debug, Default, PartialEq)]
struct PyvenvCfg {
    /// `include-system-site-packages = true`: the venv's interpreter also
    /// imports from its base interpreter's site dirs (`python -m venv
    /// --system-site-packages`, `virtualenv --system-site-packages`,
    /// Poetry's `virtualenvs.options.system-site-packages`, `pipenv
    /// --site-packages`).
    system_site_packages: bool,
    /// `home`: the directory holding the base interpreter.
    home: Option<PathBuf>,
    /// `X.Y` from `version` (venv) or `version_info` (virtualenv, uv).
    version: Option<String>,
}

/// Parses `pyvenv.cfg` the way CPython's `site.venv()` does: `key = value`
/// lines, keys case-insensitive, the last one wins, and system
/// site-packages are on unless `include-system-site-packages` says
/// something other than `true` (any case). `venv`, virtualenv and uv always
/// write the key.
fn parse_pyvenv_cfg(text: &str) -> PyvenvCfg {
    let mut cfg = PyvenvCfg {
        system_site_packages: true,
        ..PyvenvCfg::default()
    };
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "include-system-site-packages" => {
                cfg.system_site_packages = value.eq_ignore_ascii_case("true");
            }
            "home" if !value.is_empty() => cfg.home = Some(PathBuf::from(value)),
            "version" | "version_info" => {
                let mut parts = value.split('.');
                if let (Some(major), Some(minor)) = (parts.next(), parts.next()) {
                    if !major.is_empty()
                        && !minor.is_empty()
                        && major
                            .bytes()
                            .chain(minor.bytes())
                            .all(|b| b.is_ascii_digit())
                    {
                        cfg.version = Some(format!("{major}.{minor}"));
                    }
                }
            }
            _ => {}
        }
    }
    cfg
}

/// The venv a `site-packages` dir belongs to: the nearest of its first
/// three ancestors (`<root>/lib/python3.X/site-packages`,
/// `<root>\Lib\site-packages`) holding a `pyvenv.cfg`.
fn venv_root_of_site(site: &Path) -> Option<PathBuf> {
    site.ancestors()
        .skip(1)
        .take(3)
        .find(|dir| dir.join("pyvenv.cfg").is_file())
        .map(Path::to_path_buf)
}

/// The conda environment a `site-packages` dir belongs to, when it is one
/// a project has to itself ([`is_conda_env`]).
fn conda_env_of_site(site: &Path) -> Option<PathBuf> {
    site.ancestors()
        .skip(1)
        .take(3)
        .find(|dir| is_conda_env(dir))
        .map(Path::to_path_buf)
}

/// Whether `dir` is a conda environment a project has to itself: a prefix
/// holding `conda-meta` that is not the conda root. The root (`base`,
/// which also holds `condabin`) is the machine's default interpreter and
/// carries conda's own dependencies, as Homebrew's Python carries
/// Homebrew's.
fn is_conda_env(dir: &Path) -> bool {
    dir.join("conda-meta").is_dir() && !dir.join("condabin").is_dir()
}

/// The Python environments the project directory `cwd` is, or directly
/// holds: a venv (`pyvenv.cfg`) or a conda environment ([`is_conda_env`]).
/// A run that reads a shared interpreter read none of them, or it would
/// have taken that one for the project's own: a venv under a name other
/// than `.venv` / `venv`, in a step that did not activate it.
fn environments_in_sync(cwd: &Path) -> Vec<PathBuf> {
    let below = list_dir_sync(cwd)
        .into_iter()
        .filter(|entry| entry.is_dir(cwd))
        .map(|entry| cwd.join(entry.name));
    std::iter::once(cwd.to_path_buf())
        .chain(below)
        .filter(|dir| dir.join("pyvenv.cfg").is_file() || is_conda_env(dir))
        .collect()
}

/// The base interpreter's prefix for a venv whose `pyvenv.cfg` names `home`:
/// the nearest ancestor of `home` (or of the resolved interpreter in it, for
/// a symlinked one such as Homebrew's `opt/python@3.X/bin`) holding the
/// standard library landmark (`lib/pythonX.Y/os.py`, `Lib\os.py` on
/// Windows), as CPython's own prefix search does. Without one, the plain
/// layout: `home`'s parent on Unix, `home` itself on Windows.
fn base_prefix_of_home(home: &Path, version: Option<&str>) -> PathBuf {
    let landmark = |prefix: &Path| {
        if cfg!(windows) {
            prefix.join("Lib").join("os.py").is_file()
        } else {
            version.is_some_and(|v| {
                prefix
                    .join("lib")
                    .join(format!("python{v}"))
                    .join("os.py")
                    .is_file()
            })
        }
    };
    let mut starts = vec![home.to_path_buf()];
    let exe_names: Vec<String> = version
        .map(|v| format!("python{v}"))
        .into_iter()
        .chain(["python3".to_string(), "python".to_string()])
        .collect();
    for exe in exe_names {
        if let Ok(real) = std::fs::canonicalize(home.join(exe)) {
            if let Some(dir) = real.parent() {
                starts.push(dir.to_path_buf());
            }
            break;
        }
    }
    for start in &starts {
        if let Some(prefix) = start.ancestors().take(3).find(|dir| landmark(dir)) {
            return prefix.to_path_buf();
        }
    }
    if cfg!(windows) {
        home.to_path_buf()
    } else {
        home.parent().unwrap_or(home).to_path_buf()
    }
}

/// The base interpreter's site dirs a `--system-site-packages` venv imports
/// from, in `sys.path` order: the user site (unless `PYTHONNOUSERSITE`),
/// then the base prefix's `site-packages`, plus Debian's `dist-packages`
/// (`/usr/local/lib/pythonX.Y/dist-packages` for the `/usr` prefix, then
/// `<prefix>/lib/python3/dist-packages`). Only the venv's own `X.Y` is
/// probed: another interpreter's site dirs under the same prefix are never
/// on its path. Only existing directories are returned.
fn base_site_dirs(
    prefix: &Path,
    version: Option<&str>,
    framework: bool,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let user_site = var("PYTHONNOUSERSITE").is_none_or(|v| v.is_empty());
    if let (true, Some(v)) = (user_site, version) {
        let user_base = var("PYTHONUSERBASE")
            .filter(|base| !base.is_empty())
            .map(PathBuf::from);
        if cfg!(windows) {
            let user_base = user_base
                .or_else(|| var("APPDATA").map(|appdata| Path::new(&appdata).join("Python")));
            if let Some(base) = user_base {
                dirs.push(
                    base.join(format!("Python{}", v.replace('.', "")))
                        .join("site-packages"),
                );
            }
        } else if framework {
            let user_base = user_base
                .or_else(|| env_home(var).map(|home| home.join("Library").join("Python").join(v)));
            if let Some(base) = user_base {
                dirs.push(base.join("lib").join("python").join("site-packages"));
            }
        } else if let Some(base) = user_base.or_else(|| env_home(var).map(|h| h.join(".local"))) {
            dirs.push(
                base.join("lib")
                    .join(format!("python{v}"))
                    .join("site-packages"),
            );
        }
    }
    if cfg!(windows) {
        dirs.push(prefix.join("Lib").join("site-packages"));
    } else {
        if let Some(v) = version {
            let py = format!("python{v}");
            if prefix == Path::new("/usr") {
                dirs.push(Path::new("/usr/local/lib").join(&py).join("dist-packages"));
            }
            dirs.push(prefix.join("lib64").join(&py).join("site-packages"));
            dirs.push(prefix.join("lib").join(&py).join("site-packages"));
        }
        dirs.push(prefix.join("lib").join("python3").join("dist-packages"));
        if let Some(v) = version {
            dirs.push(
                prefix
                    .join("lib")
                    .join(format!("python{v}"))
                    .join("dist-packages"),
            );
        }
    }
    let mut seen = HashSet::new();
    dirs.retain(|dir| dir.is_dir() && seen.insert(dir.clone()));
    dirs
}

/// The base interpreter's site dirs behind the venv at `root` (see
/// [`base_site_dirs`]), or nothing when its `pyvenv.cfg` does not include
/// system site-packages. `site` is one of the venv's own site dirs, whose
/// `pythonX.Y` parent supplies the version a `pyvenv.cfg` leaves out.
///
/// Derived from `pyvenv.cfg` and the filesystem only: the venv's
/// interpreter is project content and is never run.
fn system_site_dirs_of_venv(
    root: &Path,
    site: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let Ok(text) = read_regular_to_string_sync(&root.join("pyvenv.cfg")) else {
        return Vec::new();
    };
    let cfg = parse_pyvenv_cfg(&text);
    if !cfg.system_site_packages {
        return Vec::new();
    }
    let Some(home) = cfg.home.filter(|home| home.is_absolute()) else {
        return Vec::new();
    };
    // The site dir's `pythonX.Y` parent first: it keeps the ABI suffix of a
    // free-threaded build (`python3.13t`), which `pyvenv.cfg`'s version
    // drops and the base interpreter's own dirs carry.
    let version = site
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("python"))
        .filter(|v| v.contains('.'))
        .map(str::to_string)
        .or(cfg.version);
    let prefix = base_prefix_of_home(&home, version.as_deref());
    let framework = cfg!(target_os = "macos")
        && prefix
            .components()
            .any(|c| c.as_os_str() == "Python.framework");
    base_site_dirs(&prefix, version.as_deref(), framework, var)
}

/// Appends, after `sites`, the base interpreter's site dirs of every venv
/// among them created with `--system-site-packages` (#409). pip treats a
/// release in those dirs as already installed and leaves it there, so it is
/// the copy the venv imports, and the copy every installed-bytes check
/// (agent apply, the stale-install guards, `vex`) must see. Copies the venv
/// shadows are filtered out at lookup (see [`PythonCrawler::set_search_order`]).
fn add_system_site_packages(sites: &mut Vec<PathBuf>, var: &impl Fn(&str) -> Option<String>) {
    let own = sites.clone();
    for site in &own {
        let Some(root) = venv_root_of_site(site) else {
            continue;
        };
        for dir in system_site_dirs_of_venv(&root, site, var) {
            if !sites.contains(&dir) {
                sites.push(dir);
            }
        }
    }
}

/// For each base site dir in `sites` that a `--system-site-packages` venv
/// earlier in `sites` reaches (see [`add_system_site_packages`]), the
/// canonical names it hides: those installed in the venv itself or in an
/// earlier base site dir. Python imports the first copy of a package on
/// `sys.path`, and pip treats that copy as the installed one, so a hidden
/// copy is never consumed and never the one an install replaces. A base
/// dir several venvs reach hides only what EVERY one of them hides: a
/// venv without its own copy still imports the base one.
fn shadowed_names_sync(
    sites: &[PathBuf],
    var: &impl Fn(&str) -> Option<String>,
) -> HashMap<PathBuf, HashSet<String>> {
    let mut shadowed: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    let mut venvs: Vec<(PathBuf, Vec<&PathBuf>)> = Vec::new();
    for site in sites {
        let Some(root) = venv_root_of_site(site) else {
            continue;
        };
        match venvs.iter_mut().find(|(r, _)| *r == root) {
            Some((_, own)) => own.push(site),
            None => venvs.push((root, vec![site])),
        }
    }
    let names_in = |site: &Path| -> Vec<String> {
        list_dist_info_packages_sync(site)
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    };
    for (root, own) in venvs {
        let bases = system_site_dirs_of_venv(&root, own[0], var);
        if bases.is_empty() {
            continue;
        }
        let mut hidden: HashSet<String> = own.iter().flat_map(|site| names_in(site)).collect();
        for base in bases {
            if !sites.contains(&base) {
                continue;
            }
            let here = names_in(&base);
            // A pixi environment is run on its own (`pixi run`), whatever
            // venv is layered on its interpreter: its copies are consumed
            // there, so the venv hides none of them.
            if super::pixi_env::conda_prefix_of(&base).is_some_and(super::pixi_env::is_pixi_prefix)
            {
                hidden.extend(here);
                continue;
            }
            match shadowed.entry(base) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(hidden.clone());
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().retain(|name| hidden.contains(name));
                }
            }
            hidden.extend(here);
        }
    }
    shadowed
}

/// The dirs among `sites` that a `--system-site-packages` venv also in
/// `sites` reaches in its base interpreter (see [`add_system_site_packages`])
/// rather than a venv's own site-packages. A copy installed there is outside
/// every venv: pip refuses to uninstall it from one, and an install into the
/// venv counts it as already present (#1450).
pub async fn inherited_base_site_dirs(sites: &[PathBuf]) -> HashSet<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    let sites = sites.to_vec();
    run_blocking(move || inherited_base_site_dirs_sync(&sites, &var)).await
}

fn inherited_base_site_dirs_sync(
    sites: &[PathBuf],
    var: &impl Fn(&str) -> Option<String>,
) -> HashSet<PathBuf> {
    let own: Vec<(PathBuf, &PathBuf)> = sites
        .iter()
        .filter_map(|site| venv_root_of_site(site).map(|root| (root, site)))
        .collect();
    own.iter()
        .flat_map(|(root, site)| system_site_dirs_of_venv(root, site, var))
        .filter(|dir| sites.contains(dir) && !own.iter().any(|(_, site)| *site == dir))
        .collect()
}

/// The base interpreter site dir holding `name` at `version` that the
/// `--system-site-packages` venv owning `site` would fall back to once its
/// own copy is gone. pip and Pipenv count that copy as installed, so
/// removing the venv's copy exposes the base one instead of reinstalling.
pub async fn inherited_same_release(site: &Path, name: &str, version: &str) -> Option<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    let (site, name, version) = (
        site.to_path_buf(),
        canonicalize_pypi_name(name),
        version.to_string(),
    );
    run_blocking(move || {
        let root = venv_root_of_site(&site)?;
        system_site_dirs_of_venv(&root, &site, &var)
            .into_iter()
            .find_map(|base| {
                list_dist_info_packages_sync(&base)
                    .into_iter()
                    .any(|(n, v)| n == name && same_release(&v, &version))
                    .then_some(base)
            })
    })
    .await
}

/// Find local virtual environment `site-packages` directories.
///
/// Checks (in order):
/// - For a uv workspace member, the workspace root's env and nothing else
///   (see [`uv_workspace_member_site_packages`])
/// 0. The env the project's package manager records for it, which that
///    manager uses ahead of an activated venv or a stray `./.venv` (see
///    [`managed_or_local_site_packages`]): pnpm's `.venv`, PDM's
///    `.pdm-python` interpreter (its venv, or `__pypackages__` for
///    PEP 582) and uv's `UV_PROJECT_ENVIRONMENT`
/// 1. `VIRTUAL_ENV` environment variable (for a Pipenv, Poetry or PDM
///    project, only when that tool itself would use it; Poetry also takes a
///    conda `CONDA_PREFIX`)
/// 2. For a Pipenv project, the venv(s) Pipenv resolves for it (see
///    [`pipenv_project_site_packages`]), and nothing else
/// 3. For a Poetry project, the env Poetry picks for it (see
///    [`poetry_project_site_packages`]): an existing in-project `./.venv`,
///    else its out-of-tree virtualenv(s), and nothing else
/// 4. `.venv` directory in `cwd`
/// 5. `venv` directory in `cwd` (a PDM project with neither: PEP 582)
/// 6. Hatch's out-of-tree envs for the project (see
///    [`super::hatch_env::hatch_environments`]), added to whichever of the
///    above answered: `hatch run` never uses an env another manager
///    records or activates, so its envs stay the project's (#335)
/// 7. pixi's environments for the project (see
///    [`super::pixi_env::pixi_environments`]), added the same way: `pixi
///    run` only ever uses the conda prefixes under `.pixi/envs`, whatever
///    venv another tool keeps beside them
/// 8. For every venv above created with `--system-site-packages`, its base
///    interpreter's site dirs, after the venv's own (see
///    [`add_system_site_packages`], #409)
pub async fn find_local_venv_site_packages(cwd: &Path) -> Vec<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    find_local_venv_site_packages_with(cwd, &var).await
}

/// [`find_local_venv_site_packages`] over an explicit environment (tests pass
/// a closure instead of mutating the process environment).
async fn find_local_venv_site_packages_with(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let mut found = managed_or_local_site_packages(cwd, var).await;
    add_hatch_site_packages(cwd, var, &mut found).await;
    add_pixi_site_packages(cwd, var, &mut found).await;
    add_system_site_packages(&mut found, var);
    found
}

/// Steps 0-5 and 8 of [`find_local_venv_site_packages`] (no Hatch or pixi
/// envs): the env a package manager records or activates, else the
/// project's local venvs, plus the base site dirs a
/// `--system-site-packages` one reaches. What a non-Hatch manager's own
/// reinstall reaches, e.g. Pipenv's venv.
pub async fn non_hatch_local_venv_site_packages(cwd: &Path) -> Vec<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    let mut found = managed_or_local_site_packages(cwd, &var).await;
    add_system_site_packages(&mut found, &var);
    found
}

/// Steps 0-5 of [`find_local_venv_site_packages`]: the env a package
/// manager records or activates, else the project's local venvs.
async fn managed_or_local_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let mut results = Vec::new();

    // A uv workspace member is synced into the workspace root's env, not
    // one beside the member (#2308).
    if let Some(found) = uv_workspace_member_site_packages(cwd, var).await {
        return found;
    }

    // 0. pnpm, PDM and uv record where they install a project, and that record
    // beats both an activated `VIRTUAL_ENV` and a `./.venv` they don't use.
    // pnpm uses only the project's `.venv`, including when the environment
    // has yet to be installed.
    if pnpm_owns_project_env(cwd).await {
        return find_site_packages_under(&cwd.join(".venv"), "site-packages").await;
    }
    let pdm = pdm_drives_project(cwd).await;
    let pdm_owned = pdm && pdm_owns_project_env(cwd).await;
    let site = PdmSiteDirs::new();
    if pdm {
        if let Some(found) = pdm_project_site_packages(cwd, var, pdm_owned, &site).await {
            return found;
        }
    }
    if let Some(found) = uv_project_environment_site_packages(cwd, var).await {
        return found;
    }

    // Pipenv loads .env before deciding whether an activated venv applies.
    // Resolve that decision within each supported settings view, together
    // with the placement settings. Pipenv never falls back to `venv/`.
    if is_pipenv_project(cwd) {
        return pipenv_project_site_packages(cwd, var).await;
    }
    // Poetry picks one env for the project (`EnvManager.get`), and that
    // answer is final: an empty one means nothing installed yet, or (with
    // `virtualenvs.create = false`) the system env. Neither a stray
    // `./venv` nor a `./.venv` Poetry rules out may stand in for it (#671).
    if let Some(project) = load_poetry_project(cwd, var).await {
        return poetry_project_site_packages(cwd, &project, var).await;
    }
    let active_prefix = if pdm && pdm_env_flag(var, "PDM_IGNORE_ACTIVE_VENV") {
        None
    } else if pdm_owned {
        // PDM ignores conda's base environment and prefers VIRTUAL_ENV
        // when both variables are set.
        (var("CONDA_DEFAULT_ENV").as_deref() != Some("base"))
            .then(|| var("VIRTUAL_ENV").or_else(|| var("CONDA_PREFIX")))
            .flatten()
    } else {
        var("VIRTUAL_ENV")
    };
    if let Some(prefix) = active_prefix {
        let found = find_site_packages_under(Path::new(&prefix), "site-packages").await;
        if !found.is_empty() {
            return found;
        }
    }

    // 4. Check .venv and venv in cwd
    for venv_dir in &[".venv", "venv"] {
        let venv_path = cwd.join(venv_dir);
        let matches = find_site_packages_under(&venv_path, "site-packages").await;
        results.extend(matches);
    }

    // 5. With no usable saved interpreter and `python.use_venv` on, PDM
    // takes the first of `./.venv`, `./venv`, `./env`, then a venv it keeps
    // for the project under `venv.location` (#2310). A PDM project with
    // none of them, or with `use_venv` off, is a PEP 582 project (PDM
    // 1.x's default): its packages live in `__pypackages__/<X.Y>/lib`.
    // Only a project PDM's own files mark gets `./env` and `venv.location`:
    // a pdm-backend library pip installs (`[tool.pdm.version]` alone) keeps
    // the generic probes and the interpreter fallback.
    if results.is_empty() && pdm {
        if pdm_owned {
            results = find_site_packages_under(&cwd.join("env"), "site-packages").await;
            if results.is_empty() {
                results = pdm_location_venv_site_packages(cwd, var, &site).await;
            }
        }
        if results.is_empty() {
            results = pdm_pep582_dirs(cwd).await;
        }
    }

    results
}

/// Appends the `site-packages` of every existing Hatch env of the project
/// at `cwd` (see [`super::hatch_env::hatch_environments`]) not already in
/// `results`.
async fn add_hatch_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    results: &mut Vec<PathBuf>,
) {
    for env in super::hatch_env::hatch_environments_with(cwd, var).await {
        for site in hatch_env_site_packages(&env).await {
            if !results.contains(&site) {
                results.push(site);
            }
        }
    }
}

/// The `site-packages` directories of one Hatch env.
pub async fn hatch_env_site_packages(env: &super::hatch_env::HatchEnvironment) -> Vec<PathBuf> {
    find_site_packages_under(&env.prefix, "site-packages").await
}

/// Appends the `site-packages` of every existing pixi environment of the
/// project at `cwd` (see [`super::pixi_env::pixi_environments`]) not
/// already in `results`. An environment without Python (R or C++ only)
/// has none.
async fn add_pixi_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    results: &mut Vec<PathBuf>,
) {
    for env in super::pixi_env::pixi_environments_with(cwd, var).await {
        for site in pixi_env_site_packages(&env).await {
            if !results.contains(&site) {
                results.push(site);
            }
        }
    }
}

/// The `site-packages` directories of one pixi environment: a conda prefix,
/// so `lib/python3.X/site-packages` on Unix and `Lib\site-packages` on
/// Windows.
pub async fn pixi_env_site_packages(env: &super::pixi_env::PixiEnvironment) -> Vec<PathBuf> {
    find_site_packages_under(&env.prefix, "site-packages").await
}

/// pnpm links the generation it installed for this project to `.venv`.
/// An ambient virtualenv or a second directory named `venv` can belong
/// to another project. Only pnpm's own PEP 751 lock selects this rule.
async fn pnpm_owns_project_env(cwd: &Path) -> bool {
    let path = cwd.join("pylock.toml");
    if !path.is_file() {
        return false;
    }
    run_blocking(move || {
        read_regular_to_string_sync(&path).is_ok_and(|text| {
            text.contains("pnpm")
                && text
                    .parse::<toml_edit::DocumentMut>()
                    .is_ok_and(|doc| crate::utils::python_lock::pnpm::is_pnpm(doc.as_table()))
        })
    })
    .await
}

// The implicit site config may need PDM's runtime on macOS. Probe it
// lazily and at most once per discovery, even when both settings need it.
type PdmSiteDirs = tokio::sync::OnceCell<Vec<PathBuf>>;

// Pass owned paths to the async reader so callers can send the scan
// future between threads without carrying a borrowed slice iterator.
async fn pdm_site_files(var: &impl Fn(&str) -> Option<String>, site: &PdmSiteDirs) -> Vec<PathBuf> {
    site.get_or_init(|| pdm_site_config_dirs(var))
        .await
        .iter()
        .map(|dir| dir.join("config.toml"))
        .collect()
}

/// A PDM project uses a recorded interpreter ahead of an activated
/// environment. A working base Python means local PEP 582 packages.
/// Return `None` for a missing interpreter so the usual probes can run.
async fn pdm_project_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    owned: bool,
    site: &PdmSiteDirs,
) -> Option<Vec<PathBuf>> {
    if owned && !pdm_uses_venv(cwd, var, site).await {
        return Some(pdm_pep582_dirs(cwd).await);
    }
    // PDM_PYTHON replaces the saved value even when it is stale.
    // PDM_IGNORE_SAVED_PYTHON makes PDM skip both sources.
    if pdm_env_flag(var, "PDM_IGNORE_SAVED_PYTHON") {
        return None;
    }
    let interpreter = match var("PDM_PYTHON").filter(|v| !v.trim().is_empty()) {
        Some(value) => cwd.join(value.trim()),
        None => pdm_saved_interpreter(cwd).await?,
    };
    // A venv's interpreter can be a symlink to a base interpreter.
    // Read the installation next to its lexical path.
    if let Some(root) = env_root_of_interpreter(&interpreter) {
        let found = find_site_packages_under(&root, "site-packages").await;
        return (!found.is_empty()).then_some(found);
    }
    // Never execute a path read from project metadata to validate it.
    let meta = std::fs::metadata(&interpreter).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    let local = pdm_pep582_dirs(cwd).await;
    // A pdm-backend library installed by pip keeps its generic project
    // probes when no PDM environment exists.
    (owned || !local.is_empty()).then_some(local)
}

/// PDM's `python.use_venv` for `cwd`. Environment overrides take
/// precedence over project, user and site settings. PDM 2.x defaults to
/// venvs, including with a legacy config file. Local PEP 582 packages
/// remain the fallback when there is no venv.
async fn pdm_uses_venv(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    site: &PdmSiteDirs,
) -> bool {
    if var("PDM_USE_VENV").is_some() {
        return pdm_env_flag(var, "PDM_USE_VENV");
    }
    pdm_project_setting(cwd, var, site, "python", "use_venv")
        .await
        .as_ref()
        .and_then(pdm_config_bool)
        .unwrap_or(true)
}

/// The first `[table] key` set in PDM's file-backed config for the project
/// at `cwd`, highest precedence first: legacy `.pdm.toml` settings overlay
/// the project's `pdm.toml` (as in PDM's `project_config`), then the user
/// config ([`pdm_user_config_files`]),
/// then the site config ([`pdm_site_config_dirs`]), the defaults layer PDM
/// puts under the user config. Environment overrides are the caller's.
async fn pdm_project_setting(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    site: &PdmSiteDirs,
    table: &str,
    key: &str,
) -> Option<toml_edit::Item> {
    let home = env_home(var);
    let files = [cwd.join(".pdm.toml"), cwd.join("pdm.toml")]
        .into_iter()
        .chain(pdm_user_config_files(home.as_deref(), var));
    if let Some(setting) = pdm_setting_from_files(files, table, key).await {
        return Some(setting);
    }
    // On macOS the implicit site layer needs PDM's runtime; do not probe
    // it when a higher-precedence file already supplies the setting.
    pdm_setting_from_files(pdm_site_files(var, site).await, table, key).await
}

async fn pdm_setting_from_files(
    files: impl IntoIterator<Item = PathBuf>,
    table: &str,
    key: &str,
) -> Option<toml_edit::Item> {
    for file in files {
        let Ok(text) = read_regular_to_string(&file).await else {
            continue;
        };
        let setting = text
            .parse::<toml_edit::DocumentMut>()
            .ok()
            .and_then(|doc| doc.get(table)?.get(key).cloned());
        if setting.is_some() {
            return setting;
        }
    }
    None
}

/// A boolean PDM config value as PDM reads it: a TOML bool, or a string
/// parsed like PDM's `ensure_boolean` (PDM 2.27+ writes `pdm config`
/// values as strings, e.g. `use_venv = "false"`).
fn pdm_config_bool(item: &toml_edit::Item) -> Option<bool> {
    item.as_bool().or_else(|| {
        item.as_str().map(|v| {
            !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "false" | "no" | "0")
        })
    })
}

/// A boolean PDM environment setting, parsed like PDM's `ensure_boolean`:
/// set and non-empty, and not `false` / `no` / `0` (any case).
fn pdm_env_flag(var: &impl Fn(&str) -> Option<String>, name: &str) -> bool {
    var(name).is_some_and(|v| {
        !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "false" | "no" | "0")
    })
}

/// Whether PDM installs the project at `cwd`: a PDM project (see
/// [`is_pdm_project`], or a `.pdm-python`) with no tool lock that drives
/// installs ahead of `pdm.lock` (`uv.lock`, `poetry.lock`: the shared
/// precedence [`crate::formats::governing_locks::PYPI_TOOL_LOCKS`]).
async fn pdm_drives_project(cwd: &Path) -> bool {
    if crate::formats::governing_locks::pypi_tool_lock_shadowed("pdm.lock", |lock| {
        cwd.join(lock).is_file()
    }) {
        return false;
    }
    cwd.join(".pdm-python").is_file() || is_pdm_project(cwd).await
}

/// The `site-packages` of the venv PDM keeps for the project at `cwd`
/// under `venv.location` (the user or site config's, else
/// `<PDM data dir>/venvs`). PDM names each `<dir name>-<hash>-<ident>`,
/// the hash being the first eight characters of the URL-safe base64 of the
/// MD5 of the project path (PDM's `get_venv_prefix`), so a venv of another
/// project with the same directory name is not taken. PDM uses one of
/// them: with several (a venv per Python the project was installed with),
/// the most recently created is taken, as the one an upgrade left in use.
async fn pdm_location_venv_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
    site: &PdmSiteDirs,
) -> Vec<PathBuf> {
    let home = env_home(var);
    // `venv.location` is a global-only setting: PDM reads it from the user
    // and site configs, never from the project's.
    let user_files = pdm_user_config_files(home.as_deref(), var);
    let configured = match pdm_setting_from_files(user_files, "venv", "location").await {
        Some(setting) => Some(setting),
        None => {
            let site_files = pdm_site_files(var, site).await;
            pdm_setting_from_files(site_files, "venv", "location").await
        }
    };
    let location = match configured
        .as_ref()
        .and_then(toml_edit::Item::as_str)
        .filter(|v| !v.is_empty())
    {
        Some(configured) => {
            // PDM expands `~` with `Path.expanduser`, which on Windows reads
            // `USERPROFILE` and never `HOME` (a Git Bash `HOME` can differ).
            let tilde_var = |k: &str| {
                if cfg!(windows) && k == "HOME" {
                    None
                } else {
                    var(k)
                }
            };
            cwd.join(expand_home(configured, &tilde_var))
        }
        None => match pdm_user_data_dir(home.as_deref(), var) {
            Some(dir) => dir.join("venvs"),
            None => return Vec::new(),
        },
    };
    // PDM hashes the project path as it holds it: absolute, unresolved.
    // This run may have been given the same directory through a symlink,
    // or resolved, so the resolved spelling is tried too (off Windows,
    // where resolving yields a `\\?\` path PDM never hashes).
    let mut roots: Vec<PathBuf> = std::path::absolute(cwd).into_iter().collect();
    if !cfg!(windows) {
        if let Ok(real) = tokio::fs::canonicalize(cwd).await {
            if !roots.contains(&real) {
                roots.push(real);
            }
        }
    }
    let prefixes: Vec<String> = roots
        .iter()
        .filter_map(|root| pdm_venv_prefix(root))
        .collect();
    let mut newest: Option<(std::time::SystemTime, Vec<PathBuf>)> = None;
    for entry in crate::utils::fs::list_dir_entries(&location).await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        let venv = location.join(&name);
        let sites = find_site_packages_under(&venv, "site-packages").await;
        if sites.is_empty() {
            continue;
        }
        let created = tokio::fs::metadata(venv.join("pyvenv.cfg"))
            .await
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        if newest.as_ref().is_none_or(|(at, _)| created > *at) {
            newest = Some((created, sites));
        }
    }
    newest.map(|(_, sites)| sites).unwrap_or_default()
}

/// PDM's data dir, as platformdirs' `user_data_dir("pdm")` resolves it:
/// one directory, taking an absolute XDG_DATA_HOME on Unix (including
/// current platformdirs on macOS) ahead of the platform default.
fn pdm_user_data_dir(
    home: Option<&Path>,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    pdm_dir_candidates(home, var, "XDG_DATA_HOME", Path::new(".local/share"))
        .into_iter()
        .next()
}

/// PDM's venv name prefix for a project at `root` (absolute):
/// `<dir name>-<hash>-`, with the hash of `root` as PDM spells it
/// (`as_posix`: forward slashes).
fn pdm_venv_prefix(root: &Path) -> Option<String> {
    use base64::Engine as _;
    use md5::Digest as _;
    let name = root.file_name()?.to_string_lossy();
    let normalized: PathBuf = root.components().collect();
    let posix = normalized.to_string_lossy();
    #[cfg(windows)]
    let posix = posix.replace('\\', "/");
    let digest = md5::Md5::digest(posix.as_bytes());
    let hash = base64::engine::general_purpose::URL_SAFE.encode(digest);
    Some(format!("{name}-{}-", &hash[..8]))
}

/// Whether PDM's own files mark `cwd` as a project PDM installs
/// (`pdm.lock`, `.pdm-python`, `.pdm.toml` or `pdm.toml`, and no tool lock
/// ahead of `pdm.lock`; see [`pdm_drives_project`]). A `[tool.pdm]` table
/// alone does not: pdm-backend reads it (`[tool.pdm.version]`) for
/// libraries pip installs.
async fn pdm_owns_project_env(cwd: &Path) -> bool {
    [".pdm-python", "pdm.lock", ".pdm.toml", "pdm.toml"]
        .iter()
        .any(|file| cwd.join(file).is_file())
        && !crate::formats::governing_locks::pypi_tool_lock_shadowed("pdm.lock", |lock| {
            cwd.join(lock).is_file()
        })
}

/// PEP 582 package dirs: `__pypackages__/<X.Y>/lib`.
async fn pdm_pep582_dirs(cwd: &Path) -> Vec<PathBuf> {
    find_python_dirs(&cwd.join("__pypackages__"), &["*", "lib"]).await
}

/// The interpreter PDM saved for `cwd`: `.pdm-python` (PDM 2.x), else
/// `[python] path` in the legacy `.pdm.toml`. A relative path is taken
/// against the project.
async fn pdm_saved_interpreter(cwd: &Path) -> Option<PathBuf> {
    let saved = match read_regular_to_string(&cwd.join(".pdm-python")).await {
        Ok(text) => text.trim().to_string(),
        Err(_) => {
            let text = read_regular_to_string(&cwd.join(".pdm.toml")).await.ok()?;
            let doc = text.parse::<toml_edit::DocumentMut>().ok()?;
            doc.get("python")?.get("path")?.as_str()?.trim().to_string()
        }
    };
    (!saved.is_empty()).then(|| cwd.join(saved))
}

/// Whether `cwd` is a PDM project: `pdm.lock`, `pdm.toml`, `.pdm.toml`, or a
/// `[tool.pdm]` table in `pyproject.toml` with settings beyond `build` (a
/// `[tool.pdm.build]` table alone only configures the pdm-backend build
/// backend, which projects driven by other managers use too).
async fn is_pdm_project(cwd: &Path) -> bool {
    if ["pdm.lock", ".pdm.toml", "pdm.toml"]
        .iter()
        .any(|name| cwd.join(name).is_file())
    {
        return true;
    }
    let Ok(text) = read_regular_to_string(&cwd.join("pyproject.toml")).await else {
        return false;
    };
    text.parse::<toml_edit::DocumentMut>()
        .ok()
        .and_then(|doc| {
            let pdm = doc.get("tool")?.get("pdm")?.as_table_like()?;
            pdm.iter().any(|(key, _)| key != "build").then_some(())
        })
        .is_some()
}

/// The environment a Python interpreter path belongs to: a venv
/// (`<root>/bin/python…` or `<root>\Scripts\python.exe` with a
/// `<root>/pyvenv.cfg`), or a conda env (`conda-meta/` at `<root>`, whose
/// interpreter is `<root>/bin/python…` or `<root>\python.exe`). The path is
/// not resolved, since a venv's interpreter is a symlink to its base Python.
fn env_root_of_interpreter(python: &Path) -> Option<PathBuf> {
    let parent = python.parent()?;
    let grandparent = parent.parent();
    if let Some(root) = grandparent.filter(|root| root.join("pyvenv.cfg").is_file()) {
        return Some(root.to_path_buf());
    }
    grandparent
        .into_iter()
        .chain(std::iter::once(parent))
        .find(|root| root.join("conda-meta").is_dir())
        .map(Path::to_path_buf)
}

/// uv's `UV_PROJECT_ENVIRONMENT` for a uv project at `cwd`. Ambient in shells and
/// images, so it only counts for a project uv drives: one with `uv.lock`,
/// or a `pyproject.toml` that no other manager's lock or record claims.
async fn uv_project_environment_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<Vec<PathBuf>> {
    let env = var("UV_PROJECT_ENVIRONMENT").filter(|v| !v.trim().is_empty())?;
    let uv_project = cwd.join("uv.lock").is_file()
        || (cwd.join("pyproject.toml").is_file() && !claimed_by_non_uv_manager(cwd).await);
    if !uv_project {
        return None;
    }
    let found = find_site_packages_under(&cwd.join(env), "site-packages").await;
    (!found.is_empty()).then_some(found)
}

/// The env of a uv workspace member at `cwd` (a directory the nearest
/// `[tool.uv.workspace]` above lists; see
/// [`crate::utils::uv_workspace::governing_uv_workspace`]). `uv sync` /
/// `uv run` from a member install into the workspace root's environment,
/// never one beside the member, whatever lock or manager file the member
/// holds: `UV_PROJECT_ENVIRONMENT` taken against the root, else
/// `<root>/.venv`. An activated `VIRTUAL_ENV` that is neither is ignored,
/// as uv ignores it (with a warning) for project commands. `Some` with no
/// dirs means nothing is synced yet; `None` means `cwd` is not a member,
/// and the usual probes decide.
async fn uv_workspace_member_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<Vec<PathBuf>> {
    let root = crate::utils::uv_workspace::governing_uv_workspace(cwd).await?;
    let env = var("UV_PROJECT_ENVIRONMENT")
        .filter(|v| !v.trim().is_empty())
        .map_or_else(|| root.join(".venv"), |env| root.join(env));
    Some(find_site_packages_under(&env, "site-packages").await)
}

/// Whether a manager other than uv records or locks the project at `cwd`:
/// Poetry, PDM or Pipenv files, or a lockless Poetry (`[tool.poetry]`, read
/// by [`declares_tool_poetry`], so a plugin table such as
/// `[tool.poetry-dynamic-versioning]` does not count) or PDM project.
async fn claimed_by_non_uv_manager(cwd: &Path) -> bool {
    let other_lock = ["poetry.lock", "poetry.toml", "Pipfile", "Pipfile.lock"]
        .iter()
        .any(|marker| cwd.join(marker).exists());
    // uv.lock outranks PDM. A leftover PDM file must not disable
    // uv's protection against reading the interpreter on PATH.
    other_lock
        || pdm_drives_project(cwd).await
        || read_regular_to_string(&cwd.join("pyproject.toml"))
            .await
            .is_ok_and(|text| declares_tool_poetry(&text))
}

/// Whether only uv installs for `cwd`, so its env is only ever uv's own: a
/// `uv.lock` no other manager shares (uv syncs it into `./.venv` or
/// `UV_PROJECT_ENVIRONMENT`), or a directory whose only Python markers are
/// PEP 723 script locks (`*.py.lock`, whose envs live in uv's cache).
async fn uv_owns_project_env(cwd: &Path) -> bool {
    if claimed_by_non_uv_manager(cwd).await {
        return false;
    }
    if cwd.join("uv.lock").is_file() {
        return true;
    }
    let other_marker = [
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
    ]
    .iter()
    .any(|marker| cwd.join(marker).exists());
    let locks = crate::utils::python_lock::python_lock_paths(cwd).unwrap_or_default();
    !other_marker && !locks.is_empty() && locks.iter().all(|name| name.ends_with(".py.lock"))
}

/// Whether `cwd` is a Pipenv project: a `Pipfile` or a `Pipfile.lock`.
fn is_pipenv_project(cwd: &Path) -> bool {
    cwd.join("Pipfile").is_file() || cwd.join("Pipfile.lock").is_file()
}

/// Pipenv's `get_from_env(arg)` for a boolean setting: `PIPENV_<arg>`, else
/// the negated `PIPENV_NO_<arg>`. `Ok` for a value Pipenv's `env_to_bool`
/// understands (`1/true/yes/on`, `0/false/no/off`, any case), `Err` with the
/// raw text otherwise (Pipenv then keeps the string), `None` when unset.
fn pipenv_env_setting(
    var: &impl Fn(&str) -> Option<String>,
    arg: &str,
) -> Option<Result<bool, String>> {
    let parse = |value: String| match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(value),
    };
    if let Some(value) = var(&format!("PIPENV_{arg}")) {
        return Some(parse(value));
    }
    var(&format!("PIPENV_NO_{arg}")).map(|value| parse(value).map(|flag| !flag))
}

/// Whether Pipenv would take `VIRTUAL_ENV` as the project's venv: only when
/// `PIPENV_ACTIVE` is absent (any value counts) and
/// `bool(PIPENV_IGNORE_VIRTUALENVS)` is false. The same test in every Pipenv
/// from 2018.11 through 2026.8 (`Project.virtualenv_location`, later
/// `VenvLocator.location`).
fn pipenv_uses_virtual_env(var: &impl Fn(&str) -> Option<String>) -> bool {
    let ignore = match pipenv_env_setting(var, "IGNORE_VIRTUALENVS") {
        Some(Ok(flag)) => flag,
        Some(Err(text)) => !text.is_empty(),
        None => false,
    };
    var("PIPENV_ACTIVE").is_none() && !ignore
}

/// Whether every Pipenv puts the project's venv at `./.venv`: a
/// `PIPENV_VENV_IN_PROJECT` that is neither empty nor a "no" word. 2018.11
/// through 2020 read it as `bool(value)` and later releases parse it, so
/// only such a value means the same to all of them; only newer releases
/// read `PIPENV_NO_VENV_IN_PROJECT`, and only 2026.2+ the Pipfile key.
fn pipenv_in_project_for_every_version(var: &impl Fn(&str) -> Option<String>) -> bool {
    var("PIPENV_VENV_IN_PROJECT").is_some_and(|value| {
        !value.is_empty()
            && !matches!(
                value.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
    })
}

/// An explicit in-project choice for the Pipenv project at `cwd`, if any:
/// `PIPENV_VENV_IN_PROJECT` (or `PIPENV_NO_VENV_IN_PROJECT`) first, then
/// Pipenv 2026.2+'s Pipfile `[pipenv] venv_in_project`. A non-boolean,
/// non-empty variable counts as "yes", as `setting or <auto-detect>` did
/// through Pipenv 2026.1.
fn pipenv_venv_in_project(cwd: &Path, var: &impl Fn(&str) -> Option<String>) -> Option<bool> {
    match pipenv_env_setting(var, "VENV_IN_PROJECT") {
        Some(Ok(flag)) => return Some(flag),
        Some(Err(text)) if !text.is_empty() => return Some(true),
        _ => {}
    }
    // Non-blocking, regular-files-only read: a FIFO `Pipfile` (a lock alone
    // marks the project) must not wedge discovery.
    let text = read_regular_to_string_sync(&cwd.join("Pipfile")).ok()?;
    let doc = text.parse::<toml_edit::DocumentMut>().ok()?;
    let value = doc.get("pipenv")?.get("venv_in_project")?.as_value()?;
    // Python's `bool(value)` for the scalar shapes a Pipfile can hold.
    match value {
        toml_edit::Value::Boolean(flag) => Some(*flag.value()),
        toml_edit::Value::Integer(number) => Some(*number.value() != 0),
        toml_edit::Value::String(text) => Some(!text.value().is_empty()),
        _ => None,
    }
}

/// `site-packages` of the venv(s) Pipenv uses for the project at `cwd`
/// (`VenvLocator.get_location`, `VIRTUAL_ENV` aside), most likely first:
///
/// - No `./.venv` directory: Pipenv's own placement (a `.venv` file pointer
///   or `$WORKON_HOME/<name>-<hash>`, see
///   [`find_pipenv_virtualenv_site_packages`]). A truthy
///   `PIPENV_VENV_IN_PROJECT` with no `./.venv` means Pipenv has no venv
///   yet, so nothing. Any other "in project" (`PIPENV_NO_VENV_IN_PROJECT`,
///   the Pipfile key) is ignored by older releases, so Pipenv's own
///   placement is still returned (#842).
/// - A `./.venv` directory and an explicit "in project": `./.venv` only.
/// - A `./.venv` directory and an explicit "not in project": Pipenv
///   2023.11.14+ ignores `./.venv` and uses WORKON_HOME, but 2018.11
///   through 2023.10.24 use an existing `./.venv` directory whatever the
///   setting says (and only 2026.2+ reads the Pipfile key).
/// - A `./.venv` directory and nothing explicit: Pipenv up to 2026.1 uses
///   it, 2026.2+ prefers an existing WORKON_HOME venv.
///
/// In both of those cases the version is unknown without running Pipenv,
/// so both venvs are returned, WORKON_HOME first, and whichever one the
/// installed Pipenv uses gets patched.
///
/// Settings are resolved through concrete supported-generation views:
/// current dotenv settings, then process-only settings (older commands
/// cache placement before loading dotenv), then the 2018 and 2020 shell
/// profiles with cached Project settings. Only 2018 uses the older parser
/// and sets PIPENV_ACTIVE before its final placement lookup; 2020 uses
/// modern parsing but still caches IGNORE/IN_PROJECT. Only project-owned
/// environments from these views are
/// returned, with duplicates removed.
///
/// Never `./venv`: no Pipenv release uses it.
async fn pipenv_project_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let text = pipenv_dotenv(cwd, var);
    let dotenv = text
        .as_deref()
        .map(|text| parse_dotenv(text, var))
        .unwrap_or_default();
    let mut results = Vec::new();
    if !dotenv.is_empty() {
        let layered = |name: &str| {
            dotenv
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .or_else(|| var(name))
        };
        results = pipenv_settings_site_packages(cwd, &layered).await;
    }
    for site in pipenv_settings_site_packages(cwd, var).await {
        if !results.contains(&site) {
            results.push(site);
        }
    }
    // Cached generations used Python bool(string), including "0" as true.
    // The current profile above intentionally retains its newer flag parser.
    if var("PIPENV_DONT_LOAD_ENV").is_some_and(|value| !value.is_empty()) {
        return results;
    }
    if let Some(text) = text {
        let legacy = parse_pipenv_2018_dotenv(&text, var);
        if !legacy.is_empty() {
            for site in
                pipenv_cached_dotenv_site_packages(cwd, &legacy, var, PipenvCachedShell::V2018)
                    .await
            {
                if !results.contains(&site) {
                    results.push(site);
                }
            }
        }
    }
    if !dotenv.is_empty() {
        for site in
            pipenv_cached_dotenv_site_packages(cwd, &dotenv, var, PipenvCachedShell::V2020).await
        {
            if !results.contains(&site) {
                results.push(site);
            }
        }
    }
    results
}

/// The dotenv file configured when Pipenv starts: `PIPENV_DOTENV_LOCATION`
/// (relative to the project), else `<project>/.env`, unless
/// `bool(PIPENV_DONT_LOAD_ENV)`. Read it once for the supported parser and
/// settings-timing profiles; Pipenv commands load it at different points.
fn pipenv_dotenv(cwd: &Path, var: &impl Fn(&str) -> Option<String>) -> Option<String> {
    let dont_load = match var("PIPENV_DONT_LOAD_ENV") {
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            other => !other.is_empty(),
        },
        None => false,
    };
    if dont_load {
        return None;
    }
    let path = match var("PIPENV_DOTENV_LOCATION").filter(|v| !v.is_empty()) {
        Some(location) => cwd.join(location),
        None => cwd.join(".env"),
    };
    // Regular files only, non-blocking: a FIFO `.env` must not wedge
    // discovery.
    read_regular_to_string_sync(&path).ok()
}

/// python-dotenv bindings are a stream, not independent lines: quoted
/// values may contain newlines and setting-like text. File reads normalize
/// CRLF/CR like Python's text mode. Every quoted/unquoted value is then
/// interpolated against preceding bindings before process variables.
fn parse_dotenv(text: &str, var: &impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut rest = normalized.as_str();
    let mut values: Vec<(String, Option<String>)> = Vec::new();
    while !rest.is_empty() {
        let binding = match dotenv_binding(&mut rest) {
            Ok(binding) => binding,
            Err(()) => {
                // Native parser recovery discards the remaining physical
                // line at the failure, not the next valid binding.
                rest = rest.split_once('\n').map_or("", |(_, tail)| tail);
                continue;
            }
        };
        let Some((key, value)) = binding else {
            continue;
        };
        let value = value.map(|value| {
            let lookup = |name: &str| match values.iter().find(|(key, _)| key == name) {
                // A valueless binding shadows the environment during
                // interpolation, but is not exported after resolution.
                Some((_, value)) => Some(value.clone().unwrap_or_default()),
                None => var(name),
            };
            dotenv_interpolate(&value, &lookup)
        });
        if let Some((_, previous)) = values.iter_mut().find(|(name, _)| name == key) {
            *previous = value;
        } else {
            values.push((key.to_string(), value));
        }
    }
    // Last binding wins even when it has no value: native load_dotenv
    // first builds its mapping, then exports only its non-None entries.
    values
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .collect()
}

fn dotenv_whitespace(c: char) -> bool {
    // Python's str.isspace additionally recognizes these separators.
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn dotenv_inline_whitespace(c: char) -> bool {
    c != '\n' && c != '\r' && dotenv_whitespace(c)
}

/// Consume one native python-dotenv binding. Failure keeps the cursor at
/// the token that did not parse, matching its line-recovery semantics.
fn dotenv_binding<'a>(rest: &mut &'a str) -> Result<Option<(&'a str, Option<String>)>, ()> {
    *rest = rest.trim_start_matches(dotenv_whitespace);
    if rest.is_empty() {
        return Ok(None);
    }
    if let Some(after) = rest.strip_prefix("export") {
        if after.chars().next().is_some_and(dotenv_inline_whitespace) {
            *rest = after.trim_start_matches(dotenv_inline_whitespace);
        }
    }
    let key = if rest.starts_with('#') {
        None
    } else if let Some(after) = rest.strip_prefix('\'') {
        let end = after.find('\'').filter(|end| *end > 0).ok_or(())?;
        let key = &after[..end];
        *rest = &after[end + 1..];
        Some(key)
    } else {
        let end = rest
            .find(|c| c == '=' || c == '#' || dotenv_whitespace(c))
            .unwrap_or(rest.len());
        if end == 0 {
            return Err(());
        }
        let key = &rest[..end];
        *rest = &rest[end..];
        Some(key)
    };
    *rest = rest.trim_start_matches(dotenv_inline_whitespace);
    let value = if let Some(after) = rest.strip_prefix('=') {
        *rest = after.trim_start_matches(dotenv_inline_whitespace);
        Some(dotenv_value(rest)?)
    } else {
        None
    };
    *rest = rest.trim_start_matches(dotenv_inline_whitespace);
    if rest.starts_with('#') {
        *rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
    }
    *rest = rest.trim_start_matches(dotenv_inline_whitespace);
    if let Some(after) = rest.strip_prefix('\n') {
        *rest = after;
    } else if !rest.is_empty() {
        return Err(());
    }
    Ok(key.map(|key| (key, value)))
}

fn dotenv_value(rest: &mut &str) -> Result<String, ()> {
    static SINGLE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\A'((?:\\'|[^'])*)'").unwrap());
    static DOUBLE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#"\A"((?:\\"|[^"])*)""#).unwrap());
    let quote = rest.chars().next();
    if matches!(quote, Some('\'' | '"')) {
        let parser = if quote == Some('\'') {
            &*SINGLE
        } else {
            &*DOUBLE
        };
        let captures = parser.captures(rest).ok_or(())?;
        let body = captures.get(1).unwrap().as_str();
        let value = dotenv_decode_escapes(body, quote.unwrap());
        *rest = &rest[captures.get(0).unwrap().end()..];
        return Ok(value);
    }
    let end = rest.find('\n').unwrap_or(rest.len());
    let line = &rest[..end];
    *rest = &rest[end..];
    let comment = line
        .char_indices()
        .find_map(|(index, c)| {
            (c == '#'
                && line[..index]
                    .chars()
                    .next_back()
                    .is_some_and(dotenv_whitespace))
            .then_some(index)
        })
        .unwrap_or(line.len());
    Ok(line[..comment]
        .trim_end_matches(dotenv_whitespace)
        .to_string())
}

/// Decode only python-dotenv's escape set after the complete quoted body
/// was parsed. Unknown escapes stay literal, including Windows paths.
fn dotenv_decode_escapes(body: &str, quote: char) -> String {
    let mut value = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            value.push(c);
            continue;
        }
        let decoded = match (quote, chars.peek()) {
            (_, Some('\\')) => Some('\\'),
            (_, Some('\'')) => Some('\''),
            ('"', Some('"')) => Some('"'),
            ('"', Some('a')) => Some('\u{7}'),
            ('"', Some('b')) => Some('\u{8}'),
            ('"', Some('f')) => Some('\u{c}'),
            ('"', Some('n')) => Some('\n'),
            ('"', Some('r')) => Some('\r'),
            ('"', Some('t')) => Some('\t'),
            ('"', Some('v')) => Some('\u{b}'),
            _ => None,
        };
        match decoded {
            Some(decoded) => {
                chars.next();
                value.push(decoded);
            }
            None => value.push('\\'),
        }
    }
    value
}

/// python-dotenv's variable grammar. Unsupported `${NAME:...}` and bare
/// `$NAME` stay literal; defaults and expansions are not recursive.
fn dotenv_interpolate(value: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    static VARIABLES: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{([^}:]*)(?::-([^}]*))?\}").unwrap());
    let mut out = String::new();
    let mut end = 0;
    for captures in VARIABLES.captures_iter(value) {
        let whole = captures.get(0).unwrap();
        out.push_str(&value[end..whole.start()]);
        match lookup(captures.get(1).unwrap().as_str()) {
            Some(found) => out.push_str(&found),
            None => out.push_str(captures.get(2).map_or("", |default| default.as_str())),
        }
        end = whole.end();
    }
    out.push_str(&value[end..]);
    out
}

/// Pipenv 2018's shell loads dotenv before resolving its location, while
/// --venv/run may already have cached it. Its parser resolves the complete
/// final mapping in insertion order, with process variables taking priority.
/// This is one concrete legacy view, not arbitrary combinations of settings.
fn parse_pipenv_2018_dotenv(
    text: &str,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    static VARIABLES: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{([^}]*)\}").unwrap());
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut values: Vec<(String, String)> = Vec::new();
    for line in normalized.split('\n') {
        let line = line.trim_matches(dotenv_whitespace);
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key
            .strip_prefix("export ")
            .unwrap_or(key)
            .trim_matches(dotenv_whitespace);
        if key.is_empty() {
            continue;
        }
        let value = value.trim_matches(dotenv_whitespace);
        let quote = value.chars().next();
        let value = if matches!(quote, Some('\'' | '"')) && quote == value.chars().next_back() {
            // Legacy parse_line encodes unicode-escape first, then decodes
            // matching quotes: the inner text (including escapes) survives.
            value
                .get(1..value.len().saturating_sub(1))
                .unwrap_or("")
                .to_string()
        } else {
            pipenv_2018_unquoted_value(value)
        };
        if let Some((_, previous)) = values.iter_mut().find(|(name, _)| name == key) {
            *previous = value;
        } else {
            values.push((key.to_string(), value));
        }
    }
    for index in 0..values.len() {
        let raw = values[index].1.clone();
        let mut resolved = String::new();
        let mut end = 0;
        for captures in VARIABLES.captures_iter(&raw) {
            let whole = captures.get(0).unwrap();
            let name = captures.get(1).unwrap().as_str();
            resolved.push_str(&raw[end..whole.start()]);
            if let Some(value) = var(name).or_else(|| {
                values
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
            }) {
                resolved.push_str(&value);
            }
            end = whole.end();
        }
        resolved.push_str(&raw[end..]);
        values[index].1 = resolved;
    }
    values
}

/// The legacy parser leaves unicode-escape encoding on unquoted values.
/// Matching quoted values bypass this conversion above.
fn pipenv_2018_unquoted_value(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            ' '..='~' => out.push(c),
            c if (c as u32) <= 0xff => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if (c as u32) <= 0xffff => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
        }
    }
    out
}

/// Two native shell timing profiles: both cache Project settings before
/// dotenv; 2018 marks itself active before final placement, while 2020
/// reads the active prefix first. Later releases reinitialize settings.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PipenvCachedShell {
    V2018,
    V2020,
}

async fn pipenv_cached_dotenv_site_packages(
    cwd: &Path,
    dotenv: &[(String, String)],
    var: &impl Fn(&str) -> Option<String>,
    shell: PipenvCachedShell,
) -> Vec<PathBuf> {
    let layered = |name: &str| {
        dotenv
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .or_else(|| var(name))
    };
    // 2020's Project cached IGNORE before dotenv, but reads ACTIVE and
    // VIRTUAL_ENV dynamically. In 2018 do_shell has already set ACTIVE,
    // so an activated prefix cannot replace the final placement.
    if shell == PipenvCachedShell::V2020
        && layered("PIPENV_ACTIVE").is_none()
        && var("PIPENV_IGNORE_VIRTUALENVS").is_none_or(|value| value.is_empty())
    {
        if let Some(prefix) = layered("VIRTUAL_ENV").filter(|prefix| !prefix.is_empty()) {
            let found = find_site_packages_under(&cwd.join(prefix), "site-packages").await;
            if !found.is_empty() {
                return found;
            }
        }
    }
    let dot_venv = cwd.join(".venv");
    // An existing directory always wins in this generation; the cached
    // flag only selects a missing in-project env. A .venv file still wins
    // over that flag and is resolved by the shared placement helper.
    if dot_venv.is_dir()
        || (!dot_venv.exists()
            && var("PIPENV_VENV_IN_PROJECT").is_some_and(|value| !value.is_empty()))
    {
        return find_site_packages_under(&dot_venv, "site-packages").await;
    }
    let workon_home = pipenv_workon_home(&layered).map(|home| cwd.join(home));
    let identity = |name: &str| match name {
        // Project imported PIPFILE before dotenv; custom names did not
        // exist yet. Path interpolation itself still sees the full overlay.
        "PIPENV_PIPFILE" => var(name),
        "PIPENV_CUSTOM_VENV_NAME" => None,
        _ => layered(name),
    };
    find_pipenv_virtualenv_site_packages_at(cwd, workon_home.as_deref(), &identity).await
}

/// [`pipenv_project_site_packages`] for one settings view.
async fn pipenv_settings_site_packages(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    if pipenv_uses_virtual_env(var) {
        if let Some(prefix) = var("VIRTUAL_ENV").filter(|prefix| !prefix.is_empty()) {
            // Pipenv evaluates a relative active prefix from the project,
            // which can differ from this process's cwd (`--cwd`).
            let found = find_site_packages_under(&cwd.join(prefix), "site-packages").await;
            if !found.is_empty() {
                return found;
            }
        }
    }
    let in_project = pipenv_venv_in_project(cwd, var);
    let dot_venv = cwd.join(".venv");
    if !dot_venv.is_dir() {
        // "No venv yet" only when every Pipenv agrees on `./.venv`: the
        // Pipfile key alone leaves 2018.11 through 2026.1 on WORKON_HOME
        // (#842).
        if !dot_venv.exists() && pipenv_in_project_for_every_version(var) {
            return Vec::new();
        }
        return find_pipenv_virtualenv_site_packages_with(cwd, var).await;
    }
    let in_tree = find_site_packages_under(&dot_venv, "site-packages").await;
    if in_project == Some(true) {
        return in_tree;
    }
    let mut results = find_pipenv_virtualenv_site_packages_with(cwd, var).await;
    results.extend(in_tree);
    results
}

/// Poetry's `virtualenvs.*` settings that decide where a project's virtualenv
/// lives. Precedence mirrors Poetry's: `POETRY_VIRTUALENVS_*` environment
/// variables, then the project-local `poetry.toml`, then the user
/// `config.toml`, then the defaults.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PoetryVirtualenvConfig {
    /// `virtualenvs.create` — `false` means Poetry installs into the
    /// interpreter it runs under (a container's system Python), which the
    /// project-marker global fallback already covers.
    create: Option<bool>,
    /// `virtualenvs.in-project` — `true` means `./.venv` once it exists;
    /// until then Poetry keeps using its out-of-tree env.
    in_project: Option<bool>,
    /// `virtualenvs.path` — may carry `{key}` placeholders (see
    /// [`poetry_process`]) and a leading `~`.
    path: Option<String>,
    /// `cache-dir` — the parent of the default `virtualenvs` root. Goes
    /// through the same placeholder processing as `path`.
    cache_dir: Option<String>,
    /// `data-dir` (defaulted since Poetry 2.1) — what `{data-dir}` expands to; see
    /// [`poetry_default_data_dirs`].
    data_dir: Option<String>,
}

impl PoetryVirtualenvConfig {
    /// Layer `other` (lower precedence) under `self`: only unset keys take
    /// the lower layer's value.
    fn or(mut self, other: PoetryVirtualenvConfig) -> Self {
        self.create = self.create.or(other.create);
        self.in_project = self.in_project.or(other.in_project);
        self.path = self.path.or(other.path);
        self.cache_dir = self.cache_dir.or(other.cache_dir);
        self.data_dir = self.data_dir.or(other.data_dir);
        self
    }

    fn from_env(var: impl Fn(&str) -> Option<String>) -> Self {
        let flag = |name: &str| {
            var(name).map(|v| {
                let v = v.trim().to_ascii_lowercase();
                matches!(v.as_str(), "1" | "true" | "yes" | "on")
            })
        };
        Self {
            create: flag("POETRY_VIRTUALENVS_CREATE"),
            in_project: flag("POETRY_VIRTUALENVS_IN_PROJECT"),
            path: var("POETRY_VIRTUALENVS_PATH").filter(|v| !v.trim().is_empty()),
            cache_dir: var("POETRY_CACHE_DIR").filter(|v| !v.trim().is_empty()),
            data_dir: var("POETRY_DATA_DIR").filter(|v| !v.trim().is_empty()),
        }
    }

    /// `[virtualenvs]` (poetry.toml / config.toml) and the top-level
    /// `cache-dir` key. A file that does not parse contributes nothing.
    fn from_toml(text: &str) -> Self {
        let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
            return Self::default();
        };
        let venvs = doc
            .get("virtualenvs")
            .and_then(toml_edit::Item::as_table_like);
        let get_bool = |key: &str| {
            venvs.and_then(|t| t.get(key)).and_then(|item| {
                item.as_bool().or_else(|| {
                    item.as_str().map(|s| {
                        matches!(
                            s.trim().to_ascii_lowercase().as_str(),
                            "1" | "true" | "yes" | "on"
                        )
                    })
                })
            })
        };
        Self {
            create: get_bool("create"),
            in_project: get_bool("in-project"),
            path: venvs
                .and_then(|t| t.get("path"))
                .and_then(toml_edit::Item::as_str)
                .map(str::to_string),
            cache_dir: doc
                .get("cache-dir")
                .and_then(toml_edit::Item::as_str)
                .map(str::to_string),
            data_dir: doc
                .get("data-dir")
                .and_then(toml_edit::Item::as_str)
                .map(str::to_string),
        }
    }
}

/// The user-level Poetry config file, per Poetry's own lookup:
/// `$POETRY_CONFIG_DIR/config.toml`, else the platform config dir
/// (`~/Library/Application Support/pypoetry` on macOS, `$XDG_CONFIG_HOME` or
/// `~/.config` + `/pypoetry` elsewhere on unix, `%APPDATA%\pypoetry` on
/// Windows).
fn poetry_user_config_path(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(dir) = var("POETRY_CONFIG_DIR").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(dir).join("config.toml"));
    }
    let home = env_home(var);
    let dir = if cfg!(windows) {
        var("APPDATA")
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join("AppData").join("Roaming")))?
            .join("pypoetry")
    } else if cfg!(target_os = "macos") {
        home?
            .join("Library")
            .join("Application Support")
            .join("pypoetry")
    } else {
        var("XDG_CONFIG_HOME")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join(".config")))?
            .join("pypoetry")
    };
    Some(dir.join("config.toml"))
}

/// Poetry's default `cache-dir`: `~/Library/Caches/pypoetry` (macOS),
/// `$XDG_CACHE_HOME`/`~/.cache` + `/pypoetry` (other unix),
/// `%LOCALAPPDATA%\pypoetry\Cache` (Windows).
fn poetry_default_cache_dir(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let home = env_home(var);
    if cfg!(windows) {
        Some(
            var("LOCALAPPDATA")
                .map(PathBuf::from)
                .or_else(|| home.map(|h| h.join("AppData").join("Local")))?
                .join("pypoetry")
                .join("Cache"),
        )
    } else if cfg!(target_os = "macos") {
        Some(home?.join("Library").join("Caches").join("pypoetry"))
    } else {
        Some(
            var("XDG_CACHE_HOME")
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| home.map(|h| h.join(".cache")))?
                .join("pypoetry"),
        )
    }
}

/// Poetry's virtualenv directory name for a project, minus the `-py<X.Y>`
/// suffix — `EnvManager.generate_env_name(name, cwd)`, unchanged from Poetry
/// 1.0 through 2.x: the lowercased project name with shell-hostile characters
/// replaced by `_` and truncated to 42 chars, a dash, then the first 8 chars
/// of the URL-safe base64 sha256 of `os.path.normcase(os.path.realpath(cwd))`.
/// `realpath` is resolved by the caller (`normalized_cwd` is the already
/// canonical path) so the pure function stays testable with fixed vectors.
fn poetry_env_name_prefix(project_name: &str, normalized_cwd: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    let lowered = project_name.to_lowercase();
    let sanitized: String = lowered
        .chars()
        .map(|c| {
            if matches!(
                c,
                ' ' | '$' | '`' | '!' | '*' | '@' | '"' | '\\' | '\r' | '\n' | '\t'
            ) {
                '_'
            } else {
                c
            }
        })
        .take(42)
        .collect();
    let digest = Sha256::digest(normalized_cwd.as_bytes());
    let hash = base64::engine::general_purpose::URL_SAFE.encode(digest);
    format!("{sanitized}-{}", &hash[..8])
}

/// `os.path.normcase(os.path.realpath(cwd))` as Poetry hashes it: symlinks
/// resolved; on Windows see [`windows_normcase`], elsewhere unchanged.
fn poetry_normalized_cwd(cwd: &Path) -> String {
    let real = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let text = real.to_string_lossy().into_owned();
    if cfg!(windows) {
        windows_normcase(&text)
    } else {
        text
    }
}

/// Python's Windows `normcase(realpath(p))` for a path Rust canonicalized:
/// `realpath` drops the verbatim `\\?\` prefix that `std::fs::canonicalize`
/// adds (`\\?\UNC\server` becomes `\\server`), and `normcase` lowercases
/// and turns `/` into `\`. Hashing the verbatim form made every Windows
/// env-name hash miss.
fn windows_normcase(text: &str) -> String {
    strip_windows_verbatim_prefix(text)
        .replace('/', "\\")
        .to_lowercase()
}

/// `\\?\C:\x` -> `C:\x`, `\\?\UNC\srv\share` -> `\\srv\share`; anything
/// else unchanged.
fn strip_windows_verbatim_prefix(text: &str) -> String {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text.to_string()
    }
}

/// The project names Poetry may have derived the virtualenv name from, in
/// the order Poetry picks them. poetry-core 2.x takes `[project] name`, then
/// `[tool.poetry] name`, then `"non-package-mode"`. poetry-core 1.9 (Poetry
/// 1.8) ignores `[project]` and takes `[tool.poetry] name`, then
/// `"non-package-mode"`. Poetry canonicalizes the name (PEP 503); the raw
/// spelling follows each canonical one so a venv made before that
/// normalization still matches. Empty only when the file does not parse.
fn poetry_project_names(pyproject: &str) -> Vec<String> {
    let Ok(doc) = pyproject.parse::<toml_edit::DocumentMut>() else {
        return Vec::new();
    };
    let project_name = doc
        .get("project")
        .and_then(|p| p.get("name"))
        .and_then(toml_edit::Item::as_str);
    let poetry_name = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("name"))
        .and_then(toml_edit::Item::as_str);
    let mut names: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        for name in [canonicalize_pypi_name(raw), raw.to_string()] {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    };
    project_name.into_iter().for_each(&mut push);
    match poetry_name {
        Some(name) => push(name),
        // Poetry 2 with no name at all, or Poetry 1.8 with only a
        // `[project] name`, both fall back to this placeholder.
        None => push("non-package-mode"),
    }
    names
}

/// The current model's path, for pure configuration tests. Discovery
/// considers every compatible placement instead of guessing the version
/// from the existence of a parent directory.
#[cfg(test)]
fn poetry_virtualenvs_root(
    cwd: &Path,
    config: &PoetryVirtualenvConfig,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    if config.create == Some(false) {
        return None;
    }
    poetry_virtualenvs_paths(cwd, config, var)
        .into_iter()
        .next()
}

/// Possible `Config.virtualenvs_path` values, most recent model first.
/// Older Poetry lacks the default data-dir setting, and older macOS
/// platformdirs ignores XDG_DATA_HOME. None of these roots wins merely
/// because a different project created its parent directory.
fn poetry_virtualenvs_paths(
    cwd: &Path,
    config: &PoetryVirtualenvConfig,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let defaults = poetry_default_data_dirs(var);
    let mut candidates = Vec::new();
    for generation in [
        PoetryPlaceholders::Current,
        PoetryPlaceholders::NoDataDir,
        PoetryPlaceholders::Poetry11,
    ] {
        for data_dir in &defaults {
            if let Some(path) =
                poetry_virtualenvs_path_for(cwd, config, data_dir.as_deref(), generation, var)
            {
                if !candidates.contains(&path) {
                    candidates.push(path);
                }
            }
        }
    }
    candidates
}

/// Resolve only referenced settings. In particular an unused cyclic
/// data-dir must not invalidate an explicit virtualenvs.path. There are
/// only two supported keys; detecting a repeated key bounds recursion.
struct PoetryPathResolver<'a, F> {
    config: &'a PoetryVirtualenvConfig,
    default_data: Option<&'a Path>,
    generation: PoetryPlaceholders,
    var: &'a F,
    resolving: Vec<&'static str>,
}

impl<F: Fn(&str) -> Option<String>> PoetryPathResolver<'_, F> {
    fn process(&mut self, value: &str) -> Option<String> {
        let mut invalid = false;
        let generation = self.generation;
        let result = poetry_process(value, generation, |key| match self.resolve(key) {
            Ok(value) => value,
            Err(()) => {
                invalid = true;
                None
            }
        });
        (!invalid).then_some(result)
    }

    fn resolve(&mut self, key: &str) -> Result<Option<String>, ()> {
        let (key, raw) = match key {
            "cache-dir" => (
                "cache-dir",
                self.config.cache_dir.clone().or_else(|| {
                    poetry_default_cache_dir(self.var).map(|p| p.to_string_lossy().into_owned())
                }),
            ),
            "data-dir" => (
                "data-dir",
                self.config.data_dir.clone().or_else(|| {
                    // Explicit file/env keys work in older Poetry too; only
                    // the default setting was introduced in Poetry 2.1.
                    (self.generation == PoetryPlaceholders::Current)
                        .then(|| self.default_data.map(|p| p.to_string_lossy().into_owned()))
                        .flatten()
                }),
            ),
            _ => return Ok(None),
        };
        let Some(raw) = raw else {
            // A cache-dir exists in every supported generation. Without
            // its home/default we cannot infer a literal relative path.
            return if key == "cache-dir" {
                Err(())
            } else {
                Ok(None)
            };
        };
        if self.resolving.contains(&key) {
            return Err(());
        }
        self.resolving.push(key);
        let result = self.process(&raw).map(Some).ok_or(());
        self.resolving.pop();
        result
    }
}

fn poetry_virtualenvs_path_for(
    cwd: &Path,
    config: &PoetryVirtualenvConfig,
    data_dir: Option<&Path>,
    generation: PoetryPlaceholders,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    let mut resolver = PoetryPathResolver {
        config,
        default_data: data_dir,
        generation,
        var,
        resolving: Vec::new(),
    };
    let template = config.path.as_deref().unwrap_or("{cache-dir}/virtualenvs");
    let processed = resolver.process(template)?;
    let path = expand_home(&processed, var);
    Some(if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    })
}

/// How a Poetry generation treats `{key}` placeholders in a config value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoetryPlaceholders {
    /// Poetry >= 2.1: `{cache-dir}` and `{data-dir}` resolve, any other
    /// `{key}` is kept literally.
    Current,
    /// Poetry 1.2 - 2.0: no default `data-dir` setting; an explicit
    /// file/environment value still resolves like any configured key.
    NoDataDir,
    /// Poetry 1.1: an unknown `{key}` is replaced with nothing.
    Poetry11,
}

/// Poetry's `Config.process()`: every `{key}` (non-greedy, as in
/// `re.sub(r"{(.+?)}", ...)`) is replaced with the value `resolve` gives
/// for that config key. A key with no value is kept as-is, except on
/// Poetry 1.1, which drops it. Poetry has no `{project-dir}` key (#608).
fn poetry_process(
    value: &str,
    generation: PoetryPlaceholders,
    mut resolve: impl FnMut(&str) -> Option<String>,
) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        // `.+?` needs at least one character before the closing brace.
        let close = after
            .char_indices()
            .skip(1)
            .find(|&(_, c)| c == '}')
            .map(|(i, _)| i);
        let Some(close) = close else {
            break;
        };
        out.push_str(&rest[..open]);
        let key = &after[..close];
        match resolve(key) {
            Some(resolved) => out.push_str(&resolved),
            None if generation == PoetryPlaceholders::Poetry11 => {}
            None => {
                out.push('{');
                out.push_str(key);
                out.push('}');
            }
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// Config defaults differ from the installer: current macOS
/// platformdirs honors XDG_DATA_HOME, but older supported releases use
/// Library/Application Support. Keep both until project evidence resolves
/// placement; POETRY_HOME overrides either dependency generation.
fn poetry_default_data_dirs(var: &impl Fn(&str) -> Option<String>) -> Vec<Option<PathBuf>> {
    let installer = poetry_installer_data_dir(var);
    let mut dirs = Vec::new();
    if cfg!(target_os = "macos") && var("POETRY_HOME").is_none_or(|v| v.trim().is_empty()) {
        if let Some(xdg) = var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            dirs.push(Some(xdg.join("pypoetry")));
        }
    }
    if !dirs.contains(&installer) {
        dirs.push(installer);
    }
    dirs
}

/// The official installer's data directory: POETRY_HOME, otherwise its
/// platform default. On macOS the installer itself uses Library even
/// when Poetry's platformdirs dependency honors XDG_DATA_HOME.
fn poetry_installer_data_dir(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(home) = var("POETRY_HOME").filter(|v| !v.trim().is_empty()) {
        return Some(expand_home(&home, var));
    }
    let home = env_home(var);
    let base = if cfg!(windows) {
        var("APPDATA")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join("AppData").join("Roaming")))?
    } else if cfg!(target_os = "macos") {
        home?.join("Library").join("Application Support")
    } else {
        var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home.map(|h| h.join(".local").join("share")))?
    };
    Some(base.join("pypoetry"))
}

fn expand_home(raw: &str, var: &impl Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = env_home(var) {
            return home.join(rest);
        }
    }
    if raw == "~" {
        if let Some(home) = env_home(var) {
            return home;
        }
    }
    PathBuf::from(raw)
}

/// `HOME`, then `USERPROFILE`, from an injected environment, under the
/// shared rule ([`crate::utils::fs::home_from_env`]): an empty or relative
/// value is no home, so the pdm/poetry probes never resolve against the
/// working directory.
fn env_home(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    crate::utils::fs::home_from_env(|k| var(k).map(Into::into))
}

/// `site-packages` of every virtualenv Poetry created for the project at
/// `cwd` under its `virtualenvs.path` (`<name>-<hash>-py<X.Y>`; one per
/// interpreter minor the user ran `poetry env use` with). Empty for
/// non-Poetry projects and whenever Poetry's configuration says the
/// virtualenv is in-project, disabled, or unresolvable. Read-only: nothing is
/// executed, no `poetry` binary is needed.
pub async fn find_poetry_virtualenv_site_packages(cwd: &Path) -> Vec<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    match load_poetry_project(cwd, &var).await {
        Some(project) => poetry_virtualenv_site_packages(&project).await,
        None => Vec::new(),
    }
}

/// One compatible placement, with its activation record kept in the
/// same root. Version-dependent roots must never share an activated minor.
struct PoetryPlacement {
    root: PathBuf,
    activated: Option<String>,
    env_names: Vec<String>,
}

struct PoetryProject {
    config: PoetryVirtualenvConfig,
    placements: Vec<PoetryPlacement>,
}

impl PoetryProject {
    /// An existing `./.venv` wins unless `in-project` is explicitly false.
    /// Setting it true with no directory still allows an out-of-tree env.
    fn in_project_venv_exists(&self, cwd: &Path) -> bool {
        self.config.in_project != Some(false) && cwd.join(".venv").is_dir()
    }
}

/// EnvManager.get takes VIRTUAL_ENV, then a non-base CONDA_PREFIX, only
/// when the project has no `poetry env use` record. A record in any
/// placement counts: with `{data-dir}` the placeholder generations give
/// several roots, and the record lives only in the one the installed
/// Poetry uses (#866).
fn poetry_active_prefix(
    project: &PoetryProject,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if project.placements.iter().any(|p| p.activated.is_some()) {
        return None;
    }
    let prefix = var("VIRTUAL_ENV").or_else(|| var("CONDA_PREFIX"))?;
    (var("CONDA_DEFAULT_ENV").as_deref() != Some("base")).then_some(prefix)
}

/// Read this root's first matching `[<name>-<hash>] minor = "X.Y"`
/// record. An activation must never borrow a minor from another root.
async fn poetry_activated_env(cwd: &Path, names: &[String], root: &Path) -> Option<String> {
    let text = read_regular_to_string(&root.join("envs.toml")).await.ok()?;
    let doc = text.parse::<toml_edit::DocumentMut>().ok()?;
    let normalized = poetry_normalized_cwd(cwd);
    names.iter().find_map(|name| {
        let base = poetry_env_name_prefix(name, &normalized);
        let minor = doc.get(&base)?.get("minor")?.as_str()?.trim().to_string();
        (!minor.is_empty()).then(|| format!("{base}-py{minor}"))
    })
}

/// `None` for a non-Poetry project or unreadable/unparseable pyproject.
async fn load_poetry_project(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Option<PoetryProject> {
    let has = |leaf: &str| cwd.join(leaf).is_file();
    let pyproject = read_regular_to_string(&cwd.join("pyproject.toml"))
        .await
        .ok()?;
    let poetry_project =
        has("poetry.lock") || has("poetry.toml") || declares_tool_poetry(&pyproject);
    if !poetry_project {
        return None;
    }
    let names = poetry_project_names(&pyproject);
    if names.is_empty() {
        return None;
    }
    let local = match read_regular_to_string(&cwd.join("poetry.toml")).await {
        Ok(text) => PoetryVirtualenvConfig::from_toml(&text),
        Err(_) => PoetryVirtualenvConfig::default(),
    };
    let user = match poetry_user_config_path(var) {
        Some(path) => match read_regular_to_string(&path).await {
            Ok(text) => PoetryVirtualenvConfig::from_toml(&text),
            Err(_) => PoetryVirtualenvConfig::default(),
        },
        None => PoetryVirtualenvConfig::default(),
    };
    let config = PoetryVirtualenvConfig::from_env(var).or(local).or(user);
    let mut placements = Vec::new();
    for root in poetry_virtualenvs_paths(cwd, &config, var) {
        let activated = poetry_activated_env(cwd, &names, &root).await;
        let env_names = match &activated {
            Some(name) => vec![name.clone()],
            None => poetry_env_names(cwd, &names, &root).await,
        };
        // A missing root may still use the active shell in that Poetry
        // generation. Keep its precedence independent of another root's
        // activation, but only enumerate envs owned by this project.
        placements.push(PoetryPlacement {
            root,
            activated,
            env_names,
        });
    }
    Some(PoetryProject { config, placements })
}

/// Whether a pyproject.toml has a `[tool.poetry]` table (or a subtable of
/// it). A plugin table such as `[tool.poetry-dynamic-versioning]` alone
/// does not make a project Poetry's.
fn declares_tool_poetry(pyproject: &str) -> bool {
    pyproject
        .parse::<toml_edit::DocumentMut>()
        .ok()
        .and_then(|doc| doc.get("tool")?.get("poetry").map(|_| ()))
        .is_some()
}

/// Matching environment directories for the first project-name spelling
/// present in one root, preserving Poetry's existing name precedence.
async fn poetry_env_names(cwd: &Path, names: &[String], root: &Path) -> Vec<String> {
    let Ok(mut entries) = tokio::fs::read_dir(root).await else {
        return Vec::new();
    };
    let mut dir_names = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        if crate::utils::fs::entry_is_dir(&entry).await {
            if let Some(name) = entry.file_name().to_str() {
                dir_names.push(name.to_string());
            }
        }
    }
    let normalized = poetry_normalized_cwd(cwd);
    let mut matched = names
        .iter()
        .map(|name| format!("{}-py", poetry_env_name_prefix(name, &normalized)))
        .map(|prefix| {
            dir_names
                .iter()
                .filter(|name| name.starts_with(&prefix))
                .cloned()
                .collect::<Vec<_>>()
        })
        .find(|found| !found.is_empty())
        .unwrap_or_default();
    matched.sort();
    matched
}

async fn poetry_placement_site_packages(placement: &PoetryPlacement) -> Vec<PathBuf> {
    let mut results = Vec::new();
    for name in &placement.env_names {
        results.extend(find_site_packages_under(&placement.root.join(name), "site-packages").await);
    }
    results
}

async fn poetry_virtualenv_site_packages(project: &PoetryProject) -> Vec<PathBuf> {
    if project.config.create == Some(false) {
        return Vec::new();
    }
    let mut results = Vec::new();
    for placement in &project.placements {
        for path in poetry_placement_site_packages(placement).await {
            if !results.contains(&path) {
                results.push(path);
            }
        }
    }
    results
}

/// The env EnvManager.get picks for the project, as `site-packages`
/// directories: the active shell env unless a `poetry env use` record
/// exists, else an existing in-project `./.venv`, else (unless
/// `virtualenvs.create = false`, which means the system env) the project's
/// envs in every compatible placement. Empty means no env Poetry would
/// use exists yet, or the system env; the caller decides which with
/// [`poetry_owns_project_env`].
async fn poetry_project_site_packages(
    cwd: &Path,
    project: &PoetryProject,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    if let Some(active) = poetry_active_prefix(project, var) {
        let found = find_site_packages_under(Path::new(&active), "site-packages").await;
        if !found.is_empty() {
            return found;
        }
    }
    if project.in_project_venv_exists(cwd) {
        let mut found = find_site_packages_under(&cwd.join(".venv"), "site-packages").await;
        // Keep the existing local inventory when Poetry selects its
        // in-project env. A healthy .venv must not hide stale bytes in a
        // sibling venv from hosted verification/VEX.
        found.extend(find_site_packages_under(&cwd.join("venv"), "site-packages").await);
        return found;
    }
    poetry_virtualenv_site_packages(project).await
}

/// Whether only Poetry's own env can hold the project at `cwd`: a Poetry
/// project whose `virtualenvs.create` is not `false`. With none created
/// yet nothing is installed for it, and its lock-only packages come from
/// `poetry.lock`; the OS Python is never its env (#1023).
async fn poetry_owns_project_env(cwd: &Path, var: &impl Fn(&str) -> Option<String>) -> bool {
    load_poetry_project(cwd, var)
        .await
        .is_some_and(|project| project.config.create != Some(false))
}

/// `site-packages` of the virtualenv Pipenv would use for the project at
/// `cwd` when it is not in-project: the `.venv` FILE pointer (a path relative
/// to the project or a name under `WORKON_HOME`), `PIPENV_CUSTOM_VENV_NAME`,
/// or Pipenv's derived name `<sanitized dir name>-<8-char hash>` with any
/// `-<PIPENV_PYTHON>` suffix. Empty for non-Pipenv projects and whenever the
/// placement cannot be resolved. Read-only: nothing is executed, no `pipenv`
/// binary is needed.
pub async fn find_pipenv_virtualenv_site_packages(cwd: &Path) -> Vec<PathBuf> {
    let var = |name: &str| std::env::var(name).ok();
    find_pipenv_virtualenv_site_packages_with(cwd, &var).await
}

/// [`find_pipenv_virtualenv_site_packages`] over an explicit environment
/// (tests pass a closure instead of mutating the process environment).
async fn find_pipenv_virtualenv_site_packages_with(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    // Pipenv runs from the project, so a relative WORKON_HOME (from `.env`
    // or the process) is the project's, not this process's cwd (`--cwd`).
    let workon_home = pipenv_workon_home(var).map(|home| cwd.join(home));
    find_pipenv_virtualenv_site_packages_at(cwd, workon_home.as_deref(), var).await
}

/// Resolve a placement using an already-expanded WORKON_HOME. Legacy
/// Pipenv reads path variables after dotenv but caches project identity
/// inputs beforehand, so those two lookups must stay separate.
async fn find_pipenv_virtualenv_site_packages_at(
    cwd: &Path,
    workon_home: Option<&Path>,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    if !is_pipenv_project(cwd) {
        return Vec::new();
    }
    let mut venvs: Vec<PathBuf> = Vec::new();
    // A `.venv` FILE names the virtualenv (Pipenv 2018+): a path (contains a
    // separator) is relative to the project, anything else is a directory
    // name under WORKON_HOME; an empty file means the default placement.
    let dot_venv = cwd.join(".venv");
    if dot_venv.is_file() {
        if let Ok(text) = crate::utils::fs::read_regular_to_string_sync(&dot_venv) {
            let name = text.trim();
            if !name.is_empty() {
                if name.contains('/') || name.contains('\\') {
                    venvs.push(cwd.join(name));
                } else if let Some(home) = workon_home {
                    venvs.push(home.join(name));
                }
            }
        }
    }
    if venvs.is_empty() {
        if let Some(home) = workon_home {
            venvs.extend(pipenv_workon_home_venvs(cwd, home, var));
        }
    }
    let mut results = Vec::new();
    for venv in venvs {
        let direct = find_site_packages_under(&venv, "site-packages").await;
        if !direct.is_empty() {
            results.extend(direct);
            continue;
        }
        // Pipenv 2018–2021 append the FULL `PIPENV_PYTHON` string to the
        // name (`<name>-<hash>-/usr/bin/python3`), so the virtualenv lives at
        // the bottom of a directory chain under WORKON_HOME; 2022+ append the
        // basename. Walk the chain down to the first directory that holds a
        // site-packages (bounded, never following symlinks).
        results.extend(find_nested_venv_site_packages(&venv, 12).await);
    }
    results
}

/// The site-packages of the virtualenv(s) at the bottom of a directory
/// chain rooted at `dir` (see the caller): every directory that itself holds
/// a `site-packages` stops the descent there, and the depth is bounded.
async fn find_nested_venv_site_packages(dir: &Path, depth: usize) -> Vec<PathBuf> {
    if depth == 0 {
        return Vec::new();
    }
    let mut results = Vec::new();
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return results;
    };
    let mut children = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(kind) = entry.file_type().await else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        // No name-based pruning: the chain literally contains `bin/python`
        // when PIPENV_PYTHON pointed at an interpreter, and the descent stops
        // at the first directory that holds a site-packages anyway.
        children.push(entry.path());
    }
    children.sort();
    for child in children {
        let here = find_site_packages_under(&child, "site-packages").await;
        if !here.is_empty() {
            results.extend(here);
        } else {
            results.extend(Box::pin(find_nested_venv_site_packages(&child, depth - 1)).await);
        }
    }
    results
}

/// Pipenv's `WORKON_HOME`: the environment variable (with `~`, `$VAR`,
/// `${VAR}` and, on Windows, `%VAR%` expanded the way Pipenv's
/// `expandvars`/`expanduser` do), else `$XDG_DATA_HOME/virtualenvs` or
/// `~/.local/share/virtualenvs` (POSIX) / `~/.virtualenvs` (Windows) —
/// unchanged from the pew era (Pipenv 7) through 2026.
fn pipenv_workon_home(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if let Some(raw) = var("WORKON_HOME").filter(|v| !v.trim().is_empty()) {
        return Some(pipenv_expand_path(raw.trim(), var));
    }
    let home = pipenv_home_dir(var)?;
    if cfg!(windows) {
        return Some(home.join(".virtualenvs"));
    }
    let data_home = var("XDG_DATA_HOME")
        .filter(|v| !v.trim().is_empty())
        .map(|v| pipenv_expand_path(v.trim(), var))
        .unwrap_or_else(|| home.join(".local").join("share"));
    Some(data_home.join("virtualenvs"))
}

/// `os.path.expanduser("~")` as Pipenv's Python sees it: `USERPROFILE` (then
/// `HOMEDRIVE`+`HOMEPATH`) on Windows — Python 3.8+ ignores `HOME` there, so a
/// Git-Bash `HOME=/c/Users/u` must not win — and `HOME` elsewhere.
fn pipenv_home_dir(var: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let non_empty = |v: String| (!v.trim().is_empty()).then_some(v);
    if cfg!(windows) {
        var("USERPROFILE")
            .and_then(non_empty)
            .or_else(|| {
                let drive = var("HOMEDRIVE").and_then(non_empty)?;
                let path = var("HOMEPATH").and_then(non_empty)?;
                Some(format!("{drive}{path}"))
            })
            .or_else(|| var("HOME").and_then(non_empty))
            .map(PathBuf::from)
            .filter(|h| crate::utils::fs::is_usable_home(h))
    } else {
        var("HOME")
            .and_then(non_empty)
            .map(PathBuf::from)
            .filter(|h| crate::utils::fs::is_usable_home(h))
    }
}

/// `os.path.expanduser(os.path.expandvars(raw))`: `$NAME` / `${NAME}` (and
/// `%NAME%` on Windows) from the environment — unknown names stay as written,
/// like Python — then a leading `~` from the home directory.
fn pipenv_expand_path(raw: &str, var: &impl Fn(&str) -> Option<String>) -> PathBuf {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '$' {
            if chars.get(i + 1) == Some(&'{') {
                if let Some(end) = chars[i + 2..].iter().position(|&ch| ch == '}') {
                    let name: String = chars[i + 2..i + 2 + end].iter().collect();
                    match var(&name) {
                        Some(v) => out.push_str(&v),
                        None => out.push_str(&format!("${{{name}}}")),
                    }
                    i += end + 3;
                    continue;
                }
            }
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                end += 1;
            }
            if end > start {
                let name: String = chars[start..end].iter().collect();
                match var(&name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('$');
                        out.push_str(&name);
                    }
                }
                i = end;
                continue;
            }
        } else if c == '%' && cfg!(windows) {
            if let Some(end) = chars[i + 1..].iter().position(|&ch| ch == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if !name.is_empty() {
                    match var(&name) {
                        Some(v) => out.push_str(&v),
                        None => out.push_str(&format!("%{name}%")),
                    }
                    i += end + 2;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    if out == "~" {
        if let Some(home) = pipenv_home_dir(var) {
            return home;
        }
    }
    if let Some(rest) = out.strip_prefix("~/").or_else(|| out.strip_prefix("~\\")) {
        if let Some(home) = pipenv_home_dir(var) {
            return home.join(rest);
        }
    }
    PathBuf::from(out)
}

/// `Project._sanitize`: shell-hostile characters become `_` and the name is
/// cut to 42 characters. Pipenv 2022+ also replaces `& ( ) [ ]` (`wide`);
/// both spellings are tried so a virtualenv created by either generation is
/// found.
fn pipenv_sanitize(name: &str, wide: bool) -> String {
    name.chars()
        .map(|c| {
            let narrow = matches!(
                c,
                ' ' | '$' | '`' | '!' | '*' | '@' | '"' | '\\' | '\r' | '\n' | '\t'
            );
            let extra = wide && matches!(c, '&' | '(' | ')' | '[' | ']');
            if narrow || extra {
                '_'
            } else {
                c
            }
        })
        .take(42)
        .collect()
}

/// The 8-character virtualenv suffix — `Project._get_virtualenv_hash`: the
/// first 6 bytes of `sha256(pipfile_location)`, URL-safe base64. Stable from
/// Pipenv 7 through 2026 and pinned by known-answer vectors in the tests.
fn pipenv_venv_hash(pipfile_location: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(pipfile_location.as_bytes());
    base64::engine::general_purpose::URL_SAFE.encode(&digest[..6])
}

/// The path string Pipenv hashes: on Windows the verbatim `\\?\` prefix is
/// dropped and the drive letter upper-cased (`normalize_drive`); elsewhere
/// the path as displayed.
fn pipenv_path_string(path: &Path) -> String {
    let mut text = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        text = strip_windows_verbatim_prefix(&text);
        let mut chars: Vec<char> = text.chars().collect();
        if chars.len() >= 2 && chars[1] == ':' && chars[0].is_ascii_lowercase() {
            chars[0] = chars[0].to_ascii_uppercase();
            text = chars.into_iter().collect();
        }
    }
    text
}

/// `(project name, Pipfile location)` pairs Pipenv may have derived the
/// virtualenv name from, most likely first: `PIPENV_PIPFILE` as given (made
/// absolute), the Pipfile under the symlink-resolved project directory
/// (`find_pipfile` walks `Path.cwd().resolve()` — the physical path), then
/// the lexical absolute path.
fn pipenv_project_identities(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |pipfile: PathBuf| {
        let name = pipfile
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned());
        let Some(name) = name else {
            return;
        };
        let location = pipenv_path_string(&pipfile);
        if !out.iter().any(|(_, l)| l == &location) {
            out.push((name, location));
        }
    };
    if let Some(explicit) = var("PIPENV_PIPFILE").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(explicit.trim());
        push(if p.is_absolute() { p } else { cwd.join(p) });
    }
    if let Ok(real) = std::fs::canonicalize(cwd) {
        push(real.join("Pipfile"));
    }
    let lexical = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::path::absolute(cwd).unwrap_or_else(|_| cwd.to_path_buf())
    };
    push(lexical.join("Pipfile"));
    out
}

/// Every directory under `workon_home` that Pipenv could have created for the
/// project at `cwd`: `PIPENV_CUSTOM_VENV_NAME` verbatim, else
/// `<sanitized name>-<hash>` optionally followed by `-<PIPENV_PYTHON>`
/// (matched as a `-` suffix rather than reproduced — the suffix's spelling
/// changed across releases), plus Pipenv's case-insensitive-filesystem
/// fallback (a same-name-different-case directory whose hash was computed
/// over the recased location). Sorted; never follows the entries.
fn pipenv_workon_home_venvs(
    cwd: &Path,
    workon_home: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    if let Some(custom) = var("PIPENV_CUSTOM_VENV_NAME").filter(|v| !v.trim().is_empty()) {
        return vec![workon_home.join(custom.trim())];
    }
    let identities = pipenv_project_identities(cwd, var);
    if identities.is_empty() {
        return Vec::new();
    }
    let mut exact: Vec<String> = Vec::new();
    for (name, location) in &identities {
        let hash = pipenv_venv_hash(location);
        for wide in [true, false] {
            let candidate = format!("{}-{hash}", pipenv_sanitize(name, wide));
            if !exact.contains(&candidate) {
                exact.push(candidate);
            }
        }
    }
    let Ok(entries) = std::fs::read_dir(workon_home) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(leaf) = file_name.to_str() else {
            continue;
        };
        let direct = exact.iter().any(|c| {
            leaf == c
                || leaf
                    .strip_prefix(c.as_str())
                    .is_some_and(|rest| rest.starts_with('-'))
        });
        if direct {
            found.push(entry.path());
            continue;
        }
        // Case-insensitive fallback: `<Recased>-<hash>` where the hash was
        // computed over the location with the recased name spliced in.
        let Some((env_name, hash)) = leaf.rsplit_once('-') else {
            continue;
        };
        if hash.len() != 8 {
            continue;
        }
        for (name, location) in &identities {
            let sanitized = pipenv_sanitize(name, true);
            if env_name.eq_ignore_ascii_case(&sanitized)
                && env_name != sanitized
                && pipenv_venv_hash(&location.replace(name.as_str(), env_name)) == hash
            {
                found.push(entry.path());
                break;
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The interpreter's site-packages answer (the `find_python_command_with`
/// probe plus the `site` query — two process spawns), per environment
/// (`PATH` and the directory the probe runs in pick the interpreter; `HOME`,
/// `PYTHONUSERBASE`, `PYTHONHOME`, … shape its answer; see
/// [`EnvKeyedMemo`]): a
/// scan asks it once for its crawl and again when it vendors, in the same
/// environment, so the second ask re-spawned both processes for the same
/// output.
static SITE_QUERY_MEMO: EnvKeyedMemo<String> = EnvKeyedMemo::new();

/// The unmemoized interpreter query: probe for a python and ask it for its
/// site-packages, both through `runner`. [`SITE_QUERY_MEMO`] wraps this;
/// tests call it directly as the oracle the memoized answer must equal.
fn run_site_query(runner: &ProbeRunner) -> Option<String> {
    let python_cmd = find_python_command_with(runner)?;
    runner.run(
        python_cmd,
        &[
            "-c",
            "import site; print('\\n'.join(site.getsitepackages())); print(site.getusersitepackages())",
        ],
    )
}

/// [`run_site_query`], memoized per environment and probe directory.
fn memoized_site_query(runner: &ProbeRunner) -> Option<String> {
    SITE_QUERY_MEMO.get_or_run(runner.dir(), || run_site_query(runner))
}

/// Get global/system Python `site-packages` directories.
///
/// Queries `python3` for site-packages paths, then checks well-known system
/// locations including Homebrew, conda, uv tools and interpreters, pipx
/// venvs, pixi's global tools, Poetry's installer venv, PDM's global
/// project and interpreters, pip --user, etc.
///
/// The interpreter is asked from the neutral directory, never from a
/// project: under `--global` no project's `.python-version` picks the
/// Python a pyenv shim runs.
pub async fn get_global_python_site_packages() -> Vec<PathBuf> {
    system_python_site_packages(ProbeRunner::global()).await
}

/// The `site-packages` of the interpreter a project with no environment of
/// its own installs into, and whether that interpreter is shared with the
/// rest of the machine.
///
/// The interpreter is the Python on `PATH`, asked from the project's
/// directory (`--cwd`) so a version manager's shim follows that project's
/// `.python-version`. Only its own answer counts. The other interpreters
/// on the machine, and the environments tools keep for themselves, hold
/// other projects' packages: `pip install -r requirements.txt` never puts
/// this project's there.
///
/// * An interpreter in a venv (a Docker image's `ENV
///   PATH=/opt/venv/bin:$PATH`, with no `VIRTUAL_ENV`) is the project's own
///   environment, read like an activated one: the venv's dirs, then what
///   its `pyvenv.cfg` lets in. The interpreter also names its user site,
///   which a venv does not import from unless it takes the system site
///   packages.
/// * An interpreter in a conda environment other than the root is the
///   project's own too ([`conda_env_of_site`]).
/// * Any other interpreter is shared: what is installed in it is not all
///   this project's (see [`scope`]).
/// * When no interpreter answers (none on `PATH`, or a shim that fails),
///   the well-known interpreter locations stand in for it. They are every
///   project's, whatever environments sit among them.
async fn project_interpreter_sites(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> (Vec<PathBuf>, bool) {
    let answered = interpreter_site_packages(ProbeRunner::project(cwd)).await;
    if answered.is_empty() {
        let stand_ins = with_well_known_site_packages(answered, SystemReach::Project).await;
        return (stand_ins, true);
    }
    let probed = answered.clone();
    let (venv_sites, conda_env) = run_blocking(move || {
        let venv_sites: Vec<PathBuf> = probed
            .iter()
            .filter(|site| venv_root_of_site(site).is_some())
            .cloned()
            .collect();
        let conda_env = probed.iter().any(|site| conda_env_of_site(site).is_some());
        (venv_sites, conda_env)
    })
    .await;
    if !venv_sites.is_empty() {
        let mut sites = venv_sites;
        add_system_site_packages(&mut sites, var);
        return (sites, false);
    }
    (answered, !conda_env)
}

/// How far a search of the system Python reaches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SystemReach {
    /// `--global`: every interpreter on the machine, and the environments
    /// tools keep for themselves.
    Machine,
    /// A project with no environment of its own whose interpreter did not
    /// answer (see [`project_interpreter_sites`]): the interpreters on the
    /// machine, never a tool's environment.
    Project,
}

/// The system Python `site-packages` of the whole machine, the interpreter
/// asked through `runner`.
async fn system_python_site_packages(runner: ProbeRunner) -> Vec<PathBuf> {
    let answered = interpreter_site_packages(runner).await;
    with_well_known_site_packages(answered, SystemReach::Machine).await
}

/// The directories the interpreter `runner` finds names as its site and
/// user-site packages, absolute and without repeats. Empty when no
/// interpreter answers.
async fn interpreter_site_packages(runner: ProbeRunner) -> Vec<PathBuf> {
    // Subprocesses: on the blocking pool.
    let site_output = run_blocking(move || memoized_site_query(&runner)).await;
    let mut results: Vec<PathBuf> = Vec::new();
    for p in site_output
        .iter()
        .flat_map(|stdout| parse_python_site_packages_output(stdout))
    {
        let resolved = if p.is_absolute() {
            p
        } else {
            std::path::absolute(&p).unwrap_or(p)
        };
        if !results.contains(&resolved) {
            results.push(resolved);
        }
    }
    results
}

/// `answered` (an interpreter's own answer), then the well-known
/// interpreter locations and, within `reach`, the tool environments.
async fn with_well_known_site_packages(answered: Vec<PathBuf>, reach: SystemReach) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = answered.iter().cloned().collect();
    let mut results = answered;

    fn add_path(p: PathBuf, seen: &mut HashSet<PathBuf>, results: &mut Vec<PathBuf>) {
        let resolved = if p.is_absolute() {
            p
        } else {
            std::path::absolute(&p).unwrap_or(p)
        };
        if seen.insert(resolved.clone()) {
            results.push(resolved);
        }
    }

    // Well-known system paths
    let home_dir = crate::utils::fs::home_dir();

    // Helper closure to scan base/{lib,lib64}/python3.*/[dist|site]-packages.
    // `lib64` is the multilib dir on RHEL/Fedora/SUSE where compiled
    // (C-extension) packages land — pure-Python ones go to `lib`, so both
    // hold real, distinct packages. Scanning only `lib` would miss every
    // native package on those distros.
    async fn scan_well_known(
        base: &Path,
        pkg_type: &str,
        seen: &mut HashSet<PathBuf>,
        results: &mut Vec<PathBuf>,
    ) {
        let mut matches = find_python_dirs(base, &["lib", "python3.*", pkg_type]).await;
        matches.extend(find_python_dirs(base, &["lib64", "python3.*", pkg_type]).await);
        for m in matches {
            add_path(m, seen, results);
        }
    }

    #[cfg(not(windows))]
    {
        // Debian/Ubuntu
        scan_well_known(Path::new("/usr"), "dist-packages", &mut seen, &mut results).await;
        scan_well_known(Path::new("/usr"), "site-packages", &mut seen, &mut results).await;
        // Debian pip / most distros / macOS
        scan_well_known(
            Path::new("/usr/local"),
            "dist-packages",
            &mut seen,
            &mut results,
        )
        .await;
        scan_well_known(
            Path::new("/usr/local"),
            "site-packages",
            &mut seen,
            &mut results,
        )
        .await;
        // pip --user on Unix
        if let Some(home_dir) = &home_dir {
            let user_local = home_dir.join(".local");
            scan_well_known(&user_local, "site-packages", &mut seen, &mut results).await;
        }
    }

    // macOS-specific
    #[cfg(target_os = "macos")]
    {
        scan_well_known(
            Path::new("/opt/homebrew"),
            "site-packages",
            &mut seen,
            &mut results,
        )
        .await;

        // Python.org framework: /Library/Frameworks/Python.framework/Versions/
        // holds bare version dirs (`3.11`, `3.12`, `Current`) — NOT `python3.X`
        // — so the version segment must be matched with `*`, not `python3.*`.
        let fw_matches = find_python_dirs(
            Path::new("/Library/Frameworks/Python.framework"),
            &["Versions", "*", "lib", "python3.*", "site-packages"],
        )
        .await;
        for m in fw_matches {
            add_path(m, &mut seen, &mut results);
        }

        // pip --user on macOS. Framework builds (Apple's /usr/bin/python3 AND
        // Homebrew's python3) use the `osx_framework_user` install scheme:
        // ~/Library/Python/<X.Y>/lib/python/site-packages — one tree per
        // interpreter MINOR VERSION, with a BARE `python` leaf, so the version
        // segment needs `*` and the leaf must NOT be matched with `python3.*`.
        // This is the macOS counterpart of the `~/.local` (Unix) and
        // `%APPDATA%\Python` (Windows) user scans; without it the only thing
        // that ever surfaced a `pip3 install --user` package was the
        // `site.getusersitepackages()` query above, which reports just the one
        // interpreter first on PATH — so on a stock Mac with both Apple's
        // python3 and a Homebrew/pyenv python3, user installs under every
        // other interpreter were invisible.
        if let Some(home_dir) = &home_dir {
            let user_fw_matches = find_python_dirs(
                &home_dir.join("Library").join("Python"),
                &["*", "lib", "python", "site-packages"],
            )
            .await;
            for m in user_fw_matches {
                add_path(m, &mut seen, &mut results);
            }
        }
    }

    // Windows-specific
    #[cfg(windows)]
    {
        // pip --user on Windows: %APPDATA%\Python\PythonXY\site-packages
        if let Ok(appdata) = std::env::var("APPDATA") {
            let appdata_python = PathBuf::from(&appdata).join("Python");
            for entry in crate::utils::fs::list_dir_entries(&appdata_python).await {
                let p = appdata_python.join(entry.file_name()).join("site-packages");
                if tokio::fs::metadata(&p).await.is_ok() {
                    add_path(p, &mut seen, &mut results);
                }
            }
        }
        // Common Windows Python install locations
        for base in &["C:\\Python", "C:\\Program Files\\Python"] {
            for entry in crate::utils::fs::list_dir_entries(Path::new(base)).await {
                let sp = PathBuf::from(base)
                    .join(entry.file_name())
                    .join("Lib")
                    .join("site-packages");
                if tokio::fs::metadata(&sp).await.is_ok() {
                    add_path(sp, &mut seen, &mut results);
                }
            }
        }
        // Microsoft Store / python.org via LocalAppData
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let programs_python = PathBuf::from(&local).join("Programs").join("Python");
            for entry in crate::utils::fs::list_dir_entries(&programs_python).await {
                let sp = programs_python
                    .join(entry.file_name())
                    .join("Lib")
                    .join("site-packages");
                if tokio::fs::metadata(&sp).await.is_ok() {
                    add_path(sp, &mut seen, &mut results);
                }
            }
        }
    }

    // pyenv (works on macOS and Linux)
    #[cfg(not(windows))]
    {
        let pyenv_root = std::env::var("PYENV_ROOT")
            .ok()
            .map(PathBuf::from)
            .or_else(|| home_dir.as_ref().map(|h| h.join(".pyenv")));
        if let Some(pyenv_root) = pyenv_root {
            let pyenv_versions = pyenv_root.join("versions");
            let pyenv_matches =
                find_python_dirs(&pyenv_versions, &["*", "lib", "python3.*", "site-packages"])
                    .await;
            for m in pyenv_matches {
                add_path(m, &mut seen, &mut results);
            }
        }
    }

    // Conda
    if let Some(home_dir) = &home_dir {
        let anaconda = home_dir.join("anaconda3");
        scan_well_known(&anaconda, "site-packages", &mut seen, &mut results).await;
        let miniconda = home_dir.join("miniconda3");
        scan_well_known(&miniconda, "site-packages", &mut seen, &mut results).await;
    }

    // Everything below is an environment a tool keeps for itself (`uv tool
    // install`, pipx, the Poetry installer, PDM's global project) or an
    // interpreter a manager downloads. No project installs its
    // requirements there.
    if reach == SystemReach::Project {
        return results;
    }

    // uv tool envs (`uv tool install`): one venv per tool under every
    // root uv may use (see `uv_dir_candidates`).
    for tools in uv_dir_candidates(home_dir.as_deref(), "UV_TOOL_DIR", "tools") {
        for m in find_child_env_site_packages(&tools).await {
            add_path(m, &mut seen, &mut results);
        }
    }

    // pipx app venvs (`pipx install hatch`): one venv per app under
    // `<pipx home>/venvs/<app>`. Every candidate home that exists is
    // scanned, not just the one pipx would pick today: an app installed
    // under an older default is still a real install, and `seen` dedups
    // overlaps (e.g. PIPX_HOME set to the default).
    for pipx_home in pipx_home_candidates(home_dir.as_deref()) {
        let venvs = pipx_home.join("venvs");
        #[cfg(not(windows))]
        let mut matches =
            find_python_dirs(&venvs, &["*", "lib", "python3.*", "site-packages"]).await;
        #[cfg(not(windows))]
        matches
            .extend(find_python_dirs(&venvs, &["*", "lib64", "python3.*", "site-packages"]).await);
        #[cfg(windows)]
        let matches = find_python_dirs(&venvs, &["*", "Lib", "site-packages"]).await;
        for m in matches {
            add_path(m, &mut seen, &mut results);
        }
    }

    // pixi's global tool environments (`pixi global install ruff`): one
    // conda prefix per tool under `<pixi home>/envs`.
    for pixi_home in pixi_home_candidates(home_dir.as_deref()) {
        for m in find_child_env_site_packages(&pixi_home.join("envs")).await {
            add_path(m, &mut seen, &mut results);
        }
    }

    // Poetry's own venv from the official installer
    // (`install.python-poetry.org`): `<data dir>/venv`, where the data dir
    // is `$POETRY_HOME` or the installer's platform default (#640). Both are
    // scanned: an install made before `POETRY_HOME` was set (or unset) is
    // still a real install.
    {
        let var = |name: &str| std::env::var(name).ok();
        let without_poetry_home = |name: &str| {
            if name == "POETRY_HOME" {
                None
            } else {
                std::env::var(name).ok()
            }
        };
        let data_dirs = [
            poetry_installer_data_dir(&var),
            poetry_installer_data_dir(&without_poetry_home),
        ];
        for data_dir in data_dirs.into_iter().flatten() {
            for m in find_env_site_packages(&data_dir.join("venv")).await {
                add_path(m, &mut seen, &mut results);
            }
        }
    }

    // uv-managed Python interpreters (`uv python install 3.X`), one per
    // child of uv's python dir (`cpython-3.X.*-<platform>`). The typical
    // flow is `uv venv` + `uv pip install`, where the venv layout is
    // already covered by `find_local_venv_site_packages`. But power users
    // can install packages directly into the managed interpreter (e.g. via
    // `uv pip install --system --python <uv-python>`), and globally
    // discovered crawls should surface those.
    for python in uv_dir_candidates(home_dir.as_deref(), "UV_PYTHON_INSTALL_DIR", "python") {
        for m in find_child_env_site_packages(&python).await {
            add_path(m, &mut seen, &mut results);
        }
    }

    // PDM's global project (`pdm add -g`) and PDM-managed interpreters
    // (`pdm python install`).
    for m in pdm_global_site_packages(home_dir.as_deref()).await {
        add_path(m, &mut seen, &mut results);
    }

    results
}

/// `site-packages` of every environment directly under `parent`:
/// `<parent>/<env>/lib{,64}/python3.X/site-packages` on Unix and
/// `<parent>\<env>\Lib\site-packages` on Windows.
async fn find_child_env_site_packages(parent: &Path) -> Vec<PathBuf> {
    #[cfg(not(windows))]
    {
        let mut matches =
            find_python_dirs(parent, &["*", "lib", "python3.*", "site-packages"]).await;
        matches
            .extend(find_python_dirs(parent, &["*", "lib64", "python3.*", "site-packages"]).await);
        matches
    }
    #[cfg(windows)]
    {
        find_python_dirs(parent, &["*", "Lib", "site-packages"]).await
    }
}

/// `site-packages` of the one environment (venv or interpreter) whose
/// prefix is `prefix`, in the same layouts as
/// [`find_child_env_site_packages`].
async fn find_env_site_packages(prefix: &Path) -> Vec<PathBuf> {
    #[cfg(not(windows))]
    {
        let mut matches = find_python_dirs(prefix, &["lib", "python3.*", "site-packages"]).await;
        matches.extend(find_python_dirs(prefix, &["lib64", "python3.*", "site-packages"]).await);
        matches
    }
    #[cfg(windows)]
    {
        find_python_dirs(prefix, &["Lib", "site-packages"]).await
    }
}

/// `$var` as a directory when it is set to an absolute path. platformdirs
/// and uv both ignore a relative `XDG_*` value, per the XDG spec.
#[cfg(not(windows))]
fn absolute_env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The directories pixi may keep its global data in: `$PIXI_HOME`, and
/// `~/.pixi`, its default. Both are returned: a tool installed before
/// `PIXI_HOME` was set (or unset) is still a real install. Callers skip the
/// ones that don't exist.
fn pixi_home_candidates(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::var_os("PIXI_HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(dir);
        dirs.push(std::path::absolute(&dir).unwrap_or(dir));
    }
    dirs.extend(home_dir.map(|h| h.join(".pixi")));
    dirs
}

/// The directories uv may keep `bucket` (`tools` or `python`) in, most
/// specific first.
///
/// uv (`StateStore::from_settings`) uses `$override_var` (`UV_TOOL_DIR`
/// or `UV_PYTHON_INSTALL_DIR`) when set, made absolute against the cwd.
/// Otherwise it uses `<data dir>/uv/<bucket>`, where the data dir is
/// `$XDG_DATA_HOME` (absolute only) or `~/.local/share` on Linux and
/// macOS, and `%APPDATA%` on Windows (`uv tool dir` prints
/// `%APPDATA%\uv\tools` there). The legacy roots that older layouts used
/// are returned too: `~/Library/Application Support/uv` on macOS, and
/// `%LOCALAPPDATA%\uv`, which earlier socket-patch releases scanned, on
/// Windows. Callers skip the ones that don't exist.
#[cfg_attr(windows, allow(unused_variables))]
fn uv_dir_candidates(home_dir: Option<&Path>, override_var: &str, bucket: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::var_os(override_var).filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(dir);
        dirs.push(std::path::absolute(&dir).unwrap_or(dir));
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = absolute_env_dir("XDG_DATA_HOME") {
            dirs.push(xdg.join("uv").join(bucket));
        }
        dirs.extend(home_dir.map(|h| h.join(".local").join("share").join("uv").join(bucket)));
    }
    #[cfg(target_os = "macos")]
    dirs.extend(home_dir.map(|h| {
        h.join("Library")
            .join("Application Support")
            .join("uv")
            .join(bucket)
    }));
    #[cfg(windows)]
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(base).join("uv").join(bucket));
        }
    }
    dirs
}

/// The directories platformdirs may resolve for PDM's per-user config
/// (`xdg_var` = `XDG_CONFIG_HOME`, `unix_default` = `.config`) or data
/// (`XDG_DATA_HOME`, `.local/share`) dir, most specific first:
/// `$xdg_var/pdm` (absolute only; platformdirs 4.4+ also honors it on
/// macOS), `~/<unix_default>/pdm` on Linux,
/// `~/Library/Application Support/pdm` on macOS, and
/// `%LOCALAPPDATA%\pdm\pdm` on Windows.
// `unix_default` is Linux-only, `var` / `xdg_var` unused on Windows.
#[cfg_attr(any(windows, target_os = "macos"), allow(unused_variables))]
fn pdm_dir_candidates(
    home_dir: Option<&Path>,
    var: &impl Fn(&str) -> Option<String>,
    xdg_var: &str,
    unix_default: &Path,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(not(windows))]
    if let Some(xdg) = var(xdg_var).map(PathBuf::from).filter(|p| p.is_absolute()) {
        dirs.push(xdg.join("pdm"));
    }
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    dirs.extend(home_dir.map(|h| h.join(unix_default).join("pdm")));
    #[cfg(target_os = "macos")]
    dirs.extend(home_dir.map(|h| h.join("Library").join("Application Support").join("pdm")));
    #[cfg(windows)]
    if let Some(local) = var("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(local).join("pdm").join("pdm"));
    }
    dirs
}

/// PDM's user config file, as PDM picks it: `$PDM_CONFIG_FILE` when set,
/// otherwise `config.toml` in the per-user config dir. platformdirs
/// resolves that to one directory, the most specific of
/// [`pdm_dir_candidates`], so only that file is a layer: a setting missing
/// from it must not fall through to another candidate.
fn pdm_user_config_files(
    home_dir: Option<&Path>,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    if let Some(custom) = var("PDM_CONFIG_FILE").filter(|v| !v.is_empty()) {
        return vec![PathBuf::from(custom)];
    }
    pdm_dir_candidates(home_dir, var, "XDG_CONFIG_HOME", Path::new(".config"))
        .into_iter()
        .take(1)
        .map(|d| d.join("config.toml"))
        .collect()
}

/// PDM's site config dir (platformdirs' `site_config_path("pdm")`), whose
/// `config.toml` PDM reads as the defaults under the user config: the
/// first absolute `$XDG_CONFIG_DIRS` entry + `/pdm` on Linux and macOS,
/// defaulting to `/etc/xdg/pdm` on Linux, and `%PROGRAMDATA%\pdm\pdm` on
/// Windows. macOS's implicit default depends on PDM's Python runtime;
/// an unrecognized launcher or failed probe leaves that layer unknown.
async fn pdm_site_config_dirs(var: &impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    #[cfg(not(windows))]
    {
        // The first absolute entry: an empty or relative one (a leading
        // `:` from `$XDG_CONFIG_DIRS:/other` with the variable unset) is
        // not a config dir, per the XDG spec.
        let dirs = var("XDG_CONFIG_DIRS").unwrap_or_default();
        if let Some(first) = dirs
            .split(':')
            .map(str::trim)
            .find(|d| Path::new(d).is_absolute())
        {
            return vec![PathBuf::from(first).join("pdm")];
        }
        #[cfg(target_os = "macos")]
        {
            pdm_site::implicit_site_config_dir(var)
                .await
                .into_iter()
                .collect()
        }
        #[cfg(not(target_os = "macos"))]
        {
            vec![PathBuf::from("/etc/xdg/pdm")]
        }
    }
    #[cfg(windows)]
    {
        let base = var("PROGRAMDATA")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_string());
        vec![PathBuf::from(base).join("pdm").join("pdm")]
    }
}

/// `site-packages` of PDM's global installs:
///
/// - The global project's environment (`pdm add -g`). The project lives
///   at the `global_project.path` setting, by default
///   `<user config dir>/pdm/global-project`. Its environment is the
///   in-project `.venv`, an out-of-tree venv under `venv.location`
///   (default `<user data dir>/pdm/venvs`) named
///   `<project dir name>-<hash>-<python>`, or whatever interpreter
///   `pdm use -g` recorded in its `.pdm-python`.
/// - PDM-managed interpreters (`pdm python install`), one per child of
///   `python.install_root` (default `<user data dir>/pdm/python`).
///
/// The settings come from PDM's global config file, `$PDM_CONFIG_FILE`
/// or `<user config dir>/pdm/config.toml`, and from the site config
/// ([`pdm_site_config_dirs`]) PDM layers under it. Every candidate is
/// collected, and the ones that don't exist yield nothing.
async fn pdm_global_site_packages(home_dir: Option<&Path>) -> Vec<PathBuf> {
    pdm_global_site_packages_with(home_dir, &|name: &str| std::env::var(name).ok()).await
}

/// [`pdm_global_site_packages`] with the environment read through `env`.
async fn pdm_global_site_packages_with(
    home_dir: Option<&Path>,
    env: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    let config_dirs = pdm_dir_candidates(home_dir, env, "XDG_CONFIG_HOME", Path::new(".config"));
    let data_dirs = pdm_dir_candidates(
        home_dir,
        env,
        "XDG_DATA_HOME",
        &Path::new(".local").join("share"),
    );

    let mut config_files: Vec<PathBuf> = env("PDM_CONFIG_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .into_iter()
        .collect();
    config_files.extend(config_dirs.iter().map(|d| d.join("config.toml")));
    config_files.extend(
        pdm_site_config_dirs(env)
            .await
            .into_iter()
            .map(|d| d.join("config.toml")),
    );

    let mut projects = Vec::new();
    let mut install_roots = Vec::new();
    let mut venv_roots = Vec::new();
    // PDM expands `~` with Python's `expanduser`, which reads USERPROFILE
    // on Windows and ignores HOME there (Python 3.8+), so a Git Bash HOME
    // must not decide where a relocated setting points.
    let var = |name: &str| {
        if cfg!(windows) && name == "HOME" {
            return None;
        }
        env(name)
    };
    for file in &config_files {
        let Ok(text) = read_regular_to_string(file).await else {
            continue;
        };
        let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
            continue;
        };
        let setting = |table: &str, key: &str| {
            doc.get(table)
                .and_then(|t| t.get(key))
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(|v| expand_home(v, &var))
        };
        projects.extend(setting("global_project", "path"));
        install_roots.extend(setting("python", "install_root"));
        venv_roots.extend(setting("venv", "location"));
    }
    projects.extend(config_dirs.iter().map(|d| d.join("global-project")));
    install_roots.extend(data_dirs.iter().map(|d| d.join("python")));
    venv_roots.extend(data_dirs.iter().map(|d| d.join("venvs")));

    let mut results = Vec::new();
    for project in &projects {
        results.extend(find_env_site_packages(&project.join(".venv")).await);
        if let Some(name) = project.file_name().and_then(|n| n.to_str()) {
            let prefix = format!("{name}-");
            for root in &venv_roots {
                for entry in crate::utils::fs::list_dir_entries(root).await {
                    if entry.file_name().to_string_lossy().starts_with(&prefix) {
                        results.extend(find_env_site_packages(&root.join(entry.file_name())).await);
                    }
                }
            }
        }
        // `.pdm-python` names the interpreter: `<prefix>/bin/python3` in a
        // venv or Unix install, `<prefix>\Scripts\python.exe` in a Windows
        // venv, `<prefix>\python.exe` in a Windows install.
        if let Ok(text) = read_regular_to_string(&project.join(".pdm-python")).await {
            let interpreter = PathBuf::from(text.trim());
            let prefixes = interpreter.is_absolute().then_some(&interpreter);
            for prefix in prefixes
                .into_iter()
                .flat_map(|i| i.ancestors().skip(1).take(2))
            {
                results.extend(find_env_site_packages(prefix).await);
            }
        }
    }
    for root in &install_roots {
        results.extend(find_child_env_site_packages(root).await);
    }
    results
}

/// The directories pipx may use as its home, most specific first.
///
/// pipx (>= 1.3, `pipx/paths.py`) uses `$PIPX_HOME` when set, otherwise
/// its legacy home `~/.local/pipx` if that exists, otherwise platformdirs'
/// user data dir: `$XDG_DATA_HOME/pipx` (default `~/.local/share/pipx`) on
/// Linux, `~/Library/Application Support/pipx` on macOS, and
/// `%USERPROFILE%\pipx` on Windows (with `%LOCALAPPDATA%\pipx\pipx` as its
/// platformdirs fallback). All of them are returned; callers skip the ones
/// that don't exist.
fn pipx_home_candidates(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Some(pipx_home) = std::env::var_os("PIPX_HOME").filter(|v| !v.is_empty()) {
        homes.push(PathBuf::from(pipx_home));
    }
    homes.extend(home_dir.map(|h| h.join(".local").join("pipx")));
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    {
        // platformdirs ignores a relative XDG_DATA_HOME, per the XDG spec.
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            homes.push(xdg.join("pipx"));
        }
        homes.extend(home_dir.map(|h| h.join(".local").join("share").join("pipx")));
    }
    #[cfg(target_os = "macos")]
    homes.extend(home_dir.map(|h| h.join("Library").join("Application Support").join("pipx")));
    #[cfg(windows)]
    {
        homes.extend(home_dir.map(|h| h.join("pipx")));
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            homes.push(PathBuf::from(local).join("pipx").join("pipx"));
        }
    }
    homes
}

/// Returns true if `cwd` looks like a Python project root.
///
/// Used by `PythonCrawler::get_site_packages_paths` to decide
/// whether to fall back to the global-discovery path when no venv
/// was found. Mirrors `is_dotnet_project` in nuget_crawler and
/// `RubyCrawler::has_bundler_manifest` (Gemfile / Gemfile.lock / gems.rb /
/// gems.locked) in ruby_crawler.
///
/// The list intentionally covers all major Python toolchains:
///   * `pyproject.toml` — PEP 518 / 621 (poetry, hatch, uv, flit,
///     setuptools-PEP-517, pdm, etc. — anything modern)
///   * `setup.py` / `setup.cfg` — legacy setuptools
///   * `requirements.txt` — pip-compile / bare requirements
///   * `uv.lock` — uv-managed projects (PEP 751 export sibling is
///     `pylock.toml` but in practice `uv.lock` is what ships)
///   * `Pipfile` / `Pipfile.lock` — pipenv projects, which commonly
///     ship NEITHER pyproject.toml nor requirements.txt and keep
///     their venvs out-of-tree (`~/.local/share/virtualenvs`)
pub async fn is_python_project(cwd: &Path) -> bool {
    let markers = [
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
        "uv.lock",
        "Pipfile",
        "Pipfile.lock",
    ];
    for m in &markers {
        if tokio::fs::metadata(cwd.join(m)).await.is_ok() {
            return true;
        }
    }
    crate::utils::python_lock::python_lock_paths(cwd).is_ok_and(|paths| !paths.is_empty())
}

/// The site dirs of [`local_sites_with`] alone.
#[cfg(test)]
async fn local_site_packages_with(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> Vec<PathBuf> {
    local_sites_with(cwd, var).await.0
}

/// Local-mode discovery for [`PythonCrawler::get_site_packages_paths`]
/// over an explicit environment (tests pass a closure instead of mutating
/// the process environment), plus whether the dirs are a shared
/// interpreter's ([`project_interpreter_sites`]) rather than an environment
/// of the project's own. What is installed in a shared interpreter is not
/// all this project's: see [`scope`].
async fn local_sites_with(
    cwd: &Path,
    var: &impl Fn(&str) -> Option<String>,
) -> (Vec<PathBuf>, bool) {
    let venv_paths = find_local_venv_site_packages_with(cwd, var).await;
    if !venv_paths.is_empty() {
        return (venv_paths, false);
    }
    // A pnpm lock can be present before the first install. The
    // interpreter on PATH is never the project's environment.
    if pnpm_owns_project_env(cwd).await {
        return (Vec::new(), false);
    }
    // A Pipenv project's env is only ever the one Pipenv resolves for it
    // (see `pipenv_project_site_packages`). With none yet, nothing is
    // installed for the project, and its lock-only packages come from
    // `Pipfile.lock`; the OS Python is never its env (#504, #947).
    if is_pipenv_project(cwd) {
        return (Vec::new(), false);
    }
    // A uv project or script lock installs only into uv's own env. With
    // none synced yet nothing is installed for it, and its lock-only
    // packages come from the lock; the OS Python is never its env (#964).
    if uv_owns_project_env(cwd).await {
        return (Vec::new(), false);
    }
    // The same for a uv workspace member, whose env and lock are the
    // workspace root's (#2308).
    if crate::utils::uv_workspace::governing_uv_workspace(cwd)
        .await
        .is_some()
    {
        return (Vec::new(), false);
    }
    if poetry_owns_project_env(cwd, var).await {
        return (Vec::new(), false);
    }
    // A PDM installation uses its own environment or local PEP 582
    // packages, including when a base Python is saved (#2310).
    if pdm_owns_project_env(cwd).await {
        return (Vec::new(), false);
    }
    // A project only pixi installs has its packages in pixi's own
    // environments (see `pixi_env`). With none installed yet nothing is
    // installed for it; the OS Python, or whichever one is on PATH, is
    // never its env. One that pip installs too (a `requirements.txt` or a
    // packaged `pyproject.toml` beside pixi's files) keeps the interpreter
    // fallback below.
    if super::pixi_env::pixi_owns_project_env(cwd).await {
        return (Vec::new(), false);
    }
    if is_python_project(cwd).await {
        return project_interpreter_sites(cwd, var).await;
    }
    (Vec::new(), false)
}

// ---------------------------------------------------------------------------
// PythonCrawler
// ---------------------------------------------------------------------------

/// Python ecosystem crawler for discovering packages in `site-packages`.
pub struct PythonCrawler {
    /// Per site dir, the canonical names a venv in front of it hides (see
    /// [`Self::set_search_order`]). Lookups skip them.
    shadowed: std::sync::Mutex<HashMap<PathBuf, HashSet<String>>>,
}

impl PythonCrawler {
    /// Create a new `PythonCrawler`.
    pub fn new() -> Self {
        Self {
            shadowed: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Declares `sites` as one project's search order, as the local
    /// discovery functions return it: a `--system-site-packages` venv's own
    /// site dirs, then its base interpreter's (#409). Later lookups in a
    /// base site dir skip every package the venv (or an earlier base site
    /// dir) also installs, by canonical name: Python imports the first copy
    /// on `sys.path`, so the hidden one is neither consumed nor replaced by
    /// an install. [`Self::get_site_packages_paths`] declares its own
    /// answer; callers that discover sites through the free functions
    /// declare them here before looking packages up.
    pub async fn set_search_order(&self, sites: &[PathBuf]) {
        let var = |name: &str| std::env::var(name).ok();
        let sites = sites.to_vec();
        let shadowed = run_blocking(move || shadowed_names_sync(&sites, &var)).await;
        *self.shadowed_lock() = shadowed;
    }

    fn shadowed_lock(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, HashSet<String>>> {
        self.shadowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `listing` of `site` without the packages a venv in front of it hides.
    fn visible(&self, site: &Path, mut listing: Vec<(String, String)>) -> Vec<(String, String)> {
        if let Some(hidden) = self.shadowed_lock().get(site) {
            listing.retain(|(name, _)| !hidden.contains(name));
        }
        listing
    }

    /// Get `site-packages` paths based on options.
    ///
    /// Local-mode discovery has two stages:
    ///   1. `find_local_venv_site_packages` — handles `VIRTUAL_ENV`,
    ///      `.venv`, and `venv` directories, then Poetry's and Pipenv's
    ///      out-of-tree virtualenvs, and Hatch's and pixi's environments.
    ///   2. If no venv was found AND the cwd looks like a Python
    ///      project (see `is_python_project`) whose env is not only ever
    ///      Pipenv's own (`is_pipenv_project`), uv's own (see
    ///      `uv_owns_project_env`), Poetry's own (see
    ///      `poetry_owns_project_env`) or pixi's own (see
    ///      `pixi_env::pixi_owns_project_env`), fall through to the
    ///      interpreter the project installs into
    ///      (`project_interpreter_sites`): the Python on `PATH`, not every
    ///      interpreter and tool environment on the machine, which only
    ///      `--global` reads.
    ///
    /// A fresh uv clone (`uv.lock`, no `.venv` yet) returns nothing:
    /// its lock-only packages come from `uv.lock` instead.
    pub async fn get_site_packages_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        let var = |name: &str| std::env::var(name).ok();
        self.get_site_packages_paths_with(options, &var).await
    }

    /// [`Self::get_site_packages_paths`] over an explicit environment, so
    /// tests don't depend on (or mutate) the process's `VIRTUAL_ENV`,
    /// `CONDA_PREFIX` and the rest.
    async fn get_site_packages_paths_with(
        &self,
        options: &CrawlerOptions,
        var: &impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        Ok(self.sites_with(options, var).await.0)
    }

    /// [`Self::get_site_packages_paths_with`], plus whether the dirs are
    /// the interpreter a project with no environment of its own shares
    /// with everything else installed there (see [`local_sites_with`]).
    async fn sites_with(
        &self,
        options: &CrawlerOptions,
        var: &impl Fn(&str) -> Option<String>,
    ) -> (Vec<PathBuf>, bool) {
        if options.global || options.global_prefix.is_some() {
            self.shadowed_lock().clear();
            if let Some(ref custom) = options.global_prefix {
                return (vec![custom.clone()], false);
            }
            return (get_global_python_site_packages().await, false);
        }
        let (sites, shared) = local_sites_with(&options.cwd, var).await;
        self.set_search_order(&sites).await;
        (sites, shared)
    }

    /// Whether the project at `options.cwd` has no environment of its own
    /// and installs into an interpreter it shares with the rest of the
    /// machine. Never so under `--global` / `--global-prefix`.
    pub async fn installs_into_a_shared_interpreter(&self, options: &CrawlerOptions) -> bool {
        let var = |name: &str| std::env::var(name).ok();
        self.sites_with(options, &var).await.1
    }

    /// Of `purls`, the PyPI ones whose package the project at
    /// `options.cwd` uses at whatever version is installed where the run
    /// reads: a copy of another version there says the project moved to it.
    ///
    /// Every one of them when the project has an environment of its own.
    /// An interpreter it shares with the rest of the machine holds what
    /// other projects and the OS installed, so there the answer follows
    /// the crawl's own scope, without the packages that are in it only
    /// because the patch manifest records them
    /// ([`scope::declared_scope`]): such a record would be its own
    /// evidence. A project whose declarations are not all read is crawled
    /// unscoped, and every package counts there too.
    ///
    /// Left out either way is a purl whose own version is installed in an
    /// environment the project directory is or holds, which a run that
    /// reads a shared interpreter did not read ([`environments_in_sync`]):
    /// the project still uses that version there, whatever the
    /// interpreter on `PATH` holds.
    pub async fn whose_installed_version_is_the_projects(
        &self,
        options: &CrawlerOptions,
        purls: &[String],
    ) -> Vec<String> {
        let var = |name: &str| std::env::var(name).ok();
        self.whose_installed_version_is_the_projects_with(options, purls, &var)
            .await
    }

    /// [`Self::whose_installed_version_is_the_projects`] over an explicit
    /// environment.
    async fn whose_installed_version_is_the_projects_with(
        &self,
        options: &CrawlerOptions,
        purls: &[String],
        var: &impl Fn(&str) -> Option<String>,
    ) -> Vec<String> {
        let (sites, shared) = self.sites_with(options, var).await;
        // `None`: every package is the project's, in an environment of its
        // own and in an interpreter the crawl reads unscoped.
        let declared = if shared {
            scope::declared_scope(&options.cwd, &sites).await
        } else {
            None
        };
        let mut evident: Vec<String> = purls
            .iter()
            .filter(|purl| {
                crate::utils::purl::parse_pypi_purl(purl).is_some_and(|(name, _)| {
                    declared
                        .as_ref()
                        .is_none_or(|names| names.contains(&canonicalize_pypi_name(&name)))
                })
            })
            .cloned()
            .collect();
        if !shared || evident.is_empty() {
            return evident;
        }
        let cwd = options.cwd.clone();
        for environment in run_blocking(move || environments_in_sync(&cwd)).await {
            for site in find_site_packages_under(&environment, "site-packages").await {
                // Each purl on its own: several of them can be variants
                // of one release, and a release has more than one spelling.
                let held = list_dist_info_packages(&site).await;
                evident.retain(|purl| {
                    !crate::utils::purl::parse_pypi_purl(purl).is_some_and(|(name, version)| {
                        let name = canonicalize_pypi_name(&name);
                        held.iter().any(|(held_name, held_version)| {
                            *held_name == name && same_release(held_version, &version)
                        })
                    })
                });
            }
        }
        evident
    }

    /// Crawl all discovered `site-packages` and return every package found.
    ///
    /// A project with no environment of its own is crawled in the
    /// interpreter it shares with the rest of the machine, so only the
    /// packages it declares, and the installed packages those require, are
    /// returned ([`scope`]): another project's packages in that interpreter
    /// are not this project's. A project whose declarations are not all
    /// read (a `setup.py`, another manager's lock) is crawled unscoped.
    /// Lookups by PURL are never scoped: a recorded patch names its package.
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        let var = |name: &str| std::env::var(name).ok();
        self.crawl_all_with(options, &var).await
    }

    /// [`Self::crawl_all`] without the declared-package scope: every
    /// package installed where the project installs. For a caller that was
    /// told which package to look for (`get <name>`): the name says the
    /// package is wanted, whether or not the project declares it.
    pub async fn crawl_all_installed(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        let var = |name: &str| std::env::var(name).ok();
        self.crawl_with(options, &var, false).await
    }

    /// How many packages installed where the project installs
    /// [`Self::crawl_all`] leaves out because the project does not declare
    /// them. Zero for a project with an environment of its own, under
    /// `--global`, and when the crawl is not scoped.
    pub async fn undeclared_installed(&self, options: &CrawlerOptions) -> usize {
        let var = |name: &str| std::env::var(name).ok();
        let installed = self.crawl_with(options, &var, false).await.len();
        let declared = self.crawl_with(options, &var, true).await.len();
        installed.saturating_sub(declared)
    }

    /// [`Self::crawl_all`] over an explicit environment.
    async fn crawl_all_with(
        &self,
        options: &CrawlerOptions,
        var: &impl Fn(&str) -> Option<String>,
    ) -> Vec<CrawledPackage> {
        self.crawl_with(options, var, true).await
    }

    /// The crawl behind [`Self::crawl_all`] (`declared_only`) and
    /// [`Self::crawl_all_installed`].
    async fn crawl_with(
        &self,
        options: &CrawlerOptions,
        var: &impl Fn(&str) -> Option<String>,
        declared_only: bool,
    ) -> Vec<CrawledPackage> {
        let mut packages = Vec::new();
        let mut seen = HashSet::new();

        let (sp_paths, shared) = self.sites_with(options, var).await;
        let scope = if shared && declared_only {
            scope::project_scope(&options.cwd, &sp_paths).await
        } else {
            None
        };

        for sp_path in &sp_paths {
            let listing = self.visible(sp_path, list_dist_info_packages(sp_path).await);
            for (name, version) in listing {
                if scope.as_ref().is_some_and(|scope| !scope.contains(&name)) {
                    continue;
                }
                let purl = format!("pkg:pypi/{name}@{version}");
                if !seen.insert(purl.clone()) {
                    continue;
                }
                packages.push(CrawledPackage {
                    name,
                    version,
                    namespace: None,
                    purl,
                    path: sp_path.clone(),
                });
            }
        }

        packages
    }

    /// Find specific packages by PURL.
    ///
    /// Accepts base PURLs (no qualifiers) — the caller should strip qualifiers
    /// before calling.
    pub async fn find_by_purls(
        &self,
        site_packages_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        // Build lookup: canonicalized-name@version -> purl. The API serves
        // purls percent-encoded (a PEP 440 local/epoch version carries
        // `+`/`!`, arriving as `%2B`/`%21`), and `parse_pypi_purl` decodes
        // the coordinates — undecoded, the installed package never matches.
        let purl_lookup = purl_lookup(purls);
        // A lookup with no parseable PURL never lists the directory.
        if purl_lookup.is_empty() {
            return Ok(HashMap::new());
        }
        let listing = self.visible(
            site_packages_path,
            list_dist_info_packages(site_packages_path).await,
        );
        Ok(match_listing(&purl_lookup, site_packages_path, &listing))
    }

    /// [`Self::find_by_purls`] over an ALREADY-LISTED `site_packages_path`
    /// — the same matching over the same listing shape, for a caller that
    /// lists a site once and asks about it for many packages.
    pub fn find_by_purls_listed(
        &self,
        site_packages_path: &Path,
        listing: &[(String, String)],
        purls: &[String],
    ) -> HashMap<String, CrawledPackage> {
        let purl_lookup = purl_lookup(purls);
        if purl_lookup.is_empty() {
            return HashMap::new();
        }
        let hidden = self.shadowed_lock().get(site_packages_path).cloned();
        match hidden {
            Some(hidden) => {
                let listing: Vec<(String, String)> = listing
                    .iter()
                    .filter(|(name, _)| !hidden.contains(name))
                    .cloned()
                    .collect();
                match_listing(&purl_lookup, site_packages_path, &listing)
            }
            None => match_listing(&purl_lookup, site_packages_path, listing),
        }
    }
}

/// One slot per `canonicalized-name@version` a parseable PURL in `purls`
/// spells, holding that name, that version and the PURL (the last one of
/// several that spell one slot); see [`PythonCrawler::find_by_purls`] for
/// the decoding.
fn purl_lookup(purls: &[String]) -> HashMap<String, (String, String, &str)> {
    let mut lookup = HashMap::new();
    for purl in purls {
        if let Some((name, version)) = crate::utils::purl::parse_pypi_purl(purl) {
            let name = canonicalize_pypi_name(&name);
            let slot = format!("{name}@{version}");
            lookup.insert(slot, (name, version.into_owned(), purl.as_str()));
        }
    }
    lookup
}

/// A site's listing by canonical name: the versions installed under each,
/// in listing order.
struct ListedReleases<'l>(HashMap<&'l str, Vec<&'l str>>);

impl<'l> ListedReleases<'l> {
    fn of(listing: &'l [(String, String)]) -> Self {
        let mut by_name: HashMap<&str, Vec<&str>> = HashMap::new();
        for (name, version) in listing {
            by_name.entry(name).or_default().push(version);
        }
        Self(by_name)
    }

    /// The version, as its metadata spells it, of the listed copy that is
    /// the release `version` of `name` ([`same_release`]). Of several (a
    /// `.dist-info` beside a leftover `.egg-info`), the last one listed
    /// that spells the version as asked, else the last one listed.
    fn release(&self, name: &str, version: &str) -> Option<&'l str> {
        let versions = self.0.get(name)?;
        let last = |is: fn(&str, &str) -> bool| versions.iter().rev().find(|v| is(v, version));
        last(|listed, asked| listed == asked)
            .or_else(|| last(same_release))
            .copied()
    }
}

/// The listed copies of the releases `purl_lookup` names, each under the
/// PURL that names it.
///
/// A slot spelled as a listed copy has that copy, as it did when copies
/// were matched by text. A slot that spells the release another way has
/// the copy only when no slot is spelled as the copy: two records can
/// name one release two ways (`six@1.16` and `six@1.16.0`), and a copy
/// handed to both would be patched twice, the second record over the
/// first. Of several slots that all respell it, the first by PURL has
/// the copy. The others stay unmatched.
fn match_listing(
    purl_lookup: &HashMap<String, (String, String, &str)>,
    site_packages_path: &Path,
    listing: &[(String, String)],
) -> HashMap<String, CrawledPackage> {
    let listed = ListedReleases::of(listing);
    // (name, version as the copy spells it) -> the PURL that has the copy.
    let mut as_listed: HashMap<(&str, &str), &str> = HashMap::new();
    let mut respelled: HashMap<(&str, &str), &str> = HashMap::new();
    for (name, version, purl) in purl_lookup.values() {
        let Some(installed) = listed.release(name, version) else {
            continue;
        };
        if installed == version {
            as_listed.insert((name, installed), purl);
        } else {
            let first = respelled.entry((name, installed)).or_insert(purl);
            *first = (*first).min(purl);
        }
    }
    respelled.retain(|(name, installed), _| {
        !as_listed
            .keys()
            .any(|(listed_name, version)| listed_name == name && same_release(version, installed))
    });
    as_listed
        .into_iter()
        .chain(respelled)
        .map(|((name, installed), purl)| {
            let copy = CrawledPackage {
                name: name.to_string(),
                version: installed.to_string(),
                namespace: None,
                purl: purl.to_string(),
                path: site_packages_path.to_path_buf(),
            };
            (purl.to_string(), copy)
        })
        .collect()
}

impl PythonCrawler {
    /// [`Self::find_by_purls`] for each of `purls` ON ITS OWN — element `i`
    /// is what `find_by_purls(site, &[purls[i]])` returns for that PURL —
    /// from ONE listing of `site_packages_path` instead of one per PURL.
    /// (A batched `find_by_purls` is not the same thing: two PURLs whose
    /// canonical `name@version` coincide share one lookup slot there, and
    /// only the last one is found.)
    pub async fn find_each_by_purl(
        &self,
        site_packages_path: &Path,
        purls: &[String],
    ) -> Vec<Option<CrawledPackage>> {
        let wanted: Vec<Option<(String, String)>> = purls
            .iter()
            .map(|purl| {
                let (name, version) = crate::utils::purl::parse_pypi_purl(purl)?;
                Some((canonicalize_pypi_name(&name), version.into_owned()))
            })
            .collect();
        // A lookup with no parseable PURL never lists the directory.
        if wanted.iter().all(Option::is_none) {
            return vec![None; purls.len()];
        }

        let listing = self.visible(
            site_packages_path,
            list_dist_info_packages(site_packages_path).await,
        );
        let listed = ListedReleases::of(&listing);
        wanted
            .iter()
            .zip(purls)
            .map(|(wanted, purl)| {
                let (name, version) = wanted.as_ref()?;
                Some(CrawledPackage {
                    name: name.clone(),
                    version: listed.release(name, version)?.to_string(),
                    namespace: None,
                    purl: purl.clone(),
                    path: site_packages_path.to_path_buf(),
                })
            })
            .collect()
    }
}

/// Scan a `site-packages` directory for installed distributions — the
/// `.dist-info` entries wheels install, and the legacy `.egg-info`
/// entries an sdist built without `wheel`, distutils or a distro package
/// leaves — returning `(canonicalized name, version)` for each one that
/// yields metadata, in listing order. One blocking-pool task for the
/// listing and every metadata read, rather than a runtime hop per open,
/// read and stat.
pub(crate) async fn list_dist_info_packages(site_packages_path: &Path) -> Vec<(String, String)> {
    let site_packages_path = site_packages_path.to_path_buf();
    run_blocking(move || list_dist_info_packages_sync(&site_packages_path)).await
}

/// Blocking body of [`list_dist_info_packages`].
fn list_dist_info_packages_sync(site_packages_path: &Path) -> Vec<(String, String)> {
    list_dir_sync(site_packages_path)
        .into_iter()
        .filter_map(|entry| {
            let name_str = entry.name.to_string_lossy();
            let path = site_packages_path.join(&*name_str);
            if name_str.ends_with(".dist-info") {
                read_python_metadata_sync(&path)
            } else if name_str.ends_with(".egg-info") {
                read_egg_info_metadata_sync(&path)
            } else {
                None
            }
        })
        .map(|(raw_name, version)| (canonicalize_pypi_name(&raw_name), version))
        .collect()
}

impl Default for PythonCrawler {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure parser for `python -c "import site; print(...);
/// print(site.getusersitepackages())"` stdout. Splits the output on
/// newlines, trims each line, discards empty lines, and returns the
/// remaining lines as `PathBuf`s. Extracted so the path-derivation
/// logic is unit-testable without a real Python interpreter.
pub fn parse_python_site_packages_output(stdout: &str) -> Vec<PathBuf> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::purl::parse_pypi_purl;

    // ── Pipenv out-of-tree virtualenv discovery ─────────────────────────────

    /// Known-answer vectors computed with Pipenv's own algorithm
    /// (`base64.urlsafe_b64encode(hashlib.sha256(location.encode()).digest()[:6])`).
    #[test]
    fn pipenv_venv_hash_matches_pipenv_get_virtualenv_hash() {
        assert_eq!(pipenv_venv_hash("/tmp/proj/Pipfile"), "9zRXrcHj");
        assert_eq!(pipenv_venv_hash("/Users/dev/My App/Pipfile"), "OhBEiq15");
        assert_eq!(pipenv_venv_hash(r"C:\Users\dev\app\Pipfile"), "6E88tlV3");
    }

    #[test]
    fn pipenv_sanitize_replaces_shell_hostile_characters_and_caps_at_42() {
        assert_eq!(pipenv_sanitize("My App", true), "My_App");
        assert_eq!(pipenv_sanitize("a(b)[c]&d", true), "a_b__c__d");
        assert_eq!(pipenv_sanitize("a(b)[c]&d", false), "a(b)[c]&d");
        assert_eq!(
            pipenv_sanitize("we$ird`na!me*@\"x\\", false),
            "we_ird_na_me___x_"
        );
        let long = "p".repeat(60);
        assert_eq!(pipenv_sanitize(&long, true).chars().count(), 42);
        // Case is preserved (Pipenv does not lowercase the project name).
        assert_eq!(pipenv_sanitize("MixedCase", true), "MixedCase");
    }

    #[test]
    fn pipenv_expand_path_expands_variables_and_home_like_python() {
        let var = |name: &str| match name {
            "HOME" => Some("/home/u".to_string()),
            "X" => Some("/x".to_string()),
            _ => None,
        };
        assert_eq!(
            pipenv_expand_path("$X/venvs", &var),
            PathBuf::from("/x/venvs")
        );
        assert_eq!(pipenv_expand_path("${X}/v", &var), PathBuf::from("/x/v"));
        assert_eq!(pipenv_expand_path("~/w", &var), PathBuf::from("/home/u/w"));
        assert_eq!(pipenv_expand_path("~", &var), PathBuf::from("/home/u"));
        assert_eq!(
            pipenv_expand_path("$UNSET/v", &var),
            PathBuf::from("$UNSET/v"),
            "unknown names stay as written"
        );
        assert_eq!(pipenv_expand_path("/plain", &var), PathBuf::from("/plain"));
    }

    #[test]
    fn pipenv_workon_home_honours_env_then_xdg_then_default() {
        let with = |workon: Option<&str>, xdg: Option<&str>| {
            let workon = workon.map(str::to_string);
            let xdg = xdg.map(str::to_string);
            let var = move |name: &str| match name {
                "HOME" | "USERPROFILE" => Some("/home/u".to_string()),
                "WORKON_HOME" => workon.clone(),
                "XDG_DATA_HOME" => xdg.clone(),
                _ => None,
            };
            pipenv_workon_home(&var)
        };
        assert_eq!(
            with(Some("~/envs"), None),
            Some(PathBuf::from("/home/u/envs"))
        );
        if cfg!(windows) {
            assert_eq!(
                with(None, None),
                Some(PathBuf::from("/home/u").join(".virtualenvs"))
            );
            // USERPROFILE wins over a Git-Bash style HOME, like Python's expanduser.
            let var = |name: &str| match name {
                "HOME" => Some("/c/Users/u".to_string()),
                "USERPROFILE" => Some(r"C:\Users\u".to_string()),
                _ => None,
            };
            assert_eq!(
                pipenv_workon_home(&var),
                Some(PathBuf::from(r"C:\Users\u").join(".virtualenvs"))
            );
        } else {
            assert_eq!(
                with(None, None),
                Some(PathBuf::from("/home/u/.local/share/virtualenvs"))
            );
            assert_eq!(
                with(None, Some("/data")),
                Some(PathBuf::from("/data/virtualenvs"))
            );
        }
        assert!(
            with(Some("  "), None).is_some(),
            "blank WORKON_HOME falls through"
        );
        let no_home = |_: &str| None::<String>;
        assert_eq!(pipenv_workon_home(&no_home), None);
    }

    /// Lay a fake virtualenv at `workon_home/<leaf>` and return its
    /// site-packages (platform layout).
    fn fake_venv(workon_home: &Path, leaf: &str) -> PathBuf {
        let site = if cfg!(windows) {
            workon_home.join(leaf).join("Lib").join("site-packages")
        } else {
            workon_home
                .join(leaf)
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        std::fs::create_dir_all(&site).unwrap();
        site
    }

    /// A venv at `root` as the crawler sees it: `pyvenv.cfg`, an interpreter
    /// path under `bin/` (`Scripts\\` on Windows), and its site-packages.
    /// Returns `(interpreter, site_packages)`.
    fn fake_venv_root(root: &Path) -> (PathBuf, PathBuf) {
        let parent = root.parent().unwrap();
        let leaf = root.file_name().unwrap().to_str().unwrap();
        let site = fake_venv(parent, leaf);
        std::fs::write(
            root.join("pyvenv.cfg"),
            "home = /usr/bin\ninclude-system-site-packages = false\n",
        )
        .unwrap();
        let python = if cfg!(windows) {
            root.join("Scripts").join("python.exe")
        } else {
            root.join("bin").join("python")
        };
        (python, site)
    }

    /// An empty environment: crawl tests that don't set a variable must not
    /// see the host's (an activated `VIRTUAL_ENV` would replace the
    /// fixture's `.venv`).
    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn env_of(pairs: &[(&str, String)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    // ---- #409: `--system-site-packages` venvs ----------------------------

    /// One installed distribution in `site`.
    fn install_dist(site: &Path, name: &str, version: &str) {
        let dist = site.join(format!("{name}-{version}.dist-info"));
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(
            dist.join("METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        )
        .unwrap();
    }

    /// A base interpreter at `root/base` (its stdlib landmark and an empty
    /// `site-packages`) and a project at `root/project` whose `.venv`
    /// names it in `pyvenv.cfg` with `include-system-site-packages =
    /// {include}`. Returns `(project, venv_site, base_site)`.
    fn system_site_layout(root: &Path, include: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = root.join("base");
        let (home, base_site) = if cfg!(windows) {
            std::fs::create_dir_all(base.join("Lib")).unwrap();
            std::fs::write(base.join("Lib").join("os.py"), "").unwrap();
            (base.clone(), base.join("Lib").join("site-packages"))
        } else {
            let lib = base.join("lib").join("python3.12");
            std::fs::create_dir_all(&lib).unwrap();
            std::fs::write(lib.join("os.py"), "").unwrap();
            std::fs::create_dir_all(base.join("bin")).unwrap();
            (base.join("bin"), lib.join("site-packages"))
        };
        std::fs::create_dir_all(&base_site).unwrap();
        let project = root.join("project");
        let venv_site = fake_venv(&project, ".venv");
        std::fs::write(
            project.join(".venv").join("pyvenv.cfg"),
            format!(
                "home = {}\ninclude-system-site-packages = {include}\nversion = 3.12.4\n",
                home.display()
            ),
        )
        .unwrap();
        (project, venv_site, base_site)
    }

    #[test]
    fn pyvenv_cfg_is_read_like_site_py() {
        let cfg = parse_pyvenv_cfg(
            "home = /usr/bin\nInclude-System-Site-Packages =  True \nversion = 3.11.4\n",
        );
        assert!(cfg.system_site_packages);
        assert_eq!(cfg.home, Some(PathBuf::from("/usr/bin")));
        assert_eq!(cfg.version.as_deref(), Some("3.11"));
        // virtualenv's and uv's spelling of the version.
        let cfg = parse_pyvenv_cfg("version_info = 3.13.0.final.0\n");
        assert_eq!(cfg.version.as_deref(), Some("3.13"));
        // Only `true` turns it on, and the last line wins.
        assert!(!parse_pyvenv_cfg("include-system-site-packages = yes\n").system_site_packages);
        assert!(
            !parse_pyvenv_cfg(
                "include-system-site-packages = true\ninclude-system-site-packages = false\n"
            )
            .system_site_packages
        );
        // No key at all: CPython's default, system site-packages on.
        assert!(parse_pyvenv_cfg("home = /usr/bin\n").system_site_packages);
        assert!(!parse_pyvenv_cfg("include-system-site-packages = false\n").system_site_packages);
    }

    #[tokio::test]
    async fn system_site_venv_adds_base_site_dirs_after_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let no_env = env_of(&[]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![venv_site.clone(), base_site.clone()]
        );
        assert_eq!(
            local_site_packages_with(&project, &no_env).await,
            vec![venv_site, base_site]
        );
    }

    /// #1450: the base dirs a `--system-site-packages` venv inherits are
    /// told apart from the venv's own site-packages.
    #[test]
    fn inherited_base_site_dirs_are_the_base_interpreters() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let no_env = env_of(&[]);
        let sites = vec![venv_site.clone(), base_site.clone()];
        assert_eq!(
            inherited_base_site_dirs_sync(&sites, &no_env),
            HashSet::from([base_site.clone()])
        );
        // Only dirs actually in `sites` are reported.
        assert!(inherited_base_site_dirs_sync(&[venv_site], &no_env).is_empty());
        let tmp = tempfile::tempdir().unwrap();
        let (_, venv_site, base_site) = system_site_layout(tmp.path(), "false");
        assert!(inherited_base_site_dirs_sync(&[venv_site, base_site], &no_env).is_empty());
    }

    #[tokio::test]
    async fn isolated_venv_never_reaches_its_base_interpreter() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venv_site, _) = system_site_layout(tmp.path(), "false");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &env_of(&[])).await,
            vec![venv_site]
        );
    }

    #[tokio::test]
    async fn system_site_venv_reaches_the_user_site_unless_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let user_base = tmp.path().join("userbase");
        let user_site = if cfg!(windows) {
            user_base.join("Python312").join("site-packages")
        } else {
            user_base
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        std::fs::create_dir_all(&user_site).unwrap();
        let user_base = user_base.to_string_lossy().into_owned();
        let with_user = env_of(&[("PYTHONUSERBASE", user_base.clone())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &with_user).await,
            vec![venv_site.clone(), user_site, base_site.clone()]
        );
        let no_user = env_of(&[
            ("PYTHONUSERBASE", user_base),
            ("PYTHONNOUSERSITE", "1".to_string()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_user).await,
            vec![venv_site, base_site]
        );
    }

    /// A venv or a conda environment that is the project directory, or
    /// sits directly under it, is an environment in the project. One
    /// deeper down and the conda root are not.
    #[test]
    fn environments_in_the_project_directory_are_found() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let cfg = "home = /usr/bin\n";
        std::fs::create_dir_all(project.join("tools/env")).unwrap();
        std::fs::write(project.join("tools/env/pyvenv.cfg"), cfg).unwrap();
        std::fs::create_dir_all(project.join("tools/prefix/conda-meta")).unwrap();
        std::fs::create_dir_all(project.join("docs")).unwrap();
        std::fs::write(project.join("docs/conda-meta"), "").unwrap();
        std::fs::create_dir_all(project.join("miniconda3/conda-meta")).unwrap();
        std::fs::create_dir_all(project.join("miniconda3/condabin")).unwrap();
        let none: Vec<PathBuf> = Vec::new();
        assert_eq!(environments_in_sync(&project), none);
        assert_eq!(environments_in_sync(&project.join("missing")), none);

        // A venv under a name the run does not look for.
        std::fs::create_dir_all(project.join("env")).unwrap();
        std::fs::write(project.join("env/pyvenv.cfg"), cfg).unwrap();
        assert_eq!(environments_in_sync(&project), [project.join("env")]);
        std::fs::remove_dir_all(project.join("env")).unwrap();

        std::fs::create_dir_all(project.join("conda-env/conda-meta")).unwrap();
        assert_eq!(environments_in_sync(&project), [project.join("conda-env")]);
        std::fs::remove_dir_all(project.join("conda-env")).unwrap();

        // `python -m venv .`: the project directory is the venv.
        std::fs::write(project.join("pyvenv.cfg"), cfg).unwrap();
        assert_eq!(environments_in_sync(&project), [project.clone()]);
    }

    /// In an environment of the project's own every installed version is
    /// the project's, declared or not; another ecosystem's purl is never
    /// this crawler's to answer for.
    #[tokio::test]
    async fn every_package_in_the_projects_own_venv_is_the_projects() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, _) = system_site_layout(tmp.path(), "false");
        std::fs::write(project.join("requirements.txt"), "# no dependencies\n").unwrap();
        let options = CrawlerOptions {
            cwd: project,
            ..Default::default()
        };
        let purls = [
            "pkg:pypi/sp2583-idna@3.7".to_string(),
            "pkg:npm/left-pad@1.3.0".to_string(),
            "pkg:pypi/SP2583_Six@1.16.0?artifact_id=abc".to_string(),
        ];
        assert_eq!(
            PythonCrawler::new()
                .whose_installed_version_is_the_projects_with(&options, &purls, &no_env)
                .await,
            [purls[0].clone(), purls[2].clone()]
        );
    }

    #[tokio::test]
    async fn base_copy_behind_a_system_site_venv_is_crawled() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, base_site) = system_site_layout(tmp.path(), "true");
        install_dist(&base_site, "sp409-six", "1.16.0");
        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: project,
            ..Default::default()
        };
        let sites = crawler
            .get_site_packages_paths_with(&options, &no_env)
            .await
            .unwrap();
        assert!(sites.contains(&base_site), "{sites:?}");
        let purl = "pkg:pypi/sp409-six@1.16.0".to_string();
        let found = crawler
            .find_by_purls(&base_site, std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert_eq!(found[&purl].path, base_site);
        let crawled = crawler.crawl_all_with(&options, &no_env).await;
        assert!(
            crawled
                .iter()
                .any(|pkg| pkg.purl == purl && pkg.path == base_site),
            "{crawled:?}"
        );
    }

    #[tokio::test]
    async fn venv_copy_hides_the_base_copy_of_the_same_package() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        // `pip install --force-reinstall` in the venv: a copy in each.
        install_dist(&venv_site, "sp409-six", "1.16.0");
        install_dist(&base_site, "sp409-six", "1.16.0");
        // A different release in the venv hides the base one too: imports
        // and pip resolve by name.
        install_dist(&venv_site, "sp409-idna", "3.7");
        install_dist(&base_site, "sp409-idna", "3.6");
        // Not in the venv: the base copy is the one imported.
        install_dist(&base_site, "sp409-certifi", "2024.2.2");
        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: project,
            ..Default::default()
        };
        let sites = crawler
            .get_site_packages_paths_with(&options, &no_env)
            .await
            .unwrap();
        let purls: Vec<String> = [
            "pkg:pypi/sp409-six@1.16.0",
            "pkg:pypi/sp409-idna@3.6",
            "pkg:pypi/sp409-certifi@2024.2.2",
        ]
        .map(String::from)
        .to_vec();
        let in_base = crawler.find_by_purls(&base_site, &purls).await.unwrap();
        assert_eq!(
            in_base.keys().collect::<Vec<_>>(),
            vec!["pkg:pypi/sp409-certifi@2024.2.2"]
        );
        let each = crawler.find_each_by_purl(&base_site, &purls).await;
        assert!(each[0].is_none() && each[1].is_none() && each[2].is_some());
        let listed = list_dist_info_packages(&base_site).await;
        assert_eq!(
            crawler
                .find_by_purls_listed(&base_site, &listed, &purls)
                .len(),
            1
        );
        let in_venv = crawler.find_by_purls(&venv_site, &purls).await.unwrap();
        assert!(in_venv.contains_key("pkg:pypi/sp409-six@1.16.0"));
        let crawled = crawler.crawl_all_with(&options, &no_env).await;
        assert!(
            !crawled
                .iter()
                .any(|pkg| pkg.purl == "pkg:pypi/sp409-idna@3.6"),
            "{crawled:?}"
        );
        assert!(crawled
            .iter()
            .any(|pkg| pkg.purl == "pkg:pypi/sp409-six@1.16.0" && pkg.path == venv_site));

        // Without the project's search order (a global crawl), every copy
        // is visible.
        let global = PythonCrawler::new();
        assert_eq!(
            global
                .find_by_purls(&base_site, &purls)
                .await
                .unwrap()
                .len(),
            3
        );
        crawler.set_search_order(&[base_site.clone()]).await;
        assert_eq!(
            crawler
                .find_by_purls(&base_site, &purls)
                .await
                .unwrap()
                .len(),
            3
        );
        crawler.set_search_order(&sites).await;
        assert_eq!(
            crawler
                .find_by_purls(&base_site, &purls)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn earlier_base_site_dir_hides_a_later_one() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let user_base = tmp.path().join("userbase");
        let user_site = if cfg!(windows) {
            user_base.join("Python312").join("site-packages")
        } else {
            user_base
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        install_dist(&user_site, "sp409-six", "1.17.0");
        install_dist(&base_site, "sp409-six", "1.16.0");
        let var = env_of(&[("PYTHONUSERBASE", user_base.to_string_lossy().into_owned())]);
        let sites = vec![venv_site, user_site.clone(), base_site.clone()];
        let shadowed = shadowed_names_sync(&sites, &var);
        assert!(shadowed[&base_site].contains("sp409-six"), "{shadowed:?}");
        assert!(!shadowed[&user_site].contains("sp409-six"), "{shadowed:?}");
    }

    #[test]
    fn shared_base_copy_stays_visible_to_a_venv_without_its_own() {
        // `.venv` holds its own copy, a Hatch env on the same base does
        // not: that env imports the base copy, so it must stay visible.
        let tmp = tempfile::tempdir().unwrap();
        let (project, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let other_site = fake_venv(&project, "other");
        std::fs::copy(
            project.join(".venv").join("pyvenv.cfg"),
            project.join("other").join("pyvenv.cfg"),
        )
        .unwrap();
        install_dist(&venv_site, "sp409-six", "1.16.0");
        install_dist(&base_site, "sp409-six", "1.16.0");
        let sites = vec![venv_site, other_site, base_site.clone()];
        let shadowed = shadowed_names_sync(&sites, &env_of(&[]));
        assert!(!shadowed[&base_site].contains("sp409-six"), "{shadowed:?}");
    }

    #[cfg(not(windows))]
    #[test]
    fn base_prefix_falls_back_to_the_parent_of_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("py").join("bin");
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(
            base_prefix_of_home(&home, Some("3.12")),
            tmp.path().join("py")
        );
    }

    #[cfg(unix)]
    #[test]
    fn base_prefix_follows_a_symlinked_interpreter_to_its_stdlib() {
        // Homebrew: `opt/python@3.12/bin/python3.12` links into the
        // framework, whose prefix holds the stdlib and site-packages.
        let tmp = tempfile::tempdir().unwrap();
        let real_prefix = tmp.path().join("Frameworks").join("3.12");
        std::fs::create_dir_all(real_prefix.join("bin")).unwrap();
        std::fs::create_dir_all(real_prefix.join("lib").join("python3.12")).unwrap();
        std::fs::write(real_prefix.join("lib").join("python3.12").join("os.py"), "").unwrap();
        std::fs::write(real_prefix.join("bin").join("python3.12"), "").unwrap();
        let home = tmp.path().join("opt").join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(
            real_prefix.join("bin").join("python3.12"),
            home.join("python3.12"),
        )
        .unwrap();
        assert_eq!(
            base_prefix_of_home(&home, Some("3.12")),
            std::fs::canonicalize(&real_prefix).unwrap()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn base_site_dirs_cover_debian_dist_packages_for_the_venv_version_only() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path();
        let dirs = [
            prefix.join("lib/python3.12/site-packages"),
            prefix.join("lib/python3/dist-packages"),
            prefix.join("lib/python3.12/dist-packages"),
            // Another interpreter under the same prefix: not on the path.
            prefix.join("lib/python3.11/site-packages"),
        ];
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
        }
        let no_env = env_of(&[]);
        assert_eq!(
            base_site_dirs(prefix, Some("3.12"), false, &no_env),
            dirs[..3].to_vec()
        );
    }

    /// A pixi environment at `project/.pixi/envs/<name>` as pixi leaves
    /// one: a conda prefix with pixi's own record, and its site-packages
    /// (platform layout). Returns the site-packages.
    fn fake_pixi_env(project: &Path, name: &str) -> PathBuf {
        let envs = project.join(".pixi").join("envs");
        let site = fake_venv(&envs, name);
        let meta = envs.join(name).join("conda-meta");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("pixi"), "{\"environment_name\": \"default\"}").unwrap();
        site
    }

    /// pixi installs a project into `.pixi/envs/<name>`, a conda prefix, and
    /// nothing activates it for a plain `socket-patch` run after `pixi
    /// install` (CI's shape). Every installed environment is the project's,
    /// with or without another Python marker beside `pixi.toml`.
    #[tokio::test]
    async fn pixi_environments_are_project_envs_without_activation() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("analysis");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pixi.toml"),
            "[workspace]\nname = \"analysis\"\nchannels = [\"conda-forge\"]\nplatforms = [\"linux-64\"]\n",
        )
        .unwrap();
        assert!(find_local_venv_site_packages_with(&project, &no_env)
            .await
            .is_empty());

        let default_site = fake_pixi_env(&project, "default");
        let test_site = fake_pixi_env(&project, "test");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![default_site.clone(), test_site.clone()]
        );
        assert_eq!(
            local_site_packages_with(&project, &no_env).await,
            vec![default_site.clone(), test_site.clone()]
        );

        // An environment with no Python in it (R only) has no site dir.
        std::fs::create_dir_all(
            project
                .join(".pixi")
                .join("envs")
                .join("r-only")
                .join("conda-meta"),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![default_site.clone(), test_site.clone()]
        );

        // The envs another manager's reinstall reaches do not include them.
        assert!(managed_or_local_site_packages(&project, &no_env)
            .await
            .is_empty());
    }

    /// A venv another tool keeps in a pixi project (uv or pip for the
    /// Python packages, pixi for the rest) stays the project's too, ahead
    /// of pixi's environments; an activated one does not hide them.
    #[tokio::test]
    async fn pixi_environments_are_added_to_another_tools_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("analysis");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("pixi.toml"), "[workspace]\n").unwrap();
        let pixi_site = fake_pixi_env(&project, "default");
        let venv_site = fake_venv(&project, ".venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![venv_site, pixi_site.clone()]
        );

        let other = tempfile::tempdir().unwrap();
        let activated_site = fake_venv(other.path(), "tool-venv");
        let activated = env_of(&[(
            "VIRTUAL_ENV",
            other
                .path()
                .join("tool-venv")
                .to_string_lossy()
                .into_owned(),
        )]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &activated).await,
            vec![activated_site, pixi_site]
        );
    }

    /// A `--system-site-packages` venv built on a pixi environment's Python
    /// hides, for the venv's interpreter, every package it installs too.
    /// The pixi environment is still run on its own (`pixi run`), where its
    /// copy is the one imported, so that copy stays visible to the crawl
    /// beside the venv's.
    #[tokio::test]
    async fn a_venv_layered_on_a_pixi_environment_does_not_hide_its_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("analysis");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("pixi.toml"), "[workspace]\n").unwrap();
        let pixi_site = fake_pixi_env(&project, "default");
        let prefix = project.join(".pixi").join("envs").join("default");
        // The stdlib landmark the venv's base interpreter is recognised by.
        let home = if cfg!(windows) {
            std::fs::write(prefix.join("Lib").join("os.py"), "").unwrap();
            prefix.clone()
        } else {
            std::fs::write(prefix.join("lib").join("python3.12").join("os.py"), "").unwrap();
            std::fs::create_dir_all(prefix.join("bin")).unwrap();
            prefix.join("bin")
        };
        let venv_site = fake_venv(&project, ".venv");
        std::fs::write(
            project.join(".venv").join("pyvenv.cfg"),
            format!(
                "home = {}\ninclude-system-site-packages = true\nversion = 3.12.4\n",
                home.display()
            ),
        )
        .unwrap();
        for (site, version) in [(&venv_site, "2099.1.1"), (&pixi_site, "2026.7.22")] {
            let dist = site.join(format!("certifi-{version}.dist-info"));
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::write(
                dist.join("METADATA"),
                format!("Metadata-Version: 2.4\nName: certifi\nVersion: {version}\n"),
            )
            .unwrap();
        }

        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: project.clone(),
            global: false,
            global_prefix: None,
        };
        let mut purls: Vec<String> = crawler
            .crawl_all_with(&options, &no_env)
            .await
            .into_iter()
            .map(|package| package.purl)
            .collect();
        purls.sort();
        assert_eq!(
            purls,
            ["pkg:pypi/certifi@2026.7.22", "pkg:pypi/certifi@2099.1.1"]
        );
    }

    /// `pixi run` from a workspace member activates the workspace's
    /// environment: that is where the member's packages are, also when the
    /// member has a `pixi.toml` of its own and so counts as a pixi project
    /// with no environments in it.
    #[tokio::test]
    async fn pixi_environment_activated_from_a_member_directory_is_crawled() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("workspace");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("pixi.toml"), "[workspace]\n").unwrap();
        let site = fake_pixi_env(&root, "default");
        let member = root.join("packages").join("foo");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("pixi.toml"), "[package]\nname = \"foo\"\n").unwrap();
        std::fs::write(
            member.join("pyproject.toml"),
            "[project]\nname = \"foo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let prefix = root.join(".pixi").join("envs").join("default");
        let activated = env_of(&[
            ("PIXI_PROJECT_ROOT", root.to_string_lossy().into_owned()),
            ("CONDA_PREFIX", prefix.to_string_lossy().into_owned()),
        ]);
        assert_eq!(
            local_site_packages_with(&member, &activated).await,
            vec![site]
        );
        // Without the activation the member has nothing installed, and the
        // Python on PATH is not asked.
        assert!(local_site_packages_with(&member, &no_env).await.is_empty());
    }

    /// A pixi project with no environment installed yet has nothing
    /// installed: the Python on PATH (the OS one on a CI runner) is not its
    /// env, even with a `pyproject.toml` beside the pixi files, which would
    /// otherwise send the crawl to the system interpreters.
    #[tokio::test]
    async fn pixi_project_without_an_environment_never_reads_the_system_python() {
        let tmp = tempfile::tempdir().unwrap();
        for marker in ["pixi.toml", "pixi.lock"] {
            let project = tmp.path().join(marker.replace('.', "-"));
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(
                project.join("pyproject.toml"),
                "[project]\nname = \"analysis\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            std::fs::write(project.join(marker), "").unwrap();
            assert!(
                local_site_packages_with(&project, &no_env).await.is_empty(),
                "{marker}"
            );
        }
    }

    /// The packages of a pixi environment are crawled whichever way pixi
    /// installed them: conda packages built with pip carry `.dist-info`,
    /// older builds `.egg-info` (conda-forge's setuptools), and the PyPI
    /// wheels uv installs for pixi carry `.dist-info`.
    #[tokio::test]
    async fn crawl_all_reads_a_pixi_environment() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("analysis");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("pixi.lock"), "version: 6\n").unwrap();
        let site = fake_pixi_env(&project, "default");
        let dist = site.join("certifi-2026.7.22.dist-info");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(
            dist.join("METADATA"),
            "Metadata-Version: 2.4\nName: certifi\nVersion: 2026.7.22\n",
        )
        .unwrap();
        std::fs::write(dist.join("INSTALLER"), "conda\n").unwrap();
        let egg = site.join("setuptools-80.10.2-py3.10.egg-info");
        std::fs::create_dir_all(&egg).unwrap();
        std::fs::write(
            egg.join("PKG-INFO"),
            "Metadata-Version: 2.4\nName: setuptools\nVersion: 80.10.2\n",
        )
        .unwrap();
        let wheel = site.join("somadata-1.2.5.dist-info");
        std::fs::create_dir_all(&wheel).unwrap();
        std::fs::write(
            wheel.join("METADATA"),
            "Metadata-Version: 2.4\nName: somadata\nVersion: 1.2.5\n",
        )
        .unwrap();
        std::fs::write(wheel.join("INSTALLER"), "uv-pixi\n").unwrap();

        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: project.clone(),
            global: false,
            global_prefix: None,
        };
        let mut purls: Vec<String> = crawler
            .crawl_all_with(&options, &no_env)
            .await
            .into_iter()
            .map(|package| {
                assert_eq!(package.path, site);
                package.purl
            })
            .collect();
        purls.sort();
        assert_eq!(
            purls,
            [
                "pkg:pypi/certifi@2026.7.22",
                "pkg:pypi/setuptools@80.10.2",
                "pkg:pypi/somadata@1.2.5"
            ]
        );
    }

    /// #335: Hatch keeps a project's envs out of tree, under
    /// `<data dir>/env/virtual/<name>/<id>/<env>`, and never uses `./.venv`
    /// for them. Every existing env is the project's (stale-install probes,
    /// VEX's installed basis and agent mode see them all), alongside a
    /// `./.venv` another tool made.
    #[tokio::test]
    async fn hatch_out_of_tree_envs_are_project_envs() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n",
        )
        .unwrap();
        let data = tmp.path().join("hatch-data");
        let var = env_of(&[
            ("HATCH_DATA_DIR", data.to_string_lossy().into_owned()),
            (
                "HOME",
                tmp.path().join("home").to_string_lossy().into_owned(),
            ),
        ]);
        assert!(find_local_venv_site_packages_with(&project, &var)
            .await
            .is_empty());

        let envs = super::super::hatch_env::hatch_environments_with(&project, &var).await;
        assert!(envs.is_empty());
        let storage_root = data.join("env").join("virtual").join("app");
        // Hatch's own id for the project root, whichever casefolding applies.
        let real = std::fs::canonicalize(&project).unwrap();
        let mut sites = Vec::new();
        for id in super::super::hatch_env::project_ids_for_tests(&real) {
            let (_, site) = fake_venv_root(&storage_root.join(&id).join("app"));
            sites.push(site);
        }
        let found = find_local_venv_site_packages_with(&project, &var).await;
        assert!(!found.is_empty());
        assert!(found.iter().all(|s| sites.contains(s)), "{found:?}");

        // An activated venv that is not Hatch's does not hide them.
        let other = tempfile::tempdir().unwrap();
        let activated_site = fake_venv(other.path(), "tool-venv");
        let mut activated = vec![(
            "VIRTUAL_ENV",
            other
                .path()
                .join("tool-venv")
                .to_string_lossy()
                .into_owned(),
        )];
        activated.push(("HATCH_DATA_DIR", data.to_string_lossy().into_owned()));
        activated.push((
            "HOME",
            tmp.path().join("home").to_string_lossy().into_owned(),
        ));
        let found = find_local_venv_site_packages_with(&project, &env_of(&activated)).await;
        assert_eq!(found.first(), Some(&activated_site), "{found:?}");
        assert!(found.iter().any(|s| sites.contains(s)), "{found:?}");

        // Nor does a `UV_PROJECT_ENVIRONMENT` venv (a Hatch project's
        // pyproject alone makes it a uv project).
        let uv_env = tmp.path().join("uv-env");
        let uv_site = fake_venv(&uv_env, "venv");
        let uv_vars = env_of(&[
            (
                "UV_PROJECT_ENVIRONMENT",
                uv_env.join("venv").to_string_lossy().into_owned(),
            ),
            ("HATCH_DATA_DIR", data.to_string_lossy().into_owned()),
            (
                "HOME",
                tmp.path().join("home").to_string_lossy().into_owned(),
            ),
        ]);
        let found = find_local_venv_site_packages_with(&project, &uv_vars).await;
        assert_eq!(found.first(), Some(&uv_site), "{found:?}");
        assert!(found.iter().any(|s| sites.contains(s)), "{found:?}");

        // Nor does Pipenv's own resolution (a `Pipfile` beside pyproject).
        std::fs::write(project.join("Pipfile"), "[packages]\n").unwrap();
        let found = find_local_venv_site_packages_with(&project, &var).await;
        assert!(found.iter().any(|s| sites.contains(s)), "{found:?}");
        std::fs::remove_file(project.join("Pipfile")).unwrap();

        // A `./.venv` beside them is kept too.
        let dot = fake_venv(&project, ".venv");
        let found = find_local_venv_site_packages_with(&project, &var).await;
        assert!(found.contains(&dot));
        assert!(found.iter().any(|s| sites.contains(s)));
    }

    /// #502: PDM installs into the interpreter saved in `.pdm-python` (an
    /// out-of-tree `venv.in_project = false` venv, or one bound with
    /// `pdm use`), ahead of a stray `./.venv` and an activated venv.
    #[tokio::test]
    async fn pdm_saved_interpreter_venv_is_the_project_env() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n[tool.pdm]\ndistribution = false\n",
        )
        .unwrap();
        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();
        let (python, pdm_site) =
            fake_venv_root(&tmp.path().join("pdm-venvs").join("app-AbCd-3.12"));
        std::fs::write(
            project.join(".pdm-python"),
            format!("{}\n", python.display()),
        )
        .unwrap();
        let no_env = env_of(&[]);

        // Out-of-tree venv, nothing else around: found (was: skipped).
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![pdm_site.clone()]
        );

        // A stray `./.venv` PDM does not use is not patched.
        let stray = fake_venv(&project, ".venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![pdm_site.clone()]
        );

        // PDM prefers its saved interpreter over an activated venv.
        let other = tempfile::tempdir().unwrap();
        fake_venv(other.path(), "tool-venv");
        let activated = env_of(&[(
            "VIRTUAL_ENV",
            other
                .path()
                .join("tool-venv")
                .to_string_lossy()
                .into_owned(),
        )]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &activated).await,
            vec![pdm_site.clone()]
        );

        // `PDM_IGNORE_SAVED_PYTHON` makes PDM disregard `.pdm-python`.
        let ignored = env_of(&[("PDM_IGNORE_SAVED_PYTHON", "1".to_string())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &ignored).await,
            vec![stray.clone()]
        );
        // ...a boolean PDM parses: false values keep `.pdm-python`.
        for falsy in ["0", "false", "NO"] {
            let kept = env_of(&[("PDM_IGNORE_SAVED_PYTHON", falsy.to_string())]);
            assert_eq!(
                find_local_venv_site_packages_with(&project, &kept).await,
                vec![pdm_site.clone()],
                "PDM_IGNORE_SAVED_PYTHON={falsy:?}"
            );
        }

        // An invalid override skips the saved interpreter altogether.
        let system = tmp.path().join("usr").join("bin").join("python3");
        let base_override = env_of(&[("PDM_PYTHON", system.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &base_override).await,
            vec![stray.clone()]
        );
        fake_pdm_base_python(&system);
        assert!(find_local_venv_site_packages_with(&project, &base_override)
            .await
            .is_empty());
        let ignore_override = env_of(&[
            ("PDM_PYTHON", system.to_string_lossy().into_owned()),
            ("PDM_IGNORE_SAVED_PYTHON", "1".into()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &ignore_override).await,
            vec![stray.clone()]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&system, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &base_override).await,
                vec![stray.clone()]
            );
        }

        // A conda env PDM reuses (`conda-meta/`, no pyvenv.cfg) is an env.
        let conda = tmp.path().join("conda").join("envs").join("app");
        let conda_site = fake_venv(conda.parent().unwrap(), "app");
        std::fs::create_dir_all(conda.join("conda-meta")).unwrap();
        let conda_python = if cfg!(windows) {
            conda.join("python.exe")
        } else {
            conda.join("bin").join("python")
        };
        let conda_env = env_of(&[("PDM_PYTHON", conda_python.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &conda_env).await,
            vec![conda_site]
        );

        // `PDM_PYTHON` outranks `.pdm-python`.
        let (ci_python, ci_site) = fake_venv_root(&tmp.path().join("ci-venv"));
        let pinned = env_of(&[("PDM_PYTHON", ci_python.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &pinned).await,
            vec![ci_site]
        );

        // Next to `uv.lock` or `poetry.lock` (which drive installs ahead of
        // `pdm.lock`) a leftover PDM record is not the project's env.
        for lock in ["uv.lock", "poetry.lock"] {
            std::fs::write(project.join(lock), "").unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &no_env).await,
                vec![stray.clone()],
                "{lock}"
            );
            std::fs::remove_file(project.join(lock)).unwrap();
        }

        // Legacy PDM (`.pdm.toml` `[python] path`) records the same thing.
        std::fs::remove_file(project.join(".pdm-python")).unwrap();
        let mut doc = toml_edit::DocumentMut::new();
        doc["python"]["path"] = toml_edit::value(python.to_string_lossy().into_owned());
        std::fs::write(project.join(".pdm.toml"), doc.to_string()).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![pdm_site.clone()]
        );
        std::fs::remove_file(project.join(".pdm.toml")).unwrap();

        // Saved interpreter whose venv is gone: the generic probes decide.
        std::fs::write(
            project.join(".pdm-python"),
            tmp.path()
                .join("gone")
                .join("bin")
                .join("python")
                .display()
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![stray]
        );
    }

    /// #528: a PDM interpreter that is not a venv means PEP 582, and PDM
    /// installs into `__pypackages__/<X.Y>/lib` (PDM 1.x does so with no
    /// saved interpreter at all). The PATH Python is never the env.
    #[tokio::test]
    async fn pdm_pep582_pypackages_is_the_project_env() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("demo");
        let lib = project.join("__pypackages__").join("3.11").join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"demo\"\n",
        )
        .unwrap();
        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();
        // A base interpreter (no pyvenv.cfg next to it) with
        // `pdm config -l python.use_venv false`, as in #528.
        let base = tmp.path().join("usr").join("bin").join("python3.11");
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        std::fs::write(project.join(".pdm-python"), base.display().to_string()).unwrap();
        std::fs::write(project.join("pdm.toml"), "[python]\nuse_venv = false\n").unwrap();
        let no_env = env_of(&[]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![lib.clone()]
        );
        // ...even beside a `./.venv` PDM does not use.
        let unused = fake_venv(&project, ".venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![lib.clone()]
        );
        // The saved path is missing. With use_venv on, the venv probes
        // apply. A working base interpreter is covered separately.
        std::fs::remove_file(project.join("pdm.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![unused.clone()]
        );
        let env_off = env_of(&[("PDM_USE_VENV", "0".to_string())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &env_off).await,
            vec![lib.clone()]
        );
        std::fs::write(project.join("pdm.toml"), "[python]\nuse_venv = false\n").unwrap();
        let env_on = env_of(&[("PDM_USE_VENV", "1".to_string())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &env_on).await,
            vec![unused]
        );
        std::fs::remove_dir_all(project.join(".venv")).unwrap();

        // PDM 1.x: no saved interpreter, still a PDM project.
        std::fs::remove_file(project.join(".pdm-python")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![lib.clone()]
        );

        // An activated venv is ignored with use_venv off. With it on
        // and no saved interpreter, the active venv comes first.
        let other = tempfile::tempdir().unwrap();
        let active_site = fake_venv(other.path(), "active");
        let active = env_of(&[(
            "VIRTUAL_ENV",
            other.path().join("active").to_string_lossy().into_owned(),
        )]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &active).await,
            vec![lib.clone()]
        );
        std::fs::remove_file(project.join("pdm.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &active).await,
            vec![active_site.clone()]
        );
        // ...unless PDM_IGNORE_ACTIVE_VENV tells PDM to skip it.
        let opted_out = env_of(&[
            (
                "VIRTUAL_ENV",
                other.path().join("active").to_string_lossy().into_owned(),
            ),
            ("PDM_IGNORE_ACTIVE_VENV", "1".to_string()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &opted_out).await,
            vec![lib.clone()]
        );
        // PDM parses the flag as a boolean: false values keep the venv.
        for falsy in ["0", "false", "No", ""] {
            let kept = env_of(&[
                (
                    "VIRTUAL_ENV",
                    other.path().join("active").to_string_lossy().into_owned(),
                ),
                ("PDM_IGNORE_ACTIVE_VENV", falsy.to_string()),
            ]);
            assert_eq!(
                find_local_venv_site_packages_with(&project, &kept).await,
                vec![active_site.clone()],
                "PDM_IGNORE_ACTIVE_VENV={falsy:?}"
            );
        }
        // With `use_venv` on, `./.venv` comes before PEP 582. (With it off,
        // PDM never reads a local venv: see
        // `pdm_without_use_venv_reads_pypackages_over_its_venvs`.)
        let dot_venv = fake_venv(&project, ".venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![dot_venv.clone()]
        );
        std::fs::write(project.join("pdm.toml"), "[python]\nuse_venv = false\n").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![lib.clone()]
        );
        std::fs::remove_file(project.join("pdm.toml")).unwrap();
        std::fs::write(project.join(".pdm-python"), base.display().to_string()).unwrap();
        let ignored = env_of(&[("PDM_IGNORE_SAVED_PYTHON", "1".to_string())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &ignored).await,
            vec![fake_venv(&project, ".venv")]
        );
        // ...while a saved base interpreter with `use_venv` off still means
        // PEP 582.
        std::fs::write(project.join("pdm.toml"), "[python]\nuse_venv = false\n").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_env).await,
            vec![lib.clone()]
        );
        std::fs::remove_file(project.join(".pdm-python")).unwrap();
        std::fs::remove_dir_all(project.join(".venv")).unwrap();

        // A lockless PDM project's `__pypackages__` is not handed to an
        // ambient UV_PROJECT_ENVIRONMENT.
        std::fs::remove_file(project.join("pdm.lock")).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"demo\"\n[tool.pdm]\ndistribution = false\n",
        )
        .unwrap();
        fake_venv(&tmp.path().join("uv-env"), "venv");
        let uv_env = env_of(&[(
            "UV_PROJECT_ENVIRONMENT",
            tmp.path()
                .join("uv-env")
                .join("venv")
                .to_string_lossy()
                .into_owned(),
        )]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &uv_env).await,
            vec![lib.clone()]
        );
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"demo\"\n",
        )
        .unwrap();
        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();

        // A uv project with a leftover PDM lock is uv's, not PEP 582.
        std::fs::write(project.join("uv.lock"), "version = 1\n").unwrap();
        assert!(find_local_venv_site_packages_with(&project, &no_env)
            .await
            .is_empty());
        std::fs::remove_file(project.join("uv.lock")).unwrap();

        // A local PDM config alone still identifies the PEP 582 project.
        std::fs::remove_file(project.join("pdm.lock")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &uv_env).await,
            vec![lib]
        );
        // With all PDM markers gone, leave `__pypackages__` alone.
        std::fs::remove_file(project.join("pdm.toml")).unwrap();
        assert!(find_local_venv_site_packages_with(&project, &no_env)
            .await
            .is_empty());
    }

    /// A PDM project with a missing saved Python, a PEP 582 install and
    /// a local venv, so `python.use_venv` decides which one to read.
    /// Returns `(project, __pypackages__ lib, stray .venv site)`.
    fn pdm_pep582_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let project = root.join("demo");
        let lib = project.join("__pypackages__").join("3.12").join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"demo\"\n",
        )
        .unwrap();
        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();
        let base = root.join("usr").join("bin").join("python3.12");
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        std::fs::write(project.join(".pdm-python"), base.display().to_string()).unwrap();
        let stray = fake_venv(&project, ".venv");
        (project, lib, stray)
    }

    /// #609: PDM 2.27+ writes `pdm config -l python.use_venv false` as the
    /// string `"false"`, which PDM parses like `ensure_boolean`.
    #[tokio::test]
    async fn pdm_use_venv_string_values_parse_like_pdm() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        let no_env = env_of(&[]);
        for off in ["\"false\"", "\"False\"", "\"no\"", "\"0\"", "\"\"", "false"] {
            std::fs::write(
                project.join("pdm.toml"),
                format!("[python]\nuse_venv = {off}\n"),
            )
            .unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &no_env).await,
                vec![lib.clone()],
                "use_venv = {off}"
            );
        }
        for on in ["\"true\"", "\"1\"", "true"] {
            std::fs::write(
                project.join("pdm.toml"),
                format!("[python]\nuse_venv = {on}\n"),
            )
            .unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &no_env).await,
                vec![stray.clone()],
                "use_venv = {on}"
            );
        }
    }

    /// PDM overlays legacy project keys onto pdm.toml. A modern string must
    /// not shadow a legacy bool once both encodings are understood.
    #[tokio::test]
    async fn pdm_legacy_config_overrides_modern_string_values() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        for (modern, legacy) in [(true, false), (false, true)] {
            std::fs::write(
                project.join("pdm.toml"),
                format!("[python]\nuse_venv = \"{modern}\"\n"),
            )
            .unwrap();
            std::fs::write(
                project.join(".pdm.toml"),
                format!("[python]\nuse_venv = {legacy}\n"),
            )
            .unwrap();
            let expected = if legacy { &stray } else { &lib };
            assert_eq!(
                find_local_venv_site_packages_with(&project, &env_of(&[])).await,
                vec![expected.clone()],
                "modern string {modern}, legacy bool {legacy}"
            );
            // Environment overrides still outrank both project files.
            let env = env_of(&[("PDM_USE_VENV", modern.to_string())]);
            let expected = if modern { &stray } else { &lib };
            assert_eq!(
                find_local_venv_site_packages_with(&project, &env).await,
                vec![expected.clone()],
                "environment {modern}, legacy bool {legacy}"
            );
        }
    }

    #[tokio::test]
    async fn pdm_legacy_config_missing_key_uses_modern_setting() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        std::fs::write(
            project.join(".pdm.toml"),
            "[python]\npath = \"unused-base-python\"\n",
        )
        .unwrap();
        for modern in [false, true] {
            std::fs::write(
                project.join("pdm.toml"),
                format!("[python]\nuse_venv = \"{modern}\"\n"),
            )
            .unwrap();
            let expected = if modern { &stray } else { &lib };
            assert_eq!(
                find_local_venv_site_packages_with(&project, &env_of(&[])).await,
                vec![expected.clone()]
            );
        }
    }

    /// #609: `pdm config python.use_venv false` (no `-l`) writes the user
    /// config, which PDM reads under the project's `pdm.toml`; so does a
    /// `$PDM_CONFIG_FILE`.
    #[tokio::test]
    async fn pdm_use_venv_is_read_from_the_user_config() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        let config_home = tmp.path().join("config-home");
        let local_app_data = tmp.path().join("local-app-data");
        let user_config = if cfg!(windows) {
            local_app_data.join("pdm").join("pdm").join("config.toml")
        } else {
            config_home.join("pdm").join("config.toml")
        };
        std::fs::create_dir_all(user_config.parent().unwrap()).unwrap();
        std::fs::write(&user_config, "[python]\nuse_venv = \"false\"\n").unwrap();
        let user_env = env_of(&[
            (
                "XDG_CONFIG_HOME",
                config_home.to_string_lossy().into_owned(),
            ),
            (
                "LOCALAPPDATA",
                local_app_data.to_string_lossy().into_owned(),
            ),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &user_env).await,
            vec![lib.clone()]
        );
        // The project config outranks the user config...
        std::fs::write(project.join("pdm.toml"), "[python]\nuse_venv = true\n").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &user_env).await,
            vec![stray.clone()]
        );
        std::fs::remove_file(project.join("pdm.toml")).unwrap();
        // ...and PDM_USE_VENV outranks both.
        let forced_on = env_of(&[
            (
                "XDG_CONFIG_HOME",
                config_home.to_string_lossy().into_owned(),
            ),
            (
                "LOCALAPPDATA",
                local_app_data.to_string_lossy().into_owned(),
            ),
            ("PDM_USE_VENV", "1".to_string()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &forced_on).await,
            vec![stray.clone()]
        );
        // `$PDM_CONFIG_FILE` replaces the user config file.
        let custom = tmp.path().join("custom.toml");
        std::fs::write(&custom, "[python]\nuse_venv = false\n").unwrap();
        let custom_env = env_of(&[("PDM_CONFIG_FILE", custom.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &custom_env).await,
            vec![lib.clone()]
        );
        let custom_over_user = env_of(&[
            (
                "XDG_CONFIG_HOME",
                config_home.to_string_lossy().into_owned(),
            ),
            (
                "LOCALAPPDATA",
                local_app_data.to_string_lossy().into_owned(),
            ),
            (
                "PDM_CONFIG_FILE",
                tmp.path()
                    .join("missing.toml")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &custom_over_user).await,
            vec![stray]
        );
    }

    /// platformdirs resolves PDM's user config dir to ONE directory, so a
    /// `use_venv` in a less specific candidate (`~/.config/pdm` while
    /// `$XDG_CONFIG_HOME` is set) is not a layer PDM reads.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn pdm_user_config_is_one_file_not_every_candidate() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        let home = tmp.path().join("home");
        let shadowed = if cfg!(target_os = "macos") {
            home.join("Library").join("Application Support").join("pdm")
        } else {
            home.join(".config").join("pdm")
        };
        std::fs::create_dir_all(&shadowed).unwrap();
        std::fs::write(shadowed.join("config.toml"), "[python]\nuse_venv = false\n").unwrap();
        let home_only = env_of(&[("HOME", home.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &home_only).await,
            vec![lib]
        );
        let config_home = tmp.path().join("config-home");
        std::fs::create_dir_all(config_home.join("pdm")).unwrap();
        std::fs::write(config_home.join("pdm").join("config.toml"), "[venv]\n").unwrap();
        let relocated = env_of(&[
            ("HOME", home.to_string_lossy().into_owned()),
            (
                "XDG_CONFIG_HOME",
                config_home.to_string_lossy().into_owned(),
            ),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &relocated).await,
            vec![stray]
        );
    }

    /// The site config dir is the first ABSOLUTE `$XDG_CONFIG_DIRS` entry:
    /// a leading empty segment (`:/etc/xdg`) does not drop the site layer.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn pdm_site_config_dir_skips_empty_and_relative_xdg_entries() {
        async fn dirs(value: &str) -> Vec<PathBuf> {
            pdm_site_config_dirs(&|name: &str| {
                (name == "XDG_CONFIG_DIRS").then(|| value.to_string())
            })
            .await
        }
        assert_eq!(
            dirs(":/etc/site").await,
            vec![PathBuf::from("/etc/site/pdm")]
        );
        assert_eq!(
            dirs("relative:/etc/site/:/etc/other").await,
            vec![PathBuf::from("/etc/site/pdm")]
        );
        assert_eq!(dirs("/").await, vec![PathBuf::from("/pdm")]);
        assert_eq!(
            dirs(" /etc/site/ :/etc/other").await,
            vec![PathBuf::from("/etc/site/pdm")]
        );
        let default = if cfg!(target_os = "macos") {
            // No PATH means no recognized PDM runtime, not a guessed path.
            vec![]
        } else {
            vec![PathBuf::from("/etc/xdg/pdm")]
        };
        for value in ["", ":", "relative"] {
            assert_eq!(dirs(value).await, default);
        }
        assert_eq!(pdm_site_config_dirs(&|_: &str| None).await, default);
    }

    /// The implicit macOS site path belongs to PDM's runtime, not the
    /// crawler's platform: Homebrew Python uses a different site layer.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn pdm_implicit_site_config_follows_launcher_runtime() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let python = tmp.path().join("python3.13");
        std::fs::write(
            &python,
            "#!/bin/sh\nprintf '\"/opt/homebrew/share/pdm\"\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pdm = tmp.path().join("pdm");
        std::fs::write(
            &pdm,
            format!(
                "#!{}\nraise RuntimeError('do not run PDM')\n",
                python.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&pdm, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env = env_of(&[("PATH", tmp.path().to_string_lossy().into_owned())]);
        assert_eq!(
            pdm_site_config_dirs(&env).await,
            vec![PathBuf::from("/opt/homebrew/share/pdm")]
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn pdm_explicit_site_project_and_user_settings_do_not_probe_the_runtime() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("probe-ran");
        let python = tmp.path().join("python");
        std::fs::write(
            &python,
            format!("#!/bin/sh\nprintf ran > '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pdm = tmp.path().join("pdm");
        std::fs::write(&pdm, format!("#!{}\n", python.display())).unwrap();
        std::fs::set_permissions(&pdm, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = tmp.path().to_string_lossy().into_owned();
        let explicit = env_of(&[
            ("PATH", path.clone()),
            ("XDG_CONFIG_DIRS", "/explicit".into()),
        ]);
        assert_eq!(
            pdm_site_config_dirs(&explicit).await,
            vec![PathBuf::from("/explicit/pdm")]
        );

        let project = tmp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let env = env_of(&[("PATH", path.clone())]);
        for name in [".pdm.toml", "pdm.toml"] {
            let file = project.join(name);
            std::fs::write(&file, "[python]\nuse_venv = false\n").unwrap();
            assert!(!pdm_uses_venv(&project, &env, &PdmSiteDirs::new()).await);
            std::fs::remove_file(file).unwrap();
        }
        let user = tmp.path().join("config.toml");
        std::fs::write(&user, "[python]\nuse_venv = false\n").unwrap();
        let env = env_of(&[
            ("PATH", path),
            ("PDM_CONFIG_FILE", user.to_string_lossy().into_owned()),
        ]);
        assert!(!pdm_uses_venv(&project, &env, &PdmSiteDirs::new()).await);
        assert!(!marker.exists(), "a lower-priority probe ran unnecessarily");
    }

    /// The platformdirs site config dir a test can relocate: the first
    /// `$XDG_CONFIG_DIRS` entry on Linux/macOS, `%PROGRAMDATA%\pdm\pdm`
    /// on Windows.
    fn pdm_test_site_config(root: &Path) -> (PathBuf, Vec<(&'static str, String)>) {
        let xdg = root.join("etc").join("xdg");
        let program_data = root.join("program-data");
        let file = if cfg!(windows) {
            program_data.join("pdm").join("pdm").join("config.toml")
        } else {
            xdg.join("pdm").join("config.toml")
        };
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let other = root.join("etc").join("other-xdg");
        let sep = if cfg!(windows) { ";" } else { ":" };
        let env = vec![
            (
                "XDG_CONFIG_DIRS",
                format!("{}{sep}{}", xdg.display(), other.display()),
            ),
            ("PROGRAMDATA", program_data.to_string_lossy().into_owned()),
        ];
        (file, env)
    }

    /// #609: the site config is PDM's lowest config layer, so a
    /// machine-wide `python.use_venv = false` means PEP 582 too.
    #[tokio::test]
    async fn pdm_use_venv_is_read_from_the_site_config() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, stray) = pdm_pep582_fixture(tmp.path());
        let (site, pairs) = pdm_test_site_config(tmp.path());
        std::fs::write(&site, "[python]\nuse_venv = false\n").unwrap();
        let env = env_of(&pairs);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &env).await,
            vec![lib]
        );
        // The user config outranks it.
        let custom = tmp.path().join("user.toml");
        std::fs::write(&custom, "[python]\nuse_venv = true\n").unwrap();
        let mut pairs = pairs;
        pairs.push(("PDM_CONFIG_FILE", custom.to_string_lossy().into_owned()));
        assert_eq!(
            find_local_venv_site_packages_with(&project, &env_of(&pairs)).await,
            vec![stray]
        );
    }

    /// #566: `-g` reads PDM's global-project, venv and interpreter
    /// locations from the site config as well as the user config.
    #[tokio::test]
    async fn pdm_global_settings_are_read_from_the_site_config() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let (site, pairs) = pdm_test_site_config(tmp.path());
        let global = tmp.path().join("opt").join("global");
        let project_site = fake_venv(&global, ".venv");
        let installs = tmp.path().join("opt").join("pythons");
        let managed_site = fake_venv(&installs, "cpython@3.12.4");
        std::fs::write(
            &site,
            format!(
                "[global_project]\npath = {:?}\n[python]\ninstall_root = {:?}\n",
                global.to_string_lossy(),
                installs.to_string_lossy()
            ),
        )
        .unwrap();
        let found = pdm_global_site_packages_with(Some(&home), &env_of(&pairs)).await;
        assert!(found.contains(&project_site), "{found:?}");
        assert!(found.contains(&managed_site), "{found:?}");
    }

    /// #1916: "is this lockless project Poetry's" reads the parsed
    /// `[tool.poetry]` table, the same rule as Poetry env discovery. A
    /// Poetry plugin table such as `[tool.poetry-dynamic-versioning]`
    /// (common with non-Poetry backends) or a commented-out header does
    /// not hand a lockless uv project to Poetry, so its
    /// `UV_PROJECT_ENVIRONMENT` is still crawled.
    #[tokio::test]
    async fn poetry_plugin_table_does_not_claim_a_lockless_uv_project() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        let site = fake_venv(&project, "env");
        let stray = fake_venv(&project, ".venv");
        let env = env_of(&[("UV_PROJECT_ENVIRONMENT", "env".to_string())]);

        for pyproject in [
            "[project]\nname = \"app\"\ndynamic = [\"version\"]\n\
             [tool.poetry-dynamic-versioning]\nenable = true\n",
            "[project]\nname = \"app\"\n# [tool.poetry]\n",
            "[project]\nname = \"app\"\n[tool.poetry_bumpversion]\nfile = \"x\"\n",
        ] {
            std::fs::write(project.join("pyproject.toml"), pyproject).unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &env).await,
                vec![site.clone()],
                "{pyproject}"
            );
        }

        // A real `[tool.poetry]` table, or only a subtable of it, is still
        // Poetry's.
        for pyproject in [
            "[tool.poetry]\nname = \"app\"\n",
            "[project]\nname = \"app\"\n[tool.poetry.dependencies]\npython = \"^3.12\"\n",
            "[project]\nname = \"app\"\n[tool.poetry-dynamic-versioning]\n\
             enable = true\n[tool.poetry]\npackage-mode = false\n",
        ] {
            std::fs::write(project.join("pyproject.toml"), pyproject).unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &env).await,
                vec![stray.clone()],
                "{pyproject}"
            );
        }
    }

    #[tokio::test]
    async fn pnpm_pylock_selects_only_the_installed_project_environment() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        let active = tmp.path().join("other");
        let other = fake_venv(tmp.path(), "other");
        let vars = env_of(&[
            ("VIRTUAL_ENV", active.to_string_lossy().into_owned()),
            ("UV_PROJECT_ENVIRONMENT", "venv".into()),
        ]);
        let stray = fake_venv(&project, "venv");
        std::fs::write(project.join("pyproject.toml"), "[project]\nname = 'app'\n").unwrap();
        let file = project.join("pylock.toml");
        std::fs::write(
            &file,
            "lock-version = '1.0'\ncreated-by = 'pnpm'\n[tool.pnpm]\nrequirements = []\n",
        )
        .unwrap();
        assert_eq!(local_sites_with(&project, &vars).await, (Vec::new(), false));
        let site = fake_venv(&project, ".venv");
        assert_eq!(local_sites_with(&project, &vars).await, (vec![site], false));
        // A pylock exported by another tool retains that tool's rules.
        std::fs::write(&file, "lock-version = '1.0'\ncreated-by = 'uv'\n# pnpm\n").unwrap();
        assert_eq!(
            local_sites_with(&project, &vars).await,
            (vec![stray], false)
        );
        let vars = env_of(&[("VIRTUAL_ENV", active.to_string_lossy().into_owned())]);
        assert_eq!(
            local_sites_with(&project, &vars).await,
            (vec![other], false)
        );
    }

    /// A uv workspace: the root lists `packages/*`, holds `uv.lock`, and
    /// the member `packages/lib` has only its own `pyproject.toml`.
    /// Returns `(root, member)`, canonical.
    fn uv_workspace_fixture(tmp: &Path) -> (PathBuf, PathBuf) {
        let root = tmp.canonicalize().unwrap().join("ws");
        let member = root.join("packages").join("lib");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            root.join("pyproject.toml"),
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"lib\"]\n\n\
             [tool.uv.sources]\nlib = { workspace = true }\n\n\
             [tool.uv.workspace]\nmembers = [\"packages/*\"]\n",
        )
        .unwrap();
        std::fs::write(root.join("uv.lock"), "version = 1\n").unwrap();
        std::fs::write(
            member.join("pyproject.toml"),
            "[project]\nname = \"lib\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n",
        )
        .unwrap();
        (root, member)
    }

    /// #2308: a uv workspace member is synced into the workspace root's
    /// env, so a run from the member reads that env, and never the
    /// interpreter on PATH (which may be the OS Python).
    #[tokio::test]
    async fn a_uv_workspace_member_reads_the_workspace_env() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, member) = uv_workspace_fixture(tmp.path());

        // Nothing synced yet: nothing is installed for the member, and the
        // interpreter on PATH is not its env.
        let (sites, shared) = local_sites_with(&member, &no_env).await;
        assert_eq!(sites, Vec::<PathBuf>::new());
        assert!(
            !shared,
            "a uv workspace member was given a shared interpreter"
        );

        let workspace_site = fake_venv(&root, ".venv");
        // Control: from the workspace root, the env is the workspace's.
        assert_eq!(
            local_sites_with(&root, &no_env).await,
            (vec![workspace_site.clone()], false)
        );
        assert_eq!(
            local_sites_with(&member, &no_env).await,
            (vec![workspace_site.clone()], false)
        );

        // A `.venv` left beside the member is not one uv syncs it into.
        fake_venv(&member, ".venv");
        assert_eq!(
            local_sites_with(&member, &no_env).await,
            (vec![workspace_site.clone()], false)
        );

        // A relative UV_PROJECT_ENVIRONMENT is taken against the workspace
        // root, as uv takes it, and is then the only env.
        let ci_site = fake_venv(&root, ".venv-ci");
        let ci_env = env_of(&[("UV_PROJECT_ENVIRONMENT", ".venv-ci".to_string())]);
        assert_eq!(
            local_sites_with(&member, &ci_env).await,
            (vec![ci_site], false)
        );
        let unsynced = env_of(&[("UV_PROJECT_ENVIRONMENT", ".venv-none".to_string())]);
        assert_eq!(
            local_sites_with(&member, &unsynced).await,
            (Vec::new(), false)
        );

        // An activated venv that is not the workspace env is ignored, as
        // uv ignores it for project commands; one that is, is that env.
        let other = tempfile::tempdir().unwrap();
        fake_venv(other.path(), "venv");
        let activated = env_of(&[(
            "VIRTUAL_ENV",
            other.path().join("venv").to_string_lossy().into_owned(),
        )]);
        assert_eq!(
            local_sites_with(&member, &activated).await,
            (vec![workspace_site.clone()], false)
        );
        let member_venv = env_of(&[(
            "VIRTUAL_ENV",
            member.join(".venv").to_string_lossy().into_owned(),
        )]);
        assert_eq!(
            local_sites_with(&member, &member_venv).await,
            (vec![workspace_site.clone()], false)
        );

        // A lock or manager file left in the member does not take it out
        // of the workspace: uv still installs it into the root's env.
        std::fs::write(member.join("poetry.lock"), "").unwrap();
        std::fs::write(
            member.join("pyproject.toml"),
            "[project]\nname = \"lib\"\nversion = \"0.1.0\"\n\n\
             [tool.pdm.version]\nsource = \"scm\"\n",
        )
        .unwrap();
        assert_eq!(
            local_sites_with(&member, &no_env).await,
            (vec![workspace_site], false)
        );
    }

    /// A directory the workspace does not list is read as a project of its
    /// own, and one with no env of its own keeps the interpreter fallback
    /// (a `pyproject.toml` above that declares no workspace changes
    /// nothing).
    #[tokio::test]
    async fn a_directory_the_uv_workspace_does_not_govern_keeps_its_own_env() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = uv_workspace_fixture(tmp.path());
        let tool = root.join("tools").join("x");
        std::fs::create_dir_all(&tool).unwrap();
        std::fs::write(tool.join("pyproject.toml"), "[project]\nname = \"x\"\n").unwrap();
        fake_venv(&root, ".venv");
        let own = fake_venv(&tool, ".venv");
        assert_eq!(local_sites_with(&tool, &no_env).await, (vec![own], false));

        let plain = tmp.path().canonicalize().unwrap().join("plain");
        let lib = plain.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            plain.join("pyproject.toml"),
            "[tool.ruff]\nline-length = 100\n",
        )
        .unwrap();
        std::fs::write(lib.join("pyproject.toml"), "[project]\nname = \"lib\"\n").unwrap();
        assert_eq!(
            crate::utils::uv_workspace::governing_uv_workspace(&lib).await,
            None
        );
        assert_eq!(uv_workspace_member_site_packages(&lib, &no_env).await, None);
    }

    /// #525: uv syncs a project into `UV_PROJECT_ENVIRONMENT` (absolute, or
    /// relative to the project) instead of `./.venv`, ignoring an
    /// activated venv; the variable means nothing outside a uv project.
    #[tokio::test]
    async fn uv_project_environment_is_the_project_env() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n",
        )
        .unwrap();
        std::fs::write(project.join("uv.lock"), "version = 1\n").unwrap();
        let abs_site = fake_venv(&tmp.path().join("opt"), "venv");
        let abs = tmp.path().join("opt").join("venv");
        let rel_site = fake_venv(&project, ".venv-ci");
        let stray = fake_venv(&project, ".venv");
        let other = tempfile::tempdir().unwrap();
        fake_venv(other.path(), "tool-venv");
        let activated = other
            .path()
            .join("tool-venv")
            .to_string_lossy()
            .into_owned();

        let abs_env = env_of(&[("UV_PROJECT_ENVIRONMENT", abs.to_string_lossy().into_owned())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![abs_site.clone()]
        );
        let rel_env = env_of(&[
            ("UV_PROJECT_ENVIRONMENT", ".venv-ci".to_string()),
            ("VIRTUAL_ENV", activated.clone()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &rel_env).await,
            vec![rel_site.clone()]
        );

        // Lock-less uv project (just pyproject.toml) counts too.
        std::fs::remove_file(project.join("uv.lock")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![abs_site.clone()]
        );

        // A lockless Poetry project (`[tool.poetry]`, or `poetry.toml`) is
        // Poetry's: an ambient UV_PROJECT_ENVIRONMENT does not take it over.
        std::fs::write(
            project.join("pyproject.toml"),
            "[tool.poetry]\nname = \"app\"\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![stray.clone()]
        );
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n",
        )
        .unwrap();
        std::fs::write(project.join("poetry.toml"), "").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![stray.clone()]
        );
        std::fs::remove_file(project.join("poetry.toml")).unwrap();

        // A lockless PDM project is PDM's, while a `[tool.pdm.build]` table
        // alone (the pdm-backend build backend) does not make one.
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n[tool.pdm]\ndistribution = false\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![stray.clone()]
        );
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n[tool.pdm.build]\nincludes = [\"app\"]\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![abs_site.clone()]
        );
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n",
        )
        .unwrap();

        // ...but not a project another manager drives, nor a non-project.
        std::fs::write(project.join("poetry.lock"), "").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![stray.clone()]
        );
        std::fs::remove_file(project.join("poetry.lock")).unwrap();
        std::fs::remove_file(project.join("pyproject.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &abs_env).await,
            vec![stray.clone()]
        );

        // An env that does not exist yet leaves the generic probes in charge.
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\n",
        )
        .unwrap();
        let missing = env_of(&[("UV_PROJECT_ENVIRONMENT", "not-synced".to_string())]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &missing).await,
            vec![stray]
        );
    }

    /// The end-to-end shape: a Pipenv project with NO in-project venv and
    /// Pipenv's default out-of-tree placement under WORKON_HOME is found by
    /// name+hash (with and without the `-<PIPENV_PYTHON>` suffix), while a
    /// sibling with another hash, a non-Pipenv project, and a project whose
    /// WORKON_HOME is empty all stay invisible.
    #[tokio::test]
    async fn pipenv_out_of_tree_virtualenv_is_discovered_by_name_and_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("My App");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("Pipfile"), "[packages]\n").unwrap();
        let workon = tmp.path().join("wh");
        std::fs::create_dir_all(&workon).unwrap();
        let workon_str = workon.to_string_lossy().into_owned();
        let var = move |name: &str| match name {
            "WORKON_HOME" => Some(workon_str.clone()),
            "HOME" | "USERPROFILE" => Some("/nonexistent-home".to_string()),
            _ => None,
        };

        // Pipenv hashes the Pipfile under the RESOLVED project directory.
        let real = std::fs::canonicalize(&project).unwrap();
        let hash = pipenv_venv_hash(&pipenv_path_string(&real.join("Pipfile")));
        let plain = fake_venv(&workon, &format!("My_App-{hash}"));
        let suffixed = fake_venv(&workon, &format!("My_App-{hash}-python3.12"));
        let _other = fake_venv(&workon, "My_App-AAAAAAAA");
        let _unrelated = fake_venv(&workon, "other-BBBBBBBB");

        let mut found = find_pipenv_virtualenv_site_packages_with(&project, &var).await;
        found.sort();
        let mut want = vec![plain.clone(), suffixed.clone()];
        want.sort();
        assert_eq!(
            found, want,
            "name+hash (and the PIPENV_PYTHON-suffixed twin) only"
        );

        // Not a Pipenv project → nothing, even with a matching directory.
        let plain_dir = tmp.path().join("plain");
        std::fs::create_dir_all(&plain_dir).unwrap();
        assert!(find_pipenv_virtualenv_site_packages_with(&plain_dir, &var)
            .await
            .is_empty());

        // The lock alone marks a Pipenv project (fresh checkouts often
        // commit both, but a lock-only clone must still resolve).
        std::fs::remove_file(project.join("Pipfile")).unwrap();
        std::fs::write(project.join("Pipfile.lock"), "{}").unwrap();
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var)
                .await
                .len(),
            2
        );

        // Unresolvable WORKON_HOME (no env, no home) → nothing.
        let no_env = |_: &str| None::<String>;
        assert!(find_pipenv_virtualenv_site_packages_with(&project, &no_env)
            .await
            .is_empty());
    }

    /// Pipenv 2018–2021 with an absolute PIPENV_PYTHON append the whole
    /// interpreter path to the venv name, so the virtualenv sits at the
    /// bottom of `<workon>/<name>-<hash>-/<abs>/<python>/`; the crawler must
    /// walk down to it.
    #[tokio::test]
    async fn pipenv_nested_interpreter_suffix_venv_is_discovered() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("Pipfile"), "[packages]\n").unwrap();
        let workon = tmp.path().join("wh");
        std::fs::create_dir_all(&workon).unwrap();
        let real = std::fs::canonicalize(&project).unwrap();
        let hash = pipenv_venv_hash(&pipenv_path_string(&real.join("Pipfile")));
        let nested = fake_venv(
            &workon,
            &format!("project-{hash}-/opt/tools/2018.11.26/bin/python"),
        );
        let workon_str = workon.to_string_lossy().into_owned();
        let var = move |name: &str| match name {
            "WORKON_HOME" => Some(workon_str.clone()),
            _ => None,
        };
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var).await,
            vec![nested]
        );
    }

    #[tokio::test]
    async fn pipenv_custom_name_and_dot_venv_file_pointer_are_honoured() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("svc");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("Pipfile"), "[packages]\n").unwrap();
        let workon = tmp.path().join("wh");
        std::fs::create_dir_all(&workon).unwrap();
        let workon_str = workon.to_string_lossy().into_owned();

        // PIPENV_CUSTOM_VENV_NAME wins over the derived name.
        let custom = fake_venv(&workon, "my-custom-env");
        let w = workon_str.clone();
        let var = move |name: &str| match name {
            "WORKON_HOME" => Some(w.clone()),
            "PIPENV_CUSTOM_VENV_NAME" => Some("my-custom-env".to_string()),
            _ => None,
        };
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var).await,
            vec![custom]
        );

        // A `.venv` FILE naming a WORKON_HOME directory.
        let named = fake_venv(&workon, "named-env");
        std::fs::write(project.join(".venv"), "named-env\n").unwrap();
        let w = workon_str.clone();
        let var = move |name: &str| match name {
            "WORKON_HOME" => Some(w.clone()),
            _ => None,
        };
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var).await,
            vec![named]
        );

        // A `.venv` FILE holding a project-relative path.
        let rel = fake_venv(&project, "envs/here");
        std::fs::write(project.join(".venv"), "envs/here").unwrap();
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var).await,
            vec![rel]
        );
    }

    /// A Pipenv project `proj` with Pipenv's default WORKON_HOME venv laid
    /// out, plus an environment closure over `extra` (and WORKON_HOME).
    /// Returns `(tmp, project, workon site-packages, var)`.
    fn pipenv_project_with_workon_venv(
        extra: &[(&'static str, String)],
    ) -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        impl Fn(&str) -> Option<String>,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("Pipfile"), "[packages]\nsix = \"==1.16.0\"\n").unwrap();
        let workon = tmp.path().join("wh");
        let real = std::fs::canonicalize(&project).unwrap();
        let hash = pipenv_venv_hash(&pipenv_path_string(&real.join("Pipfile")));
        let site = fake_venv(&workon, &format!("proj-{hash}"));
        let mut env: Vec<(&'static str, String)> =
            vec![("WORKON_HOME", workon.to_string_lossy().into_owned())];
        env.extend(extra.iter().cloned());
        let var = move |name: &str| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        (tmp, project, site, var)
    }

    /// #384: Pipenv uses `VIRTUAL_ENV` only when neither `PIPENV_ACTIVE` nor
    /// `PIPENV_IGNORE_VIRTUALENVS` is set (`VenvLocator.location` /
    /// `Project.virtualenv_location`, 2022.12 through 2026.8). With either
    /// opt-out, the activated venv belongs to something else (another
    /// project's `pipenv shell`, a tool venv) and must not be patched.
    #[tokio::test]
    async fn pipenv_opt_outs_keep_virtual_env_from_hijacking_the_project() {
        let other = tempfile::tempdir().unwrap();
        let other_site = fake_venv(other.path(), "tool-venv");
        let other_env = other
            .path()
            .join("tool-venv")
            .to_string_lossy()
            .into_owned();

        for opt_out in [
            ("PIPENV_IGNORE_VIRTUALENVS", "1"),
            ("PIPENV_IGNORE_VIRTUALENVS", "true"),
            ("PIPENV_IGNORE_VIRTUALENVS", "anything"),
            ("PIPENV_NO_IGNORE_VIRTUALENVS", "0"),
            ("PIPENV_ACTIVE", "1"),
            ("PIPENV_ACTIVE", ""),
        ] {
            let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[
                ("VIRTUAL_ENV", other_env.clone()),
                (opt_out.0, opt_out.1.to_string()),
            ]);
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![site],
                "{}={:?} must send discovery to Pipenv's own venv",
                opt_out.0,
                opt_out.1
            );
        }

        // Opt-out set but Pipenv has no venv yet: still never the activated
        // venv (Pipenv would create a new one, not reuse it).
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[
            ("VIRTUAL_ENV", other_env.clone()),
            ("PIPENV_IGNORE_VIRTUALENVS", "1".to_string()),
        ]);
        std::fs::remove_dir_all(site.ancestors().nth(3).unwrap()).unwrap();
        assert!(!find_local_venv_site_packages_with(&project, &var)
            .await
            .contains(&other_site));

        // Controls: without an opt-out (or with a falsy one) Pipenv does use
        // VIRTUAL_ENV, and a non-Pipenv project always does.
        for extra in [
            vec![],
            vec![("PIPENV_IGNORE_VIRTUALENVS", "0".to_string())],
            vec![("PIPENV_NO_IGNORE_VIRTUALENVS", "1".to_string())],
        ] {
            let mut env = vec![("VIRTUAL_ENV", other_env.clone())];
            env.extend(extra);
            let (_tmp, project, _site, var) = pipenv_project_with_workon_venv(&env);
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![other_site.clone()]
            );
        }
        let (tmp, _project, _site, var) = pipenv_project_with_workon_venv(&[
            ("VIRTUAL_ENV", other_env.clone()),
            ("PIPENV_IGNORE_VIRTUALENVS", "1".to_string()),
        ]);
        let plain = tmp.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&plain, &var).await,
            vec![other_site.clone()]
        );
    }

    /// #334: Pipenv never uses a `venv/` directory, so a stray one must not
    /// shadow the WORKON_HOME venv Pipenv installed into.
    #[tokio::test]
    async fn pipenv_stray_venv_dir_does_not_shadow_the_workon_home_venv() {
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let _stray = fake_venv(&project, "venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![site]
        );
    }

    /// #334: when Pipenv has no venv yet, discovery must not fall back to a
    /// tree Pipenv will never use, such as a stray `venv/`.
    #[tokio::test]
    async fn pipenv_without_its_venv_does_not_fall_back_to_stray_trees() {
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        std::fs::remove_dir_all(site.ancestors().nth(3).unwrap()).unwrap();
        let _stray = fake_venv(&project, "venv");
        assert!(find_local_venv_site_packages_with(&project, &var)
            .await
            .is_empty());
    }

    /// #645: an explicit "not in project" (`PIPENV_VENV_IN_PROJECT` falsy,
    /// `PIPENV_NO_VENV_IN_PROJECT` truthy, or Pipenv 2026.2+'s Pipfile
    /// `[pipenv] venv_in_project = false`) makes only Pipenv 2023.11.14+
    /// ignore a `./.venv` directory (#334); 2018.11 through 2023.10.24 use
    /// an existing `./.venv` directory whatever the setting says. The
    /// version is unknown, so both venvs are returned, WORKON_HOME first,
    /// and `./.venv` alone when it is the only one. An explicit "in project"
    /// makes every version use `./.venv` only, and the environment variable
    /// beats the Pipfile.
    #[tokio::test]
    async fn pipenv_venv_in_project_settings_decide_about_dot_venv() {
        for env in [
            ("PIPENV_VENV_IN_PROJECT", "0"),
            ("PIPENV_VENV_IN_PROJECT", "false"),
            ("PIPENV_VENV_IN_PROJECT", "Off"),
            ("PIPENV_VENV_IN_PROJECT", "no"),
            ("PIPENV_NO_VENV_IN_PROJECT", "1"),
        ] {
            let (_tmp, project, site, var) =
                pipenv_project_with_workon_venv(&[(env.0, env.1.to_string())]);
            let dot = fake_venv(&project, ".venv");
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![site.clone(), dot.clone()],
                "{}={:?}: Pipenv <= 2023.10.24 still uses ./.venv",
                env.0,
                env.1
            );
            // Only `./.venv` exists: that is the venv old Pipenv uses, so
            // it is patched instead of falling through to the global
            // interpreter.
            std::fs::remove_dir_all(site.ancestors().nth(3).unwrap()).unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![dot],
                "{}={:?} with only ./.venv",
                env.0,
                env.1
            );
        }

        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let dot = fake_venv(&project, ".venv");
        std::fs::write(
            project.join("Pipfile"),
            "[packages]\nsix = \"==1.16.0\"\n\n[pipenv]\nvenv_in_project = false\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![site.clone(), dot.clone()],
            "Pipfile venv_in_project = false: only 2026.2+ reads it"
        );
        std::fs::write(
            project.join("Pipfile"),
            "[packages]\nsix = \"==1.16.0\"\n\n[pipenv]\nvenv_in_project = true\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![dot.clone()],
            "Pipfile venv_in_project = true must use ./.venv only"
        );

        for env in [
            ("PIPENV_VENV_IN_PROJECT", "1"),
            ("PIPENV_NO_VENV_IN_PROJECT", "0"),
        ] {
            let (_tmp, project, _site, var) =
                pipenv_project_with_workon_venv(&[(env.0, env.1.to_string())]);
            let dot = fake_venv(&project, ".venv");
            std::fs::write(
                project.join("Pipfile"),
                "[packages]\n\n[pipenv]\nvenv_in_project = false\n",
            )
            .unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![dot],
                "{}={:?} beats the Pipfile and uses ./.venv only",
                env.0,
                env.1
            );
        }
    }

    /// #842: only Pipenv 2026.2+ reads the Pipfile's `[pipenv]
    /// venv_in_project = true`. With no `./.venv`, 2018.11 through 2026.1
    /// keep the venv in WORKON_HOME, so that venv is still found. Every
    /// Pipenv reads a truthy `PIPENV_VENV_IN_PROJECT`: with it, no
    /// `./.venv` still means Pipenv has no venv yet, key or not. Only newer
    /// releases read `PIPENV_NO_VENV_IN_PROJECT`.
    #[tokio::test]
    async fn pipenv_pipfile_in_project_without_dot_venv_finds_workon_venv() {
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        std::fs::write(
            project.join("Pipfile"),
            "[packages]\nsix = \"==1.16.0\"\n\n[pipenv]\nvenv_in_project = true\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![site],
            "Pipenv <= 2026.1 ignores the Pipfile key and uses WORKON_HOME"
        );

        for (env, workon_used) in [
            (("PIPENV_VENV_IN_PROJECT", "1"), false),
            (("PIPENV_VENV_IN_PROJECT", "yes"), false),
            (("PIPENV_NO_VENV_IN_PROJECT", "0"), true),
        ] {
            for pipfile_key in [false, true] {
                let (_tmp, project, site, var) =
                    pipenv_project_with_workon_venv(&[(env.0, env.1.to_string())]);
                if pipfile_key {
                    std::fs::write(
                        project.join("Pipfile"),
                        "[packages]\nsix = \"==1.16.0\"\n\n[pipenv]\nvenv_in_project = true\n",
                    )
                    .unwrap();
                }
                let expected = if workon_used { vec![site] } else { Vec::new() };
                assert_eq!(
                    find_local_venv_site_packages_with(&project, &var).await,
                    expected,
                    "{}={:?}, Pipfile key: {pipfile_key}",
                    env.0,
                    env.1
                );
            }
        }
    }

    /// #334: with nothing explicit, Pipenv up to 2026.1 uses an existing
    /// `./.venv` directory, while 2026.2+ prefers a WORKON_HOME venv that
    /// already exists. The crawler cannot tell the versions apart without
    /// running Pipenv, so it returns both (Pipenv 2026.2+'s choice first),
    /// and either version's venv is patched. With only one of them present,
    /// that one is the answer.
    #[tokio::test]
    async fn pipenv_auto_detected_dot_venv_and_workon_home_venv_are_both_returned() {
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let dot = fake_venv(&project, ".venv");
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![site.clone(), dot.clone()]
        );
        std::fs::remove_dir_all(site.ancestors().nth(3).unwrap()).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![dot]
        );
    }

    /// #546: every Pipenv command loads the project's `.env` (with
    /// `override=True`) before it resolves the venv, so a
    /// `PIPENV_CUSTOM_VENV_NAME` or `WORKON_HOME` set there moves the venv.
    /// Discovery must find that venv instead of falling through to the
    /// global interpreter. The process-environment venv is still returned
    /// after it (older Pipenv cached some settings before loading `.env`).
    #[tokio::test]
    async fn pipenv_dotenv_settings_move_the_venv() {
        // PIPENV_CUSTOM_VENV_NAME in .env, WORKON_HOME exported.
        let (tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let custom = fake_venv(&tmp.path().join("wh"), "myenv");
        std::fs::write(project.join(".env"), "PIPENV_CUSTOM_VENV_NAME=myenv\n").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![custom.clone(), site.clone()]
        );
        // Remove only the default venv (`wh/proj-<hash>`); the site-packages
        // depth under it differs between POSIX and Windows.
        let wh = tmp.path().join("wh");
        let default_root = site.ancestors().find(|a| a.parent() == Some(wh.as_path()));
        std::fs::remove_dir_all(default_root.unwrap()).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![custom.clone()],
            "the .env-named venv alone"
        );

        // PIPENV_DONT_LOAD_ENV: Pipenv skips .env, so does discovery.
        let dont = env_of(&[
            (
                "WORKON_HOME",
                tmp.path().join("wh").to_string_lossy().into_owned(),
            ),
            ("PIPENV_DONT_LOAD_ENV", "1".to_string()),
        ]);
        assert!(find_local_venv_site_packages_with(&project, &dont)
            .await
            .is_empty());

        // WORKON_HOME in .env with nothing exported (python-dotenv syntax:
        // `export`, quotes, inline comments, `${VAR}` interpolation).
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("Pipfile"), "[packages]\nsix = \"==1.16.0\"\n").unwrap();
        let real = std::fs::canonicalize(&project).unwrap();
        let hash = pipenv_venv_hash(&pipenv_path_string(&real.join("Pipfile")));
        // Forward slashes: python-dotenv decodes `\r`, `\t`... inside double
        // quotes, so a quoted Windows path must not carry backslashes.
        let base = tmp.path().to_string_lossy().replace('\\', "/");
        let elsewhere = fake_venv(&tmp.path().join("elsewhere"), &format!("proj-{hash}"));
        let home = env_of(&[(
            "HOME",
            tmp.path().join("home").to_string_lossy().into_owned(),
        )]);
        for dotenv in [
            format!("WORKON_HOME={base}/elsewhere\n"),
            format!("# venvs\nexport WORKON_HOME=\"{base}/elsewhere\"  # here\n"),
            format!("WORKON_HOME='{base}/elsewhere'\n"),
            format!("BASE={base}\nWORKON_HOME=${{BASE}}/elsewhere # comment\n"),
        ] {
            std::fs::write(project.join(".env"), &dotenv).unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &home).await,
                vec![elsewhere.clone()],
                ".env {dotenv:?}"
            );
        }

        // PIPENV_DOTENV_LOCATION names the file (relative to the project).
        std::fs::remove_file(project.join(".env")).unwrap();
        std::fs::write(
            project.join("ci.env"),
            format!("WORKON_HOME={base}/elsewhere\n"),
        )
        .unwrap();
        assert!(find_local_venv_site_packages_with(&project, &home)
            .await
            .is_empty());
        let located = env_of(&[
            (
                "HOME",
                tmp.path().join("home").to_string_lossy().into_owned(),
            ),
            ("PIPENV_DOTENV_LOCATION", "ci.env".to_string()),
        ]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &located).await,
            vec![elsewhere]
        );
    }

    /// #546 / #645: `.env` also carries the in-project setting.
    #[tokio::test]
    async fn pipenv_dotenv_venv_in_project_is_honoured() {
        // `.env` says "in project" and Pipenv has created `./.venv`, so
        // `./.venv` comes first. The process-environment view (nothing
        // explicit) still adds this project's own WORKON_HOME venv after it.
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let dot = fake_venv(&project, ".venv");
        std::fs::write(project.join(".env"), "PIPENV_VENV_IN_PROJECT=1\n").unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![dot.clone(), site.clone()]
        );
        // With no `./.venv` yet, the `.env` "in project" means Pipenv has
        // no venv; only the process view's WORKON_HOME venv remains.
        std::fs::remove_dir_all(project.join(".venv")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![site]
        );
    }

    #[test]
    fn pipenv_2018_dotenv_keeps_legacy_mapping_and_value_rules() {
        let var = env_of(&[("ENV", "process".to_string())]);
        for (text, expected) in [
            (
                "A=${B}\nB=forward\n",
                vec![("A", "forward"), ("B", "forward")],
            ),
            (
                "ENV=file\nA=${ENV}\n",
                vec![("ENV", "file"), ("A", "process")],
            ),
            (
                "A=first\nB=${A}\nA=last\n",
                vec![("A", "last"), ("B", "last")],
            ),
            ("A=first\nA\nB=${A}\n", vec![("A", "first"), ("B", "first")]),
            ("A=${MISSING:-default}\n", vec![("A", "")]),
            ("A='literal\\ntext'\n", vec![("A", "literal\\ntext")]),
            ("A=C:\\Temp\\x\n", vec![("A", "C:\\\\Temp\\\\x")]),
            ("A=é\nB='é'\n", vec![("A", "\\xe9"), ("B", "é")]),
            ("A=path # literal\n", vec![("A", "path # literal")]),
        ] {
            let expected = expected
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>();
            assert_eq!(parse_pipenv_2018_dotenv(text, &var), expected, "{text:?}");
        }
    }

    #[tokio::test]
    async fn pipenv_2020_dotenv_uses_cached_settings_and_dynamic_active_prefix() {
        let (tmp, project, default, base_var) = pipenv_project_with_workon_venv(&[]);
        let default_root = std::fs::read_dir(tmp.path().join("wh"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let leaf = default_root.file_name().unwrap().to_str().unwrap();
        let modern_root = tmp.path().join("modern-workon");
        let legacy_root = tmp.path().join("legacy-workon");
        let modern = fake_venv(&modern_root, leaf);
        let legacy = fake_venv(&legacy_root, leaf);
        let var = |name: &str| match name {
            "BASE" => Some(legacy_root.to_string_lossy().into_owned()),
            _ => base_var(name),
        };
        std::fs::write(
            project.join(".env"),
            format!(
                "BASE={}\nWORKON_HOME=${{BASE}}\nPIPENV_VENV_IN_PROJECT=1\n",
                modern_root.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![default.clone(), legacy, modern.clone()],
            "2020 cached IN_PROJECT before dotenv"
        );
        let already_in_project = |name: &str| {
            if name == "PIPENV_VENV_IN_PROJECT" {
                Some("1".to_string())
            } else {
                var(name)
            }
        };
        assert!(
            find_local_venv_site_packages_with(&project, &already_in_project)
                .await
                .is_empty(),
            "a real cached in-project setting must not fall back to WORKON_HOME"
        );

        let var = |name: &str| {
            if name == "VIRTUAL_ENV" {
                Some(default_root.to_string_lossy().into_owned())
            } else {
                base_var(name)
            }
        };
        std::fs::write(
            project.join(".env"),
            format!(
                "VIRTUAL_ENV={}\nPIPENV_IGNORE_VIRTUALENVS=1\n",
                modern_root.join(leaf).to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![default.clone(), modern],
            "2020 cached IGNORE=false but reads the layered active prefix"
        );
        let already_active = |name: &str| {
            if name == "PIPENV_ACTIVE" {
                Some("1".to_string())
            } else {
                var(name)
            }
        };
        assert_eq!(
            find_local_venv_site_packages_with(&project, &already_active).await,
            vec![default],
            "an existing ACTIVE marker still vetoes the active prefix"
        );
    }

    /// A relative WORKON_HOME names a directory under the project, not
    /// under this process's cwd: `--cwd` scans must still find the venv.
    #[tokio::test]
    async fn pipenv_relative_workon_home_resolves_from_the_project() {
        let (_tmp, project, site, base_var) = pipenv_project_with_workon_venv(&[]);
        let var = |name: &str| {
            if name == "WORKON_HOME" {
                Some("../wh".to_string())
            } else {
                base_var(name)
            }
        };
        let found = find_pipenv_virtualenv_site_packages_with(&project, &var).await;
        let canon = |p: &PathBuf| std::fs::canonicalize(p).unwrap();
        assert_eq!(
            found.iter().map(canon).collect::<Vec<_>>(),
            vec![canon(&site)]
        );
    }

    #[tokio::test]
    async fn pipenv_legacy_dotenv_shell_keeps_its_own_workon_home() {
        let (tmp, project, default, base_var) = pipenv_project_with_workon_venv(&[]);
        let leaf = std::fs::read_dir(tmp.path().join("wh"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name();
        let legacy_root = tmp.path().join("legacy-workon");
        let modern_root = tmp.path().join("modern-workon");
        let legacy = fake_venv(&legacy_root, leaf.to_str().unwrap());
        let modern = fake_venv(&modern_root, leaf.to_str().unwrap());
        let unrelated = fake_venv(&legacy_root, "another-project-12345678");
        let legacy_text = legacy_root.to_string_lossy().replace('\\', "/");
        let modern_text = modern_root.to_string_lossy().replace('\\', "/");
        for (text, process_base, expected) in [
            (
                format!("WORKON_HOME=${{BASE}}\nBASE={legacy_text}\n"),
                None,
                vec![default.clone(), legacy.clone()],
            ),
            (
                format!("BASE={modern_text}\nWORKON_HOME=${{BASE}}\n"),
                Some(legacy_text.clone()),
                vec![modern.clone(), default.clone(), legacy.clone()],
            ),
        ] {
            std::fs::write(project.join(".env"), &text).unwrap();
            let var = |name: &str| {
                if name == "BASE" {
                    process_base.clone()
                } else {
                    base_var(name)
                }
            };
            let found = find_local_venv_site_packages_with(&project, &var).await;
            assert_eq!(found, expected, "dotenv {text:?}");
            assert!(!found.contains(&unrelated));
            let legacy_disabled = |name: &str| {
                if name == "PIPENV_DONT_LOAD_ENV" {
                    Some("0".to_string())
                } else {
                    var(name)
                }
            };
            let without_legacy = expected
                .into_iter()
                .filter(|site| site != &legacy)
                .collect::<Vec<_>>();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &legacy_disabled).await,
                without_legacy,
                "cached generations treat nonempty 0 as true, while current dotenv still loads"
            );
            let disabled = |name: &str| {
                if name == "PIPENV_DONT_LOAD_ENV" {
                    Some("1".to_string())
                } else {
                    var(name)
                }
            };
            assert_eq!(
                find_local_venv_site_packages_with(&project, &disabled).await,
                vec![default.clone()]
            );
        }
    }

    #[test]
    fn dotenv_bindings_match_native_quotes_and_record_boundaries() {
        let var = env_of(&[("NAME", "ambient".to_string())]);
        for (text, expected) in [
            (
                "NAME=actual\nCUSTOM='${NAME}'\n",
                vec![("NAME", "actual"), ("CUSTOM", "actual")],
            ),
            ("'CUSTOM'=actual\n", vec![("CUSTOM", "actual")]),
            ("export\tCUSTOM=actual\n", vec![("CUSTOM", "actual")]),
            (
                "CUSTOM=actual\nAPP=\"first\nCUSTOM=decoy\nlast\"\n",
                vec![("CUSTOM", "actual"), ("APP", "first\nCUSTOM=decoy\nlast")],
            ),
            (
                "CUSTOM=actual\nCUSTOM=\"decoy\" trailing\n",
                vec![("CUSTOM", "actual")],
            ),
            (
                "CUSTOM=actual\nCUSTOM=\"decoy\n",
                vec![("CUSTOM", "actual")],
            ),
            ("NAME\nCUSTOM=${NAME:-default}\n", vec![("CUSTOM", "")]),
            (
                "NAME=first\nNAME\nCUSTOM=${NAME:-default}\n",
                vec![("CUSTOM", "")],
            ),
            (
                "CUSTOM=actual\t# first # second\n",
                vec![("CUSTOM", "actual")],
            ),
            (
                "CUSTOM=${NAME:unsupported}\n",
                vec![("CUSTOM", "${NAME:unsupported}")],
            ),
            (
                "APP='first\r\nsecond'\rCUSTOM=actual\r",
                vec![("APP", "first\nsecond"), ("CUSTOM", "actual")],
            ),
        ] {
            let expected = expected
                .into_iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect::<Vec<_>>();
            assert_eq!(parse_dotenv(text, &var), expected, "dotenv input {text:?}");
        }
    }

    #[tokio::test]
    async fn pipenv_dotenv_syntax_keeps_the_native_project_environment() {
        let (tmp, project, default, var) = pipenv_project_with_workon_venv(&[]);
        let actual = fake_venv(&tmp.path().join("wh"), "actual");
        let decoy = fake_venv(&tmp.path().join("wh"), "decoy");
        for dotenv in [
            "NAME=actual\nPIPENV_CUSTOM_VENV_NAME='${NAME}'\n",
            "'PIPENV_CUSTOM_VENV_NAME'=actual\n",
            "export\tPIPENV_CUSTOM_VENV_NAME=actual\n",
            "PIPENV_CUSTOM_VENV_NAME=actual\nAPP_SETTINGS=\"first\nPIPENV_CUSTOM_VENV_NAME=decoy\nlast\"\n",
        ] {
            std::fs::write(project.join(".env"), dotenv).unwrap();
            let found = find_local_venv_site_packages_with(&project, &var).await;
            assert_eq!(found, vec![actual.clone(), default.clone()], "dotenv {dotenv:?}");
            assert!(!found.contains(&decoy), "text inside a quoted value is not a setting");
        }
    }

    #[tokio::test]
    async fn pipenv_dotenv_active_settings_are_resolved_per_view() {
        let (tmp, project, default, base_var) = pipenv_project_with_workon_venv(&[]);
        let actual_root = tmp.path().join("wh/actual");
        let actual = fake_venv(&tmp.path().join("wh"), "actual");
        let ambient_root = tmp.path().join("ambient");
        let ambient = fake_venv(tmp.path(), "ambient");
        // An empty active prefix is falsy, not the project directory.
        let _project_lib = fake_venv(&project, "");
        let var = |key: &str| match key {
            "VIRTUAL_ENV" => Some(ambient_root.to_string_lossy().into_owned()),
            _ => base_var(key),
        };
        for dotenv in [
            "PIPENV_IGNORE_VIRTUALENVS=1\nPIPENV_CUSTOM_VENV_NAME=actual\n".to_string(),
            "PIPENV_ACTIVE=1\nPIPENV_CUSTOM_VENV_NAME=actual\n".to_string(),
            format!(
                "VIRTUAL_ENV='{}'\n",
                actual_root.to_string_lossy().replace('\\', "/")
            ),
            "VIRTUAL_ENV=../wh/actual\n".to_string(),
            "VIRTUAL_ENV=\nPIPENV_CUSTOM_VENV_NAME=actual\n".to_string(),
        ] {
            std::fs::write(project.join(".env"), &dotenv).unwrap();
            let found = find_local_venv_site_packages_with(&project, &var)
                .await
                .into_iter()
                .map(|site| site.canonicalize().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                found,
                // Legacy shell ignores custom names and takes this
                // project's own default even when an ambient env exists.
                vec![
                    actual.canonicalize().unwrap(),
                    ambient.canonicalize().unwrap(),
                    default.canonicalize().unwrap(),
                ],
                "dotenv {dotenv:?}"
            );
        }
        std::fs::write(project.join(".env"), "PIPENV_IGNORE_VIRTUALENVS=0\n").unwrap();
        let ignored = |key: &str| match key {
            "PIPENV_IGNORE_VIRTUALENVS" => Some("1".to_string()),
            _ => var(key),
        };
        assert_eq!(
            find_local_venv_site_packages_with(&project, &ignored).await,
            vec![ambient.clone(), default],
            "dotenv can clear a process-level opt-out"
        );
        std::fs::write(
            project.join(".env"),
            "PIPENV_IGNORE_VIRTUALENVS=1\nPIPENV_CUSTOM_VENV_NAME=actual\n",
        )
        .unwrap();
        let disabled = |key: &str| match key {
            "PIPENV_DONT_LOAD_ENV" => Some("1".to_string()),
            _ => var(key),
        };
        assert_eq!(
            find_local_venv_site_packages_with(&project, &disabled).await,
            vec![ambient]
        );
    }

    #[test]
    fn dotenv_parsing_follows_python_dotenv() {
        let var = env_of(&[("OUTER", "out".to_string())]);
        let text = "\
# comment
export A=1
B = two words  # trailing
C=\"quoted # not a comment\"
D='single ${OUTER}'
E=\"line\\nbreak\"
F=${A}-${OUTER}-${MISSING:-dflt}
H=\"C:\\Users\\dev\\Temp\"
I='it\\'s'
J='C:\\Temp\\x'
NOVALUE
G=
=skipped
";
        let parsed = parse_dotenv(text, &var);
        let get = |k: &str| parsed.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("A"), Some("1"));
        assert_eq!(get("B"), Some("two words"));
        assert_eq!(get("C"), Some("quoted # not a comment"));
        assert_eq!(get("D"), Some("single out"));
        assert_eq!(get("E"), Some("line\nbreak"));
        assert_eq!(get("F"), Some("1-out-dflt"));
        assert_eq!(get("NOVALUE"), None);
        assert_eq!(get("G"), Some(""));
        // Unknown escapes stay literal (Windows paths); `\'` and `\\` decode.
        assert_eq!(get("H"), Some(r"C:\Users\dev\Temp"));
        assert_eq!(get("I"), Some("it's"));
        assert_eq!(get("J"), Some(r"C:\Temp\x"));
        assert_eq!(parsed.len(), 10);
    }

    #[tokio::test]
    async fn pipenv_case_insensitive_fallback_matches_recased_directory() {
        // Pipenv on a case-insensitive filesystem reuses `<Recased>-<hash>`
        // where the hash was computed over the location with the recased
        // name spliced in (`_get_virtualenv_hash`'s fallback loop).
        let tmp = tempfile::tempdir().unwrap();
        // Pipenv's fallback (mirrored here) splits the directory name at its
        // LAST dash, so a hash that contains a dash is invisible to Pipenv
        // itself; pick a project name whose recased hash has none.
        let (project, recased_hash) = (0..64)
            .map(|i| {
                let project = tmp.path().join(format!("proj{i}"));
                std::fs::create_dir_all(&project).unwrap();
                let real = std::fs::canonicalize(&project).unwrap();
                let location = pipenv_path_string(&real.join("Pipfile"));
                let recased = location.replace(&format!("proj{i}"), &format!("Proj{i}"));
                (project, pipenv_venv_hash(&recased))
            })
            .find(|(_, hash)| !hash.contains('-'))
            .expect("some project name yields a dash-free hash");
        let name = project.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(project.join("Pipfile"), "[packages]\n").unwrap();
        let workon = tmp.path().join("wh");
        std::fs::create_dir_all(&workon).unwrap();
        let recased_name = name.replacen("proj", "Proj", 1);
        let recased = fake_venv(&workon, &format!("{recased_name}-{recased_hash}"));
        let _wrong = fake_venv(&workon, &format!("{recased_name}-CCCCCCCC"));
        let workon_str = workon.to_string_lossy().into_owned();
        let var = move |name: &str| match name {
            "WORKON_HOME" => Some(workon_str.clone()),
            _ => None,
        };
        assert_eq!(
            find_pipenv_virtualenv_site_packages_with(&project, &var).await,
            vec![recased]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hatch_discovery_does_not_block_on_fifo_configuration() {
        for filename in ["pyproject.toml", "poetry.toml"] {
            let directory = tempfile::tempdir().unwrap();
            let fifo = directory.path().join(filename);
            if filename == "poetry.toml" {
                std::fs::write(
                    directory.path().join("pyproject.toml"),
                    "[tool.poetry]\nname='hatch-project'\n",
                )
                .unwrap();
            }
            assert!(tokio::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .await
                .unwrap()
                .success());
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                find_poetry_virtualenv_site_packages(directory.path()),
            )
            .await;
            if result.is_err() {
                let release = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&fifo)
                    .unwrap();
                drop(release);
            }
            assert!(result.unwrap().is_empty(), "{filename}");
        }
    }

    /// A `Pipfile.lock` alone marks a Pipenv project, so a FIFO `Pipfile`
    /// beside it reaches the `[pipenv] venv_in_project` lookup, which must
    /// not block on it.
    #[cfg(unix)]
    #[tokio::test]
    async fn pipenv_discovery_does_not_block_on_fifo_pipfile() {
        let (_tmp, project, site, var) = pipenv_project_with_workon_venv(&[]);
        let _dot = fake_venv(&project, ".venv");
        std::fs::remove_file(project.join("Pipfile")).unwrap();
        std::fs::write(project.join("Pipfile.lock"), "{}").unwrap();
        let fifo = project.join("Pipfile");
        assert!(tokio::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .await
            .unwrap()
            .success());
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            find_local_venv_site_packages_with(&project, &var),
        )
        .await;
        if result.is_err() {
            let release = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&fifo)
                .unwrap();
            drop(release);
        }
        let found = result.expect("discovery blocked on a FIFO Pipfile");
        assert_eq!(found.first(), Some(&site));
    }

    // ── Poetry out-of-tree virtualenv discovery ─────────────────────────────

    /// Known-answer vectors computed with Poetry's own algorithm
    /// (`EnvManager.generate_env_name`): lowercase, shell-hostile characters
    /// to `_`, 42-char cap, `-`, first 8 chars of url-safe-b64(sha256(cwd)).
    #[test]
    fn poetry_env_name_prefix_matches_poetry_generate_env_name() {
        assert_eq!(
            poetry_env_name_prefix("poetry-patch-fixture", "/tmp/socket-patch-poetry-fixture"),
            "poetry-patch-fixture-SmzYEVFn"
        );
        assert_eq!(
            poetry_env_name_prefix("My.Project", "/Users/dev/My Project"),
            "my.project-0aTnNZ0w"
        );
        let long = "a".repeat(60);
        let prefix = poetry_env_name_prefix(&format!("we ird$name`{long}"), "/x");
        assert!(prefix.starts_with("we_ird_name_"));
        assert_eq!(prefix.rsplit_once('-').unwrap().0.chars().count(), 42);
        assert_eq!(prefix.rsplit_once('-').unwrap().1.len(), 8);
    }

    /// poetry-core 2.x: `[project] name`, then `[tool.poetry] name`, then
    /// `"non-package-mode"` (#327 cases 1 and 2). The `[tool.poetry]` /
    /// placeholder candidates stay in the list for Poetry 1.8, which ignores
    /// `[project]`.
    #[test]
    fn poetry_project_names_follow_poetry_core_precedence() {
        assert_eq!(
            poetry_project_names(
                "[tool.poetry]\nname = \"Flask_Login\"\n[project]\nname = \"other\"\n"
            ),
            vec![
                "other".to_string(),
                "flask-login".to_string(),
                "Flask_Login".to_string()
            ]
        );
        assert_eq!(
            poetry_project_names("[tool.poetry]\nname = \"Flask_Login\"\n"),
            vec!["flask-login".to_string(), "Flask_Login".to_string()]
        );
        assert_eq!(
            poetry_project_names(
                "[project]\nname = \"my-app\"\n[tool.poetry]\npackage-mode = false\n"
            ),
            vec!["my-app".to_string(), "non-package-mode".to_string()]
        );
        assert_eq!(
            poetry_project_names("[tool.poetry]\npackage-mode = false\n"),
            vec!["non-package-mode".to_string()]
        );
        assert!(poetry_project_names("not toml [").is_empty());
    }

    /// Known answers from CPython's `ntpath.normcase` and Poetry's
    /// `generate_env_name`: the verbatim `\\?\` prefix `canonicalize` adds on
    /// Windows must not reach the hash (#329).
    #[test]
    fn windows_normcase_drops_the_verbatim_prefix_like_python_realpath() {
        let local = r"\\?\C:\Users\RunnerAdmin\AppData\Local\Temp\agent-named";
        assert_eq!(
            windows_normcase(local),
            r"c:\users\runneradmin\appdata\local\temp\agent-named"
        );
        assert_eq!(
            poetry_env_name_prefix("probe-named", &windows_normcase(local)),
            "probe-named-vC9KVdIy"
        );
        let unc = r"\\?\UNC\Server\Share\Proj";
        assert_eq!(windows_normcase(unc), r"\\server\share\proj");
        assert_eq!(
            poetry_env_name_prefix("probe-named", &windows_normcase(unc)),
            "probe-named-KJ5ISM87"
        );
        assert_eq!(windows_normcase("C:/Work/Proj"), r"c:\work\proj");
    }

    #[cfg(windows)]
    #[test]
    fn poetry_normalized_cwd_has_no_verbatim_prefix_on_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let normalized = poetry_normalized_cwd(tmp.path());
        assert!(!normalized.starts_with(r"\\?\"), "{normalized}");
        assert_eq!(normalized, normalized.to_lowercase());
    }

    #[test]
    fn poetry_virtualenv_config_layers_and_templates() {
        let local = PoetryVirtualenvConfig::from_toml(
            "[virtualenvs]\nin-project = false\npath = \"{cache-dir}/venvs\"\n",
        );
        let user = PoetryVirtualenvConfig::from_toml(
            "cache-dir = \"/srv/poetry-cache\"\n[virtualenvs]\ncreate = false\n",
        );
        let env = PoetryVirtualenvConfig::from_env(|k| match k {
            "POETRY_VIRTUALENVS_CREATE" => Some("true".into()),
            _ => None,
        });
        let merged = env.or(local).or(user);
        assert_eq!(merged.create, Some(true), "env beats config.toml");
        assert_eq!(merged.in_project, Some(false));
        assert_eq!(merged.path.as_deref(), Some("{cache-dir}/venvs"));
        assert_eq!(merged.cache_dir.as_deref(), Some("/srv/poetry-cache"));
        let var = |k: &str| match k {
            "HOME" => Some("/home/dev".to_string()),
            _ => None,
        };
        let cwd = Path::new("/home/dev/proj");
        assert_eq!(
            poetry_virtualenvs_root(cwd, &merged, &var),
            Some(PathBuf::from("/srv/poetry-cache/venvs"))
        );
        // Poetry has no `{project-dir}` key, so `Config.process()` keeps
        // the text and the relative result lands under the cwd (#608).
        let project_local = PoetryVirtualenvConfig {
            path: Some("{project-dir}/.envs".into()),
            ..Default::default()
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &project_local, &var),
            Some(PathBuf::from("/home/dev/proj/{project-dir}/.envs"))
        );
        let tilde = PoetryVirtualenvConfig {
            path: Some("~/venvs".into()),
            ..Default::default()
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &tilde, &var),
            Some(PathBuf::from("/home/dev/venvs"))
        );
        for disabled in [PoetryVirtualenvConfig {
            create: Some(false),
            ..Default::default()
        }] {
            assert_eq!(poetry_virtualenvs_root(cwd, &disabled, &var), None);
        }
        // `in-project = true` does not move the root (#476).
        let in_project = PoetryVirtualenvConfig {
            in_project: Some(true),
            ..Default::default()
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &in_project, &var),
            poetry_virtualenvs_root(cwd, &PoetryVirtualenvConfig::default(), &var)
        );
        // Defaults resolve against the platform cache dir; with no home at all
        // there is nothing to resolve against.
        let default = PoetryVirtualenvConfig::default();
        assert!(poetry_virtualenvs_root(cwd, &default, &var).is_some());
        assert_eq!(
            poetry_virtualenvs_root(cwd, &default, &|_: &str| None),
            None
        );
    }

    /// `virtualenvs.path` and `cache-dir` go through Poetry's
    /// `Config.process()`: `{cache-dir}` and `{data-dir}` (Poetry >= 2.1)
    /// are substituted, any other `{key}` is kept literally (#608).
    #[test]
    fn poetry_virtualenvs_path_mirrors_config_process() {
        let cwd = Path::new("/home/dev/proj");
        let root = |config: PoetryVirtualenvConfig, vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let var = move |k: &str| {
                vars.iter()
                    .find(|(name, _)| name == k)
                    .map(|(_, v)| v.clone())
            };
            poetry_virtualenvs_root(cwd, &config, &var)
        };
        let path = |p: &str| PoetryVirtualenvConfig {
            path: Some(p.into()),
            ..Default::default()
        };

        // `{data-dir}` follows the `data-dir` setting (POETRY_DATA_DIR, then
        // the config files), then POETRY_HOME.
        let env = |k: &str| match k {
            "POETRY_DATA_DIR" => Some("/srv/pd".to_string()),
            _ => None,
        };
        assert_eq!(
            root(
                PoetryVirtualenvConfig::from_env(env).or(path("{data-dir}/venvs")),
                &[("HOME", "/home/dev"), ("POETRY_HOME", "/opt/poetry")]
            ),
            Some(PathBuf::from("/srv/pd/venvs"))
        );
        assert_eq!(
            root(
                path("{data-dir}/venvs"),
                &[("HOME", "/home/dev"), ("POETRY_HOME", "/opt/poetry")]
            ),
            Some(PathBuf::from("/opt/poetry/venvs"))
        );
        let from_toml = PoetryVirtualenvConfig::from_toml(
            "data-dir = \"~/pdata\"\n[virtualenvs]\npath = \"{data-dir}/venvs\"\n",
        );
        assert_eq!(
            root(
                from_toml,
                &[("HOME", "/home/dev"), ("POETRY_HOME", "/opt/poetry")]
            ),
            Some(PathBuf::from("/home/dev/pdata/venvs"))
        );
        let env = PoetryVirtualenvConfig::from_env(|k| match k {
            "POETRY_DATA_DIR" => Some("/env/pd".into()),
            _ => None,
        });
        assert_eq!(env.data_dir.as_deref(), Some("/env/pd"));

        // `cache-dir` is processed too, so `{data-dir}` inside it moves
        // the default `<cache-dir>/virtualenvs` root.
        let cache = PoetryVirtualenvConfig {
            cache_dir: Some("{data-dir}/cache".into()),
            ..Default::default()
        };
        assert_eq!(
            root(cache, &[("HOME", "/home/dev"), ("POETRY_HOME", "/srv/pd")]),
            Some(PathBuf::from("/srv/pd/cache/virtualenvs"))
        );

        // Unknown keys stay literal; `{cache-dir}` still resolves next to
        // them.
        let unknown = PoetryVirtualenvConfig {
            cache_dir: Some("/c".into()),
            ..path("{cache-dir}/{nope}/venvs")
        };
        assert_eq!(
            root(unknown, &[("HOME", "/home/dev")]),
            Some(PathBuf::from("/c/{nope}/venvs"))
        );
    }

    /// Poetry's default data dir is platformdirs' roaming user data dir.
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    #[test]
    fn poetry_data_dir_defaults_to_xdg_data_home_on_linux() {
        let cwd = Path::new("/home/dev/proj");
        let config = PoetryVirtualenvConfig {
            path: Some("{data-dir}/venvs".into()),
            ..Default::default()
        };
        let home_only = |k: &str| (k == "HOME").then(|| "/home/dev".to_string());
        assert_eq!(
            poetry_virtualenvs_root(cwd, &config, &home_only),
            Some(PathBuf::from("/home/dev/.local/share/pypoetry/venvs"))
        );
        let xdg = |k: &str| match k {
            "HOME" => Some("/home/dev".to_string()),
            "XDG_DATA_HOME" => Some("/xdg".to_string()),
            _ => None,
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &config, &xdg),
            Some(PathBuf::from("/xdg/pypoetry/venvs"))
        );
        // platformdirs ignores a relative XDG_DATA_HOME.
        let relative = |k: &str| match k {
            "HOME" => Some("/home/dev".to_string()),
            "XDG_DATA_HOME" => Some("rel".to_string()),
            _ => None,
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &config, &relative),
            Some(PathBuf::from("/home/dev/.local/share/pypoetry/venvs"))
        );
    }

    /// Poetry 1.1 drops unknown placeholders. Its project-owned env must
    /// remain visible even if an unrelated literal-generation parent exists.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn poetry_virtualenvs_path_falls_back_to_poetry_1_1_placement() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, legacy, prefix) = poetry_fixture(tmp.path(), "", &["3.11"]);
        let template = format!("{{project-dir}}{}", legacy.display());
        std::fs::write(
            project.join("poetry.toml"),
            format!("[virtualenvs]\npath = {template:?}\n"),
        )
        .unwrap();
        std::fs::create_dir_all(project.join(&template)).unwrap();
        let var = poetry_env(tmp.path(), &[]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![poetry_site(
                &legacy.join(format!("{prefix}-py3.11")),
                "3.11"
            )]
        );
    }

    /// End to end against the filesystem: a Poetry project with no `.venv`
    /// finds the virtualenv(s) Poetry placed under `virtualenvs.path`, every
    /// interpreter minor, and stops looking once the project opts into
    /// `in-project` venvs.
    #[tokio::test]
    #[serial_test::serial]
    async fn poetry_out_of_tree_virtualenvs_are_discovered_without_a_dot_venv() {
        struct Guard(Vec<(&'static str, Option<String>)>);
        impl Guard {
            fn new(overrides: &[(&'static str, Option<&str>)]) -> Self {
                let prev = overrides
                    .iter()
                    .map(|(k, v)| {
                        let old = std::env::var(k).ok();
                        match v {
                            Some(v) => std::env::set_var(k, v),
                            None => std::env::remove_var(k),
                        }
                        (*k, old)
                    })
                    .collect();
                Guard(prev)
            }
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                for (k, old) in &self.0 {
                    match old {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[tool.poetry]\nname = \"Poetry_Patch.Fixture\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(project.join("poetry.lock"), "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n[metadata]\nlock-version = \"2.1\"\n").unwrap();
        let venvs = tmp.path().join("venvs");
        let prefix =
            poetry_env_name_prefix("poetry-patch-fixture", &poetry_normalized_cwd(&project));
        let site = |venv: &Path, minor: &str| {
            if cfg!(windows) {
                venv.join("Lib").join("site-packages")
            } else {
                venv.join("lib")
                    .join(format!("python{minor}"))
                    .join("site-packages")
            }
        };
        let venv312 = venvs.join(format!("{prefix}-py3.12"));
        let venv311 = venvs.join(format!("{prefix}-py3.11"));
        let other = venvs.join("someone-else-AAAAAAAA-py3.12");
        for (venv, minor) in [(&venv312, "3.12"), (&venv311, "3.11"), (&other, "3.12")] {
            std::fs::create_dir_all(site(venv, minor)).unwrap();
        }
        let _guard = Guard::new(&[
            ("VIRTUAL_ENV", None),
            // Poetry takes a non-base conda env like an activated venv.
            ("CONDA_PREFIX", None),
            ("POETRY_VIRTUALENVS_PATH", Some(venvs.to_str().unwrap())),
            ("POETRY_VIRTUALENVS_IN_PROJECT", None),
            ("POETRY_VIRTUALENVS_CREATE", None),
            ("POETRY_CACHE_DIR", None),
            (
                "POETRY_CONFIG_DIR",
                Some(tmp.path().join("no-config").to_str().unwrap()),
            ),
        ]);

        let found = find_local_venv_site_packages(&project).await;
        assert_eq!(
            found,
            vec![site(&venv311, "3.11"), site(&venv312, "3.12")],
            "{found:?}"
        );

        // A project-local `.venv` wins and the out-of-tree probe is skipped.
        std::fs::create_dir_all(site(&project.join(".venv"), "3.12")).unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&project.join(".venv"), "3.12")]
        );
        std::fs::remove_dir_all(project.join(".venv")).unwrap();

        // `poetry.toml` opting into in-project venvs with no `./.venv` yet
        // keeps Poetry on its existing out-of-tree env (#476); disabling
        // creation means Poetry never used the shared root.
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\nin-project = true\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&venv311, "3.11"), site(&venv312, "3.12")]
        );
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\ncreate = false\n",
        )
        .unwrap();
        assert!(find_local_venv_site_packages(&project).await.is_empty());
        std::fs::remove_file(project.join("poetry.toml")).unwrap();

        // #327 case 3: an explicit `in-project = false` means Poetry never
        // uses `./.venv`, even when one exists; the stray `.venv` loses.
        std::fs::create_dir_all(site(&project.join(".venv"), "3.12")).unwrap();
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\nin-project = false\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&venv311, "3.11"), site(&venv312, "3.12")]
        );
        std::fs::remove_file(project.join("poetry.toml")).unwrap();
        std::fs::remove_dir_all(project.join(".venv")).unwrap();

        // Poetry never looks at `./venv`: with no `./.venv` its out-of-tree
        // env is still the one it installed into.
        std::fs::create_dir_all(site(&project.join("venv"), "3.12")).unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&venv311, "3.11"), site(&venv312, "3.12")]
        );
        // ...nor when Poetry has no env at all: nothing is installed for
        // the project yet, and an activated `./venv` arrives through
        // `VIRTUAL_ENV` instead (#671, #1023).
        let venv_only = tmp.path().join("venv-only");
        std::fs::create_dir_all(site(&venv_only.join("venv"), "3.12")).unwrap();
        std::fs::write(
            venv_only.join("pyproject.toml"),
            "[tool.poetry]\nname = \"venv-only\"\n",
        )
        .unwrap();
        assert!(find_local_venv_site_packages(&venv_only).await.is_empty());
        std::fs::remove_dir_all(project.join("venv")).unwrap();

        // #327 case 1: a nameless `package-mode = false` project. Poetry
        // names its env `non-package-mode-<hash>-py<X.Y>`.
        std::fs::write(
            project.join("pyproject.toml"),
            "[tool.poetry]\npackage-mode = false\n",
        )
        .unwrap();
        let nameless = venvs.join(format!(
            "{}-py3.12",
            poetry_env_name_prefix("non-package-mode", &poetry_normalized_cwd(&project))
        ));
        std::fs::create_dir_all(site(&nameless, "3.12")).unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&nameless, "3.12")]
        );

        // #327 case 2: Poetry 2 names the env after `[project] name` when both
        // tables carry one, even though `[tool.poetry] name` has a venv too.
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"pep-name\"\n[tool.poetry]\nname = \"poetry-patch-fixture\"\n",
        )
        .unwrap();
        let pep = venvs.join(format!(
            "{}-py3.12",
            poetry_env_name_prefix("pep-name", &poetry_normalized_cwd(&project))
        ));
        std::fs::create_dir_all(site(&pep, "3.12")).unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&pep, "3.12")]
        );
        // With only the legacy-named env on disk (Poetry 1.8 ignores
        // `[project]`), that one is found.
        std::fs::remove_dir_all(&pep).unwrap();
        assert_eq!(
            find_local_venv_site_packages(&project).await,
            vec![site(&venv311, "3.11"), site(&venv312, "3.12")]
        );

        // Not a Poetry project (no lock, no [tool.poetry]): untouched.
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"poetry-patch-fixture\"\n",
        )
        .unwrap();
        std::fs::remove_file(project.join("poetry.lock")).unwrap();
        assert!(find_local_venv_site_packages(&project).await.is_empty());
    }

    /// A Poetry project at `<tmp>/proj` whose `poetry.toml` points
    /// `virtualenvs.path` at `<tmp>/venvs` (plus `extra_config` lines under
    /// `[virtualenvs]`), with one out-of-tree env per minor in `minors`.
    /// Returns `(project, venvs root, env name prefix)`.
    fn poetry_fixture(
        tmp: &Path,
        extra_config: &str,
        minors: &[&str],
    ) -> (PathBuf, PathBuf, String) {
        let project = tmp.join("proj");
        let venvs = tmp.join("venvs");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[tool.poetry]\nname = \"envmulti\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            project.join("poetry.toml"),
            format!(
                "[virtualenvs]\npath = {:?}\n{extra_config}",
                venvs.to_string_lossy()
            ),
        )
        .unwrap();
        let prefix = poetry_env_name_prefix("envmulti", &poetry_normalized_cwd(&project));
        for minor in minors {
            std::fs::create_dir_all(poetry_site(
                &venvs.join(format!("{prefix}-py{minor}")),
                minor,
            ))
            .unwrap();
        }
        (project, venvs, prefix)
    }

    fn poetry_site(venv: &Path, minor: &str) -> PathBuf {
        if cfg!(windows) {
            venv.join("Lib").join("site-packages")
        } else {
            venv.join("lib")
                .join(format!("python{minor}"))
                .join("site-packages")
        }
    }

    /// An environment with nothing set but a home that holds no Poetry
    /// config, so only the fixture's `poetry.toml` decides.
    fn poetry_env<'a>(
        tmp: &'a Path,
        extra: &'a [(&'a str, String)],
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |name: &str| {
            if let Some((_, v)) = extra.iter().find(|(k, _)| *k == name) {
                return Some(v.clone());
            }
            match name {
                "HOME" => Some(tmp.join("home").to_string_lossy().into_owned()),
                "POETRY_CONFIG_DIR" => Some(tmp.join("no-config").to_string_lossy().into_owned()),
                _ => None,
            }
        }
    }

    /// #526: with several `<name>-<hash>-py*` envs, Poetry uses the one
    /// `poetry env use` recorded in `<virtualenvs.path>/envs.toml`, not the
    /// alphabetically first one.
    #[tokio::test]
    #[serial_test::serial]
    async fn poetry_envs_toml_activated_env_is_the_only_one_probed() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venvs, prefix) =
            poetry_fixture(tmp.path(), "", &["3.10", "3.11", "3.12", "3.9"]);
        let var = poetry_env(tmp.path(), &[]);
        for minor in ["3.12", "3.9", "3.11"] {
            std::fs::write(
                venvs.join("envs.toml"),
                format!("[{prefix}]\nminor = \"{minor}\"\npatch = \"{minor}.4\"\n\n[other-AAAAAAAA]\nminor = \"3.10\"\n"),
            )
            .unwrap();
            assert_eq!(
                find_local_venv_site_packages_with(&project, &var).await,
                vec![poetry_site(
                    &venvs.join(format!("{prefix}-py{minor}")),
                    minor
                )],
                "activated {minor}"
            );
        }
        // An envs.toml that names other projects only changes nothing: every
        // env of this project is still a candidate.
        std::fs::write(
            venvs.join("envs.toml"),
            "[other-AAAAAAAA]\nminor = \"3.10\"\n",
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var)
                .await
                .len(),
            4
        );
    }

    /// #526 (second trigger): once `envs.toml` names the project, Poetry
    /// ignores an unrelated activated `VIRTUAL_ENV`; without an entry it
    /// still uses it. A conda `base` env does not count as "in a venv".
    #[tokio::test]
    #[serial_test::serial]
    async fn poetry_envs_toml_entry_overrides_virtual_env() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venvs, prefix) = poetry_fixture(tmp.path(), "", &["3.11", "3.12"]);
        let other = tmp.path().join("other");
        std::fs::create_dir_all(poetry_site(&other, "3.11")).unwrap();
        let active = [("VIRTUAL_ENV", other.to_string_lossy().into_owned())];
        let var = poetry_env(tmp.path(), &active);
        std::fs::write(
            venvs.join("envs.toml"),
            format!("[{prefix}]\nminor = \"3.12\"\n"),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![poetry_site(&venvs.join(format!("{prefix}-py3.12")), "3.12")]
        );
        std::fs::remove_file(venvs.join("envs.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![poetry_site(&other, "3.11")]
        );
        // Poetry treats `CONDA_PREFIX` like `VIRTUAL_ENV`, except in conda's
        // `base` env.
        let conda = [
            ("CONDA_PREFIX", other.to_string_lossy().into_owned()),
            ("CONDA_DEFAULT_ENV", "work".to_string()),
        ];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &conda)).await,
            vec![poetry_site(&other, "3.11")]
        );
        let base = [
            ("CONDA_PREFIX", other.to_string_lossy().into_owned()),
            ("CONDA_DEFAULT_ENV", "base".to_string()),
        ];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &base))
                .await
                .len(),
            2,
            "conda base is not an activated venv for Poetry"
        );
    }

    /// #476: `virtualenvs.in-project = true` only means `./.venv` when it
    /// exists (`EnvManager.in_project_venv_exists`); otherwise Poetry keeps
    /// installing into its existing out-of-tree env.
    #[tokio::test]
    #[serial_test::serial]
    async fn poetry_in_project_true_without_dot_venv_keeps_the_out_of_tree_env() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, venvs, prefix) = poetry_fixture(tmp.path(), "in-project = true\n", &["3.11"]);
        let env311 = poetry_site(&venvs.join(format!("{prefix}-py3.11")), "3.11");
        let var = poetry_env(tmp.path(), &[]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![env311.clone()]
        );
        // The same through POETRY_VIRTUALENVS_IN_PROJECT.
        std::fs::write(
            project.join("poetry.toml"),
            format!("[virtualenvs]\npath = {:?}\n", venvs.to_string_lossy()),
        )
        .unwrap();
        let flag = [("POETRY_VIRTUALENVS_IN_PROJECT", "true".to_string())];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &flag)).await,
            vec![env311.clone()]
        );
        // Once `./.venv` exists it is the project's env.
        let dot_venv = poetry_site(&project.join(".venv"), "3.12");
        std::fs::create_dir_all(&dot_venv).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &flag)).await,
            vec![dot_venv]
        );
    }

    /// #671: with `virtualenvs.create = false`, Poetry installs into an
    /// existing in-project `./.venv` (unless `in-project = false`), else the
    /// interpreter it runs under. It never uses `./venv`, so a stray tree
    /// there (or a `.venv` that `in-project = false` rules out) must not
    /// shadow the system env, which the global fallback then covers.
    #[tokio::test]
    async fn poetry_create_false_ignores_a_stray_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, _) = poetry_fixture(tmp.path(), "create = false\n", &[]);
        let stray = poetry_site(&project.join("venv"), "3.11");
        std::fs::create_dir_all(&stray).unwrap();
        let var = poetry_env(tmp.path(), &[]);
        assert!(
            find_local_venv_site_packages_with(&project, &var)
                .await
                .is_empty(),
            "create = false never uses ./venv"
        );
        assert!(
            !poetry_owns_project_env(&project, &var).await,
            "create = false installs into the system env"
        );

        // The same through POETRY_VIRTUALENVS_CREATE.
        let (project2, _, _) = poetry_fixture(&tmp.path().join("env"), "", &[]);
        std::fs::create_dir_all(poetry_site(&project2.join("venv"), "3.11")).unwrap();
        let flag = [("POETRY_VIRTUALENVS_CREATE", "false".to_string())];
        let flag_var = poetry_env(tmp.path(), &flag);
        assert!(find_local_venv_site_packages_with(&project2, &flag_var)
            .await
            .is_empty());
        assert!(!poetry_owns_project_env(&project2, &flag_var).await);

        // `in-project = false` rules out an existing `./.venv` too.
        let (project3, _, _) = poetry_fixture(
            &tmp.path().join("off"),
            "create = false\nin-project = false\n",
            &[],
        );
        std::fs::create_dir_all(poetry_site(&project3.join(".venv"), "3.11")).unwrap();
        assert!(find_local_venv_site_packages_with(&project3, &var)
            .await
            .is_empty());

        // Control: with `in-project` unset, Poetry does use an existing
        // `./.venv`.
        let dot_venv = poetry_site(&project.join(".venv"), "3.12");
        std::fs::create_dir_all(&dot_venv).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![dot_venv, stray]
        );
    }

    /// A PDM project (`pdm.lock`, `[tool.pdm]`) at `<tmp>/app`, canonical.
    fn pdm_project_fixture(tmp: &Path) -> PathBuf {
        let project = tmp.canonicalize().unwrap().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\"]\n\n\
             [tool.pdm]\ndistribution = false\n",
        )
        .unwrap();
        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();
        project
    }

    /// #2310: a PDM checkout with no environment yet has nothing installed,
    /// and the interpreter on PATH (the OS Python in a container) is not
    /// its env.
    #[tokio::test]
    async fn pdm_fresh_checkout_has_no_env_and_no_global_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let home = tmp.path().join("home").to_string_lossy().into_owned();
        let var = env_of(&[("HOME", home.clone())]);
        assert!(pdm_drives_project(&project).await);
        let (sites, shared) = local_sites_with(&project, &var).await;
        assert!(
            sites.is_empty() && !shared,
            "a PDM project read a shared interpreter: {sites:?}"
        );

        // So does one whose saved interpreter is ignored, or names a venv
        // that is gone.
        let ignored = env_of(&[
            ("HOME", home.clone()),
            ("PDM_IGNORE_SAVED_PYTHON", "1".into()),
        ]);
        let (saved, _) = fake_venv_root(&tmp.path().join("gone"));
        std::fs::write(
            project.join(".pdm-python"),
            saved.to_string_lossy().as_ref(),
        )
        .unwrap();
        assert_eq!(
            local_sites_with(&project, &ignored).await,
            (Vec::new(), false)
        );
        std::fs::remove_dir_all(tmp.path().join("gone")).unwrap();
        assert_eq!(local_sites_with(&project, &var).await, (Vec::new(), false));
    }

    fn fake_pdm_base_python(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// A missing path lets PDM choose a venv. A saved base Python and
    /// a legacy saved venv both take precedence over active environments.
    #[tokio::test]
    async fn pdm_saved_python_decides_between_pep582_and_a_legacy_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, lib, _) = pdm_pep582_fixture(tmp.path());
        let base = tmp.path().join("usr/bin/python3.12");
        fake_pdm_base_python(&base);
        fake_venv(tmp.path(), "other");
        let var = env_of(&[(
            "CONDA_PREFIX",
            tmp.path().join("other").to_string_lossy().into_owned(),
        )]);
        assert_eq!(
            local_sites_with(&project, &var).await,
            (vec![lib.clone()], false)
        );

        std::fs::remove_file(project.join(".pdm-python")).unwrap();
        let (python, site) = fake_venv_root(&tmp.path().join("saved"));
        std::fs::write(
            project.join(".pdm.toml"),
            format!("[python]\npath = {:?}\n", python.to_string_lossy()),
        )
        .unwrap();
        assert_eq!(local_sites_with(&project, &var).await, (vec![site], false));
        let off = env_of(&[("PDM_USE_VENV", "false".into())]);
        assert_eq!(local_sites_with(&project, &off).await, (vec![lib], false));
    }

    #[tokio::test]
    async fn uv_lock_with_pdm_config_never_falls_back_to_path() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        std::fs::write(project.join("uv.lock"), "version = 1\n").unwrap();
        std::fs::write(project.join("pdm.toml"), "").unwrap();
        std::fs::write(project.join("pyproject.toml"), "[project]\nname = 'demo'\n").unwrap();
        assert!(uv_owns_project_env(project).await);
        assert_eq!(local_sites_with(project, &no_env).await, (vec![], false));
    }

    /// A fresh checkout pointed at the OS Python reads no global packages.
    #[tokio::test]
    async fn pdm_base_interpreter_does_not_bring_back_the_path_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let base = tmp.path().join("usr").join("bin").join("python3");
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        fake_pdm_base_python(&base);
        let home = tmp.path().join("home").to_string_lossy().into_owned();
        let via_env = env_of(&[
            ("HOME", home.clone()),
            ("PDM_PYTHON", base.to_string_lossy().into_owned()),
        ]);
        assert_eq!(
            local_sites_with(&project, &via_env).await,
            (Vec::new(), false)
        );
        std::fs::write(project.join(".pdm-python"), base.to_string_lossy().as_ref()).unwrap();
        let var = env_of(&[("HOME", home)]);
        assert_eq!(local_sites_with(&project, &var).await, (Vec::new(), false));
    }

    /// pdm-backend reads `[tool.pdm]` (`[tool.pdm.version]`) for libraries
    /// pip installs; with none of PDM's own files the project is not one
    /// PDM installs, and keeps the interpreter fallback.
    #[tokio::test]
    async fn pdm_backend_metadata_alone_does_not_own_the_env() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("lib");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"lib\"\ndynamic = [\"version\"]\n\n\
             [build-system]\nrequires = [\"pdm-backend\"]\nbuild-backend = \"pdm.backend\"\n\n\
             [tool.pdm.version]\nsource = \"scm\"\n",
        )
        .unwrap();
        assert!(pdm_drives_project(&project).await);
        assert!(!pdm_owns_project_env(&project).await);

        let site = fake_venv(&project, ".venv");
        let base = tmp.path().join("python");
        fake_pdm_base_python(&base);
        let base_env = env_of(&[
            ("PDM_PYTHON", base.to_string_lossy().into_owned()),
            ("PDM_USE_VENV", "0".to_string()),
        ]);
        assert_eq!(
            local_sites_with(&project, &base_env).await,
            (vec![site], false)
        );
        std::fs::remove_dir_all(project.join(".venv")).unwrap();

        // Nor does it take `./env` or a venv under `venv.location` as
        // PDM's: those are PDM's picks only for a project PDM installs.
        let (location, var) = pdm_location_env(tmp.path(), &[]);
        fake_venv(
            &location,
            &format!("{}3.12", pdm_venv_prefix(&project).unwrap()),
        );
        let env_site = fake_venv(&project, "env");
        let (sites, _) = local_sites_with(&project, &var).await;
        assert!(!sites.contains(&env_site), "{sites:?}");
        assert!(
            !sites.iter().any(|site| site.starts_with(&location)),
            "{sites:?}"
        );

        std::fs::write(project.join("pdm.lock"), "[metadata]\n").unwrap();
        assert!(pdm_owns_project_env(&project).await);
        assert_eq!(
            local_sites_with(&project, &var).await,
            (vec![env_site], false)
        );
    }

    /// A project `pdm.toml` (`pdm config --local`) alone marks a project
    /// PDM installs, so it loses the interpreter fallback too.
    #[tokio::test]
    async fn pdm_project_config_alone_owns_the_env() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        assert!(!pdm_owns_project_env(&project).await);
        std::fs::write(project.join("pdm.toml"), "[venv]\nin_project = false\n").unwrap();
        assert!(pdm_owns_project_env(&project).await);
        let home = tmp.path().join("home").to_string_lossy().into_owned();
        assert_eq!(
            local_sites_with(&project, &env_of(&[("HOME", home)])).await,
            (Vec::new(), false)
        );
    }

    #[tokio::test]
    async fn pdm_reuses_an_active_conda_env_only_when_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let conda = tmp.path().join("conda");
        let site = fake_venv(tmp.path(), "conda");
        let local = fake_venv(&project, ".venv");
        let prefix = ("CONDA_PREFIX", conda.to_string_lossy().into_owned());
        let active = env_of(std::slice::from_ref(&prefix));
        assert_eq!(
            local_sites_with(&project, &active).await,
            (vec![site], false)
        );
        for other in [
            ("CONDA_DEFAULT_ENV", "base"),
            ("PDM_IGNORE_ACTIVE_VENV", "1"),
        ] {
            let env = env_of(&[prefix.clone(), (other.0, other.1.into())]);
            assert_eq!(
                local_sites_with(&project, &env).await,
                (vec![local.clone()], false)
            );
        }
        let off = env_of(&[prefix, ("PDM_USE_VENV", "0".into())]);
        assert_eq!(local_sites_with(&project, &off).await, (Vec::new(), false));
    }

    #[tokio::test]
    async fn pdm_config_only_keeps_ambient_uv_out_and_finds_the_project_env() {
        for file in ["pdm.toml", ".pdm.toml"] {
            let tmp = tempfile::tempdir().unwrap();
            let project = tmp.path().join("app");
            let local = fake_venv(&project, "env");
            std::fs::create_dir_all(project.join("__pypackages__")).unwrap();
            fake_venv(&project, "unused");
            std::fs::write(project.join(file), "[venv]\nin_project = true\n").unwrap();
            std::fs::write(project.join("pyproject.toml"), "[project]\nname = 'app'\n").unwrap();
            let env = env_of(&[("UV_PROJECT_ENVIRONMENT", "unused".into())]);
            assert_eq!(
                local_sites_with(&project, &env).await,
                (vec![local], false),
                "{file}"
            );
        }
    }

    /// PDM's venv prefix for a project path: `<name>-<first 8 of
    /// urlsafe_b64(md5(path))>-` (vector from Python's hashlib).
    #[test]
    fn pdm_venv_prefix_matches_pdm() {
        assert_eq!(
            pdm_venv_prefix(Path::new("/home/u/p2")).as_deref(),
            Some("p2-pdorNVob-")
        );
        assert_eq!(
            pdm_venv_prefix(Path::new("/home/u/p2/")),
            pdm_venv_prefix(Path::new("/home/u/p2"))
        );
        #[cfg(unix)]
        assert_eq!(
            pdm_venv_prefix(Path::new(r"/home/u/p\2")).as_deref(),
            Some(r"p\2-wkJL6mUi-")
        );
    }

    /// Point PDM's user config at a `venv.location` under `tmp`; returns
    /// the location and the environment that selects it.
    fn pdm_location_env(
        tmp: &Path,
        extra: &[(&str, String)],
    ) -> (PathBuf, impl Fn(&str) -> Option<String>) {
        let location = tmp.canonicalize().unwrap().join("pdm-venvs");
        let config = tmp.join("pdm-config.toml");
        std::fs::write(
            &config,
            format!("[venv]\nlocation = {:?}\n", location.to_string_lossy()),
        )
        .unwrap();
        let mut pairs = vec![
            ("PDM_CONFIG_FILE", config.to_string_lossy().into_owned()),
            ("PDM_IGNORE_SAVED_PYTHON", "1".to_string()),
        ];
        pairs.extend(extra.iter().cloned());
        (location, env_of(&pairs))
    }

    /// #2310: with no usable saved interpreter, PDM takes `./env`, then a
    /// venv it keeps for the project under `venv.location`; another
    /// project's venv of the same directory name is not taken.
    #[tokio::test]
    async fn pdm_without_a_saved_interpreter_reads_its_own_venvs() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let (location, var) = pdm_location_env(tmp.path(), &[]);
        let prefix = pdm_venv_prefix(&project).unwrap();
        let own = fake_venv(&location, &format!("{prefix}3.12"));
        fake_venv(&location, "app-AAAAAAAA-3.12");
        assert_eq!(local_sites_with(&project, &var).await, (vec![own], false));

        // `./env` comes first.
        let env_site = fake_venv(&project, "env");
        assert_eq!(
            local_sites_with(&project, &var).await,
            (vec![env_site], false)
        );
    }

    /// On Windows PDM expands a `~` in `venv.location` with `USERPROFILE`
    /// (`Path.expanduser`), so a Git Bash `HOME` elsewhere is not used.
    #[cfg(windows)]
    #[tokio::test]
    async fn pdm_venv_location_tilde_is_userprofile_on_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let profile = tmp.path().join("profile");
        let config = tmp.path().join("pdm-config.toml");
        std::fs::write(&config, "[venv]\nlocation = \"~/pdm-venvs\"\n").unwrap();
        let var = env_of(&[
            ("PDM_CONFIG_FILE", config.to_string_lossy().into_owned()),
            ("PDM_IGNORE_SAVED_PYTHON", "1".to_string()),
            ("USERPROFILE", profile.to_string_lossy().into_owned()),
            (
                "HOME",
                tmp.path().join("msys-home").to_string_lossy().into_owned(),
            ),
        ]);
        let prefix = pdm_venv_prefix(&project).unwrap();
        let own = fake_venv(&profile.join("pdm-venvs"), &format!("{prefix}3.12"));
        assert_eq!(local_sites_with(&project, &var).await, (vec![own], false));
    }

    /// PDM uses one venv of the project: of several (one per Python it was
    /// installed with), the most recently created.
    #[tokio::test]
    async fn pdm_takes_the_newest_of_its_venvs() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let (location, var) = pdm_location_env(tmp.path(), &[]);
        let prefix = pdm_venv_prefix(&project).unwrap();
        let now = std::time::SystemTime::now();
        let mut newest = None;
        for (ident, age) in [("3.11", 3600), ("3.13", 60), ("3.12", 1800)] {
            let site = fake_venv(&location, &format!("{prefix}{ident}"));
            let cfg = location.join(format!("{prefix}{ident}")).join("pyvenv.cfg");
            std::fs::write(
                &cfg,
                "home = /usr/bin\ninclude-system-site-packages = false\n",
            )
            .unwrap();
            std::fs::File::options()
                .write(true)
                .open(&cfg)
                .unwrap()
                .set_modified(now - std::time::Duration::from_secs(age))
                .unwrap();
            if ident == "3.13" {
                newest = Some(site);
            }
        }
        assert_eq!(
            local_sites_with(&project, &var).await,
            (vec![newest.unwrap()], false)
        );
    }

    /// With `python.use_venv` off PDM installs into `__pypackages__`, so a
    /// leftover venv under `venv.location` (or `./.venv`, `./venv`,
    /// `./env`) is not read.
    #[tokio::test]
    async fn pdm_without_use_venv_reads_pypackages_over_its_venvs() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let (location, var) = pdm_location_env(tmp.path(), &[("PDM_USE_VENV", "0".to_string())]);
        let prefix = pdm_venv_prefix(&project).unwrap();
        fake_venv(&location, &format!("{prefix}3.11"));
        for stale in [".venv", "venv", "env"] {
            fake_venv(&project, stale);
        }
        let lib = project.join("__pypackages__").join("3.11").join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        assert_eq!(local_sites_with(&project, &var).await, (vec![lib], false));
    }

    /// The default `venv.location` is `venvs` in PDM's one data dir, as
    /// platformdirs resolves it.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn pdm_default_venv_location_is_in_the_data_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let project = pdm_project_fixture(tmp.path());
        let real = tmp.path().canonicalize().unwrap();
        let home = real.join("home");
        let xdg = real.join("xdg");
        let var = env_of(&[
            ("HOME", home.to_string_lossy().into_owned()),
            ("XDG_DATA_HOME", xdg.to_string_lossy().into_owned()),
            (
                "XDG_CONFIG_HOME",
                real.join("cfg").to_string_lossy().into_owned(),
            ),
        ]);
        let used = xdg.join("pdm");
        let unused = if cfg!(target_os = "macos") {
            home.join("Library").join("Application Support").join("pdm")
        } else {
            home.join(".local").join("share").join("pdm")
        };
        assert_eq!(
            pdm_user_data_dir(Some(&home), &no_env),
            Some(unused.clone())
        );
        assert_eq!(pdm_user_data_dir(Some(&home), &var), Some(used.clone()));
        let prefix = pdm_venv_prefix(&project).unwrap();
        fake_venv(&unused.join("venvs"), &format!("{prefix}3.10"));
        assert_eq!(local_sites_with(&project, &var).await, (Vec::new(), false));
        let own = fake_venv(&used.join("venvs"), &format!("{prefix}3.11"));
        assert_eq!(local_sites_with(&project, &var).await, (vec![own], false));
    }

    /// #1023: a fresh Poetry checkout (`virtualenvs.create` true, no env
    /// yet) has nothing installed. The empty result is final, as for
    /// Pipenv (#950) and uv (#964): never a stray `./venv` and never the
    /// OS Python, which Poetry never installs this project into.
    #[tokio::test]
    async fn poetry_fresh_checkout_has_no_env_and_no_global_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        // PEP 621 metadata, a poetry.lock and no `[tool.poetry]` table:
        // what Poetry 2 writes.
        let project = tmp.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("pyproject.toml"),
            "[project]\nname = \"demo-fresh\"\nversion = \"0.1.0\"\n\n[build-system]\nrequires = [\"poetry-core>=2.0\"]\nbuild-backend = \"poetry.core.masonry.api\"\n",
        )
        .unwrap();
        std::fs::write(
            project.join("poetry.lock"),
            "[metadata]\nlock-version = \"2.1\"\n",
        )
        .unwrap();
        let var = poetry_env(tmp.path(), &[]);
        assert!(poetry_owns_project_env(&project, &var).await);
        assert!(local_site_packages_with(&project, &var).await.is_empty());

        // `[tool.poetry]`, an out-of-tree path with no env in it yet, and a
        // stray `./venv` Poetry never uses.
        let (legacy, _, _) = poetry_fixture(&tmp.path().join("legacy"), "", &[]);
        std::fs::create_dir_all(poetry_site(&legacy.join("venv"), "3.11")).unwrap();
        assert!(local_site_packages_with(&legacy, &var).await.is_empty());

        // `in-project = true` with no `./.venv` yet.
        let (in_project, _, _) =
            poetry_fixture(&tmp.path().join("inproj"), "in-project = true\n", &[]);
        assert!(local_site_packages_with(&in_project, &var).await.is_empty());

        // Only `create = false` makes the interpreter Poetry runs under the
        // project's env.
        let (system, _, _) = poetry_fixture(&tmp.path().join("system"), "create = false\n", &[]);
        assert!(!poetry_owns_project_env(&system, &var).await);

        // A `[tool.poetry-…]` plugin table alone does not make a project
        // Poetry's.
        let plugin = tmp.path().join("plugin");
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::write(
            plugin.join("pyproject.toml"),
            "[project]\nname = \"plugin\"\nversion = \"0.1.0\"\n\n[tool.poetry-dynamic-versioning]\nenable = true\n",
        )
        .unwrap();
        assert!(!poetry_owns_project_env(&plugin, &var).await);
    }

    /// #866: with `{data-dir}` in `virtualenvs.path`, several placeholder
    /// generations give several roots, but only one holds the project's
    /// `poetry env use` record. That record makes Poetry ignore an active
    /// `VIRTUAL_ENV` / non-base `CONDA_PREFIX`; the roots without a record
    /// must not bring the unrelated shell env back.
    #[tokio::test]
    async fn poetry_env_use_record_in_any_root_vetoes_the_active_shell() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, prefix) = poetry_fixture(tmp.path(), "", &[]);
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\npath = '{data-dir}/venvs'\n",
        )
        .unwrap();
        let data = tmp.path().join("data");
        let current = data.join("venvs");
        let env312 = poetry_site(&current.join(format!("{prefix}-py3.12")), "3.12");
        std::fs::create_dir_all(&env312).unwrap();
        std::fs::write(
            current.join("envs.toml"),
            format!("[{prefix}]\nminor = '3.12'\n"),
        )
        .unwrap();
        let other = tmp.path().join("other");
        std::fs::create_dir_all(poetry_site(&other, "3.11")).unwrap();
        let home = data.to_string_lossy().into_owned();
        let other_prefix = other.to_string_lossy().into_owned();

        let active = [
            ("POETRY_HOME", home.clone()),
            ("VIRTUAL_ENV", other_prefix.clone()),
        ];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &active)).await,
            vec![env312.clone()],
            "VIRTUAL_ENV"
        );
        let conda = [
            ("POETRY_HOME", home.clone()),
            ("CONDA_PREFIX", other_prefix.clone()),
            ("CONDA_DEFAULT_ENV", "work".to_string()),
        ];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &conda)).await,
            vec![env312.clone()],
            "CONDA_PREFIX"
        );

        // Control: with no record anywhere, Poetry uses the active env.
        std::fs::remove_file(current.join("envs.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &poetry_env(tmp.path(), &active)).await,
            vec![poetry_site(&other, "3.11")]
        );
    }

    /// B66: an empty or relative injected `HOME` is no home. It used to be
    /// joined as-is, so the pdm/poetry config, cache and installer probes
    /// read `./.config/pypoetry/…` (and the like) under the working
    /// directory.
    #[test]
    fn injected_home_must_be_rooted() {
        fn only_home(home: &'static str) -> impl Fn(&str) -> Option<String> {
            move |k: &str| (k == "HOME").then(|| home.to_string())
        }
        for bad in ["", "rel", "~"] {
            let var = only_home(bad);
            assert_eq!(env_home(&var), None, "HOME={bad:?}");
            assert_eq!(poetry_user_config_path(&var), None, "HOME={bad:?}");
            assert_eq!(poetry_default_cache_dir(&var), None, "HOME={bad:?}");
            assert_eq!(poetry_installer_data_dir(&var), None, "HOME={bad:?}");
            assert_eq!(pipenv_home_dir(&var), None, "HOME={bad:?}");
            assert_eq!(expand_home("~/x", &var), PathBuf::from("~/x"));
        }
        let abs = std::env::temp_dir();
        let var = |k: &str| (k == "HOME").then(|| abs.to_string_lossy().into_owned());
        assert_eq!(env_home(&var), Some(abs.clone()));
        assert_eq!(expand_home("~/x", &var), abs.join("x"));
    }

    #[test]
    fn poetry_data_dir_recursively_resolves_only_referenced_settings() {
        let cwd = Path::new("/project");
        let var = |key: &str| (key == "HOME").then(|| "/home/dev".to_string());
        let config = PoetryVirtualenvConfig::from_toml(
            "cache-dir = '/cache'\ndata-dir = '{cache-dir}/data'\n[virtualenvs]\npath = '{data-dir}/venvs'\n",
        );
        assert_eq!(
            poetry_virtualenvs_root(cwd, &config, &var),
            Some(PathBuf::from("/cache/data/venvs"))
        );
        // Explicit settings exist even in generations without a default
        // data-dir. Each model therefore resolves to the same path.
        assert_eq!(
            poetry_virtualenvs_paths(cwd, &config, &var),
            vec![PathBuf::from("/cache/data/venvs")]
        );
        let cyclic = PoetryVirtualenvConfig::from_toml(
            "cache-dir = '{data-dir}/cache'\ndata-dir = '{cache-dir}/data'\n[virtualenvs]\npath = '{data-dir}/venvs'\n",
        );
        assert_eq!(poetry_virtualenvs_root(cwd, &cyclic, &var), None);
        let explicit = PoetryVirtualenvConfig {
            path: Some("/explicit/venvs".into()),
            ..cyclic
        };
        assert_eq!(
            poetry_virtualenvs_root(cwd, &explicit, &var),
            Some(PathBuf::from("/explicit/venvs")),
            "an unused cyclic key must not invalidate an explicit path"
        );
    }

    #[tokio::test]
    async fn poetry_in_project_keeps_local_inventory_without_overriding_selected_env() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, root, prefix) = poetry_fixture(tmp.path(), "", &["3.11"]);
        let local = poetry_site(&project.join(".venv"), "3.12");
        let sibling = poetry_site(&project.join("venv"), "3.13");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        let var = poetry_env(tmp.path(), &[]);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![local, sibling],
            "a healthy .venv must not hide a stale copy in the local venv inventory"
        );

        let active = tmp.path().join("active");
        let active_site = poetry_site(&active, "3.14");
        std::fs::create_dir_all(&active_site).unwrap();
        let active_env = [("VIRTUAL_ENV", active.to_string_lossy().into_owned())];
        let active_var = poetry_env(tmp.path(), &active_env);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &active_var).await,
            vec![active_site],
            "an explicitly selected shell env still takes precedence over local inventory"
        );
        std::fs::write(
            project.join("poetry.toml"),
            format!(
                "[virtualenvs]\npath = {:?}\nin-project = false\n",
                root.to_string_lossy()
            ),
        )
        .unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![poetry_site(&root.join(format!("{prefix}-py3.11")), "3.11")],
            "a selected out-of-tree env still takes precedence over local inventory"
        );
    }

    #[tokio::test]
    async fn poetry_placeholder_generations_keep_each_project_env_and_activation() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, prefix) = poetry_fixture(tmp.path(), "", &[]);
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\npath = '{data-dir}/venvs'\n",
        )
        .unwrap();
        let data = tmp.path().join("data");
        let current = data.join("venvs");
        let legacy = project.join("{data-dir}").join("venvs");
        let modern311 = poetry_site(&current.join(format!("{prefix}-py3.11")), "3.11");
        let modern312 = poetry_site(&current.join(format!("{prefix}-py3.12")), "3.12");
        let legacy311 = poetry_site(&legacy.join(format!("{prefix}-py3.11")), "3.11");
        let legacy312 = poetry_site(&legacy.join(format!("{prefix}-py3.12")), "3.12");
        std::fs::create_dir_all(&legacy311).unwrap();
        std::fs::create_dir_all(&legacy312).unwrap();
        std::fs::create_dir_all(poetry_site(&current.join("other-AAAAAAAA-py3.11"), "3.11"))
            .unwrap();
        std::fs::write(
            current.join("envs.toml"),
            "[other-AAAAAAAA]\nminor = '3.11'\n",
        )
        .unwrap();
        let env = [("POETRY_HOME", data.to_string_lossy().into_owned())];
        let var = poetry_env(tmp.path(), &env);
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![legacy311.clone(), legacy312.clone()],
            "an unrelated current-generation parent must not hide the legacy project's env"
        );
        // Both versions can be installed and keep environments for the same
        // project. Each envs.toml must select a minor only within its own root.
        std::fs::create_dir_all(&modern311).unwrap();
        std::fs::create_dir_all(&modern312).unwrap();
        std::fs::write(
            current.join("envs.toml"),
            format!("[{prefix}]\nminor = '3.12'\n"),
        )
        .unwrap();
        std::fs::write(
            legacy.join("envs.toml"),
            format!("[{prefix}]\nminor = '3.11'\n"),
        )
        .unwrap();
        let expected = vec![modern312.clone(), legacy311.clone()];
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            expected
        );
        let active = tmp.path().join("unrelated-active");
        let active_site = poetry_site(&active, "3.11");
        std::fs::create_dir_all(&active_site).unwrap();
        let env = [
            ("POETRY_HOME", data.to_string_lossy().into_owned()),
            ("VIRTUAL_ENV", active.to_string_lossy().into_owned()),
        ];
        let var = poetry_env(tmp.path(), &env);
        // Only the legacy activation remains. The `poetry env use` record
        // is in the root the installed Poetry reads, and it makes Poetry
        // ignore the active shell; a root with no record must not bring
        // that shell env back (#866).
        std::fs::remove_dir_all(&current).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![legacy311.clone()]
        );
        let no_active = [("POETRY_HOME", data.to_string_lossy().into_owned())];
        let no_active_var = poetry_env(tmp.path(), &no_active);
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\npath = '{data-dir}/venvs'\ncreate = false\n",
        )
        .unwrap();
        assert!(find_local_venv_site_packages_with(&project, &no_active_var)
            .await
            .is_empty());
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\npath = '{data-dir}/venvs'\n",
        )
        .unwrap();
        let local = poetry_site(&project.join(".venv"), "3.11");
        std::fs::create_dir_all(&local).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &no_active_var).await,
            vec![local]
        );
        std::fs::remove_dir_all(project.join(".venv")).unwrap();
        std::fs::remove_file(legacy.join("envs.toml")).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![active_site]
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn poetry_data_dir_keeps_current_and_legacy_macos_platformdirs_envs() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _, prefix) = poetry_fixture(tmp.path(), "", &[]);
        std::fs::write(
            project.join("poetry.toml"),
            "[virtualenvs]\npath = '{data-dir}/venvs'\n",
        )
        .unwrap();
        let xdg = tmp.path().join("xdg");
        let current = xdg.join("pypoetry").join("venvs");
        let legacy = tmp
            .path()
            .join("home/Library/Application Support/pypoetry/venvs");
        let current_site = poetry_site(&current.join(format!("{prefix}-py3.11")), "3.11");
        let legacy_site = poetry_site(&legacy.join(format!("{prefix}-py3.12")), "3.12");
        std::fs::create_dir_all(&current_site).unwrap();
        let env = [("XDG_DATA_HOME", xdg.to_string_lossy().into_owned())];
        let var = poetry_env(tmp.path(), &env);
        assert_eq!(
            poetry_installer_data_dir(&var),
            Some(tmp.path().join("home/Library/Application Support/pypoetry")),
            "the official macOS installer does not use XDG_DATA_HOME"
        );
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![current_site.clone()]
        );
        // The same supported Poetry version may use an older platformdirs
        // dependency. Retain that project's Library placement too.
        std::fs::create_dir_all(&legacy_site).unwrap();
        assert_eq!(
            find_local_venv_site_packages_with(&project, &var).await,
            vec![current_site, legacy_site]
        );
    }

    #[test]
    fn test_canonicalize_pypi_name_basic() {
        assert_eq!(canonicalize_pypi_name("Requests"), "requests");
        assert_eq!(canonicalize_pypi_name("my_package"), "my-package");
        assert_eq!(canonicalize_pypi_name("My.Package"), "my-package");
        assert_eq!(canonicalize_pypi_name("My-._Package"), "my-package");
    }

    #[test]
    fn test_canonicalize_pypi_name_runs() {
        // Runs of separators collapse to single -
        assert_eq!(canonicalize_pypi_name("a__b"), "a-b");
        assert_eq!(canonicalize_pypi_name("a-.-b"), "a-b");
        assert_eq!(canonicalize_pypi_name("a_._-b"), "a-b");
    }

    #[test]
    fn test_canonicalize_pypi_name_trim() {
        assert_eq!(canonicalize_pypi_name("  requests  "), "requests");
        assert_eq!(canonicalize_pypi_name(" ΣΟΣ._ABC "), "σος-abc");
    }

    // `find_by_purls` delegates purl parsing to the shared
    // `crate::utils::purl::parse_pypi_purl`; these pin the behaviors the
    // crawler depends on (qualifier/subpath stripping, non-pypi rejection).

    #[test]
    fn test_parse_pypi_purl() {
        let (name, ver) = parse_pypi_purl("pkg:pypi/requests@2.28.0").unwrap();
        assert_eq!(name, "requests");
        assert_eq!(ver, "2.28.0");
    }

    #[test]
    fn test_parse_pypi_purl_with_qualifiers() {
        let (name, ver) = parse_pypi_purl("pkg:pypi/requests@2.28.0?artifact_id=abc").unwrap();
        assert_eq!(name, "requests");
        assert_eq!(ver, "2.28.0");
    }

    /// The PURL grammar is `pkg:type/ns/name@version?qualifiers#subpath`;
    /// a subpath can appear WITHOUT a preceding qualifier. Cutting only at
    /// `?` lets a bare `#subpath` leak into the version (`2.28.0#src/...`),
    /// silently failing the installed-package match.
    #[test]
    fn test_parse_pypi_purl_with_subpath() {
        let (name, ver) = parse_pypi_purl("pkg:pypi/requests@2.28.0#src/requests").unwrap();
        assert_eq!(name, "requests");
        assert_eq!(ver, "2.28.0");

        // Qualifier + subpath together (subpath follows qualifiers).
        let (name, ver) = parse_pypi_purl("pkg:pypi/requests@2.28.0?artifact_id=abc#src").unwrap();
        assert_eq!(name, "requests");
        assert_eq!(ver, "2.28.0");
    }

    #[test]
    fn test_parse_pypi_purl_invalid() {
        assert!(parse_pypi_purl("pkg:npm/lodash@4.17.21").is_none());
        assert!(parse_pypi_purl("not-a-purl").is_none());
    }

    #[tokio::test]
    async fn test_read_python_metadata_valid() {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join("requests-2.28.0.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: Requests\nVersion: 2.28.0\n\nSome description",
        )
        .await
        .unwrap();

        let result = read_python_metadata(&dist_info).await;
        assert!(result.is_some());
        let (name, version) = result.unwrap();
        assert_eq!(name, "Requests");
        assert_eq!(version, "2.28.0");
    }

    #[tokio::test]
    async fn test_read_python_metadata_missing() {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join("nonexistent.dist-info");
        assert!(read_python_metadata(&dist_info).await.is_none());
    }

    #[test]
    fn test_parse_egg_info_dir_name() {
        assert_eq!(
            parse_egg_info_dir_name("six-1.16.0-py3.11.egg-info"),
            Some(("six".into(), "1.16.0".into()))
        );
        assert_eq!(
            parse_egg_info_dir_name("Flask_SQLAlchemy-3.0.5.egg-info"),
            Some(("Flask_SQLAlchemy".into(), "3.0.5".into()))
        );
        assert!(parse_egg_info_dir_name("noversion.egg-info").is_none());
        assert!(parse_egg_info_dir_name("-1.0.egg-info").is_none());
        assert!(parse_egg_info_dir_name("six-1.16.0.dist-info").is_none());
    }

    /// Legacy `.egg-info` installs (#447): a `PKG-INFO` directory, a
    /// headerless directory (named fallback), and a bare distutils FILE are
    /// installs; a bare file without headers is not.
    #[tokio::test]
    async fn egg_info_entries_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path();
        let egg = sp.join("six-1.16.0-py3.11.egg-info");
        tokio::fs::create_dir_all(&egg).await.unwrap();
        tokio::fs::write(egg.join("PKG-INFO"), "Name: six\nVersion: 1.16.0\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(sp.join("zope.interface-5.4.0-py3.11.egg-info"))
            .await
            .unwrap();
        tokio::fs::write(
            sp.join("PyGObject-3.48.2.egg-info"),
            "Metadata-Version: 1.1\nName: PyGObject\nVersion: 3.48.2\n",
        )
        .await
        .unwrap();
        tokio::fs::write(sp.join("ghost-1.0.egg-info"), "not metadata")
            .await
            .unwrap();
        let mut listed = list_dist_info_packages(sp).await;
        listed.sort();
        assert_eq!(
            listed,
            vec![
                ("pygobject".to_string(), "3.48.2".to_string()),
                ("six".to_string(), "1.16.0".to_string()),
                ("zope-interface".to_string(), "5.4.0".to_string()),
            ]
        );
        let found = PythonCrawler::new()
            .find_by_purls(sp, &["pkg:pypi/six@1.16.0".to_string()])
            .await
            .unwrap();
        assert_eq!(found["pkg:pypi/six@1.16.0"].path, sp);
    }

    #[test]
    fn test_parse_dist_info_dir_name() {
        // Modern pip escapes `-` in the name to `_`.
        assert_eq!(
            parse_dist_info_dir_name("flask_sqlalchemy-3.0.5.dist-info"),
            Some(("flask_sqlalchemy".to_string(), "3.0.5".to_string()))
        );
        // Older pip kept the raw name with `-`; the final `-` is still the
        // version boundary because a normalized version never contains `-`.
        assert_eq!(
            parse_dist_info_dir_name("Flask-SQLAlchemy-3.0.5.dist-info"),
            Some(("Flask-SQLAlchemy".to_string(), "3.0.5".to_string()))
        );
        assert_eq!(
            parse_dist_info_dir_name("requests-2.28.0.dist-info"),
            Some(("requests".to_string(), "2.28.0".to_string()))
        );
        // No version segment, wrong suffix, and empty-name guards.
        assert!(parse_dist_info_dir_name("noversion.dist-info").is_none());
        assert!(parse_dist_info_dir_name("requests-2.28.0.egg-info").is_none());
        assert!(parse_dist_info_dir_name("-1.0.dist-info").is_none());
    }

    /// A `.dist-info` directory whose `METADATA` is missing must still be
    /// discoverable via the directory name — otherwise a corrupt/partial
    /// install silently hides a package the crawler is meant to patch.
    #[tokio::test]
    async fn test_read_python_metadata_falls_back_to_dir_name() {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join("requests-2.28.0.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        // No METADATA file written at all.
        let (name, version) = read_python_metadata(&dist_info).await.unwrap();
        assert_eq!(name, "requests");
        assert_eq!(version, "2.28.0");
    }

    /// Malformed METADATA (present but missing the `Version` header) also
    /// falls back to the directory name rather than dropping the package.
    #[tokio::test]
    async fn test_read_python_metadata_falls_back_on_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join("urllib3-2.0.7.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: urllib3\n\nDescription body, no Version header\n",
        )
        .await
        .unwrap();
        let (name, version) = read_python_metadata(&dist_info).await.unwrap();
        assert_eq!(name, "urllib3");
        assert_eq!(version, "2.0.7");
    }

    /// A METADATA missing BOTH `Name` and `Version` headers must fall back to
    /// the directory name — even when the free-text description body contains
    /// literal `Name:`/`Version:` lines at column 0 (e.g. a README documenting
    /// those fields, or another package's headers pasted into a changelog).
    /// The parser must stop at the header/body separator (the first blank
    /// line) and never mistake prose for a header.
    #[tokio::test]
    async fn test_read_python_metadata_ignores_body_name_version() {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join("requests-2.28.0.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            // No real Name/Version headers; the blank line ends the header
            // block, then the body opens with lines that look like headers.
            "Metadata-Version: 2.1\nSummary: a package\n\nName: evil\nVersion: 9.9.9\n",
        )
        .await
        .unwrap();

        // Falls back to the directory name, NOT the body's "evil"/"9.9.9".
        let (name, version) = read_python_metadata(&dist_info).await.unwrap();
        assert_eq!(name, "requests");
        assert_eq!(version, "2.28.0");
    }

    /// End-to-end via `crawl_all`: a package whose METADATA has no usable
    /// headers but whose description body looks like headers is recovered
    /// under its true (directory-name) identity, not the body's spoofed one.
    #[tokio::test]
    async fn test_crawl_all_not_poisoned_by_body_headers() {
        let dir = tempfile::tempdir().unwrap();
        let venv = dir.path().join(".venv");
        #[cfg(windows)]
        let sp = venv.join("Lib").join("site-packages");
        #[cfg(not(windows))]
        let sp = venv.join("lib").join("python3.11").join("site-packages");
        let dist_info = sp.join("urllib3-2.0.7.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\n\nName: spoofed\nVersion: 6.6.6\n",
        )
        .await
        .unwrap();

        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let packages = crawler.crawl_all_with(&options, &no_env).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "urllib3");
        assert_eq!(packages[0].version, "2.0.7");
        assert_eq!(packages[0].purl, "pkg:pypi/urllib3@2.0.7");
    }

    /// A stray *file* named `*.dist-info` must NOT be surfaced as a package
    /// via the directory-name fallback.
    #[tokio::test]
    async fn test_read_python_metadata_ignores_stray_file() {
        let dir = tempfile::tempdir().unwrap();
        let stray = dir.path().join("ghost-1.0.dist-info");
        tokio::fs::write(&stray, b"not a dir").await.unwrap();
        assert!(read_python_metadata(&stray).await.is_none());
    }

    /// `crawl_all` recovers a package whose METADATA is missing by parsing
    /// the `.dist-info` directory name.
    #[tokio::test]
    async fn test_crawl_all_recovers_metadata_less_package() {
        let dir = tempfile::tempdir().unwrap();
        let venv = dir.path().join(".venv");
        #[cfg(windows)]
        let sp = venv.join("Lib").join("site-packages");
        #[cfg(not(windows))]
        let sp = venv.join("lib").join("python3.11").join("site-packages");
        tokio::fs::create_dir_all(&sp).await.unwrap();
        // dist-info dir exists but has no METADATA (partial install).
        tokio::fs::create_dir_all(sp.join("flask_sqlalchemy-3.0.5.dist-info"))
            .await
            .unwrap();

        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let packages = crawler.crawl_all_with(&options, &no_env).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "flask-sqlalchemy");
        assert_eq!(packages[0].version, "3.0.5");
        assert_eq!(packages[0].purl, "pkg:pypi/flask-sqlalchemy@3.0.5");
    }

    /// Regression for the macOS Python.framework layout: the `Versions/`
    /// directory holds bare version dirs (`3.11`), so the version segment
    /// must be matched with `*`. A `python3.*` pattern matches nothing.
    #[tokio::test]
    async fn test_find_python_dirs_framework_versions_layout() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir
            .path()
            .join("Versions")
            .join("3.11")
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp).await.unwrap();

        // Correct pattern (`*` for the version dir) finds it.
        let ok = find_python_dirs(
            &dir.path().join("Versions"),
            &["*", "lib", "python3.*", "site-packages"],
        )
        .await;
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0], sp);

        // The buggy pattern (`python3.*` for the version dir) matches nothing.
        let buggy = find_python_dirs(
            &dir.path().join("Versions"),
            &["python3.*", "lib", "python3.*", "site-packages"],
        )
        .await;
        assert!(buggy.is_empty());
    }

    /// Debian/Ubuntu apt-installed modules live in the BARE `python3`
    /// interpreter dir (`/usr/lib/python3/dist-packages`), not a
    /// minor-versioned one. The `python3.*` segment must match it; a
    /// `python3.`-prefix test (requiring the dot) silently hid every
    /// distro-packaged module — exactly the bug this guards.
    #[tokio::test]
    async fn test_find_python_dirs_matches_bare_python3() {
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("lib").join("python3").join("dist-packages");
        tokio::fs::create_dir_all(&dist).await.unwrap();

        let results = find_python_dirs(dir.path(), &["lib", "python3.*", "dist-packages"]).await;
        assert_eq!(results, vec![dist]);
    }

    /// The bare-`python3` arm must be an EXACT match, not a loose prefix:
    /// `python3` and `python3.12` are interpreters, but `python3foo` /
    /// `python311` are not and must be ignored so the `python3.*` segment
    /// never over-matches an unrelated directory.
    #[tokio::test]
    async fn test_find_python_dirs_bare_python3_exact_not_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("lib");
        for v in ["python3", "python3.12", "python3foo", "python311"] {
            tokio::fs::create_dir_all(lib.join(v).join("site-packages"))
                .await
                .unwrap();
        }

        let results = find_python_dirs(dir.path(), &["lib", "python3.*", "site-packages"]).await;
        let mut got: Vec<String> = results
            .iter()
            .map(|p| {
                p.parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        got.sort();
        // Only the real interpreter dirs — `python3` and `python3.12`.
        assert_eq!(got, vec!["python3", "python3.12"]);
    }

    /// `lib` and `lib64` coexist on RHEL/Fedora/SUSE and hold distinct
    /// packages (pure-Python vs compiled). `scan_well_known` scans both;
    /// the `lib64` segment is a plain literal, so this proves the matcher
    /// reaches a `lib64/python3.X/site-packages` tree at all.
    #[tokio::test]
    async fn test_find_python_dirs_lib64_layout() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir
            .path()
            .join("lib64")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp).await.unwrap();

        let results = find_python_dirs(dir.path(), &["lib64", "python3.*", "site-packages"]).await;
        assert_eq!(results, vec![sp]);
    }

    #[tokio::test]
    async fn test_find_python_dirs_literal() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir
            .path()
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&target).await.unwrap();

        let results = find_python_dirs(dir.path(), &["lib", "python3.*", "site-packages"]).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], target);
    }

    #[tokio::test]
    async fn test_find_python_dirs_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let sp1 = dir
            .path()
            .join("lib")
            .join("python3.10")
            .join("site-packages");
        let sp2 = dir
            .path()
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp1).await.unwrap();
        tokio::fs::create_dir_all(&sp2).await.unwrap();

        // Also create a non-matching dir
        let non_match = dir.path().join("lib").join("ruby3.0").join("site-packages");
        tokio::fs::create_dir_all(&non_match).await.unwrap();

        let results = find_python_dirs(dir.path(), &["lib", "python3.*", "site-packages"]).await;
        assert_eq!(results.len(), 2);
    }

    #[tokio::test]
    async fn test_find_python_dirs_star_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let sp1 = dir
            .path()
            .join("tools")
            .join("mytool")
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp1).await.unwrap();

        let results = find_python_dirs(
            dir.path(),
            &["tools", "*", "lib", "python3.*", "site-packages"],
        )
        .await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], sp1);
    }

    #[tokio::test]
    async fn test_find_python_dirs_pyenv_layout() {
        // Create a pyenv-like layout: versions/3.11.5/lib/python3.11/site-packages
        let dir = tempfile::tempdir().unwrap();
        let sp1 = dir
            .path()
            .join("versions")
            .join("3.11.5")
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        let sp2 = dir
            .path()
            .join("versions")
            .join("3.12.0")
            .join("lib")
            .join("python3.12")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp1).await.unwrap();
        tokio::fs::create_dir_all(&sp2).await.unwrap();

        let results = find_python_dirs(
            &dir.path().join("versions"),
            &["*", "lib", "python3.*", "site-packages"],
        )
        .await;
        assert_eq!(results.len(), 2);
        assert!(results.contains(&sp1));
        assert!(results.contains(&sp2));
    }

    #[tokio::test]
    async fn test_crawl_all_python() {
        let dir = tempfile::tempdir().unwrap();
        let venv = dir.path().join(".venv");
        #[cfg(windows)]
        let sp = venv.join("Lib").join("site-packages");
        #[cfg(not(windows))]
        let sp = venv.join("lib").join("python3.11").join("site-packages");
        tokio::fs::create_dir_all(&sp).await.unwrap();

        // Create a dist-info dir with METADATA
        let dist_info = sp.join("requests-2.28.0.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: Requests\nVersion: 2.28.0\n",
        )
        .await
        .unwrap();

        let crawler = PythonCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let packages = crawler.crawl_all_with(&options, &no_env).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "requests");
        assert_eq!(packages[0].version, "2.28.0");
        assert_eq!(packages[0].purl, "pkg:pypi/requests@2.28.0");
        assert!(packages[0].namespace.is_none());
    }

    #[test]
    fn test_find_python_command() {
        // On any platform with Python installed, this should return Some
        // In CI environments, Python is typically available
        let cmd = find_python_command_with(&ProbeRunner::global());
        // We don't assert Some because Python may not be installed,
        // but if it is, the command should be valid
        if let Some(c) = cmd {
            assert!(
                ["python3", "python", "py"].contains(&c),
                "unexpected command: {c}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn test_home_dir_detection() {
        // Verify the shared chain (HOME -> USERPROFILE, absolute only)
        // yields a real path on any CI or dev machine.
        // `serial`: other tests in this binary mutate HOME (go_crawler's
        // gomodcache fallback chain, utils::fs's empty-HOME regression) —
        // reading home_dir() while one of them holds HOME="" would see no
        // home and fail spuriously.
        let home = crate::utils::fs::home_dir().expect("expected a real home directory");
        assert!(home.is_absolute());
    }

    /// Global discovery must honor `PYENV_ROOT`: a pyenv install tree at
    /// `$PYENV_ROOT/versions/<v>/lib/python3.X/site-packages` has to surface
    /// in `get_global_python_site_packages`. Unlike the other well-known
    /// roots (which are hardwired system paths), the pyenv root is
    /// injectable via the env var, so a tempdir fixture reaches the pyenv
    /// match-collection loop on any host. Containment-only assertion — the
    /// function also scans real system dirs, so the full result vec is not
    /// deterministic across machines.
    #[cfg(not(windows))]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_pyenv_root_env_var_site_packages_discovered() {
        // Save/restore guard so a panicking assertion cannot leak the
        // override into other #[serial] env-var tests.
        use crate::test_env::EnvGuard;

        let dir = tempfile::tempdir().unwrap();
        let sp = dir
            .path()
            .join("versions")
            .join("3.11.5")
            .join("lib")
            .join("python3.11")
            .join("site-packages");
        tokio::fs::create_dir_all(&sp).await.unwrap();

        let _pyenv_root = EnvGuard::set("PYENV_ROOT", dir.path());
        let results = get_global_python_site_packages().await;
        assert!(
            results.contains(&sp),
            "PYENV_ROOT site-packages {sp:?} missing from global discovery: {results:?}"
        );
    }

    #[tokio::test]
    async fn test_find_by_purls_python() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path().to_path_buf();

        // Create dist-info
        let dist_info = sp.join("requests-2.28.0.dist-info");
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: Requests\nVersion: 2.28.0\n",
        )
        .await
        .unwrap();

        let crawler = PythonCrawler::new();
        let purls = vec![
            "pkg:pypi/requests@2.28.0".to_string(),
            "pkg:pypi/flask@3.0.0".to_string(),
        ];

        let result = crawler.find_by_purls(&sp, &purls).await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:pypi/requests@2.28.0"));
        assert!(!result.contains_key("pkg:pypi/flask@3.0.0"));
    }

    /// A site whose only distribution is `name` with `Version: <version>`
    /// in its `METADATA`.
    async fn site_holding(name: &str, version: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let dist_info = dir.path().join(format!("{name}-{version}.dist-info"));
        tokio::fs::create_dir_all(&dist_info).await.unwrap();
        tokio::fs::write(
            dist_info.join("METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        )
        .await
        .unwrap();
        dir
    }

    /// What each lookup by PURL answers for `purl` over `site`: the
    /// version of the copy it found, as the copy's metadata spells it.
    async fn found_versions(site: &Path, purl: &str) -> [Option<String>; 3] {
        let crawler = PythonCrawler::new();
        let purls = [purl.to_string()];
        let version = |found: Option<&CrawledPackage>| {
            found.map(|pkg| {
                assert_eq!(
                    pkg.purl, purl,
                    "a copy is returned under the PURL asked for"
                );
                assert_eq!(pkg.path, site);
                pkg.version.clone()
            })
        };
        let batched = crawler.find_by_purls(site, &purls).await.unwrap();
        let listing = list_dist_info_packages(site).await;
        let listed = crawler.find_by_purls_listed(site, &listing, &purls);
        let each = crawler.find_each_by_purl(site, &purls).await;
        [
            version(batched.get(purl)),
            version(listed.get(purl)),
            version(each[0].as_ref()),
        ]
    }

    /// pip and uv install one release under two spellings: certifi's
    /// `2015.04.28` wheel says `Version: 2015.04.28`, and its sdist, built
    /// by a current setuptools, says `Version: 2015.4.28`. A record names
    /// the release as the registry does, and the copy is that release
    /// under either spelling, as it is for every other reader that
    /// compares two PyPI versions (#2899).
    #[tokio::test]
    async fn a_copy_that_respells_the_release_is_the_records() {
        for (installed, record) in [
            ("2015.4.28", "2015.04.28"),
            ("2015.04.28", "2015.4.28"),
            ("1.16", "1.16.0"),
            ("1.16.0", "1.16"),
            ("1.0rc1", "1.0-RC.1"),
            ("1.0.post1", "1.0-1"),
            ("1.0+cpu.1", "1.0+CPU-01"),
        ] {
            let site = site_holding("certifi", installed).await;
            let purl = format!("pkg:pypi/certifi@{}", record.replace('+', "%2B"));
            let found = found_versions(site.path(), &purl).await;
            assert_eq!(
                found,
                [(); 3].map(|()| Some(installed.to_string())),
                "installed {installed}, record {record}"
            );
        }
    }

    /// Controls: another release is not the record's, a local build is not
    /// its public release (a decision of its own), and a version that is
    /// not PEP 440 still matches by its text alone.
    #[tokio::test]
    async fn a_copy_of_another_release_is_not_the_records() {
        for (installed, record, expect) in [
            ("2015.4.29", "2015.04.28", false),
            ("1.16.0+local", "1.16.0", false),
            ("1.16.0", "1.16.0+local", false),
            ("1.16.0.post1", "1.16.0", false),
            ("1.16.0rc1", "1.16.0", false),
            ("2!1.16.0", "1.16.0", false),
            ("not-a-version", "not-a-version", true),
            ("not-a-version", "not.a.version", false),
        ] {
            let site = site_holding("certifi", installed).await;
            let purl = format!(
                "pkg:pypi/certifi@{}",
                record.replace('+', "%2B").replace('!', "%21")
            );
            let found = found_versions(site.path(), &purl).await;
            let want = expect.then(|| installed.to_string());
            assert_eq!(
                found,
                [(); 3].map(|()| want.clone()),
                "installed {installed}, record {record}"
            );
        }
    }

    /// A release can have two metadata directories, a `.dist-info` beside
    /// an `.egg-info` an earlier install left, and they can spell it two
    /// ways. The copy is reported under the spelling asked for when a
    /// directory has it, whichever is listed first, and under a listed
    /// spelling otherwise.
    #[tokio::test]
    async fn of_two_listed_spellings_the_one_asked_for_is_reported() {
        let site = site_holding("certifi", "2015.04.28").await;
        let egg_info = site.path().join("certifi-2015.4.28-py3.13.egg-info");
        tokio::fs::create_dir_all(&egg_info).await.unwrap();
        tokio::fs::write(
            egg_info.join("PKG-INFO"),
            "Metadata-Version: 2.1\nName: certifi\nVersion: 2015.4.28\n",
        )
        .await
        .unwrap();
        assert_eq!(list_dist_info_packages(site.path()).await.len(), 2);

        for asked in ["2015.04.28", "2015.4.28"] {
            let found = found_versions(site.path(), &format!("pkg:pypi/certifi@{asked}")).await;
            assert_eq!(found, [(); 3].map(|()| Some(asked.to_string())), "{asked}");
        }
        let [found, ..] = found_versions(site.path(), "pkg:pypi/certifi@2015.4.28.0").await;
        assert!(
            matches!(found.as_deref(), Some("2015.04.28" | "2015.4.28")),
            "{found:?}"
        );
    }

    /// Two records that spell one release two ways are not both handed
    /// the copy: the second would be written over the first. The record
    /// spelled as the copy has it, the one a match by text found. With
    /// none spelled so, one record has it, the same one on every run.
    /// Each asked on its own still finds the copy.
    #[tokio::test]
    async fn one_record_has_a_copy_that_several_spell() {
        let site = site_holding("six", "1.16").await;
        let crawler = PythonCrawler::new();
        let purl = |version: &str| format!("pkg:pypi/six@{version}");
        let found = |versions: &[&str]| {
            let purls: Vec<String> = versions.iter().map(|v| purl(v)).collect();
            let site = site.path().to_path_buf();
            let crawler = &crawler;
            async move {
                let mut found: Vec<String> = crawler
                    .find_by_purls(&site, &purls)
                    .await
                    .unwrap()
                    .into_keys()
                    .collect();
                found.sort();
                found
            }
        };
        assert_eq!(found(&["1.16.0", "1.16"]).await, [purl("1.16")]);
        assert_eq!(found(&["1.16", "1.16.0"]).await, [purl("1.16")]);
        assert_eq!(found(&["1.16.0.0", "1.16.0"]).await, [purl("1.16.0")]);
        assert_eq!(found(&["1.16.0", "1.16.0.0"]).await, [purl("1.16.0")]);
        assert_eq!(found(&["1.16.0", "1.17"]).await, [purl("1.16.0")]);

        let each = crawler
            .find_each_by_purl(site.path(), &[purl("1.16.0"), purl("1.16")])
            .await;
        assert!(each.iter().all(Option::is_some), "{each:?}");
    }

    /// The base interpreter's copy a `--system-site-packages` venv falls
    /// back to is the release pip counts as installed, however its build
    /// spelled it.
    #[tokio::test]
    async fn an_inherited_copy_is_the_release_under_another_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, venv_site, base_site) = system_site_layout(tmp.path(), "true");
        let dist_info = base_site.join("certifi-2015.4.28.dist-info");
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            "Metadata-Version: 2.1\nName: certifi\nVersion: 2015.4.28\n",
        )
        .unwrap();
        for version in ["2015.4.28", "2015.04.28"] {
            assert_eq!(
                inherited_same_release(&venv_site, "certifi", version).await,
                Some(base_site.clone()),
                "{version}"
            );
        }
        assert_eq!(
            inherited_same_release(&venv_site, "certifi", "2015.4.29").await,
            None
        );
    }

    // ── Equivalence with the per-call async scan (oracle) ─────────────

    mod equivalence {
        use super::super::oracle::{self, LegacyPythonCrawler};
        use super::*;
        use crate::crawlers::oracle_support::{
            fifo, map_rows, mkdir, rows, symlink, write, write_bytes, PermGuard,
        };
        use crate::test_rng::Rng;

        const NAMES: &[&str] = &["requests", "Flask_Cors", "zope.interface", "dup", "Dup"];
        const VERSIONS: &[&str] = &["1.0", "2.31.0", "1.0+local", "3.0a1"];

        fn site(rng: &mut Rng, root: &Path, outside: &Path, perms: &mut PermGuard) {
            mkdir(root);
            for i in 0..rng.below(24) {
                let name = rng.pick(NAMES);
                let version = rng.pick(VERSIONS);
                let dir = root.join(format!("{name}-{version}.dist-info"));
                let metadata = dir.join("METADATA");
                match rng.below(14) {
                    0 => mkdir(&dir),
                    1 => write(&metadata, &format!("Name: {name}\n\nVersion: {version}\n")),
                    2 => write(&metadata, &format!("Metadata-Version: 2.1\r\nName: {name}\r\nVersion: {version}\r\n\r\nbody")),
                    3 => fifo(&metadata),
                    4 => mkdir(&metadata),
                    5 => {
                        write_bytes(&metadata, b"Name: \xff\nVersion: 1\n");
                    }
                    6 => write(&dir, "stray file"),
                    7 => {
                        let target = outside.join(format!("t{i}-{}", rng.next()));
                        if rng.chance(70) {
                            write(&target.join("METADATA"), &format!("Name: {name}\nVersion: {version}\n"));
                        }
                        symlink(&target, &dir);
                    }
                    8 => {
                        write(&metadata, &format!("Name: {name}\nVersion: {version}\n"));
                        perms.plan(&dir, 0o000);
                    }
                    9 => write(
                        &root.join(format!("{name}-{version}.egg-info")).join("PKG-INFO"),
                        "Name: x\nVersion: 1\n",
                    ),
                    10 => mkdir(&root.join(format!("{name}.dist-info"))),
                    _ => write(&metadata, &format!("Name: {name}\nVersion: {version}\n\nName: other\n")),
                }
            }
        }

        #[tokio::test]
        async fn randomized_site_packages_match_the_async_oracle() {
            let (mut crawled, mut found) = (0, 0);
            for seed in 0..64u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("site-packages");
                site(&mut rng, &root, &tmp.path().join("outside"), &mut perms);
                perms.apply();

                assert_eq!(
                    list_dist_info_packages(&root).await,
                    oracle::list_dist_info_packages(&root).await,
                    "seed {seed}: listing"
                );
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let new = PythonCrawler::new().crawl_all(&options).await;
                let old = LegacyPythonCrawler::crawl_all(&options).await;
                assert_eq!(rows(&new), rows(&old), "seed {seed}: crawl_all");

                let mut purls: Vec<String> = old.iter().map(|p| p.purl.clone()).collect();
                purls.push("pkg:pypi/Flask-Cors@1.0".to_string());
                purls.push("pkg:pypi/requests@1.0%2Blocal".to_string());
                purls.push("pkg:pypi/DUP@1.0".to_string());
                purls.push("pkg:pypi/dup@1.0".to_string());
                purls.push("pkg:npm/dup@1.0".to_string());
                let found_new = PythonCrawler::new()
                    .find_by_purls(&root, &purls)
                    .await
                    .unwrap();
                let found_old = LegacyPythonCrawler::find_by_purls(&root, &purls).await;
                assert_eq!(map_rows(&found_new), map_rows(&found_old));
                // Each PURL on its own, from one listing.
                let each = PythonCrawler::new().find_each_by_purl(&root, &purls).await;
                for (purl, got) in purls.iter().zip(&each) {
                    let single =
                        LegacyPythonCrawler::find_by_purls(&root, std::slice::from_ref(purl)).await;
                    assert_eq!(
                        got.as_ref().map(|p| rows(std::slice::from_ref(p))),
                        single.get(purl).map(|p| rows(std::slice::from_ref(p))),
                        "seed {seed}: find_each_by_purl {purl}"
                    );
                }
                crawled += old.len();
                found += found_new.len();
            }
            assert!(
                crawled > 100 && found > 100,
                "vacuous fixtures: {crawled}/{found}"
            );
        }
    }

    /// DC-6: the memoized site query is wired to the whole environment.
    /// Under two different `PYTHONUSERBASE` values (the interpreter's
    /// `getusersitepackages` follows it) the memoized answer equals the
    /// unmemoized oracle each time, and a repeat ask in the same
    /// environment still equals it. A constant memo key fails the second
    /// comparison. `#[serial]`: it mutates the process environment, and so
    /// does every other env test in this binary.
    #[test]
    #[serial_test::serial]
    fn site_query_memo_follows_the_environment() {
        use crate::test_env::EnvGuard;
        let runner = ProbeRunner::global();
        let memoized = || memoized_site_query(&runner);

        let base_a = tempfile::tempdir().unwrap();
        let base_b = tempfile::tempdir().unwrap();
        for base in [&base_a, &base_b] {
            let _env = EnvGuard::set("PYTHONUSERBASE", base.path());
            let oracle = run_site_query(&runner);
            assert_eq!(memoized(), oracle);
            assert_eq!(memoized(), oracle);
            if let Some(out) = &oracle {
                // Non-vacuous whenever an interpreter is present: the
                // answer really carries this environment's user base.
                let needle = base.path().file_name().unwrap().to_string_lossy();
                assert!(out.contains(needle.as_ref()), "{out}");
            }
        }
    }
}
