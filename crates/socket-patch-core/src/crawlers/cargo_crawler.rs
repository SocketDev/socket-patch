use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::listing::list_dir_sync;
use super::types::{CrawledPackage, CrawlerOptions};
use crate::formats::cargo::manifest::package_name_version;
use crate::formats::cargo::source_replacement::{
    self, config_layer_paths, ConfigLayer, CratesIoSource,
};
use crate::formats::cargo::{is_crates_io_source, CargoLock};
use crate::formats::pnpm::cargo as pnpm;
use crate::patch::path_safety;
use crate::utils::fs::{is_dir, is_dir_sync, run_blocking};
use crate::utils::purl::{cargo_names_match, fold_cargo_name};

#[cfg(test)]
mod oracle;

// ---------------------------------------------------------------------------
// CargoCrawler
// ---------------------------------------------------------------------------

/// Cargo/Rust ecosystem crawler for discovering crates in the local
/// vendor directory or the Cargo registry cache (`$CARGO_HOME/registry/src/`).
pub struct CargoCrawler;

/// Why a Cargo project has no lock the crawl can scope to
/// ([`CargoCrawler::crawl_all_with_discovery`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocklessCargo {
    /// There is no `Cargo.lock`.
    NoLock,
    /// A `Cargo.lock` is there and cannot be read as one (unreadable, not
    /// a regular file, invalid TOML or missing the package array).
    UnreadableLock,
    /// No lock scopes the crawl, and the `Cargo.toml` cannot be read as a
    /// manifest either, so nothing says whether this is a project root or
    /// a member of a workspace whose root holds the lock.
    UnreadableManifest,
}

impl CargoCrawler {
    /// Create a new `CargoCrawler`.
    pub fn new() -> Self {
        Self
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /// Look for a copy before dropping a record. An ordinary crawl can
    /// skip an unreadable manifest. Here that would strand patched files.
    /// Keep the normal lookup's rules for the name and version.
    pub async fn recorded_copy(&self, root: &Path, purl: &str) -> std::io::Result<Option<PathBuf>> {
        use std::io::{Error, ErrorKind};
        let (name, version) = crate::utils::purl::parse_cargo_purl(purl)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "invalid Cargo package URL"))?;
        let (name, version) = (name.as_ref(), version.as_ref());
        if !path_safety::is_safe_name_version(name, version) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid crate name or version",
            ));
        }
        let found = self
            .find_by_purls(root, &[purl.to_string()])
            .await?
            .remove(purl);
        let reject_link = |path: &Path| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("cannot restore through linked crate {}. Replace the link with the crate directory and retry", path.display()),
            )
        };
        if let Some(pkg) = found {
            if tokio::fs::symlink_metadata(&pkg.path).await?.is_symlink()
                && !crate::patch::pnpm_cargo::verified_recorded_link(purl, &pkg.path).await?
            {
                return Err(reject_link(&pkg.path));
            }
            return Ok(Some(pkg.path));
        }
        // A candidate with a different version is fine, but an unreadable
        // candidate is not evidence that the patch is gone.
        for path in [root.join(format!("{name}-{version}")), root.join(name)] {
            match tokio::fs::symlink_metadata(&path).await {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(Error::new(
                        e.kind(),
                        format!("{}: {e}. Restore access and retry", path.display()),
                    ))
                }
                Ok(meta) if meta.is_symlink() => return Err(reject_link(&path)),
                Ok(meta) if !meta.is_dir() => continue,
                Ok(_) => {}
            }
            let manifest = path.join("Cargo.toml");
            crate::utils::fs::read_regular_to_string(&manifest)
                .await
                .map_err(|e| {
                    Error::new(
                        e.kind(),
                        format!(
                            "cannot read {}: {e}. Restore the crate manifest and retry",
                            manifest.display()
                        ),
                    )
                })?;
        }
        Ok(None)
    }

    /// Get crate source paths based on options.
    ///
    /// In local mode, checks `<cwd>/vendor/` first, then falls back to
    /// `$CARGO_HOME/registry/src/` index directories — but only if the
    /// `cwd` actually contains a `Cargo.toml` or `Cargo.lock` (i.e. is a
    /// Rust project). This prevents scanning the global cargo registry
    /// when patching a non-Rust project.
    ///
    /// In global mode, returns `$CARGO_HOME/registry/src/` index directories
    /// (or the `--global-prefix` override).
    pub async fn get_crate_source_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        Ok(source_roots(options).await.0)
    }

    /// The directory a local Cargo project in `cwd` builds its crates.io
    /// dependencies from, when a cargo config replaces crates.io with a
    /// directory source (`cargo vendor`): the crawl then searches only that
    /// directory, never the shared registry cache. This includes pnpm's
    /// generated Cargo directory source. The directory need not
    /// exist.
    pub async fn directory_source(&self, cwd: &Path) -> Option<PathBuf> {
        // A local project's question (a global crawl has no project).
        match crates_io_source(crate::utils::repo_root::ReadScope::Workspace, cwd).await? {
            CratesIoSource::Directory(dir) => Some(dir),
            CratesIoSource::Registry
            | CratesIoSource::LocalRegistry(_)
            | CratesIoSource::Other(_) => None,
        }
    }

    /// Whether a cargo config replaces crates.io for the project in `cwd`
    /// with another registry (a mirror, a local registry), or may (the
    /// source cannot be resolved): its crates.io crates then unpack under
    /// that source's directory of the registry cache, not under a
    /// crates.io index's.
    pub async fn crates_io_is_mirrored(&self, cwd: &Path) -> bool {
        // A source that cannot be resolved may be one: say so.
        !matches!(
            crates_io_source(crate::utils::repo_root::ReadScope::Workspace, cwd).await,
            Some(CratesIoSource::Registry | CratesIoSource::Directory(_))
        )
    }

    /// What tells a mirror's copy of a crates.io crate from another
    /// registry's crate ([`CratesIoMirror`]), for a local project whose
    /// cargo config replaces crates.io with a registry (a mirror) or a
    /// local registry: cargo builds the copy in that source's directory of
    /// the registry cache, never one in a crates.io index's. `None` for
    /// every other run (crates.io itself, a directory source, a global
    /// run, a source that cannot be resolved): the build reads no copy in
    /// another registry's directory there.
    pub async fn crates_io_mirror(&self, options: &CrawlerOptions) -> Option<CratesIoMirror> {
        if options.global || options.global_prefix.is_some() {
            return None;
        }
        let local_registry = match crates_io_source(options.read_scope(), &options.cwd).await? {
            CratesIoSource::LocalRegistry(dir) => Some(dir),
            CratesIoSource::Other(_) => None,
            CratesIoSource::Registry | CratesIoSource::Directory(_) => return None,
        };
        Some(CratesIoMirror::of_project(&options.cwd, local_registry, true).await)
    }

    /// [`Self::crates_io_mirror`] for a lookup of the copies an earlier
    /// agent run may have patched. Behind a mirror it is the same. Any
    /// other run still gets one, which counts only a copy its archive
    /// proves to be the crates.io crate: the project may have dropped its
    /// mirror or run `cargo vendor` since the patch, and a global lookup
    /// has no project. The lock in `cwd` is read in every case: what it
    /// pins for a crates.io release holds for every copy of the release.
    pub async fn earlier_crates_io_mirror(&self, options: &CrawlerOptions) -> CratesIoMirror {
        match self.crates_io_mirror(options).await {
            Some(mirror) => mirror,
            None => CratesIoMirror::of_project(&options.cwd, None, false).await,
        }
    }

    /// The crates a local Cargo project's build takes from the shared
    /// registry cache or pnpm's links: one per registry-sourced `Cargo.lock` entry
    /// ([`registry_lock_scope`]), the crates [`Self::crawl_all`] looks up there.
    /// `None` when the cache is not scoped to a lock (a global run, a
    /// `cargo vendor` directory source, no readable `Cargo.lock`).
    ///
    /// [`Self::find_by_purls`] matches a registry dir by name and version
    /// alone, so it also finds a copy another project left behind of a
    /// crate this lock takes from a path, git or `[patch]` source. Cargo
    /// never builds that copy: callers that patch or attest the build's
    /// copy keep only these crates (#506).
    pub async fn locked_registry_crates(
        &self,
        options: &CrawlerOptions,
    ) -> Option<LockedRegistryCrates> {
        let (src_paths, project_registry) = source_roots(options).await;
        Some(LockedRegistryCrates(
            registry_lock_scope(options, project_registry, &src_paths)
                .await
                .0?
                .into_iter()
                .map(|(name, version)| (fold_cargo_name(&name).into_owned(), version))
                .collect(),
        ))
    }

    /// Crawl all discovered crate source directories and return every
    /// package found.
    ///
    /// A `vendor/` tree, a `--global-prefix` and the global registry cache
    /// are walked. The registry cache of a local project with a
    /// `Cargo.lock` is only looked up for the registry packages the lock
    /// resolves ([`registry_lock_scope`], [`locate_crates`]), so a crate another
    /// project left in `$CARGO_HOME/registry/src` is never crawled, and
    /// the crawl no longer reads every cached crate's `Cargo.toml`.
    ///
    /// The scan runs as one blocking-pool task (a registry cache holds
    /// thousands of crates, and one runtime hop per stat and `Cargo.toml`
    /// read dominated the crawl), walked roots in listing order and located
    /// ones in lock order, so the first root to yield a PURL wins. (Reading
    /// the manifests in parallel on the walk pool measured no faster and
    /// cost the pool's thread start-up in system time.)
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        self.crawl_all_with_discovery(options).await.0
    }

    /// Also report a project registry crawl without a usable lock. Keep
    /// this with the packages so a later lock change cannot turn unscoped
    /// cache results into a list of the project's dependencies (#2577).
    pub async fn crawl_all_with_discovery(
        &self,
        options: &CrawlerOptions,
    ) -> (Vec<CrawledPackage>, Option<LocklessCargo>) {
        let (src_paths, project_registry) = source_roots(options).await;
        let (scope, lockless) = registry_lock_scope(options, project_registry, &src_paths).await;
        let lockless = match lockless {
            Some(why) => lockless_project(&options.cwd, why).await,
            None => None,
        };
        if src_paths.is_empty() {
            return (Vec::new(), lockless);
        }
        let packages = run_blocking(move || {
            let mut packages = Vec::new();
            let mut seen = HashSet::new();
            for src_path in &src_paths {
                match &scope {
                    Some(locked) => packages.extend(locate_crates(src_path, locked, &mut seen)),
                    None => packages.extend(scan_crate_source(src_path, &mut seen)),
                }
            }
            packages
        })
        .await;
        (packages, lockless)
    }

    /// Find specific packages by PURL inside a single crate source directory.
    ///
    /// Supports two layouts:
    /// - **Registry**: `<name>-<version>/Cargo.toml`
    /// - **Vendor**: `<name>/Cargo.toml` (version verified from file contents)
    pub async fn find_by_purls(
        &self,
        src_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        let mut result: HashMap<String, CrawledPackage> = HashMap::new();
        // The source root's entries, listed only when a purl's own spelling
        // finds no crate dir: the purl may carry the folded crate name
        // (`lazy-static`) of a crate published, and so unpacked, as
        // `lazy_static`.
        let mut listing: Option<Vec<String>> = None;

        for purl in purls {
            if let Some((name, version)) = crate::utils::purl::parse_cargo_purl(purl) {
                let (name, version) = (name.as_ref(), version.as_ref());
                // Both coordinates are joined onto the scanned source root
                // below and the resolved crate dir is patched IN PLACE, so a
                // tampered PURL must not be able to traverse out of the
                // root. Reject before touching the filesystem —
                // `verify_crate_at_path` is no defense, since it compares
                // against the escaped directory's own Cargo.toml.
                if !path_safety::is_safe_name_version(name, version) {
                    continue;
                }

                // Registry layout first (<name>-<version>/), then vendor (<name>/).
                let mut found = self.find_crate_dir(src_path, name, version).await;
                if found.is_none() {
                    if listing.is_none() {
                        let mut names = Vec::new();
                        for entry in crate::utils::fs::list_dir_entries(src_path).await {
                            if let Some(n) = entry.file_name().to_str() {
                                names.push(n.to_string());
                            }
                        }
                        listing = Some(names);
                    }
                    for dir_name in listing.as_deref().unwrap_or_default() {
                        // `<name>-<version>` (registry) or `<name>` (vendor),
                        // under another spelling of the same crate name:
                        // the purl's own spelling was tried above.
                        let spelled = dir_name
                            .strip_suffix(version)
                            .and_then(|n| n.strip_suffix('-'))
                            .filter(|n| cargo_names_match(n, name))
                            .unwrap_or(dir_name);
                        if spelled == name
                            || !cargo_names_match(spelled, name)
                            || !path_safety::is_safe_name_version(spelled, version)
                        {
                            continue;
                        }
                        found = self.find_crate_dir(src_path, spelled, version).await;
                        if found.is_some() {
                            break;
                        }
                    }
                }
                if let Some((dir, crate_name)) = found {
                    result.insert(
                        purl.clone(),
                        CrawledPackage {
                            name: crate_name,
                            version: version.to_string(),
                            namespace: None,
                            purl: purl.clone(),
                            path: dir,
                        },
                    );
                }
            }
        }

        Ok(result)
    }

    /// The crate dir of `name@version` under `src_path` (registry layout
    /// `<name>-<version>/`, then vendor layout `<name>/`), with the crate
    /// name its `Cargo.toml` declares: the published spelling.
    async fn find_crate_dir(
        &self,
        src_path: &Path,
        name: &str,
        version: &str,
    ) -> Option<(PathBuf, String)> {
        for dir in [
            src_path.join(format!("{name}-{version}")),
            src_path.join(name),
        ] {
            if let Some(crate_name) = self.verify_crate_at_path(&dir, name, version).await {
                return Some((dir, crate_name));
            }
        }
        None
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// List subdirectories of `$CARGO_HOME/registry/src/`.
    ///
    /// Each subdirectory corresponds to a registry index
    /// (e.g. `index.crates.io-6f17d22bba15001f/`).
    async fn get_registry_src_paths() -> Vec<PathBuf> {
        let Some(cargo_home) = Self::cargo_home() else {
            return Vec::new();
        };
        let registry_src = cargo_home.join("registry").join("src");

        let mut paths = Vec::new();
        for entry in crate::utils::fs::list_dir_entries(&registry_src).await {
            if crate::utils::fs::entry_is_dir(&entry).await {
                paths.push(registry_src.join(entry.file_name()));
            }
        }
        paths
    }

    /// Verify that a crate directory contains a Cargo.toml with the expected
    /// name (compared as crates.io compares names, [`cargo_names_match`])
    /// and version, and return the name it declares.
    async fn verify_crate_at_path(&self, path: &Path, name: &str, version: &str) -> Option<String> {
        let cargo_toml_path = path.join("Cargo.toml");
        let content = crate::utils::fs::read_regular_to_string(&cargo_toml_path)
            .await
            .ok()?;

        package_name_version(&content)
            // Fallback: check directory name
            .or_else(|| {
                path.file_name()
                    .and_then(|n| Self::parse_dir_name_version(&n.to_string_lossy()))
            })
            .filter(|(n, v)| cargo_names_match(n, name) && v == version)
            .map(|(n, _)| n)
    }

    /// Parse a registry directory name into (name, version).
    ///
    /// Registry directories follow the pattern `<crate-name>-<version>`.
    /// Both halves are ambiguous from the bare string: crate names can
    /// contain hyphens (`serde-json`) and even hyphen-then-digit runs
    /// (`sha-1`), while versions can carry hyphenated pre-release / build
    /// metadata (`1.0.0-rc.1`, `0.11.0+wasi-snapshot-preview1`, and the
    /// legal-but-rare numeric pre-release `1.0.0-2`).
    ///
    /// Heuristic: the version begins at a `-` immediately followed by a
    /// digit. Prefer the *first* such boundary whose leading component
    /// (up to the next `-`) is dotted — the common `major.minor.patch`
    /// shape — so `crate-1.0.0-2` keeps `1.0.0-2` as the version rather
    /// than splitting off the trailing `2`. When no candidate version is
    /// dotted (e.g. a single-integer version like `crate-5`), fall back
    /// to the *last* hyphen-before-digit, which keeps hyphenated names
    /// like `sha-1-5` parsing as (`sha-1`, `5`).
    ///
    /// This is only a fallback for when `Cargo.toml` itself cannot be
    /// parsed; for registry crates the manifest is authoritative.
    fn parse_dir_name_version(dir_name: &str) -> Option<(String, String)> {
        let mut first_dotted: Option<usize> = None;
        let mut last_any: Option<usize> = None;
        for (i, _) in dir_name.match_indices('-') {
            let rest = &dir_name[i + 1..];
            if !rest.starts_with(|c: char| c.is_ascii_digit()) {
                continue;
            }
            last_any = Some(i);
            if first_dotted.is_none() {
                let component_end = rest.find('-').unwrap_or(rest.len());
                if rest[..component_end].contains('.') {
                    first_dotted = Some(i);
                }
            }
        }
        let idx = first_dotted.or(last_any)?;
        let name = &dir_name[..idx];
        let version = &dir_name[idx + 1..];
        if name.is_empty() || version.is_empty() {
            return None;
        }
        Some((name.to_string(), version.to_string()))
    }

    /// The cargo home cargo itself would use
    /// ([`crate::utils::cargo_home::cargo_home`]).
    fn cargo_home() -> Option<PathBuf> {
        crate::utils::cargo_home::cargo_home()
    }

    /// Where cargo takes crates.io packages from for a build in `cwd`: the
    /// source replacement of every cargo config it reads there (`cwd`'s and
    /// each parent directory's `.cargo/config*`, then `$CARGO_HOME`'s).
    /// Blocking file reads; the hosted scan's cargo refusal reads it too.
    pub fn crates_io_source_for(cwd: &Path) -> CratesIoSource {
        // Only a project (workspace) run asks: hosted mode is never global.
        resolve_for(
            crate::utils::repo_root::ReadScope::Workspace,
            cwd,
            Self::cargo_home().as_deref(),
        )
        .unwrap_or_else(|| CratesIoSource::Directory(cwd.join(pnpm::DIRECTORY)))
    }
}

/// Whether `path` is a crates.io index directory of the registry cache
/// (`registry/src/<dir>`, `registry/cache/<dir>`): `index.crates.io-<hash>`
/// (sparse, cargo ≥ 1.70) or the git index's, `github.com-1ecc6299db9ec823`
/// before cargo 1.85 and `github.com-25cdd57fae9f0462` from it on (1.85
/// changed how cargo hashes a source into the directory's name).
pub fn is_crates_io_index(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.starts_with("index.crates.io-")
            || n == "github.com-1ecc6299db9ec823"
            || n == "github.com-25cdd57fae9f0462"
    })
}

/// What identifies a cache copy in another registry's directory as a
/// crates.io crate ([`CargoCrawler::crates_io_mirror`], #2909).
///
/// A project behind a registry mirror or a local registry builds its
/// crates.io crates from that source's directory of `registry/src`, and
/// the directory's name (`<host>-<hash of the source>`) does not say which
/// source it is. The archive does. Cargo unpacks a copy from
/// `registry/cache/<the same directory>/<name>-<version>.crate` (a local
/// registry keeps the archive in its own directory), and only after it
/// checked the archive against the lock's checksum, which source
/// replacement leaves as crates.io's. So a copy whose archive has that
/// checksum is the crate a `pkg:cargo` purl names. Where no lock pins the
/// release (it moved off it, a global lookup), the copy is the crate when
/// its archive has the bytes of the one a crates.io index directory of the
/// cache holds for the release.
///
/// A copy with another archive is another crate: another registry's crate
/// of the same name and version, a hosted Socket patch registry's patched
/// crate.
///
/// That leaves the copy whose archive says nothing: it is gone (a trimmed
/// cache), it cannot be read, or nothing is there to compare it with.
/// For a project behind a mirror such a copy counts, since it may be the
/// one the build reads and leaving it out is a false success. Anywhere
/// else it does not: the project builds no such copy, and it may be
/// another project's. Nor does a link under the crate's name, which cargo
/// never unpacked, or a copy with no archive under a lock that takes the
/// release from another registry alone.
pub struct CratesIoMirror {
    /// The checksum `Cargo.lock` pins for each crates.io package, by
    /// folded name and version.
    locked: HashMap<(String, String), String>,
    /// The checksums the lock pins for a release it takes from another
    /// registry (a hosted Socket patch registry, a private one), keyed the
    /// same way: a copy with such an archive is that registry's crate.
    elsewhere: HashMap<(String, String), Vec<String>>,
    /// The local registry that replaces crates.io, if one does.
    local_registry: Option<PathBuf>,
    /// Whether a copy whose archive says nothing counts.
    unproven: bool,
}

impl CratesIoMirror {
    /// For the project in `cwd`. A lock that cannot be read pins nothing.
    async fn of_project(cwd: &Path, local_registry: Option<PathBuf>, unproven: bool) -> Self {
        let packages = crate::vendor::cargo_lock::project_packages(cwd)
            .await
            .ok()
            .flatten();
        let mut locked = HashMap::new();
        let mut elsewhere: HashMap<(String, String), Vec<String>> = HashMap::new();
        for p in packages.iter().flat_map(|packages| packages.iter()) {
            let (Some(source), Some(checksum)) = (p.source.as_deref(), p.checksum.clone()) else {
                continue;
            };
            let key = (fold_cargo_name(&p.name).into_owned(), p.version.clone());
            if !is_crates_io_source(source) {
                elsewhere.entry(key).or_default().push(checksum);
            } else if p.replace.is_none() {
                locked.insert(key, checksum);
            }
        }
        Self {
            locked,
            elsewhere,
            local_registry,
            unproven,
        }
    }

    /// Whether `copy` (`registry/src/<dir>/<name>-<version>`) was unpacked
    /// from the archive of the crates.io crate `purl` names, or, where an
    /// unproven copy counts, may have been.
    pub async fn unpacked_crates_io_crate(&self, purl: &str, copy: &Path) -> bool {
        self.identifies(purl, copy, self.unproven).await
    }

    /// [`Self::unpacked_crates_io_crate`], with `unproven` saying whether
    /// this copy counts when its archive says nothing.
    async fn identifies(&self, purl: &str, copy: &Path, unproven: bool) -> bool {
        let Some((name, version)) = crate::utils::purl::parse_cargo_purl(purl) else {
            return false;
        };
        let key = (fold_cargo_name(&name).into_owned(), version.into_owned());
        let pinned = self.locked.get(&key).cloned();
        let elsewhere = self.elsewhere.get(&key).cloned().unwrap_or_default();
        let local_registry = self.local_registry.clone();
        let copy = copy.to_path_buf();
        run_blocking(move || {
            let pins = Pins {
                crates_io: pinned.as_deref(),
                elsewhere: &elsewhere,
            };
            unpacked_crates_io_archive(&copy, pins, local_registry.as_deref(), unproven)
        })
        .await
    }
}

impl CratesIoMirror {
    /// [`Self::unpacked_crates_io_crate`] for the copy of `purl` under the
    /// registry directory `index` (`registry/src/<dir>`), for a caller
    /// that refuses over each copy it is handed: the copy as a lookup
    /// finds it, else where the purl spells it.
    ///
    /// A copy the lookup finds counts as it does for the commands that
    /// patch it, so the caller judges every copy they reach. A directory
    /// that cannot be read as the crate still has its archive, and counts
    /// only when that proves it: it is nothing those commands write, and
    /// must not fail the caller.
    pub async fn holds_crates_io_crate(&self, purl: &str, index: &Path) -> bool {
        let found = CargoCrawler::new()
            .find_by_purls(index, &[purl.to_string()])
            .await
            .ok()
            .and_then(|mut found| found.remove(purl));
        let (copy, readable) = match found {
            Some(package) => (package.path, true),
            None => {
                let Some((name, version)) = crate::utils::purl::parse_cargo_purl(purl) else {
                    return false;
                };
                if !path_safety::is_safe_name_version(&name, &version) {
                    return false;
                }
                (index.join(format!("{name}-{version}")), false)
            }
        };
        self.identifies(purl, &copy, self.unproven && readable)
            .await
    }
}

/// A crate archive as [`unpacked_crates_io_archive`] reads it.
#[derive(PartialEq, Eq)]
enum Archive {
    Absent,
    /// There, and not readable as a file: it proves nothing either way.
    Unreadable,
    Sha256(String),
}

impl Archive {
    fn read(path: &Path) -> Self {
        use std::io::ErrorKind;
        match crate::utils::fs::read_regular_to_bytes_sync(path) {
            Ok(bytes) => Self::Sha256(crate::utils::digest::sha256_hex_of(&bytes)),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Self::Absent
            }
            Err(_) => Self::Unreadable,
        }
    }
}

/// What a lock pins for one release: the crates.io package's checksum,
/// and the checksums of the same name and version from other registries.
#[derive(Clone, Copy, Default)]
struct Pins<'a> {
    crates_io: Option<&'a str>,
    elsewhere: &'a [String],
}

impl Pins<'_> {
    /// Whether the lock takes the release from another registry and
    /// locks no crates.io package of it.
    fn only_elsewhere(&self) -> bool {
        self.crates_io.is_none() && !self.elsewhere.is_empty()
    }
}

/// [`CratesIoMirror::unpacked_crates_io_crate`], given what the lock pins
/// for the release, the project's local registry and whether a copy whose
/// archive says nothing counts. Blocking file reads.
fn unpacked_crates_io_archive(
    copy: &Path,
    pins: Pins<'_>,
    local_registry: Option<&Path>,
    unproven: bool,
) -> bool {
    let (Some(index), Some(crate_dir)) = (copy.parent(), copy.file_name()) else {
        return false;
    };
    let Some(index_name) = index.file_name() else {
        return false;
    };
    let Some(registry) = index
        .parent()
        .filter(|src| src.file_name().is_some_and(|name| name == "src"))
        .and_then(Path::parent)
    else {
        return false;
    };
    // Without proof a copy counts only as a crate directory of its own.
    // A link under the crate's name is nothing cargo unpacked there, and
    // a write through it lands outside the cache.
    let unproven = unproven && std::fs::symlink_metadata(copy).is_ok_and(|meta| meta.is_dir());
    let cache = registry.join("cache");
    let mut archive = crate_dir.to_os_string();
    archive.push(".crate");
    // Where cargo keeps the archive of this copy: with its registry's
    // other archives, or for a local registry (unpacked under `-<hash>`:
    // its source has no host) in the registry's own directory.
    let own = match Archive::read(&cache.join(index_name).join(&archive)) {
        Archive::Absent => local_registry
            .filter(|_| index_name.to_string_lossy().starts_with('-'))
            .map_or(Archive::Absent, |dir| Archive::read(&dir.join(&archive))),
        own => own,
    };
    let Archive::Sha256(own) = own else {
        // Only the lock is left to ask. Where it takes the release from
        // another registry and locks no crates.io package of it, the
        // build reads that registry's copy and no mirror's, so a copy
        // without proof is none it may read: it may be the pinned one.
        return unproven && !pins.only_elsewhere();
    };
    let same = |pinned: &str| pinned.trim().eq_ignore_ascii_case(&own);
    // crates.io never republishes a release, so the lock's pin settles
    // it, also where another registry the lock names serves those bytes.
    if let Some(pinned) = pins.crates_io {
        return same(pinned);
    }
    // The archive the lock pins to another registry is that registry's
    // crate: a hosted patch registry's patched copy must never be taken
    // for the record's, or an undo would put it back on unpatched files.
    if pins.elsewhere.iter().any(|pinned| same(pinned)) {
        return false;
    }
    let crates_io: Vec<Archive> = list_dir_sync(&cache)
        .iter()
        .map(|entry| cache.join(&entry.name))
        .filter(|dir| is_crates_io_index(dir))
        .map(|dir| Archive::read(&dir.join(&archive)))
        .filter(|archive| matches!(archive, Archive::Sha256(_)))
        .collect();
    match crates_io.is_empty() {
        true => unproven,
        false => crates_io.contains(&Archive::Sha256(own)),
    }
}

/// The registry-sourced `(name, version)`s of a project's `Cargo.lock`
/// ([`CargoCrawler::locked_registry_crates`]), names folded
/// ([`fold_cargo_name`]).
#[derive(Debug, Clone, Default)]
pub struct LockedRegistryCrates(HashSet<(String, String)>);

impl LockedRegistryCrates {
    /// Whether the lock takes `purl`'s `name@version` from a registry,
    /// comparing crate names as crates.io does (`lazy-static` is the lock's
    /// `lazy_static`). A purl that is not a Cargo one never is.
    pub fn contains_purl(&self, purl: &str) -> bool {
        crate::utils::purl::parse_cargo_purl(purl).is_some_and(|(name, version)| {
            self.0
                .contains(&(fold_cargo_name(&name).into_owned(), version.into_owned()))
        })
    }
}

/// [`CargoCrawler::get_crate_source_paths`], and whether those roots are
/// the shared registry cache of a local Cargo project (the roots
/// [`registry_lock_scope`] narrows).
async fn source_roots(options: &CrawlerOptions) -> (Vec<PathBuf>, bool) {
    if options.global || options.global_prefix.is_some() {
        if let Some(ref custom) = options.global_prefix {
            return (vec![custom.clone()], false);
        }
        return (CargoCrawler::get_registry_src_paths().await, false);
    }

    // Local mode is gated on this actually being a Cargo project. A
    // bare `vendor/` directory is NOT cargo-specific — it is the
    // standard layout for Composer (PHP) and Go — so we must confirm
    // a `Cargo.toml`/`Cargo.lock` is present in `cwd` *before*
    // treating `vendor/` (or the global registry) as cargo crate
    // sources. Checking `vendor/` first would misclassify a non-Rust
    // project's vendor tree as cargo sources, violating the contract
    // documented above.
    let has_cargo_toml = tokio::fs::metadata(options.cwd.join("Cargo.toml"))
        .await
        .is_ok();
    let has_cargo_lock = tokio::fs::metadata(options.cwd.join("Cargo.lock"))
        .await
        .is_ok();

    if !(has_cargo_toml || has_cargo_lock) {
        // Not a Cargo project — return empty.
        return (Vec::new(), false);
    }

    // Inside a git checkout, a `.cargo/config(.toml)` above the repository
    // root is never read, yet cargo merges it, and it may replace crates.io
    // with a directory source; the registry cache would then not be what
    // cargo builds from. Crawl nothing (fail closed), so `vex`, `scan` and
    // `rollback` never verify or restore a registry copy the build may not
    // use; `apply` refuses the same layout (`cargo_config_outside_root`).
    if crate::vendor::cargo_config::config_above_repo(&options.cwd).is_some() {
        return (Vec::new(), false);
    }

    // Cargo project: crawl what cargo builds from. A config that
    // replaces crates.io with a directory source (`cargo vendor`) names
    // that directory, wherever it is; without one, cargo reads the
    // registry cache, even when an unwired `vendor/` sits beside the
    // manifest (#338). A replacement directory that is missing yields
    // nothing: cargo can't build from the cache either.
    let Some(source) = crates_io_source(options.read_scope(), &options.cwd).await else {
        return (Vec::new(), false);
    };
    match source {
        CratesIoSource::Directory(dir) => {
            if is_dir(&dir).await {
                // pnpm can leave links from an earlier install. Only
                // Cargo.lock knows which ones still belong to this build.
                let locked = pnpm::is_directory(&dir);
                (vec![dir], locked)
            } else {
                (Vec::new(), false)
            }
        }
        // Cargo unpacks a local registry's `.crate` files into the
        // registry cache too.
        CratesIoSource::Registry | CratesIoSource::LocalRegistry(_) | CratesIoSource::Other(_) => {
            (CargoCrawler::get_registry_src_paths().await, true)
        }
    }
}

/// [`source_replacement::crates_io_source`] for a cargo build in `cwd`,
/// reading the config files [`config_layer_paths`] lists (an unreadable one is skipped).
/// Blocking file reads.
///
/// `cwd` is taken as the logical absolute path, not the canonical one:
/// a resolved directory is reported under it, as `<cwd>`-joined roots
/// always were. The config walk folds `..` out of it, so `a/b/../proj`
/// reads `a/proj`'s ancestors, not `a/b`'s; a directory under the folded
/// cwd is reported back under the cwd as given, which path-scoped
/// commands strip as a prefix.
fn resolve_for(
    scope: crate::utils::repo_root::ReadScope,
    cwd: &Path,
    cargo_home: Option<&Path>,
) -> Option<CratesIoSource> {
    let given = std::path::absolute(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let folded = fold_parent_dirs(&given);
    let files = config_layer_paths(scope, &folded, cargo_home, |p| p.is_file());
    let mut texts = Vec::new();
    for (file, base) in files {
        let Ok(text) = crate::utils::fs::read_regular_to_string_sync(&file) else {
            continue;
        };
        let includes = pnpm::includes_sources(&text);
        texts.push((base.clone(), text));
        if includes {
            // An optional pnpm include may be absent before installation.
            // Do not follow an arbitrary directory from a modified include
            // or fall through to an unrelated global registry in its absence.
            let path = base.join(pnpm::CONFIG);
            crate::utils::containment::ensure_unlinked(&base, &path, "read pnpm crate sources")
                .ok()?;
            let included = crate::utils::fs::read_regular_to_string_sync(&path).ok()?;
            let parent = base.join(".pnpm");
            let layer = ConfigLayer {
                base: &parent,
                text: &included,
            };
            if source_replacement::crates_io_source(&[layer])
                != CratesIoSource::Directory(base.join(pnpm::DIRECTORY))
            {
                return None;
            }
            // The including config takes precedence.
            texts.push((parent, included));
        }
    }
    let layers: Vec<ConfigLayer<'_>> = texts
        .iter()
        .map(|(base, text)| ConfigLayer { base, text })
        .collect();
    let under_given = |dir: PathBuf| match dir.strip_prefix(&folded) {
        Ok(rel) => given.join(rel),
        Err(_) => dir,
    };
    match source_replacement::crates_io_source(&layers) {
        CratesIoSource::Directory(dir) => {
            if pnpm::is_directory(&dir) {
                let root = dir.ancestors().nth(3)?;
                crate::utils::containment::ensure_unlinked(root, &dir, "read pnpm crates").ok()?;
            }
            Some(CratesIoSource::Directory(under_given(dir)))
        }
        // A clean pnpm workspace can have no Cargo config at all yet.
        _ if crate::utils::pnpm_workspace::cargo_may_be_enabled_at(&folded) => None,
        CratesIoSource::LocalRegistry(dir) => Some(CratesIoSource::LocalRegistry(under_given(dir))),
        other => Some(other),
    }
}

/// `path` with each `..` removing the component before it.
fn fold_parent_dirs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Where cargo takes crates.io packages from for a build in `cwd`
/// ([`resolve_for`]), off the runtime.
async fn crates_io_source(
    scope: crate::utils::repo_root::ReadScope,
    cwd: &Path,
) -> Option<CratesIoSource> {
    let cwd = cwd.to_path_buf();
    let cargo_home = CargoCrawler::cargo_home();
    run_blocking(move || resolve_for(scope, &cwd, cargo_home.as_deref())).await
}

/// A member gets its existing workspace-root refusal. An unreadable
/// manifest cannot establish that exception. A missing manifest can
/// still accompany an unusable lock that identified a Cargo project.
async fn lockless_project(root: &Path, why: LocklessCargo) -> Option<LocklessCargo> {
    let text = match crate::utils::fs::read_regular_to_string(&root.join("Cargo.toml")).await {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(why),
        Err(_) => return Some(LocklessCargo::UnreadableManifest),
    };
    let Ok(doc) = crate::vendor::cargo_manifest::parse_manifest(&text) else {
        return Some(LocklessCargo::UnreadableManifest);
    };
    crate::vendor::cargo::workspace_root_refusal(root, &doc, "")
        .await
        .is_none()
        .then_some(why)
}

/// Registry packages for both the crawl and `locked_registry_crates`.
/// Keep the ordinary crawl's distinction between an unscoped cache and
/// an empty scope, even when neither lock can guide a redirect.
async fn registry_lock_scope(
    options: &CrawlerOptions,
    project_registry: bool,
    roots: &[PathBuf],
) -> (Option<Vec<(String, String)>>, Option<LocklessCargo>) {
    use crate::vendor::cargo_lock::{project_packages, LockEditError};
    if !project_registry {
        return (None, None);
    }
    if let Some(dir) = roots.iter().find(|p| pnpm::is_directory(p)) {
        // Cargo members inherit the generated source and its workspace
        // lock. Authorize the same (root, lock) pair the patcher checks.
        let Some(root) = dir.ancestors().nth(3) else {
            return (Some(Vec::new()), None);
        };
        if !crate::utils::repo_root::upward_readable(
            options.read_scope(),
            &options.cwd,
            &root.join("Cargo.lock"),
        ) {
            return (Some(Vec::new()), None);
        }
        // An absent or malformed lock cannot authorize stale links.
        return (Some(pnpm_lock_scope(root).await.unwrap_or_default()), None);
    }
    let packages = match project_packages(&options.cwd).await {
        Ok(Some(packages)) => packages,
        Ok(None) => return (Some(Vec::new()), Some(LocklessCargo::UnreadableLock)),
        Err(LockEditError::NoLockfile) => return (None, Some(LocklessCargo::NoLock)),
        Err(_) => return (None, Some(LocklessCargo::UnreadableLock)),
    };
    let scope = packages
        .iter()
        // Cargo builds the replacement, never the registry copy.
        .filter(|p| p.is_from_registry() && p.replace.is_none())
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect();
    (Some(scope), None)
}

/// The `(name, version)` of every crates.io `[[package]]` with a checksum
/// in `<root>/Cargo.lock` that no `[replace]` swaps out, in lock order: the
/// crates a pnpm-generated Cargo source may link. `None` when there is no
/// readable lock or it is not TOML.
async fn pnpm_lock_scope(root: &Path) -> Option<Vec<(String, String)>> {
    let text = crate::utils::fs::read_regular_to_string(&root.join("Cargo.lock"))
        .await
        .ok()?;
    let lock = CargoLock::parse(&text).ok()?;
    Some(
        lock.packages()
            .iter()
            // A `[replace]`d entry keeps its registry `source`, but cargo
            // builds the replacement it names, never this registry copy.
            .filter(|p| p.is_from_registry() && p.replace.is_none())
            .filter(|p| {
                p.source
                    .as_deref()
                    .is_some_and(crate::formats::cargo::is_crates_io_source)
                    && p.checksum
                        .as_deref()
                        .is_some_and(crate::utils::digest::is_hex64_lower)
            })
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect(),
    )
}

/// Look up each `locked` crate in registry index directory `src_path`
/// (`<name>-<version>/`) instead of walking it. A crate is reported under
/// the identity its `Cargo.toml` declares, as [`scan_crate_source`] would
/// report the same directory, and only when that is the locked
/// `(name, version)`.
fn locate_crates(
    src_path: &Path,
    locked: &[(String, String)],
    seen: &mut HashSet<String>,
) -> Vec<CrawledPackage> {
    let mut results = Vec::new();
    for (name, version) in locked {
        // The lock is project content joined onto the cache root: the
        // same traversal guard `find_by_purls` applies.
        if !path_safety::is_safe_name_version(name, version) {
            continue;
        }
        let dir_name = format!("{name}-{version}");
        let crate_path = src_path.join(&dir_name);
        if !is_dir_sync(&crate_path) {
            continue;
        }
        match read_crate_cargo_toml(&crate_path, &dir_name) {
            Some((n, v)) if n == *name && v == *version => {}
            _ => continue,
        }
        let purl = crate::utils::purl::build_cargo_purl(name, version);
        if !seen.insert(purl.clone()) {
            continue;
        }
        results.push(CrawledPackage {
            name: name.clone(),
            version: version.clone(),
            namespace: None,
            purl,
            path: crate_path,
        });
    }
    results
}

/// Scan a crate source directory (either a registry index directory or
/// a vendor directory) and return all valid crate packages found.
fn scan_crate_source(src_path: &Path, seen: &mut HashSet<String>) -> Vec<CrawledPackage> {
    let mut results = Vec::new();
    for entry in list_dir_sync(src_path) {
        if !entry.is_dir(src_path) {
            continue;
        }

        let dir_name_str = entry.name.to_string_lossy();

        // Skip hidden directories
        if dir_name_str.starts_with('.') {
            continue;
        }

        let crate_path = src_path.join(&*dir_name_str);
        let Some((name, version)) = read_crate_cargo_toml(&crate_path, &dir_name_str) else {
            continue;
        };
        let purl = crate::utils::purl::build_cargo_purl(&name, &version);
        if !seen.insert(purl.clone()) {
            continue;
        }
        results.push(CrawledPackage {
            name,
            version,
            namespace: None,
            purl,
            path: crate_path,
        });
    }
    results
}

/// Read `Cargo.toml` from a crate directory and return its name and
/// version. Falls back to parsing name+version from the directory name
/// when the Cargo.toml has `version.workspace = true`.
fn read_crate_cargo_toml(crate_path: &Path, dir_name: &str) -> Option<(String, String)> {
    let cargo_toml_path = crate_path.join("Cargo.toml");
    let content = crate::utils::fs::read_regular_to_string_sync(&cargo_toml_path).ok()?;

    // Fallback: parse directory name as <name>-<version>
    package_name_version(&content).or_else(|| CargoCrawler::parse_dir_name_version(dir_name))
}

impl Default for CargoCrawler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    /// `<root>/.cargo/config.toml` replacing crates.io with `<root>/vendor`,
    /// as `cargo vendor` asks: only a wired tree is cargo's source (#338).
    fn wire_vendor(root: &Path) {
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(
            root.join(".cargo").join("config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n\
             [source.vendored-sources]\ndirectory = \"vendor\"\n",
        )
        .unwrap();
    }

    use super::*;

    #[tokio::test]
    async fn pnpm_cargo_scopes_the_generated_source_to_current_crates_io_pins() {
        use std::fs::{create_dir_all, write};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let options = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: None,
        };
        let crawler = CargoCrawler::new();
        write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        write(root.join("pnpm-workspace.yaml"), "cargo: {enabled: true}\n").unwrap();
        let source = root.join(pnpm::DIRECTORY);
        create_dir_all(root.join(".cargo")).unwrap();
        for name in ["kept", "stale", "other"] {
            let dir = source.join(format!("{name}-1.0.0"));
            create_dir_all(&dir).unwrap();
            write(
                dir.join("Cargo.toml"),
                format!("[package]\nname = '{name}'\nversion = '1.0.0'\n"),
            )
            .unwrap();
        }
        let generated = "[source.crates-io]\nreplace-with='pnpm-crates-io'\n[source.pnpm-crates-io]\ndirectory='crates/crates-io'\n";
        let config = root.join(".cargo/config.toml");
        let include = root.join(pnpm::CONFIG);
        // Before install, with a missing optional include, or a tampered
        // one, never return a global registry or an arbitrary directory.
        assert_eq!(resolve_for(options.read_scope(), &root, None), None);
        write(
            &config,
            "[[include]]\npath='../.pnpm/crates/config.toml'\noptional=true\n",
        )
        .unwrap();
        assert_eq!(resolve_for(options.read_scope(), &root, None), None);
        write(
            &include,
            generated.replace("crates/crates-io", "../unrelated"),
        )
        .unwrap();
        assert_eq!(resolve_for(options.read_scope(), &root, None), None);
        write(&include, generated).unwrap();
        assert_eq!(crawler.directory_source(&root).await, Some(source));
        assert!(crawler.crawl_all(&options).await.is_empty());
        let pin = |name: &str, registry: &str| {
            format!("[[package]]\nname='{name}'\nversion='1.0.0'\nsource='registry+{registry}'\nchecksum='{}'\n", "1".repeat(64))
        };
        write(
            root.join("Cargo.lock"),
            format!(
                "version=4\n{}{}",
                pin("kept", "https://github.com/rust-lang/crates.io-index"),
                pin("other", "https://example.org/index")
            ),
        )
        .unwrap();
        let member = root.join("crates/app");
        create_dir_all(&member).unwrap();
        write(
            member.join("Cargo.toml"),
            "[package]\nname='app'\nversion='1.0.0'\n",
        )
        .unwrap();
        write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['crates/app']\n",
        )
        .unwrap();
        let member = CrawlerOptions {
            cwd: member,
            global: false,
            global_prefix: None,
        };
        for direct in [false, true] {
            if direct {
                write(
                    &config,
                    generated.replace("crates/crates-io", pnpm::DIRECTORY),
                )
                .unwrap();
            }
            for scope in [&options, &member] {
                let crates = crawler.crawl_all(scope).await;
                assert_eq!(crates.len(), 1);
                assert_eq!(crates[0].name, "kept");
            }
        }
        write(root.join("Cargo.lock"), "invalid").unwrap();
        assert!(crawler.crawl_all(&options).await.is_empty());
        assert!(crawler.crawl_all(&member).await.is_empty());
    }

    #[test]
    fn test_parse_dir_name_version() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("serde-1.0.200"),
            Some(("serde".to_string(), "1.0.200".to_string()))
        );
        assert_eq!(
            CargoCrawler::parse_dir_name_version("serde-json-1.0.120"),
            Some(("serde-json".to_string(), "1.0.120".to_string()))
        );
        assert_eq!(
            CargoCrawler::parse_dir_name_version("tokio-1.38.0"),
            Some(("tokio".to_string(), "1.38.0".to_string()))
        );
        assert!(CargoCrawler::parse_dir_name_version("no-version-here").is_none());
        assert!(CargoCrawler::parse_dir_name_version("noversion").is_none());
    }

    #[tokio::test]
    async fn test_find_by_purls_registry_layout() {
        let dir = tempfile::tempdir().unwrap();
        let serde_dir = dir.path().join("serde-1.0.200");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let purls = vec![
            "pkg:cargo/serde@1.0.200".to_string(),
            "pkg:cargo/tokio@1.38.0".to_string(),
        ];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:cargo/serde@1.0.200"));
        assert!(!result.contains_key("pkg:cargo/tokio@1.38.0"));
    }

    /// The patch API may name a crate by its folded name (`lazy-static`,
    /// `inflector`): it finds the crate published, and unpacked, as
    /// `lazy_static` / `Inflector`, under the purl it was asked with and
    /// with the name the crate's own `Cargo.toml` declares.
    #[tokio::test]
    async fn find_by_purls_matches_a_folded_crate_name() {
        let dir = tempfile::tempdir().unwrap();
        for (dir_name, name, version) in [
            ("lazy_static-1.4.0", "lazy_static", "1.4.0"),
            ("Inflector", "Inflector", "0.11.4"),
            ("serde-1.0.200", "serde", "1.0.200"),
        ] {
            let crate_dir = dir.path().join(dir_name);
            tokio::fs::create_dir_all(&crate_dir).await.unwrap();
            tokio::fs::write(
                crate_dir.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
            )
            .await
            .unwrap();
        }

        let purls = vec![
            "pkg:cargo/lazy-static@1.4.0".to_string(),
            "pkg:cargo/inflector@0.11.4".to_string(),
            "pkg:cargo/serde@1.0.200".to_string(),
            // Another version of a folded name is still no match.
            "pkg:cargo/lazy-static@1.5.0".to_string(),
        ];
        let result = CargoCrawler::new()
            .find_by_purls(dir.path(), &purls)
            .await
            .unwrap();

        assert_eq!(result.len(), 3, "{result:?}");
        let lazy = &result["pkg:cargo/lazy-static@1.4.0"];
        assert_eq!(lazy.name, "lazy_static");
        assert_eq!(lazy.path, dir.path().join("lazy_static-1.4.0"));
        assert_eq!(lazy.purl, "pkg:cargo/lazy-static@1.4.0");
        let inflector = &result["pkg:cargo/inflector@0.11.4"];
        assert_eq!(inflector.name, "Inflector");
        // A case-insensitive filesystem (macOS) opens `Inflector/` under the
        // purl's own spelling: either spelling names the one dir.
        assert!(inflector
            .path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("Inflector")));
        assert_eq!(inflector.path.parent(), Some(dir.path()));
        assert_eq!(result["pkg:cargo/serde@1.0.200"].name, "serde");
    }

    #[test]
    fn locked_registry_crates_match_a_folded_crate_name() {
        let locked = LockedRegistryCrates(
            [("lazy_static", "1.4.0"), ("Inflector", "0.11.4")]
                .into_iter()
                .map(|(n, v)| (fold_cargo_name(n).into_owned(), v.to_string()))
                .collect(),
        );
        assert!(locked.contains_purl("pkg:cargo/lazy-static@1.4.0"));
        assert!(locked.contains_purl("pkg:cargo/lazy_static@1.4.0"));
        assert!(locked.contains_purl("pkg:cargo/inflector@0.11.4"));
        assert!(locked.contains_purl("pkg:cargo/Inflector@0.11.4"));
        assert!(!locked.contains_purl("pkg:cargo/lazy-static@1.5.0"));
    }

    #[tokio::test]
    async fn test_find_by_purls_vendor_layout() {
        let dir = tempfile::tempdir().unwrap();
        let serde_dir = dir.path().join("serde");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let purls = vec!["pkg:cargo/serde@1.0.200".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:cargo/serde@1.0.200"));
    }

    #[tokio::test]
    async fn test_crawl_all_tempdir() {
        let dir = tempfile::tempdir().unwrap();

        // Create fake crate directories
        let serde_dir = dir.path().join("serde-1.0.200");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let tokio_dir = dir.path().join("tokio-1.38.0");
        tokio::fs::create_dir_all(&tokio_dir).await.unwrap();
        tokio::fs::write(
            tokio_dir.join("Cargo.toml"),
            "[package]\nname = \"tokio\"\nversion = \"1.38.0\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 2);

        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert!(purls.contains("pkg:cargo/serde@1.0.200"));
        assert!(purls.contains("pkg:cargo/tokio@1.38.0"));
    }

    #[tokio::test]
    async fn test_crawl_all_deduplication() {
        let dir = tempfile::tempdir().unwrap();

        // Create two directories that would resolve to the same PURL
        let dir1 = dir.path().join("serde-1.0.200");
        tokio::fs::create_dir_all(&dir1).await.unwrap();
        tokio::fs::write(
            dir1.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        // This would be found if we scan the parent twice
        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:cargo/serde@1.0.200");
    }

    #[tokio::test]
    async fn test_crawl_workspace_version_fallback() {
        let dir = tempfile::tempdir().unwrap();

        // Create a crate with workspace version — should fall back to dir name parsing
        let crate_dir = dir.path().join("my-crate-0.5.0");
        tokio::fs::create_dir_all(&crate_dir).await.unwrap();
        tokio::fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"my-crate\"\nversion.workspace = true\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:cargo/my-crate@0.5.0");
    }

    #[tokio::test]
    async fn test_vendor_layout_via_get_crate_source_paths() {
        let dir = tempfile::tempdir().unwrap();
        let vendor = dir.path().join("vendor");
        tokio::fs::create_dir_all(&vendor).await.unwrap();

        let serde_dir = vendor.join("serde");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        // A cargo-vendored project always carries a root Cargo.toml; the
        // vendor tree is only honored once we've confirmed this is a Rust
        // project.
        tokio::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\n",
        )
        .await
        .unwrap();
        wire_vendor(dir.path());

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let paths = crawler.get_crate_source_paths(&options).await.unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], vendor);
    }

    /// Regression: a `vendor/` directory in a *non-Rust* project (here a
    /// stand-in for Composer/Go, which both use `vendor/`) must NOT be
    /// claimed by the cargo crawler. Without a `Cargo.toml`/`Cargo.lock`
    /// in `cwd` the crawler is required to return no paths — otherwise it
    /// would walk an unrelated ecosystem's vendor tree as cargo sources.
    #[tokio::test]
    async fn test_vendor_dir_in_non_cargo_project_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let vendor = dir.path().join("vendor");
        // Mimic a Composer layout: vendor/<org>/<pkg>/composer.json
        let pkg = vendor.join("monolog").join("monolog");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        tokio::fs::write(pkg.join("composer.json"), "{}")
            .await
            .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let paths = crawler.get_crate_source_paths(&options).await.unwrap();
        assert!(
            paths.is_empty(),
            "non-Rust project's vendor/ must not be scanned as cargo sources, got {paths:?}"
        );
    }

    /// Inside a git checkout, a `.cargo/config.toml` above the repository
    /// root (which may replace crates.io) is never read, so a project
    /// crawl yields no source roots rather than falling through to the
    /// registry cache; a `--global` crawl is unaffected.
    #[tokio::test]
    async fn test_cargo_config_above_repo_yields_no_roots() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        tokio::fs::create_dir_all(app.join(".git")).await.unwrap();
        tokio::fs::create_dir_all(app.join("vendor")).await.unwrap();
        tokio::fs::write(app.join("Cargo.toml"), "[package]\nname = \"app\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".cargo"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".cargo").join("config.toml"),
            "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: app.clone(),
            global: false,
            global_prefix: None,
        };
        let paths = crawler.get_crate_source_paths(&options).await.unwrap();
        assert!(paths.is_empty(), "{paths:?}");

        let custom = dir.path().join("registry-src");
        tokio::fs::create_dir_all(&custom).await.unwrap();
        let global = CrawlerOptions {
            cwd: app,
            global: false,
            global_prefix: Some(custom.clone()),
        };
        let paths = crawler.get_crate_source_paths(&global).await.unwrap();
        assert_eq!(paths, vec![custom]);
    }

    /// A `Cargo.lock` alone (no `Cargo.toml`) is still a Rust project, so
    /// the vendor tree should be honored.
    #[tokio::test]
    async fn test_vendor_dir_honored_with_only_cargo_lock() {
        let dir = tempfile::tempdir().unwrap();
        let vendor = dir.path().join("vendor");
        tokio::fs::create_dir_all(&vendor).await.unwrap();
        tokio::fs::write(dir.path().join("Cargo.lock"), "version = 3\n")
            .await
            .unwrap();
        wire_vendor(dir.path());

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let paths = crawler.get_crate_source_paths(&options).await.unwrap();
        assert_eq!(paths, vec![vendor]);
    }

    /// `--global-prefix` must override the local-mode Cargo-project gate:
    /// an explicit prefix is honored regardless of whether `cwd` looks
    /// like a Rust project.
    #[tokio::test]
    async fn test_global_prefix_bypasses_cargo_project_gate() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("custom-registry");
        tokio::fs::create_dir_all(&prefix).await.unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(), // no Cargo.toml/Cargo.lock here
            global: false,
            global_prefix: Some(prefix.clone()),
        };

        let paths = crawler.get_crate_source_paths(&options).await.unwrap();
        assert_eq!(paths, vec![prefix]);
    }

    /// Dir name `"-1.0.0"` — the loop finds `i=0` (first `-` is at index 0,
    /// followed by `1`), split_idx = Some(0), name slice = empty string.
    /// The empty-name guard at the bottom of parse_dir_name_version must
    /// reject this — the function is defensive against malformed inputs
    /// even though no normal cargo registry would produce such a name.
    #[test]
    fn test_parse_dir_name_version_empty_name_guard() {
        assert_eq!(CargoCrawler::parse_dir_name_version("-1.0.0"), None);
    }

    // --- regression: table-header parsing tolerance --------------------

    /// A `[package]` header with a trailing inline comment is valid TOML.
    /// The parser must still recognize it and read name/version — a
    /// too-strict `== "[package]"` would drop the crate, and in the
    /// vendor layout (dir name carries no version) that crate would
    /// become undiscoverable.
    #[test]
    fn test_parse_cargo_toml_header_with_inline_comment() {
        let content = r#"
[package] # the main package
name = "serde"
version = "1.0.200"
"#;
        let (name, version) = package_name_version(content).unwrap();
        assert_eq!(name, "serde");
        assert_eq!(version, "1.0.200");
    }

    #[test]
    fn test_parse_cargo_toml_header_with_inner_spaces() {
        let content = "[ package ]\nname = \"tokio\"\nversion = \"1.38.0\"\n";
        let (name, version) = package_name_version(content).unwrap();
        assert_eq!(name, "tokio");
        assert_eq!(version, "1.38.0");
    }

    /// A `[package.metadata]` subtable still terminates bare-key scanning.
    #[test]
    fn test_parse_cargo_toml_stops_at_package_subtable() {
        let content = r#"
[package]
name = "foo"

[package.metadata.docs.rs]
version = "fake"
"#;
        // `version` lives under the metadata subtable, not [package].
        assert!(package_name_version(content).is_none());
    }

    // --- regression: single-quoted (literal) string values -------------

    /// TOML literal strings use single quotes and are valid in a
    /// `Cargo.toml`. The reader must read `name`/`version` from
    /// them just as it does from basic (double-quoted) strings.
    #[test]
    fn test_parse_cargo_toml_single_quoted_values() {
        let content = "[package]\nname = 'serde'\nversion = '1.0.200'\n";
        let (name, version) = package_name_version(content).unwrap();
        assert_eq!(name, "serde");
        assert_eq!(version, "1.0.200");
    }

    /// A manifest may legally mix the two string flavors.
    #[test]
    fn test_parse_cargo_toml_mixed_quote_values() {
        let content = "[package]\nname = 'tokio'\nversion = \"1.38.0\"\n";
        let (name, version) = package_name_version(content).unwrap();
        assert_eq!(name, "tokio");
        assert_eq!(version, "1.38.0");
    }

    /// A `#` inside the closing-quote pair is part of the value; a
    /// trailing comment after the literal string is ignored. (The `'`
    /// flavor must find its matching `'`, not a stray `"`.)
    #[test]
    fn test_parse_cargo_toml_single_quoted_with_comment() {
        let content = "[package]\nname = 'serde' # the lib\nversion = '1.0.200'\n";
        let (name, version) = package_name_version(content).unwrap();
        assert_eq!(name, "serde");
        assert_eq!(version, "1.0.200");
    }

    /// `version.workspace = true` must still short-circuit to `None`
    /// regardless of the quote-handling change (no quotes are involved).
    #[test]
    fn test_parse_cargo_toml_workspace_still_none_after_quote_fix() {
        let content = "[package]\nname = 'my-crate'\nversion.workspace = true\n";
        assert!(package_name_version(content).is_none());
    }

    /// End-to-end: a vendored crate whose `Cargo.toml` uses single-quoted
    /// values must still be located by `find_by_purls`. The vendor
    /// directory name (`serde`) carries no version, so the version can
    /// only come from the manifest — this is the layout where the
    /// double-quote-only bug made the crate undiscoverable.
    #[tokio::test]
    async fn test_find_by_purls_vendor_single_quoted_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let serde_dir = dir.path().join("serde");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = 'serde'\nversion = '1.0.200'\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let purls = vec!["pkg:cargo/serde@1.0.200".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:cargo/serde@1.0.200"));
        assert_eq!(result["pkg:cargo/serde@1.0.200"].version, "1.0.200");
    }

    /// End-to-end via `crawl_all`: a single-quoted registry manifest is
    /// parsed from the manifest (not just the dir name), proving the
    /// value is read rather than recovered by the dir-name fallback.
    #[tokio::test]
    async fn test_crawl_all_single_quoted_manifest() {
        let dir = tempfile::tempdir().unwrap();
        // Dir name deliberately disagrees with the manifest version so a
        // pass can only come from reading the single-quoted manifest.
        let crate_dir = dir.path().join("serde-9.9.9");
        tokio::fs::create_dir_all(&crate_dir).await.unwrap();
        tokio::fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = 'serde'\nversion = '1.0.200'\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:cargo/serde@1.0.200");
    }

    // --- regression: dir-name version splitting ------------------------

    /// A numeric pre-release segment (legal SemVer) must stay part of the
    /// version; a "last hyphen-before-digit" heuristic would split
    /// `mycrate-1.0.0-2` into (`mycrate-1.0.0`, `2`).
    #[test]
    fn test_parse_dir_name_version_numeric_prerelease() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("mycrate-1.0.0-2"),
            Some(("mycrate".to_string(), "1.0.0-2".to_string()))
        );
    }

    #[test]
    fn test_parse_dir_name_version_alpha_prerelease() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("crate-1.0.0-rc.1"),
            Some(("crate".to_string(), "1.0.0-rc.1".to_string()))
        );
    }

    #[test]
    fn test_parse_dir_name_version_build_metadata() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("wasi-0.11.0+wasi-snapshot-preview1"),
            Some((
                "wasi".to_string(),
                "0.11.0+wasi-snapshot-preview1".to_string()
            ))
        );
    }

    /// Crate name that itself ends in a hyphen-digit run (`sha-1`) must not
    /// be split inside the name when the version is dotted.
    #[test]
    fn test_parse_dir_name_version_hyphen_digit_name() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("sha-1-1.0.0"),
            Some(("sha-1".to_string(), "1.0.0".to_string()))
        );
    }

    /// Dot-less single-integer version falls back to the last
    /// hyphen-before-digit, keeping hyphenated names intact.
    #[test]
    fn test_parse_dir_name_version_dotless_fallback() {
        assert_eq!(
            CargoCrawler::parse_dir_name_version("crate-5"),
            Some(("crate".to_string(), "5".to_string()))
        );
        assert_eq!(
            CargoCrawler::parse_dir_name_version("sha-1-5"),
            Some(("sha-1".to_string(), "5".to_string()))
        );
    }

    // --- regression: header-comment tolerance end-to-end ---------------

    /// A vendored crate whose Cargo.toml header carries an inline comment
    /// must still be found by `find_by_purls`. The vendor layout has no
    /// version in the directory name, so the version can only come from
    /// parsing the manifest — exercising the header-tolerance fix.
    #[tokio::test]
    async fn test_find_by_purls_vendor_header_comment() {
        let dir = tempfile::tempdir().unwrap();
        let serde_dir = dir.path().join("serde");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package] # serde\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let purls = vec!["pkg:cargo/serde@1.0.200".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:cargo/serde@1.0.200"));
    }

    /// SECURITY regression: a tampered manifest PURL whose name or version
    /// carries a `..`/separator must NOT resolve to a directory outside the
    /// scanned crate source root. `find_by_purls` joins the PURL-derived
    /// name/version onto `src_path` (`<name>-<version>` registry dirs,
    /// bare `<name>` vendor dirs) and the resolved directory is patched IN
    /// PLACE — so an escape means an arbitrary out-of-tree write.
    /// `verify_crate_at_path` is no defense: it compares against the
    /// escaped directory's own `Cargo.toml`, which the attacker controls.
    /// Twin of the nuget/maven/go/deno/npm/ruby crawler coordinate guards.
    #[tokio::test]
    async fn test_find_by_purls_rejects_traversal_coordinate() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("registry");
        tokio::fs::create_dir_all(&src).await.unwrap();

        // An out-of-tree crate dir whose Cargo.toml matches the traversal
        // PURL's coordinates, so the only thing standing between the
        // attacker and a match is the coordinate guard.
        let escaped = root.path().join("evil");
        tokio::fs::create_dir_all(&escaped).await.unwrap();
        tokio::fs::write(
            escaped.join("Cargo.toml"),
            "[package]\nname = \"../evil\"\nversion = \"1.0.0\"\n",
        )
        .await
        .unwrap();

        let purls = vec![
            // name traversal, vendor-layout probe: registry/../evil
            "pkg:cargo/../evil@1.0.0".to_string(),
            // version traversal (joined into the registry-layout dir name)
            "pkg:cargo/pwn@../../evil".to_string(),
        ];

        let crawler = CargoCrawler::new();
        let result = crawler.find_by_purls(&src, &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "traversal PURL must not resolve to an out-of-tree directory, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_crawl_all_registry_header_comment() {
        let dir = tempfile::tempdir().unwrap();
        let serde_dir = dir.path().join("serde-1.0.200");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]   # main\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:cargo/serde@1.0.200");
    }

    /// #1135: with `HOME`, `USERPROFILE` and `CARGO_HOME` unset cargo still
    /// builds from the passwd home's `~/.cargo`, so the crawler must probe
    /// that registry instead of reporting every crate lockfile-only.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn cargo_home_without_home_env_uses_passwd_home() {
        let Some(passwd) = crate::utils::fs::passwd_home() else {
            return;
        };
        let got = {
            let _env = crate::utils::cargo_home::NoHomeEnv::set();
            CargoCrawler::cargo_home()
        };
        assert_eq!(got, Some(passwd.join(".cargo")));
    }

    // ── Project-mode registry scope (#595) ──────────────────────────────

    mod lock_scope {
        use super::*;
        use crate::crawlers::oracle_support::{mkdir, write};

        const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

        /// Points `CARGO_HOME` at a temp dir for one test, restoring it on drop.
        struct CargoHome(Option<std::ffi::OsString>);
        impl CargoHome {
            fn set(path: &Path) -> Self {
                let prev = std::env::var_os("CARGO_HOME");
                std::env::set_var("CARGO_HOME", path);
                CargoHome(prev)
            }
        }
        impl Drop for CargoHome {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => std::env::set_var("CARGO_HOME", v),
                    None => std::env::remove_var("CARGO_HOME"),
                }
            }
        }

        fn stage(src: &Path, name: &str, version: &str) {
            write(
                &src.join(format!("{name}-{version}")).join("Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
            );
        }

        fn lock(entries: &[(&str, &str, Option<&str>)]) -> String {
            let mut out = String::from("version = 3\n");
            for (name, version, source) in entries {
                out.push_str(&format!(
                    "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
                ));
                if let Some(source) = source {
                    out.push_str(&format!("source = \"{source}\"\n"));
                }
            }
            out
        }

        /// A cargo home with two index dirs; the project's own crates and
        /// crates other projects left behind are cached side by side.
        fn cache(home: &Path) -> (PathBuf, PathBuf) {
            let src = home.join("registry").join("src");
            let crates_io = src.join("index.crates.io-6f17d22bba15001f");
            let other = src.join("example.com-0123456789abcdef");
            stage(&crates_io, "serde", "1.0.200");
            stage(&crates_io, "unrelated", "0.1.0");
            stage(&crates_io, "serde", "1.0.100");
            stage(&other, "tokio", "1.38.0");
            stage(&other, "unrelated-too", "2.0.0");
            (crates_io, other)
        }

        fn local(cwd: &Path) -> CrawlerOptions {
            CrawlerOptions {
                cwd: cwd.to_path_buf(),
                global: false,
                global_prefix: None,
            }
        }

        fn purls(pkgs: &[CrawledPackage]) -> Vec<&str> {
            let mut out: Vec<&str> = pkgs.iter().map(|p| p.purl.as_str()).collect();
            out.sort_unstable();
            out
        }

        /// The fix: a locked project's crawl reports only the registry
        /// crates its `Cargo.lock` resolves, from whichever index dir holds
        /// them; path, git and unsourced entries are never looked up.
        #[tokio::test]
        #[serial_test::serial]
        async fn locked_project_crawls_only_its_locked_registry_crates() {
            let home = tempfile::tempdir().unwrap();
            let (crates_io, other) = cache(home.path());
            stage(&crates_io, "gitdep", "0.3.0");
            stage(&crates_io, "member", "0.1.0");
            let _g = CargoHome::set(home.path());

            let project = tempfile::tempdir().unwrap();
            write(
                &project.path().join("Cargo.toml"),
                "[package]\nname = \"member\"\n",
            );
            write(
                &project.path().join("Cargo.lock"),
                &lock(&[
                    ("member", "0.1.0", None),
                    ("serde", "1.0.200", Some(CRATES_IO)),
                    ("tokio", "1.38.0", Some("sparse+https://example.com/index/")),
                    ("gitdep", "0.3.0", Some("git+https://example.com/g#abc")),
                    ("missing", "9.9.9", Some(CRATES_IO)),
                ]),
            );

            let pkgs = CargoCrawler::new().crawl_all(&local(project.path())).await;
            assert_eq!(
                purls(&pkgs),
                ["pkg:cargo/serde@1.0.200", "pkg:cargo/tokio@1.38.0"]
            );
            let tokio = pkgs.iter().find(|p| p.name == "tokio").unwrap();
            assert_eq!(tokio.path, other.join("tokio-1.38.0"));
            assert_eq!(tokio.version, "1.38.0");
            assert_eq!(tokio.namespace, None);

            // `get_crate_source_paths` (agent apply, VEX) still names every
            // index dir: only the crawl is scoped.
            let mut roots = CargoCrawler::new()
                .get_crate_source_paths(&local(project.path()))
                .await
                .unwrap();
            roots.sort();
            assert_eq!(roots, vec![other, crates_io]);
        }

        /// #2577: a Cargo project that builds from the registry cache and
        /// has no lock to scope the crawl is named as such. A lock, a
        /// workspace member (its lock is the root's), a `cargo vendor`
        /// directory source, a global run and a directory that is no Cargo
        /// project are not.
        #[tokio::test]
        #[serial_test::serial]
        async fn lockless_project_is_a_root_with_no_readable_lock() {
            let home = tempfile::tempdir().unwrap();
            cache(home.path());
            let _g = CargoHome::set(home.path());
            let crawler = CargoCrawler::new();
            let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n";

            let project = tempfile::tempdir().unwrap();
            let root = project.path();
            write(&root.join("Cargo.toml"), manifest);
            let lockless = |dir: &Path| {
                let options = local(dir);
                let crawler = &crawler;
                async move { crawler.crawl_all_with_discovery(&options).await.1 }
            };
            assert_eq!(lockless(root).await, Some(LocklessCargo::NoLock));
            // The crawl such a project gets: every cached crate.
            assert_eq!(crawler.crawl_all(&local(root)).await.len(), 5);
            let global = CrawlerOptions {
                global: true,
                ..local(root)
            };
            assert_eq!(crawler.crawl_all_with_discovery(&global).await.1, None);

            // A lock that is not TOML scopes nothing either, with or
            // without a manifest beside it.
            write(&root.join("Cargo.lock"), "not = [toml");
            assert_eq!(lockless(root).await, Some(LocklessCargo::UnreadableLock));
            std::fs::remove_file(root.join("Cargo.toml")).unwrap();
            assert_eq!(lockless(root).await, Some(LocklessCargo::UnreadableLock));
            assert_eq!(crawler.crawl_all(&local(root)).await.len(), 5);
            write(&root.join("Cargo.toml"), manifest);
            // TOML without `[[package]]` keeps the empty scope of the
            // agent crawl. Hosted and vendored scans need repair guidance.
            for empty in ["", "version = 4\n"] {
                write(&root.join("Cargo.lock"), empty);
                assert_eq!(
                    lockless(root).await,
                    Some(LocklessCargo::UnreadableLock),
                    "{empty:?}"
                );
                assert!(
                    crawler.crawl_all(&local(root)).await.is_empty(),
                    "{empty:?}"
                );
            }
            write(
                &root.join("Cargo.lock"),
                &lock(&[("serde", "1.0.200", Some(CRATES_IO))]),
            );
            assert_eq!(lockless(root).await, None);
            std::fs::remove_file(root.join("Cargo.lock")).unwrap();

            #[cfg(unix)]
            {
                std::os::unix::fs::symlink("missing", root.join("Cargo.lock")).unwrap();
                assert_eq!(lockless(root).await, Some(LocklessCargo::UnreadableLock));
                std::fs::remove_file(root.join("Cargo.lock")).unwrap();
            }

            // A `cargo vendor` project builds from its directory source.
            write(
                &root.join(".cargo/config.toml"),
                "[source.crates-io]\nreplace-with = \"vendored\"\n\
                 [source.vendored]\ndirectory = \"vendor\"\n",
            );
            assert_eq!(lockless(root).await, None);
            std::fs::remove_file(root.join(".cargo/config.toml")).unwrap();
            assert_eq!(lockless(root).await, Some(LocklessCargo::NoLock));

            // A manifest that cannot be read as one (not TOML, not text)
            // still marks a Cargo project: the crawl walks the whole cache
            // for it too. It may be a workspace member, so it is not
            // called a project with no lock.
            for broken in [&b"[package\nname = \"app\"\n"[..], &[0xff, 0xfe, 0x00][..]] {
                std::fs::write(root.join("Cargo.toml"), broken).unwrap();
                assert_eq!(
                    lockless(root).await,
                    Some(LocklessCargo::UnreadableManifest),
                    "{broken:?}"
                );
                assert_eq!(crawler.crawl_all(&local(root)).await.len(), 5);
            }
            // With a lock the crawl is scoped whatever the manifest says.
            write(
                &root.join("Cargo.lock"),
                &lock(&[("serde", "1.0.200", Some(CRATES_IO))]),
            );
            assert_eq!(lockless(root).await, None);

            // With both files unreadable we cannot establish that this
            // directory is the workspace root. Repair the manifest first.
            write(&root.join("Cargo.lock"), "not = [toml");
            assert_eq!(
                lockless(root).await,
                Some(LocklessCargo::UnreadableManifest)
            );

            // A workspace member has no lock of its own by design.
            let workspace = tempfile::tempdir().unwrap();
            write(
                &workspace.path().join("Cargo.toml"),
                "[workspace]\nmembers = [\"member\"]\n",
            );
            let member = workspace.path().join("member");
            write(&member.join("Cargo.toml"), manifest);
            assert_eq!(lockless(&member).await, None);
            write(&member.join("Cargo.toml"), "[package\n");
            assert_eq!(
                lockless(&member).await,
                Some(LocklessCargo::UnreadableManifest)
            );
            assert_eq!(
                lockless(workspace.path()).await,
                Some(LocklessCargo::NoLock)
            );

            // No Cargo project at all.
            let empty = tempfile::tempdir().unwrap();
            assert_eq!(lockless(empty.path()).await, None);
        }

        /// #506: a `[replace]`d entry keeps its registry `source` in the
        /// lock, but cargo builds the replacement its `replace` key names,
        /// so the registry copy is out of scope for the crawl and for
        /// `locked_registry_crates`.
        #[tokio::test]
        #[serial_test::serial]
        async fn replaced_registry_entry_is_out_of_scope() {
            let home = tempfile::tempdir().unwrap();
            let (crates_io, _) = cache(home.path());
            stage(&crates_io, "cfg-if", "1.0.4");
            let _g = CargoHome::set(home.path());

            let project = tempfile::tempdir().unwrap();
            write(
                &project.path().join("Cargo.toml"),
                "[package]\nname = \"member\"\n",
            );
            let git = "git+https://example.com/cfg-if#abc";
            write(
                &project.path().join("Cargo.lock"),
                &format!(
                    "{}\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.4\"\n\
                     source = \"{CRATES_IO}\"\nreplace = \"cfg-if 1.0.4 ({git})\"\n\n\
                     [[package]]\nname = \"cfg-if\"\nversion = \"1.0.4\"\nsource = \"{git}\"\n",
                    lock(&[
                        ("member", "0.1.0", None),
                        ("serde", "1.0.200", Some(CRATES_IO))
                    ]),
                ),
            );

            let options = local(project.path());
            let pkgs = CargoCrawler::new().crawl_all(&options).await;
            assert_eq!(purls(&pkgs), ["pkg:cargo/serde@1.0.200"]);
            let locked = CargoCrawler::new()
                .locked_registry_crates(&options)
                .await
                .expect("a locked project's registry scope");
            assert!(locked.contains_purl("pkg:cargo/serde@1.0.200"));
            assert!(!locked.contains_purl("pkg:cargo/cfg-if@1.0.4"));
        }

        /// A cached dir whose manifest names another crate or version, or
        /// a lock coordinate that would leave the index dir, is not reported.
        #[tokio::test]
        #[serial_test::serial]
        async fn located_crate_must_declare_the_locked_identity() {
            let home = tempfile::tempdir().unwrap();
            let (crates_io, _) = cache(home.path());
            write(
                &crates_io.join("liar-1.0.0").join("Cargo.toml"),
                "[package]\nname = \"liar\"\nversion = \"2.0.0\"\n",
            );
            stage(home.path(), "escape", "1.0.0");
            let _g = CargoHome::set(home.path());

            let project = tempfile::tempdir().unwrap();
            write(
                &project.path().join("Cargo.lock"),
                &lock(&[
                    ("liar", "1.0.0", Some(CRATES_IO)),
                    ("..", "x", Some(CRATES_IO)),
                    ("../../../escape", "1.0.0", Some(CRATES_IO)),
                    ("serde", "1.0.200", Some(CRATES_IO)),
                ]),
            );

            let pkgs = CargoCrawler::new().crawl_all(&local(project.path())).await;
            assert_eq!(purls(&pkgs), ["pkg:cargo/serde@1.0.200"]);
        }

        /// Without a usable lock (none, or not TOML) the cache is walked
        /// as before; so is a `vendor/` tree and the global cache.
        #[tokio::test]
        #[serial_test::serial]
        async fn walks_without_a_lock_for_vendor_and_globally() {
            let home = tempfile::tempdir().unwrap();
            cache(home.path());
            let _g = CargoHome::set(home.path());
            let every = [
                "pkg:cargo/serde@1.0.100",
                "pkg:cargo/serde@1.0.200",
                "pkg:cargo/tokio@1.38.0",
                "pkg:cargo/unrelated-too@2.0.0",
                "pkg:cargo/unrelated@0.1.0",
            ];
            let crawler = CargoCrawler::new();

            let no_lock = tempfile::tempdir().unwrap();
            write(&no_lock.path().join("Cargo.toml"), "[workspace]\n");
            assert_eq!(
                purls(&crawler.crawl_all(&local(no_lock.path())).await),
                every
            );

            let bad_lock = tempfile::tempdir().unwrap();
            write(&bad_lock.path().join("Cargo.lock"), "[[package]\nname = ");
            assert_eq!(
                purls(&crawler.crawl_all(&local(bad_lock.path())).await),
                every
            );

            let locked = lock(&[("serde", "1.0.200", Some(CRATES_IO))]);
            let global = tempfile::tempdir().unwrap();
            write(&global.path().join("Cargo.lock"), &locked);
            let options = CrawlerOptions {
                global: true,
                ..local(global.path())
            };
            assert_eq!(purls(&crawler.crawl_all(&options).await), every);

            let vendored = tempfile::tempdir().unwrap();
            write(&vendored.path().join("Cargo.lock"), &locked);
            stage(&vendored.path().join("vendor"), "unlocked", "1.0.0");
            mkdir(&vendored.path().join("vendor").join(".hidden"));
            wire_vendor(vendored.path());
            assert_eq!(
                purls(&crawler.crawl_all(&local(vendored.path())).await),
                ["pkg:cargo/unlocked@1.0.0"]
            );
        }

        /// A lock with no registry packages resolves nothing from the cache.
        #[tokio::test]
        #[serial_test::serial]
        async fn lock_without_registry_packages_crawls_nothing() {
            let home = tempfile::tempdir().unwrap();
            cache(home.path());
            let _g = CargoHome::set(home.path());
            let project = tempfile::tempdir().unwrap();
            write(
                &project.path().join("Cargo.lock"),
                &lock(&[("member", "0.1.0", None)]),
            );
            assert!(CargoCrawler::new()
                .crawl_all(&local(project.path()))
                .await
                .is_empty());
        }

        // ── A mirror's copy of a crates.io crate (#2909) ────────────────

        const ARCHIVE: &str = "the archive crates.io publishes";
        const MIRROR: &str = "mirror.corp.example-0123456789abcdef";
        const SPARSE: &str = "index.crates.io-1949cf8c6b5b557f";

        /// A crate dir under `<home>/registry/src/<index>`, and with
        /// `archive` the archive cargo unpacked it from, in the cache.
        fn unpacked(home: &Path, index: &str, archive: Option<&str>) -> PathBuf {
            let registry = home.join("registry");
            stage(&registry.join("src").join(index), "serde", "1.0.200");
            if let Some(archive) = archive {
                let file = registry.join("cache").join(index);
                write(&file.join("serde-1.0.200.crate"), archive);
            }
            registry.join("src").join(index).join("serde-1.0.200")
        }

        fn pin_of(archive: &str) -> String {
            crate::utils::digest::sha256_hex_of(archive.as_bytes())
        }

        /// The archive a copy was unpacked from says whether it is the
        /// crates.io crate: the one the lock pins, or the one a crates.io
        /// index directory of the cache holds. An archive that says
        /// nothing counts only where the caller says so.
        #[test]
        fn a_copy_is_the_crates_io_crate_by_its_archive() {
            let home = tempfile::tempdir().unwrap();
            let home = home.path();
            let pin = pin_of(ARCHIVE);
            let other_pin = pin_of("other");
            let is_crate = |copy: &Path, crates_io: Option<&str>, unproven: bool| {
                let pins = Pins {
                    crates_io,
                    ..Pins::default()
                };
                unpacked_crates_io_archive(copy, pins, None, unproven)
            };
            let mirror = unpacked(home, MIRROR, Some(ARCHIVE));
            let private = unpacked(home, "corp.example-fedcba9876543210", Some("another crate"));
            let pruned = unpacked(home, "pruned.example-0000000000000000", None);
            for unproven in [false, true] {
                // The pin settles a copy that has its archive.
                assert!(is_crate(&mirror, Some(&pin), unproven));
                assert!(is_crate(&mirror, Some(&pin.to_uppercase()), unproven));
                assert!(!is_crate(&mirror, Some(&other_pin), unproven));
                assert!(!is_crate(&private, Some(&pin), unproven));
                // No pin (the lock moved off the release) and no crates.io
                // archive to compare with, or no archive at all: nothing is
                // said either way.
                assert_eq!(is_crate(&mirror, None, unproven), unproven);
                assert_eq!(is_crate(&private, None, unproven), unproven);
                assert_eq!(is_crate(&pruned, Some(&pin), unproven), unproven);
            }

            // With crates.io's own archive in the cache the lock is not
            // needed. A pin still settles it: crates.io never republishes
            // a release.
            let sparse = unpacked(home, SPARSE, Some(ARCHIVE));
            for unproven in [false, true] {
                assert!(is_crate(&mirror, None, unproven));
                assert!(!is_crate(&private, None, unproven));
                assert!(!is_crate(&mirror, Some(&other_pin), unproven));
            }

            // An archive that is there and cannot be read as a file says
            // nothing: the copy's own, or the only crates.io one.
            let archive_of = |copy: &Path| {
                let index = copy.parent().unwrap().file_name().unwrap();
                home.join("registry/cache")
                    .join(index)
                    .join("serde-1.0.200.crate")
            };
            std::fs::remove_file(archive_of(&sparse)).unwrap();
            mkdir(&archive_of(&sparse));
            mkdir(&archive_of(&pruned));
            for unproven in [false, true] {
                assert_eq!(is_crate(&private, None, unproven), unproven);
                assert_eq!(is_crate(&pruned, Some(&pin), unproven), unproven);
            }

            // A path that is no `registry/src/<index>/<crate>` names no
            // archive.
            let vendored = home.join("vendor").join("serde");
            assert!(!is_crate(&vendored, Some(&pin), true));

            // The archive the lock pins to another registry (a hosted
            // patch registry's patched crate) is never the crates.io
            // crate, even where an unproven copy counts.
            let hosted = unpacked(home, "patch.example-1111111111111111", Some("patched"));
            let elsewhere = [pin_of("patched")];
            for unproven in [false, true] {
                let pins = Pins {
                    crates_io: None,
                    elsewhere: &elsewhere,
                };
                assert!(!unpacked_crates_io_archive(&hosted, pins, None, unproven));
            }

            // A lock can take the release from crates.io and from another
            // registry that serves the same bytes. The crates.io pin
            // settles it then: the copy is the crate's, byte for byte.
            for unproven in [false, true] {
                let both = [pin.clone()];
                let pins = Pins {
                    crates_io: Some(&pin),
                    elsewhere: &both,
                };
                assert!(unpacked_crates_io_archive(&mirror, pins, None, unproven));
                assert!(!unpacked_crates_io_archive(&hosted, pins, None, unproven));
            }

            // With that copy's archive gone, only the lock says whose it
            // is. A lock that takes the release from another registry and
            // locks no crates.io package of it builds no mirror's copy,
            // so a copy without proof is none the build may read. Where
            // the crates.io package is locked as well, it may be.
            let trimmed = unpacked(home, "patch.example-2222222222222222", None);
            for unproven in [false, true] {
                let pins = Pins {
                    crates_io: None,
                    elsewhere: &elsewhere,
                };
                assert!(!unpacked_crates_io_archive(&trimmed, pins, None, unproven));
                let pins = Pins {
                    crates_io: Some(&pin),
                    elsewhere: &elsewhere,
                };
                assert_eq!(
                    unpacked_crates_io_archive(&trimmed, pins, None, unproven),
                    unproven
                );
            }
        }

        /// A local registry keeps its archives in its own directory, and
        /// cargo unpacks them under `-<hash>`: its source has no host.
        #[test]
        fn a_local_registry_copy_is_identified_by_the_registrys_archive() {
            let home = tempfile::tempdir().unwrap();
            let home = home.path();
            let pin = pin_of(ARCHIVE);
            let other_pin = pin_of("other");
            let local = home.join("local-registry");
            write(&local.join("serde-1.0.200.crate"), ARCHIVE);
            let copy = unpacked(home, "-340bac2c30504f9e", None);
            let proven = |copy: &Path, pinned: &str, local: Option<&Path>| {
                let pins = Pins {
                    crates_io: Some(pinned),
                    ..Pins::default()
                };
                unpacked_crates_io_archive(copy, pins, local, false)
            };
            assert!(proven(&copy, &pin, Some(&local)));
            assert!(!proven(&copy, &other_pin, Some(&local)));
            // Without the registry's directory the copy has no archive.
            assert!(!proven(&copy, &pin, None));
            // A registry with a host keeps its archives in the cache.
            let hosted = unpacked(home, "corp.example-fedcba9876543210", None);
            assert!(!proven(&hosted, &pin, Some(&local)));
        }

        /// Only a local project behind a registry or a local registry has
        /// a mirror's copies to identify, and only its crates.io packages
        /// are pinned.
        #[tokio::test]
        #[serial_test::serial]
        async fn crates_io_mirror_reads_the_project_config_and_lock() {
            let home = tempfile::tempdir().unwrap();
            let _g = CargoHome::set(home.path());
            let mirror = unpacked(home.path(), MIRROR, Some(ARCHIVE));
            let crawler = CargoCrawler::new();
            let serde = "pkg:cargo/serde@1.0.200";

            let project = tempfile::tempdir().unwrap();
            let root = project.path();
            write(&root.join("Cargo.toml"), "[workspace]\n");
            let pinned = |source: &str, archive: &str| {
                format!(
                    "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\
                     source = \"{source}\"\nchecksum = \"{}\"\n",
                    pin_of(archive)
                )
            };
            write(&root.join("Cargo.lock"), &pinned(CRATES_IO, ARCHIVE));

            // crates.io itself: a copy in another directory is another crate.
            assert!(crawler.crates_io_mirror(&local(root)).await.is_none());

            write(
                &root.join(".cargo/config.toml"),
                "[source.crates-io]\nreplace-with = \"corp\"\n\n[source.corp]\n\
                 registry = \"sparse+https://mirror.corp.example/index/\"\n",
            );
            let behind = crawler.crates_io_mirror(&local(root)).await.unwrap();
            assert!(behind.unpacked_crates_io_crate(serde, &mirror).await);
            // A copy the build may read counts until its archive says
            // otherwise, for a caller that refuses over a copy as well.
            // A link under the crate's name is nothing cargo unpacked:
            // it needs proof, for every caller.
            let unpinned = "pkg:cargo/serde@1.0.201";
            assert!(behind.unpacked_crates_io_crate(unpinned, &mirror).await);
            let index = mirror.parent().unwrap();
            assert!(behind.holds_crates_io_crate(serde, index).await);
            let bare = unpacked(home.path(), "bare.example-0000000000000000", None);
            let bare_index = bare.parent().unwrap();
            assert!(behind.holds_crates_io_crate(serde, bare_index).await);
            #[cfg(unix)]
            {
                let linked = home
                    .path()
                    .join("registry/src/linked.example-0000000000000000");
                mkdir(&linked);
                let link = linked.join("serde-1.0.200");
                std::os::unix::fs::symlink(&bare, &link).unwrap();
                assert!(!behind.unpacked_crates_io_crate(serde, &link).await);
                assert!(!behind.holds_crates_io_crate(serde, &linked).await);
                let archive = home
                    .path()
                    .join("registry/cache/linked.example-0000000000000000");
                write(&archive.join("serde-1.0.200.crate"), ARCHIVE);
                assert!(behind.unpacked_crates_io_crate(serde, &link).await);
                assert!(behind.holds_crates_io_crate(serde, &linked).await);
            }
            // A global run asks for no project: its build reads nothing,
            // and what an earlier run patched is told by the crates.io
            // archive in the cache alone.
            let global = CrawlerOptions {
                global: true,
                ..local(root)
            };
            assert!(crawler.crates_io_mirror(&global).await.is_none());
            // What an earlier run patched is asked of the lock in `--cwd`
            // even then: its pin holds for every copy of the release.
            let earlier = crawler.earlier_crates_io_mirror(&global).await;
            assert!(earlier.unpacked_crates_io_crate(serde, &mirror).await);

            // The same release locked from another registry is no pin of
            // the crates.io crate.
            write(
                &root.join("Cargo.lock"),
                &pinned("sparse+https://corp.example/index/", "another crate"),
            );
            let behind = crawler.crates_io_mirror(&local(root)).await.unwrap();
            // Under such a lock a copy with no archive does not count:
            // the build reads the pinned registry's copy, which it may be.
            assert!(!behind.unpacked_crates_io_crate(serde, &bare).await);
            assert!(!behind.holds_crates_io_crate(serde, bare_index).await);
            let earlier = crawler.earlier_crates_io_mirror(&global).await;
            assert!(!earlier.unpacked_crates_io_crate(serde, &mirror).await);

            // With crates.io's own archive in the cache, no lock is needed.
            unpacked(home.path(), SPARSE, Some(ARCHIVE));
            assert!(earlier.unpacked_crates_io_crate(serde, &mirror).await);

            // A directory source builds from no registry cache at all. A
            // copy patched before `cargo vendor` is still told by the pin.
            write(
                &root.join(".cargo/config.toml"),
                "[source.crates-io]\nreplace-with = \"v\"\n\n[source.v]\ndirectory = \"vendor\"\n",
            );
            assert!(crawler.crates_io_mirror(&local(root)).await.is_none());
            write(&root.join("Cargo.lock"), &pinned(CRATES_IO, ARCHIVE));
            let earlier = crawler.earlier_crates_io_mirror(&local(root)).await;
            assert!(earlier.unpacked_crates_io_crate(serde, &mirror).await);
        }
    }

    // ── Equivalence with the per-call async scan (oracle) ─────────────

    mod equivalence {
        use super::super::oracle::LegacyCargoCrawler;
        use super::*;
        use crate::crawlers::oracle_support::{mkdir, rows, symlink, write, PermGuard};
        use crate::test_rng::Rng;

        const NAMES: &[&str] = &["serde", "serde-json", "sha-1", "tokio", "dup", "a_b"];
        const VERSIONS: &[&str] = &["1.0.0", "1.0.0-rc.1", "0.2.3", "5", "1.0.0+build"];

        fn manifest(rng: &mut Rng, name: &str, version: &str) -> String {
            match rng.below(8) {
                0 => format!("[package]\nname = \"{name}\"\nversion.workspace = true\n"),
                1 => format!("[package]\nname = '{name}'\nversion = '{version}'\n"),
                2 => "[dependencies]\nfoo = \"1\"\n".to_string(),
                3 => format!("[ package ] # c\nname = \"{name}\"\n\n[lib]\nversion = \"9\"\n"),
                4 => format!("[package]\nversion = \"{version}\"\nname = \"other\"\n"),
                _ => format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
            }
        }

        fn tree(rng: &mut Rng, root: &Path, outside: &Path, perms: &mut PermGuard) {
            mkdir(root);
            for i in 0..rng.below(24) {
                let name = rng.pick(NAMES);
                let version = rng.pick(VERSIONS);
                let dir_name = match rng.below(4) {
                    0 => name.to_string(),
                    1 => format!(".{name}-{version}"),
                    _ => format!("{name}-{version}"),
                };
                let dir = root.join(&dir_name);
                match rng.below(14) {
                    0 => write(&dir, "not a dir"),
                    1 => {
                        let target = outside.join(format!("t{i}-{}", rng.next()));
                        if rng.chance(70) {
                            write(&target.join("Cargo.toml"), &manifest(rng, name, version));
                        }
                        symlink(&target, &dir);
                    }
                    2 => mkdir(&dir.join("Cargo.toml")),
                    3 => {
                        mkdir(&dir);
                        let _ =
                            std::fs::write(dir.join("Cargo.toml"), b"[package]\nname = \"\xff\"\n");
                    }
                    4 => {
                        write(&dir.join("Cargo.toml"), &manifest(rng, name, version));
                        perms.plan(&dir, 0o000);
                    }
                    5 => mkdir(&dir),
                    _ => write(&dir.join("Cargo.toml"), &manifest(rng, name, version)),
                }
            }
        }

        #[tokio::test]
        async fn randomized_sources_match_the_async_oracle() {
            let mut total = 0;
            for seed in 0..64u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("src");
                tree(&mut rng, &root, &tmp.path().join("outside"), &mut perms);
                perms.apply();
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let new = CargoCrawler::new().crawl_all(&options).await;
                let old = LegacyCargoCrawler::crawl_all(&options).await;
                assert_eq!(rows(&new), rows(&old), "seed {seed}");
                total += old.len();
            }
            assert!(total > 200, "vacuous fixtures: {total}");
        }

        /// Local mode: a Cargo project with a `vendor/` tree.
        #[tokio::test]
        async fn vendor_tree_matches_the_async_oracle() {
            let tmp = tempfile::tempdir().unwrap();
            let mut perms = PermGuard::default();
            let mut rng = Rng::new(7);
            write(&tmp.path().join("Cargo.toml"), "[workspace]\n");
            wire_vendor(tmp.path());
            tree(
                &mut rng,
                &tmp.path().join("vendor"),
                &tmp.path().join("outside"),
                &mut perms,
            );
            perms.apply();
            let options = CrawlerOptions {
                cwd: tmp.path().to_path_buf(),
                global: false,
                global_prefix: None,
            };
            let new = CargoCrawler::new().crawl_all(&options).await;
            let old = LegacyCargoCrawler::crawl_all(&options).await;
            assert!(!old.is_empty());
            assert_eq!(rows(&new), rows(&old));
        }
    }

    /// mkfifo(2) directly (no child process; spawning `mkfifo` flakes
    /// under heavy parallel load).
    #[cfg(unix)]
    fn make_fifo(path: &Path) {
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

    /// On timeout the open is wedged in a blocking-pool thread that the
    /// runtime waits for on shutdown; connecting a writer releases it so
    /// the test FAILS instead of hanging the whole suite.
    #[cfg(unix)]
    async fn within_deadline<F: std::future::Future>(fifo: &Path, what: &str, fut: F) -> F::Output {
        match tokio::time::timeout(std::time::Duration::from_secs(5), fut).await {
            Ok(out) => out,
            Err(_) => {
                // O_NONBLOCK: with no reader blocked on the FIFO (the
                // timeout had another cause) a blocking writer open would
                // itself hang; non-blocking it just fails with ENXIO.
                use std::os::unix::fs::OpenOptionsExt;
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(fifo);
                panic!("{what} must not block on a FIFO at {}", fifo.display());
            }
        }
    }

    /// Regression (#592): a FIFO at `vendor/<crate>/Cargo.toml` in the
    /// project tree used to wedge `crawl_all` (blocking-pool
    /// `read_crate_cargo_toml`) and `find_by_purls` (`verify_crate_at_path`)
    /// in open(2). Both now go through the FIFO-safe reader and skip the
    /// unreadable crate, exactly like any other unreadable manifest.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_crate_manifest_is_skipped_not_blocked_on() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\n",
        )
        .await
        .unwrap();
        let vendor = dir.path().join("vendor");
        let left = vendor.join("left-1.0.0");
        tokio::fs::create_dir_all(&left).await.unwrap();
        let fifo = left.join("Cargo.toml");
        make_fifo(&fifo);
        wire_vendor(dir.path());
        // A readable crate beside the FIFO proves the crawl continues.
        let serde_dir = vendor.join("serde");
        tokio::fs::create_dir_all(&serde_dir).await.unwrap();
        tokio::fs::write(
            serde_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .await
        .unwrap();

        let crawler = CargoCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let packages = within_deadline(&fifo, "crawl_all", crawler.crawl_all(&options)).await;
        let purls: Vec<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(purls, vec!["pkg:cargo/serde@1.0.200"]);

        let found = within_deadline(
            &fifo,
            "find_by_purls",
            crawler.find_by_purls(
                &vendor,
                &[
                    "pkg:cargo/left@1.0.0".to_string(),
                    "pkg:cargo/serde@1.0.200".to_string(),
                ],
            ),
        )
        .await
        .unwrap();
        assert!(!found.contains_key("pkg:cargo/left@1.0.0"));
        assert!(found.contains_key("pkg:cargo/serde@1.0.200"));
    }
}
