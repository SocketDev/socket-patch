//! When a patch made from a PyPI release may be applied to a copy conda
//! built.
//!
//! A PyPI patch records, for each file it replaces, the hash that file has
//! in the PyPI release. conda packages repackage PyPI releases, and
//! conda-forge builds most pure-Python ones from the same sources, so
//! their files are usually the release's byte for byte. Usually is not
//! always. Compared file by file with the PyPI wheels, the 51 pure-Python
//! conda packages of one real project held 45 identical builds and 6 that
//! differ somewhere (a build-generated version file in three, a recipe
//! that patches one module in `setuptools`), and every compiled package
//! differed: its extension modules are built separately for conda and
//! link conda's own libraries, and `pillow` carried a patched Python
//! source as well.
//!
//! So a copy conda built is patched only when it is the PyPI release as
//! far as this machine can tell:
//!
//! - the patch is not for a platform wheel, and the copy holds no compiled
//!   code: its `WHEEL` metadata says so, or, for an install without one,
//!   the conda package's record in `conda-meta` lists no shared library
//!   among its files (with no such record, no extension module is among
//!   the files of its top-level modules). A compiled conda package is
//!   never the PyPI wheel, whatever its Python files hash to;
//! - every file the patch replaces has the release's bytes (or the bytes a
//!   Socket patch wrote), and the patch replaces at least one file, so
//!   something shows the copy is that release.
//!
//! No flag overrides this: `--force` and `--allow-patch-conflicts` consent
//! to overwriting local changes to the distribution a patch was made for,
//! not to writing one distribution's files into another.
//!
//! A compiled conda package is not supported yet. The engine writes
//! nothing to one, and the commands treat it as skipped, not as failed
//! (see [`CondaBuild::unsupported`]): `scan` and `get` leave its patch
//! out, and `apply` passes over the copy, each with a warning.
//!
//! What is not compared: the files the patch leaves alone. Their hashes in
//! the PyPI release are not in a patch record, so a conda recipe that
//! changes another module of an otherwise identical build is not seen.
//!
//! A copy pip or uv installed into a conda prefix from PyPI is the PyPI
//! release and takes the usual rules; its `INSTALLER` says who put it
//! there.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::crawlers::pixi_env::conda_prefix_of;
use crate::crawlers::python_crawler::{
    canonicalize_pypi_name, read_egg_info_metadata, read_python_metadata,
};
use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchFileInfo;
use crate::utils::fs::{
    list_dir_entries, read_dir_entries_sync, read_regular_to_string, run_blocking,
};
use crate::utils::pep440::same_release;
use crate::utils::purl::{parse_pypi_purl, strip_purl_qualifiers};

/// The stable code every refusal starts with.
pub const REFUSAL_CODE: &str = "conda_build_not_pypi_release";

/// What a copy conda built shows about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CondaBuild {
    /// Whether the copy holds compiled code. From its `WHEEL` metadata
    /// (`Root-Is-Purelib`) when it has one; for an install without one
    /// (`.egg-info`), from whether an extension module is among its
    /// files. `None` when the copy's metadata was not found, so nothing
    /// could be read.
    pub compiled: Option<bool>,
    /// What says so, for the refusal text.
    evidence: &'static str,
}

impl CondaBuild {
    /// Why no patch is applied to this build in `site_packages`, whatever
    /// the patch: it holds compiled code, and a compiled conda package is
    /// not supported yet. `None` for a build that is, or may be, pure
    /// Python. A command reports this as a skip of the copy, with a
    /// warning, and never as a failure.
    pub fn unsupported(&self, site_packages: &Path) -> Option<String> {
        (self.compiled == Some(true)).then(|| {
            format!(
                "{REFUSAL_CODE}: conda built the copy in {} with compiled code ({}), and \
                 compiled conda packages are not supported yet, so it was skipped and is not \
                 patched",
                site_packages.display(),
                self.evidence
            )
        })
    }
}

/// The conda build behind the installed copy of `purl` in `site_packages`,
/// or `None` when the copy is not one: not a PyPI package, not in a conda
/// prefix, or installed by pip or uv (its `INSTALLER` names something
/// other than conda). Only that positive record takes a copy in a conda
/// prefix out of the rule. One with no `INSTALLER` (pip and uv always
/// write one), or whose metadata cannot be found or read at all, is taken
/// for conda's.
///
/// A release can have two metadata directories, a `.dist-info` and an
/// `.egg-info`, one of them left behind by an earlier install of the same
/// version. Nothing says which one describes the files that are there, so
/// the copy is conda's when either says so: a stale `.dist-info` that
/// names pip does not make a pip install of the build conda's `.egg-info`
/// describes. The build is then read from the directory that says so.
pub async fn conda_build(purl: &str, site_packages: &Path) -> Option<CondaBuild> {
    if Ecosystem::from_purl(purl) != Some(Ecosystem::Pypi) {
        return None;
    }
    let prefix = conda_prefix_of(site_packages)?;
    let unknown = Some(CondaBuild {
        compiled: None,
        evidence: "its metadata was not found",
    });
    let Some((name, version)) = parse_pypi_purl(strip_purl_qualifiers(purl)) else {
        return unknown;
    };
    let candidates = metadata_dirs(None, site_packages, &name, &version).await;
    if candidates.is_empty() {
        return unknown;
    }
    let mut metadata = None;
    for dir in candidates {
        let installer = read_regular_to_string(&dir.join("INSTALLER"))
            .await
            .ok()
            .map(|text| text.trim().to_ascii_lowercase());
        // No `INSTALLER` is conda's too (pip and uv always write one).
        if installer.as_deref().is_none_or(|by| by == "conda") {
            metadata = Some(dir);
            break;
        }
    }
    // Every metadata directory of the release names another installer.
    let metadata = metadata?;
    let purelib = read_regular_to_string(&metadata.join("WHEEL"))
        .await
        .ok()
        .and_then(|wheel| root_is_purelib(&wheel));
    Some(match purelib {
        Some(purelib) => CondaBuild {
            compiled: Some(!purelib),
            evidence: "its WHEEL metadata says Root-Is-Purelib: false",
        },
        // No `WHEEL` (an `.egg-info` install). The conda package's own
        // file list says what it ships; without one, the files beside the
        // metadata are looked at.
        None => match conda_record_ships_shared_library(prefix, &metadata).await {
            Some(ships) => CondaBuild {
                compiled: Some(ships),
                evidence: "its conda package ships shared libraries",
            },
            None => CondaBuild {
                compiled: Some(holds_extension_modules(site_packages, &metadata, &name).await),
                evidence: "it holds extension modules",
            },
        },
    })
}

/// Whether the conda package that owns `metadata` (a copy's `.dist-info`
/// or `.egg-info`, a directory or a file) ships a shared library, read
/// from the package's record in `prefix`'s `conda-meta`. conda, mamba and
/// pixi write one record per package they link, with the list of its
/// files, so this says which files are the package's own: a shared
/// library in a namespace package another distribution also installs into
/// is not, and one in a top-level module the metadata does not name is.
/// `None` when no record lists the copy's metadata, or none could be read.
async fn conda_record_ships_shared_library(prefix: &Path, metadata: &Path) -> Option<bool> {
    // Records list real paths from the prefix. A site-packages reached
    // through a link (conda's `lib/python3.1 -> python3.13`) is the same
    // directory, so both ends are resolved first.
    let real_prefix = tokio::fs::canonicalize(prefix)
        .await
        .unwrap_or_else(|_| prefix.to_path_buf());
    let real_metadata = tokio::fs::canonicalize(metadata)
        .await
        .unwrap_or_else(|_| metadata.to_path_buf());
    // conda writes the paths `/`-separated on every platform; a record
    // written with the platform's separator (`\`, escaped in JSON) is
    // read the same way.
    let owned: String = real_metadata
        .strip_prefix(&real_prefix)
        .ok()?
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if owned.is_empty() {
        return None;
    }
    let below = format!("{owned}/");
    let owned_escaped = owned.replace('/', "\\\\");
    for entry in list_dir_entries(&prefix.join("conda-meta")).await {
        if !entry.file_name().to_string_lossy().ends_with(".json") {
            continue;
        }
        let Ok(text) = read_regular_to_string(&entry.path()).await else {
            continue;
        };
        // Most records are another package's: skip them without parsing.
        if !text.contains(owned.as_str()) && !text.contains(owned_escaped.as_str()) {
            continue;
        }
        let Ok(record) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let files: Vec<String> = record
            .get("files")
            .and_then(|files| files.as_array())
            .map(|files| {
                files
                    .iter()
                    .filter_map(|file| file.as_str())
                    .map(|file| file.replace('\\', "/"))
                    .collect()
            })
            .unwrap_or_default();
        if files
            .iter()
            .any(|file| *file == owned || file.starts_with(&below))
        {
            return Some(files.iter().any(|file| {
                let name = file.rsplit('/').next().unwrap_or(file);
                is_shared_library(name) || is_versioned_shared_library(name)
            }));
        }
    }
    None
}

/// [`static_refusal_for`] the copy of `purl` in `site_packages`; `None`
/// when that copy is not a conda build.
pub async fn static_refusal(purl: &str, site_packages: &Path) -> Option<String> {
    let build = conda_build(purl, site_packages).await?;
    static_refusal_for(&build, purl, site_packages)
}

/// Why the patch `purl` names is not applied to the conda build `build`
/// in `site_packages`, judged without the patch's files: the copy holds
/// compiled code ([`CondaBuild::unsupported`]), or the patch is for a
/// platform wheel, or nothing shows
/// what the copy holds and the patch does not name a pure-Python wheel.
/// `None` when nothing rules the patch out yet (see [`refusal_for`] for
/// the file rule).
pub fn static_refusal_for(build: &CondaBuild, purl: &str, site_packages: &Path) -> Option<String> {
    // A compiled build takes no record, so its reason does not depend on
    // which one is asked about.
    if let Some(unsupported) = build.unsupported(site_packages) {
        return Some(unsupported);
    }
    let where_ = site_packages.display();
    let variant = Variant::of(purl);
    if let Variant::PlatformWheel(wheel) = variant {
        return Some(format!(
            "{REFUSAL_CODE}: conda built the copy in {where_}, and this patch is for the \
             platform wheel `{wheel}`, which a conda build never is, so the patch was not \
             applied to it"
        ));
    }
    match build.compiled {
        // A patch made from a pure-Python wheel says the release is pure
        // Python; a source distribution's, or a record that names no
        // artifact, does not, so the copy itself has to show it.
        None if variant != Variant::PureWheel => Some(format!(
            "{REFUSAL_CODE}: conda built the copy in {where_}, and nothing shows it is the \
             pure-Python PyPI release ({}, and the patch names no pure-Python wheel), so \
             the patch was not applied to it",
            build.evidence
        )),
        _ => None,
    }
}

/// [`static_refusal_for`], plus the one file rule that needs no hashing: a
/// patch that replaces no existing file gives nothing to compare a conda
/// build with. Whether each replaced file has the release's bytes is the
/// apply engine's own check, which for a conda build no flag relaxes (see
/// `patch::apply`).
pub fn refusal_for(
    build: &CondaBuild,
    purl: &str,
    site_packages: &Path,
    files: &HashMap<String, PatchFileInfo>,
) -> Option<String> {
    if let Some(refused) = static_refusal_for(build, purl, site_packages) {
        return Some(refused);
    }
    if files.values().all(|file| file.before_hash.is_empty()) {
        return Some(format!(
            "{REFUSAL_CODE}: conda built the copy in {}, and the patch replaces no file \
             of it, so nothing shows the copy is the PyPI release; nothing was changed",
            site_packages.display()
        ));
    }
    None
}

/// The release artifact a patch purl says it was made from.
#[derive(Debug, PartialEq, Eq)]
enum Variant<'a> {
    /// A wheel with no compiled code: ABI `none`, platform `any`.
    PureWheel,
    /// Any other wheel.
    PlatformWheel(&'a str),
    /// A source distribution (`tar-gz`), or a record keyed by the bare
    /// purl: it does not say whether the release is pure Python.
    Other,
}

impl<'a> Variant<'a> {
    fn of(purl: &'a str) -> Self {
        match crate::patch::pypi_wheel::named_wheel_is_pure(purl) {
            Some(true) => Variant::PureWheel,
            Some(false) => artifact_id(purl).map_or(Variant::Other, Variant::PlatformWheel),
            None => Variant::Other,
        }
    }
}

/// The `artifact_id` qualifier of a patch purl: the release artifact the
/// patch was made from (`py3-none-any-whl`).
fn artifact_id(purl: &str) -> Option<&str> {
    let (_, query) = purl.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("artifact_id="))
        .filter(|id| !id.is_empty())
}

/// `Root-Is-Purelib` from `WHEEL` metadata text.
fn root_is_purelib(wheel: &str) -> Option<bool> {
    wheel.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("Root-Is-Purelib")
            .then(|| value.trim().eq_ignore_ascii_case("true"))
    })
}

/// Whether a distribution with no `WHEEL` metadata, and no conda record
/// that lists its files, holds an extension
/// module: a shared library named after one of its top-level modules
/// (`_cffi_backend.cpython-313-darwin.so`), or anywhere in one of its
/// top-level packages. The top-level names are the metadata's
/// `top_level.txt`, else the distribution's own name.
async fn holds_extension_modules(site_packages: &Path, metadata: &Path, name: &str) -> bool {
    let listed = read_regular_to_string(&metadata.join("top_level.txt"))
        .await
        .unwrap_or_default();
    let mut tops: Vec<String> = listed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    if tops.is_empty() {
        tops.push(canonicalize_pypi_name(name).replace('-', "_"));
    }
    for entry in list_dir_entries(site_packages).await {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        for top in &tops {
            let module_file = file_name
                .strip_prefix(top.as_str())
                .is_some_and(|rest| rest.starts_with('.') && is_shared_library(rest));
            if module_file
                || (*file_name == **top && dir_holds_shared_library(&site_packages.join(top)).await)
            {
                return true;
            }
        }
    }
    false
}

/// `libfoo.so.1`, `libfoo.so.1.2.3`: a shared library with its version
/// after the extension.
fn is_versioned_shared_library(file_name: &str) -> bool {
    file_name.rsplit_once(".so.").is_some_and(|(_, version)| {
        !version.is_empty()
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn is_shared_library(file_name: &str) -> bool {
    [".so", ".pyd", ".dylib"]
        .iter()
        .any(|extension| file_name.ends_with(extension))
}

/// Whether a shared library is anywhere under `dir`. Symbolic links are
/// not followed. A tree too large to finish looking through counts as
/// holding one: the answer decides whether a patch is withheld.
async fn dir_holds_shared_library(dir: &Path) -> bool {
    const MOST_ENTRIES: usize = 50_000;
    let mut seen = 0;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in list_dir_entries(&dir).await {
            seen += 1;
            if seen > MOST_ENTRIES {
                return true;
            }
            let Ok(kind) = entry.file_type().await else {
                continue;
            };
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() && is_shared_library(&entry.file_name().to_string_lossy()) {
                return true;
            }
        }
    }
    false
}

/// The `.dist-info` or `.egg-info` directory of `name` at `version` in
/// `site_packages`: the `.dist-info` when the release has both (an
/// `.egg-info` an older install left beside it), whichever is listed
/// first.
pub(crate) async fn metadata_dir(
    site_packages: &Path,
    name: &str,
    version: &str,
) -> Option<PathBuf> {
    metadata_dir_in(None, site_packages, name, version).await
}

pub(crate) async fn metadata_dir_in(
    listings: Option<&mut MetadataListings>,
    site: &Path,
    name: &str,
    version: &str,
) -> Option<PathBuf> {
    metadata_dirs(listings, site, name, version)
        .await
        .into_iter()
        .next()
}

struct MetadataName {
    name: String,
    canonical: String,
    position: usize,
}

/// Only names are shared within a read-only pass. Always check the
/// distribution and version in the candidate's metadata.
#[derive(Default)]
pub(crate) struct MetadataListings(HashMap<PathBuf, Vec<MetadataName>>);

/// Names in directory order whose canonical form begins with the
/// distribution name. Only a read-only pass builds a prefix index.
async fn metadata_candidates(
    listings: Option<&mut MetadataListings>,
    site: &Path,
    wanted: &str,
) -> Vec<String> {
    if let Some(names) = listings.as_ref().and_then(|l| l.0.get(site)) {
        let start = names.partition_point(|n| n.canonical.as_str() < wanted);
        let mut matches: Vec<_> = names[start..]
            .iter()
            .take_while(|n| n.canonical.starts_with(wanted))
            .collect();
        matches.sort_unstable_by_key(|n| n.position);
        return matches.into_iter().map(|n| n.name.clone()).collect();
    }
    let root = site.to_owned();
    let wanted = wanted.to_owned();
    let reuse = listings.is_some();
    let (matches, index) = run_blocking(move || {
        let (entries, complete) = read_dir_entries_sync(&root).unwrap_or_default();
        // A failed or truncated listing only answers this probe.
        let mut index = (complete && reuse).then(Vec::new);
        let mut matches = Vec::new();
        for (position, entry) in entries.into_iter().enumerate() {
            let file = entry.file_name();
            let name = file.to_string_lossy();
            if !name.ends_with(".dist-info") && !name.ends_with(".egg-info") {
                continue;
            }
            let canonical = canonicalize_pypi_name(&name);
            if canonical.starts_with(&wanted) {
                matches.push(name.to_string());
            }
            if let Some(index) = &mut index {
                index.push(MetadataName {
                    name: name.into_owned(),
                    canonical,
                    position,
                });
            }
        }
        if let Some(index) = &mut index {
            index.sort_unstable_by(|a, b| a.canonical.cmp(&b.canonical));
        }
        (matches, index)
    })
    .await;
    if let (Some(listings), Some(index)) = (listings, index) {
        listings.0.insert(site.to_owned(), index);
    }
    matches
}

/// Every metadata directory of the release, dist-info first and in
/// listing order within each kind, even for a noncanonical spelling. The
/// release is the one the crawler finds a copy of: `version` as a
/// directory's metadata spells it or as PEP 440 equates it
/// ([`same_release`]), a directory that spells it as asked ahead of one
/// that does not.
async fn metadata_dirs(
    listings: Option<&mut MetadataListings>,
    site_packages: &Path,
    name: &str,
    version: &str,
) -> Vec<PathBuf> {
    let wanted = canonicalize_pypi_name(name);
    let (mut dist_infos, mut egg_infos) = (Vec::new(), Vec::new());
    for file_name in metadata_candidates(listings, site_packages, &wanted).await {
        let dist_info = file_name.ends_with(".dist-info");
        let dir = site_packages.join(file_name);
        let found = if dist_info {
            read_python_metadata(&dir).await
        } else {
            read_egg_info_metadata(&dir).await
        };
        let Some((found_name, found_version)) = found else {
            continue;
        };
        if canonicalize_pypi_name(&found_name) != wanted || !same_release(&found_version, version) {
            continue;
        }
        let respelled = found_version != version;
        if dist_info {
            dist_infos.push((respelled, dir));
        } else {
            egg_infos.push((respelled, dir));
        }
    }
    // Stable: listing order is kept among the directories spelled alike.
    dist_infos.sort_by_key(|(respelled, _)| *respelled);
    egg_infos.sort_by_key(|(respelled, _)| *respelled);
    dist_infos
        .into_iter()
        .chain(egg_infos)
        .map(|(_, dir)| dir)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PURE: &str = "pkg:pypi/certifi@2026.7.22?artifact_id=py3-none-any-whl";
    const PLATFORM: &str =
        "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";

    /// `<root>/lib/python3.13/site-packages` of a conda prefix at `root`.
    fn conda_site(root: &Path) -> PathBuf {
        std::fs::create_dir_all(root.join("conda-meta")).unwrap();
        let site = root.join("lib").join("python3.13").join("site-packages");
        std::fs::create_dir_all(&site).unwrap();
        site
    }

    /// A `.dist-info` for `name` at `version`, with the given `INSTALLER`
    /// and `WHEEL` purity (each left out when `None`).
    fn dist_info(
        site: &Path,
        name: &str,
        version: &str,
        installer: Option<&str>,
        purelib: Option<bool>,
    ) {
        let dir = site.join(format!("{name}-{version}.dist-info"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("METADATA"),
            format!("Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"),
        )
        .unwrap();
        if let Some(installer) = installer {
            std::fs::write(dir.join("INSTALLER"), format!("{installer}\n")).unwrap();
        }
        if let Some(purelib) = purelib {
            std::fs::write(
                dir.join("WHEEL"),
                format!("Wheel-Version: 1.0\nRoot-Is-Purelib: {purelib}\nTag: x\n"),
            )
            .unwrap();
        }
    }

    /// An `.egg-info` install of `name` at `version` (no `INSTALLER`, no
    /// `WHEEL`), as conda-forge's setuptools is, with its top-level names.
    fn egg_info(site: &Path, name: &str, version: &str, top_level: &str) {
        let dir = site.join(format!("{name}-{version}-py3.13.egg-info"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("PKG-INFO"),
            format!("Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"),
        )
        .unwrap();
        std::fs::write(dir.join("top_level.txt"), top_level).unwrap();
    }

    fn replaces(file: &str) -> HashMap<String, PatchFileInfo> {
        HashMap::from([(
            file.to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: "a".repeat(64),
                mode: None,
            },
        )])
    }

    async fn compiled(purl: &str, site: &Path) -> Option<Option<bool>> {
        conda_build(purl, site).await.map(|build| build.compiled)
    }

    #[tokio::test]
    async fn reuse_only_complete_listings_and_read_matching_metadata_each_time() {
        let tmp = tempfile::tempdir().unwrap();
        let site = tmp.path().join("site-packages");
        let mut listings = MetadataListings::default();
        assert_eq!(
            metadata_dir_in(Some(&mut listings), &site, "a-b", "1").await,
            None
        );
        assert!(listings.0.is_empty());

        dist_info(&site, "A._B", "1", None, None);
        dist_info(&site, "a-b-extra", "1", None, None);
        dist_info(&site, "a-b", "2", None, None);
        dist_info(&site, "other", "3", None, None);
        let dir = site.join("A._B-1.dist-info");
        assert_eq!(
            metadata_dir_in(Some(&mut listings), &site, "a-b", "1").await,
            Some(dir.clone())
        );
        assert_eq!(listings.0.len(), 1);
        assert_eq!(
            metadata_dir_in(Some(&mut listings), &site, "other", "3").await,
            Some(site.join("other-3.dist-info"))
        );
        assert_eq!(listings.0.len(), 1);
        std::fs::write(dir.join("METADATA"), "Name: A_B\nVersion: 3\n").unwrap();
        assert_eq!(
            metadata_dir_in(Some(&mut listings), &site, "a-b", "1").await,
            None
        );
        assert_eq!(
            metadata_dir_in(Some(&mut listings), &site, "a-b", "3").await,
            Some(dir)
        );
    }

    #[tokio::test]
    async fn a_prefix_lookup_keeps_listing_order_within_each_kind() {
        let tmp = tempfile::tempdir().unwrap();
        let site = tmp.path();
        let mut names = Vec::new();
        for (position, name) in ["abc.egg-info", "abc-z.dist-info", "abc-a.dist-info"]
            .into_iter()
            .enumerate()
        {
            let dir = site.join(name);
            std::fs::create_dir(&dir).unwrap();
            let info = if position == 0 {
                "PKG-INFO"
            } else {
                "METADATA"
            };
            std::fs::write(dir.join(info), "Name: abc\nVersion: 1\n").unwrap();
            names.push(MetadataName {
                canonical: canonicalize_pypi_name(name),
                name: name.into(),
                position,
            });
        }
        names.sort_unstable_by(|a, b| a.canonical.cmp(&b.canonical));
        let mut listings = MetadataListings(HashMap::from([(site.to_owned(), names)]));
        assert_eq!(
            metadata_dirs(Some(&mut listings), site, "abc", "1").await,
            ["abc-z.dist-info", "abc-a.dist-info", "abc.egg-info"].map(|n| site.join(n))
        );
    }

    /// A release with a `.dist-info` and an `.egg-info` an older install
    /// left beside it is read by its `.dist-info`, whichever the directory
    /// lists first: its `INSTALLER`, `WHEEL` and `RECORD` are the ones the
    /// installer keeps. An `.egg-info` on its own is still found.
    #[tokio::test]
    async fn the_dist_info_of_a_release_is_preferred_to_its_egg_info() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        // Several names, so that one is listed before the `.dist-info` on
        // any filesystem.
        for python in ["3.8", "3.9", "3.10", "3.11", "3.12", "3.14"] {
            let dir = site.join(format!("demo-1.0-py{python}.egg-info"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("PKG-INFO"), "Name: demo\nVersion: 1.0\n").unwrap();
        }
        egg_info(&site, "demo", "1.0", "demo\n");
        egg_info(&site, "legacy", "2.0", "legacy\n");
        dist_info(&site, "demo", "1.0", Some("pip"), Some(true));

        assert_eq!(
            metadata_dir(&site, "demo", "1.0").await,
            Some(site.join("demo-1.0.dist-info"))
        );
        assert_eq!(
            metadata_dir(&site, "legacy", "2.0").await,
            Some(site.join("legacy-2.0-py3.13.egg-info"))
        );
        assert_eq!(metadata_dir(&site, "demo", "2.0").await, None);
    }

    /// The metadata directory is the one of the copy the crawler finds:
    /// a build spells a release its own way (`Version: 2015.4.28` for the
    /// registry's `2015.04.28`), and the record names it as the registry
    /// does (#2899). A directory that spells the version as asked comes
    /// first; a local build is not its public release.
    #[tokio::test]
    async fn a_metadata_directory_is_found_under_another_spelling_of_its_release() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "certifi", "2015.4.28", Some("uv"), Some(true));
        let built = site.join("certifi-2015.4.28.dist-info");
        for asked in ["2015.4.28", "2015.04.28", "2015.4.28.0"] {
            assert_eq!(
                metadata_dir(&site, "certifi", asked).await,
                Some(built.clone()),
                "{asked}"
            );
        }
        assert_eq!(metadata_dir(&site, "certifi", "2015.4.29").await, None);
        assert_eq!(
            metadata_dir(&site, "certifi", "2015.4.28+local").await,
            None
        );
        // The copy is uv's, read from the directory that was found.
        assert_eq!(
            conda_build("pkg:pypi/certifi@2015.04.28", &site).await,
            None
        );

        dist_info(&site, "certifi", "2015.04.28", Some("uv"), Some(true));
        egg_info(&site, "certifi", "2015.04.28", "certifi\n");
        let as_asked = site.join("certifi-2015.04.28.dist-info");
        assert_eq!(
            metadata_dirs(None, &site, "certifi", "2015.04.28").await,
            [
                as_asked.clone(),
                built.clone(),
                site.join("certifi-2015.04.28-py3.13.egg-info")
            ]
        );
        assert_eq!(
            metadata_dir(&site, "certifi", "2015.4.28").await,
            Some(built)
        );
    }

    /// A release with two metadata directories is conda's when either
    /// says so. A `.dist-info` an earlier `pip install` of the same
    /// version left behind names pip; the `.egg-info` beside it has no
    /// `INSTALLER`, which is conda's, and so is the build it describes
    /// (here a compiled one, which takes no patch). The `.dist-info` stays
    /// the directory the release is read by.
    #[tokio::test]
    async fn a_release_with_two_metadata_directories_is_condas_when_either_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        let purl = "pkg:pypi/pysam@0.24.0?artifact_id=py3-none-any-whl";
        egg_info(&site, "pysam", "0.24.0", "pysam\n");
        std::fs::create_dir_all(site.join("pysam")).unwrap();
        std::fs::write(
            site.join("pysam").join("libchtslib.cpython-313-darwin.so"),
            "",
        )
        .unwrap();
        dist_info(&site, "pysam", "0.24.0", Some("pip"), Some(true));

        assert_eq!(
            metadata_dir(&site, "pysam", "0.24.0").await,
            Some(site.join("pysam-0.24.0.dist-info"))
        );
        assert_eq!(compiled(purl, &site).await, Some(Some(true)));
        let refused = static_refusal(purl, &site).await.expect("conda's build");
        assert!(refused.contains("it holds extension modules"), "{refused}");

        // conda's own `.dist-info` beside the `.egg-info`: the build is
        // read from the `.dist-info`, the first that says conda.
        dist_info(&site, "pysam", "0.24.0", Some("conda"), Some(true));
        assert_eq!(compiled(purl, &site).await, Some(Some(false)));

        // Both name another installer: not conda's.
        dist_info(&site, "pysam", "0.24.0", Some("pip"), Some(true));
        std::fs::write(
            site.join("pysam-0.24.0-py3.13.egg-info").join("INSTALLER"),
            "uv\n",
        )
        .unwrap();
        assert_eq!(conda_build(purl, &site).await, None);
    }

    /// A compiled conda build is the copy a command skips with the conda
    /// refusal as its warning. A record that also adds a file under the
    /// wheel's `.dist-info`, which a conda build described by an
    /// `.egg-info` does not have, is refused for the same reason and not
    /// as a missing file, which would fail the run.
    #[tokio::test]
    async fn a_compiled_conda_build_is_refused_as_condas_before_its_metadata_directory_is_asked() {
        use crate::patch::apply::{
            apply_package_patch, ApplyFailureCause, MismatchPolicy, PatchSources,
        };
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        let purl = "pkg:pypi/pysam@0.24.0?artifact_id=py3-none-any-whl";
        egg_info(&site, "pysam", "0.24.0", "pysam\n");
        std::fs::create_dir_all(site.join("pysam")).unwrap();
        std::fs::write(
            site.join("pysam").join("libchtslib.cpython-313-darwin.so"),
            "",
        )
        .unwrap();
        assert_eq!(compiled(purl, &site).await, Some(Some(true)));

        let mut files = replaces("pysam/__init__.py");
        files.insert(
            "pysam-0.24.0.dist-info/NOTICE".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "a".repeat(64),
                mode: None,
            },
        );
        let result = apply_package_patch(
            crate::utils::repo_root::ReadScope::Workspace,
            purl,
            &site,
            &files,
            &PatchSources::blobs_only(tmp.path()),
            false,
            MismatchPolicy::Warn,
        )
        .await;
        assert_eq!(
            result.failure_cause(),
            Some(ApplyFailureCause::CondaBuild),
            "{:?}",
            result.error
        );
        assert!(!site.join("pysam-0.24.0.dist-info").exists());
    }

    #[tokio::test]
    async fn a_pure_python_conda_build_takes_a_pure_python_patch() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "certifi", "2026.7.22", Some("conda"), Some(true));
        assert_eq!(compiled(PURE, &site).await, Some(Some(false)));
        assert_eq!(static_refusal(PURE, &site).await, None);
        let build = conda_build(PURE, &site).await.unwrap();
        assert_eq!(
            refusal_for(&build, PURE, &site, &replaces("certifi/cacert.pem")),
            None
        );
    }

    /// A manifest can hold the source distribution's record beside the
    /// wheel's, and one keyed by the bare purl: neither says the release is
    /// pure Python, so the copy's own metadata decides, and a pure-Python
    /// conda build takes them like the wheel's.
    #[tokio::test]
    async fn a_pure_python_conda_build_takes_an_sdist_or_unnamed_record() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "certifi", "2026.7.22", Some("conda"), Some(true));
        for purl in [
            "pkg:pypi/certifi@2026.7.22?artifact_id=tar-gz",
            "pkg:pypi/certifi@2026.7.22",
        ] {
            assert_eq!(static_refusal(purl, &site).await, None, "{purl}");
        }
    }

    /// A compiled conda package is never the PyPI wheel, and is not
    /// supported yet: it takes no record, a platform wheel's or any
    /// other, and the reason is the copy's, the same for each.
    #[tokio::test]
    async fn a_compiled_conda_build_takes_no_pypi_patch() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "pillow", "12.3.0", Some("conda"), Some(false));
        let build = conda_build(PLATFORM, &site).await.expect("a conda build");
        let unsupported = build.unsupported(&site).expect("not supported");
        assert!(
            unsupported.starts_with(REFUSAL_CODE)
                && unsupported.contains("Root-Is-Purelib: false")
                && unsupported.contains("compiled conda packages are not supported yet"),
            "{unsupported}"
        );
        for purl in [
            PLATFORM,
            "pkg:pypi/pillow@12.3.0?artifact_id=py3-none-any-whl",
            "pkg:pypi/pillow@12.3.0?artifact_id=tar-gz",
            "pkg:pypi/pillow@12.3.0",
            // The names match however the purl or the directory spells them.
            "pkg:pypi/Pillow@12.3.0?artifact_id=py3-none-any-whl",
        ] {
            assert_eq!(
                static_refusal(purl, &site).await.as_deref(),
                Some(unsupported.as_str()),
                "{purl}"
            );
        }
    }

    /// Nothing is written to a copy conda built to clear a write bit: its
    /// permission bits are conda's, so it takes a record without its
    /// modes. A compiled build whose files hold the record's content is
    /// reported as patched and left exactly as it is, group- and
    /// world-writable files included, and one that does not hold it is
    /// refused as before.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_conda_build_is_never_written_to_for_a_file_mode() {
        use crate::manifest::schema::FileMode;
        use crate::patch::apply::{apply_package_patch, MismatchPolicy, PatchSources};
        use crate::utils::repo_root::ReadScope;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "pillow", "12.3.0", Some("conda"), Some(false));
        let blobs = tempfile::tempdir().unwrap();
        let file = site.join("PIL").join("Image.py");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"image").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        let held = crate::hash::git_sha256::compute_git_sha256_from_bytes(b"image");
        let entry = |before: &str, after: &str| {
            HashMap::from([(
                "PIL/Image.py".to_string(),
                PatchFileInfo {
                    before_hash: before.to_string(),
                    after_hash: after.to_string(),
                    mode: FileMode::parse("0644"),
                },
            )])
        };
        let untouched = || {
            assert_eq!(std::fs::read(&file).unwrap(), b"image");
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o666
            );
            assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
        };

        // The fix is the permissions alone: the content is the record's.
        let permissions_only = entry(&held, &held);
        let result = apply_package_patch(
            ReadScope::Workspace,
            PLATFORM,
            &site,
            &permissions_only,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(result.success, "{:?}", result.error);
        assert!(
            result.files_patched.is_empty(),
            "{:?}",
            result.files_patched
        );
        untouched();

        // A content change is still refused for a compiled build.
        let changes_content = entry(&held, &"a".repeat(64));
        let result = apply_package_patch(
            ReadScope::Workspace,
            PLATFORM,
            &site,
            &changes_content,
            &PatchSources::blobs_only(blobs.path()),
            false,
            MismatchPolicy::Strict,
        )
        .await;
        assert!(!result.success);
        assert!(
            result.error.as_deref().unwrap_or("").contains(REFUSAL_CODE),
            "{:?}",
            result.error
        );
        untouched();
    }

    /// A pure-Python conda build is supported. A platform wheel's record
    /// is still not its distribution, and the refusal names the wheel.
    #[tokio::test]
    async fn a_pure_python_conda_build_is_supported_and_takes_no_platform_wheel_record() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "certifi", "2026.7.22", Some("conda"), Some(true));
        let build = conda_build(PURE, &site).await.expect("a conda build");
        assert_eq!(build.unsupported(&site), None);
        let platform =
            "pkg:pypi/certifi@2026.7.22?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
        let refused = static_refusal(platform, &site).await.expect("refused");
        assert!(
            refused.starts_with(REFUSAL_CODE)
                && refused.contains("cp313-cp313-manylinux")
                && !refused.contains("not supported yet"),
            "{refused}"
        );
    }

    /// The `conda-meta` record of a conda package: its files, as paths
    /// from the prefix.
    fn conda_record(prefix: &Path, name: &str, files: &[&str]) {
        std::fs::write(
            prefix.join("conda-meta").join(format!("{name}.json")),
            serde_json::json!({ "name": name, "files": files }).to_string(),
        )
        .unwrap();
    }

    /// An install with no `WHEEL` is judged by the conda package's own
    /// file list when the prefix has one: a shared library another
    /// distribution put into a shared namespace package is not this
    /// package's, and one in a module the metadata does not name is.
    #[tokio::test]
    async fn an_egg_info_conda_build_is_judged_by_its_conda_record() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        let sp = "lib/python3.13/site-packages";

        // Pure Python, in a namespace package (`google`) that also holds
        // another distribution's extension module.
        egg_info(&site, "googleapis-common-protos", "1.70.0", "google\n");
        std::fs::create_dir_all(site.join("google").join("api")).unwrap();
        std::fs::create_dir_all(site.join("google").join("_upb")).unwrap();
        std::fs::write(site.join("google").join("api").join("annotations.py"), "").unwrap();
        std::fs::write(
            site.join("google").join("_upb").join("_message.abi3.so"),
            "",
        )
        .unwrap();
        let protos = "pkg:pypi/googleapis-common-protos@1.70.0";
        // With no record the files of its top-level names are all there
        // is to go by, and they hold a shared library.
        assert_eq!(compiled(protos, &site).await, Some(Some(true)));
        conda_record(
            tmp.path(),
            "googleapis-common-protos-1.70.0-pyhd8ed1ab_0",
            &[
                &format!("{sp}/google/api/annotations.py"),
                &format!("{sp}/googleapis-common-protos-1.70.0-py3.13.egg-info/PKG-INFO"),
            ],
        );
        // Another package's record, which lists the extension module.
        conda_record(
            tmp.path(),
            "protobuf-6.31.1-py313h_0",
            &[
                &format!("{sp}/google/_upb/_message.abi3.so"),
                &format!("{sp}/protobuf-6.31.1.dist-info/METADATA"),
            ],
        );
        assert_eq!(compiled(protos, &site).await, Some(Some(false)));
        assert_eq!(static_refusal(protos, &site).await, None);

        // Compiled, with no `top_level.txt` and an import name that is not
        // the distribution's: only the record says the library is its own.
        let flat = site.join("PyYAML-6.0.2-py3.13.egg-info");
        std::fs::write(
            &flat,
            "Metadata-Version: 1.1\nName: PyYAML\nVersion: 6.0.2\n",
        )
        .unwrap();
        std::fs::create_dir_all(site.join("yaml")).unwrap();
        std::fs::write(site.join("yaml").join("__init__.py"), "").unwrap();
        std::fs::write(site.join("_yaml.cpython-313-darwin.so"), "").unwrap();
        let yaml = "pkg:pypi/pyyaml@6.0.2";
        assert_eq!(compiled(yaml, &site).await, Some(Some(false)));
        conda_record(
            tmp.path(),
            "pyyaml-6.0.2-py313h_0",
            &[
                &format!("{sp}/PyYAML-6.0.2-py3.13.egg-info"),
                &format!("{sp}/_yaml.cpython-313-darwin.so"),
                &format!("{sp}/yaml/__init__.py"),
            ],
        );
        assert_eq!(compiled(yaml, &site).await, Some(Some(true)));
        let unsupported = static_refusal(yaml, &site).await.expect("not supported");
        assert!(
            unsupported.contains("its conda package ships shared libraries")
                && unsupported.contains("not supported yet"),
            "{unsupported}"
        );

        // A record written with the platform's separator reads the same.
        egg_info(&site, "six", "1.17.0", "six\n");
        std::fs::write(site.join("six.py"), "").unwrap();
        std::fs::write(site.join("six.cpython-313-darwin.so"), "").unwrap();
        assert_eq!(
            compiled("pkg:pypi/six@1.17.0", &site).await,
            Some(Some(true))
        );
        conda_record(
            tmp.path(),
            "six-1.17.0-pyhd8ed1ab_0",
            &[
                "lib\\python3.13\\site-packages\\six-1.17.0-py3.13.egg-info\\PKG-INFO",
                "lib\\python3.13\\site-packages\\six.py",
            ],
        );
        assert_eq!(
            compiled("pkg:pypi/six@1.17.0", &site).await,
            Some(Some(false))
        );

        // A file whose name only contains `.so.` is not a library.
        egg_info(&site, "docopt", "0.6.2", "docopt\n");
        std::fs::write(site.join("docopt.py"), "").unwrap();
        conda_record(
            tmp.path(),
            "docopt-0.6.2-pyhd8ed1ab_2",
            &[
                &format!("{sp}/docopt-0.6.2-py3.13.egg-info/PKG-INFO"),
                "share/doc/docopt/libfoo.so.1.md",
                "share/doc/docopt/notes.so.txt",
            ],
        );
        assert_eq!(
            compiled("pkg:pypi/docopt@0.6.2", &site).await,
            Some(Some(false))
        );

        // A versioned library counts; an unreadable record is passed over.
        egg_info(&site, "munkres", "1.1.4", "munkres\n");
        std::fs::write(site.join("munkres.py"), "").unwrap();
        std::fs::write(
            tmp.path().join("conda-meta").join("broken.json"),
            "{ munkres",
        )
        .unwrap();
        conda_record(
            tmp.path(),
            "munkres-1.1.4-py313_0",
            &[
                &format!("{sp}/munkres-1.1.4-py3.13.egg-info/PKG-INFO"),
                "lib/libmunkres.so.1",
            ],
        );
        assert_eq!(
            compiled("pkg:pypi/munkres@1.1.4", &site).await,
            Some(Some(true))
        );

        // conda's Python ships `lib/python3.1 -> python3.13`: the same
        // site-packages under another spelling reads the same records.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("python3.13", tmp.path().join("lib").join("python3.1"))
                .unwrap();
            let alias = tmp
                .path()
                .join("lib")
                .join("python3.1")
                .join("site-packages");
            assert_eq!(compiled(protos, &alias).await, Some(Some(false)));
            assert_eq!(compiled(yaml, &alias).await, Some(Some(true)));
        }
    }

    /// conda-forge's setuptools is an `.egg-info` install: no `INSTALLER`,
    /// no `WHEEL`. What it holds is read from its files: with no extension
    /// module among them it is pure Python and takes any record of the
    /// release; with one it is compiled and takes none.
    #[tokio::test]
    async fn an_egg_info_conda_build_is_judged_by_the_files_it_holds() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        egg_info(
            &site,
            "setuptools",
            "80.10.2",
            "setuptools\npkg_resources\n",
        );
        std::fs::create_dir_all(site.join("setuptools").join("_vendor")).unwrap();
        std::fs::write(site.join("setuptools").join("wheel.py"), "").unwrap();
        // A Windows launcher is not an extension module.
        std::fs::write(site.join("setuptools").join("cli-64.exe"), "").unwrap();
        for purl in [
            "pkg:pypi/setuptools@80.10.2?artifact_id=py3-none-any-whl",
            "pkg:pypi/setuptools@80.10.2?artifact_id=tar-gz",
            "pkg:pypi/setuptools@80.10.2",
        ] {
            assert_eq!(compiled(purl, &site).await, Some(Some(false)), "{purl}");
            assert_eq!(static_refusal(purl, &site).await, None, "{purl}");
        }

        // An extension module in a package, or as a top-level module.
        egg_info(&site, "pysam", "0.24.0", "pysam\n");
        std::fs::create_dir_all(site.join("pysam")).unwrap();
        std::fs::write(
            site.join("pysam").join("libchtslib.cpython-313-darwin.so"),
            "",
        )
        .unwrap();
        egg_info(&site, "cffi", "2.0.0", "_cffi_backend\ncffi\n");
        std::fs::write(site.join("_cffi_backend.cpython-313-darwin.so"), "").unwrap();
        for purl in [
            "pkg:pypi/pysam@0.24.0?artifact_id=py3-none-any-whl",
            "pkg:pypi/cffi@2.0.0?artifact_id=tar-gz",
        ] {
            assert_eq!(compiled(purl, &site).await, Some(Some(true)), "{purl}");
            let refused = static_refusal(purl, &site).await.expect(purl);
            assert!(refused.contains("it holds extension modules"), "{refused}");
        }
    }

    /// A patch that only adds files gives nothing to compare the conda
    /// build with.
    #[tokio::test]
    async fn a_patch_that_replaces_no_file_is_not_applied_to_a_conda_build() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "certifi", "2026.7.22", Some("conda"), Some(true));
        let added = HashMap::from([(
            "certifi/new.py".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "a".repeat(64),
                mode: None,
            },
        )]);
        let build = conda_build(PURE, &site).await.unwrap();
        let refused = refusal_for(&build, PURE, &site, &added).expect("refused");
        assert!(refused.contains("replaces no file"), "{refused}");
    }

    /// pip and uv install the PyPI wheel itself into a conda prefix, a venv
    /// is not a conda prefix, and another ecosystem's package is not this
    /// rule's: each takes the usual rules, compiled or not.
    #[tokio::test]
    async fn copies_conda_did_not_build_are_not_judged() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(&tmp.path().join("env"));
        for installer in ["pip", "uv", "uv-pixi"] {
            dist_info(&site, "pillow", "12.3.0", Some(installer), Some(false));
            assert_eq!(conda_build(PLATFORM, &site).await, None, "{installer}");
            assert_eq!(static_refusal(PLATFORM, &site).await, None, "{installer}");
        }

        let venv = tmp
            .path()
            .join(".venv")
            .join("lib")
            .join("python3.13")
            .join("site-packages");
        std::fs::create_dir_all(&venv).unwrap();
        dist_info(&venv, "pillow", "12.3.0", None, Some(false));
        assert_eq!(static_refusal(PLATFORM, &venv).await, None);

        // Another ecosystem's package is not this rule's.
        assert_eq!(conda_build("pkg:gem/pillow@12.3.0", &site).await, None);
    }

    /// Only an `INSTALLER` naming pip or uv takes a copy in a conda prefix
    /// out of the rule. A copy whose metadata is not found there (another
    /// version's, or none) cannot show who installed it or what it holds:
    /// it is judged as a conda build, and takes only a patch that names a
    /// pure-Python wheel, which then goes on to the file check.
    #[tokio::test]
    async fn a_copy_whose_metadata_is_not_found_is_judged_as_a_conda_build() {
        let tmp = tempfile::tempdir().unwrap();
        let site = conda_site(tmp.path());
        dist_info(&site, "pillow", "12.3.0", Some("pip"), Some(false));
        let other_version =
            "pkg:pypi/pillow@12.2.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
        assert_eq!(compiled(other_version, &site).await, Some(None));
        assert!(static_refusal(other_version, &site).await.is_some());
        let absent = "pkg:pypi/numpy@2.4.4?artifact_id=py3-none-any-whl";
        assert_eq!(compiled(absent, &site).await, Some(None));
        assert_eq!(static_refusal(absent, &site).await, None);
        for purl in [
            "pkg:pypi/numpy@2.4.4",
            "pkg:pypi/numpy@2.4.4?artifact_id=tar-gz",
        ] {
            let refused = static_refusal(purl, &site).await.expect(purl);
            assert!(refused.contains("its metadata was not found"), "{refused}");
        }
    }

    #[test]
    fn the_artifact_id_names_the_artifact_the_patch_was_made_from() {
        assert_eq!(artifact_id(PURE), Some("py3-none-any-whl"));
        assert_eq!(
            artifact_id("pkg:pypi/a@1?x=y&artifact_id=py2-py3-none-any-whl#sub"),
            Some("py2-py3-none-any-whl")
        );
        assert_eq!(artifact_id("pkg:pypi/a@1"), None);
        assert_eq!(artifact_id("pkg:pypi/a@1?artifact_id="), None);
        assert_eq!(Variant::of(PURE), Variant::PureWheel);
        assert_eq!(
            Variant::of("pkg:pypi/a@1?artifact_id=py2-py3-none-any-whl"),
            Variant::PureWheel
        );
        assert_eq!(
            Variant::of(PLATFORM),
            Variant::PlatformWheel("cp313-cp313-manylinux_2_28_x86_64-whl")
        );
        assert_eq!(
            Variant::of("pkg:pypi/a@1?artifact_id=cp39-abi3-any-whl"),
            Variant::PlatformWheel("cp39-abi3-any-whl")
        );
        assert_eq!(
            Variant::of(
                "pkg:pypi/certifi@2026.7.22?artifact_id=certifi-2026.7.22-py3-none-any.whl"
            ),
            Variant::PureWheel
        );
        assert_eq!(
            Variant::of(
                "pkg:pypi/orjson@3.13.0?artifact_id=orjson-3.13.0-cp312-cp312-manylinux_2_17_x86_64.whl"
            ),
            Variant::PlatformWheel("orjson-3.13.0-cp312-cp312-manylinux_2_17_x86_64.whl")
        );
        assert_eq!(
            Variant::of("pkg:pypi/a@1?artifact_id=tar-gz"),
            Variant::Other
        );
        assert_eq!(Variant::of("pkg:pypi/a@1"), Variant::Other);
        assert_eq!(root_is_purelib("Root-Is-Purelib: true\n"), Some(true));
        assert_eq!(root_is_purelib("root-is-purelib:FALSE\n"), Some(false));
        assert_eq!(root_is_purelib("Tag: py3-none-any\n"), None);
    }
}
