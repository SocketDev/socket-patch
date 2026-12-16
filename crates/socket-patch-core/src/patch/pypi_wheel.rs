//! Which artifact of a PyPI release an installed copy came from.
//!
//! A PyPI release is several artifacts: wheels, one for every platform or
//! one per platform, and a source distribution. A patch is made from one
//! artifact, and the purl of its record names that artifact in the
//! `artifact_id` qualifier. A release with several patched artifacts has
//! one record for each. A wheel's id is spelled in one of these ways, and
//! every reader of it goes through one parser so they agree:
//!
//! - the end of the file name after the version, with dots as dashes
//!   (`py3-none-any-whl`, `cp313-cp313-manylinux_2_28_x86_64-whl`);
//! - the same with the underscores of a tag as dashes too
//!   (`cp313-cp313-manylinux-2-28-x86-64-whl`);
//! - the whole file name (`pillow-12.3.0-cp313-cp313-manylinux_2_28_x86_64.whl`),
//!   or the whole file name with its dots and underscores as dashes.
//!
//! An sdist's id is `tar-gz` or its file name.
//!
//! A record is matched to an installed copy by one file it replaces
//! ([`select_installed_variants`](crate::patch::apply::select_installed_variants)).
//! One file does not tell the artifacts of a PyPI release apart:
//!
//! - a wheel and the sdist of one release hold the same modules. A record
//!   made from the sdist can list files the wheel's install holds under
//!   another path of the sdist (a `src/` layout), or files only the sdist
//!   has (`setup.py`), so it matches a wheel's install by its first file,
//!   or by having no file to ask, and then cannot be applied to it;
//! - the platform wheels of one release share their Python files byte for
//!   byte and differ in their compiled extension modules.
//!
//! An installed copy says which wheel it came from. An installer writes
//! the wheel's `WHEEL` metadata into `<name>-<version>.dist-info`, and its
//! `Tag:` lines are the tags of the wheel's file name. The record made
//! from that wheel is the copy's own, and is matched as any record is, by
//! its first file: a local change to another of its files is the mismatch
//! policy's to judge.
//!
//! A record made from another artifact is the copy's only when every file
//! it lists is ([`anothers_record`]): each file it replaces holds one side
//! of the record, and each file it adds is absent or holds the patch. That
//! is asked of
//!
//! - every other record of a release that has a record of the copy's own
//!   wheel (the sdist's, another wheel's), and
//! - a platform wheel's record on any copy that does not name that wheel.
//!
//! So a record that says the same as the copy's own (a pure wheel's and
//! its sdist's, replacing the same module) is still the copy's, as it
//! always was, and one that cannot be applied to the copy is not tried
//! there. No flag relaxes this: `--force` consents to overwriting local
//! changes to the distribution a patch was made for, not to writing one
//! artifact's files into another's install.
//!
//! The readers that pick records for a copy share the rule: `apply`, and
//! through
//! [`select_installed_variants`](crate::patch::apply::select_installed_variants)
//! `apply --check`, `rollback` and the download narrowing of `scan` and
//! `get`. (`vex` reads every PyPI record against every copy, and attests
//! the ones in effect.) `vendor` commits
//! one artifact per package, so its installed-variant probe takes the
//! copy's own record and no other ([`own_wheel_record`]).
//!
//! A copy with no `WHEEL` metadata (an `.egg-info` install), or one whose
//! tags cannot be read, names no wheel. No record is its own, and only a
//! platform wheel's record is asked for every file.

use std::collections::HashMap;
use std::path::Path;

use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::{mark_new_file_collision, verify_file_patch, VerifyStatus};
use crate::patch::conda_copy::{metadata_dir_in, MetadataListings};
use crate::utils::fs::read_regular_to_string;
use crate::utils::purl::{parse_pypi_purl, purl_qualifier, strip_purl_qualifiers};

/// The wheel an installed copy came from, as its `WHEEL` metadata names
/// it: the parts of the wheel's file name after the version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InstalledWheel {
    /// The words ([`tag_words`]) of the python, ABI and platform tags of
    /// the file name, sorted. A file name compresses its tags
    /// (`py2.py3-none-any`), and `WHEEL` lists every combination on a
    /// `Tag:` line of its own.
    tags: Vec<String>,
    /// The words of the build number (`Build:`), which a file name
    /// carries before its tags. Most wheels have none.
    build: Vec<String>,
}

impl InstalledWheel {
    /// From the text of a `WHEEL` file. `None` when it holds no `Tag:`
    /// line, or one that is not `<python>-<abi>-<platform>`.
    fn of(wheel: &str) -> Option<Self> {
        let mut parts: [std::collections::BTreeSet<String>; 3] = Default::default();
        let mut build = Vec::new();
        for line in wheel.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let (name, value) = (name.trim(), value.trim().to_ascii_lowercase());
            if name.eq_ignore_ascii_case("Build") && !value.is_empty() {
                build = tag_words(&value).collect();
            } else if name.eq_ignore_ascii_case("Tag") {
                let tag: Vec<&str> = value.split('-').collect();
                if tag.len() != 3 || tag.iter().any(|part| part.is_empty()) {
                    return None;
                }
                for (set, part) in parts.iter_mut().zip(tag) {
                    set.insert(part.to_string());
                }
            }
        }
        let mut tags: Vec<String> = parts
            .iter()
            .flatten()
            .flat_map(|tag| tag_words(tag))
            .collect();
        if tags.is_empty() {
            return None;
        }
        tags.sort();
        Some(Self { tags, build })
    }

    /// Whether the record `key` (a purl) was made from this wheel: its
    /// `artifact_id` holds this wheel's tags, and its build number when it
    /// has one. An artifact id spells the dots of a file name as dashes,
    /// so the tags are compared as a set of words, in no order.
    fn is_named_by(&self, key: &str) -> bool {
        NamedWheel::of(key).is_some_and(|named| self.matches(named))
    }

    fn matches(&self, mut named: NamedWheel) -> bool {
        named.tags.sort();
        named.build == self.build && named.tags == self.tags
    }
}

/// The words of a wheel's build number or tags. An artifact id may keep
/// the `_` and `.` of a file name (`manylinux_2_17_x86_64`) or spell both
/// as dashes (`manylinux-2-17-x86-64`), so they are compared word by word.
fn tag_words(part: &str) -> impl Iterator<Item = String> + '_ {
    part.split(['-', '_', '.'])
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
}

/// The wheel a record's `artifact_id` names, in any spelling of it (see
/// the module documentation).
struct NamedWheel {
    /// The words of the build number: the fields before the python tag,
    /// which start with a digit as no tag does. Most wheels have none.
    build: Vec<String>,
    /// The words of the python, ABI and platform tags, in file name order.
    tags: Vec<String>,
}

impl NamedWheel {
    /// `None` for a record of no wheel (an sdist's, a bare purl's) and an
    /// id that does not hold the three tags of a wheel.
    fn of(key: &str) -> Option<Self> {
        let id = purl_qualifier(key, "artifact_id")?.to_ascii_lowercase();
        let stem = id
            .strip_suffix("-whl")
            .or_else(|| id.strip_suffix(".whl"))?;
        let mut words: Vec<String> = tag_words(stem).collect();
        // A whole file name starts with the release's own name and
        // version. Another version's (`0.32.0.post1` under `0.32.0`) keeps
        // its extra words, and so names no wheel of this release.
        if let Some((name, version)) = parse_pypi_purl(strip_purl_qualifiers(key)) {
            let release: Vec<String> = tag_words(&name).chain(tag_words(&version)).collect();
            if words.len() > release.len() && words.starts_with(&release) {
                words.drain(..release.len());
            }
        }
        let build_len = words
            .iter()
            .take_while(|word| word.starts_with(|c: char| c.is_ascii_digit()))
            .count();
        let tags = words.split_off(build_len);
        (tags.len() >= 3).then_some(Self { build: words, tags })
    }

    /// Whether the wheel holds no compiled code: ABI `none`, platform `any`.
    fn is_pure(&self) -> bool {
        matches!(self.tags.as_slice(), [.., abi, platform] if abi == "none" && platform == "any")
    }
}

/// Whether the record `key` (a purl) names a wheel, and if so whether
/// that wheel is pure Python (ABI `none` on platform `any`).
pub(crate) fn named_wheel_is_pure(key: &str) -> Option<bool> {
    NamedWheel::of(key).map(|wheel| wheel.is_pure())
}

/// Whether the record `key` (a purl) was made from a platform wheel: one
/// that holds compiled code, so not ABI `none` on platform `any`.
fn names_platform_wheel(key: &str) -> bool {
    named_wheel_is_pure(key) == Some(false)
}

/// The wheel the copy of `purl` in `site_packages` came from. `None` for
/// a purl of another ecosystem, a copy whose metadata is not found, and
/// one with no readable `WHEEL` tags.
async fn installed_wheel(
    listings: Option<&mut MetadataListings>,
    purl: &str,
    site_packages: &Path,
) -> Option<InstalledWheel> {
    if Ecosystem::from_purl(purl) != Some(Ecosystem::Pypi) {
        return None;
    }
    let (name, version) = parse_pypi_purl(strip_purl_qualifiers(purl))?;
    let metadata = metadata_dir_in(listings, site_packages, &name, &version).await?;
    let wheel = read_regular_to_string(&metadata.join("WHEEL")).await.ok()?;
    InstalledWheel::of(&wheel)
}

/// The file the PyPI record `key` adds inside a `.dist-info` directory
/// that `site_packages` does not hold, with that directory's name.
///
/// A record lists a wheel's metadata files under the directory as the
/// wheel names it (`six-1.16.0.dist-info/`). A copy's build can name its
/// own otherwise: another spelling of the version (`six-1.16.dist-info`
/// for `Version: 1.16`) or of the name (`Six-1.16.0.dist-info`). Writing
/// the added file would create a second metadata directory beside the
/// copy's, one with no `METADATA`, which pip and the crawler then read as
/// another installed distribution. A file the record replaces there is
/// not found, and fails the record as any missing file does.
pub(crate) async fn adds_metadata_directory<'f>(
    key: &str,
    site_packages: &Path,
    files: &'f HashMap<String, PatchFileInfo>,
) -> Option<(&'f str, &'f str)> {
    use crate::patch::apply::{files_in_order, is_safe_relative_subpath, normalize_file_path};
    if Ecosystem::from_purl(key) != Some(Ecosystem::Pypi) {
        return None;
    }
    // A path that leaves the package is `apply`'s to refuse, by its own
    // name, and is never looked up here.
    if !files
        .keys()
        .all(|file| is_safe_relative_subpath(normalize_file_path(file)))
    {
        return None;
    }
    for (file, info) in files_in_order(files) {
        if !info.before_hash.is_empty() {
            continue;
        }
        // The directory the engine's own `join` creates first: the path
        // is read as it reads it, so `./six-1.16.0.dist-info/NOTICE` names
        // the same directory as the plain spelling.
        let mut parts = Path::new(normalize_file_path(file))
            .components()
            .filter_map(|part| match part {
                std::path::Component::Normal(part) => part.to_str(),
                _ => None,
            });
        let (Some(dir), Some(_)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !dir.to_ascii_lowercase().ends_with(".dist-info") {
            continue;
        }
        let absent = tokio::fs::symlink_metadata(site_packages.join(dir))
            .await
            .is_err_and(|e| crate::patch::apply::is_missing_path(&e));
        if absent {
            return Some((file.as_str(), dir));
        }
    }
    None
}

/// Of the manifest records `keys` (the purls of one PyPI release), the one
/// made from the wheel the copy in `site_packages` came from: the record
/// that is the copy's own. `None`: the copy names no wheel, or no record
/// was made from the one it names.
pub async fn own_wheel_record<'k>(
    site_packages: &Path,
    keys: impl IntoIterator<Item = &'k str>,
) -> Option<&'k str> {
    let mut keys = keys.into_iter().peekable();
    let first = *keys.peek()?;
    // Vendor asks once per candidate, including for gem variants.
    if Ecosystem::from_purl(first) != Some(Ecosystem::Pypi) {
        return None;
    }
    let mut candidates = keys
        .filter_map(|key| Some((key, NamedWheel::of(key)?)))
        .peekable();
    candidates.peek()?;
    let wheel = installed_wheel(None, first, site_packages).await?;
    candidates.find_map(|(key, named)| wheel.matches(named).then_some(key))
}

/// Why the record `key`, with `files`, is another artifact's than the copy
/// in `site_packages`: the first of its files, by name, that the copy
/// does not hold as the record expects, and how it differs. `None` for a
/// record that may be the copy's, which is then matched as any record is.
///
/// `release` holds the purls of the release's records, `key` among them
/// or not. The record is asked for every file when the copy's metadata
/// does not name it as its own and either
///
/// - another record of `release` is the copy's own, or
/// - the record was made from a platform wheel.
///
/// A replaced file must hold one side of the record. An added file must
/// be absent or hold the patch: one that is there with other content is a
/// file the artifact the record was made from does not have at that path.
pub async fn anothers_record<'f>(
    site_packages: &Path,
    key: &str,
    release: impl IntoIterator<Item = &str>,
    files: &'f HashMap<String, PatchFileInfo>,
) -> Option<(&'f str, VerifyStatus)> {
    anothers_record_in(None, site_packages, key, release, files).await
}

pub(crate) async fn anothers_record_in<'f>(
    listings: Option<&mut MetadataListings>,
    site_packages: &Path,
    key: &str,
    release: impl IntoIterator<Item = &str>,
    files: &'f HashMap<String, PatchFileInfo>,
) -> Option<(&'f str, VerifyStatus)> {
    if Ecosystem::from_purl(key) != Some(Ecosystem::Pypi) {
        return None;
    }
    let platform_wheel = names_platform_wheel(key);
    let mut others = release
        .into_iter()
        .filter(|other| *other != key)
        .filter_map(NamedWheel::of)
        .peekable();
    // Only another wheel can be the copy's own. With no such candidate
    // only a platform wheel's record needs the installed metadata.
    if !platform_wheel && others.peek().is_none() {
        return None;
    }
    let wheel = installed_wheel(listings, key, site_packages).await;
    if wheel.as_ref().is_some_and(|wheel| wheel.is_named_by(key)) {
        return None;
    }
    if !platform_wheel && !wheel.is_some_and(|wheel| others.any(|named| wheel.matches(named))) {
        return None;
    }
    let mut names: Vec<&String> = files.keys().collect();
    names.sort();
    for name in names {
        let info = &files[name];
        let mut verify = verify_file_patch(site_packages, name, info).await;
        // A file the record adds that is there with other content: the
        // verifier calls it writable, and the engine a mismatch.
        mark_new_file_collision(&mut verify, info);
        // `UnreadableMode` is a file whose content matches: it does not
        // tell this record from the installed wheel's.
        if !matches!(
            verify.status,
            VerifyStatus::Ready | VerifyStatus::AlreadyPatched | VerifyStatus::UnreadableMode
        ) {
            return Some((name, verify.status));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::file_hash::compute_file_git_sha256;

    const PURE: &str = "pkg:pypi/urllib3@2.2.2?artifact_id=py3-none-any-whl";
    const SDIST: &str = "pkg:pypi/urllib3@2.2.2?artifact_id=tar-gz";
    const LINUX: &str = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
    const MACOS: &str = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-macosx_11_0_arm64-whl";

    /// A site-packages directory holding `name` at `version`, with `wheel`
    /// as the text of its `WHEEL` metadata (`None`: no such file).
    fn site(name: &str, version: &str, wheel: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let metadata = dir.path().join(format!("{name}-{version}.dist-info"));
        std::fs::create_dir_all(&metadata).unwrap();
        std::fs::write(
            metadata.join("METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        )
        .unwrap();
        if let Some(wheel) = wheel {
            std::fs::write(metadata.join("WHEEL"), wheel).unwrap();
        }
        dir
    }

    /// Writes `content` at `path` under `root` and returns the record entry
    /// that replaces it.
    async fn replaced(root: &Path, path: &str, content: &[u8]) -> (String, PatchFileInfo) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, content).unwrap();
        let info = PatchFileInfo {
            before_hash: compute_file_git_sha256(&file).await.unwrap(),
            after_hash: "a".repeat(64),
            mode: None,
        };
        (path.to_string(), info)
    }

    #[test]
    fn a_wheel_is_named_by_the_artifact_id_of_its_file_name() {
        let pure = InstalledWheel::of("Wheel-Version: 1.0\nTag: py3-none-any\n").unwrap();
        assert!(pure.is_named_by(PURE));
        assert!(!pure.is_named_by(SDIST));
        assert!(!pure.is_named_by("pkg:pypi/urllib3@2.2.2"));
        // Another release's wheel, as the patch service keys a post
        // release: the same tags behind one more word.
        assert!(!pure.is_named_by("pkg:pypi/starlette@0.32.0?artifact_id=post1-py3-none-any-whl"));
        assert!(!pure.is_named_by("pkg:pypi/six@1.16.0?artifact_id=py2-py3-none-any-whl"));

        // `py2.py3-none-any`: one `Tag:` line for each python tag.
        let universal = InstalledWheel::of("Tag: py2-none-any\r\nTag: py3-none-any\r\n").unwrap();
        assert!(universal.is_named_by("pkg:pypi/six@1.16.0?artifact_id=py2-py3-none-any-whl"));
        assert!(!universal.is_named_by(PURE));

        // A compressed platform set, and tags in another case.
        let manylinux = InstalledWheel::of(
            "tag: cp39-abi3-manylinux_2_17_x86_64\nTAG: CP39-abi3-manylinux2014_x86_64\n",
        )
        .unwrap();
        assert!(manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cp39-abi3-manylinux_2_17_x86_64-manylinux2014_x86_64-whl"
        ));
        assert!(!manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cp39-abi3-manylinux_2_17_x86_64-whl"
        ));

        // The same wheel, with the `_` and `.` of its tags spelled as
        // dashes, and named by its whole file name.
        assert!(manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cp39-abi3-manylinux-2-17-x86-64-manylinux2014-x86-64-whl"
        ));
        assert!(manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cryptography-42.0.0-cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
        ));
        assert!(!manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cryptography-42.0.0-cp39-abi3-musllinux_1_2_x86_64.whl"
        ));
        assert!(!manylinux
            .is_named_by("pkg:pypi/cryptography@42.0.0?artifact_id=cryptography-42.0.0.tar.gz"));
        assert!(
            pure.is_named_by("pkg:pypi/urllib3@2.2.2?artifact_id=urllib3-2.2.2-py3-none-any.whl")
        );

        assert!(names_platform_wheel(
            "pkg:pypi/orjson@3.13.0?artifact_id=orjson-3.13.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
        ));
        assert!(names_platform_wheel(
            "pkg:pypi/orjson@3.13.0?artifact_id=cp312-cp312-manylinux-2-17-x86-64-manylinux2014-x86-64-whl"
        ));
        assert!(!names_platform_wheel(
            "pkg:pypi/urllib3@2.2.2?artifact_id=urllib3-2.2.2-py3-none-any.whl"
        ));
        assert!(!names_platform_wheel(
            "pkg:pypi/orjson@3.13.0?artifact_id=orjson-3.13.0.tar.gz"
        ));

        // A whole file name spelled with dashes, of a name that holds one.
        assert!(manylinux.is_named_by(
            "pkg:pypi/cryptography@42.0.0?artifact_id=cryptography-42-0-0-cp39-abi3-manylinux-2-17-x86-64-manylinux2014-x86-64-whl"
        ));
        let core = InstalledWheel::of("Tag: cp312-cp312-manylinux_2_17_x86_64\n").unwrap();
        assert!(core.is_named_by(
            "pkg:pypi/pydantic-core@2.0.0?artifact_id=pydantic_core-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl"
        ));
        // The tags after the version, ending `.whl`.
        assert!(pure.is_named_by("pkg:pypi/urllib3@2.2.2?artifact_id=py3-none-any.whl"));
        assert!(core.is_named_by(
            "pkg:pypi/pydantic-core@2.0.0?artifact_id=cp312-cp312-manylinux_2_17_x86_64.whl"
        ));
        assert!(!names_platform_wheel(
            "pkg:pypi/urllib3@2.2.2?artifact_id=py3-none-any.whl"
        ));
        // Another version's file name names no wheel of this release.
        assert!(!pure.is_named_by(
            "pkg:pypi/starlette@0.32.0?artifact_id=starlette-0.32.0.post1-py3-none-any.whl"
        ));
        // A digit does not move between a build number and a platform tag.
        let musl = InstalledWheel::of("Build: 1\nTag: cp312-cp312-musllinux_1_2_x86_64\n").unwrap();
        assert!(
            musl.is_named_by("pkg:pypi/a@1.0?artifact_id=1-cp312-cp312-musllinux_1_2_x86_64-whl")
        );
        assert!(
            !musl.is_named_by("pkg:pypi/a@1.0?artifact_id=2-cp312-cp312-musllinux_1_1_x86_64-whl")
        );

        // A build number comes before the tags in a file name.
        let built = InstalledWheel::of("Build: 1\nTag: py3-none-any\n").unwrap();
        assert!(built.is_named_by("pkg:pypi/a@1.0?artifact_id=1-py3-none-any-whl"));
        assert!(!built.is_named_by("pkg:pypi/a@1.0?artifact_id=py3-none-any-whl"));
    }

    #[test]
    fn wheel_metadata_without_usable_tags_names_no_wheel() {
        assert_eq!(InstalledWheel::of(""), None);
        assert_eq!(
            InstalledWheel::of("Wheel-Version: 1.0\nRoot-Is-Purelib: true\n"),
            None
        );
        assert_eq!(InstalledWheel::of("Tag: py3-none\n"), None);
        assert_eq!(InstalledWheel::of("Tag: py3-none-any-extra\n"), None);
        assert_eq!(InstalledWheel::of("Tag: py3--any\n"), None);
    }

    #[tokio::test]
    async fn the_copys_own_record_is_the_one_made_from_its_wheel() {
        let dir = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        assert_eq!(
            own_wheel_record(dir.path(), [SDIST, PURE]).await,
            Some(PURE)
        );
        // No record of the wheel it names.
        assert_eq!(own_wheel_record(dir.path(), [SDIST]).await, None);
        assert_eq!(own_wheel_record(dir.path(), Vec::<&str>::new()).await, None);
        // Another release's records are not this copy's.
        assert_eq!(
            own_wheel_record(
                dir.path(),
                ["pkg:pypi/urllib3@2.2.3?artifact_id=py3-none-any-whl"]
            )
            .await,
            None
        );
        // Another ecosystem's purl with the same qualifier.
        assert_eq!(
            own_wheel_record(
                dir.path(),
                ["pkg:gem/urllib3@2.2.2?artifact_id=py3-none-any-whl"]
            )
            .await,
            None
        );
    }

    #[tokio::test]
    async fn a_gem_probe_stops_after_the_first_key() {
        let mut keys = ["pkg:gem/x@1?platform=ruby", "pkg:gem/x@1?platform=java"].into_iter();
        assert_eq!(own_wheel_record(Path::new("."), &mut keys).await, None);
        assert_eq!(keys.len(), 1);
    }

    #[tokio::test]
    async fn only_a_parseable_wheel_can_identify_another_artifact() {
        let dir = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        let bare = "pkg:pypi/urllib3@2.2.2";
        let short = "pkg:pypi/urllib3@2.2.2?artifact_id=py3-none-whl";
        let differs = HashMap::from([other_build("urllib3/response.py")]);
        let sources = [SDIST, bare, short];
        assert_eq!(own_wheel_record(dir.path(), sources).await, None);
        assert_eq!(
            anothers_record(dir.path(), SDIST, sources, &differs).await,
            None
        );

        let full = "pkg:pypi/urllib3@2.2.2?artifact_id=urllib3-2.2.2-py3-none-any.whl";
        let mixed = [SDIST, bare, short, full, PURE];
        assert_eq!(own_wheel_record(dir.path(), mixed).await, Some(full));
        assert_eq!(
            anothers_record(dir.path(), SDIST, mixed, &differs).await,
            Some(("urllib3/response.py", VerifyStatus::NotFound))
        );
    }

    /// A file the record adds, with the patched content `after`.
    fn added(path: &str, after: &str) -> (String, PatchFileInfo) {
        let info = PatchFileInfo {
            before_hash: String::new(),
            after_hash: after.repeat(64),
            mode: None,
        };
        (path.to_string(), info)
    }

    /// A file the record replaces, expecting content the copy does not hold.
    fn other_build(path: &str) -> (String, PatchFileInfo) {
        let info = PatchFileInfo {
            before_hash: "b".repeat(64),
            after_hash: "c".repeat(64),
            mode: None,
        };
        (path.to_string(), info)
    }

    /// A record lists a wheel's metadata files under the directory as the
    /// wheel names it. On a copy whose build named its own otherwise (the
    /// version or the name spelled another way) a file the record adds
    /// there would start a second metadata directory, so it is named, and
    /// `apply` refuses the record. A file it replaces there is left to the
    /// missing-file check, and one it adds anywhere else is written.
    #[tokio::test]
    async fn a_record_that_would_start_a_second_metadata_directory_is_named() {
        const KEY: &str = "pkg:pypi/six@1.16.0";
        let named = |dir: &Path, files: &[(String, PatchFileInfo)]| {
            let (dir, files) = (dir.to_path_buf(), HashMap::from_iter(files.iter().cloned()));
            async move {
                adds_metadata_directory(KEY, &dir, &files)
                    .await
                    .map(|(file, dir)| (file.to_string(), dir.to_string()))
            }
        };
        let notice = added("six-1.16.0.dist-info/NOTICE", "a");
        let refused = Some((
            "six-1.16.0.dist-info/NOTICE".to_string(),
            "six-1.16.0.dist-info".to_string(),
        ));
        // The directory is the one the engine's `join` would create,
        // however the path to it is spelled.
        let dir = site("six", "1.16", None);
        for spelled in [
            "./six-1.16.0.dist-info/NOTICE",
            "six-1.16.0.dist-info//NOTICE",
            "six-1.16.0.dist-info/./NOTICE",
            "SIX-1.16.0.DIST-INFO/NOTICE",
        ] {
            let found = named(dir.path(), &[added(spelled, "a")]).await;
            assert_eq!(found.as_ref().map(|(file, _)| file.as_str()), Some(spelled));
        }

        // The version respelled by the build, then the name.
        for (name, version) in [("six", "1.16"), ("Six", "1.16.0.0")] {
            let dir = site(name, version, None);
            assert_eq!(
                named(dir.path(), std::slice::from_ref(&notice)).await,
                refused,
                "{name}-{version}"
            );
            // Not a file it replaces, and not a file outside the directory.
            let others = [
                other_build("six-1.16.0.dist-info/METADATA"),
                added("six_extra/NOTICE", "a"),
                added("six-1.16.0.dist-info", "a"),
            ];
            assert_eq!(named(dir.path(), &others).await, None);
        }

        // The directory as the record names it: the file is written.
        let dir = site("six", "1.16.0", None);
        assert_eq!(named(dir.path(), std::slice::from_ref(&notice)).await, None);
        // A record with a path that leaves the package is `apply`'s to
        // refuse as unsafe: nothing of it is looked up.
        let dir = site("six", "1.16", None);
        let escaping = [notice.clone(), added("x.dist-info/../../escape", "a")];
        assert_eq!(named(dir.path(), &escaping).await, None);
        // Another ecosystem's record is not asked.
        let files = HashMap::from([notice]);
        let dir = site("six", "1.16", None);
        assert_eq!(
            adds_metadata_directory("pkg:npm/six@1.16.0", dir.path(), &files).await,
            None
        );
    }

    /// The records the patch service has for `urllib3` 2.2.2, on an
    /// install of its wheel: the wheel's record replaces a module, and the
    /// sdist's (its sources are under `src/`) adds every file it lists, so
    /// it has no file to be matched by and matched any copy.
    #[tokio::test]
    async fn a_wheels_install_does_not_select_an_sdist_record_it_cannot_take() {
        use crate::patch::apply::{select_installed_variants, select_installed_variants_any};
        let sdist = HashMap::from([added("urllib3/response.py", "e")]);

        let dir = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        let wheel =
            HashMap::from([replaced(dir.path(), "urllib3/response.py", b"upstream\n").await]);
        let variants = [(SDIST, &sdist), (PURE, &wheel)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
        let copies = [dir.path().to_path_buf()];
        assert_eq!(select_installed_variants_any(&copies, &variants).await, [1]);
        assert_eq!(
            anothers_record(dir.path(), SDIST, [SDIST, PURE], &sdist).await,
            Some(("urllib3/response.py", VerifyStatus::HashMismatch))
        );
        // With no record of the wheel, the sdist's is matched as before.
        assert_eq!(
            select_installed_variants(dir.path(), &variants[..1]).await,
            [0]
        );
        assert_eq!(
            anothers_record(dir.path(), SDIST, [SDIST], &sdist).await,
            None
        );

        // A copy that names no wheel is matched as before too.
        let untold = site("urllib3", "2.2.2", None);
        let wheel =
            HashMap::from([replaced(untold.path(), "urllib3/response.py", b"upstream\n").await]);
        let variants = [(SDIST, &sdist), (PURE, &wheel)];
        assert_eq!(
            select_installed_variants(untold.path(), &variants).await,
            [0, 1]
        );

        // The sdist's record stays out when the copy's own record does not
        // match the copy (a file edited after the install): the copy still
        // says which wheel it came from.
        let edited = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        let wheel =
            HashMap::from([replaced(edited.path(), "urllib3/response.py", b"upstream\n").await]);
        std::fs::write(edited.path().join("urllib3/response.py"), b"edited\n").unwrap();
        let variants = [(SDIST, &sdist), (PURE, &wheel)];
        assert!(select_installed_variants(edited.path(), &variants)
            .await
            .is_empty());
    }

    /// An sdist record that lists a file only the sdist has.
    #[tokio::test]
    async fn a_file_the_wheel_lacks_keeps_the_sdists_record_from_a_wheels_install() {
        use crate::patch::apply::select_installed_variants;
        let dir = site("requests", "2.31.0", Some("Tag: py3-none-any\n"));
        let wheel_key = "pkg:pypi/requests@2.31.0?artifact_id=py3-none-any-whl";
        let sdist_key = "pkg:pypi/requests@2.31.0?artifact_id=tar-gz";
        let module = replaced(dir.path(), "requests/utils.py", b"upstream\n").await;
        let wheel = HashMap::from([module.clone()]);
        let sdist = HashMap::from([module, other_build("setup.py")]);
        assert_eq!(
            anothers_record(dir.path(), sdist_key, [sdist_key, wheel_key], &sdist).await,
            Some(("setup.py", VerifyStatus::NotFound))
        );
        let variants = [(sdist_key, &sdist), (wheel_key, &wheel)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
    }

    /// A wheel's record and its sdist's that say the same are both the
    /// copy's, as they were before: nothing of the second is another
    /// artifact's.
    #[tokio::test]
    async fn a_record_that_says_the_same_as_the_copys_own_is_still_selected() {
        use crate::patch::apply::select_installed_variants;
        let dir = site(
            "urllib3",
            "1.20",
            Some("Tag: py2-none-any\nTag: py3-none-any\n"),
        );
        let wheel_key = "pkg:pypi/urllib3@1.20?artifact_id=py2-py3-none-any-whl";
        let sdist_key = "pkg:pypi/urllib3@1.20?artifact_id=tar-gz";
        let files = HashMap::from([
            replaced(dir.path(), "urllib3/response.py", b"upstream\n").await,
            added("urllib3/_new.py", "d"),
        ]);
        assert_eq!(
            anothers_record(dir.path(), sdist_key, [sdist_key, wheel_key], &files).await,
            None
        );
        let variants = [(sdist_key, &files), (wheel_key, &files)];
        assert_eq!(
            select_installed_variants(dir.path(), &variants).await,
            [0, 1]
        );
    }

    /// Two platform wheels' records that share a Python file: the other
    /// platform's is not matched by the shared file.
    #[tokio::test]
    async fn a_platform_wheels_install_does_not_select_another_platforms_record() {
        use crate::patch::apply::{select_installed_variants, select_installed_variants_any};
        let dir = site(
            "pillow",
            "12.3.0",
            Some("Tag: cp313-cp313-macosx_11_0_arm64\n"),
        );
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        let own_build = replaced(dir.path(), "PIL/_imaging.so", b"macos build\n").await;
        let macos = HashMap::from([shared.clone(), own_build]);
        let linux = HashMap::from([shared.clone(), other_build("PIL/_imaging.so")]);
        let variants = [(LINUX, &linux), (MACOS, &macos)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
        let copies = [dir.path().to_path_buf()];
        assert_eq!(select_installed_variants_any(&copies, &variants).await, [1]);
        // The other platform's record alone matches nothing here.
        assert!(select_installed_variants(dir.path(), &variants[..1])
            .await
            .is_empty());
        // Records of the two wheels that replace the shared file alone
        // say the same, and both are the copy's.
        let shared_only = HashMap::from([shared]);
        let variants = [(LINUX, &shared_only), (MACOS, &shared_only)];
        assert_eq!(
            select_installed_variants(dir.path(), &variants).await,
            [0, 1]
        );
    }

    #[tokio::test]
    async fn a_copy_without_wheel_metadata_has_no_own_record() {
        let no_wheel = site("urllib3", "2.2.2", None);
        assert_eq!(own_wheel_record(no_wheel.path(), [PURE, SDIST]).await, None);
        let no_tags = site("urllib3", "2.2.2", Some("Wheel-Version: 1.0\n"));
        assert_eq!(own_wheel_record(no_tags.path(), [PURE, SDIST]).await, None);
        let not_installed = tempfile::tempdir().unwrap();
        assert_eq!(
            own_wheel_record(not_installed.path(), [PURE, SDIST]).await,
            None
        );
    }

    #[tokio::test]
    async fn a_platform_wheels_record_is_anothers_unless_every_file_is_the_copys() {
        let dir = site(
            "pillow",
            "12.3.0",
            Some("Tag: cp313-cp313-macosx_11_0_arm64\n"),
        );
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        replaced(dir.path(), "PIL/_imaging.so", b"macos build\n").await;
        let extension = other_build("PIL/_imaging.so");

        // The Linux wheel's record: its Python file is the copy's, its
        // extension module is not. The first file by name that differs
        // says so, whatever order the record's map yields.
        let linux = HashMap::from([shared.clone(), extension.clone(), added("PIL/_new.py", "d")]);
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &linux).await,
            Some(("PIL/_imaging.so", VerifyStatus::HashMismatch))
        );
        // A record of that wheel which replaces shared files alone could
        // have been made from the copy's own wheel.
        let shared_only = HashMap::from([shared.clone(), added("PIL/_new.py", "d")]);
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &shared_only).await,
            None
        );
        // A file the copy does not hold.
        let missing = HashMap::from([
            shared.clone(),
            other_build("PIL/_imaging.cpython-313-x86_64-linux-gnu.so"),
        ]);
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &missing).await,
            Some((
                "PIL/_imaging.cpython-313-x86_64-linux-gnu.so",
                VerifyStatus::NotFound
            ))
        );
        // A file it adds that the copy holds with other content.
        let adds_existing = HashMap::from([shared.clone(), added("PIL/_imaging.so", "d")]);
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &adds_existing).await,
            Some(("PIL/_imaging.so", VerifyStatus::HashMismatch))
        );

        // The copy's own wheel is asked no further file: a local change
        // to one is the mismatch policy's to judge.
        let own = HashMap::from([shared, extension]);
        assert_eq!(
            anothers_record(dir.path(), MACOS, [MACOS, LINUX], &own).await,
            None
        );
    }

    #[tokio::test]
    async fn a_platform_wheels_record_is_asked_every_file_on_a_copy_that_names_no_wheel() {
        let dir = site("pillow", "12.3.0", None);
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        let linux = HashMap::from([shared.clone(), other_build("PIL/_imaging.so")]);
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &linux).await,
            Some(("PIL/_imaging.so", VerifyStatus::NotFound))
        );
        assert_eq!(
            anothers_record(dir.path(), LINUX, [LINUX], &HashMap::from([shared])).await,
            None
        );
    }

    #[tokio::test]
    async fn a_record_is_asked_every_file_only_with_a_reason_to_doubt_it() {
        let dir = site(
            "urllib3",
            "2.2.2",
            Some("Tag: py2-none-any\nTag: py3-none-any\n"),
        );
        let differs = HashMap::from([other_build("urllib3/response.py")]);
        // No record of the release is the copy's own (the wheel it names
        // is `py2.py3-none-any`), and none is a platform wheel's: a pure
        // wheel's record, an sdist's and an unqualified one are matched
        // as before, by their first file.
        let release = [PURE, SDIST, "pkg:pypi/urllib3@2.2.2"];
        for key in release {
            assert_eq!(
                anothers_record(dir.path(), key, release, &differs).await,
                None,
                "{key}"
            );
        }
        // And a gem's record is never a wheel's.
        let gem = "pkg:gem/nokogiri@1.19.3?artifact_id=cp313-cp313-linux-whl";
        assert_eq!(
            anothers_record(dir.path(), gem, [gem], &differs).await,
            None
        );
    }
}
