//! Which artifact of a PyPI release an installed copy came from.
//!
//! A PyPI release is several artifacts: wheels, one for every platform or
//! one per platform, and a source distribution. A patch is made from one
//! artifact, and the purl of its record names that artifact in the
//! `artifact_id` qualifier: the end of the artifact's file name after the
//! version, with dots as dashes (`py3-none-any-whl`,
//! `cp313-cp313-manylinux_2_28_x86_64-whl`, `tar-gz`). A release with
//! several patched artifacts has one record for each.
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
//! `Tag:` lines are the tags of the wheel's file name. Two rules follow,
//! and every reader that picks records for a copy shares them (`apply`,
//! `apply --check`, `scan`, `get`, `rollback`, `vex`, `vendor`):
//!
//! - the record made from the copy's own wheel is the copy's only record,
//!   when it matches the copy ([`own_wheel_record`]). The sdist's record
//!   of the same release, and any other record, is not applied to that
//!   copy or judged on it. This is what `gem_ext` does for a platform
//!   gem's copy and the ruby-platform record;
//! - a platform wheel's record that the copy's metadata does not name as
//!   its own is the copy's only when every file it replaces is the
//!   copy's, not one ([`another_wheels_record`]). No flag relaxes this:
//!   `--force` consents to overwriting local changes to the distribution
//!   a patch was made for, not to writing one wheel's compiled files into
//!   another's install.
//!
//! A copy with no `WHEEL` metadata (an `.egg-info` install), or one whose
//! tags cannot be read, names no wheel: no record is its own, and a
//! platform wheel's record has to match it file by file.

use std::collections::HashMap;
use std::path::Path;

use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::{verify_file_patch, VerifyStatus};
use crate::patch::conda_copy::metadata_dir;
use crate::utils::fs::read_regular_to_string;
use crate::utils::purl::{parse_pypi_purl, purl_qualifier, strip_purl_qualifiers};

/// The wheel an installed copy came from, as its `WHEEL` metadata names
/// it: the parts of the wheel's file name after the version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InstalledWheel {
    /// The python, ABI and platform tags of the file name, sorted. A
    /// file name compresses its tags (`py2.py3-none-any`), and `WHEEL`
    /// lists every combination on a `Tag:` line of its own.
    tags: Vec<String>,
    /// The build number (`Build:`), which a file name carries before its
    /// tags. Most wheels have none.
    build: Option<String>,
}

impl InstalledWheel {
    /// From the text of a `WHEEL` file. `None` when it holds no `Tag:`
    /// line, or one that is not `<python>-<abi>-<platform>`.
    fn of(wheel: &str) -> Option<Self> {
        let mut parts: [std::collections::BTreeSet<String>; 3] = Default::default();
        let mut build = None;
        for line in wheel.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let (name, value) = (name.trim(), value.trim().to_ascii_lowercase());
            if name.eq_ignore_ascii_case("Build") && !value.is_empty() {
                build = Some(value);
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
        let mut tags: Vec<String> = parts.into_iter().flatten().collect();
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
        let Some(id) = purl_qualifier(key, "artifact_id").and_then(|id| id.strip_suffix("-whl"))
        else {
            return false;
        };
        let mut named: Vec<String> = id.split('-').map(str::to_ascii_lowercase).collect();
        named.sort();
        let mut own = self.tags.clone();
        own.extend(self.build.clone());
        own.sort();
        named == own
    }
}

/// Whether the record `key` (a purl) was made from a platform wheel: one
/// that holds compiled code, so not ABI `none` on platform `any`.
fn names_platform_wheel(key: &str) -> bool {
    purl_qualifier(key, "artifact_id")
        .is_some_and(|id| id.ends_with("-whl") && !id.ends_with("-none-any-whl"))
}

/// The wheel the copy of `purl` in `site_packages` came from. `None` for
/// a purl of another ecosystem, a copy whose metadata is not found, and
/// one with no readable `WHEEL` tags.
async fn installed_wheel(purl: &str, site_packages: &Path) -> Option<InstalledWheel> {
    if Ecosystem::from_purl(purl) != Some(Ecosystem::Pypi) {
        return None;
    }
    let (name, version) = parse_pypi_purl(strip_purl_qualifiers(purl))?;
    let metadata = metadata_dir(site_packages, &name, &version).await?;
    let wheel = read_regular_to_string(&metadata.join("WHEEL")).await.ok()?;
    InstalledWheel::of(&wheel)
}

/// Of the manifest records `keys` (the purls of one PyPI release), the one
/// made from the wheel the copy in `site_packages` came from: the record
/// that is the copy's own. `None`: the copy names no wheel, or no record
/// was made from the one it names.
///
/// Every reader that picks records for a copy asks this: when the copy's
/// own record matches it, that record alone is the copy's.
pub async fn own_wheel_record<'k>(
    site_packages: &Path,
    keys: impl IntoIterator<Item = &'k str>,
) -> Option<&'k str> {
    let mut keys = keys.into_iter().peekable();
    let first = *keys.peek()?;
    let wheel = installed_wheel(first, site_packages).await?;
    keys.find(|key| wheel.is_named_by(key))
}

/// Whether the record `key`, with `files`, is another wheel's than the
/// copy in `site_packages`: it was made from a platform wheel, the copy's
/// metadata does not name that wheel as the one it came from, and some
/// file the record replaces holds neither side of the record there.
///
/// A file the record adds says nothing, as for any other record.
pub async fn another_wheels_record(
    site_packages: &Path,
    key: &str,
    files: &HashMap<String, PatchFileInfo>,
) -> bool {
    if Ecosystem::from_purl(key) != Some(Ecosystem::Pypi) || !names_platform_wheel(key) {
        return false;
    }
    if installed_wheel(key, site_packages)
        .await
        .is_some_and(|wheel| wheel.is_named_by(key))
    {
        return false;
    }
    for (name, info) in files {
        if info.before_hash.is_empty() {
            continue;
        }
        let status = verify_file_patch(site_packages, name, info).await.status;
        if !matches!(status, VerifyStatus::Ready | VerifyStatus::AlreadyPatched) {
            return true;
        }
    }
    false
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

    /// The records the patch service has for `urllib3` 2.2.2, on an
    /// install of its wheel: the wheel's record replaces a module, and the
    /// sdist's (its sources are under `src/`) adds every file it lists, so
    /// it has no file to be matched by and matched any copy.
    #[tokio::test]
    async fn a_wheels_install_selects_the_wheels_record_alone() {
        use crate::patch::apply::{select_installed_variants, select_installed_variants_any};
        let added = HashMap::from([(
            "urllib3/response.py".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "e".repeat(64),
            },
        )]);

        let dir = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        let wheel =
            HashMap::from([replaced(dir.path(), "urllib3/response.py", b"upstream\n").await]);
        let variants = [(SDIST, &added), (PURE, &wheel)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
        let copies = [dir.path().to_path_buf()];
        assert_eq!(select_installed_variants_any(&copies, &variants).await, [1]);
        // With no record of the wheel, the sdist's is the copy's as before.
        assert_eq!(
            select_installed_variants(dir.path(), &variants[..1]).await,
            [0]
        );

        // A copy that names no wheel takes every record that matches it.
        let untold = site("urllib3", "2.2.2", None);
        let wheel =
            HashMap::from([replaced(untold.path(), "urllib3/response.py", b"upstream\n").await]);
        let variants = [(SDIST, &added), (PURE, &wheel)];
        assert_eq!(
            select_installed_variants(untold.path(), &variants).await,
            [0, 1]
        );

        // The copy's own record is alone only when it matches the copy.
        let edited = site("urllib3", "2.2.2", Some("Tag: py3-none-any\n"));
        let mut wheel =
            HashMap::from([replaced(edited.path(), "urllib3/response.py", b"upstream\n").await]);
        std::fs::write(edited.path().join("urllib3/response.py"), b"edited\n").unwrap();
        wheel
            .values_mut()
            .for_each(|info| info.after_hash = "f".repeat(64));
        let variants = [(SDIST, &added), (PURE, &wheel)];
        assert_eq!(
            select_installed_variants(edited.path(), &variants).await,
            [0]
        );
    }

    /// Two platform wheels' records that share a Python file: the copy
    /// takes the one made from its own wheel, and the other is not
    /// matched by the shared file.
    #[tokio::test]
    async fn a_platform_wheels_install_selects_its_own_wheels_record() {
        use crate::patch::apply::{select_installed_variants, select_installed_variants_any};
        let dir = site(
            "pillow",
            "12.3.0",
            Some("Tag: cp313-cp313-macosx_11_0_arm64\n"),
        );
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        let own_build = replaced(dir.path(), "PIL/_imaging.so", b"macos build\n").await;
        let other_build = (
            "PIL/_imaging.so".to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: "c".repeat(64),
            },
        );
        let macos = HashMap::from([shared.clone(), own_build]);
        let linux = HashMap::from([shared.clone(), other_build]);
        let variants = [(LINUX, &linux), (MACOS, &macos)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
        let copies = [dir.path().to_path_buf()];
        assert_eq!(select_installed_variants_any(&copies, &variants).await, [1]);
        // The other platform's record alone matches nothing here.
        assert!(select_installed_variants(dir.path(), &variants[..1])
            .await
            .is_empty());
        // Records of the two wheels that replace the shared file alone are
        // the same patch: the copy still takes its own.
        let shared_only = HashMap::from([shared]);
        let variants = [(LINUX, &shared_only), (MACOS, &shared_only)];
        assert_eq!(select_installed_variants(dir.path(), &variants).await, [1]);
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
    async fn a_platform_wheels_record_is_anothers_unless_every_replaced_file_is_the_copys() {
        let dir = site(
            "pillow",
            "12.3.0",
            Some("Tag: cp313-cp313-macosx_11_0_arm64\n"),
        );
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        let extension = replaced(dir.path(), "PIL/_imaging.so", b"macos build\n").await;
        let other_build = (
            "PIL/_imaging.so".to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: "c".repeat(64),
            },
        );
        let added = (
            "PIL/_new.py".to_string(),
            PatchFileInfo {
                before_hash: String::new(),
                after_hash: "d".repeat(64),
            },
        );

        // The Linux wheel's record: its Python file is the copy's, its
        // extension module is not.
        let linux_files = HashMap::from([shared.clone(), other_build.clone(), added.clone()]);
        assert!(another_wheels_record(dir.path(), LINUX, &linux_files).await);
        // A record of that wheel which replaces shared files alone could
        // have been made from the copy's own wheel.
        let shared_only = HashMap::from([shared.clone(), added.clone()]);
        assert!(!another_wheels_record(dir.path(), LINUX, &shared_only).await);
        // A file the copy does not hold.
        let missing = HashMap::from([(
            "PIL/_imaging.cpython-313-x86_64-linux-gnu.so".to_string(),
            other_build.1.clone(),
        )]);
        assert!(another_wheels_record(dir.path(), LINUX, &missing).await);

        // The copy's own wheel is asked no further file: a local change
        // to one is the mismatch policy's to judge.
        let own_files = HashMap::from([shared.clone(), other_build.clone()]);
        assert!(!another_wheels_record(dir.path(), MACOS, &own_files).await);
        let _ = extension;
    }

    #[tokio::test]
    async fn a_platform_wheels_record_is_checked_file_by_file_on_a_copy_that_names_no_wheel() {
        let dir = site("pillow", "12.3.0", None);
        let shared = replaced(dir.path(), "PIL/Image.py", b"shared module\n").await;
        let other_build = (
            "PIL/_imaging.so".to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: "c".repeat(64),
            },
        );
        assert!(
            another_wheels_record(
                dir.path(),
                LINUX,
                &HashMap::from([shared.clone(), other_build])
            )
            .await
        );
        assert!(!another_wheels_record(dir.path(), LINUX, &HashMap::from([shared])).await);
    }

    #[tokio::test]
    async fn only_a_platform_wheels_record_is_checked_file_by_file() {
        let dir = site(
            "urllib3",
            "2.2.2",
            Some("Tag: py2-none-any\nTag: py3-none-any\n"),
        );
        let differs = HashMap::from([(
            "urllib3/response.py".to_string(),
            PatchFileInfo {
                before_hash: "b".repeat(64),
                after_hash: "c".repeat(64),
            },
        )]);
        // A pure wheel's record, an sdist's and an unqualified one are
        // matched as before, by their representative file.
        for key in [PURE, SDIST, "pkg:pypi/urllib3@2.2.2"] {
            assert!(
                !another_wheels_record(dir.path(), key, &differs).await,
                "{key}"
            );
        }
        // And a gem's record is never a wheel's.
        assert!(
            !another_wheels_record(
                dir.path(),
                "pkg:gem/nokogiri@1.19.3?artifact_id=cp313-cp313-linux-whl",
                &differs
            )
            .await
        );
    }
}
