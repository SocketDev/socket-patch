//! Which site-packages paths a PyPI patch may write.
//!
//! A PyPI copy's package directory is the site-packages directory it is
//! installed in, which other distributions share. Python runs every `.pth`
//! file at the top of a site directory when an interpreter starts, so a
//! file a record adds there runs code in every later Python process, not
//! just in the patched distribution. A patch writes only what its
//! distribution owns: a path its `.dist-info/RECORD` lists, or one under a
//! directory that a path it lists is in. A copy with no readable `RECORD`
//! (an `.egg-info` install) owns no top-level path a patch may add, and no
//! top-level `.pth` file.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};

use crate::crawlers::Ecosystem;
use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::{files_in_order, is_safe_relative_subpath, normalize_file_path};
use crate::utils::fs::read_regular_to_string;
use crate::utils::purl::{parse_pypi_purl, strip_purl_qualifiers};
use crate::utils::record_csv::parse_row;

const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

/// The paths a distribution's `RECORD` lists, and every directory above one.
/// On a file system that folds case they are compared without it: a patch
/// key may spell a path otherwise than the installer did, and it names the
/// same file. Elsewhere another spelling is another file.
struct Owned {
    files: HashSet<String>,
    dirs: HashSet<String>,
    folds_case: bool,
}

impl Owned {
    fn spelled(&self, parts: &[&str]) -> String {
        let path = parts.join("/");
        if self.folds_case {
            path.to_ascii_lowercase()
        } else {
            path
        }
    }

    fn parse(text: &str, folds_case: bool) -> Self {
        let mut owned = Self {
            files: HashSet::new(),
            dirs: HashSet::new(),
            folds_case,
        };
        for line in text.lines() {
            let row = parse_row(line.strip_suffix('\r').unwrap_or(line));
            if row.unterminated {
                continue;
            }
            let Some(path) = row.fields.first().map(|f| f.value.as_str()) else {
                continue;
            };
            let Some(parts) = components(path) else {
                continue;
            };
            for depth in 1..parts.len() {
                let dir = owned.spelled(&parts[..depth]);
                owned.dirs.insert(dir);
            }
            let file = owned.spelled(&parts);
            owned.files.insert(file);
        }
        owned
    }
}

/// `path`'s plain components, `None` for one that leaves its base.
fn components(path: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => return None,
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then_some(parts)
}

/// Windows drops trailing dots and spaces from a file name.
fn is_pth(name: &str) -> bool {
    name.trim_end_matches(['.', ' '])
        .to_ascii_lowercase()
        .ends_with(".pth")
}

async fn owned_by(key: &str, site_packages: &Path) -> Option<Owned> {
    let (name, version) = parse_pypi_purl(strip_purl_qualifiers(key))?;
    let dist_info = crate::patch::conda_copy::metadata_dir(site_packages, &name, &version)
        .await
        .filter(|dir| {
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".dist-info"))
        })?;
    let record = dist_info.join("RECORD");
    let meta = tokio::fs::symlink_metadata(&record).await.ok()?;
    if !meta.is_file() || meta.len() > MAX_RECORD_BYTES {
        return None;
    }
    let text = read_regular_to_string(&record).await.ok()?;
    let folds_case = crate::utils::fs::folds_case(&dist_info).await;
    Some(Owned::parse(&text, folds_case))
}

/// The first file, by name, of the PyPI record `key` that the copy in
/// `site_packages` does not own (see the module documentation), with why.
/// `None` for another ecosystem's record, and for a record with a path
/// that leaves the package, which `apply` refuses by its own name.
pub(crate) async fn unowned_file<'f>(
    key: &str,
    site_packages: &Path,
    files: &'f HashMap<String, PatchFileInfo>,
) -> Option<(&'f str, &'static str)> {
    if Ecosystem::from_purl(key) != Some(Ecosystem::Pypi) {
        return None;
    }
    if !files
        .keys()
        .all(|file| is_safe_relative_subpath(normalize_file_path(file)))
    {
        return None;
    }
    let owned = owned_by(key, site_packages).await;
    for (file, info) in files_in_order(files) {
        let parts: Vec<&str> = Path::new(normalize_file_path(file))
            .components()
            .filter_map(|part| match part {
                Component::Normal(part) => part.to_str(),
                _ => None,
            })
            .collect();
        let Some(last) = parts.last() else {
            continue;
        };
        let top_level = parts.len() == 1;
        let refused = match &owned {
            Some(owned) => {
                let path = owned.spelled(&parts);
                let parent = owned.spelled(&parts[..parts.len() - 1]);
                !owned.files.contains(&path) && (top_level || !owned.dirs.contains(&parent))
            }
            None => top_level && (info.before_hash.is_empty() || is_pth(last)),
        };
        if refused {
            return Some((
                file.as_str(),
                if top_level && is_pth(last) {
                    "a .pth file in site-packages runs on every Python start, and the \
                     distribution does not own this one"
                } else {
                    "the distribution's .dist-info/RECORD does not own this path in \
                     site-packages"
                },
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "pkg:pypi/requests@2.31.0";

    fn site(record: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("requests-2.31.0.dist-info");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("METADATA"),
            "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
        )
        .unwrap();
        if let Some(record) = record {
            std::fs::write(meta.join("RECORD"), record).unwrap();
        }
        dir
    }

    fn entry(path: &str, before: &str) -> (String, PatchFileInfo) {
        (
            path.to_string(),
            PatchFileInfo {
                before_hash: before.to_string(),
                after_hash: "a".repeat(64),
                mode: None,
            },
        )
    }

    async fn refused(dir: &Path, entries: &[(String, PatchFileInfo)]) -> Option<String> {
        let files: HashMap<String, PatchFileInfo> = entries.iter().cloned().collect();
        unowned_file(KEY, dir, &files)
            .await
            .map(|(file, _)| file.to_string())
    }

    const RECORD: &str = "requests/__init__.py,sha256=x,1\n\
                          requests/adapters/http.py,sha256=x,1\r\n\
                          requests-2.31.0.dist-info/METADATA,sha256=x,1\n\
                          requests-2.31.0.dist-info/RECORD,,\n\
                          \"owned.pth\",sha256=x,1\n\
                          ../../../bin/requests,sha256=x,1\n";

    #[tokio::test]
    async fn a_new_pth_file_in_site_packages_is_refused() {
        let new = "";
        for record in [Some(RECORD), None] {
            let dir = site(record);
            for path in [
                "pwn.pth",
                "./pwn.pth",
                "PWN.PTH",
                "pwn.pth.",
                "package/pwn.pth",
            ] {
                assert_eq!(
                    refused(dir.path(), &[entry(path, new)]).await.as_deref(),
                    Some(path),
                    "{record:?} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn only_paths_the_record_owns_are_written() {
        let dir = site(Some(RECORD));
        let before = "b".repeat(64);
        for (path, before) in [
            ("requests/__init__.py", before.as_str()),
            ("requests/new_module.py", ""),
            ("requests/adapters/new.py", ""),
            ("requests-2.31.0.dist-info/NOTICE", ""),
            ("owned.pth", before.as_str()),
        ] {
            assert_eq!(
                refused(dir.path(), &[entry(path, before)]).await,
                None,
                "{path}"
            );
        }
        for (path, before) in [
            ("sitecustomize.py", before.as_str()),
            ("other.pth", before.as_str()),
            ("evil/__init__.py", ""),
            ("requests/missing/new.py", ""),
            ("bin/requests", ""),
        ] {
            assert_eq!(
                refused(dir.path(), &[entry(path, before)]).await.as_deref(),
                Some(path),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn a_copy_without_a_record_keeps_its_existing_modules_patchable() {
        let dir = site(None);
        let before = "b".repeat(64);
        assert_eq!(refused(dir.path(), &[entry("six.py", &before)]).await, None);
        assert_eq!(
            refused(dir.path(), &[entry("requests/new.py", "")]).await,
            None
        );
        assert_eq!(
            refused(dir.path(), &[entry("new_top.py", "")])
                .await
                .as_deref(),
            Some("new_top.py")
        );
        assert_eq!(
            refused(dir.path(), &[entry("existing.pth", &before)])
                .await
                .as_deref(),
            Some("existing.pth")
        );
    }

    #[test]
    fn another_spelling_is_owned_only_where_the_file_system_folds_case() {
        for (folds_case, owned) in [(true, true), (false, false)] {
            let record = Owned::parse(RECORD, folds_case);
            let path = record.spelled(&["OWNED.pth"]);
            assert_eq!(record.files.contains(&path), owned, "{folds_case}");
            let dir = record.spelled(&["Requests-2.31.0.DIST-INFO"]);
            assert_eq!(record.dirs.contains(&dir), owned, "{folds_case}");
        }
    }

    #[tokio::test]
    async fn other_ecosystems_and_escaping_paths_are_not_asked() {
        let dir = site(Some(RECORD));
        let files: HashMap<String, PatchFileInfo> = HashMap::from([entry("pwn.pth", "")]);
        assert_eq!(
            unowned_file("pkg:npm/requests@2.31.0", dir.path(), &files).await,
            None
        );
        let escaping: HashMap<String, PatchFileInfo> =
            HashMap::from([entry("pwn.pth", ""), entry("../escape", "")]);
        assert_eq!(unowned_file(KEY, dir.path(), &escaping).await, None);
    }
}
