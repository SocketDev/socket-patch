//! Copies of a patched member that a multi-release jar holds under
//! `META-INF/versions/<n>/` and that the patch does not change.
//!
//! A patch record lists the members it changes (`a/B.class`). A
//! multi-release jar may hold the same class again per Java release
//! (`META-INF/versions/9/a/B.class`), and a runtime of that release or later
//! loads that copy **instead of** the base entry. When the record does not
//! list the versioned copy and its bytes are not the patched ones, the
//! patched class is in the jar and the code that runs is still the old one.
//! [`check_jar`] finds those copies; the patch service is expected to list
//! them, and this is the check that it did.
//!
//! # What a JVM loads
//!
//! The rules are those of `java.util.jar.JarFile` (`isMultiRelease`,
//! `getVersionedEntry`) and `java.util.zip.ZipFile.Source`
//! (`getMetaVersion`), read in the OpenJDK 11, 17 and 21 sources and the
//! current ones, and run against OpenJDK 11, 17, 21 and 26:
//!
//! * Versioned entries count only in a jar whose manifest says so
//!   ([`jar_manifest::is_multi_release`]): a main attribute
//!   `Multi-Release` with the value `true`, both in any letter case.
//!   Without it, or with any other value, or with no manifest, the entries
//!   under `META-INF/versions/` are never read. The manifest is the entry
//!   named `META-INF/MANIFEST.MF` in any letter case, the last one in the
//!   central directory when there are several.
//! * A versioned entry is looked up under exactly
//!   `META-INF/versions/<n>/<name>`: that spelling, `<n>` a decimal number
//!   with no leading zero. `meta-inf/versions/9/…`, `versions/09/…` and
//!   `versions/x/…` are never loaded.
//! * A Java N runtime loads `<name>` from the highest `<n>` that is at most
//!   N and holds it, and from the base entry when none does. So every
//!   versioned copy is what some runtime loads, and a copy under a higher
//!   `<n>` overrides one under a lower `<n>` as it overrides the base.
//! * `<n>` starts at [`FIRST_VERSIONED`], 8, not at 9. The JAR
//!   specification and the `JarFile` documentation say `8 < n`, and OpenJDK
//!   11 ignores `META-INF/versions/8/`. OpenJDK 17, 21 and 26 load it: their
//!   lookup stops only below the base version, which is 8. A copy there is
//!   one a current runtime runs. Directories 7 and below are ignored by all
//!   of them.
//! * A `<name>` that starts with `META-INF/` is never looked up as a
//!   versioned entry: `META-INF/versions/9/META-INF/x` does not override
//!   `META-INF/x`.
//!
//! (`-Djdk.util.jar.enableMultiRelease=force` makes a runtime read
//! versioned entries without the manifest attribute. That is a setting of
//! one JVM invocation, which no file of the jar or of a project records;
//! it is not considered here.)
//!
//! # What counts as unpatched
//!
//! A versioned entry that overrides a member the record changes is fine
//! when the record lists that exact path (the member check holds it to its
//! own `afterHash`), or when its bytes are the patched ones of a member it
//! overrides. Anything else is an unpatched copy a runtime loads. A
//! versioned copy of a member the record does not change is not looked at.
//!
//! # Cost
//!
//! The names come from the central directory alone: no entry is read to
//! list them. The manifest is inflated only when the jar holds a versioned
//! entry that could be such a copy, and then only those entries are hashed,
//! within the limits of [`super::jar_members`]. (Reading a member by name
//! makes the reader look at each entry's own header once; a jar with no
//! such copy never gets there.)
//!
//! An entry the directory lists and nothing can read (its own header does
//! not parse) is not passed over: when it is a versioned copy of a patched
//! member, or the manifest of a jar that holds one, the copy is reported
//! as one that could not be checked.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::jar_manifest::{self, MANIFEST};
use super::jar_members::Jar;
use crate::manifest::schema::PatchFileInfo;
use crate::patch::apply::normalize_file_path;

/// A multi-release jar holds a copy of a patched member, under
/// `META-INF/versions/<n>/`, that the patch does not change (or the jar
/// could not be read to rule that out). The patched member is in place; a
/// runtime that loads the versioned copy runs the unpatched code.
pub const UNPATCHED_COPY: &str = "multi_release_unpatched_copy";

/// The lowest `<n>` of `META-INF/versions/<n>/` that some JVM loads (see
/// the module docs: OpenJDK 17 and later load 8).
const FIRST_VERSIONED: u32 = 8;

const VERSIONS: &str = "META-INF/versions/";
const META_INF: &str = "META-INF/";

/// How many versioned paths [`Finding::describe`] spells out per member.
const SHOWN: usize = 3;

/// One patched member and the versioned entries that override it without
/// carrying the patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedCopies {
    /// The member as the record names it.
    pub member: String,
    /// `META-INF/versions/<n>/…`, lowest `<n>` first.
    pub paths: Vec<String>,
}

/// What [`check_jar`] found in a jar that is not clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// By member name. Empty only when the jar itself could not be opened.
    pub copies: Vec<VersionedCopies>,
    /// Set when the copies could not be judged: the manifest that says
    /// whether a runtime reads them, or a copy itself, could not be read.
    /// They may be unpatched copies a runtime loads; a jar that is not
    /// checked is not taken for patched.
    pub unchecked: Option<String>,
}

impl Finding {
    /// Whether an unpatched copy is established: the jar was read, a
    /// runtime reads its versioned entries, and one of them is not the
    /// patch's. Otherwise the jar, or a copy in it, could not be checked:
    /// there may be no such copy, and nothing shows it.
    pub fn established(&self) -> bool {
        self.unchecked.is_none()
    }

    /// Why `vex` writes no statement for the jar, as a clause to follow
    /// [`Self::describe`]: what would clear it differs between a copy that
    /// is there and a jar that could not be checked.
    pub fn no_statement(&self) -> &'static str {
        match self.established() {
            true => "no statement is emitted until the patch changes that copy as well",
            false => "no statement is emitted for a jar that could not be checked",
        }
    }

    /// The finding as a clause about the jar `jar` (a file name or a path),
    /// with no closing stop.
    pub fn describe(&self, jar: &str) -> String {
        let Some(first) = self.copies.first() else {
            let why = self.unchecked.as_deref().unwrap_or("it cannot be read");
            return format!(
                "{jar} could not be checked for unpatched copies of the patched members under \
                 META-INF/versions ({why}); a Java runtime may load such a copy instead of the \
                 patched member"
            );
        };
        let mut paths: Vec<&str> = first.paths.iter().take(SHOWN).map(String::as_str).collect();
        if first.paths.len() > SHOWN {
            paths.push("…");
        }
        let paths = paths.join(", ");
        let more = match self.copies.len() - 1 {
            0 => String::new(),
            1 => " (and of 1 more patched member)".to_string(),
            n => format!(" (and of {n} more patched members)"),
        };
        let member = &first.member;
        match &self.unchecked {
            None => format!(
                "{jar} carries an unpatched copy of {member} at {paths}{more}; it is a \
                 multi-release jar, so a Java runtime of that release or later loads that \
                 copy, not the patched one"
            ),
            Some(why) => format!(
                "{jar} could not be checked for unpatched copies of the patched members under \
                 META-INF/versions ({why}); it holds {member} again at {paths}{more}, which a \
                 Java runtime may load instead of the patched one"
            ),
        }
    }
}

/// `(n, name)` when `entry` is `META-INF/versions/<n>/<name>` as a JVM
/// looks a versioned entry up (see the module docs).
fn versioned(entry: &str) -> Option<(u32, &str)> {
    let (digits, name) = entry.strip_prefix(VERSIONS)?.split_once('/')?;
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // The JDK keeps the number in an `int`.
    let n = u32::try_from(digits.parse::<i32>().ok()?).ok()?;
    (n >= FIRST_VERSIONED
        && !name.is_empty()
        && !name.ends_with('/')
        && !name.starts_with(META_INF))
    .then_some((n, name))
}

/// A member the record changes, as the entry a runtime resolves its class
/// or resource name to.
struct Patched<'a> {
    /// The member as the record names it (normalized).
    member: &'a str,
    /// The `<n>` of a versioned member; 0 for a base entry, which every
    /// versioned copy overrides.
    release: u32,
    after_hash: &'a str,
}

/// The versioned copies of the members `files` changes that the jar `jar`
/// holds without the patch; `None` when it holds none a runtime loads.
///
/// `files` is a member-keyed record (see [`super::jvm_jar::classify`]). The
/// jar is one whose listed members already verify: this looks only at
/// entries the record does not list.
pub(crate) fn check_jar<R: Read + Seek>(
    jar: &mut Jar<R>,
    files: &HashMap<String, PatchFileInfo>,
) -> Option<Finding> {
    let listed: HashSet<&str> = files.keys().map(|key| normalize_file_path(key)).collect();
    // The patched entries by the name a runtime asks for.
    let mut patched: HashMap<&str, Vec<Patched<'_>>> = HashMap::new();
    for (key, info) in files {
        let member = normalize_file_path(key);
        let (release, name) = versioned(member).unwrap_or((0, member));
        // Never looked up as a versioned entry.
        if name.starts_with(META_INF) {
            continue;
        }
        patched.entry(name).or_default().push(Patched {
            member,
            release,
            after_hash: &info.after_hash,
        });
    }
    if patched.is_empty() {
        return None;
    }

    // Names only: the versioned entries that override a patched member and
    // are not the record's own, and the manifest a JVM would read.
    struct Candidate<'a> {
        path: String,
        release: u32,
        overrides: Vec<&'a Patched<'a>>,
    }
    let mut candidates: Vec<Candidate<'_>> = Vec::new();
    let mut manifest: Option<(usize, String)> = None;
    let names = jar.member_names(|raw, index| {
        // A record names its members in UTF-8, and so does the manifest.
        let Ok(entry) = std::str::from_utf8(raw) else {
            return;
        };
        if entry.eq_ignore_ascii_case(MANIFEST)
            && manifest.as_ref().is_none_or(|(at, _)| index > *at)
        {
            manifest = Some((index, entry.to_string()));
        }
        let Some((release, name)) = versioned(entry) else {
            return;
        };
        if listed.contains(entry) {
            return;
        }
        let overrides: Vec<&Patched<'_>> = patched
            .get(name)
            .into_iter()
            .flatten()
            .filter(|p| p.release < release)
            .collect();
        if !overrides.is_empty() {
            candidates.push(Candidate {
                path: entry.to_string(),
                release,
                overrides,
            });
        }
    });
    // A name that could not be read may be such a copy's.
    if let Err(e) = names {
        return unopened(e);
    }
    if candidates.is_empty() {
        return None;
    }

    // Whether a runtime reads versioned entries of this jar at all. The
    // directory lists the manifest: one that cannot be read is not taken
    // for one that says nothing.
    let multi_release = match &manifest {
        None => Ok(false),
        Some((_, name)) => match jar.member_bytes(name) {
            Ok(Some(bytes)) => jar_manifest::is_multi_release(&bytes)
                .map_err(|why| format!("its manifest cannot be read: {why}")),
            Ok(None) => Err("its manifest cannot be read: its entry does not parse".to_string()),
            Err(e) => Err(format!("its manifest cannot be read: {e}")),
        },
    };
    let mut unchecked = match multi_release {
        Ok(false) => return None,
        Ok(true) => None,
        Err(why) => Some(why),
    };

    // A copy whose bytes are the patched ones of a member it overrides
    // carries the patch.
    candidates.sort_by(|a, b| (a.release, &a.path).cmp(&(b.release, &b.path)));
    let mut copies: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for candidate in candidates {
        match jar.member_git_sha256(&candidate.path) {
            Ok(Some(hash))
                if candidate
                    .overrides
                    .iter()
                    .any(|p| p.after_hash.eq_ignore_ascii_case(&hash)) =>
            {
                continue
            }
            Ok(Some(_)) => {}
            // The directory lists it and the reader cannot find it: its
            // own header does not parse.
            Ok(None) => {
                let path = &candidate.path;
                unchecked.get_or_insert(format!("{path} cannot be read: its entry does not parse"));
            }
            Err(e) => {
                unchecked.get_or_insert(format!("{} cannot be read: {e}", candidate.path));
            }
        }
        // Named by the lowest entry it overrides: the base member when the
        // record changes it.
        let member = candidate
            .overrides
            .iter()
            .min_by_key(|p| p.release)
            .map(|p| p.member)
            .expect("a candidate overrides a patched member");
        copies.entry(member).or_default().push(candidate.path);
    }
    if copies.is_empty() {
        return None;
    }
    Some(Finding {
        copies: copies
            .into_iter()
            .map(|(member, paths)| VersionedCopies {
                member: member.to_string(),
                paths,
            })
            .collect(),
        unchecked,
    })
}

/// A jar that could not be opened to be checked.
fn unopened(why: impl std::fmt::Display) -> Option<Finding> {
    Some(Finding {
        copies: Vec::new(),
        unchecked: Some(format!("it cannot be read: {why}")),
    })
}

/// [`check_jar`] over the jar bytes `jar`. Blocking: an async caller asks
/// [`check_bytes_off_thread`].
pub fn check_bytes(jar: &[u8], files: &HashMap<String, PatchFileInfo>) -> Option<Finding> {
    match Jar::of_bytes(jar) {
        Ok(mut jar) => check_jar(&mut jar, files),
        Err(e) => unopened(e),
    }
}

/// `check` on the blocking pool: it parses a jar's directory and inflates
/// its manifest and the copies in question, which is no work for an async
/// worker.
///
/// A check that does not finish (its task panicked, or the runtime dropped
/// it) is a finding: nothing it would have found is known, and a jar that
/// is not checked is not taken for patched. Every caller gets the same
/// answer for it, whichever command asks.
async fn off_thread(check: impl FnOnce() -> Option<Finding> + Send + 'static) -> Option<Finding> {
    match tokio::task::spawn_blocking(check).await {
        Ok(found) => found,
        Err(e) => Some(Finding {
            copies: Vec::new(),
            unchecked: Some(format!("the check did not finish ({e})")),
        }),
    }
}

/// [`check_file`] off the async workers.
pub async fn check_file_off_thread(
    path: PathBuf,
    files: HashMap<String, PatchFileInfo>,
) -> Option<Finding> {
    off_thread(move || check_file(&path, &files)).await
}

/// [`check_bytes`] off the async workers, over bytes the caller keeps.
pub async fn check_bytes_off_thread(
    jar: Arc<Vec<u8>>,
    files: HashMap<String, PatchFileInfo>,
) -> Option<Finding> {
    off_thread(move || check_bytes(&jar, &files)).await
}

/// [`check_jar`] over the jar file at `path`, read in place (the jar is
/// not held in memory). Blocking: an async caller asks
/// [`check_file_off_thread`].
pub fn check_file(path: &Path, files: &HashMap<String, PatchFileInfo>) -> Option<Finding> {
    // The guarded opener: a FIFO at the path fails instead of blocking.
    let (file, metadata) = match crate::utils::fs::open_regular_file_sync(path) {
        Ok(opened) => opened,
        Err(e) => return unopened(e),
    };
    match Jar::open(std::io::BufReader::new(file), metadata.len()) {
        Ok(mut jar) => check_jar(&mut jar, files),
        Err(e) => unopened(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::patch::jar_members::testing::jar;

    const CLASS: &str = "a/B.class";
    const V9: &str = "META-INF/versions/9/a/B.class";
    const PATCHED: &[u8] = b"class B, fixed";
    const OLD: &[u8] = b"class B, vulnerable";
    const MULTI_RELEASE: &[u8] = b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n";
    const PLAIN: &[u8] = b"Manifest-Version: 1.0\r\n\r\n";

    fn info(before: &[u8], after: &[u8]) -> PatchFileInfo {
        PatchFileInfo {
            before_hash: compute_git_sha256_from_bytes(before),
            after_hash: compute_git_sha256_from_bytes(after),
            mode: None,
        }
    }

    /// The record that changes [`CLASS`] to [`PATCHED`].
    fn record() -> HashMap<String, PatchFileInfo> {
        HashMap::from([(CLASS.to_string(), info(OLD, PATCHED))])
    }

    /// A patched jar: `manifest`, the patched [`CLASS`] and `extra`.
    fn patched(manifest: &[u8], extra: &[(&str, &[u8])]) -> Vec<u8> {
        let mut members: Vec<(&str, &[u8])> = vec![(MANIFEST, manifest), (CLASS, PATCHED)];
        members.extend_from_slice(extra);
        jar(&members)
    }

    fn found(jar: &[u8], files: &HashMap<String, PatchFileInfo>) -> Vec<(String, Vec<String>)> {
        let finding = check_bytes(jar, files).expect("a finding");
        assert_eq!(finding.unchecked, None);
        finding
            .copies
            .into_iter()
            .map(|c| (c.member, c.paths))
            .collect()
    }

    /// The case of the issue: a multi-release jar whose patched class has
    /// an unlisted, unpatched copy under `META-INF/versions/9/`.
    #[test]
    fn an_unpatched_versioned_copy_of_a_patched_class_is_found() {
        let bytes = patched(MULTI_RELEASE, &[(V9, OLD), ("a/C.class", b"c")]);
        assert_eq!(
            found(&bytes, &record()),
            [(CLASS.to_string(), vec![V9.to_string()])]
        );
        let finding = check_bytes(&bytes, &record()).unwrap();
        assert!(finding.established());
        assert_eq!(
            finding.no_statement(),
            "no statement is emitted until the patch changes that copy as well"
        );
        let text = finding.describe("b-1.0.jar");
        assert_eq!(
            text,
            "b-1.0.jar carries an unpatched copy of a/B.class at META-INF/versions/9/a/B.class; \
             it is a multi-release jar, so a Java runtime of that release or later loads that \
             copy, not the patched one"
        );
        // Read in place, a file gives the same answer.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b-1.0.jar");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(check_file(&path, &record()), check_bytes(&bytes, &record()));
        // A record key may carry the `package/` prefix.
        let prefixed = HashMap::from([(format!("package/{CLASS}"), info(OLD, PATCHED))]);
        assert_eq!(
            found(&bytes, &prefixed),
            [(CLASS.to_string(), vec![V9.to_string()])]
        );
    }

    /// A versioned copy the record lists, or whose bytes are the patched
    /// member's, carries the patch.
    #[test]
    fn a_listed_or_identical_versioned_copy_is_clean() {
        let listed = HashMap::from([
            (CLASS.to_string(), info(OLD, PATCHED)),
            (V9.to_string(), info(b"nine, old", b"nine, fixed")),
        ]);
        let bytes = patched(MULTI_RELEASE, &[(V9, b"nine, fixed")]);
        assert_eq!(check_bytes(&bytes, &listed), None);
        let same = patched(MULTI_RELEASE, &[(V9, PATCHED)]);
        assert_eq!(check_bytes(&same, &record()), None);
    }

    /// Without `Multi-Release: true` in the main section no runtime reads
    /// the versioned entries, whatever they hold.
    #[test]
    fn versioned_entries_are_inert_without_the_manifest_attribute() {
        let in_a_section: &[u8] =
            b"Manifest-Version: 1.0\r\n\r\nName: a/B.class\r\nMulti-Release: true\r\n\r\n";
        for manifest in [
            PLAIN,
            b"Manifest-Version: 1.0\r\nMulti-Release: false\r\n\r\n",
            // The value is `true` and nothing more.
            b"Manifest-Version: 1.0\r\nMulti-Release: true \r\n\r\n",
            b"Manifest-Version: 1.0\r\nMulti-Release:  true\r\n\r\n",
            b"Manifest-Version: 1.0\r\nMulti-Release: yes\r\n\r\n",
            // Wrapped onto a continuation line: the JDK never finds it.
            b"Manifest-Version: 1.0\r\nMulti-Release: tr\r\n ue\r\n\r\n",
            // A last line with no terminator is never read.
            b"Manifest-Version: 1.0\nMulti-Release: true",
            // Not a main attribute.
            in_a_section,
            // The last of two counts.
            b"Multi-Release: true\r\nMulti-Release: false\r\n\r\n",
        ] {
            let bytes = patched(manifest, &[(V9, OLD)]);
            assert_eq!(
                check_bytes(&bytes, &record()),
                None,
                "{}",
                String::from_utf8_lossy(manifest)
            );
        }
        // No manifest at all.
        let bare = jar(&[(CLASS, PATCHED), (V9, OLD)]);
        assert_eq!(check_bytes(&bare, &record()), None);
    }

    /// The attribute's name and value are read in any letter case, with any
    /// of the three line endings, and so is the manifest's own name.
    #[test]
    fn the_manifest_attribute_is_read_as_the_jdk_reads_it() {
        for manifest in [
            MULTI_RELEASE,
            b"Manifest-Version: 1.0\r\nMulti-Release: TRUE\r\n\r\n",
            b"Manifest-Version: 1.0\r\nmulti-release: True\r\n\r\n",
            b"Manifest-Version: 1.0\nMulti-Release: true\n",
            b"Manifest-Version: 1.0\rMulti-Release: true\r",
            b"Multi-Release: false\r\nMulti-Release: true\r\n\r\n",
        ] {
            let bytes = patched(manifest, &[(V9, OLD)]);
            assert_eq!(
                found(&bytes, &record()),
                [(CLASS.to_string(), vec![V9.to_string()])],
                "{}",
                String::from_utf8_lossy(manifest)
            );
        }
        let lower = jar(&[
            ("meta-inf/manifest.mf", MULTI_RELEASE),
            (CLASS, PATCHED),
            (V9, OLD),
        ]);
        assert_eq!(found(&lower, &record()).len(), 1);
        // Of two manifests the JDK reads the last one in the directory.
        let two = |first: &[u8], second: &[u8]| {
            jar(&[
                (MANIFEST, first),
                ("META-INF/Manifest.mf", second),
                (CLASS, PATCHED),
                (V9, OLD),
            ])
        };
        assert_eq!(check_bytes(&two(MULTI_RELEASE, PLAIN), &record()), None);
        assert_eq!(found(&two(PLAIN, MULTI_RELEASE), &record()).len(), 1);
    }

    /// Only `META-INF/versions/<n>/` with a plain decimal `<n>` of 8 or more
    /// is a directory a runtime reads. 8 is one: OpenJDK 17 and later load
    /// it, whatever the specification says.
    #[test]
    fn only_directories_a_runtime_reads_count() {
        for inert in [
            "META-INF/versions/7/a/B.class",
            "META-INF/versions/1/a/B.class",
            "META-INF/versions/0/a/B.class",
            "META-INF/versions/09/a/B.class",
            "META-INF/versions/x/a/B.class",
            "META-INF/versions/9x/a/B.class",
            "META-INF/versions/-9/a/B.class",
            "META-INF/versions/99999999999/a/B.class",
            "META-INF/versions//a/B.class",
            "META-INF/versions/a/B.class",
            "meta-inf/versions/9/a/B.class",
            "META-INF/Versions/9/a/B.class",
            "versions/9/a/B.class",
            "META-INF/versions/9/x/a/B.class",
        ] {
            let bytes = patched(MULTI_RELEASE, &[(inert, OLD)]);
            assert_eq!(check_bytes(&bytes, &record()), None, "{inert}");
        }
        for loaded in [
            "META-INF/versions/8/a/B.class",
            "META-INF/versions/9/a/B.class",
            "META-INF/versions/17/a/B.class",
            "META-INF/versions/2147483647/a/B.class",
        ] {
            let bytes = patched(MULTI_RELEASE, &[(loaded, OLD)]);
            assert_eq!(
                found(&bytes, &record()),
                [(CLASS.to_string(), vec![loaded.to_string()])],
                "{loaded}"
            );
        }
    }

    /// A versioned copy of a class the record does not change is none of
    /// the patch's business, and a name under `META-INF/` is never looked
    /// up as a versioned entry.
    #[test]
    fn copies_of_other_members_are_not_looked_at() {
        let bytes = patched(
            MULTI_RELEASE,
            &[
                ("a/C.class", b"c"),
                ("META-INF/versions/9/a/C.class", b"c for 9"),
                ("META-INF/versions/9/a/B$1.class", b"inner"),
                ("META-INF/versions/9/b/a/B.class", b"other package"),
            ],
        );
        assert_eq!(check_bytes(&bytes, &record()), None);
        const NOTICE: &str = "META-INF/NOTICE.txt";
        let notice = HashMap::from([(NOTICE.to_string(), info(b"old", b"new"))]);
        let bytes = jar(&[
            (MANIFEST, MULTI_RELEASE),
            (NOTICE, b"new"),
            ("META-INF/versions/9/META-INF/NOTICE.txt", b"old"),
        ]);
        assert_eq!(check_bytes(&bytes, &notice), None);
    }

    /// Every unpatched copy is named, lowest release first, and a copy
    /// under a higher release overrides a patched versioned member as it
    /// overrides the base.
    #[test]
    fn every_overriding_copy_is_named() {
        const V11: &str = "META-INF/versions/11/a/B.class";
        const V17: &str = "META-INF/versions/17/a/B.class";
        let bytes = patched(MULTI_RELEASE, &[(V17, OLD), (V9, OLD), (V11, PATCHED)]);
        assert_eq!(
            found(&bytes, &record()),
            [(CLASS.to_string(), vec![V9.to_string(), V17.to_string()])]
        );
        // The record changes the copy for 11 only: 17 overrides it, 9 and
        // the base do not.
        let only_11 = HashMap::from([(V11.to_string(), info(OLD, PATCHED))]);
        let bytes = jar(&[
            (MANIFEST, MULTI_RELEASE),
            (CLASS, OLD),
            (V9, OLD),
            (V11, PATCHED),
            (V17, OLD),
        ]);
        assert_eq!(
            found(&bytes, &only_11),
            [(V11.to_string(), vec![V17.to_string()])]
        );
        // Equal to the patched copy for 11, the one for 17 carries the patch.
        let bytes = jar(&[(MANIFEST, MULTI_RELEASE), (V11, PATCHED), (V17, PATCHED)]);
        assert_eq!(check_bytes(&bytes, &only_11), None);
        // Several members, and more paths than are spelled out.
        let two = HashMap::from([
            (CLASS.to_string(), info(OLD, PATCHED)),
            ("a/D.class".to_string(), info(b"d old", b"d new")),
        ]);
        let bytes = jar(&[
            (MANIFEST, MULTI_RELEASE),
            (CLASS, PATCHED),
            ("a/D.class", b"d new"),
            (V9, OLD),
            ("META-INF/versions/10/a/B.class", OLD),
            (V11, OLD),
            (V17, OLD),
            ("META-INF/versions/9/a/D.class", b"d old"),
        ]);
        let finding = check_bytes(&bytes, &two).unwrap();
        assert_eq!(finding.copies.len(), 2);
        assert_eq!(finding.copies[0].paths.len(), 4);
        assert!(
            finding.describe("x.jar").contains(
                "an unpatched copy of a/B.class at META-INF/versions/9/a/B.class, \
                 META-INF/versions/10/a/B.class, META-INF/versions/11/a/B.class, … (and of 1 \
                 more patched member);"
            ),
            "{}",
            finding.describe("x.jar")
        );
    }

    /// A manifest that cannot be read as one leaves the copies unjudged:
    /// they are reported as possibly unpatched, never taken for inert. With
    /// no versioned copy to judge, the manifest is not read at all.
    #[test]
    fn an_unreadable_manifest_is_reported_only_when_a_copy_depends_on_it() {
        let broken: &[u8] = b"Manifest-Version: 1.0\r\nnot a header\r\nMulti-Release: true\r\n\r\n";
        let bytes = patched(broken, &[(V9, OLD)]);
        let finding = check_bytes(&bytes, &record()).unwrap();
        assert_eq!(
            finding.copies,
            [VersionedCopies {
                member: CLASS.to_string(),
                paths: vec![V9.to_string()],
            }]
        );
        let why = finding.unchecked.clone().unwrap();
        assert!(why.starts_with("its manifest cannot be read: "), "{why}");
        let text = finding.describe("b-1.0.jar");
        assert!(
            text.starts_with(
                "b-1.0.jar could not be checked for unpatched copies of the patched members \
                 under META-INF/versions (its manifest cannot be read: "
            ) && text.ends_with(
                "it holds a/B.class again at META-INF/versions/9/a/B.class, which a Java \
                 runtime may load instead of the patched one"
            ),
            "{text}"
        );
        // The same manifest with nothing to judge, or with a copy that
        // carries the patch: clean.
        assert_eq!(check_bytes(&patched(broken, &[]), &record()), None);
        assert_eq!(
            check_bytes(&patched(broken, &[(V9, PATCHED)]), &record()),
            None
        );
        // A per-entry section the reader would refuse changes nothing.
        let odd_section: &[u8] =
            b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\nno name here\r\n\r\n";
        assert_eq!(
            found(&patched(odd_section, &[(V9, OLD)]), &record()).len(),
            1
        );
    }

    /// The central directory lists a versioned copy whose own header does
    /// not parse, so nothing can say what it holds: it is reported as a
    /// copy that could not be checked, never passed over. The same for a
    /// manifest that is listed and cannot be read.
    #[test]
    fn an_entry_the_directory_lists_and_nothing_can_read_is_not_clean() {
        use crate::patch::jar_members::testing::break_local_header;
        let mut bytes = patched(MULTI_RELEASE, &[(V9, OLD)]);
        break_local_header(&mut bytes, V9);
        let finding = check_bytes(&bytes, &record()).expect("a finding");
        assert_eq!(
            finding.copies,
            [VersionedCopies {
                member: CLASS.to_string(),
                paths: vec![V9.to_string()],
            }]
        );
        let why = finding.unchecked.expect("not judged");
        assert!(why.starts_with(&format!("{V9} cannot be read")), "{why}");

        let mut bytes = patched(MULTI_RELEASE, &[(V9, OLD)]);
        break_local_header(&mut bytes, MANIFEST);
        let finding = check_bytes(&bytes, &record()).expect("a finding");
        assert_eq!(finding.copies.len(), 1);
        let why = finding.unchecked.expect("not judged");
        assert!(why.starts_with("its manifest cannot be read"), "{why}");

        // An unreadable entry that is no copy of a patched member, in a jar
        // with no such copy, is none of this check's business.
        let mut bytes = patched(MULTI_RELEASE, &[("a/C.class", b"c")]);
        break_local_header(&mut bytes, "a/C.class");
        assert_eq!(check_bytes(&bytes, &record()), None);
    }

    /// Bytes that are no jar are not taken for a clean one.
    #[test]
    fn a_jar_that_cannot_be_opened_is_not_clean() {
        let finding = check_bytes(b"not a zip archive", &record()).unwrap();
        assert!(finding.copies.is_empty());
        assert!(finding.unchecked.is_some());
        assert!(finding
            .describe("b-1.0.jar")
            .starts_with("b-1.0.jar could not be checked for unpatched copies"));
        let dir = tempfile::tempdir().unwrap();
        let missing = check_file(&dir.path().join("absent.jar"), &record()).unwrap();
        assert!(missing.copies.is_empty() && missing.unchecked.is_some());
    }

    /// A check that dies has found nothing, and that is not "nothing to
    /// find": it comes back as a jar that could not be checked, to `apply`
    /// as to `apply --check` and `vex`. One that finishes is passed on as
    /// it is.
    #[tokio::test]
    async fn a_check_that_does_not_finish_is_not_clean() {
        let died = off_thread(|| panic!("the zip reader gave up"))
            .await
            .expect("a finding");
        assert!(died.copies.is_empty() && !died.established());
        assert_eq!(
            died.no_statement(),
            "no statement is emitted for a jar that could not be checked"
        );
        let why = died.unchecked.clone().expect("not judged");
        assert!(why.starts_with("the check did not finish ("), "{why}");
        assert!(
            died.describe("b-1.0.jar").starts_with(
                "b-1.0.jar could not be checked for unpatched copies of the patched members \
                 under META-INF/versions (the check did not finish ("
            ),
            "{}",
            died.describe("b-1.0.jar")
        );
        assert_eq!(off_thread(|| None).await, None);

        // Over a file and over bytes, off the async workers.
        let bytes = patched(MULTI_RELEASE, &[(V9, OLD)]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b-1.0.jar");
        std::fs::write(&path, &bytes).unwrap();
        let expected = check_bytes(&bytes, &record());
        assert!(expected.is_some());
        assert_eq!(check_file_off_thread(path, record()).await, expected);
        let shared = Arc::new(bytes);
        assert_eq!(
            check_bytes_off_thread(Arc::clone(&shared), record()).await,
            expected
        );
        assert_eq!(Arc::strong_count(&shared), 1);
    }

    #[test]
    fn the_versioned_entry_grammar() {
        assert_eq!(
            versioned("META-INF/versions/9/a/B.class"),
            Some((9, "a/B.class"))
        );
        assert_eq!(versioned("META-INF/versions/21/x"), Some((21, "x")));
        for not in [
            "a/B.class",
            "META-INF/versions/9/",
            "META-INF/versions/9",
            "META-INF/versions/9/dir/",
            "META-INF/versions/9/META-INF/x",
            "META-INF/versions/+9/x",
            "META-INF/versions/ 9/x",
        ] {
            assert_eq!(versioned(not), None, "{not}");
        }
    }
}
