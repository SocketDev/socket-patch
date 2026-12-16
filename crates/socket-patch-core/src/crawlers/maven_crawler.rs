use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::gradle_cache;
use super::jvm_cache::{self, JvmCacheLayout, JvmCacheRoot};
use super::types::{CrawledPackage, CrawlerOptions};
use super::walk_pool::{par_map, run_walk};
use crate::formats::maven::declared_maven::{release, DeclaredMaven, RootDirectory};
use crate::gradle::graph::MavenLocal;
use crate::gradle::home::GradleHome;
use crate::gradle::{Env, Os};
use crate::utils::fs::is_dir;
use crate::vendor::jvm::layout::{self, BuildTool};

#[cfg(test)]
mod local_repo_tests;
#[cfg(test)]
mod oracle;
#[cfg(test)]
mod scala_cache_tests;
mod settings_mirrors;

pub(crate) use settings_mirrors::settings_mirror_sets;

/// How many `.pom` paths the parallel parse takes at a time. Every phase
/// stays in walk order whatever the chunk, so this only bounds peak
/// memory: a real `~/.m2` holds 10-50k artifacts (corporate caches many
/// times that, and a GAV dir commonly holds more than one `.pom`), and
/// buffering every path and every parse result before the dedup would put
/// tens of megabytes on a scan that runs eight other crawlers beside it.
const POM_PARSE_CHUNK: usize = 1024;

// ---------------------------------------------------------------------------
// POM XML minimal parser
// ---------------------------------------------------------------------------

/// The tag needles for one POM element, built at compile time so the
/// per-line matching allocates nothing.
struct Element {
    /// `<name` — an opening tag's prefix ([`opening_tag_needle`]).
    open: &'static str,
    /// `</name` — a closing tag's prefix ([`closing_tag_needle`]).
    close: &'static str,
    /// `<name>` / `</name>` — a single-line value ([`xml_value_needles`]).
    value_open: &'static str,
    value_close: &'static str,
}

macro_rules! element {
    ($name:literal) => {
        Element {
            open: concat!("<", $name),
            close: concat!("</", $name),
            value_open: concat!("<", $name, ">"),
            value_close: concat!("</", $name, ">"),
        }
    };
}

const GROUP_ID: Element = element!("groupId");
const ARTIFACT_ID: Element = element!("artifactId");
const VERSION: Element = element!("version");
const PARENT: Element = element!("parent");

/// Sections whose `groupId`/`artifactId`/`version` are never the project's.
const SKIP_SECTIONS: [Element; 11] = [
    element!("dependencies"),
    element!("build"),
    element!("profiles"),
    element!("reporting"),
    element!("dependencyManagement"),
    element!("pluginManagement"),
    element!("modules"),
    element!("distributionManagement"),
    element!("repositories"),
    element!("pluginRepositories"),
    // Free-form (xs:any): a property may be named exactly `version`/
    // `groupId`/`artifactId` (Maven warns but permits it) and would
    // otherwise win first-match extraction over the project's own
    // coordinates. Project coordinates never live in <properties>,
    // so skipping it can only prevent leaks.
    element!("properties"),
];

/// Extract the text value between `<element>` and `</element>` on a single line.
#[cfg(test)]
fn extract_xml_value(line: &str, element: &str) -> Option<String> {
    xml_value_needles(line, &format!("<{element}>"), &format!("</{element}>"))
}

/// [`extract_xml_value`] over prebuilt `<element>` / `</element>` needles.
fn xml_value_needles(line: &str, open: &str, close: &str) -> Option<String> {
    let start = line.find(open)?;
    let value_start = start + open.len();
    let end = line[value_start..].find(close)?;
    let value = line[value_start..value_start + end].trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Strip the commented-out portions of a single line, threading the
/// `in_comment` state across lines so multi-line `<!-- ... -->` blocks are
/// handled. XML comments do not nest, so we always close on the first `-->`.
///
/// This runs before any tag matching: POM files routinely carry license
/// headers and commented-out `<dependency>`/`<build>` snippets, and naive
/// substring matching would otherwise miscount skip-section depth (e.g. a
/// comment containing `</build>` could "close" a block that is still open
/// and leak a plugin's coordinates as the project's).
fn strip_comment_spans<'a>(line: &'a str, in_comment: &mut bool) -> Cow<'a, str> {
    // The common line: no comment open and none starting — nothing to strip.
    if !*in_comment && !line.contains("<!--") {
        return Cow::Borrowed(line);
    }
    let mut out = String::new();
    let mut rest = line;
    loop {
        if *in_comment {
            match rest.find("-->") {
                Some(end) => {
                    rest = &rest[end + 3..];
                    *in_comment = false;
                }
                None => return Cow::Owned(out), // remainder of the line is inside a comment
            }
        } else {
            match rest.find("<!--") {
                Some(start) => {
                    out.push_str(&rest[..start]);
                    rest = &rest[start + 4..];
                    *in_comment = true;
                }
                None => {
                    out.push_str(rest);
                    return Cow::Owned(out);
                }
            }
        }
    }
}

/// Find the first *real* opening tag for `element` on this line and report
/// whether it self-closes (`Some(true)` for `<dependencies/>`, `Some(false)`
/// for a plain `<dependencies>` or `<dependencies foo="x">`); `None` if there
/// is no opening tag at all.
///
/// "Real" means there is a tag boundary immediately after the element name —
/// `>`, `/`, whitespace, or end-of-line. This is critical: a bare substring
/// match would prefix-match a *different* element such as `<buildtools>` as if
/// it opened `<build>`. Because the corresponding close `</buildtools>` never
/// equals `</build>`, that phantom open would never be matched by a close and
/// would leak the entire remainder of the document into the skip section,
/// dropping the project's real coordinates.
#[cfg(test)]
fn opening_tag(line: &str, element: &str) -> Option<bool> {
    opening_tag_needle(line, &format!("<{element}"))
}

/// [`opening_tag`] over a prebuilt `<element` needle.
fn opening_tag_needle(line: &str, needle: &str) -> Option<bool> {
    let mut from = 0;
    while let Some(rel) = line[from..].find(needle) {
        let pos = from + rel;
        let after = &line[pos + needle.len()..];
        match after.chars().next() {
            // Tag name runs to the end of the line (attributes continue on the
            // next line): a real, non-self-closing open.
            None => return Some(false),
            Some(c) if c == '>' || c == '/' || c.is_whitespace() => {
                let self_closes = match after.find('>') {
                    Some(gt) => after[..gt].trim_end().ends_with('/'),
                    None => false,
                };
                return Some(self_closes);
            }
            // Prefix match of a longer name (`<buildtools>`): keep scanning for
            // a genuine `<build>`/`<build ...>`/`<build/>` later on the line.
            _ => from = pos + needle.len(),
        }
    }
    None
}

/// Does this line contain a *real* closing tag `</element>` (tolerating
/// whitespace before `>`, e.g. `</build >`)? The boundary `>` is required, so
/// `</buildtools>` is not treated as a close of `</build>` — mirroring the
/// boundary discipline of [`opening_tag`].
#[cfg(test)]
fn contains_closing_tag(line: &str, element: &str) -> bool {
    closing_tag_needle(line, &format!("</{element}"))
}

/// [`contains_closing_tag`] over a prebuilt `</element` needle.
fn closing_tag_needle(line: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(rel) = line[from..].find(needle) {
        let pos = from + rel;
        let after = &line[pos + needle.len()..];
        if after.trim_start().starts_with('>') {
            return true;
        }
        from = pos + needle.len();
    }
    false
}

/// Parse `groupId`, `artifactId`, and `version` from a POM XML file.
///
/// Uses a simple line-based parser — no XML crate dependency.
/// Tracks nesting depth to skip `<dependencies>`, `<build>`, `<profiles>`, etc.
/// Extracts top-level `<groupId>`, `<artifactId>`, `<version>` from `<project>`.
/// Falls back to `<parent>` block for groupId if missing at top level.
/// Returns `None` for property references (`${...}`).
pub fn parse_pom_group_artifact_version(content: &str) -> Option<(String, String, String)> {
    let mut group_id: Option<String> = None;
    let mut artifact_id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut parent_group_id: Option<String> = None;

    let mut in_parent = false;
    let mut in_comment = false;
    let mut skip_depth: u32 = 0;

    for line in content.lines() {
        let cleaned = strip_comment_spans(line, &mut in_comment);
        let trimmed = cleaned.trim();
        // Every open, close and value below needs a `<`: a tag-free line
        // (text, attribute continuations, the inside of a comment) changes
        // no state.
        if !trimmed.contains('<') {
            continue;
        }

        // Check for skip section open/close. A tag that opens and closes on
        // the same line (`<modules></modules>`) or self-closes
        // (`<dependencies/>`) leaves the depth unchanged; only a lone open
        // increments and a lone close decrements.
        //
        // Any line carrying a close tag still holds that section's content up
        // to the close (`<version>9.9</version></dependencies>`, or a whole
        // compact `<dependencies>...</dependencies>` block), so it must not
        // reach extraction even once the depth is back to 0 — otherwise a
        // dependency's coordinates leak as the project's. A coordinate that
        // legitimately follows a close on the same line is sacrificed to
        // `None`, which scan rescues via the directory-path fallback.
        let mut saw_section_close = false;
        for section in &SKIP_SECTIONS {
            let open = opening_tag_needle(trimmed, section.open);
            let has_open = open.is_some();
            let has_close = closing_tag_needle(trimmed, section.close);
            saw_section_close |= has_close;
            if has_open && !has_close && open != Some(true) {
                skip_depth += 1;
            } else if has_close && !has_open {
                skip_depth = skip_depth.saturating_sub(1);
            }
        }

        if skip_depth > 0 || saw_section_close {
            continue;
        }

        // Track parent section (a self-closing `<parent/>` carries no
        // coordinates, so it never opens a parent block).
        let parent_open = opening_tag_needle(trimmed, PARENT.open);
        let parent_close = closing_tag_needle(trimmed, PARENT.close);
        if parent_open.is_some() && !parent_close && parent_open != Some(true) {
            in_parent = true;
            continue;
        }
        if parent_close {
            in_parent = false;
            continue;
        }

        if in_parent {
            if parent_group_id.is_none() {
                if let Some(val) =
                    xml_value_needles(trimmed, GROUP_ID.value_open, GROUP_ID.value_close)
                {
                    if val.contains("${") {
                        // Property reference in parent — skip
                    } else {
                        parent_group_id = Some(val);
                    }
                }
            }
            continue;
        }

        // Extract top-level coordinates
        if group_id.is_none() {
            if let Some(val) = xml_value_needles(trimmed, GROUP_ID.value_open, GROUP_ID.value_close)
            {
                if val.contains("${") {
                    return None;
                }
                group_id = Some(val);
            }
        }
        if artifact_id.is_none() {
            if let Some(val) =
                xml_value_needles(trimmed, ARTIFACT_ID.value_open, ARTIFACT_ID.value_close)
            {
                if val.contains("${") {
                    return None;
                }
                artifact_id = Some(val);
            }
        }
        if version.is_none() {
            if let Some(val) = xml_value_needles(trimmed, VERSION.value_open, VERSION.value_close) {
                if val.contains("${") {
                    return None;
                }
                version = Some(val);
            }
        }
        // All three are first-match: once set, later lines can neither
        // replace them nor reach a `${` refusal, and a parent groupId only
        // fills a missing top-level one.
        if group_id.is_some() && artifact_id.is_some() && version.is_some() {
            break;
        }
    }

    // Fall back to parent groupId
    let final_group_id = group_id.or(parent_group_id)?;
    let final_artifact_id = artifact_id?;
    let final_version = version?;

    if final_group_id.is_empty() || final_artifact_id.is_empty() || final_version.is_empty() {
        return None;
    }

    Some((final_group_id, final_artifact_id, final_version))
}

// ---------------------------------------------------------------------------
// Path coordinate helpers
// ---------------------------------------------------------------------------

/// Extract Maven coordinates from a directory path relative to the repository root.
///
/// The Maven repository layout is: `<groupId-as-path>/<artifactId>/<version>/`
/// e.g. `org/apache/commons/commons-lang3/3.12.0/`
fn parse_path_coordinates(
    version_dir: &Path,
    repo_root: &Path,
) -> Option<(String, String, String)> {
    let rel = version_dir.strip_prefix(repo_root).ok()?;
    let components: Vec<&str> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();

    if components.len() < 3 {
        return None;
    }

    let version = components[components.len() - 1].to_string();
    let artifact_id = components[components.len() - 2].to_string();
    let group_parts = &components[..components.len() - 2];
    let group_id = group_parts.join(".");

    if group_id.is_empty() || artifact_id.is_empty() || version.is_empty() {
        return None;
    }

    Some((group_id, artifact_id, version))
}

/// The coordinates a canonical repository layout spells out for one `.pom`
/// file: `<group path>/<artifactId>/<version>/<artifactId>-<version>.pom`,
/// relative to the repository root. `None` when the path is not that shape
/// and the POM has to be read instead:
///
/// - fewer than four components (no group segment at all, or a stray
///   `.pom` in the root) — nothing to take the coordinates from;
/// - a file name that is not exactly `<artifactId>-<version>.pom` for the
///   two directories above it (a SNAPSHOT dir's timestamped
///   `a-1.0-20240101.120000-1.pom`, a hand-placed `extra.pom`);
/// - a component that is not UTF-8 or not a plain name;
/// - a group segment that itself holds a `.` (`org.acme/lib/1.0/...`),
///   which reads the same as a nested `org/acme/` group but is not the
///   layout Maven writes, so its content decides.
///
/// Maven itself writes every POM it resolves at exactly this path, so on a
/// real `~/.m2` — scanned from its repository root — the answer equals what
/// the POM's own coordinates say, and the scan takes it without opening the
/// file once [`LayoutTrust`] has confirmed the root. The case where the two
/// differ under a confirmed root is a POM at a canonical path whose contents
/// disagree with its directory (hand-placed, or a legacy upstream POM with
/// mismatched coordinates): it reports the directory's coordinates.
fn canonical_layout_coordinates(pom: &Path, repo_root: &Path) -> Option<(String, String, String)> {
    let rel = pom.strip_prefix(repo_root).ok()?;
    let mut components: Vec<&str> = Vec::new();
    for component in rel.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name.to_str()?),
            _ => return None,
        }
    }
    let [group @ .., artifact_id, version, file] = components.as_slice() else {
        return None;
    };
    if group.is_empty() || group.iter().any(|segment| segment.contains('.')) {
        return None;
    }
    let spelled = file
        .strip_suffix(".pom")?
        .strip_prefix(artifact_id)?
        .strip_prefix('-')?;
    if spelled != *version {
        return None;
    }
    Some((
        group.join("."),
        artifact_id.to_string(),
        version.to_string(),
    ))
}

/// How many canonical POMs of one top-level group directory
/// [`LayoutTrust`] reads, at most, looking for one whose content parses.
/// Past that the directory stays unconfirmed (content-first, as before
/// MVN-1) rather than reading on, serially, through a tree of unparseable
/// POMs.
const LAYOUT_TRUST_ATTEMPTS: u8 = 8;

/// Whether the path of a canonical POM ([`canonical_layout_coordinates`])
/// may stand in for its content — confirmed per top-level group directory
/// of one repository root (`org`, `com`, `io`, ...).
///
/// The canonical path only spells the right group when the scan root IS
/// the repository root. A `--global-prefix` / `MAVEN_REPO_LOCAL` one level
/// too high (`~/.m2`) would prepend `repository.` to every group, and a
/// subtree root (`~/.m2/repository/org`) would drop `org.` — where the
/// content-first parse still read the right coordinates. So the first
/// canonical POM (walk order) of each top-level directory whose content
/// parses decides it: content equal to the path confirms the directory,
/// and every later canonical POM under it is taken from its path; content
/// that disagrees leaves the directory content-first, exactly the pre-MVN-1
/// scan. A directory whose canonical POMs never parse (within
/// [`LAYOUT_TRUST_ATTEMPTS`]) stays content-first too — for those the
/// content-first answer is the directory path anyway.
#[derive(Default)]
struct LayoutTrust {
    dirs: HashMap<String, TrustVerdict>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrustVerdict {
    Trusted,
    Untrusted,
    /// No sampled POM parsed yet; how many were read.
    Unsettled(u8),
}

impl LayoutTrust {
    /// A trust that starts with `trusted` top-level directories confirmed,
    /// so a test can pin what a confirmed directory does with a POM that
    /// walk order might otherwise have sampled first.
    #[cfg(test)]
    fn trusting(trusted: &[&str]) -> Self {
        Self {
            dirs: trusted
                .iter()
                .map(|dir| ((*dir).to_string(), TrustVerdict::Trusted))
                .collect(),
        }
    }

    /// The top-level group directory of canonical coordinates: the group's
    /// first segment (canonical group segments never hold a `.`).
    fn dir_of(gav: &(String, String, String)) -> &str {
        gav.0.split('.').next().unwrap_or_default()
    }

    /// Whether `gav`, a canonical path's coordinates, may be taken as is.
    fn trusts(&self, gav: &(String, String, String)) -> bool {
        self.dirs.get(Self::dir_of(gav)) == Some(&TrustVerdict::Trusted)
    }

    /// Settle what one chunk's canonical POMs (in walk order, `None` for
    /// the off-shape ones) can settle, reading at most one POM per
    /// unsettled directory that parses — serially, so the verdict is the
    /// same for every chunk size and thread count.
    fn settle<'a>(
        &mut self,
        poms: impl IntoIterator<Item = (&'a Path, Option<&'a (String, String, String)>)>,
    ) {
        for (path, gav) in poms {
            let Some(gav) = gav else {
                continue;
            };
            let attempts = match self.dirs.get(Self::dir_of(gav)) {
                None => 0,
                Some(TrustVerdict::Unsettled(n)) if *n < LAYOUT_TRUST_ATTEMPTS => *n,
                Some(_) => continue,
            };
            let verdict = match std::fs::read_to_string(path)
                .ok()
                .and_then(|content| parse_pom_group_artifact_version(&content))
            {
                Some(content) if content == *gav => TrustVerdict::Trusted,
                Some(_) => TrustVerdict::Untrusted,
                None => TrustVerdict::Unsettled(attempts + 1),
            };
            self.dirs.insert(Self::dir_of(gav).to_string(), verdict);
        }
    }
}

/// A Coursier per-repository root as a cache root: tagged with the layout
/// its path spells, so `find_by_purls` (which recovers the layout from the
/// path alone) resolves it the same way. A repository at the host itself
/// (`<cache>/https/<host>`) spells Maven2, which crawls it identically; one
/// whose path happens to spell Ivy or Gradle is left for
/// [`jvm_cache::push_classified`] to skip.
fn coursier_repo_root(path: PathBuf) -> JvmCacheRoot {
    let layout = match JvmCacheLayout::classify(&path) {
        JvmCacheLayout::Maven2 => JvmCacheLayout::Maven2,
        _ => JvmCacheLayout::Coursier,
    };
    JvmCacheRoot::new(path, layout)
}

// ---------------------------------------------------------------------------
// Cache roots
// ---------------------------------------------------------------------------

/// The JVM caches a run resolves against: the Maven local repository and
/// the Gradle user home. [`JvmEnv::from_process`] reads the process
/// environment, [`JvmEnv::for_project`] also the project's
/// `.mvn/maven.config`; [`JvmEnv::resolve`] an explicit one (tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JvmEnv {
    /// The Maven local repository (see [`MavenCrawler::get_maven_repo_paths`]);
    /// `None` when nothing names one and there is no usable home.
    pub m2_repo: Option<PathBuf>,
    /// Why [`Self::m2_repo`] is `None` although the project names a local
    /// repository: its `.mvn/maven.config` reads differently to different
    /// Maven lines and nothing says which one builds the project. No
    /// repository is guessed at.
    pub m2_undetermined: Option<String>,
    /// The Gradle user home; `None` when none can be resolved.
    pub gradle: Option<GradleHome>,
}

impl JvmEnv {
    /// The caches of this process: the Maven local repository
    /// ([`m2_repo_path_with`]), and [`gradle_cache::home_from_process_env`].
    pub fn from_process() -> Self {
        Self {
            m2_repo: MavenCrawler::m2_repo_path(),
            m2_undetermined: None,
            gradle: gradle_cache::home_from_process_env(),
        }
    }

    /// [`Self::from_process`] for the build Maven would run in `project`:
    /// a `-Dmaven.repo.local` in its `.mvn/maven.config` names the local
    /// repository too ([`m2_repo_path_in`]). For a project run; a `--global`
    /// one is about the machine's caches and keeps [`Self::from_process`].
    pub fn for_project(project: &Path) -> Self {
        let (m2_repo, m2_undetermined) = m2_repo_in(
            &gradle_cache::ProcessEnv,
            Os::current(),
            None,
            Some(project),
        );
        Self {
            m2_repo,
            m2_undetermined,
            gradle: gradle_cache::home_from_process_env(),
        }
    }

    /// The caches of a crawl with `options`: the project's
    /// ([`Self::for_project`]) unless the crawl is global.
    pub fn for_crawl(options: &CrawlerOptions) -> Self {
        if options.global || options.global_prefix.is_some() {
            Self::from_process()
        } else {
            Self::for_project(&options.cwd)
        }
    }

    /// The caches `env` names. `home_dir` is the account's home (on Unix
    /// the passwd entry's), which Gradle prefers to `$HOME`.
    pub fn resolve(env: &dyn Env, os: Os, home_dir: Option<&Path>) -> Self {
        Self::resolve_in(env, os, home_dir, None)
    }

    /// [`Self::resolve`] for the build Maven would run in `project`.
    pub fn resolve_in(
        env: &dyn Env,
        os: Os,
        home_dir: Option<&Path>,
        project: Option<&Path>,
    ) -> Self {
        let (m2_repo, m2_undetermined) = m2_repo_in(env, os, home_dir, project);
        Self {
            m2_repo,
            m2_undetermined,
            gradle: GradleHome::resolve(env, os, home_dir),
        }
    }

    /// The existing Gradle `files-2.1` caches: the user home's, then the
    /// read-only one.
    async fn gradle_roots(&self) -> Vec<JvmCacheRoot> {
        let mut roots = Vec::new();
        let Some(home) = &self.gradle else {
            return roots;
        };
        for dir in std::iter::once(&home.files21).chain(&home.ro_files21) {
            if is_dir(dir).await {
                roots.push(JvmCacheRoot::new(
                    dir.clone(),
                    JvmCacheLayout::GradleModules2,
                ));
            }
        }
        roots
    }

    /// Whether `path` is the read-only Gradle cache
    /// (`$GRADLE_RO_DEP_CACHE/modules-2/files-2.1`), which is scanned but
    /// never written.
    pub fn is_ro_root(&self, path: &Path) -> bool {
        self.gradle
            .as_ref()
            .and_then(|h| h.ro_files21.as_deref())
            .is_some_and(|ro| ro == path)
    }
}

/// Whether `path` is the read-only Gradle cache of this process
/// ([`JvmEnv::is_ro_root`]).
pub fn is_ro_root(path: &Path) -> bool {
    JvmEnv::from_process().is_ro_root(path)
}

/// [`m2_repo_path_in`] with no project: the environment alone.
pub fn m2_repo_path_with(env: &dyn Env, os: Os, home_dir: Option<&Path>) -> Option<PathBuf> {
    m2_repo_path_in(env, os, home_dir, None)
}

/// The Maven local repository `env` names for a build run in `project`,
/// in Maven's own order (#423):
///
/// 1. `$MAVEN_REPO_LOCAL` (socket-patch's override);
/// 2. `-Dmaven.repo.local` in `$MAVEN_ARGS`, then in the project's
///    `.mvn/maven.config` ([`maven_config_repo_local`]), then in
///    `$MAVEN_OPTS`. Maven puts the config file's arguments before the
///    command line's, so the command line wins, and both are user
///    properties, which it reads before the JVM's system properties;
/// 3. `<localRepository>` in the user settings
///    (`<user.home>/.m2/settings.xml`), then in the global settings
///    (`conf/settings.xml` under `$MAVEN_HOME`, else `$M2_HOME`);
/// 4. `<user.home>/.m2/repository`.
///
/// `M2_HOME` is the Maven install, never a local repository. `user.home`
/// is `-Duser.home` in `$MAVEN_OPTS`, else the JVM's: on Windows the
/// profile directory (`$USERPROFILE`, else `$HOME`, else `home_dir`),
/// elsewhere `$HOME`, `$USERPROFILE` or `home_dir`, the first that is set
/// and rooted ([`crate::utils::fs::home_from_env`]). A set-but-empty
/// variable counts as unset (see [`MavenCrawler::m2_repo_path`]). A
/// relative or unresolvable location (an undefined `${…}`) is skipped: it
/// would resolve against whatever directory Maven runs in, not ours. `None`
/// when nothing names a repository and there is no usable home: a relative
/// or literal `~` would resolve against the working directory and treat a
/// `~/.m2` inside the scanned project as the user's local repository (B66).
/// A relative `-Dmaven.repo.local` in `.mvn/maven.config` is the one
/// exception: it is the project's own statement about the build run there,
/// and is resolved against `project`, as Maven resolves it.
pub fn m2_repo_path_in(
    env: &dyn Env,
    os: Os,
    home_dir: Option<&Path>,
    project: Option<&Path>,
) -> Option<PathBuf> {
    m2_repo_in(env, os, home_dir, project).0
}

/// [`m2_repo_path_in`], and why there is no repository when the project's
/// config names one that cannot be told ([`ConfigRepo::Undetermined`]).
fn m2_repo_in(
    env: &dyn Env,
    os: Os,
    home_dir: Option<&Path>,
    project: Option<&Path>,
) -> (Option<PathBuf>, Option<String>) {
    use crate::gradle::home::system_property;
    use crate::utils::fs::is_usable_home;

    let set = |k: &str| env.var(k).filter(|v| !v.is_empty());
    if let Some(repo_local) = set("MAVEN_REPO_LOCAL") {
        return (Some(PathBuf::from(repo_local)), None);
    }
    // Later sources override earlier ones on the JVM: command-line `-D`s
    // (MAVEN_ARGS) are set over the launcher's MAVEN_OPTS.
    let property = |name: &str| {
        ["MAVEN_ARGS", "MAVEN_OPTS"].iter().find_map(|k| {
            set(k)
                .and_then(|opts| system_property(&opts, name, os))
                .filter(|v| !v.is_empty())
        })
    };
    let argument = |k: &str| {
        set(k)
            .and_then(|opts| system_property(&opts, "maven.repo.local", os))
            .filter(|v| !v.is_empty())
    };
    // `user.home` is fixed when the JVM starts: the launcher's MAVEN_OPTS
    // can move it, a command-line `-D` (MAVEN_ARGS) comes too late for the
    // `~/.m2` paths Maven derives from it.
    let user_home = set("MAVEN_OPTS")
        .and_then(|opts| system_property(&opts, "user.home", os))
        .map(PathBuf::from)
        .filter(|h| is_usable_home(h))
        .or_else(|| match os {
            Os::Windows => ["USERPROFILE", "HOME"]
                .iter()
                .filter_map(|k| set(k).map(PathBuf::from))
                .find(|h| is_usable_home(h)),
            Os::Unix => crate::utils::fs::home_from_env(|k| set(k).map(Into::into)),
        })
        .or_else(|| {
            home_dir
                .filter(|h| is_usable_home(h))
                .map(Path::to_path_buf)
        });
    // The first source that sets the property decides, as in Maven: a
    // command-line value it cannot use does not fall back to the next.
    let lookup = |name: &str| match name {
        "user.home" => user_home.as_ref().map(|h| h.display().to_string()),
        _ => match name.strip_prefix("env.") {
            Some(var) => set(var),
            None => property(name),
        },
    };
    let rooted = |value: Option<String>| value.map(PathBuf::from).filter(|p| p.has_root());
    // The first source that sets the property decides, as in Maven: the
    // config's value is used as Maven uses it, and a command-line value
    // this lookup cannot use does not fall back to the next source.
    let repo_local = match argument("MAVEN_ARGS") {
        Some(value) => rooted(Some(value)),
        None => match project.map_or(ConfigRepo::Unset, |p| maven_config_repo_local(p, &lookup)) {
            ConfigRepo::Path(repo) => return (Some(repo), None),
            ConfigRepo::Undetermined(why) => return (None, Some(why)),
            ConfigRepo::Unset => rooted(argument("MAVEN_OPTS")),
        },
    };
    if let Some(repo) = repo_local {
        return (Some(repo), None);
    }
    let maven_home = set("MAVEN_HOME").or_else(|| set("M2_HOME"));
    let settings_files = [
        user_home
            .as_ref()
            .map(|h| h.join(".m2").join("settings.xml")),
        maven_home.map(|m| PathBuf::from(m).join("conf").join("settings.xml")),
    ];
    for path in settings_files.into_iter().flatten() {
        if let Some(repo) = settings_local_repository(&path, &lookup) {
            return (Some(repo), None);
        }
    }
    (user_home.map(|h| h.join(".m2").join("repository")), None)
}

/// The largest `.mvn/maven.config` read: it holds a handful of arguments.
const MAX_MAVEN_CONFIG_BYTES: u64 = 256 * 1024;

/// What a project's `.mvn/maven.config` says of the local repository.
#[derive(Debug, PartialEq, Eq)]
enum ConfigRepo {
    /// No config Maven would read here sets `-Dmaven.repo.local`.
    Unset,
    /// The repository Maven uses for it.
    Path(PathBuf),
    /// It names one repository to Maven before 3.9 and another to later
    /// Mavens, both exist, and no Maven Wrapper says which builds this.
    Undetermined(String),
}

/// The local repository a `-Dmaven.repo.local=…` in `.mvn/maven.config`
/// names for the Maven build in `project`, read the way Maven reads it
/// (checked against 3.6.3, 3.8.9, 3.9.16 and 4.0.0-rc-7).
///
/// Only a Maven build reads the file: a Gradle or Scala-tool build's
/// `mavenLocal()` never does, so a project that is one (alone, or beside a
/// `pom.xml`) keeps the environment's repository. The file is the one
/// Maven's launcher finds: `.mvn/maven.config` in the nearest directory at
/// or above `project` that holds a `.mvn` directory.
///
/// * Maven before 3.9 splits the whole file on whitespace and interpolates
///   nothing; a `#` is an argument like any other (and stops the build).
/// * Maven 3.9 and later takes one argument per line, skipping blank lines
///   and lines that start with `#`, so a value runs to the end of its line
///   (`formats::maven::maven_config_line_properties`, which also reads the
///   `--define` and quoted spellings). From 3.9.2 on it fills in
///   `${session.rootDirectory}` and `${maven.multiModuleProjectDirectory}`
///   (that directory; Maven 4 does not fill in the second, see
///   [`RootDirectory`]), `${session.topDirectory}` and `${user.dir}`
///   (`project`) and what `lookup` knows (`${user.home}`, `${env.NAME}`).
///
/// For both the last occurrence wins, a placeholder nothing defines stays
/// in the path as written, a relative path (an empty one included) is
/// taken from `project`, where Maven runs, and no later source is asked.
/// The Maven the project declares ([`DeclaredMaven`]: its wrapper's
/// release, or a root pom only Maven 4 reads) says which reading applies.
/// When it declares none,
/// both are made: when they differ, the one whose directory exists is
/// taken, the newer reading when neither does (nothing is installed in
/// either), and none when both do.
fn maven_config_repo_local(project: &Path, lookup: &dyn Fn(&str) -> Option<String>) -> ConfigRepo {
    const FLAG: &str = "-Dmaven.repo.local=";
    let Ok(project) = std::path::absolute(project) else {
        return ConfigRepo::Unset;
    };
    if !layout::has_build(&project, BuildTool::Maven)
        || layout::has_build(&project, BuildTool::Gradle)
        || layout::is_scala_tool_build(&project)
    {
        return ConfigRepo::Unset;
    }
    // The real parents: the lexical parent of a path that ends in `..`
    // (`--cwd ..`) is the working directory, which is below the project
    // (#2859). `project` keeps its spelling, so the repository a relative
    // value names stays under `--cwd` as given.
    let Some(root) =
        crate::utils::relpath::real_ancestors(&project).find(|dir| dir.join(".mvn").is_dir())
    else {
        return ConfigRepo::Unset;
    };
    let read = |rel: &str| {
        let path = root.join(".mvn").join(rel);
        // Bounded, and FIFO-safe: the files are in the project's own tree.
        let small = std::fs::metadata(&path).ok()?.len() <= MAX_MAVEN_CONFIG_BYTES;
        small
            .then(|| crate::utils::fs::read_regular_to_string_sync(&path).ok())
            .flatten()
    };
    let Some(text) = read("maven.config") else {
        return ConfigRepo::Unset;
    };
    let at = |value: &str| project.join(value);
    // Which Maven the project declares: its wrapper's release, or a root
    // pom only Maven 4 reads (the answer every Maven reader here shares).
    let root_pom = crate::utils::fs::read_regular_to_string_sync(&root.join("pom.xml")).ok();
    let declared = DeclaredMaven::of(
        read("wrapper/maven-wrapper.properties").as_deref(),
        root_pom.as_deref(),
    );
    // Before 3.9: every `-Dmaven.repo.local=` token of the whole file. (The
    // shared readers answer for 3.9 and later, or merge the two readings;
    // which reading applies is what is being decided here.)
    let before_3_9 = text
        .split_whitespace()
        .filter_map(|arg| arg.strip_prefix(FLAG))
        .next_back()
        .map(at);
    // 3.9 and later: the shared reader of one argument per line.
    let per_line =
        crate::formats::maven::maven_config_line_properties(&text).remove("maven.repo.local");
    let lookup = |name: &str| {
        // The two spellings of the root directory, and which of them the
        // declared Maven does not interpolate.
        let root_property = [RootDirectory::Session, RootDirectory::Launcher]
            .into_iter()
            .find(|property| property.property() == format!("${{{name}}}"));
        match (root_property, name) {
            (Some(property), _) if property.unread_by(&declared) => None,
            (Some(_), _) => Some(root.display().to_string()),
            (None, "session.topDirectory" | "user.dir") => Some(project.display().to_string()),
            (None, _) => lookup(name),
        }
    };
    let from_3_9 = |interpolates: bool| {
        per_line.as_deref().map(|value| match interpolates {
            true => at(&interpolate_defined(value, &lookup)),
            false => at(value),
        })
    };
    let version = declared.release().map(release);
    let found = |repo: Option<PathBuf>| repo.map_or(ConfigRepo::Unset, ConfigRepo::Path);
    match version {
        // A root pom only Maven 4 reads: whatever the wrapper pins.
        _ if declared.is_maven_4() => found(from_3_9(true)),
        Some(version) if version < [3, 9, 0] => found(before_3_9),
        Some(version) => found(from_3_9(version >= [3, 9, 2])),
        // A comment line stops Maven before 3.9: the file is for a later one.
        None if text.lines().any(|line| line.starts_with('#')) => found(from_3_9(true)),
        None => {
            let newer = from_3_9(true);
            let exists = |repo: &Option<PathBuf>| repo.as_ref().is_some_and(|p| p.is_dir());
            match (exists(&before_3_9), exists(&newer)) {
                _ if before_3_9 == newer => found(newer),
                (true, false) => found(before_3_9),
                (true, true) => ConfigRepo::Undetermined(format!(
                    "{} names the local repository {} to Maven before 3.9 and {} to Maven 3.9 \
                     and later, both exist, and the project has no Maven Wrapper to say which \
                     Maven builds it; set MAVEN_REPO_LOCAL to the one the build uses",
                    root.join(".mvn").join("maven.config").display(),
                    before_3_9.as_deref().unwrap_or(Path::new("")).display(),
                    newer.as_deref().unwrap_or(Path::new("")).display()
                )),
                _ => found(newer),
            }
        }
    }
}

/// `text` with every `${name}` `lookup` defines replaced; one it does not
/// define, or that is not closed, stays as written (Maven 3.9.2 and later
/// treat a `maven.config` argument so).
fn interpolate_defined(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        let Some(end) = rest[at..].find('}').map(|end| end + at) else {
            break;
        };
        match lookup(&rest[at + 2..end]) {
            Some(value) => out.push_str(&value),
            None => out.push_str(&rest[at..=end]),
        }
        rest = &rest[end + 1..];
    }
    // An unclosed `${` leaves `rest` at the text before it; take it from there.
    out.push_str(match rest.find("${") {
        Some(at) => &rest[at..],
        None => rest,
    });
    out
}

/// The `<localRepository>` a Maven `settings.xml` at `path` names, with
/// `${…}` placeholders resolved through `lookup`. `None` when the file is
/// missing, unreadable or not well formed where it matters, sets no
/// `<localRepository>`, or names a relative or unresolvable location.
fn settings_local_repository(
    path: &Path,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    use crate::formats::xml;

    // FIFO-safe: a FIFO planted as settings.xml is refused, not opened.
    let raw = crate::utils::fs::read_regular_to_string_sync(path).ok()?;
    let text = xml::blank_non_markup(&raw).ok()?;
    let settings = *xml::elements(&text, "settings").ok()?.first()?;
    // `<localRepository>` is a child of `<settings>`; a profile property of
    // the same name is not it.
    let profiles = xml::children(&text, &settings, "profiles").ok()?;
    let element = xml::children(&text, &settings, "localRepository")
        .ok()?
        .into_iter()
        .find(|e| {
            !profiles
                .iter()
                .any(|p| e.start > p.start && e.start < p.end)
        })?;
    // Read from the unmasked text (offsets are kept), so CDATA is its
    // character data, entities decode and comments drop out, as Maven's
    // parser does.
    let value = character_data(&raw[element.inner_start..element.inner_end])?;
    let repo = PathBuf::from(interpolate(value.trim(), lookup)?);
    repo.has_root().then_some(repo)
}

/// The character data of a text-only element's raw content: text with its
/// entities decoded, CDATA sections verbatim, comments skipped. `None` when
/// a comment or CDATA section is unterminated.
fn character_data(inner: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = inner;
    while let Some(at) = rest.find("<!") {
        out.push_str(&crate::formats::nuget::decode_entities(&rest[..at]));
        rest = &rest[at..];
        if let Some(body) = rest.strip_prefix("<![CDATA[") {
            let end = body.find("]]>")?;
            out.push_str(&body[..end]);
            rest = &body[end + 3..];
        } else {
            let end = rest.strip_prefix("<!--")?.find("-->")?;
            rest = &rest[4 + end + 3..];
        }
    }
    out.push_str(&crate::formats::nuget::decode_entities(rest));
    Some(out)
}

/// `text` with every `${name}` replaced by `lookup(name)`; `None` when one
/// is undefined or unterminated.
fn interpolate(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        let end = rest[at..].find('}')? + at;
        out.push_str(&lookup(&rest[at + 2..end])?);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// A `--global-prefix` as the cache root it names: a Gradle user home
/// (`.gradle`), its `caches/modules-2`, or a read-only cache's `modules-2`
/// stands for the existing `files-2.1` inside it. Anything else (a
/// `files-2.1` itself, a Maven repository — even one named `caches`) is
/// returned unchanged.
pub fn normalize_prefix(prefix: &Path) -> PathBuf {
    let inner = match prefix.file_name().and_then(|n| n.to_str()) {
        Some(".gradle") => prefix
            .join("caches")
            .join("modules-2")
            .join(gradle_cache::FILES21),
        Some("modules-2") => prefix.join(gradle_cache::FILES21),
        _ => return prefix.to_path_buf(),
    };
    if inner.is_dir() {
        inner
    } else {
        prefix.to_path_buf()
    }
}

/// Whether a local scan of `cwd` counts the Maven local repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M2Gate {
    /// Not a Gradle-only project (a `pom.xml`, an sbt / Mill / scala-cli
    /// build beside the Gradle one, or no Gradle marker): m2 counts as
    /// always.
    NotGradleOnly,
    /// A Gradle build that declares `mavenLocal()` (in this script).
    Declared(String),
    /// A Gradle build whose scripts or init scripts could not all be read
    /// literally, so `mavenLocal()` cannot be ruled out: m2 is kept.
    Undetermined(String),
    /// A Gradle-only build that never reads m2.
    Ignored,
}

/// See [`M2Gate`]. Reads the build's scripts and the init scripts of
/// `env`'s Gradle user home.
///
/// A Scala-tool build beside the Gradle one ([`layout::is_scala_tool_build`]) keeps
/// m2 as a lone sbt / Mill / scala-cli root does: its own resolvers (an
/// sbt `Resolver.mavenLocal`, say) are not the Gradle scripts', so the
/// Gradle build's silence on `mavenLocal()` cannot rule `~/.m2` out.
pub fn m2_gate(cwd: &Path, env: &JvmEnv) -> M2Gate {
    if layout::has_build(cwd, BuildTool::Maven)
        || !layout::has_build(cwd, BuildTool::Gradle)
        || layout::is_scala_tool_build(cwd)
    {
        return M2Gate::NotGradleOnly;
    }
    match gradle_cache::maven_local(cwd, env.gradle.as_ref()) {
        MavenLocal::Declared(at) => M2Gate::Declared(at),
        MavenLocal::Undetermined(why) => M2Gate::Undetermined(why),
        MavenLocal::NotDeclared => M2Gate::Ignored,
    }
}

/// Whether a Gradle-only build at `cwd` ignores the Maven local repository
/// (process environment; see [`m2_gate`]).
pub fn gradle_m2_ignored(cwd: &Path) -> bool {
    m2_gate(cwd, &JvmEnv::for_project(cwd)) == M2Gate::Ignored
}

/// Why `mavenLocal()` could not be ruled out for the Gradle build at
/// `cwd`, when m2 is kept for that reason (process environment).
pub fn maven_local_undetermined(cwd: &Path) -> Option<String> {
    match m2_gate(cwd, &JvmEnv::for_project(cwd)) {
        M2Gate::Undetermined(why) => Some(why),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// MavenCrawler
// ---------------------------------------------------------------------------

/// `path` with its symlinks resolved, or as given when it cannot be.
async fn canonical_or_self(path: &Path) -> PathBuf {
    tokio::fs::canonicalize(path)
        .await
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Whether `path` is spelled like a Coursier per-repository root (an
/// `https` / `http` component, host-level repositories included), never
/// Maven's local repository.
fn coursier_spelled(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("https" | "http")))
}

/// Whether the version directory `dir` of a Coursier repository root holds
/// an artifact, not only its `.pom`: Coursier caches the pom of every
/// version it considers during conflict resolution but downloads jars only
/// for the versions it picks, and an evicted version's pom-only directory
/// is no installed copy (Ivy's crawler likewise requires the jar).
fn holds_artifact(dir: &Path) -> bool {
    // What a cache keeps beside an artifact: poms and Gradle modules,
    // their checksum and signature sidecars, the resolver's own
    // bookkeeping (`_remote.repositories`, `resolver-status.properties`,
    // `maven-metadata-*.xml`), and the marks of a failed or unfinished
    // download.
    const NOT_ARTIFACTS: &[&str] = &[
        ".pom",
        ".module",
        ".sha1",
        ".md5",
        ".sha256",
        ".sha512",
        ".asc",
        ".json",
        ".lastUpdated",
        ".part",
        ".lock",
        ".repositories",
        ".properties",
    ];
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            !name.starts_with('.')
                && !name.starts_with("maven-metadata")
                && !NOT_ARTIFACTS.iter().any(|ext| name.ends_with(ext))
                && e.file_type().is_ok_and(|t| t.is_file())
        })
    })
}

/// Whether `dir`, the version directory of `artifact`:`version`, is one of
/// a Maven local repository that holds the pom and no artifact: Maven read
/// the version's pom (every version it weighs during mediation, every
/// parent and BOM) and never downloaded a jar, so there is no installed
/// copy to patch in place.
pub fn pom_only_version_dir(dir: &Path, artifact: &str, version: &str) -> bool {
    dir.join(format!("{artifact}-{version}.pom")).is_file() && !holds_artifact(dir)
}

/// Maven/Java ecosystem crawler for discovering packages in the JVM
/// artifact caches: the local Maven repository (`~/.m2/repository/`),
/// Gradle's module cache (`~/.gradle/caches/modules-2/files-2.1`, plus the
/// read-only `$GRADLE_RO_DEP_CACHE`), and the Coursier / Ivy caches sbt,
/// Mill and scala-cli resolve into.
pub struct MavenCrawler;

impl MavenCrawler {
    /// Create a new `MavenCrawler`.
    pub fn new() -> Self {
        Self
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /// Every JVM artifact cache whose packages a scan reports, tagged with
    /// its layout ([`Self::get_jvm_cache_roots_with`] over the process
    /// environment).
    pub async fn get_jvm_cache_roots(&self, options: &CrawlerOptions) -> Vec<JvmCacheRoot> {
        self.get_jvm_cache_roots_with(options, &JvmEnv::for_crawl(options))
            .await
    }

    /// Every JVM artifact cache whose packages a scan reports, under the
    /// caches `env` names. Order: Gradle's `files-2.1`, the read-only
    /// Gradle cache, the Maven local repository, then the Coursier
    /// per-repository roots, the Ivy caches and the caches local sbt
    /// evidence points into.
    ///
    /// - `--global-prefix` names one root, its layout
    ///   [`JvmCacheLayout::classify`]'d after [`normalize_prefix`] (a Gradle
    ///   user home, `caches/modules-2` or `modules-2` stands for the
    ///   `files-2.1` inside it).
    /// - In local mode nothing is returned unless the cwd is a JVM project
    ///   ([`jvm_cache::is_jvm_project`]), so non-Java projects are never
    ///   scanned against a shared cache.
    /// - The Gradle caches count for a Gradle build (a Gradle marker in the
    ///   cwd) or in global mode.
    /// - The Coursier / Ivy caches count for an sbt, Mill or scala-cli
    ///   project ([`layout::is_scala_tool_build`]) or in global mode; their
    ///   directories are read from the process environment.
    /// - The Maven local repository counts in global mode, for a `pom.xml`,
    ///   a Scala-tool build or a cwd with no Gradle marker, and for a
    ///   Gradle build that reads
    ///   it: `mavenLocal()` declared in the build's scripts or an init
    ///   script, or not ruled out ([`m2_gate`]). A Gradle-only build that
    ///   never declares it does not resolve from `~/.m2`, so its contents
    ///   are not that build's packages (#551).
    ///
    /// Lock files never narrow any of this.
    pub async fn get_jvm_cache_roots_with(
        &self,
        options: &CrawlerOptions,
        env: &JvmEnv,
    ) -> Vec<JvmCacheRoot> {
        if let Some(ref custom) = options.global_prefix {
            let path = normalize_prefix(custom);
            let layout = JvmCacheLayout::classify(&path);
            return vec![JvmCacheRoot::new(path, layout)];
        }
        if !options.global && !jvm_cache::is_jvm_project(&options.cwd).await {
            return Vec::new();
        }
        let gradle_build = !options.global && {
            let cwd = options.cwd.clone();
            run_walk(move || layout::has_build(&cwd, BuildTool::Gradle)).await
        };
        let mut roots = Vec::new();
        if options.global || gradle_build {
            roots.extend(env.gradle_roots().await);
        }
        let m2 = options.global || {
            let (cwd, env) = (options.cwd.clone(), env.clone());
            run_walk(move || m2_gate(&cwd, &env)).await != M2Gate::Ignored
        };
        if let Some(m2_repo) = env.m2_repo.as_ref().filter(|_| m2) {
            if is_dir(m2_repo).await {
                roots.push(JvmCacheRoot::new(m2_repo.clone(), JvmCacheLayout::Maven2));
            }
        }
        // sbt / Mill / scala-cli: Coursier's per-repository roots, the Ivy
        // caches, then the caches local sbt evidence points into (the
        // directory walks are blocking). The first root holding a PURL wins
        // the crawl dedup. Locally only for a Scala-tool project: a Maven or
        // Gradle build never reads those caches.
        let scala_tool = !options.global && {
            let cwd = options.cwd.clone();
            run_walk(move || layout::is_scala_tool_build(&cwd)).await
        };
        if !options.global && !scala_tool {
            return roots;
        }
        let cwd = options.cwd.clone();
        let scala_roots = run_walk(move || {
            let coursier = super::coursier_cache::process_cache_dirs(&cwd)
                .into_iter()
                .flat_map(|dir| super::coursier_cache::repo_roots(&dir))
                .map(coursier_repo_root);
            let ivy = super::ivy_cache::process_cache_dirs(&cwd)
                .into_iter()
                .map(|path| JvmCacheRoot::new(path, JvmCacheLayout::Ivy));
            let evidence = super::sbt_evidence::cache_roots(&cwd);
            coursier.chain(ivy).chain(evidence).collect::<Vec<_>>()
        })
        .await;
        for root in scala_roots {
            jvm_cache::push_classified(&mut roots, root);
        }
        roots
    }

    /// The caches the existing PURL join sites (apply, rollback, vendor,
    /// VEX) resolve against ([`Self::find_by_purls`]): the Maven local
    /// repository, even when a Gradle build does not read it (its bytes are
    /// still a valid source for vendoring), and any other non-Gradle root
    /// of [`Self::get_jvm_cache_roots`]. Gradle `files-2.1` roots are left
    /// out: their packages are version directories that only a caller
    /// expanding them through [`gradle_cache::installed_copies`] can join
    /// file keys onto, so they come from [`Self::get_maven_copy_paths`]
    /// instead. Each path's layout is recovered by
    /// [`JvmCacheLayout::classify`] in [`Self::find_by_purls`].
    pub async fn get_maven_repo_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        self.get_maven_repo_paths_with(options, &JvmEnv::for_crawl(options))
            .await
    }

    /// [`Self::get_maven_repo_paths`] under the caches `env` names.
    pub async fn get_maven_repo_paths_with(
        &self,
        options: &CrawlerOptions,
        env: &JvmEnv,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        let mut paths = self.get_maven_copy_paths_with(options, env).await?;
        paths.retain(|p| JvmCacheLayout::classify(p) != JvmCacheLayout::GradleModules2);
        Ok(paths)
    }

    /// Every cache holding installed copies of a PURL, for callers that
    /// expand Gradle version directories through
    /// [`gradle_cache::installed_copies`]: [`Self::get_maven_repo_paths`]'s
    /// roots plus the Gradle `files-2.1` caches of
    /// [`Self::get_jvm_cache_roots`]. The Maven local repository comes
    /// first, so a caller that takes the first copy keeps resolving where
    /// it always did.
    pub async fn get_maven_copy_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        self.get_maven_copy_paths_with(options, &JvmEnv::for_crawl(options))
            .await
    }

    /// [`Self::get_maven_copy_paths`] under the caches `env` names.
    pub async fn get_maven_copy_paths_with(
        &self,
        options: &CrawlerOptions,
        env: &JvmEnv,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        let jvm = options.global_prefix.is_none()
            && (options.global || jvm_cache::is_jvm_project(&options.cwd).await);
        let mut paths = Vec::new();
        if let Some(m2_repo) = env.m2_repo.as_ref().filter(|_| jvm) {
            if is_dir(m2_repo).await {
                paths.push(m2_repo.clone());
            }
        }
        // One physical cache once, however it is spelled (a root reached
        // through a symlinked home names the `~/.m2` pushed above): the
        // every-copy fan-out would otherwise patch it twice, and the alias
        // would escape the `~/.m2` prefix checks.
        let mut seen = Vec::with_capacity(paths.len());
        for path in &paths {
            seen.push(canonical_or_self(path).await);
        }
        for root in self.get_jvm_cache_roots_with(options, env).await {
            let key = canonical_or_self(&root.path).await;
            if !paths.contains(&root.path) && !seen.contains(&key) {
                seen.push(key);
                paths.push(root.path);
            }
        }
        Ok(paths)
    }

    /// Crawl all discovered Maven repository paths and return every
    /// package found.
    ///
    /// In project mode for a Maven build (a `pom.xml`, no Gradle or
    /// Scala-tool build beside it), a Maven local repository is shared by
    /// every project on the machine, so only the coordinates the project's
    /// dependency graph reaches are kept ([`maven_scope`](super::maven_scope),
    /// #265): another project's cached artifacts are not this project's
    /// packages. A root pom that is not readable leaves the crawl unscoped.
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        self.crawl_all_with(options, &JvmEnv::for_crawl(options))
            .await
    }

    /// [`Self::crawl_all`] under the caches `env` names.
    pub async fn crawl_all_with(
        &self,
        options: &CrawlerOptions,
        env: &JvmEnv,
    ) -> Vec<CrawledPackage> {
        let mut packages = Vec::new();
        let mut seen = HashSet::new();
        let scoped = options.global_prefix.is_none() && !options.global && {
            let cwd = options.cwd.clone();
            run_walk(move || {
                layout::has_build(&cwd, BuildTool::Maven)
                    && !layout::has_build(&cwd, BuildTool::Gradle)
                    && !layout::is_scala_tool_build(&cwd)
            })
            .await
        };

        for root in self.get_jvm_cache_roots_with(options, env).await {
            let scope_cwd =
                (scoped && root.layout == JvmCacheLayout::Maven2 && !coursier_spelled(&root.path))
                    .then(|| options.cwd.clone());
            // The walkdir walk and POM reads are blocking: run each repo
            // on the walk pool so concurrently crawled ecosystems keep
            // making progress (the dedup set rides along and comes back).
            let (found, returned_seen) = run_walk(move || {
                // The scope reads a pom per reachable artifact while the scan
                // only walks directories: run them side by side.
                let shared = std::sync::Mutex::new(seen);
                let mut halves = par_map(vec![false, true], |scope_half| {
                    if scope_half {
                        let scope = scope_cwd
                            .as_ref()
                            .and_then(|cwd| super::maven_scope::project_scope(cwd, &root.path));
                        (None, scope)
                    } else {
                        let mut seen = shared.lock().unwrap_or_else(|e| e.into_inner());
                        (Some(MavenCrawler.scan_cache_root(&root, &mut seen)), None)
                    }
                });
                let scope = halves.pop().and_then(|(_, scope)| scope);
                let mut found = halves
                    .pop()
                    .and_then(|(found, _)| found)
                    .unwrap_or_default();
                let seen = shared.into_inner().unwrap_or_else(|e| e.into_inner());
                if let Some(scope) = scope {
                    found.retain(|p| {
                        scope.admits(
                            p.namespace.as_deref().unwrap_or_default(),
                            &p.name,
                            &p.version,
                        )
                    });
                }
                (found, seen)
            })
            .await;
            seen = returned_seen;
            packages.extend(found);
        }

        packages
    }

    /// `packages` less the Maven ones whose version directory holds a pom
    /// and no artifact ([`pom_only_version_dir`]), for a crawl whose
    /// packages are patched where they lie (agent mode): there is no jar
    /// to patch, and such a package must not end the run as a targeted
    /// patch that matched no installed copy. Hosted and vendored mode keep
    /// them: a pin needs the pom, not the jar.
    pub async fn with_an_artifact(packages: Vec<CrawledPackage>) -> Vec<CrawledPackage> {
        run_walk(move || {
            packages
                .into_iter()
                .filter(|p| {
                    !(super::types::Ecosystem::from_purl(&p.purl)
                        == Some(super::types::Ecosystem::Maven)
                        && pom_only_version_dir(&p.path, &p.name, &p.version))
                })
                .collect()
        })
        .await
    }

    /// Find specific packages by PURL inside a single Maven repository path.
    ///
    /// For each PURL, constructs the expected path:
    /// `src_path / groupId.replace('.', '/') / artifactId / version /`
    /// and verifies by checking for a `.pom` file.
    pub async fn find_by_purls(
        &self,
        src_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        match JvmCacheLayout::classify(src_path) {
            JvmCacheLayout::Maven2 => {}
            // A Coursier cache directory resolves through each repository
            // root inside it (first root wins); a repository root is Maven2.
            JvmCacheLayout::Coursier => {
                let dir = src_path.to_path_buf();
                let repos = run_walk(move || {
                    super::coursier_cache::is_coursier_cache_dir(&dir)
                        .then(|| super::coursier_cache::repo_roots(&dir))
                })
                .await;
                let Some(repos) = repos else {
                    return self.find_in_maven2(src_path, purls, true).await;
                };
                let mut result = HashMap::new();
                for repo in repos {
                    for (purl, pkg) in self.find_in_maven2(&repo, purls, true).await? {
                        result.entry(purl).or_insert(pkg);
                    }
                }
                return Ok(result);
            }
            JvmCacheLayout::Ivy => {
                let (root, purls) = (src_path.to_path_buf(), purls.to_vec());
                return Ok(run_walk(move || super::ivy_cache::find_by_purls(&root, &purls)).await);
            }
            JvmCacheLayout::GradleModules2 => {
                let src = src_path.to_path_buf();
                let purls = purls.to_vec();
                return Ok(run_walk(move || Self::find_in_files21(&src, &purls)).await);
            }
        }
        self.find_in_maven2(src_path, purls, coursier_spelled(src_path))
            .await
    }

    /// [`Self::find_by_purls`] over one Maven2 repository root; a Coursier
    /// root (`require_artifact`) reports only directories that hold an
    /// artifact ([`holds_artifact`]).
    async fn find_in_maven2(
        &self,
        src_path: &Path,
        purls: &[String],
        require_artifact: bool,
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        let mut result: HashMap<String, CrawledPackage> = HashMap::new();

        for purl in purls {
            if let Some((group_id, artifact_id, version)) =
                crate::utils::purl::parse_maven_purl(purl)
            {
                let (group_id, artifact_id, version) =
                    (group_id.as_ref(), artifact_id.as_ref(), version.as_ref());
                // SECURITY: the coordinates are untrusted manifest input joined
                // onto the repo root and then patched IN PLACE. Reject anything
                // that could traverse out of the repository before touching the
                // filesystem — the `.pom` check below is no defense.
                if !layout::is_path_safe(group_id, artifact_id, version) {
                    continue;
                }

                let expected_path =
                    layout::version_dir_path(src_path, group_id, artifact_id, version);

                // The path already encodes the coordinates
                // (groupId/artifactId/version), so verifying the package is
                // just checking a `.pom` file exists there.
                let installed = self.has_pom_file(&expected_path).await
                    && (!require_artifact || {
                        let dir = expected_path.clone();
                        run_walk(move || holds_artifact(&dir)).await
                    });
                if installed {
                    result.insert(
                        purl.clone(),
                        CrawledPackage {
                            name: artifact_id.to_string(),
                            version: version.to_string(),
                            namespace: Some(group_id.to_string()),
                            purl: purl.clone(),
                            path: expected_path,
                        },
                    );
                }
            }
        }

        Ok(result)
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// Get the Maven local repository path.
    ///
    /// See [`m2_repo_path_with`] for the order Maven itself uses.
    ///
    /// A set-but-EMPTY variable counts as unset. `std::env::var` yields
    /// `Ok("")` for `export MAVEN_REPO_LOCAL="$M2"` with `$M2` undefined —
    /// a shape this repo's own container scripts use — and honoring `""`
    /// breaks both arms:
    ///
    /// - `MAVEN_REPO_LOCAL=""` returns `PathBuf::from("")`, whose `is_dir`
    ///   is false, so global discovery finds NO repo and every Maven patch
    ///   is silently skipped — while Maven itself would have used the
    ///   default local repo.
    /// - `M2_HOME=""` returns the RELATIVE path `repository`, which
    ///   resolves against the process CWD: the crawl (and Maven's in-place
    ///   patching) would target a `repository/` directory inside the user's
    ///   own project instead of a real local repo.
    ///
    /// Same rule as `nuget_home()`, `deno_dir()`, `go_crawler`'s
    /// `get_gomodcache`, and `utils::fs::home_dir`.
    fn m2_repo_path() -> Option<PathBuf> {
        m2_repo_path_with(&gradle_cache::ProcessEnv, Os::current(), None)
    }

    /// Scan a Maven repository directory and return all valid packages found.
    ///
    /// Uses `walkdir` to recursively find `.pom` files, then takes the
    /// coordinates from the canonical `<group>/<a>/<v>/<a>-<v>.pom` path
    /// ([`canonical_layout_coordinates`]) without reading the file once
    /// [`LayoutTrust`] has confirmed the path spells them under this root,
    /// and only otherwise extracts them from the POM content, falling back
    /// to directory path parsing.
    ///
    /// Four phases per chunk of the walk: the (serial) walk collects
    /// `.pom` paths in walk order, [`LayoutTrust::settle`] reads (serially,
    /// in walk order) the few POMs that confirm or refute its top-level
    /// directories, the reads and parses run through [`par_map`] — in
    /// parallel on the walk pool's threads, and on the calling thread when
    /// no walk thread could be spawned (each POM's coordinates depend on
    /// that file and the settled trust alone) — and the PURL dedup runs
    /// serially in walk order, so the first-seen version dir wins and
    /// packages come out exactly as the one-at-a-time scan's did.
    fn scan_maven_repo(&self, repo_path: &Path, seen: &mut HashSet<String>) -> Vec<CrawledPackage> {
        self.scan_maven_repo_chunked(repo_path, seen, POM_PARSE_CHUNK)
    }

    /// [`Self::scan_maven_repo`] over a Coursier repository root: a version
    /// directory holding only its pom ([`holds_artifact`]) is no copy.
    fn scan_coursier_repo(
        &self,
        repo_path: &Path,
        seen: &mut HashSet<String>,
    ) -> Vec<CrawledPackage> {
        self.scan_maven_repo_filtered(
            repo_path,
            seen,
            POM_PARSE_CHUNK,
            LayoutTrust::default(),
            true,
        )
    }

    /// Crawl one cache root according to its layout.
    fn scan_cache_root(
        &self,
        root: &JvmCacheRoot,
        seen: &mut HashSet<String>,
    ) -> Vec<CrawledPackage> {
        match root.layout {
            JvmCacheLayout::Maven2 if coursier_spelled(&root.path) => {
                self.scan_coursier_repo(&root.path, seen)
            }
            JvmCacheLayout::Maven2 => self.scan_maven_repo(&root.path, seen),
            // A Coursier cache directory is crawled per repository root
            // inside it; a repository root is a Maven2 tree.
            JvmCacheLayout::Coursier
                if super::coursier_cache::is_coursier_cache_dir(&root.path) =>
            {
                super::coursier_cache::repo_roots(&root.path)
                    .iter()
                    .flat_map(|repo| self.scan_coursier_repo(repo, seen))
                    .collect()
            }
            JvmCacheLayout::Coursier => self.scan_coursier_repo(&root.path, seen),
            JvmCacheLayout::Ivy => super::ivy_cache::scan(&root.path, seen),
            JvmCacheLayout::GradleModules2 => Self::scan_files21(&root.path, seen),
        }
    }

    /// Crawl a Gradle `files-2.1` tree: one package per version directory
    /// that holds `<artifact>-<version>.{jar,pom,module}` in some hash
    /// directory ([`gradle_cache::has_module_file`]), its path the VERSION
    /// directory ([`gradle_cache::installed_copies`] expands it). The
    /// coordinates are the directory names; no POM is read. Lock files never
    /// narrow this: a dependency of an unlocked configuration (buildscript,
    /// plugins) is as installed as a locked one.
    fn scan_files21(root: &Path, seen: &mut HashSet<String>) -> Vec<CrawledPackage> {
        let mut results = Vec::new();
        for (group_id, artifact_id, version) in gradle_cache::installed_versions(root) {
            let purl = crate::utils::purl::build_maven_purl(&group_id, &artifact_id, &version);
            if seen.insert(purl.clone()) {
                results.push(CrawledPackage {
                    path: root.join(&group_id).join(&artifact_id).join(&version),
                    name: artifact_id,
                    version,
                    namespace: Some(group_id),
                    purl,
                });
            }
        }
        results
    }

    /// [`Self::find_by_purls`] over a Gradle `files-2.1` tree: the version
    /// directory `<root>/<group.id>/<artifact>/<version>` when it is
    /// installed ([`gradle_cache::is_installed`]).
    fn find_in_files21(root: &Path, purls: &[String]) -> HashMap<String, CrawledPackage> {
        let mut result = HashMap::new();
        for purl in purls {
            let Some((group_id, artifact_id, version)) = crate::utils::purl::parse_maven_purl(purl)
            else {
                continue;
            };
            let gav = (
                group_id.into_owned(),
                artifact_id.into_owned(),
                version.into_owned(),
            );
            // SECURITY: `is_installed` refuses unsafe coordinates before
            // joining them onto the root (see `layout::is_path_safe`).
            if !gradle_cache::is_installed(root, &gav) {
                continue;
            }
            let (group_id, artifact_id, version) = gav;
            result.insert(
                purl.clone(),
                CrawledPackage {
                    path: root.join(&group_id).join(&artifact_id).join(&version),
                    name: artifact_id,
                    version,
                    namespace: Some(group_id),
                    purl: purl.clone(),
                },
            );
        }
        result
    }

    /// [`Self::scan_maven_repo`] over an explicit chunk size, so tests can
    /// cross the chunk boundary on a small fixture.
    fn scan_maven_repo_chunked(
        &self,
        repo_path: &Path,
        seen: &mut HashSet<String>,
        chunk: usize,
    ) -> Vec<CrawledPackage> {
        self.scan_maven_repo_trusting(repo_path, seen, chunk, LayoutTrust::default())
    }

    /// [`Self::scan_maven_repo_chunked`] from an explicit starting
    /// [`LayoutTrust`], so tests can pin what a confirmed directory does.
    fn scan_maven_repo_trusting(
        &self,
        repo_path: &Path,
        seen: &mut HashSet<String>,
        chunk: usize,
        trust: LayoutTrust,
    ) -> Vec<CrawledPackage> {
        self.scan_maven_repo_filtered(repo_path, seen, chunk, trust, false)
    }

    /// The scan, optionally keeping only version directories that hold an
    /// artifact (`require_artifact`, a Coursier root).
    fn scan_maven_repo_filtered(
        &self,
        repo_path: &Path,
        seen: &mut HashSet<String>,
        chunk: usize,
        mut trust: LayoutTrust,
        require_artifact: bool,
    ) -> Vec<CrawledPackage> {
        let chunk = chunk.max(1);
        let mut results = Vec::new();
        let mut poms: Vec<PathBuf> = Vec::new();
        let mut walk = crate::utils::fs::walk_dir(repo_path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok());

        loop {
            for entry in walk.by_ref() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                if path.extension().is_none_or(|ext| ext != "pom") {
                    continue;
                }
                if path.parent().is_none() {
                    continue;
                }
                poms.push(entry.into_path());
                if poms.len() >= chunk {
                    break;
                }
            }
            if poms.is_empty() {
                break;
            }

            let canonical: Vec<Option<(String, String, String)>> = poms
                .iter()
                .map(|path| canonical_layout_coordinates(path, repo_path))
                .collect();
            trust.settle(
                poms.iter()
                    .map(PathBuf::as_path)
                    .zip(canonical.iter().map(Option::as_ref)),
            );
            let work: Vec<_> = poms.iter().zip(canonical).collect();
            let trust = &trust;
            let parsed: Vec<Option<(String, String, String)>> = par_map(work, |(path, gav)| {
                // A canonical path under a confirmed top-level directory
                // names the coordinates outright; any other POM is parsed,
                // falling back to the directory path.
                if let Some(gav) = gav.filter(|gav| trust.trusts(gav)) {
                    return Some(gav);
                }
                let version_dir = path.parent()?;
                std::fs::read_to_string(path)
                    .ok()
                    .and_then(|content| parse_pom_group_artifact_version(&content))
                    .or_else(|| parse_path_coordinates(version_dir, repo_path))
            });

            for (path, coords) in poms.iter().zip(parsed) {
                let Some(version_dir) = path.parent() else {
                    continue;
                };
                if require_artifact && !holds_artifact(version_dir) {
                    continue;
                }
                if let Some((group_id, artifact_id, version)) = coords {
                    let purl =
                        crate::utils::purl::build_maven_purl(&group_id, &artifact_id, &version);
                    if seen.insert(purl.clone()) {
                        results.push(CrawledPackage {
                            name: artifact_id,
                            version,
                            namespace: Some(group_id),
                            purl,
                            path: version_dir.to_path_buf(),
                        });
                    }
                }
            }
            poms.clear();
        }

        results
    }

    /// Check if a directory contains at least one `.pom` file.
    async fn has_pom_file(&self, path: &Path) -> bool {
        if !is_dir(path).await {
            return false;
        }
        crate::utils::fs::list_dir_entries(path)
            .await
            .iter()
            .any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .map(|n| n.ends_with(".pom"))
                    .unwrap_or(false)
            })
    }
}

impl Default for MavenCrawler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- POM parsing tests ----

    #[test]
    fn test_parse_pom_basic() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "org.apache.commons");
        assert_eq!(a, "commons-lang3");
        assert_eq!(v, "3.12.0");
    }

    #[test]
    fn test_parse_pom_with_parent_group() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.apache</groupId>
    <artifactId>apache</artifactId>
    <version>30</version>
  </parent>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "org.apache");
        assert_eq!(a, "commons-lang3");
        assert_eq!(v, "3.12.0");
    }

    #[test]
    fn test_parse_pom_skips_dependencies() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.other</groupId>
      <artifactId>other-lib</artifactId>
      <version>2.0.0</version>
    </dependency>
  </dependencies>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_property_reference_returns_none() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>${project.version}</version>
</project>"#;
        assert!(parse_pom_group_artifact_version(content).is_none());
    }

    #[test]
    fn test_parse_pom_missing_version_returns_none() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
</project>"#;
        assert!(parse_pom_group_artifact_version(content).is_none());
    }

    #[test]
    fn test_parse_pom_group_id_from_parent_and_top_level() {
        // When both project and parent have groupId, use project-level
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.parent</groupId>
  </parent>
  <groupId>org.child</groupId>
  <artifactId>my-lib</artifactId>
  <version>2.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "org.child");
        assert_eq!(a, "my-lib");
        assert_eq!(v, "2.0.0");
    }

    #[test]
    fn test_parse_pom_skips_build_section() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>1.0.0</version>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <version>3.11.0</version>
      </plugin>
    </plugins>
  </build>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_comment_does_not_leak_skip_section_close() {
        // A comment containing `</build>` must NOT be treated as the real
        // close of the `<build>` block. Otherwise the parser would "exit"
        // the build section early and pick up a plugin's groupId/version as
        // the project's coordinates.
        let content = r#"<project>
  <artifactId>my-app</artifactId>
  <build>
    <!-- end of </build> goes here -->
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <version>3.11.0</version>
      </plugin>
    </plugins>
  </build>
  <groupId>com.example</groupId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_commented_out_dependencies_block() {
        // A commented-out `<dependencies>` block (no real close tag) must not
        // start skipping the rest of the file.
        let content = r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <!-- TODO re-enable <dependencies> later -->
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_multiline_comment() {
        // A comment spanning multiple lines that mentions skip-section tags
        // must be ignored entirely.
        let content = r#"<project>
  <!--
    This module used to declare <dependencies> and a custom <build>.
    Removed for now; see ticket ABC-123.
  -->
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_self_closing_skip_section() {
        // A self-closing `<dependencies/>` opens and closes at once and must
        // not swallow the coordinates that follow it.
        let content = r#"<project>
  <dependencies/>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_inline_skip_section_does_not_unbalance_depth() {
        // An inline `<modules></modules>` nested inside `<profiles>` must not
        // spuriously decrement the depth and leak the profile's dependency
        // coordinates.
        let content = r#"<project>
  <artifactId>my-app</artifactId>
  <profiles>
    <profile>
      <modules></modules>
      <dependencies>
        <dependency>
          <groupId>org.leak</groupId>
          <artifactId>leak</artifactId>
          <version>9.9.9</version>
        </dependency>
      </dependencies>
    </profile>
  </profiles>
  <groupId>com.example</groupId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_scan_maven_repo_comment_pom_falls_back_to_path() {
        // End-to-end: a POM whose own coordinates can't be trusted (here a
        // leaky comment) must still resolve to the correct PURL — either by
        // parsing correctly or by falling back to the on-disk path.
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir
            .path()
            .join("com")
            .join("example")
            .join("my-app")
            .join("1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("my-app-1.0.0.pom"),
            r#"<project>
  <artifactId>my-app</artifactId>
  <build>
    <!-- close </build> -->
    <plugins><plugin>
      <groupId>org.leak</groupId>
      <artifactId>leak</artifactId>
      <version>6.6.6</version>
    </plugin></plugins>
  </build>
  <groupId>com.example</groupId>
  <version>1.0.0</version>
</project>"#,
        )
        .unwrap();

        let crawler = MavenCrawler::new();
        let mut seen = HashSet::new();
        let pkgs = crawler.scan_maven_repo(dir.path(), &mut seen);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].purl, "pkg:maven/com.example/my-app@1.0.0");
    }

    #[test]
    fn test_parse_pom_realistic_all_sections_no_leak() {
        // A full-shape POM: parent (groupId inherited), plus every sibling
        // block a real POM carries — properties, scm, dependencies, build/
        // plugins — each holding decoy groupId/artifactId/version that must
        // NOT win over the project's own top-level coordinates. Existing
        // tests exercise these sections one at a time; this proves they
        // compose without unbalancing skip-depth or leaking a decoy.
        let content = r#"<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-parent</artifactId>
    <version>52</version>
  </parent>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
  <packaging>jar</packaging>
  <properties>
    <maven.compiler.source>1.8</maven.compiler.source>
  </properties>
  <scm>
    <tag>commons-lang3-3.12.0</tag>
  </scm>
  <dependencies>
    <dependency>
      <groupId>org.junit</groupId>
      <artifactId>junit</artifactId>
      <version>5.0.0</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-surefire-plugin</artifactId>
        <version>9.9.9</version>
      </plugin>
    </plugins>
  </build>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "org.apache.commons"); // inherited from <parent>
        assert_eq!(a, "commons-lang3");
        assert_eq!(v, "3.12.0");
    }

    #[test]
    fn test_scan_version_less_child_pom_rescued_by_path() {
        // Malformed/incomplete metadata: a child POM that omits its own
        // <version> (Maven would inherit it from <parent>, which this
        // line-based parser intentionally does not). parse_pom returns None,
        // so scan_maven_repo must fall back to the on-disk directory layout
        // and still resolve the correct coordinates.
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir
            .path()
            .join("com")
            .join("example")
            .join("child")
            .join("2.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("child-2.0.0.pom"),
            r#"<project>
  <parent>
    <groupId>com.example.parent</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <artifactId>child</artifactId>
</project>"#,
        )
        .unwrap();

        // The POM alone cannot be parsed (no top-level version).
        let pom = std::fs::read_to_string(pkg_dir.join("child-2.0.0.pom")).unwrap();
        assert!(parse_pom_group_artifact_version(&pom).is_none());

        // But scan rescues it from the directory path.
        let crawler = MavenCrawler::new();
        let mut seen = HashSet::new();
        let pkgs = crawler.scan_maven_repo(dir.path(), &mut seen);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].purl, "pkg:maven/com.example/child@2.0.0");
        assert_eq!(pkgs[0].name, "child");
        assert_eq!(pkgs[0].version, "2.0.0");
        assert_eq!(pkgs[0].namespace, Some("com.example".to_string()));
    }

    #[test]
    fn test_scan_maven_repo_stray_root_pom_skipped_and_duplicate_purl_deduped() {
        // (a) A stray `.pom` at the repository ROOT — a real occurrence in
        // ~/.m2 trees full of resolver droppings. Its content carries no
        // coordinates (parse_pom returns None) and the directory-path
        // fallback also fails (zero components relative to the root), so
        // the entry must be skipped rather than emit a garbage package.
        // (b) Two DIFFERENT .pom files that resolve to the SAME purl — one
        // from correct content in its own version dir, one elsewhere whose
        // CONTENT declares the first's coordinates (its file name is not
        // the canonical `<a>-<v>.pom` of its own dir, so the content is
        // read and wins over the path): the seen-set must dedupe them to a
        // single package.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("stray.pom"), "<project/>").unwrap();

        let real_dir = dir
            .path()
            .join("com")
            .join("example")
            .join("dup")
            .join("1.0.0");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(
            real_dir.join("dup-1.0.0.pom"),
            r#"<project>
  <groupId>com.example</groupId>
  <artifactId>dup</artifactId>
  <version>1.0.0</version>
</project>"#,
        )
        .unwrap();

        // Lives at com/other/shadow/9.9.9 but its content claims the same
        // coordinates as the package above. Named for those coordinates,
        // not its own directory's, so the path does not decide it.
        let shadow_dir = dir
            .path()
            .join("com")
            .join("other")
            .join("shadow")
            .join("9.9.9");
        std::fs::create_dir_all(&shadow_dir).unwrap();
        std::fs::write(
            shadow_dir.join("dup-1.0.0.pom"),
            r#"<project>
  <groupId>com.example</groupId>
  <artifactId>dup</artifactId>
  <version>1.0.0</version>
</project>"#,
        )
        .unwrap();

        let crawler = MavenCrawler::new();
        let mut seen = HashSet::new();
        let pkgs = crawler.scan_maven_repo(dir.path(), &mut seen);
        assert_eq!(
            pkgs.len(),
            1,
            "stray root pom must be skipped and the duplicate purl deduped, got {pkgs:?}"
        );
        assert_eq!(pkgs[0].purl, "pkg:maven/com.example/dup@1.0.0");
        assert_eq!(pkgs[0].name, "dup");
        assert_eq!(pkgs[0].version, "1.0.0");
        assert_eq!(pkgs[0].namespace, Some("com.example".to_string()));
    }

    #[test]
    fn test_canonical_layout_coordinates() {
        let root = Path::new("/repo");
        let coords = |rel: &str| canonical_layout_coordinates(&root.join(rel), root);
        let gav = |g: &str, a: &str, v: &str| Some((g.to_string(), a.to_string(), v.to_string()));

        assert_eq!(
            coords("org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.pom"),
            gav("org.apache.commons", "commons-lang3", "3.12.0")
        );
        // Hyphens inside the artifact or the version are no ambiguity: the
        // file name is compared against the two directory names.
        assert_eq!(
            coords("com/google/guava/guava/32.1.3-jre/guava-32.1.3-jre.pom"),
            gav("com.google.guava", "guava", "32.1.3-jre")
        );
        assert_eq!(
            coords("io/x/my-lib/1.0-SNAPSHOT/my-lib-1.0-SNAPSHOT.pom"),
            gav("io.x", "my-lib", "1.0-SNAPSHOT")
        );
        // A single-segment group is still a group.
        assert_eq!(
            coords("junit/junit/4.13/junit-4.13.pom"),
            gav("junit", "junit", "4.13")
        );

        // Not the canonical shape: the POM must be read.
        for rel in [
            // SNAPSHOT dir's timestamped POM.
            "io/x/my-lib/1.0-SNAPSHOT/my-lib-1.0-20240101.120000-1.pom",
            // Hand-placed extra POM, or one named for other coordinates.
            "com/example/app/1.0/extra.pom",
            "com/example/app/1.0/other-1.0.pom",
            "com/example/app/1.0/app-1.0.1.pom",
            "com/example/app/1.0/app1.0.pom",
            "com/example/app/1.0/app-1.0.xml",
            // No group segment, or a stray POM near the root.
            "app/1.0/app-1.0.pom",
            "stray.pom",
            // A dotted group segment is not the layout Maven writes.
            "org.acme/lib/1.0/lib-1.0.pom",
            "org/acme.tools/lib/1.0/lib-1.0.pom",
        ] {
            assert_eq!(coords(rel), None, "{rel}");
        }
        // Outside the repository root.
        assert_eq!(
            canonical_layout_coordinates(Path::new("/elsewhere/a/b/1/b-1.pom"), root),
            None
        );
    }

    /// A canonical POM at `com/example/real/2.0.0/real-2.0.0.pom` whose
    /// contents name other coordinates.
    fn disagreeing_canonical_pom(root: &Path) -> PathBuf {
        let pkg_dir = root.join("com").join("example").join("real").join("2.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("real-2.0.0.pom"),
            r#"<project>
  <groupId>org.claimed</groupId>
  <artifactId>claimed</artifactId>
  <version>9.9.9</version>
</project>"#,
        )
        .unwrap();
        pkg_dir
    }

    #[test]
    fn test_scan_canonical_path_wins_over_disagreeing_pom() {
        // MVN-1: under a top-level directory the scan has confirmed, a POM
        // at its canonical `<group>/<a>/<v>/<a>-<v>.pom` path reports the
        // directory's coordinates without being read — even one whose
        // contents name something else.
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = disagreeing_canonical_pom(dir.path());

        let mut seen = HashSet::new();
        let pkgs = MavenCrawler::new().scan_maven_repo_trusting(
            dir.path(),
            &mut seen,
            POM_PARSE_CHUNK,
            LayoutTrust::trusting(&["com"]),
        );
        assert_eq!(pkgs.len(), 1, "{pkgs:?}");
        assert_eq!(pkgs[0].purl, "pkg:maven/com.example/real@2.0.0");
        assert_eq!(pkgs[0].name, "real");
        assert_eq!(pkgs[0].version, "2.0.0");
        assert_eq!(pkgs[0].namespace, Some("com.example".to_string()));
        assert_eq!(pkgs[0].path, pkg_dir);
    }

    #[test]
    fn test_scan_disagreeing_first_sample_keeps_its_dir_content_first() {
        // The same POM as the only one under `com/`: it is the sample that
        // decides `com/`, and its disagreement leaves the directory
        // content-first — the scan reports what the file says, as it did
        // before MVN-1.
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = disagreeing_canonical_pom(dir.path());

        let mut seen = HashSet::new();
        let pkgs = MavenCrawler::new().scan_maven_repo(dir.path(), &mut seen);
        assert_eq!(pkgs.len(), 1, "{pkgs:?}");
        assert_eq!(pkgs[0].purl, "pkg:maven/org.claimed/claimed@9.9.9");
        assert_eq!(pkgs[0].path, pkg_dir);
    }

    /// A small real-shaped repository under `root/repository`: two groups
    /// under `org/`, one under `com/`, each POM agreeing with its path.
    fn agreeing_repo(root: &Path) -> PathBuf {
        let repo = root.join("repository");
        for (group, artifact, version) in [
            ("org/apache/commons", "commons-lang3", "3.12.0"),
            ("org/slf4j", "slf4j-api", "2.0.9"),
            ("com/google/guava", "guava", "32.1.3-jre"),
        ] {
            let dir = repo.join(group).join(artifact).join(version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join(format!("{artifact}-{version}.pom")),
                format!(
                    "<project><groupId>{}</groupId><artifactId>{artifact}</artifactId><version>{version}</version></project>",
                    group.replace('/', ".")
                ),
            )
            .unwrap();
        }
        repo
    }

    #[test]
    fn test_scan_misrooted_repository_keeps_content_coordinates() {
        // The canonical path spells the group relative to the scan root, so
        // a root one level too high (`~/.m2` for `~/.m2/repository`) or a
        // subtree of the repository would turn every path-derived group
        // wrong. The first POM of each top-level directory refutes the
        // path there, and the scan reads the contents as it always did.
        let dir = tempfile::tempdir().unwrap();
        let repo = agreeing_repo(dir.path());
        const LANG3: &str = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
        const SLF4J: &str = "pkg:maven/org.slf4j/slf4j-api@2.0.9";
        const GUAVA: &str = "pkg:maven/com.google.guava/guava@32.1.3-jre";
        for (root, want) in [
            (repo.clone(), vec![LANG3, SLF4J, GUAVA]),
            (dir.path().to_path_buf(), vec![LANG3, SLF4J, GUAVA]),
            (repo.join("org"), vec![LANG3, SLF4J]),
            (repo.join("org").join("apache"), vec![LANG3]),
        ] {
            let mut seen = HashSet::new();
            let purls: HashSet<String> = MavenCrawler::new()
                .scan_maven_repo(&root, &mut seen)
                .into_iter()
                .map(|p| p.purl)
                .collect();
            let want: HashSet<String> = want.into_iter().map(str::to_string).collect();
            assert_eq!(purls, want, "root {}", root.display());
        }
    }

    #[test]
    fn test_layout_trust_reads_a_bounded_number_of_unparseable_samples() {
        // Unparseable canonical POMs leave their directory unsettled; the
        // first one that parses settles it, but only within
        // LAYOUT_TRUST_ATTEMPTS reads — past that the directory stays
        // content-first instead of reading on.
        let dir = tempfile::tempdir().unwrap();
        let pom = |i: usize, content: &str| -> (PathBuf, (String, String, String)) {
            let version = format!("1.{i}");
            let path = dir
                .path()
                .join("org")
                .join("x")
                .join("a")
                .join(&version)
                .join(format!("a-{version}.pom"));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content.replace("{v}", &version)).unwrap();
            let gav = canonical_layout_coordinates(&path, dir.path()).unwrap();
            (path, gav)
        };
        let agreeing = "<project><groupId>org.x</groupId><artifactId>a</artifactId><version>{v}</version></project>";
        let cap = usize::from(LAYOUT_TRUST_ATTEMPTS);
        for (unparseable, want) in [
            (0, TrustVerdict::Trusted),
            (cap - 1, TrustVerdict::Trusted),
            (cap, TrustVerdict::Unsettled(LAYOUT_TRUST_ATTEMPTS)),
        ] {
            let mut poms: Vec<_> = (0..unparseable).map(|i| pom(i, "not xml")).collect();
            poms.push(pom(unparseable, agreeing));
            let mut trust = LayoutTrust::default();
            trust.settle(poms.iter().map(|(path, gav)| (path.as_path(), Some(gav))));
            assert_eq!(trust.dirs.get("org"), Some(&want), "{unparseable}");
        }
        // A disagreeing first parse refutes the directory for good.
        let mut trust = LayoutTrust::default();
        let refuting = pom(99, "<project><groupId>x</groupId><artifactId>a</artifactId><version>{v}</version></project>");
        let confirming = pom(98, agreeing);
        trust.settle([
            (refuting.0.as_path(), Some(&refuting.1)),
            (confirming.0.as_path(), Some(&confirming.1)),
        ]);
        assert_eq!(trust.dirs.get("org"), Some(&TrustVerdict::Untrusted));
        assert!(!trust.trusts(&confirming.1));
    }

    #[test]
    fn test_scan_non_canonical_pom_name_still_parses_content() {
        // Off the canonical shape the content still decides (and the path
        // still rescues an unparseable one): a SNAPSHOT dir's timestamped
        // POM and a POM under a dotted group directory.
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir
            .path()
            .join("io")
            .join("x")
            .join("snap")
            .join("1.0-SNAPSHOT");
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(
            snap_dir.join("snap-1.0-20240101.120000-1.pom"),
            r#"<project>
  <groupId>io.x</groupId>
  <artifactId>snap</artifactId>
  <version>1.0-SNAPSHOT</version>
</project>"#,
        )
        .unwrap();
        let dotted_dir = dir.path().join("org.acme").join("lib").join("1.0");
        std::fs::create_dir_all(&dotted_dir).unwrap();
        std::fs::write(
            dotted_dir.join("lib-1.0.pom"),
            r#"<project>
  <groupId>org.acme.content</groupId>
  <artifactId>lib</artifactId>
  <version>1.0</version>
</project>"#,
        )
        .unwrap();

        let mut seen = HashSet::new();
        let pkgs = MavenCrawler::new().scan_maven_repo(dir.path(), &mut seen);
        let purls: HashSet<_> = pkgs.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(
            purls,
            HashSet::from([
                "pkg:maven/io.x/snap@1.0-SNAPSHOT",
                "pkg:maven/org.acme.content/lib@1.0",
            ]),
            "{pkgs:?}"
        );
    }

    #[test]
    fn test_parse_pom_foreign_element_prefixed_with_skip_name() {
        // REGRESSION: a top-level element whose name merely *starts with* a
        // skip-section name (here `<buildtools>` vs the `build` skip section,
        // and `<modulesInfo>` vs `modules`) must NOT open a skip section.
        //
        // The opening match was a bare substring (`<build`), so `<buildtools>`
        // matched as an open; its close `</buildtools>` never equals `</build>`,
        // so the phantom open never balanced and `skip_depth` stayed >0 for the
        // rest of the file — swallowing the project's real coordinates.
        let content = r#"<project>
  <groupId>com.example</groupId>
  <buildtools>ci-metadata</buildtools>
  <modulesInfo>x</modulesInfo>
  <artifactId>my-app</artifactId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_foreign_prefixed_element_does_not_swallow_trailing_coords() {
        // The decoy element appears BEFORE all coordinates, so if it wrongly
        // opened a skip section every coordinate would be lost and parse would
        // return None instead of the real package.
        let content = r#"<project>
  <modulesInfo>aggregator-notes</modulesInfo>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <version>2.5.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "2.5.0");
    }

    #[test]
    fn test_parse_pom_skip_section_close_tag_with_whitespace() {
        // XML permits whitespace before `>` in a closing tag (`</build >`).
        // An exact `</build>` match would miss it, leaving `build` open and
        // leaking the plugin's coordinates. The boundary-aware close handles it.
        let content = r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <build>
    <plugins>
      <plugin>
        <groupId>org.leak</groupId>
        <artifactId>leak-plugin</artifactId>
        <version>9.9.9</version>
      </plugin>
    </plugins>
  </build >
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_compact_single_line_skip_block_does_not_leak() {
        // REGRESSION: a skip section that opens AND closes on one physical
        // line (compact/minified formatting) leaves skip_depth unchanged, and
        // extraction then ran over that same line — leaking the dependency's
        // <version> as the project's (the project's own <version> comes
        // later, but first-match wins). Parse must not return 9.9.9 here.
        let content = r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <dependencies><dependency><groupId>org.leak</groupId><artifactId>leak</artifactId><version>9.9.9</version></dependency></dependencies>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_value_on_skip_section_close_line_does_not_leak() {
        // REGRESSION: on the line that CLOSES a skip section, the depth is
        // decremented before the skip check, so a coordinate sharing that
        // physical line (still inside the section) was extracted — leaking
        // the plugin's <version> as the project's.
        let content = r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-app</artifactId>
  <build>
    <plugins><plugin>
      <groupId>org.leak</groupId>
      <version>9.9.9</version></plugin></plugins></build>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_property_named_coordinate_does_not_leak() {
        // REGRESSION: <properties> is free-form (xs:any), so a property named
        // exactly `version`/`groupId`/`artifactId` is schema-valid — Maven
        // warns about shadowing the built-ins but permits it, and such POMs
        // exist among the third-party artifacts a ~/.m2 scan walks. The
        // property matched the coordinate needle before the project's own
        // tag, leaking a WRONG Some (here 9.9.9 / org.leak) — which, unlike
        // the parser's None failures, suppresses the directory-path fallback
        // rescue in scan_maven_repo.
        let content = r#"<project>
  <artifactId>my-app</artifactId>
  <properties>
    <groupId>org.leak</groupId>
    <artifactId>leak</artifactId>
    <version>9.9.9</version>
  </properties>
  <groupId>com.example</groupId>
  <version>1.0.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-app");
        assert_eq!(v, "1.0.0");
    }

    #[test]
    fn test_parse_pom_parent_block_with_foreign_prefixed_child() {
        // A `<parentLink>` decoy must not be mistaken for opening the real
        // `<parent>` block, and the real `<parent>` groupId must still be the
        // fallback when the project omits its own groupId.
        let content = r#"<project>
  <parentLink>https://example.com</parentLink>
  <parent>
    <groupId>org.apache</groupId>
    <artifactId>apache</artifactId>
    <version>30</version>
  </parent>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#;
        let (g, a, v) = parse_pom_group_artifact_version(content).unwrap();
        assert_eq!(g, "org.apache");
        assert_eq!(a, "commons-lang3");
        assert_eq!(v, "3.12.0");
    }

    // ---- opening_tag / contains_closing_tag boundary tests ----

    #[test]
    fn test_opening_tag_boundary() {
        // Real opening tags.
        assert_eq!(opening_tag("<build>", "build"), Some(false));
        assert_eq!(opening_tag("  <build attr=\"x\">", "build"), Some(false));
        assert_eq!(opening_tag("<build/>", "build"), Some(true));
        assert_eq!(opening_tag("<build foo=\"x\" />", "build"), Some(true));
        // Attribute list spilling onto the next line — name at end of line.
        assert_eq!(opening_tag("<build", "build"), Some(false));
        // Attribute list spilling onto the next line — whitespace boundary
        // after the name but no `>` anywhere on the line: a real,
        // non-self-closing open (the `after.find('>')` None arm).
        assert_eq!(opening_tag("<build attr=\"x\"", "build"), Some(false));
        assert_eq!(
            opening_tag("<dependencies foo", "dependencies"),
            Some(false)
        );
        // Prefix-only matches are NOT opening tags.
        assert_eq!(opening_tag("<buildtools>", "build"), None);
        assert_eq!(opening_tag("<modulesInfo>x</modulesInfo>", "modules"), None);
        // Close tags are not opens.
        assert_eq!(opening_tag("</build>", "build"), None);
        // A genuine open later on a line that starts with a decoy prefix.
        assert_eq!(opening_tag("<buildtools/> <build>", "build"), Some(false));
    }

    #[test]
    fn test_contains_closing_tag_boundary() {
        assert!(contains_closing_tag("</build>", "build"));
        assert!(contains_closing_tag("</build >", "build")); // whitespace tolerated
        assert!(contains_closing_tag("stuff </build> more", "build"));
        assert!(!contains_closing_tag("</buildtools>", "build")); // prefix decoy
        assert!(!contains_closing_tag("<build>", "build")); // open is not a close
    }

    // ---- extract_xml_value tests ----

    #[test]
    fn test_extract_xml_value() {
        assert_eq!(
            extract_xml_value("  <groupId>org.apache</groupId>", "groupId"),
            Some("org.apache".to_string())
        );
        assert_eq!(
            extract_xml_value("  <version>1.0.0</version>", "version"),
            Some("1.0.0".to_string())
        );
        assert_eq!(extract_xml_value("  <other>foo</other>", "groupId"), None);
        assert_eq!(extract_xml_value("  <groupId></groupId>", "groupId"), None);
    }

    // ---- parse_path_coordinates tests ----

    #[test]
    fn test_parse_path_coordinates() {
        let repo = Path::new("/home/user/.m2/repository");
        let version_dir =
            Path::new("/home/user/.m2/repository/org/apache/commons/commons-lang3/3.12.0");
        let (g, a, v) = parse_path_coordinates(version_dir, repo).unwrap();
        assert_eq!(g, "org.apache.commons");
        assert_eq!(a, "commons-lang3");
        assert_eq!(v, "3.12.0");
    }

    #[test]
    fn test_parse_path_coordinates_short_path() {
        let repo = Path::new("/repo");
        let version_dir = Path::new("/repo/foo/bar");
        // Only 2 components — not enough (need at least groupId/artifactId/version)
        assert!(parse_path_coordinates(version_dir, repo).is_none());
    }

    // ---- find_by_purls tests ----

    #[tokio::test]
    async fn test_find_by_purls_maven() {
        let dir = tempfile::tempdir().unwrap();

        // Create Maven repo layout: org/apache/commons/commons-lang3/3.12.0/
        let pkg_dir = dir
            .path()
            .join("org")
            .join("apache")
            .join("commons")
            .join("commons-lang3")
            .join("3.12.0");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("commons-lang3-3.12.0.pom"),
            r#"<project>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#,
        )
        .await
        .unwrap();

        let crawler = MavenCrawler::new();
        let purls = vec![
            "pkg:maven/org.apache.commons/commons-lang3@3.12.0".to_string(),
            "pkg:maven/com.google.guava/guava@32.1.3-jre".to_string(),
        ];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:maven/org.apache.commons/commons-lang3@3.12.0"));
        assert!(!result.contains_key("pkg:maven/com.google.guava/guava@32.1.3-jre"));

        let pkg = &result["pkg:maven/org.apache.commons/commons-lang3@3.12.0"];
        assert_eq!(pkg.name, "commons-lang3");
        assert_eq!(pkg.version, "3.12.0");
        assert_eq!(pkg.namespace, Some("org.apache.commons".to_string()));
    }

    #[tokio::test]
    async fn test_find_by_purls_rejects_traversal_coordinate() {
        // SECURITY: a tampered manifest PURL whose coordinates carry a `..`
        // segment (here the artifactId `../../escaped`) must NOT resolve to a
        // directory outside the Maven repo root. Maven patches are applied IN
        // PLACE at the directory the crawler returns (no redirect backend
        // stands between resolution and disk), so an escape means an
        // arbitrary out-of-tree write. `has_pom_file` only checks for
        // a `.pom` file, which does nothing to stop traversal — hence the
        // fail-closed coordinate guard. Twin of the go/deno crawler guards.
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        // The intermediate group dir must exist for the OS to resolve the
        // `..` segments — real `~/.m2/repository` trees are full of them.
        tokio::fs::create_dir_all(repo.join("g")).await.unwrap();

        // An out-of-tree directory that DOES contain a `.pom`, so the only
        // thing standing between the attacker and a match is the guard.
        let escaped = root.path().join("escaped").join("1.0.0");
        tokio::fs::create_dir_all(&escaped).await.unwrap();
        tokio::fs::write(escaped.join("evil.pom"), "<project/>")
            .await
            .unwrap();

        // repo/g/../../escaped/1.0.0 == root/escaped/1.0.0
        let purls = vec!["pkg:maven/g/../../escaped@1.0.0".to_string()];

        let crawler = MavenCrawler::new();
        let result = crawler.find_by_purls(&repo, &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "traversal PURL must not resolve to an out-of-tree directory, got {result:?}"
        );
    }

    /// A version Maven only read the pom of (beside its tracking files) is
    /// no installed copy; a jar of any classifier is one.
    #[test]
    fn a_version_dir_with_only_its_pom_holds_no_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let version = dir.path().join("org/x/lib/1.0");
        std::fs::create_dir_all(&version).unwrap();
        assert!(!pom_only_version_dir(&version, "lib", "1.0"), "no pom");
        for name in [
            "lib-1.0.pom",
            "lib-1.0.pom.sha1",
            "lib-1.0.jar.lastUpdated",
            "_remote.repositories",
            "resolver-status.properties",
            "m2e-lastUpdated.properties",
            "maven-metadata-central.xml",
        ] {
            std::fs::write(version.join(name), b"x").unwrap();
        }
        assert!(pom_only_version_dir(&version, "lib", "1.0"));
        std::fs::write(version.join("lib-1.0-tests.jar"), b"x").unwrap();
        assert!(!pom_only_version_dir(&version, "lib", "1.0"));
        std::fs::remove_file(version.join("lib-1.0-tests.jar")).unwrap();
        std::fs::write(version.join("lib-1.0.jar"), b"x").unwrap();
        assert!(!pom_only_version_dir(&version, "lib", "1.0"));
    }

    // ---- m2_repo_path env tests ----

    use crate::test_env::EnvGuard;

    /// B66: with no usable home the default used to be the literal
    /// RELATIVE `~/.m2/repository`, which resolves against the working
    /// directory: a `~/.m2` inside the scanned project was crawled (and
    /// patched in place) as the user's local repository. A relative `HOME`
    /// is no home either; an absolute `USERPROFILE` or injected home still
    /// names one.
    #[test]
    fn m2_repo_path_with_no_usable_home_names_no_repository() {
        let env = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let m2_repo_path_with_unix =
            |e: &HashMap<String, String>, h| m2_repo_path_with(e, Os::Unix, h);
        assert_eq!(m2_repo_path_with_unix(&env(&[]), None), None);
        assert_eq!(m2_repo_path_with_unix(&env(&[("HOME", "")]), None), None);
        assert_eq!(m2_repo_path_with_unix(&env(&[("HOME", "~")]), None), None);
        assert_eq!(
            m2_repo_path_with_unix(&env(&[("HOME", "rel/home")]), Some(Path::new("also-rel"))),
            None
        );
        let abs = std::env::temp_dir();
        let abs_s = abs.to_str().unwrap();
        let want = Some(abs.join(".m2").join("repository"));
        assert_eq!(
            m2_repo_path_with_unix(&env(&[("HOME", "rel"), ("USERPROFILE", abs_s)]), None),
            want
        );
        assert_eq!(
            m2_repo_path_with_unix(&env(&[("HOME", "~")]), Some(&abs)),
            want
        );
        assert_eq!(m2_repo_path_with_unix(&env(&[("HOME", abs_s)]), None), want);
    }

    #[test]
    #[serial_test::serial]
    fn m2_repo_path_treats_empty_maven_repo_local_as_unset() {
        // REGRESSION: `std::env::var` yields `Ok("")` for a set-but-empty
        // var, so an empty `MAVEN_REPO_LOCAL` (a CI script exporting an
        // unset variable) returned `PathBuf::from("")`. `is_dir("")` is
        // false, so global discovery silently found NO repo and every
        // Maven patch was skipped — while Maven itself would have used the
        // default local repo. Empty must fall through, exactly as
        // `nuget_home()` treats an empty `NUGET_PACKAGES`.
        let repo_local = tempfile::tempdir().unwrap();
        let _local = EnvGuard::set("MAVEN_REPO_LOCAL", "");
        let _args = EnvGuard::unset("MAVEN_ARGS");
        let _opts = EnvGuard::set(
            "MAVEN_OPTS",
            format!("-Dmaven.repo.local={}", repo_local.path().display()),
        );

        let repo = MavenCrawler::m2_repo_path();
        assert_eq!(
            repo,
            Some(repo_local.path().to_path_buf()),
            "empty MAVEN_REPO_LOCAL must fall through to -Dmaven.repo.local, got {repo:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn m2_repo_path_treats_empty_m2_home_as_unset() {
        // REGRESSION: an empty `M2_HOME` produced `PathBuf::from("")
        // .join("repository")` == the RELATIVE path `repository`. That
        // resolves against the process CWD, so the crawler would scan — and
        // Maven's in-place patcher would write into — a `repository/`
        // directory inside the user's own project. Same CWD-relative hazard
        // the `utils::fs::home_dir` and `go_crawler` empty-HOME fixes closed.
        let _local = EnvGuard::unset("MAVEN_REPO_LOCAL");
        let _args = EnvGuard::unset("MAVEN_ARGS");
        let _opts = EnvGuard::unset("MAVEN_OPTS");
        let _maven_home = EnvGuard::unset("MAVEN_HOME");
        let _m2 = EnvGuard::set("M2_HOME", "");
        // Point the home directory at an empty dir so a developer's own
        // `~/.m2/settings.xml` <localRepository> can't change the result.
        let home = tempfile::tempdir().unwrap();
        let _home = EnvGuard::set("HOME", home.path());
        let _profile = EnvGuard::set("USERPROFILE", home.path());

        let repo = MavenCrawler::m2_repo_path();
        assert_ne!(
            repo,
            Some(PathBuf::from("repository")),
            "empty M2_HOME must not yield a CWD-relative repo path"
        );
        assert!(
            repo.as_deref()
                .is_none_or(|r| r.ends_with(".m2/repository")),
            "empty M2_HOME must fall through to the ~/.m2/repository default, got {repo:?}"
        );
    }

    // ---- crawl_all tests ----

    #[tokio::test]
    async fn test_crawl_all_maven() {
        let dir = tempfile::tempdir().unwrap();

        // Create two Maven packages
        let pkg1_dir = dir
            .path()
            .join("org")
            .join("apache")
            .join("commons")
            .join("commons-lang3")
            .join("3.12.0");
        tokio::fs::create_dir_all(&pkg1_dir).await.unwrap();
        tokio::fs::write(
            pkg1_dir.join("commons-lang3-3.12.0.pom"),
            r#"<project>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#,
        )
        .await
        .unwrap();

        let pkg2_dir = dir
            .path()
            .join("com")
            .join("google")
            .join("guava")
            .join("guava")
            .join("32.1.3-jre");
        tokio::fs::create_dir_all(&pkg2_dir).await.unwrap();
        tokio::fs::write(
            pkg2_dir.join("guava-32.1.3-jre.pom"),
            r#"<project>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <version>32.1.3-jre</version>
</project>"#,
        )
        .await
        .unwrap();

        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 2);

        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert!(purls.contains("pkg:maven/org.apache.commons/commons-lang3@3.12.0"));
        assert!(purls.contains("pkg:maven/com.google.guava/guava@32.1.3-jre"));
    }

    /// #265: in project mode a Maven build's crawl keeps only what its
    /// poms reach; the rest of the shared local repository (cached by other
    /// projects) is not this project's. `--global` still lists everything.
    #[tokio::test]
    #[serial_test::serial]
    async fn project_mode_crawl_keeps_only_the_projects_graph() {
        let dir = tempfile::tempdir().unwrap();
        let (cwd, repo) = (dir.path().join("app"), dir.path().join("m2"));
        let pom = |g: &str, a: &str, v: &str, deps: &str| {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>{g}</groupId>\
                 <artifactId>{a}</artifactId><version>{v}</version>\
                 <dependencies>{deps}</dependencies></project>"
            )
        };
        let dep = |g: &str, a: &str, v: &str, scope: &str| {
            format!(
                "<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>\
                 <version>{v}</version><scope>{scope}</scope></dependency>"
            )
        };
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(
            cwd.join("pom.xml"),
            pom(
                "com.example",
                "unrelated-app",
                "1.0.0",
                &dep("junit", "junit", "4.13.2", "test"),
            ),
        )
        .unwrap();
        for (g, a, v, deps) in [
            (
                "junit",
                "junit",
                "4.13.2",
                dep("org.hamcrest", "hamcrest-core", "1.3", "compile"),
            ),
            ("org.hamcrest", "hamcrest-core", "1.3", String::new()),
            // Cached by another project.
            (
                "org.apache.commons",
                "commons-lang3",
                "3.12.0",
                String::new(),
            ),
        ] {
            let d = repo.join(g.replace('.', "/")).join(a).join(v);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(format!("{a}-{v}.pom")), pom(g, a, v, &deps)).unwrap();
        }
        let env = JvmEnv {
            m2_repo: Some(repo.clone()),
            m2_undetermined: None,
            gradle: None,
        };
        let purls = |packages: Vec<CrawledPackage>| {
            let mut p: Vec<String> = packages.into_iter().map(|p| p.purl).collect();
            p.sort();
            p
        };
        let local = CrawlerOptions {
            cwd: cwd.clone(),
            global: false,
            global_prefix: None,
        };
        assert_eq!(
            purls(MavenCrawler::new().crawl_all_with(&local, &env).await),
            [
                "pkg:maven/junit/junit@4.13.2",
                "pkg:maven/org.hamcrest/hamcrest-core@1.3",
            ]
        );
        let global = CrawlerOptions {
            global: true,
            ..local
        };
        // A global crawl also reads the Coursier and Ivy caches of the
        // machine running the suite (they are not part of `JvmEnv`), so
        // only the packages it reports from the pinned repository are
        // compared, and those exactly. The repository is crawled before
        // those caches and the first copy of a purl wins, so a copy of one
        // of these in the machine's caches is never the one reported.
        let mut pinned = MavenCrawler::new().crawl_all_with(&global, &env).await;
        pinned.retain(|p| p.path.starts_with(&repo));
        assert_eq!(
            purls(pinned),
            [
                "pkg:maven/junit/junit@4.13.2",
                "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
                "pkg:maven/org.hamcrest/hamcrest-core@1.3",
            ],
            "a global crawl is not scoped"
        );
    }

    #[tokio::test]
    async fn test_crawl_all_deduplication() {
        let dir = tempfile::tempdir().unwrap();

        // Create one package
        let pkg_dir = dir
            .path()
            .join("com")
            .join("example")
            .join("my-lib")
            .join("1.0.0");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("my-lib-1.0.0.pom"),
            r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-lib</artifactId>
  <version>1.0.0</version>
</project>"#,
        )
        .await
        .unwrap();

        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:maven/com.example/my-lib@1.0.0");
    }

    #[tokio::test]
    async fn test_crawl_fallback_to_path_parsing() {
        let dir = tempfile::tempdir().unwrap();

        // Create package with POM that has property references (can't parse)
        let pkg_dir = dir
            .path()
            .join("com")
            .join("example")
            .join("my-lib")
            .join("2.0.0");
        tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
        tokio::fs::write(
            pkg_dir.join("my-lib-2.0.0.pom"),
            r#"<project>
  <groupId>com.example</groupId>
  <artifactId>my-lib</artifactId>
  <version>${project.version}</version>
</project>"#,
        )
        .await
        .unwrap();

        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:maven/com.example/my-lib@2.0.0");
        assert_eq!(packages[0].name, "my-lib");
        assert_eq!(packages[0].namespace, Some("com.example".to_string()));
    }

    #[tokio::test]
    async fn test_get_maven_repo_paths_not_java_project() {
        let dir = tempfile::tempdir().unwrap();
        // No pom.xml or build.gradle — should return empty
        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };

        let paths = crawler.get_maven_repo_paths(&options).await.unwrap();
        assert!(paths.is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn test_get_maven_repo_paths_java_project_missing_repo_returns_empty() {
        // Local mode with a real Java marker (pom.xml) in the cwd but a
        // Maven local repo that does not exist on disk: the java-project
        // gate passes, yet discovery must return empty rather than hand a
        // phantom repo path to the scanner.
        let project = tempfile::tempdir().unwrap();
        tokio::fs::write(project.path().join("pom.xml"), "<project/>")
            .await
            .unwrap();
        let missing = project.path().join("no-such-m2-repo");
        let _local = EnvGuard::set("MAVEN_REPO_LOCAL", &missing);

        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: project.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let paths = crawler.get_maven_repo_paths(&options).await.unwrap();
        // Only the Maven local repository is pinned here; a Coursier or Ivy
        // cache of the machine running the suite may legitimately appear.
        assert!(
            !paths.contains(&missing) && paths.iter().all(|p| !p.starts_with(project.path())),
            "a java project with a missing m2 repo must yield no repo paths, got {paths:?}"
        );
    }

    #[tokio::test]
    async fn test_get_maven_repo_paths_with_global_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let crawler = MavenCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let paths = crawler.get_maven_repo_paths(&options).await.unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], dir.path().to_path_buf());
    }

    // ── Equivalence with the serial scan (oracle) ────────────────────

    mod equivalence {
        use super::super::oracle::LegacyMavenCrawler;
        use super::*;
        use crate::crawlers::oracle_support::{
            mkdir, rows, symlink, write, write_bytes, PermGuard,
        };
        use crate::test_rng::Rng;

        const GROUPS: &[&str] = &["org/apache/commons", "com/google/guava", "io/netty"];
        const ARTIFACTS: &[&str] = &["commons-lang3", "guava", "netty-all", "dup"];
        const VERSIONS: &[&str] = &["3.12.0", "31.1-jre", "4.1.100.Final", "1.0-SNAPSHOT"];

        /// A POM for `group/artifact/version`. `consistent` never writes
        /// one whose content names other coordinates than its directory.
        fn pom(
            rng: &mut Rng,
            group: &str,
            artifact: &str,
            version: &str,
            consistent: bool,
        ) -> String {
            let g = group.replace('/', ".");
            match rng.below(6) {
                2 if consistent => format!("<project><groupId>{g}</groupId><artifactId>{artifact}</artifactId><version>{version}</version></project>"),
                0 => format!("<project><parent><groupId>{g}</groupId><artifactId>parent</artifactId><version>{version}</version></parent><artifactId>{artifact}</artifactId></project>"),
                1 => "<project><!-- <groupId>x</groupId> --></project>".to_string(),
                2 => "<project>\n<groupId>dup.group</groupId>\n<artifactId>dup</artifactId>\n<version>1.0</version>\n</project>".to_string(),
                3 => "not xml at all".to_string(),
                _ => format!("<project>\n  <groupId>{g}</groupId>\n  <artifactId>{artifact}</artifactId>\n  <version>{version}</version>\n  <dependencies><dependency><groupId>z</groupId></dependency></dependencies>\n</project>"),
            }
        }

        fn repo(rng: &mut Rng, root: &Path, outside: &Path, perms: &mut PermGuard) {
            repo_with(rng, root, outside, perms, false);
        }

        fn repo_with(
            rng: &mut Rng,
            root: &Path,
            outside: &Path,
            perms: &mut PermGuard,
            consistent: bool,
        ) {
            mkdir(root);
            for i in 0..rng.below(30) {
                let (group, artifact, version) =
                    (rng.pick(GROUPS), rng.pick(ARTIFACTS), rng.pick(VERSIONS));
                let dir = root.join(group).join(artifact).join(version);
                let file = dir.join(format!("{artifact}-{version}.pom"));
                match rng.below(12) {
                    0 => mkdir(&file),
                    1 => write_bytes(&file, b"<project><groupId>\xff</groupId></project>"),
                    2 => write(&dir.join(format!("{artifact}-{version}.jar")), "jar"),
                    3 => {
                        let target = outside.join(format!("t{i}"));
                        write(
                            &target.join("linked-1.0.pom"),
                            &pom(rng, group, artifact, version, consistent),
                        );
                        symlink(&target, &dir.join("linked"));
                        symlink(&target.join("linked-1.0.pom"), &dir.join("link.pom"));
                    }
                    4 => {
                        write(&file, &pom(rng, group, artifact, version, consistent));
                        perms.plan(&dir, 0o000);
                    }
                    5 => write(
                        &dir.join("extra.pom"),
                        &pom(rng, group, artifact, version, consistent),
                    ),
                    _ => write(&file, &pom(rng, group, artifact, version, consistent)),
                }
            }
        }

        /// Chunking the parallel parse changes nothing: the walk, the
        /// parse and the dedup each stay in walk order, so every chunk
        /// size — one POM at a time included — produces the serial
        /// oracle's rows, with the first-seen version dir still winning
        /// across a chunk boundary.
        #[tokio::test]
        async fn every_parse_chunk_size_matches_the_serial_oracle() {
            let mut total = 0;
            for seed in 0..16u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("repository");
                repo(&mut rng, &root, &tmp.path().join("outside"), &mut perms);
                perms.apply();
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let old = LegacyMavenCrawler::crawl_all(&options).await;
                for chunk in [0usize, 1, 2, 3, 7, 4096] {
                    let mut seen = HashSet::new();
                    let found = MavenCrawler.scan_maven_repo_chunked(&root, &mut seen, chunk);
                    assert_eq!(rows(&found), rows(&old), "seed {seed}, chunk {chunk}");
                }
                total += old.len();
            }
            assert!(total > 50, "vacuous fixtures: {total}");
        }

        /// The no-walk-pool fallback (the OS refused even one walk thread,
        /// so `run_walk` runs the walk on the calling blocking-pool thread)
        /// scans exactly as the serial oracle does. A bare rayon iterator
        /// here would instead build rayon's GLOBAL pool from that thread —
        /// which needs the threads the OS just refused, and panics when it
        /// cannot get them — where the serial scan simply finished.
        #[tokio::test]
        async fn no_pool_repos_match_the_serial_oracle() {
            let _off = crate::crawlers::walk_pool::test_hooks::DisablePool::new();
            let mut total = 0;
            for seed in 0..16u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("repository");
                repo(&mut rng, &root, &tmp.path().join("outside"), &mut perms);
                perms.apply();
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let new = MavenCrawler::new().crawl_all(&options).await;
                let old = LegacyMavenCrawler::crawl_all(&options).await;
                assert_eq!(rows(&new), rows(&old), "no pool, seed {seed}");
                total += old.len();
            }
            assert!(total > 50, "vacuous fixtures: {total}");
        }

        /// MVN-1 changes nothing on a repository whose canonically placed
        /// POMs agree with their directories — the shape Maven itself
        /// writes: the path-first scan reports exactly what the scan that
        /// read every POM reported, the parse and path-rescue arms
        /// included (`extra.pom`, unreadable and non-UTF-8 files, parent-only
        /// and comment-only POMs).
        #[tokio::test]
        async fn consistent_repos_match_the_content_first_scan() {
            let mut total = 0;
            for seed in 0..64u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("repository");
                repo_with(
                    &mut rng,
                    &root,
                    &tmp.path().join("outside"),
                    &mut perms,
                    true,
                );
                perms.apply();
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let new = MavenCrawler::new().crawl_all(&options).await;
                let old = super::super::oracle::crawl_all_content_first(&options).await;
                assert_eq!(rows(&new), rows(&old), "seed {seed}");
                total += old.len();
            }
            assert!(total > 200, "vacuous fixtures: {total}");
        }

        /// The path-first step is only as right as the scan root: from a
        /// root one level above the repository, or from inside it (a
        /// top-level group dir, or two levels in), every path-derived group
        /// would be wrong. [`LayoutTrust`] must notice and leave such a
        /// scan exactly as the content-first scan had it — the parse and
        /// path-rescue arms included.
        #[tokio::test]
        async fn misrooted_repos_match_the_content_first_scan() {
            let mut total = 0;
            for seed in 0..64u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("repository");
                repo_with(
                    &mut rng,
                    &root,
                    &tmp.path().join("outside"),
                    &mut perms,
                    true,
                );
                perms.apply();
                let mut misroots = vec![tmp.path().to_path_buf()];
                misroots.extend(
                    ["org", "com", "io", "org/apache", "com/google"]
                        .iter()
                        .map(|sub| root.join(sub))
                        .filter(|dir| dir.is_dir()),
                );
                for misroot in misroots {
                    let options = CrawlerOptions {
                        cwd: tmp.path().to_path_buf(),
                        global: false,
                        global_prefix: Some(misroot.clone()),
                    };
                    let new = MavenCrawler::new().crawl_all(&options).await;
                    let old = super::super::oracle::crawl_all_content_first(&options).await;
                    assert_eq!(rows(&new), rows(&old), "seed {seed}, {}", misroot.display());
                    total += old.len();
                }
            }
            assert!(total > 400, "vacuous fixtures: {total}");
        }

        #[tokio::test]
        async fn randomized_repos_match_the_serial_oracle() {
            let mut total = 0;
            for seed in 0..64u64 {
                let tmp = tempfile::tempdir().unwrap();
                let mut perms = PermGuard::default();
                let mut rng = Rng::new(seed);
                let root = tmp.path().join("repository");
                repo(&mut rng, &root, &tmp.path().join("outside"), &mut perms);
                perms.apply();
                let options = CrawlerOptions {
                    cwd: tmp.path().to_path_buf(),
                    global: false,
                    global_prefix: Some(root.clone()),
                };
                let new = MavenCrawler::new().crawl_all(&options).await;
                let old = LegacyMavenCrawler::crawl_all(&options).await;
                assert_eq!(rows(&new), rows(&old), "seed {seed}");
                total += old.len();
            }
            assert!(total > 200, "vacuous fixtures: {total}");
        }
    }
}
