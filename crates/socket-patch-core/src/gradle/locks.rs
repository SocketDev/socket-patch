//! Gradle dependency-lock files.
//!
//! Gradle 6+ keeps one `gradle.lockfile` per project (plus
//! `buildscript-gradle.lockfile` and, from 7.x, `settings-gradle.lockfile`
//! for the build-logic classpaths), each line `group:name:version=conf,…`
//! and an `empty=` line naming configurations that resolved nothing. The
//! legacy (pre-6.0 format) layout keeps one file per configuration under
//! `gradle/dependency-locks/<conf>.lockfile`, each line a bare
//! `group:name:version`.
//!
//! Locks never filter scan; hosted mode rewrites the base version to the
//! suffixed one in every lock file, and discovery reports lock membership.

use std::collections::HashMap;

use super::{join_rel, ListFn};
use crate::formats::text::{split_bom, strip_bom, BOM};

/// Per-project lock file names.
pub const LOCKFILE_NAMES: &[&str] = &[
    "gradle.lockfile",
    "buildscript-gradle.lockfile",
    "settings-gradle.lockfile",
];

/// Whether `rel` is a settings-classpath lock (`settings-gradle.lockfile`
/// of any build): it locks what the settings script's own classpath
/// resolves, before the script runs.
pub fn is_settings_lock(rel: &str) -> bool {
    rel.rsplit('/').next() == Some("settings-gradle.lockfile")
}

/// The legacy per-configuration lock directory, relative to a project.
pub const LEGACY_LOCK_DIR: &str = "gradle/dependency-locks";

/// Directories never searched for lock files.
const PRUNED: &[&str] = &["build", ".gradle", "node_modules", ".socket", ".git"];
/// How deep below the root the search goes.
const MAX_DEPTH: usize = 8;
/// A bound on directories listed, so a huge checkout cannot stall.
const MAX_DIRS: usize = 20_000;

/// Every lock file in the tree under `root` (in `list`'s path space, so
/// the results join `root`), whichever build it belongs to: the
/// per-project files and every legacy `gradle/dependency-locks/*.lockfile`.
/// `build/`, `.gradle/`, `node_modules/`, `.socket/` and `.git/` are not
/// searched, nor anything deeper than eight directories. Sorted.
///
/// This is an inventory (discovery, reports): it also finds the lock files
/// of nested builds the root build does not include (samples, test
/// fixtures). Anything that rewrites lock files for a build uses
/// [`lockfile_paths_in`] with that build's project directories
/// (`ScriptGraph::lockfile_paths`).
pub fn lockfile_paths(list: ListFn<'_>, root: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_string(), 0usize)];
    let mut listed = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        listed += 1;
        if listed > MAX_DIRS {
            break;
        }
        for child in list(&dir) {
            if let Some(name) = child.strip_suffix('/') {
                if name.is_empty() || PRUNED.contains(&name) {
                    continue;
                }
                let sub = join_rel(&dir, name);
                if name == "gradle" {
                    let legacy = join_rel(&sub, "dependency-locks");
                    for f in list(&legacy) {
                        if !f.ends_with('/') && f.ends_with(".lockfile") {
                            out.push(join_rel(&legacy, &f));
                        }
                    }
                }
                if depth < MAX_DEPTH {
                    stack.push((sub, depth + 1));
                }
            } else if LOCKFILE_NAMES.contains(&child.as_str()) {
                out.push(join_rel(&dir, &child));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The lock files of the given project directories (in `list`'s path
/// space): each one's per-project files and its legacy
/// `gradle/dependency-locks/*.lockfile`. Sorted.
pub fn lockfile_paths_in(list: ListFn<'_>, project_dirs: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for dir in project_dirs {
        for child in list(dir) {
            if LOCKFILE_NAMES.contains(&child.as_str()) {
                out.push(join_rel(dir, &child));
            }
        }
        let legacy = join_rel(dir, LEGACY_LOCK_DIR);
        for f in list(&legacy) {
            if !f.ends_with('/') && f.ends_with(".lockfile") {
                out.push(join_rel(&legacy, &f));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// One locked module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    pub group: String,
    pub artifact: String,
    pub version: String,
    /// The configurations it is locked for; empty in a legacy file.
    pub confs: Vec<String>,
    /// 1-based line.
    pub line: usize,
}

/// The parsed content of one lock file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockState {
    pub entries: Vec<LockEntry>,
    /// Configurations named on the `empty=` line.
    pub empty_confs: Vec<String>,
    /// 1-based lines that are neither an entry, a comment nor `empty=`.
    pub malformed: Vec<usize>,
}

impl LockState {
    /// The entries for `group:artifact`.
    pub fn entries_of<'a>(
        &'a self,
        group: &'a str,
        artifact: &'a str,
    ) -> impl Iterator<Item = &'a LockEntry> + 'a {
        self.entries
            .iter()
            .filter(move |e| e.group == group && e.artifact == artifact)
    }
}

fn split_coords(coords: &str) -> Option<(&str, &str, &str)> {
    let mut it = coords.split(':');
    let (g, a, v) = (it.next()?, it.next()?, it.next()?);
    (it.next().is_none() && !g.is_empty() && !a.is_empty() && !v.is_empty()).then_some((g, a, v))
}

fn split_confs(confs: &str) -> Vec<String> {
    confs
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse a lock file (either format; CRLF and a BOM are fine).
pub fn parse(text: &str) -> LockState {
    let mut state = LockState::default();
    for (idx, raw) in strip_bom(text).lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (coords, confs) = match line.split_once('=') {
            Some((c, rest)) => (c.trim(), Some(rest)),
            None => (line, None),
        };
        if coords == "empty" {
            state
                .empty_confs
                .extend(split_confs(confs.unwrap_or_default()));
            continue;
        }
        match split_coords(coords) {
            Some((g, a, v)) => state.entries.push(LockEntry {
                group: g.to_string(),
                artifact: a.to_string(),
                version: v.to_string(),
                confs: confs.map(split_confs).unwrap_or_default(),
                line: idx + 1,
            }),
            None => state.malformed.push(idx + 1),
        }
    }
    state
}

/// `line` without its terminator, and the terminator.
fn split_eol(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

/// The coordinates and the `=…` tail of an entry line.
fn entry_parts(body: &str) -> (&str, &str) {
    match body.find('=') {
        Some(i) => (&body[..i], &body[i..]),
        None => (body, ""),
    }
}

/// `text` with the entry `group:artifact:from_v` locked at `to_v` instead.
/// A replacement preserves line endings and configuration tails. When
/// `to_v` is already locked, merge the configurations into its line and
/// remove the `from_v` line. Removing an unterminated final line consumes
/// one separator, leaving any preceding blank lines in place.
/// A matching entry keeps its original bytes if the versions are equal.
/// Returns `None` when `from_v` is not locked.
pub fn rewrite_entry(
    text: &str,
    group: &str,
    artifact: &str,
    from_v: &str,
    to_v: &str,
) -> Option<String> {
    let from = format!("{group}:{artifact}:{from_v}");
    let to = format!("{group}:{artifact}:{to_v}");
    rewrite_one(text, &from, &to)
}

/// Ordered lock changes for one hosted plan or restore. The same changes
/// apply independently to each project's lock files.
#[derive(Default)]
pub(crate) struct LockEdits {
    changes: Vec<(String, String)>,
}

impl LockEdits {
    pub(crate) fn add(&mut self, group: &str, artifact: &str, from: &str, to: &str) {
        self.changes.push((
            format!("{group}:{artifact}:{from}"),
            format!("{group}:{artifact}:{to}"),
        ));
    }

    pub(crate) fn apply(&self, text: &str) -> Option<String> {
        match self.changes.as_slice() {
            [] => return None,
            [(from, to)] => return rewrite_one(text, from, to),
            _ => {}
        }
        // Track only requested coordinates, even for large locks.
        let mut present: HashMap<_, _> = self
            .changes
            .iter()
            .flat_map(|(from, to)| [(from.as_str(), false), (to.as_str(), false)])
            .collect();
        for (i, line) in strip_bom(text).split_inclusive('\n').enumerate() {
            // A merge can expose a later line's marker as the file BOM.
            // Replay in order so the next edit sees the new first line.
            if i > 0 && line.starts_with(BOM) {
                let mut edited = None;
                for (from, to) in &self.changes {
                    if let Some(next) = rewrite_one(edited.as_deref().unwrap_or(text), from, to) {
                        edited = Some(next);
                    }
                }
                return edited;
            }
            if let Some(found) = present.get_mut(coordinates(line)) {
                *found = true;
            }
        }
        // Ignore absent sources unless an earlier change could have created
        // them. Only coordinates used by multiple active edits require replay.
        let mut uses = HashMap::new();
        let mut active = Vec::new();
        for (from, to) in &self.changes {
            let (from, to) = (from.as_str(), to.as_str());
            if !present[from] && !uses.contains_key(from) {
                continue;
            }
            *uses.entry(from).or_insert(0usize) += 1;
            *uses.entry(to).or_insert(0usize) += 1;
            active.push((from, to));
        }
        let mut replacements = HashMap::new();
        let mut merged = None;
        let mut growth = 0;
        for (from, to) in active {
            if uses[from] > 1 || uses[to] > 1 || present[to] {
                // Merges and chains keep their original order. A prior edit
                // may already have consumed the source of this change.
                if let Some(next) = rewrite_one(merged.as_deref().unwrap_or(text), from, to) {
                    merged = Some(next);
                }
            } else {
                growth += to.len().saturating_sub(from.len());
                replacements.insert(from, to);
            }
        }
        if replacements.is_empty() {
            return merged;
        }
        // Independent substitutions share a single render, even beside a merge.
        Some(replace_lines(
            merged.as_deref().unwrap_or(text),
            growth,
            |c| replacements.get(c).copied(),
        ))
    }
}

fn coordinates(line: &str) -> &str {
    entry_parts(split_eol(line).0).0.trim()
}

fn replace_lines<'a>(
    text: &str,
    growth: usize,
    replacement: impl Fn(&str) -> Option<&'a str>,
) -> String {
    let mut out = String::with_capacity(text.len() + growth);
    let (bom, text) = split_bom(text);
    out.push_str(bom);
    for line in text.split_inclusive('\n') {
        let (body, eol) = split_eol(line);
        let (coords, tail) = entry_parts(body);
        if let Some(to) = replacement(coords.trim()) {
            out.push_str(&coords[..coords.len() - coords.trim_start().len()]);
            out.push_str(to);
            out.push_str(tail);
            out.push_str(eol);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn rewrite_one(text: &str, from: &str, to: &str) -> Option<String> {
    let (bom, body) = split_bom(text);
    let lines = || body.split_inclusive('\n');
    if !lines().any(|line| coordinates(line) == from) {
        return None;
    }
    if from == to {
        return Some(text.to_owned());
    }
    let Some(keep) = lines().position(|line| coordinates(line) == to) else {
        return Some(replace_lines(text, to.len(), |c| (c == from).then_some(to)));
    };
    // Merge the configurations of every source into the first target.
    let mut confs = Vec::new();
    let mut any_tail = false;
    for line in lines() {
        let (coords, tail) = entry_parts(split_eol(line).0);
        let c = coords.trim();
        if c == from || c == to {
            if let Some(rest) = tail.strip_prefix('=') {
                any_tail = true;
                confs.extend(split_confs(rest));
            }
        }
    }
    confs.sort_unstable();
    confs.dedup();
    let mut out = String::with_capacity(text.len());
    out.push_str(bom);
    for (i, line) in lines().enumerate() {
        if coordinates(line) == from {
            continue;
        }
        if i == keep {
            out.push_str(to);
            if any_tail {
                out.push('=');
                out.push_str(&confs.join(","));
            }
            out.push_str(split_eol(line).1);
        } else {
            out.push_str(line);
        }
    }
    // Dropping an unterminated last entry also removes its separator.
    if !text.ends_with('\n') && out.ends_with('\n') {
        out.truncate(split_eol(&out).0.len());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::test_fs::MemFs;
    use super::*;

    const SINGLE: &str = "\
# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
com.socketfixture:consumer:2.0=compileClasspath,runtimeClasspath
com.socketfixture:victim:1.10.0=compileClasspath,runtimeClasspath
empty=annotationProcessor,testAnnotationProcessor
";

    #[test]
    fn parses_single_file_format() {
        let s = parse(SINGLE);
        assert_eq!(s.entries.len(), 2);
        let v = &s.entries[1];
        assert_eq!(
            (v.group.as_str(), v.artifact.as_str(), v.version.as_str()),
            ("com.socketfixture", "victim", "1.10.0")
        );
        assert_eq!(v.confs, ["compileClasspath", "runtimeClasspath"]);
        assert_eq!(v.line, 5);
        assert_eq!(
            s.empty_confs,
            ["annotationProcessor", "testAnnotationProcessor"]
        );
        assert!(s.malformed.is_empty());
        assert_eq!(s.entries_of("com.socketfixture", "victim").count(), 1);
    }

    #[test]
    fn parses_legacy_buildscript_and_settings_files() {
        let legacy = "# comment\r\ncom.socketfixture:victim:1.10.0\r\norg.x:y:1\r\n";
        let s = parse(legacy);
        assert_eq!(s.entries.len(), 2);
        assert!(s.entries[0].confs.is_empty());
        let buildscript = "com.socketfixture:victim:1.10.0=classpath\nempty=\n";
        let s = parse(buildscript);
        assert_eq!(s.entries[0].confs, ["classpath"]);
        assert!(s.empty_confs.is_empty());
        let settings = "\u{feff}com.socketfixture:victim:1.10.0=incomingCatalogForLibs0\nempty=\n";
        assert_eq!(parse(settings).entries.len(), 1);
        let bad = "g:a\ng:a:1:x=c\n=x\n";
        assert_eq!(parse(bad).malformed, [1, 2, 3]);
    }

    #[test]
    fn rewrite_preserves_tail_and_eol() {
        let crlf = SINGLE.replace('\n', "\r\n");
        let out = rewrite_entry(
            &crlf,
            "com.socketfixture",
            "victim",
            "1.10.0",
            "1.10.0-socket.4d5e6f70",
        )
        .unwrap();
        assert_eq!(
            out,
            crlf.replace("victim:1.10.0=", "victim:1.10.0-socket.4d5e6f70=")
        );
        assert!(out.ends_with("testAnnotationProcessor\r\n"));
        assert_eq!(parse(&out).entries[1].version, "1.10.0-socket.4d5e6f70");

        // No final newline stays that way; legacy bare entries rewrite too.
        let bare = "com.socketfixture:victim:1.10.0";
        assert_eq!(
            rewrite_entry(
                bare,
                "com.socketfixture",
                "victim",
                "1.10.0",
                "1.10.0-socket.1"
            )
            .unwrap(),
            "com.socketfixture:victim:1.10.0-socket.1"
        );
        // Prefix matches are not entries.
        assert_eq!(
            rewrite_entry(SINGLE, "com.socketfixture", "victim", "1.10", "x"),
            None
        );
        assert_eq!(
            rewrite_entry(SINGLE, "com.socketfixture", "victi", "1.10.0", "x"),
            None
        );
    }

    #[test]
    fn rewriting_to_the_same_version_keeps_every_entry() {
        for text in [
            "g:a:1",
            "\u{feff}g:a:1=runtime\r\ng:b:2=api\r\n",
            "g:b:2\n  g:a:1=runtime,api\ng:a:1=test",
        ] {
            assert_eq!(
                rewrite_entry(text, "g", "a", "1", "1").as_deref(),
                Some(text)
            );
        }
        assert_eq!(rewrite_entry("g:a:2\n", "g", "a", "1", "1"), None);
    }

    #[test]
    fn rewrites_treat_only_one_leading_bom_as_encoding() {
        let text = "\u{feff}  g:a:1=runtime\r\ng:b:1";
        assert_eq!(parse(text).entries_of("g", "a").count(), 1);
        let single = "\u{feff}  g:a:2=runtime\r\ng:b:1";
        assert_eq!(
            rewrite_entry(text, "g", "a", "1", "2").as_deref(),
            Some(single)
        );
        let mut batch = LockEdits::default();
        batch.add("g", "a", "1", "2");
        batch.add("g", "b", "1", "2");
        assert_eq!(batch.apply(text), Some(single.replace("g:b:1", "g:b:2")));
        assert_eq!(batch.apply("\u{feff}\u{feff}g:a:1"), None);
        assert_eq!(batch.apply("# lock\n\u{feff}g:a:1"), None);
        // Merging away the first line makes the second line's BOM leading.
        assert_eq!(
            batch.apply("g:a:1\n\u{feff}g:b:1\ng:a:2").as_deref(),
            Some("\u{feff}g:b:2\ng:a:2")
        );
    }

    #[test]
    fn merges_keep_the_bom_and_remove_only_the_dropped_lines_separator() {
        let mut batch = LockEdits::default();
        batch.add("g", "a", "1", "2");
        batch.add("g", "b", "1", "2");
        for (text, expected) in [
            ("g:a:2=compile\ng:a:1=runtime", "g:a:2=compile,runtime"),
            ("g:a:2\n\ng:a:1", "g:a:2\n"),
            ("g:a:2\r\n\r\ng:a:1", "g:a:2\r\n"),
            (
                "\u{feff}g:a:1=runtime\ng:a:2=compile",
                "\u{feff}g:a:2=compile,runtime",
            ),
            ("\u{feff}g:a:2\r\ng:b:1\r\ng:a:1", "\u{feff}g:a:2\r\ng:b:1"),
        ] {
            assert_eq!(
                rewrite_entry(text, "g", "a", "1", "2").as_deref(),
                Some(expected)
            );
            assert_eq!(batch.apply(text), Some(expected.replace("g:b:1", "g:b:2")));
        }
    }

    #[test]
    fn batched_updates_match_ordered_rewrites_and_merges() {
        let edits = [
            ("a", "1", "new"),
            ("b", "1", "new"),
            ("a", "old", "new"),
            ("a", "new", "2"),
            ("a", "1", "old"),
        ];
        for text in [
            "  g:a:1 =test\r\ng:b:1\ng:a:1=runtime",
            "g:a:old=api\ng:a:1=runtime\ng:a:new=compile,api\ng:b:1\n",
            "# empty\nempty=\n",
        ] {
            for first in edits {
                for second in edits {
                    let mut batch = LockEdits::default();
                    let mut expected = None;
                    for (artifact, from, to) in [first, second] {
                        batch.add("g", artifact, from, to);
                        let current = expected.as_deref().unwrap_or(text);
                        if let Some(next) = rewrite_entry(current, "g", artifact, from, to) {
                            expected = Some(next);
                        }
                    }
                    assert_eq!(batch.apply(text), expected, "{text:?} {first:?} {second:?}");
                }
            }
        }
    }

    #[test]
    fn replacements_and_chains_do_not_discard_independent_changes() {
        let mut batch = LockEdits::default();
        let mut text = String::from("g:a:1=runtime\ng:a:old=api\n");
        let mut expected = String::from("g:a:next=api,runtime\n");
        batch.add("g", "a", "1", "new");
        for i in 0..100 {
            let module = format!("dep{i}");
            batch.add("g", &module, "1", "2");
            text.push_str(&format!("g:{module}:1=api\r\n"));
            expected.push_str(&format!("g:{module}:2=api\r\n"));
        }
        batch.add("g", "a", "old", "new");
        batch.add("g", "a", "new", "next");
        batch.add("g", "a", "new", "absent");
        assert_eq!(batch.apply(&text), Some(expected));
    }

    #[test]
    fn rewrite_merges_into_an_existing_target() {
        let text = "g:a:1.0-socket.1=compileClasspath\ng:a:1.0=runtimeClasspath,compileClasspath\nempty=\n";
        let out = rewrite_entry(text, "g", "a", "1.0", "1.0-socket.1").unwrap();
        assert_eq!(
            out,
            "g:a:1.0-socket.1=compileClasspath,runtimeClasspath\nempty=\n"
        );
        let text = "g:a:1.0-socket.1\r\ng:a:1.0\r\n";
        assert_eq!(
            rewrite_entry(text, "g", "a", "1.0", "1.0-socket.1").unwrap(),
            "g:a:1.0-socket.1\r\n"
        );
    }

    #[test]
    fn lists_every_lockfile_location() {
        let fs = MemFs::new(&[
            ("settings.gradle", ""),
            ("gradle.lockfile", ""),
            ("buildscript-gradle.lockfile", ""),
            ("settings-gradle.lockfile", ""),
            ("app/gradle.lockfile", ""),
            ("libs/core/gradle.lockfile", ""),
            ("buildSrc/gradle.lockfile", ""),
            ("buildSrc/buildscript-gradle.lockfile", ""),
            ("build-logic/gradle.lockfile", ""),
            ("build-logic/convention/gradle.lockfile", ""),
            ("gradle/dependency-locks/compileClasspath.lockfile", ""),
            ("gradle/dependency-locks/readme.txt", ""),
            ("app/gradle/dependency-locks/runtimeClasspath.lockfile", ""),
            ("build/gradle.lockfile", ""),
            ("app/build/gradle.lockfile", ""),
            (".gradle/gradle.lockfile", ""),
            ("node_modules/x/gradle.lockfile", ""),
            (".socket/gradle.lockfile", ""),
            (".git/gradle.lockfile", ""),
            ("a/b/c/d/e/f/g/h/gradle.lockfile", ""),
            ("a/b/c/d/e/f/g/h/i/gradle.lockfile", ""),
            ("other.lockfile", ""),
        ]);
        let got = lockfile_paths(&|d: &str| fs.list(d), "");
        assert_eq!(
            got,
            [
                "a/b/c/d/e/f/g/h/gradle.lockfile",
                "app/gradle.lockfile",
                "app/gradle/dependency-locks/runtimeClasspath.lockfile",
                "build-logic/convention/gradle.lockfile",
                "build-logic/gradle.lockfile",
                "buildSrc/buildscript-gradle.lockfile",
                "buildSrc/gradle.lockfile",
                "buildscript-gradle.lockfile",
                "gradle.lockfile",
                "gradle/dependency-locks/compileClasspath.lockfile",
                "libs/core/gradle.lockfile",
                "settings-gradle.lockfile",
            ]
        );
        // A sub-root keeps its prefix.
        let fs = MemFs::new(&[("w/gradle.lockfile", ""), ("w/x/gradle.lockfile", "")]);
        assert_eq!(
            lockfile_paths(&|d: &str| fs.list(d), "w"),
            ["w/gradle.lockfile", "w/x/gradle.lockfile"]
        );
    }
}
