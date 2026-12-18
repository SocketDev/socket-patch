//! The Bundler projects whose manifest a Gemfile loads with `eval_gemfile`.
//!
//! In a monorepo a nested project's Gemfile can load the root one
//! (`eval_gemfile "../../Gemfile"`) while each keeps a lock of its own
//! (#2715). The loaded manifest is then another project's: the scan of
//! that project gives a gem its patch source there, on the gem's own
//! declaration or on a line it adds for a transitive gem, and both are
//! part of the nested Gemfile too. A line the nested project's rewrite
//! adds for the same gem is a second declaration of it, and Bundler
//! reports the gem as listed more than once from then on.
//!
//! So the gem rewriter adds no line for a gem the loaded project's lock
//! locks too, and vendored mode adds no managed block for one (#2904). At the same version the loaded project's scan wires it and
//! the nested lock follows with `bundle install`. At another version a
//! line here would pin what the loaded project's own line contradicts as
//! soon as its version has a patch, and Bundler refuses a gem declared
//! twice with different requirements, so the gem is left alone as well.
//!
//! A loaded manifest counts as a project when it is one a scan can run
//! in, a `Gemfile` or a `gems.rb`, with the lock Bundler keeps for it
//! beside it. Any other loaded file (a shared `Gemfile.common`, with or
//! without a lock) is part of the project that loads it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The synthetic candidate key the hosted planner reads the loaded
/// projects from (`hosted::engine::read_candidate_files`): the JSON of a
/// list of [`LoadedProject`]. Never a path.
pub(crate) const LOADED_PROJECTS_KEY: &str = "<socket-patch:gem-loaded-projects>";

/// The hosted warning for a gem left to the project whose manifest the
/// Gemfile loads.
pub(crate) const HOSTED_CODE: &str = "redirect_gem_loaded_project_owns_gem";

/// The vendored skip for a gem left to the project whose manifest the
/// Gemfile loads (#2904).
pub(crate) const VENDORED_CODE: &str = "vendor_gem_loaded_project_owns_gem";

/// Another Bundler project whose manifest the Gemfile loads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LoadedProject {
    /// The loaded manifest, as the `eval_gemfile` call spells it.
    pub manifest: String,
    /// The lock Bundler keeps for that manifest, spelled the same way.
    pub lock: String,
    /// The gems that lock locks, in any section, with their versions.
    pub gems: BTreeMap<String, BTreeSet<String>>,
    /// The gems the loaded manifest declares with a literal `gem` call.
    /// Empty when the manifest could not be read.
    pub declares: BTreeSet<String>,
    /// The lock is there and is not text this run can read, so which gems
    /// it locks is unknown: it is taken to lock every gem.
    #[serde(default)]
    pub undecodable: bool,
    /// Where the lock takes each gem from: by gem name, then version, the
    /// remotes of each `GEM` section that locks a build of it. Empty for
    /// a lock that could not be read.
    #[serde(default)]
    pub remotes: BTreeMap<String, BTreeMap<String, Vec<Vec<String>>>>,
    /// Where the loaded manifest's own literal `gem` calls take each gem
    /// from: by gem name, the URL of each call's `source:` option, and
    /// `None` for a call that has none or one that is not a plain string.
    /// Empty when the manifest could not be read.
    #[serde(default)]
    pub sources: BTreeMap<String, Vec<Option<String>>>,
    /// Every `eval_gemfile` call on the way to the manifest is one
    /// Bundler is sure to make
    /// ([`EvalGemfileCall::always_made`](super::manifest::EvalGemfileCall::always_made)).
    /// A manifest loaded under a condition counts as a project like any
    /// other, but what it declares is not sure to be part of the Gemfile.
    #[serde(default)]
    pub always_loaded: bool,
}

impl LoadedProject {
    /// The project of `manifest` as its lock `lock_text` and, where it
    /// could be read, its own text describe it.
    pub(crate) fn new(
        manifest: &str,
        lock: String,
        lock_text: &str,
        manifest_text: Option<&str>,
    ) -> Self {
        let parsed = super::parse(lock_text);
        let mut gems: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let specs = parsed
            .sections
            .iter()
            .flat_map(|section| section.specs.iter().filter_map(|line| line.parsed));
        for spec in specs {
            gems.entry(spec.name.to_string())
                .or_default()
                .insert(spec.version.to_string());
        }
        let declared = manifest_text
            .map(|text| super::declarations::declarations(text).literal)
            .unwrap_or_default();
        let mut sources: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new();
        for decl in &declared {
            let url = decl.source().and_then(|(_, url)| url).map(str::to_string);
            sources.entry(decl.name.clone()).or_default().push(url);
        }
        let declares = declared.into_iter().map(|decl| decl.name).collect();
        let mut remotes: BTreeMap<String, BTreeMap<String, Vec<Vec<String>>>> = BTreeMap::new();
        for section in parsed.gem_sections() {
            let locked: BTreeSet<(&str, &str)> = section
                .specs
                .iter()
                .filter_map(|line| line.parsed)
                .map(|spec| (spec.name, spec.version))
                .collect();
            for (name, version) in locked {
                let of_section = section.remotes.iter().map(|remote| remote.to_string());
                remotes
                    .entry(name.to_string())
                    .or_default()
                    .entry(version.to_string())
                    .or_default()
                    .push(of_section.collect());
            }
        }
        Self {
            manifest: manifest.to_string(),
            lock,
            gems,
            declares,
            undecodable: false,
            remotes,
            sources,
            always_loaded: false,
        }
    }

    /// The project as one every call on the way to it is sure to load, or
    /// not.
    pub(crate) fn loaded_always(mut self, always: bool) -> Self {
        self.always_loaded = always;
        self
    }

    /// The project of `manifest` whose lock is there but is not UTF-8
    /// text. What it locks is unknown, and never taken for nothing.
    pub(crate) fn undecodable(manifest: &str, lock: String, manifest_text: Option<&str>) -> Self {
        Self {
            undecodable: true,
            ..Self::new(manifest, lock, "", manifest_text)
        }
    }

    /// Whether the loaded manifest itself gives `name` its source, and
    /// that source is one of `remotes`: every literal `gem` call of it
    /// there (at least one) has a `source:` option whose URL is among
    /// them. Bundler compares a lock with the sources the Gemfile names,
    /// so a lock whose section for the gem names `remotes` is in step
    /// with this manifest exactly then. Never for a manifest that could
    /// not be read, one that gives the gem its source any other way (a
    /// `source` block, a file it loads), or one the Gemfile is not sure
    /// to load.
    pub(crate) fn declares_from(&self, name: &str, remotes: &[&str]) -> bool {
        self.always_loaded
            && self.sources.get(name).is_some_and(|calls| {
                !calls.is_empty()
                    && calls.iter().all(|url| {
                        url.as_deref().is_some_and(|url| {
                            remotes.iter().any(|remote| super::same_remote(remote, url))
                        })
                    })
            })
    }

    /// Whether the project's lock takes `name` at `version` from a
    /// registry `is_registry` accepts: the one `GEM` section that locks it
    /// names such a remote. Never for a lock that could not be read.
    pub(crate) fn takes_from(
        &self,
        (name, version): (&str, &str),
        is_registry: impl Fn(&str) -> bool,
    ) -> bool {
        let sections = self.remotes.get(name).and_then(|of| of.get(version));
        matches!(
            sections.map(Vec::as_slice),
            Some([remotes]) if remotes.iter().any(|remote| is_registry(remote))
        )
    }

    /// Whether the project's lock locks `name`, or may.
    fn locks(&self, name: &str) -> bool {
        self.undecodable || self.gems.contains_key(name)
    }

    /// Why hosted mode leaves the line an earlier scan added to
    /// `gemfile_name` for `name` as it is, and how to take it out.
    pub(crate) fn hosted_added_line_detail(
        &self,
        (name, version): (&str, &str),
        gemfile_name: &str,
        lock_name: &str,
    ) -> String {
        let (manifest, lock) = (&self.manifest, &self.lock);
        format!(
            "{gemfile_name} holds the line an earlier hosted scan added for {name}, and it \
             loads {manifest} with `eval_gemfile`, whose lock {lock} locks {name} too: \
             {manifest} is the manifest of another project, and the hosted scan of that \
             project declares {name} there. The line here is then a second declaration, \
             which Bundler refuses when the two name different sources, so it was left as \
             it is and not refreshed. Run `socket-patch rollback pkg:gem/{name}@{version}` \
             here to take the line out, then the hosted scan in the project of {manifest}, \
             then `bundle install` here, and commit {gemfile_name} and {lock_name}"
        )
    }

    /// Why vendored mode leaves the managed block an earlier run added to
    /// `gemfile_name` for `name` as it is, and how to take it out.
    pub(crate) fn vendored_block_detail(
        &self,
        (name, version): (&str, &str),
        gemfile_name: &str,
        lock_name: &str,
    ) -> String {
        let (manifest, lock) = (&self.manifest, &self.lock);
        format!(
            "{gemfile_name} holds the managed block an earlier vendored run added for \
             {name}, and it loads {manifest} with `eval_gemfile`, whose lock {lock} locks \
             {name} too: {manifest} is the manifest of another project, and a vendored run \
             in that project declares {name} there. The block here is then a second \
             declaration, which Bundler refuses when the two name different copies, so it \
             was left as it is and not updated. Run `socket-patch rollback \
             pkg:gem/{name}@{version}` here to take the block out, then vendor {name} in \
             the project of {manifest}, then `bundle install` here, and commit \
             {gemfile_name} and {lock_name}"
        )
    }

    /// Why vendored mode does not take over the line a hosted scan added
    /// to `gemfile_name` for `name`, and the way on. It starts with the
    /// rollback: the loaded project's vendored block beside the hosted
    /// line would be a second declaration from another source.
    pub(crate) fn vendored_hosted_line_detail(
        &self,
        (name, version): (&str, &str),
        gemfile_name: &str,
        lock_name: &str,
    ) -> String {
        let (manifest, lock) = (&self.manifest, &self.lock);
        format!(
            "{gemfile_name} holds the line a hosted scan added for {name}, and it loads \
             {manifest} with `eval_gemfile`, whose lock {lock} locks {name} too: {manifest} \
             is the manifest of another project, and a vendored run in that project \
             declares {name} there. A managed block here would be a second declaration, so \
             {name} stays in hosted mode and nothing was changed for it. Run `socket-patch \
             rollback pkg:gem/{name}@{version}` here to take the line out, then vendor \
             {name} in the project of {manifest}, then `bundle install` here, and commit \
             {gemfile_name} and {lock_name}"
        )
    }

    /// Why vendored mode adds no managed block for `name`, locked here at
    /// `version`, to `gemfile_name`, and what to do instead.
    pub(crate) fn vendored_detail(
        &self,
        (name, version): (&str, &str),
        gemfile_name: &str,
        lock_name: &str,
    ) -> String {
        let (manifest, lock) = (&self.manifest, &self.lock);
        if self.undecodable {
            return format!(
                "{gemfile_name} loads {manifest} with `eval_gemfile`, and {lock} is not text \
                 this run can read, so whether that project locks {name} too is not known: \
                 {manifest} is the manifest of another project, and a managed block added \
                 to {gemfile_name} could be a second declaration beside the one a vendored \
                 run in that project adds. Nothing was changed for {name}. Write {lock} \
                 again (`bundle lock` in that project) and run again, or patch {name} with \
                 `--mode agent`"
            );
        }
        let theirs = self.gems.get(name).cloned().unwrap_or_default();
        let opening = format!(
            "{gemfile_name} loads {manifest} with `eval_gemfile`, and {lock} locks {name} too"
        );
        if theirs.contains(version) {
            return format!(
                "{opening}: {manifest} is the manifest of another project, and a vendored \
                 run in that project wires {name} there, which is part of {gemfile_name} \
                 too. A managed block added to {gemfile_name} would then be a second \
                 declaration, which Bundler refuses when the two name different copies, so \
                 nothing was changed for {name}. Vendor {name} in the project of \
                 {manifest}, then run `bundle install` here and commit {lock_name}. If \
                 that run cannot vendor {name}, patch it with `--mode agent`"
            );
        }
        let theirs: Vec<&str> = theirs.iter().map(String::as_str).collect();
        format!(
            "{opening}, at {theirs} where {lock_name} locks {version}: {manifest} is the \
             manifest of another project, and a managed block added to {gemfile_name} for \
             {version} would contradict the one a vendored run in that project adds once \
             its version has a patch. Bundler refuses a gem declared twice with different \
             requirements, so nothing was changed for {name}. Bring both locks to one \
             version of {name} and run again, or patch it with `--mode agent`",
            theirs = theirs.join(", "),
        )
    }

    /// Why hosted mode adds no declaration of `name`, locked here at
    /// `version`, to `gemfile_name`, and what to do instead.
    pub(crate) fn hosted_detail(
        &self,
        (name, version): (&str, &str),
        gemfile_name: &str,
        lock_name: &str,
    ) -> String {
        let (manifest, lock) = (&self.manifest, &self.lock);
        if self.undecodable {
            return format!(
                "{gemfile_name} loads {manifest} with `eval_gemfile`, and {lock} is not text \
                 this run can read, so whether that project locks {name} too is not known: \
                 {manifest} is the manifest of another project, and a declaration added to \
                 {gemfile_name} could be a second one beside the one the hosted scan of \
                 that project adds. Nothing was changed for {name}. Write {lock} again \
                 (`bundle lock` in that project) and scan again, or patch {name} with \
                 `--mode agent`"
            );
        }
        let theirs = self.gems.get(name).cloned().unwrap_or_default();
        let opening = format!(
            "{gemfile_name} loads {manifest} with `eval_gemfile`, and {lock} locks {name} too"
        );
        if theirs.contains(version) {
            return format!(
                "{opening}: {manifest} is the manifest of another project, and the hosted \
                 scan of that project gives {name} its patch source there. A declaration \
                 added to {gemfile_name} would then be a second one, which Bundler refuses \
                 when the two name different sources, so nothing was changed for {name}. \
                 Run the hosted scan in the project of {manifest}, then run `bundle install` \
                 here and commit {lock_name}. If that scan cannot wire {name}, patch it \
                 with `--mode agent`"
            );
        }
        let theirs: Vec<&str> = theirs.iter().map(String::as_str).collect();
        format!(
            "{opening}, at {theirs} where {lock_name} locks {version}: {manifest} is the \
             manifest of another project, and a line added to {gemfile_name} for {version} \
             would contradict the one the hosted scan of that project adds once its \
             version has a patch. Bundler refuses a gem declared twice with different \
             requirements, so nothing was changed for {name}. Bring both locks to one \
             version of {name} and scan again, or patch it with `--mode agent`",
            theirs = theirs.join(", "),
        )
    }
}

/// The lock Bundler keeps for the loaded manifest at `manifest`, when the
/// manifest is one a scan can run in: `Gemfile.lock` beside a `Gemfile`,
/// `gems.locked` beside a `gems.rb`. `None` for any other file.
pub(crate) fn project_lock(manifest: &str) -> Option<String> {
    let file = Path::new(manifest).file_name()?.to_str()?;
    let lock = match file {
        "Gemfile" => "Gemfile.lock",
        "gems.rb" => "gems.locked",
        _ => return None,
    };
    // The spelling is kept: only its last segment changes.
    let dir = manifest.strip_suffix(file)?;
    Some(format!("{dir}{lock}"))
}

/// The path of a file an `eval_gemfile` call in a manifest of directory
/// `dir` loads, relative to the project root as the calls spell it once
/// `.` and inner `..` are folded: `../../Gemfile` stays as written.
/// Bundler reads a relative path against the directory of the file that
/// makes the call.
pub(crate) fn loaded_path(dir: &str, path: &str) -> String {
    use crate::utils::relpath::normalize_lexically_keeping_escapes;
    let joined = normalize_lexically_keeping_escapes(&Path::new(dir).join(path));
    joined.to_string_lossy().replace('\\', "/")
}

/// The directory of the manifest at `rel`, as [`loaded_path`] takes it.
pub(crate) fn manifest_dir(rel: &str) -> String {
    rel.rsplit_once('/')
        .map_or(String::new(), |(dir, _)| dir.into())
}

/// Hand the loaded projects to the gem rewriter.
pub(crate) fn record(files: &mut BTreeMap<String, String>, projects: &[LoadedProject]) {
    if let Ok(json) = serde_json::to_string(projects) {
        files.insert(LOADED_PROJECTS_KEY.to_string(), json);
    }
}

/// The loaded project among the candidate `files` whose lock locks the
/// gem `name`: one that locks it at `version` before one that locks
/// another version, in the order they were read. `None` where no loaded
/// project was read (the rewriter on its own) or none locks it.
pub(crate) fn locking(
    files: &BTreeMap<String, String>,
    name: &str,
    version: &str,
) -> Option<LoadedProject> {
    let projects: Vec<LoadedProject> =
        serde_json::from_str(files.get(LOADED_PROJECTS_KEY)?).ok()?;
    locking_among(projects, name, version)
}

/// Whether the loaded manifests give `name` its source and that source is
/// one of `remotes` ([`LoadedProject::declares_from`]): the project that
/// locks `name` at `version` does, and no other loaded project's manifest
/// declares the gem any other way. Two loaded manifests that name
/// different sources for one gem are a Gemfile Bundler refuses.
pub(crate) fn declared_only_from(
    files: &BTreeMap<String, String>,
    (name, version): (&str, &str),
    remotes: &[&str],
) -> bool {
    let Some(text) = files.get(LOADED_PROJECTS_KEY) else {
        return false;
    };
    let projects: Vec<LoadedProject> = serde_json::from_str(text).unwrap_or_default();
    let agree = projects.iter().all(|project| {
        let calls = project.sources.get(name).map(Vec::as_slice).unwrap_or(&[]);
        calls.iter().all(|url| {
            let named = |url: &str| remotes.iter().any(|remote| super::same_remote(remote, url));
            url.as_deref().is_some_and(named)
        })
    });
    agree
        && locking_among(projects, name, version)
            .is_some_and(|project| project.declares_from(name, remotes))
}

/// [`locking`] over the loaded `projects` themselves, as they were read.
pub(crate) fn locking_among(
    projects: Vec<LoadedProject>,
    name: &str,
    version: &str,
) -> Option<LoadedProject> {
    let mut locking: Vec<LoadedProject> = projects
        .into_iter()
        .filter(|project| project.locks(name))
        .collect();
    let same = |project: &LoadedProject| {
        project
            .gems
            .get(name)
            .is_some_and(|versions| versions.contains(version))
    };
    let at = locking.iter().position(same).unwrap_or(0);
    (!locking.is_empty()).then(|| locking.swap_remove(at))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "GIT\n  remote: https://example.test/forked.git\n  revision: abc\n  \
                        specs:\n    forked (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  \
                        specs:\n    nokogiri (1.18.0-x86_64-linux)\n    rack (3.1.24)\n    \
                        sinatra (4.1.1)\n      rack (>= 3.0.0)\n      tilt (~> 2.0)\n    \
                        tilt (2.10.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  forked!\n  \
                        sinatra (~> 4.1)\n\nBUNDLED WITH\n   2.5.23\n";
    const MANIFEST: &str = "source \"https://rubygems.org\"\n\ngem \"sinatra\", \"~> 4.1\"\n\
                            gem \"forked\", git: \"https://example.test/forked.git\"\n\
                            # gem \"commented\"\n";

    fn root() -> LoadedProject {
        let lock = "../../Gemfile.lock".to_string();
        LoadedProject::new("../../Gemfile", lock, LOCK, Some(MANIFEST))
    }

    #[test]
    fn only_a_manifest_a_scan_runs_in_is_a_project() {
        let lock = |manifest: &str| project_lock(manifest);
        assert_eq!(lock("../../Gemfile").as_deref(), Some("../../Gemfile.lock"));
        assert_eq!(lock("Gemfile").as_deref(), Some("Gemfile.lock"));
        assert_eq!(lock("gems.rb").as_deref(), Some("gems.locked"));
        assert_eq!(
            lock("../shared/gems.rb").as_deref(),
            Some("../shared/gems.locked")
        );
        assert_eq!(
            lock("/srv/app/Gemfile").as_deref(),
            Some("/srv/app/Gemfile.lock")
        );
        // A scan runs in none of these, whatever lock is beside them.
        for other in [
            "Gemfile.common",
            "gemfiles/rails_7.gemfile",
            "Gemfile.next",
            "lib/Gemfile/",
            "",
        ] {
            assert_eq!(lock(other), None, "{other}");
        }
    }

    /// #2908: a lock is in step with the loaded manifest for a gem when
    /// every literal declaration of the gem there names a source the
    /// lock's section for the gem names.
    #[test]
    fn a_loaded_manifest_gives_a_gem_its_source_only_through_its_own_calls() {
        let patch = "https://patch.test/gem/tok/uuid/";
        let project = |manifest: Option<&str>| {
            let lock = "../../Gemfile.lock".to_string();
            LoadedProject::new("../../Gemfile", lock, LOCK, manifest).loaded_always(true)
        };
        let wired = format!(
            "source \"https://rubygems.org\"\n\ngem \"sinatra\"\ngem \"tilt\", \"2.10.0\", \
             source: \"{patch}\", require: false\n"
        );
        let root = project(Some(&wired));
        assert!(root.declares_from("tilt", &[patch]));
        // A trailing slash is not part of the remote.
        assert!(root.declares_from("tilt", &["https://patch.test/gem/tok/uuid"]));
        assert!(root.declares_from("tilt", &["https://rubygems.org/", patch]));
        // Another grant's URL is another source to Bundler.
        assert!(!root.declares_from("tilt", &["https://patch.test/gem/other/uuid/"]));
        assert!(!root.declares_from("tilt", &[]));
        // A call with no `source:`, and a gem with no call at all.
        assert!(!root.declares_from("sinatra", &[patch]));
        assert!(!root.declares_from("rack", &[patch]));
        // Two calls must both name it; one that does not could win.
        let twice = format!("{wired}gem \"tilt\"\n");
        assert!(!project(Some(&twice)).declares_from("tilt", &[patch]));
        // A `source:` that is not a plain string, a `source` block, and a
        // manifest that could not be read say nothing this can go by.
        let computed = "gem \"tilt\", source: PATCH_SOURCE\n";
        assert!(!project(Some(computed)).declares_from("tilt", &[patch]));
        let block = format!("source \"{patch}\" do\n  gem \"tilt\"\nend\n");
        assert!(!project(Some(&block)).declares_from("tilt", &[patch]));
        assert!(!project(None).declares_from("tilt", &[patch]));
        // A manifest loaded under a condition may not be part of the
        // Gemfile at all.
        assert!(!root
            .clone()
            .loaded_always(false)
            .declares_from("tilt", &[patch]));
        // The record survives the round trip the planner reads it through.
        let mut files = BTreeMap::new();
        record(&mut files, std::slice::from_ref(&root));
        let read = locking(&files, "tilt", "2.10.0").expect("the root locks tilt");
        assert!(read.declares_from("tilt", &[patch]));
        assert!(declared_only_from(&files, ("tilt", "2.10.0"), &[patch]));
        assert!(!declared_only_from(&files, ("tilt", "2.10.0"), &[]));
        // Another loaded project that declares the gem some other way,
        // sure to be loaded or not, makes the Gemfile's source for it
        // something this cannot name.
        let lock = "../shared/Gemfile.lock".to_string();
        for other in [
            "gem \"tilt\"\n",
            "gem \"tilt\", source: \"https://other.test/\"\n",
        ] {
            let second = LoadedProject::new("../shared/Gemfile", lock.clone(), LOCK, Some(other));
            let mut files = BTreeMap::new();
            record(&mut files, &[root.clone(), second]);
            assert!(
                !declared_only_from(&files, ("tilt", "2.10.0"), &[patch]),
                "{other}"
            );
        }
        // One that does not declare the gem, or names the same source,
        // changes nothing.
        for other in ["gem \"rack\"\n", wired.as_str()] {
            let second = LoadedProject::new("../shared/Gemfile", lock.clone(), LOCK, Some(other));
            let mut files = BTreeMap::new();
            record(&mut files, &[root.clone(), second]);
            assert!(
                declared_only_from(&files, ("tilt", "2.10.0"), &[patch]),
                "{other}"
            );
        }
        assert!(!declared_only_from(
            &BTreeMap::new(),
            ("tilt", "2.10.0"),
            &[patch]
        ));
    }

    #[test]
    fn a_loaded_project_holds_what_its_lock_locks_and_its_manifest_declares() {
        let project = root();
        let gems: Vec<&str> = project.gems.keys().map(String::as_str).collect();
        // Spec lines only, in every section: a gem's own dependency lines
        // name no locked gem that the spec lines do not.
        assert_eq!(gems, ["forked", "nokogiri", "rack", "sinatra", "tilt"]);
        assert!(project.gems["tilt"].contains("2.10.0"));
        let declares: Vec<&str> = project.declares.iter().map(String::as_str).collect();
        assert_eq!(declares, ["forked", "sinatra"]);
        // A manifest that could not be read declares nothing known.
        let lock = "../../Gemfile.lock".to_string();
        let unread = LoadedProject::new("../../Gemfile", lock, LOCK, None);
        assert!(unread.declares.is_empty());
        assert_eq!(unread.gems, project.gems);
    }

    #[test]
    fn the_rewriter_finds_the_project_that_locks_a_gem() {
        let mut files = BTreeMap::new();
        assert_eq!(locking(&files, "tilt", "2.10.0"), None, "nothing was read");
        let other = LoadedProject::new("lib/Gemfile", "lib/Gemfile.lock".into(), "", None);
        // A project that locks another version, read before the root.
        let older = LoadedProject::new(
            "../Gemfile",
            "../Gemfile.lock".into(),
            &LOCK.replace("tilt (2.10.0)", "tilt (2.9.0)"),
            None,
        );
        record(&mut files, &[other, older.clone(), root()]);
        assert_eq!(
            locking(&files, "tilt", "2.10.0"),
            Some(root()),
            "the project that locks this version, whichever was read first"
        );
        assert_eq!(locking(&files, "tilt", "2.9.0"), Some(older.clone()));
        assert_eq!(locking(&files, "tilt", "2.8.0"), Some(older), "the first");
        assert_eq!(
            locking(&files, "rake", "13.0.0"),
            None,
            "no loaded project locks it"
        );
        // A lock that is there and cannot be decoded may lock any gem.
        let unknown = LoadedProject::undecodable("../Gemfile", "../Gemfile.lock".into(), None);
        record(&mut files, std::slice::from_ref(&unknown));
        assert_eq!(locking(&files, "rake", "13.0.0"), Some(unknown.clone()));
        let detail = unknown.hosted_detail(("rake", "13.0.0"), "Gemfile", "Gemfile.lock");
        assert!(
            detail.contains("../Gemfile.lock is not text this run can read")
                && detail.ends_with("or patch rake with `--mode agent`"),
            "{detail}"
        );
        files.insert(LOADED_PROJECTS_KEY.to_string(), "not json".into());
        assert_eq!(locking(&files, "tilt", "2.10.0"), None);
    }

    #[test]
    fn the_detail_names_both_projects_and_a_way_on_that_works() {
        let opening = "Gemfile loads ../../Gemfile with `eval_gemfile`, and ../../Gemfile.lock \
                       locks tilt too";
        // The version the loaded project locks: its scan wires the gem.
        let detail = root().hosted_detail(("tilt", "2.10.0"), "Gemfile", "Gemfile.lock");
        assert!(detail.starts_with(&format!("{opening}: ")), "{detail}");
        assert!(
            detail.ends_with(
                "Run the hosted scan in the project of ../../Gemfile, then run `bundle \
                 install` here and commit Gemfile.lock. If that scan cannot wire tilt, \
                 patch it with `--mode agent`"
            ),
            "{detail}"
        );
        // The line an earlier scan added here: the rollback takes it out.
        let added = root().hosted_added_line_detail(("tilt", "2.10.0"), "Gemfile", "Gemfile.lock");
        assert!(
            added.starts_with("Gemfile holds the line an earlier hosted scan added for tilt")
                && added.contains("Run `socket-patch rollback pkg:gem/tilt@2.10.0` here"),
            "{added}"
        );
        // Another version: that scan has nothing for this one.
        let detail = root().hosted_detail(("tilt", "2.9.0"), "Gemfile", "Gemfile.lock");
        assert!(
            detail.starts_with(&format!(
                "{opening}, at 2.10.0 where Gemfile.lock locks 2.9.0: "
            )),
            "{detail}"
        );
        assert!(
            detail.ends_with(
                "Bring both locks to one version of tilt and scan again, or patch it with \
                 `--mode agent`"
            ),
            "{detail}"
        );
        assert!(!detail.contains("Run the hosted scan"), "{detail}");
    }

    #[test]
    fn the_vendored_detail_names_both_projects_and_a_way_on_that_works() {
        let opening = "Gemfile loads ../../Gemfile with `eval_gemfile`, and ../../Gemfile.lock \
                       locks tilt too";
        // The version the loaded project locks: its run wires the gem.
        let detail = root().vendored_detail(("tilt", "2.10.0"), "Gemfile", "Gemfile.lock");
        assert!(detail.starts_with(&format!("{opening}: ")), "{detail}");
        assert!(
            detail.ends_with(
                "Vendor tilt in the project of ../../Gemfile, then run `bundle install` here \
                 and commit Gemfile.lock. If that run cannot vendor tilt, patch it with \
                 `--mode agent`"
            ),
            "{detail}"
        );
        // The block an earlier run added here: the rollback takes it out.
        let block = root().vendored_block_detail(("tilt", "2.10.0"), "Gemfile", "Gemfile.lock");
        assert!(
            block.starts_with("Gemfile holds the managed block an earlier vendored run added")
                && block.contains("Run `socket-patch rollback pkg:gem/tilt@2.10.0` here"),
            "{block}"
        );
        // Another version: that run has nothing for this one.
        let detail = root().vendored_detail(("tilt", "2.9.0"), "Gemfile", "Gemfile.lock");
        assert!(
            detail.starts_with(&format!(
                "{opening}, at 2.10.0 where Gemfile.lock locks 2.9.0: "
            )) && detail.ends_with(
                "Bring both locks to one version of tilt and run again, or patch it with \
                 `--mode agent`"
            ),
            "{detail}"
        );
        assert!(!detail.contains("Vendor tilt in the project"), "{detail}");
        // A lock that cannot be read may lock any gem.
        let unknown = LoadedProject::undecodable("../Gemfile", "../Gemfile.lock".into(), None);
        let detail = unknown.vendored_detail(("rake", "13.0.0"), "Gemfile", "Gemfile.lock");
        assert!(
            detail.contains("../Gemfile.lock is not text this run can read")
                && detail.ends_with("or patch rake with `--mode agent`"),
            "{detail}"
        );
    }
}
