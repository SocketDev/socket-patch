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
//! So the gem rewriter leaves a gem it would add a line for to the loaded
//! project when that project's lock locks the gem too, in whatever
//! version: the line the loaded project gets pins one version, and the
//! nested lock follows it with `bundle install`.
//!
//! A loaded manifest counts as a project when the lock Bundler keeps for
//! it is beside it. One with no lock (a shared `Gemfile.common`) is part
//! of the project that loads it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The synthetic candidate key the hosted planner reads the loaded
/// projects from (`hosted::engine::read_candidate_files`): the JSON of a
/// list of [`LoadedProject`]. Never a path.
pub(crate) const LOADED_PROJECTS_KEY: &str = "<socket-patch:gem-loaded-projects>";

/// The hosted warning for a gem left to the project whose manifest the
/// Gemfile loads.
pub(crate) const HOSTED_CODE: &str = "redirect_gem_loaded_project_owns_gem";

/// Another Bundler project whose manifest the Gemfile loads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LoadedProject {
    /// The loaded manifest, as the `eval_gemfile` call spells it.
    pub manifest: String,
    /// The lock Bundler keeps for that manifest, spelled the same way.
    pub lock: String,
    /// The names of the gems that lock locks, in any section.
    pub gems: BTreeSet<String>,
}

impl LoadedProject {
    /// The project of `manifest` as its lock `lock_text` describes it.
    pub(crate) fn new(manifest: &str, lock: String, lock_text: &str) -> Self {
        let parsed = super::parse(lock_text);
        let gems = parsed
            .sections
            .iter()
            .flat_map(|section| section.specs.iter().filter_map(|line| line.parsed))
            .map(|spec| spec.name.to_string())
            .collect();
        Self {
            manifest: manifest.to_string(),
            lock,
            gems,
        }
    }

    /// Why hosted mode adds no declaration of `name` to `gemfile_name`,
    /// and what to run instead.
    pub(crate) fn hosted_detail(&self, name: &str, gemfile_name: &str, lock_name: &str) -> String {
        format!(
            "{gemfile_name} loads {manifest} with `eval_gemfile`, and {lock} locks {name} too: \
             {manifest} is the manifest of another project, and the hosted scan of that \
             project gives {name} its patch source there. A declaration added to \
             {gemfile_name} would then be a second one, and Bundler reports a gem that is \
             listed more than once, so nothing was changed for {name}. Run the hosted scan \
             in the project of {manifest}, then run `bundle install` here and commit \
             {lock_name}",
            manifest = self.manifest,
            lock = self.lock,
        )
    }
}

/// The lock Bundler keeps for the manifest at `manifest`: `gems.locked`
/// beside a `gems.rb`, `<manifest>.lock` beside any other.
pub(crate) fn lock_beside(manifest: &str) -> String {
    let (dir, file) = match manifest.rfind(['/', '\\']) {
        Some(at) => manifest.split_at(at + 1),
        None => ("", manifest),
    };
    match file {
        "gems.rb" => format!("{dir}gems.locked"),
        _ => format!("{manifest}.lock"),
    }
}

/// Hand the loaded projects to the gem rewriter.
pub(crate) fn record(files: &mut BTreeMap<String, String>, projects: &[LoadedProject]) {
    if let Ok(json) = serde_json::to_string(projects) {
        files.insert(LOADED_PROJECTS_KEY.to_string(), json);
    }
}

/// The first loaded project among the candidate `files` whose lock locks
/// the gem `name`. `None` where no loaded project was read (the rewriter
/// on its own) or none locks it.
pub(crate) fn locking(files: &BTreeMap<String, String>, name: &str) -> Option<LoadedProject> {
    let projects: Vec<LoadedProject> =
        serde_json::from_str(files.get(LOADED_PROJECTS_KEY)?).ok()?;
    projects
        .into_iter()
        .find(|project| project.gems.contains(name))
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

    #[test]
    fn the_lock_beside_a_manifest_is_the_one_bundler_keeps() {
        assert_eq!(lock_beside("../../Gemfile"), "../../Gemfile.lock");
        assert_eq!(lock_beside("Gemfile.common"), "Gemfile.common.lock");
        assert_eq!(lock_beside("gems.rb"), "gems.locked");
        assert_eq!(lock_beside("../shared/gems.rb"), "../shared/gems.locked");
        assert_eq!(lock_beside("..\\gems.rb"), "..\\gems.locked");
        assert_eq!(
            lock_beside("gemfiles/rails_7.gemfile"),
            "gemfiles/rails_7.gemfile.lock"
        );
    }

    #[test]
    fn a_loaded_project_holds_every_gem_its_lock_locks() {
        let project = LoadedProject::new("../../Gemfile", "../../Gemfile.lock".into(), LOCK);
        let gems: Vec<&str> = project.gems.iter().map(String::as_str).collect();
        // Spec lines only: a gem's own dependency lines name no locked gem
        // that the spec lines do not, and every section counts.
        assert_eq!(gems, ["forked", "nokogiri", "rack", "sinatra", "tilt"]);
    }

    #[test]
    fn the_rewriter_finds_the_project_that_locks_a_gem() {
        let mut files = BTreeMap::new();
        assert_eq!(locking(&files, "tilt"), None, "nothing was read");
        let other = LoadedProject::new("Gemfile.shared", "Gemfile.shared.lock".into(), "");
        let root = LoadedProject::new("../../Gemfile", "../../Gemfile.lock".into(), LOCK);
        record(&mut files, &[other, root.clone()]);
        assert_eq!(locking(&files, "tilt"), Some(root));
        assert_eq!(locking(&files, "rake"), None, "no loaded project locks it");
        files.insert(LOADED_PROJECTS_KEY.to_string(), "not json".into());
        assert_eq!(locking(&files, "tilt"), None);
    }

    #[test]
    fn the_detail_names_both_projects_and_the_commands() {
        let project = LoadedProject::new("../../Gemfile", "../../Gemfile.lock".into(), LOCK);
        let detail = project.hosted_detail("tilt", "Gemfile", "Gemfile.lock");
        assert!(
            detail.starts_with(
                "Gemfile loads ../../Gemfile with `eval_gemfile`, and ../../Gemfile.lock \
                 locks tilt too:"
            ),
            "{detail}"
        );
        assert!(
            detail.ends_with(
                "Run the hosted scan in the project of ../../Gemfile, then run `bundle \
                 install` here and commit Gemfile.lock"
            ),
            "{detail}"
        );
    }
}
