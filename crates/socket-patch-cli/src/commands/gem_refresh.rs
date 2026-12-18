//! The gem stale-install refresh as the commands run it: after a hosted
//! redirect (`scan` / `get --mode hosted`) or its unwind (`rollback`,
//! `remove`, a withdrawn-patch restore; there, just before the restored
//! files are written), the gems Bundler already holds for
//! the project are brought to what the lock now pins
//! ([`socket_patch_core::patch::gem_refresh`]), and whatever is still stale
//! is reported: one `--json` warning per materialization, one human warning
//! for the run. A helper module, not a command. The rules are the "Gem
//! stale-install guard" section of CLI_CONTRACT.md.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use socket_patch_core::crawlers::ruby_crawler::is_default_gem_copy;
use socket_patch_core::crawlers::Ecosystem;
use socket_patch_core::formats::gem::GemBuild;
use socket_patch_core::manifest::schema::PatchRecord;
use socket_patch_core::patch::gem_bootsnap::AddedFile;
use socket_patch_core::patch::gem_ext::RubyEnv;
use socket_patch_core::patch::gem_refresh::{refresh, Source, Target, Wanted};

use crate::args::{GlobalArgs, RunApiClient};
use crate::ui::plural;

/// What the lock now pins: the hosted patch, or the upstream registry
/// entry an unwind put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Patched,
    Upstream,
}

impl Direction {
    /// The build the lock pins.
    fn wanted(self) -> &'static str {
        match self {
            Direction::Patched => "patched",
            Direction::Upstream => "upstream",
        }
    }

    /// The build a stale materialization still holds.
    fn stale(self) -> &'static str {
        match self {
            Direction::Patched => "unpatched",
            Direction::Upstream => "patched",
        }
    }

    fn switched(self) -> &'static str {
        match self {
            Direction::Patched => "was switched to its hosted patch",
            Direction::Upstream => "is back on its upstream registry entry",
        }
    }

    /// The warning code of a materialization that is still stale.
    pub(crate) fn stale_code(self) -> &'static str {
        match self {
            Direction::Patched => "redirect_gem_stale_install",
            Direction::Upstream => "upstream_gem_stale_install",
        }
    }

    /// The `--json` note of a materialization this run refreshed.
    pub(crate) fn refreshed_code(self) -> &'static str {
        match self {
            Direction::Patched => "redirect_gem_install_refreshed",
            Direction::Upstream => "upstream_gem_install_refreshed",
        }
    }

    /// The `--json` note of a materialization a wet run would refresh.
    pub(crate) fn would_refresh_code(self) -> &'static str {
        match self {
            Direction::Patched => "redirect_gem_install_would_refresh",
            Direction::Upstream => "upstream_gem_install_would_refresh",
        }
    }
}

/// The `--json` notes a human run prints as progress lines instead.
pub(crate) const INFO_CODES: &[&str] = &[
    "redirect_gem_install_refreshed",
    "redirect_gem_install_would_refresh",
    "upstream_gem_install_refreshed",
    "upstream_gem_install_would_refresh",
];

/// One gem's stale materialization: an installed copy with, for a
/// project-local one, the stale archive in Bundler's cache dir that the
/// same remedy covers; or that archive alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StaleGem {
    pub(crate) purl: String,
    /// `<name>-<version>[-<platform>]`.
    pub(crate) leaf: String,
    /// The installed gem dir, and whether its gem home is the project's
    /// own (as opposed to one other projects share).
    pub(crate) installed: Option<(PathBuf, bool)>,
    /// The stale archive in Bundler's cache dir.
    pub(crate) cache_archive: Option<PathBuf>,
    /// The installed files already hold the patch (agent mode patched them
    /// in place); what is stale is the upstream archive RubyGems kept
    /// beside them, `<home>/cache/<leaf>.gem`. Only that archive is
    /// replaced: the gem dir, with what agent mode keeps in it, stays as
    /// it is.
    pub(crate) in_place: bool,
    /// The gem dir `installed` names is gone and the gem home still holds
    /// the stale archive RubyGems installed it from, `<home>/cache/
    /// <leaf>.gem` (#2950): what a `bundle pristine` that fails on the
    /// lock's checksum leaves, beside the gemspec. Bundler installs the gem
    /// from that archive before it fetches, so every `bundle install`
    /// fails on the checksum or brings the stale gem back. Only that
    /// archive is replaced; `bundle install` then installs the gem from
    /// it.
    pub(crate) leftover: bool,
}

/// What the run may refresh.
#[derive(Debug, Clone)]
pub(crate) struct Policy {
    /// `--no-gem-install-refresh` is not set.
    pub(crate) enabled: bool,
    /// `--gem-refresh-shared`: a shared gem home is refreshed too.
    pub(crate) shared: bool,
    pub(crate) dry_run: bool,
    /// The project root: what resolves outside it is only written with
    /// `shared`.
    pub(crate) root: PathBuf,
    pub(crate) ruby: RubyEnv,
}

impl Policy {
    pub(crate) fn of(common: &GlobalArgs) -> Self {
        Policy {
            enabled: !common.no_gem_install_refresh,
            shared: common.gem_refresh_shared,
            dry_run: common.dry_run,
            root: common.cwd.clone(),
            ruby: RubyEnv {
                cwd: common.cwd.clone(),
                rebuild: !common.no_gem_native_rebuild,
                offline: common.offline,
                progress: common.gem_build_progress(),
            },
        }
    }

    /// Whether this run may replace `path` (an installed gem dir whose
    /// home is, `project_local`, or is not the project's own; an archive in
    /// Bundler's cache dir, always the project's). `Err` is why not.
    ///
    /// The project's own paths can still resolve outside its tree: a
    /// `.bundle/config` `path` or `cache_path` naming another directory, a
    /// `vendor/bundle` that is a symlink. The repository picks those, so
    /// they are written only on the same request as a shared gem home.
    ///
    /// The out-of-tree reason names `--gem-refresh-shared` only where a
    /// re-run with it can still act: an unwind's can't (see `retry_hint`).
    fn may_replace(
        &self,
        path: &Path,
        project_local: bool,
        direction: Direction,
    ) -> Result<(), Why> {
        if !project_local && !self.shared {
            return Err(Why::Shared);
        }
        if !self.enabled {
            return Err(Why::Disabled);
        }
        if !self.shared && !resolves_inside(&self.root, path) {
            return Err(Why::OutOfTree(
                match direction {
                    Direction::Patched => {
                        "it is outside the project directory; `--gem-refresh-shared` refreshes \
                         it too"
                    }
                    Direction::Upstream => "it is outside the project directory",
                }
                .to_string(),
            ));
        }
        Ok(())
    }
}

/// Whether `path` is physically inside `root` (both resolved through
/// symlinks). A path that cannot be resolved is not.
fn resolves_inside(root: &Path, path: &Path) -> bool {
    match (std::fs::canonicalize(root), std::fs::canonicalize(path)) {
        (Ok(root), Ok(path)) => path.starts_with(root),
        _ => false,
    }
}

/// Why a materialization is still stale.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Why {
    /// It is in a gem home other projects may load, and those are only
    /// refreshed on request.
    Shared,
    /// `--no-gem-install-refresh`.
    Disabled,
    /// The refresh was tried, or could not be.
    Failed(String),
    /// The copy resolves outside the project directory and was left alone
    /// for it: no refresh was tried.
    OutOfTree(String),
    /// Nothing says which build the copy holds: the sha256 of the wanted
    /// gem could not be had, for this reason. It is not known to be stale,
    /// and not known not to be.
    Unverified(String),
}

/// What one refresh pass did.
#[derive(Debug, Default)]
pub(crate) struct Attempt {
    /// `(purl, what)` refreshed; on a dry run, what a wet run would try.
    pub(crate) refreshed: Vec<(String, Target)>,
    /// Why a target the pass did not refresh is as it was, by its path.
    left: BTreeMap<PathBuf, Why>,
    /// The gem-home archives among the targets: the upstream archive
    /// beside an install patched in place ([`StaleGem::in_place`]).
    in_place: BTreeSet<PathBuf>,
    /// The gem-home archives among the targets that have no gem dir
    /// ([`StaleGem::leftover`]).
    leftover: BTreeSet<PathBuf>,
    /// The files an install replaced with the patched build holds that the
    /// copy before it did not.
    added: Vec<AddedFile>,
}

impl Attempt {
    /// Whether the pass changed anything on disk.
    pub(crate) fn changed(&self, policy: &Policy) -> bool {
        !policy.dry_run && !self.refreshed.is_empty()
    }

    /// The archives in Bundler's cache dir the pass replaced.
    pub(crate) fn replaced_archives(&self) -> impl Iterator<Item = &Path> {
        self.refreshed
            .iter()
            .filter_map(|(_, target)| match target {
                Target::CacheArchive(path)
                    if !self.in_place.contains(path) && !self.leftover.contains(path) =>
                {
                    Some(path.as_path())
                }
                _ => None,
            })
    }

    /// Only a complete refresh can suppress the unwind's reinstall advice.
    fn fully_refreshed_installs(
        &self,
        unresolved: &[StaleGem],
        uncertain: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut refreshed: BTreeSet<_> = self
            .refreshed
            .iter()
            .filter(|(purl, target)| {
                matches!(target, Target::Installed(_)) && !uncertain.contains(purl)
            })
            .map(|(purl, _)| purl.clone())
            .collect();
        for gem in unresolved {
            refreshed.remove(&gem.purl);
        }
        refreshed
    }

    /// Whether the pass brought an installed copy in line with the lock:
    /// it replaced the copy, or the archive beside one patched in place.
    pub(crate) fn refreshed_an_install(&self) -> bool {
        self.refreshed.iter().any(|(_, target)| match target {
            Target::Installed(_) => true,
            Target::CacheArchive(path) => self.in_place.contains(path),
        })
    }

    /// Whether the pass replaced the archive of a gem that has no gem dir
    /// ([`StaleGem::leftover`]): that gem is installed by the next `bundle
    /// install`, not by the pass.
    pub(crate) fn replaced_a_leftover_archive(&self) -> bool {
        self.refreshed.iter().any(
            |(_, target)| matches!(target, Target::CacheArchive(path) if self.leftover.contains(path)),
        )
    }

    /// Remove the bootsnap load path cache of the project at `root` when
    /// the pass put a file into an installed gem that the copy before it
    /// did not hold, and return the run warning that says so (#2605).
    /// bootsnap lists a gem directory once, and a refresh replaces the gem
    /// in that directory, as an agent-mode patch writes into it: the rules
    /// are [`gem_bootsnap::clear_stale_load_path_cache`]'s.
    ///
    /// [`gem_bootsnap::clear_stale_load_path_cache`]: socket_patch_core::patch::gem_bootsnap::clear_stale_load_path_cache
    pub(crate) async fn clear_stale_bootsnap_cache(
        &self,
        root: &Path,
    ) -> Option<(&'static str, String)> {
        socket_patch_core::patch::gem_bootsnap::clear_stale_load_path_cache(root, &self.added).await
    }
}

/// The files under the gem dir `dir`, relative to it. A symlink is a file
/// here, whatever it points at, and a directory that cannot be read lists
/// nothing.
async fn gem_files(dir: &Path) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(rel) = pending.pop() {
        let Ok(mut entries) = tokio::fs::read_dir(dir.join(&rel)).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = rel.join(entry.file_name());
            match entry.file_type().await {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(_) => {
                    files.insert(path);
                }
                Err(_) => {}
            }
        }
    }
    files
}

/// One leaf's part of a pass: the archive, and each target with the purl
/// it was found stale for.
struct LeafRefresh<'a> {
    wanted: Option<Wanted>,
    targets: Vec<Target>,
    purls: Vec<&'a str>,
}

/// Refresh what `policy` allows of `gems`. `wanted` names the archive a
/// gem is refreshed from (`None`: nothing pins its sha256). Gems that
/// share a leaf are refreshed from one fetch of it.
pub(crate) async fn attempt(
    gems: &[StaleGem],
    wanted: impl Fn(&StaleGem) -> Option<Wanted>,
    source: &Source<'_>,
    policy: &Policy,
    direction: Direction,
) -> Attempt {
    let mut out = Attempt::default();
    let mut by_leaf: BTreeMap<&str, LeafRefresh<'_>> = BTreeMap::new();
    for gem in gems {
        let mut targets = Vec::new();
        let candidates = [
            match (&gem.installed, gem.in_place) {
                // No gem dir: the archive RubyGems would reinstall from.
                (Some((dir, local)), _) if gem.leftover => home_cache_archive(dir).map(|archive| {
                    out.leftover.insert(archive.clone());
                    (Target::CacheArchive(archive), *local)
                }),
                // Patched in place: the archive beside it, never the dir.
                (Some((dir, local)), true) => home_cache_archive(dir).map(|archive| {
                    out.in_place.insert(archive.clone());
                    (Target::CacheArchive(archive), *local)
                }),
                (Some((dir, local)), false) => Some((Target::Installed(dir.clone()), *local)),
                (None, _) => None,
            },
            gem.cache_archive
                .as_ref()
                .map(|path| (Target::CacheArchive(path.clone()), true)),
        ];
        for (target, project_local) in candidates.into_iter().flatten() {
            match policy.may_replace(target.path(), project_local, direction) {
                Ok(()) => targets.push(target),
                Err(why) => {
                    out.left.insert(target.path().to_path_buf(), why);
                }
            }
        }
        if targets.is_empty() {
            continue;
        }
        let slot = by_leaf
            .entry(gem.leaf.as_str())
            .or_insert_with(|| LeafRefresh {
                wanted: wanted(gem),
                targets: Vec::new(),
                purls: Vec::new(),
            });
        for target in targets {
            if !slot.targets.contains(&target) {
                slot.targets.push(target);
                slot.purls.push(gem.purl.as_str());
            }
        }
    }
    for LeafRefresh {
        wanted,
        targets,
        purls,
    } in by_leaf.into_values()
    {
        let Some(mut wanted) = wanted else {
            for target in &targets {
                out.left.insert(
                    target.path().to_path_buf(),
                    Why::Failed(format!(
                        "nothing pins the sha256 of the {} gem",
                        direction.wanted()
                    )),
                );
            }
            continue;
        };
        if policy.dry_run {
            out.refreshed
                .extend(purls.iter().map(|p| p.to_string()).zip(targets));
            continue;
        }
        // An archive another target of this gem holds may already be the
        // wanted one.
        for target in &targets {
            let path = match target {
                Target::Installed(dir) => home_cache_archive(dir),
                Target::CacheArchive(path) => Some(path.clone()),
            };
            wanted.on_disk.extend(path);
        }
        // What each install holds now, to tell what the patched build
        // adds. The upstream build an unwind puts back adds nothing: a
        // patch changes files and adds them, and removes none.
        let mut before = Vec::with_capacity(targets.len());
        for target in &targets {
            before.push(match target {
                Target::Installed(dir) if direction == Direction::Patched => {
                    Some(gem_files(dir).await)
                }
                _ => None,
            });
        }
        let outcomes = refresh(&wanted, &targets, source, &policy.ruby).await;
        for (((target, purl), outcome), before) in
            targets.into_iter().zip(purls).zip(outcomes).zip(before)
        {
            match outcome {
                Ok(()) => {
                    if let (Target::Installed(dir), Some(before)) = (&target, before) {
                        out.added
                            .extend(gem_files(dir).await.difference(&before).map(|rel| {
                                AddedFile {
                                    path: dir.join(rel),
                                    written: true,
                                }
                            }));
                    }
                    out.refreshed.push((purl.to_string(), target))
                }
                Err(why) => {
                    out.left
                        .insert(target.path().to_path_buf(), Why::Failed(why));
                }
            }
        }
    }
    out
}

/// `<home>/cache/<leaf>.gem` of the installed gem dir `<home>/gems/<leaf>`.
pub(crate) fn home_cache_archive(gem_dir: &Path) -> Option<PathBuf> {
    let leaf = gem_dir.file_name()?.to_str()?;
    let home = gem_dir.parent()?.parent()?;
    Some(home.join("cache").join(format!("{leaf}.gem")))
}

/// `<home>/specifications/<leaf>.gemspec` of an installed gem dir.
fn home_spec(gem_dir: &Path) -> Option<PathBuf> {
    let leaf = gem_dir.file_name()?.to_str()?;
    let home = gem_dir.parent()?.parent()?;
    Some(home.join("specifications").join(format!("{leaf}.gemspec")))
}

/// The local-path remedy: Bundler then installs every gem of the project
/// into the project, from the source the lock names.
pub(crate) const LOCAL_PATH_REMEDY: &str =
    "bundle config set --local path vendor/bundle && bundle install";

/// The files whose removal makes `bundle install` fetch the gem again: the
/// installed copy's `specifications` entry and cached archive (Bundler
/// then counts the gem as missing and has no archive to reinstall from),
/// and the stale archive in Bundler's own cache dir.
///
/// For a copy patched in place it is the cached archive alone: the files
/// are patched, and with no archive a reinstall fetches the gem from the
/// lock's source.
fn files_to_remove(gem: &StaleGem) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some((dir, _)) = &gem.installed {
        if !gem.in_place {
            files.extend(home_spec(dir));
        }
        files.extend(home_cache_archive(dir));
    }
    files.extend(gem.cache_archive.clone());
    files
}

/// Whether no gem home lists the gem dir `<home>/gems/<leaf>`: neither
/// `specifications/<leaf>.gemspec` nor the default gem's entry under
/// `specifications/default/` is there. Only "not found" says so.
fn gemspec_is_gone(gem_dir: &Path) -> bool {
    let Some(spec) = home_spec(gem_dir) else {
        return false;
    };
    let default = spec.parent().zip(spec.file_name());
    let Some(default) = default.map(|(specs, name)| specs.join("default").join(name)) else {
        return false;
    };
    [spec, default].iter().all(|path| {
        matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Why `bundle install` cannot be counted on to replace a copy once its
/// gemspec and archive are removed (#2242).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outlives {
    /// A Ruby the run asked installs this gem somewhere else than the
    /// copy's gem home (the tree of an earlier Ruby,
    /// `vendor/bundle/ruby/3.2.0`). `bundle install`
    /// installs into the gem home of the Ruby that runs it, so the gem dir
    /// would stay behind with no gemspec.
    ForeignRuby,
    /// The gemspec is gone already: the gem dir is what is left of an
    /// install, and nothing puts a gem back over it.
    NoGemspec,
    /// Nothing says the copy is another Ruby's, but its gem home is
    /// beside another Ruby's (`vendor/bundle/ruby/3.2.0` next to
    /// `ruby/3.3.0`): the Ruby that runs `bundle install` may install into
    /// the other one.
    BesideAnotherRuby,
}

/// Whether the gem home of the gem dir `<home>/gems/<leaf>` has another
/// Ruby's gem home beside it. Bundler and RubyGems keep one gem home per
/// Ruby ABI under one directory, each named by the ABI version
/// (`vendor/bundle/ruby/3.2.0`, `ruby/3.3.0`), and which of them
/// `bundle install` fills is up to the Ruby that runs it. Two gem homes
/// side by side under other names (`GEM_HOME`s someone picked) are not
/// that.
fn beside_another_gem_home(gem_dir: &Path) -> bool {
    // `3.2.0`, `3.4.0+1` (a development Ruby), `9.4`.
    let abi_named = |path: &Path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.starts_with(|c: char| c.is_ascii_digit())
                    && name.contains('.')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '.' || c == '+')
            })
    };
    let Some(home) = gem_dir.parent().and_then(Path::parent) else {
        return false;
    };
    if !abi_named(home) {
        return false;
    }
    let Some(entries) = home
        .parent()
        .and_then(|homes| std::fs::read_dir(homes).ok())
    else {
        return false;
    };
    entries.flatten().any(|entry| {
        let other = entry.path();
        other.file_name() != home.file_name()
            && abi_named(&other)
            && other.join("gems").is_dir()
            && other.join("specifications").is_dir()
    })
}

/// Whether the remedy for `gem`'s installed copy has to remove the gem
/// dir itself, and why. Only a copy a refresh failed on or was turned off
/// for (`--no-gem-install-refresh`), never one left alone for where it is
/// (a shared home, a path outside the project) or patched in place.
///
/// A refresh that found the copy in a tree no Ruby it asked installs into
/// says so. Any other (it is turned off, the gem could not be had, the
/// native rebuild is turned off or failed) does not say which Ruby will
/// run `bundle install`, and then a gem home beside another Ruby's is
/// reason enough: removing the gem dir is right whichever Ruby that is.
/// Not for a default gem, though: its gemspec stays under
/// `specifications/default/`, so nothing would put the gem dir back.
fn outlives_reinstall(gem: &StaleGem, why: Option<&Why>) -> Option<Outlives> {
    let (Some((dir, _)), false) = (&gem.installed, gem.in_place) else {
        return None;
    };
    // No gem dir is there to outlive anything.
    if gem.leftover {
        return None;
    }
    match why {
        Some(Why::Failed(_)) if gemspec_is_gone(dir) => Some(Outlives::NoGemspec),
        Some(Why::Failed(reason))
            if reason.contains(socket_patch_core::patch::gem_ext::OWNED_BY_ANOTHER_RUBY) =>
        {
            Some(Outlives::ForeignRuby)
        }
        Some(Why::Failed(_) | Why::Disabled)
            if beside_another_gem_home(dir) && !is_default_gem_copy(dir) =>
        {
            Some(Outlives::BesideAnotherRuby)
        }
        _ => None,
    }
}

/// What the remedy for a copy left for `why` removes, and whether a gem
/// dir is among it: [`files_to_remove`], behind the gem dir where
/// `bundle install` would not replace it ([`outlives_reinstall`]). Such a
/// remedy names only what is on disk: it is offered again after the old
/// one removed the files.
fn remedy_paths(gem: &StaleGem, why: Option<&Why>) -> (Vec<PathBuf>, bool) {
    let files = files_to_remove(gem);
    let (Some(_), Some((dir, _))) = (outlives_reinstall(gem, why), &gem.installed) else {
        return (files, false);
    };
    let mut paths = vec![dir.clone()];
    paths.extend(
        files
            .into_iter()
            .filter(|path| std::fs::symlink_metadata(path).is_ok()),
    );
    (paths, true)
}

/// What the upstream archive beside an in-place patch does once the lock
/// pins the patched gem.
const IN_PLACE_REINSTALL: &str = "`bundle pristine` and `bundle install --redownload` reinstall \
     from that archive: with a `CHECKSUMS` section in the lock Bundler removes the gem and fails \
     on the checksum, without one it brings the unpatched gem back";

/// What the stale archive of a gem with no gem directory does
/// ([`StaleGem::leftover`]).
fn leftover_reinstall(direction: Direction) -> String {
    format!(
        "Bundler installs a gem that has no gem directory from that archive before it fetches, \
         so `bundle install` fails on the lock's checksum or brings the {} gem back",
        direction.stale()
    )
}

fn display_list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// How a refresh that did not happen is retried. An unwind can't be: its
/// first run removed the wiring a second one would look for.
///
/// `outlives` is why the copies the hint is for outlive a reinstall, when
/// every one of them does: a gem dir with no gemspec fails a re-run the
/// same way, and a copy no Ruby owns needs its Ruby found first.
fn retry_hint(direction: Direction, why: Option<&Why>, outlives: Option<Outlives>) -> &'static str {
    match (why, direction) {
        (Some(Why::Failed(_)), Direction::Patched) if outlives == Some(Outlives::NoGemspec) => "",
        (Some(Why::Failed(_)), Direction::Patched) if outlives == Some(Outlives::ForeignRuby) => {
            "Re-run `socket-patch scan` with the Ruby that installed the gem first on `PATH` \
             to retry, or "
        }
        (Some(Why::Disabled), Direction::Patched) => {
            "Re-run without `--no-gem-install-refresh`, or "
        }
        (Some(Why::Failed(_) | Why::OutOfTree(_)), Direction::Patched) => {
            "Re-run `socket-patch scan` to retry, or "
        }
        _ => "",
    }
}

/// What replacing a shared copy with the upstream gem costs another
/// project: one whose lock still pins the hosted patch of that gem version
/// has it installed already, so its `bundle install` keeps the upstream
/// copy (the mirror of what `--gem-refresh-shared` costs on a scan).
fn other_projects_cost(gems: usize) -> String {
    let them = if gems == 1 { "it" } else { "them" };
    format!(
        "another project that still pins the hosted patch of {them} then loads the upstream \
         code, which `socket-patch scan` reports there"
    )
}

/// `path` as one word of a POSIX shell command: as it is when every
/// character is safe unquoted, else single-quoted.
fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !text.is_empty() && text.chars().all(safe) {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// The `rm -f … && bundle install` that makes Bundler fetch again the gems
/// `files` belong to; `rm -rf` where a gem dir is among them
/// ([`remedy_paths`]).
fn reinstall_command(files: &[PathBuf], with_dirs: bool) -> String {
    let words: Vec<String> = files.iter().map(|path| shell_word(path)).collect();
    let rm = if with_dirs { "rm -rf" } else { "rm -f" };
    format!("{rm} {} && bundle install", words.join(" "))
}

/// Why a remedy removes a gem dir, after the remedy.
const GEM_DIR_REMOVED: &str = "The gem directory is removed too: `bundle install` does not \
     replace a copy that has no gemspec or is in the gem home of another Ruby";

/// Why a remedy removes the gem dir of a copy whose gem home is beside
/// another Ruby's ([`Outlives::BesideAnotherRuby`]), after the remedy.
const BESIDE_ANOTHER_RUBY: &str = "The gem directory is removed too: `bundle install` replaces \
     a copy only in the gem home of the Ruby that runs it, and more than one Ruby has a gem home \
     here";

/// Why a remedy removes a gem dir, after the remedy: `outlives` is why
/// each of its copies that outlives a reinstall does.
fn gem_dir_removed(outlives: impl IntoIterator<Item = Outlives>) -> &'static str {
    if outlives
        .into_iter()
        .all(|one| one == Outlives::BesideAnotherRuby)
    {
        BESIDE_ANOTHER_RUBY
    } else {
        GEM_DIR_REMOVED
    }
}

/// `action` after `hint` (which ends mid-sentence), or as a sentence of
/// its own when there is none.
fn after_hint(hint: &str, action: &str) -> String {
    if hint.is_empty() {
        crate::ui::sentence_case(action)
    } else {
        format!("{hint}{action}")
    }
}

fn reason(why: Option<&Why>) -> String {
    match why {
        Some(Why::Failed(reason) | Why::OutOfTree(reason) | Why::Unverified(reason)) => {
            format!(" ({reason})")
        }
        Some(Why::Disabled) => " (`--no-gem-install-refresh` is set)".to_string(),
        _ => String::new(),
    }
}

/// The detail of one still-stale materialization (the `--json` warning).
/// `why` is `None` where no refresh was attempted yet.
pub(crate) fn stale_detail(direction: Direction, gem: &StaleGem, why: Option<&Why>) -> String {
    let (purl, switched) = (&gem.purl, direction.switched());
    let (stale, wanted) = (direction.stale(), direction.wanted());
    let reuse =
        format!("`bundle install` reuses an installed gem instead of fetching the {wanted} one");
    if let (true, Some((dir, project_local))) = (gem.in_place, &gem.installed) {
        let archive = home_cache_archive(dir).unwrap_or_default();
        let held = format!(
            "{purl} {switched}, but the copy patched in place at {} still has its upstream \
             archive at {}",
            dir.display(),
            archive.display()
        );
        return if !project_local
            && !matches!(
                why,
                Some(Why::Disabled | Why::Failed(_) | Why::OutOfTree(_))
            ) {
            format!(
                "{held}. {IN_PLACE_REINSTALL}. Other projects may load that shared gem home, so \
                 it was left alone. Install the {wanted} gem for this project only with \
                 `{LOCAL_PATH_REMEDY}`, or re-run with `--gem-refresh-shared` to replace the \
                 shared archive"
            )
        } else {
            format!(
                "{held}, which was not replaced{}. {IN_PLACE_REINSTALL}. {}",
                reason(why),
                after_hint(
                    retry_hint(direction, why, None),
                    &format!(
                        "remove {} and run `bundle install`",
                        display_list(&files_to_remove(gem))
                    )
                ),
            )
        };
    }
    if let (true, Some((dir, project_local))) = (gem.leftover, &gem.installed) {
        let archive = home_cache_archive(dir).unwrap_or_default();
        if matches!(why, Some(Why::Unverified(_))) {
            return format!(
                "{purl} {switched}, but the archive its gem home holds at {} with no gem \
                 directory could not be checked against the {wanted} gem{}. If it is from \
                 before the switch it is the {stale} gem. {}. {}",
                archive.display(),
                reason(why),
                leftover_reinstall(direction),
                after_hint(
                    "",
                    &format!(
                        "remove {} and run `bundle install`",
                        display_list(&files_to_remove(gem))
                    )
                ),
            );
        }
        let held = format!(
            "{purl} {switched}, but its gem home still holds its {stale} archive at {} with no \
             gem directory",
            archive.display()
        );
        return if !project_local
            && !matches!(
                why,
                Some(Why::Disabled | Why::Failed(_) | Why::OutOfTree(_))
            ) {
            format!(
                "{held}. {}. Other projects may load that shared gem home, so it was left \
                 alone. Install the {wanted} gem for this project only with \
                 `{LOCAL_PATH_REMEDY}`, or {}",
                leftover_reinstall(direction),
                match direction {
                    Direction::Patched => {
                        "re-run with `--gem-refresh-shared` to replace the shared archive"
                            .to_string()
                    }
                    // An unwind can't be re-run (see `retry_hint`).
                    Direction::Upstream => format!(
                        "remove {} and run `bundle install`",
                        display_list(&files_to_remove(gem))
                    ),
                }
            )
        } else {
            format!(
                "{held}, which was not replaced{}. {}. {}",
                reason(why),
                leftover_reinstall(direction),
                after_hint(
                    retry_hint(direction, why, None),
                    &format!(
                        "remove {} and run `bundle install`",
                        display_list(&files_to_remove(gem))
                    )
                ),
            )
        };
    }
    match &gem.installed {
        Some((dir, _)) if matches!(why, Some(Why::Unverified(_))) => format!(
            "{purl} {switched}, but its install at {} could not be checked against the \
             {wanted} gem{}. If it was installed before the switch it still holds the {stale} \
             build, and {reuse}. {}",
            dir.display(),
            reason(why),
            after_hint(
                "",
                &format!(
                    "remove {} and run `bundle install`",
                    display_list(&files_to_remove(gem))
                )
            ),
        ),
        Some((dir, false))
            if !matches!(
                why,
                Some(Why::Disabled | Why::Failed(_) | Why::OutOfTree(_))
            ) =>
        {
            format!(
                "{purl} {switched}, but the shared gem home still holds its {stale} install at \
             {}, and {reuse}. Other projects may load that gem home, so it was left alone. \
             Install the {wanted} gem for this project only with `{LOCAL_PATH_REMEDY}`, or {}",
                dir.display(),
                match direction {
                    Direction::Patched => {
                        "re-run with `--gem-refresh-shared` to replace the shared copy".to_string()
                    }
                    Direction::Upstream => format!(
                        "replace the shared copy: remove {} and run `bundle install` ({})",
                        display_list(&files_to_remove(gem)),
                        other_projects_cost(1)
                    ),
                }
            )
        }
        Some((dir, _)) => {
            let (paths, with_dir) = remedy_paths(gem, why);
            let outlives = outlives_reinstall(gem, why);
            format!(
                "{purl} {switched}, but its {stale} install at {} was not refreshed{}, and \
                 {reuse}. {}{}",
                dir.display(),
                reason(why),
                after_hint(
                    retry_hint(direction, why, outlives),
                    &format!("remove {} and run `bundle install`", display_list(&paths))
                ),
                if with_dir {
                    format!(". {}", gem_dir_removed(outlives))
                } else {
                    String::new()
                },
            )
        }
        None => format!(
            "{purl} {switched}, but Bundler's cache dir still holds its {stale} archive at \
             {}, which was not replaced{}. Bundler installs from that dir before it fetches, \
             so an install fails on the pinned checksum or keeps the {stale} gem. {}",
            gem.cache_archive
                .as_deref()
                .unwrap_or(Path::new(""))
                .display(),
            reason(why),
            after_hint(
                retry_hint(direction, why, None),
                "delete it and run `bundle cache`"
            ),
        ),
    }
}

/// `rack 2.2.3` for `pkg:gem/rack@2.2.3`.
fn gem_label(purl: &str) -> String {
    match socket_patch_core::utils::purl::purl_parts(purl) {
        Some((_, name, version)) => format!("{name} {version}"),
        None => purl.to_string(),
    }
}

fn labels<'a>(purls: impl IntoIterator<Item = &'a str>) -> String {
    let labels: BTreeSet<String> = purls.into_iter().map(gem_label).collect();
    labels.into_iter().collect::<Vec<_>>().join(", ")
}

/// The run's one human warning for everything still stale: what, why, and
/// the remedy as a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) headline: String,
    pub(crate) bullets: Vec<String>,
}

impl Summary {
    /// The warning as one paragraph, for a command that prints each of its
    /// warnings on one line.
    pub(crate) fn paragraph(&self) -> String {
        let mut text = format!("{}.", self.headline);
        for bullet in &self.bullets {
            text.push(' ');
            text.push_str(bullet);
        }
        text.trim_end_matches('.').to_string()
    }
}

/// What a refresh pass leaves to say.
#[derive(Debug, Default)]
pub(crate) struct Report {
    /// The `--json` warnings: a note per refreshed materialization, then
    /// a warning per materialization that is still stale.
    pub(crate) warnings: Vec<(&'static str, String)>,
    /// The human progress lines for what was (or, on a dry run, would be)
    /// refreshed.
    pub(crate) progress: Vec<String>,
    /// The human warning for what is still stale.
    pub(crate) summary: Option<Summary>,
}

impl Report {
    /// A human unwind summarizes stale installs and reports refreshes as
    /// progress. A project cache archive affects only a future install, so
    /// both output modes keep its own warning code and package.
    pub(crate) fn into_unwind_warnings(mut self, json: bool) -> Vec<(&'static str, String)> {
        if !json {
            use socket_patch_core::patch::redirect::upstream::GEM_STALE_CACHE;
            self.warnings.retain(|(code, _)| *code == GEM_STALE_CACHE);
            if let Some(summary) = self.summary {
                self.warnings
                    .push((Direction::Upstream.stale_code(), summary.paragraph()));
            }
        }
        self.warnings
    }

    /// The lock restore checks only the archives its entries name. Bundler
    /// can also install a cached prebuild it selected for a ruby entry.
    /// Leave that project file alone, as the scan does.
    async fn unlisted_cache(&mut self, common: &GlobalArgs, checks: BTreeMap<&str, &Build>) {
        use socket_patch_core::patch::redirect::upstream::GEM_STALE_CACHE;
        if checks.is_empty() || common.dry_run {
            return;
        }
        let cache =
            socket_patch_core::crawlers::ruby_crawler::bundler_app_cache_dir(&common.cwd).await;
        for (leaf, build) in checks {
            let Some(sha) = &build.sha256 else {
                continue;
            };
            let path = cache.join(format!("{leaf}.gem"));
            let Some(got) = socket_patch_core::vendor::file_sha256_hex(&path).await else {
                continue;
            };
            if got.eq_ignore_ascii_case(sha) {
                continue;
            }
            let detail = format!(
                "{} differs from the upstream platform gem. The lock does not name this build, \
                 so the archive was left in place. Delete it, then run `bundle cache` to cache \
                 the upstream gem before reinstalling.",
                path.display()
            );
            // Vendored unwind routes each archive warning by its leading purl.
            self.warnings
                .push((GEM_STALE_CACHE, format!("{}: {detail}", build.purl)));
        }
    }

    /// A prebuild may belong to another project. Report the uncertainty
    /// without prescribing removal of an installation we cannot identify.
    fn unchecked_prebuilds(&mut self, purls: &BTreeSet<String>) {
        if purls.is_empty() {
            return;
        }
        let reason = "Bundler's active manifest or its `force_ruby_platform` setting is unclear";
        let remedy = "Check which copy Bundler loads and install into a clean project-local gem home if necessary.";
        for purl in purls {
            self.warnings.push((
                Direction::Upstream.stale_code(),
                format!(
                    "{purl}: an installed prebuild may still be patched. It was left unchecked because {reason}. {remedy}"
                ),
            ));
        }
        self.summary
            .get_or_insert_with(|| Summary {
                headline: "Bundler may still load a patched prebuild".into(),
                bullets: Vec::new(),
            })
            .bullets
            .push(format!(
                "Unchecked prebuilds of {}: {reason}. {remedy}",
                labels(purls.iter().map(String::as_str))
            ));
    }
}

/// The path a pass refreshes of `gem`, which is what it files its reason
/// under when it leaves the gem as it is: the installed copy (for one
/// patched in place or left without its gem dir, the archive in its gem
/// home), else the cache-dir archive.
fn refresh_path(gem: &StaleGem) -> PathBuf {
    match (&gem.installed, &gem.cache_archive) {
        (Some((dir, _)), _) if gem.in_place || gem.leftover => {
            home_cache_archive(dir).unwrap_or_default()
        }
        (Some((dir, _)), _) => dir.clone(),
        (None, Some(archive)) => archive.clone(),
        (None, None) => PathBuf::new(),
    }
}

/// Why `gem` (its installed copy, else its cache-dir archive) is still
/// stale after `attempt`.
fn why_stale(gem: &StaleGem, attempt: &Attempt) -> Why {
    let path = refresh_path(gem);
    attempt.left.get(&path).cloned().unwrap_or_else(|| {
        // The pass replaced it and the probe after it still calls it stale.
        Why::Failed("it did not verify after the refresh".to_string())
    })
}

/// Report a pass: `attempt` is what it refreshed, `stale` what a probe
/// after it still finds stale. A dry run reports only what it would
/// refresh: it switched nothing, so nothing is stale yet.
pub(crate) fn report(
    direction: Direction,
    stale: &[StaleGem],
    attempt: &Attempt,
    policy: &Policy,
) -> Report {
    let mut out = Report::default();
    let (stale_word, wanted) = (direction.stale(), direction.wanted());
    let (code, would, replaced) = if policy.dry_run {
        (
            direction.would_refresh_code(),
            "would replace",
            "Would replace",
        )
    } else {
        (direction.refreshed_code(), "replaced", "Replaced")
    };
    let (mut installed, mut archives, mut in_place) = (Vec::new(), Vec::new(), Vec::new());
    let mut leftover = Vec::new();
    for (purl, target) in &attempt.refreshed {
        let what = match target {
            Target::CacheArchive(path) if attempt.leftover.contains(path) => {
                leftover.push(purl.as_str());
                // The gem is still not installed: say what installs it.
                out.warnings.push((
                    code,
                    format!(
                        "{purl}: {would} the {stale_word} archive at {}, which has no gem \
                         directory, with the {wanted} gem; `bundle install` installs the gem \
                         from it",
                        path.display()
                    ),
                ));
                continue;
            }
            Target::Installed(_) => {
                installed.push(purl.as_str());
                format!("{stale_word} install")
            }
            Target::CacheArchive(path) if attempt.in_place.contains(path) => {
                in_place.push(purl.as_str());
                "upstream archive of the install patched in place".to_string()
            }
            Target::CacheArchive(_) => {
                archives.push(purl.as_str());
                format!("{stale_word} archive")
            }
        };
        out.warnings.push((
            code,
            format!(
                "{purl}: {would} the {what} at {} with the {wanted} gem",
                target.path().display()
            ),
        ));
    }
    if !installed.is_empty() {
        out.progress.push(format!(
            "{replaced} the installed copy of {} with the {wanted} build: {}.",
            plural(installed.len(), "gem", "gems"),
            labels(installed.iter().copied())
        ));
    }
    if !in_place.is_empty() {
        out.progress.push(format!(
            "{replaced} the upstream archive beside {} patched in place with the {wanted} gem: \
             {}.",
            plural(in_place.len(), "gem", "gems"),
            labels(in_place.iter().copied())
        ));
    }
    if !leftover.is_empty() {
        let (has, it) = if leftover.len() == 1 {
            ("has", "it")
        } else {
            ("have", "them")
        };
        // The gems are installed by the next `bundle install`, not by this
        // run: a wet run says so.
        let install = if policy.dry_run {
            String::new()
        } else {
            format!(" Run `bundle install` to install {it}.")
        };
        out.progress.push(format!(
            "{} {has} no gem directory beside the {stale_word} archive in the gem home; {would} \
             the archive with the {wanted} gem: {}.{install}",
            plural(leftover.len(), "gem", "gems"),
            labels(leftover.iter().copied()),
        ));
    }
    if !archives.is_empty() {
        out.progress.push(format!(
            "{replaced} {} in Bundler's cache dir with the {wanted} gem: {}.",
            plural(archives.len(), "archive", "archives"),
            labels(archives.iter().copied())
        ));
    }
    if policy.dry_run || stale.is_empty() {
        return out;
    }

    // gem home → the gems left alone there.
    let mut shared: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    // reason → the gems not refreshed for it.
    let mut local: BTreeMap<Why, Vec<&StaleGem>> = BTreeMap::new();
    // The gems left alone in a shared home that are patched in place.
    let mut shared_in_place = 0;
    // The gems left alone in a shared home that have no gem dir there.
    let mut shared_leftover = 0;
    // What to remove so `bundle install` fetches the gems left alone in a
    // shared home again.
    let mut shared_files: Vec<PathBuf> = Vec::new();
    for gem in stale {
        let why = why_stale(gem, attempt);
        if why == Why::Shared && gem.installed.is_some() && gem.in_place {
            shared_in_place += 1;
        }
        if why == Why::Shared && gem.installed.is_some() && gem.leftover {
            shared_leftover += 1;
        }
        out.warnings.push((
            direction.stale_code(),
            stale_detail(direction, gem, Some(&why)),
        ));
        match (&why, &gem.installed) {
            (Why::Shared, Some((dir, _))) => {
                shared_files.extend(files_to_remove(gem));
                let home = dir.parent().and_then(Path::parent).unwrap_or(dir);
                shared
                    .entry(home.display().to_string())
                    .or_default()
                    .push(&gem.purl);
            }
            _ => local.entry(why).or_default().push(gem),
        }
    }
    // A gem whose copy could not be checked is not known to be stale: it
    // is counted apart from the ones that are. A gem with a copy of each
    // kind (two gem homes) is known to be stale.
    let purls_where = |unverified: bool| {
        local
            .iter()
            .filter(move |(why, _)| matches!(why, Why::Unverified(_)) == unverified)
            .flat_map(|(_, gems)| gems.iter().map(|gem| gem.purl.as_str()))
    };
    let known_stale: BTreeSet<&str> = shared
        .values()
        .flatten()
        .copied()
        .chain(purls_where(false))
        .collect();
    let unchecked: BTreeSet<&str> = purls_where(true)
        .filter(|purl| !known_stale.contains(purl))
        .collect();
    let count = known_stale.len();
    let switch = match direction {
        Direction::Patched => "the switch to hosted patches",
        Direction::Upstream => "the switch back to the upstream registry",
    };
    let known = match direction {
        Direction::Patched if stale.iter().all(|gem| gem.in_place) => format!(
            "{} on disk after {switch}",
            plural(
                count,
                "gem patched in place still has its upstream archive",
                "gems patched in place still have their upstream archives"
            )
        ),
        Direction::Patched if stale.iter().any(|gem| gem.in_place || gem.leftover) => format!(
            "{} unpatched files or archives on disk after {switch}",
            plural(count, "gem still has", "gems still have")
        ),
        Direction::Patched => format!(
            "{} still unpatched on disk after {switch}",
            plural(count, "gem is", "gems are")
        ),
        Direction::Upstream => format!(
            "{} the patched build on disk after {switch}",
            plural(count, "gem still holds", "gems still hold")
        ),
    };
    let headline = match (count, unchecked.len()) {
        (_, 0) => known,
        (0, n) => format!(
            "{} on disk could not be checked after {switch}",
            plural(n, "gem", "gems")
        ),
        (_, n) => format!(
            "{known}, and {} could not be checked",
            plural(n, "gem", "gems")
        ),
    };
    let mut bullets = Vec::new();
    let shared_gems: usize = shared.values().map(Vec::len).sum();
    for (home, purls) in &shared {
        bullets.push(format!(
            "Shared gem home {home} (left alone, other projects may load it): {}.",
            labels(purls.iter().copied())
        ));
    }
    if shared_gems > 0 {
        let (them, copies) = if shared_gems == 1 {
            ("it", "copy")
        } else {
            ("them", "copies")
        };
        // Why a copy left alone matters: an unpatched one keeps being
        // used, one patched in place is undone by a reinstall.
        let mut why = String::new();
        if shared_leftover > 0 {
            why.push_str(
                "Bundler installs a gem that has no gem directory from the archive left in its \
                 gem home. ",
            );
        }
        if shared_in_place + shared_leftover < shared_gems {
            why.push_str(&format!(
                "`bundle install` reuses an installed gem instead of fetching the {wanted} one. "
            ));
        }
        if shared_in_place > 0 {
            why.push_str(
                "`bundle pristine` and `bundle install --redownload` reinstall a gem patched in \
                 place from the upstream archive beside it. ",
            );
        }
        bullets.push(match direction {
            Direction::Patched => format!(
                "{why}To install {them} for this project only, run `{LOCAL_PATH_REMEDY}`, or \
                 re-run with `--gem-refresh-shared` to replace the shared {copies}."
            ),
            // An unwind can't be re-run (see `retry_hint`), so the shared
            // copies are replaced by hand (#2086).
            Direction::Upstream => format!(
                "{why}To install {them} for this project only, run `{LOCAL_PATH_REMEDY}`. To \
                 replace the shared {copies}, run `{}`; {}.",
                reinstall_command(&shared_files, false),
                other_projects_cost(shared_gems)
            ),
        });
    }
    for (why, gems) in &local {
        let (mut files, mut with_dirs) = (Vec::new(), false);
        for gem in gems {
            let (paths, with_dir) = remedy_paths(gem, Some(why));
            files.extend(paths);
            with_dirs |= with_dir;
        }
        // The hint of a copy that outlives a reinstall, when all do, for
        // the same reason: else a plain re-run still does something.
        let outlives = gems
            .iter()
            .map(|gem| outlives_reinstall(gem, Some(why)))
            .reduce(|all, one| if all == one { all } else { None })
            .flatten();
        let mut reinstall = format!("run `{}`", reinstall_command(&files, with_dirs));
        if with_dirs {
            let kinds = gems
                .iter()
                .filter_map(|gem| outlives_reinstall(gem, Some(why)));
            reinstall.push_str(&format!(". {}", gem_dir_removed(kinds)));
        }
        let names = labels(gems.iter().map(|gem| gem.purl.as_str()));
        bullets.push(match why {
            Why::Unverified(_) => format!(
                "Not checked against the {wanted} gem{}: {names}. A copy installed before \
                 the switch still holds the {stale_word} build; to be sure, {reinstall}.",
                reason(Some(why)),
            ),
            _ => format!(
                "Not refreshed{}: {names}. {}.",
                reason(Some(why)),
                after_hint(retry_hint(direction, Some(why), outlives), &reinstall),
            ),
        });
    }
    out.summary = Some(Summary { headline, bullets });
    out
}

/// The installed copies of the builds `named` (the purl of a gem and the
/// leaf of one of its builds, `<name>-<version>[-<platform>]`) in the gem
/// homes Bundler installs the project's gems into, each with the archive
/// RubyGems installed it from, `<home>/cache/<leaf>.gem`, in `named`'s
/// order within each home.
///
/// A build is looked for under its own leaf. One gem home can hold several
/// builds of a version (the ruby-platform gem beside a precompiled one,
/// another project's copy in a shared home), and the lock says which are
/// this project's: a ruby-platform dir must not stand in for the platform
/// build Bundler loads, nor a build the lock does not name be judged or
/// replaced.
async fn installed_builds(
    common: &GlobalArgs,
    named: &[(String, String)],
    loaded: &LoadedBuilds,
) -> Vec<InstalledCopy> {
    gem_home_builds(common, named, loaded).await.0
}

/// Whether nothing is at `path`. Only "not found" says so.
pub(crate) fn is_absent(path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// `<home>/cache/<leaf>.gem` of the gem home whose gems dir is `gems_dir`,
/// when that home holds no gem dir of the build `leaf` and still holds its
/// archive ([`StaleGem::leftover`]): nothing at all is at `<gems_dir>/
/// <leaf>` (under either Linux spelling), and the archive is a regular
/// file.
pub(crate) fn leftover_archive(gems_dir: &Path, leaf: &str) -> Option<PathBuf> {
    // One path segment, as a gem dir's name is.
    let one_segment = !leaf.contains('\\')
        && matches!(
            Path::new(leaf).components().collect::<Vec<_>>()[..],
            [std::path::Component::Normal(_)]
        );
    if !one_segment || !is_absent(&gems_dir.join(leaf)) {
        return None;
    }
    let alias = socket_patch_core::formats::gem::linux_gnu_alias(leaf);
    if alias.is_some_and(|alias| !is_absent(&gems_dir.join(alias))) {
        return None;
    }
    let archive = gems_dir.parent()?.join("cache").join(format!("{leaf}.gem"));
    std::fs::symlink_metadata(&archive)
        .is_ok_and(|meta| meta.is_file())
        .then_some(archive)
}

/// Whether the installed copies of a gem (`installed`: the leaves of its
/// gem dirs, in any gem home Bundler uses for the project) make an archive
/// left without a gem dir for its build `leaf` one that Bundler installs
/// nothing from: that build itself is installed (under either Linux
/// spelling), or a precompiled platform build is, which is the one this
/// machine loads. A ruby-platform copy does not stand in for a platform
/// build the lock names.
pub(crate) fn hides_leftover(installed: &BTreeSet<String>, purl: &str, leaf: &str) -> bool {
    let ruby = GemBuild::ruby(purl).map(|build| build.leaf);
    let alias = socket_patch_core::formats::gem::linux_gnu_alias(leaf);
    installed.iter().any(|held| {
        held == leaf
            || alias.as_ref() == Some(held)
            || ruby.as_ref().is_some_and(|ruby| ruby != held)
    })
}

/// [`installed_builds`], and the leftover archives of the builds `named`
/// in the same gem homes ([`leftover_archive`]; `dir` is where the gem
/// would be installed), but for the ones an installed copy of the gem
/// hides ([`hides_leftover`]).
async fn gem_home_builds(
    common: &GlobalArgs,
    named: &[(String, String)],
    loaded: &LoadedBuilds,
) -> (Vec<InstalledCopy>, Vec<InstalledCopy>) {
    use socket_patch_core::crawlers::types::CrawlerOptions;
    use socket_patch_core::crawlers::RubyCrawler;
    use socket_patch_core::utils::purl::strip_purl_qualifiers;

    let mut out = Vec::new();
    let mut leftovers = Vec::new();
    // The leaves of the installed copies of each gem.
    let mut installed_gems: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // No gem to look for: no gem home is discovered.
    if named.is_empty() {
        return (out, leftovers);
    }
    let leaves: Vec<String> = named.iter().map(|(_, leaf)| leaf.clone()).collect();
    let crawler = RubyCrawler::new();
    let options = CrawlerOptions {
        cwd: common.cwd.clone(),
        global: common.global,
        global_prefix: common.global_prefix.clone(),
    };
    for home in crawler.bundler_install_homes(&options).await {
        let found = crawler.find_builds(&home.gems_dir, &leaves).await;
        for ((purl, leaf), dir) in named.iter().zip(found) {
            let Some(dir) = dir else {
                if let Some(archive) = leftover_archive(&home.gems_dir, leaf) {
                    leftovers.push(InstalledCopy {
                        purl: purl.clone(),
                        leaf: leaf.clone(),
                        dir: home.gems_dir.join(leaf),
                        project_local: home.project_local,
                        archive,
                    });
                }
                continue;
            };
            if let Some(held) = dir.file_name().and_then(|name| name.to_str()) {
                installed_gems
                    .entry(strip_purl_qualifiers(purl).to_string())
                    .or_default()
                    .insert(held.to_string());
            }
            // A registered build in one home does not make an
            // unregistered leftover of the same name active in another.
            let leaf = match loaded.get(purl) {
                Some(dirs) => match dirs.get(&dir) {
                    Some(archive) => &archive.leaf,
                    None => continue,
                },
                None => leaf,
            };
            let Some(archive) = home_cache_archive(&dir) else {
                continue;
            };
            out.push(InstalledCopy {
                purl: purl.clone(),
                leaf: leaf.clone(),
                dir,
                project_local: home.project_local,
                archive,
            });
        }
    }
    leftovers.retain(|copy| {
        !installed_gems
            .get(strip_purl_qualifiers(&copy.purl))
            .is_some_and(|installed| hides_leftover(installed, &copy.purl, &copy.leaf))
    });
    (out, leftovers)
}

/// Whether `builds` (the builds a lock names of one gem) is the
/// ruby-platform gem alone: `nokogiri (1.18.10)`, with no
/// `nokogiri (1.18.10-<platform>)` entry beside it.
pub(crate) fn ruby_gem_alone(builds: &[GemBuild]) -> bool {
    matches!(builds, [build] if build.platform.is_none())
}

#[derive(Clone, Default)]
pub(crate) struct HeldBuilds {
    pub(crate) builds: Vec<GemBuild>,
    /// A computed or conditional setting leaves the choice unresolved.
    pub(crate) uncertain:
        Option<socket_patch_core::crawlers::ruby_crawler::BundlerPlatformUncertainty>,
    /// Active directory to archive build, including a retained ruby copy.
    /// Two homes can install different Linux archives under the same name.
    pub(crate) loaded: BTreeMap<PathBuf, GemBuild>,
}

type LoadedBuilds = BTreeMap<String, BTreeMap<PathBuf, GemBuild>>;

/// The precompiled platform builds Bundler loads of each gem of `purls`
/// from the gem homes `homes` (the ones Bundler installs the project's
/// gems into): `<home>/gems/<name>-<version>-<platform>`. Element `i`
/// answers `purls[i]`, in name order.
///
/// These can be the project's builds when the lock has only a generic
/// ruby platform and names the ruby-platform gem alone
/// ([`ruby_gem_alone`], #2619). For such an entry Bundler installs
/// the precompiled gem of the machine's platform, says so
/// ("platform specific gems are getting installed, yet the lockfile
/// includes only their generic ruby version"), and loads that copy. The
/// lock never states its name, so the gem homes are what says which
/// platform builds the project runs. A gem the lock names as platform
/// builds is not asked about: there the lock says, and a build it does not
/// name is another project's.
///
/// Empty for each gem for which the project forces the ruby platform
/// ([`bundler_ruby_platforms`]): Bundler then loads the ruby gem,
/// and a platform copy in a gem home is another project's or a leftover.
/// For uncertain settings, retain the candidate builds so the caller
/// can warn without attesting to or replacing an unidentified copy.
/// A platform dir with no gemspec beside a copy of the version that has
/// one, in the same home, is a leftover nothing loads (#2087: what the
/// remedy of an earlier warning leaves once the ruby gem is installed) and
/// is not one of them; see [`loaded_copies`] for the same rule where a
/// build's dir is looked up home by home.
///
/// [`bundler_ruby_platforms`]: socket_patch_core::crawlers::ruby_crawler::bundler_ruby_platforms
pub(crate) async fn held_platform_builds(
    cwd: &Path,
    homes: &[socket_patch_core::crawlers::ruby_crawler::BundlerGemHome],
    purls: &[String],
) -> Vec<HeldBuilds> {
    use socket_patch_core::crawlers::ruby_crawler::bundler_ruby_platforms;
    use socket_patch_core::crawlers::RubyCrawler;

    let mut held = vec![HeldBuilds::default(); purls.len()];
    if purls.is_empty() {
        return held;
    }
    let Some(platforms) = bundler_ruby_platforms(cwd).await else {
        return held;
    };
    let indices: Vec<_> = purls
        .iter()
        .enumerate()
        .filter_map(|(i, purl)| {
            let (_, name, _) = socket_patch_core::utils::purl::purl_parts(purl)?;
            let forced = platforms.forces_ruby(&name);
            held[i].uncertain = platforms.uncertainty(&name);
            (forced != Some(true)).then_some(i)
        })
        .collect();
    if indices.is_empty() {
        return held;
    }
    let selected: Vec<_> = indices.iter().map(|&i| purls[i].clone()).collect();
    let crawler = RubyCrawler::new();
    let ruby_leaves: Vec<String> = selected
        .iter()
        .map(|purl| GemBuild::ruby(purl).map(|b| b.leaf).unwrap_or_default())
        .collect();
    for home in homes {
        let platform = crawler
            .find_platform_builds(&home.gems_dir, &selected)
            .await;
        let ruby = crawler.find_builds(&home.gems_dir, &ruby_leaves).await;
        for ((&index, builds), ruby) in indices.iter().zip(platform).zip(ruby) {
            let held = &mut held[index];
            let copies: Vec<PathBuf> = builds
                .iter()
                .map(|build| home.gems_dir.join(&build.leaf))
                .chain(ruby)
                .collect();
            for dir in loaded_copies(copies).await {
                let Some(leaf) = dir.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let alias =
                    socket_patch_core::patch::gem_refresh::installed_linux_alias(&dir).await;
                if let Some(archive) =
                    GemBuild::of_leaf(&purls[index], alias.as_deref().unwrap_or(leaf))
                {
                    held.loaded.insert(dir, archive);
                }
            }
            held.builds.extend(
                builds
                    .into_iter()
                    .filter(|build| held.loaded.contains_key(&home.gems_dir.join(&build.leaf))),
            );
        }
    }
    for HeldBuilds { builds, .. } in &mut held {
        builds.sort_by(|a, b| a.leaf.cmp(&b.leaf));
        builds.dedup();
    }
    held
}

/// `copies` (the installed dirs of ONE gem version in ONE gem home)
/// without the leftovers nothing loads: a dir with no gemspec beside a
/// copy that has one (#2087).
pub(crate) async fn loaded_copies(copies: Vec<PathBuf>) -> Vec<PathBuf> {
    socket_patch_core::crawlers::ruby_crawler::retain_loaded_gem_builds(copies).await
}

/// Keep the install-only builds separate from lock entries. Bundler's
/// committed cache can only be rewritten for a build named in the lock.
#[derive(Default)]
struct ProjectBuilds {
    by_purl: BTreeMap<String, Vec<GemBuild>>,
    unnamed: BTreeSet<String>,
    loaded: LoadedBuilds,
    uncertain: BTreeSet<String>,
}

/// `(purl, leaf)` of every build in `named` (each gem's builds, by purl)
/// whose gem `keep` admits, as [`installed_builds`] takes them.
fn build_leaves(named: &ProjectBuilds, keep: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    named
        .by_purl
        .iter()
        .filter(|(purl, _)| keep(purl))
        .flat_map(|(purl, builds)| {
            builds
                .iter()
                .map(move |build| (purl.clone(), build.leaf.clone()))
        })
        .collect()
}

/// One installed copy [`installed_builds`] found.
struct InstalledCopy {
    purl: String,
    leaf: String,
    dir: PathBuf,
    project_local: bool,
    archive: PathBuf,
}

/// Which materializations an unwind's refresh covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Installed copies and the archives in Bundler's cache dir.
    All,
    /// Installed copies only.
    Installed,
}

/// The stale materializations of the gems an unwind just put back on
/// their upstream entries, judged like the hosted scan's guard, with the
/// roles swapped: an installed copy is stale when the archive RubyGems
/// installed it from, `<home>/cache/<leaf>.gem`, is readable and is not
/// the upstream one, and so is (in [`Scope::All`]) such an archive in
/// Bundler's cache dir. `named` is the builds of each restored gem that
/// are this project's (the ones its lock names): no other installed copy
/// is looked at. `upstream` is the upstream sha256 of each build
/// ([`Build`]: a gem's ruby-platform gem, or one of its platform builds),
/// by leaf; a build without an entry is not judged. A build whose sha256
/// is `None` (the registry that would give it was refused) cannot be
/// judged either, and every installed copy of it is listed.
///
/// `records` holds the patch record of each gem that has one to judge by
/// (a vendored unwind's ledger entry). An installed copy that holds a
/// patch's bytes in that record's files ([`holds_patch`]) is stale
/// whatever its archive says, and whether or not `upstream` has its purl:
/// agent mode patched it in place beside the upstream archive (#2093,
/// #2587).
async fn stale_after_restore(
    common: &GlobalArgs,
    named: &ProjectBuilds,
    upstream: &BTreeMap<String, Build>,
    records: &BTreeMap<String, PatchRecord>,
    scope: Scope,
) -> Vec<StaleGem> {
    use socket_patch_core::vendor::file_sha256_hex;

    let judged: BTreeSet<&str> = upstream
        .values()
        .map(|build| build.purl.as_str())
        .chain(records.keys().map(String::as_str))
        .collect();
    let builds = build_leaves(named, |purl| judged.contains(purl));
    let mut out = Vec::new();
    let (copies, leftovers) = gem_home_builds(common, &builds, &named.loaded).await;
    // A gem home that holds no gem dir of a build and an archive of it
    // that is not the upstream gem (#2950: the hosted scan puts the patched
    // gem there, for the `bundle install` that follows it). Bundler
    // installs the gem from that archive, so it is brought back to the
    // upstream gem too. With an upstream sha256, only a readable archive
    // that differs from it; with none (the registry that would give it was
    // refused) the archive is listed, as an installed copy is.
    for copy in leftovers {
        if named.unnamed.contains(&copy.leaf) {
            continue;
        }
        let listed = match upstream.get(&copy.leaf).map(|build| &build.sha256) {
            None => false,
            Some(None) => true,
            Some(Some(sha)) => {
                matches!(file_sha256_hex(&copy.archive).await, Some(got) if !got.eq_ignore_ascii_case(sha))
            }
        };
        if listed {
            out.push(StaleGem {
                purl: copy.purl,
                leaf: copy.leaf,
                installed: Some((copy.dir, copy.project_local)),
                cache_archive: None,
                in_place: false,
                leftover: true,
            });
        }
    }
    for copy in copies {
        // With no upstream sha256 (the registry that would give it was
        // refused) nothing can be judged, so the copy is listed whether
        // or not its archive is still in the home's cache. With one,
        // only a readable archive that is not the upstream gem makes
        // the copy stale.
        let listed = match upstream.get(&copy.leaf).map(|build| &build.sha256) {
            None => false,
            Some(None) => true,
            Some(Some(sha)) => {
                matches!(file_sha256_hex(&copy.archive).await, Some(got) if &got != sha)
            }
        };
        if listed || holds_patch(&copy, records).await {
            out.push(StaleGem {
                purl: copy.purl,
                leaf: copy.leaf,
                installed: Some((copy.dir, copy.project_local)),
                cache_archive: None,
                in_place: false,
                leftover: false,
            });
        }
    }
    if scope == Scope::Installed {
        return out;
    }
    // (An archive in Bundler's cache dir that cannot be checked is the
    // restore's own `upstream_gem_stale_cache` to name.)
    let app_cache =
        socket_patch_core::crawlers::ruby_crawler::bundler_app_cache_dir(&common.cwd).await;
    for (leaf, build) in upstream {
        if named.unnamed.contains(leaf) {
            continue;
        }
        let Some(sha) = &build.sha256 else {
            continue;
        };
        let archive = app_cache.join(format!("{leaf}.gem"));
        match file_sha256_hex(&archive).await {
            Some(got) if &got != sha => out.push(StaleGem {
                purl: build.purl.clone(),
                leaf: leaf.clone(),
                installed: None,
                cache_archive: Some(archive),
                in_place: false,
                leftover: false,
            }),
            _ => {}
        }
    }
    out
}

/// One build of a restored gem, as [`stale_after_restore`] judges it by its
/// leaf (`<name>-<version>`, or `<name>-<version>-<platform>` for a
/// precompiled platform gem).
#[derive(Debug, Clone)]
struct Build {
    purl: String,
    /// The upstream archive's sha256; `None` when the registry that would
    /// give it was refused.
    sha256: Option<String>,
}

/// Whether the installed `copy` holds bytes a patch of its gem left there.
/// Its gem has a record in `records`, and either
///
/// - every file the record lists hashes to its `afterHash` (the copy holds
///   the record's patch), or
/// - a source file the record changes is in the copy with content other
///   than its pre-patch content ([`is_patch_content`]).
///
/// So the files need not be the record's own patched ones. The record is
/// the patch that was vendored, and agent mode may have applied an earlier
/// patch of the release before the vendored scan took the gem over: the
/// takeover drops that patch's record and keeps its files (#2587). Either
/// way the copy is not the upstream build, and no record is left that
/// could undo it.
///
/// `false` for a gem with no record.
async fn holds_patch(copy: &InstalledCopy, records: &BTreeMap<String, PatchRecord>) -> bool {
    use socket_patch_core::patch::apply::verify_file_content;

    let Some(record) = records.get(&copy.purl) else {
        return false;
    };
    if socket_patch_core::vex::verify::judge_installed_record(&copy.dir, record)
        .await
        .patched
    {
        return true;
    }
    for (name, info) in &record.files {
        if is_patch_content(
            name,
            info,
            &verify_file_content(&copy.dir, name, info).await,
        ) {
            return true;
        }
    }
    false
}

/// Whether `verified` (what [`verify_file_content`] found of the record
/// file `name`, `info`, in an installed gem) is a file that is there and
/// is not in its pre-patch state: it hashes to something other than its
/// `beforeHash`, or the patch adds it.
///
/// Three kinds of file say nothing:
///
/// - one that is missing or cannot be read (a precompiled platform gem
///   ships no source for its extension);
/// - one whose entry has the same content before and after (it fixes the
///   permissions alone, or changes nothing), which is the upstream content;
/// - compiled code (a shared library, a jar, a class file). The record is
///   kept by gem, not by build, and a record written for one precompiled
///   build lists that build's binaries: another build's copy holds other
///   bytes at the same path without ever having been patched.
///
/// [`verify_file_content`]: socket_patch_core::patch::apply::verify_file_content
fn is_patch_content(
    name: &str,
    info: &socket_patch_core::manifest::schema::PatchFileInfo,
    verified: &socket_patch_core::patch::apply::VerifyResult,
) -> bool {
    use socket_patch_core::patch::apply::VerifyStatus;

    // An entry with one hash on both sides changes no byte, with a `mode`
    // (permissions alone) or without one.
    let same_content = info.before_hash == info.after_hash;
    if same_content || socket_patch_core::patch::gem_ext::is_compiled_code(name) {
        return false;
    }
    // `Ready` is the pre-patch content, or a file the patch adds that is
    // missing or there with other content.
    let pre_patch = verified.status == VerifyStatus::Ready && !info.before_hash.is_empty();
    verified.current_hash.is_some() && !pre_patch
}

/// What an unwind's refresh did, for [`crate::commands::hosted_unwind`]
/// and the vendored unwind ([`crate::commands::vendored_backend`]).
#[derive(Debug, Default)]
pub(crate) struct RestoreRefresh {
    pub(crate) report: Report,
    /// The archives in Bundler's cache dir that now hold the upstream gem.
    pub(crate) replaced_archives: Vec<PathBuf>,
    /// The gems whose installed copies were refreshed (on a dry run: would
    /// be) with none left on the patched build: nothing of theirs is left
    /// for a reinstall.
    pub(crate) refreshed_installs: BTreeSet<String>,
    /// The upstream sha256 the refresh verified for each build it judged,
    /// by leaf.
    upstream_sha256: BTreeMap<String, String>,
    /// A vendored unwind's gems whose installed copies are all proven to
    /// be the upstream build ([`upstream_installs`]).
    pub(crate) upstream_installs: BTreeSet<String>,
}

/// As a hosted unwind restores the gems of `pins` to their upstream
/// entries: bring their installed copies and cached archives back to the
/// upstream gem, and report what is still the patched build. It runs
/// before the restored files are written (#2500, see
/// `hosted_unwind::refresh_restored_gems`), so `staged`, the restore's
/// staged text, is where the restored lock is read. Only installed copies
/// are reported as still stale here: the restore itself names an archive
/// left in Bundler's cache dir (`upstream_gem_stale_cache`).
///
/// `pins` is the patch uuids each restored gem was pinned to, by purl. An
/// installed copy whose gem home keeps no archive of it (a pruned `cache/`:
/// Bundler 4.1's `prune`, a slim image, `gem cleanup`) is judged by those
/// patches' records, as the hosted scan judges it (#2092): see
/// [`PinJudge`]. `api` is the run's API client, built only if such a copy
/// needs a record.
pub(crate) async fn after_restore(
    common: &GlobalArgs,
    staged: &BTreeMap<String, Option<String>>,
    pins: &BTreeMap<String, Vec<String>>,
    api: &RunApiClient,
) -> RestoreRefresh {
    let judge = PinJudge {
        common,
        api,
        pins,
        fetched: BTreeMap::new(),
        unreachable: false,
    };
    let restored: Vec<String> = pins.keys().cloned().collect();
    refresh_restored(
        common,
        &restored,
        staged,
        &BTreeMap::new(),
        Some(judge),
        Scope::All,
    )
    .await
}

/// The patch record a `/patches/view/<uuid>` response gives for `uuid`;
/// `None` when it has none to judge by (no such patch, another patch's
/// record, or one listing no files).
pub(crate) fn view_record(
    view: Option<socket_patch_core::api::types::PatchResponse>,
    uuid: &str,
) -> Option<PatchRecord> {
    view.map(|view| socket_patch_core::manifest::records::record_from_patch_response(&view).1)
        .filter(|record| record.uuid == uuid && !record.files.is_empty())
}

/// Why a hosted unwind has no patch record to judge an installed copy by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoRecord {
    /// `--offline`: nothing is fetched.
    Offline,
    /// The fetch failed, or was not tried after one the API did not answer.
    Unfetched,
    /// The API answered, with no record of that patch to judge by (a
    /// withdrawn patch, one listing no files).
    NotServed,
}

/// What judges the installed copies a hosted unwind's archive check cannot:
/// those whose gem home keeps no readable `<home>/cache/<leaf>.gem` (#2092),
/// and those of a build nothing gives the upstream sha256 of, so that its
/// archive says nothing (#2230: a gem from another remote, or `--offline`
/// or a registry error, under a lock without `CHECKSUMS`).
/// Nothing else tells such a copy from the patched build the hosted scan
/// may have replaced it with, and no later `bundle install` replaces it.
/// Each is judged on its own files, by the record of a patch its gem was
/// pinned to (`pins`): a copy whose files all hash to a record's
/// `afterHash` values holds that patch.
struct PinJudge<'a> {
    common: &'a GlobalArgs,
    api: &'a RunApiClient,
    pins: &'a BTreeMap<String, Vec<String>>,
    /// The record fetched for each uuid asked for so far, or why there is
    /// none.
    fetched: BTreeMap<String, Result<PatchRecord, NoRecord>>,
    /// A request got no answer from the API (a network error, a timeout):
    /// no other is sent, so an API out of reach costs one timeout, not one
    /// per gem.
    unreachable: bool,
}

impl PinJudge<'_> {
    /// `uuid`'s patch record, fetched at most once.
    async fn record(&mut self, uuid: &str) -> Result<&PatchRecord, NoRecord> {
        use socket_patch_core::api::client::ApiError;
        if !self.fetched.contains_key(uuid) {
            let record = if self.common.offline {
                Err(NoRecord::Offline)
            } else if self.unreachable {
                Err(NoRecord::Unfetched)
            } else {
                let api = self.common.api_client(self.api).await;
                match api.fetch_patch(uuid).await {
                    Ok(view) => view_record(view, uuid).ok_or(NoRecord::NotServed),
                    Err(e) => {
                        self.unreachable = matches!(e, ApiError::Network(_));
                        Err(NoRecord::Unfetched)
                    }
                }
            };
            self.fetched.insert(uuid.to_string(), record);
        }
        match self.fetched.get(uuid) {
            Some(Ok(record)) => Ok(record),
            Some(Err(why)) => Err(*why),
            None => Err(NoRecord::Unfetched),
        }
    }

    /// The installed copies of `builds` (`(purl, leaf)`, the builds the
    /// restored lock names for the pinned gems) that no archive judges:
    /// one with no readable archive in its gem home, and one of a build
    /// that is not in `by_archive` (the leaves the archive check has an
    /// upstream sha256 for, or reports itself). Of those: the copies that
    /// hold a pinned patch (stale), and those nothing
    /// could judge, each with why (the reason completes "could not be
    /// checked against the upstream gem (…)"). A copy is neither when a
    /// record judged it and found files that are not its patch's, and no
    /// other pin of its gem is left unjudged. A run with no such copy
    /// fetches nothing.
    async fn probe(
        &mut self,
        builds: &[(String, String)],
        loaded: &LoadedBuilds,
        by_archive: &BTreeSet<String>,
    ) -> (Vec<StaleGem>, Vec<(StaleGem, String)>) {
        use socket_patch_core::vendor::file_sha256_hex;
        use socket_patch_core::vex::verify::judge_installed_record;

        let (mut stale, mut unjudged) = (Vec::new(), Vec::new());
        for copy in installed_builds(self.common, builds, loaded).await {
            // The same test as `stale_after_restore`'s: an archive it can
            // hash is its to judge the copy by, when it has the upstream
            // sha256 to hold that archive against.
            let archived = file_sha256_hex(&copy.archive).await.is_some();
            if archived && by_archive.contains(&copy.leaf) {
                continue;
            }
            let unjudged_by_archive = if archived {
                "nothing gives the sha256 of its upstream gem"
            } else {
                "its gem home has no archive of it"
            };
            // Why the copy is not known to be free of a pinned patch: a pin
            // with no record, or a record whose files could not be read.
            let (mut patched, mut open) = (false, None);
            for uuid in self.pins.get(&copy.purl).into_iter().flatten() {
                match self.record(uuid).await {
                    Ok(record) => {
                        let judged = judge_installed_record(&copy.dir, record).await;
                        if judged.patched {
                            patched = true;
                            break;
                        }
                        if !judged.stale_evidence {
                            open.get_or_insert(
                                "the files its patch record lists could not be read",
                            );
                        }
                    }
                    Err(why) => {
                        open.get_or_insert(match why {
                            NoRecord::Offline => {
                                "`--offline` is set, so its patch record was not fetched"
                            }
                            NoRecord::Unfetched => "its patch record could not be fetched",
                            NoRecord::NotServed => "the patch API has no record of its patch",
                        });
                    }
                }
            }
            let gem = StaleGem {
                purl: copy.purl,
                leaf: copy.leaf,
                installed: Some((copy.dir, copy.project_local)),
                cache_archive: None,
                in_place: false,
                leftover: false,
            };
            match (patched, open) {
                (true, _) => stale.push(gem),
                (false, Some(why)) => {
                    unjudged.push((gem, format!("{unjudged_by_archive} and {why}")))
                }
                (false, None) => {}
            }
        }
        (stale, unjudged)
    }
}

/// After a wet vendored unwind put the gems `unwound` back on their
/// upstream entries (the lock on disk says so): Bundler loads their
/// installed copies again, and a copy that a hosted scan replaced with the
/// patched build before the gem was vendored is still that build (#2083).
/// So is a copy agent mode patched in place before the gem was vendored:
/// the takeover moved its manifest record into the vendor ledger and kept
/// the patched files, so once the ledger entry is gone nothing else could
/// undo them (#2093). `records` is each unwound gem's ledger record, by
/// purl; a copy that holds a patch's bytes in the record's files
/// ([`holds_patch`]: the record's patch, or an earlier one of the release
/// that it replaced, #2587) is such a copy, whatever archive its gem home
/// holds.
/// Those copies are brought back to the upstream gem exactly as
/// [`after_restore`] does it. An archive in Bundler's cache dir is not
/// touched: the vendored unwind names it (`upstream_gem_stale_cache`).
///
/// Only a gem the lock now resolves from rubygems.org is judged. A gem
/// with no installed copy to judge costs no registry lookup: a vendored
/// unwind then needs no network, as before.
pub(crate) async fn after_vendored_unwind(
    common: &GlobalArgs,
    unwound: &[String],
    records: &BTreeMap<String, PatchRecord>,
    ledger: &BTreeMap<String, PatchRecord>,
) -> RestoreRefresh {
    use socket_patch_core::patch::redirect::upstream::gem_upstream;

    let mut installed: BTreeSet<String> = BTreeSet::new();
    // The builds the restored lock names: a gem vendored from prebuilt
    // platform gems is back on its platform entries, and the copy Bundler
    // loads again is `<name>-<version>-<platform>` (#2174). Reading the
    // lock asks no registry.
    let lock = gem_upstream(&common.cwd, &BTreeMap::new(), true).await;
    let named = project_builds(common, &lock, unwound).await;
    let builds = build_leaves(&named, |_| true);
    let copies = installed_builds(common, &builds, &named.loaded).await;
    for copy in &copies {
        if copy.archive.is_file() || holds_patch(copy, records).await {
            installed.insert(copy.purl.clone());
        }
    }
    let mut refresh = if installed.is_empty() {
        RestoreRefresh::default()
    } else {
        let installed: Vec<String> = installed.into_iter().collect();
        refresh_restored(
            common,
            &installed,
            &BTreeMap::new(),
            records,
            None,
            Scope::Installed,
        )
        .await
    };
    refresh.upstream_installs =
        upstream_installs(unwound, &copies, &refresh.upstream_sha256, ledger).await;
    refresh
        .upstream_installs
        .retain(|purl| !named.uncertain.contains(purl));
    // An uncertain prebuild may be the only installed copy. It never
    // enters the refresh pass, even with shared refresh enabled.
    if !common.dry_run {
        refresh.report.unchecked_prebuilds(&named.uncertain);
    }
    refresh
}

/// The gems of `unwound` whose installed copies are proven to hold no
/// patched byte once the refresh ran (#2214): vendoring never wrote to a
/// gem home, so a gem that was only ever vendored is one of them.
/// `copies` is every installed copy of their builds. A gem is listed when
/// it has an installed copy and each one is proven to be the upstream
/// build twice over: the archive RubyGems installed it from hashes to the
/// build's verified upstream sha256 (`upstream`, by leaf), and every file
/// of the gem's ledger record (`ledger`, by purl) is in its pre-patch
/// state there. Anything short of that keeps the gem out: no copy found
/// (the gem home may be one this run cannot see), no verified sha256, an
/// unreadable archive, no record, a file that is patched, edited or
/// unreadable.
async fn upstream_installs(
    unwound: &[String],
    copies: &[InstalledCopy],
    upstream: &BTreeMap<String, String>,
    ledger: &BTreeMap<String, PatchRecord>,
) -> BTreeSet<String> {
    use socket_patch_core::vendor::file_sha256_hex;

    let mut proven: BTreeMap<&str, bool> = BTreeMap::new();
    for copy in copies {
        let is_upstream = match (upstream.get(&copy.leaf), ledger.get(&copy.purl)) {
            (Some(sha), Some(record)) => {
                file_sha256_hex(&copy.archive).await.as_ref() == Some(sha)
                    && is_unpatched(&copy.dir, record).await
            }
            _ => false,
        };
        *proven.entry(copy.purl.as_str()).or_insert(true) &= is_upstream;
    }
    unwound
        .iter()
        .filter(|purl| proven.get(purl.as_str()) == Some(&true))
        .cloned()
        .collect()
}

/// Whether every file `record` lists is in its pre-patch state in the
/// installed gem `dir`: it hashes to its `beforeHash`, or the patch adds
/// it and it is not there. A record that lists no file proves nothing.
async fn is_unpatched(dir: &Path, record: &PatchRecord) -> bool {
    use socket_patch_core::patch::apply::{verify_file_content, VerifyStatus};

    if record.files.is_empty() {
        return false;
    }
    for (name, info) in &record.files {
        let verified = verify_file_content(dir, name, info).await;
        // `Ready` also covers a file the patch adds that is there with
        // other content (apply overwrites it): only its absence proves
        // the copy never got it.
        let added_but_present = info.before_hash.is_empty() && verified.current_hash.is_some();
        if verified.status != VerifyStatus::Ready || added_but_present {
            return false;
        }
    }
    true
}

/// The builds of each gem of `gems` that are this project's: the ones the
/// restored lock (`upstream`) names. A lock that names none (it could not
/// be read) leaves the ruby-platform gem, the one build an unwind looked
/// at before platform builds were followed.
fn named_builds(
    upstream: &socket_patch_core::patch::redirect::upstream::GemUpstream,
    gems: &[String],
) -> BTreeMap<String, Vec<GemBuild>> {
    let mut named = BTreeMap::new();
    for (purl, builds) in gems.iter().zip(upstream.builds(gems)) {
        let builds = if builds.is_empty() {
            GemBuild::ruby(purl).into_iter().collect()
        } else {
            builds
        };
        named.insert(purl.clone(), builds);
    }
    named
}

/// [`named_builds`], and for a gem the restored lock names as the
/// ruby-platform gem alone, the precompiled platform builds Bundler loads
/// of it as well ([`held_platform_builds`]): the copy Bundler installed
/// for that entry is one of those.
async fn project_builds(
    common: &GlobalArgs,
    upstream: &socket_patch_core::patch::redirect::upstream::GemUpstream,
    gems: &[String],
) -> ProjectBuilds {
    use socket_patch_core::crawlers::types::CrawlerOptions;
    use socket_patch_core::crawlers::RubyCrawler;

    let mut named = ProjectBuilds {
        by_purl: named_builds(upstream, gems),
        ..Default::default()
    };
    let alone: Vec<String> = gems
        .iter()
        .zip(upstream.builds(gems))
        .filter(|(_, builds)| ruby_gem_alone(builds))
        .map(|(purl, _)| purl.clone())
        .collect();
    if alone.is_empty() {
        return named;
    }
    let options = CrawlerOptions {
        cwd: common.cwd.clone(),
        global: common.global,
        global_prefix: common.global_prefix.clone(),
    };
    let homes = RubyCrawler::new().bundler_install_homes(&options).await;
    let held = held_platform_builds(&common.cwd, &homes, &alone).await;
    for (purl, mut held) in alone.iter().zip(held) {
        if held.builds.is_empty() {
            continue;
        }
        if held.uncertain.is_some() {
            named.uncertain.insert(purl.clone());
            continue;
        }
        if let Some(builds) = named.by_purl.get_mut(purl) {
            // Discover copies by their installed names. Query upstream by
            // their archives' names, including a GNU suffix RubyGems lost.
            for archive in held.loaded.values() {
                if archive.platform.is_some() && !held.builds.contains(archive) {
                    held.builds.push(archive.clone());
                }
            }
            named.loaded.insert(purl.clone(), held.loaded);
            named
                .unnamed
                .extend(held.builds.iter().map(|build| build.leaf.clone()));
            builds.extend(held.builds);
        }
    }
    named
}

async fn refresh_restored(
    common: &GlobalArgs,
    restored: &[String],
    staged: &BTreeMap<String, Option<String>>,
    records: &BTreeMap<String, PatchRecord>,
    mut pin_judge: Option<PinJudge<'_>>,
    scope: Scope,
) -> RestoreRefresh {
    use socket_patch_core::patch::redirect::upstream::{gem_upstream, UpstreamArchive};
    use socket_patch_core::vendor::registry_fetch::SecureRegistryClient;

    let policy = Policy::of(common);
    let direction = Direction::Upstream;
    // By leaf: a gem locked as precompiled platform builds is installed
    // and cached as `<name>-<version>-<platform>`, and each build has its
    // own upstream archive.
    let mut shas: BTreeMap<String, Build> = BTreeMap::new();
    // Installed leaf to registry leaf and download URL.
    let mut downloads = BTreeMap::new();
    // The builds whose upstream sha256 the registry is not asked for, each
    // with why: their installed copies are reported, not passed over.
    let mut unverified: BTreeMap<String, (String, String)> = BTreeMap::new();
    // The records an installed copy is judged by as well: those of the
    // gems the lock resolves from rubygems.org, which are back on their
    // upstream entries. A copy holding its record's patch is stale even
    // when nothing proves the upstream sha256 (`--offline` or a registry
    // error, under a lock without `CHECKSUMS`): it is then reported, not
    // refreshed.
    let mut judged: BTreeMap<String, PatchRecord> = BTreeMap::new();
    // The gems a hosted unwind's [`PinJudge`] covers. Each is back on its
    // upstream entry, whatever remote that is and whether or not anything
    // proves the upstream sha256: the restore that ran says so.
    let mut pinned: Vec<String> = Vec::new();
    let gems: Vec<String> = restored
        .iter()
        .filter(|p| Ecosystem::from_purl(p) == Some(Ecosystem::Gem))
        .cloned()
        .collect();
    // The restored lock, read once, and one registry client for every
    // lookup below.
    let upstream = gem_upstream(&common.cwd, staged, common.offline).await;
    let named = project_builds(common, &upstream, &gems).await;
    // Vendored unwind reports its entire set in after_vendored_unwind.
    let report_uncertain = scope == Scope::All && !policy.dry_run && !named.uncertain.is_empty();
    // A lock names a platform build for every platform the project
    // supports, and this machine holds one of them: only a platform build
    // that is installed in a gem home Bundler uses or (in [`Scope::All`])
    // archived in Bundler's cache dir costs a lookup of its upstream
    // archive. One crawl of the gem homes and one look at the cache dir
    // answer for every gem; a run with no platform build does neither.
    let platform_builds: Vec<(String, String)> = named
        .by_purl
        .iter()
        .flat_map(|(purl, builds)| {
            builds
                .iter()
                .filter(|build| build.platform.is_some())
                .map(move |build| (purl.clone(), build.leaf.clone()))
        })
        .collect();
    let mut held: BTreeSet<String> = installed_builds(common, &platform_builds, &named.loaded)
        .await
        .into_iter()
        .map(|copy| copy.leaf)
        .collect();
    if scope == Scope::All && !platform_builds.is_empty() {
        let app_cache =
            socket_patch_core::crawlers::ruby_crawler::bundler_app_cache_dir(&common.cwd).await;
        for (_, leaf) in &platform_builds {
            if !named.unnamed.contains(leaf) && app_cache.join(format!("{leaf}.gem")).is_file() {
                held.insert(leaf.clone());
            }
        }
    }
    for purl in &gems {
        for build in named.by_purl.get(purl).into_iter().flatten() {
            if build.platform.is_some() && !held.contains(&build.leaf) {
                continue;
            }
            match upstream.archive_for_install(purl, build).await {
                Some((leaf, UpstreamArchive::Known { sha256, url })) => {
                    // A vendored revert does not prove where the lock
                    // resolves the gem from: an entry vendored over hosted
                    // wiring before v5 reverts to its hosted pin, whose
                    // `CHECKSUMS` sha256 is the patched gem's (the hosted
                    // unwind restores that pin next, and refreshes then).
                    // Only a gem the lock resolves from rubygems.org is
                    // known to be back on its upstream entry.
                    if scope == Scope::Installed && url.is_none() {
                        continue;
                    }
                    let known = Build {
                        purl: purl.clone(),
                        sha256: Some(sha256),
                    };
                    shas.insert(build.leaf.clone(), known);
                    downloads.insert(build.leaf.clone(), (leaf, url));
                    if let Some(record) = records.get(purl) {
                        judged.insert(purl.clone(), record.clone());
                    }
                    if pin_judge.is_some() && !pinned.contains(purl) {
                        pinned.push(purl.clone());
                    }
                }
                // (Only a gem the lock resolves from rubygems.org comes
                // back unverified, so the vendored unwind's rule holds for
                // it too.)
                Some((_, UpstreamArchive::Unverified(why))) => {
                    unverified.insert(build.leaf.clone(), (purl.clone(), why));
                }
                None => {
                    if let Some(record) = records.get(purl) {
                        if upstream.resolves_from_rubygems(purl, build) {
                            judged.insert(purl.clone(), record.clone());
                        }
                    }
                    if pin_judge.is_some() && !pinned.contains(purl) {
                        pinned.push(purl.clone());
                    }
                }
            }
        }
    }
    if !report_uncertain
        && shas.is_empty()
        && unverified.is_empty()
        && judged.is_empty()
        && pinned.is_empty()
    {
        return RestoreRefresh::default();
    }
    // A hosted unwind's copies that no archive judges (none in the gem
    // home, #2092; or no upstream sha256 to hold it against, #2230): stale
    // when they hold a pinned patch, reported when no record says.
    let pinned_builds = build_leaves(&named, |purl| pinned.iter().any(|p| p == purl));
    let by_archive: BTreeSet<String> = shas.keys().chain(unverified.keys()).cloned().collect();
    let (pin_stale, no_record) = match &mut pin_judge {
        Some(judge) => {
            judge
                .probe(&pinned_builds, &named.loaded, &by_archive)
                .await
        }
        None => Default::default(),
    };
    let pin_stale_any = !pin_stale.is_empty();
    let mut stale = stale_after_restore(common, &named, &shas, &judged, scope).await;
    stale.extend(pin_stale);
    let unjudged = unverified
        .iter()
        .map(|(leaf, (purl, _))| {
            let build = Build {
                purl: purl.clone(),
                sha256: None,
            };
            (leaf.clone(), build)
        })
        .collect();
    let unchecked = stale_after_restore(
        common,
        &named,
        &unjudged,
        &BTreeMap::new(),
        Scope::Installed,
    )
    .await;
    let upstream_sha256: BTreeMap<String, String> = shas
        .iter()
        .filter_map(|(leaf, build)| Some((leaf.clone(), build.sha256.clone()?)))
        .collect();
    let mut cache_checks = BTreeMap::new();
    for leaf in &named.unnamed {
        if let (Some(build), Some((listed, _))) = (shas.get(leaf), downloads.get(leaf)) {
            cache_checks.insert(leaf.as_str(), build);
            cache_checks.insert(listed.as_str(), build);
        }
    }
    // Bundler can cache an inferred build under its installed name.
    for (dir, archive) in named.loaded.values().flatten() {
        if let (Some(leaf), Some(build)) = (
            dir.file_name().and_then(|s| s.to_str()),
            shas.get(&archive.leaf),
        ) {
            if leaf != archive.leaf {
                cache_checks.entry(leaf).or_insert(build);
            }
        }
    }
    if !report_uncertain
        && cache_checks.is_empty()
        && stale.is_empty()
        && unchecked.is_empty()
        && no_record.is_empty()
    {
        return RestoreRefresh {
            upstream_sha256,
            ..RestoreRefresh::default()
        };
    }
    let wanted = |gem: &StaleGem| {
        let (leaf, url) = downloads.get(&gem.leaf)?;
        Some(Wanted {
            leaf: leaf.clone(),
            kind: direction.wanted(),
            sha256: BTreeSet::from([shas.get(&gem.leaf)?.sha256.clone()?]),
            urls: url.iter().cloned().collect(),
            on_disk: Vec::new(),
        })
    };
    // One client for the run's downloads, when there is something to
    // download.
    let registry = (!common.offline && !stale.is_empty()).then(SecureRegistryClient::new);
    let source = match &registry {
        Some(registry) => Source::Registry(registry),
        None => Source::DiskOnly,
    };
    let mut pass = attempt(&stale, wanted, &source, &policy, direction).await;
    let still = if pass.changed(&policy) {
        let mut still = stale_after_restore(common, &named, &shas, &judged, scope).await;
        // (A copy no record judged is not one the pass could change.)
        if let Some(judge) = pin_judge.as_mut().filter(|_| pin_stale_any) {
            still.extend(
                judge
                    .probe(&pinned_builds, &named.loaded, &by_archive)
                    .await
                    .0,
            );
        }
        still
    } else {
        stale
    };
    let mut installed: Vec<StaleGem> = still
        .into_iter()
        .filter(|gem| gem.installed.is_some())
        .collect();
    for gem in unchecked {
        if let (Some(_), Some((_, why))) = (&gem.installed, unverified.get(&gem.leaf)) {
            pass.left
                .insert(refresh_path(&gem), Why::Unverified(why.to_string()));
            installed.push(gem);
        }
    }
    for (gem, why) in no_record {
        if let Some((dir, _)) = &gem.installed {
            pass.left.insert(dir.clone(), Why::Unverified(why));
            installed.push(gem);
        }
    }
    let mut report = report(direction, &installed, &pass, &policy);
    report.unlisted_cache(common, cache_checks).await;
    if report_uncertain {
        report.unchecked_prebuilds(&named.uncertain);
    }
    RestoreRefresh {
        refreshed_installs: pass.fully_refreshed_installs(&installed, &named.uncertain),
        upstream_sha256,
        upstream_installs: BTreeSet::new(),
        report,
        replaced_archives: if policy.dry_run {
            Vec::new()
        } else {
            pass.replaced_archives().map(Path::to_path_buf).collect()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2950: which installed copies of a gem make an archive left
    /// without a gem dir one Bundler installs nothing from.
    #[test]
    fn an_installed_copy_hides_a_leftover_archive_only_when_bundler_uses_it() {
        let purl = "pkg:gem/nokogiri@1.18.10";
        let held = |leaves: &[&str]| -> BTreeSet<String> {
            leaves.iter().map(|leaf| leaf.to_string()).collect()
        };
        let linux = "nokogiri-1.18.10-x86_64-linux-gnu";
        // The same build, under either Linux spelling.
        assert!(hides_leftover(&held(&[linux]), purl, linux));
        assert!(hides_leftover(
            &held(&["nokogiri-1.18.10-x86_64-linux"]),
            purl,
            linux
        ));
        assert!(hides_leftover(
            &held(&["nokogiri-1.18.10"]),
            purl,
            "nokogiri-1.18.10"
        ));
        // The platform build this machine loads hides another build's.
        assert!(hides_leftover(
            &held(&[linux]),
            purl,
            "nokogiri-1.18.10-arm64-darwin"
        ));
        assert!(hides_leftover(&held(&[linux]), purl, "nokogiri-1.18.10"));
        // A ruby-platform copy does not stand in for a platform build.
        assert!(!hides_leftover(&held(&["nokogiri-1.18.10"]), purl, linux));
        assert!(!hides_leftover(&held(&[]), purl, linux));
    }

    #[test]
    fn refreshing_one_build_does_not_clear_reinstall_advice_for_unchecked_prebuilds() {
        let purl = "pkg:gem/rack@1.0.0".to_string();
        let pass = Attempt {
            refreshed: vec![(purl.clone(), Target::Installed("gems/rack-1.0.0".into()))],
            ..Default::default()
        };
        let prebuild = StaleGem {
            purl: purl.clone(),
            leaf: "rack-1.0.0-java".into(),
            installed: Some(("gems/rack-1.0.0-java".into(), true)),
            cache_archive: None,
            in_place: false,
            leftover: false,
        };
        assert!(pass
            .fully_refreshed_installs(&[], &BTreeSet::new())
            .contains(&purl));
        assert!(pass
            .fully_refreshed_installs(&[prebuild], &BTreeSet::new())
            .is_empty());
        assert!(pass
            .fully_refreshed_installs(&[], &BTreeSet::from([purl]))
            .is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rollback_limits_inferred_prebuilds_to_active_copies_in_each_home() {
        use socket_patch_core::patch::redirect::upstream::gem_upstream;
        let _env = crate::test_env::EnvGuard::many([
            ("BUNDLE_IGNORE_CONFIG", Some("1")),
            ("BUNDLE_FORCE_RUBY_PLATFORM", None),
            ("BUNDLE_GEMFILE", None),
            ("BUNDLE_LOCKFILE", None),
            ("BUNDLE_PATH", None),
            ("BUNDLE_CACHE_PATH", None),
        ]);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let common = GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            ..Default::default()
        };
        let purl = "pkg:gem/rack@1.0.0";
        let leaf = "rack-1.0.0-x86_64-linux";
        std::fs::write(
            root.join("Gemfile"),
            "source 'https://rubygems.org'\ngem 'rack'\n",
        )
        .unwrap();
        std::fs::write(root.join("Gemfile.lock"), "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n").unwrap();
        let active = root.join("vendor/bundle/ruby/3.3.0");
        let other = root.join("vendor/bundle/ruby/3.4.0");
        let install = |home: &Path, name: &str, registered: bool| {
            let dir = home.join("gems").join(name);
            for path in [
                dir.join("lib"),
                home.join("cache"),
                home.join("specifications"),
            ] {
                std::fs::create_dir_all(path).unwrap();
            }
            std::fs::write(dir.join("lib/rack.rb"), b"patched").unwrap();
            std::fs::write(home.join(format!("cache/{name}.gem")), b"patched").unwrap();
            if registered {
                std::fs::write(
                    home.join(format!("specifications/{name}.gemspec")),
                    b"Gem::Specification.new {}",
                )
                .unwrap();
            }
        };
        install(&active, leaf, true);
        install(&other, "rack-1.0.0", true);
        install(&other, leaf, false);
        let archive = root.join(format!("vendor/cache/{leaf}.gem"));
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(&archive, b"project archive").unwrap();
        let lock = gem_upstream(root, &BTreeMap::new(), true).await;
        let mut named = project_builds(&common, &lock, &[purl.to_string()]).await;
        assert!(named.unnamed.contains(leaf));
        let builds = BTreeMap::from([(
            leaf.to_string(),
            Build {
                purl: purl.to_string(),
                sha256: Some("0".repeat(64)),
            },
        )]);
        let stale =
            stale_after_restore(&common, &named, &builds, &BTreeMap::new(), Scope::All).await;
        assert_eq!(stale.len(), 1);
        assert_eq!(
            stale[0].installed.as_ref().unwrap().0,
            active.join("gems").join(leaf)
        );
        assert!(stale[0].cache_archive.is_none());
        // The same archive is eligible if the lock names the build.
        named.unnamed.clear();
        let stale =
            stale_after_restore(&common, &named, &builds, &BTreeMap::new(), Scope::All).await;
        assert!(stale
            .iter()
            .any(|gem| gem.cache_archive.as_ref() == Some(&archive)));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn unlisted_cache_warnings_identify_the_unwound_gem_for_each_spelling() {
        let _env = crate::test_env::EnvGuard::many([
            ("BUNDLE_IGNORE_CONFIG", Some("1")),
            ("BUNDLE_CACHE_PATH", None),
        ]);
        let tmp = tempfile::tempdir().unwrap();
        let common = GlobalArgs {
            cwd: tmp.path().to_path_buf(),
            offline: true,
            json: true,
            ..Default::default()
        };
        let purl = "pkg:gem/rack@1.0.0";
        let cache = common.cwd.join("vendor/cache");
        std::fs::create_dir_all(&cache).unwrap();
        let build = Build {
            purl: purl.to_string(),
            sha256: Some("0".repeat(64)),
        };
        let mut checks = BTreeMap::new();
        for leaf in ["rack-1.0.0-x86_64-linux", "rack-1.0.0-x86_64-linux-gnu"] {
            std::fs::write(cache.join(format!("{leaf}.gem")), b"patched").unwrap();
            checks.insert(leaf, &build);
        }
        for json in [false, true] {
            let mut report = Report::default();
            report.unlisted_cache(&common, checks.clone()).await;
            assert!(
                report.summary.is_none(),
                "a cache alone is not a stale install"
            );
            let warnings = report.into_unwind_warnings(json);
            assert_eq!(warnings.len(), 2);
            for (code, detail) in warnings {
                assert_eq!(code, "upstream_gem_stale_cache");
                assert!(detail.starts_with(&format!("{purl}: ")), "{detail}");
            }
        }

        // A genuine install warning still gets its own human summary.
        let mut report = Report::default();
        report.unchecked_prebuilds(&BTreeSet::from([purl.to_string()]));
        report.unlisted_cache(&common, checks).await;
        let warnings = report.into_unwind_warnings(false);
        assert_eq!(warnings.len(), 3);
        let installs: Vec<_> = warnings
            .iter()
            .filter(|(code, _)| *code == "upstream_gem_stale_install")
            .collect();
        assert_eq!(installs.len(), 1);
        assert!(!installs[0].1.contains("bundle cache"));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn vendored_unwind_reports_an_uncertain_prebuild_even_without_a_ruby_install() {
        let _env = crate::test_env::EnvGuard::many([
            ("BUNDLE_IGNORE_CONFIG", Some("1")),
            ("BUNDLE_FORCE_RUBY_PLATFORM", None),
            ("BUNDLE_GEMFILE", None),
            ("BUNDLE_LOCKFILE", None),
            ("BUNDLE_PATH", None),
        ]);
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let common = GlobalArgs {
            cwd: root.to_path_buf(),
            offline: true,
            gem_refresh_shared: true,
            ..Default::default()
        };
        let purl = "pkg:gem/rack@1.0.0";
        std::fs::write(root.join("Gemfile"), "gem 'rack', **opts").unwrap();
        std::fs::write(
            root.join("Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (1.0.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
        )
        .unwrap();
        let home = root.join("vendor/bundle/ruby/3.3.0");
        let leaf = "rack-1.0.0-x86_64-linux";
        let lib = home.join("gems").join(leaf).join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("rack.rb"), b"patched").unwrap();
        std::fs::create_dir_all(home.join("specifications")).unwrap();
        std::fs::write(home.join(format!("specifications/{leaf}.gemspec")), b"").unwrap();
        let result =
            after_vendored_unwind(&common, &[purl.into()], &BTreeMap::new(), &BTreeMap::new())
                .await;
        assert!(result.refreshed_installs.is_empty());
        assert!(result.upstream_installs.is_empty());
        let [(code, detail)] = result.report.warnings.as_slice() else {
            panic!("{:?}", result.report);
        };
        assert_eq!(*code, "upstream_gem_stale_install");
        assert!(
            detail.contains(purl) && detail.contains("prebuild"),
            "{detail}"
        );
        assert!(!detail.contains("remove"), "{detail}");
        assert!(result.report.summary.unwrap().paragraph().contains("rack"));
        assert_eq!(std::fs::read(lib.join("rack.rb")).unwrap(), b"patched");
    }

    /// #2214: what proves an installed gem never got its patch. Each record
    /// file is at its `beforeHash`, or the patch adds it and it is absent.
    #[tokio::test]
    async fn is_unpatched_needs_every_record_file_in_its_pre_patch_state() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;
        use socket_patch_core::manifest::schema::PatchFileInfo;

        let record = |files: &[(&str, &[u8], &[u8])]| PatchRecord {
            uuid: "u".into(),
            exported_at: String::new(),
            files: files
                .iter()
                .map(|(name, before, after)| {
                    let info = PatchFileInfo {
                        before_hash: if before.is_empty() {
                            String::new()
                        } else {
                            hash(before)
                        },
                        after_hash: hash(after),
                        mode: None,
                    };
                    (name.to_string(), info)
                })
                .collect(),
            vulnerabilities: Default::default(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("a.rb"), b"before").unwrap();
        let changed = record(&[("a.rb", b"before", b"after")]);
        let with_added = record(&[("a.rb", b"before", b"after"), ("new.rb", b"", b"added")]);

        assert!(is_unpatched(dir, &changed).await);
        assert!(
            is_unpatched(dir, &with_added).await,
            "the added file is absent"
        );
        assert!(!is_unpatched(dir, &record(&[])).await, "no file, no proof");

        // The added file is there, with the patch's content or any other.
        for leftover in [&b"added"[..], b"something else"] {
            std::fs::write(dir.join("new.rb"), leftover).unwrap();
            assert!(!is_unpatched(dir, &with_added).await, "{leftover:?}");
        }
        std::fs::remove_file(dir.join("new.rb")).unwrap();

        // The changed file is patched, edited or gone.
        for content in [&b"after"[..], b"edited"] {
            std::fs::write(dir.join("a.rb"), content).unwrap();
            assert!(!is_unpatched(dir, &changed).await, "{content:?}");
        }
        std::fs::remove_file(dir.join("a.rb")).unwrap();
        assert!(!is_unpatched(dir, &changed).await, "a missing file");
    }

    /// #2587: what marks an installed gem as holding a patch's bytes. A
    /// file the record lists is there and is not in its pre-patch state,
    /// whether or not its content is the record's own.
    #[tokio::test]
    async fn holds_patch_is_any_record_file_out_of_its_pre_patch_state() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as hash;
        use socket_patch_core::manifest::schema::PatchFileInfo;

        let info = |before: &[u8], after: &[u8]| PatchFileInfo {
            before_hash: if before.is_empty() {
                String::new()
            } else {
                hash(before)
            },
            after_hash: hash(after),
            mode: None,
        };
        let purl = "pkg:gem/rack@3.1.24";
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rack-3.1.24");
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        let copy = InstalledCopy {
            purl: purl.to_string(),
            leaf: "rack-3.1.24".to_string(),
            dir: dir.clone(),
            project_local: true,
            archive: tmp.path().join("cache").join("rack-3.1.24.gem"),
        };
        let record = PatchRecord {
            uuid: "u".into(),
            exported_at: String::new(),
            files: [
                ("lib/rack.rb".to_string(), info(b"before", b"after")),
                ("ext/rack.c".to_string(), info(b"source", b"patched source")),
                ("lib/new.rb".to_string(), info(b"", b"added")),
            ]
            .into(),
            vulnerabilities: Default::default(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        let records = BTreeMap::from([(purl.to_string(), record)]);
        let lib = dir.join("lib").join("rack.rb");

        // The upstream build: the changed file at its pre-patch content,
        // the added file absent, and a file this build does not ship.
        std::fs::write(&lib, b"before").unwrap();
        assert!(!holds_patch(&copy, &records).await, "upstream");
        assert!(
            !holds_patch(&copy, &BTreeMap::new()).await,
            "a gem with no record is not judged"
        );

        // The record's patch, an earlier patch of the release, an edit.
        for content in [&b"after"[..], b"an earlier patch", b"edited"] {
            std::fs::write(&lib, content).unwrap();
            assert!(holds_patch(&copy, &records).await, "{content:?}");
        }

        // A file the patch adds, with its content or any other.
        std::fs::write(&lib, b"before").unwrap();
        for content in [&b"added"[..], b"an earlier patch's"] {
            std::fs::write(dir.join("lib").join("new.rb"), content).unwrap();
            assert!(holds_patch(&copy, &records).await, "{content:?}");
        }
        std::fs::remove_file(dir.join("lib").join("new.rb")).unwrap();

        // A changed file that is gone says nothing.
        std::fs::remove_file(&lib).unwrap();
        assert!(!holds_patch(&copy, &records).await, "a missing file");

        // Nor does an entry for the permissions alone, whose file has the
        // upstream content, or another build's binary: a record of the
        // `x86_64-linux` gem judged on the `aarch64-linux` copy.
        std::fs::write(&lib, b"before").unwrap();
        std::fs::write(dir.join("lib").join("rack.so"), b"aarch64 code").unwrap();
        std::fs::write(dir.join("lib").join("tool"), b"script").unwrap();
        std::fs::write(dir.join("lib").join("same"), b"same").unwrap();
        let mut mode_only = info(b"script", b"script");
        mode_only.mode = Some(serde_json::from_str("\"0755\"").unwrap());
        assert!(mode_only.is_permissions_only(), "fixture");
        let platform = PatchRecord {
            files: [
                ("lib/rack.rb".to_string(), info(b"before", b"after")),
                (
                    "lib/rack.so".to_string(),
                    info(b"x86_64 code", b"patched x86_64 code"),
                ),
                ("lib/tool".to_string(), mode_only),
                // The same content on both sides, with no `mode`.
                ("lib/same".to_string(), info(b"same", b"same")),
            ]
            .into(),
            ..records[purl].clone()
        };
        let mut records = BTreeMap::from([(purl.to_string(), platform)]);
        assert!(
            !holds_patch(&copy, &records).await,
            "an upstream copy of another build"
        );
        std::fs::write(&lib, b"an earlier patch").unwrap();
        assert!(holds_patch(&copy, &records).await, "its Ruby file");

        // A copy that holds every file of the record's patch is the old
        // rule, binaries included.
        records.get_mut(purl).unwrap().files.remove("lib/tool");
        records.get_mut(purl).unwrap().files.remove("lib/same");
        std::fs::write(&lib, b"after").unwrap();
        std::fs::write(dir.join("lib").join("rack.so"), b"patched x86_64 code").unwrap();
        assert!(holds_patch(&copy, &records).await, "the record's patch");
    }

    fn policy(root: &Path, enabled: bool, shared: bool, dry_run: bool) -> Policy {
        Policy {
            enabled,
            shared,
            dry_run,
            root: root.to_path_buf(),
            ruby: RubyEnv {
                cwd: root.to_path_buf(),
                rebuild: true,
                offline: true,
                progress: None,
            },
        }
    }

    /// `<home>/gems/<name>-1.0.0` created on disk with its
    /// `specifications` entry, as a stale gem.
    fn installed(name: &str, home: &Path, project_local: bool) -> StaleGem {
        let dir = home.join("gems").join(format!("{name}-1.0.0"));
        std::fs::create_dir_all(&dir).unwrap();
        let specs = home.join("specifications");
        std::fs::create_dir_all(&specs).unwrap();
        std::fs::write(specs.join(format!("{name}-1.0.0.gemspec")), "").unwrap();
        StaleGem {
            purl: format!("pkg:gem/{name}@1.0.0"),
            leaf: format!("{name}-1.0.0"),
            installed: Some((dir, project_local)),
            cache_archive: None,
            in_place: false,
            leftover: false,
        }
    }

    /// An archive that verifies nowhere: an attempt that tries it fails.
    fn unobtainable(gem: &StaleGem) -> Option<Wanted> {
        Some(Wanted {
            leaf: gem.leaf.clone(),
            kind: "patched",
            sha256: BTreeSet::from(["0".repeat(64)]),
            urls: Vec::new(),
            on_disk: Vec::new(),
        })
    }

    async fn pass(gems: &[StaleGem], policy: &Policy) -> Attempt {
        attempt(
            gems,
            unobtainable,
            &Source::DiskOnly,
            policy,
            Direction::Patched,
        )
        .await
    }

    /// Four gems in a shared home are one warning: the home, the gems, why
    /// in a sentence, and the remedy as a command.
    #[tokio::test]
    async fn shared_home_gems_are_one_short_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let (proj, home) = (tmp.path().join("proj"), tmp.path().join("gemhome"));
        std::fs::create_dir_all(&proj).unwrap();
        let stale: Vec<StaleGem> = ["rack", "rexml", "addressable", "jmespath"]
            .iter()
            .map(|name| installed(name, &home, false))
            .collect();
        let policy = policy(&proj, true, false, false);
        let pass = pass(&stale, &policy).await;
        assert!(pass.refreshed.is_empty(), "a shared home is never tried");
        let out = report(Direction::Patched, &stale, &pass, &policy);
        assert_eq!(out.warnings.len(), 4, "one --json warning per gem");
        assert!(out
            .warnings
            .iter()
            .all(|(code, detail)| *code == "redirect_gem_stale_install"
                && detail.contains("--gem-refresh-shared")
                && detail.contains(LOCAL_PATH_REMEDY)));
        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "4 gems are still unpatched on disk after the switch to hosted patches"
        );
        assert_eq!(
            summary.bullets,
            vec![
                format!(
                    "Shared gem home {} (left alone, other projects may load it): addressable \
                     1.0.0, jmespath 1.0.0, rack 1.0.0, rexml 1.0.0.",
                    home.display()
                ),
                "`bundle install` reuses an installed gem instead of fetching the patched one. \
                 To install them for this project only, run `bundle config set --local path \
                 vendor/bundle && bundle install`, or re-run with `--gem-refresh-shared` to \
                 replace the shared copies."
                    .to_string(),
            ]
        );
        let fixed = summary.paragraph().len() - home.display().to_string().len();
        assert!(fixed < 480, "the whole warning stays short: {fixed}");
    }

    /// #2086: an unwind leaves nothing for a second run to unwind, so the
    /// warning about a shared gem home names no re-run with
    /// `--gem-refresh-shared`. It names what works once the wiring is
    /// gone: the project-local path, or the files to remove before
    /// `bundle install` fetches the upstream gem into the shared home.
    #[tokio::test]
    async fn an_unwind_names_no_rerun_for_a_shared_home() {
        let tmp = tempfile::tempdir().unwrap();
        let (proj, home) = (tmp.path().join("proj"), tmp.path().join("gemhome"));
        std::fs::create_dir_all(&proj).unwrap();
        let stale = vec![
            installed("rack", &home, false),
            installed("rexml", &home, false),
        ];
        let policy = policy(&proj, true, false, false);
        let pass = attempt(
            &stale,
            unobtainable,
            &Source::DiskOnly,
            &policy,
            Direction::Upstream,
        )
        .await;
        assert!(pass.refreshed.is_empty(), "a shared home is never tried");
        let out = report(Direction::Upstream, &stale, &pass, &policy);
        let file = |dir: &str, name: &str| home.join(dir).join(name).display().to_string();

        assert_eq!(out.warnings.len(), 2, "one --json warning per gem");
        for ((code, detail), name) in out.warnings.iter().zip(["rack", "rexml"]) {
            assert_eq!(*code, "upstream_gem_stale_install");
            assert!(
                !detail.contains("--gem-refresh-shared")
                    && !detail.to_lowercase().contains("re-run"),
                "a second unwind has nothing to unwind: {detail}"
            );
            for needle in [
                "the shared gem home still holds its patched install",
                LOCAL_PATH_REMEDY,
                &file("specifications", &format!("{name}-1.0.0.gemspec")),
                &file("cache", &format!("{name}-1.0.0.gem")),
                "and run `bundle install`",
            ] {
                assert!(detail.contains(needle), "missing {needle:?}: {detail}");
            }
        }

        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "2 gems still hold the patched build on disk after the switch back to the upstream \
             registry"
        );
        assert_eq!(
            summary.bullets,
            vec![
                format!(
                    "Shared gem home {} (left alone, other projects may load it): rack 1.0.0, \
                     rexml 1.0.0.",
                    home.display()
                ),
                format!(
                    "`bundle install` reuses an installed gem instead of fetching the upstream \
                     one. To install them for this project only, run `bundle config set --local \
                     path vendor/bundle && bundle install`. To replace the shared copies, run \
                     `rm -f {} {} {} {} && bundle install`; another project that still pins \
                     the hosted patch of them then loads the upstream code, which \
                     `socket-patch scan` reports there.",
                    shell_word(&home.join("specifications").join("rack-1.0.0.gemspec")),
                    shell_word(&home.join("cache").join("rack-1.0.0.gem")),
                    shell_word(&home.join("specifications").join("rexml-1.0.0.gemspec")),
                    shell_word(&home.join("cache").join("rexml-1.0.0.gem")),
                ),
            ]
        );
    }

    /// A path in the `rm -f` remedy is one shell word: a gem home under a
    /// directory with a space or a quote in its name is quoted, so the
    /// command removes the files it names.
    #[tokio::test]
    async fn the_rm_remedy_quotes_a_path_the_shell_would_split() {
        assert_eq!(
            shell_word(Path::new("/opt/gems/rack-1.0.0.gem")),
            "/opt/gems/rack-1.0.0.gem"
        );
        assert_eq!(
            shell_word(Path::new("/Users/Jane Doe/.gem")),
            "'/Users/Jane Doe/.gem'"
        );
        assert_eq!(
            shell_word(Path::new("/tmp/it's/$HOME")),
            r"'/tmp/it'\''s/$HOME'"
        );

        let tmp = tempfile::tempdir().unwrap();
        let (proj, home) = (tmp.path().join("proj"), tmp.path().join("Jane Doe/gemhome"));
        std::fs::create_dir_all(&proj).unwrap();
        let file = |dir: &str, name: &str| shell_word(&home.join(dir).join(name));
        let expected = format!(
            "run `rm -f {} {} && bundle install`",
            file("specifications", "rack-1.0.0.gemspec"),
            file("cache", "rack-1.0.0.gem")
        );

        // A shared home after an unwind.
        let stale = vec![installed("rack", &home, false)];
        let policy_on = policy(&proj, true, false, false);
        let upstream = |policy: &Policy| {
            let (stale, policy) = (stale.clone(), policy.clone());
            async move {
                let pass = attempt(
                    &stale,
                    unobtainable,
                    &Source::DiskOnly,
                    &policy,
                    Direction::Upstream,
                )
                .await;
                report(Direction::Upstream, &stale, &pass, &policy)
                    .summary
                    .expect("a summary")
                    .paragraph()
            }
        };
        let summary = upstream(&policy_on).await;
        assert!(summary.contains(&expected), "{summary}");

        // A project-local copy the run did not refresh.
        let stale = vec![installed("rack", &home, true)];
        let policy_off = policy(&proj, false, false, false);
        let pass = pass(&stale, &policy_off).await;
        let summary = report(Direction::Patched, &stale, &pass, &policy_off)
            .summary
            .expect("a summary")
            .paragraph();
        assert!(summary.contains(&expected), "{summary}");
    }

    /// A copy that could not be checked against the upstream gem (the
    /// registry that would say is refused) is reported with the reason and
    /// the files to remove, apart from the copies known to be stale: it is
    /// not said to hold the patched build, and it is not passed over. In a
    /// shared gem home too, where nothing was tried either way.
    #[tokio::test]
    async fn a_copy_that_could_not_be_checked_is_reported_with_the_reason() {
        const WHY: &str = "SOCKET_RUBYGEMS_URL is not used as the gem registry: \
                           `http://gemstash:9292` is not an https URL; set it to an https URL";
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.4.0");
        let shared = tmp.path().join("elsewhere/gemhome");
        let unchecked = [
            installed("rack", &home, true),
            installed("rexml", &shared, false),
        ];
        let stale = installed("nokogiri", &home, true);
        let policy = policy(tmp.path(), true, false, false);
        let mut pass = attempt(
            std::slice::from_ref(&stale),
            unobtainable,
            &Source::DiskOnly,
            &policy,
            Direction::Upstream,
        )
        .await;
        for gem in &unchecked {
            let (dir, _) = gem.installed.clone().unwrap();
            pass.left.insert(dir, Why::Unverified(WHY.to_string()));
        }

        // Unchecked copies alone.
        let out = report(Direction::Upstream, &unchecked, &pass, &policy);
        assert_eq!(out.warnings.len(), 2);
        for ((code, detail), gem) in out.warnings.iter().zip(&unchecked) {
            let (dir, _) = gem.installed.clone().unwrap();
            assert_eq!(*code, "upstream_gem_stale_install");
            for needle in [
                gem.purl.as_str(),
                "is back on its upstream registry entry",
                "could not be checked against the upstream gem",
                WHY,
                "If it was installed before the switch it still holds the patched build",
                "run `bundle install`",
                &dir.display().to_string(),
                &format!("{}.gemspec", gem.leaf),
            ] {
                assert!(detail.contains(needle), "missing {needle:?}: {detail}");
            }
            assert!(!detail.contains("--gem-refresh-shared"), "{detail}");
            assert!(!detail.contains("its patched install"), "{detail}");
        }
        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "2 gems on disk could not be checked after the switch back to the upstream registry"
        );
        assert_eq!(summary.bullets.len(), 1, "{:?}", summary.bullets);
        assert!(
            summary.bullets[0].starts_with(&format!(
                "Not checked against the upstream gem ({WHY}): rack 1.0.0, rexml 1.0.0. A copy \
                 installed before the switch still holds the patched build; to be sure, run \
                 `rm -f "
            )),
            "{}",
            summary.bullets[0]
        );

        // Beside a copy that is known to be stale.
        let all = [vec![stale], unchecked.to_vec()].concat();
        let out = report(Direction::Upstream, &all, &pass, &policy);
        assert_eq!(out.warnings.len(), 3);
        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "1 gem still holds the patched build on disk after the switch back to the upstream \
             registry, and 2 gems could not be checked"
        );
        assert_eq!(summary.bullets.len(), 2, "{:?}", summary.bullets);

        // A dry run switched nothing: nothing is stale or unchecked yet.
        let dry = Policy {
            dry_run: true,
            ..policy
        };
        let out = report(Direction::Upstream, &all, &pass, &dry);
        assert!(out.summary.is_none());
    }

    /// A gem with a copy known to be stale in one gem home and a copy
    /// that could not be checked in another is counted once, as stale:
    /// the headline never drops a copy known to hold the patched build.
    #[tokio::test]
    async fn a_gem_with_a_stale_copy_and_an_unchecked_one_counts_as_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let stale = installed("rack", &tmp.path().join("vendor/bundle/ruby/3.4.0"), true);
        let unchecked = installed("rack", &tmp.path().join("gems/ruby/3.4.0"), true);
        let policy = policy(tmp.path(), true, false, false);
        let mut pass = attempt(
            std::slice::from_ref(&stale),
            unobtainable,
            &Source::DiskOnly,
            &policy,
            Direction::Upstream,
        )
        .await;
        let (dir, _) = unchecked.installed.clone().unwrap();
        pass.left
            .insert(dir, Why::Unverified("no record".to_string()));

        let out = report(Direction::Upstream, &[stale, unchecked], &pass, &policy);
        assert_eq!(out.warnings.len(), 2);
        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "1 gem still holds the patched build on disk after the switch back to the upstream \
             registry"
        );
        assert_eq!(summary.bullets.len(), 2, "{:?}", summary.bullets);
    }

    /// #2092: [`PinJudge`] judges each installed copy with no archive in
    /// its gem home on its own files, by the record of any patch its gem
    /// was pinned to. A copy with its archive is the archive check's.
    #[tokio::test]
    async fn pin_judge_judges_an_archiveless_copy_by_any_of_its_pins() {
        use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes as git_sha;
        use socket_patch_core::manifest::schema::PatchFileInfo;

        const PURL: &str = "pkg:gem/rack@1.0.0";
        let record = |uuid: &str, after: &str| PatchRecord {
            uuid: uuid.to_string(),
            exported_at: String::new(),
            files: [(
                "lib/rack.rb".to_string(),
                PatchFileInfo {
                    before_hash: git_sha(b"upstream\n"),
                    after_hash: git_sha(after.as_bytes()),
                    mode: None,
                },
            )]
            .into(),
            vulnerabilities: Default::default(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        // A project whose own gem home holds `rack 1.0.0` with `lib`.
        let project = |lib: &str, archive: bool| {
            let tmp = tempfile::tempdir().unwrap();
            let home = tmp.path().join("vendor/bundle/ruby/3.4.0");
            let gem = home.join("gems/rack-1.0.0");
            std::fs::create_dir_all(gem.join("lib")).unwrap();
            std::fs::write(gem.join("lib/rack.rb"), lib).unwrap();
            std::fs::create_dir_all(home.join("specifications")).unwrap();
            std::fs::write(
                home.join("specifications/rack-1.0.0.gemspec"),
                "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"1.0.0\"\nend\n",
            )
            .unwrap();
            if archive {
                std::fs::create_dir_all(home.join("cache")).unwrap();
                std::fs::write(home.join("cache/rack-1.0.0.gem"), b"archive").unwrap();
            }
            tmp
        };
        let pins = BTreeMap::from([(
            PURL.to_string(),
            vec!["uuid-a".to_string(), "uuid-b".to_string()],
        )]);
        // `--offline`: only the records seeded below are there to judge by.
        // `sha_known`: whether the archive check has the upstream sha256 of
        // the build (a `CHECKSUMS` entry, or the registry's answer).
        let probe_as = |tmp: &tempfile::TempDir,
                        fetched: Vec<(&str, Option<PatchRecord>)>,
                        sha_known: bool| {
            let fetched = fetched
                .into_iter()
                .map(|(uuid, record)| (uuid, record.ok_or(NoRecord::NotServed)));
            let common = GlobalArgs {
                cwd: tmp.path().to_path_buf(),
                offline: true,
                ..GlobalArgs::default()
            };
            let pins = pins.clone();
            let fetched: BTreeMap<String, Result<PatchRecord, NoRecord>> = fetched
                .map(|(uuid, record)| (uuid.to_string(), record))
                .collect();
            async move {
                let api = RunApiClient::new();
                let mut judge = PinJudge {
                    common: &common,
                    api: &api,
                    pins: &pins,
                    fetched,
                    unreachable: false,
                };
                let builds = [(PURL.to_string(), "rack-1.0.0".to_string())];
                let by_archive: BTreeSet<String> = sha_known
                    .then(|| "rack-1.0.0".to_string())
                    .into_iter()
                    .collect();
                let (stale, unjudged) = judge.probe(&builds, &BTreeMap::new(), &by_archive).await;
                assert!(api.get().is_none(), "an offline probe builds no client");
                (stale.len(), unjudged)
            }
        };
        let probe = |tmp: &tempfile::TempDir, fetched| probe_as(tmp, fetched, true);
        let (a, b) = (record("uuid-a", "patch a\n"), record("uuid-b", "patch b\n"));
        let both = || vec![("uuid-a", Some(a.clone())), ("uuid-b", Some(b.clone()))];

        // The copy holds the second pin's patch.
        let tmp = project("patch b\n", false);
        let (stale, unjudged) = probe(&tmp, both()).await;
        assert_eq!((stale, unjudged.len()), (1, 0));

        // Every record judged it, and it holds neither patch.
        let tmp = project("upstream\n", false);
        let (stale, unjudged) = probe(&tmp, both()).await;
        assert_eq!((stale, unjudged.len()), (0, 0));

        // One pin has no record, and the other's patch is not the copy's:
        // nothing says the copy is not the first pin's patched build.
        let (stale, unjudged) = probe(&tmp, vec![("uuid-b", Some(b.clone()))]).await;
        assert_eq!((stale, unjudged.len()), (0, 1));
        assert_eq!(
            unjudged[0].1,
            "its gem home has no archive of it and `--offline` is set, so its patch record \
             was not fetched"
        );

        // A record that proves the patch settles it, whatever is missing.
        let tmp = project("patch b\n", false);
        let (stale, unjudged) = probe(&tmp, vec![("uuid-b", Some(b.clone()))]).await;
        assert_eq!((stale, unjudged.len()), (1, 0));

        // The API has no record of one pin's patch: the reason says so.
        let tmp = project("upstream\n", false);
        let (_, unjudged) = probe(&tmp, vec![("uuid-a", None), ("uuid-b", Some(b.clone()))]).await;
        assert_eq!(
            unjudged[0].1,
            "its gem home has no archive of it and the patch API has no record of its patch"
        );

        // A record judges only files it could read: a copy without the file
        // the record lists is not known to be free of the patch.
        std::fs::remove_file(
            tmp.path()
                .join("vendor/bundle/ruby/3.4.0/gems/rack-1.0.0/lib/rack.rb"),
        )
        .unwrap();
        let (stale, unjudged) = probe(&tmp, both()).await;
        assert_eq!(stale, 0);
        assert_eq!(
            unjudged[0].1,
            "its gem home has no archive of it and the files its patch record lists could not \
             be read"
        );

        // A copy with its archive is judged by the archive, not here.
        let tmp = project("patch b\n", true);
        let (stale, unjudged) = probe(&tmp, both()).await;
        assert_eq!((stale, unjudged.len()), (0, 0));

        // #2230: unless nothing gives the upstream sha256 to hold that
        // archive against (a gem from a private mirror under a lock with
        // no `CHECKSUMS`). The copy is then judged on its files like one
        // with no archive: the patched build is stale, ...
        let (stale, unjudged) = probe_as(&tmp, both(), false).await;
        assert_eq!((stale, unjudged.len()), (1, 0));
        // ... the upstream build is not, ...
        let tmp = project("upstream\n", true);
        let (stale, unjudged) = probe_as(&tmp, both(), false).await;
        assert_eq!((stale, unjudged.len()), (0, 0));
        // ... and one no record judges is reported, with a reason that
        // does not say the archive is missing.
        let (stale, unjudged) = probe_as(&tmp, vec![("uuid-b", Some(b.clone()))], false).await;
        assert_eq!((stale, unjudged.len()), (0, 1));
        assert_eq!(
            unjudged[0].1,
            "nothing gives the sha256 of its upstream gem and `--offline` is set, so its patch \
             record was not fetched"
        );
    }

    /// A project-local copy the refresh could not fix says why and names
    /// the two files whose removal makes Bundler fetch the gem.
    #[tokio::test]
    async fn a_failed_local_refresh_names_the_reason_and_the_files() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.4.0");
        let gem = installed("rack", &home, true);
        let (dir, _) = gem.installed.clone().unwrap();
        let policy = policy(tmp.path(), true, false, false);
        let pass = pass(std::slice::from_ref(&gem), &policy).await;
        let out = report(
            Direction::Patched,
            std::slice::from_ref(&gem),
            &pass,
            &policy,
        );
        let (code, detail) = &out.warnings[0];
        assert_eq!(*code, "redirect_gem_stale_install");
        let spec = home.join("specifications").join("rack-1.0.0.gemspec");
        let cache = home.join("cache").join("rack-1.0.0.gem");
        for needle in [
            "pkg:gem/rack@1.0.0",
            "this run is offline and no verified copy of the patched gem is on disk",
            "Re-run `socket-patch scan` to retry, or remove ",
            "`bundle install`",
            &dir.display().to_string(),
            &spec.display().to_string(),
            &cache.display().to_string(),
        ] {
            assert!(detail.contains(needle), "missing {needle:?}: {detail}");
        }
        let summary = out.summary.unwrap();
        assert_eq!(
            summary.headline,
            "1 gem is still unpatched on disk after the switch to hosted patches"
        );
        assert_eq!(summary.bullets.len(), 1);
        assert!(
            summary.bullets[0].starts_with(
                "Not refreshed (this run is offline and no verified copy of the patched gem is \
                 on disk): rack 1.0.0. Re-run `socket-patch scan` to retry, or run `rm -f "
            ),
            "{}",
            summary.bullets[0]
        );
        assert!(
            summary.bullets[0].ends_with(" && bundle install`."),
            "{}",
            summary.bullets[0]
        );
    }

    /// A pass that left `gem`'s installed copy for `reason`.
    fn failed_for(gem: &StaleGem, reason: &str) -> Attempt {
        let (dir, _) = gem.installed.clone().unwrap();
        Attempt {
            left: BTreeMap::from([(dir, Why::Failed(reason.to_string()))]),
            ..Attempt::default()
        }
    }

    /// #2242: a native gem in the tree of a Ruby that is not on `PATH`
    /// (`vendor/bundle/ruby/3.2.0` after an upgrade to Ruby 3.3).
    /// `bundle install` installs into the running Ruby's gem home, so an
    /// `rm -f` of the gemspec and archive leaves the gem dir where it is,
    /// with no gemspec. The remedy removes the gem dir as well, and the
    /// retry it names is one that can work.
    #[tokio::test]
    async fn a_copy_no_ruby_owns_is_removed_with_its_gem_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.2.0");
        let gem = installed("json", &home, true);
        let (dir, _) = gem.installed.clone().unwrap();
        // Joined a component at a time, as the code builds them: on Windows
        // a `/` inside a component stays a `/`.
        let spec = home.join("specifications").join("json-1.0.0.gemspec");
        let cache = home.join("cache").join("json-1.0.0.gem");
        std::fs::create_dir_all(home.join("cache")).unwrap();
        std::fs::write(&cache, "").unwrap();
        let reason = "its native extension could not be rebuilt: no Ruby owning this install \
                      was found (/opt/ruby-3.3/bin/ruby builds into /p/ruby/3.2.0/extensions/\
                      x86_64-linux/3.3.0/json-1.0.0, but the installed extension is /p/ruby/\
                      3.2.0/extensions/x86_64-linux/3.2.0/json-1.0.0 (another Ruby's))";
        let policy = policy(tmp.path(), true, false, false);
        // The command quotes a path as `shell_word` does (a Windows path
        // holds `\`); the warning's detail below lists the paths as they are.
        let command = format!(
            "`rm -rf {} {} {} && bundle install`",
            shell_word(&dir),
            shell_word(&spec),
            shell_word(&cache)
        );

        let pass = failed_for(&gem, reason);
        let out = report(
            Direction::Patched,
            std::slice::from_ref(&gem),
            &pass,
            &policy,
        );
        let summary = out.summary.unwrap();
        assert_eq!(summary.bullets.len(), 1);
        let bullet = &summary.bullets[0];
        assert!(bullet.contains(&command), "{bullet}");
        assert!(
            bullet.contains(
                "Re-run `socket-patch scan` with the Ruby that installed the gem first on \
                 `PATH` to retry, or run "
            ),
            "{bullet}"
        );
        assert!(
            !bullet.contains("Re-run `socket-patch scan` to retry"),
            "{bullet}"
        );
        let (code, detail) = &out.warnings[0];
        assert_eq!(*code, "redirect_gem_stale_install");
        let removed = format!(
            "remove {}, {}, {} and run `bundle install`",
            dir.display(),
            spec.display(),
            cache.display()
        );
        assert!(detail.contains(&removed), "{detail}");
        assert!(
            !detail.contains("Re-run `socket-patch scan` to retry"),
            "{detail}"
        );

        // An unwind names no re-run, and the same paths.
        let out = report(
            Direction::Upstream,
            std::slice::from_ref(&gem),
            &pass,
            &policy,
        );
        let bullet = &out.summary.unwrap().bullets[0];
        assert!(bullet.contains(&format!("Run {command}")), "{bullet}");
        assert!(!bullet.contains("Re-run"), "{bullet}");
    }

    /// #2242: a gem dir whose gemspec is already gone (what the `rm -f`
    /// remedy left in another Ruby's tree). A re-run fails the same way
    /// and the files of the old remedy are not there to remove: the
    /// remedy is the gem dir, and what is still beside it.
    #[tokio::test]
    async fn a_gem_dir_without_its_gemspec_is_the_thing_to_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.2.0");
        let gem = installed("racc", &home, true);
        let (dir, _) = gem.installed.clone().unwrap();
        std::fs::remove_file(home.join("specifications/racc-1.0.0.gemspec")).unwrap();
        let reason = "its installed gemspec is unreadable: No such file or directory (os error 2)";
        let policy = policy(tmp.path(), true, false, false);
        let pass = failed_for(&gem, reason);
        let out = report(
            Direction::Patched,
            std::slice::from_ref(&gem),
            &pass,
            &policy,
        );
        let summary = out.summary.unwrap();
        let bullet = &summary.bullets[0];
        assert!(
            bullet.contains(&format!(
                "racc 1.0.0. Run `rm -rf {} && bundle install`",
                shell_word(&dir)
            )),
            "{bullet}"
        );
        assert!(!bullet.contains("Re-run"), "{bullet}");
        assert!(!bullet.contains(".gemspec"), "{bullet}");
        let (_, detail) = &out.warnings[0];
        assert!(
            detail.contains(&format!(
                "Remove {} and run `bundle install`",
                dir.display()
            )),
            "{detail}"
        );
        assert!(!detail.contains("Re-run"), "{detail}");

        // A default gem's entry is under `specifications/default/`: the
        // copy is installed, and the remedy is the one it was.
        std::fs::create_dir_all(home.join("specifications/default")).unwrap();
        std::fs::write(home.join("specifications/default/racc-1.0.0.gemspec"), "").unwrap();
        let out = report(
            Direction::Patched,
            std::slice::from_ref(&gem),
            &pass,
            &policy,
        );
        let bullet = &out.summary.unwrap().bullets[0];
        assert!(
            bullet.contains("Re-run `socket-patch scan` to retry, or run `rm -f "),
            "{bullet}"
        );
    }

    /// #2242: a stale copy in a gem home beside another Ruby's
    /// (`vendor/bundle/ruby/3.2.0` next to `ruby/3.3.0`), left before any
    /// Ruby was asked which tree it installs into: the refresh is turned
    /// off, the patched gem could not be had, or the native rebuild is
    /// turned off. `bundle install` replaces the copy only when the Ruby
    /// that runs it owns that tree, so the remedy removes the gem dir too,
    /// which works with either Ruby. The re-run it names is unchanged.
    #[tokio::test]
    async fn a_copy_beside_another_rubys_tree_is_removed_with_its_gem_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("vendor/bundle/ruby/3.2.0");
        let gem = installed("json", &home, true);
        let (dir, _) = gem.installed.clone().unwrap();
        // Joined part by part, as the remedy builds it: on Windows a `/`
        // inside a joined part stays a `/`.
        let spec = home.join("specifications").join("json-1.0.0.gemspec");
        // The commands quote a path as `shell_word` does (a Windows path
        // holds `\`); the warning's detail below lists the paths as they are.
        let rm_rf = format!(
            "run `rm -rf {} {} && bundle install`",
            shell_word(&dir),
            shell_word(&spec)
        );
        let rm_f = format!("run `rm -f {} ", shell_word(&spec));
        let off = policy(tmp.path(), false, false, false);
        let on = policy(tmp.path(), true, false, false);
        let disabled = pass(std::slice::from_ref(&gem), &off).await;
        let offline = pass(std::slice::from_ref(&gem), &on).await;
        let no_rebuild = failed_for(
            &gem,
            "it builds a native extension, and --no-gem-native-rebuild is set",
        );
        let cases = [
            (
                &disabled,
                &off,
                "Re-run without `--no-gem-install-refresh`, or ",
            ),
            (&offline, &on, "Re-run `socket-patch scan` to retry, or "),
            (&no_rebuild, &on, "Re-run `socket-patch scan` to retry, or "),
        ];
        let bullet_of = |pass: &Attempt, policy: &Policy, direction: Direction| {
            let out = report(direction, std::slice::from_ref(&gem), pass, policy);
            let detail = out.warnings[0].1.clone();
            (out.summary.unwrap().bullets[0].clone(), detail)
        };

        // The only Ruby tree of its bundle path: the remedy it was.
        for (pass, policy, retry) in cases {
            let (bullet, _) = bullet_of(pass, policy, Direction::Patched);
            assert!(bullet.contains(&format!("{retry}{rm_f}")), "{bullet}");
            assert!(!bullet.contains("rm -rf"), "{bullet}");
        }

        // Nor does a directory beside it that is no Ruby's gem home: an
        // empty ABI dir, a gem home under a name that is no ABI's.
        std::fs::create_dir_all(home.with_file_name("3.1.0")).unwrap();
        for part in ["gems", "specifications"] {
            std::fs::create_dir_all(home.with_file_name("shared").join(part)).unwrap();
        }
        let (bullet, _) = bullet_of(&disabled, &off, Direction::Patched);
        assert!(bullet.contains(&rm_f), "{bullet}");

        // The tree of another Ruby beside it.
        let other = home.with_file_name("3.3.0");
        std::fs::create_dir_all(other.join("gems")).unwrap();
        std::fs::create_dir_all(other.join("specifications")).unwrap();
        for (pass, policy, retry) in cases {
            let (bullet, detail) = bullet_of(pass, policy, Direction::Patched);
            assert!(bullet.contains(&format!("{retry}{rm_rf}")), "{bullet}");
            assert!(bullet.contains(BESIDE_ANOTHER_RUBY), "{bullet}");
            let removed = format!(
                "{retry}remove {}, {} and run `bundle install`. {BESIDE_ANOTHER_RUBY}",
                dir.display(),
                spec.display()
            );
            assert!(detail.contains(&removed), "{detail}");

            // An unwind names no re-run, and the same paths.
            let (bullet, _) = bullet_of(pass, policy, Direction::Upstream);
            assert!(bullet.contains(&format!("R{}", &rm_rf[1..])), "{bullet}");
            assert!(!bullet.contains("Re-run"), "{bullet}");
        }

        // A default gem keeps its gem dir: its entry under
        // `specifications/default/` stays, so nothing would reinstall it.
        std::fs::create_dir_all(home.join("specifications/default")).unwrap();
        let default_spec = home.join("specifications/default/json-1.0.0.gemspec");
        std::fs::write(&default_spec, "").unwrap();
        let (bullet, _) = bullet_of(&disabled, &off, Direction::Patched);
        assert!(bullet.contains(&rm_f), "{bullet}");
        std::fs::remove_file(&default_spec).unwrap();

        // A copy patched in place keeps its gem dir: only the archive
        // beside it is stale.
        let mut in_place = gem.clone();
        in_place.in_place = true;
        let detail = stale_detail(Direction::Patched, &in_place, Some(&Why::Disabled));
        assert!(
            !detail.contains(&format!("remove {}", dir.display())),
            "{detail}"
        );
    }

    #[test]
    fn refreshed_gems_are_notes_and_one_progress_line_each_kind() {
        let pass = Attempt {
            refreshed: vec![
                (
                    "pkg:gem/rack@2.2.3".to_string(),
                    Target::Installed(PathBuf::from("vendor/bundle/ruby/3.4.0/gems/rack-2.2.3")),
                ),
                (
                    "pkg:gem/rexml@3.2.4".to_string(),
                    Target::Installed(PathBuf::from("vendor/bundle/ruby/3.4.0/gems/rexml-3.2.4")),
                ),
                (
                    "pkg:gem/rack@2.2.3".to_string(),
                    Target::CacheArchive(PathBuf::from("vendor/cache/rack-2.2.3.gem")),
                ),
            ],
            ..Attempt::default()
        };
        let root = Path::new(".");
        let out = report(
            Direction::Patched,
            &[],
            &pass,
            &policy(root, true, false, false),
        );
        assert!(out.summary.is_none());
        assert_eq!(
            out.progress,
            vec![
                "Replaced the installed copy of 2 gems with the patched build: rack 2.2.3, \
                 rexml 3.2.4."
                    .to_string(),
                "Replaced 1 archive in Bundler's cache dir with the patched gem: rack 2.2.3."
                    .to_string(),
            ]
        );
        assert_eq!(out.warnings.len(), 3);
        assert!(out
            .warnings
            .iter()
            .all(|(code, _)| *code == "redirect_gem_install_refreshed"));

        // A dry run says what it would do, under its own code.
        let out = report(
            Direction::Upstream,
            &[],
            &pass,
            &policy(root, true, false, true),
        );
        assert!(
            out.progress[0]
                .starts_with("Would replace the installed copy of 2 gems with the upstream build"),
            "{}",
            out.progress[0]
        );
        assert!(out.warnings.iter().all(|(code, detail)| *code
            == "upstream_gem_install_would_refresh"
            && detail.contains("would replace the patched")));
    }

    /// A copy agent mode patched in place is stale by its upstream archive
    /// only (#2089), and every message says so: the dry-run note, the
    /// warning of a copy left alone, and the headline when no gem under it
    /// is actually unpatched.
    #[tokio::test]
    async fn in_place_patched_gems_are_never_called_unpatched() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        // With the archive RubyGems kept beside it.
        let in_place = |name: &str, home: &Path, project_local: bool| {
            std::fs::create_dir_all(home.join("cache")).unwrap();
            std::fs::write(home.join("cache").join(format!("{name}-1.0.0.gem")), b"up").unwrap();
            StaleGem {
                in_place: true,
                ..installed(name, home, project_local)
            }
        };
        let local = in_place("rack", &proj.join("vendor/bundle/ruby/3.4.0"), true);
        let shared_home = tmp.path().join("gemhome");
        let shared = in_place("rexml", &shared_home, false);
        let gems = vec![local.clone(), shared.clone()];

        // A dry run plans the project's own copy.
        let dry = policy(&proj, true, false, true);
        let out = report(Direction::Patched, &[], &pass(&gems, &dry).await, &dry);
        assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
        assert!(
            out.warnings[0]
                .1
                .contains("would replace the upstream archive of the install patched in place at"),
            "{}",
            out.warnings[0].1
        );
        assert_eq!(
            out.progress,
            [
                "Would replace the upstream archive beside 1 gem patched in place with the \
              patched gem: rack 1.0.0."
            ]
        );

        // Refresh off: both are left, each with its own remedy.
        let off = policy(&proj, false, false, false);
        let out = report(Direction::Patched, &gems, &pass(&gems, &off).await, &off);
        let summary = out.summary.expect("a summary");
        assert_eq!(
            summary.headline,
            "2 gems patched in place still have their upstream archives on disk after the \
             switch to hosted patches"
        );
        assert_eq!(out.warnings.len(), 2);
        for (_, detail) in &out.warnings {
            assert!(
                detail.contains("patched in place")
                    && detail.contains("upstream archive at")
                    && detail.contains("`bundle pristine`")
                    && !detail.contains("unpatched install"),
                "{detail}"
            );
        }
        let of = |gem: &StaleGem| {
            let needle = gem.purl.as_str();
            out.warnings
                .iter()
                .find(|(_, detail)| detail.starts_with(needle))
                .map(|(_, detail)| detail.clone())
                .unwrap()
        };
        let cache = home_cache_archive(&local.installed.as_ref().unwrap().0).unwrap();
        assert!(
            of(&local).contains("`--no-gem-install-refresh` is set")
                && of(&local).contains(&format!("emove {} and run", cache.display()))
                && !of(&local).contains("specifications")
                && of(&local).ends_with("and run `bundle install`"),
            "{}",
            of(&local)
        );
        assert!(
            of(&shared).contains("`--gem-refresh-shared`")
                && of(&shared).contains(LOCAL_PATH_REMEDY)
                && !of(&shared).to_lowercase().contains("remove "),
            "a shared home never gets a delete list: {}",
            of(&shared)
        );

        let shared_why = summary
            .bullets
            .iter()
            .find(|b| b.contains("--gem-refresh-shared"))
            .expect("the shared-home remedy");
        assert!(
            shared_why.starts_with("`bundle pristine` and `bundle install --redownload` reinstall")
                && !shared_why.contains("reuses an installed gem"),
            "{shared_why}"
        );

        // Beside a gem that is unpatched, the headline covers both.
        let mixed = vec![local, installed("puma", &shared_home, false)];
        let out = report(Direction::Patched, &mixed, &pass(&mixed, &off).await, &off);
        assert_eq!(
            out.summary.expect("a summary").headline,
            "2 gems still have unpatched files or archives on disk after the switch to hosted \
             patches"
        );
    }

    /// What a pass may replace: the project's own copies; a shared home, or
    /// a project path that resolves outside the project, only with
    /// `--gem-refresh-shared`; nothing with `--no-gem-install-refresh`.
    #[tokio::test]
    async fn the_policy_decides_what_is_tried() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let shared = installed("rack", &tmp.path().join("gemhome"), false);
        let local = installed("rexml", &proj.join("vendor/bundle/ruby/3.4.0"), true);
        // The project's own `.bundle/config` path, outside its tree.
        let outside = installed("puma", &tmp.path().join("elsewhere"), true);
        let gems = vec![shared, local, outside];
        let planned = |enabled: bool, shared: bool| {
            let (gems, policy) = (gems.clone(), policy(&proj, enabled, shared, true));
            async move {
                pass(&gems, &policy)
                    .await
                    .refreshed
                    .into_iter()
                    .map(|(purl, _)| purl)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(planned(true, false).await, vec!["pkg:gem/rexml@1.0.0"]);
        assert_eq!(
            planned(true, true).await,
            vec![
                "pkg:gem/puma@1.0.0",
                "pkg:gem/rack@1.0.0",
                "pkg:gem/rexml@1.0.0"
            ]
        );
        assert!(planned(false, true).await.is_empty());

        // What is left says why: the shared home keeps its own remedy, the
        // out-of-tree path names the flag that covers it.
        let policy_default = policy(&proj, true, false, false);
        let tried = pass(&gems, &policy_default).await;
        let out = report(Direction::Patched, &gems, &tried, &policy_default);
        let details: Vec<&str> = out.warnings.iter().map(|(_, d)| d.as_str()).collect();
        assert!(
            details[0].contains("the shared gem home still holds"),
            "{}",
            details[0]
        );
        assert!(details[1].contains("this run is offline"), "{}", details[1]);
        assert!(
            details[2].contains("it is outside the project directory")
                && details[2].contains("`--gem-refresh-shared`"),
            "{}",
            details[2]
        );

        // Disabled: the local copy's warning says which flag.
        let policy_off = policy(&proj, false, false, false);
        let tried = pass(&gems, &policy_off).await;
        let out = report(Direction::Patched, &gems, &tried, &policy_off);
        assert!(out.warnings[0]
            .1
            .contains("the shared gem home still holds"));
        assert!(
            out.warnings[1]
                .1
                .contains("`--no-gem-install-refresh` is set")
                && out.warnings[1]
                    .1
                    .contains("Re-run without `--no-gem-install-refresh`"),
            "{}",
            out.warnings[1].1
        );

        // An unwind names no re-run: nothing is left for one to unwind.
        let out = report(Direction::Upstream, &gems, &tried, &policy_off);
        assert!(
            out.warnings[1]
                .1
                .contains("`--no-gem-install-refresh` is set")
                && !out.warnings[1].1.contains("Re-run")
                && out.warnings[1].1.contains("and run `bundle install`"),
            "{}",
            out.warnings[1].1
        );
        let summary = out.summary.expect("stale gems").paragraph();
        assert!(
            !summary.contains("Re-run without") && summary.contains("Run `rm -f "),
            "{summary}"
        );

        // Nor the flag a re-run would take (#2086): the out-of-tree path
        // is named with the files to remove alone.
        let tried = attempt(
            &gems,
            unobtainable,
            &Source::DiskOnly,
            &policy_default,
            Direction::Upstream,
        )
        .await;
        let out = report(Direction::Upstream, &gems, &tried, &policy_default);
        for (_, detail) in &out.warnings {
            assert!(!detail.contains("--gem-refresh-shared"), "{detail}");
        }
        assert!(
            out.warnings[2]
                .1
                .contains("(it is outside the project directory)")
                && out.warnings[2].1.contains("and run `bundle install`"),
            "{}",
            out.warnings[2].1
        );
        let summary = out.summary.expect("stale gems").paragraph();
        assert!(!summary.contains("--gem-refresh-shared"), "{summary}");
    }
}
