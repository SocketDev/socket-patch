//! The other Bundler locks resolved from a manifest socket-patch wires.
//!
//! The hosted and vendored gem writers edit one pair: the manifest Bundler
//! loads by default (`Gemfile` or `gems.rb`) and its lock. A project can
//! keep more locks that are resolved from the same manifest (#2715):
//!
//! - a dual boot: `Gemfile.next.lock` beside a `Gemfile.next` that is a
//!   link to the `Gemfile`, or that loads it with `eval_gemfile`;
//! - bootboot: `Gemfile_next.lock` beside the one `Gemfile`
//!   (`<manifest>_next.lock`), selected with `DEPENDENCIES_NEXT=1`;
//! - a nested project (or an Appraisal gemfile) whose manifest loads this
//!   one with `eval_gemfile` and has a lock of its own.
//!
//! Every edit of the manifest changes what those locks must hold, and a
//! frozen or deployment install under a lock that was not updated fails.
//! Only Bundler can update one: the line a scan adds for a transitive gem
//! pins a version the other lock may resolve differently. So a run does
//! not write these locks. It names each one that is out of step, with the
//! command that updates it.
//!
//! Both modes put the patch uuid in their source: it is the last segment
//! of a hosted patch-registry source and the directory of a vendored
//! copy. A lock is in step with a patch a run wired when it names the
//! source that run's mode writes ([`PatchSource`]): a lock that is still
//! on the other mode's source of the same patch is behind (#2923). After
//! an undo the manifest names neither, so a lock that names the patch
//! under either source is ahead.
//!
//! Only the project is searched: a link that leads out of it is not
//! followed, and a lock or manifest whose real path is outside it is not
//! named.
//!
//! Advisory: a file or directory that cannot be read names no lock, a
//! path `eval_gemfile` computes is not followed, and the search stops
//! after [`SEARCH_DIRS`] directories, nearest first. The warning prints a
//! command, so a lock whose path holds anything but letters, digits and
//! `. _ - + @ /` is not named: the path is the checkout's to choose.

use std::path::{Path, PathBuf};

use crate::formats::gem::manifest::{eval_gemfile_paths, GemfileSetting, LoadedManifest};

/// How far below the manifest's directory a lock is looked for:
/// `gemfiles/rails_7.gemfile.lock`, `services/api/Gemfile.lock`.
const SEARCH_DEPTH: usize = 3;

/// How many directories are listed before the search gives up.
const SEARCH_DIRS: usize = 2_000;

/// The largest manifest read for its `eval_gemfile` calls.
const MANIFEST_BYTES: u64 = 1 << 20;

/// The hosted warning for another lock that is out of step.
pub const HOSTED_CODE: &str = "redirect_gem_other_lock_out_of_date";

/// The vendored warning for another lock that is out of step.
pub const VENDORED_CODE: &str = "vendor_gem_other_lock_out_of_date";

/// Another lock resolved from the wired manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherLock {
    /// The lock, relative to the project root, with `/` separators.
    pub lock: String,
    /// Why the lock is resolved from the manifest, as a clause.
    pub why: String,
    /// The command that makes Bundler update the lock, run in the project
    /// root.
    pub command: String,
    /// The manifest Bundler resolves the lock from, relative to the
    /// project root. `None` for bootboot's lock: it has no manifest of
    /// its own.
    gemfile: Option<String>,
    /// The `remote:` values of the lock's source sections.
    remotes: Vec<String>,
}

/// The source a mode writes for a patched gem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchSource {
    /// Hosted mode: a patch-registry URL that holds the patch uuid as a
    /// segment (the last one, as the patch service spells it).
    Registry,
    /// Vendored mode: a path to the copy in `.socket/vendor/gem/<uuid>/`.
    VendoredCopy,
}

impl PatchSource {
    /// Whether `remote`, a lock's `remote:` value, is this kind of source
    /// for the patch `uuid`.
    fn is_named_by(self, remote: &str, uuid: &str) -> bool {
        let is_url = remote.contains("://");
        let segments: Vec<&str> = remote
            .split(['/', '\\'])
            .filter(|segment| !segment.is_empty())
            .collect();
        match self {
            // The hosted writer asks nothing of the URL's shape past the
            // uuid being one of its segments (a registry may be served as
            // `<uuid>/index/`).
            PatchSource::Registry => {
                is_url
                    && segments
                        .iter()
                        .any(|segment| segment.eq_ignore_ascii_case(uuid))
            }
            PatchSource::VendoredCopy => {
                !is_url
                    && segments.windows(4).any(|w| {
                        w[..3] == [".socket", "vendor", "gem"] && w[3].eq_ignore_ascii_case(uuid)
                    })
            }
        }
    }
}

impl OtherLock {
    /// Whether the lock names a source of the patch `uuid`, of either
    /// mode.
    pub fn names_patch(&self, uuid: &str) -> bool {
        self.remotes.iter().any(|remote| {
            remote
                .split(['/', '\\'])
                .any(|segment| segment.eq_ignore_ascii_case(uuid))
        })
    }

    /// Whether the lock names the source `on` of the patch `uuid`.
    fn names_patch_on(&self, uuid: &str, on: PatchSource) -> bool {
        self.remotes
            .iter()
            .any(|remote| on.is_named_by(remote, uuid))
    }

    /// Name the lock's manifest with `bundle install --gemfile`, which
    /// outranks a `BUNDLE_GEMFILE` in the project's `.bundle/config`. The
    /// environment variable does not: Bundler would update the project's
    /// own lock again.
    fn select_by_flag(&mut self) {
        if let Some(gemfile) = &self.gemfile {
            self.command = format!("bundle install --gemfile={gemfile}");
        }
    }

    /// The warning for a lock a scan left without the patch source the
    /// manifest names (on a dry run: will name).
    pub fn behind_detail(&self, manifest: &str) -> String {
        format!(
            "{lock} is also resolved from {manifest} ({why}), and socket-patch edits only \
             {manifest} and its own lock: with {manifest} on the patched gem, a frozen or \
             deployment install under {lock} fails until that lock is updated. Run \
             `{command}` and commit {lock}",
            lock = self.lock,
            why = self.why,
            command = self.command,
        )
    }

    /// The warning for a lock that still names the patch source an undo
    /// took out of the manifest (on a dry run: will take out).
    pub fn ahead_detail(&self, manifest: &str) -> String {
        format!(
            "{lock} is also resolved from {manifest} ({why}) and still names the patch \
             source this undo takes out of {manifest}, and socket-patch edits only \
             {manifest} and its own lock: a frozen or deployment install under {lock} \
             fails until that lock is updated. Run `{command}` and commit {lock}",
            lock = self.lock,
            why = self.why,
            command = self.command,
        )
    }
}

/// Which of the other locks a patch leaves out of step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The manifest names the patch source `on`: a lock that does not is
    /// behind, also when it names the other mode's source of the patch.
    /// `written` says the manifest's own lock is on disk as the run leaves
    /// it (not a dry run): then only the patches that lock names count.
    Wired { written: bool, on: PatchSource },
    /// The manifest no longer names it: a lock that still does, under
    /// either mode's source, is ahead.
    Unwired,
}

/// The locks of `root` that are resolved from `manifest` (`Gemfile` or
/// `gems.rb`, in `root`) and are out of step with the patches `uuids`:
/// after wiring, the ones that name not every patch; after unwiring, the
/// ones that still name one. Sorted by path.
///
/// A gem locked as platform builds has a patch per build and one source,
/// so once the manifest's own lock is written, it says which of `uuids`
/// a lock can name at all: the ones it names on the run's source. A patch
/// it names on the other mode's source only is one the manifest is not
/// on, and keeps no lock behind.
pub async fn out_of_step(
    root: &Path,
    manifest: &str,
    uuids: &[&str],
    step: Step,
) -> Vec<OtherLock> {
    if uuids.is_empty() {
        return Vec::new();
    }
    let mut locks = other_locks(root, manifest).await;
    if locks.is_empty() {
        return locks;
    }
    let mut wired: Vec<&str> = uuids.to_vec();
    if let Step::Wired { written: true, on } = step {
        if let Some(own) = own_lock_of(root, manifest).await {
            if uuids.iter().any(|uuid| own.names_patch(uuid)) {
                wired.retain(|uuid| own.names_patch_on(uuid, on));
            }
        }
    }
    locks.retain(|lock| match step {
        Step::Wired { on, .. } => !wired.iter().all(|uuid| lock.names_patch_on(uuid, on)),
        Step::Unwired => wired.iter().any(|uuid| lock.names_patch(uuid)),
    });
    locks
}

/// The own lock of `manifest`, read for the sources it names. `None` when
/// it cannot be read.
async fn own_lock_of(root: &Path, manifest: &str) -> Option<OtherLock> {
    let name = own_lock(manifest);
    let bytes = crate::utils::fs::read_regular_to_bytes(&root.join(name))
        .await
        .ok()?;
    Some(OtherLock {
        lock: name.to_string(),
        why: String::new(),
        command: String::new(),
        gemfile: None,
        remotes: lock_remotes(&String::from_utf8_lossy(&bytes)).unwrap_or_default(),
    })
}

/// One warning detail per lock of `root` that is out of step with the
/// patches `uuids` ([`out_of_step`]), for the manifest the gem writers
/// wire: the one Bundler loads
/// ([`bundler_loaded_manifest`](super::ruby_crawler::bundler_loaded_manifest)).
pub async fn details(root: &Path, uuids: &[&str], step: Step) -> Vec<String> {
    let loaded = super::ruby_crawler::bundler_loaded_manifest(root).await;
    details_for(root, &loaded, uuids, step).await
}

/// [`details`] for a project whose Bundler loads `loaded`. Nothing when
/// Bundler is pointed at another file: the writers refuse that project.
async fn details_for(
    root: &Path,
    loaded: &LoadedManifest,
    uuids: &[&str],
    step: Step,
) -> Vec<String> {
    let gems_rb = is_file(&root.join("gems.rb")).await;
    let Some((manifest, _)) = loaded.pair(gems_rb) else {
        return Vec::new();
    };
    if !is_file(&root.join(manifest)).await {
        return Vec::new();
    }
    // The project's `.bundle/config` outranks the environment.
    let pinned = matches!(
        loaded,
        LoadedManifest::Configured {
            by: GemfileSetting::AppConfig,
            ..
        }
    );
    out_of_step(root, manifest, uuids, step)
        .await
        .into_iter()
        .map(|mut lock| {
            if pinned {
                lock.select_by_flag();
            }
            match step {
                Step::Wired { .. } => lock.behind_detail(manifest),
                Step::Unwired => lock.ahead_detail(manifest),
            }
        })
        .collect()
}

/// The lock Bundler keeps for the manifest `manifest` of the root.
fn own_lock(manifest: &str) -> &'static str {
    match manifest {
        "gems.rb" => "gems.locked",
        _ => "Gemfile.lock",
    }
}

/// Whether `rel` can stand unquoted in a printed shell command.
fn printable(rel: &str) -> bool {
    !rel.is_empty()
        && rel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+@/".contains(c))
}

/// Every other lock of `root` that is resolved from `manifest`.
pub async fn other_locks(root: &Path, manifest: &str) -> Vec<OtherLock> {
    let Ok(wired) = tokio::fs::canonicalize(root.join(manifest)).await else {
        return Vec::new();
    };
    let Ok(project) = tokio::fs::canonicalize(root).await else {
        return Vec::new();
    };
    // The manifest's own lock, however a link spells it.
    let own = tokio::fs::canonicalize(root.join(own_lock(manifest)))
        .await
        .ok();
    let mut found = Vec::new();
    // Nearest first: the directory budget goes to the shallow ones.
    let mut pending =
        std::collections::VecDeque::from([(root.to_path_buf(), String::new(), 0usize)]);
    let mut listed = 0usize;
    while let Some((dir, rel, depth)) = pending.pop_front() {
        listed += 1;
        if listed > SEARCH_DIRS {
            break;
        }
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let path = entry.path();
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            // Through a symlink that stays in the project: `gemfiles` may
            // be one. The depth and the directory count bound a link that
            // loops.
            let is_dir = match entry.file_type().await {
                Ok(kind) if kind.is_symlink() => {
                    let Ok(real) = tokio::fs::canonicalize(&path).await else {
                        continue;
                    };
                    if !real.starts_with(&project) {
                        continue;
                    }
                    tokio::fs::metadata(&real)
                        .await
                        .is_ok_and(|meta| meta.is_dir())
                }
                Ok(kind) => kind.is_dir(),
                Err(_) => continue,
            };
            if is_dir {
                if depth < SEARCH_DEPTH && !name.starts_with('.') && name != "node_modules" {
                    pending.push_back((path, child, depth + 1));
                }
                continue;
            }
            if !(name.ends_with(".lock") || name.ends_with(".locked")) || !printable(&child) {
                continue;
            }
            let Ok(real) = tokio::fs::canonicalize(&path).await else {
                continue;
            };
            if !real.starts_with(&project) || Some(&real) == own.as_ref() {
                continue;
            }
            let Some(source) = lock_source(&dir, &rel, &name, manifest, &wired, &project).await
            else {
                continue;
            };
            let Ok(bytes) = crate::utils::fs::read_regular_to_bytes(&path).await else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let Some(remotes) = lock_remotes(&text) else {
                continue;
            };
            found.push(OtherLock {
                lock: child,
                why: source.why,
                command: source.command,
                gemfile: source.gemfile,
                remotes,
            });
        }
    }
    found.sort_by(|a, b| a.lock.cmp(&b.lock));
    found
}

/// Why a lock is resolved from the wired manifest, and how to update it.
struct LockSource {
    why: String,
    command: String,
    gemfile: Option<String>,
}

/// What ties the lock `name` in `dir` (`rel` below the root) to the wired
/// manifest `wired` (canonical), or `None` for the manifest's own lock
/// and for a lock of some other manifest.
async fn lock_source(
    dir: &Path,
    rel: &str,
    name: &str,
    manifest: &str,
    wired: &Path,
    project: &Path,
) -> Option<LockSource> {
    // bootboot keeps its second lock beside the one manifest it reads,
    // as `<manifest>_next.lock`.
    if rel.is_empty() && name.strip_suffix("_next.lock") == Some(manifest) {
        return Some(LockSource {
            why: "bootboot's lock for `DEPENDENCIES_NEXT`".to_string(),
            command: "DEPENDENCIES_NEXT=1 bundle install".to_string(),
            gemfile: None,
        });
    }
    // Bundler names a manifest's lock `<manifest>.lock`, and `gems.locked`
    // for a `gems.rb`.
    let gemfile_name = match name {
        "gems.locked" => "gems.rb",
        _ => name.strip_suffix(".lock").filter(|stem| !stem.is_empty())?,
    };
    let gemfile = dir.join(gemfile_name);
    let gemfile_rel = if rel.is_empty() {
        gemfile_name.to_string()
    } else {
        format!("{rel}/{gemfile_name}")
    };
    if !printable(&gemfile_rel) {
        return None;
    }
    let real = tokio::fs::canonicalize(&gemfile).await.ok()?;
    if !real.starts_with(project) {
        return None;
    }
    let why = if real == wired {
        if rel.is_empty() && gemfile_name == manifest {
            // The manifest's own lock.
            return None;
        }
        format!("{gemfile_rel} is a link to it")
    } else if evaluates(&gemfile, &real, wired).await {
        format!("{gemfile_rel} loads it with `eval_gemfile`")
    } else {
        return None;
    };
    Some(LockSource {
        why,
        command: format!("BUNDLE_GEMFILE={gemfile_rel} bundle install"),
        gemfile: Some(gemfile_rel),
    })
}

/// Whether the manifest at `gemfile` (`real` once links are followed)
/// hands the wired manifest to `eval_gemfile`. Bundler reads a relative
/// path against the directory of the manifest it is evaluating.
async fn evaluates(gemfile: &Path, real: &Path, wired: &Path) -> bool {
    match tokio::fs::metadata(real).await {
        Ok(meta) if meta.is_file() && meta.len() <= MANIFEST_BYTES => {}
        _ => return false,
    }
    let Ok(bytes) = crate::utils::fs::read_regular_to_bytes(real).await else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    let base = gemfile.parent().map(Path::to_path_buf).unwrap_or_default();
    let (paths, _) = eval_gemfile_paths(&text);
    for path in paths {
        let target: PathBuf = base.join(path);
        if tokio::fs::canonicalize(&target)
            .await
            .is_ok_and(|target| target == wired)
        {
            return true;
        }
    }
    false
}

/// The `remote:` values of a Bundler lock's source sections, or `None`
/// for a file that is no Bundler lock (no `DEPENDENCIES` section).
fn lock_remotes(text: &str) -> Option<Vec<String>> {
    let mut is_lock = false;
    let mut remotes = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line == "DEPENDENCIES" {
            is_lock = true;
        } else if let Some(remote) = line.strip_prefix("  remote:") {
            remotes.push(remote.trim().to_string());
        }
    }
    is_lock.then_some(remotes)
}

async fn is_file(path: &Path) -> bool {
    tokio::fs::metadata(path)
        .await
        .is_ok_and(|meta| meta.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTED: &str = "77777777-7777-4777-8777-777777777777";
    const VENDORED: &str = "88888888-8888-4888-8888-888888888888";
    /// A second hosted patch.
    const HOSTED_TOO: &str = "99999999-9999-4999-8999-999999999999";

    /// After a wet hosted run.
    const WIRED: Step = Step::Wired {
        written: true,
        on: PatchSource::Registry,
    };
    /// After a wet vendored run.
    const VENDOR_WIRED: Step = Step::Wired {
        written: true,
        on: PatchSource::VendoredCopy,
    };

    fn lock(remotes: &[&str]) -> String {
        let mut text = String::new();
        for remote in remotes {
            let header = if remote.starts_with("http") {
                "GEM"
            } else {
                "PATH"
            };
            text.push_str(&format!(
                "{header}\n  remote: {remote}\n  specs:\n    rack (3.1.24)\n\n"
            ));
        }
        text.push_str("PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.6.9\n");
        text
    }

    fn upstream_lock() -> String {
        lock(&["https://rubygems.org/"])
    }

    fn hosted_lock() -> String {
        lock(&[
            "https://rubygems.org/",
            &format!("https://patch.socket.dev/patch-registry/gem/tok/{HOSTED}/"),
        ])
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Gemfile",
            "source \"https://rubygems.org\"\ngem \"rack\"\n",
        );
        write(dir.path(), "Gemfile.lock", &hosted_lock());
        dir
    }

    async fn names(root: &Path, step: Step) -> Vec<String> {
        out_of_step(root, "Gemfile", &[HOSTED], step)
            .await
            .into_iter()
            .map(|lock| lock.lock)
            .collect()
    }

    /// A project with one lock has no other lock, whatever else ends in
    /// `.lock` beside it.
    #[tokio::test]
    async fn the_manifests_own_lock_and_unrelated_locks_are_not_other_locks() {
        let dir = project();
        write(dir.path(), "yarn.lock", "# yarn lockfile v1\n");
        write(dir.path(), "yarn", "eval_gemfile \"Gemfile\"\n");
        write(dir.path(), "Cargo.lock", "version = 3\n");
        // A copy of the Gemfile is a manifest of its own.
        write(
            dir.path(),
            "Gemfile.next",
            "source \"https://rubygems.org\"\ngem \"rack\"\n",
        );
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        assert_eq!(other_locks(dir.path(), "Gemfile").await, []);
    }

    /// #2715: `Gemfile.next` as a link to the Gemfile (next_rails).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_linked_gemfile_next_ties_its_lock_to_the_gemfile() {
        let dir = project();
        std::os::unix::fs::symlink("Gemfile", dir.path().join("Gemfile.next")).unwrap();
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].lock, "Gemfile.next.lock");
        assert_eq!(locks[0].why, "Gemfile.next is a link to it");
        assert_eq!(
            locks[0].command,
            "BUNDLE_GEMFILE=Gemfile.next bundle install"
        );
        assert_eq!(names(dir.path(), WIRED).await, ["Gemfile.next.lock"]);
        assert_eq!(names(dir.path(), Step::Unwired).await, [] as [&str; 0]);
    }

    /// #2715: `Gemfile.next` as a file that loads the Gemfile.
    #[tokio::test]
    async fn an_eval_gemfile_ties_its_lock_to_the_gemfile() {
        let dir = project();
        write(
            dir.path(),
            "Gemfile.next",
            "ENV[\"SINATRA_NEXT\"] = \"1\"\n# eval_gemfile \"other\"\neval_gemfile \"Gemfile\"\n",
        );
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].why, "Gemfile.next loads it with `eval_gemfile`");
        assert_eq!(
            locks[0].command,
            "BUNDLE_GEMFILE=Gemfile.next bundle install"
        );
    }

    /// #2715: bootboot's `Gemfile_next.lock` has no manifest of its own.
    #[tokio::test]
    async fn bootboots_lock_is_updated_with_dependencies_next() {
        let dir = project();
        write(dir.path(), "Gemfile_next.lock", &upstream_lock());
        // Only beside the manifest: a nested one is another project's.
        write(dir.path(), "sub/Gemfile_next.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].lock, "Gemfile_next.lock");
        assert_eq!(locks[0].command, "DEPENDENCIES_NEXT=1 bundle install");
    }

    /// #2715: a nested project whose Gemfile loads the root one, and an
    /// Appraisal-style gemfile that does. A nested project that does not
    /// load it, a hidden directory and a lock too deep are left out.
    #[tokio::test]
    async fn a_nested_manifest_that_loads_the_gemfile_ties_its_lock() {
        let dir = project();
        write(
            dir.path(),
            "services/api/Gemfile",
            "eval_gemfile \"../../Gemfile\"\n\ngem \"rake\"\n",
        );
        write(dir.path(), "services/api/Gemfile.lock", &upstream_lock());
        write(
            dir.path(),
            "gemfiles/rails_7.gemfile",
            "eval_gemfile(\"../Gemfile\")\n",
        );
        write(
            dir.path(),
            "gemfiles/rails_7.gemfile.lock",
            &upstream_lock(),
        );
        write(
            dir.path(),
            "services/web/Gemfile",
            "source \"https://rubygems.org\"\n",
        );
        write(dir.path(), "services/web/Gemfile.lock", &upstream_lock());
        write(
            dir.path(),
            ".hidden/Gemfile",
            "eval_gemfile \"../Gemfile\"\n",
        );
        write(dir.path(), ".hidden/Gemfile.lock", &upstream_lock());
        write(
            dir.path(),
            "a/b/c/d/Gemfile",
            "eval_gemfile \"../../../../Gemfile\"\n",
        );
        write(dir.path(), "a/b/c/d/Gemfile.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        let found: Vec<(&str, &str)> = locks
            .iter()
            .map(|lock| (lock.lock.as_str(), lock.command.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "gemfiles/rails_7.gemfile.lock",
                    "BUNDLE_GEMFILE=gemfiles/rails_7.gemfile bundle install"
                ),
                (
                    "services/api/Gemfile.lock",
                    "BUNDLE_GEMFILE=services/api/Gemfile bundle install"
                ),
            ]
        );
    }

    /// A lock is in step once it names the patch: the hosted source ends
    /// in the patch uuid, a vendored copy sits in a directory of that
    /// name, however the lock spells the path to it.
    #[tokio::test]
    async fn a_lock_is_judged_by_the_patch_sources_it_names() {
        let dir = project();
        write(dir.path(), "Gemfile.next", "eval_gemfile \"Gemfile\"\n");
        write(dir.path(), "Gemfile.next.lock", &hosted_lock());
        assert_eq!(names(dir.path(), WIRED).await, [] as [&str; 0]);
        assert_eq!(
            names(dir.path(), Step::Unwired).await,
            ["Gemfile.next.lock"]
        );
        // Two patches wired, one named: still behind.
        let both = [HOSTED, HOSTED_TOO];
        let second = lock(&[&format!(
            "https://patch.socket.dev/patch-registry/gem/tok/{HOSTED_TOO}/"
        )]);
        let own = format!("{second}{}", hosted_lock());
        write(dir.path(), "Gemfile.lock", &own);
        let behind = out_of_step(dir.path(), "Gemfile", &both, WIRED).await;
        assert_eq!(behind.len(), 1);
        // A vendored copy sits in a directory of the patch's name,
        // however the lock spells the path to it.
        let vendored = lock(&[
            "https://rubygems.org/",
            &format!("../../.socket/vendor/gem/{VENDORED}/rack-3.1.24"),
        ]);
        write(dir.path(), "Gemfile.lock", &hosted_lock());
        write(dir.path(), "Gemfile.next.lock", &vendored);
        assert_eq!(
            out_of_step(dir.path(), "Gemfile", &[VENDORED], VENDOR_WIRED).await,
            []
        );
        assert_eq!(
            out_of_step(dir.path(), "Gemfile", &[VENDORED], Step::Unwired)
                .await
                .len(),
            1
        );
        // A patch the project's own lock does not name either (a gem
        // locked as platform builds has a patch per build and one
        // source) keeps no lock behind.
        write(dir.path(), "Gemfile.next.lock", &hosted_lock());
        assert_eq!(out_of_step(dir.path(), "Gemfile", &both, WIRED).await, []);
        // On a dry run the own lock is not written yet: every patch
        // counts, whatever that lock names from earlier runs.
        let dry = Step::Wired {
            written: false,
            on: PatchSource::Registry,
        };
        assert_eq!(
            out_of_step(dir.path(), "Gemfile", &both, dry).await.len(),
            1
        );
        // And so it does when the own lock names none of them.
        write(dir.path(), "Gemfile.lock", &upstream_lock());
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        assert_eq!(
            out_of_step(dir.path(), "Gemfile", &both, WIRED).await.len(),
            1
        );
        // No patch asked about: nothing is out of step.
        assert_eq!(out_of_step(dir.path(), "Gemfile", &[], WIRED).await, []);
    }

    /// Both modes put the patch uuid in their source. After a switch of
    /// mode, a lock that still names the other mode's source of the same
    /// patch is behind (#2923).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_lock_on_the_other_modes_source_of_the_patch_is_behind() {
        let dir = project();
        let vendored = lock(&[
            "https://rubygems.org/",
            &format!(".socket/vendor/gem/{HOSTED}/rack-3.1.24"),
        ]);
        std::os::unix::fs::symlink("Gemfile", dir.path().join("Gemfile.next")).unwrap();
        // Hosted to vendored: the manifest's lock is on the vendored copy.
        write(dir.path(), "Gemfile.lock", &vendored);
        write(dir.path(), "Gemfile.next.lock", &hosted_lock());
        assert_eq!(names(dir.path(), VENDOR_WIRED).await, ["Gemfile.next.lock"]);
        // A dry run of the switch, over the pair as it is before it.
        write(dir.path(), "Gemfile.lock", &hosted_lock());
        let dry = Step::Wired {
            written: false,
            on: PatchSource::VendoredCopy,
        };
        assert_eq!(names(dir.path(), dry).await, ["Gemfile.next.lock"]);
        // Vendored to hosted.
        write(dir.path(), "Gemfile.next.lock", &vendored);
        assert_eq!(names(dir.path(), WIRED).await, ["Gemfile.next.lock"]);
        let dry = Step::Wired {
            written: false,
            on: PatchSource::Registry,
        };
        write(dir.path(), "Gemfile.lock", &vendored);
        assert_eq!(names(dir.path(), dry).await, ["Gemfile.next.lock"]);
        // The undo of either mode: a lock on either source is ahead.
        assert_eq!(
            names(dir.path(), Step::Unwired).await,
            ["Gemfile.next.lock"]
        );
        write(dir.path(), "Gemfile.next.lock", &hosted_lock());
        assert_eq!(
            names(dir.path(), Step::Unwired).await,
            ["Gemfile.next.lock"]
        );
        // A patch the own lock holds on the other mode's source is one
        // the manifest is not on: it keeps no lock behind.
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        assert_eq!(names(dir.path(), WIRED).await, [] as [&str; 0]);
        write(dir.path(), "Gemfile.lock", &hosted_lock());
        assert_eq!(names(dir.path(), VENDOR_WIRED).await, [] as [&str; 0]);
    }

    /// The source is told by its shape, not by the uuid alone: a
    /// registry is a URL that holds the uuid, a vendored copy is a path
    /// through `.socket/vendor/gem/<uuid>`.
    #[test]
    fn a_remote_is_one_modes_source_by_its_shape() {
        let (registry, copy) = (PatchSource::Registry, PatchSource::VendoredCopy);
        let url = format!("https://patch.socket.dev/patch-registry/gem/tok/{HOSTED}/");
        assert!(registry.is_named_by(&url, HOSTED));
        assert!(registry.is_named_by(url.trim_end_matches('/'), HOSTED));
        assert!(registry.is_named_by(&url.to_uppercase().replace("HTTPS", "https"), HOSTED));
        assert!(!copy.is_named_by(&url, HOSTED));
        assert!(!registry.is_named_by(&url, VENDORED));
        // A registry whose address does not end in the patch uuid.
        let index = format!("https://repo.example/gems/tok/{HOSTED}/index/");
        assert!(registry.is_named_by(&index, HOSTED));
        assert!(!copy.is_named_by(&index, HOSTED));
        // A URL to a vendored directory is no path Bundler loads a copy
        // from.
        let served = format!("https://repo.example/.socket/vendor/gem/{HOSTED}/rack-3.1.24");
        assert!(!copy.is_named_by(&served, HOSTED));
        for path in [
            format!(".socket/vendor/gem/{HOSTED}/rack-3.1.24"),
            format!("../../.socket/vendor/gem/{HOSTED}/rack-3.1.24"),
            format!("..\\..\\.socket\\vendor\\gem\\{HOSTED}\\rack-3.1.24"),
            format!(".socket/vendor/gem/{HOSTED}"),
        ] {
            assert!(copy.is_named_by(&path, HOSTED), "{path}");
            assert!(!registry.is_named_by(&path, HOSTED), "{path}");
            assert!(!copy.is_named_by(&path, VENDORED), "{path}");
        }
        // Another ecosystem's vendored directory, or a path that only
        // ends in the uuid, is no vendored gem copy.
        assert!(!copy.is_named_by(&format!(".socket/vendor/npm/{HOSTED}/rack"), HOSTED));
        assert!(!copy.is_named_by(&format!("gems/{HOSTED}"), HOSTED));
    }

    /// A `gems.rb` project: `gems.locked` is its own lock, and bootboot's
    /// second lock is `gems.rb_next.lock`.
    #[tokio::test]
    async fn a_gems_rb_project_names_its_own_locks() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "gems.rb", "source \"https://rubygems.org\"\n");
        write(dir.path(), "gems.locked", &hosted_lock());
        write(dir.path(), "gems.rb_next.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "gems.rb").await;
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].lock, "gems.rb_next.lock");
        assert_eq!(other_locks(dir.path(), "Gemfile").await, []);
    }

    /// The project's own lock reached through a link is not another lock:
    /// a `gems.rb` project with `Gemfile` and `Gemfile.lock` kept as
    /// compatibility links.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_own_lock_through_a_link_is_not_another_lock() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "gems.rb", "source \"https://rubygems.org\"\n");
        write(dir.path(), "gems.locked", &hosted_lock());
        symlink("gems.rb", dir.path().join("Gemfile")).unwrap();
        symlink("gems.locked", dir.path().join("Gemfile.lock")).unwrap();
        assert_eq!(other_locks(dir.path(), "gems.rb").await, []);
        assert_eq!(other_locks(dir.path(), "Gemfile").await, []);
    }

    /// The warning prints a command with the manifest's path in it, and
    /// the checkout chooses that path: one a shell would read as more
    /// than a path is not named.
    #[tokio::test]
    async fn a_path_a_shell_would_split_is_not_named() {
        let dir = project();
        let loads = "eval_gemfile \"../Gemfile\"\n";
        for name in [
            "x;touch pwned;.gemfile",
            "with space.gemfile",
            "$(id).gemfile",
        ] {
            write(dir.path(), &format!("gemfiles/{name}"), loads);
            write(
                dir.path(),
                &format!("gemfiles/{name}.lock"),
                &upstream_lock(),
            );
        }
        let safe = "gemfiles/rails-7.1+pg@next.gemfile";
        write(dir.path(), safe, loads);
        write(dir.path(), &format!("{safe}.lock"), &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        let named: Vec<&str> = locks.iter().map(|lock| lock.lock.as_str()).collect();
        assert_eq!(named, ["gemfiles/rails-7.1+pg@next.gemfile.lock"]);
    }

    /// The manifest judged is the one Bundler loads: a project with only a
    /// `gems.rb` is judged by it, and one whose Bundler is pointed at
    /// another file is not judged at all (the writers refuse it).
    #[tokio::test]
    async fn the_details_go_by_the_manifest_bundler_loads() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "gems.rb", "source \"https://rubygems.org\"\n");
        write(dir.path(), "gems.locked", &hosted_lock());
        write(dir.path(), "gems.rb_next.lock", &upstream_lock());
        let wired = WIRED;
        let default = LoadedManifest::Default;
        assert_eq!(
            details_for(dir.path(), &default, &[HOSTED], wired)
                .await
                .len(),
            1
        );
        let elsewhere = LoadedManifest::Unsupported {
            value: "Gemfile.next".into(),
            by: GemfileSetting::AppConfig,
        };
        assert_eq!(
            details_for(dir.path(), &elsewhere, &[HOSTED], wired).await,
            [] as [&str; 0]
        );
    }

    /// A `BUNDLE_GEMFILE` in the project's `.bundle/config` outranks the
    /// environment variable, so the command names the second manifest
    /// with `--gemfile`, which outranks both. One set anywhere else loses
    /// to the environment, and bootboot's lock has no manifest to name.
    #[tokio::test]
    async fn a_gemfile_pinned_in_the_app_config_is_overridden_by_flag() {
        let dir = project();
        write(dir.path(), "Gemfile.next", "eval_gemfile \"Gemfile\"\n");
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        write(dir.path(), "Gemfile_next.lock", &upstream_lock());
        let wired = WIRED;
        let commands = |details: Vec<String>| -> Vec<String> {
            details
                .iter()
                .map(|detail| detail.rsplit('`').nth(1).unwrap().to_string())
                .collect()
        };
        let configured = |by| LoadedManifest::Configured {
            manifest: "Gemfile",
            by,
        };
        let pinned = configured(GemfileSetting::AppConfig);
        assert_eq!(
            commands(details_for(dir.path(), &pinned, &[HOSTED], wired).await),
            [
                "bundle install --gemfile=Gemfile.next",
                "DEPENDENCIES_NEXT=1 bundle install"
            ]
        );
        for loaded in [
            LoadedManifest::Default,
            configured(GemfileSetting::Env),
            configured(GemfileSetting::GlobalConfig),
        ] {
            assert_eq!(
                commands(details_for(dir.path(), &loaded, &[HOSTED], wired).await),
                [
                    "BUNDLE_GEMFILE=Gemfile.next bundle install",
                    "DEPENDENCIES_NEXT=1 bundle install"
                ],
                "{loaded:?}"
            );
        }
    }

    /// Only the project is searched: a directory link that leaves it is
    /// not followed, and a lock or a manifest that is a link to a file
    /// outside it is not named. A link that stays inside is followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_out_of_the_project_is_not_followed() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("proj");
        write(&root, "Gemfile", "source \"https://rubygems.org\"\n");
        write(&root, "Gemfile.lock", &hosted_lock());
        let loads = format!("eval_gemfile \"{}\"\n", root.join("Gemfile").display());
        // A directory outside, linked in.
        write(outer.path(), "outside/Gemfile", &loads);
        write(outer.path(), "outside/Gemfile.lock", &upstream_lock());
        symlink(outer.path().join("outside"), root.join("linked")).unwrap();
        // A lock and a manifest outside, linked in one by one.
        write(outer.path(), "far.gemfile", &loads);
        write(outer.path(), "far.gemfile.lock", &upstream_lock());
        symlink(outer.path().join("far.gemfile"), root.join("far.gemfile")).unwrap();
        symlink(
            outer.path().join("far.gemfile.lock"),
            root.join("far.gemfile.lock"),
        )
        .unwrap();
        write(&root, "near.gemfile.lock", &upstream_lock());
        symlink(outer.path().join("far.gemfile"), root.join("near.gemfile")).unwrap();
        // A directory inside, linked under another name.
        write(&root, "real/Gemfile", "eval_gemfile \"../Gemfile\"\n");
        write(&root, "real/Gemfile.lock", &upstream_lock());
        symlink("real", root.join("alias")).unwrap();
        let locks = other_locks(&root, "Gemfile").await;
        let named: Vec<&str> = locks.iter().map(|lock| lock.lock.as_str()).collect();
        assert_eq!(named, ["alias/Gemfile.lock", "real/Gemfile.lock"]);
    }

    /// The nearest directories are searched first, so a deep tree cannot
    /// use up the budget before a shallow lock is found.
    #[tokio::test]
    async fn shallow_directories_are_searched_first() {
        let dir = project();
        for i in 0..40 {
            for j in 0..60 {
                std::fs::create_dir_all(dir.path().join(format!("aaa/d{i}/e{j}"))).unwrap();
            }
        }
        assert!(40 * 60 > SEARCH_DIRS);
        write(dir.path(), "zzz/Gemfile", "eval_gemfile \"../Gemfile\"\n");
        write(dir.path(), "zzz/Gemfile.lock", &upstream_lock());
        let locks = other_locks(dir.path(), "Gemfile").await;
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].lock, "zzz/Gemfile.lock");
    }

    /// The warnings name the lock, why it is tied, and the command.
    #[tokio::test]
    async fn the_details_name_the_lock_and_the_command() {
        let dir = project();
        write(dir.path(), "Gemfile.next", "eval_gemfile \"Gemfile\"\n");
        write(dir.path(), "Gemfile.next.lock", &upstream_lock());
        let lock = other_locks(dir.path(), "Gemfile").await.remove(0);
        for detail in [lock.behind_detail("Gemfile"), lock.ahead_detail("Gemfile")] {
            assert!(
                detail.starts_with("Gemfile.next.lock is also resolved from Gemfile"),
                "{detail}"
            );
            assert!(
                detail.ends_with(
                    "Run `BUNDLE_GEMFILE=Gemfile.next bundle install` and commit \
                     Gemfile.next.lock"
                ),
                "{detail}"
            );
        }
    }
}
