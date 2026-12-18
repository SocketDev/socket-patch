//! Lockfile discovery of Socket-patched dependency references — the input
//! side of manifest-less VEX.
//!
//! `scan --mode hosted` rewrites a project's lockfiles so a patched
//! dependency resolves from Socket's patch server; `vendor` / `scan --mode
//! vendored` rewire them onto committed `.socket/vendor/<eco>/<uuid>/…`
//! artifacts. Either way the patch uuid is recoverable from the wired string
//! itself, which is what lets `socket-patch vex` attest a project with NO
//! `.socket/manifest.json` — and possibly no `.socket/vendor` ledgers either
//! (a GitHub-app PR, a clone of a repo that never committed them).
//!
//! [`discover_patched_refs`] reads every supported lockfile / package-manager
//! config at the project ROOT and returns one [`PatchedRef`] per wired
//! `(package, patch)` pair, plus [`Diag`]nostics for files or references it
//! could not use. It is read-only, never touches the network, and never
//! panics on malformed input: every file here is committed, tamper-able data,
//! so each value is validated fail-closed (canonical uuid grammar, path-safe
//! coordinates, root-anchored vendor paths, a Socket host allowlist for
//! hosted URLs) before it becomes a ref.
//!
//! A ref is an attestation INPUT, never an attestation by itself: the CLI
//! (`commands/vex.rs`) still needs a patch record whose uuid AND purl match
//! the ref (manifest, ledgers, or the patch API), and hash evidence — the
//! committed vendored artifact, or the installed tree when one is present.
//! The refs also serve as the WIRING-LIVENESS proof for ledger entries: a
//! vendor/redirect ledger record only attests while some lockfile still
//! references it.
//!
//! Discovery and the lock inventory (`vendor::lock_inventory`: scan's
//! lockfile supplement, the vendored fetch inventory) read each format
//! through ONE shared reader that yields EVERY entry, Socket-owned ones
//! included: the npm-family entry models in `lock_inventory`
//! (`npm_install_entries`, `PnpmLock::packages`, `yarn::classic_entries` /
//! `berry_entries`, `BunLockb::parse_packages`, `vlt::vlt_lock_model`) and,
//! for the other formats, the readers the writers own (`cargo_lock` /
//! `cargo_config`, `go_mod_edit` / `go_sum_edit`, `formats::gem`,
//! `formats::composer`, the
//! `utils::python_lock` / `poetry_lock` / `requirements` / `hatch` readers,
//! `formats::maven`, `nuget_config` / `nuget_feed`). The inventory's registry
//! views drop the Socket-owned entries (they feed registry discovery and
//! fetches); the extractors here classify and validate exactly those. File
//! selection and I/O stay with each consumer: discovery reads every present
//! file through its recognizing ctx (rules 1, 2, 11), the inventory keeps its
//! precedence chains and silent guarded reads.
//!
//! # Extractor contract
//!
//! One submodule per package-manager group — [`npm`] (package-lock /
//! npm-shrinkwrap, pnpm modern + legacy), [`yarn`] (classic + berry),
//! [`bun`] (`bun.lock` text + `bun.lockb`), [`vlt`] (`vlt-lock.json`),
//! [`cargo`], [`golang`], [`pypi_locks`] (uv.lock, poetry.lock, pdm.lock,
//! pylock.toml),
//! [`pypi_other`] (Pipfile.lock, requirements*.txt, hatch), [`gem`],
//! [`composer`], [`maven`], [`nuget`], [`deno`]. Each exports exactly
//!
//! ```ignore
//! pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery)
//! ```
//!
//! and is called once, in a fixed order, by [`discover_patched_refs_with`].
//! The rules below let the extractors be written independently:
//!
//! 1. **Root-only, every file.** Read only the files named in the extractor's
//!    own docs, relative to [`DiscoverCtx::root`] (the same scope as
//!    `lock_inventory`; nested workspace lockfiles are a documented non-goal
//!    except where a root lock already describes them). Read EVERY supported
//!    file that is present — never an either/or precedence chain like the
//!    inventory's pypi chain: the hosted rewriter edits every candidate file
//!    it finds, so a lock another lock "shadows" may still wire a patch.
//! 2. **Guarded reads only**: [`DiscoverCtx::read_text`] /
//!    [`DiscoverCtx::read_bytes`] (FIFO-safe; a missing file is a silent
//!    `None`, an unreadable one records [`DIAG_LOCKFILE_UNREADABLE`]).
//! 3. **Fail-soft.** A malformed FILE records [`DIAG_LOCKFILE_UNPARSEABLE`]
//!    and yields nothing from that file; a recognizably Socket-shaped entry
//!    that fails validation records [`DIAG_REF_INVALID`] (or
//!    [`DIAG_REF_UNATTRIBUTABLE`] when a Socket uuid cannot be tied to one
//!    artifact); an ordinary registry entry is skipped silently. Never
//!    panic, never `unwrap` on file data, bound every recursion.
//! 4. **Hosted identity** comes ONLY from [`DiscoverCtx::hosted_uuid`] (the
//!    Socket host allowlist + last-canonical-uuid-segment rule of
//!    [`crate::origin::hosted_patch_uuid`]) — except identities
//!    that are not URLs: Go's `patch.socket.dev/gopatch/<uuid>` module path
//!    ([`crate::vendor::go_mod_edit::HOSTED_GO_MODULE_PREFIX`]) and the
//!    `socket-patch-<uuid>` registry / repository / source names
//!    ([`socket_patch_name_uuid`]).
//! 5. **Vendored identity** comes ONLY from [`vendor_ref`] (a root-anchored
//!    `.socket/vendor/<eco>/<uuid>/<leaf>` string, leaf taken literally),
//!    [`vendor_ref_decorated`] (only where the format defines `#` / `::`
//!    decorations: yarn classic, berry, url-form pip / Hatch references) or
//!    [`vendor_uuid_dir`] (strings that end at the uuid dir —
//!    maven repository urls, nuget feed paths). A lock location that may be
//!    either kind goes through [`DiscoverCtx::locate`], which computes the
//!    vendored path, the hosted uuid (rule 4) and the decorated-leaf check
//!    once; each extractor keeps its own decision order over the result.
//! 6. **Purls** are built with the validating builders ([`npm_purl`],
//!    [`pypi_purl`], [`simple_purl`], [`golang_purl`], [`composer_purl`],
//!    [`maven_purl`]) and name the package the entry REPLACES — the lock
//!    entry's own coordinates, never the artifact's. [`Discovery::push`]
//!    canonicalizes them ([`canonical_base_purl`]: no qualifiers, pypi PEP
//!    503 names).
//! 7. **Emit** through [`Discovery::push`] with [`PatchedRef::hosted`] /
//!    [`PatchedRef::vendored`]; push re-validates (an invalid ref becomes a
//!    diagnostic) and dedupes. `source_file` is the root-relative name of the
//!    file the reference was read from.
//! 8. **Integrity.** Set `locked_integrity` whenever the lock pins the
//!    artifact bytes. For hosted refs set `integrity_required` iff a
//!    pin-less entry in this lock state is not Socket-written: the
//!    format's hosted rewriter always writes a pin there, and no tool
//!    legitimately drops it. Such an entry must not use the not-installed
//!    lockfile basis (see [`PatchedRef::lockfile_basis_ok`]). The choice
//!    may depend on the lock state (a gem lock without `CHECKSUMS`, a Go
//!    pin `go mod tidy` pruned to its `/go.mod` line); document it in the
//!    extractor. Vendored refs ignore it (the artifact is
//!    hashed).
//! 9. **Tests** live in the extractor's own file and use the `testing`
//!    module below (`Project` tempdir builder with fixture copy,
//!    `hosted_url`, `assert_refs`, the `UUID_*` / `TOKEN` constants). Use the
//!    committed redirect fixtures (`tests/fixtures/redirect/<eco>/<flavor>/
//!    <case>/expected/`) for hosted shapes and the real-package-manager
//!    fixtures (`tests/fixtures/{pnpm-hosted,poetry,pdm-native,pipenv,
//!    bun-lockb}/…`) where they exist; include negative cases (non-Socket
//!    host carrying a uuid, placeholder tokens, uuid-shaped grant token,
//!    path traversal in a vendored leaf). `Project::run` asserts that every
//!    emitted ref's uuid was recognized (rule 11). The committed fixture
//!    projects are also pinned end to end by a golden snapshot of the full
//!    discovery output (`testing::golden`,
//!    `tests/fixtures/vex-discover-golden/`): an output change shows up as a
//!    golden diff to review (`SOCKET_PATCH_UPDATE_GOLDEN=1` regenerates).
//! 10. **Pins, not definitions; what the package manager READS.** Emit a
//!     ref only where the file routes THIS package's resolution (a lock
//!     entry, a `Cargo.toml` `registry = "socket-patch-<U>"`, a nuget
//!     `<packageSource>` mapping, a pom `-socket.<hex8>` dependency version)
//!     — never from a registry / index / source DEFINITION alone
//!     (`.cargo/config.toml` `[registries]`, nuget `<add key>`, pom
//!     `<repository>`, uv index tables, `.npmrc`), which survives a reverted
//!     pin (the ledger fallback [`hosted_wiring_in_files`] applies the same
//!     rule). Skip sections the package manager ignores (npm's v2
//!     `dependencies` mirror when `packages` exists). Do NOT resolve
//!     precedence between files: emit what every file wires — the CLI gates
//!     a package wired to several uuids as `wiring_conflict`, and the
//!     orchestrator drops a ref another lock CONTESTS by resolving the same
//!     package elsewhere (extractors report those entries through
//!     [`Discovery::resolved_elsewhere`]; see `contest_across_locks`). Once an
//!     extractor recognizes a uuid, discovery is AUTHORITATIVE for it (a
//!     ledger record for that uuid is live only if a ref wires the same
//!     purl), so a ref with the wrong purl unwires a correct ledger.
//! 11. **Recognition is automatic, and authority follows it.** Every file
//!     read through [`DiscoverCtx::read_text`] / [`DiscoverCtx::read_bytes`]
//!     is swept for the Socket patch identities it MENTIONS — root-anchored
//!     or not `.socket/vendor/<eco>/<uuid>` paths, Socket-host patch URLs
//!     (plain, `\/`-escaped, wholly percent-encoded, `sparse+`-prefixed; every
//!     canonical-uuid segment), `patch.socket.dev/gopatch/<uuid>` module
//!     paths — into [`Discovery::recognized`], whether or not the extractor
//!     accepts them. A ledger claim for a recognized uuid is decided by the
//!     refs ALONE ([`Discovery::hosted_claim`] / [`Discovery::vendored_claim`]):
//!     an entry an extractor rejects with a diagnostic (an orphaned berry
//!     entry, an inert Go replace, a reverted cargo pin, a uv lock its
//!     pyproject does not confirm, a shadowed maven pin, an unattributable
//!     nuget source) or skips because the package manager does not read it
//!     (npm's v2 mirror, `inBundle` / `link` entries, commented-out lines,
//!     an unparseable lock) can never be resurrected as live wiring from the
//!     same raw text by the hosted ledger's fallback
//!     ([`hosted_wiring_in_files`]), which only ever sees uuids no read
//!     file mentions (formats nothing reads, patch servers outside the host
//!     allowlist); the vendor ledger has no such fallback
//!     ([`Discovery::vendor_entry_live`]). So extractors get this for free
//!     — they cannot forget it —
//!     as long as they read content ONLY through the ctx helpers (an
//!     architecture test in this module enforces it) and sweep a file the
//!     package manager IGNORES in favor of a sibling with
//!     [`DiscoverCtx::recognize_ignored`] (its stale identities are dead
//!     too). `socket-patch-<uuid>` registry / repository / source NAMES are
//!     host-independent — a staging registry reuses the grammar — so they
//!     are never swept: they count through an emitted ref, or through
//!     [`DiscoverCtx::recognize_paired_name`] when the extractor rejects a
//!     name whose own element (a maven `<repository>`, a nuget `<add>`) is
//!     on the Socket host but names another patch.
//! 12. **npm-family extractors iterate the entry models only.** The npm,
//!     pnpm, yarn, bun and vlt extractors walk the `lock_inventory` entry
//!     models, never the grammar primitives those wrap (`scan_blocks`, the
//!     pnpm grammar's `entries` / `resolution`, `bun_lock_text`'s section
//!     reader, `BunLockb::parse`, `vlt_lock_text`'s sniff and DepID split)
//!     nor a parser of their own (a JSON read of `bun.lock` or
//!     `vlt-lock.json`), so discovery and the inventory see one entry walk
//!     per format (an architecture test in this module enforces it).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::crawlers::Ecosystem;
use crate::patch::path_safety::is_canonical_uuid;
use crate::utils::purl_key::canonical_base_purl;
use crate::utils::purl_key::PurlKey;
use crate::vendor::go_mod_edit::HOSTED_GO_MODULE_PREFIX;
use crate::vendor::lock_inventory::{
    inventory_project_every_lock, lookup, LockIntegrity, LockfileEntry, SourceKind,
};
use crate::vendor::path::{ecosystem_dir_for_purl, ECOSYSTEM_DIRS, VENDOR_DIR};
use crate::vendor::state::VendorEntry;

use crate::origin::{HostedPatch, OriginPolicy};
// The origin helpers the extractors use, re-exported so they import every
// identity helper from here (the architecture guard below bans
// `crate::origin::` in extractor files: hosted identity comes only from
// `DiscoverCtx::hosted_uuid`).
pub(crate) use crate::origin::{
    mentions_vendor_dir, names_vendor_dir, npm_vendored_tarball_names, root_anchored_spelling,
    socket_patch_name_uuid, LocateOpts, Located, Wired, SOCKET_PATCH_SERVER_HOST,
};
pub use crate::origin::{
    strip_leaf_suffix, vendor_ref, vendor_ref_decorated, vendor_uuid_dir, vendored_leaf_purl,
    VendorRef,
};

pub(crate) mod bazel_maven;
pub(crate) mod bun;
pub(crate) mod cargo;
pub(crate) mod composer;
pub(crate) mod deno;
pub(crate) mod gem;
pub use gem::manifest_source_pins as gem_manifest_source_pins;
pub(crate) mod golang;
pub(crate) mod gradle;
pub(crate) mod maven;
pub(crate) mod npm;
pub(crate) mod nuget;
pub(crate) mod pypi_locks;
pub(crate) mod pypi_other;
pub(crate) mod sbt;
pub use sbt::{
    DIAG_SBT_OWNED_FILE_MODIFIED, DIAG_SBT_RESOLUTION_UNVERIFIED, DIAG_VENDORED_TREE_MISSING,
};
pub(crate) mod user_patched;
pub(crate) mod vlt;
pub(crate) mod yarn;

// ── diagnostics ──────────────────────────────────────────────────────────

/// A supported lockfile/config exists but could not be read (permissions, a
/// FIFO/device squatting the name, non-UTF-8 text).
pub const DIAG_LOCKFILE_UNREADABLE: &str = "lockfile_unreadable";
/// A supported lockfile/config was read but is not valid for its format;
/// nothing is discovered from it.
pub const DIAG_LOCKFILE_UNPARSEABLE: &str = "lockfile_unparseable";
/// A Socket-shaped reference (hosted URL on the patch server, a
/// `.socket/vendor/` path) failed validation — unsafe coordinates, a
/// non-canonical uuid, an artifact leaf that names a different package, a
/// vendor path that escapes the project root.
pub const DIAG_REF_INVALID: &str = "patched_ref_invalid";
/// A Socket patch uuid is present but cannot be tied to exactly one
/// artifact (a maven `socket-patch-<uuid>` repository with no suffixed
/// dependency version, a nuget source with no package mapping).
pub const DIAG_REF_UNATTRIBUTABLE: &str = "patched_ref_unattributable";

/// Which install tree of its file a record belongs to: the install-tree
/// key is the file (its [`Discovery::install_trees`] root) plus this part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TreePart {
    /// The file's own tree (every format but the one below).
    #[default]
    File,
    /// pnpm 11+'s env lockfile document (config dependencies, the pinned
    /// package manager), which installs apart from the project's
    /// `node_modules`: its own tree (owner decision, lock-model divergence
    /// N4). Its wiring never exempts the project document in
    /// [`Discovery::contest_across_locks`], and that contest skips it both
    /// ways: no other lock decides a config dependency, and a config
    /// dependency decides no other lock's ref. Within the document the
    /// same-lock rules apply. Its entries never contest the project
    /// document's refs, but the project document's copies DO withhold its
    /// refs ([`TreePart::withheld_by`], owner decision on #2009).
    PnpmEnv,
}

impl TreePart {
    /// Whether a copy of a package installed in tree `copy` of a ref's own
    /// file withholds that ref (`self`): a copy in the same tree does, and
    /// so does a pnpm lock's project document copy for a ref in the env
    /// document of the same lock. A VEX statement covers the release, not
    /// one install tree, so attesting a config dependency's wiring while
    /// the project's `node_modules` installs the same `name@version` from
    /// the registry, a `file:` copy or a bundled copy would claim the
    /// release is fixed where it is not (owner decision on #2009). The
    /// reverse does not hold: the env document's copies install into
    /// pnpm's config store only and withhold no project ref.
    pub(crate) fn withheld_by(self, copy: TreePart) -> bool {
        self == copy || (self == TreePart::PnpmEnv && copy == TreePart::File)
    }

    /// How diagnostics name this tree of root-relative `file`:
    /// `<file> (env lockfile)` for the env document, else `file`.
    pub(crate) fn label(self, file: &str) -> String {
        match self {
            TreePart::File => file.to_string(),
            TreePart::PnpmEnv => format!("{file} (env lockfile)"),
        }
    }
}

impl From<crate::formats::pnpm::PnpmDocument> for TreePart {
    fn from(document: crate::formats::pnpm::PnpmDocument) -> Self {
        match document {
            crate::formats::pnpm::PnpmDocument::Project => TreePart::File,
            crate::formats::pnpm::PnpmDocument::Env => TreePart::PnpmEnv,
        }
    }
}

/// One non-fatal discovery finding. The CLI surfaces each as a run warning
/// (`code` is the stable routing tag, `file` the root-relative source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    pub code: &'static str,
    pub file: PathBuf,
    pub detail: String,
}

// ── refs ─────────────────────────────────────────────────────────────────

/// How a discovered dependency is wired to its Socket patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum WiringMode {
    /// The lock resolves the dependency from Socket's patch server
    /// (`scan --mode hosted`). The bytes are remote until install.
    Hosted,
    /// The lock/config consumes a committed `.socket/vendor/<eco>/<uuid>/…`
    /// artifact (`vendor`, `scan --mode vendored`).
    Vendored,
}

/// One `(package, patch)` pair a project file wires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedRef {
    /// Canonical base purl of the dependency the patch REPLACES (no
    /// qualifiers; pypi names PEP 503-canonical — see
    /// [`canonical_base_purl`]).
    pub purl: String,
    /// The patch uuid (canonical grammar, enforced by [`Discovery::push`]).
    pub uuid: String,
    pub mode: WiringMode,
    /// Root-relative file the reference was read from.
    pub source_file: PathBuf,
    /// [`WiringMode::Vendored`] only: the root-relative artifact path
    /// (`.socket/vendor/<eco>/<uuid>/<leaf>`, the `VendorArtifact::path`
    /// shape) the wiring consumes. `None` for hosted refs.
    pub artifact_rel: Option<String>,
    /// The content pin the lock records for the wired artifact, if any.
    /// Never `Some(LockIntegrity::None)` (push normalizes it to `None`).
    pub locked_integrity: Option<LockIntegrity>,
    /// Hosted only: in this lock state the hosted rewriter always writes an
    /// integrity pin and no tool legitimately drops it, so a missing
    /// `locked_integrity` means the entry was not Socket-written
    /// (hand-edited / degraded) and must not be attested from the lockfile
    /// alone.
    pub integrity_required: bool,
    /// Hosted only: the Socket URL (artifact, registry index, or source url)
    /// the reference was recovered from, for diagnostics.
    pub url: Option<String>,
    /// Hosted yarn classic only: the pinned block yarn 1 installs the
    /// package from, whose dependency sub-maps decide which dependencies
    /// install beside it (#1538).
    pub yarn_classic_block: Option<ClassicPinnedBlock>,
    /// The install tree of `source_file` the wiring is in ([`TreePart`]).
    pub part: TreePart,
}

/// A hosted yarn classic pin's lock block, as lock-only VEX reads it
/// (#1538). Yarn 1 installs the dependencies the block's `dependencies:` /
/// `optionalDependencies:` sub-maps name, each through a block of its own,
/// not the ones the patched tarball's `package.json` declares: a pin an
/// earlier release wrote without rewriting the sub-maps (#1462) installs
/// the patched package beside the old dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassicPinnedBlock {
    lines: Vec<String>,
    /// Every descriptor the sub-maps name keys a block of the lock.
    sub_maps_locked: bool,
}

impl ClassicPinnedBlock {
    /// The block of `lines`, in a lock whose keys hold the patterns
    /// `locked`.
    pub(crate) fn new(lines: &[String], locked: &std::collections::HashSet<&str>) -> Self {
        use crate::formats::yarn::classic_deps::block_dep_descriptors;
        ClassicPinnedBlock {
            lines: lines.to_vec(),
            sub_maps_locked: block_dep_descriptors(lines)
                .iter()
                .all(|d| locked.contains(d.as_str())),
        }
    }

    /// Whether yarn 1 installs, from this block, exactly the dependency
    /// maps the patched package's `package.json` (`pkg`) declares, each
    /// one locked.
    pub fn installs_dependencies_of(&self, pkg: &serde_json::Value) -> bool {
        self.sub_maps_locked
            && crate::formats::yarn::classic_deps::dep_maps_declare(&self.lines, pkg)
    }
}

impl PatchedRef {
    /// A hosted ref. `uuid` must come from [`DiscoverCtx::hosted_uuid`] (or a
    /// non-URL identity checked with [`is_canonical_uuid`] / [`socket_patch_name_uuid`]).
    pub fn hosted(
        purl: String,
        uuid: String,
        source_file: &str,
        url: Option<&str>,
        locked_integrity: Option<LockIntegrity>,
        integrity_required: bool,
    ) -> Self {
        PatchedRef {
            purl,
            uuid,
            mode: WiringMode::Hosted,
            source_file: PathBuf::from(source_file),
            artifact_rel: None,
            locked_integrity,
            integrity_required,
            url: url.map(str::to_string),
            yarn_classic_block: None,
            part: TreePart::File,
        }
    }

    /// This ref, in install tree `part` of its file.
    pub(crate) fn in_part(mut self, part: TreePart) -> Self {
        self.part = part;
        self
    }

    /// A vendored ref for the artifact `vref` names.
    pub fn vendored(
        purl: String,
        vref: &VendorRef,
        source_file: &str,
        locked_integrity: Option<LockIntegrity>,
    ) -> Self {
        PatchedRef {
            purl,
            uuid: vref.uuid.clone(),
            mode: WiringMode::Vendored,
            source_file: PathBuf::from(source_file),
            artifact_rel: Some(vref.artifact_rel.clone()),
            locked_integrity,
            integrity_required: false,
            url: None,
            yarn_classic_block: None,
            part: TreePart::File,
        }
    }

    /// Whether this ref may be attested from the lockfile wiring ALONE when
    /// no installed tree exists yet (the not-installed hosted basis — the
    /// same evidence the in-run `scan --mode hosted --vex` uses: the Socket
    /// host allowlist fixes WHERE the bytes come from, and the lock's pin
    /// fixes WHICH bytes). Vendored refs never use it: their artifact is
    /// hashed instead.
    pub fn lockfile_basis_ok(&self) -> bool {
        self.mode == WiringMode::Hosted
            && (self.locked_integrity.is_some() || !self.integrity_required)
    }
}

/// A Socket patch identity that a file discovery READ mentions — whether or
/// not any extractor accepted it as a ref (rule 11 of the module docs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Recognized {
    pub uuid: String,
    /// [`WiringMode::Vendored`] for a `.socket/vendor/<eco>/<uuid>` path,
    /// [`WiringMode::Hosted`] for a Socket-host url or Go module path.
    pub mode: WiringMode,
    /// Root-relative file that mentions it.
    pub file: PathBuf,
}

/// A Socket pin that routes EVERY version of one package to a patch but
/// cannot name the version, because the project has no lock to fix it: a
/// cargo `Cargo.toml` `registry = "socket-patch-<U>"` pin, a nuget exclusive
/// exact-id `<packageSourceMapping>`. Both are the hosted rewriter's
/// ordinary output for a lockless project, and the patch registry they
/// route to serves only the patched version, so the pin is live wiring for
/// a ledger record that supplies the exact version — never a ref on its own
/// (there is no version to attest). See [`Discovery::hosted_claim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockedPin {
    /// The purl type (`cargo`, `nuget`).
    pub ecosystem: String,
    /// The package name as the pin spells it.
    pub name: String,
    pub uuid: String,
    /// Root-relative file carrying the pin.
    pub file: PathBuf,
    /// Version requirements the pinning declarations carry (cargo's
    /// `version = "…"`); a ledger version must satisfy every one. Empty =
    /// none to check (nuget: the csproj `Version` is only a minimum).
    pub version_reqs: Vec<String>,
    /// Requirements of the package's OTHER declarations, which carry no
    /// pin (cargo: a member's `serde = "0.9"` beside the root's pinned
    /// `serde = "1"`). The hosted rewriter pins every declaration whose
    /// requirement accepts the patched version, so one that accepts a
    /// ledger version means the pin does not reach it: a ledger version must
    /// satisfy none of these.
    pub excluded_reqs: Vec<String>,
    /// The Socket index url the pin routes to (the nuget source value, the
    /// cargo registry's `index`): its grant-token segment is part of this
    /// pin, not other hosted wiring.
    pub index_url: Option<String>,
}

impl UnlockedPin {
    /// Whether this pin routes `purl` (any spelling) to patch `uuid`.
    fn covers(&self, purl: &str, uuid: &str) -> bool {
        self.uuid == uuid && self.routes(purl)
    }

    /// Whether this pin routes `purl` (any spelling, exact version) to its
    /// patch: the package matches and the version satisfies every
    /// requirement the pin declares. The rollout's recorded view reads a
    /// lockless pin through this (it has no version of its own to index).
    pub fn routes(&self, purl: &str) -> bool {
        let key = canonical_base_purl(purl);
        let Some(version) = key.rsplit_once('@').map(|(_, v)| v) else {
            return false;
        };
        let pinned =
            canonical_base_purl(&format!("pkg:{}/{}@{version}", self.ecosystem, self.name));
        let parsed = semver::Version::parse(version);
        // An unreadable requirement or version answers `None`: it matches
        // no pinned requirement and is never proven excluded.
        let matches = |req: &str| match (semver::VersionReq::parse(req), &parsed) {
            (Ok(req), Ok(version)) => Some(req.matches(version)),
            _ => None,
        };
        pinned == key
            && self
                .version_reqs
                .iter()
                .all(|req| matches(req) == Some(true))
            && self
                .excluded_reqs
                .iter()
                .all(|req| matches(req) == Some(false))
    }
}

/// A lock entry that resolves a package from somewhere OTHER than a Socket
/// patch — a registry, a user's url, git, a local path: positive evidence
/// that installing from that lock yields the unpatched package (see
/// [`Discovery::resolved_elsewhere`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedElsewhere {
    /// Canonical base purl ([`canonical_base_purl`]). Versionless
    /// (`pkg:pypi/six`) for an entry whose version can't be read: it may
    /// resolve any version of that package
    /// ([`Discovery::resolved_elsewhere_any_version`]).
    pub purl: String,
    /// Root-relative lock file.
    pub file: PathBuf,
    /// The version matches only as spelled: a requirements `===X` pin,
    /// which pip compares as a string
    /// ([`Discovery::resolved_elsewhere_as_spelled`]).
    pub as_spelled: bool,
    /// The install tree of `file` the entry is in ([`TreePart`]).
    pub part: TreePart,
    /// The entry is one resolved package of a Python lock (uv, a PEP 723
    /// script lock, pylock, Poetry, PDM, `Pipfile.lock`), which the
    /// installer installs wherever its markers, extras or category select
    /// it, beside every other entry of the lock. It is then a same-lock
    /// copy too ([`Discovery::locked_elsewhere`]). `false` for a pip
    /// requirement, which pip resolves together with a direct reference to
    /// the same release (#1086), and for npm-family entries, whose
    /// extractors record same-lock copies themselves
    /// ([`Discovery::unpatched_copy`]).
    pub locked: bool,
}

impl ResolvedElsewhere {
    /// Whether this entry resolves the canonical base `purl`: the same
    /// `name@version` (a PyPI version under PEP 440 equality unless the
    /// entry matches only [as spelled](Self::as_spelled), so a hand-written
    /// `==1.2.3.0` or `==v1.2.3` resolves `1.2.3`, #1602), or any version of
    /// `name` for a versionless entry.
    fn covers(&self, purl: &str) -> bool {
        self.purl == purl
            || purl_without_version(purl) == Some(self.purl.as_str())
            || (!self.as_spelled && same_pypi_release(&self.purl, purl))
    }

    /// The keys an index files this entry under. Every [`Self::covers`]
    /// match shares the entry's purl or its versionless name, so the
    /// entries covering a purl are all filed under its
    /// [`Self::lookup_keys`].
    fn index_keys(&self) -> impl Iterator<Item = &str> {
        Self::lookup_keys(&self.purl)
    }

    /// `purl` itself and its versionless name (see [`Self::index_keys`]).
    fn lookup_keys(purl: &str) -> impl Iterator<Item = &str> {
        [Some(purl), purl_without_version(purl)]
            .into_iter()
            .flatten()
    }

    /// Whether the entry names no version, so may resolve any.
    fn any_version(&self) -> bool {
        purl_without_version(&self.purl).is_none()
    }
}

/// Whether canonical bases `a` and `b` name one PyPI release under PEP 440
/// equality (`@1.16`, `@1.16.0.0` and `@v1.16.0` are `@1.16.0`). Checks
/// the names first: the contest asks this for every pair of a ref and a
/// lock entry.
fn same_pypi_release(a: &str, b: &str) -> bool {
    Ecosystem::from_purl(a) == Some(Ecosystem::Pypi)
        && purl_without_version(a).is_some_and(|name| purl_without_version(b) == Some(name))
        && crate::utils::purl_key::pypi_same_release(a, b)
}

/// `pkg:<type>/<name>` of a versioned `pkg:<type>/<name>@<version>`;
/// `None` for a purl with no version (an npm scope's `@` is part of the
/// name).
fn purl_without_version(purl: &str) -> Option<&str> {
    let (head, _) = purl.rsplit_once('@')?;
    (head.contains('/') && !head.ends_with('/')).then_some(head)
}

/// A lock entry that installs its OWN copy of a package — a `file:`
/// directory or tarball, a user url, git, a registry block no Socket rewrite
/// reached — beside a Socket wiring of the same `name@version` in the SAME
/// lock (see [`Discovery::unpatched_copy`]). The package manager installs
/// that copy too (or instead), so the lock's wiring is never attested.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnpatchedCopy {
    /// Canonical base purl ([`canonical_base_purl`]).
    pub purl: String,
    /// Root-relative lock file.
    pub file: PathBuf,
    /// The lock entry's key, as the lock spells it.
    pub key: String,
    /// How that entry installs, completing "lock entry `<key>` …".
    pub how: String,
    /// What makes the build patch that copy, when it is not the usual
    /// "depend on the registry release instead" (a bundled copy, #758).
    pub remedy: Option<String>,
    /// The install tree of `file` the entry is in ([`TreePart`]).
    pub part: TreePart,
}

/// A lock entry that installs SOME package (at `version`, when known) under
/// another dependency name, from a copy whose package can't be read
/// ([`Discovery::unidentified_copy`], #1516, #1540).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnidentifiedCopy {
    /// Root-relative lock file.
    pub file: PathBuf,
    /// The lock entry's version; `None` when the lock does not say (a yarn
    /// berry `portal:` / `link:` copy, whose version is its unread
    /// manifest's), so it may be any version (#1540).
    pub version: Option<String>,
    /// The package the copy's manifest names when it names no version (a
    /// berry `portal:` / `link:` copy, #1579): it may be any version of that
    /// package only. `None` when it may be any package.
    pub name: Option<String>,
    /// The lock entry's key, as the lock spells it.
    pub key: String,
    /// How that entry installs, completing "lock entry `<key>` …".
    pub how: String,
}

/// A ref another lock contests ([`Discovery::contest_across_locks`]): it
/// was dropped from `refs` and diagnosed [`DIAG_REF_UNATTRIBUTABLE`]. Kept
/// so a ledger reader can name the contesting lock instead of reporting the
/// wiring as gone ([`Discovery::vendored_contest`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContestedRef {
    /// Canonical base purl ([`canonical_base_purl`]).
    pub purl: String,
    pub uuid: String,
    pub mode: WiringMode,
    /// Root-relative lock that wires the patch.
    pub file: PathBuf,
    /// Root-relative lock that resolves the same version from elsewhere.
    pub other: PathBuf,
}

/// Why an [`Unattested`] ref's wiring does not reach the copy a build runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnattestedKind {
    /// A Gradle lock entry above the hosted pin's base: the owned script
    /// lets that newer upstream release resolve.
    LockAboveBase,
    /// The ref's own pnpm lock names a package that bundles a copy of it
    /// (`bundledDependencies`): pnpm unpacks that copy from the parent's
    /// tarball, where no wiring reaches, and does not lock its version.
    BundledCopy,
    /// `deno.lock` locks the same `name@version`: `deno install` installs
    /// a `package.json` project's npm deps from it, never from the
    /// npm-family lock that carries the wiring.
    DenoLock,
    /// The wiring is in a root `npm-shrinkwrap.json` with no
    /// `package-lock.json` twin (#899): npm >= 12 never reads the
    /// shrinkwrap, resolves the package from the registry and writes a
    /// fresh package-lock.json, so only npm <= 11 installs the patch.
    NpmShrinkwrapOnly,
    /// A hosted Maven pin in a reactor root (`<modules>` / `<subprojects>`,
    /// #261): a module's own literal `<version>` overrides it, and only the
    /// root pom is read, so the reactor may build the upstream jar.
    MavenReactorRoot,
    /// A Maven pin (hosted, or the pre-v5 single-pom vendored repository)
    /// whose GA also has an executable classifier copy (`tests`, a native
    /// build; not `sources` / `javadoc`), live or inside `<profiles>`, at
    /// another version: the classifier-less pin does not retarget it and
    /// the grant serves only the main jar, so the build runs the public
    /// classifier jar.
    MavenClassifierUnpatched,
    /// A Maven pin (hosted, or the pre-v5 single-pom vendored repository)
    /// that some profile overrides whenever it is active: a `<profiles>`
    /// declaration of the GA at another version, profile `<properties>`
    /// that move the pin's `${property}` version, or ones that move a
    /// `${property}` groupId / artifactId so the pin names another package
    /// or another declaration names this one.
    MavenProfileUnpatched,
    /// A Maven pin (hosted, or the pre-v5 single-pom vendored repository)
    /// the root pom spells through a `${property}` that `.mvn/maven.config`
    /// redefines (`-D`, which Maven reads before the pom's `<properties>`):
    /// the build resolves that version, not the pin.
    MavenConfigOverride,
    /// A hosted Maven pin that only the root pom's `<dependencyManagement>`
    /// carries, for a GA the root pom does not declare itself, while a
    /// parent pom in the checkout (the `<parent>`, or one above it) declares
    /// the GA in its `<dependencies>` with a version of its own: the root
    /// inherits that declaration, and management never replaces a declared
    /// version, so the build resolves the parent's version.
    MavenParentDeclares,
    /// A hosted Cargo pin beside another declaration of the crate (the
    /// root's or a workspace member's) that is not pinned (no Socket
    /// registry or `[patch]` redirect reaches it, or a path / git /
    /// `registry-index` overrides its registry) and whose requirement may
    /// select the pinned version: cargo resolves that
    /// declaration from its own source as a separate package, so the crate
    /// declaring it builds an unpatched copy, possibly of this version.
    CargoUnpinnedDeclaration,
    /// A vendored Cargo copy that a `[patch.<source>]` entry wires (in v5,
    /// the root's `[patch.crates-io]`) beside a copy of the crate from a
    /// source that entry does not redirect: a declaration (the root's or a
    /// workspace member's) from another registry or git whose requirement
    /// accepts the patched version, or a same-version `Cargo.lock` entry
    /// from any source. Cargo builds that copy unpatched.
    CargoPatchBypassed,
    /// A pnpm lock's pin while any `pnpm-lock.<branch>.yaml` exists (#556),
    /// whatever pnpm's `gitBranchLockfile` setting says (discovery reads no
    /// environment, so the setting cannot be decided), or while the members
    /// that install from their own lock cannot be listed to rule one out:
    /// with the setting on, pnpm installs a branch from its own lock, which
    /// no wiring reaches, so hosted mode withholds these locks and vendored
    /// mode refuses the project.
    PnpmGitBranchLock,
    /// An npm-family pin of a package the project patches itself: npm's
    /// and Bun's `patchedDependencies` and npm's lock-entry `patched`
    /// record (npm #711, `bun patch` #367), pnpm's `patchedDependencies`,
    /// a yarn berry `patch:` descriptor, or a patch-package patch
    /// ([`user_patched`]). The package manager applies the user's diff on
    /// top of the locked tarball (npm, pnpm, yarn, patch-package) or keys
    /// it to another resolution (Bun), so the install never runs the
    /// Socket patch alone; hosted and vendored mode leave the package
    /// unwired unless the user explicitly consents.
    UserPatchedDependency,
    /// A vendored sbt pin (`socket-patch-vendor.sbt`) whose resolution the
    /// build's local evidence does not verify, or under a build-wide
    /// blocker (stale or partial evidence, a `dependencyOverrides` /
    /// `resolvers` reassignment, a `build.sbt.lock`): the same conditions
    /// that withhold a hosted sbt ref's lock pin. The vendor ledger, not a
    /// ref, carries this wiring, so the mark stands alone.
    SbtResolutionUnverified,
    /// A vendored sbt pin whose committed `.socket/vendor/maven2` tree file
    /// is missing or does not hash to the pinned sha256: sbt's load-time
    /// check fails the build closed, so no copy is the patch.
    SbtVendoredTreeMissing,
    /// A NuGet Socket source whose mapped id a governed `packages.lock.json`
    /// also locks at a version other than the patched one: the mapping
    /// routes every version of the id to a source that serves only the
    /// patched one, so that target framework cannot restore — the case both
    /// writers refuse (`redirect_nuget_lock_other_version`,
    /// `vendor_nuget_lock_other_version`).
    NugetLockOtherVersion,
    /// A hosted sbt pin (`socket-patch.sbt`) whose bytes the build provably
    /// does not use, and that no current evidence verifies: a build source
    /// reassigns `dependencyOverrides` (replacing the generated override)
    /// or `onLoad` without keeping it (dropping the load-time verifier),
    /// or a resolution record dated after the wiring and every build source
    /// shows the GA's base version, or the pinned version from outside the
    /// pin repository with other bytes. The downloaded copy under
    /// `.socket/sbt-hosted` then proves nothing about what the build runs.
    SbtPinBypassed,
    /// A Go `replace` the workspace go resolves keeps from the build: that
    /// `go.work` (an ancestor's, or one `GOWORK` names) is not the root's,
    /// overrides the replace, does not `use` its module, or another member
    /// replaces the same module elsewhere — exactly where the hosted and
    /// vendored writers refuse to write one.
    GoWorkspaceOverride,
    /// A vendored npm-family pin in a lock the project's own configuration
    /// tells the package manager not to read
    /// ([`Discovery::unattest_vendored_not_read`]): npm's `package-lock=false`
    /// (`npm install` resolves from the registry; only `npm ci` reads the
    /// lock), yarn 1's `--install.no-lockfile`, a yarn berry
    /// `lockfileFilename` naming another file, or pnpm's `lockfile: false`
    /// with no override routing the package to the artifact. The committed
    /// artifact is the vendored basis, and nothing installs it through a
    /// lock nothing reads.
    LockNotRead,
}

impl UnattestedKind {
    /// Whether the mark bypasses only the wiring in its own file: another
    /// file's live ref of the same patch still reaches the build (a root
    /// go.mod mirroring a go.work replace go never reads). Every other
    /// kind shows a copy the build may run unpatched, which withholds the
    /// patch however many files wire it.
    pub fn file_scoped(self) -> bool {
        matches!(self, UnattestedKind::GoWorkspaceOverride)
    }
}

/// A ref discovery emits (so rollback, remove and list find the wiring,
/// and the ledgers' liveness gates still see it wired) that must not be
/// attested: the files show a build that may run a copy the pin does not
/// reach ([`UnattestedKind`]). A vendored sbt pin is marked with no ref
/// beside it (its vendor ledger entry is the claim). The CLI's VEX plan
/// omits every candidate of `(purl, uuid)` with `detail`. Unlike a contest
/// ([`Discovery::unpatched_copy`], [`Discovery::contest_across_locks`]),
/// this never drops the ref, so `vendor --check` and `scan` keep treating
/// the wiring as live — the right answer when re-running `scan` / `vendor`
/// could never clear the evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unattested {
    /// Canonical base purl ([`canonical_base_purl`]).
    pub purl: String,
    pub uuid: String,
    /// Root-relative file that shows the bypass.
    pub file: PathBuf,
    pub detail: String,
    pub kind: UnattestedKind,
}

/// Which refs an [`UnwiredCopy`] may stand beside.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CopyTarget {
    /// Exactly this canonical base purl.
    Purl(String),
    /// An npm package of this name, whatever its version.
    NpmName(String),
    /// Every ref.
    Any,
    /// Exactly the ref of this canonical base purl wiring this patch uuid:
    /// a mark for one ref that applies only if that ref survives every
    /// contest.
    Ref { purl: String, uuid: String },
}

/// A copy some build installs where no Socket wiring reaches, recorded by
/// an extractor ([`Discovery::unwired_copy`]) and turned into
/// [`Unattested`] marks for the refs it may stand beside once every
/// extractor has run ([`Discovery::unattest_unwired_copies`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnwiredCopy {
    /// Only refs of this root-relative file, in a tree this tree of it
    /// withholds ([`TreePart::withheld_by`]); `None` = refs of any file.
    pub(crate) scope: Option<(PathBuf, TreePart)>,
    pub(crate) target: CopyTarget,
    /// Root-relative file that shows the copy.
    pub(crate) file: PathBuf,
    /// Completes "patch <uuid> is wired, but …"; names the file.
    pub(crate) detail: String,
    pub(crate) kind: UnattestedKind,
}

impl UnwiredCopy {
    fn covers(&self, r: &PatchedRef) -> bool {
        if self
            .scope
            .as_ref()
            .is_some_and(|(f, part)| *f != r.source_file || !r.part.withheld_by(*part))
        {
            return false;
        }
        match &self.target {
            CopyTarget::Purl(purl) => PurlKey::same(purl, &r.purl),
            CopyTarget::NpmName(name) => crate::utils::purl::purl_name_version(&r.purl)
                .and_then(|(_, version)| npm_purl(name, version))
                .is_some_and(|p| PurlKey::same(&p, &r.purl)),
            CopyTarget::Any => true,
            CopyTarget::Ref { purl, uuid } => *uuid == r.uuid && PurlKey::same(purl, &r.purl),
        }
    }
}

/// Everything [`discover_patched_refs`] found.
#[derive(Debug, Clone, Default)]
pub struct Discovery {
    /// Sorted by `(source_file, purl, uuid, mode)`, exact duplicates removed.
    pub refs: Vec<PatchedRef>,
    pub diagnostics: Vec<Diag>,
    /// Every Socket patch identity the files discovery read mention, the
    /// refs' own included — sorted, deduped. A uuid in here is one discovery
    /// is AUTHORITATIVE for (rule 11): see [`Discovery::hosted_claim`].
    pub recognized: Vec<Recognized>,
    /// Lockless Socket pins ([`UnlockedPin`]) — liveness evidence for a
    /// ledger record, never refs.
    pub unlocked_pins: Vec<UnlockedPin>,
    /// npm-family and Python lock entries resolving a package from a
    /// non-Socket source — the evidence the cross-lock contest
    /// ([`discover_patched_refs_with`]) weighs against another lock's ref.
    pub elsewhere: Vec<ResolvedElsewhere>,
    /// Same-lock copies that contest that lock's own refs
    /// ([`Discovery::unpatched_copy`]).
    pub unpatched_copies: Vec<UnpatchedCopy>,
    /// Same-lock copies whose package can't be read, pending
    /// [`Discovery::contest_within_locks`] ([`Discovery::unidentified_copy`]);
    /// always empty once discovery returns (folded into `unpatched_copies`).
    pub unidentified_copies: Vec<UnidentifiedCopy>,
    /// Wired patches that must not be attested ([`Unattested`]): a ref in
    /// `refs` whose wiring a build bypasses, or a vendored sbt pin whose
    /// claim is its vendor ledger entry (no ref at all). Consumers match a
    /// mark by `(purl, uuid)`, never by a ref.
    pub unattested: Vec<Unattested>,
    /// Copies no wiring reaches, pending [`Discovery::unattest_unwired_copies`];
    /// always empty once discovery returns (folded into `unattested`).
    pub unwired_copies: Vec<UnwiredCopy>,
    /// Refs dropped because another lock contests them ([`ContestedRef`]).
    pub contested: Vec<ContestedRef>,
    /// Refs withheld from `refs` only because the build ALSO installs an
    /// unpatched copy of the same `name@version` that no rewire can reach
    /// (a bundled copy unpacked from its parent's tarball, or a same-lock
    /// [`Discovery::unpatched_copy`]), or, for a vendored bun ref, may
    /// install one (a git / folder / URL copy whose version bun does not
    /// record, #1600), or because the lock entry is one the package
    /// manager's next resolve drops: a hosted `Cargo.lock` entry no
    /// declaration cargo honors routes to the patch (or one in a workspace
    /// member, whose lock cargo never reads), a Bundler lock section whose
    /// source the Gemfile does not give the gem. Each is diagnosed
    /// [`DIAG_REF_UNATTRIBUTABLE`]. Never attested, but the wiring itself
    /// is the rewriters' own output and names exactly one package version,
    /// so the management commands (rollback, remove, list, the vendored
    /// takeover) still see and unwind it (#828). Validated like `refs`.
    pub shadowed: Vec<PatchedRef>,
    /// Refs withheld from `refs` because another copy of the same
    /// `name@version` that a re-run CAN rewire still resolves elsewhere:
    /// another entry of the same lock (an `npm:` alias added after the
    /// pin), the npm twin lock, another manager's lock
    /// ([`Discovery::contest_across_locks`]), npm 6's legacy mirror, a Bun
    /// registry entry, the project document's registry entry beside a pnpm
    /// env-lockfile ref ([`Discovery::contest_within_locks`]). Each is
    /// diagnosed [`DIAG_REF_UNATTRIBUTABLE`] and is neither attested nor
    /// unwound by the management commands, but it is
    /// still a pin a live lock records: the rollout's recorded view counts
    /// it ([`HostedPin::recorded`]), so the re-scan that rewires the other
    /// copy is not capped as NEW (#1195). Validated and sorted like `refs`.
    ///
    /// [`HostedPin::recorded`]: crate::patch::redirect::upstream::HostedPin::recorded
    pub rewirable: Vec<PatchedRef>,
    /// The bundled copies (purl → root-relative directory) the vlt
    /// extractor found in the installed store for the lock's nodes, exactly
    /// as [`crate::vendor::vlt_bundled::bundled_copies`] reports them: the
    /// only installed-tree input that discovery reads for vlt. `None` when it
    /// did not look (no readable `vlt-lock.json`, or no disk). A caller
    /// that changed the store since (the vlt heal) can compare this with
    /// the store's copies now to tell whether this discovery still holds.
    pub vlt_bundled_copies: Option<std::collections::BTreeMap<String, String>>,
    /// Root-relative files that are not locks of their own but part of
    /// another file's install tree, mapped to that tree's root file: the
    /// in-root `-r` includes of `requirements.txt`, which pip reads with the
    /// root as one requirement set ([`Discovery::same_install_tree`]). A
    /// file absent here is its own tree.
    pub install_trees: BTreeMap<PathBuf, PathBuf>,
    /// Every file an extractor read through the guarded reads
    /// ([`DiscoverCtx::read_text`] / [`DiscoverCtx::read_bytes`]), with the
    /// ecosystem whose extractor read it — sorted, deduped. "No ref wires
    /// this vendored entry" means "unused" only once discovery has read
    /// that ecosystem's files ([`Discovery::vendor_entry_in_use`]).
    pub read: Vec<ReadFile>,
    /// Vendored wiring an extractor rejects as [`DIAG_REF_INVALID`] although
    /// the next relock consumes it: cargo's `[patch]` at this copy while
    /// `Cargo.lock` builds another generation's copy (tagged for another
    /// uuid, or untagged), or although a rewire completes it: a pnpm lock
    /// entry whose override the project's settings no longer declare. Not
    /// attested, but still wiring: the prune GC must
    /// keep such an entry ([`Discovery::vendor_entry_in_use`]). Wiring
    /// dropped as [`DIAG_REF_UNATTRIBUTABLE`] needs no record here: the GC
    /// keeps it through the diagnostic itself. Sorted, deduped.
    pub withheld: Vec<Recognized>,
    /// Hosted `resolutions` selectors a yarn berry project's root
    /// `package.json` still carries although its lock no longer installs
    /// them (#1203), and hosted uv `override-dependencies` pins a lock's
    /// paired metadata still carries for a package the lock no longer holds
    /// (#1445) ([`StaleSelector`]). Not refs and not contested wiring: the
    /// management commands retire them. Sorted, deduped.
    pub stale_selectors: Vec<StaleSelector>,
    /// The operator's patch-server origins ([`DiscoverOptions::patch_server_origins`])
    /// this discovery classified urls with. Ledger liveness
    /// ([`Discovery::redirect_record_live`]) classifies the lock inventory's
    /// urls with the same origins, so a record discovery does not claim is
    /// judged by the one origin rule ([`crate::origin::hosted_patch_uuid`]).
    pub patch_server_origins: Vec<String>,
}

/// A Socket-hosted yarn berry `resolutions` selector whose lock entry is
/// gone: `yarn remove` (or `yarn up` to another version) deletes the
/// entry the hosted pin keyed by its tarball URL, but yarn never edits
/// `resolutions`, so the selector is left routing a descriptor nothing
/// depends on (see
/// [`crate::vendor::lock_inventory::yarn::berry_selector_routes_nothing`]).
///
/// The uv twin (#1445): a hosted `override-dependencies` pin (under the
/// rewrite's ownership comment) plus its `[tool.uv.sources]` URL, for a
/// transitive package `uv remove <parent>` / `uv lock --upgrade-package
/// <parent>` dropped from the lock; uv never edits either line. `file` is
/// then the lock (the restore retires the pair from its paired metadata
/// and the lock's `[manifest]` record), `selector` the canonical package
/// name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StaleSelector {
    /// Root-relative manifest carrying the selector (uv: the lock).
    pub file: PathBuf,
    /// The `resolutions` key (uv: the canonical package name).
    pub selector: String,
    /// The hosted artifact URL it routes to.
    pub url: String,
    /// The package version the URL's artifact is (canonical base purl).
    pub purl: String,
    /// The hosted patch uuid the URL names.
    pub uuid: String,
}

/// One file discovery's guarded reads touched ([`Discovery::read`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadFile {
    /// The vendor ecosystem dir name (`npm`, `pypi`, `cargo`, `golang`,
    /// `gem`, `composer`, `maven`, `nuget`) of the extractor that read it
    /// ([`VendorEntry::ecosystem`]'s spelling).
    pub ecosystem: &'static str,
    /// Root-relative path.
    pub file: PathBuf,
    /// `false`: the file exists but could not be read
    /// ([`DIAG_LOCKFILE_UNREADABLE`]).
    pub readable: bool,
}

impl Discovery {
    /// Validate, canonicalize, and record `r`. An invalid ref is dropped and
    /// becomes a [`DIAG_REF_INVALID`] diagnostic instead — this is the last
    /// fail-closed gate between a committed file and an attestation input,
    /// so it re-checks what the extractors already should have:
    ///
    /// * the uuid is canonical;
    /// * the purl is `pkg:<known type>/<name>@<version>` (then canonicalized);
    /// * a vendored ref names a root-anchored artifact under its OWN uuid dir
    ///   and its purl's ecosystem dir.
    pub fn push(&mut self, r: PatchedRef) {
        if let Some(r) = self.validated(r) {
            if !self.refs.contains(&r) {
                self.refs.push(r);
            }
        }
    }

    /// Withhold the wired `r` from attestation because an unpatched copy of
    /// its `name@version` installs beside it ([`Discovery::shadowed`]). The
    /// caller diagnoses why. Validated exactly like [`Discovery::push`].
    pub(crate) fn shadow(&mut self, r: PatchedRef) {
        if let Some(r) = self.validated(r) {
            if !self.shadowed.contains(&r) {
                self.shadowed.push(r);
            }
        }
    }

    /// Keep the hosted Bundler pins of `earlier` that this discovery can no
    /// longer tie to their gem, as pins the management commands unwind
    /// ([`Discovery::shadowed`]). `earlier` are the refs an earlier
    /// discovery of the same project read, before the run that asks
    /// unwound a project whose manifest this one loads with `eval_gemfile`.
    ///
    /// A lock of Bundler < 2.2 lists every source in one `GEM` section, so
    /// only the manifest says which gem a patch source serves (the `gem`
    /// extractor's merged section). Once the loaded manifest's own unwind
    /// has taken that source out, the lock still names it and nothing ties
    /// it to a gem: wiring no command can manage (#2955). The earlier read
    /// is that tie. A pin is kept only while the file it was read from
    /// still names its patch and no ref of this discovery is read from
    /// that file for it; the restore checks the gem against the lock
    /// again before it writes.
    pub fn keep_earlier_gem_pins(&mut self, earlier: &[PatchedRef]) {
        for pin in earlier {
            let gem = Ecosystem::from_purl(&pin.purl) == Some(Ecosystem::Gem);
            if pin.mode != WiringMode::Hosted || !gem {
                continue;
            }
            let same = |file: &Path, uuid: &str| file == pin.source_file && uuid == pin.uuid;
            let named = self
                .recognized
                .iter()
                .any(|r| r.mode == WiringMode::Hosted && same(&r.file, &r.uuid));
            let read = [&self.refs, &self.shadowed, &self.rewirable]
                .into_iter()
                .flatten()
                .any(|r| same(&r.source_file, &r.uuid));
            if named && !read {
                self.shadow(pin.clone());
            }
        }
        self.shadowed.sort_by(|a, b| {
            (&a.source_file, &a.purl, &a.uuid, a.mode, a.part).cmp(&(
                &b.source_file,
                &b.purl,
                &b.uuid,
                b.mode,
                b.part,
            ))
        });
    }

    /// Withhold the wired `r` from attestation because another copy of its
    /// `name@version` that a re-run can rewire resolves elsewhere
    /// ([`Discovery::rewirable`]). The caller diagnoses why. Validated
    /// exactly like [`Discovery::push`].
    pub(crate) fn withhold_rewirable(&mut self, r: PatchedRef) {
        if let Some(r) = self.validated(r) {
            if !self.rewirable.contains(&r) {
                self.rewirable.push(r);
            }
        }
    }

    /// [`Discovery::push`]'s gate: the canonicalized ref, or `None` after
    /// diagnosing why it is invalid.
    fn validated(&mut self, mut r: PatchedRef) -> Option<PatchedRef> {
        let file = r.source_file.to_string_lossy().into_owned();
        if !is_canonical_uuid(&r.uuid) {
            self.diag(
                DIAG_REF_INVALID,
                &file,
                format!(
                    "{file}: {}: patch uuid {:?} is not a canonical uuid",
                    r.purl, r.uuid
                ),
            );
            return None;
        }
        // Every identity an extractor builds a ref from is recognized — the
        // valid ref and the one rejected below alike (rule 11). This is also
        // how host-independent identities (a cargo `socket-patch-<uuid>`
        // manifest pin paired with a Socket-sourced lock entry) get
        // recognized: only through a ref.
        self.recognize(&r.uuid, r.mode, &file);
        let Some(purl) = validated_ref_purl(&r.purl) else {
            self.diag(
                DIAG_REF_INVALID,
                &file,
                format!("{file}: {:?} is not a usable package purl", r.purl),
            );
            return None;
        };
        r.purl = purl;
        match r.mode {
            WiringMode::Vendored => {
                let artifact_ok = r
                    .artifact_rel
                    .as_deref()
                    .and_then(vendor_ref)
                    .is_some_and(|v| {
                        v.uuid == r.uuid
                            && Some(v.artifact_rel.as_str()) == r.artifact_rel.as_deref()
                            && ecosystem_dir_for_purl(&r.purl) == Some(v.eco.as_str())
                    });
                if !artifact_ok {
                    self.diag(
                        DIAG_REF_INVALID,
                        &file,
                        format!(
                            "{file}: {}: vendored artifact path {:?} is not this patch's \
                             .socket/vendor/<eco>/{}/ artifact",
                            r.purl, r.artifact_rel, r.uuid
                        ),
                    );
                    return None;
                }
                r.integrity_required = false;
                r.url = None;
            }
            WiringMode::Hosted => r.artifact_rel = None,
        }
        if matches!(r.locked_integrity, Some(LockIntegrity::None)) {
            r.locked_integrity = None;
        }
        Some(r)
    }

    /// Record a diagnostic for root-relative `file`. `detail` is shown to
    /// the user verbatim (as a run warning), so it must name the file itself.
    pub fn diag(&mut self, code: &'static str, file: &str, detail: impl Into<String>) {
        let diag = Diag {
            code,
            file: PathBuf::from(file),
            detail: detail.into(),
        };
        if !self.diagnostics.contains(&diag) {
            self.diagnostics.push(diag);
        }
    }

    /// Whether some file wires `purl` (any spelling — compared via
    /// [`canonical_base_purl`]) to patch `uuid` in `mode`.
    pub fn wires(&self, purl: &str, uuid: &str, mode: WiringMode) -> bool {
        let key = canonical_base_purl(purl);
        self.refs
            .iter()
            .any(|r| r.uuid == uuid && r.mode == mode && PurlKey::same(&r.purl, &key))
    }

    /// Whether some file discovery read mentions patch `uuid` as a `mode`
    /// identity (rule 11) — accepted as a ref or not.
    pub fn recognizes(&self, uuid: &str, mode: WiringMode) -> bool {
        self.recognized
            .iter()
            .any(|r| r.uuid == uuid && r.mode == mode)
    }

    /// The root-relative files that mention patch `uuid` as a `mode`
    /// identity, sorted.
    pub fn recognized_files(&self, uuid: &str, mode: WiringMode) -> Vec<&Path> {
        let mut files: Vec<&Path> = self
            .recognized
            .iter()
            .filter(|r| r.uuid == uuid && r.mode == mode)
            .map(|r| r.file.as_path())
            .collect();
        files.dedup();
        files
    }

    /// Record that root-relative lock `file` resolves `purl` (a validated
    /// builder's output; `None` is ignored) from a non-Socket source — its
    /// entry is neither a Socket-hosted url nor a vendored artifact, nor a
    /// Socket-shaped string an extractor rejected. Extractors of the
    /// package managers that keep several lockfiles side by side (npm,
    /// pnpm, yarn, bun; uv, pylock, poetry, pdm, Pipfile, requirements)
    /// call it for every such entry with exact coordinates.
    ///
    /// Duplicates are kept until [`Discovery::finalize`] sorts and dedups
    /// the list: a membership check here made recording quadratic in the
    /// lock's size (#993), and every reader before then only asks whether
    /// some entry matches.
    pub(crate) fn resolved_elsewhere(&mut self, file: &str, purl: Option<String>) {
        self.resolved_elsewhere_in(file, TreePart::File, purl);
    }

    /// [`Discovery::resolved_elsewhere`] in install tree `part` of `file`.
    pub(crate) fn resolved_elsewhere_in(
        &mut self,
        file: &str,
        part: TreePart,
        purl: Option<String>,
    ) {
        let Some(purl) = purl else { return };
        self.elsewhere.push(ResolvedElsewhere {
            purl: canonical_base_purl(&purl),
            file: PathBuf::from(file),
            as_spelled: false,
            part,
            locked: false,
        });
    }

    /// [`Discovery::resolved_elsewhere`] for one resolved package of a
    /// Python lock ([`ResolvedElsewhere::locked`]): evidence against
    /// another lock's wiring of the release, and a same-lock copy that
    /// withholds this lock's own ref of it
    /// ([`Discovery::contest_within_locks`]). The Python lock extractors
    /// record every non-Socket entry through here, so the same-lock rule is
    /// decided in one place for all of them.
    pub(crate) fn locked_elsewhere(&mut self, file: &str, purl: Option<String>) {
        let before = self.elsewhere.len();
        self.resolved_elsewhere(file, purl);
        self.mark_locked(before);
    }

    /// [`Discovery::resolved_elsewhere_any_version`] for a Python lock
    /// entry ([`Discovery::locked_elsewhere`]).
    pub(crate) fn locked_elsewhere_any_version(&mut self, file: &str, name_purl: Option<String>) {
        let before = self.elsewhere.len();
        self.resolved_elsewhere_any_version(file, name_purl);
        self.mark_locked(before);
    }

    /// Mark the evidence recorded since `from` as lock entries.
    fn mark_locked(&mut self, from: usize) {
        for entry in &mut self.elsewhere[from..] {
            entry.locked = true;
        }
    }

    /// [`Discovery::resolved_elsewhere`] for a version that matches only as
    /// spelled: a requirements `===X` pin installs the release whose version
    /// string is `X`, never a PEP 440-equal spelling of it (#1602).
    pub(crate) fn resolved_elsewhere_as_spelled(&mut self, file: &str, purl: Option<String>) {
        let Some(purl) = purl else { return };
        self.elsewhere.push(ResolvedElsewhere {
            purl: canonical_base_purl(&purl),
            file: PathBuf::from(file),
            as_spelled: true,
            part: TreePart::File,
            locked: false,
        });
    }

    /// Record that lock `file` resolves the package `name_purl`
    /// (`pkg:<type>/<name>`, no version; `None` is ignored) from a
    /// non-Socket source whose version can't be read: a source directory, a
    /// VCS checkout, an artifact named for no release. It may install any
    /// version, so it is [`Discovery::resolved_elsewhere`] evidence against
    /// every version of that package (#1549).
    pub(crate) fn resolved_elsewhere_any_version(&mut self, file: &str, name_purl: Option<String>) {
        let Some(name_purl) = name_purl else { return };
        let purl = canonical_base_purl(&name_purl);
        if purl_without_version(&purl).is_some() {
            return;
        }
        self.elsewhere.push(ResolvedElsewhere {
            purl,
            file: PathBuf::from(file),
            as_spelled: false,
            part: TreePart::File,
            locked: false,
        });
    }

    /// Record that lock `file`'s entry `key` installs its own copy of `purl`
    /// (`None` is ignored), `how` saying from where. The cross-lock contest
    /// only weighs OTHER locks (a lock that wires a package is never its
    /// own contester there), so this is the one same-lock rule every
    /// extractor shares (#935, #938, #939): the copy is also
    /// [`Discovery::resolved_elsewhere`] evidence, and
    /// [`Discovery::contest_within_locks`] drops every ref of the same
    /// `name@version` in the same file.
    pub(crate) fn unpatched_copy(
        &mut self,
        file: &str,
        purl: Option<String>,
        key: &str,
        how: &str,
    ) {
        self.unpatched_copy_in(file, TreePart::File, purl, key, how);
    }

    /// [`Discovery::unpatched_copy`] in install tree `part` of `file`.
    pub(crate) fn unpatched_copy_in(
        &mut self,
        file: &str,
        part: TreePart,
        purl: Option<String>,
        key: &str,
        how: &str,
    ) {
        let Some(purl) = purl else {
            return;
        };
        self.resolved_elsewhere_in(file, part, Some(purl.clone()));
        // Deduplicated once, in `finalize`: a per-push scan is quadratic
        // over a lock with thousands of registry blocks.
        self.unpatched_copies.push(UnpatchedCopy {
            purl: canonical_base_purl(&purl),
            file: PathBuf::from(file),
            key: key.to_string(),
            how: how.to_string(),
            remedy: None,
            part,
        });
    }

    /// [`Discovery::unpatched_copy`] for a copy lock entry `key` unpacks
    /// from its own tarball (`bundleDependencies`, #758): no dependency the
    /// user declares installs it, so the remedy is the bundling package.
    pub(crate) fn bundled_copy(&mut self, file: &str, purl: Option<String>, key: &str, how: &str) {
        self.unpatched_copy(file, purl, key, how);
        if let Some(copy) = self.unpatched_copies.last_mut() {
            copy.remedy = Some(format!(
                "Vendor or update the bundling package (lock entry `{key}`) to cover it"
            ));
        }
    }

    /// A lock entry of `file` that installs a copy of some package at
    /// `version` whose package can't be read (a non-registry url, a missing
    /// directory, a tarball with no readable `package.json`, a berry
    /// `exec:` script or git remote). It may be any
    /// package at that version, so [`Discovery::contest_within_locks`]
    /// takes it as an unpatched copy of every package `file` wires at
    /// `version` (at any version when `version` is `None`, #1540; of
    /// package `name` only when the copy names one, #1579): vouching
    /// for one would rest on a copy nobody read (#1516). Matched there,
    /// once every extractor has pushed its refs.
    pub(crate) fn unidentified_copy(
        &mut self,
        file: &str,
        name: Option<&str>,
        version: Option<&str>,
        key: &str,
        how: &str,
    ) {
        self.unidentified_copies.push(UnidentifiedCopy {
            file: PathBuf::from(file),
            name: name.map(str::to_string),
            version: version.map(str::to_string),
            key: key.to_string(),
            how: how.to_string(),
        });
    }

    /// Fold [`Discovery::unidentified_copies`] into `unpatched_copies`: one
    /// copy per ref of the same file at the same version (at any version
    /// for a copy with none).
    fn expand_unidentified_copies(&mut self) {
        let mut expanded = Vec::new();
        for u in &self.unidentified_copies {
            let purls: BTreeSet<&str> = self
                .refs
                .iter()
                // A file-level copy, in the project tree: it withholds a
                // pnpm env-lockfile ref of the same file too
                // ([`TreePart::withheld_by`]).
                .filter(|r| r.source_file == u.file && r.part.withheld_by(TreePart::File))
                .filter(|r| match &u.version {
                    Some(v) => r.purl.rsplit_once('@').is_some_and(|(_, rv)| rv == v),
                    None => true,
                })
                .filter(|r| {
                    u.name.as_ref().is_none_or(|n| {
                        crate::utils::purl::purl_parts(&r.purl).is_some_and(|(_, rn, _)| &rn == n)
                    })
                })
                .map(|r| r.purl.as_str())
                .collect();
            for purl in purls {
                expanded.push(UnpatchedCopy {
                    purl: purl.to_string(),
                    file: u.file.clone(),
                    key: u.key.clone(),
                    how: u.how.clone(),
                    remedy: None,
                    part: TreePart::File,
                });
            }
        }
        self.unidentified_copies.clear();
        self.unpatched_copies.extend(expanded);
    }

    /// Drop every ref whose OWN lock also installs an unpatched copy of the
    /// same `name@version` ([`Discovery::unpatched_copy`]): the build ships
    /// that copy whatever the wiring does, so the ref is diagnosed
    /// ([`DIAG_REF_UNATTRIBUTABLE`], naming the entry) and not emitted, but
    /// [`Discovery::shadowed`]. Its uuid stays recognized (rule 11).
    ///
    /// A pnpm env-lockfile ref ([`TreePart::PnpmEnv`]) is withheld by the
    /// project document's copies too ([`TreePart::withheld_by`]): a `file:`
    /// copy shadows it as above, and a registry entry of the same release
    /// moves it to [`Discovery::rewirable`] (a re-run rewires that entry,
    /// and the project ref then stands in its place, see
    /// [`Discovery::drop_env_twins`]).
    ///
    /// A Python lock's ref is withheld by another entry of the SAME lock
    /// that resolves its release from elsewhere
    /// ([`Discovery::locked_elsewhere`]; any PEP 440 spelling of the
    /// version, or an entry naming no version): uv's marker forks, Poetry's
    /// multiple-constraint dependencies, a PEP 751 marker split, a PDM
    /// extras variant and a `Pipfile.lock` category each install their own
    /// entry where it is selected. A re-run rewires that entry, so the ref
    /// moves to [`Discovery::rewirable`].
    fn contest_within_locks(&mut self) {
        self.drop_env_twins();
        self.expand_unidentified_copies();
        // The Python lock entries, by the keys a ref looks its own up under
        // ([`ResolvedElsewhere::index_keys`]).
        let mut locked: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, e) in self.elsewhere.iter().enumerate().filter(|(_, e)| e.locked) {
            for key in e.index_keys() {
                locked.entry(key).or_default().push(i);
            }
        }
        if self.unpatched_copies.is_empty()
            && locked.is_empty()
            && self.refs.iter().all(|r| r.part == TreePart::File)
        {
            return;
        }
        // Each ref's own-lock entry of its release, decided before the refs
        // move: (ref index, whether the entry names no version).
        let own_entry: HashMap<usize, bool> = self
            .refs
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                let entry = ResolvedElsewhere::lookup_keys(&r.purl)
                    .filter_map(|key| locked.get(key))
                    .flatten()
                    .map(|&e| &self.elsewhere[e])
                    .find(|e| e.file == r.source_file && e.part == r.part && e.covers(&r.purl))?;
                Some((i, entry.any_version()))
            })
            .collect();
        drop(locked);
        let refs = std::mem::take(&mut self.refs);
        for (i, r) in refs.into_iter().enumerate() {
            if let Some(&any_version) = own_entry.get(&i) {
                let file = r.source_file.to_string_lossy().into_owned();
                let resolves = if any_version {
                    "resolves the package, at a version it doesn't name, from elsewhere"
                } else {
                    "resolves the same release from elsewhere"
                };
                self.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    &file,
                    format!(
                        "{file}: {} is wired to Socket patch {}, but another entry of the same \
                         lock {resolves} (not a Socket patch); the installer takes that entry \
                         wherever its markers, extras or category select it, so the patch is \
                         not attested — re-run `socket-patch scan` / `vendor` to rewire every \
                         entry",
                        r.purl, r.uuid
                    ),
                );
                self.withhold_rewirable(r);
                continue;
            }
            let copy = self
                .unpatched_copies
                .iter()
                .find(|c| c.purl == r.purl && c.file == r.source_file && r.part.withheld_by(c.part))
                .cloned();
            if let Some(c) = copy {
                let file = r.source_file.to_string_lossy().into_owned();
                let label = r.part.label(&file);
                let entry = if c.part == r.part {
                    ""
                } else {
                    "the project document's "
                };
                self.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    &file,
                    format!(
                        "{label}: {} is wired to Socket patch {} but {entry}lock entry `{}` {}; \
                         that copy stays UNPATCHED and nothing is attested",
                        r.purl, r.uuid, c.key, c.how
                    ),
                );
                // Withheld, not lost: rollback / remove / the takeover
                // still unwind the wiring (#828).
                self.shadow(r);
                continue;
            }
            let registry = r.part == TreePart::PnpmEnv
                && self.elsewhere.iter().any(|e| {
                    e.file == r.source_file && e.part == TreePart::File && e.covers(&r.purl)
                });
            if registry {
                let file = r.source_file.to_string_lossy().into_owned();
                let label = r.part.label(&file);
                self.diag(
                    DIAG_REF_UNATTRIBUTABLE,
                    &file,
                    format!(
                        "{label}: {} is wired to Socket patch {}, but the project document of \
                         the same lock resolves that version from elsewhere (not a Socket \
                         patch); a VEX statement covers the release, not one install tree, so \
                         the patch is not attested while `node_modules` installs the unpatched \
                         copy — re-run `socket-patch scan` / `vendor` to rewire it too",
                        r.purl, r.uuid
                    ),
                );
                self.withhold_rewirable(r);
                continue;
            }
            self.refs.push(r);
        }
    }

    /// Drop every ref that ANOTHER lock contests: a lock that resolves the
    /// same package at the same version from a non-Socket source
    /// ([`Discovery::resolved_elsewhere`]) while wiring it to no patch
    /// itself. Which lock the build installs from depends on the package
    /// manager that runs (`yarn install` beside `npm ci`, `uv sync` beside
    /// `pip install -r requirements.txt`, npm 12 beside npm 11 for the npm
    /// pair), so a Socket wiring in one lock and the unpatched package in
    /// another is not decidable from the files: the ref is diagnosed
    /// ([`DIAG_REF_UNATTRIBUTABLE`], naming both files) and not emitted.
    /// Its uuid stays recognized, so a ledger claim for it is dead too (rule
    /// 11). This generalizes the npm extractor's shrinkwrap/package-lock
    /// rule to every pair of locks. A PEP 723 script lock (`*.py.lock`) is
    /// one of them: `uv run` installs the release its script imports from
    /// it, so a script lock wired to a patch does not vouch for a project
    /// lock that resolves the same release from the index, nor the reverse
    /// (a VEX statement covers the release, not one install tree; both
    /// writers rewire script locks, so a re-run clears it). A pnpm env
    /// lockfile document ([`TreePart::PnpmEnv`]) neither contests nor is
    /// contested: pnpm installs its config dependencies into
    /// its config store whatever else runs, and its wiring exempts no
    /// other tree. Files of one install tree ([`Discovery::install_trees`])
    /// are one lock here: pip resolves a direct reference and a compatible
    /// `==` pin of the same version in `requirements.txt` and its `-r`
    /// includes to the reference (#1086).
    fn contest_across_locks(&mut self) {
        // The purls each install tree wires.
        let mut wiring: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
        for r in self.refs.iter().filter(|r| r.part == TreePart::File) {
            wiring
                .entry(self.tree_of(&r.source_file).to_path_buf())
                .or_default()
                .insert(r.purl.clone());
        }
        // Each ref checks only its own package's entries
        // ([`ResolvedElsewhere::index_keys`]) instead of every entry of
        // every lock (#1606, #1607).
        let mut by_key: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, e) in self.elsewhere.iter().enumerate() {
            for key in e.index_keys() {
                by_key.entry(key).or_default().push(i);
            }
        }
        let mut contested = Vec::new();
        let refs = std::mem::take(&mut self.refs);
        for r in refs {
            let other = (r.part == TreePart::File)
                .then(|| {
                    let tree = self.tree_of(&r.source_file);
                    // Only a PyPI ref can match another spelling of its
                    // release.
                    let pypi = Ecosystem::from_purl(&r.purl) == Some(Ecosystem::Pypi);
                    let mut candidates: Vec<usize> = ResolvedElsewhere::lookup_keys(&r.purl)
                        .filter_map(|k| by_key.get(k))
                        .flatten()
                        .copied()
                        .collect();
                    candidates.sort_unstable();
                    candidates.dedup();
                    candidates
                        .into_iter()
                        .map(|i| &self.elsewhere[i])
                        .find(|e| {
                            let other = self.tree_of(&e.file);
                            // A tree that wires the release itself, in any
                            // spelling, is no contester. A pnpm env
                            // lockfile installs config dependencies apart
                            // from every `node_modules`: it contests no
                            // other tree.
                            e.covers(&r.purl)
                                && other != tree
                                && e.part == TreePart::File
                                && !wiring.get(other).is_some_and(|purls| {
                                    purls.contains(&r.purl)
                                        || (pypi
                                            && purls
                                                .iter()
                                                .any(|purl| same_pypi_release(purl, &r.purl)))
                                })
                        })
                })
                .flatten();
            match other {
                Some(e) => contested.push((r, e.clone())),
                None => self.refs.push(r),
            }
        }
        for (r, other) in contested {
            self.contested.push(ContestedRef {
                purl: r.purl.clone(),
                uuid: r.uuid.clone(),
                mode: r.mode,
                file: r.source_file.clone(),
                other: other.file.clone(),
            });
            let file = r.source_file.to_string_lossy().into_owned();
            let resolves = if other.any_version() {
                "resolves the package, at a version it doesn't name, from elsewhere"
            } else {
                "resolves the same version from elsewhere"
            };
            self.diag(
                DIAG_REF_UNATTRIBUTABLE,
                &file,
                format!(
                    "{file}: {} is wired to Socket patch {}, but {} {resolves} (not a Socket \
                     patch) — which lock the build installs from depends on the package \
                     manager that runs, so the patch is not attested; rewire both locks \
                     (re-run `socket-patch scan` / `vendor`) or delete the stale one",
                    r.purl,
                    r.uuid,
                    other.file.display()
                ),
            );
            self.withhold_rewirable(r);
        }
    }

    /// Record that root-relative `file` is installed as part of the tree
    /// rooted at `root` (see [`Discovery::install_trees`]).
    pub(crate) fn install_tree(&mut self, file: &str, root: &str) {
        if file != root {
            self.install_trees
                .insert(PathBuf::from(file), PathBuf::from(root));
        }
    }

    /// Drop a pnpm env-lockfile ref ([`TreePart::PnpmEnv`]) that the same
    /// file's project document also wires (the same `(purl, uuid, mode)`):
    /// one wiring of the package in that file, whose project instance is
    /// the one an installed `node_modules` copy is verified against, even
    /// when the two pins differ. Runs before any contest
    /// ([`Discovery::contest_within_locks`]), so the twin leaves no
    /// diagnostic or [`Unattested`] mark (keyed by `(purl, uuid)`, which
    /// would withhold the project ref) behind, and a withheld project ref
    /// never leaves it attested in its place. The project twin counts
    /// wherever an extractor put it (`refs`, `shadowed` or `rewirable`).
    fn drop_env_twins(&mut self) {
        let lists = [&self.refs, &self.shadowed, &self.rewirable];
        if !lists
            .iter()
            .copied()
            .flatten()
            .any(|r| r.part == TreePart::PnpmEnv)
        {
            return;
        }
        let project: HashSet<(PathBuf, String, String, WiringMode)> = lists
            .into_iter()
            .flatten()
            .filter(|r| r.part == TreePart::File)
            .map(|r| {
                (
                    r.source_file.clone(),
                    r.purl.clone(),
                    r.uuid.clone(),
                    r.mode,
                )
            })
            .collect();
        for refs in [&mut self.refs, &mut self.shadowed, &mut self.rewirable] {
            refs.retain(|r| {
                r.part == TreePart::File
                    || !project.contains(&(
                        r.source_file.clone(),
                        r.purl.clone(),
                        r.uuid.clone(),
                        r.mode,
                    ))
            });
        }
    }

    /// The install tree `file` belongs to: its tree's root file, or itself.
    fn tree_of<'a>(&'a self, file: &'a Path) -> &'a Path {
        self.install_trees
            .get(file)
            .map(PathBuf::as_path)
            .unwrap_or(file)
    }

    /// Record a lockless Socket pin (see [`UnlockedPin`]).
    pub(crate) fn unlocked_pin(&mut self, pin: UnlockedPin) {
        if is_canonical_uuid(&pin.uuid) && !self.unlocked_pins.contains(&pin) {
            self.unlocked_pins.push(pin);
        }
    }

    /// Discovery's verdict on a HOSTED ledger claim "`purl` resolves from
    /// patch `uuid`" (the redirect ledger's liveness gate):
    ///
    /// * `Some(true)` — a ref wires exactly that, or a lockless pin
    ///   ([`UnlockedPin`]) routes every version of the package to `uuid` and
    ///   the ledger's exact version satisfies its requirements;
    /// * `Some(false)` — the uuid IS recognized in a file discovery read, but
    ///   no ref wires this package to it: the pin was reverted, points at
    ///   another package, or survives only in a shape an extractor rejected
    ///   or a section the package manager does not read. Final: the caller
    ///   must not re-derive liveness from the same raw text;
    /// * `None` — no file discovery read mentions the uuid (a format nothing
    ///   reads, a patch server outside the host allowlist): only then may the
    ///   ledger's own recorded evidence decide ([`hosted_wiring_in_files`]).
    pub fn hosted_claim(&self, purl: &str, uuid: &str) -> Option<bool> {
        self.recognizes(uuid, WiringMode::Hosted).then(|| {
            self.wires(purl, uuid, WiringMode::Hosted)
                || self.unlocked_pins.iter().any(|p| p.covers(purl, uuid))
        })
    }

    /// [`Discovery::hosted_claim`]'s VENDORED twin (the vendor ledger's
    /// liveness gate): `Some(true)` only when a ref wires `purl` to exactly
    /// the ledger's committed `artifact_rel` under `uuid`; `None` when no
    /// file discovery read mentions the uuid, which wires nothing either
    /// ([`Discovery::vendor_entry_live`]) but is not a rejected mention.
    pub fn vendored_claim(&self, purl: &str, uuid: &str, artifact_rel: &str) -> Option<bool> {
        self.recognizes(uuid, WiringMode::Vendored).then(|| {
            let key = canonical_base_purl(purl);
            let artifact = artifact_rel.trim_start_matches("./");
            self.refs.iter().any(|r| {
                r.uuid == uuid
                    && r.mode == WiringMode::Vendored
                    && PurlKey::same(&r.purl, &key)
                    && r.artifact_rel.as_deref() == Some(artifact)
            })
        })
    }

    /// The cross-lock contest that killed a VENDORED ledger claim, if any:
    /// a ref wiring `purl` to `uuid` that [`Discovery::contest_across_locks`]
    /// dropped because another lock resolves the same version from
    /// elsewhere. Lets a reader of a dead claim name both locks instead of
    /// saying nothing wires the artifact.
    pub fn vendored_contest(&self, purl: &str, uuid: &str) -> Option<&ContestedRef> {
        let key = canonical_base_purl(purl);
        self.contested.iter().find(|c| {
            c.uuid == uuid && c.mode == WiringMode::Vendored && PurlKey::same(&c.purl, &key)
        })
    }

    /// The withholding that killed a VENDORED ledger claim because the
    /// build also installs an unpatched copy of the same version that no
    /// rewire reaches (a bundled copy, or one npm installs from a git /
    /// url / `file:` spec): the wiring ref moved to [`Discovery::shadowed`],
    /// with the [`DIAG_REF_UNATTRIBUTABLE`] diagnostic naming that copy
    /// when one does. Lets a reader of a dead claim name the copy instead
    /// of saying nothing wires the artifact (#1511).
    pub fn vendored_shadow(&self, purl: &str, uuid: &str) -> Option<(&PatchedRef, Option<&Diag>)> {
        let key = canonical_base_purl(purl);
        let shadowed = self.shadowed.iter().find(|r| {
            r.uuid == uuid && r.mode == WiringMode::Vendored && PurlKey::same(&r.purl, &key)
        })?;
        let diag = self.diagnostics.iter().find(|d| {
            d.code == DIAG_REF_UNATTRIBUTABLE
                && d.file == shadowed.source_file
                && d.detail.contains(shadowed.purl.as_str())
        });
        Some((shadowed, diag))
    }

    /// The diagnostic of a vendored pnpm lock entry of patch `uuid` that
    /// was withheld because the project does not declare the override the
    /// lock records for it (`npm::confirm_pnpm_overrides`): it names the
    /// file that lacks the declaration and the remedy. Lets a reader of
    /// the dead claim say what is missing instead of saying nothing wires
    /// the artifact.
    pub fn pnpm_override_undeclared(&self, uuid: &str) -> Option<&Diag> {
        self.pnpm_withheld_diag(uuid, npm::PNPM_OVERRIDE_UNDECLARED)
    }

    /// The diagnostic of a vendored pnpm lock entry of patch `uuid` that
    /// was withheld because it records no tarball
    /// (`npm::PNPM_TARBALL_DROPPED`: pnpm 11.0.0 to 11.0.2 write it so):
    /// it names the lock, what an install of it does, and the remedy.
    pub fn pnpm_tarball_dropped(&self, uuid: &str) -> Option<&Diag> {
        self.pnpm_withheld_diag(uuid, npm::PNPM_TARBALL_DROPPED)
    }

    /// The diagnostic of a pnpm lock entry that names the vendored
    /// artifact of patch `uuid` and was withheld because the lock grammar
    /// refuses its `resolution:` map (`npm::PNPM_RESOLUTION_UNREAD`): it
    /// names the lock and the entry, and the remedy.
    pub fn pnpm_resolution_unread(&self, uuid: &str) -> Option<&Diag> {
        self.pnpm_withheld_diag(uuid, npm::PNPM_RESOLUTION_UNREAD)
    }

    /// The [`DIAG_REF_INVALID`] diagnostic that says why a pnpm lock's
    /// vendored wiring of patch `uuid` was withheld: the one in the
    /// withheld file whose text carries `marker` and the uuid.
    fn pnpm_withheld_diag(&self, uuid: &str, marker: &str) -> Option<&Diag> {
        self.withheld
            .iter()
            .filter(|w| w.uuid == uuid && w.mode == WiringMode::Vendored)
            .find_map(|w| {
                self.diagnostics.iter().find(|d| {
                    d.code == DIAG_REF_INVALID
                        && d.file == w.file
                        && d.detail.contains(marker)
                        && d.detail.contains(uuid)
                })
            })
    }

    /// Whether any lock discovery read resolves `purl` (any spelling) at
    /// all: wired to a Socket patch, contested, or from elsewhere
    /// ([`Discovery::resolved_elsewhere`]).
    pub fn resolves_package(&self, purl: &str) -> bool {
        let key = canonical_base_purl(purl);
        self.refs.iter().any(|r| PurlKey::same(&r.purl, &key))
            || self.contested.iter().any(|c| PurlKey::same(&c.purl, &key))
            || self.elsewhere.iter().any(|e| PurlKey::same(&e.purl, &key))
    }

    fn recognize(&mut self, uuid: &str, mode: WiringMode, file: &str) {
        self.recognized.push(Recognized {
            uuid: uuid.to_string(),
            mode,
            file: PathBuf::from(file),
        });
    }

    /// Record that patch `uuid` is wired for `purl` but must not be
    /// attested, for the reason `file` shows ([`Unattested`]). Pushed
    /// beside the ref itself, or, for a vendored sbt pin (whose claim is
    /// the vendor ledger's, not a ref's), alone.
    pub(crate) fn unattested(
        &mut self,
        purl: &str,
        uuid: &str,
        file: &str,
        detail: String,
        kind: UnattestedKind,
    ) {
        self.unattested.push(Unattested {
            purl: canonical_base_purl(purl),
            uuid: uuid.to_string(),
            file: PathBuf::from(file),
            detail,
            kind,
        });
    }

    /// Take the lock pin from every hosted ref of root-relative lock `file`,
    /// because the project's own configuration tells the package manager
    /// not to read that lock (`why` names the setting and what it does):
    /// what installs is then resolved afresh, so the pin fixes no bytes
    /// and the ref has no lockfile basis ([`PatchedRef::lockfile_basis_ok`]).
    /// Only an installed tree whose every copy verifies attests it. One
    /// [`DIAG_REF_UNATTRIBUTABLE`] names the pins. Called once the
    /// extractor has pushed `file`'s refs; the vendored half is
    /// [`Discovery::unattest_vendored_not_read`].
    pub(crate) fn unpin_lock_not_read(&mut self, file: &str, why: &str) {
        let mut unpinned: BTreeSet<String> = BTreeSet::new();
        for r in self.refs.iter_mut().filter(|r| {
            r.mode == WiringMode::Hosted && r.source_file == Path::new(file) && r.integrity_required
        }) {
            r.locked_integrity = None;
            unpinned.insert(r.purl.clone());
        }
        if unpinned.is_empty() {
            return;
        }
        self.diag(
            DIAG_REF_UNATTRIBUTABLE,
            file,
            format!(
                "{file}: {why}, so its hosted pins of {} are not attested from the lock alone, \
                 only from an installed tree whose every copy verifies",
                unpinned.into_iter().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    /// Mark every vendored ref of root-relative lock `file`
    /// [`UnattestedKind::LockNotRead`], because the project's own
    /// configuration tells the package manager not to read that lock
    /// (`why`, as in [`Discovery::unpin_lock_not_read`]): the vendored basis
    /// is the committed artifact, which nothing installs through a lock
    /// nothing reads. `wired` exempts a ref that a file the package manager
    /// does read routes to the same artifact (a pnpm override). The refs
    /// stay refs: the wiring is intact, and no `scan` / `vendor` re-run
    /// clears a setting.
    pub(crate) fn unattest_vendored_not_read(
        &mut self,
        file: &str,
        why: &str,
        wired: impl Fn(&PatchedRef) -> bool,
    ) {
        let marks: Vec<UnwiredCopy> = self
            .refs
            .iter()
            .filter(|r| r.mode == WiringMode::Vendored && r.source_file == Path::new(file))
            .filter(|r| !wired(r))
            .map(|r| UnwiredCopy {
                scope: Some((r.source_file.clone(), r.part)),
                // Only while the ref survives every contest.
                target: CopyTarget::Ref {
                    purl: r.purl.clone(),
                    uuid: r.uuid.clone(),
                },
                file: r.source_file.clone(),
                detail: format!("its pin is in {file}, and {why}"),
                kind: UnattestedKind::LockNotRead,
            })
            .collect();
        self.unwired_copies.extend(marks);
    }

    /// Record a copy some build installs where no Socket wiring reaches,
    /// when the files cannot tie it to a ref's exact `name@version` or
    /// cannot say the build runs it ([`UnwiredCopy`]). Every ref it may
    /// stand beside is marked [`Unattested`] — a missed attestation at
    /// worst, never a false one — and stays a ref, so no ledger claim dies
    /// over evidence a rewire could never clear.
    pub(crate) fn unwired_copy(&mut self, copy: UnwiredCopy) {
        self.unwired_copies.push(copy);
    }

    /// Mark every surviving ref an [`UnwiredCopy`] covers [`Unattested`]
    /// (the first covering copy names the cause), once every extractor has
    /// run.
    fn unattest_unwired_copies(&mut self) {
        let copies = std::mem::take(&mut self.unwired_copies);
        let marks: Vec<Unattested> = self
            .refs
            .iter()
            .filter_map(|r| {
                let c = copies.iter().find(|c| c.covers(r))?;
                Some(Unattested {
                    purl: r.purl.clone(),
                    uuid: r.uuid.clone(),
                    file: c.file.clone(),
                    detail: c.detail.clone(),
                    kind: c.kind,
                })
            })
            .collect();
        self.unattested.extend(marks);
    }

    fn finalize(&mut self) {
        self.elsewhere.sort();
        self.elsewhere.dedup();
        self.unpatched_copies.sort();
        self.unpatched_copies.dedup();
        self.unattested.sort();
        self.unattested.dedup();
        self.contested.sort();
        self.contested.dedup();
        for refs in [&mut self.refs, &mut self.shadowed, &mut self.rewirable] {
            refs.sort_by(|a, b| {
                (&a.source_file, &a.purl, &a.uuid, a.mode, a.part).cmp(&(
                    &b.source_file,
                    &b.purl,
                    &b.uuid,
                    b.mode,
                    b.part,
                ))
            });
            refs.dedup();
        }
        self.diagnostics
            .sort_by(|a, b| (&a.file, a.code, &a.detail).cmp(&(&b.file, b.code, &b.detail)));
        self.recognized.sort();
        self.recognized.dedup();
        self.read.sort();
        self.read.dedup();
        self.withheld.sort();
        self.withheld.dedup();
        self.stale_selectors.sort();
        self.stale_selectors.dedup();
    }
}

// ── orchestrator ─────────────────────────────────────────────────────────

/// Discovery knobs.
#[derive(Debug, Clone, Default)]
pub struct DiscoverOptions {
    /// Extra patch-server ORIGINS whose URLs count as hosted references in
    /// addition to `https://patch.socket.dev` — the operator's
    /// `--patch-server-url` / `SOCKET_PATCH_SERVER_URL` deployment (staging,
    /// self-hosted, local test servers). Compared on scheme + host + port.
    pub patch_server_origins: Vec<String>,
}

/// [`discover_patched_refs_with`] with default options (only Socket's
/// public patch server counts as a hosted origin).
pub async fn discover_patched_refs(root: &Path) -> Discovery {
    discover_patched_refs_with(root, &DiscoverOptions::default()).await
}

/// Scan `root`'s lockfiles/configs for Socket-patched dependency references.
/// See the module docs for the contract; the extractor order below is fixed
/// only for deterministic diagnostics — refs are sorted afterwards.
pub async fn discover_patched_refs_with(root: &Path, opts: &DiscoverOptions) -> Discovery {
    discover_with_ctx(DiscoverCtx::with_origins(root, &opts.patch_server_origins)).await
}

/// [`discover_patched_refs_with`] reading the lock and config files through
/// `snapshot`, so a run that also inventories the lockfiles reads each file
/// once.
pub async fn discover_patched_refs_in(
    snapshot: &crate::vendor::lock_inventory::DiskSnapshot<'_>,
    opts: &DiscoverOptions,
) -> Discovery {
    discover_patched_refs_view(
        crate::vendor::lock_inventory::ProjectView::Snapshot(snapshot),
        opts,
    )
    .await
}

/// [`discover_patched_refs_with`] over any [`ProjectView`]: the disk, a
/// per-run snapshot of it (possibly overlaid with a rewrite's output, see
/// [`DiskSnapshot::overlay`]), or an in-memory project. Over memory the
/// disk-only probes (installed trees, vendored artifact dirs, the sbt
/// resolution evidence) see nothing, exactly as an in-memory hosted scan
/// sees no installed tree.
///
/// [`ProjectView`]: crate::vendor::lock_inventory::ProjectView
/// [`DiskSnapshot::overlay`]: crate::vendor::lock_inventory::DiskSnapshot::overlay
pub async fn discover_patched_refs_view(
    view: crate::vendor::lock_inventory::ProjectView<'_>,
    opts: &DiscoverOptions,
) -> Discovery {
    // Boxed as `Send` here, where the extractors' futures are concrete: the
    // in-memory hosted engine's future must be `Send`, and proving it
    // through every extractor from inside the engine's loops trips rustc's
    // higher-ranked auto-trait check.
    let run: std::pin::Pin<Box<dyn std::future::Future<Output = Discovery> + Send + '_>> = Box::pin(
        discover_with_ctx(DiscoverCtx::over(view, &opts.patch_server_origins)),
    );
    run.await
}

async fn discover_with_ctx(mut ctx: DiscoverCtx<'_>) -> Discovery {
    let mut out = Discovery::default();
    // Each extractor's reads are tagged with the vendor ecosystem it reads
    // for ([`Discovery::read`]).
    ctx.ecosystem = "npm";
    ignore_member_stray_locks(&mut ctx, &mut out).await;
    npm::extract(&ctx, &mut out).await;
    yarn::extract(&ctx, &mut out).await;
    bun::extract(&ctx, &mut out).await;
    vlt::extract(&ctx, &mut out).await;
    user_patched::extract(&ctx, &mut out).await;
    ctx.ecosystem = "cargo";
    cargo::extract(&ctx, &mut out).await;
    ctx.ecosystem = "golang";
    golang::extract(&ctx, &mut out).await;
    ctx.ecosystem = "pypi";
    pypi_locks::extract(&ctx, &mut out).await;
    pypi_other::extract(&ctx, &mut out).await;
    ctx.ecosystem = "gem";
    gem::extract(&ctx, &mut out).await;
    ctx.ecosystem = "composer";
    composer::extract(&ctx, &mut out).await;
    ctx.ecosystem = "maven";
    maven::extract(&ctx, &mut out).await;
    gradle::extract(&ctx, &mut out).await;
    sbt::extract(&ctx, &mut out).await;
    bazel_maven::extract(&ctx, &mut out).await;
    ctx.ecosystem = "nuget";
    nuget::extract(&ctx, &mut out).await;
    ctx.ecosystem = "deno";
    deno::extract(&ctx, &mut out).await;
    out.contest_within_locks();
    out.contest_across_locks();
    out.unattest_unwired_copies();
    out.recognized.extend(ctx.take_recognized());
    out.read.extend(ctx.take_read());
    out.patch_server_origins = ctx.origin.origins().to_vec();
    // A wheel that vendored mode committed as a download cache of Bazel
    // is wired by a line that names it on the patch host.
    if let Some(root) = ctx.disk_root_reading([crate::vendor::VENDOR_STATE_REL]) {
        crate::vendor::pypi_distdir::claim(root, &mut out).await;
    }
    out.finalize();
    out
}

/// A workspace member's own npm, Bun or vlt lock that its package manager
/// never reads (npm #1094, Bun #1101, vlt #1134: the member installs from
/// the workspace root's lock, see
/// [`crate::hosted::governing_root::member_stray_lock`]) is read as absent,
/// as it is by the install: nothing in it is wiring, so its pins attest
/// nothing. So is a pnpm workspace member's own lock while the workspace
/// shares one, and a yarn 1 workspace member's classic `yarn.lock`
/// ([`crate::hosted::governing_root::member_unread_lock`]). Its Socket
/// identities are still recognized (rule 11), so a
/// ledger claim it alone mentions is dead, and one diagnostic says why.
/// Disk runs only: an in-memory project has no ancestors.
async fn ignore_member_stray_locks(ctx: &mut DiscoverCtx<'_>, out: &mut Discovery) {
    use crate::hosted::governing_root::{
        member_stray_lock, member_stray_lock_own_files, member_unread_lock,
    };
    // Declares the project files the check reads; the rest are above the
    // project, which no overlay of the project's files changes.
    let own_files =
        member_stray_lock_own_files().chain([crate::utils::pnpm_workspace::PNPM_WORKSPACE]);
    let Some(root) = ctx.disk_root_reading(own_files) else {
        return;
    };
    let stray = match member_stray_lock(root).await {
        Some(stray) => stray,
        None => match member_unread_lock(root).await {
            Some(stray) => stray,
            None => return,
        },
    };
    for rel in &stray.ignored {
        let mentions = match ctx.view.read_bytes(rel).await {
            Ok(bytes) => {
                !socket_identities(&String::from_utf8_lossy(&bytes), &ctx.origin).is_empty()
            }
            Err(_) => false,
        };
        ctx.recognize_ignored(rel).await;
        if mentions {
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                rel,
                format!(
                    "{}, so the Socket references in {rel} are not attested; run socket-patch \
                     from {} (the {})",
                    stray.detail,
                    stray.root.display(),
                    stray.root_kind
                ),
            );
        }
    }
    ctx.ignored = stray.ignored;
}

/// What every extractor receives: the project view plus the hosted-origin
/// allowlist, with the guarded-read and identity helpers bolted on.
pub(crate) struct DiscoverCtx<'a> {
    /// Where the guarded reads read from: the root on disk, a per-run
    /// snapshot of it, or an in-memory project.
    pub(crate) view: crate::vendor::lock_inventory::ProjectView<'a>,
    /// The host policy [`Self::hosted_uuid`] and [`Self::locate`] classify under.
    origin: OriginPolicy<'a>,
    /// Root-relative lock files the package manager never reads here (a
    /// workspace member's stray lock, see [`ignore_member_stray_locks`]):
    /// the guarded reads see them as absent.
    ignored: Vec<&'static str>,
    /// What the guarded reads have recognized so far (rule 11) — collected
    /// here, not in the extractor's `&mut Discovery`, so a read into a
    /// scratch `Discovery` (a file parsed only to explain it) still counts.
    /// A `Mutex` keeps the ctx `Sync` across the extractors' `.await`s.
    recognized: Mutex<BTreeSet<Recognized>>,
    /// The ecosystem the running extractor reads for (set by
    /// [`discover_with_ctx`] between extractors), tagging [`Self::read`].
    ecosystem: &'static str,
    /// Every guarded read so far ([`Discovery::read`]).
    read: Mutex<BTreeSet<ReadFile>>,
}

impl<'a> DiscoverCtx<'a> {
    pub(crate) fn with_origins(root: &'a Path, patch_server_origins: &'a [String]) -> Self {
        Self::over(
            crate::vendor::lock_inventory::ProjectView::Disk(root),
            patch_server_origins,
        )
    }

    pub(crate) fn over(
        view: crate::vendor::lock_inventory::ProjectView<'a>,
        patch_server_origins: &'a [String],
    ) -> Self {
        DiscoverCtx {
            view,
            origin: OriginPolicy::new(patch_server_origins),
            ignored: Vec::new(),
            recognized: Mutex::new(BTreeSet::new()),
            ecosystem: "",
            read: Mutex::new(BTreeSet::new()),
        }
    }

    /// Account for `text`, which a walk through [`Self::view`] read from
    /// `rel` on this ctx's behalf, exactly as [`Self::read_text`] accounts
    /// for its own reads (rule 11 recognition and the read log).
    pub(crate) fn adopt_read(&self, rel: &str, text: &str) {
        self.log_read(rel, true);
        self.recognize_text(rel, text);
    }

    /// Log a guarded read of `rel` ([`Discovery::read`]).
    fn log_read(&self, rel: &str, readable: bool) {
        self.read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ReadFile {
                ecosystem: self.ecosystem,
                file: PathBuf::from(rel),
                readable,
            });
    }

    /// Every guarded read so far, draining the log.
    pub(crate) fn take_read(&self) -> Vec<ReadFile> {
        let mut read = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *read).into_iter().collect()
    }

    /// The project root on disk, for the probes only a real tree answers
    /// (installed packages, vendored artifact dirs, build evidence); `None`
    /// over an in-memory project, where those probes find nothing.
    pub(crate) fn disk_root(&self) -> Option<&'a Path> {
        self.view.disk_root()
    }

    /// [`Self::disk_root`] for a probe that reads exactly `paths` (see
    /// [`crate::vendor::lock_inventory::DiskSnapshot::root_reading`]).
    pub(crate) fn disk_root_reading<P: AsRef<Path>>(
        &self,
        paths: impl IntoIterator<Item = P>,
    ) -> Option<&'a Path> {
        self.view.disk_root_reading(paths)
    }

    /// Record every Socket identity `text` (the content of root-relative
    /// `rel`) mentions — see [`socket_identities`].
    fn recognize_text(&self, rel: &str, text: &str) {
        let found = socket_identities(text, &self.origin);
        if found.is_empty() {
            return;
        }
        let mut seen = self
            .recognized
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (uuid, mode) in found {
            seen.insert(Recognized {
                uuid,
                mode,
                file: PathBuf::from(rel),
            });
        }
    }

    /// Recognize a HOST-INDEPENDENT `socket-patch-<uuid>` name that the
    /// extractor tied to a Socket-host url (or this project's vendor dir) in
    /// the SAME element, which names another patch — a maven `<repository>`
    /// whose `<id>` and `<url>` disagree, a nuget `<add>` whose `key` and
    /// `value` do. The sweep never counts bare names (a staging registry
    /// reuses the grammar), but once its element is host-verified the name
    /// is a Socket identity like any other, and the rejected pairing must
    /// not leave it to the raw-text fallback, which would find the name's
    /// uuid in pin position (rule 11).
    pub(crate) fn recognize_paired_name(&self, rel: &str, uuid: &str, mode: WiringMode) {
        if !is_canonical_uuid(uuid) {
            return;
        }
        self.recognized
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(Recognized {
                uuid: uuid.to_string(),
                mode,
                file: PathBuf::from(rel),
            });
    }

    /// Everything recognized so far, draining the collector.
    pub(crate) fn take_recognized(&self) -> Vec<Recognized> {
        let mut seen = self
            .recognized
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *seen).into_iter().collect()
    }

    /// Sweep a file the package manager IGNORES in favor of a sibling
    /// (`shrinkwrap.yaml` beside `pnpm-lock.yaml`, `bun.lockb` beside
    /// `bun.lock`, a second nuget config spelling) for the identities it
    /// mentions, without reading it as a lock: nothing in it is wiring, so a
    /// ledger claim it alone keeps textually "alive" must be dead (rule 11).
    /// Quiet — a missing or unreadable ignored file is not a finding.
    pub(crate) async fn recognize_ignored(&self, rel: &str) {
        if let Ok(bytes) = self.view.read_bytes(rel).await {
            self.recognize_text(rel, &String::from_utf8_lossy(&bytes));
        }
    }

    /// [`OriginPolicy::hosted_uuid`] under this run's origins.
    pub(crate) fn hosted_uuid(&self, url: &str) -> Option<String> {
        self.origin.hosted_uuid(url)
    }

    /// Whether `origin` (`http(s)://host[:port]`) is a patch server's
    /// under this run's origins: where a registry address has to be for
    /// the registry to be hosted mode's.
    pub(crate) fn on_patch_server(&self, origin: &str) -> bool {
        crate::origin::on_patch_server_origin(origin, self.origin.origins())
    }

    /// [`OriginPolicy::hosted_patch`] under this run's origins.
    pub(crate) fn hosted_patch(&self, url: &str) -> Option<HostedPatch<'_>> {
        self.origin.hosted_patch(url)
    }

    /// [`OriginPolicy::locate`] under this run's origins.
    pub(crate) fn locate(&self, s: &str, opts: LocateOpts) -> Located {
        self.origin.locate(s, opts)
    }

    /// Whether `rel` exists (lstat — a dangling symlink still "exists", the
    /// read then fails and diagnoses).
    pub(crate) async fn exists(&self, rel: &str) -> bool {
        !self.is_ignored(rel) && self.view.exists_no_follow(rel).await
    }

    /// Whether `rel` is a lock the package manager never reads here.
    fn is_ignored(&self, rel: &str) -> bool {
        self.ignored.contains(&rel)
    }

    /// [`Self::read_text`] for a path that may be no file at all (one the
    /// Maven reactor reader asks about: a module named by its directory, a
    /// module's `.mvn` file): missing, or not a file that can be opened, it
    /// is `Ok(None)` with no diagnostic. What is read is recognized and
    /// logged all the same. A file that is there but is not UTF-8 text is
    /// `Err`, with the reader's message: its content is unknown, which the
    /// caller must say rather than take the file for absent.
    pub(crate) async fn read_text_quiet(&self, rel: &str) -> Result<Option<String>, String> {
        if self.is_ignored(rel) {
            return Ok(None);
        }
        match self.view.read_text(rel).await {
            Ok(text) => {
                self.log_read(rel, true);
                self.recognize_text(rel, &text);
                Ok(Some(text))
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                self.log_read(rel, false);
                Err(e.to_string())
            }
            Err(_) => Ok(None),
        }
    }

    /// Guarded UTF-8 read of root-relative `rel`: `None` when missing
    /// (silent) or unreadable ([`DIAG_LOCKFILE_UNREADABLE`] recorded). The
    /// content is swept for the Socket identities it mentions BEFORE any
    /// parsing (rule 11) — so a file that then fails to parse, or an entry
    /// the extractor rejects or skips, is still recognized.
    pub(crate) async fn read_text(&self, rel: &str, out: &mut Discovery) -> Option<String> {
        if self.is_ignored(rel) {
            return None;
        }
        match self.view.read_text(rel).await {
            Ok(text) => {
                self.log_read(rel, true);
                self.recognize_text(rel, &text);
                Some(text)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.log_read(rel, false);
                out.diag(
                    DIAG_LOCKFILE_UNREADABLE,
                    rel,
                    format!("cannot read {rel}: {e}"),
                );
                None
            }
        }
    }

    /// [`DiscoverCtx::read_text`] for a pip requirements file: the bytes are
    /// decoded as pip decodes them ([`crate::utils::requirements::decode`]:
    /// a UTF-16 / UTF-32 byte-order mark, a PEP 263 coding line, else
    /// UTF-8), so a UTF-16 export pip and uv install from is evidence like
    /// its UTF-8 twin (#1120). A file those rules cannot decode records
    /// [`DIAG_LOCKFILE_UNREADABLE`].
    pub(crate) async fn read_requirements_text(
        &self,
        rel: &str,
        out: &mut Discovery,
    ) -> Option<String> {
        let bytes = match self.view.read_bytes(rel).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                self.log_read(rel, false);
                out.diag(
                    DIAG_LOCKFILE_UNREADABLE,
                    rel,
                    format!("cannot read {rel}: {e}"),
                );
                return None;
            }
        };
        match crate::utils::requirements::decode(&bytes) {
            Some(text) => {
                self.log_read(rel, true);
                self.recognize_text(rel, &text);
                Some(text)
            }
            None => {
                self.log_read(rel, false);
                out.diag(
                    DIAG_LOCKFILE_UNREADABLE,
                    rel,
                    format!(
                        "cannot read {rel}: not text pip's decoding rules can read (a \
                         byte-order mark, a PEP 263 coding line, or UTF-8)"
                    ),
                );
                None
            }
        }
    }

    /// `rel`'s text when it can be read, with no diagnostic and no
    /// recognition: for advisory inputs that never carry wiring (the root
    /// `package.json`'s npm `overrides`).
    pub(crate) async fn read_advisory_text(&self, rel: &str) -> Option<String> {
        self.view.read_text(rel).await.ok()
    }

    /// [`DiscoverCtx::read_advisory_text`] that tells a file that is not
    /// there (`Ok(None)`) from one that is there and cannot be read
    /// (`Err`), for a reader that must not take the second for "declares
    /// nothing".
    pub(crate) async fn read_advisory_text_if_present(
        &self,
        rel: &str,
    ) -> Result<Option<String>, ()> {
        match self.view.read_text(rel).await {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }

    /// Bytes twin of [`DiscoverCtx::read_advisory_text`] (a user's `file:`
    /// tarball, read only to name the package it holds).
    pub(crate) async fn read_advisory_bytes(&self, rel: &str) -> Option<Vec<u8>> {
        self.view.read_bytes(rel).await.ok()
    }

    /// Bytes twin of [`DiscoverCtx::read_text`] (JSON and binary locks). A
    /// binary lock is swept through its lossy UTF-8 view: string pools store
    /// resolutions verbatim, and a stale string an older patch generation
    /// left in `bun.lockb`'s append-only pool names a DEAD patch, which is
    /// exactly what recognition should say about it.
    pub(crate) async fn read_bytes(&self, rel: &str, out: &mut Discovery) -> Option<Vec<u8>> {
        if self.is_ignored(rel) {
            return None;
        }
        match self.view.read_bytes(rel).await {
            Ok(bytes) => {
                self.log_read(rel, true);
                self.recognize_text(rel, &String::from_utf8_lossy(&bytes));
                Some(bytes)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.log_read(rel, false);
                out.diag(
                    DIAG_LOCKFILE_UNREADABLE,
                    rel,
                    format!("cannot read {rel}: {e}"),
                );
                None
            }
        }
    }
}

// ── identity helpers ─────────────────────────────────────────────────────

/// Every Socket patch identity `text` MENTIONS, by wiring mode — the sweep
/// behind rule 11, run over the content of every file discovery reads. It is
/// deliberately a superset of what any extractor accepts (it must recognize
/// exactly the shapes extractors reject), yet never counts a uuid on a host
/// outside the allowlist or a bare name:
///
/// * [`WiringMode::Vendored`]: `.socket/vendor/<eco>/<uuid>` ANYWHERE — a
///   `../` / absolute / other-checkout spelling or a traversal leaf
///   included (the ledger's raw-text fallback would match those too) — and
///   the same path as a vlt `file` DepID spells it (`/` as `+` in tilde
///   ids, `§` in legacy ids), since a vlt node key may be its only mention;
/// * [`WiringMode::Hosted`]: every canonical-uuid path segment of a url on
///   an accepted patch-server origin
///   ([`crate::origin::hosted_patch_url_uuids`]: plain,
///   `sparse+` / `registry+` prefixed, or a wholly percent-encoded berry
///   `__archiveUrl`), and every canonical-uuid segment of a
///   `patch.socket.dev/gopatch/…` Go module path.
///
/// The escapes the extractors' parsers decode (JSON / TOML `\uXXXX`, XML
/// character and named entities — nuget's hand-edit tolerance) are decoded
/// first, so the sweep sees every string an extractor sees; then JSON `\/`
/// escapes and (doubled) Windows backslashes are folded to `/`. Bounded
/// work per anchor, so a tampered multi-megabyte lock costs one linear pass
/// per anchor kind.
///
/// Memoized by content ([`IdentityMemo`]): one scan runs several
/// discoveries over mostly byte-identical lockfiles, and this sweep is the
/// largest per-file cost after parsing. The host matcher is the policy's
/// own ([`OriginPolicy::host_finder`]), built once per run.
fn socket_identities(text: &str, policy: &OriginPolicy<'_>) -> BTreeSet<(String, WiringMode)> {
    IdentityMemo::sweep(text, policy)
}

/// The process-wide memo behind [`socket_identities`]: the sweep's result
/// keyed by the SHA-256 of the swept text and the (sorted, deduplicated)
/// origin allowlist — never by path, so a pending rewrite overlaid on a
/// path, or the file rewritten on disk, is swept afresh. The sweep is a
/// pure function of exactly that key (the origins are only ever tested
/// with `any`). Small texts are swept directly (hashing them saves
/// nothing), and only the most recent [`IdentityMemo::CAPACITY`] results
/// are kept.
struct IdentityMemo;

type IdentitySet = BTreeSet<(String, WiringMode)>;
type IdentityKey = ([u8; 32], Vec<String>);

impl IdentityMemo {
    const CAPACITY: usize = 64;
    /// Below this many bytes the sweep is cheaper than the hash.
    const MIN_LEN: usize = 16 * 1024;

    fn entries() -> &'static Mutex<std::collections::VecDeque<(IdentityKey, IdentitySet)>> {
        static ENTRIES: std::sync::OnceLock<
            Mutex<std::collections::VecDeque<(IdentityKey, IdentitySet)>>,
        > = std::sync::OnceLock::new();
        ENTRIES.get_or_init(|| Mutex::new(std::collections::VecDeque::new()))
    }

    fn sweep(text: &str, policy: &OriginPolicy<'_>) -> IdentitySet {
        if text.len() < Self::MIN_LEN {
            return socket_identities_inner(text, policy);
        }
        use sha2::Digest as _;
        let mut origin_key = policy.origins().to_vec();
        origin_key.sort();
        origin_key.dedup();
        let key: IdentityKey = (sha2::Sha256::digest(text.as_bytes()).into(), origin_key);
        let lock = || {
            Self::entries()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((_, found)) = lock().iter().find(|(k, _)| *k == key) {
            return found.clone();
        }
        let found = socket_identities_inner(text, policy);
        let mut entries = lock();
        if !entries.iter().any(|(k, _)| *k == key) {
            if entries.len() == Self::CAPACITY {
                entries.pop_front();
            }
            entries.push_back((key, found.clone()));
        }
        found
    }
}

/// The hosted patch uuids `text` mentions, under the same recognition
/// rules as discovery's sweep (the upstream restore's "does anything in
/// this file still need the hosted-side setting" probe).
pub(crate) fn hosted_uuids_in_text(text: &str, origins: &[String]) -> BTreeSet<String> {
    socket_identities(text, &OriginPolicy::new(origins))
        .into_iter()
        .filter(|(_, mode)| *mode == WiringMode::Hosted)
        .map(|(uuid, _)| uuid)
        .collect()
}

fn socket_identities_inner(
    text: &str,
    policy: &OriginPolicy<'_>,
) -> BTreeSet<(String, WiringMode)> {
    use aho_corasick::AhoCorasick;

    let mut found = BTreeSet::new();
    // The escape fold the vendored revert's keep-checks share
    // ([`crate::utils::path_spelling::mentions_path`] also collapses
    // separator runs and ignores case; this sweep keeps both as written,
    // since its hosted-url recognition anchors on `://`).
    let norm = crate::utils::path_spelling::fold_path_spellings(text);
    let bytes = norm.as_bytes();

    // Every anchor in one pass. None of them overlaps itself, so each
    // pattern's occurrences here are exactly its `match_indices`.
    const VENDOR_SEPS: [char; 3] = ['/', '+', '§'];
    const GO: usize = VENDOR_SEPS.len();
    static ANCHORS: std::sync::OnceLock<(Vec<String>, AhoCorasick)> = std::sync::OnceLock::new();
    let (anchors, anchor_finder) = ANCHORS.get_or_init(|| {
        let mut anchors: Vec<String> = VENDOR_SEPS
            .iter()
            .map(|sep| format!("{VENDOR_DIR}/").replace('/', &sep.to_string()))
            .collect();
        anchors.push(HOSTED_GO_MODULE_PREFIX.to_string());
        let finder = AhoCorasick::new(&anchors).expect("literal anchor patterns");
        (anchors, finder)
    });
    for m in anchor_finder.find_overlapping_iter(bytes) {
        let (pattern, at) = (m.pattern().as_usize(), m.start());
        if pattern == GO {
            let start = m.end();
            let end = token_end(bytes, start, b"@");
            for segment in norm[start..end].split('/') {
                if is_canonical_uuid(segment) {
                    found.insert((segment.to_string(), WiringMode::Hosted));
                }
            }
            continue;
        }
        let sep = VENDOR_SEPS[pattern];
        let rest = &norm[at + anchors[pattern].len()..];
        for eco in ECOSYSTEM_DIRS {
            let uuid = rest
                .strip_prefix(eco)
                .and_then(|r| r.strip_prefix(sep))
                .and_then(|r| r.get(..36))
                .filter(|u| is_canonical_uuid(u));
            if let Some(uuid) = uuid {
                found.insert((uuid.to_string(), WiringMode::Vendored));
            }
        }
    }

    // Cheap pre-filter: only a token naming an accepted host (any ASCII
    // case) can be ours.
    let host_finder = policy.host_finder();
    static SEPARATORS: std::sync::OnceLock<AhoCorasick> = std::sync::OnceLock::new();
    let separators = SEPARATORS.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(["://", "%3a%2f%2f"])
            .expect("literal separator patterns")
    });
    for m in separators.find_overlapping_iter(bytes) {
        let Some(start) = scheme_start(bytes, m.start()) else {
            continue;
        };
        let end = token_end(bytes, m.end(), b"");
        if !host_finder.is_match(&bytes[start..end]) {
            continue;
        }
        let uuids = crate::origin::hosted_patch_url_uuids(&norm[start..end], policy.origins());
        for uuid in uuids.into_iter().flatten() {
            found.insert((uuid, WiringMode::Hosted));
        }
    }
    found
}

/// Start of the url whose `://` (or `%3A%2F%2F`) is at byte `at`: the
/// LONGEST http(s) scheme spelling ending there (cargo's `sparse+` /
/// `registry+` kinds included) — only http(s) urls can be Socket-hosted, so
/// any other scheme is `None`. Matching a known spelling rather than
/// walking back over scheme characters keeps the string before it out of
/// the url: bun's `name@url` specs, berry's `=` bindings, and above all a
/// binary lock's string pool, whose strings abut with no delimiter.
fn scheme_start(bytes: &[u8], at: usize) -> Option<usize> {
    const SCHEMES: [&[u8]; 6] = [
        b"registry+https",
        b"registry+http",
        b"sparse+https",
        b"sparse+http",
        b"https",
        b"http",
    ];
    let head = &bytes[..at];
    SCHEMES
        .iter()
        .find(|scheme| {
            head.len() >= scheme.len()
                && head[head.len() - scheme.len()..].eq_ignore_ascii_case(scheme)
        })
        .map(|scheme| at - scheme.len())
}

/// End of the token starting at byte `from`: the first delimiter a lock or
/// config format puts after a url / path (whitespace, quotes, brackets, XML
/// tag starts, list and binding separators, any control byte), plus
/// `extra`. Delimiters are all ASCII, so the result is always a char
/// boundary.
fn token_end(bytes: &[u8], from: usize, extra: &[u8]) -> usize {
    let mut end = from;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || b.is_ascii_control()
            || b"\"'`<>,;()[]{}|&".contains(&b)
            || extra.contains(&b)
        {
            break;
        }
        end += 1;
    }
    end
}

/// Parse a JSON document read from root-relative `file`; `Err` carries the
/// diagnostic detail `"<file> is not valid JSON: <error>"`. No BOM handling:
/// the callers that tolerate one strip it first.
pub(crate) fn parse_json(file: &str, bytes: &[u8]) -> Result<serde_json::Value, String> {
    // npm and Composer both read past a leading UTF-8 BOM, and the
    // rewriters keep one, so a wired BOM lock must stay discoverable.
    crate::vendor::common::parse_json_manifest(bytes)
        .map_err(|e| format!("{file} is not valid JSON: {e}"))
}

/// How [`toml_or_diag`] spells the parse error in its diagnostic (the goldens
/// pin each extractor's `detail` byte for byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TomlDiag {
    /// The error trailing whitespace trimmed (cargo).
    TrimEnd,
    /// The error as displayed (pypi locks).
    Raw,
    /// The error's lines trimmed and joined by spaces (the other pypi
    /// readers, whose caller strips a leading BOM first).
    BomFlattened,
}

/// Parse `text` as TOML, recording [`DIAG_LOCKFILE_UNPARSEABLE`] for
/// root-relative `file` (in `style`) on failure.
///
/// Discovery only reads, so this is toml_edit's read-only parse: the
/// document keeps byte spans into `text` instead of copying every key,
/// value and comment out of it the way a [`toml_edit::DocumentMut`] does.
/// On a large `poetry.lock` that copy, and freeing it, cost more than the
/// parse itself (#1473). Values read the same either way (`as_str` and
/// friends return the decoded value); only an item's layout (its raw
/// decor, as `poetry_lock::is_multiline_array` reads) needs the source.
/// The PyPI lock extractors read this document directly; the cargo and
/// pyproject/hatch readers still convert it with `into_mut`, as their
/// helpers take a `DocumentMut`.
pub(crate) fn toml_or_diag<S: AsRef<str>>(
    file: &str,
    text: S,
    style: TomlDiag,
    out: &mut Discovery,
) -> Option<toml_edit::Document<S>> {
    toml_result_or_diag(file, toml_edit::Document::parse(text), style, out)
}

/// [`toml_or_diag`] for a parse the caller already took (a shared one, as
/// `lock_fragments::parse_lock` hands out).
pub(crate) fn toml_result_or_diag<T>(
    file: &str,
    parsed: Result<T, toml_edit::TomlError>,
    style: TomlDiag,
    out: &mut Discovery,
) -> Option<T> {
    match parsed {
        Ok(doc) => Some(doc),
        Err(e) => {
            let reason = match style {
                TomlDiag::TrimEnd => e.to_string().trim_end().to_string(),
                TomlDiag::Raw => e.to_string(),
                TomlDiag::BomFlattened => {
                    let reason = e.to_string();
                    let reason = reason.lines().map(str::trim).collect::<Vec<_>>().join(" ");
                    reason.trim().to_string()
                }
            };
            out.diag(
                DIAG_LOCKFILE_UNPARSEABLE,
                file,
                format!("{file} is not valid TOML: {reason}"),
            );
            None
        }
    }
}

// ── purl helpers ─────────────────────────────────────────────────────────

/// [`canonical_base_purl`] for a ref about to be pushed, plus shape checks:
/// a known ecosystem type and a non-empty name and version (the version
/// after the LAST `@`, containing no `/`).
fn validated_ref_purl(purl: &str) -> Option<String> {
    let canonical = canonical_base_purl(purl);
    Ecosystem::from_purl(&canonical)?;
    let rest = canonical.strip_prefix("pkg:")?;
    let (_, name_version) = rest.split_once('/')?;
    let (name, version) = name_version.rsplit_once('@')?;
    if name.is_empty() || version.is_empty() || version.contains('/') {
        return None;
    }
    Some(canonical)
}

/// The validating purl builders of rule 6 — [`crate::utils::purl`]'s, the
/// same ones the lock inventory's registry views build their purls with.
pub use crate::utils::purl::{
    composer_purl, golang_purl, maven_purl, npm_purl, pypi_purl, simple_purl,
};

// ── ledger wiring-liveness proofs (used by the CLI) ──────────────────────

impl Discovery {
    /// Whether any discovered reference wires `purl` (any spelling) in
    /// `mode`, whichever patch it names.
    pub fn wires_package(&self, purl: &str, mode: WiringMode) -> bool {
        let key = canonical_base_purl(purl);
        self.refs
            .iter()
            .any(|r| r.mode == mode && PurlKey::same(&r.purl, &key))
    }

    /// Liveness of a VENDOR-ledger entry — the ONE rule every reader of the
    /// vendor ledger applies (`vex`'s liveness gate, `scan`'s cross-mode
    /// takeover classifier): the entry is live only if a ref wires this
    /// package to this artifact ([`Discovery::vendored_claim`]). A mention
    /// an extractor rejected (an orphaned berry entry, an unbuilt cargo
    /// `[patch]`, a uv lock its pyproject does not confirm, …) or a section
    /// the package manager never reads is DEAD (rule 11), and so is an
    /// entry no file discovery read mentions at all: the lock the install
    /// consumes does not resolve the package from the artifact — reverted
    /// by a merge, relocked, deleted — whatever a manifest override or any
    /// other file the ledger names still spells.
    ///
    /// Raw text never decides. Every root lock and wiring config a vendored
    /// artifact can be wired from is a file discovery reads, so text found
    /// where no ref was is text the package manager does not install from;
    /// and the ledger is committed, tamper-able data, so a file it names
    /// proves nothing about what installs. (The prune GC, whose mistake
    /// would be a revert, still keeps an entry on that weaker evidence:
    /// [`Discovery::vendor_entry_in_use`].)
    pub async fn vendor_entry_live(&self, root: &Path, entry: &VendorEntry) -> bool {
        // The JVM backend's trees are not `<eco>/<uuid>` dirs its refs could
        // name: its own layout decides.
        if crate::vendor::jvm::apply::is_jvm_entry(entry) {
            return crate::vendor::jvm::apply::entry_wired(root, entry);
        }
        self.vendored_claim(&entry.base_purl, &entry.uuid, &entry.artifact.path) == Some(true)
    }

    /// [`Discovery::vendor_entry_live`] for a reader that must tell a dead
    /// claim from an undecided one (`scan`'s takeover classifier, which
    /// tells the user to remove a dead one): `None` when a JVM entry's
    /// liveness cannot be decided — a pom could not be read, or the tree
    /// is still referenced without attestable wiring
    /// ([`crate::vendor::jvm::apply::entry_liveness`]). Every other entry
    /// answers [`Discovery::vendor_entry_live`].
    pub async fn vendor_entry_liveness(&self, root: &Path, entry: &VendorEntry) -> Option<bool> {
        if crate::vendor::jvm::apply::is_jvm_entry(entry) {
            return crate::vendor::jvm::apply::entry_liveness(root, entry);
        }
        Some(self.vendor_entry_live(root, entry).await)
    }

    /// Whether the project still CONSUMES a vendor-ledger entry's artifact —
    /// the question the `scan --prune` GC reverts by and `scan`'s vendored
    /// ledger supplement re-discovers by, answered from the same discovery
    /// as [`Discovery::vendor_entry_live`] for every ecosystem:
    ///
    /// * `Some(true)` — the entry is live, or a lock wires it while another
    ///   lock contests that wiring ([`Discovery::vendored_contest`]: still
    ///   wired; `vendor --check` names both locks, reverting would not
    ///   settle which one installs), or an extractor withheld its wiring
    ///   ([`Discovery::withheld`]), or a file mentioning it had wiring
    ///   dropped as unattributable (`unattributable_mention`), or — for a
    ///   uuid no read file mentions — a file the ledger recorded as wiring
    ///   still names its dir ([`vendored_wiring_recorded`]: a manifest
    ///   override the next relock consumes although the lock was reverted;
    ///   kept, never attested). A JVM entry: its tree is still referenced
    ///   ([`crate::vendor::jvm::apply::entry_references`], which also
    ///   answers `true` when a file cannot be read);
    /// * `Some(false)` — discovery read a lockfile of this ecosystem
    ///   ([`decides_install`]) and nothing wires the entry: the dependency
    ///   left the lock, was re-resolved elsewhere, or the wiring survives
    ///   only in a shape the package manager does not install from (rule
    ///   11);
    /// * `None` — cannot determine, so callers keep the entry: discovery
    ///   read no lockfile of this ecosystem, or one of its files could not
    ///   be read or parsed.
    pub async fn vendor_entry_in_use(&self, root: &Path, entry: &VendorEntry) -> Option<bool> {
        if crate::vendor::jvm::apply::is_jvm_entry(entry) {
            return Some(crate::vendor::jvm::apply::entry_references(root, entry));
        }
        if self.vendor_entry_live(root, entry).await
            || self
                .vendored_contest(&entry.base_purl, &entry.uuid)
                .is_some()
        {
            return Some(true);
        }
        if self
            .withheld
            .iter()
            .any(|r| r.uuid == entry.uuid && r.mode == WiringMode::Vendored)
            || self.unattributable_mention(&entry.uuid)
        {
            return Some(true);
        }
        // Reverting is destructive, so the recorded wiring's own text still
        // keeps an entry no read file mentions: weaker evidence than
        // liveness takes, and wrong only toward keeping.
        if !self.recognizes(&entry.uuid, WiringMode::Vendored) {
            let recorded: Vec<&str> = entry.wiring.iter().map(|w| w.file.as_str()).collect();
            if vendored_wiring_recorded(root, &recorded, &entry.ecosystem, &entry.uuid).await {
                return Some(true);
            }
        }
        let mut read_lock = false;
        for read in self.read.iter().filter(|r| r.ecosystem == entry.ecosystem) {
            // A file that could not be read or parsed — or whose tree could
            // not be finished (an unreadable requirements include) — proves
            // nothing absent.
            let undecided = self.diagnostics.iter().any(|d| {
                matches!(d.code, DIAG_LOCKFILE_UNREADABLE | DIAG_LOCKFILE_UNPARSEABLE)
                    && d.file == read.file
            });
            if !read.readable || undecided {
                return None;
            }
            read_lock |= decides_install(read.ecosystem, &read.file);
        }
        read_lock.then_some(false)
    }

    /// Whether a file that mentions vendored patch `uuid` also carries a
    /// [`DIAG_REF_UNATTRIBUTABLE`] diagnostic: an extractor (or the
    /// orchestrator's contests) dropped wiring there because it cannot tell
    /// which copy installs — an unpatched copy in the same lock, npm's
    /// shrinkwrap/package-lock pair or legacy `dependencies` mirror, a
    /// non-registry nested copy, vlt's other instances, a bundled copy, a
    /// yarn git block, a version-less Go replace, another lock. Dropping
    /// fails attestation closed, but it is no proof the install stopped
    /// using the artifact, so the prune GC must keep the entry
    /// ([`Discovery::vendor_entry_in_use`]). A mention rejected as
    /// [`DIAG_REF_INVALID`] (a shape the package manager never installs
    /// from) is not covered: that one is dead. File-grained on purpose: an
    /// unattributable drop of another package in the same file errs toward
    /// keeping.
    fn unattributable_mention(&self, uuid: &str) -> bool {
        self.recognized_files(uuid, WiringMode::Vendored)
            .into_iter()
            .any(|file| {
                self.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.file == file)
            })
    }

    /// Liveness of a REDIRECT-ledger record (`purl` resolves from patch
    /// `uuid`) — the ONE rule every reader of the redirect ledger applies
    /// (`vex`'s liveness gate, `scan`'s takeover classifier and its
    /// hosted-wiring-retained advisory). Discovery is authoritative for a
    /// uuid any file it read mentions ([`Discovery::hosted_claim`] — an
    /// inert Go replace, a reverted cargo pin, a shadowed maven pin, a nuget
    /// source whose lock no longer restores the id are all dead however much
    /// text survives; a lockless pin, [`UnlockedPin`], is live); otherwise —
    /// hosts outside the discovery allowlist, formats no extractor reads —
    /// the ledger's own evidence decides, in order:
    ///
    /// 0. (gem only) a ledger-recorded Gemfile / `gems.rb` whose live
    ///    `source "<patch registry>" do` block still declares the gem
    ///    ([`gem::gemfile_source_block_pins`]): live — bundler re-resolves
    ///    from it whatever the lock says;
    /// 1. a lock inventory entry for this purl whose resolved url is a
    ///    Socket-hosted url for THIS uuid
    ///    ([`crate::origin::hosted_patch_uuid`] over Socket's host
    ///    and [`Discovery::patch_server_origins`]): live. Failing that, an
    ///    entry whose url has the hosted shape for this uuid on an origin
    ///    this run was not given (a patch server an earlier run was pointed
    ///    at with `--patch-server-url`, or a host that merely spells the
    ///    uuid): [`RecordLiveness::Undecided`] — never attested, never
    ///    judged dead;
    /// 2. a lock inventory entry that resolves the purl from somewhere ELSE
    ///    (a registry url, a crates.io-checksummed Cargo.lock source): dead
    ///    — the lock positively says the build fetches the unpatched
    ///    package, whatever leftover text still names the uuid;
    /// 3. a ledger-recorded edit file (`recorded_files`) still PINNING the
    ///    uuid ([`hosted_wiring_in_files`] ignores registry / index / source
    ///    definitions such as `.cargo/config.toml` `[registries]`, which
    ///    route nothing once the dependency pin is reverted, and reads a
    ///    Gemfile / `gems.rb` with discovery's source-block grammar).
    ///
    /// A record steps 0 or 3 find pinned is [`RecordLiveness::Undecided`]
    /// instead of live when its recorded files route the uuid through a
    /// hosted-shaped url on an origin this run was not given — the step-1
    /// rule, for the formats whose inventory carries no url
    /// ([`foreign_hosted_url_in_files`]).
    ///
    /// `inventory` is the project's EVERY-instance lock inventory
    /// ([`inventory_project_every_lock`] — step 2 is negative evidence, so a
    /// collapsed view that dropped the hosted instance must not feed it),
    /// loaded on first need and shared across calls.
    ///
    /// The attestation-grade verdict: [`Self::redirect_record_verdict`]
    /// is [`RecordLiveness::Live`].
    pub async fn redirect_record_live(
        &self,
        root: &Path,
        purl: &str,
        uuid: &str,
        recorded_files: &[&str],
        inventory: &mut Option<Vec<LockfileEntry>>,
    ) -> bool {
        self.redirect_record_verdict(root, purl, uuid, recorded_files, inventory)
            .await
            .attests()
    }

    /// [`Self::redirect_record_live`]'s three-way verdict (see
    /// [`RecordLiveness`]).
    pub async fn redirect_record_verdict(
        &self,
        root: &Path,
        purl: &str,
        uuid: &str,
        recorded_files: &[&str],
        inventory: &mut Option<Vec<LockfileEntry>>,
    ) -> RecordLiveness {
        if let Some(live) = self.hosted_claim(purl, uuid) {
            return RecordLiveness::from_bool(live);
        }
        // Bundler resolves from the Gemfile / `gems.rb`: when a `source
        // "<patch registry>" do` block there still pins the uuid but the
        // lock says rubygems.org, `bundle install` re-resolves the gem to the
        // patch registry (and a frozen install refuses the pair) — the
        // registry lock entry is not what the build consumes. That mixed
        // pair is the bundler < 2.6 hosted rewriter's NORMAL output (it
        // cannot pin a CHECKSUMS-less lock and leaves the lock for the next
        // unfrozen install), so step 2 must not kill it. Checked only for
        // gem purls and only in the ledger's recorded bundler manifests,
        // with discovery's Gemfile grammar (a live `source` block declaring
        // THIS gem — a commented-out block or another gem's is not wiring);
        // step 3 then leaves those manifests alone.
        let mut recorded: Vec<&str> = recorded_files.to_vec();
        if let Some(gem_name) = gem_purl_name(purl) {
            let is_manifest = |f: &&str| matches!(*f, "Gemfile" | "gems.rb");
            let manifests: Vec<&str> = recorded.iter().copied().filter(is_manifest).collect();
            recorded.retain(|f| !is_manifest(f));
            for rel in unique_safe_rel_files(&manifests) {
                let Ok(text) = crate::utils::fs::read_regular_to_string(&root.join(&rel)).await
                else {
                    continue;
                };
                if gem::gemfile_source_block_pins(&text, uuid, Some(&gem_name)) {
                    return self.unless_foreign_hosted(root, recorded_files, uuid).await;
                }
            }
        }
        if inventory.is_none() {
            *inventory = Some(inventory_project_every_lock(root).await);
        }
        // Every lock's entry for the purl: the every-instance inventory keeps
        // each lock's own entry (the collapsed one keeps ONE per package, so a
        // registry entry from a script lock or a Rush subspace lock could
        // hide the project lock's hosted entry and veto it in step 2), and
        // `lookup` alone would stop at the first.
        let entries: Vec<&LockfileEntry> = inventory
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|e| lookup(std::slice::from_ref(*e), purl).is_some())
            .collect();
        let resolved = || entries.iter().filter_map(|e| e.resolved.as_deref());
        if resolved().any(|r| {
            crate::origin::hosted_patch_uuid(r, &self.patch_server_origins).as_deref() == Some(uuid)
        }) {
            return RecordLiveness::Live;
        }
        if resolved().any(|r| crate::origin::hosted_shape_uuid(r).as_deref() == Some(uuid)) {
            return RecordLiveness::Undecided;
        }
        if entries.iter().any(|e| resolves_elsewhere(e)) {
            return RecordLiveness::Dead;
        }
        if !hosted_wiring_in_files(root, &recorded, uuid).await {
            return RecordLiveness::Dead;
        }
        self.unless_foreign_hosted(root, recorded_files, uuid).await
    }

    /// The verdict for a record whose ledger-recorded wiring still pins
    /// `uuid` (steps 0 and 3 of [`Self::redirect_record_live`]): `Live`,
    /// unless those files route it through a url with the hosted shape for
    /// `uuid` on an origin this run was not given — the same wiring step 1
    /// judges `Undecided` when a lock inventory entry carries the url, here
    /// for the formats whose inventory does not (a yarn berry
    /// `__archiveUrl=` binding, a `Cargo.lock` registry `source`, a pom
    /// `<repository>`, a Gemfile `source` block). Fail closed: a pin to a
    /// staging server used without `--patch-server-url`, or to a look-alike
    /// host, is never attested ([`foreign_hosted_url_in_files`]).
    async fn unless_foreign_hosted(
        &self,
        root: &Path,
        recorded_files: &[&str],
        uuid: &str,
    ) -> RecordLiveness {
        if foreign_hosted_url_in_files(root, recorded_files, uuid, &self.patch_server_origins).await
        {
            RecordLiveness::Undecided
        } else {
            RecordLiveness::Live
        }
    }
}

/// A redirect-ledger record's liveness ([`Discovery::redirect_record_verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordLiveness {
    /// The build resolves the package from the record's patch.
    Live,
    /// A lock entry resolves the package from a url with the hosted shape
    /// for the record's patch, on an origin this run does not accept as a
    /// patch server: perhaps the operator's own server, configured on an
    /// earlier run (`--patch-server-url`) but not this one; perhaps a host
    /// that merely spells the uuid. Never attested, never judged dead —
    /// what keeps the wiring (the hosted-wiring advisories) keeps it.
    Undecided,
    /// The build does not resolve the package from the record's patch.
    Dead,
}

impl RecordLiveness {
    fn from_bool(live: bool) -> Self {
        if live {
            Self::Live
        } else {
            Self::Dead
        }
    }

    /// Whether the record may be attested.
    pub fn attests(self) -> bool {
        self == Self::Live
    }

    /// Whether the record's wiring is to be kept (not judged gone).
    pub fn retained(self) -> bool {
        self != Self::Dead
    }
}

/// Whether any of `files` — the root-relative files a REDIRECT ledger recorded
/// editing — spells a url with the hosted shape for `uuid`
/// ([`crate::origin::hosted_shape_uuid`]) on an origin outside Socket's host
/// and `origins`. Fail closed: one such url is enough, whatever else the files
/// spell (a Socket-host url beside it — a leftover definition, a comment —
/// does not clear it). Each occurrence of the uuid is widened to the url token
/// around it (bounded by whitespace, quotes, markup and `=` / `&`, so a berry
/// `__archiveUrl=` binding value or a `Cargo.lock` `sparse+` source reads
/// whole), then read the way [`crate::origin::hosted_patch_uuid`] reads a url;
/// a scheme-less token (a go.mod `replace` module path,
/// `<host>/gopatch/<uuid>`) is read as `https://`. Every recorded file counts,
/// registry definitions included: a definition routes nothing on its own, but
/// it names the host the pin routes to. `bun.lockb` is binary and is skipped
/// (its inventory carries the url to step 1). Same path guards as
/// [`hosted_wiring_in_files`].
async fn foreign_hosted_url_in_files(
    root: &Path,
    files: &[&str],
    uuid: &str,
    origins: &[String],
) -> bool {
    if !is_canonical_uuid(uuid) {
        return false;
    }
    for file in unique_safe_rel_files(files) {
        if file == "bun.lockb" || file.ends_with("/bun.lockb") {
            continue;
        }
        let Ok(text) = crate::utils::fs::read_regular_to_string(&root.join(&file)).await else {
            continue;
        };
        if foreign_hosted_host_in_text(&text, uuid, origins).is_some() {
            return true;
        }
    }
    false
}

/// The host of the first url in `text` that has the hosted shape for `uuid`
/// on an origin that is neither Socket's patch server nor one of `origins`
/// (the test [`foreign_hosted_url_in_files`] applies to each file): where a
/// pin of that patch routes to when this run was not given its host — a
/// patch mirror or a staging server left out of the run's settings, or a
/// look-alike. `None` when every url naming the uuid is on an accepted
/// origin, or names it in no hosted shape.
pub fn foreign_hosted_host_in_text(text: &str, uuid: &str, origins: &[String]) -> Option<String> {
    if !is_canonical_uuid(uuid) {
        return None;
    }
    url_tokens_around(text, uuid).find_map(|token| foreign_host(token, uuid, origins))
}

/// The first file and unconfigured host for each candidate, in file then
/// text order, as in [`foreign_hosted_host_in_text`]. A scan can have
/// hundreds of candidates and multi-megabyte locks. Look for all of their
/// literal uuids in a single pass over each file.
pub(crate) fn foreign_hosted_pins<'f, 'u>(
    files: &'f BTreeMap<String, String>,
    uuids: impl Iterator<Item = &'u str>,
    origins: &[String],
) -> HashMap<&'f str, (&'f str, String)> {
    let mut wanted: HashSet<_> = uuids.collect();
    let mut pins = HashMap::new();
    for (file, text) in files {
        if wanted.is_empty() {
            break;
        }
        // Every canonical uuid has its first dash at byte 8. A window
        // that cuts a UTF-8 character cannot be one.
        for (dash, _) in text.match_indices('-') {
            let Some(start) = dash.checked_sub(8) else {
                continue;
            };
            let Some(uuid) = text.get(start..start + 36) else {
                continue;
            };
            if !is_canonical_uuid(uuid) || !wanted.contains(uuid) {
                continue;
            }
            let token = url_token_at(text, start, start + uuid.len());
            if let Some(host) = foreign_host(token, uuid, origins) {
                pins.insert(uuid, (file.as_str(), host));
                wanted.remove(uuid);
                if wanted.is_empty() {
                    return pins;
                }
            }
        }
    }
    pins
}

fn foreign_host(token: &str, uuid: &str, origins: &[String]) -> Option<String> {
    // An older composer.lock escapes every slash (`https:\/\/…`): the
    // url is the unescaped text. Read escaped, it has no `://`, and the
    // scheme-less branch below would take `https` for its host.
    let token = token.replace("\\/", "/");
    // A lock may spell the url inside a specifier (`name@https://…`, as
    // bun and yarn berry key a tarball dependency): the url starts at
    // its scheme.
    let token = from_scheme(&token);
    let schemed;
    let url = if token.contains("://") || token.contains("%3A%2F%2F") {
        token
    } else {
        schemed = format!("https://{token}");
        &schemed
    };
    if crate::origin::hosted_patch_uuid(url, origins).as_deref() != Some(uuid)
        && crate::origin::hosted_shape_uuid(url).as_deref() == Some(uuid)
    {
        return Some(
            crate::origin::hosted_shape_host(url).unwrap_or_else(|| "another host".to_string()),
        );
    }
    None
}

/// The host of the first url in `text` that is a hosted reference to `uuid`
/// on Socket's patch server or one of `origins`: where the project pins
/// that patch, when it pins it on a host the caller names. `None` when no
/// url naming the uuid is one.
pub fn hosted_host_in_text(text: &str, uuid: &str, origins: &[String]) -> Option<String> {
    if !is_canonical_uuid(uuid) {
        return None;
    }
    url_tokens_around(text, uuid)
        .map(|token| token.replace("\\/", "/"))
        .map(|token| from_scheme(&token).to_string())
        .filter(|token| token.contains("://") || token.contains("%3A%2F%2F"))
        .find(|url| crate::origin::hosted_patch_uuid(url, origins).as_deref() == Some(uuid))
        .map(|url| {
            crate::origin::hosted_shape_host(&url).unwrap_or_else(|| "the patch server".to_string())
        })
}

/// `token` from the scheme of the url it holds (`name@https://host/…` is
/// `https://host/…`; a Cargo `sparse+https://…` keeps its source kind), or
/// `token` itself when it holds no `://`.
fn from_scheme(token: &str) -> &str {
    let Some(at) = token.find("://") else {
        return token;
    };
    let start = token[..at]
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
        .map_or(0, |i| i + 1);
    &token[start..]
}

/// The url-shaped token around each occurrence of `needle` in `text`:
/// widened in both directions up to whitespace, a quote, markup or a
/// key / binding separator (`=`, `&`, `,`, brackets).
fn url_tokens_around<'a>(text: &'a str, needle: &'a str) -> impl Iterator<Item = &'a str> {
    text.match_indices(needle)
        .map(|(start, hit)| url_token_at(text, start, start + hit.len()))
}

fn url_token_at(text: &str, start: usize, end: usize) -> &str {
    let stop = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '=' | '&' | ','
            )
    };
    let left = text[..start]
        .char_indices()
        .rev()
        .find(|&(_, c)| stop(c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let right = text[end..].find(stop).map_or(text.len(), |i| end + i);
    &text[left..right]
}

/// Whether root-relative `file` is one of `ecosystem`'s lockfiles — what an
/// install of that ecosystem resolves from: a [`ROOT`]-role row of the
/// format registry by basename (`Cargo.lock`, `composer.lock`, `go.mod`,
/// `requirements.txt`, …) or a Python lock (`uv.lock`, `pylock*.toml`,
/// `*.py.lock`). NuGet and Maven have no lock row (the wiring config is
/// what restores), so their [`PROBE`] rows count. A manifest alone
/// (`Cargo.toml`, `pyproject.toml`) does not: with no lock, the next
/// relock may still route through it, so it proves no entry unused
/// ([`Discovery::vendor_entry_in_use`]).
///
/// [`ROOT`]: crate::formats::registry::ROOT
/// [`PROBE`]: crate::formats::registry::PROBE
fn decides_install(ecosystem: &str, file: &Path) -> bool {
    use crate::formats::registry::{registry, PROBE, ROOT};
    let Some(base) = file.file_name().and_then(|b| b.to_str()) else {
        return false;
    };
    if ecosystem == "pypi" && crate::utils::python_lock::is_python_lock_name(base) {
        return true;
    }
    let rows = || registry().iter().filter(|f| f.ecosystem == ecosystem);
    let role = if rows().any(|f| f.has(ROOT)) {
        ROOT
    } else {
        PROBE
    };
    rows().any(|f| f.has(role) && f.basename() == base)
}

/// The gem name of a `pkg:gem/<name>@<version>` purl (any qualifiers).
fn gem_purl_name(purl: &str) -> Option<String> {
    let base = canonical_base_purl(purl);
    let rest = base.strip_prefix("pkg:gem/")?;
    let (name, _) = rest.rsplit_once('@')?;
    (!name.is_empty()).then(|| name.to_string())
}

/// The state every ledger-liveness caller shares for ONE project state:
/// the root, its [`Discovery`], the redirect ledger's recorded edit files
/// (sorted, deduplicated) and the lock inventory, loaded at most once and
/// only when a verdict first needs it. Callers ask it for verdicts; the rules
/// themselves are [`Discovery::redirect_record_live`] and
/// [`Discovery::vendor_entry_live`].
///
/// One holder per call-site invocation, built from the ledger the caller
/// judges (scan's takeover path passes its in-memory post-takeover ledger),
/// and never kept across a lockfile write: its discovery and inventory
/// describe one project state.
pub struct LedgerLiveness<'a> {
    root: &'a Path,
    discovery: &'a Discovery,
    redirect_files: Vec<&'a str>,
    inventory: Option<Vec<LockfileEntry>>,
}

impl<'a> LedgerLiveness<'a> {
    pub fn new(
        root: &'a Path,
        discovery: &'a Discovery,
        redirect: Option<&'a crate::patch::redirect::RedirectState>,
    ) -> Self {
        let mut redirect_files: Vec<&str> = redirect
            .map(|r| r.edits.iter().map(|e| e.path.as_str()).collect())
            .unwrap_or_default();
        redirect_files.sort();
        redirect_files.dedup();
        Self {
            root,
            discovery,
            redirect_files,
            inventory: None,
        }
    }

    /// [`Discovery::redirect_record_live`] for this project state: whether
    /// the record may be ATTESTED.
    pub async fn redirect_record(&mut self, purl: &str, uuid: &str) -> bool {
        self.redirect_record_verdict(purl, uuid).await.attests()
    }

    /// Whether the record's hosted wiring is still in place for a caller
    /// that keeps or reports wiring rather than attesting it
    /// ([`RecordLiveness::retained`]: an [`RecordLiveness::Undecided`]
    /// record is kept).
    pub async fn redirect_record_retained(&mut self, purl: &str, uuid: &str) -> bool {
        self.redirect_record_verdict(purl, uuid).await.retained()
    }

    /// [`Discovery::redirect_record_verdict`] for this project state.
    pub async fn redirect_record_verdict(&mut self, purl: &str, uuid: &str) -> RecordLiveness {
        self.discovery
            .redirect_record_verdict(
                self.root,
                purl,
                uuid,
                &self.redirect_files,
                &mut self.inventory,
            )
            .await
    }

    /// [`Discovery::vendor_entry_live`] for this project state.
    pub async fn vendor_entry(&self, entry: &VendorEntry) -> bool {
        self.discovery.vendor_entry_live(self.root, entry).await
    }

    /// [`Discovery::vendor_entry_liveness`] for this project state.
    pub async fn vendor_entry_state(&self, entry: &VendorEntry) -> Option<bool> {
        self.discovery.vendor_entry_liveness(self.root, entry).await
    }
}

/// A lock inventory entry (already known NOT to resolve from the record's
/// patch: its resolved url, if any, is no Socket-hosted url for that uuid)
/// that positively resolves from somewhere else: an explicit artifact url
/// (another host, or another patch), or a crates.io Cargo.lock source (the registry
/// view's [`SourceKind::CratesIo`]; Socket sparse sources carry no url in
/// the inventory and so prove nothing either way). An entry with no url is
/// the conventional registry for most formats but is also how the inventory
/// records hosted pypi / cargo entries whose uuid it drops — ambiguous, so
/// it proves nothing.
fn resolves_elsewhere(entry: &LockfileEntry) -> bool {
    entry.resolved.is_some()
        || (entry.ecosystem == "cargo" && entry.source_kind == SourceKind::CratesIo)
}

/// Whether any of the root-relative `files` still spells the
/// `.socket/vendor/<eco>/<uuid>` dir. A raw-text match: it cannot tell a
/// wiring from a rejected or ignored mention, so it is never a liveness
/// proof ([`Discovery::vendor_entry_live`] reads refs alone) — only the
/// prune GC's reason to keep an entry ([`vendored_wiring_recorded`]), and
/// only for a uuid NO file discovery read mentions
/// ([`Discovery::vendored_claim`] is `None` — rule 11).
///
/// `bun.lockb` is read through its binary resolution records, never as text
/// — its append-only string pool can retain paths from earlier patch
/// generations. Ledger paths are tamper-able: absolute / `..` / empty names
/// are skipped, reads are FIFO-guarded, unreadable files prove nothing.
pub async fn vendored_wiring_in_files(root: &Path, files: &[&str], eco: &str, uuid: &str) -> bool {
    let Some(marker) = crate::vendor::path::vendor_uuid_dir_rel(eco, uuid) else {
        return false;
    };
    let escaped = marker.replace('/', "\\/");
    for file in unique_safe_rel_files(files) {
        if file == "bun.lockb" || file.ends_with("/bun.lockb") {
            if bun_lockb_resolutions(root, &file)
                .await
                .iter()
                .any(|resolution| {
                    // A nested `sub/bun.lockb` resolves from `sub/`.
                    let base = file.rsplit_once('/').map_or("", |(dir, _)| dir);
                    crate::vendor::path::parse_vendor_path_from(base, resolution)
                        .is_some_and(|p| p.eco == eco && p.uuid == uuid)
                })
            {
                return true;
            }
            continue;
        }
        if let Ok(text) = crate::utils::fs::read_regular_to_string(&root.join(&file)).await {
            if text.contains(&marker) || text.contains(&escaped) {
                return true;
            }
        }
    }
    false
}

/// Whether a vendor-ledger entry's RECORDED wiring still names its dir —
/// the prune GC's reason to keep an entry no discovered reference covers
/// ([`Discovery::vendor_entry_in_use`]), never a liveness proof: the files
/// are the ledger's to name, and one of them (a `package.json` override)
/// can outlive the lock entry the install consumes. The entry's own
/// `wiring` files are authoritative when any of them still exists: a
/// recorded lockfile that no longer names `.socket/vendor/<eco>/<uuid>` was
/// reverted. When the entry recorded NO wiring file that exists —
/// `repair`'s ledger reconstruction writes `wiring: []` for every ecosystem
/// but gem, and an older ledger may name a lock since renamed — the entry's
/// ecosystem's root lockfiles / wiring configs
/// ([`vendored_wiring_probe_files`]) are probed instead: absence of a
/// wiring RECORD is not evidence the wiring is gone.
async fn vendored_wiring_recorded(root: &Path, recorded: &[&str], eco: &str, uuid: &str) -> bool {
    if vendored_wiring_in_files(root, recorded, eco, uuid).await {
        return true;
    }
    let any_recorded_exists = unique_safe_rel_files(recorded)
        .iter()
        .any(|f| root.join(f).is_file());
    if any_recorded_exists {
        return false;
    }
    let probe = vendored_wiring_probe_files(root, eco);
    let probe: Vec<&str> = probe.iter().map(String::as_str).collect();
    vendored_wiring_in_files(root, &probe, eco, uuid).await
}

/// The root files a vendored `eco` artifact can be wired from — the vendor
/// backends' lockfile / wiring config for that ecosystem, the format
/// registry's [`crate::formats::registry::PROBE`] rows (npm: every
/// npm-family lock, `vlt-lock.json` included; cargo: the root `Cargo.toml` `[patch.crates-io]` table and the
/// pre-v5 `.cargo/config.toml` / `.cargo/config` spellings; maven /
/// nuget: the repository / source that serves the vendored dir). Manifests
/// such as package.json are deliberately absent: the lock is what the
/// install consumes.
pub fn vendored_wiring_probe_files(root: &Path, eco: &str) -> Vec<String> {
    let fixed = crate::formats::registry::probe_paths(eco);
    let mut files: Vec<String> = fixed.into_iter().map(str::to_string).collect();
    if eco == "pypi" {
        // pylock.toml / pylock.<name>.toml / *.py.lock.
        files.extend(crate::utils::python_lock::python_lock_paths(root).unwrap_or_default());
    }
    files
}

/// Whether any of `files` — the root-relative lockfiles a REDIRECT ledger
/// recorded editing — still PINS patch `uuid`'s hosted resolution. Fallback
/// liveness proof for hosted ledger records whose uuid no file discovery
/// read mentions ([`Discovery::hosted_claim`] is `None` — a format nothing
/// reads, a host outside the discovery allowlist); same guards as
/// [`vendored_wiring_in_files`].
///
/// A bare "the uuid occurs in the file" check is not enough, because the
/// hosted rewriters write the uuid into two kinds of place:
///
/// * a PIN that routes this package's resolution to the patch (a lockfile
///   url, a `Cargo.toml` `registry = "socket-patch-<U>"`, a go.mod
///   `replace`, a `name @ <url>` requirement), and
/// * a DEFINITION that routes nothing by itself (`.cargo/config.toml`
///   `[registries.socket-patch-<U>]`, a nuget.config `<packageSources>`
///   `<add key>`, a pom.xml `<repository>`, a pyproject index table,
///   `settings.xml`, go.sum hashes).
///
/// A definition left behind after the pin was reverted (the package resolves
/// from the public registry again) must not keep the ledger alive — that is
/// the stale-ledger `--no-verify` false attestation this gate exists to
/// close. So, per [`hosted_file_role`]: definition-only files never prove
/// anything; pom.xml needs the `-socket.<hex8>` dependency-version pin as
/// well as the full uuid; nuget.config counts only a `<packageSource>`
/// MAPPING element; pyproject/hatch.toml count only a PEP 508 `name @ url`
/// line; and in every file a uuid occurrence inside a committed
/// `.socket/vendor/<eco>/` path is the VENDORED wiring and proves the wrong
/// mode.
pub async fn hosted_wiring_in_files(root: &Path, files: &[&str], uuid: &str) -> bool {
    if !is_canonical_uuid(uuid) {
        return false;
    }
    for file in unique_safe_rel_files(files) {
        let role = hosted_file_role(&file);
        if role == HostedFileRole::DefinitionOnly {
            continue;
        }
        if file == "bun.lockb" || file.ends_with("/bun.lockb") {
            if bun_lockb_resolutions(root, &file)
                .await
                .iter()
                .any(|resolution| {
                    // Any vendored spelling, ours or a sibling's, is not
                    // hosted wiring.
                    resolution.contains(uuid)
                        && crate::vendor::path::recognize_vendor_path_anywhere(resolution).is_none()
                })
            {
                return true;
            }
            continue;
        }
        let Ok(text) = crate::utils::fs::read_regular_to_string(&root.join(&file)).await else {
            continue;
        };
        if role == HostedFileRole::GemManifest {
            if gem::gemfile_source_block_pins(&text, uuid, None) {
                return true;
            }
            continue;
        }
        if role == HostedFileRole::Pom && !text.contains(&format!("-socket.{}", &uuid[..8])) {
            // The full uuid only ever appears in the `<repository>`
            // definition; the dependency pin is the version suffix.
            continue;
        }
        let mut from = 0;
        while let Some(pos) = text[from..].find(uuid) {
            let idx = from + pos;
            if !preceded_by_vendor_dir(&text[..idx]) && role.occurrence_pins(&text, idx) {
                return true;
            }
            from = idx + uuid.len();
        }
    }
    false
}

/// How [`hosted_wiring_in_files`] reads one ledger-recorded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostedFileRole {
    /// Registry / index / source definitions and integrity side files: they
    /// name the uuid but pin no package's resolution.
    DefinitionOnly,
    /// `pom.xml`: `<repository>` definition + `-socket.<hex8>` version pin.
    Pom,
    /// `nuget.config`: `<add key>` definition + `<packageSource>` mapping.
    NugetConfig,
    /// `pyproject.toml` / `hatch.toml`: index tables + direct references.
    PyProject,
    /// `Gemfile` / `gems.rb`: Ruby source, read with discovery's
    /// source-block grammar ([`gem::gemfile_source_block_pins`]) — comments
    /// and non-block text are not pins.
    GemManifest,
    /// Lockfiles and manifests whose uuid occurrences are pins.
    Pin,
}

impl HostedFileRole {
    /// Does the uuid occurrence at byte `idx` of `text` sit in a pin?
    fn occurrence_pins(self, text: &str, idx: usize) -> bool {
        match self {
            HostedFileRole::DefinitionOnly => false,
            HostedFileRole::Pom | HostedFileRole::Pin => true,
            // Judged whole-file in `hosted_wiring_in_files`.
            HostedFileRole::GemManifest => false,
            // The innermost open tag must be a mapping `<packageSource …>`
            // (not `<packageSources>`, not `<add …>`).
            HostedFileRole::NugetConfig => text[..idx].rfind('<').is_some_and(|lt| {
                let tag = &text[lt + 1..idx];
                tag.strip_prefix("packageSource")
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace))
            }),
            HostedFileRole::PyProject => {
                let start = text[..idx].rfind('\n').map_or(0, |i| i + 1);
                text[start..idx].contains(" @ ")
            }
        }
    }
}

/// Classify a root-relative ledger path (see [`HostedFileRole`]).
fn hosted_file_role(rel: &str) -> HostedFileRole {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    let lower = base.to_ascii_lowercase();
    let definition_only = rel == ".cargo/config.toml"
        || rel == ".cargo/config"
        || rel.starts_with(".mvn/")
        || matches!(
            lower.as_str(),
            ".npmrc"
                | ".yarnrc"
                | ".yarnrc.yml"
                | "pnpm-workspace.yaml"
                | "bunfig.toml"
                | "vlt.json"
                | "settings.xml"
                | "go.sum"
                | "go.work.sum"
        );
    // Deno has no hosted rewriter: no writer ever records `deno.lock` /
    // `deno.json(c)`, and a Socket url in them is the user's own import
    // (`remote` / `npm` tarball entries), never a pin routing a patch — so a
    // (forged or foreign) ledger naming them proves nothing, like a
    // definition.
    let never_wired = matches!(lower.as_str(), "deno.lock" | "deno.json" | "deno.jsonc");
    if definition_only || never_wired {
        HostedFileRole::DefinitionOnly
    } else if lower == "pom.xml" {
        HostedFileRole::Pom
    } else if lower == "nuget.config" {
        HostedFileRole::NugetConfig
    } else if lower == "pyproject.toml" || lower == "hatch.toml" {
        HostedFileRole::PyProject
    } else if matches!(base, "Gemfile" | "gems.rb") {
        HostedFileRole::GemManifest
    } else {
        HostedFileRole::Pin
    }
}

/// Does `head` (the text before a uuid occurrence) end with a
/// `.socket/vendor/<eco>/` level (or its `\/`-escaped spelling)?
fn preceded_by_vendor_dir(head: &str) -> bool {
    let tail_start = head
        .char_indices()
        .rev()
        .nth(47)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let tail = head[tail_start..].replace("\\/", "/").replace('\\', "/");
    ECOSYSTEM_DIRS
        .iter()
        .any(|eco| tail.ends_with(&format!("{VENDOR_DIR}/{eco}/")))
}

/// Resolution strings of a `bun.lockb`'s active package records (empty on
/// any read/parse failure — which proves nothing).
async fn bun_lockb_resolutions(root: &Path, rel: &str) -> Vec<String> {
    let Ok(bytes) = crate::utils::fs::read_regular_to_bytes(&root.join(rel)).await else {
        return Vec::new();
    };
    crate::vendor::bun_lockb::BunLockb::parse_packages(&bytes)
        .map(|packages| packages.into_iter().map(|p| p.resolution).collect())
        .unwrap_or_default()
}

/// De-duplicated, traversal-safe, root-relative file names from a ledger.
fn unique_safe_rel_files(files: &[&str]) -> Vec<String> {
    let set: BTreeSet<String> = files
        .iter()
        .map(|f| f.replace('\\', "/"))
        .filter(|f| {
            !f.is_empty()
                && !f.starts_with('/')
                && !f.contains(':')
                && !f.contains('\0')
                && f.split('/').all(|seg| !seg.is_empty() && seg != "..")
        })
        .collect();
    set.into_iter().collect()
}

// ── shared test helpers ──────────────────────────────────────────────────

/// Helpers every extractor's unit tests share (see rule 9 of the module
/// docs). Typical use:
///
/// ```ignore
/// use crate::vex::discover::testing::*;
/// use crate::vex::discover::*;
///
/// #[tokio::test]
/// async fn hosted_entry_is_discovered() {
///     let p = Project::new();
///     p.write("package-lock.json", lock_text);
///     // Just this extractor (the closure boxes its future):
///     let out = p.run(|c, o| Box::pin(super::extract(c, o))).await;
///     assert_refs(&out, &[("pkg:npm/left-pad@1.3.0", UUID_A, WiringMode::Hosted)]);
/// }
/// ```
#[cfg(test)]
pub(crate) mod testing {
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;

    use super::{DiscoverCtx, Discovery, Recognized, WiringMode};

    pub(crate) mod golden;

    /// Canonical patch uuids for fixtures.
    pub(crate) const UUID_A: &str = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
    pub(crate) const UUID_B: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    /// A uuid-SHAPED grant token: the last-uuid-segment rule must still pick
    /// the patch uuid after it.
    pub(crate) const TOKEN: &str = "11111111-2222-4333-8444-555555555555";

    /// A minimal npm tarball (`package/package.json` naming
    /// `name@version`) — a user's `file:` tarball copy.
    pub(crate) fn npm_tgz(name: &str, version: &str) -> Vec<u8> {
        npm_tgz_rooted("package", name, version)
    }

    /// [`npm_tgz`] with the manifest under `root/` instead of `package/`
    /// (a `git archive --prefix` or GitHub release tarball, #1516).
    pub(crate) fn npm_tgz_rooted(root: &str, name: &str, version: &str) -> Vec<u8> {
        let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(
            &mut header,
            format!("{root}/package.json"),
            manifest.as_bytes(),
        )
        .unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }

    /// Production artifact-URL shape on Socket's patch server
    /// (`…/patch/<eco>/<name>/<version>/<token>/<uuid>/<leaf>`).
    pub(crate) fn hosted_url(
        eco: &str,
        name: &str,
        version: &str,
        uuid: &str,
        leaf: &str,
    ) -> String {
        format!("https://patch.socket.dev/patch/{eco}/{name}/{version}/{TOKEN}/{uuid}/{leaf}")
    }

    /// Absolute path of a committed fixture under `crates/socket-patch-core/tests/fixtures/`.
    pub(crate) fn fixture_path(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(rel)
    }

    /// Boxed-future shape of an extractor, so tests can hand
    /// `super::extract` to [`Project::run`].
    pub(crate) type ExtractFn = for<'a> fn(
        &'a DiscoverCtx<'a>,
        &'a mut Discovery,
    ) -> Pin<Box<dyn Future<Output = ()> + 'a>>;

    /// A throwaway project root.
    pub(crate) struct Project {
        _dir: tempfile::TempDir,
        root: PathBuf,
        origins: Vec<String>,
    }

    impl Project {
        pub(crate) fn new() -> Self {
            Self::nested("")
        }

        /// A project rooted at `sub/` inside the throwaway directory, so a
        /// fixture can write files beside it (`../ext/…`) without leaving
        /// the tempdir (#1516). The throwaway directory is the git
        /// checkout, so what lies beside the project is inside the
        /// repository root that bounds every read.
        pub(crate) fn nested(sub: &str) -> Self {
            let dir = tempfile::tempdir().expect("create tempdir");
            if !sub.is_empty() {
                std::fs::create_dir_all(dir.path().join(".git")).expect("create .git");
            }
            let root = dir.path().join(sub);
            std::fs::create_dir_all(&root).expect("create project root");
            Project {
                _dir: dir,
                root,
                origins: Vec::new(),
            }
        }

        /// Also accept `origin` (e.g. `http://127.0.0.1:4545`) as a hosted
        /// patch-server origin, like `--patch-server-url`.
        pub(crate) fn with_origin(mut self, origin: &str) -> Self {
            self.origins.push(origin.to_string());
            self
        }

        pub(crate) fn root(&self) -> &Path {
            &self.root
        }

        /// Write `content` at root-relative `rel`, creating parents.
        pub(crate) fn write(&self, rel: &str, content: impl AsRef<[u8]>) -> &Self {
            let path = self.root().join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("create fixture parent");
            }
            std::fs::write(&path, content).expect("write fixture file");
            self
        }

        /// Copy every file under committed fixture dir `rel` (e.g.
        /// `redirect/npm/package-lock-v3/basic/expected`) into the root,
        /// preserving relative paths.
        pub(crate) fn copy_fixture(&self, rel: &str) -> &Self {
            let src = fixture_path(rel);
            let mut stack = vec![src.clone()];
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(&dir).expect("read fixture dir") {
                    let entry = entry.expect("fixture dir entry");
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else {
                        let rel_path = path.strip_prefix(&src).expect("fixture-relative path");
                        let dest = self.root().join(rel_path);
                        if let Some(parent) = dest.parent() {
                            std::fs::create_dir_all(parent).expect("create fixture parent");
                        }
                        std::fs::copy(&path, &dest).expect("copy fixture file");
                    }
                }
            }
            self
        }

        /// The context an extractor receives for this project.
        pub(crate) fn ctx(&self) -> DiscoverCtx<'_> {
            DiscoverCtx::with_origins(self.root(), &self.origins)
        }

        /// Run ONE extractor (`p.run(|c, o| Box::pin(super::extract(c, o)))`),
        /// collecting its reads' recognition like the orchestrator does.
        pub(crate) async fn run(&self, extract: ExtractFn) -> Discovery {
            let ctx = self.ctx();
            let mut out = Discovery::default();
            extract(&ctx, &mut out).await;
            // Same-lock copies contest within one extractor's own locks,
            // and its unwired copies mark its own refs.
            out.contest_within_locks();
            out.unattest_unwired_copies();
            let swept = ctx.take_recognized();
            assert_recognition_covers_refs(&out, &swept, "the ctx sweep", Some(self.root()));
            out.recognized.extend(swept);
            out.finalize();
            out
        }

        /// Run the full orchestrator.
        pub(crate) async fn discover(&self) -> Discovery {
            let out = super::discover_patched_refs_with(
                self.root(),
                &super::DiscoverOptions {
                    patch_server_origins: self.origins.clone(),
                },
            )
            .await;
            assert_recognition_covers_refs(&out, &out.recognized, "`recognized`", None);
            out
        }
    }

    /// Rule 11's invariant: every emitted ref's `(uuid, mode)` is among the
    /// identities `recognized` holds — for [`Project::run`], the ctx sweep
    /// of the files the extractor READ (plus the paired names it
    /// recognized), so an extractor that accepts an identity the sweep
    /// cannot see (a decoding the sweep lacks) fails here. The one
    /// exception is rule 4's host-independent `socket-patch-[vendor-]<uuid>`
    /// NAME, which is never swept and counts through the ref itself: with
    /// `root`, a ref whose source file spells that name is accepted.
    pub(crate) fn assert_recognition_covers_refs(
        out: &Discovery,
        recognized: &[Recognized],
        what: &str,
        root: Option<&Path>,
    ) {
        for r in &out.refs {
            let named = root.is_some_and(|root| {
                std::fs::read_to_string(root.join(&r.source_file)).is_ok_and(|text| {
                    text.contains(&format!("socket-patch-{}", r.uuid))
                        || text.contains(&format!("socket-patch-vendor-{}", r.uuid))
                })
            });
            assert!(
                named
                    || recognized
                        .iter()
                        .any(|rec| rec.uuid == r.uuid && rec.mode == r.mode),
                "ref {} ({:?}, from {}) is not recognized by {what}: {recognized:#?}",
                r.purl,
                r.mode,
                r.source_file.display()
            );
        }
    }

    /// `(purl, uuid, mode)` triples, sorted and deduped.
    pub(crate) fn ref_triples(out: &Discovery) -> Vec<(String, String, WiringMode)> {
        let mut triples: Vec<_> = out
            .refs
            .iter()
            .map(|r| (r.purl.clone(), r.uuid.clone(), r.mode))
            .collect();
        triples.sort();
        triples.dedup();
        triples
    }

    /// Assert the discovered `(purl, uuid, mode)` set equals `expected`
    /// (order-insensitive), printing refs + diagnostics on failure.
    pub(crate) fn assert_refs(out: &Discovery, expected: &[(&str, &str, WiringMode)]) {
        let mut want: Vec<(String, String, WiringMode)> = expected
            .iter()
            .map(|(p, u, m)| (p.to_string(), u.to_string(), *m))
            .collect();
        want.sort();
        want.dedup();
        assert_eq!(
            ref_triples(out),
            want,
            "refs: {:#?}\ndiagnostics: {:#?}",
            out.refs,
            out.diagnostics
        );
    }

    /// The diagnostic codes recorded, sorted.
    pub(crate) fn diag_codes(out: &Discovery) -> Vec<&'static str> {
        let mut codes: Vec<_> = out.diagnostics.iter().map(|d| d.code).collect();
        codes.sort();
        codes
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    /// A foreign hosted url reads its origin after the same normalization
    /// `hosted_patch_uuid` applies: `\\/` escapes, a percent-encoded url
    /// and a Cargo `sparse+` / `registry+` prefix.
    #[test]
    fn hosted_shape_uuid_normalizes_like_hosted_patch_uuid() {
        const U: &str = "11111111-2222-4333-8444-555555555555";
        for url in [
            format!("https://mirror.example/patch/npm/tok/{U}/x.tgz"),
            format!("https:\\/\\/mirror.example\\/patch\\/npm\\/tok\\/{U}\\/x.tgz"),
            format!("https%3A%2F%2Fmirror.example%2Fpatch%2Fnpm%2Ftok%2F{U}%2Fx.tgz"),
            format!("sparse+https://mirror.example/patch-registry/cargo/tok/{U}/index/"),
            format!("registry+https://mirror.example/patch-registry/cargo/tok/{U}/index/"),
            format!("https://mirror.example/base/patch/npm/tok/{U}/x.tgz"),
            format!("https://mirror.example/gopatch/{U}"),
            format!("https://patch.socket.dev@mirror.example/patch/npm/tok/{U}/x.tgz"),
            format!("https://user:pw@patch.socket.dev/patch/npm/tok/{U}/x.tgz"),
        ] {
            assert_eq!(
                crate::origin::hosted_shape_uuid(&url).as_deref(),
                Some(U),
                "{url}"
            );
        }
        // A url merely ending in the uuid is not a patch server's, nor is
        // one whose `patch` level is followed by no ecosystem.
        for url in [
            format!("https://artifacts.corp/blobs/{U}/x-1.0.0.tgz"),
            format!("https://evil.example/{U}/x.tgz"),
            format!("https://mirror.example/patch/{U}/x.tgz"),
            format!("https://mirror.example\\@evil.example/patch/npm/tok/{U}/x.tgz"),
        ] {
            assert_eq!(crate::origin::hosted_shape_uuid(&url), None, "{url}");
        }
    }

    /// The read-only parse [`toml_or_diag`] hands extractors reads every
    /// value the way the `DocumentMut` it replaced did (#1473): escaped,
    /// literal and multi-line strings decode, quoted and dotted keys
    /// resolve, CRLF and a comment between entries change nothing.
    #[test]
    fn read_only_toml_reads_values_like_a_mutable_parse() {
        let text = "# lock\r\n\
            [[package]]\r\n\
            name = \"a\\u0062c\"  # escaped\r\n\
            version = '1.0'\r\n\
            \"quoted key\" = \"\"\"\r\nmulti\r\nline\"\"\"\r\n\
            source.url = 'https://h/x\\y.whl'\r\n\
            files = [\r\n  {file = \"x.whl\", hash = \"sha256:ab\"}, # one\r\n]\r\n\
            \r\n\
            [metadata.files]\r\n\
            abc = [{file = \"x.whl\", hash = \"sha256:ab\"}]\r\n";
        let mutable: toml_edit::DocumentMut = text.parse().unwrap();
        let mut out = Discovery::default();
        let read_only = toml_or_diag("poetry.lock", text, TomlDiag::Raw, &mut out).unwrap();
        assert!(out.diagnostics.is_empty());
        let package = |t: &toml_edit::Table| {
            t["package"]
                .as_array_of_tables()
                .unwrap()
                .get(0)
                .cloned()
                .unwrap()
        };
        let (a, b) = (package(&mutable), package(&read_only));
        for key in ["name", "version", "quoted key"] {
            assert_eq!(a[key].as_str(), b[key].as_str(), "{key}");
        }
        assert_eq!(b["name"].as_str(), Some("abc"));
        assert_eq!(b["quoted key"].as_str(), Some("multi\r\nline"));
        assert_eq!(b["source"]["url"].as_str(), Some("https://h/x\\y.whl"));
        let hash = |p: &toml_edit::Table| {
            p["files"]
                .as_array()
                .unwrap()
                .get(0)
                .unwrap()
                .as_inline_table()
                .unwrap()["hash"]
                .as_str()
                .map(str::to_string)
        };
        assert_eq!(hash(&a), hash(&b));
        assert_eq!(
            crate::utils::poetry_lock::metadata_files(&read_only, "ABC").len(),
            crate::utils::poetry_lock::metadata_files(&mutable, "ABC").len(),
        );
        assert_eq!(
            crate::utils::poetry_lock::metadata_files(&read_only, "ABC").len(),
            1
        );
    }

    /// A pyproject-only pypi project (hatch, or any flavor before its first
    /// lock) has no install-deciding file: `pyproject.toml` / `hatch.toml`
    /// are manifests, so even a pyproject that no longer names the vendored
    /// wheel cannot prove the entry unused, and the prune GC keeps it.
    #[tokio::test]
    async fn lockless_pyproject_entries_stay_undecidable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/six@1.16.0",
            "uuid": UUID_A,
            "artifact": {
                "path": format!(".socket/vendor/pypi/{UUID_A}/six-1.16.0-py2.py3-none-any.whl"),
                "sha256": "",
            },
            "wiring": [],
            "flavor": "hatch",
        }))
        .unwrap();
        for file in ["pyproject.toml", "hatch.toml"] {
            std::fs::write(
                root.join(file),
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = []\n",
            )
            .unwrap();
        }
        let discovery = discover_patched_refs(root).await;
        assert_eq!(discovery.vendor_entry_in_use(root, &entry).await, None);
    }

    /// A `jvm` ledger row with no wiring records (stripped by hand) is not
    /// [`crate::vendor::jvm::apply::is_jvm_entry`], so no tree layout is
    /// checked; its trees are not `.socket/vendor/<eco>/<uuid>` dirs a lock
    /// could reference, and readable Maven/Gradle files must not decide it
    /// unused: discovery reads no `jvm`-ecosystem file, so the prune GC
    /// keeps it.
    #[tokio::test]
    async fn empty_wiring_jvm_entries_stay_undecidable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(
            root.join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
             <artifactId>app</artifactId><version>1</version></project>\n",
        )
        .unwrap();
        std::fs::write(root.join("settings.gradle"), "").unwrap();
        std::fs::write(root.join("gradle.lockfile"), "# Gradle lockfile\nempty=\n").unwrap();
        let discovery = discover_patched_refs(root).await;
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "jvm",
            "basePurl": "pkg:maven/com.google.code.gson/gson@2.10.1",
            "uuid": UUID_A,
            "artifact": {
                "path": format!(
                    ".socket/vendor/maven2/com/google/code/gson/gson/2.10.1-socket.{}/gson-2.10.1-socket.{}.jar",
                    &UUID_A[..8], &UUID_A[..8]
                ),
                "sha256": "",
            },
            "wiring": [],
        }))
        .unwrap();
        assert_eq!(discovery.vendor_entry_in_use(root, &entry).await, None);
    }

    #[test]
    fn push_validates_canonicalizes_and_dedupes() {
        let mut out = Discovery::default();
        let url = hosted_url(
            "pypi",
            "six",
            "1.16.0",
            UUID_A,
            "six-1.16.0-py3-none-any.whl",
        );
        let hosted = PatchedRef::hosted(
            "pkg:pypi/Six@1.16.0?artifact_id=x".to_string(),
            UUID_A.to_string(),
            "uv.lock",
            Some(&url),
            Some(LockIntegrity::None),
            true,
        );
        out.push(hosted.clone());
        out.push(hosted);
        assert_eq!(out.refs.len(), 1, "exact duplicates collapse");
        assert_eq!(out.refs[0].purl, "pkg:pypi/six@1.16.0");
        assert_eq!(
            out.refs[0].locked_integrity, None,
            "LockIntegrity::None normalizes"
        );
        assert!(!out.refs[0].lockfile_basis_ok(), "required pin missing");

        // Non-canonical uuid / unusable purl / vendored path under another
        // uuid or ecosystem: dropped with a diagnostic.
        out.push(PatchedRef::hosted(
            "pkg:npm/x@1.0.0".into(),
            "not-a-uuid".into(),
            "package-lock.json",
            None,
            None,
            false,
        ));
        out.push(PatchedRef::hosted(
            "pkg:npm/x".into(),
            UUID_A.into(),
            "package-lock.json",
            None,
            None,
            false,
        ));
        let vref = vendor_ref(&format!(".socket/vendor/npm/{UUID_B}/x-1.0.0.tgz")).unwrap();
        let mut wrong_uuid =
            PatchedRef::vendored("pkg:npm/x@1.0.0".into(), &vref, "package-lock.json", None);
        wrong_uuid.uuid = UUID_A.to_string();
        out.push(wrong_uuid);
        out.push(PatchedRef::vendored(
            "pkg:cargo/x@1.0.0".into(),
            &vref,
            "Cargo.lock",
            None,
        ));
        assert_eq!(out.refs.len(), 1);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID; 4]);

        // A valid vendored ref lands.
        out.push(PatchedRef::vendored(
            "pkg:npm/x@1.0.0".into(),
            &vref,
            "package-lock.json",
            None,
        ));
        assert!(out.wires("pkg:npm/x@1.0.0", UUID_B, WiringMode::Vendored));
        assert!(!out.wires("pkg:npm/x@1.0.0", UUID_B, WiringMode::Hosted));
        assert_eq!(out.refs.iter().filter(|r| r.uuid == UUID_B).count(), 1);
    }

    /// Discovery and the lock inventory share ONE SRI-pin rule
    /// (`utils::digest::is_sri_pin`): an integrity string in an algorithm no
    /// package manager verifies (`sha-x`, `shaXYZ-…`) is not a pin anywhere,
    /// so it can never open the pinned lockfile basis.
    #[tokio::test]
    async fn only_supported_sri_algorithms_are_lockfile_pins() {
        for (integrity, pinned) in [
            ("sha512-abc", true),
            ("sha1-abc sha512-def", true),
            ("sha-abc", false),
            ("shaXYZ-abc", false),
            ("sha512-", false),
        ] {
            let p = Project::new();
            let url = hosted_url("npm", "x", "1.0.0", UUID_A, "x-1.0.0.tgz");
            p.write(
                "package-lock.json",
                serde_json::json!({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "app"},
                        "node_modules/x": {
                            "version": "1.0.0",
                            "resolved": url,
                            "integrity": integrity,
                        }
                    }
                })
                .to_string(),
            );
            let out = p.discover().await;
            assert_eq!(out.refs.len(), 1, "{integrity}: {:?}", out.diagnostics);
            assert_eq!(
                out.refs[0].locked_integrity.is_some(),
                pinned,
                "{integrity}"
            );
            assert_eq!(out.refs[0].lockfile_basis_ok(), pinned, "{integrity}");
            assert_eq!(
                crate::utils::digest::is_sri_pin(integrity),
                pinned,
                "{integrity}"
            );
        }
    }

    #[test]
    fn lockfile_basis_needs_a_pin_only_where_the_format_always_writes_one() {
        let pinned = PatchedRef::hosted(
            "pkg:npm/x@1.0.0".into(),
            UUID_A.into(),
            "package-lock.json",
            None,
            Some(LockIntegrity::Sri("sha512-abc".into())),
            true,
        );
        assert!(pinned.lockfile_basis_ok());
        let unpinned_format = PatchedRef {
            locked_integrity: None,
            integrity_required: false,
            ..pinned.clone()
        };
        assert!(unpinned_format.lockfile_basis_ok());
        let stripped_pin = PatchedRef {
            locked_integrity: None,
            ..pinned
        };
        assert!(!stripped_pin.lockfile_basis_ok());
    }

    /// REGRESSION: step 2's negative evidence reads EVERY lock's instance.
    /// `uv.lock` routes six to a hosted wheel on the operator's configured
    /// patch server, which a discovery that holds no claim on the uuid
    /// classifies with the run's origins, and a PEP 723 script lock that
    /// sorts first resolves the same six from PyPI. The collapsed inventory
    /// keeps only the script lock's instance, which made the record look
    /// resolved-elsewhere (dead) although the project lock still installs
    /// the patch.
    #[tokio::test]
    async fn a_script_lock_registry_instance_does_not_veto_the_hosted_project_lock() {
        let p = Project::new();
        let url = format!(
            "https://patches.internal.example/patch/pypi/six/1.16.0/g/{UUID_A}/\
             six-1.16.0-py3-none-any.whl"
        );
        p.write(
            "pyproject.toml",
            format!(
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\n\
                 dependencies = [\"six @ {url}\"]\n"
            ),
        );
        let wheel_sha = "b".repeat(64);
        p.write(
            "uv.lock",
            format!(
                "version = 1\nrequires-python = \">=3.9\"\n\n\
                 [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
                 source = {{ virtual = \".\" }}\ndependencies = [{{ name = \"six\" }}]\n\n\
                 [[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\
                 source = {{ url = \"{url}\" }}\n\
                 wheels = [{{ url = \"{url}\", hash = \"sha256:{wheel_sha}\" }}]\n"
            ),
        );
        p.write(
            "tool.py",
            "# /// script\n# dependencies = [\"six==1.16.0\"]\n# ///\n",
        );
        let registry_sha = "a".repeat(64);
        p.write(
            "tool.py.lock",
            format!(
                "version = 1\nrequires-python = \">=3.9\"\n\n\
                 [[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\
                 source = {{ registry = \"https://pypi.org/simple\" }}\n\
                 wheels = [{{ url = \"https://files.pythonhosted.org/packages/\
                 six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:{registry_sha}\" }}]\n"
            ),
        );
        let root = p.root();
        let purl = "pkg:pypi/six@1.16.0";
        // The collapsed view hides the hosted instance …
        let collapsed = crate::vendor::lock_inventory::inventory_project(root).await;
        let six: Vec<_> = collapsed.iter().filter(|e| e.purl == purl).collect();
        assert_eq!(six.len(), 1);
        assert!(!six[0].resolved.as_deref().unwrap_or("").contains(UUID_A));
        // … the every-instance view keeps both.
        let every = inventory_project_every_lock(root).await;
        assert_eq!(every.iter().filter(|e| e.purl == purl).count(), 2);

        let discovery = discover_patched_refs(root).await;
        assert_eq!(
            discovery.hosted_claim(purl, UUID_A),
            None,
            "host not allowlisted"
        );
        // Without the origin, the internal host's url is undecided: never
        // attested, and not vetoed by the script lock's registry instance
        // either.
        let mut inventory = None;
        assert_eq!(
            discovery
                .redirect_record_verdict(root, purl, UUID_A, &["uv.lock"], &mut inventory)
                .await,
            RecordLiveness::Undecided,
            "an unconfigured patch host is never attested, nor judged dead"
        );
        let discovery = Discovery {
            patch_server_origins: vec!["https://patches.internal.example".to_string()],
            ..Discovery::default()
        };
        let mut inventory = None;
        assert!(
            discovery
                .redirect_record_live(root, purl, UUID_A, &["uv.lock"], &mut inventory)
                .await,
            "uv.lock still installs the patch"
        );

        // Control: with the project lock itself resolving from PyPI, the
        // registry instance IS the evidence — dead.
        std::fs::remove_file(root.join("uv.lock")).unwrap();
        let mut inventory = None;
        assert!(
            !discovery
                .redirect_record_live(root, purl, UUID_A, &["uv.lock"], &mut inventory)
                .await
        );
    }

    /// REGRESSION: step 0 reads a recorded Gemfile with discovery's
    /// source-block grammar. The lock resolves rails from rubygems.org and
    /// the patch host is outside the allowlist (no `hosted_claim`); only a
    /// LIVE `source "<patch registry>" do` block declaring rails keeps the
    /// record alive — the uuid in a `#` comment, inside `=begin` … `=end`,
    /// or in a block for another gem must not (as a raw substring scan
    /// would).
    #[tokio::test]
    async fn gemfile_liveness_reads_live_source_blocks_only() {
        // Socket's host: a source block on an origin this run was not given
        // is never live (`recorded_wiring_on_a_foreign_origin_is_undecided`).
        let index = format!("https://patch.socket.dev/patch-registry/gem/{TOKEN}/{UUID_A}/");
        let p = Project::new();
        p.write(
            "Gemfile.lock",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n\n\
             PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (= 7.0.0)\n",
        );
        let root = p.root();
        let purl = "pkg:gem/rails@7.0.0";
        let discovery = discover_patched_refs(root).await;
        assert_eq!(discovery.hosted_claim(purl, UUID_A), None);
        for (gemfile, live) in [
            (String::new(), false),
            (
                format!("source \"https://rubygems.org\"\n# source \"{index}\" do\n#   gem \"rails\"\n# end\n"),
                false,
            ),
            (
                format!("source \"https://rubygems.org\"\n=begin\nsource \"{index}\" do\n  gem \"rails\"\nend\n=end\n"),
                false,
            ),
            (
                format!("source \"{index}\" do\n  gem \"tiny-dep\"\nend\ngem \"rails\"\n"),
                false,
            ),
            (
                format!("source \"https://rubygems.org\"\nsource \"{index}\" do\n  gem \"rails\", \"7.0.0\"\nend\n"),
                true,
            ),
        ] {
            p.write("Gemfile", &gemfile);
            let mut inventory = None;
            assert_eq!(
                discovery
                    .redirect_record_live(root, purl, UUID_A, &["Gemfile", "Gemfile.lock"], &mut inventory)
                    .await,
                live,
                "{gemfile}"
            );
            // The ledger text fallback reads a Gemfile with the same grammar.
            assert_eq!(
                hosted_wiring_in_files(root, &["Gemfile"], UUID_A).await,
                live || gemfile.contains("tiny-dep"),
                "{gemfile}"
            );
        }
    }

    #[tokio::test]
    async fn vendored_ledger_proof_reads_only_safe_recorded_files() {
        let p = Project::new();
        let marker = format!(".socket/vendor/npm/{UUID_A}/x-1.0.0.tgz");
        p.write(
            "package-lock.json",
            format!("{{\"resolved\":\"file:{marker}\"}}"),
        );
        p.write("composer.lock", marker.replace('/', "\\/"));
        let root = p.root();
        assert!(vendored_wiring_in_files(root, &["package-lock.json"], "npm", UUID_A).await);
        assert!(
            vendored_wiring_in_files(root, &["composer.lock"], "npm", UUID_A).await,
            "`\\/`-escaped spelling counts"
        );
        assert!(!vendored_wiring_in_files(root, &["package-lock.json"], "npm", UUID_B).await);
        assert!(!vendored_wiring_in_files(root, &["package-lock.json"], "cargo", UUID_A).await);
        assert!(!vendored_wiring_in_files(root, &["missing.lock"], "npm", UUID_A).await);
        // Tampered ledger paths are never followed.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("evil.lock"), &marker).unwrap();
        let escape = format!(
            "../{}/evil.lock",
            outside.path().file_name().unwrap().to_string_lossy()
        );
        assert!(!vendored_wiring_in_files(root, &[escape.as_str()], "npm", UUID_A).await);
        let absolute = outside
            .path()
            .join("evil.lock")
            .to_string_lossy()
            .into_owned();
        assert!(!vendored_wiring_in_files(root, &[absolute.as_str()], "npm", UUID_A).await);
    }

    #[tokio::test]
    async fn hosted_ledger_proof_ignores_vendored_path_occurrences() {
        let p = Project::new();
        let hosted = hosted_url("npm", "x", "1.0.0", UUID_A, "x-1.0.0.tgz");
        p.write(
            "package-lock.json",
            format!("{{\"resolved\":\"{hosted}\"}}"),
        );
        p.write(
            "yarn.lock",
            format!("resolved \"file:./.socket/vendor/npm/{UUID_B}/x-1.0.0.tgz#abc\"\n"),
        );
        let root = p.root();
        assert!(hosted_wiring_in_files(root, &["package-lock.json"], UUID_A).await);
        assert!(
            !hosted_wiring_in_files(root, &["yarn.lock"], UUID_B).await,
            "the vendored wiring embeds the uuid too — it proves the WRONG mode"
        );
        assert!(!hosted_wiring_in_files(root, &["package-lock.json"], UUID_B).await);
        assert!(!hosted_wiring_in_files(root, &["package-lock.json"], "not-a-uuid").await);
    }

    /// Step 1 classifies a lock entry's resolved url with the one origin rule
    /// ([`crate::origin::hosted_patch_uuid`]), never by substring. Only a
    /// Socket-host url or a configured origin's url for the record's uuid is
    /// LIVE (attested). A url with the hosted shape for the uuid on an origin
    /// this run was not given — a patch server an earlier run was pointed at,
    /// or a host that merely spells it — is UNDECIDED: never attested, but its
    /// wiring is retained. A url that only contains the uuid (a file name, a
    /// query) and a Socket url for ANOTHER patch (whose path carries the uuid
    /// as its grant token) resolve the package from somewhere else: DEAD.
    #[tokio::test]
    async fn liveness_matches_the_resolved_url_by_origin_not_substring() {
        use RecordLiveness::{Dead, Live, Undecided};
        let origin = "http://127.0.0.1:4545";
        let purl = "pkg:npm/x@1.0.0";
        let elsewhere =
            format!("https://evil.example/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz");
        let userinfo = format!(
            "https://patch.socket.dev@evil.example/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz"
        );
        let in_name = format!("https://evil.example/files/x-{UUID_A}.tgz");
        let in_query = format!("https://evil.example/files/x-1.0.0.tgz?id={UUID_A}");
        let other_patch =
            format!("https://patch.socket.dev/patch/npm/x/1.0.0/{UUID_A}/{UUID_B}/x-1.0.0.tgz");
        let socket = hosted_url("npm", "x", "1.0.0", UUID_A, "x-1.0.0.tgz");
        let configured = format!("{origin}/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz");
        let with_origin = Discovery {
            patch_server_origins: vec![origin.to_string()],
            ..Discovery::default()
        };
        let without = Discovery::default();
        for (resolved, discovery, verdict) in [
            (&elsewhere, &with_origin, Undecided),
            (&configured, &without, Undecided),
            (&userinfo, &without, Undecided),
            (&in_name, &with_origin, Dead),
            (&in_query, &with_origin, Dead),
            (&other_patch, &with_origin, Dead),
            (&socket, &without, Live),
            (&configured, &with_origin, Live),
        ] {
            let p = Project::new();
            p.write(
                "package-lock.json",
                format!(
                    r#"{{"lockfileVersion":3,"packages":{{"":{{}},"node_modules/x":{{"version":"1.0.0","resolved":"{resolved}"}}}}}}"#
                ),
            );
            let why = format!("{resolved} (origins {:?})", discovery.patch_server_origins);
            let mut inventory = None;
            assert_eq!(
                discovery
                    .redirect_record_verdict(
                        p.root(),
                        purl,
                        UUID_A,
                        &["package-lock.json"],
                        &mut inventory,
                    )
                    .await,
                verdict,
                "{why}"
            );
            let mut inventory = None;
            assert_eq!(
                discovery
                    .redirect_record_live(
                        p.root(),
                        purl,
                        UUID_A,
                        &["package-lock.json"],
                        &mut inventory,
                    )
                    .await,
                verdict == Live,
                "only a live record attests: {why}"
            );
            let mut liveness = LedgerLiveness::new(p.root(), discovery, None);
            assert_eq!(
                liveness.redirect_record(purl, UUID_A).await,
                verdict.attests(),
                "{why}"
            );
            assert_eq!(
                liveness.redirect_record_retained(purl, UUID_A).await,
                verdict != Dead,
                "{why}"
            );
        }
    }

    /// Steps 0 and 3 (the ledger's own recorded wiring) fail closed the
    /// way step 1 does: a pin whose recorded files route the uuid through
    /// a hosted-shaped url on an origin this run was not given — here a
    /// yarn berry `__archiveUrl=` binding and a `Cargo.lock` `sparse+`
    /// source, neither of which the lock inventory carries as a url — is
    /// `Undecided`, never attested; the same url on Socket's host or a
    /// configured origin is live, and a userinfo look-alike reads as the
    /// host after its `@`.
    #[tokio::test]
    async fn recorded_wiring_on_a_foreign_origin_is_undecided() {
        use RecordLiveness::{Live, Undecided};
        let origin = "http://127.0.0.1:4545";
        let berry = |base: &str| {
            let url = format!("{base}/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz");
            let encoded = url.replace(':', "%3A").replace('/', "%2F");
            format!(
                "__metadata:\n  version: 8\n\n\"x@npm:1.0.0\":\n  version: 1.0.0\n  \
                 resolution: \"x@npm:1.0.0::__archiveUrl={encoded}\"\n  languageName: node\n  \
                 linkType: hard\n"
            )
        };
        let cargo = |base: &str| {
            format!(
                "version = 3\n\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\n\
                 source = \"sparse+{base}/patch-registry/cargo/{TOKEN}/{UUID_A}/index/\"\n"
            )
        };
        let with_origin = Discovery {
            patch_server_origins: vec![origin.to_string()],
            ..Discovery::default()
        };
        let without = Discovery::default();
        for (file, purl, text, discovery, verdict) in [
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                berry("https://evil.example"),
                &without,
                Undecided,
            ),
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                berry("https://patch.socket.dev@evil.example"),
                &without,
                Undecided,
            ),
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                berry(origin),
                &without,
                Undecided,
            ),
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                berry(origin),
                &with_origin,
                Live,
            ),
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                berry("https://patch.socket.dev"),
                &without,
                Live,
            ),
            (
                "Cargo.lock",
                "pkg:cargo/x@1.0.0",
                cargo("https://evil.example"),
                &without,
                Undecided,
            ),
            (
                "Cargo.lock",
                "pkg:cargo/x@1.0.0",
                cargo(origin),
                &with_origin,
                Live,
            ),
            // A Socket-host spelling elsewhere in the files (a comment, a
            // leftover definition) does not clear a foreign pin.
            (
                "yarn.lock",
                "pkg:npm/x@1.0.0",
                format!(
                    "# https://patch.socket.dev/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz\n{}",
                    berry("https://evil.example")
                ),
                &without,
                Undecided,
            ),
            // A go.mod `replace` names a scheme-less module path.
            (
                "go.mod",
                "pkg:golang/example.com/x@v1.0.0",
                format!(
                    "module example.com/app\n\ngo 1.21\n\nrequire example.com/x v1.0.0\n\n\
                     replace example.com/x v1.0.0 => staging.example/gopatch/{UUID_A} v1.0.0\n"
                ),
                &without,
                Undecided,
            ),
            (
                "go.mod",
                "pkg:golang/example.com/x@v1.0.0",
                format!(
                    "module example.com/app\n\ngo 1.21\n\nrequire example.com/x v1.0.0\n\n\
                     replace example.com/x v1.0.0 => patch.socket.dev/gopatch/{UUID_A} v1.0.0\n"
                ),
                &without,
                Live,
            ),
        ] {
            let p = Project::new();
            p.write(file, &text);
            let why = format!(
                "{file}: {text} (origins {:?})",
                discovery.patch_server_origins
            );
            let mut inventory = None;
            assert_eq!(
                discovery
                    .redirect_record_verdict(p.root(), purl, UUID_A, &[file], &mut inventory)
                    .await,
                verdict,
                "{why}"
            );
        }
    }

    #[test]
    fn batched_pins_match_the_first_foreign_url_per_uuid() {
        let origins = ["https://known.example".to_string()];
        let path = format!("/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz");
        let escaped = format!("https://first.example{path}").replace('/', "\\/");
        let encoded = format!("https://berry.example{path}")
            .replace(':', "%3A")
            .replace('/', "%2F");
        let files = BTreeMap::from([
            (
                "a.lock".to_string(),
                format!(
                    "-💡------a-b-c-💡 {UUID_B}\n\
                     x@https://known.example{path}\u{a0}\
                     \"{escaped}\" __archiveUrl={encoded}\n\
                     go.example/gopatch/{UUID_B}"
                ),
            ),
            (
                "b.lock".to_string(),
                format!("x@https://last.example{path}"),
            ),
        ]);
        // A grant token can itself be a uuid. Only the patch is pinned.
        let candidates = [TOKEN, UUID_B, UUID_A, UUID_B, "invalid"];
        let pins = foreign_hosted_pins(&files, candidates.into_iter(), &origins);
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[UUID_A], ("a.lock", "first.example".to_string()));
        assert_eq!(pins[UUID_B], ("a.lock", "go.example".to_string()));
        for uuid in candidates {
            let first = files.iter().find_map(|(file, text)| {
                foreign_hosted_host_in_text(text, uuid, &origins).map(|host| (file.as_str(), host))
            });
            assert_eq!(pins.get(uuid), first.as_ref());
        }
    }

    #[test]
    fn batched_pins_require_a_literal_candidate_even_in_encoded_urls() {
        let url = format!("https%3A%2F%2Fberry.example%2Fgopatch%2F{UUID_A}");
        let encoded = url.replace(UUID_A, &UUID_A.replacen('c', "%63", 1));
        assert!(!encoded.contains(UUID_A));
        assert_eq!(foreign_hosted_host_in_text(&encoded, UUID_A, &[]), None);
        let files = BTreeMap::from([(
            "yarn.lock".to_string(),
            format!("__archiveUrl={encoded} x.example/gopatch/{UUID_B}"),
        )]);
        assert!(foreign_hosted_pins(&files, [UUID_A].into_iter(), &[]).is_empty());
        let files = BTreeMap::from([("yarn.lock".to_string(), format!("__archiveUrl={url}"))]);
        let pins = foreign_hosted_pins(&files, [UUID_A].into_iter(), &[]);
        assert_eq!(pins[UUID_A].1, "berry.example");
    }

    /// The url token around each needle occurrence stops at quotes, markup
    /// and binding separators, and never splits a multi-byte character.
    #[test]
    fn url_tokens_around_widen_to_the_url() {
        let text = "a=\"sparse+https://h/x/U/i/\" <url>https://h/U</url>\u{a0}https://h/U#f&b";
        assert_eq!(
            url_tokens_around(text, "U").collect::<Vec<_>>(),
            vec!["sparse+https://h/x/U/i/", "https://h/U", "https://h/U#f"]
        );
    }

    /// Discovery records the origins it classified with, for liveness.
    #[tokio::test]
    async fn discovery_carries_its_patch_server_origins() {
        let p = Project::new().with_origin("http://127.0.0.1:4545");
        assert_eq!(
            p.discover().await.patch_server_origins,
            vec!["http://127.0.0.1:4545".to_string()]
        );
    }

    /// [`LedgerLiveness`]: the redirect ledger's edit files are sorted and
    /// deduplicated, verdicts are the [`Discovery`] rule's, and the lock
    /// inventory loads only when a verdict first needs it and then once per
    /// holder — a lock write after that is invisible to it, which is why a
    /// holder must never outlive the project state it was built for.
    #[tokio::test]
    async fn ledger_liveness_shares_one_lazily_loaded_inventory() {
        let p = Project::new();
        let hosted = hosted_url("npm", "x", "1.0.0", UUID_A, "x-1.0.0.tgz");
        p.write(
            "package-lock.json",
            format!(
                r#"{{"lockfileVersion":3,"packages":{{"":{{}},"node_modules/x":{{"version":"1.0.0","resolved":"{hosted}"}}}}}}"#
            ),
        );
        let root = p.root();
        let mut redirect = crate::patch::redirect::RedirectState::new();
        for path in ["package-lock.json", ".npmrc", "package-lock.json"] {
            redirect.edits.push(crate::patch::redirect::FileEdit {
                path: path.to_string(),
                kind: "redirect_npm_lock".to_string(),
                action: "rewritten".to_string(),
                key: None,
                original: None,
                new: None,
            });
        }
        let discovery = Discovery::default();
        let purl = "pkg:npm/x@1.0.0";

        let mut liveness = LedgerLiveness::new(root, &discovery, Some(&redirect));
        assert_eq!(liveness.redirect_files, [".npmrc", "package-lock.json"]);
        assert!(liveness.inventory.is_none(), "nothing loads up front");

        let mut rule_inventory = None;
        let rule = discovery
            .redirect_record_live(
                root,
                purl,
                UUID_A,
                &[".npmrc", "package-lock.json"],
                &mut rule_inventory,
            )
            .await;
        assert!(rule, "the lock's resolved url carries the uuid");
        assert_eq!(liveness.redirect_record(purl, UUID_A).await, rule);
        assert!(liveness.inventory.is_some());
        assert_eq!(
            format!("{:?}", liveness.inventory),
            format!("{rule_inventory:?}")
        );

        std::fs::remove_file(root.join("package-lock.json")).unwrap();
        assert!(
            liveness.redirect_record(purl, UUID_A).await,
            "the holder keeps the inventory it loaded"
        );
        assert!(
            !LedgerLiveness::new(root, &discovery, Some(&redirect))
                .redirect_record(purl, UUID_A)
                .await,
            "a fresh holder reads the new project state"
        );
        assert!(LedgerLiveness::new(root, &discovery, None)
            .redirect_files
            .is_empty());
    }

    /// REGRESSION: a registry / index / source DEFINITION left behind after
    /// the dependency pin was reverted names the uuid but routes nothing, so
    /// it must not keep a hosted ledger record alive (the stale-ledger
    /// `--no-verify` false attestation). Pins still count.
    #[tokio::test]
    async fn hosted_ledger_proof_ignores_definition_only_occurrences() {
        let p = Project::new();
        let a = UUID_A;
        let hex8 = &a[..8];
        let index = format!("https://patch.socket.dev/patch-registry/cargo/{TOKEN}/{a}/index/");
        // cargo: the leftover `[registries]` block alone.
        p.write(
            ".cargo/config.toml",
            format!("[registries.socket-patch-{a}]\nindex = \"sparse+{index}\"\n"),
        );
        p.write("Cargo.toml", "[dependencies]\nsmallvec = \"1.6.0\"\n");
        // go.sum hashes, .npmrc / settings.xml definitions.
        p.write(
            "go.sum",
            format!("patch.socket.dev/gopatch/{a} v1.0.0-socketpatch.1 h1:x=\n"),
        );
        p.write(
            ".npmrc",
            format!("registry=https://patch.socket.dev/{a}/\n"),
        );
        p.write("settings.xml", format!("<id>socket-patch-{a}</id>"));
        p.write(
            "vlt.json",
            format!("{{\"registries\":{{\"npm\":\"https://patch.socket.dev/{a}/\"}}}}\n"),
        );
        // maven: `<repository>` without the version-suffix pin.
        let repo = format!(
            "<repositories><repository><id>socket-patch-{a}</id>\
             <url>https://patch.socket.dev/patch-registry/maven/{TOKEN}/{a}/maven2</url>\
             </repository></repositories>"
        );
        p.write(
            "pom.xml",
            format!("<project><dependencies><dependency><version>1.0.0</version></dependency></dependencies>{repo}</project>"),
        );
        // nuget: the `<add key>` source definition without its mapping.
        p.write(
            "nuget.config",
            format!(
                "<configuration><packageSources><add key=\"socket-patch-{a}\" \
                 value=\"https://patch.socket.dev/{a}/index.json\" /></packageSources>\
                 <packageSourceMapping><packageSource key=\"nuget.org\">\
                 <package pattern=\"*\" /></packageSource></packageSourceMapping></configuration>"
            ),
        );
        // pyproject: a uv index table, no direct reference.
        p.write(
            "pyproject.toml",
            format!(
                "[project]\ndependencies = [\"six==1.16.0\"]\n\n[[tool.uv.index]]\n\
                 name = \"socket-patch-{a}\"\nurl = \"https://patch.socket.dev/{a}/simple\"\n"
            ),
        );
        let root = p.root();
        for file in [
            ".cargo/config.toml",
            "Cargo.toml",
            "go.sum",
            ".npmrc",
            "settings.xml",
            "vlt.json",
            "pom.xml",
            "nuget.config",
            "pyproject.toml",
        ] {
            assert!(
                !hosted_wiring_in_files(root, &[file], a).await,
                "{file}: a definition-only occurrence must not prove hosted wiring"
            );
        }

        // The pins, same files.
        let q = Project::new();
        q.write(
            "Cargo.toml",
            format!("[dependencies]\nsmallvec = {{ version = \"1.6.0\", registry = \"socket-patch-{a}\" }}\n"),
        );
        q.write(
            "pom.xml",
            format!("<project><dependencies><dependency><version>1.0.0-socket.{hex8}</version></dependency></dependencies>{repo}</project>"),
        );
        q.write(
            "nuget.config",
            format!(
                "<configuration><packageSources><add key=\"socket-patch-{a}\" value=\"x\" />\
                 </packageSources><packageSourceMapping><packageSource key=\"socket-patch-{a}\">\
                 <package pattern=\"Newtonsoft.Json\" /></packageSource></packageSourceMapping>\
                 </configuration>"
            ),
        );
        q.write(
            "pyproject.toml",
            format!(
                "[project]\ndependencies = [\n  \"six @ https://patch.socket.dev/patch/pypi/six/1.16.0/{TOKEN}/{a}/six-1.16.0.whl\",\n]\n"
            ),
        );
        q.write(
            "vlt-lock.json",
            format!(
                "{{\"nodes\":{{\"~npm~x@1.0.0\":[0,\"x\",\"sha512-x\",\"{}\"]}}}}\n",
                hosted_url("npm", "x", "1.0.0", a, "x-1.0.0.tgz")
            ),
        );
        let root = q.root();
        for file in [
            "Cargo.toml",
            "pom.xml",
            "nuget.config",
            "pyproject.toml",
            "vlt-lock.json",
        ] {
            assert!(
                hosted_wiring_in_files(root, &[file], a).await,
                "{file}: a pin proves hosted wiring"
            );
        }
    }

    /// REGRESSION: a redirect ledger naming `deno.lock` (which no hosted
    /// writer edits — Deno has no rewriter) must not stay alive on the
    /// user's own Socket-url import text there: a fallback that treated
    /// every unknown file as a pin would let `vex --no-verify` attest the
    /// forged record. `deno.json(c)` likewise.
    #[tokio::test]
    async fn hosted_ledger_proof_never_trusts_deno_files() {
        let p = Project::new();
        let url = hosted_url("npm", "left-pad", "1.3.0", UUID_A, "left-pad-1.3.0.tgz");
        p.write(
            "deno.lock",
            format!(
                r#"{{"version":"4","npm":{{"left-pad@1.3.0":{{"integrity":"sha512-x","tarball":"{url}"}}}},"remote":{{"{url}":"abc"}}}}"#
            ),
        );
        p.write(
            "deno.json",
            format!(r#"{{"imports":{{"left-pad":"{url}"}}}}"#),
        );
        p.write(
            "deno.jsonc",
            format!("// x\n{{\"imports\":{{\"lp\":\"{url}\"}}}}"),
        );
        // The same text in a real hosted lockfile IS a pin (control).
        p.write("package-lock.json", format!(r#"{{"resolved":"{url}"}}"#));
        let root = p.root();
        for file in ["deno.lock", "deno.json", "deno.jsonc"] {
            assert!(
                !hosted_wiring_in_files(root, &[file], UUID_A).await,
                "{file}: no hosted writer edits it; a Socket url there pins nothing"
            );
        }
        assert!(hosted_wiring_in_files(root, &["package-lock.json"], UUID_A).await);
    }

    /// The root files the no-recorded-wiring fallback probes, per ecosystem
    /// (sorted: `unique_safe_rel_files` sorts them before reading, so order
    /// carries no meaning).
    #[test]
    fn vendored_wiring_probe_files_per_ecosystem() {
        let p = Project::new();
        let sorted = |eco: &str| {
            let mut files = vendored_wiring_probe_files(p.root(), eco);
            files.sort();
            files
        };
        let expect: [(&str, &[&str]); 9] = [
            (
                "npm",
                &[
                    "bun.lock",
                    "bun.lockb",
                    "npm-shrinkwrap.json",
                    "package-lock.json",
                    "pnpm-lock.yaml",
                    "vlt-lock.json",
                    "yarn.lock",
                ],
            ),
            (
                "pypi",
                &[
                    "Pipfile.lock",
                    "hatch.toml",
                    "pdm.lock",
                    "poetry.lock",
                    "pyproject.toml",
                    "requirements.txt",
                    "uv.lock",
                ],
            ),
            (
                "cargo",
                &[".cargo/config", ".cargo/config.toml", "Cargo.toml"],
            ),
            ("golang", &["go.mod", "go.work"]),
            ("gem", &["Gemfile.lock"]),
            ("composer", &["composer.lock"]),
            (
                "maven",
                &[
                    ".socket/gradle/hosted-index.tsv",
                    ".socket/gradle/socket-patch.hosted.settings.gradle",
                    ".socket/vendor/gradle-index.tsv",
                    "buildscript-gradle.lockfile",
                    "gradle.lockfile",
                    "pom.xml",
                    "settings-gradle.lockfile",
                    "socket-patch-vendor.sbt",
                    "socket-patch.sbt",
                ],
            ),
            ("nuget", &["NuGet.Config", "NuGet.config", "nuget.config"]),
            ("deno", &[]),
        ];
        for (eco, files) in expect {
            assert_eq!(sorted(eco), files, "{eco}");
        }
        p.write("pylock.toml", "lock-version = \"1.0\"\n");
        assert!(sorted("pypi").contains(&"pylock.toml".to_string()));
    }

    /// An unparseable `bun.lockb` proves nothing either way, even when its
    /// bytes spell the uuid or the vendored dir.
    #[tokio::test]
    async fn unparseable_bun_lockb_proves_no_wiring() {
        let p = Project::new();
        p.write(
            "bun.lockb",
            format!("not a lockfile https://patch.socket.dev/x/{UUID_A}/x.tgz .socket/vendor/npm/{UUID_A}/x.tgz"),
        );
        let root = p.root();
        assert!(!hosted_wiring_in_files(root, &["bun.lockb"], UUID_A).await);
        assert!(!vendored_wiring_in_files(root, &["bun.lockb"], "npm", UUID_A).await);
    }

    /// The prune GC's keep check. `repair`'s reconstructed ledger entries
    /// carry `wiring: []` (every ecosystem but gem). No recorded wiring file
    /// is not evidence the wiring is gone: the ecosystem's root locks are
    /// probed instead. A recorded file that still exists stays
    /// authoritative (reverted => not kept, even if another root lock
    /// mentions the dir).
    #[tokio::test]
    async fn recorded_wiring_probes_root_locks_when_no_wiring_is_recorded() {
        let p = Project::new();
        let dir = format!(".socket/vendor/npm/{UUID_A}/left-pad-1.3.0.tgz");
        p.write(
            "pnpm-lock.yaml",
            format!(
                "lockfileVersion: '9.0'\npackages:\n  left-pad@file:{dir}:\n    version: 1.3.0\n"
            ),
        );
        let root = p.root();
        assert!(vendored_wiring_recorded(root, &[], "npm", UUID_A).await);
        assert!(
            vendored_wiring_recorded(root, &["yarn.lock"], "npm", UUID_A).await,
            "a recorded wiring file that no longer exists falls back to the probe"
        );
        assert!(!vendored_wiring_recorded(root, &[], "npm", UUID_B).await);
        assert!(
            !vendored_wiring_recorded(root, &[], "cargo", UUID_A).await,
            "the probe reads only the entry's own ecosystem's files for its own dir"
        );
        p.write(
            "package-lock.json",
            "{\"lockfileVersion\":3,\"packages\":{}}",
        );
        assert!(
            !vendored_wiring_recorded(root, &["package-lock.json"], "npm", UUID_A).await,
            "an existing recorded wiring file that was reverted is authoritative"
        );
        // Pre-v5 cargo wiring lives in the cargo config, not Cargo.lock.
        let c = Project::new();
        c.write(
            ".cargo/config.toml",
            format!("[patch.crates-io]\nsmallvec = {{ path = \".socket/vendor/cargo/{UUID_A}/smallvec-1.6.0\" }}\n"),
        );
        assert!(vendored_wiring_recorded(c.root(), &[], "cargo", UUID_A).await);
        // v5 cargo wiring lives in the root Cargo.toml (repair rebuilds such
        // entries with no recorded wiring).
        let m = Project::new();
        m.write(
            "Cargo.toml",
            format!("[package]\nname = \"app\"\n\n[patch.crates-io]\nsmallvec = {{ path = \".socket/vendor/cargo/{UUID_A}/smallvec-1.6.0\" }}\n"),
        );
        assert!(vendored_wiring_recorded(m.root(), &[], "cargo", UUID_A).await);
        assert!(!vendored_wiring_recorded(m.root(), &[], "cargo", UUID_B).await);
    }

    /// A vendor-ledger entry for `foo@1.0.0` under [`UUID_A`] recording
    /// `wiring` (`(file, kind)` pairs).
    fn npm_ledger_entry(wiring: &[(&str, &str)]) -> VendorEntry {
        let wiring: Vec<serde_json::Value> = wiring
            .iter()
            .map(|(file, kind)| serde_json::json!({"file": file, "kind": kind, "action": "added"}))
            .collect();
        serde_json::from_value(serde_json::json!({
            "ecosystem": "npm",
            "basePurl": "pkg:npm/foo@1.0.0",
            "uuid": UUID_A,
            "artifact": {
                "path": format!(".socket/vendor/npm/{UUID_A}/foo-1.0.0.tgz"),
                "sha256": "",
            },
            "wiring": wiring,
        }))
        .unwrap()
    }

    /// A pnpm lock reverted to the registry resolution (a merge that took
    /// the other side) while the `pnpm.overrides` entry stays in
    /// `package.json`. The lock is what the install consumes, and it
    /// resolves the package without the artifact: the entry is dead, however
    /// much of its recorded wiring still names the vendored dir. The prune
    /// GC still keeps it (the next relock re-reads the override).
    #[tokio::test]
    async fn reverted_lock_kills_a_vendor_entry_its_manifest_still_names() {
        let p = Project::new();
        let artifact = format!(".socket/vendor/npm/{UUID_A}/foo-1.0.0.tgz");
        p.write(
            "package.json",
            format!(
                "{{\"name\":\"app\",\"version\":\"0.1.0\",\"dependencies\":{{\"foo\":\"1.0.0\"}},\
                 \"pnpm\":{{\"overrides\":{{\"foo@1.0.0\":\"file:{artifact}\"}}}}}}"
            ),
        );
        p.write(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      foo:\n        \
             specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  foo@1.0.0:\n    \
             resolution: {integrity: sha512-AAAA==}\n\nsnapshots:\n\n  foo@1.0.0: {}\n",
        );
        let entry = npm_ledger_entry(&[("package.json", "override"), ("pnpm-lock.yaml", "lock")]);
        let discovery = p.discover().await;
        assert_eq!(
            discovery.vendored_claim(&entry.base_purl, &entry.uuid, &entry.artifact.path),
            None,
            "no swept file mentions the uuid, so the refs alone do not decide"
        );
        assert!(
            !discovery.vendor_entry_live(p.root(), &entry).await,
            "the lock discovery read resolves foo from the registry"
        );
        assert_eq!(
            discovery.vendor_entry_liveness(p.root(), &entry).await,
            Some(false)
        );
        assert_eq!(
            discovery.vendor_entry_in_use(p.root(), &entry).await,
            Some(true),
            "the override is still wiring a relock consumes: never pruned"
        );
    }

    /// The ledger is committed, tamper-able data. A `wiring[].file` naming
    /// an arbitrary project file that spells the vendored dir is no liveness
    /// proof, with or without a lock beside it.
    #[tokio::test]
    async fn ledger_named_files_never_prove_a_vendor_entry_live() {
        let entry = npm_ledger_entry(&[("docs/notes.txt", "lock")]);
        let note = format!("see .socket/vendor/npm/{UUID_A}/foo-1.0.0.tgz for the patch\n");

        // Beside a lock that resolves the package from the registry.
        let locked = Project::new();
        locked.write("docs/notes.txt", &note);
        locked.write(
            "package-lock.json",
            "{\"name\":\"app\",\"version\":\"0.1.0\",\"lockfileVersion\":3,\"packages\":{\"\":\
             {\"name\":\"app\",\"version\":\"0.1.0\",\"dependencies\":{\"foo\":\"1.0.0\"}},\
             \"node_modules/foo\":{\"version\":\"1.0.0\",\"resolved\":\
             \"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\",\"integrity\":\"sha512-AAAA==\"}}}",
        );
        let discovery = locked.discover().await;
        assert!(!discovery.vendor_entry_live(locked.root(), &entry).await);

        // With no lock at all: no ref, so still not live.
        let lockless = Project::new();
        lockless.write("docs/notes.txt", &note);
        let discovery = lockless.discover().await;
        assert!(!discovery.vendor_entry_live(lockless.root(), &entry).await);
    }

    /// A `resolved` url whose host depends on who parses it (the WHATWG
    /// parser reads `patch.socket.dev\@evil.example` as Socket's host,
    /// libcurl as `evil.example`), or whose path the patch server serves
    /// no patch under, wires nothing. Its uuid is still recognized, so no
    /// ledger claim for it is decided from raw text.
    #[tokio::test]
    async fn a_look_alike_hosted_url_wires_nothing_and_stays_recognized() {
        let tail = format!("{TOKEN}/{UUID_A}/foo-1.0.0.tgz");
        for resolved in [
            format!("https://patch.socket.dev\\\\@evil.example/patch/npm/foo/1.0.0/{tail}"),
            format!("https://patch.socket.dev/x/{tail}"),
            format!("https://patch.socket.dev/patch/npm/{TOKEN}/{UUID_A}/..%2f..%2ffoo-1.0.0.tgz"),
        ] {
            let p = Project::new();
            p.write(
                "package-lock.json",
                format!(
                    "{{\"name\":\"app\",\"version\":\"0.1.0\",\"lockfileVersion\":3,\"packages\":{{\"\":\
                     {{\"name\":\"app\",\"version\":\"0.1.0\",\"dependencies\":{{\"foo\":\"1.0.0\"}}}},\
                     \"node_modules/foo\":{{\"version\":\"1.0.0\",\"resolved\":\"{resolved}\",\
                     \"integrity\":\"sha512-{}==\"}}}}}}",
                    "A".repeat(86)
                ),
            );
            let out = p.discover().await;
            assert_refs(&out, &[]);
            assert_eq!(
                out.hosted_claim("pkg:npm/foo@1.0.0", UUID_A),
                Some(false),
                "{resolved}"
            );
        }
    }

    /// Cross-package-manager union: one root carrying the committed hosted
    /// golden output of EVERY rewriter family at once (npm package-lock, pnpm,
    /// bun, yarn, cargo, go, uv, requirements, bundler, composer, maven,
    /// nuget) plus hand-written vendored wiring in a file none of those
    /// fixtures own (a `Pipfile.lock` wheel; bundler reads only ONE lock
    /// pair, so a `gems.locked` beside the fixture's `Gemfile.lock` would be
    /// an ignored twin, not a second source — #736)
    /// discovers exactly the UNION of what each file discovers alone — no
    /// extractor shadows, suppresses, or re-attributes another's refs, and
    /// no file's presence makes another file diagnose. This is the property
    /// the design's "read EVERY lockfile present" rule (module docs, rule 1)
    /// promises a polyglot repo.
    #[tokio::test]
    async fn polyglot_project_discovers_the_union_of_every_package_manager() {
        const HOSTED: [&str; 12] = [
            "redirect/npm/package-lock-v3/basic/expected",
            "redirect/npm/pnpm/basic/expected",
            "redirect/npm/bun/basic/expected",
            "redirect/npm/yarn-classic/basic/expected",
            "redirect/cargo/cargo/basic/expected",
            "redirect/golang/gomod/basic/expected",
            "redirect/pypi/uv/basic/expected",
            "redirect/pypi/requirements/basic/expected",
            "redirect/gem/bundler/basic/expected",
            "redirect/composer/composer-lock/basic/expected",
            "redirect/maven/pom/basic/expected",
            "redirect/nuget/packages-lock/basic/expected",
        ];
        let wheel = format!(".socket/vendor/pypi/{UUID_B}/six-1.16.0-py2.py3-none-any.whl");
        let pipfile_lock = serde_json::json!({
            "_meta": { "pipfile-spec": 6, "hash": { "sha256": "x" }, "requires": {}, "sources": [] },
            "default": {
                "six": { "file": format!("./{wheel}"), "hashes": [format!("sha256:{}", "a".repeat(64))] },
            },
            "develop": {},
        })
        .to_string();
        let vendored: [(&str, &str); 1] = [("Pipfile.lock", pipfile_lock.as_str())];

        // Each source alone: must be non-empty and diagnostic-free, so the
        // union below is a meaningful sum rather than a sum of nothings.
        let mut want: Vec<(String, String, WiringMode)> = Vec::new();
        let mut want_files: BTreeSet<(String, String)> = BTreeSet::new();
        let alone: Vec<Discovery> = {
            let mut outs = Vec::new();
            for fixture in HOSTED {
                let p = Project::new();
                p.copy_fixture(fixture);
                outs.push((fixture.to_string(), p.discover().await));
            }
            for (rel, content) in vendored {
                let p = Project::new();
                p.write(rel, content);
                outs.push((rel.to_string(), p.discover().await));
            }
            outs.into_iter()
                .map(|(what, out)| {
                    assert!(!out.refs.is_empty(), "{what} alone discovers nothing");
                    assert!(
                        out.diagnostics.is_empty(),
                        "{what} alone: {:?}",
                        out.diagnostics
                    );
                    out
                })
                .collect()
        };
        for out in &alone {
            want.extend(ref_triples(out));
            want_files.extend(
                out.refs
                    .iter()
                    .map(|r| (r.source_file.to_string_lossy().into_owned(), r.uuid.clone())),
            );
        }
        want.sort();
        want.dedup();

        // Everything in one root. No two sources share a file name (asserted
        // by the copy: a collision would silently overwrite and shrink the
        // union, so check the file set up front).
        let p = Project::new();
        let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
        for fixture in HOSTED {
            for entry in walk_files(&testing::fixture_path(fixture)) {
                assert!(
                    seen.insert(entry.clone()),
                    "{fixture}: {} collides",
                    entry.display()
                );
            }
            p.copy_fixture(fixture);
        }
        for (rel, content) in vendored {
            assert!(seen.insert(PathBuf::from(rel)), "{rel} collides");
            p.write(rel, content);
        }
        let out = p.discover().await;
        assert_eq!(
            ref_triples(&out),
            want,
            "diagnostics: {:#?}",
            out.diagnostics
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        let got_files: BTreeSet<(String, String)> = out
            .refs
            .iter()
            .map(|r| (r.source_file.to_string_lossy().into_owned(), r.uuid.clone()))
            .collect();
        assert_eq!(got_files, want_files, "every ref keeps its own source file");

        // Every ecosystem with a hosted/vendored mode is represented, both
        // modes appear, and vendored refs keep their artifact path.
        let ecosystems: BTreeSet<&str> = out
            .refs
            .iter()
            .filter_map(|r| r.purl.strip_prefix("pkg:")?.split('/').next())
            .collect();
        assert_eq!(
            ecosystems,
            ["cargo", "composer", "gem", "golang", "maven", "npm", "nuget", "pypi"]
                .into_iter()
                .collect(),
        );
        let six = out
            .refs
            .iter()
            .find(|r| r.purl == "pkg:pypi/six@1.16.0" && r.uuid == UUID_B)
            .unwrap_or_else(|| panic!("six missing: {:#?}", out.refs));
        assert_eq!(six.mode, WiringMode::Vendored);
        assert_eq!(six.artifact_rel.as_deref(), Some(wheel.as_str()));
        assert!(out.refs.iter().any(|r| r.mode == WiringMode::Hosted));
    }

    /// Root-relative paths of every file under `dir` (fixture collision check).
    fn walk_files(dir: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("read fixture dir") {
                let path = entry.expect("fixture dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    files.push(
                        path.strip_prefix(dir)
                            .expect("fixture-relative")
                            .to_path_buf(),
                    );
                }
            }
        }
        files
    }

    /// Rule 11's sweep: every spelling the lock formats record a Socket
    /// identity in is recognized, in its mode — and nothing that is not
    /// Socket's (foreign hosts, host-independent names, http, userinfo,
    /// non-canonical uuids, unknown vendor ecosystems) is.
    #[test]
    fn socket_identities_recognize_every_spelling_and_nothing_else() {
        let a = UUID_A;
        let t = TOKEN;
        let none = OriginPolicy::new(&[]);
        let hosted = |text: &str| {
            socket_identities(text, &none)
                .into_iter()
                .filter(|(_, m)| *m == WiringMode::Hosted)
                .map(|(u, _)| u)
                .collect::<Vec<_>>()
        };
        let vendored = |text: &str| {
            socket_identities(text, &none)
                .into_iter()
                .filter(|(_, m)| *m == WiringMode::Vendored)
                .map(|(u, _)| u)
                .collect::<Vec<_>>()
        };
        let url = hosted_url("npm", "left-pad", "1.3.0", a, "left-pad-1.3.0.tgz");
        let both = {
            let mut v = vec![t.to_string(), a.to_string()];
            v.sort();
            v
        };
        for text in [
            format!("\"resolved\": \"{url}\""),
            format!("  tarball: {url}}}"),
            format!("[\"left-pad@{url}\", {{}}, \"sha512-x\"]"),
            format!("six @ {url} --hash=sha256:{}", "a".repeat(64)),
            format!("\"url\": \"{}\"", url.replace('/', "\\/")),
            format!(
                "resolution: \"left-pad@npm:1.3.0::__archiveUrl={}\"",
                url.replace(':', "%3A").replace('/', "%2F")
            ),
            format!("value=\"{}\"", url.replace('/', "&#x2F;")),
            format!("\"resolved\": \"{}\"", url.replace('/', "\\u002F")),
            format!(
                "source = \"sparse+https://patch.socket.dev/patch-registry/cargo/{t}/{a}/index/\""
            ),
            format!("  remote: https://patch.socket.dev/patch-registry/gem/{t}/{a}/\n"),
        ] {
            assert_eq!(hosted(&text), both, "{text}");
            assert!(vendored(&text).is_empty(), "{text}");
        }
        // Go module paths: every canonical segment (a token before the uuid
        // is a shape we never write — recognized all the same).
        for text in [
            format!("replace m v1 => patch.socket.dev/gopatch/{a} v1.0.0-socketpatch.1"),
            format!("patch.socket.dev/gopatch/{a}/v2 v2.0.0-socketpatch.1 h1:x="),
            format!("patch.socket.dev/gopatch/{a}@v1.0.0"),
        ] {
            assert_eq!(hosted(&text), vec![a.to_string()], "{text}");
        }
        assert_eq!(
            hosted(&format!("patch.socket.dev/gopatch/{t}/{a} v1")),
            both
        );
        // Vendored: root-anchored or not, any separator spelling, a dir that
        // ends at the uuid, a traversal leaf.
        for text in [
            format!("\"resolved\": \"file:.socket/vendor/npm/{a}/x-1.0.0.tgz\""),
            format!("../other/.socket/vendor/npm/{a}/x-1.0.0.tgz"),
            format!("\".socket\\\\vendor\\\\npm\\\\{a}\\\\x-1.0.0.tgz\""),
            format!("\".socket\\/vendor\\/composer\\/{a}\\/m\\/m@1.0.0\""),
            format!("value=\".socket/vendor/nuget/{a}\" />"),
            format!("<url>file://${{project.basedir}}/.socket/vendor/maven/{a}</url>"),
            format!(".socket/vendor/npm/{a}/../../../etc/passwd"),
            format!("# ./.socket/vendor/pypi/{a}/six-1.16.0-py3-none-any.whl"),
            format!("\"file~.socket+vendor+npm+{a}+x-1.0.0+node__modules+x\": [0,\"x\"]"),
            format!("\"file·.socket§vendor§npm§{a}§x-1.0.0§node_modules§x\": [0,\"x\"]"),
        ] {
            assert_eq!(vendored(&text), vec![a.to_string()], "{text}");
            assert!(hosted(&text).is_empty(), "{text}");
        }
        // Not Socket's.
        for text in [
            format!("https://evil.example/patch/npm/x/1.0.0/{t}/{a}/x-1.0.0.tgz"),
            format!("https://patch.socket.dev.evil.example/{a}/x.tgz"),
            format!("http://patch.socket.dev/patch/npm/x/1.0.0/{t}/{a}/x.tgz"),
            format!("https://user:pw@patch.socket.dev/patch/npm/x/1.0.0/{t}/{a}/x.tgz"),
            format!("registry = \"socket-patch-{a}\""),
            format!("<id>socket-patch-vendor-{a}</id>"),
            format!(".socket/vendor/jsr/{a}/x.tgz"),
            format!("file~.socket+vendor+jsr+{a}+x"),
            format!("file~.socket+vendor/npm+{a}+x"),
            format!(".socket/vendor/npm/{}/x.tgz", a.to_ascii_uppercase()),
            ".socket/vendor/npm/not-a-uuid/x.tgz".to_string(),
            "https://patch.socket.dev/patch/npm/x/1.0.0/tok/placeholder/x.tgz".to_string(),
        ] {
            assert!(socket_identities(&text, &none).is_empty(), "{text}");
        }
        // A configured patch-server origin counts only when configured.
        let staging =
            format!("\"resolved\": \"http://127.0.0.1:4545/patch/npm/x/1/{t}/{a}/x.tgz\"");
        assert!(socket_identities(&staging, &none).is_empty());
        assert_eq!(
            socket_identities(
                &staging,
                &OriginPolicy::new(&["http://127.0.0.1:4545".to_string()])
            )
            .into_iter()
            .map(|(u, _)| u)
            .collect::<Vec<_>>(),
            both
        );
    }

    /// The sweep's memo is keyed by content and origins, never by path or
    /// by call: a large text swept twice answers the same, and the same
    /// text with one byte changed (a pending rewrite overlaid on the same
    /// path) or under other origins is swept afresh.
    #[test]
    fn socket_identities_memo_is_keyed_by_content_and_origins() {
        let a = UUID_A;
        let b = UUID_B;
        let pad = "x".repeat(IdentityMemo::MIN_LEN);
        let lock = |uuid: &str| {
            format!(
                "{pad}\n\"resolved\": \"http://127.0.0.1:4545/patch/npm/x/1/{TOKEN}/{uuid}/x.tgz\"\n\
                 \"file:.socket/vendor/npm/{uuid}/x-1.0.0.tgz\"\n"
            )
        };
        let staging = ["http://127.0.0.1:4545".to_string()];
        let uuids = |text: &str, origins: &[String]| {
            socket_identities(text, &OriginPolicy::new(origins))
                .into_iter()
                .map(|(u, m)| (u, m == WiringMode::Hosted))
                .collect::<BTreeSet<_>>()
        };
        let all = |uuid: &str| {
            BTreeSet::from([
                (uuid.to_string(), false),
                (uuid.to_string(), true),
                (TOKEN.to_string(), true),
            ])
        };
        for _ in 0..2 {
            assert_eq!(uuids(&lock(a), &staging), all(a));
            assert_eq!(
                uuids(&lock(a), &[]),
                BTreeSet::from([(a.to_string(), false)])
            );
            assert_eq!(uuids(&lock(b), &staging), all(b));
        }
        // Origins are a set: order and duplicates do not change the key.
        let twice = [
            staging[0].clone(),
            "https://patch.socket.dev".into(),
            staging[0].clone(),
        ];
        assert_eq!(uuids(&lock(a), &twice), uuids(&lock(a), &staging));
        assert_eq!(
            socket_identities(&lock(a), &OriginPolicy::new(&staging)),
            socket_identities_inner(&lock(a), &OriginPolicy::new(&staging))
        );
    }

    /// The ctx classifies under the origins it was built with: a url on a
    /// configured `--patch-server-url` origin is hosted for that run only
    /// (the classifier itself is tested in `crate::origin`).
    #[test]
    fn ctx_hosted_uuid_honours_the_runs_configured_origins() {
        let root = Path::new("/nonexistent");
        let staging = ["http://127.0.0.1:4545".to_string()];
        let url = format!("http://127.0.0.1:4545/patch/npm/x/1.0.0/{TOKEN}/{UUID_A}/x-1.0.0.tgz");
        let ctx = DiscoverCtx::with_origins(root, &staging);
        assert_eq!(ctx.hosted_uuid(&url).as_deref(), Some(UUID_A));
        assert_eq!(
            ctx.hosted_uuid("https://registry.npmjs.org/x/-/x-1.0.0.tgz"),
            None
        );
        assert_eq!(DiscoverCtx::with_origins(root, &[]).hosted_uuid(&url), None);
    }

    /// The claim API: a recognized uuid is decided by the refs alone (live
    /// only for the package — and, vendored, the artifact — a ref wires),
    /// while an unrecognized one is left to the caller (`None`).
    #[test]
    fn ledger_claims_follow_the_refs_for_recognized_uuids_only() {
        let rel = format!(".socket/vendor/npm/{UUID_A}/x-1.0.0.tgz");
        let vref = vendor_ref(&rel).unwrap();
        let mut out = Discovery::default();
        out.push(PatchedRef::vendored(
            "pkg:npm/x@1.0.0".into(),
            &vref,
            "package-lock.json",
            None,
        ));
        out.recognize(UUID_B, WiringMode::Hosted, "go.mod");
        out.finalize();
        assert_eq!(
            out.vendored_claim("pkg:npm/x@1.0.0", UUID_A, &rel),
            Some(true)
        );
        assert_eq!(
            out.vendored_claim("pkg:npm/x@1.0.0", UUID_A, &format!("./{rel}")),
            Some(true),
            "a ledger's `./` spelling is the same artifact"
        );
        assert_eq!(
            out.vendored_claim("pkg:npm/y@1.0.0", UUID_A, &rel),
            Some(false)
        );
        assert_eq!(
            out.vendored_claim("pkg:npm/x@1.0.0", UUID_A, ".socket/vendor/npm/other.tgz"),
            Some(false)
        );
        // Mode-specific: the vendored ref says nothing about a hosted claim.
        assert_eq!(out.hosted_claim("pkg:npm/x@1.0.0", UUID_A), None);
        // Recognized with no ref at all (a rejected entry): dead.
        assert_eq!(out.hosted_claim("pkg:golang/m@v1.0.0", UUID_B), Some(false));
        assert_eq!(
            out.recognized_files(UUID_B, WiringMode::Hosted),
            vec![Path::new("go.mod")]
        );
        // Never mentioned: the caller's (ledger evidence) call.
        assert_eq!(out.hosted_claim("pkg:npm/x@1.0.0", TOKEN), None);
        assert_eq!(out.vendored_claim("pkg:npm/x@1.0.0", TOKEN, &rel), None);
    }

    /// Recognition through the ORCHESTRATOR, across package managers: each
    /// file below mentions a patch only in a shape its extractor rejects or
    /// skips (the stale ledger false-attestation shapes), so nothing is a
    /// ref — yet every patch is recognized, so a ledger claim for any of
    /// them is dead instead of being revived from the raw text.
    #[tokio::test]
    async fn rejected_and_skipped_wiring_is_recognized_across_package_managers() {
        let u = |n: u8| {
            format!("{n}{n}{n}{n}{n}{n}{n}{n}-1111-4111-8111-{n}{n}{n}{n}{n}{n}{n}{n}{n}{n}{n}{n}")
        };
        let (npm_u, go_u, req_u, pip_u, comp_u) = (u(1), u(2), u(3), u(4), u(5));
        let p = Project::new();
        // npm: only the v2 `dependencies` mirror (which npm 7+ ignores)
        // names the patch.
        p.write(
            "package-lock.json",
            serde_json::json!({
                "lockfileVersion": 2,
                "packages": { "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
                } },
                "dependencies": { "left-pad": {
                    "version": "1.3.0",
                    "resolved": hosted_url("npm", "left-pad", "1.3.0", &npm_u, "left-pad-1.3.0.tgz")
                } }
            })
            .to_string(),
        );
        // go: a hosted replace made inert by a `require` bump.
        p.write(
            "go.mod",
            format!(
                "module example.com/app\n\ngo 1.21\n\nrequire github.com/foo/bar v1.5.0\n\n\
                 replace github.com/foo/bar v1.4.2 => patch.socket.dev/gopatch/{go_u} \
                 v1.4.2-socketpatch.1\n"
            ),
        );
        // requirements: a commented-out vendored line.
        p.write(
            "requirements.txt",
            format!(
                "# ./.socket/vendor/pypi/{req_u}/six-1.16.0-py3-none-any.whl\nrequests==2.31.0\n"
            ),
        );
        // Pipfile.lock: unparseable, so pipenv installs nothing from it.
        p.write(
            "Pipfile.lock",
            format!(
                "{{ \"default\": {{ \"six\": {{ \"file\": \"{}\" ",
                hosted_url(
                    "pypi",
                    "six",
                    "1.16.0",
                    &pip_u,
                    "six-1.16.0-py3-none-any.whl"
                )
            ),
        );
        // composer: a vendored path dist whose `reference` lost the uuid.
        p.write(
            "composer.lock",
            serde_json::json!({
                "packages": [{
                    "name": "psr/log",
                    "version": "3.0.2",
                    "dist": {
                        "type": "path",
                        "url": format!(".socket/vendor/composer/{comp_u}/psr/log@3.0.2"),
                        "reference": null
                    }
                }],
                "packages-dev": []
            })
            .to_string(),
        );
        let out = p.discover().await;
        assert!(out.refs.is_empty(), "{:#?}", out.refs);
        for (purl, uuid, mode, file) in [
            (
                "pkg:npm/left-pad@1.3.0",
                &npm_u,
                WiringMode::Hosted,
                "package-lock.json",
            ),
            (
                "pkg:golang/github.com/foo/bar@v1.4.2",
                &go_u,
                WiringMode::Hosted,
                "go.mod",
            ),
            (
                "pkg:pypi/six@1.16.0",
                &req_u,
                WiringMode::Vendored,
                "requirements.txt",
            ),
            (
                "pkg:pypi/six@1.16.0",
                &pip_u,
                WiringMode::Hosted,
                "Pipfile.lock",
            ),
            (
                "pkg:composer/psr/log@3.0.2",
                &comp_u,
                WiringMode::Vendored,
                "composer.lock",
            ),
        ] {
            let claim = match mode {
                WiringMode::Hosted => out.hosted_claim(purl, uuid),
                WiringMode::Vendored => out.vendored_claim(purl, uuid, "unused"),
            };
            assert_eq!(
                claim,
                Some(false),
                "{purl} ({mode:?}): {:#?}",
                out.recognized
            );
            assert_eq!(
                out.recognized_files(uuid, mode),
                vec![Path::new(file)],
                "{purl}"
            );
        }
    }

    /// ARCHITECTURE GUARD for rule 11: recognition happens inside the
    /// guarded reads, so an extractor that read file CONTENT any other way
    /// would silently opt its rejections out of it (the stale-ledger false
    /// attestation). Every extractor module's production code is scanned
    /// for content reads and for bypasses of the ctx identity helpers;
    /// metadata / directory probes are fine. New extractor files are
    /// covered automatically.
    #[test]
    fn extractors_read_content_only_through_the_recognizing_ctx_helpers() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vex/discover");
        let forbidden = [
            "tokio::fs::read(",
            "tokio::fs::read_to_string(",
            "std::fs::read(",
            "std::fs::read_to_string(",
            "fs::read_to_string(",
            "read_regular_to_string(",
            "read_regular_to_bytes(",
            "File::open(",
            "OpenOptions",
            "hosted_patch_uuid(",
            "hosted_patch_url_uuids(",
            // The policy itself, and the origin module (its helpers come
            // re-exported from this module; `npm_origin::` is unrelated).
            "OriginPolicy",
            "crate::origin::",
            // The file-reading entry points of the shared readers an
            // extractor imports (the lock inventory, the writers' config
            // readers): each reads content outside the recognizing ctx.
            // Bare `inventory_` also catches an imported inventory name.
            "inventory_project",
            "inventory_",
            "read_patch_entries(",
            "socket_registry_indexes(",
            "config_path(",
            "existing_config_path(",
            "read_replace_entries(",
            "read_required_versions(",
            "read_lock(",
            "wired_vendor_integrity(",
            "recover_lock_entry(",
        ];
        let mut checked = 0;
        for entry in std::fs::read_dir(&dir).expect("read discover dir") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name == "mod.rs" {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("read extractor source");
            let prod = src.split("#[cfg(test)]").next().unwrap_or_default();
            for needle in forbidden {
                assert!(
                    !prod.contains(needle),
                    "{name}: production code uses `{needle}` — read content only through \
                     DiscoverCtx::read_text / read_bytes / recognize_ignored and take hosted \
                     identities from DiscoverCtx::hosted_uuid (module docs, rules 2, 4, 11)"
                );
            }
            checked += 1;
        }
        assert!(checked >= 12, "only {checked} extractor files scanned");
    }

    /// ARCHITECTURE GUARD (rule 12): the npm-family extractors read their
    /// locks through the entry models the lock inventory shares
    /// (`classic_entries` / `berry_entries`, `PnpmLock::packages`,
    /// `bun_text_entries`, `BunLockb::parse_packages`), never through the
    /// grammar primitives those models wrap, nor a second parser of the
    /// same lock (a JSON read of `bun.lock`) — so discovery and the
    /// inventory see one entry walk per format.
    #[test]
    fn npm_family_extractors_iterate_entry_models_only() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vex/discover");
        let primitives = [
            "scan_blocks(",
            "pnpm_grammar::entries(",
            "pnpm_grammar::resolution(",
            "BunLockb::parse(",
            "parse_packages_section(",
            "parse_entry_line(",
            "packages_bounds(",
            // Locating pnpm resolution lines by hand (the grammar's key).
            "    resolution:",
        ];
        // Per-file: a second whole-document parser of a lock whose entry
        // model already exists.
        let per_file: &[(&str, &[&str])] = &[
            (
                "bun.rs",
                &[
                    "serde_json::from_str(",
                    "serde_json::from_slice(",
                    "check_lock_version(",
                ],
            ),
            (
                "vlt.rs",
                &[
                    "serde_json::from_str(",
                    "serde_json::from_slice(",
                    "sniff_lock(",
                    "split_dep_id(",
                    "nodes_block(",
                    "parse_node_line(",
                    "parse_node_entry_text(",
                ],
            ),
        ];
        let mut checked = 0;
        for entry in std::fs::read_dir(&dir).expect("read discover dir") {
            let path = entry.expect("dir entry").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name == "mod.rs" {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("read extractor source");
            let prod = src.split("#[cfg(test)]").next().unwrap_or_default();
            let extra = per_file
                .iter()
                .filter(|(file, _)| *file == name)
                .flat_map(|(_, banned)| banned.iter());
            let uses: Vec<&str> = primitives
                .iter()
                .chain(extra)
                .copied()
                .filter(|p| prod.contains(p))
                .collect();
            assert!(
                uses.is_empty(),
                "{name}: production code calls {uses:?} — iterate the shared entry models \
                 instead (module docs, rule 12)"
            );
            checked += 1;
        }
        assert!(checked >= 12, "only {checked} extractor files scanned");
    }

    /// REGRESSION (false attestation): one lock wires a package to a Socket
    /// patch while ANOTHER lock resolves the same version from the registry
    /// — a stale `yarn.lock` beside the hosted `package-lock.json`, a
    /// registry `uv.lock` (which `uv sync` installs) beside a hosted
    /// `requirements.txt`. Which lock the build uses depends on the package
    /// manager that runs, so the ref is contested: diagnosed, not emitted,
    /// and its uuid still recognized so a ledger claim for it is dead. Every
    /// pairing below, hosted and vendored alike.
    #[tokio::test]
    async fn a_ref_another_lock_resolves_elsewhere_is_contested() {
        const SRI: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789==";
        const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let npm_url = hosted_url("npm", "foo", "1.0.0", UUID_A, "foo-1.0.0.tgz");
        let npm_vendored = format!("file:.socket/vendor/npm/{UUID_B}/foo-1.0.0.tgz");
        let registry_tgz = "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz";
        let package_lock = |resolved: &str| {
            serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/foo": {"version": "1.0.0", "resolved": resolved, "integrity": SRI},
                }
            })
            .to_string()
        };
        let yarn_registry = format!(
            "# yarn lockfile v1\n\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"{registry_tgz}#{}\"\n  integrity {SRI}\n",
            "0".repeat(40)
        );
        let pnpm_hosted = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {{integrity: {SRI}, tarball: {npm_url}}}\n"
        );
        let wheel = "vexdemo-1.2.3-py3-none-any.whl";
        let pypi_url = hosted_url("pypi", "vexdemo", "1.2.3", UUID_A, wheel);
        let uv_registry = format!(
            "version = 1\nrequires-python = \">=3.8\"\n\n[[package]]\nname = \"vexdemo\"\n\
             version = \"1.2.3\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
             wheels = [{{ url = \"https://files.pythonhosted.org/packages/{wheel}\", hash = \"sha256:{SHA}\" }}]\n"
        );
        type Files = Vec<(&'static str, String)>;
        let cases: Vec<(&str, Files, &str, &str)> = vec![
            (
                "npm hosted + yarn registry",
                vec![
                    ("package-lock.json", package_lock(&npm_url)),
                    ("yarn.lock", yarn_registry.clone()),
                ],
                "pkg:npm/foo@1.0.0",
                UUID_A,
            ),
            (
                "npm vendored + yarn registry",
                vec![
                    ("package-lock.json", package_lock(&npm_vendored)),
                    ("yarn.lock", yarn_registry.clone()),
                ],
                "pkg:npm/foo@1.0.0",
                UUID_B,
            ),
            (
                "pnpm hosted + npm registry",
                vec![
                    ("pnpm-lock.yaml", pnpm_hosted.clone()),
                    ("package-lock.json", package_lock(registry_tgz)),
                ],
                "pkg:npm/foo@1.0.0",
                UUID_A,
            ),
            (
                "requirements hosted + uv registry",
                vec![
                    (
                        "requirements.txt",
                        format!("vexdemo @ {pypi_url} --hash=sha256:{SHA}\n"),
                    ),
                    ("uv.lock", uv_registry.clone()),
                ],
                "pkg:pypi/vexdemo@1.2.3",
                UUID_A,
            ),
            (
                "requirements vendored + uv registry",
                vec![
                    (
                        "requirements.txt",
                        format!("./.socket/vendor/pypi/{UUID_B}/{wheel} --hash=sha256:{SHA}\n"),
                    ),
                    ("uv.lock", uv_registry.clone()),
                ],
                "pkg:pypi/vexdemo@1.2.3",
                UUID_B,
            ),
            (
                "uv hosted + requirements registry pin",
                vec![
                    (
                        "uv.lock",
                        format!(
                            "version = 1\n\n[[package]]\nname = \"vexdemo\"\nversion = \"1.2.3\"\n\
                             source = {{ url = \"{pypi_url}\" }}\n\
                             wheels = [{{ url = \"{pypi_url}\", hash = \"sha256:{SHA}\" }}]\n"
                        ),
                    ),
                    (
                        "requirements.txt",
                        format!("vexdemo==1.2.3 --hash=sha256:{SHA}\n"),
                    ),
                ],
                "pkg:pypi/vexdemo@1.2.3",
                UUID_A,
            ),
        ];
        for (name, files, purl, uuid) in cases {
            let p = Project::new();
            for (file, text) in &files {
                p.write(file, text);
            }
            let out = p.discover().await;
            assert!(out.refs.is_empty(), "{name}: {:#?}", out.refs);
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                        && d.detail.contains(uuid)
                        && d.detail.contains(files[1].0)),
                "{name}: {:#?}",
                out.diagnostics
            );
            let mode = if uuid == UUID_A {
                WiringMode::Hosted
            } else {
                WiringMode::Vendored
            };
            assert!(out.recognizes(uuid, mode), "{name}");
            if mode == WiringMode::Hosted {
                assert_eq!(out.hosted_claim(purl, uuid), Some(false), "{name}");
                assert!(out.vendored_contest(purl, uuid).is_none(), "{name}");
            } else {
                // #900: the dead vendored claim names both locks.
                assert_eq!(
                    out.vendored_claim(purl, uuid, &format!(".socket/vendor/x/{uuid}")),
                    Some(false),
                    "{name}"
                );
                let c = out.vendored_contest(purl, uuid).expect(name);
                assert_eq!(c.file, std::path::Path::new(files[0].0), "{name}");
                assert_eq!(c.other, std::path::Path::new(files[1].0), "{name}");
                assert!(out.vendored_contest(purl, UUID_A).is_none(), "{name}");
            }
            assert!(out.resolves_package(purl), "{name}");
            assert!(!out.resolves_package("pkg:npm/unrelated@1.0.0"), "{name}");

            // Without the contesting lock the same wiring is a ref.
            let alone = Project::new();
            alone.write(files[0].0, &files[0].1);
            assert_eq!(alone.discover().await.refs.len(), 1, "{name} alone");
        }
    }

    /// REGRESSION (#1086): the root `requirements.txt` and its in-root `-r`
    /// includes are ONE install tree (`pip install -r requirements.txt`
    /// reads them as one requirement set, where a direct reference beats a
    /// compatible `==` pin of the same version). A duplicate exact pin in an
    /// include therefore never contests a wiring elsewhere in the same tree,
    /// whichever file carries the wiring and wherever the `-r` line sits. A
    /// lock outside the tree (`uv.lock`) still contests it.
    #[tokio::test]
    async fn a_requirements_include_tree_is_one_lock_in_the_contest() {
        const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let wheel = "vexdemo-1.2.3-py3-none-any.whl";
        let pypi_url = hosted_url("pypi", "vexdemo", "1.2.3", UUID_A, wheel);
        let hosted = format!("vexdemo @ {pypi_url} --hash=sha256:{SHA}\n");
        let vendored = format!("./.socket/vendor/pypi/{UUID_B}/{wheel} --hash=sha256:{SHA}\n");
        let pin = "vexdemo==1.2.3\n".to_string();
        type Files = Vec<(&'static str, String)>;
        let cases: Vec<(&str, Files, &str, WiringMode, &str)> = vec![
            (
                "hosted root, include first",
                vec![
                    ("requirements.txt", format!("-r dev.txt\n{hosted}")),
                    ("dev.txt", pin.clone()),
                ],
                UUID_A,
                WiringMode::Hosted,
                "requirements.txt",
            ),
            (
                "hosted root, include last",
                vec![
                    ("requirements.txt", format!("{hosted}-r dev.txt\n")),
                    ("dev.txt", pin.clone()),
                ],
                UUID_A,
                WiringMode::Hosted,
                "requirements.txt",
            ),
            (
                "hosted root, pin in a nested include",
                vec![
                    (
                        "requirements.txt",
                        format!("{hosted}--requirement reqs/dev.txt\n"),
                    ),
                    ("reqs/dev.txt", "-r more.txt\n".to_string()),
                    ("reqs/more.txt", pin.clone()),
                ],
                UUID_A,
                WiringMode::Hosted,
                "requirements.txt",
            ),
            (
                "vendored include, pin in the root",
                vec![
                    ("requirements.txt", format!("{pin}-r dev.txt\n")),
                    ("dev.txt", vendored.clone()),
                ],
                UUID_B,
                WiringMode::Vendored,
                "dev.txt",
            ),
        ];
        for (name, files, uuid, mode, wired_in) in cases {
            let p = Project::new();
            for (file, text) in &files {
                p.write(file, text);
            }
            let out = p.discover().await;
            assert_eq!(
                out.refs.len(),
                1,
                "{name}: {:#?} {:#?}",
                out.refs,
                out.diagnostics
            );
            let r = &out.refs[0];
            assert_eq!(
                (r.purl.as_str(), r.uuid.as_str(), r.mode),
                ("pkg:pypi/vexdemo@1.2.3", uuid, mode),
                "{name}"
            );
            assert_eq!(r.source_file, Path::new(wired_in), "{name}");
            assert!(out.contested.is_empty(), "{name}: {:#?}", out.contested);
            assert!(
                !out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE),
                "{name}: {:#?}",
                out.diagnostics
            );
            if mode == WiringMode::Hosted {
                assert_eq!(
                    out.hosted_claim("pkg:pypi/vexdemo@1.2.3", uuid),
                    Some(true),
                    "{name}"
                );
            }

            // A lock OUTSIDE the tree still contests the same wiring, and
            // names itself, not the include.
            p.write(
                "uv.lock",
                format!(
                    "version = 1\nrequires-python = \">=3.8\"\n\n[[package]]\nname = \"vexdemo\"\n\
                     version = \"1.2.3\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
                     wheels = [{{ url = \"https://files.pythonhosted.org/packages/{wheel}\", hash = \"sha256:{SHA}\" }}]\n"
                ),
            );
            let out = p.discover().await;
            assert!(out.refs.is_empty(), "{name} + uv.lock: {:#?}", out.refs);
            assert_eq!(out.contested.len(), 1, "{name} + uv.lock");
            assert_eq!(out.contested[0].other, Path::new("uv.lock"), "{name}");
        }
    }

    /// What does NOT contest: a lock that never mentions the package, a lock
    /// that wires the same patch too, and another version of the package.
    /// A PEP 723 script lock is a lock like any other: one that resolves
    /// the release from the index does contest.
    #[tokio::test]
    async fn only_a_registry_resolution_of_the_same_version_contests() {
        const SRI: &str = "sha512-PATCHEDpatchedPATCHEDpatched0123456789==";
        let npm_url = hosted_url("npm", "foo", "1.0.0", UUID_A, "foo-1.0.0.tgz");
        let package_lock = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/foo": {"version": "1.0.0", "resolved": npm_url, "integrity": SRI},
            }
        })
        .to_string();
        let yarn = |key: &str, version: &str, resolved: &str| {
            format!(
                "# yarn lockfile v1\n\n\n{key}:\n  version \"{version}\"\n  resolved \"{resolved}\"\n  integrity {SRI}\n"
            )
        };
        for (name, yarn_lock) in [
            (
                "unrelated package",
                yarn(
                    "bar@^1.0.0",
                    "1.0.0",
                    "https://registry.yarnpkg.com/bar/-/bar-1.0.0.tgz",
                ),
            ),
            ("same patch", yarn("foo@^1.0.0", "1.0.0", &npm_url)),
            (
                "another version",
                yarn(
                    "foo@^2.0.0",
                    "2.0.0",
                    "https://registry.yarnpkg.com/foo/-/foo-2.0.0.tgz",
                ),
            ),
        ] {
            let p = Project::new();
            p.write("package-lock.json", &package_lock);
            p.write("yarn.lock", &yarn_lock);
            let out = p.discover().await;
            assert!(
                out.refs
                    .iter()
                    .any(|r| r.source_file == Path::new("package-lock.json")),
                "{name}: {:#?} {:#?}",
                out.refs,
                out.diagnostics
            );
            assert!(
                !out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE),
                "{name}: {:#?}",
                out.diagnostics
            );
        }

        let sha = "a".repeat(64);
        let wheel = "vexdemo-1.2.3-py3-none-any.whl";
        let pypi_url = hosted_url("pypi", "vexdemo", "1.2.3", UUID_A, wheel);
        let p = Project::new();
        p.write(
            "requirements.txt",
            format!("vexdemo @ {pypi_url} --hash=sha256:{sha}\n"),
        );
        p.write(
            "tool.py",
            "# /// script\n# dependencies = [\"vexdemo\"]\n# ///\n",
        );
        p.write(
            "tool.py.lock",
            "version = 1\n\n[[package]]\nname = \"vexdemo\"\nversion = \"1.2.3\"\n\
             source = { registry = \"https://pypi.org/simple\" }\n",
        );
        let out = p.discover().await;
        assert_refs(&out, &[]);
        assert_eq!(out.contested.len(), 1, "{out:#?}");
        assert_eq!(out.contested[0].other, Path::new("tool.py.lock"));
        // Another release in the script lock contests nothing.
        p.write(
            "tool.py.lock",
            "version = 1\n\n[[package]]\nname = \"vexdemo\"\nversion = \"2.0.0\"\n\
             source = { registry = \"https://pypi.org/simple\" }\n",
        );
        let out = p.discover().await;
        assert_refs(
            &out,
            &[("pkg:pypi/vexdemo@1.2.3", UUID_A, WiringMode::Hosted)],
        );
    }

    /// The orchestrator runs every extractor; a project with no lockfiles at
    /// all (or only unrelated files) discovers nothing and diagnoses nothing.
    #[tokio::test]
    async fn empty_project_discovers_nothing() {
        let p = Project::new();
        p.write("README.md", "hello");
        let out = p.discover().await;
        assert!(out.refs.is_empty(), "{:?}", out.refs);
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    }
}

#[cfg(test)]
mod member_stray_lock_tests {
    use super::testing::fixture_path;
    use super::*;

    fn copy_dir(src: &Path, dest: &Path) {
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let target = dest.join(path.file_name().unwrap());
            if path.is_dir() {
                std::fs::create_dir_all(&target).unwrap();
                copy_dir(&path, &target);
            } else {
                std::fs::create_dir_all(dest).unwrap();
                std::fs::copy(&path, &target).unwrap();
            }
        }
    }

    /// #1101 (Bun), #1134 (vlt), #1094 (npm): a workspace member's own
    /// hosted-pinned lock is one its package manager never reads (the
    /// member installs from the workspace root's lock), so lock-only VEX
    /// from the member must not attest its pins. The lock is read as
    /// absent, its uuid stays recognized (a ledger claim on it is dead),
    /// and one diagnostic names it. The same lock outside a workspace is
    /// read as usual.
    #[tokio::test]
    async fn a_member_lock_its_manager_ignores_attests_nothing() {
        for (fixture, lock, uuid, root_files) in [
            (
                "redirect/npm/bun/basic/expected",
                "bun.lock",
                "77777777-7777-7777-7777-777777777777",
                &[
                    (
                        "package.json",
                        r#"{"private":true,"workspaces":["packages/*"]}"#,
                    ),
                    ("bun.lockb", "binary"),
                ][..],
            ),
            (
                "redirect/npm/vlt/basic/expected",
                "vlt-lock.json",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                &[
                    ("vlt.json", r#"{"workspaces":"packages/*"}"#),
                    ("vlt-lock.json", "{}"),
                ][..],
            ),
            // #1564: vlt 1.4's `pnpm-workspace.yaml` `packages:` source,
            // shown by the root lock's edge from the member.
            (
                "redirect/npm/vlt/basic/expected",
                "vlt-lock.json",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                &[
                    ("package.json", r#"{"private":true}"#),
                    ("pnpm-workspace.yaml", "packages:\n  - packages/*\n"),
                    (
                        "vlt-lock.json",
                        r#"{"lockfileVersion":1,"options":{},"nodes":{},"edges":{"workspace~packages+a left-pad":"prod 1.3.0 ~npm~left-pad@1.3.0"}}"#,
                    ),
                ][..],
            ),
            // #1584: vlt installs its project root (the nearest ancestor
            // `vlt.json`, else the outermost `package.json`) from a
            // directory no `workspaces` field lists, too.
            (
                "redirect/npm/vlt/basic/expected",
                "vlt-lock.json",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                &[("vlt.json", r#"{"config":{}}"#), ("vlt-lock.json", "{}")][..],
            ),
            (
                "redirect/npm/vlt/basic/expected",
                "vlt-lock.json",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                &[
                    ("package.json", r#"{"private":true}"#),
                    ("vlt-lock.json", "{}"),
                ][..],
            ),
            (
                "redirect/npm/package-lock-v3/basic/expected",
                "package-lock.json",
                "22222222-2222-2222-2222-222222222222",
                &[
                    (
                        "package.json",
                        r#"{"private":true,"workspaces":["packages/*"]}"#,
                    ),
                    ("package-lock.json", "{}"),
                ][..],
            ),
        ] {
            let ws = tempfile::tempdir().unwrap();
            let member = ws.path().join("packages/a");
            copy_dir(&fixture_path(fixture), &member);
            std::fs::write(member.join("package.json"), r#"{"name":"a"}"#).unwrap();

            // Control: not a workspace member yet, so the pin is wiring.
            let out = discover_patched_refs(&member).await;
            assert!(
                out.refs.iter().any(|r| r.uuid == uuid),
                "{fixture}: {:?}",
                out.refs
            );

            for (rel, text) in root_files {
                std::fs::write(ws.path().join(rel), text).unwrap();
            }
            let out = discover_patched_refs(&member).await;
            assert!(
                out.refs.is_empty(),
                "{fixture}: a stray member lock wires nothing: {:?}",
                out.refs
            );
            assert!(
                out.recognized
                    .iter()
                    .any(|r| r.uuid == uuid && r.file == Path::new(lock)),
                "{fixture}: {:?}",
                out.recognized
            );
            let diag = out
                .diagnostics
                .iter()
                .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.file == Path::new(lock))
                .unwrap_or_else(|| panic!("{fixture}: {:?}", out.diagnostics));
            assert!(
                diag.detail.contains("ignores") && diag.detail.contains("not attested"),
                "{fixture}: {}",
                diag.detail
            );
        }
    }

    /// A pnpm workspace member's own lock (while the workspace shares one)
    /// and a yarn 1 workspace member's classic `yarn.lock` are never read
    /// either: real pnpm 10.34.1 / 11.27.0 and yarn 1.22.19 install the
    /// member from the workspace root and leave its own lock untouched. A
    /// hosted pin there attests nothing. Each manager's own exception keeps
    /// the lock: a pnpm workspace with the shared lock off, a pnpm
    /// workspace or yarn `workspaces` that does not list the directory, and
    /// a berry lock (a nested berry project).
    #[tokio::test]
    async fn a_pnpm_or_yarn_classic_member_lock_attests_nothing() {
        const UUID: &str = "22222222-2222-2222-2222-222222222222";
        let wired = |member: &Path| {
            let member = member.to_path_buf();
            async move {
                let out = discover_patched_refs(&member).await;
                let wired = out.refs.iter().any(|r| r.uuid == UUID);
                if !wired {
                    assert!(out.refs.is_empty(), "{:#?}", out.refs);
                    assert!(out.recognized.iter().any(|r| r.uuid == UUID), "{out:#?}");
                    let stray = out.diagnostics.iter().any(|d| {
                        d.code == DIAG_REF_UNATTRIBUTABLE
                            && d.detail.contains("ignores its own")
                            && d.detail.contains("not attested")
                    });
                    assert!(stray, "{:#?}", out.diagnostics);
                }
                wired
            }
        };
        let member_of = |fixture: &str| {
            let ws = tempfile::tempdir().unwrap();
            // The checkout: nothing above it is read.
            std::fs::create_dir_all(ws.path().join(".git")).unwrap();
            let member = ws.path().join("packages/a");
            copy_dir(&fixture_path(fixture), &member);
            if !member.join("package.json").exists() {
                std::fs::write(member.join("package.json"), r#"{"name":"a"}"#).unwrap();
            }
            (ws, member)
        };

        // pnpm.
        let (ws, member) = member_of("redirect/npm/pnpm/basic/expected");
        assert!(wired(&member).await, "control: no workspace");
        let workspace = ws.path().join("pnpm-workspace.yaml");
        std::fs::write(&workspace, "packages:\n  - 'packages/*'\n").unwrap();
        assert!(!wired(&member).await, "a member of a shared-lock workspace");
        std::fs::write(&workspace, "packages:\n  - 'apps/*'\n").unwrap();
        assert!(wired(&member).await, "the workspace does not list it");
        std::fs::write(
            &workspace,
            "packages:\n  - 'packages/*'\nsharedWorkspaceLockfile: false\n",
        )
        .unwrap();
        assert!(
            wired(&member).await,
            "each member installs from its own lock"
        );
        // A root lock that lists member importers is the shared one.
        std::fs::write(
            ws.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/a: {}\n",
        )
        .unwrap();
        assert!(
            !wired(&member).await,
            "a shared root lock, whatever the setting"
        );

        // yarn classic.
        let (ws, member) = member_of("redirect/npm/yarn-classic/basic/expected");
        assert!(wired(&member).await, "control: no workspace");
        let manifest = ws.path().join("package.json");
        std::fs::write(&manifest, r#"{"private":true,"workspaces":["packages/*"]}"#).unwrap();
        assert!(!wired(&member).await, "a yarn 1 workspace member");
        std::fs::write(
            &manifest,
            r#"{"private":true,"workspaces":{"packages":["packages/*"]}}"#,
        )
        .unwrap();
        assert!(!wired(&member).await, "the object spelling of workspaces");
        std::fs::write(&manifest, r#"{"private":true,"workspaces":["apps/*"]}"#).unwrap();
        assert!(wired(&member).await, "the workspace does not list it");

        // yarn berry treats a nested lock as a project of its own.
        let (ws, member) = member_of("redirect/npm/yarn-berry/basic/expected");
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let out = discover_patched_refs(&member).await;
        assert!(!out.refs.is_empty(), "{out:#?}");
    }
}
