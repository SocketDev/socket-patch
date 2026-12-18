//! `pnpm-lock.yaml` in every generation (pnpm <= 2's `shrinkwrap.yaml`,
//! lockfile 5.x block resolutions, 5.4 / 6.0 / 9.0 flow resolutions,
//! and the 13.0 JSON project document) and
//! Rush's nested pnpm locks: the ONE model of the format.
//!
//! [`PnpmLock`] parses a lock text once and answers every question the
//! modes ask of it:
//!
//! * [`PnpmLock::entries`] — the registry inventory (`scan` / `get`
//!   lockfile supplements, `vendor`'s pristine fetch);
//! * [`PnpmLock::resolves`] — whether the lock resolves a `name@version`
//!   at all (`get`'s installed-version narrowing under pnpm PnP);
//! * [`PnpmLock::wired_refs`] — every entry whose resolution names a
//!   tarball, the raw material lockfile discovery (`vex::discover::npm`)
//!   classifies as hosted / vendored refs, and [`PnpmLock::wired_integrity`]
//!   repair's trust anchor for a vendored artifact;
//! * [`vendored_npm_uuids`] — the vendored artifacts a lock still consumes
//!   (both vendored backends' revert guards and ledger liveness);
//! * [`plan_hosted`] — the hosted planner (the redirect rewriter's pnpm
//!   leg: resolution splices over the whole lock set);
//! * the vendored planners (`vendor::pnpm_lock` for lockfileVersions 9.0 and 13.0,
//!   `vendor::pnpm_lock_legacy` for 5.4 / 6.0)
//!   route on [`sniff_lock_grammar`];
//!
//! Everything here is pure (text in, answers out); the callers own the
//! reads.

pub(crate) mod cargo;
pub(crate) mod grammar;
pub(crate) mod hosted;
pub(crate) mod lines;
pub(crate) mod modules_yaml;
pub(crate) mod named_registries;
pub(crate) mod plan;
pub(crate) mod registry_alias;
pub(crate) mod v13;
mod version;
pub(crate) mod workspace;

pub(crate) use version::{
    governing_override_sources, override_applies, range_admits, registry_route_settings,
    RegistryRouteSettings,
};
pub use version::{
    matches_file_id_build_keys, pinned_override_sources, registry_route_pins,
    root_only_workspace_breaks_add, routed_build_keys, OverrideSource, RegistryRoutePins,
    RoutedBuildKeys, REGISTRY_ROUTE_FLOOR,
};

pub use grammar::PnpmDocument;
pub(crate) use grammar::{
    entry_bundled, entry_field, is_pnpm_lock_text, Bundled, Entry, Resolution,
};
pub(crate) use hosted::plan_hosted;

use std::collections::HashSet;

use crate::constants::npm_family::PNPM_LOCK;
use crate::formats::text::strip_bom;
use crate::utils::digest::is_sri_pin;
use crate::vendor::lock_inventory::{http_url, LockIntegrity, LockfileEntry};
use crate::vendor::path::parse_vendor_path;

// ── entry model ──

/// One `packages:` entry of a pnpm lock, read with the entry grammar
/// ([`grammar::entries`] / [`grammar::resolution`]: two-space keys, a flat
/// flow or block `resolution:` map, CRLF included).
pub(crate) struct PnpmPackage<'a> {
    /// The packages key, trimmed and unquoted.
    pub(crate) key: &'a str,
    pub(crate) entry: Entry<'a>,
    /// The entry's `resolution:` map; `None` when it has none or the
    /// grammar refuses it (duplicate keys, nested values, aliases).
    pub(crate) resolution: Option<Resolution<'a>>,
    /// The lock document the entry is in ([`grammar::documents`]): the
    /// project lock or pnpm 11+'s env lockfile, each its own install tree.
    pub(crate) document: PnpmDocument,
}

impl<'a> PnpmPackage<'a> {
    /// The unquoted tokens of the entry's raw `resolution:` text
    /// ([`grammar::resolution_raw_lines`] split on whitespace and flow
    /// punctuation) — what a reader inspects when the grammar refused the
    /// map (`resolution` is `None`) and it must still tell a Socket-shaped
    /// value from anything else.
    pub(crate) fn resolution_tokens(&self) -> Vec<&'a str> {
        grammar::resolution_raw_lines(&self.entry)
            .into_iter()
            .flat_map(|text| {
                text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '{' | '}' | '[' | ']'))
            })
            .map(|token| grammar::unquote(token.trim()))
            .filter(|token| !token.is_empty())
            .collect()
    }

    /// The fields of the entry's `resolution:` map when a formatter put the
    /// map on the lines under its key ([`grammar::reflowed_resolution`]):
    /// `resolution` is `None` for such an entry. For a reader that only
    /// asks what the entry installs, never for one that splices the map.
    pub(crate) fn reflowed_resolution(&self) -> Option<Vec<(&'a str, &'a str)>> {
        grammar::reflowed_resolution(&self.entry)
    }
}

/// Every `packages:` entry of a pnpm lock text, in lock order, each tagged
/// with its document — the ONE entry walk every reader shares (through
/// [`PnpmLock::packages`]). Every entry is returned (registry, rekeyed
/// vendored, hosted, directory, git); each consumer applies its own key
/// and resolution rules.
fn pnpm_packages(text: &str, resolve: Resolve) -> Vec<PnpmPackage<'_>> {
    let documents = match resolve {
        Resolve::Yes => grammar::documents(text),
        Resolve::No => Vec::new(),
    };
    grammar::entries(text)
        .into_iter()
        .map(|entry| {
            // Tag by the KEY line: an entry with an empty body (its key the
            // last line of a document) has its body offset on the next
            // document's `---` line, or at the end of the text.
            let key_at = entry.key.as_ptr() as usize - text.as_ptr() as usize;
            PnpmPackage {
                key: grammar::unquote(entry.key.trim()),
                resolution: match resolve {
                    Resolve::Yes => grammar::resolution(&entry),
                    Resolve::No => None,
                },
                document: documents
                    .iter()
                    .find(|(span, _)| span.contains(&key_at))
                    .map_or(PnpmDocument::Project, |(_, kind)| *kind),
                entry,
            }
        })
        .collect()
}

/// Whether [`pnpm_packages`] parses each entry's `resolution:` map.
#[derive(Clone, Copy)]
enum Resolve {
    Yes,
    /// Keys and bodies only, every entry tagged `Project`: the store
    /// crawler's hot path ([`InstalledPackages::from_lock_text`]) reads
    /// neither a resolution nor a document.
    No,
}

/// The `(integrity, tarball)` of one recorded `packages:` block — a
/// vendored planner's wiring fragment (its key line and body, as
/// recorded), each unquoted; `None` unless the fragment is exactly one
/// entry with a flat resolution.
pub(crate) fn fragment_resolution(block: &[String]) -> Option<(Option<String>, Option<String>)> {
    let text = format!("packages:\n{}\n", block.join("\n"));
    let packages = pnpm_packages(&text, Resolve::Yes);
    let [package] = packages.as_slice() else {
        return None;
    };
    let resolution = package.resolution.as_ref()?;
    Some((
        resolution.integrity().map(str::to_string),
        resolution.tarball().map(str::to_string),
    ))
}

/// Whether a `packages:` block's `resolution:` map is exactly this
/// `integrity` and this `tarball`, in that order, put on the lines under
/// its key by a formatter ([`PnpmPackage::reflowed_resolution`]): the
/// one-line map a vendored backend writes, re-flowed. A map with any other
/// field is not that map.
pub(crate) fn fragment_is_reflowed(block: &[String], integrity: &str, tarball: &str) -> bool {
    let text = format!("packages:\n{}\n", block.join("\n"));
    let packages = pnpm_packages(&text, Resolve::Yes);
    let [package] = packages.as_slice() else {
        return false;
    };
    package.reflowed_resolution().as_deref()
        == Some(&[("integrity", integrity), ("tarball", tarball)][..])
}

/// How a pnpm packages key names its package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PnpmKey<'a> {
    /// A registry key in any lock generation ([`pnpm_registry_key`]).
    Registry { name: &'a str, version: &'a str },
    /// v9 and v13's rekeyed vendored entry `name@file:<rel>` (`vendor::pnpm_lock`);
    /// `path` is the raw `file:<rel>` spec, peer suffix stripped.
    V9File { name: &'a str, path: &'a str },
    /// v5.4 / v6.0's rekeyed vendored entry, the bare `file:<rel>` key
    /// (`vendor::pnpm_lock_legacy`); the name is on the entry's `name:`
    /// line.
    LegacyFile { path: &'a str },
    /// Anything else (url, git, `link:`, v5 non-default-registry keys).
    Other,
}

/// Classify a packages key, in this order: a legacy `file:` key, a v9
/// `name@file:` key (the `@` after a scope's leading one), a registry key,
/// else [`PnpmKey::Other`]. The `file:` paths are returned raw — the CALLER
/// anchors them (lockfile discovery with its root-anchored `vendor_ref`,
/// the writers with `parse_vendor_path`).
pub(crate) fn classify_pnpm_key(key: &str) -> PnpmKey<'_> {
    let base = strip_pnpm_peer_suffix(key);
    if base.starts_with("file:") {
        PnpmKey::LegacyFile { path: base }
    } else if let Some(at) = base.get(1..).and_then(|rest| rest.find("@file:")) {
        PnpmKey::V9File {
            name: &base[..at + 1],
            path: &base[at + 2..],
        }
    } else {
        match pnpm_registry_key(base) {
            Some((name, version)) => PnpmKey::Registry { name, version },
            None => PnpmKey::Other,
        }
    }
}

/// The uuid of the `.socket/vendor/npm/<uuid>/` artifact a rekeyed
/// vendored key (v9 `name@file:<rel>` or legacy bare `file:<rel>`, in a
/// `packages:` or `snapshots:` section) resolves to.
pub(crate) fn vendored_npm_uuid(key: &str) -> Option<String> {
    let path = match classify_pnpm_key(key) {
        PnpmKey::V9File { path, .. } | PnpmKey::LegacyFile { path } => path,
        PnpmKey::Registry { .. } | PnpmKey::Other => return None,
    };
    parse_vendor_path(path)
        .filter(|parts| parts.eco == "npm")
        .map(|parts| parts.uuid)
}

/// A pnpm packages key without its v6+ peer suffix (`(peer@1.0.0)…`).
pub(crate) fn strip_pnpm_peer_suffix(key: &str) -> &str {
    key.find('(').map_or(key, |p| key[..p].trim_end())
}

/// Whether a pnpm packages or snapshots key records a patch of the package
/// it names. pnpm 8+ writes that as a group of the key's own:
/// `a@1.0.0(patch_hash=…)`. A dependent repeats a patched peer's whole key
/// inside its peer group (`b@2.0.0(a@1.0.0(patch_hash=…))`), which says
/// nothing about `b`: only a group at the first level counts. A pnpm 7 key
/// has no groups and carries the hash on its version (`/a/1.0.0_…`).
pub(crate) fn pnpm_key_has_own_patch(key: &str) -> bool {
    const HASH: &str = "patch_hash=";
    if !key.contains('(') {
        return key.contains(HASH);
    }
    let mut depth = 0usize;
    for (at, c) in key.char_indices() {
        match c {
            '(' => {
                if depth == 0 && key[at + 1..].starts_with(HASH) {
                    return true;
                }
                depth += 1;
            }
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// `(name, version)` of a REGISTRY-form pnpm packages key, in every lock
/// generation's grammar — v9 `name@version` (or `name@<alias>:version` for
/// a release routed through one of hosted mode's named registries), v6
/// (pnpm 8) the same behind a leading `/`, v5.4 (pnpm 7) and shrinkwrap
/// `/name/version`; names may be scoped in all of them. Peer suffixes are stripped: v6/v9 append
/// `(peer@1.2.3)…` after the version, v5 appends `_peer@x` / `_<hash>` to
/// the version itself. `None` for anything that is not a plain registry
/// version (digit-first): `file:` / `link:` / url / git keys and v5
/// non-default-registry keys. The ONE key rule every reader shares, so all
/// of them read a key as the same package.
pub(crate) fn pnpm_registry_key(key: &str) -> Option<(&str, &str)> {
    let base = strip_pnpm_peer_suffix(key);
    let (base, legacy) = match base.strip_prefix('/') {
        Some(stripped) => (stripped, true),
        None => (base, false),
    };
    let (name, version) = split_pnpm_key(base, legacy)?;
    // A release hosted mode routes through the patch server's named
    // registry is keyed `name@socket:version` ([`registry_alias`]).
    let version = named_registries::strip_alias(version);
    let version = version.split('_').next().unwrap_or(version);
    version
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        .then_some((name, version))
}

/// Split a peer-paren-stripped, slash-stripped pnpm packages key into
/// `(name, version)`; `None` is skipped by the caller, never guessed.
/// `legacy` marks a key that carried the v5/v6 leading `/` — only those may
/// use the v5 `name/version` grammar. What tells v5 `/@scope/name/1.2.3`
/// apart from v6 `/@scope/name@1.2.3` is the segment after the last `/`:
/// a v5 version (its `_peer`/`_hash` suffix dropped) starts with a digit
/// and never contains `@`, while a v6 scoped key's trailing segment is
/// `name@version`. v5 non-default-registry keys (`example.com/name/1.2.3`)
/// carry no leading `/` and fall through to the `@` split, where they are
/// dropped fail-closed downstream.
fn split_pnpm_key(base: &str, legacy: bool) -> Option<(&str, &str)> {
    if legacy {
        if let Some((name, rest)) = base.rsplit_once('/') {
            let version = rest.split('_').next().unwrap_or(rest);
            if !name.is_empty()
                && version.chars().next().is_some_and(|c| c.is_ascii_digit())
                && !version.contains('@')
            {
                return Some((name, version));
            }
        }
    }
    let at = base.rfind('@').filter(|&p| p > 0)?;
    Some((&base[..at], &base[at + 1..]))
}

// ── lock version ──

/// Which vendorable pnpm lock grammar a `pnpm-lock.yaml` head declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnpmLockGrammar {
    /// pnpm 13's JSON project document, optionally after a v9 boot document.
    V13,
    /// `lockfileVersion: '9.0'` — the `vendor::pnpm_lock` backend.
    V9,
    /// `lockfileVersion: 5.4` (pnpm 7, bare float spelling).
    V54,
    /// `lockfileVersion: '6.0'` (pnpm 8).
    V60,
}

impl PnpmLockGrammar {
    /// Human name for diagnostics (`pnpm 7 (lockfileVersion 5.4)`).
    pub fn describe(self) -> &'static str {
        match self {
            PnpmLockGrammar::V13 => "pnpm lockfileVersion 13.0",
            PnpmLockGrammar::V9 => "pnpm >= 9 (lockfileVersion 9.0)",
            PnpmLockGrammar::V54 => "pnpm 7 (lockfileVersion 5.4)",
            PnpmLockGrammar::V60 => "pnpm 8 (lockfileVersion 6.0)",
        }
    }
}

/// The `lockfileVersion:` a lock head (its first five lines) declares,
/// unquoted. A leading BOM is encoding, not key text (#903).
fn head_lock_version(text: &str) -> Option<String> {
    if let Some(doc) = json_project(text) {
        return v13::version(doc).map(str::to_string);
    }
    strip_bom(text)
        .lines()
        .take(5)
        .find_map(|line| line.strip_prefix("lockfileVersion:"))
        .map(|rest| rest.trim().trim_matches(['\'', '"']).to_string())
}

/// The last document determines the project's grammar. A pnpm 13
/// packageManager pin still writes a v9 boot document first.
fn json_project(text: &str) -> Option<&str> {
    if !v13::may_have_json(text) {
        return None;
    }
    grammar::project_documents(text)
        .into_iter()
        .next_back()
        .filter(|doc| v13::is_json(doc))
}

/// The tar target predates the switch to JSON. pnpm 12 can record it
/// in a v9 project, independently of any bootstrap document before it.
/// Return the project alone so archive requests never include boot pins.
pub(crate) fn tar_project(text: &str) -> Result<Option<&str>, String> {
    if let Some(project) = v13::checked_project(text)? {
        return Ok(v13::tar_integrity(project)?.then_some(project));
    }
    if !text.contains("integrityTarget") {
        return Ok(None);
    }
    let projects = grammar::project_documents(text);
    let [project] = projects.as_slice() else {
        return Err("has an ambiguous set of project documents".into());
    };
    Ok(yaml_tar_integrity(project.lines())?.then_some(*project))
}

/// Only direct children of the lock's settings map select a digest.
pub(crate) fn yaml_tar_integrity<'a>(lines: impl Iterator<Item = &'a str>) -> Result<bool, String> {
    // Parse only the small settings mapping. Quoted keys, comments, flow
    // maps and indentation are all legal, even for the same lock version.
    let mut block = String::new();
    let mut inside = false;
    for line in lines {
        if !line.starts_with([' ', '\t', '#']) && !line.is_empty() {
            inside = workspace::top_level_key(line).is_some_and(|(key, _)| key == "settings");
            if inside && !block.is_empty() {
                return Err("has duplicate settings mappings".into());
            }
        }
        if inside {
            block.push_str(line);
            block.push('\n');
        }
    }
    if block.is_empty() {
        return Ok(false);
    }
    let settings = serde_saphyr::from_str::<serde_json::Value>(&block)
        .map_err(|_| "has invalid or duplicate lockfile settings")?;
    match settings["settings"].get("integrityTarget") {
        None => Ok(false),
        Some(t) if t == "tar" => Ok(true),
        Some(t) if t == "resource" => Ok(false),
        _ => Err("has an unknown lockfile.integrityTarget".into()),
    }
}

/// The full vendor allowlist sniff (5.4 / 6.0 / 9.0 / 13.0) the flavor router
/// uses; anything else refuses with a version-aware remedy: pre-allowlist
/// versions (pnpm <= 6's 5.x line) are fixed by upgrading pnpm, but a
/// FUTURE version means the user's pnpm already outgrew this build —
/// looping them back to "re-lock with pnpm >= 9" would hand them the lock
/// they have.
pub fn sniff_lock_grammar(text: &str) -> Result<PnpmLockGrammar, String> {
    let version = head_lock_version(text);
    match version.as_deref() {
        Some("13.0") if json_project(text).is_some() => Ok(PnpmLockGrammar::V13),
        Some("9.0") if !v13::may_have_json(text) => Ok(PnpmLockGrammar::V9),
        Some("5.4") if !v13::may_have_json(text) => Ok(PnpmLockGrammar::V54),
        Some("6.0") if !v13::may_have_json(text) => Ok(PnpmLockGrammar::V60),
        v => {
            // An old (or missing) version is fixed by upgrading pnpm; a newer or
            // unreadable one means pnpm outgrew this build.
            let major = v.map(|v| v.split('.').next().and_then(|m| m.parse::<u32>().ok()));
            let old = matches!(major, None | Some(Some(..9)));
            let v = v.map_or("no lockfileVersion in its head".into(), |v| {
                format!("lockfileVersion {v}")
            });
            Err(match old {
                false => format!(
                    "{PNPM_LOCK} has {v}; this socket-patch build supports \
                     lockfileVersions 5.4, 6.0, 9.0 and 13.0 — re-lock with a pnpm release that \
                     emits one of them, or update socket-patch"
                ),
                true => format!(
                    "{PNPM_LOCK} has {v}; supported versions are 5.4 (pnpm 7), 6.0 \
                     (pnpm 8), 9.0 and 13.0 — re-lock with pnpm >= 9"
                ),
            })
        }
    }
}

/// The `(major, minor)` of every `lockfileVersion:` line of a lock (the
/// first one decides), unquoted; a missing minor reads as 0. A leading BOM
/// is encoding, not key text (#903).
fn lock_versions(text: &str) -> impl Iterator<Item = (Option<u32>, u32)> + '_ {
    strip_bom(text).lines().filter_map(|line| {
        let rest = line.strip_prefix("lockfileVersion:")?;
        let value = rest.trim().trim_matches(|c| c == '\'' || c == '"');
        let mut parts = value.split('.');
        let major = parts.next().and_then(|m| m.parse::<u32>().ok());
        let minor = parts
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(0);
        Some((major, minor))
    })
}

/// `lockfileVersion` major of the project. The JSON project in v13
/// takes precedence over any v9 boot document. pnpm 9-12 default to
/// `lockfileVersion: '9.0'` (first line; pnpm >= 11 with config
/// dependencies or a `packageManager` pin writes two documents, each with
/// its own version line after a `---`); pnpm 8 emits `'6.0'`, pnpm 7 an
/// unquoted `5.4`. `None` when no parseable version line exists —
/// the hosted trust-config gate treats that as "not trust-policy era" and
/// stays hands-off (fail closed: never write config for a lock it can't
/// read).
pub fn lock_version_major(text: &str) -> Option<u32> {
    if let Some(doc) = json_project(text) {
        return v13::version(doc)?.split('.').next()?.parse().ok();
    }
    lock_versions(text).find_map(|(major, _)| major)
}

/// Whether a pnpm lock may belong to pnpm 1–4, which spell the store flag
/// `--store` (pnpm 1–3 can silently ignore `--store-dir`; early pnpm 4
/// rejects it): a `shrinkwrapVersion` lock (pnpm 1–2) or lockfileVersion
/// 5.0–5.2 (pnpm 3–5). Later locks never get the `--store` note.
pub fn may_need_store_flag(text: &str) -> bool {
    is_shrinkwrap_lock(text)
        || lock_versions(text).any(|(major, minor)| major == Some(5) && minor <= 2)
}

/// Whether a pnpm lock is a pnpm 1–2 `shrinkwrapVersion:` lock (a leading
/// BOM skipped).
pub fn is_shrinkwrap_lock(text: &str) -> bool {
    strip_bom(text)
        .lines()
        .any(|line| line.starts_with("shrinkwrapVersion:"))
}

// ── the model ──

/// One pnpm lock, parsed once (see the module docs).
///
/// Every document is read. pnpm 11+ writes its env lockfile
/// (`configDependencies`, `packageManagerDependencies`) as a first
/// document; its entries are installed too (into pnpm's config store, not
/// `node_modules`), so they are part of the lock, tagged
/// [`PnpmDocument::Env`]: a reader that keeps install trees apart
/// (lockfile discovery's contests) reads the env document as a tree of its
/// own ([`PnpmPackage::document`]).
pub struct PnpmLock<'t> {
    text: &'t str,
    /// Every document's entries, with offsets into `text`.
    packages: Vec<PnpmPackage<'t>>,
}

/// One `packages:` entry whose resolution names a tarball — a candidate
/// hosted or vendored ref ([`PnpmLock::wired_refs`]).
pub(crate) struct PnpmTarballRef<'p> {
    pub(crate) tarball: &'p str,
    /// The resolution's `integrity`, unfiltered (a caller that needs an SRI
    /// pin checks it with `is_sri_pin`).
    pub(crate) integrity: Option<&'p str>,
}

impl<'t> PnpmLock<'t> {
    /// Parse a lock text (any content: a non-pnpm text has no entries).
    pub fn parse(text: &'t str) -> Self {
        PnpmLock {
            text,
            packages: pnpm_packages(text, Resolve::Yes),
        }
    }

    /// [`PnpmLock::parse`] without the resolution maps (every
    /// [`PnpmPackage::resolution`] is `None`) or document tags (every
    /// entry is [`PnpmDocument::Project`]), for a reader of keys and entry
    /// fields only: its document queries mean nothing.
    pub(crate) fn parse_keys(text: &'t str) -> Self {
        PnpmLock {
            text,
            packages: pnpm_packages(text, Resolve::No),
        }
    }

    pub fn text(&self) -> &'t str {
        self.text
    }

    /// Whether the text is a pnpm lock at all ([`is_pnpm_lock_text`]).
    pub fn is_pnpm_lock(&self) -> bool {
        is_pnpm_lock_text(self.text)
    }

    pub(crate) fn tar_integrity(&self) -> bool {
        self.text.contains("integrityTarget") && matches!(tar_project(self.text), Ok(Some(_)))
    }

    /// Every `packages:` entry of every document, in lock order, each
    /// tagged with its [`PnpmDocument`].
    pub(crate) fn packages(&self) -> &[PnpmPackage<'t>] {
        &self.packages
    }

    /// The entries of one document kind, in lock order.
    pub(crate) fn packages_of(
        &self,
        document: PnpmDocument,
    ) -> impl Iterator<Item = &PnpmPackage<'t>> {
        self.packages.iter().filter(move |p| p.document == document)
    }

    /// The document kinds the lock has entries in, project first.
    pub(crate) fn documents(&self) -> Vec<PnpmDocument> {
        let mut kinds: Vec<PnpmDocument> = self.packages.iter().map(|p| p.document).collect();
        kinds.sort();
        kinds.dedup();
        kinds
    }

    fn has_packages_section(&self) -> bool {
        if let Some(doc) = json_project(self.text) {
            return !self.packages.is_empty() || v13::has_packages(doc);
        }
        self.text
            .lines()
            .any(|l| l.trim_end_matches('\r') == "packages:")
    }

    /// The registry inventory: one entry per plain-registry packages key
    /// (every key generation, [`pnpm_registry_key`]) of every document,
    /// flow and block resolutions, CRLF included. A resolution the grammar
    /// refuses leaves the entry listed without a verifier; our own vendored
    /// tarballs are not registry dependencies and are dropped. `None` when
    /// the lock has no `packages:` section.
    pub fn entries(&self) -> Option<Vec<LockfileEntry>> {
        if !self.has_packages_section() {
            return None;
        }
        let tar = tar_project(self.text).ok()?.is_some();
        let mut out = Vec::new();
        for package in &self.packages {
            // Only plain registry versions: `file:`/`link:`/`https:`/git
            // specs are not registry-resolvable.
            let Some((name, version)) = pnpm_registry_key(package.key) else {
                continue;
            };
            let resolution = package.resolution.as_ref();
            let integrity = resolution
                .and_then(|r| r.integrity())
                .map(|i| {
                    if tar && package.document == PnpmDocument::Project {
                        LockIntegrity::TarSri(i.to_string())
                    } else {
                        LockIntegrity::Sri(i.to_string())
                    }
                })
                .unwrap_or(LockIntegrity::None);
            let tarball = resolution.and_then(|r| r.tarball());
            if tarball
                .is_some_and(|t| crate::vendor::path::recognize_vendor_path_anywhere(t).is_some())
            {
                continue;
            }
            let mut entry =
                LockfileEntry::npm(name, version, tarball.and_then(http_url), integrity);
            entry.pnpm_env = package.document == PnpmDocument::Env;
            out.push(entry);
        }
        Some(out)
    }

    /// Whether some packages key resolves exactly `name@version` (any peer
    /// suffix, any key generation).
    pub fn resolves(&self, name: &str, version: &str) -> bool {
        self.packages
            .iter()
            .any(|p| pnpm_registry_key(p.key) == Some((name, version)))
    }

    /// The `(key, value)` entries of the project documents' `overrides:`
    /// sections: the overrides the lock was resolved with, which pnpm
    /// compares with the ones its settings declare before it installs the
    /// lock. The env lockfile document resolves pnpm's own dependencies and
    /// is not read. Empty for a lock that records none.
    pub(crate) fn overrides(&self) -> Vec<(String, String)> {
        grammar::documents(self.text)
            .into_iter()
            .filter(|(_, kind)| *kind == PnpmDocument::Project)
            .flat_map(|(span, _)| {
                let doc = &self.text[span];
                if v13::is_json(doc) {
                    v13::overrides(doc)
                } else {
                    crate::vendor::pnpm_lock::override_section_entries(doc)
                }
            })
            .collect()
    }

    /// Every packages entry whose flat resolution names a `tarball:`, in
    /// lock order.
    pub(crate) fn wired_refs(&self) -> impl Iterator<Item = PnpmTarballRef<'_>> {
        self.packages.iter().filter_map(|package| {
            let resolution = package.resolution.as_ref()?;
            Some(PnpmTarballRef {
                tarball: resolution.tarball()?,
                integrity: resolution.integrity(),
            })
        })
    }

    /// The SRI pin the lock records for the vendored artifact at
    /// `artifact_rel` (forward-slashed, no `./`): the `integrity` of the
    /// first entry whose tarball is `file:<rel>` and carries an SRI pin.
    pub fn wired_integrity(&self, artifact_rel: &str) -> Option<String> {
        self.wired_refs()
            .filter(|r| {
                let path = r.tarball.strip_prefix("file:").unwrap_or(r.tarball);
                path.trim_start_matches("./") == artifact_rel
            })
            .find_map(|r| r.integrity.filter(|sri| is_sri_pin(sri)))
            .map(str::to_string)
    }
}

/// The packages a pnpm "current lockfile" — the `lock.yaml` pnpm writes in
/// its virtual store (`node_modules/.pnpm/lock.yaml`) after every install —
/// says are installed, by `(name, version)`. pnpm 7–12 keep a removed or
/// upgraded-away package's store entry on disk for a while (#1197); the
/// current lockfile is the record of which entries the install still uses.
#[derive(Debug, Default)]
pub(crate) struct InstalledPackages {
    versions: HashSet<(String, String)>,
    /// Names of entries whose version the lock does not state: every
    /// version of these counts as installed.
    any_version: HashSet<String>,
}

impl InstalledPackages {
    /// Read a current lockfile in any lock generation (v5.4 `/name/1.0.0`,
    /// v6 `/name@1.0.0`, v9 `name@1.0.0` keys; a non-registry entry by its
    /// `name:` / `version:` fields, the last of each winning, or a v9 key's
    /// name), through [`PnpmLock`]'s entry walk. `None` when the text is not
    /// a pnpm lock, or holds an entry whose package cannot be named — the
    /// caller must then keep every store entry.
    ///
    /// Every document counts. pnpm writes the current lockfile as the
    /// project lock alone (the env lockfile lives only in `pnpm-lock.yaml`,
    /// and config dependencies install into `node_modules/.pnpm-config`, not
    /// the virtual store), so a second document is not expected here; if
    /// one appears, its entries keep their store entries too, the side that
    /// never hides an installed package.
    pub(crate) fn from_lock_text(text: &str) -> Option<Self> {
        if !grammar::is_pnpm_lock_text(text) {
            return None;
        }
        // Keys and `name:` / `version:` lines only: the scan reads this on
        // every run, for every package of the install.
        let lock = PnpmLock::parse_keys(text);
        let mut out = Self::default();
        for package in lock.packages() {
            if package.entry.body.starts_with('{') {
                out.insert_entry(
                    package.key,
                    entry_field(&package.entry, "name"),
                    entry_field(&package.entry, "version"),
                )?;
                continue;
            }
            let (mut name, mut version) = (None, None);
            for line in package.entry.body.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if let Some((field, _, value)) = lines::parse_key_line(line, 4) {
                    let value = Some(grammar::unquote(value.trim())).filter(|v| !v.is_empty());
                    match field {
                        "name" => name = value,
                        "version" => version = value,
                        _ => {}
                    }
                }
            }
            out.insert_entry(package.key, name, version)?;
        }
        // A lock listing no package at all says nothing about the store.
        (!lock.packages().is_empty()).then_some(out)
    }

    /// Record one `packages:` entry; `None` when its package cannot be
    /// named.
    fn insert_entry(
        &mut self,
        key: &str,
        field_name: Option<&str>,
        field_version: Option<&str>,
    ) -> Option<()> {
        let (name, version) = match classify_pnpm_key(key) {
            PnpmKey::Registry { name, version } => (Some(name), Some(version)),
            PnpmKey::V9File { name, .. } => (Some(name), field_version),
            PnpmKey::LegacyFile { .. } => (field_name, field_version),
            // A v9 url / git key still leads with `name@`; a legacy one
            // names its package only in the `name:` field.
            PnpmKey::Other => {
                let base = strip_pnpm_peer_suffix(key);
                let v9_name = (!base.starts_with('/'))
                    .then(|| base.get(1..).and_then(|rest| rest.find('@')))
                    .flatten()
                    .map(|at| &base[..at + 1]);
                (field_name.or(v9_name), field_version)
            }
        };
        let name = name?;
        match version {
            Some(version) => {
                self.versions
                    .insert((name.to_string(), version.to_string()));
            }
            None => {
                self.any_version.insert(name.to_string());
            }
        }
        Some(())
    }

    /// Whether the lock installs `name@version`.
    pub(crate) fn contains(&self, name: &str, version: &str) -> bool {
        self.any_version.contains(name)
            || self
                .versions
                .contains(&(name.to_string(), version.to_string()))
    }
}

/// The uuid of every `packages:` / `snapshots:` block key that resolves
/// into `.socket/vendor/npm/<uuid>/` — the block-key grammar the vendored
/// planners splice with ([`lines::parse_key_line`] at two-space indent),
/// read in one walk with each line's `\r` dropped, so a CRLF lock (a
/// Windows autocrlf checkout) answers like its LF twin. An `overrides:`
/// declaration alone never counts: pnpm keeps it mirrored from
/// package.json even when nothing matches it.
pub(crate) fn vendored_npm_uuids(text: &str) -> HashSet<String> {
    if v13::may_have_json(text) {
        return PnpmLock::parse_keys(text)
            .packages()
            .iter()
            .filter_map(|p| vendored_npm_uuid(p.key))
            .collect();
    }
    let mut out = HashSet::new();
    let mut in_section = false;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // A YAML comment can separate live entries. Ending the scan
        // there could let an unwired revert delete a referenced tarball.
        if !line.is_empty() && !line.starts_with([' ', '#']) {
            in_section = line == "packages:" || line == "snapshots:";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(uuid) =
            lines::parse_key_line(line, 2).and_then(|(key, _, _)| vendored_npm_uuid(key))
        {
            out.insert(uuid);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v9_tar_integrity_is_scoped_to_the_project_settings() {
        let boot = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\npackages:\n  dep@1.0.0:\n    resolution: {integrity: sha512-BOOT}\n---\n";
        let project = "lockfileVersion: '9.0'\nsettings:\n  integrityTarget: 'tar'\npackages:\n  dep@1.0.0:\n    resolution: {integrity: sha512-PROJECT}\n";
        let text = format!("{boot}{project}").replace('\n', "\r\n");
        let lock = PnpmLock::parse(&text);
        let inventory = lock.entries().unwrap();
        assert_eq!(inventory.len(), 2);
        assert_eq!(
            inventory[0].integrity,
            LockIntegrity::Sri("sha512-BOOT".into())
        );
        assert_eq!(
            inventory[1].integrity,
            LockIntegrity::TarSri("sha512-PROJECT".into())
        );
        assert!(lock.tar_integrity());
        for settings in [
            "settings: # targets\n    integrityTarget: tar # uncompressed",
            "'settings':\n   \"integrityTarget\": 'tar'",
            "settings: {integrityTarget: tar}",
        ] {
            let yaml = project.replace("settings:\n  integrityTarget: 'tar'", settings);
            assert!(PnpmLock::parse(&yaml).tar_integrity(), "{yaml}");
        }
        for target in [
            "future",
            "null",
            "resource\n  integrityTarget: tar",
            "tar\nsettings:\n  integrityTarget: resource",
        ] {
            let invalid = project.replace("'tar'", target);
            assert!(tar_project(&invalid).is_err());
            assert!(PnpmLock::parse(&invalid).entries().is_none());
        }
        let nested = project.replace("  integrityTarget:", "  other:\n    integrityTarget:");
        assert!(!PnpmLock::parse(&nested).tar_integrity());
    }

    /// A key is read through a named registry only when the registry has
    /// the name hosted mode gives one today, `socket-` and 8 to 32 hex
    /// digits: such a name is taken for hosted mode's on sight. Any other
    /// registry is the project's own, the names an unreleased build used
    /// included (`socket`, `socket-patch`, a number after either, the
    /// whole patch UUID): a release from it is not the npm release of the
    /// same name and version, and no reader takes it for one.
    #[test]
    fn a_key_is_read_through_a_registry_only_under_hosted_modes_own_name() {
        for key in [
            "leaf@socket-58f14d5a:1.0.0",
            "leaf@socket-58f14d5a9122:1.0.0(host@1.0.0)",
            "leaf@socket-58f14d5a9122413a962ff9338960eedf:1.0.0",
        ] {
            assert_eq!(pnpm_registry_key(key), Some(("leaf", "1.0.0")), "{key}");
            assert!(
                grammar::hosted_suffix(key, "leaf", "1.0.0").is_some(),
                "{key}"
            );
        }
        for key in [
            "leaf@socket:1.0.0",
            "leaf@socket-2:1.0.0",
            "leaf@socket-patch:1.0.0",
            "leaf@socket-patch-12:1.0.0",
            "leaf@socket-patch-58f14d5a-9122-413a-962f-f9338960eedf:1.0.0",
            "leaf@corp:1.0.0",
            "leaf@socket-58f14d5:1.0.0",
            "leaf@socket-58F14D5A:1.0.0",
        ] {
            assert_eq!(pnpm_registry_key(key), None, "{key}");
            assert_eq!(grammar::hosted_suffix(key, "leaf", "1.0.0"), None, "{key}");
        }
    }

    /// pnpm 11's env lockfile document for config dependency
    /// `cfg-dep@2.0.0`, up to its packages entry's key line.
    const ENV_DOC_HEAD: &str = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies:\n      cfg-dep:\n        specifier: 2.0.0\n        version: 2.0.0\n\npackages:\n\n  cfg-dep@2.0.0:\n";

    /// #1197: the current lockfile's packages, by name and version, in the
    /// shapes real pnpm 7.33.7 / 8.15.9 / 10–12 write after an upgrade
    /// (`left-pad` 1.3.0 → 1.2.0), plus non-registry entries.
    #[test]
    fn installed_packages_read_every_lock_generation() {
        for (head, keys) in [
            ("5.4", ["/@sindresorhus/is/4.6.0", "/left-pad/1.2.0"]),
            ("6.0", ["/@sindresorhus/is@4.6.0", "/left-pad@1.2.0"]),
            (
                "9.0",
                ["'@sindresorhus/is@4.6.0'", "left-pad@1.2.0(peer@1.0.0)"],
            ),
        ] {
            let text = format!(
                "lockfileVersion: '{head}'\n\npackages:\n\n  {}:\n    resolution: {{integrity: \
                 sha512-a}}\n\n  {}:\n    resolution: {{integrity: sha512-b}}\n",
                keys[0], keys[1]
            );
            let installed = InstalledPackages::from_lock_text(&text).unwrap();
            assert!(installed.contains("@sindresorhus/is", "4.6.0"), "{text}");
            assert!(installed.contains("left-pad", "1.2.0"), "{text}");
            assert!(!installed.contains("left-pad", "1.3.0"), "{text}");
        }
        let text = "lockfileVersion: '9.0'\n\npackages:\n\n  \
                    lp@file:lp.tgz:\n    resolution: {integrity: sha512-a, tarball: file:lp.tgz}\n    \
                    version: 1.0.0\n\n  git-dep@https://codeload.github.com/u/r/tar.gz/abc:\n    \
                    resolution: {tarball: https://codeload.github.com/u/r/tar.gz/abc}\n";
        let installed = InstalledPackages::from_lock_text(text).unwrap();
        assert!(installed.contains("lp", "1.0.0") && !installed.contains("lp", "0.9.0"));
        assert!(
            installed.contains("git-dep", "0.0.1"),
            "no version: any version"
        );
        // A package the lock cannot name, or no lock at all: unknown.
        let unnamed = "lockfileVersion: 5.4\n\npackages:\n\n  \
                       registry.example.com/x/1.0.0:\n    resolution: {integrity: sha512-a}\n";
        assert!(InstalledPackages::from_lock_text(unnamed).is_none());
        assert!(InstalledPackages::from_lock_text("not: a lock\n").is_none());
        // A lock listing no package says nothing about the store.
        assert!(InstalledPackages::from_lock_text("lockfileVersion: 9\n").is_none());
    }

    const UUID: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn resolves_reads_every_key_generation_boundary_anchored() {
        let lock = |keys: &str| format!("lockfileVersion: '9.0'\n\npackages:\n\n{keys}");
        let yes = [
            (
                "  left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n",
                "left-pad",
                "1.3.0",
            ),
            (
                "  /left-pad@1.3.0:\n    resolution: {}\n",
                "left-pad",
                "1.3.0",
            ),
            (
                "  /left-pad/1.3.0:\n    resolution: {}\n",
                "left-pad",
                "1.3.0",
            ),
            (
                "  'left-pad@1.3.0(react@18.0.0)':\n    dev: false\n",
                "left-pad",
                "1.3.0",
            ),
            (
                "  /left-pad/1.3.0_react@18.0.0:\n    dev: false\n",
                "left-pad",
                "1.3.0",
            ),
            (
                "  '@scope/name@1.0.0':\n    dev: false\n",
                "@scope/name",
                "1.0.0",
            ),
            (
                "  /@scope/name@1.0.0:\n    dev: false\n",
                "@scope/name",
                "1.0.0",
            ),
            (
                "  /@scope/name/1.0.0:\n    dev: false\n",
                "@scope/name",
                "1.0.0",
            ),
        ];
        for (keys, name, version) in yes {
            assert!(
                PnpmLock::parse(&lock(keys)).resolves(name, version),
                "{keys}"
            );
        }
        let no = [
            ("  left-pad@1.3.0-beta.1:\n    dev: false\n", "left-pad", "1.3.0"),
            ("  left-pad@1.3.0:\n    dev: false\n", "pad", "1.3.0"),
            ("  /left-pad/1.3.0:\n    dev: false\n", "pad", "1.3.0"),
            ("  '@scope/name@1.0.0':\n    dev: false\n", "name", "1.0.0"),
            ("  /@scope/name@1.0.0:\n    dev: false\n", "name", "1.0.0"),
            ("  left-pad@1.3.1:\n    dev: false\n", "left-pad", "1.3.0"),
            (
                &format!("  left-pad@file:.socket/vendor/npm/{UUID}/left-pad-1.3.0.tgz:\n    version: 1.3.0\n"),
                "left-pad",
                "1.3.0",
            ),
        ];
        for (keys, name, version) in no {
            assert!(
                !PnpmLock::parse(&lock(keys)).resolves(name, version),
                "{keys}"
            );
        }
        // Keys outside `packages:` (importers, overrides) resolve nothing.
        let importers = "lockfileVersion: '9.0'\n\nimporters:\n\n  left-pad@1.3.0:\n    x: y\n";
        assert!(!PnpmLock::parse(importers).resolves("left-pad", "1.3.0"));
    }

    /// pnpm 11+'s env document is part of the lock (owner decision,
    /// lock-model divergence N4; this reverses #1949's skip): pnpm installs
    /// its config dependencies, and the hosted planner and the v9 vendored
    /// in-use check already read it. `entries()`, `resolves()`, the
    /// vendored uuids and `InstalledPackages` all read both documents and
    /// agree with each other; every entry is tagged with its document, so
    /// discovery keeps the env document a tree of its own.
    #[test]
    fn env_document_is_read_as_its_own_tree() {
        let env = format!(
            "---\n{ENV_DOC_HEAD}    resolution: {{integrity: sha512-c}}\n\n  b@file:.socket/vendor/npm/{UUID}/b-1.0.0.tgz:\n    resolution: {{integrity: sha512-x, tarball: file:.socket/vendor/npm/{UUID}/b-1.0.0.tgz}}\n    version: 1.0.0\n\n"
        );
        let project = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n";
        for text in [
            format!("{env}{project}"),
            format!("\u{feff}{env}{project}"),
            format!("{env}{project}").replace('\n', "\r\n"),
        ] {
            let lock = PnpmLock::parse(&text);
            let names: Vec<_> = lock
                .entries()
                .unwrap()
                .into_iter()
                .map(|e| (e.name, e.version))
                .collect();
            assert_eq!(
                names,
                [
                    ("cfg-dep".to_string(), "2.0.0".to_string()),
                    ("left-pad".to_string(), "1.3.0".to_string())
                ],
                "{text:?}"
            );
            assert!(lock.resolves("left-pad", "1.3.0"));
            assert!(lock.resolves("cfg-dep", "2.0.0"));
            assert!(vendored_npm_uuids(&text).contains(UUID));
            let tagged: Vec<_> = lock
                .packages()
                .iter()
                .map(|p| (p.key, p.document))
                .collect();
            assert_eq!(
                tagged,
                [
                    ("cfg-dep@2.0.0", PnpmDocument::Env),
                    (
                        format!("b@file:.socket/vendor/npm/{UUID}/b-1.0.0.tgz").as_str(),
                        PnpmDocument::Env
                    ),
                    ("left-pad@1.3.0", PnpmDocument::Project),
                ],
                "{text:?}"
            );
            assert_eq!(lock.documents(), [PnpmDocument::Project, PnpmDocument::Env]);
            let installed = InstalledPackages::from_lock_text(&text).unwrap();
            assert!(installed.contains("left-pad", "1.3.0"));
            assert!(installed.contains("cfg-dep", "2.0.0"));
            assert!(installed.contains("b", "1.0.0"));
        }
        // One document: the project, whatever its importers say.
        let lone = env.trim_start_matches("---\n");
        assert!(PnpmLock::parse(lone)
            .packages()
            .iter()
            .all(|p| p.document == PnpmDocument::Project));
        // Offsets still index the whole text.
        let text = format!("{env}{project}");
        let lock = PnpmLock::parse(&text);
        let entry = &lock.packages()[0].entry;
        assert_eq!(
            &text[entry.offset..entry.offset + entry.body.len()],
            entry.body
        );
    }

    /// N4: before, the readers took the text after the LAST `---` as the
    /// project, so a lock with an extra document chose its own "project"
    /// and hid the rest; now every document is read. The env document is
    /// the FIRST one, when its importers say so, as pnpm and the vendored
    /// planners' `split_project_document` read it: an env-shaped LATER
    /// document is a project one, so it cannot opt out of the project
    /// tree's contests.
    #[test]
    fn documents_are_identified_by_position_and_content() {
        let env = &format!("{ENV_DOC_HEAD}    resolution: {{integrity: sha512-c}}\n");
        let project = |dep: &str| {
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      {dep}:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  {dep}@1.0.0:\n    resolution: {{integrity: sha512-x}}\n"
            )
        };
        let kinds = |text: &str| -> Vec<(String, PnpmDocument)> {
            PnpmLock::parse(text)
                .packages()
                .iter()
                .map(|p| (p.key.to_string(), p.document))
                .collect()
        };
        let own = |pairs: &[(&str, PnpmDocument)]| -> Vec<(String, PnpmDocument)> {
            pairs.iter().map(|(k, d)| (k.to_string(), *d)).collect()
        };
        use PnpmDocument::{Env, Project};
        // An env-shaped document after the project is a project one.
        let swapped = format!("---\n{}---\n{env}", project("a"));
        assert_eq!(
            kinds(&swapped),
            own(&[("a@1.0.0", Project), ("cfg-dep@2.0.0", Project)])
        );
        assert!(!PnpmLock::parse(&swapped).documents().contains(&Env));
        // A first document that is not the env document is a project one.
        let two = format!("---\n{}---\n{}", project("a"), project("b"));
        assert_eq!(
            kinds(&two),
            own(&[("a@1.0.0", Project), ("b@1.0.0", Project)])
        );
        // The env document alone, as pnpm writes it for a project with a
        // config dependency and nothing installed yet (#2592): the `---`
        // that closes it tells it, as `split_project_document` reads it.
        let closed = format!("---\n{env}---\n");
        for text in [closed.clone(), closed.replace('\n', "\r\n")] {
            assert_eq!(kinds(&text), own(&[("cfg-dep@2.0.0", Env)]), "{text:?}");
        }
        assert_eq!(
            lines::split_project_document(&closed),
            Ok((closed.as_str(), ""))
        );
        // With no `---` after it, the one document is the project lock.
        for open in [env.to_string(), format!("---\n{env}")] {
            assert_eq!(kinds(&open), own(&[("cfg-dep@2.0.0", Project)]), "{open:?}");
        }
        // A third document is read too, CRLF and a BOM included.
        let three = format!("---\n{env}---\n{}---\n{}", project("a"), project("b"));
        for text in [
            three.clone(),
            three.replace('\n', "\r\n"),
            format!("\u{feff}{three}"),
        ] {
            assert_eq!(
                kinds(&text),
                own(&[
                    ("cfg-dep@2.0.0", Env),
                    ("a@1.0.0", Project),
                    ("b@1.0.0", Project)
                ]),
                "{text:?}"
            );
        }
    }

    /// An entry is tagged by its KEY line: a key
    /// whose body is empty — the last line of the env document, right
    /// before `---` — has its body offset on the separator, in no document.
    #[test]
    fn an_entry_with_an_empty_body_keeps_its_document() {
        let env = format!("---\n{ENV_DOC_HEAD}");
        let project = "---\nlockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n\n  b@1.0.0:";
        let text = format!("{env}{project}");
        for text in [text.clone(), text.replace('\n', "\r\n")] {
            let tagged: Vec<_> = PnpmLock::parse(&text)
                .packages()
                .iter()
                .map(|p| (p.key, p.document))
                .collect();
            assert_eq!(
                tagged,
                [
                    ("cfg-dep@2.0.0", PnpmDocument::Env),
                    ("a@1.0.0", PnpmDocument::Project),
                    ("b@1.0.0", PnpmDocument::Project),
                ],
                "{text:?}"
            );
        }
    }

    #[test]
    fn vendored_npm_uuids_read_v9_and_legacy_keys_and_crlf() {
        let v9 = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  a@file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz:\n    resolution: {{integrity: sha512-x, tarball: file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz}}\n    version: 1.0.0\n"
        );
        let legacy = format!(
            "lockfileVersion: 5.4\n\npackages:\n\n  file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz:\n    resolution: {{integrity: sha512-x, tarball: file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz}}\n    name: a\n    version: 1.0.0\n"
        );
        let snapshot = format!(
            "lockfileVersion: '9.0'\n\nsnapshots:\n\n  a@file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz: {{}}\n"
        );
        for text in [&v9, &legacy, &snapshot] {
            assert!(vendored_npm_uuids(text).contains(UUID), "{text}");
            let other = "22222222-2222-4222-8222-222222222222";
            assert!(!vendored_npm_uuids(text).contains(other));
            let crlf = text.replace('\n', "\r\n");
            assert!(
                vendored_npm_uuids(&crlf).contains(UUID),
                "CRLF reads like LF"
            );
        }
        // An overrides declaration alone is not usage.
        let overrides = format!(
            "lockfileVersion: '9.0'\n\noverrides:\n  a@1.0.0: file:.socket/vendor/npm/{UUID}/a-1.0.0.tgz\n"
        );
        assert!(!vendored_npm_uuids(&overrides).contains(UUID));
    }

    #[test]
    fn wired_integrity_reads_the_vendored_entry_pin_only() {
        let sri = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let rel = format!(".socket/vendor/npm/{UUID}/a-1.0.0.tgz");
        for text in [
            format!("lockfileVersion: '9.0'\n\npackages:\n\n  a@file:{rel}:\n    resolution: {{integrity: {sri}, tarball: file:{rel}}}\n    version: 1.0.0\n"),
            format!("lockfileVersion: 5.4\r\n\r\npackages:\r\n\r\n  file:{rel}:\r\n    resolution: {{integrity: {sri}, tarball: file:{rel}}}\r\n    name: a\r\n"),
        ] {
            assert_eq!(PnpmLock::parse(&text).wired_integrity(&rel).as_deref(), Some(sri));
        }
        // A neighbouring registry entry's pin never leaks into the answer.
        let neighbour = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  a@file:{rel}:\n    version: 1.0.0\n\n  b@1.0.0:\n    resolution: {{integrity: {sri}}}\n"
        );
        assert_eq!(PnpmLock::parse(&neighbour).wired_integrity(&rel), None);
    }

    /// #903 / #905: a leading UTF-8 BOM is encoding, not content — pnpm
    /// reads a BOM lock like its plain twin, so every sniff here must too.
    /// Before the fix the BOM twin read as "not a pnpm lock", unversioned
    /// and unsupported while its entries still parsed.
    #[test]
    fn bom_lock_reads_like_its_plain_twin() {
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n";
        let v6 = "lockfileVersion: '6.0'\n\ndependencies:\n  left-pad:\n    specifier: 1.3.0\n    version: 1.3.0\n\npackages:\n\n  /left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n    dev: false\n";
        let v54 = "lockfileVersion: 5.4\n\nspecifiers:\n  left-pad: 1.3.0\n\ndependencies:\n  left-pad: 1.3.0\n\npackages:\n\n  /left-pad/1.3.0:\n    resolution: {integrity: sha512-x}\n    dev: false\n";
        let v52 = "lockfileVersion: 5.2\n\npackages:\n\n  /left-pad/1.3.0:\n    resolution: {integrity: sha512-x}\n";
        let shrinkwrap = "shrinkwrapVersion: 3\nshrinkwrapMinorVersion: 7\n\npackages:\n\n  /left-pad/1.3.0:\n    resolution: {integrity: sha512-x}\n";
        for plain in [v9, v6, v54, v52, shrinkwrap] {
            let bom = format!("\u{feff}{plain}");
            assert!(PnpmLock::parse(plain).is_pnpm_lock(), "{plain}");
            assert!(PnpmLock::parse(&bom).is_pnpm_lock(), "BOM twin of {plain}");
            assert!(is_pnpm_lock_text(&bom), "{plain}");
            assert_eq!(
                sniff_lock_grammar(&bom),
                sniff_lock_grammar(plain),
                "{plain}"
            );
            assert_eq!(
                lock_version_major(&bom),
                lock_version_major(plain),
                "{plain}"
            );
            assert_eq!(
                may_need_store_flag(&bom),
                may_need_store_flag(plain),
                "{plain}"
            );
            let keys = |text: &str| {
                PnpmLock::parse(text).entries().map(|e| {
                    e.into_iter()
                        .map(|e| (e.name, e.version))
                        .collect::<Vec<_>>()
                })
            };
            assert_eq!(keys(&bom), keys(plain), "{plain}");
        }
        assert_eq!(
            sniff_lock_grammar(&format!("\u{feff}{v9}")),
            Ok(PnpmLockGrammar::V9)
        );
        assert_eq!(lock_version_major(&format!("\u{feff}{v9}")), Some(9));
        assert!(may_need_store_flag(&format!("\u{feff}{v52}")));
        assert!(may_need_store_flag(&format!("\u{feff}{shrinkwrap}")));
        assert!(plan::hosted_refuses_lock("\u{feff}shrinkwrapVersion: 3\n"));
        // Exactly one BOM is encoding; a second one is content, as for pnpm.
        assert!(!is_pnpm_lock_text(
            "\u{feff}\u{feff}lockfileVersion: '9.0'\n"
        ));
    }

    /// Lock-head version sniff against real pnpm 7/8/9-12 heads: quoted `'9.0'` and `'6.0'`,
    /// unquoted `5.4`; a headless/garbled lock yields `None` (hands-off).
    #[test]
    fn lock_version_major_sniffs_real_lock_heads() {
        assert_eq!(
            lock_version_major("lockfileVersion: '9.0'\n\nsettings:\n"),
            Some(9),
            "pnpm 9-12 emit a quoted '9.0'"
        );
        assert_eq!(
            lock_version_major("lockfileVersion: '6.0'\n\nsettings:\n"),
            Some(6),
            "pnpm 8 emits a quoted '6.0'"
        );
        assert_eq!(
            lock_version_major("lockfileVersion: 5.4\n\nspecifiers:\n"),
            Some(5),
            "pnpm 7 emits an unquoted 5.4"
        );
        // Not necessarily the first line (a comment/BOM-damaged head).
        assert_eq!(
            lock_version_major("# managed\nlockfileVersion: \"9.0\"\n"),
            Some(9)
        );
        assert_eq!(
            lock_version_major("importers:\n  .:\n"),
            None,
            "no version line → None, callers stay hands-off"
        );
        assert_eq!(
            lock_version_major("lockfileVersion: banana\n"),
            None,
            "unparseable version → None, never a guess"
        );
    }

    #[test]
    fn may_need_store_flag_only_for_pnpm_one_to_four_locks() {
        assert!(may_need_store_flag("shrinkwrapVersion: 3\n"));
        assert!(may_need_store_flag("lockfileVersion: 5.1\n"));
        assert!(may_need_store_flag("lockfileVersion: '5.2'\n"));
        assert!(!may_need_store_flag("lockfileVersion: 5.3\n"));
        assert!(!may_need_store_flag("lockfileVersion: 5.4\n"));
        assert!(!may_need_store_flag("lockfileVersion: '6.0'\n"));
        assert!(!may_need_store_flag("lockfileVersion: '9.0'\n"));
        assert!(!may_need_store_flag("packages: {}\n"));
    }
}

/// ARCHITECTURE GUARD: outside `formats/pnpm`, pnpm lock entries are READ
/// through [`PnpmLock`] (one walk, every document tagged), never through
/// the grammar's raw entry walk or a hand-rolled `packages:` line walk.
/// Writers that splice by byte range or line position keep their own
/// walk; each such use is allowlisted below with a label and a count, so
/// a new reader in the same file still fails.
#[cfg(test)]
mod architecture_tests {
    use crate::vendor::test_support::production_sources::production_sources;

    /// `(root-relative file, uses, why)`.
    const WRITERS: &[(&str, usize, &str)] = &[
        (
            "vendor/pnpm_lock.rs",
            5,
            "vendored planner (both dialects): the shared lookup and rekey \
             over line blocks (`lock_has_target_package`, `edit_packages`, \
             `LockIndex`), keys read with `plan::match_key`; the ref gate's \
             unindexed check of a target's registry revision and its \
             dependents' resolutions on the lines it gates; and the revert's \
             check, on the lines it is editing, that the registry entry is \
             back before references are pointed at it \
             (`restore_unrecorded_refs`)",
        ),
        (
            "vendor/pnpm_lock_legacy.rs",
            3,
            "5.4 / 6.0 dialect: its ref gate, sorted rekey and dep-ref edit \
             over line blocks",
        ),
    ];

    /// Whether one production line reads pnpm entries outside the model.
    fn raw_walk(line: &str) -> bool {
        let code = line.trim_start();
        if code.starts_with("//") {
            return false;
        }
        [
            "grammar::entries(",
            "pnpm::entries(",
            "pnpm_grammar::entries(",
            "pnpm_packages(",
            "== \"packages:\"",
        ]
        .iter()
        .any(|needle| code.contains(needle))
            || (code.contains("\"packages\")")
                && (code.contains("bounds(") || code.contains("SectionIndex::build(")))
    }

    #[test]
    fn pnpm_entries_are_read_through_the_model() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found: Vec<(String, usize)> = Vec::new();
        // Test-only files and items are left out by the shared reader.
        for file in production_sources(&src) {
            if file.rel.starts_with("formats/pnpm/") {
                continue;
            }
            let uses = file.text.lines().filter(|l| raw_walk(l)).count();
            if uses > 0 {
                found.push((file.rel, uses));
            }
        }
        found.sort();
        let mut allowed: Vec<(String, usize)> = WRITERS
            .iter()
            .map(|(rel, uses, _)| (rel.to_string(), *uses))
            .collect();
        allowed.sort();
        assert_eq!(
            found, allowed,
            "pnpm lock entries read outside formats/pnpm: read them through \
             PnpmLock::packages (a reader), or allowlist a writer that needs \
             byte or line positions in WRITERS with its reason"
        );
    }

    #[test]
    fn raw_walk_needles() {
        assert!(raw_walk("    for entry in pnpm::entries(&text) {"));
        assert!(raw_walk("        in_packages = line == \"packages:\";"));
        assert!(raw_walk(
            "    let (s, e) = section_bounds(lines, \"packages\").unwrap();"
        ));
        assert!(!raw_walk("    // pnpm::entries(&text)"));
        assert!(!raw_walk("    lock.get(\"packages\")"));
        assert!(!raw_walk("    for p in PnpmLock::parse(t).packages() {"));
    }
}
