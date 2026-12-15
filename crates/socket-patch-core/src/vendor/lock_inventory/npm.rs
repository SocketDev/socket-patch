//! `package-lock.json` / `npm-shrinkwrap.json`: the one addressed entry
//! walk ([`npm_lock_entries`]), the install view built on it
//! ([`npm_lock_nodes`]) and its registry view.

#[cfg(test)]
use std::path::Path;

use std::borrow::Cow;

use serde_json::Value;

use crate::constants::npm_family::NPM_LOCKS;
use crate::utils::digest::is_sri_pin;
use crate::utils::purl::npm_purl;
use crate::vendor::npm_common::declares_bundled_deps;
use crate::vendor::npm_origin::legacy_packages_key;

use super::view::ProjectView;
use super::{http_url, LockIntegrity, LockfileEntry};

// ── entry model ──

/// One install entry of a `package-lock.json` / `npm-shrinkwrap.json`, as
/// npm reads it (see [`npm_lock_nodes`]).
pub(crate) struct NpmLockNode<'a> {
    /// The entry's `name` field when present (npm writes it for aliases —
    /// the key is then the ALIAS), else the `packages` key's trailing path
    /// or the legacy `dependencies` key.
    pub(crate) name: &'a str,
    pub(crate) version: Option<&'a str>,
    pub(crate) resolved: Option<&'a str>,
    pub(crate) integrity: Option<&'a str>,
}

/// Bound on the legacy `dependencies` tree depth — the lock is tamper-able
/// input and the walk recurses (real trees are a handful of levels deep;
/// serde_json's 128-level parse limit already caps a parsed lock near 62).
const MAX_LEGACY_NPM_DEPTH: usize = 64;

/// The `packages` key segment that marks an installed dependency.
const NODE_MODULES_SEG: &str = "node_modules/";

/// Which half of an npm lock an [`NpmLockEntry`] lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NpmLockSection {
    /// The lockfileVersion 2/3 `packages` map.
    Packages,
    /// The legacy `dependencies` tree: the install tree of a
    /// lockfileVersion 1 lock, the npm 6 mirror of a v2 one.
    Legacy,
}

/// A flat `packages` key already identifies the entry. Escape it only
/// when a writer actually needs a JSON pointer. Legacy nodes carry the
/// full path built while descending the `dependencies` tree.
pub(crate) enum NpmLockAddress<'a> {
    Package(&'a str),
    Legacy(String),
}

impl NpmLockAddress<'_> {
    pub(crate) fn into_pointer(self) -> String {
        match self {
            Self::Package(key) => format!("/packages/{}", escape_pointer_token(key)),
            Self::Legacy(pointer) => pointer,
        }
    }
}

/// One entry of a parsed `package-lock.json` / `npm-shrinkwrap.json`, with
/// its address in the document. [`npm_lock_entries`] yields every entry
/// unfiltered. Each caller applies its own skip policy to the flags.
/// Writers call `entry.address.into_pointer()` to get the JSON pointer
/// for `Value::pointer_mut`.
pub(crate) struct NpmLockEntry<'a> {
    pub(crate) address: NpmLockAddress<'a>,
    /// The map key: the `packages` key, or the legacy dependency name
    /// (the ALIAS for an alias node).
    pub(crate) key: &'a str,
    /// The `packages` key npm gives the install: the key itself, or the
    /// legacy node's derived one ([`legacy_packages_key`]).
    pub(crate) packages_key: Cow<'a, str>,
    /// Where diagnostics place the entry: the `packages` key, or the
    /// `>`-joined chain of legacy dependency names.
    pub(crate) location: Cow<'a, str>,
    /// The entry's JSON value (any type; a non-object has no fields).
    pub(crate) value: &'a Value,
    /// The package and version the entry installs.
    pub(crate) node: NpmLockNode<'a>,
    /// `link: true` (a `packages` entry npm links from a source dir).
    pub(crate) link: bool,
    /// `bundled: true` in the legacy tree, and `inBundle: true` in
    /// `packages` when a DEPENDENCY bundles it: npm unpacks it from that
    /// package's own tarball. A copy the root project bundles (and the copies
    /// beneath it) has no parent tarball, so npm installs it from the lock
    /// like any other entry and it is not flagged (#1618; see
    /// [`npm_dependency_bundled`]). npm writes no legacy `bundled` flag for
    /// those.
    pub(crate) bundled: bool,
}

impl NpmLockEntry<'_> {
    pub(crate) fn section(&self) -> NpmLockSection {
        match self.address {
            NpmLockAddress::Package(_) => NpmLockSection::Packages,
            NpmLockAddress::Legacy(_) => NpmLockSection::Legacy,
        }
    }

    /// An installed dependency rather than the project's own source: every
    /// legacy node, and a `packages` key with a `node_modules/` segment
    /// (`""` is the root, other bare keys are workspace members / `file:`
    /// directories).
    pub(crate) fn is_dependency(&self) -> bool {
        self.section() == NpmLockSection::Legacy || self.key.contains(NODE_MODULES_SEG)
    }

    /// A legacy node npm 6 installs through an npm alias (its key is not
    /// the package it stands for).
    pub(crate) fn is_legacy_alias(&self) -> bool {
        self.section() == NpmLockSection::Legacy && self.node.name != self.key
    }
}

/// Every entry of a parsed npm lock, the ONE walk the inventory, lockfile
/// discovery, the vendored and hosted rewriters and the upstream restore
/// share: the `packages` map in document order (when it is an object),
/// then the legacy `dependencies` tree depth-first, parent before its
/// nested `dependencies` (when it is an object, whether or not `packages`
/// exists), bounded at [`MAX_LEGACY_NPM_DEPTH`].
///
/// Identity is one rule: a `packages` entry is its `name` field when
/// present (npm writes it for aliases — the key is then the ALIAS), else
/// the path after the LAST `node_modules/` (nesting and scopes), else the
/// key's basename (workspace-member keys, for classification only); a
/// legacy node decodes an alias spec ([`npm_legacy_identity`]).
pub(crate) fn npm_lock_entries(doc: &Value) -> impl Iterator<Item = NpmLockEntry<'_>> {
    npm_package_entries(doc).chain(npm_legacy_entries(doc))
}

/// npm >= 7 reads `packages` whenever it is an object, even an empty one.
fn npm_packages(doc: &Value) -> Option<&serde_json::Map<String, Value>> {
    doc.get("packages").and_then(Value::as_object)
}

pub(crate) fn npm_package_entries(doc: &Value) -> impl Iterator<Item = NpmLockEntry<'_>> {
    npm_packages(doc).into_iter().flat_map(|packages| {
        packages.iter().map(|(key, value)| {
            let name = match value.get("name").and_then(Value::as_str) {
                Some(name) => name,
                None => match key.rfind(NODE_MODULES_SEG) {
                    Some(idx) => &key[idx + NODE_MODULES_SEG.len()..],
                    None => key.rsplit('/').next().unwrap_or(key),
                },
            };
            NpmLockEntry {
                address: NpmLockAddress::Package(key),
                key,
                packages_key: Cow::Borrowed(key),
                location: Cow::Borrowed(key),
                value,
                node: NpmLockNode::of(name, value),
                link: npm_flag(value, "link"),
                bundled: npm_dependency_bundled(packages, key, value),
            }
        })
    })
}

pub(crate) fn npm_legacy_entries(doc: &Value) -> impl Iterator<Item = NpmLockEntry<'_>> {
    let mut out = Vec::new();
    if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        walk_npm_legacy_dependencies(deps, 0, "/dependencies", "", "", &mut out);
    }
    out.into_iter()
}

/// The legacy tree: `{name: {version, resolved, integrity, dependencies:
/// {…}}}`, `pointer` / `parent_key` / `chain` being the enclosing node's.
fn walk_npm_legacy_dependencies<'a>(
    deps: &'a serde_json::Map<String, Value>,
    depth: usize,
    pointer_base: &str,
    parent_key: &str,
    chain: &str,
    out: &mut Vec<NpmLockEntry<'a>>,
) {
    if depth > MAX_LEGACY_NPM_DEPTH {
        return;
    }
    for (key, value) in deps {
        let pointer = format!("{pointer_base}/{}", escape_pointer_token(key));
        let packages_key = legacy_packages_key(parent_key, key);
        let location = match chain {
            "" => key.clone(),
            _ => format!("{chain} > {key}"),
        };
        // The nested tree is walked after its parent, from the parent's
        // address (taken before the entry owns it).
        let nested = value
            .get("dependencies")
            .and_then(Value::as_object)
            .map(|nested| {
                let nested_pointer = format!("{pointer}/dependencies");
                (
                    nested,
                    nested_pointer,
                    packages_key.clone(),
                    location.clone(),
                )
            });
        out.push(NpmLockEntry {
            address: NpmLockAddress::Legacy(pointer),
            key,
            packages_key: Cow::Owned(packages_key),
            location: Cow::Owned(location),
            value,
            node: NpmLockNode::legacy(key, value),
            link: false,
            bundled: npm_flag(value, "bundled"),
        });
        if let Some((nested, nested_pointer, nested_key, nested_chain)) = nested {
            walk_npm_legacy_dependencies(
                nested,
                depth + 1,
                &nested_pointer,
                &nested_key,
                &nested_chain,
                out,
            );
        }
    }
}

/// RFC 6901 token escaping (`~` → `~0`, `/` → `~1`).
fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The install tree npm reads, minus the root, workspace members and
/// links. A v2 lock's legacy mirror is only for npm 6. A v1 lock has
/// only the legacy tree, including the children of bundled entries.
///
/// Discovery weighs bundled copies against rewired ones because npm
/// unpacks them from the parent's tarball. The registry view skips them.
pub(crate) fn npm_install_entries(doc: &Value) -> impl Iterator<Item = NpmLockEntry<'_>> {
    let legacy = npm_packages(doc).is_none().then(|| npm_legacy_entries(doc));
    npm_package_entries(doc)
        .chain(legacy.into_iter().flatten())
        .filter(|entry| entry.is_dependency() && !entry.link)
}

/// The installed nodes the lock can wire directly.
fn npm_lock_nodes(doc: &Value) -> impl Iterator<Item = NpmLockNode<'_>> {
    npm_install_entries(doc)
        .filter(|entry| !entry.bundled)
        .map(|entry| entry.node)
}

/// The copies a dependency bundles, located by their `packages` key or
/// v1 dependency chain. Keep flat keys borrowed as in the install walk.
#[allow(dead_code, reason = "Used by bundled-copy lock resolution in #2656")]
fn npm_lock_bundled_nodes(
    doc: &Value,
) -> impl IntoIterator<Item = (Cow<'_, str>, NpmLockNode<'_>)> {
    npm_install_entries(doc)
        .filter(|entry| entry.bundled)
        .map(|entry| (entry.location, entry.node))
}

/// The non-bundled nodes of a v2 lock's legacy mirror. Discovery
/// compares the tree npm 6 installs against the refs in `packages`.
pub(crate) fn npm_lock_legacy_mirror_nodes(doc: &Value) -> impl Iterator<Item = NpmLockNode<'_>> {
    npm_packages(doc)
        .into_iter()
        .flat_map(|_| npm_legacy_entries(doc))
        .filter(|entry| !entry.bundled)
        .map(|entry| entry.node)
}

impl<'a> NpmLockNode<'a> {
    /// The entry's `integrity` when it is an SRI pin ([`is_sri_pin`]) —
    /// lockfile discovery's rule; the registry view records any value.
    pub(crate) fn sri_pin(&self) -> Option<&'a str> {
        self.integrity.filter(|sri| is_sri_pin(sri))
    }

    fn of(name: &'a str, node: &'a Value) -> Self {
        let field = |key: &str| node.get(key).and_then(Value::as_str);
        NpmLockNode {
            name,
            version: field("version"),
            resolved: field("resolved"),
            integrity: field("integrity"),
        }
    }

    /// A legacy `dependencies` node keyed `key`, with an npm alias decoded
    /// ([`npm_legacy_identity`]).
    fn legacy(key: &'a str, node: &'a Value) -> Self {
        let mut out = NpmLockNode::of(key, node);
        let (name, version) = npm_legacy_identity(key, out.version);
        out.name = name;
        out.version = version;
        out
    }
}

/// The package a legacy `dependencies` node (lockfileVersion 1, and the v2
/// mirror) stands for. npm 6 keys the node by the name it installs under
/// and, for an alias install (`npm i lp@npm:left-pad@1.3.0`), spells the
/// target in `version`: `"lp": {"version": "npm:left-pad@1.3.0"}` is an
/// install of `left-pad@1.3.0` (the `packages` entries carry a `name` field
/// instead). Anything else is the key at its own `version`. Every reader and
/// writer of the legacy tree identifies nodes through this one rule (#432).
pub(crate) fn npm_legacy_identity<'a>(
    key: &'a str,
    version: Option<&'a str>,
) -> (&'a str, Option<&'a str>) {
    let alias = version
        .and_then(|v| v.strip_prefix("npm:"))
        // `@` at index 0 opens a scope; the version follows the LAST `@`.
        .and_then(|spec| {
            spec.rfind('@')
                .filter(|&at| at > 0)
                .map(|at| spec.split_at(at))
        })
        .map(|(name, at_version)| (name, &at_version[1..]))
        .filter(|(_, v)| !v.is_empty());
    match alias {
        Some((name, version)) => (name, Some(version)),
        None => (key, version),
    }
}

fn npm_flag(node: &Value, key: &str) -> bool {
    node.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// Whether the `packages` entry at `key` ships inside a DEPENDENCY's
/// tarball, where no rewire reaches it.
///
/// npm writes `inBundle: true` on every node a bundle covers, the root
/// project's own `bundleDependencies` included, and on each of that node's
/// own dependencies. A bundled copy lives beneath its bundler, so the
/// bundler is found by walking up the entry's owners (the key before its
/// last `node_modules/`): the first owner that is a plain (not `inBundle`)
/// dependency, or that declares `bundleDependencies` itself, is a
/// dependency whose tarball carries the copy. A chain that reaches the
/// root `""`, when the root declares a bundle (npm records the list there,
/// whatever spelling `package.json` used), is the project's own bundle: it
/// has no parent tarball, and `npm install` / `npm ci` fetch it from
/// `resolved` + `integrity` like any other entry (#1618). Every other end
/// keeps the entry bundled, the conservative reading: an owner missing
/// from the lock, a workspace member (npm writes no `inBundle` for a
/// member's bundle), or a root that declares none.
fn npm_dependency_bundled(
    packages: &serde_json::Map<String, Value>,
    key: &str,
    value: &Value,
) -> bool {
    if !npm_flag(value, "inBundle") {
        return false;
    }
    let mut key = key;
    loop {
        let owner = npm_lock_owner(key);
        let Some(owner_value) = packages.get(owner) else {
            return true;
        };
        if owner.is_empty() {
            return !declares_bundled_deps(owner_value);
        }
        if !owner.contains(NODE_MODULES_SEG)
            || !npm_flag(owner_value, "inBundle")
            || declares_bundled_deps(owner_value)
        {
            return true;
        }
        key = owner;
    }
}

/// The `packages` key of the package `key` is installed beneath (the key
/// before its last `node_modules/`): a dependency, a workspace member, or
/// the root `""`.
fn npm_lock_owner(key: &str) -> &str {
    key.rfind(NODE_MODULES_SEG)
        .map_or("", |idx| key[..idx].trim_end_matches('/'))
}

// ── registry view ──

#[cfg(test)]
pub(super) async fn inventory_package_lock(root: &Path) -> Option<Vec<LockfileEntry>> {
    inventory_package_lock_in(&ProjectView::Disk(root)).await
}

/// The first readable lock wins, even when its contents are invalid.
/// Keep inventory, diagnostics and bundled copies on the same file.
async fn package_lock_bytes_in(view: &ProjectView<'_>) -> Option<(&'static str, Vec<u8>)> {
    for lock in NPM_LOCKS {
        if let Ok(bytes) = view.read_bytes(lock).await {
            return Some((lock, bytes));
        }
    }
    None
}

/// The diagnosis for a `package-lock.json` / `npm-shrinkwrap.json` that is
/// there but is not JSON (truncated, a merge conflict, the wrong file): it
/// lists packages nobody can read, which is not the same as listing none.
/// `None` when the lock [`inventory_package_lock_in`] reads parses, or when
/// there is no lock.
pub(super) async fn invalid_package_lock_in(
    view: &ProjectView<'_>,
) -> Option<super::UnsupportedNpmLayout> {
    let (lock, bytes) = package_lock_bytes_in(view).await?;
    let error = crate::vendor::common::parse_json_manifest(&bytes).err()?;
    Some(super::UnsupportedNpmLayout {
        code: "npm_lock_invalid",
        detail: format!(
            "{lock} is not valid JSON ({error}), so the packages it lists were NOT \
             scanned. Fix or regenerate it (`npm install --package-lock-only`) and run again."
        ),
    })
}

fn parse_package_lock(text: &str) -> Option<Value> {
    let doc = crate::vendor::common::parse_json_text(text).ok()?;
    // v1 legacy locks have no `packages` map and yield no inventory.
    doc.get("packages")?.as_object()?;
    Some(doc)
}

async fn package_lock_text_in(view: &ProjectView<'_>) -> Option<String> {
    let (_, bytes) = package_lock_bytes_in(view).await?;
    String::from_utf8(bytes).ok()
}

/// The releases the lock names only as copies a dependency ships in its
/// own tarball ([`npm_lock_bundled_nodes`]), as purls, sorted. The
/// inventory below leaves them out: no registry serves such a copy and no
/// rewire reaches it. The lock resolves it all the same, at the version it
/// names, and npm unpacks it whenever it installs the bundling package.
/// Names and versions pass the inventory's own guard ([`npm_purl`]).
pub(super) async fn package_lock_bundled_purls_in(view: &ProjectView<'_>) -> Vec<String> {
    // Only `inBundle: true` marks a bundled entry in `packages`. Any
    // escape could spell part of that key, as in `in\u0042undle`.
    let Some(doc) = package_lock_text_in(view)
        .await
        .as_deref()
        .filter(|text| text.contains('\\') || text.contains(r#""inBundle""#))
        .and_then(parse_package_lock)
    else {
        return Vec::new();
    };
    let purls: std::collections::BTreeSet<String> = npm_lock_bundled_nodes(&doc)
        .into_iter()
        .filter_map(|(_, node)| npm_purl(node.name, node.version?))
        .collect();
    purls.into_iter().collect()
}

pub(super) async fn inventory_package_lock_in(
    view: &ProjectView<'_>,
) -> Option<Vec<LockfileEntry>> {
    let doc = package_lock_text_in(view)
        .await
        .as_deref()
        .and_then(parse_package_lock)?;

    let mut out = Vec::new();
    for node in npm_lock_nodes(&doc) {
        let Some(version) = node.version else {
            continue;
        };
        // Our own vendored spec: not a registry dependency.
        if node
            .resolved
            .is_some_and(|r| crate::vendor::path::recognize_vendor_path_anywhere(r).is_some())
        {
            continue;
        }
        // A non-registry resolution (`file:`, `git+…`) records the integrity
        // of an artifact no registry serves: nothing a registry fetch could
        // verify against.
        let resolved = node.resolved.and_then(http_url);
        let integrity = match (&resolved, node.resolved) {
            (None, Some(_)) => LockIntegrity::None,
            _ => node
                .integrity
                .map(|i| LockIntegrity::Sri(i.to_string()))
                .unwrap_or(LockIntegrity::None),
        };
        out.push(LockfileEntry::npm(node.name, version, resolved, integrity));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One lock with an alias, a scoped package, a `~` / `/` key, a nested
    /// legacy tree, a link, a bundled copy and a git entry: the one walk
    /// addresses every entry, and each caller's view is a filter over it
    /// (#663).
    #[test]
    fn npm_lock_entries_address_every_entry_once() {
        let doc = serde_json::json!({
            "lockfileVersion": 2,
            "packages": {
                "": { "name": "root", "version": "0.0.0" },
                "packages/ws": { "name": "ws-member", "version": "1.0.0" },
                "node_modules/ws-member": { "resolved": "packages/ws", "link": true },
                "node_modules/@scope/pkg": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
                    "integrity": "sha512-AAAA"
                },
                "node_modules/@scope/pkg/node_modules/t~x": { "version": "0.1.0" },
                "node_modules/lp": { "name": "left-pad", "version": "1.3.0" },
                "node_modules/host": { "version": "1.0.0" },
                "node_modules/host/node_modules/inner": { "version": "1.0.0", "inBundle": true },
                "node_modules/g": {
                    "version": "1.0.0",
                    "resolved": "git+ssh://git@github.com/x/g.git#abc"
                }
            },
            "dependencies": {
                "@scope/pkg": {
                    "version": "2.0.0",
                    "dependencies": { "t~x": { "version": "0.1.0" } }
                },
                "lp": { "version": "npm:left-pad@1.3.0" },
                "host": {
                    "version": "1.0.0",
                    "dependencies": { "inner": { "version": "1.0.0", "bundled": true } }
                }
            }
        });
        let entries: Vec<_> = npm_lock_entries(&doc).collect();
        let pointers: Vec<_> = npm_lock_entries(&doc)
            .map(|entry| entry.address.into_pointer())
            .collect();
        // (section, key, pointer, packages_key, location, name, version,
        //  link, bundled, is_dependency, is_legacy_alias)
        type Row<'a> = (
            NpmLockSection,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            Option<&'a str>,
            bool,
            bool,
            bool,
            bool,
        );
        use NpmLockSection::{Legacy as L, Packages as P};
        let expected: Vec<Row<'_>> = vec![
            (
                P,
                "",
                "/packages/",
                "",
                "",
                "root",
                Some("0.0.0"),
                false,
                false,
                false,
                false,
            ),
            (
                P,
                "packages/ws",
                "/packages/packages~1ws",
                "packages/ws",
                "packages/ws",
                "ws-member",
                Some("1.0.0"),
                false,
                false,
                false,
                false,
            ),
            (
                P,
                "node_modules/ws-member",
                "/packages/node_modules~1ws-member",
                "node_modules/ws-member",
                "node_modules/ws-member",
                "ws-member",
                None,
                true,
                false,
                true,
                false,
            ),
            (
                P,
                "node_modules/@scope/pkg",
                "/packages/node_modules~1@scope~1pkg",
                "node_modules/@scope/pkg",
                "node_modules/@scope/pkg",
                "@scope/pkg",
                Some("2.0.0"),
                false,
                false,
                true,
                false,
            ),
            (
                P,
                "node_modules/@scope/pkg/node_modules/t~x",
                "/packages/node_modules~1@scope~1pkg~1node_modules~1t~0x",
                "node_modules/@scope/pkg/node_modules/t~x",
                "node_modules/@scope/pkg/node_modules/t~x",
                "t~x",
                Some("0.1.0"),
                false,
                false,
                true,
                false,
            ),
            (
                P,
                "node_modules/lp",
                "/packages/node_modules~1lp",
                "node_modules/lp",
                "node_modules/lp",
                "left-pad",
                Some("1.3.0"),
                false,
                false,
                true,
                false,
            ),
            (
                P,
                "node_modules/host",
                "/packages/node_modules~1host",
                "node_modules/host",
                "node_modules/host",
                "host",
                Some("1.0.0"),
                false,
                false,
                true,
                false,
            ),
            (
                P,
                "node_modules/host/node_modules/inner",
                "/packages/node_modules~1host~1node_modules~1inner",
                "node_modules/host/node_modules/inner",
                "node_modules/host/node_modules/inner",
                "inner",
                Some("1.0.0"),
                false,
                true,
                true,
                false,
            ),
            (
                P,
                "node_modules/g",
                "/packages/node_modules~1g",
                "node_modules/g",
                "node_modules/g",
                "g",
                Some("1.0.0"),
                false,
                false,
                true,
                false,
            ),
            (
                L,
                "@scope/pkg",
                "/dependencies/@scope~1pkg",
                "node_modules/@scope/pkg",
                "@scope/pkg",
                "@scope/pkg",
                Some("2.0.0"),
                false,
                false,
                true,
                false,
            ),
            (
                L,
                "t~x",
                "/dependencies/@scope~1pkg/dependencies/t~0x",
                "node_modules/@scope/pkg/node_modules/t~x",
                "@scope/pkg > t~x",
                "t~x",
                Some("0.1.0"),
                false,
                false,
                true,
                false,
            ),
            (
                L,
                "lp",
                "/dependencies/lp",
                "node_modules/lp",
                "lp",
                "left-pad",
                Some("1.3.0"),
                false,
                false,
                true,
                true,
            ),
            (
                L,
                "host",
                "/dependencies/host",
                "node_modules/host",
                "host",
                "host",
                Some("1.0.0"),
                false,
                false,
                true,
                false,
            ),
            (
                L,
                "inner",
                "/dependencies/host/dependencies/inner",
                "node_modules/host/node_modules/inner",
                "host > inner",
                "inner",
                Some("1.0.0"),
                false,
                true,
                true,
                false,
            ),
        ];
        let actual: Vec<Row<'_>> = entries
            .iter()
            .zip(&pointers)
            .map(|(e, pointer)| {
                (
                    e.section(),
                    e.key,
                    pointer.as_str(),
                    e.packages_key.as_ref(),
                    e.location.as_ref(),
                    e.node.name,
                    e.node.version,
                    e.link,
                    e.bundled,
                    e.is_dependency(),
                    e.is_legacy_alias(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        // Every pointer addresses its own entry, so a caller can edit it
        // through `Value::pointer_mut`.
        for (entry, pointer) in entries.iter().zip(pointers) {
            assert!(
                std::ptr::eq(doc.pointer(&pointer).unwrap(), entry.value),
                "{pointer}"
            );
        }
        // A legacy mirror node's derived `packages_key` names its twin.
        for e in entries.iter().filter(|e| e.section() == L) {
            let twin = entries
                .iter()
                .find(|p| p.section() == P && p.key == e.packages_key)
                .unwrap();
            assert_eq!((twin.node.name, twin.bundled), (e.node.name, e.bundled));
        }

        // The install views npm >= 7 reads: `packages`, minus the root,
        // the member, the link, and (split out) the bundled copy.
        fn names<'a>(nodes: impl Iterator<Item = NpmLockNode<'a>>) -> Vec<&'a str> {
            nodes.map(|n| n.name).collect()
        }
        assert_eq!(
            names(npm_lock_nodes(&doc)),
            ["@scope/pkg", "t~x", "left-pad", "host", "g"]
        );
        let nested = npm_install_entries(&doc)
            .filter(|entry| !entry.bundled)
            .nth(1)
            .unwrap();
        assert_eq!(
            (nested.location.as_ref(), nested.node.name),
            ("node_modules/@scope/pkg/node_modules/t~x", "t~x")
        );
        fn bundled(doc: &Value) -> Vec<(Cow<'_, str>, &str)> {
            npm_lock_bundled_nodes(doc)
                .into_iter()
                .map(|(location, node)| (location, node.name))
                .collect()
        }
        assert_eq!(
            bundled(&doc),
            [("node_modules/host/node_modules/inner".into(), "inner")]
        );
        // The v2 mirror npm 6 reads: alias decoded, bundled copy skipped.
        assert_eq!(
            names(npm_lock_legacy_mirror_nodes(&doc)),
            ["@scope/pkg", "t~x", "left-pad", "host"]
        );

        // A lockfileVersion 1 lock: the legacy tree IS the install tree,
        // located by its `>` chain, and has no mirror.
        let v1 = serde_json::json!({
            "lockfileVersion": 1,
            "dependencies": doc["dependencies"].clone()
        });
        assert_eq!(
            names(npm_lock_nodes(&v1)),
            ["@scope/pkg", "t~x", "left-pad", "host"]
        );
        assert_eq!(bundled(&v1), [("host > inner".into(), "inner")]);
        assert!(npm_lock_legacy_mirror_nodes(&v1).next().is_none());
    }

    #[test]
    fn an_empty_packages_object_still_selects_the_modern_install_tree() {
        let mut doc = serde_json::json!({
            "packages": {},
            "dependencies": { "parent": {
                "bundled": true,
                "dependencies": { "child": { "version": "1" } }
            } }
        });
        assert_eq!(npm_install_entries(&doc).count(), 0);
        assert_eq!(
            npm_lock_legacy_mirror_nodes(&doc).next().unwrap().name,
            "child"
        );

        doc["packages"] = serde_json::json!([]);
        assert_eq!(npm_lock_legacy_mirror_nodes(&doc).count(), 0);
        let nodes: Vec<_> = npm_lock_nodes(&doc).map(|node| node.name).collect();
        assert_eq!(nodes, ["child"]);
    }

    /// #1618: npm writes `inBundle: true` on every copy a bundle covers,
    /// including the root project's own `bundleDependencies` (recorded on
    /// `""` as a list, whatever the `package.json` spelling) and each of
    /// their dependencies. Those have no parent tarball, so `npm ci`
    /// installs them from the lock: only a copy a DEPENDENCY bundles is
    /// bundled, and any end the walk can't place stays bundled.
    #[test]
    fn only_dependency_bundles_are_bundled() {
        let entry = |extra: serde_json::Value| {
            let mut e = serde_json::json!({ "version": "1.0.0" });
            e.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            e
        };
        let bundle = || entry(serde_json::json!({ "inBundle": true }));
        let doc = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app", "bundleDependencies": ["debug"], "workspaces": ["ws"] },
                "ws": { "name": "ws", "bundleDependencies": true },
                "node_modules/ws": { "resolved": "ws", "link": true },
                // Root bundle, its hoisted and nested dependencies.
                "node_modules/debug": bundle(),
                "node_modules/ms": bundle(),
                "node_modules/debug/node_modules/ms": bundle(),
                // A scoped root bundle; beneath a workspace member (npm
                // flags none there) the owner is unknown, so kept.
                "node_modules/@s/hoisted": bundle(),
                "ws/node_modules/wsdep": bundle(),
                // A dependency's bundle, also beneath a root-bundled copy
                // that bundles something of its own.
                "node_modules/host": entry(serde_json::json!({})),
                "node_modules/host/node_modules/inner": bundle(),
                "node_modules/host/node_modules/inner/node_modules/deep": bundle(),
                "node_modules/rb": entry(serde_json::json!({
                    "inBundle": true, "bundleDependencies": ["own"]
                })),
                "node_modules/rb/node_modules/own": bundle(),
                // Beneath an owner the lock lacks: kept bundled.
                "node_modules/gone/node_modules/orphan": bundle()
            }
        });
        let flags: Vec<(&str, bool)> = npm_install_entries(&doc)
            .map(|e| (e.key, e.bundled))
            .collect();
        assert_eq!(
            flags,
            [
                ("node_modules/debug", false),
                ("node_modules/ms", false),
                ("node_modules/debug/node_modules/ms", false),
                ("node_modules/@s/hoisted", false),
                ("ws/node_modules/wsdep", true),
                ("node_modules/host", false),
                ("node_modules/host/node_modules/inner", true),
                (
                    "node_modules/host/node_modules/inner/node_modules/deep",
                    true
                ),
                ("node_modules/rb", false),
                ("node_modules/rb/node_modules/own", true),
                ("node_modules/gone/node_modules/orphan", true),
            ]
        );

        // A root that declares no bundle can't be the bundler: kept.
        let stale = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/debug": bundle()
            }
        });
        assert!(npm_lock_entries(&stale).nth(1).unwrap().bundled);
    }

    /// The legacy walk stops at the depth bound instead of recursing on a
    /// tamper-crafted tree (built in memory: serde_json's parser would
    /// refuse it first).
    #[test]
    fn npm_lock_entries_bound_the_legacy_depth() {
        let mut node = serde_json::json!({ "version": "1.0.0" });
        for _ in 0..(MAX_LEGACY_NPM_DEPTH + 10) {
            node = serde_json::json!({ "version": "1.0.0", "dependencies": { "d": node } });
        }
        let doc = serde_json::json!({ "dependencies": { "d": node } });
        assert_eq!(npm_lock_entries(&doc).count(), MAX_LEGACY_NPM_DEPTH + 1);
    }
}
