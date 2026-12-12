//! Which `package-lock.json` / `npm-shrinkwrap.json` entries npm installs
//! from the registry, and which it installs from somewhere else.
//!
//! npm installs a git (`github:user/repo`, `git+ssh://…`), remote-tarball
//! (`https://…/x.tgz`) or local (`file:…`) dependency from the DEPENDENT's
//! spec, not from the lock entry's `resolved`: rewriting that entry's
//! `resolved` / `integrity` changes nothing at install time (`npm ci` fetches
//! the git checkout or the URL again, and the next `npm install` writes the
//! original `resolved` back). The hosted rewriter
//! (`patch::redirect::rewrite_one_npm_lock`), the vendored backend
//! (`vendor::npm_lock`) and lockfile discovery (`vex::discover::npm`) all
//! share [`npm_non_registry_entries`], so a copy the rewriters refuse is
//! never attested either.
//!
//! An entry is non-registry when EITHER
//!
//! * an inbound dependency spec that resolves to it is not a registry spec
//!   ([`npm_spec_is_registry`]). The edges are the `dependencies`,
//!   `optionalDependencies`, `devDependencies` and `peerDependencies` of
//!   every `packages` entry (the root `""`, workspace members and installed
//!   packages alike), resolved with node's lookup order: the dependent's own
//!   `node_modules/`, then each ancestor directory's;
//! * or its own `resolved` names a git or `file:` source. socket-patch's own
//!   vendored wiring (`file:.socket/vendor/…`) is not one: the vendored
//!   backend only rewrites `resolved`, never the dependent's spec.
//!
//! An inbound spec the project's `overrides` replace with a registry spec
//! does not count (#490): npm installs the override, and the lock records
//! the registry tarball while the dependent's entry keeps its own raw
//! spec. npm doesn't record `overrides` in the lock, so they come from the
//! root `package.json` ([`NpmOverrides`]). Only overrides that clearly apply
//! to the edge clear it (see [`NpmOverrides::replacement`]). In any unclear
//! case the edge keeps counting, which leaves the copy unpatched and
//! reported rather than wrongly attested.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::constants::SOCKET_DIR;

/// The root `package.json` fields that decide what npm installs for an
/// overridden edge: its `overrides` and its own dependency specs (for the
/// `$name` references an override value may use). Empty (no override
/// applies) when the manifest is absent or unparseable.
#[derive(Debug, Clone, Default)]
pub(crate) struct NpmOverrides {
    rules: Map<String, Value>,
    root_deps: Map<String, Value>,
}

impl NpmOverrides {
    /// From the parsed root `package.json`.
    pub(crate) fn from_manifest(manifest: &Value) -> Self {
        let rules = manifest
            .get("overrides")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut root_deps = Map::new();
        // npm resolves `$name` against the root's direct dependencies.
        for field in EDGE_FIELDS {
            if let Some(deps) = manifest.get(field).and_then(Value::as_object) {
                for (name, spec) in deps {
                    root_deps
                        .entry(name.clone())
                        .or_insert_with(|| spec.clone());
                }
            }
        }
        NpmOverrides { rules, root_deps }
    }

    /// From the root `package.json` text (a leading BOM is skipped, as npm
    /// does); empty when it isn't valid JSON.
    pub(crate) fn from_manifest_text(text: &str) -> Self {
        super::common::parse_json_text(text)
            .map(|manifest| Self::from_manifest(&manifest))
            .unwrap_or_default()
    }

    /// From `<project_root>/package.json`; empty when it can't be read.
    pub(crate) async fn read(project_root: &std::path::Path) -> Self {
        match crate::utils::fs::read_regular_to_bytes(&project_root.join("package.json")).await {
            Ok(bytes) => super::common::parse_json_manifest(&bytes)
                .map(|manifest| Self::from_manifest(&manifest))
                .unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    /// True when the root `package.json` declares no `overrides` rule.
    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The spec an override makes npm install for the edge `dep_name@spec`
    /// whose dependent sits at the lock key `from`, or `None` when no
    /// override clearly applies.
    ///
    /// A rule applies when its key names `dep_name` with no selector (or
    /// with `spec` itself as the selector), and every enclosing rule names
    /// the dependent or one of its physical ancestors (outermost first),
    /// with no selector or that package's exact version. As in npm, the
    /// rule scoped to the closest ancestor wins (then the most deeply
    /// nested one), and a winning `*` or empty value is a no-op that leaves
    /// the dependent's own spec in effect.
    ///
    /// Anything this can't decide exactly makes the answer unclear, and
    /// then no override applies: two equally close rules that disagree, a
    /// target selector other than `spec`, or an enclosing selector that is
    /// a range (it may match the ancestor, so a rule beneath it may be the
    /// one npm picks).
    fn replacement(
        &self,
        packages: &Map<String, Value>,
        from: &str,
        dep_name: &str,
        spec: &str,
    ) -> Option<String> {
        let search = self.search(packages, from, dep_name, spec)?;
        if search.unclear {
            return None;
        }
        let best = search.best.filter(|b| !b.contested)?;
        effective(best.value)
    }

    /// For an edge whose own `spec` is a registry spec: the non-registry
    /// spec (url, git, path) an override may make npm install instead, or
    /// `None` when npm installs a registry release (#1965).
    ///
    /// This leans the other way from [`Self::replacement`]: when the
    /// winning rule can't be decided exactly, any rule for `dep_name` with
    /// a non-registry value counts, so the copy is left unpatched and
    /// reported rather than rewired and attested.
    fn non_registry_replacement(
        &self,
        packages: &Map<String, Value>,
        from: &str,
        dep_name: &str,
        spec: &str,
    ) -> Option<String> {
        // Nearly every edge is a registry edge, so settle the common case
        // (no rule for the package can name a non-registry spec) without
        // walking the dependent's chain.
        let candidate = self.any_non_registry_rule(&self.rules, dep_name)?;
        let search = self.search(packages, from, dep_name, spec)?;
        let decided = match &search.best {
            Some(best) => !search.unclear && !best.contested,
            None => !search.unclear,
        };
        if decided {
            return search
                .best
                .and_then(|best| effective(best.value))
                .filter(|value| !npm_spec_is_registry(value));
        }
        Some(candidate)
    }

    /// The rules found for the edge, or `None` when there are no rules.
    fn search(
        &self,
        packages: &Map<String, Value>,
        from: &str,
        dep_name: &str,
        spec: &str,
    ) -> Option<RuleSearch> {
        if self.rules.is_empty() {
            return None;
        }
        let chain = dependent_chain(packages, from);
        let mut search = RuleSearch::default();
        self.visit(&self.rules, &chain, 0, 0, dep_name, spec, &mut search);
        Some(search)
    }

    /// The first non-registry value of a rule keyed by `dep_name`, at any
    /// depth of `rules`, whatever its selectors.
    fn any_non_registry_rule(&self, rules: &Map<String, Value>, dep_name: &str) -> Option<String> {
        rules.iter().find_map(|(key, value)| {
            let own = (key != "." && split_selector(key).0 == dep_name)
                .then(|| self.rule_value(value))
                .flatten()
                .and_then(effective)
                .filter(|value| !npm_spec_is_registry(value));
            own.or_else(|| {
                value
                    .as_object()
                    .and_then(|children| self.any_non_registry_rule(children, dep_name))
            })
        })
    }

    /// Search `rules` (nested `depth` levels deep; the enclosing rules
    /// matched ancestors up to `chain[from_ix - 1]`) for the edge's rule.
    #[allow(clippy::too_many_arguments)]
    fn visit(
        &self,
        rules: &Map<String, Value>,
        chain: &[(String, Option<String>)],
        from_ix: usize,
        depth: usize,
        dep_name: &str,
        spec: &str,
        search: &mut RuleSearch,
    ) {
        for (key, value) in rules {
            if key == "." {
                continue;
            }
            let (name, selector) = split_selector(key);
            // A rule for the edge's own package.
            if name == dep_name {
                match selector {
                    None => self.offer(value, (from_ix, depth), search),
                    Some(sel) if sel == spec => self.offer(value, (from_ix, depth), search),
                    // npm matches other selectors against the spec by
                    // semver intersection, which isn't modelled here.
                    Some(_) => search.unclear = true,
                }
            }
            // A rule scoped to a package on the dependent's chain: every
            // matching ancestor, so the closest one is ranked too.
            if let Some(children) = value.as_object() {
                for (ix, (anc_name, anc_version)) in chain.iter().enumerate().skip(from_ix) {
                    if anc_name != name {
                        continue;
                    }
                    let applies = match selector {
                        None => true,
                        // An exact version applies when it equals the
                        // ancestor's under semver, which ignores build
                        // metadata (`1.0.0+build.1` matches `1.0.0`), and
                        // can't apply otherwise.
                        Some(sel) if is_exact_version(sel) && anc_version.is_some() => anc_version
                            .as_deref()
                            .is_some_and(|v| without_build(v) == without_build(sel)),
                        // A range (or an unknown ancestor version): it may
                        // apply, so a rule for the edge beneath it may be
                        // the one npm picks.
                        Some(_) => {
                            if mentions(children, dep_name) {
                                search.unclear = true;
                            }
                            false
                        }
                    };
                    if applies {
                        self.visit(children, chain, ix + 1, depth + 1, dep_name, spec, search);
                    }
                }
            }
        }
    }

    /// Rank a rule for the edge; one whose value can't be resolved (a
    /// `$name` the root doesn't declare, a non-string) makes it unclear.
    fn offer(&self, value: &Value, rank: (usize, usize), search: &mut RuleSearch) {
        match self.rule_value(value) {
            Some(replacement) => BestRule::offer(&mut search.best, rank, replacement),
            // An object with only nested rules overrides nothing itself,
            // but still shadows a farther rule: a no-op, like `*`.
            None if value.as_object().is_some_and(|o| !o.contains_key(".")) => {
                BestRule::offer(&mut search.best, rank, String::new())
            }
            None => search.unclear = true,
        }
    }

    /// A rule's replacement spec: the string itself, or an object's `"."`,
    /// with a `$name` reference resolved against the root's dependencies.
    fn rule_value(&self, value: &Value) -> Option<String> {
        let raw = match value {
            Value::String(s) => s.as_str(),
            Value::Object(obj) => obj.get(".")?.as_str()?,
            _ => return None,
        };
        match raw.strip_prefix('$') {
            Some(reference) => self.root_deps.get(reference)?.as_str().map(str::to_string),
            None => Some(raw.to_string()),
        }
    }
}

/// The spec a rule's value makes npm install: `None` for a `*` (or empty)
/// value, which npm ignores, leaving the dependent's own spec in effect.
fn effective(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty() && trimmed != "*").then_some(value)
}

/// What [`NpmOverrides::visit`] has found for one edge.
#[derive(Debug, Default)]
struct RuleSearch {
    best: Option<BestRule>,
    /// A rule that may apply couldn't be evaluated exactly.
    unclear: bool,
}

/// Whether `rules` (at any depth) holds a rule keyed by `dep_name`.
fn mentions(rules: &Map<String, Value>, dep_name: &str) -> bool {
    rules.iter().any(|(key, value)| {
        split_selector(key).0 == dep_name
            || value
                .as_object()
                .is_some_and(|children| mentions(children, dep_name))
    })
}

/// `version` without its `+build` metadata, which semver ignores when
/// comparing.
fn without_build(version: &str) -> &str {
    version.split_once('+').map_or(version, |(core, _)| core)
}

/// A plain `major.minor.patch` version, optionally with a prerelease or
/// build suffix: never a range.
fn is_exact_version(selector: &str) -> bool {
    let core_end = selector.find(['-', '+']).unwrap_or(selector.len());
    let (core, suffix) = selector.split_at(core_end);
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
}

/// The winning override rule so far: ranked by how close its innermost
/// enclosing ancestor is to the dependent (`chain` entries consumed), then
/// by nesting depth. `contested` when an equally ranked rule disagrees.
#[derive(Debug)]
struct BestRule {
    rank: (usize, usize),
    value: String,
    contested: bool,
}

impl BestRule {
    fn offer(best: &mut Option<BestRule>, rank: (usize, usize), value: String) {
        match best {
            Some(b) if rank < b.rank => {}
            Some(b) if rank == b.rank => b.contested |= b.value != value,
            _ => {
                *best = Some(BestRule {
                    rank,
                    value,
                    contested: false,
                })
            }
        }
    }
}

/// `name` or `name@selector` (a scoped `@scope/name` keeps its leading `@`).
fn split_selector(key: &str) -> (&str, Option<&str>) {
    let (scope_at, rest) = match key.strip_prefix('@') {
        Some(rest) => (1, rest),
        None => (0, key),
    };
    match rest.split_once('@') {
        Some((name, selector)) => (&key[..scope_at + name.len()], Some(selector)),
        None => (key, None),
    }
}

/// The packages on the path from the project root to the lock key `from`,
/// outermost first, as `(name, version)`: each `node_modules/<name>`
/// segment's entry (its `name` field for an alias, else the segment). A
/// dependent inside a workspace member starts with that member, which npm
/// reaches through the root's link edge, so a rule keyed by the member's
/// name scopes to its dependencies (#1965). The root contributes nothing.
fn dependent_chain(packages: &Map<String, Value>, from: &str) -> Vec<(String, Option<String>)> {
    let mut chain = Vec::new();
    let mut rest = from;
    let mut prefix = String::new();
    if !from.is_empty() && !from.starts_with("node_modules/") {
        let member = from.split("/node_modules/").next().unwrap_or(from);
        chain.push(workspace_member(packages, member));
        prefix.push_str(member);
        rest = &from[member.len()..];
    }
    while let Some(ix) = rest.find("node_modules/") {
        let after = &rest[ix + "node_modules/".len()..];
        // A package segment runs to the next nested `node_modules/`.
        let seg_len = after.find("/node_modules/").unwrap_or(after.len());
        let consumed = ix + "node_modules/".len() + seg_len;
        prefix.push_str(&rest[..consumed]);
        let segment = &after[..seg_len];
        let entry = packages.get(&prefix);
        let name = entry
            .and_then(|e| e.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(segment)
            .to_string();
        let version = entry
            .and_then(|e| e.get("version"))
            .and_then(Value::as_str)
            .map(str::to_string);
        chain.push((name, version));
        rest = &rest[consumed..];
    }
    chain
}

/// The `(name, version)` of the workspace member at lock key `member`: its
/// `name` field, else the name of the root-level link entry that points at
/// it (npm omits `name` when it matches; a nested link may be an alias),
/// else its folder name, keeping an `@scope/` parent as npm does.
fn workspace_member(packages: &Map<String, Value>, member: &str) -> (String, Option<String>) {
    let entry = packages.get(member);
    let version = entry
        .and_then(|e| e.get("version"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let name = entry
        .and_then(|e| e.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            packages.iter().find_map(|(key, link)| {
                let name = key.strip_prefix("node_modules/")?;
                let root_level = !name.contains("/node_modules/");
                let linked = link.get("link").and_then(Value::as_bool) == Some(true)
                    && link.get("resolved").and_then(Value::as_str) == Some(member);
                (root_level && linked).then(|| name.to_string())
            })
        })
        .unwrap_or_else(|| name_from_folder(member).to_owned());
    (name, version)
}

/// The dependency maps whose specs npm resolves against `packages` entries.
const EDGE_FIELDS: [&str; 4] = [
    "dependencies",
    "optionalDependencies",
    "devDependencies",
    "peerDependencies",
];

/// The `packages` key a lockfileVersion 2 legacy `dependencies` node
/// mirrors: `parent` is the mirrored key of the enclosing node (`""` at the
/// top of the tree), `name` the node's key in its `dependencies` map.
pub(crate) fn legacy_packages_key(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        format!("node_modules/{name}")
    } else {
        format!("{parent}/node_modules/{name}")
    }
}

/// Every `packages` key npm installs from a non-registry source, mapped to
/// the reason (for the skip warnings). Empty for a lock without `packages`:
/// in a lockfileVersion 1 `dependencies` tree a git / URL / `file:` entry's
/// `version` is that spec, so it never matches a patch's `name@version`.
pub(crate) fn npm_non_registry_entries(
    lock: &Value,
    overrides: &NpmOverrides,
) -> BTreeMap<String, String> {
    npm_non_registry_sources(lock, overrides)
        .into_iter()
        .map(|(key, found)| (key, found.reason))
        .collect()
}

/// Why one `packages` entry is a non-registry install.
pub(crate) struct NonRegistry {
    /// The first reason found (for the skip warnings).
    pub(crate) reason: String,
    /// Every piece of evidence is a registry spec that `overrides` swap
    /// for a non-registry one. An older rewriter may have wired such a
    /// copy, so rollback and remove still unwind it (#1965).
    pub(crate) override_only: bool,
}

pub(crate) fn npm_non_registry_sources(
    lock: &Value,
    overrides: &NpmOverrides,
) -> BTreeMap<String, NonRegistry> {
    let mut out: BTreeMap<String, NonRegistry> = BTreeMap::new();
    let mut note = |key: String, reason: String, override_only: bool| {
        out.entry(key)
            .and_modify(|found| found.override_only &= override_only)
            .or_insert(NonRegistry {
                reason,
                override_only,
            });
    };
    let Some(packages) = lock.get("packages").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    for (key, entry) in packages {
        if !key.contains("node_modules/") {
            continue;
        }
        if let Some(resolved) = entry.get("resolved").and_then(Value::as_str) {
            if resolved_is_non_registry(resolved) {
                note(key.clone(), format!("it resolves to {resolved:?}"), false);
            }
        }
    }
    for (from, entry) in packages {
        for field in EDGE_FIELDS {
            let Some(deps) = entry.get(field).and_then(Value::as_object) else {
                continue;
            };
            for (dep_name, spec) in deps {
                let Some(spec) = spec.as_str() else {
                    continue;
                };
                let dependent = || {
                    if from.is_empty() {
                        "the project".to_string()
                    } else {
                        format!("`{from}`")
                    }
                };
                let override_only = npm_spec_is_registry(spec);
                let reason = if override_only {
                    // An override that swaps a registry spec for a url, git
                    // or path one makes npm install from that spec, though
                    // the lock's `resolved` still looks like the registry's
                    // (#1965).
                    let Some(replacement) =
                        overrides.non_registry_replacement(packages, from, dep_name, spec)
                    else {
                        continue;
                    };
                    format!(
                        "{} depends on it as {spec:?}, which the root package.json's \
                         overrides replace with {replacement:?}, and npm installs from that spec",
                        dependent()
                    )
                } else {
                    // An override that swaps the spec for a registry one
                    // makes npm install the registry release instead (#490).
                    if overrides
                        .replacement(packages, from, dep_name, spec)
                        .is_some_and(|replacement| npm_spec_is_registry(&replacement))
                    {
                        continue;
                    }
                    format!(
                        "{} depends on it as {spec:?}, which npm installs from that spec",
                        dependent()
                    )
                };
                let Some(target) = resolve_edge(packages, from, dep_name) else {
                    continue;
                };
                note(target, reason, override_only);
            }
        }
    }
    out
}

/// The `(name, version)` of the source directory an npm `packages` link
/// entry points at: the entry its `resolved` path names,
/// by that entry's `name` field, else its folder name, which keeps an
/// `@scope/` parent as npm's `nameFromFolder` does (npm omits `name` when
/// they agree). `None` when the lock records no version.
pub(crate) fn npm_link_source_identity<'a>(
    lock: &'a Value,
    link: &'a Value,
) -> Option<(&'a str, &'a str)> {
    let resolved = link.get("resolved")?.as_str()?;
    let source = lock.get("packages")?.get(resolved)?;
    let version = source.get("version")?.as_str()?;
    let name = source
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_else(|| name_from_folder(resolved));
    Some((name, version))
}

/// A package's name from its folder path, as npm's `nameFromFolder` reads
/// it: the last segment, keeping an `@scope/` parent.
fn name_from_folder(path: &str) -> &str {
    let Some((parent, base)) = path.rsplit_once('/') else {
        return path;
    };
    let scope = parent.rsplit('/').next().unwrap_or(parent);
    if scope.starts_with('@') {
        &path[parent.len() - scope.len()..]
    } else {
        base
    }
}

/// Every `packages` key installed beneath a package that ships its own
/// `npm-shrinkwrap.json` (the lock marks that ancestor `"hasShrinkwrap":
/// true`, e.g. `firebase-tools`, `netlify-cli`), mapped to the outermost
/// such ancestor's key (#753). npm 7–11 install that subtree from the
/// dependency's own shrinkwrap at reify time and ignore the root lock's
/// entries for it, so a rewrite of one of them installs nothing (npm 12
/// honors the root lock, but the files cannot tell which npm installs).
/// The rewriters skip these entries loudly and lockfile discovery never
/// attests them. Empty for a lock without `packages`: a lockfileVersion 1
/// lock does not record `hasShrinkwrap`.
pub(crate) fn npm_shrinkwrapped_entries(lock: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(packages) = lock.get("packages").and_then(Value::as_object) else {
        return out;
    };
    let ships_shrinkwrap = |key: &str| {
        packages
            .get(key)
            .and_then(|entry| entry.get("hasShrinkwrap"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    for key in packages.keys() {
        // Each `/node_modules/` segment closes an enclosing package's path,
        // outermost first.
        let ancestor = key
            .match_indices("/node_modules/")
            .map(|(at, _)| &key[..at])
            .find(|prefix| ships_shrinkwrap(prefix));
        if let Some(ancestor) = ancestor {
            out.insert(key.clone(), ancestor.to_string());
        }
    }
    out
}

/// The `packages` key node's module lookup picks for `dep_name` required
/// from the package at `from`: `<from>/node_modules/<dep>`, then the same
/// under each ancestor directory, up to the project root.
fn resolve_edge(
    packages: &serde_json::Map<String, Value>,
    from: &str,
    dep_name: &str,
) -> Option<String> {
    let mut dir = from;
    loop {
        let candidate = if dir.is_empty() {
            format!("node_modules/{dep_name}")
        } else {
            format!("{dir}/node_modules/{dep_name}")
        };
        if packages.contains_key(&candidate) {
            return Some(candidate);
        }
        if dir.is_empty() {
            return None;
        }
        dir = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
}

/// A lock `resolved` that is a git or local source rather than a tarball
/// url (see the module docs for socket-patch's own `file:` wiring).
fn resolved_is_non_registry(resolved: &str) -> bool {
    const GIT: [&str; 7] = [
        "git+",
        "git:",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
        "gist:",
    ];
    if GIT.iter().any(|p| resolved.starts_with(p)) {
        return true;
    }
    match resolved.strip_prefix("file:") {
        Some(path) => !path
            .trim_start_matches("./")
            .strip_prefix(SOCKET_DIR)
            .is_some_and(|rest| rest.starts_with("/vendor/")),
        None => false,
    }
}

/// Whether npm resolves `spec` against the registry: a version, a semver
/// range, a dist-tag, or an `npm:` alias of one. Everything else (git,
/// GitHub shorthand, a url, a path, a tarball file name) is installed from
/// the spec itself. Mirrors npm-package-arg's classification.
pub(crate) fn npm_spec_is_registry(spec: &str) -> bool {
    let spec = spec.trim();
    if let Some(alias) = spec.strip_prefix("npm:") {
        // `npm:name`, `npm:name@range`, `npm:@scope/name@range`.
        let unscoped = alias.strip_prefix('@').unwrap_or(alias);
        return match unscoped.split_once('@') {
            Some((_, range)) => npm_spec_is_registry(range),
            None => true,
        };
    }
    // A scheme (`git+ssh:`, `github:`, `https:`, `file:`, a `C:` drive), a
    // path (`./x`, `../x`, `/x`, `~/x`), GitHub shorthand (`user/repo`) or
    // a tarball file name. No semver range or dist-tag contains ':' or '/'.
    if spec.contains(':') || spec.contains('/') || spec.contains('\\') {
        return false;
    }
    if spec.starts_with('.') {
        return false;
    }
    let has_suffix = |suffix: &str| {
        spec.len() >= suffix.len()
            && spec.as_bytes()[spec.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
    };
    !(has_suffix(".tgz") || has_suffix(".tar.gz") || has_suffix(".tar"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// #753: every entry under a `hasShrinkwrap` package maps to that
    /// (outermost) package; the package itself, its siblings and workspace
    /// members' own entries do not.
    #[test]
    fn shrinkwrapped_entries_are_the_descendants_of_a_has_shrinkwrap_package() {
        let lock = json!({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/@bh/sw": { "version": "1.0.0", "hasShrinkwrap": true },
                "node_modules/@bh/sw/node_modules/left-pad": { "version": "1.3.0" },
                "node_modules/@bh/sw/node_modules/a": { "version": "1.0.0", "hasShrinkwrap": true },
                "node_modules/@bh/sw/node_modules/a/node_modules/b": { "version": "1.0.0" },
                "node_modules/left-pad": { "version": "1.1.3" },
                "node_modules/other": { "version": "1.0.0", "hasShrinkwrap": false },
                "node_modules/other/node_modules/left-pad": { "version": "1.3.0" },
                "packages/ws": { "version": "1.0.0" },
                "packages/ws/node_modules/left-pad": { "version": "1.3.0" }
            }
        });
        let got = npm_shrinkwrapped_entries(&lock);
        let want: BTreeMap<String, String> = [
            (
                "node_modules/@bh/sw/node_modules/left-pad",
                "node_modules/@bh/sw",
            ),
            ("node_modules/@bh/sw/node_modules/a", "node_modules/@bh/sw"),
            (
                "node_modules/@bh/sw/node_modules/a/node_modules/b",
                "node_modules/@bh/sw",
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(got, want);
        assert!(npm_shrinkwrapped_entries(&json!({"dependencies": {}})).is_empty());
    }

    #[test]
    fn registry_specs_are_recognized() {
        for spec in [
            "",
            "*",
            "1.3.0",
            "^1.3.0",
            "~1.3.0",
            ">=1 <2",
            "1.x || 2",
            "latest",
            "next",
            "npm:left-pad@1.3.0",
            "npm:@scope/pad@^1",
            "npm:left-pad",
        ] {
            assert!(npm_spec_is_registry(spec), "{spec:?} is a registry spec");
        }
    }

    #[test]
    fn non_registry_specs_are_recognized() {
        for spec in [
            "github:stevemao/left-pad#v1.3.0",
            "stevemao/left-pad",
            "stevemao/left-pad#v1.3.0",
            "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba",
            "git+https://github.com/stevemao/left-pad.git",
            "git://github.com/stevemao/left-pad.git",
            "gitlab:user/repo",
            "bitbucket:user/repo",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "http://example.com/left-pad.tgz",
            "file:../left-pad-1.3.0.tgz",
            "file:vendor/left-pad",
            "./left-pad",
            "../left-pad",
            "/abs/left-pad",
            "~/left-pad",
            "left-pad-1.3.0.tgz",
            "left-pad-1.3.0.TGZ",
            "left-pad-1.3.0.Tar.Gz",
            "left-pad-1.3.0.tar",
            "C:\\pkgs\\left-pad.tgz",
            "npm:left-pad@github:stevemao/left-pad",
        ] {
            assert!(
                !npm_spec_is_registry(spec),
                "{spec:?} is not a registry spec"
            );
        }
    }

    /// socket-patch's own vendored wiring (with or without `./`) is not a
    /// local source; any other `file:` path, git and git hosts are.
    #[test]
    fn non_registry_resolved_spares_only_socket_vendor_paths() {
        for resolved in [
            "file:.socket/vendor/npm/u/left-pad-1.3.0.tgz",
            "file:./.socket/vendor/npm/u/left-pad-1.3.0.tgz",
            "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        ] {
            assert!(!resolved_is_non_registry(resolved), "{resolved:?}");
        }
        for resolved in [
            "file:.socketx/vendor/left-pad-1.3.0.tgz",
            "file:.socket/vendorx/left-pad-1.3.0.tgz",
            "file:.socket",
            "file:../left-pad",
            "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba",
            "github:stevemao/left-pad",
        ] {
            assert!(resolved_is_non_registry(resolved), "{resolved:?}");
        }
    }

    fn lock(packages: Value) -> Value {
        json!({ "lockfileVersion": 3, "packages": packages })
    }

    #[test]
    fn a_direct_git_dependency_is_non_registry() {
        let lock = lock(json!({
            "": { "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" } },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba"
            }
        }));
        let found = npm_non_registry_entries(&lock, &NpmOverrides::default());
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn a_rewired_git_dependency_is_still_non_registry_by_its_spec() {
        // After a rewrite the entry's `resolved` is a hosted url or our own
        // `file:.socket/vendor/…` tarball; the dependent's spec still says git.
        for resolved in [
            "https://patch.socket.dev/npm/left-pad/-/left-pad-1.3.0.tgz",
            "file:.socket/vendor/npm/11111111-2222-4333-8444-555555555555/left-pad-1.3.0.tgz",
        ] {
            let lock = lock(json!({
                "": { "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" } },
                "node_modules/left-pad": { "version": "1.3.0", "resolved": resolved }
            }));
            assert!(npm_non_registry_entries(&lock, &NpmOverrides::default())
                .contains_key("node_modules/left-pad"));
        }
    }

    #[test]
    fn a_remote_tarball_dependency_is_non_registry() {
        // The url is the registry's own tarball, but npm installs it from
        // the spec: only the dependent's spec tells the two apart.
        let url = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        let lock = lock(json!({
            "": { "dependencies": { "left-pad": url } },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": url }
        }));
        assert!(npm_non_registry_entries(&lock, &NpmOverrides::default())
            .contains_key("node_modules/left-pad"));
    }

    #[test]
    fn a_file_tarball_dependency_is_non_registry() {
        let lock = lock(json!({
            "": { "dependencies": { "left-pad": "file:../left-pad-1.3.0.tgz" } },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "file:../left-pad-1.3.0.tgz"
            }
        }));
        assert!(npm_non_registry_entries(&lock, &NpmOverrides::default())
            .contains_key("node_modules/left-pad"));
    }

    #[test]
    fn transitive_edges_resolve_with_node_lookup_order() {
        // `a` depends on left-pad from git and gets its own nested copy;
        // the hoisted copy the root depends on is a registry install.
        let lock = lock(json!({
            "": { "dependencies": { "a": "^1.0.0", "left-pad": "^1.3.0" } },
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
            },
            "node_modules/a/node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "git+ssh://git@github.com/stevemao/left-pad.git#ff8e7ba"
            },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
            }
        }));
        let found = npm_non_registry_entries(&lock, &NpmOverrides::default());
        assert!(found.contains_key("node_modules/a/node_modules/left-pad"));
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
        assert!(!found.contains_key("node_modules/a"));
    }

    #[test]
    fn a_workspace_member_edge_walks_up_to_the_hoisted_copy() {
        let url = "https://example.com/left-pad-1.3.0.tgz";
        let lock = lock(json!({
            "": { "workspaces": ["packages/*"] },
            "packages/app": { "dependencies": { "left-pad": url } },
            "node_modules/app": { "resolved": "packages/app", "link": true },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": url }
        }));
        assert!(npm_non_registry_entries(&lock, &NpmOverrides::default())
            .contains_key("node_modules/left-pad"));
    }

    #[test]
    fn registry_dependencies_are_not_flagged() {
        let lock = lock(json!({
            "": { "dependencies": { "left-pad": "1.3.0", "alias": "npm:left-pad@1.3.0" } },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
            },
            "node_modules/alias": {
                "name": "left-pad",
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
            }
        }));
        assert!(npm_non_registry_entries(&lock, &NpmOverrides::default()).is_empty());
    }

    /// The #490 lock: `pkga` depends on left-pad from git, the project
    /// overrides it, and npm installs the registry release.
    fn overridden_git_lock(left_pad_resolved: &str) -> Value {
        lock(json!({
            "": { "dependencies": { "pkga": "file:pkga-1.0.0.tgz" } },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": left_pad_resolved,
                "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="
            },
            "node_modules/pkga": {
                "version": "1.0.0",
                "resolved": "file:pkga-1.0.0.tgz",
                "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
            }
        }))
    }

    fn manifest(overrides: Value) -> NpmOverrides {
        NpmOverrides::from_manifest(&json!({
            "name": "app",
            "dependencies": { "pkga": "file:pkga-1.0.0.tgz", "left-pad": "1.3.0" },
            "overrides": overrides
        }))
    }

    const REGISTRY_TGZ: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";

    #[test]
    fn issue_490_a_registry_override_of_a_git_edge_is_a_registry_install() {
        // Fresh lock, and the lock after a hosted redirect.
        for resolved in [
            REGISTRY_TGZ,
            "https://patch.socket.dev/npm/left-pad/-/left-pad-1.3.0.tgz",
        ] {
            let lock = overridden_git_lock(resolved);
            for overrides in [
                json!({ "left-pad": "1.3.0" }),
                json!({ "left-pad": "^1.3.0" }),
                json!({ "left-pad": { ".": "1.3.0" } }),
                json!({ "left-pad": "$left-pad" }),
                json!({ "pkga": { "left-pad": "1.3.0" } }),
                json!({ "pkga@1.0.0": { "left-pad": "1.3.0" } }),
                json!({ "left-pad@github:stevemao/left-pad#v1.3.0": "1.3.0" }),
            ] {
                let found = npm_non_registry_entries(&lock, &manifest(overrides.clone()));
                assert!(
                    !found.contains_key("node_modules/left-pad"),
                    "{overrides} / {resolved}: {found:?}"
                );
                // The dependent itself is still a `file:` install.
                assert!(found.contains_key("node_modules/pkga"), "{found:?}");
            }
        }
    }

    #[test]
    fn issue_490_overrides_that_do_not_clearly_apply_keep_the_edge() {
        let lock = overridden_git_lock(REGISTRY_TGZ);
        for overrides in [
            // No override at all (the #326 case).
            json!({}),
            // Scoped under a package that isn't on the dependent's chain.
            json!({ "other": { "left-pad": "1.3.0" } }),
            // A parent selector for another version of the dependent.
            json!({ "pkga@2.0.0": { "left-pad": "1.3.0" } }),
            // A selector naming a different spec.
            json!({ "left-pad@1.2.0": "1.3.0" }),
            // An override to another non-registry source.
            json!({ "left-pad": "github:someone/left-pad" }),
            json!({ "left-pad": "file:../left-pad" }),
            // A `$` reference to a dependency the root doesn't declare.
            json!({ "left-pad": "$missing" }),
            // An object rule without its own `"."` spec.
            json!({ "left-pad": { "other": "1.0.0" } }),
            // A different package's override.
            json!({ "right-pad": "1.0.0" }),
        ] {
            let found = npm_non_registry_entries(&lock, &manifest(overrides.clone()));
            assert!(
                found.contains_key("node_modules/left-pad"),
                "{overrides}: {found:?}"
            );
        }
    }

    #[test]
    fn issue_490_the_innermost_override_wins() {
        let lock = overridden_git_lock(REGISTRY_TGZ);
        // Top level says registry, but the rule scoped to pkga says git.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({
                "left-pad": "1.3.0",
                "pkga": { "left-pad": "github:someone/left-pad" }
            })),
        );
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
        // And the other way round.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({
                "left-pad": "github:someone/left-pad",
                "pkga": { "left-pad": "1.3.0" }
            })),
        );
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn issue_490_the_closest_ancestor_rule_wins_whatever_the_key_order() {
        // `@scope/b` under `a` depends on left-pad from git. Rules scoped to
        // `a` (farther) and `@scope/b` (closer) sit at the same nesting
        // depth; the closer one decides, in either key order.
        let lock = lock(json!({
            "": { "dependencies": { "a": "^1.0.0" } },
            "node_modules/a": { "version": "1.0.0", "resolved": REGISTRY_TGZ },
            "node_modules/a/node_modules/@scope/b": {
                "version": "2.0.0",
                "resolved": REGISTRY_TGZ,
                "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
            },
            "node_modules/a/node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": REGISTRY_TGZ
            }
        }));
        let key = "node_modules/a/node_modules/left-pad";
        let found = |overrides: Value| {
            npm_non_registry_entries(
                &lock,
                &NpmOverrides::from_manifest(&json!({ "overrides": overrides })),
            )
            .contains_key(key)
        };
        for (closer, farther, non_registry) in [
            ("github:someone/left-pad", "1.3.0", true),
            ("1.3.0", "github:someone/left-pad", false),
        ] {
            // `@scope/b` sorts before `a`, so the farther rule is visited
            // last; swapping which ancestor holds the registry spec covers
            // both outcomes.
            assert_eq!(
                found(json!({
                    "@scope/b": { "left-pad": closer },
                    "a": { "left-pad": farther }
                })),
                non_registry,
                "closer {closer} / farther {farther}"
            );
        }
    }

    #[test]
    fn issue_490_equally_close_rules_that_disagree_keep_the_edge() {
        let lock = overridden_git_lock(REGISTRY_TGZ);
        // `pkga` and `pkga@1.0.0` both scope to the dependent at the same
        // depth: npm's pick between them isn't modelled, so stay cautious.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({
                "pkga": { "left-pad": "1.3.0" },
                "pkga@1.0.0": { "left-pad": "github:someone/left-pad" }
            })),
        );
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
        // Agreeing rules are fine.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({
                "pkga": { "left-pad": "1.3.0" },
                "pkga@1.0.0": { "left-pad": "1.3.0" }
            })),
        );
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn issue_490_wildcard_and_empty_overrides_leave_the_raw_spec() {
        // npm ignores a `*` (or empty) replacement, so the dependent's URL
        // or git spec stays in effect (npm 10.9.4 `edge.js`). Covered for a
        // remote-tarball spec and a git spec, with `"."` objects too.
        let url = REGISTRY_TGZ;
        let url_lock = lock(json!({
            "": { "dependencies": { "left-pad": url } },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": url }
        }));
        let git_lock = overridden_git_lock(REGISTRY_TGZ);
        for value in [json!("*"), json!(""), json!(" * "), json!({ ".": "*" })] {
            for (lock, label) in [(&url_lock, "url"), (&git_lock, "git")] {
                let found =
                    npm_non_registry_entries(lock, &manifest(json!({ "left-pad": value.clone() })));
                assert!(
                    found.contains_key("node_modules/left-pad"),
                    "{label} / {value}: {found:?}"
                );
            }
        }
        // A closer no-op shadows a farther registry rule, as in npm.
        let found = npm_non_registry_entries(
            &git_lock,
            &manifest(json!({ "left-pad": "1.3.0", "pkga": { "left-pad": "*" } })),
        );
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
        let found = npm_non_registry_entries(
            &git_lock,
            &manifest(json!({
                "left-pad": "1.3.0",
                "pkga": { "left-pad": { "nested": "1.0.0" } }
            })),
        );
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn issue_490_range_selectors_that_may_apply_keep_the_edge() {
        let lock = overridden_git_lock(REGISTRY_TGZ);
        let tgz = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for scoped in ["pkga@^1", "pkga@1.x", "pkga@>=1", "pkga@*", "pkga@1"] {
            // npm picks the narrower rule under `pkga@^1` (here a URL) over
            // the top-level registry rule, so the broader one can't clear
            // the edge while the selector is unevaluated.
            let found = npm_non_registry_entries(
                &lock,
                &manifest(json!({ "left-pad": "1.3.0", scoped: { "left-pad": tgz } })),
            );
            assert!(
                found.contains_key("node_modules/left-pad"),
                "{scoped}: {found:?}"
            );
        }
        // A range selector whose subtree never names the dependency, and an
        // exact selector for another version, don't block the clear.
        for overrides in [
            json!({ "left-pad": "1.3.0", "pkga@^1": { "other": "1.0.0" } }),
            json!({ "left-pad": "1.3.0", "pkga@2.0.0": { "left-pad": tgz } }),
        ] {
            let found = npm_non_registry_entries(&lock, &manifest(overrides.clone()));
            assert!(
                !found.contains_key("node_modules/left-pad"),
                "{overrides}: {found:?}"
            );
        }
        // A target selector other than the edge's own spec is unclear too.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({ "left-pad": "1.3.0", "left-pad@^1": "github:x/y" })),
        );
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn issue_490_exact_selectors_compare_without_build_metadata() {
        // The follow-up review probe: npm matches `pkga@1.0.0+build.1` to
        // the installed `pkga@1.0.0`, so its narrower URL rule wins over
        // the top-level registry rule and the edge stays non-registry.
        let lock = overridden_git_lock(REGISTRY_TGZ);
        let tgz = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        for scoped in ["pkga@1.0.0+build.1", "pkga@1.0.0+other"] {
            let found = npm_non_registry_entries(
                &lock,
                &manifest(json!({ "left-pad": "1.3.0", scoped: { "left-pad": tgz } })),
            );
            assert!(
                found.contains_key("node_modules/left-pad"),
                "{scoped}: {found:?}"
            );
            // And a registry rule under it applies as the exact match.
            let found = npm_non_registry_entries(
                &lock,
                &manifest(json!({ scoped: { "left-pad": "1.3.0" } })),
            );
            assert!(
                !found.contains_key("node_modules/left-pad"),
                "{scoped}: {found:?}"
            );
        }
        // A prerelease is a different version, so its rule can't apply.
        let found = npm_non_registry_entries(
            &lock,
            &manifest(json!({ "left-pad": "1.3.0", "pkga@1.0.0-beta.1": { "left-pad": tgz } })),
        );
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn exact_versions_are_told_from_ranges() {
        for exact in ["1.0.0", "10.2.33", "1.0.0-beta.1", "1.0.0+build.5"] {
            assert!(is_exact_version(exact), "{exact}");
        }
        for range in [
            "^1",
            "1",
            "1.x",
            "1.0",
            "~1.0.0",
            ">=1.0.0",
            "*",
            "1.0.0 || 2.0.0",
            "v1.0.0",
        ] {
            assert!(!is_exact_version(range), "{range}");
        }
    }

    #[test]
    fn issue_490_a_nested_dependent_matches_its_physical_ancestors() {
        // `@scope/b` under `a` depends on left-pad from git; the override is
        // scoped to `a`, two levels up.
        let lock = lock(json!({
            "": { "dependencies": { "a": "^1.0.0" } },
            "node_modules/a": { "version": "1.0.0", "resolved": REGISTRY_TGZ },
            "node_modules/a/node_modules/@scope/b": {
                "version": "2.0.0",
                "resolved": REGISTRY_TGZ,
                "dependencies": { "left-pad": "github:stevemao/left-pad#v1.3.0" }
            },
            "node_modules/a/node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": REGISTRY_TGZ
            }
        }));
        let scoped = |overrides: Value| {
            npm_non_registry_entries(
                &lock,
                &NpmOverrides::from_manifest(&json!({ "overrides": overrides })),
            )
        };
        let key = "node_modules/a/node_modules/left-pad";
        assert!(!scoped(json!({ "a": { "left-pad": "1.3.0" } })).contains_key(key));
        assert!(!scoped(json!({ "a": { "@scope/b": { "left-pad": "1.3.0" } } })).contains_key(key));
        assert!(!scoped(json!({ "@scope/b@2.0.0": { "left-pad": "1.3.0" } })).contains_key(key));
        // Out of order: `@scope/b` isn't an ancestor of `a`.
        assert!(scoped(json!({ "@scope/b": { "a": { "left-pad": "1.3.0" } } })).contains_key(key));
    }

    #[test]
    fn overrides_parse_from_manifest_text() {
        let lock = overridden_git_lock(REGISTRY_TGZ);
        let text = "\u{feff}{\"overrides\":{\"left-pad\":\"1.3.0\"}}";
        let found = npm_non_registry_entries(&lock, &NpmOverrides::from_manifest_text(text));
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
        // Unparseable: no overrides.
        let found = npm_non_registry_entries(&lock, &NpmOverrides::from_manifest_text("{"));
        assert!(found.contains_key("node_modules/left-pad"), "{found:?}");
    }

    #[test]
    fn selectors_split_scoped_names() {
        assert_eq!(split_selector("left-pad"), ("left-pad", None));
        assert_eq!(split_selector("left-pad@1"), ("left-pad", Some("1")));
        assert_eq!(split_selector("@s/pad"), ("@s/pad", None));
        assert_eq!(split_selector("@s/pad@^2"), ("@s/pad", Some("^2")));
    }

    /// The #1965 lock: `foo` (a `file:` tarball) depends on left-pad by a
    /// registry range, and the lock records a registry-looking `resolved`
    /// for it whatever the root overrides it to.
    fn overridden_range_lock(left_pad_resolved: &str) -> Value {
        lock(json!({
            "": { "dependencies": { "foo": "file:foo-1.0.0.tgz" } },
            "node_modules/foo": {
                "version": "1.0.0",
                "resolved": "file:foo-1.0.0.tgz",
                "dependencies": { "left-pad": "^1.3.0" }
            },
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": left_pad_resolved,
                "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="
            }
        }))
    }

    fn range_manifest(overrides: Value) -> NpmOverrides {
        NpmOverrides::from_manifest(&json!({
            "name": "app",
            "dependencies": {
                "foo": "file:foo-1.0.0.tgz",
                "url-pad": REGISTRY_TGZ,
                "reg-pad": "1.3.0"
            },
            "overrides": overrides
        }))
    }

    #[test]
    fn only_an_override_explains_the_source_until_another_edge_confirms_it() {
        let mut lock = overridden_range_lock(REGISTRY_TGZ);
        let rules = range_manifest(json!({ "foo": { "left-pad": "file:../pad" } }));
        let key = "node_modules/left-pad";
        let sources = npm_non_registry_sources(&lock, &rules);
        assert!(sources[key].override_only);

        lock["packages"]["node_modules/other"] = json!({
            "dependencies": { "left-pad": "file:../pad" }
        });
        let mixed = npm_non_registry_sources(&lock, &rules);
        assert!(!mixed[key].override_only);
        assert_eq!(mixed[key].reason, sources[key].reason);
    }

    #[test]
    fn issue_1965_an_override_of_a_registry_edge_to_a_url_is_non_registry() {
        // Fresh lock, after a hosted redirect, and after a vendored rewire:
        // npm installs the override spec, never the lock's `resolved`.
        for resolved in [
            REGISTRY_TGZ,
            "https://patch.socket.dev/npm/left-pad/-/left-pad-1.3.0.tgz",
            "file:.socket/vendor/npm/0123/left-pad-1.3.0.tgz",
        ] {
            let lock = overridden_range_lock(resolved);
            for overrides in [
                json!({ "left-pad": REGISTRY_TGZ }),
                json!({ "left-pad": "http://example.test/left-pad-1.3.0.tgz" }),
                json!({ "left-pad": { ".": REGISTRY_TGZ } }),
                json!({ "left-pad": "$url-pad" }),
                json!({ "foo": { "left-pad": REGISTRY_TGZ } }),
                json!({ "foo@1.0.0": { "left-pad": REGISTRY_TGZ } }),
                json!({ "left-pad@^1.3.0": REGISTRY_TGZ }),
                json!({ "left-pad": "github:someone/left-pad" }),
                json!({ "left-pad": "git+https://example.test/left-pad.git" }),
                json!({ "left-pad": "file:../left-pad" }),
                json!({ "left-pad": "./vendor/left-pad-1.3.0.tgz" }),
                json!({ "left-pad": "npm:other@https://example.test/x.tgz" }),
            ] {
                let found = npm_non_registry_entries(&lock, &range_manifest(overrides.clone()));
                let reason = found.get("node_modules/left-pad");
                assert!(reason.is_some(), "{overrides} / {resolved}: {found:?}");
                assert!(
                    reason.unwrap().contains("override"),
                    "{overrides}: {reason:?}"
                );
            }
        }
    }

    #[test]
    fn issue_1965_registry_and_no_op_overrides_of_a_registry_edge_stay_registry() {
        let lock = overridden_range_lock(REGISTRY_TGZ);
        for overrides in [
            json!({}),
            json!({ "left-pad": "1.3.0" }),
            json!({ "left-pad": "^1.3.0" }),
            json!({ "left-pad": "latest" }),
            json!({ "left-pad": "npm:left-pad@1.3.0" }),
            json!({ "left-pad": "$reg-pad" }),
            json!({ "left-pad": "*" }),
            json!({ "left-pad": "" }),
            json!({ "left-pad": { "nested": REGISTRY_TGZ } }),
            // Rules that don't apply to the edge.
            json!({ "right-pad": REGISTRY_TGZ }),
            json!({ "other": { "left-pad": REGISTRY_TGZ } }),
            json!({ "foo@2.0.0": { "left-pad": REGISTRY_TGZ } }),
            // A closer no-op shadows a farther URL rule, as in npm.
            json!({ "left-pad": REGISTRY_TGZ, "foo": { "left-pad": "*" } }),
            json!({ "left-pad": REGISTRY_TGZ, "foo": { "left-pad": "1.3.0" } }),
            // A selector for a different spec, with only registry values
            // anywhere for the package.
            json!({ "left-pad@1.2.0": "1.3.0" }),
        ] {
            let found = npm_non_registry_entries(&lock, &range_manifest(overrides.clone()));
            assert!(
                !found.contains_key("node_modules/left-pad"),
                "{overrides}: {found:?}"
            );
            // The `file:` dependent itself always counts.
            assert!(found.contains_key("node_modules/foo"), "{found:?}");
        }
    }

    #[test]
    fn issue_1965_an_unclear_override_that_may_swap_in_a_url_keeps_the_edge() {
        // npm's choice isn't modelled exactly here, and one candidate is a
        // URL, so the copy is left unpatched and reported, never attested.
        let lock = overridden_range_lock(REGISTRY_TGZ);
        for overrides in [
            // A target selector other than the edge's own spec.
            json!({ "left-pad@^1": REGISTRY_TGZ }),
            json!({ "left-pad@>=1.0.0": "github:someone/left-pad" }),
            // A range selector on the dependent around a URL rule.
            json!({ "foo@^1": { "left-pad": REGISTRY_TGZ } }),
            // Two equally close rules that disagree.
            json!({
                "foo": { "left-pad": "1.3.0" },
                "foo@1.0.0": { "left-pad": REGISTRY_TGZ }
            }),
            // An unresolvable `$` reference beside a URL rule.
            json!({ "left-pad": "$missing", "left-pad@^1": REGISTRY_TGZ }),
        ] {
            let found = npm_non_registry_entries(&lock, &range_manifest(overrides.clone()));
            assert!(
                found.contains_key("node_modules/left-pad"),
                "{overrides}: {found:?}"
            );
        }
    }

    #[test]
    fn issue_1965_a_url_override_scoped_to_a_workspace_member_is_non_registry() {
        // The Bugbot probe: npm reaches a workspace member through the
        // root's link edge, so a rule keyed by the member's name scopes to
        // its dependencies, hoisted or nested. Members are found by their
        // `name` field, their link entry's key, or their folder name.
        let lock_with = |member: Value| {
            lock(json!({
                "": { "name": "root", "workspaces": ["packages/*"] },
                "packages/app": member,
                "node_modules/app": { "resolved": "packages/app", "link": true },
                "packages/app/node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": REGISTRY_TGZ
                },
                "node_modules/other": {
                    "version": "1.0.0",
                    "resolved": REGISTRY_TGZ,
                    "dependencies": { "left-pad": "^1.0.0" }
                },
                "node_modules/left-pad": { "version": "1.3.0", "resolved": REGISTRY_TGZ }
            }))
        };
        let deps = json!({ "left-pad": "^1.3.0" });
        for member in [
            json!({ "name": "app", "version": "2.0.0", "dependencies": deps }),
            json!({ "version": "2.0.0", "dependencies": deps }),
        ] {
            let lock = lock_with(member.clone());
            for (scope, flagged) in [
                ("app", true),
                ("app@2.0.0", true),
                ("app@3.0.0", false),
                ("other-member", false),
            ] {
                let found = npm_non_registry_entries(
                    &lock,
                    &NpmOverrides::from_manifest(&json!({
                        "overrides": { scope: { "left-pad": REGISTRY_TGZ } }
                    })),
                );
                assert_eq!(
                    found.contains_key("packages/app/node_modules/left-pad"),
                    flagged,
                    "{scope} / {member}: {found:?}"
                );
                // `other`'s hoisted copy is outside the member's subtree.
                assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
            }
        }
    }

    #[test]
    fn issue_1965_a_workspace_member_is_named_as_npm_names_it() {
        // The second Bugbot probe: a scoped member without a `name` field
        // keeps its `@scope/` folder, and the root workspace link names it
        // even when a nested alias link to the same folder sorts first.
        let left_pad = json!({ "version": "1.3.0", "resolved": REGISTRY_TGZ });
        let deps = json!({ "left-pad": "^1.3.0" });
        let scoped = lock(json!({
            "": { "workspaces": ["packages/*"] },
            "packages/@s/app": { "version": "1.0.0", "dependencies": deps },
            "packages/@s/app/node_modules/left-pad": left_pad,
        }));
        let aliased = lock(json!({
            "": { "workspaces": ["packages/*"] },
            "node_modules/a/node_modules/alias": { "resolved": "packages/app", "link": true },
            "node_modules/app": { "resolved": "packages/app", "link": true },
            "packages/app": { "version": "1.0.0", "dependencies": deps },
            "packages/app/node_modules/left-pad": left_pad,
        }));
        for (lock, key, scope, flagged) in [
            (
                &scoped,
                "packages/@s/app/node_modules/left-pad",
                "@s/app",
                true,
            ),
            (
                &scoped,
                "packages/@s/app/node_modules/left-pad",
                "app",
                false,
            ),
            (&aliased, "packages/app/node_modules/left-pad", "app", true),
            (
                &aliased,
                "packages/app/node_modules/left-pad",
                "alias",
                false,
            ),
        ] {
            let found = npm_non_registry_entries(
                lock,
                &NpmOverrides::from_manifest(&json!({
                    "overrides": { scope: { "left-pad": REGISTRY_TGZ } }
                })),
            );
            assert_eq!(found.contains_key(key), flagged, "{scope}: {found:?}");
        }
    }

    #[test]
    fn issue_1965_a_url_override_of_a_nested_registry_edge_names_its_copy() {
        // The overridden copy is nested under its dependent; only that copy
        // is marked, not a hoisted registry copy of the same package.
        let lock = lock(json!({
            "": { "dependencies": { "a": "^1.0.0", "left-pad": "^1.3.0" } },
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": REGISTRY_TGZ,
                "dependencies": { "left-pad": "^1.0.0" }
            },
            "node_modules/a/node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": REGISTRY_TGZ
            },
            "node_modules/left-pad": { "version": "1.3.0", "resolved": REGISTRY_TGZ }
        }));
        let found = npm_non_registry_entries(
            &lock,
            &NpmOverrides::from_manifest(&json!({
                "dependencies": { "a": "^1.0.0", "left-pad": "^1.3.0" },
                "overrides": { "a": { "left-pad": REGISTRY_TGZ } }
            })),
        );
        assert!(
            found.contains_key("node_modules/a/node_modules/left-pad"),
            "{found:?}"
        );
        assert!(!found.contains_key("node_modules/left-pad"), "{found:?}");
    }
}
