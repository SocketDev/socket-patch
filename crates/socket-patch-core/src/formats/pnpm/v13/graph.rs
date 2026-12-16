//! Graph edits shared by registry routes and vendoring. A v13 package
//! owns its peer variants. Only references in dependency maps, including
//! explicit peer bindings, follow a package's new key. A peer's declared
//! range and arbitrary metadata are never references.

use super::super::version::override_applies;
use super::super::{classify_pnpm_key, PnpmKey};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

type Fields = Map<String, Value>;

#[derive(Clone, Debug)]
pub(crate) struct Graph {
    source: String,
    root: Value,
    // Where a rekeyed entry's unchanged fields came from.
    original_keys: BTreeMap<String, String>,
}

fn object(value: &Value) -> Result<&Fields, String> {
    value
        .as_object()
        .ok_or_else(|| "expected a v13 lockfile mapping".to_string())
}

fn map_mut(value: &mut Value) -> Result<&mut Fields, String> {
    value
        .as_object_mut()
        .ok_or_else(|| "expected a v13 lockfile mapping".to_string())
}

/// Insert a field before the indicated fields, preserving every other
/// field's order. In particular the order of overrides matters.
fn insert_before(fields: &mut Fields, key: &str, value: Value, before: &[&str]) {
    if !fields.contains_key(key) {
        let after: Vec<_> = fields
            .keys()
            .skip_while(|k| !before.contains(&k.as_str()))
            .cloned()
            .collect();
        fields.insert(key.to_string(), value);
        for k in after {
            let v = fields.shift_remove(&k).expect("key from this map");
            fields.insert(k, v);
        }
    } else {
        fields.insert(key.to_string(), value);
    }
}

pub(super) fn validate(text: &str) -> Result<Value, String> {
    let root = super::decode(text)?;
    if root["lockfileVersion"] != "13.0"
        || root.get("snapshots").is_some()
        || root.get("importers").is_some()
    {
        return Err("is not a v13 project document".into());
    }
    for section in ["settings", "projects", "packages", "time"] {
        if let Some(value) = root.get(section) {
            object(value)?;
        }
    }
    super::tar_integrity(text)?;
    if let Some(overrides) = root["settings"].get("overrides") {
        if object(overrides)?.values().any(|v| !v.is_string()) {
            return Err("has a non-string v13 override".into());
        }
    }
    // The span reader borrows the version and the package key. Do
    // not accept an escaped key it would see under another spelling.
    if super::version(text) != Some("13.0") {
        return Err("has no readable v13 lockfileVersion".into());
    }
    if let Some(entries) = root.get("packages") {
        let packages = super::section(text, "packages").ok_or("invalid v13 packages")?;
        for member in &packages.members {
            if !entries[&member.key].is_object()
                || super::literal(super::key_token(text, member)) != Some(&member.key)
            {
                return Err("has an unreadable v13 package key or entry".into());
            }
        }
    }
    Ok(root)
}

/// A directory dependency, including an injected workspace package,
/// records the effective declarations from its own package.json. A
/// file tarball also has a file: key but never records declarations.
fn directory<'a>(key: &'a str, package: &Value) -> Option<&'a str> {
    if package.get("integrity").is_some() || package["resolution"].get("tarball").is_some() {
        return None;
    }
    key.split_once("@file:").map(|(_, path)| path)
}

fn inside_workspace(path: &str) -> bool {
    path == "."
        || path
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && !part.contains(['\\', ':']))
}

pub(crate) fn catalog_name(spec: &str) -> Option<&str> {
    spec.strip_prefix("catalog:")
        .map(|name| if name.is_empty() { "default" } else { name })
}

impl Graph {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let root = validate(text)?;
        Ok(Self {
            source: text.to_string(),
            root,
            original_keys: BTreeMap::new(),
        })
    }

    pub(crate) fn tar_integrity(&self) -> bool {
        self.root["settings"]["integrityTarget"] == "tar"
    }

    pub(crate) fn render(&self) -> String {
        super::render::document(&self.source, &self.root, &self.original_keys)
    }

    pub(crate) fn packages(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.root["packages"].as_object().into_iter().flatten()
    }

    pub(crate) fn package(&self, key: &str) -> Option<&Value> {
        self.root["packages"].get(key)
    }

    /// Locations at which a restore can recover an effective specifier.
    /// Do not let an external directory in the lock select a manifest.
    pub(crate) fn declarations(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.root["projects"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, importer)| (key.as_str(), importer))
            .chain(
                self.packages()
                    .filter_map(|(key, package)| Some((directory(key, package)?, package))),
            )
            .filter(|(path, _)| inside_workspace(path))
    }

    pub(crate) fn has_directories(&self) -> bool {
        self.packages().any(|(key, p)| directory(key, p).is_some())
    }

    pub(crate) fn overrides(&self) -> impl Iterator<Item = (&str, &str)> {
        self.root["settings"]["overrides"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
    }

    pub(crate) fn set_overrides(&mut self, entries: Vec<(String, String)>) {
        if entries.is_empty() {
            if let Some(settings) = self.root["settings"].as_object_mut() {
                settings.shift_remove("overrides");
            }
            return;
        }
        if self.root.get("settings").is_none() {
            self.root["settings"] = Value::Object(Map::new());
        }
        let settings = self.root["settings"]
            .as_object_mut()
            .expect("checked during parse");
        let map = entries
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        insert_before(
            settings,
            "overrides",
            Value::Object(map),
            &[
                "packageExtensionsChecksum",
                "pnpmfileChecksum",
                "ignoredOptionalDependencies",
                "patchedDependencies",
            ],
        );
    }

    /// A versioned override consumes the catalog snapshot for this
    /// release. Keep just its range in the vendor ledger. Hosted routes
    /// have no such ledger and fall back to editing the resolution.
    pub(crate) fn take_catalogs(
        &mut self,
        name: &str,
        version: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        let mut ranges = BTreeMap::new();
        let Some(settings) = self.root.get_mut("settings") else {
            return Ok(ranges);
        };
        let Some(catalogs) = settings.get_mut("catalogs") else {
            return Ok(ranges);
        };
        let catalogs = map_mut(catalogs)?;
        for (id, entries) in catalogs.iter_mut() {
            let entries = map_mut(entries)?;
            let Some(dep) = entries.get(name) else {
                continue;
            };
            if dep.as_str().or_else(|| dep["version"].as_str()) != Some(version) {
                continue;
            }
            let range = match dep {
                Value::String(s) => s.as_str(),
                Value::Object(o) if o.len() == 2 => dep["specifier"]
                    .as_str()
                    .ok_or("missing catalog specifier")?,
                _ => return Err(format!("cannot rewrite catalog {id} for {name}")),
            };
            ranges.insert(id.clone(), range.to_string());
            entries.shift_remove(name);
        }
        for id in ranges.keys() {
            if object(&catalogs[id])?.is_empty() {
                catalogs.shift_remove(id);
            }
        }
        if !ranges.is_empty() && catalogs.is_empty() {
            map_mut(settings)?.shift_remove("catalogs");
        }
        Ok(ranges)
    }

    /// Rebuild just the selected catalog entry. Leave new catalog
    /// members alone and never replace a conflicting live snapshot.
    pub(crate) fn restore_catalog(
        &mut self,
        id: &str,
        name: &str,
        version: &str,
        range: &str,
    ) -> Result<(), String> {
        if range != version && override_applies(range, version) != Some(true) {
            return Err(format!("invalid recorded catalog range for {name}"));
        }
        let settings = map_mut(&mut self.root["settings"])?;
        if !settings.contains_key("catalogs") {
            insert_before(
                settings,
                "catalogs",
                Value::Object(Map::new()),
                &[
                    "overrides",
                    "packageExtensionsChecksum",
                    "pnpmfileChecksum",
                    "ignoredOptionalDependencies",
                    "patchedDependencies",
                ],
            );
        }
        let catalogs = map_mut(&mut settings["catalogs"])?;
        let entries = map_mut(
            catalogs
                .entry(id)
                .or_insert_with(|| Value::Object(Map::new())),
        )?;
        let expected = project_dep(&Value::Null, range, version);
        if entries.get(name).is_some_and(|live| live != &expected) {
            return Err(format!("catalog {id} has changed for {name}"));
        }
        entries.insert(name.to_string(), expected);
        entries.sort_keys();
        catalogs.sort_keys();
        Ok(())
    }

    /// Return the old and new specifiers for the declarations we move.
    /// A later restore can use those even when the manifest is unavailable.
    pub(crate) fn move_release(
        &mut self,
        change: &Move<'_>,
        mut entry: Value,
    ) -> Result<BTreeMap<String, (String, String)>, String> {
        let from_key = format!("{}@{}", change.name, change.from);
        let to_key = format!("{}@{}", change.name, change.to);
        let mut specs = BTreeMap::new();
        if change.from != change.to {
            if self.package(&to_key).is_some() {
                return Err(format!("already has a package named {to_key}"));
            }
            // pnpm 12's opt-in v13 format can still use the v9 peer
            // resolver. Dedupe may have collapsed an absent optional
            // peer into a resolved one. Overriding the provider can then
            // recreate the original registry release beside our pin.
            let settings = &self.root["settings"];
            let deduped_peers = settings["dedupePeerDependents"]
                .as_bool()
                .unwrap_or_else(|| settings.get("addMissingPeerTypes").is_none());
            if deduped_peers && change.from == change.version {
                for (key, package) in self.packages() {
                    let peer = &package["peerDependencies"][change.name];
                    if peer["optional"] == true && peer["version"] == change.version {
                        return Err(format!("installs {from_key} as an optional peer of {key} with peer deduplication"));
                    }
                }
            }
            if let Some(catalogs) = self.root["settings"].get("catalogs") {
                for catalog in object(catalogs)?.values() {
                    for (name, dep) in object(catalog)? {
                        let version = dep["version"].as_str().or_else(|| dep.as_str());
                        if (name == change.name && version == Some(change.from))
                            || version.and_then(|v| v.strip_prefix("npm:")) == Some(&from_key)
                        {
                            return Err(format!("resolves {from_key} through a pnpm catalog"));
                        }
                    }
                }
            }
            if let Some(projects) = self.root.get_mut("projects") {
                for (project, importer) in map_mut(projects)? {
                    change.project(project, importer, false, &mut specs)?;
                }
            }
            if let Some(time) = self.root.get_mut("time") {
                let time = map_mut(time)?;
                if let Some(value) = time.shift_remove(&from_key) {
                    time.insert(to_key.clone(), value);
                    time.sort_keys();
                }
            }
        }
        let packages = map_mut(&mut self.root["packages"])?;
        packages
            .shift_remove(&from_key)
            .ok_or_else(|| format!("has no entry for {from_key}"))?;
        for (key, package) in packages.iter_mut() {
            if let Some(path) = directory(key, package) {
                change.project(path, package, true, &mut specs)?;
            }
            if change.from != change.to {
                change.package(key, package, false)?;
            }
        }
        if change.from != change.to {
            change.package(&to_key, &mut entry, true)?;
            let original = self.original_keys.remove(&from_key).unwrap_or(from_key);
            if original != to_key {
                self.original_keys.insert(to_key.clone(), original);
            }
        }
        packages.insert(to_key, entry);
        packages.sort_keys();
        Ok(specs)
    }
}

/// Search only resolved edges, including the peer bindings for a given
/// instance. A string-valued peer dependency is just a declared range.
pub(crate) fn find_reference<'a>(
    package: &'a Value,
    matches: &impl Fn(&str, &str) -> bool,
) -> Option<(&'a str, &'a str)> {
    fn edge<'a>(
        name: &'a str,
        dep: &'a Value,
        peer: bool,
        matches: &impl Fn(&str, &str) -> bool,
    ) -> Option<(&'a str, &'a str)> {
        let version = dep["version"]
            .as_str()
            .or_else(|| (!peer).then(|| dep.as_str()).flatten());
        if let Some(version) = version.filter(|v| matches(name, v)) {
            return Some((name, version));
        }
        dep["with"]
            .as_object()?
            .iter()
            .find_map(|(n, d)| edge(n, d, false, matches))
    }
    for item in
        std::iter::once(package).chain(package["snapshots"].as_array().into_iter().flatten())
    {
        for group in ["dependencies", "optionalDependencies", "peerDependencies"] {
            if let Some(edges) = item[group].as_object() {
                if let Some(found) = edges
                    .iter()
                    .find_map(|(n, d)| edge(n, d, group == "peerDependencies", matches))
                {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Metadata of a file or registry tarball, retaining all the original
/// dependency maps. The stored integrity covers the tarball itself.
pub(crate) fn repoint(
    entry: &Value,
    integrity: &str,
    tarball: &str,
    file_version: Option<&str>,
) -> Result<Value, String> {
    let old = object(entry)?;
    if old.contains_key("revision") {
        return Err(format!("entry {}", super::super::grammar::REVISION_PIN));
    }
    if old.get("integrity").and_then(Value::as_str).is_none()
        || old.get("resolution").is_some_and(|v| {
            !v.as_object()
                .is_some_and(|r| r.len() == 1 && r.get("tarball").is_some_and(Value::is_string))
        })
    {
        return Err("does not have a registry integrity or a simple tarball resolution".into());
    }
    let mut fields = Map::new();
    fields.insert("resolution".into(), serde_json::json!({"tarball": tarball}));
    fields.insert("integrity".into(), Value::from(integrity));
    if let Some(version) = file_version {
        fields.insert("version".into(), Value::from(version));
    }
    for (key, value) in old {
        if !matches!(
            key.as_str(),
            "resolution" | "integrity" | "version" | "deprecated" | "revision"
        ) {
            fields.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Object(fields))
}

pub(crate) enum Direction<'a> {
    /// Use the override's specifier (relative to each project for files).
    Override,
    /// A directory's recorded specifier is the override expanded against
    /// the checkout root. The version is always the root-relative file: id.
    Vendor {
        directory: Option<&'a str>,
        catalogs: &'a BTreeMap<String, String>,
    },
    /// Undo the override. A project's original specifier is no longer in
    /// the lock, so the caller supplies it from its manifest or ledger.
    Restore(&'a dyn Fn(&str, &str) -> Option<String>),
}

pub(crate) struct Move<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) from: &'a str,
    pub(crate) to: &'a str,
    pub(crate) direction: Direction<'a>,
}

impl Move<'_> {
    fn alias(&self, value: &str) -> bool {
        value
            .strip_prefix("npm:")
            .unwrap_or(value)
            .strip_prefix(self.name)
            .and_then(|s| s.strip_prefix('@'))
            == Some(self.from)
    }

    fn project(
        &self,
        project: &str,
        importer: &mut Value,
        is_directory: bool,
        specs: &mut BTreeMap<String, (String, String)>,
    ) -> Result<(), String> {
        for group in ["dependencies", "devDependencies", "optionalDependencies"] {
            let Some(deps) = importer.get_mut(group) else {
                continue;
            };
            for (name, dep) in map_mut(deps)? {
                if is_directory {
                    // A version-only map refers to a snapshot. The package
                    // walker handles it and any explicit peer bindings.
                    if !dep.is_string() && dep.get("specifier").is_none() {
                        continue;
                    }
                } else {
                    self.bindings(dep)?;
                }
                let spec = dep
                    .as_str()
                    .or_else(|| dep["specifier"].as_str())
                    .ok_or_else(|| format!("has no specifier for {name} in project {project}"))?;
                let current = dep["version"].as_str().unwrap_or(spec);
                if self.alias(current) {
                    return Err(format!(
                        "installs {}@{} under another name ({name})",
                        self.name, self.version
                    ));
                }
                if name != self.name {
                    continue;
                }
                // The name of a catalog is the whole project specifier.
                // The range and resolution live in settings.catalogs.
                let catalog_range = match self.direction {
                    Direction::Vendor { catalogs, .. } if current == spec => {
                        catalog_name(spec).and_then(|id| catalogs.get(id))
                    }
                    _ => None,
                };
                let range = catalog_range.map_or(spec, String::as_str);
                let hit = current == self.from || catalog_range.is_some();
                if !matches!(self.direction, Direction::Restore(_))
                    && self.from == self.version
                    && range != self.version
                    && override_applies(range, self.version) != Some(hit)
                {
                    return Err(format!(
                        "cannot override {name}@{} for project {project} with specifier {spec}",
                        self.version
                    ));
                }
                if !hit {
                    continue;
                }
                if !inside_workspace(project) {
                    return Err(format!(
                        "cannot locate the manifest for {name} in project {project}"
                    ));
                }
                let new_spec = match self.direction {
                    Direction::Vendor {
                        directory: Some(absolute),
                        ..
                    } if is_directory => absolute.to_owned(),
                    Direction::Override | Direction::Vendor { .. } => {
                        match self.to.strip_prefix("file:") {
                            Some(path) if project != "." => {
                                format!("file:{}{path}", "../".repeat(project.split('/').count()))
                            }
                            _ => self.to.to_string(),
                        }
                    }
                    Direction::Restore(read) => read(project, name).ok_or_else(|| {
                        format!("cannot recover the specifier of {name} in project {project}")
                    })?,
                };
                if self.from == self.to && spec == new_spec {
                    continue;
                }
                if specs
                    .insert(project.to_string(), (spec.to_string(), new_spec.clone()))
                    .is_some_and(|(original, _)| original != spec)
                {
                    return Err(format!(
                        "has conflicting specifiers for {name} in project {project}"
                    ));
                }
                *dep = project_dep(dep, &new_spec, self.to);
            }
        }
        Ok(())
    }

    /// Peer bindings may themselves select a provider with explicit
    /// bindings. A string in peerDependencies is only a declaration.
    fn bindings(&self, dep: &mut Value) -> Result<bool, String> {
        let Some(bindings) = dep.get_mut("with") else {
            return Ok(false);
        };
        let mut changed = false;
        for (name, dep) in map_mut(bindings)? {
            changed |= self.reference(name, dep, false)?;
        }
        Ok(changed)
    }

    fn reference(&self, name: &str, dep: &mut Value, peer: bool) -> Result<bool, String> {
        let changed = self.bindings(dep)?;
        if peer && dep.is_string() {
            return Ok(changed);
        }
        let current = if dep.is_string() {
            dep
        } else {
            let Some(version) = dep.get_mut("version") else {
                return Ok(changed);
            };
            version
        };
        let version = current.as_str().ok_or("expected a dependency version")?;
        if self.alias(version) {
            return Err(format!(
                "installs {}@{} under another name ({name})",
                self.name, self.version
            ));
        }
        if name == self.name && version == self.from {
            *current = Value::from(self.to);
            return Ok(true);
        }
        Ok(changed)
    }

    fn package(&self, key: &str, package: &mut Value, moved: bool) -> Result<(), String> {
        let mut peer_changed = self.edges(package)?;
        if let Some(snapshots) = package.get_mut("snapshots") {
            let snapshots = snapshots
                .as_array_mut()
                .ok_or("expected a v13 snapshots list")?;
            for snapshot in snapshots.iter_mut() {
                peer_changed |= self.edges(snapshot)?;
            }
            if peer_changed {
                snapshots.sort_by_cached_key(peer_key);
            }
        }
        // pnpm takes the package metadata from the first peer instance
        // in key order. A protocol in that key needs a version. The named
        // registry and file entries themselves have their own spelling.
        if (moved || peer_changed) && !key.contains(':') {
            if let PnpmKey::Registry { version, .. } = classify_pnpm_key(key) {
                let explicit = has_protocol_peer(package)
                    || package["snapshots"]
                        .as_array()
                        .is_some_and(|snapshots| snapshots.first().is_some_and(has_protocol_peer));
                let fields = map_mut(package)?;
                if explicit {
                    let after: Vec<_> = fields
                        .keys()
                        .filter(|k| {
                            !matches!(
                                k.as_str(),
                                "resolution" | "integrity" | "revision" | "version"
                            )
                        })
                        .cloned()
                        .collect();
                    insert_before(
                        fields,
                        "version",
                        Value::from(version),
                        &after.iter().map(String::as_str).collect::<Vec<_>>(),
                    );
                } else if fields.get("version").and_then(Value::as_str) == Some(version) {
                    fields.shift_remove("version");
                }
            }
        }
        Ok(())
    }

    fn edges(&self, package: &mut Value) -> Result<bool, String> {
        let mut peer_changed = false;
        for group in ["dependencies", "optionalDependencies", "peerDependencies"] {
            let peer = group == "peerDependencies";
            let Some(deps) = package.get_mut(group) else {
                continue;
            };
            for (name, dep) in map_mut(deps)? {
                if self.reference(name, dep, peer)? {
                    peer_changed |= peer;
                }
            }
        }
        Ok(peer_changed)
    }
}

fn has_protocol_peer(package: &Value) -> bool {
    package["peerDependencies"]
        .as_object()
        .into_iter()
        .flat_map(|p| p.values())
        .any(|dep| dep["version"].as_str().is_some_and(|v| v.contains(':')))
}

/// pnpm serializes variants in the order of their full peer-suffixed keys.
/// A change to a provider can move its variant past a sibling release.
fn peer_key(snapshot: &Value) -> String {
    let mut key = String::new();
    for (name, peer) in snapshot["peerDependencies"]
        .as_object()
        .into_iter()
        .flatten()
    {
        if let Some(version) = peer["version"].as_str() {
            key.push_str(&format!("({name}@{version})"));
        }
    }
    key
}

fn project_dep(dep: &Value, spec: &str, version: &str) -> Value {
    let mut fields = Map::new();
    fields.insert("specifier".to_string(), Value::from(spec));
    if spec != version && catalog_name(spec).is_none() {
        fields.insert("version".to_string(), Value::from(version));
    }
    for (key, value) in dep.as_object().into_iter().flatten() {
        if !matches!(key.as_str(), "specifier" | "version") {
            fields.insert(key.clone(), value.clone());
        }
    }
    if fields.len() == 1 {
        Value::from(spec)
    } else {
        Value::Object(fields)
    }
}
