//! The dependencies a berry project declares in `.yarnrc.yml`, which the
//! lock's dependency maps do not spell the way the lock keys them.
//!
//! * Catalogs (yarn 4.10+): a workspace declares a catalog dependency as
//!   `name@catalog:` (or `name@catalog:<named>`), and its lock stanza
//!   keeps that spelling. Yarn resolves it through the catalog's range, so
//!   the package's entry is keyed by the expanded `name@npm:<range>`.
//! * `packageExtensions`: a dependency added to a package there is
//!   resolved and keyed like any other, and the extended package's lock
//!   stanza does not list it.
//!
//! The hosted pin routes a catalog's spellings
//! ([`BerryCatalogs::selectors`], and [`BerryCatalogs::unlisted`] for a
//! catalog another rc file holds). The undo paths, which drop from a
//! restored key the descriptors nothing declares any more, keep both
//! kinds ([`rc_declared_descriptors`]).

use std::collections::{BTreeMap, BTreeSet};

use super::berry_prune::dependency_descriptors;
use super::blocks::berry_field;
use super::patterns::{split_berry_key_patterns, split_pattern};
use super::stanzas::{stanza_key, stanza_lines};
use crate::formats::text::strip_bom;
use crate::utils::npm_range::npm_range_admits;

type Table = BTreeMap<String, Option<String>>;

/// The range `table` gives `name`, normalized the way yarn normalizes a
/// manifest range: one without a protocol is an `npm:` range.
fn normalized_range(table: &Table, name: &str) -> Option<String> {
    let range = table.get(name)?.as_deref()?.trim();
    if range.is_empty() {
        return None;
    }
    Some(if range.contains(':') {
        range.to_string()
    } else {
        format!("npm:{range}")
    })
}

/// The catalogs of one `.yarnrc.yml`. Yarn reads the file with the
/// failsafe schema, so an unquoted range is its source text (`1.10` stays
/// `1.10`, never the number `1.1`): the tables are deserialized as string
/// tables, never type-inferred. A `.yarnrc.yml` that is absent, not YAML,
/// or whose catalogs are not string tables has no catalogs (yarn itself
/// refuses to run on one it cannot parse).
#[derive(Debug, Default)]
pub(crate) struct BerryCatalogs {
    /// The default catalog (`catalog:`), referenced as `catalog:`.
    default: Table,
    /// The named catalogs (`catalogs:`), referenced as `catalog:<name>`.
    named: BTreeMap<String, Table>,
}

impl BerryCatalogs {
    pub(crate) fn parse(yarnrc: Option<&str>) -> Self {
        #[derive(serde::Deserialize, Default)]
        struct Raw {
            #[serde(default)]
            catalog: Option<Table>,
            #[serde(default)]
            catalogs: Option<BTreeMap<String, Option<Table>>>,
        }
        let Some(rc) = yarnrc else {
            return Self::default();
        };
        let Ok(parsed) = serde_saphyr::from_str::<Option<Raw>>(strip_bom(rc)) else {
            return Self::default();
        };
        let parsed = parsed.unwrap_or_default();
        Self {
            default: parsed.catalog.unwrap_or_default(),
            named: parsed
                .catalogs
                .unwrap_or_default()
                .into_iter()
                .map(|(name, table)| (name, table.unwrap_or_default()))
                .collect(),
        }
    }

    /// The `name@catalog:` / `name@catalog:<named>` selectors of every
    /// catalog that maps `name` to one of `ranges` (yarn's `npm:`
    /// spellings, as the lock keys them).
    pub(crate) fn selectors(&self, name: &str, ranges: &[&str]) -> Vec<String> {
        let pins = |table: &Table| {
            normalized_range(table, name).is_some_and(|range| ranges.contains(&range.as_str()))
        };
        let mut selectors = Vec::new();
        if pins(&self.default) {
            selectors.push(format!("{name}@catalog:"));
        }
        for (catalog, table) in &self.named {
            if pins(table) {
                selectors.push(format!("{name}@catalog:{catalog}"));
            }
        }
        selectors
    }

    /// The descriptor (`name@npm:<range>`) yarn resolves the
    /// `name@catalog:` / `name@catalog:<named>` `descriptor` through, or
    /// `None` for any other descriptor and for a catalog that does not
    /// list the package.
    pub(crate) fn expand(&self, descriptor: &str) -> Option<String> {
        let (name, range) = split_pattern(descriptor)?;
        let catalog = range.strip_prefix("catalog:")?;
        let table = if catalog.is_empty() {
            &self.default
        } else {
            self.named.get(catalog)?
        };
        Some(format!("{name}@{}", normalized_range(table, name)?))
    }

    /// The `name@catalog:` / `name@catalog:<named>` descriptors among
    /// `lock_declared` (`berry_prune::declared_descriptors`) that these
    /// catalogs do not list. Yarn resolved each one when it wrote the
    /// lock, so its catalog entry is in an rc file not read here: yarn
    /// merges the catalogs of every rc file above the project and of the
    /// home folder, package by package, the closest file winning.
    pub(crate) fn unlisted(&self, lock_declared: &BTreeSet<String>, name: &str) -> Vec<String> {
        lock_declared
            .iter()
            .filter(|descriptor| {
                split_pattern(descriptor)
                    .is_some_and(|(n, range)| n == name && range.starts_with("catalog:"))
                    && self.expand(descriptor).is_none()
            })
            .cloned()
            .collect()
    }
}

/// One `dependencies` entry a `.yarnrc.yml` `packageExtensions` table
/// adds to a package.
struct ExtensionDependency {
    /// The extended package: the name of the extension's key
    /// (`host@<range>`).
    host: String,
    /// The versions of it the extension applies to: the key's range.
    host_range: Option<String>,
    /// The dependency's name, and its descriptor (`name@npm:<range>`).
    name: String,
    descriptor: String,
}

impl ExtensionDependency {
    /// Whether the extension reaches the lock entry `stanza`, as far as
    /// this can tell: the entry is the extended package at a version the
    /// key's range admits (one this reader cannot decide counts), and it
    /// does not declare the dependency itself, which yarn lets win.
    fn applies_to(&self, stanza: &str) -> bool {
        let named = stanza_key(stanza).is_some_and(|key| {
            split_berry_key_patterns(key)
                .iter()
                .any(|p| split_pattern(p).is_some_and(|(name, _)| name == self.host))
        });
        if !named {
            return false;
        }
        let version = berry_field(&stanza_lines(stanza), "version").map(str::to_string);
        let admitted = match (&self.host_range, version) {
            (Some(range), Some(version)) => {
                let range = range.strip_prefix("npm:").unwrap_or(range);
                npm_range_admits(range, &version) != Some(false)
            }
            _ => true,
        };
        admitted
            && !dependency_descriptors(stanza)
                .iter()
                .any(|d| split_pattern(d).is_some_and(|(name, _)| name == self.name))
    }
}

/// The `dependencies` a `.yarnrc.yml`'s `packageExtensions` add. A file
/// that is not YAML, or a table of another shape, has none.
fn extension_dependencies(yarnrc: &str) -> Vec<ExtensionDependency> {
    #[derive(serde::Deserialize, Default)]
    struct Extension {
        #[serde(default)]
        dependencies: Option<Table>,
    }
    #[derive(serde::Deserialize, Default)]
    struct Raw {
        #[serde(default, rename = "packageExtensions")]
        package_extensions: Option<BTreeMap<String, Option<Extension>>>,
    }
    let Ok(parsed) = serde_saphyr::from_str::<Option<Raw>>(strip_bom(yarnrc)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, extension) in parsed
        .unwrap_or_default()
        .package_extensions
        .unwrap_or_default()
    {
        let Some(table) = extension.and_then(|e| e.dependencies) else {
            continue;
        };
        let (host, host_range) = match split_pattern(&key) {
            Some((name, range)) => (name, Some(range.to_string())),
            None => (key.as_str(), None),
        };
        for name in table.keys() {
            if let Some(range) = normalized_range(&table, name) {
                out.push(ExtensionDependency {
                    host: host.to_string(),
                    host_range: host_range.clone(),
                    name: name.clone(),
                    descriptor: format!("{name}@{range}"),
                });
            }
        }
    }
    out
}

/// The descriptors the project's `.yarnrc.yml` declares for the lock
/// `stanzas`, which no dependency map of the lock names
/// (`lock_declared`, `berry_prune::declared_descriptors`): what each
/// `catalog:` reference expands to, and the `packageExtensions`
/// dependencies of an entry the lock holds
/// ([`ExtensionDependency::applies_to`]).
///
/// Only for keeping a descriptor a restored key already carries. Yarn
/// declares more than is read here (its built-in extensions, an rc file
/// in a parent or home directory), so this set never proves a descriptor
/// unused and never adds one to a key.
pub(crate) fn rc_declared_descriptors(
    lock_declared: &BTreeSet<String>,
    stanzas: &[String],
    yarnrc: Option<&str>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(rc) = yarnrc else {
        return out;
    };
    out.extend(
        extension_dependencies(rc)
            .into_iter()
            .filter(|dep| stanzas.iter().any(|s| dep.applies_to(s)))
            .map(|dep| dep.descriptor),
    );
    let catalogs = BerryCatalogs::parse(Some(rc));
    let expanded: Vec<String> = lock_declared
        .iter()
        .chain(&out)
        .filter_map(|d| catalogs.expand(d))
        .collect();
    out.extend(expanded);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RC: &str = "nodeLinker: node-modules\ncatalog:\n  left-pad: 1.3.0\n  \
                      \"@scope/pkg\": \"npm:^2\"\n  linked: \"portal:../linked\"\n  empty:\n\
                      catalogs:\n  legacy:\n    left-pad: ^1.1.0\n  bare:\n";

    #[test]
    fn expand_reads_the_default_and_named_catalogs() {
        let catalogs = BerryCatalogs::parse(Some(RC));
        for (descriptor, expanded) in [
            ("left-pad@catalog:", Some("left-pad@npm:1.3.0")),
            ("left-pad@catalog:legacy", Some("left-pad@npm:^1.1.0")),
            ("@scope/pkg@catalog:", Some("@scope/pkg@npm:^2")),
            ("linked@catalog:", Some("linked@portal:../linked")),
            // Not a catalog reference, or nothing the catalog lists.
            ("left-pad@npm:1.3.0", None),
            ("left-pad@catalog:missing", None),
            ("left-pad@catalog:bare", None),
            ("other@catalog:", None),
            ("empty@catalog:", None),
            ("catalog:", None),
        ] {
            assert_eq!(
                catalogs.expand(descriptor).as_deref(),
                expanded,
                "{descriptor}"
            );
        }
    }

    fn rc_declared(lock_declared: &[&str], keys: &[&str], rc: Option<&str>) -> Vec<String> {
        let declared = lock_declared.iter().map(|d| d.to_string()).collect();
        let stanzas: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        rc_declared_descriptors(&declared, &stanzas, rc)
            .into_iter()
            .collect()
    }

    #[test]
    fn a_declared_catalog_reference_declares_what_it_expands_to() {
        assert_eq!(
            rc_declared(&["left-pad@catalog:legacy", "other@npm:^1"], &[], Some(RC)),
            ["left-pad@npm:^1.1.0"],
            "not the default catalog's left-pad range, which nothing references"
        );
    }

    #[test]
    fn a_package_extension_declares_its_dependencies_for_a_locked_package() {
        let rc = "catalog:\n  cataloged: 3.0.0\npackageExtensions:\n  \"host@*\":\n    \
                  dependencies:\n      left-pad: ^1.2.0\n      \"@scope/pkg\": \"npm:2\"\n    \
                  peerDependencies:\n      peer: \"*\"\n    peerDependenciesMeta:\n      \
                  peer:\n        optional: true\n  \"@scope/other@1\":\n    dependencies:\n      \
                  cataloged: \"catalog:\"\n      left-pad: 1.10\n  absent@*:\n    \
                  dependencies:\n      left-pad: ^1.0.0\n  bare@2:\n";
        let host = "\"host@npm:^1, host@npm:^1.1\":\n  version: 1.1.0";
        let other = "\"@scope/other@npm:1.0.0\":\n  version: 1.0.0";
        assert_eq!(
            rc_declared(&[], &[host, other], Some(rc)),
            [
                "@scope/pkg@npm:2",
                "cataloged@catalog:",
                "cataloged@npm:3.0.0",
                "left-pad@npm:1.10",
                "left-pad@npm:^1.2.0",
            ],
            "dependencies only (a peer dependency keys no entry), of the packages the lock \
             holds, with an extension's own catalog reference expanded"
        );
        assert_eq!(
            rc_declared(
                &[],
                &["\"left-pad@npm:^1.0.0\":\n  version: 1.3.0"],
                Some(rc)
            ),
            Vec::<String>::new(),
            "an extension of a package the lock does not hold declares nothing"
        );
    }

    #[test]
    fn a_package_extension_counts_only_where_yarn_applies_it() {
        let rc = |key: &str| {
            format!("packageExtensions:\n  \"{key}\":\n    dependencies:\n      left-pad: ^1.3.0\n")
        };
        let host = "\"host@npm:^1\":\n  version: 1.4.0\n  resolution: \"host@npm:1.4.0\"";
        for (key, stanza, declared) in [
            ("host@*", host.to_string(), true),
            ("host@^1.2.0", host.to_string(), true),
            ("host@npm:1.4.0", host.to_string(), true),
            // A range this reader cannot decide counts.
            ("host@latest", host.to_string(), true),
            ("host", host.to_string(), true),
            // Another version of the package.
            ("host@^2", host.to_string(), false),
            ("host@1.3.x", host.to_string(), false),
            // The package declares the dependency itself, which wins.
            (
                "host@*",
                format!("{host}\n  dependencies:\n    left-pad: \"npm:^1.1.0\""),
                false,
            ),
            (
                "host@*",
                format!("{host}\n  dependencies:\n    other: \"npm:^1.1.0\""),
                true,
            ),
        ] {
            assert_eq!(
                rc_declared(&[], &[&stanza], Some(&rc(key))),
                if declared {
                    vec!["left-pad@npm:^1.3.0".to_string()]
                } else {
                    Vec::new()
                },
                "{key} over {stanza:?}"
            );
        }
    }

    #[test]
    fn an_unreadable_rc_declares_nothing() {
        for rc in [
            None,
            Some(""),
            Some(": : :"),
            Some("catalog: [1, 2]\npackageExtensions: [1]\n"),
        ] {
            assert_eq!(
                BerryCatalogs::parse(rc).expand("left-pad@catalog:"),
                None,
                "{rc:?}"
            );
            assert_eq!(
                rc_declared(
                    &["left-pad@catalog:"],
                    &["\"host@npm:1.0.0\":\n  version: 1.0.0"],
                    rc
                ),
                Vec::<String>::new(),
                "{rc:?}"
            );
        }
        // Extensions of an unexpected shape do not hide the catalogs, and
        // a BOM hides neither.
        let rc = "\u{feff}catalog:\n  left-pad: 1.10\npackageExtensions: nope\n";
        assert_eq!(
            rc_declared(&["left-pad@catalog:"], &[], Some(rc)),
            ["left-pad@npm:1.10"]
        );
    }
}
