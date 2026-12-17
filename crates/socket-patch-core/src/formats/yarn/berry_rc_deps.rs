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
//! ([`BerryCatalogs::selectors`]); the undo paths count both kinds as
//! declared ([`declare_rc_descriptors`]) when they rebuild an entry's key.

use std::collections::{BTreeMap, BTreeSet};

use super::patterns::split_pattern;
use crate::formats::text::strip_bom;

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

    /// Add to `declared` the descriptor each catalog reference in it
    /// expands to: the one yarn keys the package's entry by.
    fn declare_expansions(&self, declared: &mut BTreeSet<String>) {
        if self.default.is_empty() && self.named.is_empty() {
            return;
        }
        let expanded: Vec<String> = declared.iter().filter_map(|d| self.expand(d)).collect();
        declared.extend(expanded);
    }
}

/// The descriptors (`name@npm:<range>`) the `packageExtensions` of a
/// `.yarnrc.yml` add as `dependencies`, whatever package each extends. A
/// file that is absent or not YAML, or a table of another shape, adds
/// none.
fn extension_descriptors(yarnrc: &str) -> Vec<String> {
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
    parsed
        .unwrap_or_default()
        .package_extensions
        .unwrap_or_default()
        .into_values()
        .flatten()
        .filter_map(|extension| extension.dependencies)
        .flat_map(|table| {
            table
                .keys()
                .filter_map(|name| Some(format!("{name}@{}", normalized_range(&table, name)?)))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Add to `declared` (`berry_prune::declared_descriptors` of a lock) what
/// the project's `.yarnrc.yml` declares besides: every `packageExtensions`
/// dependency, and the descriptor each catalog reference expands to.
///
/// The extensions are not matched against the packages they extend: one
/// that applies to nothing declares a descriptor no entry uses, which at
/// worst keeps a descriptor in a restored key that yarn would drop. The
/// extensions yarn ships built in are not read.
pub(crate) fn declare_rc_descriptors(declared: &mut BTreeSet<String>, yarnrc: Option<&str>) {
    let Some(rc) = yarnrc else {
        return;
    };
    declared.extend(extension_descriptors(rc));
    BerryCatalogs::parse(Some(rc)).declare_expansions(declared);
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

    #[test]
    fn declared_gains_only_what_a_declared_catalog_reference_expands_to() {
        let mut declared = BTreeSet::from([
            "left-pad@catalog:legacy".to_string(),
            "other@npm:^1".to_string(),
        ]);
        declare_rc_descriptors(&mut declared, Some(RC));
        assert_eq!(
            declared.into_iter().collect::<Vec<_>>(),
            [
                "left-pad@catalog:legacy",
                "left-pad@npm:^1.1.0",
                "other@npm:^1"
            ],
            "the default catalog's left-pad range is not declared"
        );
    }

    #[test]
    fn declared_gains_every_package_extension_dependency() {
        let rc = "catalog:\n  left-pad: 1.3.0\npackageExtensions:\n  \"host@*\":\n    \
                  dependencies:\n      left-pad: ^1.2.0\n      \"@scope/pkg\": \"npm:2\"\n    \
                  peerDependencies:\n      peer: \"*\"\n    peerDependenciesMeta:\n      \
                  peer:\n        optional: true\n  \"other@1\":\n    dependencies:\n      \
                  cataloged: \"catalog:\"\n      left-pad: 1.10\n  bare@2:\n";
        let mut declared = BTreeSet::new();
        declare_rc_descriptors(&mut declared, Some(rc));
        assert_eq!(
            declared.into_iter().collect::<Vec<_>>(),
            [
                "@scope/pkg@npm:2",
                "cataloged@catalog:",
                "left-pad@npm:1.10",
                "left-pad@npm:^1.2.0",
            ],
            "dependencies only; a peer dependency keys no entry"
        );
        // An extension's own catalog reference expands like a workspace's.
        let mut declared = BTreeSet::new();
        declare_rc_descriptors(
            &mut declared,
            Some(
                "catalog:\n  left-pad: 1.3.0\npackageExtensions:\n  host@*:\n    \
                 dependencies:\n      left-pad: \"catalog:\"\n",
            ),
        );
        assert!(declared.contains("left-pad@npm:1.3.0"), "{declared:?}");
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
            let mut declared = BTreeSet::from(["left-pad@catalog:".to_string()]);
            declare_rc_descriptors(&mut declared, rc);
            assert_eq!(declared.len(), 1, "{rc:?}");
        }
        // Extensions of an unexpected shape do not hide the catalogs, and
        // a BOM hides neither.
        let rc = "\u{feff}catalog:\n  left-pad: 1.10\npackageExtensions: nope\n";
        let mut declared = BTreeSet::from(["left-pad@catalog:".to_string()]);
        declare_rc_descriptors(&mut declared, Some(rc));
        assert!(declared.contains("left-pad@npm:1.10"), "{declared:?}");
    }
}
