//! The `.yarnrc.yml` catalogs (yarn 4.10+): what a `catalog:` dependency
//! expands to.
//!
//! A workspace declares a catalog dependency as `name@catalog:` (or
//! `name@catalog:<named>`), and its lock stanza keeps that spelling. Yarn
//! resolves it through the catalog's range, so the package's entry is
//! keyed by the expanded `name@npm:<range>`, which no dependency map
//! names. The hosted pin routes both spellings ([`BerryCatalogs::selectors`]);
//! the undo paths count the expanded descriptor as declared
//! ([`BerryCatalogs::declare_expansions`]).

use std::collections::{BTreeMap, BTreeSet};

use super::patterns::split_pattern;

type Table = BTreeMap<String, Option<String>>;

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
        let rc = rc.strip_prefix('\u{feff}').unwrap_or(rc);
        let Ok(parsed) = serde_saphyr::from_str::<Option<Raw>>(rc) else {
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

    /// The range `table` gives `name`, normalized the way yarn normalizes
    /// a manifest range: one without a protocol is an `npm:` range.
    fn range(table: &Table, name: &str) -> Option<String> {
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

    /// The `name@catalog:` / `name@catalog:<named>` selectors of every
    /// catalog that maps `name` to one of `ranges` (yarn's `npm:`
    /// spellings, as the lock keys them).
    pub(crate) fn selectors(&self, name: &str, ranges: &[&str]) -> Vec<String> {
        let pins = |table: &Table| {
            Self::range(table, name).is_some_and(|range| ranges.contains(&range.as_str()))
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
        Some(format!("{name}@{}", Self::range(table, name)?))
    }

    /// Add to `declared` (`berry_prune::declared_descriptors`) the
    /// descriptor each catalog reference in it expands to: the one yarn
    /// keys the package's entry by.
    pub(crate) fn declare_expansions(&self, declared: &mut BTreeSet<String>) {
        if self.default.is_empty() && self.named.is_empty() {
            return;
        }
        let expanded: Vec<String> = declared.iter().filter_map(|d| self.expand(d)).collect();
        declared.extend(expanded);
    }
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
    fn declare_expansions_adds_only_what_a_declared_reference_expands_to() {
        let catalogs = BerryCatalogs::parse(Some(RC));
        let mut declared = BTreeSet::from([
            "left-pad@catalog:legacy".to_string(),
            "other@npm:^1".to_string(),
        ]);
        catalogs.declare_expansions(&mut declared);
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
    fn an_unreadable_rc_has_no_catalogs() {
        for rc in [None, Some(""), Some(": : :"), Some("catalog: [1, 2]\n")] {
            let catalogs = BerryCatalogs::parse(rc);
            assert_eq!(catalogs.expand("left-pad@catalog:"), None, "{rc:?}");
            let mut declared = BTreeSet::from(["left-pad@catalog:".to_string()]);
            catalogs.declare_expansions(&mut declared);
            assert_eq!(declared.len(), 1, "{rc:?}");
        }
        // A BOM does not hide the catalogs.
        let catalogs = BerryCatalogs::parse(Some("\u{feff}catalog:\n  left-pad: 1.10\n"));
        assert_eq!(
            catalogs.expand("left-pad@catalog:").as_deref(),
            Some("left-pad@npm:1.10")
        );
    }
}
