//! pnpm installs a Cargo workspace from its own Cargo.lock. Early pnpm
//! 12 releases put a directory source in .cargo/config.toml. Newer ones
//! include the generated source map there instead.

use std::path::Path;
use toml_edit::{DocumentMut, Item};

pub(crate) const CONFIG: &str = ".pnpm/crates/config.toml";
pub(crate) const DIRECTORY: &str = ".pnpm/crates/crates-io";

pub(crate) fn enabled(workspace: &str) -> bool {
    serde_saphyr::from_str::<serde_json::Value>(workspace)
        .ok()
        .and_then(|doc| doc["cargo"]["enabled"].as_bool())
        .unwrap_or(false)
}

/// Only follow the one project-relative include pnpm writes. A user's
/// other Cargo includes are not permission to read arbitrary paths.
pub(crate) fn includes_sources(config: &str) -> bool {
    if !config.contains(CONFIG) {
        return false;
    }
    let Ok(doc) = config.parse::<DocumentMut>() else {
        return false;
    };
    let Some(include) = doc.get("include") else {
        return false;
    };
    let matches = |path: &str| path == "../.pnpm/crates/config.toml";
    if let Some(includes) = include.as_array_of_tables() {
        return includes
            .iter()
            .any(|t| t.get("path").and_then(Item::as_str).is_some_and(matches));
    }
    include.as_array().is_some_and(|includes| {
        includes.iter().any(|v| {
            v.as_str()
                .or_else(|| v.as_inline_table()?.get("path")?.as_str())
                .is_some_and(matches)
        })
    })
}

pub(crate) fn managed(config: &str) -> bool {
    includes_sources(config)
        || (config.contains("# >>> pnpm-managed cargo sources >>>")
            && config.contains("pnpm-crates-io"))
}

pub(crate) fn is_directory(dir: &Path) -> bool {
    dir.ends_with(DIRECTORY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pnpm_crate_source_is_followed() {
        assert!(enabled("cargo:\n  enabled: true\n"));
        assert!(enabled("cargo: {enabled: true}\n"));
        assert!(!enabled(
            "cargo: {enabled: false}\npython: {enabled: true}\n"
        ));
        for include in [
            "[[include]]\npath = '../.pnpm/crates/config.toml'\noptional = true",
            "include = ['mine.toml', {path = '../.pnpm/crates/config.toml', optional = true}]",
        ] {
            assert!(managed(include));
            assert!(!managed(&include.replace("../.pnpm", "../../.pnpm")));
        }
        assert!(!managed("# include = ['../.pnpm/crates/config.toml']"));
    }
}
