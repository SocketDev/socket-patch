//! Additional authorization for local tarballs in locks that hash the
//! uncompressed stream. Both v9 YAML and v13 JSON need the same selectors.

use super::*;
use std::collections::BTreeMap;

fn valid_parent(parent: &str, release: &str) -> bool {
    super::super::npm_common::is_safe_npm_name(parent)
        && !parent.starts_with("@/")
        && parent
            .strip_prefix('@')
            .unwrap_or(parent)
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
        && semver::Version::parse(release).is_ok_and(|v| v.build.is_empty())
}

/// Only exact selectors we generate for this release are ours to retire.
/// A range, another child's file, or a path outside this checkout stays
/// subject to the normal user-override conflict checks.
pub(super) fn obsolete_keys(
    project: &PnpmProject,
    name: &str,
    version: &str,
    parents: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut obsolete = BTreeSet::new();
    let mut visit = |key: &str, value: &str| {
        if !parents.contains(key)
            && key.rsplit_once('>').is_some_and(|(selector, child)| {
                child == name
                    && selector
                        .rsplit_once('@')
                        .is_some_and(|(p, v)| valid_parent(p, v))
            })
            && vendor_value_is_for(value, name, version)
        {
            obsolete.insert(key.to_owned());
        }
    };
    if let Some(text) = &project.ws_text {
        for (key, value) in override_section_entries(text) {
            visit(&key, &value);
        }
    }
    match &project.lock {
        ProjectLock::V13(graph) => {
            for (key, value) in graph.overrides() {
                visit(key, value);
            }
        }
        ProjectLock::V9(lines) => {
            if let Some((start, end)) = lines.bounds("overrides") {
                for line in &lines[start + 1..end] {
                    if let Some((key, _, value)) = parse_key_line(line, 2) {
                        visit(key, unquote_value(value));
                    }
                }
            }
        }
        ProjectLock::Legacy(_) => {}
    }
    obsolete
}

/// With uncompressed tar integrity, pnpm 12.25 and 13 cannot confirm
/// the registry parent's declared range from its resource hash during
/// a cold frozen install. They reject even their own lock for a ranged
/// child override alone (ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED). Declare the
/// local dependency for the exact parent as well. Never let that selector
/// reach another release of the child in a different peer context.
pub(super) fn parent_keys(
    lock: &ProjectLock,
    name: &str,
    version: &str,
) -> Result<BTreeSet<String>, String> {
    let mut parents = BTreeMap::<(String, String), (bool, bool)>::new();
    let mut unknown = BTreeSet::new();
    let mut record = |key: &str,
                      local_version: Option<&str>,
                      mut hit: bool,
                      other: bool|
     -> Result<(), String> {
        if !hit && !other {
            return Ok(());
        }

        // Include a parent already vendored in this run, so reverting
        // that parent first still leaves the child installable.
        let parsed;
        let (parent, release) = if let Some((parent, path)) = key.split_once("@file:") {
            parsed = parse_vendor_path(path);
            let Some(release) = local_version.or_else(|| {
                super::super::npm_common::tgz_leaf_version(parent, &parsed.as_ref()?.leaf)
            }) else {
                // A directory entry can omit its version. We cannot
                // prove that a same-name selector would leave it alone.
                if other {
                    unknown.insert(parent.to_owned());
                }
                return Ok(());
            };
            // A user's local parent needs no additional override. If
            // it shares a name and version with a registry parent, its
            // other edges still constrain the selector we can write.
            hit &= vendor_value_is_for(&format!("file:{path}"), parent, release);
            (parent, release)
        } else if let Some(pair) = key.rsplit_once('@') {
            pair
        } else {
            return Err(format!("cannot identify the parent of {name} in {key}"));
        };
        if !valid_parent(parent, release) {
            if hit {
                return Err(format!("cannot scope a local override of {name} to {key}"));
            }
            return Ok(());
        }
        let flags = parents
            .entry((parent.to_owned(), release.to_owned()))
            .or_default();
        flags.0 |= hit;
        flags.1 |= other;
        Ok(())
    };
    let matches_child = |r: &str| r == version || vendor_value_is_for(r, name, version);
    match lock {
        ProjectLock::V13(graph) => {
            for (key, package) in graph.packages() {
                let mut hit = false;
                let mut other = false;
                for snapshot in std::iter::once(package)
                    .chain(package["snapshots"].as_array().into_iter().flatten())
                {
                    for field in ["dependencies", "optionalDependencies"] {
                        let Some(dep) = snapshot[field].get(name) else {
                            continue;
                        };
                        let reference = dep.as_str().or_else(|| dep["version"].as_str());
                        if reference.is_some_and(matches_child) {
                            hit = true;
                        } else {
                            other = true;
                        }
                    }
                }
                record(key, package["version"].as_str(), hit, other)?;
            }
        }
        ProjectLock::V9(lines) => {
            let local_versions: BTreeMap<_, _> = package_blocks(lines)
                .filter(|block| block.key.contains("@file:"))
                .filter_map(|block| {
                    let version = lines[block.header + 1..block.end].iter().find_map(|line| {
                        let (key, _, value) = parse_key_line(line, 4)?;
                        (key == "version").then(|| unquote_value(value))
                    })?;
                    Some((block.key, version))
                })
                .collect();
            if let Some((start, end)) = section_bounds(lines, "snapshots") {
                let mut i = start + 1;
                while let Some(block) = next_block(lines, i, end) {
                    i = block.end;
                    let mut hit = false;
                    let mut other = false;
                    let body = &lines[block.header..block.end];
                    // An inline map cannot be edited as a list of lines.
                    // Never infer that its previous selector is obsolete.
                    for line in body {
                        if let Some(("dependencies" | "optionalDependencies", _, rest)) =
                            parse_key_line(line, 4)
                        {
                            if !matches!(workspace::strip_comment(rest).trim(), "" | "{}") {
                                return Err(format!(
                                    "cannot identify dependencies of {} in an inline map",
                                    block.key
                                ));
                            }
                        }
                    }
                    for (_, dep, _, value) in dep_map_refs(body) {
                        if dep == name {
                            let decoded = ws_override_value(value);
                            if matches_child(decoded) && value != decoded {
                                return Err(format!(
                                    "cannot rewrite the quoted or commented {name} reference in {}",
                                    block.key
                                ));
                            }
                            if matches_child(decoded) {
                                hit = true;
                            } else {
                                other = true;
                            }
                        }
                    }
                    let key = crate::formats::pnpm::strip_pnpm_peer_suffix(&block.key);
                    record(key, local_versions.get(key).copied(), hit, other)?;
                }
            }
        }
        ProjectLock::Legacy(_) => unreachable!("tar integrity needs a modern lock"),
    }
    let mut keys = BTreeSet::new();
    for ((parent, release), (hit, other)) in parents {
        let key = format!("{parent}@{release}>{name}");
        if hit && (other || unknown.contains(&parent)) {
            return Err(format!(
                "the parent override {key} would change a different release of {name}"
            ));
        }
        if hit {
            keys.insert(key);
        }
    }
    Ok(keys)
}
