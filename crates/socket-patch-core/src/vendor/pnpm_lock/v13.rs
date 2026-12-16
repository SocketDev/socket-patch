//! Vendoring a JSON project lock. A release has one package entry for
//! all its peer contexts. Keep only the fields we replace in the ledger,
//! so a later revert retains live edges to independently vendored packages.

use super::*;
use crate::formats::pnpm::v13::graph::{self, Direction, Move};
use serde_json::json;
use std::collections::BTreeMap;

fn target<'a>(
    graph: &'a Graph,
    name: &str,
    version: &str,
) -> Result<(&'a str, &'a Value, bool), String> {
    let mut matches = graph.packages().filter_map(|(key, entry)| {
        let vendored = target_key(key, name, version)?;
        let token = key.strip_prefix(name)?.strip_prefix('@')?;
        Some((token, entry, vendored))
    });
    let found = matches
        .next()
        .ok_or_else(|| format!("has no packages entry for {name}@{version}"))?;
    if matches.next().is_some() {
        return Err(format!(
            "has multiple possible targets for {name}@{version}"
        ));
    }
    Ok(found)
}

/// Check the complete move on a scratch graph before requesting a
/// tarball, including aliases, catalog entries and peer bindings.
pub(super) fn preflight(
    graph: &Graph,
    name: &str,
    version: &str,
) -> Result<(), Box<VendorOutcome>> {
    let unsupported = |detail: String| {
        Box::new(refused(
            "vendor_lock_entry_unsupported",
            format!("{PNPM_LOCK} {detail}"),
        ))
    };
    if !graph
        .packages()
        .any(|(key, _)| target_key(key, name, version).is_some())
    {
        return Err(Box::new(refused("vendor_lock_entry_not_found",
            format!("{PNPM_LOCK} has no packages entry for {name}@{version} — run pnpm install before vendoring"))));
    }
    let (from, package, _) = target(graph, name, version).map_err(unsupported)?;
    for (key, parent) in graph.packages() {
        if parent["resolution"]["tarball"]
            .as_str()
            .and_then(crate::origin::hosted_shape_uuid)
            .is_some()
            && graph::find_reference(parent, &|dep, v| dep == name && v == from).is_some()
        {
            return Err(unsupported(format!("installs {key} from a hosted patch and it depends on {name}@{version}. \
                pnpm refuses a local file dependency of a hosted package (ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED). \
                Vendor {key} first or patch both in hosted mode")));
        }
    }
    let mut scratch = graph.clone();
    let catalogs = scratch.take_catalogs(name, from).map_err(unsupported)?;
    let change = Move {
        name,
        version,
        from,
        to: "file:.socket/vendor/npm/preflight.tgz",
        direction: Direction::Vendor {
            directory: None,
            catalogs: &catalogs,
        },
    };
    let replacement = graph::repoint(package, "", change.to, Some(version)).map_err(unsupported)?;
    let specs = scratch
        .move_release(&change, replacement)
        .map_err(unsupported)?;
    for id in catalogs.keys() {
        if !specs
            .values()
            .any(|(spec, _)| graph::catalog_name(spec) == Some(id.as_str()))
        {
            return Err(unsupported(format!(
                "cannot locate the consumer of catalog {id} for {name}"
            )));
        }
    }
    Ok(())
}

fn metadata(entry: &Value) -> Value {
    Value::Object(
        entry
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "resolution" | "integrity" | "version" | "revision" | "deprecated"
                )
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

fn overrides(graph: &Graph) -> Vec<(String, String)> {
    graph
        .overrides()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

pub(super) fn edit(
    graph: &mut Graph,
    ctx: &EditCtx<'_>,
    wiring: &mut Vec<WiringRecord>,
    directory_spec: Option<&str>,
    plan: &PnpmOverrides,
) -> Result<(bool, Option<VendorWarning>), String> {
    let mut entries = overrides(graph);
    let mut changed = false;
    let mut seen = HashSet::new();
    entries.retain_mut(|(key, value)| {
        if plan.obsolete.contains(key) {
            changed = true;
            return false;
        }
        if plan.wants(key) {
            seen.insert(key.clone());
            if value != ctx.spec {
                let original = (!ctx.is_ours(value)).then(|| value.clone());
                wiring.push(overrides_record(
                    key,
                    ctx.spec,
                    WiringAction::Rewritten,
                    original,
                ));
                *value = ctx.spec.to_string();
                changed = true;
            }
        }
        true
    });
    for key in plan.keys().filter(|k| !seen.contains(*k)) {
        entries.push((key.to_string(), ctx.spec.to_string()));
        wiring.push(overrides_record(key, ctx.spec, WiringAction::Added, None));
        changed = true;
    }
    if changed {
        graph.set_overrides(entries);
    }

    let (from, package, vendored) = target(graph, ctx.name, ctx.version)?;
    let replacement = graph::repoint(package, ctx.integrity, ctx.spec, Some(ctx.version))?;
    let in_place = from == ctx.spec && *package == replacement;
    if in_place && directory_spec.is_none() {
        return Ok((changed, None));
    }
    let original = (!vendored).then(|| {
        let mut fields = metadata(package);
        if graph.tar_integrity() {
            fields["integrityTarget"] = Value::from("tar");
        }
        fields
    });
    let new = metadata(&replacement);
    let from = from.to_string();
    let catalogs = graph.take_catalogs(ctx.name, &from)?;
    let specs = graph.move_release(
        &Move {
            name: ctx.name,
            version: ctx.version,
            from: &from,
            to: ctx.spec,
            direction: Direction::Vendor {
                directory: directory_spec,
                catalogs: &catalogs,
            },
        },
        replacement,
    )?;
    if in_place && specs.is_empty() {
        return Ok((changed, None));
    }
    let warning = specs
        .values()
        .any(|(_, value)| Some(value.as_str()) == directory_spec)
        .then(|| {
            VendorWarning::new(
                "vendor_pnpm_directory_absolute_specifier",
                format!(
            "pnpm records an absolute file: specifier for a local directory that depends on {}@{}. \
             After moving this checkout, run `pnpm install --offline --no-frozen-lockfile` once \
             to refresh that path before using frozen installs", ctx.name, ctx.version
        ),
            )
        });
    for (project, (specifier, new_spec)) in specs {
        wiring.push(WiringRecord {
            file: PNPM_LOCK.into(),
            kind: KIND_LOCK_IMPORTER_DEP.into(),
            action: WiringAction::Rewritten,
            key: Some(format!("{project}|{}", ctx.name)),
            original: (!vendored).then(|| {
                let mut dep = json!({"specifier": specifier, "version":ctx.version});
                if let Some(range) = graph::catalog_name(&specifier).and_then(|id| catalogs.get(id))
                {
                    dep["catalogRange"] = Value::from(range.clone());
                }
                dep
            }),
            new: Some(json!({"specifier":new_spec, "version":ctx.spec})),
        });
    }
    // Use the stable registry key even on a UUID rotation. This lets
    // carry_forward_wiring retain the first run's registry resolution.
    wiring.push(WiringRecord {
        file: PNPM_LOCK.into(),
        kind: KIND_LOCK_PACKAGE.into(),
        action: WiringAction::Rewritten,
        key: Some(ctx.reg_key()),
        original,
        new: Some(new),
    });
    Ok((true, warning))
}

/// v9 tar-target records wrap their YAML in an object alongside the target.
pub(super) fn is_metadata(value: &Value) -> bool {
    value.is_object() && value.get("lines").is_none()
}

/// pnpm may have migrated a vendored v9 lock to v13 after the first run.
fn recorded(value: Option<&Value>) -> Option<Value> {
    let value = value?;
    if is_metadata(value) {
        return Some(metadata(value));
    }
    let (integrity, tarball) = crate::formats::pnpm::fragment_resolution(&value_lines(value)?)?;
    let mut result = json!({});
    if let Some(url) = tarball {
        result["resolution"] = json!({"tarball": url});
    }
    result["integrity"] = Value::from(integrity?);
    Some(result)
}

/// A catalog first consumed after vendoring has no recorded snapshot.
/// Accept the default shorthand or the named mapping, never a conflict.
fn workspace_range<'a>(settings: &'a Value, id: &str, name: &str) -> Option<&'a str> {
    let named = settings["catalogs"][id].get(name);
    let default = (id == "default")
        .then(|| settings["catalog"].get(name))
        .flatten();
    match (default, named) {
        (Some(a), Some(b)) if a != b => None,
        _ => named.or(default)?.as_str(),
    }
}

pub(super) async fn restore(
    project: &str,
    entry: &VendorEntry,
    root: &Path,
    workspace: Option<&str>,
) -> Result<Option<String>, String> {
    let mut graph = Graph::parse(project)?;
    let (name, version) = super::super::npm_common::parse_npm_purl(&entry.base_purl)
        .ok_or("invalid pnpm ledger package")?;
    let records = || entry.wiring.iter().filter(|r| r.file == PNPM_LOCK);
    let ours = |spec: &str| {
        vendor_value_is_for(spec, &name, &version)
            && parse_vendor_path(spec).is_some_and(|p| p.uuid == entry.uuid)
    };
    // v9 saves raw YAML for a byte-preserving revert. A migrated JSON
    // lock needs the decoded string for both overrides and specifiers.
    let package_key = format!("{name}@{version}");
    let package_record =
        records().find(|r| r.kind == KIND_LOCK_PACKAGE && r.key.as_ref() == Some(&package_key));
    let migrated = package_record
        .and_then(|r| r.original.as_ref())
        .is_some_and(|v| !is_metadata(v));
    let decode = |s: &str| -> Result<String, String> {
        if migrated {
            serde_saphyr::from_str::<String>(s)
                .map_err(|_| format!("invalid recorded YAML scalar for {name}"))
        } else {
            Ok(s.to_owned())
        }
    };
    let mut entries = overrides(&graph);
    for record in records().filter(|r| r.kind == KIND_LOCK_OVERRIDES) {
        let Some(at) = entries
            .iter()
            .position(|(k, v)| record.key.as_ref() == Some(k) && ours(v))
        else {
            continue;
        };
        if let Some(original) = record.original.as_ref().and_then(Value::as_str) {
            entries[at].1 = decode(original)?;
        } else {
            entries.remove(at);
        }
    }
    if entries != overrides(&graph) {
        graph.set_overrides(entries);
    }

    let prefix = format!("{name}@");
    let key = graph
        .packages()
        .map(|(key, _)| key)
        .find(|key| key.strip_prefix(&prefix).is_some_and(ours))
        .cloned();
    if let Some(key) = key {
        let spec = &key[prefix.len()..];
        let record = package_record.ok_or("missing original package record")?;
        check_recorded_target(record, graph.tar_integrity())?;
        let expected = recorded(record.new.as_ref()).ok_or("missing vendored resolution")?;
        let original =
            recorded(record.original.as_ref()).ok_or("missing original registry resolution")?;
        let live = graph.package(&key).ok_or("missing vendored entry")?;
        if live["integrity"] != expected["integrity"]
            || live["resolution"]["tarball"] != spec
            || live["version"] != version
            || !original["integrity"].is_string()
        {
            return Err(format!(
                "the recorded resolution of {name}@{version} has drifted"
            ));
        }
        let mut restored = original;
        let fields = restored
            .as_object_mut()
            .ok_or("invalid recorded metadata")?;
        for (key, value) in live.as_object().ok_or("invalid package entry")? {
            if !matches!(key.as_str(), "resolution" | "integrity" | "version") {
                fields.insert(key.clone(), value.clone());
            }
        }

        let mut specs: BTreeMap<String, String> = BTreeMap::new();
        let mut ranges = BTreeMap::new();
        for record in records().filter(|r| r.kind == KIND_LOCK_IMPORTER_DEP) {
            if let Some(project) = record
                .key
                .as_deref()
                .and_then(|k| k.strip_suffix(&format!("|{name}")))
            {
                if let Some(s) = record
                    .original
                    .as_ref()
                    .and_then(|v| v["specifier"].as_str())
                {
                    if migrated {
                        specs.insert(project.to_string(), decode(s)?);
                        continue;
                    }
                    if let Some(id) = graph::catalog_name(s) {
                        let range = record
                            .original
                            .as_ref()
                            .and_then(|v| v["catalogRange"].as_str())
                            .ok_or("missing recorded catalog range")?;
                        if ranges.insert(id, range).is_some_and(|old| old != range) {
                            return Err(format!("inconsistent recorded catalog {id}"));
                        }
                    }
                    specs.insert(project.to_string(), s.to_string());
                }
            }
        }
        // A project added since vendoring has no ledger record. Recover
        // just its own declaration, using the same path checks as v9.
        for (project, importer) in graph.declarations() {
            if specs.contains_key(project) {
                continue;
            }
            for group in ["dependencies", "devDependencies", "optionalDependencies"] {
                let dep = &importer[group][&name];
                if dep.as_str().or_else(|| dep["version"].as_str()) == Some(spec) {
                    let manifest = importer_manifest(root, project)
                        .await
                        .ok_or("cannot read new project's manifest")?;
                    let value = manifest[group][&name]
                        .as_str()
                        .filter(|s| {
                            graph::catalog_name(s).is_some()
                                || (!s.is_empty() && !s.contains([':', '/']))
                        })
                        .ok_or_else(|| format!("missing registry range for {name} in {project}"))?;
                    specs.insert(project.to_string(), value.to_string());
                }
            }
        }
        let restored_specs = graph.move_release(
            &Move {
                name: &name,
                version: &version,
                from: spec,
                to: &version,
                direction: Direction::Restore(&|p, _| specs.get(p).cloned()),
            },
            restored,
        )?;
        // A new member can share a catalog already in the ledger, or
        // introduce a different catalog. Parse the workspace at most once
        // and validate the range against the release before restoring it.
        let settings = std::cell::LazyCell::new(|| {
            workspace.and_then(|text| serde_saphyr::from_str::<Value>(text).ok())
        });
        for (_, spec) in restored_specs.values() {
            if let Some(id) = graph::catalog_name(spec) {
                let range = ranges
                    .get(id)
                    .copied()
                    .or_else(|| workspace_range(settings.as_ref()?, id, &name))
                    .ok_or_else(|| format!("missing catalog range for {name} in {id}"))?;
                graph.restore_catalog(id, &name, &version, range)?;
            }
        }
    }
    let out = graph.render();
    if out
        .to_ascii_lowercase()
        .contains(&entry.uuid.to_ascii_lowercase())
    {
        return Err(format!(
            "{PNPM_LOCK} would still refer to the vendored artifact for {name}@{version}"
        ));
    }
    Ok((out != project).then_some(out))
}
