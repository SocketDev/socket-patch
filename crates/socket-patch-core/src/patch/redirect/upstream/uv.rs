//! uv upstream restore: `uv.lock`, PEP 723 script locks (`<script>.py.lock`)
//! and PEP 751 `pylock.toml` / `pylock.<name>.toml`, plus the paired
//! metadata the hosted rewrite edits (`pyproject.toml`'s `[tool.uv]`, a
//! script's PEP 723 block).
//!
//! What the hosted rewrite (`utils::python_lock` + `utils::python_script`)
//! changed, and how each piece comes back:
//!
//! * the entry's `source = { registry = R }` became `{ url = <artifact> }`
//!   (pylock: `index = R` was dropped) — R is the ONE registry every other
//!   registry package of the lock names, and must be PyPI's simple index;
//!   several registries refuse. A pylock from
//!   `uv pip compile` records no `index` at all: siblings without one whose
//!   files are all on `files.pythonhosted.org` show PyPI, and the entry is
//!   restored without one too. A `[[package]]` lock with no sibling at all
//!   (every registry package is hosted: a project with one dependency) is
//!   restored on PyPI's default index, in the artifact shape uv records at
//!   the lock's `revision`, unless a uv setting names another index; the
//!   run says the entry was rebuilt (`upstream_uv_entry_rebuilt`). A pylock
//!   or a uv 0.2 `[[distribution]]` lock with no sibling still refuses:
//!   nothing in them tells their writers' shapes apart;
//! * `sdist` / `wheels` were replaced by the patched wheel (pylock: an
//!   `archive`) — re-derived from PyPI's JSON API in the artifact shape a
//!   sibling registry package shows (which of `size` / `upload-time` (or
//!   uv 0.6.15–0.6.17's `upload_time`) /
//!   `hashes` this uv release records, one wheel per line or not; pylock
//!   `upload-time`s in whole seconds unless a sibling shows a fraction). uv keeps
//!   only the wheels its `requires-python` and environments can install, so
//!   a release with any wheel that is not pure Python 3 is refused, as is a
//!   lock whose `[options]` / `[tool.uv]` filter files (`exclude-newer`,
//!   `no-binary`, `no-build`, an `exclude-newer-package` cutoff for the
//!   package, #1604), and a `uv pip compile` pylock whose header command
//!   line or uv settings (project, user and system) filter the package's
//!   files, or whose header records no command line (uv 0.9.16+ records
//!   only the files they let through, #1613). PEP 751 allows both TOML
//!   spellings of the artifacts: uv's inline `wheels = [{ … }]`, and the
//!   standard tables `pip lock` writes (`[[packages.wheels]]` with a
//!   `[packages.wheels.hashes]` sub-table, `[packages.sdist]`); the entry
//!   comes back in its siblings' spelling. `pip lock` records only the one
//!   artifact pip selected — the wheel, or the sdist of a release with no
//!   wheel — so a pip release with several wheels is refused;
//! * `[package.metadata]` (the patched wheel's metadata) was added — removed;
//! * dependents' `{ name, source = { registry = R } }` references were
//!   repointed at the url — pointed back;
//! * the root package's `requires-dist` / `requires-dev` entries, the
//!   `[manifest]` `constraints` / `build-constraints` / `requirements` and
//!   `overrides` entries lost their `specifier` for the url — re-derived
//!   from the paired metadata's declarations in uv's spelling (a
//!   multi-clause specifier only when another entry of the lock shows how
//!   this uv joins clauses). The declaration is the one uv lowered the
//!   entry from: PEP 735 `include-group` members are expanded, and when one
//!   name has several specifiers the entry's marker picks one (its
//!   `extra == '<x>'` terms name the extra, the rest is the declaration's
//!   own marker). An `overrides` entry the rewrite added for
//!   a transitive dependency is removed with its `override-dependencies`
//!   line — the one under the rewrite's ownership comment
//!   (`python_script::HOSTED_OVERRIDE_MARK`); a user's own pin of the same
//!   release has none and is kept (#411);
//! * the metadata's `[tool.uv.sources].<name> = { url }` is removed.
//!
//! uv 0.2 `[[distribution]]` locks (uv 0.1.45–0.2.34) come back the same
//! way, in the grammar the hosted rewrite wrote the entry in — the one the
//! entry itself carried (`utils::python_lock`'s shared detectors): its
//! source keeps its spelling (`"direct+<url>"` back to `"registry+<R>"`,
//! uv ≤ 0.2.17, or `{ url }` back to `{ registry }`), and its artifacts
//! their grammar (`[distribution.sdist]` / `[[distribution.wheel]]`
//! sub-tables ahead of the entry's other sub-tables, uv ≤ 0.2.5, or inline
//! `sdist` / `wheels`). Every one of those uv releases records each file of
//! a release its `requires-python` admits, whatever the platform, so a
//! pure-Python 3 release re-derives faithfully. Two things are not in the
//! lock and are refused when unknown: where uv 0.2.18–0.2.22 (before) and
//! 0.2.23–0.2.34 (after) put an `sdist` beside inline `dependencies`, read
//! off another registry entry carrying both; and an `exclude-newer` cutoff,
//! which uv 0.2.12–0.2.27 apply from the project's or user's settings or
//! `UV_EXCLUDE_NEWER` without recording it (0.2.28–0.2.33 record it at the
//! lock's top level). One passed only on the command line leaves no trace.
//! Dependents' references, inline or `[[distribution.dependencies]]`
//! tables, get the registry source back in the spelling they carry. Those
//! locks have no `[manifest]` or `[package.metadata]` for the rewrite to
//! touch.

use std::collections::{BTreeMap, BTreeSet};

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::client::PypiFile;
use super::pypi::{
    fetch_release_files, is_pypi_simple, pin_of, toml_quote, toml_value, universal_release,
};
use super::{by_uuid, read_or_refuse, refuse_all_in, Ctx, FormatResult, HostedPin, View};
use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::utils::python_lock::{
    distribution_artifact_tables, distribution_sdist_before_dependencies, paired_metadata_path,
    pnpm, preserve_line_endings, table_likes, UvSource,
};
use crate::vendor::common::pep508_name;

/// One hosted entry of a lock.
struct Hit {
    /// An orphaned override has no package entry (`usize::MAX`).
    index: usize,
    uuid: String,
    /// PEP 503 canonical name.
    name: String,
    version: String,
}

/// How the lock's other registry packages record their artifacts.
#[derive(Clone)]
struct Shape {
    /// The one registry index they name.
    registry: String,
    /// pylock: they record that registry in an `index` key (`uv export`
    /// does, `uv pip compile` does not).
    index: bool,
    /// pylock: their `upload-time`s are whole seconds (uv truncates them
    /// in pylock files; uv.lock keeps milliseconds).
    whole_seconds: bool,
    /// Artifact table keys, in order (`url`, `hash`, `size`, …).
    keys: Vec<String>,
    /// `upload-time` is a TOML datetime (pylock), not a string (uv.lock).
    datetime: bool,
    /// `wheels` puts one entry per line.
    multiline: bool,
    /// Artifacts are standard tables, not inline ones: pylock
    /// `[[packages.wheels]]` / `[packages.sdist]`, as `pip lock` writes
    /// them, or uv ≤ 0.2.5's `[[distribution.wheel]]` /
    /// `[distribution.sdist]`.
    tables: bool,
    /// With `tables`: `hashes` is a sub-table (`[packages.wheels.hashes]`).
    hash_tables: bool,
    /// pylock: the lock records only the artifact its writer selected
    /// (`created-by = "pip"`), not every file of the release.
    selected_only: bool,
    /// A sibling package's key order (pylock re-places `index` by it).
    package_keys: Vec<String>,
    /// What no sibling showed (see [`Assumed`]).
    assumed: Assumed,
}

/// What no other registry package of a `[[package]]` lock showed, so the
/// restore took uv's own default for it: the lock of a project whose only
/// dependencies are hosted ones has no sibling to read either from.
#[derive(Clone, Copy, Default)]
struct Assumed {
    /// The registry: PyPI's default index.
    registry: bool,
    /// The artifact fields: the ones uv records at the lock's `revision`
    /// ([`revision_artifact_keys`]).
    artifacts: bool,
}

pub(crate) async fn restore(
    view: &mut View<'_>,
    pins: &[&HostedPin],
    files: &[String],
    ctx: &Ctx<'_>,
) -> FormatResult {
    let mut result = FormatResult::default();
    let pins = by_uuid(pins);
    for rel in files {
        restore_lock(view, rel, &pins, ctx, &mut result).await;
        retire_orphaned_overrides(view, rel, &pins, ctx, &mut result).await;
    }
    result
}

/// Whether a leftover override's `[tool.uv.sources]` entry and the lock's
/// `[manifest]` records of the package all route it to `hit`'s patch.
fn orphan_wiring_names(
    doc: &DocumentMut,
    meta: &Metadata,
    hit: &Hit,
    ctx: &Ctx<'_>,
) -> Result<(), String> {
    let names_hit = |url: Option<&str>| {
        url.and_then(|u| ctx.hosted_uuid(u))
            .is_some_and(|u| u == hit.uuid)
    };
    let source = tool_uv(&meta.doc)
        .and_then(|uv| uv.get("sources"))
        .and_then(Item::as_table_like)
        .and_then(|sources| {
            sources
                .iter()
                .find(|(k, _)| canonicalize_pypi_name(k) == hit.name)
                .map(|(_, v)| v)
        })
        .and_then(Item::as_table_like)
        .and_then(|t| t.get("url"))
        .and_then(Item::as_str);
    if !names_hit(source) {
        return Err(format!(
            "{}'s `[tool.uv.sources]` entry for {} no longer routes it to this patch",
            meta.rel, hit.name
        ));
    }
    let manifest = doc.get("manifest").and_then(Item::as_table_like);
    for key in [
        "requirements",
        "constraints",
        "build-constraints",
        "overrides",
    ] {
        for entry in manifest
            .and_then(|m| m.get(key))
            .and_then(Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_inline_table)
        {
            let names_package = entry
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| canonicalize_pypi_name(n) == hit.name);
            if names_package
                && entry.get("url").is_some()
                && !names_hit(entry.get("url").and_then(Value::as_str))
            {
                return Err(format!(
                    "its `[manifest] {key}` record of {} routes it to another artifact",
                    hit.name
                ));
            }
        }
    }
    Ok(())
}

/// Retire each pin `rel` no longer locks that its paired metadata still
/// wires through a hosted override (#1445): the `override-dependencies`
/// entry the hosted run added for a transitive package, its
/// `[tool.uv.sources]` URL, and the lock's `[manifest]` record of them,
/// which `uv remove <parent>` / `uv lock --upgrade-package <parent>` leave
/// behind (uv never edits either line). Removing all three is what `uv
/// lock` itself writes once the lines are gone, so the lock stays
/// `--locked`-clean; nothing is fetched. A pin with no such override left
/// is not handled here, so it is refused like any unrestorable pin.
async fn retire_orphaned_overrides(
    view: &mut View<'_>,
    rel: &str,
    pins: &BTreeMap<&str, &HostedPin>,
    ctx: &Ctx<'_>,
    result: &mut FormatResult,
) {
    let pending: Vec<&HostedPin> = pins
        .values()
        .filter(|p| p.files.iter().any(|f| f == rel))
        .filter(|p| !result.handled.contains(&p.uuid) && !result.refused.contains_key(&p.uuid))
        .copied()
        .collect();
    if pending.is_empty() {
        return;
    }
    let Ok(Some(text)) = view.read(rel).await else {
        return;
    };
    let Ok(mut doc) = text.parse::<DocumentMut>() else {
        return;
    };
    let (collection, pep751) = crate::utils::python_lock::lock_package_collection(&doc);
    if pep751 {
        return;
    }
    let locked: BTreeSet<String> = doc
        .get(collection)
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flat_map(|p| p.iter())
        .filter_map(|p| p.get("name").and_then(Item::as_str))
        .map(canonicalize_pypi_name)
        .collect();
    let Some(metadata_rel) = paired_metadata_path(rel) else {
        return;
    };
    let script = crate::utils::python_lock::is_script_lock_name(rel);
    let mut meta = match load_metadata(view, &metadata_rel, script).await {
        Ok(Some(meta)) => meta,
        Ok(None) => return,
        // The metadata is where a leftover override lives: say why it
        // cannot be read rather than that no wiring was found.
        Err(why) => {
            for pin in &pending {
                result.refuse(&pin.uuid, format!("{rel}: {why}"));
            }
            return;
        }
    };
    let styles = SpecStyle::learn(&doc, Some(&meta));
    let mut retired: BTreeSet<String> = BTreeSet::new();
    for pin in pending {
        let Some((name, version)) = pin.name_version() else {
            continue;
        };
        let hit = Hit {
            index: usize::MAX,
            uuid: pin.uuid.clone(),
            name: canonicalize_pypi_name(&name),
            version,
        };
        if locked.contains(&hit.name) || pushed_override(&meta, &hit).is_none() {
            continue;
        }
        // Retire the trio only as one: the source and every `[manifest]`
        // record of the package must still name this pin's patch, or
        // removing the override alone would leave a lock uv rejects.
        if let Err(why) = orphan_wiring_names(&doc, &meta, &hit, ctx) {
            result.refuse(&hit.uuid, format!("{rel}: {why}"));
            continue;
        }
        let before = doc.clone();
        match restore_requirements(&mut doc, &hit, Some(&meta), &styles, ctx) {
            Ok(Some(detail)) => result.warnings.push((UV_REQUIREMENT_CHANGED, detail)),
            Ok(None) => {}
            Err(why) => {
                doc = before;
                result.refuse(&hit.uuid, format!("{rel}: {why}"));
                continue;
            }
        }
        restore_metadata(&mut meta, &hit, ctx);
        result.warnings.push((
            "hosted_resolution_orphaned",
            format!(
                "{}: removed the hosted `override-dependencies` entry `{}=={}` and its \
                 `[tool.uv.sources]` URL; no {rel} entry installs it any more (the package \
                 that depended on it was removed or upgraded)",
                meta.rel, hit.name, hit.version
            ),
        ));
        retired.insert(hit.uuid);
    }
    if retired.is_empty() {
        return;
    }
    let next = preserve_line_endings(&text, doc.to_string());
    if next != text {
        view.write(rel, next);
    }
    if let Some(next) = meta.render() {
        if next != meta.text {
            view.write(&meta.rel, next);
        }
    }
    result.handled.extend(retired);
}

async fn restore_lock(
    view: &mut View<'_>,
    rel: &str,
    pins: &BTreeMap<&str, &HostedPin>,
    ctx: &Ctx<'_>,
    result: &mut FormatResult,
) {
    let Some(text) = read_or_refuse(view, rel, pins, result).await else {
        return;
    };
    let mut doc = match text.parse::<DocumentMut>() {
        Ok(doc) => doc,
        Err(e) => {
            refuse_all_in(pins, rel, result, format!("{rel} is not valid TOML: {e}"));
            return;
        }
    };
    let (collection, pep751) = crate::utils::python_lock::lock_package_collection(&doc);
    let hits = lock_hits(&doc, collection, pep751, rel, pins, ctx, result);
    if hits.is_empty() {
        return;
    }
    let refuse_hits = |result: &mut FormatResult, why: &str| {
        for hit in &hits {
            result.refuse(&hit.uuid, format!("{rel}: {why}"));
        }
    };
    let version_ok = if pep751 {
        doc.get("lock-version").and_then(Item::as_str) == Some("1.0")
    } else {
        doc.get("version").and_then(Item::as_integer) == Some(1)
    };
    if !version_ok {
        return refuse_hits(result, "unsupported lock version");
    }
    if pnpm::is_pnpm(&doc) {
        if restore_pnpm(&mut doc, &hits, ctx, result, rel).await {
            view.write(rel, preserve_line_endings(&text, doc.to_string()));
        }
        return;
    }
    for hit in &hits {
        let Some(key) = lock_cutoff(&doc, &hit.name) else {
            continue;
        };
        result.refuse(
            &hit.uuid,
            format!(
                "{rel}: the lock's `{key}` option filters {}'s release files by upload time",
                hit.name
            ),
        );
    }
    let shape = match lock_shape(&doc, collection, pep751, &hits) {
        Ok(shape) => shape,
        Err(why) => return refuse_hits(result, &why),
    };
    let packages = doc
        .get(collection)
        .and_then(Item::as_array_of_tables)
        .expect("lock_shape found the package array");
    // uv 0.2 `[[distribution]]` locks: each hit's artifact grammar (the
    // one the rewrite wrote it in), and where this uv writes an `sdist`
    // beside inline `dependencies`.
    let legacy: BTreeMap<String, Legacy> = if collection == "distribution" {
        let skip: BTreeSet<usize> = hits.iter().map(|h| h.index).collect();
        let sdist_before_dependencies =
            distribution_sdist_before_dependencies(packages, |i| skip.contains(&i));
        hits.iter()
            .map(|h| {
                let legacy = Legacy {
                    tables: distribution_artifact_tables(packages, h.index),
                    sdist_before_dependencies,
                };
                (h.uuid.clone(), legacy)
            })
            .collect()
    } else {
        BTreeMap::new()
    };
    let distribution_inline = legacy.values().any(|l| !l.tables);
    if distribution_inline {
        // uv 0.2.12–0.2.27 apply an `exclude-newer` cutoff from the
        // project's or the user's settings, or the environment, without
        // recording it in the lock (uv ≤ 0.2.5, the sub-table grammar,
        // apply none). Those are the best evidence of the cutoff the lock
        // was made under; one passed only on the command line leaves none.
        if let Err(why) = distribution_cutoff(view, rel).await {
            return refuse_hits(result, &why);
        }
    }
    if pep751 && pip_compiled(&doc, &text, &shape) {
        // Without uv's command line (`--no-header`, or a header replaced by
        // `UV_CUSTOM_COMPILE_COMMAND`) its filter flags are unknowable.
        let Some(command) = uv_header_command(&text).filter(|c| is_pip_compile(c)) else {
            return refuse_hits(
                result,
                &format!(
                    "{rel}: the lock does not record the `uv pip compile` command line, whose \
                     flags may filter which release files it records"
                ),
            );
        };
        // `--no-config` reads no settings file; `--config-file` names one
        // relative to wherever uv ran, which the lock does not record.
        let settings = if command.contains(&"--no-config") {
            Vec::new()
        } else if command
            .iter()
            .any(|a| *a == "--config-file" || a.starts_with("--config-file="))
        {
            return refuse_hits(
                result,
                "`uv pip compile --config-file` read settings that may filter which release \
                 files the lock records, and that file is not derivable from the lock",
            );
        } else if env_set("UV_CONFIG_FILE") {
            // The header never records uv's environment; one set here is
            // the best evidence of the one `uv pip compile` ran in.
            return refuse_hits(
                result,
                "`UV_CONFIG_FILE` is set, and settings read from it may filter which release \
                 files `uv pip compile` records",
            );
        } else {
            let project = match pip_settings(view, rel).await {
                Ok(settings) => settings,
                Err(why) => return refuse_hits(result, &why),
            };
            let global =
                match global_uv_settings(&|name| std::env::var_os(name), cfg!(windows)).await {
                    Ok(settings) => settings,
                    Err(why) => return refuse_hits(result, &why),
                };
            project.into_iter().chain(global).collect()
        };
        for hit in &hits {
            // A per-package cutoff of `false`, on the command line or in
            // the settings, exempts the package from the global cutoff.
            let exempt = compile_exempts(&command, &hit.name)
                || setting(&settings, "exclude-newer-package", &hit.name)
                    .is_some_and(|(_, v)| exempts(v, &hit.name));
            let why = if let Some(flag) = compile_filter(&command, &hit.name, exempt) {
                format!("`uv pip compile {flag}` filters")
            } else if !exempt
                && std::env::var_os("UV_EXCLUDE_NEWER")
                    // Empty is unset, and `false` turns the cutoff off.
                    .is_some_and(|v| !v.is_empty() && v != "false")
            {
                "the `UV_EXCLUDE_NEWER` cutoff set in this environment filters".to_string()
            } else if let Some((path, key)) = settings_filter(&settings, &hit.name, exempt) {
                format!("{path}'s uv `{key}` setting filters")
            } else {
                continue;
            };
            result.refuse(
                &hit.uuid,
                format!(
                    "{rel}: {why} which of {}'s release files `uv pip compile` records, so \
                     they are not re-derivable",
                    hit.name
                ),
            );
        }
    }

    // The paired metadata (a project lock with no pyproject beside it was
    // edited alone).
    let metadata_rel = if pep751 {
        None
    } else {
        paired_metadata_path(rel)
    };
    let script = crate::utils::python_lock::is_script_lock_name(rel);
    let mut metadata = match &metadata_rel {
        Some(m) => match load_metadata(view, m, script).await {
            Ok(meta) => meta,
            Err(why) => return refuse_hits(result, &why),
        },
        None => None,
    };
    if let Some(meta) = &metadata {
        let uv = tool_uv(&meta.doc);
        if uv.is_some_and(|uv| {
            uv.iter()
                .any(|(k, _)| k.starts_with("no-binary") || k.starts_with("no-build"))
        }) {
            return refuse_hits(
                result,
                "the project's uv `no-binary` / `no-build` settings change which artifacts \
                 the lock records",
            );
        }
    }
    if shape.assumed.registry {
        if let Err(why) = refuse_configured_index(view, rel, metadata.as_ref()).await {
            return refuse_hits(result, &why);
        }
    }

    let wanted = hits
        .iter()
        .filter(|h| !result.refused.contains_key(&h.uuid))
        .map(|h| (h.uuid.clone(), h.name.clone(), h.version.clone()))
        .collect();
    let released = fetch_release_files(&wanted, ctx, result).await;
    let styles = SpecStyle::learn(&doc, metadata.as_ref());

    let mut restored: BTreeSet<String> = BTreeSet::new();
    let mut needs_relock = false;
    for hit in &hits {
        if result.refused.contains_key(&hit.uuid) {
            continue;
        }
        let Some(release) = released.get(&(hit.name.clone(), hit.version.clone())) else {
            continue;
        };
        let legacy = legacy.get(&hit.uuid).copied();
        let shape = match legacy {
            Some(legacy) => Shape {
                tables: legacy.tables,
                ..shape.clone()
            },
            None => shape.clone(),
        };
        let artifacts = match render_artifacts(release, &shape) {
            Ok(artifacts) => artifacts,
            Err(why) => {
                result.refuse(
                    &hit.uuid,
                    format!("{rel}: {}=={}: {why}", hit.name, hit.version),
                );
                continue;
            }
        };
        // A refused hit leaves the lock as it was: its entry and every
        // requirement array are restored together or not at all.
        let before = doc.clone();
        let restore = if pep751 {
            restore_pylock_entry(&mut doc, hit, &shape, artifacts).map(|()| None)
        } else {
            restore_uv_entry(&mut doc, collection, legacy, hit, &shape, artifacts, ctx)
                .and_then(|()| restore_requirements(&mut doc, hit, metadata.as_ref(), &styles, ctx))
        };
        match restore {
            Ok(Some(detail)) => {
                result.warnings.push((UV_REQUIREMENT_CHANGED, detail));
                needs_relock = true;
            }
            Ok(None) => {}
            Err(why) => {
                doc = before;
                result.refuse(&hit.uuid, format!("{rel}: {why}"));
                continue;
            }
        }
        if let Some(meta) = metadata.as_mut() {
            if restore_metadata(meta, hit, ctx) {
                result.warnings.push((
                    "upstream_uv_override_removed",
                    format!(
                        "{}: removed the `{}=={}` override-dependencies entry the hosted run \
                         adds for a transitive dependency",
                        meta.rel, hit.name, hit.version
                    ),
                ));
            }
        }
        restored.insert(hit.uuid.clone());
    }
    if restored.is_empty() {
        return;
    }
    if shape.assumed.artifacts {
        let entries: Vec<String> = hits
            .iter()
            .filter(|h| restored.contains(&h.uuid))
            .map(|h| format!("{}=={}", h.name, h.version))
            .collect();
        result.warnings.push((
            "upstream_uv_entry_rebuilt",
            rebuilt_detail(rel, &doc, &shape, &entries, needs_relock),
        ));
    }
    view.write(rel, preserve_line_endings(&text, doc.to_string()));
    if let Some(meta) = metadata {
        if let Some(next) = meta.render() {
            if next != meta.text {
                view.write(&meta.rel, next);
            }
        }
    }
    result.handled.extend(restored);
}

/// pnpm pins only the wheel it selected. Its filename is still in the
/// lock, even in a one-package project with no siblings to learn from.
/// Rebuilding the full release would change the installed wheel set.
async fn restore_pnpm(
    doc: &mut DocumentMut,
    hits: &[Hit],
    ctx: &Ctx<'_>,
    result: &mut FormatResult,
    rel: &str,
) -> bool {
    let wanted = hits
        .iter()
        .filter(|h| !result.refused.contains_key(&h.uuid))
        .map(|h| (h.uuid.clone(), h.name.clone(), h.version.clone()))
        .collect();
    let released = fetch_release_files(&wanted, ctx, result).await;
    let mut changed = false;
    for hit in hits {
        let Some(files) = released.get(&(hit.name.clone(), hit.version.clone())) else {
            continue;
        };
        let Some(package) = doc
            .get("packages")
            .and_then(Item::as_array_of_tables)
            .and_then(|packages| packages.get(hit.index))
        else {
            result.refuse(&hit.uuid, format!("{rel}: missing pnpm package entry"));
            continue;
        };
        let file = pnpm::wheel(doc, package, &hit.name, &hit.version).and_then(|(name, _)| {
            let mut matches = files.iter().filter(|f| f.filename == name);
            match (matches.next(), matches.next()) {
                (Some(file), None) if file.url.starts_with("https://files.pythonhosted.org/") => {
                    Ok(file)
                }
                _ => Err(format!(
                    "PyPI has no unique public file for pnpm's locked wheel {name}"
                )),
            }
        });
        match file {
            Ok(file) => {
                if let Err(why) = pnpm::change_requirement(doc, &hit.name, &hit.version, None) {
                    result.refuse(&hit.uuid, format!("{rel}: {why}"));
                    continue;
                }
                let package = doc
                    .get_mut("packages")
                    .and_then(Item::as_array_of_tables_mut)
                    .and_then(|packages| packages.get_mut(hit.index))
                    .expect("checked package entry");
                pnpm::repoint(package, &file.url, &file.sha256);
                result.handled.insert(hit.uuid.clone());
                changed = true;
            }
            Err(why) => result.refuse(&hit.uuid, format!("{rel}: {why}")),
        }
    }
    changed
}

/// The hosted entries of the lock; an entry naming another package or
/// version than its pin refuses it.
fn lock_hits(
    doc: &DocumentMut,
    collection: &str,
    pep751: bool,
    rel: &str,
    pins: &BTreeMap<&str, &HostedPin>,
    ctx: &Ctx<'_>,
    result: &mut FormatResult,
) -> Vec<Hit> {
    let mut hits = Vec::new();
    let Some(packages) = doc.get(collection).and_then(Item::as_array_of_tables) else {
        return hits;
    };
    let pnpm = pep751 && pnpm::is_pnpm(doc);
    for (index, package) in packages.iter().enumerate() {
        let location = if pnpm {
            artifact_tables(package)
                .into_iter()
                .filter_map(|a| a.get("url")?.as_str())
                .find(|url| pin_of(url, pins, ctx).is_some())
        } else if pep751 {
            package
                .get("archive")
                .and_then(Item::as_table_like)
                .and_then(|a| a.get("url"))
                .and_then(Item::as_str)
        } else {
            UvSource::of(package).and_then(UvSource::url)
        };
        let Some(pin) = location.and_then(|l| pin_of(l, pins, ctx)) else {
            continue;
        };
        let name = package.get("name").and_then(Item::as_str).unwrap_or("");
        let version = package.get("version").and_then(Item::as_str).unwrap_or("");
        let agrees = pin.name_version().is_some_and(|(n, v)| {
            canonicalize_pypi_name(&n) == canonicalize_pypi_name(name) && v == version
        });
        if !agrees {
            result.refuse(
                &pin.uuid,
                format!(
                    "{rel}: the entry wiring it names {name:?} {version:?}, not {}",
                    pin.purl
                ),
            );
            continue;
        }
        hits.push(Hit {
            index,
            uuid: pin.uuid.clone(),
            name: canonicalize_pypi_name(name),
            version: version.to_string(),
        });
    }
    hits
}

/// The registry a sibling package resolves from.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SiblingRegistry<'a> {
    /// Its `source = { registry }` (uv.lock) or `index` (pylock).
    Named(&'a str),
    /// A pylock entry with no `index` whose artifacts are all PyPI files.
    PypiFiles,
    /// A pylock entry with no `index` whose artifacts come from this host.
    Files(String),
}

impl SiblingRegistry<'_> {
    fn describe(&self) -> String {
        match self {
            Self::Named(r) => r.to_string(),
            Self::PypiFiles => "PyPI files with no `index`".to_string(),
            Self::Files(host) => format!("files on {host}"),
        }
    }
}

/// A package's `wheels` and `sdist` artifact tables, in either spelling:
/// inline (`wheels = [{ … }]`, as uv writes them) or standard tables
/// (`[[packages.wheels]]` / `[packages.sdist]`, as `pip lock` does, and uv
/// ≤ 0.2.5's `[[distribution.wheel]]` / `[distribution.sdist]`).
fn artifact_tables(package: &toml_edit::Table) -> Vec<&dyn TableLike> {
    let mut tables = table_likes(package.get("wheels").or_else(|| package.get("wheel")));
    tables.extend(package.get("sdist").and_then(Item::as_table_like));
    tables
}

/// The lowercased `host[:port]` of `url` (never its userinfo).
fn url_host(url: &str) -> String {
    crate::utils::redact::url_host(url)
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Where a pylock entry without an `index` resolves from: PyPI when every
/// artifact is a PyPI file (what `uv pip compile` writes for the default
/// index); `None` for an entry with no registry artifacts (a `vcs`,
/// `directory` or `archive` package).
fn pylock_unindexed_registry(package: &toml_edit::Table) -> Option<SiblingRegistry<'static>> {
    let urls: Vec<&str> = artifact_tables(package)
        .into_iter()
        .filter_map(|a| a.get("url")?.as_str())
        .collect();
    let other = urls
        .iter()
        .map(|u| url_host(u))
        .find(|host| host != "files.pythonhosted.org");
    match (urls.is_empty(), other) {
        (true, _) => None,
        (false, None) => Some(SiblingRegistry::PypiFiles),
        (false, Some(host)) => Some(SiblingRegistry::Files(host)),
    }
}

/// Whether a PEP 751 lock was written by `uv pip compile`, which (since
/// uv 0.9.16) records only the files its build filters and `exclude-newer`
/// cutoffs let through (#1613). `uv export` records every file and an
/// `index`; a lock whose header is gone (`--no-header`) is told apart by
/// the `index` its siblings lack.
fn pip_compiled(doc: &DocumentMut, text: &str, shape: &Shape) -> bool {
    if shape.selected_only || doc.get("created-by").and_then(Item::as_str) != Some("uv") {
        return false;
    }
    match uv_header_command(text) {
        Some(command) if is_pip_compile(&command) => true,
        Some(command) if command.first() == Some(&"export") => false,
        // No header, or one `UV_CUSTOM_COMPILE_COMMAND` replaced.
        _ => !shape.index,
    }
}

/// Whether the uv environment variable `name` is set to a value.
fn env_set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// `Err(why)` when a uv setting sets the `exclude-newer` cutoff that uv
/// 0.2.12–0.2.27 apply to the `[[distribution]]` lock `rel` without
/// recording it: the project's (`uv.toml`, else a pyproject's `[tool.uv]`,
/// in the lock's directory or above), the user's or the system's
/// `uv.toml`, or `UV_EXCLUDE_NEWER`.
async fn distribution_cutoff(view: &mut View<'_>, rel: &str) -> Result<(), String> {
    let consequence = "which uv 0.2.12–0.2.27 apply to a `[[distribution]]` lock without \
                       recording it, so which release files the lock kept is not derivable";
    if std::env::var_os("UV_EXCLUDE_NEWER").is_some_and(|v| !v.is_empty() && v != "false") {
        return Err(format!(
            "`UV_EXCLUDE_NEWER` is set in this environment, {consequence}"
        ));
    }
    let project = pip_settings(view, rel).await?;
    let global = global_uv_settings(&|name| std::env::var_os(name), cfg!(windows)).await?;
    for (path, settings) in project.iter().chain(&global) {
        if let Some(key) = crate::utils::python_lock::sets_exclude_newer(settings) {
            return Err(format!("{path} sets uv `{key}`, {consequence}"));
        }
    }
    Ok(())
}

/// Whether a header command line is `uv pip compile`'s. uv records global
/// options where they were given, before `pip` or between it and
/// `compile` (`uv --no-config pip compile …`).
fn is_pip_compile(command: &[&str]) -> bool {
    command
        .iter()
        .position(|a| *a == "pip")
        .is_some_and(|pip| command[pip + 1..].contains(&"compile"))
}

/// The arguments of the `uv …` command line uv's autogenerated header
/// records, after `uv`.
fn uv_header_command(text: &str) -> Option<Vec<&str>> {
    text.lines()
        .take_while(|line| line.starts_with('#'))
        .find_map(|line| {
            let mut words = line.trim_start_matches('#').split_whitespace();
            (words.next() == Some("uv")).then(|| words.collect())
        })
}

/// #1603: why uv would refuse a patched wheel wired into the PEP 751 lock
/// `text` for `name`, if it would. uv installs a package only from an sdist
/// under `--no-binary` (naming it or `:all:`), and every Socket artifact is
/// a wheel, so `uv pip sync` / `uv pip install -r` of the wired lock fails
/// ("marked as `--no-binary` but is itself a binary distribution"). The
/// signals are the `uv pip compile` command line the header records and
/// the uv `settings` files (as [`settings_no_binary`] reads them), which
/// `uv pip sync` reads whether or not `uv pip compile` ran with
/// `--no-config`. Only a lock uv wrote is checked: another installer reads
/// no uv setting. The document supplies the lock's creator, and the
/// original text supplies the command in the header comments.
pub(crate) fn pylock_no_binary(
    doc: &DocumentMut,
    text: &str,
    name: &str,
    settings: &[(String, toml_edit::Table)],
) -> Option<String> {
    if doc.get("created-by").and_then(Item::as_str) != Some("uv") {
        return None;
    }
    let name = canonicalize_pypi_name(name);
    let command = uv_header_command(text).filter(|c| is_pip_compile(c));
    let reason =
        if command.is_some_and(|command| binary_flag_covers(&command, "--no-binary", &name)) {
            "the lock's `uv pip compile --no-binary`".to_string()
        } else {
            let (path, key) = settings_no_binary(settings, &name)?;
            format!("{path}'s uv `{key}` setting")
        };
    Some(format!(
        "{reason} covers {name}, so uv installs {name} only from an sdist and `uv pip sync` of the lock would fail on \
         the patched wheel (\"marked as `--no-binary` but is itself a binary distribution\"); \
         patches ship as wheels, so to wire one let uv install {name} from a wheel"
    ))
}

/// In a requirements file uv 0.11.19 and 0.11.32 combine restrictions line by line.
/// A separate `:none:` line doesn't undo an earlier line or an include.
pub(crate) fn requirements_no_binary(
    name: &str,
    options: &[(String, String)],
    settings: &[(String, toml_edit::Table)],
) -> Option<String> {
    let name = canonicalize_pypi_name(name);
    let (file, option) = match options
        .iter()
        .find(|(_, value)| specifiers_cover(false, value.split(',').map(str::trim), &name))
    {
        Some((path, value)) => (path.clone(), format!("--no-binary {value}")),
        None => settings_no_binary(settings, &name)?,
    };
    Some(format!(
        "{file} sets `{option}` for {name}. `uv pip install` and `uv pip sync` would reject \
         the patched wheel. Allow wheels for {name} before installing with uv."
    ))
}

/// Whether the `uv pip compile` `command`'s `flag` (`--no-binary` or
/// `--only-binary`) covers `name` (PEP 503 canonical): pip's
/// comma-separated values naming it or `:all:`, where `:none:` clears the
/// values before it.
fn binary_flag_covers(command: &[&str], flag: &str, name: &str) -> bool {
    let mut covered = false;
    let mut args = command.iter();
    while let Some(arg) = args.next() {
        let value = match arg.split_once('=') {
            Some((f, value)) if f == flag => Some(value),
            None if *arg == flag => args.next().copied(),
            _ => None,
        };
        if let Some(value) = value {
            covered = specifiers_cover(covered, value.split(','), name);
        }
    }
    covered
}

/// Whether pip-style package specifiers, applied in order to an earlier
/// verdict `covered`, cover `name` (PEP 503 canonical): a value naming it
/// or `:all:` covers it, and `:none:` clears the values before it (uv
/// reads a settings list the same way as repeated flags).
fn specifiers_cover<'a>(
    mut covered: bool,
    values: impl IntoIterator<Item = &'a str>,
    name: &str,
) -> bool {
    for value in values {
        match value {
            ":none:" => covered = false,
            ":all:" => covered = true,
            value if canonicalize_pypi_name(value) == name => covered = true,
            _ => {}
        }
    }
    covered
}

/// The uv setting in `files` under which `uv pip` installs `name` (PEP 503
/// canonical) only from an sdist, as `(file that sets it, key)`. Checked
/// against uv 0.11: `[pip] no-binary` (naming it or `:all:`, read in order
/// with `:none:` clearing the values before it) and the
/// top-level settings add up rather than one replacing the other; at the
/// top level the first file setting `no-binary` decides it for every
/// package, and `no-binary = false` turns off the `no-binary-package`
/// lists, which otherwise add up across files.
fn settings_no_binary(
    files: &[(String, toml_edit::Table)],
    name: &str,
) -> Option<(String, String)> {
    let pip = files.iter().find(|(_, uv)| {
        pip_table(uv)
            .and_then(|pip| pip.get("no-binary"))
            .and_then(Item::as_array)
            .is_some_and(|list| {
                specifiers_cover(false, list.iter().filter_map(Value::as_str), name)
            })
    });
    if let Some((path, _)) = pip {
        return Some((path.clone(), "[pip] no-binary".to_string()));
    }
    let all = files
        .iter()
        .find_map(|(path, uv)| Some((path, uv.get("no-binary")?.as_bool()?)));
    match all {
        Some((path, true)) => return Some((path.clone(), "no-binary".to_string())),
        Some((_, false)) => return None,
        None => {}
    }
    files
        .iter()
        .find(|(_, uv)| {
            uv.get("no-binary-package")
                .is_some_and(|v| v.as_array().is_some() && names_package(v, name))
        })
        .map(|(path, _)| (path.clone(), "no-binary-package".to_string()))
}

/// The uv settings table `uv pip` reads for a lock in the project root,
/// labelled with the file it came from: the root's `uv.toml` text, else
/// its `pyproject` text's `[tool.uv]`, else (when the root sets none) the
/// `ancestor` settings file above it ([`find_ancestor_uv_config`]). Like
/// uv, a `uv.toml` replaces pyproject's settings. A file that does not
/// parse sets nothing here: uv reports it itself.
///
/// [`find_ancestor_uv_config`]: crate::utils::python_script::find_ancestor_uv_config
pub(crate) fn root_uv_settings(
    uv_toml: Option<&str>,
    pyproject: Option<&str>,
    ancestor: Option<&crate::utils::python_script::UvConfig>,
) -> Option<(String, toml_edit::Table)> {
    if let Some(text) = uv_toml {
        let doc = text.parse::<DocumentMut>().ok()?;
        return Some(("uv.toml".to_string(), doc.as_table().clone()));
    }
    if let Some(uv) = pyproject.and_then(pyproject_uv_table) {
        return Some(("pyproject.toml".to_string(), uv));
    }
    let ancestor = ancestor?;
    if ancestor.is_uv_toml() {
        let doc = ancestor.text.parse::<DocumentMut>().ok()?;
        Some((ancestor.rel.clone(), doc.as_table().clone()))
    } else {
        Some((ancestor.rel.clone(), pyproject_uv_table(&ancestor.text)?))
    }
}

/// A pyproject text's `[tool.uv]` table (also spelled inline).
fn pyproject_uv_table(text: &str) -> Option<toml_edit::Table> {
    let doc = text.parse::<DocumentMut>().ok()?;
    let uv = doc.get("tool")?.get("uv")?;
    uv.as_table()
        .cloned()
        .or_else(|| uv.as_inline_table().map(|t| t.clone().into_table()))
}

/// Whether a filter setting's value reaches `name`: `true`, a cutoff date,
/// a list naming it (or `:all:`), or a per-package cutoff table naming it
/// with anything but `false` (uv's "no cutoff").
fn names_package(item: &Item, name: &str) -> bool {
    if let Some(cutoffs) = item.as_table_like() {
        return cutoffs.iter().any(|(package, cutoff)| {
            canonicalize_pypi_name(package) == name && cutoff.as_bool() != Some(false)
        });
    }
    match item.as_value() {
        Some(Value::Boolean(on)) => *on.value(),
        Some(Value::String(_)) | Some(Value::Datetime(_)) => true,
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_str)
            .any(|v| v == ":all:" || canonicalize_pypi_name(v) == name),
        _ => false,
    }
}

/// The `exclude-newer` option uv recorded in lock `doc` that filters
/// canonical package `name`'s release files by upload time, if any: a
/// per-package `exclude-newer-package` naming it (#1604), else a global
/// cutoff it is not exempted from. uv 0.2.28–0.2.33 record the global
/// cutoff at the lock's top level, later releases under `[options]`. The
/// unwind cannot tell which files such a cutoff kept, so it refuses the
/// pin, and the hosted rewrite refuses to write one it could not unwind.
pub(crate) fn lock_cutoff<'a>(doc: &'a DocumentMut, name: &str) -> Option<&'a str> {
    let options = doc.get("options").and_then(Item::as_table_like);
    let global = options
        .into_iter()
        .chain(Some(doc.as_table() as &dyn TableLike))
        .find_map(crate::utils::python_lock::sets_exclude_newer);
    let cutoffs = options.and_then(|o| o.get("exclude-newer-package"));
    if cutoffs.is_some_and(|c| names_package(c, name)) {
        return Some("exclude-newer-package");
    }
    global.filter(|_| !cutoffs.is_some_and(|c| exempts(c, name)))
}

/// Whether a per-package cutoff table exempts `name` from the global
/// cutoff (an entry of `false`).
fn exempts(cutoffs: &Item, name: &str) -> bool {
    cutoffs.as_table_like().is_some_and(|cutoffs| {
        cutoffs.iter().any(|(package, cutoff)| {
            canonicalize_pypi_name(package) == name && cutoff.as_bool() == Some(false)
        })
    })
}

/// Whether `command` exempts `name` from the global cutoff with
/// `--exclude-newer-package <name>=false`.
fn compile_exempts(command: &[&str], name: &str) -> bool {
    let mut args = command.iter();
    while let Some(arg) = args.next() {
        let value = match arg.split_once('=') {
            Some(("--exclude-newer-package", value)) => Some(value),
            None if *arg == "--exclude-newer-package" => args.next().copied(),
            _ => None,
        };
        if value
            .and_then(|v| v.split_once('='))
            .is_some_and(|(package, cutoff)| {
                canonicalize_pypi_name(package) == name && cutoff == "false"
            })
        {
            return true;
        }
    }
    false
}

/// The `uv pip compile` flag in `command` that filters `name`'s files:
/// `--no-build`, `--only-binary` / `--no-binary` naming it or `:all:`,
/// `--exclude-newer` unless `name` is `exempt`, or an
/// `--exclude-newer-package` cutoff for it.
fn compile_filter(command: &[&str], name: &str, exempt: bool) -> Option<String> {
    let mut args = command.iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (*arg, None),
        };
        let applies = match flag {
            "--no-build" => true,
            // `false` turns the cutoff off (uv 0.11.24+).
            "--exclude-newer" => {
                inline.or_else(|| args.next().copied()) != Some("false") && !exempt
            }
            "--only-binary" | "--no-binary" => {
                if inline.is_none() {
                    args.next();
                }
                binary_flag_covers(command, flag, name)
            }
            "--exclude-newer-package" => {
                let Some(value) = inline.or_else(|| args.next().copied()) else {
                    continue;
                };
                value.split_once('=').is_some_and(|(package, cutoff)| {
                    canonicalize_pypi_name(package) == name && cutoff != "false"
                })
            }
            _ => false,
        };
        if applies {
            return Some(flag.to_string());
        }
    }
    None
}

/// The uv settings `uv pip compile` reads beside a pylock, as `(settings
/// file, its uv table)`: the nearest `uv.toml`, else a pyproject with a
/// `[tool.uv]` table, in the lock's directory or above it. Like uv, a
/// pyproject that does not parse is passed over.
async fn pip_settings(
    view: &mut View<'_>,
    rel: &str,
) -> Result<Option<(String, toml_edit::Table)>, String> {
    let mut dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    loop {
        let path = |file: &str| {
            if dir.is_empty() {
                file.to_string()
            } else {
                format!("{dir}/{file}")
            }
        };
        let uv_toml = path("uv.toml");
        if let Some(text) = view.read(&uv_toml).await? {
            let doc = text
                .parse::<DocumentMut>()
                .map_err(|e| format!("{uv_toml} is not valid TOML: {e}"))?;
            return Ok(Some((uv_toml, doc.as_table().clone())));
        }
        let pyproject = path("pyproject.toml");
        if let Some(text) = view.read(&pyproject).await? {
            if let Some(uv) = pyproject_uv_table(&text) {
                return Ok(Some((pyproject, uv)));
            }
        }
        if dir.is_empty() {
            return Ok(None);
        }
        dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
    }
}

/// The user- and system-level `uv.toml` files uv reads after the project's
/// settings, as `(path, table)` in that order: `$XDG_CONFIG_HOME/uv` (else
/// `~/.config/uv`, or `%APPDATA%\uv` on Windows), then the first
/// `$XDG_CONFIG_DIRS` entry holding one (default `/etc/xdg`), else
/// `/etc/uv` (`%PROGRAMDATA%\uv` on Windows). A relative or empty variable
/// counts as unset.
async fn global_uv_settings(
    var: &impl Fn(&str) -> Option<std::ffi::OsString>,
    windows: bool,
) -> Result<Vec<(String, toml_edit::Table)>, String> {
    use std::path::PathBuf;
    // uv's boolish `UV_NO_CONFIG` reads no settings file.
    let no_config = var("UV_NO_CONFIG")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|v| ["1", "true", "yes", "y", "on"].contains(&v.to_lowercase().as_str()));
    if no_config {
        return Ok(Vec::new());
    }
    let absolute = |name: &str| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let file = |dir: PathBuf| dir.join("uv").join("uv.toml");
    let (user, system) = if windows {
        let system = absolute("PROGRAMDATA").map(file).into_iter().collect();
        (absolute("APPDATA").map(file), system)
    } else {
        let user = absolute("XDG_CONFIG_HOME")
            .or_else(|| absolute("HOME").map(|home| home.join(".config")))
            .map(file);
        // Like uv, the entries end at the first empty one.
        let dirs = var("XDG_CONFIG_DIRS")
            .and_then(|dirs| dirs.into_string().ok())
            .unwrap_or_else(|| "/etc/xdg".into());
        let mut system: Vec<_> = dirs
            .split(':')
            .take_while(|dir| !dir.is_empty())
            .map(|dir| file(PathBuf::from(dir)))
            .collect();
        system.push(PathBuf::from("/etc/uv/uv.toml"));
        (user, system)
    };
    let mut settings = Vec::new();
    // uv reads the first system file that exists.
    let candidates = user
        .into_iter()
        .map(|p| (p, false))
        .chain(system.into_iter().map(|p| (p, true)));
    for (path, system) in candidates {
        // uv passes over a candidate that is not a file (opening a
        // directory fails with `PermissionDenied` on Windows, so check
        // first); the regular-file opener also never blocks on a FIFO.
        if !tokio::fs::metadata(&path).await.is_ok_and(|m| m.is_file()) {
            continue;
        }
        let text = match crate::utils::fs::read_regular_to_string(&path).await {
            Ok(text) => text,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                ) =>
            {
                continue
            }
            Err(e) => return Err(format!("could not read {}: {e}", path.display())),
        };
        let doc = text
            .parse::<DocumentMut>()
            .map_err(|e| format!("{} is not valid TOML: {e}", path.display()))?;
        settings.push((path.display().to_string(), doc.as_table().clone()));
        if system {
            break;
        }
    }
    Ok(settings)
}

/// The uv setting that filters which of `name`'s files `uv pip compile`
/// records (`no-build`, `no-binary`, `only-binary`, `exclude-newer` and
/// their per-package forms), as `(file that sets it, key)`. A global
/// `exclude-newer*` cutoff passes over an `exempt` package.
/// `no-build-isolation` changes only how an sdist is built.
fn settings_filter(
    files: &[(String, toml_edit::Table)],
    name: &str,
    exempt: bool,
) -> Option<(String, String)> {
    let keys = files.iter().flat_map(|(_, uv)| {
        uv.iter().map(|(k, _)| k).filter(|k| *k != "pip").chain(
            pip_table(uv)
                .into_iter()
                .flat_map(|p| p.iter().map(|(k, _)| k)),
        )
    });
    for key in keys {
        let filters = ["no-build", "no-binary", "only-binary", "exclude-newer"]
            .iter()
            .any(|f| key.starts_with(f))
            && !key.starts_with("no-build-isolation");
        let global_cutoff = key.starts_with("exclude-newer") && key != "exclude-newer-package";
        if !filters || (exempt && global_cutoff) {
            continue;
        }
        if let Some((path, _)) = setting(files, key, name).filter(|(_, v)| names_package(v, name)) {
            return Some((path.to_string(), key.to_string()));
        }
    }
    None
}

fn pip_table(uv: &toml_edit::Table) -> Option<&dyn TableLike> {
    uv.get("pip").and_then(Item::as_table_like)
}

/// The value of uv setting `key` that decides for `name`, with the file
/// setting it. Like uv, the files merge key by key: lists from every file
/// add up, per-package tables merge entry by entry, and otherwise the
/// first file setting a key wins. Then `[pip]`'s value of a key wins over
/// the top level's.
fn setting<'a>(
    files: &'a [(String, toml_edit::Table)],
    key: &str,
    name: &str,
) -> Option<(&'a String, &'a Item)> {
    let in_pip: Vec<_> = files
        .iter()
        .filter_map(|(path, uv)| Some((path, pip_table(uv)?.get(key)?)))
        .collect();
    let set = if in_pip.is_empty() {
        files
            .iter()
            .filter_map(|(path, uv)| Some((path, uv.get(key)?)))
            .collect()
    } else {
        in_pip
    };
    if set.iter().all(|(_, v)| v.as_array().is_some()) {
        set.into_iter().find(|(_, v)| names_package(v, name))
    } else if set.iter().all(|(_, v)| v.is_table_like()) {
        set.into_iter().find(|(_, v)| {
            v.as_table_like()
                .is_some_and(|t| t.iter().any(|(k, _)| canonicalize_pypi_name(k) == name))
        })
    } else {
        set.into_iter().next()
    }
}

/// The registry and artifact shape the lock's other registry packages show.
fn lock_shape(
    doc: &DocumentMut,
    collection: &str,
    pep751: bool,
    hits: &[Hit],
) -> Result<Shape, String> {
    let hit_indices: BTreeSet<usize> = hits.iter().map(|h| h.index).collect();
    let packages = doc
        .get(collection)
        .and_then(Item::as_array_of_tables)
        .ok_or("the lock has no package array")?;
    let mut registries: BTreeSet<SiblingRegistry> = BTreeSet::new();
    // (keys, datetime, multiline, tables, hash_tables, package_keys)
    type Learned = (Vec<String>, bool, bool, bool, bool, Vec<String>);
    let mut shape: Option<Learned> = None;
    let mut fractional_seconds = false;
    for (i, package) in packages.iter().enumerate() {
        if hit_indices.contains(&i) {
            continue;
        }
        let registry = if pep751 {
            match package.get("index").and_then(Item::as_str) {
                Some(index) => Some(SiblingRegistry::Named(index)),
                None => pylock_unindexed_registry(package),
            }
        } else {
            UvSource::of(package)
                .and_then(UvSource::registry)
                .map(SiblingRegistry::Named)
        };
        let Some(registry) = registry else {
            continue;
        };
        registries.insert(registry);
        let artifacts = artifact_tables(package);
        fractional_seconds |= artifacts.iter().any(|a| {
            upload_time_value(*a)
                .and_then(Item::as_datetime)
                .is_some_and(|t| t.to_string().contains('.'))
        });
        if shape.is_some() {
            continue;
        }
        // The first wheel, else the sdist.
        let Some(artifact) = artifacts.first() else {
            continue;
        };
        let keys: Vec<String> = artifact.iter().map(|(k, _)| k.to_string()).collect();
        let datetime = upload_time_value(*artifact).is_some_and(|v| v.as_datetime().is_some());
        let multiline = package
            .get("wheels")
            .and_then(Item::as_array)
            .is_none_or(|a| a.to_string().contains('\n'));
        let tables = match package.get("wheels").or_else(|| package.get("wheel")) {
            Some(Item::ArrayOfTables(wheels)) => !wheels.is_empty(),
            Some(Item::Value(Value::Array(wheels))) if !wheels.is_empty() => false,
            _ => package.get("sdist").is_some_and(Item::is_table),
        };
        let hash_tables = artifact.get("hashes").is_some_and(Item::is_table);
        let package_keys = package.iter().map(|(k, _)| k.to_string()).collect();
        shape = Some((keys, datetime, multiline, tables, hash_tables, package_keys));
    }
    if registries.len() > 1 {
        return Err(format!(
            "the lock's packages come from several registries ({}); the entry's is \
             ambiguous",
            registries
                .iter()
                .map(SiblingRegistry::describe)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // A `[[package]]` lock (uv 0.2.35 and later, and every script lock)
    // names its grammar in its header, so a hit with no sibling is still
    // restorable. A pylock and a uv 0.2 `[[distribution]]` lock record
    // nothing that tells their writers' artifact shapes apart.
    let versioned = !pep751 && collection == "package";
    let mut assumed = Assumed::default();
    let (registry, index) = match registries.pop_first() {
        None if versioned => {
            assumed.registry = true;
            (DEFAULT_INDEX.to_string(), true)
        }
        None => {
            return Err(
                "no sibling registry package shows the registry and artifact fields the lock \
                 records"
                    .to_string(),
            )
        }
        Some(SiblingRegistry::Named(registry)) => (registry.to_string(), true),
        Some(SiblingRegistry::PypiFiles) => (DEFAULT_INDEX.to_string(), false),
        Some(SiblingRegistry::Files(host)) => {
            return Err(format!(
                "the lock's packages record no `index` and carry files from {host}, which is \
                 not PyPI, so its release files cannot be re-derived"
            ))
        }
    };
    if !is_pypi_simple(&registry) {
        return Err(format!(
            "the lock's registry {registry} is not PyPI, so its release files cannot be \
             re-derived"
        ));
    }
    let (keys, datetime, multiline, tables, hash_tables, package_keys) =
        match shape {
            Some(learned) => learned,
            // uv's own layout: inline tables, string timestamps, one wheel per
            // line.
            None if versioned => {
                assumed.artifacts = true;
                let keys = revision_artifact_keys(doc)?;
                (keys, false, true, false, false, Vec::new())
            }
            None => return Err(
                "no sibling registry package records an artifact, so which artifact fields the \
                 lock records is not derivable"
                    .to_string(),
            ),
        };
    let known = ["url", "hash", "hashes", "size", "name"];
    if let Some(unknown) = keys
        .iter()
        .find(|k| !known.contains(&k.as_str()) && !UPLOAD_TIME_KEYS.contains(&k.as_str()))
    {
        return Err(format!(
            "sibling artifacts carry an unknown field `{unknown}`"
        ));
    }
    Ok(Shape {
        registry,
        index,
        whole_seconds: pep751 && !fractional_seconds,
        keys,
        datetime,
        multiline,
        tables,
        hash_tables,
        selected_only: pep751 && doc.get("created-by").and_then(Item::as_str) == Some("pip"),
        package_keys,
        assumed,
    })
}

/// The registry uv resolves from when nothing configures another, as it
/// spells it in a lock's `source = { registry = … }`.
const DEFAULT_INDEX: &str = "https://pypi.org/simple";

/// A `[[package]]` lock's `revision` (absent before uv 0.6.0, read as 0).
fn lock_revision(doc: &DocumentMut) -> Option<i64> {
    match doc.get("revision") {
        None => Some(0),
        Some(revision) => revision.as_integer(),
    }
}

/// The artifact fields uv records for a registry file in a `[[package]]`
/// lock, by the lock's `revision`, as real `uv lock` output of uv 0.2.35
/// through 0.12.17 shows them: `url`, `hash` and `size` with no revision
/// (uv 0.2.35–0.5) and at revision 1 (uv 0.6.0–0.6.14), and those plus
/// `upload-time` at revisions 2 (uv 0.6.15–0.8.3) and 3 (uv 0.8.4 and
/// later). uv 0.6.15–0.6.17 spell the timestamp `upload_time`; they and
/// every later release read both spellings, so the later one is written.
/// A newer revision may record fields unknown here: `Err`.
fn revision_artifact_keys(doc: &DocumentMut) -> Result<Vec<String>, String> {
    let keys: &[&str] = match lock_revision(doc) {
        Some(0 | 1) => &["url", "hash", "size"],
        Some(2 | 3) => &["url", "hash", "size", "upload-time"],
        revision => {
            return Err(format!(
                "no other registry package of the lock shows the artifact fields uv records at \
                 its `revision` ({}), and socket-patch knows them only up to revision 3",
                revision.map_or("not an integer".to_string(), |r| r.to_string())
            ))
        }
    };
    Ok(keys.iter().map(|key| key.to_string()).collect())
}

/// The `upstream_uv_entry_rebuilt` detail: `entries` came back with no
/// sibling to copy the shape from ([`Assumed`]), so say what they were
/// rebuilt as and how to check the result.
fn rebuilt_detail(
    rel: &str,
    doc: &DocumentMut,
    shape: &Shape,
    entries: &[String],
    needs_relock: bool,
) -> String {
    let revision = match lock_revision(doc) {
        Some(0) | None => "a lock with no `revision`".to_string(),
        Some(revision) => format!("lock revision {revision}"),
    };
    let fields: Vec<String> = shape.keys.iter().map(|key| format!("`{key}`")).collect();
    let index = if shape.assumed.registry {
        format!(" on the default index {}", shape.registry)
    } else {
        String::new()
    };
    // Both spellings read alike in every uv that writes revision 2.
    let spelling =
        if shape.keys.iter().any(|key| key == "upload-time") && lock_revision(doc) == Some(2) {
            " (uv 0.6.15–0.6.17 spell `upload-time` as `upload_time`, and read both)"
        } else {
            ""
        };
    let check = match crate::utils::python_lock::script_of_lock(rel) {
        Some(script) => format!("uv lock --check --script {script}"),
        None => "uv lock --check".to_string(),
    };
    let guidance = if needs_relock {
        String::new()
    } else {
        format!("; run `{check}` to confirm the lock is current")
    };
    format!(
        "{rel}: no other registry package of the lock shows how it records one, so {} was \
         rebuilt from PyPI{index} with the artifact fields uv records for {revision} ({}){spelling}{guidance}",
        entries.join(", "),
        fields.join(", ")
    )
}

/// The uv settings that name a package index. With one set, uv may resolve
/// a registry package from somewhere other than PyPI's default index.
const INDEX_SETTINGS: [&str; 5] = [
    "index",
    "index-url",
    "extra-index-url",
    "find-links",
    "no-index",
];

/// The environment variables that set [`INDEX_SETTINGS`].
const INDEX_ENV: [&str; 6] = [
    "UV_INDEX",
    "UV_DEFAULT_INDEX",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "UV_FIND_LINKS",
    "UV_NO_INDEX",
];

/// `Err(why)` when uv is configured with a package index for the lock
/// `rel`: in its paired metadata's `[tool.uv]`, the settings file uv reads
/// beside it, the user's or the system's `uv.toml`, or the environment. A
/// lock whose registry packages are all hosted shows no registry
/// ([`Assumed::registry`]), so they go back on PyPI's default index only
/// when nothing names another one.
async fn refuse_configured_index(
    view: &mut View<'_>,
    rel: &str,
    metadata: Option<&Metadata>,
) -> Result<(), String> {
    let consequence = "and no other registry package of the lock shows which registry it \
                       resolves from, so the entry's registry is not derivable";
    if let Some(name) = INDEX_ENV.iter().find(|name| env_set(name)) {
        return Err(format!(
            "`{name}` is set in this environment, {consequence}"
        ));
    }
    let names_index = |uv: &dyn TableLike| INDEX_SETTINGS.iter().find(|key| uv.contains_key(key));
    if let Some(meta) = metadata {
        if let Some(key) = tool_uv(&meta.doc).and_then(names_index) {
            return Err(format!("{} sets uv `{key}`, {consequence}", meta.rel));
        }
    }
    let project = pip_settings(view, rel).await?;
    let global = global_uv_settings(&|name| std::env::var_os(name), cfg!(windows)).await?;
    for (path, settings) in project.iter().chain(&global) {
        if let Some(key) = names_index(settings) {
            return Err(format!("{path} sets uv `{key}`, {consequence}"));
        }
    }
    Ok(())
}

/// The artifact timestamp key, in both spellings uv has written:
/// `upload_time` (uv 0.6.15–0.6.17, lock revision 2) and `upload-time`
/// (uv 0.7.0 and later, and PEP 751 pylock files). A re-derived artifact
/// keeps the spelling its sibling shows.
const UPLOAD_TIME_KEYS: [&str; 2] = ["upload-time", "upload_time"];

/// An artifact's timestamp, under whichever spelling it records.
fn upload_time_value(artifact: &dyn TableLike) -> Option<&Item> {
    UPLOAD_TIME_KEYS.iter().find_map(|k| artifact.get(k))
}

/// uv's timestamp of a PyPI `upload_time_iso_8601`: milliseconds in
/// uv.lock (`2023-10-17T17:46:21.184066Z` → `2023-10-17T17:46:21.184Z`;
/// trailing fractional zeros are not printed), truncated to whole seconds
/// in pylock files (`2023-10-17T17:46:21Z`).
fn upload_time(iso: &str, whole_seconds: bool) -> Option<String> {
    let iso = iso.strip_suffix('Z')?;
    let (seconds, fraction) = iso.split_once('.').unwrap_or((iso, ""));
    if seconds.len() != 19 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if whole_seconds {
        return Some(format!("{seconds}Z"));
    }
    let mut millis: String = fraction.chars().take(3).collect();
    while millis.ends_with('0') {
        millis.pop();
    }
    Some(if millis.is_empty() {
        format!("{seconds}Z")
    } else {
        format!("{seconds}.{millis}Z")
    })
}

/// One artifact inline table in the sibling shape.
fn render_artifact(file: &PypiFile, shape: &Shape) -> Result<String, String> {
    let mut fields = Vec::with_capacity(shape.keys.len());
    for key in &shape.keys {
        let value = match key.as_str() {
            "url" => toml_quote(&file.url),
            "name" => toml_quote(&file.filename),
            "hash" => toml_quote(&format!("sha256:{}", file.sha256)),
            "hashes" => format!("{{ sha256 = {} }}", toml_quote(&file.sha256)),
            "size" => file
                .size
                .ok_or_else(|| format!("PyPI reports no size for {}", file.filename))?
                .to_string(),
            key if UPLOAD_TIME_KEYS.contains(&key) => {
                let time = file
                    .upload_time
                    .as_deref()
                    .and_then(|iso| upload_time(iso, shape.whole_seconds))
                    .ok_or_else(|| format!("PyPI reports no upload time for {}", file.filename))?;
                if shape.datetime {
                    time
                } else {
                    toml_quote(&time)
                }
            }
            other => return Err(format!("unknown artifact field `{other}`")),
        };
        fields.push(format!("{key} = {value}"));
    }
    Ok(format!("{{ {} }}", fields.join(", ")))
}

/// `(sdist, wheels)` items for a release, in the sibling shape.
fn render_artifacts(
    release: &[PypiFile],
    shape: &Shape,
) -> Result<(Option<Item>, Option<Item>), String> {
    if !universal_release(release) {
        return Err(
            "the release ships platform- or interpreter-specific wheels, and which of them uv \
             kept (requires-python and environment filtering) is not derivable"
                .to_string(),
        );
    }
    let (wheels, sdists): (Vec<&PypiFile>, Vec<&PypiFile>) =
        release.iter().partition(|f| f.filename.ends_with(".whl"));
    let (wheels, sdists) = match (shape.selected_only, wheels.len()) {
        (false, _) | (true, 0) => (wheels, sdists),
        // pip installs a wheel over the sdist, and records only it.
        (true, 1) => (wheels, Vec::new()),
        (true, _) => {
            return Err(
                "`pip lock` records only the one wheel pip selected, and which of this \
                 release's several wheels that is depends on the interpreter that ran it"
                    .to_string(),
            )
        }
    };
    let sdist = match sdists.as_slice() {
        [] => None,
        [one] => Some(render_artifact(one, shape)?),
        _ => return Err("the release has several source distributions".to_string()),
    };
    if shape.tables {
        let table = |text: &str| -> Result<toml_edit::Table, String> {
            toml_value(text)
                .and_then(|v| v.as_inline_table().cloned())
                .map(|t| standard_table(t, shape.hash_tables))
                .ok_or("an artifact does not render as TOML".to_string())
        };
        let sdist = sdist.as_deref().map(table).transpose()?.map(Item::Table);
        let mut array = toml_edit::ArrayOfTables::new();
        for wheel in &wheels {
            array.push(table(&render_artifact(wheel, shape)?)?);
        }
        let wheels = (!array.is_empty()).then_some(Item::ArrayOfTables(array));
        return Ok((sdist, wheels));
    }
    let wheels = if wheels.is_empty() {
        None
    } else {
        let entries = wheels
            .iter()
            .map(|f| render_artifact(f, shape))
            .collect::<Result<Vec<_>, _>>()?;
        Some(if shape.multiline {
            super::pypi::multiline_toml_array(&entries)
        } else {
            format!("[{}]", entries.join(", "))
        })
    };
    let parse = |text: Option<String>| -> Result<Option<Item>, String> {
        text.map(|t| {
            toml_value(&t)
                .map(Item::Value)
                .ok_or("an artifact does not render as TOML".to_string())
        })
        .transpose()
    };
    Ok((parse(sdist)?, parse(wheels)?))
}

/// An inline artifact table as a standard table in default layout; its
/// inline sub-tables (`hashes`) become sub-tables too when `sub_tables`.
fn standard_table(inline: toml_edit::InlineTable, sub_tables: bool) -> toml_edit::Table {
    let mut table = toml_edit::Table::new();
    for (key, mut value) in inline {
        let item = match value {
            Value::InlineTable(sub) if sub_tables => Item::Table(standard_table(sub, false)),
            _ => {
                value.decor_mut().clear();
                Item::Value(value)
            }
        };
        table.insert(&key, item);
    }
    table
}

fn inline_source(registry: &str) -> Value {
    toml_value(&format!("{{ registry = {} }}", toml_quote(registry)))
        .expect("a registry source renders as TOML")
}

/// Point `source` back at `registry`, in its own spelling, when it routes
/// `hit` to its hosted artifact: `{ url }` (or a `[….source]` table)
/// becomes `{ registry }`, and uv 0.2's string `"direct+<url>"` becomes
/// `"registry+<registry>"`. `false` when it names something else.
fn restore_source(source: &mut Item, hit: &Hit, registry: &str, ctx: &Ctx<'_>) -> bool {
    if let Item::Value(value) = source {
        return restore_source_value(value, hit, registry, ctx);
    }
    let names_hit = UvSource::of_item(source)
        .and_then(UvSource::url)
        .is_some_and(|url| names_hosted(url, hit, ctx));
    let Some(table) = source.as_table_mut().filter(|_| names_hit) else {
        return false;
    };
    table.clear();
    table.insert("registry", toml_edit::value(registry));
    true
}

/// [`restore_source`] of a `source` value (a string or an inline table).
fn restore_source_value(source: &mut Value, hit: &Hit, registry: &str, ctx: &Ctx<'_>) -> bool {
    let Some(parsed) = UvSource::of_value(source) else {
        return false;
    };
    if !parsed.url().is_some_and(|url| names_hosted(url, hit, ctx)) {
        return false;
    }
    let restored = match parsed {
        UvSource::Str(_) => Value::from(format!("registry+{registry}")),
        UvSource::Table(_) => inline_source(registry),
    };
    replace_keeping_decor(source, restored);
    true
}

/// Whether `url` is `hit`'s hosted artifact.
fn names_hosted(url: &str, hit: &Hit, ctx: &Ctx<'_>) -> bool {
    ctx.hosted_uuid(url).is_some_and(|u| u == hit.uuid)
}

/// Replace `item`'s value, keeping its decor.
fn replace_keeping_decor(slot: &mut Value, mut value: Value) {
    *value.decor_mut() = slot.decor().clone();
    *slot = value;
}

/// How a uv 0.2 `[[distribution]]` hit is laid out (see
/// [`distribution_artifact_tables`] and
/// [`distribution_sdist_before_dependencies`]).
#[derive(Clone, Copy)]
struct Legacy {
    tables: bool,
    sdist_before_dependencies: Option<bool>,
}

/// The package entry itself, and every dependent reference to it.
fn restore_uv_entry(
    doc: &mut DocumentMut,
    collection: &str,
    legacy: Option<Legacy>,
    hit: &Hit,
    shape: &Shape,
    (sdist, wheels): (Option<Item>, Option<Item>),
    ctx: &Ctx<'_>,
) -> Result<(), String> {
    let package = doc
        .get_mut(collection)
        .and_then(Item::as_array_of_tables_mut)
        .and_then(|p| p.get_mut(hit.index))
        .ok_or("the package entry vanished")?;
    let source = package
        .get_mut("source")
        .ok_or("the package entry has no `source`")?;
    if !restore_source(source, hit, &shape.registry, ctx) {
        return Err("the package `source` no longer names the hosted artifact".to_string());
    }
    // uv 0.2.18–0.2.22 write `sdist` before inline `dependencies`,
    // 0.2.23–0.2.34 after them.
    let inline_dependencies = package
        .get("dependencies")
        .is_some_and(|d| d.as_array().is_some());
    let sdist_before_dependencies = match legacy {
        Some(legacy) if sdist.is_some() && inline_dependencies => {
            legacy.sdist_before_dependencies.ok_or(
                "no other registry package of the lock carries both an `sdist` and inline \
                 `dependencies`, which uv 0.2.18–0.2.22 and 0.2.23–0.2.34 order differently, so \
                 where the entry's `sdist` goes is not derivable",
            )?
        }
        _ => false,
    };
    for key in ["sdist", "wheels", "wheel", "archive"] {
        package.remove(key);
    }
    if let Some(sdist) = sdist {
        package.insert("sdist", sdist);
    }
    let tables = legacy.is_some_and(|l| l.tables);
    if let Some(wheels) = wheels {
        // uv ≤ 0.2.5 names its wheel sub-tables `[[distribution.wheel]]`.
        package.insert(if tables { "wheel" } else { "wheels" }, wheels);
    }
    if tables {
        // uv ≤ 0.2.5 write an entry's `[distribution.sdist]` and
        // `[[distribution.wheel]]` before its `[[distribution.dependencies]]`
        // (and every other sub-table), and a new sub-table renders where
        // its key sits.
        let rank = |key: &str| match key {
            "sdist" => 0,
            "wheel" => 1,
            _ => 2,
        };
        package.sort_values_by(|a, _, b, _| rank(a.get()).cmp(&rank(b.get())));
    } else if sdist_before_dependencies {
        move_before(package, "sdist", "dependencies");
    }
    package.remove("metadata");
    restore_refs(doc.as_item_mut(), hit, &shape.registry, ctx);
    Ok(())
}

/// Move `key` right before `anchor` in `table`'s key order.
fn move_before(table: &mut toml_edit::Table, key: &str, anchor: &str) {
    let order: Vec<String> = table
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| k != key)
        .flat_map(|k| {
            if k == anchor {
                vec![key.to_string(), k]
            } else {
                vec![k]
            }
        })
        .collect();
    let rank = |k: &str| order.iter().position(|o| o == k);
    table.sort_values_by(|a, _, b, _| rank(a.get()).cmp(&rank(b.get())));
}

/// Dependents' references back to the registry: inline `{ name, source }`
/// tables, and uv 0.2's `[[distribution.dependencies]]` tables.
fn restore_refs(item: &mut Item, hit: &Hit, registry: &str, ctx: &Ctx<'_>) {
    match item {
        Item::Value(value) => restore_ref_value(value, hit, registry, ctx),
        Item::Table(table) => restore_ref_table(table, hit, registry, ctx),
        Item::ArrayOfTables(tables) => {
            for table in tables.iter_mut() {
                restore_ref_table(table, hit, registry, ctx);
            }
        }
        Item::None => {}
    }
}

fn restore_ref_table(table: &mut toml_edit::Table, hit: &Hit, registry: &str, ctx: &Ctx<'_>) {
    let names_hit = table
        .get("name")
        .and_then(Item::as_str)
        .is_some_and(|n| canonicalize_pypi_name(n) == hit.name);
    if names_hit {
        if let Some(source) = table.get_mut("source") {
            restore_source(source, hit, registry, ctx);
        }
    }
    for (_, item) in table.iter_mut() {
        restore_refs(item, hit, registry, ctx);
    }
}

fn restore_ref_value(value: &mut Value, hit: &Hit, registry: &str, ctx: &Ctx<'_>) {
    match value {
        Value::Array(array) => {
            for value in array.iter_mut() {
                restore_ref_value(value, hit, registry, ctx);
            }
        }
        Value::InlineTable(table) => {
            let names_hit = table
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| canonicalize_pypi_name(n) == hit.name);
            if names_hit {
                if let Some(source) = table.get_mut("source") {
                    restore_source_value(source, hit, registry, ctx);
                }
            }
            for (_, value) in table.iter_mut() {
                restore_ref_value(value, hit, registry, ctx);
            }
        }
        _ => {}
    }
}

/// The pylock entry: `archive` out, `index` + `sdist` + `wheels` back in the
/// sibling's key order.
fn restore_pylock_entry(
    doc: &mut DocumentMut,
    hit: &Hit,
    shape: &Shape,
    (sdist, wheels): (Option<Item>, Option<Item>),
) -> Result<(), String> {
    let package = doc
        .get_mut("packages")
        .and_then(Item::as_array_of_tables_mut)
        .and_then(|p| p.get_mut(hit.index))
        .ok_or("the package entry vanished")?;
    package.remove("archive");
    if shape.index {
        package.insert("index", toml_edit::value(shape.registry.clone()));
    }
    if let Some(sdist) = sdist {
        package.insert("sdist", sdist);
    }
    if let Some(wheels) = wheels {
        package.insert("wheels", wheels);
    }
    // Keys the sibling orders sort by its order; any other key keeps its
    // place after the known key before it.
    let rank = |key: &str| shape.package_keys.iter().position(|k| k == key);
    let current: Vec<String> = package.iter().map(|(k, _)| k.to_string()).collect();
    let mut ranks: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut last = 0;
    for (i, key) in current.iter().enumerate() {
        if let Some(r) = rank(key) {
            last = r;
        }
        ranks.insert(
            key.clone(),
            (last, if rank(key).is_some() { 0 } else { 1 + i }),
        );
    }
    package.sort_values_by(|a, _, b, _| ranks.get(a.get()).cmp(&ranks.get(b.get())));
    Ok(())
}

// ── requirement specifiers ───────────────────────────────────────────────────

/// The paired metadata document: a pyproject, or a script's PEP 723 block.
struct Metadata {
    rel: String,
    text: String,
    script: bool,
    doc: DocumentMut,
}

impl Metadata {
    /// The new file text; `None` when it no longer renders.
    fn render(&self) -> Option<String> {
        let body = self.doc.to_string();
        if self.script {
            crate::utils::python_script::replace_script_metadata(&self.text, &body).ok()
        } else {
            Some(preserve_line_endings(&self.text, body))
        }
    }
}

async fn load_metadata(
    view: &mut View<'_>,
    rel: &str,
    script: bool,
) -> Result<Option<Metadata>, String> {
    let Some(text) = view.read(rel).await? else {
        return if script {
            Err(format!(
                "the script {rel} the lock belongs to no longer exists"
            ))
        } else {
            Ok(None)
        };
    };
    let body = if script {
        crate::utils::python_script::script_metadata(&text)
            .map_err(|e| format!("{rel}: {e}"))?
            .1
    } else {
        text.clone()
    };
    let doc = body
        .parse::<DocumentMut>()
        .map_err(|e| format!("{rel} is not valid TOML: {e}"))?;
    Ok(Some(Metadata {
        rel: rel.to_string(),
        text,
        script,
        doc,
    }))
}

fn tool_uv(doc: &DocumentMut) -> Option<&dyn TableLike> {
    doc.get("tool")
        .and_then(Item::as_table_like)
        .and_then(|t| t.get("uv"))
        .and_then(Item::as_table_like)
}

fn strings(item: Option<&Item>) -> Vec<&str> {
    item.and_then(Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Which declarations a lock requirement array mirrors.
#[derive(Clone, Copy)]
enum Declared<'a> {
    /// Root `requires-dist`: `[project]` dependencies and extras.
    Dist,
    /// Root `requires-dev.<group>`: a PEP 735 group or uv's legacy
    /// `dev-dependencies` (group `dev`).
    Dev(&'a str),
    /// `[manifest] <key>` ↔ `[tool.uv] <key>` (a script's `dependencies`
    /// for `requirements`).
    Manifest(&'a str),
}

/// One declaration a lock requirement entry can mirror: the PEP 508 string
/// and, for a `[project.optional-dependencies]` member, its extra (PEP 685
/// normalized) — uv lowers that into the entry's marker as `extra == '<x>'`.
struct Declaration<'d> {
    spec: &'d str,
    extra: Option<String>,
}

/// Every declaration `declared` covers in the metadata.
fn declarations<'d>(meta: &'d Metadata, declared: Declared<'_>) -> Vec<Declaration<'d>> {
    let doc = &meta.doc;
    let uv = tool_uv(doc);
    let plain = |specs: Vec<&'d str>| {
        specs
            .into_iter()
            .map(|spec| Declaration { spec, extra: None })
            .collect()
    };
    match declared {
        Declared::Dist => {
            let project = doc.get("project");
            let mut out: Vec<Declaration<'d>> =
                plain(strings(project.and_then(|p| p.get("dependencies"))));
            if let Some(extras) = project
                .and_then(|p| p.get("optional-dependencies"))
                .and_then(Item::as_table_like)
            {
                for (extra, group) in extras.iter() {
                    let extra = canonicalize_pypi_name(extra);
                    out.extend(strings(Some(group)).into_iter().map(|spec| Declaration {
                        spec,
                        extra: Some(extra.clone()),
                    }));
                }
            }
            out
        }
        Declared::Dev(group) => {
            let mut out = Vec::new();
            group_members(
                doc.get("dependency-groups").and_then(Item::as_table_like),
                group,
                &mut Vec::new(),
                &mut out,
            );
            if group == "dev" {
                out.extend(strings(uv.and_then(|u| u.get("dev-dependencies"))));
            }
            plain(out)
        }
        Declared::Manifest("requirements") => plain(strings(doc.get("dependencies"))),
        Declared::Manifest(key) => {
            let key = match key {
                "constraints" => "constraint-dependencies",
                "build-constraints" => "build-constraint-dependencies",
                "overrides" => "override-dependencies",
                other => other,
            };
            plain(strings(uv.and_then(|u| u.get(key))))
        }
    }
}

/// A PEP 735 group's requirement strings, with its `{ include-group = … }`
/// members expanded the way uv expands them into the lock (group names
/// compare normalized; a group already being expanded is not re-entered).
fn group_members<'d>(
    groups: Option<&'d dyn TableLike>,
    group: &str,
    expanding: &mut Vec<String>,
    out: &mut Vec<&'d str>,
) {
    let canon = canonicalize_pypi_name(group);
    if expanding.contains(&canon) {
        return;
    }
    let Some(members) = groups
        .into_iter()
        .flat_map(|g| g.iter())
        .find(|(name, _)| canonicalize_pypi_name(name) == canon)
        .and_then(|(_, item)| item.as_array())
    else {
        return;
    };
    expanding.push(canon);
    for member in members.iter() {
        if let Some(spec) = member.as_str() {
            out.push(spec);
        } else if let Some(included) = member
            .as_inline_table()
            .and_then(|t| t.get("include-group"))
            .and_then(Value::as_str)
        {
            group_members(groups, included, expanding, out);
        }
    }
    expanding.pop();
}

/// The extras an entry's marker names (`extra == '<x>'`), normalized.
fn marker_extras(marker: &str) -> BTreeSet<String> {
    static EXTRA: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"\bextra\s*==\s*['"]([^'"]+)['"]"#).expect("static extra regex")
    });
    EXTRA
        .captures_iter(marker)
        .map(|c| canonicalize_pypi_name(&c[1]))
        .collect()
}

/// A comparison key for a PEP 508 marker as uv records it in the lock:
/// `and`-joined atoms with `extra` terms dropped, quotes and spacing
/// normalized, sorted, and `python_version` comparisons spelled as the
/// `python_full_version` bounds uv rewrites them into. A marker with `or`
/// or parentheses is compared as normalized text.
fn marker_key(marker: &str) -> String {
    static ATOM: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"^([A-Za-z_][A-Za-z0-9_.]*)\s*(===|==|!=|~=|<=|>=|<|>)\s*(?:'([^']*)'|"([^"]*)")$"#,
        )
        .expect("static marker atom regex")
    });
    static AND: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\s+and\s+").expect("static and regex"));
    let text = marker.trim();
    if text.contains('(') || text.split_whitespace().any(|w| w == "or") {
        return text
            .replace('"', "'")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
    }
    let mut atoms: Vec<String> = AND
        .split(text)
        .filter(|atom| !atom.trim().is_empty())
        .filter_map(|atom| {
            let atom = atom.trim();
            let Some(c) = ATOM.captures(atom) else {
                return Some(atom.replace('"', "'").split_whitespace().collect());
            };
            let (var, op) = (&c[1], &c[2]);
            let value = c.get(3).or_else(|| c.get(4)).map_or("", |m| m.as_str());
            if var == "extra" {
                return None;
            }
            if var == "python_version" {
                if let Some((major, minor)) = value
                    .split_once('.')
                    .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
                {
                    let Some(next_minor) = minor.checked_add(1) else {
                        return Some(format!("{var} {op} '{value}'"));
                    };
                    let next = format!("{major}.{next_minor}");
                    let full = |op: &str, v: &str| format!("python_full_version {op} '{v}'");
                    return Some(match op {
                        "<" | ">=" => full(op, value),
                        "<=" => full("<", &next),
                        ">" => full(">=", &next),
                        "==" | "!=" => full(op, &format!("{value}.*")),
                        _ => format!("{var} {op} '{value}'"),
                    });
                }
            }
            Some(format!("{var} {op} '{value}'"))
        })
        .collect();
    atoms.sort();
    atoms.join(" and ")
}

/// The normalized version clauses of a PEP 508 registry requirement (`[]`
/// when unconstrained), or why uv's spelling of them is not derivable.
fn spec_clauses(spec: &str) -> Result<Vec<String>, String> {
    static VERSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"^[0-9]+(\.[0-9]+)*(\.\*)?((a|b|rc)[0-9]+)?(\.post[0-9]+)?(\.dev[0-9]+)?$",
        )
        .expect("static version regex is valid")
    });
    let name = pep508_name(spec);
    let mut rest = spec.trim_start()[name.len()..].trim_start();
    if rest.starts_with('[') {
        rest = rest[rest.find(']').map_or(rest.len(), |i| i + 1)..].trim_start();
    }
    let constraint = rest.split(';').next().unwrap_or("").trim();
    let constraint = constraint
        .strip_prefix('(')
        .and_then(|c| c.strip_suffix(')'))
        .unwrap_or(constraint);
    let compact: String = constraint.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    if compact.starts_with('@') {
        return Err(format!("{spec:?} is a direct reference"));
    }
    compact
        .split(',')
        .map(|clause| {
            let op = ["==", "!=", "~=", "<=", ">=", "<", ">"]
                .into_iter()
                .find(|op| clause.starts_with(op) && !clause.starts_with("==="))
                .ok_or_else(|| format!("uv's spelling of {spec:?} is not derivable"))?;
            let version = clause[op.len()..].to_ascii_lowercase();
            if !VERSION.is_match(&version) {
                return Err(format!("uv's spelling of {spec:?} is not derivable"));
            }
            Ok(format!("{op}{version}"))
        })
        .collect()
}

/// How this uv joins a multi-clause specifier, learned from the lock's own
/// multi-clause entries against their declarations.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct SpecStyle {
    separator: &'static str,
    sorted: bool,
}

impl SpecStyle {
    const CANDIDATES: [SpecStyle; 4] = [
        SpecStyle {
            separator: ", ",
            sorted: false,
        },
        SpecStyle {
            separator: ",",
            sorted: false,
        },
        SpecStyle {
            separator: ", ",
            sorted: true,
        },
        SpecStyle {
            separator: ",",
            sorted: true,
        },
    ];

    fn join(self, clauses: &[String]) -> String {
        let mut clauses = clauses.to_vec();
        if self.sorted {
            clauses.sort();
        }
        clauses.join(self.separator)
    }

    /// The styles every multi-clause lock entry agrees with; empty when the
    /// lock shows none.
    fn learn(doc: &DocumentMut, meta: Option<&Metadata>) -> Vec<SpecStyle> {
        let Some(meta) = meta else {
            return Vec::new();
        };
        let mut evidence: Vec<(String, Vec<String>)> = Vec::new();
        for (declared, array) in requirement_arrays_ref(doc) {
            for entry in array.iter().filter_map(Value::as_inline_table) {
                let (Some(name), Some(specifier)) = (
                    entry.get("name").and_then(Value::as_str),
                    entry.get("specifier").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if !specifier.contains(',') {
                    continue;
                }
                let marker = entry.get("marker").and_then(Value::as_str);
                if let Ok(Some(clauses)) = declared_clauses(meta, declared, name, marker) {
                    evidence.push((specifier.to_string(), clauses));
                }
            }
        }
        if evidence.is_empty() {
            return Vec::new();
        }
        Self::CANDIDATES
            .into_iter()
            .filter(|style| evidence.iter().all(|(s, c)| style.join(c) == *s))
            .collect()
    }
}

/// The clause list of the declaration of `name` in `declared` that a lock
/// entry with `marker` mirrors; `Ok(None)` when nothing declares it.
///
/// When every declaration agrees, that is the answer whatever the marker.
/// Otherwise uv's lowering picks one: the marker's `extra == '<x>'` terms
/// name the extras it came from (or a declaration-owned simple equality),
/// and the rest of the marker is the declaration's own. More complex
/// declaration-owned extra predicates can lower to the same marker, so
/// differing clauses remain ambiguous and are refused for those shapes.
fn declared_clauses(
    meta: &Metadata,
    declared: Declared<'_>,
    name: &str,
    marker: Option<&str>,
) -> Result<Option<Vec<String>>, String> {
    let canon = canonicalize_pypi_name(name);
    let named: Vec<Declaration<'_>> = declarations(meta, declared)
        .into_iter()
        .filter(|d| canonicalize_pypi_name(pep508_name(d.spec)) == canon)
        .collect();
    if named.is_empty() {
        return Ok(None);
    }
    let agreed = |set: &[&Declaration<'_>]| -> Result<Option<Vec<String>>, String> {
        let mut found: Option<Vec<String>> = None;
        for d in set {
            let clauses = spec_clauses(d.spec)?;
            match &found {
                Some(prior) if *prior != clauses => return Ok(None),
                _ => found = Some(clauses),
            }
        }
        Ok(found)
    };
    let mut set: Vec<&Declaration<'_>> = named.iter().collect();
    // The matcher understands a declaration-owned `extra == '<name>'`,
    // but uv can lower other predicates (including reversed equality) to
    // that same marker. Without their erased specifiers, keep differing
    // clauses ambiguous rather than discard a possible declaration.
    static SIMPLE_EXTRA: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"^\s*extra\s*==\s*(?:'[A-Za-z0-9._-]+'|"[A-Za-z0-9._-]+")\s*$"#)
            .expect("static simple extra regex")
    });
    let unsupported_extra = named.iter().any(|d| {
        d.spec.split_once(';').is_some_and(|(_, marker)| {
            marker
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|token| token == "extra")
                && !SIMPLE_EXTRA.is_match(marker)
        })
    });
    let marker = marker.unwrap_or("");
    let extras = marker_extras(marker);
    let narrowings: [&dyn Fn(&Declaration<'_>) -> bool; 2] = [
        // A `dependencies` line can carry its own `extra == '<x>'` marker
        // (uv accepts it), so its lock entry looks like one from extra `x`.
        &|d| match &d.extra {
            Some(extra) => extras.contains(extra),
            None => marker_extras(d.spec.split_once(';').map_or("", |(_, m)| m)) == extras,
        },
        &|d| {
            let own = d.spec.split_once(';').map_or("", |(_, m)| m);
            marker_key(own) == marker_key(marker)
        },
    ];
    for narrow in narrowings {
        if let Ok(Some(clauses)) = agreed(&set) {
            return Ok(Some(clauses));
        }
        if unsupported_extra {
            break;
        }
        let narrowed: Vec<&Declaration<'_>> = set.iter().copied().filter(|d| narrow(d)).collect();
        if narrowed.is_empty() {
            break;
        }
        set = narrowed;
    }
    agreed(&set)?.map(Some).ok_or_else(|| {
        format!(
            "{} declares {name} with different specifiers; which one each lock entry \
             mirrors is not derivable",
            meta.rel
        )
    })
}

pub(crate) const UV_REQUIREMENT_CHANGED: &str = "upstream_uv_requirement_changed";

/// A flat conjunction of platform comparisons in uv's marker spelling.
/// Unsupported expressions provide no evidence of exclusion.
fn platform_terms(key: &str) -> Option<Vec<[&str; 3]>> {
    static TERM: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"^(sys_platform|os_name|platform_system|platform_machine)\s*(==|!=)\s*'([A-Za-z0-9_.-]+)'$",
        )
        .expect("static platform marker regex")
    });
    key.split(" and ")
        .map(|term| Some(TERM.captures(term)?.extract().1))
        .collect()
}

/// uv resolves the union of its configured environments. Each alternative
/// must contradict the requirement on the same field. Never infer one
/// platform field from another or from the machine running rollback.
fn environments_exclude(environments: &Item, key: &str) -> bool {
    let Some(required) = platform_terms(key) else {
        return false;
    };
    let excluded = |environment: &str| {
        marker_key(environment).split(" or ").all(|alternative| {
            let Some(allowed) = platform_terms(alternative) else {
                return false;
            };
            allowed.iter().any(|[field, op, value]| {
                required.iter().any(|[other, cmp, wanted]| {
                    field == other
                        && match (*op, *cmp) {
                            ("==", "==") => value != wanted,
                            ("==", "!=") | ("!=", "==") => value == wanted,
                            _ => false,
                        }
                })
            })
        })
    };
    environments.as_str().is_some_and(excluded)
        || environments.as_array().is_some_and(|items| {
            !items.is_empty() && items.iter().all(|item| item.as_str().is_some_and(excluded))
        })
}

/// uv records even requirements excluded by the project's supported
/// environments or Python versions. Their specifiers must survive rollback.
/// Only a proven conflict counts. A different branch accepting the
/// restored release says nothing about this one.
fn excluded_marker(meta: &Metadata, marker: &str) -> bool {
    let key = marker_key(marker);
    if key.contains('(') || key.split_whitespace().any(|word| word == "or") {
        return false;
    }
    if tool_uv(&meta.doc)
        .and_then(|uv| uv.get("environments"))
        .is_some_and(|env| environments_exclude(env, &key))
    {
        return true;
    }
    let Some(required) = meta
        .doc
        .get("project")
        .and_then(|project| project.get("requires-python"))
        .or_else(|| meta.doc.get("requires-python"))
        .and_then(Item::as_str)
    else {
        return false;
    };
    key.split(" and ").any(|atom| {
        let Some((op, value)) = atom
            .strip_prefix("python_full_version ")
            .and_then(|bound| bound.split_once(' '))
        else {
            return false;
        };
        let bound = format!("{op}{}", value.trim_matches('\''));
        required
            .split(',')
            .any(|clause| crate::utils::pep440::disjoint_release_bounds(&bound, clause))
    })
}

/// uv checks the lock's declared constraints without checking that a restored
/// registry version satisfies them. Keep the lock visibly stale if it doesn't.
pub(crate) struct UvRestoreSpec<'a> {
    version: &'a str,
    /// Index of the hosted override removed after restoring the lock.
    removing_override: Option<usize>,
    pub(crate) warning: Option<String>,
}

impl<'a> UvRestoreSpec<'a> {
    pub(crate) fn new(version: &'a str) -> Self {
        Self {
            version,
            removing_override: None,
            warning: None,
        }
    }

    fn admits(
        &mut self,
        meta: &Metadata,
        declared: Declared<'_>,
        name: &str,
        marker: Option<&str>,
        clauses: &[String],
    ) -> bool {
        // Build constraints apply to isolated build environments, whose
        // packages can use other versions than the installed application.
        if matches!(declared, Declared::Manifest("build-constraints"))
            || crate::utils::pep440::admits_version(clauses, self.version) != Some(false)
            || marker.is_some_and(|m| excluded_marker(meta, m))
        {
            return true;
        }
        // uv keeps the declared range in the lock even when a user's
        // override replaces it during resolution. Only a matching override
        // in the live metadata can justify the version. An old lock entry
        // alone cannot, and constraints still apply to the override.
        if matches!(
            declared,
            Declared::Dist | Declared::Dev(_) | Declared::Manifest("requirements")
        ) {
            let canon = canonicalize_pypi_name(name);
            let overrides = tool_uv(&meta.doc).and_then(|uv| uv.get("override-dependencies"));
            // uv replaces the entire dependency, including its marker.
            // A split override must admit this release on every active branch.
            let mut matching = overrides
                .and_then(Item::as_array)
                .into_iter()
                .flatten()
                .enumerate()
                .filter(|(index, _)| Some(*index) != self.removing_override)
                .filter_map(|(_, value)| value.as_str())
                .filter(|spec| canonicalize_pypi_name(pep508_name(spec)) == canon)
                .filter(|spec| {
                    !spec
                        .split_once(';')
                        .is_some_and(|(_, m)| excluded_marker(meta, m))
                })
                .peekable();
            if matching.peek().is_some()
                && matching.all(|spec| {
                    spec_clauses(spec).is_ok_and(|effective| {
                        crate::utils::pep440::admits_version(&effective, self.version) == Some(true)
                    })
                })
            {
                return true;
            }
        }
        let rel = &meta.rel;
        let command = if rel.ends_with(".py") {
            format!("uv lock --script {rel}")
        } else {
            "uv lock".to_string()
        };
        self.warning.get_or_insert_with(|| {
            format!(
                "{rel} now declares `{name}{}`, which excludes the restored `{name}=={}`. \
             Run `{command}` to resolve the updated requirement before installing.",
                clauses.join(","),
                self.version
            )
        });
        false
    }
}

/// Which lock requirement array a vendored revert is restoring an entry
/// of, for [`respell_lock_specifier`].
#[derive(Clone, Copy, Debug)]
pub(crate) enum LockRequirementArray<'a> {
    /// The root `requires-dist`: `[project]` dependencies and extras.
    RequiresDist,
    /// The root `requires-dev.<group>`.
    RequiresDev(&'a str),
    /// `[manifest] constraints` / `build-constraints`.
    Manifest(&'a str),
}

/// The `specifier` a vendored revert should restore for `name`'s entry
/// in `array` of the lock paired with `pyproject_text` (the metadata
/// document `rel` names: pyproject.toml, or a script's PEP 723 block),
/// given the one it recorded when vendoring (`None` when the
/// entry had none) and the entry's `marker`.
///
/// A path source records no specifier, so a user who changes the
/// declaration while the package is vendored (`uv add "six>=1.16"`)
/// leaves uv.lock byte-identical, and the recorded specifier goes stale
/// (#840). The entry's declaration is picked the way hosted unwind picks
/// it ([`declared_clauses`]: by the extra and environment marker uv
/// lowered into the entry). Returns:
/// * `Ok(None)`: keep the recorded entry as it is. The declaration still
///   agrees with it, nothing declares the name, or no declaration of it is
///   a plain version range (the recorded spelling was uv's own, so it
///   stays the best answer);
/// * `Ok(Some(spec))`: write `spec` instead, in uv's spelling (`None` is no
///   specifier at all);
/// * `Err`: the declaration changed but uv's spelling of it can't be
///   derived (a multi-clause range), or which declaration the entry
///   mirrors is ambiguous, so restoring any spelling may break `--locked`.
pub(crate) fn respell_lock_specifier(
    pyproject_text: &str,
    rel: &str,
    array: LockRequirementArray<'_>,
    name: &str,
    recorded: Option<&str>,
    marker: Option<&str>,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<Option<Option<String>>, String> {
    let Ok(doc) = pyproject_text.parse::<DocumentMut>() else {
        return Ok(None);
    };
    let meta = Metadata {
        rel: rel.to_string(),
        text: String::new(),
        script: false,
        doc,
    };
    let declared = match array {
        LockRequirementArray::RequiresDist => Declared::Dist,
        LockRequirementArray::RequiresDev(group) => Declared::Dev(group),
        LockRequirementArray::Manifest(key) => Declared::Manifest(key),
    };
    let canon = canonicalize_pypi_name(name);
    let recorded = match recorded {
        None => Vec::new(),
        Some(r) => match spec_clauses(&format!("{canon}{r}")) {
            Ok(clauses) => clauses,
            Err(_) => return Ok(None),
        },
    };
    let clauses = match declared_clauses(&meta, declared, name, marker) {
        Ok(Some(clauses)) => clauses,
        Ok(None) => return Ok(None),
        // Not one declaration of the name is a plain version range: the
        // recorded spelling was uv's own, so it stays the best answer.
        // Otherwise the marker narrowing left an unreadable or conflicting
        // set, which is ambiguous: fail closed.
        Err(reason) => {
            let all_unreadable = declarations(&meta, declared)
                .iter()
                .filter(|d| canonicalize_pypi_name(pep508_name(d.spec)) == canon)
                .all(|d| spec_clauses(d.spec).is_err());
            return if all_unreadable {
                Ok(None)
            } else {
                Err(reason)
            };
        }
    };
    let sorted = |clauses: &[String]| {
        let mut c = clauses.to_vec();
        c.sort();
        c
    };
    if sorted(&clauses) == sorted(&recorded)
        || !restore.admits(&meta, declared, name, marker, &clauses)
    {
        return Ok(None);
    }
    match clauses.as_slice() {
        [] => Ok(Some(None)),
        [one] => Ok(Some(Some(one.clone()))),
        // How uv orders and joins clauses differs between releases (0.8
        // orders them by version: `>=20,!=21.1.0,<30`), and the lock no
        // longer shows this entry's spelling, so any guess may break
        // `--locked`.
        _ => Err(format!(
            "{rel} now declares {name} with a multi-clause specifier, whose spelling in \
             the lock is not derivable"
        )),
    }
}

/// The `specifier` uv writes for `name`'s entry in `array` (with
/// `marker`) when nothing recorded a prior spelling: the declaration's
/// one clause, or `None` for a bare name. `Err` when pyproject.toml
/// doesn't declare the name there, or uv's spelling of the declaration
/// isn't derivable (unreadable, multi-clause, or ambiguous), so the
/// caller can fail closed rather than guess.
pub(crate) fn declared_lock_specifier(
    pyproject_text: &str,
    array: LockRequirementArray<'_>,
    name: &str,
    marker: Option<&str>,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<Option<String>, String> {
    let doc = pyproject_text
        .parse::<DocumentMut>()
        .map_err(|e| format!("pyproject.toml does not parse: {e}"))?;
    let meta = Metadata {
        rel: "pyproject.toml".to_string(),
        text: String::new(),
        script: false,
        doc,
    };
    let declared = match array {
        LockRequirementArray::RequiresDist => Declared::Dist,
        LockRequirementArray::RequiresDev(group) => Declared::Dev(group),
        LockRequirementArray::Manifest(key) => Declared::Manifest(key),
    };
    match declared_clauses(&meta, declared, name, marker)? {
        None => Err(format!("pyproject.toml no longer declares {name}")),
        Some(clauses) if !restore.admits(&meta, declared, name, marker, &clauses) => {
            Ok(Some(format!("=={}", restore.version)))
        }
        Some(clauses) => match clauses.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(one.clone())),
            _ => Err(format!(
                "pyproject.toml declares {name} with a multi-clause specifier, whose \
                 spelling in uv.lock is not derivable"
            )),
        },
    }
}

/// Every lock requirement array with the declarations it mirrors
/// (read-only twin of [`restore_requirements`]'s walk).
fn requirement_arrays_ref(doc: &DocumentMut) -> Vec<(Declared<'_>, &toml_edit::Array)> {
    let mut out = Vec::new();
    for package in doc
        .get("package")
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flatten()
    {
        let Some(metadata) = package.get("metadata").and_then(Item::as_table_like) else {
            continue;
        };
        if let Some(array) = metadata.get("requires-dist").and_then(Item::as_array) {
            out.push((Declared::Dist, array));
        }
        if let Some(groups) = metadata.get("requires-dev").and_then(Item::as_table_like) {
            for (group, item) in groups.iter() {
                if let Some(array) = item.as_array() {
                    out.push((Declared::Dev(group), array));
                }
            }
        }
    }
    if let Some(manifest) = doc.get("manifest").and_then(Item::as_table_like) {
        for key in [
            "requirements",
            "constraints",
            "build-constraints",
            "overrides",
        ] {
            if let Some(array) = manifest.get(key).and_then(Item::as_array) {
                out.push((Declared::Manifest(key), array));
            }
        }
    }
    out
}

/// The hosted requirement entries of one array: `url` out, the declared
/// `specifier` back; an `overrides` entry with no declaration left is the
/// rewrite's own and is dropped.
fn restore_requirement_array(
    array: &mut toml_edit::Array,
    declared: Declared<'_>,
    hit: &Hit,
    meta: Option<&Metadata>,
    styles: &[SpecStyle],
    ctx: &Ctx<'_>,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<(), String> {
    let rewrite_override =
        matches!(declared, Declared::Manifest("overrides")) && restore.removing_override.is_some();
    let mut drop: Vec<usize> = Vec::new();
    for (i, value) in array.iter_mut().enumerate() {
        let Some(entry) = value.as_inline_table_mut() else {
            continue;
        };
        let names_hit = entry
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| canonicalize_pypi_name(n) == hit.name);
        let hosted = entry
            .get("url")
            .and_then(Value::as_str)
            .and_then(|u| ctx.hosted_uuid(u))
            .is_some_and(|u| u == hit.uuid);
        // uv before 0.5.6 records the rewrite's override without folding in
        // its `[tool.uv.sources]` url: `{ name, specifier = "==<version>" }`.
        let bare_pin = entry.get("url").is_none()
            && entry.get("marker").is_none()
            && entry.get("specifier").and_then(Value::as_str)
                == Some(format!("=={}", hit.version).as_str());
        if names_hit && rewrite_override && bare_pin {
            drop.push(i);
            continue;
        }
        if !names_hit || !hosted {
            continue;
        }
        if rewrite_override {
            drop.push(i);
            continue;
        }
        let meta = meta.ok_or(
            "the lock's requirement entries name the hosted artifact but its paired metadata \
             file is missing, so their specifiers are not derivable",
        )?;
        let marker = entry.get("marker").and_then(Value::as_str);
        let clauses = declared_clauses(meta, declared, &hit.name, marker)?.ok_or_else(|| {
            format!(
                "{} no longer declares {}, so the lock entry's specifier is not derivable",
                meta.rel, hit.name
            )
        })?;
        let specifier = match clauses.as_slice() {
            _ if !restore.admits(meta, declared, &hit.name, marker, &clauses) => {
                Some(format!("=={}", hit.version))
            }
            [] => None,
            [one] => Some(one.clone()),
            _ => match styles {
                [style, ..] => Some(style.join(&clauses)),
                [] => {
                    return Err(format!(
                        "no other entry of the lock shows how this uv spells a multi-clause \
                         specifier such as {}'s",
                        hit.name
                    ))
                }
            },
        };
        entry.remove("url");
        if let Some(specifier) = specifier {
            entry.insert("specifier", Value::from(specifier));
        }
    }
    for i in drop.into_iter().rev() {
        array.remove(i);
    }
    Ok(())
}

/// Every requirement array of the lock (root metadata, `[manifest]`).
fn restore_requirements(
    doc: &mut DocumentMut,
    hit: &Hit,
    meta: Option<&Metadata>,
    styles: &[SpecStyle],
    ctx: &Ctx<'_>,
) -> Result<Option<String>, String> {
    // An orphaned override has no installed version to check. Restore its
    // remaining declarations without inventing a release or a relock warning.
    let mut restore = UvRestoreSpec::new(if hit.index == usize::MAX {
        ""
    } else {
        &hit.version
    });
    restore.removing_override = meta.and_then(|m| pushed_override(m, hit));
    for package in doc
        .get_mut("package")
        .and_then(Item::as_array_of_tables_mut)
        .into_iter()
        .flat_map(|p| p.iter_mut())
    {
        let Some(metadata) = package
            .get_mut("metadata")
            .and_then(Item::as_table_like_mut)
        else {
            continue;
        };
        if let Some(array) = metadata
            .get_mut("requires-dist")
            .and_then(Item::as_array_mut)
        {
            restore_requirement_array(array, Declared::Dist, hit, meta, styles, ctx, &mut restore)?;
        }
        if let Some(groups) = metadata
            .get_mut("requires-dev")
            .and_then(Item::as_table_like_mut)
        {
            for (group, item) in groups.iter_mut() {
                let group = group.get().to_string();
                if let Some(array) = item.as_array_mut() {
                    restore_requirement_array(
                        array,
                        Declared::Dev(&group),
                        hit,
                        meta,
                        styles,
                        ctx,
                        &mut restore,
                    )?;
                }
            }
        }
    }
    let mut emptied_manifest = false;
    if let Some(manifest) = doc.get_mut("manifest").and_then(Item::as_table_like_mut) {
        for key in [
            "requirements",
            "constraints",
            "build-constraints",
            "overrides",
        ] {
            let Some(array) = manifest.get_mut(key).and_then(Item::as_array_mut) else {
                continue;
            };
            restore_requirement_array(
                array,
                Declared::Manifest(key),
                hit,
                meta,
                styles,
                ctx,
                &mut restore,
            )?;
            if key == "overrides" && array.is_empty() {
                manifest.remove(key);
            }
        }
        emptied_manifest = manifest.is_empty();
    }
    if emptied_manifest {
        doc.remove("manifest");
    }
    Ok(restore.warning)
}

// ── paired metadata ──────────────────────────────────────────────────────────

/// The index of the `override-dependencies` entry the rewrite added for a
/// transitive `hit` (`<name>==<version>` under
/// [`HOSTED_OVERRIDE_MARK`](crate::utils::python_script::HOSTED_OVERRIDE_MARK)),
/// when present. Hosted mode keeps no ledger, so that comment is the only
/// evidence of ownership: an unmarked entry of the same spelling is the
/// user's own pin (the rewrite reuses it rather than adding one) and stays,
/// along with the lock's `[manifest] overrides` record of it (#411).
fn pushed_override(meta: &Metadata, hit: &Hit) -> Option<usize> {
    crate::utils::python_script::hosted_override_pins(&meta.doc, meta.script)
        .into_iter()
        .find(|pin| pin.name == hit.name && pin.version == hit.version)
        .map(|pin| pin.index)
}

/// Remove the metadata's hosted `[tool.uv.sources]` entry for `hit` and,
/// for a transitive dependency, the override the rewrite added; tables left
/// empty go too. `true` when an override was removed.
fn restore_metadata(meta: &mut Metadata, hit: &Hit, ctx: &Ctx<'_>) -> bool {
    let pushed = pushed_override(meta, hit);
    let Some(tool) = meta.doc.get_mut("tool").and_then(Item::as_table_like_mut) else {
        return false;
    };
    let Some(uv) = tool.get_mut("uv").and_then(Item::as_table_like_mut) else {
        return false;
    };
    if let Some(sources) = uv.get_mut("sources").and_then(Item::as_table_like_mut) {
        let key = sources
            .iter()
            .find(|(k, v)| {
                canonicalize_pypi_name(k) == hit.name
                    && v.as_table_like()
                        .and_then(|t| t.get("url"))
                        .and_then(Item::as_str)
                        .and_then(|u| ctx.hosted_uuid(u))
                        .is_some_and(|u| u == hit.uuid)
            })
            .map(|(k, _)| k.to_string());
        if let Some(key) = key {
            sources.remove(&key);
        }
        if sources.is_empty() {
            uv.remove("sources");
        }
    }
    // Adding a key to a header-less parent (one only implied by
    // `[tool.uv.sources.<pkg>]` sub-tables) printed its header; once just
    // sub-tables remain, the header is the rewrite's own bytes (#524).
    if let Some(Item::Table(sources)) = uv.get_mut("sources") {
        hide_header_over_sub_tables(sources);
    }
    let mut removed = false;
    if let Some(index) = pushed {
        if let Some(overrides) = uv
            .get_mut("override-dependencies")
            .and_then(Item::as_array_mut)
        {
            overrides.remove(index);
            removed = true;
            if overrides.is_empty() {
                uv.remove("override-dependencies");
            }
        }
    }
    if uv.is_empty() {
        tool.remove("uv");
    }
    if let Some(Item::Table(uv)) = tool.get_mut("uv") {
        hide_header_over_sub_tables(uv);
    }
    if tool.is_empty() {
        meta.doc.remove("tool");
    }
    removed
}

/// Make a standard table implicit again when it holds only sub-tables, so
/// it renders as the `[parent.<sub>]` headers alone — the spelling it had
/// before the hosted rewrite added (and restore removed) a key under it.
fn hide_header_over_sub_tables(table: &mut toml_edit::Table) {
    if !table.is_dotted()
        && !table.is_empty()
        && table
            .iter()
            .all(|(_, item)| matches!(item, Item::Table(t) if !t.is_dotted()))
    {
        table.set_implicit(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uv_file(path: &str, text: &str) -> (String, toml_edit::Table) {
        let doc = text.parse::<DocumentMut>().unwrap();
        (path.to_string(), doc.as_table().clone())
    }

    #[test]
    fn settings_files_merge_key_by_key_with_pip_over_the_top_level() {
        let project = uv_file("uv.toml", "[pip]\nno-build = false\n");
        let user = uv_file("user/uv.toml", "no-build = true\nonly-binary = [\"six\"]\n");
        let system = uv_file("/etc/uv/uv.toml", "[pip]\nno-binary = [\"six\"]\n");
        let files = [project.clone(), user.clone(), system.clone()];
        // The project's `[pip] no-build = false` wins over the user's
        // top-level `no-build`; the user's `only-binary` still applies.
        assert_eq!(
            settings_filter(&files, "six", false),
            Some(("user/uv.toml".into(), "only-binary".into()))
        );
        assert_eq!(settings_filter(&files, "idna", false), None);
        // A system `[pip]` value wins over a user top-level one.
        let files = [uv_file("user/uv.toml", "no-binary = []\n"), system];
        assert_eq!(
            settings_filter(&files, "six", false),
            Some(("/etc/uv/uv.toml".into(), "no-binary".into()))
        );
        assert_eq!(
            settings_filter(&[user], "idna", false),
            Some(("user/uv.toml".into(), "no-build".into()))
        );
        // Lists from every file add up, as uv combines them.
        let files = [
            uv_file("uv.toml", "[pip]\nno-binary = []\n"),
            uv_file("user/uv.toml", "[pip]\nno-binary = [\"six\"]\n"),
        ];
        assert_eq!(
            settings_filter(&files, "six", false),
            Some(("user/uv.toml".into(), "no-binary".into()))
        );
        // Per-package cutoffs merge entry by entry.
        let files = [
            uv_file(
                "uv.toml",
                "exclude-newer-package = { idna = \"2024-01-01\" }\n",
            ),
            uv_file(
                "user/uv.toml",
                "exclude-newer-package = { six = \"2024-01-01\" }\n",
            ),
            uv_file(
                "/etc/uv/uv.toml",
                "exclude-newer-package = { Six = false }\n",
            ),
        ];
        assert_eq!(
            settings_filter(&files, "six", false),
            Some(("user/uv.toml".into(), "exclude-newer-package".into()))
        );
        assert_eq!(settings_filter(&files[2..], "six", false), None);
    }

    #[tokio::test]
    async fn global_uv_settings_reads_the_user_then_first_system_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |rel: &str, text: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("xdg/uv/uv.toml", "[pip]\nno-build = true\n");
        write("home/.config/uv/uv.toml", "no-binary = true\n");
        write("dirs2/uv/uv.toml", "only-binary = [\"six\"]\n");
        write("dirs3/uv/uv.toml", "no-build = true\n");
        let env = |pairs: Vec<(&'static str, std::path::PathBuf)>| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.clone().into_os_string())
            }
        };
        let paths = |files: Vec<(String, toml_edit::Table)>| -> Vec<String> {
            files.into_iter().map(|(path, _)| path).collect()
        };
        // The display string of `<root>/<dir>/uv/uv.toml` as
        // `global_uv_settings` builds it, with native separators.
        let uv_toml = |dir: &str| {
            dir.split('/')
                .fold(root.to_path_buf(), |path, part| path.join(part))
                .join("uv")
                .join("uv.toml")
                .display()
                .to_string()
        };
        let mut pairs = vec![
            ("XDG_CONFIG_HOME", root.join("xdg")),
            ("HOME", root.join("home")),
        ];
        let mut expected = vec![uv_toml("xdg")];
        // `$XDG_CONFIG_DIRS` splits on `:` as on Unix, which would also
        // split a Windows drive letter, so only Unix checks the system file.
        if cfg!(unix) {
            let dirs = format!(
                "{}:{}:{}",
                root.join("dirs1").display(),
                root.join("dirs2").display(),
                root.join("dirs3").display()
            );
            pairs.push(("XDG_CONFIG_DIRS", dirs.into()));
            expected.push(uv_toml("dirs2"));
        }
        let var = env(pairs);
        assert_eq!(
            paths(global_uv_settings(&var, false).await.unwrap()),
            expected
        );
        // A relative XDG_CONFIG_HOME counts as unset.
        let var = env(vec![
            ("XDG_CONFIG_HOME", "rel".into()),
            ("HOME", root.join("home")),
            ("XDG_CONFIG_DIRS", root.join("none")),
        ]);
        let found = paths(global_uv_settings(&var, false).await.unwrap());
        assert_eq!(found[0], uv_toml("home/.config"));
        // Windows reads %APPDATA% and %PROGRAMDATA%.
        write("appdata/uv/uv.toml", "no-build = true\n");
        let var = env(vec![
            ("APPDATA", root.join("appdata")),
            ("PROGRAMDATA", root.join("dirs3")),
        ]);
        assert_eq!(
            paths(global_uv_settings(&var, true).await.unwrap()),
            [uv_toml("appdata"), uv_toml("dirs3")]
        );
        // Like uv, the system entries end at the first empty one, and a
        // directory named `uv.toml` is passed over.
        write("dirs4/uv/uv.toml/x", "");
        let dirs = format!(
            "{}:{}::{}",
            root.join("dirs4").display(),
            root.join("dirs1").display(),
            root.join("dirs2").display()
        );
        let var = env(vec![("XDG_CONFIG_DIRS", dirs.into())]);
        let found = paths(global_uv_settings(&var, false).await.unwrap());
        assert!(found.iter().all(|p| !p.contains("dirs")), "{found:?}");
        // `UV_NO_CONFIG` reads none.
        let var = env(vec![
            ("XDG_CONFIG_HOME", root.join("xdg")),
            ("UV_NO_CONFIG", "1".into()),
        ]);
        assert!(global_uv_settings(&var, false).await.unwrap().is_empty());
        #[cfg(unix)]
        {
            // A FIFO is passed over rather than read, which would block.
            let fifo = root.join("fifo/uv/uv.toml");
            std::fs::create_dir_all(fifo.parent().unwrap()).unwrap();
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
            let var = env(vec![("XDG_CONFIG_HOME", root.join("fifo"))]);
            let found = paths(global_uv_settings(&var, false).await.unwrap());
            assert!(found.iter().all(|p| !p.contains("fifo")), "{found:?}");
        }
        write("bad/uv/uv.toml", "[pip\n");
        let var = env(vec![("XDG_CONFIG_HOME", root.join("bad"))]);
        assert!(global_uv_settings(&var, false).await.is_err());
    }

    #[test]
    fn upload_times_are_milliseconds_without_trailing_zeros() {
        assert_eq!(
            upload_time("2023-10-17T17:46:21.184066Z", false).as_deref(),
            Some("2023-10-17T17:46:21.184Z")
        );
        assert_eq!(
            upload_time("2023-10-17T17:46:21.100Z", false).as_deref(),
            Some("2023-10-17T17:46:21.1Z")
        );
        assert_eq!(
            upload_time("2023-10-17T17:46:21.000400Z", false).as_deref(),
            Some("2023-10-17T17:46:21Z")
        );
        assert_eq!(
            upload_time("2023-10-17T17:46:21Z", false).as_deref(),
            Some("2023-10-17T17:46:21Z")
        );
        assert_eq!(upload_time("2023-10-17 17:46", false), None);
    }

    #[test]
    fn pylock_upload_times_truncate_to_whole_seconds() {
        assert_eq!(
            upload_time("2021-05-05T14:18:17.237000Z", true).as_deref(),
            Some("2021-05-05T14:18:17Z")
        );
        assert_eq!(
            upload_time("2021-05-05T14:18:18.999Z", true).as_deref(),
            Some("2021-05-05T14:18:18Z")
        );
        assert_eq!(upload_time("2023-10-17 17:46", true), None);
    }

    #[test]
    fn specifier_clauses_normalize_or_refuse() {
        assert_eq!(
            spec_clauses("urllib3[socks] >= 1.26 , <2 ; python_version>'3'").unwrap(),
            [">=1.26", "<2"]
        );
        assert_eq!(spec_clauses("urllib3 (==1.26.18)").unwrap(), ["==1.26.18"]);
        assert!(spec_clauses("urllib3").unwrap().is_empty());
        assert_eq!(spec_clauses("x~=2.0.dev1").unwrap(), ["~=2.0.dev1"]);
        assert!(spec_clauses("x===1.0").is_err());
        assert!(spec_clauses("x>=1.0+local").is_err());
        assert!(spec_clauses("x @ https://h/x.whl").is_err());
    }

    const HOSTED_SIX: &str = "https://patch.socket.dev/patch/pypi/six/1.16.0/g/e828efa5-5c6d-43f3-9909-03f5ac232b98/six-1.16.0-py2.py3-none-any.whl";

    /// Hosted rewrite of `six` into `original`, then `restore_metadata`:
    /// the pyproject must come back byte-identically (#524).
    fn assert_metadata_round_trips(original: &str) {
        metadata_round_trip(original, false);
    }

    /// [`assert_metadata_round_trips`] for a project or (`script`) a PEP 723
    /// script; whether the restore reported removing an override.
    fn metadata_round_trip(original: &str, script: bool) -> bool {
        use crate::utils::python_lock::ArtifactSource;
        let rewrite = if script {
            crate::utils::python_script::rewrite_script_metadata
        } else {
            crate::utils::python_script::rewrite_project_metadata
        };
        let rewritten = rewrite(original, "six", "1.16.0", ArtifactSource::Url(HOSTED_SIX))
            .unwrap()
            .expect("the rewrite adds a source");
        assert!(rewritten.contains(HOSTED_SIX), "{rewritten}");
        let body = if script {
            crate::utils::python_script::script_metadata(&rewritten)
                .unwrap()
                .1
        } else {
            rewritten.clone()
        };
        let mut meta = Metadata {
            rel: "pyproject.toml".into(),
            text: rewritten.clone(),
            script,
            doc: body.parse().unwrap(),
        };
        let hit = Hit {
            index: 0,
            uuid: "e828efa5-5c6d-43f3-9909-03f5ac232b98".into(),
            name: "six".into(),
            version: "1.16.0".into(),
        };
        let client = super::super::UpstreamClient::new(true);
        let ctx = Ctx {
            client: &client,
            origins: &[],
            bun_lockb: false,
            unwound_roots: &[],
        };
        let removed = restore_metadata(&mut meta, &hit, &ctx);
        assert_eq!(
            meta.render().unwrap(),
            original,
            "rewritten was:\n{rewritten}"
        );
        removed
    }

    const DATEUTIL_HEAD: &str = "[project]\nname = \"uvp\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"python-dateutil==2.8.2\"]\n";

    /// #411: the user's own `override-dependencies` pin of the exact release
    /// being patched is reused by the hosted rewrite, so the restore must
    /// leave it (and report no removal) instead of guessing it was added.
    #[test]
    fn restore_keeps_a_user_authored_override_of_the_patched_release() {
        for overrides in [
            "override-dependencies = [\"six==1.16.0\"]\n",
            "override-dependencies = [\"idna==3.7\", \"six==1.16.0\"]\n",
            "override-dependencies = [\n    \"six==1.16.0\",\n]\n",
        ] {
            let original = format!("{DATEUTIL_HEAD}\n[tool.uv]\n{overrides}");
            assert!(
                !metadata_round_trip(&original, false),
                "a user-authored override is not the rewrite's to remove:\n{original}"
            );
        }
        let script = "# /// script\n# dependencies = [\"python-dateutil==2.8.2\"]\n#\n# [tool.uv]\n# override-dependencies = [\"six==1.16.0\"]\n# ///\nimport six\n";
        assert!(!metadata_round_trip(script, true));
    }

    /// The override the hosted rewrite adds for a transitive dependency
    /// carries its ownership comment and is removed again, into an existing
    /// user array as well as a new one.
    #[test]
    fn restore_removes_the_override_the_rewrite_added() {
        for tool_uv in [
            "",
            "\n[tool.uv]\noverride-dependencies = [\"idna==3.7\"]\n",
            "\n[tool.uv]\noverride-dependencies = [\n    \"idna==3.7\",\n]\n",
        ] {
            let original = format!("{DATEUTIL_HEAD}{tool_uv}");
            assert!(metadata_round_trip(&original, false), "{original}");
        }
        let script =
            "# /// script\n# dependencies = [\"python-dateutil==2.8.2\"]\n# ///\nimport six\n";
        assert!(metadata_round_trip(script, true));
    }

    const SUB_TABLE_SOURCES: &str = "[tool.uv.sources.idna]\nurl = \"https://files.pythonhosted.org/packages/e5/3e/idna-3.7-py3-none-any.whl\"\n";

    #[test]
    fn restore_drops_sources_header_made_explicit_over_sub_tables() {
        assert_metadata_round_trips(&format!(
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\", \"idna==3.7\"]\n\n{SUB_TABLE_SOURCES}"
        ));
    }

    #[test]
    fn restore_drops_headers_made_explicit_over_sub_tables_transitive() {
        // six is transitive, so the rewrite also adds an override under the
        // header-less `[tool.uv]` parent.
        assert_metadata_round_trips(&format!(
            "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"idna==3.7\"]\n\n{SUB_TABLE_SOURCES}"
        ));
    }

    #[test]
    fn restore_drops_sources_header_made_explicit_over_sub_tables_crlf() {
        assert_metadata_round_trips(
            &format!(
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\", \"idna==3.7\"]\n\n{SUB_TABLE_SOURCES}"
            )
            .replace('\n', "\r\n"),
        );
    }

    #[test]
    fn restore_keeps_user_sources_spellings() {
        let head = "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"six==1.16.0\", \"idna==3.7\"]\n\n";
        for sources in [
            "[tool.uv.sources]\nidna = { url = \"https://h/idna-3.7-py3-none-any.whl\" }\n",
            "[tool.uv]\nsources.idna = { url = \"https://h/idna-3.7-py3-none-any.whl\" }\n",
            "[tool.uv]\nsources.idna.url = \"https://h/idna-3.7-py3-none-any.whl\"\n",
            "[tool.uv]\ndev-dependencies = []\n\n[tool.uv.sources.idna]\nurl = \"https://h/idna-3.7-py3-none-any.whl\"\n",
        ] {
            assert_metadata_round_trips(&format!("{head}{sources}"));
        }
    }

    #[test]
    fn spec_style_joins() {
        let clauses = vec![">=1".to_string(), "<2".to_string()];
        assert_eq!(SpecStyle::CANDIDATES[0].join(&clauses), ">=1, <2");
        assert_eq!(SpecStyle::CANDIDATES[3].join(&clauses), "<2,>=1");
    }
}

/// The hosted unwind re-derives each requirement entry's specifier from the
/// declaration uv lowered it from: by extra and marker when one name has
/// several specifiers (#606), through PEP 735 `include-group` (#473).
#[cfg(test)]
mod declaration_tests {
    use super::*;

    const UUID: &str = "e828efa5-5c6d-43f3-9909-03f5ac232b98";
    const HOSTED: &str = "https://patch.socket.dev/patch/pypi/six/1.16.0/g/e828efa5-5c6d-43f3-9909-03f5ac232b98/six-1.16.0-py2.py3-none-any.whl";

    /// A hosted entry for six with an optional `marker`.
    fn six(marker: Option<&str>) -> String {
        match marker {
            Some(m) => format!("{{ name = \"six\", marker = \"{m}\", url = \"{HOSTED}\" }}"),
            None => format!("{{ name = \"six\", url = \"{HOSTED}\" }}"),
        }
    }

    /// The registry entry the unwind should write back.
    fn spec(specifier: &str, marker: Option<&str>) -> String {
        match marker {
            Some(m) => {
                format!("{{ name = \"six\", marker = \"{m}\", specifier = \"{specifier}\" }}")
            }
            None => format!("{{ name = \"six\", specifier = \"{specifier}\" }}"),
        }
    }

    fn lock(requires_dist: &[String], requires_dev: &[(&str, Vec<String>)]) -> String {
        let mut out = String::from(
            "version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"uvp\"\n\
             version = \"0.1.0\"\nsource = { editable = \".\" }\n\n[package.metadata]\n",
        );
        out.push_str(&format!("requires-dist = [{}]\n", requires_dist.join(", ")));
        if !requires_dev.is_empty() {
            out.push_str("\n[package.metadata.requires-dev]\n");
            for (group, entries) in requires_dev {
                out.push_str(&format!("{group} = [{}]\n", entries.join(", ")));
            }
        }
        out
    }

    /// Run the requirement unwind for six over `lock_text` with `pyproject`.
    fn unwind(pyproject: &str, lock_text: &str) -> Result<String, String> {
        unwind_with_warning(pyproject, lock_text).map(|(lock, _)| lock)
    }

    fn unwind_with_warning(
        pyproject: &str,
        lock_text: &str,
    ) -> Result<(String, Option<String>), String> {
        unwind_at(pyproject, lock_text, 0)
    }

    fn unwind_at(
        pyproject: &str,
        lock_text: &str,
        index: usize,
    ) -> Result<(String, Option<String>), String> {
        let mut doc: DocumentMut = lock_text.parse().unwrap();
        let meta = Metadata {
            rel: "pyproject.toml".into(),
            text: pyproject.into(),
            script: false,
            doc: pyproject.parse().unwrap(),
        };
        let hit = Hit {
            index,
            uuid: UUID.into(),
            name: "six".into(),
            version: "1.16.0".into(),
        };
        let client = super::super::UpstreamClient::new(true);
        let ctx = Ctx {
            client: &client,
            origins: &[],
            bun_lockb: false,
            unwound_roots: &[],
        };
        let warning = restore_requirements(&mut doc, &hit, Some(&meta), &[], &ctx)?;
        Ok((doc.to_string(), warning))
    }

    const HEAD: &str =
        "[project]\nname = \"uvp\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\n";

    #[test]
    fn hosted_undo_marks_the_lock_stale_when_the_declaration_excludes_the_pin() {
        let lock_text = lock(&[six(None)], &[]);
        for constraint in ["==1.17.0", ">=1.17,<2", "~=1.17", "!=1.16.*"] {
            let py = format!("{HEAD}dependencies = [\"six{constraint}\"]\n");
            let out = unwind(&py, &lock_text).unwrap();
            assert!(out.contains(&spec("==1.16.0", None)), "{out}");
        }
    }

    #[test]
    fn hosted_undo_checks_only_applicable_python_marker_branches() {
        // uv keeps the inactive branch in requires-dist, with the original
        // specifier, even though the lock only resolves six 1.16.0.
        for (requires, active, other, excluded) in [
            (">=3.9", ">= '3.9'", "< '3.9'", true),
            (">=3.9,<3.13", "< '3.13'", ">= '3.13'", true),
            (">=3.9", "< '3.10'", ">= '3.10'", false),
            (">=3.9", ">= '3.10'", "< '3.10'", false),
        ] {
            let py = format!(
                "{}dependencies = [\"six==1.16.0; python_version {active}\", \"six>=1.17; python_version {other}\"]\n",
                HEAD.replace(">=3.9", requires)
            );
            let active = format!("python_full_version {active}");
            let other = format!("python_full_version {other}");
            let text =
                lock(&[six(Some(&active)), six(Some(&other))], &[]).replace(">=3.9", requires);
            let (out, warning) = unwind_with_warning(&py, &text).unwrap();
            assert_eq!(warning.is_none(), excluded, "{py}\n{out}");
            assert!(out.contains(&spec("==1.16.0", Some(&active))), "{out}");
            let expected = if excluded { ">=1.17" } else { "==1.16.0" };
            assert!(out.contains(&spec(expected, Some(&other))), "{out}");
        }
    }

    #[test]
    fn hosted_undo_respects_the_union_of_uv_environments() {
        let linux = "sys_platform == 'linux'";
        let windows = "sys_platform == 'win32'";
        let hosted = lock(&[six(Some(linux)), six(Some(windows))], &[]);
        for (environments, excluded) in [
            (r#"["sys_platform == 'linux'"]"#, true),
            (r#""sys_platform != 'win32'""#, true),
            (
                r#"["sys_platform == 'linux' and platform_machine == 'arm64'"]"#,
                true,
            ),
            (
                r#"["sys_platform == 'linux' or sys_platform == 'darwin'"]"#,
                true,
            ),
            (
                r#"["sys_platform == 'linux'", "sys_platform == 'darwin'"]"#,
                true,
            ),
            (
                r#"["sys_platform == 'linux'", "sys_platform == 'win32'"]"#,
                false,
            ),
            (
                r#"["sys_platform == 'linux'", "platform_machine == 'arm64'"]"#,
                false,
            ),
            (
                r#"["sys_platform == 'linux' or sys_platform == 'win32'"]"#,
                false,
            ),
            (r#"["sys_platform != 'darwin'"]"#, false),
            (r#"["platform_system == 'Linux'"]"#, false),
            (r#"["sys_platform in 'linux,darwin'"]"#, false),
            (r#"["sys_platform == 'linux'", 1]"#, false),
            ("[]", false),
        ] {
            let py = format!(
                "{HEAD}dependencies = [\"six==1.16.0; {linux}\", \"six>=1.17; {windows}\"]\n\n\
                 [tool.uv]\nenvironments = {environments}\n"
            );
            let (out, warning) = unwind_with_warning(&py, &hosted).unwrap();
            assert_eq!(warning.is_none(), excluded, "{py}\n{out}");
            assert!(out.contains(&spec("==1.16.0", Some(linux))), "{out}");
            let expected = if excluded { ">=1.17" } else { "==1.16.0" };
            assert!(out.contains(&spec(expected, Some(windows))), "{out}");
        }
    }

    #[test]
    fn rollback_preserves_excluded_minor_versions_in_uv_metadata() {
        // uv normalizes python_version equality to a wildcard on the full version.
        for (required, declared, marker) in [
            (
                ">=3.9",
                "python_version == '3.8'",
                "python_full_version == '3.8.*'",
            ),
            (
                "==3.9.*",
                "python_version != '3.9'",
                "python_full_version != '3.9.*'",
            ),
            (
                "~=3.9",
                "python_full_version >= '4'",
                "python_full_version >= '4'",
            ),
        ] {
            let py = format!(
                "{}dependencies = [\"six>=1.17; {declared}\"]\n",
                HEAD.replace(">=3.9", required)
            );
            let text = lock(&[six(Some(marker))], &[]).replace(">=3.9", required);
            let (out, warning) = unwind_with_warning(&py, &text).unwrap();
            assert!(warning.is_none(), "{py}\n{out}");
            assert!(out.contains(&spec(">=1.17", Some(marker))), "{out}");
        }
    }

    #[test]
    fn rollback_keeps_uncertain_marker_branches_in_the_check() {
        for marker in [
            "python_full_version < '3.9' or sys_platform == 'linux'",
            "python_full_version <= '3.9'",
            "sys_platform == 'linux'",
            "python_version <= '3.18446744073709551615'",
        ] {
            let py = format!("{HEAD}dependencies = [\"six>=1.17; {marker}\"]\n");
            let (_, warning) = unwind_with_warning(&py, &lock(&[six(Some(marker))], &[])).unwrap();
            assert!(warning.is_some(), "{marker}");
        }
    }

    #[test]
    fn inactive_override_does_not_invalidate_a_compatible_active_override() {
        for (active, other, environments) in [
            (
                "python_full_version >= '3.9'",
                "python_full_version < '3.9'",
                "",
            ),
            (
                "sys_platform == 'linux'",
                "sys_platform != 'linux'",
                "environments = [\"sys_platform == 'linux'\"]\n",
            ),
        ] {
            let py = format!(
                "{HEAD}dependencies = [\"six>=1.17\"]\n[tool.uv]\n{environments}\
                 override-dependencies = [\"six==1.16.0; {active}\", \"six>=1.18; {other}\"]\n"
            );
            let text = format!(
                "{}\n[manifest]\noverrides = [{}, {}]\n",
                lock(&[six(None)], &[]),
                six(Some(active)),
                six(Some(other))
            );
            let (out, warning) = unwind_with_warning(&py, &text).unwrap();
            assert_eq!(warning, None);
            assert!(out.contains(&spec(">=1.17", None)), "{out}");
            assert!(out.contains(&spec(">=1.18", Some(other))), "{out}");
        }
    }

    #[test]
    fn user_override_can_resolve_outside_the_dependency_range() {
        let py = format!("{HEAD}dependencies = [\"six>=1.17\"]\n[tool.uv]\noverride-dependencies = [\"Six==1.16.0\"]\n");
        let text = format!(
            "{}\n[manifest]\noverrides = [{}]\n",
            lock(&[six(None)], &[]),
            six(None)
        );
        let out = unwind(&py, &text).unwrap();
        assert!(
            out.contains(&format!("requires-dist = [{}]", spec(">=1.17", None))),
            "{out}"
        );
        assert!(
            out.contains(&format!("overrides = [{}]", spec("==1.16.0", None))),
            "{out}"
        );
        let mut restore = UvRestoreSpec::new("1.16.0");
        let specifier = respell_lock_specifier(
            &py,
            "pyproject.toml",
            LockRequirementArray::RequiresDist,
            "six",
            Some(">=1.15"),
            None,
            &mut restore,
        )
        .unwrap();
        assert_eq!(specifier, Some(Some(">=1.17".into())));
        assert!(restore.warning.is_none());
        let other = py.replace("Six==1.16.0", "idna==1.16.0");
        assert!(unwind(&other, &lock(&[six(None)], &[]))
            .unwrap()
            .contains(&spec("==1.16.0", None)));
    }

    #[test]
    fn unknown_pin_does_not_generate_an_empty_exact_specifier() {
        let py = format!("{HEAD}dependencies = [\"six>=1.17\"]\n");
        let mut restore = UvRestoreSpec::new("");
        let specifier = declared_lock_specifier(
            &py,
            LockRequirementArray::RequiresDist,
            "six",
            None,
            &mut restore,
        )
        .unwrap();
        assert_eq!(specifier.as_deref(), Some(">=1.17"));
        assert!(restore.warning.is_none());
    }

    #[test]
    fn undo_keeps_build_constraints_independent_of_the_runtime_release() {
        let py = format!(
            "{HEAD}dependencies = [\"six==1.16.0\"]\n[tool.uv]\n\
             build-constraint-dependencies = [\"six>=1.17\"]\n"
        );
        let lock = format!(
            "{}\n[manifest]\nbuild-constraints = [{}]\n",
            lock(&[six(None)], &[]),
            six(None),
        );
        let (out, warning) = unwind_with_warning(&py, &lock).unwrap();
        assert_eq!(warning, None);
        assert!(
            out.contains(&format!("build-constraints = [{}]", spec(">=1.17", None))),
            "{out}"
        );
    }

    #[test]
    fn undo_checks_the_override_that_survives_after_promotion() {
        let py = format!(
            "{HEAD}dependencies = [\"six>=1.17\"]\n[tool.uv]\n\
             override-dependencies = [\n    \"idna==3.7\",\n    {}\n    \"six==1.16.0\",\n]\n",
            crate::utils::python_script::HOSTED_OVERRIDE_MARK
        );
        let text = format!(
            "{}\n[manifest]\noverrides = [{}]\n",
            lock(&[six(None)], &[]),
            six(None),
        );
        let (out, warning) = unwind_with_warning(&py, &text).unwrap();
        // The ownership check only removes transitive pins. Once the
        // dependency is direct, even a marked override stays in effect.
        assert_eq!(warning, None);
        assert!(
            out.contains(&format!("requires-dist = [{}]", spec(">=1.17", None))),
            "{out}"
        );
        assert!(
            out.contains(&format!("overrides = [{}]", spec("==1.16.0", None))),
            "{out}"
        );

        // A transitive override is removed. Its former version must
        // still satisfy the remaining constraint if the package is locked.
        let py = py.replace("dependencies = [\"six>=1.17\"]", "dependencies = []")
            + "constraint-dependencies = [\"six>=1.17\"]\n";
        let text = format!(
            "[manifest]\noverrides = [{}]\nconstraints = [{}]\n",
            six(None),
            six(None)
        );
        let locked = format!("[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\n{text}");
        let (out, warning) = unwind_with_warning(&py, &locked).unwrap();
        assert!(warning.unwrap().contains("six>=1.17"));
        assert!(!out.contains("overrides"), "{out}");
        assert!(out.contains(&spec("==1.16.0", None)), "{out}");

        // When no release remains in the lock, only the manifest's
        // constraint needs to be respelled.
        let (out, warning) = unwind_at(&py, &text, usize::MAX).unwrap();
        assert_eq!(warning, None);
        assert!(!out.contains("overrides"), "{out}");
        assert!(out.contains(&spec(">=1.17", None)), "{out}");
    }

    #[test]
    fn undo_preserves_a_range_superseded_by_a_user_override() {
        // uv records the original declaration in requires-dist even when
        // a user's override chooses an otherwise excluded release.
        let lock = format!(
            "{}\n[manifest]\noverrides = [{}]\n",
            lock(&[six(None)], &[]),
            six(None),
        );
        for pin in ["==1.16.0", "<1.17"] {
            let py = format!(
                "{HEAD}dependencies = [\"six>=1.17\"]\n[tool.uv]\n\
                 override-dependencies = [\"Six{pin}\"]\n"
            );
            let (out, warning) = unwind_with_warning(&py, &lock).unwrap();
            assert_eq!(warning, None);
            assert!(
                out.contains(&format!("requires-dist = [{}]", spec(">=1.17", None))),
                "{out}"
            );
            assert!(
                out.contains(&format!("overrides = [{}]", spec(pin, None))),
                "{out}"
            );

            // The override replaces the dependency but uv still enforces
            // a conflicting constraint against the chosen version.
            let py = format!("{py}constraint-dependencies = [\"six>=1.18\"]\n");
            let constrained = format!("{lock}constraints = [{}]\n", six(None));
            let (_, warning) = unwind_with_warning(&py, &constrained).unwrap();
            assert!(warning.unwrap().contains("six>=1.18"));
        }

        // uv replaces the dependency's marker with the override's.
        let marker = "sys_platform == 'linux'";
        let py = format!(
            "{HEAD}dependencies = [\"six>=1.17\"]\n[tool.uv]\n\
             override-dependencies = [\"six==1.16.0 ; {marker}\"]\n"
        );
        let marked = lock.replace(
            &format!("overrides = [{}]", six(None)),
            &format!("overrides = [{}]", six(Some(marker))),
        );
        let (out, warning) = unwind_with_warning(&py, &marked).unwrap();
        assert!(out.contains(&spec(">=1.17", None)), "{out}");
        assert_eq!(warning, None);
        let changed = py.replace("==1.16.0", "==1.17.0");
        let (_, warning) = unwind_with_warning(&changed, &marked).unwrap();
        assert!(warning.unwrap().contains("six>=1.17"));

        // An old manifest pin cannot stand in for a removed override.
        let bare = lock.replace(
            &format!("overrides = [{}]", six(None)),
            &format!("overrides = [{}]", spec("==1.16.0", None)),
        );
        let no_override = format!("{HEAD}dependencies = [\"six>=1.17\"]\n");
        let (_, warning) = unwind_with_warning(&no_override, &bare).unwrap();
        assert!(warning.unwrap().contains("six>=1.17"));
    }

    /// #411: the lock's `[manifest] overrides` record of a user's own
    /// `override-dependencies` pin gets its specifier back instead of being
    /// dropped as the rewrite's; the one the rewrite added (its pin under
    /// the ownership comment) is still dropped.
    #[test]
    fn manifest_override_of_a_user_pin_is_restored_not_dropped() {
        let lock_text = format!(
            "{}\n[manifest]\noverrides = [{}]\n",
            lock(
                &[spec("==2.8.2", None).replace("six", "python-dateutil")],
                &[]
            ),
            six(None)
        );
        let user = format!(
            "{HEAD}dependencies = [\"python-dateutil==2.8.2\"]\n\n[tool.uv]\n\
             override-dependencies = [\"six==1.16.0\"]\n"
        );
        let out = unwind(&user, &lock_text).unwrap();
        assert!(
            out.contains(&format!("overrides = [{}]", spec("==1.16.0", None))),
            "{out}"
        );
        let added = format!(
            "{HEAD}dependencies = [\"python-dateutil==2.8.2\"]\n\n[tool.uv]\n\
             override-dependencies = [\n    {}\n    \"six==1.16.0\",\n]\n",
            crate::utils::python_script::HOSTED_OVERRIDE_MARK
        );
        let out = unwind(&added, &lock_text).unwrap();
        assert!(!out.contains("[manifest]"), "{out}");
    }

    /// uv before 0.5.6 records the rewrite's override as a bare
    /// `{ name, specifier }` with no url: it is dropped with the marked pin,
    /// while the same record of a user's own pin stays.
    #[test]
    fn bare_manifest_override_of_the_rewrite_is_dropped() {
        let bare = spec("==1.16.0", None);
        let lock_text = format!(
            "{}\n[manifest]\noverrides = [{bare}]\n",
            lock(
                &[spec("==2.8.2", None).replace("six", "python-dateutil")],
                &[]
            )
        );
        let added = format!(
            "{HEAD}dependencies = [\"python-dateutil==2.8.2\"]\n\n[tool.uv]\n\
             override-dependencies = [\n    {}\n    \"six==1.16.0\",\n]\n",
            crate::utils::python_script::HOSTED_OVERRIDE_MARK
        );
        let out = unwind(&added, &lock_text).unwrap();
        assert!(!out.contains("[manifest]"), "{out}");
        let user = format!(
            "{HEAD}dependencies = [\"python-dateutil==2.8.2\"]\n\n[tool.uv]\n\
             override-dependencies = [\"six==1.16.0\"]\n"
        );
        let out = unwind(&user, &lock_text).unwrap();
        assert!(out.contains(&format!("overrides = [{bare}]")), "{out}");
    }

    /// #606 (a): a pin in `dependencies` and a floor in an extra.
    #[test]
    fn dependencies_and_extra_with_different_specifiers() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six==1.16.0\", \"idna==3.7\"]\n\n\
             [project.optional-dependencies]\nextra = [\"six>=1.15\"]\n"
        );
        let idna = "{ name = \"idna\", specifier = \"==3.7\" }".to_string();
        let hosted = lock(
            &[idna.clone(), six(None), six(Some("extra == 'extra'"))],
            &[],
        );
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[
                    idna,
                    spec("==1.16.0", None),
                    spec(">=1.15", Some("extra == 'extra'"))
                ],
                &[]
            )
        );
    }

    /// A declaration-owned extra predicate can collide with uv's lowering
    /// of optional group membership. Different clauses must remain refused.
    #[test]
    fn declaration_owned_extra_predicates_keep_ambiguity() {
        for own in [
            "extra == 'x'",
            "'x' == extra",
            "extra != 'y'",
            "extra in 'x,y'",
            "extra not in 'y'",
            "(extra == 'x' or extra == 'y')",
        ] {
            let pyproject = format!(
                "{HEAD}dependencies = [\"six>=1.10; {own}\"]\n\n\
                 [project.optional-dependencies]\nx = [\"six==1.16.0\"]\n"
            );
            let marker = "extra == 'x'";
            let hosted = lock(&[six(Some(marker)), six(Some(marker))], &[]);
            let err = unwind(&pyproject, &hosted).unwrap_err();
            assert!(err.contains("different specifiers"), "{own}: {err}");
        }
    }

    /// Matching version clauses need no provenance inference, even when
    /// an explicit extra predicate and a lowered group have the same marker.
    #[test]
    fn declaration_owned_extra_with_agreed_clauses_restores() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six==1.16.0; 'x' == extra\"]\n\n\
             [project.optional-dependencies]\nx = [\"six==1.16.0\"]\n"
        );
        let marker = "extra == 'x'";
        let hosted = lock(&[six(Some(marker))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(&[spec("==1.16.0", Some(marker))], &[])
        );
    }

    /// #606 (c): two extras with different floors.
    #[test]
    fn two_extras_with_different_specifiers() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"idna==3.7\"]\n\n[project.optional-dependencies]\n\
             a = [\"six==1.16.0\"]\nb = [\"six>=1.10\"]\n"
        );
        let hosted = lock(&[six(Some("extra == 'a'")), six(Some("extra == 'b'"))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[
                    spec("==1.16.0", Some("extra == 'a'")),
                    spec(">=1.10", Some("extra == 'b'"))
                ],
                &[]
            )
        );
    }

    /// Extras sharing one specifier lower to one entry naming both.
    #[test]
    fn extras_merged_into_one_entry() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six>=1.10\"]\n\n[project.optional-dependencies]\n\
             a = [\"six==1.16.0\"]\nc = [\"six==1.16.0\"]\n"
        );
        let marker = "extra == 'a' or extra == 'c'";
        let hosted = lock(&[six(None), six(Some(marker))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(&[spec(">=1.10", None), spec("==1.16.0", Some(marker))], &[])
        );
    }

    /// #606 (e): marker-split specifiers in `dependencies`, in both of
    /// uv's spellings of a `python_version` marker.
    #[test]
    fn marker_split_dependencies() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"idna==3.7\", \"six>=1.10; python_version < \\\"3.10\\\"\", \
             \"six==1.16.0; python_version >= \\\"3.10\\\"\"]\n"
        );
        for (lt, ge) in [
            (
                "python_full_version < '3.10'",
                "python_full_version >= '3.10'",
            ),
            ("python_version < '3.10'", "python_version >= '3.10'"),
        ] {
            let hosted = lock(&[six(Some(lt)), six(Some(ge))], &[]);
            assert_eq!(
                unwind(&pyproject, &hosted).unwrap(),
                lock(&[spec(">=1.10", Some(lt)), spec("==1.16.0", Some(ge))], &[]),
                "{lt} / {ge}"
            );
        }
    }

    /// uv rewrites `<=` / `>` / `==` on `python_version` into
    /// `python_full_version` bounds.
    #[test]
    fn python_version_operators_match_uvs_rewrite() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six>=1.10; python_version <= '3.9'\", \
             \"six==1.16.0; python_version > '3.9' and sys_platform == 'linux'\", \
             \"six>=1.12; python_version == '3.12' and sys_platform != 'linux'\"]\n"
        );
        let le = "python_full_version < '3.10'";
        let gt = "python_full_version >= '3.10' and sys_platform == 'linux'";
        let eq = "python_full_version == '3.12.*' and sys_platform != 'linux'";
        let hosted = lock(&[six(Some(le)), six(Some(gt)), six(Some(eq))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[
                    spec(">=1.10", Some(le)),
                    spec("==1.16.0", Some(gt)),
                    spec(">=1.12", Some(eq))
                ],
                &[]
            )
        );
    }

    /// A marker inside an extra lowers to `<marker> and extra == '<x>'`.
    #[test]
    fn marker_inside_an_extra() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six==1.16.0\"]\n\n[project.optional-dependencies]\n\
             win = [\"six>=1.15; sys_platform == 'win32'\"]\n"
        );
        let marker = "sys_platform == 'win32' and extra == 'win'";
        let hosted = lock(&[six(None), six(Some(marker))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(&[spec("==1.16.0", None), spec(">=1.15", Some(marker))], &[])
        );
    }

    /// An entry no declaration lowers to is still refused.
    #[test]
    fn unmatched_marker_still_refuses() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six>=1.10; python_version < '3.10'\", \
             \"six==1.16.0; python_version >= '3.10'\"]\n"
        );
        let hosted = lock(&[six(Some("sys_platform == 'linux'"))], &[]);
        let err = unwind(&pyproject, &hosted).unwrap_err();
        assert!(err.contains("different specifiers"), "{err}");
    }

    /// A `dependencies` line with its own `extra == 'x'` marker lowers to
    /// the same marker as extra `x`'s member: with different specifiers,
    /// which entry mirrors which is not derivable, so the unwind refuses
    /// rather than restore both from one declaration.
    #[test]
    fn dependency_with_its_own_extra_marker_is_ambiguous() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six>=1.10; extra == 'x'\"]\n\n\
             [project.optional-dependencies]\nx = [\"six==1.16.0\"]\n"
        );
        let hosted = lock(&[six(Some("extra == 'x'")), six(Some("extra == 'x'"))], &[]);
        let err = unwind(&pyproject, &hosted).unwrap_err();
        assert!(err.contains("different specifiers"), "{err}");
    }

    /// Unambiguous when the dependency's own extra is not also declared.
    #[test]
    fn dependency_with_its_own_extra_marker() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"six>=1.10; extra == 'x'\"]\n\n\
             [project.optional-dependencies]\ny = [\"six==1.16.0\"]\n"
        );
        let hosted = lock(&[six(Some("extra == 'x'")), six(Some("extra == 'y'"))], &[]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[
                    spec(">=1.10", Some("extra == 'x'")),
                    spec("==1.16.0", Some("extra == 'y'"))
                ],
                &[]
            )
        );
    }

    /// #473: a group reaching six through `include-group`.
    #[test]
    fn include_group_member() {
        let pyproject = format!(
            "{HEAD}dependencies = [\"python-dateutil==2.8.2\"]\n\n[dependency-groups]\n\
             test = [\"six==1.16.0\"]\ndev = [\"idna==3.7\", {{include-group = \"test\"}}]\n"
        );
        let idna = "{ name = \"idna\", specifier = \"==3.7\" }".to_string();
        let dateutil = "{ name = \"python-dateutil\", specifier = \"==2.8.2\" }".to_string();
        let hosted = lock(
            &[dateutil.clone()],
            &[
                ("dev", vec![idna.clone(), six(None)]),
                ("test", vec![six(None)]),
            ],
        );
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[dateutil],
                &[
                    ("dev", vec![idna, spec("==1.16.0", None)]),
                    ("test", vec![spec("==1.16.0", None)]),
                ]
            )
        );
    }

    /// Nested and cyclic `include-group`s (uv rejects a cycle, but the
    /// unwind must not loop on one) and PEP 735 group-name normalization.
    #[test]
    fn nested_and_cyclic_include_groups() {
        let pyproject = format!(
            "{HEAD}dependencies = []\n\n[dependency-groups]\n\
             Unit_Tests = [\"six==1.16.0\", {{include-group = \"all\"}}]\n\
             qa = [{{include-group = \"unit-tests\"}}]\n\
             all = [{{include-group = \"qa\"}}]\n"
        );
        let hosted = lock(&[], &[("all", vec![six(None)]), ("qa", vec![six(None)])]);
        assert_eq!(
            unwind(&pyproject, &hosted).unwrap(),
            lock(
                &[],
                &[
                    ("all", vec![spec("==1.16.0", None)]),
                    ("qa", vec![spec("==1.16.0", None)]),
                ]
            )
        );
    }
}
