//! pypi locks (uv / PEP 751 / PEP 723 script locks, poetry, pdm, Pipfile,
//! requirements): the registry views, with the Pipfile.lock entry walk
//! lockfile discovery shares ([`pipfile_lock_entries`]).

#[cfg(test)]
use std::path::Path;

use serde_json::Value;
use toml_edit::{Item, Table, TableLike};

use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::formats::text::strip_bom;
use crate::utils::purl::{percent_decode_purl_component, pypi_purl};
use crate::utils::python_lock::{lock_package_collection, package_artifacts, UvSource};
use crate::utils::requirements::archive_filename_coords;

use crate::utils::digest::{sha256_hex, sha256_prefixed};
use crate::vendor::pypi_distribution::is_portable_wheel_url;

use super::view::ProjectView;
use super::{dedup_prefer_integrity, http_url, LockIntegrity, LockfileEntry, SourceKind};

// pypi purls and lock entries compare in PEP 503 normalized form
// (`Foo._Bar` → `foo-bar`) — see `canonicalize_pypi_name`.

// ── entry model ──

/// One package entry of a parsed `Pipfile.lock` (see
/// [`pipfile_lock_entries`]).
pub(crate) struct PipfileLockEntry<'a> {
    /// `default`, `develop`, or a custom Pipfile category.
    pub(crate) category: &'a str,
    /// The package name as the lock spells it.
    pub(crate) name: &'a str,
    pub(crate) entry: &'a serde_json::Map<String, Value>,
}

impl<'a> PipfileLockEntry<'a> {
    /// The `file` / `path` references the entry carries, in that order
    /// (Pipenv writes at most one; Pipenv 7.x–2017 spell the hosted one
    /// `path`).
    pub(crate) fn references(&self) -> Vec<&'a str> {
        ["file", "path"]
            .iter()
            .filter_map(|key| self.entry.get(*key).and_then(Value::as_str))
            .collect()
    }

    /// Whether the entry installs from a VCS checkout or an editable
    /// source — nothing registry-shaped.
    pub(crate) fn is_vcs(&self) -> bool {
        ["git", "hg", "svn", "bzr", "editable"]
            .iter()
            .any(|key| self.entry.contains_key(*key))
    }

    /// The version of an exact `version: "==X"` pin (trimmed; possibly
    /// empty), `None` for a range or no `version` at all.
    pub(crate) fn exact_pin(&self) -> Option<&'a str> {
        self.entry
            .get("version")
            .and_then(Value::as_str)
            .and_then(|v| v.trim().strip_prefix("=="))
            .map(str::trim)
    }

    /// The raw hex of every `hashes: ["sha256:<hex>", …]` digest
    /// (unvalidated).
    pub(crate) fn sha256_hashes(&self) -> Vec<&'a str> {
        self.entry
            .get("hashes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|h| h.strip_prefix("sha256:"))
            .collect()
    }
}

/// Parse a `Pipfile.lock`. A leading UTF-8 BOM (Windows editors) is not
/// JSON and is skipped ([`strip_bom`]: one BOM is encoding, a second is
/// content) — the one BOM policy of every Pipfile.lock reader
/// (this inventory, the hosted Pipenv rewriter, lockfile discovery).
pub(crate) fn parse_pipfile_lock(text: &str) -> serde_json::Result<Value> {
    serde_json::from_str(strip_bom(text))
}

/// Every package entry of a parsed `Pipfile.lock` (pipfile-spec 6): each
/// category other than `_meta` maps `name → {…}`; non-object categories
/// and entries are skipped. `None` when the document is not a JSON object.
/// The one walk the inventory and lockfile discovery
/// (`vex::discover::pypi_other`) share.
pub(crate) fn pipfile_lock_entries(doc: &Value) -> Option<Vec<PipfileLockEntry<'_>>> {
    let mut out = Vec::new();
    for (category, entries) in doc.as_object()? {
        if category == "_meta" {
            continue;
        }
        for (name, entry) in entries.as_object().into_iter().flatten() {
            if let Some(entry) = entry.as_object() {
                out.push(PipfileLockEntry {
                    category,
                    name,
                    entry,
                });
            }
        }
    }
    Some(out)
}

/// The coordinates a hosted pypi artifact url names — the ONE hosted-url
/// grammar the inventory ([`socket_reference_coords`]) and lockfile
/// discovery (`vex::discover::pypi_other`) read.
pub(crate) struct HostedArtifactUrl {
    /// The url's `<name>` level, else the artifact's distribution (as
    /// spelled; callers canonicalize).
    pub(crate) name: String,
    pub(crate) version: String,
    /// The `<uuid>` level of a
    /// `…/patch/pypi/<name>/<version>/<grant>/<uuid>/<artifact>` tail;
    /// `None` when the path has no such tail.
    pub(crate) uuid_level: Option<String>,
}

/// Read a hosted pypi artifact url: parsed as a url (any scheme), path
/// segments percent-decoded, the artifact leaf a wheel or sdist
/// ([`archive_filename_coords`]), and the patch-server tail matched from
/// the END (a configured origin may carry a path prefix) — whose
/// coordinates must agree with the artifact's. `Err` is the user-facing
/// reason.
pub(crate) fn hosted_artifact_url(url: &str) -> Result<HostedArtifactUrl, String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|e| format!("{url:?}: {e}"))?;
    let segments: Vec<String> = parsed
        .path_segments()
        .into_iter()
        .flatten()
        .map(|s| percent_decode_purl_component(s).into_owned())
        .collect();
    let leaf = segments.last().map(String::as_str).unwrap_or("");
    let Some((dist, leaf_version)) = archive_filename_coords(leaf) else {
        return Err(format!(
            "{url:?} does not name a Python wheel or sdist artifact"
        ));
    };
    let n = segments.len();
    if n >= 7 && segments[n - 7] == "patch" && segments[n - 6] == "pypi" {
        let (name, version) = (&segments[n - 5], &segments[n - 4]);
        if canonicalize_pypi_name(name) != canonicalize_pypi_name(dist) || version != leaf_version {
            return Err(format!(
                "{url:?}: the url's coordinates {name}=={version} disagree with its artifact \
                 {leaf:?}"
            ));
        }
        return Ok(HostedArtifactUrl {
            name: name.clone(),
            version: version.clone(),
            uuid_level: Some(segments[n - 2].clone()),
        });
    }
    Ok(HostedArtifactUrl {
        name: dist.to_string(),
        version: leaf_version.to_string(),
        uuid_level: None,
    })
}

// ── registry view ──

/// A Socket-HOSTED pypi patch reference's coordinates, or `None` when
/// `url` is not one — the ONE "is this lock entry ours" grammar hosted
/// Pipenv rotation (`redirect::pipenv`) and the vendored Pipenv guard
/// (`vendor::pypi_pipenv`) share. Ours means both: served from an accepted
/// origin (patch.socket.dev or one of `origins`, with no userinfo —
/// [`crate::origin::hosted_patch_url_uuids`]'s origin policy), and
/// a [`hosted_artifact_url`] whose `…/patch/pypi/<name>/<version>/<grant>/
/// <uuid>/<artifact>` tail is matched from the END, so a path-prefixed
/// `--patch-server-url` deployment and a hosted sdist are recognized too.
pub(crate) fn hosted_pypi_reference(url: &str, origins: &[String]) -> Option<HostedArtifactUrl> {
    crate::origin::hosted_patch_url_uuids(url, origins)?;
    hosted_artifact_url(url).ok().filter(|coords| {
        coords
            .uuid_level
            .as_deref()
            .is_some_and(|uuid| !uuid.is_empty())
    })
}

/// Whether `previous`, a source already pinned for `name`==`version`, is
/// socket-patch's OWN earlier hosted reference that the hosted artifact
/// `current` (the url this run selected) may replace — a rotated grant, or
/// a superseding patch uuid for the same package and version (an UPGRADE
/// row). Ours means [`hosted_pypi_reference`] recognizes it on Socket's
/// patch server, or on `current`'s own origin under the base `current` is
/// served from ([`crate::origin::same_hosted_base`]), and its coordinates
/// name the same package and version. A url on any other host, with
/// userinfo, or for another release stays a user source.
///
/// The base matters under a patch mirror: `current` is then served from
/// one repository of an artifact host that serves the project's own
/// packages too, so a url in the patch server's path shape in another
/// repository of that host is the project's own source, not an earlier pin.
pub(crate) fn replaceable_hosted_pin(
    previous: &str,
    current: &str,
    name: &str,
    version: &str,
) -> bool {
    hosted_pypi_reference(previous, &[])
        .or_else(|| {
            hosted_pypi_reference(previous, &[current.to_string()])
                .filter(|_| crate::origin::same_hosted_base(previous, current))
        })
        .is_some_and(|coords| {
            canonicalize_pypi_name(&coords.name) == canonicalize_pypi_name(name)
                && coords.version == version
        })
}

/// Inventory the pypi lock the project carries. Fetchable resolution
/// (URL + sha256 of a portable wheel) comes from `uv.lock` and
/// PEP 751 / PEP 723 script locks; `poetry.lock` entries carry the pure
/// wheel's sha256 when the lock lists one (resolved through PyPI's JSON API
/// at fetch time), else stay discovery-only; exact `==` `requirements.txt`
/// pins and `pdm.lock` are discovery-only; Pipfile.lock entries carry its
/// digest SET (see `inventory_pipfile_lock`).
#[cfg(test)]
pub(super) async fn inventory_pypi_locks(project_root: &Path) -> Option<Vec<LockfileEntry>> {
    inventory_pypi_locks_in(&ProjectView::Disk(project_root)).await
}

/// [`inventory_pypi_locks`] over a [`ProjectView`].
pub(super) async fn inventory_pypi_locks_in(view: &ProjectView<'_>) -> Option<Vec<LockfileEntry>> {
    inventory_pypi_locks_raw_in(view)
        .await
        .map(dedup_prefer_integrity)
}

/// The project-root Python lock names ([`crate::utils::python_lock::python_lock_paths`]
/// on disk; the in-memory project's root-level names otherwise), sorted.
pub(crate) fn python_lock_paths_in(view: &ProjectView<'_>) -> std::io::Result<Vec<String>> {
    match view {
        ProjectView::Disk(_) | ProjectView::Snapshot(_) => {
            let root = view.disk_root().expect("a disk view has a root");
            crate::utils::python_lock::python_lock_paths(root)
        }
        ProjectView::Memory(project) => Ok(project
            .children("")
            .into_iter()
            .filter(|(name, is_dir)| {
                !is_dir && crate::utils::python_lock::is_python_lock_name(name)
            })
            .map(|(name, _)| name)
            .collect()),
    }
}

/// [`inventory_pypi_locks`] before its collapse: every instance
/// ([`super::inventory_project_every_lock`]).
pub(super) async fn inventory_pypi_locks_raw_in(
    view: &ProjectView<'_>,
) -> Option<Vec<LockfileEntry>> {
    let mut out = Vec::new();
    let mut found = false;
    let mut uv_lock = false;
    if let Ok(paths) = python_lock_paths_in(view) {
        for path in paths {
            let Ok(text) = view.read_text(&path).await else {
                continue;
            };
            if let Some(entries) = python_lock_inventory(&text) {
                found = true;
                uv_lock |= path == "uv.lock";
                out.extend(entries);
            }
        }
    }
    // A PARSEABLE uv.lock is the EXCLUSIVE project inventory, taking
    // precedence over poetry.lock / requirements.txt. Exclusivity is keyed
    // on parse SUCCESS, not on the file's presence: an unparseable uv.lock contributed nothing above, so it falls
    // through to poetry.lock / requirements.txt exactly like a package-less
    // poetry.lock does (`depless_poetry_lock_falls_through_to_requirements`).
    // Keying on presence would hide every requirements pin behind a corrupt
    // lock AND diverge from hosted, which skips an unparseable uv.lock with
    // `redirect_uv_lock_unsupported` and still reads the other pins. A
    // PEP 723 script lock or a PEP 751 lock is scoped to its own install,
    // so it SUPPLEMENTS the project's tool lock: a stray `tool.py.lock`
    // must not hide every poetry.lock / requirements.txt pin from scan's
    // lockfile supplement and vendor's lookup.
    if !uv_lock {
        if let Some(entries) = inventory_poetry_lock(view).await {
            found = true;
            out.extend(entries);
        } else if let Some(entries) = inventory_pdm_lock(view).await {
            found = true;
            out.extend(entries);
        } else {
            // Pipfile.lock and requirements.txt are read TOGETHER: Pipenv
            // projects routinely ship both (`pipenv requirements` exports the
            // same pins — deduplicated below), and a stale Pipfile.lock left in
            // a requirements project must not hide the pins the project
            // actually installs from (the hosted rewriter judges each file on
            // its own).
            if let Some(entries) = inventory_pipfile_lock(view).await {
                found = true;
                out.extend(entries);
            }
            if let Some(entries) = inventory_requirements_txt(view).await {
                found = true;
                out.extend(entries);
            }
        }
    }
    found.then_some(out)
}

/// The first hash-pinned, portable, http(s) wheel among a lock package's
/// `keys` artifacts (read with the shared lock model, [`package_artifacts`]),
/// as `(url, sha256)`. Each url is paired with **that artifact's** hash, and
/// portability is the shared [`is_portable_wheel_url`] rule vendored and
/// hosted mode use. The one pure-wheel pick of the uv / PEP 751 inventory
/// and of ledger recovery.
pub(super) fn portable_wheel_artifact(
    package: &dyn TableLike,
    keys: &[&str],
) -> Option<(String, String)> {
    package_artifacts(package, keys)
        .into_iter()
        .find_map(|artifact| {
            let url = artifact.url?;
            if !is_portable_wheel_url(url) {
                return None;
            }
            Some((http_url(url)?, artifact.sha256?))
        })
}

pub(super) fn python_lock_inventory(text: &str) -> Option<Vec<LockfileEntry>> {
    // Read-only parse, as in lockfile discovery (`toml_or_diag`, #1473).
    let document = toml_edit::Document::parse(text).ok()?;
    let (collection, pep751) = lock_package_collection(&document);
    // Only the lock formats the fetch layer understands.
    let supported = if pep751 {
        document.get("lock-version").and_then(Item::as_str) == Some("1.0")
    } else {
        document.get("version").and_then(Item::as_integer) == Some(1)
    };
    if !supported {
        return None;
    }
    let mut out = Vec::new();
    let packages = document.get(collection)?.as_array_of_tables()?;
    for package in packages.iter() {
        let Some(name) = package
            .get("name")
            .and_then(Item::as_str)
            .map(canonicalize_pypi_name)
        else {
            continue;
        };
        let Some(version) = package.get("version").and_then(Item::as_str) else {
            continue;
        };
        let Some(purl) = pypi_purl(&name, version) else {
            continue;
        };
        let remote = if pep751 {
            !package.contains_key("vcs")
                && !package.contains_key("directory")
                && !package
                    .get("archive")
                    .and_then(Item::as_table_like)
                    .is_some_and(|archive| archive.contains_key("path"))
        } else {
            UvSource::of(package).is_some_and(UvSource::is_remote)
        };
        if !remote {
            continue;
        }
        let (resolved, integrity) =
            match portable_wheel_artifact(package, &["archive", "wheels", "wheel"]) {
                Some((url, sha)) => (Some(url), LockIntegrity::Sha256Hex(sha)),
                None => (None, LockIntegrity::None),
            };
        out.push(LockfileEntry {
            ecosystem: "pypi",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            purl,
            name,
            version: version.to_string(),
            resolved,
            integrity,
        });
    }
    Some(out)
}

/// poetry.lock: `[[package]]` tables with `name`/`version`. The lock records
/// file hashes but no URLs and no platform choice, so an entry carries the
/// sha256 of the package's portable wheel ([`is_portable_wheel_url`]) when the lock
/// lists one — its own `files = [...]` (lock 2.x) or its `[metadata.files]`
/// entry (lock 1.0/1.1), read through the shared poetry lock helpers — and
/// the pypi fetcher then resolves the matching file through PyPI's JSON
/// API; it stays discovery-only otherwise (Poetry 0.12's
/// `[metadata.hashes]` lists bare digests without filenames, so no wheel
/// can be chosen there). A lock that is not TOML contributes nothing.
async fn inventory_poetry_lock(view: &ProjectView<'_>) -> Option<Vec<LockfileEntry>> {
    let text = view.read_text("poetry.lock").await.ok()?;
    // The parse VEX discovery and the redirect share (#1473, #1624).
    let document = crate::utils::lock_fragments::parse_lock(&text).ok()?;
    let pure_wheel_sha = |files: Vec<&dyn TableLike>| {
        files.into_iter().find_map(|entry| {
            let file = entry.get("file")?.as_str()?;
            if !is_portable_wheel_url(file) {
                return None;
            }
            sha256_prefixed(entry.get("hash")?.as_str()?)
        })
    };
    let mut out = Vec::new();
    for (name, version, purl, package) in toml_package_coords(&document) {
        let integrity = pure_wheel_sha(crate::utils::poetry_lock::package_files(package))
            .or_else(|| pure_wheel_sha(crate::utils::poetry_lock::metadata_files(&document, &name)))
            .map(LockIntegrity::Sha256Hex)
            .unwrap_or(LockIntegrity::None);
        out.push(LockfileEntry {
            ecosystem: "pypi",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            purl,
            name,
            version,
            resolved: None,
            integrity,
        });
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// Whether `text` is a poetry.lock / pdm.lock that parses and resolves no
/// package: what the tool writes for a project that declares no
/// dependencies. The inventory reads past such a lock to `requirements.txt`
/// ([`inventory_pypi_locks_raw_in`]), and the vendored router wires
/// `requirements.txt` instead of it (#1114). Packages are counted with the
/// inventory's own reader ([`toml_package_coords`]).
///
/// A lock holding a `[[package]]` header is taken to resolve something
/// without a parse, so routing a populated lock costs one substring search;
/// and a lock that does not parse is not shown to resolve nothing. Both
/// answers leave the lock governing, as it did before this rule.
pub(crate) fn tool_lock_resolves_nothing(text: &str) -> bool {
    !text.contains("[[package]]")
        && crate::utils::lock_fragments::parse_lock(text)
            .is_ok_and(|document| toml_package_coords(&document).is_empty())
}

/// `(canonical name, version, purl, table)` of every path-safe `[[package]]`
/// of a poetry.lock / pdm.lock document.
fn toml_package_coords(document: &Table) -> Vec<(String, String, String, &Table)> {
    let Some(packages) = document.get("package").and_then(Item::as_array_of_tables) else {
        return Vec::new();
    };
    packages
        .iter()
        .filter_map(|package| {
            let name = canonicalize_pypi_name(package.get("name")?.as_str()?);
            let version = package.get("version")?.as_str()?.to_string();
            let purl = pypi_purl(&name, &version)?;
            Some((name, version, purl, package))
        })
        .collect()
}

/// `https://pypi.org/simple`, `https://pypi.python.org/simple`,
/// `https://files.pythonhosted.org/…`: the public index PyPI's JSON API
/// describes.
pub(super) fn is_public_pypi_url(url: &str) -> bool {
    let host = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("")
        .to_ascii_lowercase();
    let host = host.rsplit('@').next().unwrap_or(&host);
    matches!(
        host,
        "pypi.org" | "www.pypi.org" | "pypi.python.org" | "files.pythonhosted.org"
    )
}

/// The `(canonical name, version)` a Socket-written Pipfile.lock reference
/// stands for: a hosted url with the patch-server tail
/// `…/patch/pypi/<name>/<version>/<grant>/<uuid>/<artifact>[#…]` (the shared
/// [`hosted_artifact_url`] grammar — any scheme, a path-prefixed origin,
/// a wheel or sdist leaf) or a root-anchored vendored path
/// `[./].socket/vendor/pypi/<uuid>/<wheel>` (coordinates from the shared
/// vendored-leaf table, [`crate::vendor::path::leaf_to_purl`]). `None` for
/// a user's own file/path reference.
pub(crate) fn socket_reference_coords(reference: &str) -> Option<(String, String)> {
    if reference.contains("://") {
        let url = hosted_artifact_url(reference).ok()?;
        url.uuid_level.as_ref()?;
        return Some((canonicalize_pypi_name(&url.name), url.version));
    }
    let rel = reference.split('#').next().unwrap_or(reference);
    if !rel
        .trim_start_matches("./")
        .starts_with(".socket/vendor/pypi/")
    {
        return None;
    }
    let parts = crate::vendor::path::parse_vendor_path(rel)?;
    let purl = crate::vendor::path::leaf_to_purl("pypi", &parts.leaf)?;
    let (name, version) = purl.strip_prefix("pkg:pypi/")?.rsplit_once('@')?;
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    Some((canonicalize_pypi_name(name), version.to_string()))
}

/// Pipfile.lock (pipfile-spec 6): every category other than `_meta` holds
/// `name: {"version": "==X", "hashes": ["sha256:<hex>", …], …}` entries.
/// Registry pins (`==` version) become entries whose integrity is the SET of
/// recorded digests — Pipenv lists every release file's hash without
/// filenames, so the pure-Python wheel is selected by digest at fetch time
/// ([`LockIntegrity::Sha256AnyOf`]). VCS / path / file / editable sources and
/// range pins are skipped (nothing registry-shaped to vendor over), as are
/// our own already-wired file references. An unparseable lock contributes
/// nothing, so the caller falls through to requirements.txt like an absent
/// lock would.
async fn inventory_pipfile_lock(view: &ProjectView<'_>) -> Option<Vec<LockfileEntry>> {
    let text = view.read_text("Pipfile.lock").await.ok()?;
    let value = parse_pipfile_lock(&text).ok()?;
    let root = value.as_object()?;
    // Digests are only fetchable through PyPI's JSON API when the lock
    // resolves from PyPI: a lock whose `_meta.sources` name only private
    // indexes must not leak its package names to pypi.org (and would not find
    // its files there anyway) — its entries stay discovery-only.
    let public_index = root
        .get("_meta")
        .and_then(|m| m.get("sources"))
        .and_then(serde_json::Value::as_array)
        .is_none_or(|sources| {
            sources.is_empty()
                || sources.iter().any(|source| {
                    source
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(is_public_pypi_url)
                })
        });
    let mut out = Vec::new();
    for pkg in pipfile_lock_entries(&value)? {
        // Socket's own references (a hosted `file` URL, a vendored
        // `./.socket/vendor/pypi/<uuid>/<wheel>` path) stay DISCOVERABLE
        // as the package they replace, so a re-scan of an already
        // redirected lock-only checkout still lists (and re-confirms /
        // attests) it instead of reporting zero packages.
        if let Some(reference) = pkg.references().first() {
            if let Some((n, v)) = socket_reference_coords(reference) {
                if let Some(purl) = pypi_purl(&n, &v) {
                    out.push(LockfileEntry {
                        ecosystem: "pypi",
                        source_kind: SourceKind::Unspecified,
                        pnpm_env: false,
                        purl,
                        name: n,
                        version: v,
                        resolved: None,
                        integrity: LockIntegrity::None,
                    });
                }
            }
            continue;
        }
        if pkg.is_vcs() {
            continue;
        }
        let Some(version) = pkg.exact_pin().filter(|v| !v.is_empty()) else {
            continue;
        };
        let n = canonicalize_pypi_name(pkg.name);
        let Some(purl) = pypi_purl(&n, version) else {
            continue;
        };
        let hashes: Vec<String> = pkg
            .sha256_hashes()
            .into_iter()
            .filter_map(sha256_hex)
            .collect();
        let integrity = if hashes.is_empty() || !public_index {
            LockIntegrity::None
        } else {
            LockIntegrity::Sha256AnyOf(hashes)
        };
        out.push(LockfileEntry {
            ecosystem: "pypi",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            purl,
            name: n,
            version: version.to_string(),
            resolved: None,
            integrity,
        });
    }
    Some(out)
}

/// `pdm.lock`: `[[package]]` blocks with `name`/`version`, DISCOVERY-only. This
/// surfaces the project's PyPI coordinates so a hosted lock-only checkout (no
/// installed package) can be redirected — the hosted rewrite pins the API
/// grant's URL and does not need a lock-derived hash. It stays discovery-only
/// (`LockIntegrity::None`) so vendored keeps refusing a lock-only checkout
/// (`vendor_fetch_unverifiable`): vendoring rebuilds the wheel from the
/// INSTALLED package, and PDM installs into a `__pypackages__` tree the crawler
/// does not probe, so a lock-only vendored path would not survive a re-scan.
async fn inventory_pdm_lock(view: &ProjectView<'_>) -> Option<Vec<LockfileEntry>> {
    let text = view.read_text("pdm.lock").await.ok()?;
    // The parse VEX discovery and the redirect share (#1473, #1624).
    let document = crate::utils::lock_fragments::parse_lock(&text).ok()?;
    let out: Vec<LockfileEntry> = toml_package_coords(&document)
        .into_iter()
        .map(|(name, version, purl, _)| LockfileEntry {
            ecosystem: "pypi",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            purl,
            name,
            version,
            resolved: None,
            integrity: LockIntegrity::None,
        })
        .collect();
    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// requirements.txt with exact `==` pins — discovery only. Read as pip's
/// logical lines with the shared requirements lexer
/// ([`crate::utils::requirements`]: continuations joined, comments cut, one
/// leading BOM dropped), the same one the planner and discovery use.
///
/// A line we ourselves rewrote is still the package it replaced, at its
/// version: it stays in the inventory so a re-scan of an already-wired
/// project counts (and re-confirms) it instead of reporting the package
/// gone. Same rule, and the same [`socket_reference_coords`] reader, as
/// Pipfile.lock's own entries; a uv.lock keeps its `[[package]]`
/// name/version through the rewrite for free. The two writers spell their
/// line differently, so both shapes are read:
///
/// * hosted redirect — the PEP 508 direct reference
///   `name @ <patch-server url>` (`utils::requirements::direct_reference`);
/// * vendored requirements — a BARE path line,
///   `./.socket/vendor/pypi/<uuid>/<wheel> --hash=sha256:…
///   # socket-patch vendor: <name>==<ver>`
///   (`vendor::pypi_requirements::vendor_line`), whose requirement name
///   lives in that comment tag (`utils::requirements::vendor_tag`, the
///   reader `vex::discover::pypi_other` already uses), or, with the tag
///   edited away, in the wheel's own file name (#977).
///
/// A user's OWN file/url/path reference is not ours to resolve and stays
/// out.
///
/// The pins are read from the root `requirements.txt` AND every in-root
/// `-r` / `--requirement` include it reaches ([`requirements_tree`]) — the
/// tree the vendored writer edits, so a pin there is discovered on a fresh
/// checkout too (#412).
async fn inventory_requirements_txt(view: &ProjectView<'_>) -> Option<Vec<LockfileEntry>> {
    let files = requirements_tree(view).await?;
    let lines: Vec<_> = files
        .iter()
        .flat_map(|text| crate::utils::requirements::logical_lines(text))
        .collect();
    // An exact pin's `--hash=sha256:` digests verify a PyPI download only
    // while the file resolves from the public index: an index option
    // (`-i` / `--index-url` / `--extra-index-url` / `-f`) may serve other
    // bytes under the same name, so it keeps every pin unverifiable (the
    // Pipfile.lock `public_index` rule). pip applies an option from any
    // file of the tree globally, so the rule spans the whole tree.
    let public_index = lines.iter().all(|line| {
        let code = crate::utils::requirements::strip_comment(&line.text).trim_start();
        ![
            "-i",
            "--index-url",
            "--extra-index-url",
            "-f",
            "--find-links",
        ]
        .iter()
        .any(|opt| code.starts_with(opt))
    });
    let mut out = Vec::new();
    for line in lines {
        let (code, comment) = crate::utils::requirements::split_comment(&line.text);
        let t = code.trim();
        if t.is_empty() || t.starts_with('-') {
            continue;
        }
        // `name==version` (extras, env markers, hash options stripped) —
        // the shared exact-pin rule. Discovery's cross-lock contest reads
        // more spellings as evidence (`==v1.0`, `===1.0`, #1602): scan
        // can't rewire those, so they only withhold an attestation.
        let mut integrity = LockIntegrity::None;
        let (name, version) = match crate::utils::requirements::exact_pin(t) {
            Some((raw_name, version)) => {
                let hashes: Vec<String> = crate::utils::requirements::hash_options(t)
                    .into_iter()
                    .filter_map(|h| sha256_hex(&h))
                    .collect();
                if public_index && !hashes.is_empty() {
                    integrity = LockIntegrity::Sha256AnyOf(hashes);
                }
                (canonicalize_pypi_name(raw_name), version.to_string())
            }
            None => {
                let Some((raw_name, reference)) = crate::utils::requirements::direct_reference(t)
                    .and_then(|(n, r)| Some((n.to_string(), socket_reference_coords(r)?)))
                    .or_else(|| {
                        // The VENDORED writer's shape: a bare path line
                        // whose requirement name lives in the
                        // `socket-patch vendor:` comment tag it appends.
                        // pip never reads that comment, so a line whose tag
                        // was edited away or stripped is named by its
                        // wheel (#977).
                        let coords = socket_reference_coords(t.split_whitespace().next()?)?;
                        let name = match comment.and_then(crate::utils::requirements::vendor_tag) {
                            Some((tag_name, _)) => tag_name.to_string(),
                            None => coords.0.clone(),
                        };
                        Some((name, coords))
                    })
                else {
                    continue;
                };
                // The line's own name must agree with the artifact's:
                // a reference whose coordinates contradict the requirement
                // it stands on is not one of ours, whoever wrote it.
                if canonicalize_pypi_name(&raw_name) != reference.0 {
                    continue;
                }
                reference
            }
        };
        let Some(purl) = pypi_purl(&name, &version) else {
            continue;
        };
        out.push(LockfileEntry {
            ecosystem: "pypi",
            source_kind: SourceKind::Unspecified,
            pnpm_env: false,
            purl,
            name,
            version,
            resolved: None,
            integrity,
        });
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// The text of the root `requirements.txt` (first) and of each in-root
/// `-r` / `--requirement` include it reaches: depth-first, each target
/// resolved against the INCLUDING file's directory, visited-set cycle
/// guard — the vendored planner's include grammar
/// ([`crate::vendor::pypi_requirements::requirements_includes`]) over a
/// [`ProjectView`], so the in-memory engine reads the same tree. `-c`
/// constraints never introduce requirements and are not followed;
/// out-of-root and absolute includes are not ours to edit and are not
/// read; an unreadable include is pip's error to report and is skipped.
/// Each file is decoded as pip decodes it
/// ([`crate::utils::requirements::decode`]: a UTF-16 / UTF-32 BOM selects
/// that encoding, #721). `None` when the root file itself cannot be read.
async fn requirements_tree(view: &ProjectView<'_>) -> Option<Vec<String>> {
    use crate::vendor::pypi_requirements::{is_in_root_rel, requirements_includes_in};
    const ROOT: &str = "requirements.txt";
    let read = |rel: String| async move {
        let bytes = view.read_bytes(&rel).await.ok()?;
        crate::utils::requirements::decode(&bytes)
    };
    let root = read(ROOT.to_string()).await?;
    let mut visited = std::collections::HashSet::from([ROOT.to_string()]);
    let mut stack: Vec<String> = requirements_includes_in(*view, ROOT, &root);
    stack.reverse();
    let mut files = vec![root];
    while let Some(rel) = stack.pop() {
        if !is_in_root_rel(&rel) || !visited.insert(rel.clone()) {
            continue;
        }
        let Some(text) = read(rel.clone()).await else {
            continue;
        };
        let mut includes = requirements_includes_in(*view, &rel, &text);
        includes.reverse();
        stack.extend(includes);
        files.push(text);
    }
    Some(files)
}

#[cfg(test)]
mod tests {
    use super::parse_pipfile_lock;

    /// Every Pipfile.lock reader parses through here: one leading BOM is
    /// encoding and skipped, a second is content (not JSON), as
    /// `formats::text` rules for every reader.
    #[test]
    fn pipfile_lock_reads_past_one_bom_only() {
        let lock = r#"{"default": {}}"#;
        let plain = parse_pipfile_lock(lock).unwrap();
        assert_eq!(
            parse_pipfile_lock(&format!("\u{feff}{lock}")).unwrap(),
            plain
        );
        assert!(parse_pipfile_lock(&format!("\u{feff}\u{feff}{lock}")).is_err());
    }

    /// The one "is this earlier pin ours" rule the Pipenv, inline-script
    /// and Hatch rewriters share. Under a patch mirror, whose host serves
    /// the project's own packages too, a pin on the grant's host is ours
    /// only under the base the grant is served from; one on Socket's patch
    /// server is ours wherever the grant is served.
    #[test]
    fn replaceable_hosted_pin_under_a_mirror_needs_the_mirror_base() {
        let leaf = "urllib3-1.26.18-py2.py3-none-any.whl";
        let tail = |token: &str| format!("patch/pypi/urllib3/1.26.18/{token}/u1/{leaf}");
        let base = "https://repo.example/artifactory/socket-patch";
        let current = format!("{base}/{}", tail("new"));
        let ours = |previous: &str| {
            super::replaceable_hosted_pin(previous, &current, "urllib3", "1.26.18")
        };
        for previous in [
            format!("{base}/{}", tail("old")),
            format!("{base}/{}#sha256=00", tail("old")),
            format!(
                "HTTPS://Repo.Example:443/artifactory/socket-patch/{}",
                tail("old")
            ),
            format!("https://patch.socket.dev/{}", tail("old")),
        ] {
            assert!(ours(&previous), "{previous}");
        }
        for previous in [
            format!(
                "https://repo.example/artifactory/pypi-local/{}",
                tail("old")
            ),
            format!(
                "https://repo.example/artifactory/socket-patch-2/{}",
                tail("old")
            ),
            format!("https://repo.example/{}", tail("old")),
            format!("{base}/../pypi-local/{}", tail("old")),
            format!("{base}/%2e%2e/pypi-local/{}", tail("old")),
            format!(
                "https://other.example/artifactory/socket-patch/{}",
                tail("old")
            ),
            format!("{base}/{}", tail("old")).replace("1.26.18", "1.26.17"),
        ] {
            assert!(!ours(&previous), "{previous}");
        }
        // Served from the root of its host (Socket's patch server, or a
        // `--patch-server-url` deployment): the origin decides, as before.
        let root = format!("http://127.0.0.1:4545/{}", tail("new"));
        assert!(super::replaceable_hosted_pin(
            &format!("http://127.0.0.1:4545/{}", tail("old")),
            &root,
            "urllib3",
            "1.26.18"
        ));
    }
}

#[cfg(test)]
#[path = "pypi_wheel_tests.rs"]
mod wheel_tests;
