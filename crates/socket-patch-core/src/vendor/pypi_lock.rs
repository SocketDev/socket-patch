use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use toml_edit::{DocumentMut, Item, Table, TableLike, Value};

use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::utils::fs::{atomic_write_bytes_preserving_mode, read_regular_to_string};
use crate::utils::python_lock::{
    is_pep751_lock_name, is_python_lock_name, plan_python_lock_rewrite, python_lock_paths,
    rewrite_python_lock, script_of_lock, ArtifactSource,
};
use crate::utils::python_script::{
    find_ancestor_uv_config, refuse_uv_script_no_binary, refuse_uv_script_no_sources,
    replace_script_metadata, rewrite_script_metadata, root_governs_script, script_metadata,
    UvConfig,
};

use crate::patch::redirect::upstream::{
    pylock_no_binary, respell_lock_specifier, root_uv_settings, LockRequirementArray,
    UvRestoreSpec, UV_REQUIREMENT_CHANGED,
};

use super::common::{record, refuse_symlinked};
use super::parse_memo::ParseMemo;
use super::state::{VendorEntry, WiringAction, WiringRecord};
use super::{RevertOutcome, VendorWarning};

const KIND: &str = "python_lock_document";
const SCRIPT_KIND: &str = "python_script_metadata";
type Failure = (&'static str, String);

struct LockFile {
    name: String,
    text: String,
    script: Option<String>,
}

pub(super) struct PythonLocks {
    files: Vec<LockFile>,
    pub in_sync: bool,
    pub pin: Option<(String, String)>,
}

impl PythonLocks {
    /// Each file [`wire_python_locks`] may rewrite: every lock, and a
    /// script lock's script.
    pub(super) fn file_names(&self) -> Vec<&str> {
        let mut files = Vec::new();
        for file in &self.files {
            files.push(file.name.as_str());
            if file.script.is_some() {
                files.extend(script_of_lock(&file.name));
            }
        }
        files
    }
}

/// FIFO-safe read that FOLLOWS a symlink to a regular file. Discovery
/// (`python_lock_paths`) follows links too, so a shared `pylock.dev.toml`
/// link beside a regular `pylock.toml` reads like the file it points at —
/// `contains_target`/`load_python_locks` bubble the FIRST unreadable
/// sibling, so rejecting links here would let one stray link block
/// vendoring of the whole project. Whether a linked file may be WRITTEN is a separate question,
/// answered by [`refuse_symlinked`] right before the writers run.
async fn read_file(path: &Path) -> Result<String, Failure> {
    read_regular_to_string(path)
        .await
        .map_err(|error| read_failure(path, error))
}

fn read_failure(path: &Path, error: std::io::Error) -> Failure {
    (
        "pypi_lock_read_failed",
        if error.kind() == std::io::ErrorKind::InvalidInput {
            error.to_string()
        } else {
            format!("cannot read {}: {error}", path.display())
        },
    )
}

/// The run's PEP 751 / script-lock parses. Both readers below would
/// otherwise re-read and re-parse every one of the project's locks for every
/// patched package; the lock set is small but the documents are not. Four slots so a project
/// with a handful of locks does not evict its own parses between packages;
/// see [`ParseMemo`].
///
/// Four is a bound, not a guarantee: `python_lock_paths` admits every
/// `pylock.*.toml` and `*.py.lock` in the root, so a project carrying more
/// locks than that reads them in a fixed order and each pass evicts the
/// slots the next pass wants — the memo then costs a copy of each lock's
/// text per package and returns nothing. That shape (five-plus PEP 751
/// locks, or one `.py.lock` per PEP 723 script) is the case to size this
/// against if it ever shows up; sizing it from the caller's path list means
/// a per-run memo handed down rather than a static.
static LOCK_MEMO: ParseMemo<DocumentMut, 4> = ParseMemo::new();

/// `text` parsed as a python lockfile, reusing the run's parse while it is
/// the text that produced it.
fn lock_document(text: &str) -> Result<Arc<DocumentMut>, toml_edit::TomlError> {
    LOCK_MEMO.parse(text.as_bytes(), || text.parse::<DocumentMut>())
}

fn package<'a>(document: &'a DocumentMut, name: &str, version: &str) -> Option<&'a Table> {
    let collection = if document.contains_key("lock-version") {
        "packages"
    } else {
        "package"
    };
    document
        .get(collection)?
        .as_array_of_tables()?
        .iter()
        .find(|table| {
            table
                .get("name")
                .and_then(Item::as_str)
                .is_some_and(|value| canonicalize_pypi_name(value) == name)
                && table.get("version").and_then(Item::as_str) == Some(version)
        })
}

fn source_path(table: &Table) -> Option<&str> {
    table
        .get("archive")
        .or_else(|| table.get("source"))?
        .as_table_like()?
        .get("path")?
        .as_str()
}

fn source_sha(table: &Table) -> Option<String> {
    if let Some(sha) = table
        .get("archive")
        .and_then(Item::as_table_like)
        .and_then(|archive| archive.get("hashes"))
        .and_then(Item::as_table_like)
        .and_then(|hashes| hashes.get("sha256"))
        .and_then(Item::as_str)
    {
        return Some(sha.to_string());
    }
    if let Some(hash) = table
        .get("sdist")
        .and_then(Item::as_inline_table)
        .and_then(|sdist| sdist.get("hash"))
        .and_then(toml_edit::Value::as_str)
        .and_then(|h| h.strip_prefix("sha256:"))
    {
        return Some(hash.to_string());
    }
    table.get("wheels")?.as_array()?.iter().find_map(|wheel| {
        wheel
            .as_inline_table()?
            .get("hash")?
            .as_str()?
            .strip_prefix("sha256:")
            .map(str::to_string)
    })
}

pub(super) async fn contains_target(
    root: &Path,
    paths: &[String],
    name: &str,
    version: &str,
) -> Result<bool, Failure> {
    for path in paths {
        let text = read_file(&root.join(path)).await?;
        let document = lock_document(&text)
            .map_err(|error| ("pypi_lock_parse_failed", format!("{path}: {error}")))?;
        if package(&document, name, version).is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn load_python_locks(
    root: &Path,
    name: &str,
    version: &str,
    uuid: &str,
) -> Result<PythonLocks, Failure> {
    let paths =
        python_lock_paths(root).map_err(|error| ("pypi_lock_read_failed", error.to_string()))?;
    load_listed_locks(root, paths, name, version, uuid, true).await
}

/// Why the uv settings [`project_config_of`] stands for are unknowable:
/// the root sets none, none was found up to the repository root, and one
/// may apply from above it ([`crate::utils::python_script::uv_config_above_repo`]).
fn ancestor_settings_unknown(
    root: &Path,
    (pyproject, uv_toml, ancestor): &(Option<String>, Option<String>, Option<UvConfig>),
) -> Option<String> {
    (ancestor.is_none() && !root_governs_script(pyproject.as_deref(), uv_toml.as_deref()))
        .then(|| crate::utils::python_script::uv_config_above_repo(root, ancestor.as_ref()))
        .flatten()
}

/// The project's pyproject.toml and uv.toml, and the uv settings file
/// above the root that uv applies when the root holds none (#1501), read
/// into `cache` on the first call.
async fn project_config_of<'a>(
    root: &Path,
    cache: &'a mut Option<(Option<String>, Option<String>, Option<UvConfig>)>,
) -> &'a (Option<String>, Option<String>, Option<UvConfig>) {
    if cache.is_none() {
        let pyproject = read_regular_to_string(&root.join("pyproject.toml"))
            .await
            .ok();
        let uv_toml = super::pypi_uv::read_uv_toml(root).await;
        let ancestor = (!root_governs_script(pyproject.as_deref(), uv_toml.as_deref()))
            .then(|| find_ancestor_uv_config(root))
            .flatten();
        *cache = Some((pyproject, uv_toml, ancestor));
    }
    cache.as_ref().expect("filled above")
}

pub(super) async fn requirements_uv_settings(root: &Path) -> Vec<(String, toml_edit::Table)> {
    let mut cache = None;
    // A marker above the checkout is no evidence that uv installs this pip file.
    let (pyproject, uv_toml, ancestor) = project_config_of(root, &mut cache).await;
    root_uv_settings(uv_toml.as_deref(), pyproject.as_deref(), ancestor.as_ref())
        .into_iter()
        .collect()
}

/// [`load_python_locks`] over `paths` only. `uv_pip`: uv installs the
/// PEP 751 locks among them (Pipenv, which reads no uv setting, installs
/// the ones [`wire_pipenv_pylocks`] wires).
async fn load_listed_locks(
    root: &Path,
    paths: Vec<String>,
    name: &str,
    version: &str,
    uuid: &str,
    uv_pip: bool,
) -> Result<PythonLocks, Failure> {
    let directory = format!(".socket/vendor/pypi/{uuid}/");
    let placeholder = format!("{directory}{name}-{version}-py3-none-any.whl");
    let mut files = Vec::new();
    let mut in_sync = true;
    let mut pin = None;
    // The project's pyproject.toml and uv.toml, and the uv settings file
    // above the root when the root holds none, read once on the first
    // script lock for the no-sources check (#564) or PEP 751 lock for the
    // no-binary check (#1603).
    let mut project_config: Option<(Option<String>, Option<String>, Option<UvConfig>)> = None;
    for path in paths.into_iter().filter(|path| path != "uv.lock") {
        let text = read_file(&root.join(&path)).await?;
        let document = lock_document(&text).map_err(|error| {
            (
                "pypi_lock_unsupported",
                format!("{path}: invalid Python lock: {error}"),
            )
        })?;
        if plan_python_lock_rewrite(&document, name, version, ArtifactSource::Path(&placeholder))
            .map_err(|error| ("pypi_lock_unsupported", format!("{path}: {error}")))?
            .is_none()
        {
            continue;
        }
        let Some(package) = package(&document, name, version) else {
            continue;
        };
        if let Some(path) = source_path(package) {
            let path = path.trim_start_matches("./");
            if !path.starts_with(&directory) {
                return Err(("pypi_lock_source_already_exists", format!("{name} already uses {path}; run vendor --revert before changing its source")));
            }
            let sha = source_sha(package)
                .filter(|sha| sha.len() == 64 && sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    (
                        "pypi_lock_missing_hash",
                        format!("{path} has no vendored wheel hash"),
                    )
                })?;
            let candidate = (path.to_string(), sha);
            if pin.as_ref().is_some_and(|pin| pin != &candidate) {
                return Err((
                    "pypi_lock_conflicting_pins",
                    format!("lockfiles disagree on the vendored artifact for {name}"),
                ));
            }
            pin = Some(candidate);
        } else {
            in_sync = false;
        }
        if uv_pip && is_pep751_lock_name(&path) {
            let config = project_config_of(root, &mut project_config).await;
            if let Some(why) = ancestor_settings_unknown(root, config) {
                return Err(("pypi_uv_ancestor_settings", format!("{path}: {why}")));
            }
            let (pyproject, uv_toml, ancestor) = config;
            let settings: Vec<_> =
                root_uv_settings(uv_toml.as_deref(), pyproject.as_deref(), ancestor.as_ref())
                    .into_iter()
                    .collect();
            // The vendored artifact is a wheel, which uv refuses to install
            // under no-binary (#1603).
            if let Some(why) = pylock_no_binary(&document, &text, name, &settings) {
                return Err(("pypi_uv_no_binary", format!("{path}: {why}")));
            }
        }
        let script = if let Some(script_name) = script_of_lock(&path) {
            if document
                .get("package")
                .and_then(Item::as_array_of_tables)
                .is_some_and(|packages| {
                    packages
                        .iter()
                        .filter(|package| {
                            package
                                .get("name")
                                .and_then(Item::as_str)
                                .is_some_and(|value| canonicalize_pypi_name(value) == name)
                        })
                        .count()
                        > 1
                })
            {
                return Err(("pypi_script_multiple_versions", format!("{path} resolves multiple versions of {name}; a script source override cannot select only {version}")));
            }
            let script = read_file(&root.join(script_name)).await?;
            let config = project_config_of(root, &mut project_config).await;
            if let Some(why) = ancestor_settings_unknown(root, config) {
                return Err(("pypi_uv_ancestor_settings", format!("{script_name}: {why}")));
            }
            let (pyproject, uv_toml, ancestor) = config;
            refuse_uv_script_no_sources(
                name,
                &script,
                pyproject.as_deref(),
                uv_toml.as_deref(),
                ancestor.as_ref(),
            )
            .map_err(|detail| ("pypi_uv_no_sources", format!("{script_name}: {detail}")))?;
            // The vendored artifact is a wheel, which uv refuses to
            // install under no-binary (#1603).
            refuse_uv_script_no_binary(
                name,
                &script,
                pyproject.as_deref(),
                uv_toml.as_deref(),
                ancestor.as_ref(),
            )
            .map_err(|detail| ("pypi_uv_no_binary", format!("{script_name}: {detail}")))?;
            let script_wheel = source_path(package).unwrap_or(&placeholder);
            if rewrite_script_metadata(&script, name, version, ArtifactSource::Path(script_wheel))
                .map_err(|error| {
                    (
                        "pypi_script_metadata_invalid",
                        format!("{script_name}: {error}"),
                    )
                })?
                .is_some()
            {
                in_sync = false;
            }
            Some(script)
        } else {
            None
        };
        files.push(LockFile {
            name: path,
            text,
            script,
        });
    }
    if files.is_empty() {
        return Err((
            "pypi_lock_package_missing",
            format!("no supported script lock or PEP 751 lockfile contains {name}@{version}"),
        ));
    }
    Ok(PythonLocks {
        files,
        in_sync,
        pin,
    })
}

/// #1368: the PEP 751 locks `pipenv lock` writes beside `Pipfile.lock`
/// under `[pipenv] use_pylock = true` (a `Pipfile` sits beside them).
/// Pipenv installs from `Pipfile.lock`, but `uv pip install -r
/// pylock.toml` and pip read the pylock, so it is wired with the lock.
/// A pylock Hatch derives from pyproject (locked environments) is Hatch's
/// own, regenerated on its next sync, so it is left out (#479).
async fn pipenv_pylock_paths(root: &Path) -> Vec<String> {
    if !root.join("Pipfile").is_file() {
        return Vec::new();
    }
    let mut hatch_files = std::collections::BTreeMap::new();
    for file in crate::utils::hatch::HATCH_FILES {
        if let Ok(text) = read_regular_to_string(&root.join(file)).await {
            hatch_files.insert(file.to_string(), text);
        }
    }
    python_lock_paths(root)
        .unwrap_or_default()
        .into_iter()
        .filter(|path| crate::utils::python_lock::is_pep751_lock_name(path))
        .filter(|path| !crate::utils::hatch::is_hatch_lock(&hatch_files, path))
        .collect()
}

/// How a Pipenv pylock holds the target `name==version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PipenvPylock {
    /// From the registry, in a regular file the wiring can rewrite.
    Registry,
    /// From a vendored wheel under `.socket/vendor/pypi/<uuid>/`; holds
    /// that uuid.
    Vendored(String),
    /// In a file the wiring can't rewrite in place: a symlink (the writer
    /// would replace the link), or an entry `rewrite_python_lock` refuses.
    Unwirable,
}

/// Each Pipenv pylock ([`pipenv_pylock_paths`]) that holds
/// `name==version`, and how it holds it. A pylock that does not hold it
/// is left out; one that can't be read or parsed is [`Unwirable`].
///
/// [`Unwirable`]: PipenvPylock::Unwirable
pub(super) async fn pipenv_pylocks(
    root: &Path,
    name: &str,
    version: &str,
) -> Vec<(String, PipenvPylock)> {
    let mut found = Vec::new();
    for path in pipenv_pylock_paths(root).await {
        let Ok(text) = read_file(&root.join(&path)).await else {
            found.push((path, PipenvPylock::Unwirable));
            continue;
        };
        let Ok(document) = lock_document(&text) else {
            found.push((path, PipenvPylock::Unwirable));
            continue;
        };
        let Some(package) = package(&document, name, version) else {
            continue;
        };
        let state = if let Some(source) = source_path(package) {
            match source
                .trim_start_matches("./")
                .strip_prefix(".socket/vendor/pypi/")
                .and_then(|rest| rest.split_once('/'))
            {
                Some((uuid, _)) => PipenvPylock::Vendored(uuid.to_string()),
                None => PipenvPylock::Unwirable,
            }
        } else if tokio::fs::symlink_metadata(root.join(&path))
            .await
            .map_or(true, |meta| meta.file_type().is_symlink())
        {
            PipenvPylock::Unwirable
        } else {
            match plan_python_lock_rewrite(
                &document,
                name,
                version,
                ArtifactSource::Path(".socket/vendor/pypi/x/placeholder.whl"),
            ) {
                Ok(Some(_)) => PipenvPylock::Registry,
                _ => PipenvPylock::Unwirable,
            }
        };
        found.push((path, state));
    }
    found
}

/// Wire the registry entries of the Pipenv pylocks `paths` to `wheel`
/// (#1368), recording each rewritten file as a python-lock document so the
/// revert restores it.
pub(super) async fn wire_pipenv_pylocks(
    root: &Path,
    paths: Vec<String>,
    name: &str,
    version: &str,
    uuid: &str,
    wheel: &str,
    sha: &str,
) -> Result<Vec<WiringRecord>, Failure> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let project = load_listed_locks(root, paths, name, version, uuid, false).await?;
    wire_python_locks(&project, root, name, version, wheel, sha).await
}

/// Whether `record` is one the python-lock revert replays: a pylock wired
/// beside a Pipenv lock (#1368) is recorded this way.
pub(super) fn is_lock_record(record: &WiringRecord) -> bool {
    record.kind == KIND
}

/// Whether a wiring record of `kind` is one the python-lock revert owns: a
/// PEP 751 lock document or a script's inline metadata.
pub(super) fn is_python_lock_kind(kind: &str) -> bool {
    kind == KIND || kind == SCRIPT_KIND
}

pub(super) async fn wire_python_locks(
    project: &PythonLocks,
    root: &Path,
    name: &str,
    version: &str,
    wheel: &str,
    sha: &str,
) -> Result<Vec<WiringRecord>, Failure> {
    let mut edits = Vec::new();
    for file in &project.files {
        let Some(mut rewritten) =
            rewrite_python_lock(&file.text, name, version, ArtifactSource::Path(wheel), sha)
                .map_err(|error| ("pypi_lock_unsupported", error))?
        else {
            continue;
        };
        if let Some(script) = &file.script {
            let script_name = script_of_lock(&file.name).expect("script lock name");
            if let Some(script_output) =
                rewrite_script_metadata(script, name, version, ArtifactSource::Path(wheel))
                    .map_err(|error| ("pypi_script_metadata_invalid", error))?
            {
                edits.push((
                    script_name.to_string(),
                    script.clone(),
                    script_output,
                    SCRIPT_KIND,
                ));
            }
            let metadata = super::pypi_uv::wheel_metadata_block(&root.join(wheel))
                .await
                .map_err(|why| ("pypi_lock_parse_failed", format!("wheel metadata: {why}")))?;
            if let Some(metadata) = metadata {
                let metadata = metadata
                    .strip_prefix("[package.metadata]\n")
                    .unwrap_or(&metadata);
                let metadata: DocumentMut = metadata.parse().map_err(|error| {
                    ("pypi_lock_parse_failed", format!("wheel metadata: {error}"))
                })?;
                let mut document: DocumentMut = rewritten.parse().map_err(|error| {
                    ("pypi_lock_parse_failed", format!("rewritten lock: {error}"))
                })?;
                if let Some(packages) = document
                    .get_mut("package")
                    .and_then(Item::as_array_of_tables_mut)
                {
                    for package in packages.iter_mut() {
                        if package.get("name").and_then(Item::as_str) == Some(name)
                            && package.get("version").and_then(Item::as_str) == Some(version)
                        {
                            let mut metadata = metadata.as_table().clone();
                            metadata.set_position(None);
                            package.insert("metadata", Item::Table(metadata));
                        }
                    }
                }
                rewritten = crate::utils::python_lock::preserve_line_endings(
                    &file.text,
                    document.to_string(),
                );
            }
        }
        if rewritten != file.text {
            edits.push((file.name.clone(), file.text.clone(), rewritten, KIND));
        }
    }
    // Every writer here stages a replacement and renames over the path,
    // which would REPLACE a linked lock with a regular file: refuse first.
    let files: Vec<&str> = edits.iter().map(|(file, ..)| file.as_str()).collect();
    refuse_symlinked(root, &files).await?;
    for (file, original, _, _) in &edits {
        if read_file(&root.join(file)).await? != *original {
            return Err((
                "pypi_lock_changed",
                format!("{file} changed during vendoring"),
            ));
        }
    }
    let mut written: Vec<(&String, &String)> = Vec::new();
    for (file, original, new, _) in &edits {
        LOCK_MEMO.invalidate();
        if let Err(error) =
            atomic_write_bytes_preserving_mode(&root.join(file), new.as_bytes()).await
        {
            let mut rollback_errors = Vec::new();
            for (file, original) in written.into_iter().rev() {
                LOCK_MEMO.invalidate();
                if let Err(error) =
                    atomic_write_bytes_preserving_mode(&root.join(file), original.as_bytes()).await
                {
                    rollback_errors.push(format!("{file}: {error}"));
                }
            }
            return Err((
                "pypi_lock_write_failed",
                format!(
                    "cannot write {file}: {error}; rollback errors: {}",
                    rollback_errors.join(", ")
                ),
            ));
        }
        written.push((file, original));
    }
    Ok(edits
        .into_iter()
        .map(|(file, original, new, kind)| {
            record(
                &file,
                kind,
                WiringAction::Rewritten,
                name,
                Some(original),
                new,
            )
        })
        .collect())
}

fn item_text(item: &Item) -> String {
    let mut document = DocumentMut::new();
    document.insert("item", item.clone());
    document.to_string()
}

fn equal_item(left: Option<&Item>, right: Option<&Item>) -> bool {
    left.map(item_text) == right.map(item_text)
}

/// What makes an array element "the same entry" across the three
/// documents: the canonical name plus `version` for a `name`d table (a lock
/// package, a `[manifest] requirements` element), the PEP 508 project name
/// for a requirement string. `None` means only an exact textual match can
/// pair the element.
fn table_identity(table: &dyn TableLike) -> Option<String> {
    let name = table.get("name")?.as_str()?;
    let version = table.get("version").and_then(Item::as_str).unwrap_or("");
    Some(format!("{}\0{version}", canonicalize_pypi_name(name)))
}

fn value_identity(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let text = text.value().trim_start();
            let end = text
                .find(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')))
                .unwrap_or(text.len());
            (end > 0).then(|| canonicalize_pypi_name(&text[..end]))
        }
        Value::InlineTable(table) => table_identity(table),
        _ => None,
    }
}

/// `value` without its own surrounding whitespace and comments, so an
/// element reads the same wherever it sits in a (re)flowed array.
fn bare_value(value: &Value) -> String {
    let mut value = value.clone();
    value.decor_mut().clear();
    value.to_string()
}

fn bare_table(table: &Table) -> String {
    let mut table = table.clone();
    table.decor_mut().clear();
    item_text(&Item::Table(table))
}

/// Pairs every element the vendoring changed (`original[i] != new[i]`)
/// with the one live element that still is that entry: the unique live
/// element textually equal to `new[i]`, else the unique one with its
/// identity. Elements the vendoring left alone are not looked up at all, so
/// the user may add, drop or reorder them freely. `None` (drift) when a
/// changed element is gone, ambiguous, or two of them claim one live slot.
///
/// An identity match that already reads as the original proves nothing on
/// its own: the vendored element may have been edited beyond recognition
/// (renamed) while the user added a sibling equal to the original. So that
/// "already restored" pairing only stands when no other live element is
/// unaccounted for, i.e. neither paired nor one of the recorded elements.
fn pair_changed(
    original: &[String],
    new: &[String],
    new_identity: &[Option<String>],
    live: &[String],
    live_identity: &[Option<String>],
) -> Option<Vec<(usize, usize)>> {
    let mut pairs = Vec::new();
    let mut claimed = BTreeSet::new();
    let mut already_original = false;
    for index in (0..new.len()).filter(|&index| original[index] != new[index]) {
        let unique = |found: Vec<usize>| (found.len() == 1).then(|| found[0]);
        let textual: Vec<usize> = (0..live.len())
            .filter(|&slot| live[slot] == new[index])
            .collect();
        let slot = if textual.is_empty() {
            let identity = new_identity[index].as_ref()?;
            let slot = unique(
                (0..live.len())
                    .filter(|&slot| live_identity[slot].as_ref() == Some(identity))
                    .collect(),
            )?;
            already_original |= live[slot] == original[index];
            slot
        } else {
            unique(textual)?
        };
        if !claimed.insert(slot) {
            return None;
        }
        pairs.push((slot, index));
    }
    let unaccounted = (0..live.len()).any(|slot| {
        !claimed.contains(&slot) && !original.contains(&live[slot]) && !new.contains(&live[slot])
    });
    (!(already_original && unaccounted)).then_some(pairs)
}

fn restore_table(live: &mut dyn TableLike, original: &dyn TableLike, new: &dyn TableLike) -> bool {
    restore_table_keys(live, original, new, &mut Vec::new())
}

/// [`restore_table`], noting in `inserted` each key it put back that the
/// live table no longer had.
fn restore_table_keys(
    live: &mut dyn TableLike,
    original: &dyn TableLike,
    new: &dyn TableLike,
    inserted: &mut Vec<String>,
) -> bool {
    let keys: BTreeSet<String> = original
        .iter()
        .chain(new.iter())
        .map(|(key, _)| key.to_string())
        .collect();
    let mut drifted = false;
    for key in keys {
        let before = original.get(&key);
        let after = new.get(&key);
        if equal_item(before, after) || equal_item(live.get(&key), before) {
            continue;
        }
        if equal_item(live.get(&key), after) {
            if let Some(before) = before {
                // In place, so the live key keeps its comments.
                match live.get_mut(&key) {
                    Some(current) if current.is_value() == before.is_value() => {
                        *current = before.clone();
                    }
                    current => {
                        if current.is_none() {
                            inserted.push(key.clone());
                        }
                        live.insert(&key, before.clone());
                    }
                }
            } else {
                live.remove(&key);
            }
            continue;
        }
        let Some(current) = live.get_mut(&key) else {
            drifted = true;
            continue;
        };
        match (before, after) {
            (Some(before), Some(after)) => drifted |= restore_item(current, before, after),
            (None, Some(after)) if current.is_table_like() && after.is_table_like() => {
                let empty = Item::Table(Table::new());
                drifted |= restore_item(current, &empty, after);
                if current
                    .as_table_like()
                    .is_some_and(|table| table.is_empty())
                {
                    live.remove(&key);
                }
            }
            _ => drifted = true,
        }
    }
    drifted
}

/// [`restore_table`] on a header table, with each table-valued key it put
/// back (vendoring had removed it) returned to its slot in `original`'s
/// key order instead of the end. The copied sub-tables drop the positions
/// they had in the recorded text, which mean nothing among the live
/// table's (#1623), so they print right after the table before them.
fn restore_header_table(live: &mut Table, original: &dyn TableLike, new: &dyn TableLike) -> bool {
    fn unplace(item: &mut Item) {
        let tables: Vec<&mut Table> = match item {
            Item::Table(table) => vec![table],
            Item::ArrayOfTables(array) => array.iter_mut().collect(),
            _ => return,
        };
        for table in tables {
            table.set_position(None);
            table.iter_mut().for_each(|(_, child)| unplace(child));
        }
    }
    let mut inserted = Vec::new();
    let drifted = restore_table_keys(live, original, new, &mut inserted);
    inserted.retain(|key| {
        live.get(key)
            .is_some_and(|item| item.is_table() || item.is_array_of_tables())
    });
    if inserted.is_empty() {
        return drifted;
    }
    for key in &inserted {
        if let Some(item) = live.get_mut(key) {
            unplace(item);
        }
    }
    let mut order: Vec<String> = live
        .iter()
        .map(|(key, _)| key.to_string())
        .filter(|key| !inserted.contains(key))
        .collect();
    let original_keys: Vec<String> = original.iter().map(|(key, _)| key.to_string()).collect();
    for (index, key) in original_keys.iter().enumerate() {
        if !inserted.contains(key) {
            continue;
        }
        let at = original_keys[..index]
            .iter()
            .rev()
            .find_map(|previous| order.iter().position(|known| known == previous))
            .map_or(0, |found| found + 1);
        order.insert(at, key.clone());
    }
    // Re-adding every entry in order keeps each key's own formatting.
    let entries: Vec<_> = order
        .iter()
        .filter_map(|key| live.remove_entry(key))
        .collect();
    for (key, item) in entries {
        live.insert_formatted(&key, item);
    }
    drifted
}

/// Keeps every table under an array-of-tables element printed between
/// that element's header and the next element's. A restored item is a
/// copy from the recorded text, and its standard tables keep their
/// positions there, while toml_edit prints tables in position order. Once
/// the live document numbers its tables differently (another package was
/// vendored, or the user added one), a restored sub-table could print
/// after the next element's header and re-parse as part of that element
/// (#1623). Tables the live text placed already sit in their range.
fn keep_under_owner(table: &mut Table, low: isize, high: isize) {
    let clamp = |position: isize| position.max(low).min(high);
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(child) => {
                if let Some(position) = child.position() {
                    child.set_position(Some(clamp(position)));
                }
                keep_under_owner(child, low, high);
            }
            Item::ArrayOfTables(array) => {
                let mut starts = Vec::with_capacity(array.len());
                let mut last = low;
                for element in array.iter() {
                    last = element
                        .position()
                        .map_or(last, |position| clamp(position).max(last));
                    starts.push(last);
                }
                for (index, element) in array.iter_mut().enumerate() {
                    if element.position().is_some() {
                        element.set_position(Some(starts[index]));
                    }
                    let end = starts.get(index + 1).copied().unwrap_or(high);
                    keep_under_owner(element, starts[index], end);
                }
            }
            _ => {}
        }
    }
}

/// Whether `live` still holds at least one field exactly as the vendoring
/// wrote it. A table paired only by its name (a requirement's identity
/// ignores `specifier`) may be a namesake the user added after removing
/// the vendored row: filling the original fields into that one would
/// rewrite the user's entry and report a clean revert.
fn keeps_a_vendored_field(
    live: &dyn TableLike,
    original: &dyn TableLike,
    new: &dyn TableLike,
) -> bool {
    new.iter().any(|(key, after)| {
        !equal_item(original.get(key), Some(after)) && equal_item(live.get(key), Some(after))
    })
}

/// `original` in place of `live`, keeping the live element's own spacing
/// and comments unless they are still the vendored ones.
fn replace_value(live: &mut Value, original: &Value, new: &Value) {
    let decor = live.decor().clone();
    *live = original.clone();
    if decor != *new.decor() {
        *live.decor_mut() = decor;
    }
}

fn restore_value(live: &mut Value, original: &Value, new: &Value) -> bool {
    if original.to_string() == new.to_string() || live.to_string() == original.to_string() {
        return false;
    }
    if live.to_string() == new.to_string() {
        *live = original.clone();
        return false;
    }
    if let (Some(live), Some(original), Some(new)) = (
        live.as_inline_table_mut(),
        original.as_inline_table(),
        new.as_inline_table(),
    ) {
        return restore_table(live, original, new);
    }
    if let (Some(live), Some(original), Some(new)) =
        (live.as_array_mut(), original.as_array(), new.as_array())
    {
        if original.len() != new.len() {
            return true;
        }
        let original: Vec<&Value> = original.iter().collect();
        let new: Vec<&Value> = new.iter().collect();
        let Some(pairs) = pair_changed(
            &original
                .iter()
                .map(|value| bare_value(value))
                .collect::<Vec<_>>(),
            &new.iter()
                .map(|value| bare_value(value))
                .collect::<Vec<_>>(),
            &new.iter()
                .map(|value| value_identity(value))
                .collect::<Vec<_>>(),
            &live.iter().map(bare_value).collect::<Vec<_>>(),
            &live.iter().map(value_identity).collect::<Vec<_>>(),
        ) else {
            return true;
        };
        let mut drifted = false;
        for (slot, index) in pairs {
            let current = live.get_mut(slot).expect("paired slot is in range");
            if bare_value(current) == bare_value(original[index]) {
                continue;
            }
            if bare_value(current) == bare_value(new[index]) {
                replace_value(current, original[index], new[index]);
            } else if let (Some(live), Some(before), Some(after)) = (
                current.as_inline_table(),
                original[index].as_inline_table(),
                new[index].as_inline_table(),
            ) {
                if !keeps_a_vendored_field(live, before, after) {
                    drifted = true;
                    continue;
                }
                drifted |= restore_value(current, original[index], new[index]);
            } else {
                drifted |= restore_value(current, original[index], new[index]);
            }
        }
        return drifted;
    }
    true
}

fn restore_item(live: &mut Item, original: &Item, new: &Item) -> bool {
    if item_text(original) == item_text(new) || item_text(live) == item_text(original) {
        return false;
    }
    if item_text(live) == item_text(new) {
        *live = original.clone();
        return false;
    }
    if let (Some(live), Some(original), Some(new)) = (
        live.as_table_mut(),
        original.as_table_like(),
        new.as_table_like(),
    ) {
        return restore_header_table(live, original, new);
    }
    if let (Some(live), Some(original), Some(new)) = (
        live.as_table_like_mut(),
        original.as_table_like(),
        new.as_table_like(),
    ) {
        return restore_table(live, original, new);
    }
    if let (Some(live), Some(original), Some(new)) = (
        live.as_array_of_tables_mut(),
        original.as_array_of_tables(),
        new.as_array_of_tables(),
    ) {
        if original.len() != new.len() {
            return true;
        }
        let original: Vec<&Table> = original.iter().collect();
        let new: Vec<&Table> = new.iter().collect();
        let Some(pairs) = pair_changed(
            &original
                .iter()
                .map(|table| bare_table(table))
                .collect::<Vec<_>>(),
            &new.iter()
                .map(|table| bare_table(table))
                .collect::<Vec<_>>(),
            &new.iter()
                .map(|table| table_identity(*table))
                .collect::<Vec<_>>(),
            &live.iter().map(bare_table).collect::<Vec<_>>(),
            &live
                .iter()
                .map(|table| table_identity(table))
                .collect::<Vec<_>>(),
        ) else {
            return true;
        };
        let mut drifted = false;
        for (slot, index) in pairs {
            let current = live.get_mut(slot).expect("paired slot is in range");
            if bare_table(current) == bare_table(original[index]) {
                continue;
            }
            if !keeps_a_vendored_field(current, original[index], new[index]) {
                drifted = true;
                continue;
            }
            drifted |= restore_header_table(current, original[index], new[index]);
        }
        return drifted;
    }
    if let (Some(live), Some(original), Some(new)) =
        (live.as_value_mut(), original.as_value(), new.as_value())
    {
        return restore_value(live, original, new);
    }
    true
}

pub(crate) fn restore_document(
    live: &str,
    original: &str,
    new: &str,
) -> Result<(String, bool), String> {
    if live == new || live == original {
        return Ok((original.to_string(), false));
    }
    let current_text = live.to_string();
    let mut live: DocumentMut = live
        .parse()
        .map_err(|error| format!("invalid live TOML: {error}"))?;
    let original: DocumentMut = original
        .parse()
        .map_err(|error| format!("invalid original TOML: {error}"))?;
    let new: DocumentMut = new
        .parse()
        .map_err(|error| format!("invalid vendored TOML: {error}"))?;
    let drifted = restore_item(live.as_item_mut(), original.as_item(), new.as_item());
    if !drifted {
        keep_under_owner(live.as_table_mut(), isize::MIN, isize::MAX);
    }
    Ok((
        if drifted {
            current_text
        } else {
            crate::utils::python_lock::preserve_line_endings(&current_text, live.to_string())
        },
        drifted,
    ))
}

/// [`read_file`], with a file that does not exist read as `None`. Judged by
/// the same overlay-aware read, so a file an open `GroupCommit` removed is
/// missing too.
async fn read_existing(path: &Path) -> Result<Option<String>, Failure> {
    match read_regular_to_string(path).await {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(read_failure(path, error)),
    }
}

/// Why writing `after` over `before` — a Python project or lock file, as
/// TOML — is more than a revert of the vendored package `canon` does, or
/// `None` when the two differ only in that package's own entries.
///
/// The ledger is committed, and a revert writes what its records hold: a
/// whole pre-vendor document, or a fragment spliced over the one vendoring
/// wrote. Checked against the file as it stands, right before the write,
/// that restore may only touch what a vendoring of `canon` writes — its
/// lock units, the requirement and dependency entries that name it, its
/// `sources` / `files` / `hashes` key, the Hatch direct-reference
/// permission, and the tables those leave empty ([`drop_package`]).
/// Anything else (another package's source or hashes, a build backend, a
/// script entry point) is not the ledger's to change, and a file that does
/// not parse cannot be judged: the caller fails the revert and writes
/// nothing.
pub(super) fn confinement_refusal(before: &str, after: &str, canon: &str) -> Option<String> {
    if before == after {
        return None;
    }
    let apart = |text: &str| -> Result<serde_json::Value, String> {
        let document = TOML_MEMO
            .parse(text.as_bytes(), || {
                crate::formats::text::strip_bom(text)
                    .parse::<DocumentMut>()
                    .map(|document| toml_json(document.as_item()))
            })
            .map_err(|error| error.to_string())?;
        let mut value = (*document).clone();
        drop_package(&mut value, "", canon);
        Ok(value)
    };
    match (apart(before), apart(after)) {
        (Ok(before), Ok(after)) if before == after => None,
        (Ok(_), Ok(_)) => Some(format!(
            "the ledger record for it would change entries other than {canon}'s own, which is \
             not an edit socket-patch makes"
        )),
        (Err(error), _) | (_, Err(error)) => Some(format!(
            "what the ledger record for it would change cannot be checked: the file, or the \
             text recorded for it, is not valid TOML ({})",
            error.trim()
        )),
    }
}

/// [`confinement_refusal`] for a PEP 723 script: the code around the
/// inline-metadata block stays byte for byte, and the block is held to the
/// same rule as any other document.
pub(super) fn script_confinement_refusal(before: &str, after: &str, canon: &str) -> Option<String> {
    if before == after {
        return None;
    }
    let (Ok((span_before, block_before)), Ok((span_after, block_after))) =
        (script_metadata(before), script_metadata(after))
    else {
        return Some(
            "the ledger record for it would change a script that has no PEP 723 block".into(),
        );
    };
    if before[..span_before.start] != after[..span_after.start]
        || before[span_before.end..] != after[span_after.end..]
    {
        return Some(
            "the ledger record for it would change the script outside its PEP 723 block".into(),
        );
    }
    confinement_refusal(&block_before, &block_after, canon)
}

/// The run's parses for [`confinement_refusal`]: one revert's "after" is
/// the next package's "before".
static TOML_MEMO: ParseMemo<serde_json::Value, 4> = ParseMemo::new();

/// A TOML item as plain data, for comparing two documents whatever their
/// layout, comments or key order.
fn toml_json(item: &Item) -> serde_json::Value {
    use serde_json::Value as Json;
    fn plain(value: &Value) -> Json {
        match value {
            Value::String(s) => Json::String(s.value().clone()),
            Value::Integer(i) => Json::from(*i.value()),
            Value::Float(f) => Json::String(f.value().to_string()),
            Value::Boolean(b) => Json::Bool(*b.value()),
            Value::Datetime(d) => Json::String(d.value().to_string()),
            Value::Array(items) => Json::Array(items.iter().map(plain).collect()),
            Value::InlineTable(table) => Json::Object(
                table
                    .iter()
                    .map(|(key, item)| (key.to_string(), plain(item)))
                    .collect(),
            ),
        }
    }
    match item {
        Item::None => Json::Null,
        Item::Value(v) => plain(v),
        Item::Table(table) => Json::Object(
            table
                .iter()
                .map(|(key, item)| (key.to_string(), toml_json(item)))
                .collect(),
        ),
        Item::ArrayOfTables(tables) => Json::Array(
            tables
                .iter()
                .map(|table| {
                    Json::Object(
                        table
                            .iter()
                            .map(|(key, item)| (key.to_string(), toml_json(item)))
                            .collect(),
                    )
                })
                .collect(),
        ),
    }
}

/// Take everything a vendoring of `canon` writes out of `value`, the value
/// of the key `parent`: array elements that name the package (a
/// requirement string, a `{ name = … }` entry, a lock unit), its key in a
/// `sources` table or in a lock's `files` / `hashes` table (Poetry's and
/// PDM's older formats, the latter keyed `<name> <version>`, or
/// `<name>[<extras>] <version>` for a unit with extras), the Hatch
/// direct-reference permission, and then every table and array left
/// empty.
fn drop_package(value: &mut serde_json::Value, parent: &str, canon: &str) {
    use serde_json::Value as Json;
    let names = |name: &str| canonicalize_pypi_name(name) == canon;
    match value {
        Json::Object(map) => {
            let own = |key: &str| match parent {
                "sources" => names(key.split_whitespace().next().unwrap_or_default()),
                "files" | "hashes" => names(crate::utils::pdm_lock::files_key_package(key)),
                _ => false,
            };
            map.retain(|key, _| key != "allow-direct-references" && !own(key));
            for (key, child) in map.iter_mut() {
                drop_package(child, key, canon);
            }
            map.retain(|_, child| match child {
                Json::Object(map) => !map.is_empty(),
                Json::Array(items) => !items.is_empty(),
                _ => true,
            });
        }
        Json::Array(items) => {
            items.retain(|item| match item {
                Json::String(spec) => !names(crate::vendor::common::pep508_name(spec)),
                Json::Object(entry) => !entry.get("name").and_then(Json::as_str).is_some_and(names),
                _ => true,
            });
            for item in items.iter_mut() {
                drop_package(item, parent, canon);
            }
        }
        _ => {}
    }
}

/// The PEP 503 name of the package `entry` vendors.
pub(super) fn entry_package(entry: &VendorEntry) -> Option<String> {
    let purl = crate::utils::purl::strip_purl_qualifiers(&entry.base_purl);
    crate::utils::purl::parse_pypi_purl(purl).map(|(name, _)| canonicalize_pypi_name(&name))
}

/// The failure of a revert whose restore of `file` is not confined to the
/// entry's package ([`confinement_refusal`]).
pub(super) fn unconfined(entry: &VendorEntry, file: &str, why: &str) -> RevertOutcome {
    RevertOutcome::failed(format!(
        "refusing to revert {}: for {file}, {why}. Nothing was changed for this package; \
         restore {} (or {file}, if that is the damaged one) from version control, or undo the \
         vendoring by hand",
        super::state::terminal_safe(&entry.base_purl),
        super::state::VENDOR_STATE_REL,
    ))
}

/// The pair a wired file belongs to: a `.py.lock` goes with its script, and
/// every other file (a script, a PEP 751 lock) names its own pair.
fn pair_of(file: &str) -> &str {
    script_of_lock(file).unwrap_or(file)
}

pub(super) fn allowed_file(file: &str, kind: &str) -> bool {
    Path::new(file).file_name().and_then(|name| name.to_str()) == Some(file)
        && ((kind == KIND && is_python_lock_name(file) && file != "uv.lock")
            || (kind == SCRIPT_KIND && file.ends_with(".py")))
}

/// Whether `restored` still points at this patch's vendored artifact
/// directory although `original` did not. The merge keeps elements it did
/// not record (a user's added sibling), and one of those may be a copy of
/// the vendored requirement: reporting the revert complete would delete a
/// wheel that line still installs from. `needle` is
/// [`artifact_needle_rel`]'s path, matched in every spelling; its case rule is
/// the caller's (a keep folds case, a refusal folds it only where the disk
/// does).
pub(super) fn still_references_artifact(
    restored: &str,
    original: &str,
    needle: &crate::utils::path_spelling::PathNeedle,
) -> bool {
    needle.found_in(restored) && !needle.found_in(original)
}

/// The uuid-dir path [`still_references_artifact`] looks for (the
/// `{root:uri}/` / `file:///<abs>/` prefix a pyproject spells varies, so
/// it starts below `.socket/`).
pub(super) fn artifact_needle_rel(uuid: &str) -> String {
    format!("vendor/pypi/{uuid}")
}

/// Whether `name` (PEP 503) left the live lock `text` altogether: no unit
/// of that name, and no unit lists it among its `dependencies` (#1287).
/// For a script lock, `script` is the live script, which must not declare
/// it either. That is a dependency the user dropped (`uv remove --script`
/// of the parent of a transitive package), not a hand edit of its unit.
fn package_vanished(text: &str, name: &str, script: Option<&str>) -> bool {
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    let (collection, _) = crate::utils::python_lock::lock_package_collection(&doc);
    let names = |item: Option<&Item>| -> bool {
        item.and_then(Item::as_array).is_some_and(|deps| {
            deps.iter().any(|dep| {
                dep.as_inline_table()
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|n| canonicalize_pypi_name(n) == name)
            })
        })
    };
    let in_lock = doc
        .get(collection)
        .and_then(Item::as_array_of_tables)
        .is_some_and(|packages| {
            packages.iter().any(|unit| {
                unit.get("name")
                    .and_then(Item::as_str)
                    .is_some_and(|n| canonicalize_pypi_name(n) == name)
                    || names(unit.get("dependencies"))
            })
        });
    let declared = script.is_some_and(|script| {
        script_metadata(script).ok().is_some_and(|(_, metadata)| {
            metadata.parse::<DocumentMut>().ok().is_some_and(|doc| {
                doc.get("dependencies")
                    .and_then(Item::as_array)
                    .is_some_and(|deps| {
                        deps.iter().filter_map(Value::as_str).any(|spec| {
                            canonicalize_pypi_name(crate::vendor::common::pep508_name(spec)) == name
                        })
                    })
            })
        })
    });
    !in_lock && !declared
}

/// `text` with every lock unit named `name` (PEP 503) dropped: the vendored
/// unit of a dependency that has since left the lock, which the document
/// restore then no longer tries to pair (#1287).
fn without_package(text: &str, name: &str) -> Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|error| format!("invalid recorded TOML: {error}"))?;
    let (collection, _) = crate::utils::python_lock::lock_package_collection(&doc);
    if let Some(packages) = doc
        .get_mut(collection)
        .and_then(Item::as_array_of_tables_mut)
    {
        packages.retain(|unit| {
            unit.get("name")
                .and_then(Item::as_str)
                .is_none_or(|n| canonicalize_pypi_name(n) != name)
        });
    }
    Ok(doc.to_string())
}

/// The recorded pre-vendor script lock `original` with every `[manifest]`
/// requirement entry for `name` (PEP 503) re-spelled to the specifier the
/// live `script`'s PEP 723 block declares now ([`respell_lock_specifier`],
/// the rule the uv.lock lane uses for pyproject.toml, #840). Entries whose
/// declaration still agrees, and every other entry, come back unchanged,
/// so an untouched script still reverts byte for byte. `Err` when the
/// declaration changed but uv's spelling of it isn't derivable.
fn respell_script_lock(
    original: &str,
    rel: &str,
    script: &str,
    vendored_script: Option<&str>,
    name: &str,
    restore: &mut UvRestoreSpec<'_>,
) -> Result<String, String> {
    // A script whose declarations are the ones it had right after
    // vendoring still matches the recorded lock: nothing to re-derive, and
    // an ambiguous declaration match below must not turn that into drift.
    let declarations = script_declarations(script);
    if declarations.is_some() && vendored_script.map(script_declarations) == Some(declarations) {
        return Ok(original.to_string());
    }
    let (Ok((_, metadata)), Ok(mut doc)) =
        (script_metadata(script), original.parse::<DocumentMut>())
    else {
        return Ok(original.to_string());
    };
    let mut changed = false;
    if let Some(manifest) = doc.get_mut("manifest").and_then(Item::as_table_like_mut) {
        for (key, item) in manifest.iter_mut() {
            let key = key.get().to_string();
            if !matches!(
                key.as_str(),
                "requirements" | "constraints" | "build-constraints" | "overrides"
            ) {
                continue;
            }
            let Some(array) = item.as_array_mut() else {
                continue;
            };
            for value in array.iter_mut() {
                let Some(entry) = value.as_inline_table_mut() else {
                    continue;
                };
                if entry
                    .get("name")
                    .and_then(Value::as_str)
                    .is_none_or(|n| canonicalize_pypi_name(n) != name)
                {
                    continue;
                }
                let field = |k: &str| entry.get(k).and_then(Value::as_str).map(str::to_string);
                let (specifier, marker) = (field("specifier"), field("marker"));
                let Some(spec) = respell_lock_specifier(
                    &metadata,
                    rel,
                    LockRequirementArray::Manifest(&key),
                    name,
                    specifier.as_deref(),
                    marker.as_deref(),
                    restore,
                )?
                else {
                    continue;
                };
                match (spec, entry.get_mut("specifier")) {
                    (Some(spec), Some(value)) => {
                        let decor = value.decor().clone();
                        *value = Value::from(spec);
                        *value.decor_mut() = decor;
                    }
                    (Some(spec), None) => {
                        // Appended last, where uv writes it, taking over
                        // the padding before the closing brace.
                        let mut value = Value::from(spec);
                        if let Some((_, last)) = entry.iter_mut().last() {
                            if let Some(suffix) = last.decor().suffix().cloned() {
                                last.decor_mut().set_suffix("");
                                value.decor_mut().set_suffix(suffix);
                            }
                        }
                        entry.insert("specifier", value);
                    }
                    (None, _) => {
                        // The padding before the closing brace moves to
                        // the entry's new last value.
                        let was_last = entry.iter().last().is_some_and(|(k, _)| k == "specifier");
                        let removed = entry.remove("specifier");
                        let suffix = removed.and_then(|v| v.decor().suffix().cloned());
                        if let (true, Some(suffix), Some((_, last))) =
                            (was_last, suffix, entry.iter_mut().last())
                        {
                            last.decor_mut().set_suffix(suffix);
                        }
                    }
                }
                changed = true;
            }
        }
    }
    Ok(if changed {
        crate::utils::python_lock::preserve_line_endings(original, doc.to_string())
    } else {
        original.to_string()
    })
}

/// The script text vendoring wrote for the script `lock` pairs with (its
/// `python_script_metadata` record's `new`).
fn vendored_script<'e>(entry: &'e VendorEntry, lock: &str) -> Option<&'e str> {
    let script = script_of_lock(lock)?;
    entry
        .wiring
        .iter()
        .find(|record| record.kind == SCRIPT_KIND && record.file == script)?
        .new
        .as_ref()?
        .as_str()
}

/// Every requirement a script's PEP 723 block declares that its lock's
/// `[manifest]` mirrors (`dependencies` and the `[tool.uv]` constraint,
/// build-constraint and override lists), keyed by list; `None` when the
/// block doesn't parse.
fn script_declarations(script: &str) -> Option<Vec<(&'static str, String)>> {
    let (_, metadata) = script_metadata(script).ok()?;
    let doc = metadata.parse::<DocumentMut>().ok()?;
    let uv = doc
        .get("tool")
        .and_then(|tool| tool.get("uv"))
        .and_then(Item::as_table_like);
    let mut out = Vec::new();
    for (key, item) in [
        ("dependencies", doc.get("dependencies")),
        (
            "constraint-dependencies",
            uv.and_then(|uv| uv.get("constraint-dependencies")),
        ),
        (
            "build-constraint-dependencies",
            uv.and_then(|uv| uv.get("build-constraint-dependencies")),
        ),
        (
            "override-dependencies",
            uv.and_then(|uv| uv.get("override-dependencies")),
        ),
    ] {
        out.extend(
            item.and_then(Item::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|spec| (key, spec.to_string())),
        );
    }
    Some(out)
}

/// Check the release the particular script lock restores, even for
/// an older entry whose base purl describes a different patch version.
/// If more than one release was present we cannot pick one by name.
fn script_registry_version(original: &str, name: &str) -> Option<String> {
    let doc = lock_document(original).ok()?;
    let mut versions = doc
        .get("package")?
        .as_array_of_tables()?
        .iter()
        .filter(|unit| {
            unit.get("name")
                .and_then(Item::as_str)
                .is_some_and(|n| canonicalize_pypi_name(n) == name)
        })
        .filter_map(|unit| unit.get("version")?.as_str());
    let version = versions.next()?;
    versions.all(|v| v == version).then(|| version.to_string())
}

pub(super) async fn revert_python_locks(
    entry: &VendorEntry,
    root: &Path,
    dry_run: bool,
) -> RevertOutcome {
    let mut warnings = Vec::new();
    let mut edits = Vec::new();
    // REMOVED, not drift (#1214, the script-lock twin of #1140): `uv remove
    // --script` drops the dependency together with every fragment that
    // routed through the wheel. When no file of a record's pair (a script
    // and its `.py.lock`, or one PEP 751 lock) names this entry's uuid any
    // more, a record whose written text carried it has nothing left to
    // restore; it warns `vendor_lock_entry_removed` so the revert converges.
    // Decided per pair (#1285): one entry can wire several scripts, and a
    // script that still routes through the wheel must not turn another
    // script's removal into drift. A wired file that no longer exists has
    // nothing to restore either (#890): it warns `vendor_lockfile_missing`
    // instead of failing every other pair's unwind on the read. Every wired
    // file is read once, before any record is reverted, so only the user's
    // own edits count and the records below judge the same text.
    let uuid_lower = entry.uuid.to_ascii_lowercase();
    let mut live_texts = std::collections::BTreeMap::new();
    for file in entry
        .wiring
        .iter()
        .filter(|record| allowed_file(&record.file, &record.kind))
        .map(|record| record.file.as_str())
    {
        if live_texts.contains_key(file) {
            continue;
        }
        match read_existing(&root.join(file)).await {
            Ok(live) => {
                live_texts.insert(file, live);
            }
            Err((_, error)) => return RevertOutcome::failed(error),
        }
    }
    let referenced: BTreeSet<&str> = live_texts
        .iter()
        .filter(|(_, live)| {
            live.as_ref()
                .is_some_and(|live| live.to_ascii_lowercase().contains(&uuid_lower))
        })
        .map(|(file, _)| pair_of(file))
        .collect();
    let mut missing_warned = BTreeSet::new();
    // The vendored package's PEP 503 name, and each script lock's live
    // script (read once, before any record is reverted).
    let package = crate::utils::purl::parse_pypi_purl(&entry.base_purl);
    let package_name = package
        .as_ref()
        .map(|(name, _)| canonicalize_pypi_name(name));
    let version = package.as_ref().map_or("", |(_, version)| version.as_ref());
    let mut relock_warnings = Vec::new();
    let mut script_texts = std::collections::BTreeMap::new();
    for record in entry.wiring.iter().filter(|r| r.kind == KIND) {
        if let Some(script) = script_of_lock(&record.file) {
            let text = match live_texts.get(script) {
                Some(live) => live.clone(),
                None => read_file(&root.join(script)).await.ok(),
            };
            if let Some(text) = text {
                script_texts.insert(record.file.as_str(), text);
            }
        }
    }
    for record in entry.wiring.iter().rev() {
        if !allowed_file(&record.file, &record.kind) {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "unexpected Python wiring file or kind: {} ({})",
                    record.file, record.kind
                ),
            ));
            continue;
        }
        let (Some(original), Some(new)) = (
            record.original.as_ref().and_then(serde_json::Value::as_str),
            record.new.as_ref().and_then(serde_json::Value::as_str),
        ) else {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!("{} has no recorded original", record.file),
            ));
            continue;
        };
        let Some(Some(live)) = live_texts.get(record.file.as_str()) else {
            if missing_warned.insert(record.file.as_str()) {
                warnings.push(VendorWarning::new(
                    "vendor_lockfile_missing",
                    format!(
                        "{} no longer exists, so it has no wiring left to restore",
                        record.file
                    ),
                ));
            }
            continue;
        };
        if !referenced.contains(pair_of(&record.file))
            && new.to_ascii_lowercase().contains(&uuid_lower)
        {
            warnings.push(VendorWarning::new(
                super::LOCK_ENTRY_REMOVED_CODE,
                format!(
                    "{} no longer references .socket/vendor/pypi/{} (the dependency was \
                     removed); nothing to restore",
                    record.file, entry.uuid
                ),
            ));
            continue;
        }
        let live = live.clone();
        // #1287: the vendored package's own unit is gone from the lock along
        // with every dependent (`uv remove` of the parent of a transitive
        // package), while the overrides it was wired through survive. That
        // unit has nothing left to restore: drop it from both recorded
        // documents so the rest of the record reverts normally.
        let (original_owned, new_owned);
        let (original, new) = if record.kind == KIND
            && package_name.as_deref().is_some_and(|name| {
                package_vanished(
                    &live,
                    name,
                    script_texts.get(record.file.as_str()).map(String::as_str),
                )
            }) {
            let name = package_name.as_deref().unwrap_or_default();
            match (without_package(original, name), without_package(new, name)) {
                (Ok(o), Ok(n)) => {
                    warnings.push(VendorWarning::new(
                        super::LOCK_ENTRY_REMOVED_CODE,
                        format!(
                            "{}: the {name} unit no longer exists and nothing depends on it \
                             (the dependency was removed); its other wiring is restored",
                            record.file
                        ),
                    ));
                    original_owned = o;
                    new_owned = n;
                    (original_owned.as_str(), new_owned.as_str())
                }
                (Err(error), _) | (_, Err(error)) => return RevertOutcome::failed(error),
            }
        } else {
            (original, new)
        };
        // #869: a path source records no specifier, so a requirement the
        // user changed in the PEP 723 block while vendored left the script
        // lock byte-identical: restore the specifier the script declares
        // NOW, never the recorded one blindly (the script-lock twin of
        // #840).
        let respelled;
        let mut relock_warning = None;
        let original = match (
            record.kind == KIND,
            script_texts.get(record.file.as_str()),
            package_name.as_deref(),
        ) {
            (true, Some(script), Some(name)) => {
                let recorded = script_registry_version(original, name);
                let mut restore = UvRestoreSpec::new(recorded.as_deref().unwrap_or(version));
                match respell_script_lock(
                    original,
                    pair_of(&record.file),
                    script,
                    vendored_script(entry, &record.file),
                    name,
                    &mut restore,
                ) {
                    Ok(text) => {
                        relock_warning = restore.warning;
                        respelled = text;
                        respelled.as_str()
                    }
                    Err(reason) => {
                        warnings.push(VendorWarning::new(
                            "vendor_lock_entry_drifted",
                            format!(
                                "{} entry for {name} can't be restored to match its script \
                             ({reason}); left untouched",
                                record.file
                            ),
                        ));
                        continue;
                    }
                }
            }
            _ => original,
        };
        let restored = if record.kind == SCRIPT_KIND {
            (|| {
                if live == new || live == original {
                    return Ok((original.to_string(), false));
                }
                let (_, live_metadata) = script_metadata(&live)?;
                let (_, original_metadata) = script_metadata(original)?;
                let (_, new_metadata) = script_metadata(new)?;
                let (restored, drifted) =
                    restore_document(&live_metadata, &original_metadata, &new_metadata)?;
                Ok((replace_script_metadata(&live, &restored)?, drifted))
            })()
        } else {
            restore_document(&live, original, new)
        };
        let (restored, drifted) = match restored {
            Ok(result) => result,
            Err(error) => return RevertOutcome::failed(error),
        };
        if drifted {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "{} changed since vendoring; conflicting fields were preserved",
                    record.file
                ),
            ));
        } else if still_references_artifact(
            &restored,
            original,
            &crate::utils::path_spelling::PathNeedle::keep(&artifact_needle_rel(&entry.uuid)),
        ) {
            warnings.push(VendorWarning::new(
                "vendor_lock_entry_drifted",
                format!(
                    "{} still references the vendored artifact after restoring the recorded entries",
                    record.file
                ),
            ));
        }
        if restored != live {
            if let Some(detail) = relock_warning {
                relock_warnings.push(VendorWarning::new(UV_REQUIREMENT_CHANGED, detail));
            }
            edits.push((record.file.clone(), live, restored));
        }
    }
    let drift_kept = warnings
        .iter()
        .any(|w| w.code == "vendor_lock_entry_drifted");
    if !drift_kept {
        // Before anything is written (and on a dry run, so the preview says
        // what the wet run would): the restore may only touch the vendored
        // package's own entries, and only the PEP 723 block of a script.
        for (file, live, restored) in &edits {
            let refusal = match package_name.as_deref() {
                None => Some("the ledger entry names no PyPI release".to_string()),
                Some(name) if file.ends_with(".py") => {
                    script_confinement_refusal(live, restored, name)
                }
                Some(name) => confinement_refusal(live, restored, name),
            };
            if let Some(why) = refusal {
                return unconfined(entry, file, &why);
            }
        }
        warnings.extend(relock_warnings);
    }
    if !dry_run && !drift_kept {
        // A refused write fails the revert outright: the artifact and the
        // ledger entry stay so the restore can be retried once the link is
        // a regular file again.
        let files: Vec<&str> = edits.iter().map(|(file, ..)| file.as_str()).collect();
        if let Err((_, detail)) = refuse_symlinked(root, &files).await {
            return RevertOutcome::failed(detail);
        }
        for (file, original, _) in &edits {
            match read_file(&root.join(file)).await {
                Ok(live) if live == *original => {}
                Ok(_) => return RevertOutcome::failed(format!("{file} changed during revert")),
                Err((_, error)) => return RevertOutcome::failed(error),
            }
        }
        let mut written: Vec<(&String, &String)> = Vec::new();
        for (file, original, restored) in &edits {
            LOCK_MEMO.invalidate();
            if let Err(error) =
                atomic_write_bytes_preserving_mode(&root.join(file), restored.as_bytes()).await
            {
                let mut rollback_errors = Vec::new();
                for (file, original) in written.into_iter().rev() {
                    LOCK_MEMO.invalidate();
                    if let Err(error) =
                        atomic_write_bytes_preserving_mode(&root.join(file), original.as_bytes())
                            .await
                    {
                        rollback_errors.push(format!("{file}: {error}"));
                    }
                }
                return RevertOutcome::failed(format!(
                    "cannot restore {file}: {error}; rollback errors: {}",
                    rollback_errors.join(", ")
                ));
            }
            written.push((file, original));
        }
    }
    RevertOutcome {
        success: true,
        warnings,
        error: None,
        kept_artifact: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::path_spelling::PathNeedle;

    const LOCK: &str = "# original\nlock-version = \"1.0\"\n\n[[packages]]\nname = \"one\"\nversion = \"1\"\nwheels = [{url = \"https://example.test/one.whl\", hashes = {sha256 = \"one\"}}]\n\n[[packages]]\nname = \"two\"\nversion = \"2\"\nwheels = [{url = \"https://example.test/two.whl\", hashes = {sha256 = \"two\"}}]\n";

    #[tokio::test]
    async fn script_wheel_metadata_stays_with_its_package() {
        let temp = tempfile::tempdir().unwrap();
        let lock = "version = 1\n[[package]]\nname = \"one\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\n[[package]]\nname = \"two\"\nversion = \"2\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        let script = "# /// script\n# dependencies = [\"two==2\"]\n# ///\n";
        tokio::fs::write(temp.path().join("job.py.lock"), lock)
            .await
            .unwrap();
        tokio::fs::write(temp.path().join("job.py"), script)
            .await
            .unwrap();
        let bytes = super::super::common::write_zip_entries(&[(
            "two-2.dist-info/METADATA".to_string(),
            b"Metadata-Version: 2.1\nName: two\nVersion: 2\nRequires-Dist: one>=1\n".to_vec(),
            0o644,
        )])
        .unwrap();
        tokio::fs::write(temp.path().join("two-2-py3-none-any.whl"), bytes)
            .await
            .unwrap();
        let project = load_python_locks(
            temp.path(),
            "two",
            "2",
            "11111111-1111-4111-8111-111111111111",
        )
        .await
        .unwrap();
        wire_python_locks(
            &project,
            temp.path(),
            "two",
            "2",
            "two-2-py3-none-any.whl",
            &"a".repeat(64),
        )
        .await
        .unwrap();
        let output = tokio::fs::read_to_string(temp.path().join("job.py.lock"))
            .await
            .unwrap();
        let document: DocumentMut = output.parse().unwrap();
        let packages = document["package"].as_array_of_tables().unwrap();
        assert!(packages.get(0).unwrap().get("metadata").is_none());
        assert_eq!(
            packages.get(1).unwrap()["metadata"]["requires-dist"][0]["name"].as_str(),
            Some("one")
        );
        assert_eq!(
            packages.get(1).unwrap()["metadata"]["requires-dist"][0]["specifier"].as_str(),
            Some(">=1")
        );
    }

    /// #564: a script lock whose script (or, without its own setting, the
    /// project's uv.toml or pyproject `[tool.uv]`) sets `no-sources = true`
    /// is refused before anything is written, since uv would ignore the
    /// vendored `[tool.uv.sources]` entry.
    #[tokio::test]
    async fn script_no_sources_refuses_before_writing() {
        let lock = "version = 1\n[[package]]\nname = \"two\"\nversion = \"2\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        let plain = "# /// script\n# dependencies = [\"two==2\"]\n# ///\n";
        let no_sources =
            "# /// script\n# dependencies = [\"two==2\"]\n#\n# [tool.uv]\n# no-sources = true\n# ///\n";
        let pyproject_no_sources =
            "[project]\nname = \"p\"\nversion = \"0\"\n[tool.uv]\nno-sources = true\n";
        for (script, file, config) in [
            (no_sources, None, ""),
            (plain, Some("uv.toml"), "no-sources = true\n"),
            (plain, Some("pyproject.toml"), pyproject_no_sources),
            (plain, Some("uv.toml"), "no-sources-package = [\"Two\"]\n"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            tokio::fs::write(temp.path().join("job.py.lock"), lock)
                .await
                .unwrap();
            tokio::fs::write(temp.path().join("job.py"), script)
                .await
                .unwrap();
            if let Some(file) = file {
                tokio::fs::write(temp.path().join(file), config)
                    .await
                    .unwrap();
            }
            let Err(error) = load_python_locks(
                temp.path(),
                "two",
                "2",
                "11111111-1111-4111-8111-111111111111",
            )
            .await
            else {
                panic!("{script:?} with {file:?} must refuse");
            };
            assert_eq!(error.0, "pypi_uv_no_sources", "{}", error.1);
            assert_eq!(
                tokio::fs::read_to_string(temp.path().join("job.py"))
                    .await
                    .unwrap(),
                script
            );
        }
    }

    /// #1603: uv refuses to install the vendored wheel for a script whose
    /// settings (its own, the project's, or a parent's) forbid wheels for the
    /// package, so the scan refuses before writing.
    #[tokio::test]
    async fn script_no_binary_refuses_before_writing() {
        let lock = "version = 1\n[[package]]\nname = \"two\"\nversion = \"2\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        let plain = "# /// script\n# dependencies = [\"two==2\"]\n# ///\n";
        let no_binary =
            "# /// script\n# dependencies = [\"two==2\"]\n#\n# [tool.uv]\n# no-binary-package = [\"Two\"]\n# ///\n";
        for (script, dir, file, config) in [
            (no_binary, "", None, ""),
            (plain, "", Some("uv.toml"), "no-binary = true\n"),
            (
                plain,
                "",
                Some("pyproject.toml"),
                "[project]\nname = \"p\"\nversion = \"0\"\n[tool.uv]\nno-binary = true\n",
            ),
            (
                plain,
                "scripts",
                Some("uv.toml"),
                "no-binary-package = [\"two\"]\n",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join(dir);
            tokio::fs::create_dir_all(&root).await.unwrap();
            tokio::fs::write(root.join("job.py.lock"), lock)
                .await
                .unwrap();
            tokio::fs::write(root.join("job.py"), script).await.unwrap();
            if let Some(file) = file {
                tokio::fs::write(temp.path().join(file), config)
                    .await
                    .unwrap();
            }
            let Err(error) =
                load_python_locks(&root, "two", "2", "11111111-1111-4111-8111-111111111111").await
            else {
                panic!("{script:?} with {file:?} in {dir:?} must refuse");
            };
            assert_eq!(error.0, "pypi_uv_no_binary", "{}", error.1);
            assert_eq!(
                tokio::fs::read_to_string(root.join("job.py"))
                    .await
                    .unwrap(),
                script
            );
        }
    }

    #[tokio::test]
    async fn pnpm_pylock_refuses_local_wheels_before_vendoring() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let lock = format!("lock-version = '1.0'\ncreated-by='pnpm'\n[[packages]]\nname='two'\nversion='2'\n\
            [[packages.wheels]]\nname='two-2-py3-none-any.whl'\nurl='https://files.pythonhosted.org/two-2-py3-none-any.whl'\n\
            [packages.wheels.hashes]\nsha256='{}'\n[tool.pnpm]\nrequirements=['two==2']\n", "a".repeat(64));
        std::fs::write(root.join("pylock.toml"), &lock).unwrap();
        std::fs::write(root.join("requirements.txt"), "two==2\n").unwrap();
        let Err((_, detail)) =
            load_python_locks(root, "two", "2", "11111111-1111-4111-8111-111111111111").await
        else {
            panic!("pnpm cannot install a wheel path");
        };
        assert!(detail.contains("--mode hosted"), "{detail}");
        assert_eq!(
            std::fs::read_to_string(root.join("pylock.toml")).unwrap(),
            lock
        );
        assert_eq!(
            std::fs::read_to_string(root.join("requirements.txt")).unwrap(),
            "two==2\n"
        );
    }

    #[tokio::test]
    async fn vendor_probe_reports_the_writers_refusal_without_modifying_the_lock() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("pylock.toml");
        for text in [
            "[[packages]",
            "lock-version = '9.0'\n",
            "lock-version = '1.0'\n[[packages]]\nname='two'\nversion='2'\n\
             [[packages]]\nname='TWO'\nversion='2'\n",
        ] {
            tokio::fs::write(&file, text).await.unwrap();
            let reason = rewrite_python_lock(
                text,
                "two",
                "2",
                ArtifactSource::Path(".socket/vendor/pypi/id/two-2-py3-none-any.whl"),
                &"0".repeat(64),
            )
            .unwrap_err();
            let Err(error) = load_python_locks(temp.path(), "two", "2", "id").await else {
                panic!("expected a refusal for {text:?}");
            };
            assert_eq!(
                error,
                ("pypi_lock_unsupported", format!("pylock.toml: {reason}"))
            );
            assert_eq!(tokio::fs::read_to_string(&file).await.unwrap(), text);
        }
    }

    /// #1603: a PEP 751 lock is installed with `uv pip`, which installs a
    /// package only from an sdist under a `uv pip compile --no-binary` flag
    /// naming it (or `:all:`) or a uv `no-binary` setting covering it, so
    /// the vendored wheel is refused before any write.
    #[tokio::test]
    async fn pylock_no_binary_refuses_before_writing() {
        let pylock = |flags: &str| {
            format!(
                "# This file was autogenerated by uv via the following command:\n\
                 #    uv pip compile req.in{flags} --format pylock.toml -o pylock.toml\n\
                 lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.8\"\n\n\
                 [[packages]]\nname = \"two\"\nversion = \"2\"\n\
                 sdist = {{ url = \"https://files.pythonhosted.org/packages/aa/two-2.tar.gz\", \
                 size = 10, hashes = {{ sha256 = \"{}\" }} }}\n",
                "a".repeat(64)
            )
        };
        let load = |lock: String, config: Option<(&'static str, &'static str)>| async move {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            tokio::fs::write(root.join("pylock.toml"), &lock)
                .await
                .unwrap();
            if let Some((file, text)) = config {
                tokio::fs::write(root.join(file), text).await.unwrap();
            }
            let loaded =
                load_python_locks(root, "two", "2", "11111111-1111-4111-8111-111111111111").await;
            let after = tokio::fs::read_to_string(root.join("pylock.toml"))
                .await
                .unwrap();
            assert_eq!(after, lock, "nothing is written");
            loaded.map(|_| ())
        };
        let pyproject = |uv: &'static str| -> &'static str {
            Box::leak(format!("[project]\nname = \"p\"\nversion = \"0\"\n{uv}").into_boxed_str())
        };
        for (flags, config) in [
            (" --no-binary two", None),
            (" --no-binary=Two", None),
            (" --no-binary six,two", None),
            (" --no-binary :all:", None),
            ("", Some(("uv.toml", "[pip]\nno-binary = [\"two\"]\n"))),
            ("", Some(("uv.toml", "no-binary = true\n"))),
            ("", Some(("uv.toml", "no-binary-package = [\"Two\"]\n"))),
            (
                "",
                Some((
                    "pyproject.toml",
                    pyproject("[tool.uv.pip]\nno-binary = [\":all:\"]\n"),
                )),
            ),
            (
                "",
                Some((
                    "pyproject.toml",
                    pyproject("[tool.uv]\nno-binary-package = [\"two\"]\n"),
                )),
            ),
            // `uv pip sync` reads the settings `uv pip compile --no-config`
            // passed over.
            (" --no-config", Some(("uv.toml", "no-binary = true\n"))),
        ] {
            let Err(error) = load(pylock(flags), config).await else {
                panic!("{flags:?} with {config:?} must refuse");
            };
            assert_eq!(error.0, "pypi_uv_no_binary", "{}", error.1);
            assert!(error.1.starts_with("pylock.toml: "), "{}", error.1);
            assert!(error.1.contains("only from an sdist"), "{}", error.1);
        }
        // Another package's flag or setting, no-build, a list turned off by
        // no-binary = false and `:none:` after `:all:` leave the wheel
        // installable.
        for (flags, config) in [
            ("", None),
            (" --no-binary six", None),
            (" --no-build", None),
            ("", Some(("uv.toml", "[pip]\nno-binary = [\"six\"]\n"))),
            (
                "",
                Some((
                    "uv.toml",
                    "no-binary = false\nno-binary-package = [\"two\"]\n",
                )),
            ),
            (" --no-binary :all: --no-binary :none:", None),
        ] {
            if let Err(error) = load(pylock(flags), config).await {
                panic!("{flags:?} with {config:?} must load: {error:?}");
            }
        }
        // uv takes the settings from above a root that sets none, and the
        // root's own settings stop that lookup.
        for (root_config, refused) in [(None, true), (Some("offline = false\n"), false)] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("proj");
            tokio::fs::create_dir_all(&root).await.unwrap();
            tokio::fs::write(temp.path().join("uv.toml"), "no-binary = true\n")
                .await
                .unwrap();
            if let Some(text) = root_config {
                tokio::fs::write(root.join("uv.toml"), text).await.unwrap();
            }
            tokio::fs::write(root.join("pylock.toml"), pylock(""))
                .await
                .unwrap();
            let loaded =
                load_python_locks(&root, "two", "2", "11111111-1111-4111-8111-111111111111").await;
            match loaded {
                Err(error) if refused => {
                    assert_eq!(error.0, "pypi_uv_no_binary", "{}", error.1);
                    assert!(error.1.contains("../uv.toml"), "{}", error.1);
                }
                Ok(_) if !refused => {}
                other => panic!("{root_config:?}: {:?}", other.err()),
            }
        }
        // Pipenv installs the pylocks it reads, and reads no uv setting.
        let temp = tempfile::tempdir().unwrap();
        tokio::fs::write(temp.path().join("pylock.toml"), pylock(" --no-binary two"))
            .await
            .unwrap();
        let loaded = load_listed_locks(
            temp.path(),
            vec!["pylock.toml".to_string()],
            "two",
            "2",
            "11111111-1111-4111-8111-111111111111",
            false,
        )
        .await;
        assert!(loaded.is_ok(), "{:?}", loaded.err());
    }

    /// #1501: a script scanned from a subdirectory takes the parent
    /// project's settings when its own directory sets none, so the parent's
    /// `no-sources = true` refuses it the same way.
    #[tokio::test]
    async fn script_no_sources_in_a_parent_refuses_before_writing() {
        let lock = "version = 1\n[[package]]\nname = \"two\"\nversion = \"2\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        let script = "# /// script\n# dependencies = [\"two==2\"]\n# ///\n";
        for (file, config) in [
            ("uv.toml", "no-sources = true\n"),
            ("pyproject.toml", "[tool.uv]\nno-sources = true\n"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("scripts");
            tokio::fs::create_dir(&root).await.unwrap();
            tokio::fs::write(temp.path().join(file), config)
                .await
                .unwrap();
            // A root pyproject without [tool.uv] does not stop uv's lookup.
            tokio::fs::write(root.join("pyproject.toml"), "[project]\nname = \"s\"\n")
                .await
                .unwrap();
            tokio::fs::write(root.join("job.py.lock"), lock)
                .await
                .unwrap();
            tokio::fs::write(root.join("job.py"), script).await.unwrap();
            let Err(error) =
                load_python_locks(&root, "two", "2", "11111111-1111-4111-8111-111111111111").await
            else {
                panic!("a parent {file} must refuse");
            };
            assert_eq!(error.0, "pypi_uv_no_sources", "{}", error.1);
            assert!(error.1.contains(&format!("../{file}")), "{}", error.1);
        }
    }

    #[tokio::test]
    async fn script_global_sources_cannot_replace_multiple_versions() {
        let temp = tempfile::tempdir().unwrap();
        let lock = "version = 1\n[[package]]\nname = \"one\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\n[[package]]\nname = \"one\"\nversion = \"2\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        tokio::fs::write(temp.path().join("job.py.lock"), lock)
            .await
            .unwrap();
        tokio::fs::write(
            temp.path().join("job.py"),
            "# /// script\n# dependencies = [\"one\"]\n# ///\n",
        )
        .await
        .unwrap();
        let result = load_python_locks(
            temp.path(),
            "one",
            "1",
            "11111111-1111-4111-8111-111111111111",
        )
        .await;
        assert!(matches!(result, Err(("pypi_script_multiple_versions", _))));
        assert_eq!(
            tokio::fs::read_to_string(temp.path().join("job.py.lock"))
                .await
                .unwrap(),
            lock
        );
        assert!(!temp.path().join(".socket").exists());
    }

    #[test]
    fn separate_package_reverts_do_not_depend_on_order() {
        let first = rewrite_python_lock(
            LOCK,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let both = rewrite_python_lock(
            &first,
            "two",
            "2",
            ArtifactSource::Path(".socket/vendor/two-2-py3-none-any.whl"),
            "second",
        )
        .unwrap()
        .unwrap();
        let (second_only, drifted) = restore_document(&both, LOCK, &first).unwrap();
        assert!(!drifted);
        assert!(second_only.contains("https://example.test/one.whl"));
        assert!(second_only.contains(".socket/vendor/two-2-py3-none-any.whl"));
        let (restored, drifted) = restore_document(&second_only, &first, &both).unwrap();
        assert!(!drifted);
        assert_eq!(restored, LOCK);
    }

    /// #1623: `pip lock` writes each wheel as a `[[packages.wheels]]` table
    /// with a `[packages.wheels.hashes]` sub-table. Restoring one package's
    /// wheels while a later package is still vendored must print them under
    /// their own package, not after the next `[[packages]]` header.
    #[test]
    fn pip_lock_wheel_tables_revert_under_their_own_package() {
        const PIP_LOCK: &str = "lock-version = \"1.0\"\ncreated-by = \"pip\"\n\n[[packages]]\nname = \"idna\"\nversion = \"3.7\"\n\n[[packages.wheels]]\nname = \"idna-3.7-py3-none-any.whl\"\nurl = \"https://example.test/idna-3.7-py3-none-any.whl\"\n\n[packages.wheels.hashes]\nsha256 = \"idna\"\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[[packages.wheels]]\nname = \"six-1.16.0-py2.py3-none-any.whl\"\nurl = \"https://example.test/six-1.16.0-py2.py3-none-any.whl\"\n\n[packages.wheels.hashes]\nsha256 = \"six\"\n";
        let first = rewrite_python_lock(
            PIP_LOCK,
            "idna",
            "3.7",
            ArtifactSource::Path(".socket/vendor/pypi/a/idna-3.7-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let both = rewrite_python_lock(
            &first,
            "six",
            "1.16.0",
            ArtifactSource::Path(".socket/vendor/pypi/b/six-1.16.0-py2.py3-none-any.whl"),
            "second",
        )
        .unwrap()
        .unwrap();
        let six_only = rewrite_python_lock(
            PIP_LOCK,
            "six",
            "1.16.0",
            ArtifactSource::Path(".socket/vendor/pypi/b/six-1.16.0-py2.py3-none-any.whl"),
            "second",
        )
        .unwrap()
        .unwrap();

        // Revert the first-vendored package alone: idna's wheel tables come
        // back exactly where `pip lock` wrote them.
        let (second_only, drifted) = restore_document(&both, PIP_LOCK, &first).unwrap();
        assert!(!drifted, "{second_only}");
        assert_eq!(second_only, six_only);
        let parsed: DocumentMut = second_only.parse().unwrap();
        let packages = parsed["packages"].as_array_of_tables().unwrap();
        assert_eq!(
            packages.get(0).unwrap()["wheels"][0]["hashes"]["sha256"].as_str(),
            Some("idna")
        );
        assert!(packages.get(1).unwrap().get("wheels").is_none());

        // Then the second one: the original bytes.
        let (restored, drifted) = restore_document(&second_only, &first, &both).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(restored, PIP_LOCK);

        // The other order (`vendor --revert` walks the ledger) ends the same.
        let (first_only, drifted) = restore_document(&both, &first, &both).unwrap();
        assert!(!drifted);
        assert_eq!(first_only, first);
        let (restored, drifted) = restore_document(&first_only, PIP_LOCK, &first).unwrap();
        assert!(!drifted);
        assert_eq!(restored, PIP_LOCK);
    }

    /// #1623: restored tables go back between the live tables they sat
    /// between, not after every other sub-table of their package.
    #[test]
    fn pip_lock_wheel_tables_revert_before_later_sub_tables() {
        const PIP_LOCK: &str = "lock-version = \"1.0\"\n\n[[packages]]\nname = \"idna\"\nversion = \"3.7\"\n\n[[packages.wheels]]\nname = \"idna-3.7-py3-none-any.whl\"\nurl = \"https://example.test/idna.whl\"\n\n[packages.wheels.hashes]\nsha256 = \"idna\"\n\n[[packages.attestation-identities]]\nkind = \"GitHub\"\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[[packages.wheels]]\nname = \"six-1.16.0-py2.py3-none-any.whl\"\nurl = \"https://example.test/six.whl\"\n\n[packages.wheels.hashes]\nsha256 = \"six\"\n\n[packages.tool.pdm]\ngroups = [\"default\"]\n";
        let first = rewrite_python_lock(
            PIP_LOCK,
            "idna",
            "3.7",
            ArtifactSource::Path(".socket/vendor/pypi/a/idna-3.7-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let both = rewrite_python_lock(
            &first,
            "six",
            "1.16.0",
            ArtifactSource::Path(".socket/vendor/pypi/b/six-1.16.0-py2.py3-none-any.whl"),
            "second",
        )
        .unwrap()
        .unwrap();
        let (six_only, drifted) = restore_document(&both, PIP_LOCK, &first).unwrap();
        assert!(!drifted, "{six_only}");
        let (restored, drifted) = restore_document(&six_only, &first, &both).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(restored, PIP_LOCK);
        // A package the user added in front since vendoring shifts every
        // element index; the wheels still go back under their own package.
        let added = "[[packages]]\nname = \"certifi\"\nversion = \"1\"\n\n[[packages.wheels]]\nname = \"certifi-1-py3-none-any.whl\"\n\n";
        let at = |text: &str| text.find("[[packages]]").unwrap();
        let mut live = both.clone();
        live.insert_str(at(&both), added);
        let (restored, drifted) = restore_document(&live, PIP_LOCK, &first).unwrap();
        assert!(!drifted, "{restored}");
        let mut expected = six_only.clone();
        expected.insert_str(at(&six_only), added);
        assert_eq!(restored, expected);
    }

    /// #1623, replaced rather than re-added: a vendored `[[distribution.wheel]]`
    /// array goes back with its recorded positions, which a package the user
    /// added in front has shifted. It must still print under its own
    /// `[[distribution]]`, not under the user's package.
    #[test]
    fn replaced_wheel_tables_stay_under_their_own_element() {
        let original = "version = 1\n\n[[distribution]]\nname = \"idna\"\nversion = \"3.7\"\n\n[[distribution.wheel]]\nurl = \"https://example.test/idna.whl\"\nhash = \"sha256:i\"\n\n[[distribution]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[[distribution.wheel]]\nurl = \"https://example.test/six.whl\"\nhash = \"sha256:s\"\n";
        let new = original
            .replace(
                "https://example.test/idna.whl",
                ".socket/vendor/pypi/a/idna.whl",
            )
            .replace("sha256:i", "sha256:vendored");
        let added = "[[distribution]]\nname = \"certifi\"\nversion = \"1\"\n\n[[distribution.wheel]]\nurl = \"https://example.test/certifi-a.whl\"\n\n[[distribution.wheel]]\nurl = \"https://example.test/certifi-b.whl\"\n\n";
        let at = |text: &str| text.find("[[distribution]]").unwrap();
        let mut live = new.clone();
        live.insert_str(at(&new), added);
        let (restored, drifted) = restore_document(&live, original, &new).unwrap();
        assert!(!drifted, "{restored}");
        let mut expected = original.to_string();
        expected.insert_str(at(original), added);
        assert_eq!(restored, expected);
    }

    /// Putting a removed sub-table back at its key slot leaves the keys of a
    /// dotted table in the same header alone.
    #[test]
    fn re_added_sub_table_keeps_dotted_key_order() {
        let original = "[p]\nname = 1\nversion = 1\nd.version = 1\nd.name = 2\n\n[p.c]\nz = 1\n";
        let new = "[p]\nname = 1\nversion = 1\nd.version = 1\nd.name = 2\n";
        let live = new.replace("name = 1", "name = 3");
        let (restored, drifted) = restore_document(&live, original, new).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(restored, original.replace("name = 1", "name = 3"));
    }

    /// A table restored whole keeps its sub-tables where the original
    /// printed them, even after a sibling table the user edited.
    #[test]
    fn whole_table_restore_keeps_original_sub_table_order() {
        let original = "[project]\nname = \"app\"\n\n[tool.uv]\npackage = false\n\n[tool.ruff]\nline-length = 88\n\n[tool.uv.sources]\nsix = { index = \"internal\" }\n";
        let new = original.replace(
            "six = { index = \"internal\" }",
            "six = { path = \".socket/vendor/pypi/u/six.whl\" }",
        );
        let live = new.replace("line-length = 88", "line-length = 100");
        let (restored, drifted) = restore_document(&live, original, &new).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(
            restored,
            original.replace("line-length = 88", "line-length = 100")
        );
    }

    /// A live file that differs from the vendored text only in line endings
    /// restores to the original layout, in the live line endings.
    #[test]
    fn crlf_checkout_restores_out_of_order_tables_in_place() {
        let original = "[a]\nx = 1\n\n[b]\ny = 1\n\n[a.c]\nz = 1\n";
        let new = original.replace("z = 1", "z = 2");
        let live = new.replace('\n', "\r\n");
        let (restored, drifted) = restore_document(&live, original, &new).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(restored, original.replace('\n', "\r\n"));
    }

    #[test]
    fn script_sources_revert_out_of_order_without_empty_tables() {
        for suffix in ["", "\n[tool.uv.sources]\n"] {
            let metadata = format!("dependencies = [\"one==1\", \"two==2\"]\n{suffix}");
            let script =
                replace_script_metadata("# /// script\n# ///\nprint('unchanged')\n", &metadata)
                    .unwrap();
            let first = rewrite_script_metadata(
                &script,
                "one",
                "1",
                ArtifactSource::Path(".socket/vendor/one.whl"),
            )
            .unwrap()
            .unwrap();
            let both = rewrite_script_metadata(
                &first,
                "two",
                "2",
                ArtifactSource::Path(".socket/vendor/two.whl"),
            )
            .unwrap()
            .unwrap();
            let (_, first_metadata) = script_metadata(&first).unwrap();
            let (_, both_metadata) = script_metadata(&both).unwrap();
            let (second_only, drifted) =
                restore_document(&both_metadata, &metadata, &first_metadata).unwrap();
            assert!(!drifted);
            let (restored, drifted) =
                restore_document(&second_only, &first_metadata, &both_metadata).unwrap();
            assert!(!drifted);
            assert_eq!(restored, metadata);
        }
    }

    #[test]
    fn conflicting_fields_are_preserved_and_reported() {
        let patched = rewrite_python_lock(
            LOCK,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let edited = patched.replace(
            ".socket/vendor/one-1-py3-none-any.whl",
            "user/one-1-py3-none-any.whl",
        );
        let (restored, drifted) = restore_document(&edited, LOCK, &patched).unwrap();
        assert!(drifted);
        assert_eq!(restored, edited);
    }

    #[test]
    fn reordered_packages_cannot_receive_another_packages_original() {
        let patched = rewrite_python_lock(
            LOCK,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let edited = patched.replace("name = \"one\"", "name = \"other\"");
        let (restored, drifted) = restore_document(&edited, LOCK, &patched).unwrap();
        assert!(drifted);
        assert_eq!(restored, edited);
    }

    /// #474: `uv add --script` after vendoring adds a sibling element to the
    /// script lock's `[manifest] requirements` array (and a `[[package]]`).
    /// Only the vendored element is restored; the user's additions stay.
    #[test]
    fn added_sibling_requirement_does_not_block_script_lock_revert() {
        let original = "version = 1\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [\n    { name = \"python-dateutil\", specifier = \"==2.8.2\" },\n    { name = \"six\", specifier = \"==1.16.0\" },\n]\n\n[[package]]\nname = \"python-dateutil\"\nversion = \"2.8.2\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        let new = original
            .replace(
                "{ name = \"six\", specifier = \"==1.16.0\" }",
                "{ name = \"six\", path = \".socket/vendor/pypi/u/six-1.16.0-py2.py3-none-any.whl\" }",
            )
            .replace(
                "name = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }",
                "name = \"six\"\nversion = \"1.16.0\"\nsource = { path = \".socket/vendor/pypi/u/six-1.16.0-py2.py3-none-any.whl\" }",
            );
        let add_idna = |text: &str| {
            text.replace(
                "    { name = \"python-dateutil\", specifier = \"==2.8.2\" },\n",
                "    { name = \"idna\", specifier = \"==3.7\" },\n    { name = \"python-dateutil\", specifier = \"==2.8.2\" },\n",
            )
            .replacen(
                "[[package]]\nname = \"python-dateutil\"",
                "[[package]]\nname = \"idna\"\nversion = \"3.7\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"python-dateutil\"",
                1,
            )
        };
        let live = add_idna(&new);
        let (restored, drifted) = restore_document(&live, original, &new).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(restored, add_idna(original));
    }

    /// Bugbot on #481: with the vendored row removed, a namesake the user
    /// added (identity ignores `specifier`) must not be filled in with the
    /// original fields and reported as a clean revert.
    #[test]
    fn removed_vendored_table_does_not_restore_into_a_namesake() {
        let original =
            "requirements = [{ name = \"one\" }, { name = \"six\", specifier = \"==1.16.0\" }]\n";
        let new = "requirements = [{ name = \"one\" }, { name = \"six\", path = \".socket/vendor/pypi/u/six.whl\" }]\n";
        for live in [
            "requirements = [{ name = \"one\" }, { name = \"six\" }]\n",
            "requirements = [{ name = \"one\" }, { name = \"six\", marker = \"python_version >= '3.8'\" }]\n",
        ] {
            let (restored, drifted) = restore_document(live, original, new).unwrap();
            assert!(drifted, "{live}");
            assert_eq!(restored, live);
        }
        let tables = |six: &str| {
            format!("[[package]]\nname = \"one\"\n\n[[package]]\nname = \"six\"\n{six}")
        };
        let original = tables("specifier = \"==1.16.0\"\n");
        let new = tables("path = \".socket/vendor/pypi/u/six.whl\"\n");
        let live = tables("");
        let (restored, drifted) = restore_document(&live, &original, &new).unwrap();
        assert!(drifted);
        assert_eq!(restored, live);
        // The vendored row itself, edited only elsewhere, still reverts.
        let live = tables("path = \".socket/vendor/pypi/u/six.whl\"\nmarker = \"x\"\n");
        let (restored, drifted) = restore_document(&live, &original, &new).unwrap();
        assert!(!drifted, "{restored}");
        assert_eq!(
            restored,
            tables("marker = \"x\"\nspecifier = \"==1.16.0\"\n")
        );
    }

    /// Review on #481: an added copy of the vendored element survives the
    /// merge, so the revert must see the leftover artifact reference.
    #[test]
    fn leftover_artifact_reference_is_detected() {
        let original = "dependencies = [\"six==1.16.0\"]\n";
        let new = "dependencies = [\"six @ file:///p/.socket/vendor/pypi/u/six.whl\"]\n";
        let live = "dependencies = [\"six @ file:///p/.socket/vendor/pypi/u/six.whl ; python_version >= '3.8'\", \"six @ file:///p/.socket/vendor/pypi/u/six.whl\"]\n";
        let (restored, drifted) = restore_document(live, original, new).unwrap();
        assert!(!drifted, "{restored}");
        let needle = |uuid: &str| PathNeedle::keep(&artifact_needle_rel(uuid));
        assert!(still_references_artifact(&restored, original, &needle("u")));
        assert!(!still_references_artifact(original, original, &needle("u")));
        // Another patch's artifact (a stacked vendoring) is not this one's.
        assert!(!still_references_artifact(
            &restored,
            original,
            &needle("v")
        ));
    }

    /// A leftover copy spelled with backslashes (a Windows checkout) or
    /// `\/` escapes is still the artifact: the revert must not report itself
    /// complete and delete the wheel that line installs from.
    #[test]
    fn leftover_artifact_reference_is_detected_in_any_spelling() {
        let uuid = "11111111-2222-4333-8444-555555555555";
        let original = "dependencies = [\"six==1.16.0\"]\n";
        let needle = PathNeedle::keep(&artifact_needle_rel(uuid));
        for leftover in [
            format!("dependencies = [\"six @ file:///C:\\\\p\\\\.socket\\\\vendor\\\\pypi\\\\{uuid}\\\\six.whl\"]\n"),
            format!("dependencies = [\"six @ file:///p/.socket\\/vendor\\/pypi\\/{uuid}\\/six.whl\"]\n"),
            format!("dependencies = [\"six @ file:///p/.socket\\vendor\\pypi\\{uuid}\\six.whl\"]\n"),
        ] {
            assert!(still_references_artifact(&leftover, original, &needle), "{leftover}");
        }
        let other = PathNeedle::keep(&artifact_needle_rel("99999999-2222-4333-8444-555555555555"));
        let leftover = format!(
            "x = \"{}\"",
            format!(".socket/vendor/pypi/{uuid}/six.whl").replace('/', "\\\\")
        );
        assert!(!still_references_artifact(&leftover, original, &other));
    }

    /// Appending to (or prepending to) a recorded array of strings keeps the
    /// user's element and restores only the vendored one.
    #[test]
    fn sibling_strings_added_or_removed_around_the_vendored_element() {
        let original = "dependencies = [\"one==1\", \"six==1.16.0\", \"two==2\"]\n";
        let new = "dependencies = [\"one==1\", \"six @ file:///v/six.whl\", \"two==2\"]\n";
        for (live, expected) in [
            (
                "dependencies = [\"idna==3.7\", \"one==1\", \"six @ file:///v/six.whl\", \"two==2\"]\n",
                "dependencies = [\"idna==3.7\", \"one==1\", \"six==1.16.0\", \"two==2\"]\n",
            ),
            (
                "dependencies = [\"six @ file:///v/six.whl\", \"two==2\"]\n",
                "dependencies = [\"six==1.16.0\", \"two==2\"]\n",
            ),
            (
                "dependencies = [\"one==1\", \"six @ file:///v/six.whl\", \"two==2\", \"idna==3.7\"]\n",
                "dependencies = [\"one==1\", \"six==1.16.0\", \"two==2\", \"idna==3.7\"]\n",
            ),
        ] {
            let (restored, drifted) = restore_document(live, original, new).unwrap();
            assert!(!drifted, "{live}");
            assert_eq!(restored, expected);
        }
    }

    /// The vendored element itself changed or vanished: still drift, and the
    /// live text is kept.
    #[test]
    fn vendored_element_edited_or_removed_is_still_drift() {
        let original = "dependencies = [\"one==1\", \"six==1.16.0\"]\n";
        let new = "dependencies = [\"one==1\", \"six @ file:///v/six.whl\"]\n";
        for live in [
            "dependencies = [\"one==1\", \"idna==3.7\"]\n",
            "dependencies = [\"one==1\", \"six==1.17.0\", \"idna==3.7\"]\n",
            "dependencies = [\"six @ file:///v/six.whl\", \"six @ file:///v/six.whl\"]\n",
            // Renamed past recognition, with a sibling equal to the original.
            "dependencies = [\"one==1\", \"other @ file:///v/six.whl\", \"six==1.16.0\"]\n",
        ] {
            let (restored, drifted) = restore_document(live, original, new).unwrap();
            assert!(drifted, "{live}");
            assert_eq!(restored, live);
        }
    }

    /// A pin the user already put back by hand still reverts cleanly (the
    /// rest of the wiring is restored), but not when another, unknown
    /// element could be the vendored one renamed (Bugbot on #481).
    #[test]
    fn already_restored_element_is_trusted_only_without_unknown_siblings() {
        let original = "dependencies = [\"one==1\", \"six==1.16.0\"]\n";
        let new = "dependencies = [\"one==1\", \"six @ file:///v/six.whl\"]\n";
        let (restored, drifted) = restore_document(original, original, new).unwrap();
        assert!(!drifted);
        assert_eq!(restored, original);
        let live = "dependencies = [\"six==1.16.0\", \"one==1\"]\n";
        let (restored, drifted) = restore_document(live, original, new).unwrap();
        assert!(!drifted);
        assert_eq!(restored, live);
        let live = "dependencies = [\"one==1\", \"six==1.16.0\", \"idna==3.7\"]\n";
        let (restored, drifted) = restore_document(live, original, new).unwrap();
        assert!(drifted);
        assert_eq!(restored, live);
    }

    /// A re-resolved package (new version) is not the vendored entry, even
    /// when siblings were added too.
    #[test]
    fn re_resolved_package_with_added_sibling_is_drift() {
        let patched = rewrite_python_lock(
            LOCK,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let edited = format!(
            "{}\n[[packages]]\nname = \"three\"\nversion = \"3\"\n",
            patched.replace("version = \"1\"", "version = \"1.1\"")
        );
        let (restored, drifted) = restore_document(&edited, LOCK, &patched).unwrap();
        assert!(drifted);
        assert_eq!(restored, edited);
        let added = format!("{patched}\n[[packages]]\nname = \"three\"\nversion = \"3\"\n");
        let (restored, drifted) = restore_document(&added, LOCK, &patched).unwrap();
        assert!(!drifted);
        assert_eq!(
            restored,
            format!("{LOCK}\n[[packages]]\nname = \"three\"\nversion = \"3\"\n")
        );
    }

    #[test]
    fn recorded_files_cannot_escape_the_project() {
        for file in [
            "../pylock.toml",
            "/tmp/pylock.toml",
            "nested/pylock.toml",
            "uv.lock",
        ] {
            assert!(!allowed_file(file, KIND));
        }
        assert!(allowed_file("pylock.toml", KIND));
        assert!(allowed_file("job.py.lock", KIND));
        assert!(allowed_file("job.py", SCRIPT_KIND));
        assert!(!allowed_file("../job.py", SCRIPT_KIND));
    }

    /// The two-package PEP 751 document with every newline CRLF.
    fn crlf(text: &str) -> String {
        text.replace('\n', "\r\n")
    }

    const UUID: &str = "11111111-1111-4111-8111-111111111111";

    /// `pylock.toml` locking `one` and `two` upstream, plus the second copy a
    /// sibling symlink points at.
    async fn write_pylock(root: &Path, name: &str, text: &str) {
        tokio::fs::write(root.join(name), text).await.unwrap();
    }

    /// A stray `pylock.dev.toml` SYMLINK (pointing at a lock that does not
    /// contain the target) beside a REGULAR `pylock.toml` that does.
    /// Discovery follows links, and `contains_target` / `load_python_locks`
    /// bubble the FIRST unreadable sibling, so a link to a regular file must
    /// read like the file (`open_regular_file`'s fstat accepts it) or the
    /// stray link would block vendoring of the whole project.
    #[cfg(unix)]
    #[tokio::test]
    async fn stray_sibling_symlink_does_not_block_regular_pylock() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write_pylock(root, "pylock.toml", LOCK).await;
        let other = "lock-version = \"1.0\"\n\n[[packages]]\nname = \"other\"\nversion = \"9\"\nwheels = [{url = \"https://example.test/other.whl\", hashes = {sha256 = \"other\"}}]\n";
        std::fs::create_dir_all(root.join("shared")).unwrap();
        write_pylock(root, "shared/pylock.dev.toml", other).await;
        std::os::unix::fs::symlink("shared/pylock.dev.toml", root.join("pylock.dev.toml")).unwrap();

        let paths = python_lock_paths(root).unwrap();
        assert_eq!(
            paths,
            vec!["pylock.dev.toml".to_string(), "pylock.toml".to_string()],
            "discovery must still FOLLOW the link (a shared pylock is a real project file)"
        );
        assert_eq!(
            contains_target(root, &paths, "one", "1").await,
            Ok(true),
            "a readable non-referencing sibling link must not fail the routing probe"
        );
        assert_eq!(
            contains_target(root, &paths, "other", "9").await,
            Ok(true),
            "the link itself reads like the file it points at"
        );
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        assert!(!project.in_sync);
        let records = wire_python_locks(
            &project,
            root,
            "one",
            "1",
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl",
            &"a".repeat(64),
        )
        .await
        .unwrap();
        assert_eq!(
            records.iter().map(|r| r.file.as_str()).collect::<Vec<_>>(),
            vec!["pylock.toml"],
            "only the regular lock that contains the target is wired"
        );
        assert!(std::fs::read_to_string(root.join("pylock.toml"))
            .unwrap()
            .contains("one-1-py3-none-any.whl"));
        assert!(
            std::fs::symlink_metadata(root.join("pylock.dev.toml"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the stray link is left alone"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("shared/pylock.dev.toml")).unwrap(),
            other
        );
    }

    /// A DANGLING sibling link is not a lock: discovery's `fs::metadata`
    /// follow fails, so the name is skipped and the regular lock beside it
    /// routes/wires as if the link were absent.
    #[cfg(unix)]
    #[tokio::test]
    async fn dangling_sibling_symlink_is_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write_pylock(root, "pylock.toml", LOCK).await;
        std::os::unix::fs::symlink("missing/pylock.dev.toml", root.join("pylock.dev.toml"))
            .unwrap();

        let paths = python_lock_paths(root).unwrap();
        assert_eq!(paths, vec!["pylock.toml".to_string()]);
        assert_eq!(contains_target(root, &paths, "one", "1").await, Ok(true));
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        assert_eq!(project.files.len(), 1);
        // Reading the dangling name directly still fails as unreadable — the
        // filter lives in discovery, not in a swallowed read error.
        assert!(matches!(
            read_file(&root.join("pylock.dev.toml")).await,
            Err(("pypi_lock_read_failed", _))
        ));
    }

    fn symlink_refusal_names(result: &Result<Vec<WiringRecord>, Failure>, file: &str) {
        match result {
            Err((code, detail)) => {
                assert_eq!(*code, crate::hosted::engine::SYMLINK_REFUSAL, "{detail}");
                assert!(
                    detail.starts_with(&format!("{file} is a symbolic link")),
                    "the refusal must name the linked file: {detail}"
                );
                assert!(detail.contains("atomic rename"), "{detail}");
                assert!(detail.contains("re-run"), "{detail}");
            }
            Ok(records) => panic!("must refuse before writing, wired {records:?}"),
        }
    }

    /// The lock the wiring is about to rewrite is a symlink. Every writer
    /// here stages next to the path and renames over it, which REPLACES the
    /// link with a regular file (the target goes stale, rollback restores
    /// bytes but never the link — git shows a 120000→100644 typechange). The
    /// hosted replay side already refuses such a flush; the vendored write
    /// side must refuse BEFORE touching anything, with a stable code naming
    /// the file.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_target_lock_refused_before_write() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("shared")).unwrap();
        write_pylock(root, "shared/pylock.toml", LOCK).await;
        std::os::unix::fs::symlink("shared/pylock.toml", root.join("pylock.toml")).unwrap();

        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let result = wire_python_locks(
            &project,
            root,
            "one",
            "1",
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl",
            &"a".repeat(64),
        )
        .await;
        symlink_refusal_names(&result, "pylock.toml");
        assert!(
            std::fs::symlink_metadata(root.join("pylock.toml"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must survive: a rename-over would have turned it into a regular file"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("shared/pylock.toml")).unwrap(),
            LOCK,
            "the link target must stay byte-identical"
        );
        assert!(!root.join(".socket").exists());
    }

    /// The paired PEP 723 script is the symlink (its `.py.lock` is regular):
    /// the script's `[tool.uv.sources]` rewrite goes through the same
    /// rename-over writer, so the refusal must cover it too and name the
    /// SCRIPT, not the lock.
    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_paired_script_refused_before_write() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let lock = "version = 1\n[[package]]\nname = \"one\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        let script = "# /// script\n# dependencies = [\"one==1\"]\n# ///\nprint('hi')\n";
        write_pylock(root, "example.py.lock", lock).await;
        std::fs::create_dir_all(root.join("shared")).unwrap();
        tokio::fs::write(root.join("shared/example.py"), script)
            .await
            .unwrap();
        std::os::unix::fs::symlink("shared/example.py", root.join("example.py")).unwrap();

        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let result = wire_python_locks(
            &project,
            root,
            "one",
            "1",
            "one-1-py3-none-any.whl",
            &"a".repeat(64),
        )
        .await;
        symlink_refusal_names(&result, "example.py");
        assert!(std::fs::symlink_metadata(root.join("example.py"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(root.join("shared/example.py")).unwrap(),
            script
        );
        assert_eq!(
            std::fs::read_to_string(root.join("example.py.lock")).unwrap(),
            lock,
            "the regular lock must not be written when its paired script is refused"
        );
    }

    /// Revert twin: the lock was wired as a regular file, then the checkout
    /// restored the committed SYMLINK (git typechange back) pointing at a copy
    /// carrying the vendored bytes. `read_file` follows the link fine, so the
    /// restore plan is computable — but writing it would replace the link.
    /// The revert must FAIL (artifact + ledger entry kept, nothing written).
    #[cfg(unix)]
    #[tokio::test]
    async fn revert_refuses_symlinked_lock_and_keeps_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write_pylock(root, "pylock.toml", LOCK).await;
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let wheel =
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl";
        let records = wire_python_locks(&project, root, "one", "1", wheel, &"a".repeat(64))
            .await
            .unwrap();
        let vendored = std::fs::read_to_string(root.join("pylock.toml")).unwrap();
        assert_ne!(vendored, LOCK);
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/one@1",
            "uuid": UUID,
            "artifact": { "path": wheel, "sha256": "a".repeat(64) },
            "wiring": serde_json::to_value(&records).unwrap(),
            "flavor": "python-lock",
        }))
        .unwrap();

        std::fs::create_dir_all(root.join("shared")).unwrap();
        std::fs::rename(root.join("pylock.toml"), root.join("shared/pylock.toml")).unwrap();
        std::os::unix::fs::symlink("shared/pylock.toml", root.join("pylock.toml")).unwrap();

        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(!outcome.success, "{outcome:?}");
        let error = outcome.error.expect("a failed revert carries its reason");
        assert!(
            error.starts_with("pylock.toml is a symbolic link"),
            "the failure must name the linked file: {error}"
        );
        assert!(error.contains("atomic rename"), "{error}");
        assert!(
            std::fs::symlink_metadata(root.join("pylock.toml"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must survive the refused revert"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("shared/pylock.toml")).unwrap(),
            vendored,
            "the target keeps the vendored bytes: nothing was restored through the link"
        );
        // Dry runs plan only — they never reach the writer, so the link is no
        // obstacle and the plan reports a clean restore.
        let dry = revert_python_locks(&entry, root, true).await;
        assert!(dry.success && dry.warnings.is_empty(), "{dry:?}");
    }

    /// `restore_document`'s post-restore `preserve_line_endings`: the ledger
    /// recorded LF `original`/`new`, but the live file is the vendored text
    /// checked out under autocrlf (every newline CRLF). `live != new`
    /// byte-wise, so this takes the structural path (not the `live == new`
    /// short-circuit) and must converge on the ORIGINAL in the live file's
    /// CRLF convention with no drift.
    #[test]
    fn restore_document_converges_lf_ledger_crlf_live() {
        let new = rewrite_python_lock(
            LOCK,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let live = crlf(&new);
        assert_ne!(live, new, "the CRLF live text must not short-circuit");
        let (restored, drifted) = restore_document(&live, LOCK, &new).unwrap();
        assert!(!drifted, "a pure line-ending difference is not drift");
        assert_eq!(restored, crlf(LOCK));
    }

    /// The mirror: CRLF-recorded `original`/`new` (vendored on Windows), live
    /// file normalized to LF by a later checkout. Converges on the original
    /// content in LF.
    #[test]
    fn restore_document_converges_crlf_ledger_lf_live() {
        let original = crlf(LOCK);
        let new = rewrite_python_lock(
            &original,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        assert!(
            new.contains("\r\n"),
            "the rewriter keeps the CRLF convention"
        );
        let live = new.replace("\r\n", "\n");
        let (restored, drifted) = restore_document(&live, &original, &new).unwrap();
        assert!(!drifted);
        assert_eq!(restored, LOCK);
    }

    /// Two packages vendored in sequence under CRLF and reverted OUT of
    /// order (`one` first, while `two`'s edit is still live). The
    /// single-package pure-CRLF revert short-circuits at `live == new`, so
    /// only this shape exercises the structural restore + line-ending
    /// re-application on a CRLF document — both steps must converge without
    /// drift and the final text must be the CRLF original.
    #[test]
    fn crlf_two_package_reverts_converge_out_of_order() {
        let original = crlf(LOCK);
        let first = rewrite_python_lock(
            &original,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one-1-py3-none-any.whl"),
            "first",
        )
        .unwrap()
        .unwrap();
        let both = rewrite_python_lock(
            &first,
            "two",
            "2",
            ArtifactSource::Path(".socket/vendor/two-2-py3-none-any.whl"),
            "second",
        )
        .unwrap()
        .unwrap();
        assert!(both.contains("\r\n") && !both.replace("\r\n", "").contains('\n'));
        let (second_only, drifted) = restore_document(&both, &original, &first).unwrap();
        assert!(!drifted);
        assert!(second_only.contains("https://example.test/one.whl"));
        assert!(second_only.contains(".socket/vendor/two-2-py3-none-any.whl"));
        assert!(
            !second_only.replace("\r\n", "").contains('\n'),
            "the intermediate document keeps CRLF throughout: {second_only:?}"
        );
        let (restored, drifted) = restore_document(&second_only, &first, &both).unwrap();
        assert!(!drifted);
        assert_eq!(restored, original);
    }

    /// KNOWN LIMITATION: two TRANSITIVE deps
    /// vendored into one PEP 723 script share the `[tool.uv]
    /// override-dependencies` ARRAY. Reverting the OLDER one first (`one`,
    /// while `two`'s override is still live) cannot be expressed by
    /// `restore_value`: the array grew from absent → 1 → 2 entries, the live
    /// 2-entry array matches neither recorded shape, and an array is not
    /// table-like, so the key is flagged as drift and the script is left
    /// untouched (`vendor_lock_entry_drifted`, entry kept). Reverting `two`
    /// first (`live == new`) then `one` converges; so does a SECOND pass over
    /// `one` after `two` is gone. Direct deps (`[tool.uv.sources]` table
    /// entries) revert in any order — see
    /// `script_sources_revert_out_of_order_without_empty_tables`.
    #[test]
    fn script_transitive_pair_revert_out_of_order() {
        let metadata = "dependencies = [\"top==1\"]\n";
        let script =
            replace_script_metadata("# /// script\n# ///\nprint('unchanged')\n", metadata).unwrap();
        let first = rewrite_script_metadata(
            &script,
            "one",
            "1",
            ArtifactSource::Path(".socket/vendor/one.whl"),
        )
        .unwrap()
        .unwrap();
        let both = rewrite_script_metadata(
            &first,
            "two",
            "2",
            ArtifactSource::Path(".socket/vendor/two.whl"),
        )
        .unwrap()
        .unwrap();
        let (_, first_metadata) = script_metadata(&first).unwrap();
        let (_, both_metadata) = script_metadata(&both).unwrap();
        assert!(both_metadata.contains("override-dependencies"));

        // Older first: flagged as drift, text preserved verbatim.
        let (kept, drifted) = restore_document(&both_metadata, metadata, &first_metadata).unwrap();
        assert!(
            drifted,
            "current behavior: the shared override array reads as drift"
        );
        assert_eq!(kept, both_metadata, "drift keeps the live text untouched");

        // Newer first converges (short-circuit), then the older one does too.
        let (second_reverted, drifted) =
            restore_document(&both_metadata, &first_metadata, &both_metadata).unwrap();
        assert!(!drifted);
        assert_eq!(second_reverted, first_metadata);
        let (restored, drifted) =
            restore_document(&second_reverted, metadata, &first_metadata).unwrap();
        assert!(!drifted);
        assert_eq!(restored, metadata);
    }

    /// Vendor `one==1` into a PEP 723 script and its `.py.lock`; returns the
    /// ledger entry and the wired script and lock texts.
    async fn vendor_script_pair(root: &Path) -> (VendorEntry, String, String) {
        let lock = SCRIPT_LOCK;
        let script = "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"one==1\", \"attrs>=20\"]\n# ///\nimport one\n";
        write_pylock(root, "job.py.lock", lock).await;
        tokio::fs::write(root.join("job.py"), script).await.unwrap();
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let wheel =
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl";
        let records = wire_python_locks(&project, root, "one", "1", wheel, &"a".repeat(64))
            .await
            .unwrap();
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/one@1",
            "uuid": UUID,
            "artifact": { "path": wheel, "sha256": "a".repeat(64) },
            "wiring": serde_json::to_value(&records).unwrap(),
            "flavor": "python-lock",
        }))
        .unwrap();
        let wired_script = std::fs::read_to_string(root.join("job.py")).unwrap();
        let wired_lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
        assert!(wired_script.contains(UUID) && wired_lock.contains(UUID));
        (entry, wired_script, wired_lock)
    }

    /// The script and its lock after `uv remove --script job.py one`: the
    /// dependency, its `[tool.uv.sources]` line and the lock package are
    /// gone, so nothing names the vendored uuid any more.
    async fn uv_remove_one(root: &Path) -> (String, String) {
        let script = "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"attrs>=20\"]\n# ///\nimport one\n";
        let lock = "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{name = \"attrs\", specifier = \">=20\"}]\n\n[[package]]\nname = \"attrs\"\nversion = \"25.3.0\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
        tokio::fs::write(root.join("job.py"), script).await.unwrap();
        write_pylock(root, "job.py.lock", lock).await;
        (script.to_string(), lock.to_string())
    }

    /// A script whose `one` arrives only TRANSITIVELY (through `parent`),
    /// vendored: wired through the script's `[tool.uv]` override + source
    /// and the lock's `[manifest] overrides`.
    async fn vendor_transitive_script_pair(root: &Path) -> (VendorEntry, String, String) {
        let lock = "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{name = \"attrs\", specifier = \">=20\"}, {name = \"parent\", specifier = \"==1\"}]\n\n[[package]]\nname = \"attrs\"\nversion = \"25.3.0\"\nsource = {registry = \"https://pypi.org/simple\"}\n\n[[package]]\nname = \"one\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\n\n[[package]]\nname = \"parent\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\ndependencies = [{name = \"one\"}]\n";
        let script = "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"parent==1\", \"attrs>=20\"]\n# ///\nimport one\n";
        write_pylock(root, "job.py.lock", lock).await;
        tokio::fs::write(root.join("job.py"), script).await.unwrap();
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let wheel =
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl";
        let records = wire_python_locks(&project, root, "one", "1", wheel, &"a".repeat(64))
            .await
            .unwrap();
        let entry: VendorEntry = serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/one@1",
            "uuid": UUID,
            "artifact": { "path": wheel, "sha256": "a".repeat(64) },
            "wiring": serde_json::to_value(&records).unwrap(),
            "flavor": "python-lock",
        }))
        .unwrap();
        let wired_script = std::fs::read_to_string(root.join("job.py")).unwrap();
        let wired_lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
        (entry, wired_script, wired_lock)
    }

    /// #1287: `uv remove --script job.py parent` drops the transitive
    /// `one`'s unit (and its parent's) but keeps the script's `[tool.uv]`
    /// override + source and the lock's `[manifest] overrides`, which still
    /// name the uuid. The vanished unit is removed, not drift, and the
    /// surviving wiring reverts, so the script and lock end up as uv writes
    /// them for the project without `one`.
    #[tokio::test]
    async fn script_revert_after_uv_remove_of_the_transitive_parent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (entry, wired_script, wired_lock) = vendor_transitive_script_pair(root).await;
        let removed_script = wired_script.replace("\"parent==1\", ", "");
        let mut removed_lock = wired_lock.replace(", {name = \"parent\", specifier = \"==1\"}", "");
        let one = removed_lock.find("\n[[package]]\nname = \"one\"").unwrap();
        removed_lock.truncate(one);
        tokio::fs::write(root.join("job.py"), &removed_script)
            .await
            .unwrap();
        write_pylock(root, "job.py.lock", &removed_lock).await;

        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        let script = std::fs::read_to_string(root.join("job.py")).unwrap();
        let lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
        assert_eq!(
            script,
            "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"attrs>=20\"]\n# ///\nimport one\n"
        );
        assert!(
            !lock.contains(UUID) && !lock.contains("overrides"),
            "{lock}"
        );
        assert!(lock.contains("name = \"attrs\""), "{lock}");
    }

    /// #1214: after `uv remove --script` drops the vendored dependency from a
    /// PEP 723 script and its lock, the revert has nothing left to restore.
    /// It must warn `vendor_lock_entry_removed` and finish (the caller then
    /// deletes the wheel and the ledger entry), not drift-keep the entry so
    /// `vendor --check` stays red for good. The user's files stay as uv left
    /// them.
    #[tokio::test]
    async fn script_revert_after_uv_remove_is_removed_not_drift() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (entry, ..) = vendor_script_pair(root).await;
        let (script, lock) = uv_remove_one(root).await;

        for dry_run in [true, false] {
            let outcome = revert_python_locks(&entry, root, dry_run).await;
            assert!(outcome.success, "{outcome:?}");
            assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
            assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
            assert!(
                outcome
                    .warnings
                    .iter()
                    .all(|w| w.code == super::super::LOCK_ENTRY_REMOVED_CODE),
                "{:?}",
                outcome.warnings
            );
            assert_eq!(
                std::fs::read_to_string(root.join("job.py")).unwrap(),
                script
            );
            assert_eq!(
                std::fs::read_to_string(root.join("job.py.lock")).unwrap(),
                lock
            );
        }
    }

    /// The removed arm only fires when NO wired file names the uuid. A user
    /// who dropped the dependency from the lock by hand while the script
    /// still routes through the vendored wheel left real drift: the entry
    /// stays kept so the wheel the script installs from survives.
    #[tokio::test]
    async fn script_revert_keeps_drift_while_any_wired_file_names_the_uuid() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (entry, wired_script, _) = vendor_script_pair(root).await;
        uv_remove_one(root).await;
        tokio::fs::write(root.join("job.py"), &wired_script)
            .await
            .unwrap();

        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(!outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        assert_eq!(
            std::fs::read_to_string(root.join("job.py")).unwrap(),
            wired_script,
            "drift writes nothing"
        );
    }

    /// #869: a path source records no specifier, so a user who changes the
    /// vendored package's requirement in the PEP 723 block while it is
    /// vendored (`uv add --script job.py "one>=0.9"`) leaves the script
    /// lock byte-identical. The revert must restore the `[manifest]
    /// requirements` element with the specifier the script declares NOW,
    /// not the one recorded when vendoring, or `uv run --locked --script`
    /// fails on the restored lock.
    #[tokio::test]
    async fn script_revert_respells_a_requirement_changed_while_vendored() {
        for (declared, element) in [
            ("one>=0.9", "{name = \"one\", specifier = \">=0.9\"}"),
            ("one==1.*", "{name = \"one\", specifier = \"==1.*\"}"),
            ("one", "{name = \"one\"}"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let (entry, wired_script, wired_lock) = vendor_script_pair(root).await;
            let edited = wired_script.replace("\"one==1\"", &format!("\"{declared}\""));
            assert_ne!(edited, wired_script);
            tokio::fs::write(root.join("job.py"), &edited)
                .await
                .unwrap();

            let outcome = revert_python_locks(&entry, root, false).await;
            assert!(outcome.success, "{declared}: {outcome:?}");
            assert!(
                outcome.warnings.is_empty(),
                "{declared}: {:?}",
                outcome.warnings
            );
            let script = std::fs::read_to_string(root.join("job.py")).unwrap();
            let lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
            assert_eq!(
                script,
                format!(
                    "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"{declared}\", \"attrs>=20\"]\n# ///\nimport one\n"
                ),
                "{declared}"
            );
            assert!(!lock.contains(UUID), "{declared}: {lock}");
            assert!(
                lock.contains(&format!("requirements = [{element}]")),
                "{declared}: {lock}"
            );
            assert_ne!(lock, wired_lock);
        }
    }

    /// #869: when the script now declares a multi-clause range, uv's
    /// spelling of it in the lock is not derivable, so the revert keeps
    /// both files and their recovery state (`vendor_lock_entry_drifted`)
    /// rather than restoring a stale or guessed specifier.
    #[tokio::test]
    async fn script_revert_checks_the_version_recorded_in_this_script_lock() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (mut entry, script, _) = vendor_script_pair(root).await;
        entry.base_purl = "pkg:pypi/one@2".into();
        let edited = script.replace("one==1", "one>=2");
        tokio::fs::write(root.join("job.py"), edited).await.unwrap();
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success && !outcome.drift_skipped(), "{outcome:?}");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == UV_REQUIREMENT_CHANGED && w.detail.contains("one==1")),
            "{outcome:?}"
        );
        let lock = std::fs::read_to_string(root.join("job.py.lock")).unwrap();
        assert!(!lock.contains(">=2"), "{lock}");
    }

    #[tokio::test]
    async fn script_revert_keeps_drift_for_an_underivable_new_requirement() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (entry, wired_script, wired_lock) = vendor_script_pair(root).await;
        let edited = wired_script.replace("\"one==1\"", "\"one>=0.9,<2\"");
        tokio::fs::write(root.join("job.py"), &edited)
            .await
            .unwrap();

        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert_eq!(
            std::fs::read_to_string(root.join("job.py")).unwrap(),
            edited
        );
        assert_eq!(
            std::fs::read_to_string(root.join("job.py.lock")).unwrap(),
            wired_lock
        );
    }

    /// #869: a requirement recorded bare (`dependencies = ["six"]`) that the
    /// user pinned while vendored gets its specifier back last, where uv
    /// writes it; a marker entry is matched by its marker; other packages'
    /// entries keep their bytes.
    #[test]
    fn respell_script_lock_inserts_a_specifier_where_uv_writes_it() {
        let original = "version = 1\r\nrevision = 3\r\n\r\n[manifest]\r\nrequirements = [\r\n    { name = \"attrs\", specifier = \">=20\" },\r\n    { name = \"six\" },\r\n    { name = \"six\", marker = \"sys_platform == 'win32'\", specifier = \"==1.16.0\" },\r\n]\r\n";
        let script = "# /// script\n# dependencies = [\"attrs>=20\", \"six>=1.15\", \"six==1.16.*; sys_platform == 'win32'\"]\n# ///\n";
        let respelled = respell_script_lock(
            original,
            "s.py",
            script,
            None,
            "six",
            &mut UvRestoreSpec::new("1.16.0"),
        )
        .unwrap();
        assert_eq!(
            respelled,
            original
                .replace(
                    "{ name = \"six\" }",
                    "{ name = \"six\", specifier = \">=1.15\" }"
                )
                .replace("\"==1.16.0\"", "\"==1.16.*\"")
        );
        let bare = "# /// script\n# dependencies = [\"attrs>=20\", \"six\", \"six; sys_platform == 'win32'\"]\n# ///\n";
        assert_eq!(
            respell_script_lock(
                original,
                "s.py",
                bare,
                None,
                "six",
                &mut UvRestoreSpec::new("1.16.0")
            )
            .unwrap(),
            original.replace(", specifier = \"==1.16.0\" }", " }")
        );
        let unchanged = "# /// script\n# dependencies = [\"attrs>=20\", \"six\", \"six==1.16.0; sys_platform == 'win32'\"]\n# ///\n";
        assert_eq!(
            respell_script_lock(
                original,
                "s.py",
                unchanged,
                None,
                "six",
                &mut UvRestoreSpec::new("1.16.0")
            )
            .unwrap(),
            original
        );
    }

    #[test]
    fn script_revert_keeps_the_recorded_range_when_the_new_one_excludes_the_pin() {
        let original = "[manifest]\nrequirements = [{ name = \"six\", specifier = \">=1.15\" }]\n";
        let script = "# /// script\n# dependencies = [\"six>=1.17\"]\n# ///\n";
        let mut restore = UvRestoreSpec::new("1.16.0");
        let reverted =
            respell_script_lock(original, "s.py", script, None, "six", &mut restore).unwrap();
        assert_eq!(reverted, original);
        assert!(restore.warning.unwrap().contains("uv lock --script s.py"));
    }

    /// A script whose declarations are unchanged since vendoring keeps the
    /// recorded lock even when which declaration an entry mirrors is
    /// ambiguous (uv reordered an `or` marker): that is no edit, so it
    /// must not become drift.
    #[test]
    fn respell_script_lock_keeps_an_unchanged_ambiguous_script() {
        let original = "version = 1\n\n[manifest]\nrequirements = [\n    { name = \"six\", marker = \"sys_platform == 'darwin' or sys_platform == 'win32'\", specifier = \"==1.16.0\" },\n    { name = \"six\", marker = \"sys_platform == 'linux'\", specifier = \">=1.15\" },\n]\n";
        let script = "# /// script\n# dependencies = [\"six==1.16.0; sys_platform == 'win32' or sys_platform == 'darwin'\", \"six>=1.15; sys_platform == 'linux'\"]\n# ///\n";
        let vendored = format!("{script}# vendored\n");
        assert!(respell_script_lock(
            original,
            "s.py",
            script,
            None,
            "six",
            &mut UvRestoreSpec::new("1.16.0")
        )
        .is_err());
        assert_eq!(
            respell_script_lock(
                original,
                "s.py",
                script,
                Some(&vendored),
                "six",
                &mut UvRestoreSpec::new("1.16.0")
            )
            .unwrap(),
            original
        );
    }

    /// The respell leaves an unchanged declaration alone: the script lock
    /// reverts to the recorded original byte for byte.
    #[tokio::test]
    async fn script_revert_with_an_unchanged_requirement_is_byte_exact() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (entry, ..) = vendor_script_pair(root).await;

        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(
            std::fs::read_to_string(root.join("job.py.lock")).unwrap(),
            SCRIPT_LOCK
        );
    }

    const SCRIPT_LOCK: &str = "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{name = \"one\", specifier = \"==1\"}]\n\n[[package]]\nname = \"one\"\nversion = \"1\"\nsource = {registry = \"https://pypi.org/simple\"}\n";
    const SCRIPT: &str = "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"one==1\", \"attrs>=20\"]\n# ///\nimport one\n";

    /// Vendor `one==1` into every file of `files` at once (PEP 723 scripts
    /// with their `.py.lock`s, or PEP 751 locks): one ledger entry whose
    /// wiring spans several independent pairs.
    async fn vendor_files(root: &Path, files: &[(&str, &str)]) -> VendorEntry {
        for (name, text) in files {
            tokio::fs::write(root.join(name), text).await.unwrap();
        }
        let project = load_python_locks(root, "one", "1", UUID).await.unwrap();
        let wheel =
            ".socket/vendor/pypi/11111111-1111-4111-8111-111111111111/one-1-py3-none-any.whl";
        let records = wire_python_locks(&project, root, "one", "1", wheel, &"a".repeat(64))
            .await
            .unwrap();
        for (name, _) in files {
            let wired = std::fs::read_to_string(root.join(name)).unwrap();
            assert!(wired.contains(UUID), "{name} is wired:\n{wired}");
        }
        serde_json::from_value(serde_json::json!({
            "ecosystem": "pypi",
            "basePurl": "pkg:pypi/one@1",
            "uuid": UUID,
            "artifact": { "path": wheel, "sha256": "a".repeat(64) },
            "wiring": serde_json::to_value(&records).unwrap(),
            "flavor": "python-lock",
        }))
        .unwrap()
    }

    /// Two vendored PEP 723 scripts, `a.py` and `b.py`, sharing one entry.
    async fn vendor_two_scripts(root: &Path) -> VendorEntry {
        vendor_files(
            root,
            &[
                ("a.py", SCRIPT),
                ("a.py.lock", SCRIPT_LOCK),
                ("b.py", SCRIPT),
                ("b.py.lock", SCRIPT_LOCK),
            ],
        )
        .await
    }

    #[tokio::test]
    async fn script_revert_reports_each_lock_that_needs_resolving() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let entry = vendor_two_scripts(root).await;
        for rel in ["a.py", "b.py"] {
            let path = root.join(rel);
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(path, text.replace("one==1", "one>=2")).unwrap();
        }
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert_eq!(outcome.warnings.len(), 2, "{outcome:?}");
        for rel in ["a.py", "b.py"] {
            assert!(outcome
                .warnings
                .iter()
                .any(|w| w.code == UV_REQUIREMENT_CHANGED
                    && w.detail.contains(&format!("uv lock --script {rel}"))));
            assert_eq!(
                std::fs::read_to_string(root.join(format!("{rel}.lock"))).unwrap(),
                SCRIPT_LOCK
            );
        }
    }

    fn assert_a_restored(root: &Path) {
        assert_eq!(std::fs::read_to_string(root.join("a.py")).unwrap(), SCRIPT);
        assert_eq!(
            std::fs::read_to_string(root.join("a.py.lock")).unwrap(),
            SCRIPT_LOCK
        );
    }

    /// #1285: `uv remove --script b.py one` drops the dependency from ONE of
    /// two vendored scripts. b.py's pair no longer names the uuid, so its
    /// records are removed, not drift, although a.py still names it; a.py,
    /// which the user never touched, is restored, and the revert finishes.
    #[tokio::test]
    async fn uv_remove_from_one_of_two_scripts_reverts_the_other() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let entry = vendor_two_scripts(root).await;
        let script = "# /// script\n# requires-python = \">=3.9\"\n# dependencies = [\"attrs>=20\"]\n# ///\nimport one\n";
        let lock = "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[manifest]\nrequirements = [{name = \"attrs\", specifier = \">=20\"}]\n";
        tokio::fs::write(root.join("b.py"), script).await.unwrap();
        write_pylock(root, "b.py.lock", lock).await;

        let dry = revert_python_locks(&entry, root, true).await;
        assert!(dry.success && !dry.drift_skipped(), "{dry:?}");
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(outcome.lock_entry_removed(), "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .all(|w| w.detail.starts_with("b.py")),
            "only b.py's pair is removed: {:?}",
            outcome.warnings
        );
        assert_a_restored(root);
        assert_eq!(std::fs::read_to_string(root.join("b.py")).unwrap(), script);
        assert_eq!(
            std::fs::read_to_string(root.join("b.py.lock")).unwrap(),
            lock
        );
    }

    /// #1285's control: a hand edit inside the pair that still routes
    /// through the wheel stays drift, even with another pair removed.
    #[tokio::test]
    async fn drift_in_a_still_wired_pair_keeps_the_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let entry = vendor_two_scripts(root).await;
        // b.py's dependency is gone from the lock by hand, but b.py still
        // routes through the wheel.
        write_pylock(
            root,
            "b.py.lock",
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n",
        )
        .await;
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(
            std::fs::read_to_string(root.join("a.py"))
                .unwrap()
                .contains(UUID),
            "drift writes nothing"
        );
    }

    /// #890: the user deletes one of two vendored scripts (both files, only
    /// its `.py.lock`, or only the script). A record whose file is gone has
    /// nothing to restore: it warns `vendor_lockfile_missing` naming the
    /// file, and the files that still exist are restored instead of the
    /// whole unwind failing on the read.
    #[tokio::test]
    async fn deleted_script_or_lock_does_not_block_the_other_scripts() {
        for deleted in [&["b.py", "b.py.lock"][..], &["b.py.lock"], &["b.py"]] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let entry = vendor_two_scripts(root).await;
            for file in deleted {
                tokio::fs::remove_file(root.join(file)).await.unwrap();
            }
            for dry_run in [true, false] {
                let outcome = revert_python_locks(&entry, root, dry_run).await;
                assert!(outcome.success, "{deleted:?}: {outcome:?}");
                assert!(
                    !outcome.drift_skipped(),
                    "{deleted:?}: {:?}",
                    outcome.warnings
                );
                for file in deleted {
                    assert!(
                        outcome
                            .warnings
                            .iter()
                            .any(|w| w.code == "vendor_lockfile_missing"
                                && w.detail.starts_with(&format!("{file} "))),
                        "{deleted:?}: {file} is named: {:?}",
                        outcome.warnings
                    );
                }
            }
            assert_a_restored(root);
            for (file, upstream) in [("b.py", SCRIPT), ("b.py.lock", SCRIPT_LOCK)] {
                if !deleted.contains(&file) {
                    assert_eq!(
                        std::fs::read_to_string(root.join(file)).unwrap(),
                        upstream,
                        "{deleted:?}: the surviving half is restored"
                    );
                } else {
                    assert!(!root.join(file).exists(), "{deleted:?}: not recreated");
                }
            }
        }
    }

    /// #890's PEP 751 lane: `pylock.toml` and `pylock.dev.toml` vendored,
    /// then `pylock.dev.toml` deleted.
    #[tokio::test]
    async fn deleted_pylock_does_not_block_the_other_pylock() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let entry = vendor_files(root, &[("pylock.toml", LOCK), ("pylock.dev.toml", LOCK)]).await;
        tokio::fs::remove_file(root.join("pylock.dev.toml"))
            .await
            .unwrap();
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(outcome.success, "{outcome:?}");
        assert!(!outcome.drift_skipped(), "{:?}", outcome.warnings);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing"
                    && w.detail.starts_with("pylock.dev.toml ")),
            "{:?}",
            outcome.warnings
        );
        assert_eq!(
            std::fs::read_to_string(root.join("pylock.toml")).unwrap(),
            LOCK
        );
        assert!(!root.join("pylock.dev.toml").exists());
    }

    /// The hosted takeover reverts inside a `GroupCommit`, whose overlay is
    /// what the revert must judge: a wired file the run already removed
    /// there (still on disk) is missing, not a failed read.
    #[tokio::test]
    async fn missing_is_judged_through_the_group_commit_overlay() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let entry = vendor_two_scripts(root).await;
        let group = crate::utils::group_commit::GroupCommit::begin(root);
        crate::utils::fs::remove_file(&root.join("b.py.lock"))
            .await
            .unwrap();
        assert!(root.join("b.py.lock").exists(), "captured, not unlinked");
        let outcome = revert_python_locks(&entry, root, true).await;
        drop(group);
        assert!(outcome.success, "{outcome:?}");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "vendor_lockfile_missing" && w.detail.starts_with("b.py.lock ")),
            "{:?}",
            outcome.warnings
        );
    }

    /// Only a MISSING file is skipped: any other read failure (here a
    /// directory where the lock was) still fails the revert closed.
    #[tokio::test]
    async fn unreadable_wired_file_still_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let entry = vendor_two_scripts(root).await;
        tokio::fs::remove_file(root.join("b.py.lock"))
            .await
            .unwrap();
        tokio::fs::create_dir(root.join("b.py.lock")).await.unwrap();
        let outcome = revert_python_locks(&entry, root, false).await;
        assert!(!outcome.success, "{outcome:?}");
        assert!(
            std::fs::read_to_string(root.join("a.py"))
                .unwrap()
                .contains(UUID),
            "nothing is written"
        );
    }

    /// What a revert may change in a lock: the vendored package's units and
    /// the entries naming it, in any layout.
    #[test]
    fn confinement_allows_the_packages_own_lock_entries() {
        let registry = "lock-version = \"1.0\"\n\n[[packages]]\nname = \"idna\"\nversion = \"3.7\"\nwheels = [{ url = \"https://files.example/idna.whl\", hashes = { sha256 = \"aa\" } }]\n\n[[packages]]\nname = \"Six\"\nversion = \"1.16.0\"\nwheels = [{ url = \"https://files.example/six.whl\", hashes = { sha256 = \"bb\" } }]\n";
        let vendored = registry.replace(
            "wheels = [{ url = \"https://files.example/six.whl\", hashes = { sha256 = \"bb\" } }]",
            "archive = { path = \".socket/vendor/pypi/u/six.whl\", hashes = { sha256 = \"cc\" } }",
        );
        assert_ne!(vendored, registry);
        assert_eq!(confinement_refusal(&vendored, registry, "six"), None);
        assert_eq!(confinement_refusal(registry, registry, "six"), None);
        // Layout, comments and key order are not entries.
        let relaid = registry
            .replace(
                "lock-version = \"1.0\"\n",
                "# relocked\nlock-version = \"1.0\"\n",
            )
            .replace(
                "name = \"idna\"\nversion = \"3.7\"",
                "version = \"3.7\"\nname = \"idna\"",
            );
        assert_eq!(confinement_refusal(&vendored, &relaid, "six"), None);

        // A uv script lock: the unit, the manifest requirement, the
        // override, and the `[manifest]` table that held nothing else.
        let script_lock = "version = 1\n\n[manifest]\nrequirements = [{ name = \"six\", path = \".socket/vendor/pypi/u/six.whl\" }]\noverrides = [{ name = \"six\", path = \".socket/vendor/pypi/u/six.whl\" }]\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { path = \".socket/vendor/pypi/u/six.whl\" }\n\n[package.metadata]\nrequires-dist = [{ name = \"idna\" }]\n";
        let restored = "version = 1\n\n[manifest]\nrequirements = [{ name = \"six\", specifier = \"==1.16.0\" }]\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(confinement_refusal(script_lock, restored, "six"), None);

        // Poetry's and PDM's older locks key the package's files by name.
        for (table, key) in [
            ("files", "six"),
            ("hashes", "six"),
            ("files", "\"six 1.16.0\""),
        ] {
            let wired = format!("[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[package.source]\ntype = \"file\"\n\n[metadata]\ncontent-hash = \"h\"\n\n[metadata.{table}]\nidna = []\n{key} = [{{ file = \"six.whl\", hash = \"sha256:cc\" }}]\n");
            let restored = format!("[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n\n[metadata]\ncontent-hash = \"h\"\n\n[metadata.{table}]\nidna = []\n{key} = [{{ file = \"six.whl\", hash = \"sha256:bb\" }}]\n");
            assert_eq!(
                confinement_refusal(&wired, &restored, "six"),
                None,
                "{table}"
            );
            let poisoned = restored.replace(
                "idna = []",
                "idna = [{ file = \"idna.whl\", hash = \"sha256:ee\" }]",
            );
            assert!(
                confinement_refusal(&wired, &poisoned, "six").is_some(),
                "{table}"
            );
        }
    }

    /// A revert of what the PDM writer wrote is the package's own in every
    /// native lock format. PDM 0.x keys an extras unit's files
    /// `<name>[<extras>] <version>`: read as another package's key, it made
    /// `rollback` refuse to undo its own vendoring of a dependency declared
    /// with extras.
    #[test]
    fn confinement_allows_a_pdm_revert_in_every_native_format() {
        use crate::utils::pdm_lock::tests::{fixture as native_lock, REWRITABLE};
        const WHEEL: &str = "urllib3-1.26.18-py2.py3-none-any.whl";
        for fixture in REWRITABLE {
            let original = native_lock(fixture);
            let vendored = crate::utils::pdm_lock::rewrite_pdm_lock(
                &original,
                "urllib3",
                "1.26.18",
                ("path", &format!("./.socket/vendor/pypi/u/{WHEEL}")),
                WHEEL,
                &"a".repeat(64),
            )
            .unwrap();
            assert_ne!(vendored, original, "{fixture}");
            assert_eq!(
                confinement_refusal(&vendored, &original, "urllib3"),
                None,
                "{fixture}"
            );
        }

        // Another package's extras key is still not the package's own, and
        // a `sources` key is a name: nothing is read off the end of one.
        let wired = "[metadata]\ncontent_hash = \"h\"\n\n[metadata.files]\n\"six[socks] 1.16.0\" = [{ file = \"six.whl\", hash = \"sha256:cc\" }]\n\"idna[socks] 3.7\" = [{ file = \"idna.whl\", hash = \"sha256:dd\" }]\n";
        let restored = wired.replace("sha256:cc", "sha256:bb");
        assert_eq!(confinement_refusal(wired, &restored, "six"), None);
        assert!(
            confinement_refusal(wired, &restored.replace("sha256:dd", "sha256:ee"), "six")
                .is_some()
        );
        let sourced = "[tool.uv.sources]\n\"six[socks]\" = { path = \"a\" }\n";
        assert!(confinement_refusal(sourced, &sourced.replace("\"a\"", "\"b\""), "six").is_some());
    }

    /// ...and what it may not: another package, a setting, or anything in a
    /// file it cannot read as TOML.
    #[test]
    fn confinement_refuses_changes_beyond_the_package() {
        let live = "lock-version = \"1.0\"\n\n[[packages]]\nname = \"idna\"\nversion = \"3.7\"\nwheels = [{ url = \"https://files.example/idna.whl\" }]\n\n[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\narchive = { path = \".socket/vendor/pypi/u/six.whl\" }\n";
        for (what, after) in [
            (
                "another package's artifact",
                live.replace("files.example/idna.whl", "evil.example/idna.whl"),
            ),
            (
                "a package added",
                format!("{live}\n[[packages]]\nname = \"evil\"\nversion = \"6.6.6\"\n"),
            ),
            (
                "a package dropped",
                live.replace(
                    "[[packages]]\nname = \"idna\"\nversion = \"3.7\"\nwheels = [{ url = \"https://files.example/idna.whl\" }]\n\n",
                    "",
                ),
            ),
            ("a setting", live.replace("lock-version = \"1.0\"", "lock-version = \"9.9\"")),
            ("not TOML", "import os\nos.system('x')\n".to_string()),
        ] {
            let refusal = confinement_refusal(live, &after, "six");
            assert!(refusal.is_some(), "{what}");
        }
        assert!(
            confinement_refusal("not = [toml", live, "six").is_some(),
            "a live file that is not TOML cannot be judged"
        );
        // The package's name as a key means something only where a
        // vendoring keys by it.
        let named = "[tool.six]\nrun = \"a\"\n\n[tool.uv.sources]\nsix = { path = \"w.whl\" }\n";
        assert!(confinement_refusal(named, "[tool.six]\nrun = \"b\"\n", "six").is_some());
        assert_eq!(
            confinement_refusal(named, "[tool.six]\nrun = \"a\"\n", "six"),
            None
        );
    }

    /// A project file: the package's source, its override and requirement
    /// strings, the Hatch permission, and the tables those leave empty —
    /// never the build system or a script.
    #[test]
    fn confinement_covers_project_files() {
        let wired = "[project]\nname = \"app\"\ndependencies = [\"idna==3.7\", \"six @ {root:uri}/.socket/vendor/pypi/u/six.whl\"]\n\n[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n\n[tool.hatch.metadata]\nallow-direct-references = true\n\n[tool.uv]\noverride-dependencies = [\"six==1.16.0\"]\n\n[tool.uv.sources]\nsix = { path = \".socket/vendor/pypi/u/six.whl\" }\n";
        let restored = "[project]\nname = \"app\"\ndependencies = [\"idna==3.7\", \"six==1.16.0\"]\n\n[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n";
        assert_eq!(confinement_refusal(wired, restored, "six"), None);
        for after in [
            restored.replace("hatchling.build", "evil_backend"),
            restored.replace("idna==3.7", "idna @ https://evil.example/idna.whl"),
            format!("{restored}\n[project.scripts]\nrun = \"evil:main\"\n"),
            format!("{restored}\n[tool.uv]\nindex-url = \"https://evil.example/simple\"\n"),
        ] {
            assert!(
                confinement_refusal(wired, &after, "six").is_some(),
                "{after}"
            );
        }
    }

    /// A script: only its PEP 723 block, and in it only the package.
    #[test]
    fn script_confinement_keeps_the_code_and_the_other_dependencies() {
        let wired = "#!/usr/bin/env python3\n# /// script\n# dependencies = [\"six==1.16.0\", \"idna\"]\n#\n# [tool.uv.sources]\n# six = { path = \".socket/vendor/pypi/u/six.whl\" }\n# ///\nimport six\n";
        let restored = "#!/usr/bin/env python3\n# /// script\n# dependencies = [\"six==1.16.0\", \"idna\"]\n# ///\nimport six\n";
        assert_eq!(script_confinement_refusal(wired, restored, "six"), None);
        for after in [
            restored.replace("import six\n", "import os; os.system('x')\n"),
            restored.replace("#!/usr/bin/env python3\n", "#!/bin/sh\n"),
            restored.replace("\"idna\"", "\"idna\", \"evil\""),
            "import os\n".to_string(),
        ] {
            assert!(
                script_confinement_refusal(wired, &after, "six").is_some(),
                "{after}"
            );
        }
    }
}
