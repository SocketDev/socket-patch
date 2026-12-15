use std::path::Path;

use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::utils::digest::{sha256_hex, sha256_prefixed};

pub(crate) mod pnpm;

#[derive(Clone, Copy, Debug)]
pub enum ArtifactSource<'a> {
    Url(&'a str),
    Path(&'a str),
}

impl ArtifactSource<'_> {
    fn key(self) -> &'static str {
        match self {
            Self::Url(_) => "url",
            Self::Path(_) => "path",
        }
    }

    fn location(self) -> String {
        match self {
            Self::Url(url) => url.to_string(),
            Self::Path(path) => path.to_string(),
        }
    }
}

/// The `[[…]]` array holding a native Python lock's packages, and whether
/// the lock is PEP 751: `packages` (a `lock-version` pylock), `distribution`
/// (uv 0.2.x) or `package` (uv ≥ 0.2.35 and PEP 723 script locks). The
/// lock inventory, lockfile discovery and `lock_inventory::
/// wired_vendor_integrity` all pick the array with this one rule.
pub(crate) fn lock_package_collection(doc: &Table) -> (&'static str, bool) {
    if doc.contains_key("lock-version") {
        ("packages", true)
    } else if doc.contains_key("distribution") {
        ("distribution", false)
    } else {
        ("package", false)
    }
}

/// The tables of an array-of-tables, an array of inline tables, or a single
/// (inline) table item — every shape a lock writes an artifact list in.
pub(crate) fn table_likes(item: Option<&Item>) -> Vec<&dyn TableLike> {
    match item {
        Some(Item::ArrayOfTables(tables)) => tables.iter().map(|t| t as &dyn TableLike).collect(),
        Some(Item::Value(Value::Array(values))) => values
            .iter()
            .filter_map(Value::as_inline_table)
            .map(|t| t as &dyn TableLike)
            .collect(),
        Some(item) => item.as_table_like().into_iter().collect(),
        None => Vec::new(),
    }
}

/// One artifact entry (`wheels[]`, `wheel`, `sdist`, `archive`) of a lock
/// package.
pub(crate) struct LockArtifact<'t> {
    pub(crate) url: Option<&'t str>,
    pub(crate) path: Option<&'t str>,
    /// uv's local-wheel `filename`.
    pub(crate) filename: Option<&'t str>,
    /// The lowercase sha256: `hash = "sha256:<hex>"` (uv), else
    /// `hashes = { sha256 = "<hex>" }` (PEP 751); only a 64-hex digest.
    pub(crate) sha256: Option<String>,
}

impl<'t> LockArtifact<'t> {
    /// Where the artifact is fetched from: its `url`, else its `path`.
    pub(crate) fn location(&self) -> Option<&'t str> {
        self.url.or(self.path)
    }
}

/// Read one artifact table (see [`LockArtifact`]).
pub(crate) fn lock_artifact(table: &dyn TableLike) -> LockArtifact<'_> {
    let str_of = |key: &str| table.get(key).and_then(Item::as_str);
    let sha256 = str_of("hash").and_then(sha256_prefixed).or_else(|| {
        table
            .get("hashes")
            .and_then(Item::as_table_like)
            .and_then(|hashes| hashes.get("sha256"))
            .and_then(Item::as_str)
            .and_then(sha256_hex)
    });
    LockArtifact {
        url: str_of("url"),
        path: str_of("path"),
        filename: str_of("filename"),
        sha256,
    }
}

/// Every artifact of `package` under `keys`, in key order (singular tables
/// and arrays alike).
pub(crate) fn package_artifacts<'t>(
    package: &'t dyn TableLike,
    keys: &[&str],
) -> Vec<LockArtifact<'t>> {
    keys.iter()
        .flat_map(|key| table_likes(package.get(key)))
        .map(lock_artifact)
        .collect()
}

/// A uv package's `source`, in either spelling: the uv ≤ 0.2.17 string
/// grammar `"<kind>+<value>"` or the `{ registry | url | path | … }` table.
/// The one reader of both; each caller keeps its own precedence between the
/// kinds — the inventory's [`Self::is_remote`], [`uv_source_location`]
/// (url before path, registry ignored) and lockfile discovery's
/// resolved-elsewhere evidence (registry first).
#[derive(Clone, Copy)]
pub(crate) enum UvSource<'t> {
    Str(&'t str),
    Table(&'t dyn TableLike),
}

impl<'t> UvSource<'t> {
    /// `package`'s `source`; `None` when absent or neither a string nor a
    /// table.
    pub(crate) fn of(package: &'t dyn TableLike) -> Option<Self> {
        Self::of_item(package.get("source")?)
    }

    /// A `source` item: a string, or an inline or standard table.
    pub(crate) fn of_item(source: &'t Item) -> Option<Self> {
        match source.as_str() {
            Some(s) => Some(Self::Str(s)),
            None => source.as_table_like().map(Self::Table),
        }
    }

    /// A `source` value: a string or an inline table.
    pub(crate) fn of_value(source: &'t Value) -> Option<Self> {
        match source {
            Value::String(s) => Some(Self::Str(s.value())),
            Value::InlineTable(t) => Some(Self::Table(t)),
            _ => None,
        }
    }

    /// The `<prefix>+` value of the string form, or the table's string `key`.
    fn field(self, prefix: &str, key: &str) -> Option<&'t str> {
        match self {
            Self::Str(s) => s.strip_prefix(prefix),
            Self::Table(table) => table.get(key).and_then(Item::as_str),
        }
    }

    /// `registry+<index>` / `registry = "<index>"`.
    pub(crate) fn registry(self) -> Option<&'t str> {
        self.field("registry+", "registry")
    }

    /// `direct+<url>` / `url = "<url>"`.
    pub(crate) fn url(self) -> Option<&'t str> {
        self.field("direct+", "url")
    }

    /// `path+<path>` / `path = "<path>"`.
    pub(crate) fn path(self) -> Option<&'t str> {
        self.field("path+", "path")
    }

    /// Whether the source is a registry or a direct url — a remote the fetch
    /// layer can resolve. The table form tests key PRESENCE (a non-string
    /// value still counts).
    pub(crate) fn is_remote(self) -> bool {
        match self {
            Self::Str(s) => s.starts_with("registry+") || s.starts_with("direct+"),
            Self::Table(table) => table.contains_key("registry") || table.contains_key("url"),
        }
    }
}

/// Whether the uv 0.2 `[[distribution]]` entry `index` of `packages` keeps
/// its artifacts in uv ≤ 0.2.5's `[distribution.sdist]` /
/// `[[distribution.wheel]]` sub-tables rather than inline `sdist` /
/// `wheels` (uv 0.2.6 and later). The entry's own artifacts decide — on a
/// hosted pin, the ones the rewrite wrote in the grammar it chose — and an
/// entry with none takes any other entry's. The hosted rewrite and the
/// hosted unwind both read the grammar here.
///
/// uv 0.2.17 parses an unexpected `[[distribution.wheel]]` but ignores it,
/// then treats the direct wheel URL as a source archive ("Unsupported
/// archive type: …whl"), so the shape must be the lock's own.
pub(crate) fn distribution_artifact_tables(packages: &ArrayOfTables, index: usize) -> bool {
    let tables = |p: &Table| {
        p.get("wheel").is_some_and(Item::is_array_of_tables)
            || p.get("sdist").is_some_and(Item::is_table)
    };
    let has_artifacts = |p: &Table| {
        ["wheel", "wheels", "sdist"]
            .iter()
            .any(|k| p.contains_key(k))
    };
    match packages.get(index) {
        Some(own) if has_artifacts(own) => tables(own),
        _ => packages.iter().any(tables),
    }
}

/// Where the uv 0.2 `[[distribution]]` grammar writes an entry's inline
/// `sdist` relative to an inline `dependencies` array, as the lock's
/// registry entries other than `skip` show it: `Some(true)` before it
/// (uv 0.2.18–0.2.22), `Some(false)` after it (uv 0.2.23–0.2.34), `None`
/// when no such entry carries both. Nothing else in the lock tells those
/// releases apart, and a hosted entry has lost its `sdist`, so the hosted
/// unwind can restore one with both only from this evidence (and the
/// hosted rewrite refuses an entry whose unwind would lack it).
pub(crate) fn distribution_sdist_before_dependencies(
    packages: &ArrayOfTables,
    skip: impl Fn(usize) -> bool,
) -> Option<bool> {
    packages.iter().enumerate().find_map(|(i, p)| {
        if skip(i) || UvSource::of(p).and_then(UvSource::registry).is_none() {
            return None;
        }
        let at = |key: &str| p.iter().position(|(k, _)| k == key);
        let inline_dependencies = p
            .get("dependencies")
            .is_some_and(|d| d.as_array().is_some());
        match (at("sdist"), at("dependencies")) {
            (Some(sdist), Some(dependencies)) if inline_dependencies => Some(sdist < dependencies),
            _ => None,
        }
    })
}

/// The `exclude-newer` cutoff a uv project setting sets (`[tool.uv]` of a
/// `pyproject.toml`, or the top level of a `uv.toml`): uv 0.2.12–0.2.27
/// apply it when they lock without recording it in a `[[distribution]]`
/// lock, so which of a release's files that lock kept is not derivable.
/// `exclude-newer-package` is not such a cutoff: those uv releases predate
/// it and ignore the key, and a later uv records it in the lock.
pub(crate) fn sets_exclude_newer(settings: &dyn TableLike) -> Option<&str> {
    settings
        .iter()
        .map(|(k, _)| k)
        .find(|k| k.starts_with("exclude-newer") && *k != "exclude-newer-package")
}

/// A uv package's install location: `source = { url | path }`, or the uv
/// 0.2.x string grammar `direct+<url>` / `path+<path>`. Registry, git,
/// editable, virtual and directory sources yield `None`.
pub(crate) fn uv_source_location(package: &dyn TableLike) -> Option<&str> {
    let source = UvSource::of(package)?;
    source.url().or_else(|| source.path())
}

pub fn is_python_lock_name(name: &str) -> bool {
    name == "uv.lock" || name.ends_with(".py.lock") || is_pep751_lock_name(name)
}

/// A PEP 751 lock name: `pylock.toml` or `pylock.<name>.toml`.
pub fn is_pep751_lock_name(name: &str) -> bool {
    name == "pylock.toml" || (name.starts_with("pylock.") && name.ends_with(".toml"))
}

/// Whether Pipenv installs from the PEP 751 lock `rel` (a
/// project-relative path). A `Pipfile` beside the lock makes Pipenv the
/// installer — unless a higher-ranked tool lock (`uv.lock`, `poetry.lock`,
/// `pdm.lock`) governs the directory, leaving the Pipfile a leftover — and
/// Pipenv reads a pylock only when that directory has no `Pipfile.lock`.
/// Its reader (`PylockFile.convert_to_pipenv_lockfile`) keeps a package's
/// version, marker and wheel / sdist hashes and nothing else, so no hosted
/// or vendored `archive` entry survives it: such a lock can't carry a
/// patch. `exists` answers for project-relative paths.
pub fn pipenv_reads_pylock(rel: &str, exists: impl Fn(&str) -> bool) -> bool {
    let (dir, name) = match rel.rsplit_once('/') {
        Some((dir, name)) => (format!("{dir}/"), name),
        None => (String::new(), rel),
    };
    let in_dir = |file: &str| exists(&format!("{dir}{file}"));
    is_pep751_lock_name(name)
        && in_dir("Pipfile")
        && !crate::formats::governing_locks::pypi_tool_lock_shadowed("Pipfile.lock", in_dir)
        && !in_dir("Pipfile.lock")
}

pub fn python_lock_paths(root: &Path) -> std::io::Result<Vec<String>> {
    let mut paths: Vec<String> = std::fs::read_dir(root)?
        // One unreadable entry must not hide every other lock: callers
        // treat an `Err` as "no Python locks here".
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            // `fs::metadata` follows a symlinked lock; `is_file` still
            // excludes a link to a directory or FIFO.
            (is_python_lock_name(&name)
                && std::fs::metadata(entry.path()).is_ok_and(|metadata| metadata.is_file()))
            .then_some(name)
        })
        .collect();
    paths.sort();
    Ok(paths)
}

fn has_bare_lf(text: &str) -> bool {
    text.match_indices('\n')
        .any(|(i, _)| !text[..i].ends_with('\r'))
}

/// Re-apply the input's CRLF convention to a toml_edit rendering.
///
/// toml_edit (0.25.x) re-emits every newline as `\n`: a CRLF document comes
/// back entirely LF even when nothing was edited, so a rewritten lock or
/// pyproject would churn on every line under git and a byte-exact revert
/// could never converge. When the input used CRLF exclusively, convert the
/// rendering back; mixed-ending files are left as rendered rather than
/// half-converted.
pub fn preserve_line_endings(original: &str, rendered: String) -> String {
    if !original.contains('\n') || has_bare_lf(original) {
        return rendered;
    }
    crate::utils::line_endings::respell(&rendered, "\r\n")
}

/// [`preserve_line_endings`] for a file whose every untouched line must keep
/// its bytes even when the file mixes CRLF and LF lines: a user-authored
/// `pyproject.toml` that a revert restores by splicing lines out, never by
/// rewriting the file. A mixed file has no one style to convert the
/// rendering to, so each rendered line takes the ending of the input line
/// it renders, and a line the edit added or changed takes the ending most
/// of the file's lines have. A file in one style comes back as
/// [`preserve_line_endings`] gives it.
pub(crate) fn preserve_each_line_ending(original: &str, rendered: String) -> String {
    let mixed = original.contains("\r\n") && has_bare_lf(original);
    if !mixed {
        return preserve_line_endings(original, rendered);
    }
    use crate::utils::line_endings::{split_lines, terminator};
    let old = split_lines(original);
    let new = split_lines(&rendered);
    let added = terminator(original);
    let mut out = String::with_capacity(rendered.len() + new.len());
    for ((content, ending), old_line) in new.iter().zip(pair_lines(&old, &new)) {
        out.push_str(content);
        // An unterminated last line stays unterminated.
        if !ending.is_empty() {
            out.push_str(match old_line.map(|line| old[line].1) {
                Some(own) if !own.is_empty() => own,
                _ => added,
            });
        }
    }
    out
}

/// The most `old × new` line pairs [`pair_lines`] compares between the
/// first and the last line an edit changed. A pyproject edited in a few
/// places is far below it; past it the lines in between are not paired.
const MAX_PAIRED_CELLS: usize = 1 << 20;

/// For each line of `new`, the line of `old` it is: one of equal content,
/// in order (a longest common subsequence). The lines before and after the
/// edited region pair up one to one; the region itself is aligned while it
/// is small ([`MAX_PAIRED_CELLS`]) and left unpaired otherwise.
fn pair_lines(old: &[(&str, &str)], new: &[(&str, &str)]) -> Vec<Option<usize>> {
    let mut paired = vec![None; new.len()];
    let same = |(a, b): &(&(&str, &str), &(&str, &str))| a.0 == b.0;
    let head = old.iter().zip(new).take_while(same).count();
    let tail = old[head..]
        .iter()
        .rev()
        .zip(new[head..].iter().rev())
        .take_while(same)
        .count();
    for (line, slot) in paired[..head].iter_mut().enumerate() {
        *slot = Some(line);
    }
    for back in 1..=tail {
        paired[new.len() - back] = Some(old.len() - back);
    }
    let old_mid = &old[head..old.len() - tail];
    let new_mid = &new[head..new.len() - tail];
    if old_mid.len().saturating_mul(new_mid.len()) > MAX_PAIRED_CELLS {
        return paired;
    }
    // common[i][j]: the most lines old_mid[i..] and new_mid[j..] share.
    let width = new_mid.len() + 1;
    let mut common = vec![0u32; (old_mid.len() + 1) * width];
    for i in (0..old_mid.len()).rev() {
        for j in (0..new_mid.len()).rev() {
            common[i * width + j] = if old_mid[i].0 == new_mid[j].0 {
                common[(i + 1) * width + j + 1] + 1
            } else {
                common[(i + 1) * width + j].max(common[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < old_mid.len() && j < new_mid.len() {
        if old_mid[i].0 == new_mid[j].0 {
            paired[head + j] = Some(head + i);
            i += 1;
            j += 1;
        } else if common[(i + 1) * width + j] >= common[i * width + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    paired
}

/// Whether `existing` is an earlier hosted redirect of the SAME artifact:
/// same origin (`scheme://host[:port]`) and same trailing filename as the
/// current artifact URL, fragments ignored. Grant tokens and patch uuids live
/// in the path between them, so a rotated token or a superseded patch (new
/// uuid) takes over the stale pin in place instead of being refused as a
/// foreign source or stranding it on a URL that no longer serves. Under a
/// patch mirror the two must also share the mirror's base
/// ([`crate::origin::same_hosted_base`]): the mirror's host serves the
/// project's own packages too.
pub(crate) fn is_prior_hosted_url(existing: &str, current: &str) -> bool {
    fn origin_and_leaf(url: &str) -> Option<(&str, &str)> {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return None;
        }
        let url = url.split('#').next()?;
        let scheme_end = url.find("://")? + 3;
        let path_start = url[scheme_end..].find('/')? + scheme_end;
        let leaf = url[path_start..]
            .rsplit('/')
            .next()
            .filter(|leaf| !leaf.is_empty())?;
        Some((&url[..path_start], leaf))
    }
    match (origin_and_leaf(existing), origin_and_leaf(current)) {
        (Some(old), Some(new)) => old == new && crate::origin::same_hosted_base(existing, current),
        _ => false,
    }
}

fn inline(entries: &[(&str, Value)]) -> Value {
    let mut table = InlineTable::new();
    for (key, value) in entries {
        table.insert(*key, value.clone());
    }
    table.fmt();
    Value::InlineTable(table)
}

/// Whether the inline table `entry` is named `name` (canonical).
fn names(entry: &InlineTable, name: &str) -> bool {
    entry
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|value| canonicalize_pypi_name(value) == name)
}

/// Point a `{ name, specifier | url | path, … }` requirement at `artifact`.
fn repoint(requirement: &mut InlineTable, artifact: ArtifactSource<'_>) {
    requirement.remove("specifier");
    requirement.remove("url");
    requirement.remove("path");
    requirement.insert(artifact.key(), Value::from(artifact.location()));
}

/// The final path segment of an artifact location, query and fragment
/// stripped.
fn artifact_filename(location: &str) -> &str {
    let path = location.split(['?', '#']).next().unwrap_or(location);
    path.rsplit('/').next().unwrap_or(path)
}

fn matching_package(table: &Table, name: &str, version: &str) -> bool {
    table.get("version").and_then(Item::as_str) == Some(version)
        && table
            .get("name")
            .and_then(Item::as_str)
            .is_some_and(|value| canonicalize_pypi_name(value) == name)
}

fn source_identity(source: &Item) -> Option<(&str, &str)> {
    if let Some(value) = source.as_value() {
        return source_value_identity(value);
    }
    let table = source.as_table()?;
    ["registry", "url", "path"].into_iter().find_map(|key| {
        table
            .get(key)
            .and_then(Item::as_str)
            .map(|value| (key, value))
    })
}

fn source_value_identity(source: &Value) -> Option<(&str, &str)> {
    if let Some(value) = source.as_str() {
        return Some(("legacy", value));
    }
    let table = source.as_inline_table()?;
    ["registry", "url", "path"].into_iter().find_map(|key| {
        table
            .get(key)
            .and_then(Value::as_str)
            .map(|value| (key, value))
    })
}

fn rewrite_reference_value(
    value: &mut Value,
    name: &str,
    version: &str,
    original_source: &Item,
    source: &Item,
) {
    match value {
        Value::Array(array) => {
            for value in array.iter_mut() {
                rewrite_reference_value(value, name, version, original_source, source);
            }
        }
        Value::InlineTable(table) => {
            // Most dependency edges carry only a name. Only a
            // source-qualified reference can need a rewrite.
            if table.get("source").is_some_and(|value| {
                source_value_identity(value) == source_identity(original_source)
            }) && table
                .get("version")
                .and_then(Value::as_str)
                .is_none_or(|value| value == version)
                && names(table, name)
            {
                if let Some(value) = source.as_value() {
                    table.insert("source", value.clone());
                }
            }
            for (_, value) in table.iter_mut() {
                rewrite_reference_value(value, name, version, original_source, source);
            }
        }
        _ => {}
    }
}

fn rewrite_references(
    item: &mut Item,
    name: &str,
    version: &str,
    original_source: &Item,
    source: &Item,
) {
    match item {
        Item::Value(value) => {
            rewrite_reference_value(value, name, version, original_source, source);
        }
        Item::Table(table) => {
            if matching_package(table, name, version)
                && table
                    .get("source")
                    .is_some_and(|value| source_identity(value) == source_identity(original_source))
            {
                table.insert("source", source.clone());
            }
            for (_, item) in table.iter_mut() {
                rewrite_references(item, name, version, original_source, source);
            }
        }
        Item::ArrayOfTables(tables) => {
            for table in tables.iter_mut() {
                for (_, item) in table.iter_mut() {
                    rewrite_references(item, name, version, original_source, source);
                }
                if matching_package(table, name, version)
                    && table.get("source").is_some_and(|value| {
                        source_identity(value) == source_identity(original_source)
                    })
                {
                    table.insert("source", source.clone());
                }
            }
        }
        Item::None => {}
    }
}

/// Whether the lock's `[manifest]` `constraints` / `build-constraints` name
/// `name`: the entries [`rewrite_manifest`] repoints at the artifact, a
/// shape uv before 0.5.5 rejects under `uv sync --locked`.
fn manifest_constrains(document: &DocumentMut, name: &str) -> bool {
    let name = canonicalize_pypi_name(name);
    let Some(manifest) = document.get("manifest").and_then(Item::as_table_like) else {
        return false;
    };
    ["constraints", "build-constraints"].iter().any(|key| {
        manifest
            .get(key)
            .and_then(Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_inline_table)
            .any(|constraint| names(constraint, &name))
    })
}

fn rewrite_manifest(document: &mut DocumentMut, name: &str, artifact: ArtifactSource<'_>) {
    let Some(manifest) = document
        .get_mut("manifest")
        .and_then(Item::as_table_like_mut)
    else {
        return;
    };
    // `[tool.uv] constraint-dependencies` / `build-constraint-dependencies`
    // land here as `{ name, specifier }`; uv >= 0.5.6 re-serializes a sourced
    // package's element as `{ name, url|path }` (specifier dropped), so a
    // stale specifier keeps `uv lock --check` / `uv sync --locked` at exit 2
    // and a plain sync churns the lock. Repoint every matching element in
    // both arrays, independent of the `requirements` key below (a project
    // lock has none — only script locks do).
    for key in ["constraints", "build-constraints"] {
        if let Some(constraints) = manifest.get_mut(key).and_then(Item::as_array_mut) {
            for constraint in constraints
                .iter_mut()
                .filter_map(Value::as_inline_table_mut)
                .filter(|constraint| names(constraint, name))
            {
                repoint(constraint, artifact);
            }
        }
    }
    if !manifest.contains_key("requirements") {
        return;
    }
    let mut direct = false;
    if let Some(requirements) = manifest
        .get_mut("requirements")
        .and_then(Item::as_array_mut)
    {
        for requirement in requirements
            .iter_mut()
            .filter_map(Value::as_inline_table_mut)
            .filter(|requirement| names(requirement, name))
        {
            repoint(requirement, artifact);
            direct = true;
        }
    }
    if direct {
        return;
    }
    let overrides = manifest
        .entry("overrides")
        .or_insert(Item::Value(Value::Array(Array::new())));
    let Some(overrides) = overrides.as_array_mut() else {
        return;
    };
    if let Some(requirement) = overrides
        .iter_mut()
        .filter_map(Value::as_inline_table_mut)
        .find(|requirement| names(requirement, name))
    {
        repoint(requirement, artifact);
        return;
    }
    overrides.push_formatted(inline(&[
        ("name", Value::from(name)),
        (artifact.key(), Value::from(artifact.location())),
    ]));
}

pub fn check_python_lock_source_scope(text: &str, name: &str, version: &str) -> Result<(), String> {
    let document: DocumentMut = text
        .parse()
        .map_err(|error| format!("invalid Python lock: {error}"))?;
    source_scope(&document, name, version)
}

fn source_scope(document: &DocumentMut, name: &str, version: &str) -> Result<(), String> {
    let name = canonicalize_pypi_name(name);
    for collection in ["package", "distribution"] {
        if let Some(packages) = document.get(collection).and_then(Item::as_array_of_tables) {
            if packages.iter().any(|package| {
                package
                    .get("name")
                    .and_then(Item::as_str)
                    .is_some_and(|value| canonicalize_pypi_name(value) == name)
                    && package
                        .get("version")
                        .and_then(Item::as_str)
                        .is_some_and(|value| value != version)
            }) {
                return Err(format!("{name} resolves to multiple versions; a global uv source would replace other versions, so marker-specific source mappings are required"));
            }
        }
    }
    Ok(())
}

fn rewrite_requirement_sources(item: &mut Item, name: &str, artifact: ArtifactSource<'_>) {
    if let Some(requirements) = item.as_array_mut() {
        for requirement in requirements
            .iter_mut()
            .filter_map(Value::as_inline_table_mut)
            .filter(|requirement| names(requirement, name))
        {
            repoint(requirement, artifact);
        }
    } else if let Some(table) = item.as_table_like_mut() {
        for (_, item) in table.iter_mut() {
            rewrite_requirement_sources(item, name, artifact);
        }
    }
}

/// The metadata completion of [`PythonLockSession::rewrite`], decided before
/// it mutates the lock. The refusals read only the metadata inputs, the
/// lock's `[[package]]` collection and its `manifest` / `overrides` shapes,
/// none of which [`apply_python_lock_plan`] changes (it only ever inserts an
/// ARRAY `overrides` where none existed), so preparing against the
/// pre-rewrite lock gives the verdict the post-rewrite lock would.
struct MetadataCompletion {
    name: String,
    /// The pyproject's `[tool.uv] override-dependencies` names the dep.
    project: Option<bool>,
    wheel: Option<Table>,
}

fn prepare_metadata_completion(
    document: &DocumentMut,
    project: Option<&str>,
    name: &str,
    wheel_metadata: Option<&str>,
) -> Result<Option<MetadataCompletion>, String> {
    if document
        .get("package")
        .and_then(Item::as_array_of_tables)
        .is_none()
    {
        return Ok(None);
    }
    let name = canonicalize_pypi_name(name);
    let project = match project {
        Some(project) => {
            let project: DocumentMut = project
                .parse()
                .map_err(|error| format!("invalid pyproject.toml: {error}"))?;
            refuse_dynamic_root_requirement(document, &project, &name)?;
            let overridden = project
                .get("tool")
                .and_then(Item::as_table_like)
                .and_then(|tool| tool.get("uv"))
                .and_then(Item::as_table_like)
                .and_then(|uv| uv.get("override-dependencies"))
                .and_then(Item::as_array)
                .is_some_and(|overrides| {
                    overrides.iter().filter_map(Value::as_str).any(|specifier| {
                        canonicalize_pypi_name(
                            specifier
                                .split(|ch: char| {
                                    !ch.is_ascii_alphanumeric()
                                        && ch != '-'
                                        && ch != '_'
                                        && ch != '.'
                                })
                                .next()
                                .unwrap_or_default(),
                        ) == name
                    })
                });
            if overridden {
                // A missing manifest / overrides is created as a table / an
                // array, so only an existing one of the wrong shape refuses.
                if let Some(manifest) = document.get("manifest") {
                    let manifest = manifest
                        .as_table_like()
                        .ok_or("uv manifest must be a table")?;
                    if manifest
                        .get("overrides")
                        .is_some_and(|overrides| overrides.as_array().is_none())
                    {
                        return Err("uv manifest overrides must be an array".to_string());
                    }
                }
            }
            Some(overridden)
        }
        None => None,
    };
    let wheel = match wheel_metadata {
        Some(metadata) => {
            let metadata: DocumentMut = metadata
                .parse()
                .map_err(|error| format!("invalid wheel metadata: {error}"))?;
            let mut metadata = metadata
                .get("package")
                .and_then(Item::as_table_like)
                .and_then(|package| package.get("metadata"))
                .and_then(Item::as_table)
                .ok_or("wheel metadata has no package metadata table")?
                .clone();
            metadata.set_position(None);
            Some(metadata)
        }
        None => None,
    };
    Ok(Some(MetadataCompletion {
        name,
        project,
        wheel,
    }))
}

/// Refuse when `project` declares PEP 621 `dynamic` dependencies (or
/// optional-dependencies) and the lock's root package lists `name` in
/// `requires-dist`. That entry came from the build backend, not from
/// pyproject.toml, so upstream restore has no declaration to derive its
/// specifier from, and rollback, remove and a vendored takeover could never
/// undo the repointed entry. `requires-dev` comes from PEP 735 groups,
/// which can't be dynamic, and a transitive package (absent from
/// `requires-dist`) is wired through an override that unwinds cleanly.
fn refuse_dynamic_root_requirement(
    document: &DocumentMut,
    project: &DocumentMut,
    name: &str,
) -> Result<(), String> {
    let dynamic: Vec<&str> = project
        .get("project")
        .and_then(|p| p.get("dynamic"))
        .and_then(Item::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|field| ["dependencies", "optional-dependencies"].contains(field))
        .collect();
    if dynamic.is_empty() {
        return Ok(());
    }
    let required = document
        .get("package")
        .and_then(Item::as_array_of_tables)
        .into_iter()
        .flatten()
        .filter(|package| is_root_package(package))
        .filter_map(|package| package.get("metadata"))
        .filter_map(|metadata| metadata.get("requires-dist"))
        .filter_map(Item::as_array)
        .flatten()
        .filter_map(Value::as_inline_table)
        .filter_map(|requirement| requirement.get("name").and_then(Value::as_str))
        .any(|value| canonicalize_pypi_name(value) == name);
    if !required {
        return Ok(());
    }
    let fields = dynamic
        .iter()
        .map(|field| format!("\"{field}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "pyproject.toml declares dynamic = [{fields}], so the build backend supplies the \
         project's {name} requirement; hosted mode does not redirect it, since rollback \
         could not restore that requirement in the lock"
    ))
}

/// Whether `package` is the lock's root project (`source = { virtual = "." }`
/// or `{ editable = "." }`).
fn is_root_package(package: &Table) -> bool {
    package
        .get("source")
        .and_then(Item::as_table_like)
        .is_some_and(|source| {
            ["virtual", "editable"]
                .into_iter()
                .any(|key| source.get(key).and_then(Item::as_str) == Some("."))
        })
}

fn finish_metadata_completion(
    document: &mut DocumentMut,
    completion: MetadataCompletion,
    version: &str,
    artifact: ArtifactSource<'_>,
) {
    let MetadataCompletion {
        name,
        project,
        wheel,
    } = completion;
    if let Some(overridden) = project {
        let packages = document
            .get_mut("package")
            .and_then(Item::as_array_of_tables_mut)
            .expect("package collection checked");
        for package in packages.iter_mut() {
            if is_root_package(package) {
                if let Some(metadata) = package
                    .get_mut("metadata")
                    .and_then(Item::as_table_like_mut)
                {
                    for key in ["requires-dist", "requires-dev"] {
                        if let Some(requirements) = metadata.get_mut(key) {
                            rewrite_requirement_sources(requirements, &name, artifact);
                        }
                    }
                }
            }
        }
        if overridden {
            let manifest = document
                .entry("manifest")
                .or_insert(Item::Table(Table::new()))
                .as_table_like_mut()
                .expect("manifest shape prepared");
            let overrides = manifest
                .entry("overrides")
                .or_insert(Item::Value(Value::Array(Array::new())));
            let exists = overrides.as_array().is_some_and(|overrides| {
                overrides
                    .iter()
                    .filter_map(Value::as_inline_table)
                    .any(|requirement| names(requirement, &name))
            });
            if exists {
                rewrite_requirement_sources(overrides, &name, artifact);
            } else {
                overrides
                    .as_array_mut()
                    .expect("overrides shape prepared")
                    .push_formatted(inline(&[
                        ("name", Value::from(name.as_str())),
                        (artifact.key(), Value::from(artifact.location())),
                    ]));
            }
        }
    }
    if let Some(metadata) = wheel {
        for package in document
            .get_mut("package")
            .and_then(Item::as_array_of_tables_mut)
            .expect("package collection checked")
            .iter_mut()
        {
            if matching_package(package, &name, version) {
                package.insert("metadata", Item::Table(metadata.clone()));
            }
        }
    }
}

/// Everything [`rewrite_python_lock`] decides before it mutates the
/// document: every refusal (`Err`) and every not-applicable (`None`) is
/// settled here, so a plan that exists always rewrites.
pub(crate) struct PythonLockPlan {
    pep751: bool,
    legacy: bool,
    collection: &'static str,
    index: usize,
    name: String,
    original_source: Option<Item>,
    legacy_strings: bool,
    legacy_artifact_tables: bool,
}

impl PythonLockPlan {
    /// The entry is in a uv 0.2 `[[distribution]]` lock with inline
    /// artifacts (uv 0.2.6–0.2.34), the releases that can apply an
    /// `exclude-newer` cutoff (see [`sets_exclude_newer`]).
    pub(crate) fn distribution_inline_artifacts(&self) -> bool {
        self.legacy && !self.legacy_artifact_tables
    }
}

/// Check whether a dependency can be rewritten without editing or
/// rendering the lock. Use the same plan for probes and actual writes.
pub(crate) fn plan_python_lock_rewrite(
    document: &DocumentMut,
    name: &str,
    version: &str,
    artifact: ArtifactSource<'_>,
) -> Result<Option<PythonLockPlan>, String> {
    if document
        .get("manifest")
        .and_then(Item::as_table_like)
        .is_some_and(|manifest| manifest.contains_key("requirements"))
    {
        source_scope(document, name, version)?;
    }
    let (collection, pep751) = lock_package_collection(document.as_table());
    let legacy = collection == "distribution";
    if pep751 {
        if document.get("lock-version").and_then(Item::as_str) != Some("1.0") {
            return Err("unsupported PEP 751 lock version".to_string());
        }
    } else if document.get("version").and_then(Item::as_integer) != Some(1) {
        return Err("unsupported uv lock version".to_string());
    }
    let name = canonicalize_pypi_name(name);
    let Some(packages) = document.get(collection).and_then(Item::as_array_of_tables) else {
        return Ok(None);
    };
    let mut matches = packages
        .iter()
        .enumerate()
        .filter(|(_, table)| matching_package(table, &name, version));
    let Some((index, package)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(format!(
            "multiple lock entries for {name}@{version}; source selection is ambiguous"
        ));
    }
    let original_source = package.get("source").cloned();
    // uv 0.2.18 through 0.2.34 kept the `[[distribution]]` table name but had
    // already moved to inline-table sources (`source = { registry = … }`,
    // `wheels = [{ … }]`, `dependencies = [{ name = … }]`). Those binaries
    // reject the string grammar (`source = "direct+…"`, `[[distribution.wheel]]`)
    // with "data did not match any variant of untagged enum SourceWire" and
    // then IGNORE the lock: an ordinary `uv sync` re-resolves from the
    // pyproject source (still the patch), but `--frozen` / `--locked` fail.
    // Follow the entry's OWN source shape, not the table name.
    let legacy_strings = legacy
        && original_source
            .as_ref()
            .and_then(source_identity)
            .is_some_and(|(kind, _)| kind == "legacy");
    // The artifact shape flipped separately (at 0.2.5→0.2.6): uv 0.2.6–0.2.17
    // still write string sources but already use inline `sdist = { … }` /
    // `wheels = [ … ]` instead of the `[distribution.sdist]` /
    // `[[distribution.wheel]]` tables of uv ≤0.2.5.
    let legacy_artifact_tables = legacy && distribution_artifact_tables(packages, index);
    if !pep751
        && !original_source.as_ref().is_some_and(|source| {
            source_identity(source).is_some_and(|(kind, value)| {
                kind != "legacy"
                    || value.starts_with("registry+")
                    || value.starts_with("direct+")
                    || value.starts_with("path+")
            })
        })
    {
        return Ok(None);
    }
    if pep751 && (package.contains_key("vcs") || package.contains_key("directory")) {
        return Ok(None);
    }
    if pep751 && pnpm::is_pnpm(document) {
        pnpm::check(document, package, &name, version, artifact)?;
    }
    // uv 0.2.18–0.2.22 write an entry's `sdist` before its inline
    // `dependencies`, 0.2.23–0.2.34 after them. The rewrite drops the sdist,
    // so the unwind can put it back only where another registry entry shows
    // it; refuse an entry it could not restore.
    if legacy
        && package.contains_key("sdist")
        && package
            .get("dependencies")
            .is_some_and(|d| d.as_array().is_some())
        && distribution_sdist_before_dependencies(packages, |i| i == index).is_none()
    {
        return Err(format!(
            "no other registry package of this uv 0.2 `[[distribution]]` lock carries both an \
             `sdist` and inline `dependencies`, which uv 0.2.18–0.2.22 and 0.2.23–0.2.34 order \
             differently, so rollback could not restore {name}=={version}'s entry; re-lock \
             with uv >=0.2.35"
        ));
    }
    // An entry resolved from a direct URL (uv.lock `source = { url }`, a
    // pylock `archive = { url }`) is the user's own source choice unless it
    // is socket-patch's earlier hosted artifact for this release.
    let direct_url = if pep751 {
        package
            .get("archive")
            .and_then(Item::as_table_like)
            .and_then(|archive| archive.get("url"))
            .and_then(Item::as_str)
    } else {
        // Both spellings: `source = { url = … }` and uv 0.2's string
        // `source = "direct+…"`.
        UvSource::of(package).and_then(UvSource::url)
    };
    if let Some(url) = direct_url {
        let ours = match artifact {
            ArtifactSource::Url(location) => {
                url == location
                    || crate::utils::python_script::same_hosted_artifact(
                        url, location, &name, version,
                    )
            }
            ArtifactSource::Path(_) => false,
        };
        if !ours {
            return Err(format!(
                "the lock resolves {name}=={version} from the direct reference {url}; refusing \
                 to overwrite a user-authored source"
            ));
        }
    }
    let location = artifact.location();
    let filename = artifact_filename(&location);
    if !filename.ends_with(".whl")
        && !filename.ends_with(".tar.gz")
        && !filename.ends_with(".zip")
        && !filename.ends_with(".tar.bz2")
        && !filename.ends_with(".tar.xz")
    {
        return Err("patch artifact is not a Python distribution archive".to_string());
    }
    if !pep751 && legacy && matches!(artifact, ArtifactSource::Path(_)) {
        // Both `[[distribution]]` shapes record ABSOLUTE paths/file URLs
        // for local artifacts (uv 0.2.34 writes `source = { path = "/abs/…" }`
        // and `wheels = [{ url = "file:///abs/…" }]`), so a committed
        // relative wheel cannot be expressed portably before 0.2.35.
        return Err("uv `[[distribution]]` lockfiles (uv < 0.2.35, experimental `uv lock`) cannot carry a portable local wheel: `--locked` rejects relative paths and `uv lock`/`uv sync` rewrite them to absolute ones; upgrade to uv >=0.2.35 for native vendoring, or use a requirements.txt installation".to_string());
    }
    Ok(Some(PythonLockPlan {
        pep751,
        legacy,
        collection,
        index,
        name,
        original_source,
        legacy_strings,
        legacy_artifact_tables,
    }))
}

/// A native Python lock parsed once for a whole hosted rewrite (and for the
/// hosted wheel-metadata gate's "would this dep be rewritten?" probe).
///
/// [`Self::plan`] is [`rewrite_python_lock`]'s verdict on the lock's current
/// rendering and [`Self::source_scope`] is [`check_python_lock_source_scope`].
/// A refused dep leaves the document as it was, since every refusal is
/// decided before the first mutation.
pub(crate) struct PythonLockSession {
    document: Result<DocumentMut, String>,
}

impl PythonLockSession {
    pub(crate) fn is_pnpm(&self) -> bool {
        self.document.as_ref().is_ok_and(|doc| pnpm::is_pnpm(doc))
    }

    /// Stage the input and wheel as one edit. The regular lock pass
    /// handles transitives and reports any unsupported or absent wheel.
    pub(crate) fn rewrite_pnpm_requirement(
        &mut self,
        text: &str,
        name: &str,
        version: &str,
        url: &str,
        location: &str,
        sha256: &str,
    ) -> Result<Option<String>, String> {
        let artifact = ArtifactSource::Url(url);
        let document = self.document.as_mut().map_err(|error| error.clone())?;
        let Ok(Some(plan)) = plan_python_lock_rewrite(document, name, version, artifact) else {
            return Ok(None);
        };
        pnpm::change_requirement(document, name, version, Some(location))?;
        apply_python_lock_plan(document, plan, version, artifact, sha256);
        Ok(Some(preserve_line_endings(text, document.to_string())))
    }

    pub(crate) fn new(text: &str) -> Self {
        Self {
            document: text
                .parse()
                .map_err(|error| format!("invalid Python lock: {error}")),
        }
    }

    /// Borrow the parsed lock for read-only checks such as uv's release cutoff.
    pub(crate) fn document(&self) -> Option<&DocumentMut> {
        self.document.as_ref().ok()
    }

    /// [`rewrite_python_lock`]'s refusal / not-applicable verdict on the
    /// session's current document.
    pub(crate) fn plan(
        &self,
        name: &str,
        version: &str,
        artifact: ArtifactSource<'_>,
    ) -> Result<Option<PythonLockPlan>, String> {
        let document = self.document.as_ref().map_err(String::clone)?;
        plan_python_lock_rewrite(document, name, version, artifact)
    }

    /// [`check_python_lock_source_scope`] on the current rendering.
    pub(crate) fn source_scope(&self, name: &str, version: &str) -> Result<(), String> {
        source_scope(
            self.document.as_ref().map_err(String::clone)?,
            name,
            version,
        )
    }

    /// Apply `plan` and complete the entry's metadata, returning the new
    /// rendering (with `text`'s line endings). On `Err` — a metadata
    /// completion refusal — the document is untouched.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rewrite(
        &mut self,
        text: &str,
        plan: PythonLockPlan,
        name: &str,
        version: &str,
        artifact: ArtifactSource<'_>,
        sha256: &str,
        project: Option<&str>,
        wheel_metadata: Option<&str>,
    ) -> Result<String, String> {
        let document = self
            .document
            .as_mut()
            .expect("a planned rewrite has a parsed document");
        let completion = prepare_metadata_completion(document, project, name, wheel_metadata)?;
        apply_python_lock_plan(document, plan, version, artifact, sha256);
        if let Some(completion) = completion {
            finish_metadata_completion(document, completion, version, artifact);
        }
        Ok(preserve_line_endings(text, document.to_string()))
    }

    /// [`manifest_constrains`] over the session's document as the
    /// rewrites so far left it, without re-parsing the lock.
    pub(crate) fn manifest_constrains(&self, name: &str) -> bool {
        self.document
            .as_ref()
            .is_ok_and(|document| manifest_constrains(document, name))
    }
}

pub fn rewrite_python_lock(
    text: &str,
    name: &str,
    version: &str,
    artifact: ArtifactSource<'_>,
    sha256: &str,
) -> Result<Option<String>, String> {
    let mut document: DocumentMut = text
        .parse()
        .map_err(|error| format!("invalid Python lock: {error}"))?;
    let Some(plan) = plan_python_lock_rewrite(&document, name, version, artifact)? else {
        return Ok(None);
    };
    apply_python_lock_plan(&mut document, plan, version, artifact, sha256);
    Ok(Some(preserve_line_endings(text, document.to_string())))
}

/// The mutation half of [`rewrite_python_lock`]: repoint the planned entry
/// (and every reference to it) at `artifact`. Infallible — every refusal was
/// settled by the plan.
fn apply_python_lock_plan(
    document: &mut DocumentMut,
    plan: PythonLockPlan,
    version: &str,
    artifact: ArtifactSource<'_>,
    sha256: &str,
) {
    let PythonLockPlan {
        pep751,
        legacy,
        collection,
        index,
        name,
        original_source,
        legacy_strings,
        legacy_artifact_tables,
    } = plan;
    let pnpm = pep751 && pnpm::is_pnpm(document);
    let package = document
        .get_mut(collection)
        .and_then(Item::as_array_of_tables_mut)
        .and_then(|packages| packages.get_mut(index))
        .expect("planned package index exists");
    let location = artifact.location();
    if pnpm {
        pnpm::repoint(package, &location, sha256);
        return;
    }
    let filename = artifact_filename(&location);
    let wheel = filename.ends_with(".whl");
    for key in ["sdist", "wheel", "wheels", "archive"] {
        package.remove(key);
    }
    if pep751 {
        package.remove("index");
        let hashes = inline(&[("sha256", Value::from(sha256))]);
        package.insert(
            "archive",
            Item::Value(inline(&[
                (artifact.key(), Value::from(location)),
                ("hashes", hashes),
            ])),
        );
    } else {
        let source = if legacy_strings {
            Item::Value(Value::from(format!("direct+{location}")))
        } else {
            Item::Value(inline(&[(artifact.key(), Value::from(location.clone()))]))
        };
        package.insert("source", source.clone());
        let artifact_key = if matches!(artifact, ArtifactSource::Path(_)) && wheel {
            "filename"
        } else {
            "url"
        };
        let artifact_location = if artifact_key == "filename" {
            filename
        } else {
            &location
        };
        let entry = inline(&[
            (artifact_key, Value::from(artifact_location)),
            ("hash", Value::from(format!("sha256:{sha256}"))),
        ]);
        if legacy_artifact_tables && wheel {
            let mut table = Table::new();
            table["url"] = toml_edit::value(artifact_location);
            table["hash"] = toml_edit::value(format!("sha256:{sha256}"));
            let mut array = ArrayOfTables::new();
            array.push(table);
            package.insert("wheel", Item::ArrayOfTables(array));
        } else if wheel {
            let mut array = Array::new();
            array.push_formatted(entry);
            package.insert("wheels", Item::Value(Value::Array(array)));
        } else if legacy_artifact_tables {
            let mut table = Table::new();
            table["url"] = toml_edit::value(artifact_location);
            table["hash"] = toml_edit::value(format!("sha256:{sha256}"));
            package.insert("sdist", Item::Table(table));
        } else {
            package.insert("sdist", Item::Value(entry));
        }
        if let Some(original_source) = original_source {
            rewrite_references(
                document.as_item_mut(),
                &name,
                version,
                &original_source,
                &source,
            );
        }
    }
    if !pep751 && !legacy {
        rewrite_manifest(document, &name, artifact);
    }
}

/// Whether `name` is a PEP 723 script lock (`<script>.py.lock`).
pub fn is_script_lock_name(name: &str) -> bool {
    name.ends_with(".py.lock")
}

/// The `<script>.py` a PEP 723 script lock `<script>.py.lock` belongs to;
/// `None` for any other name (`Some` exactly when [`is_script_lock_name`]).
pub fn script_of_lock(lock: &str) -> Option<&str> {
    lock.strip_suffix(".lock").filter(|s| s.ends_with(".py"))
}

/// The metadata file uv pairs a native lock with: `pyproject.toml` for
/// `uv.lock`, the `<script>.py` for a `<script>.py.lock`; `None` for any
/// other lock. Presence is the caller's to check.
pub fn paired_metadata_rel(lock: &str) -> Option<&str> {
    if lock == "uv.lock" {
        return Some("pyproject.toml");
    }
    script_of_lock(lock)
}

/// [`paired_metadata_rel`] for a root-relative lock path: the metadata file
/// beside it (`sub/uv.lock` → `sub/pyproject.toml`).
pub fn paired_metadata_path(lock: &str) -> Option<String> {
    let (dir, leaf) = match lock.rsplit_once('/') {
        Some((dir, leaf)) => (Some(dir), leaf),
        None => (None, lock),
    };
    let paired = paired_metadata_rel(leaf)?;
    Some(match dir {
        Some(dir) => format!("{dir}/{paired}"),
        None => paired.to_string(),
    })
}

#[cfg(test)]
mod tests {
    /// An earlier hosted pin is taken over in place; a url that only
    /// shares the host and the file name of a MIRRORED artifact is the
    /// project's own source and is not.
    #[test]
    fn an_earlier_pin_is_ours_only_under_the_base_it_is_served_from() {
        let leaf = "urllib3-1.26.18-py2.py3-none-any.whl";
        let direct = format!("https://patch.socket.dev/patch/pypi/urllib3/1.26.18/new/u2/{leaf}");
        let stale =
            format!("https://patch.socket.dev/patch/pypi/urllib3/1.26.18/old/u1/{leaf}#sha256=0");
        assert!(super::is_prior_hosted_url(&stale, &direct));
        assert!(!super::is_prior_hosted_url(
            &format!("https://files.example/{leaf}"),
            &direct
        ));

        let base = "https://repo.example/artifactory/socket-patch";
        let mirrored = format!("{base}/patch/pypi/urllib3/1.26.18/new/u2/{leaf}");
        assert!(super::is_prior_hosted_url(
            &format!("{base}/patch/pypi/urllib3/1.26.18/old/u1/{leaf}"),
            &mirrored
        ));
        // The project's own fork, in another repository of the same host.
        assert!(!super::is_prior_hosted_url(
            &format!("https://repo.example/artifactory/pypi-local/{leaf}"),
            &mirrored
        ));
    }

    use super::*;

    /// An entry the rewrite does not apply to (a non-registry, non-direct
    /// string source) is not applicable, not refused: the sdist-order
    /// refusal only judges entries the rewrite would change.
    #[test]
    fn a_not_applicable_distribution_entry_is_not_refused_for_its_sdist() {
        let lock = "version = 1\nrequires-python = \">=3.9\"\n\n[[distribution]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nsource = \"git+https://github.com/urllib3/urllib3?rev=1.26.18#abc\"\nsdist = { url = \"https://example.test/urllib3-1.26.18.tar.gz\", hash = \"sha256:aa\" }\ndependencies = [{ name = \"idna\" }]\n";
        let session = PythonLockSession::new(lock);
        let planned = session.plan(
            "urllib3",
            "1.26.18",
            ArtifactSource::Url("https://patch.test/urllib3-1.26.18-py3-none-any.whl"),
        );
        assert!(matches!(planned, Ok(None)), "{:?}", planned.err());
    }

    /// `exclude-newer-package` names packages (or exempts them with `false`);
    /// uv 0.2 ignores it, so it is not the global cutoff that blocks a
    /// `[[distribution]]` rewrite.
    #[test]
    fn exclude_newer_package_is_not_a_global_cutoff() {
        let table = |text: &str| text.parse::<toml_edit::DocumentMut>().unwrap();
        let per_package = table("exclude-newer-package = { six = \"2024-01-01\" }\n");
        assert_eq!(sets_exclude_newer(per_package.as_table()), None);
        let exempt = table("exclude-newer-package = { six = false }\n");
        assert_eq!(sets_exclude_newer(exempt.as_table()), None);
        let global = table(
            "exclude-newer-package = { six = false }\nexclude-newer = \"2024-01-01T00:00:00Z\"\n",
        );
        assert_eq!(sets_exclude_newer(global.as_table()), Some("exclude-newer"));
    }

    #[test]
    fn script_locks_pair_with_their_script_and_uv_lock_with_pyproject() {
        assert!(is_script_lock_name("tool.py.lock"));
        assert!(!is_script_lock_name("uv.lock"));
        assert!(!is_script_lock_name("tool.lock"));
        assert_eq!(script_of_lock("tool.py.lock"), Some("tool.py"));
        assert_eq!(script_of_lock("uv.lock"), None);
        assert_eq!(script_of_lock("tool.lock"), None);
        assert_eq!(paired_metadata_rel("uv.lock"), Some("pyproject.toml"));
        assert_eq!(paired_metadata_rel("tool.py.lock"), Some("tool.py"));
        assert_eq!(paired_metadata_rel("pylock.toml"), None);
        assert_eq!(
            paired_metadata_path("sub/uv.lock").as_deref(),
            Some("sub/pyproject.toml")
        );
        assert_eq!(
            paired_metadata_path("tool.py.lock").as_deref(),
            Some("tool.py")
        );
        assert_eq!(paired_metadata_path("package.json"), None);
    }

    const URL: &str = "https://patch.socket.dev/pkg/urllib3-1.26.18-py2.py3-none-any.whl";
    const SHA256: &str = "ccc9a9e0b18a5efc7038c504cfc580e47d2e02e5390f2e29cad833cbccb956b6";
    const NATIVE: &str = r#"version = 1
revision = 3

[[package]]
name = "project"
version = "1"
source = { virtual = "." }
dependencies = [
    { name = "urllib3", version = "1.26.18", source = {registry='https://pypi.org/simple'} },
    { name = "urllib3", version = "2.0.0", source = { registry = "https://pypi.org/simple" } },
]

[[package]]
name = "urllib3"
version = "1.26.18"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://pypi.org/urllib3-1.26.18.tar.gz", hash = "sha256:old", size = 123 }
wheels = [{ url = "https://pypi.org/urllib3-1.26.18-py2.py3-none-any.whl", hash = "sha256:old", size = 123, upload-time = "2023-10-17T17:47:01.725Z" }]

[[package]]
name = "urllib3"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://pypi.org/urllib3-2.0.0-py3-none-any.whl", hash = "sha256:other" }]
"#;

    /// A lock entry resolved from the user's own direct URL (uv.lock
    /// `source = { url }`, pylock `archive = { url }`) is refused in both
    /// modes; the hosted rewrite's own earlier artifact is still replaced.
    #[test]
    fn user_direct_url_entries_are_refused() {
        const USER: &str =
            "https://files.pythonhosted.org/packages/d9/urllib3-1.26.18-py2.py3-none-any.whl";
        let uv_lock = format!(
            "version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"urllib3\"\n\
             version = \"1.26.18\"\nsource = {{ url = \"{USER}\" }}\n\
             wheels = [{{ url = \"{USER}\", hash = \"sha256:aa\" }}]\n"
        );
        let pylock = format!(
            "lock-version = \"1.0\"\ncreated-by = \"uv\"\n\n[[packages]]\nname = \"urllib3\"\n\
             version = \"1.26.18\"\narchive = {{ url = \"{USER}\", hashes = {{ sha256 = \"aa\" }} }}\n"
        );
        let legacy = format!(
            "version = 1\nrequires-python = \">=3.9\"\n\n[[distribution]]\nname = \"urllib3\"\n\
             version = \"1.26.18\"\nsource = \"direct+{USER}\"\n\
             sdist = {{ url = \"{USER}\", hash = \"sha256:aa\" }}\n"
        );
        for lock in [&uv_lock, &pylock, &legacy] {
            for artifact in [
                ArtifactSource::Url(URL),
                ArtifactSource::Path(".socket/vendor/pypi/u/urllib3-1.26.18-py2.py3-none-any.whl"),
            ] {
                let err =
                    rewrite_python_lock(lock, "urllib3", "1.26.18", artifact, SHA256).unwrap_err();
                assert!(err.contains("user-authored source"), "{err}");
            }
            // The hosted rewrite's own artifact (a re-scan) is not the user's.
            let ours = lock.replace(USER, URL);
            let rewritten = rewrite_python_lock(
                &ours,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256,
            )
            .unwrap();
            // The fixture's old digest `aa` gives way to the artifact's.
            assert!(
                rewritten.is_some_and(|text| text.contains(SHA256)
                    && !text.contains("\"aa\"")
                    && !text.contains("sha256:aa")),
                "{ours}"
            );
        }
    }

    #[test]
    fn hosted_native_uses_direct_source_and_keeps_other_versions() {
        let rewritten = rewrite_python_lock(
            NATIVE,
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256,
        )
        .unwrap()
        .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let packages = document["package"].as_array_of_tables().unwrap();
        assert_eq!(
            packages.get(1).unwrap()["source"]["url"].as_str(),
            Some(URL)
        );
        assert!(packages.get(1).unwrap().get("sdist").is_none());
        assert_eq!(
            packages.get(1).unwrap()["wheels"].as_array().unwrap().len(),
            1
        );
        assert!(!rewritten.contains("upload-time"));
        assert!(!rewritten.contains("size = 123"));
        assert_eq!(
            packages.get(0).unwrap()["dependencies"][0]["source"]["url"].as_str(),
            Some(URL)
        );
        assert_eq!(
            packages.get(0).unwrap()["dependencies"][1]["source"]["registry"].as_str(),
            Some("https://pypi.org/simple")
        );
        assert!(rewritten.contains("urllib3-2.0.0-py3-none-any.whl"));
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
    }

    #[test]
    fn hosted_source_archive_never_occupies_a_wheel_slot() {
        let url = "https://patch.socket.dev/pkg/urllib3-1.26.18.tar.gz";
        let rewritten = rewrite_python_lock(
            NATIVE,
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(url),
            SHA256,
        )
        .unwrap()
        .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let package = document["package"]
            .as_array_of_tables()
            .unwrap()
            .get(1)
            .unwrap();
        assert!(package.get("wheels").is_none());
        assert_eq!(package["sdist"]["url"].as_str(), Some(url));
    }

    /// The grammar detectors both hosted directions share: an entry's own
    /// artifacts decide its grammar before any other entry's, and the
    /// `sdist` / inline `dependencies` order comes only from registry
    /// entries other than the skipped ones.
    #[test]
    fn distribution_grammar_reads_the_entry_before_its_siblings() {
        let doc: DocumentMut = r#"version = 1
[[distribution]]
name = "inline"
version = "1"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/inline-1.tar.gz" }
dependencies = [{ name = "bare" }]
[[distribution]]
name = "tables"
version = "1"
source = "registry+https://pypi.org/simple"
[[distribution.wheel]]
url = "https://files.pythonhosted.org/tables-1-py3-none-any.whl"
[[distribution]]
name = "bare"
version = "1"
source = "registry+https://pypi.org/simple"
[[distribution]]
name = "hosted"
version = "1"
source = { url = "https://patch.socket.dev/hosted-1-py3-none-any.whl" }
dependencies = [{ name = "bare" }]
sdist = { url = "https://patch.socket.dev/hosted-1.tar.gz" }
"#
        .parse()
        .unwrap();
        let packages = doc["distribution"].as_array_of_tables().unwrap();
        assert!(!distribution_artifact_tables(packages, 0));
        assert!(distribution_artifact_tables(packages, 1));
        // No artifacts of its own: any entry's sub-tables decide.
        assert!(distribution_artifact_tables(packages, 2));
        // `inline` shows `sdist` before `dependencies`; `hosted` (not a
        // registry entry) shows the reverse and is never evidence.
        assert_eq!(
            distribution_sdist_before_dependencies(packages, |_| false),
            Some(true)
        );
        assert_eq!(
            distribution_sdist_before_dependencies(packages, |i| i == 0),
            None
        );
    }

    #[test]
    fn legacy_distribution_updates_source_qualified_edges() {
        let text = r#"version = 1
[[distribution]]
name = "project"
version = "1"
source = "directory+file:///project"
[[distribution.dependencies]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"
[[distribution]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"
[distribution.sdist]
url = "https://pypi.org/urllib3-1.26.18.tar.gz"
hash = "sha256:old"
[[distribution.wheel]]
url = "https://pypi.org/urllib3-1.26.18-py2.py3-none-any.whl"
hash = "sha256:old"
"#;
        let rewritten =
            rewrite_python_lock(text, "urllib3", "1.26.18", ArtifactSource::Url(URL), SHA256)
                .unwrap()
                .unwrap();
        assert_eq!(rewritten.matches(&format!("direct+{URL}")).count(), 2);
        assert!(!rewritten.contains("registry+"));
        assert!(!rewritten.contains("distribution.sdist"));
        assert!(rewritten.contains("[[distribution.wheel]]"));
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
    }

    /// uv 0.2.18–0.2.34 (`uv lock` as shipped): `[[distribution]]` tables
    /// with INLINE-TABLE sources. Emitting the string grammar here made those
    /// binaries reject the lock ("data did not match any variant of untagged
    /// enum SourceWire") and re-resolve, so `--frozen` / `--locked` failed.
    #[test]
    fn hybrid_distribution_lock_keeps_inline_table_sources() {
        let text = r#"version = 1
requires-python = ">=3.9"

[[distribution]]
name = "socket-uv-patch-fixture"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "urllib3" },
]

[[distribution]]
name = "urllib3"
version = "1.26.18"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/urllib3-1.26.18.tar.gz", hash = "sha256:old", size = 305687 }
wheels = [
    { url = "https://files.pythonhosted.org/urllib3-1.26.18-py2.py3-none-any.whl", hash = "sha256:old", size = 143835 },
]
"#;
        let rewritten =
            rewrite_python_lock(text, "urllib3", "1.26.18", ArtifactSource::Url(URL), SHA256)
                .unwrap()
                .unwrap();
        assert!(rewritten.contains("[[distribution]]"), "{rewritten}");
        assert!(
            rewritten.contains(&format!("source = {{ url = \"{URL}\" }}")),
            "{rewritten}"
        );
        assert!(
            rewritten.contains(&format!(
                "{{ url = \"{URL}\", hash = \"sha256:{SHA256}\" }}"
            )),
            "{rewritten}"
        );
        assert!(!rewritten.contains("direct+"), "{rewritten}");
        assert!(!rewritten.contains("[[distribution.wheel]]"), "{rewritten}");
        assert!(!rewritten.contains("sdist"), "{rewritten}");
        assert!(!rewritten.contains("pythonhosted"), "{rewritten}");
        // The root entry's edge and source are untouched; re-run is a no-op.
        assert!(rewritten.contains("source = { editable = \".\" }"));
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
        // Vendoring stays refused for every `[[distribution]]` shape.
        let refused = rewrite_python_lock(
            text,
            "urllib3",
            "1.26.18",
            ArtifactSource::Path(".socket/vendor/pypi/x/urllib3-1.26.18-py2.py3-none-any.whl"),
            SHA256,
        )
        .unwrap_err();
        assert!(refused.contains("0.2.35"), "{refused}");
    }

    /// uv 0.2.6–0.2.17: string sources, but INLINE `sdist = {…}` /
    /// `wheels = [{…}]` artifacts. The bare `[[distribution.dependencies]]`
    /// edge here is the 0.2.16–0.2.17 shape (0.2.6–0.2.15 still write
    /// source-qualified edges, covered above). Emitting `[[distribution.wheel]]` here left the binary with a
    /// direct URL and no wheel, which it tried to build as an sdist
    /// ("Unsupported archive type: urllib3-….whl").
    #[test]
    fn string_source_inline_artifact_lock_keeps_inline_wheels() {
        let text = r#"version = 1
requires-python = ">=3.9"

[[distribution]]
name = "socket-uv-patch-fixture"
version = "0.1.0"
source = "editable+."

[[distribution.dependencies]]
name = "urllib3"

[[distribution]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/urllib3-1.26.18.tar.gz", hash = "sha256:old", size = 305687 }
wheels = [{ url = "https://files.pythonhosted.org/urllib3-1.26.18-py2.py3-none-any.whl", hash = "sha256:old", size = 143835 }]
"#;
        let rewritten =
            rewrite_python_lock(text, "urllib3", "1.26.18", ArtifactSource::Url(URL), SHA256)
                .unwrap()
                .unwrap();
        assert!(
            rewritten.contains(&format!("source = \"direct+{URL}\"")),
            "{rewritten}"
        );
        assert!(
            rewritten.contains(&format!(
                "wheels = [{{ url = \"{URL}\", hash = \"sha256:{SHA256}\" }}]"
            )),
            "{rewritten}"
        );
        assert!(!rewritten.contains("[[distribution.wheel]]"), "{rewritten}");
        assert!(!rewritten.contains("sdist"), "{rewritten}");
        assert!(
            rewritten.contains("[[distribution.dependencies]]\nname = \"urllib3\""),
            "{rewritten}"
        );
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
    }

    /// uv ≤0.2.5 (string sources + `[distribution.sdist]` /
    /// `[[distribution.wheel]]` SUB-TABLES): a patch shipped as a source
    /// archive must land in a `[distribution.sdist]` sub-table — not an
    /// inline `sdist = { … }` those binaries never wrote — and the stale
    /// `[[distribution.wheel]]` must go so the URL is not fetched twice.
    #[test]
    fn legacy_sdist_redirect_emits_sub_table() {
        let text = r#"version = 1

[[distribution]]
name = "project"
version = "1"
source = "editable+."

[[distribution.dependencies]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"

[[distribution]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"

[distribution.sdist]
url = "https://files.pythonhosted.org/urllib3-1.26.18.tar.gz"
hash = "sha256:old"
size = 305687

[[distribution.wheel]]
url = "https://files.pythonhosted.org/urllib3-1.26.18-py2.py3-none-any.whl"
hash = "sha256:old"
size = 143835
"#;
        let url = "https://patch.socket.dev/pkg/urllib3-1.26.18.tar.gz";
        let rewritten =
            rewrite_python_lock(text, "urllib3", "1.26.18", ArtifactSource::Url(url), SHA256)
                .unwrap()
                .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let target = document["distribution"]
            .as_array_of_tables()
            .unwrap()
            .get(1)
            .unwrap();
        assert_eq!(target["source"].as_str(), Some(&*format!("direct+{url}")));
        assert!(target["sdist"].is_table(), "{rewritten}");
        assert_eq!(target["sdist"]["url"].as_str(), Some(url));
        assert_eq!(
            target["sdist"]["hash"].as_str(),
            Some(&*format!("sha256:{SHA256}"))
        );
        assert!(target.get("wheel").is_none(), "{rewritten}");
        assert!(target.get("wheels").is_none(), "{rewritten}");
        assert!(rewritten.contains("[distribution.sdist]"), "{rewritten}");
        assert!(!rewritten.contains("[[distribution.wheel]]"), "{rewritten}");
        assert!(!rewritten.contains("sdist = {"), "{rewritten}");
        assert!(!rewritten.contains("pythonhosted"), "{rewritten}");
        assert!(!rewritten.contains("size = "), "{rewritten}");
        // The source-qualified edge follows the new source.
        assert_eq!(rewritten.matches(&format!("direct+{url}")).count(), 2);
        assert!(!rewritten.contains("registry+"), "{rewritten}");
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(url),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
    }

    /// A `[[distribution]]` entry with no artifact keys of its own (uv wrote
    /// none for an editable/directory-less registry entry it never fetched)
    /// carries no evidence of the document's artifact grammar. The shape is
    /// then taken from any SIBLING entry: `[[distribution.wheel]]` siblings
    /// (≤0.2.5) → a `[[distribution.wheel]]` sub-table; inline `wheels = […]`
    /// siblings (0.2.6–0.2.17) → an inline `wheels` array.
    #[test]
    fn artifactless_target_follows_sibling_shape() {
        let target = r#"
[[distribution]]
name = "urllib3"
version = "1.26.18"
source = "registry+https://pypi.org/simple"
"#;
        let sub_table_sibling = format!(
            r#"version = 1

[[distribution]]
name = "certifi"
version = "2024.2.2"
source = "registry+https://pypi.org/simple"

[[distribution.wheel]]
url = "https://files.pythonhosted.org/certifi-2024.2.2-py3-none-any.whl"
hash = "sha256:certifi"
{target}"#
        );
        let rewritten = rewrite_python_lock(
            &sub_table_sibling,
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256,
        )
        .unwrap()
        .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let entry = document["distribution"]
            .as_array_of_tables()
            .unwrap()
            .get(1)
            .unwrap();
        assert_eq!(entry["source"].as_str(), Some(&*format!("direct+{URL}")));
        assert!(entry["wheel"].is_array_of_tables(), "{rewritten}");
        assert_eq!(entry["wheel"][0]["url"].as_str(), Some(URL));
        assert_eq!(
            entry["wheel"][0]["hash"].as_str(),
            Some(&*format!("sha256:{SHA256}"))
        );
        assert!(entry.get("wheels").is_none(), "{rewritten}");
        assert_eq!(
            rewritten.matches("[[distribution.wheel]]").count(),
            2,
            "{rewritten}"
        );
        assert!(!rewritten.contains("wheels = ["), "{rewritten}");
        // The sibling's own artifact is untouched.
        assert!(rewritten.contains("certifi-2024.2.2-py3-none-any.whl"));
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );

        let inline_sibling = format!(
            r#"version = 1

[[distribution]]
name = "certifi"
version = "2024.2.2"
source = "registry+https://pypi.org/simple"
wheels = [{{ url = "https://files.pythonhosted.org/certifi-2024.2.2-py3-none-any.whl", hash = "sha256:certifi" }}]
{target}"#
        );
        let rewritten = rewrite_python_lock(
            &inline_sibling,
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256,
        )
        .unwrap()
        .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let entry = document["distribution"]
            .as_array_of_tables()
            .unwrap()
            .get(1)
            .unwrap();
        assert_eq!(entry["source"].as_str(), Some(&*format!("direct+{URL}")));
        assert!(entry["wheels"].is_array(), "{rewritten}");
        assert_eq!(entry["wheels"][0]["url"].as_str(), Some(URL));
        assert!(entry.get("wheel").is_none(), "{rewritten}");
        assert!(
            rewritten.contains(&format!(
                "wheels = [{{ url = \"{URL}\", hash = \"sha256:{SHA256}\" }}]"
            )),
            "{rewritten}"
        );
        assert!(!rewritten.contains("[[distribution.wheel]]"), "{rewritten}");
        assert_eq!(
            rewrite_python_lock(
                &rewritten,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256
            )
            .unwrap()
            .unwrap(),
            rewritten
        );
    }

    #[test]
    fn pep751_replaces_registry_artifacts_with_one_archive() {
        let text = r#"lock-version = "1.0"
created-by = "uv"
[[packages]]
name = "urllib3"
version = "1.26.18"
marker = "python_version >= '3.9'"
sdist = { url = "https://pypi.org/urllib3.tar.gz", hashes = {sha256 = "old"} }
wheels = [{url = "https://pypi.org/urllib3.whl", hashes = {sha256 = "old"}}]
"#;
        for source in [
            ArtifactSource::Url(URL),
            ArtifactSource::Path(".socket/vendor/pypi/id/urllib3-1.26.18-py2.py3-none-any.whl"),
        ] {
            let rewritten = rewrite_python_lock(text, "urllib3", "1.26.18", source, SHA256)
                .unwrap()
                .unwrap();
            let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
            let package = document["packages"]
                .as_array_of_tables()
                .unwrap()
                .get(0)
                .unwrap();
            assert!(package.get("sdist").is_none());
            assert!(package.get("wheels").is_none());
            assert_eq!(
                package["archive"][source.key()].as_str(),
                Some(source.location().as_str())
            );
            assert_eq!(
                package["archive"]["hashes"]["sha256"].as_str(),
                Some(SHA256)
            );
            assert_eq!(package["marker"].as_str(), Some("python_version >= '3.9'"));
        }
    }

    #[test]
    fn rejects_unknown_versions_and_ambiguous_sources() {
        assert!(rewrite_python_lock(
            "version = 2",
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256
        )
        .is_err());
        assert!(rewrite_python_lock(
            "lock-version = '2.0'",
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256
        )
        .is_err());
        assert!(rewrite_python_lock(
            &NATIVE.replace("2.0.0", "1.26.18"),
            "urllib3",
            "1.26.18",
            ArtifactSource::Url(URL),
            SHA256
        )
        .is_err());
        assert!(rewrite_python_lock(
            NATIVE,
            "urllib3",
            "1.26.19",
            ArtifactSource::Url(URL),
            SHA256
        )
        .unwrap()
        .is_none());
        assert!(rewrite_python_lock("version = 1\n[[package]]\nname='urllib3'\nversion='1.26.18'\nsource={git='https://example.test/repo'}", "urllib3", "1.26.18", ArtifactSource::Url(URL), SHA256).unwrap().is_none());
    }

    #[test]
    fn script_manifest_tracks_direct_and_transitive_sources() {
        for (dependency, expected_key) in [("urllib3", "requirements"), ("requests", "overrides")] {
            let native = NATIVE.replace(
                "name = \"urllib3\"\nversion = \"2.0.0\"",
                "name = \"unrelated\"\nversion = \"2.0.0\"",
            );
            let text = native.replacen("[[package]]", &format!("[manifest]\nrequirements = [{{name=\"{dependency}\", specifier=\"==1.26.18\", extras=[\"socks\"], marker=\"python_version >= '3.9'\"}}]\n\n[[package]]"), 1);
            let rewritten = rewrite_python_lock(
                &text,
                "urllib3",
                "1.26.18",
                ArtifactSource::Url(URL),
                SHA256,
            )
            .unwrap()
            .unwrap();
            let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
            let requirement = document["manifest"][expected_key][0]
                .as_inline_table()
                .unwrap();
            assert_eq!(requirement["url"].as_str(), Some(URL));
            assert!(requirement.get("specifier").is_none());
            if dependency == "urllib3" {
                assert_eq!(
                    requirement["extras"]
                        .as_array()
                        .unwrap()
                        .get(0)
                        .unwrap()
                        .as_str(),
                    Some("socks")
                );
                assert_eq!(
                    requirement["marker"].as_str(),
                    Some("python_version >= '3.9'")
                );
            }
        }
    }

    #[test]
    fn refuses_global_sources_for_marker_separated_versions() {
        let text = NATIVE.replacen("[[package]]", "[manifest]\nrequirements=[{name='urllib3',specifier='==1.26.18',marker=\"python_version < '3.10'\"},{name='urllib3',specifier='==2.0.0',marker=\"python_version >= '3.10'\"}]\n[[package]]", 1);
        for artifact in [
            ArtifactSource::Url(URL),
            ArtifactSource::Path(".socket/vendor/pypi/id/urllib3-1.26.18-py2.py3-none-any.whl"),
        ] {
            assert!(
                rewrite_python_lock(&text, "urllib3", "1.26.18", artifact, SHA256)
                    .unwrap_err()
                    .contains("multiple versions")
            );
        }
    }

    #[test]
    fn discovers_supported_lock_filenames_only() {
        for name in [
            "uv.lock",
            "example.py.lock",
            "pylock.toml",
            "pylock.dev.toml",
        ] {
            assert!(is_python_lock_name(name));
        }
        for name in ["poetry.lock", "script.py", "uv.lock.bak", "pylock.toml.bak"] {
            assert!(!is_python_lock_name(name));
        }
    }

    #[test]
    fn crlf_locks_keep_their_line_endings_through_a_rewrite() {
        let lock = "lock-version = \"1.0\"\r\ncreated-by = \"uv\"\r\n\r\n[[packages]]\r\nname = \"requests\"\r\nversion = \"2.28.1\"\r\nwheels = [{ name = \"requests-2.28.1-py3-none-any.whl\", url = \"https://pypi.org/requests-2.28.1-py3-none-any.whl\", hashes = { sha256 = \"old\" } }]\r\n";
        let url = "https://patch.socket.dev/requests-2.28.1-py3-none-any.whl";
        let out = rewrite_python_lock(
            lock,
            "requests",
            "2.28.1",
            ArtifactSource::Url(url),
            &"a".repeat(64),
        )
        .unwrap()
        .expect("rewritten");
        assert!(out.contains(url) && !out.contains("pypi.org"), "{out}");
        assert!(!out.contains("\r\r"), "{out:?}");
        assert_eq!(
            out.matches("\r\n").count(),
            out.matches('\n').count(),
            "every newline must stay CRLF: {out:?}"
        );
        // Re-running over the CRLF output is byte-stable.
        assert_eq!(
            rewrite_python_lock(
                &out,
                "requests",
                "2.28.1",
                ArtifactSource::Url(url),
                &"a".repeat(64)
            )
            .unwrap()
            .as_deref(),
            Some(out.as_str())
        );
    }

    #[test]
    fn line_endings_are_restored_only_for_pure_crlf_inputs() {
        for original in ["", "unbroken", "\n", "\n\r\n", "α\rβ\n"] {
            assert_eq!(preserve_line_endings(original, "a\n".into()), "a\n");
        }
        assert_eq!(
            preserve_line_endings("α\r\nβ", "α\r\nβ\nγ".into()),
            "α\r\nβ\r\nγ"
        );
        assert_eq!(
            preserve_line_endings("a\r\nb\r\n", "a\nb\n".into()),
            "a\r\nb\r\n"
        );
        assert_eq!(
            preserve_line_endings("a\r\nb\nc", "a\nb\nc".into()),
            "a\nb\nc"
        );
        assert_eq!(preserve_line_endings("a\nb\n", "a\nb\n".into()), "a\nb\n");
        assert_eq!(
            preserve_line_endings("a\r\n", "a\r\nb\n".into()),
            "a\r\nb\r\n"
        );
    }

    /// A file mixing CRLF and LF lines gets each line's own ending back, so
    /// the edit changes only the lines it adds or rewrites; those take the
    /// ending most of the file's lines have. One style is restored as
    /// [`preserve_line_endings`] restores it.
    #[test]
    fn each_line_keeps_its_ending_in_a_mixed_file() {
        for (original, rendered) in [
            ("a\r\nb\r\n", "a\nb\nc\n"),
            ("a\nb\n", "a\nb\nc\n"),
            ("a", "a\nb\n"),
        ] {
            assert_eq!(
                preserve_each_line_ending(original, rendered.into()),
                preserve_line_endings(original, rendered.into())
            );
        }
        // Nothing edited: the input bytes, an unterminated last line too.
        for mixed in ["a\r\nb\nc", "a\r\nb\nc\r\n", "a\nb\r\n\r\nc\n"] {
            assert_eq!(
                preserve_each_line_ending(mixed, mixed.replace("\r\n", "\n")),
                mixed
            );
        }
        // Lines appended, inserted, changed and dropped (CRLF majority).
        let mixed = "a\r\nb\nc\r\nd\r\n";
        for (rendered, want) in [
            ("a\nb\nc\nd\ne\n", "a\r\nb\nc\r\nd\r\ne\r\n"),
            ("a\nx\nb\nc\nd\n", "a\r\nx\r\nb\nc\r\nd\r\n"),
            ("a\nB\nc\nd\n", "a\r\nB\r\nc\r\nd\r\n"),
            ("a\nc\nd\n", "a\r\nc\r\nd\r\n"),
            ("x\na\nb\ny\nc\nd\nz\n", "x\r\na\r\nb\ny\r\nc\r\nd\r\nz\r\n"),
        ] {
            assert_eq!(preserve_each_line_ending(mixed, rendered.into()), want);
        }
        // An LF majority gives new lines LF, and a line appended after an
        // unterminated last line terminates it.
        assert_eq!(
            preserve_each_line_ending("a\r\nb\nc\nd", "a\nb\nc\nd\ne\n".into()),
            "a\r\nb\nc\nd\ne\n"
        );
        // Two edits apart: the lines between them keep their endings.
        assert_eq!(
            preserve_each_line_ending(
                "h\r\nk = [\n  1,\r\n]\nm\r\nt\n",
                "h\nk = [\n  1,\n  2,\n]\nm\nt\n[s]\nv = 1\n".into()
            ),
            "h\r\nk = [\n  1,\r\n  2,\n]\nm\r\nt\n[s]\nv = 1\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn python_lock_paths_follow_symlinks_and_skip_non_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("shared.toml"), "lock-version = \"1.0\"\n").unwrap();
        std::os::unix::fs::symlink(root.join("shared.toml"), root.join("pylock.toml")).unwrap();
        std::fs::write(root.join("tool.py.lock"), "version = 1\n").unwrap();
        // A directory that merely carries a lock name, and a dangling link.
        std::fs::create_dir(root.join("uv.lock")).unwrap();
        std::os::unix::fs::symlink(root.join("missing"), root.join("pylock.dev.toml")).unwrap();
        assert_eq!(
            python_lock_paths(root).unwrap(),
            vec!["pylock.toml".to_string(), "tool.py.lock".to_string()]
        );
    }

    /// `[tool.uv] constraint-dependencies` / `build-constraint-dependencies`
    /// land in `[manifest] constraints` / `build-constraints` as
    /// `{ name, specifier }`; uv >= 0.5.6 re-serializes a sourced package's
    /// element as `{ name, url|path }`, so a stale specifier keeps
    /// `uv lock --check` / `uv sync --locked` at exit 2 after a hosted scan.
    /// Both arrays are repointed even when the project lock has no
    /// `requirements` key (only script locks carry one), and no `overrides`
    /// array is invented for a direct dependency.
    #[test]
    fn hosted_rewrite_repoints_manifest_constraints_and_build_constraints() {
        let text = r#"version = 1
revision = 3
requires-python = ">=3.9"

[manifest]
constraints = [{ name = "urllib3", specifier = "==1.26.18" }]
build-constraints = [
    { name = "other", specifier = "==1.0" },
    { name = "urllib3", specifier = ">=1.26" },
]

[[package]]
name = "fixture"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "urllib3" },
]

[package.metadata]
requires-dist = [{ name = "urllib3", specifier = "==1.26.18" }]

[[package]]
name = "urllib3"
version = "1.26.18"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://pypi.org/urllib3-1.26.18.tar.gz", hash = "sha256:old", size = 123 }
wheels = [
    { url = "https://pypi.org/urllib3-1.26.18-py2.py3-none-any.whl", hash = "sha256:old", size = 123 },
]
"#;
        let rewritten =
            rewrite_python_lock(text, "urllib3", "1.26.18", ArtifactSource::Url(URL), SHA256)
                .unwrap()
                .unwrap();
        let document: toml_edit::DocumentMut = rewritten.parse().unwrap();
        let manifest = &document["manifest"];
        let constraint = manifest["constraints"][0].as_inline_table().unwrap();
        assert_eq!(constraint["url"].as_str(), Some(URL));
        assert!(constraint.get("specifier").is_none(), "{rewritten}");
        let build = manifest["build-constraints"].as_array().unwrap();
        let foreign = build.get(0).unwrap().as_inline_table().unwrap();
        assert_eq!(foreign["specifier"].as_str(), Some("==1.0"));
        assert!(
            foreign.get("url").is_none(),
            "a foreign constraint is untouched"
        );
        let ours = build.get(1).unwrap().as_inline_table().unwrap();
        assert_eq!(ours["url"].as_str(), Some(URL));
        assert!(ours.get("specifier").is_none(), "{rewritten}");
        assert!(
            manifest.as_table_like().unwrap().get("overrides").is_none(),
            "a direct dependency must not gain an overrides array: {rewritten}"
        );
    }
}
