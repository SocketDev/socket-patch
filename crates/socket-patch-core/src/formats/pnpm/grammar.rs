//! The `packages:` entry grammar: read pnpm's package blocks without
//! reserializing unrelated YAML. The old shrinkwrap and lockfile 5.1/5.2
//! formats use block resolutions; newer locks use flow mappings. Peer
//! suffixes are identities, not part of the version. Every reader reads
//! entries through [`super::PnpmLock`], which wraps this walk; the writers
//! that splice byte ranges (the hosted planner, [`super::hosted`], and the
//! hosted unwind) call it directly (see `architecture_tests` in
//! `formats/pnpm/mod.rs`).

use std::ops::Range;

use crate::formats::text::strip_bom;

use super::lines::ENV_DOC_IMPORTER_FIELDS;

pub(crate) struct Entry<'a> {
    pub key: &'a str,
    pub body: &'a str,
    pub offset: usize,
}

pub(crate) fn entries(content: &str) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    let mut in_packages = false;
    let mut current: Option<(&str, usize)> = None;
    let mut offset = 0;
    for line in content.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        let top_level = !text.is_empty() && !text.starts_with([' ', '#']);
        let key = text.strip_prefix("  ").filter(|s| !s.starts_with(' '));
        let key = key.and_then(|s| s.strip_suffix(':'));
        if top_level || key.is_some() {
            if let Some((key, start)) = current.take() {
                out.push(Entry {
                    key,
                    body: &content[start..offset],
                    offset: start,
                });
            }
        }
        if top_level {
            in_packages = text == "packages:";
        } else if in_packages {
            if let Some(key) = key {
                current = Some((key, offset + line.len()));
            }
        }
        offset += line.len();
    }
    if let Some((key, start)) = current {
        out.push(Entry {
            key,
            body: &content[start..],
            offset: start,
        });
    }
    out
}

/// Strip one layer of YAML single/double quotes (pnpm quotes keys that
/// start with `@` and scalars carrying flow delimiters). Lockfile discovery
/// reads keys and resolution fields through it too.
pub(crate) fn unquote(s: &str) -> &str {
    s.strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| s.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(s)
}

/// Whether `text` is a pnpm lock at all: a column-0 `lockfileVersion:`
/// (pnpm >= 3) or `shrinkwrapVersion:` (pnpm 1 / 2) line — lockfile
/// discovery's sniff before it reads any entry. A leading BOM is encoding,
/// not key text: pnpm reads a BOM lock like its plain twin (#903).
pub(crate) fn is_pnpm_lock_text(text: &str) -> bool {
    strip_bom(text)
        .lines()
        .any(|line| line.starts_with("lockfileVersion:") || line.starts_with("shrinkwrapVersion:"))
}

/// Which document of a pnpm lock a span belongs to ([`documents`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PnpmDocument {
    /// The project lock: what `pnpm install` links into `node_modules`.
    Project,
    /// pnpm 11+'s env lockfile: the `configDependencies` /
    /// `packageManagerDependencies` pnpm installs into its config store
    /// and its own package-manager install, not into `node_modules`. Its
    /// own install tree (docs/design/lock-model-unification.md, Decisions).
    Env,
}

/// The documents of a pnpm lock, in file order: the byte range of each
/// (separator lines excluded, a leading BOM inside the first) and what it
/// is. A text without a column-0 `---` line is one project document. A
/// blank document (the empty span before a leading `---`) is dropped.
///
/// pnpm >= 11 writes the env lockfile as the FIRST document, ahead of the
/// project lock, and reads it from there (as the vendored planners'
/// `lines::split_project_document` does). So the env document is told by
/// position AND content: the first document is [`PnpmDocument::Env`] when
/// a `---` line closes it and its `importers:` carry only
/// [`ENV_DOC_IMPORTER_FIELDS`] (at least one). The project lock after that
/// line may be empty: pnpm writes `---`, the env document, `---` and
/// nothing more for a project with a config dependency and nothing
/// installed yet (#2592). Every other document is
/// [`PnpmDocument::Project`], an env-shaped later one included: no
/// document can opt out of the project tree's contests, and a crafted lock
/// cannot hide entries by adding documents, since each one is read. CRLF
/// reads like LF.
pub(crate) fn documents(content: &str) -> Vec<(Range<usize>, PnpmDocument)> {
    // Each span, and whether a `---` line closes it.
    let mut spans = Vec::new();
    let mut start = 0;
    let mut offset = 0;
    for (i, line) in content.split_inclusive('\n').enumerate() {
        let text = line.trim_end_matches(['\r', '\n']);
        let text = if i == 0 { strip_bom(text) } else { text };
        if text
            .strip_prefix("---")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        {
            spans.push((start..offset, true));
            start = offset + line.len();
        }
        offset += line.len();
    }
    spans.push((start..content.len(), false));
    spans.retain(|(span, _)| {
        strip_bom(&content[span.clone()]).lines().any(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
    });
    if spans.is_empty() {
        return vec![(0..content.len(), PnpmDocument::Project)];
    }
    spans
        .into_iter()
        .enumerate()
        .map(|(i, (span, closed))| {
            let kind = if i == 0 && closed && is_env_document(&content[span.clone()]) {
                PnpmDocument::Env
            } else {
                PnpmDocument::Project
            };
            (span, kind)
        })
        .collect()
}

/// The text of each project document of a pnpm lock ([`documents`]): the
/// lock without pnpm 11+'s env document, which hosted mode never repoints.
/// A Socket URL a release before #2592 left in that document is not one a
/// current pnpm installs, so a reader asking what the lock pins reads
/// these.
pub(crate) fn project_documents(content: &str) -> Vec<&str> {
    documents(content)
        .into_iter()
        .filter(|(_, kind)| *kind == PnpmDocument::Project)
        .map(|(span, _)| &content[span])
        .collect()
}

/// Whether one document's `importers:` carry only the env lockfile's
/// fields ([`ENV_DOC_IMPORTER_FIELDS`]), at least one of them.
fn is_env_document(doc: &str) -> bool {
    let mut in_importers = false;
    let mut env_fields = 0usize;
    for line in strip_bom(doc).split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.is_empty() && !line.starts_with([' ', '#']) {
            in_importers = line == "importers:";
            continue;
        }
        if !in_importers {
            continue;
        }
        if let Some((field, _, _)) = super::lines::parse_key_line(line, 4) {
            if !ENV_DOC_IMPORTER_FIELDS.contains(&field) {
                return false;
            }
            env_fields += 1;
        }
    }
    env_fields > 0
}

/// The value of the entry-level (four-space) `field:` line of a packages
/// entry body, unquoted; `None` when absent, empty, or given more than once
/// (ambiguous — fail closed). Nested (deeper-indented) lines are never
/// entry fields. Reads the `name:` / `version:` lines the vendor backends
/// write on rekeyed entries.
pub(crate) fn entry_field<'a>(entry: &Entry<'a>, field: &str) -> Option<&'a str> {
    let mut values = entry.body.lines().filter_map(|line| {
        let line = line.trim_end_matches('\r');
        let rest = line.strip_prefix("    ")?;
        if rest.starts_with(' ') {
            return None;
        }
        let (k, v) = rest.split_once(':')?;
        (k == field).then(|| unquote(v.trim()))
    });
    let first = values.next().filter(|v| !v.is_empty())?;
    values.next().is_none().then_some(first)
}

/// What a packages entry's `bundledDependencies:` field says the package
/// ships inside its own tarball (see [`entry_bundled`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bundled<'a> {
    /// The named dependencies (a block or flow list).
    Names(Vec<&'a str>),
    /// Every dependency (`bundledDependencies: true`), or a value the
    /// grammar cannot read: pnpm does not lock bundled dependencies, so
    /// which names these are is not in the lock.
    All,
}

/// The entry-level `bundledDependencies:` field of a packages entry, as
/// real pnpm writes it (checked with pnpm 11.27, lockfile 9.0): a block
/// list (`      - left-pad`), a flow list, or `true`. pnpm never resolves a
/// bundled dependency, so the lock has no entry for it, and its version is
/// whatever the parent's tarball carries. `None` when the field is absent,
/// `false` or an empty list; a value this grammar cannot read is
/// [`Bundled::All`] (fail closed).
pub(crate) fn entry_bundled<'a>(entry: &Entry<'a>) -> Option<Bundled<'a>> {
    let mut lines = entry.body.lines().map(|line| line.trim_end_matches('\r'));
    let value = lines.by_ref().find_map(|line| {
        let rest = line.strip_prefix("    ").filter(|r| !r.starts_with(' '))?;
        let (key, value) = rest.split_once(':')?;
        matches!(key, "bundledDependencies" | "bundleDependencies").then(|| value.trim())
    })?;
    let names: Vec<&str> = match value {
        "false" => return None,
        "true" => return Some(Bundled::All),
        "" => lines
            .take_while(|line| line.starts_with("     "))
            .map(|line| line.trim_start().strip_prefix("- ").map(str::trim))
            .collect::<Option<_>>()
            .unwrap_or_else(|| vec![""]),
        flow => match flow.strip_prefix('[').and_then(|f| f.strip_suffix(']')) {
            Some(inner) => inner
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect(),
            None => vec![""],
        },
    };
    let names: Vec<&str> = names.into_iter().map(unquote).collect();
    if names.iter().any(|name| name.is_empty()) {
        return Some(Bundled::All);
    }
    (!names.is_empty()).then_some(Bundled::Names(names))
}

/// Loose identity match, also used to refuse unsupported suffixes atomically.
pub(crate) fn suffix<'a>(key: &'a str, name: &str, version: &str) -> Option<&'a str> {
    let key = unquote(key);
    let key = key.strip_prefix('/').unwrap_or(key);
    // `name@version` or `name/version`, without allocating either.
    let suffix = key
        .strip_prefix(name)?
        .strip_prefix(['@', '/'])?
        .strip_prefix(version)?;
    if suffix
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return None;
    }
    Some(suffix)
}

/// [`suffix`] as the hosted edit reads a key: a release routed through
/// the named registry of its patch (`name@socket-58f14d5a:version`,
/// [`super::registry_alias`]) is the same registry entry. Only a registry
/// under the name hosted mode gives one today counts
/// ([`super::named_registries::strip_alias`]): any other is the project's
/// own, and its release is not the npm one.
pub(crate) fn hosted_suffix<'a>(key: &'a str, name: &str, version: &str) -> Option<&'a str> {
    if let Some(suffix) = suffix(key, name, version) {
        return Some(suffix);
    }
    let (registry, rest) = unquote(key)
        .strip_prefix(name)?
        .strip_prefix('@')?
        .split_once(':')?;
    super::named_registries::is_current_alias(registry).then_some(())?;
    let suffix = rest.strip_prefix(version)?;
    (suffix.is_empty() || suffix.starts_with('(')).then_some(suffix)
}

pub(crate) struct Resolution<'a> {
    pub range: Range<usize>,
    pub fields: Vec<(&'a str, &'a str)>,
    layout: Layout<'a>,
    newline: &'static str,
}

/// How a `resolution:` map is written, which a rewrite of it keeps.
#[derive(Clone, Copy)]
enum Layout<'a> {
    /// `resolution: {integrity: …}` on the key line: what pnpm writes.
    Flow,
    /// One `key: value` line per field under the key (lockfile 5.1 / 5.2).
    Block,
    /// A flow map on the lines under the key: what a YAML formatter makes
    /// of a map longer than its line width (Prettier, which formats
    /// `pnpm-lock.yaml` unless the project ignores it). pnpm reads it as
    /// the same map and leaves it as it is. The indentation is the brace
    /// line's; a rewrite puts each field two spaces deeper with a comma
    /// after it, the way Prettier does:
    ///
    /// ```yaml
    ///     resolution:
    ///       {
    ///         integrity: sha512-…,
    ///       }
    /// ```
    FlowLines(&'a str),
}

impl Resolution<'_> {
    /// `fields` (each `key: value`) in this map's layout: the text that
    /// replaces `range`.
    fn render(&self, fields: &[String]) -> String {
        let newline = self.newline;
        match self.layout {
            Layout::Flow => format!("{{{}}}", fields.join(", ")),
            Layout::Block => format!(
                "{newline}      {}",
                fields.join(&format!("{newline}      "))
            ),
            Layout::FlowLines(indent) => {
                let lines: String = fields
                    .iter()
                    .map(|field| format!("{newline}{indent}  {field},"))
                    .collect();
                format!("{newline}{indent}{{{lines}{newline}{indent}}}")
            }
        }
    }
}

impl<'a> Resolution<'a> {
    pub fn tarball(&self) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == "tarball")
            .map(|(_, v)| unquote(v))
    }

    /// The `integrity` field, unquoted — UNFILTERED: the lock inventory
    /// records whatever the lock says, lockfile discovery keeps only SRI
    /// pins (`is_sri_pin`) at its call site.
    pub fn integrity(&self) -> Option<&'a str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == "integrity")
            .map(|(_, v)| unquote(v.trim()))
    }

    pub fn rewrite(&self, integrity: &str, url: &str) -> String {
        // JSON strings are also YAML scalars. Keep the usual URL/SRI spelling
        // byte-compatible, but quote flow delimiters and whitespace.
        let scalar = |s: &str| {
            if s.chars()
                .any(|c| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}' | '\'' | '"'))
            {
                serde_json::to_string(s).expect("string serializes")
            } else {
                s.to_string()
            }
        };
        let mut fields = vec![
            format!("integrity: {}", scalar(integrity)),
            format!("tarball: {}", scalar(url)),
        ];
        fields.extend(
            self.fields
                .iter()
                .filter(|(k, _)| !matches!(*k, "integrity" | "tarball"))
                .map(|(k, v)| format!("{k}: {v}")),
        );
        self.render(&fields)
    }
}

impl Resolution<'_> {
    /// The default-registry spelling of this resolution: `integrity` only
    /// (pnpm omits `tarball` for a package the configured registry serves),
    /// every other field kept in place — the inverse of
    /// [`Resolution::rewrite`] for the v5 upstream restore.
    pub fn restore(&self, integrity: &str) -> String {
        let scalar = if integrity
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}' | '\'' | '"'))
        {
            serde_json::to_string(integrity).expect("string serializes")
        } else {
            integrity.to_string()
        };
        let mut fields = vec![format!("integrity: {scalar}")];
        fields.extend(
            self.fields
                .iter()
                .filter(|(k, _)| !matches!(*k, "integrity" | "tarball"))
                .map(|(k, v)| format!("{k}: {v}")),
        );
        self.render(&fields)
    }
}

/// The key line every `packages:` entry's resolution map starts at.
const RESOLUTION_KEY: &str = "    resolution:";

/// The raw text of an entry's `resolution:` value(s), whatever their shape:
/// the rest of each `resolution:` line and every deeper-indented line under
/// it. For readers that must still SEE a mapping [`resolution`] refuses
/// (lockfile discovery diagnoses one that names a Socket patch).
pub(crate) fn resolution_raw_lines<'a>(entry: &Entry<'a>) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut in_resolution = false;
    for line in entry.body.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(RESOLUTION_KEY) {
            in_resolution = true;
            out.push(rest);
        } else if in_resolution && line.starts_with("     ") {
            out.push(line);
        } else if !line.trim().is_empty() {
            in_resolution = false;
        }
    }
    out
}

/// The fields of a flow map's text between its braces, split at the commas
/// outside quotes and trimmed; `None` for a nested collection or a quote
/// left open.
fn flow_parts(inner: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let mut begin = 0;
    for (i, c) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && quote == Some('"') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if c == ',' {
            parts.push(inner[begin..i].trim());
            begin = i + 1;
        } else if matches!(c, '{' | '}' | '[' | ']') {
            return None;
        }
    }
    if quote.is_some() {
        return None;
    }
    parts.push(inner[begin..].trim());
    Some(parts)
}

/// Flat string mapping only, in one of the three layouts of [`Layout`].
/// Aliases, nested values, duplicate keys and malformed mappings are
/// refused, never guessed or partially replaced.
pub(crate) fn resolution<'a>(entry: &Entry<'a>) -> Option<Resolution<'a>> {
    let mut offset = entry.offset;
    let mut lines = entry.body.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let text = line.trim_end_matches(['\r', '\n']);
        let start = offset;
        offset += line.len();
        let Some(value) = text.strip_prefix(RESOLUTION_KEY) else {
            continue;
        };
        // A second resolution key is invalid YAML, so do not bless it.
        if lines.clone().any(|line| line.starts_with(RESOLUTION_KEY)) {
            return None;
        }
        let under = value.trim().is_empty();
        let reflowed = under
            && lines
                .peek()
                .is_some_and(|child| child.trim_start().starts_with('{'));
        let mut parts = Vec::new();
        let range;
        let layout;
        if reflowed {
            // Every line under the key, up to a blank or shallower one.
            let from = offset - entry.offset;
            let mut len = 0;
            while let Some(child) = lines.peek() {
                if !child.starts_with("     ") || child.trim().is_empty() {
                    break;
                }
                len += child.len();
                lines.next();
            }
            let map = entry.body[from..from + len].trim_end();
            let indent = &map[..map.len() - map.trim_start().len()];
            let inner = map[indent.len()..].strip_prefix('{')?.strip_suffix('}')?;
            parts = flow_parts(inner)?;
            // YAML allows one comma after the last field; Prettier writes it.
            if parts.len() > 1 && parts.last().is_some_and(|part| part.is_empty()) {
                parts.pop();
            }
            // A field is one line, and a comment is not part of its value.
            if !indent.bytes().all(|b| b == b' ')
                || parts.iter().any(|part| {
                    part.contains(['\r', '\n']) || part.contains(" #") || part.contains("\t#")
                })
            {
                return None;
            }
            range = start + RESOLUTION_KEY.len()..offset + map.len();
            layout = Layout::FlowLines(indent);
        } else if under {
            let begin = start + RESOLUTION_KEY.len();
            let mut end = begin;
            while let Some(child) = lines.peek() {
                let Some(field) = child.strip_prefix("      ").filter(|s| !s.starts_with(' '))
                else {
                    break;
                };
                parts.push(field.trim_end_matches(['\r', '\n']));
                end = offset + child.trim_end_matches(['\r', '\n']).len();
                offset += child.len();
                lines.next();
            }
            range = begin..end;
            layout = Layout::Block;
        } else {
            let value = value.trim();
            let inner = value.strip_prefix('{')?.strip_suffix('}')?;
            parts = flow_parts(inner)?;
            let begin = start + text.find('{')?;
            range = begin..begin + value.len();
            layout = Layout::Flow;
        }
        // A blank/comment cannot hide another mapping field. Otherwise
        // a later tarball key could override the one we just inserted.
        if under
            && lines
                .clone()
                .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
                .is_some_and(|line| line.starts_with("     "))
        {
            return None;
        }
        let mut fields = Vec::new();
        for part in parts {
            let (key, value) = part.split_once(':')?;
            let value = value.trim();
            if key.is_empty()
                || !key.bytes().all(|c| c.is_ascii_alphanumeric())
                || value.is_empty()
                || value.starts_with(['&', '*', '!', '{', '['])
                || fields.iter().any(|(k, _)| *k == key)
            {
                return None;
            }
            fields.push((key, value));
        }
        if fields.is_empty() {
            return None;
        }
        return Some(Resolution {
            range,
            fields,
            layout,
            newline: if line.ends_with("\r\n") { "\r\n" } else { "\n" },
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `entry_bundled` of a lock whose first packages entry ends in `field`.
    fn assert_bundled(field: &str, expected: Option<Bundled<'_>>) {
        let lock = format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  host@1.0.0:\n    resolution: \
             {{integrity: sha512-AA==}}\n    version: 1.0.0\n{field}\n  other@1.0.0:\n    \
             resolution: {{integrity: sha512-BB==}}\n"
        );
        let entries = entries(&lock);
        assert_eq!(entry_bundled(&entries[0]), expected, "{field:?}");
    }

    /// A lock whose first packages entry has `resolution` (its lines, the
    /// key line first) ahead of another field and another entry.
    fn lock_with(resolution: &str) -> String {
        format!(
            "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n{resolution}    \
             engines: {{node: '>=4'}}\n\n  other@1.0.0:\n    resolution: {{integrity: \
             sha512-BB==}}\n"
        )
    }

    /// `lock` with the text of `resolution`'s range replaced.
    fn splice(lock: &str, resolution: &Resolution<'_>, text: &str) -> String {
        let range = &resolution.range;
        format!("{}{text}{}", &lock[..range.start], &lock[range.end..])
    }

    const URL: &str = "https://registry.example/left-pad/-/left-pad-1.3.0.tgz";

    /// Prettier re-flows a `resolution:` map longer than its line width
    /// onto the lines under the key (measured with Prettier 3.8.1 on locks
    /// pnpm 10.28 wrote; pnpm installs from the result and leaves it so).
    /// It reads as the map pnpm wrote, and a rewrite keeps the layout, so
    /// a pin and its restore give the formatted lock back byte for byte.
    #[test]
    fn resolution_reads_a_map_a_formatter_reflowed() {
        for newline in ["\n", "\r\n"] {
            let eol = |text: String| text.replace('\n', newline);
            let flat = eol(lock_with(&format!(
                "    resolution: {{integrity: sha512-AA==, tarball: {URL}}}\n"
            )));
            let pinned = eol(lock_with(&format!(
                "    resolution:\n      {{\n        integrity: sha512-AA==,\n        \
                 tarball: {URL},\n      }}\n"
            )));
            let bare = eol(lock_with(
                "    resolution:\n      {\n        integrity: sha512-UP==,\n      }\n",
            ));

            let flat_entries = entries(&flat);
            let entries_of_pinned = entries(&pinned);
            let read = resolution(&entries_of_pinned[0]).expect("the re-flowed map");
            assert_eq!(read.fields, resolution(&flat_entries[0]).unwrap().fields);
            assert_eq!(read.integrity(), Some("sha512-AA=="));
            assert_eq!(read.tarball(), Some(URL));
            assert_eq!(
                &pinned[read.range.clone()],
                eol(format!(
                    "\n      {{\n        integrity: sha512-AA==,\n        tarball: {URL},\n      }}"
                ))
            );
            // The entry after it is still read.
            assert_eq!(
                resolution(&entries_of_pinned[1]).unwrap().integrity(),
                Some("sha512-BB==")
            );

            assert_eq!(
                splice(&pinned, &read, &read.rewrite("sha512-AA==", URL)),
                pinned
            );
            assert_eq!(splice(&pinned, &read, &read.restore("sha512-UP==")), bare);
            let entries_of_bare = entries(&bare);
            let read = resolution(&entries_of_bare[0]).expect("the restored map");
            assert_eq!(read.fields, [("integrity", "sha512-UP==")]);
            assert_eq!(
                splice(&bare, &read, &read.rewrite("sha512-AA==", URL)),
                pinned
            );
        }
    }

    /// Any flow map on the lines under the key reads the same, whatever
    /// its line breaks, quotes and last comma; a rewrite puts it in
    /// Prettier's layout at the indentation of its opening brace.
    #[test]
    fn resolution_reads_other_layouts_of_a_reflowed_map() {
        let lock = lock_with(&format!(
            "    resolution:\n        {{ integrity: \"sha512-AA==\",\n          tarball: '{URL}',\n          \
             type: x }}\n"
        ));
        let entries = entries(&lock);
        let read = resolution(&entries[0]).expect("the map");
        assert_eq!(read.integrity(), Some("sha512-AA=="));
        assert_eq!(read.tarball(), Some(URL));
        assert_eq!(
            splice(&lock, &read, &read.restore("sha512-UP==")),
            lock_with(
                "    resolution:\n        {\n          integrity: sha512-UP==,\n          \
                 type: x,\n        }\n"
            )
        );
    }

    /// A map on the lines under the key that is not one flat flow map of
    /// one-line fields is refused, as on the key line: nothing is guessed.
    #[test]
    fn resolution_refuses_a_reflowed_map_it_cannot_read_whole() {
        let refused = |lines: &str| {
            let lock = lock_with(&format!("    resolution:\n{lines}"));
            assert!(resolution(&entries(&lock)[0]).is_none(), "{lines:?}");
        };
        // A comment, on its own line or after a value.
        refused("      {\n        # pinned\n        integrity: sha512-AA==,\n      }\n");
        refused("      {\n        integrity: sha512-AA==, # pinned\n      }\n");
        refused("      {\n        integrity: sha512-AA== # pinned\n      }\n");
        // A nested collection, a repeated key, an anchor.
        refused("      {\n        integrity: {a: b},\n      }\n");
        refused("      {\n        integrity: [a],\n      }\n");
        refused(
            "      {\n        integrity: sha512-AA==,\n        integrity: sha512-BB==,\n      }\n",
        );
        refused("      {\n        integrity: &a sha512-AA==,\n      }\n");
        // A value that goes on over a line break, and a quote left open.
        refused("      {\n        integrity: sha512-AA==\n        tarball: x,\n      }\n");
        refused("      {\n        integrity: 'sha512-AA==,\n      }\n");
        // More than the one comma YAML allows after the last field.
        refused("      {\n        integrity: sha512-AA==,,\n      }\n");
        refused("      {\n        ,\n      }\n");
        // No field, no closing brace, text after the closing brace.
        refused("      {\n      }\n");
        refused("      {\n        integrity: sha512-AA==,\n");
        refused("      {\n        integrity: sha512-AA==,\n      }\n      tarball: x\n");
        refused("      {\n        integrity: sha512-AA==,\n      }\n\n      tarball: x\n");
        // A brace no deeper than the key's own fields is not its value.
        refused("    {\n      integrity: sha512-AA==,\n    }\n");
        refused("\t{\n        integrity: sha512-AA==,\n      }\n");

        // The map on the key line is read as before: one line, no comma
        // after its last field.
        for (line, read) in [
            ("{ integrity: sha512-AA== }", true),
            ("{integrity: sha512-AA==,}", false),
            ("{integrity: sha512-AA==,", false),
            ("&a {integrity: sha512-AA==}", false),
        ] {
            let lock = lock_with(&format!("    resolution: {line}\n"));
            assert_eq!(resolution(&entries(&lock)[0]).is_some(), read, "{line:?}");
        }
        // An anchor ahead of a map on the lines under the key.
        let lock =
            lock_with("    resolution: &a\n      {\n        integrity: sha512-AA==,\n      }\n");
        assert!(resolution(&entries(&lock)[0]).is_none());
    }

    /// Every spelling of `bundledDependencies:` real pnpm writes (block
    /// list, `true`) plus the flow list and quoted names; an unreadable
    /// value fails closed to [`Bundled::All`].
    #[test]
    fn entry_bundled_reads_every_spelling() {
        let names = |n: Vec<&'static str>| Some(Bundled::Names(n));
        assert_bundled("", None);
        assert_bundled(
            "    bundledDependencies:\n      - left-pad\n      - '@s/x'",
            names(vec!["left-pad", "@s/x"]),
        );
        assert_bundled(
            "    bundledDependencies:\r\n      - left-pad\r",
            names(vec!["left-pad"]),
        );
        assert_bundled(
            "    bundledDependencies: [left-pad, '@s/x']",
            names(vec!["left-pad", "@s/x"]),
        );
        assert_bundled("    bundledDependencies: true", Some(Bundled::All));
        assert_bundled("    bundledDependencies: false", None);
        assert_bundled("    bundledDependencies: []", None);
        // Not a list: fail closed.
        assert_bundled("    bundledDependencies: left-pad", Some(Bundled::All));
        // A nested field of the same name is not the entry's.
        assert_bundled("    engines:\n      bundledDependencies: true", None);
    }
}
