//! The project document pnpm 13 writes (also pnpm 12's opt-in
//! `lockfile.format: v13`). The boot document and the virtual store's
//! current lock still use the suffixed YAML grammar. Select the syntax
//! per document, never from the installed pnpm version.
//!
//! The reader and the hosted resolution splice borrow byte ranges in
//! the original document, including its trailing commas. Only edits that
//! change the graph need to decode the project as a whole.

mod decode;
pub(crate) mod graph;
mod render;
#[cfg(test)]
mod tests;

use super::grammar::{Bundled, Entry, Resolution};
use crate::formats::text::strip_bom;
use crate::vendor::jsonc::{object_at, root_object, Member, Object};
pub(super) use decode::decode;
use serde_json::Value;
use std::ops::Range;

pub(crate) fn is_json(doc: &str) -> bool {
    strip_bom(doc).trim_start().starts_with('{')
}

/// Avoid an extra document walk on the older block formats.
pub(super) fn may_have_json(text: &str) -> bool {
    let text = strip_bom(text);
    is_json(text)
        || text.strip_prefix("---").is_some_and(is_json)
        || text.split("\n---").skip(1).any(is_json)
}

/// A malformed sibling can conceal another copy of a release.
pub(crate) fn checked_project(text: &str) -> Result<Option<&str>, String> {
    if !may_have_json(text) {
        return Ok(None);
    }
    let projects = super::grammar::project_documents(text);
    let [doc] = projects.as_slice() else {
        return Err("has an ambiguous set of project documents".into());
    };
    graph::validate(doc)?;
    Ok(Some(doc))
}

/// Opt-in uncompressed tar hashes. Without this setting the integrity
/// covers the bytes served by the tarball URL.
pub(crate) fn tar_integrity(doc: &str) -> Result<bool, String> {
    if let Some(settings) = section(doc, "settings") {
        if let Some(target) = field(&settings, "integrityTarget") {
            return match literal(raw(doc, target)) {
                Some("tar") => Ok(true),
                Some("resource") => Ok(false),
                _ => Err("has an unknown lockfile.integrityTarget".into()),
            };
        }
    }
    Ok(false)
}

fn field<'a>(object: &'a Object, name: &str) -> Option<&'a Member> {
    let mut members = object.members.iter().filter(|m| m.key == name);
    let member = members.next()?;
    members.next().is_none().then_some(member)
}

fn raw<'t>(text: &'t str, m: &Member) -> &'t str {
    &text[m.value_start..m.value_end]
}

fn key_token<'t>(doc: &'t str, m: &Member) -> &'t str {
    doc[m.key_start..m.value_start]
        .trim_end()
        .trim_end_matches(':')
        .trim_end()
}

/// The strings pnpm writes for versions, integrity and tarball URLs are
/// literal. An escape cannot be left in an identity or a verifier.
fn literal(text: &str) -> Option<&str> {
    let text = text.strip_prefix('"')?.strip_suffix('"')?;
    (!text.contains(['\\', '"'])).then_some(text)
}

pub(super) fn version(doc: &str) -> Option<&str> {
    let root = root_object(doc)?;
    literal(raw(doc, field(&root, "lockfileVersion")?))
}

fn section(doc: &str, name: &str) -> Option<Object> {
    let root = root_object(doc)?;
    if literal(raw(doc, field(&root, "lockfileVersion")?))? != "13.0" {
        return None;
    }
    object_at(doc, field(&root, name)?.value_start)
}

pub(super) fn members(doc: &str) -> Option<Vec<String>> {
    let root = root_object(doc)?;
    if version(doc)? != "13.0" {
        return None;
    }
    let Some(projects) = field(&root, "projects") else {
        return Some(Vec::new());
    };
    Some(
        object_at(doc, projects.value_start)?
            .members
            .into_iter()
            .map(|m| m.key)
            .filter(|key| key != ".")
            .collect(),
    )
}

pub(super) fn has_packages(doc: &str) -> bool {
    section(doc, "packages").is_some()
}

pub(super) fn overrides(doc: &str) -> Vec<(String, String)> {
    let Some(settings) = section(doc, "settings") else {
        return Vec::new();
    };
    let Some(map) = field(&settings, "overrides").and_then(|m| object_at(doc, m.value_start))
    else {
        return Vec::new();
    };
    map.members
        .into_iter()
        .filter_map(|m| {
            let value = serde_json::from_str(raw(doc, &m)).ok()?;
            Some((m.key, value))
        })
        .collect()
}

pub(super) fn entries(doc: &str, start: usize) -> Vec<Entry<'_>> {
    let Some(packages) = section(doc, "packages") else {
        return Vec::new();
    };
    packages
        .members
        .into_iter()
        .map(|m| {
            let key = key_token(doc, &m);
            Entry {
                key,
                body: raw(doc, &m),
                offset: start + m.value_start,
            }
        })
        .collect()
}

pub(super) fn entry_field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    literal(raw(body, field(&object_at(body, 0)?, name)?)).filter(|s| !s.is_empty())
}

pub(super) fn bundled(body: &str) -> Option<Bundled<'_>> {
    let object = object_at(body, 0)?;
    let m =
        field(&object, "bundledDependencies").or_else(|| field(&object, "bundleDependencies"))?;
    let value = raw(body, m);
    if value == "false" {
        return None;
    }
    let Some(list) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
        return Some(Bundled::All);
    };
    let names: Option<Vec<_>> = list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| literal(s).filter(|s| !s.is_empty()))
        .collect();
    match names {
        Some(names) if names.is_empty() => None,
        Some(names) => Some(Bundled::Names(names)),
        None => Some(Bundled::All),
    }
}

pub(super) fn raw_resolutions(body: &str) -> Vec<&str> {
    object_at(body, 0)
        .into_iter()
        .flat_map(|o| o.members)
        .filter(|m| m.key == "resolution")
        .flat_map(|m| {
            // A compact JSON map has no whitespace between a key and
            // its URL. Expose the actual value tokens for diagnostics.
            if let Some(resolution) = object_at(body, m.value_start) {
                resolution
                    .members
                    .iter()
                    .map(|field| raw(body, field))
                    .collect()
            } else {
                vec![raw(body, &m)]
            }
        })
        .collect()
}

/// The registry resolution is implicit when there is just an integrity.
/// For an explicit URL pnpm writes a sibling `resolution` object immediately
/// before it. Keep the rest of the entry (including peer graphs) out of
/// the edit and the ledger.
pub(crate) struct JsonResolution<'a> {
    source: &'a str,
    integrity: Range<usize>,
    // Byte spans relative to source: the URL token, and the member
    // (including the separating comma) to remove on an upstream restore.
    url: Option<(Range<usize>, Range<usize>)>,
    separator: &'a str,
}

impl JsonResolution<'_> {
    pub(super) fn replace(&self, integrity: &str, url: Option<&str>) -> String {
        let mut result = self.source.to_string();
        let sri = Value::from(integrity).to_string();
        if let Some((token, member)) = &self.url {
            let (replace, value) = match url {
                Some(url) => (token.clone(), Value::from(url).to_string()),
                None => (member.clone(), String::new()),
            };
            // Replace the later range first so the earlier offsets stay
            // valid. User formatting can reverse the usual order.
            if replace.start < self.integrity.start {
                result.replace_range(self.integrity.clone(), &sri);
                result.replace_range(replace, &value);
            } else {
                result.replace_range(replace, &value);
                result.replace_range(self.integrity.clone(), &sri);
            }
        } else {
            result.replace_range(self.integrity.clone(), &sri);
            if let Some(url) = url {
                result.insert_str(
                    0,
                    &format!(
                        "\"resolution\": {{\"tarball\": {}}},{}",
                        Value::from(url),
                        self.separator
                    ),
                );
            }
        }
        result
    }
}

pub(super) fn resolution<'a>(entry: &Entry<'a>) -> Option<Resolution<'a>> {
    let body = entry.body;
    let object = object_at(body, 0)?;
    // pnpm omits the resolution of a local directory if it can be
    // inferred from the key. It still counts as a second installed copy.
    if !object
        .members
        .iter()
        .any(|m| matches!(m.key.as_str(), "integrity" | "resolution"))
        && matches!(
            super::classify_pnpm_key(super::grammar::unquote(entry.key)),
            super::PnpmKey::V9File { .. }
        )
    {
        return Some(Resolution {
            range: entry.offset..entry.offset,
            fields: Vec::new(),
            block_prefix: None,
            json: None,
        });
    }
    // A registry revision pins uncompressed bytes, even in a lock
    // otherwise using resource integrity.
    if object.members.iter().any(|m| m.key == "revision") {
        return None;
    }
    let integrity = field(&object, "integrity")?;
    let sri = literal(raw(body, integrity))?;
    let mut fields = vec![("integrity", sri)];
    let mut start = integrity.key_start;
    let mut end = integrity.value_end;
    let mut url = None;
    if object.members.iter().any(|m| m.key == "resolution") {
        let m = field(&object, "resolution")?;
        let resolution = object_at(body, m.value_start)?;
        let [tarball] = resolution.members.as_slice() else {
            return None;
        };
        if tarball.key != "tarball" {
            return None;
        }
        let index = object.members.iter().position(|m| m.key == "resolution")?;
        let member = if m.key_start < integrity.key_start {
            start = m.key_start;
            0..object.members.get(index + 1)?.key_start - start
        } else {
            end = m.value_end;
            let previous = object.members.get(index.checked_sub(1)?)?;
            previous.comma? - start..end - start
        };
        url = Some((
            tarball.value_start - start..tarball.value_end - start,
            member,
        ));
        fields.push(("tarball", literal(raw(body, tarball))?));
    }
    let leading = &body[..start];
    let indent = leading.trim_end().len();
    let separator = &leading[indent..];
    Some(Resolution {
        range: entry.offset + start..entry.offset + end,
        fields,
        block_prefix: None,
        json: Some(JsonResolution {
            source: &body[start..end],
            integrity: integrity.value_start - start..integrity.value_end - start,
            url,
            separator,
        }),
    })
}
