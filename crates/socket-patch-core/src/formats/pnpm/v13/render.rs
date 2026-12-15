//! Render the changed maps as pnpm writes them. Unchanged values are
//! copied from their original byte ranges. In particular this leaves
//! unfamiliar package metadata, resolution types and settings intact.

use crate::vendor::jsonc::{object_at, root_object};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

pub(super) fn document(
    source: &str,
    new: &Value,
    original_keys: &BTreeMap<String, String>,
) -> String {
    let old = super::decode(source).expect("validated v13 source");
    let root = root_object(source).expect("validated v13 object");
    let mut out = String::with_capacity(source.len());
    out.push_str(&source[..root.open]);
    render(
        &mut out,
        0,
        "",
        Some((&source[root.open..=root.close], &old)),
        new,
        original_keys,
    );
    out.push_str(&source[root.close + 1..]);
    out
}

fn render(
    out: &mut String,
    depth: usize,
    key: &str,
    old: Option<(&str, &Value)>,
    value: &Value,
    original_keys: &BTreeMap<String, String>,
) {
    if let Some((text, original)) = old {
        if original == value {
            out.push_str(text);
            return;
        }
    }
    let pad = "\t".repeat(depth);
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            let original =
                old.and_then(|(text, v)| Some((text, v.as_object()?, root_object(text)?)));
            // When the sequence of keys is unchanged, replace just the
            // changed values in place. No surrounding punctuation moves.
            if let Some((text, map, obj)) = &original {
                if map.keys().eq(fields.keys()) {
                    let mut at = 0;
                    for m in &obj.members {
                        out.push_str(&text[at..m.value_start]);
                        render(
                            out,
                            depth + 1,
                            &m.key,
                            Some((&text[m.value_start..m.value_end], &map[&m.key])),
                            &fields[&m.key],
                            original_keys,
                        );
                        at = m.value_end;
                    }
                    out.push_str(&text[at..]);
                    return;
                }
            }
            let mut previous = HashMap::new();
            if let Some((text, map, obj)) = original {
                for m in obj.members {
                    let v = &map[&m.key];
                    previous.insert(m.key, (&text[m.value_start..m.value_end], v));
                }
            }
            let inline = depth == 3
                && matches!(key, "resolution" | "engines")
                && fields.values().all(|v| !v.is_object() && !v.is_array());
            let spaced = depth == 0 || (depth == 1 && matches!(key, "projects" | "packages"));
            out.push('{');
            for (i, (name, child)) in fields.iter().enumerate() {
                if inline {
                    if i > 0 {
                        out.push_str(", ");
                    }
                } else {
                    if spaced && i > 0 {
                        out.push('\n');
                    }
                    out.push('\n');
                    out.push_str(&pad);
                    out.push('\t');
                }
                out.push_str(&Value::from(name.as_str()).to_string());
                out.push_str(": ");
                let old_name = if depth == 1 && key == "packages" {
                    original_keys.get(name).unwrap_or(name)
                } else {
                    name
                };
                render(
                    out,
                    depth + 1,
                    name,
                    previous.get(old_name).copied(),
                    child,
                    original_keys,
                );
                if !inline {
                    out.push(',');
                }
            }
            if !inline {
                out.push('\n');
                out.push_str(&pad);
            }
            out.push('}');
        }
        Value::Array(items) if !items.is_empty() && items.iter().any(Value::is_object) => {
            out.push_str("[\n");
            // Reuse the formatting of the corresponding peer variant.
            // Early v13 writers used compact inline binding objects.
            let mut old_items = old.and_then(|(text, value)| {
                Some((text.strip_prefix('[')?, value.as_array()?.iter()))
            });
            for item in items {
                let original = old_items.as_mut().and_then(|(rest, items)| {
                    let text = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
                    let end = object_at(text, 0)?.close + 1;
                    *rest = &text[end..];
                    Some((&text[..end], items.next()?))
                });
                out.push_str(&pad);
                out.push('\t');
                render(out, depth + 1, "", original, item, original_keys);
                out.push_str(",\n");
            }
            out.push_str(&pad);
            out.push(']');
        }
        Value::Array(items) => {
            out.push('[');
            out.push_str(
                &items
                    .iter()
                    .map(Value::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push(']');
        }
        _ => out.push_str(&value.to_string()),
    }
}
