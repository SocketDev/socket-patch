//! The hosted planner's `composer.lock` leg: repoint a package's `dist` at
//! its Socket-hosted archive (url + `shasum`, dropping the `source` block
//! composer would otherwise prefer) as a byte splice over composer's own
//! pretty-printed JSON, so every untouched byte — key order, escapes, line
//! endings — survives. A serde round trip cannot give those offsets, which
//! is why this scanner is separate from the read model in the parent.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::source as composer_source;
use crate::patch::redirect::{
    artifact_url_present, full_name, DepOverride, RewriteResult, RewriteWarning,
};
use crate::utils::composer_version::composer_versions_equivalent;

/// Byte offset of the `}` closing the JSON object that CONTAINS `from`, which
/// must be a position inside that object. Brace counting skips string literals,
/// so a brace inside a description or URL cannot move the boundary.
///
/// Walks bytes, not chars: every byte it acts on is ASCII, and no byte of a
/// multi-byte UTF-8 sequence is, so the offsets are the char walk's (an
/// escaped multi-byte char clears `escaped` on its lead byte).
pub(crate) fn json_object_end_from(text: &str, from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, &byte) in text.as_bytes()[from..].iter().enumerate() {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' if depth == 0 => return Some(from + offset),
            b'}' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// Value of the first `"<key>": "<value>"` pair in `text` (composer writes its
/// lock with exactly one space after the colon, the same shape the surgical
/// `dist` regexes below assume).
pub(crate) fn json_string_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\": \"");
    let start = text.find(&pattern)? + pattern.len();
    let end = text[start..].find('"')? + start;
    Some(&text[start..end])
}

/// Outcome of locating a package entry in a composer.lock.
pub(crate) enum ComposerEntry {
    /// Inclusive byte range from the entry's `"name"` key to the `}` closing
    /// the entry — composer writes `name` first, so this covers every key the
    /// rewriter edits.
    Found(usize, usize),
    /// The name matched but the lock pins this OTHER version.
    VersionMismatch(String),
    NotFound,
}

/// Locate `pkg`'s entry in a composer.lock (either `packages[]` or
/// `packages-dev[]` — the scan is over the whole file).
///
/// Names match CASE-INSENSITIVELY, the way the composer crawler and the vendor
/// backend already match them: packagist canonicalizes to lowercase, but
/// hand-written mixed-case locks install fine and would otherwise silently miss
/// the redirect. The locked version must match the patched one by composer
/// release identity (locks carry the pretty `v6.4.1`, PURLs the bare `6.4.1`
/// or padded `6.4.1.0`); matching on name alone repointed whatever version the
/// lock happened to hold at a patch built for a different one.
pub(crate) fn find_composer_entry(content: &str, pkg: &str, version: &str) -> ComposerEntry {
    // Compile the literal search once. Each splice can move the offsets
    // of later entries, so search the current text on every lookup.
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""name": ""#).expect("literal composer name prefix"));
    let mut mismatched = None;
    for prefix in NAME.find_iter(content) {
        // The match already ends at the start of the value. Read it
        // directly, and walk the object only for the requested package.
        let Some((name, _)) = content[prefix.end()..].split_once('"') else {
            break;
        };
        if !name.eq_ignore_ascii_case(pkg) {
            continue;
        }
        let name_idx = prefix.start();
        let Some(end) = json_object_end_from(content, name_idx) else {
            continue;
        };
        let entry = &content[name_idx..=end];
        // Every package entry carries `version`; an `authors[]`/`support`
        // object that happens to have a matching `name` does not.
        let Some(locked) = json_string_field(entry, "version") else {
            continue;
        };
        if composer_versions_equivalent(locked, version) {
            return ComposerEntry::Found(name_idx, end);
        }
        mismatched = Some(locked);
    }
    match mismatched {
        Some(locked) => ComposerEntry::VersionMismatch(locked.to_string()),
        None => ComposerEntry::NotFound,
    }
}

pub(crate) fn find_composer_member(
    content: &str,
    entry: (usize, usize),
    key: &str,
) -> Option<composer_source::Member> {
    let object_open = composer_source::entry_object_start(content, entry.0)?;
    composer_source::top_level_members(content, object_open, entry.1)
        .into_iter()
        .find(|member| member.key == key)
}

/// Append `"shasum": "<sha1>"` as the last key of a `"dist": { … }` block,
/// indented like the keys already in it. VCS/zipball dists omit `shasum`
/// entirely; redirecting such a block without inserting the pin left the hosted
/// artifact unverified, so composer would install whatever the URL returned.
/// `block` is the whole dist object and already holds at least a `url`.
pub(crate) fn append_composer_shasum(block: &str, sha1: &str) -> String {
    let Some(close) = block.rfind('}') else {
        return block.to_string();
    };
    let head = block[..close].trim_end();
    let indent: String = head[head.rfind('\n').map_or(0, |i| i + 1)..]
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect();
    format!(
        "{head},\n{indent}\"shasum\": \"{sha1}\"{}",
        &block[head.len()..]
    )
}

pub(crate) static COMPOSER_DIST_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"("type": ")[^"]*(")"#).expect("static dist type regex is valid")
});
pub(crate) static COMPOSER_DIST_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"("url": ")[^"]*(")"#).expect("static dist url regex is valid"));
pub(crate) static COMPOSER_DIST_SHASUM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"("shasum": ")[^"]*(")"#).expect("static dist shasum regex is valid")
});

fn redirect_dist(block: &str, url: &str, sha1: &str) -> String {
    // Keep dollars in the value literal. A replacement template would
    // interpret them as capture references.
    fn between(value: &str) -> impl Fn(&regex::Captures<'_>) -> String + '_ {
        move |m| format!("{}{value}{}", &m[1], &m[2])
    }
    let block = COMPOSER_DIST_TYPE_RE.replace(block, "${1}zip${2}");
    let block = COMPOSER_DIST_URL_RE.replace(&block, between(url));
    if block.contains("\"shasum\": \"") {
        COMPOSER_DIST_SHASUM_RE
            .replace(&block, between(sha1))
            .into_owned()
    } else {
        append_composer_shasum(&block, sha1)
    }
}

pub(crate) fn rewrite_composer_lock(
    files: &BTreeMap<String, String>,
    overrides: &[DepOverride],
    result: &mut RewriteResult,
) {
    let mut composer = overrides
        .iter()
        .filter(|o| o.ecosystem == "composer")
        .peekable();
    if composer.peek().is_none() {
        return;
    }
    // Parity with `redirect_npm_no_lockfile`: a granted dep the project has
    // no lock to pin must be SAID, not silently dropped from the redirected
    // count (a composer.json + installed vendor tree without a lock is
    // discovered and granted like any other).
    let Some(lock) = files.get("composer.lock") else {
        result.warnings.push(RewriteWarning {
            code: "redirect_composer_no_lockfile".into(),
            detail: "no composer.lock present; composer redirect skipped".into(),
        });
        return;
    };
    let mut content = lock.clone();
    let mut changed = false;
    for dep in composer {
        let composer_name = full_name(dep);
        let Some(sha1) = dep.integrity.sha1.as_deref() else {
            result.warnings.push(RewriteWarning {
                code: "redirect_composer_missing_sha1".into(),
                detail: format!("{composer_name} has no sha1 (dist.shasum) integrity"),
            });
            continue;
        };
        let (entry_start, entry_end) =
            match find_composer_entry(&content, &composer_name, &dep.version) {
                ComposerEntry::Found(start, end) => (start, end),
                ComposerEntry::VersionMismatch(locked) => {
                    result.warnings.push(RewriteWarning {
                        code: "redirect_composer_version_mismatch".into(),
                        detail: format!(
                            "composer.lock pins {composer_name}@{locked}, not the patched {}",
                            dep.version
                        ),
                    });
                    continue;
                }
                ComposerEntry::NotFound => {
                    result.warnings.push(RewriteWarning {
                        code: "redirect_composer_pkg_not_found".into(),
                        detail: format!(
                            "no composer.lock package named {composer_name}@{}",
                            dep.version
                        ),
                    });
                    continue;
                }
            };
        let Some(dist_member) = find_composer_member(&content, (entry_start, entry_end), "dist")
            .filter(|member| content.as_bytes()[member.value_start] == b'{')
        else {
            result.warnings.push(RewriteWarning {
                code: "redirect_composer_no_dist".into(),
                detail: format!("{composer_name} has no dist block"),
            });
            continue;
        };
        let dist_start = dist_member.key_start;
        let dist_end = dist_member.value_end;
        // socket-patch's own vendored entry (a `path` dist into
        // `.socket/vendor/`) is reverted by the vendored → hosted takeover
        // before this rewrite runs. Reaching it here means the takeover
        // could not run (no ledger entry): repointing it in place would keep
        // the patch-uuid `dist.reference` no upstream restore can match
        // (#536), so leave it vendored.
        if json_string_field(&content[dist_start..=dist_end], "url")
            .is_some_and(|url| url.replace("\\/", "/").starts_with(".socket/vendor/"))
        {
            result.warnings.push(RewriteWarning {
                code: "redirect_composer_vendored_entry".into(),
                detail: format!(
                    "{composer_name} is wired to socket-patch's vendored copy, whose \
                     vendored ledger entry is missing, so it cannot be reverted for you; NOT \
                     redirected — restore its registry entry at {} (check out the \
                     pre-vendor composer.lock from version control, or re-resolve it with \
                     `composer update --no-install {composer_name}`, which may also move it \
                     and its dependents to newer versions), then re-run",
                    dep.version
                ),
            });
            continue;
        }
        // The dist's own members only: a `mirrors` entry listed before the
        // dist `url` would otherwise take the redirected url and then be
        // dropped with the mirrors, leaving the upstream url pinned to the
        // patched sha1.
        let current = &content[dist_start..=dist_end];
        let stripped = composer_source::strip_dist_mirrors(current);
        let block = stripped.as_deref().unwrap_or(current);
        // Already redirected (either slash spelling): only the source/mirrors
        // heal applies, so a re-run over a healed lock records no edit and
        // the ledger never grows.
        let already_redirected =
            artifact_url_present(block, &dep.artifact_url) && block.contains(sha1);
        if !already_redirected && !block.contains("\"url\": \"") {
            result.warnings.push(RewriteWarning {
                code: "redirect_composer_no_dist_url".into(),
                detail: format!("{composer_name}'s dist block has no url to redirect"),
            });
            continue;
        }
        let rewritten =
            (!already_redirected).then(|| redirect_dist(block, &dep.artifact_url, sha1));
        // Drops the entry's `source` wherever it sits and the dist's
        // `mirrors` (see `composer_source`); the edit spans both, so a
        // ledger fragment revert restores them byte-for-byte (the upstream
        // restore does not bring `transport-options` back; it warns).
        let span = composer_source::DistSpan {
            entry_start,
            entry_end,
            dist_start,
            dist_end,
        };
        if let Some(edit) = composer_source::apply_dist_edit(
            &mut content,
            span,
            rewritten.as_deref(),
            &composer_name,
            &mut result.warnings,
        ) {
            changed = true;
            result.edits.push(edit);
        }
    }
    if changed {
        result.files.insert("composer.lock".into(), content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_lookup_keeps_the_first_matching_release_and_the_last_mismatch() {
        let lock = r#"{"packages": [
            {"name": "acme/tool", "version": "1.0.0"},
            {"name": "other/pkg", "authors": [{"name": "acme/tool"}]}
        ], "packages-dev": [
            {"name": "Acme/Tool", "version": "v2.0.0"},
            {"name": "acme/tool", "version": "2.0.0"}
        ]}"#;
        let ComposerEntry::Found(start, end) = find_composer_entry(lock, "acme/tool", "2.0.0.0")
        else {
            panic!("expected the mixed-case entry");
        };
        assert_eq!(
            &lock[start..=end],
            r#""name": "Acme/Tool", "version": "v2.0.0"}"#
        );
        assert!(matches!(
            find_composer_entry(lock, "Acme/Tool", "3.0.0"),
            ComposerEntry::VersionMismatch(v) if v == "2.0.0"
        ));
    }
}
