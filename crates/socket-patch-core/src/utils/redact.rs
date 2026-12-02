//! The one place a URL is made safe to show.
//!
//! Every URL that reaches a human or a log (a warning, an error message,
//! a `--json` event, a debug line, a telemetry error) goes through
//! [`redact_urls_in`] or [`redact_url`] first. Three things in a URL are
//! credentials:
//!
//! * **userinfo** (`https://user:token@host/…`): GOPROXY, `.npmrc`
//!   registries, private Composer/PyPI indexes and CI git remotes all embed
//!   tokens there;
//! * **the grant token** of a Socket-served artifact or registry URL: the
//!   path level right before the patch uuid
//!   (`/patch/<eco>/…/<token>/<uuid>/<file>`,
//!   `/patch-registry/<eco>/<token>/<uuid>/…`). It authorizes the org's
//!   download;
//! * **secret query values** (`?token=…`, `X-Amz-Signature=…`, …).
//!
//! Each is replaced with [`REDACTED`]; the scheme, host, port, the other
//! path levels, the uuid and the file name stay, so the text still says
//! where the request went.
//!
//! `strip_url_userinfo` is the identifier form: it drops the userinfo
//! outright, for a URL that is recorded as data (a VEX product `@id`)
//! rather than shown.
//!
//! Split by hand because the URLs here are often not well-formed enough
//! for a parser to accept (scp-like remotes, text that merely contains a
//! URL). Per RFC 3986 a raw `@` in the authority can only end the userinfo
//! (it is percent-encoded everywhere else), so the authority's tail after
//! its LAST `@` is exactly `host[:port]`.

use std::borrow::Cow;
use std::ops::Range;

/// What a redacted credential is spelled as.
pub const REDACTED: &str = "<redacted>";

/// Path levels under which Socket serves grant-tokenized URLs.
const SERVE_ROOTS: &[&str] = &["patch", "patch-registry"];

/// Byte range of `url`'s authority: after `scheme://` (or from the start
/// when there is no scheme) up to the first `/`, `?` or `#`.
fn authority_span(url: &str) -> Range<usize> {
    let start = url.find("://").map_or(0, |i| i + 3);
    let len = url[start..]
        .find(['/', '?', '#'])
        .unwrap_or(url.len() - start);
    start..start + len
}

/// Byte range of `url`'s userinfo (without the `@`), when it has one.
fn userinfo_span(url: &str) -> Option<Range<usize>> {
    let authority = authority_span(url);
    let at = url[authority.clone()].rfind('@')?;
    Some(authority.start..authority.start + at)
}

/// `scheme://[user[:pass]@]host[:port]/…` → `host[:port]`, never the
/// userinfo; `None` for an empty host. The port is kept (it is part of the
/// authority a lock records).
pub fn url_host(url: &str) -> Option<&str> {
    let authority = &url[authority_span(url)];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!host.is_empty()).then_some(host)
}

/// [`url_host`] without the port: `host`, or `[v6]` with its brackets.
pub fn url_hostname(url: &str) -> Option<&str> {
    let host = url_host(url)?;
    let host = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

/// A uuid-shaped path level (any hex case).
fn is_uuid_shaped(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// A query parameter whose value is a secret, by name. A long marker
/// counts anywhere in the name (`accesstoken`, `X-Amz-Signature`); a short
/// one only as a whole word of it (`auth`, `api_key`, `sig`, but not
/// `author`, `keyword` or `design`). Words split at `-`, `_`, `.` and a
/// lower-to-upper case change (`apiKey`).
fn is_secret_param(name: &str) -> bool {
    const ANYWHERE: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "signature",
        "credential",
        "session",
        "apikey",
    ];
    const WORDS: &[&str] = &["auth", "key", "sig", "pass", "pwd", "cred", "jwt"];
    let lower = name.to_ascii_lowercase();
    if ANYWHERE.iter().any(|m| lower.contains(m)) {
        return true;
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || (prev_lower && c.is_ascii_uppercase()) {
            words.push(std::mem::take(&mut word));
        }
        prev_lower = c.is_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            word.push(c.to_ascii_lowercase());
        }
    }
    words.push(word);
    words.iter().any(|w| WORDS.contains(&w.as_str()))
}

/// Byte range of the grant-token path level of a Socket-served URL: the
/// level right before the LAST uuid-shaped level, when a serve root
/// (`patch`, `patch-registry`) precedes it. A URL without a serve root, or
/// whose uuid level directly follows the root, has none.
fn grant_token_span(url: &str) -> Option<Range<usize>> {
    let authority = authority_span(url);
    let path_start = authority.end;
    let path_len = url[path_start..]
        .find(['?', '#'])
        .unwrap_or(url.len() - path_start);
    let path = &url[path_start..path_start + path_len];
    let mut levels: Vec<Range<usize>> = Vec::new();
    let mut offset = 0;
    for level in path.split('/') {
        levels.push(path_start + offset..path_start + offset + level.len());
        offset += level.len() + 1;
    }
    let root = levels
        .iter()
        .position(|r| SERVE_ROOTS.contains(&&url[r.clone()]))?;
    let uuid = levels
        .iter()
        .rposition(|r| is_uuid_shaped(&url[r.clone()]))?;
    (uuid > root + 1)
        .then(|| levels[uuid - 1].clone())
        .filter(|r| !r.is_empty())
}

/// Byte ranges of the secret query values of `url` (the query runs from
/// the first `?`, when no `#` precedes it, to the next `#`).
fn secret_query_spans(url: &str) -> Vec<Range<usize>> {
    let Some(q) = url.find(['?', '#']).filter(|&i| url.as_bytes()[i] == b'?') else {
        return Vec::new();
    };
    let end = url[q..].find('#').map_or(url.len(), |i| q + i);
    let mut spans = Vec::new();
    let mut pos = q + 1;
    for pair in url[q + 1..end].split('&') {
        if let Some(eq) = pair.find('=') {
            if eq + 1 < pair.len() && is_secret_param(&pair[..eq]) {
                spans.push(pos + eq + 1..pos + pair.len());
            }
        }
        pos += pair.len() + 1;
    }
    spans
}

/// `url` with each span replaced by `with`. Spans that overlap are cut
/// as one: in text that is not a well-formed URL (`x?auth=https://u:p@h`,
/// where the `?` precedes the `://`) the userinfo or the grant token can
/// lie inside a secret query value, or run across the end of one.
fn replace_spans<'a>(url: &'a str, mut spans: Vec<Range<usize>>, with: &str) -> Cow<'a, str> {
    if spans.is_empty() {
        return Cow::Borrowed(url);
    }
    spans.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(url.len());
    let mut at = 0;
    for span in spans {
        if span.start < at {
            at = at.max(span.end);
            continue;
        }
        out.push_str(&url[at..span.start]);
        out.push_str(with);
        at = span.end;
    }
    out.push_str(&url[at..]);
    Cow::Owned(out)
}

/// Whether `userinfo` of `url` is a bare ssh login name (`git` in
/// `ssh://git@github.com/…`): an ssh URL authenticates with a key, so a
/// userinfo without a `:password` names the account, not a secret.
fn is_ssh_login(url: &str, userinfo: &str) -> bool {
    url.split_once("://")
        .is_some_and(|(scheme, _)| scheme.to_ascii_lowercase().ends_with("ssh"))
        && !userinfo.contains(':')
}

/// `url` safe to show: userinfo, the Socket grant token and secret query
/// values each replaced with [`REDACTED`].
pub fn redact_url(url: &str) -> Cow<'_, str> {
    let mut spans: Vec<Range<usize>> = userinfo_span(url)
        .filter(|r| !is_ssh_login(url, &url[r.clone()]))
        .into_iter()
        .collect();
    spans.extend(grant_token_span(url));
    spans.extend(secret_query_spans(url));
    replace_spans(url, spans, REDACTED)
}

/// Remove a `user[:password]@` prefix from a remote URL.
///
/// * `scheme://[userinfo@]host[:port]/path` — the userinfo is everything
///   up to the LAST `@` of the authority (up to the first `/`, `?` or `#`
///   after `://`), since an unencoded `@` in a password still precedes
///   the host's.
/// * scp-style `[user@]host:path` (git treats a `:` before any `/` as
///   this form) — everything up to the last `@` before the first `/`,
///   but only when a `:` follows it; otherwise the `@` belongs to the
///   path (`host:repo@v1`) or the string is not a remote URL at all.
pub(crate) fn strip_url_userinfo(url: &str) -> String {
    if url.contains("://") {
        return match userinfo_span(url) {
            Some(r) => format!("{}{}", &url[..r.start], &url[r.end + 1..]),
            None => url.to_string(),
        };
    }
    let prefix_end = url.find('/').unwrap_or(url.len());
    match url[..prefix_end].rfind('@') {
        Some(at) if url[at + 1..prefix_end].contains(':') => url[at + 1..].to_string(),
        _ => url.to_string(),
    }
}

/// A byte that cannot be part of a URL quoted in free text.
fn ends_url(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}' | '|')
}

/// Start of the scheme that ends at `sep` (the byte offset of a `://`),
/// scanning back no further than `floor`: right after the last character
/// before `sep` that no scheme can hold, however many bytes it takes.
fn scheme_start(text: &str, floor: usize, sep: usize) -> usize {
    text[floor..sep]
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
        .map_or(floor, |(j, c)| floor + j + c.len_utf8())
}

/// Where a URL starting with the `://` at `sep` and running to at most
/// `end` stops because the next element of a comma-joined list begins (a
/// GOPROXY value: `https://a,https://u:p@b,direct`): the `,` before the
/// next `scheme://`. A `scheme://` after anything else (`?next=https://…`)
/// is part of the URL, so a query secret after it stays in its query.
fn list_element_end(text: &str, sep: usize, end: usize) -> usize {
    let mut from = sep + 3;
    while let Some(j) = text[from..end].find("://").map(|j| from + j) {
        let scheme = scheme_start(text, from, j);
        if scheme > from && scheme < j && text[..scheme].ends_with(',') {
            return scheme - 1;
        }
        from = j + 3;
    }
    end
}

/// `text` with every `scheme://…` URL in it passed through [`redact_url`].
/// Trailing sentence punctuation (`.`, `,`, `;`, `:`) is not taken as part
/// of a URL, and each element of a comma-joined URL list is its own URL.
pub fn redact_urls_in(text: &str) -> Cow<'_, str> {
    if !text.contains("://") {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut changed = false;
    while let Some(i) = text[at..].find("://").map(|i| at + i) {
        let start = scheme_start(text, at, i);
        let tail = &text[i..];
        let end = i + tail.find(ends_url).unwrap_or(tail.len());
        let end = list_element_end(text, i, end);
        let end = start
            + text[start..end]
                .trim_end_matches(['.', ',', ';', ':'])
                .len();
        if end <= i + 3 {
            out.push_str(&text[at..i + 3]);
            at = i + 3;
            continue;
        }
        let url = &text[start..end];
        let redacted = redact_url(url);
        out.push_str(&text[at..start]);
        changed |= redacted != url;
        out.push_str(&redacted);
        at = end;
    }
    if !changed {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[at..]);
    Cow::Owned(out)
}

/// [`redact_urls_in`] for a message its builder owns. The constructors of
/// the message types (a vendor warning or refusal, a restore's refusal, a
/// run warning) take their text through this, so what is built with one
/// of them is redacted whatever its caller quotes.
pub fn redact_message(text: String) -> String {
    match redact_urls_in(&text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(redacted) => redacted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d";
    const TOKEN: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";

    #[test]
    fn userinfo_is_redacted_and_the_host_kept() {
        assert_eq!(
            redact_url("https://user:s3cret@goproxy.corp:8443/mod/@v/v1.zip"),
            "https://<redacted>@goproxy.corp:8443/mod/@v/v1.zip",
            "the `@` in the path is not userinfo"
        );
        assert_eq!(
            redact_url("https://ghp_TOKEN@github.com/o/r.git"),
            "https://<redacted>@github.com/o/r.git"
        );
        let plain = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz";
        assert!(matches!(redact_url(plain), Cow::Borrowed(_)));
    }

    /// The grant token is the level before the patch uuid, in both serve
    /// shapes, whatever it looks like; the uuid, host, leaf and any
    /// non-secret query stay.
    #[test]
    fn the_grant_token_level_is_redacted() {
        let url = format!(
            "https://patch.socket.dev/patch/npm/left-pad/1.3.0/{TOKEN}/{UUID}/left-pad-1.3.0.tgz?x=1"
        );
        assert_eq!(
            redact_url(&url),
            format!(
                "https://patch.socket.dev/patch/npm/left-pad/1.3.0/<redacted>/{UUID}/left-pad-1.3.0.tgz?x=1"
            )
        );
        let registry = format!("http://127.0.0.1:9/patch-registry/npm/tok/{UUID}");
        assert_eq!(
            redact_url(&registry),
            format!("http://127.0.0.1:9/patch-registry/npm/<redacted>/{UUID}")
        );
        let composer = format!("http://h/patch/composer/acme/rlib/1.0.0/tok/{UUID}/rlib-1.0.0.zip");
        assert!(!redact_url(&composer).contains("/tok/"));
        for untouched in [
            format!("https://patch.socket.dev/patch/{UUID}/x.tgz"),
            format!("https://registry.example/{TOKEN}/{UUID}/x.tgz"),
            "https://patch.socket.dev/patch/npm/left-pad/1.3.0/x.tgz".to_string(),
        ] {
            assert_eq!(redact_url(&untouched), untouched, "no grant level");
        }
    }

    #[test]
    fn secret_query_values_are_redacted() {
        assert_eq!(
            redact_url("https://s3/b/x.zip?X-Amz-Signature=abc&v=1&access_token=t#f"),
            "https://s3/b/x.zip?X-Amz-Signature=<redacted>&v=1&access_token=<redacted>#f"
        );
        assert_eq!(
            redact_url("https://h/x?apiKey=a&sig=b&auth=c&accesstoken=d&api-key=e"),
            "https://h/x?apiKey=<redacted>&sig=<redacted>&auth=<redacted>\
             &accesstoken=<redacted>&api-key=<redacted>"
        );
        let plain = "https://h/x?author=a&keyword=b&design=c&monkey=d";
        assert_eq!(redact_url(plain), plain, "a marker inside another word");
        let empty = "https://h/x?token=&key&v=1";
        assert_eq!(redact_url(empty), empty, "no value to redact");
    }

    /// An ssh login name is not a secret; an ssh password is.
    #[test]
    fn an_ssh_login_name_is_kept() {
        for kept in [
            "git+ssh://git@github.com/o/r.git",
            "ssh://git@git.corp:7999/t/r.git",
        ] {
            assert_eq!(redact_url(kept), kept);
        }
        assert_eq!(
            redact_url("ssh://git:hunter2@git.corp/r.git"),
            "ssh://<redacted>@git.corp/r.git"
        );
    }

    #[test]
    fn userinfo_is_stripped_from_an_identifier() {
        for (url, want) in [
            (
                "https://gitlab-ci-token:glcbt-SECRET@gitlab.corp/g/s/app.git",
                "https://gitlab.corp/g/s/app.git",
            ),
            ("https://u:p@host/x?y#z", "https://host/x?y#z"),
            ("https://u@host?x", "https://host?x"),
            ("https://host?scope=@acme", "https://host?scope=@acme"),
            ("https://host#a@b", "https://host#a@b"),
            ("https://u:p@w@host/x@y", "https://host/x@y"),
            ("git@git.corp:team/repo.git", "git.corp:team/repo.git"),
            ("host:repo@v1", "host:repo@v1"),
            (
                "https://git.example.com/team/repo.git",
                "https://git.example.com/team/repo.git",
            ),
        ] {
            assert_eq!(strip_url_userinfo(url), want, "{url}");
        }
    }

    /// Every URL quoted in free text is redacted, wherever it sits, and the
    /// text around it (punctuation included) is kept byte for byte.
    #[test]
    fn urls_in_text_are_redacted_in_place() {
        let url = format!("https://patch.socket.dev/patch/npm/a/1.0.0/{TOKEN}/{UUID}/a-1.0.0.tgz");
        let text =
            format!("GET {url}: HTTP 403 (also git+https://u:p@git.corp/r.git, see \"{url}\".)");
        let got = redact_urls_in(&text);
        assert!(!got.contains(TOKEN), "{got}");
        assert!(!got.contains("u:p@"), "{got}");
        assert_eq!(
            got,
            format!(
                "GET https://patch.socket.dev/patch/npm/a/1.0.0/<redacted>/{UUID}/a-1.0.0.tgz: \
                 HTTP 403 (also git+https://<redacted>@git.corp/r.git, see \
                 \"https://patch.socket.dev/patch/npm/a/1.0.0/<redacted>/{UUID}/a-1.0.0.tgz\".)"
            )
        );
        let none = "nothing here: a://, b";
        assert!(matches!(redact_urls_in(none), Cow::Borrowed(_)));
    }

    /// The text around a URL is a project's own: a lock key, a manifest
    /// value, a path. A character of more than one byte right before the
    /// scheme (or before the `://` itself) is not part of the URL, and the
    /// scan for the scheme's start steps over all of its bytes.
    #[test]
    fn text_that_is_not_ascii_before_a_url_is_kept() {
        for (text, redacted) in [
            ("see “https://u:p@h/x”", "see “https://<redacted>@h/x”"),
            (
                "(legacy é://bot:TOKEN@pypi.corp.example/simple)",
                "(legacy é://<redacted>@pypi.corp.example/simple)",
            ),
            (
                "résumé→https://u:p@h/x, 日本語://u:p@h/y",
                "résumé→https://<redacted>@h/x, 日本語://<redacted>@h/y",
            ),
            (
                "GOPROXY=https://a.example,é,https://u:p@b.example",
                "GOPROXY=https://a.example,é,https://<redacted>@b.example",
            ),
            ("no credential é://h/x here", "no credential é://h/x here"),
        ] {
            assert_eq!(redact_urls_in(text), redacted, "{text}");
        }
    }

    /// A value that is shown as one URL is whatever a project file holds
    /// (a registry setting, a wrapper's `distributionUrl`), not always a
    /// URL. With a `?` before the `://`, the userinfo or the grant token
    /// lies inside a secret query value, or runs across its end: what
    /// overlaps is redacted once, whole.
    #[test]
    fn credentials_that_overlap_are_redacted_as_one() {
        for (url, redacted) in [
            ("x?auth=https://u:p@h", "x?auth=<redacted>"),
            (
                "host/login?password=https://u@h/x&page=2",
                "host/login?password=<redacted>&page=2",
            ),
            ("?token=://x@y", "?token=<redacted>"),
            ("?,key=://T@", "?,key=<redacted>"),
            // The userinfo runs past the end of the query value.
            ("x?auth=https://user:PASS&WORD@h/p", "x?auth=<redacted>@h/p"),
            // The query value starts inside the userinfo.
            (
                "x?next=https://user&token=abc@DEF/p",
                "x?next=https://<redacted>",
            ),
            // The grant token runs past the end of the query value.
            (
                "x?auth=https://h/patch/npm/TOK&EN/7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d/f.tgz",
                "x?auth=<redacted>/7c8d9e0f-1a2b-4a1b-8c2d-3e4f5a6b7c8d/f.tgz",
            ),
        ] {
            assert_eq!(redact_url(url), redacted, "{url}");
        }
    }

    /// A comma-joined URL list (GOPROXY) is redacted element by element;
    /// a URL nested in a query is still part of its URL.
    #[test]
    fn every_element_of_a_url_list_is_redacted() {
        assert_eq!(
            redact_urls_in("GOPROXY=https://proxy.golang.org,https://u:p@goproxy.corp,direct"),
            "GOPROXY=https://proxy.golang.org,https://<redacted>@goproxy.corp,direct"
        );
        assert_eq!(
            redact_urls_in("https://a:b@x,https://c:d@y|https://e:f@z"),
            "https://<redacted>@x,https://<redacted>@y|https://<redacted>@z"
        );
        assert_eq!(
            redact_urls_in("https://h/x?next=https://n/y&token=SECRET"),
            "https://h/x?next=https://n/y&token=<redacted>"
        );
    }

    #[test]
    fn url_host_never_returns_userinfo() {
        assert_eq!(
            url_host("https://u:p@h.example:8443/x"),
            Some("h.example:8443")
        );
        assert_eq!(url_host("h.example/x"), Some("h.example"));
        assert_eq!(url_host("https:///x"), None);
        assert_eq!(
            url_hostname("https://u:p@h.example:8443/x"),
            Some("h.example")
        );
        assert_eq!(url_hostname("https://u@[::1]:8443/x"), Some("[::1]"));
        assert_eq!(url_hostname("https://h.example?q"), Some("h.example"));
        assert_eq!(url_hostname("https://u@:80/x"), None);
    }
}
